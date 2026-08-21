# Haxial KDX — Wire Protocol Specification

Status: **early**. Recovered by clean-room reverse engineering of the Linux
builds. Every claim carries a confidence tag per `AGENTS.md`:

- `CONFIRMED` — reproduced ≥3 times, or read directly from disassembly.
- `LIKELY` — consistent with all evidence, one plausible reading.
- `GUESS` — plausible, untested; names the experiment that would settle it.

Claims here come from two sources: static analysis of the binaries, and live
captures of a real client talking to a real server (§6). Static analysis is
authoritative about *what the code does* and silent about *what the bytes on the
wire look like* — where a claim rests on one and not the other, the tag says so.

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
- **112** is unassigned, a hole in an otherwise contiguous 100–117 run.
  Consistent with a message retired between versions.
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

`LIKELY` — field `0x08` is a **fragment index**: a big-endian `u16` holding the
outer-loop counter, which is initialised to 1 before the loop. For the first
frame the wire bytes are `00 01 00 00`, i.e. index 1 and a zero `u16` at `0x0a`.
The zero half is plausibly a fragment count or flags word. *Experiment (still
worth running):* send a payload large enough to drive the outer loop more than
once and check that `0x08` increments while `0x0a` tracks or stays zero.

Note the `u16` reading only holds while the counter is below 256; a larger count
would overflow into the neighbouring field, which is itself weak evidence that
the author intended a `u16` there.

`CONFIRMED` — the builder contains an **outer loop**, so a single logical message
can emit more than one frame. Fragmentation exists; its rule is not yet known.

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
created at each length and then logged into with it (`run/exp/loginsweep.py`).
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

`CONFIRMED` — **pixel indices are 1-based**: every captured icon's highest index
equals its palette count exactly, so index 0 is unused and treated as
transparent. `impl/` returns the palette with a `None` at index 0 so a pixel
value indexes it directly.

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
| `+0x05` | `u8` | palette entry count |
| `+0x06` | | that many RGB triples, 3 pad bytes, then the bitmap |

`CONFIRMED` — a public server's banner is 6188 bytes: a 108-byte header
(6 + 3x33 + 3) and 6080 pixels, which is exactly 152x40 at 8bpp
(`captures/public/server-106.bin`). Indices are **1-based**, as in the user icon
block, so index 0 is transparent.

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

`GUESS` — `+0x30` as an item handle. It reads `0x2b`/`0x2c` on the two root
folders but 0 on a folder created during the test, so it is not a general id.

Implemented as `messages.parse_file_record` / `parse_file_list`; probe
`impl/filelist_probe.py`, harness `docker/filelist.sh`.

### 6.4 Type 203 — Chat Window Info

Sent when a client joins a chat, describing the room it landed in.

| Offset | Type | Field |
|---|---|---|
| `+0x00` | `u64be` | timestamp (ms since 1900, §6.3) |
| `+0x08` | `u32be` | chat id |
| `+0x14` | `u32be` | **member count** |
| `+0x20` | `u8` | name length |
| `+0x24` | `u32be` × count | the members' **user ids** |
| after | | the chat name |

Length is `0x24 + 4*count + name_len`.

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
| `+0xc0` | `u8[12]` | **string-length table**; `+0xc2` is the server name and `+0xc3` the description |
| `+0xcc` | | the strings, in table order |

`strings_end` is `round4(0xcc + Σ lengths)` and is the blob's length. Confirmed
across three blobs whose strings differ in length: name 10/description 0 → 216
bytes, and name 20/description 32 → 256.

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
handler. The map (38 entries) is in `analysis/router-map.json`; it is the
authoritative source for **which requests exist** and where their parsers live.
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
- **513 Account List** — `u32` count, then records with two `u8`-length strings
  (login, class) at +0x1c/+0x1d. Fresh server: `admin`/Administrator,
  `guest`/Guest.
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
| 611 Post News Message | see below | 613 News Message Posted |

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

**603 Newsgroup Info** — the group record. Notably it carries two 8-byte
**access bitmaps**: read access at `+0x18` (`ff…ff` = all account classes) and
post access at `+0x20` (`01 00 …` = class 0 only, i.e. Administrator).

**608 News Messages** — a **0x10-byte** payload header, then one **uniform**
record per message. `CONFIRMED` against live captures
(`captures/news-608.bin`, `news-608-long.bin`): the walk consumes each payload
exactly.

```
header  +0x00  u32be  newsgroup id
        +0x04  u32be  7 (constant in every capture)
        +0x08  u32be  0
        +0x0c  u32be  message count        <- the count
record  +0x00  u64be  timestamp (ms since 1900, §6.3)
        +0x08  u32be  1
        +0x0c  u32be  message id           (Welcome = 1, then 2, 3, …)
        +0x10  u32be  0     +0x14  u32be  0
        +0x18  u16be  body length
        +0x1c  u8 poster NAME len   +0x1d  u8 poster LOGIN len   +0x1e  u8 title len
        +0x20  <app><from><title><body>, padded to a 4-byte boundary
```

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

`CONFIRMED` — **there is no threading on the wire.** 611 carries a newsgroup,
a title and a body and nothing else: no parent id, no thread id, no reference
to the message being answered. A newsgroup is therefore a flat list, and a
reply is an ordinary post whose title says what it answers - the `Re:` prefix
is a client convention, not a protocol field. Checked rather than assumed:
posting a message and then a `Re:` answer to it through the real server and
reading the group back gives two records that differ only in their title,
timestamp and body (`captures/news-reply-608.bin`, made by
`impl/news_reply_probe.py`). The `u32be` at record `+0x08` is 1 and the two at
`+0x10`/`+0x14` are 0 for the answer exactly as for the original, so none of
them is a parent id.

`CONFIRMED` — a well-formed post is **acknowledged with 613 but silently
discarded** unless the account's class bit is set in the group's post bitmap
(`0x0805d81e` tests `bit[class]` of the per-group ACL). This is an
authorisation outcome, not a format error: the stock `General News` group grants
post rights to class 0 only. A client must therefore expect 613 without the
message appearing.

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

`GUESS` — **402 Create Folder** request format. The handler (`0x0804e0f8`)
requires ≥0x17 bytes and reads length bytes at +0x13, +0x16, +0x17 plus a `u16`
at +0x14, with string data from +0x18 — so it is a fixed header followed by the
parent path and the new name, not a bare path. Combinations tried so far are
rejected with the type-1 error. Needs a GUI capture of the real client creating a
folder (its context menu did not open under Xvfb automation) or a closer read of
the header fields.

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

The payload ends there and is **not** padded. The size is a full `u64be` at
+0x00; reading a `u32be` at +0x04 gives the same answer only while files stay
under 4 GiB. Earlier revisions put the string block "near the end" because our
own client finds it by scanning backwards from the last printable byte — a
heuristic that accepts almost any layout. The original client does not: it
hangs up mid-transfer on a reply of the wrong shape.

**Data — 414 Download File (D).** The file bytes are sent by a **separate bulk
sender** (`0x80868b4`, distinct from the normal frame builder `0x80863b4`), which
encrypts through the block cipher (`0x806565c`). The transfer state stored on the
connection sets a **64 KiB block size** (`[conn+0x1a0] = 0x10000`).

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

**Data channel — 414 (D).** After the 413 reply, the file arrives as a run of
414 frames whose **payload is the raw file bytes** (block-cipher ECB, padded to
16); a 414 of length 0 terminates. The server emits the frame header and the
data bytes in separate writes, but they form one frame on the stream. Verified:
the 40-byte `hello.txt` decrypts to `HELLO KDX DOWNLOAD TEST 1234567890ABCDEF`.

**Transfer opener specifics.** field20 is ignored by the server (see §4.1a; the
value `0x00000332` below is simply one that was observed),
an empty login name, and byte 40 = `0x01`. The download request header (§ above)
carries `0xFF*8` at bytes [8:16] to mean "whole file". No prior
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

`CONFIRMED` — **the transfer opener carries the client's own user id** as a
`u32le` at bytes 40–43 (the field an earlier draft recorded as "byte 40 = 1").
The id is the `u64be` at `+0x20` of Server Info (105), the same message that
carries the transfer key.

This was recorded as a constant because every transfer ever tested was made by
the **first** session on a freshly started server, whose user id is 1. Any later
session sends its own id — 3, 5, 7 — and a hard-coded 1 is refused at the
transfer handshake with accept subtype `0x01`, which reads exactly like a wrong
key. Symptom on a busy public server: downloads never work, because a guest is
never user 1.

Verified live: four concurrent sessions (ids 1, 3, 5, 7) each upload and
download successfully; before the fix only the id-1 session could transfer at
all, and closing it did not help the others.

### 7.5 Accounts

`CONFIRMED` — read operations, verified live with the clean-room client
(`impl/acct2.py`):

| Request | Payload | Response |
|---|---|---|
| 512 Get Account List | empty | 513 Account List |
| 505 Get Account Class List | empty | 506 Account Class List |
| 502 Get Account Class | u8 class id | 503 Account Class Info |

`CONFIRMED` — **the account-class privilege bitmap is 16 bytes, and 24 of its
bits are mapped.** Read out of the original client twice over, in opposite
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
| Can Change Own Password | 6 | `0x04` | L |

`C` = corroborated both ways in the editor. `B` = **confirmed by behaviour**:
see below. `L` = the bit is certain, the label follows from the section's row
order.

`CONFIRMED` — **a bit can be identified without the editor at all, by what a
real server then permits.** An account carries its own 16-byte bitmap (§7.5), so
creating one with a single bit set (plus *Can Login*, or it cannot connect),
logging in as it and asking the server to do things names the bit by the
operation it gates. That is a better oracle for an implementation than reading
labels: it says what to enforce, not what to call it. `run/exp/bitprobe.py`.

The two methods **agree where they overlap**, which is the useful part. A GUI
pass had produced byte 6 `0x10`/`0x08`/`0x04` for Create Accounts / Modify
Accounts / Change Own Password but could not be photographed before the harness
died, so it was not recorded. The behavioural sweep then confirmed the first two
independently — which is what makes the third credible.

Two cautions from doing it:

- **The vendor server degrades under account churn.** After a few dozen
  create/delete/modify cycles it stops accepting logins entirely — the TCP
  connection is accepted and closed before the challenge. Rebuild it between
  sweeps; do not read "could not log in" as a result.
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
  and also resists a kick from anyone else.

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

`CONFIRMED` — **510 Account Info carries three strings, not two**: the login
(`u8` at +0x7a), the real name (+0x7b) and a third at **+0x7d**, bodies from
+0x80, record padded to 4. `round4(0x80 + login + real)` falls 4–8 bytes short of
every captured record — exactly the length of the string that follows. `LIKELY`
the account's creator: every capture shows the admin that made it, and whether
it tracks later edits is untested (modifying an account from a *second* admin
would settle it). The request side already used the same slot: `build_set_account`
writes the identifying login there.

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

**513 Account List** — `u32be` count, then per account a **0x28-byte fixed
record** (two `u64be` timestamps, a flags dword at +0x18), a `u8` login length at
+0x24, a `u8` real-name length at +0x25, a `u16` pad, then the login and
real-name strings; records are padded to a 4-byte boundary. Fresh server:
`admin`/"Administrator" and `guest`/"Guest".

**506 Account Class List** — `u32be` count, then per class a **0x30-byte fixed
record** (a 16-byte permission bitmap at +0x00, a timestamp, flags) with a `u8`
name length at +0x2c and the class name at +0x30, 4-byte padded. The class id is
the record index. Fresh server has 12: Administrator (0), User (1), Guest (2),
and Custom Class 1–9 (3–11).

#### Account record / Create Account (507)

`LIKELY` — the account object layout, dumped live from the server as Get Account
List iterates accounts (`tools/frida/acctdump.gdb`). It is also the Create Account
(507) request body (the handler `0x8055928` copies request→struct at matching
offsets; validator `0x8053a88` requires ≥`0x80`+string-lengths bytes):

```
+0x00  16 bytes  permission bitmap
+0x10  16 bytes  permission bitmap (second copy)
+0x20  32 bytes  master key = master_key(password)  (§4.4)
+0x40  u64be     created timestamp   (server sets)
+0x48  u64be     modified timestamp  (server sets)
+0x50  u64be     last-login timestamp
+0x7a  u8        login length
+0x7b  u8        real-name length
+0x7c  u8        type-string length (0)
+0x80  login, real-name, type strings
```

Verified: admin's +0x20 is `master_key("adminpass")`, guest's is `master_key("")`
(= SHA1("")+…). Needs create permission (bit `0x10` at `+0x45`).

`CONFIRMED` — a wire Create Account with this body creates a **fully login-able
account**: `impl/accounts_demo.py` creates an account clean-room and then logs in
as it. The one non-obvious field is **byte 0x76 = 0x02** (an account-type flag);
the permission bitmap may be all-zero (a Guest-class account still logs in). The
request format was confirmed against a capture of the real client's account
editor (reached via Commands → server submenu → Accounts → Create…, driven under
a window manager — see below).

The earlier belief that wire-created accounts could not log in was a **client
bug, not a server one**: the clean-room login opener padded every name to a fixed
8 bytes, which only matches 5–8-char account names (see §4.1a). Short names like
`bob` were mismatched and fell back to another account. Fixed.

`CONFIRMED` — the rest of account administration, verified live
(`impl/acct_crud.py` round-trips create → get → rename → delete):

- **509 Get Account** — request is the **raw login name** (no length prefix; the
  message length delimits it) → **510 Account Info**, the account record with
  the master key at +0x20 masked out (the capture shows `01` + 31 zero bytes —
  never the key) and, after the login and real name, a **third string** whose
  length sits at **+0x7d**: the login of the account's creator.
- **511 Set Account** — the same 0x80-byte record as Create Account, plus an
  **identifying-login** string: a `u8` length at **+0x7d** and the current login
  appended after name+real-name. The record's name (+0x7a) is the *new* login, so
  this also renames. The master key is re-derived from the supplied password, so
  a caller must pass the password (510 does not expose it).
- **508 Delete Account** — request is the raw login name.

Superseded note: 509 Get / 511 Set / 508 Delete Account. Get Account (`0x8055e98`) parses
a structured request via `0x8053a88` and needs a permission bit (`0x20` at
`+0x4a`).

### 7.6 News & chat completions

`CONFIRMED` — verified live (`impl/nc_*.py`):

| Request | Payload | Response |
|---|---|---|
| 600 Create Newsgroup | newsgroup record (below) with group id 0 | 606 refresh |
| 604 Set Newsgroup | the same record with the group id filled in | 606 refresh |
| 601 Delete Newsgroup | `u32be` group id | 606 refresh |
| 602 Get Newsgroup | `u32be` group id | 603 Newsgroup Info |
| 609 Get News Message | `u32be` group id, `u32be` message id (1-based) | 610 News Message |
| 612 Delete News Message | `u32be` group id, `u32be` message id | 614 News Message Deleted |
| 209 Set Chat Topic | `u32be` chat id, topic len at +0x0a, topic at +0x0c | 210 Chat Topic Changed |
| 218 Get Chat | `u32be` chat id | 219 Chat Info |
| 217 Create Chat | 0x30 header (access masks at +0x14/+0x18/+0x1c, name len at +0x2a, desc len at +0x2b), then name + description | 215 refresh |
| 211 Chat Invite | chat ref (u32be) at +0x00, user count (u16be) at +0x08, u32be user ids from +0x10 | invitees get 212 Chat Invitation |

**217 Create Chat** is the client's *Create Permanent Chat* (Chat window → right-click
the server → Create Permanent Chat…). The three `u32be` masks are per-account-class
access bitmaps — read, send, and set-topic — with bit 31 = class 0 (Administrator).
Verified live: the new chat appears in the 215 Chat List.

The chat reference for 211 is the `u32be` at +0x08 of the 216 Create-Private-Chat
reply (the first word of the chat's 8-byte token); user ids come from the user
list / 103 User Joined.

**Newsgroup record** — shared by 600 Create and 604 Set (the client's *Edit
Newsgroup*), captured from the real client:

```
+0x00  u32be   group id (0 when creating)
+0x18  8 bytes read-access bitmap (per account class)
+0x20  8 bytes post-access bitmap
+0x30  u16be   unknown; a server's own stock group holds 1 here and a value
                written by a client is not kept (it reads back as 0)
+0x32  u16be   archive size in KB (default 50, capped at 1024)
+0x3c  u8      name length
+0x3d  u8      description length
+0x40  <name> <description>
```

The access bitmaps are indexed by **account class id**: bit `1 << (id % 8)` of
byte `id // 8`, so class 0 is byte 0 bit `0x01`. A stock server has read =
`ff…ff` (everyone) and post = `01 00…` (Administrator only).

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
one both take effect in the 606 list; archive size and both access bitmaps
round-trip through 604 and come back in 603.

`CONFIRMED` — **603 Newsgroup Info is this same record**, not a variant: id at
+0x00, the two bitmaps, the archive size and the two lengths all sit where 600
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
from **+0x10** (with the item id at +0x04 and the linked folder id at +0x08).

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
| 142 Get Connection Monitor Info | empty (send 140 Open first) | 143 Connection Monitor Info |

`CONFIRMED` — **451 Generate Catalog is 8 bytes: a `u32be` state and a `u32be`
count of items catalogued so far.** A real 1.620 server sends `(0, 2)` as it
starts and `(1, 11)` when it finishes; adding four files to the share and asking
again made the second number 15, which is what identifies it as a count and not
a percentage.

There is therefore **no total to divide by**, so a client cannot honestly draw a
proportional progress bar - only the running count and whether it has finished.
`captures/` has both frames.

**File search** requires a catalog: the server refuses 452 unless a catalog has
been generated (450), and the request needs the *file search* privilege
(bit `0x04` at `conn+0x4b`) and a payload of at least 88 bytes.

**453 File Search (R)** — `u32be` count, then per hit a 0x38-byte header (file
size at +0x04, created/modified timestamps at +0x08/+0x10) followed by the file's
**full path in the §7.3 path encoding**, 4-byte aligned. Verified: searching
`txt` returned `Uploads [UL]/notes.txt` (5 bytes) and `Uploads [UL]/readme.txt`.

**143 Connection Monitor Info** — `CONFIRMED`: a 4-byte preamble, then per
connection a **0x64-byte header** whose last fields are four `u8` string lengths
at **+0x5c** (nickname, login, account class, peer address) and a 4-byte pad,
with the strings from +0x64; records are padded to an **8-byte** boundary. The
leading dword is not a usable count, so parse until the buffer ends. Verified
with two simultaneous logins:
`AlphaOne / admin / Administrator / 127.0.0.1:40496` and
`BetaTwo / guest / Guest / 127.0.0.1:40508`.

**803 Process List** — `CONFIRMED`: a **0x20-byte preamble**, then per process a
**0x3c-byte header** with the owner length at **+0x39** and the command-line
length at **+0x3a**; the command line and then the owner follow at +0x3c, each
record padded to a **4-byte** boundary. Verified against the container's real
process table. The manual's Process Monitor can also terminate processes (804).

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
offsets is in `run/exp/serve.py` and is ready to read the moment a row can be
selected — it already shows the Size column picking up one of them (rendered as
"7.6E"), which is how several unexplained header bytes will fall out.

`CONFIRMED` — **the frame's field0 correlates a reply with its request.** The
client numbers its requests (`0c75bd81`, `82`, `83`) and each 701/703 comes back
carrying the field0 of the 702 that asked for it. This matters because a client
may have several group requests outstanding.

**Registration (server -> tracker) is UDP.** A server with "Register with
Trackers" ticked sends a **128-byte UDP datagram to the tracker's port**
(10800), repeated every few minutes (about seven, measured between two
registrations that differed only in the user count). Its Trackers settings panel supplies a name,
comments, address, login, password and the groups to register in.

`CONFIRMED` — the datagram is **ECB with the KDX block cipher**: two
registrations differing only in content differ in exactly two of the eight
16-byte blocks, and identical content produces identical bytes, which is the
signature of ECB with no per-message nonce. `captures/tracker/udp-reg-*.bin`.

`OPEN` — **the key is not one we hold, and it is not a cheap derivation.**
`tools/tracker/keysearch.py` tries 56 candidates against a captured datagram in
both cipher directions — the guest key (which the *client* uses for its TCP link
to the same tracker), `master_key` of the tracker login, password, program
names, "Haxial", "KDX", the server name, the story blob and its digest, all
zeros, all ones — and scores each decryption for looking like a registration
record. Nothing rises above noise: the best candidate scores 62 where a random
wrong key scores about 47, and no decryption contains readable text. Rerun it
with new guesses before reaching for a debugger; it costs seconds.

**The route that will settle it**, when someone picks this up: the server
encrypts through the same block cipher as everything else, and
`tools/frida/cipherpair.gdb` already captures a `(ctx, plaintext, ciphertext)`
triple from it *and* dumps the expanded key. Run a server with **no clients
connected** and the registration is the only cipher traffic there is, so the
triple is unambiguous. That yields three things at once: the datagram's
plaintext layout (the actual prize — the format is what registration needs), a
definitive oracle for testing key derivations offline, and the expanded key
schedule itself.

Reading a tracker, which is what the manual describes and what a client needs,
is complete; only *registering* a server is blocked.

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
(`analysis/haxial-site/errors.txt`). `0/0` is the success ack that every request
receives, so a type-1 frame arriving is not the same as a request failing.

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
| `0003 0076` | 3/118, class 3 is undocumented | 402 Create Folder at the volume root |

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

Only one is still worth work: **222/223 Get Chat DCC Addresses**, which needed
two clients connecting directly and could not be exercised. That is no longer
true — the clean-room DCC responder is accepted by a real client (§8.2), so the
harness for it now exists.

- ~~420 Launch File~~ — `CONFIRMED`: an 8-byte zero header then the **full item
  path** (§7.3); my earlier probe wrongly used the parent+names shape. This is
  **remote execution on the server host** — the client shows an explicit warning
  before sending, greys the command out for non-executables, and it needs the
  launch privilege. The server accepts the request (kind-0 reply); whether the
  process actually spawns was not verified in the headless container.
- **422 Volume Info** — silent on empty, a path, and a base id.
- **222 Get Chat DCC Addresses** — returns error `0x14` against a server, and
  that is expected: **DCC (Direct Client Connection) is a peer-to-peer feature**.
  Per Haxial's own description, KDX clients "can connect to each other directly
  to communicate without requiring the use of a server". So 222/223 exchange
  addresses for a client↔client session and are not really server protocol;
  exercising them needs two clients connecting directly, not this harness.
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

`CONFIRMED` — the accept token signs the **initiator's opener nonces** (verified
offline against a real login capture: the server's token `E_k` matches
`SHA1(master ⋈ client-opener nonces)`, not its own challenge nonces).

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

### 9.1 Voice over DCC — how far the live path gets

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
