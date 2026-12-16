# Hotline — Wire Protocol Specification (client side)

Status: **first milestone** — enough for a client to connect, log in, hold a
user list, and talk in public chat. Nothing in this document was recovered
by reverse engineering: Hotline (Hotline Communications, 1997–) is an openly
documented protocol with several maintained open-source implementations, so
this document is a *transcription*, and the discipline it borrows from
`protocol.md` is only the tagging — every claim says where it rests.

- `SOURCE` — read from a published implementation or document, named in the
  entry. Not yet seen on the wire by this project.
- `CONFIRMED` — seen on the wire against a reference server run by this
  project (§0), in a capture kept in the project's private working tree.
- `GUESS` — an inference, with the experiment that would settle it.

Why keep the tags at all when the sources are open: a document is not the
same as the bytes a running server sends, and §0 names two places where the
sources already disagree with each other. The rule is the one `protocol.md`
holds itself to — **a reading earns `CONFIRMED` only when the condition that
could make it a coincidence has been varied**, and the entry says which.

## 0. Sources, and the reference server

**Primary source:** the `hotline` Go package of Mobius
(<https://github.com/jhalter/mobius>, MIT), a Hotline server in active
development that states full compatibility with the popular clients as its
goal. Read in August 2026 (`master`). Cited below as `mobius:<file>`. Its
`field.go` says its field table is "taken from the official 1.9 protocol
document", which is the vendor's own specification for Hotline 1.9; where
Mobius records that document being wrong (§2.4, §5.2) this document follows
Mobius, because Mobius is what real clients are tested against today.

**Secondary sources**, consulted for framing only: the mierau/hotline wiki
("Hotline Client Protocol"), which gives the handshake and header layouts in
the same terms; the classic community "Hotline Protocol Guide" was not
reachable at the time of writing (Cloudflare) and is not relied on.

**Reference server:** Mobius itself, in Docker, run by this project:

```sh
docker run --rm -p 5500:5500 -p 5501:5501 ghcr.io/jhalter/mobius-hotline-server:latest
```

Accounts on a fresh image: `admin` / `admin` (all access), and `guest` with
no password. Every `CONFIRMED` below cites a capture against this server.
**No public Hotline server is a test target**, for the same reason as in
`AGENTS.md`: a server this project does not run is somebody else's.

**House rules that carry over** (`AGENTS.md`): no third-party crates; the
implementation is written from this document (`rust/hotline-proto`,
`rust/hotline-net`) and not by transcribing Mobius's code — Mobius is MIT and
could be read freely, but a Rust port of a Go server is not the shape of a
client, and one source of truth beats two.

**What this document is not.** It covers the client's side of the protocol
in the order a client needs it. The server's side (what to check, what to
refuse, what to log) is Mobius's business. Sections marked *later* are
mapped but not yet specified: file transfers (§9), news (§10), accounts (§11).

## 1. Transport

`SOURCE mobius:server.go, client.go`. TCP. The server listens on **5500**
for transactions and **5501** for file transfers (§9); the transfer port is
the transaction port plus one and a client should treat it so. One TCP
connection per session; everything after the handshake is a transaction
(§3). There is no encryption of any kind. Passwords are obfuscated (§2.3),
not protected.

Byte order is **big-endian** throughout — every multi-byte integer in the
handshake, the header, the fields and the structures inside fields.

## 2. Primitives

### 2.1 Integers

`SOURCE mobius:field.go DecodeInt`. An integer field is **2 bytes when the
value fits in 16 bits, else 4 bytes**; that is what the official clients
send. A reader must accept either width for any integer field ("some third
party clients such as Frogblast and Heildrun will always send 4 bytes").
A writer sends 2 bytes where it can.

Two-byte integers that are *always* 2 bytes: a user id, an icon id, the user
flags word (§5.1). Mobius's `User.Read` trims a 4-byte icon or flags to its
low 2 bytes when it builds a user-list entry, so a client that sent 4 bytes
for those is tolerated but wrong.

### 2.2 Strings

`SOURCE mobius: throughout`. A string field is raw bytes with no terminator;
the field's size is the length. The encoding is **not declared by the
protocol**: the 1990s clients sent Mac Roman; Mobius stores and forwards
bytes as given and its own text (chat formatting, error messages) is ASCII.
**Line endings are `\r`** (classic Mac) — a chat line begins with `\r` (§6.1)
and Mobius rewrites the agreement's line endings to `\r` before sending.

`GUESS`: modern clients send UTF-8 and the popular servers pass it through.
Experiment: send a chat line with a non-ASCII character to Mobius and read
the 106 back; then the same against a second server. Until then this
project's client sends UTF-8 and *displays* whatever bytes it gets as UTF-8
with replacement, which is right for a modern peer and merely ugly for a
1997 one.

### 2.3 Obfuscated strings (login and password)

`SOURCE mobius:user.go EncodeString`. Each byte replaced by `255 - byte`
(bitwise NOT). Applied to the **login** and the **password** in the 107
Login (§4.2), and nowhere else. Decoding is the same operation.

### 2.4 The 8-byte access bitmap

`SOURCE mobius:access.go`. 8 bytes, bit `i` is **bit `7 - (i % 8)` of byte
`i / 8`** — most significant bit first, so bit 0 is `0x80` of byte 0. Sent to
the client in a 354 User Access (§4.3) so the UI can grey out what the
account may not do. Bit numbers:

| bit | name | bit | name |
|---|---|---|---|
| 0 | delete file | 21 | news: post article |
| 1 | upload file | 22 | disconnect users (shows the name in red) |
| 2 | download file | 23 | cannot be disconnected |
| 3 | rename file | 24 | get client info |
| 4 | move file | 25 | upload anywhere |
| 5 | create folder | 26 | use any name |
| 6 | delete folder | 27 | don't show agreement |
| 7 | rename folder | 28 | set file comment |
| 8 | move folder | 29 | set folder comment |
| 9 | read chat | 30 | view drop boxes |
| 10 | send chat | 31 | make alias |
| 11 | open (initiate) private chat | 32 | broadcast |
| 12 | close chat (documented, unused) | 33 | news: delete article |
| 13 | show in list (documented, unused) | 34 | news: create category |
| 14 | create account | 35 | news: delete category |
| 15 | delete account | 36 | news: create bundle |
| 16 | read account | 37 | news: delete bundle |
| 17 | modify account | 38 | upload folder |
| 18 | change own password (documented, unused) | 39 | download folder |
| 20 | news: read article | 40 | send private message |

Bit 19 is unassigned. Mobius notes the 1.9 document puts *send private
message* at bit 19; it is **40**, and this document follows Mobius.
`CONFIRMED (private capture: hotline/first-login.txt)`: the stock `admin` account's
354 is `ff ff ef ff 7f 80 00 00` — byte 2 = `ef` has exactly bit 19
clear, byte 5 = `80` is bit 40 set and nothing after it, and byte 4 =
`7f` leaves bit 32 (broadcast) clear on Mobius's default admin. And
`CONFIRMED (private capture: hotline/pair-b.txt)` from the second, differently
privileged account: the stock `guest`'s 354 is `60 70 0c 20 03 80 00 00`,
which under this table is exactly *upload file, download file* (byte 0 =
bits 1, 2), *read chat, send chat, open chat* (byte 1 = bits 9, 10, 11),
*news read, news post* (byte 2 = bits 20, 21), *use any name* (byte 3 =
bit 26), *upload folder, download folder* (byte 4 = bits 38, 39) and
*send private message* (byte 5 = bit 40) — a guest's privileges, each in
the byte and position the table says, and different bytes from admin's.

## 3. Handshake and framing

### 3.1 Handshake

`SOURCE mobius:handshake.go, client.go`. Immediately after connect the
client sends **12 bytes** and the server answers with **8**:

```
client → server                          server → client
+0  "TRTP"   4   protocol   0x54525450    +0  "TRTP"       4
+4  "HOTL"   4   sub-protocol 0x484F544C  +4  error code   4   u32, 0 = accepted
+8  1        2   version
+10 2        2   sub-version
```

The client's twelve bytes are the constant
`54 52 54 50 48 4F 54 4C 00 01 00 02`. `CONFIRMED (private capture: hotline/pair-a.txt),
pair-b.txt`: those twelve out, `54 52 54 50 00 00 00 00` back, on both
sessions. A non-zero error code means the
connection is about to be closed by the server; the client should close it
too. Mobius checks only the two four-byte tags and ignores the versions.

### 3.2 Transaction header

`SOURCE mobius:transaction.go`. **20 bytes**, then the fields:

```
+0   flags        1   reserved, 0
+1   is_reply     1   0 request, 1 reply
+2   type         2   the transaction type (§3.4); 0 in a reply
+4   id           4   the request's id, echoed in its reply; must be non-zero
+8   error_code   4   0, or non-zero in an error reply (§3.5)
+12  total_size   4   bytes of everything after the header, all parts
+16  data_size    4   bytes of everything after the header, this part
+20  param_count  2   number of fields
+22  fields…          param_count × (§3.3)
```

`total_size` and `data_size` are both **`2 + Σ(4 + len(data))`** — they
count the `param_count` word and every field with its 4-byte prefix. The
two differ only when a transaction is split into parts; Mobius never splits
and its reader takes `20 + total_size` as the whole transaction, so a client
sends them equal and reads by `total_size`.

`CONFIRMED (private capture: hotline/first-login.txt)`: every transaction of a login
and a chat line, both directions, reads with this header — a 107's reply
carries `total_size` = `data_size` = 0x23 = 2 + (4+2) + (4+2) + (4+17) for
its three fields, a push's `id` is a random u32 of the server's, and each
transaction's length is exactly `20 + total_size`.

**A reply's `type` is 0** (`mobius:client_conn.go NewReply` sets no type;
`CONFIRMED` the same capture, all three replies):
a reply is matched to its request by `id` alone, and a client keeps the
type of each request it has in flight to know what a reply is for. A
request's `id` is the client's choice; Mobius's own client uses a random
u32, and this project's client uses a counter from 1.

**Minimum transaction**: 22 bytes (header + `param_count`); a shorter one is
an error.

### 3.3 Field

`SOURCE mobius:field.go`.

```
+0  field_id   2   §3.4
+2  size       2   bytes of data, 0..65535
+4  data       size
```

A field may repeat within a transaction (a user list is one 300 per user,
§5.1). Order is not significant; a reader looks fields up by id and takes
the first.

### 3.4 Transaction types and field ids

`SOURCE mobius:transaction.go, field.go` (the latter "taken from the
official 1.9 protocol document"). The names are Mobius's.

**Transaction types** (decimal). Those a client *sends* are marked →, those
the server pushes ←, and ↔ is both:

| type | name | | type | name | |
|---|---|---|---|---|---|
| 0 | Error | ← | 202 | Download File | → |
| 101 | Get Messages (message board) | → | 203 | Upload File | → |
| 102 | New Message (board) | ← | 204 | Delete File | → |
| 103 | Old Post News (board) | → | 205 | New Folder | → |
| 104 | Server Message | ← | 206 | Get File Info | → |
| 105 | Chat Send | → | 207 | Set File Info | → |
| 106 | Chat Message | ← | 208 | Move File | → |
| 107 | Login | → | 209 | Make File Alias | → |
| 108 | Send Instant Message | → | 210 | Download Folder | → |
| 109 | Show Agreement | ← | 211 | Download Info | ← |
| 110 | Disconnect User | → | 212 | Download Banner | → |
| 111 | Disconnect Message | ← | 213 | Upload Folder | → |
| 112 | Invite New Chat | → | 300 | Get User Name List | → |
| 113 | Invite To Chat | ↔ | 301 | Notify Change User | ← |
| 114 | Reject Chat Invite | → | 302 | Notify Delete User | ← |
| 115 | Join Chat | → | 303 | Get Client Info Text | → |
| 116 | Leave Chat | → | 304 | Set Client User Info | → |
| 117 | Notify Chat Change User | ← | 348 | List Users (accounts) | → |
| 118 | Notify Chat Delete User | ← | 349 | Update User | → |
| 119 | Notify Chat Subject | ← | 350 | New User | → |
| 120 | Set Chat Subject | → | 351 | Delete User | → |
| 121 | Agreed | → | 352 | Get User | → |
| 122 | Server Banner | ← | 353 | Set User | → |
| 200 | Get File Name List | → | 354 | User Access | ← |
| | | | 355 | User Broadcast | → |
| | | | 370 | Get News Category Name List | → |
| | | | 371 | Get News Article Name List | → |
| | | | 380 | Delete News Item | → |
| | | | 381 | New News Folder (bundle) | → |
| | | | 382 | New News Category | → |
| | | | 400 | Get News Article Data | → |
| | | | 410 | Post News Article | → |
| | | | 411 | Delete News Article | → |
| | | | 500 | Keep Alive | → |

**Field ids** (decimal):

| id | name | | id | name |
|---|---|---|---|---|
| 100 | Error (text) | | 205 | File Type String |
| 101 | Data | | 206 | File Creator String |
| 102 | User Name | | 207 | File Size |
| 103 | User ID | | 208 | File Create Date |
| 104 | User Icon ID | | 209 | File Modify Date |
| 105 | User Login | | 210 | File Comment |
| 106 | User Password | | 211 | File New Name |
| 107 | Ref Num (transfer reference) | | 212 | File New Path |
| 108 | Transfer Size | | 213 | File Type |
| 109 | Chat Options | | 214 | Quoting Message |
| 110 | User Access | | 215 | Automatic Response |
| 111 | User Alias (documented, unused) | | 220 | Folder Item Count |
| 112 | User Flags | | 300 | User Name With Info |
| 113 | Options | | 321 | News Article List Data |
| 114 | Chat ID | | 322 | News Category Name |
| 115 | Chat Subject | | 323 | News Category List Data (1.5) |
| 116 | Waiting Count | | 325 | News Path |
| 152 | Banner Type *and* No Server Agreement | | 326 | News Article ID |
| 160 | Version | | 327 | News Article Data Flavor |
| 161 | Community Banner ID | | 328 | News Article Title |
| 162 | Server Name | | 329 | News Article Poster |
| 200 | File Name With Info | | 330 | News Article Date |
| 201 | File Name | | 331 | News Article Prev |
| 202 | File Path | | 332 | News Article Next |
| 203 | File Resume Data | | 333 | News Article Data |
| 204 | File Transfer Options | | 334 | News Article Flags (documented, unused) |
| | | | 335 | News Article Parent |
| | | | 336 | News Article First Child |
| | | | 337 | News Article Recursive Delete |

Note **152 is two names for one id** in Mobius (`FieldBannerType` and
`FieldNoServerAgreement` are both `0x0098`); which is meant is decided by
the transaction it arrives in — 152 in a 109 is *no agreement* (§4.3), in a
122 it is the banner type. Ids 150, 151, 153 (server agreement, server
banner, banner URL in some documents) and 319/320 do not appear in
Mobius's table and are not used here.

### 3.5 Error replies

`SOURCE mobius:client_conn.go NewErrReply`. A reply with **`error_code`
= 1** and one field, **100 Error**, holding a human-readable message
(`"Incorrect login."`, `"You are not allowed to participate in chat."`).
The `type` is 0 as in every reply. A client shows the text and treats the
request as failed; the message is for people, not for matching on.

### 3.6 What arrives unasked

A server pushes transactions with `is_reply` = 0 and a `type` from the ←
rows of §3.4, with an `id` of its own that the client does not answer
(with one exception, 113 Invite To Chat, which the client answers with a
115 or 114 as a new request). A client must accept any push, known or not,
at any time — including during the login sequence (§4.3), where the pushes
are the point.

## 4. Session

### 4.1 Overview

```
client                                   server
  TRTP HOTL 1 2  ─────────────────────▶
                 ◀─────────────────────  TRTP 0
  107 Login      ─────────────────────▶
                 ◀─────────────────────  reply(107): 160 Version, 161, 162 Server Name
                 ◀─────────────────────  354 User Access: 110
                 ◀─────────────────────  109 Show Agreement: 101 text  |  152 = 1 (none)
  121 Agreed     ─────────────────────▶     (1.5+ flow; §4.4)
                 ◀─────────────────────  reply(121), and to the OTHERS a 301
  300 Get User Name List ─────────────▶
                 ◀─────────────────────  reply(300): 300 × N
  500 Keep Alive every 5 min ─────────▶
                 ◀─────────────────────  reply(500)
```

### 4.2 107 Login

`SOURCE mobius:client.go Connect, server.go handleNewConnection`. Request
fields:

| field | | |
|---|---|---|
| 105 User Login | obfuscated (§2.3) | empty ⇒ the server substitutes its guest account |
| 106 User Password | obfuscated | |
| 102 User Name | the display name | **1.2.3 flow only** — see §4.4 |
| 104 User Icon ID | u16 | optional; Mobius applies it if present |
| 160 Version | u16 | the client's version; **its presence selects the 1.5+ flow** |

Reply: **160 Version** = the server's version (Mobius sends `0x00BE` = 190,
i.e. 1.9), **161 Community Banner ID** = 0, **162 Server Name**.
`CONFIRMED (private capture: hotline/first-login.txt)`: exactly those three, in that
order, `00 be`, `00 00`, `"My Hotline server"`; and a 107 of 105 + 106
(both obfuscated, `9e 9b 92 96 91` for `admin`) + 160 = `00 be` was
accepted with no 102 or 104 in it. `CONFIRMED (private capture: hotline/pair-b.txt)`:
a 107 with 105 = obfuscated `guest` and **106 of size 0** was accepted as
the guest, so an empty password is sent as an empty field, not omitted.
On a bad
password the reply is an error (§3.5, `"Incorrect login."`) and the server
closes the connection.

`SOURCE mobius:server.go`: the server folds the `admin` flag into the user's
flags when the account may *disconnect users* (§5.1), sets the display name
from the account's own name when the account lacks *use any name* (bit 26),
and only adds the client to the user list after the reply is built — so a
300 sent by another client during a login never shows a half-made user.

### 4.3 What follows the reply, unasked

`SOURCE mobius:server.go`. In this order, immediately after the reply:

1. **354 User Access**, field 110: the 8-byte bitmap (§2.4).
2. **109 Show Agreement**. Either field **101 Data** = the agreement text
   (line endings `\r`), which the client displays for the user to accept or
   refuse; or field **152** = `01` (one byte), meaning *no agreement* — the
   account has bit 27. In the 1.2.3 flow (§4.4) a no-agreement account gets
   no 109 at all.

`CONFIRMED (private capture: hotline/first-login.txt)` for the `admin` account: the
354 first (`ff ff ef ff 7f 80 00 00` — bit 27 set, so) then a 109 whose
only field is 152 = `01`, one byte. `CONFIRMED (private capture: hotline/pair-b.txt)`
for the text form: the `guest` account (bit 27 clear) got the same 354
first and then a 109 whose only field is 101 = `"This is an agreement.
Say you agree.\r"` — the text ends in `\r`, the line ending §2.2 says, and
there is no 152 beside it. Same order for both accounts.

The client answers the 109 — either form — with a **121 Agreed** (§4.4). A
1.5+ client is not in the user list, and is not announced to the others,
until its 121 arrives; before that the server knows its login but not its
name.

### 4.4 Two login flows: 1.2.3 and 1.5+

`SOURCE mobius:server.go, handlers_session.go`. Hotline changed the login
sequence at 1.5, and servers tell the two apart by **whether the 107
carried a 160 Version**:

- **1.2.3 flow** — no 160. The 107 carries 102 User Name and 104 User Icon
  ID; the server names the user from them at once, announces the user to
  the others (301, §5.2) straight from the login, and sends no 109 to a
  no-agreement account.
- **1.5+ flow** — 160 present. The name and icon travel in the **121
  Agreed** instead, which the client sends after the 109:

  | field | | |
  |---|---|---|
  | 102 User Name | display name | |
  | 104 User Icon ID | u16 | |
  | 113 Options | u16 bitmap | bit 0 refuse private messages, bit 1 refuse private chat, bit 2 automatic response |
  | 215 Automatic Response | text | only when bit 2 of 113 is set |

  The server then announces the user to the others with a 301 and replies
  to the 121 with an empty reply. Only now is the user in the list.
  `CONFIRMED (private capture: hotline/first-login.txt)`: a 121 of 102 + 104 + 113
  got a reply of 22 bytes, no fields — **preceded** by a pushed **122
  Server Banner** with field 152 = `"JPEG"` (the banner's type; the
  server has a banner file), which is where the two names for id 152 in
  §3.4 come from: one byte `01` in a 109, a four-letter type in a 122.
  The 122's own payload is fetched with a 212 (§9, *later*).

This project's client uses the **1.5+ flow**: it sends 160 in the 107, and
102/104/113 in the 121. `GUESS`: the value sent in 160 is not checked by
Mobius (it stores the bytes and tests only presence); the official clients
send their own version number and 1.9 is `0x00BE`. Experiment: log in with
160 = 190 and with 160 = 1 and compare what a stock server does.

**Refusing the agreement** is closing the connection; there is no
transaction for "no".

### 4.5 500 Keep Alive

`SOURCE mobius:client.go`. No fields; the server replies with an empty
reply. Mobius's client sends one every **300 s**. `GUESS`: a server drops a
connection that sends nothing for longer than some idle limit; Mobius has
no such limit in the code read. This client sends a 500 every 300 s.

### 4.6 Leaving

There is no logout transaction: the client closes the socket, and the
server announces a **302 Notify Delete User** (§5.2) to the others. A
server may close the client's socket at any time; **111 Disconnect
Message** (`SOURCE mobius:transaction.go` names it; the handler was not
read) and a **104 Server Message** carrying a ban notice precede a
server-initiated close.

## 5. The user list

### 5.1 300 Get User Name List, and the user entry

`SOURCE mobius:handlers_session.go, user.go`. Request: no fields. Reply:
one **300 User Name With Info** field per connected user, in the server's
order, each holding:

```
+0  user_id   2
+2  icon_id   2
+4  flags     2   §5.1a
+6  name_len  2
+8  name      name_len
```

**User flags** (a u16 bitmap, bit `i` = `1 << i` of the word — *not* the
§2.4 convention):

| bit | meaning |
|---|---|
| 0 | away |
| 1 | admin (the account may disconnect users; the client shows the name in red) |
| 2 | refuses private messages |
| 3 | refuses private chat |

The same 2-byte layout of flags is what a 301 carries in field 112.

`CONFIRMED (private capture: hotline/first-login.txt)` for one entry: `00 01 | 00 91
| 00 02 | 00 03 | 6b 64 78` — id 1, the icon 145 the 121 sent, flags
`0002` = *admin* for the `admin` account (whose 354 has bit 22), and
`kdx`. `CONFIRMED (private capture: hotline/pair-b.txt)` for two: a 300 reply of
`param_count` 2, `01 2c 00 0b` + 11 bytes (id 7, icon 145, flags `0002`,
`kdx`) then `01 2c 00 1a` + 26 bytes (id 8, icon 128, flags `0000`, the
18-byte name) — the second entry begins exactly where the first's
`name_len` says it ends. Ids were 7 and 8 for the seventh and eighth
connections the server had accepted: **a user id is a per-connection
counter**, and a reconnecting user gets a new one.

A **user id** is a u16 the server assigns per connection; it is the address
for private messages (§7), invitations (§8) and admin actions, and is not
stable across reconnects.

### 5.1a Away is the server's flag, not the client's

`SOURCE mobius:server.go keepaliveHandler, client_conn.go`. No transaction
sets *away*. The server counts each connection's idle seconds in ten-second
ticks, and past **300 s** sets bit 0 and pushes a **301** for that user to
everyone (103, 112, 102, 104); the next transaction from that user — **any
but a 500 Keep Alive**, which is exempt so that a client keeping its
connection alive still goes away — clears the bit and pushes another 301.
So a client shows the flag it is told (the vendor client "turns the user
grey") and never sends one.

`CONFIRMED (private capture: hotline/idle-a.txt), idle-b.txt` (2026-08-29,
`hotline-net`'s `idle` example): a second session that sent a 500 every
sixty seconds and nothing else was announced away by a 301 (103, 112 =
`00 01`, 102, 104 — **112 before 102**, another order again) at 303 s; a
500 from it 15 s later produced nothing; a 105 produced a 301 with 112 =
`00 00` at once. `GUESS` that the vendor server's threshold is the same
300 s; Mobius's is a constant, not a setting.

### 5.2 301 Notify Change User and 302 Notify Delete User

`SOURCE mobius:handlers_session.go, server.go, client_conn.go`. Pushed to
every *other* client.

**301** — a user arrived **or changed** (name, icon, flags; a 304 Set Client
User Info by that user, or the server flipping *away*). Fields: **103 User
ID**, **102 User Name**, **104 User Icon ID**, **112 User Flags**. A client
upserts by id: an unknown id is a new user, a known one is an update.
`GUESS`: a client cannot tell "joined" from "renamed" by the transaction
alone; it compares against its own list. Experiment: capture a rename
(304) and a join and confirm the pushes are identical in shape.

**302** — a user left. Field: **103 User ID**.

`CONFIRMED (private capture: hotline/pair-a.txt)`: the first session, logged in and
idle, received a 301 when the second logged in — fields **in the order
102, 103, 104, 112** (`"kdx-second-session"`, `00 08`, `00 80`, `00 00`),
which is not the order the 121 sent them in, so a reader must look up by
id and not by position — and, when the second closed its socket with no
transaction, a 302 with the one field 103 = `00 08`, the id the 301 and
the 300 entry carried. A client that does nothing at all still hears
both.

### 5.3 303 Get Client Info Text

`SOURCE mobius:handlers_session.go`. Request: 103 User ID. Reply: **102
User Name**, **101 Data** = a free-text description the server composes
(login, address, uptime, transfers). Requires access bit 24.

### 5.4 304 Set Client User Info

`SOURCE mobius:handlers_session.go`. Request: **102 User Name** (honoured
only with bit 26), **104 User Icon ID**, **113 Options** + **215** as in the
121. **No reply**; the server pushes a 301 to everyone *including the
sender*.

## 6. Public chat

### 6.1 105 Chat Send and 106 Chat Message

`SOURCE mobius:handlers_chat.go`. Request: **101 Data** = the text; **109
Chat Options** = u16, `1` for an emote (the "/me" form), absent or `0`
otherwise; **114 Chat ID** absent for the public chat (Frogblast sends
`00 00 00 00`, which the server treats as absent). **No reply.** Requires
bit 10; a refusal is an error reply.

The server **formats the line** and pushes a **106** to every client with
bit 9, the sender included: field **101 Data** =

```
"\r" + name right-aligned in 13 columns, truncated to 13 + ":  " + text
"\r*** " + name + " " + text                       (emote)
```

— i.e. `fmt "\r%13.13s:  %s"`. `CONFIRMED (private capture: hotline/first-login.txt)`
for the plain form with a short name: a 105 of one field 101 =
`"hello from kdx"` came back as a 106 of one field 101 = `0d` + ten
spaces + `kdx:  hello from kdx` — 31 bytes, the name padded to 13 on the
left. `CONFIRMED (private capture: hotline/pair-a.txt), pair-b.txt` for the other two
cases: the 18-byte name `kdx-second-session` came back as
`"\rkdx-second-se:  hello from the second session"` — **cut to its first
13 bytes**, no padding — and a 105 with **109 = `00 01`** (two bytes) came
back as `"\r*** kdx-second-session waves"`, the emote form, with the
**full** name: the 13-column rule is the plain form's only. Both 106s
went to a session other than the sender's. A client displays the 106's
text as it is;
it does *not* compose "name: text" itself, and a leading `\r` is a line
break, not a stray control character. Mobius caps the formatted line at
**8192 bytes**.

A 106 in a private chat (§8) carries **114 Chat ID** as well; the public
chat's 106 has none.

### 6.2 104 Server Message

`SOURCE mobius:handlers_session.go, handlers_chat.go`. A push with **101
Data**, used for three things told apart by its other fields:

- **a broadcast** (from a 355): 101 Data, **109 Chat Options** = `00` (one
  byte). No 103.
- **a private message** (§7): 101 Data, 102 User Name, 103 User ID of the
  sender, 113 Options = `00 01`.
- **a refusal or auto-reply** (§7): as a private message with 113 = `00 02`
  (refused) or `00 01` (auto-reply, from the target's stored text).
- **a ban notice** before a disconnect: 101 Data, 109 = `00 00`.

## 7. Private messages

`SOURCE mobius:handlers_chat.go`. **108 Send Instant Message**: **103 User
ID** of the target, **101 Data** = the text, optionally **214 Quoting
Message** = the message being replied to. Requires bit 40. Reply: empty.

The target receives a **104 Server Message** with 101 Data, **102 User
Name** and **103 User ID** of the sender, **113 Options** = `00 01`, and 214
echoed if it was sent. If the target refuses private messages (§5.1 bit 2)
the *sender* gets a 104 instead with 113 = `00 02` and a text of the form
"`<name> does not accept private messages.`"; if the target has an
automatic response, the sender gets it as a 104 with 113 = `00 01`. A
message to an id no longer connected gets nothing back at all.

## 8. Private chats

`SOURCE mobius:handlers_chat.go, chat.go`. A private chat is created by
inviting someone; it has a **4-byte chat id** (random, server-assigned), a
subject, and members.

| transaction | request fields | what happens |
|---|---|---|
| **112 Invite New Chat** → | 103 User ID (the invitee) | creates the chat with the caller as its member; pushes **113 Invite To Chat** (114 Chat ID, 102, 103 of the inviter) to the invitee; replies with 114 Chat ID, 102, 103, 104, 112 of the caller. Requires bit 11. |
| **113 Invite To Chat** → | 103, 114 | invite another into an existing chat; same push and reply. |
| **114 Reject Chat Invite** → | 114 | the members get a 106 in that chat: "`<name> declined invitation to chat`". No reply. |
| **115 Join Chat** → | 114 | members get a **117 Notify Chat Change User** (114, 102, 103, 104, 112); the reply carries **115 Chat Subject** and one **300** per member (§5.1 layout). |
| **116 Leave Chat** → | 114 | members get a **118 Notify Chat Delete User** (114, 103). No reply. |
| **120 Set Chat Subject** → | 114, 115 | members get a **119 Notify Chat Subject** (114, 115). No reply. |
| **105 Chat Send** → | 114 present | the 106 goes to the chat's members with 114 set. |

If the invitee refuses private chat (§5.1 bit 3), the inviter gets a 104
with 113 = `00 02` instead of the invitee getting a 113.

`CONFIRMED (private capture: hotline/privchat-a.txt), privchat-b.txt` (2026-08-29,
`hotline-net`'s `privchat` example: A as `admin` invites B as `guest`, B
joins, speaks, sets the subject, leaves), every row above that the run
exercises: the **112 reply** is 114 (four random bytes, `8e a1 59 b7`),
102, 103 = A's own id, 104, 112 — so the 112 reply is also how a client
learns its own user id; the **113** to B is 114, 102 = A's name, 103 = A's
id; the **115 reply** is 115 = an empty subject (a field of size 0, not
absent) and one 300 per member, A and B, in §5.1's layout; the **117** to
A is 114, 102, 103 = B, 104, 112; a 105 from B with 114 came to A as a
**106 with 114** and the same `\r%13.13s:  %s` formatting as the public
chat; a 120 from B produced a **119** (114, 115) to A **and to B** — the
setter hears it too, like KDX's 210; and B's 116 produced a **118** (114,
103 = B) to A. Not exercised: 114 Reject Chat Invite, and a 113 into an
existing chat. `GUESS`: B also receives its own 106 in the room (it did,
arriving after the 119 in B's stream) — the room's members include the
speaker, as for the public chat.

## 9. Files

`SOURCE mobius:file_path.go, file_name_with_info.go, files.go,
handlers_files.go, handlers_transfers.go, file_transfer.go, transfer.go,
flattened_file_object.go, file_resume_data.go, time.go`.

### 9.1 A path (field 202)

```
+0  count      2
then, count times:
+0  00 00      2   reserved
+2  len        1   ← ONE byte, unlike the news path's two (§10)
+3  name       len
```

The root is **no 202 at all** (Mobius treats an absent field and a
zero-count one alike). Names are bytes; Mobius decodes them with a
configured legacy encoding (Mac Roman by default) — see §2.2. A component
of `..` is collapsed by the server (`path.Join("/", …)`), so a path cannot
climb out of the share; a client need not try.

### 9.2 A listing: 200 Get File Name List

Request: **202** = the folder, or nothing for the root. Reply: one **200
File Name With Info** per entry, in the server's (filesystem's) order:

```
+0   type      4   e.g. "TEXT", "JPEG", "fldr" for a folder
+4   creator   4   e.g. "ttxt"; four zero bytes on a folder
+8   size      4   a file: data fork + resource fork, in bytes
                   a folder: how many entries it has
+12  reserved  4
+16  script    2   the name's script code; 0
+18  name_len  2
+20  name      name_len
```

A folder is **type `fldr`**; size is then a count, not bytes. Mobius
derives a file's type and creator from its extension (`.txt` → `TEXT`/
`ttxt`, `.jpg` → `JPEG`/`ogle`, `.zip` → `ZIP `/`SITx`, …, default
`TEXT`/`TTXT`), unless an information fork is stored beside the file. A
folder whose name contains *drop box* is listed only with access bit 30;
files over 4 GiB are omitted (the size is 32 bits); a partial upload
(`name.incomplete`) is listed under its final name.

### 9.3 206 Get File Info

Request: **201** name, **202** path (optional). Reply: 201 name, **205**
type string and **206** creator string ("Text File", "Folder" for the few
with friendly names, else the four letters), **213** the 4-byte type,
**208** created and **209** modified (§9.3a), **210** comment when there
is one, **207** size (files only; a folder gets no 207).

**207 Set File Info** (201, 202, **211** new name and/or **210** comment;
bits 3/7 to rename, 28/29 to comment; empty reply), **204 Delete File**
(201, 202; bits 0/6), **205 New Folder** (201, 202 optional; bit 5; an
existing name is an error reply naming it), **208 Move File** (201, 202,
**212** new path; bits 4/8), **209 Make File Alias** (201, 202, 212; bit
31; Mobius makes a symlink).

### 9.3a A date

Eight bytes: **year** u16, **milliseconds** u16 (always 0), **seconds**
u32 **since 1904-01-01 00:00 local time** — the classic Mac epoch, and the
Hotline server's own encoding; the year field is redundant with it.
(`SOURCE mobius:time.go`, which notes that some clients ignore the year
and read the seconds as a Mac timestamp.) Threaded news (§10) uses the
same eight bytes differently: seconds **since January 1 of the year in
the year field**. A client converting to Unix time adds −2,082,844,800 s
for the Mac epoch, in the *server's* local zone, which the wire does not
carry.

### 9.4 Download: 202, then HTXF on port + 1

On the transaction connection, **202 Download File**: **201** name,
**202** path (optional), **203** resume data (§9.6) to continue a partial
file, **204** = 2 for a *preview* (text and picture types: the server then
sends the data fork alone, with no container). Needs bit 2. Reply:

| field | |
|---|---|
| 107 Ref Num | 4 random bytes naming this transfer; the ticket for the second connection |
| 116 Waiting Count | queue position; Mobius always `00 00`. A server that limits transfers still hands out the ticket and takes the second connection, and writes nothing on it until the turn comes — so a client must not time the first byte out at its read timeout (`GUESS`, from the field's existence and the classic clients' "queued" state; this client waits up to 30 minutes, cancellable) |
| 108 Transfer Size | bytes the second connection will carry (§9.5's container + data + resource), or the data fork alone for a preview |
| 207 File Size | the data fork's bytes |

Then the client opens **a second TCP connection to the transaction port
+ 1** and writes **16 bytes**:

```
+0  "HTXF"      4   0x48545846
+4  reference   4   the 107
+8  data_size   4   Mobius ignores it; this client sends the 108
+12 reserved    4   0
```

and reads what the server writes: the **flattened file object** (§9.5),
then the data fork's bytes, then — unless resuming — a **MACR fork header**
(§9.5's 16-byte fork header, size possibly 0) and the resource fork's
bytes if any. `SOURCE mobius:file_transfer.go DownloadHandler`: **the 108
does not count the trailing MACR header** when the file has no resource
fork (`TransferSize` sums the container as serialised, the data fork and
the resource bytes), so a client that stops at the 108 leaves 16 bytes
unread and a client that reads to EOF gets 16 more than promised; either
is harmless. This client reads by structure — header, INFO fork, DATA
fork by its own size, MACR by its own size when the header says there is
a third fork — and ignores anything after. The server closes its side
after a 3 s grace (a workaround Mobius keeps for Windows clients that
must close first); the client closes when it has what it came for.

**The second connection counts against §12's per-address limit** —
`GUESS` until item 7 (§13); the transaction listener and the transfer
listener are separate `net.Listener`s in Mobius but the limiter is keyed
on the address in `serve`, which both go through.

### 9.5 The flattened file object (FILP)

What a file *is* on the wire: a Mac-style container with two or three
forks. Every number big-endian.

```
FlatFileHeader                24 bytes
+0   "FILP"       4
+4   version      2   1
+6   reserved     16  zeros
+22  fork_count   2   2, or 3 with a resource fork

then fork_count forks, each:
  fork header                 16 bytes
  +0   type         4   "INFO", "DATA", "MACR"
  +4   compression  4   0
  +8   reserved     4   0
  +12  size         4   the fork's bytes, following
  then `size` bytes

The INFO fork's bytes:           72 + name + 2 + comment
+0   platform          4   "AMAC" (Mac) or "MWIN" (Windows)
+4   type              4   as §9.2
+8   creator           4
+12  flags             4
+16  platform_flags    4   Mobius sends 00 00 01 00
+20  reserved          32
+52  created           8   §9.3a
+60  modified          8
+68  name_script       2
+70  name_len          2
+72  name              name_len
+..  comment_len       2   may be absent altogether on an old writer
+..  comment           comment_len
```

The INFO fork's header `size` is `74 + name_len + comment_len`
(`SOURCE mobius:flattened_file_object.go DataSize`). In a download the
DATA fork's header is followed by the data itself, streamed; in an upload
the client writes the same sequence. Mobius sets `fork_count` = 3 only
when it holds an information fork for the file (a `.info_<name>` beside
it) and still writes a MACR header after the data either way (§9.4).

### 9.6 Upload: 203, then HTXF the other way

**203 Upload File**: **201** name, **202** destination folder, **108** the
transfer size (the container and the data), **204** = 2 to resume a
partial upload. Needs bit 1, and — without bit 25 *upload anywhere* — a
destination folder whose name contains *upload* or *drop box*; a name
already present is an error reply naming it. Reply: **107**, and on a
resume **203 File Resume Data** saying how much the server already has.

Then the client connects to port + 1, writes the HTXF header (reference,
`data_size` = the 108), and writes a flattened file object (§9.5): the
header with `fork_count` 2 (3 with a resource fork), the INFO fork, the
DATA fork header and the data, and the MACR header and bytes if there
are any. The server writes to `name.incomplete` and renames on
completion; Mobius keeps the information and resource forks as
`.info_<name>` / `.rsrc_<name>` beside the file.

**Resume data (203, "RFLT")**: `"RFLT"`, version u16 = 1, 34 reserved
bytes, fork_count u16, then per fork 16 bytes: type (4, `DATA`), **offset**
u32 (bytes already transferred), 8 reserved. A download resumed with one
gets the data fork from that offset and no MACR header.

**A resumed download, on the transfer connection** (`SOURCE
mobius:file_transfer.go DownloadHandler`, `flattened_file_object.go
TransferSize`; `GUESS` on the wire until §13 item 7's resume): the
container comes **whole** — its DATA fork header says the *full* fork
size — and then only the bytes past the offset; no MACR header follows,
though the resource fork's bytes do if there are any. The 108 in the
ticket is container + data + resource − offset. So a resuming client
reads `data_size − offset` bytes, not `data_size`, and cannot use the 108
to find the end. This client appends them to its `.part`, which must
hold exactly `offset` bytes when the 202 is sent.

### 9.7 Folders: 210 Download Folder, 213 Upload Folder

Negotiated like a file (201, 202; reply 107, 108 total bytes, **220
Folder Item Count**, 116), then a **conversation** on the second
connection rather than a stream: per item the server sends a file header
(`size` u16, `type` u16 = 1 for a folder, then a §9.1 path) and the client
answers two bytes — `00 01` send it, `00 02` resume (then a u16 length and
RFLT bytes), `00 03` skip — after which a file comes as a u32 size, a
flattened file object and its data, and the client answers `00 03` for
the next item. An upload folder is the mirror.

In detail, **a folder download** after the HTXF header: the client
writes one two-byte action first (Mobius reads it and ignores it); then
per item the server writes `size u16` (2 + the path's bytes), `type u16`
(1 for a folder), and a §9.1 path relative to the folder, and reads the
client's action — `00 01` send, `00 02` resume (then a `u16` length and
an RFLT), `00 03` skip; a folder is announced and passed over whatever
the action; a file then comes as a `u32` of its whole size (container
and data and resource fork), the flattened file object, the data, and a
MACR header and fork only when the container says three forks; and the
client writes `00 03`. **A folder upload**: the server writes `00 03`
first; per item the client writes `data_size u16` (the bytes after it),
`is_folder u16`, `count u16`, and the components as `00 00 · len(u8) ·
name` — §9.1's shape with its count moved in front; for a folder the
server makes it and writes `00 03`; for a file the server writes `00 01`
send, `00 02` resume (then `u16` length and RFLT), or `00 03` for a file
it already has, and for a send the client writes the `u32` whole size,
the container and the data, and reads `00 03`.

`CONFIRMED (private capture: hotline/folder.txt)` (2026-08-29, `hotline-net`'s
`folder` example): a 213 for two files and a subfolder with one file
(108 = 77, 220 = 4, 204 = 1) answered with a 107 alone; the server's
opening `00 03`; each file taken with `00 01` and followed by `00 03`,
the folder answered `00 03`; the folder then listed as `fldr` with 3
entries and, by path, its two files and the subfolder of 1; a 210
answered with 107, **108 = 77 (the files' bytes, not the containers')**,
220 = 4, 116; the items announced files-then-folder-then-its-file in the
server's walk order, each file's `u32` = container + data (148 for 11
bytes); every byte back equal; a 204 on the folder. A resume and a
three-fork file are not exercised.

### 9.7a What the first run confirmed

`CONFIRMED (private capture: hotline/files.txt), files-up.txt, files-down.txt`
(2026-08-29, `hotline-net`'s `files` example, as `admin`, a 79-byte text
file named `kdx probe.txt`): a **200** entry of `TEXT`, `ttxt`, size 79,
script 0, the name with its space (§9.2); a **205** answered with an empty
reply and the folder then listed as `fldr`, four zero creator bytes, size
0, and empty when listed by a **202** path (§9.1, §9.2); a **203** whose
reply was a **107 alone** — no 108, no 116 — and the container and data
written after an HTXF header were stored under the final name (§9.6); a
**206** reply of 201, 205 = `"Text File"`, 206 = `"ttxt"` (the raw code
when there is no friendly name), 213, 208 = 209 = `07 ea 00 00 e6 b8 31
1f` — year 2026 and Mac-epoch seconds that decode to the upload's minute
(§9.3a) — and 207 = 79; a **202** reply of 107, 116 = 0, **108 = 222** —
exactly the 24 + 16 + 80 + 16 + 79 this client had declared for the
upload — and 207 = 79 (§9.4); the download's bytes a FILP with two forks,
an INFO fork naming the file, a DATA fork of 79 bytes equal to what went
up, and then **the 16-byte MACR header with size 0, past the 108**: 238
bytes in all against a 108 of 222 (§9.4, §9.5); and a **204** on the
folder answered with an empty reply. Not yet varied: a resource fork, a
comment, a resume, a preview, a path deeper than one folder.

### 9.8 The banner: 212 Download Banner

Reply 107 and 108; the second connection then carries the banner's bytes
alone, no container; the type came in the 122 (§4.4).

## 10. News

`SOURCE mobius:news.go, handlers_news.go, message_board.go, time.go`.
Two systems, both kept by every 1.5+ server.

### 10.1 The message board (flat news)

The old one: a single text. **101 Get Messages** (no fields; bit 20)
answers with **101 Data** = the whole board. **103 Old Post News** (101
Data = the text; bit 21) appends a post the server formats — Mobius:
`"From <name> (<date>):\r\r<text>\r\r_______\r\r"`, `\n` rewritten to
`\r` — and pushes the formatted post to everyone as **102 New Message**
(101 Data). The board is newest-first because the server writes new
posts at the front (Mobius: `MessageBoard.Write` prepends).

### 10.2 The news path (field 325)

```
+0  count      2
then, count times:
+0  00 00      2   reserved
+2  len        2   ← TWO bytes, unlike the file path's one (§9.1)
+4  name       len
```

The root is an absent 325 or a count of 0. A path names a bundle, a
category, or a category's parents.

### 10.3 The tree: 370 Get News Category Name List

Request: **325** (optional; the root without it). Reply: one **323 News
Category List Data** per item under that path:

```
+0  type       2   2 bundle, 3 category
+2  count      2   items in it: a bundle's children, a category's articles
if type == 3 (a category), 24 more bytes:
+4  guid       16  undocumented, unused
+20 add_sn     4   undocumented
+24 delete_sn  4   undocumented
then:
+0  name_len   1
+1  name       name_len
```

A **bundle** holds bundles and categories; a **category** holds
articles. A client walking the tree asks a 370 per bundle. **382 New
News Category** (322 name, 325 the parent path; bit 34) and **381 New
News Folder** (bundle: **201** name — the file-name field — and 325; bit
36) make one; **380 Delete News Item** (325 naming it; bits 35/37)
removes one, articles and all.

### 10.4 A category's articles: 371 Get News Article Name List

Request: **325** naming the category. Reply: one **321 News Article List
Data**, or none for an empty category:

```
+0  id             4   the category's; 0 from Mobius
+4  count          4
+8  name_len       1
+9  name           name_len   empty from Mobius
+.. desc_len       1
+.. description    desc_len   empty from Mobius
then, count times, an article entry:
+0  article_id     4
+4  date           8   §10.6
+12 parent_id      4   0 for a top-level article
+16 flags          4
+20 flavor_count   2   1
+22 title_len      1
+23 title
+.. poster_len     1
+.. poster
then, flavor_count times:
+0  flavor_len     1
+1  flavor         "text/plain"
+.. article_size   2   the body's bytes
```

Entries are in ascending article id (Mobius sorts them so), which is
the order clients thread them in. Titles and posters are `u8`-length
strings; a title over 255 bytes cannot be listed.

### 10.5 One article: 400 Get News Article Data, and posting

**400**: **325** the category, **326** the article id, **327** flavor
(`text/plain`). Reply: **328** title, **329** poster, **330** date, **331**
previous and **332** next article id, **335** parent and **336** first
child (each 4 bytes, 0 for none), **327** `text/plain`, **333** the body.
An unknown id gets an empty reply. Bit 20.

**410 Post News Article**: **325** the category, **326** the parent article
id (0 for a new thread), **328** title, **327** `text/plain`, **333** the
body, optional **334** flags. Bit 21. The poster is the session's display
name and the date the server's clock; the reply is empty and **nothing is
pushed** — a client re-lists to see its own post. **411 Delete News
Article**: 325, 326, optional **337** = `00 01` to take the replies with
it. Bit 33.

### 10.6 A news date

The same eight bytes as §9.3a used differently: **year** u16, `00 00`,
**seconds since January 1 of that year, local time** (`SOURCE
mobius:time.go NewNewsTime`, which says classic clients combine the two
so). A client converting to Unix time takes the year from the first word,
which is why it is not redundant here.

### 10.6a What the first run confirmed

`CONFIRMED (private capture: hotline/news.txt)` (2026-08-29, `hotline-net`'s `news`
example, as `admin`): a fresh Mobius has **no categories** — the root 370
answers with no 323 at all; a **382** at the root and a **381** at the root
each got an empty reply and the next root 370 listed them as `00 03` +
24 zero bytes + name and `00 02` + name (§10.3, byte for byte); a 371 on
an empty category answered with a **321 of ten bytes** — id 0, count 0,
empty name and description; a **410** with 326 = 0 got an empty reply and
**no push**; the 371 then carried one entry — id 1, a date of year
`07 ea` and `01 3c d3 31` seconds into it (August 29th, the server's
clock), parent 0, flags 0, one flavor `text/plain` sized as the body,
title and poster as `u8` strings (§10.4); the **400** answered 328, 329,
330, 331 = 332 = 335 = 336 = 0, 327, 333 with the body's `\r` intact
(§10.5); a second 410 with 326 = 1 listed as id 2, parent 1, and the
parent's 400 then said 336 = 2; two **411**s and two **380**s each got an
empty reply; **101** answered one 101 Data of the board; **103** got an
empty reply and a **102** push of the server-formatted post,
`"From kdx-news (Aug29 07:37):\r\rboard post from kdx\r\r_____…\r"`
(§10.1).

**A Mobius fault, not a protocol fact:** a 382 with a 325 naming a
just-made bundle was **never answered** — no reply, no error — and the
bundle stayed empty. A client waiting on that reply waits forever; this
client's worker times a walk's step out like any other reply. Nested
categories are therefore unexercised on the wire.

### 10.7 What a KDX-shaped client makes of it

The News window has flat groups of flat posts. A Hotline **category** is a
group; a bundle is a prefix on the names of the categories inside it
(`Bundle / Category`), found by walking 370s; the tree's own ids do not
exist on the wire, so a client numbers the categories it found. A group's
board is a 371 and then a 400 per article for the bodies, which is the
price of a window that shows posts rather than titles; a post is a 410
and a re-list. Threading is kept as the parent id on each post.

The flat board (§10.1) is the tree's **first group**, "Message Board":
its 101 text is cut on the server's rule of underscores into posts, each
`From <name> (<date>):` line giving the poster and a year-less date
(the year is taken from the clock, or the year before when that would be
in the future), the first line of the text standing as the title. The
posts are numbered oldest-first from 1, which is the order the window
sorts by; a post to the group is a 103, and a 102 push re-reads the
board. Nothing on the board can be deleted, and the client says so.

## 11. Trackers

`SOURCE mobius:tracker.go`, and the mierau/hotline wiki's "Hotline Tracker
Protocol". A tracker is a directory: servers register with it over UDP,
clients ask it over TCP. **Port 5498/tcp** for the listing, **5499/udp**
for registrations. Everything big-endian; strings are `u8`-length bytes.

### 11.1 The listing (a client asks)

The client connects and writes **6 bytes**: `"HTRK"` and a version u16 —
1, or 2 with a login and password following as two `u8`-length strings
(a tracker that wants them). The tracker answers with **6 bytes** back —
`"HTRK"` and its version — and then the listing:

```
batch header               8 bytes
+0  message_type   2   1
+2  data_size      2   bytes remaining in this batch
+4  server_count   2   servers in the WHOLE listing
+6  batch_size     2   servers in THIS batch
then batch_size records:
+0  address        4   the server's IPv4
+4  port           2
+6  users          2   as last registered — a snapshot, not a live count
+8  tls_port       2   0 when none; "unused" in the 1.x documents
+10 name_len       1
+11 name
+.. desc_len       1
+.. description
```

A large listing comes in **several batches**, each with its own header,
until `server_count` records have been read (`SOURCE mobius:tracker.go
GetListing`, with the example of 106 servers as 97 + 9). The classic
documents describe the two count words as "the count, repeated"; they are
equal only when the listing fits one batch. A client reads records until
it has `server_count` of them, taking a new header whenever a batch is
exhausted, and then closes; the tracker closes its side too.

### 11.2 Registration (a server tells)

One UDP datagram to 5499, from the server, every few minutes:

```
+0  1              2   magic
+2  port           2   the server's transaction port
+4  users          2
+6  tls_port       2
+8  pass_id        4   random, per server run; the tracker keys on it
+12 name_len       1
+13 name
+.. desc_len       1
+.. description
+.. password_len   1   the tracker's password, if it wants one
+.. password
```

The tracker records the datagram's source address as the server's. A
server that stops registering ages out of the listing.

### 11.3 What this client does with it

The client's tracker browser has groups and the servers in one group,
which is KDX's shape (§7.9a of `protocol.md`). A Hotline tracker's flat
listing is shown as **one group** named for the tracker, and every server
in it, with the user count as a snapshot and no "online since" — the
listing carries no time.

## 11a. Accounts and administration — *later*

348–355 (list, create, get, set, delete accounts; 110 Disconnect User with
113 Options `00 01` temporary ban / `00 02` permanent; 355 Broadcast).

## 12. Limits and behaviour a client should assume

- A field's data is at most 65535 bytes (§3.3); a transaction's at most
  2³²−21, but nothing here needs more than a few kilobytes except the
  agreement and a news article.
- A chat line is truncated to 8192 bytes *after* formatting (§6.1).
- A user name is shown in 13 columns in chat (§6.1); Mobius does not
  limit its stored length.
- Send a 500 every 300 s (§4.5).
- Every push in §3.4's ← rows can arrive at any moment after the handshake,
  interleaved with replies; a reader must not assume "the next transaction
  is my reply".
- Ids: the client's request ids are its own; a reply echoes one; a push has
  one the client ignores.
- **A server may admit one connection per address every two seconds.**
  `SOURCE mobius:server.go`: `perIPRateLimit = 0.5` connections/s with a
  burst of 1, per IP; a connection over the limit is **closed before the
  handshake reply**, so the client sees EOF where the eight bytes should
  be — not an error code. `CONFIRMED` 2026-08-29 without a capture (there
  are no bytes to keep): a second connection 0–1 s after a first was
  closed at the handshake, whether or not the first was still open;
  connections 5, 10 and 20 s after the previous one were accepted. A
  client that reconnects on its own backs off at least two seconds, and a
  client that opens a *second* connection — the transfer connection to
  5501 is a different listener and may or may not share the limiter
  (`GUESS`; the download milestone will tell) — should expect the same.
- Mobius can also serve the same protocol **over TLS** on a separate
  listener (`SOURCE mobius:server.go`, `tls.NewListener`); the protocol
  inside is unchanged. Not used here yet, but it is the answer to the
  "2004 cipher" caveat that KDX has no equivalent of.

## 13. What the first milestone confirms, and how

Against Mobius in Docker (§0), with the capture kept. The first run
(`private capture: hotline/first-login.txt`, `hotline-net`'s `users` example, one
session as `admin`, 2026-08-29) confirmed the framing, the 107 and its
reply, the 354 and the no-agreement 109, the 121 and its empty reply, a
one-entry 300, and a plain short-named chat line; the entries above say
so where they stand. The second run (`private capture: hotline/pair-a.txt` and
`pair-b.txt`, the `pair` example, 2026-08-29: `admin` and then a
long-named `guest`, three seconds apart for §12's limit) confirmed the
rest, all six checks passing; each entry above cites the trace. **The
first milestone is complete.** What it set out to confirm:

1. Handshake bytes both ways (§3.1). Vary: nothing to vary; one capture.
   The first trace was armed after the handshake and does not show it;
   the `pair` traces begin with it. *Done.*
2. A 107 in the 1.5+ flow and its reply's three fields (§4.2); the 354 and
   109 that follow (§4.3); a 121 and its empty reply (§4.4). Vary: log in
   as `admin` and as `guest` — the 354 bitmaps differ, and `admin`'s 109
   is the text while an account with bit 27 gets 152 = 1. *Done, both.*
3. A 300 reply with two users, from two concurrent logins, decoding two
   entries (§5.1). Vary: **two** sessions, so an entry boundary is crossed.
   *Done.*
4. A 301 for the second login seen by the first, and a 302 when it leaves
   (§5.2). *Done.*
5. A 105 and the 106 it becomes, plain and emote (§6.1). Vary: a name
   longer than 13 bytes, to see the truncation. *Done, both.*

6. The away flag (§5.1a): a second session that sends nothing but a 500
   goes away after 300 s, as a 301 with bit 0 set seen by the first; a
   500 from it clears nothing; a 105 clears it, as a 301 with bit 0 clear.
   Vary: the keep-alive, so that its exemption is seen and not assumed.
   `hotline-net`'s `idle` example; six minutes. *Done.*
7. Files (§9): a listing with a folder and a file in it (§9.2); a 203
   upload of a small file to the root as `admin` and the HTXF/FILP bytes
   the client wrote; a 200 listing that now shows it with the right size
   and type; a 206 on it; a 202 download and the bytes read back — equal
   to what went up; the trailing MACR header (§9.4). Vary: a file with a
   comment or resource fork is not available; a name with a space is.
   `hotline-net`'s `files` example. *Done* (§9.7a).

Found on the way and not on the list: the per-address connection limit
(§12), the 122 banner push and its use of field 152 (§4.4), the 301's
field order (§5.2), and that user ids are a connection counter (§5.1).
