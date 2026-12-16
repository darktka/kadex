# The Rust port

A port of the Python reference implementation to Rust, for the reason the
project exists in the first place: KDX was a thing you downloaded and ran, and
a single binary with no runtime is that. Decided in `docs/IDEAS.md` §8;
started 2026-08-21.

> The Python reference under `impl/`, the capture corpus under `captures/` and
> the analysis tree are this project's private working material and are **not
> in this repository**; citations of them below name files there, not here.
> What is here is the Rust workspace, the specification (`protocol.md`) and
> the prose in `docs/`.

## Where it is

```
rust/
  kdx-proto/   cipher, key schedule, framing        <- done
  kdx-net/     handshake, connections, messages     <- done (client path)
  kdx-cli/     a scriptable client                  <- done
  kdx-server/  the daemon                           <- done, and it remembers
  kdx-irc/     the IRC bridge                       <- the relay; the gateway next
  kdx-ui/      the widget toolkit, a port of kdxui  <- done
  kdx-gui/     the client itself, a port of kdx_gui.py  <- chat, files, news
```

`kdx-ui` is the toolkit and knows nothing about KDX: a `ListView` does not know
it is showing users, a `Window` does not know it belongs to a server. The client
- login, sidebar, chat, news, files, transfers, accounts, settings - is
`impl/kdx_gui.py` and **is** `kdx-gui`. The two names are deliberately different
so neither can quietly absorb the other, and the dependency runs one way only.

`kdx-gui` is most of the client and not yet all of it. Live: **connect, the
address book and the server browser (below), the session on a worker thread, one top-level window per KDX
window, the user list and the public chat both ways, the chat rooms with their
list and topics, private messages, the file browser with uploads, with
downloads that are byte-exact by md5, and with **New Folder, Rename, Move, Make
Alias, Delete and Search** (below), the transfer list, the news board with
posting, newsgroup administration (below), the administration windows -
Accounts, Folder Access, Server Settings, the two monitors, Change Password,
Empty Trash, Broadcast - user icons, **the community's `.hap` appearances**
(below), the sidebar and its menus, markdown for chat lines, **asking the
router to forward the DCC port** and **Launch (420)** (both below), the
settings file and the conversation logs.**

What is left is a list rather than a paragraph, and it is in the binary rather
than in a comment: `menu::DEFERRED` is **one** command, carrying the seam a later
slice hangs it off, and it appears in its own menu **greyed under its own label**
rather than being absent - because a menu that omits a command cannot be told
from a server that refused it.

**One is left**, and it is no longer waiting for code. Voice is built - wire,
window, microphone and **mesh** (below): clients can call each other, hear each
other, and hold a conference of several at once. `Voice Conference With This
Room` is that same mesh driven from a chat room, and what it needs is a capture
of **222/223**, the message a server would hand out the room's addresses with
and which nobody has recorded. Everything else that was ever in that table is
live.

More than one server at a time, which the Python defers, because per-server
state and per-server windows make it nearly free - and because it deletes a
whole class of bug. `kdx_gui.py` keys its windows by *role* and shares them
between connections, so an inbound message for a server that is not on screen
goes through a `_NoWindows()` and is silently dropped; here, state is updated
for every event from every server whether or not a window exists, and widgets
are written only from state. `kdx-gui/src/state.rs` says so at the top and
`tests/headless_client.rs` has the test that proves it.

    cargo run -p kdx-gui                         # opens the connect window
    cargo run -p kdx-gui -- --connect HOST[:PORT] --login L --password P
    cargo run -p kdx-gui -- --scale 2 --trace /tmp/frames.txt

**On macOS, build it with `./build-macos-app.sh`** and not with `cargo build` -
see *Building the client on macOS* below for the one thing cargo cannot do.
**On Linux, `./install-linux.sh`** does the same job through the freedesktop
mechanisms instead, and `./install-linux.sh --check` reports what the machine is
missing: voice, the clipboard and Open URL are all helper programs there, where
macOS links a framework. The distribution's audio stack is the rest
of it.

It keeps `~/.kdx`: `settings.conf` (`key = value` lines, not JSON),
`addressbook.tsv` (**passwords in the clear, and `book.rs` says why**), and
`history/<host>_<port>/<room>.log` in `impl/kdxlog.py`'s exact format, so the
two clients can read each other's transcripts. The history is filed under the
ADDRESS and never under the name a server announces: a server can rename itself
at any time and keying on that would lose everything said before the rename.

`kdx-net` logs in to the vendor's own 2004 server: `cargo test -p kdx-net
--test live -- --ignored` does it against a real `KDXServer.lexe`, and the
file says how to start one. What is proven is the **client** path, and `kdx-cli` proves most of it against
the vendor's own server: users, server info, chat both ways, the news board
including a post that survives a round trip, file listings, and **downloads
that are byte-exact by md5** - including a name with spaces, accents and `№`.
So the transfer path (§7.4) is no longer just loopback-tested.

Still unproven: the **voice** link (§9.2) and the **tracker** link (§7.9a) -
`kdx tracker` fails cleanly against a server because a server is not a tracker,
and no tracker has been available to point it at. The DCC *peer* direction is
also unproven, and it is the one place the story-position correction changes
observable behaviour, since a spec-following peer may demand a position our
Python would never have picked.

**The client used to check the accept one byte deep** — a peer holding no key
at all completed our handshake and failed only on the first application frame.
It now verifies the whole thing, and what unblocked that was the vendor
binaries running natively: §8.2 recorded the accept as a proof for a DCC
*peer*, and nothing had confirmed it for a server, so switching the check on
would have been a guess that broke every login. Measured instead, against
three vendor binaries at once — `KDXServer.lexe`'s login, its §7.4 transfer
link, and `KDXTrackerServ.lexe` — and all three carry
`E_k(SHA1(master ⋈ our opener nonces))` in `[0..20]` and the story blob at our
own opener's `field20` in `[20..40]`. protocol.md §4 now says so with the
numbers. The transfer link is the row that matters: its `field20` is `0x332`
and its challenge names some other position entirely, so a client that checked
the accept against the *challenge's* position would pass a login and fail a
download.

## The file writes, client side — the six that were grey

`kdx-gui/src/fileops.rs` is four windows over the five §7.3 writes and §7.9's
search: a **name box** that serves New Folder and Rename, a **destination box**
that serves Move and Make Alias, a **confirmation** in front of Delete, and a
**search window**. Two verbs per form where the protocol has one request: §7.3
gives Move and Create Alias one body, so a port that built two windows for them
would be inventing a difference the protocol does not have.

The browser raises them and never opens them — `files::Action::Context` hands
the shell a folder and a `Hit`, and the shell owns the window set. Six entries
left `menu::DEFERRED`, which is twenty-five commands now; the two that stayed
grey on that menu are the two that are not file writes at all.

**A form remembers a name, never a row.** `files::Hit` already made that
argument for a context menu, which lives for the moment between a second-click
and a pick. A form lives much longer — somebody opens Rename, is interrupted,
and comes back a minute later, by which time a 401 answering somebody else's
Refresh has replaced the whole listing. A row number would then rename whatever
moved into that row. `fileops_window.rs` has that exact test: it replaces the
listing under an open form, reorders it, adds a file at the top, and requires
the 411 to still name the file that was clicked.

**The ack is what re-lists the folder.** §7.3 records no reply for any of the
five, so a client cannot know the work is done until the server says something,
and re-listing at the moment of sending would race the write. §7.10 puts the
answered opcode at `+0x04`, which is what tells one write's ack from another's -
and from the ack of the 100 every session sends at login. That last one is a
real trap and it is tested: it caught `fileops_live`'s own harness first.

**A refusal names both tables and blames neither.** A `1/20` can come from
§7.5's account bitmap or §7.8's folder table and the wire does not say which -
and `captures/rust21` measured that on a stock share the folder table is
usually the one refusing, since no ordinary class holds `delete_items`,
`rename_items` or `move_out` in any stock item. A client that said *"your
account may not do that"* would send somebody to change the wrong setting.

That line goes into `ServerState::fileop_note` and not into the label, which is
the port's own rule - widgets are written only from state - and the first
wiring of it got that wrong in a way worth recording: the browser's status label
is rebuilt from state every redraw, so a line poked straight in survived one
frame and then reverted to *"waiting for the server's 105"*, a true sentence
about something else entirely.

    cargo run -p kdx-gui --example shot_fileops   # captures/rust22/

Eight sheets, and the hard cases rather than the happy ones: the menu with six
commands that used to be grey, each form, and every string at the 255 bytes a
peer can actually send. The long-name sheet was wrong the first time - it
photographed row 1 where the listing sorts case-insensitively and the long name
is row 2 - which is the whole argument for looking at the pictures.

## Server Settings — the strictest fetch-modify-send in the protocol

170 → 171 → edit → 172 → 173. `kdxd` grew the two handlers and the client grew
a three-field form, and the interesting part is what the form does **not** show.

**Settings are written whole.** There is no per-field update message: a 172
carries the entire `%KDXSSTG` blob, which is byte-for-byte the server's own
`KDXServer.stg`. So everything this codec cannot read — the greeting, the allow
and deny lists, the trackers, the history settings — has to survive the round
trip, and a form that composed a fresh blob out of its own three controls would
wipe the rest of that server's configuration.

**It refuses rather than guesses.** A blob with anything after the string area
is refused, because editing the strings moves them and the length words have to
be rewritten — and rewriting them while dropping what follows corrupts that
server's settings silently. Refusing costs a client the ability to edit such a
server; guessing costs the server its configuration. The client says which it
is when it happens.

**The decisive test is that our 172 is the vendor client's 172.**
`captures/settings-rx-171.bin` is what a real server sent and
`settings-172-client.bin` is what the vendor's own client sent back after
pressing Save with nothing changed. Building the second from the first, byte for
byte, says that all five of §6.7a's transformed bytes are in the right place and
that everything else came through untouched — which is a stronger statement than
every other test in that file put together, because the others only say our
transform is self-consistent.

`kdxd` stores what it is given and does **not** rebind: §6.7 measured that a
real server applies a port change after a restart, and this one has no restart —
rebinding a live listener underneath the sessions using it would drop every one
of them to change a number. It says so in its log rather than pretending.

## Accounts, and the privilege with three states

The biggest window left, and `kdxd` served every opcode already — so this is a
codec and a window. The codecs moved into `kdx-net` (`account.rs`) and are
pinned against **eleven committed captures**.

**A privilege has three states, not two.** `+0x00` is the privilege *values* and
`+0x10` is the *override mask*: a bit clear in the mask means **inherit from the
class**. A grid of plain check boxes can only say on-or-off, and collapsing the
two bitmaps is what turns every account a real client creates into one whose
unticked privileges are revoked outright — which is how a Guest-class account
loses chat, and a defect this project has already had once. Each row cycles
`inherit → yes → no`, and what the account actually *gets* is drawn beside it,
resolved against the class it is in.

**A 511 identifies the account by string 4.** The record's own login at `+0x7a`
is the NEW one, so one 511 both edits and renames — the same shape as §7.8's
1105, handled the same way: the login it was loaded under is what goes in the
identifier, never what is in the box.

**A 508 is answered by a pushed 515 and no type-1 at all**, so a client waiting
for an ack waits for ever. The 515 is the acknowledgement and triggers the
re-list.

### Three things the captures corrected

* **A 506 record carries the class id at `+0x28`.** §7.5 recorded it as the
  index, which agrees on every stock server because the twelve classes come back
  in order — §1's recurring failure exactly. `acct-506-fresh.bin` carries 0
  through 11 there.
* **A 513's lengths are at `+0x24`/`+0x25` and its class at `+0x20`.** Read
  wrongly, every row comes back with an empty login and nothing complains,
  because zero is a legal length. That is what the first version did.
* **The vendor pads records with whatever was in its buffer**, not zeros:
  `acct-503-c0.bin` ends `40`, `acct-510-eve.bin` ends `c3 61 bb`. So the tests
  compare the meaningful record and its **length** rather than demanding
  byte-equality, which would be asserting that a port reproduces an artefact.
  Every record type here keeps its fixed header verbatim and writes the known
  fields into a copy, which is also what fetch-modify-send needs.

And one the captures **cannot** settle, recorded rather than assumed: both
committed 510s are accounts whose two bitmaps are entirely zero, so a parser
that read the override mask from the wrong offset — or not at all — passes
against them exactly as a correct one does. §7.5 now carries the experiment that
would settle it.

**Change Password** is beside it. §7.5's 550 carries a **32-byte master key**,
not a password: §4.4 derives it in the client, which is why a running server
never sees one and a compromised one cannot hand anybody a password back.

## The two monitors, and a residue nobody had right

`kdxd` already served both, so this is client work — but the wire layer had no
parser for either, and writing them found two things.

**The 143's two readings agree most of the time.** A superseded one — still live
in `impl/kdx/messages.py::parse_connection_monitor` — uses a 4-byte preamble, a
`0x64` header, lengths at `+0x5c` and padding to 8; the true one is no preamble,
`0x68`, `+0x60` and padding to 4. The two errors *cancel*, `+4` on where a
record starts against `-4` on where its lengths are, so every string comes out
right on most inputs.

`captures/rust8/EVIDENCE.txt` worked out the divergent set as `S mod 8 in
{4,1,2,3}` and it is the **complement**: it derived `u = 100 + S`, leaving the
old reading's own 4-byte preamble out. A true record ends at `0x68 + S` and
`0x68` is a multiple of 8, so the set is `{0, 5, 6, 7}`. That is not a
pedantic correction — `captures/mon-143.bin`'s string totals are 42 and 35, so
`S mod 8` is 2 and 3 and **the vendor's own capture is in the agreeing set**. A
test written to expect it to discriminate fails, which is how this was found.
`kdx-net/tests/monitors.rs` builds the case that does and measures the residues
rather than re-deriving them.

**The 803's lengths and bodies are in opposite orders.** The owner's length is
at `+0x39` and the command's at `+0x3a`, and the bodies are the **command
first**. The parser's own comment said so and the code below it still read them
in the length order — which slices both strings at the right lengths in the
wrong places, and produces nothing malformed: the window showed a process owned
by `"sh /"` running `"mnt/src/docker/tier1_capture.shroot"`, the real command's
tail with the real owner glued on. No length check can catch that. Rendering
`mon-803.bin` and looking at it did.

They also open differently, and both are measured. The connection monitor is a
per-session subscription and a 142 before any 140 answers **`1/3`** — not
`1/20`, which would mean the account lacks the privilege — so a client that
read every type-1 as "denied" would send somebody to change an account setting
over a window they had not opened. The process monitor has no subscription: an
**800** is what the vendor's client sends to open it and is answered with an 803
directly, and 802 is the Refresh.

## The chat trio, and Delete Message

Four commands, all of whose opcodes `kdxd` already served — so this is client
work only. `menu::DEFERRED` is down to sixteen.

**Delete Message (612)** has no confirmation, unlike a newsgroup's 601: a
newsgroup takes every post in it with it, one post is one post, and a box in
front of every delete is the kind of friction that makes a moderator stop
moderating. Its label carries no ellipsis for the same reason.

**Delete Room (201)** does ask. A 221 Chat Deleted goes to the room's *members*
and to nobody else, so a client that was not in it learns nothing from the wire
— the ack is what triggers a re-list.

**Invite To New Chat (200 → 216 → 211)** is two steps and the first one carries
**no payload at all**, so the request says nothing about who it is for. The
person is remembered until the 216 lands, and only one may be in flight: two
200s would leave two 216s and no way to tell which answered which. The 211 is
addressed by the `u32be` at `+0x08` of the 216 — the first word of the chat's
token, and not a chat id from a 215.

### Room Settings, and the two traps in it

218 → 219 → 220, fetch-modify-send: the record that goes out is the record that
came back with the edited fields replaced, which is what keeps the fields nobody
has decoded.

**The flags word at `+0x28` is the trap.** Both the Python and `kdx-net`'s
`build_create_chat` leave it 0, because a room being *made* is neither private
nor a voice room. A **Set** is different: a 220 that rebuilds its record from
the controls zeroes it and silently un-voices a voice room. The form
round-trips it, and there is a test that saves without touching anything and
requires the voice bit to survive.

**Three masks, and they are not the newsgroup's three levels.** `newsgroup.rs`
collapses two masks into `No access / Read only / Read and post` precisely to
make post-without-read unreachable. A room's three — see-and-join, send,
set-topic — are independent, and §7.6 says in as many words that three here is a
real difference and not the same mistake twice. Join-without-send is a lecture
and send-without-topic is every ordinary room on the server; carrying the
newsgroup's control across would have made both unreachable. So the grid is
three check boxes per class and the masks are what they say.

What is deliberately *not* carried: the eight bytes at `+0x20` and the word at
`+0x2c`. `deadbeef` and `cafebabe` went in and zeros came back
(`captures/rust15/c1-ops.txt`), so a field for them would preserve nothing.

## Folder Access — the table that gates the file writes

`kdx-gui/src/folderacl.rs` and four new `kdxd` handlers: 1100 Create, 1101
Delete → 1102, 1103 Get → 1104, 1105 Set, beside the 1106 → 1107 the server
already served. The codecs moved into `kdx-net` (`folder.rs`) because both
sides need them now, and the server's copies are gone rather than duplicated.

**This is what makes the last two slices usable by anybody but the owner.**
Slice 10 gave the browser five writes; slice 11 measured that no ordinary class
holds `delete_items`, `rename_items` or `move_out` in any stock folder item — so
four of the five were refused for everyone but the owner, and nothing could
grant them. `granting_delete_items_through_1105_makes_a_405_work` is the test
that closes it: an account with every §7.5 file bit is refused a delete, an
administrator ticks one box, and the same account's same request then works,
with the file in `.trash` afterwards.

### Two corrections the captures forced

**The item id is at `+0x04` in a 1104**, not `+0x00`. `captures/rust21`'s three
frames carry 0 at `+0x00` and 1, 0 and 2 at `+0x04` — exactly the ids the same
server's 1107 gives `[Default]`, `UL` and `DB`. A 1107 record really does put it
at `+0x00`; two records of one subject with the field in different places is
unusual enough to look like a misreading, which is why §7.8 now states it with
the numbers. Under the old reading every item parsed as id 0, and an 1105
matching on id would have overwritten whichever item happened to be first.

**A 1104 is padded to 4.** Those three frames are 196, 204 and 284 bytes where
`0xb8 + name + description` is 194, 201 and 281. Our builder did not pad, so
every 1104 it sent was two or three bytes short of a real one.

Both survived slice 11 because that slice's capture test only **parsed** the
frames. A reader driven by the length fields cannot notice a trailing
difference, and it reads a field from wherever it is told to. The test
re-encodes and compares now, which is the walk-proves-itself rule applied to a
record instead of a list — and our 1104 is byte-identical to the vendor's for
all three stock items.

### The window

One panel, as `impl/kdx_gui.py::fa_window` is: the items, the account classes,
the fifteen privileges of whichever class is selected, and the name and
description underneath. Unlike the newsgroup grid these fifteen are
**independent** — a drop box is `see_folder` *without* `see_folder_content`, and
that combination is what makes it one — so the grid is fifteen check boxes and
the mask is exactly what they say.

Two things it would be easy to get wrong, and both are tested:

* **A rename identifies the item by the name it was loaded under.** An 1105
  carries a third string at `+0xb1` saying which item it edits, so the record's
  own name can be the *new* one. Sending the Name box as the identifier would
  look for a name that does not exist yet and rename nothing — and would look
  correct in any test that never renames.
* **The boxes are folded back into the record on every change.** They show one
  class's mask, and switching class redraws them; without the write-back,
  ticking class 1's boxes and then glancing at class 2 throws class 1's edits
  away silently.

## kdxd takes uploads — 415, 416, 417, 418

The last thing on the transfer link that said *not implemented*. `files_srv.rs`
answered a 415 with `Ok(())` — a silent close, which a client reads as a failed
transfer — while the download half beside it had been complete since slice 10.
Now it is 415 → 416 → a run of 417 → 418, and `impl/kdxsrv`'s half is the
reference it was written against.

The asymmetries with the download are the whole of the interest.

**The run is a loop, and the download's is not.** §7.4 is `CONFIRMED` both that
one 414 carries a whole file *down* and that the vendor's own client sends many
417 frames for a large file going *up* — "the 'one data frame' rule is a limit
of the original server's reader, not of the protocol … so a server must loop."
So this reads until the zero-length 417 rather than accepting exactly one
frame. The test sends four frames of 1, 65 536, 3 and 100 000 bytes, because
one iteration hides the entire question of how frames join up.

**Nothing is held and nothing is sized by the peer.** `Conn::read_frame_streaming`
pours each frame into the `.part` file through one 64 KiB buffer, so a 3 GB
upload costs what a 3 KB one costs. The 415's `size` is a peer-chosen `u64` and
is used for exactly two things — the cap the data frames are read under, and
the length the finished file is checked against. It never sizes an allocation.

**What bounds how much a peer may write** is new, and it is two halves that are
both needed. `files::upload_payload_cap(remaining)` is set after the 415 and
before the first 417, so a frame header claiming more than the file still owes
is refused before a byte of its body is read; and the running total is checked
against the same remainder as frames arrive, because the cap never falls below
`TRANSFER_CONTROL_FLOOR` and a peer that declared twenty bytes could otherwise
send 4 KiB frames for as long as it liked. Without both, an upload is a
disk-fill with a login attached.

### Three places this does not copy the Python

Each is a defect in `impl/kdxsrv` that shows up only with a second client, a
hostile one, or bad luck.

**A partial upload is `.name.part`, not `name.part`.** The leading dot is
load-bearing: `Tree::list` skips dotfiles and `check_component` refuses a
component that starts with one, so a half-received file is invisible to a
listing *and* unreachable by name — it cannot be downloaded, renamed, moved or
deleted while it is arriving. The Python's is an ordinary visible file, so a
second client can list it and download half of a file that is still being
written, and get a plausible truncated copy with nothing to say it is one.

**A file that does not weigh what it was declared to weigh is not published.**
The terminator means "that was all of it", so what is on disk must then be the
size the 415 announced. The Python renames whatever it got. `kdx-server`
refuses and keeps the partial — which is also the only outcome that leaves the
transfer resumable, since the resume point is read from the partial's length.

**Overwriting an existing file needs `modify_file_contents`.** §7.8 has a
privilege whose name says exactly this (bit 17, `LIKELY`), and the Python
checks nothing — so an account holding only *Create Files* can destroy a file
it may not delete, rename or read. This is **our reading and is marked as
ours**, at the code and in protocol.md §7.4's new `OPEN` note: it costs nothing
if it is wrong (give the class the bit) and costs somebody their file if it is
right and absent.

### And one thing that is not in the Python at all

`UPLOADING` is a table of the destinations being written right now, and a 415
for a claimed one is refused before its 416. Two clients dropping the same file
into `Uploads [UL]` is the *ordinary* way to reach this — as is a retry that
races the connection it is retrying — and without the claim both stat the same
partial, both get the same resume point, and both append: what lands is the two
streams interleaved at slice boundaries, at a length that passes the completion
check about half the time.

### What the tests are worth

Eighteen new ones. The 415 parser is checked against **byte vectors from the
Python** (`gen_net_vectors.py` grew an `uploadrequest` and an `uploadready`
kind), which is not agreeing with ourselves: `impl/kdx` builds the request the
vendor's own server accepts. The vectors vary the four `u8` string lengths on
purpose — the path block sits *after* them, so a parser that indexes it at a
constant offset lands in the middle of a string — and one row's path block is
over 255 bytes, without which a `u8` read of the `u16be` at `+0x46` would pass.

The server half is driven end to end over a real socket pair: the file lands
byte for byte (not merely at the right length), an interrupted 200 000-byte
upload resumes from 98 304 exactly as §7.4's live capture recorded, the partial
is asserted invisible *and* unaddressable, and each gate — the account bit, the
name, the destination, `create_files`, `modify_file_contents` — is refused with
the code it should be refused with.

One of those tests corrected a belief while it was being written: **every stock
class may upload, Guest included.** `STOCK_GUEST`'s §7.5 byte 1 is `0x30`,
which is download `0x20` and upload `0x10` both set, so the account that may
*not* upload has to be built rather than taken from a stock class — and a test
that assumed otherwise would have been asserting the opposite of what it looked
like it asserted, silently, because the upload would simply have succeeded.

## The four §7.10 requests kdxd answered with "access denied"

113 Get Extra Server Info, 115 Get My Address, 180 Server History Join and 182
Server History Leave. All four are `CONFIRMED` in §7.10's request table, all
four are things the vendor's own client sends, and all four fell through to
`_ => r.denied()`.

**180 is the one worth the paragraph.** The state behind it had been complete
since the daemon was written: `State::say` appends an audit line and pushes a
183 to every watcher, `State::watch_history` maintains the set, and `main.rs`
has been calling `say` for every connection, refusal, login and departure the
whole time. The set was always empty and could not be anything else, because
the request that joins it was not in the dispatch table. So the server kept a
full audit log, pushed it to nobody, and answered the one client that asked to
see it with Access Denied. The handler is the whole fix; not one line of state
moved.

**113 is answered with a 114, and `impl/kdxsrv` answers it with a 105.** The
Python re-sends Server Info and its comment says "the client merges it"; §7.10
records 114 Extra Server Info as its own message with its own layout — a `u8`
length at `+0x2c`, three pad bytes, the host's OS description at `+0x30` — and
`impl/kdx/messages.py::parse_extra_server_info`, the Python's own *reading*
half, expects exactly that. The two Python halves disagree with each other and
the parser is the one that matches the capture, so protocol.md wins and the
server half changes.

What goes in it is the kernel name and release, read out of
`/proc/sys/kernel/{ostype,osrelease}` because this port has no `libc` to call
`uname` through, falling back to the target's own name where there is no
`/proc`. That is a deliberate disclosure and it is the vendor's — a kernel
release tells a scanner which local escalations to try, and nothing in §7.10
shows a vendor server gating 113. It is one function, `os_description`, so an
operator who disagrees has one place to change.

The other two are small and their asymmetry is not. **180 is gated on *Can View
Server History*** (§7.5 byte 7 `0x01`) because the log carries addresses,
logins and what each account tried to do; **182 is gated on nothing**, because
an account that lost the privilege between joining and leaving must still be
able to stop receiving what it may no longer see — refusing the *unsubscribe*
would leave it subscribed. A test takes the bit away between the 180 and the
182 for exactly that reason. And 182 answers with silence rather than `0/0`,
which is what §7.10's table gives it and what 141 Close Connection Monitor
already did.

## kdxd remembers — the sealed store, and the six primitives it took

`kdxd` forgot everything on exit. `state.rs`'s `Store` trait had said for
several slices that it was *"the seam that lets a sealed on-disk store arrive
later"*, and named the price:

> Reproducing that under this port's no-dependency rule means hand-writing
> **SHA-256, HMAC-SHA-256, PBKDF2, Salsa20/8, scrypt, ChaCha20 and Poly1305** —
> `kdx-proto` carries only SHA-1. That is a separate work item.

This is that work item, and the estimate was right. `--store PATH` now keeps
accounts, classes, newsgroups, chats and folder-access items across a restart,
and `otool`'s Linux equivalent still prints libc and nothing else.

    $ kdxd --store state.kdx --admin root --admin-password hunter2   # then quit
    $ kdxd --store state.kdx                                          # no --admin
    $ kdx --login root --password hunter2 info
    name    Persisted Server

The second line has neither `--admin` nor `--name`, and the third logs in.

### Why any of it is encrypted, when no password is in there

The store holds **master keys, never passwords** — that is forced, not chosen.
KDX proves a login with a symmetric token, so a server has to hold
`SHA1(pw) ‖ SHA1(pw)[0..4] ‖ SHA1(pw)[4..8] ‖ BE(FNV1(pw))` (§4.4) to check
one; 550 Change Own Password conveniently arrives carrying the **new master
key** rather than a password, so a running server never sees one at all.

And the file is encrypted anyway, because that derivation is *unsalted* SHA-1:
whoever holds the file can grind weak passwords offline at enormous speed. The
protocol fixes the derivation on the wire, so it can only be strengthened at
rest. scrypt makes grinding the operator's passphrase memory-hard;
ChaCha20-Poly1305 seals the contents with the 40-byte header as associated
data, so the KDF parameters cannot be turned down by an editor.

### Four layers, four sets of vectors, and one that caught a mistake

`sha256.rs`, `scrypt.rs` and `aead.rs` are transcriptions of published
standards for the reason everything else here is written out rather than pulled
in. That makes the vectors load-bearing:

* **SHA-256** — FIPS 180-4's three examples plus its million-`a` case, the last
  fed in 1-, 63-, 64-, 65- and 1000-byte pieces, because a streaming hash that
  is right for whole blocks and wrong at a boundary passes every one-shot test
  there is.
* **HMAC-SHA-256** — RFC 4231 cases 1–7. Case 6's 131-byte key is the one that
  matters: a key longer than the block has to be hashed before it is padded,
  and an implementation that skips that passes cases 1 to 5.
* **PBKDF2-HMAC-SHA-256** — checked against OpenSSL's answer through Python.
* **scrypt** — RFC 7914 §§8, 9, 10 and 11: the Salsa20/8 core, `BlockMix`,
  `ROMix` and three end-to-end examples, one layer each so that a failure says
  *which* layer.
* **ChaCha20-Poly1305** — RFC 8439 §§2.3.2, 2.4.2, 2.5.2 and 2.8.2, plus every
  length where the two padding rules bite.

The layered scrypt vectors earned their place immediately, though not the way
they were meant to. The §9 and §10 tests failed while §11's three end-to-end
vectors passed beside them — which is not possible if the implementation is
wrong, and the *inputs* had been hand-copied and mistyped. The 128-byte `B`
those two sections work from is now **derived** rather than transcribed: it is
`PBKDF2-HMAC-SHA-256("", "", c=1, 128)`, and the test checks both that it is
what PBKDF2 produces *and* that its two halves XOR to §8's worked input. A typo
in it would have to survive both.

### The envelope is the Python's, byte for byte, in both directions at once

```text
"KDXSTORE" ‖ u8 version ‖ u8 log2(N) ‖ u8 r ‖ u8 p ‖ salt[16] ‖ nonce[12]
           ‖ ChaCha20-Poly1305(scrypt(passphrase), payload) ‖ tag[16]
```

`gen_store_vectors.py` calls `impl/kdxsrv/store.seal` **itself**, with the
`secrets` module swapped for a prepared sequence so the salt and the nonce are
fixed. With those fixed the seal is a pure function, so one byte-for-byte
comparison says both *"this opens what the Python wrote"* and *"the Python
opens what this writes"* — there is no second run to get out of step with the
first. The rows vary `log2(N)`, `r` and `p`, which is what proves the read path
takes them out of the file rather than from the constants.

### Three decisions that are not the Python's

**The payload is not JSON, and the version byte says so.** The Python writes
version 1 with `json.dumps`; this writes version 2 with a small explicit binary
codec. A JSON parser is not a small thing to hand-write for a file an attacker
may have edited — escapes, surrogate pairs, number syntax — and the porting
rules already took this decision once, when `kdx-proto`'s constant tables
became `.bin` so the crate would need no JSON parser. So the two servers do not
share a state file, and **both say so plainly**: the Python already refuses an
unknown version, and offering `kdxd` a real Python store gets

    error: --store …/python.kdx: this is impl/kdxsrv's store (version 1, a
    JSON payload) and kdxd reads version 2; the two servers do not share a
    state file

**The randomness is `/dev/urandom` or nothing.** `kdx_net::conn::random_u32`
exists and its own documentation says it is not a cryptographic source. Here
that would be a real break rather than a shortcut: ChaCha20-Poly1305 under a
repeated `(key, nonce)` leaks the XOR of the two plaintexts and hands over the
material to forge tags, and the janitor rewrites this file every few seconds.
So a fresh nonce comes from the OS pool per save, and a build with no
`/dev/urandom` **refuses to open a store** rather than falling back to
something weaker. The key is derived once and held, because scrypt at these
parameters is 32 MiB a call and the salt does not change; a test seals eight
times and asserts eight distinct nonces and one unchanged salt.

**The passphrase is never an argument.** `ps -ef` shows another user's command
line on every Unix, so it comes from `$KDX_STORE_PASSPHRASE` or from
`--store-passphrase-file`; `--store` without either is an error, because there
is no unencrypted form and inventing one would be the quiet default everybody
ends up running. A file's single trailing newline is dropped and nothing else
is — a passphrase ending in a space is a passphrase, and one silently trimmed
would be un-diagnosable, since a wrong passphrase says only that it is wrong.

### And the parameters come out of the file, which is why they are bounded

`scrypt::MAX_MEMORY` is 1 GiB. `log2(N)` is one byte of a header that anybody
who can reach the file can edit, and the allocation happens **before** the
passphrase is ever checked — so `log2(N) = 40` with `r = 8` is 128 TiB and a
free crash. `impl/kdxsrv/store.py` passes `maxmem` to `hashlib.scrypt` for the
same reason but computes it *from the header's own numbers*, which grants
whatever the file asks for; this is a fixed ceiling instead, and a test edits a
real store's cost byte to check.

## The IRC bridge, first half: `kdxrelay`

`docs/IRC-RELAY.md`'s program, ported from `impl/kdxrelay.py`. One KDX room
mirrored into one IRC channel, both ways, with the speaker's name on it and
`/me` crossing as an action.

It is a **bot and not a server feature**, which is the whole reason it works:
the original KDX has *Make IRC Gateway* in a chat room's settings, implemented
in the KDX server, and this instead logs in as an ordinary user. No server
change, and it runs against a stock vendor server or somebody else's board.

### Driven end to end against the vendor's own server

Not a mock on either side: `KDXServer.lexe` running natively, `impl/tinyircd.py`
standing in for the network, and the relay between them.

    [*] KDX: joined chat 1 as IRC Relay
    [*] IRC: registered as kdxrelay
    [*] IRC: joined #test

    # KDX -> IRC, seen by an IRC client in the channel:
    :kdxrelay!u@h PRIVMSG #test :<A Person> hello from the KDX side

    # IRC -> KDX, seen by `kdx chat` in the room:
    say  41  IRC Relay  <human> hello from the IRC side
    say  41  IRC Relay  * human waves at KDX

and the conversation in `~/.kdx/relaylogs`, in the format the client uses:

    2026-08-27T04:47:05Z  msg  human     hello from the IRC side
    2026-08-27T04:47:06Z  act  human     waves at KDX
    2026-08-27T04:47:07Z  msg  A Person  hello from the KDX side

### TLS with no TLS crate

`--irc-tls` runs **`openssl s_client`** with the connection on its pipes. That
is this port's established answer to exactly this shape of problem, twice
already — `desktop.rs` spawns `wl-copy` rather than linking `arboard`, and
`audio.rs` pipes PCM to `paplay` rather than linking `cpal` — and here it buys
something a vendored TLS never could: the certificate is checked against the
**machine's own trust store**, kept current by the machine's own package
manager. What it costs is stated in `wire.rs` rather than glossed: a process
per connection, `openssl` has to be installed, and a certificate failure
arrives as openssl's own sentence on stderr, which the relay repeats.

### The loop, which is the one failure a bridge must not have

A relay that repeats its own lines back is not a bug, it is a message that goes
round for ever and takes a channel with it — and it cannot be found by looking,
because it needs both sides connected to happen at all. So the decision is a
function, `relayed(chat, me, names, payload)`, with a test that holds it still:
somebody else's line crosses, **ours does not**, another room on the same
socket does not, an empty line does not, and an unknown sender is carried under
the name *someone* rather than dropped. The IRC half is the same shape and has
the same test — its own PRIVMSG coming back, a query, and any CTCP that is not
an ACTION all stop at the link.

### Being a guest

On a network nobody here runs, the relay behaves: it answers PING ahead of the
queue (a PONG behind two hundred chat lines is a disconnection), takes another
nickname when its own is in use, does not answer CTCP at people, paces itself
to one line every 600 ms, and keeps a **bounded** backlog that drops its
**oldest** — a relay that reconnects and replays ten minutes of chat is a relay
that gets kicked.

## The IRC bridge, second half: `kdxirc`

`docs/IRC-GATEWAY.md`'s program, ported from `impl/kdxirc.py`. Not a bot this time:
an **IRC server** that speaks KDX out the back, so any IRC client is a full KDX
user — rooms are channels, users are nicks, private messages are queries.

The design is one sentence and everything follows from it: **one ordinary KDX
session per connected IRC user**. Not a service account fanning out, which
would be a pile of somebody else's privileges in one process; each person's own
login, so what the gateway can do is exactly what that person can do.

### The state machine has no sockets in it

`gateway.rs` is the whole translation and opens nothing. Bytes in through
`on_irc_line` and `on_kdx_frame`, commands out through `take_kdx`, IRC output
into a `Write` the caller supplies. `bin/kdxirc.rs` fills those in with a
`TcpStream` and a `Conn`; a test fills them in with a `Vec<u8>` and a list and
drives a registration, a join and a two-person conversation with no network at
all. Same seam as `kdx-gui`'s `session::fake_link`, and for the same reason: it
is not a mock of the real thing, it **is** the real thing with both ends held.

That is what made the live run cheap to act on — four things it found were
fixed with unit tests, not with more sockets.

### Driven end to end against the vendor's own server

`KDXServer.lexe` running natively, two scripted IRC clients through the
gateway, and `kdx chat` as a third party in the same room. Registration, the
MOTD, `/LIST`, `/NAMES`, `/WHO`, `/WHOIS`, `TOPIC`, channel text both ways,
`/me` both ways, private messages both ways, somebody arriving, somebody
leaving, and the backlog replayed on the next join:

    :kdx.gateway 322 wren #public 1 :For all users
    :kdx.gateway NOTICE wren :bramble connected to the server
    :bramble!bramble@kdx JOIN :#public
    :bramble!bramble@kdx PRIVMSG #public :^AACTION arrives^A
    :bramble!bramble@kdx PRIVMSG wren :and one back

    # and on the next connection, out of this session's own log:
    :kdx.gateway NOTICE #public :--- 2 earlier lines from 2026-08-27 ---
    :wren!wren@kdx PRIVMSG #public :[05:23] hello from IRC
    :bramble!bramble@kdx PRIVMSG #public :[05:23] * bramble arrives

### Four things only the live run could have found

* **A guest is the account called `guest`.** The first version read a password
  of `guest` as an empty login, and a real server refuses that with subtype
  `0x01` — protocol.md §4.4's empty *password* is about the key, not the
  account. `kdx-cli` had already measured this against the vendor binary with
  guest access both on and off; the gateway had to learn it too.
* **`/me` is a client-side convention.** The vendor documentation lists it under
  *Special Chat Commands*, and a stock 1.620 server relays `/me arrives` to
  every member as ordinary 208 text — so the rendering is the receiving
  client's job. Without the translation back, everybody on IRC sees `/me
  waves`, which is what the first run showed.
* **`/LIST` cannot answer from a cache.** Answering out of the room list taken
  at login showed `#public 0` with two people in the room, because the head
  count in each 215 record is as old as the session. It asks again now.
* **Two sessions must not share a log file.** Two clients in one room both log
  it, and the run wrote every line of `#public` twice into one file. Logs are
  per session now, which is what a client log is.

### What it does not do, and why that is written down

**No TLS.** The Python serves it with `--tls-cert`/`--tls-key`; the trick that
gives `kdxrelay` TLS without a crate has no server-side twin, because `openssl
s_server` cannot be handed an already-accepted socket — it binds a port of its
own and accepts for itself, which is a different program and not a filter. The
honest answer is a terminator in front, and `docs/IRC-GATEWAY.md` gives the stunnel
recipe. That is also better advice than a self-signed certificate every IRC
client refuses.

**`TOPIC` with no text is answered from what this session has been pushed**,
and says *No topic is set* until it has seen one. There is nowhere to ask: a
219 carries a room's name, description, flags and three class masks (§7.6) and
no topic, so a KDX client is in exactly the same position. Whether a 210 arrives
on *joining* a room that already has one is unmeasured and the code says so —
the stock server ships no account with *Can Set Chat Topic* but the
administrator's, so there was no topic to test with.

## Voice, on real Linux hardware at last

The port named one thing the move was worth doing early for: the
Linux voice path had never been run against a real device. macOS takes a
hand-written CoreAudio backend; Linux pipes raw 11025 Hz mono `s16le` to
`paplay`/`parecord`, and the plumbing around that was tested through an `sh`
stand-in. On 2026-08-27 it was run for real, and it found two things.

### `parecord` buffers two seconds before it says anything

The first run reported *NOTHING ARRIVED — the microphone is not delivering*.
That was wrong: the audio was coming, two seconds late. The first guess was
the Bluetooth headset, so it was measured against three different inputs:

| input | no flag | `--latency-msec=100` |
|---|---|---|
| USB webcam microphone | first bytes at 2.16 s | 0.13 s |
| Bluetooth headset | 2.01 s | 0.14 s |
| built-in analog line | 2.22 s | 0.14 s |

Same lag on all three: it is `parecord`'s default buffer, not any device. The
**rate** was right the whole time — 11025 Hz either way — and that is why no
test could have caught it. Everything that measures a recorder counts *how
much* audio arrives over a window; this defect is in *when*, and it needs
hardware and a clock.

`arecord` needs no equivalent (0.10 s with no flags at all) and `paplay`
measured 64 ms to first sound without the flag against 59 ms with it, so only
the recorder changed. `impl/kdx/audio.py` had the same defect and carries the
same fix.

### The device picker is no longer greyed out

`input_devices()` and `output_devices()` returned empty off macOS, so the Voice
Controls buttons disabled themselves and the only way to choose was in
PipeWire. They now read `pactl list sinks|sources` under `LC_ALL=C` — two field
names out of one command, with anything that goes wrong falling back to the
empty list this platform returned before. `open_sink`/`open_source` pass the
choice through as `paplay -d` / `aplay -D`.

Verified the only way it can be: by asking PulseAudio which source or sink each
spawned child was **actually** attached to, for two microphones and one
speaker, rather than by trusting that a flag on a command line did something.

Two decisions worth stating. **Monitor sources are left out of the microphone
list** — a monitor is what a sink is playing, so picking one sends the far end
its own voice back, an echo loop that sounds like a broken network and is not
one. And **a helper that cannot be told which device to use is skipped** when a
device has been named, rather than run anyway: somebody who picked a microphone
and silently got a different one is worse off than one who is told nothing
could honour the choice.

### What it measures now

On the Bluetooth headset: first sample after 120 ms, real signal, and
microphone → ADPCM → speaker correlating **0.997** with what went in, against
the 0.998 the Python measured on macOS.

`audio_check` gained the two things that would have caught this. It measures
**when** the first sample arrives, not just how many, and says so out loud when
that is past 500 ms — a §9.3 frame — because a recorder can be delivering at
exactly the right rate and still be useless for a call. And it correlates the
**loudest** window rather than the first: a device that has just woken hands
over its first half-second as digital silence, silence correlates with nothing,
and the first Linux run reported 0.000 with a codec that was perfectly fine.

## The little sounds

`impl/kdxui/sounds.py`, ported. The reason it takes the form it does is that
file's own: *"KDX played little sounds for arriving messages and the like.
Haxial's own sound files are not ours to redistribute, and a client that has to
carry assets is not 'download and run', so these are generated."* Five effects,
built from sine segments faded at both ends, played through the voice code's
backends — `paplay`/`aplay`/`sox` on Linux, CoreAudio on macOS. The tones are
the Python's note for note, so somebody with both clients open does not have to
learn which one is chirping.

`KDX_NO_AUDIO` silences these along with voice, because it means what it says.

**Two of the five the Python defines and never plays**: `error` and `transfer`
sit in its table unused. Both are wired here — a refusal and a finished
transfer are exactly the two things somebody looking at another window wants to
be told about, and neither is frequent.

### The one that had to be got right

`session::decode` folds **102 User Changed and 103 User Joined into one
event**, so a chirp keyed on the opcode fires every time anybody renames
themselves or changes their colours — which is the noisiest thing a KDX client
sees, and precisely the failure that makes people turn sounds off for good. It
is keyed on the roster instead: a user who was not in it has just arrived. That
is also right if a server ever sends a 102 for somebody we have not seen, and a
test renames a user to say so.

The same shape twice more: a 104 for somebody who was never there is not a
departure anybody heard, and a 101 at login is not two hundred arrivals.

### One sound per tick, and none in a test

`Change` carries `Option<Effect>` rather than playing where the event lands,
because `state::apply` is a function of state and an event and opening an audio
device is not that. `Change::merge` keeps the **first**, and the shell plays at
most one across every connection — four servers that all saw somebody arrive is
four chirps on top of each other and a person reaching for the checkbox.

`Client::new_headless` turns them **off**, beside the line that stops it
searching for a UPnP router and for the same reason: a headless client is a
test or a screenshot, and neither may play audio on whatever machine is running
them. That was found the way such things are — a live test ten seconds away
missed its deadline while the suite was busy forking players nobody could hear.

### Judged by ear, because nothing else can

The tests say a note is 990 Hz and fades at both ends, that no two effects are
the same, that `leave` is `join`'s two notes reversed, and that the PCM reaches
a real program byte for byte through an `sh` stand-in. None of that says whether
the pair *reads* as arrived and left. So:

    cargo run -p kdx-gui --example audio_check -- --sounds

plays all five through the same `play` the client calls.

**The argument list is checked on this machine**: the exact `paplay --raw
--rate=11025 --channels=1 --format=s16le` from `audio::PLAYERS`, handed the
exact bytes `sounds::samples` produces, exits 0. That is half of what
The port list says has never been done — the Linux audio path and the
Rust plumbing around it, run together for the first time. The other half is
whether anybody can hear it, and that still wants a person and a headset.

## A glyph beside each button on the bar

*"Little symbols next to main window entries like in the vendor client would be
nice."* Each of the ten sidebar buttons now carries the glyph **that command
already has on a menu** — `Address Book` the server mark it has under
`Commands`, `Messages` the chat mark, `File Transfers` the down arrow — so one
command has one picture wherever it appears. A second, prettier set drawn for
the bar would be two things to keep in step and a client where one command has
two faces.

Three had no menu entry to copy and are reasoned instead: `Commands` takes the
gear that `Settings…` has, `Chat` takes `Chat Rooms…`'s, and `User List` takes
the user mark from `Accounts…`, the other window that is a list of people.

`Button::icon` puts the glyph in the left margin and **does not move the
label**: the ten buttons are 158 wide with a word centred in each, and shifting
that word right by an icon's width would take the column out of alignment with
itself. The text is fitted to the room left of the icon as well as right of it,
so a long label is ellipsised before it can run under the glyph.

**Not measured against the vendor's own bar.** `KDXClient.lexe` runs natively
on this machine now and its icons could be compared — and were not, because the
screen was locked when the chance came. So this is the client's own vocabulary
applied consistently, which is worth having on its own, and it is where that
comparison starts rather than a claim to have made it.

## The sidebar's wordmark is drawn now

Asked for from real use: *"a prettier default banner in the main window could
be generated and included"*. It was already drawn — just never used.

`examples/appicon.rs` draws the application icon: a chamfered tile, a sunken
well, and **KDX** embossed in the theme's accent, with the letters as convex
quadrilaterals in a space where the cap height is 1.0 so that one description
serves 16 px and 1024 px alike. Its `sidebar_comparison` had already
photographed that mark in the sidebar's own 162x52 well —
`captures/rust19/sidebar-wordmark.png` — and the client went on showing
`Label("K D X")`, which is a font's idea of a mark with spaces in it to widen
it. The picture was made and the change was not.

So the drawing moved into `kdx-gui/src/wordmark.rs` and both draw from it. The
sidebar's `SB_LOGO` is an `IconView` over an `IndexedImage` now rather than a
`Label`, which is the same shape a server's §6.1a banner already used — so
`set_banner`'s exactly-one-of swap has one kind of thing on both sides of it
instead of a picture and a label.

Four colours, which is what the emboss produces: the ground, the face and the
two bevel edges. No quantiser, because this is drawn and not photographed, and
it is drawn in the colours the palette will hold.

The comparison sheet is kept and now says something different: the two halves
are the same picture, so a difference between them means the module and the
example have drifted, which is the only way a mark drawn in two places goes
wrong.

## Connect on startup

Asked for from real use: *"Address book could include a 'connect on startup'
option so that users don't have to connect manually to their favorite
servers."* The entry editor grows a second checkbox, and every entry carrying
it is dialled before the first frame — more than one may be, because the client
holds several servers at once, and they go in the order they sit in the book.

`addressbook.tsv` grows an eighth column. `Entry::from_line` reads a missing
column as absent rather than refusing the line, so every book on anybody's disk
today still loads and every entry in it is `manual`, which is what those
entries did. A test writes a seven-column line by hand to say so.

Each entry goes through `connect::open` and `connect::submit` and not straight
to `session::dial`, which is the road `--connect` already takes and for the
reason stated there: a second path to the same place is a path that can quietly
diverge from the one a person walks. A bad address is refused by the same code
with the same words, and a tracker entry opens the server browser, because that
is what `submit` answers for one.

**`--connect` wins.** Somebody who names an address on the command line means
that one, and dialling their four favourites as well would be a surprise with
no way to say no short of editing the book. And when anything was dialled the
connect box closes: it is open at startup because an empty screen looks broken,
and after this the screen is not empty — leaving it up would show the last
entry typed in and greyed out, which reads as a connection that has stalled.

## What the server refused, in words

The status line read `server error on 411: Access Denied`, and the number is
the one part of it a person cannot look up. Reported that way from real use:
*"describe what was denied exactly (listing files, setting a topic, reading
news?), not which number"*. It now reads **`refused renaming an item: Access
Denied`**.

`kdx_net::messages::type_name` already maps 411 to *"Set File Info"* and that
stays what it is — the **protocol's** name, which a trace file and protocol.md
use. `text::refused` is the **client's** name for what the person was doing,
which is a different question with a different answer: 411 is "renaming"
because renaming is what this client sends it for, and a server that used it
for something else would not change the line.

Verb phrases, so they read after "refused", and a test walks the whole table to
check they do — a noun would give *the server refused a broadcast* where the
act wants *sending a broadcast*. Two fallbacks for an opcode with no phrase,
and they differ on purpose: one the catalog knows gets the catalog's name,
which is at least English, and one it does not gets the number, because
inventing words for a message nobody has identified would be a worse lie than
the number.

## Two windows that Wayland does not let an application place

Both of these came from the client being used rather than tested, and both are
the same platform fact wearing two hats: **on Wayland an application cannot
place or hide a toplevel.** `with_position` is ignored, `inner_position` is an
error, and `set_visible` is a no-op. winit says so by having `is_visible()` and
`inner_position()` return `None`/`Err`, which is what both fixes ask instead of
reaching for a `cfg` — the answer is then right for XWayland too.

**Minimising did not minimise.** `WindowSet::minimize` sets `visible = false`
and the shell mirrored that with `set_visible(false)`, which is correct on
macOS and X11 and does nothing on Wayland: the Dock button appeared and the
window sat where it was. A window that cannot be hidden is now **closed** and
reopened on restore. Nothing is lost — content, size, focus and scroll
positions live in the `WindowSet` and never in the platform `Host`, and the one
thing a destroyed window forgets is where the compositor put it, which Wayland
does not let an application choose anyway.

**Menus opened in the middle of the screen.** A menu is its own undecorated
always-on-top window, positioned from its owner's client corner — two things
Wayland supplies neither of, so the arithmetic was done against a `(0, 0)`
fallback and then ignored. A menu that **fits inside its owner** is now drawn
into that window's own surface instead, and needs no position from anybody.

The size test is not a formality. The client's Commands menu is nineteen rows
at an 18-pixel row height and the sidebar it opens from is 164x308; `menu.rs`
has no scrolling by design, so a menu clamped into a window too short for it
would have rows nobody could reach. A menu that does not fit keeps its own
window — wrong about *where*, right about *what*. Context menus, which is what
the bug report was about, all fit.

### Measured with the compositor, because no headless test can see this

Three probes under `kdx-ui/examples/`, run under Hyprland:

| probe | with the fix off | with it on |
|---|---|---|
| `visibility_probe` | `is_visible()` is `None` before and after `set_visible(false)` | — |
| `dock_probe` | 2 toplevels, then **2** after minimising one | 2, then **1** |
| `menu_probe` | 1 toplevel, then **2** — the second titled `winit window`, 102x80, at `[1229, 693]` with its owner at `[652, 38]` | 1, then **1** |

That second row of `menu_probe` is the bug report in the compositor's own
words. What is left in the unit tests is the decision each fix turns on —
`wants_host(visible, can_hide)` as a truth table, and
`WindowSet::popup_inside_owner` for the geometry and for the case that does not
fit.

## Get Info — one command, two frames

`kdx-gui/src/info.rs` answers the entry that sits on **both** menus: 409 → 410
for the item under the pointer, 152 → 153 for the person. One window, because
it is one command in the vendor's own menus and one question either way; which
frame goes out follows from the `Context` the shell is holding, not from the
action number.

**§6.7b's 153 was the interesting half.** The record is a fixed header and five
`u8` string lengths at *irregular* offsets - `+0x3b`, `+0x3d`, `+0x3f`, `+0x40`,
`+0x41`, two gaps of two and then three in a row - and a port that tidied that
into five consecutive bytes would read the address length out of a byte the
vendor leaves zero. `kdx-net` carries the codec now and
`kdx-net/tests/user_info.rs` checks it against **four real 153 payloads** the
vendor's server sent, which are in git for exactly this purpose. Each parses,
and each **re-encodes to the bytes it arrived as** - which can only happen if
every length was read from the right offset *and* every string landed in the
right field.

One of those captures is a trap and is there on purpose: on a stock server
`admin`'s account real name and its class name are both `"Administrator"`, so
strings 3 and 5 are identical and a swapped mapping passes unnoticed. The
`dave` capture is the one where somebody set the real name to `"Zed Realname"`
and separated them.

`kdxd` dispatches 152 now (it had the record builder and no handler - written in
anticipation), gated on §7.5's byte 5 `0x80`, *Can Get User Info*. **That gate
is a choice**: nobody has swept 152 one bit at a time, and this is the bit that
carries the request's own name and the one the connection monitor was measured
to need - which is this record for every connection at once, so it cannot grant
anything the monitor does not. A user who has gone is `3/103` and not `1/20`, so
somebody slow is not sent hunting for a privilege.

Moving the codec into `kdx-net` deleted the server's second copy, and that copy
had a defect in it: it wrote the connect time at **both** `+0x08` and `+0x10`,
where §6.7b's second timestamp is its own field. Nothing had noticed, because
nothing dispatched a 152.

## The file writes, server side — 402, 403, 405, 407, 411 and 452

`kdxd` could list a share and serve a download; it could not change anything in
it. It can now: **New Folder, Rename, Delete, Move, Make Alias and Search** are
dispatched, and the client half of those is the next slice. The order is
deliberate - these are all *writes*, the read-only rule puts public servers out
of bounds for testing them, and a client with nothing to write to could only
have been tested against the vendor under emulation.

The bodies are `kdx-net`'s (`files.rs`), pinned against the Python in
`kdx-net/tests/vectors.rs` - 28 new vectors from `gen_net_vectors.py`, with
name lengths of 2, 5, 9 and 3 in every list, at least two items in every list,
and path blocks pushed past 255 bytes where 402's `u16be` at `+0x14` and a `u8`
at `+0x15` stop agreeing.

**Delete is Move To Trash and not an unlink** (§7.3): 405 moves the item to
`.trash` at the share root, where the listing cannot see it (dotfiles are
skipped) *and* no path can name it (`check_component` refuses a leading dot).
One rule, two places it holds.

### The three things that would have been bugs

**An alias must be deletable without deleting what it points at.** Every write
addresses its item with `Tree::resolve_child` and never with `Tree::resolve`,
because `resolve` canonicalises the whole path and so **follows a final
symlink** - and §7.3's 403 makes symlinks a feature a client can create
wherever it may write. `resolve_child` canonicalises the *parent* and joins the
leaf unfollowed. The live test deletes an alias and then asserts the original
is still there.

**`fs::rename` replaces an existing destination silently on Unix**, so a rename
onto a name that is taken would destroy the other item. There is a race between
the check and the syscall that no portable API closes; what it costs is a race,
where the alternative costs a file every time.

**A body that does not re-encode is refused.** `messages::text` falls back to
latin-1 per byte for invalid UTF-8 and never fails, so a component of `\xE9`
decodes to `"é"` and would reach the syscall as `C3 A9` - a *different filename*
from the one the client named. `request_path` already applied that rule to a
bare path; each of these handlers applies it to its whole body by rebuilding the
request and comparing. That is also why `parse_fs_items` and `parse_fs_move`
insist on exactly the two and three blocks §7.3 documents, where the Python
folds any extras into the name list.

### What the answer is, and which half of it is measured

**Measured: nothing.** §7.3 confirmed all six bodies by looking at the *share*
afterwards and recorded no reply for any of them. So the type-1 `0/0` plus a
pushed, refreshed 401 is a **decision**: the ack is what §7.6's 600/604/601 were
measured to send and what every other write here already sends, and the 401 is
`impl/kdxsrv`'s "nudge", which the vendor client is driven against as a matter
of routine. `session.rs` says so at the handlers, and that is the comment to
find if a capture ever settles it.

452 is gated on a catalog having been generated, which §7.9 *does* confirm a
real server requires; whether that memory is per-session or server-wide is
unrecorded, and this takes the stricter reading.

    cargo test -p kdx-server --test fileops_live -- --nocapture

Three tests, and every assertion that matters is made **against the
filesystem** rather than against the reply, because a server can answer `0/0`
to anything: the folder is on disk, the moved file is gone from the source and
present at the destination, the trashed alias left its target alone, and after
every refusal the share is byte-identical. `captures/rust20/fileops-live.txt`
is the run.

### Testing what a limited account may do

    kdxd --account bob:hunter2:user
    kdxd --account bob:pw:guest+delete,-upload      # one bit on, one off

`--admin` seeds the **owner**, who is subject to neither the §7.5 account
bitmap nor the §7.8 folder table - so a server that could only seed an owner
could only ever be tested from the one account every gate lets through, and
six privilege checks landed unexercised for exactly that reason. `--account`
is the fix: login, password, and a class as a **template** (so even
`:admin` is an ordinary account, not the owner). The password may contain
colons and the login may not, which is not a compromise - §7.5 already forbids
`:` in a login.

The `+priv` / `-priv` suffix is what makes a test able to *discriminate*. The
three stock classes give only two distinct file-privilege masks between them -
Administrator's everything, and User's and Guest's identical nothing - so a
test built on classes alone can show that an opcode is shut and never that it
is shut for the **right reason**. Both directions are needed: Guest already
carries `upload`, so without `-priv` there is no Guest-class account that lacks
it and nothing to compare against.

### What that then showed: §7.8 binds before §7.5, and per folder

The tests are layered because the server is. An account seeded `:admin` holds
every §7.5 file bit and is not the owner, and it **can create a folder in
`Uploads [UL]` and cannot create one at the root** - the same request, the same
account, two answers, because `[Default]` does not grant `create_folders` and
`UL` does. That is the folder gate proving itself. Then, inside `Uploads [UL]`
where the ACL permits creation, two Guest accounts differing by one bit get
different answers, which is the account gate proving itself.

It also showed something an operator would want to know: **no ordinary class
can delete, rename or move anything out of anywhere on a stock share, however
its account bitmap is set**, because no stock folder item grants
`delete_items`, `rename_items` or `move_out` to a class below Administrator.
Granting *Can Delete Files/Folders* to a class does nothing on its own; the
folder table has to change too.

That consequence started as a suspicion about **our** numbers, since
`state::stock_folder_access` said in as many words that its masks were a
reconstruction. So they were measured: a 1106 → 1107 and a 1103 → 1104 per item
against the vendor's own 1.620 server, saved in `captures/rust21/` and now
written into protocol.md §7.8 as a table.

**The reconstruction was wrong in four ways, and one of them mattered.** It
gave every class the same mask, where the vendor gives **class 0 the whole
`0xfffe0000` in all three items** — so an account in the Administrator class
that was not the *owner* could not delete or rename anything here, and on a
real server it can. `[Default]` was also missing `alias_out`/`duplicate_out`,
`UL` four bits, and `DB` three.

The sharpest part is that two of the three masks were **already in
protocol.md**: §7.8 quotes `UL`'s `0xfde00000` and `DB`'s `0x9d400000` as
evidence for its bit table, and says administrators hold every privilege on the
built-in items. The reconstruction contradicted the specification it was
implementing, and the porting rules below say which of those wins. What the
capture genuinely added is `[Default]`'s mask, the item ids and the owner
column.

## Newsgroups, and the two words that lock you out

`kdx-gui/src/newsgroup.rs` is New, Edit and Delete on a newsgroup - 600, 604 and
601 - and it is the first window in this port whose whole difficulty is a spec
correction rather than a widget.

**§7.6's access masks are two `u32be` at `+0x18` and `+0x1c`, bit 31 = class 0.**
protocol.md read them for months as two 8-byte per-class bitmaps indexed by
`id // 8`, under a `CONFIRMED` tag that had never been earned. Under that
reading the vendor client's own `80000000`/`80000000` decodes as *"classes 7 and
39 may read, nobody may post"*, and the visible cost was that a client which
created a newsgroup **was denied access to it** - `1/20` - the moment it clicked
on the thing it had just made. Archive size is the same section's second
correction: a `u16be` at `+0x32`, not a `u32be` at `+0x30`. The two readings
agree on anything a client is likely to write and disagree on the `00 01 00 32`
a stock server's own group carries, which is the shape this project keeps
finding - a field that only one sample in the world tells apart.

Three things follow, and each is a decision this window makes rather than a
fact it inherits.

**A class is a level, not two bits.** `No access / Read only / Read and post`,
the Python's own tuple, kept. Two masks give four combinations and the fourth is
post-without-read - a class that may write where it cannot look, which no vendor
dialog can express. So the level is the state and the masks are derived from it,
which makes the fourth combination *unreachable* rather than merely
discouraged.

**An empty class list must not empty the masks.** This is the one place the port
deliberately does not follow `kdx_gui.py`. The Python builds its rows from the
account-class list (505) and then rebuilds both masks from the rows - so a
client whose 505 was refused, which is every client that is not an
administrator, sends `read = 0, post = 0` and creates a group nobody may read.
That is the lockout again by a different road. Here the masks are the state and
the rows are a **view** of them: a missing class list costs the *names*, and the
grid says so in as many words, and never the bits. An unedited New window sends
`READ_ALL` and `POST_ADMIN_ONLY`, which is what a stock group holds; an Edit
window sends back whatever the group's own 603 gave it.

**One place knows which bit a class is.** `kdx-net::news::class_mask`, and both
the window and the record builder go through it.

Checked twice, because the two checks answer different questions.
`tests/newsgroup_admin.rs` drives the window through the real input path -
second-clicks routed by hit-testing, text typed into fields key by key - and
asserts on the bytes that leave. `tests/newsgroup_live.rs` starts **this
repository's own `kdxd`** on a port the kernel picks, then creates a group,
reads it back with a 602, posts to it, edits it, and deletes it: our own writer
read back by our own reader agrees on any shape at all including a wrong one,
and the 610 of §7.6 round-tripped green through this tree's tests for as long as
it was broken on the wire. With no `kdxd` built, that one prints `SKIP` and
returns rather than failing. A public server is never a test target for any of
it.

    cargo run -p kdx-gui --example shot_newsgroup   # captures/rust18/

The example photographs the hard cases and not the happy one, because every
overflow in this project has been found by a person looking at a screen: a
create before any 506 has arrived, an edit over the twelve classes a stock
server ships with three of them at three different levels, every string at the
255 bytes a peer can actually send, an archive size past the cap, and the delete
confirmation - whose default button is Cancel.

## Appearance - a hundred themes from 2004, worn

KDX let people theme the client, and a community made about a hundred `.hap`
files between 2003 and 2005; the Wineskin bundle in `vendor/` still carries 108.
`kdx-ui::hap` has read them since the toolkit slice - `parse`, `to_theme`,
`list_appearances` - and `theme::retheme` has been able to move a live widget
tree from one palette to another for just as long. **Neither had a caller.**
This slice is the window, and `Client::set_theme`, which is the one function the
seam in `menu::DEFERRED` said was missing.

    cargo run -p kdx-gui --example shot_appearance   # captures/rust23/

**Retheming is not repainting.** A widget copies the colours it needs out of the
theme when it is BUILT, so replacing `Ui`'s theme changes nothing that is
already on screen. `set_theme` therefore holds both themes at once: it installs
the new one and then walks every open window rewriting the values that still
match the old one's, which is what leaves a colour a caller chose by hand - a
person's own §6.1 foreground in the chat log - alone.

**The folder is typed, not fixed.** `~/.kdx/appearances` is the default, and the
window has a folder field because the hundred themes worth wearing live inside
the vendor's install rather than anywhere this client owns.

**A theme that will not load must not leave a black window.** Half a `.hap` is a
palette with no colours in it. `list_appearances` skips what it cannot read, an
unreadable file leaves the current theme on and says so, and a remembered path
that has stopped resolving is *kept* rather than deleted - the volume may be
mounted tomorrow - while the client comes up in the default and puts that on the
status line.

### Three things the pictures corrected

None of these was found by reading the code. The first two were found by looking
at `captures/rust23/`, and the third by measuring its pixels.

**`hap.rs` had the metadata layout wrong, and so did `hap.py`.** Both read a
`u16be` name length at `+0x21` and a `u16be` author length at `+0x24`. The
picker they fed showed authors reading `1.0Max Rudber` and `1.0Jason Toffale` -
the `1.0` is a **version** string sitting between the name and the author, so
the slice ran the right distance from the wrong place. The metadata carries
**four** strings, not two: name, version, author, description, with a `u8`
length each at `+0x22..+0x26`. Measured across all 108 files, where those four
bytes sum to within 0-3 of the tail's length in every one and `+0x21` is zero in
every one - which is why the name always came out right and the error sat
entirely in the author. `Alternate Romp` is the file that shows the shape: its
lengths are `0e 00 00 09`, so it has a name, no version, **no author**, and a
nine-byte description reading `by Haxial`, which the old code reported as its
author. 71 of the 108 name no author at all, which is why the picker has an
**About** column: most of those put the credit in the description instead.

**A caption a theme's author never chose.** `paint_chrome` drew the title with
`title_text` whatever bar it was on. An inactive window draws its bar in
`chrome`, and no `.hap` author ever paired their caption colour with that - so
the first dark theme photographed had an unreadable title on every window that
was not in front. The caption is now picked for the bar it sits on, and falls
back to black or white only when the theme's own colour cannot be read there.
Before appearances could be worn this could never fire: `title_text` is white in
the theme the client ships and every bar in it is dark.

**`color_swap` let an unchanged role have its colour stolen.** This is the one
worth reading twice. The map from old value to new skipped a role whose colour
did not change - and then let the *next* role holding the same old value claim
it. The default theme draws both `text` and `title_text` white. Wearing a theme
whose text is also white but whose caption text is navy left `text` contributing
nothing and `title_text` taking white, so every label built from `text` was
repainted in the **caption** colour: navy on a navy window. Wearing a light
theme after that moved the navy on to the next theme's caption white, and the
chat window's topic line went white on near-white - invisible, and found by
decoding the PNG and discovering that twelve rows of it were uniform
background. A role now claims its value by being first whether or not it moves,
which is exactly right: if the first role keeps the colour, nothing built from
it should move either. `theme.py` is corrected the same way.

`tests/appearance_window.rs` drives the window through the real input path -
the Commands menu, the folder field, a double-click on a row - and reads the
colour off a label in the **connect box**, a window the picker did not build and
nothing rebuilds, because that is the only witness that can tell a walk from an
assignment. It was checked against a build with the walk removed: two of its
twelve fail. The tests that need `vendor/` print a line and return when it is
absent; the four that matter most - the unreadable file, the missing folder, the
KDX default, the setting that no longer resolves - need nothing but this
repository.

## The clipboard, and a URL out of a chat line

Four commands sat in `menu::DEFERRED` for the same reason and it was not a
protocol one. **`winit` 0.30 has no clipboard API** - its `event_loop.rs`
carries the maintainer's own `TODO(kchibisov): Remove cfg when the clipboard
will be added` - so `Copy All`, `Copy Name` and `Copy Description` had nowhere
to put anything, and `Open URL` had no way to reach a browser.

`kdx-gui/src/desktop.rs` is the answer, and it is a **process spawn**:
`pbcopy` / `wl-copy` / `xclip` / `xsel` / `clip.exe`, and `open` / `xdg-open` /
`gio open` / `cmd /c start`. The alternative was a crate - `arboard` or
`copypasta`, each pulling a per-platform stack of `objc2` or of `x11rb` *and*
`wayland-client` - into a workspace whose §"No dependencies, on purpose" argues
at length for having taken exactly one, and taken it only because a window
cannot be opened without the platform's help.

The case is not only "no dependency". **A clipboard owner in X11 is a process
that stays alive to serve the selection**, which is exactly what `xclip` is and
what a library linked in here would have to become; handing that to the tool the
desktop already ships keeps this client's lifetime simple. And half of it was
already the reference implementation's answer: `kdx_gui.py::open_url` spawns
`open`/`xdg-open` too. What it costs is a machine with none of the helpers
installed, where copying fails - **with a line naming what it looked for**,
which is a better failure than a silent one.

### Three things worth knowing

**A URL out of a chat line is a peer's bytes.** `desktop::open_url` refuses
anything that is not `http://`, `https://` or `ftp://`. `open` on macOS will
happily open a `file://` URL or an application's own scheme, and an argument
beginning with `-` can be read as a flag by the helper rather than as a URL.
Both are reachable from a line somebody else typed, so the check lives in the
function that hands the string to the operating system rather than at the call
site. `www.example.org` is opened as `http://www.example.org`, and the status
line names **what was handed over** rather than what was clicked - they differ in
exactly that case.

**The chat menu takes the vendor's shape again.** `_text_context` appends an
`Open <url>` item per URL in the line, up to three, and none when the line has
none; this was a single greyed `Open URL`, because a menu that changed shape with
the line under the pointer would only have made a missing feature harder to
find. `act::OPEN_URL + n` is the n-th URL, and the shell re-finds it in the same
context the menu was built from - both ends call `desktop::urls`, so they cannot
disagree about what a URL is. `URL_RE` is ported by hand rather than by pulling
in a regex engine for one pattern.

**`Refresh User List` sends nothing, and that is the whole finding.** Its seam
used to promise "108 over `NetCmd::Raw`; 101 comes back". §7.9 makes **108 Ping,
answered by 109 Pong**, and `kdx_gui.py::refresh_users` sends nothing either - it
re-renders the rows it already holds. There is no "send me the user list again"
request in this protocol. So the command writes the widgets from state, which in
a client whose widgets are only ever written from state is a redraw; it is kept
because the vendor's menu has it, and it says how many people it drew so that
pressing it is not indistinguishable from pressing nothing.

`tests/desktop_commands.rs` drives all four through the real input path, with a
`sh` script in place of `pbcopy` and of `open` (`desktop::set_helpers_for_test`,
which is `store::set_root`'s pattern): **a test must not replace the clipboard of
the person running it**, and must not fail on a machine with no `xclip`. The real
`pbcopy` is checked by `desktop`'s own round-trip test, `#[ignore]`d and run
deliberately - it saves the clipboard and puts it back. The tests pick the
SECOND URL in a two-URL line, because an off-by-one between the menu and the
shell is invisible when there is only ever one; and each one measures the open
popup against the items it is picking from, because a click that lands on the
wrong row would otherwise fail somewhere else entirely.

    cargo test -p kdx-gui --test desktop_commands     # captures/rust23/gui-chat-urls.png

## Voice, on the wire

`menu::DEFERRED`'s last two rows are voice, and their seam said it was "not in
this crate at all". That was true of the *audio device* and wrong about
everything else: §9 is `CONFIRMED` end to end, recovered from a capture between
two vendor clients with a 440 Hz tone fed into a virtual microphone. This slice
is the whole protocol, with no sound hardware anywhere near it.

    cargo test -p kdx-net --test voice_call      # a call between two of ours
    cargo test -p kdx-net --test voice_interop   # ... and one across to the Python
    cargo test -p kdx-net --test adpcm           # the codec, against captured audio

**A call is a second connection.** Voice does not ride the server link and does
not ride the DCC control link either: it opens another TCP connection to the
peer's DCC port (§9.2), exactly as a file transfer opens a second connection to
the server (§7.4). The two are told apart by the opener - 36 bytes at
`0x01100000` is a control link keyed with the guest key, 44 bytes at
`0x01100005` is voice - and voice is keyed by the **peer's SKPK**, the 48-byte
117 both sides send on the control link. Decoding the capture with the
*initiator's* SKPK yields nothing, which is what made an earlier extraction
attempt look like a dead end.

**The codec is standard 4-bit IMA/DVI ADPCM**, implemented from its published
description: `kdx-net/src/adpcm.rs`. Two things make it KDX's use of it, and
both were settled from captured audio rather than from a binary. The coder
state **resets every frame**, so frames are independently decodable - the
giveaway was statistical, since 95% of a frame's first four bytes are the two
maximum-magnitude nibbles, which is a predictor climbing from zero and not a
header. And nibbles are packed **high half first**: on loud frames both orders
decode to ~440 Hz, so `tests/adpcm.rs` runs on the **onset** frames, where the
wrong order lands between 26 and 375 Hz, and asserts that low-first does *not*
pass so the test cannot silently stop discriminating.

### One responder, in one place

`kdx-server`'s `accept.rs` carried the responder - the four messages of §4.1a
and the two rules that decide whether a vendor client logs in. It moved to
`kdx-net::accept`, because a DCC listener and a voice listener need the
identical bytes and `kdx-server` is a binary with no `[lib]`. The file had said
so itself since it was written: *"This module belongs in
`kdx-net/src/handshake.rs`… A DCC listener (kdx-gui) and a voice listener need
the identical bytes."*

§8.2 is why that mattered enough to do first. `impl/kdx/dcc.py` has **two**
responder paths, and "fixing one and testing through the other is how the
demanded-position rule appeared to still be broken after it had been found".
There is one driver here. `kdx-net::accept::accept_after_opener` exists so a
listener that had to read the opener before it could choose a key - which is
every DCC listener, since the key *is* a property of the opener - hands it back
rather than answering the last three messages itself.

What stayed in `kdx-server` is a server's policy: the admission gate, and the
one line in the operator's log when `/dev/urandom` could not be read.
`Limits::on_degraded_entropy` is a hook because a client answering one DCC call
has no operator's log and nobody reading it.

### The tests, and why there are two kinds

`tests/voice_call.rs` places a call between two of **our** endpoints: listen,
dial, swap SKPKs, open the voice link, 1000 → 1001 → 1002 → 1003, and 440 Hz
comes back out. It also has the negative that gives it meaning - a voice link
keyed with the **wrong** SKPK must not come up - because two clean-room peers
agreeing proves nothing if any key would have done.

`tests/voice_interop.rs` places one **across implementations**, both ways, by
driving `impl/kdx` in a subprocess. §8.2 is the reason: our DCC responder once
sent an accept "with nothing in it but subtype `0x10`", "our own client only
checks that byte, so peers of ours accepted each other and the fault stayed
hidden", and every real client refused it. So the interesting direction is the
one where **the Python dials us** and reads our accept - it checks the story
slice against the position it demanded, which our own client does not. Both
directions report 439.9 Hz.

That test found a bug, in the Python. `DCCServer(port=0)` advertised port **0**
in its SKPK, because it built the SKPK from the port it was *asked* for rather
than the one it got, so no peer could ever dial it back for voice. It never bit
in practice - the client only ever passes 10600 - and it took a test that asked
for an ephemeral port to see it. `impl/kdx/dcc.py` is fixed.

## Voice, out loud

The wire above carries PCM; this is where the PCM comes from and goes.

    cargo run -p kdx-gui --example audio_check      # does this machine's audio work?
    cargo run -p kdx-gui --example shot_voice       # captures/rust23/
    cargo test -p kdx-gui --test voice_window       # two clients calling each other

**The window is the protocol.** §9.3 is `CONFIRMED`: a peer refuses a call
unless its **Voice Controls window is open**, and says so in the 1001 -
`(0, 0)` accepts, `(100, 7)` refuses. That is the precondition that made every
earlier attempt at voice fail: §9.1 spent a day in front of *"An unknown error
has occurred (protocol breach). (ID 1/3)"* looking for a reply it had
mishandled, and the answer was that the clean-room peer had no such window so
the vendor's client aborted **before sending anything**. So opening the window
starts the DCC listener and makes this client answerable, and closing it stops
answering. That is not a design decision; it is read off the wire.

**A call is dialled, not picked from a list.** §8.2: outbound DCC in the vendor's
client "is reached through Connect... → Type, whose choices are Auto-Detect,
Server, **Client/DCC**, Tracker and GConsole. It is *not* in the user-list
context menu ... which is where this was looked for and not found for some
time." The one server-mediated route is 222/223 Get Chat DCC Addresses, whose
payload is unrecovered - a server answers a 222 with error `0x14`, because DCC
is peer to peer. So Voice Controls has a **Dial** box and the user list has no
voice command; putting one there would be inventing a route the protocol has
not got.

### The device, and no crate for it

`cpal` is the obvious answer and it is `arboard` again, with the same problem.
So, as `desktop.rs` does:

* **macOS** gets CoreAudio's AudioQueue by hand (`kdx-gui/src/audio_mac.rs`).
  It is in the system frameworks and needs no package, and the Python has been
  doing exactly this through ctypes since its own voice slice.
* **Everywhere else** gets a pipe to `parecord`/`paplay`, `arecord`/`aplay` or
  `sox`, which is what `impl/kdx/audio.py` does. macOS is the one platform where
  that cannot work: `afplay` plays *files*.

**It is in `kdx-gui` and not in `kdx-net`**, because `kdxd` is built from
`kdx-net` and `otool -L target/release/kdxd` printing `libSystem` and nothing
else is a claim this file makes. It is still one line, checked after the audio
landed.

There is `unsafe` here - a callback from a thread we do not own - so its three
rules are written down at the head of the file rather than assumed: the
user-data pointer outlives the queue and is reclaimed only after
`AudioQueueDispose`; a callback never panics, because unwinding into CoreAudio
is undefined behaviour and not an error message; and `Dispose` is synchronous,
which is what makes the first rule achievable.

### Checked on this machine

`audio_check` measures the device **without making a sound**: it pushes two
seconds of silence, watches `Sink::pending` drain, and reports the rate. A queue
that opens, accepts audio and never plays it is the failure that looks exactly
like success, and that number is what tells them apart. On the arm64 Mac this
was written on:

    playback: coreaudio ... drained 12288 samples in 1.21s = 10162 Hz (configured for 11025)
    capture:  coreaudio ... 21250 samples in 2.01s = 10579 Hz, level 0.0077, real signal
    through the codec: 5520 samples -> 2760 bytes -> 5520 samples
    correlation with what went in: 0.999

`tests/voice_window.rs` then puts a call between **two clients** - two Voice
Controls windows, a typed address, a click on Dial, a click on Call, a click on
Answer - and checks it comes up at both ends and dies at both ends when one hangs
up. It also checks the refusal, because the refusal is the part of §9.3 that
cost a day.

## The mesh

§9 on what a KDX conference is: *"in order for everyone in the conversation to
hear everyone else, they must connect to everyone else"*. **There is no
server-side mixing anywhere in this protocol** - the server's only part is
handing out addresses - so a three-way call is three voice links, each client
holding two of them and summing what arrives.

    cargo test -p kdx-net --test voice_call   # three nodes, three links, both ways
    cargo test -p kdx-gui --test voice_mesh   # and the client end of it

`call::Voice` holds N calls. **One microphone and one speaker for all of them**,
not a pair per call: two AudioQueue inputs on one device is at best a second
copy of the same audio, and a frame encoded once is the same bytes for
everybody, because §9.3's coder resets every frame and carries no per-peer
state. `mixer::Mixer` is the other end - a lane per peer, summed and **clamped**
rather than averaged, because dividing by the number of speakers makes everyone
quieter each time somebody joins and the last to arrive has made the rest
inaudible.

The lanes are never aligned and never will be: 1003 carries no timestamp and no
sequence number, so there is no way to know which of Bob's frames goes with
which of Carol's. Each lane contributes what it has and silence for the rest,
which is what a conference sounds like - somebody who has said nothing for a
second is silent, not absent.

### The limit, and it is the protocol's

**An inbound voice link says nothing about who is calling.** Its opener (§9.2)
is 44 bytes at version `0x01100005` with eight zero bytes where a transfer link
puts its owner's id (§7.4), and it is keyed with *our* SKPK, which is one per
listener and identical for every peer we handed it to. The only signal is the
source address.

That is exact where it matters - two people on two machines have two addresses -
and ambiguous behind one: loopback, or two people behind one NAT. So the client
**does not guess**. One candidate at that address: attributed. Several: the call
belongs to no row, every candidate is marked *"maybe on it"*, and `Conference`
will not call any of them, saying why. A second link from an address where every
peer is already on the call is refused, which is what stops a mesh growing a
duplicate edge.

The first version did guess - first free candidate - and three clients on one
machine attributed A's call to C, showed the wrong row in a call, and then
called A a second time. `two_peers_at_one_address_are_not_guessed_between` is
what that cost. The full three-edge mesh is proved a layer down, in
`kdx-net`'s `three_nodes_hold_a_full_mesh`, where each node dials whom it means
to and there is no attribution to get wrong: three links, three pitches, both
directions, nothing crossed.

### Two bugs the third client found

Neither was reachable with two.

**A quiet DCC link tore itself down.** `pump_control` treated a read timeout as
a dead link, so a control link - which says its SKPK and its identity and then
may say nothing for hours, because the conversation has moved to the voice
connection - ended after one timeout, took the call with it through `PeerGone`,
and looked from the window exactly like the other person hanging up. The voice
reader beside it had guarded against this since it was written. Found by three
clients holding a conference for longer than the handshake's timeout, which is
the first test here that ran for more than a few seconds.

**A call arriving during a conference was invisible.** The state line was one
match over `(port, calls, ringing)`, so with a call already up the ringing arm
was unreachable and the window said "in a call" and nothing else - in exactly
the state a mesh makes commonest, somebody joining a conversation that has
started.

### What is still missing, and it is not code

`Voice Conference With This Room` is the one row left in `menu::DEFERRED`, and
what it waits for is a **capture**. Driving the mesh from a chat room means
learning the room members' addresses, and §9 says the server hands those out
through **222/223 Get Chat DCC Addresses** - the one message in §8's
"still unresolved" list that is still worth work, and one a server answers with
error `0x14` because DCC is peer to peer. Nobody has captured two clients
exchanging it. Meanwhile the same conference is a few clicks away in Voice
Controls, which is where §8.2 says the vendor puts outbound DCC anyway.

## When to transmit, and which microphone

An always-on microphone is a **divergence from the vendor**, not a missing
nicety. §9.2 says so while explaining why a whole capture session recorded no
audio: *"neither client had a real microphone: PulseAudio's virtual source
produces silence, and **the clients transmit only when there is input** (the*
Transmit Only When Key Is Down *option implies a gate)."* And §9.3 names the
other half - a **Sensitivity** field in Voice Controls, which "does default to
100".

`kdx-gui/src/gate.rs` is that gate. Three modes: **voice-activated** (the
default, because it is the vendor's), **open mic**, and **push to talk**. Mute
beats all three, because it is the control somebody reaches for in a hurry.

**None of it is on the wire.** 1003 is a bare stream of ADPCM frames - no "I
have stopped talking" message, no flag in 1002 - so a gate is simply *not
sending*, and the peer sees a gap. That makes this the one part of voice
buildable from what is already known rather than from a capture, and it also
means nothing here can be checked against the vendor's bytes: the *number* is
theirs, the curve is ours, and `Sensitivity`'s doc comment says which is which.
100 is read as the **most** sensitive, since that is the only reading under
which their own default transmits anything.

**The level is measured before the gate, always.** `impl/kdx/voice.py` puts it
in three words - *"measured but not transmitted"* - and it is the difference
between a client that can be debugged and one that cannot: a meter that goes
dead when you mute yourself looks exactly like a microphone that has stopped
working. So the meter moves while muted, and the line beside it says *not
sending: muted*.

Two details worth their comments. The gate has **hysteresis** - it lets go lower
than it took hold - because a voice hovering at one threshold chatters the gate
every frame, and at 500 ms a frame is half a word. And it **holds open for
600 ms** after the level drops, because the tail of a word is quieter than its
middle.

### Push to talk is Control, and only while the window is focused

`kdx_ui` drops key releases at the platform layer (`app.rs`: `if event.state !=
ElementState::Pressed { return }`), so "is a key down" was not a question the
toolkit could answer. A printable key is contested anyway - `Key::Space`
activates a focused button and types into the Dial field.

Modifiers are neither. `ModifiersChanged` reports them going **down and up**,
nothing in this client acts on Control alone, and `Ui::mods()` now carries the
live state - the one place this toolkit exposes an input as state rather than as
an event, which its doc comment argues for rather than assumes.

**Losing focus lets go of everything**, and that line is load-bearing: a key
released while another application has the keyboard is a release this process
never hears, so without it somebody who holds the key and switches away has left
their microphone open with no way to know. It is deliberately not a *global*
hotkey; that is a platform API per platform, and this workspace has taken one
dependency.

### Choosing a device

§9 records the vendor's *Voice Settings* panel reporting "(no devices)" for both
input and output on a machine with no audio - so it lists both, and somebody
with a headset expects to pick it. **Neither `impl/kdx/audio_mac.py` nor
`audio.py` enumerates anything**; this is the one place this port goes past its
reference, and it goes there because a client that can only use whatever macOS
calls the default is a client an external microphone is invisible to.

`audio_mac.rs` asks CoreAudio directly - two more system frameworks
(`CoreAudio`, `CoreFoundation`) and still no package. On a stock Mac:

    microphones:
      Built-in Microphone  [BuiltInMicrophoneDevice]
      ...

**Stored by UID and not by name.** Two identical USB headsets give two devices
called the same thing, and a name changes with the system language, so a setting
written against one stops meaning anything.

**A device that has been unplugged is the commonest failure there is**, and it
used to fail late and uselessly: `AudioQueueSetProperty(CurrentDevice)` accepts
a UID that names nothing, and the complaint only arrives at `AudioQueueStart` as
`-66680`, which prints as a number and four dots. The UID is checked against the
live list first, so the sentence is *"that microphone is not connected"*. Then
the client **falls back to the system default and says which** - because
refusing to open anything leaves somebody mute in a call they have answered, and
quietly using the laptop microphone sends the room to people who think they are
on a headset.

Changing a device applies to the **next** call: an AudioQueue's device can only
be set while the queue is stopped, so doing it under a live conversation would
mean tearing both queues down. The window says so rather than pretending.

    cargo run -p kdx-gui --example audio_check     # lists devices; KDX_MIC=<uid> picks one

## The server browser — finding a server you do not know about

§7.9a is `CONFIRMED`, recovered by running a **tracker**, a server and the
original client together and tapping the client: a tracker is a third Haxial
program, `KDXTrackerServ`, that keeps a directory of servers on TCP 10800.
`kdx-net/src/tracker.rs` has had the codecs and their tests since that slice,
and `kdx-cli` has been able to read one - but the connect box has carried a
label reading *"A tracker is a directory of servers — a later slice"* ever
since, with the layout space kept so nothing would move when it arrived.

    cargo run -p kdx-gui --example shot_tracker   # captures/rust23/
    cargo test -p kdx-gui --test tracker_window

**It is not a session.** A tracker takes no login - the link is the 36-byte
no-login opener of §8 keyed with the **guest key**, because "the manual's
instruction to leave login and password empty is literal" - and it answers
exactly two questions: 700 *what groups are there* and 702 *what is in this
one*. So `trackers.rs` is a request/response worker holding one connection,
closer to `transfer.rs` than to `session.rs`, and `connect::submit` answers a
ticked Tracker box **before** it builds a dial, since running the fields through
`read_dial` would refuse an address for a login it does not need.

**Two lists, because that is the shape the directory has.** A flat list would
have to ask for every group up front and could not show the Count column the
vendor's client has. Clicking a group asks for its servers - by NAME, because a
702 names the group in its payload and a row number means nothing to a tracker.

**Two columns say what they are worth.** *Users ~* carries a tilde because the
count follows the server's UDP registration, which repeats about every seven
minutes: "a listing showing the wrong number of users is the protocol working as
designed". And the date column is headed *Online since* rather than being called
a fact, because which time that stamp is remains `TrackerServer::timestamp`'s
reading of the evidence rather than something §7.9a states.

**Connecting goes through the connect box**, as the address book does: one place
knows how to turn an address into a session, and a tracker lists servers that
want an account, so the login boxes belong in front of somebody first.

### Tested against the vendor's own tracker

`tests/tracker_window.rs` stands up a listener that answers the §8.1 handshake
with `kdx_net::accept` on the guest key and replies with
`captures/tracker/trk-701-populated.bin` and `trk-703-oneserver.bin` - two of
the handful of files in `captures/` committed on purpose, off a real
`KDXTrackerServ` with a real server registered in it. The client is driven at it
through the connect box with real clicks, and what comes out is the stock
tracker's eight groups with General's single server, that server's address, and
its stamp reading 2026 under the 1900 epoch.

The fake tracker **echoes the request's frame reference**, which is the thing
§7.9a marks `CONFIRMED` and the Python does not do - "the vendor client numbered
its requests `0c75bd81/82/83` and each 701/703 came back carrying the number of
the request that asked for it". Checked by making it answer with its own
reference instead: the groups then never arrive, which is exactly the failure a
client without that correlation would have against a busy tracker.

## Reaching a client behind a router — UPnP

Voice works, and behind a home router nobody can call you. §8's DCC listener
binds a port, the SKPK advertises it (§9.2), and the whole of that is true and
useless from the outside: the router has no rule sending that port anywhere. The
original client has a switch for this — **"Configure UPnP Router for DCC"** —
and a **UPnP Journal** window to say what happened, and so does this one.

    cargo run -p kdx-gui --example shot_upnp      # captures/rust24/
    cargo test -p kdx-net  --test upnp            # the protocol, against a stub gateway
    cargo test -p kdx-gui  --test upnp_window     # the client, against the same

**None of this is KDX and none of it is anybody's secret.** `kdx-net/src/upnp.rs`
is written against the published UPnP Internet Gateway Device standard; nothing
in it came out of a binary and nothing in it is in `protocol.md`. The clean-room
boundary does not apply because there is nothing on the far side of it. What is
KDX's is the reason: `dcc.rs` cannot be reached from outside a NAT without it.

It lives in `kdx-net` and not in the client because both programs have a use for
it — a client needs its DCC port reachable, a server needs its listening port
reachable — and because it costs a binary that never calls it nothing.
`otool -L target/release/kdxd` still prints one line.

**There is no HTTP client and no XML parser in `std`, and there is not going to
be a crate for either.** So the module carries the smallest version of each that
does the job: `get` and `post` speak enough HTTP/1.1 to fetch a description and
send a SOAP body (no redirects, no HTTPS, no keep-alive, no auth — a gateway is
a device on the local network answering plain HTTP on a port it advertised), and
`service_in` scans the description for one element rather than building a tree.
Chunked bodies *are* decoded, because routers send them.

### Two deliberate differences from the original

* It also accepts **WANPPPConnection**, which is what a router on a PPPoE line
  offers instead of WANIPConnection. The original ignores those routers.
* It **removes the mapping** — when Voice Controls closes, when the setting is
  turned off, and on the way out. The original leaves its rules on the router
  for ever, which is how a laptop that joins a different network every week
  becomes somebody else's problem. `Router::unmap_now` is the one thing here
  that blocks the UI thread, for at most 1.2 s, and its doc says why: at exit
  there is no thread left to join and a daemon worker would simply die with the
  process.

### Every failure here is somebody else's router

No router, an old router, UPnP switched off, or a router that refuses because
another machine already holds the port — all ordinary, none of them a reason to
stop listening (a peer on the same LAN can still call), and none of them
something this client can fix. So nothing fails loudly; it writes a stamped line
into a `Journal` and the window shows it. The one that earns the window is the
refusal: a taken port comes back as **HTTP 500 with UPnP error 718** buried in
the body, and a client that only read the status would say "it did not work" and
nothing more. `tests/upnp.rs` pins that path, and pins the eight `AddPortMapping`
arguments in the order the standard gives them — including the empty
`<NewRemoteHost></NewRemoteHost>` a router refuses a body for leaving out.

### A test suite must not multicast onto somebody's network

`upnp::Search` has three states, not a bool and an address. `Network` is the
SSDP group; `At(addr)` is a stub gateway on loopback, which is the only reason
`discover` takes a `to` in either implementation; and `Nowhere` is what
`Client::new_headless` sets — because a test or a screenshot must not send
discovery packets onto whatever network the machine running it happens to be on,
and that must not be reachable by flipping the user-facing setting back on.
`tests/upnp_window.rs` stands a gateway up on loopback that answers SSDP and
then HTTP, and drives the client at it with real clicks.

What that test pins, beyond "it works": that the port asked for is **the one the
listener actually bound** and not the one it wanted (10600 is often taken, and a
rule for a port nothing is on is worse than no rule — the test takes 10600 first
so the assertion means something); that turning the setting off gives back the
rule already held rather than merely stopping future asks; and that a client that
has quit has left nothing behind on the router.

### Two things the picture showed and the code did not

Rendering it is what found both. The state line read *"answering · answering on
port 10600 · forwarded"* — a stutter, because it was built arm by arm from a
match whose zero-call arm already said the word; it is a list of independent
clauses joined now. And the journal read *"Received good discover reply."*
twice for one router, because two M-SEARCHes go out (one per service) and a
gateway that offers both answers both. Deduplicating the location was never the
problem; saying it twice was.

## Launch (420) — the one command that acts outside this client

Every other write in the file browser changes a file on somebody's server. 420
asks that server to **run** one, on its own host. §7.11 is `CONFIRMED` about the
message — an 8-byte zero header then the **full item path**, under its own
correction that an earlier probe used the parent-plus-name shape every other
item command takes — and explicit about what it is.

    cargo test -p kdx-net    --lib files::tests::a_420
    cargo test -p kdx-gui    --test fileops_window launch
    cargo test -p kdx-server --test fileops_live  launch

**It is on the menu and not on the button row.** `kdx_gui.py` puts a `Launch`
button in the browser at `(6, 380)`; here it is one item in a group of its own,
separated on both sides so a slipped pointer coming off `Delete…` lands on a
separator. It is offered on a file and never on a folder or on empty space, and
the handler refuses a folder again a menu and a listing later, because a listing
can change between the two.

**The box says where.** Somebody who has spent an afternoon double-clicking
files in a browser reads "Launch" as "open this on my computer", and it is the
opposite — so the confirmation names the item, says *"This executes on the
server, not on your computer"*, names the host and port, and makes **Cancel**
the default. It reports *"launch requested"* and not *"launched"*: §7.11 says
the server accepts with a kind-0 reply and that whether the process actually
spawns was never verified.

**`kdxd` refuses every 420 it is sent**, whoever sends it — `impl/kdxsrv`'s
decision and its wording, *"a server that executes what a client names is a
remote shell with extra steps, and nothing in this project needs one."* The
refusal is the same `1/20` an unprivileged account would get, so a client
behaves exactly as it does against a stock server that has said no; a new error
code would be inventing protocol to describe a policy. The body is parsed
anyway, and only so the log can name the item somebody tried to run.

The live test grants `launch_programs` explicitly — `--account
boss:bosspw:admin+launch_programs`. It did not, at first, and a mutation putting
a privilege check back in place of the refusal **did not fail it**: the stock
Administrator class does not carry that bit (byte 10 of `STOCK_ADMINISTRATOR`
is `0x80`, the bit is `0x20`), so an administrator alone would be refused by a
privilege check as readily as by a policy, and the test proved nothing.

### Two things this slice found by looking rather than by running

**`fileops::Action::server()` ended in `_ => None`.** The new variant therefore
compiled clean and returned `None`, so the shell dropped the frame: the window
opened, the button clicked, the form closed, and nothing went on the wire. Both
that function and `Action::request()` now spell out the variants that carry no
server and no request, so the next one added has to fail to compile instead.

**The warning line could not be read.** It was drawn in `accent_hi` — the
Python's choice — which in the shipped theme is a dark red on a dark grey body.
`Color::readable_on` is `caption_on`'s arithmetic moved into `kdx-ui` and made
public: a colour is returned untouched wherever it works, and replaced by black
or white only where it cannot be read. That matters more with a hundred `.hap`
themes than it did with one, and this is the second time the picture found it —
the first was an inactive window's caption in `captures/rust23`.

## Building the client on macOS

    ./build-macos-app.sh            # from rust/. Compiles AND packages.
    ./build-macos-app.sh --open     # ... and launches it.

That is the whole build. It produces `target/release/KDX.app`: the release
binary, an `Info.plist`, a `PkgInfo` and a `KDX.icns`, laid out the way macOS
wants them.

**Why there is a bundle at all.** Run as a bare binary, the client appears in
the Dock as `kdx-gui` with the generic executable icon, because on macOS an
application's name and icon come from the bundle around the binary. `KDX.app`
is what makes it *KDX*, and `NSHighResolutionCapable` in the plist is the other
half: this client renders at the display's own scale factor - `RasterSurface`
owns one `scale` and `app.rs` sets it to the display's - and a bundle without
that flag has its 1x output stretched to 2x by the window server. Every
hairline bevel the toolkit draws, blurred, on the one kind of screen that could
have shown them.

**Why it is one script and not two.** A stale bundle is worse than no bundle:
it launches, it looks right, and it silently runs yesterday's binary, and the
mistake has no symptom until somebody spends an afternoon on a bug they already
fixed. So packaging is not a separate step anyone can forget - the script
compiles and then packages, and there is no way through it that produces one
without the other. `plain cargo build --release` still works and is still
useful, but it leaves the bundle behind; that is the reason this script is the
documented build.

Re-running it on an unchanged tree takes about half a second and writes
nothing: every file is compared by CONTENTS before being copied, so mtimes do
not move, `iconutil` does not run, and the bundle is byte-identical to the one
before. The same test repairs a bundle whose executable is wrong even when
nothing in the tree changed. `captures/rust19/macos-bundle.txt` is that
demonstrated rather than claimed, along with what `lsappinfo` calls the two
processes when the bare binary and the bundle are running side by side.

The version comes out of `kdx-gui/Cargo.toml` and is written down nowhere else.
There is no `codesign` step: the linker already gives the binary the ad-hoc
signature Apple Silicon requires and `cp` preserves it, so the bundle launches;
signing the *bundle* would rewrite the executable inside it on every run and
make "did anything change?" undecidable. A notarised, distributable build is a
different job for a different script.

### The icon is drawn by the client's own rasteriser

`kdx-gui/examples/appicon.rs` renders the wordmark at every size an `.icns`
needs - 16 through 1024, 1x and 2x, ten files at six distinct sizes - and the
script hands them to `iconutil`, which ships with macOS and so is not a
dependency. There is no artwork file in this repository. The icon is drawn by
`kdx-ui`'s `RasterSurface` out of `Theme::default`'s palette, which means it
cannot drift from the client: change the theme and the Dock icon changes with
it, because there is no second copy of the colours.

**The mark is ours.** Haxial's own is almost certainly still under copyright -
abandonware is not public domain - and reimplementing a *protocol* from
observed behaviour is a different act from reproducing somebody's logo. Nothing
here is traced from a vendor screenshot. What is taken is an era and a palette:
a chamfered panel standing proud, a sunken plaque inside it, and `K D X` in
`accent_hi` red, bevelled the way `Surface::bevel` bevels everything else -
lit top-left, shaded bottom-right. The letters are convex quadrilaterals in a
space where the cap height is 1.0, so one description serves every size.

Three per-size rules, and each is one number in that file: the stroke widens at
small sizes until it is at least 1.25 px (a thinner one falls between pixel
centres and a K loses its leg), the bevel is dropped below a 3 px stroke, and
the plaque is dropped below a 56 px tile. 16 px is three letters across sixteen
pixels and it looks like it; `captures/rust19/app-icon-small.png` shows the
small sizes magnified, which is the only way to judge them.

    cargo run -p kdx-gui --example appicon        # the evidence sheets

**The sidebar's logo well still uses the plain `K D X` label.** The wordmark
would be better there - it is bolder, it fills the well, and it would tie the
sidebar to the Dock icon - and `captures/rust19/sidebar-wordmark.png` shows the
two side by side and magnified so the claim can be judged. It is a change to
`shell.rs`, which was not this round's to make.

## No dependencies, on purpose - and the one crate that cannot keep it

`kdx-proto`, `kdx-net`, `kdx-cli` and `kdx-server` have **none**, including for
SHA-1, which is forty lines of a published standard carried in `src/sha1.rs`.
A KDX binary that needs a package manager to build is not the thing being aimed
at. `otool -L target/debug/kdxd` prints `libSystem` and nothing else.

`kdx-ui` cannot keep it, because a window and a font rasteriser are not in std.
It takes exactly three crates, all with `default-features = false`, each argued
by name in `kdx-ui/Cargo.toml`: **winit** (a window and its input), **softbuffer**
(a CPU-drawn `u32` buffer to the screen, in the `0x00RRGGBB` word format that is
already our `Color`), and **ab_glyph** (a TrueType outline to a coverage bitmap,
chosen over fontdue because it separates measurement from rasterisation). No GUI
framework, no canvas library, no async runtime, no image decoder.

The trimmed feature sets are not cosmetic. winit's default `wayland-csd-adwaita`
drags in `sctk-adwaita`, which drags in `tiny-skia` - a complete 2D rasteriser,
arriving by the back door to draw a Wayland title bar we draw ourselves. Turning
it off, with `kms` off in softbuffer, removes thirteen crates from the Linux
tree: `sctk-adwaita tiny-skia tiny-skia-path arrayref arrayvec strict-num drm
drm-ffi drm-fourcc drm-sys linux-raw-sys bytemuck_derive syn`. Measured today,
transitive crates per build target, this crate excluded:

    cargo tree -p kdx-ui -e normal --target T --prefix none \
      | sed 's/ (\*)$//' | sort -u | wc -l

| | macOS | Linux | Windows |
|---|---|---|---|
| default features | 39 | 79 | 20 |
| as specified | 39 | **66** | 20 |

The saving is entirely Linux; on macOS and Windows the flags change nothing, and
the feature trim is worth keeping anyway. **The `sed` matters** - without it the
`(*)` already-printed markers are counted as separate crates and every figure
comes out about a third too high.

A shared workspace `Cargo.lock` does not put a dependency into a binary, so the
other four crates are unchanged and it is shown rather than claimed:
`cargo tree -p kdx-proto -e normal` is one line, and `kdx-server` resolves to
`kdx-net -> kdx-proto` and nothing else. `kdx-ui`'s own binary links Apple's
frameworks on macOS and libc plus dlopened X11/Wayland on Linux - nothing
third-party either way. That is a real change of character and it is the price
of a window.

**`kdx-gui` keeps the rule too, and it cost something to keep - twice.** The
clipboard and the URL opener were the first place a crate was the obvious
answer: `arboard` alone would have added an `objc2` stack on macOS and both an
`x11rb` and a `wayland-client` one on Linux, to a client that already links a
window toolkit. `kdx-gui/src/desktop.rs` spawns the desktop's own helper
instead, which is what `impl/kdx_gui.py::open_url` already did for half of it.

**Audio was the second**, and `cpal` is that story again. `kdx-gui/src/audio.rs`
pipes raw PCM to `paplay`/`arecord`/`sox` where those exist, and
`kdx-gui/src/audio_mac.rs` calls CoreAudio's AudioQueue directly on macOS, which
ships no command-line tool that takes PCM on stdin. Both are system frameworks
or programs the host already has; neither is a package.

**And `kdxd` is unaffected, which was the constraint.** Audio is in `kdx-gui`
and not in `kdx-net` precisely so that the line below stays true, and it is
checked after every slice that touches the network crate:

    $ otool -L target/release/kdxd
    target/release/kdxd:
            /usr/lib/libSystem.B.dylib

On Linux the same check is `ldd`, and the same answer: libc, libgcc_s and the
vdso, which is what a Rust binary that links nothing third-party looks like
there. Measured after the upload half landed, since that is the slice that put
file writing into the daemon:

    $ ldd target/release/kdxd
            linux-vdso.so.1
            libgcc_s.so.1 => /usr/lib/libgcc_s.so.1
            libc.so.6 => /usr/lib/libc.so.6
            /lib64/ld-linux-x86-64.so.2

The three DejaVu 2.37 faces in `kdx-ui/fonts/` are `include_bytes!`d into the
binary (1.8 MB). They are freely-licensed third-party assets, not vendor
binaries, so they live in git; `fonts/LICENSE-DejaVu.txt` is the upstream notice
verbatim, which is what the Bitstream Vera licence asks for.

**Every text-bearing golden image is pinned to the `ab_glyph` version and the
font bytes together**, so a bump to either invalidates all of them at once. The
non-text goldens (`raster-geometry`, `widgets_menu_icons`) are kept separate
precisely so a font bump cannot mask a geometry regression.

## How it is checked

Three layers, weakest to strongest:

1. **Round trips.** Encrypt then decrypt, encode then decode. Catches nothing
   but self-consistency, which is why it is not the point.
2. **Vectors from the Python** (`tests/vectors.txt`). `impl/kdx/` is checked
   against the vendor binaries in *both* directions - our client drives their
   server, their client drives our server - so agreeing with it is not
   agreeing with ourselves. Regenerate with `python3 rust/gen_vectors.py`.
3. **A real captured session** (`tests/capture.txt`), and for `kdx-net` a
   **live login** to the vendor's server. A session context and
   the frames that went with it, produced by the vendor's own binaries. The
   Rust decodes the 576-byte user-list frame and finds inside it the exact
   payload the vendor client logged building.

`tests/capture.txt` is **gitignored**, like `captures/` itself: those are the
vendor's bytes and this repository does not redistribute them. The test says
`SKIP` when it is missing rather than passing quietly.

    cargo test              # all of the above
    cargo clippy --all-targets

For `kdx-ui` there is a fourth layer, because a toolkit's output is a picture:
**golden images**. `Buffer::hash` is FNV-1a over the pixels and `Buffer::write_png`
is a hand-rolled PNG with stored deflate blocks, so neither needs a dependency.
`assert_golden` never rewrites the expected value - on a mismatch it writes
`target/golden/<name>.png` and fails with that path, and `KDXUI_GOLDEN=write`
prints fresh hashes for you to paste in deliberately, having looked at the
pictures. Everything except "does a window appear" is testable with no screen:
`NullSurface` measures and draws nothing, and `Ui::render_once` draws a whole
desktop into a buffer with no window and no event loop.

    cargo run -p kdx-ui --example integration_shot   # the whole toolkit, headless

## Porting rules

* **`protocol.md` stays the specification.** The Python was written from it;
  the Rust is a port of that Python, which is not the clean-room boundary -
  the boundary is between vendor *analysis* and any implementation, and both
  implementations sit on the far side of it.
* **Constant tables ship as data.** `kdx-proto/tables/*.bin` are the vendor's
  constants the way a CRC polynomial is a constant. The two JSON tables in
  `impl/kdx/tables/` become `.bin` here so the crate needs no JSON parser.
* **Anything the port gets wrong must fail loudly.** `decode` returns `None`
  rather than a half-read frame, and a header length that overruns its frame
  is refused - that field arrives from the network.
