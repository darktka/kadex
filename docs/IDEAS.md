# Ideas: what to add beyond the original client

The recovery work has a natural end — a client that does what KDX did. This
file is about what comes after, for two audiences: the BBS community that still
runs KDX servers, and small private groups (a family, a club) who want a
self-hosted place to talk and keep things.

The rule throughout is **backwards compatibility**: an original 1.620 client
must keep working against anything we build. In practice that sorts every idea
into three kinds, and each entry below says which it is.

| Kind | Meaning |
|---|---|
| **local** | Our client only. The wire never changes; original clients cannot tell. |
| **convention** | Rides inside existing text fields. Original clients see plain text — readable, just unadorned. |
| **new surface** | A new program beside KDX (gateway, bot, tracker, server). The KDX protocol itself is untouched. |

Nothing here proposes changing the KDX wire format. That is the one thing that
would split a community of a few hundred people.

---

## 0. Before any of it: don't expose a server raw to the internet

Not a feature, but it outranks every feature for private use.

The transport is 2004-vintage and we have read all of it: the session key is
unsalted `SHA1(password)` (§4.4), the block cipher runs in **ECB**, the
handshake header is obfuscated with a **fixed XOR** anyone can undo (§4.1a), and
the login token proves knowledge of the password *hash* — so a captured hash is
a login, for ever, on every server that account uses.

The fix costs nothing and breaks nothing: run KDX inside **WireGuard or
Tailscale** and do not publish 10700. Everything below assumes that.

---

## 1. Local: cheap, invisible to the wire, high daily value

- ~~**Persistent history.**~~ **Built** (`impl/kdxlog.py`, Commands → History).
  Chat and private messages are appended to plain tab-separated files under
  `~/.kdxui/history/<address>/`, the tail is replayed into a window when it
  opens, and everything is searchable. Keyed on the **address**, not the
  announced name, which a server can change at will. News is not logged: the
  server keeps it already.
- **Notifications and unread state.** Desktop notification on a private
  message, a mention, or an incoming call; unread markers per chat window and
  in the Dock.
- **New-news badging, nearly free.** The 606 group record carries a **message
  count** (§7.2), so "is there anything new in Household?" is one small request
  and no message fetch. Compare the count with what we last read.
- **Font scaling and a high-contrast theme.** `kdxui.theme` is pinned at 9pt.
  If people of varied eyesight are meant to use this daily, a size control is
  probably the single largest satisfaction gain in this document.
- **Auto-reconnect with backoff** and a visible connection state. A home server
  on a domestic line will drop.
- **A download folder you can choose**, and Save As. Currently hardcoded to
  `~/KDX-Downloads`.
- **Address book groups**, connect-on-start, and a per-entry identity so you can
  be "dad" on one server and something else on another.
- **Transfer queue** with retry. It must say **restarting**, not resuming: the
  412 header has no offset the server honours (§7.4), which we established by
  testing six placements. Uploads genuinely resume; downloads genuinely cannot.

## 2. Convention: structure carried inside ordinary text

KDX chat, news and messages are plain UTF-8. Anything encoded *in* the text
stays compatible — our client renders it, an original client sees text. This is
the same trade already made for Markdown in news and chat.

- **@mentions.** Highlight and notify. Nothing but text.
- **Shared lists on news — the best fit for a household.** A newsgroup per list
  ("Shopping", "Chores", "Holiday"), one message per item, with a small
  convention in the body that our client draws as a checklist with an assignee
  and a due date. On an original client it is still a perfectly readable post.
  A task manager with no protocol invention, stored by a server that already
  does storage, backups and access control.
- **Presence and status.** A user record carries two strings beside the name
  (§6.1) which we already parse. Away/busy/"at work", set automatically on
  idle. This one is *protocol-visible*: original clients see it too.
- **Inline images in news.** Reference a file in the server's file area; our
  client fetches small ones and draws them. Photos for a family, screenshots
  for a BBS.

## 3. An IRC gateway — both directions

The original had one, per the manual's chat-room settings:

> **Make IRC Gateway:** This feature allows a KDX chat room to become a
> gateway/portal to an IRC chat room, allowing KDX and IRC users to
> communicate. To use this feature, you must supply BOTH the address of an IRC
> server and an IRC channel.

So the original is **outbound and server-side**: the KDX *server* joins a remote
IRC channel and relays a room into it. Two gateways are worth building, and
they solve different problems.

### 3a. Outbound: a KDX room mirrored into a remote IRC channel — **built** (`impl/kdxrelay.py`, `docs/IRC-RELAY.md`)

What the original did, but as a **bot** using our own library, which means it
works against the **stock vendor server** with no server change. Join a KDX
room, join an IRC channel, relay both ways.

Worth doing because it costs little and restores a feature the community had.

### 3b. Inbound: we *are* an IRC server — **built** (`impl/kdxirc.py`, `docs/IRC-GATEWAY.md`)

The more valuable half, and where the extensions belong. Real IRC clients
(including phones) connect to our gateway, which holds a KDX session per user.
This is how a 2026 person joins a 2004 server without installing anything
unusual.

**TLS belongs here and is free.** The IRC leg is entirely ours, so wrap the
listener in `ssl` and offer **SASL** (with **NickServ** as the familiar
fallback). It changes nothing about KDX and gives every IRC client an encrypted
connection. It does *not* protect the KDX leg — that is what the tunnel in §0
is for, and the gateway should say so rather than imply end-to-end safety.

**NickServ / SASL is real authentication, not decoration.** The gateway should
not invent identities: `IDENTIFY` (or SASL PLAIN) takes a **KDX account and
password**, and the gateway opens the KDX session *as that user*. Then server
permissions, account class and the file area are all genuinely theirs. An
unidentified IRC user gets guest, exactly as a guest KDX login would.

**Channel status maps onto something KDX already has.** KDX rooms carry
per-account-class access (who can see a room, who may send to it), and accounts
carry a privilege bitmap (§7.5, §7.8). That maps cleanly:

| IRC | KDX |
|---|---|
| `@` op | administrator class, or kick/broadcast privilege |
| `%` halfop | a class with moderation but not administration |
| `+` voice | may send to this room |
| no voice, channel `+m` | may see the room but not send |

That is not a cosmetic mapping — it means an op badge in IRC reflects a real
permission on the server, and `/kick` can call the real one.

**Details that will bite, worth deciding early:**

- **Names.** KDX names allow spaces, punctuation and UTF-8, and run long
  (`-=Welcome to L00ph0le's Lounge=-` is a real user). IRC nicks allow none of
  that. Needs a documented, stable mangling and a map back, so replies reach
  the right person.
- **Topic** maps directly — KDX has Set Chat Topic (209/210) both ways.
- **Kick** exists on both, but KDX's is *server-wide*, not per-room. `/kick`
  should either refuse or warn loudly; it is not the same verb.
- **Interview Mode** (the room flag that suppresses join/leave noise) is
  roughly IRC's quiet channel; honour it rather than flooding the channel.
- **Formatting.** Our Markdown renderer can emit mIRC codes (`\x02` bold,
  `\x1D` italic) outbound and parse them inbound — the two dialects line up
  better than expected.
- **Colours.** Every KDX user picks a foreground and background (§6.1). Those
  can become mIRC colours, so people keep their identity across the bridge.
- Files and voice have no IRC equivalent. Announce uploads and new news posts
  as channel notices; do not pretend to bridge transfers.

## 4. Bigger levers — *new surface*

- **Bots.** The library makes them small: a greeter, a file indexer, an
  RSS-to-news feeder, a backup announcer, the §3a IRC relay. Nobody could write
  these before without reimplementing the protocol, which is exactly what this
  project just did. Highest multiplier per hour of work.
- **A web/phone client via a gateway.** A WebSocket↔KDX bridge and a small web
  UI. For a community whose real problem is that everyone is on a phone, this
  is the difference between alive and nostalgic.
- **A tracker of our own.** 700–703 are fully recovered (§7.9a) and a
  clean-room tracker would serve *real* KDX clients; trackers are how servers
  are found and few remain. Honest catch: server self-registration is a UDP
  datagram under a key we have not identified, so a first version needs servers
  added by hand or through a side channel.
- **A clean-room server.** The largest item and the one that unlocks the
  "management tool" framing — quotas, real ACLs, structured storage, a web
  view — all without touching the client protocol, because we would own both
  ends. Everything needed is in `protocol.md`; what it costs is time.

## 5. Deliberately not doing

- **Changing the wire format.** No "KDX 2" handshake, no TLS on port 10700, no
  compression negotiation. It splits the community and buys little. The one
  version worth revisiting later is an *opt-in* encrypted transport on a
  separate port, where two of our clients upgrade and originals simply do not.
- **Pretending downloads resume.** They do not (§7.4).
- **Silent lossy conversions.** If a bridge cannot carry something — a file
  transfer, a voice call, a 40-character name — say so rather than mangle it.

## 6. Known small gaps in what exists today

- ~~**The MOTD cannot be set.**~~ Done: the greeting section is decoded (§6.7a)
  and settable from the client's Server Settings, verified against a real
  server.
- ~~**Voice is one-to-one.**~~ Done: the conference mesh is built (§9), with a
  Voice Information window, and Windows/macOS have native audio backends.
  **macOS is verified on hardware** (`analysis/audio-macos.txt`); Windows is
  not, and `impl/audio_check.py` plus `docs/WINDOWS-AUDIO-TEST.md` is what settles
  it when a PC is available. UPnP now asks the router for the DCC port, as the
  original client does.
- ~~**Folder-access privileges are stored but not enforced.**~~ Done: listing,
  downloads, uploads and the management operations each check the privilege
  that names them (§7.8).
- ~~**422 Volume Info**~~ — resolved: it is not a request at all. The server
  only ever pushes it and never compares against it (§7.11), so there was never
  a payload to find.

## 7. If it were me, in order

1. Font scaling, notifications, persistent history — a weekend, transforms
   daily use
2. Presence and @mentions — small, and original clients benefit too
3. Shared lists on news — the household tool, no protocol invention
4. The inbound IRC gateway with TLS and SASL/NickServ — the widest reach per
   unit of work, and it makes the thing usable from a phone today
5. Bots, then the web gateway

## 8. The compiled rewrite — decided: Rust, timing deliberate

**Decision (2026-08-19): Rust**, when the time comes. Chosen over Go and Zig
because the self-drawn toolkit maps directly onto a raw pixel buffer — our
`Surface` already *is* "draw rectangles, text and lines into a buffer", which is
`winit` + `softbuffer` with almost no adapter — and because a true single binary
with no runtime is the whole point of the exercise. Go would port faster and
cross-compile more easily for the *server*, but its client GUI needs cgo, which
undoes exactly the download-and-run property being chased.

Intended shape:

```
kdx-rs/
  kdx-proto/   cipher, keysched, frame, handshake, records
  kdx-server/  the daemon, one static binary
  kdx-cli/     scriptable client, useful on its own
  kdx-gui/     winit + softbuffer + a port of kdxui's Surface
```

**Why the port is a reasonable risk now, and would not have been earlier.** The
protocol is confirmed in *both* directions — our client drives the vendor
server, the vendor client drives our server through login, files, news,
accounts, downloads and uploads — so a port has an oracle to check itself
against rather than a hope. And the verification transfers: `captures/` holds
307 files and 15 MB of real bytes, the byte-vector tests port to any language
unchanged, and the differential harness (`tools/mitm/`) can put a Rust
implementation and the Python one either side of the same socket, which is how
the accept-slice rule was found in the first place.

**Why not yet.** The GUI is 6,843 of ~12,700 lines — over half — and it is the
part with the least protocol risk and the most porting cost. Porting it while it
is still changing shape pays for every change twice. The conditions worth
waiting for, in rough order of importance:

1. **Alpha-testing settles.** Every session so far has added or reshaped
   windows in response to real use. That is exactly the right way to build the
   client and exactly the wrong time to port it. When a testing round produces
   only bug reports rather than "it should also…", the shape has converged.
2. **The server stops being a moving target.** Folder access (1100–1107) and
   chat administration are unimplemented, and the account-class privilege bits
   for the editor's Accounts / News / Server sections are unmapped (§7.5) — each
   is one capture of the same kind that recovered the other nine.
3. **The remaining `OPEN` items are closed or judged irrelevant.** Eight are
   left; most are small (logins over 8 characters, Date Online, 422 Volume
   Info), and 422 has already survived a deliberate decision not to chase it.
   The one that would genuinely matter to a compiled client is the DCC
   responder (§8.2), since it gates being *called* rather than calling.

None of these blocks starting `kdx-proto` on its own — the core has been stable
for a while and is the least likely thing to move. They block porting the GUI,
which is where the effort actually is.


## 9. The remaining protocol unknowns, triaged (2026-08-19)

The eight `OPEN` items were audited. **Three were the same already-answered
question** — 422 Volume Info — left marked open in three places while the answer
sat further down the document: the server binary only ever *pushes* 422 and
never compares against it, so it is a message the server sends, not a request
anything can satisfy. Those are now `SUPERSEDED`. One more (the clean-room DCC
responder) was closed outright.

What is genuinely left, in the order worth doing:

1. **Logins longer than 8 characters** (§4.1a). 9 and 17 characters
   authenticate; 13 was refused at every field size and low byte tried. This
   needs no GUI — it is a sweep of our client against a local vendor server, so
   it is the cheapest remaining item and the only one that affects real users
   (an account name of an awkward length simply cannot log in).
2. **The rest of the account-class privilege bits** (§7.5). Nine are mapped, the
   method is proven and repeatable — point the original client at our server,
   tick one box, save, read the 504 — and roughly twenty remain across the
   editor's Accounts, News, Processes, Display and Server sections. Pure
   legwork, but each cycle drives a real GUI and the harness degrades as windows
   accumulate; restart the client between rounds.
3. **222/223 Get Chat DCC Addresses.** Previously untestable "without two
   clients connecting directly". That harness now exists, since a real client
   accepts our DCC responder (§8.2).
4. **The DCC version warning** (§8.2, cosmetic). A real client says we are "an
   older version of KDX Client" and works anyway. Nothing in the user record
   carries a client version, so the field it compares is unidentified.
5. **Date Online** (§7.9) — the client shows a column with no field in the
   record. Low value; it is display-only.
6. **The tracker registration key** (§7.9a) — the one genuinely hard item. A
   server registers with a tracker over UDP under a key we do not hold; the
   guest key, the tracker password and the tracker login all produce noise. This
   is the only remaining item that would need real cryptanalysis rather than
   legwork, and it is what a public server needs to appear in a tracker listing.
