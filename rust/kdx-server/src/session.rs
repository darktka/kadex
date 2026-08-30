//! One control connection, from the end of the handshake to the socket closing
//! — protocol.md §3, §6, §7.1–§7.7, §7.10, §8.1.
//!
//! The accept layer hands over an [`Accepted`]; this module registers
//! the user, sends 101 / 105 / 107, broadcasts 103, pumps §3 frames until the
//! peer goes away, and on **every** exit path deregisters and broadcasts 104.
//!
//! # The one rule this module exists to get right
//!
//! §8.1, `CONFIRMED`: *a reply echoes its request's frame reference, and sets
//! the header counter to 1 … pushes (user lists, chat, broadcasts) keep their
//! own reference and counter 0.*
//!
//! Both halves. A byte-perfect 401 carrying our own reference — **or** the
//! right reference and counter 0 — leaves the vendor client's File Browser on
//! *"Waiting for list…"* forever with the correct listing already delivered
//! and decrypted. Our own client never notices, because it reads replies in
//! order and ignores the tag; only the original client is strict.
//!
//! There is exactly **one observed exception**, and it runs the other way: a
//! 107 Server Greeting answering a 112 must be a **push**. Reply-framed, the
//! vendor client drops it in silence — no error, no window — while the
//! byte-identical push opens the greeting. The observation is written down at
//! [`on_112_get_server_greeting`], which is the only place in this file that
//! answers a request with a frame it did not tag as a reply — and the push is
//! the **whole** answer there: a stock server sends no type-1 with it, so
//! neither do we.
//!
//! `impl/kdxsrv` enforces this with a mutable `User.reply_ref` field that the
//! read loop sets before dispatch and clears afterwards, plus an `own=True`
//! opt-out on `User.send`. That shape carries a live bug: `on_300` reaches
//! *another* connection with `target.send(RECV_PM, …)` and no `own=True`, so
//! if the recipient happens to be dispatching its own request in its own
//! thread at that instant the 301 goes out framed as a reply to that unrelated
//! request — the recipient's reference, counter 1 — and a strict client
//! attributes it to whatever it last asked for. Every other cross-connection
//! send in that codebase remembers `own=True`; this one does not, and nothing
//! about the shape of the code makes that visible.
//!
//! So the capability is split in two and the bug is not expressible:
//!
//! * [`Peer`] (= [`crate::state::Handle`]) is **push only**. It is what every other
//!   thread holds, and it has no `reply` that could be reached without a
//!   request to answer.
//! * [`Responder`] is the right to answer **exactly one** request. It lives on
//!   the reading thread's stack for the duration of one dispatch and nowhere
//!   else, and it carries the request's reference as a value rather than as
//!   connection state.
//!
//! # Locking
//!
//! No fan-out ever writes to a socket with the roster lock held.
//! [`crate::state::State::push`] snapshots `Vec<Arc<Handle>>` under the lock, drops
//! it, and only then writes; every fan-out in this file goes through it. A
//! peer that completes the handshake and then stops reading otherwise fills
//! its socket buffer, blocks `write_all`, and — with the lock held — wedges
//! every other thread on the server. The closures handed to `with_user`,
//! `update_user` and `board` run **under** that lock, so nothing in this file
//! calls back into `State` or touches a socket from inside one.
//!
//! # Panic budget
//!
//! Zero. Every byte reaching a handler came off a socket and a length field is
//! attacker-controlled. Nothing here indexes with a wire value, sizes an
//! allocation from one, unwraps a parse, or casts one narrowing. The workspace
//! builds with `panic = "abort"`, so a panic is not a caught exception like the
//! Python's blanket `except Exception` — it is the whole daemon.

// `kdx-server` is a binary-only crate, so rustc measures every item here
// against what `main` happens to reach and calls the rest dead. This module is
// a library whose callers are the listen loop and the tests. Same reasoning,
// and same allow, as `accept.rs` and `state.rs`.
#![allow(dead_code)]

use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kdx_net::conn::{Conn, ConnError};
use kdx_net::files::{self, FileItem};
use kdx_net::messages::{self, op};
use kdx_net::news;
use kdx_net::settings;
use kdx_proto::Header;

use crate::accept::{same_login, Accepted, Identity, OsRandom};
// `request_path` and nothing else: §7.3 path decoding is not a `Tree`, and the
// [`FileService`] seam stays the only way this module reaches the filesystem.
use crate::files_srv;
use crate::state::{
    class_allowed, privileges, records, Account, AccountError, AdmitError, Audience, Chat,
    ChatError, ClassId, Handle, Post, SendError, State, UserEntry, UserId,
};

/// Public Chat, re-exported rather than restated (§6.8).
pub use kdx_net::messages::PUBLIC_CHAT;

/// The write half of one logged-in connection, as everybody else holds it.
///
/// **Push only, by construction.** `state.rs` owns the type because the roster
/// stores it; the alias is here so that the name the porting notes use resolves
/// at the call sites that reason about the reply rule. There is deliberately no
/// `reply` on it: a reply needs a request's frame reference, and the only
/// thread that legitimately holds one is the thread that read the request. See
/// [`Responder`].
pub type Peer = Handle;

// ===========================================================================
// policy constants
// ===========================================================================

/// The largest payload an inbound **control** frame may claim (§3.1's `u32be`).
///
/// Not a protocol constant. `Conn`'s `DEFAULT_MAX_PAYLOAD` is 64 MiB because a
/// legitimate 417 upload frame carries a whole file (§7.4) — but that is the
/// *transfer* link, and this is not it. The largest legitimate control request
/// is a 611 post: `0x10` header + `0x80` title + `0x4000` body = 16 528 bytes.
/// A 100 Set Identity with a 256-colour icon is `0x1c` + 1794 + 255 + 255 + 255
/// = 2587. 64 KiB is four times the largest of those, and it is what stops one
/// 64 MiB 207 from being fanned out to every user in the room.
///
/// Deliberately **smaller** than [`crate::state::DEFAULT_MAX_PAYLOAD`], which bounds
/// what this server *emits*: a 101 carrying a few hundred users with icons is
/// legitimately far larger than any request. The two limits are different
/// numbers because they bound different things — see [`serve`].
pub const MAX_CONTROL_PAYLOAD: u32 = 64 << 10;

/// No read timeout on a control connection, on purpose.
///
/// The Python reads with `_recv_exact(sock, 16, None)`. A control connection
/// may legitimately say nothing for hours — the vendor client sends 108 only
/// when it feels like it — so a read timeout here disconnects idle users. Worse
/// than that, a timeout part-way through a §3 frame has already consumed bytes
/// and left no findable boundary, so it would cost the connection anyway.
/// Idleness is the accept layer's problem (a connection cap and a handshake
/// deadline, both in `accept.rs`), not this one's.
pub const READ_TIMEOUT: Option<Duration> = None;

/// A write timeout, which the Python does not have.
///
/// This is `SO_SNDTIMEO`: a bound on **one `write` syscall**, not on a peer. A
/// client that reads a trickle renews it for as long as it likes, so it is not
/// the thing that protects third parties. Its job is to be the per-connection
/// writer thread's backstop, so that a wedged peer eventually releases that
/// thread and its descriptor instead of holding both forever.
///
/// The fan-out bound is [`crate::state::OUTBOX_MAX_BYTES`], a queue depth,
/// because a depth is the one thing a slow consumer cannot renew. Pushes are
/// no longer written on any session thread at all: [`crate::state::Handle`]
/// encrypts, appends to a bounded per-connection queue and returns, and one
/// writer thread per connection drains it. This doc used to say that a push
/// was written while holding the target's writer lock and that one dead client
/// froze chat for everyone. That was true, it was measured at 65 s for a
/// 64-peer fan-out, and it is what the queue fixed.
///
/// [`crate::state::Handle::new`] already sets [`crate::state::WRITE_TIMEOUT`]
/// on every handle it wraps; this is the same number, named here because the
/// reasoning belongs with the session loop.
pub const WRITE_TIMEOUT: Option<Duration> = Some(crate::state::WRITE_TIMEOUT);

/// 214 Get Chat List. Neither `messages::op` nor `records::op` names the
/// *request* side of §6.8 — they name 215, the reply — so it is named here
/// rather than written as a bare integer in the dispatch table.
pub const GET_CHAT_LIST: u32 = 214;

// 217 Create Chat, 218 Get Chat, 220 Set Chat, 201 Delete Chat, 200 Create
// Private Chat, 209 Set Chat Topic and 211 Chat Invite are named in
// `records::op`, with the rest of the records this server builds.
//
// **`analysis/router-map.json` does not list 201, 204, 217 or 220** and all
// four demonstrably work against a stock server, so the router map is not
// authoritative for which requests exist (`captures/rust15/EVIDENCE.txt`).
// This server dispatches what a capture shows a server answering.

/// 505 Get Account Class List (§7.5, §7.2's request table). `records::op`
/// names 503, 504 and 506 — the two info messages and the *reply* — but not
/// the request, so it is named here rather than written as a bare integer.
///
/// It was missing from the dispatch table altogether, so it fell through to
/// `1/20`. The vendor client asks for the class list the instant its New
/// Newsgroup dialog opens, to fill the permissions dropdown; Access Denied
/// there is what stopped a newsgroup being created at all.
pub const GET_ACCOUNT_CLASS_LIST: u32 = 505;

/// The seven the vendor client offers that this server used to refuse, and the
/// replies they are answered with. Named here rather than in `kdx-net` because
/// they are server-side dispatch, exactly as `GET_ACCOUNT_CLASS_LIST` is.
pub const OPEN_CONNECTION_MONITOR: u32 = 140;
/// See [`OPEN_CONNECTION_MONITOR`].
pub const CLOSE_CONNECTION_MONITOR: u32 = 141;
/// See [`OPEN_CONNECTION_MONITOR`].
pub const GET_CONNECTION_MONITOR_INFO: u32 = 142;
/// See [`OPEN_CONNECTION_MONITOR`].
pub const CONNECTION_MONITOR_INFO: u32 = 143;
/// See [`on_450_generate_catalog`].
pub const GENERATE_CATALOG: u32 = 450;
/// See [`on_450_generate_catalog`]; pushed, not replied.
pub const GENERATE_CATALOG_PROGRESS: u32 = 451;
/// See [`on_502_get_account_class`].
pub const GET_ACCOUNT_CLASS: u32 = 502;
/// See [`on_504_set_account_class`].
pub const SET_ACCOUNT_CLASS: u32 = 504;
/// See [`on_550_change_own_password`].
pub const CHANGE_OWN_PASSWORD: u32 = 550;
/// See [`on_550_change_own_password`].
pub const PASSWORD_CHANGED: u32 = 551;
/// 800 Open Process Monitor — **what the vendor client actually sends** when
/// its Process Monitor window opens. It never sends an 802 to open one.
pub const OPEN_PROCESS_MONITOR: u32 = 800;
/// 801 Close Process Monitor. Answered with silence, and an 802 keeps working
/// afterwards — there is no subscription state here, unlike 140/142.
pub const CLOSE_PROCESS_MONITOR: u32 = 801;
/// See [`on_802_get_process_list`]. This is the window's Refresh (^R), not the
/// way it opens.
pub const GET_PROCESS_LIST: u32 = 802;
/// See [`on_802_get_process_list`].
pub const PROCESS_LIST: u32 = 803;
/// See [`on_1106_get_folder_access_list`].
/// 421 Empty Trash (§7.3) — empty request, and the one file operation
/// that is not reversible.
pub const EMPTY_TRASH: u32 = 421;
pub const GET_FOLDER_ACCESS_LIST: u32 = 1106;
/// See [`on_1106_get_folder_access_list`].
pub const FOLDER_ACCESS_LIST: u32 = 1107;

/// 512 Get Account List (§7.5, §7.2's request table) → 513 Account List.
///
/// `records::op` names 513 — the *reply* — and 509, 510 and 511 either side of
/// it, but not this request, so it is named here rather than written as a bare
/// integer in the dispatch table. Same reasoning as [`GET_ACCOUNT_CLASS_LIST`].
pub const GET_ACCOUNT_LIST: u32 = 512;

/// 515 Account Deleted (§7.5) — the **push** that is the whole answer to a
/// successful 508, payload = the deleted login as raw bytes with no length
/// prefix.
///
/// `CONFIRMED` against a stock `KDXServer.lexe` 1.620
/// (`captures/accounts/p2-delete.txt`): a successful 508 draws this frame and
/// **no type-1 at all**, it carries the server's own reference with counter 0,
/// and it reaches **only the session that issued the 508** — not other
/// administrators, not a session that had asked 512, and not the other live
/// sessions of the account being deleted. See [`on_508_delete_account`].
pub const ACCOUNT_DELETED: u32 = 515;

/// 514 Account Changed — named here so the number is written down once, and
/// **deliberately never sent**.
///
/// The opcode sits in the gap between 513 and 515 and reads like the
/// notification a client's Accounts window would want, which is exactly why it
/// is worth naming and leaving unused: the next reader of this file should not
/// have to re-derive that it was hunted for and not found.
///
/// The hunt (`captures/accounts/p7-514hunt.txt`): create, modify, rename, class
/// change, delete, 504 Set Account Class and 550 Change Own Password were each
/// performed with five clean-room sessions watching — an idle administrator, an
/// administrator that had already asked 512, an account holding only *Can View
/// Accounts*, an ordinary user, and the affected account's own live session —
/// and none of them received anything. The vendor's own 1.620 client was then
/// put on it with its Accounts window open: the window did not update when
/// another administrator created, edited or deleted an account, and **it did
/// not even show the account that same client had just created**
/// (`p6-06-after-create.png`, `p6-07-after-edit-delete.png`). A KDX Accounts
/// window is a snapshot that is refreshed by reopening it.
///
/// `GUESS`, and the honest shape of it: what was measured is that nothing
/// reachable *from a client* provokes a 514, not that the frame is never sent.
/// The one place left is the Windows/Mac server's own administration GUI
/// editing an account locally, and the Linux `.lexe` this port is measured
/// against has no such UI. If a capture ever shows one, this is the constant to
/// use — and the handlers below are where the push would go.
pub const ACCOUNT_CHANGED: u32 = 514;

/// 113 Get Extra Server Info → **114**, and 115 Get My Address → **116**
/// (§7.10's request table, `CONFIRMED` live by `impl/adm_test.py`).
///
/// Two of the four §7.10 requests this server did not dispatch, so both fell
/// through to `1/20`. Named here for [`GET_ACCOUNT_CLASS_LIST`]'s reason:
/// `records::op` names the replies and not the requests.
pub const GET_EXTRA_SERVER_INFO: u32 = 113;
/// See [`GET_EXTRA_SERVER_INFO`].
pub const EXTRA_SERVER_INFO: u32 = 114;
/// See [`GET_EXTRA_SERVER_INFO`].
pub const GET_MY_ADDRESS: u32 = 115;

/// 180 Server History Join → **181**, then a 183 per audit line (§7.10).
///
/// The other two. The state behind them has been here since the daemon was
/// written — [`crate::state::State::say`] appends a line and pushes a 183 to
/// every watcher, `main.rs` calls it for every connection, refusal, login and
/// departure — and **nothing could ever become a watcher**, because the
/// request that subscribes was not in the dispatch table. So the audit log was
/// kept, and pushed to the empty set, and no client could ask for it.
pub const SERVER_HISTORY_JOIN: u32 = 180;
/// See [`SERVER_HISTORY_JOIN`].
pub const SERVER_HISTORY_LEAVE: u32 = 182;

/// 112 Get Server Greeting, client to server, **empty payload** (§6.7a).
///
/// §1.1 of protocol.md records 112 as "unassigned, a hole in an otherwise
/// contiguous 100–117 run". It is not a hole: the vendor client's *Commands →
/// server → Show Greeting* sends `112 len=0`. Neither this port nor
/// `impl/kdxsrv` dispatched it, so both answered `1/20` and the client printed
/// *"Operation: Unknown!"*.
pub const GET_SERVER_GREETING: u32 = 112;

/// How many *work* requests one connection may make in a burst, and how fast
/// the allowance comes back. See [`Budget`].
const BUDGET_BURST: f32 = 24.0;
/// Refill rate, per second.
const BUDGET_REFILL: f32 = 6.0;

/// How long a run of refusals goes unreported before it is mentioned again.
///
/// The first refusal of a run is logged immediately; after that, at most one
/// line a minute per connection. See [`WarnRun`].
const WARN_EVERY: Duration = Duration::from_secs(60);

/// The floor charged to [`Fanout`] for delivering one frame to one person,
/// however short its payload is.
///
/// A §3 frame is not free at zero bytes: a header, the block padding, an AES
/// pass and a `write` are spent on it whatever it carries, and a bucket that
/// charged bytes alone would let a thousand four-byte lines a second through
/// for almost nothing. Half a kilobyte is the order of what one minimal
/// encrypted frame costs to build and ship; it is a floor and not a
/// measurement, and it is the number to change if a profile ever says
/// otherwise.
const FANOUT_MIN_CHARGE: usize = 512;

/// How many **fanned-out bytes** one connection may spend in a burst.
///
/// Tied deliberately to [`crate::state::OUTBOX_MAX_BYTES`], which is 2 MiB: a
/// burst that this bucket allows can never on its own fill any one listener's
/// outbound queue, so the speaker's budget refuses *before* the queue bound
/// has to disconnect an innocent listener. Two limits pointed at the same
/// hazard should not be able to fire in the wrong order.
const FANOUT_BURST: f32 = (crate::state::OUTBOX_MAX_BYTES / 2) as f32;

/// How many fanned-out bytes a connection earns back per second.
///
/// This is the whole policy in one number: **one connection may command a
/// quarter of a megabyte a second of this server's outbound bandwidth by
/// talking**, whatever the size of the room and whatever the size of its
/// frames. In a two-person conversation that is hundreds of lines a second; in
/// a full 256-user room it is a handful, which is right, because a line in a
/// 256-user room genuinely costs 256 frames.
const FANOUT_REFILL: f32 = (256 << 10) as f32;

// ===========================================================================
// errors
// ===========================================================================

/// Errors this module produces.
///
/// Every one of them is *close the connection*; a fault a client can recover
/// from is answered with a type 1 and never reaches this type. Nothing here
/// panics and nothing unwraps a value that came off a socket.
///
/// There is no `Poisoned` variant. The porting notes call for one because a
/// `.unwrap()` on a poisoned lock turns one thread's fault into every thread's
/// — but `state.rs` already recovers poisoning at every one of its own lock
/// sites (`state::recover`), so no lock this file touches can hand back a
/// `PoisonError` in the first place. A variant nobody can construct would be a
/// claim that the danger is handled here when it is handled one file over.
#[derive(Debug)]
pub enum SessionError {
    /// The frame layer gave up: a short read, a timeout mid-frame, a length
    /// past `max_payload`, a body that is not a block multiple. Unrecoverable
    /// — past a bad header the stream cannot be resynchronised, because §3 has
    /// no frame delimiter to hunt for.
    Conn(ConnError),
    /// A write failed. Also unrecoverable for this connection: a failed or
    /// timed-out `write_all` may have put part of a frame on the wire, and the
    /// peer cannot resynchronise from that.
    Send(SendError),
    /// Something below the frame layer: cloning the socket, or asking it for
    /// its peer address.
    Io(io::Error),
    /// The roster would not take this login — the server is full, or the id
    /// space is exhausted (§6.3). Close without replying: there is no opcode
    /// for "the server is full" and a client that gets an unsolicited type 1
    /// before its first request has nothing to match it against.
    Admit(AdmitError),
    /// A link that is not a logged-in control connection reached [`serve`]: a
    /// transfer link (§7.4), a DCC control link (§8.1) or a voice link (§9.2).
    /// Those have their own services and no place in the user list.
    NotAControlLink,
    /// The OS random source was unreadable, so the 16 random bytes of the
    /// §7.4 transfer key could not be drawn. Refused rather than filled from a
    /// weak source: those bytes are a **credential** — see
    /// [`mint_transfer_key`].
    NoEntropy,
    /// The account named by the handshake was gone by the time the session
    /// started — deleted by a 508 in the window between the two.
    NoSuchAccount,
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conn(e) => write!(f, "{e}"),
            Self::Send(e) => write!(f, "{e}"),
            Self::Io(e) => write!(f, "{e}"),
            Self::Admit(e) => write!(f, "{e}"),
            Self::NotAControlLink => write!(
                f,
                "this link is not a logged-in control connection and has no place in the user list"
            ),
            Self::NoEntropy => write!(
                f,
                "the OS random source is unreadable, so this session's file-transfer key \
                 cannot be minted; refusing the login rather than issuing a guessable one"
            ),
            Self::NoSuchAccount => write!(f, "the account was deleted during the handshake"),
        }
    }
}

impl std::error::Error for SessionError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conn(e) => Some(e),
            Self::Send(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Admit(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ConnError> for SessionError {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}

impl From<SendError> for SessionError {
    fn from(e: SendError) -> Self {
        Self::Send(e)
    }
}

impl From<io::Error> for SessionError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<AdmitError> for SessionError {
    fn from(e: AdmitError) -> Self {
        Self::Admit(e)
    }
}

// ===========================================================================
// Responder — the right to answer exactly one request
// ===========================================================================

/// The right to answer exactly one request (§3, §8.1).
///
/// Lives on the reading thread's stack for the duration of one dispatch and
/// nowhere else, so it cannot be handed to another thread and cannot outlive
/// the request it answers. Compare `impl/kdxsrv`'s `User.reply_ref`, which is a
/// field on the shared user object and is therefore visible to every thread
/// that can reach that user — see this module's header.
pub struct Responder<'a> {
    peer: &'a Peer,
    /// The opcode being answered, for the type-1 payload's `+0x04` (§7.10).
    msgtype: u32,
    /// The request's `field0`, echoed verbatim — **including 0**, which is a
    /// perfectly legal reference and must not be used as a sentinel. The
    /// Python distinguishes `None` from `0` with `is not None`; a port that
    /// used `0` to mean "not a reply" would silently turn every such reply
    /// into a push (§6.8 of the porting notes).
    reference: u32,
    answered: bool,
}

impl<'a> Responder<'a> {
    pub fn new(peer: &'a Peer, hdr: &Header) -> Self {
        Self {
            peer,
            msgtype: hdr.msgtype,
            reference: hdr.field0,
            answered: false,
        }
    }

    /// Echo `reference` in `field0`, counter 1. The one write path for a reply.
    pub fn reply(&mut self, msgtype: u32, payload: &[u8]) -> Result<(), SessionError> {
        self.answered = true;
        self.peer.reply(msgtype, payload, self.reference)?;
        Ok(())
    }

    /// Record that a **push** has already answered this request, so [`pump`]
    /// does not add a `0/0` on top of it.
    ///
    /// Three callers, and each one is a measurement rather than a preference.
    /// [`on_112_get_server_greeting`]: §7.10 is `CONFIRMED` that a stock server
    /// answers a 112 with a single push-framed 107 **and nothing else** — no
    /// reply framing, and no type-1 ack either.
    /// [`on_611_post_news_message`] and [`on_612_delete_news_message`]: §7.6
    /// says of the 613 that "that push is the whole of what it gets back", and
    /// two runs against a stock `KDXServer.lexe` put exactly one frame on the
    /// actor's link per 611 and per successful 612. A server that pushes *and*
    /// acks puts a frame on the wire that no capture shows.
    ///
    /// Deliberately not `pub`, and deliberately not able to send anything: it
    /// is the opt-out from the one rule this module exists to enforce, so every
    /// use has to be an observation about a named opcode, written down at the
    /// handler that makes it. It cannot make silence expressible either — the
    /// flag only claims that a frame *was* written, and the caller writes it on
    /// the line above.
    fn answered_by_push(&mut self) {
        self.answered = true;
    }

    /// Record that the measured answer to this request is **silence**.
    ///
    /// Distinct from [`Responder::answered_by_push`], which claims a frame was
    /// written: this one claims none was, on purpose. Every caller has a
    /// capture behind it.
    ///
    /// [`on_140_open_connection_monitor`] and
    /// [`on_141_close_connection_monitor`]: a stock server sends nothing at
    /// all — no reply, no push, and no `0/0` ack — and eight seconds of
    /// listening after a 140 confirms it (`captures/accounts/p15-monitor.txt`).
    ///
    /// [`on_209_set_chat_topic`]: a 209 is answered by a pushed 210 and by no
    /// reply, and its "no such chat", "you are not in it" and "I could not
    /// parse that" refusals are answered by **nothing at all** — which is a
    /// measured behaviour and not a dropped request, see that handler's table.
    ///
    /// [`on_211_chat_invite`]: a 211 puts a 212 on each invitee's link and
    /// nothing whatever on the inviter's.
    ///
    /// Without this the dispatcher's ack would put a frame on the wire that the
    /// vendor never sends.
    fn answered_by_silence(&mut self) {
        self.answered = true;
    }

    /// Type 1, `0/0` — the success ack (§7.10). **Not an error:** a type-1
    /// frame arriving is not the same as a request failing, and earlier
    /// sessions reading the ever-present ack as an error concluded the
    /// opposite of the truth.
    pub fn ack(&mut self) -> Result<(), SessionError> {
        self.refuse(0, 0)
    }

    /// Type 1 with an explicit code (§7.10).
    pub fn refuse(&mut self, major: u16, minor: u16) -> Result<(), SessionError> {
        self.answered = true;
        self.peer
            .reply(op::ERROR, &messages::build_error(major, minor, self.msgtype), self.reference)?;
        Ok(())
    }

    /// `1/20` *Access Denied* — what a stock server says for a request an
    /// account may not make (§7.10, `captures/acct-error-*.bin`).
    pub fn denied(&mut self) -> Result<(), SessionError> {
        self.refuse(1, 20)
    }

    /// `1/10` — not on Haxial's own error page, but what a real server answers
    /// a 409 carrying a malformed path and a 1100 carrying a bad record
    /// (§7.10). This server's answer to any payload it could not parse.
    pub fn malformed(&mut self) -> Result<(), SessionError> {
        self.refuse(1, 10)
    }

    /// `1/2` — **the record is not usable**, and it is not [`Responder::malformed`].
    ///
    /// `CONFIRMED` for the account requests specifically
    /// (`captures/accounts/p1-create.txt`, `p1b-bounds.txt`): a stock server
    /// answers `1/2` to a 507 or a 511 carrying an empty payload, a truncated
    /// record, a declared string length longer than the payload, a login that
    /// is empty or 64 bytes or longer, a login with a leading or trailing
    /// space, a login containing tab, LF or CR, or a class id of 12 or more.
    /// One code for "I read your record and it says something I will not
    /// store", where [`Responder::malformed`]'s `1/10` is this server's answer
    /// to a payload it could not parse *at all* in the file and folder-access
    /// areas (§7.10).
    ///
    /// The two are kept apart rather than folded together because the account
    /// area is the one where a real server has been measured and the file area
    /// is not: `1/10` is an inference from a 409 and a 1100, `1/2` is what came
    /// back from `KDXServer.lexe` twenty-odd times in one run.
    pub fn bad_record(&mut self) -> Result<(), SessionError> {
        self.refuse(1, 2)
    }

    /// `1/12` — **no account by that login**.
    ///
    /// `CONFIRMED`: a stock server answers `1/12` to a 508 or a 509 naming an
    /// account that is absent, to an empty payload, and — the part that is easy
    /// to get wrong — to a login that differs from a stored one only in **case**
    /// (`captures/accounts/p2-delete.txt`, `p3-read.txt`). The login lookup on
    /// these three requests is exact, unlike the handshake's, which §4.3 is
    /// `CONFIRMED` to fold (see [`crate::state::State::account_folded`]). A 511
    /// whose identifying third string is absent or names nobody gets the same
    /// code.
    pub fn no_such_account(&mut self) -> Result<(), SessionError> {
        self.refuse(1, 12)
    }

    /// `1/12` — **no chat by that id** (§7.6).
    ///
    /// The same code 509 uses for an absent account, and it is kept as its own
    /// method rather than folded into [`Responder::no_such_account`] so that a
    /// reader of a chat handler is not sent to an account capture for the
    /// evidence. `CONFIRMED` for chat specifically: a stock server answers
    /// `1/12` to a 218, a 220 or a 201 naming a chat id that does not exist,
    /// and `1/2` — not this — to an empty payload
    /// (`captures/rust16/g2-scope.txt` §4, `captures/rust15/c3-layout.txt`).
    ///
    /// **A chat id is enumerable and this code says so**, which is a real
    /// trade and not an oversight. Every other chat refusal in this file is
    /// `1/20` precisely so that "there is no such room" and "you may not" look
    /// alike; `1/12` gives that distinction away for three opcodes. It is sent
    /// anyway because the vendor sends it and because all three are already
    /// behind [`privileges::bit::CREATE_MODIFY_CHATS`] — the caller can list
    /// every room on the server with a 214 regardless, exempt from the filter
    /// that hides rooms from everybody else.
    pub fn no_such_chat(&mut self) -> Result<(), SessionError> {
        self.refuse(1, 12)
    }

    /// `1/13` — **that login is taken**.
    ///
    /// `CONFIRMED`: a 507 creating a login that already exists, and a 511
    /// renaming an account onto one, both answer `1/13`
    /// (`captures/accounts/p1-create.txt`, `p4-set.txt`). Note that the vendor's
    /// uniqueness test here is **case-sensitive** — `BO` was created alongside
    /// `bo` — and this server's is not: [`crate::state::State::create_account`]
    /// refuses the pair, because §4.3's fold makes a store holding both of them
    /// a store where which account a typed login resolves to is an accident of
    /// iteration order. The divergence is deliberate and it is one-way: every
    /// login the vendor refuses, we refuse.
    pub fn login_taken(&mut self) -> Result<(), SessionError> {
        self.refuse(1, 13)
    }

    /// `3/104` — **no newsgroup has that id** (§7.6's 601, 604 and 612).
    ///
    /// `GUESS`, and the guess is only half of it. **Class 3 is not a guess:**
    /// it was read off a real server twice on 2026-08-21 and both readings mean
    /// *the thing you named is not there* — `3/104` answering a 400 on a folder
    /// that does not exist, `3/103` a 412 on a file that does not (§7.10). The
    /// **minor is a guess**: nobody has yet put a 601, 604 or 612 carrying an
    /// id that names nothing to a vendor server, so borrowing the folder/file
    /// pair for group/message is an analogy from the file area and not an
    /// observation.
    ///
    /// It is still the better wrong answer. `impl/kdxsrv` says `1/20` *Access
    /// Denied* for all of it, and so does this file's `_ =>` fallback — which
    /// is precisely how a **missing dispatch arm** for 604 came to look like a
    /// permission bug in the news ACLs for as long as it did. An operator whose
    /// group was deleted from another window should not be shown a permissions
    /// problem that is not there.
    ///
    /// What would settle it: a vendor server, a 602 / 604 / 601 / 612 carrying
    /// a group id no group has (`0x7fffffff` will do), and the type-1 it
    /// answers with — `u16be` major at `+0x00`, minor at `+0x02`, and the
    /// opcode echoed at `+0x04`.
    pub fn no_such_group(&mut self) -> Result<(), SessionError> {
        self.refuse(3, 104)
    }

    /// `3/103` — the group is there and no message in it has that id. Exactly
    /// the standing of [`Responder::no_such_group`], and one capture settles
    /// both.
    pub fn no_such_message(&mut self) -> Result<(), SessionError> {
        self.refuse(3, 103)
    }

    /// `4/119` *Banned for flooding* — the vendor's own code for exactly this
    /// condition, imposed by a real server on a source that talks too fast
    /// (§7.10, named by the server in its own `Error Journal.txt`).
    pub fn flooding(&mut self) -> Result<(), SessionError> {
        self.refuse(4, 119)
    }

    /// Has this request been answered? Drives the `0/0` fallback in [`pump`].
    pub fn answered(&self) -> bool {
        self.answered
    }

    /// The request's frame reference, for a caller that has to log it.
    pub fn reference(&self) -> u32 {
        self.reference
    }

    pub fn msgtype(&self) -> u32 {
        self.msgtype
    }
}

// ===========================================================================
// the file seam
// ===========================================================================

/// Why a file request could not be served.
///
/// The Python answers `1/20` *Access Denied* for **every** failure — no share
/// configured, a bad path, a missing folder, a permission refusal — which tells
/// a client the wrong thing three times out of four. §7.10 records what the
/// vendor actually sends, and [`Session::refuse_fault`] maps onto it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileFault {
    /// Nothing is shared. Refusing is the honest answer.
    NoShare,
    /// The §7.3 path block did not add up, or a component is not usable as one.
    BadPath,
    NotFound,
    NotAFolder,
    /// A genuine permission refusal (§7.8).
    Denied,
}

/// What the session loop needs from the file area, and no more.
///
/// A seam rather than a direct call into `files_srv` for two reasons: this
/// module must not reach into a `Tree`, and a server with nothing shared is a
/// legitimate configuration that must still answer 400 and 409 (see
/// [`NoShare`]). `main.rs`'s `Share` is the implementation, built out of
/// `Tree::list`, `Tree::info` and the §7.8 folder-access helpers; `files_srv.rs`
/// deliberately carries no request handler of its own. It once carried a
/// second, complete pair — named for the requests rather than for the data —
/// that nothing called and that had already drifted from this path in the bytes
/// it put on the wire. Two implementations of one rule is how they drift.
///
/// **The permission check belongs inside the implementation, before the disk
/// work.** `on_400` in the Python lists the folder, records it as the user's
/// last-listed, and only *then* asks whether the user may see it. The listing
/// is discarded, so nothing leaks through the reply — but the disk work happens
/// for a caller with no right to it, and the ordering is an accident (§5.7).
pub trait FileService: Send + Sync {
    fn list(&self, state: &State, user_id: UserId, path: &[String])
        -> Result<Vec<FileItem>, FileFault>;

    fn info(&self, state: &State, user_id: UserId, path: &[String]) -> Result<FileItem, FileFault>;

    // -- the writes (§7.3), and why they default to a refusal ---------------
    //
    // A service that does not override one of these refuses it, which is what
    // [`NoShare`] wants and what a test double wants. The alternative — six
    // more methods every implementer must write out — would make the compiler
    // demand a body from the two doubles in this file's own tests, and the
    // body it demanded would be this one. What matters is the DIRECTION of the
    // default: refusing is safe when someone forgets, and permitting is not.

    /// 402 Create Folder — `name` is a leaf of `parent`, never a path.
    fn create_folder(
        &self,
        _state: &State,
        _user_id: UserId,
        _parent: &[String],
        _name: &str,
    ) -> Result<(), FileFault> {
        Err(FileFault::NoShare)
    }

    /// 405 Move To Trash. Returns how many of `names` actually went.
    ///
    /// **Partial success is the honest answer**, and it is why this returns a
    /// count rather than a `()`: one request may name several items, and one of
    /// them vanishing between the listing and the click must not fail the
    /// other four. The caller logs the count.
    fn trash(
        &self,
        _state: &State,
        _user_id: UserId,
        _parent: &[String],
        _names: &[String],
    ) -> Result<usize, FileFault> {
        Err(FileFault::NoShare)
    }

    /// 407 Move File/Folder, or 403 Create Alias when `link` is set — one body
    /// and one privilege pair apart (§7.3). Returns how many moved.
    fn move_items(
        &self,
        _state: &State,
        _user_id: UserId,
        _dest: &[String],
        _parent: &[String],
        _names: &[String],
        _link: bool,
    ) -> Result<usize, FileFault> {
        Err(FileFault::NoShare)
    }

    /// 411 Set File/Folder Info — the rename. `path` is the item's own path.
    fn rename(
        &self,
        _state: &State,
        _user_id: UserId,
        _path: &[String],
        _new_name: &str,
    ) -> Result<(), FileFault> {
        Err(FileFault::NoShare)
    }

    /// 421 Empty Trash — really deletes what 405 moved aside. Returns how many
    /// items went.
    ///
    /// **Not a path operation**, which is why it is its own method rather than
    /// a `delete` with a path: the trash is a dotfile at the share root and the
    /// resolver refuses a leading dot, so there is no path that names it and
    /// there must not be.
    fn empty_trash(&self, _state: &State, _user_id: UserId) -> Result<usize, FileFault> {
        Err(FileFault::NoShare)
    }

    /// 452 File Search — hits the caller may see, each with its full path.
    ///
    /// The §7.8 filtering happens **here**, not in the handler: a search that
    /// returned everything and let the caller drop what it may not see would be
    /// a way to enumerate a drop box, which is the leak `may_learn_of` exists
    /// to close.
    fn search(
        &self,
        _state: &State,
        _user_id: UserId,
        _term: &str,
    ) -> Result<Vec<files::SearchHit>, FileFault> {
        Err(FileFault::NoShare)
    }
}

/// A server with no share configured. Both requests answer `1/20`, which is
/// what `impl/kdxsrv` does when `self.files is None`.
pub struct NoShare;

impl FileService for NoShare {
    fn list(&self, _: &State, _: UserId, _: &[String]) -> Result<Vec<FileItem>, FileFault> {
        Err(FileFault::NoShare)
    }

    fn info(&self, _: &State, _: UserId, _: &[String]) -> Result<FileItem, FileFault> {
        Err(FileFault::NoShare)
    }
}

/// The file service a listener uses until a real one is configured.
pub fn no_share() -> Arc<dyn FileService> {
    Arc::new(NoShare)
}

// ===========================================================================
// Budget — a token bucket over the opcodes that fan out
// ===========================================================================

/// A token bucket over the *work* one connection can ask for: 100, 400, 507,
/// 508, 511, 512, 600, 601, 604, 611, 612.
///
/// # 207 and 300 are metered by [`Fanout`] instead, and that split is a fix
///
/// They used to share this bucket, and slice 6's verifier caught what that
/// cost: a run of **250 chat lines paced three milliseconds apart had 220 of
/// them refused**, because 24 tokens refilling at six a second is a rate for
/// asking a server to do work and not a rate for a conversation
/// (`captures/rust10/chat-relay-paced250.txt`, taken before the split). Worse
/// than the number was the crosstalk: one bucket over both meant **a client
/// walking the file browser could not speak in chat**, because twenty-four
/// 400s spent the allowance a 207 needed, and the person saw `4/119` *Banned
/// for flooding* for the first thing they typed
/// (`captures/rust10/chat-crosstalk.txt`). Conversation and work are not the
/// same resource and cannot share one allowance.
///
/// The banner below already said as much — *"Two different costs share one
/// bucket"* — and the two are now two buckets.
///
/// **What is left here still has two costs in it.** Some of these turn one
/// cheap inbound frame into a write to *every* other connection, an N×
/// amplifier that costs the attacker almost nothing: a 2 KB 102 carrying a
/// 256-colour icon pushed to N users for every 100, and a 613 to every client
/// that may read the group for every 611. `MAX_CONTROL_PAYLOAD` bounds the
/// size of each; this bounds the rate. None of them is *conversation*: nobody
/// changes their identity or creates a newsgroup six times a second, so a rate
/// in requests is the right shape for all of them and the calibration that was
/// wrong for chat is not wrong for these.
///
/// 400 Get File List is the other kind, and it was **not** metered at all. It
/// fans out to nobody — but a 20-byte request is a `readdir` plus a `stat` per
/// entry, measured at 0.12 s of disk and CPU on a 40 000-entry folder, and
/// nothing stopped a peer repeating it the instant each answer landed. One
/// connection could hold a core and the disk busy indefinitely.
/// `files_srv::MAX_LIST_ENTRIES` bounds how big one answer gets; only this
/// bounds how many there are.
///
/// The porting notes name 100, 207 and 300; 207 and 300 have since moved to
/// [`Fanout`]. 611 and 612 are added because
/// they reach every connected client that may read the group and write the
/// store on the way. Both are *smaller* amplifiers than they were: each used
/// to push the entire 606 newsgroup list to everyone, and the shape a vendor
/// server actually sends is twelve bytes (§7.2, and the banner above
/// [`news_audience`]). One frame per connected reader is still an amplifier,
/// and `state.rs`'s own `Board::newsgroup_list_payload` asks in as many words
/// for a per-connection rate limit.
///
/// 600, 601 and 604 stayed metered after their pushes were removed, and the
/// bucket is the wrong name for what they now cost: none of them fans out at
/// all, but each takes the board lock, adds, rewrites or drops a whole record
/// and marks the store dirty for the janitor to write. That is the 400 kind of
/// expensive rather than the 207 kind, and one bucket covers both.
///
/// Exhaustion is answered `4/119` *Banned for flooding* — the vendor's own code
/// for exactly this condition (§7.10). We do not actually ban; a real server
/// does, and the code is what a client is built to understand.
pub struct Budget {
    tokens: f32,
    last: Instant,
    warn: WarnRun,
}

/// How often a continuing run of refusals may be written to the audit log.
///
/// Without a throttle the log is an amplifier of its own: `State::say` pushes a
/// 183 to every history watcher, so a peer sending a thousand refused requests
/// a second would have us fan a thousand audit lines out to the administrators
/// watching — turning a refused flood into a delivered one.
///
/// It used to be one line per *run*, and a run has no end: a client that spent
/// twenty minutes being refused said so once, at the start, and an operator
/// who looked at the history after that saw a quiet server. That is half of why
/// the reported defect looked like silent loss. Now the first refusal of a run
/// is immediate and the run repeats itself at most once a
/// [`WARN_EVERY`](crate::session::WARN_EVERY) per connection — bounded by the
/// clock rather than by a flag, so a flood that lasts is a flood that keeps
/// saying so.
struct WarnRun {
    at: Option<Instant>,
}

impl WarnRun {
    const fn new() -> WarnRun {
        WarnRun { at: None }
    }

    /// Should this refusal be logged?
    fn should_warn(&mut self) -> bool {
        let now = Instant::now();
        match self.at {
            // `duration_since` saturates; `Instant` is monotonic.
            Some(t) if now.duration_since(t) < WARN_EVERY => false,
            _ => {
                self.at = Some(now);
                true
            }
        }
    }

    /// The run is over: the next refusal starts a new one and is reported at
    /// once.
    fn clear(&mut self) {
        self.at = None;
    }
}

impl Budget {
    pub fn new() -> Self {
        Self {
            tokens: BUDGET_BURST,
            last: Instant::now(),
            warn: WarnRun::new(),
        }
    }

    /// False when the client is asking for work faster than the bucket refills.
    pub fn take(&mut self) -> bool {
        let now = Instant::now();
        // `Instant::duration_since` saturates rather than panicking on a clock
        // that went backwards, which is the only arithmetic here that could.
        let elapsed = now.duration_since(self.last).as_secs_f32();
        self.last = now;
        self.tokens = (self.tokens + elapsed * BUDGET_REFILL).min(BUDGET_BURST);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            self.warn.clear();
            true
        } else {
            false
        }
    }

    /// Should this refusal be logged? See [`WarnRun`].
    fn should_warn(&mut self) -> bool {
        self.warn.should_warn()
    }
}

impl Default for Budget {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// Fanout — the conversation bucket, denominated in bytes actually delivered
// ---------------------------------------------------------------------------

/// A token bucket over 207 Send Chat Text and 300 Send Private Message,
/// charged in **fanned-out bytes** rather than in requests.
///
/// # Why bytes times recipients, and not one token per frame
///
/// The hazard a chat limiter exists for is amplification, and amplification is
/// not measured in requests. One 207 into a two-person room is 34 bytes of
/// work; the same 207 at `MAX_CONTROL_PAYLOAD` into a full 256-user roster is
/// 16 MiB of work — **half a million times more** — and a bucket that counts
/// requests charges them the same. That is why the old shared bucket had to be
/// set at six a second to be safe against the second case, and why six a second
/// then refused 88% of an ordinary paced conversation.
///
/// Charging `recipients × max(len, MIN)` prices both correctly with one
/// formula. A conversation is effectively unmetered; a peer shouting full-size
/// frames at a full room is held to a few a second; and the constant that
/// governs it, [`FANOUT_REFILL`], means something an operator can reason about
/// — the outbound bandwidth one connection may command.
///
/// # A single request larger than the whole burst
///
/// 64 KiB to 256 people is 16 MiB and the burst is 1 MiB, so a bucket that
/// required the full charge up front would refuse that line **for ever**: no
/// amount of waiting makes a bucket that caps at 1 MiB hold 16. The queue in
/// `state.rs` meets the same problem and answers it the same way — *"an empty
/// queue always takes the frame, whatever its size: the cap is on the backlog"*
/// ([`crate::state::Handle::enqueue`]). So admission needs only a **full**
/// bucket, and the charge is then taken in full and allowed to go negative,
/// floored at `-FANOUT_BURST` so the lockout that follows is bounded at
/// `FANOUT_BURST / FANOUT_REFILL` — four seconds — rather than unbounded.
/// A legitimate large line goes out, late; a peer that does it repeatedly pays
/// for every one of them.
pub struct Fanout {
    /// Bytes. May be negative — see the banner.
    tokens: f32,
    last: Instant,
    warn: WarnRun,
}

impl Fanout {
    pub fn new() -> Fanout {
        Fanout {
            tokens: FANOUT_BURST,
            last: Instant::now(),
            warn: WarnRun::new(),
        }
    }

    /// What one fan-out costs: the payload, floored per delivery, times the
    /// number of people who will receive it.
    ///
    /// Pure and `pub` so that a test can state the price without a socket, and
    /// so that the number in an audit line is the same number that was charged.
    /// Saturating throughout: `u32::MAX` recipients is not reachable, and an
    /// arithmetic overflow inside a rate limiter is a rate limiter that stops
    /// limiting.
    pub fn cost(payload_len: usize, recipients: usize) -> usize {
        payload_len
            .max(FANOUT_MIN_CHARGE)
            .saturating_mul(recipients)
    }

    /// Advance the bucket to now. Idempotent; every entry point starts here.
    fn refill(&mut self) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f32();
        self.last = now;
        self.tokens = (self.tokens + elapsed * FANOUT_REFILL).min(FANOUT_BURST);
    }

    /// Could this connection afford **any** fan-out at all, however small?
    ///
    /// A peek: nothing is spent. Its only job is to let a handler refuse a
    /// flooder *before* the room is resolved, and that is not a
    /// micro-optimisation. Pricing a fan-out needs its audience, and getting
    /// the audience is [`crate::state::State::recipients`] — a walk of the
    /// whole roster under the roster's lock, with an `Arc` clone per member.
    /// A refused request that still costs that walk is a refusal the attacker
    /// is *amplifying*, and it contends with every other session on the one
    /// lock this server most needs to keep free. Below the floor, no fan-out
    /// can be affordable, so nothing is lost by answering here.
    pub fn can_afford_anything(&mut self) -> bool {
        self.refill();
        self.tokens >= FANOUT_MIN_CHARGE as f32
    }

    /// Charge one delivery's floor for a fan-out that was priced and then
    /// refused.
    ///
    /// The gap [`Fanout::can_afford_anything`] leaves: a peer whose bucket
    /// sits between the floor and the price of the room it is shouting into
    /// passes the cheap gate every time, and would otherwise force a roster
    /// walk per frame for ever without ever paying for one. Charging the floor
    /// puts it under the gate within a few frames, after which the cheap path
    /// answers everything. A legitimate client that runs into this pays 512
    /// bytes of budget for a line it was going to be refused anyway.
    pub fn penalise(&mut self) {
        self.refill();
        self.tokens = (self.tokens - FANOUT_MIN_CHARGE as f32).max(-FANOUT_BURST);
    }

    /// False when this fan-out is more than the connection has earned.
    pub fn take(&mut self, cost: usize) -> bool {
        self.refill();
        // Admission needs a full bucket for anything at or above the burst;
        // below it, the usual test. See the banner for why these differ.
        let cost = cost as f32;
        if self.tokens < cost.min(FANOUT_BURST) {
            return false;
        }
        self.tokens = (self.tokens - cost).max(-FANOUT_BURST);
        self.warn.clear();
        true
    }

    /// Should this refusal be logged? See [`WarnRun`].
    fn should_warn(&mut self) -> bool {
        self.warn.should_warn()
    }
}

impl Default for Fanout {
    fn default() -> Self {
        Self::new()
    }
}

/// How many requests the flood budget has refused since this daemon started.
///
/// A limiter that refuses without leaving a trace is indistinguishable, from
/// the operator's chair, from a server that loses messages — which is exactly
/// the confusion this counter was added to end. Slice 6's verifier watched
/// 220 of 250 paced chat lines fail to arrive and reported *"kdx-server drops
/// relayed chat under load"*; the server had answered every one of them with
/// `4/119` on the wire, and nothing on the server side had said so out loud.
///
/// Server-wide and `Relaxed`: it is a diagnostic, read by the console's
/// `status` line and by `crate::chatflow`, and no decision is taken on it. A
/// per-session count would be a nicer number and would vanish with the session
/// that earned it.
static REFUSED_BY_BUDGET: AtomicU64 = AtomicU64::new(0);

/// How many fan-outs the conversation budget has refused since this daemon
/// started. The companion to [`REFUSED_BY_BUDGET`]; the two are kept apart
/// because they mean different things to an operator — one says *somebody is
/// hammering this server*, the other says *somebody is being cut off
/// mid-conversation*, and the second is the one that is usually our fault.
static REFUSED_BY_FANOUT: AtomicU64 = AtomicU64::new(0);

/// The running total of [`REFUSED_BY_BUDGET`].
pub fn refused_by_budget() -> u64 {
    REFUSED_BY_BUDGET.load(Ordering::Relaxed)
}

/// The running total of [`REFUSED_BY_FANOUT`].
pub fn refused_by_fanout() -> u64 {
    REFUSED_BY_FANOUT.load(Ordering::Relaxed)
}

// ===========================================================================
// Session
// ===========================================================================

/// One connection's own state, owned by its reading thread.
///
/// The user's *visible* state — name, colours, icon, DCC port, chat membership
/// — is deliberately **not** here: other threads must read it to build a 101
/// for a newcomer, so it lives in the roster behind the roster lock. Only
/// things nobody else looks at live here.
pub struct Session {
    pub user_id: UserId,
    /// The account's **canonical** spelling, from the accept layer — not the
    /// bytes the peer sent, because the vendor's login comparison is
    /// case-insensitive (§4.3).
    pub login: String,
    pub addr: SocketAddr,
    /// KDX milliseconds since 1900 (§6.3).
    pub connected_at: u64,
    /// §7.4; handed out in the 105 and used to key this session's transfer
    /// connections.
    pub transfer_key: [u8; 32],
    pub peer: Arc<Peer>,
    pub state: Arc<State>,
    pub files: Arc<dyn FileService>,
    /// The folder this connection last listed, so an operation can refresh it.
    ///
    /// Per-connection, unlike `impl/kdxsrv`'s server-wide `_last_listed`, which
    /// is keyed by user id and never cleaned up on disconnect. `State` keeps
    /// its own copy for the file area's benefit (`State::note_listed`), and
    /// that one *is* cleaned up by `State::remove`.
    pub last_listed: Vec<String>,
    /// Flood budget for the opcodes that ask this server to do work.
    pub budget: Budget,
    /// Flood budget for the two opcodes that are a *conversation* — 207 and
    /// 300 — charged in fanned-out bytes. Separate from [`Session::budget`]
    /// because browsing files must never be able to silence somebody in chat;
    /// see [`Fanout`].
    pub fanout: Fanout,
    /// Whether this connection has opened the Connection Monitor (§7.7).
    ///
    /// Per session and **closed until a 140 opens it**, which is measured and
    /// not assumed: a brand-new session's 142 answers `1/3` on a stock server,
    /// as does one that has sent a 141 Close, and a second session's 142 is
    /// refused while another session's monitor is open
    /// (`captures/accounts/p15-monitor.txt`). An earlier reading of the same
    /// sweep had it starting open, because that probe scored any reply that was
    /// not `1/20` as success and never noticed the `1/3`.
    pub monitor_open: bool,
    /// Has this session generated a catalog (450), which §7.9 says a 452 needs?
    ///
    /// **Per session, and that is a choice.** §7.9 is `CONFIRMED` that a real
    /// server "refuses 452 unless a catalog has been generated", and records
    /// nothing about the scope of that memory. A catalog is plainly a server
    /// artifact — 451 counts the items on disk — so server-wide is the likelier
    /// truth; per-session is the stricter reading, and strict is what a test
    /// target is for. A client that sends 450 before 452, which is what the
    /// spec tells a client to do, cannot tell the two apart.
    ///
    /// The connection monitor next door is per-session for a *measured* reason
    /// (§7.9, `captures/accounts/p15-monitor.txt`). This one is not; if a
    /// capture ever settles it, that is the line to change.
    pub catalog_built: bool,
}

impl Session {
    /// This user's privilege bitmap, read fresh from the roster.
    ///
    /// Not cached on the session: a 511 Set Account followed by
    /// `State::resync_perms` pushes an edit into live sessions, and a cached
    /// copy would keep a revoked privilege alive until reconnect. One lock
    /// acquisition, and the closure touches nothing but the entry — the roster
    /// lock is not reentrant, so a `State` call from inside it would deadlock
    /// the whole server.
    fn perms(&self) -> [u8; privileges::PERM_LEN] {
        self.state
            .with_user(self.user_id, |u| u.perms)
            .unwrap_or([0u8; privileges::PERM_LEN])
    }

    /// This user's account class, which is what the chat masks and the
    /// newsgroup masks are indexed by — **one** convention, not two: a `u32be`
    /// with bit 31 = class 0 (§7.6).
    ///
    /// This comment used to say the news masks were 8-byte bitmaps indexed
    /// `byte[id/8] bit (1 << (id%8))`, and that `state.rs` kept two conventions
    /// apart. There was only ever one. See `kdx_net::news` for what the second
    /// reading cost.
    fn class_id(&self) -> u8 {
        self.state.with_user(self.user_id, |u| u.class_id).unwrap_or(0)
    }

    /// Is this bit set in the account's own bitmap (§7.5)?
    ///
    /// The **account's** bitmap and not its class's: §7.5's whole behavioural
    /// method rests on it, and the vendor's 150 handler reads the session's
    /// copy at `+0x44`. `state.rs` materialises it at login for that reason.
    fn may(&self, at: privileges::bit::Bit) -> bool {
        privileges::has_bit(&self.perms(), at)
    }

    /// The display name this user last set with a 100, for the audit log.
    fn display_name(&self) -> String {
        self.state
            .with_user(self.user_id, |u| u.name.clone())
            .unwrap_or_else(|| self.login.clone())
    }

    /// Map a [`FileFault`] onto the code the vendor actually sends (§7.10).
    ///
    /// `for_a_file` picks between the two class-3 codes: `3/103` *no such file*
    /// answers a 412 on a path that does not exist, `3/104` *no such folder* a
    /// 400. Both were seen live on 2026-08-21.
    fn refuse_fault(
        &self,
        r: &mut Responder<'_>,
        fault: FileFault,
        for_a_file: bool,
    ) -> Result<(), SessionError> {
        match fault {
            // Nothing is shared, or the caller has no right to it. `1/20` is
            // what a real server answers a 411 rename by a non-admin.
            FileFault::NoShare | FileFault::Denied => r.denied(),
            FileFault::BadPath => r.malformed(),
            FileFault::NotFound if for_a_file => r.refuse(3, 103),
            FileFault::NotFound | FileFault::NotAFolder => r.refuse(3, 104),
        }
    }

    /// Map an [`AccountError`] onto the code a stock server actually sends
    /// (§7.5, §7.10).
    ///
    /// Every one of these was read off `KDXServer.lexe` 1.620 in one run
    /// (`captures/accounts/EVIDENCE.txt`), which is why they are four different
    /// codes and not four spellings of `1/20`: a client that cannot tell "that
    /// login is taken" from "you may not do this" shows the operator the wrong
    /// dialog, and `impl/kdxsrv` answers `1/20` for all of it.
    ///
    /// [`AccountError::Protected`] is one variant covering two different bits,
    /// and that is deliberate: *Protected Account* (byte 0 `0x80`, which blocks
    /// a delete only) and the unlabelled byte 6 `0x02` (which blocks a delete
    /// **and** a modify) are `1/20` on the wire either way, so a client cannot
    /// tell them apart and neither does this mapping.
    fn refuse_account(
        &self,
        r: &mut Responder<'_>,
        e: AccountError,
    ) -> Result<(), SessionError> {
        match e {
            AccountError::NoSuchAccount => r.no_such_account(),
            AccountError::Exists => r.login_taken(),
            // A login the store will not take, and a class id past the list,
            // are one code on the wire: `1/2` (`p1b-bounds.txt`).
            AccountError::BadRecord | AccountError::ClassOutOfRange => r.bad_record(),
            AccountError::Protected => r.denied(),
        }
    }

    /// Spend one token, or answer `4/119` and give up on this request.
    ///
    /// Returns whether the caller may proceed.
    fn spend(&mut self, r: &mut Responder<'_>) -> Result<bool, SessionError> {
        if self.budget.take() {
            return Ok(true);
        }
        REFUSED_BY_BUDGET.fetch_add(1, Ordering::Relaxed);
        if self.budget.should_warn() {
            self.state.say(format!(
                "{} is sending {} faster than the budget refills; answering 4/119",
                log_safe(&self.login, 32),
                r.msgtype()
            ));
        }
        r.flooding()?;
        Ok(false)
    }

    /// The cheap half of the conversation budget, taken **before** a handler
    /// does any work: if the bucket cannot afford the smallest fan-out there
    /// is, this request is refused now and the roster is never touched.
    ///
    /// Returns whether the caller may proceed. See
    /// [`Fanout::can_afford_anything`] for why a handler that prices its
    /// fan-out still needs a gate it can reach without pricing it.
    fn fanout_gate(&mut self, r: &mut Responder<'_>) -> Result<bool, SessionError> {
        if self.fanout.can_afford_anything() {
            return Ok(true);
        }
        REFUSED_BY_FANOUT.fetch_add(1, Ordering::Relaxed);
        if self.fanout.should_warn() {
            self.state.say(format!(
                "{} is fanning {} out faster than the budget refills; answering 4/119",
                log_safe(&self.login, 32),
                r.msgtype()
            ));
        }
        r.flooding()?;
        Ok(false)
    }

    /// Spend a fan-out's worth of [`Fanout`], or answer `4/119`.
    ///
    /// `recipients` is the audience **as already resolved by the caller** —
    /// see [`crate::state::State::push_to`] — so the number charged for and the
    /// number written to cannot disagree.
    ///
    /// The audit line names the price and the room size rather than just the
    /// opcode, because *"207 too fast"* is what an operator was told before and
    /// it did not distinguish a spammer from a busy room. A refusal that does
    /// not say what it cost cannot be argued with.
    fn spend_fanout(
        &mut self,
        r: &mut Responder<'_>,
        payload_len: usize,
        recipients: usize,
    ) -> Result<bool, SessionError> {
        let cost = Fanout::cost(payload_len, recipients);
        if self.fanout.take(cost) {
            return Ok(true);
        }
        // Priced, and declined: the walk that priced it has been paid for by
        // this server, so it is charged for. See [`Fanout::penalise`].
        self.fanout.penalise();
        REFUSED_BY_FANOUT.fetch_add(1, Ordering::Relaxed);
        if self.fanout.should_warn() {
            self.state.say(format!(
                "{} is fanning {} out faster than the budget refills \
                 ({payload_len} bytes to {recipients} recipient(s) = {cost}); answering 4/119",
                log_safe(&self.login, 32),
                r.msgtype()
            ));
        }
        r.flooding()?;
        Ok(false)
    }
}

// ===========================================================================
// the life of one connection
// ===========================================================================

/// The whole life of one control connection after the handshake.
///
/// Registers the user, sends 101 / 105 / 107, broadcasts 103, pumps frames,
/// and on any exit deregisters and broadcasts 104. **Never returns without
/// having deregistered**: the cleanup is a `Drop` guard, so it runs on an early
/// `?` and on an unwind alike. A session that dies without deregistering leaves
/// a ghost in the roster whose `Peer` writes fail forever and whose id is shown
/// to every new client.
pub fn serve(
    accepted: Accepted,
    state: Arc<State>,
    files: Arc<dyn FileService>,
) -> Result<(), SessionError> {
    // A transfer link (§7.4), a DCC control link (§8.1) and a voice link
    // (§9.2) all complete the same handshake and none of them is a logged-in
    // user. `impl/kdxsrv` branches on an empty login inside its session
    // function; the accept layer has already decided, and saying so here keeps
    // a transfer connection from ever reaching the roster.
    let login = match accepted.identity {
        Identity::Account { ref login } => login.clone(),
        _ => return Err(SessionError::NotAControlLink),
    };

    let mut conn = accepted.conn;
    let addr = conn.peer_addr()?;

    // The inbound bound, set **immediately**: without it a single header
    // claiming 0xFFFFFFFF asks `read_frame` to allocate at the default 64 MiB,
    // and 64 MiB x N connections is the whole machine (§6.1). `read_frame`
    // already checks the length *before* sizing the allocation and already
    // guards the `len + pad` overflow; neither is re-implemented here.
    conn.set_max_payload(MAX_CONTROL_PAYLOAD);
    conn.set_read_timeout(READ_TIMEOUT)?;

    // The account is re-read rather than carried from the handshake: a 508
    // Delete Account can land in between, and admitting a session on an
    // account that no longer exists gives it privileges nobody can revoke.
    let account = state.account(&login).ok_or(SessionError::NoSuchAccount)?;

    // **The session's bitmap is composed, not copied.** An account record
    // carries two bitmaps — the values at `+0x00` and the override mask at
    // `+0x10` — and what the account may actually do is
    // `(class & !mask) | (values & mask)` (`privileges::effective`, §7.5). §7.5
    // used to call `+0x10` "the same bitmap again", so this line used to read
    // `account.perms` and that was right for every account this server built
    // itself, all of which carry a full mask. It is wrong for every account a
    // real client creates: the vendor's stock `guest` ships with an all-zero
    // **pair**, which under the real rule inherits the whole Guest class and
    // under the old one meant an account that could not log in, chat, or read
    // news. Composed once here, and again by `State::resync_perms` whenever a
    // 511 edits the account under a live session ([`on_511_set_account`]).
    let perms = state.effective_perms(&account);

    // §7.4: `SHA1(password)[0..16] || 16 fresh random bytes`. Minted before
    // anything is registered, because a failure here refuses the login.
    let mut rng = OsRandom::new();
    let transfer_key =
        mint_transfer_key(&accepted.master, &mut rng).ok_or(SessionError::NoEntropy)?;

    let user_id = state.reserve_user_id()?;
    let connected_at = messages::kdx_now();

    // The write half. Every frame this connection ever sends goes through it,
    // including the ones below: the socket and the sequence counter sit behind
    // one lock, because two threads interleaving `write_all` would split a
    // frame down the middle on the wire.
    //
    // `state.max_payload()` and not `MAX_CONTROL_PAYLOAD`: this is the
    // **outbound** cap, and a 101 carrying a few hundred users with icons is
    // legitimately far larger than any request this server will accept.
    let peer = Handle::new(
        user_id,
        addr,
        conn.key().clone(),
        conn.seq(),
        conn.try_clone_stream()?,
        state.max_payload(),
    );

    let entry = UserEntry {
        handle: Arc::clone(&peer),
        login: login.clone(),
        // Until a 100 arrives the user is shown under the account's real name,
        // which is what `impl/kdxsrv`'s `User.__init__` does.
        name: account.realname.clone(),
        status: String::new(),
        extra: String::new(),
        foreground: messages::DEFAULT_FOREGROUND,
        background: messages::DEFAULT_BACKGROUND,
        icon: None,
        // 0 is "no listener advertised" (§8) and stays 0 until a 100 says
        // otherwise. Filling in the default 10600 for a user who never claimed
        // it points a DCC attempt at a dead port — or, worse, at the dialler's
        // own listener.
        dcc_port: 0,
        connected_at,
        last_active: connected_at,
        // §4.5: a user is in Public Chat without ever joining it.
        // `User.__init__` seeds `self.chats = {PUBLIC_CHAT}`, so a 208
        // filtered by `chat=1` reaches everyone from the moment they log in
        // with no 202 required. There *is* a *Join Chat On Connect* bit
        // (§7.5, byte 4 `0x08`) that looks like it governs this, but it is
        // clear in the stock User and Guest masks, so gating on it would leave
        // every stock account out of Public Chat and make chat look broken.
        chats: [PUBLIC_CHAT].into_iter().collect(),
        transfer_key,
        perms,
        class_id: account.class_id,
        is_owner: account.is_owner,
    };

    // Register **and** build the 101 from the table including us, in one lock
    // acquisition. Doing these separately is a live race, and it is what
    // `impl/kdxsrv` does: between building the 101 and inserting into the map,
    // a second login can complete — it is missing from our 101, and its own
    // 103 push missed us because we were not yet in the table, so *neither
    // user ever learns about the other* (§6.2).
    let (user_id, user_list) = state.admit(entry)?;

    // From here on every exit path must deregister, including the `?` on the
    // very next line. The guard does it on drop.
    let _departure = Departure {
        state: Arc::clone(&state),
        user_id,
        name: account.realname.clone(),
    };

    state.note_login(&login);
    state.say(format!(
        "{} logged in as {} (id {})",
        addr.ip(),
        log_safe(&login, 32),
        user_id
    ));

    // What a real server sends on connect. All three are **pushes**: nothing
    // asked for them, so they carry their own reference and counter 0 (§8.1).
    //
    // §7.1 is `CONFIRMED` that a *real* server sends 105 only after the client
    // sends 100 Set Identity — a client that logs in and waits gets 101 and
    // nothing else, and never learns its transfer key. The Python sends all
    // three immediately and the vendor client accepts that, so the Python's
    // order is kept because it is the one verified against the vendor client.
    // A *client* must not assume it.
    peer.push(op::USER_LIST, &user_list)?;

    let (name, description, hostname, greeting) = state.with_config(|c| {
        (
            c.name.clone(),
            c.description.clone(),
            c.hostname.clone(),
            c.greeting.clone(),
        )
    });
    peer.push(
        op::SERVER_INFO,
        &messages::build_server_info(
            &transfer_key,
            u64::from(user_id),
            messages::VERSION_WORD,
            &name,
            &description,
            &hostname,
        ),
    )?;

    // §7.5's *Dont Show Greeting* bit (byte 7, `0x02`). Clear in all three
    // stock masks, so a stock account still gets the greeting; the Python has
    // no such gate at all.
    let hushed = privileges::has_bit(&perms, privileges::bit::DONT_SHOW_GREETING);
    if !greeting.is_empty() && !hushed {
        peer.push(op::SERVER_GREETING, &messages::build_greeting(&greeting))?;
    }

    // 103 to everyone but the joiner, after we are in the table.
    if let Some(rec) = state.user_record_payload(user_id) {
        state.push(Audience::AllExcept(user_id), op::USER_JOINED, &rec);
    }

    let mut sess = Session {
        user_id,
        login,
        addr,
        connected_at,
        transfer_key,
        peer,
        state: Arc::clone(&state),
        files,
        last_listed: Vec::new(),
        budget: Budget::new(),
        fanout: Fanout::new(),
        monitor_open: false,
        catalog_built: false,
    };

    pump(&mut conn, &mut sess)
}

/// Deregister and announce a departure, whatever the reason.
///
/// A guard rather than a `finally`-shaped tail so that an early `?` between the
/// successful `admit` and the read loop cannot skip it.
struct Departure {
    state: Arc<State>,
    user_id: UserId,
    name: String,
}

impl Drop for Departure {
    fn drop(&mut self) {
        let name = match self.state.remove(self.user_id) {
            Some(u) => u.name,
            None => std::mem::take(&mut self.name),
        };
        // 104 (§6.10): the id that left, then the constant `0x07000000` — read
        // the same for a clean close, an admin kick and a kick with a ban, so
        // it does **not** encode why.
        self.state.push(
            Audience::All,
            op::USER_DEPARTED,
            &messages::build_user_departed(self.user_id),
        );
        self.state
            .say(format!("{} left", log_safe(&name, 32)));
    }
}

/// Read frames and dispatch until the peer goes away.
fn pump(conn: &mut Conn, sess: &mut Session) -> Result<(), SessionError> {
    loop {
        let (hdr, body) = match conn.read_frame() {
            Ok(f) => f,
            // A peer that hung up cleanly on a frame boundary is not an error;
            // "closed after 12/16" and "closed after 0/16" are different bugs
            // and `ConnError::Closed` carries the counts so they can be told
            // apart.
            Err(ConnError::Closed { got: 0, .. }) => return Ok(()),
            Err(e) => return Err(e.into()),
        };

        // 153 User Info reports this (§6.7b). One lock acquisition per inbound
        // frame, touching nothing else.
        let now = messages::kdx_now();
        sess.state.update_user(sess.user_id, |u| u.last_active = now);

        // The `Arc` is cloned out first so the `Responder` borrows a local
        // rather than `sess`, which the handlers take by `&mut`.
        let peer = Arc::clone(&sess.peer);
        let mut r = Responder::new(&peer, &hdr);
        dispatch(sess, &hdr, &body, &mut r)?;

        // §4.8: §7.10 calls `0/0` "the success ack that every request
        // receives" and `kdx-net/tests/live.rs` asserts the vendor server acks
        // a 100 with one, but `impl/kdxsrv` sends it from `on_300` and nowhere
        // else — and the vendor client is content either way. So: answer every
        // request that produced no frame of its own, and **never** send `0/0`
        // in addition to a data reply, which would put two frames on one
        // reference and is untested. The load-bearing part is that *something*
        // comes back: silence is what hangs a client.
        if !r.answered() {
            r.ack()?;
        }
    }
}

/// One request.
fn dispatch(
    sess: &mut Session,
    hdr: &Header,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    match hdr.msgtype {
        op::SET_IDENTITY => on_100_set_identity(sess, body, r),
        op::PING => on_108_ping(sess, body, r),
        GET_SERVER_GREETING => on_112_get_server_greeting(sess, body, r),
        GET_EXTRA_SERVER_INFO => on_113_get_extra_server_info(sess, body, r),
        GET_MY_ADDRESS => on_115_get_my_address(sess, body, r),
        SERVER_HISTORY_JOIN => on_180_server_history_join(sess, body, r),
        SERVER_HISTORY_LEAVE => on_182_server_history_leave(sess, body, r),
        records::op::CREATE_PRIVATE_CHAT => on_200_create_private_chat(sess, body, r),
        records::op::DELETE_CHAT => on_201_delete_chat(sess, body, r),
        op::JOIN_CHAT => on_202_join_chat(sess, body, r),
        op::LEAVE_CHAT => on_204_leave_chat(sess, body, r),
        op::SEND_CHAT_TEXT => on_207_send_chat_text(sess, body, r),
        records::op::SET_CHAT_TOPIC => on_209_set_chat_topic(sess, body, r),
        records::op::CHAT_INVITE => on_211_chat_invite(sess, body, r),
        GET_CHAT_LIST => on_214_get_chat_list(sess, body, r),
        records::op::CREATE_CHAT => on_217_create_chat(sess, body, r),
        records::op::GET_CHAT => on_218_get_chat(sess, body, r),
        records::op::SET_CHAT => on_220_set_chat(sess, body, r),
        messages::op::GET_CHAT_DCC => on_222_get_chat_dcc(sess, body, r),
        records::op::SEND_PM => on_300_send_private_message(sess, body, r),
        files::op::GET_FILE_LIST => on_400_get_file_list(sess, body, r),
        files::op::GET_FILE_INFO => on_409_get_file_info(sess, body, r),
        files::op::CREATE_FOLDER => on_402_create_folder(sess, body, r),
        files::op::CREATE_ALIAS => on_403_create_alias(sess, body, r),
        files::op::MOVE_TO_TRASH => on_405_move_to_trash(sess, body, r),
        files::op::MOVE => on_407_move(sess, body, r),
        files::op::SET_FILE_INFO => on_411_set_file_info(sess, body, r),
        files::op::FILE_SEARCH => on_452_file_search(sess, body, r),
        files::op::LAUNCH_FILE => on_420_launch_file(sess, body, r),
        records::op::GET_USER_INFO => on_152_get_user_info(sess, body, r),
        records::op::DISCONNECT_USER => on_150_disconnect_user(sess, body, r),
        records::op::SEND_BROADCAST => on_154_send_broadcast(sess, body, r),
        settings::op::GET => on_170_get_server_settings(sess, body, r),
        settings::op::SET => on_172_set_server_settings(sess, body, r),
        EMPTY_TRASH => on_421_empty_trash(sess, body, r),
        OPEN_CONNECTION_MONITOR => on_140_open_connection_monitor(sess, body, r),
        CLOSE_CONNECTION_MONITOR => on_141_close_connection_monitor(sess, body, r),
        GET_CONNECTION_MONITOR_INFO => on_142_get_connection_monitor_info(sess, body, r),
        GENERATE_CATALOG => on_450_generate_catalog(sess, body, r),
        GET_ACCOUNT_CLASS => on_502_get_account_class(sess, body, r),
        SET_ACCOUNT_CLASS => on_504_set_account_class(sess, body, r),
        GET_ACCOUNT_CLASS_LIST => on_505_get_account_class_list(sess, body, r),
        CHANGE_OWN_PASSWORD => on_550_change_own_password(sess, body, r),
        OPEN_PROCESS_MONITOR | GET_PROCESS_LIST => on_802_get_process_list(sess, body, r),
        CLOSE_PROCESS_MONITOR => on_801_close_process_monitor(sess, body, r),
        GET_FOLDER_ACCESS_LIST => on_1106_get_folder_access_list(sess, body, r),
        records::op::CREATE_FOLDER_ACCESS => on_1100_create_folder_access(sess, body, r),
        records::op::DELETE_FOLDER_ACCESS => on_1101_delete_folder_access(sess, body, r),
        records::op::GET_FOLDER_ACCESS => on_1103_get_folder_access(sess, body, r),
        records::op::SET_FOLDER_ACCESS => on_1105_set_folder_access(sess, body, r),
        records::op::CREATE_ACCOUNT => on_507_create_account(sess, body, r),
        records::op::DELETE_ACCOUNT => on_508_delete_account(sess, body, r),
        records::op::GET_ACCOUNT => on_509_get_account(sess, body, r),
        records::op::SET_ACCOUNT => on_511_set_account(sess, body, r),
        GET_ACCOUNT_LIST => on_512_get_account_list(sess, body, r),
        news::op::CREATE_NEWSGROUP => on_600_create_newsgroup(sess, body, r),
        news::op::DELETE_NEWSGROUP => on_601_delete_newsgroup(sess, body, r),
        news::op::GET_NEWSGROUP => on_602_get_newsgroup(sess, body, r),
        news::op::SET_NEWSGROUP => on_604_set_newsgroup(sess, body, r),
        news::op::GET_NEWSGROUP_LIST => on_605_get_newsgroup_list(sess, body, r),
        news::op::GET_NEWS_MESSAGES => on_607_get_news_messages(sess, body, r),
        news::op::GET_NEWS_MESSAGE => on_609_get_news_message(sess, body, r),
        news::op::POST_NEWS_MESSAGE => on_611_post_news_message(sess, body, r),
        news::op::DELETE_NEWS_MESSAGE => on_612_delete_news_message(sess, body, r),
        // Anything else. `impl/kdxsrv`'s `dispatch` answers `1/20` *Access
        // Denied*, whose comment says it is "what a stock server says for a
        // request an account may not make" — true, but a different condition
        // from this one. §7.10 names `1/4` *Operation is unimplemented* for
        // exactly this, and `state::Handle::unimplemented` sends it.
        //
        // `1/20` is kept for parity with the implementation the vendor client
        // has actually been driven against; `1/4` is the semantically right
        // code and is **untested here**. The load-bearing part is that
        // *something* type-1 comes back with the echo rules — silence is what
        // hangs a client — not which code it is (§4.7).
        _ => r.denied(),
    }
}

// ===========================================================================
// handlers — §6.1, §6.4, §6.5, §6.8, §7.1–§7.7, §7.10
// ===========================================================================

/// 100 Set Identity (§6.1) → `0/0`, and a 102 to everyone including the sender.
fn on_100_set_identity(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // A fan-out: one 100 with a 256-colour icon becomes a ~2 KB 102 to every
    // connected user.
    if !sess.spend(r)? {
        return Ok(());
    }

    // A record whose declared strings overrun it is `None`, and a hostile icon
    // block is a *missing* icon rather than a disconnect: `parse_icon_block`
    // returns `None` for anything whose pixel count is neither 512 nor 1024,
    // so a `u16` icon length of 65 535 is honoured by the stride and then
    // dropped. A parsed icon is at most `2 + 3*256 + 1024` = 1794 bytes.
    let Some((rec, _stride)) = messages::parse_user_record(body, 0) else {
        return r.malformed();
    };

    // §6.5 of the porting notes: the id at `+0x00` is the client's and is
    // ignored. Ids are assigned server-side, and a client sending someone
    // else's must not be able to impersonate them. `apply_identity` never
    // looks at it.
    //
    // The three field rules are asymmetric **on purpose** (§4.13): the name is
    // kept when the new one is empty, the colours are taken unconditionally,
    // and the DCC port is taken only when non-zero.
    //
    // Ignoring the inbound DCC port at `+0x08` was a real, hard-found bug:
    // leaving every user on the default 10600 meant a peer dialling from the
    // user list reached whatever happened to be on that port — usually the
    // dialler's own listener (§8).
    if sess
        .state
        .update_user(sess.user_id, |u| u.apply_identity(&rec))
        .is_none()
    {
        // Removed under us — the connection is finished either way.
        return r.denied();
    }

    r.ack()?;

    // §6.1: 102 goes to **everyone including the sender**. It is a push even
    // for the sender, whose own 100 is in flight at this moment — that is the
    // exact case `impl/kdxsrv`'s `own=True` flag exists for, and the one a
    // naive port gets wrong.
    if let Some(payload) = sess.state.user_record_payload(sess.user_id) {
        sess.state.push(Audience::All, op::USER_CHANGED, &payload);
    }
    Ok(())
}

/// 108 Ping → 109 with an empty payload (§7.10).
fn on_108_ping(
    _sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    r.reply(op::PONG, &[])
}

/// 112 Get Server Greeting (§6.7a) → 107 Server Greeting, **pushed, and
/// nothing else**.
///
/// The request carries an empty payload and it is not read. Answering it at
/// all is the first half of the fix: 112 was in no dispatch table, in either
/// implementation, so *Commands → server → Show Greeting* in the vendor client
/// got `1/20` and the client said *"Operation: Unknown!"*.
///
/// The second half is the framing, and it is **the one observed exception to
/// §8.1's reply rule** in this file. See the comment on the send below: a
/// reply-framed 107 is dropped by the vendor client without a word; the
/// byte-identical push opens the window.
/// The host's operating system, for a 114 (§7.10).
///
/// The vendor answers a 113 with something like `Linux 6.8.0-117-generic`, so
/// that is the shape: kernel name and release, from `/proc/sys/kernel` because
/// this port has no `libc` to call `uname` through (`rust/README.md`). Anywhere
/// without a `/proc` — macOS, Windows, a container built without it — falls
/// back to the target triple's own name, which is true and less specific.
///
/// **This is a deliberate disclosure and it is the vendor's.** A kernel release
/// tells a scanner which local privilege escalations to try, and nothing in
/// §7.10 shows a vendor server gating 113 behind a privilege. An operator who
/// disagrees changes this function, which is why it is one function and not an
/// expression inlined into the handler.
///
/// Read once. It cannot change while the process runs, and a peer that can send
/// a 113 can send a thousand.
fn os_description() -> &'static str {
    static OS: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    OS.get_or_init(|| {
        let read = |p: &str| {
            std::fs::read_to_string(p)
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        };
        match (
            read("/proc/sys/kernel/ostype"),
            read("/proc/sys/kernel/osrelease"),
        ) {
            (Some(kind), Some(release)) => format!("{kind} {release}"),
            (Some(kind), None) => kind,
            _ => std::env::consts::OS.to_string(),
        }
    })
}

/// 113 Get Extra Server Info (§7.10) → 114, carrying the host's OS.
///
/// Empty request, no privilege: §7.10's table lists it beside 108 Ping and 115
/// with nothing between them and an answer, and `impl/adm_test.py` exercises it
/// as an ordinary user. See [`os_description`] for what is disclosed and why.
fn on_113_get_extra_server_info(
    _sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    r.reply(
        EXTRA_SERVER_INFO,
        &records::build_extra_server_info(os_description()),
    )
}

/// 115 Get My Address (§7.10) → 116, the address this connection came from.
///
/// The point of it is §8.2: a client behind NAT cannot know the address a peer
/// would have to dial to reach it, and this is how it finds out — the same
/// question `kdx-gui`'s UPnP window asks a router. So what goes back is the
/// **peer's** address as this server sees it, never anything the client sent.
///
/// `host:port`, as `impl/kdxsrv` writes it. The port is the source port of
/// *this* connection and not the peer's DCC port, which is what a 100 Set
/// Identity carries and what a caller would actually dial; §7.10 does not say
/// which the vendor sends and no capture in this tree has one. Written the way
/// the implementation that has been driven against the vendor client writes it,
/// and flagged here rather than quietly improved.
fn on_115_get_my_address(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    let addr = format!("{}:{}", sess.addr.ip(), sess.addr.port());
    r.reply(
        records::op::YOUR_ADDRESS,
        &records::build_your_address(&addr),
    )
}

/// How many audit lines a 180 replays before the live 183s start (§7.10).
///
/// `impl/kdxsrv`'s number. It is a **frame count**, not a byte budget: each
/// line is its own 183 push, so a fresh subscriber costs 40 frames on a busy
/// server and the fan-out budget in [`Session::spend`] is what stops that being
/// free.
const HISTORY_REPLAY: usize = 40;

/// 180 Server History Join (§7.10) → 181, then a 183 for each line already
/// held.
///
/// Gated on *Can View Server History* — §7.5 byte 7 `0x01`, one of the bits
/// `state.rs` names — because the log carries addresses, logins and what each
/// account tried to do.
///
/// The 181 is a **reply** and the 183s are **pushes**, which is §8's ordinary
/// division and not a subtlety here: the 181 answers the 180, and a history
/// line is a thing that happened rather than an answer to anything. That the
/// replayed ones are pushes is what lets them share a code path with the live
/// ones [`crate::state::State::say`] sends.
///
/// # Nothing could subscribe until now
///
/// `State::watch_history` and the 183 fan-out have been here since the daemon
/// was written and `main.rs` has been calling `say` for every connection,
/// refusal, login and departure the whole time. The set it pushed to was always
/// empty, because 180 was not in the dispatch table and fell through to `1/20`.
/// This handler is the whole of the fix; no state moved.
fn on_180_server_history_join(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::VIEW_SERVER_HISTORY) {
        return r.denied();
    }
    // A fan-out of up to `HISTORY_REPLAY` frames, charged before any of them
    // go out — the same treatment a 100 with an icon gets.
    if !sess.spend(r)? {
        return Ok(());
    }
    // Subscribe and snapshot under one lock, so a concurrent `say()` cannot
    // land in both the replay below and this session's live 183 feed (a
    // duplicated, misordered audit line). See `State::history_join`.
    let backlog = sess.state.history_join(sess.user_id, HISTORY_REPLAY);
    r.reply(records::op::HISTORY_JOINED, &[])?;
    // Oldest first, which is the order `State::history_join` returns and the
    // order a window appends in.
    for line in backlog {
        sess.peer.push(
            records::op::HISTORY_ADDED,
            &records::build_history_entry(&line.line, line.when),
        )?;
    }
    Ok(())
}

/// 182 Server History Leave (§7.10) — unsubscribe, and **no reply**.
///
/// §7.10's table gives 182 a response of `—`, the same as 141 Close Connection
/// Monitor, so this answers with silence rather than the `0/0` [`pump`] would
/// otherwise add.
///
/// Ungated on purpose, where 180 is gated: an account that has lost *Can View
/// Server History* between joining and leaving must still be able to stop
/// receiving what it may no longer see. Refusing the *unsubscribe* would leave
/// it subscribed.
fn on_182_server_history_leave(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    sess.state.watch_history(sess.user_id, false);
    r.answered_by_silence();
    Ok(())
}

fn on_112_get_server_greeting(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // §7.5's *Dont Show Greeting* bit (byte 7, `0x02`), read fresh from the
    // roster rather than from the login-time copy so that a 511 which sets it
    // takes effect without a reconnect. Honoured here as well as in [`serve`]:
    // the bit is named for the greeting, not for one moment in the session, so
    // an operator who sets it on an account means that account does not see
    // it. It is clear in all three stock masks, so no stock account is
    // affected. If it turns out to govern only the connect-time push, this is
    // the line to delete.
    if sess.may(privileges::bit::DONT_SHOW_GREETING) {
        return r.ack();
    }
    let greeting = sess.state.with_config(|c| c.greeting.clone());
    // No greeting configured is not a failure: `0/0` says "done, nothing to
    // show". An empty 107 would pop an empty window on a client that asked a
    // perfectly reasonable question. [`serve`] suppresses the same case.
    if greeting.is_empty() {
        return r.ack();
    }
    // A **push**, not a reply — and then the `0/0` ack. §8.1 is `CONFIRMED`
    // that a frame answering a request echoes the request's reference with
    // counter 1, and this frame does answer a 112, so this handler used to
    // send it as a reply on the specification's authority alone. That was the
    // one part of it not backed by an observation, and the observation has
    // since been made: **107 is the exception.**
    //
    // Driven against the vendor client, local server, *Commands → server →
    // Show Greeting*. With the reply: the 112 arrives, a reply-framed 107 of
    // 103 bytes goes back over the same connection, the client reports no
    // error of any kind — and no greeting window opens. Rebuilt with the push
    // below and nothing else changed, on the same client and the same
    // greeting, the window opens with the full text. A reply-framed 107 is
    // dropped in silence; the push-framed one is not.
    //
    // The likely reason is that the payload here is the connect-time
    // greeting's, byte for byte ([`serve`] sends the same
    // `build_greeting(&greeting)`), so the client has exactly one 107 handler
    // and it hangs off the push path — it never learned to expect a 107 as an
    // answer to anything, because until 112 was dispatched at all nothing ever
    // sent one that way. Nothing new goes on the wire either way: the frame
    // this line writes is the frame the connect-time greeting already writes.
    //
    // **And nothing else.** This used to send the push *and* a `0/0`, on the
    // reasoning that a strict client waiting on its own reference must get
    // something back. The vendor server was then read from the other end: a
    // bare 112 put to a stock `KDXServer.lexe` comes back as one push-framed
    // 107 and no type-1 at all (§7.10, §8.1). So the ack was ours, not the
    // protocol's — one frame per session that a stock server does not send.
    //
    // Dropped rather than kept, for three reasons and in this order:
    //
    // 1. **The capture decides.** Where a vendor server has been observed, a
    //    clean-room server sends what it sends; "harmless and also correct" is
    //    not a reason to add a frame nobody saw. The client that matters is
    //    happy either way, which makes this exactly the kind of divergence that
    //    survives forever because nothing ever fails because of it.
    // 2. **It contradicted this file's own rule.** `pump` says: never send
    //    `0/0` in addition to a frame of the request's own, because that puts
    //    two answers on one request and is untested. The push *is* that frame;
    //    it just does not carry reply framing.
    // 3. A client that waited on the reference would already hang against the
    //    vendor, so nothing can depend on the ack that does not depend on the
    //    vendor being unusable.
    //
    // The two branches above still ack, and that is not an inconsistency: they
    // push nothing, and a request that produces no frame at all must produce
    // something — silence is what hangs a client. What a vendor server does
    // when it has no greeting to show is unobserved (`GUESS`); a capture of a
    // 112 put to a server whose greeting is empty would settle it.
    sess.peer
        .push(op::SERVER_GREETING, &messages::build_greeting(&greeting))?;
    // Not `r.ack()`: this tells `pump` the request has been answered without
    // writing anything more.
    r.answered_by_push();
    Ok(())
}

/// 202 Join Chat (§6.4) → 203 to the caller, 205 to the room.
fn on_202_join_chat(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // The payload is eight bytes with the id in the first word; the second is
    // zero in every capture. `impl/kdxsrv` falls back to Public Chat for a
    // short body, which turns a malformed request into a silent join
    // somewhere the client is not expecting.
    let Some(chat_id) = messages::be32(body, 0) else {
        return r.malformed();
    };

    if !sess.may(privileges::bit::JOIN_CHAT) {
        return r.denied();
    }

    // `State::join_chat` refuses an id that is not in the chat table and caps
    // membership; `on_202` in the Python does neither, so a peer sending 202
    // for 2^32 distinct ids grows the set without limit (§6.4). All three
    // refusals answer `1/20` and do not say which: distinguishing "no such
    // room" from "not allowed" makes the id space enumerable.
    //
    // **The cap is `ServerConfig::max_chats_per_user` and lives nowhere else.**
    // This module used to open with a `pub const MAX_CHATS_PER_USER: usize =
    // 64` that named the same limit and stated a different number from the one
    // actually in force (32), which nothing read — a constant that documents a
    // limit it does not impose is worse than no constant, because the next
    // reader believes it. If this file ever needs the number, it asks
    // `with_config` for it.
    let Ok(members) = sess.state.join_chat(sess.user_id, chat_id) else {
        return r.denied();
    };

    let name = sess.state.chat_name(chat_id);
    r.reply(
        op::CHAT_WINDOW_INFO,
        &messages::build_chat_window_info(chat_id, &name, &members, messages::kdx_now()),
    )?;

    // 205 (§6.10) is **twelve** bytes — `chat_id || user_id || flags`.
    // `impl/kdxsrv/chatops.py` sends `struct.pack(">II", …)` = eight, and the
    // vendor client tolerates it the same way it tolerated the four-byte 104
    // that stayed wrong for months. §6.10 is `CONFIRMED` at twelve and the
    // spec wins (§5.2). `messages::parse_chat_user` accepts both.
    sess.state.push(
        Audience::ChatExcept(chat_id, sess.user_id),
        op::CHAT_USER_JOINED,
        &records::build_chat_user(chat_id, sess.user_id),
    );
    Ok(())
}

/// 222 Get Chat DCC Addresses → 223, the DCC endpoints of a **voice** chat's
/// other members (§9.1).
///
/// `CONFIRMED` against a stock 1.620 server (`captures/rust-dcc222/`): the
/// request is a bare `u32be` chat id and the reply lists the other members'
/// `host:port`, excluding the asker. The error surface is measured too and is
/// reproduced here — a stock server answered
///
/// * an **empty** payload with `1/2` (malformed),
/// * a **non-voice** chat with `1/20` (refused — it is the voice flag that
///   gates it, not membership: a member of the non-voice Public Chat still got
///   `1/20`),
/// * a **missing** chat with `1/12`.
///
/// So the three refusals are distinct here, unlike the join path which folds
/// them to one `1/20` to keep the id space unenumerable. They are kept
/// distinct because that is what the vendor server does, and a 222 does not
/// leak a room's existence the way a blind 202 would: a voice chat is in the
/// 215 list already.
fn on_222_get_chat_dcc(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    let Some(chat_id) = messages::be32(body, 0) else {
        // 1/2, the empty-payload refusal the stock server gives.
        return r.refuse(1, 2);
    };
    if sess.state.chat(chat_id).is_none() {
        // 1/12 (0x0c), "no such chat".
        return r.refuse(1, 12);
    }
    if !sess.state.chat_is_voice(chat_id) {
        // 1/20 (0x14), the same refusal a non-voice chat gives the vendor.
        return r.refuse(1, 20);
    }
    let peers: Vec<messages::ChatDccPeer> = sess
        .state
        .chat_dcc_peers(chat_id, sess.user_id)
        .into_iter()
        .map(|(user_id, address)| messages::ChatDccPeer {
            user_id,
            address,
            extra: String::new(),
        })
        .collect();
    r.reply(messages::op::CHAT_DCC, &messages::build_chat_dcc(&peers))
}

/// 204 Leave Chat → `0/0`, and a 206 to the room.
fn on_204_leave_chat(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    let Some(chat_id) = messages::be32(body, 0) else {
        return r.malformed();
    };
    let was_member = sess.state.leave_chat(sess.user_id, chat_id);
    r.ack()?;
    // Only when they were actually in it. The Python pushes unconditionally,
    // so a client repeating 204 for a room it is not in fans a 206 out to that
    // room every time.
    if was_member {
        // The leaver is no longer a member, so `Audience::Chat` already
        // excludes them.
        sess.state.push(
            Audience::Chat(chat_id),
            op::CHAT_USER_DEPARTED,
            &records::build_chat_user(chat_id, sess.user_id),
        );
    }
    Ok(())
}

/// 207 Send Chat Text (§6.5) → `0/0`, and a 208 to the room **including the
/// sender**.
fn on_207_send_chat_text(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // The cheap half of the conversation budget, here at the top where the old
    // shared `spend` used to be: a connection that cannot afford *any* fan-out
    // is refused before this handler touches the roster at all.
    if !sess.fanout_gate(r)? {
        return Ok(());
    }
    // **The rest of the budget is spent at the bottom of this function**, and
    // that is the one thing about it worth reading twice. [`Fanout`] charges a
    // line for what it is about to cost — its payload times the number of
    // people in the room — and neither of those is known until the payload has
    // been parsed and the room resolved. The checks between here and there are
    // two roster reads and no writes; a refused line pays for them, which is
    // cheaper than the frame that carried it was to decrypt.
    //
    // The permission and membership refusals therefore come *before* the flood
    // refusal, which is also the right order for a second reason: a `4/119`
    // that arrived only for rooms you are actually in would tell a stranger
    // which chat ids exist (§6.6).
    //
    // `+0x00` chat id, `+0x04` sender, `+0x08` flags, then the text. §6.5
    // records **no length cap** for 207/208 and none has ever been measured,
    // so none is invented here — but `MAX_CONTROL_PAYLOAD` bounds it at
    // 64 KiB, and that is what makes the fan-out affordable. Anyone raising
    // that cap is raising it once per member of the room.
    if body.len() < 12 {
        return r.malformed();
    }
    let Some(raw_chat) = messages::be32(body, 0) else {
        return r.malformed();
    };
    // 0 means Public Chat (§6.5).
    let chat_id = if raw_chat == 0 { PUBLIC_CHAT } else { raw_chat };

    if !sess.may(privileges::bit::SEND_CHAT) {
        return r.denied();
    }
    // **Membership first, then §7.6's per-room send mask.**
    //
    // The mask alone was not enough and the hole was demonstrated: a private
    // chat (200/216) is created with `FULL_ACCESS` in all three masks and is
    // absent from the 215 list, so its id is unadvertised but not secret — a
    // 216 hands it to the owner and a 212 to each invitee. Any *other*
    // logged-in user who learned that id could speak into the room without
    // ever joining it, and `Audience::Chat` delivered the text to exactly the
    // people who believed the room was theirs. `state.rs` names this case in
    // as many words at `stock_chats`: narrowing a room's masks is not enough
    // if a session loop gates 207 on the mask without also checking
    // membership. Neither implementation checked it.
    //
    // Both facts in one lock acquisition, and both answering the same `1/20`
    // every other 207 refusal sends: distinguishing "you are not in that room"
    // from "your class may not speak there" from "there is no such room" makes
    // the chat id space enumerable (§6.6).
    //
    // This costs a legitimate client nothing. §4.5 seeds every user into
    // Public Chat at login, a chat id of 0 means Public Chat, and every other
    // room the vendor client can address it has opened with a 202 first.
    let Some((class_id, member)) = sess
        .state
        .with_user(sess.user_id, |u| (u.class_id, u.chats.contains(&chat_id)))
    else {
        // Removed from the roster under us; this connection is finished either
        // way, and `sess.class_id()`'s fallback of class 0 would be the wrong
        // guess to make here.
        return r.denied();
    };
    let allowed = member
        && match sess.state.chat(chat_id) {
            Some(c) => class_allowed(c.send_mask, class_id),
            None => false,
        };
    if !allowed {
        return r.denied();
    }

    let out = forward_chat_text(body, chat_id, sess.user_id);
    // Resolved once, charged for, then written to (§6.5: the room **including**
    // the sender). `push_to` exists so that the audience the budget priced and
    // the audience the frame reaches are the same list.
    let targets = sess.state.recipients(Audience::Chat(chat_id));
    if !sess.spend_fanout(r, out.len(), targets.len())? {
        return Ok(());
    }
    // The ack goes out **before** the fan-out and only once the line has been
    // accepted, so `0/0` on a 207 means exactly one thing: this line is being
    // delivered. Every other outcome is a type 1 that says which
    // (`crate::chatflow`).
    r.ack()?;
    sess.state.push_to(&targets, op::RECV_CHAT_TEXT, &out);

    sess.state.say(format!(
        "<{}> {}",
        log_safe(&sess.display_name(), 32),
        log_safe(&messages::text(&body[12..]), 80)
    ));
    Ok(())
}

/// 214 Get Chat List (§6.8) → 215, **filtered to what this class may see**.
fn on_214_get_chat_list(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // The payload is ignored, not merely expected to be empty: a stock server
    // answered a four-byte `ffffffff` with the list
    // (`captures/rust15/c3-layout.txt` §7).
    //
    // Private chats are excluded from the list, which is this server's
    // divergence and is argued at `state::Chat::private`. Chat ids are **not**
    // sequential — §6.8 records a 217-created room coming back as
    // `1993642396` — so a client must take ids from the record and never
    // assume 1, 2, 3 continues.
    //
    // **The filter is new and it is what makes 217's masks mean anything.**
    // Until 217 was dispatched, every room on this server was one of the stock
    // three and the only narrow one was the Admin Lounge, so an unfiltered
    // list was very nearly the right list. Now an operator can build a room
    // whose `read_mask` names one class, and a list that shows it to everybody
    // hands its id to exactly the people it was narrowed against — who cannot
    // join it, but who can see it exists and who it is for.
    r.reply(
        records::op::CHAT_LIST,
        &sess
            .state
            .chat_list_payload(sess.class_id(), sess.may(privileges::bit::CREATE_MODIFY_CHATS)),
    )
}

// ---------------------------------------------------------------------------
// the seven chat opcodes §7.6 and §7.11 describe and this server used to refuse
// ---------------------------------------------------------------------------
//
// # What gates them, and how that was settled
//
// Every gate below is a **measured** bit, not a plausible one. The reason for
// the insistence is in the answer: 217, 218, 220 and 201 are gated by byte 4
// bit `0x04`, which had no name in §7.5's table at all and which
// `privileges::has` listed among the rows nobody had mapped. The plausible
// candidates were its four labelled neighbours in the same byte — *Can Send
// Messages*, *Can Create Private Chat*, *Can Set Chat Topic*, *Join Chat On
// Connect* — so a reader picking the likely one would have picked a named bit
// and been wrong for all four opcodes at once. One account per bit of bytes 0
// and 4, each carrying that bit plus *Can Login* and nothing else, against a
// stock `KDXServer.lexe` 1.620 (`captures/rust16/g1-bits.txt`).
//
// | opcode | account privilege | the room's own masks |
// | 200 Create Private Chat | `CREATE_PRIVATE_CHAT` (4, `0x20`) | — |
// | 201 Delete Chat | `CREATE_MODIFY_CHATS` (4, `0x04`) | none |
// | 209 Set Chat Topic | `SET_CHAT_TOPIC` (4, `0x10`) | `topic_mask` |
// | 211 Chat Invite | **none** | none |
// | 217 Create Chat | `CREATE_MODIFY_CHATS` | — |
// | 218 Get Chat | `CREATE_MODIFY_CHATS` | none |
// | 220 Set Chat | `CREATE_MODIFY_CHATS` | none |
//
// Two rows in that table are the kind of thing this project has been bitten by
// and are therefore stated rather than left implicit:
//
// * **211 carries no privilege gate on a stock server.** The control account —
//   *Can Login* and nothing else — invited a session successfully. What it
//   does require is membership of the room, which is enforced below.
// * **202 Join Chat carries no privilege gate either**, which this server
//   nonetheless applies (`join_chat`). That is pre-existing hardening; it is
//   now known to be a deviation rather than a match, and it is recorded at
//   `captures/rust16/EVIDENCE.txt` rather than quietly changed here.
//
// # The one vendor behaviour this server deliberately does not copy
//
// Byte 0 bit `0x80` — which this tree calls `protected_account` on the
// strength of it blocking a 508 — is a **superuser bit** on a stock server. An
// account of class 2 whose entire bitmap is `0x88` and fifteen zero bytes
// answered OK to all seven of these opcodes, and joined, spoke in and set the
// topic of rooms that exclude class 2 at `+0x14`, `+0x18` and `+0x1c`
// respectively (`captures/rust16/g4-superbit.txt`, `g1-bits.txt`). That also
// explains `captures/rust15/c5-slots.txt`'s "an administrator is refused by
// none of the three masks", which recorded the effect and attributed it to the
// class: the stock owner ships exactly `8000000000000200`.
//
// It is not implemented. A bit whose editor row says *Protected Account*, and
// which silently grants every chat operation and walks through every room's
// access mask, is precisely the trap `state::stock_chats` describes for the
// Admin Lounge — a default an operator reads once, believes, and never checks.
// An operator who wants an account to do these things ticks the boxes that do
// them. This is a divergence, and it is here so that it is not a silent one.

/// 200 Create Private Chat (§6.9) → 216 to the caller, and nothing to anyone
/// else.
fn on_200_create_private_chat(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered: 200 takes an empty payload and grows the chat table, so it is
    // the cheapest request on this server that costs it memory. Same bucket
    // and same reasoning as 600's.
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::CREATE_PRIVATE_CHAT) {
        return r.denied();
    }
    let Some(chat) = sess.state.create_private_chat(sess.user_id) else {
        // Past `state::MAX_CHATS`. §7.10 has no code for "too many" and `1/20`
        // is the least informative true thing to say — the same choice 600
        // makes, and the refusal is **visible**, which is the property that
        // matters: a silently dropped 200 leaves a client waiting for a 216
        // that never comes.
        sess.state.say(format!(
            "{} asked for a private chat past the {} rooms this server holds; answering 1/20",
            log_safe(&sess.login, 32),
            crate::state::MAX_CHATS,
        ));
        return r.denied();
    };

    // 216 **is a 203 Chat Window Info record with a zero timestamp** (§6.9,
    // and `kdx_net::messages::parse_private_chat`, which is `parse_chat_window_info`
    // by another name). §6.9's own description — "an 8-byte token at `+0x08`,
    // the name at `+0x28`" — is that record's one-member case written down as
    // if it were a fixed layout; the name is at `0x24 + 4*members`, and the
    // creator is alone in the room only until somebody accepts an invitation.
    // `State::create_private_chat` has already joined the owner, so the member
    // list is exactly this session.
    r.reply(
        records::op::PRIVATE_CHAT,
        &messages::build_chat_window_info(chat.id, &chat.name, &[sess.user_id], 0),
    )?;
    sess.state.say(format!(
        "{} created private chat {} ({})",
        log_safe(&sess.display_name(), 32),
        chat.id,
        log_safe(&chat.name, 40)
    ));
    Ok(())
}

/// 201 Delete Chat (§7.11) → `0/0`, and a 221 to the room's members.
fn on_201_delete_chat(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::CREATE_MODIFY_CHATS) {
        return r.denied();
    }
    // A payload under four bytes is `1/2`, measured — **not** this server's
    // usual `1/10`, which is what `Responder::malformed` sends and what the
    // file area was inferred to use. A stock server answered `1/2` to an empty
    // 201, an empty 218 and a short 220 in the same run
    // (`captures/rust16/g2-scope.txt` §4).
    let Some(chat_id) = messages::parse_chat_id(body) else {
        return r.bad_record();
    };

    // Taken **before** the delete: after it there is nobody in the room, and a
    // 221 that reaches nobody leaves every open chat window pointing at a room
    // that no longer exists.
    let told = match sess.state.delete_chat(chat_id) {
        Ok(members) => members,
        // §7.10/§7.11, `CONFIRMED` live: the stock Public Chat is refused, and
        // with `1/20` rather than a "not permanent" code of its own.
        Err(ChatError::NotDeletable) => return r.denied(),
        Err(_) => return r.no_such_chat(),
    };

    r.ack()?;

    // 221 goes to the members of the deleted room and to **nobody else** — not
    // to the rest of the server, and not to the session that sent the 201 if it
    // was not in the room (`captures/rust15/c3-layout.txt` §6). A deleter that
    // *was* in the room is in `told` and gets both its `0/0` and the push,
    // which is the same arrangement 209 has: §6.10's captures never separated
    // "every member" from "every member except the actor", and 209's 210 is
    // `CONFIRMED` to include the sender.
    let targets = sess.state.recipients_of(&told);
    sess.state
        .push_to(&targets, records::op::CHAT_DELETED, &messages::build_chat_deleted(chat_id));

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a chat was deleted: {e}"));
    }
    sess.state.say(format!(
        "{} deleted chat {} ({} member(s) told)",
        log_safe(&sess.display_name(), 32),
        chat_id,
        told.len()
    ));
    Ok(())
}

/// 209 Set Chat Topic (§7.6) → **nothing**, and a 210 to every member of the
/// room, the sender included.
///
/// # A 209 is never replied to, and its refusals disagree about how to say no
///
/// `CONFIRMED`, and the disagreement is measured rather than tidied: a stock
/// server answers a 209 with a pushed 210 and no reply at all, and for the
/// things it will not do it sends **either** a `1/20` **or** total silence
/// depending on which thing it is.
///
/// | what | answer |
/// | payload too short to parse | silence |
/// | the caller lacks *Can Set Chat Topic* | `1/20` |
/// | no such chat | silence |
/// | the caller is not in the room | silence |
/// | the room's `topic_mask` excludes the class | `1/20` |
///
/// The two silences are `captures/rust15/c3-layout.txt` §7 and
/// `captures/rust16/g2-scope.txt` §2; the two `1/20`s are `g1-bits.txt` and
/// `g2-scope.txt` §1. Nothing measured says what a server does when two of
/// these hold at once, so the order below is this server's and is written
/// cheapest-first.
///
/// Silence is a deliberate answer here and it is spelled as one:
/// `Responder::answered_by_silence` exists precisely so that the dispatcher's
/// "every request that produced no frame gets a `0/0`" rule can be opted out
/// of by a handler that has a capture saying so, rather than by accident.
fn on_209_set_chat_topic(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered: a 209 takes the chat table's lock, writes to it, marks the store
    // dirty, and then fans a 210 out to the whole room. A stock server rations
    // it not at all.
    //
    // **The `4/119` this can send is the one frame in this handler a vendor
    // server would never send**, since the vendor answers a 209 with nothing
    // whatever. That is deliberate and it is the rule this server has already
    // been bitten by twice: a refusal nobody can see is indistinguishable from
    // a server that lost the request, and `kdx-server` was found dropping
    // relayed chat behind exactly such a silence (`crate::chatflow`). A topic
    // that did not change and said why is a bug report; one that did not
    // change and said nothing is a mystery.
    if !sess.spend(r)? {
        return Ok(());
    }
    // The topic length is a `u8` at `+0x0a` and the topic runs from `+0x0c`.
    // This server used to read a `u16be` at `+0x0a`, which sees `0x0900` for
    // the byte layout a stock server accepts and refuses every real 209 —
    // the reading is settled by the 210 the request produces, which carries
    // **two `u8` lengths** at `+0x18`/`+0x19` in exactly that relationship to
    // its bodies at `+0x1c`.
    let Some((chat_id, topic)) = messages::parse_set_chat_topic(body) else {
        r.answered_by_silence();
        return Ok(());
    };

    if !sess.may(privileges::bit::SET_CHAT_TOPIC) {
        return r.denied();
    }

    // Membership and class in one lock acquisition, for the reason 207 gives:
    // two reads can disagree, and the pair "is this user in that room, and what
    // is their class" is what both remaining gates are made of.
    let Some((class_id, member)) = sess
        .state
        .with_user(sess.user_id, |u| (u.class_id, u.chats.contains(&chat_id)))
    else {
        r.answered_by_silence();
        return Ok(());
    };
    let Some(chat) = sess.state.chat(chat_id) else {
        r.answered_by_silence();
        return Ok(());
    };
    if !member {
        r.answered_by_silence();
        return Ok(());
    }
    // `+0x1c`, and this is the mask that spent two rounds as a guess. It is
    // `CONFIRMED` now — see `state::Chat::topic_mask` for how, and for why an
    // ordinary account could never be used to measure it.
    if !class_allowed(chat.topic_mask, class_id) {
        return r.denied();
    }

    if sess.state.set_topic(chat_id, topic.clone()).is_err() {
        r.answered_by_silence();
        return Ok(());
    }

    // 210's layout was `GUESS` in §6.10 and is measured now: a `u64be`
    // timestamp, the chat id, the **setter's user id**, two `u8` lengths at
    // `+0x18` and `+0x19`, and the topic then the setter's **nickname** from
    // `+0x1c`. The nickname is the Set Identity name, not the login — a client
    // shows "Alice changed the topic", and the login is not what anybody in
    // the room has been calling this person.
    let push = messages::build_chat_topic_changed(&messages::ChatTopic {
        timestamp: messages::kdx_now(),
        chat_id,
        user_id: sess.user_id,
        topic: topic.clone(),
        nickname: sess.display_name(),
    });
    sess.state
        .push(Audience::Chat(chat_id), records::op::CHAT_TOPIC_CHANGED, &push);
    r.answered_by_silence();

    sess.state.say(format!(
        "{} set the topic of chat {} to {}",
        log_safe(&sess.display_name(), 32),
        chat_id,
        log_safe(&topic, 60)
    ));
    Ok(())
}

/// 211 Chat Invite (§7.6) → **nothing to the inviter**, and a 212 to each
/// invitee.
///
/// # The two things about 211 that are easy to get wrong, and both are silent
///
/// 1. **The count is a `u16be` at `+0x08`.** Writing it as a `u32be` there —
///    the natural guess, and the one this project made once — puts zero in the
///    half-word the server reads, so nobody is invited and *nothing at all*
///    comes back. There is no error to notice.
/// 2. **A 211 that succeeds is answered by silence on the inviter's link.** A
///    handler that acked it would be sending a frame no capture shows.
///
/// Measured at `captures/rust15/c2-invite.txt` and `c3-layout.txt` §4.
fn on_211_chat_invite(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // **The conversation budget, not the general one.** A 211 is an
    // attacker-shaped fan-out: one frame in, one 212 out per name in a list the
    // sender chooses, and the list is bounded only by `MAX_CONTROL_PAYLOAD` —
    // about sixteen thousand ids. That is the same shape as a 207 into a large
    // room, and it is charged from the same bucket for the same reason, priced
    // in bytes actually fanned out.
    if !sess.fanout_gate(r)? {
        return Ok(());
    }

    // Under 0x10 bytes is `1/2`; a well-formed 211 naming a user id that does
    // not exist is **silence**, which falls out of the filter below rather than
    // being a case of its own. No privilege bit gates 211 on a stock server —
    // see the table above the 200 handler.
    let Some((chat_id, invitees)) = messages::parse_chat_invite(body) else {
        return r.bad_record();
    };

    // Membership, and its refusal is `1/20` — **not** the silence 209 gives a
    // non-member. The two opcodes were measured on the same account in the same
    // run and they genuinely disagree (`captures/rust16/g2-scope.txt` §2), so
    // neither is normalised to the other here.
    let member = sess
        .state
        .with_user(sess.user_id, |u| u.chats.contains(&chat_id))
        .unwrap_or(false);
    if !member {
        return r.denied();
    }
    let Some(chat) = sess.state.chat(chat_id) else {
        return r.denied();
    };

    // Who actually gets one: not the inviter, even when it names itself, and
    // not anybody already in the room — a stock server sends neither, and an
    // invitee that had joined received no 212. Unknown ids drop out here too.
    let already = sess.state.chat_members(chat_id);
    let mut to: Vec<UserId> = Vec::new();
    for id in invitees {
        if id == sess.user_id || already.contains(&id) || to.contains(&id) {
            continue;
        }
        if sess.state.with_user(id, |_| ()).is_some() {
            to.push(id);
        }
    }

    let payload = messages::build_chat_invitation(&messages::ChatInvitation {
        chat_id,
        token: 0,
        inviter_id: sess.user_id,
        // `+0x0c` read 1 on a 211 naming one user and 2 on the next, which
        // names two, so it is either "how many this request invites" or "how
        // many this inviter has sent". Both readings fit every observation;
        // the first is the one that can be computed from this request alone.
        serial: u32::try_from(to.len()).unwrap_or(u32::MAX),
        name: chat.name.clone(),
    });

    let targets = sess.state.recipients_of(&to);
    if !sess.spend_fanout(r, payload.len(), targets.len())? {
        return Ok(());
    }
    sess.state
        .push_to(&targets, records::op::CHAT_INVITATION, &payload);
    // Nothing comes back to the inviter — not a `0/0`, not a 212 of its own.
    r.answered_by_silence();

    sess.state.say(format!(
        "{} invited {} user(s) to chat {} ({})",
        log_safe(&sess.display_name(), 32),
        targets.len(),
        chat_id,
        log_safe(&chat.name, 40)
    ));
    Ok(())
}

/// 217 Create Chat (§7.6) → a type-1 `0/0`, **and nothing else**.
///
/// # §7.6's response column is wrong about this one
///
/// It says a 217 is answered with a "215 refresh". It is not: the creator gets
/// an 8-byte type-1 `0/0` with its own frame reference and counter 1, every
/// other session gets nothing at all, and the room appears only in the next
/// list somebody asks for (`captures/rust15/c1-ops.txt` §1). A client that
/// waits for a pushed 215 after creating a room waits forever — and a *server*
/// that pushed one would be volunteering a frame the vendor never sends, which
/// is the mistake 601 and 604 were carrying until a side-by-side capture found
/// it.
///
/// The reply also does not carry the new id. There is nowhere in a type-1 to
/// put one, so a client that wants to open the room it just made sends a 214
/// and finds it by name.
fn on_217_create_chat(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::CREATE_MODIFY_CHATS) {
        return r.denied();
    }
    // `None` below 0x30 bytes, or if a declared string length runs past the
    // payload — both `1/2`, measured, including the lying-length case
    // specifically. Trailing junk after the two strings is **accepted**,
    // because a stock server accepts it and creates the room anyway; so is a
    // name that duplicates an existing room's, which is why nothing here looks
    // for one.
    let Some(info) = messages::parse_chat_info(body) else {
        return r.bad_record();
    };

    // **The id in the record is ignored**, and honouring it would be worse
    // than pointless: `create_chat` inserts *by* id, so a 217 naming an
    // existing room would replace it — everybody in it stranded, no 221 sent,
    // nothing in the log. §7.6 says a create carries 0 there and a stock server
    // assigns a large unsequenced id of its own.
    let mut chat = Chat::new(0, &info.name, &info.description);
    chat.apply(&info);
    // 217 makes a **permanent** room whatever its flags word says. The private
    // bit belongs to 200, and a room that is private and listed by id in
    // nobody's 215 would be a room only its creator could ever find again.
    chat.private = false;
    let Some(id) = sess.state.create_chat(chat) else {
        sess.state.say(format!(
            "{} asked for a chat past the {} this server holds; answering 1/20",
            log_safe(&sess.login, 32),
            crate::state::MAX_CHATS,
        ));
        return r.denied();
    };

    r.ack()?;
    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a chat was created: {e}"));
    }
    sess.state.say(format!(
        "{} created chat {} ({})",
        log_safe(&sess.display_name(), 32),
        id,
        log_safe(&info.name, 40)
    ));
    Ok(())
}

/// 218 Get Chat (§7.11) → 219, the record 220 sends back edited.
fn on_218_get_chat(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::CREATE_MODIFY_CHATS) {
        return r.denied();
    }
    let Some(chat_id) = messages::parse_chat_id(body) else {
        return r.bad_record();
    };
    // **The room's own masks are not consulted**, and that is measured rather
    // than convenient: an account of class 2 holding the create/modify bit read
    // a room whose `read_mask` excludes class 2, and listed it in its own 215
    // too (`captures/rust16/g2-scope.txt` §3). An operator who could create a
    // room and then not read it back could not edit it either, since §7.11's
    // idiom is fetch-modify-send.
    match sess.state.chat_info_payload(chat_id) {
        Some(payload) => r.reply(records::op::CHAT_INFO_RECORD, &payload),
        None => r.no_such_chat(),
    }
}

/// 220 Set Chat (§7.11) → a type-1 `0/0`, **and nothing else**.
///
/// The fetch-modify-send idiom: this is the record 218 returned, edited. It
/// moves the two strings, all three masks and the flags word alike — a 220
/// that set the flags to 2 turned a plain room into one that lists as a voice
/// chat (`captures/rust15/c7-tail.txt`).
///
/// Like 217, it pushes nothing: no 215 refresh, and nothing to the members of
/// the room whose masks just changed. A client's rooms window learns by asking.
fn on_220_set_chat(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::CREATE_MODIFY_CHATS) {
        return r.denied();
    }
    let Some(info) = messages::parse_chat_info(body) else {
        return r.bad_record();
    };
    // The room is named by the record's **own** id, and an id that does not
    // exist is `1/12` — which is what a hand-built record with a zero id gets,
    // since 0 is never a chat id here.
    let updated = match sess.state.set_chat(info.chat_id, &info) {
        Ok(c) => c,
        Err(_) => return r.no_such_chat(),
    };

    // **Nobody is ejected from a room whose `read_mask` just narrowed.**
    // `State::join_chat` enforces the mask at the door and this leaves the
    // people already inside where they are, which is what a stock server does
    // — it has no message for "you have been removed from a chat" short of
    // 221, and sending that for an edit would tell a client the room was gone.
    // The narrowing takes effect on the next join and in the next 215.
    r.ack()?;
    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a chat was edited: {e}"));
    }
    sess.state.say(format!(
        "{} edited chat {} ({})",
        log_safe(&sess.display_name(), 32),
        updated.id,
        log_safe(&updated.name, 40)
    ));
    Ok(())
}

/// 300 Send Private Message (§7.7) → `0/0`, and a 301 to the target only.
fn on_300_send_private_message(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.fanout_gate(r)? {
        return Ok(());
    }
    // Metered by [`Fanout`] at the bottom, with 207 and for the same reasons: a
    // private message is a conversation, and a conversation must not be
    // rationed by a bucket that a file browser can empty.
    //
    // 17 bytes is the vendor's own minimum payload (§7.7).
    if body.len() < 0x11 {
        return r.malformed();
    }
    let Some(target_id) = messages::be32(body, 0) else {
        return r.malformed();
    };

    if !sess.may(privileges::bit::SEND_MESSAGES) {
        return r.denied();
    }

    // A missing target answers `1/20`, exactly as a refusal does: do not
    // answer anything that distinguishes "no such user" from "not allowed", or
    // the id space becomes enumerable (§6.6). Sending to yourself is allowed
    // and harmless.
    let Some(target) = sess.state.handle(target_id) else {
        return r.denied();
    };

    let Some(out) = forward_private_message(body, sess.user_id) else {
        return r.malformed();
    };

    // A **push** to another connection, and the only way to reach one. This is
    // the send `impl/kdxsrv` gets wrong: `target.send(RECV_PM, …)` with no
    // `own=True`, so the 301 can go out framed as a reply to whatever the
    // *recipient* last asked for. With `Peer::push` as the only way across a
    // connection boundary the bug is not expressible.
    // One recipient, so the price is one delivery. A private message is the
    // cheapest fan-out there is and is charged as such — which is the point of
    // pricing by cost rather than by request.
    if !sess.spend_fanout(r, out.len(), 1)? {
        return Ok(());
    }
    let _ = target.push(records::op::RECV_PM, &out);
    r.ack()
}

// ===========================================================================
// the seven the vendor client offers and this server used to refuse
// ===========================================================================
//
// 502, 504, 550, 802, 450, 1106 and 140/141/142 were in no dispatch table, so
// every one of them fell through to `1/20` — on screen, in the vendor client's
// own menus, to the owner. The gates below were measured one bit at a time
// against a stock 1.620 server rather than reasoned from the bits' names
// (`captures/accounts/p12-seven.txt`, `p13-sevenbits.txt`, `p13b-bytes7-10.txt`,
// `p14-five.txt`, `p15-monitor.txt`). Two of them would have been guessed
// wrong: 1106 sits behind a byte-3 bit, next to the *chat* pair, and 450 sits
// behind the bit this tree calls *Modify Server Settings*.
//
// One measured behaviour is deliberately **not** implemented here. An account
// holding only *Protected Account* (byte 0 `0x80`) and *Can Login* passed every
// one of these seven gates on a stock server. That is seven samples of one
// condition, and turning it into a blanket "this bit grants everything" in
// `State::may` would be exactly the extrapolation §1 of protocol.md exists to
// stop — the more so because the failure mode is silent privilege escalation.
// It is recorded in §7.5 with the experiment that would settle it.

/// 502 Get Account Class (§7.5) → 503 Account Class Info.
///
/// The class id is a **`u8` at `+0x00`**, not a `u32be`. A probe that sent it
/// as a `u32be` got the Administrator record back for classes 0, 1, 2 *and* 11
/// and looked like a server that ignores the field — every one of those
/// requests had a zero first byte (`captures/accounts/p12-seven.txt`).
///
/// A class id past the end is `1/12`, and an empty payload is `1/2` — measured
/// at 12, 13, 200 and 255 on a server with twelve classes.
fn on_502_get_account_class(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::VIEW_ACCOUNTS) {
        return r.denied();
    }
    let Some(&id) = body.first() else {
        // Distinct from the out-of-range answer, and it is the server's own
        // distinction: a malformed request is `1/2` where a well-formed request
        // for something absent is `1/12`.
        return r.bad_record();
    };
    match sess.state.class_info_payload(id) {
        Some(payload) => r.reply(records::op::ACCOUNT_CLASS_INFO, &payload),
        None => r.refuse(1, 12),
    }
}

/// 504 Set Account Class (§7.5) → a type-1 `0/0`, and **nothing else**.
///
/// `impl/kdxsrv` answers this with a 506 Account Class List. It does not: a
/// stock server replies with the eight-byte `00 00 00 00 00 00 01 f8` and
/// pushes nothing to anybody (`captures/accounts/p15-monitor.txt`). A client
/// that wants the new list asks for it.
///
/// The gate is *Can Modify Accounts*, which `impl/kdxsrv` also guesses — its
/// own docstring says the guess is "inferred and not measured ... exactly the
/// kind of 'looks right' that §1 warns about". It is measured now, across all
/// eight bits of byte 6 plus the three neighbours a class editor might
/// plausibly have sat behind: only `6:0x08` renamed the class.
fn on_504_set_account_class(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::MODIFY_ACCOUNTS) {
        return r.denied();
    }
    let Some(edit) = records::parse_set_account_class(body) else {
        return r.bad_record();
    };
    let login = sess.login.clone();
    match sess.state.set_class(edit.class_id, edit.name, edit.perms, &login) {
        Ok(()) => r.ack(),
        // The id is an index into a fixed list, so the only way to miss is to
        // name one past the end — the same shape 502 answers `1/12` for.
        Err(_) => r.refuse(1, 12),
    }
}

/// 550 Change Own Password (§7.5) → 551.
///
/// The payload is a bare 32-byte master key (§4.4): the server never sees a
/// password, so "change my password" can only be the derived key. The gate is
/// its own bit and there is no exemption for being an administrator.
fn on_550_change_own_password(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::CHANGE_OWN_PASSWORD) {
        return r.denied();
    }
    let Ok(master) = <[u8; 32]>::try_from(body) else {
        return r.bad_record();
    };
    // The masks a 510 hands out are not keys and must never become one. Without
    // this, a client that read its own account and sent the masked field back
    // as a 550 would leave itself with a key no password derives — the same
    // password-destroying shape §7.5 records for 511, reached from the other
    // side.
    if master == records::MASKED_KEY_MARKER {
        return r.bad_record();
    }
    let login = sess.login.clone();
    match sess.state.set_own_master(&login, master) {
        Ok(()) => r.reply(PASSWORD_CHANGED, &[]),
        Err(_) => r.no_such_account(),
    }
}

/// 800 Open Process Monitor and 802 Get Process List (§7.9) → 803 Process List.
///
/// **Both, because the client only ever sends 800 to open the window.** This
/// server dispatched 802 alone, so the menu item produced *"Access Denied.
/// (ID 1/20) — Operation: Open Process Monitor"* over a window stuck on
/// "Waiting for reply..." — and the earlier round that added 802 could not see
/// it, because it probed the opcode the table names rather than the one the
/// client sends. Measured on a stock server: 800 and 802 both answer an 803 as
/// a reply, and there is **no 140-style subscription gate** — a session that
/// has never opened the monitor, and one that has closed it, both get a full
/// 803 for an 802. The privilege gate below is a separate question and was
/// measured separately, one bit at a time.
///
/// The vendor's 803 is the **server host's** process table — this is a remote
/// administration feature, and its neighbours 804/805 terminate and launch.
/// This server reports only itself, and does so deliberately: handing a remote
/// peer the host's process table is a disclosure no clean-room reimplementation
/// should make by default, and nothing in this port can act on the list anyway.
/// The record shape is the vendor's, so a client renders it; the contents are
/// honest about being one row.
fn on_802_get_process_list(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::VIEW_PROCESSES) {
        return r.denied();
    }
    let rows = [("kadexd", "kadexd (this server)")];
    r.reply(PROCESS_LIST, &records::build_process_list(&rows))
}

/// How many items one 450 will walk before it stops counting.
///
/// A catalogue is the one request that turns a small frame into a walk of the
/// whole share, so it needs a ceiling for the same reason `MAX_LIST_ENTRIES`
/// does. It is generous because the operation is admin-gated and rare, and it
/// is a *stop*, not a refusal: the count that goes out is what was reached.
const CATALOG_MAX_ITEMS: u32 = 100_000;

/// How deep a catalogue walk will go. A share can contain a link that a walk
/// would otherwise follow forever; `Tree` resolves those, but depth is the
/// cheap backstop that does not depend on it being right.
const CATALOG_MAX_DEPTH: usize = 32;

/// One 451 payload: a `u32be` state and a `u32be` count (§7.3).
fn catalog_frame(state: u32, count: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&state.to_be_bytes());
    out[4..8].copy_from_slice(&count.to_be_bytes());
    out
}

/// Count what this caller can see, breadth-first and bounded.
fn catalog_count(sess: &Session) -> u32 {
    let mut counted: u32 = 0;
    let mut frontier: Vec<Vec<String>> = vec![Vec::new()];
    for _ in 0..CATALOG_MAX_DEPTH {
        if frontier.is_empty() || counted >= CATALOG_MAX_ITEMS {
            break;
        }
        let mut next = Vec::new();
        for path in frontier.drain(..) {
            let Ok(items) = sess.files.list(&sess.state, sess.user_id, &path) else {
                // A folder this caller may not list is not an error here: it is
                // simply not part of what a catalogue of theirs would hold.
                continue;
            };
            for item in items {
                counted = counted.saturating_add(1);
                if counted >= CATALOG_MAX_ITEMS {
                    return counted;
                }
                if item.is_folder() {
                    let mut child = path.clone();
                    child.push(item.name.clone());
                    next.push(child);
                }
            }
        }
        frontier = next;
    }
    counted
}

/// 801 Close Process Monitor (§7.9) — answered with silence.
///
/// It closes nothing here because there is nothing to close: unlike the
/// connection monitor, an 802 works before an 800 and after an 801. The handler
/// exists so the opcode is *dispatched* rather than refused, which is the whole
/// bug this pair fixes.
fn on_801_close_process_monitor(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::VIEW_PROCESSES) {
        return r.denied();
    }
    r.answered_by_silence();
    Ok(())
}

// ===========================================================================
// §7.3 the file writes — 402, 403, 405, 407, 411, and §7.9's 452
// ===========================================================================
//
// # What these answer, and which half of that is measured
//
// **Measured:** nothing. §7.3 verified every one of these bodies live — the
// folder appears, the file moves, the rename takes — by looking at the SHARE
// afterwards, and recorded no reply for any of them. So what a stock 1.620
// server sends back is unrecorded, and this is the one place in this file
// where the answer is a decision rather than a capture.
//
// **Chosen, and why:** the type-1 `0/0` every other write in this server
// already sends, plus a refreshed 401 pushed to the caller. The ack is the
// `Responder` default and matches §7.6's 600/604/601, which WERE measured as
// "type-1 `0/0` and nothing else". The 401 is what `impl/kdxsrv` does — its
// `_refresh_files` calls it "nudging" the client — and the vendor client is
// driven against that server as a matter of routine, so a pushed listing after
// a write is at least something the real client tolerates.
//
// If a capture ever settles it, this comment is where to look first.

/// A refreshed listing of the folder this session last listed, pushed after a
/// write so a client that does not re-list still sees the result.
///
/// **Every gate runs again.** This goes through `sess.files.list`, not through
/// the tree, so the §7.8 checks are exactly the ones a 400 would get: a write
/// must not become a way to read a folder whose permissions changed underneath
/// it. A refusal here is silent — the write already succeeded and the client
/// will re-list on its own — which is what makes it a nudge rather than part
/// of the answer.
fn nudge_listing(sess: &mut Session) {
    let path = sess.last_listed.clone();
    let Ok(items) = sess.files.list(&sess.state, sess.user_id, &path) else {
        return;
    };
    let _ = sess
        .peer
        .push(files::op::FILE_LIST, &files::build_file_list_tagged(&items));
}

/// Did this request re-encode to the bytes it arrived as (§5.2)?
///
/// The same rule [`files_srv::request_path`] applies to a bare path, applied to
/// a whole request body — which is the only practical place to apply it here,
/// because the danger is per-component and the components have already become
/// `String`s by the time a handler sees them. `messages::text` falls back to
/// **latin-1 per byte** for invalid UTF-8 and never fails, so a component of
/// `\xE9` decodes to "é" and would reach the syscall as `C3 A9` — a different
/// filename from the one the client named. Re-encoding and comparing is what
/// catches that, and it catches slack in the fixed headers for free.
fn re_encodes(built: Result<Vec<u8>, files::PathError>, body: &[u8]) -> bool {
    matches!(built, Ok(again) if again == body)
}

fn on_402_create_folder(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered with the rest of the work bucket: a 402 is a `mkdir` plus the
    // pushed listing, and the listing is the expensive half.
    if !sess.spend(r)? {
        return Ok(());
    }
    // **`UPLOAD`, and it is a choice.** §7.5's measured table has *Can Upload
    // Files/Folders* (byte 1 `0x20`... `0x10`) and *Can Create Aliases*, *Can
    // Move*, *Can Rename* and *Can Delete* — but no row that names folder
    // creation on its own, and no sweep has tried 402 one bit at a time. The
    // editor label says "Files/Folders", the §7.8 folder table has a separate
    // `create_folders` bit that IS checked below, and an account that may put
    // a file somewhere may already make a folder there by uploading into one.
    // So this is the narrowest existing bit that cannot grant more than the
    // account already has.
    if !sess.may(privileges::bit::UPLOAD) {
        return r.denied();
    }
    let Some(req) = files::parse_create_folder(body) else {
        return r.refuse(1, 10);
    };
    if !re_encodes(
        files::build_create_folder(&req.parent, &req.name, &req.owner),
        body,
    ) {
        return r.refuse(1, 10);
    }
    match sess
        .files
        .create_folder(&sess.state, sess.user_id, &req.parent, &req.name)
    {
        Ok(()) => {
            sess.state.say(format!(
                "{} created /{}/{}",
                log_safe(&sess.login, 32),
                log_safe(&req.parent.join("/"), 256),
                log_safe(&req.name, 256),
            ));
            nudge_listing(sess);
            Ok(())
        }
        Err(f) => refuse_file(r, f),
    }
}

fn on_405_move_to_trash(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::DELETE) {
        return r.denied();
    }
    let Some(req) = files::parse_fs_items(body) else {
        return r.refuse(1, 10);
    };
    if !re_encodes(files::build_fs_items(&req.parent, &req.names), body) {
        return r.refuse(1, 10);
    }
    match sess
        .files
        .trash(&sess.state, sess.user_id, &req.parent, &req.names)
    {
        Ok(gone) => {
            // The count and the folder, never the names: a client that could
            // make this server write arbitrary strings into its history has a
            // log-injection primitive, and the names came from the client.
            sess.state.say(format!(
                "{} trashed {gone} of {} item(s) in /{}",
                log_safe(&sess.login, 32),
                req.names.len(),
                log_safe(&req.parent.join("/"), 256),
            ));
            nudge_listing(sess);
            Ok(())
        }
        Err(f) => refuse_file(r, f),
    }
}

fn on_407_move(sess: &mut Session, body: &[u8], r: &mut Responder<'_>) -> Result<(), SessionError> {
    move_or_alias(sess, body, r, false)
}

fn on_403_create_alias(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    move_or_alias(sess, body, r, true)
}

/// 407 and 403, which §7.3 gives one body and one set of checks.
fn move_or_alias(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
    link: bool,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    let bit = if link {
        privileges::bit::CREATE_ALIAS
    } else {
        privileges::bit::MOVE
    };
    if !sess.may(bit) {
        return r.denied();
    }
    let Some(req) = files::parse_fs_move(body) else {
        return r.refuse(1, 10);
    };
    if !re_encodes(
        files::build_fs_move(&req.dest, &req.parent, &req.names),
        body,
    ) {
        return r.refuse(1, 10);
    }
    match sess.files.move_items(
        &sess.state,
        sess.user_id,
        &req.dest,
        &req.parent,
        &req.names,
        link,
    ) {
        Ok(moved) => {
            sess.state.say(format!(
                "{} {} {moved} of {} item(s) from /{} to /{}",
                log_safe(&sess.login, 32),
                if link { "aliased" } else { "moved" },
                req.names.len(),
                log_safe(&req.parent.join("/"), 256),
                log_safe(&req.dest.join("/"), 256),
            ));
            nudge_listing(sess);
            Ok(())
        }
        Err(f) => refuse_file(r, f),
    }
}

fn on_411_set_file_info(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::RENAME) {
        return r.denied();
    }
    let Some(req) = files::parse_set_file_info(body) else {
        return r.refuse(1, 10);
    };
    if !re_encodes(files::build_set_file_info(&req.path, &req.new_name), body) {
        return r.refuse(1, 10);
    }
    // **`+0x28` is a fields-present flag and 1 is the only value anyone has
    // seen** (§7.3). A request setting some other field is asking for
    // something nobody has decoded, and doing the rename anyway would be
    // acting on half a message.
    if req.fields != files::SET_FILE_INFO_RENAME {
        return r.refuse(1, 10);
    }
    match sess
        .files
        .rename(&sess.state, sess.user_id, &req.path, &req.new_name)
    {
        Ok(()) => {
            sess.state.say(format!(
                "{} renamed /{}",
                log_safe(&sess.login, 32),
                log_safe(&req.path.join("/"), 256),
            ));
            nudge_listing(sess);
            Ok(())
        }
        Err(f) => refuse_file(r, f),
    }
}

fn on_452_file_search(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered hard, and this is the request in this file that most needs it: a
    // 452 walks the WHOLE share. `SEARCH_HIT_LIMIT` bounds the answer and this
    // bounds how often the walk happens.
    if !sess.spend(r)? {
        return Ok(());
    }
    // §7.9: 452 needs the same bit as 450 Generate Catalog, which a real server
    // was measured to gate on byte 7 `0x04`. `impl/kdxsrv` checks no privilege
    // at all here; protocol.md is the specification and wins (rust/README.md).
    if !sess.may(privileges::bit::MODIFY_SERVER_SETTINGS) {
        return r.denied();
    }
    // §7.9: "the server refuses 452 unless a catalog has been generated (450)".
    // The code it refuses with is unrecorded, so this is `1/20` — the least
    // informative true thing, which is what this file says elsewhere about
    // refusals §7.10 gives no code for.
    if !sess.catalog_built {
        return r.denied();
    }
    let Some(term) = files::parse_file_search(body) else {
        return r.refuse(1, 10);
    };
    match sess.files.search(&sess.state, sess.user_id, &term) {
        Ok(hits) => {
            // The term is not logged: it came from the client, and a search box
            // is the easiest place on a server to type a fake log line into.
            sess.state.say(format!(
                "{} searched the share: {} hit(s)",
                log_safe(&sess.login, 32),
                hits.len(),
            ));
            match files::build_file_search_reply(&hits) {
                Ok(payload) => r.reply(files::op::FILE_SEARCH_R, &payload),
                // A hit whose path this server cannot encode is a name it
                // should never have listed; refusing is better than a reply
                // that claims a count it does not carry.
                Err(_) => r.denied(),
            }
        }
        Err(f) => refuse_file(r, f),
    }
}

/// Turn a [`FileFault`] into the type-1 the client sees.
///
/// The same mapping the read handlers use, in one place so a write cannot
/// answer a missing folder differently from a 400 (§7.10).
fn refuse_file(r: &mut Responder<'_>, fault: FileFault) -> Result<(), SessionError> {
    match fault {
        FileFault::NotFound => r.refuse(3, 103),
        FileFault::NotAFolder => r.refuse(3, 104),
        FileFault::BadPath => r.refuse(1, 10),
        FileFault::NoShare | FileFault::Denied => r.denied(),
    }
}

/// 450 Generate Catalog (§7.3) → two **pushed** 451 progress frames.
///
/// Not a reply: both frames carry the server's own reference with counter 0
/// (`field0` 0xd0c69df3 then 0xd0c69df4 in `captures/accounts/p12-seven.txt`),
/// which is why a handler that answered one 451 as a reply would be framed
/// wrongly even with the right bytes.
///
/// The payload is a `u32be` **state** and a `u32be` **count of items catalogued
/// so far** — §7.3 is `CONFIRMED` on this, and on the observation that makes it
/// a count rather than a percentage: adding four files to a share moved the
/// finishing number from 11 to 15. So the counts here are real. The first draft
/// of this handler pushed the two literal pairs from the capture and called
/// their meaning `OPEN`, which would have shipped a server that reports the
/// vendor's numbers for its own share.
///
/// The walk is **bounded** by [`CATALOG_MAX_ITEMS`] and by depth, and it is one
/// `list` per folder through the same [`FileService`] a 400 uses — so it sees
/// exactly what this caller may see, and a catalogue cannot become a way to
/// count what a 400 would refuse to show.
///
/// Nothing is retained. 452 File Search **is** implemented now and does not
/// need it: this server walks the tree per query, as `impl/kdxsrv` does, so
/// there is no index a catalog could fill. What the walk here is for is the
/// count, which is honest about what is on disk — and setting
/// [`Session::catalog_built`], which is the fact §7.9 says a 452 checks.
fn on_450_generate_catalog(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::MODIFY_SERVER_SETTINGS) {
        return r.denied();
    }
    // The starting frame: state 0, nothing counted yet.
    sess.peer.push(GENERATE_CATALOG_PROGRESS, &catalog_frame(0, 0))?;
    let counted = catalog_count(sess);
    sess.peer.push(GENERATE_CATALOG_PROGRESS, &catalog_frame(1, counted))?;
    // What 452 checks. The walk itself is still discarded — this server
    // searches the tree on demand, as `impl/kdxsrv` does, so there is no index
    // to keep — but "a catalog has been generated" is a fact §7.9 says the
    // server remembers, and a 452 that did not check it would let a client skip
    // a step the vendor enforces.
    sess.catalog_built = true;
    // The pushes are the whole answer; without this the dispatcher would add a
    // `0/0` the vendor does not send.
    r.answered_by_push();
    Ok(())
}

/// 1106 Get Folder Access List (§7.8) → 1107 Folder Access List.
///
/// Gated on byte 3 bit `0x10`, which is [`privileges::bit::VIEW_FOLDER_ACCESS`]
/// and which nothing here would have guessed: byte 3's other named bits are
/// *Join Chat* and *Send Chat*. Found by sweeping all sixteen bytes and then
/// all eight bits of the byte that answered.
fn on_1106_get_folder_access_list(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::VIEW_FOLDER_ACCESS) {
        return r.denied();
    }
    r.reply(FOLDER_ACCESS_LIST, &sess.state.folder_access_payload())
}

// ===========================================================================
// §6.7 Server Settings — 170 and 172
// ===========================================================================

/// 170 Get Server Settings → 171, the whole `%KDXSSTG` blob.
///
/// **Built from this server's own configuration**, not from a stored blob:
/// there is no `.stg` file here yet ([`state::Store`] is in memory), so the
/// blob is composed each time from name, description and port. Every field
/// §6.7 has not decoded is left **zero** rather than invented, because a client
/// edits what it is given and sends it back — inventing values here would put
/// them in this server's own settings on the next save.
fn on_170_get_server_settings(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // §7.5's measured table does not cover 170, so this is a CHOICE: the bit
    // that gates 450 Generate Catalog and is named *Can Modify Server
    // Settings*. Reading settings behind the bit that is named for changing
    // them is the narrow direction — it grants nobody a read they could not
    // already turn into a write.
    if !sess.may(privileges::bit::MODIFY_SERVER_SETTINGS) {
        return r.denied();
    }
    let cfg = sess.state.config();
    r.reply(
        settings::op::INFO,
        &settings::build_info(&cfg.name, &cfg.description, &cfg.hostname, cfg.port),
    )
}

/// 172 Set Server Settings → an empty 173.
///
/// # What this applies, and what it cannot
///
/// The blob carries the whole of a server's configuration and this one knows
/// four fields of it. **The port is deliberately not applied**: §6.7 measured
/// that a real server binds the new port *after a restart*, and this server has
/// no restart — rebinding a live listener underneath the sessions using it
/// would drop every one of them to change a number. It is stored and said.
fn on_172_set_server_settings(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::MODIFY_SERVER_SETTINGS) {
        return r.denied();
    }
    let Some(edited) = settings::parse_set(body) else {
        return r.refuse(1, 10);
    };
    let old = sess.state.config();
    sess.state.set_identity(
        edited.name.clone(),
        edited.description.clone(),
        // The greeting lives in a section of the blob this codec does not
        // decode, so a 172 cannot change it and must not clear it.
        old.greeting.clone(),
    );
    // The vendor's *Address* box, which §6.2's 105 reports as the host. It is
    // the third string of the settings blob and it is applied live, unlike the
    // port: nothing is bound to it and no session depends on it.
    sess.state.set_hostname(edited.address.clone());
    sess.state.say(format!(
        "{} changed the server settings: name {:?}{}",
        log_safe(&sess.login, 32),
        log_safe(&edited.name, 64),
        if edited.port != old.port {
            format!(
                ", and asked for port {} — which needs a restart and this server does not have one, so it is not applied",
                edited.port
            )
        } else {
            String::new()
        },
    ));
    // §6.7a: an empty 173, and nothing else.
    r.reply(settings::op::SAVED, &[])
}

// ===========================================================================
// §7.10 kick, ban and broadcast — 150, 154, and §7.3's 421
// ===========================================================================

/// 150 Disconnect User (§7.10) — a kick, and a ban when the duration is not 0.
///
/// # Three checks, and the middle one is the interesting one
///
/// The caller needs *Can Disconnect Users* (byte 5 `0x40`), which §7.5 lists as
/// **confirmed by behaviour**. The target must not hold *Cannot Be
/// Disconnected* (byte 5 `0x20`) — a bit whose whole job is this refusal, and
/// which would be pointless if the server did not check it. And a session
/// cannot kick itself: not because anything measured says so, but because the
/// alternative is an administrator hanging up on themselves by clicking a row
/// they had selected, and the vendor's own client greys the command there.
///
/// # The ban is by ADDRESS
///
/// §7.10 measured that, and it is worth repeating where the code is: a second
/// account on the same machine is banned with the first, and a real server
/// exempts loopback outright — so a ban tried over `127.0.0.1` looks like it
/// did nothing. `State::ban` has the same exemption for the same reason.
fn on_150_disconnect_user(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::DISCONNECT_USERS) {
        return r.denied();
    }
    let Some(req) = messages::parse_disconnect_user(body) else {
        return r.refuse(1, 10);
    };
    if req.user_id == sess.user_id {
        return r.denied();
    }
    let Some(handle) = sess.state.handle(req.user_id) else {
        return r.refuse(3, 103);
    };
    let protected = sess
        .state
        .with_user(req.user_id, |u| {
            sess.state
                .may(u, privileges::bit::CANNOT_BE_DISCONNECTED)
        })
        .unwrap_or(false);
    if protected {
        return r.denied();
    }

    // The 151 goes FIRST and the ban and the socket close follow, because the
    // point of the message is that the target reads it. `quiet` is §7.10's
    // `+0x11` bit 0: cut off without being told why.
    if !req.quiet {
        // `LIKELY`: §7.10 has the 151 "carrying the text and the admin's name"
        // and no byte layout, so this shape is `messages::build_disconnect_message`'s
        // and is what `impl/kdxsrv` sends.
        let _ = handle.push(
            records::op::DISCONNECT_MESSAGE,
            &messages::build_disconnect_message(&sess.login, &req.message),
        );
    }
    if req.ban_seconds != 0 {
        // The host, not the `host:port` — a ban on a port bans nothing, since
        // the next connection gets a different one.
        let host = handle.addr.ip().to_string();
        sess.state.ban(&host, req.ban_seconds, &sess.login);
    }
    sess.state.say(format!(
        "{} disconnected user {}{}",
        log_safe(&sess.login, 32),
        req.user_id,
        if req.ban_seconds != 0 {
            format!(" and banned the address for {}s", req.ban_seconds)
        } else {
            String::new()
        },
    ));
    // **`hang_up`, not `shutdown`.** The latter clears the outbound queue, so
    // it would throw away the 151 pushed four lines up — which is what the
    // first version of this handler did, and what the live test caught by
    // reading the target's socket rather than trusting the ack. `hang_up`
    // drains first and then closes, and the close is what makes the session
    // thread's blocking read return; `reap_dead` and the *User Departed* push
    // follow from that as they do for any other disconnection.
    handle.hang_up();
    Ok(())
}

/// 154 Send Broadcast Message (§7.10) → a 155 to everybody.
///
/// **The two frames are different shapes**: a 154 has a 16-byte header and a
/// 155 has 28. §7.10 is `CONFIRMED` on that, and on how it was found —
/// broadcasting `"ABCDEFGH"` produced a 36-byte payload with the text at offset
/// 28. Symmetry is the assumption to avoid here.
///
/// The privilege is **unmeasured**. §7.5's editor list has *Can Broadcast
/// Messages* among the rows whose bit nobody has mapped, so this gates on *Can
/// Disconnect Users* — the neighbouring administrative bit in the same byte,
/// held by Administrator and by neither User nor Guest on a stock server. A
/// choice, and the narrow one: it grants nobody anything they could not already
/// do to a session.
fn on_154_send_broadcast(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::DISCONNECT_USERS) {
        return r.denied();
    }
    let Some(text) = messages::parse_broadcast_request(body) else {
        return r.refuse(1, 10);
    };
    if text.is_empty() {
        return r.refuse(1, 10);
    }
    let payload = messages::build_broadcast_push(sess.user_id, &text);
    let n = sess
        .state
        .push(Audience::All, records::op::RCV_BROADCAST, &payload);
    // The text is **not** logged: it came from a client, and a broadcast box is
    // the easiest place on a server to type a fake log line into.
    sess.state.say(format!(
        "{} broadcast to {n} session(s)",
        log_safe(&sess.login, 32),
    ));
    Ok(())
}

/// 421 Empty Trash (§7.3) — the one that really deletes.
///
/// Slice 9 built the trash and left this unimplemented on purpose, which meant
/// a `kadexd` accumulated every deletion with no way to clear it but a shell.
/// `files_srv::TRASH_DIR` is a dotfile inside the share, so it is unreachable
/// through a listing and through a path both — which is why this cannot go
/// through the [`FileService`] path seam and takes its own method.
/// 420 Launch File — **refused, always, and on purpose** (§7.11).
///
/// The vendor's server runs the named program on its own host behind the
/// launch privilege, and the vendor's client shows a warning before asking.
/// This server refuses every 420 whoever sends it, which is `impl/kdxsrv`'s
/// decision and its wording: *"a server that executes what a client names is a
/// remote shell with extra steps, and nothing in this project needs one."*
///
/// **The refusal is `1/20`**, the same *Access Denied* an account without the
/// privilege would get, so a client behaves exactly as it does against a stock
/// server that has said no — which is the point. A new error code here would
/// be this server inventing protocol to describe a policy.
///
/// The body is parsed anyway, and only so the log can say **which item** was
/// asked for. A line saying somebody tried to run something is worth having;
/// one saying "420" is not. It is the reason [`files::parse_launch_file`]
/// exists at all.
fn on_420_launch_file(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    let what = match files::parse_launch_file(body) {
        Some(path) => path.join("/"),
        None => "an unreadable path".to_string(),
    };
    sess.state.say(format!(
        "refused Launch File from {}: {} — not implemented, deliberately",
        log_safe(&sess.login, 32),
        log_safe(&what, 128),
    ));
    r.denied()
}

fn on_421_empty_trash(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    // §7.5's measured table has *Can Empty Trash* at byte 1 `0x04`, which is
    // one of the bits corroborated both ways in the vendor's own class editor.
    if !sess.may(privileges::bit::EMPTY_TRASH) {
        return r.denied();
    }
    match sess.files.empty_trash(&sess.state, sess.user_id) {
        Ok(n) => {
            sess.state.say(format!(
                "{} emptied the trash ({n} item(s))",
                log_safe(&sess.login, 32),
            ));
            Ok(())
        }
        Err(f) => refuse_file(r, f),
    }
}

// ===========================================================================
// §7.8 Folder Access — the write side
// ===========================================================================
//
// # One gate for all five, and the stock bitmaps make it administrator-only
//
// §7.8 measured **byte 3 `0x10`** as the gate on 1106 Get Folder Access List,
// and that bit is the only one anybody has shown a real server checks for this
// area at all. Its label is unrecovered — §7.8 carries an `OPEN` asking for a
// capture of the vendor's account-class editor with one row ticked at a time.
//
// Gating the WRITES on it too is a **choice**, and the narrow one: an account
// that cannot list the table has nothing to edit, so this cannot let anybody
// reach the table who could not already read it. What makes it safe rather than
// merely narrow is what the stock class bitmaps hold — §7.8: *"byte 3 is `0x5b`
// in Administrator, which sets `0x10`, and `0x03` in User and Guest, which do
// not."* So on a stock server this is administrator-only, which is what an ACL
// editor should be.
//
// # Why these five matter more than their size suggests
//
// Slice 10 gave the file browser five writes and slice 11's capture then showed
// that on a stock share **no ordinary class holds `delete_items`,
// `rename_items` or `move_out` in any folder item** — so for everybody but the
// owner, four of those five writes are refused however the §7.5 account bitmap
// is set. Until this table can be edited there is no way to grant them. These
// handlers are what make the last two slices usable by anybody but an
// administrator.

/// 1100 Create Folder Access (§7.8).
fn on_1100_create_folder_access(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::VIEW_FOLDER_ACCESS) {
        return r.denied();
    }
    let Some(item) = records::parse_folder_access_record(body) else {
        return r.refuse(1, 10);
    };
    // The id in the record is the CLIENT's and is ignored: `add_folder_access`
    // assigns the next one, because an id is this server's handle and a client
    // that chose its own could collide with an item it cannot see.
    match sess.state.add_folder_access(item.clone()) {
        Some(id) => {
            sess.state.say(format!(
                "{} created folder-access item {:?} (id {id})",
                log_safe(&sess.login, 32),
                log_safe(&item.name, 64),
            ));
            nudge_folder_access(sess);
            Ok(())
        }
        // An empty name, or a name that is taken. §7.10 has no code for
        // "already exists"; `1/20` is the least informative true thing, which
        // is this file's rule elsewhere.
        None => r.denied(),
    }
}

/// 1101 Delete Folder Access (§7.8) → a **pushed** 1102.
fn on_1101_delete_folder_access(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::VIEW_FOLDER_ACCESS) {
        return r.denied();
    }
    // A raw name, not a length-prefixed string and not a path block (§7.8).
    let name = messages::text(body);
    if name.is_empty() {
        return r.refuse(1, 10);
    }
    match sess.state.delete_folder_access(&name) {
        Some(id) => {
            sess.state.say(format!(
                "{} deleted folder-access item {:?}",
                log_safe(&sess.login, 32),
                log_safe(&name, 64),
            ));
            // §7.8's table: 1101 is answered by a 1102 Folder Access Deleted.
            r.reply(
                records::op::FOLDER_ACCESS_DELETED,
                &records::build_folder_access_deleted(id),
            )
        }
        None => r.refuse(3, 103),
    }
}

/// 1103 Get Folder Access (§7.8) → 1104.
fn on_1103_get_folder_access(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::VIEW_FOLDER_ACCESS) {
        return r.denied();
    }
    let name = messages::text(body);
    match sess.state.folder_access_by_name(&name) {
        Some(item) => r.reply(
            records::op::FOLDER_ACCESS_INFO,
            &records::build_folder_access_info(&item),
        ),
        None => r.refuse(3, 103),
    }
}

/// 1105 Set Folder Access (§7.8).
fn on_1105_set_folder_access(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::VIEW_FOLDER_ACCESS) {
        return r.denied();
    }
    let Some((edited, ident)) = records::parse_set_folder_access(body) else {
        return r.refuse(1, 10);
    };
    // **The identifying name says WHICH item; the record's own name is the new
    // one**, which is what lets an 1105 rename. It is handed straight to
    // `set_folder_access`, which matches on it: the record's number is not a
    // usable key — the vendor gives every item its own server created a 0 —
    // and matching on the record's *name* alone would look for the new name
    // and find nothing.
    if sess.state.set_folder_access(&ident, &edited) {
        sess.state.say(format!(
            "{} edited folder-access item {:?}",
            log_safe(&sess.login, 32),
            log_safe(if ident.is_empty() { &edited.name } else { &ident }, 64),
        ));
        nudge_folder_access(sess);
        Ok(())
    } else {
        r.refuse(3, 103)
    }
}

/// Push a refreshed 1107 after a change.
///
/// §7.8's table says a 1100 is answered by *"success, list refresh"* — which is
/// the one place in that section that describes a behaviour rather than a
/// frame, so what "refresh" means on the wire is **not measured**. This sends
/// the list the caller would have asked for, which is what `impl/kdxsrv` does
/// after a file write and what this server already does with a 401; a client
/// that re-lists anyway sees the same thing twice and is none the worse.
fn nudge_folder_access(sess: &mut Session) {
    let payload = sess.state.folder_access_payload();
    let _ = sess.peer.push(FOLDER_ACCESS_LIST, &payload);
}

/// 140 / 141 Open and Close Connection Monitor (§7.9) — **no reply at all**.
///
/// Measured: a stock server sends nothing back to either, and eight seconds of
/// silence after a 140 confirms it subscribes to nothing that pushes — the
/// client polls with 142 while its window is open
/// (`captures/accounts/p15-monitor.txt`). 140 is idempotent.
/// 152 Get User Info (§7.9) → 153 (§6.7b).
///
/// # The gate is a choice, and a narrow one
///
/// §7.5's measured table gates 140/141/142 — the connection monitor — on byte 5
/// `0x80`, and names that bit **Can Get User Info**. Nobody has swept 152 one
/// bit at a time, so which bit a real server checks for *this* request is
/// unmeasured. Gating on the bit that carries the request's own name is the
/// narrowest reading available: it cannot grant anything the monitor does not
/// already grant, and the two are plainly the same capability — the monitor is
/// this record for every connection at once.
///
/// If a sweep ever settles it, this is the line to change.
fn on_152_get_user_info(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::GET_USER_INFO) {
        return r.denied();
    }
    let Some(id) = messages::parse_get_user_info(body) else {
        return r.refuse(1, 10);
    };
    // A user who has gone between the click and here is `3/103` — the same
    // "no such thing" a missing file gets — rather than `1/20`, which would
    // read as a permissions problem to somebody whose only mistake was being
    // slow (§7.10, and the `1/3` note in §7.9 makes the same point).
    match sess.state.user_info_payload(id) {
        Some(payload) => r.reply(records::op::USER_INFO, &payload),
        None => r.refuse(3, 103),
    }
}

fn on_140_open_connection_monitor(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::GET_USER_INFO) {
        return r.denied();
    }
    sess.monitor_open = true;
    r.answered_by_silence();
    Ok(())
}

/// See [`on_140_open_connection_monitor`].
fn on_141_close_connection_monitor(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::GET_USER_INFO) {
        return r.denied();
    }
    sess.monitor_open = false;
    r.answered_by_silence();
    Ok(())
}

/// 142 Get Connection Monitor Info (§7.9) → 143, or `1/3` if the monitor is
/// closed.
///
/// The `1/3` is not a guess and it is not `1/20`: a session that has never sent
/// a 140, and a session that has sent a 141, both get `00 01 00 03 00 00 00 8e`
/// from a stock server. The state is **per session** — one connection closing
/// its monitor does not disturb another's.
///
/// Worth stating because an earlier reading of this project's own sweep had the
/// monitor starting *open*: that probe scored every reply that was not `1/20`
/// as a pass, so a `1/3` counted as success. The gate is still right, but for
/// the other reason — the account it identified was the only one to get past
/// the privilege check into the `1/3`.
fn on_142_get_connection_monitor_info(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.may(privileges::bit::GET_USER_INFO) {
        return r.denied();
    }
    if !sess.monitor_open {
        return r.refuse(1, 3);
    }
    r.reply(
        CONNECTION_MONITOR_INFO,
        &sess.state.connection_monitor_payload(),
    )
}

/// 400 Get File List (§6.3, §7.3) → 401.
fn on_400_get_file_list(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // **Metered, and not because it fans out** — it does not reach another
    // connection at all. A 20-byte 400 is a `readdir` plus a `stat` per entry,
    // measured at 0.12 s of disk and CPU on a 40 000-entry folder and
    // repeatable as fast as the answers come back, so one connection could
    // hold a core and the disk busy without limit. `MAX_LIST_ENTRIES` bounds
    // one answer; the bucket is what bounds how many. Spent before the path is
    // parsed and before the service is asked, since the point is to not do the
    // work. The burst of 24 is a person clicking through folders; the refill
    // of 6 a second is faster than anyone browses.
    if !sess.spend(r)? {
        return Ok(());
    }

    // **`files_srv::request_path`, not `files::parse_path_strict`.** Both
    // refuse a block that does not add up — `parse_path` returns whatever
    // components it managed to read along with a `desync` note, and acting on
    // a half-read path is how a resolver ends up outside its root — but only
    // `request_path` checks that the components **re-encode to the bytes they
    // arrived as**.
    //
    // That check is the one this handler was missing. `parse_path` decodes with
    // `messages::text`, which falls back to **latin-1 per byte** for invalid
    // UTF-8 and never fails, so a component of `\xE9` became the string "é"
    // and reached the syscall as `C3 A9` — a *different filename on disk* from
    // the one the client asked for. The file is not found, or a different one
    // is, and any name-based check upstream sees a name that is not the one
    // being opened. `request_path` also applies the §5.2 component and length
    // limits before a string touches the filesystem. An empty payload — and
    // the two-byte `0000` a client may send instead — is still the share root.
    let path = match files_srv::request_path(body) {
        Ok(p) => p,
        // A 400 wants a folder, so `wanted_folder` is true. A block we could
        // not read is `1/10`, exactly as before; the codes this adds are
        // `TreeError::wire_code`'s, which is the side derived from what a real
        // server was seen to send (§7.10).
        Err(e) => {
            let (major, minor) = e.wire_code(true);
            return r.refuse(major, minor);
        }
    };

    match sess.files.list(&sess.state, sess.user_id, &path) {
        Ok(items) => {
            sess.last_listed.clone_from(&path);
            sess.state.note_listed(sess.user_id, path);
            // **`build_file_list_tagged`, not `build_file_list`.** The
            // tagless encoder suppresses string 2 on every entry, so the
            // *Kind* column in the vendor client's File Browser came up empty
            // for every file in every folder — where a stock 1.620 server
            // fills it in. §6.3's own capture settles it arithmetically: the
            // 292-byte listing of four entries only adds up if the two files
            // with a settled type carry `exttype/bin` as string 2, and only
            // the folders and the in-progress `.prt` go without. The sentence
            // in §7.3 that says a listing carries no type string is the stale
            // one.
            //
            // The encoder still derives the suppression itself — a container
            // gets no tag even when the caller filled one in — so `files_srv`
            // may keep setting `type_tag` uniformly for the 410 path without
            // that leaking into a 401.
            //
            // No byte moves for a folder. For a file with a known extension
            // this adds string 2 and lengthens the record: `+0x36` stops being
            // zero and the record grows by `round4` of the tag.
            match r.reply(files::op::FILE_LIST, &files::build_file_list_tagged(&items)) {
                // A listing past this connection's **outbound** cap cannot be
                // delivered, and this used to propagate: the `SendError` left
                // `dispatch`, `pump` returned it, and the session was torn down
                // with **no frame sent at all**. The vendor client sat on
                // *"Waiting for list…"* and then the socket dropped — the same
                // symptom as the §8 framing bug this module exists to avoid —
                // and the only thing the operator saw was `SendError`'s own
                // Display, a byte count with no user and no path.
                //
                // Refusing with a type-1 keeps the connection alive and tells
                // the client something happened. `1/20` rather than a class-3
                // code: §7.10 has none for "too big", and `1/20` is the least
                // informative true thing to say.
                //
                // The two limits either side of this are **not** consistent and
                // that is not fixable from here: `files_srv::MAX_LIST_ENTRIES`
                // is 20 000 while the 1 MiB default outbound cap holds roughly
                // 13 100 §6.3 records, so a folder between those two numbers is
                // read off the disk in full and then refused. Making the entry
                // cap derive from the payload cap belongs in `files_srv.rs`.
                Err(SessionError::Send(SendError::TooLarge(n))) => {
                    sess.state.say(format!(
                        "{} listed /{} — {} entries, a {n}-byte 401, past this \
                         connection's {}-byte cap; answering 1/20",
                        log_safe(&sess.login, 32),
                        log_safe(&sess.last_listed.join("/"), 256),
                        items.len(),
                        sess.state.max_payload(),
                    ));
                    r.denied()
                }
                other => other,
            }
        }
        Err(fault) => sess.refuse_fault(r, fault, false),
    }
}

/// 409 Get File/Folder Info (§7.1) → 410.
fn on_409_get_file_info(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // `request_path` and not `files::parse_path_strict`, for the reason spelled
    // out on [`on_400_get_file_list`]: only `request_path` re-encodes, and
    // without that a component of `\xE9` is silently rewritten to `C3 A9`
    // between the wire and the syscall.
    let path = match files_srv::request_path(body) {
        Ok(p) => p,
        // `1/10` for a malformed path block is what a real server was seen to
        // answer exactly this request with (§7.10). A 409 may name a file as
        // readily as a folder, so `wanted_folder` is false and its "not there"
        // code is `3/103`.
        Err(e) => {
            let (major, minor) = e.wire_code(false);
            return r.refuse(major, minor);
        }
    };
    match sess.files.info(&sess.state, sess.user_id, &path) {
        Ok(item) => r.reply(files::op::FILE_INFO, &files::build_file_info(&item)),
        // A 409 addresses a file as readily as a folder, so a missing target
        // is `3/103` *no such file* unless the service says it stumbled over a
        // non-folder on the way.
        Err(fault) => sess.refuse_fault(r, fault, true),
    }
}

/// 505 Get Account Class List (§7.5) → 506 Account Class List.
fn on_505_get_account_class_list(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // The request's payload is empty and is not read.
    //
    // Byte 9 bit `0x40` is the bit a real server was observed to require for
    // exactly this request and nothing else that was tried (§7.5). No editor
    // row obviously corresponds, so `state.rs` records it as `UNNAMED_9_40`
    // rather than inventing a label. It is set in the stock Administrator mask
    // (byte 9 = `0xe0`) and clear in User and Guest (`0x20`, `0x00`), which is
    // why an administrator sees the class list and nobody else does.
    //
    // `is_owner` is deliberately not consulted. §7.5's rule is the **account's
    // own bitmap**, and `state.rs` is emphatic that being the owner grants
    // nothing by itself; the §7.8 folder table is the one place a separate
    // administrator flag means anything.
    if !sess.may(privileges::bit::UNNAMED_9_40) {
        return r.denied();
    }
    // Twelve 0x30-byte records on a stock server, so no cap check: unlike a
    // 401 this payload is bounded by the class list, which only a 504 can
    // change and which cannot grow (the id is an index into a fixed list).
    r.reply(
        records::op::ACCOUNT_CLASS_LIST,
        &sess.state.class_list_payload(),
    )
}

// ===========================================================================
// accounts — 507, 508, 509, 511, 512 (§7.5)
// ===========================================================================

// `CONFIRMED` — **what the five account requests answer with**, read off a
// stock `KDXServer.lexe` 1.620 rebuilt from its own first-run setup for each
// probe, driven by the clean-room client and by the vendor's own 1.620 client
// under a window manager. Index and re-run instructions in
// `captures/accounts/EVIDENCE.txt`; 23 text artifacts and 15 screenshots beside
// it.
//
// ```text
// 507 Create Account   the 0x80 record + strings   -> type-1 0/0 REPLY, and NOTHING is pushed
// 508 Delete Account   the raw login               -> a PUSHED 515, and NO type-1 at all
// 509 Get Account      the raw login               -> 510 Account Info, key masked
// 511 Set Account      the 0x80 record + strings   -> type-1 0/0 REPLY
// 512 Get Account List  ignored                    -> 513 Account List
// ```
//
// All five were falling through to `_ => r.denied()`, which is why `kadexd`
// could create no account but the `--admin` owner and why §7.8's ACL matrix
// was unreachable from the shipping binary. It is the same defect shape as 604
// and 112 before them, and it reads the same way from the client: an
// unimplemented opcode answered with a *permission* code is indistinguishable
// from a permission bug.
//
// # The gate is the bitmap, and only the bitmap
//
// `CONFIRMED`, one bit at a time, with the actor fixed and a plain control
// account beside it (`captures/accounts/p1c-classauth.txt`,
// `p1d-getbitmaps.txt`):
//
// ```text
// byte 6 0x20  Can View Accounts       gates 512 AND 509, and nothing else tried
// byte 6 0x10  Can Create Accounts     gates 507 only
// byte 6 0x08  Can Modify Accounts     gates 511 AND 508 -- there is no delete bit
// byte 6 0x04  Can Change Own Password gates 550
// ```
//
// There is no *is administrator* anywhere in this. `impl/kdxsrv` gates all five
// of these handlers on `Account.admin`, a boolean the protocol does not have,
// and its `may()` short-circuits to `True` for it; that is the model this port
// exists to correct, and it is why every gate below is a
// [`privileges::bit`] constant and why none of them consults `is_owner`.
// One consequence worth stating: an administrator **can** create another
// administrator over the wire, because the bits are in the record. The Python
// hardcodes `admin=False` in its `on_507`, so an account created there can
// never administer anything.
//
// # Two passive bits, and they are not the same bit
//
// `CONFIRMED` (`captures/accounts/p10-protected.txt`, one bit at a time on an
// ordinary account with a second administrator as the actor):
//
// * **Protected Account**, byte 0 `0x80` — blocks **508 only**, and does so
//   even for the built-in owner. It does **not** block a 511, and a 511 that
//   clears it leaves the account deletable in the ordinary way. This is the bit
//   §7.5 already names, and `State::delete_account` already enforces it.
// * **byte 6 `0x02`** — unlabelled, and **not in §7.5's table at all**. An
//   ordinary account carrying it can be neither deleted nor modified: 508 and
//   511 both answer `1/20`. The built-in owner ships with exactly this bit plus
//   *Protected Account*. See [`privileges::bit::UNNAMED_6_02`].
//
// # The record, and the four fields that were not in it a week ago
//
// The 0x80-byte record is parsed by `records::parse_account_record` and this
// file does not parse it a second time. That parser was corrected in the same
// round as these handlers, and the corrections are the reason a 507 from the
// vendor's own client now produces the account the operator drew:
//
// * **`+0x10` is the privilege OVERRIDE MASK**, not §7.5's "same bitmap
//   again". Effective access is `(class & !mask) | (values & mask)` —
//   [`privileges::effective`]. A 1 takes the privilege from the record, a 0
//   inherits it from the class, which is why an account whose record is
//   entirely zero can still administer a stock server and why the built-in
//   `admin` looked as though it held almost no privileges.
// * **`+0x76` is the account CLASS ID**, the editor's *Account Class* popup,
//   not a constant `0x02` "account-type flag". It read `0x02` in every earlier
//   capture because every earlier capture created a **Guest**-class account,
//   and `0x02` *is* Guest — the standing lesson of §1, one more time.
// * **`+0x7c` is the COMMENTS length**, a fourth string the vendor client fills
//   and round-trips. The order is login, real name, comments, trailing login;
//   a parser that skipped the comments read the trailing login out of the
//   comment text, so a Save from the vendor client on an account with a comment
//   would have landed on `1/12`.
// * **`+0x7d` is the LAST MODIFIER**, not the creator: the vendor's editor
//   labels the field *Last Modified By*, and an edit by a second administrator
//   moves it. `State::modify_account` takes the actor for that reason, and this
//   file passes `sess.login` to it.
//
// Everything above is `state.rs`'s to hold and this module only routes it. The
// one thing that would put a second implementation of the record in the tree is
// reading a field out of `body` here; there is no such read below.

/// Every live session logged in on `login`, by user id.
///
/// There is no roster index by login — the roster is keyed by user id and an
/// account may hold several sessions at once (`ServerConfig::max_sessions_per_account`
/// is 8) — so this walks it. Two lock acquisitions per user rather than one
/// pass under a held lock, on purpose: the roster lock is not reentrant and
/// nothing in this file calls back into `State` from inside a `with_user`
/// closure. Account edits happen at human rates.
fn sessions_on(state: &State, login: &str) -> Vec<UserId> {
    state
        .user_ids()
        .into_iter()
        .filter(|id| state.with_user(*id, |u| u.login == login).unwrap_or(false))
        .collect()
}

/// 507 Create Account (§7.5) → a type-1 `0/0` **reply, and nothing else**.
///
/// `CONFIRMED` — a stock server answers a successful 507 with eight bytes,
/// `00 00 00 00 00 00 01 fb`, and **pushes nothing to anybody**: not to other
/// administrators, not to a session that had already asked 512, and not to the
/// vendor's own client with its Accounts window open — that window did not even
/// show the account the same client had just created
/// (`captures/accounts/p1-create.txt`, `p6-06-after-create.png`). So there is no
/// fan-out here and there must not be one; see [`ACCOUNT_CHANGED`].
///
/// The refusals, each measured on its own axis (`p1-create.txt`,
/// `p1b-bounds.txt`):
///
/// | condition | code |
/// |---|---|
/// | duplicate login | `1/13` |
/// | empty login, login ≥ 64 bytes, leading or trailing space, tab/LF/CR in the login, class id ≥ 12, truncated record, empty payload, a declared length past the payload | `1/2` |
/// | no *Can Create Accounts* | `1/20` |
///
/// # Which logins a real server accepts, and which this one does
///
/// Measured one axis at a time: **1 to 63 bytes accepted, 64 and over refused**;
/// only **tab, LF and CR** are illegal characters — NUL, `:`, an interior
/// space, DEL and high-bit bytes are all accepted and stored verbatim — and a
/// **leading or trailing** space is refused. Uniqueness is case-sensitive.
///
/// This server's rule is [`crate::state::validate_login`], which now carries
/// the tab/LF/CR and edge-space refusals measured above and still differs on
/// three points, all of them deliberately and all of them in the direction of
/// refusing *more*:
///
/// * **Length: 3–31, not 1–63.** §4.1a is `CONFIRMED` that the handshake cannot
///   carry a login outside 3–31 characters, so the vendor will happily create a
///   1-character or 40-character account **that can never authenticate**.
///   Refusing to create one is a divergence in the direction of not shipping a
///   trap.
/// * **NUL and `:` are refused**, where the vendor stores them verbatim.
/// * **Uniqueness is case-insensitive**, where the vendor's is not. See
///   [`Responder::login_taken`].
///
/// The rules live in `validate_login` and not here, and nothing in this handler
/// second-guesses them: one rule must not have two spellings, and this file is
/// not where the store decides what it will hold.
fn on_507_create_account(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered with 600/601/604 rather than with 100/207: it fans out to nobody,
    // and it takes the roster lock, inserts a whole account and marks the store
    // dirty for the janitor to write. The vendor meters these too, by request
    // rate and much more bluntly — 200 back-to-back requests drew two pushed
    // 155 Broadcasts and then a closed connection (`p9-odds.txt`).
    if !sess.spend(r)? {
        return Ok(());
    }

    // The privilege first, before the record is looked at. The vendor's order
    // is unmeasured — the probes varied one thing at a time and never sent an
    // invalid record from an unprivileged account — and this order is the one
    // that cannot leak: an account with no rights here gets `1/20` for every
    // 507 it sends, so it cannot learn from the difference between `1/13` and
    // `1/2` whether a login exists.
    if !sess.may(privileges::bit::CREATE_ACCOUNTS) {
        return r.denied();
    }

    // `None` below 0x80 bytes, or if a declared string length runs past the
    // payload. Both arrive from a socket, and both are `1/2` rather than this
    // file's usual `1/10`: see [`Responder::bad_record`].
    let Some(rec) = records::parse_account_record(body) else {
        return r.bad_record();
    };

    // `Account::from_record` takes both bitmaps, the class id, the comments and
    // the key exactly as they arrived, and stamps the *actor* into `+0x7d` —
    // the field the vendor's editor labels *Last Modified By* and which a fresh
    // account carries its creator in. The record's own fourth string is
    // discarded here, which is what the vendor does: a 507 from its client
    // sends it empty and the server fills it in.
    //
    // The key is taken **verbatim**, including the two degenerate values,
    // because on a 507 neither of them means "leave it alone" — there is
    // nothing to leave alone. `master_key("")` creates an account whose
    // password is empty, which is what the editor's *Empty Password* tick box
    // sends; 32 zeros creates one nothing can authenticate as, which
    // `Account::can_authenticate` can then say out loud. A 511 reads the same
    // field completely differently; see [`on_511_set_account`].
    let account = Account::from_record(&rec, &sess.login);
    let (login, class_id) = (account.login.clone(), account.class_id);
    if let Err(e) = sess.state.create_account(account) {
        return sess.refuse_account(r, e);
    }

    // Eight bytes, and the whole of what a 507 puts on the wire.
    r.ack()?;

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after an account was created: {e}"));
    }
    sess.state.say(format!(
        "{} created account {} in class {}",
        log_safe(&sess.display_name(), 32),
        log_safe(&login, 40),
        sess.state.class_name_of(class_id)
    ));
    Ok(())
}

/// 508 Delete Account (§7.5) → a **pushed 515 Account Deleted, and no type-1 at
/// all**.
///
/// The request is the raw login: no length prefix, the frame length delimits it.
///
/// # The framing is the finding
///
/// `CONFIRMED` (`captures/accounts/p2-delete.txt`). A successful 508 draws one
/// frame and it is a push — the server's own reference, counter 0 — carrying
/// the login with no length prefix:
///
/// ```text
/// [A/admin] type=515  field0=0x1adc1910 counter=0 len=7
///   6c 69 76 65 76 69 63                          |livevic|
/// ```
///
/// and **no `0/0`** behind it. That makes 508 the second request in this file
/// whose whole answer is a push, after [`on_112_get_server_greeting`], and the
/// two are unrelated observations that happen to agree. The push reference is a
/// per-session counter that advances by one per push and is *not* advanced by
/// replies — four deletes down one link produced `0x1adc190d, 0e, 0f, 10`,
/// which is [`crate::state::Handle::push`]'s behaviour exactly.
///
/// **The recipient is the actor and nobody else.** Not other administrators,
/// not a session that had asked 512, and not the other live sessions of the
/// account being deleted: `admin2` deleted itself from one of its two sessions
/// and the other session got nothing. So this is `sess.peer.push`, never
/// [`crate::state::State::push`] with an [`Audience`].
///
/// # What happens to a live session whose account was just deleted
///
/// `CONFIRMED`, and it is nothing: the session is not disconnected, it still
/// answers a ping, and **it keeps its privileges** — `delpriv` answered a 512
/// with a 513 *after* its account had been deleted (`p9-odds.txt` §2b). Only the
/// next login is refused. That falls out of this server's shape for free, since
/// [`crate::state::UserEntry`] carries its own copy of everything it needs, and
/// it is written down so that nobody "fixes" it later.
///
/// # The refusals
///
/// Absent, empty, or a login differing only in case → `1/12`. *Protected
/// Account* → `1/20`, **even from the built-in owner**. [`privileges::bit::UNNAMED_6_02`]
/// → `1/20`. No *Can Modify Accounts* → `1/20`; 508 and 511 share byte 6 `0x08`
/// and there is no separate delete bit.
///
/// # Two refusals this handler does **not** make
///
/// A sole administrator may delete itself, and so may an administrator with a
/// second session of its own still connected. Both are the vendor's behaviour —
/// `solead`, the only custom-bitmap administrator on its server, deleted itself
/// and got its own 515 (`p2b-last.txt`); `admin2` deleted itself from one of
/// its two sessions (`p2-delete.txt` 4b) — and `State::delete_account` used to
/// refuse both. It no longer does. The consequence is real and is the vendor's:
/// a server whose last administrator deletes itself needs its store hand-edited
/// to get one back, and `kadexd --admin` is how that is done.
///
/// The one guard left that is not measured is `is_owner`, and it is
/// `State::delete_account`'s to explain: whether the vendor's built-in owner
/// can edit *itself* into a deletable state is unresolved, with three runs
/// disagreeing and one of them answering `100/5` — an error class protocol.md
/// does not cover.
fn on_508_delete_account(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    // The same bit 511 needs. There is no delete bit (`p1d-getbitmaps.txt`).
    if !sess.may(privileges::bit::MODIFY_ACCOUNTS) {
        return r.denied();
    }

    // The whole payload is the login. An empty one is `1/12` and not `1/2`:
    // measured, and it is the one place in this file where a zero-length body
    // is a "no such thing" rather than a malformed request.
    let login = messages::text(body);
    if login.is_empty() {
        return r.no_such_account();
    }

    // The lookup, the two passive-bit refusals and the removal are all
    // `State::delete_account`'s: it matches the login **exactly** (§4.3's case
    // fold belongs to the handshake — `LIVEVIC` against a stored `livevic` is
    // `1/12` on a stock server), it refuses *Protected Account* and the
    // unlabelled byte 6 `0x02` on the target's *effective* bitmap, and it hands
    // back the account it removed.
    let gone = match sess.state.delete_account(&login) {
        Ok(a) => a,
        Err(e) => return sess.refuse_account(r, e),
    };

    // The **stored** spelling, which is the requested one — the lookup is exact,
    // so these cannot differ. Sending the store's copy rather than the wire's is
    // the habit that matters if a lookup ever stops being exact.
    sess.peer.push(ACCOUNT_DELETED, gone.login.as_bytes())?;
    // Not `r.ack()`: this tells `pump` the request has been answered without
    // writing a type-1 the vendor does not send.
    r.answered_by_push();

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after an account was deleted: {e}"));
    }
    sess.state.say(format!(
        "{} deleted account {}",
        log_safe(&sess.display_name(), 32),
        log_safe(&gone.login, 40)
    ));
    Ok(())
}

/// 509 Get Account (§7.5) → 510 Account Info, with the master key **masked**.
///
/// The request is the raw login, exactly as 508's is.
///
/// `CONFIRMED` — the key at `+0x20` is never the real one: a 510 shows `01`
/// followed by 31 zeros when the account has a password and 32 zeros when its
/// stored key is `master_key("")`, compared against a key the probe had
/// derived itself (`captures/accounts/p3-read.txt` §2).
/// `records::build_account_info` reproduces both: the 32 zeros for an account
/// whose stored key is `master_key("")` and `records::MASKED_KEY_MARKER`
/// otherwise. Neither is derivable from a password, which is the point.
///
/// **Echoing that mask back in a 511 destroys the password**, and it is worth
/// knowing here because this is the request that hands the mask out. Measured
/// twice: the account then authenticates with no password at all. The vendor
/// client does not do it — its editor, saved with the password field untouched,
/// sends 32 zero bytes. [`on_511_set_account`] carries the whole table.
///
/// Gated on *Can View Accounts*, byte 6 `0x20`, **with no exemption for one's
/// own account**: an account without the bit gets `1/20` for a 509 naming
/// itself. Absent, empty, wrong case or oversized → `1/12`.
fn on_509_get_account(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Not metered. It clones one account rather than the whole table, which is
    // the 409 kind of cheap; 512 next door is the one that needs the bucket.
    if !sess.may(privileges::bit::VIEW_ACCOUNTS) {
        return r.denied();
    }
    let login = messages::text(body);
    if login.is_empty() {
        return r.no_such_account();
    }
    // Exact, for the reason [`on_508_delete_account`] gives.
    match sess.state.account_info_payload(&login) {
        Some(payload) => r.reply(records::op::ACCOUNT_INFO, &payload),
        None => r.no_such_account(),
    }
}

/// 511 Set Account (§7.5) → a type-1 `0/0` reply, and — for a class change and
/// nothing else — a 102 User Changed.
///
/// # The rename is the last string, and there is no fallback
///
/// `CONFIRMED` (`captures/accounts/p4-set.txt` 1b–1e). The account being edited
/// is named **solely** by the record's fourth and last string, whose length is
/// at `+0x7d`; the login at `+0x7a` is the **new** login, which is how a rename
/// is expressed. A record whose login is `target2` with a trailing string of
/// `target` renamed `target`→`target2` and preserved the created timestamp. Two
/// negative controls carry the weight: **omitting that string is `1/12`** — it
/// does *not* fall back to the record's own login — and one naming nobody is
/// `1/12`. `State::modify_account` takes the identifying login as its own
/// argument, so this handler only has to refuse the empty one before it gets
/// there.
///
/// # The key field has four meanings and one of them is a trap
///
/// `CONFIRMED`, all four measured (`p4-set.txt` 2a, `p11-password.txt`):
///
/// | the 32 bytes at `+0x20` | effect |
/// |---|---|
/// | 32 zeros | password **unchanged** — this is what the vendor client sends |
/// | `01` + 31 zeros (the 510 mask) | password **destroyed**: nothing authenticates |
/// | `master_key(pw)` | the password becomes `pw` |
/// | `master_key("")` | the password becomes empty, and `""` authenticates |
///
/// `AccountRecord::master_is_placeholder` treats **both** degenerate values as
/// "leave it alone", so this server refuses to reproduce the destructive one.
/// That is a deliberate one-way divergence: a client that echoes the mask back
/// gets the vendor's *intent* rather than its behaviour, and no client can ask
/// us to brick an account by accident. It also fixes the Python's version of
/// the same test, which compares only the **first byte** against `0x01` — the
/// first byte of a master key is the first byte of `SHA1(password)`, so one
/// password in 256 set through a 511 is silently ignored there.
///
/// # What a 511 pushes
///
/// `CONFIRMED`, and the answer is almost always nothing. A real-name edit, a
/// bitmap edit and a rename push nothing at all. **A class change pushes 102
/// User Changed to every session** (`p9-odds.txt` §2), which is the only frame
/// any 511 was ever observed to produce.
///
/// `GUESS` — *which* user that 102 describes. The measurement had the edited
/// account logged in, so the reading taken here is "one 102 per live session of
/// the edited account, to everyone", which is what the code does. The
/// alternative reading — that a class change pushes something even when the
/// account has no session — cannot be told apart from that run. The experiment
/// that settles it: change the class of an account with **no** live session,
/// with a second session watching, and see whether anything arrives. Note that
/// our 102 is byte-identical to the one before the edit, because
/// `UserRecord` carries no class: the vendor's user colours can come from the
/// class (*Color Overrides Class*, byte 0 `0x10`), and ours do not yet.
///
/// # A live session's privileges change under it, immediately
///
/// `CONFIRMED` (`p4-set.txt` 5a): `mutant`'s 512 was `1/20`; after a 511
/// granted it *Can View Accounts* the **same** session got a 513, with no push
/// in between and no reconnect. A password change does not disconnect the
/// session either. So [`crate::state::State::resync_perms`] is called here, and
/// it is not optional: it is the vendor's behaviour rather than a courtesy.
/// Note what it writes — the account's **effective** bitmap, composed the same
/// way [`serve`] composes one at login, because the record's values are only
/// half of the answer.
///
/// One case it does not cover: after a **rename**, the live session's
/// `UserEntry.login` still holds the old login by design, so no session matches
/// the new one and nothing is resynced. Whether the vendor resyncs across a
/// rename is unmeasured — the run that measured the resync did not rename.
///
/// The refusals: absent or unknown trailing string `1/12`, duplicate new login
/// `1/13`, an unusable new login or a class id past the list `1/2`, no *Can
/// Modify Accounts* `1/20`, and [`privileges::bit::UNNAMED_6_02`] on the **target**
/// `1/20`. *Protected Account* does **not** block a 511 — measured, and it is
/// how an account gets out of being protected.
fn on_511_set_account(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::MODIFY_ACCOUNTS) {
        return r.denied();
    }

    let Some(rec) = records::parse_account_record(body) else {
        return r.bad_record();
    };

    // The identifying trailing string, and no fallback to `rec.login`: a 511 that
    // fell back would rename an account onto itself instead of failing where an
    // operator can see it, and the vendor answers `1/12`.
    if rec.identifies.is_empty() {
        return r.no_such_account();
    }
    // Read before the edit, for two things: the class it is moving from, which
    // decides the 102 below, and the login to fall back on when the record asks
    // for no rename. The refusals for a **locked** target and for an
    // out-of-range class are `State::modify_account`'s, which is where the same
    // pair live for 508.
    let Some(target) = sess.state.account(&rec.identifies) else {
        return r.no_such_account();
    };

    // `AccountEdit::from_record` is the one place that decides what an absent
    // field means: an empty login is "do not rename", an empty real name is
    // "leave it", and a placeholder key is "leave the password alone".
    let edit = crate::state::AccountEdit::from_record(&rec);
    // Cloned out before the edit is moved into `modify_account`, so the audit
    // line and the resync below can name the account by its *new* login.
    let renamed = edit.login.clone();

    // The actor, not the record's fourth string: that field is the account
    // being edited on the way in and the last modifier on the way out, and
    // echoing what a client sent would let it forge the audit trail.
    if let Err(e) = sess.state.modify_account(&rec.identifies, edit, &sess.login) {
        return sess.refuse_account(r, e);
    }
    let login = renamed.unwrap_or_else(|| target.login.clone());
    let class_id = rec.class_id;

    // The answer. Everything below this line is the class-change push and the
    // bookkeeping; a stock server sends nothing else.
    r.ack()?;

    // Immediately, and with nothing said to the session it happens to.
    let resynced = sess.state.resync_perms(&login);

    if class_id != target.class_id {
        // One 102 per live session of the edited account, to everyone. See the
        // `GUESS` above: this is the reading of one measurement, not a second
        // measurement.
        for uid in sessions_on(&sess.state, &login) {
            if let Some(payload) = sess.state.user_record_payload(uid) {
                sess.state.push(Audience::All, op::USER_CHANGED, &payload);
            }
        }
    }

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after an account was edited: {e}"));
    }
    sess.state.say(format!(
        "{} edited account {} (class {}, {resynced} live session(s) resynced)",
        log_safe(&sess.display_name(), 32),
        log_safe(&login, 40),
        sess.state.class_name_of(class_id)
    ));
    Ok(())
}

/// 512 Get Account List (§7.5) → 513 Account List.
///
/// The request's payload is **ignored**, not required to be empty: a non-empty
/// one was answered normally by a stock server (`captures/accounts/p3-read.txt`).
///
/// Gated on *Can View Accounts*, byte 6 `0x20` — the same bit as 509 and, as
/// far as one bit at a time could establish, nothing else.
///
/// # Two corrections to §7.1 and §7.5 live in the record this replies with
///
/// Both are `records::build_account_list`'s and both are made there. Measured
/// at both extremes — a 63-character login, a 255-character real name,
/// `consumed == len` (`p3-read.txt`):
///
/// ```text
/// +0x00  u64be  MODIFIED       (not created: the two diverge after a 511)
/// +0x08  u64be  last login     (0 until the first login; == 510's +0x50)
/// +0x10  u64be  0 in every capture -- "always zero so far", not a constant
/// +0x18  u32be  override indicator: 0 none, 1 "+", 2 "-", 3 "+/-"
/// +0x20  u8     class id       +0x21 u8 0xff iff the class id is 0
/// +0x24  u8     login length   +0x25 u8 real-name length   +0x26 u16 pad
/// +0x28         login, real name; round4(0x28 + login + real)
/// ```
///
/// The first correction is that `+0x00` is **modified**, not created — this
/// server wrote created there, and the two diverge the moment a 511 lands. The
/// second is that the record's second string is the **real name**, not the
/// class: §7.1 says "class", and it only ever looked right because on a stock
/// server `admin`'s real name is "Administrator";
/// `caroline-mcdonald`/"Caroline Mcdonald The Third Of Her Name" in class *User*
/// settles it. The order is by login, bytewise ascending, which
/// `State::accounts_sorted` already gives.
fn on_512_get_account_list(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered. This is the 400 kind of expensive rather than the 207 kind: it
    // fans out to nobody, and it clones **every account in the store** —
    // including every master key — to build one payload. The vendor meters it
    // too: 200 back-to-back 512s drew two pushed 155 Broadcasts warning about
    // flooding and then a closed connection (`p9-odds.txt`).
    if !sess.spend(r)? {
        return Ok(());
    }
    if !sess.may(privileges::bit::VIEW_ACCOUNTS) {
        return r.denied();
    }
    r.reply(
        records::op::ACCOUNT_LIST,
        &sess.state.account_list_payload(),
    )
}

// ===========================================================================
// news notifications (§7.2)
// ===========================================================================

// `CONFIRMED` — **613 and 614 are twelve-byte pushes, and they are the whole
// of how a client's News window learns that anything *happened*. They are not
// the whole of how it learns *what*.**
//
// ```text
// +0x00  u32be  newsgroup id
// +0x04  u32be  the message id — the one just posted, or the one just deleted
// +0x08  u32be  the group's message count *after* the change
// ```
//
// Recovered from a stock `KDXServer.lexe` driven by the vendor's own client
// with this server's frames dumped beside it. The vendor sends the frame with
// **its own reference and counter 0** — a push by §8.1's rule, not a reply —
// to the poster *and* to every other connected client, and it sends nothing
// else with it. In particular there is **no 606 refresh**: 604 Set Newsgroup
// and 601 Delete Newsgroup push nothing at all and are answered with a type-1
// `0/0` and that is the end of them.
//
// # A 613 is a prompt, and the 610 behind it is the post
//
// `CONFIRMED`, and it is the correction to the sentence this banner opened
// with for one round. Twelve bytes name a group, a message and a count; they
// carry no title, no author and no body, so a client cannot draw a post from
// one. **It asks.** The vendor 1.620 client, tapped against both servers in
// one session (`captures/rust5/tapA-full.txt`):
//
// ```text
// S->C  613 News Message Posted   cnt=0  len=12   00000002 00000005 00000005
// C->S  609 Get News Message      cnt=0  len=8    00000002 00000005
// S->C  610 News Message          cnt=1           the post
// ```
//
// Three milliseconds apart, unprompted by the user, on both servers. So a 613
// that is byte-perfect still moves nothing if the 610 that follows it cannot
// be parsed — and ours could not: 92 bytes against the vendor's 76, a
// one-record 608 where a bare record belongs, with a constant 1 at record
// `+0x08` where the group id belongs. [`on_609_get_news_message`] carries the
// table and `Board::news_message_payload` the proxy run that shows both
// halves are load-bearing.
//
// **This is why a 612 looked fixed and a 611 did not.** A 614 carries the id
// being removed and the count that remains, which is everything needed to take
// a row out of a list, so the client never issues a 609 for a delete and the
// delete worked on screen the whole time. A post needs text the push does not
// have. One notification shape, two very different dependencies on the reply
// path — and the working half hid the broken one.
//
// # What this replaced, and what the wrong version cost
//
// This file used to answer a 611 with a **four-byte 613 framed as a reply**
// and then push the whole 606 newsgroup list; a 612 got an eight-byte 614 and
// another 606; 604 and 601 pushed a 606 each. Against the vendor client that
// is not merely unidiomatic, it is visibly broken: after a post the client's
// News window left the group's *Count* at 0 and the message pane read
// `(empty)`, while the identical post against a vendor server took the Count
// to 3 and drew the message at once. The post itself was stored correctly the
// whole time — a reconnect showed everything — so the entire defect was the
// notification. The client takes the new count from `+0x08` and does not go
// back to the 606 to find it.
//
// Two doc comments in `kdx-net/src/news.rs` asserted that this was
// unrecoverable — *"the vendor's payload is unrecovered … no 613 from a real
// server has been captured"* and *"the server also never pushes a new
// post"* — and one probe against the vendor binaries settled both. A
// confident wrong comment is worse than no comment, and this is the second
// time in this codebase that "unknown" outlived the minute it would have
// taken to check.
//
// # What the follow-up runs added
//
// Landing the shape above left three things in this file marked `GUESS` or
// taken from §7.2 on trust. Since the vendor server was already sitting in
// `vendor/` and starts in one command (`docker/vendor_server.sh` in
// `kdx-ui:latest`), all three were put to it rather than shipped as guesses.
// Two runs, an administrator and an ordinary account made with a 507, an idle
// observer on a second link, every inbound frame dumped with its header:
//
// * **The audience is filtered by the read mask.** A group whose read mask was
//   `80000000` — class 0 alone, read back with a 602 to prove it stuck — took
//   a post from the administrator, and the ordinary account's link stayed
//   silent while the administrator's took the 613. The control with the mask
//   at `ffffffff` put the same twelve bytes on both. See [`news_audience`],
//   including why the *first* attempt at this got the opposite answer.
// * **There is no ack in front of the push.** One 611, one frame on the
//   poster's link; one successful 612, one frame. §7.6 says as much in words —
//   "that push is the whole of what it gets back" — and this file was sending
//   a type-1 `0/0` in front of both.
// * **A post the group's mask refuses gets `1/20`, not a 613.** §7.2's
//   "acknowledged with 613 and silently discarded" does not survive the
//   experiment: the ordinary account's 611 into a group whose post mask
//   excluded it came back `0001 0014 0000 0263`, reply-framed, and the group's
//   count did not move.
//
// The same runs answered a question §7.6 explicitly left open and contradicted
// the row above it: **600 Create Newsgroup is answered with a type-1 `0/0` and
// no 606 to anybody** ([`on_600_create_newsgroup`]). Frames from both servers,
// side by side, are in the report this change came with.

/// A group's message count as the third word of a 613 or a 614.
///
/// Saturating rather than `as`: a narrowing cast of a count past `u32::MAX`
/// wraps to a small number and puts a *lower* count on the wire than the group
/// really holds, which reads as correct and is not. Saturating is wrong by a
/// number no archive limit lets anyone reach.
fn wire_count(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

/// Who hears a 613 or a 614 about one newsgroup.
///
/// The requester always, and then every connected client whose class may
/// **read** the group — `Board::may_read`, the `u32be` at record `+0x18` with
/// bit 31 = class 0 (§7.6).
///
/// `CONFIRMED` — **the vendor filters, and this is the run that says so.**
/// The recovering capture could not answer it: every client in it could read
/// the group, so "the poster and every other connected client" was as far as
/// it went, and the filter below shipped as a `GUESS` with an experiment
/// written out beside it. The experiment has now been run, on a stock
/// `KDXServer.lexe` in `kdx-ui:latest`, and it says the guess was right:
///
/// * an ordinary account (`reader`, the stock User bitmap, made with a 507)
///   logged in beside the administrator and sent nothing;
/// * the group's read mask was set to `80000000` — class 0 alone — with a 604,
///   and read back with a 602 to prove it stuck (`603 … 80000000 ffffffff` at
///   `+0x18`/`+0x1c`);
/// * the administrator posted.
///
/// The administrator's link took `00000002 00000003 00000002`. **The reader's
/// link took nothing at all**, and the control a minute earlier — the same
/// post with the mask at `ffffffff` — had put the same twelve bytes on both.
///
/// The first attempt at this experiment got the opposite answer and was wrong
/// for a reason worth keeping: its observer was a *second connection of the
/// administrator's own account*, and a stock server's owner walks through the
/// per-group ACLs. The same run had that account post straight through a post
/// mask of `00000000`. An observer who bypasses the mask cannot measure the
/// mask, and the second run exists because the first one's result did not
/// survive being explained.
///
/// **It is still not a boundary, and this file is why.**
/// `on_605_get_newsgroup_list` hands the whole 606 list to anybody who asks,
/// each record's count at `+0x10` included, so the same number is already
/// there for the polling. This filter narrows that channel to the polling rate
/// rather than closing it. The two ought to agree, and making them agree means
/// deciding whether the *vendor's* 606 is filtered — a separate capture and a
/// separate change, so 605 is deliberately left as it is.
///
/// The requester is in the audience unconditionally and ahead of the mask: the
/// capture is explicit that the poster gets its own 613, an account in a class
/// that may post but not read would otherwise be told nothing about the
/// message it just made, and it learns nothing it did not itself supply. On a
/// vendor server that case is nearly unreachable — the poster in the run above
/// was the administrator, whom the masks do not bind — so what a stock server
/// does for an ordinary account that may post but not read is `OPEN`. Sending
/// it its own 613 is the reading that keeps 611 answerable at all: since a
/// successful 611 is answered by the push and by nothing else (see
/// [`on_611_post_news_message`]), a poster left out of its own audience gets
/// silence, and silence is what hangs a client.
fn news_audience(sess: &Session, gid: u32) -> Vec<UserId> {
    // Two lock acquisitions and neither nested in the other: the roster is
    // read out first, then the board is asked once with the answer in hand.
    // `with_user`'s closure runs **under** the roster lock and `State` is not
    // reentrant, so the board cannot be consulted from inside it (this
    // module's header, "Locking").
    let roster: Vec<(UserId, ClassId)> = sess
        .state
        .user_ids()
        .into_iter()
        .filter_map(|id| sess.state.with_user(id, |u| (id, u.class_id)))
        .collect();
    sess.state.board(|b| {
        roster
            .into_iter()
            .filter(|(id, class_id)| *id == sess.user_id || b.may_read(gid, *class_id))
            .map(|(id, _)| id)
            .collect()
    })
}

/// Push one 613 or one 614 to that audience, and say how many links took it.
fn push_news_change(sess: &Session, gid: u32, msgtype: u32, payload: &[u8]) -> usize {
    // One `Audience::One` per recipient rather than a single `Audience::All`,
    // because the audience is the group's read mask and `state.rs` has no
    // variant that expresses it. Every `push` snapshots and releases the
    // roster lock by itself, so this still never holds a lock across a socket
    // write (this module's header, "Locking"); the cost is one lock
    // acquisition per connected reader, on an opcode that is already metered.
    news_audience(sess, gid)
        .into_iter()
        .map(|uid| sess.state.push(Audience::One(uid), msgtype, payload))
        .sum()
}

/// 600 Create Newsgroup (§7.6) → a type-1 `0/0`, **and nothing else**.
///
/// `CONFIRMED` — **there is no 606 anywhere.** §7.6's table says "606 refresh
/// to the creator" and this handler duly replied with the whole list and
/// pushed it to everyone else. A stock `KDXServer.lexe`, driven twice for this
/// change with an idle observer on a second link, answers a 600 with
/// `00 00 00 00 00 00 02 58` — major 0, minor 0, opcode 600, counter 1, the
/// requester's reference — and sends no 606 to anybody. The group is created:
/// a 605 a moment later lists it, with the id the server picked.
///
/// So a creator does **not** learn its new group's id from the answer. It
/// asks. That is the same shape 604 and 601 have, and the same shape §7.6's
/// own note admits it never measured: the row was filled in from `impl/nc_*.py`,
/// which reads replies in order and ignores the tag, so a probe that sent a
/// 600 and then a 605 would record the 605's 606 as the 600's answer. Every
/// row in that table filled in the same way is worth the same suspicion.
///
/// It was in no dispatch table, in either implementation of this port's
/// lineage, so a 600 got `1/20` and **no client could create a newsgroup at
/// all**. That is also why 611 Post has never been driven by the vendor
/// client: with no way to make a group, there was nothing to post to but the
/// stock one.
///
/// The stock group is **not** the reason. This doc used to say that a stock
/// *General News* posts to class 0 only, so an ordinary account had nowhere to
/// post — that came from reading `+0x20` as the post mask, which §7.6 has
/// since retracted. A stock group's post mask is `ffffffff`: every class may
/// post to it. Why the vendor server acknowledged a 611 with a 613 and then
/// discarded the message is `OPEN` again (§7.2).
///
/// The payload is the same 0x40-byte record 603 returns and 604 sends, and
/// §7.6 is `CONFIRMED` on every field of it — group id at `+0x00` (**0** when
/// creating), the read mask as a `u32be` at `+0x18`, the post mask as a
/// `u32be` at `+0x1c`, the archive size in KB as a `u16be` **at `+0x32`, not a
/// `u32be` at `+0x30`**, the two `u8` lengths at `+0x3c`/`+0x3d`, and the name
/// and description from `+0x40`. The two masks are indexed by account class
/// exactly as the chat masks are — bit 31 = class 0 — and the eight bytes at
/// `+0x20` are `OPEN`: the client writes zeroes there and a stock server holds
/// `01 00 00 00 00 00 00 00`.
///
/// `impl/kdxsrv`'s `on_600` reads the name and description and drops the rest
/// on the floor, because its `Board` has no field for either mask or for the
/// archive size (§5.1). A group created against that server is readable and
/// postable by whatever its defaults happen to be, whatever the dialog asked
/// for.
fn on_600_create_newsgroup(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered, though it no longer fans anything out: a 600 takes the board
    // lock, grows the group table and marks the store dirty, and the table it
    // grows is capped only by `state::MAX_NEWSGROUPS`. Same bucket and same
    // reasoning as 601's and 604's (§6.7).
    if !sess.spend(r)? {
        return Ok(());
    }

    // **Which privilege bit governs 600 is not known**, and this is a choice
    // rather than a captured rule. §7.5 records thirteen editor rows whose
    // bits were never mapped, and `state.rs`'s `privileges::has` names *Can
    // Create/Modify Newsgroups* as one of them: the vendor plainly has a bit
    // for this and nobody has found it.
    //
    // Byte 9 `0x40` is the bit a real server was observed to require for the
    // 505 account-class list and nothing else that was tried (§7.5), and it is
    // the one gate this request is already behind in practice: the vendor
    // client's New Newsgroup dialog asks for the class list the instant it
    // opens, to fill in the per-class permissions, so an account without the
    // bit cannot populate the two masks and never reaches the OK button.
    // Gating here makes the set of accounts that may create a group exactly
    // the set that can open the dialog. It is set in stock Administrator
    // (byte 9 = `0xe0`) and clear in stock User and Guest (`0x20`, `0x00`),
    // which is the same answer `impl/kdxsrv`'s `_is_admin` gate gives for the
    // stock classes.
    //
    // The error direction is deliberate: refusing an account the vendor would
    // have allowed costs an operator one privilege tick, while allowing one it
    // would have refused hands every logged-in user the news board — 256
    // groups, each of them a 606 to everybody. When the real bit is mapped,
    // this line is the only thing to change. `is_owner` is not consulted, for
    // the reason the 505 handler gives: §7.5's rule is the account's **own**
    // bitmap, and being the owner grants nothing by itself.
    if !sess.may(privileges::bit::UNNAMED_9_40) {
        return r.denied();
    }

    // `None` below 0x40 bytes, or if the two declared string lengths overrun
    // the payload — both of which arrive from a socket.
    let Some(spec) = news::parse_newsgroup_info(body) else {
        return r.malformed();
    };

    // **The id in the record is ignored.** §7.6 says a create carries 0 there,
    // and honouring a non-zero one would be worse than pointless:
    // `Board::add_group` inserts *by* id, so a 600 naming an existing group
    // would replace it — every post in it gone, with no 601 sent and nothing
    // in the log. `None` takes the next free id, and that counter never moves
    // backwards, so a stale client's 602 can never be answered by a different
    // group than the one it asked about.
    //
    // The create and the rest of the record are one lock acquisition: a group
    // published with `add_group`'s default access — everyone reads, class 0
    // posts, **this port's choice and not the vendor's** (§7.6: a stock group
    // is `ffffffff` in both masks) — and narrowed a moment later is a window in
    // which the wrong people can read it. `set_group` is what applies the two
    // masks and the archive size the dialog actually sent, clamping the
    // archive to
    // `ARCHIVE_MAX_KB` and clearing `+0x30`, both of which are what a real
    // server was measured doing (§7.6).
    let created = sess.state.board_mut(|b| {
        let gid = b.add_group(spec.name.clone(), spec.description.clone(), None)?;
        b.set_group(gid, &spec);
        Some(gid)
    });
    let Some(gid) = created else {
        // Past `state::MAX_NEWSGROUPS`. §7.10 has no code for "too many", and
        // `1/20` is the least informative true thing to say — the same choice
        // the over-large 401 makes a few handlers up.
        sess.state.say(format!(
            "{} asked for a newsgroup past the {} this server holds; answering 1/20",
            log_safe(&sess.login, 32),
            crate::state::MAX_NEWSGROUPS,
        ));
        return r.denied();
    };

    // The answer, and the whole of what this request puts on the wire. The
    // comment that stood here argued the opposite from §8.1's reply rule and
    // ended "if a capture turns up for 600, this is the handler to change" —
    // one has, and this is the change. The creator's own window learns the new
    // group the way every other window does: by asking.
    r.ack()?;

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a newsgroup was created: {e}"));
    }
    sess.state.say(format!(
        "{} created newsgroup {} ({})",
        log_safe(&sess.display_name(), 32),
        gid,
        log_safe(&spec.name, 40)
    ));
    Ok(())
}

/// 601 Delete Newsgroup (§7.6) → a type-1 `0/0`, **and nothing else**.
///
/// The payload is a bare `u32be` **group id** — the id a 606 record carries at
/// `+0x08`, which is not its position in the list and is never reused (§7.2).
///
/// `CONFIRMED` — **a vendor server pushes nothing here.** The capture behind
/// the banner above [`news_audience`] dumped a stock `KDXServer.lexe` and this
/// server side by side: 604 and 601 are answered with a type-1 `0/0` and that
/// is the whole of what goes on the wire, on the requester's link and on every
/// other. The 606 refresh this handler used to push to [`Audience::All`] was
/// modelled on §7.6's response column, which was filled in from `impl/nc_*.py`
/// — a reader that takes replies in order and ignores the tag, so it recorded
/// *that* a 606 arrived and never what framed it or what else came with it.
/// It is gone.
///
/// The cost of it having been there is worth writing down, because it is not
/// obviously a cost at all: an unasked 606 is a **correct** newsgroup list,
/// and a client that redraws from it is not wrong afterwards. It was removed
/// because it is not what the vendor sends, and a server that volunteers
/// frames the original does not is a server whose behaviour no capture can be
/// checked against.
fn on_601_delete_newsgroup(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered, though it no longer fans anything out: a 601 takes the board
    // lock, drops a group and every post in it, and marks the store dirty for
    // the janitor to write. The bucket is spent before the privilege gate on
    // purpose — an account without the bit costs a `1/20` per token and no
    // more (§6.7).
    if !sess.spend(r)? {
        return Ok(());
    }

    // The gate 600 is behind, for the reason written out in full there: the bit
    // that really governs *Can Create/Modify Newsgroups* is one of §7.5's
    // thirteen unmapped editor rows, byte 9 `0x40` is the one a real server was
    // seen to require for the account-class list that both newsgroup dialogs
    // open with, and it is set in stock Administrator (`0xe0`) and clear in
    // stock User and Guest. Creating, editing and deleting a group are one
    // right in the vendor's own manual — *"Administrators can create or edit
    // newsgroups on their server"* — so they are one gate here, and when the
    // real bit is mapped there are three lines to change instead of one.
    //
    // **Not** `DELETE_NEWS` (byte 9 `0x80`): the editor's row for that one is
    // *Can Delete News Messages*, and messages are what 612 deletes. An account
    // trusted to delete a post is not thereby trusted to delete the group it is
    // in, with every other post in it.
    if !sess.may(privileges::bit::UNNAMED_9_40) {
        return r.denied();
    }

    let Some(gid) = messages::be32(body, 0) else {
        return r.malformed();
    };

    // Distinguishable from the refusal above — and reachable only by an account
    // that already holds the bit, because the gate is tested first. So `3/104`
    // never tells a stranger which ids exist, and telling a holder costs
    // nothing anyway: 605 hands the whole list to anyone who asks.
    let existed = sess.state.board_mut(|b| b.delete_group(gid));
    if !existed {
        return r.no_such_group();
    }

    // The answer, and the whole of what this request puts on the wire.
    r.ack()?;

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a newsgroup was deleted: {e}"));
    }
    sess.state.say(format!(
        "{} deleted newsgroup {}",
        log_safe(&sess.display_name(), 32),
        gid
    ));
    Ok(())
}

/// 602 Get Newsgroup (§7.6) → 603, the **0x40-byte** newsgroup record.
fn on_602_get_newsgroup(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    let Some(gid) = messages::be32(body, 0) else {
        return r.malformed();
    };
    let class_id = sess.class_id();
    // Not readable and not there answer alike: 607 leaking a group's absence
    // differently from its inaccessibility is an enumeration oracle.
    let info = sess.state.board(|b| {
        if b.may_read(gid, class_id) {
            b.group(gid).map(|g| g.info())
        } else {
            None
        }
    });
    let Some(info) = info else {
        return r.denied();
    };
    // **Not the 606 list record.** `impl/kdxsrv/records.py:newsgroup_info`
    // builds the 606 shape here — a 0x18 header with the id at `+0x08` — and
    // its strings land exactly on top of the read mask. §7.6 is `CONFIRMED`
    // that 603 is this record: id at `+0x00`, the two `u32be` masks at `+0x18`
    // and `+0x1c`, the archive size at `+0x32`, the two lengths at `+0x3c`/`+0x3d`
    // and the strings at `+0x40`. A Rust client tested only against the Python
    // will look broken here; that is the Python's fault (§5.1).
    r.reply(news::op::NEWSGROUP_INFO, &news::build_newsgroup_info(&info))
}

/// 604 Set Newsgroup (§7.6) — the vendor client's *Edit Newsgroup* → a type-1
/// `0/0`, **and nothing else**.
///
/// # The bug this handler is
///
/// 604 was in **no dispatch table**, in either implementation, so every save
/// the vendor client attempted fell through to `_ => r.denied()` and came back
/// `1/20` *Access Denied* — to the server's owner, on a group he had just
/// created himself. Worth a sentence because of how the symptom read: an
/// unimplemented opcode that answers with a permission code is
/// indistinguishable from a permission bug, and the news ACLs had just been
/// rewritten (§7.6), so there was a plausible culprit standing next to it. The
/// same fallback still answers `1/20` for everything else it catches; the file
/// that decides what a *missing* thing is answered with is one seam over, at
/// [`Responder::no_such_group`].
///
/// # The record
///
/// The payload is the same 0x40-byte record 600 sends and 603 returns, with the
/// group id filled in at `+0x00` where a create carries 0: read mask `u32be` at
/// `+0x18`, post mask `u32be` at `+0x1c`, archive size `u16be` at `+0x32` (not
/// a `u32be` at `+0x30`), the two `u8` lengths at `+0x3c`/`+0x3d`, name and
/// description from `+0x40`. `Board::set_group` applies all of it, clamps the
/// archive to `ARCHIVE_MAX_KB` and clears `+0x30`, which is what a real server
/// was measured doing (§7.6).
///
/// `CONFIRMED` — **the answer is a type-1 `0/0`.** A vendor server acks a 604
/// with one carrying the opcode `0x25c` at `+0x04`, and the record it then
/// stores for the dialog's *read {0,1,2}, post {1}* is `e0000000` / `40000000`
/// — the two `u32be` masks with bit 31 = class 0, which is one more independent
/// confirmation that they are two adjacent words at `+0x18`/`+0x1c` and not one
/// 8-byte bitmap. That is what this sends, and `Responder::ack` puts exactly
/// those eight bytes on the wire: `0000 0000 0000 025c`.
///
/// `CONFIRMED` — **and nothing follows it.** This handler used to push a 606
/// to [`Audience::All`] behind the ack, reasoning that a rename has to reach
/// the other administrator's open news window somehow and 606 is the only
/// shape that carries one. The reasoning is fine and the vendor does not do
/// it: the side-by-side capture behind the banner above [`news_audience`]
/// shows a stock server answering a 604 with the type-1 and going quiet, on
/// the editor's link and on every other. So the other administrator's window
/// does **not** learn about the rename, and the vendor's own answer to that is
/// evidently that he presses refresh — his client sends 605 and gets a 606.
/// Guessing otherwise put a frame on the wire that no capture could justify,
/// which is the thing this port most needs not to do.
fn on_604_set_newsgroup(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered, though it no longer fans anything out: a 604 takes the board
    // lock, rewrites a whole 0x40-byte record and marks the store dirty. Same
    // bucket and same reasoning as 601's (§6.7).
    if !sess.spend(r)? {
        return Ok(());
    }
    // One right with 600 and 601 — see [`on_601_delete_newsgroup`] for why this
    // bit and not another, and for what to change when the real one is mapped.
    if !sess.may(privileges::bit::UNNAMED_9_40) {
        return r.denied();
    }

    // `None` below 0x40 bytes, or if the two declared string lengths overrun —
    // both of which arrive from a socket.
    let Some(spec) = news::parse_newsgroup_info(body) else {
        return r.malformed();
    };

    // **The record's own id decides which group is edited**, unlike 600, where
    // it is ignored: that is the entire difference between the two requests.
    // A 604 carrying 0 — a create's sentinel, or a dialog that never loaded —
    // therefore lands on "no such group" all by itself, because `Board` hands
    // out ids from 1. It must never mean "create": a stale dialog would then
    // silently make a second group instead of failing where a user can see it.
    let gid = spec.group_id;

    // One lock acquisition, and the whole 0x40 record with it. An empty name
    // leaves the old one in place (`Board::set_group`), since a rename with no
    // name is not a rename.
    if !sess.state.board_mut(|b| b.set_group(gid, &spec)) {
        return r.no_such_group();
    }

    // The answer, and the whole of what this request puts on the wire.
    r.ack()?;

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a newsgroup was edited: {e}"));
    }
    sess.state.say(format!(
        "{} edited newsgroup {} ({}), read {:08x} post {:08x}",
        log_safe(&sess.display_name(), 32),
        gid,
        log_safe(&spec.name, 40),
        spec.read_mask,
        spec.post_mask
    ));
    Ok(())
}

/// 605 Get Newsgroup List (§7.2) → 606.
fn on_605_get_newsgroup_list(
    sess: &mut Session,
    _body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // The request's payload is empty and is not read. The list itself is not
    // filtered by the read masks: 606 is what the client draws its news window
    // from, and a group whose posts a class may not read is still a group it
    // can see — 607 is where the refusal happens.
    r.reply(
        news::op::NEWSGROUP_LIST,
        &sess.state.newsgroup_list_payload(),
    )
}

/// 607 Get News Messages (§7.2) → 608, or `1/20` for a group this class may
/// not read or that is not there.
///
/// The 608 is a 0x10-byte header and then one record per post, and **every one
/// of those records names the group at `+0x08`** — the same value the header
/// opens with. §7.2's table calls that word a constant 1 and this server wrote
/// one there until `captures/rust5/probe608.txt`: a stock server's 608 for its
/// group 2 reads `00 00 00 02` in the header and in all five records. The
/// constant survived because every capture behind it came from group 1, where
/// a 1 and the group id are the same four bytes. It is the same defect that
/// made the 610 unreadable ([`on_609_get_news_message`]) and it was harmless
/// here only because a 608 is read as a list whose group the header has
/// already given: the record's copy is redundant in a 608 and load-bearing in
/// a 610, so one wrong builder broke exactly one of the two.
///
/// **The vendor answers differently, and this is deliberate.** Measured on a
/// stock `KDXServer.lexe` with an ordinary account and a group whose read mask
/// excluded it: the 607 came back as an **empty 608** — `00000002 00000001
/// 00000000 00000000`, the group's own id and a count of 0 — for a group that
/// held a message and that the account could not read; a 607 naming a group
/// that does not exist at all came back `1/12` (`0001 000c 0000 025f`). So the
/// vendor *does* distinguish "not for you" from "not there", and by two
/// different shapes rather than two codes.
///
/// This handler answers `1/20` to both, which is §6.6's rule everywhere else
/// in this file: a refusal that differs by whether the thing exists is an
/// enumeration oracle, and a news board is exactly the kind of thing an
/// operator hides from a class. Copying the vendor here would mean copying the
/// oracle. It is written down rather than silently diverged: a capture of this
/// server will not match a capture of the vendor's on this line, and `1/12`'s
/// meaning is not in §7.10's table at all — that code, and the sixteen extra
/// zero bytes the vendor's type-1 errors carry that its `0/0` acks do not, are
/// for whoever owns §7.10 and `messages::build_error`.
fn on_607_get_news_messages(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    let Some(gid) = messages::be32(body, 0) else {
        return r.malformed();
    };
    let class_id = sess.class_id();
    let payload = sess.state.board(|b| {
        if b.may_read(gid, class_id) {
            b.news_messages_payload(gid)
        } else {
            None
        }
    });
    match payload {
        Some(p) => r.reply(news::op::NEWS_MESSAGES, &p),
        None => r.denied(),
    }
}

/// 609 Get News Message (§7.6) → **the bare 610 record**, reply-framed.
///
/// `CONFIRMED` — **the client answers a 613 with a 609, and this is the frame
/// that draws the post.** That is the piece nobody had: a 613 push carries a
/// group id, a message id and a count, and no text at all, so it cannot fill a
/// News window by itself. The vendor 1.620 client's own traffic, tapped
/// against both servers in one run (`captures/rust5/tapA-full.txt`):
///
/// ```text
/// S->C  613 News Message Posted   len=12   <group, message, count>
/// C->S  609 Get News Message      len=8    <group, message>
/// S->C  610 News Message                   the post
/// ```
///
/// So the 613 that was recovered and fixed first (the banner above
/// [`news_audience`]) is only the prompt. Everything the user sees comes back
/// through here, and until `captures/rust5/probe610.txt` what came back was
/// unreadable: 92 bytes where a stock server sends 76, because
/// [`crate::state::Board::news_message_payload`] built a **one-record 608** —
/// the record behind a 0x10 header — and wrote a constant 1 at record `+0x08`
/// where the group id belongs. That doc carries the byte table and the proxy
/// run that proves both halves are needed; §7.6 has no 610 table at all and
/// wants one.
///
/// `CONFIRMED` — **the 610 is a reply and not a push**: counter 1, the 609's
/// own reference. Both servers in the tap send it that way and both clients
/// accept it, so this is the ordinary §8.1 rule and not [`on_112_get_server_greeting`]'s
/// exception. `Responder::reply` is therefore right and no `answered_by_push`
/// belongs here.
///
/// A 609 for a group this class may not read, or for a message that is not
/// there, is `1/20` — §6.6's rule, and the same answer
/// [`on_607_get_news_messages`] gives, so a stranger cannot tell "deleted"
/// from "hidden" from "never existed" by the code that comes back. What the
/// vendor answers is a separate shape (§7.10 records `1/12` for a 609 naming a
/// group that does not exist) and copying it would copy an enumeration oracle;
/// the divergence is deliberate and is argued at [`on_607_get_news_messages`].
///
/// `OPEN` — whether a client that is *refused* a 610 after taking a 613 for
/// the same post leaves a blank row in its window. It cannot arise on a stock
/// server, because [`news_audience`] filters the 613 by the same `may_read`
/// this handler gates on, and no run has produced the case.
fn on_609_get_news_message(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // The message id is **1-based within the group** and never reused after a
    // delete, so it is not an index into the message list.
    let (Some(gid), Some(mid)) = (messages::be32(body, 0), messages::be32(body, 4)) else {
        return r.malformed();
    };
    let class_id = sess.class_id();
    let payload = sess.state.board(|b| {
        if b.may_read(gid, class_id) {
            b.news_message_payload(gid, mid)
        } else {
            None
        }
    });
    match payload {
        Some(p) => r.reply(news::op::NEWS_MESSAGE, &p),
        None => r.denied(),
    }
}

/// 611 Post News Message (§7.2) → a twelve-byte **613 pushed** to the poster
/// and to every other client that may read the group, and **nothing else**.
///
/// The 613 is the whole of what this server *sends*, and it is not the whole
/// of what the client needs: its `+0x08` is the group's new message count and
/// its `+0x04` is the id to fetch — and the client fetches it, with a 609,
/// three milliseconds later. So a correct 613 is necessary and not sufficient,
/// and [`on_609_get_news_message`] is the other half. The recovered shape,
/// what the reply-framed four-byte 613 plus a 606 refresh that used to be here
/// cost on screen, and the 613 → 609 → 610 loop are written out at the banner
/// above [`news_audience`].
///
/// `CONFIRMED` — **there is no ack.** This handler used to send the type-1
/// `0/0` *and* the push. §7.6 says of the 613 in as many words that "that push
/// is the whole of what it gets back", and a stock `KDXServer.lexe` driven
/// twice for this change put exactly one frame on the poster's link per 611 —
/// the 613, counter 0, the server's own reference — with no type-1 anywhere
/// near it. The ack is dropped for [`on_112_get_server_greeting`]'s reasons,
/// which apply here word for word: `pump`'s rule is never to send `0/0` on top
/// of a frame of the request's own, the push *is* that frame, and a client
/// that waited on the reference would already hang against the vendor.
///
/// `CONFIRMED` — **a post the group's mask refuses is answered `1/20`, and no
/// 613 is sent.** §7.2 has said since the beginning that a well-formed 611 is
/// "acknowledged with 613 and silently discarded" when the class is out of the
/// post bitmap, and this handler faithfully sent a 613 with message id 0. It
/// is wrong. Measured: the group's post mask set to `80000000` with a 604 and
/// read back with a 602, an ordinary account — the stock User bitmap, so *Can
/// Post News* is set and only the group's mask can refuse it — sends a 611 and
/// gets back a reply-framed type-1, counter 1, `0001 0014 0000 0263` and
/// sixteen trailing zero bytes: major 1, minor 20, opcode 611. A 607
/// afterwards shows the group's count unmoved. Nothing is pushed, to anybody.
///
/// Where §7.2's claim came from is not established, and the difference that
/// matters is which refusal was being tested: the run above refuses on the
/// *group's* mask, and an account whose own *Can Post News* bit is clear was
/// not tried. The vendor's 24-byte type-1 is also worth a note for whoever
/// owns §7.10 — `messages::build_error` produces the first eight of those
/// bytes, and a stock server's `0/0` acks in the same runs are eight bytes
/// exactly, so the sixteen extra bytes are something an *error* carries and an
/// ack does not.
fn on_611_post_news_message(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // A 611 reaches every connected client that may read the group, and
    // writes the store on the way. Twelve bytes each rather than the whole
    // newsgroup list it used to push, so it is no longer the largest amplifier
    // in the dispatch table — but it is still one frame per reader (§6.7).
    if !sess.spend(r)? {
        return Ok(());
    }

    // The body length at `+0x0c` is a **16-bit** field: a `u8` read at `+0x0d`
    // truncates any post over 255 bytes. `parse_post_news` reads it wide and
    // refuses a record whose strings overrun the payload.
    let Some(req) = news::parse_post_news(body) else {
        return r.malformed();
    };
    // The caps in `news::build_post_news` are the *client's*, and a peer is
    // not obliged to have applied them. `Board::post` truncates as well; this
    // refuses instead, because a silently shortened post is worse than a
    // refused one when the client can see both (§7.2, handler `0x0805d758`).
    if req.title.len() > news::TITLE_MAX || req.body.len() > news::BODY_MAX {
        return r.malformed();
    }

    let gid = req.group_id;
    let exists = sess.state.board(|b| b.group(gid).is_some());
    if !exists {
        return r.denied();
    }

    // A post the group's mask refuses is answered `1/20` and nothing is
    // stored — measured against a stock server, see this handler's doc. The
    // account's own *Can Post News* bit (§7.5, byte 8 `0x01`) is folded into
    // the same outcome: an account the server would not let post anywhere is
    // refused the same way as one this group will not take, which is the rule
    // §6.6 asks for everywhere else — two refusals that a client could tell
    // apart are two facts a client did not have to be given. That the vendor
    // answers *that* case identically is a `GUESS` by analogy and nothing
    // more; the run behind the doc refuses on the group's mask alone.
    // `impl/kdxsrv` has no post ACL at all — its `Board` carries no masks — so
    // this is a gap the Rust closes (§4.15).
    let class_id = sess.class_id();
    let permitted =
        sess.may(privileges::bit::POST_NEWS) && sess.state.board(|b| b.may_post(gid, class_id));
    if !permitted {
        // The `1/20` the vendor sends, and nothing pushed to anybody: no
        // window changed, and telling a room that somebody was refused is a
        // thing a server should not volunteer.
        //
        // What stood here until the probe ran was an ack followed by a 613
        // carrying message id 0 and the unmoved count — §7.2's "acknowledged
        // with 613 and silently discarded", taken at its word and given twelve
        // honest bytes. It put two frames on the wire that a stock server does
        // not send, and it told a refused client the same thing it tells a
        // successful one, which is the *worst* reading of §7.2's claim that
        // nothing distinguishes the two.
        return r.denied();
    }

    // §6.5 of the porting notes: the poster's display name and login are taken
    // from the session, never from the payload — 611 carries neither, and a
    // field a client controls that names *who posted* is an impersonation.
    let post = Post {
        // Overwritten by `Board::post`, which owns the group's counter: an id
        // is never `messages.len() + 1` and is never reused after a delete.
        id: 0,
        group_id: gid,
        timestamp: messages::kdx_now(),
        from: sess.display_name(),
        login: sess.login.clone(),
        title: req.title.clone(),
        body: req.body,
    };
    // The store and the two numbers the 613 carries, under **one** lock. The
    // count is read after `Board::post` has run `trim`, so it is the count the
    // group really has and not "the count before, plus one": a group at its
    // archive limit drops its oldest post to make room for this one, and the
    // client is being told what to display.
    let stored = sess.state.board_mut(|b| {
        let mid = b.post(gid, post)?;
        Some((mid, wire_count(b.group(gid).map_or(0, |g| g.messages.len()))))
    });
    let Some((mid, count)) = stored else {
        // Deleted between the check and the write.
        return r.denied();
    };

    // The 613 is the answer and the only frame: its own reference, counter 0,
    // even though a request caused it. The poster is in the audience
    // unconditionally, so this write reaches *this* connection too — that is
    // what makes it an answer rather than a notification about somebody else.
    let told = push_news_change(
        sess,
        gid,
        news::op::NEWS_MESSAGE_POSTED,
        &news::build_news_posted(gid, mid, count),
    );
    if told > 0 {
        // Tell `pump` the request has been answered, without writing anything
        // more (§7.10's `0/0` is not sent on top of a frame of the request's
        // own). `answered_by_push` cannot write, so the claim is only ever
        // made on the line after the write that justifies it.
        r.answered_by_push();
    }
    // `told == 0` deliberately leaves the flag alone: the poster is always in
    // the audience, so the only way to get here is a write to this very socket
    // having failed, and `pump`'s `0/0` fallback then fails the same way and
    // ends the session. What must not happen is a client left waiting on a
    // request that produced no frame at all.

    if let Err(e) = sess.state.autosave() {
        sess.state.say(format!("autosave failed after a post: {e}"));
    }
    sess.state.say(format!(
        "{} posted {} to group {} as message {}; 613 to {} client(s)",
        log_safe(&sess.display_name(), 32),
        log_safe(&req.title, 40),
        gid,
        mid,
        told
    ));
    Ok(())
}

/// What a 612 did, and why it did not.
///
/// Four outcomes rather than a `bool`, because the point of the handler is that
/// *not allowed*, *no such group* and *no such message* are three different
/// answers. `impl/kdxsrv` collapses all three into `1/20`, which tells an
/// operator whose group was deleted in another window that he has a permissions
/// problem he does not have.
enum Deletion {
    /// The group's message count **after** the delete — the 614's `+0x08`.
    /// Carried out of the closure rather than read again afterwards, because
    /// reading it again is a second lock acquisition and another thread's 611
    /// fits between the two.
    Done(u32),
    NoGroup,
    NoMessage,
    NotAllowed,
}

/// 612 Delete News Message (§7.6) → a twelve-byte **614 pushed** to the
/// deleter and to every other client that may read the group, so the counts
/// drop in every open news window. On success that push is the whole answer;
/// the three ways to fail are three different type-1s.
///
/// `+0x00 u32be` group id, `+0x04 u32be` message id — the 1-based id a 608
/// record carries at `+0x0c`, never an index into the list, and never reused
/// after a delete (§7.2). 614 echoes both ids back.
///
/// # Two ways to be allowed, and the second one is the vendor's
///
/// The privilege is *Can Delete News Messages* (§7.5, byte 9 `0x80`), and the
/// 1.520 manual documents an exception to it in as many words — the same source
/// §7.8's folder-access items come from:
///
/// > If you post a news message, and then immediately realize that you made a
/// > mistake, you can delete your own message, even if you do not have the
/// > "Can Delete News Messages" access privilege. This only works if your
/// > message is still the most recent message in the newsgroup, and you are not
/// > logged in as guest. The most recent message is considered to be your own
/// > if the login stored with the message is the same as your own.
///
/// All four conditions are implemented, and each one matters on its own:
///
/// * **your own**, by the login stored with the post and not by the display
///   name — 611 takes both from the session for exactly this reason (§6.5 of
///   the porting notes), and a name is settable with a 100 by anybody.
///   Compared with [`same_login`], because §4.3 is `CONFIRMED` that the
///   vendor's login comparison is case-insensitive.
/// * **still the most recent**, by position in the group and not by id: after
///   the newest post is deleted the one before it becomes the most recent, and
///   ids do not come back, so "the highest id" and "the last record" are the
///   same thing only until somebody deletes something.
/// * **not guest**, or a shared account is a delete button on the newest post
///   in every group for everyone who knows the password.
/// * and it is a **delete**, so the failure to test any of them is silent: the
///   post is simply gone.
///
/// `GUESS` — **how "logged in as guest" is decided.** This tests the account's
/// class against the stock Guest class id (2), which is what `state.rs` already
/// uses to exempt guests from the per-account connection cap. An operator who
/// renumbered or renamed his classes would disagree with the vendor here, and
/// nobody has watched a vendor server refuse this case. What would settle it:
/// on a vendor server, post as an account in the Guest class and try to delete
/// that post; then repeat with an account *named* `guest` sitting in an
/// ordinary class. The two runs disagree exactly if the vendor tests the name.
///
/// `CONFIRMED` — **the framing and the payload of 614.** It is a push, its own
/// reference and counter 0, twelve bytes with the group at `+0x00`, the
/// deleted message's id at `+0x04` and the group's remaining count at `+0x08`
/// — the same shape 613 has, recovered the same way (the banner above
/// [`news_audience`]). It used to be an eight-byte **reply** with a 606
/// refresh behind it, which is what left a vendor client's News window showing
/// a message it had already deleted.
///
/// `CONFIRMED` — **and there is no ack in front of it.** A stock server
/// deleting the last message of its `General News` put one frame on each of
/// two links and no more: `00000001 00000001 00000000` — group 1, message 1,
/// nothing left — counter 0, its own reference, on the deleter's link and on
/// an idle observer's alike. 611 lost its ack in the same change and for the
/// same reason ([`on_611_post_news_message`]).
///
/// **A 614 needs no 610 behind it, and that is why this one worked while 611
/// did not.** Removing a row needs an id and a count, and both are in the
/// twelve bytes; drawing a row needs text, which is not, so a client answers a
/// 613 with a 609 and never answers a 614 with anything
/// (`captures/rust5/tapA-full.txt` — the tap shows a 609 after every 613 and
/// none after a 614). For a whole round this file read "delete updates the
/// window, so the notification shape is right" as evidence about *both*
/// pushes. It was evidence about the one that does not depend on the reply
/// path. See the banner above [`news_audience`].
///
/// **The failures are this port's, not the vendor's.** A stock server sends
/// *nothing at all* for a 612 naming a group it does not have — no 614, no
/// type-1, measured in the same run — and this handler answers `3/104`
/// instead. That divergence is deliberate and is the whole reason [`Deletion`]
/// exists: silence tells an operator whose group was deleted in another window
/// exactly as much as `impl/kdxsrv`'s blanket `1/20` does, which is nothing.
/// It is written down here because a capture of this server will differ from a
/// capture of the vendor's on that line, and a difference nobody wrote down is
/// a bug in waiting.
fn on_612_delete_news_message(
    sess: &mut Session,
    body: &[u8],
    r: &mut Responder<'_>,
) -> Result<(), SessionError> {
    // Metered: a 614 to every connected reader of the group, like 611's 613
    // (§6.7).
    if !sess.spend(r)? {
        return Ok(());
    }

    let (Some(gid), Some(mid)) = (messages::be32(body, 0), messages::be32(body, 4)) else {
        return r.malformed();
    };

    // Read out of the roster **before** the board lock is taken. The closures
    // handed to `board_mut` run under that lock and `State` is not reentrant,
    // so a `sess.may()` from inside one deadlocks the server (this module's
    // header, "Locking").
    let operator = sess.may(privileges::bit::DELETE_NEWS);
    let is_guest = sess.class_id() == privileges::GUEST_CLASS;
    let login = sess.login.clone();

    // One lock, one decision. Split across two acquisitions, the group could be
    // deleted by a 601 on another thread in between and the answer would name
    // the wrong missing thing.
    let outcome = sess.state.board_mut(|b| {
        let Some(g) = b.group(gid) else {
            // A stranger is told the same `1/20` whatever the id was: 612 is
            // not an enumeration oracle for accounts that cannot use it, which
            // is the rule 607 and 609 already follow. A holder of the bit may
            // know, and 605 would have told him anyway.
            return if operator {
                Deletion::NoGroup
            } else {
                Deletion::NotAllowed
            };
        };
        if !operator {
            let own_latest = g.messages.last().is_some_and(|p| {
                p.id == mid && same_login(p.login.as_bytes(), login.as_bytes())
            });
            if is_guest || !own_latest {
                return Deletion::NotAllowed;
            }
        }
        if b.delete_message(gid, mid) {
            Deletion::Done(wire_count(b.group(gid).map_or(0, |g| g.messages.len())))
        } else {
            // Unreachable without the bit: the only way past the test above is
            // a message that was just found.
            Deletion::NoMessage
        }
    });

    let count = match outcome {
        Deletion::NotAllowed => return r.denied(),
        Deletion::NoGroup => return r.no_such_group(),
        Deletion::NoMessage => return r.no_such_message(),
        Deletion::Done(count) => count,
    };

    // The 614 is the answer, exactly as 611's 613 is: no type-1 in front of
    // it, the deleter reached through the audience like everybody else, and
    // the flag claimed only if something was actually written.
    let told = push_news_change(
        sess,
        gid,
        news::op::NEWS_MESSAGE_DELETED,
        &news::build_news_deleted(gid, mid, count),
    );
    if told > 0 {
        r.answered_by_push();
    }

    if let Err(e) = sess.state.autosave() {
        sess.state
            .say(format!("autosave failed after a post was deleted: {e}"));
    }
    // The recipient count is logged for 611's reason and one more: the 614's
    // audience is the group's read mask, so an operator who has narrowed a
    // group can see from the log that the push went where he expects. It is
    // also the only place the mask filter is visible at run time.
    sess.state.say(format!(
        "{} deleted message {} from group {}{}; 614 to {} client(s)",
        log_safe(&sess.display_name(), 32),
        mid,
        gid,
        if operator { "" } else { " (own latest post)" },
        told
    ));
    Ok(())
}

// ===========================================================================
// free functions
// ===========================================================================

/// 16 bytes of the account's master key plus 16 fresh random bytes (§7.4).
///
/// The account key is not handed out; the first half of it is. That is what
/// lets a transfer connection be authenticated without a second password.
///
/// **The 16 random bytes are a credential**, not a nonce: they authenticate a
/// second connection that can read and write the share. `conn::random_u32` is
/// explicitly *not* cryptographic — its doc says so, and `RandomState::new`
/// increments a per-thread counter by 1 per call, so successive draws are
/// *related*. That is fine for a handshake nonce, where §4.1a establishes that
/// nobody checks it; it is not fine here. [`crate::accept::OsRandom`] reads
/// `/dev/urandom` through `std::fs` (no crate) and reports when it could not,
/// and a failure is a reason to refuse the login rather than to fall back to a
/// weak key — hence the `Option`.
///
/// `state.rs` used to export a `transfer_key` that built the same 32 bytes
/// from `conn::random_u32`. It was deleted for that reason, and the comment
/// standing where it was says why it must not come back. This is the only
/// minter.
fn mint_transfer_key(master: &[u8; 32], rng: &mut OsRandom) -> Option<[u8; 32]> {
    let mut key = [0u8; 32];
    key[..16].copy_from_slice(&master[..16]);
    for chunk in key[16..].chunks_mut(4) {
        let word = rng.next_u32().to_be_bytes();
        // `chunks_mut(4)` over 16 bytes yields four whole chunks; the `min`
        // costs nothing and keeps the copy in bounds if that ever changes.
        let n = chunk.len().min(4);
        chunk[..n].copy_from_slice(&word[..n]);
    }
    // Set by the refill that filled the buffer these words came from. A
    // degraded draw is a hash of the clock, which is guessable, so the login
    // is refused instead.
    if rng.degraded() {
        return None;
    }
    Some(key)
}

/// 208 from a 207: the request's payload with the ids overwritten (§6.5).
///
/// **Not** `parse_chat_text` then `build_chat_text_push`. That round trip is
/// lossy: `messages::text` falls back to one byte per code point for
/// non-UTF-8 input and `wire` re-encodes as UTF-8, so a Latin-1 `0xE9` in a
/// chat line comes back out as `C3 A9`. §7.7 says a private message's payload
/// is forwarded **verbatim** with the leading id overwritten; the same
/// treatment for 208 is byte-faithful and cheaper.
///
/// `+0x08` (flags — `??` in §6.5, zero in every capture) is forwarded as sent,
/// for the same reason: the vendor forwards what it was given, and inventing a
/// scrub of an unidentified field is a deviation nobody has measured. The
/// caller has already refused anything shorter than twelve bytes.
fn forward_chat_text(request: &[u8], chat_id: u32, sender_id: u32) -> Vec<u8> {
    let mut out = request.to_vec();
    // Guarded rather than indexed: the length check is the caller's, and this
    // must still be correct if a future caller forgets it.
    if out.len() >= 8 {
        out[0..4].copy_from_slice(&chat_id.to_be_bytes());
        out[4..8].copy_from_slice(&sender_id.to_be_bytes());
    }
    out
}

/// 301 from a 300 (§7.7): the payload verbatim, with `+0x00` replaced by the
/// **sender's** id and the tail capped at [`messages::PM_MAX`].
///
/// `None` below `0x11` bytes, which is the vendor's own minimum (§7.7).
///
/// The cap is applied on the way out and it cuts **bytes**, so it can split a
/// multi-byte character — as the vendor's does, because the protocol's length
/// fields count bytes (§2). Nothing downstream decodes it, so the split is
/// carried through rather than papered over.
///
/// `impl/kdxsrv`'s `on_300` decodes with `text()` and rebuilds with `wire()`,
/// which changes the bytes for any non-UTF-8 message (§5.4).
fn forward_private_message(request: &[u8], from_id: u32) -> Option<Vec<u8>> {
    if request.len() < 0x11 {
        return None;
    }
    let end = request.len().min(0x10 + messages::PM_MAX);
    let mut out = request.get(..end)?.to_vec();
    out[0..4].copy_from_slice(&from_id.to_be_bytes());
    Some(out)
}

/// Render text that is about to reach the audit log (§7.10) or another
/// operator's screen.
///
/// A login arrives from the handshake as up to 31 bytes decoded with `text()`,
/// which never fails and can carry C0 control characters; a chat line and a
/// news title arrive from a socket entirely. Neither is ever used *as* a format
/// string, and neither reaches a log with its controls intact: a `\r` rewrites
/// the line a reader has already seen, and an escape sequence in a terminal is
/// a good deal worse than that (§6.7).
///
/// The cut is on characters rather than bytes because nothing downstream reads
/// this as a protocol field.
fn log_safe(s: &str, limit: usize) -> String {
    s.chars()
        .take(limit)
        .map(|c| if c.is_control() { '.' } else { c })
        .collect()
}

// ===========================================================================
// tests
// ===========================================================================
//
// The two behaviours a server gets wrong invisibly are the ones tested first,
// and they are tested by reading the bytes off a socket rather than by asking
// our own client whether it was happy — our client reads replies in order and
// ignores the tag, which is exactly how the rule stayed hidden while two
// clean-room peers agreed with each other.
//
//   1. Every reply carries the request's `field0` and counter 1.
//   2. Every push carries `++seq` and counter 0 — **including** the 208
//      echoed back to the sender while that sender's own 207 is being handled.
//      That is the case `impl/kdxsrv`'s `own=True` flag exists for.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ServerConfig, PUBLIC_CHAT};
    use kdx_proto::keysched::expand;
    use kdx_proto::ExpandedKey;
    use std::collections::BTreeSet;
    use std::net::{TcpListener, TcpStream};

    /// The reference §8.1 names: a real server answers a 400 whose `field0` is
    /// this with a 401 carrying it back.
    const REF: u32 = 0x3095_1825;
    const MASTER: [u8; 32] = [0x5a; 32];

    fn key() -> ExpandedKey {
        expand(&MASTER)
    }

    /// A connected pair: `(what the client reads, what the server writes)`.
    fn pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = l.local_addr().expect("local addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = l.accept().expect("accept");
        (client, server)
    }

    /// How long a test waits for a frame the server has already written.
    ///
    /// Every frame in this module's tests is written by `dispatch` before
    /// anything reads — `Handle::reply` and `Handle::push` both write to the
    /// socket on the calling thread — so a legitimate read finds its bytes in
    /// the kernel buffer and returns at once. The timeout is paid only by
    /// `quiet`, which is asserting that nothing was written at all.
    ///
    /// **Without it the suite hangs rather than fails.** The 604 and 601 tests
    /// used to read a 606 refresh after the ack; when those pushes were
    /// removed, because a vendor server sends nothing there (the banner above
    /// `news_audience`), the blocking `read_frame` had nothing to return and
    /// never came back. A stale expectation has to fail in half a second and
    /// name itself, not wedge `cargo test` with no output at all.
    const TEST_READ_TIMEOUT: Duration = Duration::from_millis(500);

    /// A reader over the client end of a pair.
    fn reader(client: TcpStream) -> Conn {
        let mut c = Conn::from_parts(client, key(), MASTER, 0);
        c.set_max_payload(MAX_CONTROL_PAYLOAD);
        c.set_read_timeout(Some(TEST_READ_TIMEOUT))
            .expect("a loopback socket takes a read timeout");
        c
    }

    /// Assert that the server wrote **nothing more** on this link.
    ///
    /// The rest of this module's assertions say what a handler sends; this is
    /// the one that says what it does not, and after the news notifications
    /// were recovered that is half of the specification: 604 and 601 answer
    /// with a type-1 and go silent, and a 613 must not reach a client that may
    /// not read the group. A read that times out is the pass. `WouldBlock` on
    /// Unix, `TimedOut` on Windows — the same two kinds `conn.rs` folds
    /// together for exactly this reason.
    fn quiet(rd: &mut Conn, why: &str) {
        match rd.read_frame() {
            Err(ConnError::Io(e))
                if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
            Ok((h, _)) => panic!("{why}: a {} frame arrived instead of silence", h.msgtype),
            Err(e) => panic!("{why}: {e}"),
        }
    }

    fn handle(server: TcpStream, user_id: UserId, seq: u32) -> Arc<Handle> {
        let addr = server.peer_addr().expect("peer addr");
        Handle::new(user_id, addr, key(), seq, server, 1 << 20)
    }

    fn header(msgtype: u32, field0: u32) -> Header {
        Header {
            field0,
            msgtype,
            counter: 0,
            word_0a: 0,
            length: 0,
        }
    }

    fn entry(h: &Arc<Handle>, login: &str, perms: [u8; privileges::PERM_LEN]) -> UserEntry {
        let now = messages::kdx_now();
        let mut chats = BTreeSet::new();
        chats.insert(PUBLIC_CHAT);
        UserEntry {
            handle: Arc::clone(h),
            login: login.to_string(),
            name: login.to_string(),
            status: String::new(),
            extra: String::new(),
            foreground: messages::DEFAULT_FOREGROUND,
            background: messages::DEFAULT_BACKGROUND,
            icon: None,
            dcc_port: 0,
            connected_at: now,
            last_active: now,
            chats,
            transfer_key: [0u8; 32],
            perms,
            class_id: 1,
            is_owner: false,
        }
    }

    fn session(state: &Arc<State>, h: &Arc<Handle>, user_id: UserId) -> Session {
        Session {
            user_id,
            login: "tester".to_string(),
            addr: h.addr,
            connected_at: messages::kdx_now(),
            transfer_key: [0u8; 32],
            peer: Arc::clone(h),
            state: Arc::clone(state),
            files: no_share(),
            last_listed: Vec::new(),
            budget: Budget::new(),
        fanout: Fanout::new(),
            monitor_open: false,
            catalog_built: false,
        }
    }

    // -- the reply rule -----------------------------------------------------

    #[test]
    fn a_reply_echoes_the_requests_reference_and_sets_counter_1() {
        let (client, server) = pair();
        let h = handle(server, 1, 500);
        let mut rd = reader(client);

        let mut r = Responder::new(&h, &header(files::op::GET_FILE_LIST, REF));
        r.reply(files::op::FILE_LIST, &[1, 2, 3, 4]).expect("reply");

        let (hdr, body) = rd.read_frame().expect("read the reply");
        assert_eq!(hdr.field0, REF, "a reply echoes the request's reference");
        assert_eq!(hdr.counter, 1, "a reply's header counter is 1");
        assert_eq!(hdr.msgtype, files::op::FILE_LIST);
        assert_eq!(body, vec![1, 2, 3, 4]);
    }

    #[test]
    fn a_reference_of_zero_is_echoed_and_is_not_a_sentinel() {
        let (client, server) = pair();
        let h = handle(server, 1, 500);
        let mut rd = reader(client);

        let mut r = Responder::new(&h, &header(op::PING, 0));
        r.reply(op::PONG, &[]).expect("reply");

        let (hdr, _) = rd.read_frame().expect("read the reply");
        assert_eq!(hdr.field0, 0, "0 is a legal reference and must be echoed");
        assert_eq!(hdr.counter, 1, "still a reply, so still counter 1");
    }

    #[test]
    fn a_push_uses_its_own_reference_and_counter_0() {
        let (client, server) = pair();
        let h = handle(server, 1, 500);
        let mut rd = reader(client);

        h.push(op::USER_JOINED, &[9, 9, 9, 9]).expect("push");

        let (hdr, _) = rd.read_frame().expect("read the push");
        assert_eq!(hdr.counter, 0, "a push's header counter is 0");
        assert_eq!(hdr.field0, 501, "a push pre-increments the connection's counter");
    }

    #[test]
    fn the_type_1_ack_names_the_opcode_it_answers() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);

        let mut r = Responder::new(&h, &header(op::SET_IDENTITY, REF));
        r.ack().expect("ack");

        let (hdr, body) = rd.read_frame().expect("read the ack");
        assert_eq!(hdr.msgtype, op::ERROR);
        assert_eq!(hdr.field0, REF);
        assert_eq!(hdr.counter, 1);
        // major, minor, opcode — and 0/0 is success, not an error (§7.10).
        assert_eq!(body, messages::build_error(0, 0, op::SET_IDENTITY).to_vec());
    }

    #[test]
    fn an_unanswered_request_is_still_answered() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut sess = session(&state, &h, 1);

        // 999 is not in the dispatch table. Silence is what hangs a client.
        let hdr = header(999, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");
        assert!(r.answered(), "an unknown opcode is answered, not ignored");

        let (got, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(body, messages::build_error(1, 20, 999).to_vec());
    }

    // -- the case a naive port gets wrong -----------------------------------

    #[test]
    fn the_208_echoed_to_the_sender_is_a_push_while_its_own_207_is_in_flight() {
        let (client, server) = pair();
        let h = handle(server, 7, 100);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        // chat 0 (Public Chat), sender 0 (the client's claim, to be
        // overwritten), flags 0, then Latin-1 "é" — a byte a decode/re-encode
        // round trip would turn into `C3 A9`.
        let mut body = vec![0u8; 12];
        body.push(0xE9);
        let hdr = header(op::SEND_CHAT_TEXT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        // First the ack, framed as a reply to the 207.
        let (ack, _) = rd.read_frame().expect("read the ack");
        assert_eq!(ack.msgtype, op::ERROR);
        assert_eq!(ack.field0, REF);
        assert_eq!(ack.counter, 1);

        // Then the 208 — to the sender's own connection, while that sender's
        // request is being handled, and still a push.
        let (push, payload) = rd.read_frame().expect("read the 208");
        assert_eq!(push.msgtype, op::RECV_CHAT_TEXT);
        assert_eq!(push.counter, 0, "the echo is a push, not a second reply");
        assert_ne!(push.field0, REF, "a push uses its own reference");
        assert_eq!(messages::be32(&payload, 0), Some(PUBLIC_CHAT), "0 means Public Chat");
        assert_eq!(messages::be32(&payload, 4), Some(uid), "the server writes the sender");
        assert_eq!(payload.get(12), Some(&0xE9), "the text is forwarded verbatim");
    }

    // -- payload shapes -----------------------------------------------------

    #[test]
    fn chat_text_is_forwarded_with_only_the_two_ids_overwritten() {
        let mut req = vec![0u8; 12];
        req[0..4].copy_from_slice(&99u32.to_be_bytes()); // the client's chat id
        req[4..8].copy_from_slice(&4242u32.to_be_bytes()); // a forged sender
        req[8..12].copy_from_slice(&0u32.to_be_bytes());
        req.extend_from_slice(&[0x80, 0xFE, 0xFF]); // not valid UTF-8

        let out = forward_chat_text(&req, PUBLIC_CHAT, 7);
        assert_eq!(messages::be32(&out, 0), Some(PUBLIC_CHAT));
        assert_eq!(messages::be32(&out, 4), Some(7), "the forged sender is overwritten");
        assert_eq!(&out[8..], &req[8..], "everything past the ids is untouched");
    }

    #[test]
    fn a_private_message_is_forwarded_verbatim_and_capped() {
        let mut req = vec![0u8; 0x10];
        req[0..4].copy_from_slice(&1234u32.to_be_bytes()); // the target
        req.extend(std::iter::repeat(0xE9).take(messages::PM_MAX + 100));

        let out = forward_private_message(&req, 7).expect("a long message is still a message");
        assert_eq!(messages::be32(&out, 0), Some(7), "the target becomes the sender");
        assert_eq!(out.len(), 0x10 + messages::PM_MAX, "capped at PM_MAX bytes");
        assert!(out[0x10..].iter().all(|&b| b == 0xE9), "the tail is not re-encoded");
    }

    #[test]
    fn a_private_message_below_the_vendors_minimum_is_refused() {
        // §7.7: 17 bytes is the vendor's own minimum payload.
        assert!(forward_private_message(&[0u8; 0x10], 7).is_none());
        assert!(forward_private_message(&[0u8; 0x11], 7).is_some());
    }

    // -- hostile input ------------------------------------------------------

    #[test]
    fn every_short_payload_is_refused_and_none_of_them_panics() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        let opcodes = [
            op::SET_IDENTITY,
            GET_SERVER_GREETING,
            op::JOIN_CHAT,
            op::LEAVE_CHAT,
            op::SEND_CHAT_TEXT,
            records::op::SEND_PM,
            files::op::GET_FILE_LIST,
            files::op::GET_FILE_INFO,
            GET_ACCOUNT_CLASS_LIST,
            news::op::CREATE_NEWSGROUP,
            news::op::DELETE_NEWSGROUP,
            news::op::GET_NEWSGROUP,
            news::op::SET_NEWSGROUP,
            news::op::GET_NEWS_MESSAGES,
            news::op::GET_NEWS_MESSAGE,
            news::op::POST_NEWS_MESSAGE,
            news::op::DELETE_NEWS_MESSAGE,
        ];
        // Every prefix length from nothing up to just past the largest fixed
        // header any of them has.
        for op_code in opcodes {
            for n in 0..0x14usize {
                let body = vec![0xFFu8; n];
                let hdr = header(op_code, REF);
                let mut r = Responder::new(&h, &hdr);
                dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");
                assert!(r.answered(), "{op_code} with a {n}-byte body went unanswered");
                // Drain whatever came back so the socket buffer cannot fill.
                while let Ok((got, _)) = rd.read_frame() {
                    if got.counter == 1 {
                        break;
                    }
                }
            }
        }
    }

    #[test]
    fn a_path_block_that_does_not_add_up_is_1_10_and_not_a_guess() {
        // A declared component of 255 bytes with two on the wire: `parse_path`
        // would hand back a two-byte component and a note, and acting on a
        // half-read path is how a resolver ends up outside its root.
        assert!(files_srv::request_path(b"\x00\x01\x00\x00\xffAB").is_err());
        // The empty payload is the share root and must still parse, and so
        // must the two-byte `0000` a client may send for it instead.
        assert_eq!(
            files_srv::request_path(b"").expect("the empty block is the root"),
            Vec::<String>::new()
        );
        assert_eq!(
            files_srv::request_path(b"\x00\x00").expect("0000 is the root"),
            Vec::<String>::new()
        );
    }

    /// Why the two file handlers moved off `files::parse_path_strict`.
    #[test]
    fn a_latin_1_fallback_would_rename_the_file_between_the_wire_and_the_disk() {
        // One component, one byte: `E9`. Not valid UTF-8.
        let block = b"\x00\x01\x00\x00\x01\xe9";
        // `parse_path_strict` is happy with it and hands back "é" — which is
        // two bytes, `C3 A9`, the moment it reaches a syscall. A different
        // file from the one that was asked for, and a name no upstream check
        // ever saw.
        let lenient = files::parse_path_strict(block).expect("latin-1 never fails");
        assert_eq!(lenient, vec!["\u{e9}".to_string()]);
        assert_eq!(lenient[0].as_bytes(), &[0xC3, 0xA9]);
        // `request_path` re-encodes and refuses, which is `1/10` on the wire.
        let refused = files_srv::request_path(block).expect_err("does not re-encode");
        assert_eq!(refused.wire_code(true), (1, 10));
        assert_eq!(refused.wire_code(false), (1, 10));
    }

    /// A 401 too large for the connection used to leave `dispatch` as a
    /// `SendError` — the session died with **nothing** on the wire and the
    /// client hung on "Waiting for list…". It is a `1/20` now.
    #[test]
    fn a_401_past_the_outbound_cap_is_refused_and_the_session_survives() {
        /// A file service that hands back however many entries it was built
        /// with, so the 401 can be made larger than the cap without touching a
        /// disk.
        struct Flood(usize);

        impl FileService for Flood {
            fn list(
                &self,
                _: &State,
                _: UserId,
                _: &[String],
            ) -> Result<Vec<FileItem>, FileFault> {
                Ok(vec![FileItem::default(); self.0])
            }

            fn info(&self, _: &State, _: UserId, _: &[String]) -> Result<FileItem, FileFault> {
                Ok(FileItem::default())
            }
        }

        let (client, server) = pair();
        let addr = server.peer_addr().expect("peer addr");
        // 64 bytes out: one §6.3 record is already past it, and the type-1
        // that replaces the listing still fits.
        let h = Handle::new(1, addr, key(), 0, server, 64);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        sess.files = Arc::new(Flood(64));

        let hdr = header(files::op::GET_FILE_LIST, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &[], &mut r).expect("too large is answered, not fatal");

        let (got, body) = rd.read_frame().expect("a frame came back");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF, "the refusal is still a reply (§8.1)");
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(1, 20, files::op::GET_FILE_LIST).to_vec()
        );
        // And the operator can tell who asked for what.
        let said = state.history(4);
        assert!(
            said.iter().any(|l| l.line.contains("tester") && l.line.contains("1/20")),
            "the audit line names the user: {said:?}"
        );
    }

    /// A 401 carries the derived type tag as **string 2** (§6.3).
    ///
    /// It did not: this handler built the listing with `build_file_list`,
    /// which suppresses string 2 on every entry, so the vendor client's File
    /// Browser drew an empty *Kind* column where a stock 1.620 server shows
    /// `exttype/bin`. The suppression on a container is the encoder's own rule
    /// and is checked here too, because a caller that fills `type_tag` in
    /// uniformly (the 410 path wants `"folder"` there) must not be able to put
    /// it into a listing.
    ///
    /// The `+0x34` subtype is the other half of the same fix and is **not**
    /// asserted here: letting an explicit `0x00` survive `build_record_head`
    /// lives in `kdx-net/src/files.rs`, and this test must not pin the byte
    /// that file is in the middle of changing.
    #[test]
    fn a_401_carries_the_type_tag_on_a_file_and_never_on_a_folder() {
        /// Two entries, one of each kind, both with `type_tag` filled in — the
        /// shape `files_srv` hands over.
        struct Tagged;

        impl FileService for Tagged {
            fn list(
                &self,
                _: &State,
                _: UserId,
                _: &[String],
            ) -> Result<Vec<FileItem>, FileFault> {
                Ok(vec![
                    FileItem {
                        kind_word: files::KIND_FILE,
                        name: "blob.bin".to_string(),
                        type_tag: "exttype/bin".to_string(),
                        ..FileItem::default()
                    },
                    FileItem {
                        kind_word: files::KIND_FOLDER,
                        name: "Uploads".to_string(),
                        type_tag: "folder".to_string(),
                        ..FileItem::default()
                    },
                ])
            }

            fn info(&self, _: &State, _: UserId, _: &[String]) -> Result<FileItem, FileFault> {
                Err(FileFault::NotFound)
            }
        }

        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        sess.files = Arc::new(Tagged);

        let hdr = header(files::op::GET_FILE_LIST, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");

        let (got, body) = rd.read_frame().expect("the listing came back");
        assert_eq!(got.msgtype, files::op::FILE_LIST);
        assert_eq!(got.field0, REF, "a listing is a reply (§8.1)");
        assert_eq!(got.counter, 1);

        let listed = files::parse_file_list(&body);
        assert_eq!(listed.desync, None, "the records walk cleanly");
        assert_eq!(listed.count, 2);
        assert_eq!(listed.items.len(), 2);
        assert_eq!(listed.items[0].name, "blob.bin");
        assert_eq!(
            listed.items[0].type_tag, "exttype/bin",
            "the Kind column is populated from string 2 of the listing"
        );
        assert_eq!(listed.items[1].name, "Uploads");
        assert_eq!(
            listed.items[1].type_tag, "",
            "a container carries no tag, whatever the caller filled in"
        );
    }

    /// 505 was in no dispatch table, so the vendor client's New Newsgroup
    /// dialog got `1/20` for the class list it opens with.
    /// The seven opcodes this server used to refuse, each asserted against the
    /// answer a stock 1.620 server gave (`captures/accounts/p12-seven.txt`,
    /// `p13-sevenbits.txt`, `p13b-bytes7-10.txt`, `p14-five.txt`,
    /// `p15-monitor.txt`). The gates are the measured bits, so a test that
    /// passes with the wrong bit would have to be wrong in the same direction
    /// as the sweep.
    #[test]
    fn the_seven_answer_what_a_stock_server_answers() {
        // (opcode, payload, the bit that unlocks it, the reply opcode)
        let cases: [(u32, &[u8], privileges::bit::Bit, u32); 5] = [
            (GET_ACCOUNT_CLASS, &[0], privileges::bit::VIEW_ACCOUNTS, records::op::ACCOUNT_CLASS_INFO),
            (GET_PROCESS_LIST, &[], privileges::bit::VIEW_PROCESSES, PROCESS_LIST),
            (GET_FOLDER_ACCESS_LIST, &[], privileges::bit::VIEW_FOLDER_ACCESS, FOLDER_ACCESS_LIST),
            (GET_ACCOUNT_CLASS_LIST, &[], privileges::bit::UNNAMED_9_40, records::op::ACCOUNT_CLASS_LIST),
            (GET_ACCOUNT_LIST, &[], privileges::bit::VIEW_ACCOUNTS, records::op::ACCOUNT_LIST),
        ];
        for (op, payload, gate, reply) in cases {
            for grant in [true, false] {
                let (client, server) = pair();
                let h = handle(server, 1, 0);
                let mut rd = reader(client);
                let state = Arc::new(State::in_memory(ServerConfig::default()));
                let mut perms = [0u8; privileges::PERM_LEN];
                privileges::set_bit(&mut perms, privileges::bit::LOGIN);
                if grant {
                    privileges::set_bit(&mut perms, gate);
                }
                let (uid, _) = state.admit(entry(&h, "tester", perms)).expect("admit");
                let mut sess = session(&state, &h, uid);
                let hdr = header(op, REF);
                let mut r = Responder::new(&h, &hdr);
                dispatch(&mut sess, &hdr, payload, &mut r).expect("dispatch");
                let (got, body) = rd.read_frame().expect("a frame came back");
                assert_eq!(got.field0, REF, "op {op} is answered as a reply");
                assert_eq!(got.counter, 1);
                if grant {
                    assert_eq!(got.msgtype, reply, "op {op} with its bit");
                } else {
                    assert_eq!(got.msgtype, op::ERROR, "op {op} without its bit");
                    assert_eq!(body, messages::build_error(1, 20, op).to_vec());
                }
            }
        }
    }

    /// 502's two refusals are different, and the difference is the server's:
    /// a class id past the end is `1/12`, an empty payload is `1/2`. Measured
    /// at 12, 13, 200 and 255 against a server with twelve classes.
    #[test]
    fn a_502_tells_a_bad_request_apart_from_an_absent_class() {
        for (payload, want) in [(&[200u8][..], (1u16, 12u16)), (&[][..], (1, 2))] {
            let (client, server) = pair();
            let h = handle(server, 1, 0);
            let mut rd = reader(client);
            let state = Arc::new(State::in_memory(ServerConfig::default()));
            let (uid, _) = state
                .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
                .expect("admit");
            let mut sess = session(&state, &h, uid);
            let hdr = header(GET_ACCOUNT_CLASS, REF);
            let mut r = Responder::new(&h, &hdr);
            dispatch(&mut sess, &hdr, payload, &mut r).expect("dispatch");
            let (got, body) = rd.read_frame().expect("a frame");
            assert_eq!(got.msgtype, op::ERROR);
            assert_eq!(
                body,
                messages::build_error(want.0, want.1, GET_ACCOUNT_CLASS).to_vec(),
                "payload {payload:?}"
            );
        }
    }

    /// The Connection Monitor is per session and starts **closed**: 142 before
    /// any 140 is `1/3`, not a 143 and not `1/20`. An earlier reading of this
    /// project's own sweep had it starting open, because that probe scored
    /// every reply that was not `1/20` as a pass and never saw the `1/3`.
    #[test]
    fn the_connection_monitor_starts_closed_and_is_per_session() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        let ask = |sess: &mut Session, op: u32| {
            let hdr = header(op, REF);
            let mut r = Responder::new(&h, &hdr);
            dispatch(sess, &hdr, &[], &mut r).expect("dispatch");
        };

        ask(&mut sess, GET_CONNECTION_MONITOR_INFO);
        let (got, body) = rd.read_frame().expect("a frame");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(
            body,
            messages::build_error(1, 3, GET_CONNECTION_MONITOR_INFO).to_vec(),
            "a fresh session's 142 is 1/3"
        );

        // 140 is answered with silence -- no reply, no push, no ack -- so the
        // next frame on the wire has to be the 143 that follows it.
        ask(&mut sess, OPEN_CONNECTION_MONITOR);
        assert!(sess.monitor_open);
        ask(&mut sess, GET_CONNECTION_MONITOR_INFO);
        let (got, _) = rd.read_frame().expect("a frame");
        assert_eq!(
            got.msgtype, CONNECTION_MONITOR_INFO,
            "140 sent nothing of its own, so this is the 143"
        );

        ask(&mut sess, CLOSE_CONNECTION_MONITOR);
        assert!(!sess.monitor_open);
        ask(&mut sess, GET_CONNECTION_MONITOR_INFO);
        let (got, body) = rd.read_frame().expect("a frame");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(
            body,
            messages::build_error(1, 3, GET_CONNECTION_MONITOR_INFO).to_vec()
        );
    }

    #[test]
    fn get_account_class_list_answers_506_for_the_bit_and_1_20_without_it() {
        for (perms, admin) in [
            (privileges::STOCK_ADMINISTRATOR, true),
            (privileges::STOCK_USER, false),
        ] {
            let (client, server) = pair();
            let h = handle(server, 1, 0);
            let mut rd = reader(client);
            let state = Arc::new(State::in_memory(ServerConfig::default()));
            let (uid, _) = state.admit(entry(&h, "tester", perms)).expect("admit");
            let mut sess = session(&state, &h, uid);

            let hdr = header(GET_ACCOUNT_CLASS_LIST, REF);
            let mut r = Responder::new(&h, &hdr);
            dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");

            let (got, body) = rd.read_frame().expect("a frame came back");
            assert_eq!(got.field0, REF);
            assert_eq!(got.counter, 1);
            if admin {
                assert_eq!(got.msgtype, records::op::ACCOUNT_CLASS_LIST);
                assert_eq!(body, state.class_list_payload());
            } else {
                assert_eq!(got.msgtype, op::ERROR);
                assert_eq!(
                    body,
                    messages::build_error(1, 20, GET_ACCOUNT_CLASS_LIST).to_vec()
                );
            }
        }
    }

    /// 112 Get Server Greeting (§6.7a). Both implementations answered `1/20`
    /// and the vendor client printed "Operation: Unknown!".
    ///
    /// The framing is the second half and it is checked here because it is the
    /// one place this file departs from §8.1: the 107 is a **push** (its own
    /// reference, counter 0) and it is the **whole** answer. Reply-framed, the
    /// vendor client drops the 107 in silence and no greeting window opens —
    /// which is why an assertion on `counter == 0` is worth having rather than
    /// looking like pedantry about a field nobody reads.
    ///
    /// The sentinel at the end pins the other half, which this handler used to
    /// get wrong in the harmless direction: a stock server answers a 112 with
    /// one push-framed 107 and **no type-1 at all** (§7.10), and we sent the
    /// push *and* a `0/0`. With no greeting there is nothing to push and
    /// nothing to be the answer, so the `0/0` stands alone — that half is
    /// unobserved and is the branch the loop's empty string covers.
    #[test]
    fn get_server_greeting_pushes_107_and_nothing_else_and_acks_when_there_is_none() {
        for greeting in ["", "Welcome to the server."] {
            let (client, server) = pair();
            let h = handle(server, 1, 0);
            let mut rd = reader(client);
            let config = ServerConfig {
                greeting: greeting.to_string(),
                ..ServerConfig::default()
            };
            let state = Arc::new(State::in_memory(config));
            let (uid, _) = state
                .admit(entry(&h, "tester", privileges::STOCK_USER))
                .expect("admit");
            let mut sess = session(&state, &h, uid);

            let hdr = header(GET_SERVER_GREETING, REF);
            let mut r = Responder::new(&h, &hdr);
            dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");
            assert!(r.answered(), "112 must never go unanswered");

            if greeting.is_empty() {
                // Nothing to push, so the request needs an answer of its own:
                // silence is what hangs a client.
                let (got, body) = rd.read_frame().expect("the ack came back");
                assert_eq!(got.msgtype, op::ERROR);
                assert_eq!(got.field0, REF, "a reply echoes the reference (§8.1)");
                assert_eq!(got.counter, 1);
                assert_eq!(body, messages::build_error(0, 0, GET_SERVER_GREETING).to_vec());
                continue;
            }

            // The text, and it comes as a push.
            let (push, body) = rd.read_frame().expect("the greeting came back");
            assert_eq!(push.msgtype, op::SERVER_GREETING);
            assert_eq!(
                push.counter, 0,
                "a reply-framed 107 is dropped by the vendor client (§6.7a)"
            );
            assert_ne!(
                push.field0, REF,
                "a push carries its own reference, not the request's"
            );
            assert_eq!(body, messages::build_greeting(greeting));

            // And **nothing else**. Pinned with a sentinel rather than by
            // waiting for a socket to stay quiet: if the `0/0` this handler
            // used to send were still there, it would be read here instead of
            // the 109.
            h.push(op::PONG, &[]).expect("the sentinel goes out");
            let (next, _) = rd.read_frame().expect("the sentinel came back");
            assert_eq!(
                next.msgtype,
                op::PONG,
                "a stock server sends one push-framed 107 and no type-1 (§7.10)"
            );
        }
    }

    // -- the budget ---------------------------------------------------------

    #[test]
    fn the_budget_runs_out_and_then_refills() {
        let mut b = Budget::new();
        let mut taken = 0;
        for _ in 0..1000 {
            if b.take() {
                taken += 1;
            }
        }
        assert!(taken >= 1, "a fresh bucket allows a burst");
        assert!(
            taken <= BUDGET_BURST as usize + 2,
            "a thousand calls in a tight loop must not all be allowed: {taken}"
        );

        // Wind the clock back rather than sleeping: a test that sleeps for a
        // second to prove a refill is a test nobody runs.
        b.last = Instant::now() - Duration::from_secs(10);
        assert!(b.take(), "the bucket refills with time");
    }

    #[test]
    fn a_refused_flood_writes_one_audit_line_and_not_one_per_frame() {
        let mut b = Budget::new();
        b.tokens = 0.0;
        assert!(b.should_warn(), "the first refusal of a run is logged");
        assert!(!b.should_warn(), "the rest of the run is not");
        // A `State::say` per refused frame would push a 183 to every history
        // watcher, turning a refused flood into a delivered one.
        b.last = Instant::now() - Duration::from_secs(10);
        assert!(b.take(), "and the next run starts clean");
        assert!(b.should_warn());
    }

    /// A run of refusals that **lasts** says so again, at most once a minute.
    ///
    /// It used to say so exactly once, at the start, however long it went on —
    /// so an operator who looked at the history five minutes into a client
    /// being cut off saw a quiet server. That is half of why the reported
    /// defect read as silent loss.
    #[test]
    fn a_run_of_refusals_that_lasts_reports_itself_again() {
        let mut w = WarnRun::new();
        assert!(w.should_warn(), "the first refusal");
        assert!(!w.should_warn(), "and not the second");
        w.at = Some(Instant::now() - WARN_EVERY - Duration::from_secs(1));
        assert!(w.should_warn(), "a minute later the run is mentioned again");
        assert!(!w.should_warn());
    }

    // -- the conversation budget --------------------------------------------

    /// The price of a fan-out is what it will cost to deliver: the payload,
    /// floored per delivery, times the size of the audience.
    #[test]
    fn a_fanouts_price_is_its_payload_times_its_audience() {
        // A short line to two people is two floors, not two bytes.
        assert_eq!(Fanout::cost(34, 2), FANOUT_MIN_CHARGE * 2);
        // A big line to two people is its real size, twice.
        assert_eq!(Fanout::cost(64 << 10, 2), (64 << 10) * 2);
        // Nobody in the room is free, which is right: `push_to` writes nothing.
        assert_eq!(Fanout::cost(64 << 10, 0), 0);
    }

    /// The calibration the split exists for, stated as an assertion rather
    /// than as a comment: an ordinary conversation is not rationed.
    ///
    /// 250 lines of ordinary chat into a two-person room, back to back, with
    /// no time passing at all — the exact run that had 220 of 250 refused
    /// before the split.
    #[test]
    fn an_ordinary_conversation_never_runs_out_of_budget() {
        let mut f = Fanout::new();
        // No refill: the clock is not advanced, so this is the burst alone.
        for i in 0..250 {
            assert!(f.take(Fanout::cost(34, 2)), "line {i} was refused");
        }
    }

    /// And a peer shouting full-size frames at a full room is not.
    #[test]
    fn a_shouted_full_size_line_to_a_full_room_is_rationed() {
        let mut f = Fanout::new();
        let cost = Fanout::cost(64 << 10, 256); // 16 MiB, past the whole burst
        assert!(f.take(cost), "a full bucket admits it however large it is");
        assert!(
            !f.take(cost),
            "and the next one waits: the bucket is now well below zero"
        );
        // Bounded, not unbounded: the lockout is BURST/REFILL and not
        // (16 MiB - burst)/REFILL. See `Fanout`'s banner.
        f.last = Instant::now() - Duration::from_secs(9);
        assert!(f.take(cost), "the lockout a huge line costs is bounded");
    }

    /// The cheap gate refuses without ever asking who is in the room.
    ///
    /// The property is about *work done on a refused frame*, not about the
    /// answer: both paths answer `4/119`. A peer being refused must not be
    /// able to make this server walk its roster once per frame, and the gate
    /// is what stops it — including for a peer parked between the floor and
    /// the price of its room, which [`Fanout::penalise`] pushes under the
    /// gate within a few frames.
    #[test]
    fn a_refused_fanout_is_answered_without_pricing_the_room() {
        let mut f = Fanout::new();
        f.tokens = 0.0;
        assert!(!f.can_afford_anything(), "nothing is affordable at zero");

        // Parked above the floor and shouting into a room it cannot afford.
        f.tokens = FANOUT_MIN_CHARGE as f32 * 4.0;
        let mut walks = 0;
        for _ in 0..100 {
            if !f.can_afford_anything() {
                break;
            }
            walks += 1;
            // Priced — this is the roster walk — and declined.
            assert!(!f.take(Fanout::cost(64 << 10, 256)));
            f.penalise();
        }
        assert!(
            walks <= 4,
            "{walks} roster walks before the gate closed; the penalty is not landing"
        );
    }

    /// **The crosstalk that made this a bug rather than a threshold.** Twenty
    /// four 400s — one file browser walking a share — used to spend the whole
    /// allowance a 207 needed, so the next thing the person typed came back
    /// `4/119` *Banned for flooding*.
    #[test]
    fn browsing_files_does_not_silence_you_in_chat() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        // Empty the work bucket the way a file browser does. Each 400 answers
        // with exactly one frame, so the reader is drained by the same count.
        let browsed = BUDGET_BURST as usize + 8;
        for _ in 0..browsed {
            let hdr = header(files::op::GET_FILE_LIST, REF);
            let mut r = Responder::new(&h, &hdr);
            dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");
        }
        for _ in 0..browsed {
            rd.read_frame().expect("one answer per 400");
        }

        let mut body = PUBLIC_CHAT.to_be_bytes().to_vec();
        body.extend_from_slice(&uid.to_be_bytes());
        body.extend_from_slice(&0u32.to_be_bytes());
        body.extend_from_slice(b"hello");
        let hdr = header(op::SEND_CHAT_TEXT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        // The ack and the speaker's own 208, in whichever order they land.
        let mut acked = None;
        for _ in 0..2 {
            let (got, payload) = rd.read_frame().expect("a frame");
            if got.msgtype == op::ERROR {
                acked = Some(payload);
            }
        }
        assert_eq!(
            acked.expect("a type 1 came back"),
            messages::build_error(0, 0, op::SEND_CHAT_TEXT).to_vec(),
            "an emptied work bucket must not refuse a chat line"
        );
        // **And the proof that this test is not vacuous.** A pass here means
        // nothing unless the browse actually emptied the bucket a 207 used to
        // be metered against — otherwise it asserts that a full bucket lets a
        // line through, which was never in doubt. The work bucket is empty, so
        // this same chat line, on this server before the split, was refused
        // `4/119`. That is the claim `captures/rust10/chat-crosstalk.txt`
        // makes about the past, stated here as something a test can keep true.
        assert!(
            !sess.budget.take(),
            "the browse was supposed to empty the work bucket"
        );
    }

    /// A 207 past the **conversation** budget is refused with `4/119`, not
    /// dropped. The bucket emptied here is [`Fanout`] and not [`Budget`]: since
    /// the split, a 207 does not touch the work bucket at all, and a test that
    /// emptied the work bucket and still saw a refusal would be passing for the
    /// wrong reason.
    #[test]
    fn a_flood_is_answered_4_119_rather_than_dropped() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        sess.fanout.tokens = 0.0;
        sess.fanout.last = Instant::now();
        // The audit line is written once per run of refusals, not once per
        // refused frame — see `WarnRun`.
        sess.fanout.warn.at = Some(Instant::now());

        let body = vec![0u8; 12];
        let hdr = header(op::SEND_CHAT_TEXT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        // The audit line goes to the history watchers first; there are none,
        // so the next frame on this socket is the refusal.
        let (got, payload) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.field0, REF, "even a refusal echoes the reference");
        assert_eq!(got.counter, 1);
        assert_eq!(
            payload,
            messages::build_error(4, 119, op::SEND_CHAT_TEXT).to_vec(),
            "4/119 is the vendor's own code for a source that talks too fast"
        );
    }

    // -- the transfer key ---------------------------------------------------

    #[test]
    fn the_transfer_key_is_half_the_master_and_half_fresh() {
        let mut rng = OsRandom::new();
        let a = mint_transfer_key(&MASTER, &mut rng);
        let b = mint_transfer_key(&MASTER, &mut rng);
        // On a platform with no /dev/urandom both are `None`, and that is the
        // documented behaviour: refuse the login rather than issue a guessable
        // credential.
        if let (Some(a), Some(b)) = (a, b) {
            assert_eq!(&a[..16], &MASTER[..16], "§7.4: the first half is the master key");
            assert_ne!(&a[16..], &b[16..], "the second half is fresh per session");
        }
    }

    // -- logging ------------------------------------------------------------

    #[test]
    fn log_text_loses_its_control_characters() {
        assert_eq!(log_safe("a\r\nb\x1b[2J", 64), "a..b.[2J");
        assert_eq!(log_safe("abcdef", 3), "abc");
    }

    // -- a whole request through dispatch -----------------------------------

    #[test]
    fn a_ping_is_answered_with_an_empty_109() {
        let (client, server) = pair();
        let h = handle(server, 3, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut sess = session(&state, &h, 3);

        let hdr = header(op::PING, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");

        let (got, body) = rd.read_frame().expect("read the pong");
        assert_eq!(got.msgtype, op::PONG);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert!(body.is_empty());
    }

    #[test]
    fn joining_a_room_that_does_not_exist_is_refused_rather_than_remembered() {
        let (client, server) = pair();
        let h = handle(server, 5, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        let hdr = header(op::JOIN_CHAT, REF);
        let mut r = Responder::new(&h, &hdr);
        // `on_202` in the Python adds this id to the user's set before any
        // check that the room exists, so 2^32 of these grow it without bound.
        dispatch(&mut sess, &hdr, &0xDEAD_BEEFu32.to_be_bytes(), &mut r).expect("dispatch");

        let (got, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.field0, REF);
        assert_eq!(body, messages::build_error(1, 20, op::JOIN_CHAT).to_vec());
        let joined = state
            .with_user(uid, |u| u.chats.contains(&0xDEAD_BEEF))
            .unwrap_or(false);
        assert!(!joined, "a refused join must not be remembered");
    }

    #[test]
    fn joining_public_chat_replies_203_and_the_room_gets_a_twelve_byte_205() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        // B is already in Public Chat, as every user is from the moment they
        // log in (§4.5).
        let (_uid_b, _) = state
            .admit(entry(&hb, "watcher", privileges::STOCK_USER))
            .expect("admit b");
        let (uid_a, _) = state
            .admit(entry(&ha, "joiner", privileges::STOCK_USER))
            .expect("admit a");
        let mut sess = session(&state, &ha, uid_a);

        let hdr = header(op::JOIN_CHAT, REF);
        let mut r = Responder::new(&ha, &hdr);
        let mut body = PUBLIC_CHAT.to_be_bytes().to_vec();
        body.extend_from_slice(&[0u8; 4]);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        let (got, payload) = rd_a.read_frame().expect("read the 203");
        assert_eq!(got.msgtype, op::CHAT_WINDOW_INFO);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        let info = messages::parse_chat_window_info(&payload).expect("a 203 we built");
        assert_eq!(info.chat_id, PUBLIC_CHAT);
        assert!(info.members.contains(&uid_a));

        let (push, joined) = rd_b.read_frame().expect("read the 205");
        assert_eq!(push.msgtype, op::CHAT_USER_JOINED);
        assert_eq!(push.counter, 0, "205 is a push");
        // §6.10 is CONFIRMED at twelve bytes; `chatops.py` sends eight (§5.2).
        assert_eq!(joined.len(), 12, "205 is chat_id || user_id || flags");
        assert_eq!(messages::be32(&joined, 0), Some(PUBLIC_CHAT));
        assert_eq!(messages::be32(&joined, 4), Some(uid_a));
    }

    #[test]
    fn a_private_message_reaches_its_target_as_a_push_and_the_sender_gets_an_ack() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid_a, _) = state
            .admit(entry(&ha, "sender", privileges::STOCK_USER))
            .expect("admit a");
        let (uid_b, _) = state
            .admit(entry(&hb, "target", privileges::STOCK_USER))
            .expect("admit b");
        let mut sess = session(&state, &ha, uid_a);

        let mut body = vec![0u8; 0x10];
        body[0..4].copy_from_slice(&uid_b.to_be_bytes());
        body.extend_from_slice(b"hello");
        let hdr = header(records::op::SEND_PM, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        let (pm, payload) = rd_b.read_frame().expect("read the 301");
        assert_eq!(pm.msgtype, records::op::RECV_PM);
        assert_eq!(
            pm.counter, 0,
            "a 301 crossing a connection boundary is a push, never a reply to \
             whatever the recipient last asked"
        );
        assert_eq!(messages::be32(&payload, 0), Some(uid_a), "the leading id becomes the sender");
        assert_eq!(&payload[0x10..], b"hello");

        let (ack, _) = rd_a.read_frame().expect("read the ack");
        assert_eq!(ack.field0, REF);
        assert_eq!(ack.counter, 1);
    }

    #[test]
    fn a_message_to_a_stranger_is_refused_the_same_way_a_forbidden_one_is() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "sender", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        let mut body = vec![0u8; 0x10];
        body[0..4].copy_from_slice(&999u32.to_be_bytes());
        body.push(b'x');
        let hdr = header(records::op::SEND_PM, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        let (_, payload) = rd.read_frame().expect("read the refusal");
        assert_eq!(
            payload,
            messages::build_error(1, 20, records::op::SEND_PM).to_vec(),
            "no such user and not allowed must be indistinguishable (§6.6)"
        );
    }

    #[test]
    fn a_post_the_groups_mask_refuses_is_1_20_and_pushes_nothing() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        // STOCK_USER carries Can Post News, but the stock group's post bitmap
        // is class 0 only, and this user is class 1.
        let (uid, _) = state
            .admit(entry(&h, "poster", privileges::STOCK_USER))
            .expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        let mut sess = session(&state, &h, uid);

        let hdr = header(news::op::POST_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&h, &hdr);
        let body = news::build_post_news(gid, "title", "body");
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        // One frame: the `1/20` a stock server sends, reply-framed, naming
        // the opcode it refused. This test used to assert §7.2's "acknowledged
        // with 613 and silently discarded" — an ack plus a 613 with message id
        // 0 — and a probe against a stock `KDXServer.lexe` says otherwise.
        let (got, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(1, 20, news::op::POST_NEWS_MESSAGE).to_vec()
        );

        let stored = state.board(|b| b.group(gid).map(|g| g.messages.len()));
        assert_eq!(stored, Some(0), "the post is dropped, not stored");
        quiet(&mut rd, "a refused post puts nothing else on the wire");
    }

    /// The notification, end to end and on three links at once: the poster,
    /// a watcher who has issued no news request at all, and an account whose
    /// class is outside the group's read mask.
    ///
    /// This test used to assert a **reply-framed four-byte 613** followed by
    /// the whole 606 newsgroup list, and it passed for as long as that was
    /// what we sent. On screen the vendor client left the group's *Count* at 0
    /// with an `(empty)` message pane while the same post against a vendor
    /// server drew immediately — the post was stored correctly the whole time.
    /// The shape below is the recovered one (the banner above
    /// `news_audience`), and the assertions that matter are the framing
    /// (`counter` 0, its own reference) and `+0x08`, which is the number the
    /// client puts in the Count column.
    #[test]
    fn a_post_that_is_permitted_is_stored_and_the_613_reaches_every_reader() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let (client_c, server_c) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let hc = handle(server_c, 3, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let mut rd_c = reader(client_c);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        // The poster is class 0, which is in the post mask below.
        let mut e = entry(&ha, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid_a, _) = state.admit(e).expect("admit a");
        // The watcher is class 1 and may read. It sends nothing all test: a
        // 613 reaches a client that has issued neither 605 nor 607.
        state
            .admit(entry(&hb, "watcher", privileges::STOCK_USER))
            .expect("admit b");
        // The outsider is class 2 and is out of the read mask.
        let mut out = entry(&hc, "outsider", privileges::STOCK_USER);
        out.class_id = privileges::GUEST_CLASS;
        state.admit(out).expect("admit c");

        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        // Read by classes 0 and 1, posted to by class 0. `archive_kb` 0 is
        // "keep everything": `Board::trim` treats a zero budget as no limit,
        // so nothing is dropped under this one post.
        assert!(state.board_mut(|b| b.set_group(
            gid,
            &news::NewsgroupInfo {
                group_id: gid,
                read_mask: news::class_mask(&[0, 1]),
                post_mask: news::class_mask(&[0]),
                ..Default::default()
            }
        )));
        let mut sess = session(&state, &ha, uid_a);

        let hdr = header(news::op::POST_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &news::build_post_news(gid, "hi", "there"), &mut r)
            .expect("dispatch");

        assert_eq!(state.board(|b| b.group(gid).map(|g| g.messages.len())), Some(1));
        let mid = state
            .board(|b| b.group(gid).and_then(|g| g.messages.last().map(|p| p.id)))
            .expect("the post is stored");
        let notice = news::build_news_posted(gid, mid, 1).to_vec();
        assert_eq!(notice.len(), news::NEWS_NOTICE_LEN);

        // The poster's **first and only** frame is its own copy of the 613,
        // which is a push: a client correlating on its 611's reference waits
        // for ever, and a client waiting for a type-1 waits just as long.
        let (push_a, payload_a) = rd_a.read_frame().expect("the poster's 613");
        assert_eq!(push_a.msgtype, news::op::NEWS_MESSAGE_POSTED);
        assert_eq!(push_a.counter, 0, "the poster's 613 is a push, not a reply");
        assert_ne!(push_a.field0, REF, "a push carries its own reference");
        assert_eq!(payload_a, notice);

        // The watcher: the same twelve bytes, and nothing else behind them.
        let (push_b, payload_b) = rd_b.read_frame().expect("the watcher's 613");
        assert_eq!(push_b.msgtype, news::op::NEWS_MESSAGE_POSTED);
        assert_eq!(push_b.counter, 0);
        assert_eq!(payload_b, notice);
        assert_eq!(messages::be32(&payload_b, 0x00), Some(gid));
        assert_eq!(messages::be32(&payload_b, 0x04), Some(mid), "the id to fetch");
        assert_eq!(
            messages::be32(&payload_b, 0x08),
            Some(1),
            "the Count column is drawn from +0x08 and from nothing else"
        );

        quiet(&mut rd_a, "the 613 is the whole answer: no type-1, no 606");
        quiet(&mut rd_b, "no 606 refresh follows the 613");
        // `GUESS` — the read-mask filter, and the conservative half of it. See
        // `news_audience` for the run that would settle whether the vendor
        // filters at all.
        quiet(&mut rd_c, "a class outside the read mask is not told the group grew");
    }

    /// The whole loop, as the vendor client walks it: a 611 from one client, a
    /// 613 to another, that client's **own 609** built from the pushed bytes,
    /// and the 610 it draws the post from
    /// (`captures/rust5/tapA-full.txt`, `probe610.txt`).
    ///
    /// The 613 half of this had a test and passed; the loop did not, and that
    /// is how a 610 nothing could parse survived a round of "news is fixed".
    /// The watcher here is told the group and the message id by the push and
    /// by nothing else — it never reads them out of the board — because that
    /// is the only information the vendor client has at that moment.
    #[test]
    fn a_613_is_answered_with_a_609_and_the_610_is_the_bare_record() {
        const REF_609: u32 = 0x0bad_c0de;
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));

        // The poster is class 0 and posts under a display name that is not its
        // login, so the two `u8` lengths at +0x1c and +0x1d cannot be swapped
        // without the assertion below noticing.
        let mut e = entry(&ha, "poster", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        e.name = "Post Er".to_string();
        let (uid_a, _) = state.admit(e).expect("admit a");
        // The watcher is class 1, may read, and has asked for nothing.
        let (uid_b, _) = state
            .admit(entry(&hb, "watcher", privileges::STOCK_USER))
            .expect("admit b");

        // Two groups, and the post goes in the **second**: in group 1 the
        // constant this file used to write at record +0x08 and the group id
        // are the same four bytes, which is precisely why nine captures
        // agreed with the constant.
        state
            .board_mut(|b| b.add_group("Filler".into(), String::new(), None))
            .expect("a fresh board has room");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        assert_ne!(gid, 1, "a group id of 1 cannot tell this test anything");
        assert!(state.board_mut(|b| b.set_group(
            gid,
            &news::NewsgroupInfo {
                group_id: gid,
                read_mask: news::class_mask(&[0, 1]),
                post_mask: news::class_mask(&[0]),
                ..Default::default()
            }
        )));

        // --- A posts ------------------------------------------------------
        let title = "the loop";
        let body = "a 613 is a prompt";
        let mut sess_a = session(&state, &ha, uid_a);
        sess_a.login = "poster".to_string();
        let hdr = header(news::op::POST_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess_a, &hdr, &news::build_post_news(gid, title, body), &mut r)
            .expect("dispatch the 611");

        // --- B takes the 613 and reads the two ids out of it ---------------
        let (push, notice) = rd_b.read_frame().expect("the watcher's 613");
        assert_eq!(push.msgtype, news::op::NEWS_MESSAGE_POSTED);
        assert_eq!(push.counter, 0, "a 613 is a push");
        let (Some(push_gid), Some(push_mid)) =
            (messages::be32(&notice, 0x00), messages::be32(&notice, 0x04))
        else {
            panic!("a 613 is twelve bytes");
        };
        assert_eq!(push_gid, gid);
        assert_eq!(
            push_mid,
            crate::state::FIRST_MESSAGE_ID,
            "a fresh group's first post is id 2 on a stock server"
        );

        // --- B answers it with a 609, exactly as the vendor client does ----
        let mut sess_b = session(&state, &hb, uid_b);
        sess_b.login = "watcher".to_string();
        let hdr609 = header(news::op::GET_NEWS_MESSAGE, REF_609);
        let mut r609 = Responder::new(&hb, &hdr609);
        let mut req = [0u8; 8];
        req[0..4].copy_from_slice(&push_gid.to_be_bytes());
        req[4..8].copy_from_slice(&push_mid.to_be_bytes());
        dispatch(&mut sess_b, &hdr609, &req, &mut r609).expect("dispatch the 609");

        // --- and draws the post from the 610 ------------------------------
        let (reply, payload) = rd_b.read_frame().expect("the 610");
        assert_eq!(reply.msgtype, news::op::NEWS_MESSAGE);
        assert_eq!(reply.counter, 1, "a 610 is a reply, not a push");
        assert_eq!(reply.field0, REF_609, "and it echoes the 609's reference");

        // The stamp is the only field this test cannot know, so it is read
        // back; every other byte below is written out.
        let when = state
            .board(|b| b.message(gid, push_mid).map(|m| m.timestamp))
            .expect("the post is stored");
        let mut want = vec![0u8; news::MESSAGE_RECORD_HEAD];
        want[0x00..0x08].copy_from_slice(&when.to_be_bytes());
        want[0x08..0x0c].copy_from_slice(&gid.to_be_bytes());
        want[0x0c..0x10].copy_from_slice(&push_mid.to_be_bytes());
        want[0x18..0x1a].copy_from_slice(&(body.len() as u16).to_be_bytes());
        want[0x1c] = 7; // "Post Er"
        want[0x1d] = 6; // "poster"
        want[0x1e] = title.len() as u8;
        want.extend_from_slice(b"Post Er");
        want.extend_from_slice(b"poster");
        want.extend_from_slice(title.as_bytes());
        want.extend_from_slice(body.as_bytes());
        want.resize(messages::round4(want.len()), 0);

        assert_eq!(
            payload.len(),
            72,
            "0x20 + 7 + 6 + 8 + 17, padded to 4 — a 610 carries no 608 header"
        );
        assert_eq!(payload, want, "the bare record, byte for byte");
        // Said again as a claim rather than as a consequence: this is the
        // pair of bytes the fix610 proxy had to rewrite before a vendor
        // client would draw anything.
        assert_eq!(
            messages::be32(&payload, 0x08),
            Some(gid),
            "record +0x08 is the group id, and it is not the constant 1"
        );

        quiet(&mut rd_b, "the 610 is the whole answer to a 609");
        // The poster took its own 613 and nothing else; it never asked.
        let (push_a, _) = rd_a.read_frame().expect("the poster's 613");
        assert_eq!(push_a.msgtype, news::op::NEWS_MESSAGE_POSTED);
        quiet(&mut rd_a, "no 610 goes out unasked");
    }

    #[test]
    fn a_603_is_the_0x40_byte_record_and_not_the_606_list_shape() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&h, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid, _) = state.admit(e).expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), "News".into(), None))
            .expect("a fresh board has room");
        let mut sess = session(&state, &h, uid);

        let hdr = header(news::op::GET_NEWSGROUP, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &gid.to_be_bytes(), &mut r).expect("dispatch");

        let (got, payload) = rd.read_frame().expect("read the 603");
        assert_eq!(got.msgtype, news::op::NEWSGROUP_INFO);
        assert_eq!(got.counter, 1);
        // `parse_newsgroup_info` refuses the Python's 606-shaped 603 outright,
        // so this is the check that we did not build that one (§5.1).
        let info = news::parse_newsgroup_info(&payload).expect("the 0x40-byte record");
        assert_eq!(info.group_id, gid);
        assert_eq!(info.name, "Announcements");
        assert_eq!(info.description, "News");
    }

    /// The demonstrated bypass. A private chat (200/216) carries `FULL_ACCESS`
    /// in all three masks, so gating 207 on the send mask alone let a user who
    /// had never joined the room speak into it — and `Audience::Chat` put the
    /// text in front of exactly the people who believed the room was theirs.
    #[test]
    fn a_207_into_a_room_the_speaker_never_joined_is_refused() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid_a, _) = state
            .admit(entry(&ha, "stranger", privileges::STOCK_USER))
            .expect("admit a");
        let (uid_b, _) = state
            .admit(entry(&hb, "owner", privileges::STOCK_USER))
            .expect("admit b");
        let mut sess = session(&state, &ha, uid_a);

        // B's own private room: open to every class, and A is not in it.
        let room = state.create_private_chat(uid_b).expect("room to spare");
        assert_eq!(
            state.with_user(uid_a, |u| u.chats.contains(&room.id)),
            Some(false),
            "the stranger never joined"
        );

        let hdr = header(op::SEND_CHAT_TEXT, REF);
        let mut body = room.id.to_be_bytes().to_vec();
        body.extend_from_slice(&[0u8; 8]);
        body.extend_from_slice(b"before");
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        let (got, payload) = rd_a.read_frame().expect("read the refusal");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF);
        assert_eq!(
            payload,
            messages::build_error(1, 20, op::SEND_CHAT_TEXT).to_vec(),
            "the same 1/20 a mask refusal sends, so the chat id space stays \
             unenumerable"
        );

        // The control that says the check does not simply refuse everything:
        // A joins and the same 207 goes through. The two lines differ, so if
        // the refused one had been delivered it would be the *first* frame B
        // reads.
        state.join_chat(uid_a, room.id).expect("the room is open to A's class");
        let mut second = room.id.to_be_bytes().to_vec();
        second.extend_from_slice(&[0u8; 8]);
        second.extend_from_slice(b"after");
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &second, &mut r).expect("dispatch");

        let (push, text) = rd_b.read_frame().expect("read the 208");
        assert_eq!(push.msgtype, op::RECV_CHAT_TEXT);
        assert_eq!(push.counter, 0);
        assert_eq!(&text[12..], b"after", "the refused line was never delivered");
    }

    // =======================================================================
    // the seven chat opcodes (§7.6, §7.11)
    // =======================================================================
    //
    // Every gate asserted here is a bit that was **measured** against a stock
    // 1.620 rather than read off a label — `captures/rust16/` — and the tests
    // are written so that a future change of gate fails them rather than
    // quietly widening the server. Each handler gets four: the success path,
    // the refusal for an account without the bit, a malformed payload, and —
    // for anything that pushes — who receives it and who does not, with an
    // idle observer session watching.

    /// A bitmap with one extra bit set, for the gate tests.
    fn plus(base: [u8; privileges::PERM_LEN], at: privileges::bit::Bit) -> [u8; privileges::PERM_LEN] {
        let mut p = base;
        p[at.0] |= at.1;
        p
    }

    /// A bitmap with one bit **cleared**.
    ///
    /// Needed more often than it looks, and the first draft of these tests did
    /// without it and passed for the wrong reason twice. The stock User class
    /// holds byte 4 = `0xf0`, which is *Can Send Messages*, *Can Create
    /// Private Chat* and *Can Set Chat Topic* already — so
    /// `two(privileges::STOCK_USER)` is not an account "without the bit" for
    /// 200 or for 209, and asserting a refusal against it asserts nothing. A
    /// gate test has to start from a bitmap that provably lacks the bit.
    fn minus(base: [u8; privileges::PERM_LEN], at: privileges::bit::Bit) -> [u8; privileges::PERM_LEN] {
        let mut p = base;
        p[at.0] &= !at.1;
        p
    }

    /// The stock User class with every bit of byte 4 cleared, so that a test
    /// adding one back is genuinely testing that one.
    fn no_chat_bits() -> [u8; privileges::PERM_LEN] {
        let mut p = privileges::STOCK_USER;
        p[4] = 0;
        p
    }

    /// Two logged-in sessions and the state they share: an actor and an idle
    /// observer, both in Public Chat, so a push that should reach nobody has
    /// somebody to fail to reach.
    struct Two {
        state: Arc<State>,
        ha: Arc<Handle>,
        hb: Arc<Handle>,
        rd_a: Conn,
        rd_b: Conn,
        uid_a: UserId,
        uid_b: UserId,
    }

    fn two(perms_a: [u8; privileges::PERM_LEN]) -> Two {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let rd_a = reader(client_a);
        let rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid_a, _) = state.admit(entry(&ha, "actor", perms_a)).expect("admit a");
        let (uid_b, _) = state
            .admit(entry(&hb, "observer", privileges::STOCK_USER))
            .expect("admit b");
        Two { state, ha, hb, rd_a, rd_b, uid_a, uid_b }
    }

    /// Put one request through `dispatch` on the actor's session.
    fn ask(ha: &Arc<Handle>, sess: &mut Session, op: u32, body: &[u8]) {
        let hdr = header(op, REF);
        let mut r = Responder::new(ha, &hdr);
        dispatch(sess, &hdr, body, &mut r).expect("dispatch");
    }

    /// The type-1 code on the next frame, or a panic naming what came instead.
    fn code(rd: &mut Conn, why: &str) -> (u16, u16) {
        let (h, payload) = rd.read_frame().unwrap_or_else(|e| panic!("{why}: {e}"));
        assert_eq!(h.msgtype, op::ERROR, "{why}: expected a type 1");
        assert_eq!(h.field0, REF, "{why}: a reply echoes its request's reference");
        assert_eq!(h.counter, 1, "{why}: a reply sets counter 1");
        (
            messages::be16(&payload, 0).expect("major"),
            messages::be16(&payload, 2).expect("minor"),
        )
    }

    /// The rooms one class can see, by name.
    fn listed(state: &State, class_id: ClassId, unrestricted: bool) -> Vec<String> {
        messages::parse_chat_list(&state.chat_list_payload(class_id, unrestricted))
            .chats
            .into_iter()
            .map(|c| c.name)
            .collect()
    }

    /// The 0x30-byte record a 217 or a 220 carries.
    fn record(info: &messages::ChatInfo) -> Vec<u8> {
        messages::build_chat_info(info)
    }

    // -- 217 Create Chat ----------------------------------------------------

    /// **The gate is byte 4 bit `0x04` and it is not a named neighbour.**
    ///
    /// An account holding every stock User privilege is refused; the same
    /// account plus that one bit creates the room. If somebody later "tidies"
    /// the gate onto `SEND_MESSAGES`, `CREATE_PRIVATE_CHAT` or
    /// `SET_CHAT_TOPIC` — the three labelled bits sharing byte 4, and the three
    /// a reader would reach for — the first half of this test starts passing
    /// for the wrong reason and the second half fails.
    #[test]
    fn creating_a_chat_needs_the_measured_bit_and_not_a_plausible_neighbour() {
        let Two { state, ha, rd_a, uid_a, .. } = two(no_chat_bits());
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        let body = record(&messages::ChatInfo {
            name: "Backstage".into(),
            description: "for the crew".into(),
            ..Default::default()
        });
        ask(&ha, &mut sess, records::op::CREATE_CHAT, &body);
        assert_eq!(code(&mut rd_a, "217 without the bit"), (1, 20));
        assert_eq!(state.public_chats().len(), 3, "and no room was made");

        // The three labelled bits of the same byte, one at a time: none of them
        // is the gate.
        for near in [
            privileges::bit::SEND_MESSAGES,
            privileges::bit::CREATE_PRIVATE_CHAT,
            privileges::bit::SET_CHAT_TOPIC,
            privileges::bit::JOIN_CHAT_ON_CONNECT,
        ] {
            state.update_user(uid_a, |u| u.perms = plus(no_chat_bits(), near));
            ask(&ha, &mut sess, records::op::CREATE_CHAT, &body);
            assert_eq!(
                code(&mut rd_a, "217 with a neighbouring bit"),
                (1, 20),
                "byte 4 bit {:#04x} is not the create/modify gate",
                near.1
            );
        }

        state.update_user(uid_a, |u| {
            u.perms = plus(no_chat_bits(), privileges::bit::CREATE_MODIFY_CHATS)
        });
        ask(&ha, &mut sess, records::op::CREATE_CHAT, &body);
        assert_eq!(code(&mut rd_a, "217 with the bit"), (0, 0), "a 0/0 ack, not a 215");
        assert!(listed(&state, 1, false).contains(&"Backstage".to_string()));
    }

    /// §7.6's response column says a 217 is answered with a "215 refresh". It
    /// is not — the creator gets a type-1 `0/0` and **every other session gets
    /// nothing at all** (`captures/rust15/c1-ops.txt` §1). The idle observer
    /// is what makes that assertable.
    #[test]
    fn a_217_pushes_nothing_to_anybody() {
        let Two { state, ha, rd_a, rd_b, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        ask(
            &ha,
            &mut sess,
            records::op::CREATE_CHAT,
            &record(&messages::ChatInfo {
                name: "Quiet".into(),
                ..Default::default()
            }),
        );
        assert_eq!(code(&mut rd_a, "the creator's ack"), (0, 0));
        quiet(&mut rd_a, "a 217 puts one frame on the creator's link and no more");
        quiet(&mut rd_b, "and nothing at all on anybody else's");
    }

    /// `1/2`, not this server's usual `1/10`: a stock server answers `1/2` to a
    /// short 217 and to one whose declared name length runs past the payload
    /// (`captures/rust16/g2-scope.txt` §4).
    #[test]
    fn a_malformed_217_is_1_2_and_not_1_10() {
        let Two { state, ha, rd_a, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        ask(&ha, &mut sess, records::op::CREATE_CHAT, &[0u8; 8]);
        assert_eq!(code(&mut rd_a, "a short 217"), (1, 2));

        let mut lying = vec![0u8; 0x30];
        lying[0x2a] = 200;
        lying.extend_from_slice(b"x");
        ask(&ha, &mut sess, records::op::CREATE_CHAT, &lying);
        assert_eq!(code(&mut rd_a, "a 217 whose name runs off the end"), (1, 2));
        assert_eq!(state.public_chats().len(), 3, "and nothing was created");
    }

    // -- 218 Get Chat and 220 Set Chat --------------------------------------

    /// §7.11's fetch-modify-send idiom, end to end: what 218 returns is what
    /// 220 takes back, and it moves the masks, both strings and the flags word.
    #[test]
    fn a_220_takes_back_what_a_218_returned_masks_flags_and_all() {
        let Two { state, ha, rd_a, rd_b, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        ask(&ha, &mut sess, records::op::GET_CHAT, &PUBLIC_CHAT.to_be_bytes());
        let (h, payload) = rd_a.read_frame().expect("read the 219");
        assert_eq!(h.msgtype, records::op::CHAT_INFO_RECORD);
        assert_eq!(h.counter, 1, "219 is a reply");
        let mut info = messages::parse_chat_info(&payload).expect("the 0x30-byte record");
        assert_eq!(info.chat_id, PUBLIC_CHAT);
        assert_eq!(info.name, "Public Chat");
        assert_eq!(info.join_mask, messages::CHAT_ALL_CLASSES);

        info.description = "edited".into();
        info.topic_mask = messages::CHAT_ADMIN_ONLY;
        info.flags = messages::CHAT_FLAG_VOICE as u16;
        ask(&ha, &mut sess, records::op::SET_CHAT, &record(&info));
        assert_eq!(code(&mut rd_a, "220"), (0, 0));
        quiet(&mut rd_b, "a 220 pushes nothing, not even to the room it edited");

        ask(&ha, &mut sess, records::op::GET_CHAT, &PUBLIC_CHAT.to_be_bytes());
        let (_, payload) = rd_a.read_frame().expect("read the second 219");
        let back = messages::parse_chat_info(&payload).expect("the record");
        assert_eq!(back.description, "edited");
        assert_eq!(back.topic_mask, messages::CHAT_ADMIN_ONLY);
        assert_eq!(back.flags, messages::CHAT_FLAG_VOICE as u16, "220 moves the flags word");
        assert_eq!(back.name, "Public Chat", "and left the name it was given");
    }

    /// The three refusals, all measured on one run of a stock server:
    /// `1/20` without the bit, `1/12` for an id that does not exist, `1/2` for
    /// a payload too short to hold one.
    #[test]
    fn the_218_and_220_refusals_are_1_20_then_1_12_then_1_2() {
        let Two { state, ha, rd_a, uid_a, .. } = two(privileges::STOCK_USER);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        ask(&ha, &mut sess, records::op::GET_CHAT, &PUBLIC_CHAT.to_be_bytes());
        assert_eq!(code(&mut rd_a, "218 without the bit"), (1, 20));
        ask(&ha, &mut sess, records::op::SET_CHAT, &record(&messages::ChatInfo::default()));
        assert_eq!(code(&mut rd_a, "220 without the bit"), (1, 20));

        state.update_user(uid_a, |u| {
            u.perms = plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS)
        });

        ask(&ha, &mut sess, records::op::GET_CHAT, &0xDEAD_BEEFu32.to_be_bytes());
        assert_eq!(code(&mut rd_a, "218 for a room that is not there"), (1, 12));
        ask(&ha, &mut sess, records::op::GET_CHAT, &[]);
        assert_eq!(code(&mut rd_a, "218 with no payload"), (1, 2));

        // A hand-built record with a zero chat id names no room, and 0 is never
        // a chat id here — so it is `1/12` and not a silent edit of something.
        ask(&ha, &mut sess, records::op::SET_CHAT, &record(&messages::ChatInfo::default()));
        assert_eq!(code(&mut rd_a, "220 naming chat 0"), (1, 12));
        ask(&ha, &mut sess, records::op::SET_CHAT, &[0u8; 8]);
        assert_eq!(code(&mut rd_a, "a short 220"), (1, 2));
    }

    // -- 201 Delete Chat ----------------------------------------------------

    /// 221 goes to the members of the deleted room and to **nobody else**.
    ///
    /// The observer is put in the room and taken out again between the two
    /// halves, so the same session proves both directions and no difference
    /// between two sessions can explain the result.
    #[test]
    fn a_201_pushes_221_to_the_rooms_members_and_to_nobody_else() {
        let Two { state, ha, rd_a, rd_b, uid_a, uid_b, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        let doomed = state
            .create_chat(Chat::new(0, "Doomed", ""))
            .expect("room to spare");
        let spared = state
            .create_chat(Chat::new(0, "Spared", ""))
            .expect("room to spare");
        state.join_chat(uid_b, doomed).expect("the observer joins");

        ask(&ha, &mut sess, records::op::DELETE_CHAT, &doomed.to_be_bytes());
        assert_eq!(code(&mut rd_a, "201"), (0, 0));
        quiet(&mut rd_a, "the deleter was not in the room, so it gets no 221");

        let (push, payload) = rd_b.read_frame().expect("the member's 221");
        assert_eq!(push.msgtype, records::op::CHAT_DELETED);
        assert_eq!(push.counter, 0, "221 is a push and carries the server's own reference");
        assert_eq!(messages::parse_chat_deleted(&payload), Some(doomed));
        assert_eq!(payload.len(), 8);

        // The other half: a room the observer is *not* in.
        ask(&ha, &mut sess, records::op::DELETE_CHAT, &spared.to_be_bytes());
        assert_eq!(code(&mut rd_a, "the second 201"), (0, 0));
        quiet(&mut rd_b, "a 221 for a room you were never in is not sent");
        assert_eq!(
            state.with_user(uid_b, |u| u.chats.contains(&doomed)),
            Some(false),
            "and the membership went with the room"
        );
    }

    /// §7.10/§7.11, `CONFIRMED` live: the stock Public Chat is refused, and
    /// with `1/20` rather than a code of its own.
    #[test]
    fn the_stock_public_chat_cannot_be_deleted() {
        let Two { state, ha, rd_a, rd_b, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        ask(&ha, &mut sess, records::op::DELETE_CHAT, &PUBLIC_CHAT.to_be_bytes());
        assert_eq!(code(&mut rd_a, "201 on Public Chat"), (1, 20));
        quiet(&mut rd_b, "a refused delete pushes no 221");
        assert!(state.chat(PUBLIC_CHAT).is_some());

        ask(&ha, &mut sess, records::op::DELETE_CHAT, &0xDEAD_BEEFu32.to_be_bytes());
        assert_eq!(code(&mut rd_a, "201 for a room that is not there"), (1, 12));
        ask(&ha, &mut sess, records::op::DELETE_CHAT, &[]);
        assert_eq!(code(&mut rd_a, "201 with no payload"), (1, 2));

        // The stock User class does lack byte 4 bit 0x04 — asserted from the
        // other direction in `state.rs`'s `the_behavioural_findings_stay_put`.
        state.update_user(uid_a, |u| u.perms = privileges::STOCK_USER);
        let doomed = state
            .create_chat(Chat::new(0, "Doomed", ""))
            .expect("room to spare");
        ask(&ha, &mut sess, records::op::DELETE_CHAT, &doomed.to_be_bytes());
        assert_eq!(code(&mut rd_a, "201 without the bit"), (1, 20));
        assert!(state.chat(doomed).is_some(), "and the room survived");
    }

    // -- 209 Set Chat Topic -------------------------------------------------

    /// A 209 produces a pushed 210 to **every member including the sender**,
    /// and no reply at all.
    ///
    /// The sender's own copy is the part worth asserting: `Audience::Chat`
    /// includes them, and a handler that used `ChatExcept` — the obvious
    /// choice, and what 205/206 use one function up — would leave the client
    /// that set the topic as the only one not showing it.
    #[test]
    fn a_209_pushes_210_to_every_member_including_the_setter_and_replies_to_nobody() {
        let Two { state, ha, rd_a, rd_b, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::SET_CHAT_TOPIC));
        let mut sess = session(&state, &ha, uid_a);
        state.update_user(uid_a, |u| u.name = "Alice".into());
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        ask(
            &ha,
            &mut sess,
            records::op::SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(PUBLIC_CHAT, "the topic"),
        );

        for (rd, who) in [(&mut rd_a, "the setter"), (&mut rd_b, "the other member")] {
            let (push, payload) = rd.read_frame().unwrap_or_else(|e| panic!("{who}: {e}"));
            assert_eq!(push.msgtype, records::op::CHAT_TOPIC_CHANGED, "{who}");
            assert_eq!(push.counter, 0, "{who}: 210 is a push, never a reply");
            let got = messages::parse_chat_topic(&payload).expect("the 0x1c-byte record");
            assert_eq!(got.chat_id, PUBLIC_CHAT);
            assert_eq!(got.user_id, uid_a);
            assert_eq!(got.topic, "the topic");
            // The Set Identity name, not the login: "tester" is what this
            // session's `login` says and it is not what the room calls her.
            assert_eq!(got.nickname, "Alice");
        }
        quiet(&mut rd_a, "a 209 is answered by the push and by no type-1");
        assert_eq!(state.chat(PUBLIC_CHAT).expect("the room").topic, "the topic");
    }

    // --- §7.10: the four requests that used to fall through to 1/20 --------

    /// 113 → a 114 carrying the host's OS, and **not** a second 105.
    #[test]
    fn a_113_is_answered_with_a_114_and_the_hosts_os() {
        let Two { state, ha, rd_a, uid_a, .. } = two(privileges::STOCK_USER);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        ask(&ha, &mut sess, GET_EXTRA_SERVER_INFO, b"");
        let (hdr, payload) = rd_a.read_frame().expect("a 114");
        assert_eq!(hdr.msgtype, EXTRA_SERVER_INFO);
        assert_eq!(hdr.field0, REF, "§8: a reply echoes the reference");
        assert_eq!(hdr.counter, 1, "§8: a reply's counter is 1");

        // §7.10's layout, read the way `impl/kdx`'s own parser reads it: a
        // `u8` at +0x2c and the string at +0x30.
        let n = payload[0x2c] as usize;
        assert_eq!(payload.len(), 0x30 + n, "the record is header plus string");
        let os = messages::text(&payload[0x30..0x30 + n]);
        assert_eq!(os, os_description());
        assert!(!os.is_empty(), "a 114 with no OS says nothing at all");
        // On the machine this port is developed on that is the kernel and its
        // release, which is the shape the vendor sends. Elsewhere it is the
        // target's own name, and both are non-empty, so the assertion above is
        // the portable half and this is the specific one.
        #[cfg(target_os = "linux")]
        assert!(os.starts_with("Linux "), "{os:?}");

        // No type-1 beside it: `pump`'s rule is one answer per request.
        quiet(&mut rd_a, "a 114 is the whole answer to a 113");
    }

    /// 115 → 116, carrying the address the **connection** came from.
    #[test]
    fn a_115_answers_with_the_address_this_connection_came_from() {
        let Two { state, ha, rd_a, uid_a, .. } = two(privileges::STOCK_USER);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        ask(&ha, &mut sess, GET_MY_ADDRESS, b"");
        let (hdr, payload) = rd_a.read_frame().expect("a 116");
        assert_eq!(hdr.msgtype, records::op::YOUR_ADDRESS);
        assert_eq!(hdr.counter, 1);
        // `u8` length, then the string (§7.10).
        let n = payload[0] as usize;
        assert_eq!(payload.len(), 1 + n);
        let said = messages::text(&payload[1..1 + n]);
        assert_eq!(said, format!("{}:{}", sess.addr.ip(), sess.addr.port()));
        // The point of the message: it is what the *server* sees, so a peer
        // behind NAT learns something it could not know. A loopback pair is
        // still 127.0.0.1, which is what makes this checkable at all.
        assert!(said.starts_with("127.0.0.1:"), "{said}");
        quiet(&mut rd_a, "a 116 is the whole answer to a 115");
    }

    /// 180 → 181, then the log so far as 183 pushes, then the live ones.
    ///
    /// The last part is the point: `State::say` has been pushing 183s to an
    /// empty set of watchers since the daemon was written, because 180 was not
    /// dispatched and nothing could join.
    #[test]
    fn a_180_replays_the_log_and_then_receives_it_live() {
        let perms = plus(privileges::STOCK_USER, privileges::bit::VIEW_SERVER_HISTORY);
        let Two { state, ha, rd_a, rd_b, uid_a, .. } = two(perms);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        // Three lines before anybody is watching. Distinct lengths, so a wrong
        // stride in the record cannot walk correctly by coincidence.
        for line in ["up", "a login", "a refusal, at length"] {
            state.say(line);
        }
        quiet(&mut rd_a, "nothing is pushed before a 180");

        ask(&ha, &mut sess, SERVER_HISTORY_JOIN, b"");
        let (hdr, payload) = rd_a.read_frame().expect("a 181");
        assert_eq!(hdr.msgtype, records::op::HISTORY_JOINED);
        assert_eq!(hdr.field0, REF, "§8: the 181 answers the 180");
        assert_eq!(hdr.counter, 1);
        assert!(payload.is_empty(), "181 is empty");

        // The replay: oldest first, each its own push.
        for want in ["up", "a login", "a refusal, at length"] {
            let (h, p) = rd_a.read_frame().expect("a replayed 183");
            assert_eq!(h.msgtype, records::op::HISTORY_ADDED);
            assert_eq!(h.counter, 0, "§8: a history line is a push, not a reply");
            // §7.10's record: a `u64be` at +0x00, a `u16be` length at +0x14,
            // the text at +0x18. Measured, not assumed — the length is read
            // and the payload is required to end exactly there.
            let n = messages::be16(&p, 0x14).expect("the length") as usize;
            assert_eq!(p.len(), 0x18 + n, "the 183 walk lands on the end");
            assert_eq!(messages::text(&p[0x18..0x18 + n]), want);
            assert!(messages::be64(&p, 0).expect("a timestamp") > 0);
        }
        quiet(&mut rd_a, "the replay is bounded by what was held");

        // And now live, through the same path every refusal in `main.rs` uses.
        state.say("something happened afterwards");
        let (h, p) = rd_a.read_frame().expect("a live 183");
        assert_eq!(h.msgtype, records::op::HISTORY_ADDED);
        let n = messages::be16(&p, 0x14).expect("the length") as usize;
        assert_eq!(messages::text(&p[0x18..0x18 + n]), "something happened afterwards");

        // The other session never asked, and gets none of it.
        quiet(&mut rd_b, "the history goes to watchers and to nobody else");
    }

    /// 182 stops it, and needs no privilege to do so.
    #[test]
    fn a_182_unsubscribes_in_silence_even_without_the_bit() {
        let perms = plus(privileges::STOCK_USER, privileges::bit::VIEW_SERVER_HISTORY);
        let Two { state, ha, rd_a, uid_a, .. } = two(perms);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        ask(&ha, &mut sess, SERVER_HISTORY_JOIN, b"");
        rd_a.read_frame().expect("the 181");
        state.say("while watching");
        rd_a.read_frame().expect("a 183");

        // Take the privilege away *before* the 182, which is the case the
        // handler is deliberately ungated for: refusing the unsubscribe would
        // leave the account subscribed to what it may no longer see.
        state.update_user(uid_a, |u| {
            u.perms = minus(u.perms, privileges::bit::VIEW_SERVER_HISTORY)
        });
        let mut sess = session(&state, &ha, uid_a);
        ask(&ha, &mut sess, SERVER_HISTORY_LEAVE, b"");
        quiet(&mut rd_a, "§7.10: a 182 has no response at all, not even 0/0");

        state.say("after leaving");
        quiet(&mut rd_a, "and nothing more arrives");
    }

    /// The gate on 180, and the shape of the refusal.
    #[test]
    fn a_180_without_view_server_history_is_1_20_and_subscribes_to_nothing() {
        let perms = minus(privileges::STOCK_USER, privileges::bit::VIEW_SERVER_HISTORY);
        assert!(
            !privileges::has_bit(&perms, privileges::bit::VIEW_SERVER_HISTORY),
            "the stock User class must not already hold the bit, or this \
             test asserts nothing"
        );
        let Two { state, ha, rd_a, uid_a, .. } = two(perms);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        state.say("a line this account may not see");
        ask(&ha, &mut sess, SERVER_HISTORY_JOIN, b"");
        assert_eq!(code(&mut rd_a, "a 180 without the bit"), (1, 20));
        // Refused *before* the subscribe, so the replay never happens and
        // neither does anything live.
        quiet(&mut rd_a, "a refused 180 replays nothing");
        state.say("nor this one");
        quiet(&mut rd_a, "and subscribes to nothing");
    }

    /// The refusals, and they are **not all the same shape**: `1/20` for the
    /// two privilege failures and total silence for the three "there is
    /// nothing to do here" ones. Measured that way, and kept that way.
    #[test]
    fn a_209_refuses_with_1_20_or_with_silence_depending_which_thing_is_wrong() {
        // **Not `STOCK_USER`**: that class already carries *Can Set Chat
        // Topic*, so a "without the bit" assertion against it would pass by
        // never refusing anything.
        let Two { state, ha, rd_a, rd_b, uid_a, .. } =
            two(minus(privileges::STOCK_USER, privileges::bit::SET_CHAT_TOPIC));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        // No *Can Set Chat Topic*: 1/20.
        ask(
            &ha,
            &mut sess,
            records::op::SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(PUBLIC_CHAT, "nope"),
        );
        assert_eq!(code(&mut rd_a, "209 without the bit"), (1, 20));
        quiet(&mut rd_b, "and no 210 went out");

        state.update_user(uid_a, |u| {
            u.perms = plus(privileges::STOCK_USER, privileges::bit::SET_CHAT_TOPIC)
        });

        // A payload too short to parse: silence, not a type-1. This is the
        // case the dispatcher's "everything unanswered gets a 0/0" rule would
        // otherwise turn into an ack.
        ask(&ha, &mut sess, records::op::SET_CHAT_TOPIC, &[0u8; 4]);
        quiet(&mut rd_a, "a 209 too short to parse is answered by nothing at all");

        // A room that does not exist: silence.
        ask(
            &ha,
            &mut sess,
            records::op::SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(0xDEAD_BEEF, "nowhere"),
        );
        quiet(&mut rd_a, "a 209 for a room that is not there is answered by nothing");

        // A room that exists and that this session never joined: silence, and
        // **not** the 1/20 a 211 gives for the same condition.
        let elsewhere = state
            .create_chat(Chat::new(0, "Elsewhere", ""))
            .expect("room to spare");
        ask(
            &ha,
            &mut sess,
            records::op::SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(elsewhere, "from outside"),
        );
        quiet(&mut rd_a, "a 209 from a non-member is answered by nothing");
        assert_eq!(state.chat(elsewhere).expect("the room").topic, "");
    }

    /// **The third mask, and the reason this round could measure it at all.**
    ///
    /// `topic_mask` at `+0x1c` spent two rounds as `LIKELY, by elimination
    /// only`, because the only non-administrator account a stock server ships
    /// is refused 209 by the *account* privilege before any room's mask is
    /// consulted. An account that carries the privilege and nothing else is
    /// what isolates it — and that is exactly the session this test builds.
    ///
    /// The room admits this class through `read_mask` and `send_mask` and
    /// excludes it at `+0x1c` alone, so a server that crossed the three masks
    /// would pass the two halves in the wrong order.
    #[test]
    fn the_topic_mask_refuses_a_class_the_other_two_masks_admit() {
        let Two { state, ha, rd_a, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::SET_CHAT_TOPIC));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        // The session's class is 1; bit 31 is class 0, so this admits class 0
        // only at +0x1c and everybody at the other two.
        let closed = state
            .create_chat(Chat {
                topic_mask: messages::CHAT_ADMIN_ONLY,
                ..Chat::new(0, "Closed topic", "")
            })
            .expect("room to spare");
        state.join_chat(uid_a, closed).expect("read_mask admits this class");
        ask(
            &ha,
            &mut sess,
            records::op::SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(closed, "not yours to set"),
        );
        assert_eq!(code(&mut rd_a, "209 against the topic mask"), (1, 20));
        assert_eq!(state.chat(closed).expect("the room").topic, "");

        // The control: the same session, the same privilege, a room that names
        // its class at +0x1c.
        let open = state
            .create_chat(Chat::new(0, "Open topic", ""))
            .expect("room to spare");
        state.join_chat(uid_a, open).expect("open to everybody");
        ask(
            &ha,
            &mut sess,
            records::op::SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(open, "mine to set"),
        );
        let (push, _) = rd_a.read_frame().expect("the 210");
        assert_eq!(push.msgtype, records::op::CHAT_TOPIC_CHANGED);
        assert_eq!(state.chat(open).expect("the room").topic, "mine to set");
    }

    // -- 211 Chat Invite ----------------------------------------------------

    /// A 212 on each invitee's link, and **nothing whatever on the
    /// inviter's** — not a `0/0`, not a copy of the invitation.
    #[test]
    fn a_211_puts_a_212_on_the_invitees_link_and_nothing_on_the_inviters() {
        let Two { state, ha, rd_a, rd_b, uid_a, uid_b, .. } = two(privileges::STOCK_USER);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        let room = state
            .create_chat(Chat::new(0, "Backstage", ""))
            .expect("room to spare");
        state.join_chat(uid_a, room).expect("the inviter joins");

        // The inviter names itself as well as the observer. A stock server
        // invites neither the inviter nor anybody already in the room.
        ask(
            &ha,
            &mut sess,
            records::op::CHAT_INVITE,
            &messages::build_chat_invite(room, &[uid_a, uid_b]),
        );
        quiet(&mut rd_a, "a 211 puts nothing at all on the inviter's link");

        let (push, payload) = rd_b.read_frame().expect("the invitee's 212");
        assert_eq!(push.msgtype, records::op::CHAT_INVITATION);
        assert_eq!(push.counter, 0, "212 is a push");
        let inv = messages::parse_chat_invitation(&payload).expect("the 0x1c-byte record");
        assert_eq!(inv.chat_id, room);
        assert_eq!(inv.inviter_id, uid_a);
        assert_eq!(inv.name, "Backstage");
        assert_eq!(inv.serial, 1, "one invitation actually sent, not the two named");
        quiet(&mut rd_b, "and exactly one");

        // Somebody already in the room is not invited again.
        state.join_chat(uid_b, room).expect("the observer joins");
        ask(
            &ha,
            &mut sess,
            records::op::CHAT_INVITE,
            &messages::build_chat_invite(room, &[uid_b]),
        );
        quiet(&mut rd_b, "a member is not invited to the room it is in");
        quiet(&mut rd_a, "and the inviter still hears nothing");
    }

    /// 211 needs **membership** and no privilege bit at all, and it refuses a
    /// non-member with `1/20` — where a 209 in the same position is silent.
    /// The two were measured on the same account in the same run and they
    /// really do disagree, so neither is normalised to the other.
    #[test]
    fn a_211_from_a_non_member_is_1_20_where_a_209_is_silent() {
        let Two { state, ha, rd_a, rd_b, uid_a, uid_b, .. } = two(privileges::STOCK_USER);
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        let elsewhere = state
            .create_chat(Chat::new(0, "Elsewhere", ""))
            .expect("room to spare");
        ask(
            &ha,
            &mut sess,
            records::op::CHAT_INVITE,
            &messages::build_chat_invite(elsewhere, &[uid_b]),
        );
        assert_eq!(code(&mut rd_a, "211 from a non-member"), (1, 20));
        quiet(&mut rd_b, "and nobody was invited");

        // Under 0x10 bytes is `1/2`.
        ask(&ha, &mut sess, records::op::CHAT_INVITE, &[0u8; 8]);
        assert_eq!(code(&mut rd_a, "a short 211"), (1, 2));

        // A well-formed 211 naming a user id that does not exist is silence,
        // not an error: the id simply drops out of the list.
        state.join_chat(uid_a, elsewhere).expect("now a member");
        ask(
            &ha,
            &mut sess,
            records::op::CHAT_INVITE,
            &messages::build_chat_invite(elsewhere, &[0x7FFF_0001]),
        );
        quiet(&mut rd_a, "a 211 naming nobody is answered by nothing");
        quiet(&mut rd_b, "and reaches nobody");
    }

    // -- 200 Create Private Chat --------------------------------------------

    /// 216 **is a 203 Chat Window Info record with a zero timestamp**, and the
    /// creator is already in the room.
    #[test]
    fn a_200_answers_a_203_shaped_216_with_its_creator_already_inside() {
        let Two { state, ha, rd_a, rd_b, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_PRIVATE_CHAT));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;
        let mut rd_b = rd_b;

        ask(&ha, &mut sess, records::op::CREATE_PRIVATE_CHAT, &[]);
        let (h, payload) = rd_a.read_frame().expect("the 216");
        assert_eq!(h.msgtype, records::op::PRIVATE_CHAT);
        assert_eq!(h.counter, 1, "216 is a reply to the 200");
        let win = messages::parse_private_chat(&payload).expect("a 203-shaped record");
        assert_eq!(win.timestamp, 0, "§6.9: the timestamp is zero on a 216");
        assert_eq!(win.members, vec![uid_a], "the creator is already in it");
        assert_eq!(win.name, "Private 1");
        quiet(&mut rd_b, "a 200 tells nobody else anything");

        assert_eq!(
            state.with_user(uid_a, |u| u.chats.contains(&win.chat_id)),
            Some(true)
        );
        // This server's divergence, argued at `state::Chat::private`: a stock
        // server lists the room in everybody's 215 and this one lists it in
        // nobody's.
        assert!(!listed(&state, 1, true).contains(&"Private 1".to_string()));

        // *Can Create Private Chat* is in the stock User class, so it has to
        // be taken away explicitly rather than by resetting to that class.
        state.update_user(uid_a, |u| {
            u.perms = minus(privileges::STOCK_USER, privileges::bit::CREATE_PRIVATE_CHAT)
        });
        ask(&ha, &mut sess, records::op::CREATE_PRIVATE_CHAT, &[]);
        assert_eq!(code(&mut rd_a, "200 without the bit"), (1, 20));
    }

    // -- 214 Get Chat List, now that 217 can narrow a room ------------------

    /// A room whose `read_mask` excludes a class is **absent from that class's
    /// own 215**, and present in the list of somebody holding the create/modify
    /// bit — which is what stops an operator losing the room it just made.
    #[test]
    fn the_215_hides_a_room_this_class_may_not_join_and_shows_it_to_its_operator() {
        let Two { state, ha, rd_a, uid_a, .. } = two(plus(privileges::STOCK_USER, privileges::bit::CREATE_MODIFY_CHATS));
        let mut sess = session(&state, &ha, uid_a);
        let mut rd_a = rd_a;

        ask(
            &ha,
            &mut sess,
            records::op::CREATE_CHAT,
            &record(&messages::ChatInfo {
                name: "Admins only".into(),
                join_mask: messages::CHAT_ADMIN_ONLY,
                send_mask: messages::CHAT_ADMIN_ONLY,
                topic_mask: messages::CHAT_ADMIN_ONLY,
                ..Default::default()
            }),
        );
        assert_eq!(code(&mut rd_a, "217"), (0, 0));

        // Class 1 is not class 0, so the mask excludes it.
        assert!(!listed(&state, 1, false).contains(&"Admins only".to_string()));
        assert!(listed(&state, 0, false).contains(&"Admins only".to_string()));
        assert!(
            listed(&state, 1, true).contains(&"Admins only".to_string()),
            "the create/modify bit is exempt from the filter, as a stock server is"
        );

        // And the list the actor actually receives is the exempt one, because
        // this session holds the bit. The Admin Lounge comes with it.
        ask(&ha, &mut sess, GET_CHAT_LIST, &[]);
        let (h, payload) = rd_a.read_frame().expect("the 215");
        assert_eq!(h.msgtype, records::op::CHAT_LIST);
        assert_eq!(h.counter, 1, "215 is a reply and never a push");
        let list = messages::parse_chat_list(&payload);
        assert!(list.desync.is_none(), "records are 4-byte aligned: {:?}", list.desync);
        assert_eq!(list.count as usize, list.chats.len());
        assert!(list.chats.iter().any(|c| c.name == "Admins only"));
        // The member count §6.8 had inside its "14 bytes ??".
        let public = list.chats.iter().find(|c| c.chat_id == PUBLIC_CHAT).expect("stock room");
        assert_eq!(public.members, 2, "both sessions are in Public Chat");
        let voice = list.chats.iter().find(|c| c.name == "Voice Chat").expect("stock room");
        assert!(voice.is_voice(), "the stock Voice Chat carries the flag it is named for");
    }

    /// 400 fans out to nobody, so it was outside the budget — but a 20-byte
    /// request is a `readdir` plus a `stat` per entry, 0.12 s measured on a
    /// 40 000-entry folder, repeatable as fast as the answers come back.
    #[test]
    fn a_400_is_metered_even_though_it_fans_out_to_nobody() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        sess.budget.tokens = 0.0;
        sess.budget.last = Instant::now();
        sess.budget.warn.at = Some(Instant::now());

        let hdr = header(files::op::GET_FILE_LIST, REF);
        let mut r = Responder::new(&h, &hdr);
        // The empty payload is the share root, so nothing but the budget can
        // refuse this one.
        dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");

        let (got, payload) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.field0, REF, "even a refusal echoes the reference");
        assert_eq!(got.counter, 1);
        assert_eq!(
            payload,
            messages::build_error(4, 119, files::op::GET_FILE_LIST).to_vec()
        );
    }

    /// 600 was in no dispatch table, so no client could create a newsgroup at
    /// all. It now answers the way a stock server answers — a type-1 `0/0` and
    /// no 606 to anybody — while still storing the whole 0x40-byte record,
    /// which `impl/kdxsrv` does not.
    #[test]
    fn a_600_creates_the_group_acks_0_0_and_pushes_nothing() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&ha, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid_a, _) = state.admit(e).expect("admit a");
        let (_uid_b, _) = state
            .admit(entry(&hb, "watcher", privileges::STOCK_USER))
            .expect("admit b");
        let mut sess = session(&state, &ha, uid_a);

        // The §7.6 record as the vendor's New Newsgroup dialog fills it in:
        // id 0, 200 KB of archive, everyone reads, classes 0 and 1 post.
        let spec = news::NewsgroupSpec {
            group_id: 0,
            name: "Notices".to_string(),
            description: "What is going on".to_string(),
            archive_kb: 200,
            read_mask: news::READ_ALL,
            post_mask: news::class_mask(&[0, 1]),
            unknown_30: 0,
        };
        let hdr = header(news::op::CREATE_NEWSGROUP, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &news::build_newsgroup(&spec), &mut r).expect("dispatch");

        // The answer is the type-1 `0/0`, naming 600 — `00 00 00 00 00 00 02
        // 58`, the eight bytes a stock server sends — and that is all: this
        // test used to read a 606 reply here and a 606 push on the watcher's
        // link, and a stock server sends neither.
        let (got, body) = rd_a.read_frame().expect("read the ack");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(0, 0, news::op::CREATE_NEWSGROUP).to_vec()
        );
        assert_eq!(body, vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x58]);
        quiet(&mut rd_a, "a 600 is answered with the type-1 and nothing else");
        quiet(&mut rd_b, "a create reaches nobody but the creator");

        // The creator finds its new group the way the vendor client has to:
        // by asking. The id is the server's, never the record's.
        let hdr = header(news::op::GET_NEWSGROUP_LIST, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &[], &mut r).expect("dispatch");
        let (got, payload) = rd_a.read_frame().expect("read the 606");
        assert_eq!(got.msgtype, news::op::NEWSGROUP_LIST);
        assert_eq!(got.counter, 1);
        let listed = news::parse_newsgroup_list(&payload);
        let g = listed
            .groups
            .iter()
            .find(|g| g.name == "Notices")
            .expect("the new group is in the 606");
        assert_ne!(g.group_id, 0, "a create sends id 0 and the server picks");

        // The **whole** record round-trips, not just the two strings:
        // `impl/kdxsrv` keeps neither bitmap nor the archive size at all.
        let info = state
            .board(|b| b.group(g.group_id).map(|g| g.info()))
            .expect("the group was stored");
        assert_eq!(info.description, "What is going on");
        assert_eq!(info.archive_kb, 200);
        assert_eq!(info.read_mask, news::READ_ALL);
        assert_eq!(info.post_mask, news::class_mask(&[0, 1]));
        // §7.6: a client's `+0x30` is discarded and reads back as 0.
        assert_eq!(info.unknown_30, 0);
    }

    #[test]
    fn a_600_without_the_bit_is_1_20_and_creates_nothing() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        let before = state.board(|b| b.len());

        let hdr = header(news::op::CREATE_NEWSGROUP, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &news::build_create_newsgroup("mine", ""), &mut r)
            .expect("dispatch");

        let (got, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(1, 20, news::op::CREATE_NEWSGROUP).to_vec()
        );
        assert_eq!(state.board(|b| b.len()), before, "nothing was created");
    }

    /// A 600 naming a group that exists must not replace it: `Board::add_group`
    /// inserts *by* id, so honouring the record's `+0x00` would delete every
    /// post in the named group with no 601 and no trace.
    #[test]
    fn a_600_cannot_overwrite_an_existing_group_by_naming_its_id() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&h, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid, _) = state.admit(e).expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        state
            .board_mut(|b| {
                b.post(
                    gid,
                    Post {
                        id: 0,
                        group_id: gid,
                        timestamp: messages::kdx_now(),
                        from: "admin".into(),
                        login: "admin".into(),
                        title: "keep me".into(),
                        body: "please".into(),
                    },
                )
            })
            .expect("the group takes a post");
        let mut sess = session(&state, &h, uid);

        let hdr = header(news::op::CREATE_NEWSGROUP, REF);
        let mut r = Responder::new(&h, &hdr);
        let body = news::build_newsgroup(&news::NewsgroupSpec {
            group_id: gid,
            name: "Hijack".to_string(),
            ..Default::default()
        });
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");
        let _ = rd.read_frame().expect("a frame came back");

        let kept = state.board(|b| {
            b.group(gid)
                .map(|g| (g.name.clone(), g.messages.len()))
        });
        assert_eq!(
            kept,
            Some(("Announcements".to_string(), 1)),
            "the named group keeps its name and its post"
        );
        assert_eq!(state.board(|b| b.len()), 2, "the create made a new group instead");
    }

    // -- 604 Set Newsgroup, 601 Delete Newsgroup, 612 Delete News Message ---

    /// Seed a post without going through 611, so a test can set the login on it.
    fn seed(state: &Arc<State>, gid: u32, login: &str, title: &str) -> u32 {
        state
            .board_mut(|b| {
                b.post(
                    gid,
                    Post {
                        id: 0,
                        group_id: gid,
                        timestamp: messages::kdx_now(),
                        from: login.to_string(),
                        login: login.to_string(),
                        title: title.to_string(),
                        body: "body".to_string(),
                    },
                )
            })
            .expect("the group takes a post")
    }

    /// 604 end to end: the record the vendor's *Edit Newsgroup* dialog sends,
    /// the answer it gets, the refresh everybody gets, and the same record read
    /// back through 602/603.
    ///
    /// The masks are the vendor's own bytes. Its dialog set to *read {0,1,2},
    /// post {1}* puts `e0000000` at `+0x18` and `40000000` at `+0x1c`, and the
    /// server acks with a type-1 `0/0` naming `0x25c` (§7.6). Before this
    /// handler existed the same 604 came back `1/20` from the `_ =>` fallback,
    /// so *Edit Newsgroup* could not save anything at all.
    #[test]
    fn a_604_stores_the_whole_record_acks_0_0_and_pushes_nothing() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&ha, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid_a, _) = state.admit(e).expect("admit a");
        let (_uid_b, _) = state
            .admit(entry(&hb, "watcher", privileges::STOCK_USER))
            .expect("admit b");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), "before".into(), None))
            .expect("a fresh board has room");
        let mut sess = session(&state, &ha, uid_a);

        let body = news::build_newsgroup(&news::NewsgroupSpec {
            group_id: gid,
            name: "Notices".to_string(),
            description: "renamed by the dialog".to_string(),
            archive_kb: 77,
            read_mask: news::class_mask(&[0, 1, 2]),
            post_mask: news::class_mask(&[1]),
            unknown_30: 0,
        });
        // What the vendor client puts on the wire, asserted before it is sent:
        // two `u32be` words at `+0x18` and `+0x1c`, bit 31 = class 0 (§7.6).
        assert_eq!(messages::be32(&body, 0x18), Some(0xe000_0000));
        assert_eq!(messages::be32(&body, 0x1c), Some(0x4000_0000));

        let hdr = header(news::op::SET_NEWSGROUP, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        // The answer is the type-1 `0/0`, echoing the reference with counter 1
        // — and its payload is the vendor's own eight bytes, opcode included.
        let (got, payload) = rd_a.read_frame().expect("read the ack");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(payload, vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x5c]);
        assert_eq!(
            payload,
            messages::build_error(0, 0, news::op::SET_NEWSGROUP).to_vec()
        );

        // And that is the whole of it. This test used to read a 606 refresh
        // here, on the editor's link and on the watcher's, on the reasoning
        // that a rename has to reach another administrator's open news window
        // somehow. A stock server sends neither (the banner above
        // `news_audience`): the other window learns about the rename when its
        // user presses refresh and his client sends a 605.
        quiet(&mut rd_a, "a 604 is answered with the type-1 and nothing else");
        quiet(&mut rd_b, "a 604 reaches nobody but the editor");

        // Read back the way the dialog reads it: 602 → 603, the same 0x40-byte
        // record, with both masks where §7.6 puts them.
        let hdr = header(news::op::GET_NEWSGROUP, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess, &hdr, &gid.to_be_bytes(), &mut r).expect("dispatch");
        let (got, payload) = rd_a.read_frame().expect("read the 603");
        assert_eq!(got.msgtype, news::op::NEWSGROUP_INFO);
        assert_eq!(messages::be32(&payload, 0x18), Some(0xe000_0000));
        assert_eq!(messages::be32(&payload, 0x1c), Some(0x4000_0000));
        let back = news::parse_newsgroup_info(&payload).expect("the 0x40-byte record");
        assert_eq!(back.group_id, gid);
        assert_eq!(back.name, "Notices");
        assert_eq!(back.description, "renamed by the dialog");
        assert_eq!(back.archive_kb, 77);
        assert_eq!(back.read_mask, 0xe000_0000);
        assert_eq!(back.post_mask, 0x4000_0000);
        // §7.6: a client's `+0x30` is discarded and reads back as 0.
        assert_eq!(back.unknown_30, 0);
    }

    /// The two refusals a 604 can get, and they are different answers: `1/20`
    /// for an account that may not edit groups, `3/104` for an id that names
    /// none. Order matters — the gate is tested first, so `3/104` never tells a
    /// stranger which ids exist.
    #[test]
    fn a_604_is_1_20_without_the_bit_and_3_104_for_an_id_that_names_nothing() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        let mut sess = session(&state, &h, uid);

        let edit = |gid: u32| {
            news::build_newsgroup(&news::NewsgroupSpec {
                group_id: gid,
                name: "Hijacked".to_string(),
                ..Default::default()
            })
        };

        // Without the bit: `1/20`, and the group is untouched.
        let hdr = header(news::op::SET_NEWSGROUP, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &edit(gid), &mut r).expect("dispatch");
        let (got, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(1, 20, news::op::SET_NEWSGROUP).to_vec()
        );
        assert_eq!(
            state.board(|b| b.group(gid).map(|g| g.name.clone())),
            Some("Announcements".to_string()),
            "a refused 604 changes nothing"
        );

        // With the bit but no such group: `3/104`, not `1/20`.
        state.update_user(uid, |u| u.perms = privileges::STOCK_ADMINISTRATOR);
        let hdr = header(news::op::SET_NEWSGROUP, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &edit(0x7fff_ffff), &mut r).expect("dispatch");
        let (got, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(3, 104, news::op::SET_NEWSGROUP).to_vec()
        );

        // And a 604 carrying a create's id 0 is that same "no such group",
        // never a create: `Board` hands out ids from 1.
        let before = state.board(|b| b.len());
        let hdr = header(news::op::SET_NEWSGROUP, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &edit(0), &mut r).expect("dispatch");
        let (_, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(
            body,
            messages::build_error(3, 104, news::op::SET_NEWSGROUP).to_vec()
        );
        assert_eq!(state.board(|b| b.len()), before, "nothing was created");
    }

    /// 601 takes the group and its posts and answers `0/0` — and pushes
    /// nothing, to anybody; without the bit it takes nothing at all.
    #[test]
    fn a_601_deletes_the_group_acks_pushes_nothing_and_is_1_20_without_the_bit() {
        let (client_a, server_a) = pair();
        let (client_b, server_b) = pair();
        let ha = handle(server_a, 1, 0);
        let hb = handle(server_b, 2, 0);
        let mut rd_a = reader(client_a);
        let mut rd_b = reader(client_b);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&ha, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid_a, _) = state.admit(e).expect("admit a");
        let (uid_b, _) = state
            .admit(entry(&hb, "watcher", privileges::STOCK_USER))
            .expect("admit b");
        let gid = state
            .board_mut(|b| b.add_group("Doomed".into(), String::new(), None))
            .expect("a fresh board has room");
        seed(&state, gid, "admin", "goes with it");
        let mut sess_b = session(&state, &hb, uid_b);

        // The watcher has no bit: refused, and the group survives.
        let hdr = header(news::op::DELETE_NEWSGROUP, REF);
        let mut r = Responder::new(&hb, &hdr);
        dispatch(&mut sess_b, &hdr, &gid.to_be_bytes(), &mut r).expect("dispatch");
        let (got, body) = rd_b.read_frame().expect("read the refusal");
        assert_eq!(
            body,
            messages::build_error(1, 20, news::op::DELETE_NEWSGROUP).to_vec()
        );
        assert_eq!(got.counter, 1);
        assert!(state.board(|b| b.group(gid).is_some()), "the group survives");

        // The administrator's 601: `0/0`, and that is all that goes out.
        let mut sess_a = session(&state, &ha, uid_a);
        let hdr = header(news::op::DELETE_NEWSGROUP, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess_a, &hdr, &gid.to_be_bytes(), &mut r).expect("dispatch");

        let (got, body) = rd_a.read_frame().expect("read the ack");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            body,
            messages::build_error(0, 0, news::op::DELETE_NEWSGROUP).to_vec()
        );
        quiet(&mut rd_a, "a 601 is answered with the type-1 and nothing else");
        quiet(&mut rd_b, "a 601 reaches nobody but the deleter");
        assert!(state.board(|b| b.group(gid).is_none()));

        // The group really is out of the list — the 606 that used to be pushed
        // here was correct, it simply is not a frame the vendor sends. A
        // client that wants the new list asks for it.
        let hdr = header(news::op::GET_NEWSGROUP_LIST, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess_a, &hdr, &[], &mut r).expect("dispatch");
        let (got, list) = rd_a.read_frame().expect("read the 606");
        assert_eq!(got.msgtype, news::op::NEWSGROUP_LIST);
        assert_eq!(got.counter, 1, "605 is answered with a reply");
        assert!(
            !news::parse_newsgroup_list(&list)
                .groups
                .iter()
                .any(|g| g.group_id == gid),
            "the deleted group is out of the 606"
        );

        // Deleting it twice: the second one names nothing.
        let hdr = header(news::op::DELETE_NEWSGROUP, REF);
        let mut r = Responder::new(&ha, &hdr);
        dispatch(&mut sess_a, &hdr, &gid.to_be_bytes(), &mut r).expect("dispatch");
        let (_, body) = rd_a.read_frame().expect("read the refusal");
        assert_eq!(
            body,
            messages::build_error(3, 104, news::op::DELETE_NEWSGROUP).to_vec()
        );
    }

    /// 612 with *Can Delete News Messages*: any post goes, and the twelve-byte
    /// 614 push is the whole answer — no type-1 in front of it, so the counts
    /// drop in every open news window off one frame.
    #[test]
    fn a_612_by_an_operator_deletes_any_post_and_pushes_a_614() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&h, "admin", privileges::STOCK_ADMINISTRATOR);
        e.class_id = 0;
        let (uid, _) = state.admit(e).expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        let first = seed(&state, gid, "bob", "somebody else's");
        seed(&state, gid, "bob", "and another");
        let mut sess = session(&state, &h, uid);

        // Not the newest, and not his own: the operator's bit covers both.
        let hdr = header(news::op::DELETE_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(
            &mut sess,
            &hdr,
            &news::build_delete_news_message(gid, first),
            &mut r,
        )
        .expect("dispatch");

        // The 614: the group, the id that went, and the **one** post left.
        // It used to be an eight-byte reply with a 606 behind it, which is
        // what left a vendor client showing a message it had just deleted.
        let (push, payload) = rd.read_frame().expect("the 614");
        assert_eq!(push.msgtype, news::op::NEWS_MESSAGE_DELETED);
        assert_eq!(push.counter, 0, "614 is a push, not the reply");
        assert_ne!(push.field0, REF, "a push carries its own reference");
        assert_eq!(payload.len(), news::NEWS_NOTICE_LEN);
        assert_eq!(payload, news::build_news_deleted(gid, first, 1).to_vec());
        assert!(state.board(|b| b.message(gid, first).is_none()));
        quiet(&mut rd, "the 614 is the whole answer: no type-1, no 606");

        // The ids that name nothing are two different answers, and neither is
        // `1/20`: the group is there, the message is not.
        let hdr = header(news::op::DELETE_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(
            &mut sess,
            &hdr,
            &news::build_delete_news_message(gid, first),
            &mut r,
        )
        .expect("dispatch");
        let (_, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(
            body,
            messages::build_error(3, 103, news::op::DELETE_NEWS_MESSAGE).to_vec()
        );

        let hdr = header(news::op::DELETE_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(
            &mut sess,
            &hdr,
            &news::build_delete_news_message(0x7fff_ffff, 1),
            &mut r,
        )
        .expect("dispatch");
        let (_, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(
            body,
            messages::build_error(3, 104, news::op::DELETE_NEWS_MESSAGE).to_vec()
        );
    }

    /// The 1.520 manual's exception, all four conditions: without the bit you
    /// may delete **your own** post while it is **still the most recent** one
    /// in the group, and **not as a guest**. Everything else is `1/20`, which
    /// is also what keeps 612 from telling a stranger what is in a group.
    #[test]
    fn a_612_without_the_bit_takes_your_own_latest_post_and_nothing_else() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_USER))
            .expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        // `session()` logs in as "tester"; §4.3's comparison is case-folded, so
        // the stored login is written back in another case on purpose.
        let mine_old = seed(&state, gid, "TESTER", "mine, but not the newest");
        let theirs = seed(&state, gid, "bob", "not mine");
        let mut sess = session(&state, &h, uid);

        let mut refuse = |mid: u32, why: &str| {
            let hdr = header(news::op::DELETE_NEWS_MESSAGE, REF);
            let mut r = Responder::new(&h, &hdr);
            dispatch(
                &mut sess,
                &hdr,
                &news::build_delete_news_message(gid, mid),
                &mut r,
            )
            .expect("dispatch");
            let (_, body) = rd.read_frame().expect("read the refusal");
            assert_eq!(
                body,
                messages::build_error(1, 20, news::op::DELETE_NEWS_MESSAGE).to_vec(),
                "{why}"
            );
            assert!(state.board(|b| b.message(gid, mid).is_some()), "{why}");
        };

        refuse(theirs, "somebody else's post, and it is the newest");
        refuse(mine_old, "mine, but no longer the newest");

        // Now mine is the newest: the manual's own case.
        state.board_mut(|b| b.delete_message(gid, theirs));
        let hdr = header(news::op::DELETE_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(
            &mut sess,
            &hdr,
            &news::build_delete_news_message(gid, mine_old),
            &mut r,
        )
        .expect("dispatch");
        // The group is empty afterwards, so `+0x08` is 0 — a count and not a
        // sentinel, and the client is meant to draw it. The same twelve bytes
        // a stock server sent for the last message of its `General News`.
        let (push, payload) = rd.read_frame().expect("the 614");
        assert_eq!(push.msgtype, news::op::NEWS_MESSAGE_DELETED);
        assert_eq!(push.counter, 0);
        assert_eq!(payload, news::build_news_deleted(gid, mine_old, 0).to_vec());
        assert!(state.board(|b| b.message(gid, mine_old).is_none()));
    }

    /// The same post, the same account, one difference: the class is Guest.
    /// The manual excludes it by name, and a shared account otherwise carries a
    /// delete button for the newest post in every group.
    #[test]
    fn a_612_by_a_guest_is_refused_even_on_its_own_latest_post() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let mut e = entry(&h, "tester", privileges::STOCK_GUEST);
        e.class_id = privileges::GUEST_CLASS;
        let (uid, _) = state.admit(e).expect("admit");
        let gid = state
            .board_mut(|b| b.add_group("Announcements".into(), String::new(), None))
            .expect("a fresh board has room");
        let mine = seed(&state, gid, "tester", "posted from the shared account");
        let mut sess = session(&state, &h, uid);

        let hdr = header(news::op::DELETE_NEWS_MESSAGE, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(
            &mut sess,
            &hdr,
            &news::build_delete_news_message(gid, mine),
            &mut r,
        )
        .expect("dispatch");
        let (_, body) = rd.read_frame().expect("read the refusal");
        assert_eq!(
            body,
            messages::build_error(1, 20, news::op::DELETE_NEWS_MESSAGE).to_vec()
        );
        assert!(state.board(|b| b.message(gid, mine).is_some()));
    }

    // -- accounts (§7.5) ----------------------------------------------------
    //
    // Every code asserted below came off a stock `KDXServer.lexe` 1.620 in one
    // run (`captures/accounts/EVIDENCE.txt`), so these tests assert the
    // **numbers** and not merely that something went wrong. `1/2`, `1/12`,
    // `1/13` and `1/20` are four different sentences to an operator, and
    // `impl/kdxsrv` says the last one for all four.

    /// The client's side of §7.5's 0x80-byte account record: both bitmaps, the
    /// key, the class id at `+0x76`, four `u8` lengths and four string bodies
    /// in the order login, real name, comments, identifying login.
    ///
    /// Written here rather than in `state.rs`'s `records` because this crate is
    /// a server: the parser is the half that has to exist in it, and a builder
    /// with no caller outside a test would be a second shape of one record.
    #[allow(clippy::too_many_arguments)]
    fn account_record_full(
        values: [u8; privileges::PERM_LEN],
        mask: [u8; privileges::PERM_LEN],
        master: [u8; 32],
        class_id: ClassId,
        login: &str,
        realname: &str,
        comments: &str,
        identifies: &str,
    ) -> Vec<u8> {
        let len = |s: &str| u8::try_from(s.len()).expect("test strings are short");
        let mut rec = vec![0u8; 0x80];
        rec[0x00..0x10].copy_from_slice(&values);
        rec[0x10..0x20].copy_from_slice(&mask);
        rec[0x20..0x40].copy_from_slice(&master);
        rec[0x76] = class_id;
        rec[0x7a] = len(login);
        rec[0x7b] = len(realname);
        rec[0x7c] = len(comments);
        rec[0x7d] = len(identifies);
        rec.extend_from_slice(login.as_bytes());
        rec.extend_from_slice(realname.as_bytes());
        rec.extend_from_slice(comments.as_bytes());
        rec.extend_from_slice(identifies.as_bytes());
        rec
    }

    /// The shape a real client sends: the same bytes in both bitmaps and no
    /// comment. `(class & !X) | (X & X)` is `X` wherever `X` is what the class
    /// holds, so these records mean what they say.
    fn account_record(
        perms: [u8; privileges::PERM_LEN],
        master: [u8; 32],
        class_id: ClassId,
        login: &str,
        realname: &str,
        identifies: &str,
    ) -> Vec<u8> {
        account_record_full(perms, perms, master, class_id, login, realname, "", identifies)
    }

    fn seed_account(state: &State, login: &str, perms: [u8; privileges::PERM_LEN]) {
        let mut a = Account::from_password(login, b"secret", login);
        a.perms = perms;
        state.create_account(a).expect("seed the account");
    }

    /// Dispatch one request and return the type-1 payload it was refused with.
    fn refusal(
        sess: &mut Session,
        h: &Arc<Handle>,
        rd: &mut Conn,
        opcode: u32,
        body: &[u8],
    ) -> Vec<u8> {
        let hdr = header(opcode, REF);
        let mut r = Responder::new(h, &hdr);
        dispatch(sess, &hdr, body, &mut r).expect("a refusal is not a disconnect");
        let (got, payload) = rd.read_frame().expect("a refusal came back");
        assert_eq!(got.msgtype, op::ERROR, "a refusal is a type 1");
        assert_eq!(got.field0, REF, "a reply echoes the reference (§8.1)");
        assert_eq!(got.counter, 1, "a reply's header counter is 1");
        payload
    }

    /// 507 was falling through to `_ => r.denied()`, so the only account a
    /// `kadexd` could ever hold was the `--admin` owner.
    ///
    /// The success path asserts the silence as hard as the ack: a stock server
    /// pushes **nothing** for a create, not even to the client that sent it
    /// with its own Accounts window open.
    #[test]
    fn create_account_acks_for_the_bit_and_never_pushes() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        // Guest bits, Guest class — and the class is the point: `+0x76` is the
        // class id, not the constant `0x02` that `records::ACCOUNT_TYPE_FLAG`
        // calls an account-type flag. `0x02` *is* Guest, which is why one
        // reading fitted every earlier capture.
        let body = account_record(
            privileges::STOCK_GUEST,
            [0x11; 32],
            privileges::GUEST_CLASS,
            "bobby",
            "Bo Bar",
            "",
        );
        let hdr = header(records::op::CREATE_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");

        let (got, payload) = rd.read_frame().expect("the ack came back");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            payload,
            messages::build_error(0, 0, records::op::CREATE_ACCOUNT).to_vec(),
            "a successful 507 is eight bytes: 0/0 and the opcode"
        );
        quiet(&mut rd, "a 507 pushes nothing to anybody");

        let made = state.account("bobby").expect("the account was stored");
        assert_eq!(made.class_id, privileges::GUEST_CLASS, "+0x76 is the class id");
        assert_eq!(made.perms, privileges::STOCK_GUEST);
        assert_eq!(made.master, [0x11; 32], "a 507 takes the key verbatim");
        assert_eq!(made.realname, "Bo Bar");
        assert_eq!(made.perms_mask, privileges::STOCK_GUEST, "+0x10 is the override mask");
        assert_eq!(
            made.modified_by, "tester",
            "the server fills the fourth string in with the actor, not the client's value"
        );
    }

    /// The three refusals a 507 can draw, and they are three different codes.
    #[test]
    fn create_account_refuses_a_duplicate_1_13_a_bad_record_1_2_and_no_bit_1_20() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        seed_account(&state, "taken", privileges::STOCK_USER);

        let dup = account_record(
            privileges::STOCK_USER,
            [0x22; 32],
            privileges::USER_CLASS,
            "taken",
            "",
            "",
        );
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::CREATE_ACCOUNT, &dup),
            messages::build_error(1, 13, records::op::CREATE_ACCOUNT).to_vec(),
            "a duplicate login is 1/13, not 1/20"
        );

        // Class 12 on a stock server: the twelve classes are 0..=11, and the
        // vendor refuses 12 and above with the same code as a bad login.
        let bad_class = account_record(
            privileges::STOCK_USER,
            [0x22; 32],
            12,
            "fresh",
            "",
            "",
        );
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::CREATE_ACCOUNT, &bad_class),
            messages::build_error(1, 2, records::op::CREATE_ACCOUNT).to_vec(),
            "a class id past the list is 1/2"
        );
        assert!(state.account("fresh").is_none());

        // An empty payload, and a record one byte short of the 0x80 header:
        // both `1/2`, and neither is a disconnect.
        for (body, why) in [
            (Vec::new(), "an empty payload"),
            (vec![0u8; 0x7f], "a truncated record"),
        ] {
            assert_eq!(
                refusal(&mut sess, &h, &mut rd, records::op::CREATE_ACCOUNT, &body),
                messages::build_error(1, 2, records::op::CREATE_ACCOUNT).to_vec(),
                "{why} is 1/2"
            );
        }

        // A record whose declared login runs past the payload. The parser sizes
        // nothing from it; it refuses.
        let mut overrun = account_record(
            privileges::STOCK_USER,
            [0x22; 32],
            privileges::USER_CLASS,
            "fresh",
            "",
            "",
        );
        overrun[0x7a] = 250;
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::CREATE_ACCOUNT, &overrun),
            messages::build_error(1, 2, records::op::CREATE_ACCOUNT).to_vec(),
            "a declared length past the payload is 1/2"
        );

        // And the bit. A stock User has byte 6 `0x04` and nothing else in that
        // byte, so it may change its own password and create nothing.
        let (client2, server2) = pair();
        let h2 = handle(server2, 2, 0);
        let mut rd2 = reader(client2);
        let (uid2, _) = state
            .admit(entry(&h2, "ordinary", privileges::STOCK_USER))
            .expect("admit");
        let mut sess2 = session(&state, &h2, uid2);
        let ok = account_record(
            privileges::STOCK_USER,
            [0x33; 32],
            privileges::USER_CLASS,
            "fresh",
            "",
            "",
        );
        assert_eq!(
            refusal(&mut sess2, &h2, &mut rd2, records::op::CREATE_ACCOUNT, &ok),
            messages::build_error(1, 20, records::op::CREATE_ACCOUNT).to_vec(),
            "no Can Create Accounts is 1/20"
        );
        assert!(
            state.account("fresh").is_none(),
            "a refused 507 stores nothing"
        );
    }

    /// The two record fields whose absence was invisible from the wire until
    /// this round: a **comments** string, which sits between the real name and
    /// the identifying login, and an **override mask** of zeros, which is the
    /// vendor's stock `guest` shape and means "take it all from the class".
    ///
    /// Both used to be dropped by `records::parse_account_record`. Read
    /// through the old parser this record produced an account with no
    /// privileges at all — no *Can Login* — whose fourth string had been read
    /// out of the middle of its own comment.
    #[test]
    fn a_507_carrying_comments_and_an_inheriting_mask_creates_a_usable_account() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        let body = account_record_full(
            [0u8; privileges::PERM_LEN],
            [0u8; privileges::PERM_LEN],
            [0x44; 32],
            privileges::GUEST_CLASS,
            "inherit",
            "Inherited",
            "made from the editor",
            "",
        );
        let hdr = header(records::op::CREATE_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &body, &mut r).expect("dispatch");
        let (_, payload) = rd.read_frame().expect("the ack came back");
        assert_eq!(
            payload,
            messages::build_error(0, 0, records::op::CREATE_ACCOUNT).to_vec()
        );

        let made = state.account("inherit").expect("the account was stored");
        assert_eq!(made.comments, "made from the editor", "+0x7c is the Comments box");
        assert_eq!(
            state.effective_perms(&made),
            state.class(privileges::GUEST_CLASS).expect("Guest").perms,
            "an all-zero pair inherits the whole class: +0x10 is a mask, not a copy"
        );

        // A 511 whose comments box is filled still finds its target by the
        // fourth string, which a parser that skipped `+0x7c` could not.
        let edit = account_record_full(
            [0u8; privileges::PERM_LEN],
            [0u8; privileges::PERM_LEN],
            [0u8; 32],
            privileges::GUEST_CLASS,
            "inherit2",
            "Renamed",
            "a note longer than either login",
            "inherit",
        );
        let hdr = header(records::op::SET_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &edit, &mut r).expect("dispatch");
        let (_, payload) = rd.read_frame().expect("the ack came back");
        assert_eq!(
            payload,
            messages::build_error(0, 0, records::op::SET_ACCOUNT).to_vec()
        );
        assert!(state.account("inherit").is_none());
        let moved = state.account("inherit2").expect("renamed");
        assert_eq!(moved.comments, "a note longer than either login");
        assert_eq!(
            moved.master, [0x44; 32],
            "32 zeros in the key field leave the password alone"
        );
        assert_eq!(
            moved.modified_by, "tester",
            "+0x7d comes back as the last modifier, and the server fills it in"
        );
    }

    /// **The headline framing result of the account round**: a successful 508
    /// is answered by a pushed 515 and by no type-1 at all, and the push
    /// reaches the actor and nobody else.
    #[test]
    fn delete_account_answers_a_pushed_515_and_no_type_1() {
        let (client, server) = pair();
        let h = handle(server, 1, 400);
        let mut rd = reader(client);
        // A second administrator, watching. It gets nothing: not the 515, not
        // anything else.
        let (watcher, wserver) = pair();
        let hw = handle(wserver, 2, 900);
        let mut rdw = reader(watcher);

        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        state
            .admit(entry(&hw, "admin2", privileges::STOCK_ADMINISTRATOR))
            .expect("admit the watcher");
        let mut sess = session(&state, &h, uid);
        seed_account(&state, "livevic", privileges::STOCK_USER);

        let hdr = header(records::op::DELETE_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, b"livevic", &mut r).expect("dispatch");
        assert!(r.answered(), "a 508 must never go unanswered");

        let (push, payload) = rd.read_frame().expect("the 515 came back");
        assert_eq!(push.msgtype, ACCOUNT_DELETED);
        assert_eq!(push.counter, 0, "515 is a push, not a reply (§8.1)");
        assert_ne!(push.field0, REF, "a push carries the server's own reference");
        assert_eq!(payload, b"livevic".to_vec(), "the payload is the raw login");
        quiet(&mut rd, "a 508 sends the 515 and no type-1 behind it");
        quiet(&mut rdw, "the 515 reaches only the session that sent the 508");
        assert!(state.account("livevic").is_none());
    }

    /// 508's refusals: a login that is not there, one that differs only in
    /// case, the two passive bits, and the missing privilege.
    #[test]
    fn delete_account_refuses_1_12_for_absent_and_1_20_for_the_protected_bits() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);

        seed_account(&state, "livevic", privileges::STOCK_USER);
        // *Protected Account*, byte 0 `0x80` — refused even for the built-in
        // owner, and this actor is not even that.
        let mut protected = privileges::STOCK_USER;
        privileges::set_bit(&mut protected, privileges::bit::PROTECTED_ACCOUNT);
        seed_account(&state, "guarded", protected);
        // The unlabelled byte 6 `0x02`, which is a *different* bit and blocks
        // 511 as well.
        let mut sealed = privileges::STOCK_USER;
        privileges::set_bit(&mut sealed, privileges::bit::UNNAMED_6_02);
        seed_account(&state, "sealed", sealed);

        for (body, major, minor, why) in [
            (&b""[..], 1u16, 12u16, "an empty payload"),
            (&b"nobody"[..], 1, 12, "a login that is not there"),
            (&b"LIVEVIC"[..], 1, 12, "the right login in the wrong case"),
            (&b"guarded"[..], 1, 20, "Protected Account"),
            (&b"sealed"[..], 1, 20, "the unlabelled byte 6 0x02"),
        ] {
            assert_eq!(
                refusal(&mut sess, &h, &mut rd, records::op::DELETE_ACCOUNT, body),
                messages::build_error(major, minor, records::op::DELETE_ACCOUNT).to_vec(),
                "{why} is {major}/{minor}"
            );
        }
        assert!(state.account("guarded").is_some());
        assert!(state.account("sealed").is_some());
        assert!(state.account("livevic").is_some());

        // 508 and 511 share byte 6 `0x08`; there is no separate delete bit.
        let (client2, server2) = pair();
        let h2 = handle(server2, 2, 0);
        let mut rd2 = reader(client2);
        let (uid2, _) = state
            .admit(entry(&h2, "ordinary", privileges::STOCK_USER))
            .expect("admit");
        let mut sess2 = session(&state, &h2, uid2);
        assert_eq!(
            refusal(&mut sess2, &h2, &mut rd2, records::op::DELETE_ACCOUNT, b"livevic"),
            messages::build_error(1, 20, records::op::DELETE_ACCOUNT).to_vec(),
            "no Can Modify Accounts is 1/20"
        );
        assert!(state.account("livevic").is_some(), "a refused 508 deletes nothing");
    }

    /// 509 → 510, with the master key masked, and `1/20` for an account without
    /// *Can View Accounts* — **including for its own account**, which is the
    /// part a "you may always read yourself" shortcut would get wrong.
    #[test]
    fn get_account_masks_the_key_and_has_no_exemption_for_your_own() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        seed_account(&state, "target", privileges::STOCK_USER);

        let hdr = header(records::op::GET_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, b"target", &mut r).expect("dispatch");

        let (got, payload) = rd.read_frame().expect("the 510 came back");
        assert_eq!(got.msgtype, records::op::ACCOUNT_INFO);
        assert_eq!(got.field0, REF);
        assert_eq!(got.counter, 1);
        assert_eq!(
            payload,
            state.account_info_payload("target").expect("the payload")
        );
        assert_eq!(
            &payload[0x20..0x40],
            &records::MASKED_KEY_MARKER[..],
            "the master key never leaves the server, not even to an administrator"
        );

        for (body, code, why) in [
            (&b""[..], (1u16, 12u16), "an empty payload"),
            (&b"nobody"[..], (1, 12), "a login that is not there"),
            (&b"TARGET"[..], (1, 12), "the right login in the wrong case"),
        ] {
            assert_eq!(
                refusal(&mut sess, &h, &mut rd, records::op::GET_ACCOUNT, body),
                messages::build_error(code.0, code.1, records::op::GET_ACCOUNT).to_vec(),
                "{why} is 1/12"
            );
        }

        // The bit, and the account asking about itself.
        let (client2, server2) = pair();
        let h2 = handle(server2, 2, 0);
        let mut rd2 = reader(client2);
        let (uid2, _) = state
            .admit(entry(&h2, "target", privileges::STOCK_USER))
            .expect("admit");
        let mut sess2 = session(&state, &h2, uid2);
        assert_eq!(
            refusal(&mut sess2, &h2, &mut rd2, records::op::GET_ACCOUNT, b"target"),
            messages::build_error(1, 20, records::op::GET_ACCOUNT).to_vec(),
            "no Can View Accounts is 1/20 even for one's own account"
        );
    }

    /// 512 → 513 for the bit, `1/20` without it, and a non-empty request
    /// payload is ignored rather than refused.
    #[test]
    fn get_account_list_answers_513_for_the_bit_and_1_20_without_it() {
        for (perms, may) in [
            (privileges::STOCK_ADMINISTRATOR, true),
            (privileges::STOCK_USER, false),
        ] {
            let (client, server) = pair();
            let h = handle(server, 1, 0);
            let mut rd = reader(client);
            let state = Arc::new(State::in_memory(ServerConfig::default()));
            let (uid, _) = state.admit(entry(&h, "tester", perms)).expect("admit");
            let mut sess = session(&state, &h, uid);
            seed_account(&state, "aaa", privileges::STOCK_USER);
            seed_account(&state, "bbb", privileges::STOCK_GUEST);

            let hdr = header(GET_ACCOUNT_LIST, REF);
            let mut r = Responder::new(&h, &hdr);
            // Deliberately not empty: a stock server answers it normally.
            dispatch(&mut sess, &hdr, &[0xff, 0xff, 0xff, 0xff], &mut r).expect("dispatch");

            let (got, payload) = rd.read_frame().expect("a frame came back");
            assert_eq!(got.field0, REF);
            assert_eq!(got.counter, 1);
            if may {
                assert_eq!(got.msgtype, records::op::ACCOUNT_LIST);
                assert_eq!(payload, state.account_list_payload());
            } else {
                assert_eq!(got.msgtype, op::ERROR);
                assert_eq!(
                    payload,
                    messages::build_error(1, 20, GET_ACCOUNT_LIST).to_vec()
                );
            }
        }
    }

    /// 511 renames by the **third string**, and the two negative controls are
    /// the point: omitting it is `1/12` rather than a fallback to the record's
    /// own login, and naming nobody is `1/12` too.
    #[test]
    fn set_account_renames_by_the_third_string_and_never_falls_back() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        seed_account(&state, "target", privileges::STOCK_USER);
        seed_account(&state, "occupied", privileges::STOCK_USER);
        let created = state.account("target").expect("seeded").created;

        // login = the NEW name, third string = the account being edited.
        let rename = account_record(
            privileges::STOCK_USER,
            [0u8; 32],
            privileges::USER_CLASS,
            "target2",
            "Target Two",
            "target",
        );
        let hdr = header(records::op::SET_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &rename, &mut r).expect("dispatch");

        let (got, payload) = rd.read_frame().expect("the ack came back");
        assert_eq!(got.msgtype, op::ERROR);
        assert_eq!(got.counter, 1);
        assert_eq!(
            payload,
            messages::build_error(0, 0, records::op::SET_ACCOUNT).to_vec()
        );
        quiet(&mut rd, "a 511 that does not change a class pushes nothing");

        let moved = state.account("target2").expect("renamed");
        assert!(state.account("target").is_none());
        assert_eq!(moved.realname, "Target Two");
        assert_eq!(moved.created, created, "a rename preserves the created stamp");
        assert_eq!(
            moved.master,
            state
                .account_folded("target2")
                .expect("still there")
                .master,
            "32 zeros in the key field leave the password alone"
        );

        // No third string at all: `1/12`, and `target2` is untouched.
        let orphan = account_record(
            privileges::STOCK_USER,
            [0u8; 32],
            privileges::USER_CLASS,
            "target2",
            "renamed by nobody",
            "",
        );
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::SET_ACCOUNT, &orphan),
            messages::build_error(1, 12, records::op::SET_ACCOUNT).to_vec(),
            "omitting the third string is 1/12, not a fallback to +0x7a"
        );
        assert_eq!(
            state.account("target2").expect("untouched").realname,
            "Target Two"
        );

        // A third string naming nobody.
        let ghost = account_record(
            privileges::STOCK_USER,
            [0u8; 32],
            privileges::USER_CLASS,
            "target3",
            "",
            "nobody",
        );
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::SET_ACCOUNT, &ghost),
            messages::build_error(1, 12, records::op::SET_ACCOUNT).to_vec()
        );

        // A rename onto a login that exists.
        let collide = account_record(
            privileges::STOCK_USER,
            [0u8; 32],
            privileges::USER_CLASS,
            "occupied",
            "",
            "target2",
        );
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::SET_ACCOUNT, &collide),
            messages::build_error(1, 13, records::op::SET_ACCOUNT).to_vec(),
            "a duplicate new login is 1/13"
        );
        assert!(state.account("target2").is_some(), "the collision changed nothing");

        // A malformed record.
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::SET_ACCOUNT, &[0u8; 0x40]),
            messages::build_error(1, 2, records::op::SET_ACCOUNT).to_vec(),
            "a truncated 511 record is 1/2"
        );

        // The unlabelled byte 6 `0x02` blocks a 511 as well as a 508 — and
        // *Protected Account* does not, which is how an account stops being
        // protected.
        let mut sealed = privileges::STOCK_USER;
        privileges::set_bit(&mut sealed, privileges::bit::UNNAMED_6_02);
        seed_account(&state, "sealed", sealed);
        let touch = account_record(
            privileges::STOCK_USER,
            [0u8; 32],
            privileges::USER_CLASS,
            "sealed",
            "edited",
            "sealed",
        );
        assert_eq!(
            refusal(&mut sess, &h, &mut rd, records::op::SET_ACCOUNT, &touch),
            messages::build_error(1, 20, records::op::SET_ACCOUNT).to_vec(),
            "byte 6 0x02 refuses a 511 too"
        );

        // And the actor's own bit.
        let (client2, server2) = pair();
        let h2 = handle(server2, 2, 0);
        let mut rd2 = reader(client2);
        let (uid2, _) = state
            .admit(entry(&h2, "ordinary", privileges::STOCK_USER))
            .expect("admit");
        let mut sess2 = session(&state, &h2, uid2);
        let edit = account_record(
            privileges::STOCK_ADMINISTRATOR,
            [0u8; 32],
            privileges::ADMIN_CLASS,
            "occupied",
            "promoted",
            "occupied",
        );
        assert_eq!(
            refusal(&mut sess2, &h2, &mut rd2, records::op::SET_ACCOUNT, &edit),
            messages::build_error(1, 20, records::op::SET_ACCOUNT).to_vec(),
            "no Can Modify Accounts is 1/20"
        );
        assert_eq!(
            state.account("occupied").expect("untouched").perms,
            privileges::STOCK_USER,
            "a refused 511 changes nothing"
        );
    }

    /// The two live-session effects of a 511, measured on a stock server: a
    /// privilege change lands on an open session **immediately and silently**,
    /// and a **class** change is the one edit that pushes anything — a 102 User
    /// Changed.
    #[test]
    fn a_511_changes_a_live_sessions_privileges_at_once_and_only_a_class_pushes_102() {
        let (client, server) = pair();
        let h = handle(server, 1, 0);
        let mut rd = reader(client);
        let (mclient, mserver) = pair();
        let hm = handle(mserver, 2, 700);
        let mut rdm = reader(mclient);

        let state = Arc::new(State::in_memory(ServerConfig::default()));
        let (uid, _) = state
            .admit(entry(&h, "tester", privileges::STOCK_ADMINISTRATOR))
            .expect("admit");
        let (muid, _) = state
            .admit(entry(&hm, "mutant", privileges::STOCK_USER))
            .expect("admit");
        let mut sess = session(&state, &h, uid);
        let mut msess = session(&state, &hm, muid);
        msess.login = "mutant".to_string();
        seed_account(&state, "mutant", privileges::STOCK_USER);

        // Before: a stock User has no *Can View Accounts*.
        assert_eq!(
            refusal(&mut msess, &hm, &mut rdm, GET_ACCOUNT_LIST, &[]),
            messages::build_error(1, 20, GET_ACCOUNT_LIST).to_vec()
        );

        // Grant it, keeping the class where it is: nothing may be pushed.
        let mut granted = privileges::STOCK_USER;
        privileges::set_bit(&mut granted, privileges::bit::VIEW_ACCOUNTS);
        let grant = account_record(
            granted,
            [0u8; 32],
            privileges::USER_CLASS,
            "mutant",
            "",
            "mutant",
        );
        let hdr = header(records::op::SET_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &grant, &mut r).expect("dispatch");
        let (_, payload) = rd.read_frame().expect("the ack");
        assert_eq!(
            payload,
            messages::build_error(0, 0, records::op::SET_ACCOUNT).to_vec()
        );
        quiet(&mut rdm, "the edited session is told nothing at all");

        // After: the same session, no reconnect, and now it may.
        let hdr = header(GET_ACCOUNT_LIST, REF);
        let mut r = Responder::new(&hm, &hdr);
        dispatch(&mut msess, &hdr, &[], &mut r).expect("dispatch");
        let (got, _) = rdm.read_frame().expect("the 513");
        assert_eq!(
            got.msgtype,
            records::op::ACCOUNT_LIST,
            "a privilege granted by a 511 is live on the open session"
        );

        // Now move the class, and only the class.
        let reclass = account_record(
            granted,
            [0u8; 32],
            privileges::GUEST_CLASS,
            "mutant",
            "",
            "mutant",
        );
        let hdr = header(records::op::SET_ACCOUNT, REF);
        let mut r = Responder::new(&h, &hdr);
        dispatch(&mut sess, &hdr, &reclass, &mut r).expect("dispatch");
        let (_, payload) = rd.read_frame().expect("the ack");
        assert_eq!(
            payload,
            messages::build_error(0, 0, records::op::SET_ACCOUNT).to_vec()
        );

        // 102 to **everyone**, so both links see it, and it describes the
        // account whose class moved.
        for (rd, who) in [(&mut rd, "the editor"), (&mut rdm, "the edited session")] {
            let (push, body) = rd.read_frame().expect("the 102");
            assert_eq!(push.msgtype, op::USER_CHANGED, "{who} gets the 102");
            assert_eq!(push.counter, 0, "102 is a push");
            assert_eq!(
                body,
                state.user_record_payload(muid).expect("the record"),
                "{who}: the 102 describes the account whose class moved"
            );
        }
        assert_eq!(
            state.account("mutant").expect("still there").class_id,
            privileges::GUEST_CLASS
        );
    }

}
