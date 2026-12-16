//! One connection, on one thread of its own, and the two channels it speaks
//! through.
//!
//! **This file knows no widget.** It imports [`kdx_ui::app::Waker`] and nothing
//! else from the toolkit, and a `Waker` carries no data: it is a request for a
//! frame. Everything here could be driven by a test with no screen, and §6.3 of
//! the slice contract requires exactly that.
//!
//! # Why a thread and not a poll
//!
//! `impl/kdx_gui.py::_connect_worker` runs the dial and the handshake off the
//! UI thread and hands the outcome back through `App.call_soon`, because
//! *"anything that blocks — connecting a socket, a handshake — has to happen
//! off the UI thread, but the widgets it then updates are not thread-safe"*.
//! That is the shape ported here, with the Python's one weakness removed: the
//! Python moves the finished `Session` back to the UI thread and pumps it from
//! `App._tick`, so a *read* still happens on the UI thread and a peer that
//! stalls mid-frame stalls the client. Here the [`Conn`] never leaves the
//! worker. The UI owns a [`SessionHandle`], which can only put a [`NetCmd`]
//! into an unbounded queue, and that cannot block.
//!
//! The `Conn` is owned outright and is never shared: the §5 cipher state and
//! the §3 sequence counter live inside it, both mutate on every frame, and a
//! second thread writing frames would interleave sequence numbers. One thread
//! per session, doing the reads and the writes, is not a simplification — it
//! is the only arrangement that does not need a lock around the cipher.
//!
//! # The rule this file exists to keep
//!
//! **Every inbound frame becomes an [`Inbound`] and goes into the queue,
//! whatever it is.** There is no arm that drops a frame, no filter on which
//! server is on screen, and nothing here can even ask that question — the
//! worker has never heard of a window. `kdx_gui.py` lost a background server's
//! private messages because the handler for them sat behind an on-screen check
//! (`self.win` returning `_NoWindows()`); a worker that cannot see the screen
//! cannot write that bug. A message type with no decoder still arrives, as
//! [`NetEvent::Frame`], which is also the seam every deferred feature hangs off
//! (§9).
//!
//! # Reading: the peek, and why not `kdx-cli`'s short-timeout read
//!
//! `kdx_net::conn::read_exact` turns a read that times out *after some bytes of
//! a frame have been consumed* into [`ConnError::Desynchronised`], which is
//! terminal: there is no findable boundary after it. `kdx-cli`'s
//! `Session::next` sets a short timeout and reads anyway, and that is safe
//! **only because its timeouts are whole seconds** — a header that has begun to
//! arrive completes long before the deadline. [`POLL`] is twenty milliseconds,
//! which changes that condition, so the conclusion does not carry over. Instead
//! the loop asks a second handle on the same socket whether a byte is *there*
//! ([`Conn::try_clone_stream`] + `peek`, which consumes nothing, so a timeout
//! on it costs nothing), and only then reads the frame with a long timeout.
//!
//! A `dup(2)`'d socket **shares its options**, so the two handles have one
//! `SO_RCVTIMEO` between them; the timeout for both phases is therefore set
//! through [`Conn::set_read_timeout`] and the peeker is never assumed to have
//! one of its own.
//!
//! # Waking the UI
//!
//! [`Waker::wake`] means *the queue may have something in it*. It is never the
//! only way an event is noticed — the shell drains the receiver on every tick
//! regardless — so a late wake costs latency and never correctness. Wakes are
//! therefore **coalesced**: see [`Out::flush`] and [`MAX_BURST`]. A server
//! sending a hundred lines at once costs one repaint, not a hundred.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Duration;
use std::{fmt, io};

use kdx_net::conn::{self, Conn, ConnError, Dir, Trace};
use kdx_net::files::FileItem;
use kdx_net::messages::{self, op, ChatListEntry, Icon, UserRecord, PUBLIC_CHAT};
use kdx_net::news::{NewsMessage, Newsgroup, NewsgroupSpec};
use kdx_proto::keyderive::MASTER_LEN;
use kdx_ui::app::Waker;

// --- constants -------------------------------------------------------------

/// How long the loop waits for a byte to appear before looking at its command
/// queue again. A command therefore waits at most this long to leave.
///
/// Twenty milliseconds is one `recv(MSG_PEEK)` syscall per fiftieth of a
/// second per session — imperceptible for chat and invisible in a profile. Do
/// not lower it to chase a number nobody can feel, and if you do raise or lower
/// it, re-argue the module comment's paragraph on `Desynchronised` rather than
/// re-using its conclusion: the safety of the read depends on this value.
pub const POLL: Duration = Duration::from_millis(20);

/// How long a frame whose first byte has already arrived is given to finish.
///
/// The Python blocks forever here. Sixty seconds instead, because a peer that
/// has sent half a header and then gone silent must eventually release the
/// thread, and no healthy link can reach sixty seconds between two bytes of one
/// frame. Reaching it is [`ConnError::Desynchronised`] and ends the session,
/// which is correct: those bytes are gone and the boundary with them.
pub const FRAME_TIMEOUT: Duration = Duration::from_secs(60);

/// How many frames may be read before the UI is woken, even if more are
/// waiting.
///
/// A link that is saturated never pauses long enough for the "the socket went
/// quiet, hand over what we have" path below, so this bounds how long the UI
/// can be kept waiting by a firehose. Thirty-two frames of chat is a fifth of a
/// screen; thirty-two frames of anything else is still one repaint.
pub const MAX_BURST: usize = 32;

// --- what the UI holds -----------------------------------------------------

/// Which connection.
///
/// Allocated by the shell, from 1 upward, and **never reused**: a frame from a
/// session that has already gone must land nowhere rather than on whatever
/// server took its number. Same reason `kdx-cli` matches replies on the frame
/// reference instead of on the opcode.
pub type ServerId = u32;

/// What the connect window collected.
///
/// `Debug` is written out rather than derived, and it prints the password as
/// `<set>` or `<empty>`. This is a **deliberate divergence from the slice
/// contract's `#[derive(Clone, Debug)]`**: the type still implements `Debug`,
/// so everything that needs it compiles, but a `dbg!` or a `{:?}` in an error
/// path cannot put a password into a terminal, a trace file or a bug report.
/// The address book already keeps passwords in the clear on disk because there
/// is nothing to encrypt them with; that is a considered trade and it is not a
/// reason to also scatter them through the diagnostics.
#[derive(Clone)]
pub struct Dial {
    /// Which wire protocol the server at `host:port` speaks. The KDX worker
    /// below or [`crate::hlsession`]'s; everything above this seam is the
    /// same either way.
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub login: String,
    /// Text here; [`conn::latin1`] turns it into the bytes the key is a hash of
    /// (§4.4) on the worker, so a password with a character above U+00FF fails
    /// with *that* error and not with a blanket refusal.
    pub password: String,
    /// What other people see (100 Set Identity). Falls back to `login`.
    pub nick: String,
    pub foreground: [u8; 3],
    pub background: [u8; 3],
    /// Our own §6.1 icon, and `None` when the person has never picked one.
    ///
    /// **It is here because the LOGIN's 100 needs it.** The colours were always
    /// passed to `build_set_identity` and the icon was hard-coded `None`, so a
    /// person's picture reached a server only if they pressed Apply in the
    /// settings window after connecting — and then only on that run, because
    /// nothing stored it either. `connect::Identity` fills this from
    /// `identity::picked`, which `identity::restore` seeds from
    /// `~/.kdx/icon.blk` before the first dial.
    ///
    /// Owned rather than borrowed: this struct crosses to a worker thread.
    pub icon: Option<Icon>,
}

/// The two protocols a [`Dial`] can mean.
///
/// A Hotline server is `hotline://host[:port]` in the connect window and on
/// `--connect`; a bare address is KDX, as it always was. The event vocabulary
/// ([`NetEvent`], [`NetCmd`]) is shared: a Hotline session's worker speaks
/// `hotline-net` on one side and exactly this on the other, which is what
/// lets a Hotline connection sit in the same tabbed window as a KDX one.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Protocol {
    #[default]
    Kdx,
    Hotline,
}

impl fmt::Debug for Dial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Dial")
            .field("protocol", &self.protocol)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("login", &self.login)
            .field(
                "password",
                &if self.password.is_empty() {
                    "<empty>"
                } else {
                    "<set>"
                },
            )
            .field("nick", &self.nick)
            .field("foreground", &self.foreground)
            .field("background", &self.background)
            // A summary and not the icon: a derived `Debug` on an `Icon` prints
            // a 256-entry palette and 32 rows of 32 indices, and `Dial` is what
            // `--trace` and every failure message in this file print.
            .field(
                "icon",
                &if self.icon.is_some() { "<set>" } else { "<none>" },
            )
            .finish()
    }
}

/// UI -> worker. Everything the UI can ask a live session to do.
#[derive(Clone, Debug)]
pub enum NetCmd {
    /// 207 Send Chat Text (§6.5).
    Chat { chat_id: u32, text: String },
    /// 202 Join Chat (§6.4).
    Join { chat_id: u32 },
    /// 204 Leave Chat.
    Leave { chat_id: u32 },
    /// A private message to one user: 300 Send Private Message on KDX
    /// (§7.7), 108 Send Instant Message on Hotline. The one command that
    /// used to travel as a [`NetCmd::Raw`] and had to stop, because a raw
    /// KDX payload means nothing to a Hotline server.
    Pm { to: u32, text: String },
    /// Set a room's topic: 209 on KDX (§7.6), 120 Set Chat Subject on
    /// Hotline. No reply either way; the push that follows says so to
    /// every member, the setter included.
    Topic { chat_id: u32, topic: String },
    /// Ask people into a room we are in: 211 on KDX, one 113 per user on
    /// Hotline.
    Invite { chat_id: u32, users: Vec<u32> },
    /// Make a private room and invite one person into it. On KDX this is
    /// the 200 → 216 → 211 dance the shell used to do by hand — the 200 is
    /// empty and the room is named only by its 216, so the invitee is
    /// remembered by the worker until then, and one at a time. On Hotline it
    /// is a single 112 Invite New Chat.
    NewPrivateChat { invite: u32 },
    /// Ask for the room list: 214 on KDX, answered by a 215. A Hotline
    /// server has no room list; its worker answers from what it knows —
    /// the private chats it has been invited to or made.
    RoomList,
    /// List a folder: 400 on KDX (§7.3), 200 Get File Name List on
    /// Hotline (`docs/hotline-protocol.md` §9.2). The KDX answer is a 401
    /// `Frame`; the Hotline one a [`NetEvent::Listing`].
    ListFiles { path: Vec<String> },
    /// Ask a Hotline server for a download ticket (§9.4): the 202 whose
    /// reply is a [`NetEvent::TransferTicket`] for the transfer `id` the
    /// shell already has a row for. **Hotline only** — a KDX transfer needs
    /// no ticket; the shell opens its §7.4 link itself with the credentials
    /// the 105 gave it. `resume_from` is how many bytes of the data fork
    /// the local `.part` already holds: the 202 carries a 203 RFLT for it
    /// and the server sends the rest (§9.6), which KDX cannot (§7.4).
    Download { id: u64, path: Vec<String>, name: String, resume_from: Option<u32> },
    /// The upload twin: a 203 for a file of `size` bytes named `name`,
    /// into the folder `dest` (§9.6).
    Upload { id: u64, dest: Vec<String>, name: String, size: u64 },
    /// Make a folder `name` in `parent`: 402 on KDX (§7.3), 205 on Hotline
    /// (`docs/hotline-protocol.md` §9.3).
    FileNewFolder { parent: Vec<String>, name: String },
    /// Rename the item at `path` (its own full path): 411 on KDX, 207 with
    /// a 211 on Hotline.
    FileRename { path: Vec<String>, new_name: String },
    /// Move `name` out of `parent` into `dest` — or make an alias of it
    /// there: 407/403 on KDX, 208/209 on Hotline.
    FileMove { parent: Vec<String>, name: String, dest: Vec<String>, alias: bool },
    /// Delete `name` in `parent`: 405 Move To Trash on KDX, 204 on Hotline.
    FileTrash { parent: Vec<String>, name: String },
    /// Ask about a person: 152 on KDX (a 153 record back, which the shell
    /// reads as a frame), 303 on Hotline (`docs/hotline-protocol.md` §5.3, a
    /// [`NetEvent::UserInfo`] back).
    UserInfo { user_id: u32 },
    /// Ask about the item at `path` (its own full path): 409 on KDX, whose
    /// 410 is a `Frame` the info window reads; 206 on Hotline, answered by
    /// a [`NetEvent::FileInfo`].
    FileInfo { path: Vec<String> },
    /// A whole folder down: a 210 (§9.7). Hotline only, like `Download`.
    DownloadFolder { id: u64, path: Vec<String>, name: String },
    /// A whole folder up: a 213 declaring its files' `total` bytes and how
    /// many `items` (files and folders) follow (§9.7).
    UploadFolder { id: u64, dest: Vec<String>, name: String, total: u64, items: u16 },
    /// The list of newsgroups: 605 on KDX (§7.6), answered by a 606
    /// `Frame`; a walk of 370s on Hotline (`docs/hotline-protocol.md` §10.3),
    /// answered by a [`NetEvent::NewsGroups`].
    NewsGroups,
    /// One group's board: 607 on KDX (a 608 `Frame` back); a 371 and a 400
    /// per article on Hotline (a [`NetEvent::NewsMessages`] back).
    NewsLoad { group: u32 },
    /// Post to a group: 611 on KDX, which has no parent field and ignores
    /// `reply_to`; a 410 on Hotline, threaded under it (§10.5).
    NewsPost { group: u32, title: String, body: String, reply_to: Option<u32> },
    /// 612 on KDX; 411 on Hotline.
    NewsDelete { group: u32, message: u32 },
    /// Make or edit a newsgroup: 600 (`group_id` 0) or 604 on KDX, the
    /// whole §7.6 record; on Hotline a 382 New News Category at the root
    /// with the name — the rest of the record has no counterpart there, and
    /// an edit is refused, since a category cannot be renamed (§10.3).
    NewsGroupSave { spec: Box<NewsgroupSpec> },
    /// 601 on KDX; 380 Delete News Item on Hotline, articles and all.
    NewsGroupDelete { group_id: u32 },
    /// The seam every deferred feature uses: files, news and accounts all
    /// send a built payload and read the answer out of [`NetEvent::Frame`].
    /// **KDX only**: a Hotline worker answers one with a [`NetEvent::Error`]
    /// rather than sending KDX bytes to a server that cannot read them.
    Raw { msgtype: u32, payload: Vec<u8> },
    /// Hang up deliberately. The worker shuts the socket down and ends, and the
    /// [`NetEvent::Closed`] it sends back carries an empty `why`.
    Close,
}

// =============================================================================
// The transfer key
// =============================================================================

/// The 32 bytes §7.4 keys a transfer link with.
///
/// A newtype and not a `[u8; 32]`, for exactly one reason: **`Debug`.** This
/// value is carried by [`NetEvent::TransferReady`], which is `#[derive(Debug)]`,
/// stored in [`crate::state::Creds`], which is too, and reachable from every
/// `ServerState` the shell holds. A derived `Debug` anywhere on that chain puts
/// the master key into a status line, a `--trace` file or a panic message, and
/// a key in any of those is a key on a disk. So the formatter is written by
/// hand and prints a fixed string; the bytes come out only through
/// [`Secret32::expose`], which is named so that a reader can see where they go.
///
/// There is no `Display`, no `Serialize` and no `PartialEq` — a constant-time
/// comparison is not needed here (nothing compares two of these) and an
/// ordinary one would be a footgun to leave lying about.
#[derive(Clone)]
pub struct Secret32([u8; MASTER_LEN]);

impl Secret32 {
    pub fn new(b: [u8; MASTER_LEN]) -> Secret32 {
        Secret32(b)
    }

    /// The bytes, for the one caller that opens a §7.4 link with them.
    pub fn expose(&self) -> &[u8; MASTER_LEN] {
        &self.0
    }
}

impl fmt::Debug for Secret32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<transfer key>")
    }
}

/// worker -> UI. One inbound message, decoded where `kdx-net` can decode it and
/// raw where this slice does not yet care.
///
/// Nothing is dropped on the way here. If you are adding an arm, add it to
/// [`decode`] and take the case away from [`NetEvent::Frame`]; do not add a
/// case that returns nothing.
#[derive(Clone, Debug)]
pub enum NetEvent {
    /// Logged in, identified (100) and in the public room (202).
    Opened { host: String, port: u16 },
    /// The dial or the handshake failed. **Terminal; no `Closed` follows.**
    Failed { why: String },
    /// 101 User List (§6.1).
    Users(Vec<UserRecord>),
    /// 102 User Changed and 103 User Joined — one record either way (§6.1).
    UserChanged(UserRecord),
    /// 104 User Departed, which carries only the id (§6.10).
    UserGone(u32),
    /// 105 Server Info (§6.2). The transfer key and our own user id are kept by
    /// the [`Conn`] itself and are not repeated here.
    ServerInfo { name: String, description: String },
    /// 107 Server Greeting (§6.7a) — four zero bytes, then the text.
    Greeting(String),
    /// 203 Chat Window Info (§6.4).
    ChatInfo {
        chat_id: u32,
        name: String,
        members: Vec<u32>,
    },
    /// 205 Chat User Joined (§6.10).
    ChatJoined { chat_id: u32, user: u32 },
    /// 206 Chat User Departed (§6.10).
    ChatParted { chat_id: u32, user: u32 },
    /// 208 Receive Chat Text, and 207 too — a server that echoes a client's own
    /// 207 back is speaking the same record (§6.5).
    Chat {
        chat_id: u32,
        sender: u32,
        text: String,
    },
    /// A chat line the **server** has already formatted, shown as it is —
    /// no `<who> ` prefix is added, because the name is inside the text.
    ///
    /// Hotline's 106 Chat Message is this (`docs/hotline-protocol.md` §6.1: the
    /// server writes `name:  text` and the emote form, and a client that
    /// composed its own would show every name twice). KDX never sends one;
    /// its 208 carries a sender id and is [`NetEvent::Chat`].
    ChatLine { chat_id: u32, text: String },
    /// 215 Chat List (§6.8) — every room this account may see.
    ///
    /// A **reply and never a push**: a stock server sends one only in answer to
    /// a 214, and not on 217, 220 or 201 (`captures/rust15/c1-ops.txt` §1). So
    /// the list a client holds is as old as the last 214 it sent, which is why
    /// `rooms.rs` asks again after every change it makes.
    ChatList(Vec<ChatListEntry>),
    /// 210 Chat Topic Changed (§6.10) — the push a 209 produces, to every
    /// member of the room **including the setter**.
    ChatTopic {
        chat_id: u32,
        /// Who set it. The topic box shows the name, not the id.
        user: u32,
        /// May be empty: a 209 with a zero length clears the topic and the
        /// push still goes out.
        topic: String,
        /// The setter's Set Identity nickname, as the server saw it. Peer text
        /// — see `state::apply`, which clips it before anything measures it.
        nickname: String,
    },
    /// 212 Chat Invitation (§7.6) — somebody is asking us into a room.
    ///
    /// **Nothing opens a window for this**, for `NetEvent::Pm`'s reason: a
    /// window appearing over what you were doing because somebody else clicked
    /// is what makes a messenger unpleasant to leave running. It lands in the
    /// public transcript as a notice naming the room and its id.
    ChatInvitation {
        chat_id: u32,
        inviter: u32,
        /// The room's name. Peer text, clipped by `state::apply`.
        name: String,
    },
    /// 221 Chat Deleted (§7.11) — pushed to the members of the room that has
    /// gone, and to nobody else.
    ChatDeleted { chat_id: u32 },
    /// 301 Incoming Private Message (§7.7), read as who wrote and what they
    /// said.
    ///
    /// Delivered for **every** server, on screen or not: `state::apply` is what
    /// takes it, and the message this variant carries is the one
    /// `kdx_gui.py::on_private_message` used to drop when its server's window
    /// was behind another one.
    Pm { from: u32, text: String },
    /// A type 1 with a **real failure** in it (§7.10).
    ///
    /// `0/0` is the acknowledgement every request receives and is never sent as
    /// one of these; it arrives as `Frame { msgtype: 1, .. }` instead, because
    /// dropping it would break the one rule this file has. Reading the
    /// ever-present ack as an error is a mistake this tree has made before and
    /// it concluded the opposite of the truth.
    Error { opcode: u32, text: String },
    /// Anything that had no arm above, verbatim. Deferred features read these
    /// (§9), and a message type nobody has decoded yet still reaches the app.
    /// **KDX frames only** — see [`NetEvent::Hotline`].
    Frame { msgtype: u32, payload: Vec<u8> },
    /// A Hotline transaction that [`crate::hlsession::decode`] has no arm
    /// for, verbatim — the same rule as [`NetEvent::Frame`], kept apart from
    /// it on purpose: the shell's `apply_*_frame` handlers dispatch on KDX
    /// opcode numbers, and Hotline's transaction types (301, 410, 500 …)
    /// collide with them. A Hotline 301 delivered as `Frame { msgtype: 301 }`
    /// would be read as a KDX private message.
    Hotline(hotline_proto::Transaction),
    /// A folder's listing, already decoded — Hotline's 200 reply
    /// (`docs/hotline-protocol.md` §9.2) as the records the browser draws. KDX's
    /// 401 stays a [`NetEvent::Frame`] for the reason `state::apply` gives
    /// at its arm; both land in the same `listing` through the same sort.
    Listing(Vec<FileItem>),
    /// The server would not list the folder just asked for, in its words:
    /// the browser steps back to the folder it came from, since standing
    /// in a folder the server refuses makes every path under it refused
    /// too. A KDX refusal of a 400 arrives as an [`NetEvent::Error`] with
    /// that opcode and `state::apply` treats it the same way.
    ListingRefused { why: String },
    /// A Hotline 303's answer about `user_id` (`docs/hotline-protocol.md` §5.3):
    /// the name and the free text the server composed, or its refusal.
    UserInfo { user_id: u32, name: String, text: Result<String, String> },
    /// A Hotline server agreed to a transfer (§9.4, §9.6): the reference the
    /// second connection is opened with, for the transfer the shell asked
    /// for as `id`. The shell spawns the thread; the worker only asked.
    TransferTicket {
        id: u64,
        dir: crate::transfer::Dir,
        reference: u32,
        /// The 108: what the second connection carries (a download), or what
        /// this client declared (an upload).
        transfer_size: u32,
        /// The 207 of a download: the data fork's bytes.
        file_size: u32,
        /// The 116: transfers queued ahead of this one on the server.
        waiting: u16,
        /// The 203 of an upload reply: where to resume from.
        resume_from: Option<u32>,
        /// A folder transfer (§9.7): a conversation per item on the second
        /// connection rather than one stream, and `items` of them.
        folder: bool,
        items: u16,
    },
    /// The server refused the transfer `id` (§3.5), in its own words.
    TransferRefused { id: u64, why: String },
    /// A Hotline 206's answer for the item at `path`, as the record the info
    /// window shows — or the server's refusal, in its words.
    FileInfo { path: Vec<String>, item: Result<FileItem, String> },
    /// What became of a file operation, for the browser's status line: the
    /// server's refusal in its words. A KDX write's outcome arrives as the
    /// type-1 ack the shell reads; a Hotline one as this, and a success is
    /// the re-listing that follows rather than a sentence.
    FileOpNote(String),
    /// The newsgroups, already decoded — a Hotline worker's walk of the
    /// category tree (§10.3) as the records the News window's tree draws.
    /// KDX's 606 stays a [`NetEvent::Frame`], parsed by the shell.
    NewsGroups(Vec<Newsgroup>),
    /// One group's posts, oldest first, already decoded — a Hotline 371
    /// and its 400s (§10.4, §10.5). KDX's 608 stays a `Frame`.
    NewsMessages { group_id: u32, messages: Vec<NewsMessage> },
    /// The credentials a §7.4 transfer link needs, lifted off the [`Conn`].
    ///
    /// Emitted from [`pump`] and **not** from [`decode`], immediately after the
    /// [`NetEvent::ServerInfo`] for the 105 that produced it: `decode` is a
    /// free function with a payload and no `Conn`, so it cannot ask, and the
    /// two values are snooped by the connection rather than carried by the
    /// message. Re-emitted on every 105 and the newest wins — the key is
    /// per-login and a server may re-push its info at any time.
    ///
    /// Until this has arrived, Download and Upload are disabled and say so.
    /// That is `kdx-cli::do_files_get`'s own check, ported: without the 105 the
    /// transfer handshake is refused with the blanket `0x01`, which names no
    /// cause and reads exactly like a wrong password.
    TransferReady { master: Secret32, user_id: u32 },
    /// The link is finished. An **empty** `why` means "you asked for this".
    Closed { why: String },
}

/// One event, and which session it came from.
///
/// The id travels with every event because there is one receiver for every
/// session; the shell drops an `Inbound` whose id it does not know, which can
/// only be a frame that raced its own teardown since ids are never reused.
#[derive(Clone, Debug)]
pub struct Inbound {
    pub server: ServerId,
    pub ev: NetEvent,
}

/// Where a session is, as far as the UI is concerned.
///
/// The worker never reads this: it is the UI's own note of what it has been
/// told, and only the UI writes it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum LinkState {
    Dialling,
    Up,
    Down(String),
}

/// What the UI holds for a session it has dialled.
///
/// Deliberately *not* holding the [`std::thread::JoinHandle`]. The UI never
/// joins a worker — that is a blocking call on the UI thread, which is the one
/// thing this file exists to prevent — and every path out of the worker is
/// terminal, so a detached thread always ends on its own.
#[derive(Debug)]
pub struct SessionHandle {
    pub id: ServerId,
    pub host: String,
    pub port: u16,
    pub link: LinkState,
    tx: Sender<NetCmd>,
}

impl SessionHandle {
    /// Ask the session to do something. **Never blocks**: the channel is
    /// unbounded.
    ///
    /// False once the worker has gone, which is the only failure there is —
    /// there is no queue to be full and no socket to be slow on this side.
    pub fn send(&self, c: NetCmd) -> bool {
        self.tx.send(c).is_ok()
    }

    /// Hang up. The result is ignored on purpose: asking a session that has
    /// already ended to end is not a failure.
    pub fn close(&self) {
        let _ = self.send(NetCmd::Close);
    }
}

/// Spawn the worker. **Returns at once — nothing here dials.**
///
/// `trace`, when given, is the path [`Conn::set_trace`] writes every frame to;
/// see [`trace_writer`]. It is a debugging artefact and not a log, so it is off
/// unless somebody asked for it on the command line.
///
/// The thread is named `kdx-net-<id>`, which is what a debugger, a crash report
/// and `top -H` show.
pub fn dial(
    id: ServerId,
    d: Dial,
    out: Sender<Inbound>,
    waker: Waker,
    trace: Option<PathBuf>,
) -> SessionHandle {
    let (tx, rx) = mpsc::channel();
    let handle = SessionHandle {
        id,
        host: d.host.clone(),
        port: d.port,
        link: LinkState::Dialling,
        tx,
    };

    // Kept for the failure path below: `Builder::spawn` consumes the closure,
    // so the sink inside it is gone by the time an error comes back.
    let spare = (out.clone(), waker.clone());
    let sink = Out::new(id, out, waker);
    let spawned = match d.protocol {
        Protocol::Kdx => thread::Builder::new()
            .name(format!("kdx-net-{id}"))
            .spawn(move || worker(d, &rx, sink, trace)),
        Protocol::Hotline => thread::Builder::new()
            .name(format!("hotline-net-{id}"))
            .spawn(move || crate::hlsession::worker(d, &rx, sink, trace)),
    };

    if let Err(e) = spawned {
        // Out of threads, or a limit the process has hit. The UI asked for a
        // connection and must be told it has not got one; a `Dialling` handle
        // that never resolves is the worst of the three possible outcomes.
        let mut sink = Out::new(id, spare.0, spare.1);
        sink.send(NetEvent::Failed {
            why: format!("cannot start a thread for this connection: {e}"),
        });
        sink.flush();
    }
    handle
}

/// A handle whose worker is the test.
///
/// Everything the UI can do to a session it can do to this one, and the test
/// reads the commands off the returned receiver and injects inbound events by
/// cloning the shell's own `Sender<Inbound>`. That is the entire double: no
/// trait, no mock object, and it cannot drift from the real seam because it
/// *is* the real seam.
///
/// The link starts [`LinkState::Up`], not `Dialling`: a fake link has no dial
/// to wait for, and every test that uses one is testing a connected session.
pub fn fake_link(id: ServerId) -> (SessionHandle, Receiver<NetCmd>) {
    let (tx, rx) = mpsc::channel();
    (
        SessionHandle {
            id,
            host: "test".to_string(),
            port: 0,
            link: LinkState::Up,
            tx,
        },
        rx,
    )
}

// --- waking the UI ---------------------------------------------------------

/// Asking for a frame.
///
/// A trait with one implementation in the shipped binary, so that the *count*
/// of wakes is observable in a test: `Waker`'s own flag is consumed inside
/// `kdx-ui` and there is no way to read it from outside. Coalescing is the one
/// property of this seam that a person cannot see by looking at the screen — a
/// client that repaints fifty times a second still looks right — so it is worth
/// a trait to be able to assert it.
pub(crate) trait Wake: Send + 'static {
    fn wake(&self);
}

impl Wake for Waker {
    fn wake(&self) {
        Waker::wake(self);
    }
}

/// The worker's end of the event queue, with the wake coalescing on it.
pub(crate) struct Out<W: Wake> {
    server: ServerId,
    tx: Sender<Inbound>,
    wake: W,
    /// Events have been queued since the last wake.
    pending: bool,
    /// The UI's receiver has been dropped, so nothing can be delivered again.
    gone: bool,
}

impl<W: Wake> Out<W> {
    pub(crate) fn new(server: ServerId, tx: Sender<Inbound>, wake: W) -> Out<W> {
        Out {
            server,
            tx,
            wake,
            pending: false,
            gone: false,
        }
    }

    /// Queue one event. False once the UI has gone.
    ///
    /// **This does not wake.** Separating the two is what makes a burst cost
    /// one repaint: see [`Out::flush`].
    pub(crate) fn send(&mut self, ev: NetEvent) -> bool {
        if self.gone {
            return false;
        }
        if self
            .tx
            .send(Inbound {
                server: self.server,
                ev,
            })
            .is_err()
        {
            self.gone = true;
            return false;
        }
        self.pending = true;
        true
    }

    /// Ask for a frame, if anything has been queued since the last one.
    ///
    /// Called when the socket goes quiet, when [`MAX_BURST`] frames have gone
    /// by, and once on the way out. It is deliberately *not* called after every
    /// event: the shell drains this queue on its own tick whether or not it was
    /// woken, so the wake only ever buys latency, and buying it once for a
    /// hundred chat lines is the whole point.
    ///
    /// A pass on which nothing arrived wakes nothing at all, which is what
    /// keeps an idle client at zero repaints per second rather than fifty.
    pub(crate) fn flush(&mut self) {
        if self.pending {
            self.pending = false;
            self.wake.wake();
        }
    }

    pub(crate) fn is_gone(&self) -> bool {
        self.gone
    }
}

// --- the worker ------------------------------------------------------------

/// The read and write timeouts the loop uses.
///
/// A struct rather than two constants read directly so that a test can shorten
/// the sixty-second frame timeout and still exercise the real code path. There
/// is no way to reach it from outside this file and [`dial`] always uses
/// [`Timings::default`]; a live session's numbers are [`POLL`] and
/// [`FRAME_TIMEOUT`] and nothing configures them.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Timings {
    poll: Duration,
    frame: Duration,
}

impl Default for Timings {
    fn default() -> Timings {
        Timings {
            poll: POLL,
            frame: FRAME_TIMEOUT,
        }
    }
}

/// Dial, log in, announce ourselves, join the public room, then pump.
///
/// The order is `kdx-cli::Session::open`'s and `_connect_worker`'s, and the
/// reason is protocol.md §7.1, which is `CONFIRMED`: a real server sends 105
/// Server Info only after it has seen a 100, and a client that logs in and
/// waits gets 101 and nothing else — it never learns the transfer key and can
/// never download. The 202 follows for the same reason `_connect_worker` sends
/// one before it hands the session back: the first frames the UI sees then
/// already include the room.
fn worker<W: Wake>(d: Dial, cmds: &Receiver<NetCmd>, mut out: Out<W>, trace: Option<PathBuf>) {
    let addr = format!("{}:{}", d.host, d.port);

    // The trace file is opened *before* the socket. A `--trace` that cannot be
    // written is a failure of the thing the operator explicitly asked for, and
    // finding that out after the password has crossed the wire is finding it
    // out too late to be useful.
    let tracer = match trace {
        Some(ref p) => match trace_writer(p) {
            Ok(t) => Some(t),
            Err(e) => {
                out.send(NetEvent::Failed {
                    why: format!("cannot write the trace to {}: {e}", p.display()),
                });
                out.flush();
                return;
            }
        },
        None => None,
    };

    // The password is *bytes*: the key is `SHA1` of exactly these bytes (§4.4),
    // so an encoding chosen here would be invisible until the server answered
    // with its blanket refusal. Failing here names the real cause.
    let password = match conn::latin1(&d.password) {
        Ok(b) => b,
        Err(e) => {
            out.send(NetEvent::Failed {
                why: format!("cannot use this password: {e}"),
            });
            out.flush();
            return;
        }
    };

    let mut conn = match Conn::connect_login(&d.host, d.port, &d.login, &password) {
        Ok(c) => c,
        Err(e) => {
            out.send(NetEvent::Failed {
                why: format!("cannot log in to {addr}: {e}"),
            });
            out.flush();
            return;
        }
    };
    // Installed after the handshake because [`Conn::connect_login`] has no
    // tracing variant — `connect_with_trace` needs the master key, which
    // `connect_login` derives internally and does not hand back. The trace
    // therefore starts at the first §3 frame. See the report: a
    // `connect_login_with_trace` in `kdx-net` would close that gap and is not
    // this slice's file to add.
    conn.set_trace(tracer);

    // A name is what other people see; the login is the fallback, because an
    // empty 100 makes this client invisible in everyone's user list.
    let ident = if d.nick.is_empty() {
        d.login.as_str()
    } else {
        d.nick.as_str()
    };
    // dcc_port 0 leaves the template's default alone rather than advertising
    // "no listener"; this client never opens one (§8, §9).
    // The icon travels HERE, with the colours, and that is the fix: this call
    // passed `None` for the fourth argument while passing both colours, so a
    // client's icon never reached a server at login and had to be re-applied by
    // hand on every connection. `None` is still valid — `build_set_identity`
    // substitutes the stock template block for it — so a person who has picked
    // no picture sends exactly the record they sent before.
    let record = messages::build_set_identity(
        ident,
        Some(d.foreground),
        Some(d.background),
        d.icon.as_ref(),
        0,
    );
    if let Err(e) = conn.send_message(op::SET_IDENTITY, &record) {
        out.send(NetEvent::Failed {
            why: format!("cannot send 100 Set Identity to {addr}: {e}"),
        });
        out.flush();
        return;
    }
    if let Err(e) = conn.send_message(op::JOIN_CHAT, &messages::build_join_chat(PUBLIC_CHAT)) {
        out.send(NetEvent::Failed {
            why: format!("cannot join the public chat on {addr}: {e}"),
        });
        out.flush();
        return;
    }

    out.send(NetEvent::Opened {
        host: d.host.clone(),
        port: d.port,
    });
    out.flush();
    pump(conn, cmds, &mut out, Timings::default());
}

/// The read/write loop. Ends by returning, always after exactly one
/// [`NetEvent::Closed`].
///
/// Separate from [`worker`] so that a test can hand it a [`Conn`] built with
/// [`Conn::from_parts`] over a loopback pair and drive the other end by hand.
/// Every failure below — a peer that dies mid-frame, one that goes silent
/// mid-frame, one that claims a payload larger than the cap — is reachable that
/// way in milliseconds and is not reachable at all through a live server, which
/// is why the split exists.
pub(crate) fn pump<W: Wake>(mut conn: Conn, cmds: &Receiver<NetCmd>, out: &mut Out<W>, t: Timings) {
    // A second handle on the same socket. `peek` consumes nothing, so a
    // timeout on it costs nothing — which is the whole reason the poll can be
    // twenty milliseconds without making `Desynchronised` reachable.
    let peeker = match conn.try_clone_stream() {
        Ok(s) => s,
        Err(e) => {
            out.send(NetEvent::Closed {
                why: format!("cannot watch the socket: {e}"),
            });
            out.flush();
            return;
        }
    };

    let mut burst = 0usize;
    // Who a [`NetCmd::NewPrivateChat`] is for, until its 216 names the room.
    let mut invitee: Option<u32> = None;
    loop {
        if out.is_gone() {
            // The UI has dropped its receiver: the client is shutting down and
            // nothing said here could be heard. Close quietly.
            let _ = conn.shutdown();
            return;
        }

        match drain_cmds(&mut conn, cmds, out, &mut invitee) {
            CmdOutcome::Ran => {}
            CmdOutcome::Hangup => {
                let _ = conn.shutdown();
                // Empty: "you asked for this". The shell distinguishes a
                // deliberate hang-up from a dropped link on exactly this.
                out.send(NetEvent::Closed { why: String::new() });
                out.flush();
                return;
            }
            CmdOutcome::Broken(why) => {
                out.send(NetEvent::Closed { why });
                out.flush();
                return;
            }
        }

        if let Err(e) = conn.set_read_timeout(Some(t.poll)) {
            out.send(NetEvent::Closed {
                why: format!("cannot set a poll timeout: {e}"),
            });
            out.flush();
            return;
        }
        match peek(&peeker) {
            Peek::Ready => {}
            Peek::Idle => {
                // The socket went quiet. Whatever was read since the last wake
                // is complete, so hand it over now; this is where a burst is
                // paid for, once.
                out.flush();
                burst = 0;
                continue;
            }
            Peek::Eof => {
                out.send(NetEvent::Closed {
                    why: "the server closed the connection".to_string(),
                });
                out.flush();
                return;
            }
            Peek::Broken(why) => {
                out.send(NetEvent::Closed { why });
                out.flush();
                return;
            }
        }

        // A byte is there, so a frame has begun: give it the long timeout. If
        // it does not finish, those bytes are gone and the boundary with them
        // — `read_frame` reports `Desynchronised` and never a partial payload,
        // so a half-read frame cannot be delivered as if it were whole.
        if let Err(e) = conn.set_read_timeout(Some(t.frame)) {
            out.send(NetEvent::Closed {
                why: format!("cannot set a frame timeout: {e}"),
            });
            out.flush();
            return;
        }
        match conn.read_frame() {
            Ok((hdr, payload)) => {
                // The second half of a `NewPrivateChat`: the 216 names the
                // room the empty 200 made, and the person it was for is
                // invited into it now. The 216 still goes up as a frame.
                if hdr.msgtype == PRIVATE_CHAT {
                    if let Some(uid) = invitee.take() {
                        if let Some(info) = messages::parse_private_chat(&payload) {
                            if let Err(e) = conn.send_message(
                                CHAT_INVITE,
                                &messages::build_chat_invite(info.chat_id, &[uid]),
                            ) {
                                out.send(NetEvent::Closed { why: format!("{e}") });
                                out.flush();
                                return;
                            }
                        }
                    }
                }
                // The 105's own arm is in `decode`, which has no `Conn`. The
                // transfer key and our user id live on the connection, so they
                // are lifted here — AFTER the `ServerInfo`, so that a shell
                // handling them in order sees the server named before it sees
                // the credentials for it.
                let was_info = hdr.msgtype == op::SERVER_INFO;
                out.send(decode(hdr.msgtype, payload));
                if was_info {
                    if let (Some(m), Ok(uid)) =
                        (conn.transfer_master().copied(), conn.transfer_user_id())
                    {
                        out.send(NetEvent::TransferReady {
                            master: Secret32::new(m),
                            user_id: uid,
                        });
                        burst += 1;
                    }
                }
                burst += 1;
                if burst >= MAX_BURST {
                    out.flush();
                    burst = 0;
                }
            }
            Err(e) => {
                // Every terminal case lands here and looks the same from
                // outside: `Desynchronised`, `Closed { got, want }`, any `Io`,
                // and `FrameTooLarge`. The worker never retries and never
                // reconnects — reconnecting is a decision for the person at
                // the keyboard.
                out.send(NetEvent::Closed {
                    why: format!("{e}"),
                });
                out.flush();
                return;
            }
        }
    }
}

/// What draining the command queue decided.
enum CmdOutcome {
    /// Everything queued has been written.
    Ran,
    /// Hang up: either a [`NetCmd::Close`], or the UI dropped the handle, which
    /// means nothing can ever ask this session for anything again.
    Hangup,
    /// A write failed. The link is finished.
    Broken(String),
}

/// Write every queued command, then return. Never blocks on the queue.
///
/// A blocking *write* blocks this thread, which is the whole point of there
/// being a thread: [`Conn::connect_with`] leaves `CONNECT_TIMEOUT` (30 s) on
/// the write side, so a peer that stops reading costs this worker half a minute
/// and the UI nothing at all.
fn drain_cmds<W: Wake>(
    conn: &mut Conn,
    cmds: &Receiver<NetCmd>,
    out: &mut Out<W>,
    invitee: &mut Option<u32>,
) -> CmdOutcome {
    loop {
        match cmds.try_recv() {
            Ok(NetCmd::Close) => return CmdOutcome::Hangup,
            // A second 200 before the first 216 would leave two replies and no
            // way to tell which is which — the reply carries no reference to
            // the request beyond the frame's own. Refused, and said so.
            Ok(NetCmd::NewPrivateChat { .. }) if invitee.is_some() => {
                out.send(NetEvent::Error {
                    opcode: CREATE_PRIVATE_CHAT,
                    text: "one private room at a time; the last one is still coming".to_string(),
                });
            }
            Ok(NetCmd::NewPrivateChat { invite }) => {
                if let Err(e) = conn.send_message(CREATE_PRIVATE_CHAT, &[]) {
                    return CmdOutcome::Broken(format!("{e}"));
                }
                *invitee = Some(invite);
            }
            // §7.3 declares a component with a `u8`, so a name off a hostile
            // listing can be one this client cannot ask for again. Said
            // rather than swallowed, and the link is not the worse for it.
            Ok(NetCmd::ListFiles { path }) => match kdx_net::files::build_get_file_list(&path) {
                Ok(payload) => {
                    if let Err(e) = conn.send_message(kdx_net::files::op::GET_FILE_LIST, &payload) {
                        return CmdOutcome::Broken(format!("{e}"));
                    }
                }
                Err(e) => {
                    out.send(NetEvent::Error {
                        opcode: kdx_net::files::op::GET_FILE_LIST,
                        text: format!("that folder cannot be asked for: {e}"),
                    });
                }
            },
            // The four writes, as the §7.3 frames `fileops.rs` used to build.
            // A body that will not encode — a name past a `u8` length — is
            // an `Error` said, not a shortened name acted on.
            Ok(NetCmd::FileNewFolder { parent, name }) => {
                let body = kdx_net::files::build_create_folder(&parent, &name, "");
                if let Err(o) = file_write(conn, out, kdx_net::files::op::CREATE_FOLDER, body) {
                    return o;
                }
            }
            Ok(NetCmd::FileRename { path, new_name }) => {
                let body = kdx_net::files::build_set_file_info(&path, &new_name);
                if let Err(o) = file_write(conn, out, kdx_net::files::op::SET_FILE_INFO, body) {
                    return o;
                }
            }
            Ok(NetCmd::FileMove { parent, name, dest, alias }) => {
                let op = if alias { kdx_net::files::op::CREATE_ALIAS } else { kdx_net::files::op::MOVE };
                let body = kdx_net::files::build_fs_move(&dest, &parent, std::slice::from_ref(&name));
                if let Err(o) = file_write(conn, out, op, body) {
                    return o;
                }
            }
            Ok(NetCmd::FileTrash { parent, name }) => {
                let body = kdx_net::files::build_fs_items(&parent, std::slice::from_ref(&name));
                if let Err(o) = file_write(conn, out, kdx_net::files::op::MOVE_TO_TRASH, body) {
                    return o;
                }
            }
            // Not `build_get_file_list`, whose empty payload means the root:
            // a 409 asks about an item, and the root is not one (`info.rs`).
            Ok(NetCmd::FileInfo { path }) => {
                let body = kdx_net::files::build_path(&path);
                if let Err(o) = file_write(conn, out, kdx_net::files::op::GET_FILE_INFO, body) {
                    return o;
                }
            }
            // A KDX transfer is the shell's own §7.4 link; nothing asks a KDX
            // worker for a ticket. Answered rather than dropped, so a shell
            // that did would see it.
            Ok(NetCmd::Download { id, .. })
            | Ok(NetCmd::Upload { id, .. })
            | Ok(NetCmd::DownloadFolder { id, .. })
            | Ok(NetCmd::UploadFolder { id, .. }) => {
                out.send(NetEvent::TransferRefused {
                    id,
                    why: "a KDX transfer needs no ticket; the shell opens the link itself".to_string(),
                });
            }
            Ok(c) => {
                if let Err(e) = send_cmd(conn, c) {
                    return CmdOutcome::Broken(format!("{e}"));
                }
            }
            Err(TryRecvError::Empty) => return CmdOutcome::Ran,
            Err(TryRecvError::Disconnected) => return CmdOutcome::Hangup,
        }
    }
}

/// Send one §7.3 write, or say why its body would not encode.
fn file_write<W: Wake, E: fmt::Display>(
    conn: &mut Conn,
    out: &mut Out<W>,
    op: u32,
    body: Result<Vec<u8>, E>,
) -> Result<(), CmdOutcome> {
    match body {
        Ok(payload) => conn
            .send_message(op, &payload)
            .map_err(|e| CmdOutcome::Broken(format!("{e}"))),
        Err(e) => {
            out.send(NetEvent::FileOpNote(format!("that cannot be asked for: {e}")));
            Ok(())
        }
    }
}

/// One command as one §3 frame.
fn send_cmd(conn: &mut Conn, c: NetCmd) -> Result<(), ConnError> {
    match c {
        NetCmd::Topic { chat_id, topic } => conn.send_message(
            SET_CHAT_TOPIC,
            &messages::build_set_chat_topic(chat_id, &topic),
        ),
        NetCmd::Invite { chat_id, users } => {
            conn.send_message(CHAT_INVITE, &messages::build_chat_invite(chat_id, &users))
        }
        NetCmd::RoomList => conn.send_message(GET_CHAT_LIST, &messages::build_get_chat_list()),
        NetCmd::NewsGroups => conn.send_message(
            kdx_net::news::op::GET_NEWSGROUP_LIST,
            kdx_net::news::GET_NEWSGROUP_LIST_PAYLOAD,
        ),
        NetCmd::NewsLoad { group } => conn.send_message(
            kdx_net::news::op::GET_NEWS_MESSAGES,
            &kdx_net::news::build_get_news_messages(group),
        ),
        // §7.6: 611 has no parent field, so `reply_to` is the compose
        // window's own note and never the wire's (`newspost.rs`).
        NetCmd::NewsPost { group, title, body, .. } => conn.send_message(
            kdx_net::news::op::POST_NEWS_MESSAGE,
            &kdx_net::news::build_post_news(group, &title, &body),
        ),
        NetCmd::UserInfo { user_id } => {
            conn.send_message(152, &kdx_net::messages::build_get_user_info(user_id))
        }
        NetCmd::NewsDelete { group, message } => conn.send_message(
            kdx_net::news::op::DELETE_NEWS_MESSAGE,
            &kdx_net::news::build_delete_news_message(group, message),
        ),
        // 600 and 604 are one record (§7.6): the opcode follows the id.
        NetCmd::NewsGroupSave { spec } => conn.send_message(
            if spec.group_id == 0 {
                kdx_net::news::op::CREATE_NEWSGROUP
            } else {
                kdx_net::news::op::SET_NEWSGROUP
            },
            &kdx_net::news::build_newsgroup(&spec),
        ),
        NetCmd::NewsGroupDelete { group_id } => conn.send_message(
            kdx_net::news::op::DELETE_NEWSGROUP,
            &kdx_net::news::build_delete_newsgroup(group_id),
        ),
        // Handled by `drain_cmds`, which never gets here with one.
        NetCmd::NewPrivateChat { .. }
        | NetCmd::ListFiles { .. }
        | NetCmd::Download { .. }
        | NetCmd::Upload { .. }
        | NetCmd::DownloadFolder { .. }
        | NetCmd::UploadFolder { .. }
        | NetCmd::FileNewFolder { .. }
        | NetCmd::FileRename { .. }
        | NetCmd::FileMove { .. }
        | NetCmd::FileTrash { .. }
        | NetCmd::FileInfo { .. } => Ok(()),
        NetCmd::Chat { chat_id, text } => conn.send_message(
            op::SEND_CHAT_TEXT,
            &messages::build_chat_text(chat_id, &text),
        ),
        NetCmd::Join { chat_id } => {
            conn.send_message(op::JOIN_CHAT, &messages::build_join_chat(chat_id))
        }
        NetCmd::Leave { chat_id } => {
            conn.send_message(op::LEAVE_CHAT, &messages::build_leave_chat(chat_id))
        }
        NetCmd::Pm { to, text } => conn.send_message(
            SEND_PRIVATE_MESSAGE,
            &messages::build_private_message(to, &text),
        ),
        NetCmd::Raw { msgtype, payload } => conn.send_message(msgtype, &payload),
        // Handled by `drain_cmds`, which never gets here.
        NetCmd::Close => Ok(()),
    }
}

/// What one `peek` said.
enum Peek {
    /// At least one byte is buffered.
    Ready,
    /// Nothing arrived within the poll interval. Normal, and by far the common
    /// case: a chat server is quiet almost all the time.
    Idle,
    /// The peer closed cleanly.
    Eof,
    Broken(String),
}

/// Is there a byte to read?
///
/// `peek` consumes nothing, so this can be asked as often as we like and a
/// timeout costs nothing. The timeout it obeys is the one set on the [`Conn`]:
/// `try_clone` is a `dup(2)` and socket options live on the socket, not on the
/// descriptor, so the two handles share one `SO_RCVTIMEO`.
fn peek(s: &TcpStream) -> Peek {
    let mut one = [0u8; 1];
    match s.peek(&mut one) {
        Ok(0) => Peek::Eof,
        Ok(_) => Peek::Ready,
        // Both spellings: a `SO_RCVTIMEO` expiry is `WouldBlock` on Unix and
        // `TimedOut` on Windows.
        Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => Peek::Idle,
        // A signal is not a disconnection, and one arriving in the twenty
        // milliseconds this spends in the kernel would otherwise drop a live
        // session.
        Err(ref e) if e.kind() == ErrorKind::Interrupted => Peek::Idle,
        Err(e) => Peek::Broken(format!("{e}")),
    }
}


// --- 300/301, until `kdx_net::messages::op` has them (§8.2) -------------------

/// 300 Send Private Message (§7.7). Sent as [`NetCmd::Raw`]; the payload is
/// built by [`crate::state::build_private_message`].
pub use kdx_net::messages::op::SEND_PRIVATE_MESSAGE;

/// 301 Incoming Private Message (§7.7).
pub use kdx_net::messages::op::PRIVATE_MESSAGE_IN;

// --- the chat rooms, until `kdx_net::messages::op` has them ------------------
//
// `kdx_net::messages::op` names 202..208 and stops. The eleven below are the
// rest of §6.8/§6.9/§7.6 — every one of them has a measured codec in
// `kdx_net::messages` and a handler in `kdx-server`, and neither crate names
// the *numbers*. They are named here rather than written as bare integers in
// [`decode`] and in `rooms.rs`, for `SEND_PRIVATE_MESSAGE`'s reason: a bare
// 215 in one file and a bare 215 in another is a number nothing compares.
//
// **`captures/rust15/EVIDENCE.txt` is the authority for what each one does**,
// not `analysis/router-map.json` — 201, 204, 217 and 220 are absent from that
// map and all four demonstrably work against a stock 1.620 server.

/// 200 Create Private Chat → 216. An empty request.
pub use kdx_net::messages::op::CREATE_PRIVATE_CHAT;
/// 201 Delete Chat — a bare chat id. The stock Public Chat is refused `1/20`.
pub use kdx_net::messages::op::DELETE_CHAT;
/// 209 Set Chat Topic. **Answers nothing**: it produces a pushed 210 to every
/// member of the room including the sender, and a bad id produces silence.
pub use kdx_net::messages::op::SET_CHAT_TOPIC;
/// 210 Chat Topic Changed — the push 209 produces.
pub use kdx_net::messages::op::CHAT_TOPIC_CHANGED;
/// 211 Chat Invite — a chat id and a `u16be`-counted list of user ids.
pub use kdx_net::messages::op::CHAT_INVITE;
/// 212 Chat Invitation — the push 211 produces, to the invitees and nobody
/// else. The inviter gets no reply either way.
pub use kdx_net::messages::op::CHAT_INVITATION;
/// 214 Get Chat List → 215. The payload is ignored, so ours is empty.
pub use kdx_net::messages::op::GET_CHAT_LIST;
/// 215 Chat List. **A reply and never a push** — creating, changing or
/// deleting a room does not produce one, so a client that waits for a 215
/// after a 217 waits forever and a rooms window is refreshed by asking.
pub use kdx_net::messages::op::CHAT_LIST;
/// 216 Create Private Chat (R) — a 203 record with a zero timestamp.
pub use kdx_net::messages::op::PRIVATE_CHAT;
/// 217 Create Chat — the 0x30-byte chat record with the id left at 0. The
/// reply is an 8-byte type-1 `0/0`, **not** a 215 and not a 219.
pub use kdx_net::messages::op::CREATE_CHAT;
/// 218 Get Chat → 219.
pub use kdx_net::messages::op::GET_CHAT;
/// 219 Chat Info — the same 0x30-byte record 217 and 220 send.
pub use kdx_net::messages::op::CHAT_INFO;
/// 220 Set Chat — 219's record, edited.
pub use kdx_net::messages::op::SET_CHAT;
/// 221 Chat Deleted — pushed to the members of the deleted room and to nobody
/// else, not even to the session that sent the 201.
pub use kdx_net::messages::op::CHAT_DELETED;

/// One inbound frame as the event the UI reads.
///
/// The `_ =>` arm is not a hole: it is [`NetEvent::Frame`], which carries the
/// bytes verbatim, and every deferred feature in §9 reads them. A decoder that
/// refuses a malformed payload falls back to the same arm rather than to
/// nothing — a frame that this build cannot parse is still a frame that
/// arrived, and a later build, or a person reading a trace, can make sense of
/// it.
pub(crate) fn decode(msgtype: u32, payload: Vec<u8>) -> NetEvent {
    match msgtype {
        op::USER_LIST => {
            // `parse_user_list` reports a desync when the walk does not land
            // exactly on the end of the payload. The users it did read are
            // still users and are still delivered; the raw bytes are in the
            // trace when one is on, which is where a shape bug gets diagnosed.
            // Surfacing the warning would need an arm the contract does not
            // have — see the report.
            NetEvent::Users(messages::parse_user_list(&payload).users)
        }
        op::USER_CHANGED | op::USER_JOINED => match messages::parse_user_record(&payload, 0) {
            Some((u, _)) => NetEvent::UserChanged(u),
            None => NetEvent::Frame { msgtype, payload },
        },
        op::USER_DEPARTED => match messages::parse_user_departed(&payload) {
            Some(d) => NetEvent::UserGone(d.user_id),
            None => NetEvent::Frame { msgtype, payload },
        },
        op::SERVER_INFO => match messages::parse_server_info(&payload) {
            Some(i) => NetEvent::ServerInfo {
                name: i.name,
                description: i.description,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        // §6.7a: four bytes, then the text. A payload too short to hold even
        // the four is not a greeting and goes through as itself.
        op::SERVER_GREETING if payload.len() >= 4 => {
            NetEvent::Greeting(messages::text(&payload[4..]))
        }
        op::CHAT_WINDOW_INFO => match messages::parse_chat_window_info(&payload) {
            Some(c) => NetEvent::ChatInfo {
                chat_id: c.chat_id,
                name: c.name,
                members: c.members,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        op::CHAT_USER_JOINED => match messages::parse_chat_user(&payload) {
            Some(c) => NetEvent::ChatJoined {
                chat_id: c.chat_id,
                user: c.user_id,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        op::CHAT_USER_DEPARTED => match messages::parse_chat_user(&payload) {
            Some(c) => NetEvent::ChatParted {
                chat_id: c.chat_id,
                user: c.user_id,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        op::RECV_CHAT_TEXT | op::SEND_CHAT_TEXT => match messages::parse_chat_text(&payload) {
            Some(c) => NetEvent::Chat {
                chat_id: c.chat_id,
                sender: c.sender_id,
                text: c.text,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        // The chat rooms. Every codec here is `kdx-net`'s, measured against a
        // stock 1.620 server in `captures/rust15`; a payload that refuses to
        // parse falls through to `NetEvent::Frame` as everything else does.
        CHAT_LIST => NetEvent::ChatList(messages::parse_chat_list(&payload).chats),
        CHAT_TOPIC_CHANGED => match messages::parse_chat_topic(&payload) {
            Some(t) => NetEvent::ChatTopic {
                chat_id: t.chat_id,
                user: t.user_id,
                topic: t.topic,
                nickname: t.nickname,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        CHAT_INVITATION => match messages::parse_chat_invitation(&payload) {
            Some(i) => NetEvent::ChatInvitation {
                chat_id: i.chat_id,
                inviter: i.inviter_id,
                name: i.name,
            },
            None => NetEvent::Frame { msgtype, payload },
        },
        CHAT_DELETED => match messages::parse_chat_deleted(&payload) {
            Some(chat_id) => NetEvent::ChatDeleted { chat_id },
            None => NetEvent::Frame { msgtype, payload },
        },
        // 301 (§7.7). The codec is on loan in `state.rs` until `kdx-net` grows
        // it (§8.2). A payload that refuses to parse goes through as a frame
        // rather than as nothing — the rule this whole `match` is written to.
        PRIVATE_MESSAGE_IN => match crate::state::parse_private_message(&payload) {
            Some((from, text)) => NetEvent::Pm { from, text },
            None => NetEvent::Frame { msgtype, payload },
        },
        // `0/0` is the acknowledgement *every* request receives (§7.10) and is
        // never an error. It is not dropped either: it goes through as a frame,
        // so that a deferred feature waiting on a reply can still see it and so
        // that this file keeps its one rule.
        op::ERROR => match messages::parse_error(&payload) {
            Some(e) if e.failed() => NetEvent::Error {
                opcode: e.opcode,
                // `message()` and not `to_string()`: the latter appends
                // "answering N", which is the `opcode` field said twice.
                text: e.message().into_owned(),
            },
            _ => NetEvent::Frame { msgtype, payload },
        },
        _ => NetEvent::Frame { msgtype, payload },
    }
}

// --- the trace file --------------------------------------------------------

/// Append every frame to `path` as direction, type, name, length and hex.
///
/// `impl/kdx_gui.py::_trace_writer`, ported, with its line format kept so that
/// the two clients' traces read the same: `%s %-5d %-24s len=%-6d %s`.
///
/// Two divergences, both deliberate:
///
/// * **It appends and never truncates**, where the Python truncates once at
///   open. The Python has one trace path and one session to put in it; this
///   client can have several sessions and `--trace` names one file, so
///   truncating would mean the last session to connect erased the others. Each
///   session writes a banner naming itself, and each line is one `write_all`,
///   so two sessions interleave by whole lines and lose nothing.
/// * **The file handle is held open** rather than reopened per line. One worker
///   owns this closure and calls it from one thread, so there is nothing to
///   lock; the Python's per-line open-and-close is what its lock is for.
///
/// A write that fails after the file has been opened is **ignored**: this is a
/// debugging artefact, not a log, and losing a session because a disk filled up
/// while tracing it would be the tail wagging the dog. Failing to open it at
/// all is a different matter and is reported by the caller, because the
/// operator asked for a trace and would otherwise never learn there was none.
fn trace_writer(path: &Path) -> io::Result<Trace> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)?;
        }
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(
        f,
        "# Kadex session trace: direction, opcode, length, payload hex"
    )?;
    Ok(Box::new(move |dir: Dir, msgtype: i64, payload: &[u8]| {
        let name = u32::try_from(msgtype)
            .ok()
            .and_then(messages::type_name)
            .unwrap_or("?");
        // `fmt::Write` into one buffer, not a `format!` per byte: a news
        // article or a file listing is a large payload and this runs on the
        // session's own thread, where a million allocations would be felt by
        // the session it is meant to be diagnosing.
        use fmt::Write as _;
        let mut line = format!("{dir} {msgtype:<5} {name:<24} len={:<6} ", payload.len());
        for b in payload {
            let _ = write!(line, "{b:02x}");
        }
        line.push('\n');
        let _ = f.write_all(line.as_bytes());
        let _ = f.flush();
    }))
}

// --- tests -----------------------------------------------------------------
//
// Two kinds, and between them every failure the network can produce:
//
//   * through `dial`, against a bare `TcpListener` that misbehaves — refused,
//     dies mid-handshake, answers with rubbish. No fixture at all;
//   * through `pump`, against a `Conn::from_parts` pair over loopback that
//     shares a key with us and speaks real §3 frames — dies mid-frame, goes
//     silent mid-frame, claims a payload past the cap, floods.
//
// A live server is `tests/session_live.rs`, against this repository's own
// `kdxd`. A public KDX server is never a test target.

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    use kdx_proto::keyderive::MASTER_LEN;
    use kdx_proto::keysched::expand;

    /// A [`Wake`] that counts instead of drawing.
    #[derive(Clone)]
    struct Counter(Arc<AtomicUsize>);

    impl Wake for Counter {
        fn wake(&self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn counter() -> (Counter, Arc<AtomicUsize>) {
        let n = Arc::new(AtomicUsize::new(0));
        (Counter(n.clone()), n)
    }

    /// Two connections keyed alike over a loopback socket, with no handshake.
    ///
    /// Legitimate because §5 is symmetric and neither side checks the other's
    /// sequence counter — `Conn::from_parts` exists for the server side, which
    /// learns the key during the handshake rather than before it. What it buys
    /// is the ability to send a *deliberately broken* frame, which no real peer
    /// will do on request.
    fn pair() -> (Conn, Conn) {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = l.local_addr().expect("addr");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = l.accept().expect("accept");
        let master = [0x5au8; MASTER_LEN];
        (
            Conn::from_parts(client, expand(&master), master, 0),
            Conn::from_parts(server, expand(&master), master, 0),
        )
    }

    /// Run `pump` on a thread with the near end of a pair, and hand back the
    /// far end plus everything needed to drive and watch it.
    struct Pumped {
        peer: Conn,
        rx: Receiver<Inbound>,
        cmd: Sender<NetCmd>,
        wakes: Arc<AtomicUsize>,
        join: Option<thread::JoinHandle<()>>,
    }

    impl Pumped {
        fn start(frame: Duration, prepare: impl FnOnce(&mut Conn)) -> Pumped {
            let (mut ours, peer) = pair();
            prepare(&mut ours);
            let (tx, rx) = mpsc::channel();
            let (cmd_tx, cmd_rx) = mpsc::channel();
            let (wake, wakes) = counter();
            let mut out = Out::new(7, tx, wake);
            let t = Timings {
                poll: Duration::from_millis(20),
                frame,
            };
            let join = thread::spawn(move || pump(ours, &cmd_rx, &mut out, t));
            Pumped {
                peer,
                rx,
                cmd: cmd_tx,
                wakes,
                join: Some(join),
            }
        }

        /// The next event, or a panic naming what was being waited for.
        fn next(&self, what: &str) -> NetEvent {
            match self.rx.recv_timeout(Duration::from_secs(10)) {
                Ok(i) => {
                    assert_eq!(i.server, 7, "every event carries its session's id");
                    i.ev
                }
                Err(e) => panic!("no {what} arrived: {e}"),
            }
        }

        /// Hang up and join. Every test ends here, so a pump left running is a
        /// test failure and not a leaked thread.
        fn finish(&mut self) {
            let _ = self.cmd.send(NetCmd::Close);
            if let Some(j) = self.join.take() {
                j.join().expect("the worker thread ended cleanly");
            }
        }
    }

    impl Drop for Pumped {
        fn drop(&mut self) {
            // A test that fails mid-way must not leave a thread on a socket.
            let _ = self.cmd.send(NetCmd::Close);
            if let Some(j) = self.join.take() {
                let _ = j.join();
            }
        }
    }

    /// **The 216's token is what the 211 is addressed by**, and the pair is
    /// one flow the worker runs: a `NewPrivateChat` is an empty 200, and the
    /// 211 for the person goes out into whatever room the 216 names. One at
    /// a time, because two 200s in flight would leave two 216s and no way
    /// to tell which answered which.
    #[test]
    fn a_new_private_chat_is_a_200_then_a_211_into_the_216s_token() {
        let mut p = Pumped::start(Duration::from_secs(5), |_| {});
        p.cmd.send(NetCmd::NewPrivateChat { invite: 12 }).unwrap();
        let (hdr, payload) = p.peer.read_frame().expect("the 200");
        assert_eq!(hdr.msgtype, CREATE_PRIVATE_CHAT);
        assert!(payload.is_empty(), "a 200 carries no payload at all");

        // A second one before the 216: refused, and said so, and not sent.
        p.cmd.send(NetCmd::NewPrivateChat { invite: 13 }).unwrap();
        match p.next("the refusal") {
            NetEvent::Error { opcode, text } => {
                assert_eq!(opcode, CREATE_PRIVATE_CHAT);
                assert!(text.contains("one private room at a time"), "{text}");
            }
            other => panic!("{other:?}"),
        }

        // The 216 names the room; the 211 goes into it, for the first person.
        p.peer
            .send_message(
                PRIVATE_CHAT,
                &messages::build_chat_window_info(0xDEAD_BEEF, "Private", &[], 0),
            )
            .unwrap();
        let (hdr, payload) = p.peer.read_frame().expect("the 211");
        assert_eq!(hdr.msgtype, CHAT_INVITE);
        let inv = messages::parse_chat_invite(&payload).expect("parses");
        assert_eq!(inv.0, 0xDEAD_BEEF, "addressed by the 216's token");
        assert_eq!(inv.1, vec![12], "for the person who was clicked, not the refused one");
        // The 216 itself still reached the UI, as a frame.
        let ev = p.next("the 216");
        assert!(matches!(ev, NetEvent::Frame { msgtype, .. } if msgtype == PRIVATE_CHAT), "{ev:?}");

        // And now another may be made.
        p.cmd.send(NetCmd::NewPrivateChat { invite: 13 }).unwrap();
        let (hdr, _) = p.peer.read_frame().expect("a second 200");
        assert_eq!(hdr.msgtype, CREATE_PRIVATE_CHAT);
        p.finish();
    }

    fn dial_to(host: &str, port: u16) -> (Receiver<Inbound>, SessionHandle) {
        let (tx, rx) = mpsc::channel();
        let waker = kdx_ui::app::App::new(1, 1).waker();
        let d = Dial {
            protocol: Protocol::Kdx,
            host: host.to_string(),
            port,
            login: "tester".to_string(),
            password: "secret".to_string(),
            nick: "tester".to_string(),
            foreground: [0, 0, 0],
            background: [0xff, 0xcc, 0x00],
            icon: None,
        };
        // `tx` is *moved* into the worker, so the receiver reports
        // `Disconnected` the moment the thread returns: that is how these tests
        // assert the thread ended rather than wedged.
        let h = dial(3, d, tx, waker, None);
        (rx, h)
    }

    fn expect_failed(rx: &Receiver<Inbound>, addr: &str) -> String {
        match rx.recv_timeout(Duration::from_secs(40)) {
            Ok(Inbound {
                server: 3,
                ev: NetEvent::Failed { why },
            }) => {
                assert!(
                    why.contains(addr),
                    "a failure has to name what could not be reached; got {why:?}"
                );
                why
            }
            other => panic!("expected one Failed, got {other:?}"),
        }
    }

    // -- the dial fails ------------------------------------------------------

    #[test]
    fn a_refused_connection_is_one_failed_and_the_thread_ends() {
        // Bind to learn a port that is certainly free, then close it, so the
        // connect is refused rather than merely unanswered. Anything else is a
        // test that waits for a timeout somewhere on the network.
        let port = {
            let l = TcpListener::bind("127.0.0.1:0").expect("bind");
            l.local_addr().expect("addr").port()
        };
        let (rx, _h) = dial_to("127.0.0.1", port);
        expect_failed(&rx, &format!("127.0.0.1:{port}"));
        assert!(
            rx.recv().is_err(),
            "Failed is terminal: no Closed follows it, and the worker ends"
        );
    }

    #[test]
    fn a_peer_that_dies_during_the_handshake_is_one_failed() {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let t = thread::spawn(move || {
            // Accept and drop: the opener is read by nobody and the challenge
            // never comes.
            let _ = l.accept();
        });
        let (rx, _h) = dial_to("127.0.0.1", port);
        expect_failed(&rx, &format!("127.0.0.1:{port}"));
        assert!(rx.recv().is_err(), "the worker ended");
        t.join().expect("listener thread");
    }

    #[test]
    fn rubbish_instead_of_a_challenge_is_one_failed() {
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();
        let t = thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                // Drain the opener *before* replying. Closing a socket that
                // still has unread bytes in it sends an RST, and the client
                // then fails on its own write with ECONNRESET instead of on the
                // read — a different message, arriving at a different point.
                // The first draft of this test asserted the wording without
                // varying the timing and passed four runs out of five.
                let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
                let mut sink = [0u8; 1024];
                while let Ok(n) = std::io::Read::read(&mut s, &mut sink) {
                    if n == 0 {
                        break;
                    }
                }
                let _ = s.write_all(b"nope");
            }
        });
        let (rx, _h) = dial_to("127.0.0.1", port);
        let why = expect_failed(&rx, &format!("127.0.0.1:{port}"));
        assert!(
            why.contains("closed after 4/"),
            "four bytes is not a challenge, and the count is the diagnosis; got {why:?}"
        );
        assert!(rx.recv().is_err(), "the worker ended");
        t.join().expect("listener thread");
    }

    #[test]
    fn a_password_above_latin1_fails_by_name_and_never_dials() {
        let (tx, rx) = mpsc::channel();
        let waker = kdx_ui::app::App::new(1, 1).waker();
        let d = Dial {
            protocol: Protocol::Kdx,
            host: "127.0.0.1".to_string(),
            // Port 1 is not listening; if this ever dialled, the test would
            // still pass on the message but would take a connect timeout to do
            // it. It does not dial: the password is checked first.
            port: 1,
            login: "tester".to_string(),
            password: "sn\u{20ac}wman".to_string(),
            nick: String::new(),
            foreground: [0, 0, 0],
            background: [0, 0, 0],
            icon: None,
        };
        let started = Instant::now();
        let _h = dial(1, d, tx, waker, None);
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Inbound {
                ev: NetEvent::Failed { why },
                ..
            }) => assert!(why.contains("password"), "got {why:?}"),
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the password is checked before the socket, so this cannot wait on a dial"
        );
    }

    #[test]
    fn an_untraceable_path_fails_before_anything_is_dialled() {
        // A listener that accepts and never speaks. Dialling it costs
        // `CONNECT_TIMEOUT` — thirty seconds — so finishing in well under a
        // second is the proof that the trace file is opened first and that no
        // password ever left this process.
        let l = TcpListener::bind("127.0.0.1:0").expect("bind");
        let port = l.local_addr().expect("addr").port();

        let (tx, rx) = mpsc::channel();
        let waker = kdx_ui::app::App::new(1, 1).waker();
        let d = Dial {
            protocol: Protocol::Kdx,
            host: "127.0.0.1".to_string(),
            port,
            login: "tester".to_string(),
            password: "secret".to_string(),
            nick: String::new(),
            foreground: [0, 0, 0],
            background: [0, 0, 0],
            icon: None,
        };
        // A path whose parent is a file, not a directory.
        let bad = std::env::temp_dir().join(format!("kdx-gui-trace-parent-{port}"));
        fs::write(&bad, b"x").expect("make a file");

        let started = Instant::now();
        let _h = dial(1, d, tx, waker, Some(bad.join("trace.txt")));
        match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Inbound {
                ev: NetEvent::Failed { why },
                ..
            }) => assert!(why.contains("trace"), "got {why:?}"),
            other => panic!("expected Failed, got {other:?}"),
        }
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "the trace is opened before the socket, so this cannot have dialled"
        );
        let _ = fs::remove_file(&bad);
        drop(l);
    }

    // -- the link dies -------------------------------------------------------

    #[test]
    fn a_peer_that_dies_mid_frame_closes_the_link_and_delivers_nothing() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        // A real frame, of which only the first half is ever sent.
        let whole = p.peer.encode_message(op::RECV_CHAT_TEXT, &[0u8; 64]);
        let half = whole.len() / 2;
        let mut raw = p.peer.try_clone_stream().expect("second handle");
        raw.write_all(&whole[..half]).expect("write half a frame");
        raw.shutdown(std::net::Shutdown::Both).expect("shutdown");

        match p.next("a Closed") {
            NetEvent::Closed { why } => assert!(!why.is_empty(), "a dropped link says why"),
            other => panic!("a half-frame must never be delivered as a frame: {other:?}"),
        }
        assert!(p.rx.recv().is_err(), "exactly one Closed, then end");
        p.finish();
    }

    #[test]
    fn a_peer_that_goes_silent_mid_frame_closes_the_link() {
        // The frame timeout is shortened so the test takes a quarter of a
        // second instead of a minute; the code path is the live one.
        let mut p = Pumped::start(Duration::from_millis(250), |_| {});
        let whole = p.peer.encode_message(op::RECV_CHAT_TEXT, &[0u8; 64]);
        let mut raw = p.peer.try_clone_stream().expect("second handle");
        // Two bytes: enough for the peek to say "a frame has begun" and far too
        // few for the header. Then nothing, ever.
        raw.write_all(&whole[..2]).expect("write two bytes");

        let started = Instant::now();
        match p.next("a Closed") {
            NetEvent::Closed { why } => assert!(
                why.contains("boundary") || why.contains("closed") || why.contains("time"),
                "a silent peer mid-frame desynchronises the stream; got {why:?}"
            ),
            other => panic!("expected Closed, got {other:?}"),
        }
        assert!(
            started.elapsed() >= Duration::from_millis(200),
            "it waited for the frame timeout rather than giving up on the poll"
        );
        p.finish();
    }

    #[test]
    fn a_frame_larger_than_the_cap_closes_the_link_before_it_is_allocated() {
        // The cap is lowered so the test does not have to move sixty-four
        // mebibytes; the check it exercises is `read_frame`'s own, unchanged.
        let mut p = Pumped::start(Duration::from_millis(300), |c| c.set_max_payload(64));
        p.peer
            .send_message(op::RECV_CHAT_TEXT, &[0u8; 4096])
            .expect("send an oversized frame");

        match p.next("a Closed") {
            NetEvent::Closed { why } => assert!(
                why.contains("4096") || why.contains("larger") || why.contains("64"),
                "the refusal should name the size; got {why:?}"
            ),
            other => panic!("expected Closed, got {other:?}"),
        }
        p.finish();
    }

    #[test]
    fn a_clean_close_by_the_peer_is_one_closed() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        p.peer.shutdown().expect("shutdown");
        match p.next("a Closed") {
            NetEvent::Closed { why } => assert!(why.contains("closed"), "got {why:?}"),
            other => panic!("expected Closed, got {other:?}"),
        }
        p.finish();
    }

    #[test]
    fn a_ui_that_has_gone_ends_the_worker() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        // The shell exited: its receiver is dropped, so nothing this session
        // says can be heard by anybody.
        drop(std::mem::replace(&mut p.rx, mpsc::channel().1));
        p.peer
            .send_message(
                op::RECV_CHAT_TEXT,
                &messages::build_chat_text_push(1, 2, "hi"),
            )
            .expect("send");
        p.finish();
    }

    // -- the link works ------------------------------------------------------

    #[test]
    fn a_command_becomes_a_frame_and_close_is_deliberate() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        p.cmd
            .send(NetCmd::Chat {
                chat_id: PUBLIC_CHAT,
                text: "hello there".to_string(),
            })
            .expect("queue a chat");

        p.peer
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let (hdr, payload) = p.peer.read_frame().expect("read the 207");
        assert_eq!(hdr.msgtype, op::SEND_CHAT_TEXT);
        let ct = messages::parse_chat_text(&payload).expect("parse the 207");
        assert_eq!(ct.chat_id, PUBLIC_CHAT);
        assert_eq!(ct.text, "hello there");

        p.cmd.send(NetCmd::Close).expect("queue a close");
        match p.next("a Closed") {
            NetEvent::Closed { why } => assert_eq!(
                why, "",
                "an empty reason is how the shell knows the hang-up was ours"
            ),
            other => panic!("expected Closed, got {other:?}"),
        }
        p.finish();
    }

    #[test]
    fn dropping_the_handle_hangs_up() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        // Nothing can ever command this session again, so it ends — and it ends
        // as a deliberate close, because losing the handle is the client going
        // away and not the server dropping the link.
        drop(std::mem::replace(&mut p.cmd, mpsc::channel().0));
        match p.next("a Closed") {
            NetEvent::Closed { why } => assert_eq!(why, ""),
            other => panic!("expected Closed, got {other:?}"),
        }
        p.finish();
    }

    #[test]
    fn every_inbound_frame_reaches_the_app_including_ones_with_no_decoder() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        // One of each: decoded, acknowledged, refused, and unheard-of. The
        // count going in is the count coming out — a dropped frame is what this
        // whole file is arranged to make impossible.
        p.peer
            .send_message(
                op::RECV_CHAT_TEXT,
                &messages::build_chat_text_push(1, 9, "x"),
            )
            .expect("208");
        p.peer
            .send_message(op::ERROR, &messages::build_error(0, 0, 207))
            .expect("the ack");
        p.peer
            .send_message(op::ERROR, &messages::build_error(1, 20, 400))
            .expect("a refusal");
        p.peer.send_message(9999, b"deferred").expect("unknown");

        let a = p.next("the 208");
        assert!(matches!(a, NetEvent::Chat { sender: 9, .. }), "{a:?}");
        let b = p.next("the ack");
        assert!(
            matches!(b, NetEvent::Frame { msgtype: 1, .. }),
            "0/0 is the acknowledgement every request gets, never an Error: {b:?}"
        );
        let c = p.next("the refusal");
        match c {
            NetEvent::Error { opcode, ref text } => {
                assert_eq!(opcode, 400);
                assert_eq!(text, "Access Denied");
            }
            other => panic!("a real failure is an Error: {other:?}"),
        }
        let d = p.next("the unknown type");
        match d {
            NetEvent::Frame { msgtype, payload } => {
                assert_eq!(msgtype, 9999);
                assert_eq!(payload, b"deferred");
            }
            other => panic!("a type with no arm still arrives: {other:?}"),
        }
        p.finish();
    }

    // -- waking --------------------------------------------------------------

    #[test]
    fn an_idle_link_never_asks_for_a_frame() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        // Ten poll intervals of nothing at all.
        thread::sleep(Duration::from_millis(200));
        assert_eq!(
            p.wakes.load(Ordering::Relaxed),
            0,
            "a quiet server must cost zero repaints, not fifty a second"
        );
        p.finish();
    }

    #[test]
    fn a_burst_of_frames_costs_far_fewer_wakes_than_frames() {
        let mut p = Pumped::start(Duration::from_millis(300), |_| {});
        const N: usize = 20;
        // One write, so the whole burst is in the receiving socket's buffer
        // before the loop reads the first frame — which is the condition a
        // chatty server produces and the condition coalescing is for.
        let mut all = Vec::new();
        for _ in 0..N {
            all.extend_from_slice(&p.peer.encode_message(
                op::RECV_CHAT_TEXT,
                &messages::build_chat_text_push(1, 1, "x"),
            ));
        }
        let mut raw = p.peer.try_clone_stream().expect("second handle");
        raw.write_all(&all).expect("write the burst");

        for i in 0..N {
            match p.next("a chat line") {
                NetEvent::Chat { .. } => {}
                other => panic!("frame {i} of the burst: {other:?}"),
            }
        }
        // Let the pump notice the silence and flush whatever is left.
        thread::sleep(Duration::from_millis(80));
        let wakes = p.wakes.load(Ordering::Relaxed);
        assert!(wakes >= 1, "the burst has to be handed over at some point");
        assert!(
            wakes < N,
            "{N} frames cost {wakes} wakes; a chatty server must not mean one repaint per frame"
        );
        p.finish();
    }

    // -- the double ----------------------------------------------------------

    #[test]
    fn a_fake_link_carries_commands_to_the_test() {
        let (h, rx) = fake_link(11);
        assert_eq!(h.id, 11);
        assert_eq!(h.link, LinkState::Up);
        assert!(h.send(NetCmd::Join { chat_id: 3 }));
        h.close();
        assert!(matches!(rx.recv(), Ok(NetCmd::Join { chat_id: 3 })));
        assert!(matches!(rx.recv(), Ok(NetCmd::Close)));
    }

    #[test]
    fn a_handle_whose_worker_has_gone_says_so_and_does_not_block() {
        let (h, rx) = fake_link(12);
        drop(rx);
        assert!(!h.send(NetCmd::Join { chat_id: 1 }), "no receiver, no send");
        h.close();
    }

    // -- decoding ------------------------------------------------------------

    #[test]
    fn the_greeting_starts_after_its_four_bytes() {
        match decode(op::SERVER_GREETING, messages::build_greeting("be nice")) {
            NetEvent::Greeting(s) => assert_eq!(s, "be nice"),
            other => panic!("{other:?}"),
        }
        // Too short to be a greeting at all: it still arrives, as itself.
        match decode(op::SERVER_GREETING, vec![0, 0]) {
            NetEvent::Frame { msgtype: 107, .. } => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_departure_carries_only_an_id() {
        match decode(op::USER_DEPARTED, messages::build_user_departed(42)) {
            NetEvent::UserGone(42) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_malformed_record_arrives_as_bytes_rather_than_as_nothing() {
        // Three bytes cannot be a user record; the frame is still delivered.
        match decode(op::USER_JOINED, vec![1, 2, 3]) {
            NetEvent::Frame {
                msgtype: 103,
                payload,
            } => assert_eq!(payload, vec![1, 2, 3]),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_password_is_never_in_the_debug_output() {
        let d = Dial {
            protocol: Protocol::Kdx,
            host: "h".to_string(),
            port: 1,
            login: "l".to_string(),
            password: "hunter2".to_string(),
            nick: "n".to_string(),
            foreground: [0, 0, 0],
            background: [0, 0, 0],
            icon: None,
        };
        let s = format!("{d:?}");
        assert!(!s.contains("hunter2"), "{s}");
        assert!(s.contains("password: \"<set>\""), "{s}");
        // The icon is summarised for the same reason, though for length and not
        // for secrecy: a derived `Debug` prints a 256-entry palette and 1024
        // indices into every trace line and failure message this file writes.
        assert!(s.contains("icon: \"<none>\""), "{s}");
    }

    // -- the trace file ------------------------------------------------------

    #[test]
    fn a_trace_names_the_type_and_hexes_the_payload() {
        let path = std::env::temp_dir().join(format!(
            "kdx-gui-trace-{}.txt",
            std::process::id() as u64 * 31 + 7
        ));
        let _ = fs::remove_file(&path);
        {
            let mut t = trace_writer(&path).expect("open the trace");
            t(Dir::Tx, i64::from(op::SEND_CHAT_TEXT), &[0xde, 0xad]);
        }
        let body = fs::read_to_string(&path).expect("read it back");
        assert!(body.starts_with("# Kadex session trace"), "{body}");
        assert!(body.contains("TX 207  "), "{body}");
        assert!(body.contains("Send Chat Text"), "{body}");
        assert!(body.contains("len=2"), "{body}");
        assert!(body.contains("dead"), "{body}");

        // It appends: a second session tracing to the same path adds to it
        // rather than erasing what the first one wrote.
        {
            let mut t = trace_writer(&path).expect("reopen the trace");
            t(Dir::Rx, 9999, &[]);
        }
        let body = fs::read_to_string(&path).expect("read it back");
        assert!(body.contains("dead"), "the first session's frame survived");
        assert!(body.contains("RX 9999  ?"), "{body}");
        let _ = fs::remove_file(&path);
    }
}
