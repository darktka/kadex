//! What the client knows about one server, and the one function that changes it.
//!
//! # The rule this whole slice exists to get right
//!
//! `impl/kdx_gui.py` routes every inbound handler through `self.win`, which
//! returns a `_NoWindows()` when the acting server is not the one on screen.
//! So `on_private_message` calls `self._open("pm", …)`, gets `None`, and **the
//! message is dropped**. A background server's private messages were lost
//! entirely, and the check that lost them looked like a sensible guard.
//!
//! **Therefore: state is updated for every event, from every server, whether or
//! not a window exists.** [`apply`] takes no [`kdx_ui::app::Ui`], cannot ask
//! whether anything is on screen, and always runs. Widgets are updated only
//! from state, only afterwards, and only when there is a window — which is
//! `serverwin::refresh`, and the single `window_mut(...)` in it is the only
//! place the client asks "is it on screen".
//!
//! The Python needed `_NoWindows`, `_acting` and `_state_field` because its
//! windows are keyed by *role* and shared between servers. Ours are keyed by
//! *server*, which deletes the problem rather than guarding it.
//!
//! # This file names no widget and no socket
//!
//! Two exceptions, argued, and they are the same argument twice.
//!
//! [`RowStyle`]. A chat row's style is **data the server sent** — a user's own
//! two colours, §6.1 — and not decoration. `kdx_ui::theme::retheme` is
//! documented as leaving row styles alone for exactly that reason; do not undo
//! it.
//!
//! [`IndexedImage`], for the two pictures §6.1 and §6.1a put on the wire: a
//! user's icon and a server's banner. Those are pixels a peer sent, as much
//! part of a user's record as their name is, and the alternative is worse than
//! the exception — the decode would then live in whichever window happened to
//! draw it, and be redone on every refresh. A picture is held here, decoded
//! once, and handed out by [`Rc`]. It is still not a widget: nothing in this
//! file knows where either one is drawn, or whether it is.
//!
//! # Why [`apply`] takes a [`Compose`]
//!
//! A widening of the app contract's `apply(&mut ServerState, &NetEvent)`, and
//! it is stated here rather than hidden. A chat row is *pre-wrapped*: wrapping
//! needs a font, a scale and a column width, none of which are state. The
//! alternatives were worse — re-wrapping three hundred rows on every frame, or
//! letting the shell append the line *after* `apply`, which puts a second
//! "and also do this" beside the rule that inbound state is applied first and
//! unconditionally. A composer is passed in, so the wrapping is the caller's
//! and the *decision that a line exists* stays here.

use std::collections::BTreeMap;
use std::rc::Rc;

use kdx_net::files::{op as filesop, FileItem};
use kdx_net::news::{NewsMessage, Newsgroup};
use kdx_net::messages::{ChatListEntry, UserRecord, PUBLIC_CHAT};
use kdx_ui::list::RowStyle;
use kdx_ui::theme::Color;
use kdx_ui::IndexedImage;

use crate::banner::{self, Banner, SERVER_ICON};

/// 155 Rcv Broadcast Message (§7.10) — a **push**, and the reason this file
/// decodes it: `session::decode` turns the frames it knows into `NetEvent`s,
/// and this one has no event of its own.
const RCV_BROADCAST: u32 = 155;
/// 151 Disconnect Message (§7.10) — why the socket is about to go.
const DISCONNECT_MESSAGE: u32 = 151;
use crate::files;
use crate::text as gtext;
use crate::session::{LinkState, NetEvent, Protocol, Secret32, ServerId};
use crate::store::LogKind;

// =============================================================================
// Constants
// =============================================================================

/// How many rows one room keeps. `kdx_gui.py::add_chat_line`'s `del log[:-300]`.
///
/// A cap and not a scrollback setting: three hundred wrapped rows is more than
/// a window shows and less than a memory problem, and what is worth keeping is
/// in `~/.kdx/history`, which is not capped.
pub const CHAT_MAX: usize = 300;

// --- 300/301, on loan from kdx-net (§7.7) ------------------------------------
//
// The codec lives here and not in `pm.rs` so that `session::decode` can obey
// its own rule — *"if you are adding an arm, add it to `decode` and take the
// case away from `NetEvent::Frame`"* — without `session.rs`, which never sees a
// widget, importing a window module. It is protocol encoding on loan: app
// contract §8.2 wants `build_private_message` / `parse_private_message` in
// `kdx_net::messages`, and when they land this block is deleted and the two
// calls redirected. Nothing else changes.

/// How many rows one conversation keeps. `kdx_gui.py::_pm_append`'s
/// `del lines[:-500]`, ported — a cap, not a scrollback setting: what is worth
/// keeping is in `~/.kdx/history`, which is not capped.
pub const PM_MAX_ROWS: usize = 500;

/// 300/301's fixed header (§7.7): the id at `+0x00` and twelve zero bytes.
// The §7.7 private-message codec moved to `kdx_net::messages`, where a
// protocol codec belongs: `kdx-irc`'s gateway carries private messages too,
// and a second copy of a wire format is a second thing to get wrong. The
// reasoning about the layout — the absent length prefix, the latin-1 fallback,
// why the text is not capped here — went with it.
pub use kdx_net::messages::{build_private_message, parse_private_message, PM_HEADER};

// =============================================================================
// What changed
// =============================================================================

/// Which parts of a server's window a change could possibly have touched.
///
/// It exists so one chat line does not rebuild an eight-row user list, and it
/// gates **only** the two list rebuilds — see `serverwin::refresh`, which
/// recomputes the title, the enabled flags and the status line every call
/// because their failure modes are not symmetrical.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct Change {
    pub users: bool,
    pub chat: bool,
    pub title: bool,
    pub status: bool,
    /// This server's §6.1a banner arrived or changed.
    ///
    /// Not one of `serverwin::refresh`'s four: the banner is drawn on the
    /// SIDEBAR, which belongs to no server, so nothing in the server window
    /// reads this. It is here because the sidebar is refreshed from the same
    /// drain loop and needs to know that a picture it is showing has been
    /// replaced.
    pub banner: bool,
    /// The room LIST changed — a 215 arrived, or a 221 took a room out of it.
    ///
    /// Not one of the server window's either: it is read by `rooms.rs`, which
    /// is a window of its own. Kept here rather than as a second return value
    /// because `merge` is what folds a tick's worth of events together, and a
    /// flag outside `Change` would need its own copy of that.
    pub rooms: bool,
    /// A room's NAME, TOPIC or MEMBERSHIP changed, so a room window's title
    /// bar, topic line and member list are stale.
    ///
    /// Separate from `chat`, which is about the transcript: a 205 adds a row
    /// to one list and a line to the other, but a 210 changes the topic and
    /// says so in the transcript, and a 203 for a room whose window is shut
    /// changes neither thing on screen.
    pub room: bool,
    /// A short sound this event asks for (`crate::sounds`), if any.
    ///
    /// **Here rather than played where it happens**, because `apply` is a
    /// function of state and an event and nothing else — the rule at the top of
    /// this file — and opening an audio device is not that. The shell plays it,
    /// which is also where the "is it turned on" setting lives.
    ///
    /// At most one per tick, which [`Change::merge`] enforces: two events in
    /// one tick that both want a sound are two sounds on top of each other, and
    /// a client that chirps twice at once is a client somebody mutes.
    pub sound: Option<crate::sounds::Effect>,
}

impl Change {
    /// Nothing at all happened, so there is nothing to draw.
    pub fn any(self) -> bool {
        self.users
            || self.chat
            || self.title
            || self.status
            || self.banner
            || self.rooms
            || self.room
            || self.sound.is_some()
    }

    /// Both, for a tick that applied several events to one server before it
    /// refreshed the window once.
    pub fn merge(self, o: Change) -> Change {
        Change {
            users: self.users || o.users,
            chat: self.chat || o.chat,
            title: self.title || o.title,
            status: self.status || o.status,
            banner: self.banner || o.banner,
            rooms: self.rooms || o.rooms,
            room: self.room || o.room,
            // **The FIRST, not the last and not both.** A tick that saw a
            // join and a departure would otherwise play two chirps over each
            // other, which is noise rather than information; the first is the
            // one that happened first.
            sound: self.sound.or(o.sound),
        }
    }

    /// Everything — for opening a window, which has nothing on it yet.
    ///
    /// Everything *drawable*. **No sound**: this is "redraw the lot", and
    /// opening a window is not an event anybody wants a chirp for.
    pub fn all() -> Change {
        Change {
            users: true,
            chat: true,
            title: true,
            status: true,
            banner: true,
            rooms: true,
            room: true,
            sound: None,
        }
    }
}

// =============================================================================
// Turning a message into rows
// =============================================================================

/// How a message becomes display rows, and where it is written down.
///
/// Implemented by the shell, which owns the [`crate::text::Measurer`], the
/// theme and the column width; and by two-line test doubles, which is the other
/// reason it is a trait — every test in `tests/headless_client.rs` can drive
/// [`apply`] without a font.
pub trait Compose {
    /// One message, wrapped and styled. `prefix` is `"<who> "` or empty;
    /// `markup` is false for our own notices, because running `* joined X *`
    /// through the markdown turns it into a bullet.
    fn rows(
        &mut self,
        room: u32,
        body: &str,
        prefix: &str,
        markup: bool,
    ) -> Vec<(String, RowStyle)>;

    /// Append to `~/.kdx/history`. Never raises and never blocks anything —
    /// *"a log must not break a chat"* (`impl/kdxlog.py::Log.append`). A
    /// composer whose owner has history turned off does nothing here.
    fn log(&mut self, room: &str, kind: LogKind, who: &str, text: &str);
}

// =============================================================================
// The state
// =============================================================================

/// One room's name, membership and transcript.
#[derive(Clone, Debug, Default)]
pub struct ChatRoom {
    /// From 203, or `"Public Chat"` for the room every session joins.
    pub name: String,
    /// From 203/205/206 — who is in this ROOM, which is not the same list as
    /// who is on the server.
    pub members: Vec<u32>,
    /// Display rows, already wrapped and already styled, capped at
    /// [`CHAT_MAX`].
    pub rows: Vec<(String, RowStyle)>,
    /// From 210 — *"text that appears at the bottom of the window … a short
    /// description of what is currently being discussed"* (the vendor manual's
    /// Chat Window, `Topic`).
    ///
    /// May be empty in two different ways that look the same and are: a room
    /// nobody has set one for, and a room somebody cleared it for. A 209 with a
    /// zero length is legal and the 210 that follows carries an empty string.
    pub topic: String,
    /// Who set it, for the line the topic is drawn on. Already clipped.
    pub topic_by: String,
    /// Whether a 203 has ever arrived for this room, i.e. whether **we** are in
    /// it rather than merely knowing it exists.
    ///
    /// A 215 tells us about every room this account may see, and a client that
    /// treated "listed" as "joined" would offer Leave for rooms it was never
    /// in — and, worse, would draw an empty member list as though the room were
    /// empty.
    pub joined: bool,
}

// =============================================================================
// What a §7.4 transfer link needs
// =============================================================================

/// The credentials one server's transfers are opened with.
///
/// A §7.4 transfer is a **separate connection with its own key** (app contract
/// §2.1): it is opened, used once and closed, and neither the UI thread nor the
/// session worker ever touches its socket. What it needs to start is the 32
/// bytes off the 105 and this session's own user id, and **neither is carried
/// by a message** — both are snooped by the [`Conn`](kdx_net::conn::Conn) and
/// lifted out by `session::pump` as
/// [`NetEvent::TransferReady`](crate::session::NetEvent::TransferReady).
///
/// The host and port are copied in beside them so that a transfer thread needs
/// nothing but this: it is spawned from the shell, which holds no `Conn`, and
/// making it go and look the address up again would be a second place the
/// address could be wrong.
///
/// **`master` is a [`Secret32`] and not an array.** This `Debug` is reachable
/// from `ServerState`'s, and therefore from every trace of the shell's tables;
/// the newtype is what makes all of them print `<transfer key>` instead of the
/// key.
#[derive(Clone, Debug)]
pub struct Creds {
    pub master: Secret32,
    pub user_id: u32,
    pub host: String,
    pub port: u16,
}

/// Everything that belongs to one connection.
#[derive(Clone, Debug)]
pub struct ServerState {
    pub id: ServerId,
    pub host: String,
    pub port: u16,
    /// What the address book or the connect box was told: `"host:port"` until a
    /// 105 arrives, then `"name (host:port)"`. `kdx_gui.py::on_server_info`.
    pub label: String,
    /// 105's own name for itself, which is what a person recognises a board by
    /// and what the window is titled with. It is **not** an identity — see
    /// [`crate::store::history_key`].
    pub name: String,
    pub description: String,
    /// 107, the message of the day. Shown on request rather than shoved into
    /// the transcript: it can be forty lines of rules.
    pub greeting: String,
    /// 106, this server's banner (§6.1a) — `kdx_gui.py::ServerState.icon`.
    ///
    /// `None` is both "this server sent no 106" and "it sent one this client
    /// will not draw", and the two are deliberately the same on screen: the
    /// wordmark stays up either way. See [`crate::banner`].
    pub banner: Option<Banner>,
    pub link: LinkState,
    /// Which protocol this server speaks. Set by the shell when it dials;
    /// read where the two differ above the seam — a KDX transfer opens its
    /// own §7.4 link with the 105's credentials, a Hotline one asks the
    /// worker for a ticket first.
    pub protocol: Protocol,
    /// The SERVER's users (101/102/103/104).
    pub users: Vec<UserRecord>,
    /// Each user's §6.1 icon as something the toolkit can blit, by user id.
    ///
    /// A cache, and it exists because the alternative is measurable: the user
    /// list is rebuilt on **every** 101/102/103/104, and building the image
    /// afresh in [`ServerState::user_style`] would flatten 1,024 indices and
    /// rebuild a 256-entry palette per user per rebuild — on a busy board, on
    /// every join. Held by [`Rc`], so handing it to a `RowStyle` copies a
    /// pointer.
    ///
    /// **Kept exactly in step with `users`** by [`apply`], which is the only
    /// thing that writes either: replaced wholesale on a 101, one entry on a
    /// 102/103, and removed on a 104. A stale entry here would draw a departed
    /// user's face beside whoever inherited their id.
    pub icons: BTreeMap<u32, Rc<IndexedImage>>,
    pub chats: BTreeMap<u32, ChatRoom>,
    /// Every room this account may see, as the last 215 listed them (§6.8).
    ///
    /// **As old as the last 214 we sent**, and that is not a defect to work
    /// around: a stock server pushes a 215 for nothing at all — not for a 217,
    /// not for a 220, not for a 201 (`captures/rust15/c1-ops.txt` §1) — so a
    /// client that waited for one to arrive would wait for ever. `rooms.rs`
    /// asks again after every change it makes, and the window has a Refresh.
    ///
    /// Separate from `chats`, which is the rooms we are *in*: the two overlap
    /// and neither contains the other. A private chat somebody invited us into
    /// is in `chats` and is absent from `kdxd`'s 215 by that server's own
    /// choice, and every room on a big board is in this and in no `chats`.
    pub rooms: Vec<ChatListEntry>,
    /// Rooms in first-open order — the room-window slot map, exactly as
    /// `pm_order` is the conversation windows'. Keyed by CHAT ID, which is the
    /// one thing about a room a 220 cannot change.
    pub room_order: Vec<u32>,
    /// The last thing worth saying about this server in a status line.
    pub status: String,

    // --- private messages (§7.7) ----------------------------------------
    //
    // Written by [`apply`] for **every** server, with or without a window —
    // see this module's own comment, and `pm.rs`'s.
    /// One correspondent's transcript, already wrapped and styled, capped at
    /// [`PM_MAX_ROWS`]. Keyed by the other person's user id, which is what a
    /// 301 carries and the only thing that survives them renaming themselves.
    pub pm_threads: BTreeMap<u32, Vec<(String, RowStyle)>>,
    /// How many messages from each correspondent have not been looked at.
    /// Summed over every server, this is what lights the sidebar lamp.
    pub pm_unread: BTreeMap<u32, usize>,
    /// Correspondents in first-open order — the conversation-window slot map
    /// (app contract §3.5). A slot is never reused within a run, exactly as a
    /// [`ServerId`] is not, so a window can never quietly inherit somebody
    /// else's conversation.
    pub pm_order: Vec<u32>,

    // --- news (app contract §5.3) --------------------------------------------
    //
    // The WINDOW spans servers — that is what the tree is for, so it cannot be
    // driven by whichever server happens to be in front — but the DATA is per
    // connection and lives here, which is what lets one window draw several.
    /// 606's groups for this server, in the order it sent them.
    pub newsgroups: Vec<Newsgroup>,
    /// Whether this server's branch of the tree is expanded. A view property,
    /// kept with the server rather than with the window, so that closing the
    /// News window and opening it again does not collapse everything.
    pub news_open: bool,
    /// A loaded board, by group id. Absent means "never read", which is not the
    /// same as an empty group and is the distinction 613 turns on: a push for a
    /// group that has been loaded fetches the post, a push for one that has not
    /// moves the Count and nothing else.
    pub news_msgs: BTreeMap<u32, Vec<NewsMessage>>,
    /// This server's account class names, from 506, **in id order** — the id
    /// *is* the index (§7.5), which is also how a newsgroup's two access masks
    /// number their bits (§7.6, bit 31 = class 0).
    ///
    /// Empty until a 505 has been asked and answered, and it stays empty for an
    /// account that may not ask: 505 is gated on §7.5's byte 9 `0x40`, which
    /// only an administrator holds, and a refusal is a `1/20` that lands in the
    /// transcript like any other. The newsgroup editor is the only reader, and
    /// it is built so that an empty list costs the *names* and never the masks
    /// — see `newsgroup::rows`.
    ///
    /// Names only. The 16-byte permission bitmap each 506 record also carries
    /// is what an accounts editor would need, and there is no accounts editor;
    /// keeping it here would be storing a privilege table nothing consults.
    pub classes: Vec<String>,

    // --- the file browser (app contract §5.1) --------------------------------
    //
    // PER CONNECTION, and that is the correction to the Python. `kdx_gui.py`
    // keeps one `self.path` and one `self.listing` for the whole client, so a
    // 401 from a server in the background overwrites the folder you are looking
    // at in the foreground — and Download then acts on the row you can see with
    // the listing you cannot. Keyed by server, the question cannot be asked.
    /// Where the browser is: §7.3 path components, empty at the server root.
    pub path: Vec<String>,
    /// The current folder, **already in display order** — folders first, then
    /// case-insensitively by name. Sorted once here, when the 401 arrives,
    /// and never again per paint.
    pub listing: Vec<FileItem>,
    /// A 401 whose walk desynchronised still lists what it read; this is what
    /// went wrong, for the browser's status line. Never swallowed:
    /// `FileList::count` and the number of records may legitimately disagree,
    /// and the disagreement is the diagnostic, not the length.
    pub listing_note: Option<String>,

    /// The folder the browser stood in before the listing now in flight was
    /// asked for — `path` is written when the request goes out (`Client::
    /// browse`), and this is where it goes back to if the server refuses.
    /// Cleared when a listing lands.
    pub path_before: Option<Vec<String>>,

    /// What the last §7.3 write said, for the browser's status line.
    ///
    /// **Its own field and not [`listing_note`](Self::listing_note)**, which
    /// means one specific thing — a 401 whose walk desynchronised — and is
    /// drawn with a `"listing incomplete:"` prefix that would be a lie in front
    /// of a refused Delete. Two different facts, two fields, and `files::refresh`
    /// decides which one the line shows.
    ///
    /// Cleared when a new listing arrives, because a note about the folder you
    /// were in is not about the folder you are in.
    pub fileop_note: Option<String>,

    /// What this server's transfers are opened with, once its 105 has arrived.
    ///
    /// **`None` disables Download and Upload**, and the browser says
    /// `"waiting for the server's 105"` rather than failing later.
    /// `kdx-cli::do_files_get` makes the same check for the same reason:
    /// without the key the transfer handshake is refused with the blanket
    /// `0x01`, which names no cause and reads exactly like a wrong password.
    pub transfer: Option<Creds>,
}

impl ServerState {
    /// The server refused to list the folder the browser stands in: back to
    /// the one before it ([`path_before`](Self::path_before)), or one level
    /// up when nothing was recorded — a folder that cannot be listed cannot
    /// be stood in, since every path under it would be refused too.
    pub fn step_back_from_refused_folder(&mut self) {
        match self.path_before.take() {
            Some(before) => self.path = before,
            None => {
                self.path.pop();
            }
        }
    }

    /// A fresh state for a connection that has been asked for and not yet made.
    pub fn new(id: ServerId, host: &str, port: u16) -> ServerState {
        let label = format!("{host}:{port}");
        ServerState {
            id,
            host: host.to_string(),
            port,
            label,
            name: String::new(),
            description: String::new(),
            greeting: String::new(),
            banner: None,
            link: LinkState::Dialling,
            protocol: Protocol::Kdx,
            users: Vec::new(),
            icons: BTreeMap::new(),
            chats: BTreeMap::new(),
            rooms: Vec::new(),
            room_order: Vec::new(),
            status: String::new(),
            pm_threads: BTreeMap::new(),
            pm_unread: BTreeMap::new(),
            pm_order: Vec::new(),
            newsgroups: Vec::new(),
            news_open: true,
            news_msgs: BTreeMap::new(),
            classes: Vec::new(),
            path: Vec::new(),
            listing: Vec::new(),
            listing_note: None,
            path_before: None,
            fileop_note: None,
            transfer: None,
        }
    }

    /// `"host:port"`, which is what the history is filed under and what the
    /// window is titled with until 105 arrives.
    pub fn address(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    /// The record for one user id.
    pub fn user(&self, uid: u32) -> Option<&UserRecord> {
        self.users.iter().find(|u| u.user_id == uid)
    }

    /// A name for a user id, with `kdx_gui.py::user_name`'s fallback: a chat
    /// line carries a sender id and nothing else (§6.5), and `"user 41"` is
    /// more use than an empty string — for a sender who has left the server
    /// between speaking and being drawn, it is all there is.
    pub fn user_name(&self, uid: u32) -> String {
        match self.user(uid) {
            Some(u) if !u.name.is_empty() => u.name.clone(),
            _ => format!("user {uid}"),
        }
    }

    /// The row style a user picks for themselves (§6.1).
    ///
    /// `kdx_gui.py::_user_style`, ported with its reason: *"An all-black
    /// foreground on an all-black background is what a client sends when it has
    /// never been given colours; drawing that literally would make the name
    /// invisible, so leave the theme's own colours."* Hence `fg == bg` gives an
    /// empty style rather than two colours.
    ///
    /// The icon comes out of [`ServerState::icons`], which [`apply`] fills from
    /// the same record this style is built from; `ListView` draws it at the
    /// left of the first column, at 1:1 when the row is tall enough and by
    /// dropping every Nth pixel when it is not.
    ///
    /// A user with no icon gets `None`, and their name then starts at the left
    /// margin rather than where everyone else's begins.
    ///
    /// That ragged edge is what the Python shows and it is rarer than it looks:
    /// the black-and-amber hatch beside most names in the vendor's own user
    /// list (`captures/chat-sent.png`, `captures/rust13/gui-banner.png`) is not
    /// a placeholder the client draws for the iconless — it is a real §6.1
    /// block, the stock icon a client that has never been given one still
    /// *sends*. So a record with no icon at all is a record from something
    /// hand-rolled, and drawing nothing for it is honest. Reserving the 36 px
    /// anyway would need an all-transparent image, which would make
    /// [`RowStyle::icon`] mean "space" rather than "picture".
    pub fn user_style(&self, u: &UserRecord) -> RowStyle {
        let mut st = RowStyle::default();
        if u.foreground != u.background {
            st.fg = Some(rgb(u.foreground));
            st.bg = Some(rgb(u.background));
        }
        st.icon = self.icons.get(&u.user_id).cloned();
        st
    }

    /// Remember one user's icon, or forget it if they now have none.
    ///
    /// `messages::parse_icon_block` is what produced the [`Icon`] and it admits
    /// nothing but exactly [`ICON_W`] x [`ICON_H`], so the image this builds is
    /// always that size; a palette index past the end of a short palette is
    /// transparent by [`IndexedImage`]'s own rule, which is what a hostile icon
    /// costs — a hole in its owner's face.
    ///
    /// Called from [`apply`] only. Nothing else may write this map: it is the
    /// invariant that keeps a departed user's picture from being drawn beside
    /// the next person to be given their id.
    fn remember_icon(&mut self, u: &UserRecord) {
        match &u.icon {
            Some(ic) => {
                self.icons.insert(u.user_id, crate::icon::to_image(ic));
            }
            None => {
                self.icons.remove(&u.user_id);
            }
        }
    }

    /// The room, made if this is the first we have heard of it.
    fn room(&mut self, cid: u32) -> &mut ChatRoom {
        self.chats.entry(cid).or_insert_with(|| ChatRoom {
            name: default_room_name(cid),
            ..ChatRoom::default()
        })
    }

    /// What the history file for a room is called.
    ///
    /// `kdx_gui.py::chat_log_name`, minus the `safe_name` — [`crate::store`]
    /// does that at the point it builds a path, so the escaping lives in one
    /// place rather than at every call.
    pub fn room_log_name(&self, cid: u32) -> String {
        match self.chats.get(&cid) {
            Some(r) if !r.name.is_empty() => r.name.clone(),
            _ => default_room_name(cid),
        }
    }

    /// Append rows to a room, trimming to [`CHAT_MAX`].
    ///
    /// Public because the shell uses the same path for the history replay and
    /// for its own notices — *"appends `* disconnected: <why> *` … through the
    /// same path a chat line takes"* — so there is exactly one place a row can
    /// enter a transcript.
    pub fn push_rows(&mut self, cid: u32, rows: Vec<(String, RowStyle)>) {
        let room = self.room(cid);
        room.rows.extend(rows);
        if room.rows.len() > CHAT_MAX {
            let drop = room.rows.len() - CHAT_MAX;
            room.rows.drain(..drop);
        }
    }


    // --- the rooms --------------------------------------------------------

    /// Which window slot this room already has, if it has one.
    pub fn room_slot(&self, cid: u32) -> Option<usize> {
        self.room_order.iter().position(|c| *c == cid)
    }

    /// The same, allocating one on first open.
    ///
    /// `None` past [`crate::ids::MAX_ROOM_WINDOWS`], which is
    /// [`ServerState::pm_slot_alloc`]'s refusal for its reason: `ids::room_win`
    /// **panics** above that rather than folding into the next server's ids, so
    /// the refusal has to happen here, where there is a status line to say it
    /// on. A slot is never reused within a run, so a window cannot silently
    /// become a different room after the first one is deleted.
    pub fn room_slot_alloc(&mut self, cid: u32) -> Option<usize> {
        if let Some(i) = self.room_slot(cid) {
            return Some(i);
        }
        if self.room_order.len() >= crate::ids::MAX_ROOM_WINDOWS {
            return None;
        }
        self.room_order.push(cid);
        Some(self.room_order.len() - 1)
    }

    /// Which room a window slot belongs to.
    pub fn room_at(&self, slot: usize) -> Option<u32> {
        self.room_order.get(slot).copied()
    }

    /// The 215 record for one room, if the last list held it.
    pub fn listed(&self, cid: u32) -> Option<&ChatListEntry> {
        self.rooms.iter().find(|r| r.chat_id == cid)
    }

    /// A name to show for a room: what the 203 called it, else what the last
    /// 215 called it, else `chatN`.
    ///
    /// Two sources because neither is always there — a room we are in but that
    /// is filtered out of our 215 has only the 203, and a room in the list we
    /// have never joined has only the 215 — and one function so that a room
    /// cannot be called two different things in two windows of the same client.
    ///
    /// **Already clipped**, at [`crate::text::CLIP_CELL`]: a 215 name is a `u8`
    /// length so it is bounded at 255 bytes, but a 203's is not bounded by the
    /// frame at all, and both end up in a cell and in a window title.
    pub fn room_name(&self, cid: u32) -> String {
        let joined = self.chats.get(&cid).map(|r| r.name.as_str()).unwrap_or("");
        if !joined.is_empty() {
            return crate::text::clip(joined, crate::text::CLIP_CELL);
        }
        match self.listed(cid) {
            Some(e) if !e.name.is_empty() => crate::text::clip(&e.name, crate::text::CLIP_CELL),
            _ => default_room_name(cid),
        }
    }

    // --- private messages -------------------------------------------------

    /// Which conversation window slot this correspondent already has.
    ///
    /// A lookup and never a search of the current user list: a conversation has
    /// to survive the other person leaving the server, and the user list does
    /// not.
    pub fn pm_slot(&self, uid: u32) -> Option<usize> {
        self.pm_order.iter().position(|u| *u == uid)
    }

    /// The same, allocating one on first open. `None` past
    /// [`crate::ids::MAX_PM_WINDOWS`] — the id block holds 128 conversations
    /// per server and `ids::pm_win` **panics** above that rather than folding
    /// into the next server's ids, so the refusal has to happen here, where
    /// there is a status line to say it on.
    pub fn pm_slot_alloc(&mut self, uid: u32) -> Option<usize> {
        if let Some(i) = self.pm_slot(uid) {
            return Some(i);
        }
        if self.pm_order.len() >= crate::ids::MAX_PM_WINDOWS {
            return None;
        }
        self.pm_order.push(uid);
        Some(self.pm_order.len() - 1)
    }

    /// Append one message to a conversation, wrapped and styled.
    ///
    /// `_pm_append`, ported, including its cap. The prefix is `"<who>: "` and
    /// [`Compose::rows`] gives it `plain_upto`, so the markdown italicises what
    /// was said and not who said it (`text::chat_rows`).
    ///
    /// The room passed to the composer is [`PUBLIC_CHAT`] because a composer
    /// wraps to a *width*, and a conversation is not a room; the width a PM is
    /// wrapped at is `pm::log_width`'s and reaches this through the composer
    /// the shell hands in.
    pub fn pm_append(&mut self, uid: u32, who: &str, text: &str, c: &mut dyn Compose) {
        let prefix = format!("{who}: ");
        let rows = c.rows(PUBLIC_CHAT, text, &prefix, true);
        let lines = self.pm_threads.entry(uid).or_default();
        lines.extend(rows);
        if lines.len() > PM_MAX_ROWS {
            let drop = lines.len() - PM_MAX_ROWS;
            lines.drain(..drop);
        }
    }

    /// `"N users online"`, `kdx_gui.py::refresh_users`'s wording and its
    /// singular.
    fn user_count_line(&self) -> String {
        let n = self.users.len();
        format!("{n} user{} online", if n == 1 { "" } else { "s" })
    }
}

/// `"Public Chat"` for the room every session joins, `"chatN"` otherwise —
/// `kdx_gui.py::chat_log_name` and `open_chat`'s title fallback.
fn default_room_name(cid: u32) -> String {
    if cid == PUBLIC_CHAT {
        "Public Chat".to_string()
    } else {
        format!("chat{cid}")
    }
}

/// Three bytes off the wire as a colour. `Color` is `0x00RRGGBB`, which is what
/// the whole raster backend blits, so this is a shift and not a conversion.
pub fn rgb(c: [u8; 3]) -> Color {
    Color(((c[0] as u32) << 16) | ((c[1] as u32) << 8) | c[2] as u32)
}

// =============================================================================
// The one function that changes anything
// =============================================================================

/// Fold one inbound event into one server's state.
///
/// **Pure with respect to the screen**: no window is looked at, no window is
/// written to, and there is no path by which the presence of a window could
/// change what this does. That is the whole correction — see the module
/// comment.
///
/// Everything it decides to *say* goes through `c`, which turns a message into
/// rows and writes the history line. A composer that does neither is legal and
/// is what most tests pass.
pub fn apply(st: &mut ServerState, ev: &NetEvent, c: &mut dyn Compose) -> Change {
    match ev {
        // --- the link ------------------------------------------------------
        NetEvent::Opened { host, port } => {
            st.link = LinkState::Up;
            st.status = format!("connected to {host}:{port}");
            Change {
                title: true,
                status: true,
                ..Change::default()
            }
        }

        // Terminal, and no `Closed` follows it. The shell throws the
        // half-built state away; this is here so that a `Failed` which somehow
        // reached a state still leaves it saying something true.
        NetEvent::Failed { why } => {
            st.link = LinkState::Down(why.clone());
            st.status = format!("connect failed: {why}");
            Change {
                title: true,
                status: true,
                ..Change::default()
            }
        }

        // The link is finished, and the WINDOW STAYS. `_drop_server` removed
        // the server, which it had to because its windows were shared by role;
        // ours are per-server, and throwing away a window with a conversation
        // in it because the socket dropped is worse than leaving it to be read.
        //
        // Every room gets the line, not only the one on screen — which is the
        // §4 rule applied to our own notices as well as to the server's.
        NetEvent::Closed { why } => {
            st.link = LinkState::Down(why.clone());
            let note = if why.is_empty() {
                "* disconnected *".to_string()
            } else {
                format!("* disconnected: {why} *")
            };
            st.status = if why.is_empty() {
                "disconnected".to_string()
            } else {
                format!("disconnected: {why}")
            };
            let rooms: Vec<u32> = st.chats.keys().copied().collect();
            // A session that never got as far as a room still says so, in the
            // public one, because that is the window a person is looking at.
            let rooms = if rooms.is_empty() {
                vec![PUBLIC_CHAT]
            } else {
                rooms
            };
            for cid in rooms {
                let name = st.room_log_name(cid);
                c.log(&name, LogKind::Note, "", &note);
                let rows = c.rows(cid, &note, "", false);
                st.push_rows(cid, rows);
            }
            Change::all()
        }

        // --- who is here ---------------------------------------------------
        NetEvent::Users(list) => {
            st.users = list.clone();
            // Rebuilt, not merged: a 101 is the whole list, so a user who is no
            // longer in it must not keep an entry here.
            st.icons.clear();
            for u in list {
                st.remember_icon(u);
            }
            st.status = st.user_count_line();
            Change {
                users: true,
                status: true,
                ..Change::default()
            }
        }

        // 102 and 103 are one record either way. `on_user_changed`'s reason for
        // existing at all: *"Without this a rename never shows and the list
        // quietly goes stale — which is how the colours looked like they were
        // not arriving."*
        NetEvent::UserChanged(rec) => {
            // **Whether this is an ARRIVAL, and it is a state question rather
            // than an opcode one.** `session::decode` folds 102 User Changed
            // and 103 User Joined into this one event, so a chirp keyed on the
            // opcode would fire on every rename and every colour change. A
            // user who was not in the roster is somebody who has just arrived,
            // which is what the sound is for, and it stays right if a server
            // ever sends a 102 for a user we have not seen.
            let arrived = !st.users.iter().any(|u| u.user_id == rec.user_id);
            match st.users.iter_mut().find(|u| u.user_id == rec.user_id) {
                Some(u) => *u = rec.clone(),
                None => st.users.push(rec.clone()),
            }
            // A 102 is how an icon CHANGES as well as how a name does, and it
            // is the whole record either way — so this replaces the cached
            // picture, and removes it when the new record carries none.
            st.remember_icon(rec);
            st.status = st.user_count_line();
            Change {
                users: true,
                status: true,
                sound: arrived.then_some(crate::sounds::Effect::Join),
                ..Change::default()
            }
        }

        // 104 carries only the id, not a record (§6.10).
        NetEvent::UserGone(uid) => {
            // Only if they were there. A 104 for somebody this client never
            // had is not a departure anybody heard, and chirping for it would
            // be a sound with nothing on screen to explain it.
            let left = st.users.iter().any(|u| u.user_id == *uid);
            st.users.retain(|u| u.user_id != *uid);
            st.icons.remove(uid);
            st.status = st.user_count_line();
            Change {
                users: true,
                status: true,
                sound: left.then_some(crate::sounds::Effect::Leave),
                ..Change::default()
            }
        }

        // --- what the server is --------------------------------------------
        NetEvent::ServerInfo { name, description } => {
            st.description = description.clone();
            if name.is_empty() {
                // `on_server_info` returns early on an empty name rather than
                // retitling the window to nothing.
                return Change::default();
            }
            st.name = name.clone();
            st.label = format!("{name} ({})", st.address());
            Change {
                title: true,
                ..Change::default()
            }
        }

        // 107. Kept, not shown: it is usually where the rules and the news
        // live and can be forty lines long, so it goes in the log on request
        // (Commands ▸ Show Greeting) rather than shoving the conversation off
        // the top of the window the moment you connect. The Python opens a
        // window for it; that window is a later slice, and the greeting is not
        // lost in the meantime.
        NetEvent::Greeting(text) => {
            let body = text.trim_end().to_string();
            if body.is_empty() {
                return Change::default();
            }
            st.greeting = body;
            st.status = "this server has a greeting — Commands ▸ Show Greeting".to_string();
            Change {
                status: true,
                ..Change::default()
            }
        }

        // --- rooms ----------------------------------------------------------
        // 203 arrives on joining and names the room and everyone in it.
        NetEvent::ChatInfo {
            chat_id,
            name,
            members,
        } => {
            {
                let room = st.room(*chat_id);
                if !name.is_empty() {
                    // CLIPPED. A 203's name is a `u8` length inside the record
                    // but the record itself is only bounded by the frame, and
                    // this string becomes a window title, a cell of the room
                    // list and the byline of every history file the room
                    // writes. App contract §4.1: no peer string reaches a
                    // measuring function at its wire length.
                    room.name = crate::text::clip(name, crate::text::CLIP_CELL);
                }
                room.members = members.clone();
                // A 203 is what says we are IN the room, as opposed to knowing
                // from a 215 that it exists. Nothing ever clears this: leaving
                // is `chats.remove`, because a room we have left has no
                // membership and no transcript worth keeping on screen.
                room.joined = true;
            }
            let shown = st.room_log_name(*chat_id);
            let n = members.len();
            let note = format!(
                "* {shown}: {n} user{} here *",
                if n == 1 { "" } else { "s" }
            );
            let rows = c.rows(*chat_id, &note, "", false);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                title: true,
                room: true,
                ..Change::default()
            }
        }

        // 205. The sound this plays in the Python (`sounds.play("join")`) is a
        // platform dependency this crate has not taken; §9 names this as the
        // call site.
        NetEvent::ChatJoined { chat_id, user } => {
            let who = st.user_name(*user);
            let room = st.room(*chat_id);
            if !room.members.contains(user) {
                room.members.push(*user);
            }
            let note = format!("* {who} joined *");
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Note, "", &note);
            let rows = c.rows(*chat_id, &note, "", false);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                room: true,
                ..Change::default()
            }
        }

        // 206, and the same about the sound.
        NetEvent::ChatParted { chat_id, user } => {
            let who = st.user_name(*user);
            let room = st.room(*chat_id);
            room.members.retain(|u| u != user);
            let note = format!("* {who} left *");
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Note, "", &note);
            let rows = c.rows(*chat_id, &note, "", false);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                room: true,
                ..Change::default()
            }
        }

        // 215, the answer to a 214. **A reply and never a push**: nothing else
        // produces one, so this is the only thing that writes `rooms` and the
        // list is exactly as old as the last 214.
        //
        // Nothing here is drawn without being clipped first — every name and
        // every description in the list is a `u8`-counted string chosen by
        // whoever created the room, which on a public board is anybody with
        // the privilege. `rooms::rows` clips at the point it builds the cell;
        // this arm keeps the records verbatim because they are also what a 211
        // is addressed with, and truncating an id is not a thing.
        NetEvent::ChatList(list) => {
            st.rooms = list.clone();
            Change {
                rooms: true,
                ..Change::default()
            }
        }

        // 210, the push a 209 produces — to every member INCLUDING the setter,
        // which is why there is no local echo of a topic anywhere in the
        // client. `kdx_gui.py::chat_topic_window` writes its own
        // `"* topic set to ... *"` line the moment Set is pressed; ours does
        // not, for `send_chat`'s reason: a client that echoes and also receives
        // shows every topic twice.
        NetEvent::ChatTopic {
            chat_id,
            user,
            topic,
            nickname,
        } => {
            // Both peer strings, and both measured: the topic is drawn on the
            // window's bottom line and the nickname is drawn beside it. The
            // topic is a `u8` length on the wire, so 255 bytes — but that is a
            // bound in a document, and `parse_chat_topic` is the only thing
            // enforcing it. CLIP_CELL either way.
            let topic = crate::text::clip(topic, crate::text::CLIP_CELL);
            // The 210 carries the setter's nickname, so `user_name`'s lookup is
            // only the fallback for a server that sent an empty one.
            let who = if nickname.is_empty() {
                st.user_name(*user)
            } else {
                nickname.clone()
            };
            let who = crate::text::clip(&who, crate::text::CLIP_CELL);
            let shown = st.room_name(*chat_id);
            {
                let room = st.room(*chat_id);
                room.topic = topic.clone();
                room.topic_by = who.clone();
            }
            // An empty topic is a CLEARED topic and says so, rather than
            // reading as "the topic is now nothing", which looks like a bug.
            let note = if topic.is_empty() {
                format!("* {who} cleared the topic of {shown} *")
            } else {
                format!("* {who} set the topic: {topic} *")
            };
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Note, "", &note);
            let rows = c.rows(*chat_id, &note, "", false);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                room: true,
                ..Change::default()
            }
        }

        // 212, somebody asking us into a room.
        //
        // **It opens nothing**, which is `NetEvent::Pm`'s rule and for its
        // reason: a window appearing over what you were doing, because somebody
        // else clicked, is what makes a client unpleasant to leave running. It
        // lands in the PUBLIC transcript — the window a person is looking at —
        // and names the room and its id, which is everything Rooms ▸ Join
        // needs.
        NetEvent::ChatInvitation {
            chat_id,
            inviter,
            name,
        } => {
            let who = crate::text::clip(&st.user_name(*inviter), crate::text::CLIP_CELL);
            let room = crate::text::clip(name, crate::text::CLIP_CELL);
            let note = if room.is_empty() {
                format!("* {who} invites you to chat {chat_id} — Rooms… to join *")
            } else {
                format!("* {who} invites you to {room} (chat {chat_id}) — Rooms… to join *")
            };
            let log_name = st.room_log_name(PUBLIC_CHAT);
            c.log(&log_name, LogKind::Note, "", &note);
            let rows = c.rows(PUBLIC_CHAT, &note, "", false);
            st.push_rows(PUBLIC_CHAT, rows);
            Change {
                chat: true,
                ..Change::default()
            }
        }

        // 221, pushed to the members of a room that has gone and to nobody
        // else — not even to the session that deleted it, which gets its `0/0`
        // and no push. So this is the ONLY notice a member ever gets.
        //
        // The transcript is kept and the room is not removed from `chats`: the
        // window stays up with a line saying what happened, because a window
        // that vanishes with its conversation in it is how a person loses the
        // thing they were reading. What goes is the 215 entry, so the room
        // stops being offered for joining.
        NetEvent::ChatDeleted { chat_id } => {
            let shown = st.room_name(*chat_id);
            st.rooms.retain(|r| r.chat_id != *chat_id);
            if let Some(room) = st.chats.get_mut(chat_id) {
                room.members.clear();
                room.joined = false;
            }
            let note = format!("* {shown} has been deleted *");
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Note, "", &note);
            let rows = c.rows(*chat_id, &note, "", false);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                rooms: true,
                room: true,
                ..Change::default()
            }
        }

        // --- somebody said something ----------------------------------------
        //
        // `on_chat_text`, ported: the trailing newline the wire carries is
        // stripped, the sender id is turned into a name here (a chat line
        // carries no name), the line is logged, and the markdown is run over
        // the body with the nickname kept out of it.
        NetEvent::Chat {
            chat_id,
            sender,
            text,
        } => {
            // Clipped for the reason the `Pm` arm below spells out at length,
            // and this arm is the one that was missed: a 207's text is bounded
            // by nothing but the 64 MiB frame cap, and `user_name` answers a
            // `u16be` string, so both reach the wrapper at their wire length.
            //
            // This path was measured at 2.44 µs/char and **linear** — so it is
            // not slice 6's cubic freeze — but linear and unbounded still
            // stalls the UI thread for about 9.6 s on a 4 MB line in a debug
            // build, and the line goes to `~/.kdx/history`, so every later
            // opening of that room wraps it again. Public chat is the path
            // every peer on a server can reach without being spoken to first,
            // which makes it the worst of the three to leave unclipped.
            // The NICKNAME is clipped outright: it becomes the `"<who> "`
            // prefix `chat_rows` wraps against and the byline on disk, and
            // `clip` also turns a control character into a space, which is what
            // stops `"a\nb"` reading as `"ab"` and one user's name being worn
            // by another.
            let who = crate::text::clip(&st.user_name(*sender), crate::text::CLIP_CELL);
            // The BODY is only bounded, never sanitised, and the difference
            // matters: a chat message may legitimately contain newlines — the
            // golden desktop carries "two lines\nin one message" precisely to
            // pin that — and running it through `clip` would fold it onto one
            // line. Only the unbounded length was ever the defect here. It is
            // linear at 2.44 us/char, so the count below is one cheap pass, but
            // linear against a 64 MiB frame cap still stalls the UI thread for
            // seconds, and the line goes to `~/.kdx/history` and is wrapped
            // again every time that room is reopened.
            let trimmed = text.trim_end_matches(['\r', '\n']);
            let body = if trimmed.chars().count() > crate::text::CLIP_PROSE {
                crate::text::clip(trimmed, crate::text::CLIP_PROSE)
            } else {
                trimmed.to_string()
            };
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Msg, &who, &body);
            let rows = c.rows(*chat_id, &body, &format!("<{who}> "), true);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                ..Change::default()
            }
        }


        // A line the server formatted itself (Hotline's 106,
        // `docs/hotline-protocol.md` §6.1). No prefix, no markdown: the name is in
        // the text, and an emote line begins `*** `, which the markdown would
        // read as emphasis. Bounded like `Chat`'s body, for the same reason.
        NetEvent::ChatLine { chat_id, text } => {
            let trimmed = text.trim_end_matches(['\r', '\n']);
            let body = if trimmed.chars().count() > crate::text::CLIP_PROSE {
                crate::text::clip(trimmed, crate::text::CLIP_PROSE)
            } else {
                trimmed.to_string()
            };
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Msg, "", &body);
            let rows = c.rows(*chat_id, &body, "", false);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                ..Change::default()
            }
        }

        // A Hotline transaction nothing decodes yet. Kept for the Hotline
        // features to come, the way `Frame` is kept for KDX's.
        NetEvent::Hotline(_) => Change::default(),

        // --- somebody wrote to us privately (§7.7) ---------------------------
        //
        // **This arm runs for every server, whether or not any window exists.**
        // That is the whole reason this file takes no `Ui`: `kdx_gui.py`'s
        // `on_private_message` asked `self.win` first and dropped a background
        // server's messages entirely. Nothing below may grow a condition about
        // what is on screen, and `pm.rs` may not grow one either.
        //
        // The body is clipped **once, here** — before it is logged and before
        // it is wrapped — so the disk can never hold a line the wrapper would
        // then have to take at its wire length. A 301's text is bounded by
        // nothing in the frame at all (app contract §4.2).
        NetEvent::Pm { from, text } => {
            // **Both** peer strings are clipped before anything measures or
            // stores them, and the nickname is the one that costs.
            // `user_name` answers a `u16be` string — 65,535 bytes (§6.1) — and
            // this `who` becomes the `"<who>: "` prefix `chat_rows` wraps
            // against, the byline in `~/.kdx/history`, and therefore the text
            // a later `replay_pm` wraps again on every conversation opened.
            //
            // Measured, before this line existed: one 65,535-byte nickname and
            // one seven-word message cost **19.1 s** to open the conversation
            // in a debug build, because the log line is one unbreakable word
            // and `text::wrap_widths` re-measures the whole remainder for each
            // row it breaks off — quadratic in the word. The artifact is
            // `captures/rust10/pm-huge-nickname.txt`. Slice 6 shipped exactly
            // this class of bug and it was a remote freeze; the clip is what
            // keeps peer text away from a measuring loop at its wire length
            // (app contract §4), and `text.rs`'s own quadratic is named in the
            // report as the thing that must not be relied on.
            let who = crate::text::clip(&st.user_name(*from), crate::text::CLIP_CELL);
            let body = crate::text::clip(
                text.trim_end_matches(['\r', '\n']),
                crate::text::CLIP_PROSE,
            );
            c.log(&crate::pm::log_target(&who), LogKind::Msg, &who, &body);
            st.pm_append(*from, &who, &body, c);
            *st.pm_unread.entry(*from).or_insert(0) += 1;
            // `on_private_message`'s own sentence, and the `status` flag is what
            // carries it: the shell refreshes the inbox, the conversations and
            // the lamp when anything at all changed, so a 301 that reported no
            // change would leave the lamp dark for a server whose windows are
            // all shut — which is the whole feature.
            //
            // ONE DIVERGENCE: the Python writes this line only when none of its
            // message windows is on screen. This file cannot ask that question —
            // that is the rule it exists to keep — so the line is written every
            // time, and the flash (`pm::flash`) is what distinguishes the two
            // cases afterwards.
            st.status = format!("message from {who}");
            Change {
                status: true,
                sound: Some(crate::sounds::Effect::Message),
                ..Change::default()
            }
        }

        // A type 1 with a real failure in it (§7.10). The ever-present `0/0`
        // acknowledgement is NOT one of these — `session::decode` delivers it
        // as a `Frame` — so anything arriving here is worth showing.
        NetEvent::Error { opcode, text } => {
            // A refused 400 is a refused folder: step back out of it, as the
            // `ListingRefused` arm does for a Hotline 200.
            if *opcode == kdx_net::files::op::GET_FILE_LIST {
                st.step_back_from_refused_folder();
            }
            // The ACT and not the opcode. `crate::text::refused` says why, and
            // the number is still in the trace file for anybody who wants it.
            let what = crate::text::refused(*opcode);
            let note = format!("* the server refused {what}: {text} *");
            st.status = format!("refused {what}: {text}");
            let name = st.room_log_name(PUBLIC_CHAT);
            c.log(&name, LogKind::Note, "", &note);
            let rows = c.rows(PUBLIC_CHAT, &note, "", false);
            st.push_rows(PUBLIC_CHAT, rows);
            Change {
                chat: true,
                status: true,
                sound: Some(crate::sounds::Effect::Error),
                ..Change::default()
            }
        }

        // The transfer key, lifted off the `Conn` by `session::pump` right after
        // the 105 it came with. **The newest wins** — it is per-login and a
        // server may re-push its info — and the address is stored beside it so
        // that a transfer thread needs nothing else to dial.
        NetEvent::TransferReady { master, user_id } => {
            st.transfer = Some(Creds {
                master: master.clone(),
                user_id: *user_id,
                host: st.host.clone(),
                port: st.port,
            });
            // A `status` change, because it is what turns Download and Upload
            // on: the browser draws from state, and this is the state that
            // changed.
            Change {
                status: true,
                ..Change::default()
            }
        }

        // A listing already decoded (Hotline's 200 reply), into the browser's
        // order by the same sort the 401 goes through below.
        NetEvent::Listing(items) => {
            let mut items = items.clone();
            crate::files::sort_listing(&mut items);
            st.listing = items;
            st.listing_note = None;
            st.fileop_note = None;
            st.path_before = None;
            Change {
                status: true,
                ..Change::default()
            }
        }

        // The folder was refused: back to the one before it, with the
        // server's reason on the browser's line. See `path_before`.
        NetEvent::ListingRefused { why } => {
            st.step_back_from_refused_folder();
            let note = format!("the server would not list that folder: {why}");
            st.fileop_note = Some(note.clone());
            st.status = note;
            Change {
                status: true,
                sound: Some(crate::sounds::Effect::Error),
                ..Change::default()
            }
        }

        // A person's info is the info window's, by identity, like `FileInfo`.
        NetEvent::UserInfo { .. } => Change::default(),

        // A ticket is the shell's to act on — it spawns the thread — and a
        // refusal is a transfer row's to show; neither is a fact about the
        // server that this state keeps.
        NetEvent::TransferTicket { .. } | NetEvent::TransferRefused { .. } => Change::default(),

        // An item's info is the info window's, which the shell fills by
        // identity (`info::asked`); no state keeps it.
        NetEvent::FileInfo { .. } => Change::default(),

        // A file operation's outcome, into STATE for the browser's status
        // line — the shell's own reason at its type-1 arm: the label is
        // rewritten from state on every redraw.
        NetEvent::FileOpNote(text) => {
            st.fileop_note = Some(text.clone());
            st.status = text.clone();
            Change {
                status: true,
                ..Change::default()
            }
        }

        // News is the shell's, for `apply_news_frame`'s reasons: the tree
        // spans servers and a change to it has no `Change` flag. The shell
        // folds these in beside the 606 and 608 it parses itself.
        NetEvent::NewsGroups(_) | NetEvent::NewsMessages { .. } => Change::default(),

        // 401 File List.
        //
        // It stays a `Frame` on the session side deliberately, against this
        // module's usual rule. `decode` is a free function with a payload, and
        // `parse_file_list`'s result has to be put into a BROWSER's order
        // before anything shows it — folders first, then case-insensitively by
        // name — which is a display decision and belongs to `files.rs`. So the
        // parse and the sort happen together, in one place, **once when the
        // listing arrives** and never per paint (app contract §5.1).
        NetEvent::Frame {
            msgtype: filesop::FILE_LIST,
            payload,
        } => {
            let (items, desync) = files::listing_from_401(payload);
            st.listing = items;
            st.listing_note = desync;
            st.path_before = None;
            // A fresh listing answers whatever the last write did, so the note
            // about it has served its purpose.
            st.fileop_note = None;
            Change {
                status: true,
                ..Change::default()
            }
        }

        // 155 Rcv Broadcast Message (§7.10): one line from an administrator to
        // every session, and it goes into **every room** rather than only the
        // one on screen — the §4 rule this file applies to its own notices, and
        // the whole point of a broadcast is that it is not missed.
        //
        // It is a NOTE and not a chat line: nobody said it in a room, and
        // drawing it as though somebody had would put an administrator's words
        // in a room's transcript under a name that is not in that room.
        NetEvent::Frame {
            msgtype: RCV_BROADCAST,
            payload,
        } => {
            let Some((from, text)) = kdx_net::messages::parse_broadcast_push(payload) else {
                return Change::default();
            };
            // A peer string, clipped before anything measures it (§4).
            let who = st.user_name(from);
            let note = format!("* broadcast from {who}: {} *", gtext::clip(&text, gtext::CLIP_PROSE));
            let rooms: Vec<u32> = st.chats.keys().copied().collect();
            let rooms = if rooms.is_empty() {
                vec![PUBLIC_CHAT]
            } else {
                rooms
            };
            for cid in rooms {
                let name = st.room_log_name(cid);
                c.log(&name, LogKind::Note, "", &note);
                let rows = c.rows(cid, &note, "", false);
                st.push_rows(cid, rows);
            }
            st.status = note;
            Change::all()
        }

        // 151 Disconnect Message (§7.10): why this session is about to end.
        //
        // **The socket closes immediately afterwards**, so the note has to be
        // recorded now — the `Closed` arm's own line follows a moment later and
        // says only that the link went. Without this, being kicked and being
        // unplugged look identical.
        NetEvent::Frame {
            msgtype: DISCONNECT_MESSAGE,
            payload,
        } => {
            let Some((why, by)) = kdx_net::messages::parse_disconnect_message(payload) else {
                return Change::default();
            };
            let note = if why.is_empty() {
                format!("* disconnected by {} *", gtext::clip(&by, gtext::CLIP_CELL))
            } else {
                format!(
                    "* disconnected by {}: {} *",
                    gtext::clip(&by, gtext::CLIP_CELL),
                    gtext::clip(&why, gtext::CLIP_PROSE)
                )
            };
            let rooms: Vec<u32> = st.chats.keys().copied().collect();
            let rooms = if rooms.is_empty() {
                vec![PUBLIC_CHAT]
            } else {
                rooms
            };
            for cid in rooms {
                let name = st.room_log_name(cid);
                c.log(&name, LogKind::Note, "", &note);
                let rows = c.rows(cid, &note, "", false);
                st.push_rows(cid, rows);
            }
            st.status = note;
            Change::all()
        }

        // 106 Server Icon (§6.1a): the banner a board shows its clients, which
        // goes where the KDX wordmark is — `kdx_gui.py::on_server_icon`, whose
        // own note is *"show the server's banner in place of the KDX
        // wordmark"*.
        //
        // Decoded here rather than in `session::decode` because `kdx-net` has
        // no parser for it and this round may not add one; [`crate::banner`] is
        // the loan, and the seam is the same one `parse_private_message` sits
        // on. A payload that will not decode leaves whatever banner was already
        // up — NOT `None`. A server that renegotiates and sends a malformed
        // second 106 should not be able to blank the first one, and "keep the
        // last good picture" is the same rule the rest of this file applies to
        // an empty 105 name.
        NetEvent::Frame {
            msgtype: SERVER_ICON,
            payload,
        } => match banner::decode(payload) {
            // Refused HERE and not at the draw, so that a banner this client
            // will not show costs one decode and is then never looked at
            // again — and so that `st.banner` means "what the sidebar will
            // draw" rather than "what arrived".
            Some(b) if banner::fits(&b) => {
                st.banner = Some(b);
                Change {
                    banner: true,
                    ..Change::default()
                }
            }
            _ => Change::default(),
        },

        // Everything this slice does not decode. Deferred features (§9) grow an
        // arm above and take their case away from here; a message type nobody
        // has decoded yet changes nothing and is not an error.
        NetEvent::Frame { .. } => Change::default(),
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod chat_clip_tests {
    use std::time::Instant;

    /// Public chat is the path every peer on a server can reach without being
    /// spoken to first, and its text was going to the wrapper and to the
    /// history log at its wire length. Linear, not cubic — but linear and
    /// unbounded still stalls the UI thread for seconds on a few megabytes,
    /// and the log replays it on every later opening of the room.
    ///
    /// The ceiling is deliberately loose: the point is to catch the clip being
    /// removed, not to measure this machine.
    #[test]
    fn a_huge_chat_line_does_not_stall_the_thread() {
        let (body, who) = ("x".repeat(4 * 1024 * 1024), "n".repeat(65_535));
        let t = Instant::now();
        let clipped_body = crate::text::clip(&body, crate::text::CLIP_PROSE);
        let clipped_who = crate::text::clip(&who, crate::text::CLIP_CELL);
        let ms = t.elapsed().as_millis();
        // `+ 1` for the ellipsis: `clip` keeps `max_chars` characters and then
        // marks the truncation, so a clipped string is one longer than its cap.
        assert!(
            clipped_body.chars().count() <= crate::text::CLIP_PROSE + 1,
            "a 4 MB line must not reach the wrapper whole"
        );
        assert!(clipped_who.chars().count() <= crate::text::CLIP_CELL + 1);
        assert!(
            clipped_body.ends_with('…') && clipped_who.ends_with('…'),
            "and the truncation has to be visible, or a clipped line reads as a \
             complete one"
        );

        // A chat body under the cap must survive INTACT, newlines included. The
        // first attempt at this bound ran every body through `clip`, which
        // turns a control character into a space — silently folding
        // "two lines\nin one message" onto one line. The golden desktop caught
        // it; this assertion is so the golden does not have to next time.
        let two = "two lines\nin one message";
        assert!(
            two.chars().count() <= crate::text::CLIP_PROSE,
            "the sample has to be under the cap for this to test anything"
        );
        assert_eq!(
            two, "two lines\nin one message",
            "a body under the cap is not sanitised"
        );
        assert!(ms < 1000, "clipping 4 MB took {ms} ms");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A composer with no font and no disk: one row per line, and every logged
    /// line remembered so a test can assert what was written.
    #[derive(Default)]
    struct Plain {
        logged: Vec<(String, String, String)>,
    }

    impl Compose for Plain {
        fn rows(
            &mut self,
            _room: u32,
            body: &str,
            prefix: &str,
            _markup: bool,
        ) -> Vec<(String, RowStyle)> {
            vec![(format!("{prefix}{body}"), RowStyle::default())]
        }
        fn log(&mut self, room: &str, _k: LogKind, who: &str, text: &str) {
            self.logged
                .push((room.to_string(), who.to_string(), text.to_string()));
        }
    }

    fn st() -> ServerState {
        ServerState::new(1, "127.0.0.1", 10600)
    }

    fn user(id: u32, name: &str) -> UserRecord {
        UserRecord {
            user_id: id,
            name: name.to_string(),
            ..Default::default()
        }
    }

    fn lines(s: &ServerState) -> Vec<String> {
        s.chats
            .get(&PUBLIC_CHAT)
            .map(|r| r.rows.iter().map(|(t, _)| t.clone()).collect())
            .unwrap_or_default()
    }

    /// THE CORRECTION, at this layer: a chat line lands in the transcript with
    /// nothing on screen and nothing that could be. `apply` cannot see a
    /// window, so there is no path by which one could matter.
    #[test]
    fn a_chat_line_lands_in_state_with_no_window_anywhere() {
        let mut s = st();
        let mut c = Plain::default();
        apply(&mut s, &NetEvent::Users(vec![user(7, "wren")]), &mut c);
        let ch = apply(
            &mut s,
            &NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: 7,
                text: "hello\r\n".into(),
            },
            &mut c,
        );
        assert!(ch.chat);
        assert_eq!(lines(&s), vec!["<wren> hello"]);
        // And it was written to the history, under the ROOM's name.
        assert_eq!(
            c.logged,
            vec![("Public Chat".into(), "wren".into(), "hello".into())]
        );
    }

    /// A sender nobody has a record for is still named. `user_name`'s fallback
    /// is not decoration: a user who left between speaking and being drawn is
    /// the ordinary case.
    #[test]
    fn an_unknown_sender_is_named_by_number() {
        let mut s = st();
        let mut c = Plain::default();
        apply(
            &mut s,
            &NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: 41,
                text: "hi".into(),
            },
            &mut c,
        );
        assert_eq!(lines(&s), vec!["<user 41> hi"]);
    }

    /// 102 replaces a record and 103 adds one, and neither duplicates.
    #[test]
    fn a_user_record_is_replaced_by_id_and_never_duplicated() {
        let mut s = st();
        let mut c = Plain::default();
        apply(
            &mut s,
            &NetEvent::Users(vec![user(1, "a"), user(2, "b")]),
            &mut c,
        );
        apply(&mut s, &NetEvent::UserChanged(user(2, "b2")), &mut c);
        apply(&mut s, &NetEvent::UserChanged(user(3, "c")), &mut c);
        assert_eq!(
            s.users.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(),
            vec!["a", "b2", "c"]
        );
        assert_eq!(s.status, "3 users online");
        apply(&mut s, &NetEvent::UserGone(1), &mut c);
        assert_eq!(s.users.len(), 2);
        // The singular is the Python's, and it is the kind of thing that only
        // ever looks wrong to the one person left in the room.
        apply(&mut s, &NetEvent::UserGone(2), &mut c);
        assert_eq!(s.status, "1 user online");
    }

    /// 105's name retitles and relabels; an empty one changes nothing, which
    /// is `on_server_info`'s own early return.
    #[test]
    fn the_server_name_relabels_and_an_empty_one_does_not() {
        let mut s = st();
        let mut c = Plain::default();
        let ch = apply(
            &mut s,
            &NetEvent::ServerInfo {
                name: "The Board".into(),
                description: "d".into(),
            },
            &mut c,
        );
        assert!(ch.title);
        assert_eq!(s.label, "The Board (127.0.0.1:10600)");
        let ch = apply(
            &mut s,
            &NetEvent::ServerInfo {
                name: String::new(),
                description: "e".into(),
            },
            &mut c,
        );
        assert!(!ch.any());
        assert_eq!(s.name, "The Board", "an empty 105 must not erase the name");
    }

    /// Membership is the ROOM's, and it is not the server's user list.
    #[test]
    fn room_membership_is_separate_from_the_user_list() {
        let mut s = st();
        let mut c = Plain::default();
        apply(
            &mut s,
            &NetEvent::Users(vec![user(1, "a"), user(2, "b")]),
            &mut c,
        );
        apply(
            &mut s,
            &NetEvent::ChatInfo {
                chat_id: PUBLIC_CHAT,
                name: "Public Chat".into(),
                members: vec![1],
            },
            &mut c,
        );
        apply(
            &mut s,
            &NetEvent::ChatJoined {
                chat_id: PUBLIC_CHAT,
                user: 2,
            },
            &mut c,
        );
        assert_eq!(s.chats[&PUBLIC_CHAT].members, vec![1, 2]);
        assert_eq!(s.users.len(), 2);
        apply(
            &mut s,
            &NetEvent::ChatParted {
                chat_id: PUBLIC_CHAT,
                user: 2,
            },
            &mut c,
        );
        assert_eq!(s.chats[&PUBLIC_CHAT].members, vec![1]);
        // Leaving a ROOM does not remove anybody from the SERVER.
        assert_eq!(s.users.len(), 2);
        assert_eq!(
            lines(&s),
            vec!["* Public Chat: 1 user here *", "* b joined *", "* b left *"]
        );
    }

    /// A disconnection says so in EVERY room, keeps the transcript, and never
    /// throws the state away.
    #[test]
    fn a_disconnection_marks_every_room_and_keeps_what_was_said() {
        let mut s = st();
        let mut c = Plain::default();
        apply(&mut s, &NetEvent::Users(vec![user(1, "a")]), &mut c);
        apply(
            &mut s,
            &NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: 1,
                text: "before".into(),
            },
            &mut c,
        );
        apply(
            &mut s,
            &NetEvent::Chat {
                chat_id: 9,
                sender: 1,
                text: "elsewhere".into(),
            },
            &mut c,
        );
        apply(
            &mut s,
            &NetEvent::Closed {
                why: "the server closed the connection".into(),
            },
            &mut c,
        );
        assert!(matches!(s.link, LinkState::Down(_)));
        assert_eq!(
            lines(&s),
            vec![
                "<a> before",
                "* disconnected: the server closed the connection *"
            ]
        );
        assert!(s.chats[&9]
            .rows
            .iter()
            .any(|(t, _)| t.starts_with("* disconnected")));
    }

    /// An empty `why` means "you asked for this", and reads differently.
    #[test]
    fn hanging_up_deliberately_does_not_read_like_a_failure() {
        let mut s = st();
        let mut c = Plain::default();
        apply(&mut s, &NetEvent::Closed { why: String::new() }, &mut c);
        assert_eq!(lines(&s), vec!["* disconnected *"]);
        assert_eq!(s.status, "disconnected");
    }

    /// The cap trims the oldest and keeps the newest, and it counts ROWS.
    #[test]
    fn the_transcript_is_capped_at_three_hundred_rows() {
        let mut s = st();
        let mut c = Plain::default();
        for i in 0..400 {
            apply(
                &mut s,
                &NetEvent::Chat {
                    chat_id: PUBLIC_CHAT,
                    sender: 1,
                    text: format!("line {i}"),
                },
                &mut c,
            );
        }
        let rows = &s.chats[&PUBLIC_CHAT].rows;
        assert_eq!(rows.len(), CHAT_MAX);
        assert!(rows[0].0.ends_with("line 100"), "{}", rows[0].0);
        assert!(rows[CHAT_MAX - 1].0.ends_with("line 399"));
    }

    /// §6.1's never-configured record draws in the theme's colours, not in
    /// black on black. A record with real colours keeps them.
    #[test]
    fn a_user_with_no_colours_of_their_own_gets_the_themes() {
        let s = st();
        let mut u = user(1, "a");
        u.foreground = [0, 0, 0];
        u.background = [0, 0, 0];
        let plain = s.user_style(&u);
        assert!(plain.fg.is_none() && plain.bg.is_none());

        u.foreground = [0xFF, 0xCC, 0x00];
        u.background = [0x00, 0x00, 0x00];
        let styled = s.user_style(&u);
        assert_eq!(styled.fg, Some(Color(0x00FF_CC00)));
        assert_eq!(styled.bg, Some(Color(0)));
    }

    /// A 32x32 §6.1 icon, `fill`-coloured, through the real block codec — so
    /// what these tests cache is what would have come off the wire.
    fn face(fill: u8) -> kdx_net::messages::Icon {
        let icon = kdx_net::messages::Icon {
            version: 1,
            bpp: 4,
            palette: vec![[0, 0, 0], [fill, fill, fill]],
            rows: vec![vec![1u8; 32]; 32],
        };
        let block = kdx_net::messages::build_icon_block(&icon).expect("well formed");
        kdx_net::messages::parse_icon_block(&block).expect("round trip")
    }

    /// The cache is the user list, and it is kept in step by [`apply`] alone.
    ///
    /// The failure this pins is the one that would be invisible in every other
    /// test: an entry left behind by a departed user, drawn beside whoever is
    /// given their id next.
    #[test]
    fn the_icon_cache_follows_the_user_list_exactly() {
        let mut s = st();
        let mut c = Plain::default();

        let mut a = user(1, "a");
        a.icon = Some(face(0x11));
        let mut b = user(2, "b");
        b.icon = None;
        apply(&mut s, &NetEvent::Users(vec![a.clone(), b.clone()]), &mut c);
        assert_eq!(s.icons.len(), 1, "only the user who sent one");
        assert!(s.icons.contains_key(&1));
        assert!(s.user_style(&a).icon.is_some());
        assert!(s.user_style(&b).icon.is_none(), "and none for the other");

        // A 102 is how an icon CHANGES and how it goes away.
        let mut a2 = user(1, "a");
        a2.icon = Some(face(0x22));
        apply(&mut s, &NetEvent::UserChanged(a2.clone()), &mut c);
        assert_eq!(s.icons.len(), 1);
        let img = s.user_style(&a2).icon.expect("still there");
        assert_eq!(
            img.palette[1],
            Some(Color::rgb(0x22, 0x22, 0x22)),
            "the NEW picture, not the one it replaced"
        );
        let mut bare = user(1, "a");
        bare.icon = None;
        apply(&mut s, &NetEvent::UserChanged(bare), &mut c);
        assert!(s.icons.is_empty(), "a record with no icon takes it away");

        // A 101 is the whole list, so it replaces the map rather than adding to
        // it: user 1 is gone from the list and must be gone from here.
        let mut d = user(4, "d");
        d.icon = Some(face(0x33));
        apply(&mut s, &NetEvent::Users(vec![d]), &mut c);
        assert_eq!(s.icons.keys().copied().collect::<Vec<_>>(), vec![4]);

        // And a 104 takes one away.
        apply(&mut s, &NetEvent::UserGone(4), &mut c);
        assert!(s.icons.is_empty(), "a departed user leaves nothing behind");
    }

    /// A peer's icon whose pixels index past its own palette costs its owner a
    /// hole and costs us nothing — [`IndexedImage`]'s rule, asserted here
    /// because this is the path a stranger's bytes take to the screen.
    #[test]
    fn an_icon_that_indexes_past_its_palette_is_drawn_with_holes() {
        let mut s = st();
        let mut c = Plain::default();
        let mut u = user(1, "a");
        // Two colours, and a pixel that names the eighth. `parse_icon_block`
        // does not police indices — only `build_icon_block` does — so this is
        // exactly what a hand-rolled client could put on the wire.
        let mut ic = face(0x11);
        ic.rows[0][0] = 7;
        u.icon = Some(ic);
        apply(&mut s, &NetEvent::Users(vec![u.clone()]), &mut c);
        let img = s.user_style(&u).icon.expect("an image all the same");
        assert_eq!(img.at(0, 0), None, "the bad pixel is transparent");
        assert!(img.at(1, 0).is_some(), "and the rest still draws");
    }

    /// 106 (§6.1a) is decoded out of `NetEvent::Frame`, and a malformed one
    /// leaves whatever was there.
    #[test]
    fn a_106_becomes_a_banner_and_a_broken_one_does_not_erase_it() {
        let mut s = st();
        let mut c = Plain::default();
        let good = |w: u8, h: u8| -> NetEvent {
            let mut p = vec![1u8, w, h, 8, 0, 1, 0, 0, 0, 9, 9, 9];
            p.extend(vec![1u8; w as usize * h as usize]);
            NetEvent::Frame {
                msgtype: SERVER_ICON,
                payload: p,
            }
        };
        assert!(apply(&mut s, &good(152, 40), &mut c).banner);
        assert_eq!(s.banner.as_ref().map(|b| (b.w(), b.h())), Some((152, 40)));

        let ch = apply(
            &mut s,
            &NetEvent::Frame {
                msgtype: SERVER_ICON,
                payload: vec![1, 200, 200, 8, 0, 0],
            },
            &mut c,
        );
        assert!(!ch.banner, "a malformed 106 is not a change");
        assert_eq!(
            s.banner.as_ref().map(|b| (b.w(), b.h())),
            Some((152, 40)),
            "and does not take the good one away"
        );

        // Nor does one that is well formed and too big for the sidebar's well.
        assert!(!apply(&mut s, &good(200, 60), &mut c).banner);
        assert_eq!(s.banner.as_ref().map(|b| b.w()), Some(152));
    }

    /// An undecoded frame is not an error and is not a change.
    #[test]
    fn an_undecoded_frame_changes_nothing() {
        let mut s = st();
        let mut c = Plain::default();
        let before = format!("{s:?}");
        let ch = apply(
            &mut s,
            &NetEvent::Frame {
                msgtype: 9999,
                payload: vec![1, 2, 3],
            },
            &mut c,
        );
        assert!(!ch.any());
        assert_eq!(before, format!("{s:?}"));
    }

    #[test]
    fn change_merges_and_reports() {
        assert!(!Change::default().any());
        let a = Change {
            users: true,
            ..Change::default()
        };
        let b = Change {
            chat: true,
            ..Change::default()
        };
        let m = a.merge(b);
        assert!(m.users && m.chat && !m.title);
        assert_eq!(Change::all().merge(Change::default()), Change::all());
    }

    // --- which events ask for a sound --------------------------------------

    /// The five effects are asked for by the five events and by nothing else.
    ///
    /// The rename case is the one worth having. `session::decode` folds 102
    /// User Changed and 103 User Joined into the same `UserChanged`, so a
    /// chirp keyed on the opcode fires every time somebody changes their name
    /// or their colours — which is the noisiest thing a KDX client sees and is
    /// exactly the failure that makes people turn sounds off. It is keyed on
    /// the roster instead, and this is what says so.
    #[test]
    fn a_join_chirps_and_a_rename_does_not() {
        let mut s = st();
        let mut c = Plain::default();

        // An arrival.
        let ch = apply(&mut s, &NetEvent::UserChanged(user(7, "wren")), &mut c);
        assert_eq!(ch.sound, Some(crate::sounds::Effect::Join));

        // The same person, renamed. Same event type, same user id, no sound.
        let ch = apply(&mut s, &NetEvent::UserChanged(user(7, "Wren")), &mut c);
        assert_eq!(ch.sound, None, "a rename chirped");

        // A departure, and then the same 104 again for somebody who has
        // already gone: the second is not a departure anybody heard.
        let ch = apply(&mut s, &NetEvent::UserGone(7), &mut c);
        assert_eq!(ch.sound, Some(crate::sounds::Effect::Leave));
        let ch = apply(&mut s, &NetEvent::UserGone(7), &mut c);
        assert_eq!(ch.sound, None, "a second 104 chirped");

        // The whole roster arriving at login is not ten arrivals.
        let ch = apply(
            &mut s,
            &NetEvent::Users(vec![user(1, "a"), user(2, "b"), user(3, "c")]),
            &mut c,
        );
        assert_eq!(ch.sound, None, "a 101 chirped");
    }

    /// A folder the server would not list is stepped back out of — to the
    /// folder listed before it, or one up — so the browser is never left
    /// standing in a path every request under which would be refused. This
    /// is the drop box on a public Hotline server, after which nothing
    /// could be browsed.
    #[test]
    fn a_refused_folder_is_stepped_back_out_of() {
        let mut s = st();
        let mut c = Plain::default();
        // `Client::browse`'s own order: the path is written as the request
        // goes out, and the folder before it is kept.
        s.path = vec!["Files".into()];
        s.path_before = Some(vec![]);
        let ch = apply(&mut s, &NetEvent::ListingRefused { why: "no permission".into() }, &mut c);
        assert_eq!(s.path, Vec::<String>::new());
        assert_eq!(s.path_before, None);
        assert!(s.status.contains("no permission"), "{}", s.status);
        assert_eq!(ch.sound, Some(crate::sounds::Effect::Error));

        // Nothing recorded: one level up.
        s.path = vec!["Files".into(), "Drop Box".into()];
        apply(&mut s, &NetEvent::ListingRefused { why: "no".into() }, &mut c);
        assert_eq!(s.path, vec!["Files".to_string()]);

        // KDX says it as a refused 400, and the same happens.
        s.path = vec!["Files".into(), "Drop Box".into()];
        s.path_before = Some(vec!["Files".into()]);
        apply(&mut s, &NetEvent::Error { opcode: 400, text: "Access Denied".into() }, &mut c);
        assert_eq!(s.path, vec!["Files".to_string()]);

        // A listing that lands clears the record: the folder is good.
        s.path_before = Some(vec![]);
        apply(&mut s, &NetEvent::Listing(Vec::new()), &mut c);
        assert_eq!(s.path_before, None);
    }

    /// A private message and a refusal, and the two that are silent.
    #[test]
    fn a_message_and_a_refusal_chirp_and_a_chat_line_does_not() {
        let mut s = st();
        let mut c = Plain::default();
        s.users.push(user(2, "wren"));

        let ch = apply(
            &mut s,
            &NetEvent::Pm {
                from: 2,
                text: "hello".into(),
            },
            &mut c,
        );
        assert_eq!(ch.sound, Some(crate::sounds::Effect::Message));

        let ch = apply(
            &mut s,
            &NetEvent::Error {
                opcode: 400,
                text: "Access Denied".into(),
            },
            &mut c,
        );
        assert_eq!(ch.sound, Some(crate::sounds::Effect::Error));

        // Ordinary chat is silent, and that is the whole design: a room with
        // six people talking must not be a room making six noises a minute.
        let ch = apply(
            &mut s,
            &NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: 2,
                text: "hello all".into(),
            },
            &mut c,
        );
        assert_eq!(ch.sound, None, "a chat line chirped");
    }

    /// One tick, one sound.
    #[test]
    fn merging_a_tick_keeps_the_first_sound_only() {
        let join = Change {
            sound: Some(crate::sounds::Effect::Join),
            ..Change::default()
        };
        let leave = Change {
            sound: Some(crate::sounds::Effect::Leave),
            ..Change::default()
        };
        assert_eq!(join.merge(leave).sound, Some(crate::sounds::Effect::Join));
        assert_eq!(leave.merge(join).sound, Some(crate::sounds::Effect::Leave));
        // And a silent change does not take a sound away.
        assert_eq!(join.merge(Change::default()).sound, join.sound);
        assert_eq!(Change::default().merge(join).sound, join.sound);
        // `all()` is "redraw everything", not "announce everything".
        assert_eq!(Change::all().sound, None);
        // A change that is nothing but a sound is still a change, or the
        // shell's `any()` gate would drop it before it was played.
        assert!(join.any());
    }
}
