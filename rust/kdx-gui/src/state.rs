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
//! One exception, argued: [`RowStyle`]. A chat row's style is **data the server
//! sent** — a user's own two colours, §6.1 — and not decoration.
//! `kdx_ui::theme::retheme` is documented as leaving row styles alone for
//! exactly that reason; do not undo it.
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

use kdx_net::messages::{UserRecord, PUBLIC_CHAT};
use kdx_ui::list::RowStyle;
use kdx_ui::theme::Color;

use crate::session::{LinkState, NetEvent, ServerId};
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
}

impl Change {
    /// Nothing at all happened, so there is nothing to draw.
    pub fn any(self) -> bool {
        self.users || self.chat || self.title || self.status
    }

    /// Both, for a tick that applied several events to one server before it
    /// refreshed the window once.
    pub fn merge(self, o: Change) -> Change {
        Change {
            users: self.users || o.users,
            chat: self.chat || o.chat,
            title: self.title || o.title,
            status: self.status || o.status,
        }
    }

    /// Everything — for opening a window, which has nothing on it yet.
    pub fn all() -> Change {
        Change {
            users: true,
            chat: true,
            title: true,
            status: true,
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
    pub link: LinkState,
    /// The SERVER's users (101/102/103/104).
    pub users: Vec<UserRecord>,
    pub chats: BTreeMap<u32, ChatRoom>,
    /// The last thing worth saying about this server in a status line.
    pub status: String,
}

impl ServerState {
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
            link: LinkState::Dialling,
            users: Vec::new(),
            chats: BTreeMap::new(),
            status: String::new(),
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
    /// The icon (§9) fills [`RowStyle::icon`] at this same point once there is
    /// an image to put in it; `ListView` already draws one.
    pub fn user_style(&self, u: &UserRecord) -> RowStyle {
        let mut st = RowStyle::default();
        if u.foreground != u.background {
            st.fg = Some(rgb(u.foreground));
            st.bg = Some(rgb(u.background));
        }
        st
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
            match st.users.iter_mut().find(|u| u.user_id == rec.user_id) {
                Some(u) => *u = rec.clone(),
                None => st.users.push(rec.clone()),
            }
            st.status = st.user_count_line();
            Change {
                users: true,
                status: true,
                ..Change::default()
            }
        }

        // 104 carries only the id, not a record (§6.10).
        NetEvent::UserGone(uid) => {
            st.users.retain(|u| u.user_id != *uid);
            st.status = st.user_count_line();
            Change {
                users: true,
                status: true,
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
                    room.name = name.clone();
                }
                room.members = members.clone();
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
            let who = st.user_name(*sender);
            let body = text.trim_end_matches(['\r', '\n']).to_string();
            let name = st.room_log_name(*chat_id);
            c.log(&name, LogKind::Msg, &who, &body);
            let rows = c.rows(*chat_id, &body, &format!("<{who}> "), true);
            st.push_rows(*chat_id, rows);
            Change {
                chat: true,
                ..Change::default()
            }
        }

        // A type 1 with a real failure in it (§7.10). The ever-present `0/0`
        // acknowledgement is NOT one of these — `session::decode` delivers it
        // as a `Frame` — so anything arriving here is worth showing.
        NetEvent::Error { opcode, text } => {
            let note = format!("* the server refused {opcode}: {text} *");
            st.status = format!("server error on {opcode}: {text}");
            let name = st.room_log_name(PUBLIC_CHAT);
            c.log(&name, LogKind::Note, "", &note);
            let rows = c.rows(PUBLIC_CHAT, &note, "", false);
            st.push_rows(PUBLIC_CHAT, rows);
            Change {
                chat: true,
                status: true,
                ..Change::default()
            }
        }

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
}
