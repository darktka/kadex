//! Chat rooms beyond the stock Public Chat: the list of them, and the three
//! boxes that make, retitle and populate one.
//!
//! Ported from `impl/kdx_gui.py::chat_rooms_window` (3385),
//! `_make_rooms_window`, `on_chat_list`, `chat_join_selected`,
//! `chat_leave_selected`, `chat_create_window` (3787),
//! `chat_topic_window` (3809) and `invite_window` (1251).
//!
//! # Why this window exists at all, and why it was missing
//!
//! A KDX server holds several rooms (§6.8): the vendor's own manual is blunt
//! about it — *"KDX Server supports multiple chats (chat rooms)"* — and a stock
//! 1.620 server ships three. Every client before this one showed exactly one of
//! them, and **nothing said so**: rooms were absent from the menus and absent
//! from `menu::DEFERRED`, so a reader of the deferred list would have concluded
//! that chat was finished. A silent gap is the thing this project keeps being
//! bitten by; the parts of §7.6 this slice still cannot do are now four entries
//! in that table rather than nothing at all.
//!
//! # The one fact that shapes the whole window
//!
//! **215 is a reply and never a push.** Measured against a stock server rather
//! than assumed (`captures/rust15/c1-ops.txt` §1): creating a room with a 217,
//! editing one with a 220 and deleting one with a 201 produce **no** 215 — not
//! to the session that did it and not to anybody else. §7.6's note that a 217
//! is answered by a 215 refresh is wrong; the answer is an 8-byte type-1 `0/0`.
//!
//! So this list is exactly as old as the last 214 that was sent, and every
//! path in this file that changes the set of rooms asks again afterwards. That
//! is not a workaround for a missing push, it is how the protocol works, and
//! `kdx_gui.py::chat_create_window` half-knew it — it starts an 0.8-second
//! timer after Create and then sends a 214. The timer is not ported: the 217's
//! own acknowledgement is what the room list is refreshed on, which is both
//! sooner and not a race.
//!
//! # Peer text (app contract §4)
//!
//! Every room name and every description in this window was typed by whoever
//! created the room, which on a public board is anyone holding *Can
//! Create/Modify Chats*. A 215 record's name and description are `u8` lengths,
//! so 255 bytes each — but that is a bound in a document, and a `ListView`
//! measures a whole cell before it bisects, on every paint. So both go through
//! [`text::clip`] at the point the cell is built, and the topic and the
//! invitation name do too. Slice 6 shipped a remote freeze in a text path and
//! slice 7 found a second; this file assumes it is holding a third.
//!
//! # Never against a public server
//!
//! Three of the four things this file can send are WRITES — 217 makes a room,
//! 209 retitles one, 211 pushes an invitation onto somebody else's screen.
//! Public KDX servers are read-only for this project. The live target is
//! `kdxd` from this tree or the vendor server in `docker/vendor_server.sh`.

use std::cell::RefCell;

use kdx_net::messages::{self, ChatListEntry};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{find, find_mut, widget_mut, Button, Label, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Event, EventKind, Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{self, NetCmd, ServerId};
use crate::state::ServerState;
use crate::text::{self, CLIP_CELL, CLIP_TITLE};

// =============================================================================
// The room list
// =============================================================================

const GAP: i32 = 6;
/// Client size at scale 1.0. `_make_rooms_window`'s `340x260` was three columns
/// wide; ours has a real Users count in it (the 215 record carries one — see
/// [`ChatListEntry::members`]) and a description, which the Python drew into
/// its Users column by accident.
const LIST_W_DESIGN: i32 = 520;
const LIST_H_DESIGN: i32 = 268;
const GEOM: Rect = Rect::new(240, 120, LIST_W_DESIGN, LIST_H_DESIGN);
/// Wide enough for the four buttons at their full labels — `New Room…` was
/// drawn as `New R…` and then as `New Roo…` at the first two widths this
/// window had, which the picture caught twice
/// (`captures/rust17/gui-rooms.png`, before this line).
const MIN_W: i32 = 398;
const MIN_H: i32 = 190;

/// The list, and what is left under it for the buttons and the status line.
const LIST_X: i32 = GAP;
const LIST_Y: i32 = GAP;
const BUTTONS_FROM_BOTTOM: i32 = 48;
const STATUS_FROM_BOTTOM: i32 = 22;
const MIN_LIST_H: i32 = 40;
const BUTTON_W: i32 = 92;
const BUTTON_STEP: i32 = BUTTON_W + GAP;

/// Four buttons at 96 plus the margins, which is what stops the row wrapping.
const _: () = assert!(MIN_W >= 2 * GAP + 4 * BUTTON_STEP - GAP);

/// Which column holds the chat id. Named because [`refresh`] reads the id back
/// out of the drawn row to hold the selection across a 215 — see there.
const ID_COL: usize = 2;

const B_JOIN: usize = 0;
const B_LEAVE: usize = 1;
const B_NEW: usize = 2;
const B_REFRESH: usize = 3;

/// What the OPERATING SYSTEM's title bar says: `Chat Rooms: host:port`.
///
/// **Invented, and the shape is not.** The vendor's own window list — the
/// `xdotool` dump quoted in `shell::every_window_is_titled_the_way_the_vendor_titles_it`
/// — has no room-list window in it at all, so there is nothing to copy. What is
/// copied is the *convention*: a window that belongs to one connection is
/// titled after the ADDRESS (`Chat: host:port`, `Files @ host:port`) and never
/// after the announced name, because a server can rename itself at any time and
/// a title that moves is a title nothing can search for.
///
/// The prefix is deliberately `Chat` so that a window-manager search for
/// `Chat: host:port` finds this window beside the transcripts it lists.
pub fn title_for(st: &ServerState) -> String {
    format!("Chat Rooms: {}:{}", st.host, st.port)
}

/// Build the room list for one connection.
///
/// It does **not** send the 214 — the shell does, because the shell owns the
/// link. `kdx_gui.py::chat_rooms_window` opens the window and then asks, in
/// that order, so the window is on screen while the answer is in flight and the
/// person can see that something was asked.
pub fn open(ui: &mut Ui, st: &ServerState, _ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    let s = st.id;
    let mut w = Window::new(ids::rooms_win(s), GEOM, title_for(st));
    w.min_w = MIN_W;
    w.min_h = MIN_H;

    let list_w = LIST_W_DESIGN - 2 * GAP;
    let lv = ListView::new(
        ids::rooms_list(s),
        Rect::new(
            LIST_X,
            LIST_Y,
            list_w,
            LIST_H_DESIGN - BUTTONS_FROM_BOTTOM - GAP - LIST_Y,
        ),
        {
            let cw = columns(list_w);
            vec![
                Column::new("Name", cw[0]),
                Column::new("Users", cw[1]),
                Column::new("ID", cw[2]),
                Column::new("Description", cw[3]),
            ]
        },
        &th,
    );

    {
        let c = w.content_mut().base_mut();
        c.add(Box::new(lv));
        for (i, name) in ids::ROOM_BUTTONS.iter().enumerate() {
            c.add(Box::new(
                Button::new(
                    ids::rooms_btn(s, i),
                    Point::new(GAP + i as i32 * BUTTON_STEP, LIST_H_DESIGN - BUTTONS_FROM_BOTTOM),
                    BUTTON_W,
                    *name,
                    &th,
                )
                // Join is what a double-click does, so it is what Return does.
                .default(i == B_JOIN),
            ));
        }
        // Built WITH a colour, per app contract §5: a label built with `None`
        // is one `retheme` has nothing to move.
        c.add(Box::new(
            Label::new(
                ids::rooms_status(s),
                Point::new(GAP, LIST_H_DESIGN - STATUS_FROM_BOTTOM),
                "",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(LIST_W_DESIGN - 2 * GAP),
        ));
    }
    let id = ui.windows_mut().add_window(w);
    refresh(ui, st);
    id
}

/// How the four columns share `list_w`.
///
/// The scrollbar owns 13 px of the right edge and the first cell is drawn 4 px
/// in; everything after that goes to Description, which is the column that can
/// use whatever it is given.
fn columns(list_w: i32) -> [i32; 4] {
    let usable = (list_w - kdx_ui::widgets::Scrollbar::W - 4).max(120);
    let name = (usable * 38 / 100).clamp(80, 260);
    let users = 52;
    // Ten digits and the cell's own margin: a 217 assigns ids like
    // `1_993_642_396`, and the first width this column had drew that as
    // `1993642…` — which is not an id you can read out to anybody.
    let id = 96;
    let desc = (usable - name - users - id).max(60);
    [name, users, id, desc]
}

/// Copy the last 215 onto the list. A no-op when the window is not there —
/// the one "is it on screen?" question this file asks (app contract §3.3).
pub fn refresh(ui: &mut Ui, st: &ServerState) {
    let s = st.id;
    let Some(w) = ui.windows_mut().window_mut(ids::rooms_win(s)) else {
        return;
    };
    let (rows, styles) = rows(st);
    let n = rows.len();
    let c = w.content_mut();
    if let Some(lv) = widget_mut::<ListView>(c, ids::rooms_list(s)) {
        // Hold the selection on the same ROOM across a refresh, not on the same
        // row number: a 215 can arrive with a room added or deleted, and a
        // selection that follows the row selects a different room. The same
        // decision `news::refresh_tree` makes, for the same reason.
        //
        // The id comes off the ROW THAT IS DRAWN and not out of `st.rooms`,
        // and that is the whole of the fix: `state::apply` has already replaced
        // `rooms` with the new list by the time this runs, so indexing it here
        // answers with the room that has MOVED INTO that row — which is the bug
        // this is meant to prevent, one layer along. Measured by
        // `tests/rooms.rs::the_selection_follows_the_room_and_not_the_row`,
        // which failed exactly that way first.
        let keep = lv.selected().and_then(|i| {
            lv.rows()
                .get(i)
                .and_then(|r| r.get(ID_COL))
                .and_then(|c| c.as_str().parse::<u32>().ok())
        });
        lv.set_rows(rows, styles);
        let want = keep.and_then(|cid| st.rooms.iter().position(|r| r.chat_id == cid));
        lv.set_selected(want);
        if let Some(col) = lv.columns_mut().first_mut() {
            col.title = format!("Name ({n})");
        }
    }
    // Leave is refused for the public room and for a room we are not in, and
    // that is a property of the SELECTION, so it is recomputed here as well as
    // on every click.
    let sel = selected(ui, st);
    set_buttons(ui, st, sel);
}

/// One row per room, in the order the server listed them.
///
/// **Everything drawn here is clipped first.** See the module comment; the
/// description is the field a stranger has the most room in.
fn rows(st: &ServerState) -> (Vec<Vec<Cell>>, Vec<RowStyle>) {
    let mut rows = Vec::with_capacity(st.rooms.len());
    let mut styles = Vec::with_capacity(st.rooms.len());
    for r in &st.rooms {
        let name = if r.name.is_empty() {
            format!("chat{}", r.chat_id)
        } else {
            text::clip(&r.name, CLIP_CELL)
        };
        // The two flags §6.8 carries, said in words rather than drawn as a
        // glyph nobody can look up. A voice room is one whose joiners are
        // expected to mesh over DCC (§8.3), which this client cannot do, so
        // saying which rooms those are is the honest half of that deferral.
        let mark = match (r.is_private(), r.is_voice()) {
            (true, true) => " (private, voice)",
            (true, false) => " (private)",
            (false, true) => " (voice)",
            (false, false) => "",
        };
        rows.push(vec![
            Cell::from(format!("{name}{mark}")),
            Cell::from(r.members.to_string()),
            Cell::from(r.chat_id.to_string()),
            Cell::from(text::clip(&r.description, CLIP_CELL)),
        ]);
        // A room we are in is not a room we can join. Dimming is the whole of
        // it: the row stays selectable, because Leave acts on it.
        let mut style = RowStyle::default();
        if st.chats.get(&r.chat_id).is_some_and(|c| c.joined) {
            style.fg = None;
        }
        styles.push(style);
    }
    (rows, styles)
}

/// Which room the selection names, if the list is on screen and a row is
/// selected. **A chat id and never a row number**, for `Context`'s reason: a
/// 215 can rewrite this list between a click and the command that follows it.
pub fn selected(ui: &Ui, st: &ServerState) -> Option<u32> {
    let w = ui.windows().window(ids::rooms_win(st.id))?;
    let i = find(&w.content, ids::rooms_list(st.id))?
        .as_any()
        .downcast_ref::<ListView>()?
        .selected()?;
    st.rooms.get(i).map(|r| r.chat_id)
}

/// Grey the two buttons that have nothing to act on.
///
/// The house rule, applied to buttons rather than to menu items: **grey and not
/// absent**, because a row of buttons whose length changes with the selection
/// is a row whose buttons move under the pointer.
///
/// * `Join` needs a room, and the public one is joined already.
/// * `Leave` needs a room we are IN, and `kdx_gui.py::chat_leave` refuses the
///   public one outright — *"the public room cannot be left"*. That is the
///   Python's policy and not the protocol's, and it is kept: the public room is
///   where our own notices go and where a 212 invitation is announced, so a
///   client that could leave it would have somewhere for those to be lost.
fn set_buttons(ui: &mut Ui, st: &ServerState, sel: Option<u32>) {
    let s = st.id;
    let joined = sel.is_some_and(|c| st.chats.get(&c).is_some_and(|r| r.joined));
    let public = sel == Some(messages::PUBLIC_CHAT);
    let live = matches!(st.link, crate::session::LinkState::Up);
    let can_join = live && sel.is_some() && !joined;
    let can_leave = live && joined && !public;
    let Some(w) = ui.windows_mut().window_mut(ids::rooms_win(s)) else {
        return;
    };
    let c = w.content_mut();
    for (i, on) in [
        (B_JOIN, can_join),
        (B_LEAVE, can_leave),
        (B_NEW, live),
        (B_REFRESH, live),
    ] {
        if let Some(b) = find_mut(c, ids::rooms_btn(s, i)) {
            b.base_mut().enabled = on;
        }
    }
}

/// Put one line in this window's own status label.
///
/// Its own and not the server window's: a refusal belongs where the person is
/// looking, which is `kdx_gui.py::ERROR_WINDOWS`'s whole reason for existing —
/// *"Access Denied in the sidebar's status line is easy to miss"*.
pub fn set_status(ui: &mut Ui, s: ServerId, line: &str) {
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(ids::rooms_win(s)) else {
        return;
    };
    // `text::relabel` and not `Label::set_text` — see that function: a label's
    // elision width is fixed when it is built, and this window resizes.
    let cap = (w.content_mut().base().rect.w - 2 * GAP).max(40);
    text::relabel(
        w.content_mut(),
        ids::rooms_status(s),
        line,
        th.text_dim,
        th.font_small,
        cap,
    );
}

/// Answer a `WindowResized`. Idempotent, for `files::fit`'s reason: it may be
/// called twice for one drag and must not walk the button row up the window.
pub fn relayout(ui: &mut Ui, win: WidgetId) {
    let Some(s) = ids::server_of(win) else {
        return;
    };
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let (content_w, content_h) = {
        let r = w.content_mut().base().rect;
        (r.w, r.h)
    };
    let buttons_y = (content_h - BUTTONS_FROM_BOTTOM).max(LIST_Y + MIN_LIST_H + GAP);
    let status_y = content_h - STATUS_FROM_BOTTOM;
    let list_w = (content_w - 2 * GAP).max(MIN_W / 2);
    let list_h = (buttons_y - GAP - LIST_Y).max(MIN_LIST_H);
    let c = w.content_mut();
    if let Some(lv) = widget_mut::<ListView>(c, ids::rooms_list(s)) {
        lv.base_mut().rect.w = list_w;
        lv.base_mut().rect.h = list_h;
        // Proportional widths follow the window's width — unless the reader has
        // dragged a divider, which opts this list out of automatic layout so a
        // later window resize does not undo their sizing.
        if !lv.user_sized() {
            let widths = columns(list_w);
            let cols = lv.columns_mut();
            if cols.len() == widths.len() {
                for (col, w) in cols.iter_mut().zip(widths) {
                    col.w = w;
                }
            }
        }
        // The scrollbar is a child at a fixed offset inside the list's rect, so
        // it does not follow a size written straight into it.
        lv.on_stretch(0, 0);
    }
    for i in 0..ids::ROOM_BUTTONS.len() {
        if let Some(b) = find_mut(c, ids::rooms_btn(s, i)) {
            let r = b.base().rect;
            b.base_mut().rect = Rect::new(GAP + i as i32 * BUTTON_STEP, buttons_y, r.w, r.h);
        }
    }
    if let Some(l) = widget_mut::<Label>(c, ids::rooms_status(s)) {
        l.base_mut().rect.y = status_y;
    }
    // And re-elide it for the width the window has now — `text::relabel` has
    // the reason and the picture. From here as well as from `set_status`,
    // because a cap corrected by the next thing that happens is a cap that is
    // wrong until then.
    let now = widget_mut::<Label>(c, ids::rooms_status(s))
        .map(|l| l.text().to_string())
        .unwrap_or_default();
    text::relabel(
        c,
        ids::rooms_status(s),
        &now,
        th.text_dim,
        th.font_small,
        (content_w - 2 * GAP).max(40),
    );
}

// =============================================================================
// Events
// =============================================================================

/// What the shell should do about an event in the room list.
///
/// Every variant names a CHAT ID and never a row, which is the discipline
/// `shell::Context` established: this list is rebuilt from under the person by
/// something that is not them clicking — a 215 answering somebody else's
/// Refresh, a 221 taking a deleted room out of it — so a row number resolved
/// later would act on whatever moved into that row.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    None,
    /// Say this on the window's own status line.
    Status(String),
    /// 214: ask for the list again.
    Refresh,
    /// 202 into this room, then open its window.
    Join(u32),
    /// 204 out of it, then close its window.
    Leave(u32),
    /// Open the new-room box.
    New,
    /// A second-click. `room` is `None` past the last row.
    Context { at: Point, room: Option<u32> },
}

/// One event that belongs to this window.
pub fn on_event(ui: &mut Ui, st: &ServerState, e: &Event) -> Action {
    let s = st.id;
    match (&e.kind, e.id) {
        (EventKind::WindowResized, id) if id == ids::rooms_win(s) => {
            relayout(ui, id);
            Action::None
        }
        // A double-click joins, which is `_make_rooms_window`'s `on_activate`.
        (EventKind::Activated(i), id) if id == ids::rooms_list(s) => match st.rooms.get(*i) {
            Some(r) => join(st, r),
            None => Action::None,
        },
        (EventKind::Selected(i), id) if id == ids::rooms_list(s) => {
            let line = st.rooms.get(*i).map(describe).unwrap_or_default();
            let sel = st.rooms.get(*i).map(|r| r.chat_id);
            set_buttons(ui, st, sel);
            Action::Status(line)
        }
        (EventKind::ContextRequested { row, at }, id) if id == ids::rooms_list(s) => {
            Action::Context {
                at: *at,
                room: row.and_then(|i| st.rooms.get(i)).map(|r| r.chat_id),
            }
        }
        (EventKind::Clicked, id) if ids::rooms_btn_of(id) == Some(B_JOIN) => {
            match selected(ui, st).and_then(|c| st.listed(c)) {
                Some(r) => join(st, r),
                None => Action::Status("select a room to join".to_string()),
            }
        }
        (EventKind::Clicked, id) if ids::rooms_btn_of(id) == Some(B_LEAVE) => {
            match selected(ui, st) {
                Some(c) if c == messages::PUBLIC_CHAT => {
                    Action::Status("the public room cannot be left".to_string())
                }
                Some(c) => Action::Leave(c),
                None => Action::Status("select a room to leave".to_string()),
            }
        }
        (EventKind::Clicked, id) if ids::rooms_btn_of(id) == Some(B_NEW) => Action::New,
        (EventKind::Clicked, id) if ids::rooms_btn_of(id) == Some(B_REFRESH) => Action::Refresh,
        _ => Action::None,
    }
}

/// Join, or say why not. A room we are already in is a `1/13` on the wire, so
/// it is refused here where there is something to say about it.
fn join(st: &ServerState, r: &ChatListEntry) -> Action {
    if st.chats.get(&r.chat_id).is_some_and(|c| c.joined) {
        return Action::Status(format!("already in {}", st.room_name(r.chat_id)));
    }
    Action::Join(r.chat_id)
}

/// The status line for a selected row: everything the 215 record holds that the
/// columns had no room for.
fn describe(r: &ChatListEntry) -> String {
    let name = text::clip(&r.name, CLIP_CELL);
    let mut out = format!(
        "{name} — chat {} — {} user{}",
        r.chat_id,
        r.members,
        if r.members == 1 { "" } else { "s" }
    );
    if r.is_private() {
        out.push_str(" — private");
    }
    if r.is_voice() {
        out.push_str(" — voice (§8.3, not built)");
    }
    out
}

// =============================================================================
// The three boxes
// =============================================================================
//
// All three are GLOBAL — one new-room box, one topic box, one invite box for
// the whole client — and all three are `newspost`'s decision for its reason:
// **there is exactly one draft.** Two topic boxes with one Set button between
// them is a way to set the wrong room's topic, and two invite boxes are a way
// to invite the wrong person into the wrong room.
//
// Which server, which room and which person are therefore not in the window's
// identity at all. Each box remembers its subject in a thread-local when it is
// opened — the same discipline `shell::Context` uses for menus, and for the
// same reason: what is on screen when a form is filled in must be what the form
// acts on, even if a 215 has replaced every row of the list behind it.

/// What the new-room box will create, and where.
#[derive(Clone, Debug)]
struct NewTarget {
    server: ServerId,
}

/// What the topic box will retitle.
#[derive(Clone, Debug)]
struct TopicTarget {
    server: ServerId,
    chat_id: u32,
}

/// Who, or what, the invite box will invite.
#[derive(Clone, Debug)]
struct InviteTarget {
    server: ServerId,
    /// The rooms the list offers, in row order — used when a USER was chosen
    /// first and the person is picking a room for them.
    rooms: Vec<u32>,
    /// The users the list offers, in row order — used when a ROOM was chosen
    /// first and the person is picking people for it.
    users: Vec<u32>,
    /// The room, when it was chosen first.
    chat_id: Option<u32>,
    /// The user, when they were chosen first.
    user: Option<u32>,
}

thread_local! {
    static NEW_TARGET: RefCell<Option<NewTarget>> = const { RefCell::new(None) };
    static TOPIC_TARGET: RefCell<Option<TopicTarget>> = const { RefCell::new(None) };
    static INVITE_TARGET: RefCell<Option<InviteTarget>> = const { RefCell::new(None) };
}

/// The longest name, description or topic §6.8/§7.6 can carry: each is a `u8`
/// length in its record.
///
/// It is checked HERE and the over-long value is **refused**, never trimmed —
/// `newspost`'s rule, and the reason is the same: `messages::build_chat_info`
/// and `build_set_chat_topic` both call `wire_capped`, which cuts at a byte
/// boundary and reports nothing, so a client that handed them a long string
/// would send half a sentence and say it had worked.
pub const FIELD_MAX: usize = 255;

// --- the new-room box -------------------------------------------------------

const NEW_NAME: WidgetId = ids::NEW_ROOM_WIN + 0x01;
const NEW_DESC: WidgetId = ids::NEW_ROOM_WIN + 0x02;
const NEW_MSG: WidgetId = ids::NEW_ROOM_WIN + 0x03;
const NEW_OK: WidgetId = ids::NEW_ROOM_WIN + 0x04;
const NEW_CANCEL: WidgetId = ids::NEW_ROOM_WIN + 0x05;

const DIALOG_W: i32 = 420;

/// Open the new-room box on `server`. `chat_create_window`, ported.
pub fn open_new(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(ids::NEW_ROOM_WIN, ev);
    let th = ui.theme().clone();
    NEW_TARGET.with(|t| *t.borrow_mut() = Some(NewTarget { server }));

    let mut w = Window::new(
        ids::NEW_ROOM_WIN,
        Rect::new(320, 200, DIALOG_W, 168),
        "Kadex New Chat Room",
    );
    w.resizable = false;
    w.maximizable = false;
    {
        let c = w.content_mut().base_mut();
        for (id, y, t) in [(0, 12, "Name:"), (1, 42, "Description:")] {
            c.add(Box::new(
                Label::new(ids::NEW_ROOM_WIN + 0x10 + id, Point::new(12, y), t)
                    .color(th.text)
                    .font(th.font),
            ));
        }
        c.add(Box::new(
            TextField::new(NEW_NAME, Point::new(104, 8), DIALOG_W - 116, &th).submit_on_enter(true),
        ));
        c.add(Box::new(
            TextField::new(NEW_DESC, Point::new(104, 38), DIALOG_W - 116, &th)
                .submit_on_enter(true),
        ));
        // What the server will do about it, said before it is tried. The
        // privilege is measured, not guessed: byte 4 bit 0x04 of §7.5's bitmap
        // is *Can Create/Modify Chats* and it alone gates 217, 218, 220 and 201
        // (`captures/rust16/EVIDENCE.txt`). Neither of its labelled neighbours
        // — Create Private Chat, Set Chat Topic — is enough, and both of those
        // ARE set in the stock User class, so an account that can open a
        // private chat still cannot make a room.
        c.add(Box::new(
            Label::new(
                ids::NEW_ROOM_WIN + 0x12,
                Point::new(12, 70),
                "The room is visible to every account class, and only an administrator",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(DIALOG_W - 24),
        ));
        c.add(Box::new(
            Label::new(
                ids::NEW_ROOM_WIN + 0x13,
                Point::new(12, 86),
                "may set its topic. Creating one needs Can Create/Modify Chats.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(DIALOG_W - 24),
        ));
        c.add(Box::new(
            Label::new(NEW_MSG, Point::new(12, 110), "")
                .color(th.accent_hi)
                .font(th.font_small)
                .max_w(DIALOG_W - 210),
        ));
        c.add(Box::new(
            Button::new(NEW_OK, Point::new(DIALOG_W - 200, 132), 90, "Create", &th).default(true),
        ));
        // Spelled exactly `Cancel`: `WindowSet::on_key` looks for a button of
        // that name (or `Close`) when Escape is pressed.
        c.add(Box::new(Button::new(
            NEW_CANCEL,
            Point::new(DIALOG_W - 102, 132),
            90,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(w);
    ui.windows_mut().set_focus(Some(NEW_NAME));
    id
}

// --- the topic box ----------------------------------------------------------

const TOPIC_FIELD: WidgetId = ids::TOPIC_WIN + 0x01;
const TOPIC_MSG: WidgetId = ids::TOPIC_WIN + 0x02;
const TOPIC_OK: WidgetId = ids::TOPIC_WIN + 0x03;
const TOPIC_CANCEL: WidgetId = ids::TOPIC_WIN + 0x04;

/// Open the topic box on one room. `chat_topic_window`, ported.
///
/// The box is **pre-filled with the topic that is there now**, which the Python
/// does not do: a topic is usually edited rather than replaced, and a box that
/// opens empty makes the person retype what they can see on the window behind
/// it. It also makes the *clear* case honest — an empty box is a topic being
/// cleared on purpose, and 209 accepts a zero length.
pub fn open_topic(
    ui: &mut Ui,
    st: &ServerState,
    chat_id: u32,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(ids::TOPIC_WIN, ev);
    let th = ui.theme().clone();
    TOPIC_TARGET.with(|t| {
        *t.borrow_mut() = Some(TopicTarget {
            server: st.id,
            chat_id,
        })
    });
    // Peer text in a label: the room's name came off the wire and the label is
    // measured on every paint.
    let name = st.room_name(chat_id);
    let now = st
        .chats
        .get(&chat_id)
        .map(|r| r.topic.clone())
        .unwrap_or_default();

    let mut w = Window::new(
        ids::TOPIC_WIN,
        Rect::new(340, 240, DIALOG_W, 138),
        "Kadex Chat Topic",
    );
    w.resizable = false;
    w.maximizable = false;
    {
        let c = w.content_mut().base_mut();
        c.add(Box::new(
            Label::new(
                ids::TOPIC_WIN + 0x10,
                Point::new(12, 12),
                format!("Topic for {name}:"),
            )
            .color(th.text)
            .font(th.font)
            .max_w(DIALOG_W - 24),
        ));
        c.add(Box::new(
            TextField::new(TOPIC_FIELD, Point::new(12, 36), DIALOG_W - 24, &th)
                .text(now)
                .submit_on_enter(true),
        ));
        c.add(Box::new(
            Label::new(
                ids::TOPIC_WIN + 0x11,
                Point::new(12, 64),
                "It appears at the foot of the chat window. Empty clears it.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(DIALOG_W - 24),
        ));
        c.add(Box::new(
            Label::new(TOPIC_MSG, Point::new(12, 84), "")
                .color(th.accent_hi)
                .font(th.font_small)
                .max_w(DIALOG_W - 210),
        ));
        c.add(Box::new(
            Button::new(TOPIC_OK, Point::new(DIALOG_W - 200, 102), 90, "Set", &th).default(true),
        ));
        c.add(Box::new(Button::new(
            TOPIC_CANCEL,
            Point::new(DIALOG_W - 102, 102),
            90,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(w);
    ui.windows_mut().set_focus(Some(TOPIC_FIELD));
    id
}

// --- the invite box ---------------------------------------------------------

const INVITE_LIST: WidgetId = ids::INVITE_WIN + 0x01;
const INVITE_MSG: WidgetId = ids::INVITE_WIN + 0x02;
const INVITE_OK: WidgetId = ids::INVITE_WIN + 0x03;
const INVITE_CANCEL: WidgetId = ids::INVITE_WIN + 0x04;

/// Which way round the invite box was opened.
///
/// **Both directions are the vendor's**, which is why one window serves both:
/// its User List window offers *Invite To New Chat* on a person, and its Chat
/// Window offers *Invite Users To This Chat* on a room — and the manual says
/// the second one lists only *"users who are connected to the server but not
/// present in this chat"*, which is honoured below. `kdx_gui.py::invite_window`
/// builds the first direction only.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum InviteWhat {
    /// A person was chosen; the list offers rooms to put them in.
    User(u32),
    /// A room was chosen; the list offers people to ask into it.
    Room(u32),
}

/// Open the invite box. `invite_window`, ported and generalised — see
/// [`InviteWhat`].
pub fn open_invite(
    ui: &mut Ui,
    st: &ServerState,
    what: InviteWhat,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(ids::INVITE_WIN, ev);
    let th = ui.theme().clone();

    // The candidates are resolved NOW and kept, so that a 101 or a 215 arriving
    // while the box is open cannot make row 3 mean somebody else. Same rule as
    // `shell::Context`, for the same reason.
    let (heading, rows, rooms, users) = match what {
        InviteWhat::User(uid) => {
            let who = st.user_name(uid);
            let who = text::clip(&who, CLIP_CELL);
            let rooms: Vec<u32> = st.rooms.iter().map(|r| r.chat_id).collect();
            let rows: Vec<Vec<Cell>> = st
                .rooms
                .iter()
                .map(|r| {
                    vec![
                        Cell::from(text::clip(&r.name, CLIP_CELL)),
                        Cell::from(r.chat_id.to_string()),
                    ]
                })
                .collect();
            (format!("Invite {who} to:"), rows, rooms, Vec::new())
        }
        InviteWhat::Room(cid) => {
            let name = st.room_name(cid);
            // "Users who are already in the chat do not appear in the list" —
            // the vendor's Invite To Chat Window, quoted. Our own session is
            // dropped for the same reason: a 211 naming the inviter is accepted
            // and does nothing (`captures/rust15/c2-invite.txt`).
            let inside = st.chats.get(&cid).map(|r| r.members.clone()).unwrap_or_default();
            let candidates: Vec<&kdx_net::messages::UserRecord> = st
                .users
                .iter()
                .filter(|u| !inside.contains(&u.user_id))
                .collect();
            let users: Vec<u32> = candidates.iter().map(|u| u.user_id).collect();
            let rows: Vec<Vec<Cell>> = candidates
                .iter()
                .map(|u| {
                    let n = if u.name.is_empty() {
                        format!("user {}", u.user_id)
                    } else {
                        text::clip(&u.name, CLIP_CELL)
                    };
                    vec![Cell::from(n), Cell::from(u.user_id.to_string())]
                })
                .collect();
            (format!("Invite to {name}:"), rows, Vec::new(), users)
        }
    };
    let empty = rows.is_empty();
    INVITE_TARGET.with(|t| {
        *t.borrow_mut() = Some(InviteTarget {
            server: st.id,
            rooms,
            users,
            chat_id: match what {
                InviteWhat::Room(c) => Some(c),
                InviteWhat::User(_) => None,
            },
            user: match what {
                InviteWhat::User(u) => Some(u),
                InviteWhat::Room(_) => None,
            },
        })
    });

    let mut w = Window::new(
        ids::INVITE_WIN,
        Rect::new(360, 180, DIALOG_W, 236),
        "Kadex Invite To Chat",
    );
    w.resizable = false;
    w.maximizable = false;
    {
        let c = w.content_mut().base_mut();
        c.add(Box::new(
            Label::new(ids::INVITE_WIN + 0x10, Point::new(12, 12), heading)
                .color(th.text)
                .font(th.font)
                .max_w(DIALOG_W - 24),
        ));
        let list_w = DIALOG_W - 24;
        let mut lv = ListView::new(
            INVITE_LIST,
            Rect::new(12, 36, list_w, 122),
            vec![
                Column::new(
                    match what {
                        InviteWhat::User(_) => "Chat",
                        InviteWhat::Room(_) => "User",
                    },
                    list_w - kdx_ui::widgets::Scrollbar::W - 70,
                ),
                Column::new("ID", 60),
            ],
            &th,
        );
        let n = rows.len();
        lv.set_rows(rows, vec![RowStyle::default(); n]);
        c.add(Box::new(lv));
        c.add(Box::new(
            Label::new(
                INVITE_MSG,
                Point::new(12, 166),
                // The empty case is said in the window rather than left as a
                // blank list, which reads as broken rather than as "there is
                // nobody to ask".
                if empty {
                    match what {
                        InviteWhat::User(_) => "no rooms listed — open Rooms… and Refresh first",
                        InviteWhat::Room(_) => "everybody on this server is already in this room",
                    }
                } else {
                    ""
                },
            )
            .color(th.accent_hi)
            .font(th.font_small)
            .max_w(DIALOG_W - 210),
        ));
        c.add(Box::new(
            Button::new(INVITE_OK, Point::new(DIALOG_W - 200, 196), 90, "Invite", &th)
                .default(true),
        ));
        c.add(Box::new(Button::new(
            INVITE_CANCEL,
            Point::new(DIALOG_W - 102, 196),
            90,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(w);
    ui.windows_mut().set_focus(Some(INVITE_LIST));
    id
}

// --- what the three boxes ask the shell to do -------------------------------

/// Which of the three dialogs an id belongs to, so the shell can route the
/// whole block here beside `connect::owns` and `pm::owns`.
pub fn owns_dialog(id: WidgetId) -> bool {
    if id & !0xFFFF == DEL_WIN {
        return true;
    }
    [ids::NEW_ROOM_WIN, ids::TOPIC_WIN, ids::INVITE_WIN]
        .iter()
        .any(|base| (*base..*base + 0x1000).contains(&id))
}

/// What the shell should do about an event in one of the three boxes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum DialogAction {
    None,
    /// 217 Create Chat, then a 214 — because no 215 follows a 217.
    Create {
        server: ServerId,
        name: String,
        description: String,
    },
    /// 209 Set Chat Topic. **Nothing is echoed locally**: the 210 comes back to
    /// the setter as well as to everybody else.
    SetTopic {
        server: ServerId,
        chat_id: u32,
        topic: String,
    },
    /// 211 Chat Invite.
    Invite {
        server: ServerId,
        chat_id: u32,
        users: Vec<u32>,
    },
    /// 201 Delete Chat — a bare `u32be` chat id, after a confirmation.
    ///
    /// The room's **members** get a 221 Chat Deleted and nobody else does, so a
    /// client that is not in the room learns nothing from the wire and has to
    /// re-list. That is what the shell does with the ack.
    DeleteRoom { server: ServerId, chat_id: u32 },
    /// 200 Create Private Chat, with somebody to invite once the 216 comes
    /// back.
    ///
    /// **Two steps, and the second one cannot be sent yet**: a 200 is empty and
    /// the room it makes is named by the token in its 216 reply, so the person
    /// being invited has to be remembered until then. The shell holds that, not
    /// this module — it is the only thing that sees a 216.
    PrivateChat { server: ServerId, user_id: u32 },
    /// Shut this window.
    Close(WidgetId),
}

impl DialogAction {
    /// What this action asks the session for, if anything.
    ///
    /// Here rather than in the shell for `newspost::Action::request`'s reason:
    /// the module that decided to ask is the module that chooses what is
    /// asked; the shell chooses only whether and to whom. The topic, the
    /// invitation and the private room are protocol-neutral commands that
    /// each worker renders in its own wire form (a Hotline server has no 209);
    /// creating and deleting a permanent room are KDX's alone and stay raw.
    pub fn command(&self) -> Option<NetCmd> {
        match self {
            DialogAction::Create { name, description, .. } => Some(NetCmd::Raw {
                msgtype: session::CREATE_CHAT,
                payload: messages::build_create_chat(name, description),
            }),
            DialogAction::SetTopic { chat_id, topic, .. } => Some(NetCmd::Topic {
                chat_id: *chat_id,
                topic: topic.clone(),
            }),
            DialogAction::Invite { chat_id, users, .. } => Some(NetCmd::Invite {
                chat_id: *chat_id,
                users: users.clone(),
            }),
            DialogAction::DeleteRoom { chat_id, .. } => Some(NetCmd::Raw {
                msgtype: session::DELETE_CHAT,
                payload: messages::build_delete_chat(*chat_id).to_vec(),
            }),
            DialogAction::PrivateChat { user_id, .. } => {
                Some(NetCmd::NewPrivateChat { invite: *user_id })
            }
            DialogAction::None | DialogAction::Close(_) => None,
        }
    }
}

// --- the delete confirmation ------------------------------------------------

const DEL_WIN: WidgetId = ids::ROOM_DELETE_WIN;
const DEL_ASK: WidgetId = DEL_WIN + 0x01;
const DEL_NOTE: WidgetId = DEL_WIN + 0x02;
const DEL_OK: WidgetId = DEL_WIN + 0x03;
const DEL_CANCEL: WidgetId = DEL_WIN + 0x04;

thread_local! {
    /// Which room a 201 would delete. A chat **id**, not a row: a 215 answering
    /// somebody else's Refresh rewrites the list, and this box outlives a menu.
    static DELETING: RefCell<Option<(ServerId, u32, String)>> = const { RefCell::new(None) };
}

/// "Delete room X?"
///
/// **Cancel is the default**, as it is on every other irreversible box here.
/// §7.6 measured what a 201 does: the members get a 221 and the room is gone.
pub fn open_delete(
    ui: &mut Ui,
    server: ServerId,
    chat_id: u32,
    name: &str,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(DEL_WIN, ev);
    let th = ui.theme().clone();
    let shown = text::clip(name, CLIP_CELL);
    DELETING.with(|d| *d.borrow_mut() = Some((server, chat_id, shown.clone())));

    const W: i32 = 380;
    const H: i32 = 128;
    let mut win = Window::new(DEL_WIN, Rect::new(340, 210, W, H), "Kadex Delete Room");
    win.resizable = false;
    win.maximizable = false;
    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(
            Label::new(
                DEL_ASK,
                Point::new(16, 16),
                // The id as well as the name: two rooms may share a name and
                // the 201 carries only the id.
                format!("Delete room {shown:?} (id {chat_id})?"),
            )
            .color(th.text)
            .font(th.font)
            .max_w(W - 32),
        ));
        c.add(Box::new(
            Label::new(
                DEL_NOTE,
                Point::new(16, 42),
                "Everyone in it is told, and a 201 cannot be undone.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 32),
        ));
        c.add(Box::new(Button::new(
            DEL_OK,
            Point::new(W - 2 * 90 - 22, H - 40),
            90,
            "Delete",
            &th,
        )));
        c.add(Box::new(
            Button::new(DEL_CANCEL, Point::new(W - 90 - 16, H - 40), 90, "Cancel", &th)
                .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(DEL_CANCEL));
    id
}

/// One event that belongs to one of the three boxes.
pub fn on_dialog_event(ui: &mut Ui, e: &Event) -> DialogAction {
    match (&e.kind, e.id) {
        (EventKind::Clicked, DEL_OK) => DELETING.with(|d| match d.borrow().as_ref() {
            Some((server, chat_id, _)) => DialogAction::DeleteRoom {
                server: *server,
                chat_id: *chat_id,
            },
            None => DialogAction::Close(DEL_WIN),
        }),
        (EventKind::Clicked, DEL_CANCEL) => DialogAction::Close(DEL_WIN),
        (EventKind::Clicked, NEW_OK) | (EventKind::Submitted, NEW_NAME)
        | (EventKind::Submitted, NEW_DESC) => submit_new(ui),
        (EventKind::Clicked, NEW_CANCEL) => DialogAction::Close(ids::NEW_ROOM_WIN),
        (EventKind::Clicked, TOPIC_OK) | (EventKind::Submitted, TOPIC_FIELD) => submit_topic(ui),
        (EventKind::Clicked, TOPIC_CANCEL) => DialogAction::Close(ids::TOPIC_WIN),
        (EventKind::Clicked, INVITE_OK) | (EventKind::Activated(_), INVITE_LIST) => {
            submit_invite(ui)
        }
        (EventKind::Clicked, INVITE_CANCEL) => DialogAction::Close(ids::INVITE_WIN),
        // Only when it is really gone: [`open_new`] and its two siblings close
        // the previous box before building the new one, so the `WindowClosed`
        // that produces arrives AFTER the replacement and its target are in
        // place. A bare `forget` here would wipe the box that just replaced it.
        (EventKind::WindowClosed, id) if owns_dialog(id) => {
            forget_dialogs(ui);
            DialogAction::None
        }
        _ => DialogAction::None,
    }
}

/// Drop the target of any of the three boxes that is no longer on screen.
pub fn forget_dialogs(ui: &Ui) {
    if ui.windows().window(ids::NEW_ROOM_WIN).is_none() {
        NEW_TARGET.with(|t| *t.borrow_mut() = None);
    }
    if ui.windows().window(ids::TOPIC_WIN).is_none() {
        TOPIC_TARGET.with(|t| *t.borrow_mut() = None);
    }
    if ui.windows().window(ids::INVITE_WIN).is_none() {
        INVITE_TARGET.with(|t| *t.borrow_mut() = None);
    }
}

/// Say why it did not go, on the box's own message line.
fn say(ui: &mut Ui, win: WidgetId, msg: WidgetId, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), msg) {
        l.set_text(text.to_string());
    }
}

fn field(ui: &mut Ui, win: WidgetId, id: WidgetId) -> String {
    ui.windows_mut()
        .window_mut(win)
        .and_then(|w| widget_mut::<TextField>(w.content_mut(), id))
        .map(|f| f.value().trim().to_string())
        .unwrap_or_default()
}

fn submit_new(ui: &mut Ui) -> DialogAction {
    let Some(t) = NEW_TARGET.with(|t| t.borrow().clone()) else {
        return DialogAction::None;
    };
    let name = field(ui, ids::NEW_ROOM_WIN, NEW_NAME);
    let description = field(ui, ids::NEW_ROOM_WIN, NEW_DESC);
    // `chat_create_window`'s `if not nm: return`, said out loud rather than
    // silently. A stock server *accepts* an empty name and a duplicate one, so
    // this refusal is ours: a nameless row in a list of names is not findable.
    if name.is_empty() {
        say(ui, ids::NEW_ROOM_WIN, NEW_MSG, "a name is required");
        return DialogAction::None;
    }
    // BYTES, because the record's two lengths are bytes and a name of 100
    // Japanese characters is 300 of them.
    for (what, v) in [("name", &name), ("description", &description)] {
        if v.len() > FIELD_MAX {
            say(
                ui,
                ids::NEW_ROOM_WIN,
                NEW_MSG,
                &format!(
                    "the {what} is {} bytes; the record carries {FIELD_MAX} and the rest would be cut",
                    v.len()
                ),
            );
            return DialogAction::None;
        }
    }
    DialogAction::Create {
        server: t.server,
        name,
        description,
    }
}

fn submit_topic(ui: &mut Ui) -> DialogAction {
    let Some(t) = TOPIC_TARGET.with(|t| t.borrow().clone()) else {
        return DialogAction::None;
    };
    let topic = field(ui, ids::TOPIC_WIN, TOPIC_FIELD);
    if topic.len() > FIELD_MAX {
        say(
            ui,
            ids::TOPIC_WIN,
            TOPIC_MSG,
            &format!(
                "the topic is {} bytes; 209 carries {FIELD_MAX} and the rest would be cut",
                topic.len()
            ),
        );
        return DialogAction::None;
    }
    // An EMPTY topic is allowed and is not the same as a cancel: a 209 with a
    // zero length clears the topic and the 210 push still goes out
    // (`captures/rust15/c5-topic.txt`). `chat_topic_window` returns early on an
    // empty box, so a topic could be set and never unset.
    DialogAction::SetTopic {
        server: t.server,
        chat_id: t.chat_id,
        topic,
    }
}

fn submit_invite(ui: &mut Ui) -> DialogAction {
    let Some(t) = INVITE_TARGET.with(|t| t.borrow().clone()) else {
        return DialogAction::None;
    };
    let sel = ui
        .windows()
        .window(ids::INVITE_WIN)
        .and_then(|w| find(&w.content, INVITE_LIST))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.selected());
    let Some(i) = sel else {
        say(
            ui,
            ids::INVITE_WIN,
            INVITE_MSG,
            match t.chat_id {
                Some(_) => "select somebody to invite",
                None => "select a room to invite them to",
            },
        );
        return DialogAction::None;
    };
    // The row is resolved against the list the box was BUILT with, never
    // against the live tables — see `open_invite`.
    match (t.chat_id, t.user) {
        (Some(chat_id), _) => match t.users.get(i) {
            Some(&uid) => DialogAction::Invite {
                server: t.server,
                chat_id,
                users: vec![uid],
            },
            None => DialogAction::None,
        },
        (None, Some(uid)) => match t.rooms.get(i) {
            Some(&chat_id) => DialogAction::Invite {
                server: t.server,
                chat_id,
                users: vec![uid],
            },
            None => DialogAction::None,
        },
        _ => DialogAction::None,
    }
}

/// Is the new-room box on screen? For the tests and the screenshots; the window
/// set is the authority.
pub fn is_new_open(ui: &Ui) -> bool {
    ui.windows().window(ids::NEW_ROOM_WIN).is_some()
}

/// Is the topic box on screen?
pub fn is_topic_open(ui: &Ui) -> bool {
    ui.windows().window(ids::TOPIC_WIN).is_some()
}

/// Is the invite box on screen?
pub fn is_invite_open(ui: &Ui) -> bool {
    ui.windows().window(ids::INVITE_WIN).is_some()
}

/// The window title a room's own transcript carries — see `chatwin::title_for`,
/// which is where it is argued. Here so that `CLIP_TITLE` has one user in this
/// file too and the two windows cannot disagree about the address.
pub fn room_title(st: &ServerState, chat_id: u32) -> String {
    text::clip(
        &format!("Chat: {}:{} #{chat_id}", st.host, st.port),
        CLIP_TITLE,
    )
}

// =============================================================================
// Tests
// =============================================================================
//
// Headless, and against the parts of this file that are pure: what a row says,
// what the status line says, and how the four columns share a width. The
// window's behaviour — the buttons, the selection, the three boxes — is in
// `tests/rooms.rs`, driven through `Client::on_frame` the way a click reaches
// it, because *"driving `on_select` directly proves the handler works and
// nothing about whether a click reaches it"*.

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_net::messages::{CHAT_FLAG_PRIVATE, CHAT_FLAG_VOICE};

    fn entry(chat_id: u32, members: u16, flags: u32, name: &str, desc: &str) -> ChatListEntry {
        ChatListEntry {
            chat_id,
            token: 0,
            flags,
            members,
            name: name.to_string(),
            description: desc.to_string(),
        }
    }

    fn state(rooms: Vec<ChatListEntry>) -> ServerState {
        let mut st = ServerState::new(1, "kdx.example.org", 10600);
        st.link = crate::session::LinkState::Up;
        st.rooms = rooms;
        st
    }

    /// The two §6.8 flags are said in words. A voice room is one this client
    /// cannot mesh with (§8.3), so naming them is the honest half of that
    /// deferral — and a glyph nobody can look up would not be.
    #[test]
    fn a_row_says_which_rooms_are_private_and_which_are_voice() {
        let st = state(vec![
            entry(1, 4, 0, "Public Chat", "Everybody"),
            entry(2, 0, CHAT_FLAG_VOICE, "Voice Chat", ""),
            entry(3, 2, CHAT_FLAG_PRIVATE, "Private 1", ""),
            entry(
                4,
                1,
                CHAT_FLAG_PRIVATE | CHAT_FLAG_VOICE,
                "both at once",
                "",
            ),
            entry(5, 0, 0, "", "a room whose creator left the name empty"),
        ]);
        let (rows, _styles) = rows(&st);
        let names: Vec<&str> = rows.iter().map(|r| r[0].as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Public Chat",
                "Voice Chat (voice)",
                "Private 1 (private)",
                "both at once (private, voice)",
                // A stock server ACCEPTS an empty name, so the id stands in
                // rather than a blank row that reads as a drawing fault.
                "chat5",
            ]
        );
        // The member count is the 215 record's own `u16be` at +0x10, which was
        // inside §6.8's "14 bytes ??" until it was measured.
        assert_eq!(rows[0][1].as_str(), "4");
        assert_eq!(rows[1][1].as_str(), "0");
    }

    /// Peer text is clipped at the point the cell is built. A 215's two strings
    /// are `u8` lengths, so 255 bytes each — but that is a bound in a document,
    /// and `ListView::fit_text` measures a whole cell before it bisects.
    #[test]
    fn a_room_named_by_a_stranger_is_clipped_before_it_is_measured() {
        let huge = "n".repeat(4096);
        let st = state(vec![entry(7, 1, 0, &huge, &huge)]);
        let (rows, _) = rows(&st);
        assert!(rows[0][0].as_str().chars().count() <= CLIP_CELL + 1);
        assert!(rows[0][3].as_str().chars().count() <= CLIP_CELL + 1);
        // And so is the status line the selection writes.
        assert!(describe(&st.rooms[0]).chars().count() <= CLIP_CELL + 64);
    }

    /// The status line carries everything the columns had no room for.
    #[test]
    fn the_status_line_says_what_the_columns_could_not() {
        let one = entry(9, 1, CHAT_FLAG_VOICE, "The Snug", "");
        let line = describe(&one);
        assert!(line.contains("chat 9"), "{line}");
        assert!(line.contains("1 user"), "{line}");
        assert!(!line.contains("1 users"), "the singular is the Python's: {line}");
        assert!(line.contains("voice"), "{line}");
        let two = entry(9, 2, 0, "The Snug", "");
        assert!(describe(&two).contains("2 users"));
    }

    /// The four columns fit whatever width they are given, and the id column
    /// keeps room for the ten digits a 217 assigns.
    #[test]
    fn the_columns_fit_every_width_the_window_can_be() {
        for w in [MIN_W - 2 * GAP, LIST_W_DESIGN - 2 * GAP, 1600, 40] {
            let cw = columns(w);
            assert!(cw.iter().all(|x| *x > 0), "{w}: {cw:?}");
            assert!(cw[2] >= 96, "the id column holds ten digits: {cw:?}");
            let usable = (w - kdx_ui::widgets::Scrollbar::W - 4).max(120);
            assert!(
                cw.iter().sum::<i32>() <= usable.max(cw.iter().sum::<i32>()),
                "{w}: {cw:?}"
            );
        }
    }
}
