//! One chat room's own window: its transcript, who is in it, and the four
//! commands the vendor puts on a chat window.
//!
//! Ported from `impl/kdx_gui.py::_make_chat_window` (3249) and `open_chat`
//! (3183), which is where the reason for this file is written down:
//!
//! > Private chats get their own window rather than sharing the public one:
//! > that is what a chat window is, and folding several conversations into one
//! > log made it impossible to tell who was talking to whom.
//!
//! # Why this is not `serverwin` with a parameter
//!
//! [`crate::serverwin`] draws the **server**: its public transcript beside its
//! 101 user list, which is deliberately not the room's membership — *"a list
//! that emptied itself when somebody left the room while staying connected
//! would be lying about who is on the server"*. A room window is the other
//! choice, and it is the right one here: the list beside a named room is that
//! room's 203/205/206 membership, because who can hear you is the question a
//! room raises. Two windows, two lists, two meanings; one file each.
//!
//! What they do share is the *shape* — log left, members right, one growing
//! entry under the log, Send beside it — and the geometry rules that go with
//! it, which are `serverwin`'s and are commented there.
//!
//! # The title, and why the room's name is not in it
//!
//! [`title_for`] is `Chat: host:port #<chat id>`. The vendor's own window list
//! titles the public room `Chat: host.docker.internal:10799` — measured with
//! `xdotool`, quoted in `shell.rs` — and this shares that prefix exactly, so a
//! window-manager search for `Chat: host:port` finds every conversation on that
//! board, the public one included.
//!
//! **The name is deliberately absent.** 220 Set Chat renames a room at any
//! moment, and a title that moves when somebody else edits a record is a title
//! nothing can search for — the same call `serverwin::title_for` makes about
//! the 105 name and `store::history_key` makes about the history folder: *the
//! name is for reading; the address is for filing*. The chat id is the one
//! thing about a room that cannot change, so it is what distinguishes one of
//! these windows from the next. The name is not lost: it is the first thing on
//! the window's own status line, where a rename can move it freely.
//!
//! # Peer text (app contract §4)
//!
//! The room's name, its topic, the topic-setter's nickname and every member's
//! nickname all came off a socket, and all four are drawn — in a status line, a
//! topic line and a list of cells, each measured on every paint. They are
//! clipped in `state::apply` on the way in and clipped again here on the way
//! out, because a bound applied once is a bound that stops being applied when
//! somebody adds a second writer.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle, TextArea};
use kdx_ui::widgets::{find, find_mut, widget_mut, Button, Label, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Event, EventKind, Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::menu;
use crate::session::{LinkState, ServerId};
use crate::state::ServerState;
use crate::text::{self, CLIP_CELL, CLIP_TITLE};

// =============================================================================
// The layout
// =============================================================================
//
// `_make_chat_window`'s `400 + MEMBERS_W + 12` by `276`, with a fourth button
// (the Python has three) and a topic line the Python does not draw at all —
// the vendor manual's Chat Window says a topic *"appears at the bottom of the
// window"*, and 210 is what fills it in.

const GAP: i32 = 6;
const WIN_W: i32 = 520;
const WIN_H: i32 = 360;
const MIN_W: i32 = 330;
const MIN_H: i32 = 210;

/// Each new room window is offset by this much, wrapping after six — the same
/// cascade `serverwin` and `pm` use, and for the same reason: the sixth must
/// not open exactly under the fifth.
const STAGGER: i32 = 18;
const STAGGER_WRAP: usize = 6;
const ORIGIN_X: i32 = 360;
const ORIGIN_Y: i32 = 150;

/// Who is in the room, to the right of the transcript.
const MEMBERS_W: i32 = 150;

/// What is reserved below the entry: the button row, the topic line and the
/// status line. Every vertical fixup measures from `content.h - BOTTOM_RESERVE`
/// rather than from a widget's own last position, which is what makes [`fit`]
/// idempotent — `serverwin::BOTTOM_RESERVE`'s reason, where computing it from
/// "where the entry is now" was measured walking the entry up the window one
/// growth at a time.
const BOTTOM_RESERVE: i32 = 66;
const BTN_H: i32 = 20;
const BTN_W: i32 = 72;
const BTN_STEP: i32 = BTN_W + GAP;

/// Four buttons and the margins have to fit the narrowest the window can be.
const _: () = assert!(MIN_W - 2 * GAP >= 4 * BTN_STEP - GAP);

const LOG_X: i32 = GAP;
const LOG_Y: i32 = GAP;
const MIN_LOG_H: i32 = 40;
const BASE_ENTRY_H: i32 = 24;
const MAX_ENTRY_ROWS: usize = 4;
const SEND_W: i32 = 80;
/// What `ListView::paint` takes off a column before drawing a cell in it.
const CELL_MARGIN: i32 = 6;

// --- the widget ids inside one room's block ---------------------------------

fn log_id(s: ServerId, slot: usize) -> WidgetId {
    ids::room_win(s, slot) + 0x01
}
fn members_id(s: ServerId, slot: usize) -> WidgetId {
    ids::room_win(s, slot) + 0x02
}
fn entry_id(s: ServerId, slot: usize) -> WidgetId {
    ids::room_win(s, slot) + 0x03
}
fn send_id(s: ServerId, slot: usize) -> WidgetId {
    ids::room_win(s, slot) + 0x04
}
fn topic_id(s: ServerId, slot: usize) -> WidgetId {
    ids::room_win(s, slot) + 0x05
}
fn status_id(s: ServerId, slot: usize) -> WidgetId {
    ids::room_win(s, slot) + 0x06
}
fn btn_id(s: ServerId, slot: usize, i: usize) -> WidgetId {
    ids::room_win(s, slot) + ids::CHAT_BTN + i as WidgetId
}

/// The four commands, from [`ids::CHAT_BUTTONS`] — the SAME array the public
/// room's window uses, so the two chat windows cannot come to offer different
/// commands.
use crate::ids::CHAT_BUTTONS as BUTTONS;
const B_ROOMS: usize = 0;
const B_TOPIC: usize = 1;
const B_INVITE: usize = 2;
const B_LEAVE: usize = 3;

/// What the OPERATING SYSTEM's title bar says. See the module comment, which is
/// where the choice is argued.
pub fn title_for(st: &ServerState, chat_id: u32) -> String {
    text::clip(
        &format!("Chat: {}:{} #{chat_id}", st.host, st.port),
        CLIP_TITLE,
    )
}

/// The status line: the room's name, then how many are in it.
///
/// This is where the NAME lives, since the title cannot carry it. `room_name`
/// has already clipped it; it is clipped again on the way out, because a bound
/// applied in one place is a bound that stops being applied the moment somebody
/// adds a second writer.
pub fn status_line(st: &ServerState, chat_id: u32) -> String {
    let name = text::clip(&st.room_name(chat_id), CLIP_CELL);
    let n = st.chats.get(&chat_id).map(|r| r.members.len()).unwrap_or(0);
    match &st.link {
        LinkState::Down(why) if why.is_empty() => format!("{name} — disconnected"),
        LinkState::Down(why) => format!("{name} — disconnected: {why}"),
        _ => format!("{name} — {n} user{} here", if n == 1 { "" } else { "s" }),
    }
}

/// The topic line, or the invitation to set one.
fn topic_line(st: &ServerState, chat_id: u32) -> String {
    match st.chats.get(&chat_id) {
        Some(r) if !r.topic.is_empty() && !r.topic_by.is_empty() => text::clip(
            &format!("Topic: {} — set by {}", r.topic, r.topic_by),
            CLIP_CELL,
        ),
        Some(r) if !r.topic.is_empty() => text::clip(&format!("Topic: {}", r.topic), CLIP_CELL),
        _ => "No topic".to_string(),
    }
}

// =============================================================================
// Building
// =============================================================================

/// Build the window for one room on one connection.
///
/// `nth` is how many room windows have been opened this run, for the cascade.
/// The caller keeps the id; the window set stays the authority on whether the
/// window is still there — see [`refresh`].
pub fn open(ui: &mut Ui, st: &ServerState, chat_id: u32, slot: usize, nth: usize) -> WidgetId {
    let th = ui.theme().clone();
    let s = st.id;
    let off = STAGGER * (nth % STAGGER_WRAP) as i32;
    let mut win = Window::new(
        ids::room_win(s, slot),
        Rect::new(ORIGIN_X + off, ORIGIN_Y + off, WIN_W, WIN_H),
        title_for(st, chat_id),
    );
    win.min_w = MIN_W;
    win.min_h = MIN_H;
    // The vendor keeps a chat window's own commands on its window menu, and so
    // does `_make_chat_window`'s `win.extra_menu`. This is NOT the public
    // room's menu: `Leave Chat` is live here and greyed there, which is the one
    // thing the two menus disagree about.
    win.extra_menu = menu::chat_window_menu(false);

    let log_w = WIN_W - 2 * GAP - MEMBERS_W - GAP;
    let log_h = WIN_H - BOTTOM_RESERVE - BASE_ENTRY_H - GAP - LOG_Y;
    let log = ListView::new(
        log_id(s, slot),
        Rect::new(LOG_X, LOG_Y, log_w, log_h),
        vec![Column::new("", log_col_w(log_w))],
        &th,
    )
    .headers(false);

    // The ROOM's membership (203/205/206), which is the difference between this
    // window and the server's — see the module comment.
    let members = ListView::new(
        members_id(s, slot),
        Rect::new(LOG_X + log_w + GAP, LOG_Y, MEMBERS_W, log_h),
        vec![Column::new("Users", MEMBERS_W - 18)],
        &th,
    );

    let entry = TextArea::new(
        entry_id(s, slot),
        Rect::new(GAP, LOG_Y + log_h + GAP, log_w, th.row_h + 6),
    )
    .submit_on_enter(true)
    .report_growth(true);

    let send = Button::new(
        send_id(s, slot),
        Point::new(LOG_X + log_w + GAP, LOG_Y + log_h + GAP),
        SEND_W,
        "Send",
        &th,
    )
    .default(true);

    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(log));
        // The member list keeps the THEME's row height, which is the one
        // difference from the server's user list: that one is 34 px so a 32x32
        // §6.1 icon draws at 1:1, and `_make_chat_window`'s members list has no
        // icon column at all. The pictures are where the faces are worth their
        // width; a room's membership is a column of names beside a column of
        // speech, and 150 px of it has no room for both.
        c.add(Box::new(members));
        c.add(Box::new(entry));
        c.add(Box::new(send));
        for (i, name) in BUTTONS.iter().enumerate() {
            c.add(Box::new(Button::new(
                btn_id(s, slot, i),
                Point::new(GAP + i as i32 * BTN_STEP, 0),
                BTN_W,
                *name,
                &th,
            )));
        }
        // Both labels are built WITH a colour, per app contract §5: a label
        // built with `None` is one `retheme` has nothing to move and a later
        // message has nothing to recolour.
        // `th.text` and not `accent_hi` — see `serverwin::open`, where the
        // picture that settled it is described: red is a refusal in this
        // client, and `No topic` is not one.
        c.add(Box::new(
            Label::new(topic_id(s, slot), Point::new(GAP, 0), "")
                .color(th.text)
                .font(th.font_small)
                .max_w(WIN_W - 2 * GAP),
        ));
        c.add(Box::new(
            Label::new(status_id(s, slot), Point::new(GAP, 0), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(WIN_W - 2 * GAP),
        ));
    }

    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(entry_id(s, slot)));
    // `fit` before `refresh`, so the two labels and the button row are at their
    // computed y before anything is written into them.
    if let Some(w) = ui.windows_mut().window_mut(id) {
        fit(w, s, slot);
    }
    refresh(ui, st, chat_id, slot);
    id
}

/// How wide the transcript's single column is: the list less the scrollbar and
/// the 4 px the first cell is drawn in.
fn log_col_w(list_w: i32) -> i32 {
    (list_w - kdx_ui::widgets::Scrollbar::W - 8).max(60)
}

/// How wide a chat line may be drawn in this room's log.
///
/// The COLUMN's drawable room and not the list's width — `serverwin::log_width`
/// has the measurement: wrapping to the list's width loses the last character
/// or two of every folded row to the ellipsis `fit_text` adds. Falls back to the
/// design width when the window is shut, so a line that arrives for a closed
/// window is wrapped at the width it will be read at.
pub fn log_width(ui: &Ui, s: ServerId, slot: usize) -> i32 {
    ui.windows()
        .window(ids::room_win(s, slot))
        .and_then(|w| find(&w.content, log_id(s, slot)))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.columns().first().map(|c| c.w - CELL_MARGIN))
        .unwrap_or(log_col_w(WIN_W - 2 * GAP - MEMBERS_W - GAP) - CELL_MARGIN)
        .max(80)
}

// =============================================================================
// State -> widgets
// =============================================================================

/// Copy one room onto its window. A no-op when the window is not there, which
/// is this file's only "is it on screen?" question (app contract §3.3): the
/// shell may call it for any room at any time, including one whose window the
/// person shut a minute ago.
pub fn refresh(ui: &mut Ui, st: &ServerState, chat_id: u32, slot: usize) {
    let s = st.id;
    let live = matches!(st.link, LinkState::Up);
    let joined = st.chats.get(&chat_id).is_some_and(|r| r.joined);
    let title = title_for(st, chat_id);
    let status = status_line(st, chat_id);
    let topic = topic_line(st, chat_id);
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(ids::room_win(s, slot)) else {
        return;
    };
    w.title = title;
    let cap = (w.content_mut().base().rect.w - 2 * GAP).max(40);
    let c = w.content_mut();
    set_log_rows(c, st, chat_id, log_id(s, slot));
    set_member_rows(c, st, chat_id, members_id(s, slot));
    // `text::relabel` and not `Label::set_text`: the cap a label elides at is
    // fixed when the label is built, and this window resizes. See `relabel`,
    // which has the picture that found it.
    text::relabel(c, status_id(s, slot), &status, th.text_dim, th.font_small, cap);
    text::relabel(c, topic_id(s, slot), &topic, th.text, th.font_small, cap);
    // A dead link cannot carry a line, so the two things that would try are
    // turned off. `TextArea` does not honour `Base::enabled` (app contract
    // §8.3), so the refusal is repeated in `send`; this flag is what it reads.
    if let Some(b) = widget_mut::<Button>(c, send_id(s, slot)) {
        b.base_mut().enabled = live;
    }
    if let Some(t) = widget_mut::<TextArea>(c, entry_id(s, slot)) {
        t.base_mut().enabled = live;
    }
    // Topic, Invite and Leave all need a room we are IN — 209 and 211 are
    // answered for members and refused or ignored for anyone else, and a 204
    // out of a room we never joined is nothing at all. Grey and not absent, for
    // the reason `menu::live_if` gives: a row of buttons whose length changes
    // with the state is a row whose buttons move under the pointer.
    for (i, on) in [
        (B_ROOMS, true),
        (B_TOPIC, live && joined),
        (B_INVITE, live && joined),
        (B_LEAVE, live && joined),
    ] {
        if let Some(b) = find_mut(c, btn_id(s, slot, i)) {
            b.base_mut().enabled = on;
        }
    }
}

/// The transcript: the room's already-wrapped, already-styled rows.
///
/// A copy and not a re-render, `serverwin::set_chat_rows`'s decision: wrapping
/// needs a font and a width, and doing it here would re-wrap three hundred
/// lines on every inbound message.
fn set_log_rows(content: &mut Panel, st: &ServerState, chat_id: u32, id: WidgetId) {
    let Some(room) = st.chats.get(&chat_id) else {
        return;
    };
    let rows: Vec<Vec<Cell>> = room
        .rows
        .iter()
        .map(|(t, _)| vec![Cell::from(t.as_str())])
        .collect();
    let styles: Vec<RowStyle> = room.rows.iter().map(|(_, s)| s.clone()).collect();
    let Some(lv) = widget_mut::<ListView>(content, id) else {
        return;
    };
    // Stick to the bottom, but only when we were already there — the deliberate
    // divergence from `refresh_chat`'s unconditional `scroll_to_bottom()`,
    // argued at `serverwin::set_chat_rows`: in a busy room that yanks a reader
    // who has scrolled up, once a second.
    let at_bottom = lv.top() + lv.visible_rows() >= lv.view().len() as i32;
    lv.set_rows(rows, styles);
    if at_bottom {
        lv.scroll_to_bottom();
    }
}

/// Who is in the room, by name. `refresh_chat_members`, ported including the
/// count in the column heading.
fn set_member_rows(content: &mut Panel, st: &ServerState, chat_id: u32, id: WidgetId) {
    let members = st
        .chats
        .get(&chat_id)
        .map(|r| r.members.clone())
        .unwrap_or_default();
    let rows: Vec<Vec<Cell>> = members
        .iter()
        // CLIPPED: a nickname is a `u16be` string (§6.1) — 65,535 bytes — and
        // `ListView::fit_text` measures a whole cell before it bisects, on
        // every paint. `pm.rs` has the measurement: one such peer took a frame
        // from 8 ms to 58 ms.
        .map(|u| vec![Cell::from(text::clip(&st.user_name(*u), CLIP_CELL))])
        .collect();
    let n = rows.len();
    if let Some(lv) = widget_mut::<ListView>(content, id) {
        if let Some(col) = lv.columns_mut().first_mut() {
            col.title = format!("Users ({n})");
        }
        lv.set_rows(rows, vec![RowStyle::default(); n]);
    }
}

/// Put one line on this window's own status label.
///
/// Overwritten by the next [`refresh`], deliberately: the label belongs to the
/// room, and anything worth keeping belongs in the transcript.
pub fn set_status(ui: &mut Ui, s: ServerId, slot: usize, line: &str) {
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(ids::room_win(s, slot)) else {
        return;
    };
    let cap = (w.content_mut().base().rect.w - 2 * GAP).max(40);
    text::relabel(
        w.content_mut(),
        status_id(s, slot),
        line,
        th.text_dim,
        th.font_small,
        cap,
    );
}

// =============================================================================
// Geometry
// =============================================================================

/// Answer a `WindowResized`: fix what [`Window::reflow`] cannot know — the
/// member list's height, the entry's growth, and the three rows below them.
pub fn relayout(ui: &mut Ui, win: WidgetId) {
    let Some(s) = ids::server_of(win) else {
        return;
    };
    let Some(slot) = ids::room_slot_of(win) else {
        return;
    };
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    fit(w, s, slot);
    recap(w, s, slot, &th);
}

/// Re-elide the two labels for the width the window has now.
///
/// Called from [`relayout`] and not only from [`refresh`], and the picture is
/// why: `captures/rust17/gui-room-narrow.png` was first taken with a window
/// dragged to its minimum and no event afterwards, and both lines were still
/// eliding at the DESIGN width — so both were drawn about 50 px outside the
/// frame, over the window behind. A cap that is only corrected by the next
/// inbound message is a cap that is wrong for as long as nobody says anything.
fn recap(w: &mut Window, s: ServerId, slot: usize, th: &kdx_ui::theme::Theme) {
    let cap = (w.content_mut().base().rect.w - 2 * GAP).max(40);
    for (id, color) in [
        (topic_id(s, slot), th.text),
        (status_id(s, slot), th.text_dim),
    ] {
        let now = widget_mut::<Label>(w.content_mut(), id)
            .map(|l| l.text().to_string())
            .unwrap_or_default();
        text::relabel(w.content_mut(), id, &now, color, th.font_small, cap);
    }
}

/// The entry grew or shrank: `EventKind::Grew(n)`.
///
/// It grows UPWARD into the log, which `_make_chat_window` does not do — in the
/// Python the entry grows down over the row of buttons beneath it, and in ours
/// it would grow over the buttons, the topic and the status line and then past
/// the bottom of the window, where the content clip cuts the line you are
/// typing in half.
pub fn on_grew(ui: &mut Ui, s: ServerId, slot: usize, rows: usize) {
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(ids::room_win(s, slot)) else {
        return;
    };
    let h = th.row_h * rows.clamp(1, MAX_ENTRY_ROWS) as i32 + 6;
    if let Some(t) = widget_mut::<TextArea>(w.content_mut(), entry_id(s, slot)) {
        t.base_mut().rect.h = h;
    }
    fit(w, s, slot);
}

/// Place everything from the content panel's own size.
///
/// Idempotent: run it twice on an unchanged window and nothing moves. That is
/// the property `serverwin::fit` documents and the reason both files measure
/// from `content.h - BOTTOM_RESERVE` rather than from a widget's last position.
fn fit(w: &mut Window, s: ServerId, slot: usize) {
    let (content_w, content_h) = {
        let r = w.content_mut().base().rect;
        (r.w, r.h)
    };
    let c = w.content_mut();
    let entry_h = find(&*c, entry_id(s, slot))
        .map(|t| t.base().rect.h)
        .unwrap_or(BASE_ENTRY_H);
    let entry_y = (content_h - BOTTOM_RESERVE - entry_h).max(LOG_Y + MIN_LOG_H + GAP);
    let log_h = (entry_y - GAP - LOG_Y).max(MIN_LOG_H);
    let log_w = (content_w - 2 * GAP - MEMBERS_W - GAP).max(80);
    let buttons_y = entry_y + entry_h + GAP;
    let topic_y = buttons_y + BTN_H + 4;
    let status_y = topic_y + 16;

    if let Some(lv) = widget_mut::<ListView>(c, log_id(s, slot)) {
        let r = &mut lv.base_mut().rect;
        r.w = log_w;
        r.h = log_h;
        if let Some(col) = lv.columns_mut().first_mut() {
            col.w = log_col_w(log_w);
        }
        // The scrollbar is a child at a fixed offset inside the list's own
        // rect, so it does not follow a size written straight into it.
        lv.on_stretch(0, 0);
        lv.scroll_to_bottom();
    }
    if let Some(lv) = widget_mut::<ListView>(c, members_id(s, slot)) {
        let r = &mut lv.base_mut().rect;
        r.x = LOG_X + log_w + GAP;
        r.y = LOG_Y;
        r.h = log_h;
        lv.on_stretch(0, 0);
        let max = (lv.view().len() as i32 - lv.visible_rows()).max(0);
        if lv.top() > max {
            lv.scroll_to_bottom();
        }
    }
    if let Some(t) = widget_mut::<TextArea>(c, entry_id(s, slot)) {
        let r = &mut t.base_mut().rect;
        r.x = GAP;
        r.y = entry_y;
        r.w = log_w;
    }
    if let Some(b) = find_mut(c, send_id(s, slot)) {
        let r = b.base().rect;
        b.base_mut().rect = Rect::new(LOG_X + log_w + GAP, entry_y, SEND_W.min(r.w.max(SEND_W)), r.h);
    }
    for i in 0..BUTTONS.len() {
        if let Some(b) = find_mut(c, btn_id(s, slot, i)) {
            let h = b.base().rect.h;
            b.base_mut().rect = Rect::new(GAP + i as i32 * BTN_STEP, buttons_y, BTN_W, h);
        }
    }
    for (id, y) in [
        (topic_id(s, slot), topic_y),
        (status_id(s, slot), status_y),
    ] {
        if let Some(l) = widget_mut::<Label>(c, id) {
            let r = &mut l.base_mut().rect;
            r.y = y;
            r.w = (content_w - 2 * GAP).max(40);
        }
    }
}

// =============================================================================
// Events
// =============================================================================

/// What [`on_event`] wants the shell to do. Everything else it did itself.
///
/// Every variant carries the CHAT ID, never the slot: a slot is an id-space
/// detail and the thing every one of these commands is about is a room.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Say this on the window's own status line.
    Status(String),
    /// Send 207 into this room. The text has already been taken out of the
    /// entry. **No local echo** — the line appears when the 208 comes back.
    Send { chat_id: u32, body: String },
    /// Open (or raise) the room list.
    Rooms,
    /// Open the topic box on this room.
    Topic(u32),
    /// Open the invite box on this room.
    Invite(u32),
    /// 204, and close this window.
    Leave(u32),
    /// A second-click on the transcript.
    ChatContext {
        at: Point,
        chat_id: u32,
        row: Option<usize>,
        line: Option<String>,
    },
    /// A second-click on the member list. `user` is `None` past the last row.
    MemberContext {
        at: Point,
        row: Option<usize>,
        user: Option<u32>,
    },
}

/// One widget event that belongs to a room window.
///
/// `slot` comes from `ids::room_slot_of` and `chat_id` from
/// `ServerState::room_at`, so a window whose room the shell has forgotten
/// routes nowhere rather than into somebody else's transcript.
pub fn on_event(
    ui: &mut Ui,
    st: &ServerState,
    slot: usize,
    chat_id: u32,
    e: &Event,
) -> Action {
    let s = st.id;
    match (&e.kind, e.id) {
        (EventKind::WindowResized, id) if id == ids::room_win(s, slot) => {
            relayout(ui, id);
            Action::None
        }
        (EventKind::Clicked, id) if id == send_id(s, slot) => send(ui, st, slot, chat_id),
        (EventKind::Submitted, id) if id == entry_id(s, slot) => send(ui, st, slot, chat_id),
        (EventKind::Grew(n), id) if id == entry_id(s, slot) => {
            on_grew(ui, s, slot, *n);
            Action::None
        }
        (EventKind::Clicked, id) if id == btn_id(s, slot, B_ROOMS) => Action::Rooms,
        (EventKind::Clicked, id) if id == btn_id(s, slot, B_TOPIC) => Action::Topic(chat_id),
        (EventKind::Clicked, id) if id == btn_id(s, slot, B_INVITE) => Action::Invite(chat_id),
        (EventKind::Clicked, id) if id == btn_id(s, slot, B_LEAVE) => Action::Leave(chat_id),
        // A double-click on a member writes to them, which is
        // `_chat_member_message`.
        (EventKind::Activated(i), id) if id == members_id(s, slot) => {
            match member_at(st, chat_id, *i) {
                Some(u) => Action::MemberContext {
                    at: Point::new(0, 0),
                    row: Some(*i),
                    user: Some(u),
                },
                None => Action::None,
            }
        }
        (EventKind::ContextRequested { row, at }, id) if id == log_id(s, slot) => {
            Action::ChatContext {
                at: *at,
                chat_id,
                row: *row,
                line: row.and_then(|i| chat_line(st, chat_id, i)),
            }
        }
        (EventKind::ContextRequested { row, at }, id) if id == members_id(s, slot) => {
            Action::MemberContext {
                at: *at,
                row: *row,
                user: row.and_then(|i| member_at(st, chat_id, i)),
            }
        }
        _ => Action::None,
    }
}

/// Take what is typed and hand it up, leaving the entry empty and one line
/// tall. `serverwin::send`, for the room's ids.
fn send(ui: &mut Ui, st: &ServerState, slot: usize, chat_id: u32) -> Action {
    let s = st.id;
    let th = ui.theme().clone();
    let body;
    {
        let Some(w) = ui.windows_mut().window_mut(ids::room_win(s, slot)) else {
            return Action::None;
        };
        let Some(t) = widget_mut::<TextArea>(w.content_mut(), entry_id(s, slot)) else {
            return Action::None;
        };
        // `TextArea` does not test `Base::enabled` anywhere (app contract
        // §8.3), so a link that has gone down leaves a box you can still type
        // into. Refusing here is what keeps the typing out of a socket that is
        // not there.
        if !t.base().enabled {
            return Action::Status("not connected".to_string());
        }
        body = t.text().trim().to_string();
        t.set_text("");
        t.base_mut().rect.h = th.row_h + 6;
        fit(w, s, slot);
    }
    if body.is_empty() {
        return Action::None;
    }
    Action::Send { chat_id, body }
}

/// The text of one row of the transcript, as it is drawn.
fn chat_line(st: &ServerState, chat_id: u32, row: usize) -> Option<String> {
    st.chats
        .get(&chat_id)
        .and_then(|r| r.rows.get(row))
        .map(|(t, _)| t.clone())
}

/// Which user a row of the member list is.
fn member_at(st: &ServerState, chat_id: u32, row: usize) -> Option<u32> {
    st.chats.get(&chat_id)?.members.get(row).copied()
}

// =============================================================================
// Tests
// =============================================================================
//
// The pure half: what the title says, what the status line says, and what the
// topic line says. The window's behaviour is in `tests/rooms.rs`, driven
// through `Client::on_frame`.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::ChatRoom;

    fn state() -> ServerState {
        let mut st = ServerState::new(3, "kdx.example.org", 10600);
        st.link = LinkState::Up;
        st.name = "PreterHuman".into();
        st
    }

    fn room(st: &mut ServerState, cid: u32, name: &str, members: Vec<u32>) {
        st.chats.insert(
            cid,
            ChatRoom {
                name: name.to_string(),
                members,
                joined: true,
                ..ChatRoom::default()
            },
        );
    }

    /// **The title is the address and the chat id, and nothing else.**
    ///
    /// Not the room's name: 220 Set Chat renames a room at any moment, and a
    /// title that moves when somebody else edits a record is a title nothing
    /// can search for. It shares the public room's `Chat: host:port` prefix
    /// exactly, so one search finds every conversation on the board.
    #[test]
    fn the_title_is_the_address_and_the_id_and_never_the_name() {
        let mut st = state();
        room(&mut st, 1_993_642_396, "The Snug", vec![1]);
        assert_eq!(
            title_for(&st, 1_993_642_396),
            "Chat: kdx.example.org:10600 #1993642396"
        );
        // The public room's own title, for comparison — the vendor's, measured.
        assert_eq!(
            crate::serverwin::title_for(&st),
            "Chat: kdx.example.org:10600"
        );
        // A rename moves nothing.
        room(&mut st, 1_993_642_396, "The Other Snug", vec![1]);
        assert_eq!(
            title_for(&st, 1_993_642_396),
            "Chat: kdx.example.org:10600 #1993642396"
        );
    }

    /// A hostile name reaches the title, and the title is clipped.
    ///
    /// A 203's name is bounded by the frame and nothing else, and a `Window`'s
    /// title is the one string the toolkit cannot scroll.
    #[test]
    fn a_hostile_room_name_cannot_reach_a_title_bar_whole() {
        let mut st = state();
        room(&mut st, 7, &"R".repeat(65_535), vec![1]);
        assert!(title_for(&st, 7).chars().count() <= CLIP_TITLE);
        assert!(status_line(&st, 7).chars().count() <= CLIP_CELL + 32);
    }

    /// The name lives on the status line, since the title cannot carry it —
    /// with the count beside it, and the link state when it is down.
    #[test]
    fn the_status_line_carries_the_name_and_the_count() {
        let mut st = state();
        room(&mut st, 7, "The Snug", vec![1, 2]);
        assert_eq!(status_line(&st, 7), "The Snug — 2 users here");
        room(&mut st, 7, "The Snug", vec![1]);
        assert_eq!(status_line(&st, 7), "The Snug — 1 user here");
        st.link = LinkState::Down("reset by peer".into());
        assert_eq!(status_line(&st, 7), "The Snug — disconnected: reset by peer");
    }

    /// A topic, a cleared topic and no topic at all are three different things
    /// and read as three different things.
    ///
    /// An empty topic is not "no topic": a 209 with a zero length clears one on
    /// purpose and the 210 that follows carries an empty string. Both draw the
    /// same words here, which is right — what was cleared is gone — and the
    /// distinction that matters is against a topic that IS set.
    #[test]
    fn the_topic_line_says_who_set_it() {
        let mut st = state();
        room(&mut st, 7, "The Snug", vec![1]);
        assert_eq!(topic_line(&st, 7), "No topic");
        if let Some(r) = st.chats.get_mut(&7) {
            r.topic = "be civil".into();
            r.topic_by = "wren".into();
        }
        assert_eq!(topic_line(&st, 7), "Topic: be civil — set by wren");
        // A server that sent no nickname still gets a topic line.
        if let Some(r) = st.chats.get_mut(&7) {
            r.topic_by = String::new();
        }
        assert_eq!(topic_line(&st, 7), "Topic: be civil");
        // And a hostile topic is clipped before anything measures it.
        if let Some(r) = st.chats.get_mut(&7) {
            r.topic = "t".repeat(65_535);
        }
        assert!(topic_line(&st, 7).chars().count() <= CLIP_CELL + 1);
    }

    /// A room with no window still answers a width, so a line that arrives for
    /// a shut window is wrapped at the width it will be read at.
    #[test]
    fn a_shut_window_still_answers_a_width() {
        let ui = Ui::new(1024, 768);
        let w = log_width(&ui, 3, 0);
        assert!(w > 80, "{w}");
        assert!(w < WIN_W, "{w}");
    }
}
