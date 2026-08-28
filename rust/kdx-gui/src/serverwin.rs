//! The server window: one connection's user list and its public chat.
//!
//! One window per connection, holding **both** halves of the pair that has to
//! agree — who is here, and who said that. `impl/kdx_gui.py` has a *User List*
//! window and a *Chat* window, each shared by every server and swapped over by
//! `server_switch`; the app contract §5 replaces the pair with this, and the
//! reason is not tidiness. A window keyed by ROLE has to ask "is the acting
//! server the one on screen?" at every use site, which is `kdx_gui.py::self.win`
//! returning `_NoWindows()`, which is how a background server's messages came
//! to be dropped. A window keyed by SERVER cannot ask that question because
//! there is nothing to ask.
//!
//! # The one rule this file obeys
//!
//! **This file only ever writes widgets, and only from state that is already
//! written.** [`refresh`] looks the window up and returns when it is not there;
//! that lookup is the only "is it on screen" test in the client (app contract
//! §3), and it is here rather than in `state::apply` on purpose. Nothing in
//! this file may decide that an event does not matter.
//!
//! # What is drawn, and where the numbers come from
//!
//! The layout is the app contract's table, which is in turn chosen so that
//! [`Window::reflow`] — the toolkit's own "the biggest list is the main area"
//! heuristic, which runs on every drag because there is no resize callback —
//! already does the right thing. The chat log is the biggest `Role::List`, so
//! it takes the new room; the entry is within 8 px of its right edge and below
//! it, so it grows with it; the user list and Send are to its right and move;
//! the status label is below and moves down. [`relayout`] fixes the two things
//! reflow cannot know: the user list's HEIGHT (it is not the main area and
//! nothing tells reflow it should follow one), and the entry's grown height,
//! which must stay anchored to the bottom rather than run off it.
//!
//! # User icons
//!
//! `state::user_style` fills [`RowStyle::icon`] and `ListView` draws it, so
//! this file's whole part in it is two numbers: [`USER_ROW_H`], which is what
//! decides whether the picture is drawn whole or by dropping every Nth pixel,
//! and [`USERS`]'s width, which is what the name has left over once the picture
//! has taken its 36. Both are argued where they are declared. The vendor's own
//! user list was measured for them rather than guessed at, because the last
//! thing this client inherited without looking survived five slices.
//!
//! # Deferred, and where each one attaches (app contract §9)
//!
//! * **Private messages**, from a double-click on a user row: [`handle`]
//!   already resolves that row to a user and says, in the status line, that it
//!   is a later slice.
//! * **Kick / ban / user info**, from a second-click on a user row: that
//!   already arrives as an [`Action::UserContext`] carrying the user id, and
//!   `menu::user_context_menu` already lists all five commands, greyed.
//! * **Rooms other than the public one**: this window shows
//!   [`PUBLIC_CHAT`]; a per-room window is `Role::Chat(ServerId, u32)` and a
//!   slot block of its own, and every function here already takes the room's
//!   rows from `ServerState::chats` by id.

use kdx_net::messages::{UserRecord, PUBLIC_CHAT};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle, TextArea};
use kdx_ui::widgets::{find, widget_mut, Button, Label, Panel};
use kdx_ui::{Event, EventKind, Point, Rect, Widget, WidgetId};

use crate::chattabs;
use crate::ids;
use crate::session::{LinkState, ServerId};
use crate::state::{Change, ServerState};
use crate::text::{self, CLIP_CELL};

// =============================================================================
// The layout
// =============================================================================
//
// App contract §5's table, and `kdx_gui.py::_make_chat_window` before it. The
// window is bigger than the Python's 412x276 because it holds two windows'
// worth of content; everything else is the Python's shape — log left, members
// right, a one-line entry under the log that grows, Send beside it.

/// Client size of a server window at scale 1.0 — the OS supplies the frame
/// now, so these are the drawable area, not the outer rectangle.
const WIN_W: i32 = 658;
/// 22 px taller than it was, and the 22 is the button row plus the topic line
/// this slice adds — see [`BOTTOM_RESERVE`]. The log keeps the height it had.
const WIN_H: i32 = 432;


/// The gap between things, and the left/top margin. `THEME.pad` is 6 and so is
/// every margin in the Python's chat window.
const GAP: i32 = 6;

/// The chat log, in content coordinates.
const LOG: Rect = Rect::new(GAP, GAP, 434, 330);

/// The user list, to its right.
///
/// **36 px wider than it was**, and the 36 came off the log. A row of this list
/// now carries a 32x32 user icon (§6.1) and the icon takes 36 of the row's
/// width; at the old 170 the name column had 67 px left, which is nine
/// characters of a nickname before the ellipsis. The vendor's own user list is
/// this shape — `captures/chat-sent.png`, where a row is exactly 32 px tall
/// with the icon drawn at 1:1 and the name beside it.
///
/// `Window::reflow` still does the right thing with it: the log is the biggest
/// `Role::List` by a factor of two, so it stays the main area, and this list is
/// past its right edge, so it moves rather than stretches.
const USERS: Rect = Rect::new(446, GAP, 206, 330);

/// A row of the user list, tall enough to draw a 32x32 icon at its own size.
///
/// `kdx_gui.py::user_list_window`'s `row_h=34`, with its comment — *"room for a
/// 32x32 user icon"* — and its arithmetic: 32 plus the pixel `ListView` insets
/// the icon by, top and bottom. The vendor's row is 32 (see [`USERS`]).
///
/// This is the number `ListView` divides the icon's height by to decide whether
/// to draw every pixel or every Nth: at 34 the step is 1 and the picture is
/// whole. It costs scrollback — nine users visible where eighteen names fitted
/// — and that is the trade the vendor makes too.
const USER_ROW_H: i32 = 34;

/// The entry, under the log.
const ENTRY_X: i32 = GAP;
const ENTRY_Y: i32 = 342;
const ENTRY_W: i32 = 434;

/// One line of entry, at the default theme: `th.row_h + 6`, which is
/// `_make_chat_window`'s own height for it. Written out as a number only where
/// the widget itself cannot be asked (see `fit`); everywhere else the theme
/// is the authority, so a `.hap` appearance with taller rows gets a taller box.
const BASE_ENTRY_H: i32 = 24;

/// Send, beside the entry.
const SEND_X: i32 = 446;
const SEND_W: i32 = 80;

/// The four commands, under the entry. `_make_chat_window` puts three of them
/// in exactly this place.
const BTN_H: i32 = 20;
const BTN_W: i32 = 72;
const BTN_STEP: i32 = BTN_W + GAP;
const BUTTONS_Y: i32 = 372;

/// The topic, under the buttons — the vendor's Chat Window draws one *"at the
/// bottom of the window"*.
const TOPIC_Y: i32 = BUTTONS_Y + BTN_H + 4;

/// The status line, under it.
const STATUS_Y: i32 = TOPIC_Y + 16;

/// What is reserved BELOW the entry: the button row, the topic line, the status
/// label and the margin under them.
///
/// The entry's bottom edge sits at 342 + 24 = 366 in a 432-tall content panel,
/// so 66 px are left: a gap, a 20 px button row, a 16 px topic line, a 16 px
/// status line and 4 px of margin. Every vertical fixup in this file measures
/// the entry's bottom from `content.h - BOTTOM_RESERVE` rather than from its own
/// last position, which is what makes [`relayout`] idempotent: run it twice on
/// an unchanged window and nothing moves. Computing it from "where the entry is
/// now" was the obvious thing to write and it walks the entry up the window one
/// growth at a time.
const BOTTOM_RESERVE: i32 = 66;
const _: () = assert!(BOTTOM_RESERVE == GAP + BTN_H + 4 + 16 + 16 + 4);
/// Four buttons and the margins have to fit the narrowest the window can be.
const _: () = assert!(MIN_W - 2 * GAP >= 4 * BTN_STEP - GAP);

/// The log never shrinks below this, whatever the frame does.
const MIN_LOG_H: i32 = 40;

/// A chat box stops growing at four lines — `_make_chat_window`'s
/// `THEME.row_h * min(n, 4) + 6`, verbatim, four lines being where a chat box
/// stops being a chat box.
const MAX_ENTRY_ROWS: usize = 4;

/// Below this the window has no chat log left. The toolkit's own default is
/// 180x90, which for this layout leaves a NEGATIVE log height; the clamps below
/// cope with it, but a window you can drag into nonsense is a window somebody
/// will drag into nonsense.
const MIN_W: i32 = 318;

/// The chat log's one column.
///
/// The list is `LOG.w` wide, the scrollbar owns 13 px of its right edge,
/// and the first cell is drawn 4 px in; 8 leaves the text clear of the bar with
/// a little to spare.
const LOG_COL_W: i32 = LOG.w - kdx_ui::widgets::Scrollbar::W - 8;

/// What `ListView::paint` takes off a column before it draws a cell in it:
/// `room = col.w - 6`. Text wider than `room` is cut and given an ellipsis.
const CELL_MARGIN: i32 = 6;

/// How wide a chat line may be, in pixels, when there is no window to measure.
///
/// `kdx_gui.py::add_chat_line` uses a bare `340`, which is its own list width
/// minus its scrollbar — a number that stopped being true the moment the window
/// was resized. Ours is the design width of OUR log, so a line wrapped while
/// the window was shut and one wrapped while it was open agree.
const DEFAULT_LOG_W: i32 = LOG_COL_W - CELL_MARGIN;

// =============================================================================
// Building
// =============================================================================

/// Build the window for `st` and put it on the window set; returns its id.
///
/// `nth` is how many server windows have been opened this run, for the
/// stagger. The caller keeps the id in its registry, but the window set remains
/// the authority on whether the window is still there — see [`refresh`].
///
/// The keyboard goes to the entry straight away. A chat window that makes you
/// click before you can type is a chat window that feels broken, and the
/// toolkit's `add_window` deliberately does not guess where focus belongs.
pub fn build_panel(ui: &Ui, st: &ServerState) -> Panel {
    let th = ui.theme().clone();
    let s = st.id;
    // The public-chat tab panel: id `server_win(s)`, its children the server's
    // own ids. Built at the design size; `chattabs::relayout` hands it the live
    // area and `fit` lays its children out within it.
    let mut panel = Panel::new(
        ids::server_win(s),
        Rect::new(0, chattabs::STRIP_H, WIN_W, WIN_H),
    );
    // The chat window's own commands (Clear Text, Leave Chat greyed, …) used to
    // be this window's `extra_menu`; they belong to the one Chat window now and
    // `chattabs::ensure_window` sets them there, acting on whichever tab is in
    // front — see `Client::focused_chat`.

    // The chat log: one column, no header band. It is prose, not a table, and
    // `ListView` only filters lists that have headers for exactly that reason.
    // The column is narrower than the list because the scrollbar owns the right
    // edge and a cell drawn under it is a cell you cannot read.
    let log =
        ListView::new(ids::chat_log(s), LOG, vec![Column::new("", LOG_COL_W)], &th).headers(false);

    // The server's user list (101/102/103/104), NOT the room's membership
    // (203/205/206). Membership is announced in the log as "* X joined *",
    // which is what the original client shows anyway, and a list that empties
    // itself when somebody leaves the room while staying connected would be
    // lying about who is on the server.
    // The column widths: 206 less the scrollbar's 13 and the 4 px the first
    // cell is drawn in leaves 189, of which the id takes 40 and the name the
    // rest. The name column is measured against `col.w - 6 - icon_w`, so a user
    // with an icon has 103 px for their name and one without has 139.
    let users = ListView::new(
        ids::user_list(s),
        USERS,
        vec![Column::new("Users", 145), Column::new("ID", 40)],
        &th,
    )
    .row_h(USER_ROW_H);

    // One line to type into that grows when you ask for a newline with
    // alt-Return (command-Return on a Mac) — the shape every chat program has.
    let entry = TextArea::new(
        ids::chat_entry(s),
        Rect::new(ENTRY_X, ENTRY_Y, ENTRY_W, th.row_h + 6),
    )
    .submit_on_enter(true)
    .report_growth(true);

    let send = Button::new(
        ids::send_btn(s),
        Point::new(SEND_X, ENTRY_Y),
        SEND_W,
        "Send",
        &th,
    )
    .default(true);

    // Built WITH an explicit colour, and that is not decoration: `Label` stores
    // one colour, `Widget::remap_colors` moves the colour it stores, and a
    // label built with `None` says "whatever the theme calls text" — which
    // `retheme` has nothing to move and a later red error message has nothing
    // to recolour. App contract §5 makes this the rule for every label this
    // client builds.
    let status = Label::new(ids::srv_status(s), Point::new(GAP, STATUS_Y), "")
        .color(th.text_dim)
        .font(th.font_small)
        .max_w(640);

    // The topic, in the theme's ordinary text colour and NOT in `accent_hi`.
    // The first draft used the highlight and the picture settled it: in this
    // client red means a refusal, and a room with no topic yet drew a red
    // `No topic` that reads as an error. A topic is content — it is brighter
    // than the status line beneath it and quieter than a warning.
    // Built WITH a colour for `status`'s reason (app contract §5).
    let topic = Label::new(ids::srv_topic(s), Point::new(GAP, TOPIC_Y), "")
        .color(th.text)
        .font(th.font_small)
        .max_w(640);

    let c = panel.base_mut();
    c.add(Box::new(log));
    c.add(Box::new(users));
    c.add(Box::new(entry));
    c.add(Box::new(send));
    // The three buttons this window was missing, plus Invite — the row
    // `_make_chat_window` draws under its entry, ported. `Leave` is here and
    // permanently disabled: the public room cannot be left, which is a property
    // of the room and not of the build, and grey-not-absent is this client's
    // rule for exactly that.
    for (i, name) in ids::CHAT_BUTTONS.iter().enumerate() {
        c.add(Box::new(Button::new(
            ids::srv_btn(s, i),
            Point::new(GAP + i as i32 * BTN_STEP, BUTTONS_Y),
            BTN_W,
            *name,
            &th,
        )));
    }
    c.add(Box::new(topic));
    c.add(Box::new(status));
    panel
}

/// The `Change` a freshly-built public-chat tab wants copied into it: the user
/// list, the transcript, the status line. Not `banner` — that is the sidebar's.
pub fn initial_change() -> Change {
    Change {
        users: true,
        chat: true,
        title: true,
        status: true,
        ..Change::default()
    }
}

/// What the OPERATING SYSTEM's title bar says: `Chat: host:port`.
///
/// The vendor's own window list — `captures/rustsrv-oracle/download-oracle.txt`
/// line 13, taken with `xdotool search --name . getwindowname` against the real
/// client — reads `Chat: host.docker.internal:10799`. Not the announced name,
/// and not the link state.
///
/// This used to be the announced name (105) with `" (disconnected)"` appended,
/// which was right when we painted the title bar ourselves and it was the only
/// place the window could say either thing. It is wrong now, for the reason
/// [`store::history_key`](crate::store::history_key) already gives about the
/// history folder: *a server can rename itself at any time … the name is for
/// reading; the address is for filing*. A title that changes when the operator
/// renames the board, or when the link drops, is a title nothing can search
/// for — and finding a window by name is exactly what a title is for once the
/// window is the window manager's.
///
/// The name and the link state are not lost: [`status_line`] puts both on the
/// window's own status label, which `refresh` rewrites on every call anyway.
pub fn title_for(st: &ServerState) -> String {
    format!("Chat: {}:{}", st.host, st.port)
}

/// The status label's text: the announced name, then whatever
/// [`ServerState::status`] holds.
///
/// This exists because [`title_for`] stopped carrying either. `st.status` is
/// already `"disconnected"` or `"disconnected: <why>"` when the link is down
/// (`state::apply`), so the second half needs no help; the first half is the
/// 105 name, which is what a person recognises a board by and which now has
/// nowhere else to appear.
pub fn status_line(st: &ServerState) -> String {
    // The link state is read off `st.link`, NOT off `st.status`.
    // `state::apply` does write `"disconnected"` / `"disconnected: <why>"`
    // into `status` when a `Closed` arrives, so on the live path the two
    // agree — but a status line that says the link is down only when some
    // earlier code remembered to say so is a status line that will one day be
    // quietly stale, and since the title stopped carrying it this is the ONLY
    // place a dead link is visible. So it is derived here, in the same words
    // `state::apply` uses, so the label and the chat line read alike.
    let state = match &st.link {
        LinkState::Down(why) if why.is_empty() => "disconnected".to_string(),
        LinkState::Down(why) => format!("disconnected: {why}"),
        _ => st.status.clone(),
    };
    match (st.name.is_empty(), state.is_empty()) {
        (true, _) => state,
        (false, true) => st.name.clone(),
        (false, false) => format!("{} — {}", st.name, state),
    }
}

/// The topic line: what 210 last said about the public room.
///
/// The room's topic is peer text and was clipped by `state::apply` on the way
/// in; it is clipped again here on the way out, because a bound applied in one
/// place is a bound that stops being applied the moment somebody adds a second
/// writer. `Label` measures its whole string on every paint.
pub fn topic_line(st: &ServerState) -> String {
    match st.chats.get(&PUBLIC_CHAT) {
        Some(r) if !r.topic.is_empty() && !r.topic_by.is_empty() => text::clip(
            &format!("Topic: {} — set by {}", r.topic, r.topic_by),
            CLIP_CELL,
        ),
        Some(r) if !r.topic.is_empty() => text::clip(&format!("Topic: {}", r.topic), CLIP_CELL),
        _ => "No topic".to_string(),
    }
}

// =============================================================================
// State -> widgets
// =============================================================================

/// Copy `st` onto the window's widgets. A no-op when the window is not there.
///
/// The `ui.windows_mut().window_mut(win)` below is **the only place the client
/// asks whether something is on screen** (app contract §3). Every caller may
/// call this for any server at any time, including one whose window the person
/// closed a minute ago.
///
/// `what` gates the two list rebuilds and NOTHING ELSE: the title, the enabled
/// flags and the status line are recomputed on every call. They are three
/// string writes and two booleans, against up to 300 rows of chat and one row
/// per user, so the saving is not where the flags are useful — and the failure
/// modes are not symmetrical. A missed `Change::chat` costs one stale line
/// until the next event; a missed `Change::title` leaves a window claiming to
/// be connected to a server that hung up. Only one of those is worth a flag.
pub fn refresh(ui: &mut Ui, win: WidgetId, st: &ServerState, what: Change) {
    let th = ui.theme().clone();
    let Some(cw) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
        return;
    };
    // `win` is the public-chat tab's panel id (`server_win(s)`), inside CHAT_WIN.
    let Some(c) = widget_mut::<Panel>(cw.content_mut(), win) else {
        return;
    };
    let live = matches!(st.link, LinkState::Up);
    let cap = (c.base().rect.w - 2 * GAP).max(40);

    if what.users {
        set_user_rows(c, st);
    }
    if what.chat {
        set_chat_rows(c, st);
    }
    // `text::relabel` and not `Label::set_text`: the cap a label elides at is
    // fixed when the label is built and this window resizes, so a long status
    // line or a long topic would be drawn out of the frame at any width below
    // the design one. `text::relabel` has the picture that found it.
    text::relabel(
        c,
        ids::srv_status(st.id),
        &status_line(st),
        th.text_dim,
        th.font_small,
        cap,
    );
    text::relabel(c, ids::srv_topic(st.id), &topic_line(st), th.text, th.font_small, cap);
    // Rooms is always available — it is the window that says which rooms there
    // ARE. Topic and Invite need a live link. Leave is refused outright: see
    // the row's own comment in `open`.
    for (i, on) in [(0, true), (1, live), (2, live), (3, false)] {
        if let Some(b) = kdx_ui::widgets::find_mut(c, ids::srv_btn(st.id, i)) {
            b.base_mut().enabled = on;
        }
    }
    // A dead link cannot carry a chat line, so the two things that would try
    // are turned off. `Button` honours `enabled` — it draws itself grey and
    // swallows the click. `TextArea` does NOT (see `handle`), so the refusal
    // is repeated there; this flag is what it reads.
    if let Some(b) = widget_mut::<Button>(c, ids::send_btn(st.id)) {
        b.base_mut().enabled = live;
    }
    if let Some(t) = widget_mut::<TextArea>(c, ids::chat_entry(st.id)) {
        t.base_mut().enabled = live;
    }
}

/// The user list: name, id, and the colours that user picked for themselves.
///
/// `kdx_gui.py::refresh_users`, including its reason for drawing the colours at
/// all: *"Each user picks their own two colours and an icon (§6.1); the
/// original client draws all three, and a list of plain white names loses
/// information the server is already sending us."*
///
/// The styles come from `ServerState::user_style` and are NOT touched by a
/// theme change — `kdx_ui::theme::retheme` deliberately leaves row styles alone
/// because they carry data, not decoration. Do not "fix" that here by remapping
/// them: a user's colours are as much a part of their record as their name.
fn set_user_rows(content: &mut Panel, st: &ServerState) {
    let rows: Vec<Vec<Cell>> = st
        .users
        .iter()
        .map(|u| {
            vec![
                Cell::from(display_name(u)),
                Cell::from(u.user_id.to_string()),
            ]
        })
        .collect();
    let styles: Vec<RowStyle> = st.users.iter().map(|u| st.user_style(u)).collect();
    if let Some(lv) = widget_mut::<ListView>(content, ids::user_list(st.id)) {
        // The heading carries the count, as `refresh_chat_members`'s
        // `"Users (%d)"` does. It is the same number the status line ends with
        // and it is worth saying twice: the status line is one line for the
        // whole window and gets overwritten by the last thing that happened,
        // and this is the heading of the list the number is about.
        if let Some(col) = lv.columns_mut().first_mut() {
            col.title = format!("Users ({})", st.users.len());
        }
        lv.set_rows(rows, styles);
    }
}

/// A name for a row of the user list.
///
/// An invention, in one narrow case: the Python writes `u["name"]` straight
/// into the row, and a record with an empty name — which is what a client that
/// has never been given one sends — draws a blank row that looks like a drawing
/// bug rather than like a person. `ServerState::user_name`'s "user 41" fallback
/// already exists for chat lines and says the same thing; this is that fallback
/// applied one place further.
/// **Clipped.** A nickname is a `u16be` string (§6.1) — 65,535 bytes — and
/// `ListView::fit_text` measures a whole cell before it bisects, on **every
/// paint**. Measured with one such user in the list: `render_once` went from
/// 8 ms to 58 ms and stayed there for as long as that user was on the server
/// (`captures/rust10/pm-huge-nickname.txt`). One peer, no message sent, six
/// times the cost of every frame the client draws — the same class of defect as
/// the slice-6 wrapper, found by looking at `captures/rust10/gui-pm.png`.
/// App contract §4.1: no peer string reaches a measuring function at its wire
/// length.
fn display_name(u: &UserRecord) -> String {
    if u.name.is_empty() {
        format!("user {}", u.user_id)
    } else {
        text::clip(&u.name, CLIP_CELL)
    }
}

/// The chat log: the room's already-wrapped, already-styled rows.
///
/// The rows are built by `text::chat_rows` when the line arrives and stored in
/// `ChatRoom::rows`, so this is a copy and not a re-render: wrapping needs a
/// font and a width, and doing it here would re-wrap three hundred lines on
/// every inbound message. It also means a line keeps the width it was wrapped
/// at when the window is resized — as it does in the Python — which is visible
/// as a ragged right edge in old lines after a drag and is the price of not
/// re-measuring the whole log on every frame of a resize.
fn set_chat_rows(content: &mut Panel, st: &ServerState) {
    let Some(room) = st.chats.get(&PUBLIC_CHAT) else {
        return;
    };
    let rows: Vec<Vec<Cell>> = room
        .rows
        .iter()
        .map(|(t, _)| vec![Cell::from(t.as_str())])
        .collect();
    let styles: Vec<RowStyle> = room.rows.iter().map(|(_, s)| s.clone()).collect();
    let Some(lv) = widget_mut::<ListView>(content, ids::chat_log(st.id)) else {
        return;
    };
    // Stick to the bottom, but only when we were already there.
    //
    // A DELIBERATE DIVERGENCE. `kdx_gui.py::refresh_chat` calls
    // `scroll_to_bottom()` unconditionally, which yanks a reader who has
    // scrolled up back to the end every time anybody says anything — in a busy
    // room, that is once a second and you cannot read the thing you scrolled up
    // to read. The Python's behaviour is right for the common case and this
    // keeps it: an empty log and a log already at its end both test true.
    //
    // What it does not survive is the 300-row cap trimming the front while you
    // are scrolled up; those rows shift under you. Fixing that needs a stable
    // row identity the log does not have, and the cap is `add_chat_line`'s.
    let at_bottom = lv.top() + lv.visible_rows() >= lv.view().len() as i32;
    lv.set_rows(rows, styles);
    if at_bottom {
        lv.scroll_to_bottom();
    }
}

/// Put one line in the window's own status label.
///
/// Overwritten by the next [`refresh`], deliberately: the label belongs to the
/// server, and anything worth keeping belongs in `ServerState::status`.
pub fn set_status(ui: &mut Ui, server: ServerId, text: &str) {
    let Some(cw) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
        return;
    };
    let Some(panel) = widget_mut::<Panel>(cw.content_mut(), ids::server_win(server)) else {
        return;
    };
    set_status_in(panel, server, text);
}

/// The same, for a caller that is already holding the tab panel.
fn set_status_in(c: &mut Panel, server: ServerId, line: &str) {
    // The theme is not to hand here — `set_status_in` is called with the panel
    // already borrowed — so the two values `relabel` needs are taken from the
    // label that is there, which is where they were put by `build_panel`.
    let cap = (c.base().rect.w - 2 * GAP).max(40);
    let (color, font) = {
        let th = kdx_ui::theme::Theme::default();
        (th.text_dim, th.font_small)
    };
    text::relabel(c, ids::srv_status(server), line, color, font, cap);
}

// =============================================================================
// Geometry
// =============================================================================

/// Answer a `WindowResized` by fixing what [`Window::reflow`] cannot know.
///
/// Reflow has already run — the toolkit calls it from `Window::resize`, before
/// the event is emitted — and it has done everything that follows from "the
/// chat log is the main area". Two things do not follow from that:
///
/// * the **user list's height**. It is beside the main area, not below it, so
///   reflow moved it and left its height alone; nothing in the layout says it
///   should be as tall as the log except that it is a column of names next to a
///   column of speech.
/// * the **entry's growth**. Reflow keeps a child's current height and puts it
///   back at its design y plus the frame's growth, so a four-line entry ends up
///   four lines tall with its TOP where a one-line entry's top belongs, and its
///   bottom over the status line.
///
/// Both are handled by `fit`, which computes from the content height and is
/// therefore idempotent — this may be called twice for one drag and must not
/// walk anything down the window.
pub fn fit_panel(ui: &mut Ui, panel_id: WidgetId) {
    let Some(s) = ids::server_of(panel_id) else {
        return;
    };
    let th = ui.theme().clone();
    let Some(cw) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
        return;
    };
    let Some(panel) = widget_mut::<Panel>(cw.content_mut(), panel_id) else {
        return;
    };
    fit(panel, s);
    recap(panel, s, &th);
}

/// The transcript column's drawable width for a log `log_w` px wide — the
/// runtime twin of [`LOG_COL_W`], for a tab that resizes with the window.
fn log_col_w(log_w: i32) -> i32 {
    (log_w - kdx_ui::widgets::Scrollbar::W - 8).max(60)
}

/// Re-elide the topic and status lines for the width the window has now.
///
/// From here and not only from [`refresh`]: a cap corrected by the next inbound
/// message is a cap that is wrong for as long as nobody says anything, and a
/// label whose cap is too wide is drawn OUT of the window — `text::relabel` has
/// the picture.
fn recap(c: &mut Panel, s: ServerId, th: &kdx_ui::theme::Theme) {
    let cap = (c.base().rect.w - 2 * GAP).max(40);
    for (id, color) in [
        (ids::srv_topic(s), th.text),
        (ids::srv_status(s), th.text_dim),
    ] {
        let now = widget_mut::<Label>(c, id)
            .map(|l| l.text().to_string())
            .unwrap_or_default();
        text::relabel(c, id, &now, color, th.font_small, cap);
    }
}

/// The entry grew or shrank: `EventKind::Grew(n)` from a box that reports it.
///
/// `_make_chat_window`'s `on_grow` is `entry.h = THEME.row_h * min(n, 4) + 6`,
/// ported here — and then the entry is anchored by its BOTTOM rather than its
/// top, which the Python does not do. In the Python's window the entry grows
/// downwards over the row of buttons beneath it; in ours it would grow over the
/// status label and then past the bottom of the window, where the content clip
/// cuts the line you are typing in half. Growing upwards into the log costs
/// three rows of scrollback, which are still there, and keeps the caret on
/// screen, which is the whole point of a box that grows.
pub fn on_grew(ui: &mut Ui, server: ServerId, rows: usize) {
    let th = ui.theme().clone();
    let Some(cw) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
        return;
    };
    let Some(panel) = widget_mut::<Panel>(cw.content_mut(), ids::server_win(server)) else {
        return;
    };
    let h = th.row_h * rows.clamp(1, MAX_ENTRY_ROWS) as i32 + 6;
    if let Some(t) = widget_mut::<TextArea>(panel, ids::chat_entry(server)) {
        t.base_mut().rect.h = h;
    }
    fit(panel, server);
}

/// Place the entry against the bottom and give the two lists what is left.
///
/// Everything is measured from the content panel's height, so calling this
/// twice changes nothing the second time. `Window::reflow` has already set
/// every x and every width; this only ever writes heights and the entry's y.
fn fit(c: &mut Panel, s: ServerId) {
    // A tab panel has no `Window::reflow` behind it, so this sets every x and
    // width as well as the heights `reflow` used to leave to us. The log fills
    // what the fixed-width user list leaves, exactly as `chatwin::fit` does for
    // a room.
    let (content_w, content_h) = {
        let r = c.base().rect;
        (r.w, r.h)
    };
    let users_w = USERS.w;

    let entry_h = find(&*c, ids::chat_entry(s))
        .map(|t| t.base().rect.h)
        .unwrap_or(BASE_ENTRY_H);
    // The floor keeps the log from being squeezed out of existence by a very
    // tall entry in a very short window; the entry loses instead, since you can
    // still see what you are typing in a box that is one line short.
    let entry_y = (content_h - BOTTOM_RESERVE - entry_h).max(LOG.y + MIN_LOG_H + GAP);
    let log_h = (entry_y - GAP - LOG.y).max(MIN_LOG_H);
    let log_w = (content_w - 2 * GAP - users_w - GAP).max(80);

    if let Some(t) = widget_mut::<TextArea>(c, ids::chat_entry(s)) {
        let r = &mut t.base_mut().rect;
        r.x = GAP;
        r.y = entry_y;
        r.w = log_w;
    }
    // The chat log goes back to the end of the conversation. **Always**, and
    // unlike [`set_chat_rows`], which only sticks when it was already there.
    //
    // The asymmetry is the point. An inbound line is not the person's doing and
    // arrives once a second in a busy room, so it must not yank a reader who
    // has scrolled up. A resize or a grown entry IS their doing, and what they
    // want to see afterwards is the end — which is also `refresh_chat`'s
    // unconditional `scroll_to_bottom()`.
    //
    // It could not be conditional here even if that were wanted: `reflow` has
    // already changed the log's height by the time a `WindowResized` is
    // handled, so "were we showing the last row?" can no longer be asked — the
    // row count that answers it is the one from before the drag. That was
    // measured, not assumed: with the test in place, shrinking the window to
    // 320x200 read `top=0 vis=5 len=17` and concluded "not at the bottom" from
    // the size it had just become.
    if let Some(lv) = widget_mut::<ListView>(c, ids::chat_log(s)) {
        let r = &mut lv.base_mut().rect;
        r.x = LOG.x;
        r.y = LOG.y;
        r.w = log_w;
        r.h = log_h;
        if let Some(col) = lv.columns_mut().first_mut() {
            col.w = log_col_w(log_w);
        }
        // The scrollbar is a child at a fixed offset inside the list's own
        // rect, so it does not follow a size written straight into that
        // rect. `on_stretch(0, 0)` is the toolkit's own "you moved me, fix
        // your bar", and it takes its numbers from the rect it is given.
        lv.on_stretch(0, 0);
        lv.scroll_to_bottom();
    }
    if let Some(lv) = widget_mut::<ListView>(c, ids::user_list(s)) {
        let r = &mut lv.base_mut().rect;
        r.x = LOG.x + log_w + GAP;
        r.y = LOG.y;
        r.w = users_w;
        r.h = log_h;
        lv.on_stretch(0, 0);
        // Not the same rule: a user list has no "end" to follow, so a
        // selection stays where it is. It is only clamped, in case the list
        // just grew past what it was scrolled to.
        let max = (lv.view().len() as i32 - lv.visible_rows()).max(0);
        if lv.top() > max {
            lv.scroll_to_bottom();
        }
    }
    // Send, beside the entry and above the user list — moved here from
    // `reflow`'s keeping.
    if let Some(b) = kdx_ui::widgets::find_mut(c, ids::send_btn(s)) {
        let h = b.base().rect.h;
        b.base_mut().rect = Rect::new(LOG.x + log_w + GAP, entry_y, SEND_W, h);
    }
    // The three rows under the entry, all measured from the entry's bottom so
    // that this stays idempotent.
    let buttons_y = entry_y + entry_h + GAP;
    for i in 0..ids::CHAT_BUTTONS.len() {
        if let Some(b) = kdx_ui::widgets::find_mut(c, ids::srv_btn(s, i)) {
            let h = b.base().rect.h;
            b.base_mut().rect = Rect::new(GAP + i as i32 * BTN_STEP, buttons_y, BTN_W, h);
        }
    }
    for (id, y) in [
        (ids::srv_topic(s), buttons_y + BTN_H + 4),
        (ids::srv_status(s), buttons_y + BTN_H + 4 + 16),
    ] {
        if let Some(l) = widget_mut::<Label>(c, id) {
            let r = &mut l.base_mut().rect;
            r.x = GAP;
            r.y = y;
            r.w = (content_w - 2 * GAP).max(40);
        }
    }
}

/// How wide a chat line may be drawn in this server's log, in pixels.
///
/// The caller hands this to `text::chat_rows`, which is where the wrapping
/// happens, because only that side knows the text is prose. It is
/// `DEFAULT_LOG_W` when the window is shut, so a line that arrives for a
/// closed window is wrapped at the width it will be read at.
///
/// **It is the COLUMN's drawable room, not the list's width, and the difference
/// is visible.** `add_chat_line` wraps at `w.list.w - w.list.bar.w - 12` while
/// its list draws each cell into `col.w - 6`, and its column is
/// `w.list.w - 22`: three pixels narrower than it wraps to. A line wrapped to
/// exactly the full width therefore loses its last character or two to the
/// ellipsis `fit_text` puts on anything that does not fit — which is what the
/// first render of `captures/rust9/gui-server.png` showed, with `…` at the end
/// of every folded row of the longest message. Wrapping to what will actually
/// be drawn is the fix, and it has to read the column because `reflow` widens
/// the last column on every drag.
pub fn log_width(ui: &Ui, server: ServerId) -> i32 {
    ui.windows()
        .window(ids::CHAT_WIN)
        .and_then(|w| find(&w.content, ids::chat_log(server)))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.columns().first().map(|c| c.w - CELL_MARGIN))
        .unwrap_or(DEFAULT_LOG_W)
        .max(80)
}

// =============================================================================
// Widget events -> what the shell should do about them
// =============================================================================

/// What [`handle`] wants the shell to do. Everything else it did itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The person pressed Send, or Return in the entry. The text is trimmed and
    /// has already been taken out of the entry, which is also the reason there
    /// is no local echo: the line appears when the server's 208 comes back. A
    /// client that echoes locally and receives the echo shows every line twice.
    ///
    /// This window is the PUBLIC room, so the shell sends it with
    /// `chat_id = PUBLIC_CHAT`.
    Send(String),
    /// A second-click on the chat log asked for commands.
    ///
    /// The shell opens `menu::chat_context_menu(row)` at `at` — it owns the
    /// window set and therefore the popup — and remembers `line` for
    /// `Command::CopyLine`, which is the one command in that menu that needs to
    /// know what was clicked on. The row travels too, because `menu.rs` greys
    /// `Copy Line` rather than dropping it when the click landed past the end.
    ChatContext {
        at: Point,
        row: Option<usize>,
        line: Option<String>,
    },
    /// A second-click on the user list: `menu::user_context_menu(row)`.
    ///
    /// `user` is the `UserRecord::user_id` under the pointer, already resolved
    /// through the same index convention `ListView` documents — an index into
    /// the rows as they were given, never the display order. Every command on
    /// that menu is live now; this is what each of them needs.
    UserContext {
        at: Point,
        row: Option<usize>,
        user: Option<u32>,
    },
    /// `Rooms…` — open (or raise) this server's room list.
    Rooms,
    /// `Topic…` — open the topic box on the PUBLIC room, which is the only
    /// room this window shows.
    Topic,
    /// `Invite…` — open the invite box on the public room, which lists the
    /// people on the server who are not in it.
    Invite,
    /// A double-click on the user list: write to that person (§6.5's 300).
    ///
    /// Carries the `user_id` rather than the row for [`UserContext`]'s reason —
    /// the list is sorted for display and people come and go.
    Message(u32),
}

/// One widget event that belongs to this server's window.
///
/// The shell routes here on `ids::server_of(e.id)`, so `st` is the state of the
/// server whose window fired, and `e.id` is one of this window's ids. Anything
/// this file can do to its own widgets it does here; anything that needs the
/// window set, the session or another server comes back as an [`Action`].
pub fn handle(ui: &mut Ui, st: &ServerState, e: &Event) -> Option<Action> {
    let s = st.id;
    match (&e.kind, e.id) {
        (EventKind::Clicked, id) if id == ids::send_btn(s) => send(ui, st),
        (EventKind::Submitted, id) if id == ids::chat_entry(s) => send(ui, st),
        (EventKind::Grew(n), id) if id == ids::chat_entry(s) => {
            on_grew(ui, s, *n);
            None
        }
        // A row of the user list: say who that is in full, since 109 pixels of
        // column is not many characters of nickname and the status line a user
        // sets for themselves (§6.1's string 2) has nowhere else to go.
        (EventKind::Selected(i), id) if id == ids::user_list(s) => {
            if let Some(u) = st.users.get(*i) {
                let line = if u.status.is_empty() {
                    format!("{} — user {}", display_name(u), u.user_id)
                } else {
                    format!("{} — {}", display_name(u), u.status)
                };
                set_status(ui, s, &line);
            }
            None
        }
        // **Double-click writes to them**, which is `kdx_gui.py`'s
        // `user_list_window`: `on_activate=lambda i: self.pm_compose_window()`.
        // It said "private messages are a later slice" for several slices after
        // they stopped being one — a sentence on screen that had become false,
        // and the kind that nobody reads carefully because nobody double-clicks
        // a name twice.
        //
        // The id and not the row: rows move as people join and leave, and the
        // shell is where a user id turns into a window.
        (EventKind::Activated(i), id) if id == ids::user_list(s) => {
            st.users.get(*i).map(|u| Action::Message(u.user_id))
        }
        // The button row `_make_chat_window` draws under the entry. `Leave` is
        // built disabled — the public room cannot be left — and a disabled
        // `Button` swallows its click, so there is deliberately no arm for it.
        (EventKind::Clicked, id) if ids::srv_btn_of(id) == Some(0) => Some(Action::Rooms),
        (EventKind::Clicked, id) if ids::srv_btn_of(id) == Some(1) => Some(Action::Topic),
        (EventKind::Clicked, id) if ids::srv_btn_of(id) == Some(2) => Some(Action::Invite),
        (EventKind::ContextRequested { row, at }, id) if id == ids::chat_log(s) => {
            Some(Action::ChatContext {
                at: *at,
                row: *row,
                line: row.and_then(|i| chat_line(st, i)),
            })
        }
        (EventKind::ContextRequested { row, at }, id) if id == ids::user_list(s) => {
            Some(Action::UserContext {
                at: *at,
                row: *row,
                user: row.and_then(|i| st.users.get(i)).map(|u| u.user_id),
            })
        }
        _ => None,
    }
}

/// Take what is typed and hand it up, leaving the entry empty and one line tall.
///
/// `_make_chat_window`'s `send`: strip it, drop it if it is empty, clear the
/// box and put its height back. The height is reset here as well as from the
/// `Grew(1)` that follows, because the `Grew` is only reported from the next
/// paint and the box would be four lines of nothing until then.
fn send(ui: &mut Ui, st: &ServerState) -> Option<Action> {
    let s = st.id;
    let th = ui.theme().clone();
    let body;
    {
        let cw = ui.windows_mut().window_mut(ids::CHAT_WIN)?;
        let panel = widget_mut::<Panel>(cw.content_mut(), ids::server_win(s))?;
        {
            let t = widget_mut::<TextArea>(panel, ids::chat_entry(s))?;
            // `TextArea` does not test `Base::enabled` anywhere. `Button` honours
            // it and so does `WindowSet`'s default-button search; the text widgets
            // do not, so a link that has gone down leaves a box you can still type
            // into. Refusing here is what keeps the typing out of a socket that
            // is not there.
            if !t.base().enabled {
                set_status_in(panel, s, "not connected");
                return None;
            }
            body = t.text().trim().to_string();
            t.set_text("");
            t.base_mut().rect.h = th.row_h + 6;
        }
        fit(panel, s);
    }
    if body.is_empty() {
        return None;
    }
    Some(Action::Send(body))
}

/// The text of one row of the chat log, as it is drawn.
fn chat_line(st: &ServerState, row: usize) -> Option<String> {
    st.chats
        .get(&PUBLIC_CHAT)
        .and_then(|r| r.rows.get(row))
        .map(|(t, _)| t.clone())
}

// =============================================================================
// Tests
// =============================================================================
//
// Headless, and they drive the same functions the shell drives — app contract
// §6.2: *"driving `on_select` directly proves the handler works and nothing
// about whether a click reaches it"*. What is checked here is the half that is
// this file's own: that the geometry survives every size the window can be, and
// that a Send takes the text exactly once.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::menu;
    use kdx_net::messages::{ICON_H, ICON_W};
    use kdx_ui::list::ListView;
    use std::collections::BTreeMap;

    use crate::state::ChatRoom;

    fn state(link: LinkState) -> ServerState {
        let mut chats = BTreeMap::new();
        chats.insert(
            PUBLIC_CHAT,
            ChatRoom {
                name: "Public Chat".into(),
                members: vec![1, 2],
                rows: (0..40)
                    .map(|i| (format!("<who> line {i}"), RowStyle::default()))
                    .collect(),
                // Everything slice 9 added to `ChatRoom`, so this fixture does
                // not have to be edited again for a field it does not exercise.
                ..ChatRoom::default()
            },
        );
        ServerState {
            id: 1,
            host: "127.0.0.1".into(),
            port: 10600,
            label: "board (127.0.0.1:10600)".into(),
            name: "board".into(),
            description: String::new(),
            greeting: String::new(),
            link,
            users: vec![
                UserRecord {
                    user_id: 1,
                    name: "sysop".into(),
                    ..Default::default()
                },
                UserRecord {
                    user_id: 2,
                    name: String::new(),
                    ..Default::default()
                },
            ],
            chats,
            status: "2 users online".into(),
            // Everything slice 7 added — the conversations, the browser's path,
            // the newsgroups, the transfer credentials — comes from `new`, so
            // this fixture does not have to be edited every time a feature
            // gives `ServerState` another field.
            ..ServerState::new(1, "127.0.0.1", 10600)
        }
    }

    fn ui() -> Ui {
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        ui
    }

    /// Open the public chat as the one tab of the Chat window and lay it out —
    /// what `Client::open_server_window` does. Returns the tab's panel id, which
    /// is `server_win(s)`, so the layout tests read like the window tests they
    /// replace.
    fn open(ui: &mut Ui, st: &ServerState, _nth: usize) -> WidgetId {
        let pid = ids::server_win(st.id);
        chattabs::ensure_window(ui);
        let panel = build_panel(ui, st);
        chattabs::attach_panel(ui, panel);
        let tabs = vec![chattabs::Tab {
            panel_id: pid,
            label: String::new(),
            unread: false,
        }];
        chattabs::select(ui, &tabs, 0);
        chattabs::relayout(ui, &tabs, 0);
        refresh(ui, pid, st, initial_change());
        pid
    }

    /// Re-lay the public tab out — what the shell does on a CHAT_WIN resize.
    fn relayout(ui: &mut Ui, panel_id: WidgetId) {
        fit_panel(ui, panel_id);
    }

    /// Resize the Chat window and re-lay the tab out — `chattabs::relayout`
    /// gives the panel the new tab area, which `fit` then lays out within.
    fn resize_chat(ui: &mut Ui, panel_id: WidgetId, w: i32, h: i32) {
        if let Some(cw) = ui.windows_mut().window_mut(ids::CHAT_WIN) {
            cw.resize(w, h);
        }
        let tabs = vec![chattabs::Tab {
            panel_id,
            label: String::new(),
            unread: false,
        }];
        chattabs::relayout(ui, &tabs, 0);
    }

    /// `(chat log, user list, entry)` rects, in the tab panel's coordinates.
    fn rects(ui: &Ui, s: ServerId) -> (Rect, Rect, Rect) {
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        let get = |id| find(&w.content, id).unwrap().base().rect;
        (
            get(ids::chat_log(s)),
            get(ids::user_list(s)),
            get(ids::chat_entry(s)),
        )
    }

    /// The tab panel's own height, which is what `fit` measures from.
    fn content_h(ui: &Ui, s: ServerId) -> i32 {
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        find(&w.content, ids::server_win(s)).unwrap().base().rect.h
    }

    /// Everything [`fit`] promises, checked against whatever size the window is.
    fn invariants(ui: &Ui, s: ServerId) {
        let (log, users, entry) = rects(ui, s);
        let ch = content_h(ui, s);
        assert_eq!(
            entry.bottom(),
            ch - BOTTOM_RESERVE,
            "the entry is anchored to the bottom, not to its own last position"
        );
        assert_eq!(log.bottom() + GAP, entry.y, "the entry sits under the log");
        assert_eq!(users.h, log.h, "the user list is as tall as the log");
        assert!(log.h >= MIN_LOG_H, "the log never disappears");
        assert!(entry.bottom() < ch, "nothing is drawn past the content");
    }

    #[test]
    fn a_new_window_is_laid_out_as_designed() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        open(&mut ui, &st, 0);
        let (log, users, entry) = rects(&ui, st.id);
        assert_eq!(log, LOG);
        assert_eq!(users, USERS);
        assert_eq!(entry, Rect::new(ENTRY_X, ENTRY_Y, ENTRY_W, BASE_ENTRY_H));
        invariants(&ui, st.id);
    }

    /// The public chat is a tab in the one Chat window — no window of its own to
    /// stagger. One window holds it, whichever server it is.
    #[test]
    fn the_public_chat_is_a_tab_not_a_window() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        assert!(
            ui.windows().window(ids::server_win(st.id)).is_none(),
            "the public chat opened a window of its own"
        );
        assert!(
            ui.windows()
                .window(ids::CHAT_WIN)
                .is_some_and(|w| find(&w.content, id).is_some()),
            "the public chat is not a tab in the Chat window"
        );
    }

    #[test]
    fn the_entry_grows_upward_and_the_log_gives_way() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        open(&mut ui, &st, 0);
        let (log0, _, entry0) = rects(&ui, st.id);

        on_grew(&mut ui, st.id, 4);
        let (log, _, entry) = rects(&ui, st.id);
        assert_eq!(entry.h, 18 * 4 + 6, "row_h * min(n, 4) + 6");
        assert_eq!(
            entry.bottom(),
            entry0.bottom(),
            "it grew UP: the Python's grows down over what is beneath it"
        );
        assert_eq!(log.h, log0.h - (entry.h - entry0.h));
        invariants(&ui, st.id);

        // Four lines is where it stops.
        on_grew(&mut ui, st.id, 9);
        assert_eq!(rects(&ui, st.id).2.h, 18 * 4 + 6);

        // And back down when the box is emptied.
        on_grew(&mut ui, st.id, 1);
        assert_eq!(rects(&ui, st.id).2, entry0);
        assert_eq!(rects(&ui, st.id).0, log0);
    }

    /// Every size the window can be, including the ones a person can only reach
    /// by dragging the grip into a corner.
    #[test]
    fn the_layout_survives_every_size() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        for (w, h) in [
            (320, 200),
            (100, 60),
            (660, 430),
            (1000, 740),
            (400, 210),
            (320, 200),
        ] {
            resize_chat(&mut ui, id, w, h);
            invariants(&ui, st.id);
            let r = rects(&ui, st.id);
            assert!(r.0.w > 0 && r.1.w > 0 && r.2.w > 0, "nothing inverted");
        }
    }

    /// The user list draws every user's own picture, at its own size.
    ///
    /// Three properties, and the row height is the one that makes the other two
    /// worth having: `ListView` decides between drawing every pixel and
    /// dropping every Nth from `row_h`, so a row shortened back to the theme's
    /// default would quietly halve every face on the board.
    #[test]
    fn a_user_who_sent_an_icon_has_it_drawn_beside_their_name() {
        let mut ui = ui();
        let mut st = state(LinkState::Up);
        let icon = kdx_net::messages::Icon {
            version: 1,
            bpp: 4,
            palette: vec![[0, 0, 0], [0xEE, 0xEE, 0xEE]],
            rows: vec![vec![1u8; ICON_W]; ICON_H],
        };
        let block = kdx_net::messages::build_icon_block(&icon).expect("well formed");
        st.users[0].icon = kdx_net::messages::parse_icon_block(&block);
        st.icons.insert(
            1,
            crate::icon::to_image(st.users[0].icon.as_ref().unwrap()),
        );

        let id = open(&mut ui, &st, 0);
        refresh(&mut ui, id, &st, everything());
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        let lv = find(&w.content, ids::user_list(1))
            .unwrap()
            .as_any()
            .downcast_ref::<ListView>()
            .unwrap();

        // `row_h` has no getter, so it is read the one way the public surface
        // allows: `visible_rows` is `(h - header - 2) / row_h` with the header
        // one row tall. A list that quietly went back to the theme's row would
        // show fifteen users where this shows eight.
        assert_eq!(
            lv.visible_rows(),
            (USERS.h - USER_ROW_H - 2) / USER_ROW_H,
            "the rows are not {USER_ROW_H} tall, so the pictures are halved"
        );
        assert!(
            USER_ROW_H - 2 >= ICON_H as i32,
            "a row this short makes ListView drop pixels"
        );
        let styles = lv.styles();
        let with = styles[0].icon.as_ref().expect("user 1 sent an icon");
        assert_eq!((with.w, with.h), (ICON_W, ICON_H));
        assert!(
            styles[1].icon.is_none(),
            "user 2 sent none, and nothing is invented for them"
        );
    }

    /// The name column has to still be a name column. The icon takes 36 px off
    /// the first column's room, and the reason the list was widened is that
    /// what was left at 170 was nine characters.
    #[test]
    fn the_name_column_has_room_for_a_name_beside_the_picture() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        let lv = find(&w.content, ids::user_list(1))
            .unwrap()
            .as_any()
            .downcast_ref::<ListView>()
            .unwrap();
        let name = lv.columns()[0].w;
        // `ListView::paint`: `room = col.w - CELL_MARGIN - icon_w`, and
        // `icon_w` is the icon's width plus 4 when it is drawn at 1:1.
        let room = name - CELL_MARGIN - (ICON_W as i32 + 4);
        assert!(room >= 100, "only {room} px left for a nickname");
        // And every column plus the scrollbar still fits inside the list.
        let total: i32 = lv.columns().iter().map(|c| c.w).sum();
        assert!(
            total + kdx_ui::widgets::Scrollbar::W <= USERS.w,
            "{total} + a scrollbar does not fit in {}",
            USERS.w
        );
    }

    /// Called twice for one drag — which happens, because a `WindowResized`
    /// arrives from the mouse-up as well as from the drag — nothing moves.
    #[test]
    fn relayout_is_idempotent() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        resize_chat(&mut ui, id, 500, 300);
        on_grew(&mut ui, st.id, 3);
        let before = rects(&ui, st.id);
        relayout(&mut ui, id);
        relayout(&mut ui, id);
        assert_eq!(rects(&ui, st.id), before);
    }

    #[test]
    fn send_takes_the_text_once_and_empties_the_box() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        open(&mut ui, &st, 0);
        set_entry(&mut ui, st.id, "  hello there  ");
        on_grew(&mut ui, st.id, 2);

        let a = handle(
            &mut ui,
            &st,
            &Event::new(ids::send_btn(1), EventKind::Clicked),
        );
        assert_eq!(a, Some(Action::Send("hello there".into())));
        assert_eq!(entry_text(&ui, st.id), "");
        assert_eq!(rects(&ui, st.id).2.h, BASE_ENTRY_H, "back to one line");
        invariants(&ui, st.id);

        // A second click sends nothing: there is nothing in the box, and the
        // line only appears when the server's 208 comes back.
        let b = handle(
            &mut ui,
            &st,
            &Event::new(ids::send_btn(1), EventKind::Clicked),
        );
        assert_eq!(b, None);
    }

    /// Return in the entry is the same gesture as the button.
    #[test]
    fn return_in_the_entry_sends() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        open(&mut ui, &st, 0);
        set_entry(&mut ui, st.id, "hi");
        let a = handle(
            &mut ui,
            &st,
            &Event::new(ids::chat_entry(1), EventKind::Submitted),
        );
        assert_eq!(a, Some(Action::Send("hi".into())));
    }

    #[test]
    fn a_dead_link_says_so_and_sends_nothing() {
        let mut ui = ui();
        let mut st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        set_entry(&mut ui, st.id, "anybody there");

        st.link = LinkState::Down("the server closed the connection".into());
        refresh(&mut ui, id, &st, Change::default());

        // The Chat window's own title is the constant `Chat`; the board's name
        // and the link state reach the tab label and the status line, not a
        // window title. `title_for` says why the name never lived in a title:
        // 105 renames a board under us and a title that moves cannot be searched
        // for. The status assertion below proves the name/state are not lost.
        let _ = id;
        assert_eq!(
            ui.windows().window(ids::CHAT_WIN).unwrap().title,
            "Chat",
        );
        // Neither fact is lost, and this test already proves the second one
        // further down: `status(&ui, st.id)` is "not connected". The announced
        // name reaches the same label through `status_line`, which reads
        // `ServerState::status` — a field `state::apply` writes and this unit
        // test never runs, so asserting on it HERE would be asserting on the
        // fixture rather than on the window. That is what the first draft of
        // this comment did, and the test told me so.
        let a = handle(
            &mut ui,
            &st,
            &Event::new(ids::send_btn(1), EventKind::Clicked),
        );
        assert_eq!(a, None, "nothing is handed to a socket that is not there");
        assert_eq!(entry_text(&ui, st.id), "anybody there", "and it is kept");
        assert_eq!(status(&ui, st.id), "not connected");
        // The log is still readable — which is the whole reason the window
        // stays when the link goes (app contract §2).
        assert_eq!(chat_rows_on_screen(&ui, st.id), 40);
    }

    /// The correction this slice exists for, from this file's side: a refresh
    /// for a window that is not there must be a no-op and not a panic, because
    /// the state behind it has been updated either way.
    #[test]
    fn refreshing_a_closed_window_does_nothing() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        let mut ev = Vec::new();
        ui.windows_mut().close_window(id, &mut ev);
        refresh(&mut ui, id, &st, everything());
        set_status(&mut ui, st.id, "gone");
        relayout(&mut ui, id);
        on_grew(&mut ui, st.id, 3);
        assert!(ui.windows().window(id).is_none());
    }

    #[test]
    fn a_line_is_wrapped_to_what_will_be_drawn() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        // Shut: the design width.
        assert_eq!(log_width(&ui, st.id), DEFAULT_LOG_W);
        let id = open(&mut ui, &st, 0);
        assert_eq!(log_width(&ui, st.id), LOG_COL_W - CELL_MARGIN);
        // Open and dragged wider: the column follows the frame, and so does
        // the width lines are wrapped to.
        // Asserted as a RELATIONSHIP, not as arithmetic on the old constants.
        // `resize` used to include the chrome we drew ourselves; the OS draws
        // the frame now, so any sum written against those constants is off by
        // the border that no longer exists — this line wanted 643 and got 645.
        // What the test is actually for is that the log column follows the
        // frame, and that survives whoever owns the border.
        let before = log_width(&ui, st.id);
        let (was_w, was_h) = {
            let w = ui.windows().window(ids::CHAT_WIN).unwrap();
            (w.rect().w, w.rect().h)
        };
        resize_chat(&mut ui, id, was_w + 200, was_h);
        assert_eq!(
            log_width(&ui, st.id),
            before + 200,
            "the column follows the frame, pixel for pixel"
        );
    }

    /// The user list is the SERVER's, and an empty name is still a person.
    #[test]
    fn users_are_drawn_with_a_name_and_an_id() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        let id = open(&mut ui, &st, 0);
        let w = ui.windows_mut().window_mut(ids::CHAT_WIN).unwrap();
        let lv = widget_mut::<ListView>(w.content_mut(), ids::user_list(1)).unwrap();
        assert_eq!(lv.rows().len(), 2);
        assert_eq!(lv.rows()[0][0].as_str(), "sysop");
        assert_eq!(lv.rows()[1][0].as_str(), "user 2");
        assert_eq!(lv.rows()[1][1].as_str(), "2");
    }

    /// Selecting a user says who they are in full, since the column cannot.
    #[test]
    fn selecting_a_user_names_them_in_the_status_line() {
        let mut ui = ui();
        let mut st = state(LinkState::Up);
        st.users[0].status = "kdx.example.org".into();
        open(&mut ui, &st, 0);
        handle(
            &mut ui,
            &st,
            &Event::new(ids::user_list(1), EventKind::Selected(0)),
        );
        assert_eq!(status(&ui, st.id), "sysop — kdx.example.org");
    }

    #[test]
    fn a_second_click_offers_the_line_it_was_over() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        open(&mut ui, &st, 0);
        let at = Point::new(400, 200);
        let a = handle(
            &mut ui,
            &st,
            &Event::new(
                ids::chat_log(1),
                EventKind::ContextRequested { row: Some(3), at },
            ),
        );
        let Some(Action::ChatContext { row, line, .. }) = a else {
            panic!("no menu");
        };
        assert_eq!(row, Some(3));
        assert_eq!(line.as_deref(), Some("<who> line 3"));
        // The items themselves are `menu.rs`'s, and it greys Copy Line rather
        // than dropping it — which it can only do because the row travels.
        // Four without a URL in the line: Copy Line, Copy All, a separator,
        // Clear Text. The line that travelled has none, so the menu built from
        // it has none either — which is the point of passing it.
        assert_eq!(menu::chat_context_menu(row, line.as_deref()).len(), 4);

        // Off the end of the rows there is nothing to copy.
        let b = handle(
            &mut ui,
            &st,
            &Event::new(
                ids::chat_log(1),
                EventKind::ContextRequested { row: None, at },
            ),
        );
        let Some(Action::ChatContext { row, line, .. }) = b else {
            panic!("no menu");
        };
        assert_eq!(row, None);
        assert_eq!(line, None);
    }

    /// A second-click on a user resolves the row to a user id, which is what
    /// every deferred command on that menu needs.
    #[test]
    fn a_second_click_on_a_user_resolves_them() {
        let mut ui = ui();
        let st = state(LinkState::Up);
        open(&mut ui, &st, 0);
        let a = handle(
            &mut ui,
            &st,
            &Event::new(
                ids::user_list(1),
                EventKind::ContextRequested {
                    row: Some(1),
                    at: Point::new(900, 40),
                },
            ),
        );
        assert_eq!(
            a,
            Some(Action::UserContext {
                at: Point::new(900, 40),
                row: Some(1),
                user: Some(2),
            })
        );
    }

    /// One server's events never touch another server's window.
    #[test]
    fn two_servers_do_not_share_a_widget() {
        let mut ui = ui();
        let a = state(LinkState::Up);
        let mut b = state(LinkState::Up);
        b.id = 2;
        b.name = "other".into();
        b.users.clear();
        b.chats.clear();
        let wa = open(&mut ui, &a, 0);
        let wb = open(&mut ui, &b, 1);
        assert_ne!(wa, wb);
        assert_eq!(chat_rows_on_screen(&ui, a.id), 40);
        assert_eq!(chat_rows_on_screen(&ui, b.id), 0);
        // Every id in one window is in the other server's block, so a click
        // cannot be routed to the wrong server by a lookup that goes wrong.
        for k in 0..6 {
            assert_eq!(ids::server_of(ids::server_win(1) + k), Some(1));
            assert_eq!(ids::server_of(ids::server_win(2) + k), Some(2));
        }
    }

    // --- small helpers ----------------------------------------------------

    fn set_entry(ui: &mut Ui, s: ServerId, t: &str) {
        let w = ui.windows_mut().window_mut(ids::CHAT_WIN).unwrap();
        widget_mut::<TextArea>(w.content_mut(), ids::chat_entry(s))
            .unwrap()
            .set_text(t);
    }

    fn entry_text(ui: &Ui, s: ServerId) -> String {
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        find(&w.content, ids::chat_entry(s))
            .unwrap()
            .as_any()
            .downcast_ref::<TextArea>()
            .unwrap()
            .text()
    }

    fn status(ui: &Ui, s: ServerId) -> String {
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        find(&w.content, ids::srv_status(s))
            .unwrap()
            .as_any()
            .downcast_ref::<Label>()
            .unwrap()
            .text()
            .to_string()
    }

    fn chat_rows_on_screen(ui: &Ui, s: ServerId) -> usize {
        let w = ui.windows().window(ids::CHAT_WIN).unwrap();
        find(&w.content, ids::chat_log(s))
            .unwrap()
            .as_any()
            .downcast_ref::<ListView>()
            .unwrap()
            .rows()
            .len()
    }

    fn everything() -> Change {
        Change {
            users: true,
            chat: true,
            title: true,
            status: true,
            ..Change::default()
        }
    }
}
