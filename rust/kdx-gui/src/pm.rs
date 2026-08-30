//! Private messages (§7.7): the inbox that lists conversations, and one window
//! per correspondent.
//!
//! Ported from `impl/kdx_gui.py::pm_window`, `pm_conversation_window`,
//! `on_private_message`, `send_pm`, `_pm_append`, `refresh_pm_inbox`,
//! `_fill_pm_inbox`, `pm_open_thread`, `refresh_message_light`,
//! `unread_messages`, `pm_compose_window` and `log_pm`.
//!
//! # The bug this whole feature exists to not have
//!
//! `impl/kdx_gui.py::on_private_message` starts with `w = self.win.get("pm")`,
//! and `self.win` is a `_NoWindows()` whenever the acting server is not the one
//! on screen. So `self._open("pm", …)` answered `None` and **a background
//! server's private messages were dropped entirely** — not queued, not counted,
//! gone. The check that lost them looked like a sensible guard.
//!
//! Slice 6's seam already makes that impossible one layer down: `state::apply`
//! takes no [`Ui`], runs for every event from every server, and cannot ask
//! whether anything is on screen. **This file must not reintroduce the question
//! one layer up**, and the shape that stops it is:
//!
//! * nothing here holds a message. The thread and the unread count live in
//!   [`ServerState`], written by `state::apply` before any widget is touched;
//! * every function here either *reads* state onto widgets or *reports* what
//!   the person did. None of them decides that an event does not matter;
//! * [`refresh`] and [`refresh_inbox`] begin with the one `window_mut` that is
//!   the client's only "is it on screen?" test (app contract §3.3), and both
//!   are no-ops when the answer is no — so the shell may call them for any
//!   server at any time, including one whose window was never opened.
//!
//! `tests/pm_and_icons.rs::a_message_for_a_server_with_no_window_still_arrives`
//! is the test that makes the old bug inexpressible: it injects a 301 for a
//! server whose window has never existed and asserts the thread, the count and
//! the lamp.
//!
//! # Nothing is ever opened by an arriving message
//!
//! `on_private_message`, quoted, because the reason is the feature: *"a window
//! appearing over whatever you were doing, because someone else typed, is the
//! kind of thing that makes a messenger unpleasant to leave running."* What
//! happens instead is four things that cost the person no attention until they
//! want to spend it — the row rises to the top of the inbox, the unread count
//! goes up, whichever of our windows is on screen [`flash`]es, and the sidebar
//! lamp turns red ([`set_light`]).
//!
//! # Our own outgoing message is echoed locally, and chat is not
//!
//! `send_pm` keeps a local copy: *"keep a local copy of our own outgoing
//! message too"*. `shell::send_chat` deliberately does **not**, because a 208
//! comes back and a client that echoes *and* receives shows every line twice.
//! The two look inconsistent and are not: 300 is delivered to the target and is
//! never reflected to the sender (§7.7), so a conversation with no local echo
//! would show one side of itself. This is the one place in the client where
//! that contrast exists, so it is written down in both files.
//!
//! # Peer text (app contract §4)
//!
//! Everything in this window came off a socket: the nickname is a `u16be`
//! string — **65,535 bytes** — and the message body is the tail of a 301 and is
//! bounded by nothing in the frame at all. Both are measured: a nickname is a
//! cell, a window title and the prefix of every row of the transcript, and
//! `ListView`'s `fit_text` **measures the whole string before it bisects**. So
//! every string this file puts in a `Cell` or a `Window::title` goes through
//! [`text::clip`] with a named cap at the call site, and [`refresh`] clips the
//! stored rows again on the way out rather than trusting that whoever composed
//! them did. A bound in a document is not a bound in a parser.
//!
//! # This file owns no ids but its own window's
//!
//! The inbox is global and its children are named here, as `book.rs` names its
//! own; a conversation's ids come from [`ids::pm_win`], because the shell has
//! to route an event to this module before it can ask this module anything.

use std::cell::RefCell;

use kdx_net::messages::UserRecord;
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle, TextArea};
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Light, WidgetId};
use kdx_ui::theme::Theme;
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget};

use crate::ids;
use crate::session::{LinkState, ServerId};
use crate::state::ServerState;
use crate::store;
use crate::text::{self, Measurer, CLIP_CELL, CLIP_PROSE, CLIP_TITLE};

// =============================================================================
// Ids
// =============================================================================

/// The inbox. Global, and it spans servers — see [`inbox_rows`].
pub const WIN: WidgetId = ids::MESSAGES_WIN;

const IN_LIST: WidgetId = WIN + 0x01;
const IN_NEW: WidgetId = WIN + 0x02;
const IN_OPEN: WidgetId = WIN + 0x03;
const IN_CLOSE: WidgetId = WIN + 0x04;
const IN_STATUS: WidgetId = WIN + 0x05;

/// A conversation's widgets, as offsets from [`ids::pm_win`] — the app
/// contract's §3.5 map, written once.
const C_LIST: WidgetId = 0x01;
const C_ENTRY: WidgetId = 0x02;
const C_SEND: WidgetId = 0x03;
const C_CLOSE: WidgetId = 0x04;
const C_STATUS: WidgetId = 0x05;

/// Whether an id belongs to the inbox, so the shell can route the whole block
/// here beside `connect::owns` and `book::owns`. A **conversation** is not one
/// of these: it lives in its server's block and the shell routes it by
/// [`ids::pm_slot_of`].
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + 0x1000).contains(&id)
}

// =============================================================================
// Layout
// =============================================================================
//
// `pm_window`'s 420x280 and `pm_conversation_window`'s 400x250, with the
// Python's own child rectangles where they still fit. What changed and why is
// noted at each one.

/// The inbox, at scale 1.0. `pm_window`'s `Window(560, 260, 420, 280)`.
const INBOX_GEOM: Rect = Rect::new(560, 260, 418, 260);
const INBOX_MIN_W: i32 = 318;
const INBOX_MIN_H: i32 = 170;

/// One conversation. `pm_conversation_window`'s `400, 250`, opened at
/// `300 + off, 200 + off`.
const CONV_W: i32 = 398;
const CONV_H: i32 = 230;
const CONV_X: i32 = 300;
const CONV_Y: i32 = 200;
const CONV_MIN_W: i32 = 278;
const CONV_MIN_H: i32 = 150;

/// `off = 18 * (n % 6)` — `pm_conversation_window`'s stagger, which is
/// `_make_chat_window`'s and therefore `serverwin`'s too.
const STAGGER: i32 = 18;
const STAGGER_WRAP: usize = 6;

/// The margin and the gap between things. `THEME.pad` is 6 and so is every
/// margin in the Python's two windows.
const GAP: i32 = 6;

/// The transcript, in content coordinates.
const CONV_LIST: Rect = Rect::new(GAP, GAP, 386, 152);

/// One line of entry at the default theme — `th.row_h + 6`, which is the
/// Python's own height for it. Only used where the widget cannot be asked.
const BASE_ENTRY_H: i32 = 24;

const CONV_ENTRY_X: i32 = GAP;
const CONV_ENTRY_W: i32 = 300;
const CONV_SEND_X: i32 = 312;
const CONV_SEND_W: i32 = 80;
const CONV_BUTTON_Y: i32 = 194;
const CONV_STATUS_X: i32 = 96;
const CONV_STATUS_Y: i32 = 199;

/// What is reserved BELOW the entry: the Close button, the status label and the
/// margin under them.
///
/// Every vertical fixup measures the entry's bottom from
/// `content.h - BOTTOM_RESERVE` and never from where the entry happens to be,
/// which is what makes [`fit`] idempotent — `serverwin::fit`'s lesson, ported
/// rather than rediscovered: computing it from "where the entry is now" walks
/// the entry up the window one growth at a time.
const BOTTOM_RESERVE: i32 = 42;

/// The transcript never shrinks below this, whatever the frame does.
const MIN_LIST_H: i32 = 40;

/// What the bottom row may not shrink past: a Send button narrower than this
/// cannot say its own name, and a box narrower than this cannot show a word.
const MIN_SEND_W: i32 = 44;
const MIN_ENTRY_W: i32 = 80;

/// A message box stops growing at four lines — `entry.on_grow`'s
/// `THEME.row_h * min(n, 4) + 6`, verbatim.
const MAX_ENTRY_ROWS: usize = 4;

/// What `ListView::paint` takes off a column before drawing into it.
const CELL_MARGIN: i32 = 6;

/// The Python's `on_private_message` sets `win.flash = 48` — forty-eight FRAMES
/// of a title bar we painted ourselves. There is no title bar of ours any more:
/// `Window::attention` is a flag, and the Runner mirrors it onto
/// `winit::Window::request_user_attention`, which is the OS's own version of
/// the same idea and stops when the person looks at the window. The count is
/// kept only so the Python's number is not lost.
pub const FLASH_FRAMES: u32 = 48;

/// The transcript's one column at the design width, for a caller that wants to
/// wrap a line for a window that is not open. The scrollbar owns 13 px of the
/// list's right edge and the cell is drawn 4 px in.
pub const DEFAULT_LOG_W: i32 =
    CONV_LIST.w - kdx_ui::widgets::Scrollbar::W - 8 - CELL_MARGIN;

// =============================================================================
// What the shell should do about an event
// =============================================================================

/// What an event in the inbox or in a conversation amounts to.
///
/// An enum and never a closure (app contract §3.2): the toolkit has no
/// callbacks, so a window is *built* by one function and *read* by another.
/// Everything this module could do to its own widgets it has already done by
/// the time one of these is returned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Handled here; nothing for the shell to do.
    None,
    /// Open — or raise — the conversation with `user` on `server`.
    ///
    /// The shell answers with `show(Role::Pm(server, user), …)`, and **clears
    /// the unread count first** ([`mark_read`]): `pm_open_thread` pops it
    /// before the window is built, so a conversation you are looking at never
    /// keeps a lamp lit behind it.
    Open { server: ServerId, user: u32 },
    /// `New…`. The shell resolves who with [`new_target`] and then opens that
    /// conversation, which is `pm_compose_window`'s own fallback.
    New,
    /// Send a 300 (§7.7) and append our own copy to the thread. `text` is
    /// already trimmed and has already been taken out of the box.
    Send {
        server: ServerId,
        user: u32,
        text: String,
    },
    /// Close this window, by id — a conversation is one of many, so the id
    /// travels rather than being looked up again.
    Close(WidgetId),
    /// Put this on the client's own status line.
    Status(String),
}

// =============================================================================
// Reading the state — pure, no Ui, no socket
// =============================================================================

/// One row of the inbox: a conversation, wherever it is.
///
/// `who` and `last` are **already clipped** and are what the cells get; the
/// server and the user id are what a click acts on. Keeping both in one struct
/// is what stops a row index meaning one thing when it is drawn and another
/// when it is clicked — see [`SHOWN`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboxRow {
    pub server: ServerId,
    pub user: u32,
    /// The correspondent, and the server too when there is more than one.
    pub who: String,
    /// The last thing said in that conversation, trimmed and clipped.
    pub last: String,
    pub unread: usize,
}

/// Every conversation on every connected server, unread first.
///
/// **Pure**, which is what makes the ordering testable at all, and it is the
/// value the window is drawn from *and* the value a click is resolved through.
///
/// # The order, and the correction to the Python
///
/// `pm_thread_ids` is `list(self.pm_threads.keys())` under a docstring that
/// says *"Correspondents, most recently active first"* — which a `dict` does
/// not do: its keys come back in **first-contact** order and a new message
/// never moves anything. The claim was never true of the code under it.
///
/// Ours is `pm_threads`' own order (a `BTreeMap`, so ascending user id) with a
/// **stable** sort putting every conversation that has unread messages in
/// front. That is what the app contract asks for — *"the row moves to the top
/// of the inbox"* — and it is the part of "most recently active" that is worth
/// having, because the reason to want it is finding the message that just
/// arrived.
///
/// True recency needs a per-thread timestamp, which is `ServerState`'s to hold
/// and is named in the report as the one field that would buy it. Inventing an
/// order the state cannot support, and writing it in a docstring, is exactly
/// the mistake above.
pub fn inbox_rows(states: &[ServerState]) -> Vec<InboxRow> {
    let many = states.len() > 1;
    let mut rows: Vec<InboxRow> = Vec::new();
    for st in states {
        for (uid, lines) in &st.pm_threads {
            let name = name_of(st, *uid);
            // The inbox spans servers (it is global), so a bare nickname is
            // ambiguous the moment two are connected. One connection is the
            // common case and gets the Python's plain name.
            let who = if many {
                text::clip(&format!("{name} @ {}", server_label(st)), CLIP_CELL)
            } else {
                name
            };
            let last = text::clip(last_message(lines).trim(), CLIP_CELL);
            rows.push(InboxRow {
                server: st.id,
                user: *uid,
                who,
                last,
                unread: st.pm_unread.get(uid).copied().unwrap_or(0),
            });
        }
    }
    // Stable, so everything inside each group keeps the order above. `false`
    // sorts before `true`, so "has unread" comes first.
    rows.sort_by_key(|r| r.unread == 0);
    rows
}

/// The last MESSAGE in a thread, which is not the last ROW of it.
///
/// A thread holds wrapped rows, so `lines[-1]` — which is `_fill_pm_inbox`'s
/// own `lines[-1][0]` — is the last *fold* of the last message and begins in
/// the middle of a sentence. The inbox showed
/// `"[UL], and it is rather large, s…"` for a message that starts `"I have the
/// file you asked for"`, which is not what the column is for. It was found by
/// looking at `captures/rust10/gui-messages.png`.
///
/// The first row of a message is the one carrying the `"<who>: "` prefix; every
/// continuation carries [`text::INDENT`] instead (`text::chat_rows`), so the
/// last message starts at the last row that is not indented. A backwards walk
/// over ROWS, bounded by `PM_MAX_ROWS`, and never over characters.
fn last_message(lines: &[(String, RowStyle)]) -> &str {
    let start = lines
        .iter()
        .rposition(|(t, _)| !t.starts_with(text::INDENT))
        .unwrap_or(0);
    lines.get(start).map(|(t, _)| t.as_str()).unwrap_or("")
}

/// A correspondent's name, clipped, **without ever materialising the whole of
/// it**.
///
/// [`ServerState::user_name`] returns an owned `String`, so
/// `text::clip(&st.user_name(uid), CLIP_CELL)` copies the nickname in full and
/// then throws all but 256 characters of it away. A nickname is a `u16be`
/// string (§6.1) — 65,535 bytes — and every one of the three places that wants
/// a name for the screen is on a path a peer can drive: the inbox is redrawn on
/// every arriving message, and `refresh` runs per message per open window. That
/// is 65 kB copied per conversation per message, for 256 characters of it.
///
/// Reading the record and clipping the borrow costs the 256. The fallback is
/// `user_name`'s and is repeated here rather than shared, deliberately — it is
/// two lines, and calling `user_name` is exactly the copy this exists to avoid.
/// `state::user_name` remains the definition; if it changes, this changes with
/// it, and `a_missing_user_is_named_the_same_way_state_names_them` is the test
/// that says so.
fn name_of(st: &ServerState, uid: u32) -> String {
    match st.user(uid) {
        Some(u) if !u.name.is_empty() => text::clip(&u.name, CLIP_CELL),
        _ => format!("user {uid}"),
    }
}

/// What to call a server in a row that has to name one.
///
/// Its own name for itself (105) when it has sent one, else the address — the
/// same choice `serverwin::title_for` makes, and for the same reason.
fn server_label(st: &ServerState) -> String {
    if st.name.is_empty() {
        st.address()
    } else {
        text::clip(&st.name, CLIP_CELL)
    }
}

/// Unread private messages on **every** server, not just the one in view.
///
/// `unread_messages`, ported verbatim including its docstring's emphasis. The
/// lamp is a property of the whole client: a message waiting on a connection
/// whose window is behind another one is still a message waiting.
pub fn unread_total(states: &[ServerState]) -> usize {
    states
        .iter()
        .map(|st| st.pm_unread.values().sum::<usize>())
        .sum()
}

/// The history file one correspondent's messages are kept in.
///
/// `log_pm`'s `"pm-" + safe_name(user_name(uid))`. The *server* half of the
/// path is [`crate::store::history_key`] — the **address**, never the announced
/// name, because a server can rename itself and a history that moved when it
/// did would not be a history.
///
/// One divergence, stated: [`crate::store::Log::new`] runs `safe_name` over the
/// whole target, so the 60-character cap counts the `pm-` prefix too and two
/// correspondents whose names agree in their first 57 characters share a file.
/// The Python caps the name at 60 and then prefixes it, so it has the same
/// collision three characters later. 57 is not a different kind of true.
pub fn log_target(who: &str) -> String {
    // Clipped here rather than at each call site: this is handed a nickname,
    // a nickname is a `u16be` string (§6.1), and `store::safe_name` caps the
    // result at 60 characters anyway — so the clip changes no file name and
    // saves building a 65 kB `String` to throw 65 kB of it away. It also means
    // every caller, clipped or not, names the same file.
    format!("pm-{}", text::clip(who, CLIP_CELL))
}

/// The tail of one correspondent's history file, as dim rows to put in FRONT of
/// what has arrived this run.
///
/// `kdx_gui.py::replay_pm`, ported — the stamp is `when[11:16]`, the clock time
/// only, because repeating the date on every row of a conversation that
/// happened in one evening is noise, and the date is on the rule underneath.
///
/// # Why this is here and not in the shell
///
/// **Everything in a log file is peer text that has been through a disk**, and
/// a file is exactly where a bound stops being enforced: the clip that keeps a
/// 65,535-byte nickname (§6.1) out of the wrapper lives in `state::apply`, so a
/// log written by a build that did not have it — or by the Python, or by hand —
/// still holds one. Composing the replay in the module that owns the
/// conversation means the clip is applied on the way *out of* the file as well
/// as on the way in, and it means the cost can be measured by a test in this
/// file rather than inside `Client`.
///
/// The cost was not hypothetical: before the clip, one 65,535-byte nickname in
/// a one-message log made **opening the conversation take 19.1 s** in a debug
/// build (`captures/rust10/pm-huge-nickname.txt`). The line is one unbreakable
/// word, and `text::wrap_widths` re-measures the whole remainder for every row
/// it breaks off it — quadratic in the word's length. The wrapper is named in
/// the report; the clip is what makes this call site safe regardless of it.
pub fn replay_rows(
    m: &mut Measurer,
    th: &Theme,
    entries: &[store::Entry],
    width: i32,
) -> Vec<(String, RowStyle)> {
    if entries.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<(String, RowStyle)> = Vec::new();
    for e in entries {
        let stamp: String = e.when.chars().skip(11).take(5).collect();
        let line = format!(
            "[{stamp}] {}: {}",
            text::clip(&e.who, CLIP_CELL),
            text::clip(&e.text, CLIP_PROSE)
        );
        push_dim(m, th, &line, width, &mut out);
    }
    // The rule is ours, not the file's, and it carries the date the clip took
    // off the rows above.
    let last = text::clip(&entries[entries.len() - 1].when, CLIP_CELL);
    push_dim(m, th, &format!("--- above is from before, {last} ---"), width, &mut out);
    out
}

/// One replayed line, wrapped and greyed. `markup: false`: what is in the file
/// has already been through the markdown once, and running `*` over it again
/// would style the transcript differently from the conversation it is a copy of.
fn push_dim(m: &mut Measurer, th: &Theme, line: &str, width: i32, out: &mut Vec<(String, RowStyle)>) {
    for (t, mut st) in text::chat_rows(m, th, line, "", false, width) {
        st.fg = Some(th.text_dim);
        out.push((t, st));
    }
}

/// What the conversation window's title bar says.
///
/// `pm_conversation_window`'s `"Message: %s"`, plus `serverwin::title_for`'s
/// `(disconnected)`: a window full of readable conversation with a dead Send
/// button is otherwise indistinguishable from a quiet one.
///
/// Clipped at [`CLIP_TITLE`], because a nickname is a `u16be` string (§6.1) and
/// 65,535 bytes of it would be measured by the title bar on every paint.
pub fn conversation_title(who: &str, live: bool) -> String {
    let who = text::clip(who, CLIP_TITLE);
    if live {
        format!("Message: {who}")
    } else {
        format!("Message: {who} (disconnected)")
    }
}

/// Who a `New…` should write to, from a user list's selection.
///
/// **Pure**, and it is `pm_compose_window`'s fallback: *"if user_id is None and
/// the User List is open, take the selected row"*, with its status line
/// verbatim. Excluding ourselves is `pm_compose_choose`'s `others` filter — a
/// server will happily deliver 300 addressed to your own id, and the reply
/// arrives from you.
pub fn choose_target(
    users: &[UserRecord],
    selected: Option<usize>,
    me: Option<u32>,
) -> Result<u32, String> {
    match selected.and_then(|i| users.get(i)) {
        Some(u) if Some(u.user_id) == me => {
            Err("that row is you — pick somebody else to write to".to_string())
        }
        Some(u) => Ok(u.user_id),
        None => Err("select a user in the User List first".to_string()),
    }
}

/// The same, reading the selection off the server window that is on screen.
///
/// Reaching into `serverwin`'s list is deliberate and is the Python's own
/// shape (`pm_compose_window` reads `self.win["users"].list.selected`): the
/// selection is a property of what the person is looking at, not of the state,
/// so there is nowhere else it could be read from. `ids::user_list` is the
/// whole of the coupling.
pub fn new_target(ui: &Ui, st: &ServerState, me: Option<u32>) -> Result<u32, String> {
    // The server's user list is a tab in the one Chat window now; `find`
    // recurses to it inside the public-chat tab's panel.
    let selected = ui
        .windows()
        .window(ids::CHAT_WIN)
        .and_then(|w| find(&w.content, ids::user_list(st.id)))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.selected());
    choose_target(&st.users, selected, me)
}

/// Which correspondent a conversation slot belongs to.
///
/// The slot is allocated once per correspondent per run and never reused
/// (`ServerState::pm_slot_alloc`), exactly as a [`ServerId`] is, so this is a
/// lookup and never a search of the current user list — a conversation must
/// survive the other person leaving the server.
fn uid_of(st: &ServerState, slot: usize) -> Option<u32> {
    st.pm_order.get(slot).copied()
}

/// How wide a message may be drawn in this conversation, in pixels.
///
/// `serverwin::log_width`'s twin, and it exists for the same measured reason:
/// `_pm_append` wraps to `win.list.w - 20` when the window is open and to a
/// bare `340` when it is not, and neither is the width the cell is actually
/// drawn into. `ListView::paint` gives a cell `col.w - 6`, and a line wrapped
/// to even three pixels more than that loses its last word to the ellipsis
/// `fit_text` puts on anything that does not fit — which is what the first
/// render of `captures/rust9/gui-server.png` showed, with `…` at the end of
/// every folded row.
///
/// So it reads the **column**, which `reflow` widens on every drag, and falls
/// back to the design width when the window is shut — so a message that
/// arrives for a closed conversation is wrapped at the width it will be read
/// at, which is the whole point of having a design width.
pub fn log_width(ui: &Ui, server: ServerId, slot: Option<usize>) -> i32 {
    slot.and_then(|slot| ui.windows().window(ids::pm_win(server, slot)))
        .and_then(|w| find(&w.content, w.id() + C_LIST))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.columns().first().map(|c| c.w - CELL_MARGIN))
        .unwrap_or(DEFAULT_LOG_W)
        .max(80)
}

// =============================================================================
// The lamp
// =============================================================================

/// Grey when nothing is waiting, flashing red when something is.
///
/// `refresh_message_light`, ported, including the test it does before it
/// writes: the lamp asks for a frame five times a second while it
/// is alerting ([`Light::stale`]), so *setting* it when it has not changed is a
/// repaint of the whole client for nothing. Returns whether it changed, which
/// is what the caller marks dirty on.
///
/// This is the first thing that lamp has ever done. Slice 6 built it, put it
/// over the Messages button and gave it `hit -> None` so the button underneath
/// still answers — for exactly this.
pub fn set_light(ui: &mut Ui, unread: usize) -> bool {
    let alert = unread > 0;
    let Some(w) = ui.windows_mut().window_mut(ids::SIDEBAR_WIN) else {
        return false;
    };
    let Some(l) = widget_mut::<Light>(w.content_mut(), ids::SB_LAMP) else {
        return false;
    };
    if l.is_alerting() == alert {
        return false;
    }
    l.set_alert(alert);
    true
}

/// Flash the most specific of our windows that is on screen.
///
/// `on_private_message`'s loop, ported: the conversation if it is open, else
/// the inbox, else the sidebar — *"nothing of ours is on screen to flash; flash
/// the main window, which always is"*. Returns whether anything was flashed,
/// which is `false` only if even the sidebar has gone.
pub fn flash(ui: &mut Ui, server: ServerId, slot: Option<usize>) -> bool {
    let candidates = [
        slot.map(|s| ids::pm_win(server, s)),
        Some(WIN),
        Some(ids::SIDEBAR_WIN),
    ];
    for id in candidates.into_iter().flatten() {
        if let Some(w) = ui.windows_mut().window_mut(id) {
            w.attention = true;
            return true;
        }
    }
    false
}

/// Forget that anything was waiting from `uid`. `pm_open_thread`'s
/// `self.pm_unread.pop(uid, None)`, which runs **before** the window is built
/// so that opening a conversation is what marks it read.
///
/// Returns whether anything changed, so the caller knows whether the lamp and
/// the inbox need redrawing.
pub fn mark_read(st: &mut ServerState, uid: u32) -> bool {
    st.pm_unread.remove(&uid).is_some()
}

// =============================================================================
// The inbox
// =============================================================================

thread_local! {
    /// The `(server, correspondent)` behind each inbox row **as last drawn**.
    ///
    /// Not a cache. `EventKind::Activated(i)` is an index into the rows as they
    /// were given to the widget, and between the paint that drew them and the
    /// click that picks one a 301 can arrive, raise an unread count and move a
    /// row to the top ([`inbox_rows`]). Recomputing the rows inside the click
    /// handler would then open a conversation the person never clicked on —
    /// the same class of defect as `files::item_of` and the news tree's
    /// selection, and the reason the app contract insists a selection follows
    /// the *thing* and not the row number.
    ///
    /// `Rc`-free, `Send`-free and UI-thread-only, like everything else the
    /// windows touch.
    static SHOWN: RefCell<Vec<(ServerId, u32)>> = const { RefCell::new(Vec::new()) };
}

/// Build the inbox and put it on the window set; returns its id.
///
/// The app contract's §3.3 step 1: build, do not register — the shell's `show`
/// helper is the only place raise-or-build is written. The guard below is for
/// the one case `show` cannot cover, a caller that already has the window and
/// asks again; adding a second window with the same id would give the window set
/// two windows one `window_of` search could find.
pub fn open_inbox(ui: &mut Ui, states: &[ServerState], ev: &mut Vec<Event>) -> WidgetId {
    if ui.windows().window(WIN).is_some() {
        ui.windows_mut().raise_window(WIN, ev);
        refresh_inbox(ui, states);
        return WIN;
    }
    let th = ui.theme().clone();
    let mut win = Window::new(WIN, INBOX_GEOM, "Kadex Private Messages");
    win.min_w = INBOX_MIN_W;
    win.min_h = INBOX_MIN_H;

    // `pm_window`'s three columns. The third has no heading in the Python
    // either: a column of "3 new" over the word "Unread" says the same thing
    // twice in 50 pixels.
    let list = ListView::new(
        IN_LIST,
        Rect::new(GAP, GAP, 406, 196),
        vec![
            Column::new("Who", 120),
            Column::new("Last message", 220),
            Column::new("", 50),
        ],
        &th,
    );

    // 150 px for `Open Conversation`, not the Python's 110: at 110 the
    // toolkit draws it as `Open Conve...`, which was visible in the first
    // render of `captures/rust10/gui-messages.png`. A button that cannot say
    // its own name is a button somebody has to guess at.
    let buttons = [
        (IN_NEW, GAP, 90, "New...", false),
        (IN_OPEN, 102, 150, "Open Conversation", true),
        // Spelled exactly `Close`: `WindowSet::on_key` finds a button named
        // `Cancel` or `Close` for Escape, so renaming it would silently take
        // Escape away from this window.
        (IN_CLOSE, 322, 90, "Close", false),
    ];

    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(list));
        for (id, x, w, label, default) in buttons {
            c.add(Box::new(
                Button::new(id, Point::new(x, 208), w, label, &th).default(default),
            ));
        }
        // Built WITH an explicit colour, always: a `Label` with `color: None`
        // says "whatever the theme calls text", which `retheme` has nothing to
        // move and a later error message has nothing to recolour.
        c.add(Box::new(
            Label::new(IN_STATUS, Point::new(8, 240), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(400),
        ));
    }

    let id = ui.windows_mut().add_window(win);
    // Filled here rather than only through `refresh_inbox`, for
    // `pm_window`'s own reason: *"_open registers the window in the role map
    // only after this returns, so a refresh that looks the role up would find
    // nothing and leave the inbox empty."* Ours looks the window up on the
    // window set rather than in a map, so it would in fact work — but a window
    // that is empty for one frame after it opens is still a window that
    // flickers, and this costs one call.
    refresh_inbox(ui, states);
    id
}

/// Is it on screen? The window set is the authority, never a remembered flag.
pub fn is_inbox_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Copy every server's conversations onto the inbox. A no-op when it is shut.
///
/// The `window_mut` below is this window's half of the client's only "is it on
/// screen?" test, so the shell may call this after any change at all without
/// asking first.
///
/// **The selection follows the conversation, not the row number.** Rows move
/// when a message arrives, so re-selecting row 2 selects somebody else.
pub fn refresh_inbox(ui: &mut Ui, states: &[ServerState]) {
    let rows = inbox_rows(states);
    let keys: Vec<(ServerId, u32)> = rows.iter().map(|r| (r.server, r.user)).collect();
    let unread: usize = rows.iter().map(|r| r.unread).sum();
    let status = count_line(rows.len(), unread);

    let held = SHOWN.with(|s| {
        let shown = s.borrow();
        ui.windows()
            .window(WIN)
            .and_then(|w| find(&w.content, IN_LIST))
            .and_then(|w| w.as_any().downcast_ref::<ListView>())
            .and_then(|lv| lv.selected())
            .and_then(|i| shown.get(i).copied())
    });

    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        // The window is shut. The keys are still recorded, because nothing
        // may read a row index against a table that describes a different set
        // of rows — see `SHOWN`.
        SHOWN.with(|s| *s.borrow_mut() = keys);
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), IN_STATUS) {
        l.set_text(status);
    }
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), IN_LIST) {
        if rows.is_empty() {
            // `_fill_pm_inbox`'s `or [["(no conversations yet)", "", ""]]`: an
            // empty list should say so rather than look like a drawing failure.
            lv.set_rows(
                vec![vec![
                    Cell::from("(no conversations yet)"),
                    Cell::from(""),
                    Cell::from(""),
                ]],
                Vec::new(),
            );
            lv.set_selected(None);
        } else {
            let cells: Vec<Vec<Cell>> = rows
                .iter()
                .map(|r| {
                    vec![
                        Cell::from(r.who.as_str()),
                        Cell::from(r.last.as_str()),
                        Cell::from(if r.unread == 0 {
                            String::new()
                        } else {
                            format!("{} new", r.unread)
                        }),
                    ]
                })
                .collect();
            lv.set_rows(cells, Vec::new());
            lv.set_selected(held.and_then(|k| keys.iter().position(|x| *x == k)));
        }
    }
    SHOWN.with(|s| *s.borrow_mut() = keys);
}

/// `_fill_pm_inbox`'s status line, with its singular and its comma.
fn count_line(rows: usize, unread: usize) -> String {
    format!(
        "{rows} conversation{}{}",
        if rows == 1 { "" } else { "s" },
        if unread == 0 {
            String::new()
        } else {
            format!(", {unread} unread")
        }
    )
}

/// Say something on the inbox's own status line. Overwritten by the next
/// [`refresh_inbox`], deliberately: what is worth keeping is in the state.
pub fn set_inbox_status(ui: &mut Ui, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), IN_STATUS) {
        l.set_text(text.to_string());
    }
}

/// The conversation behind a row of the inbox **as it was last drawn**.
///
/// `None` for the `(no conversations yet)` placeholder and for any index past
/// the end, which is what a click on empty space gives.
pub fn row_at(row: usize) -> Option<(ServerId, u32)> {
    SHOWN.with(|s| s.borrow().get(row).copied())
}

/// One event that belongs to the inbox.
pub fn on_inbox_event(ui: &mut Ui, states: &[ServerState], e: &Event) -> Action {
    match (&e.kind, e.id) {
        // Double-click a row, or press the button. `pm_open_thread`, whose
        // status line for a miss is kept.
        (EventKind::Activated(i), IN_LIST) => open_row(Some(*i)),
        (EventKind::Clicked, IN_OPEN) => open_row(selected_row(ui)),
        (EventKind::Clicked, IN_NEW) => Action::New,
        (EventKind::Clicked, IN_CLOSE) => Action::Close(WIN),
        // Name the whole thing in the status line: 120 px of column is not
        // many characters of nickname, and with two servers connected the row
        // cannot say which one it is on without crowding out the name.
        (EventKind::Selected(i), IN_LIST) => {
            if let Some((s, uid)) = row_at(*i) {
                if let Some(st) = states.iter().find(|x| x.id == s) {
                    let line = format!("{} on {}", name_of(st, uid), server_label(st));
                    set_inbox_status(ui, &line);
                }
            }
            Action::None
        }
        _ => Action::None,
    }
}

fn selected_row(ui: &Ui) -> Option<usize> {
    ui.windows()
        .window(WIN)
        .and_then(|w| find(&w.content, IN_LIST))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.selected())
}

fn open_row(row: Option<usize>) -> Action {
    match row.and_then(row_at) {
        Some((server, user)) => Action::Open { server, user },
        // `pm_open_thread`'s wording.
        None => Action::Status("select a conversation".to_string()),
    }
}

// =============================================================================
// One conversation
// =============================================================================

/// Build the window for one correspondent; returns its id.
///
/// `slot` comes from `ServerState::pm_slot_alloc` and is what the ids are made
/// from; `uid` is who it is with. Both are passed rather than one derived from
/// the other, because at the moment of opening the caller has just allocated
/// the slot and the derivation would be a lookup of a value it is holding.
///
/// `nth` is how many conversations have been opened this run, for the stagger.
///
/// The keyboard goes to the box straight away: a message window that makes you
/// click before you can type is a message window that feels broken, and
/// `add_window` deliberately does not guess where focus belongs.
pub fn open(
    ui: &mut Ui,
    st: &ServerState,
    uid: u32,
    slot: usize,
    nth: usize,
    ev: &mut Vec<Event>,
) -> WidgetId {
    let id = ids::pm_win(st.id, slot);
    if ui.windows().window(id).is_some() {
        ui.windows_mut().raise_window(id, ev);
        refresh(ui, id, st, slot);
        return id;
    }
    let th = ui.theme().clone();
    let off = STAGGER * (nth % STAGGER_WRAP) as i32;
    let live = matches!(st.link, LinkState::Up);
    let mut win = Window::new(
        id,
        Rect::new(CONV_X + off, CONV_Y + off, CONV_W, CONV_H),
        conversation_title(&name_of(st, uid), live),
    );
    win.min_w = CONV_MIN_W;
    win.min_h = CONV_MIN_H;

    // Headerless, one column: a transcript is prose, not a table, and
    // `ListView` only filters lists that have headers for that reason.
    let list = ListView::new(
        id + C_LIST,
        CONV_LIST,
        vec![Column::new("", CONV_LIST.w - kdx_ui::widgets::Scrollbar::W - 8)],
        &th,
    )
    .headers(false);

    // One line that grows to four when you ask for a newline — the shape every
    // messenger has, and `pm_conversation_window`'s own `on_grow`.
    let entry = TextArea::new(
        id + C_ENTRY,
        Rect::new(CONV_ENTRY_X, 0, CONV_ENTRY_W, th.row_h + 6),
    )
    .submit_on_enter(true)
    .report_growth(true);

    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(list));
        c.add(Box::new(entry));
        c.add(Box::new(
            Button::new(
                id + C_SEND,
                Point::new(CONV_SEND_X, 0),
                CONV_SEND_W,
                "Send",
                &th,
            )
            .default(true),
        ));
        c.add(Box::new(Button::new(
            id + C_CLOSE,
            Point::new(GAP, CONV_BUTTON_Y),
            80,
            "Close",
            &th,
        )));
        c.add(Box::new(
            Label::new(
                id + C_STATUS,
                Point::new(CONV_STATUS_X, CONV_STATUS_Y),
                "",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(CONV_W - CONV_STATUS_X - 10),
        ));
    }

    let id = ui.windows_mut().add_window(win);
    // The entry's y is written by `fit` and not by a constant, so it is in one
    // place for the design size, for a resize and for a box that has grown.
    if let Some(w) = ui.windows_mut().window_mut(id) {
        fit(w, st.id, slot);
    }
    ui.windows_mut().set_focus(Some(id + C_ENTRY));
    refresh(ui, id, st, slot);
    id
}

/// Is this conversation on screen?
pub fn is_open(ui: &Ui, server: ServerId, slot: usize) -> bool {
    ui.windows().window(ids::pm_win(server, slot)).is_some()
}

/// Copy one thread onto its window. A no-op when the window is not there.
///
/// The `window_mut` is the only "is it on screen?" test, and everything above
/// it — the thread, the count, the log — has already happened in
/// `state::apply`. This is the property the module comment is about: there is
/// no path by which the absence of this window could lose a message.
///
/// The status **label is left alone**, deliberately: it carries `"sent"` or
/// `"not connected"`, which belong to the last thing the person did and not to
/// the state. Anything worth keeping goes in the title or the transcript.
pub fn refresh(ui: &mut Ui, win: WidgetId, st: &ServerState, slot: usize) {
    let Some(uid) = uid_of(st, slot) else {
        return;
    };
    let live = matches!(st.link, LinkState::Up);
    let title = conversation_title(&name_of(st, uid), live);
    let rows = thread_cells(st, uid);

    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    w.title = title;
    let c = w.content_mut();

    if let Some(lv) = widget_mut::<ListView>(c, win + C_LIST) {
        // Stick to the bottom, but only when we were already there — the same
        // rule `serverwin::set_chat_rows` follows, and the same reason:
        // yanking a reader who has scrolled up back to the end every time
        // anybody says anything is how you cannot read the thing you scrolled
        // up to read. `refresh_pm_thread`'s unconditional `scroll_to_bottom()`
        // is the Python's, and two transcripts in one client that behave
        // differently on a new line would be worse than either rule.
        let at_bottom = lv.top() + lv.visible_rows() >= lv.view().len() as i32;
        let styles: Vec<RowStyle> = rows.iter().map(|(_, s)| s.clone()).collect();
        let cells: Vec<Vec<Cell>> = rows
            .iter()
            .map(|(t, _)| vec![Cell::from(t.as_str())])
            .collect();
        lv.set_rows(cells, styles);
        if at_bottom {
            lv.scroll_to_bottom();
        }
    }
    // A dead link cannot carry a 300, so the two things that would try are
    // turned off. `Button` honours `enabled`; `TextArea` does NOT (kdx-ui's
    // `list.rs`, named in the report), so `send` repeats the refusal by hand
    // and this flag is what it reads.
    if let Some(b) = widget_mut::<Button>(c, win + C_SEND) {
        b.base_mut().enabled = live;
    }
    if let Some(t) = widget_mut::<TextArea>(c, win + C_ENTRY) {
        t.base_mut().enabled = live;
    }
}

/// The thread's rows, clipped for drawing.
///
/// The rows were wrapped and styled when the message arrived, so this is a copy
/// and not a re-render — re-wrapping per paint is the loop app contract §4.3
/// forbids.
///
/// It still **clips**, and that is not belt-and-braces. A nickname is a `u16be`
/// string, the first row of a message is `"<who>: "` plus what they said, and
/// `ListView`'s `fit_text` measures the whole cell before it bisects. One
/// 65,535-byte nickname would therefore cost 65 kB of glyph advances per row
/// per paint, for as long as the window is open. Clipping here means no row
/// this window draws is longer than [`CLIP_CELL`], whoever composed it.
///
/// `plain_upto` is re-clamped to the clipped row: it counts the CHARACTERS of
/// the `"<who>: "` prefix that keep the plain colour, and a prefix longer than
/// what survived the clip would style nothing at all. `ListView` clamps it too;
/// doing it here as well means the value that leaves this function is true of
/// the string beside it.
fn thread_cells(st: &ServerState, uid: u32) -> Vec<(String, RowStyle)> {
    let Some(lines) = st.pm_threads.get(&uid) else {
        return Vec::new();
    };
    lines
        .iter()
        .map(|(t, s)| {
            let text = text::clip(t, CLIP_CELL);
            let mut style = s.clone();
            style.plain_upto = style.plain_upto.min(text.chars().count());
            (text, style)
        })
        .collect()
}

/// Put one line in this conversation's own status label.
pub fn set_status(ui: &mut Ui, win: WidgetId, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    set_status_in(w, win, text);
}

/// The same, for a caller that is already holding the window — which `send` is,
/// because it has to refuse and write the refusal without letting go.
fn set_status_in(w: &mut Window, win: WidgetId, text: &str) {
    if let Some(l) = widget_mut::<Label>(w.content_mut(), win + C_STATUS) {
        l.set_text(text.to_string());
    }
}

// =============================================================================
// Geometry
// =============================================================================

/// Answer a `WindowResized` by fixing what [`Window::reflow`] cannot know.
///
/// Reflow has already run — the toolkit calls it from `Window::resize`, before
/// the event is emitted — and it has done everything that follows from "the
/// transcript is the main area". What does not follow from that is the entry's
/// height: reflow keeps a child's current height and puts it back at its design
/// y plus the frame's growth, so a four-line box ends up four lines tall with a
/// one-line box's top, and its bottom over the Close button.
pub fn relayout(ui: &mut Ui, win: WidgetId) {
    let Some(server) = ids::server_of(win) else {
        return;
    };
    let Some(slot) = ids::pm_slot_of(win) else {
        return;
    };
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    fit(w, server, slot);
}

/// The entry grew or shrank: `EventKind::Grew(n)` from a box that reports it.
///
/// `entry.on_grow`'s `h = THEME.row_h * min(n, 4) + 6`, ported — and then the
/// box is anchored by its BOTTOM rather than its top, which the Python does not
/// do. In its window the box grows down over the buttons beneath it; in ours it
/// would grow past the bottom edge, where the content clip cuts the line you
/// are typing in half. Growing upwards into the transcript costs three rows of
/// scrollback, which are still there, and keeps the caret on screen — which is
/// the whole point of a box that grows.
pub fn on_grew(ui: &mut Ui, server: ServerId, slot: usize, rows: usize) {
    let th = ui.theme().clone();
    let win = ids::pm_win(server, slot);
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let h = th.row_h * rows.clamp(1, MAX_ENTRY_ROWS) as i32 + 6;
    if let Some(t) = widget_mut::<TextArea>(w.content_mut(), win + C_ENTRY) {
        t.base_mut().rect.h = h;
    }
    fit(w, server, slot);
}

/// Place the entry against the bottom and give the transcript what is left.
///
/// Everything is measured from the content panel's height, so calling this
/// twice changes nothing the second time. `Window::reflow` has already set
/// every x and every width; this only ever writes heights and two y values.
fn fit(w: &mut Window, server: ServerId, slot: usize) {
    let win = ids::pm_win(server, slot);
    let content_h = w.content_mut().base().rect.h;
    let content_w = w.content_mut().base().rect.w;
    let c = w.content_mut();

    // The bottom row's WIDTHS are written here too, and that is a deliberate
    // exception to "reflow has already set every x and every width".
    //
    // `Window::reflow` moves a child that is below the main area down by `dh`
    // and grows it by `dw` only when its right edge lines up with the main
    // area's to within 8 px. The entry stops 86 px short of the transcript's
    // right edge — the Send button is in that gap — so the entry never grows,
    // and Send, whose right edge DOES line up, is grown by `dw`. Dragging the
    // window narrower makes `dw` negative: at `min_w` the Send button's width
    // came out at -40 and it disappeared from the window entirely, which is
    // what `captures/rust10/gui-pm-narrow.png` showed before this. Deriving
    // both from the content panel's width is idempotent and cannot go negative.
    let send_w = CONV_SEND_W.min((content_w - 3 * GAP) / 2).max(MIN_SEND_W);
    let send_x = (content_w - GAP - send_w).max(CONV_ENTRY_X + MIN_ENTRY_W + GAP);
    let entry_w = (send_x - GAP - CONV_ENTRY_X).max(MIN_ENTRY_W);

    let want_h = find(&*c, win + C_ENTRY)
        .map(|t| t.base().rect.h)
        .unwrap_or(BASE_ENTRY_H);
    // The floor keeps the transcript from being squeezed out of existence by a
    // tall box in a short window; the box loses instead, because you can still
    // see what you are typing in a box that is one line short.
    //
    // **And the box really does lose: it is SHRUNK, not merely moved up.**
    // Moving it alone is what the first version did, and
    // `captures/rust10/gui-pm-narrow.png` is what that looked like — a
    // four-line box in a window dragged to `min_h` sat on top of the Close
    // button with the line being typed cut off by the window's edge. The room
    // between the transcript's floor and the buttons is what there is, so the
    // height is clamped to it and never below one line. A box that has been
    // clamped grows back on the next `Grew`, which is the next keystroke.
    let room = content_h - BOTTOM_RESERVE - (CONV_LIST.y + MIN_LIST_H + GAP);
    let entry_h = want_h.min(room.max(BASE_ENTRY_H));
    let entry_y = (content_h - BOTTOM_RESERVE - entry_h).max(CONV_LIST.y + MIN_LIST_H + GAP);
    let list_h = (entry_y - GAP - CONV_LIST.y).max(MIN_LIST_H);

    if let Some(t) = widget_mut::<TextArea>(c, win + C_ENTRY) {
        let r = &mut t.base_mut().rect;
        r.x = CONV_ENTRY_X;
        r.y = entry_y;
        r.w = entry_w;
        r.h = entry_h;
    }
    if let Some(b) = widget_mut::<Button>(c, win + C_SEND) {
        // Beside the box and level with its TOP, so a box that has grown to
        // four lines does not leave the button floating in the middle of it.
        let r = &mut b.base_mut().rect;
        r.x = send_x;
        r.y = entry_y;
        r.w = send_w;
    }
    if let Some(lv) = widget_mut::<ListView>(c, win + C_LIST) {
        lv.base_mut().rect.h = list_h;
        // The scrollbar is a child at a fixed offset inside the list's own
        // rect, so it does not follow a height written straight into that rect.
        // `on_stretch(0, 0)` is the toolkit's own "you moved me, fix your bar".
        lv.on_stretch(0, 0);
        // Unconditionally, unlike `refresh`: a resize or a grown box is the
        // person's own doing, and what they want to see afterwards is the end.
        // It could not be conditional even if that were wanted — reflow has
        // already changed the list's height, so "were we showing the last row?"
        // can no longer be asked.
        lv.scroll_to_bottom();
    }
}

// =============================================================================
// Events
// =============================================================================

/// One event that belongs to conversation `slot` on `st`'s server.
///
/// The shell routes here on [`ids::pm_slot_of`], so `slot` is this window's and
/// `st` is the state of the server it belongs to.
pub fn on_event(ui: &mut Ui, st: &ServerState, slot: usize, e: &Event) -> Action {
    let win = ids::pm_win(st.id, slot);
    match (&e.kind, e.id) {
        (EventKind::Clicked, id) if id == win + C_SEND => send(ui, st, slot),
        (EventKind::Submitted, id) if id == win + C_ENTRY => send(ui, st, slot),
        (EventKind::Grew(n), id) if id == win + C_ENTRY => {
            on_grew(ui, st.id, slot, *n);
            Action::None
        }
        (EventKind::Clicked, id) if id == win + C_CLOSE => Action::Close(win),
        _ => Action::None,
    }
}

/// Take what is typed and hand it up, leaving the box empty and one line tall.
///
/// `pm_conversation_window`'s inner `send`: strip it, drop it if it is empty,
/// clear the box and put its height back. The height is reset here as well as
/// from the `Grew(1)` that follows, because the `Grew` is only reported from
/// the next paint and the box would be four lines of nothing until then.
fn send(ui: &mut Ui, st: &ServerState, slot: usize) -> Action {
    let win = ids::pm_win(st.id, slot);
    let th = ui.theme().clone();
    let Some(uid) = uid_of(st, slot) else {
        return Action::None;
    };
    let body;
    {
        let Some(w) = ui.windows_mut().window_mut(win) else {
            return Action::None;
        };
        // Whether the box refuses is read before it is borrowed mutably, so
        // the refusal below can write the status label on the same window.
        let enabled = find(&*w.content_mut(), win + C_ENTRY)
            .map(|t| t.base().enabled)
            .unwrap_or(false);
        // `TextArea` does not test `Base::enabled` anywhere — `Button` honours
        // it and the text widgets do not — so a link that has gone down leaves
        // a box you can still type into. Refusing here is what keeps the typing
        // out of a socket that is not there. The one-line fix belongs in
        // `kdx-ui/src/list.rs` and is named in the report; `serverwin::send`
        // already repeats this same refusal for the same reason.
        if !enabled {
            set_status_in(w, win, "not connected");
            return Action::None;
        }
        let Some(t) = widget_mut::<TextArea>(w.content_mut(), win + C_ENTRY) else {
            return Action::None;
        };
        body = t.text().trim().to_string();
        t.set_text("");
        t.base_mut().rect.h = th.row_h + 6;
        fit(w, st.id, slot);
    }
    if body.is_empty() {
        return Action::None;
    }
    Action::Send {
        server: st.id,
        user: uid,
        text: body,
    }
}

// =============================================================================
// Tests
// =============================================================================
//
// What is here is what needs no window on a screen: the pure functions and the ordering.
// Everything that needs a click, a window or an injected 301 is in
// `tests/pm_and_icons.rs`, which drives the real `Ui` and the real
// `Client::on_frame` — app contract §7's own rule, and `kdx_gui.py`'s selftest's
// lesson: *"driving `on_select` directly proves the handler works and nothing
// about whether a click reaches it."*

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_ui::list::RowStyle;

    fn state(id: ServerId, name: &str) -> ServerState {
        let mut st = ServerState::new(id, "127.0.0.1", 10600 + id as u16);
        st.name = name.to_string();
        st.link = LinkState::Up;
        st
    }

    fn say(st: &mut ServerState, uid: u32, line: &str) {
        st.pm_threads
            .entry(uid)
            .or_default()
            .push((line.to_string(), RowStyle::default()));
    }

    /// The whole reason the inbox is ordered at all: a message that arrived is
    /// at the top, whichever server it came from.
    #[test]
    fn a_conversation_with_unread_messages_is_first() {
        let mut a = state(1, "Board A");
        say(&mut a, 7, "seven: hello");
        say(&mut a, 9, "nine: hello");
        a.pm_unread.insert(9, 2);
        let rows = inbox_rows(&[a]);
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].user, rows[0].unread), (9, 2));
        assert_eq!((rows[1].user, rows[1].unread), (7, 0));
    }

    /// And it spans servers, which is what makes it the client's inbox rather
    /// than one connection's.
    #[test]
    fn the_inbox_spans_every_server() {
        let mut a = state(1, "Board A");
        let mut b = state(2, "Board B");
        say(&mut a, 7, "seven: from A");
        say(&mut b, 7, "seven: from B");
        b.pm_unread.insert(7, 1);
        let rows = inbox_rows(&[a, b]);
        assert_eq!(rows.len(), 2);
        // Unread first, and the two rows are told apart by their server —
        // both conversations are with user id 7.
        assert_eq!((rows[0].server, rows[0].user), (2, 7));
        assert!(rows[0].who.contains("Board B"), "{}", rows[0].who);
        assert_eq!((rows[1].server, rows[1].user), (1, 7));
        assert!(rows[1].who.contains("Board A"), "{}", rows[1].who);
    }

    /// [`name_of`] must answer exactly what `state::user_name` answers, for
    /// every case it has: a name, an empty name, and a user who has left the
    /// server between speaking and being drawn. It exists only to avoid copying
    /// 65 kB to keep 256 of it, and a shortcut that changed the answer would be
    /// a different feature.
    #[test]
    fn a_missing_user_is_named_the_same_way_state_names_them() {
        let mut a = state(1, "A");
        a.users = vec![
            UserRecord {
                user_id: 7,
                name: "wren".into(),
                ..Default::default()
            },
            UserRecord {
                user_id: 8,
                name: String::new(),
                ..Default::default()
            },
        ];
        for uid in [7, 8, 9] {
            assert_eq!(
                name_of(&a, uid),
                text::clip(&a.user_name(uid), CLIP_CELL),
                "user {uid}"
            );
        }
        // And the copy it exists to avoid does not happen: 65 535 characters in
        // gives 256 and an ellipsis out, exactly as clipping the copy would.
        a.users.push(UserRecord {
            user_id: 10,
            name: "n".repeat(65_535),
            ..Default::default()
        });
        let n = name_of(&a, 10);
        assert_eq!(n.chars().count(), CLIP_CELL + 1);
        assert!(n.ends_with('…'));
    }

    /// One server is the common case and gets the Python's plain name: there is
    /// nothing to disambiguate and 120 px of column is not many characters.
    #[test]
    fn one_server_does_not_crowd_the_who_column() {
        let mut a = state(1, "Board A");
        say(&mut a, 7, "seven: hello");
        let rows = inbox_rows(&[a]);
        assert_eq!(rows[0].who, "user 7");
    }

    /// The lamp is a property of the whole client. `unread_messages`, ported.
    #[test]
    fn unread_is_summed_over_every_server() {
        let mut a = state(1, "A");
        let mut b = state(2, "B");
        a.pm_unread.insert(7, 3);
        b.pm_unread.insert(7, 1);
        b.pm_unread.insert(8, 5);
        assert_eq!(unread_total(&[a.clone(), b.clone()]), 9);
        assert_eq!(unread_total(&[]), 0);
        a.pm_unread.clear();
        b.pm_unread.clear();
        assert_eq!(unread_total(&[a, b]), 0);
    }

    /// `_fill_pm_inbox`'s singular and its comma.
    #[test]
    fn the_count_line_is_the_pythons() {
        assert_eq!(count_line(0, 0), "0 conversations");
        assert_eq!(count_line(1, 0), "1 conversation");
        assert_eq!(count_line(1, 1), "1 conversation, 1 unread");
        assert_eq!(count_line(4, 9), "4 conversations, 9 unread");
    }

    /// A 65,535-byte nickname is what §6.1 permits, and the title bar measures
    /// whatever it is given on every paint.
    #[test]
    fn a_huge_nickname_never_reaches_the_title_bar() {
        let huge = "n".repeat(65_535);
        let t = conversation_title(&huge, true);
        assert!(t.chars().count() <= CLIP_TITLE + "Message:  ".len());
        assert!(t.ends_with('…'), "{t}");
        assert_eq!(
            conversation_title("wren", false),
            "Message: wren (disconnected)"
        );
    }

    /// Nor a cell. The same string arrives as a `who` and as a `last`.
    #[test]
    fn a_huge_nickname_never_reaches_a_cell() {
        let mut a = state(1, "A");
        let huge = "y".repeat(70_000);
        say(&mut a, 7, &huge);
        let rows = inbox_rows(&[a]);
        assert!(rows[0].last.chars().count() <= CLIP_CELL + 1);
        assert!(rows[0].last.ends_with('…'));
    }

    /// And nor does a row of the transcript — which is the one that would cost
    /// a measurement per paint for as long as the window stayed open.
    #[test]
    fn a_huge_row_is_clipped_and_keeps_its_prefix_honest() {
        let mut a = state(1, "A");
        let long = format!("{}: {}", "w".repeat(400), "x".repeat(9_000));
        a.pm_threads.entry(7).or_default().push((
            long,
            RowStyle {
                plain_upto: 402,
                ..RowStyle::default()
            },
        ));
        let rows = thread_cells(&a, 7);
        let n = rows[0].0.chars().count();
        assert!(n <= CLIP_CELL + 1, "{n}");
        // The prefix outlived the clip, so `plain_upto` may not claim more
        // characters than the row has.
        assert!(rows[0].1.plain_upto <= n);
    }

    /// `pm_compose_window`'s fallback, including the two refusals.
    #[test]
    fn new_picks_the_selected_user_and_never_yourself() {
        let users = vec![
            UserRecord {
                user_id: 5,
                name: "me".into(),
                ..Default::default()
            },
            UserRecord {
                user_id: 6,
                name: "them".into(),
                ..Default::default()
            },
        ];
        assert_eq!(choose_target(&users, Some(1), Some(5)), Ok(6));
        assert!(choose_target(&users, Some(0), Some(5))
            .unwrap_err()
            .contains("you"));
        assert!(choose_target(&users, None, Some(5))
            .unwrap_err()
            .contains("User List"));
        // A row index past the end is a click on empty space, not a person.
        assert!(choose_target(&users, Some(9), Some(5)).is_err());
        // With no id of our own known yet, nothing is excluded — a guest is
        // never user 1 on a busy server and guessing one would be worse.
        assert_eq!(choose_target(&users, Some(0), None), Ok(5));
    }

    /// A log file written before the clip existed — or by the Python, or by
    /// hand — can hold a 65,535-byte nickname, and a replay wraps every line of
    /// it. This is the measured freeze, as a bound: before [`replay_rows`]
    /// clipped, this took **19.1 s**.
    #[test]
    fn a_log_written_by_an_older_build_cannot_freeze_the_replay() {
        let mut m = Measurer::new(1.0);
        let th = kdx_ui::theme::Theme::default();
        let entries: Vec<store::Entry> = (0..8)
            .map(|i| store::Entry {
                when: "2026-08-23T18:40:00Z".to_string(),
                kind: crate::store::LogKind::Msg,
                who: "n".repeat(65_535),
                text: format!("x{}", "y".repeat(40_000 + i)),
            })
            .collect();
        let t = std::time::Instant::now();
        let rows = replay_rows(&mut m, &th, &entries, DEFAULT_LOG_W);
        let took = t.elapsed();
        assert!(!rows.is_empty());
        // A regression bound, not a benchmark — and it has to survive a loaded
        // machine. At 2 s this failed inside `cargo test --workspace` while
        // passing on its own, because the suite runs tests in parallel and one
        // of them was spending a minute in a deliberately quadratic reference
        // implementation. A wall-clock assertion competing for a core is a
        // flaky test, and a flaky test is worse than none: it teaches people to
        // re-run the suite instead of reading it.
        //
        // Ten seconds still catches what this guards. The defect was 19.1 s for
        // ONE line and quadratic in the line, so eight of them unclipped is
        // minutes; there is no load on this machine that puts a correct
        // implementation within an order of magnitude of the bound.
        assert!(
            took < std::time::Duration::from_secs(10),
            "replaying eight oversized lines took {took:?}"
        );
        // And no row is longer than what the clip allows plus the wrapper's own
        // fold, which is what stops `fit_text` measuring 65 kB per paint.
        for (t, _) in &rows {
            assert!(t.chars().count() <= CLIP_CELL + 32, "{}", t.chars().count());
        }
    }

    /// The history file is named after the person, and the SERVER half of the
    /// path is the address — which is `store::history_key`'s job and is
    /// asserted where it is used.
    #[test]
    fn the_log_target_is_the_pythons() {
        assert_eq!(log_target("wren"), "pm-wren");
        assert_eq!(log_target("user 41"), "pm-user 41");
    }

    /// Opening a conversation is what marks it read, and asking twice is not
    /// an error.
    #[test]
    fn marking_read_is_idempotent() {
        let mut a = state(1, "A");
        a.pm_unread.insert(7, 4);
        assert!(mark_read(&mut a, 7));
        assert!(!mark_read(&mut a, 7));
        assert_eq!(a.pm_unread.get(&7), None);
    }

    /// Every id this window uses belongs to its own server and its own slot,
    /// which is what stops one conversation writing into another's.
    #[test]
    fn a_conversations_ids_are_its_own() {
        for (s, slot) in [(1, 0), (1, 1), (2, 0), (7, 127)] {
            let w = ids::pm_win(s, slot);
            for off in [C_LIST, C_ENTRY, C_SEND, C_CLOSE, C_STATUS] {
                assert_eq!(ids::server_of(w + off), Some(s));
                assert_eq!(ids::pm_slot_of(w + off), Some(slot));
                assert!(!owns(w + off), "a conversation is not the inbox");
            }
        }
        assert!(owns(WIN) && owns(IN_LIST) && owns(IN_STATUS));
    }
}
