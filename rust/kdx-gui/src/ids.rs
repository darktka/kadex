//! Every [`WidgetId`] and every menu action the client uses, in one table.
//!
//! **Nothing here allocates.** A widget id is a pure function of *(window,
//! slot)*, computed with arithmetic at the point of use, so there is no map
//! from a window to its widgets that could go stale, no counter whose value
//! depends on the order windows were opened in, and no id that means one thing
//! in one frame and another in the next. `ids::chat_log(3)` is the same number
//! in every function of every file for the whole run, and
//! [`server_of`]/[`slot_of`] read it back.
//!
//! # Why ids have to be unique across the whole desktop
//!
//! [`kdx_ui::window::Desktop::window_of`] finds the window that owns a focused
//! widget by scanning **every** window's tree for the id. Two windows that
//! reused a number would route each other's keystrokes. So the ranges below do
//! not overlap, and the per-server block is strided rather than packed.
//!
//! # The ceiling
//!
//! Application ids are anything below [`RESERVED_ID_BASE`]; the toolkit's own
//! (scrollbars, title-bar buttons, menus) live at or above it. The server block
//! starts at `0x0100_0000` and strides `0x0001_0000`, so [`MAX_SERVERS`]
//! connections fit in one run before it would reach the reserved range. That is
//! checked in [`server_win`] rather than assumed — "nobody will open a
//! thousand connections" is exactly the shape of unvaried assumption this
//! project has been bitten by, and an id that silently collides with a
//! scrollbar's is a bug nobody would find from the symptom.
//!
//! Ported from `impl/kdx_gui.py` only in *what the widgets are*; the Python has
//! no id space at all, because Tk widgets are objects and the windows hold
//! references to them. The numbering is this port's own and is invented here.

use kdx_ui::window::{menu_action, RESERVED_ID_BASE};
use kdx_ui::WidgetId;

use crate::session::ServerId;

// =============================================================================
// The client's own windows — one block each
// =============================================================================

/// The button bar. `impl/kdx_gui.py::Sidebar`.
pub const SIDEBAR_WIN: WidgetId = 0x0001_0000;
/// The `K D X` wordmark.
pub const SB_LOGO: WidgetId = SIDEBAR_WIN + 0x01;
/// The server picker, whose text is `menu::server_button_text`.
pub const SB_SERVER: WidgetId = SIDEBAR_WIN + 0x02;
/// The one line of status under the buttons.
pub const SB_STATUS: WidgetId = SIDEBAR_WIN + 0x03;
/// The indicator lamp over the Messages button.
pub const SB_LAMP: WidgetId = SIDEBAR_WIN + 0x04;
/// `SB_ITEM + i` for `i` in `0..SIDEBAR_ITEMS.len()`.
pub const SB_ITEM: WidgetId = SIDEBAR_WIN + 0x10;

/// The connect box. Its children are `CONNECT_WIN + 0x01..`, named in
/// `connect.rs` — one file builds them and one file reads them, so a second set
/// of names here would be a second thing to keep in step.
pub const CONNECT_WIN: WidgetId = 0x0002_0000;
/// The address book.
pub const BOOK_WIN: WidgetId = 0x0003_0000;
/// The one-entry editor the book opens over itself.
pub const BOOK_EDIT_WIN: WidgetId = 0x0004_0000;

// =============================================================================
// The sidebar's buttons
// =============================================================================

/// The ten buttons, in order — `impl/kdx_gui.py::SIDEBAR_ITEMS`, ported
/// verbatim including the ones this slice cannot do yet.
///
/// The deferred ones stay in the bar **because the bar is the look**: the
/// vendor client's left edge is this column of ten, and a client missing four
/// of them is visibly a different program. Pressing one sets the status line to
/// `"<name>: a later slice"`, which is honest and takes two lines, and
/// `menu::DEFERRED` carries the seam each one attaches to.
pub const SIDEBAR_ITEMS: [&str; 10] = [
    "Commands",
    "Connect...",
    "Address Book",
    "Messages",
    "File Transfers",
    "File Browser",
    "Chat",
    "News",
    "User List",
    "Exit",
];

/// The id of the `i`-th sidebar button.
pub fn sb_item(i: usize) -> WidgetId {
    SB_ITEM + i as WidgetId
}

/// Which sidebar button, if this is one.
pub fn sb_item_of(id: WidgetId) -> Option<usize> {
    let n = id.checked_sub(SB_ITEM)? as usize;
    (n < SIDEBAR_ITEMS.len()).then_some(n)
}

// =============================================================================
// One block per connection
// =============================================================================

/// Server `s` owns `SERVER_BASE + s * SERVER_STRIDE ..= + 0xFFFF`.
pub const SERVER_BASE: WidgetId = 0x0100_0000;
/// See [`SERVER_BASE`]. 65 536 ids per connection is far more than a window
/// needs; the room is for the deferred per-server windows (§9), which take slot
/// blocks of their own rather than a second base.
pub const SERVER_STRIDE: WidgetId = 0x0001_0000;

/// The most connections one run may open before the block would run out.
///
/// Not a limit on how many servers exist: it is how many times [`crate::shell`]
/// may increment its id counter, which never decreases and never reuses (see
/// [`ServerId`]). At one connection a second it is over four minutes of
/// nothing but connecting.
pub const MAX_SERVERS: ServerId = 0x3FF;

/// The window itself.
///
/// # Panics
///
/// Above [`MAX_SERVERS`]. The alternative is an id that overlaps another
/// server's block or the toolkit's reserved range, and a wrong window quietly
/// receiving another server's chat is worse than a stop. `shell` checks the
/// counter before it calls this, so reaching the panic means the check was
/// removed.
pub fn server_win(s: ServerId) -> WidgetId {
    assert!(
        s <= MAX_SERVERS,
        "server id {s} is past the {MAX_SERVERS} the widget id space holds"
    );
    SERVER_BASE + s * SERVER_STRIDE
}

/// The chat transcript.
pub fn chat_log(s: ServerId) -> WidgetId {
    server_win(s) + 0x02
}

/// The server's user list (101/102/103/104), not the room's membership.
pub fn user_list(s: ServerId) -> WidgetId {
    server_win(s) + 0x01
}

/// The box you type into.
pub fn chat_entry(s: ServerId) -> WidgetId {
    server_win(s) + 0x03
}

/// The Send button.
pub fn send_btn(s: ServerId) -> WidgetId {
    server_win(s) + 0x04
}

/// The window's own status line.
pub fn srv_status(s: ServerId) -> WidgetId {
    server_win(s) + 0x05
}

/// Which server a widget belongs to, if it belongs to one.
///
/// This is the whole of the client's event routing: a click anywhere inside
/// server 3's window answers `Some(3)` without a search of any kind, which is
/// what makes `shell::on_event` a match rather than a lookup.
pub fn server_of(id: WidgetId) -> Option<ServerId> {
    if id < SERVER_BASE {
        return None;
    }
    let s = (id - SERVER_BASE) / SERVER_STRIDE;
    (s <= MAX_SERVERS).then_some(s)
}

/// Which slot within a server's block — 0 is the window, 1 the user list, and
/// so on.
///
/// **Total, including for an id [`server_of`] rejects**, and that is not
/// pedantry: the first version subtracted [`SERVER_BASE`] directly, which
/// *panics on overflow in a debug build* for every sidebar and connect-window
/// id in existence. Documenting a precondition is not the same as having one
/// the callers can see, and the answer for such an id is 0 — the same as a
/// window's — so a caller must ask [`server_of`] first either way.
pub fn slot_of(id: WidgetId) -> u32 {
    id.saturating_sub(SERVER_BASE) % SERVER_STRIDE
}

/// Whether an id is any per-server widget at all.
pub fn is_server_widget(id: WidgetId) -> bool {
    server_of(id).is_some()
}

// =============================================================================
// Menu actions
// =============================================================================

/// What a [`kdx_ui::widgets::MenuItem`]'s number means.
///
/// Everything here is at or above [`menu_action::APP_BASE`], because the
/// [`kdx_ui::window::Desktop`] acts on anything below it — Maximize, Minimize,
/// Close, the F1 switcher — and takes it **out of the event stream**. An action
/// numbered below that base would never reach the shell at all.
///
/// `menu.rs` builds every menu from these and [`crate::menu::decode`] turns one
/// back into a [`crate::menu::Command`]; the shell matches on the command and
/// never sees a number. The deferred items' numbers are `menu.rs`'s own, in a
/// block above this one.
pub mod act {
    use kdx_ui::window::menu_action::APP_BASE;

    /// Open (or raise) the connect window.
    pub const CONNECT: u32 = APP_BASE + 0x01;
    /// Open (or raise) the address book.
    pub const ADDRESS_BOOK: u32 = APP_BASE + 0x02;
    /// Hang up the active server.
    pub const DISCONNECT: u32 = APP_BASE + 0x03;
    /// Close the client — `Next::Exit` out of `on_frame`.
    pub const QUIT: u32 = APP_BASE + 0x04;
    /// Put the active server's 107 in its chat log.
    pub const SHOW_GREETING: u32 = APP_BASE + 0x05;
    /// Copy the chat row the context menu was opened on.
    pub const COPY_LINE: u32 = APP_BASE + 0x06;
    /// Empty the transcript on screen. Does **not** touch the history log.
    pub const CLEAR_CHAT: u32 = APP_BASE + 0x07;

    /// `SCALE + i` picks [`SCALES`]`[i]`.
    pub const SCALE: u32 = APP_BASE + 0x10;
    /// `PICK_SERVER + n` makes `servers[n]` the active one — an INDEX into the
    /// slice the menu was built from, not a [`crate::session::ServerId`].
    pub const PICK_SERVER: u32 = APP_BASE + 0x100;

    /// The five text sizes the Commands menu offers.
    ///
    /// An invention, and the reason is in the app contract's §9: the scaling
    /// seam is the one thing a screenshot can prove, and a 2x golden is cheap.
    /// The Python has the same setting in its Settings window as a number.
    /// Both ends are inside `kdx_ui::app`'s own `MIN_SCALE..=MAX_SCALE`, so
    /// nothing the menu offers can be refused.
    pub const SCALES: [f32; 5] = [0.75, 1.0, 1.25, 1.5, 2.0];
}

// The two ranges this file hands out must not meet the toolkit's, and the
// arithmetic that says so is cheap enough to do at compile time.
const _: () = assert!(SERVER_BASE + (MAX_SERVERS + 1) * SERVER_STRIDE < RESERVED_ID_BASE);
const _: () = assert!(BOOK_EDIT_WIN < SERVER_BASE);
const _: () = assert!(act::CONNECT >= menu_action::APP_BASE);
const _: () = assert!(act::SCALE + SCALES_LEN <= act::PICK_SERVER);
const SCALES_LEN: u32 = act::SCALES.len() as u32;

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The property the whole routing scheme rests on: every id belongs to at
    /// most one server, and reading it back gives that server.
    #[test]
    fn a_widget_id_names_exactly_one_server() {
        for s in [0, 1, 2, 7, 63, 255, MAX_SERVERS] {
            for id in [
                server_win(s),
                user_list(s),
                chat_log(s),
                chat_entry(s),
                send_btn(s),
                srv_status(s),
            ] {
                assert_eq!(server_of(id), Some(s), "id {id:#x}");
                assert!(is_server_widget(id));
            }
            assert_eq!(slot_of(server_win(s)), 0);
            assert_eq!(slot_of(chat_log(s)), 2);
            assert_eq!(slot_of(srv_status(s)), 5);
        }
    }

    /// Two servers share nothing, which is the only reason `refresh` for one
    /// cannot write into the other's window.
    #[test]
    fn no_two_servers_share_an_id() {
        let mut seen = std::collections::HashSet::new();
        for s in 0..64 {
            for id in [
                server_win(s),
                user_list(s),
                chat_log(s),
                chat_entry(s),
                send_btn(s),
                srv_status(s),
            ] {
                assert!(seen.insert(id), "{id:#x} was handed out twice");
            }
        }
    }

    /// Nothing the client builds may collide with the sidebar, the connect box,
    /// the book, or the toolkit's reserved range.
    #[test]
    fn the_fixed_windows_are_clear_of_everything_else() {
        let fixed = [
            SIDEBAR_WIN,
            SB_LOGO,
            SB_SERVER,
            SB_STATUS,
            SB_LAMP,
            CONNECT_WIN,
            BOOK_WIN,
            BOOK_EDIT_WIN,
        ];
        for id in fixed {
            assert!(server_of(id).is_none(), "{id:#x} decoded as a server");
            assert!(id < RESERVED_ID_BASE);
        }
        for i in 0..SIDEBAR_ITEMS.len() {
            assert_eq!(sb_item_of(sb_item(i)), Some(i));
            assert!(server_of(sb_item(i)).is_none());
        }
        // One past the end is not a sidebar button, which is what stops a
        // stray id from pressing "Exit".
        assert_eq!(sb_item_of(sb_item(SIDEBAR_ITEMS.len())), None);
        assert_eq!(sb_item_of(SIDEBAR_WIN), None);
    }

    /// The cap is real, not a comment. A server id past it must stop rather
    /// than fold into the next block.
    #[test]
    #[should_panic(expected = "widget id space")]
    fn a_server_past_the_cap_stops() {
        server_win(MAX_SERVERS + 1);
    }

    /// And [`server_of`] refuses the same range rather than answering with a
    /// number no server has.
    #[test]
    fn an_id_past_the_last_block_is_not_a_server_widget() {
        assert_eq!(server_of(RESERVED_ID_BASE), None);
        assert_eq!(server_of(SERVER_BASE - 1), None);
        assert_eq!(server_of(SERVER_BASE), Some(0));
    }

    /// And it answers rather than panicking. Every id below the server block
    /// — which is every id the sidebar, the connect box and the address book
    /// use — went through a subtraction that would overflow in a debug build.
    #[test]
    fn slot_of_is_total_over_every_id_this_client_builds() {
        for id in [
            0,
            SIDEBAR_WIN,
            SB_LAMP,
            sb_item(9),
            CONNECT_WIN,
            BOOK_WIN,
            BOOK_EDIT_WIN,
            SERVER_BASE - 1,
        ] {
            assert_eq!(slot_of(id), 0, "{id:#x}");
        }
    }

    /// Every action the shell can act on is above the base the Desktop stops
    /// at. Below it, the pick never arrives.
    #[test]
    fn every_action_is_in_the_applications_range() {
        let mut all = vec![
            act::CONNECT,
            act::ADDRESS_BOOK,
            act::DISCONNECT,
            act::QUIT,
            act::SHOW_GREETING,
            act::COPY_LINE,
            act::CLEAR_CHAT,
        ];
        all.extend((0..act::SCALES.len() as u32).map(|i| act::SCALE + i));
        all.push(act::PICK_SERVER);
        let mut seen = std::collections::HashSet::new();
        for a in all {
            assert!(a >= menu_action::APP_BASE, "{a:#x} is the Desktop's");
            assert!(seen.insert(a), "{a:#x} means two things");
        }
    }

    /// The sizes must all be ones the toolkit will accept, or a menu entry
    /// would silently do something other than what it says.
    #[test]
    fn every_offered_text_size_is_one_the_toolkit_allows() {
        use kdx_ui::app::{MAX_SCALE, MIN_SCALE};
        for s in act::SCALES {
            assert!((MIN_SCALE..=MAX_SCALE).contains(&s), "{s}");
        }
        // Sorted, because the menu prints them in this order and a tick beside
        // the wrong one is the kind of thing nobody reads carefully.
        assert!(act::SCALES.windows(2).all(|w| w[0] < w[1]));
        assert!(act::SCALES.contains(&1.0), "there must be a Normal");
    }
}
