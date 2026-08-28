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
//! # Why ids have to be unique across the whole client
//!
//! [`kdx_ui::window::WindowSet::window_of`] finds the window that owns a focused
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

use kdx_ui::widgets::MenuIcon;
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
/// The active server's §6.1a banner, drawn over the wordmark when it has one.
pub const SB_BANNER: WidgetId = SIDEBAR_WIN + 0x05;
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

// -----------------------------------------------------------------------------
// The global windows slice 7 adds
// -----------------------------------------------------------------------------
//
// GLOBAL means "not keyed by a connection", and each of these is global for a
// reason of its own rather than by default:
//
//   * Transfers spans servers because a transfer must outlive the control
//     window it was started from, and because one list of everything moving is
//     the thing a person opens the window to see.
//   * News spans servers because THE TREE IS WHAT FOR: one node per connection,
//     its groups under it. A per-server news window would be driven by whichever
//     server happened to be in front, which `news_refresh` says out loud is
//     wrong.
//   * Messages spans servers because a conversation is with a PERSON, and the
//     inbox is the one place a message that arrived for a background server can
//     be seen at all. That failure — a 301 for a server with no window silently
//     dropped — is the bug this whole feature exists to make impossible.
//   * NewsCompose is global because there is exactly one draft: two drafts with
//     one Post button between them is a way to send the wrong one.
//   * Identity is global because it is *our* name, colours and icon, which are
//     re-sent to every live session at once.
//
// The file browser and the upload dialog are deliberately NOT here: they are
// per-server, in the server's own block, and §5.1 gives the reason — the Python
// has one `self.path` for every connection, so a 401 from a background server
// overwrites the folder you are looking at.

/// Every transfer, up and down, on every server.
pub const TRANSFERS_WIN: WidgetId = 0x0005_0000;
/// The newsgroup tree, the post list and the reading pane.
pub const NEWS_WIN: WidgetId = 0x0006_0000;
/// The one draft — a new post or a reply.
pub const NEWS_COMPOSE_WIN: WidgetId = 0x0007_0000;
/// The inbox: one row per conversation, across every server.
pub const MESSAGES_WIN: WidgetId = 0x0008_0000;
/// Our own name, colours and icon.
pub const IDENTITY_WIN: WidgetId = 0x0009_0000;

// -----------------------------------------------------------------------------
// The three chat dialogs, and why all three are global
// -----------------------------------------------------------------------------
//
// Each of these is a form with one verb on it, and each is global for the same
// reason `NEWS_COMPOSE_WIN` is: **there is exactly one draft.** Two topic boxes
// with one Set button between them is a way to set the wrong room's topic, and
// two invite boxes are a way to invite the wrong person. Which room, and which
// person, is therefore not in the window's identity at all — it is remembered
// in `shell::Client` when the dialog is opened, exactly as `Context` remembers
// which file a menu was opened over.
//
// They are NOT keyed by connection either, for the same reason: a form that is
// on screen is a form somebody is filling in, and a second connection must not
// be able to replace its contents underneath them.

/// Name and description for a room that does not exist yet (217).
pub const NEW_ROOM_WIN: WidgetId = 0x000A_0000;
/// One line of topic for one room (209).
pub const TOPIC_WIN: WidgetId = 0x000B_0000;
/// Who to invite, or what to invite them to (211).
pub const INVITE_WIN: WidgetId = 0x000C_0000;

/// New Newsgroup and Edit Newsgroup — **one window, two verbs** (600 / 604).
///
/// Global for the three chat dialogs' reason above, and one id for both verbs
/// for `NEWS_COMPOSE_WIN`'s: the vendor's own dialog is the same four controls
/// either way (`captures/ng-edit.png`), the only difference is whether the
/// group id it carries is 0, and two of them open at once is two forms with one
/// Save button between them and a way to write the wrong group.
pub const NEWSGROUP_WIN: WidgetId = 0x000D_0000;

/// "Delete newsgroup X?" — the confirmation in front of a 601.
///
/// Its own window and not a mode of [`NEWSGROUP_WIN`]: it can be opened from
/// the tree with no edit in progress, and a confirmation that borrowed the
/// editor's window would throw away whatever was typed in it.
pub const NEWSGROUP_DELETE_WIN: WidgetId = 0x000E_0000;

// -----------------------------------------------------------------------------
// Slice 10's four: the file browser's writes (§7.3)
// -----------------------------------------------------------------------------
//
// Global, for the same reason the chat dialogs above are: each is a form with
// one verb on it and **there is exactly one draft**. Two rename boxes with one
// OK button between them is a way to rename the wrong file, and the browser a
// form was opened from is remembered in `shell::Client` rather than carried in
// the window's identity — exactly as `Context` remembers which file a menu was
// opened over.
//
// Which file, in particular, is a NAME resolved when the form opens and never
// a row: `files::Hit` says why, and a form outlives a listing by much longer
// than a menu does.

/// New Folder and Rename — **one window, two verbs** (402 / 411).
///
/// One id for both because the vendor's own arrangement is the same control
/// either way — a box with a name in it — and because two of them open at once
/// is two forms with one OK button between them. `newsgroup`'s New/Edit is the
/// same argument.
pub const FILE_NAME_WIN: WidgetId = 0x000F_0000;

/// Move and Make Alias — one window, two verbs (407 / 403).
///
/// §7.3 gives the two ONE request body, so a port that built two windows for
/// them would be inventing a difference the protocol does not have.
pub const FILE_DEST_WIN: WidgetId = 0x0010_0000;

/// "Move X to the Trash?" — the confirmation in front of a 405.
///
/// Its own window and not a mode of [`FILE_NAME_WIN`], for
/// [`NEWSGROUP_DELETE_WIN`]'s reason: a confirmation that borrowed the name
/// box would throw away whatever was typed in it.
pub const FILE_DELETE_WIN: WidgetId = 0x0011_0000;

/// File Search — a term, a results list, and the catalog the server needs
/// before it will answer (452 / 450, §7.9).
///
/// Not a form: it holds results and is meant to stay open beside the browser,
/// which is why it is the one window here that is resizable.
pub const FILE_SEARCH_WIN: WidgetId = 0x0012_0000;

/// Get Info — **one window for a file and for a user** (409/410, 152/153).
///
/// Global for the reason every form above is, and one window for both subjects
/// because it is one command in the vendor's menus and one question in both:
/// *tell me about the thing under the pointer*. What differs is which frame
/// goes out and which rows come back, which is `info::Subject`.
pub const INFO_WIN: WidgetId = 0x0013_0000;

/// Folder Access — the §7.8 ACL editor (1100/1101/1103/1104/1105/1106/1107).
///
/// One window, as `impl/kdx_gui.py::fa_window` is: the items on the left, the
/// account classes and the fifteen privileges of whichever class is selected on
/// the right, and the name and description underneath. Its widget block is
/// larger than the forms above because the checkbox grid is fifteen ids.
pub const FOLDER_ACL_WIN: WidgetId = 0x0014_0000;

/// Kick / Ban — 150 Disconnect User, with the ban duration and the quiet flag.
pub const KICK_WIN: WidgetId = 0x0015_0000;

/// Broadcast — 154, one line to every session.
pub const BROADCAST_WIN: WidgetId = 0x0016_0000;

/// "Empty the trash?" — the confirmation in front of a 421, which is the one
/// file operation that cannot be undone.
pub const EMPTY_TRASH_WIN: WidgetId = 0x0017_0000;

/// "Delete room X?" — the confirmation in front of a 201.
pub const ROOM_DELETE_WIN: WidgetId = 0x0018_0000;

/// Room Settings — 218 Get Chat, then 220 Set Chat over the 219 it answers.
pub const ROOM_EDIT_WIN: WidgetId = 0x0019_0000;

/// The Connection Monitor — 140 to open, 142 to poll, 143 to fill (§7.9).
pub const CONN_MONITOR_WIN: WidgetId = 0x001A_0000;

/// The Process Monitor — 800 to open, 802 to refresh, 803 to fill (§7.9).
pub const PROC_MONITOR_WIN: WidgetId = 0x001B_0000;

/// Accounts — 512/513 for the list, 509/510 to read one, 507/511 to write.
pub const ACCOUNTS_WIN: WidgetId = 0x001C_0000;

/// Change Own Password — 550, a bare 32-byte master key.
pub const PASSWORD_WIN: WidgetId = 0x001D_0000;

/// History — the conversation logs `~/.kdx/history` already holds. No opcode.
pub const HISTORY_WIN: WidgetId = 0x001E_0000;

/// All Servers — one window over the connections this client holds. No opcode.
pub const ALL_SERVERS_WIN: WidgetId = 0x001F_0000;

/// Server Settings — 170 to read the `%KDXSSTG` blob, 172 to write it back.
pub const SETTINGS_WIN: WidgetId = 0x0020_0000;

/// The server browser — a tracker's directory (§7.9a). No server session:
/// a tracker is a third program on port 10800 and the link is keyed with the
/// guest key.
pub const TRACKER_WIN: WidgetId = 0x0023_0000;

/// Voice Controls (§9). **Opening it is the protocol's precondition**: a peer
/// refuses a call with `(100, 7)` unless its Voice Controls window is open, so
/// this window is what makes this client answerable at all.
pub const VOICE_WIN: WidgetId = 0x0022_0000;

/// Appearance — `.hap` themes from `~/.kdx/appearances`. No opcode.
pub const APPEARANCE_WIN: WidgetId = 0x0021_0000;

/// The UPnP Journal — the vendor's own name for the window that says what the
/// router was asked and what it answered. **Not KDX's protocol at all**: it is
/// the published Internet Gateway Device standard, and it is here because
/// [`VOICE_WIN`]'s DCC port is unreachable behind a NAT without it.
pub const UPNP_WIN: WidgetId = 0x0024_0000;

/// The Launch confirmation — 420, which runs a program **on the server's
/// host** (§7.11).
///
/// Its own window and not a mode of [`FILE_DELETE_WIN`], for that window's own
/// reason at higher stakes: a confirmation that borrowed another's ids would
/// answer the wrong question if both were somehow open, and the two questions
/// here are "move this to the trash" and "run this on somebody else's
/// computer".
pub const FILE_LAUNCH_WIN: WidgetId = 0x0025_0000;

/// The one tabbed Chat window (§the tabbed-chat slice).
///
/// Every server's public chat and every named room live here as tabs, so six
/// connections are one window with six tabs rather than six windows. The window
/// itself owns the range `CHAT_WIN..CHAT_WIN + 0x10000`; its tab CONTENT keeps
/// the per-server widget ids ([`chat_log`], [`room_win`] children, …), which
/// route by [`server_of`]/[`block_of`] regardless of which window they sit in,
/// so a tab's widgets need no renumbering to move in here.
pub const CHAT_WIN: WidgetId = 0x0026_0000;

/// The tab strip along the top of [`CHAT_WIN`].
pub const CHAT_TABS: WidgetId = CHAT_WIN + 0x01;

/// The tab buttons, one per open chat, in a range of their own so
/// [`chat_tab_of`] can decode a click back to a tab index.
pub const CHAT_TAB_BASE: WidgetId = CHAT_WIN + 0x1000;
const CHAT_TAB_END: WidgetId = CHAT_WIN + 0x2000;

/// The id of the `i`-th tab button.
pub fn chat_tab(i: usize) -> WidgetId {
    CHAT_TAB_BASE + i as WidgetId
}

/// Which tab a click landed on, if it is a tab button.
pub fn chat_tab_of(id: WidgetId) -> Option<usize> {
    if (CHAT_TAB_BASE..CHAT_TAB_END).contains(&id) {
        Some((id - CHAT_TAB_BASE) as usize)
    } else {
        None
    }
}

/// Whether an id belongs to the Chat window itself — its frame, its strip, or a
/// tab button — as opposed to a per-server widget that merely lives inside it.
pub fn owns_chat_tabs(id: WidgetId) -> bool {
    (CHAT_WIN..CHAT_WIN + 0x0001_0000).contains(&id)
}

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

/// The glyph beside each sidebar button, in [`SIDEBAR_ITEMS`]'s order.
///
/// Asked for from real use: *"Little symbols next to main window entries like
/// in the vendor client would be nice."*
///
/// **Every one of these is the icon that command already has on a menu**, and
/// that is the whole rule: `menu::commands_menu` gives *Address Book…* the
/// server glyph, *Messages…* the chat glyph, *File Transfers…* the down
/// glyph, and so on, so the button bar shows the same picture for the same
/// command. A second, prettier set for the bar would be two things to keep in
/// step and a client where one command has two faces.
///
/// The three with no menu entry to copy are reasoned rather than looked up:
/// **Commands** opens a menu of settings-ish things, so it takes the gear
/// `Settings…` has; **Chat** raises the public room, which is `Chat Rooms…`'s
/// glyph; **User List** is people, and `Accounts…` — the other window that is
/// a list of people — takes the user glyph.
///
/// Not measured against the vendor's own bar. `KDXClient.lexe` runs natively
/// on this machine now and its icons could be compared, and were not: the
/// screen was locked. So these are *this client's* vocabulary applied
/// consistently, which is worth having on its own and is a starting point for
/// that comparison rather than a claim to have made it.
pub const SIDEBAR_ICONS: [MenuIcon; SIDEBAR_ITEMS.len()] = [
    MenuIcon::Gear,    // Commands
    MenuIcon::Connect, // Connect...
    MenuIcon::Server,  // Address Book
    MenuIcon::Chat,    // Messages
    MenuIcon::Down,    // File Transfers
    MenuIcon::File,    // File Browser
    MenuIcon::Chat,    // Chat
    MenuIcon::News,    // News
    MenuIcon::User,    // User List
    MenuIcon::Delete,  // Exit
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

/// The topic line under it — the vendor's Chat Window draws a topic *"at the
/// bottom of the window"*, and 210 is what fills it in.
pub fn srv_topic(s: ServerId) -> WidgetId {
    server_win(s) + 0x06
}

/// The four commands the vendor keeps on a chat window, in the Python's order.
///
/// `impl/kdx_gui.py::_make_chat_window` has three of them as buttons —
/// `Rooms…`, `Topic…`, `Leave` — and offers `Invite Users To This Chat` only on
/// the window menu. Invite is a button here as well, because it is the one
/// command in the set that is *about the room you are looking at* and cannot be
/// reached from anywhere else once the server's user list is a different
/// window's.
///
/// One array for BOTH chat windows — the server's public room and a named
/// room's — so the two cannot come to offer different commands, and one offset
/// ([`CHAT_BTN`]) for both, so a reader of either file finds the same numbers.
pub const CHAT_BUTTONS: [&str; 4] = ["Rooms\u{2026}", "Topic\u{2026}", "Invite\u{2026}", "Leave"];

/// Where a chat window's button row starts, inside the server window's slot
/// range and inside a room window's stride alike.
pub const CHAT_BTN: WidgetId = 0x10;

/// The id of the `i`-th button of `s`'s PUBLIC chat window. A room window's is
/// `room_win(s, slot) + CHAT_BTN + i`, which `chatwin.rs` computes itself
/// because it also holds the slot.
///
/// # Panics
///
/// Past [`CHAT_BUTTONS`] — [`files_btn`]'s judgement, for its reason.
pub fn srv_btn(s: ServerId, i: usize) -> WidgetId {
    assert!(i < CHAT_BUTTONS.len(), "chat window button {i} does not exist");
    server_win(s) + CHAT_BTN + i as WidgetId
}

/// Which chat-window button, if this is one. Answers for the PUBLIC window
/// only: a room window's ids are inside its own slot and route by
/// [`room_slot_of`] before they ever reach here.
pub fn srv_btn_of(id: WidgetId) -> Option<usize> {
    server_of(id)?;
    if room_slot_of(id).is_some() {
        return None;
    }
    let n = slot_of(id).checked_sub(CHAT_BTN)? as usize;
    (n < CHAT_BUTTONS.len()).then_some(n)
}

// -----------------------------------------------------------------------------
// Slot blocks inside one connection's 0x10000 ids
// -----------------------------------------------------------------------------
//
// The room [`SERVER_STRIDE`] left over is spent here, in blocks rather than one
// slot at a time, so that [`slot_of`] alone routes an event to the module that
// owns it (app contract §3.4) without any module having to enumerate its
// siblings' ids:
//
//   0x0000..0x00FF   the server window itself   -> `serverwin`
//   0x0100..0x01FF   the file browser           -> `files::on_event`
//   0x0200..0x02FF   the upload dialog          -> `files::on_upload_event`
//   0x0300..0x03FF   the chat-room list         -> `rooms::on_event`
//   0x8000..0x9FFF   the private conversations  -> `pm::on_event`
//   0xA000..0xBFFF   the chat-room windows      -> `chatwin::on_event`
//
// A block and not a packed run because the alternative is renumbering every
// window below whenever one of them grows a widget, and a renumbered id is a
// window quietly receiving somebody else's events.

/// The first slot of the file browser's block.
pub const FILES_SLOT: WidgetId = 0x0100;
/// One past the last. Half-open, like every other range in this file.
pub const FILES_SLOT_END: WidgetId = 0x0200;
/// The first slot of the upload dialog's block.
pub const UPLOAD_SLOT: WidgetId = 0x0200;
/// One past the last.
pub const UPLOAD_SLOT_END: WidgetId = 0x0300;
/// The first slot of the chat-room list's block.
pub const ROOMS_SLOT: WidgetId = 0x0300;
/// One past the last.
pub const ROOMS_SLOT_END: WidgetId = 0x0400;

/// The file browser for one connection.
pub fn files_win(s: ServerId) -> WidgetId {
    server_win(s) + FILES_SLOT
}

/// Its four-column listing.
pub fn files_list(s: ServerId) -> WidgetId {
    files_win(s) + 0x01
}

/// The `/a/b/c` line above the listing.
pub fn files_path(s: ServerId) -> WidgetId {
    files_win(s) + 0x02
}

/// Its own status line — where a 401's `desync` note is said rather than
/// swallowed.
pub fn files_status(s: ServerId) -> WidgetId {
    files_win(s) + 0x03
}

/// The browser's one row of buttons, in order.
///
/// The list is here rather than in `files.rs` because the ids are derived from
/// its length: a button added to the array is a button with an id, and the two
/// can never be one apart. New Folder / Rename / Delete / Move / Alias / Launch
/// / Search are NOT here — §9 defers them, because they are writes we have not
/// measured against a vendor server and the read-only rule makes them
/// untestable anywhere but `kdxd`.
pub const FILE_BUTTONS: [&str; 5] = ["Up", "Refresh", "Open", "Download", "Upload"];

/// Where the browser's buttons start, `+ i` for the `i`-th.
///
/// 0x10 above the window rather than immediately after the status line, so that
/// a fifth non-button widget does not have to push every button's id along.
pub const FILES_BTN: WidgetId = 0x0110;

/// The id of the `i`-th button of `s`'s browser.
///
/// # Panics
///
/// Past [`FILE_BUTTONS`], for [`server_win`]'s reason at a smaller scale: an id
/// past the block's end is another window's.
pub fn files_btn(s: ServerId, i: usize) -> WidgetId {
    assert!(
        i < FILE_BUTTONS.len(),
        "file browser button {i} does not exist"
    );
    server_win(s) + FILES_BTN + i as WidgetId
}

/// Which browser button, if this is one.
pub fn files_btn_of(id: WidgetId) -> Option<usize> {
    server_of(id)?;
    let n = slot_of(id).checked_sub(FILES_BTN)? as usize;
    (n < FILE_BUTTONS.len()).then_some(n)
}

/// The upload dialog for one connection.
pub fn upload_win(s: ServerId) -> WidgetId {
    server_win(s) + UPLOAD_SLOT
}

/// The path of the local file to send.
pub fn upload_local(s: ServerId) -> WidgetId {
    upload_win(s) + 0x01
}

/// Which server folder it lands in — a label, because the folder is wherever
/// the browser is standing and is not typed.
pub fn upload_dest(s: ServerId) -> WidgetId {
    upload_win(s) + 0x02
}

/// Where `check_upload_size`'s refusal is read.
pub fn upload_msg(s: ServerId) -> WidgetId {
    upload_win(s) + 0x03
}

/// Send it.
pub fn upload_btn(s: ServerId) -> WidgetId {
    upload_win(s) + 0x04
}

/// Do not.
pub fn upload_cancel(s: ServerId) -> WidgetId {
    upload_win(s) + 0x05
}

// -----------------------------------------------------------------------------
// The chat-room list — one window per connection
// -----------------------------------------------------------------------------
//
// Per connection and not global, for `Role::Files`'s reason at §5.1: the room
// list is a 215 answering a 214, and a second server's 215 arriving while you
// are looking at the first server's rooms would replace the list under you.
// Keyed by server, that cannot be asked.

/// The room list for one connection.
pub fn rooms_win(s: ServerId) -> WidgetId {
    server_win(s) + ROOMS_SLOT
}

/// Its listing: name, id, how many are in it, what it is for.
pub fn rooms_list(s: ServerId) -> WidgetId {
    rooms_win(s) + 0x01
}

/// Its own status line — where "the public room cannot be left" is read.
pub fn rooms_status(s: ServerId) -> WidgetId {
    rooms_win(s) + 0x02
}

/// The room list's one row of buttons, in order.
///
/// `impl/kdx_gui.py::_make_rooms_window`'s four, in its order. The list is here
/// rather than in `rooms.rs` for [`FILE_BUTTONS`]'s reason: the ids are derived
/// from its length, so a button added to the array is a button with an id and
/// the two can never be one apart.
pub const ROOM_BUTTONS: [&str; 4] = ["Join", "Leave", "New Room\u{2026}", "Refresh"];

/// Where the room list's buttons start, `+ i` for the `i`-th.
pub const ROOMS_BTN: WidgetId = 0x0310;

/// The id of the `i`-th button of `s`'s room list.
///
/// # Panics
///
/// Past [`ROOM_BUTTONS`] — [`files_btn`]'s judgement, for the same reason: an
/// id past the block's end is another window's.
pub fn rooms_btn(s: ServerId, i: usize) -> WidgetId {
    assert!(i < ROOM_BUTTONS.len(), "room list button {i} does not exist");
    server_win(s) + ROOMS_BTN + i as WidgetId
}

/// Which room-list button, if this is one.
pub fn rooms_btn_of(id: WidgetId) -> Option<usize> {
    server_of(id)?;
    let n = slot_of(id).checked_sub(ROOMS_BTN)? as usize;
    (n < ROOM_BUTTONS.len()).then_some(n)
}

// -----------------------------------------------------------------------------
// The rooms themselves — a strided block, as the conversations are
// -----------------------------------------------------------------------------
//
// A room other than the public one gets its own OS window, because a client
// with one transcript can only ever show one conversation: `kdx_gui.py`'s
// `open_chat` says it out loud — *"folding several conversations into one log
// made it impossible to tell who was talking to whom"*.
//
// The slot rule is [`MAX_PM_WINDOWS`]'s, verbatim and for the same reason: a
// slot is allocated on first open and **never reused within a run**, so a
// window cannot quietly become a different room because the first one was
// deleted while its window was still up. `ServerState::room_slot_alloc` hands
// them out in first-open order, keyed by CHAT ID — which is the one thing about
// a room that 220 Set Chat cannot change.

/// Where the room windows begin inside a connection's block. Above the
/// conversations, which end at `PM_SLOT_BASE + MAX_PM_WINDOWS * PM_SLOT_STRIDE`.
pub const ROOM_SLOT_BASE: WidgetId = 0xA000;
/// Eight widgets each, rounded up to 0x40 as a conversation's are.
pub const ROOM_SLOT_STRIDE: WidgetId = 0x40;
/// How many rooms one connection may have open windows for in one run.
pub const MAX_ROOM_WINDOWS: usize = 128;

/// The window for the room at `slot` on server `s`.
///
/// The slot is **not** a chat id: a chat id is a `u32` a stock server assigns
/// unsequenced (one created room came back as `1_993_642_396`), so it cannot
/// index anything. It comes from `ServerState::room_slot_alloc`.
///
/// # Panics
///
/// Above [`MAX_ROOM_WINDOWS`] — [`pm_win`]'s judgement. An id folded past the
/// block's end is a window quietly receiving another room's chat.
pub fn room_win(s: ServerId, slot: usize) -> WidgetId {
    assert!(
        slot < MAX_ROOM_WINDOWS,
        "room slot {slot} is past the {MAX_ROOM_WINDOWS} the id block holds"
    );
    server_win(s) + ROOM_SLOT_BASE + slot as WidgetId * ROOM_SLOT_STRIDE
}

/// Which room slot a widget belongs to, if it belongs to one. Total, like
/// [`pm_slot_of`].
pub fn room_slot_of(id: WidgetId) -> Option<usize> {
    server_of(id)?;
    let n = slot_of(id).checked_sub(ROOM_SLOT_BASE)?;
    let slot = (n / ROOM_SLOT_STRIDE) as usize;
    (slot < MAX_ROOM_WINDOWS).then_some(slot)
}

// -----------------------------------------------------------------------------
// Private conversations — a strided block of their own
// -----------------------------------------------------------------------------

/// Where the conversation windows begin inside a connection's block.
pub const PM_SLOT_BASE: WidgetId = 0x8000;
/// Six widgets each, rounded up to 0x40 for the same reason [`SERVER_STRIDE`]
/// is 0x10000: room to grow without renumbering.
pub const PM_SLOT_STRIDE: WidgetId = 0x40;
/// How many conversations one connection may have open windows for in one run.
///
/// A *slot* is allocated on first open and **never reused within a run**, the
/// same rule as [`ServerId`] and for the same reason: a window must not quietly
/// become somebody else's conversation because the first person left. So this
/// is a count of conversations *started*, not of windows on screen, and 128 of
/// them is a busy evening.
pub const MAX_PM_WINDOWS: usize = 128;

/// The conversation window at `slot` on server `s`.
///
/// The slot is **not** a user id and **not** an index into the current user
/// list: it comes from `ServerState::pm_slot_alloc`, which hands one out per
/// correspondent per run in first-open order.
///
/// # Panics
///
/// Above [`MAX_PM_WINDOWS`] — the same judgement [`server_win`] makes. An id
/// that folded past the block's end is a window quietly receiving somebody
/// else's private messages, which is worse than a stop.
pub fn pm_win(s: ServerId, slot: usize) -> WidgetId {
    assert!(
        slot < MAX_PM_WINDOWS,
        "conversation slot {slot} is past the {MAX_PM_WINDOWS} the id block holds"
    );
    server_win(s) + PM_SLOT_BASE + slot as WidgetId * PM_SLOT_STRIDE
}

/// Which conversation slot a widget belongs to, if it belongs to one.
///
/// Total, like [`slot_of`], and `None` for every id outside a server block —
/// which is what lets the shell ask this question of any event at all.
pub fn pm_slot_of(id: WidgetId) -> Option<usize> {
    server_of(id)?;
    let n = slot_of(id).checked_sub(PM_SLOT_BASE)?;
    let slot = (n / PM_SLOT_STRIDE) as usize;
    (slot < MAX_PM_WINDOWS).then_some(slot)
}

/// Which module owns an event inside a connection's block.
///
/// The app contract's §3.4 routing table, written once as a function rather
/// than four times as a range test in `shell::on_server_block`. `None` means
/// the id is not a per-server widget at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Block {
    /// The chat window: `serverwin`.
    Server,
    /// The file browser: `files::on_event`.
    Files,
    /// The upload dialog: `files::on_upload_event`.
    Upload,
    /// One private conversation: `pm::on_event`, with this slot.
    Pm(usize),
    /// The chat-room list: `rooms::on_event`.
    Rooms,
    /// One chat room's own window: `chatwin::on_event`, with this slot.
    Room(usize),
}

/// Route one widget id. See [`Block`].
pub fn block_of(id: WidgetId) -> Option<(ServerId, Block)> {
    let s = server_of(id)?;
    let slot = slot_of(id);
    let what = if let Some(p) = pm_slot_of(id) {
        Block::Pm(p)
    } else if let Some(r) = room_slot_of(id) {
        Block::Room(r)
    } else if (FILES_SLOT..FILES_SLOT_END).contains(&slot) {
        Block::Files
    } else if (UPLOAD_SLOT..UPLOAD_SLOT_END).contains(&slot) {
        Block::Upload
    } else if (ROOMS_SLOT..ROOMS_SLOT_END).contains(&slot) {
        Block::Rooms
    } else if slot < FILES_SLOT {
        Block::Server
    } else {
        // Inside a server's block and inside none of its windows. Deliberately
        // not `Block::Server`: a fall-through to the chat window is how a
        // stray id comes to press Send.
        return None;
    };
    Some((s, what))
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
/// [`kdx_ui::window::WindowSet`] acts on anything below it — Maximize, Minimize,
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
    // -------------------------------------------------------------------------
    // Slice 7: the five windows that stopped being deferred
    // -------------------------------------------------------------------------
    //
    // At `APP_BASE + 0x20`, above `SCALE`'s six and below `PICK_SERVER`'s open
    // block. Turning one of these on was, per `menu.rs`'s own doc, "deleting a
    // `.disabled()` call and adding an arm to the shell's `on_menu`" — plus a
    // number here, which is the part that has to be a constant rather than a
    // literal so `decode` and the menu builder cannot drift apart.

    /// Open (or raise) the inbox — every conversation, on every server.
    pub const MESSAGES: u32 = APP_BASE + 0x20;
    /// Open (or raise) the ACTIVE server's file browser. Per-server, so it is
    /// the one command here that does nothing without a connection.
    pub const FILE_BROWSER: u32 = APP_BASE + 0x21;
    /// Open (or raise) the transfers window.
    pub const TRANSFERS: u32 = APP_BASE + 0x22;
    /// Open (or raise) the news window.
    pub const NEWS: u32 = APP_BASE + 0x23;
    /// Open (or raise) the identity window — our name, colours and icon.
    /// Labelled `Settings…`, which is what the vendor client calls it.
    pub const IDENTITY: u32 = APP_BASE + 0x24;
    /// Write to the user the context menu was opened on. The user is NOT in
    /// the action number: `EventKind::MenuPicked` carries the popup's id, so
    /// the shell has to have remembered who — see `shell::Context`.
    pub const SEND_MESSAGE: u32 = APP_BASE + 0x25;

    // -------------------------------------------------------------------------
    // Slice 8: the commands that live on the object
    // -------------------------------------------------------------------------
    //
    // Five lists grew context menus, and every item in them that this client
    // can already perform needed a number. They are at `APP_BASE + 0x30`, in
    // the gap slice 7 left between its own block and `PICK_SERVER`.
    //
    // **None of these carries its subject.** `EventKind::MenuPicked` hands back
    // the popup's id and nothing else, so which file, which transfer, which
    // book entry, which newsgroup and which post are all resolved WHEN THE MENU
    // OPENS and remembered in `shell::Context` — the discipline
    // `act::SEND_MESSAGE` established, for the same reason: a listing changes
    // under an open menu exactly as a user list does.

    /// Descend into the folder the browser's menu was opened on.
    pub const FILE_OPEN: u32 = APP_BASE + 0x30;
    /// Fetch the file the browser's menu was opened on.
    pub const FILE_DOWNLOAD: u32 = APP_BASE + 0x31;
    /// Ask for the folder the browser was standing in when the menu opened.
    pub const FILE_REFRESH: u32 = APP_BASE + 0x32;
    /// Ask for that folder's parent.
    pub const FILE_UP: u32 = APP_BASE + 0x33;
    /// Open the upload dialog on that folder.
    pub const FILE_UPLOAD: u32 = APP_BASE + 0x34;

    /// Restart the stopped transfer the menu was opened on. The vendor calls
    /// it `Resume` and our button calls it `Retry`; `transfer_resume` is one
    /// function either way, and a download starts over because §7.4 has no
    /// range request.
    pub const XFER_RESUME: u32 = APP_BASE + 0x35;
    /// Stop the running transfer the menu was opened on.
    pub const XFER_CANCEL: u32 = APP_BASE + 0x36;
    /// Drop the rows that have stopped, keeping the ones still moving.
    pub const XFER_CLEAR: u32 = APP_BASE + 0x37;

    /// Dial the book entry the menu was opened on.
    pub const BOOK_CONNECT: u32 = APP_BASE + 0x38;
    /// Open the editor on it.
    pub const BOOK_EDIT: u32 = APP_BASE + 0x39;
    /// Take it out of the file.
    pub const BOOK_REMOVE: u32 = APP_BASE + 0x3A;
    /// Open the editor on a new entry.
    pub const BOOK_ADD: u32 = APP_BASE + 0x3B;

    /// Open a draft on the newsgroup the menu was opened on.
    pub const NEWS_POST: u32 = APP_BASE + 0x3C;
    /// 605 to every live server — the tree's own Refresh.
    pub const NEWS_REFRESH: u32 = APP_BASE + 0x3D;
    /// Open a draft quoting the post the menu was opened on.
    pub const NEWS_REPLY: u32 = APP_BASE + 0x3E;

    // -------------------------------------------------------------------------
    // Slice 9: the chat rooms
    // -------------------------------------------------------------------------
    //
    // At `APP_BASE + 0x40`, above slice 8's block and below the picker's.
    //
    // **None of these carries its room either**, for the reason slice 8's block
    // states at length: `EventKind::MenuPicked` hands back the popup's id and
    // nothing else. Which room the second-click landed on — and, for `Join`,
    // which row of a list a 215 can rewrite at any moment — is resolved WHEN
    // THE MENU OPENS and remembered in `shell::Context::Room`.

    /// Open (or raise) the ACTIVE server's chat-room list. Per-server, so it is
    /// unavailable without a connection, exactly as `FILE_BROWSER` is.
    pub const ROOMS: u32 = APP_BASE + 0x40;
    /// 202 into the room the menu was opened on, and open its window.
    pub const CHAT_JOIN: u32 = APP_BASE + 0x41;
    /// 204 out of it, and close the window.
    pub const CHAT_LEAVE: u32 = APP_BASE + 0x42;
    /// Open the topic box on it (209).
    pub const CHAT_TOPIC: u32 = APP_BASE + 0x43;
    /// Open the invite box (211) — from a user row, or from a room's window.
    pub const CHAT_INVITE: u32 = APP_BASE + 0x44;
    /// Open the new-room box (217).
    pub const CHAT_NEW: u32 = APP_BASE + 0x45;
    /// 214 again: re-read the room list.
    pub const CHAT_REFRESH: u32 = APP_BASE + 0x46;

    // -------------------------------------------------------------------------
    // Slice 10: administering a newsgroup (§7.6)
    // -------------------------------------------------------------------------
    //
    // At `APP_BASE + 0x50`, still below the picker's `0x100`. **None of these
    // carries its group** either, for the reason both blocks above give: which
    // group the second-click landed on is resolved when the menu opens and kept
    // in `shell::Context::NewsTree`, because a 606 answering somebody else's
    // Refresh can push every row down a line between the click and the pick.

    /// Open the editor with no group in it (600).
    pub const NEWSGROUP_NEW: u32 = APP_BASE + 0x50;
    /// Open it on the group the menu was opened on (602 -> 603, then 604).
    pub const NEWSGROUP_EDIT: u32 = APP_BASE + 0x51;
    /// Open the confirmation in front of a 601.
    pub const NEWSGROUP_DELETE: u32 = APP_BASE + 0x52;
    /// Delete the post the menu was opened on (612).
    pub const NEWS_DELETE: u32 = APP_BASE + 0x53;

    // -- slice 10: the file browser's writes (§7.3) --------------------------
    //
    // At `APP_BASE + 0x60`, still below the picker's `0x100`. All six were
    // `DEFERRED` entries until this slice, so each one's number CHANGED — from
    // a `LATER_BASE + n` to one of these. That is safe here for the reason
    // `menu::DEFERRED` is a list of `static`s rather than an array with
    // indices: nothing computes these from a position, and `decode` finds a
    // deferred command by searching for its action rather than by arithmetic.

    /// Create a folder in the folder the browser is standing in (402).
    pub const FILE_NEW_FOLDER: u32 = APP_BASE + 0x60;
    /// Rename the item the menu was opened on (411).
    pub const FILE_RENAME: u32 = APP_BASE + 0x61;
    /// Move it somewhere else (407).
    pub const FILE_MOVE: u32 = APP_BASE + 0x62;
    /// Leave an alias to it somewhere else (403).
    pub const FILE_ALIAS: u32 = APP_BASE + 0x63;
    /// Move it to the trash (405), after a confirmation.
    pub const FILE_DELETE: u32 = APP_BASE + 0x64;
    /// Open the search window (452).
    pub const FILE_SEARCH: u32 = APP_BASE + 0x65;
    /// Ask about the item or the person under the pointer (409 or 152).
    ///
    /// **One action for both**, because it is one entry in the vendor's menus
    /// and one question either way; which frame goes out follows from the
    /// `Context` the shell is holding, not from this number.
    pub const GET_INFO: u32 = APP_BASE + 0x66;
    /// Open the §7.8 Folder Access editor.
    pub const FOLDER_ACCESS: u32 = APP_BASE + 0x67;
    /// Open the Kick / Ban dialog on the user the menu was opened over (150).
    pub const KICK_BAN: u32 = APP_BASE + 0x68;
    /// Open the broadcast box (154).
    pub const BROADCAST: u32 = APP_BASE + 0x69;
    /// Ask, then 421 Empty Trash.
    pub const EMPTY_TRASH: u32 = APP_BASE + 0x6a;
    /// Ask, then 201 Delete Chat, on the room the menu was opened over.
    pub const ROOM_DELETE: u32 = APP_BASE + 0x6b;
    /// Open Room Settings on it: 218 to read, 220 to write back.
    pub const ROOM_SETTINGS: u32 = APP_BASE + 0x6c;
    /// 200 Create Private Chat, then a 211 into the id its 216 carries.
    pub const PRIVATE_CHAT: u32 = APP_BASE + 0x6d;
    /// Open the Connection Monitor (140, then 142).
    pub const CONN_MONITOR: u32 = APP_BASE + 0x6e;
    /// Open the Process Monitor (800).
    pub const PROC_MONITOR: u32 = APP_BASE + 0x6f;
    /// Open the Accounts editor (512, and a 505 beside it).
    pub const ACCOUNTS: u32 = APP_BASE + 0x70;
    /// Open the Change Own Password box (550).
    pub const CHANGE_PASSWORD: u32 = APP_BASE + 0x71;
    /// Open the History window. **Nothing goes on the wire**: the logs are on
    /// this disk, written as the conversation happened.
    pub const HISTORY: u32 = APP_BASE + 0x72;
    /// Open the All Servers window. Also local.
    pub const ALL_SERVERS: u32 = APP_BASE + 0x73;
    /// Park or resume the transfer the menu was opened on. **Local**: §7.4 has
    /// no pause on the wire, so this is the reader declining the next block.
    pub const XFER_PAUSE: u32 = APP_BASE + 0x74;
    /// Open Server Settings (170, then 172).
    pub const SERVER_SETTINGS: u32 = APP_BASE + 0x75;
    /// Open the Appearance picker. **Local**: a `.hap` is a file on this disk.
    pub const APPEARANCE: u32 = APP_BASE + 0x76;
    /// Open Voice Controls (§9). **Local**: a call is peer-to-peer, and this
    /// window opening is what a peer's 1001 is answering.
    pub const VOICE: u32 = APP_BASE + 0x7B;
    /// Ask, then 420 Launch File — **remote execution on the server's host**
    /// (§7.11).
    ///
    /// `0x81` and not the next number after [`VOICE`]: `OPEN_URL` is a BASE
    /// that runs `0x7C..0x7C + MAX_URLS`, so `0x7D` and `0x7E` are already
    /// spoken for by the second and third URL in a line. The assertion at the
    /// foot of this file says so at compile time rather than leaving the next
    /// number to be guessed at again.
    pub const FILE_LAUNCH: u32 = APP_BASE + 0x81;

    // -------------------------------------------------------------------------
    // The four commands that talk to the DESKTOP rather than to a server
    // -------------------------------------------------------------------------
    //
    // None of these is on the wire, and none of them was waiting for an opcode:
    // they were waiting for a way to reach the clipboard and the browser, which
    // `crate::desktop` now has. Its head says why that is a process spawn.

    /// Copy the whole transcript of the room the menu was opened over.
    pub const COPY_ALL: u32 = APP_BASE + 0x77;
    /// Copy the description of the person the menu was opened over.
    pub const COPY_DESCRIPTION: u32 = APP_BASE + 0x78;
    /// Copy the name of the file or folder the menu was opened over.
    pub const COPY_NAME: u32 = APP_BASE + 0x79;
    /// Redraw the user list from state. **Nothing goes on the wire**: 108 is
    /// Ping (§7.9) and `kdx_gui.py::refresh_users` re-renders what it holds.
    pub const REFRESH_USERS: u32 = APP_BASE + 0x7A;

    /// `OPEN_URL + n` opens the n-th URL in the line the menu was opened over.
    ///
    /// An INDEX into what `desktop::urls` finds in that line, capped at
    /// [`MAX_URLS`] — the Python's `[:3]`. The URL itself is not carried here:
    /// a menu action is a `u32`, and the line is in the context the menu was
    /// opened with, which is the same place `Copy Line` reads it from.
    pub const OPEN_URL: u32 = APP_BASE + 0x7C;
    /// How many `Open` items one line may contribute — `URL_RE.findall(line)[:3]`.
    pub const MAX_URLS: usize = 3;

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
const _: () = assert!(IDENTITY_WIN < SERVER_BASE);
// Every global window has a 0x10000 block, so they must be a stride apart and
// in order. Written as arithmetic because "they look spaced out" is how two
// windows come to share a range after one of them is edited.
const _: () = assert!(TRANSFERS_WIN == BOOK_EDIT_WIN + SERVER_STRIDE);
const _: () = assert!(NEWS_WIN == TRANSFERS_WIN + SERVER_STRIDE);
const _: () = assert!(NEWS_COMPOSE_WIN == NEWS_WIN + SERVER_STRIDE);
const _: () = assert!(MESSAGES_WIN == NEWS_COMPOSE_WIN + SERVER_STRIDE);
const _: () = assert!(IDENTITY_WIN == MESSAGES_WIN + SERVER_STRIDE);
// The per-server blocks must not meet, and the conversations must fit inside
// the connection's stride with the last slot's six widgets to spare.
const _: () = assert!(FILES_SLOT_END <= UPLOAD_SLOT);
const _: () = assert!(FILES_BTN >= FILES_SLOT);
const _: () = assert!(FILES_BTN + (FILE_BUTTONS.len() as u32) < FILES_SLOT_END);
const _: () = assert!(UPLOAD_SLOT_END <= PM_SLOT_BASE);
const _: () = assert!(PM_SLOT_BASE + (MAX_PM_WINDOWS as u32) * PM_SLOT_STRIDE <= ROOM_SLOT_BASE);
// The room list sits between the upload dialog and the conversations, and the
// room windows above the conversations. Written as arithmetic for the reason
// the global blocks are: "they look spaced out" is how two windows come to
// share a range after one of them is edited.
const _: () = assert!(UPLOAD_SLOT_END <= ROOMS_SLOT);
// The chat window's button row is inside the server window's own slot range,
// and the same offset is inside a room's 0x40 stride.
const _: () = assert!(CHAT_BTN + (CHAT_BUTTONS.len() as u32) < FILES_SLOT);
const _: () = assert!(CHAT_BTN + (CHAT_BUTTONS.len() as u32) < ROOM_SLOT_STRIDE);
const _: () = assert!(ROOMS_BTN >= ROOMS_SLOT);
const _: () = assert!(ROOMS_BTN + (ROOM_BUTTONS.len() as u32) < ROOMS_SLOT_END);
const _: () = assert!(ROOMS_SLOT_END <= PM_SLOT_BASE);
const _: () =
    assert!(ROOM_SLOT_BASE + (MAX_ROOM_WINDOWS as u32) * ROOM_SLOT_STRIDE <= SERVER_STRIDE);
const _: () = assert!(NEW_ROOM_WIN == IDENTITY_WIN + SERVER_STRIDE);
const _: () = assert!(TOPIC_WIN == NEW_ROOM_WIN + SERVER_STRIDE);
const _: () = assert!(INVITE_WIN == TOPIC_WIN + SERVER_STRIDE);
const _: () = assert!(INVITE_WIN < SERVER_BASE);
// Slice 9's actions, above slice 8's and below the picker's.
const _: () = assert!(act::ROOMS > act::NEWS_REPLY);
const _: () = assert!(act::CHAT_REFRESH < act::PICK_SERVER);
// And the new actions must be inside the gap the two existing blocks leave.
const _: () = assert!(act::MESSAGES > act::SCALE + SCALES_LEN);
const _: () = assert!(act::SEND_MESSAGE < act::PICK_SERVER);
// And slice 8's, which sit above slice 7's block and below the picker's.
const _: () = assert!(act::FILE_OPEN > act::SEND_MESSAGE);
const _: () = assert!(act::NEWS_REPLY < act::PICK_SERVER);
const _: () = assert!(act::CONNECT >= menu_action::APP_BASE);
const _: () = assert!(act::SCALE + SCALES_LEN <= act::PICK_SERVER);
// `OPEN_URL` is a base and not a single action, so the next number after it is
// not free. The action that follows it says so here rather than in a comment
// somebody has to find.
const _: () = assert!(act::FILE_LAUNCH > act::OPEN_URL + act::MAX_URLS as u32);
const _: () = assert!(act::FILE_LAUNCH < act::PICK_SERVER);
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
            SB_BANNER,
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

    /// Every action the shell can act on is above the base the WindowSet stops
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
            assert!(a >= menu_action::APP_BASE, "{a:#x} is the WindowSet's");
            assert!(seen.insert(a), "{a:#x} means two things");
        }
    }

    /// The five windows slice 7 turned on are clear of each other, of every
    /// connection's block, and of the toolkit's reserved range.
    #[test]
    fn the_global_windows_are_clear_of_everything_else() {
        let globals = [
            TRANSFERS_WIN,
            NEWS_WIN,
            NEWS_COMPOSE_WIN,
            MESSAGES_WIN,
            IDENTITY_WIN,
        ];
        let mut seen = std::collections::HashSet::new();
        for w in globals {
            assert!(seen.insert(w), "{w:#x} was handed out twice");
            assert!(server_of(w).is_none(), "{w:#x} decoded as a server");
            // Two statements and not one `&&`: the bases are ordered, so
            // clippy can see that the second half of a conjunction is implied
            // by the first and refuses it. Both bounds are still stated,
            // because both are the point.
            assert!(w < SERVER_BASE, "{w:#x} is inside the per-server blocks");
            assert!(w < RESERVED_ID_BASE, "{w:#x} is inside the reserved ids");
            assert!(block_of(w).is_none(), "a global window is not in a block");
            // A whole 0x10000 each, so a window's children cannot reach the
            // next window's base however many it grows.
            for off in [0x01u32, 0x40, 0x1000, 0xFFFF] {
                assert!(!globals.iter().any(|g| *g == w + off), "{w:#x}+{off:#x}");
            }
        }
    }

    /// Every per-server widget routes to exactly one window, and an id in the
    /// gaps routes to none — a fall-through to the chat window is how a stray
    /// id comes to press Send.
    #[test]
    fn every_per_server_widget_routes_to_one_window() {
        for s in [0u32, 1, 9, MAX_SERVERS] {
            for (id, want) in [
                (server_win(s), Block::Server),
                (chat_entry(s), Block::Server),
                (srv_status(s), Block::Server),
                (files_win(s), Block::Files),
                (files_list(s), Block::Files),
                (files_status(s), Block::Files),
                (files_btn(s, 0), Block::Files),
                (files_btn(s, FILE_BUTTONS.len() - 1), Block::Files),
                (upload_win(s), Block::Upload),
                (upload_cancel(s), Block::Upload),
                (pm_win(s, 0), Block::Pm(0)),
                (pm_win(s, 1) + 0x05, Block::Pm(1)),
                (pm_win(s, MAX_PM_WINDOWS - 1), Block::Pm(MAX_PM_WINDOWS - 1)),
                (rooms_win(s), Block::Rooms),
                (rooms_list(s), Block::Rooms),
                (rooms_status(s), Block::Rooms),
                (rooms_btn(s, 0), Block::Rooms),
                (rooms_btn(s, ROOM_BUTTONS.len() - 1), Block::Rooms),
                (room_win(s, 0), Block::Room(0)),
                (room_win(s, 1) + 0x05, Block::Room(1)),
                (
                    room_win(s, MAX_ROOM_WINDOWS - 1),
                    Block::Room(MAX_ROOM_WINDOWS - 1),
                ),
            ] {
                assert_eq!(block_of(id), Some((s, want)), "{id:#x}");
            }
            // The gap between the room list and the conversations belongs to
            // nobody, and must keep belonging to nobody.
            assert_eq!(block_of(server_win(s) + 0x0400), None);
            assert_eq!(block_of(server_win(s) + PM_SLOT_BASE - 1), None);
            // The room windows end below the top of the connection's stride,
            // and the room left over belongs to nobody — the same rule as the
            // gap under them, and the one that stops a future window from being
            // reached by an id that already routes somewhere.
            assert_eq!(
                block_of(room_win(s, MAX_ROOM_WINDOWS - 1) + ROOM_SLOT_STRIDE),
                None
            );
            assert_eq!(block_of(server_win(s) + SERVER_STRIDE - 1), None);
        }
        // And nothing outside a connection routes at all.
        for id in [0, SIDEBAR_WIN, CONNECT_WIN, MESSAGES_WIN, IDENTITY_WIN] {
            assert_eq!(block_of(id), None, "{id:#x}");
        }
    }

    /// A conversation's ids are its own: not another slot's, not another
    /// server's, and not the chat window's.
    #[test]
    fn no_two_conversations_share_an_id() {
        let mut seen = std::collections::HashSet::new();
        for s in 0..3 {
            for slot in 0..MAX_PM_WINDOWS {
                let w = pm_win(s, slot);
                for off in 0..6 {
                    assert!(seen.insert(w + off), "{:#x} twice", w + off);
                    assert_eq!(server_of(w + off), Some(s));
                    assert_eq!(pm_slot_of(w + off), Some(slot));
                }
            }
            // The last conversation's block still ends inside this server's.
            assert!(pm_win(s, MAX_PM_WINDOWS - 1) + 0x3F < server_win(s + 1));
        }
    }

    /// `pm_slot_of` is total and refuses everything that is not a
    /// conversation, which is what lets the shell ask it of any event.
    #[test]
    fn pm_slot_of_refuses_everything_that_is_not_a_conversation() {
        for id in [
            0,
            SIDEBAR_WIN,
            MESSAGES_WIN,
            server_win(1),
            chat_log(1),
            files_win(1),
            upload_win(1),
            server_win(1) + PM_SLOT_BASE - 1,
        ] {
            assert_eq!(pm_slot_of(id), None, "{id:#x}");
        }
    }

    /// Past the last slot must stop rather than fold into the next server.
    #[test]
    #[should_panic(expected = "id block holds")]
    fn a_conversation_past_the_cap_stops() {
        pm_win(1, MAX_PM_WINDOWS);
    }

    /// The buttons and their ids are one thing: `files_btn_of` reads back
    /// every button and nothing else.
    #[test]
    fn the_browser_buttons_read_back() {
        for i in 0..FILE_BUTTONS.len() {
            assert_eq!(files_btn_of(files_btn(3, i)), Some(i));
        }
        assert_eq!(files_btn_of(files_win(3)), None);
        assert_eq!(files_btn_of(files_status(3)), None);
        assert_eq!(files_btn_of(SIDEBAR_WIN), None);
        assert!(!FILE_BUTTONS.is_empty());
    }

    /// The six new actions are in the applications range, distinct from each
    /// other and from everything slice 6 had, and inside the gap the scale and
    /// picker blocks leave.
    #[test]
    fn the_new_actions_are_distinct_and_in_range() {
        let new = [
            act::MESSAGES,
            act::FILE_BROWSER,
            act::TRANSFERS,
            act::NEWS,
            act::IDENTITY,
            act::SEND_MESSAGE,
        ];
        let old = [
            act::CONNECT,
            act::ADDRESS_BOOK,
            act::DISCONNECT,
            act::QUIT,
            act::SHOW_GREETING,
            act::COPY_LINE,
            act::CLEAR_CHAT,
            act::SCALE,
            act::PICK_SERVER,
        ];
        let mut seen = std::collections::HashSet::new();
        for a in new.iter().chain(old.iter()) {
            assert!(*a >= menu_action::APP_BASE, "{a:#x} is the WindowSet's");
            assert!(seen.insert(*a), "{a:#x} means two things");
        }
        for a in new {
            assert!(a > act::SCALE + act::SCALES.len() as u32);
            assert!(a < act::PICK_SERVER);
        }
    }

    /// The fifteen context-menu commands slice 8 wired are distinct from each
    /// other, from everything above them, and inside the gap the scale and
    /// picker blocks leave.
    ///
    /// A separate test from [`the_new_actions_are_distinct_and_in_range`]
    /// rather than an edit to it: that one is slice 7's statement about slice
    /// 7's numbers, and it still holds unchanged.
    #[test]
    fn the_context_menu_actions_are_distinct_and_in_range() {
        let ctx = [
            act::FILE_OPEN,
            act::FILE_DOWNLOAD,
            act::FILE_REFRESH,
            act::FILE_UP,
            act::FILE_UPLOAD,
            act::FILE_NEW_FOLDER,
            act::FILE_RENAME,
            act::FILE_MOVE,
            act::FILE_ALIAS,
            act::FILE_DELETE,
            act::FILE_SEARCH,
            act::GET_INFO,
            act::FOLDER_ACCESS,
            act::KICK_BAN,
            act::BROADCAST,
            act::EMPTY_TRASH,
            act::ROOM_DELETE,
            act::ROOM_SETTINGS,
            act::PRIVATE_CHAT,
            act::CONN_MONITOR,
            act::PROC_MONITOR,
            act::ACCOUNTS,
            act::CHANGE_PASSWORD,
            act::HISTORY,
            act::ALL_SERVERS,
            act::XFER_PAUSE,
            act::SERVER_SETTINGS,
            act::APPEARANCE,
            act::XFER_RESUME,
            act::XFER_CANCEL,
            act::XFER_CLEAR,
            act::BOOK_CONNECT,
            act::BOOK_EDIT,
            act::BOOK_REMOVE,
            act::BOOK_ADD,
            act::NEWS_POST,
            act::NEWS_REFRESH,
            act::NEWS_REPLY,
            act::NEWS_DELETE,
        ];
        let older = [
            act::CONNECT,
            act::ADDRESS_BOOK,
            act::DISCONNECT,
            act::QUIT,
            act::SHOW_GREETING,
            act::COPY_LINE,
            act::CLEAR_CHAT,
            act::SCALE,
            act::MESSAGES,
            act::FILE_BROWSER,
            act::TRANSFERS,
            act::NEWS,
            act::IDENTITY,
            act::SEND_MESSAGE,
            act::PICK_SERVER,
        ];
        let mut seen = std::collections::HashSet::new();
        for a in ctx.iter().chain(older.iter()) {
            assert!(*a >= menu_action::APP_BASE, "{a:#x} is the WindowSet's");
            assert!(seen.insert(*a), "{a:#x} means two things");
        }
        for a in ctx {
            assert!(a > act::SEND_MESSAGE, "{a:#x} is inside slice 7's block");
            assert!(a < act::PICK_SERVER, "{a:#x} is inside the picker's block");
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
