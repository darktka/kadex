//! Every popup the client can open, what each item means, and — just as
//! important — which items are here to say that a feature is not built yet.
//!
//! # Why this is one file and not four
//!
//! `kdx-ui` gives an application two halves of a menu and no middle:
//! [`WindowSet::open_menu`](kdx_ui::window::WindowSet::open_menu) takes a
//! `Vec<MenuItem>` whose `action` is an opaque `u32`, and hands that same `u32`
//! back as `EventKind::MenuPicked`. The toolkit never looks at it. So the
//! *contents* of every menu, *when each item is enabled*, and *what an action
//! means* are application logic, and if they are spread over `shell.rs`,
//! `serverwin.rs` and `connect.rs` then the one thing that must agree —
//! the number written into the item and the number matched on the way back —
//! is written down in two files that no compiler compares. Here it is written
//! once: [`decode`] is the only place an action becomes a meaning, and every
//! builder below goes through the same constants it matches on.
//!
//! # Ported, and from where
//!
//! `impl/kdx_gui.py` is the reference for every label and for two behaviours
//! worth carrying verbatim:
//!
//! * `server_menu` — the connection list with duplicate-address counting
//!   (`"host #1"` / `"host #2"`), a `✓` on the one in view, and `(n users)`
//!   after it. Two connections to the same address are legitimate and would
//!   otherwise be two identical lines with no way to tell them apart.
//! * `scale_menu` — five sizes, each `"✓ Name (125%)"`, the tick on the one in
//!   force.
//!
//! The *shape* of the whole menu system is the vendor client's, because that is
//! what a KDX user expects: a `Commands` popup off the button bar, a per-server
//! menu off the connection row, and commands on the object itself. Haxial's own
//! documentation is blunt about the last one — the client "relies heavily on
//! Context Menus", and without them "it might seem like the program is missing
//! functions" — which is why a second-click on the chat log and on the user
//! list both answer with something rather than nothing.
//!
//! # The rule about deferred items — INVENTED, and argued
//!
//! Slice 6 builds connect, chat and the user list. Everything else in §9 of the
//! contract is later. Those commands are **present and disabled**, never
//! absent. A menu that silently lacks half its commands is indistinguishable
//! from a menu whose commands are somewhere else, and the person hunting for
//! Accounts has no way to tell "not built" from "not found" — which is exactly
//! the confusion the vendor's own documentation warns about above. A greyed
//! `Accounts…` says both things at once. [`Deferred`] carries the seam each one
//! attaches to, so the later slice knows what it is filling in and the status
//! line has something true to say.
//!
//! `Menu::on_mouse_down` only emits a pick for an item whose `enabled` is true,
//! so a disabled item cannot reach [`decode`] by being clicked. Its action
//! number still exists and still decodes, so turning one on is deleting one
//! `.disabled()` call and adding an arm to the shell's `on_menu`.
//!
//! # What this file does NOT do
//!
//! It never touches the window set except through [`open_under`], it holds no
//! state, and it knows nothing about `ServerState`, sessions or sockets: every
//! builder takes [`Facts`], which is a borrowed view the shell fills in. That
//! is what lets the whole file be tested without a screen, a socket or a
//! server — see the tests at the foot.

use kdx_ui::app::Ui;
use kdx_ui::widgets::{locate_mut, MenuIcon, MenuItem};
use kdx_ui::window::menu_action;
use kdx_ui::{Point, WidgetId};

use crate::ids::act;

// =============================================================================
// The action space
// =============================================================================

/// The first action number this file allocates for itself.
///
/// `ids.rs` owns the actions the client can actually *do* (`act::CONNECT` and
/// its neighbours, `act::SCALE + 0..5`, `act::PICK_SERVER + n`). The deferred
/// items need numbers too — a disabled item still carries one, and it is the
/// number the later slice will enable — but they are not the shell's dispatch
/// table, so they live here.
///
/// The gap to [`act::PICK_SERVER`] is deliberate and is checked below rather
/// than assumed: the picker's range is open-ended in `n`, so the two blocks
/// could only ever be proved apart by capping one of them. See [`MAX_PICKABLE`].
const LATER_BASE: u32 = menu_action::APP_BASE + 0x800;

/// A line that is text and not a command.
///
/// `(not connected)` in an empty server picker is the only one so far. It needs
/// an action because every [`MenuItem`] has one, and it must not borrow another
/// item's: an artifact that printed the *Messages* seam beside `(not
/// connected)` is how this was noticed.
const NOTICE: u32 = LATER_BASE - 1;

/// The most connections the server picker will number.
///
/// `act::PICK_SERVER + n` has to stay inside its own block, and "there will
/// never be that many servers" is precisely the kind of unvaried condition this
/// project has been bitten by seven times. The cap is a real one: the picker
/// lists at most this many even if the screen had room, and the height budget
/// in [`server_menu`] normally bites first at around nine.
pub const MAX_PICKABLE: usize = 0x100;

// A menu action below `APP_BASE` is one the WindowSet acts on itself and takes
// out of the event stream, so it would never reach the shell at all.
const _: () = assert!(LATER_BASE > menu_action::APP_BASE);
// The two application blocks must not meet.
const _: () = assert!(act::PICK_SERVER + MAX_PICKABLE as u32 <= LATER_BASE);

// =============================================================================
// Things that are not built yet
// =============================================================================

/// One command that exists in the menus and does not exist in the client.
///
/// `seam` is the §9 line: what a later slice hangs the feature off. It is in
/// the binary rather than in a comment because it is the honest answer to
/// "why is this grey", and the status line can print `name` when the sidebar's
/// equivalent button is pressed (`shell` does exactly that for `Messages`,
/// `File Transfers`, `File Browser` and `News`).
///
/// Compared by value rather than by address: two references to the same entry
/// are the same command, and so is a copy of one.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Deferred {
    pub action: u32,
    /// How it reads in a menu, ellipsis included where it would open a window.
    pub label: &'static str,
    /// The feature's short name, for `"<name>: a later slice"`.
    pub name: &'static str,
    /// What it attaches to when somebody builds it.
    pub seam: &'static str,
}

/// Every command the menus show and the client cannot yet do.
///
/// # One `static` each, and a list of references — not an array and an index
///
/// This was a `[Deferred; 25]` with a `later!(N)` macro that indexed it
/// **positionally**, and `decode` found an entry by searching for its action.
/// The two together were a trap with a fuse in it: deleting one entry
/// renumbered every constant below it *silently*, so `NEWS` would go on
/// compiling while pointing at `History…`, and the only symptom would be a
/// greyed menu item with the wrong words in it. Slice 7 deletes six entries at
/// once, which is exactly the change that would have sprung it.
///
/// So each command is its own `static` with its own name, and this is a list of
/// references to them. Deleting a command is now deleting its `static` and its
/// line below, and **nothing renumbers**, because there is no number: the array
/// length is inferred and `every_action_is_its_own` proves the actions are
/// distinct rather than trusting the arithmetic that assigns them.
///
/// `static`, not `const`: [`decode`] hands out `&'static Deferred`, and a
/// `const` has no address to borrow.
pub static DEFERRED: [&Deferred; 1] = [
    // **One left, and it now waits only for wiring, not a capture.** Slice 22
    // built voice and slice 23 built the mesh: `call::Voice` holds N calls at
    // once, one microphone fanned out to all of them, `mixer::Mixer` summing
    // what comes back, and a `Conference` button in Voice Controls that calls
    // everybody.
    //
    // Driving that mesh from a chat room means learning the room members'
    // addresses, and §9.1 says the server hands them out through 222/223 —
    // which is now recovered (`captures/rust-dcc222/`, a voice chat answers a
    // 222 with a 223 of the others' `host:port`; the old "error 0x14" was a
    // non-voice chat being asked). The codec and `kdxd` both have it.
    //
    // What is left is client wiring: a room-menu entry that sends 222, parses
    // the 223 and dials each peer. It stays greyed until that exists, and the
    // seam now says "wire it", not "capture it". Meanwhile the same conference
    // is a few clicks away in Voice Controls, where §8.2 says the vendor puts
    // outbound DCC anyway.
    &VOICE_CONFERENCE,
];
// `APPEARANCE` used to be here, holding `LATER_BASE + 1`. Its seam read
// "hap::list_appearances + hap::to_theme + retheme over every window;
// Client::set_theme is the one function to add" — and slice 19 adds exactly
// that one function. **`LATER_BASE + 1` is not reused**: the numbers below keep
// the values they had, because an action number that changes meaning is the
// trap the doc comment above `DEFERRED` describes.

// `VOICE` used to be here at `LATER_BASE + 2`, with a seam reading "a peer
// connection and a listener, not a session; not in this crate at all, and
// impl/kdxui/sounds.py must never enter kdx-ui". Two of those three were right:
// there IS a peer connection and a listener, and `kdxui`'s sounds stayed out —
// `kdx-gui::audio` is where a device belongs, because `kdx-ui` is a toolkit and
// `kdx-net` is what `kdxd` is built from. The third was wrong: voice is very
// much in this crate now. **`LATER_BASE + 2` is not reused.**




























static VOICE_CONFERENCE: Deferred = Deferred {
    action: LATER_BASE + 34,
    label: "Voice Conference With This Room",
    name: "Voice Conference",
    // **The mesh is built.** `call::Voice` holds N calls at once, one
    // microphone fanned out to all of them and `mixer::Mixer` summing what
    // comes back, and Voice Controls has a `Conference` button that calls
    // everybody at once. What is NOT built is this command, which is the same
    // thing driven from a chat room — and the blocker is a specific message.
    //
    // §9: joining a room flagged CHAT_FLAG_VOICE "makes the client DCC-connect
    // to everyone else in the room", and "the server's only role is handing out
    // peers' DCC addresses via 222/223". **222/223 is now recovered** (§9.1): a
    // voice chat answers a 222 with a 223 of the other members' `host:port`;
    // the "error 0x14" it was thought to always give was a non-voice chat.
    //
    // So the room half needs client wiring, not a capture. Until it is wired, a room's
    // members can be conferenced by dialling them in Voice Controls, which is
    // where §8.2 says the vendor puts outbound DCC anyway.
    seam: "the MESH is built - call::Voice holds N calls, mixer::Mixer sums \
           them, and Voice Controls conferences everybody at once. What is \
           missing is 222/223 Get Chat DCC Addresses, which is how a ROOM \
           hands out its members' addresses (§9) and which is not recovered: a \
           server answers 222 with error 0x14 because DCC is peer to peer. \
           This needs a two-client capture, not code",
};


/// A deferred command, greyed, under its own label.
fn later(d: &Deferred, icon: MenuIcon) -> MenuItem {
    MenuItem::new(d.label, d.action).icon(icon).disabled()
}

/// A deferred command with no icon.
///
/// `transfers_context` and `addrbook_context` are the two handlers in
/// `kdx_gui.py` whose tuples are `(label, action)` and never `(label, action,
/// icon)`, so both of those menus are iconless top to bottom. An icon on the
/// one greyed row of an otherwise plain menu would be the only picture in it.
/// Unused since the last deferred row without an icon became a command.
/// Kept for [`later_as`]'s reason: `DEFERRED` still has nine entries.
#[allow(dead_code)]
fn later_plain(d: &Deferred) -> MenuItem {
    MenuItem::new(d.label, d.action).disabled()
}

/// A live command, or that same item greyed because there is nothing to act on.
///
/// The rule the whole file already follows — `chat_context_menu` greys `Copy
/// Line` past the last row rather than dropping it — written once, because five
/// more menus is five more chances to get it each slightly differently. Grey and
/// not absent: *a menu whose shape changes with the row under the pointer makes
/// a missing command harder to find than a disabled one does.*
fn live_if(on: bool, item: MenuItem) -> MenuItem {
    if on {
        item
    } else {
        item.disabled()
    }
}

/// The same command under a different label.
///
/// The vendor client calls one feature `File Browser` on the button bar and
/// `Show Files` on a chat window's menu; both open the same window, so both
/// carry the same action and only the wording differs.
/// **Unused since the last deferred row that needed a custom label became a
/// command.** Kept rather than deleted: `DEFERRED` still has ten entries and
/// the next one to grow a count in its label — as `All Servers…` had — needs
/// exactly this, and rewriting it from memory is how the greyed-row styling
/// comes back subtly different.
#[allow(dead_code)]
fn later_as(d: &Deferred, label: &str, icon: MenuIcon) -> MenuItem {
    MenuItem::new(label, d.action).icon(icon).disabled()
}

// =============================================================================
// What an action means
// =============================================================================

/// Everything a picked menu item can amount to.
///
/// This is the whole of the menu system's output: `shell::Client::on_menu` is a
/// `match` on this and nothing else, so an action number never appears in the
/// shell and a menu label never appears in a dispatch.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Command {
    /// Open (or raise) the connect window.
    Connect,
    /// Open (or raise) the address book.
    AddressBook,
    /// Hang up the active server.
    Disconnect,
    /// Close the client.
    Quit,
    /// Show the active server's 107 greeting.
    ShowGreeting,
    /// Copy the row the context menu was opened on.
    CopyLine,
    /// Empty the chat transcript on screen — the vendor's `Clear Text`, which
    /// is for taking something off the screen without leaving the room. It does
    /// **not** touch the history log.
    ClearChat,
    /// Draw everything this much bigger, and remember it.
    Scale(f32),
    /// Make `servers[n]` the active one. An INDEX, not a `ServerId`, exactly as
    /// `act::PICK_SERVER + n` is defined: the menu was built from the same
    /// slice the shell holds, in the same order, in the same tick.
    PickServer(usize),

    // -------------------------------------------------------------------------
    // Slice 7: the six that stopped being `Later`
    // -------------------------------------------------------------------------
    //
    // Five of them carry nothing, because the window they open is either global
    // or keyed by the server the sidebar is already acting on. `SendMessage` is
    // the exception and it is the reason `shell::Context` exists: a menu pick
    // arrives with the POPUP's id in it, not the widget the popup was asked
    // for, so which person the second-click landed on has to have been
    // remembered when the menu was opened.

    /// The inbox: every conversation, on every server.
    Messages,
    /// The active server's file browser.
    FileBrowser,
    /// The transfers window.
    Transfers,
    /// The news window.
    News,
    /// Our own name, colours and icon — the vendor's `Settings…`.
    Identity,
    /// Write to whoever the user list's context menu was opened on.
    SendMessage,

    // -------------------------------------------------------------------------
    // Slice 8: the commands that live on the object
    // -------------------------------------------------------------------------
    //
    // **Not one of these names its subject**, and that is the whole discipline
    // this slice copies from `SendMessage`: `EventKind::MenuPicked` carries the
    // popup's id, so which file, which transfer, which book entry, which
    // newsgroup and which post were all resolved WHEN THE MENU OPENED and are
    // remembered in `shell::Context`. A file listing changes under an open menu
    // exactly as a user list does — a 401 from a `Refresh` can land between the
    // second-click and the pick — so an index stored here and looked up later
    // would act on whatever moved into that row.

    /// Descend into the folder the browser's menu was opened on.
    FileOpen,
    /// Fetch the file it was opened on.
    FileDownload,
    /// Ask for the folder the browser was standing in when it opened.
    FileRefresh,
    /// Ask for that folder's parent.
    FileUp,
    /// Open the upload dialog on that folder.
    FileUpload,
    /// Restart the stopped transfer the menu was opened on. The vendor's
    /// `Resume`; our button says `Retry` and `transfer_resume` is one function
    /// either way.
    TransferResume,
    /// Stop the running transfer it was opened on.
    TransferCancel,
    /// Drop the rows that have stopped, keeping the ones still moving.
    TransferClear,
    /// Dial the book entry the menu was opened on.
    BookConnect,
    /// Open the editor on it.
    BookEdit,
    /// Take it out of the file.
    BookRemove,
    /// Open the editor on a new entry.
    BookAdd,
    /// Open a draft on the newsgroup the menu was opened on.
    NewsPost,
    /// 605 to every live server — the tree's own Refresh.
    NewsRefresh,
    /// Open a draft quoting the post the menu was opened on.
    NewsReply,

    // -------------------------------------------------------------------------
    // Slice 9: the chat rooms
    // -------------------------------------------------------------------------
    //
    // Same discipline again: **not one of these names its room.** Which room
    // the second-click landed on is resolved when the menu opens and kept in
    // `shell::Context::Room`, because a 215 answering somebody else's Refresh
    // rewrites the room list exactly as a 401 rewrites a file listing.

    /// The ACTIVE server's room list.
    Rooms,
    /// 202 into the room the menu was opened on, and open its window.
    ChatJoin,
    /// 204 out of it, and close its window.
    ChatLeave,
    /// Open the topic box on it.
    ChatTopic,
    /// Open the invite box - on a person, from the user list; on a room, from
    /// that room's own window.
    ChatInvite,
    /// Open the new-room box.
    ChatNew,
    /// 214 again.
    ChatRefresh,

    // -------------------------------------------------------------------------
    // Slice 10: administering a newsgroup (§7.6)
    // -------------------------------------------------------------------------
    //
    // The same discipline once more: **neither Edit nor Delete names its
    // group.** Which group the second-click landed on is resolved when the menu
    // opens and kept in `shell::Context::NewsTree`, because a 606 answering
    // somebody else's Refresh renumbers the tree.

    /// Open the newsgroup editor with no group in it (600 Create Newsgroup).
    NewsgroupNew,
    /// Open it on the group the menu was opened on: 602 to read the record,
    /// 604 to write it back.
    NewsgroupEdit,
    /// Ask, then 601 Delete Newsgroup.
    NewsgroupDelete,

    // -- slice 10: the file browser's writes (§7.3) --------------------------
    //
    // Each carries **nothing**, for the reason the file commands above carry
    // nothing: what a command acts on is `files::Hit`, resolved when the menu
    // opened and held by the shell, because a listing changes under an open
    // menu and a form outlives a listing by longer still.
    /// Open the name box with no item in it (402 Create Folder).
    FileNewFolder,
    /// Open it on the item the menu was opened on (411 Set File Info).
    FileRename,
    /// Open the destination box on that item (407 Move).
    FileMove,
    /// The same box, for 403 Create Alias.
    FileAlias,
    /// Ask, then 405 Move To Trash.
    FileDelete,
    /// Ask — loudly — then 420 Launch File. **This runs a program on the
    /// SERVER's host** (§7.11), which is the only command in this client that
    /// does anything outside it.
    FileLaunch,
    /// Open the search window (452, and the 450 it needs first).
    FileSearch,
    /// Ask about whatever the menu was opened on — a 409 for an item, a 152
    /// for a person. **One command, two frames**: which one it is follows from
    /// `Context`, not from the action number, because it is one entry in the
    /// vendor's menus too.
    GetInfo,
    /// Open the §7.8 Folder Access editor (1106, and a 1103 per item).
    FolderAccess,
    /// Open the kick dialog on the user the menu was opened over (150).
    KickBan,
    /// Open the broadcast box (154).
    Broadcast,
    /// Ask, then 421 Empty Trash.
    EmptyTrash,
    /// 612 Delete News Message, on the post the menu was opened over.
    NewsDelete,
    /// Ask, then 201 Delete Chat, on the room the menu was opened over.
    RoomDelete,
    /// 200 Create Private Chat, then a 211 into the id its 216 carries.
    PrivateChat,
    /// 218 Get Chat, then 220 Set Chat over the 219 it answers.
    RoomSettings,
    /// Open the Connection Monitor (140, then 142).
    ConnMonitor,
    /// Open the Process Monitor (800).
    ProcMonitor,
    /// Open the Accounts editor (512, and a 505 beside it).
    Accounts,
    /// Open the Change Own Password box (550).
    ChangePassword,
    /// Open the History window. **Nothing goes on the wire.**
    History,
    /// Open the All Servers window. Also local.
    AllServers,
    /// Park or resume the transfer the menu was opened on. Local.
    TransferPause,
    /// Open Server Settings (170, then 172).
    ServerSettings,
    /// Open the Appearance picker. **Nothing goes on the wire**: a `.hap` is a
    /// file on this disk and wearing one repaints this client only.
    Appearance,
    /// Open Voice Controls (§9). **Nothing goes to a server**: a call is
    /// peer-to-peer, and opening the window is what makes this client
    /// answerable at all.
    Voice,
    /// Copy the whole transcript the menu was opened over. Local.
    CopyAll,
    /// Copy the description of the person the menu was opened over. Local.
    CopyDescription,
    /// Copy the name of the item the menu was opened over. Local.
    CopyName,
    /// Redraw the user list. **Nothing goes on the wire** — see
    /// [`crate::ids::act::REFRESH_USERS`].
    RefreshUsers,
    /// Open the n-th URL in the line the menu was opened over. Local.
    OpenUrl(usize),
    /// A command that is in the menu to say it is not built. Unreachable by
    /// clicking — [`kdx_ui::widgets::Menu`] does not emit a pick for a disabled
    /// item — and decodable anyway, so a sidebar button can share the table and
    /// print the same name.
    Later(&'static Deferred),
    /// A line that says something and does nothing — see [`NOTICE`]. Like
    /// [`Command::Later`] it is always disabled and therefore unreachable by
    /// clicking; it decodes so that nothing in a menu is ever a number with no
    /// meaning.
    Notice,
}

/// The number a [`MenuItem`] carried, as a meaning.
///
/// Total over this file's own actions and `None` for anything else, which can
/// only be an action from a menu built somewhere it should not have been.
pub fn decode(action: u32) -> Option<Command> {
    const SCALE_END: u32 = act::SCALE + act::SCALES.len() as u32;
    const PICK_END: u32 = act::PICK_SERVER + MAX_PICKABLE as u32;
    const OPEN_URL_END: u32 = act::OPEN_URL + act::MAX_URLS as u32;
    match action {
        act::CONNECT => Some(Command::Connect),
        act::ADDRESS_BOOK => Some(Command::AddressBook),
        act::DISCONNECT => Some(Command::Disconnect),
        act::QUIT => Some(Command::Quit),
        act::SHOW_GREETING => Some(Command::ShowGreeting),
        act::COPY_LINE => Some(Command::CopyLine),
        act::CLEAR_CHAT => Some(Command::ClearChat),
        act::MESSAGES => Some(Command::Messages),
        act::FILE_BROWSER => Some(Command::FileBrowser),
        act::TRANSFERS => Some(Command::Transfers),
        act::NEWS => Some(Command::News),
        act::IDENTITY => Some(Command::Identity),
        act::SEND_MESSAGE => Some(Command::SendMessage),
        act::FILE_OPEN => Some(Command::FileOpen),
        act::FILE_LAUNCH => Some(Command::FileLaunch),
        act::FILE_DOWNLOAD => Some(Command::FileDownload),
        act::FILE_REFRESH => Some(Command::FileRefresh),
        act::FILE_UP => Some(Command::FileUp),
        act::FILE_UPLOAD => Some(Command::FileUpload),
        act::XFER_RESUME => Some(Command::TransferResume),
        act::XFER_CANCEL => Some(Command::TransferCancel),
        act::XFER_CLEAR => Some(Command::TransferClear),
        act::BOOK_CONNECT => Some(Command::BookConnect),
        act::BOOK_EDIT => Some(Command::BookEdit),
        act::BOOK_REMOVE => Some(Command::BookRemove),
        act::BOOK_ADD => Some(Command::BookAdd),
        act::NEWS_POST => Some(Command::NewsPost),
        act::NEWS_REFRESH => Some(Command::NewsRefresh),
        act::NEWS_REPLY => Some(Command::NewsReply),
        act::ROOMS => Some(Command::Rooms),
        act::CHAT_JOIN => Some(Command::ChatJoin),
        act::CHAT_LEAVE => Some(Command::ChatLeave),
        act::CHAT_TOPIC => Some(Command::ChatTopic),
        act::CHAT_INVITE => Some(Command::ChatInvite),
        act::CHAT_NEW => Some(Command::ChatNew),
        act::CHAT_REFRESH => Some(Command::ChatRefresh),
        act::NEWSGROUP_NEW => Some(Command::NewsgroupNew),
        act::NEWSGROUP_EDIT => Some(Command::NewsgroupEdit),
        act::NEWSGROUP_DELETE => Some(Command::NewsgroupDelete),
        act::FILE_NEW_FOLDER => Some(Command::FileNewFolder),
        act::FILE_RENAME => Some(Command::FileRename),
        act::FILE_MOVE => Some(Command::FileMove),
        act::FILE_ALIAS => Some(Command::FileAlias),
        act::FILE_DELETE => Some(Command::FileDelete),
        act::FILE_SEARCH => Some(Command::FileSearch),
        act::GET_INFO => Some(Command::GetInfo),
        act::FOLDER_ACCESS => Some(Command::FolderAccess),
        act::KICK_BAN => Some(Command::KickBan),
        act::BROADCAST => Some(Command::Broadcast),
        act::EMPTY_TRASH => Some(Command::EmptyTrash),
        act::NEWS_DELETE => Some(Command::NewsDelete),
        act::ROOM_DELETE => Some(Command::RoomDelete),
        act::PRIVATE_CHAT => Some(Command::PrivateChat),
        act::ROOM_SETTINGS => Some(Command::RoomSettings),
        act::CONN_MONITOR => Some(Command::ConnMonitor),
        act::PROC_MONITOR => Some(Command::ProcMonitor),
        act::ACCOUNTS => Some(Command::Accounts),
        act::CHANGE_PASSWORD => Some(Command::ChangePassword),
        act::HISTORY => Some(Command::History),
        act::ALL_SERVERS => Some(Command::AllServers),
        act::XFER_PAUSE => Some(Command::TransferPause),
        act::SERVER_SETTINGS => Some(Command::ServerSettings),
        act::APPEARANCE => Some(Command::Appearance),
        act::VOICE => Some(Command::Voice),
        act::COPY_ALL => Some(Command::CopyAll),
        act::COPY_DESCRIPTION => Some(Command::CopyDescription),
        act::COPY_NAME => Some(Command::CopyName),
        act::REFRESH_USERS => Some(Command::RefreshUsers),
        a if (act::OPEN_URL..OPEN_URL_END).contains(&a) => {
            Some(Command::OpenUrl((a - act::OPEN_URL) as usize))
        }
        NOTICE => Some(Command::Notice),
        a if (act::SCALE..SCALE_END).contains(&a) => {
            Some(Command::Scale(act::SCALES[(a - act::SCALE) as usize]))
        }
        a if (act::PICK_SERVER..PICK_END).contains(&a) => {
            Some(Command::PickServer((a - act::PICK_SERVER) as usize))
        }
        // `.copied()` because `DEFERRED` now holds references: the entry
        // itself is the `static`, and the array is a list of pointers to them.
        a => DEFERRED.iter().find(|d| d.action == a).copied().map(Command::Later),
    }
}

// =============================================================================
// What the menus need to know
// =============================================================================

/// One connection, as a menu sees it.
///
/// Borrowed, and only the four fields a menu can show. `menu.rs` deliberately
/// does not name `state::ServerState`: a menu that took the state type would be
/// a menu that could not be tested without one, and the state type is another
/// owner's file.
#[derive(Clone, Copy, Debug)]
pub struct ServerRow<'a> {
    /// `"host:port"`, or `"name (host:port)"` once 105 has arrived.
    pub label: &'a str,
    /// What 105 called itself. Empty until then.
    pub name: &'a str,
    pub users: usize,
    /// False once the socket has gone. The row stays — the window and its
    /// conversation stay too — but there is nothing left to disconnect.
    pub up: bool,
}

/// Everything the menus read, gathered by the shell at the moment of opening.
///
/// Passed by reference and never stored: a menu is built from the state of one
/// instant, shown, and thrown away.
#[derive(Clone, Copy, Debug)]
pub struct Facts<'a> {
    pub servers: &'a [ServerRow<'a>],
    /// Index into `servers` of the one the sidebar acts on.
    pub active: Option<usize>,
    /// [`Ui::user_scale`], not [`Ui::scale`]: the tick belongs beside the size
    /// the person chose, not beside that size multiplied by whatever the
    /// display asked for. On a Retina panel `scale()` is 2.0 with the setting
    /// at 1.0, and a tick on `Largest` would be a lie.
    pub scale: f32,
    /// Whether the active server sent a 107 worth showing.
    pub has_greeting: bool,
    /// The screen's height in LOGICAL pixels — `ui.windows().screen().1`,
    /// together with [`kdx_ui::Theme::row_h`]. Both are here because a popup
    /// does not scroll: see [`server_menu`].
    ///
    /// It is the MONITOR's height now, learnt from the platform, where it used
    /// to be the fiction "the drawing buffer divided by the scale". The
    /// sentence that used to be here — *therefore smaller at 200%, not larger*
    /// — was true of that fiction and is not true of a monitor: a logical pixel
    /// is the same pixel at every text size, so this number does not move when
    /// somebody picks `Largest`. The menu still fits, because the menu's own
    /// rows are measured in the same logical pixels.
    pub avail_h: i32,
    pub row_h: i32,
}

impl<'a> Facts<'a> {
    fn active_row(&self) -> Option<&ServerRow<'a>> {
        self.servers.get(self.active?)
    }

    /// The active server's label, for `"Disconnect <label>"`.
    fn active_label(&self) -> Option<&str> {
        self.active_row().map(|s| s.label)
    }
}

// =============================================================================
// The Commands menu — the button bar's own
// =============================================================================

/// What the five sizes are called.
///
/// `kdx_gui.py::SCALES` names them `Smaller / Normal / Larger / Large /
/// Largest`. Its first value was 0.85 and `act::SCALES`'s is 0.75, because
/// `kdx_ui::app::MIN_SCALE` is 0.75 and offering a size that silently clamps to
/// a different one is worse than offering the smallest one there is.
///
/// The length is tied to `act::SCALES` by the array type, so adding a size
/// without naming it does not compile.
const SCALE_NAMES: [&str; act::SCALES.len()] = ["Smaller", "Normal", "Larger", "Large", "Largest"];

/// `"✓ "` on the item in force, three spaces on the others.
///
/// `kdx_gui.py` marks its menus this way rather than with a check column
/// because a popup has no column to put one in. The three spaces matter: a tick
/// that pushes its own label sideways makes the whole menu shuffle as the
/// selection moves.
fn tick(on: bool) -> &'static str {
    if on {
        "\u{2713} "
    } else {
        "   "
    }
}

/// The five text sizes, ticked.
///
/// `kdx_gui.py::scale_menu`, ported, including the `(125%)` suffix — the name
/// alone says which is bigger and not by how much.
fn scale_items(f: &Facts) -> Vec<MenuItem> {
    act::SCALES
        .iter()
        .enumerate()
        .map(|(i, &v)| {
            let on = (f.scale - v).abs() < 0.01;
            MenuItem::new(
                format!(
                    "{}{} ({}%)",
                    tick(on),
                    SCALE_NAMES[i],
                    (v * 100.0).round() as i32
                ),
                act::SCALE + i as u32,
            )
        })
        .collect()
}

/// The `Commands` popup, opened under the sidebar's `Commands` button.
///
/// The vendor client's button bar has a `Commands` button because the bar
/// "cannot display every command — only the most commonly used"; this is that
/// list. It holds what is true of the *client*: connecting, the windows that
/// are not tied to one server, the text size, and the way out. Everything that
/// acts on one connection is in [`server_menu`], which is where the vendor puts
/// it too — its Commands button "also shows a list of all the servers you are
/// connected to, and you can click on one to show a sub-menu of all the
/// commands for that server". We have no submenus, so the list *is* the other
/// menu.
///
/// DIVERGENCE from the slice-6 contract §5, deliberate: the contract's
/// `Commands` is ten items and puts `Disconnect` here. It is still here, and
/// the deferred windows have been added around it under the rule in the module
/// doc, while the server-only commands moved to [`server_menu`]. The reason is
/// height, and it is arithmetic rather than taste — see [`menu_height`] and the
/// test `commands_menu_fits_the_smallest_screen_we_can_produce`.
pub fn commands_menu(f: &Facts) -> Vec<MenuItem> {
    let mut items = vec![
        MenuItem::new("Connect…", act::CONNECT).icon(MenuIcon::Connect),
        MenuItem::new("Address Book…", act::ADDRESS_BOOK).icon(MenuIcon::Server),
        MenuItem::separator(),
        MenuItem::new("Messages…", act::MESSAGES).icon(MenuIcon::Chat),
        // The one per-server command on this menu, so it is the one that can
        // be unavailable: `Role::Files` is keyed by connection (§5.1), and a
        // browser with no server to browse would open on an empty listing and
        // a path of nothing.
        browser_item(f),
        // The second per-server command on this menu, and greyed for
        // `browser_item`'s reason: a room list with no connection to list is a
        // window that opens empty. `Chat` on the button bar raises the public
        // room; this is the rest of them (§6.8).
        rooms_item(f),
        MenuItem::new("File Transfers…", act::TRANSFERS).icon(MenuIcon::Down),
        MenuItem::new("News…", act::NEWS).icon(MenuIcon::News),
        MenuItem::new("History\u{2026}", act::HISTORY).icon(MenuIcon::Info),
        MenuItem::separator(),
        // The vendor's own wording for the window that edits the identity —
        // name, colours, icon — which is what `Role::Identity` is.
        MenuItem::new("Settings…", act::IDENTITY).icon(MenuIcon::Gear),
        MenuItem::new("Appearance\u{2026}", act::APPEARANCE).icon(MenuIcon::Gear),
        // **No `UPnP Journal…` item here**, and not for want of somewhere to
        // put it: this menu is already within four pixels of `SMALLEST_H` and
        // one more row clamps its bottom item off a 384px screen with no way
        // to scroll to it. The vendor does not put it on a menu either — its
        // route is the `UPnP Journal…` button inside Voice Controls, which is
        // the window it is about. `kdx_gui.py` does the same.
        MenuItem::new("Voice Controls\u{2026}", act::VOICE).icon(MenuIcon::Chat),
        MenuItem::separator(),
    ];
    items.extend(scale_items(f));
    items.push(MenuItem::separator());

    // Show Greeting is the active server's 107. It is not merely "is there a
    // server": a server that sent no greeting has nothing to show, and a window
    // that opens empty is worse than a command that is visibly unavailable.
    let greeting = MenuItem::new("Show Greeting", act::SHOW_GREETING).icon(MenuIcon::Info);
    items.push(if f.has_greeting && f.active_row().is_some() {
        greeting
    } else {
        greeting.disabled()
    });
    items.push(disconnect_item(f));
    items.push(MenuItem::new("Exit", act::QUIT).icon(MenuIcon::Delete));
    items
}

/// `File Browser…`, greyed when there is no connection to browse.
///
/// Its own function for `disconnect_item`'s reason: the rule is "shown and
/// disabled, never absent" — a menu whose length changes with the connection
/// state is a menu whose items move under the pointer — and a rule written
/// twice is a rule that gets applied once.
fn browser_item(f: &Facts) -> MenuItem {
    let it = MenuItem::new("File Browser…", act::FILE_BROWSER).icon(MenuIcon::File);
    if f.active_row().is_some() {
        it
    } else {
        it.disabled()
    }
}

/// `Chat Rooms…`, greyed when there is no connection whose rooms to list.
///
/// [`browser_item`]'s twin, and its own function for the same reason: the rule
/// is "shown and disabled, never absent", and a rule written twice is a rule
/// that gets applied once.
fn rooms_item(f: &Facts) -> MenuItem {
    let it = MenuItem::new("Chat Rooms…", act::ROOMS).icon(MenuIcon::Chat);
    if f.active_row().is_some() {
        it
    } else {
        it.disabled()
    }
}

/// `Disconnect <label>`, or a grey `Disconnect` when there is nothing to hang
/// up.
///
/// `kdx_gui.py::server_menu` omits the item entirely when `self.servers` is
/// empty. Shown-and-disabled instead, for the reason in the module doc: the
/// command exists, and a menu whose length changes with the connection state is
/// a menu whose items move under the pointer.
///
/// A server whose link is `Down` keeps its row and its window — the contract is
/// explicit that a dropped socket must not take the conversation off the screen
/// — so `up` is what decides this, not "is there an active server".
fn disconnect_item(f: &Facts) -> MenuItem {
    let it = match f.active_label() {
        Some(l) => MenuItem::new(format!("Disconnect {l}"), act::DISCONNECT),
        None => MenuItem::new("Disconnect", act::DISCONNECT),
    }
    .icon(MenuIcon::Delete);
    if f.active_row().map(|s| s.up).unwrap_or(false) {
        it
    } else {
        it.disabled()
    }
}

// =============================================================================
// The server picker — the connection list, and one server's commands
// =============================================================================

/// The popup under the sidebar's server row.
///
/// `kdx_gui.py::server_menu`, ported: the connections with a `✓` on the one in
/// view and `(n users)` after each, then the commands. The duplicate counting
/// is verbatim and the reason is its comment — two connections to the same
/// address are legitimate, "a second login, or the same server as another
/// account", and would otherwise be two identical lines.
///
/// **The height budget.** `kdx_ui::widgets::Menu` does not scroll and
/// `WindowSet::open_menu` clamps a popup to the screen, so a menu taller than the
/// screen loses its bottom items with no way to reach them. That is not
/// hypothetical: at `Ui::set_scale(2.0)` a 1024x768 window is a 512x384
/// screen, which holds about nine connection rows above this menu's fixed
/// tail. So the list is capped at what fits, and the overflow is announced on
/// the `All Servers…` row, which is where the full list will live anyway.
pub fn server_menu(f: &Facts) -> Vec<MenuItem> {
    let mut items = Vec::new();

    // How many connection rows there is room for. The tail below is a fixed
    // eleven rows and three separators; measuring it rather than counting it by
    // eye means the budget cannot go stale when an item is added.
    let tail = server_tail(f, 0);
    let room = f.avail_h - menu_height(&tail, f.row_h);
    let max_rows = (room / f.row_h.max(1)).clamp(1, MAX_PICKABLE as i32) as usize;
    let shown = f.servers.len().min(max_rows);

    // kdx_gui.py::server_menu, verbatim: count the labels first, then number
    // only the ones that repeat.
    let mut seen: Vec<(&str, usize)> = Vec::new();
    for s in f.servers {
        match seen.iter_mut().find(|(l, _)| *l == s.label) {
            Some((_, n)) => *n += 1,
            None => seen.push((s.label, 1)),
        }
    }
    let mut counted: Vec<(&str, usize)> = Vec::new();
    for (i, s) in f.servers.iter().take(shown).enumerate() {
        let repeated = seen.iter().any(|(l, n)| *l == s.label && *n > 1);
        let name = if repeated {
            let n = match counted.iter_mut().find(|(l, _)| *l == s.label) {
                Some((_, n)) => {
                    *n += 1;
                    *n
                }
                None => {
                    counted.push((s.label, 1));
                    1
                }
            };
            format!("{} #{n}", s.label)
        } else {
            s.label.to_string()
        };
        items.push(
            MenuItem::new(
                format!(
                    "{}{name} ({} user{})",
                    tick(f.active == Some(i)),
                    s.users,
                    if s.users == 1 { "" } else { "s" }
                ),
                act::PICK_SERVER + i as u32,
            )
            .icon(MenuIcon::Server),
        );
    }
    if f.servers.is_empty() {
        // The Python's `("(not connected)", lambda: None)`. A menu with only
        // commands in it would say nothing about why they are grey.
        items.push(MenuItem::new("(not connected)", NOTICE).disabled());
    }
    items.extend(server_tail(f, f.servers.len().saturating_sub(shown)));
    items
}

/// Everything below the connection list. Built separately so that
/// [`server_menu`] can measure it before deciding how many rows are left.
///
/// `hidden` is how many connections did not fit, which is said on the
/// `All Servers…` row rather than dropped silently.
fn server_tail(f: &Facts, hidden: usize) -> Vec<MenuItem> {
    // **Live either way now.** The label still says how many rows the picker
    // above could not fit, because that is the reason somebody reaches for this
    // window — but the command itself is no longer deferred, so the count is a
    // fact about the menu rather than an apology for it.
    let all = MenuItem::new(
        if hidden == 0 {
            "All Servers\u{2026}".to_string()
        } else {
            format!("All Servers\u{2026} ({hidden} not shown)")
        },
        act::ALL_SERVERS,
    )
    .icon(MenuIcon::Server);
    vec![
        MenuItem::separator(),
        all,
        MenuItem::separator(),
        // The vendor's per-server submenu, in its own order: what you do to
        // people, then what an administrator does to the server.
        MenuItem::new("Broadcast\u{2026}", act::BROADCAST).icon(MenuIcon::Chat),
        MenuItem::new("Accounts\u{2026}", act::ACCOUNTS).icon(MenuIcon::User),
        MenuItem::new("Folder Access\u{2026}", act::FOLDER_ACCESS).icon(MenuIcon::File),
        MenuItem::new("Server Settings\u{2026}", act::SERVER_SETTINGS).icon(MenuIcon::Gear),
        MenuItem::new("Connection Monitor\u{2026}", act::CONN_MONITOR).icon(MenuIcon::Info),
        MenuItem::new("Process Monitor\u{2026}", act::PROC_MONITOR).icon(MenuIcon::Gear),
        MenuItem::new("Change Password\u{2026}", act::CHANGE_PASSWORD).icon(MenuIcon::Gear),
        MenuItem::new("Empty Trash\u{2026}", act::EMPTY_TRASH).icon(MenuIcon::Delete),
        MenuItem::separator(),
        // Last, because wanting another server is the usual reason for opening
        // this menu — `kdx_gui.py::server_menu`'s own docstring.
        MenuItem::new("Connect…", act::CONNECT).icon(MenuIcon::Connect),
        disconnect_item(f),
    ]
}

/// What the sidebar's server row says.
///
/// `kdx_gui.py::refresh_server_button`, ported with its reason: the row is one
/// narrow button, so it gets the server's own *name* and not the
/// name-and-address that `label` carries — the address is in the menu, where
/// there is room for it. The `▾` is what says the row opens something.
///
/// Here rather than in the sidebar because the arrow, the count and the menu
/// beneath them are one decision; splitting them across two files is how the
/// button comes to promise a menu that no longer exists.
pub fn server_button_text(f: &Facts) -> String {
    let mut label = match f.active_row() {
        Some(s) if !s.name.is_empty() => s.name.to_string(),
        Some(s) => s.label.to_string(),
        None => "no server".to_string(),
    };
    if f.servers.len() > 1 {
        label = format!("{label}  ({})", f.servers.len());
    }
    format!("{label} \u{25be}")
}

// =============================================================================
// Context menus — "the commands live on the object"
// =============================================================================

/// A second-click on the chat transcript.
///
/// `kdx_gui.py::_text_context`, which exists because Haxial's documentation
/// says you can "second-click on a non-editable non-selectable text item, and a
/// context menu will appear, giving you the option to copy that text".
///
/// `row` is `None` when the click landed past the last line; `Copy Line` is
/// then grey rather than absent, which is the same rule as everywhere else in
/// this file.
///
/// **`Clear Text` acts on the transcript the menu was opened over, and the
/// action does not say which one that is.** There is one `act::CLEAR_CHAT` and
/// `EventKind::MenuPicked` carries the popup's id, not the widget the popup was
/// asked for — so the shell has to remember the subject when it opens this
/// menu. That is stated here because it is the one place a second server's
/// window could quietly be cleared instead of the one you clicked.
///
/// **The URL items are `_text_context`'s, and the divergence is over.** The
/// Python appends an `Open <url>` item per URL in the line, up to three, and
/// none when the line has none; this used to be a single greyed `Open URL`,
/// because a menu that changes shape with the line under the pointer would only
/// have made a missing feature harder to find. It is not missing now, so the
/// menu takes the vendor's shape: `act::OPEN_URL + n` is the n-th URL in the
/// line, and the shell finds it again in the context it opened the menu with.
///
/// The label is elided at 40 characters, which is the Python's number, so the
/// URL a person sees is not always the whole URL that will open — which is why
/// the shell's status line names the whole of it when it does.
pub fn chat_context_menu(row: Option<usize>, line: Option<&str>) -> Vec<MenuItem> {
    let copy = MenuItem::new("Copy Line", act::COPY_LINE).icon(MenuIcon::File);
    let mut items = vec![
        if row.is_some() { copy } else { copy.disabled() },
        MenuItem::new("Copy All", act::COPY_ALL).icon(MenuIcon::File),
    ];
    for (i, url) in line
        .map(crate::desktop::urls)
        .unwrap_or_default()
        .into_iter()
        .take(act::MAX_URLS)
        .enumerate()
    {
        let shown = if url.chars().count() > 40 {
            let cut: String = url.chars().take(40).collect();
            format!("{cut}\u{2026}")
        } else {
            url
        };
        items.push(
            MenuItem::new(format!("Open {shown}"), act::OPEN_URL + i as u32)
                .icon(MenuIcon::Connect),
        );
    }
    items.extend([
        MenuItem::separator(),
        // The vendor's own wording, and its own purpose: "remove the contents
        // of the transcript text box — for example, to remove sensitive
        // information from the screen without leaving the chat".
        MenuItem::new("Clear Text", act::CLEAR_CHAT).icon(MenuIcon::Delete),
    ]);
    items
}

/// A second-click on the user list.
///
/// `kdx_gui.py::users_context`, and the same commands the vendor's User List
/// window offers. Every one of them is live: this menu was a statement about
/// what the client would do for several slices, and is now a menu.
///
/// `row` is `None` for a click off the end of the list, which leaves only the
/// command that is not about one person.
pub fn user_context_menu(row: Option<usize>) -> Vec<MenuItem> {
    let mut items = Vec::new();
    if row.is_some() {
        items.extend([
            MenuItem::new("Get Info", act::GET_INFO).icon(MenuIcon::Info),
            MenuItem::new("Send Message…", act::SEND_MESSAGE).icon(MenuIcon::Chat),
            MenuItem::new("Copy Description", act::COPY_DESCRIPTION).icon(MenuIcon::File),
            // The vendor's User List window offers ONE invite command, `Invite
            // To New Chat`, which makes a private room and asks the person into
            // it (200 -> 216 -> 211). We offer two, and the split is honest:
            // inviting somebody into a room that already exists is 211 alone
            // and is built; making the room first is 200, which is not.
            MenuItem::new("Invite To Chat…", act::CHAT_INVITE).icon(MenuIcon::User),
            MenuItem::new("Invite To New Chat\u{2026}", act::PRIVATE_CHAT).icon(MenuIcon::User),
            MenuItem::separator(),
            MenuItem::new("Kick / Ban\u{2026}", act::KICK_BAN).icon(MenuIcon::Delete),
            MenuItem::separator(),
        ]);
    }
    items.push(MenuItem::new("Refresh User List", act::REFRESH_USERS).icon(MenuIcon::Gear));
    items
}

/// What a second-click in the file browser landed on.
///
/// The two cases are a different FIRST COMMAND and nothing else, which is
/// `files_context`'s own shape: *"Open" for a folder, "Download" for a file*.
/// A `bool` would say the same thing and read as `Some(true)` at the call site.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FileTarget {
    Folder,
    File,
}

/// A second-click on the file listing.
///
/// `kdx_gui.py::files_context` (line 3506), ported in order and in wording. Its
/// shape is three groups: what to do with the thing under the pointer, then how
/// to move around, then what to do to the folder as a whole — and the middle
/// pair is present whether or not a row was hit, because `Refresh` and `Up One
/// Level` are about the FOLDER and a click on empty space is still a click in a
/// folder.
///
/// `on` is `None` for a click past the last row **and for the synthetic
/// `[ up ]` row**, which is `selected_item`'s rule (it subtracts the up row and
/// answers `None` for it): that row is not a file, so the commands about a file
/// have nothing to act on.
///
/// Everything on it is live now. The middle group was deferred for three
/// slices because every one of it is a WRITE and the read-only rule for public
/// servers makes a write untestable against anything but this tree's own
/// `kdxd`; `fileops.rs` says so at its head.
///
/// **`Launch…` is on a file and never on a folder**, and it is in a group of
/// its own — see the comment where it is added.
pub fn files_context_menu(on: Option<FileTarget>) -> Vec<MenuItem> {
    files_context_menu_for(on, false)
}

/// [`files_context_menu`] for a server whose protocol can carry a whole
/// folder (Hotline, `docs/hotline-protocol.md` §9.7): a folder row offers
/// `Download Folder` under `Open`.
pub fn files_context_menu_for(on: Option<FileTarget>, folders: bool) -> Vec<MenuItem> {
    let mut items = Vec::new();
    match on {
        Some(FileTarget::Folder) => {
            items.push(MenuItem::new("Open", act::FILE_OPEN).icon(MenuIcon::File));
            if folders {
                items.push(MenuItem::new("Download Folder", act::FILE_DOWNLOAD).icon(MenuIcon::Down));
            }
        }
        Some(FileTarget::File) => {
            items.push(MenuItem::new("Download", act::FILE_DOWNLOAD).icon(MenuIcon::Down));
        }
        None => {}
    }
    items.push(MenuItem::new("Refresh", act::FILE_REFRESH).icon(MenuIcon::Gear));
    items.push(MenuItem::new("Up One Level", act::FILE_UP).icon(MenuIcon::Up));
    if on.is_some() {
        // **All six are live.** Rename, Move, Make Alias and Delete are
        // `fileops`'s (§7.3); `Get Info` is 409/410, which also fills in the
        // browser's Kind column properly; and `Copy Name` reaches the
        // clipboard through `crate::desktop`, which is a process spawn and
        // says at its head why that is not a dependency.
        items.extend([
            MenuItem::separator(),
            MenuItem::new("Get Info", act::GET_INFO).icon(MenuIcon::Info),
            MenuItem::new("Copy Name", act::COPY_NAME).icon(MenuIcon::File),
            MenuItem::new("Rename\u{2026}", act::FILE_RENAME).icon(MenuIcon::File),
            MenuItem::new("Move\u{2026}", act::FILE_MOVE).icon(MenuIcon::File),
            MenuItem::new("Make Alias\u{2026}", act::FILE_ALIAS).icon(MenuIcon::File),
            MenuItem::new("Delete\u{2026}", act::FILE_DELETE).icon(MenuIcon::Delete),
        ]);
    }
    // **Its own group, and only on a file.** 420 runs a program on the
    // server's host (§7.11) — the one command here that acts outside this
    // client — so it does not sit in the row with Rename and Move where a
    // slipped pointer lands on it. A folder is not a program, and there is no
    // reading of "Launch" on one that is worth offering.
    if on == Some(FileTarget::File) {
        items.push(MenuItem::separator());
        items.push(MenuItem::new("Launch\u{2026}", act::FILE_LAUNCH).icon(MenuIcon::Gear));
    }
    items.extend([
        MenuItem::separator(),
        MenuItem::new("Upload\u{2026}", act::FILE_UPLOAD).icon(MenuIcon::Up),
        MenuItem::new("New Folder\u{2026}", act::FILE_NEW_FOLDER).icon(MenuIcon::File),
        MenuItem::new("Search Files\u{2026}", act::FILE_SEARCH).icon(MenuIcon::Info),
    ]);
    items
}

/// A second-click on the transfers list.
///
/// `kdx_gui.py::transfers_context` (line 3532), whose four commands are the
/// same four whatever the click landed on. Two DIVERGENCES, both deliberate:
///
/// * **`Pause` is grey.** There is no pause in this client: `transfer.rs`'s run
///   loop tests one flag a block and that flag is Cancel. See
///   [`PAUSE_TRANSFER`] for what a pause would attach to.
/// * **`Resume` and `Cancel` are grey with no row under the pointer**, which
///   the Python does not do — it offers them and then answers `"select a
///   transfer to cancel"`. Greying is this file's rule everywhere else and it
///   is the more honest of the two: the menu already knows the answer.
///
/// `Resume` is the vendor's word for what our button calls `Retry`;
/// `transfer_resume` is one function either way, and it restarts a download
/// from zero because §7.4 has no range request.
pub fn transfers_context_menu(row: Option<usize>) -> Vec<MenuItem> {
    let on = row.is_some();
    vec![
        live_if(on, MenuItem::new("Pause", act::XFER_PAUSE)),
        live_if(on, MenuItem::new("Resume", act::XFER_RESUME)),
        live_if(on, MenuItem::new("Cancel", act::XFER_CANCEL)),
        MenuItem::separator(),
        // Never greyed and never about the row: it is the only command here
        // that acts on the list rather than on one transfer.
        MenuItem::new("Clear Finished", act::XFER_CLEAR),
    ]
}

/// A second-click on the address book.
///
/// `kdx_gui.py::addrbook_context` (line 3543), ported exactly — including the
/// one place it drops items rather than greying them. With nothing selected the
/// menu is `Add…` **alone**, because the other three are all about an entry and
/// a book you have not clicked in has none; the Python builds the list that way
/// and it reads better than four rows of which three are dead.
pub fn book_context_menu(selected: bool) -> Vec<MenuItem> {
    let mut items = Vec::new();
    if selected {
        items.extend([
            MenuItem::new("Connect", act::BOOK_CONNECT),
            MenuItem::new("Edit\u{2026}", act::BOOK_EDIT),
            MenuItem::new("Remove", act::BOOK_REMOVE),
            MenuItem::separator(),
        ]);
    }
    items.push(MenuItem::new("Add\u{2026}", act::BOOK_ADD));
    items
}

/// Which kind of row the news tree's menu was opened on.
///
/// The tree has exactly two kinds and `news::TreeRow` already says which, with
/// the server and group ids in it. This carries only the KIND, because that is
/// all a menu's shape depends on — the identity goes to `shell::Context`, where
/// the command that needs it can read it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum NewsNode {
    Server,
    Group,
}

/// A second-click on the newsgroup tree.
///
/// `kdx_gui.py::news_tree_context` (line 4207), ported including its three
/// shapes. A group offers everything; a server node offers the two things you
/// can do to a server's news at all; a click on nothing still offers `Refresh`,
/// because 605 goes to every live connection and needs no row.
///
/// All three newsgroup commands are **live**. They used to be greyed rows in
/// `DEFERRED` — 600, 604 and 601 were named in `kdx_net::news::op` with nothing
/// building one — which meant a newsgroup could not be created from this client
/// at all, and therefore that posting could not be tested against anything but
/// a group somebody else had made. `newsgroup.rs` is the window; §7.6's two
/// `u32be` access masks at `+0x18`/`+0x1c` are the part of it that had to be
/// right.
///
/// `Edit` and `Delete` are on a **group** node and nowhere else: both take a
/// group id, and a server node has none. `New` is on both, because it takes
/// only the connection.
pub fn news_tree_context_menu(on: Option<NewsNode>) -> Vec<MenuItem> {
    let refresh = MenuItem::new("Refresh", act::NEWS_REFRESH).icon(MenuIcon::Gear);
    let new_group = MenuItem::new("New Newsgroup\u{2026}", act::NEWSGROUP_NEW).icon(MenuIcon::News);
    match on {
        Some(NewsNode::Group) => vec![
            MenuItem::new("Post Message\u{2026}", act::NEWS_POST).icon(MenuIcon::News),
            refresh,
            MenuItem::separator(),
            new_group,
            MenuItem::new("Edit Newsgroup\u{2026}", act::NEWSGROUP_EDIT).icon(MenuIcon::Gear),
            MenuItem::new("Delete Newsgroup", act::NEWSGROUP_DELETE).icon(MenuIcon::Delete),
        ],
        Some(NewsNode::Server) => vec![refresh, new_group],
        None => vec![refresh],
    }
}

/// A second-click on the post list.
///
/// `kdx_gui.py::news_posts_context` (line 4225), whose four items do not vary
/// with the row. Ours greys `Reply…` when the click landed past the last post,
/// for `transfers_context_menu`'s reason: there is nothing to quote and the
/// menu already knows it.
///
/// `Post Message…` stays live with no row, because it is about the GROUP being
/// read and not about a post — the same thing the window's own Post button
/// does, through the same `news::viewing()`.
pub fn news_posts_context_menu(row: Option<usize>) -> Vec<MenuItem> {
    vec![
        live_if(
            row.is_some(),
            MenuItem::new("Reply\u{2026}", act::NEWS_REPLY).icon(MenuIcon::News),
        ),
        MenuItem::new("Post Message\u{2026}", act::NEWS_POST).icon(MenuIcon::News),
        MenuItem::separator(),
        live_if(
            row.is_some(),
            MenuItem::new("Delete Message", act::NEWS_DELETE).icon(MenuIcon::Delete),
        ),
    ]
}

/// The extra commands on a chat window's own window menu — the server's public
/// room, and a named room's window alike.
///
/// [`kdx_ui::window::Window::extra_menu`] prepends these to Maximize / Minimize
/// / Close, which is where the vendor client puts a chat window's commands too:
/// `Show Files`, `Show News`, `Show User List`, `Invite Users To This Chat`,
/// `Clear Text`.
///
/// `Show User List` is not among them, and that is this client's one structural
/// divergence showing through: the server's user list is *inside* the server
/// window, so there is nothing to show.
///
/// `public` is the one thing the two menus disagree about. **The public room
/// cannot be left** — `kdx_gui.py::chat_leave` refuses it outright, and that is
/// the Python's policy rather than the protocol's, kept because the public room
/// is where our own notices and every 212 invitation are announced: a client
/// that could leave it would have somewhere for those to be lost. So the
/// command is present and grey there, which is this file's rule everywhere
/// else and says both things at once.
pub fn chat_window_menu(public: bool) -> Vec<MenuItem> {
    vec![
        // The same two commands as the sidebar's, under the vendor's
        // window-menu wording: one feature, one action number, two labels.
        // Both act on the ACTIVE server, and that is correct rather than
        // merely convenient — `WindowSet` raises a window before it opens its
        // window menu, so the window whose menu this is is the active one.
        MenuItem::new("Show Files", act::FILE_BROWSER).icon(MenuIcon::File),
        MenuItem::new("Show News", act::NEWS).icon(MenuIcon::News),
        MenuItem::new("Chat Rooms…", act::ROOMS).icon(MenuIcon::Chat),
        MenuItem::separator(),
        MenuItem::new("Set Topic…", act::CHAT_TOPIC).icon(MenuIcon::Info),
        // The vendor's own wording for this one, from its Chat Window menu.
        MenuItem::new("Invite Users To This Chat…", act::CHAT_INVITE).icon(MenuIcon::User),
        later(&VOICE_CONFERENCE, MenuIcon::Chat),
        live_if(
            !public,
            MenuItem::new("Leave Chat", act::CHAT_LEAVE).icon(MenuIcon::Delete),
        ),
        MenuItem::separator(),
        MenuItem::new("Clear Text", act::CLEAR_CHAT).icon(MenuIcon::Delete),
    ]
}

/// A second-click on the room list.
///
/// `impl/kdx_gui.py` has no context menu on its rooms window — it has four
/// buttons and nothing else — so this is the Haxial convention applied to the
/// same four commands plus the two that are not built: *the client "relies
/// heavily on Context Menus", and without them "it might seem like the program
/// is missing functions"*.
///
/// `room` is `None` for a click past the last row, which leaves only the two
/// commands that are not about one room. `joined` says whether we are IN the
/// room under the pointer, which is what decides between Join and Leave —
/// **both are shown either way**, because a menu whose shape changes with the
/// row under the pointer makes a missing command harder to find than a disabled
/// one does.
pub fn rooms_context_menu(room: Option<usize>, joined: bool, public: bool) -> Vec<MenuItem> {
    let on = room.is_some();
    vec![
        live_if(
            on && !joined,
            MenuItem::new("Join", act::CHAT_JOIN).icon(MenuIcon::Chat),
        ),
        // Not merely "are we in it": the public room is refused for the reason
        // [`chat_window_menu`] gives.
        live_if(
            on && joined && !public,
            MenuItem::new("Leave", act::CHAT_LEAVE).icon(MenuIcon::Delete),
        ),
        live_if(
            on,
            MenuItem::new("Set Topic…", act::CHAT_TOPIC).icon(MenuIcon::Info),
        ),
        MenuItem::separator(),
        MenuItem::new("Room Settings\u{2026}", act::ROOM_SETTINGS).icon(MenuIcon::Gear),
        live_if(
            on,
            MenuItem::new("Delete Room\u{2026}", act::ROOM_DELETE).icon(MenuIcon::Delete),
        ),
        MenuItem::separator(),
        MenuItem::new("New Room…", act::CHAT_NEW).icon(MenuIcon::Chat),
        MenuItem::new("Refresh", act::CHAT_REFRESH).icon(MenuIcon::Gear),
    ]
}

// =============================================================================
// Placement
// =============================================================================

/// How tall a popup of these items will be drawn.
///
/// The same arithmetic as `Menu::height_for`, which is private to `kdx-ui`.
/// Duplicated rather than exported because the toolkit has no reason to answer
/// "will this fit" — but a caller that builds a menu from a list of unknown
/// length does, and guessing is what loses the bottom of a menu at 200%.
/// (`PAD` 4 above and below, `SEP_H` 5 for a separator, `row_h` for everything
/// else.)
pub fn menu_height(items: &[MenuItem], row_h: i32) -> i32 {
    let seps = items.iter().filter(|i| i.is_separator()).count() as i32;
    let rows = items.len() as i32 - seps;
    4 + rows * row_h + seps * 5 + 4
}

/// Open `items` under `widget`, which lives in `win`.
///
/// `kdx_gui.py` opens both of its menus with
/// `ax, ay = button.abs_origin(); open_menu(ax, ay + button.h)` — at the foot
/// of the button, so the button stays readable above the menu it opened.
///
/// Returns false and opens nothing when the widget is not there. Deliberately
/// not "open it at the origin instead": a menu at (0, 0) is a menu that acts on
/// something the person never clicked, and the only way to get here is a stale
/// id, which is a bug to see rather than to paper over.
pub fn open_under(ui: &mut Ui, win: WidgetId, widget: WidgetId, items: Vec<MenuItem>) -> bool {
    let Some(at) = foot_of(ui, win, widget) else {
        return false;
    };
    ui.windows_mut().open_menu(win, at, items);
    true
}

/// The point at the bottom-left corner of `widget`, in its WINDOW's CLIENT
/// coordinates.
///
/// This used to be a desktop-absolute point, because there was a virtual
/// desktop. Every KDX window is a real OS window now: `open_menu` takes the
/// point in the owner's client space and the Runner is the only thing that
/// knows where that window sits on a screen. So the walk starts at the origin,
/// not at the window's rect — and because the content panel is now
/// `(0, 0, w, h)`, a widget's parent-relative coordinates ARE its client
/// coordinates. `locate_mut` returns the widget's PARENT's origin, which is why
/// the widget's own `rect` is added here.
pub fn foot_of(ui: &mut Ui, win: WidgetId, widget: WidgetId) -> Option<Point> {
    let w = ui.windows_mut().window_mut(win)?;
    let origin = Point::default();
    let (node, parent) = locate_mut(&mut w.content, widget, origin)?;
    let r = node.base().rect;
    Some(Point::new(parent.x + r.x, parent.y + r.y + r.h))
}

// =============================================================================
// Tests
// =============================================================================
//
// Everything here is a pure function of `Facts`, so the whole file is testable
// with no screen, no socket and no server. What is NOT testable here is that
// the popup appears where the click was — `foot_of` needs a window set with a real
// window in it, which is `tests/headless_client.rs`'s job.

#[cfg(test)]
mod tests {
    use super::*;

    /// The smallest screen this menu has to fit on, in LOGICAL pixels.
    ///
    /// It used to be derived as "1024x768 at `set_scale(2.0)`", because the
    /// screen was a drawing buffer divided by the scale. It is a real monitor
    /// now and the scale no longer shrinks it — so the number is kept as a
    /// FLOOR rather than as a derivation: 384 logical pixels of height is a
    /// 768-pixel panel at 200%, which is the least any machine this client runs
    /// on is going to offer. A menu taller than this loses its bottom items
    /// with no way to scroll to them.
    const SMALLEST_H: i32 = 384;
    const ROW_H: i32 = 18;

    fn rows(labels: &[(&'static str, usize, bool)]) -> Vec<ServerRow<'static>> {
        labels
            .iter()
            .map(|&(label, users, up)| ServerRow {
                label,
                name: "",
                users,
                up,
            })
            .collect()
    }

    fn facts<'a>(servers: &'a [ServerRow<'a>], active: Option<usize>) -> Facts<'a> {
        Facts {
            servers,
            active,
            scale: 1.0,
            has_greeting: false,
            avail_h: SMALLEST_H,
            row_h: ROW_H,
        }
    }

    fn labels(items: &[MenuItem]) -> Vec<&str> {
        items.iter().map(|i| i.label.as_str()).collect()
    }

    fn find<'a>(items: &'a [MenuItem], starts: &str) -> &'a MenuItem {
        items
            .iter()
            .find(|i| i.label.starts_with(starts))
            .unwrap_or_else(|| panic!("no item starting {starts:?} in {:?}", labels(items)))
    }

    /// Every menu this file can build, for the sweeps below.
    fn every_menu() -> Vec<Vec<MenuItem>> {
        let one = rows(&[("kdx.example.org:10700", 3, true)]);
        let f = facts(&one, Some(0));
        vec![
            commands_menu(&f),
            commands_menu(&facts(&[], None)),
            server_menu(&f),
            server_menu(&facts(&[], None)),
            chat_context_menu(Some(2), Some("a line with http://example.com in it")),
            chat_context_menu(None, None),
            user_context_menu(Some(0)),
            user_context_menu(None),
            chat_window_menu(true),
            chat_window_menu(false),
            rooms_context_menu(Some(0), false, false),
            rooms_context_menu(Some(0), true, false),
            rooms_context_menu(Some(0), true, true),
            rooms_context_menu(None, false, false),
            // Slice 8's five, each in every shape it has. The sweeps below are
            // the reason: a menu not listed here is a menu whose actions were
            // never checked for decoding, for range, or for being enabled and
            // deferred at once.
            files_context_menu(Some(FileTarget::Folder)),
            files_context_menu(Some(FileTarget::File)),
            files_context_menu(None),
            transfers_context_menu(Some(0)),
            transfers_context_menu(None),
            book_context_menu(true),
            book_context_menu(false),
            news_tree_context_menu(Some(NewsNode::Group)),
            news_tree_context_menu(Some(NewsNode::Server)),
            news_tree_context_menu(None),
            news_posts_context_menu(Some(0)),
            news_posts_context_menu(None),
        ]
    }

    // --- the action space --------------------------------------------------

    #[test]
    fn no_item_uses_an_action_the_toolkit_would_eat() {
        // Everything below APP_BASE is the WindowSet's own: it acts on it and
        // takes the event out of the stream, so the shell would never see it.
        for m in every_menu() {
            for it in m.iter().filter(|i| !i.is_separator()) {
                assert!(
                    it.action >= menu_action::APP_BASE,
                    "{:?} has action {:#x}",
                    it.label,
                    it.action
                );
            }
        }
    }

    #[test]
    fn every_action_in_every_menu_decodes() {
        for m in every_menu() {
            for it in m.iter().filter(|i| !i.is_separator()) {
                assert!(
                    decode(it.action).is_some(),
                    "{:?} -> {:#x} decodes to nothing",
                    it.label,
                    it.action
                );
            }
        }
    }

    #[test]
    fn an_enabled_item_is_never_a_deferred_one() {
        // The whole point of the disabled items: if one of them were enabled,
        // clicking it would reach a shell arm that does not exist.
        for m in every_menu() {
            for it in m.iter().filter(|i| !i.is_separator() && i.enabled) {
                assert!(
                    !matches!(
                        decode(it.action),
                        Some(Command::Later(_)) | Some(Command::Notice)
                    ),
                    "{:?} is enabled and is not a command",
                    it.label
                );
            }
        }
    }

    #[test]
    fn a_deferred_item_is_never_enabled() {
        for m in every_menu() {
            for it in m.iter().filter(|i| !i.is_separator()) {
                if matches!(decode(it.action), Some(Command::Later(_))) {
                    assert!(!it.enabled, "{:?} is deferred and enabled", it.label);
                }
            }
        }
    }

    /// It used to assert `d.action == LATER_BASE + i` — that the table's ORDER
    /// was its numbering. That contradicted the table's own doc, which promises
    /// that deleting a command is deleting its `static` and its line and that
    /// **nothing renumbers**; slice 9 deleted `Invite To Chat` (it is built
    /// now), which left a hole at `LATER_BASE + 14` and failed a test that was
    /// enforcing the opposite of the documented design.
    ///
    /// What is asserted instead is what actually matters and what the doc
    /// actually promises: every action is inside this file's own block, they
    /// are distinct, and the table reads in increasing order so that a new
    /// entry goes at the end.
    #[test]
    fn the_deferred_table_has_no_duplicate_actions_and_no_collisions() {
        let mut last: Option<u32> = None;
        for d in DEFERRED {
            assert!(d.action >= LATER_BASE, "{} is below the block", d.name);
            if let Some(prev) = last {
                assert!(prev < d.action, "{} is out of order", d.name);
            }
            last = Some(d.action);
            // Nothing in the table may decode as one of the shell's own.
            assert!(matches!(decode(d.action), Some(Command::Later(_))));
        }
        // The two blocks the const assertions above keep apart, checked the
        // other way round: the highest picker slot must not be a deferred one.
        assert!(matches!(
            decode(act::PICK_SERVER + MAX_PICKABLE as u32 - 1),
            Some(Command::PickServer(_))
        ));
    }

    #[test]
    fn scale_actions_decode_to_the_size_they_were_built_from() {
        let f = facts(&[], None);
        let items = scale_items(&f);
        assert_eq!(items.len(), act::SCALES.len());
        for (i, it) in items.iter().enumerate() {
            assert_eq!(decode(it.action), Some(Command::Scale(act::SCALES[i])));
        }
    }

    // --- what the labels say ------------------------------------------------

    #[test]
    fn the_tick_marks_the_size_in_force_and_only_that_one() {
        let servers = rows(&[]);
        let mut f = facts(&servers, None);
        f.scale = 1.25;
        let items = scale_items(&f);
        let ticked: Vec<&str> = items
            .iter()
            .map(|i| i.label.as_str())
            .filter(|l| l.starts_with('\u{2713}'))
            .collect();
        assert_eq!(ticked, vec!["\u{2713} Larger (125%)"]);
        // And the untouched ones keep the same indent, so nothing shuffles.
        assert!(items[0].label.starts_with("   Smaller (75%)"));
    }

    #[test]
    fn the_tick_follows_the_users_own_size_not_the_displays() {
        // A Retina panel makes Ui::scale() 2.0 with the setting at 1.0. Facts
        // carries user_scale for exactly this reason; if it ever carried
        // scale(), this test is what would fail.
        let servers = rows(&[]);
        let mut f = facts(&servers, None);
        f.scale = 1.0;
        assert!(find(&scale_items(&f), "\u{2713}").label.contains("Normal"));
    }

    #[test]
    fn two_connections_to_one_address_are_told_apart() {
        // kdx_gui.py::server_menu's own case: a second login to the same box.
        let servers = rows(&[("box:10700", 2, true), ("box:10700", 2, true)]);
        let items = server_menu(&facts(&servers, Some(1)));
        let l = labels(&items);
        assert!(l.contains(&"   box:10700 #1 (2 users)"), "{l:?}");
        assert!(l.contains(&"\u{2713} box:10700 #2 (2 users)"), "{l:?}");
    }

    #[test]
    fn a_single_connection_is_not_numbered_and_a_lone_user_is_singular() {
        let servers = rows(&[("box:10700", 1, true)]);
        let items = server_menu(&facts(&servers, Some(0)));
        assert!(labels(&items).contains(&"\u{2713} box:10700 (1 user)"));
    }

    #[test]
    fn with_nothing_connected_the_picker_says_so() {
        let items = server_menu(&facts(&[], None));
        let notice = find(&items, "(not connected)");
        assert!(!notice.enabled);
        // And it is a notice, not somebody else's command borrowed for its
        // number: it used to carry LATER_BASE, and the inventory artifact
        // printed the private-messages seam beside it.
        assert_eq!(decode(notice.action), Some(Command::Notice));
    }

    #[test]
    fn disconnect_names_the_server_it_would_hang_up() {
        let servers = rows(&[("a:1", 0, true), ("bee:2", 0, true)]);
        let items = commands_menu(&facts(&servers, Some(1)));
        assert!(find(&items, "Disconnect").enabled);
        assert_eq!(find(&items, "Disconnect").label, "Disconnect bee:2");
    }

    #[test]
    fn disconnect_is_grey_with_nothing_to_hang_up() {
        assert!(!find(&commands_menu(&facts(&[], None)), "Disconnect").enabled);
        // And on a server whose socket has already gone: the window and the
        // conversation stay, but there is nothing left to disconnect.
        let dead = rows(&[("gone:1", 0, false)]);
        assert!(!find(&commands_menu(&facts(&dead, Some(0))), "Disconnect").enabled);
    }

    #[test]
    fn show_greeting_needs_a_greeting_and_not_merely_a_server() {
        let servers = rows(&[("a:1", 0, true)]);
        let mut f = facts(&servers, Some(0));
        assert!(!find(&commands_menu(&f), "Show Greeting").enabled);
        f.has_greeting = true;
        assert!(find(&commands_menu(&f), "Show Greeting").enabled);
        // No server: a greeting flag left over from a closed one must not
        // re-enable it.
        let none = facts(&[], None);
        assert!(!find(&commands_menu(&none), "Show Greeting").enabled);
    }

    #[test]
    fn the_server_button_says_the_name_and_how_many() {
        let one = [ServerRow {
            label: "box:10700",
            name: "Some Board",
            users: 4,
            up: true,
        }];
        assert_eq!(
            server_button_text(&facts(&one, Some(0))),
            "Some Board \u{25be}"
        );
        // Before 105 arrives there is no name, so the address stands in.
        let unnamed = rows(&[("box:10700", 0, true), ("other:1", 0, true)]);
        assert_eq!(
            server_button_text(&facts(&unnamed, Some(0))),
            "box:10700  (2) \u{25be}"
        );
        assert_eq!(server_button_text(&facts(&[], None)), "no server \u{25be}");
    }

    // --- the context menus --------------------------------------------------

    #[test]
    fn copy_line_is_grey_when_the_click_missed_every_row() {
        assert!(find(&chat_context_menu(Some(0), None), "Copy Line").enabled);
        assert!(!find(&chat_context_menu(None, None), "Copy Line").enabled);
        // Clear Text is about the whole transcript, so it never depends on the
        // row: this is the one item in that menu a miss must not disable.
        assert!(find(&chat_context_menu(None, None), "Clear Text").enabled);
    }

    #[test]
    fn a_click_off_the_end_of_the_user_list_offers_only_what_is_not_about_a_person() {
        let items = user_context_menu(None);
        assert_eq!(labels(&items), vec!["Refresh User List"]);
        assert!(labels(&user_context_menu(Some(3))).contains(&"Kick / Ban…"));
    }

    // --- slice 8: the five lists that grew menus ---------------------------

    /// Only the labels that are live, in order — the half of a menu that has to
    /// be a command rather than a promise.
    fn live(items: &[MenuItem]) -> Vec<&str> {
        items
            .iter()
            .filter(|i| i.enabled && !i.is_separator())
            .map(|i| i.label.as_str())
            .collect()
    }

    /// `files_context` (kdx_gui.py:3506), label for label and in order.
    ///
    /// The ordering is the point and not the contents: the vendor's browser
    /// leads with the one thing you meant by second-clicking a row, and a menu
    /// that led with `Refresh` would put a destructive `Delete…` where a
    /// harmless `Open` belongs on a client somebody already has the muscle
    /// memory for.
    #[test]
    fn the_file_browsers_menu_is_the_pythons_in_order() {
        assert_eq!(
            labels(&files_context_menu(Some(FileTarget::Folder))),
            vec![
                "Open",
                "Refresh",
                "Up One Level",
                "-",
                "Get Info",
                "Copy Name",
                "Rename…",
                "Move…",
                "Make Alias…",
                "Delete…",
                "-",
                "Upload…",
                "New Folder…",
                "Search Files…",
            ]
        );
        // A file differs from a folder at **both ends**: `Download` where a
        // folder has `Open`, and `Launch…` in a group of its own, which a
        // folder does not get at all. 420 runs a program on the server's host
        // (§7.11) and a folder is not a program.
        let on_file = files_context_menu(Some(FileTarget::File));
        let on_folder = files_context_menu(Some(FileTarget::Folder));
        assert_eq!(labels(&on_file)[0], "Download");
        assert_eq!(labels(&on_folder)[0], "Open");
        assert!(labels(&on_file).contains(&"Launch…"));
        assert!(!labels(&on_folder).contains(&"Launch…"));
        assert!(!labels(&files_context_menu(None)).contains(&"Launch…"));
        // The `Launch…` group is separated on BOTH sides, so a slipped pointer
        // coming off `Delete…` lands on a separator and not on it.
        let f = labels(&on_file);
        let at = f.iter().position(|l| *l == "Launch…").expect("Launch");
        assert_eq!(f[at - 1], "-");
        assert_eq!(f[at + 1], "-");
        // With the `Launch…` group taken out, the rest is the folder's menu:
        // the two differ in that group and in the first row, and nowhere else.
        let mut without = f.clone();
        without.drain(at - 1..=at);
        assert_eq!(without[1..], labels(&on_folder)[1..]);

        // Empty space: the folder is still a folder, so the two commands about
        // it and the three about its contents stay. Nothing about an item does.
        assert_eq!(
            labels(&files_context_menu(None)),
            vec![
                "Refresh",
                "Up One Level",
                "-",
                "Upload…",
                "New Folder…",
                "Search Files…",
            ]
        );
        // **Thirteen live commands, and nothing on this menu is grey any
        // more.** Slice 8 had four, slice 10 added the six writes, `Get Info`
        // is slice 11's, `Copy Name` is slice 20's — what that one waited for
        // was a clipboard rather than an opcode — and `Launch…` is the last of
        // them, which waited for §7.11 to correct its own body shape.
        assert_eq!(
            live(&on_file),
            vec![
                "Download",
                "Refresh",
                "Up One Level",
                "Get Info",
                "Copy Name",
                "Rename…",
                "Move…",
                "Make Alias…",
                "Delete…",
                "Launch…",
                "Upload…",
                "New Folder…",
                "Search Files…",
            ]
        );
        assert_eq!(live(&on_folder)[0], "Open");
    }

    /// `transfers_context` (kdx_gui.py:3532). All three per-row commands are
    /// grey without a row, which is this file's rule rather than the Python's —
    /// it answers *"select a transfer to cancel"* instead.
    ///
    /// **`Pause` used to be grey unconditionally** because there was no pause.
    /// There is now: §7.4 has none on the wire, so it is the reader declining
    /// the next block, and it is a command like the other two.
    #[test]
    fn the_transfers_menu_greys_the_three_row_commands_without_a_row() {
        let on = transfers_context_menu(Some(0));
        assert_eq!(
            labels(&on),
            vec!["Pause", "Resume", "Cancel", "-", "Clear Finished"]
        );
        assert_eq!(live(&on), vec!["Pause", "Resume", "Cancel", "Clear Finished"]);
        // No row: only the command that is about the LIST survives as live.
        let off = transfers_context_menu(None);
        assert_eq!(labels(&off), labels(&on), "the shape must not change");
        assert_eq!(live(&off), vec!["Clear Finished"]);
        // **Pause is a command now**, and live only over a row — like Resume
        // and Cancel, and unlike `Clear Finished`, which is about the list.
        assert_eq!(decode(find(&on, "Pause").action), Some(Command::TransferPause));
        assert!(find(&on, "Pause").enabled);
        assert!(!find(&off, "Pause").enabled);
    }

    /// `addrbook_context` (kdx_gui.py:3543), including the one place the
    /// Python drops items instead of greying them.
    #[test]
    fn the_address_book_offers_add_alone_with_nothing_selected() {
        assert_eq!(
            labels(&book_context_menu(true)),
            vec!["Connect", "Edit…", "Remove", "-", "Add…"]
        );
        assert_eq!(labels(&book_context_menu(false)), vec!["Add…"]);
        // Everything the book can do, it can do — there is no promise in here.
        assert_eq!(live(&book_context_menu(true)).len(), 4);
    }

    /// `news_tree_context` (kdx_gui.py:4207) has three shapes, and `Refresh` is
    /// in all three because 605 goes to every live connection and needs no row.
    #[test]
    fn the_news_tree_has_three_shapes() {
        assert_eq!(
            labels(&news_tree_context_menu(Some(NewsNode::Group))),
            vec![
                "Post Message…",
                "Refresh",
                "-",
                "New Newsgroup…",
                "Edit Newsgroup…",
                "Delete Newsgroup",
            ]
        );
        assert_eq!(
            labels(&news_tree_context_menu(Some(NewsNode::Server))),
            vec!["Refresh", "New Newsgroup…"]
        );
        assert_eq!(labels(&news_tree_context_menu(None)), vec!["Refresh"]);
        // **Administration is live now**, and this assertion is the one that
        // used to say the opposite: it read `["Post Message…", "Refresh"]`
        // for a group and `["Refresh"]` for a server, because 600, 604 and 601
        // were greyed rows in `DEFERRED`. `newsgroup.rs` builds all three, so
        // every item in every shape of this menu is reachable by clicking it.
        assert_eq!(
            live(&news_tree_context_menu(Some(NewsNode::Group))),
            vec![
                "Post Message…",
                "Refresh",
                "New Newsgroup…",
                "Edit Newsgroup…",
                "Delete Newsgroup",
            ]
        );
        assert_eq!(
            live(&news_tree_context_menu(Some(NewsNode::Server))),
            vec!["Refresh", "New Newsgroup…"]
        );
    }

    /// `news_posts_context` (kdx_gui.py:4225). `Post Message…` stays live with
    /// no row because it is about the GROUP; `Reply…` cannot be.
    #[test]
    fn the_post_lists_menu_greys_reply_past_the_last_post() {
        let on = news_posts_context_menu(Some(2));
        assert_eq!(
            labels(&on),
            vec!["Reply…", "Post Message…", "-", "Delete Message"]
        );
        // **Delete Message is live now** and, like Reply…, only over a row:
        // both act on the post, and `Post Message…` is about the group.
        assert_eq!(
            live(&on),
            vec!["Reply…", "Post Message…", "Delete Message"]
        );
        assert_eq!(live(&news_posts_context_menu(None)), vec!["Post Message…"]);
    }

    /// The fifteen commands slice 8 wired decode to themselves, and none of
    /// them is still in the deferred table under the same name.
    ///
    /// The other half of what `the_six_enabled_commands_decode_to_themselves`
    /// checks for slice 7, and for the same reason: an action number and the
    /// meaning it is matched on live in two files no compiler compares.
    #[test]
    fn the_fifteen_context_commands_decode_to_themselves() {
        for (a, want) in [
            (act::FILE_OPEN, Command::FileOpen),
            (act::FILE_DOWNLOAD, Command::FileDownload),
            (act::FILE_REFRESH, Command::FileRefresh),
            (act::FILE_UP, Command::FileUp),
            (act::FILE_UPLOAD, Command::FileUpload),
            (act::XFER_RESUME, Command::TransferResume),
            (act::XFER_CANCEL, Command::TransferCancel),
            (act::XFER_CLEAR, Command::TransferClear),
            (act::BOOK_CONNECT, Command::BookConnect),
            (act::BOOK_EDIT, Command::BookEdit),
            (act::BOOK_REMOVE, Command::BookRemove),
            (act::BOOK_ADD, Command::BookAdd),
            (act::NEWS_POST, Command::NewsPost),
            (act::NEWS_REFRESH, Command::NewsRefresh),
            (act::NEWS_REPLY, Command::NewsReply),
        ] {
            assert_eq!(decode(a), Some(want), "{a:#x}");
        }
    }

    /// Every deferred item says what it will attach to, and slice 8's twelve
    /// are labelled by the vendor's own rule.
    ///
    /// A greyed row whose `seam` were empty would be the thing this table
    /// exists to prevent: a promise with nothing behind it. The ellipsis is the
    /// second half — it is the only signal a person has, before they click,
    /// that a command opens a window rather than acting at once, and getting it
    /// wrong on a `Delete` is the expensive direction.
    #[test]
    fn every_new_deferred_entry_names_a_seam() {
        for d in DEFERRED {
            assert!(!d.seam.is_empty(), "{} has no seam", d.name);
            assert!(!d.label.is_empty(), "{} has no label", d.name);
        }
        // The rule: an ellipsis means "this opens something that asks you a
        // question", and its absence means the command just happens. One row is
        // left and it is the second kind — `Voice Conference With This Room` is
        // the vendor's own label for a command that starts a conference rather
        // than asking about one, so it carries no ellipsis and must not grow
        // one. `Voice Controls…` did open a panel, and is live now.
        assert_eq!(DEFERRED.len(), 1);
        assert!(
            !VOICE_CONFERENCE.label.ends_with('\u{2026}'),
            "{} is labelled {:?}",
            VOICE_CONFERENCE.name,
            VOICE_CONFERENCE.label
        );
    }

    /// Slice 7 turned two of these on and slice 9 turned three more on.
    ///
    /// It used to assert exactly `Show Files / Show News / Clear Text` live and
    /// `Invite Users To This Chat` deferred. Invite is now built, so it is live
    /// and its label gained the ellipsis every window-opening command in this
    /// file carries; `Chat Rooms…`, `Set Topic…` and `Leave Chat` are new.
    /// **`Leave Chat` is the one that differs between the two windows** — grey
    /// in the public room, live in a named one — which is what the second half
    /// checks, and `Voice Conference With This Room` is the one still deferred.
    #[test]
    fn the_chat_windows_menu_shows_files_news_and_clear_text() {
        let items = chat_window_menu(true);
        let live: Vec<&str> = items
            .iter()
            .filter(|i| i.enabled && !i.is_separator())
            .map(|i| i.label.as_str())
            .collect();
        assert_eq!(
            live,
            vec![
                "Show Files",
                "Show News",
                "Chat Rooms…",
                "Set Topic…",
                "Invite Users To This Chat…",
                "Clear Text",
            ]
        );
        assert!(labels(&items).contains(&"Leave Chat"), "shown and grey");
        assert!(labels(&items).contains(&"Voice Conference With This Room"));

        // A named room can be left, and that is the ONLY difference.
        let named = chat_window_menu(false);
        assert_eq!(labels(&items), labels(&named));
        let leaves: Vec<bool> = [&items, &named]
            .iter()
            .map(|m| {
                m.iter()
                    .find(|i| i.label == "Leave Chat")
                    .map(|i| i.enabled)
                    .unwrap()
            })
            .collect();
        assert_eq!(leaves, vec![false, true]);
        // One feature, two labels, one action number: `Show Files` and the
        // sidebar's `File Browser…` must not drift into two commands.
        assert_eq!(
            decode(find(&items, "Show Files").action),
            Some(Command::FileBrowser)
        );
        assert_eq!(decode(find(&items, "Show News").action), Some(Command::News));
    }

    /// The six commands that stopped being `Later`: every one decodes to its
    /// own `Command`, and none of them decodes as deferred any more.
    ///
    /// This is the test that would have caught the `later!(N)` footgun the
    /// table was rebuilt to remove — six entries left at once, and a
    /// positional index would have re-pointed eighteen constants silently.
    #[test]
    fn the_six_enabled_commands_decode_to_themselves() {
        for (a, want) in [
            (act::MESSAGES, Command::Messages),
            (act::FILE_BROWSER, Command::FileBrowser),
            (act::TRANSFERS, Command::Transfers),
            (act::NEWS, Command::News),
            (act::IDENTITY, Command::Identity),
            (act::SEND_MESSAGE, Command::SendMessage),
        ] {
            assert_eq!(decode(a), Some(want), "{a:#x}");
        }
        // And nothing left in the table claims one of their names.
        for d in DEFERRED {
            assert!(
                !matches!(
                    d.name,
                    "Messages" | "File Browser" | "File Transfers" | "News"
                        | "Settings" | "Send Message"
                ),
                "{} is enabled and still deferred",
                d.name
            );
        }
    }

    /// The one per-server command on the Commands menu is grey with nothing
    /// connected and live with a connection — `disconnect_item`'s rule,
    /// applied to the browser.
    #[test]
    fn the_file_browser_needs_a_connection() {
        let rows = rows(&[("a:1", 2, true)]);
        let up = commands_menu(&facts(&rows, Some(0)));
        assert!(find(&up, "File Browser").enabled);
        let none = commands_menu(&facts(&[], None));
        assert!(!find(&none, "File Browser").enabled);
        // Present in both, because a menu whose length changes with the
        // connection state is a menu whose items move under the pointer.
        assert!(labels(&none).contains(&"File Browser…"));
        // The four global ones are live with nothing connected at all: a
        // conversation, a transfer and a newsgroup all outlive their link.
        for l in ["Messages…", "File Transfers…", "News…", "Settings…"] {
            assert!(find(&none, l).enabled, "{l} should not need a server");
        }
    }

    // --- height, which is the one thing a popup cannot recover from ----------

    #[test]
    fn menu_height_agrees_with_the_toolkits_own_arithmetic() {
        // PAD 4 + PAD 4, a row per item, SEP_H 5 per separator.
        let items = vec![
            MenuItem::new("a", act::CONNECT),
            MenuItem::separator(),
            MenuItem::new("b", act::QUIT),
        ];
        assert_eq!(menu_height(&items, 18), 4 + 2 * 18 + 5 + 4);
    }

    #[test]
    fn commands_menu_fits_the_smallest_screen_we_can_produce() {
        // A menu taller than [`SMALLEST_H`] has its bottom items clamped off
        // the screen with no way to scroll to them, which is why the
        // contract's Commands list was split rather than extended in place.
        // The clamp itself is the toolkit's: the popup is its own undecorated
        // top-level window now and is pulled back onto the monitor's work
        // area, which cannot make it any shorter.
        let servers = rows(&[("a:1", 0, true)]);
        let h = menu_height(&commands_menu(&facts(&servers, Some(0))), ROW_H);
        assert!(h <= SMALLEST_H, "the Commands menu is {h} tall");
    }

    /// How many connection rows a menu ended up with.
    fn picker_rows(items: &[MenuItem]) -> usize {
        items
            .iter()
            .filter(|i| matches!(decode(i.action), Some(Command::PickServer(_))))
            .count()
    }

    #[test]
    fn the_picker_drops_connections_it_cannot_show_and_says_how_many() {
        // Forty connections is absurd and is exactly the condition nobody
        // varies: the interesting number is not 40, it is "more than fit".
        let many: Vec<(&str, usize, bool)> = (0..40).map(|_| ("box:10700", 1, true)).collect();
        let servers = rows(&many);
        let items = server_menu(&facts(&servers, Some(0)));
        let h = menu_height(&items, ROW_H);
        assert!(h <= SMALLEST_H, "the picker is {h} tall with 40 servers");
        let shown = picker_rows(&items);
        assert!(shown < 40 && shown > 0, "{shown} rows shown");
        assert_eq!(
            find(&items, "All Servers…").label,
            format!("All Servers… ({} not shown)", 40 - shown)
        );
    }

    #[test]
    fn a_taller_screen_shows_more_of_them() {
        // The cap is a function of the room there is, not a constant somebody
        // picked: the same forty servers on a 768-pixel screen must show more
        // rows than on a 384-pixel one. Without this, a hard-coded limit would
        // pass every other test in this file.
        let many: Vec<(&str, usize, bool)> = (0..40).map(|_| ("box:10700", 1, true)).collect();
        let servers = rows(&many);
        let mut f = facts(&servers, Some(0));
        let small = picker_rows(&server_menu(&f));
        f.avail_h = 768;
        let large = picker_rows(&server_menu(&f));
        assert!(large > small, "{large} rows at 768 against {small} at 384");
        assert!(menu_height(&server_menu(&f), ROW_H) <= 768);
    }

    #[test]
    fn nothing_is_hidden_when_everything_fits() {
        let servers = rows(&[("a:1", 0, true), ("b:2", 0, true)]);
        let items = server_menu(&facts(&servers, Some(0)));
        assert_eq!(find(&items, "All Servers…").label, "All Servers…");
    }

    #[test]
    fn the_picker_shows_one_connection_even_on_a_screen_with_no_room() {
        // A pathological screen: the clamp to at least one row is what stops
        // the picker from becoming a menu with no servers in it.
        let servers = rows(&[("a:1", 0, true), ("b:2", 0, true)]);
        let mut f = facts(&servers, Some(0));
        f.avail_h = 40;
        let items = server_menu(&f);
        assert!(matches!(
            decode(items[0].action),
            Some(Command::PickServer(0))
        ));
    }

    #[test]
    fn every_picker_slot_decodes_to_the_index_it_was_built_from() {
        let servers = rows(&[("a:1", 0, true), ("b:2", 0, true), ("c:3", 0, true)]);
        let items = server_menu(&facts(&servers, Some(2)));
        for (i, it) in items.iter().take(3).enumerate() {
            assert_eq!(decode(it.action), Some(Command::PickServer(i)));
        }
    }
    // --- placement, which needs a window set but still no platform -------------

    /// The sidebar's own shape: a window, a panel inside its content, and a
    /// button inside that. The intermediate panel is the point — a `foot_of`
    /// that added only the window's offset would pass on a flat window and be
    /// wrong on every real one.
    const WIN: WidgetId = 0x0001_0000;
    const BTN: WidgetId = 0x0001_0002;
    /// A button one panel deeper still, at an offset that is not zero — the
    /// only arrangement that can tell a recursive walk from one that adds the
    /// window's origin and stops. The sidebar's own outer panel sits at (0, 0),
    /// which is exactly why it cannot prove this on its own.
    const DEEP: WidgetId = 0x0001_0003;
    const DEEP_PANEL: Point = Point { x: 5, y: 7 };

    fn sidebar_like(ui: &mut Ui) {
        use kdx_ui::widgets::{Button, Panel};
        use kdx_ui::window::Window;
        use kdx_ui::{Rect, Widget};

        let th = ui.theme().clone();
        let mut w = Window::new(WIN, Rect::new(10, 10, 164, 308), "Kadex");
        let mut p = Panel::new(0x0001_00FF, Rect::new(0, 0, 164, 308));
        p.base_mut().add(Box::new(Button::new(
            BTN,
            Point::new(3, 55),
            158,
            "no server ▾",
            &th,
        )));
        let mut inner = Panel::new(0x0001_00FE, Rect::new(DEEP_PANEL.x, DEEP_PANEL.y, 140, 60));
        inner.base_mut().add(Box::new(Button::new(
            DEEP,
            Point::new(2, 3),
            80,
            "deep",
            &th,
        )));
        p.base_mut().add(Box::new(inner));
        w.content.base_mut().add(Box::new(p));
        ui.windows_mut().add_window(w);
    }

    #[test]
    fn a_menu_opens_at_the_foot_of_the_button_that_asked_for_it() {
        let mut ui = Ui::new(1024, 768);
        sidebar_like(&mut ui);
        let th = ui.theme().clone();
        // CLIENT coordinates now: the content panel is at (0, 0), the outer
        // panel adds 0 and the button's own x is 3. It used to read
        // `10 + 1 + 3` — the window's x, the frame border, the button — and
        // the window's position is the OS's business now, not ours.
        let want_x = 3;
        // The button's y plus its height: the FOOT, so the button stays
        // readable above what it opened. No title bar to add any more.
        let want_y = 55 + th.button_h;
        assert_eq!(
            foot_of(&mut ui, WIN, BTN),
            Some(Point::new(want_x, want_y)),
            "a menu drawn anywhere else covers the button that opened it"
        );
        // And one panel deeper, at an offset that is not zero.
        assert_eq!(
            foot_of(&mut ui, WIN, DEEP),
            Some(Point::new(
                DEEP_PANEL.x + 2,
                DEEP_PANEL.y + 3 + th.button_h
            ))
        );
    }

    #[test]
    fn opening_under_a_widget_that_is_not_there_opens_nothing() {
        let mut ui = Ui::new(1024, 768);
        sidebar_like(&mut ui);
        let f = facts(&[], None);
        assert!(!open_under(&mut ui, WIN, 0xDEAD, commands_menu(&f)));
        assert!(!ui.windows().menu_open());
        // Nor in a window that has gone: the registry is a hint and the window set
        // is the authority, which is the contract's §4 rule seen from here.
        assert!(!open_under(&mut ui, 0xBEEF, BTN, commands_menu(&f)));
        assert!(!ui.windows().menu_open());
        // With the real ids it does open: the negatives above have to be the
        // missing widget and not a broken call.
        assert!(open_under(&mut ui, WIN, BTN, commands_menu(&f)));
        assert!(ui.windows().menu_open());
    }

    /// No context menu is taller than the smallest screen this client runs on.
    ///
    /// The Commands menu and the server picker have a height budget and trim
    /// themselves; a context menu has neither, because its length is fixed by
    /// the vendor's own list. The file browser's sixteen rows are the tallest
    /// menu this client builds, and this is the assertion that says so before a
    /// seventeenth quietly loses `Search Files…` off the bottom of a 200 %
    /// screen with no way to scroll to it.
    #[test]
    fn no_context_menu_is_taller_than_the_smallest_screen() {
        for m in every_menu() {
            let h = menu_height(&m, ROW_H);
            assert!(
                h <= SMALLEST_H,
                "a {h} px menu on a {SMALLEST_H} px screen: {:?}",
                labels(&m)
            );
        }
        // And the tallest of them is the one this test is really about:
        // thirteen commands and the three separators between their four groups.
        let files = menu_height(&files_context_menu(Some(FileTarget::File)), ROW_H);
        assert_eq!(files, 4 + 13 * ROW_H + 3 * 5 + 4);
    }

    // --- the artifact -------------------------------------------------------

    /// Write every menu out as text, and check the one thing the picture is
    /// for: that a reader can tell a command from a promise.
    ///
    /// House rule for this project — every experiment ends in a text artifact,
    /// and a menu is a visual thing whose *contents* are not. The file lands in
    /// `rust/target/artifacts/menu-inventory.txt` beside the session trace, and
    /// is written best-effort: a read-only target directory is not a reason for
    /// a unit test to fail.
    #[test]
    fn the_menus_as_a_person_sees_them() {
        let servers = [
            ServerRow {
                label: "kdx.example.org:10700",
                name: "Some Board",
                users: 3,
                up: true,
            },
            ServerRow {
                label: "kdx.example.org:10700",
                name: "",
                users: 1,
                up: false,
            },
        ];
        let f = Facts {
            servers: &servers,
            active: Some(0),
            scale: 1.0,
            has_greeting: true,
            avail_h: SMALLEST_H,
            row_h: ROW_H,
        };
        let empty = facts(&[], None);

        let mut out = String::new();
        out.push_str(
            "kdx-gui menus, as menu.rs builds them.\n\
             `(grey)` is an item that is present and disabled: the feature is a\n\
             later slice, and the seam it attaches to is printed after it.\n",
        );
        let sheets: [(&str, Vec<MenuItem>); 24] = [
            (
                "Commands - two servers, the first active, a greeting",
                commands_menu(&f),
            ),
            ("Commands - nothing connected", commands_menu(&empty)),
            (
                "Server picker - two connections to one address",
                server_menu(&f),
            ),
            ("Server picker - nothing connected", server_menu(&empty)),
            (
                "Chat log, second-clicked on a line with two URLs in it",
                chat_context_menu(
                    Some(4),
                    Some(
                        "the rules are at http://example.com/rules and the mirror is                          www.example.org/a/very/long/path/that/the/label/has/to/elide",
                    ),
                ),
            ),
            (
                "Chat log, second-clicked past the end",
                chat_context_menu(None, None),
            ),
            (
                "User list, second-clicked on a user",
                user_context_menu(Some(0)),
            ),
            (
                "Chat window menu, public room (before Maximize/Minimize/Close)",
                chat_window_menu(true),
            ),
            (
                "Chat window menu, a named room",
                chat_window_menu(false),
            ),
            (
                "Room list, second-clicked on a room we are not in",
                rooms_context_menu(Some(0), false, false),
            ),
            (
                "Room list, second-clicked on a room we are in",
                rooms_context_menu(Some(0), true, false),
            ),
            (
                "Room list, second-clicked past the end",
                rooms_context_menu(None, false, false),
            ),
            // Slice 8's five, each in every shape it has. The point of putting
            // them here is the same as the point of the file: a reader can see
            // at a glance which of the vendor's commands this client performs
            // and which it merely names, without building it.
            (
                "File browser, second-clicked on a folder",
                files_context_menu(Some(FileTarget::Folder)),
            ),
            (
                "File browser, second-clicked on a file",
                files_context_menu(Some(FileTarget::File)),
            ),
            (
                "File browser, second-clicked past the last row",
                files_context_menu(None),
            ),
            (
                "Transfers, second-clicked on a transfer",
                transfers_context_menu(Some(0)),
            ),
            (
                "Transfers, second-clicked past the last row",
                transfers_context_menu(None),
            ),
            (
                "Address book, second-clicked on an entry",
                book_context_menu(true),
            ),
            (
                "Address book, second-clicked past the last row",
                book_context_menu(false),
            ),
            (
                "News tree, second-clicked on a newsgroup",
                news_tree_context_menu(Some(NewsNode::Group)),
            ),
            (
                "News tree, second-clicked on a server node",
                news_tree_context_menu(Some(NewsNode::Server)),
            ),
            (
                "News tree, second-clicked past the last row",
                news_tree_context_menu(None),
            ),
            (
                "News posts, second-clicked on a post",
                news_posts_context_menu(Some(0)),
            ),
            (
                "News posts, second-clicked past the last row",
                news_posts_context_menu(None),
            ),
        ];
        for (title, items) in &sheets {
            out.push_str(&format!(
                "\n=== {title} ===\n    {} px tall at row_h {ROW_H}\n",
                menu_height(items, ROW_H)
            ));
            for it in items {
                if it.is_separator() {
                    out.push_str("    ----------------\n");
                    continue;
                }
                let meaning = match decode(it.action) {
                    Some(Command::Later(d)) => format!("later: {}", d.seam),
                    Some(c) => format!("{c:?}"),
                    None => "UNDECODABLE".to_string(),
                };
                out.push_str(&format!(
                    "    {:<32} {} {}\n",
                    it.label,
                    if it.enabled { "      " } else { "(grey)" },
                    meaning
                ));
            }
        }
        out.push_str(&format!(
            "\nsidebar server row: {:?}\n",
            server_button_text(&f)
        ));

        // The check the artifact exists to make: every line is either a command
        // the shell can carry out or a promise that says what it is waiting for.
        assert!(!out.contains("UNDECODABLE"), "{out}");

        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join("artifacts");
        if std::fs::create_dir_all(&dir).is_ok() {
            let _ = std::fs::write(dir.join("menu-inventory.txt"), &out);
        }
    }
}
