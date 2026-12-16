//! [`Client`]: the windows, the sidebar, the sessions, and the one function the
//! whole application runs inside.
//!
//! This is the only file that owns a [`WindowSet`](kdx_ui::window::WindowSet).
//! `state.rs` and `session.rs` know nothing about widgets; `serverwin.rs`,
//! `connect.rs` and `book.rs` build and read widgets and are called from here.
//!
//! # The shape of a tick
//!
//! [`Client::on_frame`] is called once per tick by `App::run_with` (CR-1),
//! **including ticks on which nobody touched anything** — which is what makes a
//! chat line that arrived on a worker thread reach the screen at all. It is
//! `impl/kdxui/app.py::App._tick`: drain what came in, act on what was clicked,
//! then decide whether to draw.
//!
//! The order is the fix for `kdx_gui.py`'s worst structural bug:
//!
//! 1. **inbound state is applied FIRST and UNCONDITIONALLY** — every event,
//!    from every server, whether or not that server has a window;
//! 2. only then is anything on screen touched, and only from state.
//!
//! `kdx_gui.py` routes handlers through `self.win`, which is a `_NoWindows()`
//! when the acting server is not on screen, so a background server's private
//! messages were silently dropped by a guard that looked sensible. There is no
//! `_acting` here, no `_NoWindows`, and no `_state_field`: state is a
//! `Vec<ServerState>` keyed by server and windows are keyed by server, so the
//! whole class of bug has nowhere to live. See `state.rs`.
//!
//! # What the registry is for, and what it is not
//!
//! [`Registry`] maps a [`Role`] to a [`WidgetId`]. It is a **hint**: the
//! window set is the authority on whether a window exists, and every read asks
//! it. The Python writes `w in self.app.desktop.windows` at every use site;
//! this carries the decision rather than the repetition.

use std::collections::{BTreeMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};

use kdx_net::messages::{self as wiremsg, PUBLIC_CHAT};
// `wirenews`, because `crate::news` is the window and `kdx_net::news` is the
// wire — `netfiles` below is the same distinction for the same reason.
use kdx_net::news as wirenews;
// `netfiles`, because `crate::files` is the window and `kdx_net::files` is the
// wire. Two modules called `files` in one file is how a 400 comes to be built
// by the thing that draws it.
use kdx_net::files::{self as netfiles, SearchHit};
use kdx_net::account as netacct;
use kdx_net::folder as netfolder;
use kdx_ui::app::{Next, Ui, Waker};
use kdx_ui::list::{Cell, RowStyle};
use kdx_ui::theme::Theme;
use kdx_ui::widgets::{
    widget_mut, Button, Event, EventKind, Icon as IconView, Label, Light, Panel, WidgetId,
};
use kdx_ui::window::Window;
use kdx_ui::{IndexedImage, Point, Rect, Widget};

use crate::state::{self, Change, Compose, ServerState};
use crate::store::{self, LogKind};
use crate::transfer::{self, Transfer, TransferId, XferMsg};
use crate::{
    accounts, admin, appearance, book, call, chattabs, chatwin, connect, desktop, fileops, files,
    folderacl, icon, identity, ids, info,
    local, menu, monitors, news, newsgroup, newspost, pm, roomedit, rooms, serverwin, session,
    sounds, text, trackers, trackerwin, upnp, upnpwin, voicewin, wordmark, xferwin, Args,
};

use crate::session::{Inbound, LinkState, NetCmd, NetEvent, ServerId, SessionHandle};

// =============================================================================
// Constants
// =============================================================================

/// The most inbound events one tick will take.
///
/// A flood then costs *frames*, not a frozen client: what is left waits 33 ms
/// for the next tick, and one frame can never take a second. The channel is
/// unbounded on purpose and must stay so — a bounded one would block the worker
/// **mid-read**, which is where `ConnError::Desynchronised` lives.
const MAX_EVENTS_PER_TICK: usize = 256;

/// How many extra passes an event may cause. A handler that closes a window
/// pushes a `WindowClosed` into [`Client::scratch`], and that has to be handled
/// so the registry entry is cleared — but a cycle must not hang the frame.
const MAX_SECONDARY_PASSES: usize = 8;

/// How many lines of history are replayed into a room the first time its window
/// opens. `kdx_gui.py::HISTORY_REPLAY`.
const HISTORY_REPLAY: usize = 40;

/// How long a moved or resized window waits before its new box is written.
///
/// `WindowEvent::Moved` arrives on every pixel of a drag. `Settings::save`'s
/// rule still holds — *written on change, not at exit: a client that is killed,
/// or a machine that loses power, must not lose the text size somebody just
/// picked* — but a drag across a screen is a thousand of those, and a write per
/// pixel is a write per pixel. One second is short enough that nothing a person
/// would notice is lost and long enough that a drag is one write.
///
/// A close and an exit flush unconditionally, so the last thing you did to a
/// window is never the thing that waits.
const GEOM_FLUSH_S: f64 = 1.0;

/// Where the sidebar goes when nothing else decides. `impl/kdx_gui.py::Sidebar`.
const SIDEBAR_ORIGIN: Point = Point { x: 10, y: 10 };

/// The well at the top of the sidebar: the wordmark, or the active server's
/// §6.1a banner when it has one.
///
/// `impl/kdx_gui.py::Sidebar.__init__`'s `Panel(1, 1, w - 2, logo_h)` with
/// `logo_h = 52`. Named because three things now measure themselves against it:
/// the panel, the banner's centring, and `banner::MAX_W`/`MAX_H`, which is the
/// bound that keeps a server's picture off the ten buttons underneath.
const LOGO_PANEL: Rect = Rect::new(1, 1, 162, 52);

/// The grab strip: the top of a window's outer rect, which is where a window
/// manager puts the title bar you drag it by.
///
/// A restored position is refused unless this much of the strip is on a screen.
/// This — not "is the window on screen" — is the test that matters: a window
/// whose body is visible but whose title bar is above the top of the display
/// cannot be moved, and on some window managers cannot be closed either.
const GRAB_H: i32 = 32;
/// How much of the grab strip has to be reachable, in logical pixels.
const GRAB_MIN_W: i32 = 100;
/// See [`GRAB_MIN_W`].
const GRAB_MIN_H: i32 = 24;

/// Put a server's §6.1a banner over the wordmark, or take it away again.
///
/// `kdx_gui.py::_show_banner` — *"The wordmark, or this server's own banner when
/// it has one"* — including its exactly-one-of rule: the two are never both
/// visible, because the banner is drawn over the same 162x52 well the wordmark
/// is centred in and half a word behind a picture looks like a drawing fault.
///
/// A free function and not a method because it touches one window and no state,
/// which is what lets `refresh_sidebar` take the picture out of `self` first and
/// then borrow `ui` — the two-borrow shape `Writer` exists for elsewhere.
///
/// The picture is **centred** rather than placed at the Python's literal
/// `(6, 6)`. For the vendor's own 152x40 those are the same point to within a
/// pixel — (162 - 152) / 2 = 5 — and the Python's constant is that arithmetic
/// already done for the one size it had seen. A board with a 100x30 banner
/// would hang it off the left under the constant.
fn set_banner(w: &mut Window, img: Option<std::rc::Rc<IndexedImage>>) {
    let c = w.content_mut();
    let shown = match img {
        Some(img) => {
            let (iw, ih) = (img.w as i32, img.h as i32);
            let Some(icon) = widget_mut::<IconView>(c, ids::SB_BANNER) else {
                return;
            };
            icon.set_icon(img);
            let r = icon.base_mut();
            r.rect.x = LOGO_PANEL.x + (LOGO_PANEL.w - iw).max(0) / 2;
            r.rect.y = LOGO_PANEL.y + (LOGO_PANEL.h - ih).max(0) / 2;
            r.visible = true;
            true
        }
        None => {
            if let Some(icon) = widget_mut::<IconView>(c, ids::SB_BANNER) {
                icon.base_mut().visible = false;
            }
            false
        }
    };
    if let Some(l) = widget_mut::<IconView>(c, ids::SB_LOGO) {
        l.base_mut().visible = !shown;
    }
}

/// How many conversation windows are on screen. See `Client::geom_key`.
fn conversations(ui: &Ui) -> usize {
    ui.windows()
        .iter()
        .filter(|w| matches!(ids::block_of(w.id()), Some((_, ids::Block::Pm(_)))))
        .count()
}

/// Can a person get hold of a window put here?
///
/// The grab strip — the top [`GRAB_H`] logical pixels of the outer rect, full
/// width — has to overlap the screen by [`GRAB_MIN_W`] x [`GRAB_MIN_H`]. A
/// window whose body is on screen but whose title bar is above the top of the
/// display cannot be dragged, and on some window managers cannot be closed.
///
/// **The screen is the PRIMARY monitor**, which is what `WindowSet::screen()`
/// is given (`app.rs::resumed` reads `primary_monitor`) and all the toolkit
/// offers a client that must contain no platform type. The honest cost: a
/// window a person parked on a second monitor is refused and reopens on the
/// first. That is the safe direction — a window in the wrong place can be
/// dragged, a window that cannot be reached cannot — and it is the same rule
/// `WindowSet::set_screen` applies with no display at all, which is why the
/// whole thing is testable headless.
/// How many ROOM windows are on screen. [`conversations`]'s twin, for
/// `Client::geom_key`'s one-line rule — see the `Block::Room` arm there.
fn room_windows(ui: &Ui) -> usize {
    ui.windows()
        .iter()
        .filter(|w| ids::room_slot_of(w.id()).is_some())
        .count()
}

fn reachable(x: i32, y: i32, w: i32, screen: (i32, i32)) -> bool {
    let (sw, sh) = screen;
    let ix = (x + w).min(sw) - x.max(0);
    let iy = (y + GRAB_H).min(sh) - y.max(0);
    ix >= GRAB_MIN_W && iy >= GRAB_MIN_H
}

/// What a transfer is refused with before the server's 105 has arrived.
///
/// Without the §7.4 master key the transfer handshake is refused with the
/// blanket `0x01`, which names no cause and reads exactly like a wrong
/// password — `kdx-cli::do_files_get` checks the same thing before it opens a
/// socket. The same words as `files::refresh`'s own note, so the browser's
/// status line and a refused Download do not say it two ways.
const NO_CREDS_YET: &str = "waiting for the server's 105";

// =============================================================================
// The registry
// =============================================================================

/// What a window is for. One key per *server*, which is the whole difference
/// from the Python's per-role windows and the reason `_NoWindows` is not
/// needed here.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Role {
    /// One connection's window: its user list and its public chat, side by
    /// side.
    Server(ServerId),
    /// One ROOM's window, keyed by **chat id** — not by the window slot, which
    /// is an id-space detail (`ids::room_win`), and not by the room's name,
    /// which 220 Set Chat can change under us. The public room is NOT one of
    /// these: it is `Server`, because it shares its window with the user list.
    Chat(ServerId, u32),
    /// That server's room list (214 → 215).
    Rooms(ServerId),

    // -- keyed by connection, because the state they show is ----------------
    /// That server's file browser. **Per server and not global**: the Python
    /// has one `self.path` and one `self.listing` for every connection, so a
    /// 401 from a background server overwrites the folder you are looking at.
    /// Keyed by server, that question cannot be asked.
    Files(ServerId),
    /// That server's upload dialog. One at a time per connection, because the
    /// folder it uploads into is wherever that browser is standing.
    Upload(ServerId),
    /// One conversation, keyed by **correspondent**. Not by conversation slot:
    /// the slot is an id-space detail (`ids::pm_win`) and the thing a person
    /// asks for is a person.
    Pm(ServerId, u32),

    // -- global, and each for a reason of its own (see `ids.rs`) ------------
    /// The inbox — every conversation, on every server.
    Messages,
    /// Every transfer, up and down, on every server.
    Transfers,
    /// The newsgroup tree, which spans servers because that is what a tree is
    /// for.
    News,
    /// The one draft: a post or a reply, never both.
    NewsCompose,
    /// Our own name, colours and icon.
    Identity,
    /// The one new-room box. Global for `NewsCompose`'s reason: there is
    /// exactly one form, and two of them with one Create button between them is
    /// a way to make the wrong room on the wrong server.
    NewRoom,
    /// The one topic box.
    ChatTopic,
    /// The one invite box.
    ChatInvite,
    /// The one newsgroup editor — New and Edit share it, because they are one
    /// form and one record (§7.6).
    Newsgroup,
    /// The one "delete this newsgroup?" confirmation.
    NewsgroupDelete,
}

/// Role -> window id, checked against the window set on every read.
#[derive(Default)]
struct Registry {
    map: BTreeMap<Role, WidgetId>,
}

impl Registry {
    fn remember(&mut self, role: Role, id: WidgetId) {
        self.map.insert(role, id);
    }

    /// The window for `role`, **only if it is still on screen**.
    fn win(&self, ui: &Ui, role: Role) -> Option<WidgetId> {
        let id = *self.map.get(&role)?;
        ui.windows().window(id).map(|_| id)
    }

    /// Forget whatever `id` was. Called from `WindowClosed`, so a role whose
    /// window the person shut is opened afresh next time rather than raised
    /// from a stale id.
    fn forget(&mut self, id: WidgetId) -> bool {
        let before = self.map.len();
        self.map.retain(|_, v| *v != id);
        self.map.len() != before
    }
}

// =============================================================================
// Turning a message into rows, with a font and a disk
// =============================================================================

/// The shell's [`Compose`]: the measurer, the theme, the column width and the
/// history log for one server, borrowed for the duration of one `apply`.
///
/// It is a separate struct rather than an `impl Compose for Client` because
/// `apply` needs `&mut ServerState`, which lives inside the `Client` — one
/// mutable borrow of a field and one of the whole thing do not coexist. Two
/// disjoint fields do.
struct Writer<'a> {
    m: &'a mut text::Measurer,
    th: &'a Theme,
    /// The PUBLIC room's log width — the fallback for every room that has no
    /// window of its own open.
    width: i32,
    /// The width of each open ROOM window's transcript, by chat id.
    ///
    /// Wrapping happens once, when the line arrives, and the rows are stored
    /// wrapped (`state::ChatRoom::rows`); so a line for a room whose own window
    /// is open must be wrapped to THAT window and not to the public one's. It
    /// was measured going wrong first: a named room's window is narrower than
    /// the server window, so every line in it lost its tail to the ellipsis
    /// `ListView::fit_text` adds — the same defect `serverwin::log_width`'s
    /// comment records for the public room.
    room_widths: BTreeMap<u32, i32>,
    /// `None` when history is off, which is a decision the person made in the
    /// settings file (`DEFAULT_IDENTITY["history"]`).
    log_dir: Option<std::path::PathBuf>,
    /// `history_key(host, port)` — the ADDRESS, never the announced name. See
    /// [`store::history_key`].
    key: String,
}

impl Compose for Writer<'_> {
    fn rows(
        &mut self,
        room: u32,
        body: &str,
        prefix: &str,
        markup: bool,
    ) -> Vec<(String, RowStyle)> {
        let width = self.room_widths.get(&room).copied().unwrap_or(self.width);
        text::chat_rows(self.m, self.th, body, prefix, markup, width)
    }

    fn log(&mut self, room: &str, kind: LogKind, who: &str, text: &str) {
        let Some(dir) = self.log_dir.as_ref() else {
            return;
        };
        store::Log::new(dir, &self.key, room).append(who, text, kind, text::now_secs());
    }
}

// =============================================================================
// The client
// =============================================================================

/// Everything the running client is.
pub struct Client {
    /// In connect order. The index is **not** the id: ids are never reused and
    /// this vector loses entries when a failed connect is discarded.
    servers: Vec<ServerState>,
    links: Vec<SessionHandle>,
    /// Whose windows the sidebar acts on.
    active: Option<ServerId>,
    /// Never decreases, never reuses — see [`ServerId`].
    next_id: ServerId,
    registry: Registry,
    rx: Receiver<Inbound>,
    /// Cloned into each worker.
    tx: Sender<Inbound>,
    waker: Waker,
    settings: store::Settings,
    measure: text::Measurer,
    /// Events the client itself caused — `close_window` and friends push here,
    /// and they are run back through the same dispatch.
    scratch: Vec<Event>,
    quit: bool,
    /// `--trace PATH`, handed to every worker.
    trace: Option<std::path::PathBuf>,
    /// Which rooms have had their history replayed this run. `self._replayed`.
    replayed: HashSet<(ServerId, u32)>,
    /// The same for conversations, keyed by **correspondent**.
    ///
    /// A second set and not a second use of [`Client::replayed`]: that one is
    /// keyed by `(server, chat_id)` and this by `(server, user_id)`, and the
    /// two id spaces overlap — `PUBLIC_CHAT` is 1 and so is the first user a
    /// server hands out. One set would make opening the public room suppress
    /// the history of your conversation with user 1, once, mysteriously.
    pm_replayed: HashSet<(ServerId, u32)>,
    /// How many server windows have been opened, for `_make_chat_window`'s
    /// stagger. It counts openings and not live windows, so re-opening a closed
    /// one does not land it exactly on top of another.
    opened: usize,
    /// How many conversation windows have been opened this run, for the
    /// stagger. Separate from [`Client::opened`] because the two windows are
    /// different sizes and staggering them together would put a conversation
    /// exactly on a server window's title bar.
    pm_opened: usize,
    /// How many ROOM windows have been opened this run, for `chatwin`'s
    /// stagger. A third counter beside [`Client::opened`] and
    /// [`Client::pm_opened`] for their reason: the three windows are different
    /// sizes, and staggering them from one counter would put a room window
    /// exactly on a conversation's title bar.
    room_opened: usize,
    /// The named-room tabs in the one Chat window, in tab order:
    /// `(server, chat id, slot)`. The single source of truth for which rooms
    /// have a tab and where each sits in the strip.
    chat_tabs: Vec<(ServerId, u32, usize)>,
    /// Which tab is in front, as an index into [`Client::chat_tabs`].
    chat_selected: usize,
    /// Rooms whose tab is carrying an unread message — the tab's own lamp, the
    /// same idea a private message's window already gets.
    chat_unread: std::collections::BTreeSet<(ServerId, u32)>,
    /// The transcript length last seen for each room, so a room whose rows grew
    /// while its tab was in the background lights its lamp. The front tab is
    /// always up to date, so it never does.
    chat_seen: std::collections::BTreeMap<(ServerId, u32), usize>,

    // -------------------------------------------------------------------------
    // Transfers
    // -------------------------------------------------------------------------
    /// Every transfer this run, running or finished, on every server.
    ///
    /// **Here and not in `ServerState`**, and the app contract's §2.1 gives the
    /// three reasons: the transfers window lists every server's, so the table
    /// has to live here regardless; a transfer must survive its control window
    /// being closed; and nothing may be able to stall `session::pump`'s read
    /// loop. The session worker's only job in a transfer is handing the
    /// credentials up.
    transfers: Vec<Transfer>,
    /// Monotone, never reused — the same rule as [`ServerId`], for the same
    /// reason: a `XferMsg` that raced its own teardown must not land on
    /// somebody else's row.
    next_transfer: TransferId,
    /// Cloned into each transfer thread.
    xfer_tx: Sender<XferMsg>,
    /// **A second channel and not a `NetEvent` variant**, because
    /// `TransferEvent::Started` carries a `TcpStream`, which is not `Clone`,
    /// and `NetEvent` is `#[derive(Clone)]`. Transfers are also not events on
    /// the control link, so putting them there would be a lie about where they
    /// came from.
    xfer_rx: Receiver<XferMsg>,
    /// The rows the transfers window is currently showing.
    ///
    /// This is the whole no-repaint-per-block mechanism: `poll_transfers`
    /// recomputes the rows, which hold a WHOLE percent and a human size, and
    /// draws only when they differ. A 3 GB download therefore costs ~100
    /// repaints in total and zero with the window shut. `_transfer_progress`'s
    /// "only a whole percent gets through", moved from the producer to the
    /// consumer — which is strictly better, because the producer no longer pays
    /// a channel send or a wake at all.
    xfer_shown: Vec<(Vec<Cell>, RowStyle)>,

    /// What a context menu was opened on.
    ///
    /// [`EventKind::MenuPicked`] carries the **popup's** id, not the widget the
    /// popup was asked for, so `Copy Line`, `Clear Text` and `Send Message…`
    /// arrive with no server, no row and no person in them. Without this a
    /// second-click in one server's window could clear another's — or write to
    /// somebody else.
    context: Option<Context>,

    /// Who a 200 Create Private Chat was sent for, until its 216 comes back.
    /// The hits the last 453 carried, for the search window's own list.
    ///
    /// **Held here rather than in a `ServerState`** because the search window
    /// is global — one window, whichever connection it is pointed at — and a
    /// per-server copy would be a second place for "what is on screen" to live.
    /// `fileops::searching()` says which server it belongs to, and a 453 from
    /// any other one is dropped rather than shown.
    search_hits: Vec<SearchHit>,

    /// Where every window was when the client last looked, and where each of
    /// them was the run before. `~/.kdx/windows.tsv`; see [`store::Geometry`].
    geometry: store::Geometry,
    /// A move or a resize has not reached the disk yet.
    geom_pending: bool,
    /// Windows that have already been offered their remembered box this run.
    ///
    /// Cleared for a window when it closes, so that shutting a chat window and
    /// opening it again puts it back where you last had it rather than at the
    /// module's origin.
    placed: HashSet<WidgetId>,
    /// `Ui::now()` at the last flush. `WindowEvent::Moved` fires on every pixel
    /// of a drag, so the flush is debounced to [`GEOM_FLUSH_S`]; a write per
    /// pixel is a write per pixel.
    geom_flushed: f64,
    /// The tracker being browsed, if any (§7.9a).
    ///
    /// One at a time, and not a `Vec` like `servers`: a tracker is a directory
    /// somebody opens, reads and closes, not a place they stay. Opening a
    /// second replaces the first, which is what the one window can show.
    tracker: Option<trackers::Tracker>,
    /// The last group list, so a click on a row knows which group it named.
    tracker_groups: Vec<kdx_net::tracker::TrackerGroup>,
    /// And the servers on screen, so a double-click knows which to connect to.
    tracker_servers: Vec<kdx_net::tracker::TrackerServer>,

    /// Voice: the DCC listener, the peers, and at most one call (§9).
    ///
    /// Always present and almost always idle — it binds no port and opens no
    /// device until the Voice Controls window is opened, because §9.3 makes
    /// that window the precondition for being called at all.
    voice: call::Voice,

    /// The router, for the DCC port §9's calls arrive on.
    ///
    /// Beside `voice` and not inside it: a forwarding rule is not KDX and
    /// `call::Voice` is nothing but KDX. It is also the thing `kdxd` would
    /// want for its own listening port one day, which is why the protocol half
    /// of it is in `kdx-net` and only the *when* is here.
    router: upnp::Router,
}

/// What a context menu was opened on. See [`Client::context`].
///
/// Two variants and not one struct with two `Option`s: a chat line and a user
/// row are asked for by different widgets and read by different commands, and
/// a shape that let `Copy Line` see a user id would be a shape that let it copy
/// one.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Context {
    /// A second-click on a transcript — the public room's or a named room's.
    ///
    /// `chat` is which room's, so `Clear Text` and `Copy Line` act on the
    /// window the menu was opened over rather than always on the public one.
    /// `line` is `None` past the last row.
    Chat {
        server: ServerId,
        chat: u32,
        line: Option<String>,
    },
    /// A second-click on the user list. `user` is `None` past the last row.
    User { server: ServerId, user: Option<u32> },

    // -------------------------------------------------------------------------
    // Slice 8: the five lists that grew menus
    // -------------------------------------------------------------------------
    //
    // Every one of them stores an IDENTITY and never a row number, which is the
    // discipline `User` above established and the reason it is stated again
    // here: each of these five lists is rebuilt from under an open menu by
    // something that is not the person clicking. A 401 answering a `Refresh`
    // replaces a whole listing; a finished download rewrites the transfer rows;
    // the address book is re-read from a file another process can write; a 606
    // pushes every newsgroup down a line; a 607 renumbers a board.

    /// A second-click on a file listing.
    ///
    /// `path` is the folder the browser was standing in **when the menu
    /// opened**, so `Refresh`, `Up One Level` and `Upload…` act on that folder
    /// and not on wherever a 401 has since taken the window. `item` is `None`
    /// for the synthetic `[ up ]` row and for a click past the end.
    File {
        server: ServerId,
        path: Vec<String>,
        item: Option<files::Hit>,
    },
    /// A second-click on the transfers list, by [`TransferId`].
    Transfer { id: Option<TransferId> },
    /// A second-click on the address book, by the whole entry — a line of a
    /// tab-separated file has no other identity.
    Book { entry: Option<Box<book::Entry>> },
    /// A second-click on the newsgroup tree, by [`news::TreeRow`].
    NewsTree { node: Option<news::TreeRow> },
    /// A second-click on the post list, by [`news::PostKey`].
    NewsPost { post: Option<news::PostKey> },
    /// A second-click on the room list, **by chat id**: a 215 answering
    /// somebody else's Refresh rewrites that list exactly as a 401 rewrites a
    /// file listing, so a row number resolved when the menu is picked would act
    /// on whatever moved into that row. `room` is `None` past the last row.
    Room {
        server: ServerId,
        room: Option<u32>,
    },
}

impl Context {
    /// Which connection the menu was opened over, if it was a CHAT WINDOW's.
    ///
    /// `Option`, and deliberately `None` for the five lists slice 8 added.
    /// `Client::clear_chat` is the only caller and it falls back to the active
    /// server: answering it with the server whose file browser you last
    /// second-clicked would empty a transcript because of a menu that had
    /// nothing to do with chat.
    fn server(&self) -> Option<ServerId> {
        match *self {
            Context::Chat { server, .. }
            | Context::User { server, .. }
            | Context::Room { server, .. } => Some(server),
            _ => None,
        }
    }
}

/// Which of `admin`'s two server-wide forms a menu pick opens.
///
/// The kick is not here because it needs the row the menu was opened over; a
/// broadcast and an empty-trash act on the whole server and need nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AdminForm {
    Broadcast,
    EmptyTrash,
    Password,
    Settings,
}

/// Which of `fileops`'s four forms a browser menu pick opens.
///
/// A plain enum rather than five near-identical handlers: the check that the
/// listing still holds the item under the menu is one check, and writing it
/// four times over is how three of the four come to disagree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FileForm {
    /// 402 — acts on the folder, needs no item.
    NewFolder,
    /// 411.
    Rename,
    /// 407.
    Move,
    /// 403.
    Alias,
    /// 405, behind a confirmation.
    Delete,
    /// 420, behind a confirmation — and the only one of these that does not
    /// change a file but **runs** one, on the server's host (§7.11).
    Launch,
}

/// The push-to-talk key, and why it is a modifier.
///
/// §9.2 records the vendor's option as *Transmit Only When Key Is Down* and
/// does not say which key. This port picks **Control**, and the reason is what
/// the toolkit can honestly offer:
///
/// * A printable key is contested. `Key::Space` activates a focused button
///   (`kdx_ui::widgets`) and types into the Dial field, so push-to-talk on it
///   would press whatever the keyboard was on.
/// * A modifier is not. Nothing in this client acts on Control alone, and
///   `ModifiersChanged` reports it going **down and up**, where the toolkit
///   drops key releases outright.
/// * And it is already cleared on focus loss, which is the one failure that
///   matters: a key released while another application has the keyboard is a
///   release this process never hears.
///
/// It is deliberately not a *global* hotkey. That is a platform API per
/// platform, and this workspace has taken one dependency; talking while another
/// application is in front is the thing it cannot do, and the window says so.
pub const PTT_KEY_NAME: &str = "Control";

/// Whether the push-to-talk key is held.
fn ptt_held(m: kdx_ui::widgets::Mods) -> bool {
    m.ctrl
}

impl Client {
    /// Build the client and put its first windows on the window set.
    ///
    /// Everything that has to happen "at startup" is here, and **the precedence
    /// between the command line and the settings file is written once**: an
    /// `Args` field that is `Some` wins, `None` means the file decides. Putting
    /// half of that in `main.rs` would give it two homes and the second one
    /// always rots.
    pub fn new(ui: &mut Ui, args: Args, waker: Waker) -> Client {
        let mut settings = store::Settings::load();
        if let Some(n) = args.name.as_ref() {
            settings.name = n.clone();
        }
        // The command line wins, and it is NOT written back: `--scale 2` is
        // for one run and for a screenshot, and a flag that silently edits a
        // settings file is a flag nobody can use twice.
        let scale = args.scale.unwrap_or(settings.scale);
        ui.set_scale(scale);

        // The saved `.hap`, **before a single window exists**. Applied here
        // rather than after `build_sidebar` because a widget is born with the
        // colours the theme had when it was built: putting the theme on first
        // means nothing needs retheming out of the default, and the desktop
        // behind the windows is right on the first frame instead of the second.
        //
        // A theme that will not load leaves the setting alone and says so on
        // the status line. It is not cleared: see `Settings::appearance`.
        let mut theme_note: Option<String> = None;
        if let Some(path) = settings.appearance.clone() {
            match appearance::theme_at_path(std::path::Path::new(&path), ui.theme()) {
                Ok((th, label)) => {
                    *ui.theme_mut() = th;
                    theme_note = Some(format!("wearing {label}"));
                }
                Err(why) => {
                    theme_note = Some(format!("appearance: {why} \u{2014} wearing the Kadex default"))
                }
            }
        }

        let (tx, rx) = mpsc::channel();
        let (xfer_tx, xfer_rx) = mpsc::channel();
        let mut c = Client {
            servers: Vec::new(),
            links: Vec::new(),
            active: None,
            next_id: 1,
            registry: Registry::default(),
            rx,
            tx,
            waker,
            measure: text::Measurer::new(ui.user_scale()),
            settings,
            scratch: Vec::new(),
            quit: false,
            trace: args.trace.clone(),
            replayed: HashSet::new(),
            pm_replayed: HashSet::new(),
            opened: 0,
            pm_opened: 0,
            room_opened: 0,
            chat_tabs: Vec::new(),
            chat_selected: 0,
            chat_unread: std::collections::BTreeSet::new(),
            chat_seen: std::collections::BTreeMap::new(),
            transfers: Vec::new(),
            next_transfer: 1,
            xfer_tx,
            xfer_rx,
            xfer_shown: Vec::new(),
            context: None,
            search_hits: Vec::new(),
            geometry: store::Geometry::load(),
            geom_pending: false,
            placed: HashSet::new(),
            geom_flushed: 0.0,
            voice: call::Voice::new(),
            router: upnp::Router::new(),
            tracker: None,
            tracker_groups: Vec::new(),
            tracker_servers: Vec::new(),
        };

        c.build_sidebar(ui);
        if let Some(note) = theme_note {
            c.status(ui, &note);
        }

        // **Before the connect box, because the connect box reads the icon.**
        // `Client::identity` is what fills `connect::Identity`, which fills
        // `session::Dial`, which is what the login's own 100 Set Identity is
        // built from; an icon restored after that point would miss the dial
        // `--connect` performs a few lines below. See `identity::restore`.
        identity::restore();

        // The connect box is open from the first frame, because a client that
        // starts with an empty screen looks broken. `kdx_gui.py`'s `__main__`
        // opens it too.
        let ident = c.identity();
        let pre = args.connect.as_ref().map(|(host, port)| connect::Prefill {
            // The scheme is how the box says which protocol (`parse_target`),
            // so a `--connect hotline://…` is put back the way it was typed.
            address: match args.protocol {
                session::Protocol::Hotline => format!("hotline://{host}:{port}"),
                session::Protocol::Kdx => format!("{host}:{port}"),
            },
            login: args.login.clone().unwrap_or_default(),
            password: args.password.clone().unwrap_or_default(),
            nick: args.name.clone().unwrap_or_default(),
            tracker: false,
        });
        let mut ev = Vec::new();
        connect::open(ui, &ident, pre.as_ref(), &mut ev);
        c.scratch.append(&mut ev);

        // `--connect` means "fill it in and press Connect", not "dial": the
        // button is pressed so that a screenshot and the live test go down the
        // same road a person does rather than down a second one that could
        // quietly diverge from it.
        if args.connect.is_some() {
            let act = connect::submit(ui, &ident);
            c.on_connect_action(ui, act);
        } else if c.autoconnect(ui, &ident) > 0 {
            // The connect box is open because an empty screen looks broken,
            // and after this the screen is not empty: every auto entry is
            // already dialling and its windows are on the way. Leaving the box
            // up would show the LAST of them typed in and greyed out, which
            // reads as a connection that has stalled.
            let mut ev = Vec::new();
            connect::close(ui, &mut ev);
            c.scratch.append(&mut ev);
        }

        // Before the platform has built a single window: `Runner::reconcile`
        // creates each one AT ITS RECT, so a window put back here opens where
        // it was last run instead of opening at the module's origin and moving
        // a frame later.
        c.place_new(ui);
        c
    }

    /// Dial every address-book entry marked *Connect when the client starts*,
    /// and say how many there were.
    ///
    /// Asked for from real use: *"Address book could include a 'connect on
    /// startup' option so that users don't have to connect manually to their
    /// favorite servers."* More than one may be marked — this client holds
    /// several servers at once, which is the whole reason `state.rs` is keyed
    /// by connection — and they go in the order they sit in the book.
    ///
    /// **`--connect` wins**, and is why the caller checks it first: somebody
    /// who names an address on the command line means that one, and dialling
    /// their four favourites as well would be a surprise with no way to say no
    /// short of editing the book.
    ///
    /// Each entry goes through `connect::open` and `connect::submit` rather
    /// than straight to `session::dial`, which is the same road `--connect`
    /// takes and for the reason stated there: a second path to the same place
    /// is a path that can quietly diverge from the one a person walks. It also
    /// means an entry with a bad address is refused by the same code with the
    /// same words.
    ///
    /// A tracker entry opens the server browser instead of a session, because
    /// that is what `connect::submit` answers for one — which is right, and is
    /// what the flag on the entry already means everywhere else.
    fn autoconnect(&mut self, ui: &mut Ui, ident: &connect::Identity) -> usize {
        let wanted: Vec<book::Entry> = book::load().into_iter().filter(|e| e.autoconnect).collect();
        for e in &wanted {
            let mut ev = Vec::new();
            connect::open(ui, ident, Some(&e.prefill()), &mut ev);
            self.scratch.append(&mut ev);
            let act = connect::submit(ui, ident);
            self.on_connect_action(ui, act);
        }
        wanted.len()
    }

    /// A client with no window behind it, for `tests/headless_client.rs` and
    /// `examples/shot.rs`.
    ///
    /// The same constructor, with a [`Waker`] that is not installed on an event
    /// loop — `Waker::wake` on one sets a flag nobody reads, which is exactly
    /// right: a wake is never the only way an event is noticed. `on_frame`
    /// drains the receiver on every tick regardless, and that is what makes
    /// correctness independent of the wake.
    /// It also **searches for no router**. A headless client is a test or a
    /// screenshot, and neither of those may send SSDP multicast onto whatever
    /// network the machine running it is on. `upnp::Search` has the rest of the
    /// reasoning; a test that wants a gateway names one with
    /// [`Client::set_upnp_search`].
    pub fn new_headless(ui: &mut Ui, args: Args) -> Client {
        let mut c = Client::new(ui, args, Waker::default());
        c.router.set_search(upnp::Search::Nowhere);
        // **And it makes no sound**, for the reason directly above: a headless
        // client is a test or a screenshot, and neither of those may play
        // audio on whatever machine is running them. `settings.sounds`
        // defaults to on, so without this every test that pushes a 103 forks
        // `paplay` — which was found the way such things are, by a live test
        // ten seconds away on the same machine missing its deadline while the
        // suite was busy starting players nobody could hear.
        //
        // The SETTING and not `KDX_NO_AUDIO`: the environment variable is a
        // person's instruction and belongs to them, and a test that set it
        // would be setting it for every other thread in the process.
        c.settings.sounds = false;
        c
    }

    /// Point the router at a stub gateway, for a test that has one.
    pub fn set_upnp_search(&mut self, search: upnp::Search) {
        self.router.set_search(search);
    }

    /// What the router has been told and holds, for a test that has to read it.
    pub fn router_for_test(&self) -> &upnp::Router {
        &self.router
    }

    // -------------------------------------------------------------------------
    // The tick
    // -------------------------------------------------------------------------

    /// One tick. Everything the client does happens here and nowhere else.
    pub fn on_frame(&mut self, ui: &mut Ui, events: &[Event]) -> Next {
        let mut any = self.drain_net(ui);
        // Beside `drain_net` and with the same bound and the same `Waker`: a
        // transfer's TERMINAL events travel on a channel, its progress does
        // not. See `poll_transfers` at the foot of this function.
        any |= self.drain_xfer(ui);

        for e in events {
            any |= self.on_event(ui, e);
        }

        // Events the handlers themselves caused. Bounded, so a handler that
        // closes a window still gets to clear its registry entry and a cycle
        // cannot hang the frame.
        for _ in 0..MAX_SECONDARY_PASSES {
            if self.scratch.is_empty() {
                break;
            }
            let batch = std::mem::take(&mut self.scratch);
            for e in &batch {
                any |= self.on_event(ui, e);
            }
        }
        self.scratch.clear();

        // After everything else and before the dirty check, because it is the
        // only thing in the tick that reads a value no event announced.
        any |= self.poll_transfers(ui);
        any |= self.poll_voice(ui);
        any |= self.poll_router(ui);
        any |= self.poll_tracker(ui);

        if any {
            ui.windows_mut().mark_dirty();
        }

        // After every handler and before the diff, so a window a handler just
        // opened is already where it is going to be and is not recorded at the
        // module's origin first.
        self.place_new(ui);
        // Debounced inside; `self.quit` is `Next::Exit`, which flushes whatever
        // is still waiting.
        self.remember_geometry(ui, self.quit);

        if self.quit {
            // **The rule is given back on the way out**, and on this thread:
            // see `upnp::Router::unmap_now`. The original client leaves its
            // mappings on the router for ever, and a laptop that joins a
            // different network every day is how that becomes somebody else's
            // problem.
            self.router.unmap_now();
            Next::Exit
        } else {
            Next::Continue
        }
    }

    /// Take what the workers have sent, apply it, and refresh what is on
    /// screen. Returns whether anything at all happened.
    fn drain_net(&mut self, ui: &mut Ui) -> bool {
        let mut touched: BTreeMap<ServerId, Change> = BTreeMap::new();
        let mut n = 0;
        let mut closed: Vec<ServerId> = Vec::new();
        let mut failed: Vec<(ServerId, String)> = Vec::new();
        // News is not in `Change`: it is not one server's window, it is the one
        // global tree, and `Change`'s four flags are `serverwin::refresh`'s.
        let mut news_touched = false;

        while n < MAX_EVENTS_PER_TICK {
            let Ok(msg) = self.rx.try_recv() else { break };
            n += 1;

            // An `Inbound` whose server is not in the table is dropped,
            // silently and deliberately: ids are never reused, so this can only
            // be a frame that raced its own teardown.
            let Some(i) = self.servers.iter().position(|s| s.id == msg.server) else {
                continue;
            };

            if let NetEvent::Failed { why } = &msg.ev {
                failed.push((msg.server, why.clone()));
            }
            if matches!(msg.ev, NetEvent::Closed { .. }) {
                closed.push(msg.server);
            }

            // STATE FIRST, ALWAYS, WITH NO REFERENCE TO ANY WINDOW.
            //
            // The widths are the one thing read off the screen here, and they
            // are read BEFORE the state is borrowed: they are a property of
            // where a line will be drawn, not of whether anything is drawn, and
            // a room with no window falls back to the public log's width so
            // that a line arriving for a shut window is wrapped at the width it
            // will be read at.
            let width = serverwin::log_width(ui, msg.server);
            let room_widths = self.room_widths(ui, msg.server);
            let th = ui.theme().clone();
            let st = &mut self.servers[i];
            let mut w = Writer {
                m: &mut self.measure,
                th: &th,
                width,
                room_widths,
                log_dir: self.settings.history.then(store::history_dir),
                key: store::history_key(&st.host, st.port),
            };
            let ch = state::apply(st, &msg.ev, &mut w);

            // The one family of frames `state::apply` deliberately does not
            // decode. 606 and 608 are records and could have gone there; a 613
            // could not, because answering one means **sending a 609** and
            // nothing in `state.rs` may send anything (§7.6, and `news.rs`'s
            // own module comment). Keeping all four together is what makes the
            // three cases of `news::notice_action` readable as one decision
            // rather than as two halves in two files.
            if let NetEvent::Frame { msgtype, payload } = &msg.ev {
                let (changed, ask) = self.apply_news_frame(msg.server, *msgtype, payload);
                news_touched |= changed;
                if let Some((op, p)) = ask {
                    self.send_raw(msg.server, op, p);
                }
                // The two frames the newsgroup EDITOR waits for. Separate from
                // `apply_news_frame` because both of them write into a window
                // rather than into a `ServerState`, and that function is a fold
                // with no `Ui` in it on purpose.
                self.apply_newsgroup_frame(ui, msg.server, *msgtype, payload);
                self.apply_fileops_frame(ui, msg.server, *msgtype, payload);
                self.apply_info_frame(ui, msg.server, *msgtype, payload);
                self.apply_folderacl_frame(ui, msg.server, *msgtype, payload);
                self.apply_roomedit_frame(ui, msg.server, *msgtype, payload);
                self.apply_monitor_frame(ui, msg.server, *msgtype, payload);
                self.apply_accounts_frame(ui, msg.server, *msgtype, payload);
                self.apply_admin_frame(ui, msg.server, *msgtype, payload);
            }

            // A 301 arrived. **Nothing is opened by it** — *"a window appearing
            // over whatever you were doing, because someone else typed, is the
            // kind of thing that makes a messenger unpleasant to leave
            // running"* — so the only sign is the lamp, the inbox row and this:
            // a flash on the most specific window of ours that is already on
            // screen, and the sidebar when none is. `on_private_message`'s own
            // loop, and `pm::flash` is all of it.
            if let NetEvent::Pm { from, .. } = &msg.ev {
                let slot = self.server(msg.server).and_then(|st| st.pm_slot(*from));
                pm::flash(ui, msg.server, slot);
            }

            // A Hotline 206's answer: into the info window, by identity, the
            // way `apply_info_frame` puts a 410 there.
            if let NetEvent::FileInfo { path, item } = &msg.ev {
                let wanted = info::Subject::File { server: msg.server, path: path.clone() };
                if info::asked().as_ref() == Some(&wanted) && info::is_open(ui) {
                    match item {
                        Ok(it) => info::show_file(ui, path, it),
                        Err(why) => info::set_message(ui, why),
                    }
                }
            }
            // And a 303's, the person's, the same way.
            if let NetEvent::UserInfo { user_id, name, text } = &msg.ev {
                let wanted = info::Subject::User { server: msg.server, user_id: *user_id };
                if info::asked().as_ref() == Some(&wanted) && info::is_open(ui) {
                    match text {
                        Ok(text) => info::show_user_text(ui, *user_id, name, text),
                        Err(why) => info::set_message(ui, why),
                    }
                }
            }

            // A Hotline server's news, already decoded, into the same two
            // tables the 606 and 608 fill above — and the same tree refresh.
            match &msg.ev {
                NetEvent::NewsGroups(groups) => {
                    self.servers[i].newsgroups = groups.clone();
                    news_touched = true;
                }
                NetEvent::NewsMessages { group_id, messages } => {
                    self.servers[i].news_msgs.insert(*group_id, messages.clone());
                    news_touched = true;
                }
                _ => {}
            }

            // A Hotline transfer's ticket, or its refusal. The thread is
            // spawned here rather than in the worker, for `transfer.rs`'s
            // reason: a transfer is not a protocol event on the control link.
            match &msg.ev {
                NetEvent::TransferTicket { id, dir, reference, transfer_size, file_size, waiting, resume_from, folder, items } => {
                    self.on_ticket(
                        msg.server, *id, *dir, *reference, *transfer_size, *file_size, *waiting, *resume_from, *folder, *items,
                    );
                }
                NetEvent::TransferRefused { id, why } => {
                    let _ = self.xfer_tx.send(XferMsg {
                        id: *id,
                        what: transfer::TransferEvent::Failed {
                            why: why.clone(),
                            bytes: 0,
                        },
                    });
                }
                _ => {}
            }

            // A room's info is the answer to OUR OWN join (a 203 follows a 202,
            // a Hotline 115 reply follows a 115, a 112 reply makes us a member
            // of the room we asked for), so a tab for it is a person's click
            // landing, not a window opened because somebody else typed. The
            // KDX join path opens the tab before the 203 comes; for it this is
            // a raise of a tab already there.
            if let NetEvent::ChatInfo { chat_id, .. } = &msg.ev {
                if *chat_id != PUBLIC_CHAT {
                    self.open_room_window(ui, msg.server, *chat_id);
                }
            }

            if let NetEvent::Opened { .. } = &msg.ev {
                // The window is opened on the first success and not before: a
                // dial that fails leaves nothing on screen to close. The
                // connect box goes at the same moment — it has done its job,
                // and `close` is a no-op if the person already shut it while
                // the handshake was running.
                let mut ev = Vec::new();
                connect::close(ui, &mut ev);
                self.scratch.append(&mut ev);
                self.open_server_window(ui, msg.server);
            }
            let e = touched.entry(msg.server).or_default();
            *e = e.merge(ch);
        }

        let ids: Vec<(ServerId, Change)> = touched.iter().map(|(k, v)| (*k, *v)).collect();
        for (id, ch) in &touched {
            self.refresh(ui, *id, *ch);
            // The sidebar's one line belongs to whichever server the sidebar
            // acts on, so a background server's news does not overwrite what
            // the person is looking at.
            if ch.status && self.active == Some(*id) {
                if let Some(line) = self.server(*id).map(|s| s.status.clone()) {
                    self.status(ui, &line);
                }
            }
        }
        // The other windows that show ONE server's state. Each of these ends in
        // the module's own `window_mut`, which stays the only "is it on screen"
        // test in the client — so a server with no browser open costs a lookup
        // and nothing else.
        for (id, ch) in ids {
            self.refresh_files(ui, id);
            self.refresh_pms(ui, id);
            // The two flags slice 9 added, and they are read HERE and nowhere
            // else. `refresh_files` and `refresh_pms` are ungated because their
            // windows are rebuilt from one small table either way; a room
            // window holds up to 300 wrapped rows and a room list is rebuilt
            // whole, so a 301 for a background server has no business
            // rebuilding either of them.
            if ch.rooms {
                self.refresh_rooms(ui, id);
            }
            // `chat` as well as `room`: a 208 puts a line in a transcript
            // without touching a name, a topic or a membership, and the window
            // it lands in is still stale until this runs.
            if ch.room || ch.chat {
                self.refresh_room_windows(ui, id);
            }
        }
        // And the three that span servers, once, if anything at all changed.
        if touched.values().any(|c| c.any()) {
            self.refresh_globals(ui);
        }
        // **One sound per tick, across every server.** `Change::merge` already
        // keeps one per server; this keeps one for the client, because four
        // connections that all saw somebody arrive is four chirps on top of
        // each other and a person reaching for the checkbox. The lowest server
        // id wins, which is the oldest connection and therefore the one whose
        // event most likely came first — nothing here has finer timing than
        // the tick.
        if let Some(effect) = touched.values().find_map(|c| c.sound) {
            sounds::play(effect, self.settings.sounds);
        }
        // Separately, and for the reason `news_touched` is declared: a 606 for
        // a server nobody is looking at changes no `Change` flag and still has
        // to reach the tree.
        if news_touched {
            self.refresh_news(ui);
        }
        for id in closed {
            self.on_closed(ui, id);
        }
        for (id, why) in failed {
            self.on_failed(ui, id, &why);
        }
        if !touched.is_empty() {
            self.refresh_sidebar(ui);
        }
        n > 0
    }

    /// Copy one server's state onto its window, if it has one.
    ///
    /// The `registry.win` inside is a hint; `serverwin::refresh`'s own
    /// `window_mut` is the authority and the only place "is it on screen" is
    /// ever asked.
    fn refresh(&mut self, ui: &mut Ui, id: ServerId, what: Change) {
        // The public chat is a tab now: refresh it only when the Chat window is
        // open and this server has a public tab in it.
        if !chattabs::is_open(ui)
            || !self
                .chat_tabs
                .iter()
                .any(|&(s, c, _)| s == id && c == PUBLIC_CHAT)
        {
            return;
        }
        let Some(st) = self.server(id) else { return };
        // `st` is borrowed out of `self.servers` and `ui` is a separate value,
        // so this needs no clone.
        let st: &ServerState = st;
        serverwin::refresh(ui, ids::server_win(id), st, what);
    }


    /// Copy one server's browser state onto its window, if it has one.
    fn refresh_files(&mut self, ui: &mut Ui, id: ServerId) {
        let Some(win) = self.registry.win(ui, Role::Files(id)) else {
            return;
        };
        let Some(st) = self.servers.iter().find(|s| s.id == id) else {
            return;
        };
        files::refresh(ui, win, st);
    }

    /// The same for every conversation of one server that is on screen.
    ///
    /// Every conversation, not the active one: a 301 for a background server
    /// lands in its thread whether or not anything is open (§5.4), and the
    /// window that *is* open must show it.
    fn refresh_pms(&mut self, ui: &mut Ui, id: ServerId) {
        let Some(i) = self.servers.iter().position(|s| s.id == id) else {
            return;
        };
        let open: Vec<(u32, WidgetId)> = self.servers[i]
            .pm_order
            .iter()
            .enumerate()
            .filter_map(|(slot, uid)| {
                self.registry
                    .win(ui, Role::Pm(id, *uid))
                    .map(|w| (slot as u32, w))
            })
            .collect();
        for (slot, win) in open {
            pm::refresh(ui, win, &self.servers[i], slot as usize);
        }
    }

    /// How wide each of this server's OPEN room windows draws a chat line.
    ///
    /// Read before `state::apply` runs and handed to [`Writer`]; see the field
    /// it fills in. A room with no window is absent from the map and falls back
    /// to the public log's width.
    fn room_widths(&self, ui: &Ui, id: ServerId) -> BTreeMap<u32, i32> {
        let mut out = BTreeMap::new();
        for &(s, cid, slot) in &self.chat_tabs {
            // Named rooms only: the public chat's own width is the `Writer`'s
            // fallback (`serverwin::log_width`), and asking `chatwin` for it
            // would read a room's log at the same slot instead.
            if s == id && cid != PUBLIC_CHAT {
                out.insert(cid, chatwin::log_width(ui, id, slot));
            }
        }
        out
    }

    /// Copy one server's room list onto its window, if it has one.
    fn refresh_rooms(&mut self, ui: &mut Ui, id: ServerId) {
        if self.registry.win(ui, Role::Rooms(id)).is_none() {
            return;
        }
        let Some(i) = self.servers.iter().position(|s| s.id == id) else {
            return;
        };
        // Split so the immutable borrow of the state ends before `rooms::refresh`
        // takes `ui` mutably; `ui` and `self.servers` are disjoint fields, which
        // is the same trick `Writer` exists for.
        let st = &self.servers[i];
        let st: &ServerState = st;
        rooms::refresh(ui, st);
    }

    /// The same for every ROOM window of one server that is on screen.
    ///
    /// Every one of them, not the active one: a 208 for a room lands in its
    /// transcript whether or not anything is open, and the window that *is*
    /// open must show it — `refresh_pms`'s rule, applied to rooms.
    fn refresh_room_windows(&mut self, ui: &mut Ui, id: ServerId) {
        let Some(i) = self.servers.iter().position(|s| s.id == id) else {
            return;
        };
        let open: Vec<(usize, u32)> = self
            .chat_tabs
            .iter()
            .filter(|&&(s, _, _)| s == id)
            .map(|&(_, cid, slot)| (slot, cid))
            .collect();
        for (slot, cid) in &open {
            chatwin::refresh(ui, &self.servers[i], *cid, *slot);
        }
        // Unread lamps: a room whose transcript grew while its tab was NOT in
        // front lights up; the front tab is always current, so it never does.
        let front = self.chat_tabs.get(self.chat_selected).map(|&(s, c, _)| (s, c));
        for (_, cid) in &open {
            let key = (id, *cid);
            let n = self.servers[i]
                .chats
                .get(cid)
                .map(|r| r.rows.len())
                .unwrap_or(0);
            let prev = self.chat_seen.get(&key).copied().unwrap_or(0);
            if Some(key) == front {
                self.chat_unread.remove(&key);
            } else if n > prev {
                self.chat_unread.insert(key);
            }
            self.chat_seen.insert(key, n);
        }
        // A rename or an unread lamp changes the strip; keep it current, and
        // ask the window manager to flag the window when something is waiting.
        if chattabs::is_open(ui) {
            let list = self.chat_tab_list();
            let sel = self.chat_selected.min(list.len().saturating_sub(1));
            chattabs::rebuild_strip(ui, &list, sel);
            if !self.chat_unread.is_empty() {
                ui.windows_mut().request_attention(ids::CHAT_WIN);
            }
        }
    }

    /// The three windows that span servers, plus the lamp.
    ///
    /// One call for all of them rather than one per touched server: they show
    /// *every* connection, so refreshing them once per inbound batch is right
    /// and refreshing them once per server would be the same work N times.
    fn refresh_globals(&mut self, ui: &mut Ui) {
        self.refresh_news(ui);
        if pm::is_inbox_open(ui) {
            pm::refresh_inbox(ui, &self.servers);
        }
        if let Some(w) = self.registry.win(ui, Role::Transfers) {
            xferwin::refresh(ui, w, &self.transfers);
            self.xfer_shown = xferwin::rows(&self.transfers);
        }
        // The first thing this lamp has ever done. Summed over EVERY server,
        // which is the whole point: a conversation on a connection whose window
        // is shut is exactly the one a person would otherwise never see.
        pm::set_light(ui, pm::unread_total(&self.servers));
    }

    /// The news window, from every server at once.
    fn refresh_news(&mut self, ui: &mut Ui) {
        let Some(w) = self.registry.win(ui, Role::News) else {
            return;
        };
        let view: Vec<&ServerState> = self.servers.iter().collect();
        news::refresh(ui, w, &view);
    }

    // -------------------------------------------------------------------------
    // Transfers: the two halves of the seam
    // -------------------------------------------------------------------------

    /// Take the transfer threads' TERMINAL events. Progress does not come this
    /// way — see [`Client::poll_transfers`].
    fn drain_xfer(&mut self, ui: &mut Ui) -> bool {
        let mut n = 0;
        let mut note = None;
        let mut finished = false;
        while n < MAX_EVENTS_PER_TICK {
            let Ok(m) = self.xfer_rx.try_recv() else { break };
            n += 1;
            // A message whose transfer is not in the table is dropped for
            // `drain_net`'s reason: ids are never reused, so it can only be a
            // thread that raced a Clear.
            let Some(t) = self.transfers.iter_mut().find(|t| t.id == m.id) else {
                continue;
            };
            // Before `apply`, because `apply` is what moves it: a transfer
            // that was running and is now finished is the moment worth a
            // sound, and asking afterwards cannot tell that from one that was
            // already finished when the message arrived.
            let was_running = t.running();
            t.apply(m.what);
            finished |= was_running && matches!(t.phase, transfer::Phase::Done);
            note = Some(xferwin::note_for(t));
        }
        if n == 0 {
            return false;
        }
        // The fifth effect, which `impl/kdxui/sounds.py` defines and never
        // plays. A finished transfer is exactly the event somebody is in
        // another window waiting for.
        if finished {
            sounds::play(sounds::Effect::Transfer, self.settings.sounds);
        }
        if let Some(w) = self.registry.win(ui, Role::Transfers) {
            xferwin::refresh(ui, w, &self.transfers);
            self.xfer_shown = xferwin::rows(&self.transfers);
            if let Some(note) = note.as_deref() {
                xferwin::set_status(ui, w, note);
            }
        } else if let Some(note) = note.as_deref() {
            // The window is shut, so the one line the client always has says
            // it instead. A transfer that finished while nobody was looking is
            // still worth one sentence.
            self.status(ui, note);
        }
        true
    }

    /// Move the progress bars, and **only when a visible number changed**.
    ///
    /// Zero work when the window is shut: the atomics keep advancing, so
    /// opening it mid-transfer shows the truth on the very first paint. The
    /// comparison is against the rows the window is already showing, computed
    /// by the same function that draws them — so "did anything visible change"
    /// and "what is drawn" cannot drift apart.
    fn poll_transfers(&mut self, ui: &mut Ui) -> bool {
        let Some(win) = self.registry.win(ui, Role::Transfers) else {
            return false;
        };
        if !self.transfers.iter().any(|t| t.running()) {
            return false;
        }
        let rows = xferwin::rows(&self.transfers);
        if xferwin::rows_eq(&rows, &self.xfer_shown) {
            return false;
        }
        self.xfer_shown = rows.clone();
        xferwin::set_rows(ui, win, rows);
        true
    }

    /// The link is finished. **The window and the state stay.**
    ///
    /// `_drop_server` removed the server, which it had to because its windows
    /// were shared by role; ours are per-server, and throwing away a window
    /// with a conversation in it because the socket dropped is worse than
    /// leaving it there to be read. The `* disconnected *` line and the title
    /// are `state::apply`'s and `serverwin::title_for`'s.
    fn on_closed(&mut self, ui: &mut Ui, id: ServerId) {
        // Drop the sender, so any later `send` returns false rather than
        // queueing into a channel nobody is reading.
        self.links.retain(|l| l.id != id);
        let label = self.server(id).map(|s| s.label.clone()).unwrap_or_default();
        self.status(ui, &format!("{label}: disconnected"));
        self.refresh(ui, id, Change::all());
        self.refresh_sidebar(ui);
    }

    /// The dial or the handshake failed. Terminal, and no `Closed` follows.
    ///
    /// The half-built state is discarded — there is no window and nothing was
    /// ever said — and the connect box says why, in red, with its button
    /// enabled again so the address can be corrected and tried.
    fn on_failed(&mut self, ui: &mut Ui, id: ServerId, why: &str) {
        self.links.retain(|l| l.id != id);
        self.servers.retain(|s| s.id != id);
        if self.active == Some(id) {
            self.active = self.servers.last().map(|s| s.id);
        }
        connect::failed(ui, why);
        self.status(ui, &format!("connect failed: {why}"));
        self.refresh_sidebar(ui);
    }

    // -------------------------------------------------------------------------
    // Widget events
    // -------------------------------------------------------------------------

    /// One widget event becomes one action.
    ///
    /// A `match` on `(kind, id)` against the constants in `ids.rs` and the
    /// blocks each module claims. No closures, no per-widget handlers, and no
    /// lookup table that can go stale — a widget id is a pure function of
    /// *(window, slot)*, so `ids::server_of` routes a click inside server 3's
    /// window to server 3 without a search.
    fn on_event(&mut self, ui: &mut Ui, e: &Event) -> bool {
        match (&e.kind, e.id) {
            (EventKind::MenuPicked(a), _) => {
                self.on_menu(ui, *a);
                true
            }
            // The registry entry goes, and then the module hears about it.
            // Both, and in that order: a module that keeps view state outside
            // the widget tree — the news window's selection, the compose
            // window's target — has to forget it, or a second opening restores
            // a selection into a tree that has changed under it.
            (EventKind::WindowClosed, id) => {
                let known = self.registry.forget(id);
                self.on_window_closed(ui, e, id);
                self.placed.remove(&id);
                // Unconditionally, not on the debounce: the window has gone and
                // its last box is only in `self.geometry` now. Its own entry was
                // written by the diff on an earlier tick, which is why this is a
                // flush and not a read.
                self.remember_geometry(ui, true);
                known
            }
            // One window per module, and `serverwin::relayout` for the wrong
            // one would move widgets that are not there. `ids::block_of` is
            // the routing table (§3.4), written once.
            (EventKind::WindowResized, id) if ids::server_of(id).is_some() => {
                match ids::block_of(id) {
                    // The public chat is a tab in CHAT_WIN now, resized below.
                    Some((_, ids::Block::Files)) => files::relayout(ui, id),
                    Some((_, ids::Block::Pm(_))) => pm::relayout(ui, id),
                    Some((_, ids::Block::Rooms)) => rooms::relayout(ui, id),
                    // A named room is no longer a window of its own — it is a
                    // tab in `CHAT_WIN`, whose resize is handled below.
                    // The upload dialog is fixed-size, and an id in the gaps
                    // belongs to nobody.
                    _ => {}
                }
                true
            }
            // The one Chat window: its tab strip and its own frame events. A
            // per-room child widget inside it is NOT here — its id is in the
            // server block, so it falls through to the `server_of` dispatch.
            (_, id) if ids::owns_chat_tabs(id) => self.on_chat_tabs_event(ui, e),
            // Which window the person is looking at is which server the
            // sidebar acts on. It is how the vendor client behaves and it means
            // Disconnect never asks "which one".
            (EventKind::WindowActivated, id) => match ids::server_of(id) {
                Some(s) if self.server(s).is_some() => {
                    self.active = Some(s);
                    self.refresh_sidebar(ui);
                    true
                }
                _ => false,
            },

            (_, id) if connect::owns(id) => {
                let ident = self.identity();
                let act = connect::on_event(ui, e, &ident);
                self.on_connect_action(ui, act);
                true
            }
            (_, id) if book::owns(id) => {
                let mut ev = Vec::new();
                let act = book::on_event(ui, e, &mut ev);
                self.scratch.append(&mut ev);
                self.on_book_action(ui, act);
                true
            }
            // The global windows, beside `connect::owns` and `book::owns` and
            // guarded the same way.
            (_, id) if xferwin::owns(id) => {
                let act = xferwin::on_event(ui, &self.transfers, e);
                self.on_xfer_action(ui, act);
                true
            }
            (_, id) if news::owns(id) => {
                let view: Vec<&ServerState> = self.servers.iter().collect();
                let act = news::on_event(ui, &view, e);
                self.on_news_action(ui, act);
                true
            }
            (_, id) if newspost::owns(id) => {
                let act = newspost::on_event(ui, e);
                self.on_compose_action(ui, act);
                true
            }
            // The newsgroup editor and its delete confirmation, one guard for
            // both because both answer one function — `rooms::owns_dialog`'s
            // arrangement, for `newsgroup::on_event`'s reason.
            (_, id) if newsgroup::owns(id) => {
                let act = newsgroup::on_event(ui, e);
                self.on_newsgroup_action(ui, act);
                true
            }
            // The browser's four write forms, one guard for all of them
            // because all four answer one function — the arrangement above,
            // for `fileops::on_event`'s reason.
            (_, id) if fileops::owns(id) => {
                self.on_fileops_event(ui, e);
                true
            }
            (_, id) if local::owns(id) => {
                let view: Vec<ServerState> = self.servers.clone();
                match local::on_event(ui, &view, e) {
                    local::Action::Close(win) => self.close_window(ui, win),
                    // Double-clicking a row in All Servers is the same command
                    // the sidebar's picker is: make it the active one and raise
                    // its window.
                    local::Action::Pick(id) => {
                        self.active = Some(id);
                        self.raise_server(ui, id);
                        self.refresh_sidebar(ui);
                    }
                    local::Action::None => {}
                }
                true
            }
            (_, id) if accounts::owns(id) => {
                self.on_accounts_event(ui, e);
                true
            }
            (_, id) if monitors::owns(id) => {
                self.on_monitor_event(ui, e);
                true
            }
            (_, id) if roomedit::owns(id) => {
                self.on_roomedit_event(ui, e);
                true
            }
            (_, id) if admin::owns(id) => {
                self.on_admin_event(ui, e);
                true
            }
            (_, id) if folderacl::owns(id) => {
                self.on_folderacl_event(ui, e);
                true
            }
            (_, id) if appearance::owns(id) => {
                self.on_appearance_event(ui, e);
                true
            }
            (_, id) if voicewin::owns(id) => {
                self.on_voice_event(ui, e);
                true
            }
            (_, id) if upnpwin::owns(id) => {
                self.on_upnp_event(ui, e);
                true
            }
            (_, id) if trackerwin::owns(id) => {
                self.on_tracker_event(ui, e);
                true
            }
            (_, id) if info::owns(id) => {
                if info::on_event(ui, e) == info::Action::Close {
                    let mut ev = Vec::new();
                    ui.windows_mut().close_window(ids::INFO_WIN, &mut ev);
                    self.scratch.append(&mut ev);
                }
                true
            }
            (_, id) if pm::owns(id) => {
                let act = pm::on_inbox_event(ui, &self.servers, e);
                self.on_pm_action(ui, act);
                true
            }
            (_, id) if identity::owns(id) => {
                let act = identity::on_event(ui, e);
                self.on_identity_action(ui, act);
                true
            }
            // The three chat boxes, beside the other global windows and guarded
            // the same way. All three are one block because all three answer
            // one function — see `rooms::on_dialog_event`.
            (_, id) if rooms::owns_dialog(id) => {
                let act = rooms::on_dialog_event(ui, e);
                self.on_dialog_action(ui, act);
                true
            }
            (_, id) if ids::server_of(id).is_some() => self.on_server_block(ui, e),
            (EventKind::Clicked, ids::SB_SERVER) => {
                self.open_server_menu(ui);
                true
            }
            (EventKind::Clicked, id) => match ids::sb_item_of(id) {
                Some(i) => {
                    self.on_sidebar(ui, i);
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    /// An event inside one connection's block of ids.
    ///
    /// `ids::block_of` says which of that connection's four windows it belongs
    /// to (§3.4). A stray id inside the block and inside none of them routes
    /// nowhere at all, deliberately: a fall-through to the chat window is how
    /// an id nobody owns comes to press Send.
    fn on_server_block(&mut self, ui: &mut Ui, e: &Event) -> bool {
        let Some((s, what)) = ids::block_of(e.id) else {
            return false;
        };
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return false;
        };
        match what {
            ids::Block::Server => self.on_server_event(ui, e, s, i),
            ids::Block::Files => {
                let act = files::on_event(ui, &self.servers[i], e);
                self.on_files_action(ui, s, act);
                true
            }
            ids::Block::Upload => {
                let act = files::on_upload_event(ui, &self.servers[i], e);
                self.on_upload_action(ui, s, act);
                true
            }
            ids::Block::Pm(slot) => {
                let act = pm::on_event(ui, &self.servers[i], slot, e);
                self.on_pm_action(ui, act);
                true
            }
            ids::Block::Rooms => {
                let act = rooms::on_event(ui, &self.servers[i], e);
                self.on_rooms_action(ui, s, act);
                true
            }
            // A room window whose slot the state has forgotten routes NOWHERE,
            // deliberately: a fall-through would let a stray id send text into
            // whichever room happened to be first. The slot map only grows, so
            // this can only be an id from a run that has been torn down.
            ids::Block::Room(slot) => match self.servers[i].room_at(slot) {
                Some(cid) => {
                    let act = chatwin::on_event(ui, &self.servers[i], slot, cid, e);
                    self.on_room_action(ui, s, slot, act);
                    true
                }
                None => false,
            },
        }
    }

    /// An event inside a server's chat window.
    fn on_server_event(&mut self, ui: &mut Ui, e: &Event, s: ServerId, i: usize) -> bool {
        let act = serverwin::handle(ui, &self.servers[i], e);
        match act {
            Some(serverwin::Action::Send(body)) => {
                self.send_chat(ui, s, PUBLIC_CHAT, &body);
                true
            }
            Some(serverwin::Action::ChatContext { at, row, line }) => {
                // The menu is built from the line BEFORE the context takes it:
                // `Open <url>` items are a function of what is under the
                // pointer, and the shell finds those URLs again in the context
                // when one is picked. Both ends read the same string.
                let items = menu::chat_context_menu(row, line.as_deref());
                self.context = Some(Context::Chat {
                    server: s,
                    chat: PUBLIC_CHAT,
                    line,
                });
                ui.windows_mut()
                    .open_menu(ids::server_win(s), at, items);
                true
            }
            Some(serverwin::Action::Rooms) => {
                self.open_rooms(ui, s);
                true
            }
            Some(serverwin::Action::Topic) => {
                self.open_topic(ui, s, PUBLIC_CHAT);
                true
            }
            Some(serverwin::Action::Invite) => {
                self.open_invite(ui, s, rooms::InviteWhat::Room(PUBLIC_CHAT));
                true
            }
            Some(serverwin::Action::Message(uid)) => {
                // The same two refusals `Send Message…` makes, because it is
                // the same door: a server will deliver a 300 addressed to your
                // own id and the reply then arrives from you.
                if self.me(s) == Some(uid) {
                    serverwin::set_status(ui, s, "that row is you — double-click somebody else");
                } else {
                    self.open_pm(ui, s, uid);
                }
                true
            }
            Some(serverwin::Action::UserContext { at, row, .. }) => {
                // WHO, not which row: rows move as people come and go, and
                // `Send Message…` is picked a moment after the menu opened.
                // The user list is sorted for display, so `row` is an index
                // into what is drawn — which is what `serverwin` hands back,
                // and why the id is resolved here and now rather than later.
                let user = row.and_then(|r| self.servers[i].users.get(r)).map(|u| u.user_id);
                self.context = Some(Context::User { server: s, user });
                ui.windows_mut()
                    .open_menu(ids::server_win(s), at, menu::user_context_menu(row));
                true
            }
            None => true,
        }
    }

    /// Hand a typed line to the worker.
    ///
    /// **No local echo.** The line appears when the server's 208 comes back; a
    /// client that echoes locally and also receives the echo shows every line
    /// twice, and this one is on a server that echoes.
    fn send_chat(&mut self, ui: &mut Ui, s: ServerId, chat_id: u32, body: &str) {
        let ok = self.link(s).is_some_and(|l| {
            l.send(NetCmd::Chat {
                chat_id,
                text: body.to_string(),
            })
        });
        if !ok {
            // Where the refusal is read depends on which window it was typed
            // in, which is `kdx_gui.py::ERROR_WINDOWS`'s whole point: a message
            // in the window you are not looking at is a message you do not see.
            self.say_in_room(ui, s, chat_id, "not connected");
        }
    }

    /// Put one line on whichever window shows `chat_id` — the server window for
    /// the public room, that room's own window otherwise.
    fn say_in_room(&mut self, ui: &mut Ui, s: ServerId, chat_id: u32, text: &str) {
        if chat_id == PUBLIC_CHAT {
            serverwin::set_status(ui, s, text);
            return;
        }
        if let Some(slot) = self.server(s).and_then(|st| st.room_slot(chat_id)) {
            chatwin::set_status(ui, s, slot, text);
        } else {
            self.status(ui, text);
        }
    }

    // -------------------------------------------------------------------------
    // The sidebar
    // -------------------------------------------------------------------------

    /// The button bar. `impl/kdx_gui.py::Sidebar`, ported.
    ///
    /// Not closable, not maximizable, not resizable: *"Exit is one of the
    /// buttons, and there is nothing for a fixed-size bar to expand into."*
    fn build_sidebar(&mut self, ui: &mut Ui) {
        let th = ui.theme().clone();
        let mut win = Window::new(
            ids::SIDEBAR_WIN,
            Rect::new(SIDEBAR_ORIGIN.x, SIDEBAR_ORIGIN.y, 164, 308),
            "Kadex",
        )
            .closable(false)
            .maximizable(false)
            .resizable(false);

        let mut panel =
            Panel::new(ids::SIDEBAR_WIN + 0x900, Rect::new(0, 0, 164, 308)).border(true);
        {
            let p = panel.base_mut();
            p.add(Box::new(
                Panel::new(ids::SIDEBAR_WIN + 0x901, LOGO_PANEL).color(th.chrome),
            ));
            // **Drawn, not typed.** This was `Label("K D X")` at 26 px in the
            // accent colour, which is a font's idea of a mark: the spaces are
            // there to widen it, the weight is whatever DejaVu Sans Bold
            // happens to be, and it does not belong to this client in any
            // sense. `wordmark::image` is the mark `examples/appicon` already
            // drew for the application icon — chamfered, embossed, built from
            // the theme's own colours — and its `sidebar_comparison` had
            // already photographed it in this exact well. The picture was made
            // and the change was not; this is the change.
            //
            // An `IconView` and not a custom widget, because the well already
            // has one: a server's §6.1a banner replaces this the moment one
            // arrives, and two pictures swap without `set_banner` needing to
            // know that one of them is a font and the other is not.
            p.add(Box::new(
                IconView::new(
                    ids::SB_LOGO,
                    Point::new(LOGO_PANEL.x, LOGO_PANEL.y),
                    std::rc::Rc::new(wordmark::image(&th, LOGO_PANEL.w, LOGO_PANEL.h)),
                    1,
                )
                .border(false),
            ));
            // The active server's banner (§6.1a), which replaces the wordmark
            // once one has arrived — `kdx_gui.py::Sidebar.banner`, built hidden
            // for the same reason: *"A server's banner (152x40, §6.1a) replaces
            // the wordmark once connected, which is where the original client
            // shows it too."*
            //
            // Built with an empty picture and no border. `Icon::set_icon`
            // resizes the widget to whatever arrives, and
            // `Client::refresh_sidebar` centres it in the panel above; nothing
            // else moves it. `border(false)` because the panel it sits in is
            // already a bevelled well, and the Python's is `border=False` too.
            let mut banner = IconView::new(
                ids::SB_BANNER,
                Point::new(LOGO_PANEL.x, LOGO_PANEL.y),
                std::rc::Rc::new(IndexedImage::default()),
                1,
            )
            .border(false);
            banner.base_mut().visible = false;
            p.add(Box::new(banner));
            p.add(Box::new(
                Button::new(ids::SB_SERVER, Point::new(3, 55), 158, "no server ▾", &th).height(19),
            ));
            for (i, name) in ids::SIDEBAR_ITEMS.iter().enumerate() {
                p.add(Box::new(
                    Button::new(
                        ids::sb_item(i),
                        Point::new(3, 78 + i as i32 * 21),
                        158,
                        *name,
                        &th,
                    )
                    .height(19)
                    // The glyph this command already has on a menu — see
                    // `ids::SIDEBAR_ICONS`, which is the table and the reason.
                    .icon(ids::SIDEBAR_ICONS[i]),
                ));
            }
            // Over the Messages button, and it passes clicks through to it:
            // `Light::hit` returns `None`, which exists because a widget six
            // pixels over the Answer button once ate the click meant for it.
            // It never alerts in this slice; §9 names 301 as what turns it on.
            p.add(Box::new(Light::new(ids::SB_LAMP, Point::new(140, 143), 15)));
            // Built WITH a colour on purpose — see `connect.rs`. A `Label` with
            // `color: None` says "whatever the theme calls text", and
            // `remap_colors` has nothing to move, so it could never be turned
            // red for an error or re-coloured by an appearance change.
            p.add(Box::new(
                Label::new(ids::SB_STATUS, Point::new(10, 294), "not connected")
                    .color(th.text_dim)
                    .font(th.font_small)
                    .max_w(148),
            ));
        }
        win.content_mut().base_mut().add(Box::new(panel));
        ui.windows_mut().add_window(win);
    }

    /// One of the ten buttons.
    fn on_sidebar(&mut self, ui: &mut Ui, i: usize) {
        let name = ids::SIDEBAR_ITEMS[i];
        match name {
            "Commands" => self.open_commands_menu(ui),
            "Connect..." => self.open_connect(ui),
            "Address Book" => self.open_book(ui),
            "Exit" => self.quit = true,
            // Both raise the active server's window: this client puts the user
            // list and the chat in one window per server, because the pair that
            // has to agree — who is here, and who said that — belongs side by
            // side, and there is then nothing to swap between servers.
            "Chat" | "User List" => match self.active {
                Some(s) => self.raise_server(ui, s),
                None => self.status(ui, "not connected"),
            },
            // The four that used to say "a later slice". They are the same
            // commands as the Commands menu's, so they go through the same
            // functions and cannot drift apart from it.
            "Messages" => self.open_messages(ui),
            "File Transfers" => self.open_transfers(ui),
            "File Browser" => self.open_files(ui),
            "News" => self.open_news(ui),
            // Nothing reaches this any more — every name in `SIDEBAR_ITEMS` is
            // matched above. It stays because the bar is a table and a table
            // grows: a button added without a handler should say what it is
            // rather than do nothing at all.
            other => {
                let seam = menu::DEFERRED
                    .iter()
                    .find(|d| d.name == other)
                    .map(|d| d.name)
                    .unwrap_or(other);
                self.status(ui, &format!("{seam}: a later slice"));
            }
        }
    }

    /// The sidebar's one line of status. Also the client's, since it is the one
    /// thing on screen that belongs to no server.
    fn status(&mut self, ui: &mut Ui, text: &str) {
        let Some(w) = ui.windows_mut().window_mut(ids::SIDEBAR_WIN) else {
            return;
        };
        if let Some(l) = widget_mut::<Label>(w.content_mut(), ids::SB_STATUS) {
            l.set_text(text.to_string());
        }
    }

    /// The server picker's text — `kdx_gui.py::refresh_server_button` — and the
    /// banner over it.
    fn refresh_sidebar(&mut self, ui: &mut Ui) {
        let text = {
            let view = self.rows_view();
            menu::server_button_text(&self.facts(ui, &view))
        };
        // Whichever server the sidebar ACTS on, which is the same rule its
        // status line follows: the buttons underneath belong to that
        // connection, so the picture over them has to be that connection's too.
        // A 106 from a server in the background changes `ServerState::banner`
        // and nothing on screen, which is this file's whole contract.
        let banner = self
            .active_server()
            .and_then(|st| st.banner.as_ref())
            .map(|b| b.image.clone());
        let Some(w) = ui.windows_mut().window_mut(ids::SIDEBAR_WIN) else {
            return;
        };
        if let Some(b) = widget_mut::<Button>(w.content_mut(), ids::SB_SERVER) {
            b.set_text(text);
        }
        set_banner(w, banner);
    }

    // -------------------------------------------------------------------------
    // Menus
    // -------------------------------------------------------------------------

    /// What the menus read, gathered at the moment of opening.
    ///
    /// [`menu::ServerRow`] holds `&str`, deliberately — a menu is built from
    /// the state of one instant, shown, and thrown away, and copying every
    /// label to build one would be work for nothing. So the borrow is taken
    /// straight out of `self.servers` and the caller keeps the `Vec` alive for
    /// as long as it holds the [`menu::Facts`].
    ///
    /// The first version of this allocated the rows and `Box::leak`ed them to
    /// get the lifetime, which leaked a few hundred bytes **on every inbound
    /// batch** — `refresh_sidebar` runs from `drain_net`. A borrow that is
    /// awkward is not a reason to leak; it is a reason to name the local.
    fn rows_view(&self) -> Vec<menu::ServerRow<'_>> {
        self.servers
            .iter()
            .map(|s| menu::ServerRow {
                label: &s.label,
                name: &s.name,
                users: s.users.len(),
                up: matches!(s.link, LinkState::Up),
            })
            .collect()
    }

    fn facts<'a>(&'a self, ui: &Ui, servers: &'a [menu::ServerRow<'a>]) -> menu::Facts<'a> {
        menu::Facts {
            servers,
            active: self
                .active
                .and_then(|a| self.servers.iter().position(|s| s.id == a)),
            scale: ui.user_scale(),
            has_greeting: self
                .active_server()
                .map(|s| !s.greeting.is_empty())
                .unwrap_or(false),
            avail_h: ui.windows().screen().1,
            row_h: ui.theme().row_h,
        }
    }

    fn open_commands_menu(&mut self, ui: &mut Ui) {
        let view = self.rows_view();
        let items = menu::commands_menu(&self.facts(ui, &view));
        menu::open_under(ui, ids::SIDEBAR_WIN, ids::sb_item(0), items);
    }

    fn open_server_menu(&mut self, ui: &mut Ui) {
        let view = self.rows_view();
        let items = menu::server_menu(&self.facts(ui, &view));
        menu::open_under(ui, ids::SIDEBAR_WIN, ids::SB_SERVER, items);
    }

    /// A picked menu item. One `match` on [`menu::Command`] and nothing else:
    /// an action number never appears here and a menu label never appears in a
    /// dispatch.
    fn on_menu(&mut self, ui: &mut Ui, action: u32) {
        use menu::Command;
        let Some(cmd) = menu::decode(action) else {
            // Only reachable from a menu built somewhere it should not have
            // been, which is a bug to see rather than to swallow.
            self.status(ui, &format!("unknown menu action {action:#x}"));
            return;
        };
        match cmd {
            Command::Connect => self.open_connect(ui),
            Command::AddressBook => self.open_book(ui),
            Command::Disconnect => self.disconnect_active(ui),
            Command::Quit => self.quit = true,
            Command::ShowGreeting => self.show_greeting(ui),
            Command::CopyLine => self.copy_line(ui),
            Command::ClearChat => self.clear_chat(ui),
            Command::Scale(f) => self.set_scale(ui, f),
            Command::PickServer(n) => match self.servers.get(n).map(|s| s.id) {
                Some(s) => {
                    self.active = Some(s);
                    self.raise_server(ui, s);
                    self.refresh_sidebar(ui);
                }
                None => self.status(ui, "that server has gone"),
            },
            // Unreachable by clicking — `Menu` does not emit a pick for a
            // disabled item — and decoded anyway so nothing in a menu is a
            // number with no meaning.
            Command::Messages => self.open_messages(ui),
            Command::FileBrowser => self.open_files(ui),
            Command::Transfers => self.open_transfers(ui),
            Command::News => self.open_news(ui),
            Command::Identity => self.open_identity(ui),
            Command::SendMessage => self.send_message_from_context(ui),

            // --- slice 8: the commands that live on the object --------------
            //
            // Every one of these reads its subject out of `self.context` and
            // none of them out of the event: `EventKind::MenuPicked` carries
            // the popup's id and nothing else. See `Context`.
            Command::FileOpen => self.file_open_from_context(ui),
            Command::FileDownload => self.file_download_from_context(ui),
            Command::FileRefresh => self.file_browse_from_context(ui, false),
            Command::FileUp => self.file_browse_from_context(ui, true),
            Command::FileUpload => self.file_upload_from_context(ui),

            // --- slice 10: the browser's writes (§7.3) ----------------------
            //
            // Each opens a form and none of them sends anything: what goes on
            // the wire is `fileops::Action`, raised when the form's OK is
            // pressed. A command that wrote straight from a menu pick would be
            // a Delete with no confirmation.
            Command::FileNewFolder => self.file_form_from_context(ui, FileForm::NewFolder),
            Command::FileRename => self.file_form_from_context(ui, FileForm::Rename),
            Command::FileMove => self.file_form_from_context(ui, FileForm::Move),
            Command::FileAlias => self.file_form_from_context(ui, FileForm::Alias),
            Command::FileDelete => self.file_form_from_context(ui, FileForm::Delete),
            Command::FileLaunch => self.file_form_from_context(ui, FileForm::Launch),
            Command::FileSearch => self.file_search_from_context(ui),
            Command::GetInfo => self.get_info_from_context(ui),
            Command::FolderAccess => self.open_folder_access(ui),
            Command::KickBan => self.open_kick_from_context(ui),
            Command::Broadcast => self.open_admin_form(ui, AdminForm::Broadcast),
            Command::EmptyTrash => self.open_admin_form(ui, AdminForm::EmptyTrash),
            Command::NewsDelete => self.news_delete_from_context(ui),
            Command::RoomDelete => self.room_delete_from_context(ui),
            Command::PrivateChat => self.private_chat_from_context(ui),
            Command::RoomSettings => self.room_settings_from_context(ui),
            Command::ConnMonitor => self.open_monitor(ui, monitors::Which::Connections),
            Command::ProcMonitor => self.open_monitor(ui, monitors::Which::Processes),
            Command::Accounts => self.open_accounts(ui),
            Command::ChangePassword => self.open_admin_form(ui, AdminForm::Password),
            Command::Appearance => self.open_appearance(ui),
            Command::Voice => self.open_voice(ui),
            Command::CopyAll => self.copy_all(ui),
            Command::CopyDescription => self.copy_description(ui),
            Command::CopyName => self.copy_name(ui),
            Command::RefreshUsers => self.refresh_users(ui),
            Command::OpenUrl(n) => self.open_url(ui, n),
            Command::ServerSettings => {
                self.open_admin_form(ui, AdminForm::Settings);
                if let Some(server) = self.active {
                    self.send_raw(server, kdx_net::settings::op::GET, Vec::new());
                }
            }
            Command::History => {
                let mut ev = Vec::new();
                local::open_history(ui, &mut ev);
                self.scratch.append(&mut ev);
            }
            Command::AllServers => {
                let mut ev = Vec::new();
                let view: Vec<ServerState> = self.servers.clone();
                local::open_all_servers(ui, &view, &mut ev);
                self.scratch.append(&mut ev);
            }
            Command::TransferResume => self.transfer_from_context(ui, true),
            Command::TransferCancel => self.transfer_from_context(ui, false),
            Command::TransferPause => self.transfer_pause_from_context(ui),
            Command::TransferClear => self.on_xfer_action(ui, xferwin::Action::Clear),
            Command::BookConnect => self.book_connect_from_context(ui),
            Command::BookEdit => self.book_edit_from_context(ui, true),
            Command::BookAdd => self.book_edit_from_context(ui, false),
            Command::BookRemove => self.book_remove_from_context(ui),
            Command::NewsRefresh => self.on_news_action(ui, news::Action::RefreshAll),
            Command::NewsPost => self.news_post_from_context(ui),
            Command::NewsReply => self.news_reply_from_context(ui),
            Command::NewsgroupNew => self.newsgroup_edit_from_context(ui, false),
            Command::NewsgroupEdit => self.newsgroup_edit_from_context(ui, true),
            Command::NewsgroupDelete => self.newsgroup_delete_from_context(ui),

            // --- slice 9: the chat rooms ------------------------------------
            //
            // Each of these reads its ROOM out of `self.context` for the reason
            // slice 8's block gives: a 215 rewrites the room list under an open
            // menu exactly as a 401 rewrites a file listing.
            Command::Rooms => match self.active {
                Some(s) => self.open_rooms(ui, s),
                None => self.status(ui, "not connected"),
            },
            Command::ChatJoin => self.chat_join_from_context(ui),
            Command::ChatLeave => self.chat_leave_from_context(ui),
            Command::ChatTopic => self.chat_topic_from_context(ui),
            Command::ChatInvite => self.chat_invite_from_context(ui),
            Command::ChatNew => match self.context_server() {
                Some(s) => self.open_new_room(ui, s),
                None => self.status(ui, "not connected"),
            },
            Command::ChatRefresh => match self.context_server() {
                Some(s) => self.ask_chat_list(ui, s),
                None => self.status(ui, "not connected"),
            },

            Command::Later(d) => self.status(ui, &format!("{}: a later slice", d.name)),
            Command::Notice => {}
        }
    }

    // -------------------------------------------------------------------------
    // The commands themselves
    // -------------------------------------------------------------------------

    fn identity(&self) -> connect::Identity {
        connect::Identity {
            name: self.settings.name.clone(),
            foreground: connect::rgb(self.settings.foreground),
            background: connect::rgb(self.settings.background),
            // Not from `self.settings`: an icon is not a `key = value` line and
            // does not live in that file (`store::icon_path`). `identity`
            // module is the client's one live copy, seeded from disk by
            // `identity::restore` in `Client::new`.
            icon: identity::picked(),
        }
    }

    fn open_connect(&mut self, ui: &mut Ui) {
        let ident = self.identity();
        let mut ev = Vec::new();
        connect::open(ui, &ident, None, &mut ev);
        self.scratch.append(&mut ev);
    }

    fn open_book(&mut self, ui: &mut Ui) {
        let mut ev = Vec::new();
        book::open(ui, &mut ev);
        self.scratch.append(&mut ev);
    }

    fn on_connect_action(&mut self, ui: &mut Ui, act: connect::Action) {
        match act {
            connect::Action::None => {}
            connect::Action::Cancel => {
                let mut ev = Vec::new();
                connect::close(ui, &mut ev);
                self.scratch.append(&mut ev);
            }
            connect::Action::Connect(dial) => self.dial(ui, *dial),
            connect::Action::Tracker { host, port, protocol } => self.open_tracker(ui, &host, port, protocol),
        }
    }

    fn on_book_action(&mut self, ui: &mut Ui, act: book::Action) {
        match act {
            book::Action::None => {}
            book::Action::Close => {
                let mut ev = Vec::new();
                ui.windows_mut().close_window(book::WIN, &mut ev);
                self.scratch.append(&mut ev);
            }
            book::Action::Context { at, entry } => {
                let selected = entry.is_some();
                self.context = Some(Context::Book { entry });
                ui.windows_mut()
                    .open_menu(book::WIN, at, menu::book_context_menu(selected));
            }
            book::Action::Connect(pre) => {
                let ident = self.identity();
                let mut ev = Vec::new();
                connect::open(ui, &ident, Some(&pre), &mut ev);
                self.scratch.append(&mut ev);
            }
        }
    }

    /// Start a session. Returns at once — nothing here dials.
    fn dial(&mut self, ui: &mut Ui, d: session::Dial) {
        if self.next_id > ids::MAX_SERVERS {
            // Checked, not assumed: `ids::server_win` panics past this and an
            // id that folded into another server's block would be a window
            // quietly receiving somebody else's chat.
            connect::failed(ui, "too many connections in one run; restart the client");
            return;
        }
        let id = self.next_id;
        self.next_id += 1;

        let mut st = ServerState::new(id, &d.host, d.port);
        st.protocol = d.protocol;
        self.servers.push(st);
        let handle = session::dial(
            id,
            d,
            self.tx.clone(),
            self.waker.clone(),
            self.trace.clone(),
        );
        self.links.push(handle);
        self.active = Some(id);
        self.refresh_sidebar(ui);
    }

    fn disconnect_active(&mut self, ui: &mut Ui) {
        let Some(s) = self.active else {
            self.status(ui, "not connected");
            return;
        };
        match self.link(s) {
            // `Close` makes the worker shut the socket down and end; the
            // `Closed` it sends back carries an empty `why`, which is what
            // makes "you asked for this" read differently from a drop.
            Some(l) => l.close(),
            None => self.status(ui, "not connected"),
        }
    }

    /// Put 107 in the transcript, which is where a person can read it and
    /// scroll it. The Python opens a window for it; that window is a later
    /// slice and the greeting is not lost in the meantime.
    fn show_greeting(&mut self, ui: &mut Ui) {
        let Some(s) = self.active else {
            self.status(ui, "not connected");
            return;
        };
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        if self.servers[i].greeting.is_empty() {
            self.status(ui, "this server has no greeting");
            return;
        }
        let body = self.servers[i].greeting.clone();
        // Not markup: a greeting is whatever the operator typed, and running
        // `* * *` through the markdown would turn a divider into a bullet.
        self.say(ui, s, PUBLIC_CHAT, &body, false);
        self.refresh(ui, s, Change::all());
    }

    /// Take the row a context menu was opened on somewhere it can be used.
    ///
    /// **An invention, and it is not a clipboard.** The toolkit has none —
    /// winit and softbuffer give none, and taking one is a dependency this
    /// tree has refused — so the line is put in the chat entry, which is the
    /// one place text can be edited and re-sent. Nothing is sent by this: the
    /// entry is filled and left alone. A real system clipboard is the seam
    /// (`kdx-ui` would grow it, not this file).
    fn copy_line(&mut self, ui: &mut Ui) {
        let Some(Context::Chat {
            server: s,
            chat,
            line,
        }) = self.context.clone()
        else {
            return;
        };
        let Some(line) = line else {
            self.say_in_room(ui, s, chat, "nothing under the pointer to copy");
            return;
        };
        // WHICH window's box: the public room's is the server window's entry,
        // a named room's is its own. Writing into the server window's entry for
        // a line copied out of a room window is how a client comes to send a
        // line into the wrong conversation.
        let (win, entry) = match self.room_entry(s, chat) {
            Some(pair) => pair,
            None => return,
        };
        let Some(w) = ui.windows_mut().window_mut(win) else {
            return;
        };
        if let Some(t) = widget_mut::<kdx_ui::list::TextArea>(w.content_mut(), entry) {
            t.set_text(&line);
        }
        self.say_in_room(ui, s, chat, "the line is in the box, to edit or to send");
    }

    // -------------------------------------------------------------------------
    // The four commands that talk to the desktop, and the one that talks to
    // nobody
    // -------------------------------------------------------------------------
    //
    // None of these sends a byte. Three put text on the clipboard through
    // `crate::desktop`, whose head argues at length for why that is a process
    // spawn rather than a dependency; one hands a URL to a browser the same
    // way; and `Refresh User List` writes nothing anywhere, because there is
    // nothing to write.
    //
    // **Every one of them reports where the text went**, and by name — "copied
    // 412 characters" is what `kdx_gui.py::copy_text` says, and a copy that
    // says nothing is indistinguishable from a copy that failed.

    /// Put `text` on the clipboard and say so on the right status line.
    ///
    /// It returns the line rather than writing it, because the three callers
    /// speak in three different places: a transcript's own status line, the
    /// sidebar, the file browser's. A copy reported in the wrong window is a
    /// copy a person will think did not happen, and this function does not know
    /// which window it is in.
    fn copy_to_clipboard(what: &str, text: &str) -> String {
        if text.is_empty() {
            return format!("there is no {what} to copy");
        }
        match desktop::copy(text) {
            // The character count and not the byte count: it is what a person
            // sees, and `kdx_gui.py` counts the same way because Python does.
            Ok(who) => format!(
                "copied {} characters with {who}",
                text.chars().count()
            ),
            Err(why) => format!("copy failed: {why}"),
        }
    }

    /// `Copy All` — the whole transcript of the room the menu was opened over.
    ///
    /// The rows as they are on screen, joined by newlines: they have already
    /// been wrapped to the window's width, so what is copied is what is shown
    /// including the folds. The alternative — keeping an unwrapped copy of every
    /// line to copy instead — is a second transcript to hold and to keep in
    /// step, for a difference nobody asked for.
    fn copy_all(&mut self, ui: &mut Ui) {
        let Some(Context::Chat { server, chat, .. }) = self.context.clone() else {
            return;
        };
        let text = self
            .server(server)
            .and_then(|st| st.chats.get(&chat))
            .map(|room| {
                room.rows
                    .iter()
                    .map(|(line, _)| line.as_str())
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let said = Client::copy_to_clipboard("transcript", &text);
        self.say_in_room(ui, server, chat, &said);
    }

    /// `Copy Description` — what the person the menu was opened over says about
    /// themselves. String 2 of their §6.1 record.
    fn copy_description(&mut self, ui: &mut Ui) {
        let Some(Context::User { server, user }) = self.context.clone() else {
            return;
        };
        let Some(id) = user else {
            self.status(ui, "no one under the pointer");
            return;
        };
        // By user id and never by row: the list is rebuilt by every 202 that
        // arrives, and the menu is open across those.
        let found = self
            .server(server)
            .and_then(|st| st.users.iter().find(|u| u.user_id == id).cloned());
        let Some(u) = found else {
            self.status(ui, "they have left");
            return;
        };
        let said = Client::copy_to_clipboard("description", &u.status);
        // Named, because a description is short and a person who copied the
        // wrong one has no other way to find out.
        let said = match said.starts_with("copied") {
            true => format!("{said} — {}'s description", text::clip(&u.name, text::CLIP_CELL)),
            false => said,
        };
        self.status(ui, &said);
    }

    /// `Copy Name` — the §7.3 name of the file or folder the menu was opened
    /// over, exactly as the 401 gave it.
    fn copy_name(&mut self, ui: &mut Ui) {
        let Some(Context::File { server, item, .. }) = self.context.clone() else {
            return;
        };
        let Some(hit) = item else {
            self.status(ui, "no item under the pointer");
            return;
        };
        let said = Client::copy_to_clipboard("name", &hit.name);
        // **Into STATE, not into the widget**, and for the reason the refusal
        // line beside it carries: the browser's status label is rewritten from
        // `ServerState` on every redraw, so a line poked straight into it lives
        // until the next frame and then turns back into the row's own
        // description. That is what the first wiring of this did, and the test
        // caught it by reading the label rather than by trusting the call.
        if let Some(st) = self.servers.iter_mut().find(|x| x.id == server) {
            st.fileop_note = Some(said.clone());
        }
        self.refresh_files(ui, server);
        files::set_status(ui, server, &said);
    }

    /// `Open URL` — the n-th URL in the line the menu was opened over.
    ///
    /// Found again rather than carried: a menu action is a `u32` and cannot
    /// hold a string, so `menu::chat_context_menu` numbered the URLs it found
    /// in the line and this reads the same line out of the same context. Both
    /// ends call `desktop::urls`, so they cannot disagree about what a URL is.
    fn open_url(&mut self, ui: &mut Ui, n: usize) {
        let Some(Context::Chat { server, chat, line }) = self.context.clone() else {
            return;
        };
        let Some(url) = line.as_deref().map(desktop::urls).and_then(|u| u.into_iter().nth(n)) else {
            // Reachable: the menu is open while a 208 can arrive, and a person
            // can pick an item after the line under it has scrolled away.
            self.say_in_room(ui, server, chat, "that line has no such URL any more");
            return;
        };
        // The URL as HANDED OVER, not the one the menu labelled: the label is
        // elided at 40 characters and `www.example.org` is opened as
        // `http://www.example.org`, so the only string worth putting on a status
        // line is the one `desktop` reports back.
        let said = match desktop::open_url(&url) {
            Ok((who, opened)) => format!("opened {opened} with {who}"),
            Err(why) => format!("could not open it: {why}"),
        };
        self.say_in_room(ui, server, chat, &text::clip(&said, text::CLIP_PROSE));
    }

    /// `Refresh User List` — **nothing goes on the wire.**
    ///
    /// §7.9's table makes 108 a Ping answered by a 109 Pong, and
    /// `kdx_gui.py::refresh_users` sends nothing either: it re-renders the rows
    /// it already holds. There is no "send me the user list again" request in
    /// this protocol; a 202 arrives when the list changes.
    ///
    /// So this writes the widgets from state, which in a client whose widgets
    /// are ONLY ever written from state is a redraw and nothing more. It is
    /// kept because the vendor's menu has it and an absent command cannot be
    /// told from a refused one — and it says how many people it drew, so that
    /// pressing it is not indistinguishable from pressing nothing.
    fn refresh_users(&mut self, ui: &mut Ui) {
        let Some(Context::User { server, .. }) = self.context.clone() else {
            return;
        };
        let n = self.server(server).map(|st| st.users.len()).unwrap_or(0);
        self.refresh(ui, server, Change {
            users: true,
            ..Default::default()
        });
        serverwin::set_status(
            ui,
            server,
            &format!("{n} {} on the list", if n == 1 { "person" } else { "people" }),
        );
    }

    /// `(window, entry box)` for whichever window shows one room.
    fn room_entry(&self, s: ServerId, chat: u32) -> Option<(WidgetId, WidgetId)> {
        if chat == PUBLIC_CHAT {
            return Some((ids::server_win(s), ids::chat_entry(s)));
        }
        let slot = self.server(s)?.room_slot(chat)?;
        Some((ids::room_win(s, slot), ids::room_win(s, slot) + 0x03))
    }

    /// Empty the transcript on screen. Does **not** touch the history log —
    /// the vendor's `Clear Text` is for taking something off the screen without
    /// leaving the room, and a command that silently deleted a week of history
    /// would be a different command with the same name.
    fn clear_chat(&mut self, ui: &mut Ui) {
        // The active server, and that is correct rather than merely convenient:
        // `WindowSet::on_context` raises the window under the pointer before it
        // opens its menu, so the window whose menu you are looking at is the
        // active one.
        let Some(s) = self.context.as_ref().and_then(Context::server).or(self.active) else {
            return;
        };
        // WHICH room: the one the window in front is showing. `Clear Text` used
        // to empty the public transcript whatever window it was picked in,
        // which was invisible while there was only one chat window per server.
        //
        // `focused_chat` and not `Context`, and the difference is the window
        // menu: `Clear Text` is on it, and a window menu leaves no context — so
        // reading the context would empty whichever transcript was
        // second-clicked last, which could be another room's or another
        // server's.
        let chat = self
            .focused_chat(ui)
            .filter(|(srv, _)| *srv == s)
            .map(|(_, c)| c)
            .or(match self.context.as_ref() {
                Some(Context::Chat { chat, .. }) => Some(*chat),
                _ => None,
            })
            .unwrap_or(PUBLIC_CHAT);
        if let Some(i) = self.servers.iter().position(|x| x.id == s) {
            if let Some(room) = self.servers[i].chats.get_mut(&chat) {
                room.rows.clear();
            }
            self.replayed.insert((s, chat));
            self.refresh(ui, s, Change::all());
            self.refresh_room_windows(ui, s);
        }
    }

    /// Draw everything this much bigger, and remember it.
    ///
    /// Three things move together and all three are needed: every window's
    /// physical size (the OS grows the box; the logical layout does not move),
    /// the measurer (a width measured at one scale is wrong at another — point
    /// sizes round), and the file, so it is the same size next time.
    ///
    /// The measurer takes `user_scale`, NOT `scale_of(window)`: wrapped rows
    /// live in `ServerState` and are shared by every window, so a measurement
    /// must not depend on which monitor a window happens to be on.
    fn set_scale(&mut self, ui: &mut Ui, f: f32) {
        let applied = ui.set_scale(f);
        self.measure.set_scale(ui.user_scale());
        self.settings.scale = applied;
        // Written on change, not at exit: a client that is killed must not lose
        // the size somebody just picked.
        if let Err(e) = self.settings.save() {
            self.status(ui, &format!("settings save failed: {e}"));
        } else {
            self.status(ui, &format!("text size {:.0}%", applied * 100.0));
        }
        self.refresh_sidebar(ui);
    }

    // -------------------------------------------------------------------------
    // Windows
    // -------------------------------------------------------------------------

    /// Open a server's window, or raise it if it is already there.
    fn open_server_window(&mut self, ui: &mut Ui, s: ServerId) {
        // Already a public tab? Raise the Chat window and bring the tab forward.
        if let Some(idx) = self
            .chat_tabs
            .iter()
            .position(|&(ts, tc, _)| ts == s && tc == PUBLIC_CHAT)
        {
            chattabs::ensure_window(ui);
            let mut ev = Vec::new();
            ui.windows_mut().raise_window(ids::CHAT_WIN, &mut ev);
            self.scratch.append(&mut ev);
            self.select_tab(ui, idx);
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        self.opened += 1;
        chattabs::ensure_window(ui);
        // A server's public chat is its FIRST tab. Build it, attach it, then
        // put it in front.
        let panel = serverwin::build_panel(ui, &self.servers[i]);
        chattabs::attach_panel(ui, panel);
        self.chat_tabs.push((s, PUBLIC_CHAT, 0));
        let idx = self.chat_tabs.len() - 1;
        self.replay(ui, s, PUBLIC_CHAT);
        self.refresh(ui, s, Change::all());
        self.select_tab(ui, idx);
    }

    fn raise_server(&mut self, ui: &mut Ui, s: ServerId) {
        self.open_server_window(ui, s);
    }

    /// Put the tail of a room's log into it, once per room per run.
    ///
    /// `kdx_gui.py::replay_chat`, ported with its reason: *"Marked as history
    /// and separated from live text: a line from last week that looks exactly
    /// like a line from now is worse than no history."* The rows are dimmed and
    /// a rule is drawn under them saying where the history stops.
    fn replay(&mut self, ui: &mut Ui, s: ServerId, cid: u32) {
        if !self.settings.history || !self.replayed.insert((s, cid)) {
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let key = store::history_key(&self.servers[i].host, self.servers[i].port);
        let room = self.servers[i].room_log_name(cid);
        let rows = store::Log::new(&store::history_dir(), &key, &room).tail(HISTORY_REPLAY);
        if rows.is_empty() {
            return;
        }
        let dim = ui.theme().text_dim;
        let width = serverwin::log_width(ui, s);
        let th = ui.theme().clone();
        let last = rows[rows.len() - 1].when.clone();

        let mut out: Vec<(String, RowStyle)> = Vec::new();
        for r in &rows {
            // `when[11:16]` — the clock time only. The date is on the rule at
            // the bottom, because repeating it on every row of a conversation
            // that happened in one evening is noise.
            let stamp: String = r.when.chars().skip(11).take(5).collect();
            let line = match r.kind {
                LogKind::Note => format!("*** {stamp} {}", r.text),
                _ => format!("[{stamp}] <{}> {}", r.who, r.text),
            };
            for (t, mut st) in text::chat_rows(&mut self.measure, &th, &line, "", false, width) {
                st.fg = Some(dim);
                out.push((t, st));
            }
        }
        let rule = format!("--- above is from before, {last} ---");
        for (t, mut st) in text::chat_rows(&mut self.measure, &th, &rule, "", false, width) {
            st.fg = Some(dim);
            out.push((t, st));
        }
        // Through the same path a chat line takes, so the 300-row cap applies
        // to a replay exactly as it does to a conversation.
        self.servers[i].push_rows(cid, out);
    }

    /// Put one of OUR OWN notices in a room: composed, logged and capped
    /// exactly as a chat line is, because there is one path into a transcript.
    fn say(&mut self, ui: &mut Ui, s: ServerId, cid: u32, body: &str, markup: bool) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let width = serverwin::log_width(ui, s);
        let th = ui.theme().clone();
        let rows = text::chat_rows(&mut self.measure, &th, body, "", markup, width);
        self.servers[i].push_rows(cid, rows);
    }

    // -------------------------------------------------------------------------
    // Raise or build, written once
    // -------------------------------------------------------------------------

    /// Show the window for `role`: **raise it if it is there, build it if it is
    /// not**, and remember what was built.
    ///
    /// App contract §3.2/§3.3, and the reason every window module's `open` says
    /// *"never registers itself"*: raise-or-build is one decision, it is wrong
    /// in three different ways when it is written seven times, and one of those
    /// ways is adding a second window with the same id — which gives the
    /// two windows with one id, which one `window_of` search can find.
    ///
    /// `build` takes `&mut Client` rather than capturing one, because a closure
    /// that borrowed `self` could not be handed to a method of `self`. What it
    /// captures instead is the plain `Copy` data a builder needs — a
    /// `ServerId`, a slot — and it reads the rest off the `Client` it is given.
    fn show<F>(&mut self, ui: &mut Ui, role: Role, build: F) -> WidgetId
    where
        F: FnOnce(&mut Client, &mut Ui, &mut Vec<Event>) -> WidgetId,
    {
        // The registry is a hint and the window set is the authority — `win` asks
        // it, so a window the person shut a moment ago is rebuilt rather than
        // raised from an id that has gone.
        if let Some(win) = self.registry.win(ui, role) {
            let mut ev = Vec::new();
            ui.windows_mut().raise_window(win, &mut ev);
            self.scratch.append(&mut ev);
            return win;
        }
        let mut ev = Vec::new();
        let win = build(self, ui, &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(role, win);
        win
    }

    // -------------------------------------------------------------------------
    // Window geometry, remembered between runs
    // -------------------------------------------------------------------------

    /// The persistence key for a window: what it is *for*, and what scopes it.
    ///
    /// `None` for anything that is not one of the client's windows — a widget
    /// id, or the toolkit's own Dock, whose size is computed from the buttons
    /// in it and would be wrong the moment a different set of windows was
    /// docked.
    ///
    /// [`Role`] cannot be the key: it holds a [`ServerId`], which is a counter
    /// that starts at 1 on every run. The address is what survives, which is
    /// the same call [`store::history_key`] made for the history folder and for
    /// the same reason.
    fn geom_key(&self, ui: &Ui, id: WidgetId) -> Option<(String, String)> {
        if let Some(s) = ids::server_of(id) {
            let role = match ids::block_of(id)?.1 {
                ids::Block::Server => "chat",
                ids::Block::Files => "files",
                ids::Block::Upload => "upload",
                // ONE line for every conversation, not one per correspondent:
                // a nickname is not stable and a user id is per-session, so
                // there is no honest key. What a person arranges is "where my
                // message windows go", not "where Bob's window goes".
                //
                // And it speaks only while it is the ONLY conversation on
                // screen. Two of them are a CASCADE — `pm::STAGGER`, six deep —
                // and a cascade has no single box to be. Writing one anyway
                // would mean the second window silently overruled where you
                // dragged the first.
                ids::Block::Pm(_) => {
                    return (conversations(ui) == 1).then(|| ("pm".to_string(), String::new()))
                }
                ids::Block::Rooms => "rooms",
                // ONE line for every room window, and only while it is the ONLY
                // one on screen — `Block::Pm`'s rule and its reasoning,
                // unchanged. A chat id is not stable across servers or runs, so
                // there is no honest per-room key; what a person arranges is
                // "where my room windows go". Two of them are a CASCADE
                // (`chatwin::STAGGER`, six deep) and a cascade has no single box
                // to be, so writing one would mean the second window silently
                // overruled where the first was dragged.
                ids::Block::Room(_) => {
                    return (room_windows(ui) == 1).then(|| ("room".to_string(), String::new()))
                }
            };
            let st = self.server(s)?;
            return Some((role.to_string(), store::history_key(&st.host, st.port)));
        }
        let role = match id {
            ids::SIDEBAR_WIN => "sidebar",
            ids::CONNECT_WIN => "connect",
            ids::BOOK_WIN => "book",
            ids::BOOK_EDIT_WIN => "book.edit",
            ids::MESSAGES_WIN => "messages",
            ids::TRANSFERS_WIN => "transfers",
            ids::NEWS_WIN => "news",
            ids::NEWS_COMPOSE_WIN => "news.compose",
            ids::IDENTITY_WIN => "identity",
            // The three chat boxes are fixed-size forms, so only their POSITION
            // is ever restored — `place` skips the size of a window that is not
            // resizable, because a remembered size from a run with a different
            // `.hap` would cut a button in half.
            ids::NEW_ROOM_WIN => "room.new",
            ids::TOPIC_WIN => "room.topic",
            ids::INVITE_WIN => "room.invite",
            // Fixed-size forms too, so the same rule applies: position only.
            ids::NEWSGROUP_WIN => "newsgroup",
            ids::NEWSGROUP_DELETE_WIN => "newsgroup.delete",
            // The one Chat window: a single box, remembered whole (size and
            // position), because there is exactly one of it no matter how many
            // tabs it holds — no cascade to have no single box.
            ids::CHAT_WIN => "chat.tabs",
            _ => return None,
        };
        Some((role.to_string(), String::new()))
    }

    /// Put a window that has just been built back where it was last run.
    ///
    /// The five steps of the geometry contract, in order, and the order is the
    /// point: a size is restored even when a position is refused, because the
    /// size is never the thing that puts a window out of reach.
    ///
    /// 1. **Sanity** happened in [`store::Geometry::read`] — a line that does
    ///    not parse, or asks for a window two billion pixels wide, was dropped
    ///    when the file was read rather than clamped here, so that corruption
    ///    is visible as "the window opened where the client puts it" instead of
    ///    as a window welded to the edge of the screen.
    /// 2. **Size**, clamped to the window's own minimum and to the screen.
    /// 3. **Reachability** — see [`reachable`]. A position that fails is
    ///    dropped and the module's own origin (and its stagger) stands.
    /// 4. **The fallback** is therefore free: the window is already at it.
    /// 5. **The sidebar is special.** It carries Exit and is the only way out
    ///    of the client, so it is put back at its own `(10, 10)` explicitly
    ///    rather than left to whatever built it.
    ///
    /// A window that is not resizable keeps the size it was built with. Its
    /// layout is fixed — the connect box, the settings form, the upload dialog
    /// — and a remembered size from a run with a different `.hap` would cut a
    /// button in half.
    fn place(&mut self, ui: &mut Ui, id: WidgetId) {
        if !self.placed.insert(id) {
            return;
        }
        let Some((role, scope)) = self.geom_key(ui, id) else {
            return;
        };
        let Some(saved) = self.geometry.get(&role, &scope) else {
            return;
        };
        let screen = ui.windows().screen();
        let Some(w) = ui.windows().window(id) else {
            return;
        };
        let (resizable, min_w, min_h) = (w.resizable, w.min_w, w.min_h);
        if resizable {
            let nw = saved.w.clamp(min_w, screen.0.max(min_w));
            let nh = saved.h.clamp(min_h, screen.1.max(min_h));
            // `os_resized` and not `Window::resize`, and the difference is the
            // `WindowResized` it emits. `resize` runs `reflow`, which stretches
            // the biggest list and moves what is anchored to an edge; it is
            // `serverwin::relayout` and its three siblings — which hang off the
            // EVENT — that put the entry box, the status line and the button
            // row where a taller window wants them. A size restored without the
            // event is a window that looks right only after the first drag.
            let mut ev = Vec::new();
            ui.windows_mut().os_resized(id, nw, nh, &mut ev);
            self.scratch.append(&mut ev);
        }
        let Some(w) = ui.windows_mut().window_mut(id) else {
            return;
        };
        let here = w.rect();
        if reachable(saved.x, saved.y, here.w, screen) {
            w.move_to(saved.x, saved.y);
        } else if id == ids::SIDEBAR_WIN {
            w.move_to(SIDEBAR_ORIGIN.x, SIDEBAR_ORIGIN.y);
        }
    }

    /// Offer every window that has not had one yet its remembered box.
    ///
    /// A sweep and not a call at each of the eleven places a window is built:
    /// two of them are inside `book.rs`'s own event handling and one is inside
    /// `connect`'s, so a per-site call would have to change three modules'
    /// signatures to reach them, and the twelfth site somebody adds would be
    /// the one that quietly forgot.
    ///
    /// Run at the end of `Client::new` as well as from `on_frame`, so that a
    /// window built before the platform exists is already in the right place
    /// the first time the Runner creates it, rather than being created at the
    /// module's origin and jumping a frame later.
    fn place_new(&mut self, ui: &mut Ui) {
        let ids: Vec<WidgetId> = ui.windows().iter().map(|w| w.id()).collect();
        for id in ids {
            self.place(ui, id);
        }
    }

    /// Notice where the windows are, and write it down at most once a second.
    ///
    /// A diff and not an event: no `WindowMoved` variant exists, deliberately.
    /// Nothing in the application reacts to a move, the only reader is this
    /// function, and a variant that fired on every pixel of a drag would put a
    /// hundred events a second through `on_frame`'s dispatch for nobody.
    ///
    /// `force` is a close or an exit: the last thing you did to a window must
    /// not be the thing that was still waiting for the debounce.
    ///
    /// Failure is silent, as everything in [`store`] is — *a log must not break
    /// a chat*, and a window position must not either.
    fn remember_geometry(&mut self, ui: &Ui, force: bool) {
        let seen: Vec<(WidgetId, Rect)> =
            ui.windows().iter().map(|w| (w.id(), w.rect())).collect();
        for (id, r) in seen {
            // **Only windows that have been PLACED.** A window is built at its
            // module's own origin and moved to its saved box a moment later by
            // `place_new`; between those two things its rect is the origin, and
            // recording it here overwrites the very line `place_new` is about
            // to read. Measured before this guard: opening a connection wrote
            // `chat (40,60) -> (300,96)` into memory and to disk, so the user's
            // arrangement was destroyed on every connect — for the window they
            // are most likely to have arranged.
            //
            // `place_new`'s own doc comment exists to warn about this hazard and
            // `self.placed` is the set it maintains; it simply was not asked.
            if !self.placed.contains(&id) {
                continue;
            }
            let Some((role, scope)) = self.geom_key(ui, id) else {
                continue;
            };
            let box_ = store::Geom {
                x: r.x,
                y: r.y,
                w: r.w,
                h: r.h,
            };
            self.geom_pending |= self.geometry.set(&role, &scope, box_);
        }
        if !self.geom_pending {
            return;
        }
        let now = ui.now();
        if !force && now - self.geom_flushed < GEOM_FLUSH_S {
            return;
        }
        self.geom_flushed = now;
        self.geom_pending = false;
        let _ = self.geometry.save();
    }

    /// Close a window and let the events it produced back through dispatch, so
    /// the registry entry goes with it.
    fn close_window(&mut self, ui: &mut Ui, id: WidgetId) {
        let mut ev = Vec::new();
        ui.windows_mut().close_window(id, &mut ev);
        self.scratch.append(&mut ev);
    }

    /// A window has gone. The registry has already let go of it (see
    /// `on_event`); this is the other half — telling the module that keeps view
    /// state **outside** the widget tree to forget it.
    ///
    /// The event is routed rather than the module's `forget` being called
    /// directly, because each of them has a guard of its own about *when* to
    /// forget: `newspost::open` closes the previous draft before building the
    /// new one, so the `WindowClosed` that produces arrives AFTER the new
    /// window and its target are in place, and a bare `forget()` here would
    /// wipe the draft that had just replaced it.
    fn on_window_closed(&mut self, ui: &mut Ui, e: &Event, id: WidgetId) {
        if news::owns(id) {
            let view: Vec<&ServerState> = self.servers.iter().collect();
            let _ = news::on_event(ui, &view, e);
        } else if newspost::owns(id) {
            let _ = newspost::on_event(ui, e);
        } else if newsgroup::owns(id) {
            // Which group is being edited, and which one a 601 would delete,
            // live outside the widget tree; `newsgroup::on_event`'s two
            // `WindowClosed` arms hold the same "only if it is really gone"
            // guard `newspost` does, because opening the editor closes the
            // previous one.
            let _ = newsgroup::on_event(ui, e);
        } else if identity::owns(id) {
            let _ = identity::on_event(ui, e);
        } else if rooms::owns_dialog(id) {
            // Which room the topic box was about, and which person the invite
            // box was about, live outside the widget tree — so the box has to
            // be told when its window has gone, exactly as `newspost::forget`
            // is. `forget_dialogs` only drops the ones that are really shut,
            // because opening a box closes the previous one and the
            // `WindowClosed` that produces arrives AFTER the replacement.
            rooms::forget_dialogs(ui);
        } else if xferwin::owns(id) {
            // What the transfers window was showing is not what the next one
            // will be built with, and `poll_transfers` compares against this.
            // A stale belief here would let a bar that had moved while the
            // window was shut be skipped as "no visible change".
            self.xfer_shown.clear();
        } else if id == ids::CHAT_WIN {
            // Shutting the whole Chat window forgets its tabs: their transcripts
            // stay in `ServerState`, so reopening a room replays it, but the tab
            // bookkeeping is view state and starts empty next time.
            self.chat_tabs.clear();
            self.chat_selected = 0;
            self.chat_unread.clear();
            self.chat_seen.clear();
        }
        // A conversation, a browser and a server window need nothing: **all of
        // their state is in `ServerState` and none of it is freed on close**
        // (app contract §3.3 step 4). `files::open` drops its own row hash when
        // it rebuilds, which is the one thing that could go stale.
    }

    // -------------------------------------------------------------------------
    // The wire, from the shell's side
    // -------------------------------------------------------------------------

    /// Put one built payload on a server's link. `false` when there is no link.
    ///
    /// Every deferred feature goes out this way (`NetCmd::Raw`) and the payload
    /// is always built by the module that decided to ask — `news::Action::request`,
    /// `newspost::Action::request`, `identity::set_identity_payload`. The shell
    /// chooses *whether* and *to whom*; it never chooses the bytes.
    fn send_raw(&mut self, s: ServerId, msgtype: u32, payload: Vec<u8>) -> bool {
        self.link(s)
            .is_some_and(|l| l.send(NetCmd::Raw { msgtype, payload }))
    }

    /// Every server whose link is up, in connect order.
    fn live(&self) -> Vec<ServerId> {
        self.servers
            .iter()
            .filter(|s| matches!(s.link, LinkState::Up))
            .map(|s| s.id)
            .collect()
    }

    /// `"1 server"` / `"3 servers"`. One place, because four status lines in
    /// this file say it.
    fn servers_word(n: usize) -> String {
        format!("{n} server{}", if n == 1 { "" } else { "s" })
    }

    // -------------------------------------------------------------------------
    // News: the frames, and what a click meant
    // -------------------------------------------------------------------------

    /// Fold one news frame into a server's state, and say whether the tree has
    /// to be redrawn and what has to be asked for next.
    ///
    /// The request is returned rather than sent here so that this function
    /// stays a fold: it takes a frame and a state and produces the next state,
    /// and the one thing it cannot do — put bytes on a socket — is the
    /// caller's. `news.rs` owns every decision below; what is here is the
    /// plumbing between it and `ServerState`.
    fn apply_news_frame(
        &mut self,
        s: ServerId,
        msgtype: u32,
        payload: &[u8],
    ) -> (bool, Option<(u32, Vec<u8>)>) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return (false, None);
        };
        match msgtype {
            // 606. The declared count never sizes anything and a walk that
            // desynchronised still lists what it read — `files::listing_from_401`'s
            // rule, and for the same reason: the disagreement is the diagnostic.
            wirenews::op::NEWSGROUP_LIST => {
                self.servers[i].newsgroups = wirenews::parse_newsgroup_list(payload).groups;
                (true, None)
            }
            // 608. Oldest first on the wire; `news::order` is what turns that
            // into newest-first for display, and it does it per paint rather
            // than by re-sorting what arrived.
            wirenews::op::NEWS_MESSAGES => {
                let got = wirenews::parse_news_messages(payload);
                self.servers[i].news_msgs.insert(got.group_id, got.messages);
                (true, None)
            }
            // 610, a **bare** record: its `+0x08` is the only place it names
            // its group, which is exactly what a client answering a 613 with a
            // 609 needs in order to know which board the reply belongs in.
            //
            // Merged into a board that is already loaded and **never creating
            // one**: an unsolicited 610 for a group nobody has read would
            // otherwise leave a one-post board that `needs_reread` then asks
            // the server to fill in, which is a 607 nobody asked for.
            wirenews::op::NEWS_MESSAGE => {
                let Some(m) = wirenews::parse_news_message(payload) else {
                    return (false, None);
                };
                let g = m.group_id;
                let Some(board) = self.servers[i].news_msgs.get_mut(&g) else {
                    return (false, None);
                };
                news::merge_post(board, m);
                let have = board.len();
                // *"The 613 already told us how many posts the group holds now.
                // If one message did not make the board add up — we were away,
                // or several posts landed while this one was in flight — the
                // single fetch was not enough."*
                let ask = news::needs_reread(&self.servers[i].newsgroups, g, have).then(|| {
                    (
                        wirenews::op::GET_NEWS_MESSAGES,
                        wirenews::build_get_news_messages(g).to_vec(),
                    )
                });
                (true, ask)
            }
            // 613 and 614: twelve bytes pushed to every connected client, not
            // a reply to anything. `news::notice_action` is the whole decision.
            wirenews::op::NEWS_MESSAGE_POSTED | wirenews::op::NEWS_MESSAGE_DELETED => {
                let Some(n) = wirenews::parse_news_notice(payload) else {
                    return (false, None);
                };
                let what = news::notice_action(&self.servers[i], msgtype, &n);
                let mut changed = news::set_count(&mut self.servers[i].newsgroups, n.group_id, n.count);
                if let news::Notice::Drop {
                    group_id,
                    message_id,
                } = what
                {
                    if let Some(board) = self.servers[i].news_msgs.get_mut(&group_id) {
                        changed |= news::drop_post(board, message_id);
                    }
                }
                (changed, what.request())
            }
            _ => (false, None),
        }
    }

    /// What a click in the News window meant.
    fn on_news_action(&mut self, ui: &mut Ui, act: news::Action) {
        // Taken before `act` is consumed by the match: the frame an action
        // wants belongs to the action, and the shell decides only who gets it.
        let req = act.command();
        let mut note: Option<String> = None;
        match act {
            // `Show` is the board that is already right — the window has drawn
            // it and there is nothing to ask for.
            news::Action::None | news::Action::Show { .. } => {}
            news::Action::Close => {
                self.close_window(ui, news::WIN);
                return;
            }
            // Opening a menu asks the network for nothing and changes no state
            // the window draws from, so both of these return before the
            // `refresh_news` at the foot of this function.
            news::Action::TreeContext { at, node } => {
                let on = node.map(|n| match n {
                    news::TreeRow::Server(_) => menu::NewsNode::Server,
                    news::TreeRow::Group(..) => menu::NewsNode::Group,
                });
                self.context = Some(Context::NewsTree { node });
                ui.windows_mut()
                    .open_menu(news::WIN, at, menu::news_tree_context_menu(on));
                return;
            }
            news::Action::PostsContext { at, row, post } => {
                self.context = Some(Context::NewsPost { post });
                ui.windows_mut()
                    .open_menu(news::WIN, at, menu::news_posts_context_menu(row));
                return;
            }
            // 605 to every live server at once. This is the tree's own refresh
            // and it is also what opening the window does.
            news::Action::RefreshAll => {
                let Some(cmd) = req else { return };
                let mut n = 0;
                for s in self.live() {
                    if self.send_cmd(s, cmd.clone()) {
                        n += 1;
                    }
                }
                note = Some(match n {
                    0 => "not connected to anything".to_string(),
                    n => format!("asked {} for their newsgroups", Client::servers_word(n)),
                });
            }
            // `open` is carried rather than toggled here because `news.rs`
            // holds a `&`. The shell is the only thing that may write it.
            news::Action::Expand {
                server,
                open,
                fetch,
            } => {
                if let Some(st) = self.servers.iter_mut().find(|x| x.id == server) {
                    st.news_open = open;
                }
                if fetch {
                    if let Some(cmd) = req {
                        if !self.send_cmd(server, cmd) {
                            note = Some("not connected to that server".to_string());
                        }
                    }
                }
            }
            news::Action::Load { server, .. } => {
                if let Some(cmd) = req {
                    if !self.send_cmd(server, cmd) {
                        note = Some("not connected to that server".to_string());
                    }
                }
            }
            news::Action::Compose { server, group } => self.open_compose(ui, server, group, None),
            news::Action::Reply {
                server,
                group,
                message,
            } => self.open_compose(ui, server, group, Some(message)),
            // The 612 goes out through `req` below like every other request;
            // what is left here is the line, because a delete whose 614 has not
            // arrived yet shows nothing at all otherwise.
            news::Action::Delete { server, message, .. } => {
                if let Some(cmd) = req {
                    if !self.send_cmd(server, cmd) {
                        note = Some("not connected to that server".to_string());
                    }
                }
                if note.is_none() {
                    note = Some(format!("deleting message {message}…"));
                }
            }
        }
        // The window first and the line afterwards, because `news::refresh`
        // writes that same label from state and would overwrite this.
        self.refresh_news(ui);
        if let Some(note) = note {
            news::set_status(ui, news::WIN, &note);
        }
    }

    /// Open a draft on a group, empty or as a reply to one post.
    ///
    /// **Not through [`Client::show`]**, and that is the one deliberate
    /// exception to it: a draft is *built for its target*, so raising the one
    /// that is already up would answer "reply to this" with somebody else's
    /// post in the box. `newspost::open` closes the previous draft itself.
    fn open_compose(&mut self, ui: &mut Ui, s: ServerId, group: u32, reply_to: Option<u32>) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let name = self.servers[i]
            .newsgroups
            .iter()
            .find(|g| g.group_id == group)
            .map(|g| g.name.clone())
            .unwrap_or_default();
        // Cloned, because `newspost::open` is given `&mut Ui` and the post it
        // quotes lives inside the same `Client`. One post, capped at
        // `text::CLIP_PROSE` by the time it was parsed — not a board.
        let quoted = reply_to.and_then(|id| {
            self.servers[i]
                .news_msgs
                .get(&group)
                .and_then(|board| board.iter().find(|m| m.id == id))
                .cloned()
        });
        let mut ev = Vec::new();
        let win = newspost::open(ui, s, group, &name, quoted.as_ref(), &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(Role::NewsCompose, win);
    }

    // -------------------------------------------------------------------------
    // Administering a newsgroup: 600, 604 and 601 (§7.6)
    // -------------------------------------------------------------------------

    /// 505 Get Account Class List (§7.5). Its payload is empty and is ignored.
    ///
    /// Named here rather than taken from `kdx_net`: that crate has no accounts
    /// module, and this client asks for exactly one thing out of §7.5 — the
    /// class **names** that go beside a newsgroup's access levels. See
    /// `newsgroup::parse_class_names`, which carries the same argument about
    /// where this belongs when an accounts editor arrives.
    const GET_ACCOUNT_CLASS_LIST: u32 = 505;

    /// 603 and 506: the two answers the newsgroup editor is waiting for.
    ///
    /// Both are dropped on the floor when the editor is shut, and 603 is
    /// checked against the group the editor is actually on — a 603 is a reply
    /// on one link and the form may have been reopened on another since the
    /// 602 went out.
    fn apply_newsgroup_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        let Some((server, group)) = newsgroup::editing() else {
            return;
        };
        if server != s || !newsgroup::is_open(ui) {
            return;
        }
        match msgtype {
            // 603 Newsgroup Info — **this same 0x40-byte record**, not a
            // variant (§7.6): the id at +0x00, the two masks at +0x18/+0x1c,
            // the archive size at +0x32, the two lengths at +0x3c/+0x3d.
            wirenews::op::NEWSGROUP_INFO => {
                let Some(info) = wirenews::parse_newsgroup_info(payload) else {
                    newsgroup::set_status(ui, "the server's 603 did not parse");
                    return;
                };
                if info.group_id != group {
                    return;
                }
                newsgroup::apply_info(ui, &info);
            }
            // 506 Account Class List. Names only, and the id is the index.
            Client::GET_ACCOUNT_CLASS_LIST_REPLY => {
                let names = newsgroup::parse_class_names(payload);
                if let Some(i) = self.servers.iter().position(|x| x.id == s) {
                    self.servers[i].classes = names.clone();
                }
                newsgroup::set_classes(ui, &names);
            }
            _ => {}
        }
    }

    /// 506 Account Class List — the reply to [`Client::GET_ACCOUNT_CLASS_LIST`].
    const GET_ACCOUNT_CLASS_LIST_REPLY: u32 = 506;

    /// `New Newsgroup…` and `Edit Newsgroup…` — one window, one function.
    ///
    /// The group comes out of [`Client::context`] and not out of the event, for
    /// the reason every command in this block gives: `EventKind::MenuPicked`
    /// carries the popup's id and nothing else.
    ///
    /// `New` accepts a click on a server node *or* on a group, because it needs
    /// only the connection; `Edit` needs a group and says so when it has none.
    fn newsgroup_edit_from_context(&mut self, ui: &mut Ui, edit: bool) {
        let node = match &self.context {
            Some(Context::NewsTree { node }) => *node,
            _ => None,
        };
        let (s, group_id) = match node {
            Some(news::TreeRow::Group(s, g)) => (s, Some(g)),
            Some(news::TreeRow::Server(s)) => (s, None),
            // A `New` with no node at all falls back to whichever server is
            // active, so the command works from a click on empty tree.
            None => match (edit, self.context_server()) {
                (false, Some(s)) => (s, None),
                _ => {
                    news::set_status(ui, news::WIN, "select a newsgroup to edit");
                    return;
                }
            },
        };
        if edit && group_id.is_none() {
            news::set_status(ui, news::WIN, "select a newsgroup to edit");
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            news::set_status(ui, news::WIN, "not connected to that server");
            return;
        };
        // Cloned out before `&mut Ui` is handed to the module, which is
        // `open_compose`'s arrangement for the same borrow.
        let group = group_id
            .filter(|_| edit)
            .and_then(|g| self.servers[i].newsgroups.iter().find(|x| x.group_id == g))
            .cloned();
        let classes = self.servers[i].classes.clone();

        // **Not through `show`**, which is `open_compose`'s deliberate
        // exception: this form is built FOR its group, so raising the one that
        // is already up would answer "edit this" with another group in the
        // boxes. `newsgroup::open` closes the previous form itself.
        let mut ev = Vec::new();
        let win = newsgroup::open(ui, s, group.as_ref(), &classes, &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(Role::Newsgroup, win);

        // A Hotline category is a name and nothing else (`docs/hotline-protocol.md`
        // §10.3): no class list, no record to fetch, and the status line says
        // what the form's other boxes will come to instead of a refusal.
        if self.servers[i].protocol == session::Protocol::Hotline {
            newsgroup::set_status(
                ui,
                if group.is_some() {
                    "a Hotline category cannot be edited; delete it and make another"
                } else {
                    "a Hotline category has a name only; the rest is not sent"
                },
            );
            return;
        }
        // The class list is what puts NAMES beside the access levels, and it is
        // asked for once per connection: 505 is gated on §7.5's byte 9 `0x40`,
        // so an ordinary account is refused and the grid says so rather than
        // asking again on every open.
        if classes.is_empty()
            && !self.send_raw(s, Client::GET_ACCOUNT_CLASS_LIST, Vec::new())
        {
            newsgroup::set_status(ui, "not connected to that server");
        }
        // 602 -> 603 for the archive size and the two masks, which the 606 list
        // record does not carry. A create asks for nothing.
        if let Some(g) = group.as_ref() {
            if !self.send_raw(
                s,
                wirenews::op::GET_NEWSGROUP,
                wirenews::build_get_newsgroup(g.group_id).to_vec(),
            ) {
                newsgroup::set_status(ui, "not connected to that server");
            }
        }
    }

    /// `Delete Newsgroup` — the confirmation, never the 601 itself.
    fn newsgroup_delete_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::NewsTree {
            node: Some(news::TreeRow::Group(s, g)),
        }) = self.context
        else {
            news::set_status(ui, news::WIN, "select a newsgroup to delete");
            return;
        };
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            news::set_status(ui, news::WIN, "not connected to that server");
            return;
        };
        let name = self.servers[i]
            .newsgroups
            .iter()
            .find(|x| x.group_id == g)
            .map(|x| x.name.clone())
            .unwrap_or_default();
        let mut ev = Vec::new();
        let win = newsgroup::open_delete(ui, s, g, &name, &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(Role::NewsgroupDelete, win);
    }

    /// What Create, Save or Delete meant.
    fn on_newsgroup_action(&mut self, ui: &mut Ui, act: newsgroup::Action) {
        // Taken before `act` is consumed, as `on_news_action` does: the frame
        // belongs to the action and the shell decides only who gets it.
        let req = act.command();
        match act {
            newsgroup::Action::None => {}
            newsgroup::Action::Close => self.close_window(ui, newsgroup::WIN),
            newsgroup::Action::CloseDelete => self.close_window(ui, newsgroup::DELETE_WIN),
            newsgroup::Action::Save { server, spec } => {
                let Some(cmd) = req else { return };
                if !self.send_cmd(server, cmd) {
                    newsgroup::set_status(ui, "not connected to that server");
                    return;
                }
                let note = newsgroup::saved_note(&spec);
                self.close_window(ui, newsgroup::WIN);
                self.after_newsgroup_change(ui, server, note);
            }
            newsgroup::Action::Delete { server, group_id } => {
                let Some(cmd) = req else { return };
                if !self.send_cmd(server, cmd) {
                    news::set_status(ui, news::WIN, "not connected to that server");
                    self.close_window(ui, newsgroup::DELETE_WIN);
                    return;
                }
                // Read BEFORE the window is closed: closing it is what makes
                // the module forget which group it was about.
                let note = newsgroup::deleted_note();
                self.close_window(ui, newsgroup::DELETE_WIN);
                // The board goes with the group. Dropping it here rather than
                // waiting for the 606 is what stops the reading pane redrawing
                // posts from a newsgroup that no longer exists.
                if let Some(i) = self.servers.iter().position(|x| x.id == server) {
                    self.servers[i].news_msgs.remove(&group_id);
                }
                self.after_newsgroup_change(ui, server, note);
            }
        }
    }

    /// **Ask 605 again, on the same link, immediately.**
    ///
    /// §7.6 is emphatic and it was measured twice: 600, 604 and 601 each answer
    /// the requester with an eight-byte type-1 `0/0` and push *nothing* to
    /// anybody — the creator included. So a News window learns about the group
    /// it just made the same way every other window does, by asking. Only the
    /// two *message* operations (611, 612) push, and `news::notice_action`
    /// already handles those.
    ///
    /// `kdx_gui.py::_news_refresh_soon` waits 0.8 seconds before re-asking,
    /// because it fires the timer from a place that has no connection in hand.
    /// A timer is the wrong tool: it guesses. The 605 goes out on the **same
    /// socket, straight behind the request**, and a KDX session is one ordered
    /// stream handled in order, so the 606 that comes back cannot be older than
    /// the change that preceded it. No sleep, and nothing to tune.
    fn after_newsgroup_change(&mut self, ui: &mut Ui, s: ServerId, note: String) {
        self.send_raw(
            s,
            wirenews::op::GET_NEWSGROUP_LIST,
            wirenews::GET_NEWSGROUP_LIST_PAYLOAD.to_vec(),
        );
        self.refresh_news(ui);
        news::set_status(ui, news::WIN, &note);
    }

    /// What the Post button meant.
    fn on_compose_action(&mut self, ui: &mut Ui, act: newspost::Action) {
        let req = act.command();
        match act {
            newspost::Action::None => {}
            newspost::Action::Close => self.close_window(ui, newspost::WIN),
            newspost::Action::Post { server, .. } => {
                let Some(cmd) = req else { return };
                if !self.send_cmd(server, cmd) {
                    newspost::set_status(ui, newspost::WIN, "not connected to that server");
                    return;
                }
                // Read BEFORE the window is closed: `posted_note` reads the
                // draft's own target and closing it is what makes the module
                // forget one.
                let note = newspost::posted_note();
                self.close_window(ui, newspost::WIN);
                news::set_status(ui, news::WIN, &note);
                // AND NOTHING ELSE IS SCHEDULED. The server's own 613 moves the
                // Count and brings the post back with a 609 (§7.6); a 607 fired
                // here would race that push and re-read a whole group to learn
                // one message. `newspost::Action::Post` says so in as many
                // words.
            }
        }
    }

    // -------------------------------------------------------------------------
    // Private messages
    // -------------------------------------------------------------------------

    /// Unread private messages on **every** server. What the lamp is, and what
    /// `tests/pm_and_icons.rs` asks the client for.
    pub fn unread_messages(&self) -> usize {
        pm::unread_total(&self.servers)
    }

    /// What a click in the inbox or in a conversation meant.
    fn on_pm_action(&mut self, ui: &mut Ui, act: pm::Action) {
        match act {
            pm::Action::None => {}
            pm::Action::Open { server, user } => self.open_pm(ui, server, user),
            // `pm_compose_window`'s own fallback: with nobody named, the
            // selected row of the User List is who you meant.
            pm::Action::New => {
                let Some(s) = self.active else {
                    pm::set_inbox_status(ui, "not connected");
                    return;
                };
                let me = self.me(s);
                let Some(st) = self.server(s) else { return };
                match pm::new_target(ui, st, me) {
                    Ok(uid) => self.open_pm(ui, s, uid),
                    Err(why) => pm::set_inbox_status(ui, &why),
                }
            }
            pm::Action::Send {
                server,
                user,
                text: body,
            } => self.send_pm(ui, server, user, &body),
            pm::Action::Close(win) => self.close_window(ui, win),
            pm::Action::Status(t) => self.status(ui, &t),
        }
    }

    /// Our own user id on one server, when the 105 has said what it is.
    ///
    /// `Creds::user_id` is the only place this client is told: it is what §7.4
    /// keys a transfer link with, and the 105 that carries the master key
    /// carries it too. Before that it is `None`, and `pm::choose_target`'s
    /// "that row is you" check simply does not fire — which is the right
    /// failure, because the server will deliver a 300 addressed to yourself.
    fn me(&self, s: ServerId) -> Option<u32> {
        self.server(s).and_then(|st| st.transfer.as_ref().map(|c| c.user_id))
    }

    /// Open — or raise — the conversation with `user` on `server`.
    ///
    /// **The unread count is cleared first.** `pm_open_thread` pops it before
    /// the window is built, so a conversation you are looking at never keeps a
    /// lamp lit behind it; `pm::Action::Open` says so in its own doc comment.
    fn open_pm(&mut self, ui: &mut Ui, s: ServerId, uid: u32) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        pm::mark_read(&mut self.servers[i], uid);
        // The slot is allocated once per correspondent per run and never
        // reused, exactly as a `ServerId` is: a conversation must survive the
        // other person leaving the server, and reopening it must land in the
        // same window.
        let Some(slot) = self.servers[i].pm_slot_alloc(uid) else {
            self.status(ui, "too many conversations open with that server");
            return;
        };
        let win = self.show(ui, Role::Pm(s, uid), move |c, ui, ev| {
            let nth = c.pm_opened;
            c.pm_opened += 1;
            // `i` is still this server's row: nothing between the lookup above
            // and here removes a server, and ids are never reused.
            pm::open(ui, &c.servers[i], uid, slot, nth, ev)
        });
        // After the window, not before: `pm::log_width` reads the transcript's
        // own column, so a replay composed first would be wrapped to the design
        // width and re-wrapped by nothing.
        self.replay_pm(ui, s, uid, slot);
        if let Some(st) = self.server(s) {
            pm::refresh(ui, win, st, slot);
        }
        // The inbox loses the "N new" and the lamp goes out, both of which are
        // sums over every server.
        self.refresh_globals(ui);
    }

    /// Put the tail of one correspondent's history in FRONT of what has arrived
    /// this run, once per correspondent per run.
    ///
    /// `kdx_gui.py::replay_pm`, ported. The rows are dimmed and a rule under
    /// them says where the history stops — *"a line from last week that looks
    /// exactly like a line from now is worse than no history."*
    fn replay_pm(&mut self, ui: &mut Ui, s: ServerId, uid: u32, slot: usize) {
        if !self.settings.history || !self.pm_replayed.insert((s, uid)) {
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        // Clipped before it names a file, for `pm::log_target`'s reason: a
        // nickname is a `u16be` string (§6.1) and this one is about to be
        // measured, wrapped and turned into a path.
        let who = text::clip(&self.servers[i].user_name(uid), text::CLIP_CELL);
        let key = store::history_key(&self.servers[i].host, self.servers[i].port);
        let entries =
            store::Log::new(&store::history_dir(), &key, &pm::log_target(&who)).tail(HISTORY_REPLAY);
        if entries.is_empty() {
            return;
        }
        let th = ui.theme().clone();
        let width = pm::log_width(ui, s, Some(slot));
        let rows = pm::replay_rows(&mut self.measure, &th, &entries, width);
        let thread = self.servers[i].pm_threads.entry(uid).or_default();
        let mut merged = rows;
        merged.append(thread);
        // `_pm_append`'s own cap, applied to the joined transcript: `del
        // self.pm_lines[:-500]` keeps the LAST 500, so a long history in front
        // of a long conversation loses the oldest of the history rather than
        // the newest of the conversation.
        if merged.len() > state::PM_MAX_ROWS {
            let drop = merged.len() - state::PM_MAX_ROWS;
            merged.drain(..drop);
        }
        *thread = merged;
    }

    /// Send a 300 (§7.7) and keep our own copy.
    ///
    /// **This one does echo locally, and `send_chat` deliberately does not.**
    /// The contrast is the one place the two look inconsistent and are not: a
    /// server echoes chat back as a 208 and does not echo a private message at
    /// all, so echoing chat would show every line twice and not echoing this
    /// would show a conversation with half of itself missing.
    fn send_pm(&mut self, ui: &mut Ui, s: ServerId, uid: u32, body: &str) {
        let body = body.trim();
        if body.is_empty() {
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let slot = self.servers[i].pm_slot(uid);
        // A `NetCmd::Pm` and not a raw 300: the worker builds the wire form,
        // which is a 300 on KDX and a 108 on Hotline.
        let sent = self.link(s).is_some_and(|l| {
            l.send(NetCmd::Pm {
                to: uid,
                text: body.to_string(),
            })
        });
        if !sent {
            if let Some(slot) = slot {
                pm::set_status(ui, ids::pm_win(s, slot), "not connected");
            }
            return;
        }
        // The same composer the inbound side uses, so our own line is wrapped,
        // styled, logged and capped by exactly one path.
        let th = ui.theme().clone();
        let width = pm::log_width(ui, s, slot);
        let log_dir = self.settings.history.then(store::history_dir);
        let m = &mut self.measure;
        let st = &mut self.servers[i];
        let who = text::clip(&st.user_name(uid), text::CLIP_CELL);
        let mut w = Writer {
            m,
            th: &th,
            width,
            // A conversation is not a room, so there is no room window whose
            // width could apply: `Compose::rows` is called with `PUBLIC_CHAT`
            // by `pm_append` and falls back to `width`, which is this
            // conversation's own.
            room_widths: BTreeMap::new(),
            log_dir,
            key: store::history_key(&st.host, st.port),
        };
        // `"me"`, which is `log_pm(user_id, "me", …)` and `_pm_append(user_id,
        // "me", …)` verbatim. The FILE is the correspondent's — a conversation
        // is one file with both halves in it — and only the byline is ours.
        w.log(&pm::log_target(&who), LogKind::Msg, "me", body);
        st.pm_append(uid, "me", body, &mut w);
        self.refresh_pms(ui, s);
        self.refresh_globals(ui);
    }

    // -------------------------------------------------------------------------
    // Files
    // -------------------------------------------------------------------------

    /// What a click in the file browser meant.
    fn on_files_action(&mut self, ui: &mut Ui, s: ServerId, act: files::Action) {
        match act {
            files::Action::None => {}
            files::Action::Browse(path) => self.browse(ui, s, path),
            files::Action::Download { item } => self.download(ui, s, item),
            files::Action::OpenUpload => {
                self.show(ui, Role::Upload(s), |c, ui, ev| {
                    // `i` is looked up inside because the dialog is opened from
                    // a menu as well as from a button, and the table can have
                    // changed between the two.
                    match c.servers.iter().position(|x| x.id == s) {
                        Some(i) => files::open_upload(ui, &c.servers[i], ev),
                        // Unreachable: the browser this came from belongs to a
                        // server that is in the table. An id inside the block
                        // is still better than a panic.
                        None => ids::upload_win(s),
                    }
                });
            }
            files::Action::Status(t) => files::set_status(ui, ids::files_win(s), &t),
            // The window found what the click landed on; the shell owns the
            // window set and therefore the popup. Both halves of the subject —
            // the folder and the item — are remembered NOW, because by the
            // time an item is picked `EventKind::MenuPicked` carries only the
            // popup's id and this listing may have been replaced.
            files::Action::Context { at, path, hit } => {
                let on = hit.as_ref().map(|h| {
                    if h.is_folder {
                        menu::FileTarget::Folder
                    } else {
                        menu::FileTarget::File
                    }
                });
                self.context = Some(Context::File {
                    server: s,
                    path,
                    item: hit,
                });
                let folders = self.server(s).is_some_and(|st| st.protocol == session::Protocol::Hotline);
                ui.windows_mut()
                    .open_menu(ids::files_win(s), at, menu::files_context_menu_for(on, folders));
            }
        }
    }

    /// Ask for a folder, and stand in it.
    ///
    /// The path is written to state **when the 400 goes out** and not when the
    /// 401 comes back, which is `kdx_gui.py`'s own order (`self.path = path;
    /// self.request_file_list(path)`). It is what makes `[ up ]` appear at the
    /// moment you descend rather than a round trip later, and a 401 that never
    /// arrives leaves the browser saying which folder it is waiting for.
    fn browse(&mut self, ui: &mut Ui, s: ServerId, path: Vec<String>) {
        let win = ids::files_win(s);
        // A `ListFiles`: the worker builds the 400 (or the 200), and a path
        // it cannot carry comes back as an `Error` it shows.
        if !self.send_cmd(s, NetCmd::ListFiles { path: path.clone() }) {
            files::set_status(ui, win, "not connected");
            return;
        }
        if let Some(st) = self.servers.iter_mut().find(|x| x.id == s) {
            // Where to step back to if this one is refused: the folder that
            // was listed, kept across a second ask made before the first is
            // answered — the oldest known-good folder is the one to return to.
            let before = std::mem::replace(&mut st.path, path);
            if st.path_before.is_none() {
                st.path_before = Some(before);
            }
            // The note belonged to the listing that is about to be replaced.
            st.listing_note = None;
        }
        self.refresh_files(ui, s);
        // After the refresh, which writes this same label from state.
        files::set_status(ui, win, "reading…");
    }

    /// Start a download of one item of the listing on screen.
    fn download(&mut self, ui: &mut Ui, s: ServerId, item: usize) {
        let win = ids::files_win(s);
        let Some(st) = self.server(s) else { return };
        let Some(it) = st.listing.get(item) else {
            files::set_status(ui, win, "that file is no longer in the listing");
            return;
        };
        // A KDX transfer needs the 105's credentials; a Hotline one asks its
        // worker for a ticket and needs nothing up front.
        if st.protocol == session::Protocol::Kdx && st.transfer.is_none() {
            files::set_status(ui, win, NO_CREDS_YET);
            return;
        }
        // A folder comes down whole on Hotline (§9.7); KDX has no such thing.
        let folder = it.is_folder();
        if folder && st.protocol != session::Protocol::Hotline {
            files::set_status(ui, win, "a folder cannot be downloaded whole on a KDX server; open it");
            return;
        }
        // The WIRE name, unclipped: the path that goes out has to name the file
        // the server has. `Transfer::name` is the clipped one, because that is
        // the one that gets drawn.
        let leaf = it.name.clone();
        let size = it.size;
        let mut remote = st.path.clone();
        remote.push(leaf.clone());
        // **Never from the 413.** A hostile or broken server can answer with
        // any name it likes, and joining that onto a directory is how a
        // downloader writes outside it (§7.3's `../../.ssh/authorized_keys`).
        let dir = transfer::downloads_dir();
        let local = match transfer::download_target(&dir, &leaf) {
            Ok(p) => p,
            Err(why) => {
                files::set_status(ui, win, &why);
                return;
            }
        };
        let shown = text::clip(&leaf, text::CLIP_CELL);
        let id = self.next_transfer;
        self.next_transfer += 1;
        let mut t = Transfer::new(
            id,
            s,
            transfer::Dir::Down,
            shown.clone(),
            remote,
            local,
            // A folder's size is not known until the ticket says.
            if folder { 0 } else { size },
        );
        t.folder = folder;
        // A Hotline file download continues from its `.part` (§9.4); a KDX
        // one and a folder start over.
        t.resumable = !folder && self.server(s).is_some_and(|st| st.protocol == session::Protocol::Hotline);
        self.transfers.push(t);
        let at = self.transfers.len() - 1;
        match self.spawn_at(at) {
            Ok(()) => {
                files::set_status(ui, win, &format!("downloading {shown} to {}", dir.display()));
                // Opened because the person just asked for this: a transfer
                // with no window is a progress bar nobody can see. Nothing
                // *arriving* ever opens a window — see `pm.rs` — and this is
                // not an arrival.
                self.open_transfers(ui);
            }
            Err(why) => files::set_status(ui, win, &why),
        }
    }

    /// What the upload dialog meant.
    fn on_upload_action(&mut self, ui: &mut Ui, s: ServerId, act: files::UploadAction) {
        match act {
            files::UploadAction::None => {}
            files::UploadAction::Close => self.close_window(ui, ids::upload_win(s)),
            files::UploadAction::Start { local, dest, size } => {
                // The ceiling is applied here and its sentence goes back to the
                // dialog: §7.4 sends a file as one frame and this build holds
                // it twice, which is a fact about this client and not about the
                // person's file.
                let hotline = self.server(s).is_some_and(|st| st.protocol == session::Protocol::Hotline);
                // §7.4's one-frame ceiling is KDX's; a Hotline upload streams
                // and is bounded only by its 32-bit size (§9.2).
                if !hotline {
                    if let Err(why) = transfer::check_upload_size(size) {
                        files::set_upload_message(ui, s, &why);
                        return;
                    }
                }
                if !hotline && !self.server(s).is_some_and(|st| st.transfer.is_some()) {
                    files::set_upload_message(ui, s, NO_CREDS_YET);
                    return;
                }
                let shown = text::clip(
                    &local
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| local.display().to_string()),
                    text::CLIP_CELL,
                );
                let id = self.next_transfer;
                self.next_transfer += 1;
                let folder = local.is_dir();
                let mut t = Transfer::new(
                    id,
                    s,
                    transfer::Dir::Up,
                    shown.clone(),
                    dest,
                    local,
                    size,
                );
                t.folder = folder;
                self.transfers.push(t);
                let at = self.transfers.len() - 1;
                match self.spawn_at(at) {
                    Ok(()) => {
                        self.close_window(ui, ids::upload_win(s));
                        files::set_status(ui, ids::files_win(s), &format!("uploading {shown}"));
                        self.open_transfers(ui);
                    }
                    // The dialog stays open on a failure, because the path in
                    // it is usually the thing that needs one character changed.
                    Err(why) => files::set_upload_message(ui, s, &why),
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // Transfers
    // -------------------------------------------------------------------------

    /// Spawn the transfer at `i` — a first attempt and a Retry take the same
    /// road, so the two cannot come to disagree about which link a resumed
    /// upload opens.
    ///
    /// `Err` is the sentence to show. A spawn failure has already been reported
    /// on the channel as a `Failed` by the time this returns one, so the row
    /// says it too; this is for the window the person is looking at.
    fn spawn_at(&mut self, i: usize) -> Result<(), String> {
        let Some(t) = self.transfers.get(i) else {
            return Err("that transfer is no longer in the list".to_string());
        };
        let (id, server, dir) = (t.id, t.server, t.dir);
        let remote = t.remote.clone();
        let local = t.local.clone();
        // A Hotline transfer is two steps: the worker asks for a ticket now,
        // and `on_ticket` spawns the thread when the reply lands. A Retry takes
        // this road too, and gets a fresh ticket.
        if self.server(server).is_some_and(|st| st.protocol == session::Protocol::Hotline) {
            let size = t.size;
            let folder = t.folder;
            let name = local
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let cmd = match (dir, folder) {
                // Whatever the `.part` already holds is asked to be skipped
                // (§9.4's 203): a Retry continues, and so does a download
                // started again after the client was closed on it.
                (transfer::Dir::Down, false) => {
                    let mut path = remote.clone();
                    let name = path.pop().unwrap_or_default();
                    let resume_from = std::fs::metadata(transfer::part_path(&local))
                        .ok()
                        .map(|m| m.len())
                        .filter(|n| *n > 0)
                        .and_then(|n| u32::try_from(n).ok());
                    NetCmd::Download { id, path, name, resume_from }
                }
                (transfer::Dir::Down, true) => {
                    let mut path = remote.clone();
                    let name = path.pop().unwrap_or_default();
                    NetCmd::DownloadFolder { id, path, name }
                }
                (transfer::Dir::Up, false) => NetCmd::Upload { id, dest: remote.clone(), name, size },
                // The 213 declares what the walk finds now; the thread walks
                // again in the same order.
                (transfer::Dir::Up, true) => match transfer::walk_folder(&local) {
                    Ok((items, total)) => NetCmd::UploadFolder {
                        id,
                        dest: remote.clone(),
                        name,
                        total,
                        items: items.len().min(u16::MAX as usize) as u16,
                    },
                    Err(e) => return Err(format!("cannot read {}: {e}", local.display())),
                },
            };
            return if self.send_cmd(server, cmd) {
                Ok(())
            } else {
                Err("not connected".to_string())
            };
        }
        let done = t.counter();
        let cancel = t.cancel_flag();
        let pause = t.pause_flag();
        let Some(creds) = self.server(server).and_then(|st| st.transfer.clone()) else {
            return Err(NO_CREDS_YET.to_string());
        };
        let out = self.xfer_tx.clone();
        let waker = self.waker.clone();
        let started = match dir {
            // `double_encrypt: false`, which is `kdx-cli::do_files_get`'s own
            // choice: the flag asks the server for a second cipher layer inside
            // the frame encryption it already has, and nothing is gained by
            // paying for it.
            transfer::Dir::Down => transfer::spawn_download(
                id, server, &creds, remote, local, false, done, cancel, pause, out, waker,
            ),
            transfer::Dir::Up => {
                transfer::spawn_upload(id, server, &creds, remote, local, done, cancel, out, waker)
            }
        };
        started.map_err(|e| format!("could not start it: {e}"))
    }

    /// A Hotline server agreed to a transfer: open its second connection on
    /// a thread of its own, as `spawn_at` would have for a KDX one.
    #[allow(clippy::too_many_arguments)]
    fn on_ticket(
        &mut self,
        s: ServerId,
        id: TransferId,
        dir: transfer::Dir,
        reference: u32,
        transfer_size: u32,
        file_size: u32,
        waiting: u16,
        resume_from: Option<u32>,
        folder: bool,
        items: u16,
    ) {
        let Some(t) = self.transfers.iter().find(|t| t.id == id && t.server == s) else {
            // A ticket for a row that is gone — cancelled while the 202 was in
            // flight. The server will time its half out.
            return;
        };
        let local = t.local.clone();
        let done = t.counter();
        let cancel = t.cancel_flag();
        let pause = t.pause_flag();
        let Some((host, port)) = self.server(s).map(|st| (st.host.clone(), st.port.wrapping_add(1))) else {
            return;
        };
        let out = self.xfer_tx.clone();
        let waker = self.waker.clone();
        let started = match (dir, folder) {
            (transfer::Dir::Down, false) => transfer::spawn_hotline_download(
                id, host, port, reference, transfer_size, file_size, waiting, local, resume_from, done, cancel, pause, out,
                waker,
            ),
            (transfer::Dir::Up, false) => transfer::spawn_hotline_upload(
                id, host, port, reference, local, resume_from, done, cancel, pause, out, waker,
            ),
            (transfer::Dir::Down, true) => transfer::spawn_hotline_folder_download(
                id, host, port, reference, transfer_size, items, local, done, cancel, pause, out, waker,
            ),
            (transfer::Dir::Up, true) => {
                transfer::spawn_hotline_folder_upload(id, host, port, reference, local, done, cancel, pause, out, waker)
            }
        };
        // A spawn failure has already been reported on the channel as a
        // `Failed`, so the row says it; nothing more to do here.
        let _ = started;
    }

    /// What a click in the transfers window meant.
    fn on_xfer_action(&mut self, ui: &mut Ui, act: xferwin::Action) {
        let win = xferwin::WIN;
        let mut note: Option<String> = None;
        match act {
            xferwin::Action::None => {}
            xferwin::Action::Close => {
                self.close_window(ui, win);
                return;
            }
            xferwin::Action::Status(t) => {
                xferwin::set_status(ui, win, &t);
                return;
            }
            // Opening a menu changes no transfer, so it takes neither the
            // refresh nor the note line at the foot of this function.
            xferwin::Action::Context { at, row, id } => {
                self.context = Some(Context::Transfer { id });
                ui.windows_mut()
                    .open_menu(win, at, menu::transfers_context_menu(row));
                return;
            }
            // Both halves of the stop, and the phase, are `Transfer::cancel`'s.
            xferwin::Action::Cancel(i) => match self.transfers.get_mut(i) {
                Some(t) => {
                    t.cancel();
                    note = Some(format!("cancelled {}", t.name));
                }
                None => note = Some("that transfer has gone".to_string()),
            },
            xferwin::Action::Retry(i) => {
                let resume = match self.transfers.get_mut(i) {
                    Some(t) => {
                        // The two `Arc`s are REPLACED here, not reset — a
                        // thread from the previous attempt may still be winding
                        // down and holding the old ones.
                        t.restart();
                        Some((t.name.clone(), t.resume_note()))
                    }
                    None => None,
                };
                note = Some(match resume {
                    None => "that transfer has gone".to_string(),
                    Some((name, how)) => match self.spawn_at(i) {
                        Ok(()) => format!("{name}: {how}"),
                        Err(why) => why,
                    },
                });
            }
            // Only what has finished: `xferwin::clear` keeps the running ones,
            // because a Clear that stopped a download would be a Cancel.
            xferwin::Action::Clear => {
                let n = xferwin::clear(&mut self.transfers);
                note = Some(match n {
                    0 => "nothing finished to clear".to_string(),
                    1 => "cleared 1 finished transfer".to_string(),
                    n => format!("cleared {n} finished transfers"),
                });
            }
        }
        xferwin::refresh(ui, win, &self.transfers);
        self.xfer_shown = xferwin::rows(&self.transfers);
        if let Some(note) = note {
            xferwin::set_status(ui, win, &note);
        }
    }

    // -------------------------------------------------------------------------
    // Identity
    // -------------------------------------------------------------------------

    /// What the settings file currently says about us, for the window to show.
    fn chosen(&self) -> identity::Chosen {
        identity::Chosen {
            name: self.settings.name.clone(),
            description: self.settings.description.clone(),
            foreground: self.settings.foreground,
            background: self.settings.background,
            // The window reads the picked picture out of its own module; this
            // field is what a `Chosen` carries on the way *back*.
            icon: None,
        }
    }

    /// What Apply, Save or the history box meant.
    fn on_identity_action(&mut self, ui: &mut Ui, act: identity::Action) {
        match act {
            identity::Action::None => {}
            identity::Action::Close => self.close_window(ui, identity::WIN),
            identity::Action::History(on) => {
                self.settings.history = on;
                let said = match self.settings.save() {
                    Err(e) => format!("settings save failed: {e}"),
                    Ok(()) if on => format!(
                        "conversations are kept in {}",
                        store::history_dir().display()
                    ),
                    Ok(()) => "conversations are no longer kept".to_string(),
                };
                identity::set_status(ui, &said);
            }
            identity::Action::Sounds(on) => {
                self.settings.sounds = on;
                let said = match self.settings.save() {
                    Err(e) => format!("settings save failed: {e}"),
                    // Played at once when it is turned ON, which is the only
                    // way to answer "is it working" without making somebody
                    // wait for somebody else to arrive.
                    Ok(()) if on => {
                        crate::sounds::play(crate::sounds::Effect::Message, true);
                        match crate::sounds::device() {
                            Some(d) => format!("sounds on, through {d}"),
                            None => "sounds on, but this machine has no player".to_string(),
                        }
                    }
                    Ok(()) => "sounds off".to_string(),
                };
                identity::set_status(ui, &said);
            }
            identity::Action::Apply { chosen, close } => {
                self.settings.name = chosen.name.clone();
                self.settings.description = chosen.description.clone();
                self.settings.foreground = chosen.foreground;
                self.settings.background = chosen.background;
                // Written on change, not at exit — `set_scale`'s reason: a
                // client that is killed must not lose what somebody just typed.
                let mut failed = self.settings.save().err();
                // The icon is a second file and a second failure. It is written
                // BEFORE the 100 goes out, so that a disk that refused it says
                // so on the same line rather than after everybody has already
                // seen the picture — and a `None` writes nothing at all rather
                // than deleting: `Chosen::icon` is `identity::picked`, which is
                // `None` only when there is no icon to store.
                if let Some(ic) = chosen.icon.as_ref() {
                    if let Err(e) = icon::store(ic) {
                        failed.get_or_insert(e);
                    }
                }
                // **Every live session at once.** That is what makes this
                // window global (`ids.rs`): there is one of us, and a name
                // changed on one connection and not the others is a person who
                // appears to be two people.
                let payload = identity::set_identity_payload(&chosen);
                let mut n = 0;
                for s in self.live() {
                    if self.send_raw(s, wiremsg::op::SET_IDENTITY, payload.clone()) {
                        n += 1;
                    }
                }
                // The failure wins the line if there was one: "saved" over the
                // top of "could not save" is the worse of the two lies.
                identity::set_status(
                    ui,
                    &match failed {
                        Some(e) => format!("settings save failed: {e}"),
                        None => format!("saved; sent to {}", Client::servers_word(n)),
                    },
                );
                if close {
                    self.close_window(ui, identity::WIN);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // The six windows the sidebar and the Commands menu open
    // -------------------------------------------------------------------------

    // -------------------------------------------------------------------------
    // The chat rooms (§6.8, §6.9, §7.6)
    // -------------------------------------------------------------------------

    /// Which room the window in front is showing, if it is showing one.
    ///
    /// **This, and not `Context`, is what a WINDOW MENU's commands act on.** A
    /// context menu leaves a `Context` behind; a window menu — the striped
    /// button in a title bar, where the vendor keeps `Clear Text` and
    /// `Invite Users To This Chat` — leaves nothing at all, so a command picked
    /// there would otherwise act on whatever list was second-clicked last,
    /// possibly in another window and another room.
    ///
    /// [`kdx_ui::window::WindowSet`] raises a window before it opens either
    /// kind of menu, so the window in front is the window whose menu is on
    /// screen — which makes this right for a context menu too, and is why
    /// `clear_chat` prefers it outright.
    fn focused_chat(&self, ui: &Ui) -> Option<(ServerId, u32)> {
        let id = ui.windows().active_window()?;
        // The one Chat window: its front tab is the chat a window-menu command
        // acts on — the tab equivalent of "the room whose window is in front".
        if id == ids::CHAT_WIN {
            return self.chat_tabs.get(self.chat_selected).map(|&(s, cid, _)| (s, cid));
        }
        let (s, block) = ids::block_of(id)?;
        match block {
            ids::Block::Server => Some((s, PUBLIC_CHAT)),
            ids::Block::Room(slot) => self.server(s)?.room_at(slot).map(|c| (s, c)),
            _ => None,
        }
    }

    /// Which server a room command acts on: the one whose window the menu was
    /// opened over, else the active one.
    ///
    /// The fallback is not laziness — `WindowSet::on_context` raises the window
    /// under the pointer before it opens its menu, so the two agree — but the
    /// context is preferred because a command picked from a *button* leaves no
    /// context behind and must still land on the right connection.
    fn context_server(&self) -> Option<ServerId> {
        self.context.as_ref().and_then(Context::server).or(self.active)
    }

    /// Open (or raise) one server's room list, and ask for the list.
    ///
    /// The order is `chat_rooms_window`'s: open the window, then send the 214.
    /// The window is on screen while the answer is in flight, so the person can
    /// see that something was asked rather than watching nothing happen.
    fn open_rooms(&mut self, ui: &mut Ui, s: ServerId) {
        if self.server(s).is_none() {
            self.status(ui, "not connected");
            return;
        }
        self.show(ui, Role::Rooms(s), move |c, ui, ev| {
            let st = c.server(s).expect("checked above");
            rooms::open(ui, st, ev)
        });
        self.ask_chat_list(ui, s);
    }

    /// 214 Get Chat List.
    ///
    /// Sent by hand after every change this client makes to the set of rooms,
    /// because **no 215 is ever pushed** — see `rooms.rs`'s module comment,
    /// which has the measurement.
    fn ask_chat_list(&mut self, ui: &mut Ui, s: ServerId) {
        if !self.send_cmd(s, NetCmd::RoomList) {
            rooms::set_status(ui, s, "not connected");
        }
    }

    /// Hand one command to a session's worker. False once the link is gone.
    fn send_cmd(&mut self, s: ServerId, cmd: NetCmd) -> bool {
        self.link(s).is_some_and(|l| l.send(cmd))
    }

    /// Open (or raise) one room's own window.
    ///
    /// The public room is NOT one of these — it lives in the server window, and
    /// asking for it raises that instead. Without this the client would have
    /// two windows for one transcript and a person would type into whichever
    /// was in front.
    fn open_room_window(&mut self, ui: &mut Ui, s: ServerId, cid: u32) {
        if cid == PUBLIC_CHAT {
            self.raise_server(ui, s);
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        // Already a tab? Bring it to the front rather than opening a second.
        if let Some(idx) = self
            .chat_tabs
            .iter()
            .position(|&(ts, tc, _)| ts == s && tc == cid)
        {
            chattabs::ensure_window(ui);
            self.replay(ui, s, cid);
            self.refresh_room_windows(ui, s);
            self.select_tab(ui, idx);
            return;
        }
        // The slot is allocated here and never reused within the run, so a
        // window cannot quietly become a different room after the first one was
        // deleted while its window was up.
        let Some(slot) = self.servers[i].room_slot_alloc(cid) else {
            self.status(
                ui,
                &format!(
                    "this connection has opened {} room windows this run, which is all the id \
                     space holds",
                    ids::MAX_ROOM_WINDOWS
                ),
            );
            return;
        };
        // Build the room's tab panel and add it to the one Chat window, then
        // bring it to the front. The panel keeps the per-slot widget ids, so
        // the event dispatch reaches it exactly as it did a window of its own.
        self.room_opened += 1;
        chattabs::ensure_window(ui);
        let panel = {
            let st = self.server(s).expect("checked above");
            chatwin::build_panel(ui, st, cid, slot)
        };
        chattabs::attach_panel(ui, panel);
        self.chat_tabs.push((s, cid, slot));
        let idx = self.chat_tabs.len() - 1;
        // History first, then draw: `replay` pushes rows into the room and
        // `refresh` copies them out, so the other order shows an empty tab
        // until the next event.
        self.replay(ui, s, cid);
        self.refresh_room_windows(ui, s);
        self.select_tab(ui, idx);
    }

    /// Make room-tab `idx` the front one: show its panel, clear its lamp, lay
    /// it out, and repaint the strip.
    fn select_tab(&mut self, ui: &mut Ui, idx: usize) {
        let Some(&(s, cid, _)) = self.chat_tabs.get(idx) else {
            return;
        };
        self.chat_selected = idx;
        self.chat_unread.remove(&(s, cid));
        // Coming to the front marks everything so far as read.
        let n = self
            .server(s)
            .and_then(|st| st.chats.get(&cid))
            .map(|r| r.rows.len())
            .unwrap_or(0);
        self.chat_seen.insert((s, cid), n);
        let tabs = self.chat_tab_list();
        chattabs::select(ui, &tabs, idx);
        chattabs::relayout(ui, &tabs, idx);
        // The front tab is which server the sidebar acts on — the tab
        // equivalent of "the connection whose window is in front".
        if self.server(s).is_some() {
            self.active = Some(s);
            self.refresh_sidebar(ui);
        }
    }

    /// The server whose tab is in front of the Chat window, if any.
    fn front_tab_server(&self) -> Option<ServerId> {
        self.chat_tabs.get(self.chat_selected).map(|&(s, _, _)| s)
    }

    /// The tabs, as [`chattabs`] wants them: a panel id, a label and a lamp for
    /// each open room, in tab order. Derived fresh so it cannot go stale.
    fn chat_tab_list(&self) -> Vec<chattabs::Tab> {
        let many = self.servers.len() > 1;
        self.chat_tabs
            .iter()
            .map(|&(s, cid, slot)| {
                // A server's public chat is labelled by the board's name (the
                // window the user used to check); a named room by its own name.
                let (panel_id, name) = if cid == PUBLIC_CHAT {
                    let name = self
                        .server(s)
                        .map(|st| {
                            if st.name.is_empty() {
                                st.host.clone()
                            } else {
                                st.name.clone()
                            }
                        })
                        .unwrap_or_default();
                    (ids::server_win(s), name)
                } else {
                    let name = self.server(s).map(|st| st.room_name(cid)).unwrap_or_default();
                    (ids::room_win(s, slot), name)
                };
                // The host is added only when there is more than one connection,
                // the same rule `pm` uses to tell two people of the same name
                // apart across servers.
                let label = if many {
                    let host = self.server(s).map(|st| st.host.clone()).unwrap_or_default();
                    format!("{name} @{host}")
                } else {
                    name
                };
                chattabs::Tab {
                    panel_id,
                    label,
                    unread: self.chat_unread.contains(&(s, cid)),
                }
            })
            .collect()
    }

    /// An event that belongs to the Chat window's own frame: a tab click or a
    /// resize. A child room widget inside it never reaches here — its id routes
    /// by `server_of` — so this is only the strip and the window.
    fn on_chat_tabs_event(&mut self, ui: &mut Ui, e: &Event) -> bool {
        if let Some(idx) = chattabs::on_tab_event(e) {
            self.select_tab(ui, idx);
            return true;
        }
        match &e.kind {
            EventKind::WindowResized => {
                let tabs = self.chat_tab_list();
                let sel = self.chat_selected.min(tabs.len().saturating_sub(1));
                chattabs::relayout(ui, &tabs, sel);
                true
            }
            // Looking at the Chat window makes its front tab's server the
            // active one — the sidebar acts on it, as it did on a raised server
            // window.
            EventKind::WindowActivated => {
                if let Some(s) = self.front_tab_server() {
                    if self.server(s).is_some() {
                        self.active = Some(s);
                        self.refresh_sidebar(ui);
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// 202 Join Chat, and open the room's window.
    ///
    /// The window is opened **before** the 203 comes back, which is
    /// `chat_join_selected`'s order: the 203 is what fills in the membership,
    /// and a window that appears only once the server has answered looks like a
    /// click that did nothing.
    fn join_chat(&mut self, ui: &mut Ui, s: ServerId, cid: u32) {
        let ok = self
            .link(s)
            .is_some_and(|l| l.send(NetCmd::Join { chat_id: cid }));
        if !ok {
            rooms::set_status(ui, s, "not connected");
            return;
        }
        self.open_room_window(ui, s, cid);
        let name = self
            .server(s)
            .map(|st| st.room_name(cid))
            .unwrap_or_default();
        self.say(ui, s, cid, &format!("* joining {name} (chat {cid}) *"), false);
        self.refresh_room_windows(ui, s);
    }

    /// 204 Leave Chat, close the window, and forget the transcript.
    ///
    /// `chat_leave`, ported including its refusal of the public room and its
    /// three consequences: the room leaves `chats`, so `joined` is false and
    /// the room list stops offering Leave for it; the window is closed, which
    /// takes the registry entry with it; and the replay flag is cleared, so
    /// re-joining replays the history again rather than showing an empty log.
    fn leave_chat(&mut self, ui: &mut Ui, s: ServerId, cid: u32) {
        if cid == PUBLIC_CHAT {
            rooms::set_status(ui, s, "the public room cannot be left");
            return;
        }
        let ok = self
            .link(s)
            .is_some_and(|l| l.send(NetCmd::Leave { chat_id: cid }));
        if !ok {
            rooms::set_status(ui, s, "not connected");
            return;
        }
        // Drop the room's tab. If it was the last one the Chat window closes;
        // otherwise an adjacent tab comes to the front.
        if let Some(idx) = self
            .chat_tabs
            .iter()
            .position(|&(ts, tc, _)| ts == s && tc == cid)
        {
            let (_, _, slot) = self.chat_tabs.remove(idx);
            self.chat_unread.remove(&(s, cid));
            if chattabs::remove_panel(ui, ids::room_win(s, slot)) {
                self.close_window(ui, ids::CHAT_WIN);
                self.chat_selected = 0;
            } else {
                let sel = self.chat_selected.min(self.chat_tabs.len().saturating_sub(1));
                self.select_tab(ui, sel);
            }
        }
        if let Some(i) = self.servers.iter().position(|x| x.id == s) {
            self.servers[i].chats.remove(&cid);
        }
        self.replayed.remove(&(s, cid));
        self.refresh_rooms(ui, s);
        let name = self
            .server(s)
            .map(|st| st.room_name(cid))
            .unwrap_or_default();
        rooms::set_status(ui, s, &format!("left {name}"));
    }

    /// Open the new-room box on one server.
    fn open_new_room(&mut self, ui: &mut Ui, s: ServerId) {
        if self.server(s).is_none() {
            self.status(ui, "not connected");
            return;
        }
        // NOT through `show`: these three boxes are re-opened on a different
        // subject all the time, and `show` would raise the one that is up
        // rather than re-target it. Each `open_*` closes the previous box
        // itself, which is `newspost::open`'s arrangement.
        let mut ev = Vec::new();
        let win = rooms::open_new(ui, s, &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(Role::NewRoom, win);
    }

    /// Open the topic box on one room.
    fn open_topic(&mut self, ui: &mut Ui, s: ServerId, cid: u32) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            self.status(ui, "not connected");
            return;
        };
        let mut ev = Vec::new();
        let win = rooms::open_topic(ui, &self.servers[i], cid, &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(Role::ChatTopic, win);
    }

    /// Open the invite box, either way round — see [`rooms::InviteWhat`].
    fn open_invite(&mut self, ui: &mut Ui, s: ServerId, what: rooms::InviteWhat) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            self.status(ui, "not connected");
            return;
        };
        let mut ev = Vec::new();
        let win = rooms::open_invite(ui, &self.servers[i], what, &mut ev);
        self.scratch.append(&mut ev);
        self.registry.remember(Role::ChatInvite, win);
    }

    /// What the room list asked for.
    fn on_rooms_action(&mut self, ui: &mut Ui, s: ServerId, act: rooms::Action) {
        match act {
            rooms::Action::None => {}
            rooms::Action::Status(t) => rooms::set_status(ui, s, &t),
            rooms::Action::Refresh => self.ask_chat_list(ui, s),
            rooms::Action::Join(cid) => self.join_chat(ui, s, cid),
            rooms::Action::Leave(cid) => self.leave_chat(ui, s, cid),
            rooms::Action::New => self.open_new_room(ui, s),
            rooms::Action::Context { at, room } => {
                let joined = room
                    .and_then(|c| self.server(s).and_then(|st| st.chats.get(&c)))
                    .is_some_and(|r| r.joined);
                let public = room == Some(PUBLIC_CHAT);
                self.context = Some(Context::Room { server: s, room });
                // `rooms_context_menu` takes an `Option<usize>` only to say
                // "was a row hit"; the identity travels in `Context::Room`.
                let items = menu::rooms_context_menu(room.map(|_| 0), joined, public);
                ui.windows_mut().open_menu(ids::rooms_win(s), at, items);
            }
        }
    }

    /// What one room's window asked for.
    fn on_room_action(&mut self, ui: &mut Ui, s: ServerId, slot: usize, act: chatwin::Action) {
        match act {
            chatwin::Action::None => {}
            chatwin::Action::Status(t) => chatwin::set_status(ui, s, slot, &t),
            chatwin::Action::Send { chat_id, body } => self.send_chat(ui, s, chat_id, &body),
            chatwin::Action::Rooms => self.open_rooms(ui, s),
            chatwin::Action::Topic(cid) => self.open_topic(ui, s, cid),
            chatwin::Action::Invite(cid) => {
                self.open_invite(ui, s, rooms::InviteWhat::Room(cid))
            }
            chatwin::Action::Leave(cid) => self.leave_chat(ui, s, cid),
            chatwin::Action::ChatContext {
                at,
                chat_id,
                row,
                line,
            } => {
                let items = menu::chat_context_menu(row, line.as_deref());
                self.context = Some(Context::Chat {
                    server: s,
                    chat: chat_id,
                    line,
                });
                ui.windows_mut()
                    .open_menu(ids::room_win(s, slot), at, items);
            }
            // A member row. A double-click arrives here with `at` at the origin
            // and a row in hand — `menu::open_menu` would put a popup in the
            // corner of the window, so a double-click writes to the person
            // instead, which is `_chat_member_message`.
            chatwin::Action::MemberContext { at, row, user } => {
                self.context = Some(Context::User { server: s, user });
                if at == Point::new(0, 0) {
                    if let Some(uid) = user {
                        self.open_pm(ui, s, uid);
                    }
                    return;
                }
                ui.windows_mut().open_menu(
                    ids::room_win(s, slot),
                    at,
                    menu::user_context_menu(row),
                );
            }
        }
    }

    /// What one of the three boxes asked for.
    ///
    /// Each of them closes itself on success, which is what every dialog in
    /// this client does; a refusal keeps the window up with the reason on its
    /// own message line, so that what was typed is still there to be corrected.
    fn on_dialog_action(&mut self, ui: &mut Ui, act: rooms::DialogAction) {
        let command = act.command();
        match act {
            rooms::DialogAction::None => {}
            rooms::DialogAction::Close(win) => self.close_window(ui, win),
            rooms::DialogAction::Create { server, name, .. } => {
                let Some(cmd) = command else { return };
                if !self.send_cmd(server, cmd) {
                    self.status(ui, "not connected");
                    return;
                }
                self.close_window(ui, ids::NEW_ROOM_WIN);
                self.status(ui, &format!("asked for a room called {name}"));
                // **A 217 does not produce a 215**, so the new room would never
                // appear without this. `chat_create_window` waits 0.8 s and
                // then asks; asking on the acknowledgement would be better
                // still, and asking now is both sooner than the timer and not a
                // race — a stock server assigns the id before it answers.
                self.ask_chat_list(ui, server);
            }
            // 201, and then a 214: a 221 Chat Deleted goes to the room's
            // MEMBERS and to nobody else (§7.6), so a client that was not in it
            // learns nothing from the wire and would go on listing a room that
            // is gone.
            rooms::DialogAction::DeleteRoom { server, chat_id } => {
                let Some(cmd) = command else { return };
                if !self.send_cmd(server, cmd) {
                    self.status(ui, "not connected");
                    return;
                }
                self.close_window(ui, ids::ROOM_DELETE_WIN);
                self.status(ui, &format!("deleting room {chat_id}…"));
                self.ask_chat_list(ui, server);
            }
            // A 200 is empty and the room it makes is named by the token in its
            // 216, so the person to invite is remembered until that lands —
            // by the KDX worker, which is the one thing that sees the 216.
            rooms::DialogAction::PrivateChat { server, user_id } => {
                let Some(cmd) = command else { return };
                if !self.send_cmd(server, cmd) {
                    self.status(ui, "not connected");
                    return;
                }
                let who = self
                    .server(server)
                    .map(|st| st.user_name(user_id))
                    .unwrap_or_else(|| format!("user {user_id}"));
                self.status(ui, &format!("making a private room for {who}…"));
            }
            rooms::DialogAction::SetTopic { server, chat_id, .. } => {
                let Some(cmd) = command else { return };
                if !self.send_cmd(server, cmd) {
                    self.status(ui, "not connected");
                    return;
                }
                self.close_window(ui, ids::TOPIC_WIN);
                // Nothing is written into the transcript here: a 209 produces a
                // 210 to every member INCLUDING the setter, so a local echo
                // would show the change twice. `kdx_gui.py::chat_topic_window`
                // writes its own line and does show it twice.
                let _ = chat_id;
            }
            rooms::DialogAction::Invite {
                server,
                chat_id,
                users,
            } => {
                let Some(cmd) = command else { return };
                if !self.send_cmd(server, cmd) {
                    self.status(ui, "not connected");
                    return;
                }
                self.close_window(ui, ids::INVITE_WIN);
                // 211 is answered with SILENCE — no reply to the inviter, and a
                // user id that does not exist is ignored just as silently
                // (`captures/rust15/c2-invite.txt`). So this line is the only
                // sign the person gets, and it says what was asked rather than
                // what happened.
                let who = self
                    .server(server)
                    .map(|st| {
                        users
                            .iter()
                            .map(|u| st.user_name(*u))
                            .collect::<Vec<_>>()
                            .join(", ")
                    })
                    .unwrap_or_default();
                let room = self
                    .server(server)
                    .map(|st| st.room_name(chat_id))
                    .unwrap_or_default();
                self.say_in_room(
                    ui,
                    server,
                    chat_id,
                    &format!("invited {who} to {room} — 211 is not answered either way"),
                );
            }
        }
    }

    /// `Join`, from the room list's context menu.
    fn chat_join_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::Room { server, room }) = self.context.clone() else {
            return;
        };
        match room {
            Some(cid) => self.join_chat(ui, server, cid),
            None => rooms::set_status(ui, server, "nothing under the pointer to join"),
        }
    }

    /// `Leave`, from the room list's context menu or a room window's own menu.
    fn chat_leave_from_context(&mut self, ui: &mut Ui) {
        // The room list's menu names a room outright; everywhere else the
        // command came off a chat window's own menu, and the window in front is
        // the one whose menu it was — see `focused_chat`.
        if let Some(Context::Room { server, room: Some(cid) }) = self.context.clone() {
            self.leave_chat(ui, server, cid);
            return;
        }
        if let Some((s, cid)) = self.focused_chat(ui) {
            self.leave_chat(ui, s, cid);
        }
    }

    /// `Set Topic…`, from either menu.
    fn chat_topic_from_context(&mut self, ui: &mut Ui) {
        match self.context.clone() {
            Some(Context::Room { server, room: Some(cid) }) => {
                self.open_topic(ui, server, cid);
                return;
            }
            Some(Context::Room { server, room: None }) => {
                rooms::set_status(ui, server, "select a room first");
                return;
            }
            _ => {}
        }
        match self.focused_chat(ui) {
            Some((s, cid)) => self.open_topic(ui, s, cid),
            None => match self.active {
                Some(s) => self.open_topic(ui, s, PUBLIC_CHAT),
                None => self.status(ui, "not connected"),
            },
        }
    }

    /// `Invite…`, from either direction — a person from the user list, or a
    /// room from that room's window.
    fn chat_invite_from_context(&mut self, ui: &mut Ui) {
        // A person picked in the user list wins: that is the one direction
        // where the subject is not a room, and `Invite To Chat…` on a user row
        // is what the vendor's own User List window offers.
        match self.context.clone() {
            Some(Context::User { server, user: Some(uid) }) => {
                self.open_invite(ui, server, rooms::InviteWhat::User(uid));
                return;
            }
            Some(Context::User { server, user: None }) => {
                serverwin::set_status(ui, server, "select somebody to invite");
                return;
            }
            Some(Context::Room { server, room: Some(cid) }) => {
                self.open_invite(ui, server, rooms::InviteWhat::Room(cid));
                return;
            }
            _ => {}
        }
        match self.focused_chat(ui) {
            Some((s, cid)) => self.open_invite(ui, s, rooms::InviteWhat::Room(cid)),
            None => match self.active {
                Some(s) => self.open_invite(ui, s, rooms::InviteWhat::Room(PUBLIC_CHAT)),
                None => self.status(ui, "not connected"),
            },
        }
    }

    /// The inbox: every conversation, on every server.
    fn open_messages(&mut self, ui: &mut Ui) {
        self.show(ui, Role::Messages, |c, ui, ev| {
            pm::open_inbox(ui, &c.servers, ev)
        });
    }

    /// Every transfer, up and down, on every server.
    fn open_transfers(&mut self, ui: &mut Ui) {
        self.show(ui, Role::Transfers, |c, ui, ev| {
            xferwin::open(ui, &c.transfers, ev)
        });
        // What the window is now showing, so `poll_transfers` compares against
        // the truth from its very first tick.
        self.xfer_shown = xferwin::rows(&self.transfers);
    }

    /// The active server's file browser — per server, because the Python's one
    /// `self.path` for every connection is how a 401 from a background server
    /// overwrites the folder you are looking at (§5.1).
    fn open_files(&mut self, ui: &mut Ui) {
        let Some(s) = self.active else {
            self.status(ui, "not connected");
            return;
        };
        if self.server(s).is_none() {
            self.status(ui, "not connected");
            return;
        }
        self.show(ui, Role::Files(s), |c, ui, ev| {
            match c.servers.iter().position(|x| x.id == s) {
                Some(i) => files::open(ui, &c.servers[i], ev),
                // Unreachable — checked a line above — and an id in the right
                // block is still better than a panic.
                None => ids::files_win(s),
            }
        });
        // A browser that opens showing nothing until you press Refresh is a
        // browser that looks broken. The folder is whichever one this server
        // was standing in, which is empty on the first open and is where you
        // left it on the second.
        let path = self.server(s).map(|st| st.path.clone()).unwrap_or_default();
        self.browse(ui, s, path);
    }

    /// The newsgroup tree, which spans servers because that is what a tree is
    /// for.
    fn open_news(&mut self, ui: &mut Ui) {
        let fresh = self.registry.win(ui, Role::News).is_none();
        self.show(ui, Role::News, |c, ui, ev| {
            let view: Vec<&ServerState> = c.servers.iter().collect();
            news::open(ui, &view, ev)
        });
        if fresh {
            // *"605 to every live server — the Refresh button, and the window's
            // opening."* Only on a fresh open: raising a window that is already
            // up must not re-ask every server on screen.
            self.on_news_action(ui, news::Action::RefreshAll);
        } else {
            self.refresh_news(ui);
        }
    }

    /// Our own name, colours and icon.
    fn open_identity(&mut self, ui: &mut Ui) {
        self.show(ui, Role::Identity, |c, ui, ev| {
            let now = c.chosen();
            let history = c.settings.history;
            let sounds = c.settings.sounds;
            identity::open(ui, &now, history, sounds, ev)
        });
    }

    /// `Send Message…` from the user list's context menu.
    ///
    /// The person is read out of [`Client::context`] and not out of the event:
    /// `EventKind::MenuPicked` carries the **popup's** id, so by the time this
    /// runs there is no user, no row and no server in the event at all. That is
    /// the whole reason `Context` exists.
    fn send_message_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::User { server, user }) = self.context.clone() else {
            self.status(ui, "open that menu over a name in the user list");
            return;
        };
        let Some(uid) = user else {
            serverwin::set_status(ui, server, "no user under the pointer to write to");
            return;
        };
        // A server will happily deliver a 300 addressed to your own id and the
        // reply arrives from you — `pm::choose_target`'s `others` filter, at
        // the other door into the same window.
        if self.me(server) == Some(uid) {
            serverwin::set_status(ui, server, "that row is you — pick somebody else to write to");
            return;
        }
        self.open_pm(ui, server, uid);
    }

    // -------------------------------------------------------------------------
    // The five context menus, acted on
    // -------------------------------------------------------------------------
    //
    // Each of these begins by taking its subject out of `self.context`, and
    // that is the whole reason `Context` exists: a menu pick arrives with the
    // POPUP's id in it. The `let ... else { return }` shape is deliberate —
    // there is exactly one way to reach these arms, and it is a menu this file
    // opened after storing the matching context. A stored context of the wrong
    // KIND means the popup was built somewhere it should not have been, which
    // is a bug to see in the code rather than a sentence to invent at runtime.

    /// `Open` from the browser's menu: descend into the folder it was opened
    /// on.
    ///
    /// The path comes out of the context, not out of `ServerState`: a 401 may
    /// have moved the browser between the second-click and the pick, and
    /// descending from wherever it stands NOW would ask for a folder nobody
    /// clicked.
    fn file_open_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::File {
            server,
            path,
            item: Some(hit),
        }) = self.context.clone()
        else {
            return;
        };
        self.browse(ui, server, files::child(&path, &hit.name));
    }

    /// The frames `fileops`'s windows wait for: 453, 451, and the type-1 that
    /// answers a write.
    ///
    /// # Why a write's ACK is what re-lists the browser
    ///
    /// §7.3 records **no reply** for 402, 403, 405, 407 or 411 — it confirmed
    /// all five by looking at the share afterwards — so a client cannot know
    /// the work is done until the server says something, and re-listing at the
    /// moment of sending would race the write. The type-1 is the first thing
    /// that can be true, and §7.10 puts the opcode it answers at `+0x04`, so
    /// this can tell one write's ack from another's — and from the ack of the
    /// 100 every session sends at login, which is the trap `fileops_live`'s
    /// own harness fell into.
    ///
    /// `kdxd` also PUSHES a fresh 401 after a write, which arrives on its own
    /// and updates the listing through `state::apply` like any other. That
    /// makes this re-list redundant against our own server and not against a
    /// vendor one, where §7.3 says nothing about a push either.
    fn apply_fileops_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        match msgtype {
            netfiles::op::FILE_SEARCH_R => {
                // A 453 for a connection the window is not pointed at is
                // dropped: two servers can both be searched, and the results of
                // one must not appear under the other's name.
                if fileops::searching() != Some(s) {
                    return;
                }
                let Some((count, hits)) = netfiles::parse_file_search_reply(payload) else {
                    fileops::set_message(ui, ids::FILE_SEARCH_WIN, "that 453 did not parse");
                    return;
                };
                self.search_hits = hits;
                fileops::show_results(ui, &self.search_hits);
                let shown = self.search_hits.len();
                fileops::set_message(
                    ui,
                    ids::FILE_SEARCH_WIN,
                    &if shown as u32 == count {
                        format!(
                            "{shown} hit{}",
                            if shown == 1 { "" } else { "s" }
                        )
                    } else {
                        // The count and the walk disagreeing is the shape a
                        // missing 4-byte pad makes (§7.9), and it is worth
                        // saying out loud rather than showing a short list as
                        // if it were the whole answer.
                        format!("{shown} of the {count} hits the reply claims — the walk stopped early")
                    },
                );
            }
            netfiles::op::GENERATE_CATALOG_PROGRESS => {
                if fileops::searching() != Some(s) {
                    return;
                }
                // §7.9: a `u32be` state and a `u32be` COUNT of items, not a
                // percentage — there is no total to divide by, so this reports
                // the count and whether it has finished and draws no bar.
                let (state, items) = (
                    kdx_net::messages::be32(payload, 0).unwrap_or(0),
                    kdx_net::messages::be32(payload, 4).unwrap_or(0),
                );
                fileops::set_message(
                    ui,
                    ids::FILE_SEARCH_WIN,
                    &if state == 0 {
                        format!("building the catalog — {items} so far")
                    } else {
                        format!("catalog ready: {items} item{}", if items == 1 { "" } else { "s" })
                    },
                );
            }
            1 => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                let verb = match err.opcode {
                    netfiles::op::CREATE_FOLDER => "create that folder",
                    netfiles::op::SET_FILE_INFO => "rename it",
                    netfiles::op::MOVE => "move it",
                    netfiles::op::CREATE_ALIAS => "alias it",
                    netfiles::op::MOVE_TO_TRASH => "delete it",
                    netfiles::op::FILE_SEARCH => "search",
                    netfiles::op::GENERATE_CATALOG => "build a catalog",
                    _ => return,
                };
                if err.ok() {
                    if err.opcode != netfiles::op::FILE_SEARCH
                        && err.opcode != netfiles::op::GENERATE_CATALOG
                    {
                        let path = self.server(s).map(|st| st.path.clone()).unwrap_or_default();
                        self.browse(ui, s, path);
                    }
                    return;
                }
                // §7.10's `1/20` is the two privilege tables and says nothing
                // about which — `fileops::denied_note` is that sentence, and
                // `captures/rust21` is why it does not blame the account.
                let line = if (err.major, err.minor) == (1, 20) {
                    fileops::denied_note(verb)
                } else {
                    format!(
                        "the server would not {verb}: {}",
                        kdx_net::messages::error_name(err.major, err.minor)
                            .unwrap_or("no reason given")
                    )
                };
                if err.opcode == netfiles::op::FILE_SEARCH
                    || err.opcode == netfiles::op::GENERATE_CATALOG
                {
                    fileops::set_message(ui, ids::FILE_SEARCH_WIN, &line);
                } else {
                    // **Into STATE, not into the widget.** The browser's
                    // status label is rewritten from `ServerState` on every
                    // redraw — `state.rs`'s rule that widgets are written only
                    // from state — so a line poked straight into it lived until
                    // the next frame and then became "waiting for the server's
                    // 105" again, which is a true sentence about something else
                    // entirely. That is what the first wiring of this did.
                    if let Some(st) = self.servers.iter_mut().find(|x| x.id == s) {
                        st.fileop_note = Some(line.clone());
                    }
                    self.status(ui, &line);
                }
            }
            _ => {}
        }
    }

    /// Which of `fileops`'s forms a menu pick opens.
    ///
    /// One function serves all five because they differ only in which form and
    /// which of `Context::File`'s two halves they need — and the check that
    /// there IS an item under the menu is the same check four times over.
    fn file_form_from_context(&mut self, ui: &mut Ui, which: FileForm) {
        let Some(Context::File { server, path, item }) = self.context.clone() else {
            return;
        };
        // New Folder acts on the FOLDER and needs no item; the other four act
        // on an item and are not offered without one (`files_context_menu`
        // only adds them when the click landed on a row), so a missing one
        // here is a listing that changed and is said rather than swallowed.
        if which != FileForm::NewFolder && item.is_none() {
            self.status(ui, "that item is no longer in the listing");
            return;
        }
        let mut ev = Vec::new();
        match (which, item) {
            (FileForm::NewFolder, _) => {
                fileops::open_name(ui, server, &path, None, &mut ev);
            }
            (FileForm::Rename, Some(hit)) => {
                fileops::open_name(ui, server, &path, Some(&hit.name), &mut ev);
            }
            (FileForm::Move, Some(hit)) => {
                fileops::open_dest(ui, server, &path, &hit.name, false, &mut ev);
            }
            (FileForm::Alias, Some(hit)) => {
                fileops::open_dest(ui, server, &path, &hit.name, true, &mut ev);
            }
            (FileForm::Delete, Some(hit)) => {
                fileops::open_delete(ui, server, &path, &hit.name, hit.is_folder, &mut ev);
            }
            // **A folder is not a program.** The menu does not offer this on
            // one, and this refuses it anyway: the two checks are a menu and a
            // handler apart, and a listing can change between them.
            (FileForm::Launch, Some(hit)) if hit.is_folder => {
                self.status(ui, "a folder cannot be run");
                return;
            }
            (FileForm::Launch, Some(hit)) => {
                // A 420 carries the item's OWN full path (§7.11), so it is
                // built here from the folder plus the name rather than being
                // handed a parent the way the other four are.
                let mut full = path.clone();
                full.push(hit.name.clone());
                let where_from = match self.server(server) {
                    Some(st) => format!("on {}:{}", st.host, st.port),
                    None => "on the server".to_string(),
                };
                fileops::open_launch(ui, server, &full, &where_from, &mut ev);
            }
            _ => return,
        }
        self.scratch.append(&mut ev);
    }

    /// `Search Files…` from the browser's menu, or from anywhere with a
    /// connection.
    fn file_search_from_context(&mut self, ui: &mut Ui) {
        let server = match self.context.clone() {
            Some(Context::File { server, .. }) => Some(server),
            _ => self.active,
        };
        let Some(server) = server else {
            self.status(ui, "connect to a server first");
            return;
        };
        let mut ev = Vec::new();
        fileops::open_search(ui, server, &mut ev);
        self.scratch.append(&mut ev);
    }

    /// `Kick / Ban…` on the user the menu was opened over.
    fn open_kick_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::User {
            server,
            user: Some(user_id),
        }) = self.context.clone()
        else {
            self.status(ui, "that row is no longer there");
            return;
        };
        let name = self
            .server(server)
            .map(|st| st.user_name(user_id))
            .unwrap_or_else(|| format!("user {user_id}"));
        let mut ev = Vec::new();
        admin::open_kick(ui, server, user_id, &name, &mut ev);
        self.scratch.append(&mut ev);
    }

    /// The two administrative forms that act on the server rather than on a
    /// row, so neither needs a `Context`.
    fn open_admin_form(&mut self, ui: &mut Ui, which: AdminForm) {
        let Some(server) = self.active else {
            self.status(ui, "connect to a server first");
            return;
        };
        let mut ev = Vec::new();
        match which {
            AdminForm::Broadcast => admin::open_broadcast(ui, server, &mut ev),
            AdminForm::EmptyTrash => admin::open_empty_trash(ui, server, &mut ev),
            AdminForm::Password => admin::open_password(ui, server, &mut ev),
            AdminForm::Settings => admin::open_settings(ui, server, &mut ev),
        };
        self.scratch.append(&mut ev);
    }

    /// One event in one of `admin`'s three forms.
    fn on_admin_event(&mut self, ui: &mut Ui, e: &Event) {
        let action = admin::on_event(ui, e);
        if let admin::Action::Close(win) = action {
            let mut ev = Vec::new();
            ui.windows_mut().close_window(win, &mut ev);
            self.scratch.append(&mut ev);
            return;
        }
        let (Some(server), Some((msgtype, payload))) = (action.server(), action.request()) else {
            return;
        };
        // What to say, worked out before the action is consumed.
        let note = match &action {
            admin::Action::Kick { req, name, .. } => Some(if req.ban_seconds != 0 {
                format!(
                    "disconnecting {name:?} and banning the address for {}s",
                    req.ban_seconds
                )
            } else {
                format!("disconnecting {name:?}")
            }),
            admin::Action::Broadcast { .. } => Some("broadcast sent".to_string()),
            admin::Action::EmptyTrash { .. } => Some("emptying the trash…".to_string()),
            _ => None,
        };
        if !self.send_raw(server, msgtype, payload) {
            self.status(ui, "not connected");
            return;
        }
        let mut ev = Vec::new();
        for win in [ids::KICK_WIN, ids::BROADCAST_WIN, ids::EMPTY_TRASH_WIN] {
            ui.windows_mut().close_window(win, &mut ev);
        }
        self.scratch.append(&mut ev);
        if let Some(note) = note {
            self.status(ui, &note);
        }
    }

    /// Open the §7.8 Folder Access editor, and fill it.
    ///
    /// Two requests go out at once: a **1106** for the items and a **505** for
    /// the account class names, because the grid is indexed by class and a
    /// window that showed fifteen check boxes over "class 3" with no name for
    /// class 3 would be asking somebody to grant privileges to a number.
    /// `newsgroup.rs` sends the same pair for the same reason, and both are
    /// gated on bits only an administrator holds — so an account that cannot
    /// have this window cannot half-open it either.
    fn open_folder_access(&mut self, ui: &mut Ui) {
        let Some(server) = self.active else {
            self.status(ui, "connect to a server first");
            return;
        };
        let mut ev = Vec::new();
        folderacl::open(ui, server, &mut ev);
        self.scratch.append(&mut ev);
        self.send_raw(server, netfolder::op::GET_LIST, Vec::new());
        self.send_raw(server, Client::GET_ACCOUNT_CLASS_LIST, Vec::new());
    }

    /// One event in the Folder Access editor.
    fn on_folderacl_event(&mut self, ui: &mut Ui, e: &Event) {
        let action = folderacl::on_event(ui, e);
        if action == folderacl::Action::Close {
            let mut ev = Vec::new();
            ui.windows_mut().close_window(ids::FOLDER_ACL_WIN, &mut ev);
            self.scratch.append(&mut ev);
            return;
        }
        let (Some(server), Some((msgtype, payload))) = (action.server(), action.request()) else {
            return;
        };
        if !self.send_raw(server, msgtype, payload) {
            folderacl::set_status(ui, "not connected");
        }
    }

    /// The 216 that finishes a `Invite To New Chat`.
    ///
    /// # Why this needs a pending slot at all
    ///
    /// §7.6's 200 Create Private Chat carries **no payload**, so the request
    /// says nothing about who it was for; the 216 that answers it names the
    /// room and nothing else. The two are joined by the fact that this client
    /// sent one and is waiting — which is why only one may be in flight.
    ///
    /// The room reference for the 211 is the `u32be` at `+0x08` of the 216 —
    /// the first word of the chat's 8-byte token, which is what
    /// `ChatWindowInfo::chat_id` carries and **not** a chat id from a 215.
    /// The frames the Folder Access editor waits for.
    fn apply_folderacl_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        if folderacl::server() != Some(s) || !folderacl::is_open(ui) {
            return;
        }
        match msgtype {
            netfolder::op::LIST => match netfolder::parse_folder_access_list(payload) {
                Some((count, items)) => {
                    if count as usize != items.len() {
                        // The count and the walk disagreeing is a desynchronised
                        // record stride, and showing the prefix as if it were
                        // the whole table would hide half the ACL.
                        folderacl::set_status(
                            ui,
                            &format!(
                                "{} of the {count} items the reply claims — the walk stopped early",
                                items.len()
                            ),
                        );
                    }
                    folderacl::set_items(ui, items);
                }
                None => folderacl::set_status(ui, "that 1107 did not parse"),
            },
            netfolder::op::INFO => match netfolder::parse_folder_access_info(payload) {
                Some(item) => folderacl::set_record(ui, item),
                None => folderacl::set_status(ui, "that 1104 did not parse"),
            },
            netfolder::op::DELETED => {
                // §7.8: 1101 is answered by a 1102 carrying the id that went.
                // Re-list rather than guessing at the table's new shape.
                self.send_raw(s, netfolder::op::GET_LIST, Vec::new());
                folderacl::set_status(ui, "deleted");
            }
            // The 506 that names the classes — the same reply `newsgroup.rs`
            // reads, parsed by the same function, because two parsers for one
            // record is how they drift.
            Client::GET_ACCOUNT_CLASS_LIST_REPLY => {
                let names = newsgroup::parse_class_names(payload);
                folderacl::set_classes(ui, names);
            }
            1 => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                let what = match err.opcode {
                    netfolder::op::GET_LIST => "list the folder-access table",
                    netfolder::op::GET => "read that item",
                    netfolder::op::CREATE => "create that item",
                    netfolder::op::SET => "save that item",
                    netfolder::op::DELETE => "delete that item",
                    _ => return,
                };
                if err.ok() {
                    // A 1100 or an 1105 is acked and answered by nothing else,
                    // so the ack is when to re-list: §7.8's table calls it
                    // "success, list refresh".
                    if matches!(err.opcode, netfolder::op::CREATE | netfolder::op::SET) {
                        self.send_raw(s, netfolder::op::GET_LIST, Vec::new());
                        folderacl::set_status(ui, "saved");
                    }
                    return;
                }
                folderacl::set_status(
                    ui,
                    &match (err.major, err.minor) {
                        (3, 103) => "there is no item by that name".to_string(),
                        // §7.8 measured byte 3 `0x10` as the gate, and the stock
                        // bitmaps set it in Administrator only — so this is
                        // "you are not an administrator" far more often than it
                        // is anything else, and saying which bit is more use
                        // than "access denied".
                        (1, 20) => format!(
                            "the server would not let you {what}: the folder-access                              privilege is §7.5's byte 3 0x10, which only the                              Administrator class holds on a stock server"
                        ),
                        (a, b) => format!(
                            "the server would not let you {what}: {}",
                            kdx_net::messages::error_name(a, b).unwrap_or("no reason given")
                        ),
                    },
                );
            }
            _ => {}
        }
    }

    /// `Get Info` from either menu — a 409 for an item, a 152 for a person.
    ///
    /// **Which frame goes out follows from `Context` and not from the action**,
    /// because the vendor has one menu entry for both and so do we. The two
    /// menus that carry it are the browser's and the user list's, and the shell
    /// is holding whichever one was opened.
    fn get_info_from_context(&mut self, ui: &mut Ui) {
        let subject = match self.context.clone() {
            Some(Context::File {
                server,
                path,
                item: Some(hit),
            }) => Some((
                info::Subject::File {
                    server,
                    path: files::child(&path, &hit.name),
                },
                format!("asking about {:?}…", text::clip(&hit.name, text::CLIP_CELL)),
            )),
            Some(Context::User {
                server,
                user: Some(user_id),
            }) => {
                let who = self
                    .server(server)
                    .map(|st| st.user_name(user_id))
                    .unwrap_or_else(|| format!("user {user_id}"));
                Some((
                    info::Subject::User { server, user_id },
                    format!("asking about {:?}…", text::clip(&who, text::CLIP_CELL)),
                ))
            }
            // The menus only offer this over a row, so a missing subject is a
            // list that changed under the menu — said rather than swallowed.
            _ => None,
        };
        let Some((subject, asking)) = subject else {
            self.status(ui, "that row is no longer there");
            return;
        };
        let server = subject.server();
        let Some(cmd) = subject.command() else {
            self.status(ui, "that name is too long to ask about");
            return;
        };
        if !self.send_cmd(server, cmd) {
            self.status(ui, "not connected");
            return;
        }
        let mut ev = Vec::new();
        info::open(ui, subject, &asking, &mut ev);
        self.scratch.append(&mut ev);
    }

    /// The two replies the info window waits for, and the refusal.
    fn apply_info_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        let Some(asked) = info::asked() else {
            return;
        };
        if !info::is_open(ui) || asked.server() != s {
            return;
        }
        match (msgtype, &asked) {
            (netfiles::op::FILE_INFO, info::Subject::File { path, .. }) => {
                match netfiles::parse_file_info(payload) {
                    Some(item) => {
                        let path = path.clone();
                        info::show_file(ui, &path, &item)
                    }
                    None => info::set_message(ui, "that 410 did not parse"),
                }
            }
            (153, info::Subject::User { .. }) => {
                match kdx_net::messages::parse_user_info(payload) {
                    Some(u) => info::show_user(ui, &u),
                    None => info::set_message(ui, "that 153 did not parse"),
                }
            }
            (1, _) => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                let wanted = match &asked {
                    info::Subject::File { .. } => netfiles::op::GET_FILE_INFO,
                    info::Subject::User { .. } => 152,
                };
                // Somebody else's ack — the 100 at login, or one of the writes
                // — must not land here. §7.10's `+0x04` is what separates them.
                if err.opcode != wanted || err.ok() {
                    return;
                }
                info::set_message(
                    ui,
                    &match (err.major, err.minor) {
                        // §7.10: the two "no such thing" codes, which a 409 for
                        // a file that has gone answers with.
                        (3, 103) | (3, 104) => "it is not there any more".to_string(),
                        (1, 20) => fileops::denied_note("look at that"),
                        (a, b) => format!(
                            "the server refused: {}",
                            kdx_net::messages::error_name(a, b).unwrap_or("no reason given")
                        ),
                    },
                );
            }
            _ => {}
        }
    }

    /// One event in one of `fileops`'s four windows.
    ///
    /// **The write goes out and the browser is re-listed when the ACK comes
    /// back**, not here: §7.3 records no reply for any of these five, so this
    /// client cannot know the work is done until the server says something, and
    /// re-listing immediately would race the write it just sent. `on_frame`'s
    /// type-1 arm is where the refresh lives, keyed on the opcode the reply
    /// names (§7.10 puts it at `+0x04`).
    fn on_fileops_event(&mut self, ui: &mut Ui, e: &Event) {
        let action = fileops::on_event(ui, e);
        if let fileops::Action::Close(win) = action {
            let mut ev = Vec::new();
            ui.windows_mut().close_window(win, &mut ev);
            self.scratch.append(&mut ev);
            return;
        }
        if let fileops::Action::Reveal { server, row } = action {
            // Browse to the folder the hit is IN, which is its path minus its
            // own last component — the file itself is not a folder to enter.
            let hits = self.search_hits.clone();
            if let Some(path) = hits.get(row).map(|h: &SearchHit| h.path.clone()) {
                let folder = path.split_last().map(|(_, p)| p.to_vec()).unwrap_or_default();
                self.browse(ui, server, folder);
            }
            return;
        }
        let Some(server) = action.server() else {
            return;
        };
        let Some(cmd) = action.command() else {
            return;
        };
        let catalog = matches!(cmd, NetCmd::Raw { msgtype: netfiles::op::GENERATE_CATALOG, .. });
        if !self.send_cmd(server, cmd) {
            self.status(ui, "not connected");
            return;
        }
        // The forms shut on send; the search window stays, because its answer
        // is what it exists to show.
        let mut ev = Vec::new();
        match &action {
            fileops::Action::CreateFolder { .. } | fileops::Action::Rename { .. } => {
                ui.windows_mut().close_window(ids::FILE_NAME_WIN, &mut ev)
            }
            fileops::Action::MoveTo { .. } => ui.windows_mut().close_window(ids::FILE_DEST_WIN, &mut ev),
            fileops::Action::Trash { .. } => ui.windows_mut().close_window(ids::FILE_DELETE_WIN, &mut ev),
            fileops::Action::Launch { .. } => ui.windows_mut().close_window(ids::FILE_LAUNCH_WIN, &mut ev),
            _ => {}
        }
        self.scratch.append(&mut ev);
        if let fileops::Action::Launch { shown, .. } = &action {
            // **"requested", not "launched".** §7.11: the server accepts the
            // request with a kind-0 reply, and *"whether the process actually
            // spawns was not verified"*. A client that said "launched" would be
            // claiming more than anybody has seen.
            let said = format!("launch requested on the server: {shown}");
            files::set_status(ui, ids::files_win(server), &said);
            self.status(ui, &said);
        }
        if catalog {
            fileops::set_message(ui, ids::FILE_SEARCH_WIN, "building the catalog…");
        }
    }

    /// `Download` from the browser's menu.
    ///
    /// The item is found again by NAME, because [`Client::download`] needs an
    /// index into the listing as it is now and the one under the menu is not
    /// that. `None` is the honest answer to "the listing changed under you",
    /// and it is said rather than swallowed.
    fn file_download_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::File {
            server,
            item: Some(hit),
            ..
        }) = self.context.clone()
        else {
            return;
        };
        let found = self.server(server).and_then(|st| files::index_of(st, &hit));
        match found {
            Some(i) => self.download(ui, server, i),
            None => files::set_status(
                ui,
                ids::files_win(server),
                // Peer text on a line that measures glyphs: clipped first,
                // like every other name this client draws (app contract §4).
                &format!(
                    "{} is no longer in the listing",
                    text::clip(&hit.name, text::CLIP_CELL)
                ),
            ),
        }
    }

    /// `Refresh` and `Up One Level`, which differ only in which folder they
    /// ask for — and both ask about the folder the MENU was opened over.
    fn file_browse_from_context(&mut self, ui: &mut Ui, up: bool) {
        let Some(Context::File { server, path, .. }) = self.context.clone() else {
            return;
        };
        if !up {
            self.browse(ui, server, path);
            return;
        }
        // `files::up`'s refusal, said the same way it is said from the button.
        if path.is_empty() {
            files::set_status(ui, ids::files_win(server), "this is the top of the server");
            return;
        }
        self.browse(ui, server, files::parent(&path));
    }

    /// `Upload…` from the browser's menu — the same dialog the button opens.
    fn file_upload_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::File { server, .. }) = self.context.clone() else {
            return;
        };
        self.on_files_action(ui, server, files::Action::OpenUpload);
    }

    /// `Resume` or `Cancel` from the transfers menu.
    ///
    /// The row is found again by [`TransferId`]: a transfer that finished
    /// between the second-click and the pick has moved, and one that was
    /// cleared has gone. The guard on each is [`xferwin::resume_action`] /
    /// [`xferwin::cancel_action`] — the same function the buttons go through,
    /// so a menu and a button cannot disagree about whether a running transfer
    /// may be restarted.
    fn transfer_from_context(&mut self, ui: &mut Ui, resume: bool) {
        let id = match self.context {
            Some(Context::Transfer { id }) => id,
            _ => return,
        };
        let found = id.and_then(|id| self.transfers.iter().position(|t| t.id == id));
        let act = match found {
            Some(i) if resume => xferwin::resume_action(&self.transfers, i),
            Some(i) => xferwin::cancel_action(&self.transfers, i),
            None => xferwin::Action::Status("that transfer is no longer in the list".to_string()),
        };
        self.on_xfer_action(ui, act);
    }

    /// `Pause` from the transfers menu — a **toggle**, though the vendor's own
    /// label does not say so.
    ///
    /// Nothing goes on the wire: §7.4 has no pause, and what this does is stop
    /// the reader taking the next block. The link stays open, which is the
    /// hazard `transfer.rs` states where it creates it — a server is free to
    /// time a parked transfer out.
    fn transfer_pause_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::Transfer { id: Some(id) }) = self.context else {
            self.status(ui, "that transfer is no longer in the list");
            return;
        };
        let Some(t) = self.transfers.iter_mut().find(|t| t.id == id) else {
            self.status(ui, "that transfer is no longer in the list");
            return;
        };
        let now = !t.paused();
        t.set_paused(now);
        // `set_paused` refuses on a finished transfer, so this reads the flag
        // back rather than trusting what it asked for.
        let note = if t.paused() {
            format!("paused {}", text::clip(&t.name, text::CLIP_CELL))
        } else if now {
            "that transfer has already finished".to_string()
        } else {
            format!("resumed {}", text::clip(&t.name, text::CLIP_CELL))
        };
        self.status(ui, &note);
        if let Some(w) = ui.windows().window(ids::TRANSFERS_WIN).map(|_| ids::TRANSFERS_WIN) {
            xferwin::refresh(ui, w, &self.transfers);
        }
    }

    /// `Connect` from the address book's menu.
    fn book_connect_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::Book { entry: Some(e) }) = self.context.clone() else {
            return;
        };
        self.on_book_action(ui, book::Action::Connect(Box::new(e.prefill())));
    }

    /// `Edit…` (`on_entry`) and `Add…` (not), which open the same editor.
    ///
    /// `book::open_edit` re-finds the entry in the file, because the book is
    /// re-read on every look and the line under the menu may have moved.
    fn book_edit_from_context(&mut self, ui: &mut Ui, on_entry: bool) {
        let entry = match (&self.context, on_entry) {
            (Some(Context::Book { entry }), true) => entry.clone(),
            _ => None,
        };
        let mut ev = Vec::new();
        book::open_edit(ui, entry.as_deref(), &mut ev);
        self.scratch.append(&mut ev);
    }

    /// `Remove` from the address book's menu.
    fn book_remove_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::Book { entry: Some(e) }) = self.context.clone() else {
            return;
        };
        book::remove_entry(ui, &e);
    }

    /// `Post Message…`, from either news menu.
    ///
    /// The tree's menu names its own group, which is what makes the command
    /// mean "post in THIS group" when it is opened on a group that is not the
    /// one being read. The post list's menu names none, so it falls back to
    /// `news::viewing()` — the same group the window's own Post button uses.
    fn news_post_from_context(&mut self, ui: &mut Ui) {
        let from_tree = match self.context {
            Some(Context::NewsTree {
                node: Some(news::TreeRow::Group(s, g)),
            }) => Some((s, g)),
            _ => None,
        };
        match from_tree.or_else(news::viewing) {
            Some((server, group)) => self.on_news_action(ui, news::Action::Compose { server, group }),
            None => news::set_status(ui, news::WIN, "select a newsgroup to post in"),
        }
    }

    /// `Reply…` from the post list's menu.
    /// `Delete Room…` from the room list's menu (201).
    fn room_delete_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::Room {
            server,
            room: Some(chat_id),
        }) = self.context.clone()
        else {
            self.status(ui, "that room is no longer in the list");
            return;
        };
        let name = self
            .server(server)
            .and_then(|st| st.chats.get(&chat_id).map(|c| c.name.clone()))
            .unwrap_or_else(|| format!("room {chat_id}"));
        let mut ev = Vec::new();
        rooms::open_delete(ui, server, chat_id, &name, &mut ev);
        self.scratch.append(&mut ev);
    }

    /// The frames `admin`'s two round-trip forms wait for: a 171, a 173, and
    /// the 551 that says a password change took.
    fn apply_admin_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        match msgtype {
            kdx_net::settings::op::INFO => {
                if admin::settings_server() != Some(s) {
                    return;
                }
                match kdx_net::settings::parse_info(payload) {
                    Some(got) => admin::set_settings(ui, got),
                    None => admin::set_settings_message(
                        ui,
                        "that 171 is not a %KDXSSTG blob this client can read",
                    ),
                }
            }
            kdx_net::settings::op::SAVED => {
                if admin::settings_server() == Some(s) {
                    // §6.7a: an empty 173 and nothing else, so this is the whole
                    // acknowledgement. Re-read, because the server may have
                    // normalised what it stored.
                    admin::set_settings_message(ui, "saved (173) — re-reading");
                    self.send_raw(s, kdx_net::settings::op::GET, Vec::new());
                }
            }
            // 551 Change Own Password Done — empty, and a reply.
            551 => {
                self.status(ui, "the password was changed");
                let mut ev = Vec::new();
                ui.windows_mut().close_window(ids::PASSWORD_WIN, &mut ev);
                self.scratch.append(&mut ev);
            }
            1 => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                if err.ok() {
                    return;
                }
                match err.opcode {
                    kdx_net::settings::op::GET | kdx_net::settings::op::SET => {
                        if admin::settings_server() == Some(s) {
                            admin::set_settings_message(
                                ui,
                                &format!(
                                    "the server refused: {}",
                                    kdx_net::messages::error_name(err.major, err.minor)
                                        .unwrap_or("no reason given")
                                ),
                            );
                        }
                    }
                    550 => admin::set_password_message(
                        ui,
                        "the server would not change it — §7.5's byte 6 0x04 is                          Can Change Own Password",
                    ),
                    150 | 154 | 421 => self.status(
                        ui,
                        &format!(
                            "the server refused: {}",
                            kdx_net::messages::error_name(err.major, err.minor)
                                .unwrap_or("no reason given")
                        ),
                    ),
                    _ => {}
                }
            }
            _ => {}
        }
    }

    /// Open the Accounts editor, and fill it.
    ///
    /// Two requests, as the other two class-indexed editors make: a **512** for
    /// the accounts and a **505** for the class names, because a privilege that
    /// says *inherit* means nothing on screen without the class it inherits
    /// from.
    fn open_accounts(&mut self, ui: &mut Ui) {
        let Some(server) = self.active else {
            self.status(ui, "connect to a server first");
            return;
        };
        let mut ev = Vec::new();
        accounts::open(ui, server, &mut ev);
        self.scratch.append(&mut ev);
        self.send_raw(server, netacct::op::GET_LIST, Vec::new());
        self.send_raw(server, netacct::op::GET_CLASS_LIST, Vec::new());
    }

    // -------------------------------------------------------------------------
    // The server browser (§7.9a)
    // -------------------------------------------------------------------------

    /// Open the browser on a tracker and ask it for its groups.
    ///
    /// **Not a server session.** A tracker is a third program on its own port
    /// with its own two messages; `trackers::Tracker` holds the link and this
    /// holds the window, and neither goes near `self.servers`.
    fn open_tracker(&mut self, ui: &mut Ui, host: &str, port: u16, protocol: session::Protocol) {
        let mut ev = Vec::new();
        trackerwin::open(ui, &format!("{host}:{port}"), &mut ev);
        self.scratch.append(&mut ev);
        self.tracker_groups.clear();
        self.tracker_servers.clear();
        trackerwin::set_groups(ui, &[]);
        trackerwin::set_servers(ui, &[]);
        // Dropping the old one closes its link, which is what should happen to
        // a directory nobody is looking at any more. A Hotline tracker is the
        // same window on the other worker (`trackers::Tracker::dial_hotline`).
        let mut t = match protocol {
            session::Protocol::Kdx => trackers::Tracker::dial(host, port),
            session::Protocol::Hotline => trackers::Tracker::dial_hotline(host, port),
        };
        t.groups();
        self.tracker = Some(t);
        trackerwin::set_status(ui, &format!("asking {host}:{port} for its groups\u{2026}"));
    }

    /// A listed server as the address the connect box dials it by: bare for
    /// a KDX tracker's, `hotline://` for a Hotline tracker's — the scheme is
    /// the protocol selector (`connect::parse_target`), and a directory
    /// lists servers of its own kind.
    fn tracker_dial_addr(&self, s: &kdx_net::tracker::TrackerServer) -> String {
        match self.tracker.as_ref().map(|t| t.protocol) {
            Some(session::Protocol::Hotline) => format!("hotline://{}", s.addr()),
            _ => s.addr().to_string(),
        }
    }

    /// One click in the browser.
    fn on_tracker_event(&mut self, ui: &mut Ui, e: &Event) {
        match trackerwin::on_event(ui, e) {
            trackerwin::Action::None => {}
            trackerwin::Action::Close => {
                let mut ev = Vec::new();
                ui.windows_mut().close_window(ids::TRACKER_WIN, &mut ev);
                self.scratch.append(&mut ev);
                // The link goes with the window: a tracker is not something to
                // hold open behind a closed door.
                self.tracker = None;
                self.tracker_groups.clear();
                self.tracker_servers.clear();
            }
            trackerwin::Action::Refresh => {
                if let Some(t) = &mut self.tracker {
                    t.groups();
                    trackerwin::set_status(ui, "asking again\u{2026}");
                }
            }
            trackerwin::Action::Group(row) => {
                // By NAME and not by row: 702 names the group in its payload
                // (§7.9a), and a row number means nothing to a tracker.
                let Some(g) = self.tracker_groups.get(row).cloned() else {
                    return;
                };
                self.tracker_servers.clear();
                trackerwin::set_servers(ui, &[]);
                if let Some(t) = &mut self.tracker {
                    t.servers(&g.name);
                    trackerwin::set_status(ui, &format!("asking about {}\u{2026}", g.name));
                }
            }
            trackerwin::Action::Connect(row) => {
                let Some(s) = self.tracker_servers.get(row).cloned() else {
                    return;
                };
                // **Through the connect box**, as the address book goes: one
                // place knows how to turn an address into a session, and the
                // login and password boxes belong in front of somebody before
                // they dial a server they have never seen.
                let ident = self.identity();
                let pre = connect::Prefill {
                    address: self.tracker_dial_addr(&s),
                    ..connect::Prefill::default()
                };
                let mut ev = Vec::new();
                connect::open(ui, &ident, Some(&pre), &mut ev);
                self.scratch.append(&mut ev);
                connect::set_message(
                    ui,
                    &format!(
                        "{} — from the tracker; type a login if it needs one",
                        text::clip(&s.name, text::CLIP_CELL)
                    ),
                    connect::Tone::Info,
                );
            }
            trackerwin::Action::AddBook(row) => {
                let Some(s) = self.tracker_servers.get(row).cloned() else {
                    return;
                };
                let addr = self.tracker_dial_addr(&s);
                // The tracker gives a name, an address and a description — the
                // three fields a book entry keeps; the rest (login, password,
                // nick) are the person's to fill in when they first dial it.
                let entry = book::Entry {
                    name: if s.name.is_empty() {
                        addr.clone()
                    } else {
                        s.name.clone()
                    },
                    address: addr.clone(),
                    comments: s.description.clone(),
                    ..book::Entry::default()
                };
                let added = book::add_entry(ui, entry);
                trackerwin::set_status(
                    ui,
                    &if added {
                        format!("added {addr} to the address book")
                    } else {
                        format!("{addr} is already in the address book")
                    },
                );
            }
        }
    }

    /// Whatever the tracker's worker has said this tick.
    fn poll_tracker(&mut self, ui: &mut Ui) -> bool {
        let Some(t) = &mut self.tracker else {
            return false;
        };
        let events = t.drain();
        if events.is_empty() {
            return false;
        }
        let where_from = format!("{}:{}", t.host, t.port);
        for ev in events {
            match ev {
                trackers::Event::Open => {
                    trackerwin::set_status(ui, &format!("connected to {where_from}"));
                }
                trackers::Event::Failed(why) | trackers::Event::Closed(why) => {
                    trackerwin::set_status(ui, &why);
                    self.status(ui, &format!("tracker {where_from}: {why}"));
                }
                trackers::Event::Note(what) => trackerwin::set_status(ui, &what),
                trackers::Event::Groups(list) => {
                    // A walk that did not land on the end is said out loud
                    // rather than swallowed: a short list looks like a small
                    // tracker, and this is the one thing that tells them apart.
                    let n = list.groups.len();
                    let many = if n == 1 { "group" } else { "groups" };
                    let note = match &list.desync {
                        Some(why) => {
                            format!("{n} {many}, and the list is not whole: {why}")
                        }
                        None => format!("{n} {many}"),
                    };
                    self.tracker_groups = list.groups;
                    trackerwin::set_groups(ui, &self.tracker_groups);
                    trackerwin::set_status(ui, &note);
                }
                trackers::Event::Servers { group, list } => {
                    let n = list.servers.len();
                    let many = if n == 1 { "server" } else { "servers" };
                    let note = match &list.desync {
                        Some(why) => {
                            format!("{group}: {n} {many}, and the list is not whole: {why}")
                        }
                        None => format!("{group}: {n} {many}"),
                    };
                    self.tracker_servers = list.servers;
                    trackerwin::set_servers(ui, &self.tracker_servers);
                    trackerwin::set_status(ui, &note);
                }
            }
        }
        true
    }

    // -------------------------------------------------------------------------
    // Voice (§9)
    // -------------------------------------------------------------------------

    /// Open Voice Controls, **and start answering**.
    ///
    /// The two are one action because §9.3 makes them one fact: a peer refuses
    /// a call with `(100, 7)` unless the callee's Voice Controls window is
    /// open, so a window that opened without starting the listener would be a
    /// window that lies. The vendor's client does the same — its Voice Controls
    /// window opening is what §9.1 spent a day discovering.
    fn open_voice(&mut self, ui: &mut Ui) {
        let mut ev = Vec::new();
        voicewin::open(ui, &mut ev);
        self.scratch.append(&mut ev);
        self.voice.set_answerable(true);
        // The preferences, from the file. Applied here rather than in
        // `Client::new` because nothing voice-related exists until this window
        // is opened — §9.3 makes the window the precondition for any of it.
        self.voice.source_device = self.settings.voice_input.clone();
        self.voice.sink_device = self.settings.voice_output.clone();
        self.voice.set_sensitivity(self.settings.voice_sensitivity);
        if let Some(want) = &self.settings.voice_mode {
            if let Some(m) = crate::gate::Mode::ALL.iter().find(|m| m.label() == want) {
                self.voice.set_mode(*m);
            }
        }
        let name = self.settings.name.clone();
        // The vendor's default port, and **the kernel's if it is taken**: two
        // clients on one machine is exactly the case somebody trying this out
        // will hit, and refusing the second is worse than answering on a port
        // its own SKPK advertises correctly (§9.2).
        let said = match self.voice.listen(kdx_net::voice::DCC_PORT, &name) {
            Ok(p) => format!("answering DCC on port {p}"),
            Err(first) => match self.voice.listen(0, &name) {
                Ok(p) => format!("port {} was taken, so: port {p}", kdx_net::voice::DCC_PORT),
                Err(second) => format!("cannot listen: {first}; {second}"),
            },
        };
        // **Listening is not the same as being reachable.** The Python says so
        // at the same point in its own `voice_listen`: behind a router the port
        // has to be forwarded, which is what the original client's "Configure
        // UPnP Router for DCC" is for. The port asked about is the one actually
        // bound, not the one wanted — the fallback above may have moved it.
        self.router.enabled = self.settings.upnp;
        voicewin::set_upnp(ui, self.settings.upnp);
        if let Some(port) = self.voice.port() {
            self.ask_router(ui, port);
        }
        voicewin::refresh(ui, &self.voice, &self.router);
        voicewin::set_status(ui, &said);
    }

    // -------------------------------------------------------------------------
    // UPnP — the router, not the protocol
    // -------------------------------------------------------------------------

    /// Ask the router to forward `port`, and say so in the status bar.
    fn ask_router(&mut self, ui: &mut Ui, port: u16) {
        let said = self.router.map(port);
        self.status(ui, &said);
        upnpwin::refresh(ui, &self.router);
    }

    /// Open the UPnP Journal.
    ///
    /// It does **not** start a search: somebody opening this window is usually
    /// looking at why the last one failed, and a fresh attempt would push that
    /// answer off the end of the log they came to read. `Try Again` is right
    /// there.
    fn open_upnp(&mut self, ui: &mut Ui) {
        let mut ev = Vec::new();
        upnpwin::open(ui, &mut ev);
        self.scratch.append(&mut ev);
        upnpwin::refresh(ui, &self.router);
    }

    /// One click in the UPnP Journal.
    fn on_upnp_event(&mut self, ui: &mut Ui, e: &Event) {
        match upnpwin::on_event(ui, e) {
            upnpwin::Action::None => return,
            upnpwin::Action::Close => {
                let mut ev = Vec::new();
                ui.windows_mut().close_window(ids::UPNP_WIN, &mut ev);
                self.scratch.append(&mut ev);
                return;
            }
            upnpwin::Action::Again => {
                // The port the listener is actually on, and the vendor's
                // default when there is no listener — the window can be opened
                // without Voice Controls ever having been.
                let port = self.voice.port().unwrap_or(kdx_net::voice::DCC_PORT);
                let said = self.router.map(port);
                self.status(ui, &said);
            }
            upnpwin::Action::Remove => {
                let said = self.router.unmap();
                self.status(ui, &said);
            }
            upnpwin::Action::Copy => {
                let text = self.router.lines().join("\n");
                let said = match desktop::copy(&text) {
                    Ok(helper) => format!("the journal is on the clipboard (via {helper})"),
                    Err(why) => why,
                };
                self.status(ui, &said);
            }
        }
        upnpwin::refresh(ui, &self.router);
    }

    /// Whatever the router has answered this tick.
    fn poll_router(&mut self, ui: &mut Ui) -> bool {
        let notes = self.router.take();
        if notes.is_empty() {
            return false;
        }
        for note in &notes {
            let said = upnp::Router::say(note);
            self.status(ui, &said);
        }
        upnpwin::refresh(ui, &self.router);
        voicewin::refresh(ui, &self.voice, &self.router);
        true
    }

    /// One click in Voice Controls.
    fn on_voice_event(&mut self, ui: &mut Ui, e: &Event) {
        let action = voicewin::on_event(ui, &self.voice, e);
        let said = match action {
            voicewin::Action::None => return,
            voicewin::Action::Close => {
                // **Closing it stops answering**, which is the other half of
                // §9.3: a client whose window is shut refuses, and one that
                // went on accepting would be answering for a window nobody can
                // see.
                self.voice.set_answerable(false);
                self.voice.stop();
                // And the forwarding rule with it. Nothing is listening on that
                // port any more, so a rule left pointing at it sends whoever
                // calls to a closed socket on this machine — which looks, from
                // their end, exactly like this client being broken rather than
                // simply not answering.
                self.router.unmap();
                let mut ev = Vec::new();
                ui.windows_mut().close_window(ids::VOICE_WIN, &mut ev);
                self.scratch.append(&mut ev);
                upnpwin::refresh(ui, &self.router);
                self.status(ui, "voice: no longer answering calls");
                return;
            }
            voicewin::Action::Dial(addr) => match voicewin::split_addr(&addr) {
                Err(why) => why,
                Ok((host, port)) => {
                    let name = self.settings.name.clone();
                    match self.voice.dial(&host, port, &name) {
                        Ok(_) => format!("linked to {host}:{port}"),
                        Err(why) => why,
                    }
                }
            },
            voicewin::Action::Call(peer) => match self.voice.call(peer) {
                Ok(()) => "calling…".to_string(),
                Err(why) => why,
            },
            // **The mesh in one press.** §9: everyone must connect to everyone
            // else, so this is one voice link per peer, all at once.
            voicewin::Action::Conference => {
                let (joined, failed) = self.voice.conference();
                match (joined, failed.len()) {
                    (0, 0) => "nobody to conference with".to_string(),
                    (n, 0) => format!("calling {n}"),
                    // The ones that could not be reached are NAMED. A
                    // conference of two where four were asked for is a
                    // conference, but only if somebody is told who is missing.
                    (n, _) => format!("calling {n}; {}", failed.join("; ")),
                }
            }
            voicewin::Action::Answer => match self.voice.answer() {
                Ok(()) => "answered".to_string(),
                Err(why) => why,
            },
            voicewin::Action::HangUp => {
                // Hangs up on everybody, because the button is one button. One
                // peer at a time is a double-click on their row.
                self.voice.end_all("you hung up");
                "hung up".to_string()
            }
            voicewin::Action::NextMode => {
                let next = self.voice.mode().next();
                self.voice.set_mode(next);
                self.settings.voice_mode = Some(next.label().to_string());
                self.save_voice_settings(ui);
                match next {
                    crate::gate::Mode::PushToTalk => format!(
                        "push to talk: hold {} while this window has the keyboard",
                        PTT_KEY_NAME
                    ),
                    other => other.label().to_string(),
                }
            }
            voicewin::Action::ToggleMute => {
                let on = !self.voice.muted();
                self.voice.set_muted(on);
                if on {
                    // The meter goes on moving, and saying so is the point:
                    // `voice.py`'s "measured but not transmitted".
                    "muted — the meter still moves, so you can see the                      microphone is working"
                        .to_string()
                } else {
                    "unmuted".to_string()
                }
            }
            voicewin::Action::Sensitivity(by) => {
                let now = self.voice.sensitivity().0 as i16;
                let next = (now + by).clamp(0, 100) as u8;
                self.voice.set_sensitivity(next);
                self.settings.voice_sensitivity = next;
                self.save_voice_settings(ui);
                format!("sensitivity {next}")
            }
            voicewin::Action::NextInput => {
                let list = crate::audio::input_devices();
                let next = voicewin::next_device(&list, self.voice.source_device.as_deref());
                self.voice.source_device = next.clone();
                self.settings.voice_input = next.clone();
                self.save_voice_settings(ui);
                self.device_note("microphone", &list, next.as_deref())
            }
            voicewin::Action::NextOutput => {
                let list = crate::audio::output_devices();
                let next = voicewin::next_device(&list, self.voice.sink_device.as_deref());
                self.voice.sink_device = next.clone();
                self.settings.voice_output = next.clone();
                self.save_voice_settings(ui);
                self.device_note("speaker", &list, next.as_deref())
            }
            voicewin::Action::Journal => {
                self.open_upnp(ui);
                "the UPnP journal says what the router was asked".to_string()
            }
            voicewin::Action::Upnp(on) => {
                self.settings.upnp = on;
                self.save_voice_settings(ui);
                self.router.enabled = on;
                if on {
                    match self.voice.port() {
                        Some(port) => self.router.map(port),
                        None => "UPnP on — the router will be asked when voice starts".to_string(),
                    }
                } else {
                    // Off means give back what is held, not merely stop asking:
                    // a setting that left the last rule in place would be a
                    // switch that does nothing until the next restart.
                    let port = self.router.mapped_port();
                    self.router.unmap();
                    match port {
                        Some(p) => format!("UPnP off — forward TCP {p} yourself"),
                        None => "UPnP off — forward the DCC port yourself".to_string(),
                    }
                }
            }
            voicewin::Action::Drop(peer) => {
                self.voice.hang_up(peer, "you hung up on them");
                "hung up on that peer".to_string()
            }
        };
        voicewin::refresh(ui, &self.voice, &self.router);
        voicewin::set_status(ui, &said);
    }

    /// The voice machinery, for a test that has to speak into a mesh or listen
    /// to one.
    ///
    /// `tests/voice_mesh.rs` is why: what has to be proved about a conference
    /// is that one frame reaches every peer and that two arriving at once are
    /// summed, and a real microphone needs hardware and a permission dialog. It
    /// hands out `&Voice`, so nothing can be done through it that the window
    /// could not do.
    #[doc(hidden)]
    pub fn voice_for_test(&self) -> &call::Voice {
        &self.voice
    }

    /// What `Voice Controls…` on the Commands menu does.
    ///
    /// Called directly and not through the popup because the popup road is
    /// already proved: `tests/voice_mesh.rs` walks the menu, finds the item by
    /// its label and clicks it, and what it gets is this. A test about the
    /// **router** repeating that walk would be thirty lines proving something
    /// another file already proves.
    #[doc(hidden)]
    pub fn open_voice_for_test(&mut self, ui: &mut Ui) {
        self.open_voice(ui);
    }

    /// What `Exit` on the Commands menu does — the flag, not the tick.
    ///
    /// The next `on_frame` is what acts on it, and acting on it is the thing
    /// under test: `Router::unmap_now` runs there and nowhere else.
    #[doc(hidden)]
    pub fn quit_for_test(&mut self) {
        self.quit = true;
    }

    /// Write the voice preferences to `~/.kdx/settings.conf`.
    ///
    /// On change and not at exit — `set_scale`'s reason, and it matters more
    /// here: a person who has just picked their headset and muted themselves
    /// has said two things they will be annoyed to have to say again.
    fn save_voice_settings(&mut self, ui: &mut Ui) {
        if let Err(e) = self.settings.save() {
            self.status(ui, &format!("settings save failed: {e}"));
        }
    }

    /// What to say about a device somebody just picked.
    fn device_note(
        &self,
        what: &str,
        list: &[crate::audio::Device],
        uid: Option<&str>,
    ) -> String {
        let name = match uid {
            None => "the system default".to_string(),
            Some(u) => list
                .iter()
                .find(|d| d.uid == u)
                .map(|d| text::clip(&d.name, text::CLIP_CELL))
                .unwrap_or_else(|| u.to_string()),
        };
        if self.voice.call_count() > 0 {
            // An AudioQueue's device can only be set while the queue is
            // stopped, so changing it under a live call would mean tearing both
            // queues down mid-conversation. Saying so beats doing it, and beats
            // letting somebody think it took effect.
            format!("{what}: {name} — from the next call; this one keeps the device it opened")
        } else {
            format!("{what}: {name}")
        }
    }

    /// Everything voice has to say this tick. Called from `on_frame`.
    fn poll_voice(&mut self, ui: &mut Ui) -> bool {
        // Nothing is running until the window has been opened, and this is on
        // the hot path of every frame.
        if self.voice.port().is_none() {
            return false;
        }
        // **Push to talk, once per tick.** `Ui::mods` is state and not an
        // event — there is no event for the middle of a key being held — and
        // the platform clears it when a window loses focus, which is what stops
        // a microphone being left open by somebody who held the key and
        // switched away.
        //
        // Only while the Voice Controls window is the active one: a modifier
        // held over some other window is that window's business, and a client
        // that transmitted on it would be listening whenever somebody copied
        // something.
        let ours = ui.windows().active_window() == Some(ids::VOICE_WIN);
        self.voice.set_key_down(ours && ptt_held(ui.mods()));
        let events = self.voice.drain();
        let open = voicewin::is_open(ui);
        let mut note = None;
        for ev in &events {
            note = Some(match ev {
                call::Event::PeerUp { who, addr, .. } => format!("{who} is linked ({addr})"),
                call::Event::PeerVoice { host, port, .. } => {
                    format!("{host} can be called on {port}")
                }
                call::Event::PeerGone { why, .. } => format!("a peer's link ended: {why}"),
                call::Event::Ringing { addr, .. } => format!("{addr} is calling"),
                call::Event::CallUp { format, .. } => format!(
                    "in a call — {} Hz, {} ms",
                    format.rate, format.latency_ms
                ),
                call::Event::CallEnded { why, .. } => format!("the call ended: {why}"),
                call::Event::Note(what) => what.clone(),
            });
        }
        // The meters move whether or not anything was said, so the window is
        // rewritten on every tick a call is up rather than on every event.
        let live = self.voice.call_count() > 0;
        if open && (!events.is_empty() || live) {
            voicewin::refresh(ui, &self.voice, &self.router);
            if let Some(line) = &note {
                voicewin::set_status(ui, line);
            }
        }
        if let (false, Some(line)) = (open, note) {
            // The window is shut and something happened anyway — a peer
            // dialling us, most likely. It goes on the client's own line.
            self.status(ui, &line);
        }
        !events.is_empty() || live
    }

    /// Open the Appearance picker. **Nothing is sent**: a `.hap` is a file on
    /// this disk, and every server this client is talking to is unaffected by
    /// what colour its windows are.
    fn open_appearance(&mut self, ui: &mut Ui) {
        let wearing = self.settings.appearance.clone();
        let label = wearing.as_deref().and_then(|p| {
            appearance::theme_at_path(std::path::Path::new(p), ui.theme())
                .ok()
                .map(|(_, l)| l)
        });
        let mut ev = Vec::new();
        appearance::open(ui, label.as_deref(), &mut ev);
        self.scratch.append(&mut ev);
    }

    /// One event in the Appearance picker.
    fn on_appearance_event(&mut self, ui: &mut Ui, e: &Event) {
        match appearance::on_event(ui, e) {
            appearance::Action::None => {}
            appearance::Action::Look => appearance::fill(ui),
            appearance::Action::Close => {
                let mut ev = Vec::new();
                ui.windows_mut().close_window(ids::APPEARANCE_WIN, &mut ev);
                self.scratch.append(&mut ev);
                appearance::forget();
            }
            appearance::Action::Default => {
                self.set_theme(ui, Theme::default(), None);
                appearance::set_status(ui, "wearing the Kadex default");
            }
            appearance::Action::Use(row) => {
                // The "(no .hap files in that folder)" line is a message, not a
                // theme; double-clicking it must do nothing rather than index
                // past the end of a listing that has no entries at all.
                if !appearance::is_row(row) {
                    return;
                }
                // Over `Theme::default()`, NOT over whatever is being worn.
                // `hap::to_theme` takes a base and overwrites what it derives
                // from the palette; today that is every colour, so both bases
                // give the same answer. Passing the default anyway means the
                // result does not DEPEND on that — the day `to_theme` leaves one
                // colour alone, layering over the live theme would make what a
                // person sees depend on the order they clicked in, and this line
                // is what stops it. `appearance_window.rs` guards the property.
                match appearance::theme_at(row, &Theme::default()) {
                    Ok((theme, label, path)) => {
                        self.set_theme(ui, theme, Some(path.to_string_lossy().into_owned()));
                        appearance::set_status(ui, &format!("wearing {label}"));
                    }
                    Err(why) => appearance::set_status(ui, &why),
                }
            }
        }
    }

    /// Wear a theme: put it on, move every window that is already open across
    /// to it, and remember the choice.
    ///
    /// **Retheming is not repainting.** A widget copies the colours it needs out
    /// of the theme when it is BUILT, so replacing `Ui`'s theme changes nothing
    /// that is already on screen. `theme::retheme` is the other half: it walks
    /// each window rewriting the values that still match the old theme's, which
    /// is what leaves a colour a caller chose by hand — a user's own foreground,
    /// a red wordmark — alone.
    fn set_theme(&mut self, ui: &mut Ui, after: Theme, remember: Option<String>) {
        let before = ui.theme().clone();
        *ui.theme_mut() = after.clone();
        // Collected first: `retheme` needs `&mut Window` one at a time, and the
        // window set cannot be iterated mutably while it is being indexed.
        let ids: Vec<kdx_ui::WidgetId> = ui.windows().iter().map(|w| w.id()).collect();
        for id in ids {
            if let Some(w) = ui.windows_mut().window_mut(id) {
                // The CONTENT, and only the content: a `Window` stores no
                // colours of its own. Its title bar is drawn from the live
                // theme every frame, which is what lets a theme change move a
                // window's chrome with no walk at all.
                kdx_ui::theme::retheme(w.content_mut(), &before, &after);
            }
        }
        ui.windows_mut().mark_dirty();
        // The sidebar is rebuilt rather than remapped: it is written from state
        // every time anyway, and rebuilding it is how every other change to it
        // reaches the screen.
        self.refresh_sidebar(ui);
        self.settings.appearance = remember;
        // Written on change, not at exit — `set_scale`'s reason.
        if let Err(e) = self.settings.save() {
            self.status(ui, &format!("settings save failed: {e}"));
        }
    }

    /// One event in the Accounts editor.
    fn on_accounts_event(&mut self, ui: &mut Ui, e: &Event) {
        let action = accounts::on_event(ui, e);
        if action == accounts::Action::Close {
            let mut ev = Vec::new();
            ui.windows_mut().close_window(ids::ACCOUNTS_WIN, &mut ev);
            self.scratch.append(&mut ev);
            return;
        }
        let (Some(server), Some((msgtype, payload))) = (action.server(), action.request()) else {
            return;
        };
        if !self.send_raw(server, msgtype, payload) {
            accounts::set_status(ui, "not connected");
        }
    }

    /// The frames the Accounts editor waits for.
    fn apply_accounts_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        if accounts::server() != Some(s) || !accounts::is_open(ui) {
            return;
        }
        match msgtype {
            netacct::op::LIST => match netacct::parse_account_list(payload) {
                Some((count, rows)) => {
                    if count as usize != rows.len() {
                        accounts::set_status(
                            ui,
                            &format!(
                                "{} of the {count} accounts the reply claims — the walk \
                                 stopped early",
                                rows.len()
                            ),
                        );
                    }
                    accounts::set_accounts(ui, rows);
                }
                None => accounts::set_status(ui, "that 513 did not parse"),
            },
            netacct::op::CLASS_LIST => match netacct::parse_class_list(payload) {
                Some((_, classes)) => accounts::set_classes(ui, classes),
                None => accounts::set_status(ui, "that 506 did not parse"),
            },
            netacct::op::INFO => match netacct::parse_account(payload) {
                Some(rec) => accounts::set_record(ui, rec),
                None => accounts::set_status(ui, "that 510 did not parse"),
            },
            // §7.5: a successful 508 is answered by a **pushed 515 and no
            // type-1 at all**, so this is the acknowledgement.
            netacct::op::DELETED => {
                let gone = netacct::parse_login_only(payload);
                accounts::set_status(ui, &format!("deleted {gone:?}"));
                self.send_raw(s, netacct::op::GET_LIST, Vec::new());
            }
            1 => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                let what = match err.opcode {
                    netacct::op::GET_LIST => "list the accounts",
                    netacct::op::GET => "read that account",
                    netacct::op::CREATE => "create it",
                    netacct::op::SET => "save it",
                    netacct::op::DELETE => "delete it",
                    netacct::op::GET_CLASS_LIST => "read the class list",
                    _ => return,
                };
                if err.ok() {
                    if matches!(err.opcode, netacct::op::CREATE | netacct::op::SET) {
                        accounts::set_status(ui, "saved");
                        self.send_raw(s, netacct::op::GET_LIST, Vec::new());
                    }
                    return;
                }
                accounts::set_status(
                    ui,
                    &match (err.major, err.minor) {
                        // §7.5 measured these two and they mean different
                        // things: 1/12 is "no such account", and a 1/20 on a
                        // DELETE is the TARGET holding Protected Account rather
                        // than anything about the caller.
                        (1, 12) => "there is no account by that login".to_string(),
                        (1, 20) if err.opcode == netacct::op::DELETE => {
                            "that account is protected (§7.5's byte 0 0x80) — clear \
                             the bit with a 511 first"
                                .to_string()
                        }
                        (1, 20) => format!(
                            "your account may not {what}: §7.5's byte 6 is where the \
                             account privileges live"
                        ),
                        (a, b) => format!(
                            "the server would not let you {what}: {}",
                            kdx_net::messages::error_name(a, b).unwrap_or("no reason given")
                        ),
                    },
                );
            }
            _ => {}
        }
    }

    /// Open a monitor and ask it to fill.
    fn open_monitor(&mut self, ui: &mut Ui, which: monitors::Which) {
        let Some(server) = self.active else {
            self.status(ui, "connect to a server first");
            return;
        };
        let mut ev = Vec::new();
        monitors::open(ui, which, server, &mut ev);
        self.scratch.append(&mut ev);
        // **The order matters for the connection monitor**: §7.9 measured that
        // a 142 before any 140 answers `1/3`, so the subscription goes first.
        // The process monitor's single 800 IS its request and is answered with
        // an 803 directly.
        for op in monitors::open_requests(which) {
            self.send_raw(server, *op, Vec::new());
        }
    }

    /// One event in a monitor.
    fn on_monitor_event(&mut self, ui: &mut Ui, e: &Event) {
        match monitors::on_event(ui, e) {
            monitors::Action::Ask { server, msgtype } => {
                if !self.send_raw(server, msgtype, Vec::new()) {
                    if let Some(w) = monitors::which_of(e.id) {
                        monitors::set_status(ui, w, "not connected");
                    }
                }
            }
            monitors::Action::Close { which, server } => {
                // Unsubscribe before the window goes: a 141 left unsent leaves
                // a subscription open on the server for a window nobody has.
                if let Some(server) = server {
                    self.send_raw(server, monitors::close_request(which), Vec::new());
                }
                let mut ev = Vec::new();
                ui.windows_mut().close_window(
                    match which {
                        monitors::Which::Connections => ids::CONN_MONITOR_WIN,
                        monitors::Which::Processes => ids::PROC_MONITOR_WIN,
                    },
                    &mut ev,
                );
                self.scratch.append(&mut ev);
            }
            monitors::Action::None => {}
        }
    }

    /// The frames the two monitors wait for.
    fn apply_monitor_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        match msgtype {
            143 => {
                if monitors::watching(monitors::Which::Connections) != Some(s)
                    || !monitors::is_open(ui, monitors::Which::Connections)
                {
                    return;
                }
                let rows = kdx_net::messages::parse_connection_monitor(payload);
                monitors::set_connections(ui, &rows);
            }
            803 => {
                if monitors::watching(monitors::Which::Processes) != Some(s)
                    || !monitors::is_open(ui, monitors::Which::Processes)
                {
                    return;
                }
                match kdx_net::messages::parse_process_list(payload) {
                    Some((host, rows)) => monitors::set_processes(ui, &host, &rows),
                    None => monitors::set_status(
                        ui,
                        monitors::Which::Processes,
                        "that 803 did not parse",
                    ),
                }
            }
            1 => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                let which = match err.opcode {
                    140..=142 => monitors::Which::Connections,
                    800..=802 => monitors::Which::Processes,
                    _ => return,
                };
                if err.ok() || monitors::watching(which) != Some(s) {
                    return;
                }
                monitors::set_status(
                    ui,
                    which,
                    &match (err.major, err.minor) {
                        // §7.9 names this one specially, and it is worth
                        // repeating: `1/3` is "the monitor is not open", NOT a
                        // permissions problem. A client that reported every
                        // type-1 as denied would send somebody to change an
                        // account setting over a window they had not opened.
                        (1, 3) => "the monitor is not open on the server — press                                    Refresh, which sends the 140 again"
                            .to_string(),
                        (1, 20) => "your account may not watch this: §7.5's byte 5                                     0x80, Can Get User Info"
                            .to_string(),
                        (a, b) => format!(
                            "the server refused: {}",
                            kdx_net::messages::error_name(a, b).unwrap_or("no reason given")
                        ),
                    },
                );
            }
            _ => {}
        }
    }

    /// `Room Settings…` from the room list's menu (218 → 219 → 220).
    ///
    /// Two requests, as the Folder Access editor makes: a **218** for the
    /// record and a **505** for the class names, because the three masks are
    /// indexed by class and a grid over "class 3" with no name for class 3 is
    /// asking somebody to grant a privilege to a number.
    fn room_settings_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::Room {
            server,
            room: Some(chat_id),
        }) = self.context.clone()
        else {
            self.status(ui, "that room is no longer in the list");
            return;
        };
        let name = self
            .server(server)
            .and_then(|st| st.chats.get(&chat_id).map(|c| c.name.clone()))
            .unwrap_or_else(|| format!("room {chat_id}"));
        let mut ev = Vec::new();
        roomedit::open(ui, server, chat_id, &name, &mut ev);
        self.scratch.append(&mut ev);
        self.send_raw(
            server,
            session::GET_CHAT,
            kdx_net::messages::build_get_chat(chat_id).to_vec(),
        );
        self.send_raw(server, Client::GET_ACCOUNT_CLASS_LIST, Vec::new());
    }

    /// One event in Room Settings.
    fn on_roomedit_event(&mut self, ui: &mut Ui, e: &Event) {
        let action = roomedit::on_event(ui, e);
        if action == roomedit::Action::Close {
            let mut ev = Vec::new();
            ui.windows_mut().close_window(ids::ROOM_EDIT_WIN, &mut ev);
            self.scratch.append(&mut ev);
            return;
        }
        let (Some(server), Some((msgtype, payload))) = (action.server(), action.request()) else {
            return;
        };
        if !self.send_raw(server, msgtype, payload) {
            roomedit::set_status(ui, "not connected");
            return;
        }
        roomedit::set_status(ui, "saved (220)");
        // A 220 produces no push, so the room list would go on showing the old
        // name until something else asked. `ask_chat_list` is that something.
        self.ask_chat_list(ui, server);
    }

    /// The frames Room Settings waits for.
    fn apply_roomedit_frame(&mut self, ui: &mut Ui, s: ServerId, msgtype: u32, payload: &[u8]) {
        let Some((server, chat_id)) = roomedit::editing() else {
            return;
        };
        if server != s || !roomedit::is_open(ui) {
            return;
        }
        match msgtype {
            session::CHAT_INFO => {
                let Some(info) = kdx_net::messages::parse_chat_info(payload) else {
                    roomedit::set_status(ui, "that 219 did not parse");
                    return;
                };
                // A 219 for another room — somebody else's 218, or a stale
                // one — must not fill this form in.
                if info.chat_id != chat_id {
                    return;
                }
                roomedit::set_info(ui, info);
            }
            Client::GET_ACCOUNT_CLASS_LIST_REPLY => {
                let names = newsgroup::parse_class_names(payload);
                roomedit::set_classes(ui, names);
            }
            1 => {
                let Some(err) = kdx_net::messages::parse_error(payload) else {
                    return;
                };
                let what = match err.opcode {
                    session::GET_CHAT => "read that room's settings",
                    220 => "save them",
                    _ => return,
                };
                if !err.ok() {
                    roomedit::set_status(
                        ui,
                        &format!(
                            "the server would not let you {what}: {}",
                            kdx_net::messages::error_name(err.major, err.minor)
                                .unwrap_or("no reason given")
                        ),
                    );
                }
            }
            _ => {}
        }
    }

    /// `Invite To New Chat…` from the user list's menu (200 → 216 → 211).
    fn private_chat_from_context(&mut self, ui: &mut Ui) {
        let Some(Context::User {
            server,
            user: Some(user_id),
        }) = self.context.clone()
        else {
            self.status(ui, "that row is no longer there");
            return;
        };
        // One at a time is the worker's rule now (`session::drain_cmds`): two
        // 200s in flight would leave two 216s and no way to tell which
        // answered which, and it is the worker that sees the 216.
        self.on_dialog_action(ui, rooms::DialogAction::PrivateChat { server, user_id });
    }

    /// `Delete Message` from the post list's menu (612).
    ///
    /// The post is a [`news::PostKey`] the menu resolved when it opened, never
    /// a row: a 607 answering somebody else's Refresh renumbers a board, and a
    /// delete keyed on a row would take whatever moved into it.
    fn news_delete_from_context(&mut self, ui: &mut Ui) {
        let post = match self.context {
            Some(Context::NewsPost { post }) => post,
            _ => None,
        };
        match post {
            Some((server, group, message)) => self.on_news_action(
                ui,
                news::Action::Delete {
                    server,
                    group,
                    message,
                },
            ),
            None => news::set_status(ui, news::WIN, "select a post to delete"),
        }
    }

    fn news_reply_from_context(&mut self, ui: &mut Ui) {
        let post = match self.context {
            Some(Context::NewsPost { post }) => post,
            _ => None,
        };
        match post {
            Some((server, group, message)) => self.on_news_action(
                ui,
                news::Action::Reply {
                    server,
                    group,
                    message,
                },
            ),
            None => news::set_status(ui, news::WIN, "select a post to reply to"),
        }
    }

    // -------------------------------------------------------------------------
    // Small accessors
    // -------------------------------------------------------------------------

    /// One server's state, by id.
    pub fn server(&self, id: ServerId) -> Option<&ServerState> {
        self.servers.iter().find(|s| s.id == id)
    }

    /// Every server, in connect order — what a test and the menus read.
    pub fn servers(&self) -> &[ServerState] {
        &self.servers
    }

    /// Whose windows the sidebar acts on.
    pub fn active(&self) -> Option<ServerId> {
        self.active
    }

    fn active_server(&self) -> Option<&ServerState> {
        self.server(self.active?)
    }

    fn link(&self, id: ServerId) -> Option<&SessionHandle> {
        self.links.iter().find(|l| l.id == id)
    }

    /// A clone of the sender every worker writes into.
    ///
    /// This is the whole test seam (§6.3): a test injects inbound events by
    /// cloning the client's own `Sender<Inbound>`, so what it drives is not a
    /// mock of the channel — it *is* the channel.
    pub fn sender(&self) -> Sender<Inbound> {
        self.tx.clone()
    }

    /// The other half of the same seam: hand one command to a server's
    /// worker, as a window's click would. False once the link is gone.
    pub fn send_command(&mut self, s: ServerId, cmd: NetCmd) -> bool {
        self.send_cmd(s, cmd)
    }

    /// Attach a session that has no worker behind it — [`session::fake_link`]'s
    /// other half — together with the state it belongs to.
    ///
    /// Test-only, and it goes through the same fields `dial` fills, so a test
    /// cannot end up exercising a shape the real path does not produce.
    pub fn attach_for_test(&mut self, st: ServerState, link: SessionHandle) {
        self.next_id = self.next_id.max(st.id + 1);
        self.active = Some(st.id);
        self.servers.push(st);
        self.links.push(link);
    }

    /// Shut one window the way a Close button does — through
    /// [`Client::close_window`], so the `WindowClosed` it produces goes back
    /// round dispatch and the modules that keep state outside the widget tree
    /// are told.
    ///
    /// Test-only. It exists because a test that reached into the window set
    /// directly would skip exactly the half this client keeps getting wrong.
    pub fn close_for_test(&mut self, ui: &mut Ui, id: WidgetId) {
        self.close_window(ui, id);
        self.on_frame(ui, &[]);
    }
}

// =============================================================================
// Tests
// =============================================================================
//
// The event-driven tests live in `tests/headless_client.rs`, which drives the
// real `Ui` through `mouse_down`/`key` and hands the events to `on_frame` — the
// same call the winit shell makes. What is here is what does not need one.

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::Receiver;

    fn ui() -> Ui {
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        ui
    }

    /// A `~/.kdx` of this test's own. `Client::new` reads a settings file and
    /// `set_scale` writes one; neither may touch the person's real directory.
    fn home(name: &str) {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/test-home/shell")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        store::set_root(Some(d));
    }

    #[test]
    fn the_sidebar_is_built_and_every_button_is_reachable() {
        home("the_sidebar_is_built_and_every_button_is_reachable");
        let mut ui = ui();
        let c = Client::new_headless(&mut ui, Args::default());
        drop(c);
        let w = ui.windows().window(ids::SIDEBAR_WIN).unwrap();
        assert_eq!(w.title, "Kadex");
        assert!(!w.closable && !w.resizable && !w.maximizable);
        for i in 0..ids::SIDEBAR_ITEMS.len() {
            let b = kdx_ui::widgets::find(&w.content, ids::sb_item(i))
                .unwrap()
                .as_any()
                .downcast_ref::<Button>()
                .unwrap();
            assert_eq!(b.text(), ids::SIDEBAR_ITEMS[i]);
        }
        // The lamp is over the Messages button and does NOT take its click:
        // `Light::hit` returns None, which is why the button beneath still
        // answers. This is the assertion the six-pixel bug earned.
        let lamp = kdx_ui::widgets::find(&w.content, ids::SB_LAMP).unwrap();
        assert!(lamp
            .hit(Point::new(145, 148), Point::new(0, 0), &Theme::default())
            .is_none());
    }

    // -------------------------------------------------------------------------
    // The icon at login (§6.1)
    // -------------------------------------------------------------------------

    /// The §6.1 icon block out of a 100: head `0x1c`, then the block, then the
    /// name — and the block's length is the `u16be` at `+0x0c`, which is the
    /// field that makes the record variable.
    fn icon_block_of(record: &[u8]) -> Vec<u8> {
        let off = kdx_net::messages::USER_STRINGS_OFF;
        let len = kdx_net::messages::be16(record, 0x0c).expect("an icon length") as usize;
        record[off..off + len].to_vec()
    }

    /// **The whole of the icon bug, in one test.**
    ///
    /// It was two halves and neither worked alone: `store.rs` kept no icon, and
    /// `session::worker` built the login's 100 with `None` for it while passing
    /// both colours — so the picture had to be re-picked *and* re-applied on
    /// every single connection, and was gone again at the next start.
    ///
    /// This drives the real road: an icon written to `~/.kdx/icon.blk` in one
    /// run, a fresh `Client` in the next, and the `Dial` that
    /// `connect::read_dial` builds out of what that client believes about
    /// itself. The last assertion is the one that matters — the bytes
    /// `session::worker` would put on the wire are not the stock template.
    #[test]
    fn a_stored_icon_reaches_the_logins_own_100() {
        home("a_stored_icon_reaches_the_logins_own_100");
        // A picture, quantised by the real path and stored as the real block.
        let mut png = kdx_ui::raster::Buffer::new(8, 8);
        for (i, p) in png.px.iter_mut().enumerate() {
            *p = (i as u32 * 0x0004_0201) & 0x00ff_ffff;
        }
        let ic = icon::decode(&png.png_bytes()).expect("a picture");
        icon::store(&ic).expect("stored");

        // A fresh run. `Client::new` calls `identity::restore` BEFORE it opens
        // the connect box, which is what puts the icon in reach of the dial
        // `--connect` performs.
        identity::forget();
        let mut ui = ui();
        let c = Client::new_headless(&mut ui, Args::default());
        let ident = c.identity();
        assert_eq!(ident.icon.as_ref(), Some(&ic), "the icon was not restored");

        // Through the connect box, which is where a `Dial` actually comes from.
        let dial = connect::read_dial(&mut ui, &ident).expect("a dial");
        assert_eq!(dial.icon.as_ref(), Some(&ic), "the Dial dropped it");
        // And `Debug` summarises it rather than printing 1024 palette indices
        // into every trace line.
        assert!(format!("{dial:?}").contains("icon: \"<set>\""), "{dial:?}");

        // What `session::worker` builds. Compared against the SAME call with
        // `None`, which is what that line used to pass unconditionally.
        let with = kdx_net::messages::build_set_identity(
            &dial.nick,
            Some(dial.foreground),
            Some(dial.background),
            dial.icon.as_ref(),
            0,
        );
        let without = kdx_net::messages::build_set_identity(
            &dial.nick,
            Some(dial.foreground),
            Some(dial.background),
            None,
            0,
        );
        assert_ne!(with, without, "the 100 is byte-identical with and without");
        // The record is head(0x1c) + block + name, and the block's length is
        // the `u16be` at +0x0c — so the block is sliced by its own declared
        // length rather than by where the payload happens to end.
        assert_eq!(icon_block_of(&with), icon::to_block(&ic).expect("a block"));
        assert_ne!(icon_block_of(&with), icon_block_of(&without));
        drop(c);
    }

    /// A client with no icon still sends a VALID 100 — the stock template
    /// block, which is what it sent before any of this and what the vendor
    /// client sends when nobody has picked a picture. Never an empty block.
    #[test]
    fn no_icon_still_sends_a_whole_record() {
        home("no_icon_still_sends_a_whole_record");
        identity::forget();
        let mut ui = ui();
        let c = Client::new_headless(&mut ui, Args::default());
        let ident = c.identity();
        assert!(ident.icon.is_none(), "a fresh home has no icon");
        let dial = connect::read_dial(&mut ui, &ident).expect("a dial");
        assert!(dial.icon.is_none());

        let record = kdx_net::messages::build_set_identity(
            &dial.nick,
            Some(dial.foreground),
            Some(dial.background),
            dial.icon.as_ref(),
            0,
        );
        // The block is there, it parses, and it is 32x32 — an icon and not a
        // hole where one should be.
        let block = icon_block_of(&record);
        assert!(!block.is_empty(), "a 100 with a zero-length icon block");
        let parsed = kdx_net::messages::parse_icon_block(&block).expect("a valid block");
        assert_eq!(parsed.rows.len(), 32);
        assert!(parsed.rows.iter().all(|r| r.len() == 32));
        assert!(!parsed.palette.is_empty());
        drop(c);
    }

    // -------------------------------------------------------------------------
    // Window geometry, remembered between runs
    // -------------------------------------------------------------------------

    /// The whole promise, end to end: drag a window, quit, come back, and it is
    /// where you left it — through the real file, in a `~/.kdx` of this test's
    /// own.
    #[test]
    fn a_window_comes_back_where_it_was_left() {
        home("a_window_comes_back_where_it_was_left");
        {
            let mut ui = ui();
            let mut c = Client::new_headless(&mut ui, Args::default());
            let st = ServerState::new(1, "kdx.example", 10700);
            let (link, _rx) = session::fake_link(1);
            c.attach_for_test(st, link);
            c.open_server_window(&mut ui, 1);

            // What a window manager does: `Moved` and `Resized` arrive as the
            // person drags, and the client only ever mirrors them. The public
            // chat is a tab in the one Chat window now, so it is CHAT_WIN's
            // geometry that is remembered.
            let win = ids::CHAT_WIN;
            let mut ev = Vec::new();
            ui.windows_mut().os_moved(win, 123, 45);
            ui.windows_mut().os_resized(win, 500, 320, &mut ev);
            // The clock is pinned at 0, so the debounce would hold the write
            // back for a second. `Next::Exit` is what flushes it, and quitting
            // is exactly when it has to.
            c.quit = true;
            c.on_frame(&mut ui, &[]);
        }
        // The file itself, so this is not a test of an in-memory map.
        let g = store::Geometry::load();
        assert_eq!(
            g.get("chat.tabs", ""),
            Some(store::Geom { x: 123, y: 45, w: 500, h: 320 })
        );

        // A second run, a fresh everything, the same address.
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let st = ServerState::new(1, "kdx.example", 10700);
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        c.open_server_window(&mut ui, 1);
        c.on_frame(&mut ui, &[]);
        let r = ui.windows().window(ids::CHAT_WIN).unwrap().rect();
        assert_eq!((r.x, r.y, r.w, r.h), (123, 45, 500, 320));
    }

    /// **A restored size travels as a `WindowResized`.**
    ///
    /// `Window::resize` runs `reflow`, which stretches the biggest list — but
    /// `serverwin::relayout` and its three siblings hang off the EVENT, and
    /// they are what put the typing box, the status line and the button row
    /// where a window of that size wants them. Restoring a size with a bare
    /// `resize` is a window that only looks right after the first drag, and
    /// nothing about the picture would say so.
    #[test]
    fn restoring_a_size_reports_it_as_a_resize() {
        home("restoring_a_size_reports_it_as_a_resize");
        let mut g = store::Geometry::default();
        g.set(
            "chat.tabs",
            "",
            store::Geom { x: 120, y: 80, w: 520, h: 340 },
        );
        g.save().expect("write");

        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let st = ServerState::new(1, "kdx.example", 10700);
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        c.open_server_window(&mut ui, 1);
        c.scratch.clear();
        c.place_new(&mut ui);
        assert!(
            c.scratch.iter().any(|e| e.id == ids::CHAT_WIN
                && e.kind == EventKind::WindowResized),
            "the restore did not report a resize: {:?}",
            c.scratch
        );
    }

    /// **The address is the key, not the announced name.** A board that renames
    /// itself must not lose where its window was, for the reason
    /// `store::history_key` gives about the history folder.
    #[test]
    fn the_geometry_key_is_the_address_and_not_the_name() {
        home("the_geometry_key_is_the_address_and_not_the_name");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let mut st = ServerState::new(1, "kdx.example", 10700);
        st.name = "The Sample Board".into();
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        c.open_server_window(&mut ui, 1);
        assert_eq!(
            c.geom_key(&ui, ids::server_win(1)),
            Some(("chat".to_string(), "kdx.example_10700".to_string()))
        );
        // And the browser for the same server files under the same address
        // with a role of its own, so the two windows do not overwrite one
        // another.
        assert_eq!(
            c.geom_key(&ui, ids::files_win(1)),
            Some(("files".to_string(), "kdx.example_10700".to_string()))
        );
    }

    /// A saved position that no display can reach is refused and **the size is
    /// still restored**. A window whose title bar is above the top of the
    /// screen cannot be dragged, and on some window managers cannot be closed.
    #[test]
    fn a_window_saved_off_the_screen_is_brought_back() {
        home("a_window_saved_off_the_screen_is_brought_back");
        // Written by hand rather than by dragging: the point is a file that
        // came from a machine with a different display, which is the case the
        // rule exists for.
        let mut g = store::Geometry::default();
        g.set(
            "chat.tabs",
            "",
            store::Geom { x: 4000, y: -600, w: 520, h: 340 },
        );
        g.save().expect("write");

        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let st = ServerState::new(1, "kdx.example", 10700);
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        c.open_server_window(&mut ui, 1);
        c.place_new(&mut ui);
        let r = ui.windows().window(ids::CHAT_WIN).unwrap().rect();
        assert_eq!((r.w, r.h), (520, 340), "the size is not what put it out of reach");
        assert_ne!((r.x, r.y), (4000, -600), "a window nobody can grab was restored");
        assert!(
            reachable(r.x, r.y, r.w, ui.windows().screen()),
            "and where it landed has to be reachable: {r:?}"
        );
    }

    /// The grab strip, stated on its own. The top 32 logical pixels of the
    /// outer rect must overlap the screen by 100x24 — a window whose BODY is
    /// visible but whose top is not is the case that matters.
    #[test]
    fn the_reachability_rule_is_about_the_top_of_the_window() {
        let screen = (1024, 768);
        assert!(reachable(10, 10, 400, screen));
        // Entirely off to the right, off the bottom, and above the top.
        assert!(!reachable(1020, 10, 400, screen));
        assert!(!reachable(10, 800, 400, screen));
        assert!(!reachable(10, -40, 400, screen));
        // The body is on screen but the title bar is not: this is the one a
        // rule about "is any of it visible" would have let through.
        assert!(!reachable(10, -33, 400, screen));
        // A sliver at the right edge is not enough to grab.
        assert!(!reachable(1000, 10, 400, screen));
    }

    /// One `pm` line for every conversation, and it speaks only while there is
    /// one conversation to speak for. Two of them are a cascade, and a cascade
    /// has no single box to be.
    #[test]
    fn conversations_share_one_line_and_only_when_there_is_one_of_them() {
        home("conversations_share_one_line_and_only_when_there_is_one_of_them");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let mut st = ServerState::new(1, "kdx.example", 10700);
        st.users = vec![
            kdx_net::messages::UserRecord { user_id: 41, name: "wren".into(), ..Default::default() },
            kdx_net::messages::UserRecord { user_id: 42, name: "rook".into(), ..Default::default() },
        ];
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);

        c.open_pm(&mut ui, 1, 41);
        assert_eq!(
            c.geom_key(&ui, ids::pm_win(1, 0)),
            Some(("pm".to_string(), String::new()))
        );
        c.open_pm(&mut ui, 1, 42);
        assert_eq!(
            c.geom_key(&ui, ids::pm_win(1, 0)),
            None,
            "two conversations are a cascade and neither speaks for the line"
        );
        assert_eq!(c.geom_key(&ui, ids::pm_win(1, 1)), None);
    }

    /// The Dock is the toolkit's, and its size is computed from the buttons in
    /// it. Remembering a box for it would be remembering the shape of whatever
    /// happened to be minimised last time.
    #[test]
    fn the_dock_is_not_remembered() {
        home("the_dock_is_not_remembered");
        let mut ui = ui();
        let c = Client::new_headless(&mut ui, Args::default());
        assert_eq!(c.geom_key(&ui, kdx_ui::window::DOCK_WINDOW_ID), None);
    }

    /// **The vendor's own window names**, from
    /// `captures/rustsrv-oracle/download-oracle.txt` line 13 — a dump of
    /// `xdotool search --name . getwindowname` against the real KDX client:
    ///
    /// ```text
    /// KDX|KDX Address Book|KDX Private Messages|KDX News|KDX|
    /// KDX User List|host.docker.internal:10799 Info|
    /// Chat: host.docker.internal:10799|Files @ host.docker.internal:10799|
    /// KDX File Transfers|KDX Dock|
    /// ```
    ///
    /// Every window we HAVE is titled the way the vendor titles it. The ones
    /// the vendor has and we do not — `KDX User List`, `<host> Info`,
    /// `Tracker:`, `Local Error` — are deliberately not invented: our user list
    /// lives in the chat window by an earlier decision (*"the pair that has to
    /// agree — who is here, and who said that — belongs side by side"*), and a
    /// title without the window behind it would be worse than no title.
    ///
    /// This test exists because these strings are **evidence**, and evidence
    /// that nothing checks is a comment.
    #[test]
    fn every_window_is_titled_the_way_the_vendor_titles_it() {
        home("every_window_is_titled_the_way_the_vendor_titles_it");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let mut st = ServerState::new(1, "host.docker.internal", 10799);
        // The board announces a name. Not one of the titles below moves.
        st.name = "PreterHuman".into();
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        c.open_server_window(&mut ui, 1);
        c.open_files(&mut ui);
        c.open_messages(&mut ui);
        c.open_transfers(&mut ui);
        c.open_news(&mut ui);
        c.open_book(&mut ui);

        let title = |id| {
            ui.windows()
                .window(id)
                .unwrap_or_else(|| panic!("window {id:#x} is not open"))
                .title
                .clone()
        };
        assert_eq!(title(ids::SIDEBAR_WIN), "Kadex");
        assert_eq!(title(ids::BOOK_WIN), "Kadex Address Book");
        assert_eq!(title(ids::MESSAGES_WIN), "Kadex Private Messages");
        assert_eq!(title(ids::TRANSFERS_WIN), "Kadex File Transfers");
        assert_eq!(title(ids::NEWS_WIN), "Kadex News");
        // The public chat is a tab in the one Chat window now, titled by what
        // it is; the board's address lives on its tab, not a window title.
        assert_eq!(title(ids::CHAT_WIN), "Chat");
        assert_eq!(title(ids::files_win(1)), "Files @ host.docker.internal:10799");
    }

    /// The connect box is up on the first frame, because an empty screen
    /// looks broken.
    #[test]
    fn the_connect_box_is_open_from_the_start() {
        home("the_connect_box_is_open_from_the_start");
        let mut ui = ui();
        let _c = Client::new_headless(&mut ui, Args::default());
        assert!(connect::is_open(&ui));
    }

    /// The registry is a hint and the window set is the authority: a window that
    /// has been closed is not returned even before the `WindowClosed` arrives.
    #[test]
    fn the_registry_never_hands_back_a_window_that_is_gone() {
        home("the_registry_never_hands_back_a_window_that_is_gone");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let st = ServerState::new(1, "127.0.0.1", 10600);
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        // The public chat is a tab now, tracked in `chat_tabs`, not the
        // registry. Opening it makes the Chat window and a tab; closing the
        // window forgets the tabs.
        c.open_server_window(&mut ui, 1);
        assert!(ui.windows().window(ids::CHAT_WIN).is_some());
        assert!(!c.chat_tabs.is_empty(), "no public tab was opened");

        let mut ev = Vec::new();
        ui.windows_mut().close_window(ids::CHAT_WIN, &mut ev);
        for e in &ev {
            c.on_event(&mut ui, e);
        }
        assert!(
            c.chat_tabs.is_empty(),
            "closing the Chat window did not forget its tabs"
        );
    }

    /// The command line beats the settings file, and does not overwrite it.
    #[test]
    fn the_command_line_wins_over_the_settings_file() {
        home("the_command_line_wins_over_the_settings_file");
        let mut ui = ui();
        let args = Args {
            scale: Some(1.5),
            name: Some("from-the-command-line".into()),
            ..Args::default()
        };
        let c = Client::new_headless(&mut ui, args);
        assert_eq!(ui.user_scale(), 1.5);
        assert_eq!(c.settings.name, "from-the-command-line");
        // The measurer moved with it — a width measured at 1.0 is wrong at 1.5.
        assert_eq!(c.measure.scale(), ui.user_scale());
    }


    // -------------------------------------------------------------------------
    // Slice 7's glue: the frames `state::apply` does not decode, and the two
    // windows that write to every server at once
    // -------------------------------------------------------------------------
    //
    // Everything that needs a click is in `tests/` — `pm_and_icons.rs`,
    // `files_window.rs`, `news_window.rs`. What is here is the part of the
    // shell no window can be clicked to reach: the inbound news path, and
    // "sent to every live session".

    /// A live-looking session whose worker is this test, and no window at all.
    fn attached(c: &mut Client, id: ServerId) -> Receiver<NetCmd> {
        let (link, rx) = session::fake_link(id);
        let mut st = ServerState::new(id, "127.0.0.1", 10600 + id as u16);
        st.link = LinkState::Up;
        c.attach_for_test(st, link);
        rx
    }

    fn raws(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
        rx.try_iter()
            .filter_map(|c| match c {
                NetCmd::Raw { msgtype, payload } => Some((msgtype, payload)),
                _ => None,
            })
            .collect()
    }

    fn group(id: u32, name: &str, messages: u16) -> kdx_net::news::Newsgroup {
        kdx_net::news::Newsgroup {
            group_id: id,
            timestamp: 0,
            messages,
            name: name.to_string(),
            description: String::new(),
        }
    }

    fn post(id: u32, group_id: u32, title: &str) -> kdx_net::news::NewsMessage {
        kdx_net::news::NewsMessage {
            id,
            timestamp: 0,
            group_id,
            from: "wren".into(),
            login: "wren".into(),
            title: title.to_string(),
            body: "body".into(),
        }
    }

    /// **A 606 for a server with no window on screen still lands.** The same
    /// correction as `pm_and_icons.rs`'s mandatory test, at the other door:
    /// `state.rs` takes no `Ui` and neither does this path.
    #[test]
    fn a_newsgroup_list_lands_with_no_window_anywhere() {
        home("a_newsgroup_list_lands_with_no_window_anywhere");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let _rx = attached(&mut c, 1);
        assert!(ui.windows().window(news::WIN).is_none());

        c.sender()
            .send(Inbound {
                server: 1,
                ev: NetEvent::Frame {
                    msgtype: wirenews::op::NEWSGROUP_LIST,
                    payload: wirenews::build_newsgroup_list(&[
                        group(1, "General News", 2),
                        group(2, "Announcements", 0),
                    ]),
                },
            })
            .unwrap();
        c.on_frame(&mut ui, &[]);

        let names: Vec<&str> = c.server(1).unwrap().newsgroups.iter().map(|g| g.name.as_str()).collect();
        assert_eq!(names, vec!["General News", "Announcements"]);
    }

    /// A 613 for a board that is **loaded** moves the Count and asks for the one
    /// post it names — 609, not 607. *"That is what the vendor 1.620 client
    /// does; a 607 would re-read the whole group to learn one message."*
    #[test]
    fn a_613_moves_the_count_and_asks_for_that_one_post() {
        home("a_613_moves_the_count_and_asks_for_that_one_post");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let rx = attached(&mut c, 1);
        let tx = c.sender();

        // The board, and the tree beside it.
        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWSGROUP_LIST,
                payload: wirenews::build_newsgroup_list(&[group(7, "Fresh", 1)]),
            },
        })
        .unwrap();
        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWS_MESSAGES,
                payload: wirenews::build_news_messages(7, &[post(2, 7, "first")]),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);
        let _ = raws(&rx);
        assert_eq!(c.server(1).unwrap().news_msgs[&7].len(), 1);

        // The push. **`message_id` is an id and not a second count**: this is a
        // fresh group, so post two is id 3 in a group of 2.
        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWS_MESSAGE_POSTED,
                payload: wirenews::build_news_posted(7, 3, 2).to_vec(),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);

        assert_eq!(c.server(1).unwrap().newsgroups[0].messages, 2, "the Count did not move");
        assert_eq!(
            raws(&rx),
            vec![(
                wirenews::op::GET_NEWS_MESSAGE,
                wirenews::build_get_news_message(7, 3).to_vec()
            )],
            "a 613 must be answered with a 609 for the post it named"
        );

        // And the 610 that answers it merges into the board rather than
        // replacing it. The board then adds up to the Count, so no 607 follows.
        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWS_MESSAGE,
                payload: wirenews::build_news_message(7, &post(3, 7, "second")),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);
        let board = &c.server(1).unwrap().news_msgs[&7];
        assert_eq!(
            board.iter().map(|m| m.id).collect::<Vec<_>>(),
            vec![2, 3],
            "the 610 replaced the board instead of merging into it"
        );
        assert!(raws(&rx).is_empty(), "a board that adds up must not be re-read");
    }

    /// A 614 drops the row and needs no 609 — *"a 614 carries everything a
    /// client needs to drop a row"*.
    #[test]
    fn a_614_drops_the_post_and_asks_for_nothing() {
        home("a_614_drops_the_post_and_asks_for_nothing");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let rx = attached(&mut c, 1);
        let tx = c.sender();
        for ev in [
            NetEvent::Frame {
                msgtype: wirenews::op::NEWSGROUP_LIST,
                payload: wirenews::build_newsgroup_list(&[group(7, "Fresh", 2)]),
            },
            NetEvent::Frame {
                msgtype: wirenews::op::NEWS_MESSAGES,
                payload: wirenews::build_news_messages(7, &[post(2, 7, "a"), post(3, 7, "b")]),
            },
        ] {
            tx.send(Inbound { server: 1, ev }).unwrap();
        }
        c.on_frame(&mut ui, &[]);
        let _ = raws(&rx);

        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWS_MESSAGE_DELETED,
                payload: wirenews::build_news_deleted(7, 3, 1).to_vec(),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);

        assert_eq!(
            c.server(1).unwrap().news_msgs[&7].iter().map(|m| m.id).collect::<Vec<_>>(),
            vec![2]
        );
        assert_eq!(c.server(1).unwrap().newsgroups[0].messages, 1);
        assert!(raws(&rx).is_empty(), "a 614 needs no round trip");
    }

    /// A 613 for a group whose board is **not** loaded moves the Count and asks
    /// for nothing: `NewsNotice::count` is authoritative for the Count alone.
    #[test]
    fn a_613_for_an_unread_group_only_moves_the_count() {
        home("a_613_for_an_unread_group_only_moves_the_count");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let rx = attached(&mut c, 1);
        let tx = c.sender();
        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWSGROUP_LIST,
                payload: wirenews::build_newsgroup_list(&[group(7, "Fresh", 1)]),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);
        let _ = raws(&rx);

        tx.send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: wirenews::op::NEWS_MESSAGE_POSTED,
                payload: wirenews::build_news_posted(7, 3, 2).to_vec(),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);
        assert_eq!(c.server(1).unwrap().newsgroups[0].messages, 2);
        assert!(c.server(1).unwrap().news_msgs.is_empty());
        assert!(raws(&rx).is_empty(), "nothing was loaded, so nothing to fetch");
    }

    /// Opening the News window asks **every live server** for its newsgroups,
    /// and raising it again does not ask them a second time.
    #[test]
    fn opening_the_news_window_asks_every_live_server_once() {
        home("opening_the_news_window_asks_every_live_server_once");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let a = attached(&mut c, 1);
        let b = attached(&mut c, 2);

        c.open_news(&mut ui);
        assert!(ui.windows().window(news::WIN).is_some());
        // A `NewsGroups` to each, which the KDX worker sends as the 605.
        let sent_a: Vec<NetCmd> = a.try_iter().collect();
        let sent_b: Vec<NetCmd> = b.try_iter().collect();
        assert!(matches!(sent_a.as_slice(), [NetCmd::NewsGroups]), "{sent_a:?}");
        assert!(matches!(sent_b.as_slice(), [NetCmd::NewsGroups]), "{sent_b:?}");

        // Raising it must not re-ask: the tree is already there and a person
        // who wants it again has a Refresh button.
        c.open_news(&mut ui);
        assert!(raws(&a).is_empty());
        assert!(raws(&b).is_empty());
    }

    /// Apply in the identity window writes the settings file and puts one 100
    /// on **every** live link. That is what makes the window global: a name
    /// changed on one connection and not the others is a person who appears to
    /// be two people.
    #[test]
    fn applying_an_identity_writes_it_and_sends_it_to_every_server() {
        home("applying_an_identity_writes_it_and_sends_it_to_every_server");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let a = attached(&mut c, 1);
        let b = attached(&mut c, 2);
        c.open_identity(&mut ui);

        c.on_identity_action(
            &mut ui,
            identity::Action::Apply {
                chosen: Box::new(identity::Chosen {
                    name: "a new name".into(),
                    description: "and a note".into(),
                    foreground: kdx_ui::theme::Color(0x0011_2233),
                    background: kdx_ui::theme::Color(0x0044_5566),
                    icon: None,
                }),
                close: false,
            },
        );

        assert_eq!(c.settings.name, "a new name");
        // On the DISK, not only in the struct: written on change and not at
        // exit, so a client that is killed does not lose it.
        assert_eq!(store::Settings::load().name, "a new name");

        for rx in [&a, &b] {
            let sent = raws(rx);
            assert_eq!(sent.len(), 1, "{sent:?}");
            assert_eq!(sent[0].0, wiremsg::op::SET_IDENTITY);
            let rec = wiremsg::parse_user_record(&sent[0].1, 0).expect("a §6.1 record").0;
            assert_eq!(rec.name, "a new name");
            assert_eq!(rec.foreground, [0x11, 0x22, 0x33]);
            assert_eq!(rec.background, [0x44, 0x55, 0x66]);
        }
        // The window stays: `close: false` is Apply, and Save is the one that
        // shuts it.
        assert!(identity::is_open(&ui));
    }

    /// Apply also **writes the icon to disk**, and the record it sends carries
    /// it. Both halves in one action, because the bug was that neither
    /// happened: the settings file had no room for an icon and nothing wrote
    /// one anywhere else.
    #[test]
    fn applying_an_identity_stores_the_icon_where_the_next_run_looks() {
        home("applying_an_identity_stores_the_icon");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let a = attached(&mut c, 1);
        c.open_identity(&mut ui);

        let mut png = kdx_ui::raster::Buffer::new(4, 4);
        for (i, p) in png.px.iter_mut().enumerate() {
            *p = (i as u32) * 0x0011_0011;
        }
        let ic = icon::decode(&png.png_bytes()).expect("a picture");
        assert!(icon::stored().is_none(), "the home was not empty");

        c.on_identity_action(
            &mut ui,
            identity::Action::Apply {
                chosen: Box::new(identity::Chosen {
                    name: "wren".into(),
                    description: String::new(),
                    foreground: kdx_ui::theme::Color(0),
                    background: kdx_ui::theme::Color(0x00ff_cc00),
                    icon: Some(ic.clone()),
                }),
                close: false,
            },
        );

        // On the disk, in its own file — not on a `key = value` line.
        assert_eq!(icon::stored().as_ref(), Some(&ic));
        assert!(store::icon_path().is_file());
        let conf = std::fs::read_to_string(store::settings_path()).expect("a settings file");
        assert!(!conf.contains("icon"), "the icon leaked into settings.conf");

        // And the 100 that went out carries the same block.
        let sent = raws(&a);
        assert_eq!(sent.len(), 1, "{sent:?}");
        assert_eq!(
            icon_block_of(&sent[0].1),
            icon::to_block(&ic).expect("a block")
        );
    }

    /// The registry is the client's, so a global window opened twice is one
    /// window — raised, not built again beside itself.
    #[test]
    fn a_global_window_opened_twice_is_one_window() {
        home("a_global_window_opened_twice_is_one_window");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        for _ in 0..3 {
            c.open_messages(&mut ui);
            c.open_transfers(&mut ui);
            c.open_identity(&mut ui);
        }
        for id in [pm::WIN, xferwin::WIN, identity::WIN] {
            assert_eq!(
                ui.windows().iter().filter(|w| w.id() == id).count(),
                1,
                "{id:#x}"
            );
        }
    }

    /// A contact sheet of slice 7's windows, **put there by
    /// the shell** rather than by each module's own shot.
    ///
    /// Every module has an example that photographs its window alone; none of
    /// them can show what this shows — four windows opened through
    /// [`Client::show`], side by side, at the sizes and origins the shell gives
    /// them. *Every overflow in this project has been found by a person looking
    /// at a screen*, and two windows landing exactly on top of each other is an
    /// overflow no single-window picture has.
    #[test]
    fn shot_the_slice_7_windows() {
        home("shot_the_slice_7_windows");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let _a = attached(&mut c, 1);
        let mut ev = Vec::new();
        connect::close(&mut ui, &mut ev);
        c.sender()
            .send(Inbound {
                server: 1,
                ev: NetEvent::Frame {
                    msgtype: wirenews::op::NEWSGROUP_LIST,
                    payload: wirenews::build_newsgroup_list(&[
                        group(1, "General News", 2),
                        group(2, "Announcements", 0),
                    ]),
                },
            })
            .unwrap();
        c.on_frame(&mut ui, &[]);
        c.open_news(&mut ui);
        c.open_transfers(&mut ui);
        c.open_messages(&mut ui);
        c.open_identity(&mut ui);
        c.on_frame(&mut ui, &[]);

        // All four are up, and no two of them landed on the same spot: a
        // window exactly on top of another is indistinguishable from a window
        // that did not open, and the four origins are four constants in four
        // files that nothing else compares.
        let mut seen: Vec<(i32, i32)> = Vec::new();
        for id in [news::WIN, xferwin::WIN, pm::WIN, identity::WIN] {
            let r = ui
                .windows()
                .window(id)
                .unwrap_or_else(|| panic!("{id:#x} did not open"))
                .rect();
            assert!(!seen.contains(&(r.x, r.y)), "{id:#x} landed on another window");
            seen.push((r.x, r.y));
        }
        // The 606 reached the tree that was opened after it, which is the
        // whole of "state first, and windows are drawn from state".
        assert_eq!(c.server(1).unwrap().newsgroups.len(), 2);

        let out = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/slice7.png");
        ui.render_sheet(Some(&out));
    }

    /// An `Inbound` for a server nobody has heard of changes nothing at all.
    #[test]
    fn an_event_for_an_unknown_server_is_dropped() {
        home("an_event_for_an_unknown_server_is_dropped");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let tx = c.sender();
        tx.send(Inbound {
            server: 999,
            ev: NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: 1,
                text: "nowhere".into(),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);
        assert!(c.servers.is_empty());
        assert!(ui.windows().window(ids::server_win(999)).is_none());
    }
}
