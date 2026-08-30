//! The file browser's writes — 402, 403, 405, 407 and §7.9's 452.
//!
//! Ported from `impl/kdx_gui.py`'s `new_folder_window` (2901),
//! `rename_window` (2925), `delete_selected` (2955), `move_or_alias_window`
//! (1277) and `search_window` (2672), which are five functions there and four
//! windows here — Move and Make Alias share one, because §7.3 gives them one
//! request body and a port that built two would be inventing a difference the
//! protocol does not have.
//!
//! # The server had to come first
//!
//! Every one of these is a WRITE, and the read-only rule for public servers
//! makes a write untestable against anything but this tree's own `kdxd`. That
//! is why the six sat greyed in `menu::DEFERRED` for three slices with their
//! seams written out, and why the server grew the handlers before this file
//! existed: a client whose Delete could only be pointed at somebody else's
//! server is a client whose Delete cannot be tested at all.
//!
//! # What a form remembers, and why it is never a row
//!
//! Each window is **global** — there is exactly one draft (`ids.rs` argues it
//! at the ids) — so which file it is acting on is remembered here, in a
//! `thread_local`, at the moment the form opens. It is remembered as a **name
//! and a parent path**, never as a row or an index into
//! [`ServerState::listing`].
//!
//! `files::Hit` already makes that argument for a context menu, which lives for
//! the fraction of a second between a second-click and a pick. A form lives
//! much longer: somebody opens Rename, is interrupted, and comes back to it a
//! minute later — by which time a 401 answering somebody else's Refresh has
//! replaced the whole listing. A row number would then rename whatever has
//! moved into that row. A name cannot: the worst it can do is name something
//! that has since gone, and the server answers `3/103` for that, which is the
//! truth.
//!
//! # Three levels of refusal, and the client only owns the first
//!
//! A write can be refused by this window (an empty name), by §7.5's account
//! bitmap, or by §7.8's folder table — and the last two both arrive as a
//! type-1 `1/20` that says nothing about which. `captures/rust21` is why that
//! matters here: **no ordinary class holds `delete_items`, `rename_items` or
//! `move_out` in any stock folder item**, so on a stock server Delete, Rename
//! and Move are refused for everybody but an administrator however the account
//! bitmap is set. The status line therefore says *what the server refused*
//! rather than guessing why, and [`denied_note`] is the one sentence that
//! points at the two tables instead of at the account alone.

use std::cell::RefCell;

use kdx_net::files::{self as netfiles, SearchHit};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, Panel, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{NetCmd, ServerId};
use crate::text as gtext;

// =============================================================================
// The ids
// =============================================================================

const NAME_WIN: WidgetId = ids::FILE_NAME_WIN;
const N_LABEL: WidgetId = NAME_WIN + 0x01;
const N_FIELD: WidgetId = NAME_WIN + 0x02;
const N_OK: WidgetId = NAME_WIN + 0x03;
const N_CANCEL: WidgetId = NAME_WIN + 0x04;
const N_MSG: WidgetId = NAME_WIN + 0x05;

const DEST_WIN: WidgetId = ids::FILE_DEST_WIN;
const D_LABEL: WidgetId = DEST_WIN + 0x01;
const D_FIELD: WidgetId = DEST_WIN + 0x02;
const D_OK: WidgetId = DEST_WIN + 0x03;
const D_CANCEL: WidgetId = DEST_WIN + 0x04;
const D_HINT: WidgetId = DEST_WIN + 0x05;
const D_MSG: WidgetId = DEST_WIN + 0x06;

const DEL_WIN: WidgetId = ids::FILE_DELETE_WIN;
const X_ASK: WidgetId = DEL_WIN + 0x01;
const X_NOTE: WidgetId = DEL_WIN + 0x02;
const X_OK: WidgetId = DEL_WIN + 0x03;
const X_CANCEL: WidgetId = DEL_WIN + 0x04;

const LAUNCH_WIN: WidgetId = ids::FILE_LAUNCH_WIN;
const L_ASK: WidgetId = LAUNCH_WIN + 0x01;
const L_WARN: WidgetId = LAUNCH_WIN + 0x02;
const L_WHERE: WidgetId = LAUNCH_WIN + 0x03;
const L_OK: WidgetId = LAUNCH_WIN + 0x04;
const L_CANCEL: WidgetId = LAUNCH_WIN + 0x05;

const SEARCH_WIN: WidgetId = ids::FILE_SEARCH_WIN;
const S_LABEL: WidgetId = SEARCH_WIN + 0x01;
const S_FIELD: WidgetId = SEARCH_WIN + 0x02;
const S_GO: WidgetId = SEARCH_WIN + 0x03;
const S_LIST: WidgetId = SEARCH_WIN + 0x04;
const S_STATUS: WidgetId = SEARCH_WIN + 0x05;
const S_CATALOG: WidgetId = SEARCH_WIN + 0x06;
const S_CLOSE: WidgetId = SEARCH_WIN + 0x07;

/// Does this id belong to one of this module's windows?
///
/// The shell routes by block, as it does for `newsgroup::owns`. Every id above
/// is inside one of the four `0x0001_0000`-aligned blocks `ids.rs` reserves.
pub fn owns(id: WidgetId) -> bool {
    let base = id & !0xFFFF;
    base == NAME_WIN
        || base == DEST_WIN
        || base == DEL_WIN
        || base == LAUNCH_WIN
        || base == SEARCH_WIN
}

const FORM_W: i32 = 380;
const FORM_H: i32 = 132;
const DEST_H: i32 = 158;
const DEL_W: i32 = 380;
const DEL_H: i32 = 128;
const LAUNCH_W: i32 = 420;
const LAUNCH_H: i32 = 156;
const SEARCH_W: i32 = 520;
const SEARCH_H: i32 = 340;
const BUTTON_W: i32 = 90;
const FIELD_X: i32 = 108;

// =============================================================================
// What each form is acting on
// =============================================================================

/// The item a name box is about: a rename when `old` is set, a create when it
/// is not.
#[derive(Clone, Debug, PartialEq, Eq)]
struct NameTarget {
    server: ServerId,
    /// The folder the browser was standing in when the form opened.
    parent: Vec<String>,
    /// The item's current name, for a rename. `None` makes this New Folder.
    old: Option<String>,
}

/// The item a destination box is about.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DestTarget {
    server: ServerId,
    parent: Vec<String>,
    name: String,
    /// 403 rather than 407 — the same body, a different opcode.
    alias: bool,
}

/// The item a confirmation is about.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeleteTarget {
    server: ServerId,
    parent: Vec<String>,
    name: String,
}

/// What the Launch box is pointed at.
///
/// The item's **own** full path and not a parent and a name, because that is
/// what §7.11 corrected itself about: a 420 carries the full item path, and
/// the parent-plus-name shape every other item command takes is the one thing
/// that would make this send a well-formed message naming the wrong file.
struct LaunchTarget {
    server: ServerId,
    path: Vec<String>,
    shown: String,
}

thread_local! {
    static NAMING: RefCell<Option<NameTarget>> = const { RefCell::new(None) };
    static MOVING: RefCell<Option<DestTarget>> = const { RefCell::new(None) };
    static DELETING: RefCell<Option<DeleteTarget>> = const { RefCell::new(None) };
    static LAUNCHING: RefCell<Option<LaunchTarget>> = const { RefCell::new(None) };
    /// Which connection the search window is asking. A search is not *in* a
    /// folder, so this is the only thing it has to remember.
    static SEARCHING: RefCell<Option<ServerId>> = const { RefCell::new(None) };
}

/// Which server the search window is pointed at, if it is open.
///
/// The shell asks before routing a 453 into it: a reply from a connection the
/// window is not showing must not overwrite the results of one it is.
pub fn searching() -> Option<ServerId> {
    SEARCHING.with(|s| *s.borrow())
}

/// Forget every form's target. Test-only in practice, and the shell calls it
/// when a connection drops so a form cannot outlive the session it names.
pub fn forget() {
    NAMING.with(|t| *t.borrow_mut() = None);
    MOVING.with(|t| *t.borrow_mut() = None);
    DELETING.with(|t| *t.borrow_mut() = None);
    LAUNCHING.with(|t| *t.borrow_mut() = None);
    SEARCHING.with(|t| *t.borrow_mut() = None);
}

/// Split what somebody typed into a path into §7.3 components.
///
/// Empty segments are dropped, so `/Uploads//x/` and `Uploads/x` are the same
/// path and an empty box is the share root — which is what the Python's own
/// hint says in as many words. Each component is clipped on the way in for
/// app contract §4's reason: it is about to be measured by a `Label`.
pub fn split_path(text: &str) -> Vec<String> {
    text.split('/')
        .map(str::trim)
        .filter(|c| !c.is_empty())
        .map(|c| gtext::clip(c, gtext::CLIP_CELL))
        .collect()
}

// =============================================================================
// Opening the forms
// =============================================================================

/// One label, one field, two buttons — the shape all three forms share.
fn form(
    ui: &mut Ui,
    id: WidgetId,
    title: &str,
    height: i32,
    ev: &mut Vec<Event>,
) -> Window {
    ui.windows_mut().close_window(id, ev);
    let mut win = Window::new(id, Rect::new(320, 180, FORM_W, height), title);
    // A form has nothing to expand into — `identity`'s reason and
    // `newsgroup`'s.
    win.resizable = false;
    win.maximizable = false;
    win
}

/// New Folder, or Rename when `old` is set.
///
/// `parent` is the folder the browser was standing in **when the menu opened**,
/// which `files::Action::Context` already resolved; passing it in rather than
/// reading it here is what stops a form acting on a folder the browser has
/// since left.
pub fn open_name(
    ui: &mut Ui,
    server: ServerId,
    parent: &[String],
    old: Option<&str>,
    ev: &mut Vec<Event>,
) -> WidgetId {
    let th = ui.theme().clone();
    let renaming = old.is_some();
    let shown = old.map(|o| gtext::clip(o, gtext::CLIP_CELL));
    NAMING.with(|t| {
        *t.borrow_mut() = Some(NameTarget {
            server,
            parent: parent.to_vec(),
            old: shown.clone(),
        })
    });

    let mut win = form(
        ui,
        NAME_WIN,
        if renaming {
            "Kadex Rename"
        } else {
            "Kadex New Folder"
        },
        FORM_H,
        ev,
    );
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(
                N_LABEL,
                Point::new(16, 20),
                if renaming { "Rename to:" } else { "Folder name:" },
            )
            .color(th.text)
            .font(th.font)
            .max_w(FIELD_X - 20),
        ));
        c.base_mut().add(Box::new(
            TextField::new(N_FIELD, Point::new(FIELD_X, 16), FORM_W - FIELD_X - 16, &th)
                // Pre-filled with the current name, which the Python does too:
                // a rename is usually an edit of what is there, not a
                // replacement, and an empty box makes somebody retype it.
                .text(shown.clone().unwrap_or_default())
                .submit_on_enter(true),
        ));
        // Where a refusal lands. Empty until there is one.
        c.base_mut().add(Box::new(
            Label::new(N_MSG, Point::new(16, 52), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(FORM_W - 32),
        ));
        c.base_mut().add(Box::new(
            Button::new(
                N_OK,
                Point::new(FORM_W - 2 * BUTTON_W - 22, FORM_H - 44),
                BUTTON_W,
                if renaming { "Rename" } else { "Create" },
                &th,
            )
            .default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            N_CANCEL,
            Point::new(FORM_W - BUTTON_W - 16, FORM_H - 44),
            BUTTON_W,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(N_FIELD));
    id
}

/// Move, or Make Alias when `alias` is set.
pub fn open_dest(
    ui: &mut Ui,
    server: ServerId,
    parent: &[String],
    name: &str,
    alias: bool,
    ev: &mut Vec<Event>,
) -> WidgetId {
    let th = ui.theme().clone();
    let shown = gtext::clip(name, gtext::CLIP_CELL);
    MOVING.with(|t| {
        *t.borrow_mut() = Some(DestTarget {
            server,
            parent: parent.to_vec(),
            name: shown.clone(),
            alias,
        })
    });
    let verb = if alias { "Alias" } else { "Move" };
    let mut win = form(
        ui,
        DEST_WIN,
        if alias {
            "Kadex Make Alias"
        } else {
            "Kadex Move Item"
        },
        DEST_H,
        ev,
    );
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(
                D_LABEL,
                Point::new(16, 16),
                format!("{verb} {shown:?} to folder:"),
            )
            .color(th.text)
            .font(th.font)
            .max_w(FORM_W - 32),
        ));
        c.base_mut().add(Box::new(
            TextField::new(D_FIELD, Point::new(16, 44), FORM_W - 32, &th)
                // The folder it is in now, which is the folder somebody is
                // most likely to be editing a step of.
                .text(parent.join("/"))
                .submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(
            Label::new(
                D_HINT,
                Point::new(16, 74),
                "empty = the server root; separate folders with /",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(FORM_W - 32),
        ));
        c.base_mut().add(Box::new(
            Label::new(D_MSG, Point::new(16, 94), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(FORM_W - 32),
        ));
        c.base_mut().add(Box::new(
            Button::new(
                D_OK,
                Point::new(FORM_W - 2 * BUTTON_W - 22, DEST_H - 44),
                BUTTON_W,
                verb,
                &th,
            )
            .default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            D_CANCEL,
            Point::new(FORM_W - BUTTON_W - 16, DEST_H - 44),
            BUTTON_W,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(D_FIELD));
    id
}

/// "Move X to the Trash?"
///
/// **Cancel is the default button.** `newsgroup::open_delete` argues it and the
/// argument is the same one: everywhere else in this client Return means "do
/// the thing", and here the thing is a deletion. It is a smaller deletion than
/// a newsgroup's — §7.3's 405 is a move to `.trash` and not an unlink, so an
/// operator can still get it back until the trash is emptied — and the default
/// stays Cancel anyway, because a client cannot know that the server on the
/// other end implements the trash rather than unlinking.
pub fn open_delete(
    ui: &mut Ui,
    server: ServerId,
    parent: &[String],
    name: &str,
    is_folder: bool,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(DEL_WIN, ev);
    let th = ui.theme().clone();
    let shown = gtext::clip(name, gtext::CLIP_CELL);
    DELETING.with(|t| {
        *t.borrow_mut() = Some(DeleteTarget {
            server,
            parent: parent.to_vec(),
            name: shown.clone(),
        })
    });

    let mut win = Window::new(DEL_WIN, Rect::new(340, 210, DEL_W, DEL_H), "Kadex Delete");
    win.resizable = false;
    win.maximizable = false;
    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(
            Label::new(
                X_ASK,
                Point::new(16, 16),
                format!(
                    "Move {} {shown:?} to the Trash?",
                    if is_folder { "folder" } else { "file" }
                ),
            )
            .color(th.text)
            .font(th.font)
            .max_w(DEL_W - 32),
        ));
        c.add(Box::new(
            Label::new(
                X_NOTE,
                Point::new(16, 42),
                "405 moves it to the server's trash; emptying that is a \
                 separate act.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(DEL_W - 32),
        ));
        c.add(Box::new(Button::new(
            X_OK,
            Point::new(DEL_W - 2 * BUTTON_W - 22, DEL_H - 40),
            BUTTON_W,
            "Delete",
            &th,
        )));
        c.add(Box::new(
            Button::new(
                X_CANCEL,
                Point::new(DEL_W - BUTTON_W - 16, DEL_H - 40),
                BUTTON_W,
                "Cancel",
                &th,
            )
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(X_CANCEL));
    id
}

/// "Run X on the server host?" — 420 (§7.11).
///
/// **The one command in this client that acts outside it.** Every other write
/// here changes a file on somebody's server; this asks that server to *run* a
/// program. §7.11 is `CONFIRMED` about the message and explicit about what it
/// is: *"This is remote execution on the server host — the client shows an
/// explicit warning before sending."* So does this, in the accent colour, and
/// **Cancel is the default button** for `open_delete`'s reason at higher
/// stakes: everywhere else Return means "do the thing".
///
/// The window also says **where** it will run, because that is the whole
/// misunderstanding this box exists to prevent: somebody who has been
/// double-clicking files in a browser all afternoon has every reason to read
/// "Launch" as "open this on my computer", and it is the opposite.
///
/// # What this client cannot tell you
///
/// The vendor's client greys the command out for non-executables. This one
/// does not, and says so rather than pretending: §6.3 gives a listing a `kind`
/// word, a subtype and a derived type tag, and none of the three is a
/// `CONFIRMED` "this is executable" — nor could it be, for a server whose
/// operating system this client is never told. Folders are refused, because a
/// folder is not a program under any reading. Everything past that is the
/// server's launch privilege, which is the real gate and is on the far side.
pub fn open_launch(
    ui: &mut Ui,
    server: ServerId,
    path: &[String],
    where_from: &str,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(LAUNCH_WIN, ev);
    let th = ui.theme().clone();
    let shown = gtext::clip(path.last().map(String::as_str).unwrap_or(""), gtext::CLIP_CELL);
    LAUNCHING.with(|t| {
        *t.borrow_mut() = Some(LaunchTarget {
            server,
            path: path.to_vec(),
            shown: shown.clone(),
        })
    });

    let mut win = Window::new(
        LAUNCH_WIN,
        Rect::new(340, 210, LAUNCH_W, LAUNCH_H),
        "Kadex Launch On Server",
    );
    win.resizable = false;
    win.maximizable = false;
    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(
            Label::new(L_ASK, Point::new(16, 16), format!("Run {shown:?} on the server host?"))
                .color(th.text)
                .font(th.font)
                .max_w(LAUNCH_W - 32),
        ));
        c.add(Box::new(
            Label::new(
                L_WARN,
                Point::new(16, 42),
                "This executes on the server, not on your computer.",
            )
            // The accent — what the Python uses here, and the only line in
            // this file that is not `text_dim` — **but only where it can be
            // read**. `accent_hi` in the shipped theme is a dark red, the body
            // behind it is a dark grey, and the first picture of this window
            // had the one line that must not be skimmed as an illegible smear.
            // A hundred `.hap` themes make that a recurring problem and not a
            // one-off, which is why the rule lives in `kdx-ui`.
            .color(kdx_ui::Color::readable_on(th.accent_hi, th.body))
            .font(th.font_small)
            .max_w(LAUNCH_W - 32),
        ));
        c.add(Box::new(
            Label::new(
                L_WHERE,
                Point::new(16, 62),
                gtext::clip(where_from, gtext::CLIP_PROSE),
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(LAUNCH_W - 32),
        ));
        c.add(Box::new(Button::new(
            L_OK,
            Point::new(LAUNCH_W - 2 * BUTTON_W - 22, LAUNCH_H - 40),
            BUTTON_W,
            "Launch",
            &th,
        )));
        c.add(Box::new(
            Button::new(
                L_CANCEL,
                Point::new(LAUNCH_W - BUTTON_W - 16, LAUNCH_H - 40),
                BUTTON_W,
                "Cancel",
                &th,
            )
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(L_CANCEL));
    id
}

/// The search window: a term, a results list, and the catalog button.
///
/// The one window here that is **resizable**, because it holds results rather
/// than a draft and is meant to sit beside the browser.
pub fn open_search(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(SEARCH_WIN, ev);
    let th = ui.theme().clone();
    SEARCHING.with(|s| *s.borrow_mut() = Some(server));

    let mut win = Window::new(
        SEARCH_WIN,
        Rect::new(300, 120, SEARCH_W, SEARCH_H),
        "Kadex File Search",
    );
    win.min_w = 360;
    win.min_h = 240;
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(S_LABEL, Point::new(12, 16), "Find:")
                .color(th.text)
                .font(th.font)
                .max_w(44),
        ));
        c.base_mut().add(Box::new(
            TextField::new(S_FIELD, Point::new(56, 12), SEARCH_W - 56 - 12 - 84, &th)
                .submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(
            Button::new(
                S_GO,
                Point::new(SEARCH_W - 12 - 78, 12),
                78,
                "Search",
                &th,
            )
            .default(true),
        ));

        let mut lv = ListView::new(
            S_LIST,
            Rect::new(8, 44, SEARCH_W - 16, SEARCH_H - 44 - 76),
            vec![
                // The full path, because that is what a 453 carries and what
                // makes a hit actionable — a bare name would leave somebody
                // hunting for which folder it was in.
                Column::new("Path", SEARCH_W - 16 - 110),
                Column::new("Size", 100),
            ],
            &th,
        );
        lv.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(lv));

        c.base_mut().add(Box::new(
            Label::new(S_STATUS, Point::new(10, SEARCH_H - 66), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(SEARCH_W - 20),
        ));
        // **The catalog is a button and not something this window does for
        // you.** §7.9 is `CONFIRMED` that a server refuses a 452 until a 450
        // has been generated, and a catalog is a walk of the whole share — so
        // sending one automatically on every search would turn a keystroke
        // into an unbounded amount of somebody else's disk. The Python makes
        // it a button for the same reason.
        c.base_mut().add(Box::new(Button::new(
            S_CATALOG,
            Point::new(10, SEARCH_H - 44),
            120,
            "Build Catalog",
            &th,
        )));
        c.base_mut().add(Box::new(Button::new(
            S_CLOSE,
            Point::new(SEARCH_W - BUTTON_W - 12, SEARCH_H - 44),
            BUTTON_W,
            "Close",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(S_FIELD));
    id
}

// =============================================================================
// Writing into the windows
// =============================================================================

/// Is a given form on screen?
pub fn is_open(ui: &Ui, which: WidgetId) -> bool {
    ui.windows().window(which).is_some()
}

/// Put a line on a form's own message label.
///
/// Forms carry their own, rather than borrowing the browser's status line: the
/// form is what has focus, and a refusal reported behind it is a refusal
/// nobody reads.
pub fn set_message(ui: &mut Ui, win: WidgetId, line: &str) {
    let id = match win {
        NAME_WIN => N_MSG,
        DEST_WIN => D_MSG,
        SEARCH_WIN => S_STATUS,
        _ => return,
    };
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), id) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

/// Fill the search list from a 453.
pub fn show_results(ui: &mut Ui, hits: &[SearchHit]) {
    let rows: Vec<Vec<Cell>> = hits
        .iter()
        .map(|h| {
            vec![
                // Every component is a peer string and the join is measured by
                // a cell, so it is clipped as one (app contract §4).
                Cell::Text(gtext::clip(&h.path.join("/"), gtext::CLIP_CELL)),
                Cell::Text(human_size(h.size)),
            ]
        })
        .collect();
    let n = rows.len();
    let Some(w) = ui.windows_mut().window_mut(SEARCH_WIN) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), S_LIST) {
        lv.set_rows(rows, vec![RowStyle::default(); n]);
    }
    ui.windows_mut().mark_dirty();
}

/// What a hit's path is, by row — so the shell can browse to one.
pub fn result_path(ui: &Ui, row: usize, hits: &[SearchHit]) -> Option<Vec<String>> {
    let _ = ui;
    hits.get(row).map(|h| h.path.clone())
}

/// `impl/kdx_gui.py::human_size`, and `files.rs` has the same function for the
/// browser's own Size column.
fn human_size(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u + 1 < UNITS.len() {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// The sentence a `1/20` gets, and why it does not blame the account alone.
///
/// Two tables can refuse one of these and the wire says which of them did:
/// nothing. §7.5's account bitmap and §7.8's folder table are independent, and
/// `captures/rust21` measured that **no ordinary class holds `delete_items`,
/// `rename_items` or `move_out` in any stock folder item** — so on a stock
/// server the folder table is the one that refuses, whatever the account
/// bitmap says, and a client that reported "your account may not do that"
/// would be sending somebody to change the wrong setting.
pub fn denied_note(verb: &str) -> String {
    format!(
        "the server refused to {verb} it (1/20) — that is the account's \
         privileges or the folder's access list, and the reply does not say which"
    )
}

// =============================================================================
// Events
// =============================================================================

/// What the shell should do about an event in one of these windows.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Handled here.
    None,
    /// 402 Create Folder.
    CreateFolder {
        server: ServerId,
        parent: Vec<String>,
        name: String,
    },
    /// 411 Set File/Folder Info — the rename. `path` is the item's OWN path.
    Rename {
        server: ServerId,
        path: Vec<String>,
        new_name: String,
    },
    /// 407 Move, or 403 Create Alias when `alias` is set.
    MoveTo {
        server: ServerId,
        dest: Vec<String>,
        parent: Vec<String>,
        name: String,
        alias: bool,
    },
    /// 405 Move To Trash.
    Trash {
        server: ServerId,
        parent: Vec<String>,
        name: String,
    },
    /// 420 Launch File — **remote execution on the server's host** (§7.11).
    ///
    /// The item's own full path, which is what a 420 carries.
    Launch {
        server: ServerId,
        path: Vec<String>,
        /// What to say afterwards, kept here so the shell does not have to
        /// reach back into a `thread_local` that the close has already emptied.
        shown: String,
    },
    /// 452 File Search.
    Search { server: ServerId, term: String },
    /// 450 Generate Catalog.
    Catalog { server: ServerId },
    /// Browse to the folder a search hit is in — a double-click on a result.
    Reveal { server: ServerId, row: usize },
    /// Shut this window.
    Close(WidgetId),
}

impl Action {
    /// The frame this action wants on the wire, if it wants one.
    ///
    /// **`None` for a body that will not encode**, rather than a truncated one:
    /// every builder here is fallible because §7.3's lengths are `u8`s, and a
    /// name this client clipped to `CLIP_CELL` on the way in cannot overflow
    /// one — so a `None` means something upstream skipped the clip, and
    /// sending a shortened name would act on a file nobody asked about.
    pub fn command(&self) -> Option<NetCmd> {
        match self {
            // The four writes are commands the worker renders — a 402/411/
            // 407-403/405 on KDX, a 205/207/208-209/204 on Hotline — and a
            // body that will not encode is the worker's to refuse.
            Action::CreateFolder { parent, name, .. } => Some(NetCmd::FileNewFolder {
                parent: parent.clone(),
                name: name.clone(),
            }),
            Action::Rename { path, new_name, .. } => Some(NetCmd::FileRename {
                path: path.clone(),
                new_name: new_name.clone(),
            }),
            Action::MoveTo {
                dest,
                parent,
                name,
                alias,
                ..
            } => Some(NetCmd::FileMove {
                parent: parent.clone(),
                name: name.clone(),
                dest: dest.clone(),
                alias: *alias,
            }),
            Action::Trash { parent, name, .. } => Some(NetCmd::FileTrash {
                parent: parent.clone(),
                name: name.clone(),
            }),
            // KDX's own three stay raw: a 420 runs a program (§7.11), and the
            // search and the catalog are §7.9's.
            Action::Launch { path, .. } => Some(NetCmd::Raw {
                msgtype: netfiles::op::LAUNCH_FILE,
                payload: netfiles::build_launch_file(path).ok()?,
            }),
            Action::Search { term, .. } => Some(NetCmd::Raw {
                msgtype: netfiles::op::FILE_SEARCH,
                payload: netfiles::build_file_search(term),
            }),
            Action::Catalog { .. } => Some(NetCmd::Raw {
                msgtype: netfiles::op::GENERATE_CATALOG,
                payload: Vec::new(),
            }),
            // Spelled out for [`Action::server`]'s reason, which is the same
            // reason and was found the same way: the three that put nothing on
            // the wire are named, so a fourth cannot join them by accident.
            Action::None | Action::Close(_) | Action::Reveal { .. } => None,
        }
    }

    /// Which connection this is for, when it is for one.
    pub fn server(&self) -> Option<ServerId> {
        // **`Close` spelled out and no wildcard.** This was `_ => None`, and a
        // variant added afterwards therefore compiled clean, returned `None`,
        // and made the shell drop the frame on the floor: the window opened,
        // the button clicked, the form closed, and nothing went on the wire.
        // The next variant added here has to fail to compile instead.
        match self {
            Action::CreateFolder { server, .. }
            | Action::Rename { server, .. }
            | Action::MoveTo { server, .. }
            | Action::Trash { server, .. }
            | Action::Launch { server, .. }
            | Action::Search { server, .. }
            | Action::Catalog { server, .. }
            | Action::Reveal { server, .. } => Some(*server),
            Action::None | Action::Close(_) => None,
        }
    }
}

/// One event that belongs to one of this module's windows.
pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, N_OK) => name_ok(ui),
        (EventKind::Clicked, N_CANCEL) => Action::Close(NAME_WIN),
        (EventKind::Clicked, D_OK) => dest_ok(ui),
        (EventKind::Clicked, D_CANCEL) => Action::Close(DEST_WIN),
        (EventKind::Clicked, X_OK) => DELETING.with(|t| match t.borrow().as_ref() {
            Some(d) => Action::Trash {
                server: d.server,
                parent: d.parent.clone(),
                name: d.name.clone(),
            },
            None => Action::Close(DEL_WIN),
        }),
        (EventKind::Clicked, X_CANCEL) => Action::Close(DEL_WIN),
        (EventKind::Clicked, L_OK) => LAUNCHING.with(|t| match t.borrow().as_ref() {
            Some(l) => Action::Launch {
                server: l.server,
                path: l.path.clone(),
                shown: l.shown.clone(),
            },
            None => Action::Close(LAUNCH_WIN),
        }),
        (EventKind::Clicked, L_CANCEL) => Action::Close(LAUNCH_WIN),
        (EventKind::Clicked, S_GO) => search_go(ui),
        (EventKind::Clicked, S_CATALOG) => match searching() {
            Some(server) => Action::Catalog { server },
            None => Action::None,
        },
        (EventKind::Clicked, S_CLOSE) => Action::Close(SEARCH_WIN),
        // Return in any of the three fields is the form's OK button.
        (EventKind::Submitted, N_FIELD) => name_ok(ui),
        (EventKind::Submitted, D_FIELD) => dest_ok(ui),
        (EventKind::Submitted, S_FIELD) => search_go(ui),
        // A double-click on a hit browses to the folder it is in. `Activated`
        // and not `Selected`, for `newsgroup`'s reason: a list fires selection
        // for arrow keys too, and walking the results with the keyboard would
        // send a 400 per row.
        (EventKind::Activated(row), S_LIST) => match searching() {
            Some(server) => Action::Reveal { server, row: *row },
            None => Action::None,
        },
        _ => Action::None,
    }
}

/// OK in the name box: a create or a rename, whichever it was opened as.
fn name_ok(ui: &mut Ui) -> Action {
    let typed = field_text(ui, N_FIELD);
    let name = typed.trim().to_string();
    let Some(target) = NAMING.with(|t| t.borrow().clone()) else {
        return Action::Close(NAME_WIN);
    };
    if name.is_empty() {
        set_message(ui, NAME_WIN, "a name is needed");
        return Action::None;
    }
    // §7.3's components are `u8`-counted BYTES, and a 200-character name can be
    // 600 of them — the same expansion `build_path` refuses rather than
    // truncates. Saying so here is better than a builder returning `None` and
    // the request vanishing.
    if name.len() > netfiles::PATH_COMPONENT_MAX {
        set_message(
            ui,
            NAME_WIN,
            &format!(
                "that name is {} bytes; {} is the most a path component can carry",
                name.len(),
                netfiles::PATH_COMPONENT_MAX
            ),
        );
        return Action::None;
    }
    match &target.old {
        // Rename. A name that has not changed is a no-op, and sending a 411
        // that renames a file to itself is a write nobody asked for.
        Some(old) => {
            if &name == old {
                return Action::Close(NAME_WIN);
            }
            let mut path = target.parent.clone();
            path.push(old.clone());
            Action::Rename {
                server: target.server,
                path,
                new_name: name,
            }
        }
        None => Action::CreateFolder {
            server: target.server,
            parent: target.parent.clone(),
            name,
        },
    }
}

/// OK in the destination box.
fn dest_ok(ui: &mut Ui) -> Action {
    let dest = split_path(&field_text(ui, D_FIELD));
    let Some(target) = MOVING.with(|t| t.borrow().clone()) else {
        return Action::Close(DEST_WIN);
    };
    // Moving something into the folder it is already in is a no-op the server
    // would answer with an error; saying so here costs a round trip less.
    if dest == target.parent {
        set_message(ui, DEST_WIN, "it is already in that folder");
        return Action::None;
    }
    Action::MoveTo {
        server: target.server,
        dest,
        parent: target.parent.clone(),
        name: target.name.clone(),
        alias: target.alias,
    }
}

/// Search, or say why not.
fn search_go(ui: &mut Ui) -> Action {
    let term = field_text(ui, S_FIELD).trim().to_string();
    let Some(server) = searching() else {
        return Action::None;
    };
    if term.is_empty() {
        set_message(ui, SEARCH_WIN, "type something to search for");
        return Action::None;
    }
    set_message(ui, SEARCH_WIN, &format!("searching for {term:?}…"));
    Action::Search { server, term }
}

/// The text in a field, or `""` when the window holding it has gone.
fn field_text(ui: &mut Ui, id: WidgetId) -> String {
    let win = id & !0xFFFF;
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return String::new();
    };
    widget_mut::<TextField>(w.content_mut(), id)
        .map(|f| f.value().to_string())
        .unwrap_or_default()
}
