//! The address book: `~/.kdx/addressbook.tsv`, its window, and its editor.
//!
//! Ported from `impl/kdx_gui.py::addressbook_window`, `_addrbook_edit`,
//! `_addrbook_connect`, `_addrbook_remove`, `load_addressbook` and
//! `save_addressbook`, including the reason editing exists at all: *"Editing an
//! entry at all was missing, which made a typo mean deleting and retyping the
//! whole thing."*
//!
//! # The password is in that file in the clear
//!
//! As it is in the Python's JSON, and this is stated rather than glossed. There
//! is nothing to encrypt it with that would not also be on that disk, next to
//! it, readable by the same process: a key file beside the ciphertext is
//! obfuscation with a ceremony around it, and calling it encryption would be
//! worse than saying plainly what this is. What the file gets instead is mode
//! `0600` under `#[cfg(unix)]` — the same protection `~/.ssh/id_rsa` has and
//! for the same reason.
//!
//! A person who does not want a password on disk leaves the field empty; the
//! connect box then asks for it every time, and everything else in the entry is
//! still saved.
//!
//! # Why a tab-separated file and not JSON
//!
//! `rust/README.md`: this tree ships no parser it does not need. Seven columns
//! is not a document format. The escaping is
//! [`crate::store::field`]/[`unfield`](crate::store::unfield), copied from
//! `kdx-cli`, so a name with a tab in it survives being written down.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView};
use kdx_ui::widgets::{widget_mut, Button, CheckBox, Event, EventKind, Label, TextField, WidgetId};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget};

use crate::connect::Prefill;
use crate::ids;
use crate::store;

// =============================================================================
// The window's own ids
// =============================================================================

/// The list of entries.
pub const WIN: WidgetId = ids::BOOK_WIN;
const LIST: WidgetId = WIN + 0x01;
const B_CONNECT: WidgetId = WIN + 0x02;
const B_ADD: WidgetId = WIN + 0x03;
const B_EDIT: WidgetId = WIN + 0x04;
const B_REMOVE: WidgetId = WIN + 0x05;
const B_CLOSE: WidgetId = WIN + 0x06;
const STATUS: WidgetId = WIN + 0x07;

/// The one-entry editor, opened over the book.
pub const EDIT_WIN: WidgetId = ids::BOOK_EDIT_WIN;
const E_FIELD: WidgetId = EDIT_WIN + 0x10; // + 0..6, one per row
const E_TRACKER: WidgetId = EDIT_WIN + 0x02;
const E_AUTO: WidgetId = EDIT_WIN + 0x05;
const E_SAVE: WidgetId = EDIT_WIN + 0x03;
const E_CANCEL: WidgetId = EDIT_WIN + 0x04;

/// Whether an id belongs to either of this module's two windows, so the shell
/// can route the whole block here without knowing what is in it.
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + 0x1000).contains(&id) || (EDIT_WIN..EDIT_WIN + 0x1000).contains(&id)
}

// =============================================================================
// An entry
// =============================================================================

/// One line of the book.
///
/// The columns and their order are `_addrbook_edit`'s `rows` tuple plus its
/// checkbox, so a person moving between the two clients meets the same six
/// fields in the same order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// The entry's label in the book — NOT the name used on the server. The
    /// Python keeps the two apart for the same reason the original client does:
    /// *"the entry's `name` is its label in the book; the name to use on the
    /// server is a separate field"*.
    pub name: String,
    /// `host`, `host:port`, or `[v6]:port`. Parsed by `connect.rs`, not here:
    /// an address is checked at the moment somebody asks to dial it, so a book
    /// entry that is wrong can still be opened and corrected.
    pub address: String,
    pub login: String,
    /// In the clear. See the module comment.
    pub password: String,
    /// What to call ourselves on that server.
    pub nick: String,
    pub comments: String,
    /// A tracker is a directory of servers (§7.9a) and dialling one as a server
    /// fails in a way that reads like a broken address. This slice carries the
    /// flag and says so; `session::dial` growing a `Kind` is the seam.
    pub tracker: bool,
    /// Dial this entry when the client starts.
    ///
    /// Asked for from real use: *"Address book could include a 'connect on
    /// startup' option so that users don't have to connect manually to their
    /// favorite servers."* More than one entry may carry it — the client holds
    /// several servers at once, which is the whole reason `state.rs` is keyed
    /// by connection — and they are dialled in the order they sit in the book.
    ///
    /// Whatever the entry holds is what is dialled, an empty password
    /// included — `connect::submit` never asks for anything, it sends what the
    /// fields say, and an empty login there becomes `guest`. So an entry left
    /// without a password because its owner did not want one on disk will be
    /// refused by the server at startup rather than prompting, which is
    /// visible and undoable; marking such an entry is a choice, not a trap.
    pub autoconnect: bool,
}

impl Entry {
    /// What the connect window should be typed with.
    pub fn prefill(&self) -> Prefill {
        Prefill {
            address: self.address.clone(),
            login: self.login.clone(),
            password: self.password.clone(),
            nick: self.nick.clone(),
            tracker: self.tracker,
        }
    }

    /// One line of the file. Eight columns, always — a shorter line would be
    /// ambiguous about which field was missing.
    ///
    /// The eighth is newer than the other seven, and `from_line` reads a
    /// missing column as absent rather than refusing the line, so a book
    /// written before it existed still loads and every entry in it is
    /// `manual` — which is what those entries did.
    fn to_line(&self) -> String {
        let f = store::field;
        [
            f(&self.name),
            f(&self.address),
            f(&self.login),
            f(&self.password),
            f(&self.nick),
            f(&self.comments),
            (if self.tracker { "tracker" } else { "server" }).to_string(),
            (if self.autoconnect { "auto" } else { "manual" }).to_string(),
        ]
        .join("\t")
    }

    /// The reverse. A line with fewer than eight columns is read as far as it
    /// goes rather than dropped: this is a file people edit, and it is how a
    /// book written before the eighth column still loads.
    fn from_line(line: &str) -> Option<Entry> {
        let cols: Vec<&str> = line.split('\t').collect();
        let get = |i: usize| cols.get(i).map(|s| store::unfield(s)).unwrap_or_default();
        let address = get(1);
        if address.is_empty() {
            return None;
        }
        Some(Entry {
            name: get(0),
            address,
            login: get(2),
            password: get(3),
            nick: get(4),
            comments: get(5),
            tracker: get(6) == "tracker",
            autoconnect: get(7) == "auto",
        })
    }
}

// =============================================================================
// The file
// =============================================================================

/// Read the book. An unreadable or absent file is an empty book — the Python's
/// bare `except: return []`, and for the same reason: a client that will not
/// start because a file it has never written is malformed is worse than one
/// that starts empty.
pub fn load() -> Vec<Entry> {
    read(&store::book_path())
}

/// The same, from a named file.
pub fn read(path: &std::path::Path) -> Vec<Entry> {
    let Ok(bytes) = std::fs::read(path) else {
        return Vec::new();
    };
    String::from_utf8_lossy(&bytes)
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .filter_map(Entry::from_line)
        .collect()
}

/// Write it back. `Err` carries what to say in the status line, which is what
/// `save_addressbook`'s `except` does.
pub fn save(entries: &[Entry]) -> Result<(), String> {
    write(&store::book_path(), entries)
}

/// The same, to a named file. The file is created `0600` **before** anything is
/// written to it, so a password is never briefly world-readable — creating it
/// and then chmod-ing would leave exactly that window open.
pub fn write(path: &std::path::Path, entries: &[Entry]) -> Result<(), String> {
    use std::io::Write as _;

    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut f = opts
        .open(path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = String::from(
        "# kdx-gui address book. One entry per line, seven tab-separated columns:\n\
         # name, address, login, password, name-on-server, comments, server|tracker\n\
         # THE PASSWORD IS IN THE CLEAR. Leave it empty to be asked each time.\n",
    );
    for e in entries {
        out.push_str(&e.to_line());
        out.push('\n');
    }
    f.write_all(out.as_bytes())
        .map_err(|e| format!("{}: {e}", path.display()))
}

// =============================================================================
// What the shell should do
// =============================================================================

/// What an event in either window amounts to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The window handled it itself.
    None,
    /// Open the connect box typed with this entry — `_addrbook_connect`.
    Connect(Box<Prefill>),
    /// Close the book.
    Close,
    /// A second-click on the list asked for commands.
    ///
    /// `entry` is the WHOLE entry under the pointer, resolved here and now
    /// rather than as a row number. The book is re-read from disk on every
    /// look ([`selected`] says why), so the row a menu was opened on can be a
    /// different entry by the time an item is picked — another window of this
    /// client, or another program, may have written the file in between. This
    /// is `serverwin`'s user-list rule applied to a list whose backing store
    /// is not even in this process.
    Context {
        at: Point,
        entry: Option<Box<Entry>>,
    },
}

// =============================================================================
// The book window
// =============================================================================

const GEOM: Rect = Rect::new(240, 120, 458, 240);
// Two checkboxes under the six rows now, so the window is a row taller
// than the Python's.
const EDIT_GEOM: Rect = Rect::new(320, 180, 418, 286);

/// The six rows of the editor, in `_addrbook_edit`'s order.
const EDIT_ROWS: [(&str, bool); 6] = [
    ("Name:", false),
    ("Address:", false),
    ("Login:", false),
    ("Password:", true),
    ("Name on server:", false),
    ("Comments:", false),
];

/// Open the book, or raise it if it is already up.
///
/// The entries are read from disk here rather than held by the shell: the file
/// is small, it is the authority, and a book that shows what is actually saved
/// cannot disagree with it after a failed write.
pub fn open(ui: &mut Ui, ev: &mut Vec<Event>) -> WidgetId {
    if ui.windows().window(WIN).is_some() {
        ui.windows_mut().raise_window(WIN, ev);
        refresh(ui);
        return WIN;
    }
    let th = ui.theme().clone();
    let mut win = Window::new(WIN, GEOM, "Kadex Address Book");

    let list = ListView::new(
        LIST,
        Rect::new(6, 6, 446, 160),
        vec![
            Column::new("Name", 130),
            Column::new("Type", 56),
            Column::new("Address", 150),
            Column::new("Login", 84),
        ],
        &th,
    );

    let buttons = [
        (B_CONNECT, 6, "Connect", true),
        (B_ADD, 90, "Add...", false),
        (B_EDIT, 174, "Edit...", false),
        (B_REMOVE, 258, "Remove", false),
        // Spelled exactly `Close`, because `WindowSet::on_key` finds a button
        // named `Cancel` or `Close` for Escape. Renaming it to "Done" would
        // silently take Escape away from this window.
        (B_CLOSE, 342, "Close", false),
    ];

    let c = win.content_mut().base_mut();
    c.add(Box::new(list));
    for (id, x, text, default) in buttons {
        c.add(Box::new(
            Button::new(id, Point::new(x, 174), 78, text, &th).default(default),
        ));
    }
    // Built WITH a colour: `Label` stores one colour and `remap_colors` moves
    // only what is stored, so a label built without one can never be recoloured
    // — by a failed save here, or by an appearance change later.
    c.add(Box::new(
        Label::new(STATUS, Point::new(6, 204), "")
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(446),
    ));

    ui.windows_mut().add_window(win);
    refresh(ui);
    WIN
}

/// Is it on screen? The window set is the authority, never a remembered flag.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Re-read the file and redraw the list. A no-op when the window is shut, so
/// the shell may call it after any change without asking first.
pub fn refresh(ui: &mut Ui) {
    let entries = load();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    let Some(lv) = widget_mut::<ListView>(w.content_mut(), LIST) else {
        return;
    };
    if entries.is_empty() {
        // `refresh`'s `or [["(empty)", "", "", ""]]`: a book with nothing in it
        // should say so rather than look like a drawing failure.
        lv.set_rows(
            vec![vec![
                Cell::from("(empty)"),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ]],
            Vec::new(),
        );
        lv.set_selected(None);
        return;
    }
    let rows: Vec<Vec<Cell>> = entries
        .iter()
        .map(|e| {
            vec![
                Cell::from(e.name.as_str()),
                Cell::from(if e.tracker { "Tracker" } else { "Server" }),
                Cell::from(e.address.as_str()),
                Cell::from(e.login.as_str()),
            ]
        })
        .collect();
    lv.set_rows(rows, Vec::new());
}

/// Say something on the book's own status line.
pub fn set_status(ui: &mut Ui, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), STATUS) {
        l.set_text(text.to_string());
    }
}

/// Which entry is selected, if the list has a real row selected.
///
/// Re-read from disk, which is the same decision [`refresh`] makes: the row
/// index means an index into the file's entries, and the file is what a Connect
/// or a Remove acts on.
fn selected(ui: &Ui) -> Option<(usize, Entry)> {
    let w = ui.windows().window(WIN)?;
    let lv = kdx_ui::widgets::find(&w.content, LIST)?
        .as_any()
        .downcast_ref::<ListView>()?;
    let i = lv.selected()?;
    let entries = load();
    entries.get(i).cloned().map(|e| (i, e))
}

// =============================================================================
// Events
// =============================================================================

/// One event that belongs to the book or to its editor.
pub fn on_event(ui: &mut Ui, e: &Event, ev: &mut Vec<Event>) -> Action {
    match (&e.kind, e.id) {
        // Double-click a row: connect, which is `on_activate`.
        (EventKind::Activated(_), LIST) | (EventKind::Clicked, B_CONNECT) => match selected(ui) {
            Some((_, entry)) => Action::Connect(Box::new(entry.prefill())),
            None => {
                set_status(ui, "select an entry first");
                Action::None
            }
        },
        (EventKind::Clicked, B_ADD) => {
            open_editor(ui, None, ev);
            Action::None
        }
        (EventKind::Clicked, B_EDIT) => match selected(ui) {
            Some((i, entry)) => {
                open_editor(ui, Some((i, entry)), ev);
                Action::None
            }
            None => {
                set_status(ui, "select an entry to edit");
                Action::None
            }
        },
        (EventKind::Clicked, B_REMOVE) => {
            match selected(ui) {
                Some((i, _)) => {
                    let mut entries = load();
                    entries.remove(i);
                    commit(ui, &entries);
                }
                None => set_status(ui, "select an entry to remove"),
            }
            Action::None
        }
        (EventKind::Clicked, B_CLOSE) => Action::Close,
        (EventKind::ContextRequested { row, at }, LIST) => Action::Context {
            at: *at,
            // Through [`selected`] and not through `row`: `ListView` has
            // already made the second-clicked row the selected one, and
            // `selected` is the single place that re-reads the file and bounds
            // the index against it.
            entry: row.and_then(|_| selected(ui)).map(|(_, e)| Box::new(e)),
        },

        // --- the editor ----------------------------------------------------
        (EventKind::Clicked, E_SAVE) | (EventKind::Submitted, _) if owns(e.id) => {
            save_editor(ui, ev);
            Action::None
        }
        (EventKind::Clicked, E_CANCEL) => {
            ui.windows_mut().close_window(EDIT_WIN, ev);
            Action::None
        }
        _ => Action::None,
    }
}

/// Which line of the file `entry` is, or `None` because it has gone.
///
/// By VALUE, which is the only identity a line of a tab-separated file has:
/// there is no id column, and adding one would change a format `kdx-cli` also
/// reads. Two lines identical in all seven fields are the same entry in every
/// respect anybody could act on, so the first match is the match.
fn index_of(entries: &[Entry], entry: &Entry) -> Option<usize> {
    entries.iter().position(|e| e == entry)
}

/// Open the editor from the context menu — on `entry`, or on a new line.
///
/// `entry` is re-found in the file rather than trusted: it was read when the
/// menu opened, and [`open_editor`] wants the index the file has NOW.
/// Deliberately still opens the editor when it has gone, as an Add: losing the
/// row you clicked is a reason to say so, not a reason to do nothing.
pub fn open_edit(ui: &mut Ui, entry: Option<&Entry>, ev: &mut Vec<Event>) {
    let found = entry.and_then(|e| {
        let entries = load();
        index_of(&entries, e).map(|i| (i, e.clone()))
    });
    if entry.is_some() && found.is_none() {
        set_status(ui, "that entry is no longer in the book");
    }
    open_editor(ui, found, ev);
}

/// Take `entry` out of the book — `_addrbook_remove`, from the menu.
///
/// Returns false and says so when the entry has gone, which is the case this
/// exists for: removing "the row that is there now" after the file changed
/// under the menu would delete somebody else's line.
pub fn remove_entry(ui: &mut Ui, entry: &Entry) -> bool {
    let mut entries = load();
    let Some(i) = index_of(&entries, entry) else {
        set_status(ui, "that entry is no longer in the book");
        return false;
    };
    entries.remove(i);
    commit(ui, &entries);
    true
}

/// Write the book and tell the person if it did not land.
/// Add an entry built elsewhere — the server browser's "Add to Book" — to the
/// book on disk.
///
/// Returns `true` when it was added, `false` when an entry with the same
/// **address** is already present (the book is left untouched). The dedup key
/// is the address string, identical to [`save_editor`]'s rule, so the two
/// agree. Saves and refreshes the book window through the same [`commit`] path.
pub fn add_entry(ui: &mut Ui, entry: Entry) -> bool {
    if entry.address.is_empty() {
        return false;
    }
    let mut entries = load();
    if entries.iter().any(|x| x.address == entry.address) {
        return false;
    }
    entries.push(entry);
    commit(ui, &entries);
    true
}

fn commit(ui: &mut Ui, entries: &[Entry]) {
    match save(entries) {
        Ok(()) => set_status(ui, ""),
        // `save_addressbook`'s wording. A silent failure here means somebody
        // types an entry, closes the window and finds it gone next week.
        Err(e) => set_status(ui, &format!("address book save failed: {e}")),
    }
    refresh(ui);
}

// =============================================================================
// The editor
// =============================================================================

/// Add a new entry, or edit one in place.
///
/// Which of the two is remembered in the window's TITLE and nowhere else: the
/// alternative is a flag in the shell that can disagree with what is on screen.
/// [`save_editor`] reads the title back, matches the address against the file,
/// and replaces or appends accordingly — so an entry edited into an address
/// that already exists updates that one rather than making a duplicate.
fn open_editor(ui: &mut Ui, entry: Option<(usize, Entry)>, ev: &mut Vec<Event>) {
    ui.windows_mut().close_window(EDIT_WIN, ev);
    let th = ui.theme().clone();
    let e = entry.map(|(_, e)| e).unwrap_or_default();
    let adding = e.address.is_empty();
    let title = if adding {
        "Kadex Address Book Entry"
    } else {
        "Kadex Edit Entry"
    };
    let mut win = Window::new(EDIT_WIN, EDIT_GEOM, title);
    let values = [
        e.name.as_str(),
        e.address.as_str(),
        e.login.as_str(),
        e.password.as_str(),
        e.nick.as_str(),
        e.comments.as_str(),
    ];

    {
        let c = win.content_mut().base_mut();
        for (i, ((label, secret), value)) in EDIT_ROWS.iter().zip(values).enumerate() {
            let y = 12 + i as i32 * 28;
            c.add(Box::new(
                Label::new(EDIT_WIN + 0x100 + i as u32, Point::new(12, y), *label)
                    .color(th.text)
                    .font(th.font),
            ));
            c.add(Box::new(
                TextField::new(E_FIELD + i as u32, Point::new(120, y - 4), 280, &th)
                    .text(value)
                    .secret(*secret)
                    .submit_on_enter(true),
            ));
        }
        c.add(Box::new(
            CheckBox::new(
                E_TRACKER,
                Point::new(120, 12 + EDIT_ROWS.len() as i32 * 28),
                "Tracker (a directory of servers)",
                &th,
            )
            .checked(e.tracker)
            .width(250),
        ));
        c.add(Box::new(
            CheckBox::new(
                E_AUTO,
                Point::new(120, 12 + EDIT_ROWS.len() as i32 * 28 + 24),
                "Connect when the client starts",
                &th,
            )
            .checked(e.autoconnect)
            .width(250),
        ));
        c.add(Box::new(
            Button::new(E_SAVE, Point::new(226, 246), 84, "Save", &th).default(true),
        ));
        c.add(Box::new(Button::new(
            E_CANCEL,
            Point::new(316, 246),
            84,
            "Cancel",
            &th,
        )));
    }
    ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(E_FIELD));
}

/// Read the editor's fields, write them into the book, and close it.
fn save_editor(ui: &mut Ui, ev: &mut Vec<Event>) {
    let Some(w) = ui.windows_mut().window_mut(EDIT_WIN) else {
        return;
    };
    let mut got: Vec<String> = Vec::with_capacity(EDIT_ROWS.len());
    for i in 0..EDIT_ROWS.len() {
        let v = widget_mut::<TextField>(w.content_mut(), E_FIELD + i as u32)
            .map(|f| f.value().to_string())
            .unwrap_or_default();
        got.push(v);
    }
    let tracker = widget_mut::<CheckBox>(w.content_mut(), E_TRACKER)
        .map(|c| c.is_checked())
        .unwrap_or(false);
    let autoconnect = widget_mut::<CheckBox>(w.content_mut(), E_AUTO)
        .map(|c| c.is_checked())
        .unwrap_or(false);

    // The password keeps its spaces; everything else is trimmed. `_addrbook_edit`
    // does exactly this — `{k: fields[k].text.strip()}` and then
    // `new_entry["password"] = fields["password"].text` — and the reason is
    // that a trailing space in a password is a password, while a trailing space
    // in a host name is a typo that produces a name-resolution failure nobody
    // can see.
    let entry = Entry {
        name: got[0].trim().to_string(),
        address: got[1].trim().to_string(),
        login: got[2].trim().to_string(),
        password: got[3].clone(),
        nick: got[4].trim().to_string(),
        comments: got[5].trim().to_string(),
        tracker,
        autoconnect,
    };
    ui.windows_mut().close_window(EDIT_WIN, ev);

    // An entry with no address is not an entry — `_addrbook_edit`'s
    // `if not new_entry["address"]: close and return`.
    if entry.address.is_empty() {
        set_status(ui, "an entry needs an address");
        return;
    }
    let mut entries = load();
    match entries.iter().position(|x| x.address == entry.address) {
        Some(i) => entries[i] = entry,
        None => entries.push(entry),
    }
    commit(ui, &entries);
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// A `~/.kdx` of this test's own, so that reading or writing the book
    /// cannot touch the person's real one. See `store::set_root`.
    fn home(name: &str) -> std::path::PathBuf {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/test-home/book")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        store::set_root(Some(d.clone()));
        d
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/test-book")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d.join("addressbook.tsv")
    }

    fn entry() -> Entry {
        Entry {
            name: "The Board".into(),
            address: "kdx.example:10700".into(),
            login: "wren".into(),
            password: "a password\twith a tab".into(),
            nick: "wren".into(),
            comments: "somebody's board".into(),
            tracker: false,
            autoconnect: false,
        }
    }

    /// A tab in a password would otherwise become a column break, which is the
    /// whole reason the fields are escaped.
    #[test]
    fn an_entry_survives_the_file_verbatim() {
        home("an_entry_survives_the_file_verbatim");
        let p = tmp("roundtrip");
        let mut t = entry();
        t.tracker = true;
        write(&p, &[entry(), t.clone()]).unwrap();
        let back = read(&p);
        assert_eq!(back.len(), 2);
        assert_eq!(back[0], entry());
        assert!(back[1].tracker);
        assert_eq!(back[0].password, "a password\twith a tab");
    }

    /// The file is a file people edit; a short line and a comment must not
    /// break it, and a line with no address is not an entry.
    #[test]
    fn a_hand_edited_file_reads_as_far_as_it_goes() {
        home("a_hand_edited_file_reads_as_far_as_it_goes");
        let p = tmp("handedited");
        std::fs::write(
            &p,
            "# a comment\n\nlabel\thost.example\n\t\t\nonly-a-name\n",
        )
        .unwrap();
        let back = read(&p);
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].name, "label");
        assert_eq!(back[0].address, "host.example");
        assert_eq!(back[0].login, "");
    }

    /// The eighth column, and the compatibility that matters more than it.
    #[test]
    fn connect_on_startup_survives_the_file_and_an_old_book_does_too() {
        home("connect_on_startup_survives_the_file");
        let p = tmp("autoconnect");
        let mut a = entry();
        a.autoconnect = true;
        write(&p, &[a.clone(), entry()]).unwrap();
        let back = read(&p);
        assert_eq!(back.len(), 2);
        assert!(back[0].autoconnect, "the flag did not survive the file");
        assert!(!back[1].autoconnect);
        assert_eq!(back[0], a, "and nothing else moved");

        // **A book written before this column existed.** Seven fields, which
        // is what every `addressbook.tsv` on anybody's disk holds today — it
        // has to load, and every entry in it has to be `manual`, because that
        // is what those entries did.
        std::fs::write(
            &p,
            "The Board\tkdx.example:10700\twren\tpw\twren\t\tserver\n",
        )
        .unwrap();
        let old = read(&p);
        assert_eq!(old.len(), 1);
        assert_eq!(old[0].login, "wren");
        assert!(!old[0].autoconnect, "an old book must not dial by itself");

        // And the two spellings are distinguishable, so a hand-edited `auto`
        // works and a typo does not silently become one.
        for (col, want) in [("auto", true), ("manual", false), ("", false), ("yes", false)] {
            std::fs::write(&p, format!("n\tkdx.example\tl\tp\tk\tc\tserver\t{col}\n")).unwrap();
            assert_eq!(read(&p)[0].autoconnect, want, "column {col:?}");
        }
    }

    /// A book nobody has written is an empty book, not a failure.
    #[test]
    fn a_missing_file_is_an_empty_book() {
        home("a_missing_file_is_an_empty_book");
        assert!(read(std::path::Path::new("/nonexistent/addressbook.tsv")).is_empty());
    }

    /// The password is never briefly world-readable: the mode is on the
    /// `open`, not a chmod afterwards.
    #[cfg(unix)]
    #[test]
    fn the_file_is_private_from_the_moment_it_exists() {
        home("the_file_is_private_from_the_moment_it_exists");
        use std::os::unix::fs::PermissionsExt;
        let p = tmp("mode");
        write(&p, &[entry()]).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
        // And a rewrite of an existing file keeps it.
        write(&p, &[]).unwrap();
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "{mode:o}");
    }

    /// What the connect box is typed with, including the empties — a book entry
    /// with no login must CLEAR a login left over from the last attempt.
    #[test]
    fn an_entry_types_the_connect_box_including_its_blanks() {
        home("an_entry_types_the_connect_box_including_its_blanks");
        let mut e = entry();
        e.login = String::new();
        e.password = String::new();
        let p = e.prefill();
        assert_eq!(p.address, "kdx.example:10700");
        assert_eq!(p.login, "");
        assert_eq!(p.password, "");
        assert_eq!(p.nick, "wren");
        assert!(!p.tracker);
    }

    /// The window builds, lists what is in the file, and says so when there is
    /// nothing. Driven through `Ui`, so this is the real widget tree.
    #[test]
    fn the_window_lists_the_book_and_says_when_it_is_empty() {
        home("the_window_lists_the_book_and_says_when_it_is_empty");
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        let mut ev = Vec::new();
        open(&mut ui, &mut ev);
        assert!(is_open(&ui));
        // With no `~/.kdx` in a test environment this is the empty case, which
        // is the one that must not look like a drawing bug.
        let w = ui.windows().window(WIN).unwrap();
        let lv = kdx_ui::widgets::find(&w.content, LIST)
            .unwrap()
            .as_any()
            .downcast_ref::<ListView>()
            .unwrap();
        assert!(!lv.rows().is_empty(), "the list must never be blank");

        // Opening it twice raises rather than stacking a second one.
        open(&mut ui, &mut ev);
        assert_eq!(ui.windows().iter().filter(|w| w.id() == WIN).count(), 1);
    }

    /// Escape closes the book, because the button is spelled `Close` — the
    /// WindowSet finds it by name and there is no other mechanism.
    #[test]
    fn the_close_button_is_named_what_escape_looks_for() {
        home("the_close_button_is_named_what_escape_looks_for");
        let mut ui = Ui::new(1024, 768);
        let mut ev = Vec::new();
        open(&mut ui, &mut ev);
        let w = ui.windows().window(WIN).unwrap();
        let b = kdx_ui::widgets::find(&w.content, B_CLOSE)
            .unwrap()
            .as_any()
            .downcast_ref::<Button>()
            .unwrap();
        assert_eq!(b.text(), "Close");
    }

    /// The editor opens with the entry's values in it, and Cancel leaves the
    /// file alone.
    #[test]
    fn the_editor_opens_typed_with_the_entry() {
        home("the_editor_opens_typed_with_the_entry");
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        let mut ev = Vec::new();
        open(&mut ui, &mut ev);
        open_editor(&mut ui, Some((0, entry())), &mut ev);
        let w = ui.windows().window(EDIT_WIN).unwrap();
        let field = |i: u32| {
            kdx_ui::widgets::find(&w.content, E_FIELD + i)
                .unwrap()
                .as_any()
                .downcast_ref::<TextField>()
                .unwrap()
                .value()
                .to_string()
        };
        assert_eq!(field(0), "The Board");
        assert_eq!(field(1), "kdx.example:10700");
        assert_eq!(field(4), "wren");
        assert_eq!(w.title, "Kadex Edit Entry");

        let act = on_event(&mut ui, &Event::new(E_CANCEL, EventKind::Clicked), &mut ev);
        assert_eq!(act, Action::None);
        assert!(ui.windows().window(EDIT_WIN).is_none());
    }

    /// Every id either window builds is inside the block `owns` claims, so the
    /// shell's routing cannot miss one.
    #[test]
    fn every_id_belongs_to_this_module() {
        home("every_id_belongs_to_this_module");
        for id in [
            LIST, B_CONNECT, B_ADD, B_EDIT, B_REMOVE, B_CLOSE, STATUS, E_TRACKER, E_AUTO,
            E_SAVE, E_CANCEL,
        ] {
            assert!(owns(id), "{id:#x}");
            assert!(ids::server_of(id).is_none(), "{id:#x} looks like a server");
        }
        for i in 0..EDIT_ROWS.len() as u32 {
            assert!(owns(E_FIELD + i));
            assert!(owns(EDIT_WIN + 0x100 + i));
        }
        assert!(!owns(ids::CONNECT_WIN));
        assert!(!owns(ids::SIDEBAR_WIN));
    }
}
