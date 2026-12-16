//! The file browser: 400 Get File List, 401 File List, and the four columns the
//! vendor client draws over them.
//!
//! Ported from `impl/kdx_gui.py::files_window`, `on_file_list`, `open_selected`,
//! `human_size` and `fmt_time`, with their reasons kept and two corrections
//! written down below.
//!
//! # One browser per connection, and that is the correction
//!
//! The Python has one `self.path` and one `self.listing` for the whole client,
//! so a 401 arriving from a server in the background overwrites the folder you
//! are looking at in the foreground — and then Download acts on the row you can
//! see, using the listing you cannot. Here the state is
//! [`ServerState::path`]/[`ServerState::listing`] and the window is
//! `Role::Files(ServerId)`, so the question cannot be asked (app contract
//! §5.1).
//!
//! # The Kind column and the icon come from the RECORD
//!
//! Not from the file name. §6.3/§7.3 settled what a stock server puts in a 401
//! and this project spent a whole round making [`kdx_net::files`] byte-identical
//! to it: a non-text file is subtype `0x00` with an `exttype/<ext>` tag, a text
//! file is `0x10` with no tag at all, and the two stock roots carry their own
//! subtypes. So a blank Kind on `readme.txt` is **the truth**, and 410 Get Info
//! is the message that fills it in — which stays deferred (§9). Deriving a kind
//! from `".txt"` would be this client inventing protocol facts, and it would be
//! wrong on exactly the files the server was careful about.
//!
//! Two signals decide a container's kind and they genuinely come apart:
//! [`FileItem::is_folder`] is **bit 0 of `kind_word`** (a public server's
//! top-level share came back as `0x00000044` and was drawn as an unopenable
//! file until the test was widened), while [`kind_of`] reads `subtype` first
//! because the two stock roots carry `KIND_SHARE_FOLDER` *and* subtype 5/4 at
//! once. See [`kind_of`] for the arm order and the fixture that proves it.
//!
//! # Peer text
//!
//! Every name in a listing is a peer string. It reaches a `Cell` and a `Label`,
//! both of which measure glyphs, so both go through [`text::clip`] at
//! [`text::CLIP_CELL`] first (app contract §4). The window TITLE no longer
//! takes one at all — it is `Files @ host:port` now, which is ours. Nothing in this file loops over a name a character at a time,
//! and the sort key is bounded for the same reason the cells are: slice 6
//! shipped a cubic wrapper that any peer could freeze the client with, and a
//! folder of 20 000 entries is a cheaper way to try it than a chat line.
//!
//! # What is here, and what is deliberately somewhere else
//!
//! New Folder, Rename, Delete, Move, Alias, Search, Get Info and **Launch
//! (420)** are all built, and they live in [`crate::fileops`] and
//! [`crate::info`] — forms this window raises through [`Action::Context`] and
//! never opens itself, for the reason every other command here goes out the
//! same way: the shell owns the window set.
//!
//! **Launch is on the menu and not on the button row**, which is a decision and
//! not an oversight. `kdx_gui.py` puts a `Launch` button in this window at
//! `(6, 380)`; 420 runs a program on the *server's* host (§7.11), and a button
//! for that sits one stray click from `Download`. The vendor's own client keeps
//! it behind a menu and a warning dialog, and so does this. `kdxd` refuses
//! every 420 it is sent, on purpose — *"a server that executes what a client
//! names is a remote shell with extra steps"* — so the round trip a person sees
//! against this tree's own server is a refusal.
//!
//! Download and Upload are `transfer.rs`'s work; this window only raises the
//! request ([`Action`]) and shows what comes back.

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::rc::Rc;

use kdx_net::files::{self as netfiles, FileItem};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Scrollbar, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Color, IndexedImage, Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{LinkState, ServerId};
use crate::state::ServerState;
use crate::text::{self, CLIP_CELL, CLIP_PROSE};

// =============================================================================
// The ids
// =============================================================================
//
// They live in `ids.rs`, which is app contract §3.5's rule and not this file's
// preference: `shell`'s routing splits a connection's block by slot
// (0x0100..0x01FF here, 0x0200..0x02FF for the upload dialog), so the numbers
// have to be readable from the module that routes as well as from the module
// that builds. `FILE_BUTTONS` is there too, because the button ids are derived
// from its length and the two must not be able to drift apart.

/// The buttons, by index into [`ids::FILE_BUTTONS`]. One row and nothing else
/// (app contract §5.1).
const B_UP: usize = 0;
const B_REFRESH: usize = 1;
const B_OPEN: usize = 2;
const B_DOWNLOAD: usize = 3;
const B_UPLOAD: usize = 4;

/// The `Local file:` caption. The only widget in either window that `ids.rs`
/// does not name, because it is a fixed word with no behaviour; it sits above
/// the five numbered ids of the upload block, inside it.
fn up_caption(s: ServerId) -> WidgetId {
    ids::upload_win(s) + 0x06
}

// =============================================================================
// What the record says a thing is
// =============================================================================

/// The five things a 401 row can be, as far as a person reading the list cares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// The stock `Uploads [UL]` root: subtype 5.
    Uploads,
    /// The stock `Admin Dropbox [DB]` root: subtype 4.
    DropBox,
    /// A folder the server shares as a share point (`KIND_SHARE_FOLDER`).
    Share,
    /// Any other container.
    Folder,
    /// Not a container.
    File,
}

impl Kind {
    /// Index into the icon table. A `match` rather than `as usize`, so the
    /// table and the enum cannot drift apart silently under a reorder.
    fn slot(self) -> usize {
        match self {
            Kind::Uploads => 0,
            Kind::DropBox => 1,
            Kind::Share => 2,
            Kind::Folder => 3,
            Kind::File => 4,
        }
    }
}

/// What one 401 record is.
///
/// **The arm order is load-bearing and here is the varied condition.** The two
/// stock roots carry `kind_word == KIND_SHARE_FOLDER` *and* subtype 5/4 at the
/// same time, so testing `kind_word` first would call `Uploads [UL]` a generic
/// share folder. A folder somebody made *inside* `Uploads [UL]` carries kind 2
/// with subtype 3 — that is where the two signals genuinely come apart, and it
/// is the case the fixture is built for, not the stock pair where they agree.
///
/// The container test is [`FileItem::is_folder`], which is bit 0 of
/// `kind_word` and **not** equality with `KIND_FOLDER`. Do not tidy it: a
/// public server's top-level share answers `0x00000044`, and asking for its
/// listing returns 184 children.
pub fn kind_of(it: &FileItem) -> Kind {
    if !it.is_folder() {
        return Kind::File;
    }
    match it.subtype {
        netfiles::SUBTYPE_UPLOADS => Kind::Uploads,
        netfiles::SUBTYPE_DROP_BOX => Kind::DropBox,
        _ if it.kind_word == netfiles::KIND_SHARE_FOLDER => Kind::Share,
        _ => Kind::Folder,
    }
}

/// The Kind cell.
///
/// A file shows the tag the **server** sent and nothing else. §6.3/§7.3 are
/// settled that a listing carries the tag only on files the server has no
/// settled kind for, so an empty cell on a text file is the record being
/// truthful; `"File"` is what stands in when there is no tag at all, because a
/// blank first column of an otherwise full row reads as a drawing failure.
pub fn kind_text(it: &FileItem) -> String {
    match kind_of(it) {
        Kind::Uploads => "Uploads folder".to_string(),
        Kind::DropBox => "Drop box".to_string(),
        Kind::Share => "Share folder".to_string(),
        Kind::Folder => "Folder".to_string(),
        Kind::File if it.type_tag.is_empty() => "File".to_string(),
        Kind::File => text::clip(&it.type_tag, CLIP_CELL),
    }
}

// =============================================================================
// The other three columns
// =============================================================================

/// `human_size`, ported: `%dB` under a kilobyte, else one decimal, capping at
/// gigabytes.
///
/// Capping at `G` rather than growing a table of prefixes is the Python's own
/// choice and it is kept: a listing where one row says `T` and the rest say `G`
/// is harder to compare at a glance than one that says `3072.0G`, and the
/// column is for comparing.
pub fn human_size(n: u64) -> String {
    if n < 1024 {
        return format!("{n}B");
    }
    let mut v = n as f64 / 1024.0;
    for unit in ["K", "M"] {
        if v < 1024.0 {
            return format!("{v:.1}{unit}");
        }
        v /= 1024.0;
    }
    format!("{v:.1}G")
}

/// The Size cell.
///
/// **A folder shows nothing.** Every folder in every capture reports
/// [`netfiles::FOLDER_SIZE`] (4096), which is not its size and not the size of
/// what is in it; drawing `4.0K` against a folder of 184 children is the list
/// stating a falsehood in a column of true ones.
fn size_cell(it: &FileItem) -> String {
    if it.is_folder() {
        String::new()
    } else {
        human_size(it.size)
    }
}

/// `fmt_time`, ported: `YYYY-MM-DD HH:MM`, and **empty** for a record with no
/// timestamp.
///
/// [`FileItem::modified_unix_ms`] answers `None` for the protocol's own "no
/// time" (§6.3). The Python renders that as 1 January 1900, which is a date
/// somebody will try to sort by; an empty cell says "the server did not say",
/// which is what happened.
pub fn fmt_time(ms: Option<i64>) -> String {
    let Some(ms) = ms else {
        return String::new();
    };
    let iso = text::iso(ms.div_euclid(1000));
    match iso.split_once('T') {
        // `HH:MM` off the front of `HH:MM:SSZ`, by character count rather than
        // a fixed slice: `iso` widens the year field past four digits for an
        // absurd timestamp, and a byte index written for the ordinary case is
        // exactly what breaks on the extraordinary one.
        Some((date, time)) => format!("{date} {}", &time[..time.len().min(5)]),
        None => iso,
    }
}

// =============================================================================
// The listing
// =============================================================================

/// A 401 payload, ready to be shown: sorted items and the note that says the
/// walk went wrong.
///
/// `state::apply` calls this on the 401 arm so the sort happens **once, when
/// the listing arrives** rather than once per paint, and so the browser's own
/// module owns the display order.
///
/// A desynced walk still lists what it read. [`netfiles::FileList::count`] is
/// never used to size anything — the two may legitimately disagree and the
/// disagreement is the diagnostic, not the length.
pub fn listing_from_401(payload: &[u8]) -> (Vec<FileItem>, Option<String>) {
    let parsed = netfiles::parse_file_list(payload);
    let mut items = parsed.items;
    sort_listing(&mut items);
    (items, parsed.desync)
}

/// Folders first, then case-insensitively by name — `on_file_list`, ported.
///
/// **A browser's order, not the server's.** The wire order is whatever the
/// filesystem handed the server, which is not an order anyone reads in.
///
/// The key is built once per item ([`slice::sort_by_cached_key`]) and is
/// **bounded at [`CLIP_CELL`] characters**, both for the same reason: a name is
/// a peer string, the wire lets it be 255 bytes and a hand-built item can hold
/// far more, and an unbounded key would put the whole listing's text through
/// `to_lowercase` on every comparison. Two names that agree for their first 256
/// characters tie, and tie stably, which is also what the display does with
/// them.
pub fn sort_listing(items: &mut [FileItem]) {
    items.sort_by_cached_key(|it| {
        let name: String = it
            .name
            .chars()
            .take(CLIP_CELL)
            .flat_map(char::to_lowercase)
            .collect();
        (!it.is_folder(), name)
    });
}

/// Whether the synthetic `[ up ]` row is in the list.
fn has_up(st: &ServerState) -> bool {
    !st.path.is_empty()
}

/// The row the toolkit reports -> the index into [`ServerState::listing`].
///
/// **One function, because getting it wrong downloads the wrong file.** The
/// `[ up ]` row is the Python's synthetic first row and it exists only when
/// there is somewhere to go up to, so the offset is 1 in a folder and 0 at the
/// root. `None` for the `[ up ]` row itself and for any row past the listing.
pub fn item_of(st: &ServerState, row: usize) -> Option<usize> {
    let i = if has_up(st) {
        row.checked_sub(1)?
    } else {
        row
    };
    (i < st.listing.len()).then_some(i)
}

/// Where the browser is, as one line.
///
/// Built from clipped components and clipped again as a whole: a path is a
/// chain of peer names and the label measures it.
fn path_text(path: &[String]) -> String {
    if path.is_empty() {
        return "/".to_string();
    }
    let mut out = String::new();
    for c in path {
        out.push('/');
        out.push_str(&text::clip(c, CLIP_CELL));
    }
    text::clip(&out, CLIP_CELL)
}

/// The folder above this one.
///
/// Public because the browser's context menu is opened by the shell and acted
/// on by the shell: `Up One Level` has to fold the same path this window would
/// have folded, and two copies of "drop the last component" is one copy too
/// many.
pub fn parent(path: &[String]) -> Vec<String> {
    let mut p = path.to_vec();
    p.pop();
    p
}

/// The folder `name` inside `path`.
///
/// Public for [`parent`]'s reason: `Open` off the context menu descends from
/// the path the menu was opened over, not from wherever the browser has since
/// moved to.
pub fn child(path: &[String], name: &str) -> Vec<String> {
    let mut p = path.to_vec();
    p.push(name.to_string());
    p
}

// =============================================================================
// The icons
// =============================================================================
//
// Five 16x16 indexed images, hand-built here rather than loaded: they are 1 KB
// of pixels, the client ships no image files, and `ListView` already draws and
// decimates `RowStyle::icon`.
//
// They are built once into a thread-local `OnceCell`. `Rc` is not `Send`, which
// is correct here rather than a limitation — only the UI thread ever draws, and
// an `Arc` would buy an atomic per row per paint for a sharing that never
// happens.
//
// The colours are fixed and not from the theme. A folder is the same folder
// under every `.hap` appearance; the row's own background and selection come
// from the theme underneath, and the icon is drawn over them with a transparent
// index 0 so it never paints a rectangle of the wrong colour.

/// `.` transparent, `k` outline, `f` folder, `s` share folder, `a` the mark on
/// a stock root, `w` paper, `g` a line of text on the paper.
const PALETTE: [(char, Option<Color>); 7] = [
    ('.', None),
    ('k', Some(Color::rgb(0x3A, 0x33, 0x28))),
    ('f', Some(Color::rgb(0xF2, 0xC4, 0x6B))),
    ('s', Some(Color::rgb(0x93, 0xBC, 0xE8))),
    ('a', Some(Color::rgb(0x6B, 0x4E, 0x16))),
    ('w', Some(Color::rgb(0xF7, 0xF5, 0xEE))),
    ('g', Some(Color::rgb(0x9A, 0x96, 0x8C))),
];

/// The plain folder, and the shape the other three containers are drawn on.
#[rustfmt::skip]
const ART_FOLDER: [&str; 16] = [
    "................",
    "................",
    "..kkkk..........",
    ".kffffk.........",
    "kffffffkkkkkkk..",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    "kfffffffffffffk.",
    ".kkkkkkkkkkkkk..",
    "................",
    "................",
];

/// `Uploads [UL]`: the folder with an arrow going in.
#[rustfmt::skip]
const ART_UPLOADS: [&str; 16] = [
    "................",
    "................",
    "..kkkk..........",
    ".kffffk.........",
    "kffffffkkkkkkk..",
    "kfffffffffffffk.",
    "kffffffaffffffk.",
    "kfffffaaafffffk.",
    "kffffaaaaaffffk.",
    "kffffffaffffffk.",
    "kffffffaffffffk.",
    "kffffffaffffffk.",
    "kfffffffffffffk.",
    ".kkkkkkkkkkkkk..",
    "................",
    "................",
];

/// `Admin Dropbox [DB]`: the same arrow, the other way.
#[rustfmt::skip]
const ART_DROPBOX: [&str; 16] = [
    "................",
    "................",
    "..kkkk..........",
    ".kffffk.........",
    "kffffffkkkkkkk..",
    "kfffffffffffffk.",
    "kffffffaffffffk.",
    "kffffffaffffffk.",
    "kffffffaffffffk.",
    "kffffaaaaaffffk.",
    "kfffffaaafffffk.",
    "kffffffaffffffk.",
    "kfffffffffffffk.",
    ".kkkkkkkkkkkkk..",
    "................",
    "................",
];

/// A share point: the folder in the other colour.
#[rustfmt::skip]
const ART_SHARE: [&str; 16] = [
    "................",
    "................",
    "..kkkk..........",
    ".kssssk.........",
    "ksssssskkkkkkk..",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    "ksssssssssssssk.",
    ".kkkkkkkkkkkkk..",
    "................",
    "................",
];

/// Anything that is not a container.
#[rustfmt::skip]
const ART_FILE: [&str; 16] = [
    "................",
    "...kkkkkkkkk....",
    "...kwwwwwwwk....",
    "...kwgggggwk....",
    "...kwwwwwwwk....",
    "...kwgggggwk....",
    "...kwwwwwwwk....",
    "...kwgggggwk....",
    "...kwwwwwwwk....",
    "...kwgggwwwk....",
    "...kwwwwwwwk....",
    "...kwgggggwk....",
    "...kwwwwwwwk....",
    "...kkkkkkkkk....",
    "................",
    "................",
];

thread_local! {
    /// Built on the first listing that is drawn and kept for the run.
    static ICONS: OnceCell<[Rc<IndexedImage>; 5]> = const { OnceCell::new() };
}

/// One 16x16 image out of its pixel art.
///
/// An unknown character is transparent rather than a panic: this is a constant
/// in this file, and the failure it could have is a typo that should cost a
/// missing pixel and not the client.
fn image_from(art: &[&str; 16]) -> Rc<IndexedImage> {
    let palette: Vec<Option<Color>> = PALETTE.iter().map(|(_, c)| *c).collect();
    let mut pixels = Vec::with_capacity(16 * 16);
    for (y, row) in art.iter().enumerate() {
        for ch in row.chars().take(16) {
            let idx = PALETTE.iter().position(|(c, _)| *c == ch).unwrap_or(0);
            pixels.push(idx as u8);
        }
        // A short row is padded to the full 16, for the same reason
        // `IndexedImage::new` normalises a short vector: the picture is data,
        // and a typo in it should cost a missing pixel rather than move every
        // pixel after it one place left.
        pixels.resize(16 * (y + 1), 0);
    }
    Rc::new(IndexedImage::new(16, 16, pixels, palette))
}

/// The icon for one kind. Cloning an `Rc` per row is a refcount bump.
fn icon_for(k: Kind) -> Rc<IndexedImage> {
    ICONS.with(|c| {
        c.get_or_init(|| {
            [
                image_from(&ART_UPLOADS),
                image_from(&ART_DROPBOX),
                image_from(&ART_SHARE),
                image_from(&ART_FOLDER),
                image_from(&ART_FILE),
            ]
        })[k.slot()]
        .clone()
    })
}

// =============================================================================
// Composing at most once per change
// =============================================================================
//
// App contract §4.3, rule 2: *"No re-wrapping per paint. Wrapped rows are
// computed on the event that changed them and stored. `refresh` copies stored
// rows; it does not compose."*
//
// `refresh` is called from `drain_net` for every server that saw ANY event, so
// a chat line arriving recomposes the browser — and a folder can hold 20 000
// entries, each of which costs four `String`s and an `Rc` bump. Measured on
// this machine, release: 13.5 ms per unrelated frame. That is not the
// slice-6 freeze, which was superlinear in ONE peer string; it is linear and
// it ends. But 13.5 ms is most of a 60 Hz frame spent redrawing a list that
// did not change, and the contract's rule exists exactly to stop that.
//
// So the rows are composed only when their inputs differ, and the test for
// "differ" is a hash rather than a comparison of the composed rows. That is
// the one change from `poll_transfers`'s shape (§2.3), and the reason is the
// size: comparing built rows means building them, which is the cost being
// avoided. Hashing the fields the cells are made of touches the same bytes and
// allocates nothing — 20 000 entries hash in well under a millisecond.
//
// **What is deliberately NOT in the hash:** anything drawn outside the list.
// The path label, the status line, the title and the five buttons are rebuilt
// on every `refresh` unconditionally, because they are five short strings and
// a bool each. Only the expensive half is guarded.

thread_local! {
    /// Per server: the hash of the listing the `ListView` currently holds.
    ///
    /// Thread-local and not in `ServerState` for the same reason [`ICONS`] is:
    /// this is a fact about the widget tree, which only the UI thread has, and
    /// `ServerState` is shared with nothing but is owned by the shell. An entry
    /// is dropped by [`forget_rows`] when the window is built, because a fresh
    /// `ListView` holds no rows at all and a stale hash would skip filling it.
    static SHOWN: RefCell<BTreeMap<ServerId, u64>> = const {
        RefCell::new(BTreeMap::new())
    };
}

/// Everything the cells and the icons are made of, as one number.
///
/// Every field that reaches a cell is fed in, and `path.len()` besides — it is
/// what decides whether the synthetic `[ up ]` row is there, which shifts every
/// row after it.
///
/// The name is hashed **whole and not clipped**, deliberately: two names that
/// agree for 256 characters draw identically but are different files, and a
/// listing that replaced one with the other must redraw. It costs one pass over
/// bytes that are already in cache and it cannot produce a false "unchanged".
fn listing_hash(st: &ServerState) -> u64 {
    // `DefaultHasher` is SipHash-1-3 and is not stable across releases of the
    // standard library. That is fine and worth saying out loud: this number
    // never leaves the process, is never written to disk and is never compared
    // with one from another run. It is only ever asked "is this the same
    // listing I drew a moment ago".
    let mut h = std::collections::hash_map::DefaultHasher::new();
    st.path.len().hash(&mut h);
    st.listing.len().hash(&mut h);
    for it in &st.listing {
        it.name.hash(&mut h);
        it.size.hash(&mut h);
        it.modified.hash(&mut h);
        it.kind_word.hash(&mut h);
        it.subtype.hash(&mut h);
        it.type_tag.hash(&mut h);
    }
    h.finish()
}

/// Has this server's listing changed since the rows were last built?
///
/// Records the new hash as a side effect, so a caller that is told `true` must
/// go on and set the rows.
fn listing_changed(s: ServerId, hash: u64) -> bool {
    SHOWN.with(|c| c.borrow_mut().insert(s, hash) != Some(hash))
}

/// Drop what this server's `ListView` was believed to hold.
///
/// Called by [`open`], which builds an empty one. Without it, closing a browser
/// and opening it again leaves the hash from the old window in place and the
/// new list is never filled.
fn forget_rows(s: ServerId) {
    SHOWN.with(|c| {
        c.borrow_mut().remove(&s);
    });
}

// =============================================================================
// State -> rows
// =============================================================================

/// The listing as the toolkit wants it: cells and one style per row.
///
/// Pure — no `Ui`, no measuring — so the order, the columns and the icons can
/// all be asserted without a screen (app contract §7).
///
/// Cost is O(rows x [`CLIP_CELL`]) and nothing here is quadratic in a name: a
/// 50 000-character name decodes 257 characters in [`text::clip`] and touches
/// none of the rest.
pub fn rows(st: &ServerState) -> (Vec<Vec<Cell>>, Vec<RowStyle>) {
    let mut cells: Vec<Vec<Cell>> = Vec::with_capacity(st.listing.len() + 1);
    let mut styles: Vec<RowStyle> = Vec::with_capacity(st.listing.len() + 1);

    if has_up(st) {
        // The Python's synthetic row. It is a folder as far as the eye is
        // concerned, so it carries the folder icon and the Kind that says what
        // it does.
        cells.push(vec![
            Cell::from("[ up ]"),
            Cell::from(""),
            Cell::from(""),
            Cell::from("Parent folder"),
        ]);
        styles.push(RowStyle {
            icon: Some(icon_for(Kind::Folder)),
            ..RowStyle::default()
        });
    }

    for it in &st.listing {
        cells.push(vec![
            Cell::from(text::clip(&it.name, CLIP_CELL)),
            Cell::from(size_cell(it)),
            Cell::from(fmt_time(it.modified_unix_ms())),
            Cell::from(kind_text(it)),
        ]);
        styles.push(RowStyle {
            icon: Some(icon_for(kind_of(it))),
            ..RowStyle::default()
        });
    }
    (cells, styles)
}

// =============================================================================
// The window
// =============================================================================

/// App contract §5.1: 570x420 at `(220, 40)`.
const GEOM: Rect = Rect::new(220, 40, DESIGN_CONTENT_W, DESIGN_CONTENT_H);
const MIN_H: i32 = 220;
const GAP: i32 = 6;

/// The narrowest this window may be dragged, **computed from the row of
/// buttons rather than chosen.**
///
/// It was chosen once, at 360, and the picture said what that is worth: at 360
/// the fifth button (Upload) hung off the right edge of the frame, and the Kind
/// column ran out under the scrollbar. Both are the same mistake — a minimum
/// that is smaller than the content it has to hold — and both were invisible
/// until `shot_files` drew the window at its own minimum and somebody looked.
///
/// So the number is derived: five buttons, four gaps between them, and a margin
/// each side, plus the two pixels of window frame. Change `BUTTON_W` or add a
/// sixth button and this follows, which is the property that was missing.
const MIN_W: i32 = 2 + 2 * GAP + BUTTONS_W;
// Wide enough for the row of buttons, checked at compile time. At 360 the
// fifth button (Upload) hung off the right edge of the frame; `MIN_W` is
// computed from the row now, so a sixth button moves it rather than falling
// off — and if some later edit makes it a literal again, this stops the build
// instead of a test.
const _: () = assert!(MIN_W >= 2 + 2 * GAP + BUTTONS_W);

/// The content panel of a 420 px window under an 18 px title bar.
const DESIGN_CONTENT_H: i32 = 420 - 18 - 2;
/// ... and of a 570 px one.
const DESIGN_CONTENT_W: i32 = 570 - 2;

const LIST_X: i32 = GAP;
const LIST_Y: i32 = 26;
const LIST_W: i32 = DESIGN_CONTENT_W - 2 * GAP;

/// The button row's top, measured **from the bottom of the content panel**, and
/// the status line's likewise. Every vertical fixup measures from the content
/// height rather than from where something currently is, which is what makes
/// [`relayout`] idempotent — computing it from "where the buttons are now"
/// walks them up the window one drag at a time (`serverwin::fit`'s lesson,
/// which was paid for).
const BUTTONS_FROM_BOTTOM: i32 = 48;
const STATUS_FROM_BOTTOM: i32 = 22;
const BUTTON_W: i32 = 78;
const BUTTON_STEP: i32 = BUTTON_W + GAP;
/// The whole row: five buttons with four gaps between them.
const BUTTONS_W: i32 = ids::FILE_BUTTONS.len() as i32 * BUTTON_STEP - GAP;

/// The list never shrinks below this, whatever the frame does.
const MIN_LIST_H: i32 = 40;

/// The three fixed columns of app contract §5.1. Name takes what is left.
const COL_SIZE: i32 = 90;
const COL_MODIFIED: i32 = 130;
const COL_KIND: i32 = 96;

/// The narrowest Name may be before the other three start giving room back.
const COL_NAME_MIN: i32 = 90;

/// The four column widths for a list of `list_w`, **which always sum to
/// something the list can draw.**
///
/// Two rules, and the second one is the one the picture taught.
///
/// * Name absorbs a resize. The contract's `Name 230` assumes the scrollbar's
///   13 px are free; they are not. `serverwin::LOG_COL_W` makes the same
///   subtraction for the same reason — a cell drawn under the bar is a cell you
///   cannot read.
/// * **When there is not enough room even for `COL_NAME_MIN`, the shortfall
///   comes out of the other three** rather than off the right-hand edge. It
///   used to come off the edge: `name_col_w` clamped Name at a floor and left
///   Size, Modified and Kind at their fixed widths, so a narrow window drew a
///   Kind column that ran out under the scrollbar and past it. Kind gives way
///   first (five fixed words, and the shortest of them still reads), then
///   Modified, then Size; Name is never taken below its floor, because a file
///   browser whose Name column has gone is not one.
///
/// At the design width it comes out at `[225, 90, 130, 96]`.
fn columns(list_w: i32) -> [i32; 4] {
    let room = list_w - 2 - Scrollbar::W;
    let spare = room - COL_SIZE - COL_MODIFIED - COL_KIND;
    if spare >= COL_NAME_MIN {
        return [spare, COL_SIZE, COL_MODIFIED, COL_KIND];
    }
    // Take what is missing from the fixed three, in that order, each down to a
    // floor that still shows something.
    let mut short = COL_NAME_MIN - spare;
    let mut w = [COL_NAME_MIN, COL_SIZE, COL_MODIFIED, COL_KIND];
    for (i, floor) in [(3usize, 34i32), (2, 40), (1, 30)] {
        let give = short.min(w[i] - floor).max(0);
        w[i] -= give;
        short -= give;
        if short <= 0 {
            break;
        }
    }
    w
}

/// Build the browser for `st` and put it on the window set; returns its id.
///
/// `open` never registers itself — the shell's `show` does that, and it is the
/// only place raise-or-build is written (app contract §3.3).
///
/// `_ev` is §3.2's shape and is deliberately not written to: `WindowSet::add_window`
/// is the one place the toolkit does **not** announce what it did — *"the caller
/// has just built the window and knows it is now in front"* — so there is
/// nothing for this window to report through it. It stays in the signature
/// because a raise does report, and the shell's `show` calls both.
pub fn open(ui: &mut Ui, st: &ServerState, _ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    let s = st.id;
    // A fresh `ListView` holds no rows. Whatever `refresh` last believed this
    // server's list contained is about to stop being true.
    forget_rows(s);
    let mut w = Window::new(ids::files_win(s), GEOM, title_for(st));
    w.min_w = MIN_W;
    w.min_h = MIN_H;

    let mut lv = ListView::new(
        ids::files_list(s),
        Rect::new(
            LIST_X,
            LIST_Y,
            LIST_W,
            DESIGN_CONTENT_H - BUTTONS_FROM_BOTTOM - GAP - LIST_Y,
        ),
        {
            // The same function `fit` uses, so the window is born with the
            // widths a resize would give it and the two cannot drift apart.
            let w = columns(LIST_W);
            vec![
                Column::new("Name", w[0]),
                Column::new("Size", w[1]),
                Column::new("Modified", w[2]),
                Column::new("Kind", w[3]),
            ]
        },
        &th,
    );
    // A listing is a table with headings, so it may be sorted and filtered by
    // the toolkit. Both are safe here because every index that leaves a
    // `ListView` is an index into `rows` as it was GIVEN, not into the view —
    // which is what `item_of` relies on.
    lv.set_selected(None);

    let c = w.content_mut().base_mut();
    c.add(Box::new(lv));
    // Built WITH explicit colours. A `Label` stores one colour and `retheme`
    // moves the colour it stores; one built with `None` says "whatever the
    // theme calls text", which nothing can move and nothing can recolour (app
    // contract §3.2).
    c.add(Box::new(
        Label::new(ids::files_path(s), Point::new(GAP, GAP), "/")
            .color(th.text)
            .max_w(LIST_W),
    ));
    for (i, name) in ids::FILE_BUTTONS.iter().enumerate() {
        c.add(Box::new(
            Button::new(
                ids::files_btn(s, i),
                Point::new(GAP + i as i32 * BUTTON_STEP, DESIGN_CONTENT_H - BUTTONS_FROM_BOTTOM),
                BUTTON_W,
                *name,
                &th,
            )
            // Return in this window means "open what is selected", which is
            // also what a double-click means.
            .default(i == B_OPEN),
        ));
    }
    c.add(Box::new(
        Label::new(
            ids::files_status(s),
            Point::new(GAP, DESIGN_CONTENT_H - STATUS_FROM_BOTTOM),
            "",
        )
        .color(th.text_dim)
        .font(th.font_small)
        .max_w(LIST_W),
    ));

    let id = ui.windows_mut().add_window(w);
    // Straight away, so a taller title bar from a `.hap` appearance is answered
    // at build time rather than on the first drag. It is idempotent.
    fit(ui, id, s);
    refresh(ui, id, st);
    id
}

/// What the OPERATING SYSTEM's title bar says: `Files @ host:port`.
///
/// The vendor's own window list (`captures/rustsrv-oracle/download-oracle.txt`
/// line 13) reads `Files @ host.docker.internal:10799`. The address, not the
/// announced name, for `serverwin::title_for`'s reason: a name a server can
/// change at any moment is a name nothing can search for.
///
/// No clipping is needed any more and none is done. `CLIP_TITLE` used to bound
/// a peer-supplied name we were about to draw ourselves; an address is ours,
/// and it is `host:port`, which `ServerState::address` already builds.
fn title_for(st: &ServerState) -> String {
    format!("Files @ {}", st.address())
}

/// Copy `st` onto the window's widgets. A no-op when the window is not there.
///
/// The lookup below is the client's only "is it on screen?" test (app contract
/// §3.3), so the shell may call this for any server at any time.
pub fn refresh(ui: &mut Ui, window: WidgetId, st: &ServerState) {
    let s = st.id;
    // The expensive half, and it is skipped when the listing is the one already
    // on screen — `refresh` runs for every server that saw ANY event, and a
    // chat line must not recompose 20 000 rows. See `listing_hash`.
    let redraw = listing_changed(s, listing_hash(st));
    let live = matches!(st.link, LinkState::Up);
    // App contract §2.2: without the 105 the transfer handshake is refused with
    // the blanket `0x01`, which names no cause and reads exactly like a wrong
    // password. `kdx-cli::do_files_get` checks the same thing before it opens a
    // socket; here the two buttons that would need the key are simply off.
    // A Hotline server has no 105 and no key: its transfers are ticketed by
    // the worker when asked (`docs/hotline-protocol.md` §9.4), so the link being
    // up is all the buttons wait for.
    let ready = st.transfer.is_some() || st.protocol == crate::session::Protocol::Hotline;
    let can_transfer = live && ready;

    // A write's own answer wins the line while it is there: somebody who just
    // pressed Delete is waiting to be told what happened to it, and "14 items"
    // is not that. `state::apply` clears it when the next listing lands.
    let note = match (&st.fileop_note, &st.listing_note, live, ready) {
        (Some(n), _, _, _) => text::clip(n, CLIP_PROSE),
        (None, Some(n), _, _) => format!("listing incomplete: {}", text::clip(n, CLIP_CELL)),
        (None, None, false, _) => "not connected".to_string(),
        (None, None, true, false) => "waiting for the server's 105".to_string(),
        (None, None, true, true) if st.listing.is_empty() => "empty folder".to_string(),
        (None, None, true, true) => format!("{} items", st.listing.len()),
    };

    let Some(w) = ui.windows_mut().window_mut(window) else {
        return;
    };
    w.title = title_for(st);
    let path = path_text(&st.path);
    let c = w.content_mut();

    if redraw {
        let (cells, styles) = rows(st);
        if let Some(lv) = widget_mut::<ListView>(c, ids::files_list(s)) {
            // Hold the selection on the same ROW only when the row still holds
            // the same name. A listing arrives because the folder changed or
            // was re-read; keeping the number across a folder change would
            // select a different file, which is the mistake `news::refresh`
            // states in full.
            let keep = lv.selected().filter(|&i| {
                lv.rows().get(i).zip(cells.get(i)).is_some_and(|(old, new)| {
                    old.first().map(Cell::as_str) == new.first().map(Cell::as_str)
                })
            });
            lv.set_rows(cells, styles);
            lv.set_selected(keep);
        }
    }
    if let Some(l) = widget_mut::<Label>(c, ids::files_path(s)) {
        l.set_text(path);
    }
    if let Some(l) = widget_mut::<Label>(c, ids::files_status(s)) {
        l.set_text(note);
    }
    for (i, on) in [
        (B_UP, live && has_up(st)),
        (B_REFRESH, live),
        (B_OPEN, live),
        (B_DOWNLOAD, can_transfer),
        (B_UPLOAD, can_transfer),
    ] {
        if let Some(b) = kdx_ui::widgets::find_mut(c, ids::files_btn(s, i)) {
            b.base_mut().enabled = on;
        }
    }
}

/// Say something on the browser's own status line.
pub fn set_status(ui: &mut Ui, window: WidgetId, text: &str) {
    let Some(s) = ids::server_of(window) else {
        return;
    };
    let Some(w) = ui.windows_mut().window_mut(window) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), ids::files_status(s)) {
        l.set_text(text.to_string());
    }
}

/// Answer a `WindowResized` by fixing what [`Window::reflow`] cannot know.
///
/// Reflow has already run — the toolkit calls it from `Window::resize`, before
/// the event is emitted — and it has done what follows from "the list is the
/// main area": grown it, moved the buttons and the status line down. Two things
/// do not follow from that:
///
/// * the **column widths**. `ListView::on_stretch` gives new room to the LAST
///   column, which here is Kind, a column of five fixed words. Name is the one
///   that wants it.
/// * the **heights**, on a window dragged small: reflow adds the delta to the
///   list, and a delta big enough makes it negative.
pub fn relayout(ui: &mut Ui, window: WidgetId) {
    let Some(s) = ids::server_of(window) else {
        return;
    };
    fit(ui, window, s);
}

/// Place the row of buttons and the status line against the bottom, give the
/// list what is left, and hand the spare width to Name.
///
/// Everything is measured from the content panel, so running it twice on an
/// unchanged window changes nothing the second time.
fn fit(ui: &mut Ui, window: WidgetId, s: ServerId) {
    let Some(w) = ui.windows_mut().window_mut(window) else {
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

    if let Some(lv) = widget_mut::<ListView>(c, ids::files_list(s)) {
        lv.base_mut().rect.w = list_w;
        lv.base_mut().rect.h = list_h;
        // Skip the proportional widths once the reader has dragged a divider,
        // so a window resize keeps their sizing — see `rooms::relayout`.
        if !lv.user_sized() {
            let widths = columns(list_w);
            let cols = lv.columns_mut();
            if cols.len() == 4 {
                for (c, w) in cols.iter_mut().zip(widths) {
                    c.w = w;
                }
            }
        }
        // The scrollbar is a child at a fixed offset inside the list's own
        // rect, so it does not follow a size written straight into that rect.
        // `on_stretch(0, 0)` is the toolkit's own "you moved me, fix your bar".
        lv.on_stretch(0, 0);
    }
    for i in 0..ids::FILE_BUTTONS.len() {
        if let Some(b) = kdx_ui::widgets::find_mut(c, ids::files_btn(s, i)) {
            let r = b.base().rect;
            b.base_mut().rect = Rect::new(GAP + i as i32 * BUTTON_STEP, buttons_y, r.w, r.h);
        }
    }
    for id in [ids::files_path(s), ids::files_status(s)] {
        if let Some(l) = widget_mut::<Label>(c, id) {
            let y = if id == ids::files_status(s) { status_y } else { GAP };
            l.base_mut().rect.y = y;
        }
    }
    if let Some(l) = widget_mut::<Label>(c, ids::files_path(s)) {
        l.base_mut().rect.w = list_w;
    }
}

// =============================================================================
// Events
// =============================================================================

/// What an event in the browser amounts to. An enum, never a closure — the
/// toolkit has no callbacks and the shell is the only thing that may talk to a
/// socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// The window handled it itself.
    None,
    /// Ask for this path: the shell sends a 400 over `NetCmd::Raw`.
    Browse(Vec<String>),
    /// Download this item — an index into [`ServerState::listing`], which is
    /// `ListView`'s own convention for every index that leaves it.
    Download { item: usize },
    /// Open the upload dialog for the folder now being shown.
    OpenUpload,
    /// A second-click on the listing asked for commands.
    ///
    /// The shell opens `menu::files_context_menu` at `at` — it owns the window
    /// set and therefore the popup — and remembers `path` and `hit` for the
    /// commands that need them. **Both are resolved here and now**: `path` is
    /// the folder the browser was standing in at the moment of the click, so
    /// `Up One Level` cannot climb out of a folder you have since left, and
    /// `hit` is a name rather than a row. See [`Hit`].
    Context {
        at: Point,
        path: Vec<String>,
        hit: Option<Hit>,
    },
    /// Put this on the status line.
    Status(String),
}

/// What a second-click in the listing landed on, **by identity**.
///
/// Never a row number and never an index into [`ServerState::listing`]. A
/// listing changes under an open menu — a 401 answering the `Refresh` you
/// pressed a moment ago replaces the whole vector — and `serverwin`'s user list
/// learned this first: *"rows move as people come and go, and Send Message… is
/// picked a moment after the menu opened"*. A folder of files does the same
/// thing for the same reason, and acting on the wrong row here downloads or
/// (once the writes land) deletes the wrong file.
///
/// So the row is resolved to a NAME when the menu opens, and [`index_of`] finds
/// it again when the item is picked — or answers `None`, which is the honest
/// outcome and the one the shell reports.
///
/// The name is the WIRE name, unclipped, for [`crate::shell`]'s own reason at
/// the other end of the same path: *"the path that goes out has to name the
/// file the server has"*. Everything that DRAWS it clips it first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    /// The §7.3 name, exactly as the 401 gave it.
    pub name: String,
    /// Which of `files_context`'s two first commands this row gets.
    pub is_folder: bool,
}

/// Where [`Hit`] is in this listing now, or `None` because it has gone.
///
/// By name, which is what a §7.3 path names and therefore the only identity a
/// listing has: the record carries no id. Two items in one folder cannot share
/// a name — the server would have nothing to route a 400 or a 412 by — so the
/// first match is the match.
pub fn index_of(st: &ServerState, hit: &Hit) -> Option<usize> {
    st.listing.iter().position(|it| it.name == hit.name)
}

/// One event that belongs to the browser.
pub fn on_event(ui: &mut Ui, st: &ServerState, e: &Event) -> Action {
    let s = st.id;
    match &e.kind {
        // Double-click or Return on a row. *"Descending into a folder and doing
        // nothing at all for a file is half an answer to the same gesture"* —
        // `open_selected`, ported.
        EventKind::Activated(row) if e.id == ids::files_list(s) => activate(st, *row),
        // A click on a row says what it is, in full, on the status line: the
        // Name column ellipsises and this is where the rest of a long name is.
        EventKind::Selected(row) if e.id == ids::files_list(s) => {
            let text = describe(st, *row);
            set_status(ui, ids::files_win(s), &text);
            Action::None
        }
        EventKind::Clicked if e.id == ids::files_btn(s, B_UP) => up(st),
        EventKind::Clicked if e.id == ids::files_btn(s, B_REFRESH) => Action::Browse(st.path.clone()),
        EventKind::Clicked if e.id == ids::files_btn(s, B_OPEN) => match selected(ui, s) {
            Some(row) => activate(st, row),
            None => Action::Status("select a file or a folder first".to_string()),
        },
        EventKind::Clicked if e.id == ids::files_btn(s, B_DOWNLOAD) => match selected(ui, s) {
            Some(row) => match item_of(st, row) {
                // A Hotline server sends a folder whole (`docs/hotline-protocol.md`
                // §9.7); a KDX one has no such thing.
                Some(i) if st.listing[i].is_folder() && st.protocol != crate::session::Protocol::Hotline => {
                    Action::Status("that is a folder; open it instead".to_string())
                }
                Some(i) => Action::Download { item: i },
                None => Action::Status("select a file to download".to_string()),
            },
            None => Action::Status("select a file to download".to_string()),
        },
        EventKind::Clicked if e.id == ids::files_btn(s, B_UPLOAD) => Action::OpenUpload,
        // A second-click. `ListView` has already selected the row it landed on
        // (a menu that acted on a different row than the one you clicked would
        // be a trap), so the selection and the menu agree by construction.
        //
        // `item_of` answers `None` for the synthetic `[ up ]` row as well as
        // for a click past the end, which is `selected_item`'s own rule — that
        // row is not a file, and the commands about a file have nothing to act
        // on.
        EventKind::ContextRequested { row, at } if e.id == ids::files_list(s) => Action::Context {
            at: *at,
            path: st.path.clone(),
            hit: row
                .and_then(|r| item_of(st, r))
                .map(|i| Hit {
                    name: st.listing[i].name.clone(),
                    is_folder: st.listing[i].is_folder(),
                }),
        },
        _ => Action::None,
    }
}

/// Which row is selected, if any.
fn selected(ui: &Ui, s: ServerId) -> Option<usize> {
    let w = ui.windows().window(ids::files_win(s))?;
    find(&w.content, ids::files_list(s))?
        .as_any()
        .downcast_ref::<ListView>()?
        .selected()
}

/// A folder descends, a file downloads, `[ up ]` goes up.
fn activate(st: &ServerState, row: usize) -> Action {
    if has_up(st) && row == 0 {
        return up(st);
    }
    match item_of(st, row) {
        Some(i) if st.listing[i].is_folder() => Action::Browse(child(&st.path, &st.listing[i].name)),
        Some(i) => Action::Download { item: i },
        None => Action::None,
    }
}

/// Up one folder, or say why not.
fn up(st: &ServerState) -> Action {
    if st.path.is_empty() {
        Action::Status("this is the top of the server".to_string())
    } else {
        Action::Browse(parent(&st.path))
    }
}

/// The status line for a selected row.
fn describe(st: &ServerState, row: usize) -> String {
    if has_up(st) && row == 0 {
        return path_text(&parent(&st.path));
    }
    match item_of(st, row) {
        Some(i) => {
            let it = &st.listing[i];
            let name = text::clip(&it.name, CLIP_CELL);
            if it.is_folder() {
                format!("{name} — {}", kind_text(it))
            } else {
                format!("{name} — {} — {}", human_size(it.size), kind_text(it))
            }
        }
        None => String::new(),
    }
}

// =============================================================================
// The upload dialog
// =============================================================================
//
// It lives here and not in `transfer.rs` because it is a widget and
// `transfer.rs` has none (app contract §5.2), and because the folder it uploads
// INTO is this window's `path`. The engine, the size ceiling and the socket are
// all still `transfer.rs`'s: this asks for a local file and hands it over.

const UPLOAD_GEOM: Rect = Rect::new(300, 200, UPLOAD_CONTENT_W, 190);
const UPLOAD_CONTENT_W: i32 = 420 - 2;
/// How many rows the message area holds, and therefore how tall it is.
///
/// Three, because `transfer::check_upload_size`'s refusal is a whole sentence:
/// *"this build holds an upload in memory twice (§7.4 sends a file as one
/// frame), so 64 MiB is the ceiling; the fix is a streaming frame encoder in
/// kdx-net."* App contract §2.5 requires it to **name the reason and not only
/// the number**, and a one-line `Label` showed it as `"…as one fra…"` —
/// truncated at precisely the clause that carries the reason, which is the same
/// as not showing it. The picture is what said so.
const UPLOAD_MSG_ROWS: i32 = 3;


/// What an event in the upload dialog amounts to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UploadAction {
    None,
    /// Start it. `size` is the local file's, read here so the shell does not
    /// stat the same file twice; the ceiling is `transfer::check_upload_size`'s
    /// to apply, and its refusal comes back through [`set_upload_message`].
    Start {
        local: PathBuf,
        dest: Vec<String>,
        size: u64,
    },
    /// Shut it.
    Close,
}

/// Open the dialog for the folder `st` is showing.
pub fn open_upload(ui: &mut Ui, st: &ServerState, _ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    let s = st.id;
    UPLOAD_FOLDERS.with(|f| f.set(st.protocol == crate::session::Protocol::Hotline));
    let mut w = Window::new(
        ids::upload_win(s),
        UPLOAD_GEOM,
        format!("Upload to {}", path_text(&st.path)),
    );
    w.resizable = false;
    w.maximizable = false;

    let field_w = UPLOAD_CONTENT_W - 2 * GAP;
    let msg_h = UPLOAD_MSG_ROWS * th.row_h + 4;
    let btn_y = 76 + msg_h + GAP;
    let c = w.content_mut().base_mut();
    c.add(Box::new(
        Label::new(up_caption(s), Point::new(GAP, GAP), "Local file:").color(th.text),
    ));
    c.add(Box::new(TextField::new(
        ids::upload_local(s),
        Point::new(GAP, 26),
        field_w,
        &th,
    ).submit_on_enter(true)));
    c.add(Box::new(
        Label::new(
            ids::upload_dest(s),
            Point::new(GAP, 56),
            format!("Into: {}", path_text(&st.path)),
        )
        .color(th.text_dim)
        .font(th.font_small)
        .max_w(field_w),
    ));
    // A headerless one-column `ListView` and not a `Label`, because the text
    // put here is a sentence and a `Label` is one line. Same shape as the news
    // reading pane, for the same reason.
    c.add(Box::new(
        ListView::new(
            ids::upload_msg(s),
            // The height comes from the THEME's row height, not from a number
            // written here. It was written here once, as 14, and the theme's is
            // 16 — so the third row was drawn below the fold and the sentence
            // lost its last two words to a scrollbar. Reading the theme is what
            // makes `UPLOAD_MSG_ROWS` mean rows.
            Rect::new(GAP, 76, field_w, msg_h),
            // The scrollbar's width is reserved rather than assumed free —
            // `serverwin::LOG_COL_W`'s subtraction, and the reason is the same
            // one the picture gave twice this round: text drawn under the bar
            // is text you cannot read.
            vec![Column::new("", field_w - Scrollbar::W - 2)],
            &th,
        )
        .headers(false),
    ));
    c.add(Box::new(
        Button::new(ids::upload_btn(s), Point::new(240, btn_y), BUTTON_W, "Upload", &th)
            .default(true),
    ));
    // Spelled exactly `Cancel`, because `WindowSet::on_key` finds a button named
    // `Cancel` or `Close` for Escape. Renaming it takes Escape away from this
    // window silently.
    c.add(Box::new(Button::new(
        ids::upload_cancel(s),
        Point::new(240 + BUTTON_STEP, btn_y),
        BUTTON_W,
        "Cancel",
        &th,
    )));

    let id = ui.windows_mut().add_window(w);
    // The keyboard goes to the field: a dialog whose one job is a path, that
    // makes you click before you can type it, feels broken.
    ui.windows_mut().set_focus(Some(ids::upload_local(s)));
    id
}

/// The dialog's own message area — the size, or why the upload was refused.
///
/// This is where `transfer::check_upload_size`'s sentence goes, and app
/// contract §2.5 requires it to **name the reason and not only the number**. So
/// it is folded to the width it has rather than cut off: the sentence's whole
/// point is the clause at the end, and a single line lost exactly that.
///
/// The text is clipped at [`text::CLIP_PROSE`] first. It is ours today and not
/// a peer's — but a message area that can only take a string somebody in this
/// repository wrote is one refactor away from being wrong, and the funnel costs
/// one pass (app contract §4.1).
pub fn set_upload_message(ui: &mut Ui, s: ServerId, text: &str) {
    let scale = ui.user_scale();
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(ids::upload_win(s)) else {
        return;
    };
    let Some(lv) = widget_mut::<ListView>(w.content_mut(), ids::upload_msg(s)) else {
        return;
    };
    // The column was built with the scrollbar already subtracted, so this is
    // the room the text really has; the 4 is the cell's own padding.
    let width = lv.columns().first().map(|c| c.w).unwrap_or(0) - 4;
    let mut m = text::Measurer::new(scale);
    let safe = text::clip(text, text::CLIP_PROSE);
    let rows: Vec<Vec<Cell>> = text::wrap(&mut m, &safe, width, th.font_small)
        .into_iter()
        .map(|line| vec![Cell::from(line)])
        .collect();
    let styles = vec![
        RowStyle {
            fg: Some(th.text_dim),
            font: Some(th.font_small),
            ..RowStyle::default()
        };
        rows.len()
    ];
    lv.set_rows(rows, styles);
}

/// One event that belongs to the upload dialog.
pub fn on_upload_event(ui: &mut Ui, st: &ServerState, e: &Event) -> UploadAction {
    let s = st.id;
    let go = matches!(e.kind, EventKind::Clicked) && e.id == ids::upload_btn(s)
        || matches!(e.kind, EventKind::Submitted) && e.id == ids::upload_local(s);
    if go {
        let typed = ui
            .windows_mut()
            .window_mut(ids::upload_win(s))
            .and_then(|w| widget_mut::<TextField>(w.content_mut(), ids::upload_local(s)))
            .map(|f| f.value().to_string())
            .unwrap_or_default();
        return match check_local(&typed) {
            Ok((local, size)) => UploadAction::Start {
                local,
                dest: st.path.clone(),
                size,
            },
            Err(why) => {
                set_upload_message(ui, s, &why);
                UploadAction::None
            }
        };
    }
    if matches!(e.kind, EventKind::Clicked) && e.id == ids::upload_cancel(s) {
        return UploadAction::Close;
    }
    UploadAction::None
}

/// Is that a local file we can send? `Err` carries the sentence the dialog
/// shows.
///
/// Deliberately not "does it look like a path": the answer that matters is
/// whether it can be opened and how big it is, and both come from one
/// `metadata` call. A directory is refused by name — §7.4 sends one file as one
/// frame and there is no folder upload in this protocol.
pub fn check_local(typed: &str) -> Result<(PathBuf, u64), String> {
    let t = typed.trim();
    if t.is_empty() {
        return Err("type the path of a file to upload".to_string());
    }
    let p = PathBuf::from(t);
    let md = std::fs::metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    if md.is_dir() {
        // A Hotline server takes a folder whole (`docs/hotline-protocol.md`
        // §9.7); the size is its files' bytes together.
        if UPLOAD_FOLDERS.with(|f| f.get()) {
            let (_, total) = crate::transfer::walk_folder(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            return Ok((p, total));
        }
        return Err(format!(
            "{} is a folder; §7.4 uploads one file at a time",
            p.display()
        ));
    }
    Ok((p, md.len()))
}

thread_local! {
    /// Whether the open upload dialog's server takes folders — set by
    /// [`open_upload`] from the server's protocol, read by [`check_local`],
    /// which has no server to ask.
    static UPLOAD_FOLDERS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// The four columns always fit inside the list, at **every** width the
    /// window can be dragged to.
    ///
    /// Found by looking at `gui-files-narrow`: at the old `MIN_W` of 360 the
    /// Kind column ran out under the scrollbar and past the right-hand edge,
    /// because `name_col_w` clamped Name at a floor and left the other three at
    /// their fixed widths. The floor has to come out of somebody.
    #[test]
    fn the_columns_never_overflow_the_list() {
        for list_w in 0..1200 {
            let w = columns(list_w);
            let sum: i32 = w.iter().sum();
            let room = list_w - 2 - Scrollbar::W;
            assert!(
                w.iter().all(|c| *c > 0),
                "a column vanished at list_w {list_w}: {w:?}"
            );
            if room >= COL_NAME_MIN + 30 + 40 + 34 {
                assert!(
                    sum <= room,
                    "columns {w:?} sum to {sum} in {room} of room at list_w {list_w}"
                );
            }
        }
    }

    /// Name keeps its floor and gives way last; Kind gives way first.
    #[test]
    fn a_narrow_list_takes_the_room_from_kind_before_name() {
        let wide = columns(600);
        assert!(wide[0] > COL_NAME_MIN, "Name absorbs spare width");
        assert_eq!([wide[1], wide[2], wide[3]], [COL_SIZE, COL_MODIFIED, COL_KIND]);

        let tight = columns(MIN_W - 2 * GAP);
        assert!(
            tight[0] >= COL_NAME_MIN,
            "Name went below its floor: {tight:?}"
        );
        assert!(
            tight[3] <= COL_KIND,
            "Kind must be the first to give way: {tight:?}"
        );
    }

    /// The window's own minimum is wide enough for the row of buttons.
    ///
    /// The other half of the same defect: at 360 the fifth button (Upload) hung
    /// off the right edge of the frame. `MIN_W` is computed from the row now,
    /// so a sixth button would move it rather than fall off.
    #[test]
    fn the_minimum_width_holds_every_button() {
        // The constant half of this is a `const _` beside `MIN_W` itself, so
        // it fails the *build* rather than a test run; what is left here is
        // the part that depends on how many buttons the row actually has.
        let last_right = GAP + (ids::FILE_BUTTONS.len() as i32 - 1) * BUTTON_STEP + BUTTON_W;
        assert!(
            last_right <= MIN_W - 2,
            "the last button ends at {last_right}, past the {} px content panel",
            MIN_W - 2
        );
    }


    /// A file record, the way a stock server sends one: `SUBTYPE_FILE` and no
    /// tag for a text file, subtype 0 with `exttype/<ext>` for anything else
    /// (§6.3/§7.3).
    fn file(name: &str, size: u64, tag: &str) -> FileItem {
        FileItem {
            size,
            kind_word: netfiles::KIND_FILE,
            subtype: if tag.is_empty() {
                netfiles::SUBTYPE_FILE
            } else {
                0x00
            },
            name: name.to_string(),
            type_tag: tag.to_string(),
            ..FileItem::default()
        }
    }

    /// A container, with whatever kind word and subtype the case wants.
    fn folder(name: &str, kind_word: u32, subtype: u8) -> FileItem {
        FileItem {
            size: netfiles::FOLDER_SIZE,
            kind_word,
            folder_word: netfiles::FOLDER_WORD,
            subtype,
            name: name.to_string(),
            ..FileItem::default()
        }
    }

    fn state(path: &[&str], listing: Vec<FileItem>) -> ServerState {
        let mut st = ServerState::new(0, "example.test", 5010);
        st.path = path.iter().map(|s| s.to_string()).collect();
        st.listing = listing;
        st
    }

    // --- the Kind column ---------------------------------------------------

    /// The stock pair, where `subtype` and `kind_word` agree — and the case
    /// where they do NOT, which is the one the arm order exists for.
    #[test]
    fn kind_reads_the_record_and_the_subtype_wins() {
        let uploads = folder(
            "Uploads [UL]",
            netfiles::KIND_SHARE_FOLDER,
            netfiles::SUBTYPE_UPLOADS,
        );
        let dropbox = folder(
            "Admin Dropbox [DB]",
            netfiles::KIND_SHARE_FOLDER,
            netfiles::SUBTYPE_DROP_BOX,
        );
        // Both carry KIND_SHARE_FOLDER as well; reading the kind word first
        // would call them generic share folders.
        assert_eq!(kind_of(&uploads), Kind::Uploads);
        assert_eq!(kind_of(&dropbox), Kind::DropBox);

        // A folder somebody made INSIDE `Uploads [UL]`: kind 2, subtype 3. This
        // is where the two signals genuinely come apart.
        let nested = folder("holiday", netfiles::KIND_FOLDER, netfiles::SUBTYPE_PLAIN_FOLDER);
        assert_eq!(kind_of(&nested), Kind::Folder);
        assert_eq!(kind_text(&nested), "Folder");

        // A share point that is neither stock root.
        let share = folder("Public", netfiles::KIND_SHARE_FOLDER, netfiles::SUBTYPE_PLAIN_FOLDER);
        assert_eq!(kind_of(&share), Kind::Share);
    }

    /// `is_folder` is bit 0 of the kind word, not equality with 2. A public
    /// server answered `0x00000044` and its listing has 184 children in it.
    #[test]
    fn kind_word_0x44_is_a_container() {
        let odd = folder("share", 0x0000_0044, netfiles::SUBTYPE_UNSET);
        assert!(odd.is_folder());
        assert_eq!(kind_of(&odd), Kind::Folder);
        assert_eq!(size_cell(&odd), "", "a folder must not report FOLDER_SIZE");
    }

    /// A file shows the server's own tag, and **nothing invented from the
    /// extension**: a stock server sends no tag on `readme.txt`, so the Kind
    /// cell says only that it is a file.
    #[test]
    fn a_file_kind_is_the_servers_tag_or_nothing() {
        assert_eq!(kind_text(&file("blob.bin", 10, "exttype/bin")), "exttype/bin");
        assert_eq!(kind_text(&file("readme.txt", 10, "")), "File");
    }

    // --- the other three columns -------------------------------------------

    #[test]
    fn human_size_is_the_pythons() {
        assert_eq!(human_size(0), "0B");
        assert_eq!(human_size(1023), "1023B");
        assert_eq!(human_size(1024), "1.0K");
        assert_eq!(human_size(1536), "1.5K");
        assert_eq!(human_size(1 << 20), "1.0M");
        assert_eq!(human_size(1 << 30), "1.0G");
        // Capped at G rather than growing a prefix table, so a column of sizes
        // stays comparable at a glance.
        assert_eq!(human_size(3 << 40), "3072.0G");
    }

    #[test]
    fn modified_is_minutes_and_a_missing_time_is_empty() {
        // 2001-09-09T01:46:40Z, the round Unix billion.
        assert_eq!(fmt_time(Some(1_000_000_000_000)), "2001-09-09 01:46");
        assert_eq!(fmt_time(None), "", "1900 is not what the server said");
        // Before the epoch: `div_euclid` floors, so the seconds do not jump a
        // day the way a truncating divide would.
        assert_eq!(fmt_time(Some(-1)), "1969-12-31 23:59");
    }

    // --- the order ---------------------------------------------------------

    #[test]
    fn folders_first_then_case_insensitive_name() {
        let mut items = vec![
            file("zeta.txt", 1, ""),
            folder("Beta", netfiles::KIND_FOLDER, 3),
            file("Alpha.txt", 1, ""),
            folder("alpha", netfiles::KIND_FOLDER, 3),
        ];
        sort_listing(&mut items);
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["alpha", "Beta", "Alpha.txt", "zeta.txt"]);
    }

    /// The sort key is bounded, so a listing of very long names cannot make
    /// sorting quadratic in the text. Two names that agree for their first
    /// `CLIP_CELL` characters tie, and tie stably.
    #[test]
    fn the_sort_key_is_bounded_and_stable() {
        let long = "a".repeat(50_000);
        let mut items = vec![
            file(&format!("{long}z"), 1, ""),
            file(&format!("{long}b"), 1, ""),
        ];
        sort_listing(&mut items);
        assert!(items[0].name.ends_with('z'), "the tie kept the arrival order");
    }

    // --- the rows ----------------------------------------------------------

    #[test]
    fn the_up_row_is_there_only_when_there_is_somewhere_to_go() {
        let root = state(&[], vec![file("a", 1, "")]);
        let (cells, _) = rows(&root);
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0][0].as_str(), "a");
        assert_eq!(item_of(&root, 0), Some(0));

        let deep = state(&["Uploads [UL]"], vec![file("a", 1, "")]);
        let (cells, styles) = rows(&deep);
        assert_eq!(cells.len(), 2);
        assert_eq!(cells[0][0].as_str(), "[ up ]");
        assert!(styles[0].icon.is_some(), "every row carries an icon");
        assert_eq!(item_of(&deep, 0), None, "the up row is not an item");
        assert_eq!(item_of(&deep, 1), Some(0));
        assert_eq!(item_of(&deep, 2), None, "past the listing");
    }

    /// The one that matters for a repaint: a name the wire cannot even carry
    /// reaches the cell already clipped, so nothing measures 50 000 glyphs.
    #[test]
    fn a_name_is_clipped_before_it_can_be_measured() {
        let st = state(&[], vec![file(&"n".repeat(50_000), 1, "")]);
        let (cells, _) = rows(&st);
        let drawn = cells[0][0].as_str();
        assert!(
            drawn.chars().count() <= CLIP_CELL + 1,
            "{} characters reached a cell",
            drawn.chars().count()
        );
        assert!(drawn.ends_with('…'));
    }

    /// A control character in a name cannot make one row look like two, and a
    /// tab cannot measure like nothing.
    #[test]
    fn control_characters_do_not_survive_into_a_cell() {
        let st = state(&[], vec![file("two\nlines\there", 1, "")]);
        let (cells, _) = rows(&st);
        assert_eq!(cells[0][0].as_str(), "two lines here");
    }

    // --- the wire ----------------------------------------------------------

    /// A real 401, built by `kdx-net`, comes back sorted with folders first.
    #[test]
    fn a_401_becomes_a_sorted_listing() {
        let items = vec![
            file("zeta.bin", 4096, "exttype/bin"),
            folder("Uploads [UL]", netfiles::KIND_SHARE_FOLDER, netfiles::SUBTYPE_UPLOADS),
            file("readme.txt", 12, ""),
        ];
        let payload = netfiles::build_file_list_tagged(&items);
        let (got, note) = listing_from_401(&payload);
        assert_eq!(note, None);
        let names: Vec<&str> = got.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Uploads [UL]", "readme.txt", "zeta.bin"]);
        assert_eq!(kind_of(&got[0]), Kind::Uploads);
        assert_eq!(kind_text(&got[2]), "exttype/bin");
    }

    /// A walk that desyncs still lists what it read, and says so. `count` is
    /// never used to size anything.
    #[test]
    fn a_desynced_401_lists_what_it_read() {
        let items = vec![
            folder("Uploads [UL]", netfiles::KIND_SHARE_FOLDER, netfiles::SUBTYPE_UPLOADS),
            file("readme.txt", 12, ""),
            file("blob.bin", 9, "exttype/bin"),
        ];
        let mut payload = netfiles::build_file_list_tagged(&items);
        payload.truncate(payload.len() - 20);
        let (got, note) = listing_from_401(&payload);
        assert!(note.is_some(), "the note must not be swallowed");
        assert!(!got.is_empty(), "what was read is still shown");
        assert!(got.len() < items.len());
    }

    // --- the icons ---------------------------------------------------------

    /// Five images, all 16x16, every index inside the palette. A bad index is
    /// how a hand-built bitmap draws somebody else's colour.
    #[test]
    fn every_icon_is_well_formed() {
        for k in [Kind::Uploads, Kind::DropBox, Kind::Share, Kind::Folder, Kind::File] {
            let img = icon_for(k);
            assert_eq!((img.w, img.h), (16, 16), "{k:?}");
            assert_eq!(img.pixels.len(), 256, "{k:?}");
            assert!(
                img.pixels.iter().all(|&p| (p as usize) < img.palette.len()),
                "{k:?} has a pixel outside its palette"
            );
            assert!(
                img.pixels.iter().any(|&p| p != 0),
                "{k:?} is entirely transparent"
            );
        }
        // Index 0 is transparent, so an icon never paints a rectangle of the
        // wrong colour over a themed row.
        assert_eq!(icon_for(Kind::File).palette[0], None);
    }

    // --- the path ----------------------------------------------------------

    #[test]
    fn the_path_line_says_where_you_are() {
        assert_eq!(path_text(&[]), "/");
        assert_eq!(
            path_text(&["Uploads [UL]".to_string(), "holiday".to_string()]),
            "/Uploads [UL]/holiday"
        );
        // A component is a peer string too.
        let deep = vec!["x".repeat(50_000)];
        assert!(path_text(&deep).chars().count() <= CLIP_CELL + 1);
    }

    #[test]
    fn parent_and_child_are_the_only_way_the_path_moves() {
        let p = vec!["a".to_string(), "b".to_string()];
        assert_eq!(parent(&p), vec!["a".to_string()]);
        assert_eq!(parent(&[]), Vec::<String>::new());
        assert_eq!(
            child(&p, "c"),
            vec!["a".to_string(), "b".to_string(), "c".to_string()]
        );
    }

    // --- the upload dialog's one pure decision -----------------------------

    #[test]
    fn check_local_refuses_what_cannot_be_sent() {
        assert!(check_local("").is_err());
        assert!(check_local("   ").is_err());
        assert!(check_local("/no/such/file/at/all").is_err());
        // A directory is refused BY NAME: there is no folder upload in §7.4.
        let d = std::env::temp_dir();
        let why = check_local(d.to_str().unwrap()).unwrap_err();
        assert!(why.contains("folder"), "{why}");

        let mut f = std::env::temp_dir();
        f.push(format!("kdx-files-test-{}.bin", std::process::id()));
        std::fs::write(&f, b"0123456789").unwrap();
        let (path, size) = check_local(f.to_str().unwrap()).unwrap();
        assert_eq!(size, 10);
        assert_eq!(path, f);
        let _ = std::fs::remove_file(&f);
    }
}
