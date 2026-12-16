//! Get Info — 409 → 410 for an item, 152 → 153 for a person.
//!
//! Ported from `impl/kdx_gui.py`'s `get_info_window` and `user_info_window`,
//! which are two functions there and one window here. It is one command in the
//! vendor's own menus and one question either way — *tell me about the thing
//! under the pointer* — and the only differences are which frame goes out and
//! which rows come back.
//!
//! # Why the rows are a list and not a form
//!
//! Every value here is a **peer string** of arbitrary length: a name, an
//! address, an account class, a type tag. A form of `Label`s would need a
//! `max_w` per row and would still have nothing to do when a value did not fit;
//! a two-column [`ListView`] clips each cell through [`text::clip`] like every
//! other list in this client, scrolls when there are more rows than room, and
//! is the widget the rest of the port already trusts with peer text (app
//! contract §4).
//!
//! That is a divergence from the vendor, whose Get Info window is a form, and
//! it is the same trade `rooms.rs` made for the same reason.
//!
//! # The window opens before the answer arrives
//!
//! A 409 and a 152 are both round trips, and a window that appeared only once
//! the reply landed would look like a command that did nothing — on a slow link
//! for as long as the link is slow, and forever if the request is refused. So
//! the window opens saying what it asked, and [`show_file`] or [`show_user`]
//! fills it in. A refusal replaces the same line, which is why
//! [`set_message`] exists.

use std::cell::RefCell;

use kdx_net::files::FileItem;
use kdx_net::messages::UserInfo;
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{NetCmd, ServerId};
use crate::files::fmt_time;
use crate::text as gtext;

const WIN: WidgetId = ids::INFO_WIN;
const I_LIST: WidgetId = WIN + 0x01;
const I_MSG: WidgetId = WIN + 0x02;
const I_CLOSE: WidgetId = WIN + 0x03;

const WIN_W: i32 = 460;
const WIN_H: i32 = 300;

/// Does this id belong to the info window?
pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

/// What the open window is waiting for, so a reply for something else cannot
/// fill it in.
///
/// **By identity and never by "the last thing asked"**: two servers can both be
/// asked at once, and a 153 that arrives for a user nobody is looking at must
/// not overwrite the file somebody is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Subject {
    /// An item's full §7.3 path.
    File { server: ServerId, path: Vec<String> },
    /// A user id, as the 101 gave it.
    User { server: ServerId, user_id: u32 },
}

impl Subject {
    pub fn server(&self) -> ServerId {
        match self {
            Subject::File { server, .. } | Subject::User { server, .. } => *server,
        }
    }

    /// The command that asks the question: a `FileInfo` for an item — the
    /// KDX worker's 409 (not a 400: its empty payload means the root, and
    /// the root is not an item) or a Hotline worker's 206 — and KDX's own
    /// 152 for a person.
    pub fn command(&self) -> Option<NetCmd> {
        match self {
            Subject::File { path, .. } => Some(NetCmd::FileInfo { path: path.clone() }),
            Subject::User { user_id, .. } => Some(NetCmd::UserInfo { user_id: *user_id }),
        }
    }
}

thread_local! {
    static ASKED: RefCell<Option<Subject>> = const { RefCell::new(None) };
}

/// What the open window is waiting for.
pub fn asked() -> Option<Subject> {
    ASKED.with(|a| a.borrow().clone())
}

/// Test-only in practice; the shell calls it when a connection drops.
pub fn forget() {
    ASKED.with(|a| *a.borrow_mut() = None);
}

/// Open the window on `subject`, saying what it asked.
pub fn open(ui: &mut Ui, subject: Subject, what: &str, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    ASKED.with(|a| *a.borrow_mut() = Some(subject));

    let mut win = Window::new(WIN, Rect::new(300, 160, WIN_W, WIN_H), "Kadex Get Info");
    win.min_w = 320;
    win.min_h = 200;
    {
        let c: &mut Panel = win.content_mut();
        let mut lv = ListView::new(
            I_LIST,
            Rect::new(8, 10, WIN_W - 16, WIN_H - 10 - 66),
            vec![
                Column::new("Field", 130),
                Column::new("Value", WIN_W - 16 - 140),
            ],
            &th,
        );
        lv.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(lv));
        c.base_mut().add(Box::new(
            Label::new(
                I_MSG,
                Point::new(10, WIN_H - 52),
                gtext::clip(what, gtext::CLIP_PROSE),
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(WIN_W - 20),
        ));
        c.base_mut().add(Box::new(
            Button::new(
                I_CLOSE,
                Point::new(WIN_W - 100, WIN_H - 36),
                90,
                "Close",
                &th,
            )
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(I_CLOSE));
    id
}

/// Is it on screen?
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Replace the line under the list.
pub fn set_message(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), I_MSG) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

fn put(ui: &mut Ui, rows: Vec<(&str, String)>) {
    let cells: Vec<Vec<Cell>> = rows
        .into_iter()
        .map(|(k, v)| {
            vec![
                Cell::Text(k.to_string()),
                // Every value here came off a wire.
                Cell::Text(gtext::clip(&v, gtext::CLIP_CELL)),
            ]
        })
        .collect();
    let n = cells.len();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), I_LIST) {
        lv.set_rows(cells, vec![RowStyle::default(); n]);
    }
    ui.windows_mut().mark_dirty();
}

/// Fill the window from a 410.
///
/// **The Kind row is the record's and never the name's.** `files.rs` argues it
/// at length for the browser's column and the argument is the same here: a
/// blank type on `readme.txt` is what the server said, and deriving one from
/// `".txt"` would be this client inventing a protocol fact. What a 410 adds
/// over a 401 is exactly that string — §7.3 calls it the type tag — so this
/// window is where an empty Kind column gets its answer.
pub fn show_file(ui: &mut Ui, path: &[String], item: &FileItem) {
    let kind = if item.is_folder() { "Folder" } else { "File" };
    let tag = if item.type_tag.is_empty() {
        "(none — the server sent no type)".to_string()
    } else {
        item.type_tag.clone()
    };
    put(
        ui,
        vec![
            ("Name", item.name.clone()),
            ("Where", format!("/{}", path_of(path))),
            ("Kind", kind.to_string()),
            ("Type", tag),
            (
                "Size",
                if item.is_folder() {
                    // §6.3: a folder reports 4096 in every capture, which is
                    // not its size and must not be drawn as one.
                    "—".to_string()
                } else {
                    human_size(item.size)
                },
            ),
            ("Created", when(item.created)),
            ("Modified", when(item.modified)),
        ],
    );
    set_message(ui, "410 File/Folder Info");
}

/// Fill the window from a Hotline 303 (`docs/hotline-protocol.md` §5.3): the
/// name, and then the server's own text one line per row — it is composed
/// by the server (login, address, uptime, transfers) in no shape this
/// client can name the rows of, so the rows carry it as it came.
pub fn show_user_text(ui: &mut Ui, user_id: u32, name: &str, text: &str) {
    let mut rows = vec![("Nickname", name.to_string()), ("User id", user_id.to_string())];
    for line in text.replace("\r\n", "\n").replace('\r', "\n").lines() {
        rows.push(("", line.to_string()));
    }
    put(ui, rows);
    set_message(ui, "303 Get Client Info Text");
}

/// Fill the window from a 153.
pub fn show_user(ui: &mut Ui, u: &UserInfo) {
    put(
        ui,
        vec![
            ("Nickname", u.nickname.clone()),
            ("Login", u.login.clone()),
            ("Real name", u.realname.clone()),
            ("Account class", u.class_name.clone()),
            ("Address", u.address.clone()),
            ("User id", u.user_id.to_string()),
            ("Connected", when(u.connected)),
            // §6.7b calls this one LIKELY, and a window that presented a guess
            // as a fact would be the client asserting what the spec does not.
            ("Last active", format!("{} (likely)", when(u.last_active))),
        ],
    );
    set_message(ui, "153 User Info");
}

/// The folder part of a full item path, for the `Where` row.
fn path_of(path: &[String]) -> String {
    match path.split_last() {
        Some((_, parent)) => parent.join("/"),
        None => String::new(),
    }
}

/// A §6.3 timestamp as a person reads it, or a word for "the server did not
/// say" — which is what `files::fmt_time` answers with an empty string, and an
/// empty cell in a two-column list reads as a bug rather than as an absence.
fn when(ms: u64) -> String {
    let s = fmt_time(kdx_net::messages::kdx_to_unix_ms(ms));
    if s.is_empty() {
        "—".to_string()
    } else {
        s
    }
}

/// `impl/kdx_gui.py::human_size`.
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

/// What the shell should do about an event here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    Close,
}

pub fn on_event(_ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, I_CLOSE) => Action::Close,
        _ => Action::None,
    }
}
