//! The two windows that ask the network for nothing — History and All Servers.
//!
//! Ported from `impl/kdx_gui.py`'s history and server-list windows. They are
//! together because what they have in common is the interesting part: **neither
//! sends a frame**, and both were deferred for three slices anyway because
//! nothing had built a window for them.
//!
//! # History reads a file this client already wrote
//!
//! `store::Log` has appended every line of every conversation since slice 6, in
//! `impl/kdxlog.py`'s exact format, filed under the server's **address** and
//! never under the name it announces — a server can rename itself at any time
//! and keying on that would lose everything said before the rename. So the
//! window is a reader over `~/.kdx/history`, and the seam `menu::DEFERRED`
//! recorded for it — *"`store::Log::tail` and `::all` are written and tested;
//! the window only has to read them"* — was accurate.
//!
//! **It reads the file and not the transcript on screen.** A room's window
//! holds what arrived since it opened; the file holds what arrived since the
//! client was first run, including from sessions that are long closed and
//! servers that are no longer in the address book. Reading the widget would
//! have been easier and would have made the window pointless.
//!
//! # All Servers is one window over the vector
//!
//! The picker in the sidebar already switches between connections one at a
//! time. What this adds is seeing them at once — how many people are on each,
//! whether each is still up — which is the thing a person with four boards open
//! actually wants.

use std::cell::RefCell;

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{LinkState, ServerId};
use crate::state::ServerState;
use crate::store;
use crate::text as gtext;

const HIST: WidgetId = ids::HISTORY_WIN;
const H_FILES: WidgetId = HIST + 0x01;
const H_LINES: WidgetId = HIST + 0x02;
const H_STATUS: WidgetId = HIST + 0x03;
const H_CLOSE: WidgetId = HIST + 0x04;
const H_LABEL: WidgetId = HIST + 0x10;

const ALL: WidgetId = ids::ALL_SERVERS_WIN;
const S_LIST: WidgetId = ALL + 0x01;
const S_STATUS: WidgetId = ALL + 0x02;
const S_CLOSE: WidgetId = ALL + 0x03;

pub fn owns(id: WidgetId) -> bool {
    let base = id & !0xFFFF;
    base == HIST || base == ALL
}

/// One log file, as the History window lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogFile {
    /// `host_port`, the directory the log is filed under.
    pub server: String,
    /// The room or conversation, without the `.log`.
    pub target: String,
    pub path: std::path::PathBuf,
    pub bytes: u64,
}

thread_local! {
    static FILES: RefCell<Vec<LogFile>> = const { RefCell::new(Vec::new()) };
}

/// Every log under `~/.kdx/history`, sorted.
///
/// **A directory that is not there is an empty list and not an error**, which
/// is the rule `store` follows throughout: a client that has never been used
/// has no history, and that is a true answer rather than a failure.
pub fn scan() -> Vec<LogFile> {
    let root = store::history_dir();
    let mut out = Vec::new();
    let Ok(servers) = std::fs::read_dir(&root) else {
        return out;
    };
    for server in servers.flatten() {
        let Ok(name) = server.file_name().into_string() else {
            continue;
        };
        let Ok(logs) = std::fs::read_dir(server.path()) else {
            continue;
        };
        for log in logs.flatten() {
            let Ok(file) = log.file_name().into_string() else {
                continue;
            };
            let Some(target) = file.strip_suffix(".log") else {
                continue;
            };
            out.push(LogFile {
                server: name.clone(),
                target: target.to_string(),
                bytes: log.metadata().map(|m| m.len()).unwrap_or(0),
                path: log.path(),
            });
        }
    }
    out.sort_by(|a, b| (&a.server, &a.target).cmp(&(&b.server, &b.target)));
    out
}

pub fn open_history(ui: &mut Ui, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(HIST, ev);
    let th = ui.theme().clone();
    let files = scan();
    let rows: Vec<Vec<Cell>> = files
        .iter()
        .map(|f| {
            vec![
                Cell::Text(gtext::clip(&f.server, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&f.target, gtext::CLIP_CELL)),
                Cell::Text(format!("{} KB", f.bytes.div_ceil(1024))),
            ]
        })
        .collect();
    let n = rows.len();
    FILES.with(|s| *s.borrow_mut() = files);

    const W: i32 = 720;
    const H: i32 = 480;
    let mut win = Window::new(HIST, Rect::new(180, 100, W, H), "Kadex History");
    win.min_w = 460;
    win.min_h = 300;
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(H_LABEL, Point::new(10, 8), "Conversations")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(200),
        ));
        let mut lv = ListView::new(
            H_FILES,
            Rect::new(8, 24, 240, H - 24 - 60),
            vec![
                Column::new("Server", 110),
                Column::new("Room", 90),
                Column::new("Size", 60),
            ],
            &th,
        );
        lv.set_rows(rows, vec![RowStyle::default(); n]);
        c.base_mut().add(Box::new(lv));

        let mut lines = ListView::new(
            H_LINES,
            Rect::new(256, 24, W - 264, H - 24 - 60),
            vec![
                Column::new("When", 150),
                Column::new("Who", 110),
                Column::new("Said", W - 264 - 280),
            ],
            &th,
        );
        lines.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(lines));

        c.base_mut().add(Box::new(
            Label::new(
                H_STATUS,
                Point::new(10, H - 54),
                if n == 0 {
                    "no history yet — ~/.kdx/history fills as conversations happen".to_string()
                } else {
                    format!("{n} conversation{}", if n == 1 { "" } else { "s" })
                },
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 20),
        ));
        c.base_mut().add(Box::new(
            Button::new(H_CLOSE, Point::new(W - 100, H - 36), 90, "Close", &th).default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(H_FILES));
    id
}

/// Load one log into the right-hand list.
fn show_log(ui: &mut Ui, row: usize) {
    let Some(file) = FILES.with(|s| s.borrow().get(row).cloned()) else {
        return;
    };
    // `Log::new` rather than a path read, so this goes through the same reader
    // the writer's format belongs to — one place knows what a line looks like.
    let log = store::Log::new(&store::history_dir(), &file.server, &file.target);
    let entries = log.all();
    let n = entries.len();
    let rows: Vec<Vec<Cell>> = entries
        .iter()
        .map(|e| {
            vec![
                Cell::Text(gtext::clip(&e.when, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&e.who, gtext::CLIP_CELL)),
                // Every line of this came off a wire once, however long ago.
                Cell::Text(gtext::clip(&e.text, gtext::CLIP_CELL)),
            ]
        })
        .collect();
    if let Some(w) = ui.windows_mut().window_mut(HIST) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), H_LINES) {
            lv.set_rows(rows, vec![RowStyle::default(); n]);
        }
        if let Some(l) = widget_mut::<Label>(w.content_mut(), H_STATUS) {
            l.set_text(format!(
                "{}/{} — {n} line{}",
                file.server,
                file.target,
                if n == 1 { "" } else { "s" }
            ));
        }
    }
    ui.windows_mut().mark_dirty();
}

/// All Servers: one row per connection.
pub fn open_all_servers(ui: &mut Ui, servers: &[ServerState], ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(ALL, ev);
    let th = ui.theme().clone();
    const W: i32 = 560;
    const H: i32 = 300;
    let mut win = Window::new(ALL, Rect::new(240, 140, W, H), "Kadex All Servers");
    win.min_w = 380;
    win.min_h = 200;
    {
        let c: &mut Panel = win.content_mut();
        let mut lv = ListView::new(
            S_LIST,
            Rect::new(8, 10, W - 16, H - 10 - 60),
            vec![
                Column::new("Server", 160),
                Column::new("Address", 150),
                Column::new("Users", 60),
                Column::new("State", 120),
            ],
            &th,
        );
        lv.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(lv));
        c.base_mut().add(Box::new(
            Label::new(S_STATUS, Point::new(10, H - 54), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        c.base_mut().add(Box::new(
            Button::new(S_CLOSE, Point::new(W - 100, H - 36), 90, "Close", &th).default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    refresh_all_servers(ui, servers);
    id
}

/// Redraw All Servers from state — called when it opens and on every change,
/// because this window is the one place that shows a connection somebody is not
/// looking at.
pub fn refresh_all_servers(ui: &mut Ui, servers: &[ServerState]) {
    if ui.windows().window(ALL).is_none() {
        return;
    }
    let rows: Vec<Vec<Cell>> = servers
        .iter()
        .map(|st| {
            vec![
                Cell::Text(gtext::clip(
                    if st.name.is_empty() { &st.label } else { &st.name },
                    gtext::CLIP_CELL,
                )),
                Cell::Text(gtext::clip(&st.label, gtext::CLIP_CELL)),
                Cell::Text(st.users.len().to_string()),
                Cell::Text(match &st.link {
                    LinkState::Up => "connected".to_string(),
                    LinkState::Down(why) if why.is_empty() => "disconnected".to_string(),
                    LinkState::Down(why) => {
                        format!("disconnected: {}", gtext::clip(why, gtext::CLIP_CELL))
                    }
                    other => format!("{other:?}").to_lowercase(),
                }),
            ]
        })
        .collect();
    let n = rows.len();
    let Some(w) = ui.windows_mut().window_mut(ALL) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), S_LIST) {
        lv.set_rows(rows, vec![RowStyle::default(); n]);
    }
    if let Some(l) = widget_mut::<Label>(w.content_mut(), S_STATUS) {
        l.set_text(format!("{n} connection{}", if n == 1 { "" } else { "s" }));
    }
    ui.windows_mut().mark_dirty();
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Make this connection the active one — a double-click in All Servers.
    Pick(ServerId),
    Close(WidgetId),
}

pub fn on_event(ui: &mut Ui, servers: &[ServerState], e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, H_CLOSE) => Action::Close(HIST),
        (EventKind::Clicked, S_CLOSE) => Action::Close(ALL),
        (EventKind::Activated(row), H_FILES) => {
            show_log(ui, *row);
            Action::None
        }
        (EventKind::Activated(row), S_LIST) => match servers.get(*row) {
            Some(st) => Action::Pick(st.id),
            None => Action::None,
        },
        _ => Action::None,
    }
}
