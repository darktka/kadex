//! §7.9's two monitors — the Connection Monitor and the Process Monitor.
//!
//! Ported from `impl/kdx_gui.py`'s two monitor windows. One module because they
//! are the same window twice: a list, a Refresh, and a line saying when it was
//! last filled. What differs is the opcodes and the columns.
//!
//! # They open differently, and that is measured
//!
//! The **connection** monitor is a per-session subscription: §7.9 is
//! `CONFIRMED` that a 142 before any 140 answers **`1/3`** — not `1/20`, which
//! would mean the account lacks the privilege, and not an empty 143. A client
//! that read every type-1 as "denied" would tell somebody they had a
//! permissions problem when their only mistake was not opening the window. So
//! this sends a **140 and then a 142**, and reports a `1/3` as what it is.
//!
//! The **process** monitor has no subscription at all: an 802 works before an
//! 800 and after an 801. What the vendor's client actually sends to open the
//! window is an **800**, answered *directly* with an 803 — 802 appears nowhere
//! in its own stream and is the window's Refresh. This does the same.
//!
//! # Neither pushes
//!
//! §7.9 measured eight seconds of silence after a 140. The subscription pushes
//! nothing, so the window is filled by asking — which is why Refresh is a
//! button and not a courtesy.

use std::cell::RefCell;

use kdx_net::messages::{Connection, HostMemory, Process};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::files::fmt_time;
use crate::ids;
use crate::session::ServerId;
use crate::text as gtext;

/// Which monitor a window is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Which {
    Connections,
    Processes,
}

impl Which {
    fn win(self) -> WidgetId {
        match self {
            Which::Connections => ids::CONN_MONITOR_WIN,
            Which::Processes => ids::PROC_MONITOR_WIN,
        }
    }

    fn title(self) -> &'static str {
        match self {
            Which::Connections => "Kadex Connection Monitor",
            Which::Processes => "Kadex Process Monitor",
        }
    }

    /// What opens it. The connection monitor subscribes first; the process
    /// monitor's 800 **is** the request and is answered with an 803.
    fn open_ops(self) -> &'static [u32] {
        match self {
            Which::Connections => &[140, 142],
            Which::Processes => &[800],
        }
    }

    /// What Refresh sends.
    fn refresh_op(self) -> u32 {
        match self {
            Which::Connections => 142,
            Which::Processes => 802,
        }
    }

    /// What it sends when the window closes. The connection monitor
    /// unsubscribes; the process monitor has nothing to unsubscribe from, and
    /// an 801 is sent anyway because the vendor's client does.
    fn close_op(self) -> u32 {
        match self {
            Which::Connections => 141,
            Which::Processes => 801,
        }
    }
}

fn list_of(w: Which) -> WidgetId {
    w.win() + 0x01
}
fn status_of(w: Which) -> WidgetId {
    w.win() + 0x02
}
fn refresh_of(w: Which) -> WidgetId {
    w.win() + 0x03
}
fn close_of(w: Which) -> WidgetId {
    w.win() + 0x04
}

const W: i32 = 640;
const H: i32 = 380;

pub fn owns(id: WidgetId) -> bool {
    let base = id & !0xFFFF;
    base == ids::CONN_MONITOR_WIN || base == ids::PROC_MONITOR_WIN
}

/// Which window an id belongs to.
pub fn which_of(id: WidgetId) -> Option<Which> {
    match id & !0xFFFF {
        b if b == ids::CONN_MONITOR_WIN => Some(Which::Connections),
        b if b == ids::PROC_MONITOR_WIN => Some(Which::Processes),
        _ => None,
    }
}

thread_local! {
    /// Which connection each monitor is pointed at.
    static WATCHING: RefCell<[Option<ServerId>; 2]> = const { RefCell::new([None, None]) };
}

fn slot(w: Which) -> usize {
    match w {
        Which::Connections => 0,
        Which::Processes => 1,
    }
}

/// Which server a monitor is showing, if it is open.
pub fn watching(w: Which) -> Option<ServerId> {
    WATCHING.with(|s| s.borrow()[slot(w)])
}

pub fn forget() {
    WATCHING.with(|s| *s.borrow_mut() = [None, None]);
}

pub fn is_open(ui: &Ui, w: Which) -> bool {
    ui.windows().window(w.win()).is_some()
}

pub fn open(ui: &mut Ui, w: Which, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(w.win(), ev);
    let th = ui.theme().clone();
    WATCHING.with(|s| s.borrow_mut()[slot(w)] = Some(server));

    let mut win = Window::new(w.win(), Rect::new(220, 110, W, H), w.title());
    win.min_w = 420;
    win.min_h = 240;
    {
        let c: &mut Panel = win.content_mut();
        let columns = match w {
            Which::Connections => vec![
                Column::new("ID", 44),
                Column::new("Nickname", 130),
                Column::new("Login", 90),
                Column::new("Class", 110),
                Column::new("Address", 130),
                Column::new("Connected", 110),
            ],
            Which::Processes => vec![Column::new("Command", W - 16 - 150), Column::new("Owner", 140)],
        };
        let mut lv = ListView::new(list_of(w), Rect::new(8, 10, W - 16, H - 10 - 70), columns, &th);
        lv.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(lv));
        c.base_mut().add(Box::new(
            Label::new(status_of(w), Point::new(10, H - 56), "asking…")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        c.base_mut().add(Box::new(
            Button::new(refresh_of(w), Point::new(10, H - 36), 90, "Refresh", &th)
                .default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            close_of(w),
            Point::new(W - 100, H - 36),
            90,
            "Close",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(refresh_of(w)));
    id
}

pub fn set_status(ui: &mut Ui, w: Which, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(win) = ui.windows_mut().window_mut(w.win()) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(win.content_mut(), status_of(w)) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

fn put_rows(ui: &mut Ui, w: Which, rows: Vec<Vec<Cell>>) {
    let n = rows.len();
    let Some(win) = ui.windows_mut().window_mut(w.win()) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(win.content_mut(), list_of(w)) {
        lv.set_rows(rows, vec![RowStyle::default(); n]);
    }
    ui.windows_mut().mark_dirty();
}

/// A 143 landed.
pub fn set_connections(ui: &mut Ui, rows: &[Connection]) {
    let cells: Vec<Vec<Cell>> = rows
        .iter()
        .map(|r| {
            vec![
                // The connection id, which §7.9 is explicit is **not** the user
                // id — so the column is called ID and not User.
                Cell::Text(r.id.to_string()),
                Cell::Text(gtext::clip(&r.nickname, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&r.login, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&r.class_name, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&r.address, gtext::CLIP_CELL)),
                Cell::Text(fmt_time(kdx_net::messages::kdx_to_unix_ms(r.connected))),
            ]
        })
        .collect();
    let n = cells.len();
    put_rows(ui, Which::Connections, cells);
    set_status(
        ui,
        Which::Connections,
        &format!("{n} connection{}", if n == 1 { "" } else { "s" }),
    );
}

/// An 803 landed.
pub fn set_processes(ui: &mut Ui, host: &HostMemory, rows: &[Process]) {
    let cells: Vec<Vec<Cell>> = rows
        .iter()
        .map(|p| {
            vec![
                Cell::Text(gtext::clip(&p.command, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&p.owner, gtext::CLIP_CELL)),
            ]
        })
        .collect();
    let n = cells.len();
    put_rows(ui, Which::Processes, cells);
    // The preamble's two memory figures, which are the only thing in this
    // window that is about the HOST rather than about a process.
    set_status(
        ui,
        Which::Processes,
        &format!(
            "{n} process{} — {} of {} in use",
            if n == 1 { "" } else { "es" },
            human(host.in_use),
            human(host.total)
        ),
    );
}

fn human(n: u64) -> String {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// One request, on the connection this monitor is watching.
    Ask { server: ServerId, msgtype: u32 },
    /// Shut it, and unsubscribe.
    Close { which: Which, server: Option<ServerId> },
}

pub fn on_event(_ui: &mut Ui, e: &Event) -> Action {
    let Some(w) = which_of(e.id) else {
        return Action::None;
    };
    match &e.kind {
        EventKind::Clicked if e.id == refresh_of(w) => match watching(w) {
            Some(server) => Action::Ask {
                server,
                msgtype: w.refresh_op(),
            },
            None => Action::None,
        },
        EventKind::Clicked if e.id == close_of(w) => Action::Close {
            which: w,
            server: watching(w),
        },
        _ => Action::None,
    }
}

/// The opcodes opening a monitor sends, in order.
pub fn open_requests(w: Which) -> &'static [u32] {
    w.open_ops()
}

/// What closing one sends.
pub fn close_request(w: Which) -> u32 {
    w.close_op()
}
