//! The server browser: a tracker's directory, on screen (§7.9a).
//!
//! Two lists side by side, which is the shape the directory itself has: a
//! tracker answers 700 with **groups** and 702 with the **servers in one
//! group**, so a window that showed one flat list would have to ask for every
//! group up front and could not show the Count column the vendor's client has.
//!
//! # What each column is, and which of them can be trusted
//!
//! Everything here arrived from somebody else's machine and is drawn as text,
//! clipped like every other peer string in this client. Two of the numbers are
//! worth knowing about:
//!
//! * **Users is a snapshot, minutes stale.** §7.9a: the count follows the
//!   server's UDP *registration*, which repeats about every seven minutes, and
//!   it took about that long to catch up after a third user joined. "A listing
//!   showing the wrong number of users is the protocol working as designed."
//!   The column says `~` for that reason.
//! * **Date is a reading of the evidence, not a fact §7.9a states.** The byte
//!   range is not in doubt; which time it is remains
//!   `TrackerServer::timestamp`'s argument, and it is "very likely the client's
//!   Date Online column". So the column is headed *Online since* and an absent
//!   or unreadable stamp is blank rather than 1900.
//!
//! # Connecting is the connect box, not a second road
//!
//! Double-clicking a server fills the connect window and presses Connect —
//! the same path the address book takes (`book.rs`), and for the same reason:
//! there is one place that knows how to turn an address and a login into a
//! session, and a browser that dialled by itself would be a second one to keep
//! in step. It also means the login and password boxes are in front of somebody
//! before they connect, which matters because a tracker lists servers that need
//! an account.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use kdx_net::tracker::{TrackerGroup, TrackerServer};

use crate::ids;
use crate::text as gtext;

const WIN: WidgetId = ids::TRACKER_WIN;
const T_GROUPS: WidgetId = WIN + 0x01;
const T_SERVERS: WidgetId = WIN + 0x02;
const T_STATUS: WidgetId = WIN + 0x03;
const T_REFRESH: WidgetId = WIN + 0x04;
const T_CONNECT: WidgetId = WIN + 0x05;
const T_CLOSE: WidgetId = WIN + 0x06;
const T_WHERE: WidgetId = WIN + 0x07;
const T_ADD: WidgetId = WIN + 0x08;

const W: i32 = 760;
const H: i32 = 420;
/// Where the groups stop and the servers start.
const SPLIT: i32 = 230;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

pub fn open(ui: &mut Ui, where_from: &str, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let mut win = Window::new(WIN, Rect::new(150, 100, W, H), "Kadex Servers");
    win.min_w = 520;
    win.min_h = 300;
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(T_WHERE, Point::new(10, 10), format!("tracker {where_from}"))
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));

        // The groups. Narrow on purpose: a stock tracker ships eight, and their
        // names are one word each.
        let mut groups = ListView::new(
            T_GROUPS,
            Rect::new(8, 28, SPLIT - 8, H - 28 - 74),
            vec![Column::new("Group", 150), Column::new("Count", 56)],
            &th,
        );
        groups.set_rows(Vec::new(), Vec::new());
        c.base_mut().add(Box::new(groups));

        let mut servers = ListView::new(
            T_SERVERS,
            Rect::new(SPLIT, 28, W - SPLIT - 8, H - 28 - 74),
            vec![
                Column::new("Server", 180),
                Column::new("Address", 130),
                // `~` because it is a snapshot minutes old — see this file's
                // head. A column that read "Users" flat would be a claim the
                // protocol does not make.
                Column::new("Users ~", 56),
                // 140 and not 110: `fmt_time` writes `YYYY-MM-DD HH:MM`, and
                // at 110 the picture showed `2026-08-17 2…`.
                Column::new("Online since", 140),
            ],
            &th,
        );
        servers.set_rows(Vec::new(), Vec::new());
        c.base_mut().add(Box::new(servers));

        c.base_mut().add(Box::new(
            Label::new(T_STATUS, Point::new(10, H - 62), "asking the tracker…")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        for (i, (id, t)) in [
            (T_CONNECT, "Connect"),
            (T_REFRESH, "Refresh"),
            (T_ADD, "Add to Book"),
        ]
        .into_iter()
        .enumerate()
        {
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(10 + i as i32 * 96, H - 40),
                90,
                t,
                &th,
            )));
        }
        c.base_mut().add(Box::new(
            Button::new(T_CLOSE, Point::new(W - 100, H - 40), 90, "Close", &th).default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(T_GROUPS));
    id
}

/// Put a group list on screen.
pub fn set_groups(ui: &mut Ui, groups: &[TrackerGroup]) {
    let rows: Vec<Vec<Cell>> = groups
        .iter()
        .map(|g| {
            vec![
                Cell::Text(gtext::clip(&g.name, gtext::CLIP_CELL)),
                Cell::Text(g.servers.to_string()),
            ]
        })
        .collect();
    let styles = vec![RowStyle::default(); rows.len()];
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), T_GROUPS) {
        lv.set_rows(rows, styles);
    }
    ui.windows_mut().mark_dirty();
}

/// Put one group's servers on screen.
pub fn set_servers(ui: &mut Ui, servers: &[TrackerServer]) {
    let rows: Vec<Vec<Cell>> = servers
        .iter()
        .map(|s| {
            vec![
                Cell::Text(gtext::clip(&s.name, gtext::CLIP_CELL)),
                // The address as it will be dialled, which is the one thing a
                // person can check against what they were told.
                Cell::Text(s.addr().to_string()),
                Cell::Text(s.users.to_string()),
                Cell::Text(online_since(s)),
            ]
        })
        .collect();
    let styles = vec![RowStyle::default(); rows.len()];
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), T_SERVERS) {
        lv.set_rows(rows, styles);
    }
    ui.windows_mut().mark_dirty();
}

/// The `Online since` cell.
///
/// Blank rather than a date when there is nothing to show: `timestamp` is 0 for
/// "none" and [`TrackerServer::timestamp_unix_ms`] returns `None` for a stamp
/// that will not convert, and 1900 on a screen is worse than an empty cell.
fn online_since(s: &TrackerServer) -> String {
    // `files::fmt_time` is the client's one date formatter and already answers
    // an empty string for a stamp it cannot use, which is exactly what an
    // absent one should read as here.
    crate::files::fmt_time(s.timestamp_unix_ms())
}

pub fn set_status(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    gtext::relabel(
        w.content_mut(),
        T_STATUS,
        &clipped,
        th.text_dim,
        th.font_small,
        W - 20,
    );
    ui.windows_mut().mark_dirty();
}

/// What a click here means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Ask for this group's servers (702).
    Group(usize),
    /// Fill the connect box with this server and press Connect.
    Connect(usize),
    /// Save this server into the address book (the selected row).
    AddBook(usize),
    /// Ask for the group list again (700).
    Refresh,
    Close,
}

pub fn on_event(ui: &Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, T_CLOSE) => Action::Close,
        (EventKind::Clicked, T_REFRESH) => Action::Refresh,
        (EventKind::Clicked, T_CONNECT) => {
            selected(ui, T_SERVERS).map(Action::Connect).unwrap_or(Action::None)
        }
        (EventKind::Clicked, T_ADD) => {
            selected(ui, T_SERVERS).map(Action::AddBook).unwrap_or(Action::None)
        }
        // **A single click on a group asks for its servers.** A directory is
        // read by moving down the groups, and making somebody double-click each
        // one would put a gesture between them and the only thing the left list
        // is for.
        (EventKind::Selected(row), T_GROUPS) => Action::Group(*row),
        (EventKind::Activated(row), T_GROUPS) => Action::Group(*row),
        (EventKind::Activated(row), T_SERVERS) => Action::Connect(*row),
        _ => Action::None,
    }
}

fn selected(ui: &Ui, list: WidgetId) -> Option<usize> {
    let w = ui.windows().window(WIN)?;
    find(&w.content, list)?
        .as_any()
        .downcast_ref::<ListView>()?
        .selected()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn server(ts: u64) -> TrackerServer {
        // Every field named, because `TrackerServer` has no `Default`: the two
        // unexplained bytes it carries are evidence, and a default for them
        // would be this file inventing one.
        TrackerServer {
            name: "A Board".into(),
            description: String::new(),
            address: Ipv4Addr::new(10, 0, 0, 1),
            port: 10700,
            users: 3,
            timestamp: ts,
            field18: 0,
            field1b: 0,
        }
    }

    /// A stamp that means nothing is drawn as nothing.
    #[test]
    fn an_absent_timestamp_is_blank_and_not_1900() {
        assert_eq!(online_since(&server(0)), "");
        // The capture's own stamp: 2026-08-17 under the 1900 epoch.
        let real = online_since(&server(3_995_993_697_030));
        assert!(real.starts_with("2026-08-17"), "{real}");
    }
}
