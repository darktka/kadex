//! The one tabbed Chat window: a strip of tabs across the top, one visible
//! chat below it.
//!
//! The vendor's client keeps every conversation in a single window with a tab
//! per room, each tab carrying its own "new message" lamp — the same lamp a
//! private message already gets here. Six connections were six separate chat
//! windows to watch; this is the one window that replaces them.
//!
//! # What a tab is, and where its widgets live
//!
//! A tab is a whole chat: a transcript, who is in it, a box to type in, and the
//! four commands the vendor puts on a chat window. Each tab's widgets are built
//! into a [`Panel`] of their own — the *tab panel* — and every tab panel is a
//! child of [`ids::CHAT_WIN`]'s content, so switching tabs is nothing more than
//! flipping which panel is [`kdx_ui::widgets::Base::visible`]. `draw_tree`,
//! hit-testing and focus all skip a hidden subtree, so a background tab neither
//! paints, takes a click, nor holds the keyboard.
//!
//! The tab panels keep the per-server widget ids they already had — a named
//! room's are [`ids::room_win`]`(s, slot)` and its children, a public chat's are
//! the [`ids::server_win`] block — because those ids route by
//! [`ids::server_of`]/[`ids::block_of`], never by which window they sit in. So
//! moving a chat's widgets in here renumbers nothing and the existing event
//! dispatch reaches them unchanged.
//!
//! # This module owns the frame; the panels' own modules fill them
//!
//! `chattabs` builds the window, lays out the strip, switches tabs and draws
//! the unread lamp. It does **not** know how to draw a transcript or a member
//! list: [`crate::chatwin`] builds and refreshes a named room's panel, and the
//! shell tells this module which tabs exist and which is in front. The tab
//! ORDER is the shell's (derived from its servers and their rooms), so nothing
//! here can go stale against it.

use kdx_ui::app::Ui;
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::text::{self, CLIP_CELL};

/// The window's declared size, and the smallest it may be dragged. Sized for
/// the roomier of its tabs — a server's public chat, whose user list is wider
/// than a room's membership — so `content` is 658 wide and the public tab's
/// layout lands on `serverwin`'s own design widths.
const WIN_W: i32 = 658;
const WIN_H: i32 = 458;
const MIN_W: i32 = 360;
const MIN_H: i32 = 240;
const ORIGIN_X: i32 = 300;
const ORIGIN_Y: i32 = 96;

/// The tab strip along the top: its height, and one tab button's size.
pub const STRIP_H: i32 = 26;
const TAB_H: i32 = 20;
const TAB_W: i32 = 116;
const TAB_GAP: i32 = 2;
const STRIP_PAD: i32 = 4;

/// One tab, as the shell describes it to this module.
///
/// `panel_id` is the id of the tab's own [`Panel`] and the thing every UI
/// operation here keys on; `label` is what the tab button reads (a room name, a
/// server name); `unread` lights the lamp.
#[derive(Clone, Debug)]
pub struct Tab {
    pub panel_id: WidgetId,
    pub label: String,
    pub unread: bool,
}

/// Build [`ids::CHAT_WIN`] if it is not already there, and return its id either
/// way. The window opens empty but for its strip panel; tabs are added into it.
pub fn ensure_window(ui: &mut Ui) -> WidgetId {
    if ui.windows().window(ids::CHAT_WIN).is_some() {
        return ids::CHAT_WIN;
    }
    let mut win = Window::new(
        ids::CHAT_WIN,
        Rect::new(ORIGIN_X, ORIGIN_Y, WIN_W, WIN_H),
        "Chat",
    );
    win.min_w = MIN_W;
    win.min_h = MIN_H;
    // The chat window's own commands (Clear Text, Leave Chat, …) belong to this
    // one window now; they act on whichever tab is in front — `Leave Chat` is
    // live here and refused for a public tab in the handler, so the menu offers
    // it either way. `crate::serverwin` and `crate::chatwin` used to carry it.
    win.extra_menu = crate::menu::chat_window_menu(false);
    {
        let strip = Panel::new(ids::CHAT_TABS, Rect::new(0, 0, WIN_W, STRIP_H));
        win.content_mut().base_mut().add(Box::new(strip));
    }
    ui.windows_mut().add_window(win)
}

/// Whether the Chat window is on screen.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(ids::CHAT_WIN).is_some()
}

/// The rect a tab panel fills: the whole content, below the strip. Read from
/// the live content size so it is right after a resize.
pub fn tab_area(ui: &Ui) -> Rect {
    let (w, h) = ui
        .windows()
        .window(ids::CHAT_WIN)
        .map(|win| {
            let r = win.content.base().rect;
            (r.w, r.h)
        })
        .unwrap_or((WIN_W, WIN_H));
    Rect::new(0, STRIP_H, w.max(1), (h - STRIP_H).max(1))
}

/// Add an already-built tab panel to the window, hidden. The caller (via
/// [`crate::chatwin`]) has set the panel's id and filled it; this only parents
/// it and starts it invisible so [`select`] can bring it forward.
pub fn attach_panel(ui: &mut Ui, mut panel: Panel) {
    panel.base_mut().visible = false;
    if let Some(win) = ui.windows_mut().window_mut(ids::CHAT_WIN) {
        win.content_mut().base_mut().add(Box::new(panel));
    }
}

/// Drop a tab panel from the window. Returns `true` when nothing but the strip
/// is left, so the caller — which owns the registry and geometry bookkeeping a
/// close touches — can close the window itself.
pub fn remove_panel(ui: &mut Ui, panel_id: WidgetId) -> bool {
    let Some(win) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
        return false;
    };
    let kids = &mut win.content_mut().base_mut().children;
    kids.retain(|c| c.base().id != panel_id);
    // Only the strip left → no tabs remain.
    kids.iter().all(|c| c.base().id == ids::CHAT_TABS)
}

/// Make tab `idx` the front one: show its panel, hide the rest, give its entry
/// the keyboard, and repaint the strip with the new selection.
pub fn select(ui: &mut Ui, tabs: &[Tab], idx: usize) {
    let Some(front) = tabs.get(idx).map(|t| t.panel_id) else {
        return;
    };
    {
        let Some(win) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
            return;
        };
        for c in win.content_mut().base_mut().children.iter_mut() {
            let id = c.base().id;
            if id == ids::CHAT_TABS {
                continue;
            }
            c.base_mut().visible = id == front;
        }
    }
    rebuild_strip(ui, tabs, idx);
    ui.windows_mut().mark_dirty();
}

/// Rebuild the tab strip: one button per tab, the front one pressed-in, an
/// unread tab wearing a leading dot.
pub fn rebuild_strip(ui: &mut Ui, tabs: &[Tab], selected: usize) {
    let th = ui.theme().clone();
    let Some(win) = ui.windows_mut().window_mut(ids::CHAT_WIN) else {
        return;
    };
    let Some(strip) = widget_mut::<Panel>(win.content_mut(), ids::CHAT_TABS) else {
        return;
    };
    strip.base_mut().children.clear();
    for (i, tab) in tabs.iter().enumerate() {
        // A constant-width leading slot so the label does not jump when the lamp
        // lights: a filled dot when unread, two spaces when not.
        let dot = if tab.unread { "\u{25CF} " } else { "  " };
        let label = format!("{dot}{}", text::clip(&tab.label, CLIP_CELL));
        let btn = Button::new(
            ids::chat_tab(i),
            Point::new(STRIP_PAD + i as i32 * (TAB_W + TAB_GAP), (STRIP_H - TAB_H) / 2),
            TAB_W,
            label,
            &th,
        )
        .selected(i == selected);
        strip.base_mut().add(Box::new(btn));
    }
}

/// Lay the window out: the strip across the top and the front tab's panel
/// filling the rest. The panel's own module ([`crate::chatwin`]) lays out its
/// children within the area it is handed.
pub fn relayout(ui: &mut Ui, tabs: &[Tab], selected: usize) {
    let area = tab_area(ui);
    let (win_w, _) = ui
        .windows()
        .window(ids::CHAT_WIN)
        .map(|w| {
            let r = w.content.base().rect;
            (r.w, r.h)
        })
        .unwrap_or((WIN_W, WIN_H));
    if let Some(win) = ui.windows_mut().window_mut(ids::CHAT_WIN) {
        if let Some(strip) = widget_mut::<Panel>(win.content_mut(), ids::CHAT_TABS) {
            strip.base_mut().rect = Rect::new(0, 0, win_w, STRIP_H);
        }
        // Every tab panel fills the area below the strip; only the visible one
        // is drawn, but a hidden one laid out too is ready the instant it shows.
        for c in win.content_mut().base_mut().children.iter_mut() {
            if c.base().id == ids::CHAT_TABS {
                continue;
            }
            c.base_mut().rect = area;
        }
    }
    // Every panel's own layout (member-list height, entry growth, the rows
    // below) is its module's to fix from the panel's new rect — a public-chat
    // tab is `serverwin`'s, a named room's is `chatwin`'s, told apart by the
    // block its panel id decodes to. All of them, not just the front one: a
    // background tab laid out at the live width wraps its incoming lines to the
    // width it will be read at, not the design width.
    let _ = selected;
    for tab in tabs {
        fit_one(ui, tab.panel_id);
    }
}

/// Lay out one tab's panel, dispatching by whether it is a server's public chat
/// or a named room.
fn fit_one(ui: &mut Ui, panel_id: WidgetId) {
    match ids::block_of(panel_id).map(|(_, b)| b) {
        Some(ids::Block::Server) => crate::serverwin::fit_panel(ui, panel_id),
        _ => crate::chatwin::fit_panel(ui, panel_id),
    }
}

/// A click on the strip → the tab it landed on, if any.
pub fn on_tab_event(e: &Event) -> Option<usize> {
    match (&e.kind, e.id) {
        (EventKind::Clicked, id) => ids::chat_tab_of(id),
        _ => None,
    }
}
