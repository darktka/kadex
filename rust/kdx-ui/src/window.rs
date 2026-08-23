//! Window chrome, and the desktop that manages windows.
//!
//! A port of `impl/kdxui/window.py`.
//!
//! KDX draws its own title bars rather than asking the platform for one, which
//! is why its windows look the same everywhere — and why the whole look is ours
//! to reproduce. The title bar, close box, striped window-menu button, resize
//! grip and drag behaviour below are all drawn by us into a pixel buffer; the
//! platform contributes exactly one window, and everything the user thinks of
//! as "a window" lives inside it.
//!
//! # What changed on the way across, and why
//!
//! * **No callbacks.** `window.py` wired `Window.on_close`, `Window.on_resize`,
//!   `Desktop.on_add` and `Desktop.on_activate` as Python closures that captured
//!   the desktop and then mutated it. In Rust that is a borrow of the thing that
//!   owns the widget, from inside the widget. Instead every one of them is an
//!   [`EventKind`] appended to the caller's `&mut Vec<Event>`; the application
//!   reads the stream and decides. `on_resize` in particular is gone: a window
//!   that is resized always [`Window::reflow`]s and emits
//!   [`EventKind::WindowResized`], and an application that wants a hand-written
//!   layout reacts to that event.
//! * **No parent pointers.** `Widget.parent` does not exist here, so the two
//!   places that walked outwards — the second-click bubble and the wheel bubble
//!   — walk back out of a recursion instead ([`widgets::route_wheel`], and
//!   [`Desktop::on_context`] below).
//! * **`Desktop` is not a `Widget`.** It has no parent, is never drawn as one,
//!   and its `draw` takes no origin. It is the root, and the root is a
//!   different kind of thing.
//! * **`Desktop.blinkers` is gone**, and that is a bug fix — see
//!   [`Desktop::needs_redraw`].
//!
//! Two defects in the Python are fixed here rather than ported; both are called
//! out where they live: `Window::maximize_hit` gating on `minimizable`
//! (§[`Window::maximize_x`]) and the unreachable tail of
//! `Window.toggle_maximize` ([`Window::toggle_maximize`]).

use std::any::Any;

use crate::surface::{Anchor, Point, Rect, Surface};
use crate::theme::{Color, Theme};
use crate::widgets::{
    any_stale, draw_tree, find, fit_text, largest_of_role, locate_mut, route_wheel, Base, Button,
    Ctx, Event, EventKind, Key, Menu, MenuIcon, MenuItem, Mods, MouseButton, Panel, Role, Widget,
    WidgetId, DOUBLE_CLICK_S,
};

// =============================================================================
// Reserved identities
// =============================================================================

/// Ids at or above this belong to the toolkit; everything below is the
/// application's.
///
/// The Python needed nothing like this because a widget was identified by being
/// itself — the Dock's buttons captured the window they restored in a closure,
/// and the popup was `self.popup`. With ids replacing references, the two
/// widgets the *toolkit* builds on the application's behalf (the popup menu and
/// the Dock, with a button per docked window) need ids the application cannot
/// have handed out. A reserved top range is the smallest way to say that, and
/// it is stated here rather than assumed: an application that numbers its
/// widgets from 0 upward, as `kdx_gui.py` does, never comes near it.
pub const RESERVED_ID_BASE: WidgetId = 0xFFF0_0000;

const POPUP_ID: WidgetId = RESERVED_ID_BASE;
const DOCK_WINDOW_ID: WidgetId = RESERVED_ID_BASE + 1;
/// The Dock's n-th button. `DOCK_BUTTON_BASE + n` restores `docked[n]`.
const DOCK_BUTTON_BASE: WidgetId = RESERVED_ID_BASE + 0x100;

/// What a picked [`MenuItem`] means.
///
/// Everything **below** [`menu_action::APP_BASE`] is the toolkit's own and the
/// [`Desktop`] acts on it itself, taking the event back out of the stream so the
/// application never sees it. Everything at or above it is the application's and
/// arrives as [`EventKind::MenuPicked`].
pub mod menu_action {
    /// "Maximize" on the window menu.
    pub const MAXIMIZE: u32 = 0x01;
    /// "Restore Size" — the same command on an already-maximized window.
    pub const RESTORE: u32 = 0x02;
    /// "Minimize To Dock".
    pub const MINIMIZE: u32 = 0x03;
    /// "Close Window".
    pub const CLOSE: u32 = 0x04;

    /// The F1 window switcher: `RAISE_BASE + n` raises the n-th entry it
    /// listed. Not an absolute window id, because a `WidgetId` is 32 bits and
    /// this has to fit below [`APP_BASE`]; the [`super::Desktop`] keeps the
    /// list the indices refer to.
    pub const RAISE_BASE: u32 = 0x0100;
    /// One past the last usable switcher slot, so the switcher can never write
    /// an action that lands in the application's range.
    pub const RAISE_END: u32 = APP_BASE;

    /// The first action the application may use.
    pub const APP_BASE: u32 = 0x1000;
}

// =============================================================================
// Window
// =============================================================================

/// One of the client's own windows: a frame, a title bar with four controls, a
/// content panel and a resize grip.
///
/// A `Window`'s `rect` **is** its position on the desktop. The desktop draws
/// every window at origin `(0, 0)` and has no scroll of its own, so unlike every
/// other widget a window's parent-relative coordinates and its absolute ones are
/// the same numbers. That is what lets the hit tests below take a bare point,
/// which is what the port contract asks for and what `window.py` got from
/// `abs_origin()`.
pub struct Window {
    base: Base,
    pub title: String,
    pub closable: bool,
    pub minimizable: bool,
    /// Separate from `minimizable` because the original's main window shows a
    /// minimize bar and no maximize box — it is a fixed-size button bar, and
    /// there is nothing for it to maximize into.
    pub maximizable: bool,
    pub resizable: bool,
    pub active: bool,
    /// Frames left to flash the title bar. A window raises this when it has
    /// something new; the [`Desktop`] counts it down while drawing, and hover or
    /// a click clears it.
    pub flash: u32,
    pub maximized: bool,
    pub min_w: i32,
    pub min_h: i32,
    /// Extra commands for the window menu, prepended and followed by a
    /// separator. The chat window uses it for Clear Text and the like, which is
    /// what the original client puts there.
    ///
    /// In the Python this was a *callable* returning items, so it could be
    /// rebuilt per open. Here it is a plain list the application keeps current,
    /// because a closure on a window is a closure that captures the desktop.
    pub extra_menu: Vec<MenuItem>,
    /// Content lives inside the chrome; children of the window go here.
    ///
    /// A named field, not `children[0]` as the Python had it. Everything
    /// downstream in `kdx_gui.py` indexed or downcast to get at it, and a typed
    /// field is what the application slice actually wants. `Base::children` on a
    /// `Window` therefore stays empty, and [`Window::paint`] and
    /// [`Window::hit`] route into `content` explicitly.
    pub content: Panel,

    /// Size and place before Maximize.
    geom_before_max: Option<Rect>,
    /// Baseline geometry, captured on the first resize.
    layout0: Option<Layout0>,
}

/// The frame size a window was designed at, and where its content sat then.
///
/// [`Window::reflow`] measures from this rather than from the last drag, which
/// is what stops a window that has been resized twice drifting: `window.py`'s
/// `_layout0`, and its comment — *"remember where everything started, so reflow
/// measures from the original design rather than from the last drag"*.
#[derive(Clone, Debug)]
struct Layout0 {
    w: i32,
    h: i32,
    rows: Vec<(WidgetId, Rect)>,
}

impl Window {
    /// Title-bar button size.
    pub const BTN: i32 = 13;
    /// The striped window-menu button is wider.
    pub const MENU_W: i32 = 34;
    /// Close box, from the left edge.
    pub const CLOSE_X: i32 = 4;
    /// Window menu, from the left edge.
    pub const MENU_X: i32 = 20;
    /// Maximize, from the RIGHT edge (so it is negative).
    pub const MAX_X: i32 = -34;
    /// Minimize, from the right edge.
    pub const MIN_X: i32 = -18;
    /// The resize grip is this square.
    pub const GRIP: i32 = 12;

    pub fn new(id: WidgetId, rect: Rect, title: impl Into<String>, th: &Theme) -> Window {
        // The content panel carries the WINDOW's id, deliberately. A hit that
        // lands on bare content and on no child means "the window swallowed
        // it", which is exactly what the Python reported by returning the
        // Window itself, and it saves inventing a second identity per window
        // that the application never asked for and could collide with.
        let content = Panel::new(
            id,
            Rect::new(1, th.title_h + 1, rect.w - 2, rect.h - th.title_h - 2),
        );
        Window {
            base: Base::new(id, rect),
            title: title.into(),
            closable: true,
            minimizable: true,
            maximizable: true,
            resizable: true,
            active: false,
            flash: 0,
            maximized: false,
            min_w: 180,
            min_h: 90,
            extra_menu: Vec::new(),
            content,
            geom_before_max: None,
            layout0: None,
        }
    }

    pub fn closable(mut self, on: bool) -> Window {
        self.closable = on;
        self
    }

    pub fn minimizable(mut self, on: bool) -> Window {
        self.minimizable = on;
        self
    }

    pub fn maximizable(mut self, on: bool) -> Window {
        self.maximizable = on;
        self
    }

    pub fn resizable(mut self, on: bool) -> Window {
        self.resizable = on;
        self
    }

    pub fn content_mut(&mut self) -> &mut Panel {
        &mut self.content
    }

    /// Where the window sits on the desktop.
    pub fn rect(&self) -> Rect {
        self.base.rect
    }

    pub fn id(&self) -> WidgetId {
        self.base.id
    }

    // --- the title bar's four controls ------------------------------------
    //
    // Placement and hit testing read the SAME two functions, which is the fix
    // for the Python's `maximize_hit` bug (see `maximize_x`).

    /// Where the maximize button's left edge sits, measured from the window's
    /// left edge.
    ///
    /// **A fixed defect.** `window.py::Window.maximize_hit` reads
    /// `return self.minimizable and self._in_bar(...)`, so a window that is
    /// maximizable but *not* minimizable could never be maximized: the button
    /// was drawn at `MAX_X` and the hit test refused it. Reading the code, the
    /// `and` is really a statement about *placement* — `MAX_X = -34` only makes
    /// sense when minimize occupies `-18`. The honest fix is to make the layout
    /// say so: with no minimize button, maximize moves into the slot at
    /// `MIN_X`, and because [`Window::paint`] and [`Window::maximize_hit`] both
    /// call this one function they cannot disagree again.
    fn maximize_x(&self) -> i32 {
        self.base.rect.w
            + if self.minimizable {
                Self::MAX_X
            } else {
                Self::MIN_X
            }
    }

    /// Where the minimize button's left edge sits, from the window's left edge.
    fn minimize_x(&self) -> i32 {
        self.base.rect.w + Self::MIN_X
    }

    /// The y of the button row inside the title bar.
    fn button_y(th: &Theme) -> i32 {
        (th.title_h - Self::BTN) / 2 + 1
    }

    fn in_bar(&self, p: Point, x0: i32, w: i32, th: &Theme) -> bool {
        let by = Self::button_y(th);
        let r = self.base.rect;
        Rect::new(r.x + x0, r.y + by, w, Self::BTN).contains(p)
    }

    pub fn title_hit(&self, p: Point, th: &Theme) -> bool {
        let r = self.base.rect;
        Rect::new(r.x, r.y, r.w, th.title_h + 1).contains(p)
    }

    pub fn close_hit(&self, p: Point, th: &Theme) -> bool {
        self.closable && self.in_bar(p, Self::CLOSE_X, Self::BTN, th)
    }

    pub fn menu_hit(&self, p: Point, th: &Theme) -> bool {
        self.in_bar(p, Self::MENU_X, Self::MENU_W, th)
    }

    pub fn maximize_hit(&self, p: Point, th: &Theme) -> bool {
        self.maximizable && self.in_bar(p, self.maximize_x(), Self::BTN, th)
    }

    pub fn minimize_hit(&self, p: Point, th: &Theme) -> bool {
        self.minimizable && self.in_bar(p, self.minimize_x(), Self::BTN, th)
    }

    pub fn grip_hit(&self, p: Point) -> bool {
        let r = self.base.rect;
        self.resizable
            && Rect::new(
                r.right() - Self::GRIP,
                r.bottom() - Self::GRIP,
                Self::GRIP,
                Self::GRIP,
            )
            .contains(p)
    }

    // --- geometry ----------------------------------------------------------

    /// Set the frame size and move the contents to suit.
    ///
    /// The Python offered an `on_resize` hook and fell back to [`Self::reflow`]
    /// only when there was none. There are no callbacks here, so reflow is what
    /// always happens; an application that wants something else reacts to
    /// [`EventKind::WindowResized`] and lays the window out itself.
    pub fn resize(&mut self, w: i32, h: i32, th: &Theme) {
        if self.layout0.is_none() {
            self.capture_layout();
        }
        self.base.rect.w = w.max(self.min_w);
        self.base.rect.h = h.max(self.min_h);
        let cr = &mut self.content.base_mut().rect;
        cr.w = self.base.rect.w - 2;
        cr.h = self.base.rect.h - th.title_h - 2;
        self.reflow();
    }

    /// Remember where everything started, so [`Self::reflow`] measures from the
    /// original design rather than from the last drag.
    fn capture_layout(&mut self) {
        let rows = self
            .content
            .base()
            .children
            .iter()
            .map(|c| (c.base().id, c.base().rect))
            .collect();
        self.layout0 = Some(Layout0 {
            w: self.base.rect.w,
            h: self.base.rect.h,
            rows,
        });
    }

    /// Grow the main area with the frame and keep the rest anchored.
    ///
    /// Ported whole from `window.py::Window.reflow`, heuristic and reasoning
    /// intact: *no window declares how it should stretch, so the rule is read
    /// off the layout itself: the biggest list or text area is the main area
    /// and takes the new room; anything below it moves down, anything to its
    /// right moves right, and anything as wide as it is grows with it. That is
    /// what every one of these windows means, and it costs no per-window
    /// bookkeeping.*
    ///
    /// The Python's `isinstance((ListView, TextArea))` becomes
    /// `matches!(role(), Role::List | Role::TextBox)`, and its `_stretch_list`
    /// free function becomes [`Widget::on_stretch`] — so `window.rs` needs to
    /// know nothing about `list.rs`, which is also why the two files could be
    /// written at the same time.
    pub fn reflow(&mut self) {
        let Some(Layout0 { w: w0, h: h0, rows }) = self.layout0.clone() else {
            return;
        };
        let dw = self.base.rect.w - w0;
        let dh = self.base.rect.h - h0;

        // The main area: the biggest list or text box, measured on the ORIGINAL
        // layout, so repeated drags cannot make a different child win.
        let mut main: Option<(WidgetId, Rect)> = None;
        for &(id, r) in rows.iter() {
            let is_main = self
                .content
                .base()
                .children
                .iter()
                .find(|c| c.base().id == id)
                .map(|c| matches!(c.role(), Role::List | Role::TextBox))
                .unwrap_or(false);
            if is_main {
                let bigger = match main {
                    None => true,
                    Some((_, m)) => (r.w as i64) * (r.h as i64) > (m.w as i64) * (m.h as i64),
                };
                if bigger {
                    main = Some((id, r));
                }
            }
        }

        for &(id, r) in rows.iter() {
            let Some(c) = self
                .content
                .base_mut()
                .children
                .iter_mut()
                .find(|c| c.base().id == id)
            else {
                continue; // a child removed since the layout was captured
            };
            if let Some((mid, _)) = main {
                if mid == id {
                    c.base_mut().rect = Rect::new(r.x, r.y, r.w + dw, r.h + dh);
                    c.on_stretch(dw, dh);
                    continue;
                }
            }
            let (mut nx, mut ny, mut nw) = (r.x, r.y, r.w);
            if let Some((_, m)) = main {
                if r.y >= m.bottom() {
                    ny = r.y + dh; // below the main area
                }
                if r.x >= m.right() {
                    nx = r.x + dw; // to its right
                } else if (r.right() - m.right()).abs() <= 8 && r.y >= m.bottom() {
                    nw = r.w + dw; // as wide as it: grow with it
                } else if r.right() > m.right() && r.y >= m.bottom() {
                    nx = r.x + dw;
                }
            }
            let cr = c.base_mut().rect;
            c.base_mut().rect = Rect::new(nx, ny, nw, cr.h);
            if nw != r.w && matches!(c.role(), Role::List | Role::TextBox) {
                c.on_stretch(nw - r.w, 0);
            }
        }
    }

    /// How big the window would have to be to show all of its content.
    pub fn content_extent(&self, th: &Theme) -> (i32, i32) {
        let mut w = 0;
        let mut h = 0;
        for c in self.content.base().children.iter() {
            if c.base().visible {
                w = w.max(c.base().rect.right());
                h = h.max(c.base().rect.bottom());
            }
        }
        (w + 8, h + th.title_h + 10)
    }

    /// Grow to fit the content, or go back to where it was.
    ///
    /// The documentation describes exactly this: Maximize *"expands the window
    /// to display all of its contents"*, and second-clicking it *"returns the
    /// window to its previous size/location"*.
    ///
    /// `window.py:289-292` has four lines of unreachable code after both
    /// branches return; they are not ported.
    pub fn toggle_maximize(&mut self, bounds: (i32, i32), th: &Theme) {
        if self.maximized {
            if let Some(g) = self.geom_before_max {
                self.base.rect.x = g.x;
                self.base.rect.y = g.y;
                self.maximized = false;
                self.resize(g.w, g.h, th);
                return;
            }
        }
        self.geom_before_max = Some(self.base.rect);
        let (mut w, mut h) = self.content_extent(th);
        if w <= self.base.rect.w && h <= self.base.rect.h {
            // Nothing is clipped, so there is nothing to "expand to show". Take
            // the free room instead, which is what a maximize button is for and
            // what every window can now do.
            w = bounds.0 - self.base.rect.x - 8;
            h = bounds.1 - self.base.rect.y - 8;
        }
        w = w.min(bounds.0 - self.base.rect.x - 4);
        h = h.min(bounds.1 - self.base.rect.y - 4);
        let (cw, ch) = (self.base.rect.w, self.base.rect.h);
        self.resize(cw.max(w), ch.max(h), th);
        self.maximized = true;
    }

    /// The commands behind the striped button, and behind a second-click
    /// anywhere in the title bar — *"It can also be displayed by second-clicking
    /// anywhere in the title bar."*
    ///
    /// One divergence, and it is a small invention rather than a port: the
    /// Python offered "Maximize" unconditionally, even on a window that declares
    /// `maximizable = False` and therefore draws no maximize button. Since
    /// [`Window::maximize_x`] now makes the button and its hit test agree, a
    /// menu command that the window says it does not support would be the one
    /// remaining lie, so it is gated too.
    pub fn window_menu(&self) -> Vec<MenuItem> {
        let mut items: Vec<MenuItem> = Vec::new();
        if !self.extra_menu.is_empty() {
            items.extend(self.extra_menu.iter().cloned());
            items.push(MenuItem::separator());
        }
        if self.maximizable {
            items.push(
                if self.maximized {
                    MenuItem::new("Restore Size", menu_action::RESTORE)
                } else {
                    MenuItem::new("Maximize", menu_action::MAXIMIZE)
                }
                .icon(MenuIcon::Gear),
            );
        }
        if self.minimizable {
            items.push(
                MenuItem::new("Minimize To Dock", menu_action::MINIMIZE).icon(MenuIcon::Down),
            );
        }
        if self.closable {
            items.push(MenuItem::new("Close Window", menu_action::CLOSE).icon(MenuIcon::Delete));
        }
        items
    }

    // --- painting ----------------------------------------------------------

    /// The frame, the title bar and its four controls. Content and grip are
    /// drawn by [`Window::paint`], which calls this first.
    fn paint_chrome(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let (x, y) = (at.x, at.y);
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        s.fill(Rect::new(x, y, w, h), th.body);
        s.outline(Rect::new(x, y, w, h), th.border);

        let mut bar = if self.active { th.accent_hi } else { th.chrome };
        if self.flash > 0 && (self.flash / 8) % 2 == 0 {
            bar = th.flash;
        }
        s.fill(Rect::new(x + 1, y + 1, w - 2, th.title_h), bar);

        // The title lives between the controls, not across them. It used to be
        // drawn at full length whatever its size, so a window named after a
        // server ran under the window-menu button on one side and the minimize
        // box on the other.
        let left = Self::MENU_X + Self::MENU_W + 6;
        let right = if self.maximizable {
            self.maximize_x()
        } else if self.minimizable {
            self.minimize_x()
        } else {
            w
        };
        let room = (right - left - 6).max(20);
        let fitted = fit_text(s, &self.title, room, th.font);
        // Centre it in the room it HAS, not on the window: centring a truncated
        // title on the whole width still pushed its start under the window-menu
        // button on a narrow window. `div_euclid` and not `/` because these are
        // Python `//` and a window narrower than its own chrome makes `right`
        // negative — which `Desktop::set_size` can do on a very small display.
        s.text(
            Point::new(x + (left + right).div_euclid(2), y + 1 + th.title_h / 2),
            &fitted,
            th.title_text,
            th.font,
            Anchor::Center,
        );

        // The title bar carries four controls, in the places the original puts
        // them: close and the window menu at the left, maximize and minimize at
        // the right. Glyphs are drawn in the TEXT colour — the original's are
        // white on dark grey, and drawing them in the bevel shadow made them
        // almost invisible.
        let b = Self::BTN;
        let by = Self::button_y(th);

        if self.closable {
            let bx = x + Self::CLOSE_X;
            self.face(s, bx, y + by, b, th);
            // An X, drawn as points so neither stroke can leave the button.
            for d in 0..(b - 7) {
                for t in 0..2 {
                    s.fill(Rect::new(bx + 3 + d + t, y + by + 3 + d, 1, 1), th.text);
                    s.fill(Rect::new(bx + b - 4 - d - t, y + by + 3 + d, 1, 1), th.text);
                }
            }
        }

        // The window-menu button: broad and striped, as the original draws it.
        let mx = x + Self::MENU_X;
        self.face(s, mx, y + by, Self::MENU_W, th);
        // The diagonals are clipped BY HAND, and they stay that way. The raster
        // backend does clip for real, unlike `TkSurface`, whose `push_clip` only
        // culled whole shapes — which is why these used to smear across the
        // title bar and over the close box. They are kept because they are
        // cheap, exact, and a golden image of them is a better regression test
        // than trusting the clip.
        let (l, r) = (mx + 2, mx + Self::MENU_W - 3);
        let (top, bot) = (y + by + 2, y + by + b - 3);
        let mut i = -b;
        while i < Self::MENU_W {
            // 45 degrees, up and to the right. `y0` is always `bot`, so two of
            // the four bounds below are constants; they are written out anyway,
            // exactly as the Python has them, so the two can be compared.
            let (x0, y0) = (mx + i, bot);
            let t0 = 0.max(l - x0).max(y0 - bot);
            let t1 = b.min(r - x0).min(y0 - top);
            for t in t0..=t1 {
                s.fill(Rect::new(x0 + t, y0 - t, 1, 1), th.text);
            }
            i += 4;
        }

        // Bars as rectangles: exact, and they cannot slope.
        let cy = y + by + b / 2;
        if self.maximizable {
            let bx = x + self.maximize_x(); // maximize: a plus
            self.face(s, bx, y + by, b, th);
            s.fill(Rect::new(bx + 3, cy - 1, b - 6, 2), th.text);
            s.fill(Rect::new(bx + b / 2 - 1, y + by + 3, 2, b - 6), th.text);
        }
        if self.minimizable {
            let bx = x + self.minimize_x(); // minimize: a bar
            self.face(s, bx, y + by, b, th);
            s.fill(Rect::new(bx + 3, cy - 1, b - 6, 2), th.text);
        }
    }

    /// One title-bar button face: a raised bevel on the light body colour.
    fn face(&self, s: &mut dyn Surface, bx: i32, by: i32, w: i32, th: &Theme) {
        let r = Rect::new(bx, by, w, Self::BTN);
        s.fill(r, th.body_light);
        s.bevel(r, th.bevel_hi, th.bevel_lo, true);
    }

    /// The resize grip: a stack of diagonal dashes in the bottom-right corner.
    fn paint_grip(&self, s: &mut dyn Surface, at: Point, th: &Theme) {
        let gx = at.x + self.base.rect.w - Self::GRIP - 1;
        let gy = at.y + self.base.rect.h - Self::GRIP - 1;
        let mut i = 2;
        while i < Self::GRIP - 1 {
            for t in 0..=i {
                s.fill(
                    Rect::new(gx + Self::GRIP - 2 - t, gy + Self::GRIP - 2 - (i - t), 1, 1),
                    th.bevel_hi,
                );
            }
            i += 3;
        }
    }
}

/// `Widget::remap_colors` recurses through `Base::children`, and a `Window`'s
/// content panel is a named field rather than a child — so the window forwards
/// into it by hand. `theme::retheme`'s doc names this case.
fn remap_tree(node: &mut dyn Widget, f: &dyn Fn(Color) -> Color) {
    node.remap_colors(f);
    for c in node.base_mut().children.iter_mut() {
        remap_tree(c.as_mut(), f);
    }
}

impl Widget for Window {
    fn base(&self) -> &Base {
        &self.base
    }

    fn base_mut(&mut self) -> &mut Base {
        &mut self.base
    }

    fn as_any(&self) -> &dyn Any {
        self
    }

    fn as_any_mut(&mut self) -> &mut dyn Any {
        self
    }

    /// Chrome, then content, then the grip.
    ///
    /// `Base::children` is empty on a window, so this one method paints the
    /// whole thing and `draw_tree(window)` is correct without knowing that
    /// `content` exists. `window.py` split this between `paint` (chrome) and
    /// `draw` (chrome, then children, then grip) because `Widget.draw` was
    /// inherited; here `paint` IS the window.
    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        self.paint_chrome(s, at, cx);
        let th = cx.theme;
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        // Clip content to the frame so a too-wide field cannot spill outside.
        s.push_clip(Rect::new(
            at.x + 1,
            at.y + th.title_h + 1,
            w - 2,
            h - th.title_h - 2,
        ));
        draw_tree(&mut self.content, s, at, cx);
        s.pop_clip();
        if self.resizable {
            self.paint_grip(s, at, th);
        }
    }

    /// The chrome swallows hits that land on it, so drags work.
    fn hit(&self, p: Point, origin: Point, th: &Theme) -> Option<WidgetId> {
        if !self.base.visible {
            return None;
        }
        let r = self.base.rect.at(origin);
        if !r.contains(p) {
            return None;
        }
        if self.title_hit(p, th) {
            return Some(self.base.id);
        }
        self.content
            .hit(p, Point::new(r.x, r.y), th)
            .or(Some(self.base.id))
    }

    /// A window's content is not in `Base::children`, so the generic walk in
    /// [`any_stale`] would miss an indicator lamp inside it. Forward.
    fn stale(&self, now: f64) -> bool {
        any_stale(&self.content, now)
    }

    fn remap_colors(&mut self, f: &dyn Fn(Color) -> Color) {
        remap_tree(&mut self.content, f);
    }
}

// =============================================================================
// Desktop
// =============================================================================

/// The root: owns windows, z-order, focus, the Dock, the popup menu, and all
/// mouse and keyboard routing.
///
/// **Not a `Widget`.** It has no parent, is never drawn inside anything, and its
/// `draw` takes no origin — `window.py` made it one only because Python's
/// `Widget` gave it a free `children` list, and inheriting from a thing you are
/// the root of buys nothing here.
pub struct Desktop {
    w: i32,
    h: i32,
    /// Bottom to top: `windows.last()` is on top and is drawn last.
    windows: Vec<Window>,
    /// Minimized windows, hidden from `windows` and represented by the Dock.
    docked: Vec<Window>,
    /// `docked[n]`'s id, so the Dock's n-th button knows what to restore. The
    /// Python's buttons captured the window in a closure; an id in a parallel
    /// vector is what replaces that.
    dock_ids: Vec<WidgetId>,
    dock_open: bool,
    focus: Option<WidgetId>,
    popup: Option<Menu>,
    /// Where the popup was ASKED for. The clamp in [`Desktop::draw`] measures
    /// from this each frame, so re-measuring a menu against real font metrics
    /// cannot walk it across the screen one frame at a time.
    popup_at: Point,
    /// Whose window menu the popup is, if it is one. `None` for an application
    /// menu, whose actions are all at or above [`menu_action::APP_BASE`].
    popup_owner: Option<WidgetId>,
    /// What `RAISE_BASE + n` refers to, for the F1 switcher.
    popup_targets: Vec<WidgetId>,
    /// Desktop-level widgets, drawn under every window. `window.py`'s
    /// `Widget.children` on the `Desktop`.
    pub children: Vec<Box<dyn Widget>>,
    dirty: bool,
    /// Which widget got the last press, and which window it was in, so moves
    /// and the release reach the same one — the scrollbar thumb depends on it.
    mouse_target: Option<WidgetId>,
    mouse_win: Option<WidgetId>,
    /// `(window, grab offset)`.
    drag: Option<(WidgetId, i32, i32)>,
    resizing: Option<(WidgetId, i32, i32)>,
    last_title_click: (Option<WidgetId>, f64),
    /// The last theme the desktop was drawn or driven with.
    ///
    /// A small piece of state the Python did not need, because `THEME` was a
    /// global. [`Desktop::minimize`] has to BUILD widgets — the Dock window and
    /// a button per docked window — and the port contract gives it no `&Theme`
    /// to build them from. Rather than widen the signature (another agent's
    /// files are written against it), the desktop remembers the theme it last
    /// saw. It is refreshed by every method that takes a `Ctx`, so the only way
    /// to get a stale one is to minimize a window before the first frame.
    theme: Theme,
}

impl Desktop {
    pub fn new(w: i32, h: i32) -> Desktop {
        Desktop {
            w,
            h,
            windows: Vec::new(),
            docked: Vec::new(),
            dock_ids: Vec::new(),
            dock_open: false,
            focus: None,
            popup: None,
            popup_at: Point::default(),
            popup_owner: None,
            popup_targets: Vec::new(),
            children: Vec::new(),
            dirty: true,
            mouse_target: None,
            mouse_win: None,
            drag: None,
            resizing: None,
            last_title_click: (None, 0.0),
            theme: Theme::default(),
        }
    }

    fn note_theme(&mut self, cx: &Ctx) {
        if self.theme != *cx.theme {
            self.theme = cx.theme.clone();
        }
    }

    pub fn size(&self) -> (i32, i32) {
        (self.w, self.h)
    }

    /// The desktop got bigger or smaller in LOGICAL pixels.
    ///
    /// Which happens when the text size changes: the buffer is the same number
    /// of screen pixels, but at 150% there is less room measured in the units
    /// the windows are laid out in. Windows that would now be off the edge are
    /// brought back, because a title bar you cannot reach is a window you cannot
    /// move.
    pub fn set_size(&mut self, w: i32, h: i32, th: &Theme) {
        self.w = w;
        self.h = h;
        let (dw, dh) = (self.w, self.h);
        for win in self.windows.iter_mut() {
            let r = win.rect();
            let nw = r.w.min(dw.max(120));
            let nh = r.h.min(dh.max(80));
            if nw != r.w || nh != r.h {
                win.resize(nw, nh, th);
            }
            let r = win.base.rect;
            win.base.rect.x = r.x.min(dw - 60).max(0);
            win.base.rect.y = r.y.min(dh - 20).max(0);
        }
        self.dirty = true;
    }

    // --- the window list ---------------------------------------------------

    fn win_index(&self, id: WidgetId) -> Option<usize> {
        self.windows.iter().position(|w| w.base.id == id)
    }

    pub fn window(&self, id: WidgetId) -> Option<&Window> {
        self.windows.iter().find(|w| w.base.id == id)
    }

    pub fn window_mut(&mut self, id: WidgetId) -> Option<&mut Window> {
        self.windows.iter_mut().find(|w| w.base.id == id)
    }

    /// Bottom to top — paint order.
    pub fn windows(&self) -> impl Iterator<Item = &Window> {
        self.windows.iter()
    }

    /// Minimized windows, in the order their Dock buttons appear.
    pub fn docked(&self) -> impl Iterator<Item = &Window> {
        self.docked.iter()
    }

    /// Add a window and bring it to the front.
    ///
    /// No `Event` for this one, and it is the one place the Python's
    /// `on_activate` hook is deliberately not translated: the caller has just
    /// built the window and knows it is now in front, so telling it so would be
    /// a message from itself.
    pub fn add_window(&mut self, win: Window) -> WidgetId {
        let id = win.base.id;
        self.windows.push(win);
        self.bring_to_front(id);
        self.dirty = true;
        id
    }

    /// Move a window to the top of the pile and make it the active one, without
    /// announcing it.
    fn bring_to_front(&mut self, id: WidgetId) {
        if let Some(i) = self.win_index(id) {
            let w = self.windows.remove(i);
            self.windows.push(w);
        }
        for w in self.windows.iter_mut() {
            w.active = w.base.id == id;
            if w.base.id == id {
                w.flash = 0;
            }
        }
        self.dirty = true;
    }

    pub fn raise_window(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        if self.win_index(id).is_none() {
            return;
        }
        let already = self.windows.last().map(|w| w.base.id) == Some(id)
            && self.window(id).map(|w| w.active) == Some(true);
        self.bring_to_front(id);
        if !already {
            ev.push(Event::new(id, EventKind::WindowActivated));
        }
    }

    pub fn close_window(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        let Some(i) = self.win_index(id) else {
            return;
        };
        let win = self.windows.remove(i);
        // Drop a focus that pointed inside the window that just went away. The
        // Python held a widget REFERENCE and simply kept it alive; an id can be
        // handed out again, and a stale one silently giving the keyboard to an
        // unrelated widget is worse than a dangling reference.
        if let Some(f) = self.focus {
            if find(&win.content, f).is_some() {
                self.focus = None;
            }
        }
        if self.mouse_win == Some(id) {
            self.mouse_win = None;
            self.mouse_target = None;
        }
        ev.push(Event::new(id, EventKind::WindowClosed));
        self.hand_on_activation(win.active, ev);
        self.dirty = true;
    }

    /// The active window has just gone away — closed or docked. Give the flag to
    /// whatever is now on top.
    ///
    /// A small addition rather than a port: `window.py` left the flag nowhere,
    /// so after closing the front window NOTHING was drawn active while
    /// [`Desktop::active_window`]'s fallback still handed that window the
    /// keyboard. It is the same disagreement between the flag and the pile that
    /// `active_window` documents, seen from the other end.
    fn hand_on_activation(&mut self, was_active: bool, ev: &mut Vec<Event>) {
        if !was_active {
            return;
        }
        if let Some(next) = self.windows.last().map(|w| w.base.id) {
            self.bring_to_front(next);
            ev.push(Event::new(next, EventKind::WindowActivated));
        }
    }

    /// Which window is drawn active and takes the keyboard.
    ///
    /// **A divergence, and a defect found in the Python.**
    /// `window.py::Desktop._active_window` returns `self.windows[-1]` — the
    /// TOPMOST window — while `_hover_activate` sets the `active` flag on the
    /// window under the pointer *without reordering the pile*, and its own
    /// comment says the active window is the one that "takes the keyboard".
    /// The two disagree: hover over a lower window and Return still fired the
    /// topmost window's default button. Here the flag is the authority, and the
    /// pile is only the fallback when nothing is flagged.
    pub fn active_window(&self) -> Option<WidgetId> {
        self.windows
            .iter()
            .rev()
            .find(|w| w.active)
            .or_else(|| self.windows.last())
            .map(|w| w.base.id)
    }

    // --- focus -------------------------------------------------------------

    pub fn focus(&self) -> Option<WidgetId> {
        self.focus
    }

    pub fn set_focus(&mut self, id: Option<WidgetId>) {
        if self.focus == id {
            return;
        }
        if let Some(old) = self.focus {
            let win = self.window_of(old);
            if let Some((w, _)) = self.locate(win, old) {
                w.on_focus(false);
            }
        }
        self.focus = id;
        if let Some(new) = id {
            let win = self.window_of(new);
            if let Some((w, _)) = self.locate(win, new) {
                w.on_focus(true);
            }
        }
        self.dirty = true;
    }

    /// Which window a widget lives in, or `None` for a desktop-level widget.
    fn window_of(&self, id: WidgetId) -> Option<WidgetId> {
        self.windows
            .iter()
            .find(|w| w.base.id != id && find(&w.content, id).is_some())
            .map(|w| w.base.id)
    }

    /// A widget by id, with its PARENT's absolute origin — what every input
    /// method wants.
    fn locate(
        &mut self,
        win_id: Option<WidgetId>,
        target: WidgetId,
    ) -> Option<(&mut dyn Widget, Point)> {
        match win_id {
            Some(wid) => {
                let win = self.windows.iter_mut().find(|w| w.base.id == wid)?;
                let at = Point::new(win.base.rect.x, win.base.rect.y);
                locate_mut(&mut win.content, target, at)
            }
            None => {
                for c in self.children.iter_mut() {
                    if let Some(found) = locate_mut(c.as_mut(), target, Point::default()) {
                        return Some(found);
                    }
                }
                None
            }
        }
    }

    // --- painting and the redraw decision ----------------------------------

    pub fn dirty(&self) -> bool {
        self.dirty
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    /// True when the screen is out of date. Asked once a frame, **before**
    /// drawing.
    ///
    /// THE BUG THIS SHAPE EXISTS TO PREVENT, in `app.py`'s own words:
    /// [`Desktop::draw`] clears `dirty` when it finishes, and the app only draws
    /// when it is set, so *"a check made at the end of a draw could never fire
    /// the next one, because the next draw is exactly what it would be asking
    /// for. A flashing title bar used to stop on whichever half of its cycle it
    /// happened to be drawn in, and started again only when unrelated traffic
    /// dirtied the desktop."* Clock-driven animation is therefore asked here,
    /// and only here.
    ///
    /// **`Desktop.blinkers` is gone, and that is a bug fix.** It was a list the
    /// *application* appended to and nothing ever removed from: close a window
    /// whose indicator lamp was alerting and the lamp went on reporting
    /// `blinking == True` for ever, so the client redrew at 30 fps until the
    /// process exited. Walking the tree costs a few dozen `stale()` calls a
    /// frame on a tree of tens of nodes, and a closed window is simply not in
    /// the tree.
    pub fn needs_redraw(&self, now: f64) -> bool {
        self.dirty
            || self.windows.iter().any(|w| w.flash > 0)
            || self.windows.iter().any(|w| any_stale(&w.content, now))
            || self.children.iter().any(|c| any_stale(c.as_ref(), now))
    }

    pub fn draw(&mut self, s: &mut dyn Surface, cx: &Ctx) {
        self.note_theme(cx);
        // The countdown animations run here because they are counted in FRAMES,
        // not in seconds: a window flashes for so many drawn frames.
        for w in self.windows.iter_mut() {
            if w.flash > 0 {
                w.flash -= 1;
            }
        }
        s.clear(cx.theme.black);
        for c in self.children.iter_mut() {
            draw_tree(c.as_mut(), s, Point::default(), cx);
        }
        for w in self.windows.iter_mut() {
            draw_tree(w, s, Point::default(), cx);
        }
        if let Some(p) = self.popup.as_mut() {
            // The only place a `Surface` is available before paint, and it is
            // enough: `Menu::new` can only guess its width, `measure` fixes it
            // against real font metrics, and the clamp then keeps the corrected
            // box on screen. `Menu.__init__` in the Python estimated
            // `22 + max(80, len(label) * 7)` — seven pixels per character, which
            // is right for the mono font and wrong for the proportional bold one
            // it actually draws in, so a long label ran off the edge.
            p.measure(s, cx);
            let r = p.base().rect;
            p.base_mut().rect.x = self.popup_at.x.min(self.w - r.w).max(0);
            p.base_mut().rect.y = self.popup_at.y.min(self.h - r.h).max(0);
            draw_tree(p, s, Point::default(), cx);
        }
        // Nothing else clears this. See `needs_redraw`.
        self.dirty = false;
    }

    // --- popup menus -------------------------------------------------------

    /// Show `items` at `at`. The application's own menus come through here, and
    /// their actions must all be at or above [`menu_action::APP_BASE`].
    pub fn open_menu(&mut self, at: Point, items: Vec<MenuItem>) {
        self.popup_owner = None;
        self.popup_targets.clear();
        self.open_menu_inner(at, items);
    }

    fn open_menu_inner(&mut self, at: Point, items: Vec<MenuItem>) {
        if items.is_empty() {
            self.popup = None;
            return;
        }
        let mut m = Menu::new(POPUP_ID, at, items);
        // A provisional clamp on the provisional size; `draw` re-clamps once the
        // menu has measured itself.
        let r = m.base().rect;
        m.base_mut().rect.x = at.x.min(self.w - r.w).max(0);
        m.base_mut().rect.y = at.y.min(self.h - r.h).max(0);
        self.popup_at = at;
        self.popup = Some(m);
        self.dirty = true;
    }

    pub fn close_menu(&mut self) {
        if self.popup.is_some() {
            self.popup = None;
            self.popup_owner = None;
            self.popup_targets.clear();
            self.dirty = true;
        }
    }

    pub fn menu_open(&self) -> bool {
        self.popup.is_some()
    }

    /// F1: a popup listing every window; pick one to bring it to the front.
    pub fn window_switcher(&mut self) {
        let mut items = Vec::new();
        let mut targets = Vec::new();
        for w in self.windows.iter().rev() {
            // The switcher's actions have to fit between RAISE_BASE and
            // APP_BASE, so the list is capped rather than allowed to run into
            // the application's range. 3 840 slots against a client that opens
            // one window per server and one per conversation — but the cap is
            // written down instead of assumed, because "there are never that
            // many windows" is exactly the kind of thing that turns out to be a
            // condition nobody varied.
            if menu_action::RAISE_BASE + targets.len() as u32 >= menu_action::RAISE_END {
                break;
            }
            let label = if w.title.is_empty() {
                "(untitled)".to_string()
            } else {
                w.title.clone()
            };
            items.push(MenuItem::new(
                label,
                menu_action::RAISE_BASE + targets.len() as u32,
            ));
            targets.push(w.base.id);
        }
        if items.is_empty() {
            return;
        }
        self.open_menu_inner(Point::new(40, 40), items);
        self.popup_owner = None;
        self.popup_targets = targets;
    }

    /// Act on the toolkit's own menu actions and take them out of the stream, so
    /// the application only ever sees its own.
    fn take_menu_picks(&mut self, ev: &mut Vec<Event>, from: usize, cx: &Ctx) {
        let mut i = from;
        let mut picked = false;
        while i < ev.len() {
            let action = match ev[i].kind {
                EventKind::MenuPicked(a) => a,
                _ => {
                    i += 1;
                    continue;
                }
            };
            picked = true;
            if action >= menu_action::APP_BASE {
                i += 1;
                continue;
            }
            ev.remove(i);
            self.run_menu_action(action, ev, cx);
        }
        if picked {
            self.close_menu();
        }
    }

    fn run_menu_action(&mut self, action: u32, ev: &mut Vec<Event>, cx: &Ctx) {
        if (menu_action::RAISE_BASE..menu_action::RAISE_END).contains(&action) {
            let n = (action - menu_action::RAISE_BASE) as usize;
            if let Some(&id) = self.popup_targets.get(n) {
                self.raise_window(id, ev);
            }
            return;
        }
        let Some(owner) = self.popup_owner else {
            return;
        };
        let bounds = (self.w, self.h);
        match action {
            menu_action::MAXIMIZE | menu_action::RESTORE => {
                let th = cx.theme.clone();
                if let Some(w) = self.window_mut(owner) {
                    w.toggle_maximize(bounds, &th);
                }
                ev.push(Event::new(owner, EventKind::WindowResized));
                self.dirty = true;
            }
            menu_action::MINIMIZE => self.minimize(owner, ev),
            menu_action::CLOSE => self.close_window(owner, ev),
            _ => {}
        }
    }

    // --- the Dock ----------------------------------------------------------

    /// Hide `id` and put a button for it in the Dock — *"The window is hidden,
    /// and a button to represent it is added to a dock window."*
    pub fn minimize(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        if id == DOCK_WINDOW_ID {
            return; // the Dock cannot dock itself
        }
        let Some(i) = self.win_index(id) else {
            return;
        };
        if self.dock_ids.contains(&id) {
            return;
        }
        let win = self.windows.remove(i);
        if self.mouse_win == Some(id) {
            self.mouse_win = None;
            self.mouse_target = None;
        }
        let was_active = win.active;
        self.docked.push(win);
        ev.push(Event::new(id, EventKind::WindowMinimized));
        self.sync_dock();
        // After the Dock, so that a Dock raised onto the top of the pile is what
        // ends up active — which is what the Python's `_sync_dock` did too, by
        // raising it last.
        self.hand_on_activation(was_active, ev);
    }

    pub fn restore(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        let Some(i) = self.docked.iter().position(|w| w.base.id == id) else {
            return;
        };
        let win = self.docked.remove(i);
        self.add_window(win);
        ev.push(Event::new(id, EventKind::WindowRestored));
        self.sync_dock();
    }

    /// Rebuild the Dock from `docked`.
    fn sync_dock(&mut self) {
        self.dock_ids = self.docked.iter().map(|w| w.base.id).collect();
        if self.docked.is_empty() {
            if let Some(i) = self.win_index(DOCK_WINDOW_ID) {
                self.windows.remove(i);
            }
            self.dock_open = false;
            self.dirty = true;
            return;
        }
        let th = self.theme.clone();
        if !self.dock_open || self.win_index(DOCK_WINDOW_ID).is_none() {
            let dock = Window::new(
                DOCK_WINDOW_ID,
                Rect::new(20, self.h - 200, 210, 40),
                "KDX Dock",
                &th,
            )
            .closable(false)
            .minimizable(false)
            .maximizable(false)
            .resizable(false);
            self.add_window(dock);
            self.dock_open = true;
        }
        let n = self.docked.len() as i32;
        let titles: Vec<String> = self
            .docked
            .iter()
            .map(|w| {
                if w.title.is_empty() {
                    "(untitled)".to_string()
                } else {
                    w.title.clone()
                }
            })
            .collect();
        if let Some(dock) = self.window_mut(DOCK_WINDOW_ID) {
            dock.content.base_mut().children.clear();
            for (i, t) in titles.iter().enumerate() {
                let b = Button::new(
                    DOCK_BUTTON_BASE + i as WidgetId,
                    Point::new(4, 4 + i as i32 * 22),
                    196,
                    t.clone(),
                    &th,
                )
                .height(20);
                dock.content.base_mut().children.push(Box::new(b));
            }
            dock.base.rect.h = th.title_h + 8 + n * 22;
            dock.content.base_mut().rect.h = dock.base.rect.h - th.title_h - 2;
        }
        // Keep it on top of the pile.
        self.bring_to_front(DOCK_WINDOW_ID);
        self.dirty = true;
    }

    /// A Dock button was clicked: restore its window, and swallow the click so
    /// the application never sees a `Clicked` from a widget it did not build.
    fn take_dock_clicks(&mut self, ev: &mut Vec<Event>, from: usize) {
        let mut restore: Vec<WidgetId> = Vec::new();
        let mut i = from;
        while i < ev.len() {
            let hit = match ev[i].kind {
                EventKind::Clicked => ev[i].id.checked_sub(DOCK_BUTTON_BASE),
                _ => None,
            };
            match hit.and_then(|n| self.dock_ids.get(n as usize).copied()) {
                Some(id) => {
                    ev.remove(i);
                    restore.push(id);
                }
                None => i += 1,
            }
        }
        for id in restore {
            self.restore(id, ev);
        }
    }
}

// --- input routing ---------------------------------------------------------

impl Desktop {
    /// `(the window under `p`, the widget under `p`)`.
    ///
    /// Both, and separately, because the Python's own comment records the bug
    /// that comes of confusing them: *"`_topmost` returns (window, widget), not
    /// a window — reading it as one raised on every mouse move, which silently
    /// broke event handling."*
    fn topmost(&self, p: Point, th: &Theme) -> (Option<WidgetId>, Option<WidgetId>) {
        for w in self.windows.iter().rev() {
            if let Some(id) = w.hit(p, Point::default(), th) {
                return (Some(w.base.id), Some(id));
            }
        }
        for c in self.children.iter().rev() {
            if let Some(id) = c.hit(p, Point::default(), th) {
                return (None, Some(id));
            }
        }
        (None, None)
    }

    pub fn on_mouse_down(&mut self, p: Point, b: MouseButton, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        if let Some(popup) = self.popup.as_mut() {
            if popup.base().rect.contains(p) {
                let before = ev.len();
                popup.on_mouse_down(p, Point::default(), b, cx, ev);
                self.take_menu_picks(ev, before, cx);
            } else {
                self.close_menu();
            }
            self.dirty = true;
            return;
        }
        if b != MouseButton::Primary {
            self.on_context(p, cx, ev);
            return;
        }

        let th = cx.theme;
        let (win_id, target) = self.topmost(p, th);
        if let Some(wid) = win_id {
            self.raise_window(wid, ev);
            let (close, menu, maxi, mini, grip, title, menu_x, rect) = {
                let w = match self.window(wid) {
                    Some(w) => w,
                    None => return,
                };
                (
                    w.close_hit(p, th),
                    w.menu_hit(p, th),
                    w.maximize_hit(p, th),
                    w.minimize_hit(p, th),
                    w.grip_hit(p),
                    w.title_hit(p, th),
                    Window::MENU_X,
                    w.rect(),
                )
            };
            if close {
                self.close_window(wid, ev);
                return;
            }
            if menu {
                let items = self
                    .window(wid)
                    .map(|w| w.window_menu())
                    .unwrap_or_default();
                self.open_menu_inner(Point::new(rect.x + menu_x, rect.y + th.title_h + 1), items);
                self.popup_owner = Some(wid);
                return;
            }
            if maxi {
                let bounds = (self.w, self.h);
                let theme = th.clone();
                if let Some(w) = self.window_mut(wid) {
                    w.toggle_maximize(bounds, &theme);
                }
                ev.push(Event::new(wid, EventKind::WindowResized));
                self.dirty = true;
                return;
            }
            if mini {
                self.minimize(wid, ev);
                return;
            }
            if grip {
                self.resizing = Some((wid, p.x - rect.right(), p.y - rect.bottom()));
                return;
            }
            if title {
                // "Double-clicking the title bar is another way of minimizing."
                if self.last_title_click.0 == Some(wid)
                    && cx.now - self.last_title_click.1 < DOUBLE_CLICK_S
                {
                    self.last_title_click = (None, 0.0);
                    self.minimize(wid, ev);
                    return;
                }
                self.last_title_click = (Some(wid), cx.now);
                self.drag = Some((wid, p.x - rect.x, p.y - rect.y));
                return;
            }
        }

        if let Some(t) = target {
            // `target == win_id` means the click landed on the window's own
            // body and on no child — the Python's `target is win`, whose
            // handlers are all the base class's no-ops.
            if Some(t) != win_id {
                let focusable = self
                    .locate(win_id, t)
                    .map(|(w, _)| w.focusable())
                    .unwrap_or(false);
                if focusable {
                    self.set_focus(Some(t));
                }
                if let Some((w, o)) = self.locate(win_id, t) {
                    w.on_mouse_down(p, o, b, cx, ev);
                }
                self.mouse_target = Some(t);
                self.mouse_win = win_id;
            }
        }
        self.dirty = true;
    }

    /// Second-click: ask the widget under the cursor for its commands.
    ///
    /// The Python walked outward through `target.parent` asking each node for
    /// `context_items` and opened the first non-empty answer. There are no
    /// parent pointers and no callbacks here, so the shape changes: the widget
    /// is handed the [`MouseButton::Secondary`] press and answers by emitting
    /// [`EventKind::ContextRequested`], the **application** decides what the
    /// items are and calls [`Desktop::open_menu`], and the desktop supplies the
    /// window-menu fallback itself when nobody answered.
    ///
    /// "Nobody answered" is read off the event stream — no new event means no
    /// widget wanted the click. The window is raised BEFORE the mark is taken,
    /// so its own `WindowActivated` cannot be mistaken for an answer.
    pub fn on_context(&mut self, p: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        self.close_menu();
        let (win_id, target) = self.topmost(p, cx.theme);
        if let Some(wid) = win_id {
            self.raise_window(wid, ev);
        }
        let before = ev.len();
        if let Some(t) = target {
            if Some(t) != win_id {
                if let Some((w, o)) = self.locate(win_id, t) {
                    w.on_mouse_down(p, o, MouseButton::Secondary, cx, ev);
                }
            }
        }
        if ev.len() > before {
            self.dirty = true;
            return;
        }
        // Nothing under the cursor offers commands; the window still does. "It
        // can also be displayed by second-clicking anywhere in the title bar."
        if let Some(wid) = win_id {
            let items = self
                .window(wid)
                .map(|w| w.window_menu())
                .unwrap_or_default();
            self.open_menu_inner(p, items);
            self.popup_owner = Some(wid);
        }
        self.dirty = true;
    }

    pub fn on_mouse_up(&mut self, p: Point, b: MouseButton, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        if let Some((wid, _, _)) = self.resizing.take() {
            ev.push(Event::new(wid, EventKind::WindowResized));
        }
        self.drag = None;
        if let Some(t) = self.mouse_target.take() {
            let win = self.mouse_win.take();
            let before = ev.len();
            if let Some((w, o)) = self.locate(win, t) {
                w.on_mouse_up(p, o, b, cx, ev);
            }
            self.take_dock_clicks(ev, before);
        }
        self.dirty = true;
    }

    pub fn on_mouse_move(&mut self, p: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        if let Some(popup) = self.popup.as_mut() {
            // Plain motion reaches us now (for menu hover), so only the popup
            // reacts to it; a drag still needs a pressed button below.
            popup.on_mouse_move(p, Point::default(), cx, ev);
            self.dirty = true;
            return;
        }
        if let Some((wid, ox, oy)) = self.resizing {
            let th = cx.theme.clone();
            if let Some(w) = self.window_mut(wid) {
                let r = w.rect();
                let (nw, nh) = (p.x - ox - r.x, p.y - oy - r.y);
                w.resize(nw, nh, &th);
                w.maximized = false;
            }
            self.dirty = true;
            return;
        }
        if let Some((wid, ox, oy)) = self.drag {
            if let Some(w) = self.window_mut(wid) {
                w.base.rect.x = p.x - ox;
                w.base.rect.y = p.y - oy;
            }
            self.dirty = true;
            return;
        }
        if let Some(t) = self.mouse_target {
            // Widgets that track drags (the scrollbar thumb) need the moves too;
            // without this the press arrives and the drag never does.
            let win = self.mouse_win;
            if let Some((w, o)) = self.locate(win, t) {
                w.on_mouse_move(p, o, cx, ev);
            }
            self.dirty = true;
            return;
        }
        self.hover_activate(p, cx, ev);
    }

    /// Haxial convention: the window under the pointer becomes the active one
    /// without being clicked.
    ///
    /// Only *activation* follows the mouse — which window is drawn active and
    /// takes the keyboard. The stacking order is deliberately left alone: a
    /// window that raised itself as the pointer crossed it would shuffle the
    /// screen out from under the reader, and clicking still raises.
    fn hover_activate(&mut self, p: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        let (win_id, _widget) = self.topmost(p, cx.theme);
        let Some(wid) = win_id else {
            return;
        };
        if self.window(wid).map(|w| w.active) == Some(true) {
            return;
        }
        for w in self.windows.iter_mut() {
            w.active = w.base.id == wid;
            if w.base.id == wid {
                // A flashing window has been noticed once the pointer reaches it.
                w.flash = 0;
            }
        }
        ev.push(Event::new(wid, EventKind::WindowActivated));
        self.dirty = true;
    }

    pub fn on_wheel(&mut self, p: Point, rows: i32, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        for w in self.windows.iter_mut().rev() {
            if !w.base.visible || !w.base.rect.contains(p) {
                continue;
            }
            let at = Point::new(w.base.rect.x, w.base.rect.y);
            if route_wheel(&mut w.content, p, at, rows, cx, ev) {
                self.dirty = true;
            }
            return; // the topmost window swallows the notch either way
        }
        for c in self.children.iter_mut().rev() {
            if route_wheel(c.as_mut(), p, Point::default(), rows, cx, ev) {
                self.dirty = true;
                return;
            }
        }
    }

    /// alt-Return / command-Return: a new line inside the focused box, even
    /// where plain Return sends.
    ///
    /// The Haxial documentation calls out this split between typing a return and
    /// hitting the default button.
    pub fn insert_newline(&mut self) {
        if let Some(f) = self.focus {
            let win = self.window_of(f);
            if let Some((w, _)) = self.locate(win, f) {
                w.insert_newline();
            }
        }
        self.dirty = true;
    }

    /// Give the key to whoever has focus. `true` if they consumed it.
    fn deliver_key(
        &mut self,
        k: Key,
        ch: Option<char>,
        m: Mods,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) -> bool {
        let Some(f) = self.focus else {
            return false;
        };
        let win = self.window_of(f);
        match self.locate(win, f) {
            Some((w, _)) => w.on_key(k, ch, m, cx, ev),
            None => false,
        }
    }

    pub fn on_key(&mut self, k: Key, ch: Option<char>, m: Mods, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        self.dirty = true;

        // alt/command/control/shift-Return is a newline, not a send. `app.py`
        // bound five separate Tk sequences for this, each in a `try` because
        // "not every binding exists everywhere"; one modifier test replaces all
        // five.
        if k == Key::Enter && m.any() {
            self.insert_newline();
            return;
        }

        if k == Key::Escape {
            // Escape closes a popup first, then clears a list's filter, then
            // acts as Cancel — all three documented Haxial conventions.
            if self.popup.is_some() {
                self.close_menu();
                return;
            }
            // The Python asked `getattr(self.focus, "filter", "")` before
            // handing Escape over. Here the widget answers for itself: a list
            // being filtered consumes the key, and one that is not does not.
            if self.deliver_key(k, ch, m, cx, ev) {
                return;
            }
            if let Some(wid) = self.active_window() {
                if let Some(bid) = self.find_button(wid, false, &["Cancel", "Close"]) {
                    ev.push(Event::new(bid, EventKind::Clicked));
                } else if self.window(wid).map(|w| w.closable) == Some(true) {
                    self.close_window(wid, ev);
                }
            }
            return;
        }

        if k == Key::F1 {
            self.window_switcher();
            return;
        }

        if self.focus.is_none() && matches!(k, Key::Up | Key::Down | Key::PageUp | Key::PageDown) {
            // Arrow keys should work on the window you are looking at, without
            // having to click a row first. Nothing has focus until something is
            // clicked, so hand these to the active window's main list; the list
            // itself already starts from the top when nothing is selected.
            if let Some(wid) = self.active_window() {
                let lv = self
                    .window(wid)
                    .and_then(|w| largest_of_role(&w.content, Role::List));
                if let Some(lv) = lv {
                    self.set_focus(Some(lv));
                    self.deliver_key(k, ch, m, cx, ev);
                    return;
                }
            }
        }

        if self.deliver_key(k, ch, m, cx, ev) {
            return;
        }

        // Nobody consumed it. If it was Return, the active window's default
        // button is what it meant — the case the Haxial documentation
        // describes: *"If you pressed the main Enter/Return key and it did
        // nothing, it is probably because the window is allowing new lines to be
        // typed into text boxes."* The Python decided this by
        // `getattr(self.focus, "on_enter") or isinstance(self.focus, TextArea)`;
        // the boolean return is the same decision, made by the widget that
        // actually knows.
        //
        // The click is SYNTHESISED as an event rather than delivered as a
        // press-and-release, because that is what the Python's `b.on_click(b)`
        // was: the action, not the gesture. A pressed-looking button would then
        // need un-pressing, and nothing releases it.
        if k == Key::Enter {
            if let Some(wid) = self.active_window() {
                if let Some(bid) = self.find_button(wid, true, &[]) {
                    ev.push(Event::new(bid, EventKind::Clicked));
                }
            }
        }
    }

    /// The window's default button, or the first one named in `names`.
    ///
    /// `window.py::Desktop._find_button`, with its `isinstance(node, Button)`
    /// becoming a downcast off [`Role::Button`]. Its `node.enabled` test is
    /// ported as it stands and `visible` is deliberately NOT added: that would
    /// be a change of behaviour with nothing behind it, and a window that hides
    /// its default button is not a case any layout here produces.
    fn find_button(&self, wid: WidgetId, want_default: bool, names: &[&str]) -> Option<WidgetId> {
        fn walk(
            node: &dyn Widget,
            want_default: bool,
            names: &[&str],
            found: &mut Option<WidgetId>,
        ) -> Option<WidgetId> {
            if node.base().enabled && node.role() == Role::Button {
                if let Some(b) = node.as_any().downcast_ref::<Button>() {
                    if want_default && b.is_default() {
                        return Some(node.base().id);
                    }
                    if found.is_none() && names.contains(&b.text()) {
                        *found = Some(node.base().id);
                    }
                }
            }
            for c in node.base().children.iter() {
                if let Some(id) = walk(c.as_ref(), want_default, names, found) {
                    return Some(id);
                }
            }
            None
        }
        let win = self.window(wid)?;
        let mut found = None;
        walk(&win.content, want_default, names, &mut found).or(found)
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Where this round's picture artifacts are written: the workspace's own
    /// `target/artifacts/`, beside `target/golden/`.
    fn artifact_path(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join("artifacts")
            .join(name)
    }
    use crate::app::Ui;
    use crate::raster::assert_golden;
    use crate::widgets::{Label, TextField};

    /// A stand-in for a `ListView` or a `TextArea`.
    ///
    /// `reflow` is specified entirely in terms of [`Role`] and
    /// [`Widget::on_stretch`], which is the whole reason `window.rs` compiles
    /// without `list.rs` — so it can be tested that way too, and the test then
    /// says exactly what the contract between the two files is rather than
    /// re-testing a `ListView`.
    struct Stub {
        base: Base,
        role: Role,
        stretched: (i32, i32),
        /// Whether this one wants wheel notches, and how many rows it has been
        /// given.
        takes_wheel: bool,
        wheeled: i32,
    }

    impl Stub {
        fn new(id: WidgetId, rect: Rect, role: Role) -> Stub {
            Stub {
                base: Base::new(id, rect),
                role,
                stretched: (0, 0),
                takes_wheel: false,
                wheeled: 0,
            }
        }

        fn wheeling(mut self) -> Stub {
            self.takes_wheel = true;
            self
        }
    }

    impl Widget for Stub {
        fn base(&self) -> &Base {
            &self.base
        }
        fn base_mut(&mut self) -> &mut Base {
            &mut self.base
        }
        fn as_any(&self) -> &dyn Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn Any {
            self
        }
        fn paint(&mut self, _s: &mut dyn Surface, _at: Point, _cx: &Ctx) {}
        fn role(&self) -> Role {
            self.role
        }
        fn on_stretch(&mut self, dw: i32, dh: i32) {
            self.stretched = (self.stretched.0 + dw, self.stretched.1 + dh);
        }
        fn on_wheel(&mut self, rows: i32, _cx: &Ctx, _ev: &mut Vec<Event>) -> bool {
            if self.takes_wheel {
                self.wheeled += rows;
            }
            self.takes_wheel
        }
    }

    fn wheeled(d: &Desktop, win: WidgetId, id: WidgetId) -> i32 {
        find(&d.window(win).unwrap().content, id)
            .and_then(|w| w.as_any().downcast_ref::<Stub>())
            .map(|s| s.wheeled)
            .expect("stub")
    }

    fn rect_of(win: &Window, id: WidgetId) -> Rect {
        win.content
            .base()
            .children
            .iter()
            .find(|c| c.base().id == id)
            .expect("child")
            .base()
            .rect
    }

    fn stretched(win: &Window, id: WidgetId) -> (i32, i32) {
        win.content
            .base()
            .children
            .iter()
            .find(|c| c.base().id == id)
            .and_then(|c| c.as_any().downcast_ref::<Stub>())
            .map(|s| s.stretched)
            .expect("stub")
    }

    // --- reflow ------------------------------------------------------------

    /// Layout 1: a list with a button under it. The list takes the room, the
    /// button rides down with the bottom edge.
    #[test]
    fn reflow_main_list_grows_and_the_row_below_moves_down() {
        let th = Theme::default();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "L1", &th);
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 290, 150),
            Role::List,
        )));
        w.content_mut().base_mut().add(Box::new(Stub::new(
            11,
            Rect::new(4, 158, 80, 20),
            Role::Plain,
        )));
        w.resize(360, 260, &th);

        assert_eq!(rect_of(&w, 10), Rect::new(4, 4, 290 + 60, 150 + 60));
        assert_eq!(stretched(&w, 10), (60, 60));
        // Below the main area, so it moves down by dh and does not grow: its
        // right edge is nowhere near the list's.
        assert_eq!(rect_of(&w, 11), Rect::new(4, 158 + 60, 80, 20));
    }

    /// Layout 2: a text box with a panel to its right. The panel moves right.
    /// And the SHRINKING direction, because a window dragged small is the
    /// condition that produces negative sizes and nobody varies it.
    #[test]
    fn reflow_moves_what_is_to_the_right_and_survives_shrinking() {
        let th = Theme::default();
        let mut w = Window::new(1, Rect::new(0, 0, 400, 240), "L2", &th);
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 300, 200),
            Role::TextBox,
        )));
        w.content_mut().base_mut().add(Box::new(Stub::new(
            11,
            Rect::new(310, 4, 80, 20),
            Role::Plain,
        )));

        w.resize(500, 300, &th);
        assert_eq!(rect_of(&w, 11).x, 310 + 100);

        // Back down, and past the minimum: `resize` clamps, and reflow must
        // still measure from the ORIGINAL layout, not from the last drag.
        // 50 and not 100: `min_h` is 90, so a height of 100 would not clamp
        // and the test would silently stop testing the clamp.
        w.resize(50, 50, &th);
        assert_eq!(w.rect().w, w.min_w);
        assert_eq!(w.rect().h, w.min_h);
        assert_eq!(rect_of(&w, 11).x, 310 + (w.min_w - 400));
        assert_eq!(rect_of(&w, 10).w, 300 + (w.min_w - 400));
    }

    /// Layout 3: a window with no list and no text box at all — a dialog. There
    /// is no main area, so nothing moves and nothing grows.
    #[test]
    fn reflow_without_a_main_area_moves_nothing() {
        let th = Theme::default();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "L3", &th);
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 100, 20),
            Role::Plain,
        )));
        w.content_mut().base_mut().add(Box::new(Stub::new(
            11,
            Rect::new(4, 40, 100, 20),
            Role::Button,
        )));
        w.resize(600, 500, &th);
        assert_eq!(rect_of(&w, 10), Rect::new(4, 4, 100, 20));
        assert_eq!(rect_of(&w, 11), Rect::new(4, 40, 100, 20));
    }

    /// A row below the main area whose right edge lines up with it grows with
    /// it — the "as wide as it is" clause, which is the only one that calls
    /// `on_stretch` on a non-main child.
    #[test]
    fn reflow_grows_a_row_as_wide_as_the_main_area() {
        let th = Theme::default();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "L4", &th);
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 290, 120),
            Role::List,
        )));
        // Same right edge (4 + 290 == 4 + 290), below the list.
        w.content_mut().base_mut().add(Box::new(Stub::new(
            11,
            Rect::new(4, 130, 290, 40),
            Role::List,
        )));
        w.resize(340, 200, &th);
        assert_eq!(rect_of(&w, 11).w, 290 + 40);
        assert_eq!(stretched(&w, 11), (40, 0));
    }

    // --- the two fixed defects --------------------------------------------

    /// `window.py::Window.maximize_hit` returned `self.minimizable and ...`, so
    /// this window could never be maximized. Both halves are checked: the hit
    /// test accepts, and it accepts at the place the button is now DRAWN.
    #[test]
    fn a_maximizable_window_without_minimize_can_be_maximized() {
        let th = Theme::default();
        let w = Window::new(1, Rect::new(0, 0, 300, 200), "M", &th).minimizable(false);
        let by = Window::button_y(&th);
        // With no minimize button, maximize takes the slot at MIN_X.
        let at = Point::new(300 + Window::MIN_X + 3, by + 3);
        assert!(w.maximize_hit(at, &th), "hit test must accept");
        assert!(!w.minimize_hit(at, &th));
        // And the old slot is now empty.
        assert!(!w.maximize_hit(Point::new(300 + Window::MAX_X + 3, by + 3), &th));

        // With minimize back, the two occupy their own slots and neither
        // answers for the other.
        let w = Window::new(1, Rect::new(0, 0, 300, 200), "M", &th);
        assert!(w.maximize_hit(Point::new(300 + Window::MAX_X + 3, by + 3), &th));
        assert!(w.minimize_hit(Point::new(300 + Window::MIN_X + 3, by + 3), &th));
        assert!(!w.maximize_hit(Point::new(300 + Window::MIN_X + 3, by + 3), &th));
    }

    #[test]
    fn toggle_maximize_goes_there_and_comes_back() {
        let th = Theme::default();
        let mut w = Window::new(1, Rect::new(30, 40, 300, 200), "Z", &th);
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 400, 300),
            Role::List,
        )));
        let before = w.rect();

        w.toggle_maximize((800, 600), &th);
        assert!(w.maximized);
        assert!(w.rect().w > before.w && w.rect().h > before.h);
        assert!(w.rect().right() <= 800 && w.rect().bottom() <= 600);

        w.toggle_maximize((800, 600), &th);
        assert!(!w.maximized);
        assert_eq!(w.rect(), before, "second click returns it to where it was");
    }

    /// Content bigger than the frame: Maximize "expands the window to display
    /// all of its contents" rather than taking the whole screen.
    #[test]
    fn maximize_expands_to_the_content_when_the_content_is_bigger() {
        let th = Theme::default();
        let mut w = Window::new(1, Rect::new(0, 0, 200, 120), "Z", &th);
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 400, 300),
            Role::List,
        )));
        let (ew, eh) = w.content_extent(&th);
        w.toggle_maximize((2000, 2000), &th);
        assert_eq!(w.rect().w, ew);
        assert_eq!(w.rect().h, eh);
    }

    #[test]
    fn window_menu_offers_only_what_the_window_supports() {
        let th = Theme::default();
        let w = Window::new(1, Rect::new(0, 0, 300, 200), "W", &th)
            .closable(false)
            .minimizable(false);
        let items = w.window_menu();
        let actions: Vec<u32> = items.iter().map(|i| i.action).collect();
        assert_eq!(actions, vec![menu_action::MAXIMIZE]);

        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "W", &th).maximizable(false);
        w.extra_menu
            .push(MenuItem::new("Clear Text", menu_action::APP_BASE));
        let items = w.window_menu();
        assert_eq!(items[0].label, "Clear Text");
        assert!(items[1].is_separator());
        let actions: Vec<u32> = items[2..].iter().map(|i| i.action).collect();
        assert_eq!(actions, vec![menu_action::MINIMIZE, menu_action::CLOSE]);
    }

    // --- the desktop -------------------------------------------------------

    fn desk() -> (Desktop, Theme) {
        (Desktop::new(640, 480), Theme::default())
    }

    fn ctx<'a>(th: &'a Theme, now: f64) -> Ctx<'a> {
        Ctx { theme: th, now }
    }

    #[test]
    fn z_order_and_activation() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 200, 120), "a", &th));
        d.add_window(Window::new(2, Rect::new(220, 0, 200, 120), "b", &th));
        assert_eq!(d.active_window(), Some(2));
        d.raise_window(1, &mut ev);
        assert_eq!(d.active_window(), Some(1));
        assert_eq!(d.windows().map(|w| w.id()).collect::<Vec<_>>(), vec![2, 1]);
        assert!(ev
            .iter()
            .any(|e| e.kind == EventKind::WindowActivated && e.id == 1));
    }

    /// Hover changes which window is active and NOTHING else — the stacking
    /// order is deliberately left alone.
    #[test]
    fn hover_activates_without_raising() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 300, 200), "a", &th));
        d.add_window(Window::new(2, Rect::new(400, 0, 200, 120), "b", &th));
        let order_before: Vec<_> = d.windows().map(|w| w.id()).collect();
        d.on_mouse_move(Point::new(50, 100), &ctx(&th, 0.0), &mut ev);
        assert_eq!(d.active_window(), Some(1));
        assert_eq!(
            d.windows().map(|w| w.id()).collect::<Vec<_>>(),
            order_before
        );
    }

    /// Two clicks on the title bar inside `DOUBLE_CLICK_S` minimize the window,
    /// a Dock appears, and its button restores it. Then the same two clicks
    /// SLOWER, which must only drag.
    #[test]
    fn double_click_on_the_title_bar_docks_and_the_dock_restores() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(7, Rect::new(40, 40, 300, 200), "Chat", &th));
        let title = Point::new(150, 45);

        d.on_mouse_down(title, MouseButton::Primary, &ctx(&th, 0.0), &mut ev);
        d.on_mouse_up(title, MouseButton::Primary, &ctx(&th, 0.0), &mut ev);
        d.on_mouse_down(title, MouseButton::Primary, &ctx(&th, 0.2), &mut ev);
        assert!(d.window(7).is_none(), "the window is hidden");
        assert_eq!(d.docked().count(), 1);
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowMinimized));
        let dock = d.window(DOCK_WINDOW_ID).expect("a Dock appeared");
        let dr = dock.rect();
        let br = dock.content.base().children[0].base().rect;
        let btn = Point::new(dr.x + 1 + br.x + 5, dr.y + th.title_h + 1 + br.y + 5);

        ev.clear();
        d.on_mouse_down(btn, MouseButton::Primary, &ctx(&th, 1.0), &mut ev);
        d.on_mouse_up(btn, MouseButton::Primary, &ctx(&th, 1.0), &mut ev);
        assert!(d.window(7).is_some(), "restored");
        assert!(
            d.window(DOCK_WINDOW_ID).is_none(),
            "the empty Dock goes away"
        );
        // The Dock's own button must never reach the application.
        assert!(!ev.iter().any(|e| e.id >= DOCK_BUTTON_BASE));
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowRestored));

        // Vary the condition: the SAME two clicks, further apart in time.
        ev.clear();
        d.on_mouse_down(title, MouseButton::Primary, &ctx(&th, 10.0), &mut ev);
        d.on_mouse_up(title, MouseButton::Primary, &ctx(&th, 10.0), &mut ev);
        d.on_mouse_down(title, MouseButton::Primary, &ctx(&th, 11.0), &mut ev);
        assert!(d.window(7).is_some(), "a slow double click is two drags");
    }

    #[test]
    fn dragging_a_title_bar_moves_the_window_and_the_grip_resizes_it() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(40, 40, 300, 200), "w", &th));
        d.on_mouse_down(
            Point::new(150, 45),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        d.on_mouse_move(Point::new(200, 95), &ctx(&th, 0.0), &mut ev);
        assert_eq!(d.window(1).unwrap().rect().x, 90);
        assert_eq!(d.window(1).unwrap().rect().y, 90);
        d.on_mouse_up(
            Point::new(200, 95),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );

        let r = d.window(1).unwrap().rect();
        let grip = Point::new(r.right() - 4, r.bottom() - 4);
        d.on_mouse_down(grip, MouseButton::Primary, &ctx(&th, 1.0), &mut ev);
        d.on_mouse_move(
            Point::new(grip.x + 60, grip.y + 40),
            &ctx(&th, 1.0),
            &mut ev,
        );
        assert_eq!(d.window(1).unwrap().rect().w, 360);
        assert_eq!(d.window(1).unwrap().rect().h, 240);
        ev.clear();
        d.on_mouse_up(grip, MouseButton::Primary, &ctx(&th, 1.0), &mut ev);
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowResized));
    }

    /// The middle of menu row `n`, exactly.
    ///
    /// Menu rows are NOT uniform — a separator is `Menu::SEP_H` tall and a
    /// command is `theme.row_h` — so a test that multiplies by a row height
    /// lands on the wrong command as soon as a menu grows a separator. Those two
    /// constants are private to `widgets.rs`; they are repeated here rather than
    /// widened, and if they ever change this fails loudly, which is the right
    /// way round.
    fn menu_row_y(d: &Desktop, th: &Theme, n: usize) -> i32 {
        const PAD: i32 = 4;
        const SEP_H: i32 = 5;
        let m = d.popup.as_ref().expect("a menu is open");
        let mut y = m.base().rect.y + PAD;
        for (i, it) in m.items().iter().enumerate() {
            let step = if it.is_separator() { SEP_H } else { th.row_h };
            if i == n {
                return y + step / 2;
            }
            y += step;
        }
        panic!("no row {n}");
    }

    /// An application's own menu action passes straight through, untouched, and
    /// the pick closes the menu.
    #[test]
    fn an_application_menu_action_reaches_the_application() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(20, 20, 300, 200), "w", &th));
        d.open_menu(
            Point::new(100, 100),
            vec![
                MenuItem::new("Get Info", menu_action::APP_BASE),
                MenuItem::separator(),
                MenuItem::new("Send Message", menu_action::APP_BASE + 1),
                MenuItem::new("Kick", menu_action::APP_BASE + 2).disabled(),
            ],
        );
        let x = d.popup.as_ref().unwrap().base().rect.x + 10;

        // A separator is not a command: clicking one does nothing at all, and in
        // particular does not close the menu.
        d.on_mouse_down(
            Point::new(x, menu_row_y(&d, &th, 1)),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(ev.is_empty() && d.menu_open());

        // Nor is a disabled item.
        d.on_mouse_down(
            Point::new(x, menu_row_y(&d, &th, 3)),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(ev.is_empty() && d.menu_open());

        let y = menu_row_y(&d, &th, 2);
        d.on_mouse_down(
            Point::new(x, y),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(
            ev,
            vec![Event::new(
                POPUP_ID,
                EventKind::MenuPicked(menu_action::APP_BASE + 1)
            )]
        );
        assert!(!d.menu_open(), "a pick closes the menu");
    }

    /// The window menu's own commands are acted on by the desktop and taken out
    /// of the stream, so the application never sees a number it did not issue.
    #[test]
    fn window_menu_actions_never_reach_the_application() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(3, Rect::new(20, 20, 300, 200), "w", &th));

        // The striped button opens it.
        let bx = 20 + Window::MENU_X + 2;
        let by = 20 + Window::button_y(&th) + 2;
        d.on_mouse_down(
            Point::new(bx, by),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(d.menu_open());
        assert_eq!(d.popup_owner, Some(3));

        // [Maximize, Minimize To Dock, Close Window]
        let items = d.window(3).unwrap().window_menu();
        let n = items
            .iter()
            .position(|i| i.action == menu_action::MINIMIZE)
            .unwrap();
        let x = d.popup.as_ref().unwrap().base().rect.x + 10;
        let y = menu_row_y(&d, &th, n);
        ev.clear();
        d.on_mouse_down(
            Point::new(x, y),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(
            !ev.iter()
                .any(|e| matches!(e.kind, EventKind::MenuPicked(_))),
            "a toolkit action never reaches the application"
        );
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowMinimized));
        assert!(d.window(3).is_none() && d.docked().count() == 1);
    }

    /// Second-click with nothing offering commands falls back to the window
    /// menu — *"It can also be displayed by second-clicking anywhere in the
    /// title bar."*
    #[test]
    fn second_click_falls_back_to_the_window_menu() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(20, 20, 300, 200), "w", &th));
        d.on_mouse_down(
            Point::new(100, 100),
            MouseButton::Secondary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(d.menu_open());
        assert_eq!(d.popup_owner, Some(1));
    }

    #[test]
    fn escape_then_enter_find_the_right_buttons() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "w", &th);
        w.content_mut().base_mut().add(Box::new(
            Button::new(10, Point::new(10, 10), 80, "OK", &th).default(true),
        ));
        w.content_mut().base_mut().add(Box::new(Button::new(
            11,
            Point::new(100, 10),
            80,
            "Cancel",
            &th,
        )));
        d.add_window(w);

        d.on_key(Key::Enter, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert_eq!(ev, vec![Event::new(10, EventKind::Clicked)]);

        ev.clear();
        d.on_key(Key::Escape, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert_eq!(ev, vec![Event::new(11, EventKind::Clicked)]);
    }

    /// A focused field that handles Return itself stops the fall-through; one
    /// that does not lets it past. The Python decided this with `getattr` and
    /// `isinstance`; here the widget says so by returning true.
    #[test]
    fn enter_falls_through_only_when_nobody_consumed_it() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "w", &th);
        w.content_mut().base_mut().add(Box::new(
            Button::new(10, Point::new(10, 60), 80, "Send", &th).default(true),
        ));
        w.content_mut().base_mut().add(Box::new(
            TextField::new(20, Point::new(10, 10), 200, &th).submit_on_enter(true),
        ));
        w.content_mut()
            .base_mut()
            .add(Box::new(TextField::new(21, Point::new(10, 34), 200, &th)));
        d.add_window(w);

        d.set_focus(Some(20));
        d.on_key(Key::Enter, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert!(!ev.contains(&Event::new(10, EventKind::Clicked)));

        ev.clear();
        d.set_focus(Some(21));
        d.on_key(Key::Enter, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert!(ev.contains(&Event::new(10, EventKind::Clicked)));
    }

    #[test]
    fn f1_lists_the_windows_and_picking_one_raises_it() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 200, 120), "first", &th));
        d.add_window(Window::new(2, Rect::new(220, 0, 200, 120), "second", &th));
        d.on_key(Key::F1, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert!(d.menu_open());
        // Listed top down, so "first" is the second row.
        assert_eq!(
            d.popup
                .as_ref()
                .unwrap()
                .items()
                .iter()
                .map(|i| i.label.as_str())
                .collect::<Vec<_>>(),
            vec!["second", "first"]
        );
        let x = d.popup.as_ref().unwrap().base().rect.x + 10;
        let y = menu_row_y(&d, &th, 1);
        ev.clear();
        d.on_mouse_down(
            Point::new(x, y),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(d.active_window(), Some(1));
        assert!(!ev
            .iter()
            .any(|e| matches!(e.kind, EventKind::MenuPicked(_))));
    }

    /// A title bar you cannot reach is a window you cannot move.
    #[test]
    fn set_size_brings_windows_back_on_screen() {
        let (mut d, th) = desk();
        d.add_window(Window::new(1, Rect::new(500, 400, 300, 200), "w", &th));
        d.set_size(320, 240, &th);
        let r = d.window(1).unwrap().rect();
        assert!(r.x <= 320 - 60 && r.y <= 240 - 20);
        assert!(r.x >= 0 && r.y >= 0);
        assert!(r.w <= 320 && r.h <= 240);
    }

    /// Closing or docking the active window must hand the flag on, or nothing is
    /// drawn active while `active_window` still hands somebody the keyboard.
    #[test]
    fn activation_is_handed_on_when_the_active_window_goes_away() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 200, 120), "a", &th));
        d.add_window(Window::new(2, Rect::new(0, 0, 200, 120), "b", &th));
        assert_eq!(d.active_window(), Some(2));

        d.close_window(2, &mut ev);
        assert_eq!(d.active_window(), Some(1));
        assert!(d.window(1).unwrap().active, "and it is DRAWN active");
        assert!(ev.contains(&Event::new(1, EventKind::WindowActivated)));

        // Docking the last one leaves the Dock itself, which is a window like
        // any other and is what the pointer will find.
        ev.clear();
        d.minimize(1, &mut ev);
        assert_eq!(d.active_window(), Some(DOCK_WINDOW_ID));
    }

    /// A notch goes to the deepest widget under the cursor that wants it, and to
    /// each ancestor in turn until one does. Both conditions, because "the child
    /// took it" and "the child did not" are different code paths.
    #[test]
    fn a_wheel_notch_bubbles_outwards_until_something_wants_it() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "w", &th);
        let mut outer = Stub::new(10, Rect::new(0, 0, 280, 160), Role::Plain).wheeling();
        // An inner widget that does NOT want the wheel, sitting on one that does.
        outer.base_mut().add(Box::new(Stub::new(
            11,
            Rect::new(10, 10, 100, 40),
            Role::Plain,
        )));
        // ...and one that does.
        outer.base_mut().add(Box::new(
            Stub::new(12, Rect::new(10, 70, 100, 40), Role::Plain).wheeling(),
        ));
        w.content_mut().base_mut().add(Box::new(outer));
        d.add_window(w);

        // Over the widget that declines: the notch bubbles out to its parent.
        d.on_wheel(Point::new(40, 40), 3, &ctx(&th, 0.0), &mut ev);
        assert_eq!(wheeled(&d, 1, 11), 0);
        assert_eq!(wheeled(&d, 1, 10), 3);

        // Over the one that takes it: the parent never sees it.
        d.on_wheel(Point::new(40, 100), -3, &ctx(&th, 0.0), &mut ev);
        assert_eq!(wheeled(&d, 1, 12), -3);
        assert_eq!(wheeled(&d, 1, 10), 3, "unchanged");
    }

    /// THE REGRESSION TEST for the bug the whole redraw model exists to
    /// prevent: a flashing title bar must ask for the frame AFTER the one it was
    /// just drawn in.
    #[test]
    fn a_flashing_window_keeps_asking_for_frames_after_a_draw() {
        let mut ui = Ui::new(200, 120);
        ui.set_clock(Some(0.0));
        let th = ui.theme().clone();
        let w = Window::new(1, Rect::new(0, 0, 180, 100), "w", &th);
        ui.desktop_mut().add_window(w);
        // AFTER adding, deliberately: `add_window` raises, and raising a window
        // is one of the two things that clear a flash (hover is the other).
        ui.desktop_mut().window_mut(1).unwrap().flash = 20;

        for i in 0..20 {
            assert!(
                ui.needs_redraw(),
                "frame {i}: a flashing window must ask for the next frame"
            );
            ui.render_once(None);
            assert!(
                !ui.desktop().dirty(),
                "frame {i}: draw is the only thing that clears dirty"
            );
        }
        // The flash has run out and nothing else is animating.
        assert!(!ui.needs_redraw());
    }

    /// The other half of that model: `dirty` alone, with no animation at all.
    #[test]
    fn dirty_is_cleared_by_drawing_and_by_nothing_else() {
        let mut ui = Ui::new(120, 80);
        ui.set_clock(Some(0.0));
        assert!(ui.desktop().dirty());
        ui.render_once(None);
        assert!(!ui.desktop().dirty());
        assert!(!ui.needs_redraw());
        ui.desktop_mut().mark_dirty();
        assert!(ui.needs_redraw());
    }

    // --- the round's artifact ---------------------------------------------

    /// A whole desktop, drawn headless: three windows — one active, one
    /// flashing, one maximized — an open popup menu, the Dock, and a resize
    /// grip on every resizable window.
    ///
    /// The clock is pinned at 0, so the picture is the same every time it is
    /// asked for; the flash counter is set to 17 because [`Desktop::draw`]
    /// decrements it BEFORE painting and `(16 / 8) % 2 == 0` is the half of the
    /// cycle that shows the flash colour.
    #[test]
    fn golden_desktop() {
        let mut ui = Ui::new(640, 460);
        ui.set_clock(Some(0.0));
        let th = ui.theme().clone();
        let mut ev = Vec::new();

        // A maximized window at the back.
        let mut back = Window::new(1, Rect::new(8, 8, 240, 150), "Files - kdx.example.org", &th);
        back.content_mut().base_mut().add(Box::new(Stub::new(
            100,
            Rect::new(4, 24, 320, 200),
            Role::List,
        )));
        // Above the main area on purpose: `reflow` moves anything BELOW the main
        // area down by the whole of the growth, which for a maximize is more
        // room than the window has — so a caption under the list is a caption
        // you cannot see. That is the heuristic behaving exactly as written.
        back.content_mut().base_mut().add(Box::new(Label::new(
            101,
            Point::new(10, 12),
            "3 items, 1.4 MB",
        )));
        back.toggle_maximize((640, 460), &th);
        ui.desktop_mut().add_window(back);

        // A window asking for attention.
        let mut flashing = Window::new(2, Rect::new(14, 290, 250, 150), "New Message", &th);
        flashing.content_mut().base_mut().add(Box::new(Label::new(
            20,
            Point::new(10, 24),
            "tim: are you there?",
        )));
        flashing.content_mut().base_mut().add(Box::new(
            Button::new(21, Point::new(10, 96), 90, "Reply", &th).default(true),
        ));
        ui.desktop_mut().add_window(flashing);

        // A window that will be minimized, so the Dock has something in it.
        ui.desktop_mut().add_window(Window::new(
            3,
            Rect::new(300, 60, 200, 110),
            "Transfers",
            &th,
        ));
        ui.desktop_mut().minimize(3, &mut ev);
        // The Dock places itself at (20, h - 200); moved here only so that this
        // one picture can show it, the flashing window and the popup at once.
        {
            let dock = ui.desktop_mut().window_mut(DOCK_WINDOW_ID).unwrap();
            dock.base.rect.x = 285;
            dock.base.rect.y = 385;
        }

        // The active window, on top, with a field and a button.
        let mut front = Window::new(4, Rect::new(250, 120, 320, 180), "Chat - #main", &th);
        front.content_mut().base_mut().add(Box::new(Label::new(
            40,
            Point::new(10, 18),
            "Say something:",
        )));
        front.content_mut().base_mut().add(Box::new(
            TextField::new(41, Point::new(10, 34), 280, &th).text("hello there"),
        ));
        front.content_mut().base_mut().add(Box::new(
            Button::new(42, Point::new(10, 70), 90, "Send", &th).default(true),
        ));
        ui.desktop_mut().add_window(front);
        ui.desktop_mut().raise_window(4, &mut ev);
        // Set AFTER every raise: raising a window clears its flash, so a flash
        // set at build time would never survive to be drawn.
        ui.desktop_mut().window_mut(2).unwrap().flash = 17;

        // And a context menu, opened where a second-click would have.
        ui.desktop_mut().open_menu(
            Point::new(285, 298),
            vec![
                MenuItem::new("Get Info", menu_action::APP_BASE).icon(MenuIcon::Info),
                MenuItem::new("Send Message", menu_action::APP_BASE + 1).icon(MenuIcon::Chat),
                MenuItem::separator(),
                MenuItem::new("Download", menu_action::APP_BASE + 2).icon(MenuIcon::Down),
                MenuItem::new("Disconnect", menu_action::APP_BASE + 3)
                    .icon(MenuIcon::Delete)
                    .disabled(),
            ],
        );

        // Beside the goldens, in the WORKSPACE target directory: a bare
        // relative path would land in `kdx-ui/target/`, a second target tree
        // inside the crate that nothing else uses and nobody would find.
        let path = artifact_path("desktop.png");
        let buf = ui.render_once(Some(&path));
        assert_golden("desktop", &buf, 0x755b9c87357a2bb3);
    }
}
