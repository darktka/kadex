//! The client's windows, and the set that owns them.
//!
//! A port of `impl/kdxui/window.py`, **less its chrome**.
//!
//! # What changed in this round, and why it had to
//!
//! Until now this file drew KDX's title bars, close boxes, striped window-menu
//! buttons and resize grips into one pixel buffer, and every "window" the user
//! saw lived inside a single operating-system window. That model came from
//! `impl/kdxui/`, where a Tk canvas was a drawing target, and it was carried
//! into Rust without anyone checking it against the thing being reproduced.
//!
//! It does not match the vendor. The harness finds the vendor's windows with
//! `xdotool search --name` and moves them one at a time, which it could not do
//! if they were painted regions of one canvas, and a real window dump from the
//! vendor's client lists fourteen separate top-level windows
//! (`captures/rustsrv-oracle/download-oracle.txt:13`). So: **one OS window per
//! KDX window**, the platform draws the frame, and this file keeps only what a
//! window *is* — a title, a content panel, a layout that reflows, a focus, and
//! the commands behind its menu.
//!
//! Everything the platform now supplies is gone: `paint_chrome`, `face`,
//! `paint_grip`, the four hit tests, the button geometry constants,
//! `toggle_maximize` and `content_extent` (the OS maximizes), the title-bar
//! drag, the resize grip, the z-ordered pile, and `Desktop::children`. What is
//! left is the part that was never chrome, and it is most of the file's value:
//! [`Window::reflow`], the popup-menu machinery, focus and keyboard routing,
//! and the redraw discipline.
//!
//! # What survives from the Python, and how
//!
//! * **No callbacks.** `window.py` wired `Window.on_close`, `Window.on_resize`,
//!   `Desktop.on_add` and `Desktop.on_activate` as closures that captured the
//!   desktop and then mutated it. In Rust that is a borrow of the thing that
//!   owns the widget, from inside the widget. Each one is an [`EventKind`]
//!   appended to the caller's `&mut Vec<Event>` instead. `on_resize` in
//!   particular is gone: a window that is resized always [`Window::reflow`]s and
//!   emits [`EventKind::WindowResized`].
//! * **No parent pointers.** The two places that walked outwards — the
//!   second-click bubble and the wheel bubble — walk back out of a recursion
//!   ([`crate::widgets::route_wheel`], and [`WindowSet::on_context`] below).
//! * **`Desktop.blinkers` is gone**, and that is a bug fix — see
//!   [`WindowSet::needs_redraw`].
//!
//! # The vocabulary of events did not change
//!
//! [`EventKind::WindowClosed`], [`EventKind::WindowResized`] and
//! [`EventKind::WindowActivated`] now originate from the operating system
//! rather than from a hit test on a title bar, but they are the same variants
//! carrying the same window [`WidgetId`], so nothing downstream had to be
//! rewritten to hear them. No variant was added and none was removed. In
//! particular there is deliberately **no `WindowMoved`**: nothing in the
//! application reacts to a move, the only consumer is geometry persistence,
//! which diffs once a tick, and a variant that fired on every pixel of a drag
//! would put a hundred events a second through the application's dispatch for
//! no reader.
//!
//! # One behaviour is lost, and it cannot be got back
//!
//! `window.py::Desktop._hover_activate` made the window under the pointer the
//! active one without being clicked — a real Haxial convention. A window
//! manager decides what has the keyboard now; we cannot make it activate a
//! window on pointer entry, and *pretending* to (flagging a window active while
//! the OS keeps sending keys elsewhere) would be worse than not doing it. See
//! [`WindowSet::set_active`].

use crate::surface::{Point, Rect, Surface};
use crate::theme::Theme;
use crate::widgets::{
    any_stale, draw_tree, find, largest_of_role, locate_mut, route_wheel, Button, Ctx, Event,
    EventKind, Key, Menu, MenuIcon, MenuItem, Mods, MouseButton, Panel, Role, Widget, WidgetId,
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

/// The one popup menu, whatever it is showing.
pub const POPUP_ID: WidgetId = RESERVED_ID_BASE;
/// The Dock — a real top-level window, and the vendor has one too: `KDX Dock`
/// is in its own window list.
pub const DOCK_WINDOW_ID: WidgetId = RESERVED_ID_BASE + 1;
/// The Dock's n-th button. `DOCK_BUTTON_BASE + n` restores `docked[n]`.
pub const DOCK_BUTTON_BASE: WidgetId = RESERVED_ID_BASE + 0x100;

/// What a picked [`MenuItem`] means.
///
/// Everything **below** [`menu_action::APP_BASE`] is the toolkit's own and the
/// [`WindowSet`] acts on it itself, taking the event back out of the stream so
/// the application never sees it. Everything at or above it is the
/// application's and arrives as [`EventKind::MenuPicked`].
pub mod menu_action {
    /// "Minimize To Dock".
    pub const MINIMIZE: u32 = 0x03;
    /// "Close Window".
    pub const CLOSE: u32 = 0x04;

    /// The F1 window switcher: `RAISE_BASE + n` raises the n-th entry it
    /// listed. Not an absolute window id, because a `WidgetId` is 32 bits and
    /// this has to fit below [`APP_BASE`]; the [`super::WindowSet`] keeps the
    /// list the indices refer to.
    pub const RAISE_BASE: u32 = 0x0100;
    /// One past the last usable switcher slot, so the switcher can never write
    /// an action that lands in the application's range.
    pub const RAISE_END: u32 = APP_BASE;

    /// The first action the application may use.
    pub const APP_BASE: u32 = 0x1000;

    // MAXIMIZE and RESTORE used to live here. The operating system maximizes a
    // window now, and a menu command that duplicated its title-bar button would
    // be a second, disagreeing authority over the same geometry.
}

// =============================================================================
// Window
// =============================================================================

/// One of the client's own windows: a title, a content panel, and the state the
/// platform mirrors.
///
/// **No longer a `Widget`.** It was one only so that a desktop could draw it
/// inside itself; there is no desktop, and a window is not a thing drawn inside
/// something. Its content [`Panel`] still is, which is what keeps
/// [`crate::theme::retheme`], [`draw_tree`] and every widget helper working on
/// it unchanged — call them on `window.content`.
pub struct Window {
    id: WidgetId,
    /// The window's OUTER position and its CLIENT size, both in LOGICAL pixels.
    ///
    /// `x`, `y` mirror what the OS reports (`WindowEvent::Moved`); `w`, `h`
    /// mirror `inner_size()` divided by this window's scale. Headless, they are
    /// simply what the application asked for.
    ///
    /// **THIS IS NO LONGER A FRAME RECT**: there is no frame. `content` is
    /// `Rect::new(0, 0, rect.w, rect.h)`, so a child's parent-relative
    /// coordinates are also its client-relative ones and a whole class of
    /// offset arithmetic disappears.
    ///
    /// **It is a mirror, and mirrors lie briefly.** Between an application
    /// moving a window and the reconcile pass telling the platform, and again
    /// between the platform moving it and `Moved` arriving, this is not what is
    /// on screen. Nothing should read it and expect authority except the thing
    /// that persists geometry, which wants the last known good value anyway.
    rect: Rect,
    pub title: String,
    pub closable: bool,
    pub minimizable: bool,
    /// Separate from `minimizable` because the original's main window shows a
    /// minimize bar and no maximize box — it is a fixed-size button bar, and
    /// there is nothing for it to maximize into.
    pub maximizable: bool,
    pub resizable: bool,
    pub min_w: i32,
    pub min_h: i32,
    /// Extra commands for the window menu, prepended and followed by a
    /// separator. The chat window uses it for Clear Text and the like, which is
    /// what the original client puts there.
    ///
    /// In the Python this was a *callable* returning items, so it could be
    /// rebuilt per open. Here it is a plain list the application keeps current,
    /// because a closure on a window is a closure that captures the window set.
    pub extra_menu: Vec<MenuItem>,
    /// This window wants to be noticed.
    ///
    /// Was `flash: u32`, a countdown of frames over a title bar we painted. We
    /// do not paint the title bar, so the platform is asked instead
    /// (`Window::request_user_attention`, which bounces a Dock icon on macOS and
    /// flashes a taskbar button on Windows). The flag is what a headless test
    /// reads, and what the platform mirror is computed from.
    pub attention: bool,
    /// Content: children of the window go here.
    ///
    /// A named field, not `children[0]` as the Python had it. Everything
    /// downstream in `kdx_gui.py` indexed or downcast to get at it, and a typed
    /// field is what the application slice actually wants.
    pub content: Panel,

    /// Which widget in THIS window has the keyboard.
    ///
    /// Per window and not per client, and that is forced rather than chosen:
    /// the operating system decides which window keys are delivered to, so one
    /// global focus would let a keystroke land in a window that is not
    /// receiving any.
    focus: Option<WidgetId>,
    /// Which widget took the last press in THIS window, so moves and the
    /// release reach the same one — the scrollbar thumb depends on it. Was
    /// `Desktop::mouse_target`; `Desktop::mouse_win` is gone because the
    /// platform's `WindowId` already says which window an event is in.
    mouse_target: Option<WidgetId>,
    visible: bool,
    dirty: bool,
    /// This window's display factor, mirrored from `scale_factor()`. Changes
    /// when the window crosses displays; 1.0 with no platform behind it.
    os_scale: f32,
    /// Baseline geometry, captured on the first resize.
    layout0: Option<Layout0>,
}

/// The client size a window was designed at, and where its content sat then.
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
    /// A window of `rect.w` x `rect.h` CLIENT pixels at `rect.x`, `rect.y`.
    ///
    /// The `&Theme` argument is gone. The only thing it was ever read for was
    /// `title_h`, to inset the content panel below a title bar we drew; there is
    /// no title bar, so the content panel starts at the origin.
    pub fn new(id: WidgetId, rect: Rect, title: impl Into<String>) -> Window {
        // The content panel carries the WINDOW's id, deliberately. A hit that
        // lands on bare content and on no child means "the window swallowed
        // it", which is exactly what the Python reported by returning the
        // Window itself, and it saves inventing a second identity per window
        // that the application never asked for and could collide with.
        let content = Panel::new(id, Rect::new(0, 0, rect.w, rect.h));
        Window {
            id,
            rect,
            title: title.into(),
            closable: true,
            minimizable: true,
            maximizable: true,
            resizable: true,
            min_w: 180,
            min_h: 90,
            extra_menu: Vec::new(),
            attention: false,
            content,
            focus: None,
            mouse_target: None,
            visible: true,
            dirty: true,
            os_scale: 1.0,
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

    /// Outer position and client size, logical pixels. See [`Window::rect`]'s
    /// field comment for what "mirror" costs.
    pub fn rect(&self) -> Rect {
        self.rect
    }

    pub fn id(&self) -> WidgetId {
        self.id
    }

    pub fn visible(&self) -> bool {
        self.visible
    }

    /// Which widget in this window has the keyboard.
    pub fn focus(&self) -> Option<WidgetId> {
        self.focus
    }

    /// The display factor this window is on. 1.0 with no platform behind it.
    pub fn os_scale(&self) -> f32 {
        self.os_scale
    }

    /// The one drawing and input factor for this window: the text-size setting
    /// times the display it is on.
    pub fn scale(&self, user: f32) -> f32 {
        user * self.os_scale
    }

    /// Ask for the window to be somewhere else. Logical, outer.
    ///
    /// The platform is told on the next reconcile; on Wayland it will refuse,
    /// because a compositor owns placement, and that is not an error worth
    /// reporting once a frame.
    pub fn move_to(&mut self, x: i32, y: i32) {
        self.rect.x = x;
        self.rect.y = y;
    }

    pub fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub fn dirty(&self) -> bool {
        self.dirty
    }

    // --- geometry ----------------------------------------------------------

    /// Set the CLIENT size and move the contents to suit.
    ///
    /// The Python offered an `on_resize` hook and fell back to [`Self::reflow`]
    /// only when there was none. There are no callbacks here, so reflow is what
    /// always happens; an application that wants something else reacts to
    /// [`EventKind::WindowResized`] and lays the window out itself.
    ///
    /// The `min_w`/`min_h` clamp stays even though the platform is also told
    /// them (`set_min_inner_size`): it is the headless guarantee, and it is what
    /// makes the four `reflow_*` tests mean anything with no window manager in
    /// the room.
    pub fn resize(&mut self, w: i32, h: i32) {
        if self.layout0.is_none() {
            self.capture_layout();
        }
        self.rect.w = w.max(self.min_w);
        self.rect.h = h.max(self.min_h);
        let cr = &mut self.content.base_mut().rect;
        cr.w = self.rect.w;
        cr.h = self.rect.h;
        self.reflow();
        self.dirty = true;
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
            w: self.rect.w,
            h: self.rect.h,
            rows,
        });
    }

    /// Grow the main area with the window and keep the rest anchored.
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
        let dw = self.rect.w - w0;
        let dh = self.rect.h - h0;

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

    /// The commands behind a second-click that nothing else wanted — *"It can
    /// also be displayed by second-clicking anywhere in the title bar."*
    ///
    /// Maximize and Restore Size are no longer offered. The platform's own
    /// maximize button does that job, and this menu would have been a second
    /// authority over the same geometry that could disagree with it.
    pub fn window_menu(&self) -> Vec<MenuItem> {
        let mut items: Vec<MenuItem> = Vec::new();
        if !self.extra_menu.is_empty() {
            items.extend(self.extra_menu.iter().cloned());
            items.push(MenuItem::separator());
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
}

// =============================================================================
// WindowSet
// =============================================================================

/// The open popup menu, and what it belongs to.
struct Popup {
    /// Whose menu this is: the window it was opened over. There is no `None`
    /// any more — every menu is opened from inside some window, which is what
    /// lets the popup be positioned relative to a window that the platform, not
    /// we, decided where to put.
    owner: WidgetId,
    /// Whose WINDOW MENU it is, for [`WindowSet::run_menu_action`]. `None` for
    /// an application menu, whose actions are all at or above
    /// [`menu_action::APP_BASE`].
    win_owner: Option<WidgetId>,
    /// Its rect is always at the origin: the menu is drawn into its own
    /// surface, and where that surface goes is [`WindowSet::popup_origin`].
    menu: Menu,
    /// Where it was asked for, in the OWNER's client coordinates.
    at: Point,
    /// What `RAISE_BASE + n` refers to, for the F1 switcher.
    targets: Vec<WidgetId>,
}

/// Every window the client has open, and everything that is about all of them
/// at once: focus, the Dock, the popup menu, and input routing.
///
/// **This was `Desktop`, and the rename is the point.** There is no desktop
/// under these windows any more — the platform's is. Keeping the old name would
/// have been the same lie the virtual desktop was.
///
/// It owns no platform handle of any kind. A [`Window`] with no OS window
/// behind it is not a degraded window; it is the normal state of every window
/// in every test, and it draws.
pub struct WindowSet {
    /// Creation order. **NOT z-order** — the platform owns stacking now, and
    /// the position of a window in this vector means nothing except when it was
    /// opened.
    wins: Vec<Window>,
    /// Which window the platform says has the keyboard (`WindowEvent::Focused`).
    active: Option<WidgetId>,
    /// The screen, in LOGICAL pixels: the primary monitor when there is a
    /// platform, and (1024, 768) when there is not. Replaces `Desktop::{w, h}`,
    /// and is what the off-screen clamp and a popup's own clamp measure against.
    screen: (i32, i32),
    popup: Option<Popup>,
    popup_dirty: bool,
    /// Minimized windows, in the order their Dock buttons appear. They stay in
    /// `wins` and are simply not visible.
    docked: Vec<WidgetId>,
    dock_open: bool,
    /// Windows the application has asked to be brought forward, drained by
    /// whatever is driving the platform. A queue and not a flag because two
    /// raises in one tick are two raises.
    raise_pending: Vec<WidgetId>,
    /// The last theme the set was drawn or driven with.
    ///
    /// A small piece of state the Python did not need, because `THEME` was a
    /// global. [`WindowSet::minimize`] has to BUILD widgets — the Dock window
    /// and a button per docked window — and has no `&Theme` to build them from.
    /// Rather than widen the signature, the set remembers the theme it last
    /// saw. It is refreshed by every method that takes a `Ctx`, so the only way
    /// to get a stale one is to minimize a window before the first frame.
    theme: Theme,
    /// Bumped by anything that changed about the windows: one added or closed,
    /// a move, a resize, a visibility, an activation, a menu.
    ///
    /// It is deliberately NOT a licence to skip work, and the reason is worth
    /// writing down rather than discovering: [`Window::title`] is a public field
    /// that the application assigns to directly, so a title change cannot bump
    /// anything. Whatever drives the platform therefore compares the values it
    /// last applied on every pass and does not read this at all. What it *is*
    /// good for is the other direction — a caller that wants to know whether
    /// any geometry moved since it last looked, without diffing every window,
    /// which is what persisting window positions needs.
    generation: u64,
}

impl WindowSet {
    /// `w` and `h` are the SCREEN, in logical pixels.
    pub fn new(w: i32, h: i32) -> WindowSet {
        WindowSet {
            wins: Vec::new(),
            active: None,
            screen: (w, h),
            popup: None,
            popup_dirty: false,
            docked: Vec::new(),
            dock_open: false,
            raise_pending: Vec::new(),
            theme: Theme::default(),
            generation: 1,
        }
    }

    fn note_theme(&mut self, cx: &Ctx) {
        if self.theme != *cx.theme {
            self.theme = cx.theme.clone();
        }
    }

    /// The screen, in logical pixels.
    pub fn screen(&self) -> (i32, i32) {
        self.screen
    }

    /// The screen changed size, or was learnt for the first time.
    ///
    /// Windows that would now be off the edge are brought back, because a
    /// window whose top you cannot reach is a window you cannot move — and on
    /// some window managers cannot close. This is `Desktop::set_size`'s clamp,
    /// kept whole, and it is the headless implementation of the reachability
    /// rule that geometry restore needs.
    pub fn set_screen(&mut self, w: i32, h: i32) {
        self.screen = (w, h);
        let (dw, dh) = self.screen;
        for win in self.wins.iter_mut() {
            let r = win.rect;
            let nw = r.w.min(dw.max(120));
            let nh = r.h.min(dh.max(80));
            if nw != r.w || nh != r.h {
                win.resize(nw, nh);
            }
            win.rect.x = win.rect.x.min(dw - 60).max(0);
            win.rect.y = win.rect.y.min(dh - 20).max(0);
            win.dirty = true;
        }
        self.generation += 1;
    }

    /// How far this set has moved, for whatever is mirroring it onto a
    /// platform. See the field comment for what it does *not* cover.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    // --- the window list ---------------------------------------------------

    fn win_index(&self, id: WidgetId) -> Option<usize> {
        self.wins.iter().position(|w| w.id == id)
    }

    pub fn window(&self, id: WidgetId) -> Option<&Window> {
        self.wins.iter().find(|w| w.id == id)
    }

    pub fn window_mut(&mut self, id: WidgetId) -> Option<&mut Window> {
        self.generation += 1;
        self.wins.iter_mut().find(|w| w.id == id)
    }

    /// Every window, in creation order.
    ///
    /// Named `iter` and not `windows` so that `ui.windows().iter()` reads as
    /// what it is instead of `ui.windows().windows()`.
    pub fn iter(&self) -> impl Iterator<Item = &Window> {
        self.wins.iter()
    }

    pub fn len(&self) -> usize {
        self.wins.len()
    }

    pub fn is_empty(&self) -> bool {
        self.wins.is_empty()
    }

    /// Minimized windows, in the order their Dock buttons appear.
    pub fn docked(&self) -> impl Iterator<Item = &Window> {
        self.docked.iter().filter_map(|id| self.window(*id))
    }

    /// Add a window.
    ///
    /// No `Event`, and that is the one place the Python's `on_activate` hook is
    /// deliberately not translated: the caller has just built the window and
    /// knows it is now in front, so telling it so would be a message from
    /// itself. The window does become the active one, because that is what
    /// every window manager does with a window that has just opened, and a
    /// headless run must agree with the platform it is standing in for.
    pub fn add_window(&mut self, win: Window) -> WidgetId {
        let id = win.id;
        self.wins.push(win);
        self.active = Some(id);
        self.raise_pending.push(id);
        self.generation += 1;
        id
    }

    /// Ask the platform to bring `id` forward, and treat it as active meanwhile.
    ///
    /// `bring_to_front` is gone with the pile it reordered. This really raises:
    /// the request is drained by whatever is driving the platform, which calls
    /// `winit::Window::focus_window`.
    pub fn raise_window(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        if self.win_index(id).is_none() {
            return;
        }
        if self.docked.contains(&id) {
            self.restore(id, ev);
            return;
        }
        self.raise_pending.push(id);
        self.generation += 1;
        self.set_active(Some(id), ev);
    }

    /// Take the raise requests. Empty is the normal answer.
    pub fn take_raises(&mut self) -> Vec<WidgetId> {
        std::mem::take(&mut self.raise_pending)
    }

    pub fn close_window(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        let Some(i) = self.win_index(id) else {
            return;
        };
        let was_active = self.active_window() == Some(id);
        self.wins.remove(i);
        self.docked.retain(|d| *d != id);
        self.raise_pending.retain(|r| *r != id);
        if self.active == Some(id) {
            self.active = None;
        }
        // A menu belonging to a window that has gone is a menu over nothing.
        if self.popup.as_ref().map(|p| p.owner) == Some(id) {
            self.close_menu();
        }
        ev.push(Event::new(id, EventKind::WindowClosed));
        self.generation += 1;
        if self.docked.is_empty() && self.dock_open {
            self.sync_dock();
        }
        self.hand_on_activation(was_active, ev);
    }

    /// The active window has just gone away — closed or docked. Give the
    /// keyboard to whatever is left.
    ///
    /// A small addition rather than a port: `window.py` left the flag nowhere,
    /// so after closing the front window NOTHING was active while
    /// [`WindowSet::active_window`]'s fallback still handed that window the
    /// keyboard.
    fn hand_on_activation(&mut self, was_active: bool, ev: &mut Vec<Event>) {
        if !was_active {
            return;
        }
        self.active = None;
        if let Some(next) = self.wins.iter().rev().find(|w| w.visible).map(|w| w.id) {
            self.set_active(Some(next), ev);
        }
    }

    /// Which window has the keyboard.
    ///
    /// **A divergence, and a defect found in the Python.**
    /// `window.py::Desktop._active_window` returned `self.windows[-1]` — the
    /// TOPMOST window — while `_hover_activate` set the `active` flag on the
    /// window under the pointer *without reordering the pile*. The two
    /// disagreed: hover over a lower window and Return still fired the topmost
    /// window's default button. The flag is the authority and the pile is only
    /// the fallback, and that survives here with the operating system supplying
    /// the flag: `active` is what `WindowEvent::Focused` last said, and the
    /// last-created visible window is what a headless run falls back to.
    pub fn active_window(&self) -> Option<WidgetId> {
        self.active
            .filter(|id| self.window(*id).map(|w| w.visible).unwrap_or(false))
            .or_else(|| self.wins.iter().rev().find(|w| w.visible).map(|w| w.id))
    }

    /// The platform says this window gained the keyboard.
    ///
    /// **Hover-activation is gone and cannot come back.** `window.py` made the
    /// window under the pointer active without a click, which was a real Haxial
    /// convention. A window manager owns that decision now; flagging a window
    /// active while the OS delivers keys elsewhere would give the keyboard to a
    /// window that is not receiving any, which is worse than losing the
    /// convention. This is a forced behaviour loss, recorded where the
    /// behaviour used to live.
    pub fn set_active(&mut self, id: Option<WidgetId>, ev: &mut Vec<Event>) {
        if self.active == id {
            return;
        }
        self.active = id;
        if let Some(id) = id {
            if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
                // Whatever it wanted noticing about has now been noticed.
                w.attention = false;
                w.dirty = true;
            }
            self.generation += 1;
            ev.push(Event::new(id, EventKind::WindowActivated));
        }
    }

    /// Ask the platform to flag this window as wanting attention.
    pub fn request_attention(&mut self, id: WidgetId) {
        if self.active_window() == Some(id) {
            return; // it is already the one you are looking at
        }
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
            w.attention = true;
            w.dirty = true;
        }
        self.generation += 1;
    }

    // --- the platform's mirrors -------------------------------------------
    //
    // Public so that a headless test can pretend to be a window manager, which
    // is how everything below `Runner` stays testable with no screen.

    /// This window is on a display with a different factor.
    pub fn set_os_scale(&mut self, id: WidgetId, k: f32) {
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
            if (w.os_scale - k).abs() > f32::EPSILON {
                w.os_scale = k.max(0.1);
                // The LOGICAL size does not change — only how many device
                // pixels it is drawn into. No reflow, and no WindowResized.
                w.dirty = true;
            }
        }
    }

    /// The platform moved this window. Logical, outer.
    ///
    /// No event: see the module comment on the `WindowMoved` that deliberately
    /// does not exist.
    pub fn os_moved(&mut self, id: WidgetId, x: i32, y: i32) {
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
            if (w.rect.x, w.rect.y) != (x, y) {
                w.rect.x = x;
                w.rect.y = y;
                self.generation += 1;
            }
        }
    }

    /// The platform resized this window. Logical, client.
    pub fn os_resized(&mut self, id: WidgetId, w: i32, h: i32, ev: &mut Vec<Event>) {
        let Some(win) = self.wins.iter_mut().find(|x| x.id == id) else {
            return;
        };
        if win.rect.w == w.max(win.min_w) && win.rect.h == h.max(win.min_h) {
            return;
        }
        win.resize(w, h);
        self.generation += 1;
        ev.push(Event::new(id, EventKind::WindowResized));
    }

    // --- focus -------------------------------------------------------------

    /// Which widget in the ACTIVE window has the keyboard.
    pub fn focus(&self) -> Option<WidgetId> {
        self.active_window()
            .and_then(|id| self.window(id))
            .and_then(|w| w.focus)
    }

    /// Give the keyboard to `id`, in whichever window it lives in.
    ///
    /// `None` clears the focus of every window, which is what "nothing has
    /// focus" means when there is more than one window to have it in.
    pub fn set_focus(&mut self, id: Option<WidgetId>) {
        let Some(target) = id else {
            let held: Vec<(WidgetId, WidgetId)> = self
                .wins
                .iter()
                .filter_map(|w| w.focus.map(|f| (w.id, f)))
                .collect();
            for (wid, f) in held {
                if let Some((w, _)) = self.locate(wid, f) {
                    w.on_focus(false);
                }
                if let Some(w) = self.wins.iter_mut().find(|w| w.id == wid) {
                    w.focus = None;
                    w.dirty = true;
                }
            }
            return;
        };
        let Some(wid) = self.window_of(target) else {
            return;
        };
        let old = self.window(wid).and_then(|w| w.focus);
        if old == Some(target) {
            return;
        }
        if let Some(o) = old {
            if let Some((w, _)) = self.locate(wid, o) {
                w.on_focus(false);
            }
        }
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == wid) {
            w.focus = Some(target);
            w.dirty = true;
        }
        if let Some((w, _)) = self.locate(wid, target) {
            w.on_focus(true);
        }
    }

    /// Which window a widget lives in.
    fn window_of(&self, id: WidgetId) -> Option<WidgetId> {
        self.wins
            .iter()
            .find(|w| find(&w.content, id).is_some())
            .map(|w| w.id)
    }

    /// A widget by id, with its PARENT's origin in CLIENT coordinates — what
    /// every input method wants.
    ///
    /// The content panel sits at `(0, 0)` now, so the walk starts at the origin
    /// and a widget's parent-relative coordinates are already its
    /// client-relative ones.
    fn locate(&mut self, win: WidgetId, target: WidgetId) -> Option<(&mut dyn Widget, Point)> {
        let win = self.wins.iter_mut().find(|w| w.id == win)?;
        locate_mut(&mut win.content, target, Point::default())
    }

    // --- painting and the redraw decision ----------------------------------

    /// Mark every window out of date.
    ///
    /// Kept at this granularity because that is what the 238 call sites in the
    /// application mean by it. A client that finds this too broad should reach
    /// for [`WindowSet::mark_dirty_window`], pointing it at the window it
    /// actually touched — which every one of those call sites already knows.
    pub fn mark_dirty(&mut self) {
        for w in self.wins.iter_mut() {
            w.dirty = true;
        }
        self.popup_dirty = true;
    }

    pub fn mark_dirty_window(&mut self, id: WidgetId) {
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
            w.dirty = true;
        }
    }

    /// True when this window's picture is out of date. Asked once a frame,
    /// **before** drawing.
    ///
    /// THE BUG THIS SHAPE EXISTS TO PREVENT, in `app.py`'s own words:
    /// [`WindowSet::draw_window`] clears `dirty` when it finishes, and the app
    /// only draws when it is set, so *"a check made at the end of a draw could
    /// never fire the next one, because the next draw is exactly what it would
    /// be asking for. A flashing title bar used to stop on whichever half of its
    /// cycle it happened to be drawn in, and started again only when unrelated
    /// traffic dirtied the desktop."* Clock-driven animation is therefore asked
    /// here, and only here. The granularity moved from one desktop to one
    /// window; the shape did not.
    ///
    /// **`Desktop.blinkers` is gone, and that is a bug fix.** It was a list the
    /// *application* appended to and nothing ever removed from: close a window
    /// whose indicator lamp was alerting and the lamp went on reporting
    /// `blinking == True` for ever, so the client redrew at 30 fps until the
    /// process exited. Walking the tree costs a few dozen `stale()` calls a
    /// frame on a tree of tens of nodes, and a closed window is simply not in
    /// the tree.
    pub fn needs_redraw(&self, id: WidgetId, now: f64) -> bool {
        match self.window(id) {
            Some(w) => w.visible && (w.dirty || any_stale(&w.content, now)),
            None => false,
        }
    }

    /// Draw one window's client area. `s` is that window's own surface, so the
    /// content panel is drawn at the origin.
    pub fn draw_window(&mut self, id: WidgetId, s: &mut dyn Surface, cx: &Ctx) {
        self.draw_window_at(id, Point::default(), s, cx);
    }

    /// The same, into a surface where this window's client area does not start
    /// at the origin — which happens in exactly one place, and it is not the
    /// running client: [`crate::app::Ui::render_sheet`].
    pub fn draw_window_at(&mut self, id: WidgetId, at: Point, s: &mut dyn Surface, cx: &Ctx) {
        self.note_theme(cx);
        let Some(w) = self.wins.iter_mut().find(|w| w.id == id) else {
            return;
        };
        draw_tree(&mut w.content, s, at, cx);
        // Nothing else clears this. See `needs_redraw`.
        w.dirty = false;
    }

    // --- popup menus -------------------------------------------------------
    //
    // Decision 2 of this round: the drawn menus stay. The vendor's own menu is
    // an in-window control too — the harness clicks it at coordinates inside
    // the client's window — so this is faithful as well as cheap, and it is why
    // this crate needs no native menu bar and therefore no AppKit and no
    // `unsafe`.
    //
    // The popup does NOT live inside its owner's client area. `commands_menu`
    // in the client is nineteen rows at an 18-pixel row height — over 340
    // logical pixels — and the sidebar it is opened from is barely 300 tall, so
    // a menu clamped inside its owner would have commands that cannot be
    // clicked. `menu.rs` has no scrolling by design. So a popup is measured
    // here, positioned here, and drawn into a surface of its own; whatever is
    // driving the platform gives that surface an undecorated always-on-top
    // window, and a headless caller composites it onto a contact sheet.

    /// Show `items` at `at`, in `owner`'s CLIENT coordinates.
    ///
    /// The application's own menus come through here, and their actions must
    /// all be at or above [`menu_action::APP_BASE`].
    pub fn open_menu(&mut self, owner: WidgetId, at: Point, items: Vec<MenuItem>) {
        self.open_menu_inner(owner, None, at, items, Vec::new());
    }

    fn open_menu_inner(
        &mut self,
        owner: WidgetId,
        win_owner: Option<WidgetId>,
        at: Point,
        items: Vec<MenuItem>,
        targets: Vec<WidgetId>,
    ) {
        if items.is_empty() {
            self.close_menu();
            return;
        }
        self.popup = Some(Popup {
            owner,
            win_owner,
            // At the origin, always: the menu is drawn into its own surface.
            menu: Menu::new(POPUP_ID, Point::default(), items),
            at,
            targets,
        });
        self.popup_dirty = true;
        self.generation += 1;
    }

    pub fn close_menu(&mut self) {
        if self.popup.is_some() {
            self.popup = None;
            self.popup_dirty = true;
            self.generation += 1;
        }
    }

    pub fn menu_open(&self) -> bool {
        self.popup.is_some()
    }

    /// Which window the open menu belongs to.
    pub fn popup_owner(&self) -> Option<WidgetId> {
        self.popup.as_ref().map(|p| p.owner)
    }

    /// The open menu's size in logical pixels — valid once
    /// [`WindowSet::measure_popup`] has run.
    pub fn popup_size(&self) -> Option<(i32, i32)> {
        self.popup.as_ref().map(|p| {
            let r = p.menu.base().rect;
            (r.w, r.h)
        })
    }

    /// Where the open menu was asked for, in its OWNER's client coordinates.
    ///
    /// Whatever is driving the platform wants this and not
    /// [`WindowSet::popup_origin`]: it knows where the owner's *client area*
    /// actually is (`inner_position`), where this set only knows the outer
    /// corner it was last told about.
    pub fn popup_at(&self) -> Option<Point> {
        self.popup.as_ref().map(|p| p.at)
    }

    /// Where the open menu goes, in SCREEN logical pixels, clamped so that all
    /// of it is reachable.
    ///
    /// `Menu::new` can only guess its own width — `Menu.__init__` in the Python
    /// estimated `22 + max(80, len(label) * 7)`, seven pixels per character,
    /// which is right for the mono font and wrong for the proportional bold one
    /// it actually draws in, so a long label ran off the edge. The clamp is
    /// therefore applied to the MEASURED size, and it measures against the
    /// screen because the menu is not inside its owner.
    pub fn popup_origin(&self) -> Option<Point> {
        let p = self.popup.as_ref()?;
        let o = self.window(p.owner).map(|w| w.rect).unwrap_or_default();
        let r = p.menu.base().rect;
        // `div`-free clamp, and `.max(0)` last so a menu taller than the screen
        // starts at the top rather than above it.
        Some(Point::new(
            (o.x + p.at.x).min(self.screen.0 - r.w).max(0),
            (o.y + p.at.y).min(self.screen.1 - r.h).max(0),
        ))
    }

    /// Fix the open menu's size against real font metrics.
    ///
    /// `Menu::measure` takes any `&mut dyn Surface`, which is what lets a popup
    /// be sized before its window exists — and what lets a test check its
    /// placement with nothing on screen at all.
    pub fn measure_popup(&mut self, s: &mut dyn Surface, cx: &Ctx) {
        self.note_theme(cx);
        if let Some(p) = self.popup.as_mut() {
            p.menu.measure(s, cx);
        }
    }

    /// True when the popup's picture is out of date.
    pub fn popup_dirty(&self) -> bool {
        self.popup_dirty
    }

    /// Draw the open menu, with `origin` the top-left of the surface it is
    /// going into: `Point::default()` for a window of its own,
    /// [`WindowSet::popup_origin`] for a contact sheet.
    pub fn draw_popup(&mut self, s: &mut dyn Surface, origin: Point, cx: &Ctx) {
        self.note_theme(cx);
        if let Some(p) = self.popup.as_mut() {
            draw_tree(&mut p.menu, s, origin, cx);
        }
        self.popup_dirty = false;
    }

    /// A press inside the popup, in the popup's OWN logical coordinates.
    pub fn popup_mouse_down(&mut self, p: Point, b: MouseButton, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        let before = ev.len();
        if let Some(pp) = self.popup.as_mut() {
            pp.menu.on_mouse_down(p, Point::default(), b, cx, ev);
        }
        self.take_menu_picks(ev, before);
        self.popup_dirty = true;
    }

    /// Motion inside the popup, in the popup's OWN logical coordinates.
    pub fn popup_mouse_move(&mut self, p: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        if let Some(pp) = self.popup.as_mut() {
            pp.menu.on_mouse_move(p, Point::default(), cx, ev);
        }
        self.popup_dirty = true;
    }

    /// F1: a popup listing every window; pick one to bring it to the front.
    pub fn window_switcher(&mut self) {
        let mut items = Vec::new();
        let mut targets = Vec::new();
        for w in self.wins.iter().rev() {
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
            targets.push(w.id);
        }
        if items.is_empty() {
            return;
        }
        let owner = self.active_window().unwrap_or(targets[0]);
        self.open_menu_inner(owner, None, Point::new(40, 40), items, targets);
    }

    /// Act on the toolkit's own menu actions and take them out of the stream, so
    /// the application only ever sees its own.
    fn take_menu_picks(&mut self, ev: &mut Vec<Event>, from: usize) {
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
            self.run_menu_action(action, ev);
        }
        if picked {
            self.close_menu();
        }
    }

    fn run_menu_action(&mut self, action: u32, ev: &mut Vec<Event>) {
        if (menu_action::RAISE_BASE..menu_action::RAISE_END).contains(&action) {
            let n = (action - menu_action::RAISE_BASE) as usize;
            let target = self.popup.as_ref().and_then(|p| p.targets.get(n).copied());
            if let Some(id) = target {
                self.raise_window(id, ev);
            }
            return;
        }
        let Some(owner) = self.popup.as_ref().and_then(|p| p.win_owner) else {
            return;
        };
        match action {
            menu_action::MINIMIZE => self.minimize(owner, ev),
            menu_action::CLOSE => self.close_window(owner, ev),
            _ => {}
        }
    }

    // --- the Dock ----------------------------------------------------------
    //
    // Kept, on evidence: `KDX Dock` is a top-level window in the vendor's own
    // window list. The only thing this round changed is what "hidden" means —
    // a docked window sets `visible = false`, which the platform mirrors with
    // `set_visible(false)`, instead of being lifted out of a draw list.

    /// Hide `id` and put a button for it in the Dock — *"The window is hidden,
    /// and a button to represent it is added to a dock window."*
    pub fn minimize(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        if id == DOCK_WINDOW_ID {
            return; // the Dock cannot dock itself
        }
        if self.win_index(id).is_none() || self.docked.contains(&id) {
            return;
        }
        let was_active = self.active_window() == Some(id);
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
            w.visible = false;
            w.mouse_target = None;
        }
        self.docked.push(id);
        self.generation += 1;
        ev.push(Event::new(id, EventKind::WindowMinimized));
        self.sync_dock();
        // After the Dock, so that a Dock that has just appeared is what ends up
        // active — which is what the Python's `_sync_dock` did too, by raising
        // it last.
        self.hand_on_activation(was_active, ev);
    }

    pub fn restore(&mut self, id: WidgetId, ev: &mut Vec<Event>) {
        let Some(i) = self.docked.iter().position(|d| *d == id) else {
            return;
        };
        self.docked.remove(i);
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == id) {
            w.visible = true;
            w.dirty = true;
        }
        self.generation += 1;
        ev.push(Event::new(id, EventKind::WindowRestored));
        self.sync_dock();
        self.raise_pending.push(id);
        self.active = Some(id);
    }

    /// Rebuild the Dock from `docked`.
    fn sync_dock(&mut self) {
        if self.docked.is_empty() {
            if let Some(i) = self.win_index(DOCK_WINDOW_ID) {
                self.wins.remove(i);
                if self.active == Some(DOCK_WINDOW_ID) {
                    self.active = None;
                }
            }
            self.dock_open = false;
            self.generation += 1;
            return;
        }
        let th = self.theme.clone();
        if !self.dock_open || self.win_index(DOCK_WINDOW_ID).is_none() {
            let dock = Window::new(
                DOCK_WINDOW_ID,
                Rect::new(20, self.screen.1 - 200, 210, 8),
                "KDX Dock",
            )
            .closable(false)
            .minimizable(false)
            .maximizable(false)
            .resizable(false);
            self.add_window(dock);
            self.dock_open = true;
        }
        let titles: Vec<String> = self
            .docked
            .iter()
            .filter_map(|id| self.window(*id))
            .map(|w| {
                if w.title.is_empty() {
                    "(untitled)".to_string()
                } else {
                    w.title.clone()
                }
            })
            .collect();
        let n = titles.len() as i32;
        if let Some(dock) = self.wins.iter_mut().find(|w| w.id == DOCK_WINDOW_ID) {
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
            // Set directly rather than through `resize`: the Dock is exactly as
            // tall as its buttons, which is well under any sane `min_h`, and it
            // has no layout to reflow.
            dock.rect.h = 8 + n * 22;
            dock.content.base_mut().rect.h = dock.rect.h;
            dock.dirty = true;
        }
        self.raise_pending.push(DOCK_WINDOW_ID);
        self.generation += 1;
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
            match hit.and_then(|n| self.docked.get(n as usize).copied()) {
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

// =============================================================================
// Input routing
// =============================================================================
//
// Every method here takes the window the event arrived in and a point in that
// window's CLIENT coordinates. That is what the platform hands us — a
// `WindowId` and a position inside it — and it is what removes `Desktop`'s two
// hardest pieces of arithmetic: `topmost`, which had to decide which window a
// bare desktop coordinate belonged to, and the parent-origin offsets, which are
// now all zero.

impl WindowSet {
    pub fn on_mouse_down(
        &mut self,
        win: WidgetId,
        p: Point,
        b: MouseButton,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        self.note_theme(cx);
        // Dismissal path three of four: a press in any other window closes an
        // open menu, and is swallowed. The other three are a pick, Escape, and
        // the popup window losing focus.
        if self.popup.is_some() {
            self.close_menu();
            self.mark_dirty_window(win);
            return;
        }
        if b != MouseButton::Primary {
            self.on_context(win, p, cx, ev);
            return;
        }
        let th = cx.theme;
        let target = match self.window(win) {
            Some(w) => w.content.hit(p, Point::default(), th),
            None => return,
        };
        if let Some(t) = target {
            // `target == win` means the click landed on the window's own body
            // and on no child — the Python's `target is win`, whose handlers are
            // all the base class's no-ops.
            if t != win {
                let focusable = self
                    .locate(win, t)
                    .map(|(w, _)| w.focusable())
                    .unwrap_or(false);
                if focusable {
                    self.set_focus(Some(t));
                }
                if let Some((w, o)) = self.locate(win, t) {
                    w.on_mouse_down(p, o, b, cx, ev);
                }
                if let Some(w) = self.wins.iter_mut().find(|w| w.id == win) {
                    w.mouse_target = Some(t);
                }
            }
        }
        self.mark_dirty_window(win);
    }

    /// Second-click: ask the widget under the cursor for its commands.
    ///
    /// The Python walked outward through `target.parent` asking each node for
    /// `context_items` and opened the first non-empty answer. There are no
    /// parent pointers and no callbacks here, so the shape changes: the widget
    /// is handed the [`MouseButton::Secondary`] press and answers by emitting
    /// [`EventKind::ContextRequested`], the **application** decides what the
    /// items are and calls [`WindowSet::open_menu`], and the set supplies the
    /// window-menu fallback itself when nobody answered.
    ///
    /// "Nobody answered" is read off the event stream — no new event means no
    /// widget wanted the click.
    pub fn on_context(&mut self, win: WidgetId, p: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        self.close_menu();
        let th = cx.theme;
        let target = match self.window(win) {
            Some(w) => w.content.hit(p, Point::default(), th),
            None => return,
        };
        let before = ev.len();
        if let Some(t) = target {
            if t != win {
                if let Some((w, o)) = self.locate(win, t) {
                    w.on_mouse_down(p, o, MouseButton::Secondary, cx, ev);
                }
            }
        }
        if ev.len() > before {
            self.mark_dirty_window(win);
            return;
        }
        // Nothing under the cursor offers commands; the window still does. "It
        // can also be displayed by second-clicking anywhere in the title bar."
        // We have no title bar to second-click, so anywhere in the window is
        // where that gesture had to go.
        let items = self.window(win).map(|w| w.window_menu()).unwrap_or_default();
        self.open_menu_inner(win, Some(win), p, items, Vec::new());
        self.mark_dirty_window(win);
    }

    pub fn on_mouse_up(
        &mut self,
        win: WidgetId,
        p: Point,
        b: MouseButton,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        self.note_theme(cx);
        let target = self
            .wins
            .iter_mut()
            .find(|w| w.id == win)
            .and_then(|w| w.mouse_target.take());
        if let Some(t) = target {
            let before = ev.len();
            if let Some((w, o)) = self.locate(win, t) {
                w.on_mouse_up(p, o, b, cx, ev);
            }
            self.take_dock_clicks(ev, before);
        }
        self.mark_dirty_window(win);
    }

    pub fn on_mouse_move(&mut self, win: WidgetId, p: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        let target = self.window(win).and_then(|w| w.mouse_target);
        if let Some(t) = target {
            // Widgets that track drags (the scrollbar thumb) need the moves too;
            // without this the press arrives and the drag never does.
            if let Some((w, o)) = self.locate(win, t) {
                w.on_mouse_move(p, o, cx, ev);
            }
            self.mark_dirty_window(win);
        }
    }

    pub fn on_wheel(&mut self, win: WidgetId, p: Point, rows: i32, cx: &Ctx, ev: &mut Vec<Event>) {
        self.note_theme(cx);
        let mut wanted = false;
        if let Some(w) = self.wins.iter_mut().find(|w| w.id == win) {
            wanted = route_wheel(&mut w.content, p, Point::default(), rows, cx, ev);
        }
        if wanted {
            self.mark_dirty_window(win);
        }
    }

    /// alt-Return / command-Return: a new line inside the focused box, even
    /// where plain Return sends.
    ///
    /// The Haxial documentation calls out this split between typing a return and
    /// hitting the default button.
    pub fn insert_newline(&mut self) {
        let Some(win) = self.active_window() else {
            return;
        };
        if let Some(f) = self.window(win).and_then(|w| w.focus) {
            if let Some((w, _)) = self.locate(win, f) {
                w.insert_newline();
            }
        }
        self.mark_dirty_window(win);
    }

    /// Give the key to whoever has focus in `win`. `true` if they consumed it.
    fn deliver_key(
        &mut self,
        win: WidgetId,
        k: Key,
        ch: Option<char>,
        m: Mods,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) -> bool {
        let Some(f) = self.window(win).and_then(|w| w.focus) else {
            return false;
        };
        match self.locate(win, f) {
            Some((w, _)) => w.on_key(k, ch, m, cx, ev),
            None => false,
        }
    }

    pub fn on_key(
        &mut self,
        win: WidgetId,
        k: Key,
        ch: Option<char>,
        m: Mods,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        self.note_theme(cx);
        self.mark_dirty_window(win);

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
            // acts as Cancel — all three documented Haxial conventions. This is
            // dismissal path two of the popup's four.
            if self.popup.is_some() {
                self.close_menu();
                return;
            }
            // The Python asked `getattr(self.focus, "filter", "")` before
            // handing Escape over. Here the widget answers for itself: a list
            // being filtered consumes the key, and one that is not does not.
            if self.deliver_key(win, k, ch, m, cx, ev) {
                return;
            }
            if let Some(bid) = self.find_button(win, false, &["Cancel", "Close"]) {
                ev.push(Event::new(bid, EventKind::Clicked));
            } else if self.window(win).map(|w| w.closable) == Some(true) {
                self.close_window(win, ev);
            }
            return;
        }

        if k == Key::F1 {
            self.window_switcher();
            return;
        }

        let has_focus = self.window(win).map(|w| w.focus.is_some()).unwrap_or(false);
        if !has_focus && matches!(k, Key::Up | Key::Down | Key::PageUp | Key::PageDown) {
            // Arrow keys should work on the window you are looking at, without
            // having to click a row first. Nothing has focus until something is
            // clicked, so hand these to this window's main list; the list itself
            // already starts from the top when nothing is selected.
            let lv = self
                .window(win)
                .and_then(|w| largest_of_role(&w.content, Role::List));
            if let Some(lv) = lv {
                self.set_focus(Some(lv));
                self.deliver_key(win, k, ch, m, cx, ev);
                return;
            }
        }

        if self.deliver_key(win, k, ch, m, cx, ev) {
            return;
        }

        // Nobody consumed it. If it was Return, this window's default button is
        // what it meant — the case the Haxial documentation describes: *"If you
        // pressed the main Enter/Return key and it did nothing, it is probably
        // because the window is allowing new lines to be typed into text
        // boxes."* The Python decided this by `getattr(self.focus, "on_enter")
        // or isinstance(self.focus, TextArea)`; the boolean return is the same
        // decision, made by the widget that actually knows.
        //
        // The click is SYNTHESISED as an event rather than delivered as a
        // press-and-release, because that is what the Python's `b.on_click(b)`
        // was: the action, not the gesture. A pressed-looking button would then
        // need un-pressing, and nothing releases it.
        if k == Key::Enter {
            if let Some(bid) = self.find_button(win, true, &[]) {
                ev.push(Event::new(bid, EventKind::Clicked));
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
    use std::any::Any;

    use crate::app::Ui;
    use crate::raster::assert_golden;
    use crate::surface::Surface;
    use crate::widgets::{Base, Label, Light, MenuIcon, TextField};

    /// Where this round's picture artifacts are written: the workspace's own
    /// `target/artifacts/`, beside `target/golden/`.
    fn artifact_path(name: &str) -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("target")
            .join("artifacts")
            .join(name)
    }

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

    fn wheeled(d: &WindowSet, win: WidgetId, id: WidgetId) -> i32 {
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
    //
    // Unchanged in substance: `Window::resize` lost its `&Theme` argument and
    // its numbers are now a CLIENT size rather than a frame size, which is the
    // whole of the edit. The layout arithmetic is the same arithmetic.

    /// Layout 1: a list with a button under it. The list takes the room, the
    /// button rides down with the bottom edge.
    #[test]
    fn reflow_main_list_grows_and_the_row_below_moves_down() {
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "L1");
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
        w.resize(360, 260);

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
        let mut w = Window::new(1, Rect::new(0, 0, 400, 240), "L2");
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

        w.resize(500, 300);
        assert_eq!(rect_of(&w, 11).x, 310 + 100);

        // Back down, and past the minimum: `resize` clamps, and reflow must
        // still measure from the ORIGINAL layout, not from the last drag.
        // 50 and not 100: `min_h` is 90, so a height of 100 would not clamp
        // and the test would silently stop testing the clamp.
        w.resize(50, 50);
        assert_eq!(w.rect().w, w.min_w);
        assert_eq!(w.rect().h, w.min_h);
        assert_eq!(rect_of(&w, 11).x, 310 + (w.min_w - 400));
        assert_eq!(rect_of(&w, 10).w, 300 + (w.min_w - 400));
    }

    /// Layout 3: a window with no list and no text box at all — a dialog. There
    /// is no main area, so nothing moves and nothing grows.
    #[test]
    fn reflow_without_a_main_area_moves_nothing() {
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "L3");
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
        w.resize(600, 500);
        assert_eq!(rect_of(&w, 10), Rect::new(4, 4, 100, 20));
        assert_eq!(rect_of(&w, 11), Rect::new(4, 40, 100, 20));
    }

    /// A row below the main area whose right edge lines up with it grows with
    /// it — the "as wide as it is" clause, which is the only one that calls
    /// `on_stretch` on a non-main child.
    #[test]
    fn reflow_grows_a_row_as_wide_as_the_main_area() {
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "L4");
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
        w.resize(340, 200);
        assert_eq!(rect_of(&w, 11).w, 290 + 40);
        assert_eq!(stretched(&w, 11), (40, 0));
    }

    /// The content panel fills the client area exactly, with no inset for a
    /// title bar that no longer exists — and every child keeps the coordinates
    /// it was declared with, which is what makes the fold from frame sizes to
    /// client sizes purely arithmetic.
    #[test]
    fn the_content_panel_is_the_whole_client_area() {
        let mut w = Window::new(1, Rect::new(30, 40, 300, 200), "C");
        assert_eq!(w.content.base().rect, Rect::new(0, 0, 300, 200));
        w.content_mut()
            .base_mut()
            .add(Box::new(Label::new(9, Point::new(8, 8), "hi")));
        w.resize(400, 260);
        assert_eq!(w.content.base().rect, Rect::new(0, 0, 400, 260));
        assert_eq!(rect_of(&w, 9), Rect::new(8, 8, 0, 14));
    }

    #[test]
    fn window_menu_offers_only_what_the_window_supports() {
        // Maximize is the platform's now, so a window that can neither be
        // closed nor docked has no window menu at all — where it used to offer
        // a lone "Maximize".
        let w = Window::new(1, Rect::new(0, 0, 300, 200), "W")
            .closable(false)
            .minimizable(false);
        assert!(w.window_menu().is_empty());

        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "W").maximizable(false);
        w.extra_menu
            .push(MenuItem::new("Clear Text", menu_action::APP_BASE));
        let items = w.window_menu();
        assert_eq!(items[0].label, "Clear Text");
        assert!(items[1].is_separator());
        let actions: Vec<u32> = items[2..].iter().map(|i| i.action).collect();
        assert_eq!(actions, vec![menu_action::MINIMIZE, menu_action::CLOSE]);
    }

    // --- the window set ----------------------------------------------------

    fn desk() -> (WindowSet, Theme) {
        (WindowSet::new(640, 480), Theme::default())
    }

    fn ctx<'a>(th: &'a Theme, now: f64) -> Ctx<'a> {
        Ctx { theme: th, now }
    }

    /// Was `z_order_and_activation`, which asserted that raising a window moved
    /// it up a pile this crate kept. There is no pile — the window manager owns
    /// stacking — so what survives is the half that was always the real claim:
    /// activation follows what the platform says, and `raise_window` asks the
    /// platform for it.
    #[test]
    fn activation_follows_the_os_focus() {
        let (mut d, _th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 200, 120), "a"));
        d.add_window(Window::new(2, Rect::new(220, 0, 200, 120), "b"));
        assert_eq!(d.active_window(), Some(2), "the newest window has it");

        // The platform says the pointer went somewhere else.
        d.set_active(Some(1), &mut ev);
        assert_eq!(d.active_window(), Some(1));
        assert!(ev
            .iter()
            .any(|e| e.kind == EventKind::WindowActivated && e.id == 1));

        // And an application raise is a REQUEST to the platform, taken exactly
        // once.
        let _ = d.take_raises();
        ev.clear();
        d.raise_window(2, &mut ev);
        assert_eq!(d.take_raises(), vec![2]);
        assert!(d.take_raises().is_empty());
        assert_eq!(d.active_window(), Some(2));
    }

    /// Was `dragging_a_title_bar_moves_the_window_and_the_grip_resizes_it`. The
    /// gesture is the window manager's; the LAYOUT claim it was really making —
    /// that a resize reflows the content and says so — is what survives, and it
    /// is now driven the way the platform drives it.
    #[test]
    fn os_resized_reflows_and_reports() {
        let (mut d, _th) = desk();
        let mut ev = Vec::new();
        let mut w = Window::new(1, Rect::new(40, 40, 300, 200), "w");
        w.content_mut().base_mut().add(Box::new(Stub::new(
            10,
            Rect::new(4, 4, 290, 150),
            Role::List,
        )));
        d.add_window(w);

        d.os_moved(1, 90, 90);
        assert_eq!(d.window(1).unwrap().rect().x, 90);
        assert_eq!(d.window(1).unwrap().rect().y, 90);

        d.os_resized(1, 360, 240, &mut ev);
        assert_eq!(d.window(1).unwrap().rect().w, 360);
        assert_eq!(rect_of(d.window(1).unwrap(), 10), Rect::new(4, 4, 350, 190));
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowResized));

        // A resize to the size it already is says nothing at all: the platform
        // repeats itself, and a `WindowResized` per repeat is a relayout per
        // repeat.
        ev.clear();
        d.os_resized(1, 360, 240, &mut ev);
        assert!(ev.is_empty());
    }

    /// Was `double_click_on_the_title_bar_docks_and_the_dock_restores`. There is
    /// no title bar to double-click, so the gesture is the window menu's
    /// "Minimize To Dock"; the Dock itself is unchanged and is still what the
    /// vendor has (`KDX Dock` is in its own window list).
    #[test]
    fn the_window_menu_docks_and_the_dock_restores() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(7, Rect::new(40, 40, 300, 200), "Chat"));

        // A second-click on the window's own body offers the window menu.
        d.on_mouse_down(
            7,
            Point::new(100, 100),
            MouseButton::Secondary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(d.menu_open());
        let n = d
            .window(7)
            .unwrap()
            .window_menu()
            .iter()
            .position(|i| i.action == menu_action::MINIMIZE)
            .unwrap();
        let y = menu_row_y(&d, &th, n);
        d.popup_mouse_down(Point::new(10, y), MouseButton::Primary, &ctx(&th, 0.0), &mut ev);

        assert!(!d.window(7).unwrap().visible(), "the window is hidden");
        assert_eq!(d.docked().count(), 1);
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowMinimized));
        let dock = d.window(DOCK_WINDOW_ID).expect("a Dock appeared");
        let br = dock.content.base().children[0].base().rect;
        let btn = Point::new(br.x + 5, br.y + 5);

        ev.clear();
        d.on_mouse_down(
            DOCK_WINDOW_ID,
            btn,
            MouseButton::Primary,
            &ctx(&th, 1.0),
            &mut ev,
        );
        d.on_mouse_up(
            DOCK_WINDOW_ID,
            btn,
            MouseButton::Primary,
            &ctx(&th, 1.0),
            &mut ev,
        );
        assert!(d.window(7).unwrap().visible(), "restored");
        assert!(
            d.window(DOCK_WINDOW_ID).is_none(),
            "the empty Dock goes away"
        );
        // The Dock's own button must never reach the application.
        assert!(!ev.iter().any(|e| e.id >= DOCK_BUTTON_BASE));
        assert!(ev.iter().any(|e| e.kind == EventKind::WindowRestored));
    }

    /// The middle of menu row `n`, exactly, in the POPUP's own coordinates.
    ///
    /// Menu rows are NOT uniform — a separator is `Menu::SEP_H` tall and a
    /// command is `theme.row_h` — so a test that multiplies by a row height
    /// lands on the wrong command as soon as a menu grows a separator. Those two
    /// constants are private to `widgets.rs`; they are repeated here rather than
    /// widened, and if they ever change this fails loudly, which is the right
    /// way round.
    fn menu_row_y(d: &WindowSet, th: &Theme, n: usize) -> i32 {
        const PAD: i32 = 4;
        const SEP_H: i32 = 5;
        let m = &d.popup.as_ref().expect("a menu is open").menu;
        let mut y = PAD;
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
        d.add_window(Window::new(1, Rect::new(20, 20, 300, 200), "w"));
        d.open_menu(
            1,
            Point::new(100, 100),
            vec![
                MenuItem::new("Get Info", menu_action::APP_BASE),
                MenuItem::separator(),
                MenuItem::new("Send Message", menu_action::APP_BASE + 1),
                MenuItem::new("Kick", menu_action::APP_BASE + 2).disabled(),
            ],
        );

        // A separator is not a command: clicking one does nothing at all, and in
        // particular does not close the menu.
        d.popup_mouse_down(
            Point::new(10, menu_row_y(&d, &th, 1)),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(ev.is_empty() && d.menu_open());

        // Nor is a disabled item.
        d.popup_mouse_down(
            Point::new(10, menu_row_y(&d, &th, 3)),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(ev.is_empty() && d.menu_open());

        let y = menu_row_y(&d, &th, 2);
        d.popup_mouse_down(
            Point::new(10, y),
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

    /// The window menu's own commands are acted on by the set and taken out of
    /// the stream, so the application never sees a number it did not issue.
    #[test]
    fn window_menu_actions_never_reach_the_application() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(3, Rect::new(20, 20, 300, 200), "w"));

        d.on_mouse_down(
            3,
            Point::new(80, 80),
            MouseButton::Secondary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(d.menu_open());
        assert_eq!(d.popup.as_ref().unwrap().win_owner, Some(3));

        // [Minimize To Dock, Close Window]
        let items = d.window(3).unwrap().window_menu();
        let n = items
            .iter()
            .position(|i| i.action == menu_action::MINIMIZE)
            .unwrap();
        let y = menu_row_y(&d, &th, n);
        ev.clear();
        d.popup_mouse_down(
            Point::new(10, y),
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
        assert!(!d.window(3).unwrap().visible() && d.docked().count() == 1);
    }

    /// Second-click with nothing offering commands falls back to the window
    /// menu — *"It can also be displayed by second-clicking anywhere in the
    /// title bar."* We have no title bar, so anywhere in the window is where
    /// that gesture went.
    #[test]
    fn second_click_falls_back_to_the_window_menu() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(20, 20, 300, 200), "w"));
        d.on_mouse_down(
            1,
            Point::new(100, 100),
            MouseButton::Secondary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(d.menu_open());
        assert_eq!(d.popup.as_ref().unwrap().win_owner, Some(1));
        // And it is placed where the click was, in the OWNER's coordinates.
        assert_eq!(d.popup_at(), Some(Point::new(100, 100)));
    }

    /// A menu is clamped so that all of it is on the screen, measured against
    /// the screen and not against the window it was opened from — because it is
    /// not inside that window any more.
    #[test]
    fn a_menu_near_the_edge_is_pulled_back_onto_the_screen() {
        let (mut d, th) = desk();
        let mut s = crate::raster::NullSurface::new(1.0);
        d.add_window(Window::new(1, Rect::new(500, 400, 120, 70), "w"));
        d.open_menu(
            1,
            Point::new(100, 60),
            vec![MenuItem::new("Disconnect From Server", menu_action::APP_BASE)],
        );
        d.measure_popup(&mut s, &ctx(&th, 0.0));
        let (w, h) = d.popup_size().unwrap();
        let at = d.popup_origin().unwrap();
        assert!(at.x + w <= 640, "{at:?} + {w} ran off the right edge");
        assert!(at.y + h <= 480, "{at:?} + {h} ran off the bottom");
        assert!(at.x >= 0 && at.y >= 0);
    }

    #[test]
    fn escape_then_enter_find_the_right_buttons() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "w");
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

        d.on_key(1, Key::Enter, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert_eq!(ev, vec![Event::new(10, EventKind::Clicked)]);

        ev.clear();
        d.on_key(1, Key::Escape, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert_eq!(ev, vec![Event::new(11, EventKind::Clicked)]);
    }

    /// A focused field that handles Return itself stops the fall-through; one
    /// that does not lets it past. The Python decided this with `getattr` and
    /// `isinstance`; here the widget says so by returning true.
    #[test]
    fn enter_falls_through_only_when_nobody_consumed_it() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "w");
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
        d.on_key(1, Key::Enter, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert!(!ev.contains(&Event::new(10, EventKind::Clicked)));

        ev.clear();
        d.set_focus(Some(21));
        d.on_key(1, Key::Enter, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert!(ev.contains(&Event::new(10, EventKind::Clicked)));
    }

    /// Focus is PER WINDOW, and that is forced by the platform: keys arrive
    /// with the window they were typed into, so a focus shared between windows
    /// would deliver a keystroke to a window that is not receiving any.
    #[test]
    fn focus_is_per_window_and_keys_go_to_the_window_they_arrived_in() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        for id in [1u32, 2] {
            let mut w = Window::new(id, Rect::new(0, 0, 300, 200), "w");
            w.content_mut().base_mut().add(Box::new(TextField::new(
                id * 10,
                Point::new(10, 10),
                200,
                &th,
            )));
            d.add_window(w);
        }
        d.set_focus(Some(10));
        d.set_focus(Some(20));
        assert_eq!(d.window(1).unwrap().focus(), Some(10), "window 1 kept its own");
        assert_eq!(d.window(2).unwrap().focus(), Some(20));

        // A key in window 1 reaches window 1's field, whatever window 2 thinks.
        d.on_key(1, Key::Char, Some('x'), Mods::default(), &ctx(&th, 0.0), &mut ev);
        let f = find(&d.window(1).unwrap().content, 10)
            .and_then(|w| w.as_any().downcast_ref::<TextField>())
            .unwrap();
        assert_eq!(f.value(), "x");
        let g = find(&d.window(2).unwrap().content, 20)
            .and_then(|w| w.as_any().downcast_ref::<TextField>())
            .unwrap();
        assert_eq!(g.value(), "");
    }

    #[test]
    fn f1_lists_the_windows_and_picking_one_raises_it() {
        let (mut d, th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 200, 120), "first"));
        d.add_window(Window::new(2, Rect::new(220, 0, 200, 120), "second"));
        d.on_key(2, Key::F1, None, Mods::default(), &ctx(&th, 0.0), &mut ev);
        assert!(d.menu_open());
        // Listed newest first, so "first" is the second row.
        assert_eq!(
            d.popup
                .as_ref()
                .unwrap()
                .menu
                .items()
                .iter()
                .map(|i| i.label.as_str())
                .collect::<Vec<_>>(),
            vec!["second", "first"]
        );
        let y = menu_row_y(&d, &th, 1);
        ev.clear();
        let _ = d.take_raises();
        d.popup_mouse_down(
            Point::new(10, y),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(d.active_window(), Some(1));
        assert_eq!(d.take_raises(), vec![1], "and the platform is asked");
        assert!(!ev
            .iter()
            .any(|e| matches!(e.kind, EventKind::MenuPicked(_))));
    }

    /// A window whose top you cannot reach is a window you cannot move.
    ///
    /// Was `set_size_brings_windows_back_on_screen`, and it is the same clamp:
    /// the one piece of the dying `Desktop::set_size` worth keeping, because it
    /// is what makes the off-screen rule testable with no display.
    #[test]
    fn set_screen_brings_windows_back_on_screen() {
        let (mut d, _th) = desk();
        d.add_window(Window::new(1, Rect::new(500, 400, 300, 200), "w"));
        d.set_screen(320, 240);
        let r = d.window(1).unwrap().rect();
        assert!(r.x <= 320 - 60 && r.y <= 240 - 20);
        assert!(r.x >= 0 && r.y >= 0);
        assert!(r.w <= 320 && r.h <= 240);
    }

    /// Closing or docking the active window must hand the keyboard on, or
    /// nothing is active while `active_window` still hands somebody the
    /// keyboard.
    #[test]
    fn activation_is_handed_on_when_the_active_window_goes_away() {
        let (mut d, _th) = desk();
        let mut ev = Vec::new();
        d.add_window(Window::new(1, Rect::new(0, 0, 200, 120), "a"));
        d.add_window(Window::new(2, Rect::new(0, 0, 200, 120), "b"));
        assert_eq!(d.active_window(), Some(2));

        d.close_window(2, &mut ev);
        assert_eq!(d.active_window(), Some(1));
        assert!(ev.contains(&Event::new(1, EventKind::WindowActivated)));

        // Docking the last one leaves the Dock itself, which is a window like
        // any other and is what the platform will hand the keyboard to.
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
        let mut w = Window::new(1, Rect::new(0, 0, 300, 200), "w");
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
        d.on_wheel(1, Point::new(40, 40), 3, &ctx(&th, 0.0), &mut ev);
        assert_eq!(wheeled(&d, 1, 11), 0);
        assert_eq!(wheeled(&d, 1, 10), 3);

        // Over the one that takes it: the parent never sees it.
        d.on_wheel(1, Point::new(40, 100), -3, &ctx(&th, 0.0), &mut ev);
        assert_eq!(wheeled(&d, 1, 12), -3);
        assert_eq!(wheeled(&d, 1, 10), 3, "unchanged");
    }

    /// THE REGRESSION TEST for the bug the whole redraw model exists to
    /// prevent: something that animates must ask for the frame AFTER the one it
    /// was just drawn in.
    ///
    /// It used to be a flashing title bar, counted in frames. There is no title
    /// bar, so the animation is an indicator lamp inside the content, counted in
    /// seconds — but the claim is the one that mattered all along: **the
    /// decision to draw is made before drawing, and a draw is the only thing
    /// that clears `dirty`.**
    #[test]
    fn something_animating_keeps_asking_for_frames_after_a_draw() {
        let mut ui = Ui::new(200, 120);
        ui.set_clock(Some(0.0));
        let mut w = Window::new(1, Rect::new(0, 0, 180, 100), "w");
        let mut lamp = Light::new(9, Point::new(10, 10), 15);
        lamp.set_alert(true);
        w.content_mut().base_mut().add(Box::new(lamp));
        ui.windows_mut().add_window(w);

        // 0.4 s a frame, and the number is not arbitrary: `Light::RATE` is 2.5
        // phase changes a second, so 0.4 s is exactly one phase and every frame
        // below lands on the other half from the one before it. Half a second a
        // frame does NOT — 1.5 s and 2.0 s are both phase 1 — and a test that
        // used it would pass four times and then fail, which is how this
        // comment came to be here.
        for i in 0..8 {
            ui.set_clock(Some(i as f64 * 0.4));
            assert!(
                ui.needs_redraw(1),
                "frame {i}: something animating must ask for the next frame"
            );
            ui.render_window(1, None);
            assert!(
                !ui.windows().window(1).unwrap().dirty(),
                "frame {i}: draw is the only thing that clears dirty"
            );
        }
        // Same instant, already drawn: nothing is out of date.
        assert!(!ui.needs_redraw(1));
    }

    /// The other half of that model: `dirty` alone, with no animation at all.
    #[test]
    fn dirty_is_cleared_by_drawing_and_by_nothing_else() {
        let mut ui = Ui::new(120, 80);
        ui.set_clock(Some(0.0));
        ui.windows_mut()
            .add_window(Window::new(1, Rect::new(0, 0, 100, 60), "w"));
        assert!(ui.needs_redraw(1));
        ui.render_window(1, None);
        assert!(!ui.needs_redraw(1));
        ui.windows_mut().mark_dirty();
        assert!(ui.needs_redraw(1));
    }

    // --- the round's artifact ---------------------------------------------

    /// The whole client on one contact sheet, drawn headless: four windows at
    /// their own places on the screen, an open popup menu, and the Dock.
    ///
    /// **This is not how the client draws.** Each of these windows is presented
    /// to the platform on its own, with the platform's own frame around it; this
    /// picture exists so that one image can be looked at instead of eight. Which
    /// is why it has no title bars in it: they are not ours to draw any more.
    #[test]
    fn golden_sheet() {
        let mut ui = Ui::new(640, 460);
        ui.set_clock(Some(0.0));
        let th = ui.theme().clone();
        let mut ev = Vec::new();

        // A file browser at the back.
        let mut back = Window::new(1, Rect::new(8, 8, 240, 150), "Files @ kdx.example.org:10999");
        back.content_mut().base_mut().add(Box::new(Stub::new(
            100,
            Rect::new(4, 24, 232, 120),
            Role::List,
        )));
        back.content_mut().base_mut().add(Box::new(Label::new(
            101,
            Point::new(10, 12),
            "3 items, 1.4 MB",
        )));
        ui.windows_mut().add_window(back);

        // A window asking for attention. The platform flashes a taskbar entry
        // for it now; the flag is all this crate keeps.
        let mut flashing = Window::new(2, Rect::new(14, 290, 250, 150), "KDX Private Messages");
        flashing.content_mut().base_mut().add(Box::new(Label::new(
            20,
            Point::new(10, 24),
            "tim: are you there?",
        )));
        flashing.content_mut().base_mut().add(Box::new(
            Button::new(21, Point::new(10, 96), 90, "Reply", &th).default(true),
        ));
        ui.windows_mut().add_window(flashing);

        // A window that will be minimized, so the Dock has something in it.
        ui.windows_mut().add_window(Window::new(
            3,
            Rect::new(300, 60, 200, 110),
            "KDX File Transfers",
        ));
        ui.windows_mut().minimize(3, &mut ev);
        // The Dock places itself at (20, screen_h - 200); moved here only so
        // that this one picture can show it, the messages window and the popup
        // at once.
        if let Some(dock) = ui.windows_mut().window_mut(DOCK_WINDOW_ID) {
            dock.move_to(285, 385);
        }

        // The active window, with a field and a button.
        let mut front = Window::new(4, Rect::new(250, 120, 320, 180), "Chat: kdx.example.org:10999");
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
        ui.windows_mut().add_window(front);
        ui.windows_mut().request_attention(2);

        // And a context menu, opened where a second-click would have — in the
        // chat window's own client coordinates.
        ui.windows_mut().open_menu(
            4,
            Point::new(35, 178),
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
        let path = artifact_path("sheet.png");
        let buf = ui.render_sheet(Some(&path));
        assert_golden("sheet", &buf, 0x8851_fc96_75e6_a136);
    }
}
