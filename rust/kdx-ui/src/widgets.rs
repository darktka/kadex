//! The widget set — drawn entirely by us, no toolkit widgets involved.
//!
//! A port of `impl/kdxui/widgets.py`. Coordinates are relative to the parent;
//! [`Widget::paint`] receives this widget's own *absolute* origin, and every
//! input method receives the *parent's* absolute origin, which is the one thing
//! a widget needs to work out where it is. Hit-testing and keyboard focus are
//! ours too, which is what lets the look be whatever the theme says.
//!
//! The two big data views — `ListView` and `TextArea` — live in [`crate::list`],
//! and the window frame and desktop in [`crate::window`]. What is here is the
//! trait every one of them implements, the vocabulary they speak, and the nine
//! small controls: [`Panel`], [`Label`], [`Button`], [`TextField`], [`Icon`],
//! [`CheckBox`], [`Scrollbar`], [`Menu`] (built from [`MenuItem`]s) and
//! [`Light`].
//!
//! # Four divergences from the Python, all deliberate
//!
//! A reader six months from now must be able to tell a ported decision from a
//! new one, so the new ones are named here rather than left to be discovered:
//!
//! 1. **Events replace callbacks.** The Python wires widgets with closures —
//!    `Button(on_click=lambda b: ...)`, `ListView(on_activate=…)` — and every
//!    one of those closures captures the desktop and then mutates it. In Rust
//!    that is a borrow of the thing that owns the widget, taken from inside the
//!    widget, and it does not work. The ways around it (`Rc<RefCell<_>>`
//!    everywhere, or a channel per widget) are worse than the alternative, so
//!    widgets append [`Event`]s to a `&mut Vec<Event>` and the application
//!    interprets them. Nothing here decides what a click *means*.
//! 2. **No `THEME` global.** `theme.py::set_theme` exists only to work around
//!    Python binding the object at import time. A `&Theme` travels in the
//!    per-frame [`Ctx`] instead, which is also what lets a golden test render
//!    one widget under two palettes with no global state to reset between them.
//! 3. **`Ctx::now` replaces `time.time()`.** `Light` asked the clock from
//!    inside itself, which made its two phases untestable without sleeping. One
//!    timestamp for the whole frame also means two widgets can never disagree
//!    about what time it is mid-draw.
//! 4. **`role()` replaces three `isinstance` sites.** `Window.reflow`'s main
//!    area, `Desktop._main_list` and `Desktop._find_button` each sniffed types;
//!    one method answers all three, and a widget the toolkit has never heard of
//!    can answer it too.
//!
//! # Two fixes to the Python, both found by looking at a screen
//!
//! * **The menu glyphs were malformed.** `MENU_ICONS` stored each 9×5 picture
//!   as a space-separated string that `_menu_glyph` chunked by 9; seven of the
//!   eleven had rows that were not nine characters long, so the chunking slid
//!   every later row sideways and truncated the glyph. Nobody noticed because a
//!   9×5 glyph at that size looks like noise either way. Here they are
//!   `[[u8; 9]; 5]` arrays, a width the compiler checks, and the ragged seven
//!   are redrawn. See [`MENU_ICON_ROWS`].
//! * **`CheckBox` did not clip its label.** Every other text-in-a-box in the
//!   Python learned to ellipsise after somebody reported text running out of
//!   its widget; the check box never did, and at its default 170 px a Folder
//!   Access privilege name simply ran on. It goes through [`fit_text`] now.

use std::rc::Rc;

use crate::surface::{Anchor, IndexedImage, Point, Rect, Surface};
use crate::theme::{Color, FontSpec, Theme};

// --- identity, context and the input vocabulary ----------------------------

/// How close two clicks must be to count as one double-click.
///
/// The Python used 0.45 s in `ListView` and 0.4 s in `Desktop`; one constant
/// for both is a deliberate one-line divergence — two numbers for one gesture
/// is how a double-click on a title bar comes to feel different from a
/// double-click on a row.
pub const DOUBLE_CLICK_S: f64 = 0.45;

/// A widget's identity, assigned by whoever builds the tree.
///
/// The application slice picks these — `USER_LIST`, `SEND_BUTTON` — and every
/// [`Event`] carries one back, which is what replaces holding a reference to
/// the widget that fired.
pub type WidgetId = u32;

/// Everything every widget has.
///
/// Composition, because Rust has no inheritance: these are `widgets.py`'s
/// `Widget.__init__` fields in one struct, and every widget in the crate holds
/// one as its first field.
pub struct Base {
    pub id: WidgetId,
    /// Relative to the parent's origin. `widgets.py`'s whole coordinate model:
    /// a widget never knows where it is on screen, only where it is inside its
    /// parent, and the absolute origin is passed down at draw and input time.
    pub rect: Rect,
    pub visible: bool,
    pub enabled: bool,
    pub children: Vec<Box<dyn Widget>>,
}

impl Base {
    pub fn new(id: WidgetId, rect: Rect) -> Base {
        Base {
            id,
            rect,
            visible: true,
            enabled: true,
            children: Vec::new(),
        }
    }

    /// Add a child and return its id, so a builder can keep the handle without
    /// keeping the widget — `widgets.py::Widget.add`, which returned the child.
    pub fn add(&mut self, child: Box<dyn Widget>) -> WidgetId {
        let id = child.base().id;
        self.children.push(child);
        id
    }
}

/// One frame's worth of shared state, passed to painting *and* to input.
///
/// `theme` replaces the Python's `THEME` global. `now` is seconds since the app
/// started, monotonic, and it is an `f64` rather than an `Instant` for one
/// reason that matters more than elegance: `Instant` has no constructor, so a
/// golden test could not pin the phase of a blinking lamp or a flashing title
/// bar. One timestamp for the whole frame, so two widgets can never disagree
/// about what time it is mid-draw.
#[derive(Clone, Copy)]
pub struct Ctx<'a> {
    pub theme: &'a Theme,
    pub now: f64,
}

/// What a widget *is*, for the three places the Python asked `isinstance`.
///
/// `Role::List | Role::TextBox` is `Window.reflow`'s "main area" test;
/// `Role::List` alone is `Desktop._main_list`; `Role::Button` is
/// `Desktop._find_button`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Plain,
    List,
    TextBox,
    Button,
}

/// 1 / 2 / 3 in the Python.
///
/// Haxial calls the right-hand one a "second-click", because the Mac mouse of
/// the day had one button; the middle button and the Mac's control-click both
/// arrive here as [`MouseButton::Secondary`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MouseButton {
    Primary,
    Middle,
    Secondary,
}

/// Our own key vocabulary, so nothing below `app.rs` knows winit exists — the
/// same reason `widgets.py` speaks Tk keysyms and nothing else does.
///
/// [`Key::Enter`] covers both `Return` and `KP_Enter`. The Python distinguishes
/// them in exactly one place, `Desktop.on_key`'s final `if keysym == "Return"`,
/// and reading the surrounding code that looks like an oversight rather than a
/// decision, since every other site lists both. Collapsed, deliberately.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Key {
    /// A printable character arrived; it is in the `ch: Option<char>` argument.
    /// The Python's test is `char.isprintable()`; ours is `!c.is_control()`.
    Char,
    Backspace,
    Delete,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Escape,
    Tab,
    Space,
    F1,
}

/// Modifier state.
///
/// This replaces `app.py`'s five separate Tk bindings — `<Alt-Return>`,
/// `<Command-Return>`, `<Option-Return>`, `<Control-Return>`, `<Shift-Return>`,
/// each wrapped in a `try` because "not every binding exists everywhere".
/// [`Key::Enter`] with any of alt/meta/ctrl/shift is the newline gesture.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub struct Mods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

impl Mods {
    /// Any modifier at all — the alt-Return / command-Return test, in one place
    /// so the five bindings stay one decision.
    pub fn any(self) -> bool {
        self.shift || self.ctrl || self.alt || self.meta
    }
}

// --- events ----------------------------------------------------------------

/// Something a widget did, for the application to interpret.
#[derive(Clone, PartialEq, Debug)]
pub struct Event {
    pub id: WidgetId,
    pub kind: EventKind,
}

impl Event {
    pub fn new(id: WidgetId, kind: EventKind) -> Event {
        Event { id, kind }
    }
}

#[derive(Clone, PartialEq, Debug)]
pub enum EventKind {
    /// [`Button`] released inside itself after a press.
    Clicked,
    /// [`CheckBox`] toggled; carries the new state.
    Toggled(bool),
    /// Return in a [`TextField`] that submits on enter, or in a `TextArea` in
    /// submit-on-enter mode.
    Submitted,
    /// The content of a field or a text area was edited.
    TextChanged,
    /// A click or an arrow key changed the selection.
    ///
    /// Sorting and filtering change WHICH rows are drawn and in what order,
    /// never the row list itself: callers index their own data by row number,
    /// so **every index that leaves this widget is an index into `rows` as it
    /// was given to us** (`widgets.py::ListView`, verbatim, because getting
    /// this wrong means acting on the wrong user).
    Selected(usize),
    /// Double-click, or Return on a row: descend into a folder, download a
    /// file, open a conversation. Same index convention as [`EventKind::Selected`].
    Activated(usize),
    /// Second-click on a list. The application answers with `Desktop::open_menu`.
    ContextRequested {
        row: Option<usize>,
        at: Point,
    },
    /// [`Scrollbar`] moved; carries the new top row.
    Scrolled(i32),
    /// A text area's wrapped row count changed — for a box that grows with its
    /// content.
    Grew(usize),
    /// The picked [`MenuItem`]'s `action`.
    MenuPicked(u32),
    WindowActivated,
    WindowClosed,
    WindowMinimized,
    WindowRestored,
    WindowResized,
}

// --- the trait -------------------------------------------------------------

/// Everything the toolkit draws and everything it can be clicked on.
///
/// Object-safe on purpose: a parent holds `Box<dyn Widget>` children and the
/// backend takes `&mut dyn Surface`, so there is one code path through the
/// whole toolkit and no monomorphisation per widget or per backend.
pub trait Widget: std::any::Any {
    fn base(&self) -> &Base;
    fn base_mut(&mut self) -> &mut Base;

    /// Paint SELF at `at`, which is this widget's own ABSOLUTE origin.
    ///
    /// `widgets.py`: `paint(self, s, x, y)` where `x, y = ox + self.x, oy + self.y`.
    /// Children are painted by [`draw_tree`], not from here.
    ///
    /// `&mut self` on purpose: `TextArea` computes its soft-wrap segments here
    /// and reads them from `on_key`; `ListView` syncs its scrollbar here;
    /// [`TextField`] scrolls its view here, because that needs a `Surface` to
    /// measure with and this is the only method that has one. That is the
    /// Python's structure and it carries an ordering dependency with it —
    /// **input arriving before the first paint must not assume the cache
    /// exists**, and every widget that caches in paint guards for it, as
    /// `TextArea.on_mouse_down` does with `if not segs`.
    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx);

    /// Where a point lands. `origin` is the ABSOLUTE origin of this widget's
    /// PARENT.
    ///
    /// Default: the deepest visible child that claims it, else self, else
    /// `None`. Override to swallow (a window's chrome) or to pass through
    /// ([`Light`] returns `None` so a click reaches the button underneath).
    fn hit(&self, p: Point, origin: Point, th: &Theme) -> Option<WidgetId> {
        hit_base(self.base(), p, origin, th)
    }

    fn on_mouse_down(
        &mut self,
        _p: Point,
        _origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        _ev: &mut Vec<Event>,
    ) {
    }

    fn on_mouse_up(
        &mut self,
        _p: Point,
        _origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        _ev: &mut Vec<Event>,
    ) {
    }

    fn on_mouse_move(&mut self, _p: Point, _origin: Point, _cx: &Ctx, _ev: &mut Vec<Event>) {}

    /// `rows` is in list rows; negative scrolls up. True if it was wanted, so
    /// [`route_wheel`] knows whether to keep bubbling outwards.
    fn on_wheel(&mut self, _rows: i32, _cx: &Ctx, _ev: &mut Vec<Event>) -> bool {
        false
    }

    /// The horizontal sibling of [`Widget::on_wheel`] — `notches` in wheel
    /// steps, negative scrolls left. Only [`crate::list::ListView`] overrides
    /// it; everything else lets a Shift+wheel bubble past.
    fn on_wheel_h(&mut self, _notches: i32, _cx: &Ctx, _ev: &mut Vec<Event>) -> bool {
        false
    }

    /// True if consumed.
    ///
    /// This replaces the Python's `isinstance` sniffing in `Desktop.on_key`: a
    /// widget that handles Return says so, and the Desktop only falls through
    /// to the window's default button when nobody did. That is exactly the case
    /// the Haxial documentation describes — *"If you pressed the main
    /// Enter/Return key and it did nothing, it is probably because the window
    /// is allowing new lines to be typed into text boxes."*
    fn on_key(
        &mut self,
        _k: Key,
        _ch: Option<char>,
        _m: Mods,
        _cx: &Ctx,
        _ev: &mut Vec<Event>,
    ) -> bool {
        false
    }

    fn on_focus(&mut self, _gained: bool) {}

    fn focusable(&self) -> bool {
        false
    }

    /// alt-Return / command-Return: a new line inside a box whose plain Return
    /// sends. Returns whether anything happened.
    ///
    /// In the Python this sits, wrongly, on the base `Widget` class
    /// (`widgets.py:65`), wedged between `on_mouse_move` and `on_key` and
    /// referring to `self.lines`, `self.cx` and `self.on_grow` — so it only
    /// ever worked on a `TextArea` and raised `AttributeError` on anything
    /// else. Here the base answer is "nothing happened".
    fn insert_newline(&mut self) -> bool {
        false
    }

    fn role(&self) -> Role {
        Role::Plain
    }

    /// The window frame changed size and this widget grew by `(dw, dh)`.
    ///
    /// `ListView` overrides it — `window.py::_stretch_list`, which moves the
    /// scrollbar to the new right edge and grows the last column.
    fn on_stretch(&mut self, _dw: i32, _dh: i32) {}

    /// Whether what is ON SCREEN has gone stale — asked once a frame, before
    /// drawing.
    ///
    /// Deliberately not "am I animating": a redraw here costs a redraw of the
    /// whole desktop, so the indicator lamp asks for one when it changes
    /// colour, five times a second, rather than on all thirty frames.
    fn stale(&self, _now: f64) -> bool {
        false
    }

    /// Apply `f` to every colour this widget STORES, as opposed to reads from
    /// the theme each frame. See `theme::retheme`. Default: nothing stored,
    /// nothing to do.
    fn remap_colors(&mut self, _f: &dyn Fn(Color) -> Color) {}

    /// Give a popup a chance to size itself against real font metrics before it
    /// is placed. Default: nothing. [`Menu`] overrides it.
    fn measure(&mut self, _s: &mut dyn Surface, _cx: &Ctx) {}

    fn as_any(&self) -> &dyn std::any::Any;
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any;
}

/// The four methods every widget implements identically.
///
/// A macro rather than a blanket impl because a blanket impl of four methods on
/// a trait that also has twenty defaults would stop any widget overriding them,
/// and `as_any` in particular has to name the concrete type to be useful.
macro_rules! widget_boilerplate {
    () => {
        fn base(&self) -> &Base {
            &self.base
        }
        fn base_mut(&mut self) -> &mut Base {
            &mut self.base
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    };
}

// --- tree walks ------------------------------------------------------------
//
// These are free functions, not trait methods, and the reason is worth naming
// so nobody spends an afternoon on it: anything that must return
// `&mut dyn Widget` cannot be a default trait method, because coercing
// `&mut Self` to `&mut dyn Widget` inside the body needs `Self: Sized`, and
// that bound makes the method unavailable on `dyn Widget` — which is the only
// form the tree is ever held in.
//
// The same coercion is why the default `hit` calls `hit_base` (which takes a
// `&Base`) rather than `hit_children` (which takes a `&dyn Widget`). Both exist
// and do the same thing; `hit_children` is the one an override calls, because
// an override *has* a concrete `Self` and the coercion is free there.

/// Self first, then visible children in order — `widgets.py::Widget.draw`.
///
/// Painting order is add order, so a later child draws on top of an earlier
/// one. [`hit_base`] walks the same list backwards for exactly that reason.
pub fn draw_tree(node: &mut dyn Widget, s: &mut dyn Surface, origin: Point, cx: &Ctx) {
    if !node.base().visible {
        return;
    }
    let at = Point::new(origin.x + node.base().rect.x, origin.y + node.base().rect.y);
    node.paint(s, at, cx);
    for c in node.base_mut().children.iter_mut() {
        draw_tree(c.as_mut(), s, at, cx);
    }
}

/// The deepest visible widget containing `p`, else this one, else `None`.
///
/// `origin` is the ABSOLUTE origin of `b`'s parent, so `b.rect.at(origin)` is
/// where this widget actually is.
pub fn hit_base(b: &Base, p: Point, origin: Point, th: &Theme) -> Option<WidgetId> {
    if !b.visible {
        return None;
    }
    let r = b.rect.at(origin);
    if !r.contains(p) {
        return None;
    }
    let mine = Point::new(r.x, r.y);
    // Reversed: later children are drawn on top, so they are hit first.
    for c in b.children.iter().rev() {
        if let Some(id) = c.hit(p, mine, th) {
            return Some(id);
        }
    }
    Some(b.id)
}

/// The default [`Widget::hit`], callable from an override that wants the normal
/// behaviour for part of its area.
pub fn hit_children(node: &dyn Widget, p: Point, origin: Point, th: &Theme) -> Option<WidgetId> {
    hit_base(node.base(), p, origin, th)
}

/// The widget with this id, and its PARENT's absolute origin — which is what
/// every input method wants as its `origin` argument.
///
/// `origin` on the way in is the parent origin of `node` itself, so a caller
/// starting at the root passes `Point::default()`.
pub fn locate_mut(
    node: &mut dyn Widget,
    id: WidgetId,
    origin: Point,
) -> Option<(&mut dyn Widget, Point)> {
    if node.base().id == id {
        return Some((node, origin));
    }
    let at = Point::new(origin.x + node.base().rect.x, origin.y + node.base().rect.y);
    for c in node.base_mut().children.iter_mut() {
        if let Some(found) = locate_mut(c.as_mut(), id, at) {
            return Some(found);
        }
    }
    None
}

pub fn find_mut(node: &mut dyn Widget, id: WidgetId) -> Option<&mut dyn Widget> {
    locate_mut(node, id, Point::default()).map(|(w, _)| w)
}

pub fn find(node: &dyn Widget, id: WidgetId) -> Option<&dyn Widget> {
    if node.base().id == id {
        return Some(node);
    }
    for c in node.base().children.iter() {
        if let Some(found) = find(c.as_ref(), id) {
            return Some(found);
        }
    }
    None
}

/// Typed lookup, for the application slice.
///
/// This is the seam slice 6 actually wants: `widget_mut::<ListView>(win,
/// USER_LIST)?.set_rows(...)`. It is why [`Widget`] requires `Any` and why
/// every widget's `as_any_mut` names its concrete type.
pub fn widget_mut<W: Widget + 'static>(node: &mut dyn Widget, id: WidgetId) -> Option<&mut W> {
    find_mut(node, id)?.as_any_mut().downcast_mut::<W>()
}

/// Offer a wheel notch to the deepest widget under `p`, then to each ancestor
/// in turn until one wants it.
///
/// The Python bubbled up through `target.parent`. There are no parent pointers
/// here — a `Box<dyn Widget>` child cannot hold one without `Rc` — so the
/// bubble happens on the way back OUT of the recursion instead, which reaches
/// the same widgets in the same order.
pub fn route_wheel(
    node: &mut dyn Widget,
    p: Point,
    origin: Point,
    rows: i32,
    cx: &Ctx,
    ev: &mut Vec<Event>,
) -> bool {
    if !node.base().visible {
        return false;
    }
    let r = node.base().rect.at(origin);
    if !r.contains(p) {
        return false;
    }
    let mine = Point::new(r.x, r.y);
    for i in (0..node.base().children.len()).rev() {
        let child = &mut node.base_mut().children[i];
        if route_wheel(child.as_mut(), p, mine, rows, cx, ev) {
            return true;
        }
    }
    node.on_wheel(rows, cx, ev)
}

/// The horizontal twin of [`route_wheel`]: the same visible/contains descent,
/// delivering `notches` to [`Widget::on_wheel_h`] instead.
pub fn route_wheel_h(
    node: &mut dyn Widget,
    p: Point,
    origin: Point,
    notches: i32,
    cx: &Ctx,
    ev: &mut Vec<Event>,
) -> bool {
    if !node.base().visible {
        return false;
    }
    let r = node.base().rect.at(origin);
    if !r.contains(p) {
        return false;
    }
    let mine = Point::new(r.x, r.y);
    for i in (0..node.base().children.len()).rev() {
        let child = &mut node.base_mut().children[i];
        if route_wheel_h(child.as_mut(), p, mine, notches, cx, ev) {
            return true;
        }
    }
    node.on_wheel_h(notches, cx, ev)
}

/// True if any widget in the tree says the screen has gone stale.
///
/// This walk is what replaces `Desktop.blinkers`, a list the *application*
/// appended to and **nothing ever removed from**: close a window whose
/// indicator lamp was alerting and the lamp kept reporting `blinking == True`
/// for ever, so the client redrew at 30 fps until the process exited. A few
/// dozen `stale()` calls a frame on a tree of tens of nodes is cheaper than
/// that, and a closed window is simply not in the tree.
pub fn any_stale(node: &dyn Widget, now: f64) -> bool {
    // A hidden subtree is skipped, and that is not a nicety — it is required.
    // `draw_tree` does not paint an invisible widget, so an invisible lamp
    // never records the phase it is showing, and would therefore report itself
    // stale on every frame for ever. Asking only about what is on screen is the
    // same rule stated from the other end: what nobody can see cannot make the
    // screen out of date.
    if !node.base().visible {
        return false;
    }
    if node.stale(now) {
        return true;
    }
    node.base()
        .children
        .iter()
        .any(|c| any_stale(c.as_ref(), now))
}

/// The visible widget of this role with the largest area — `Desktop._main_list`
/// and `Desktop._find_button`, once.
///
/// Largest area rather than first found, because a window's *main* list is the
/// one you are looking at: the sidebar's little list must not steal the arrow
/// keys from the user list beside it. Ties go to the later (deeper, or drawn
/// on top) widget, which is the one the eye picks too.
pub fn largest_of_role(node: &dyn Widget, role: Role) -> Option<WidgetId> {
    fn walk(node: &dyn Widget, role: Role, best: &mut Option<(i64, WidgetId)>) {
        if !node.base().visible {
            return;
        }
        if node.role() == role {
            let r = node.base().rect;
            let area = r.w.max(0) as i64 * r.h.max(0) as i64;
            // `>=` so a tie goes to the later widget; written out rather than
            // with `Option::is_none_or` to stay inside the workspace's 1.75.
            let better = match *best {
                None => true,
                Some((a, _)) => area >= a,
            };
            if better {
                *best = Some((area, node.base().id));
            }
        }
        for c in node.base().children.iter() {
            walk(c.as_ref(), role, best);
        }
    }
    let mut best = None;
    walk(node, role, &mut best);
    best.map(|(_, id)| id)
}

/// Every focusable widget under `node`, in **tab order**.
///
/// Pre-order over the tree, the same order [`find`] and the draw walk use, so it
/// follows how a window declares its controls — declaration order is reading
/// order for every window here. Hidden or disabled widgets are skipped: Tab must
/// never land on a control that cannot be used.
pub fn focus_order(node: &dyn Widget, out: &mut Vec<WidgetId>) {
    if !node.base().visible {
        return;
    }
    if node.base().enabled && node.focusable() {
        out.push(node.base().id);
    }
    for c in node.base().children.iter() {
        focus_order(c.as_ref(), out);
    }
}

// --- text that has to fit --------------------------------------------------

/// Byte offset of character `ci`, or the end of the string.
///
/// Every index this module keeps is a CHARACTER index, never a byte index: a
/// nickname with an accent in it is exactly where a byte slice panics, and KDX
/// text is latin-1 off the wire.
fn byte_of(s: &str, ci: usize) -> usize {
    s.char_indices().nth(ci).map(|(i, _)| i).unwrap_or(s.len())
}

/// `s[from..to]` in characters.
fn char_slice(s: &str, from: usize, to: usize) -> &str {
    let a = byte_of(s, from);
    let b = byte_of(s, to);
    &s[a..b.max(a)]
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

/// Shorten `text` to `width` LOGICAL pixels, ending in an ellipsis when cut.
///
/// Shared by list cells and labels (`widgets.py::fit_text`, and its twin
/// `ListView._fit`): showing that the text goes on is honest, and drawing past
/// the widget is not. Real clipping in the raster backend would hide the
/// overflow, but hiding it is not the same as saying it — an ellipsis is the
/// only mark that tells the reader there is more.
///
/// Binary search for the longest prefix that fits, which is correct only
/// because advances are monotone in prefix length: the text contract turns
/// kerning off and rounds every advance to a whole physical pixel precisely so
/// that this search, `TextField`'s view scroll and `TextArea`'s wrap are true
/// by construction rather than true by luck on the strings somebody tried.
///
/// Two edge cases are the Python's and both are deliberate:
/// * `width <= 0` gives `""` — there is no room for anything, not even a mark.
/// * a width too narrow for `"..."` gives `"..."` anyway, which overflows by a
///   pixel or two. It is the least-bad answer: the alternative is a cell that
///   silently draws nothing at all.
pub fn fit_text(s: &mut dyn Surface, text: &str, width: i32, font: FontSpec) -> String {
    if width <= 0 {
        return String::new();
    }
    if text.is_empty() || s.text_width(text, font) <= width {
        return text.to_string();
    }
    const ELL: &str = "...";
    let room = width - s.text_width(ELL, font);
    if room <= 0 {
        return ELL.to_string();
    }
    let (mut lo, mut hi) = (0usize, char_len(text));
    while lo < hi {
        // The Python's `(lo + hi + 1) // 2`: round UP, or a search whose
        // answer is `hi` never terminates.
        let mid = (lo + hi).div_ceil(2);
        if s.text_width(char_slice(text, 0, mid), font) <= room {
            lo = mid;
        } else {
            hi = mid - 1;
        }
    }
    let mut out = char_slice(text, 0, lo).to_string();
    out.push_str(ELL);
    out
}

// --- Panel and Label -------------------------------------------------------

/// A filled rectangle, optionally outlined — the background every layout sits
/// on, and the thing a window's content lives in.
pub struct Panel {
    base: Base,
    /// `None` means "whatever the theme calls a body", which is what makes a
    /// plain panel follow a theme change on its own. A panel *given* a colour
    /// keeps it, and is moved by `theme::retheme` instead.
    color: Option<Color>,
    border: bool,
}

impl Panel {
    pub fn new(id: WidgetId, rect: Rect) -> Panel {
        Panel {
            base: Base::new(id, rect),
            color: None,
            border: false,
        }
    }

    pub fn color(mut self, c: Color) -> Panel {
        self.color = Some(c);
        self
    }

    pub fn border(mut self, on: bool) -> Panel {
        self.border = on;
        self
    }

    pub fn set_color(&mut self, c: Option<Color>) {
        self.color = c;
    }
}

impl Widget for Panel {
    widget_boilerplate!();

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let r = Rect::new(at.x, at.y, self.base.rect.w, self.base.rect.h);
        s.fill(r, self.color.unwrap_or(cx.theme.body));
        if self.border {
            s.outline(r, cx.theme.border);
        }
    }

    fn remap_colors(&mut self, f: &dyn Fn(Color) -> Color) {
        if let Some(c) = self.color {
            self.color = Some(f(c));
        }
    }
}

/// One line of text, positioned by its origin.
///
/// A `Label` has height 14 and **width 0**: it is laid out by where it starts,
/// not by a box it fills, which is `widgets.py`'s decision and the reason
/// `max_w` exists at all. Without a cap, a server's error message in the
/// sidebar ran straight out of its window — that was a real report, and it is
/// the overflow this widget has to be tested against.
pub struct Label {
    base: Base,
    text: String,
    color: Option<Color>,
    font: Option<FontSpec>,
    anchor: Anchor,
    max_w: i32,
}

impl Label {
    pub fn new(id: WidgetId, at: Point, text: impl Into<String>) -> Label {
        Label {
            base: Base::new(id, Rect::new(at.x, at.y, 0, 14)),
            text: text.into(),
            color: None,
            font: None,
            anchor: Anchor::West,
            max_w: 0,
        }
    }

    pub fn color(mut self, c: Color) -> Label {
        self.color = Some(c);
        self
    }

    pub fn font(mut self, f: FontSpec) -> Label {
        self.font = Some(f);
        self
    }

    pub fn anchor(mut self, a: Anchor) -> Label {
        self.anchor = a;
        self
    }

    /// Cap the drawn width; 0 (the default) means no cap.
    pub fn max_w(mut self, w: i32) -> Label {
        self.max_w = w;
        self
    }

    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = text.into();
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// The colour this label was BUILT with, if it was given one.
    ///
    /// `None` means "whatever the theme's `text` is when the label is drawn",
    /// which is what most labels are and why they need no remapping at all.
    /// `Some` is a colour copied out of a theme — or chosen by hand — at build
    /// time, and it is exactly what [`crate::theme::retheme`] rewrites. Reading
    /// it is how a caller can tell whether a theme change actually reached a
    /// widget, rather than only reaching the theme.
    pub fn given_color(&self) -> Option<Color> {
        self.color
    }
}

impl Widget for Label {
    widget_boilerplate!();

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let font = self.font.unwrap_or(cx.theme.font);
        let shown = if self.max_w > 0 {
            fit_text(s, &self.text, self.max_w, font)
        } else {
            self.text.clone()
        };
        s.text(
            Point::new(at.x, at.y + self.base.rect.h / 2),
            &shown,
            self.color.unwrap_or(cx.theme.text),
            font,
            self.anchor,
        );
    }

    fn remap_colors(&mut self, f: &dyn Fn(Color) -> Color) {
        if let Some(c) = self.color {
            self.color = Some(f(c));
        }
    }
}

// --- Button ----------------------------------------------------------------

/// A bevelled push button.
///
/// The label goes through [`fit_text`] and that is not decoration: a button
/// whose text is chosen at runtime — the sidebar's server row carries a
/// server's own name — otherwise painted straight over its neighbours. "Buttons
/// look distorted" and "text keeps overflowing" were both real reports.
pub struct Button {
    base: Base,
    text: String,
    default: bool,
    pressed: bool,
    /// Drawn permanently pressed-in — what a tab strip uses to show which tab
    /// is the front one. Distinct from `pressed`, which lasts only while the
    /// pointer is down.
    selected: bool,
    /// A glyph at the left of the button, from the same eleven the menus use.
    ///
    /// `None` for every button but the sidebar's, and that is the point of
    /// reusing [`MenuIcon`] rather than inventing a second set: one command
    /// gets one picture wherever it appears, so *Address Book* is the same
    /// server glyph on the button bar and on the Commands menu, and adding a
    /// twelfth glyph adds it to both.
    icon: Option<MenuIcon>,
}

impl Button {
    pub fn new(id: WidgetId, at: Point, w: i32, text: impl Into<String>, th: &Theme) -> Button {
        Button {
            base: Base::new(id, Rect::new(at.x, at.y, w, th.button_h)),
            text: text.into(),
            default: false,
            pressed: false,
            selected: false,
            icon: None,
        }
    }

    /// Draw `i` at the left of the button. See [`Button::icon`]'s field.
    pub fn icon(mut self, i: MenuIcon) -> Button {
        self.icon = Some(i);
        self
    }

    pub fn height(mut self, h: i32) -> Button {
        self.base.rect.h = h;
        self
    }

    /// KDX rings the default action.
    pub fn default(mut self, on: bool) -> Button {
        self.default = on;
        self
    }

    pub fn is_default(&self) -> bool {
        self.default
    }

    /// Draw the button as the front tab — a builder for construction time.
    pub fn selected(mut self, on: bool) -> Button {
        self.selected = on;
        self
    }

    /// Set the front-tab look after construction, which is how the strip flips
    /// one tab off and another on.
    pub fn set_selected(&mut self, on: bool) {
        self.selected = on;
    }

    pub fn is_selected(&self) -> bool {
        self.selected
    }

    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = text.into();
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn is_pressed(&self) -> bool {
        self.pressed
    }
}

impl Widget for Button {
    widget_boilerplate!();

    fn focusable(&self) -> bool {
        true
    }

    fn role(&self) -> Role {
        Role::Button
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        let r = Rect::new(at.x, at.y, w, h);
        // A selected (front-tab) button reads as pressed-in: the darker body
        // face and the sunken bevel, held even when the pointer is elsewhere.
        let sunk = self.pressed || self.selected;
        // The darker body face for a disabled OR a selected (front-tab) button;
        // the raised light face otherwise.
        let face = if !self.base.enabled || self.selected {
            th.body
        } else {
            th.body_light
        };
        s.fill(r, face);
        s.bevel(r, th.bevel_hi, th.bevel_lo, !sunk);
        if self.default {
            s.outline(Rect::new(at.x - 2, at.y - 2, w + 4, h + 4), th.accent_hi);
        }
        let col = if self.base.enabled {
            th.text
        } else {
            th.text_dim
        };
        let off = if sunk { 1 } else { 0 };
        // The glyph first, and it does NOT move the label. The sidebar's
        // buttons are 158 wide with a word in the middle of them, and shifting
        // that word right by an icon's width would take the column of ten out
        // of alignment with each other — the vendor's bar has the icon in the
        // margin and the text centred in the whole button, which is also what
        // this client's own menus do with their check column.
        //
        // The text is fitted to the room LEFT OF the icon as well as right of
        // it, so a long label is ellipsised before it can run under the glyph
        // rather than through it.
        let pad = match self.icon {
            Some(icon) => {
                let img = icon.image();
                let (iw, ih) = (img.w as i32, img.h as i32);
                s.blit_indexed(
                    Point::new(at.x + 4 + off, at.y + (h - ih) / 2 + off),
                    &img,
                    1,
                    1,
                );
                4 + iw + 4
            }
            None => 4,
        };
        let label = fit_text(s, &self.text, w - 2 * pad, th.font);
        s.text(
            Point::new(at.x + w / 2 + off, at.y + h / 2 + off),
            &label,
            col,
            th.font,
            Anchor::Center,
        );
    }

    fn on_mouse_down(
        &mut self,
        _p: Point,
        _origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        _ev: &mut Vec<Event>,
    ) {
        if self.base.enabled {
            self.pressed = true;
        }
    }

    fn on_mouse_up(
        &mut self,
        p: Point,
        origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        let was = self.pressed;
        self.pressed = false;
        // The release has to land inside the button, so a press-then-slide-off
        // does nothing — `widgets.py::Button.on_mouse_up` checks the release
        // position, and that is the gesture every toolkit of the era used to
        // let you change your mind.
        if was && self.base.enabled && self.base.rect.at(origin).contains(p) {
            ev.push(Event::new(self.base.id, EventKind::Clicked));
        }
    }
}

// --- TextField -------------------------------------------------------------

/// A single-line entry box.
///
/// `caret` and `view` are CHARACTER indices, never byte indices, and every
/// slice in here goes through `char_slice`. The view scrolls so that the
/// caret stays inside the box, and it is **measured rather than assumed** —
/// `widgets.py::TextField.paint` says so, and it is why the scroll happens in
/// `paint`, the only method with a `Surface` to measure with.
pub struct TextField {
    base: Base,
    text: String,
    secret: bool,
    focused: bool,
    /// Caret position, in characters from the start.
    caret: usize,
    /// First visible character.
    view: usize,
    submit_on_enter: bool,
}

impl TextField {
    pub fn new(id: WidgetId, at: Point, w: i32, th: &Theme) -> TextField {
        TextField {
            base: Base::new(id, Rect::new(at.x, at.y, w, th.button_h)),
            text: String::new(),
            secret: false,
            focused: false,
            caret: 0,
            view: 0,
            submit_on_enter: false,
        }
    }

    pub fn text(mut self, t: impl Into<String>) -> TextField {
        self.set_value(t);
        self
    }

    pub fn secret(mut self, on: bool) -> TextField {
        self.secret = on;
        self
    }

    /// Return emits [`EventKind::Submitted`] *and reports the key consumed*.
    ///
    /// That return value is what lets the Desktop fall through to the window's
    /// default button when a field does not submit: the widget that knows makes
    /// the decision, instead of the Desktop sniffing types for it.
    pub fn submit_on_enter(mut self, on: bool) -> TextField {
        self.submit_on_enter = on;
        self
    }

    pub fn value(&self) -> &str {
        &self.text
    }

    pub fn set_value(&mut self, t: impl Into<String>) {
        self.text = t.into();
        // The caret goes to the end, as it does when a field is built with
        // text: `widgets.py` sets `self.caret = len(text)`.
        self.caret = char_len(&self.text);
        self.view = self.view.min(self.caret);
    }

    pub fn is_focused(&self) -> bool {
        self.focused
    }

    pub fn caret(&self) -> usize {
        self.caret
    }

    /// What is actually drawn: a secret field shows one star per character, so
    /// its width is the star's, not the letter's.
    fn shown(&self) -> String {
        if self.secret {
            "*".repeat(char_len(&self.text))
        } else {
            self.text.clone()
        }
    }
}

impl Widget for TextField {
    widget_boilerplate!();

    fn focusable(&self) -> bool {
        true
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        let r = Rect::new(at.x, at.y, w, h);
        s.fill(r, th.field_bg);
        s.bevel(r, th.bevel_lo, th.bevel_hi, false);
        let shown = self.shown();
        let avail = w - 8;
        // Measure rather than assume: keep the caret inside the box by
        // scrolling the view, and never draw past the right edge.
        if self.view > self.caret {
            self.view = self.caret;
        }
        while self.view < self.caret
            && s.text_width(char_slice(&shown, self.view, self.caret), th.font_mono) > avail
        {
            self.view += 1;
        }
        let mut end = char_len(&shown);
        while end > self.view
            && s.text_width(char_slice(&shown, self.view, end), th.font_mono) > avail
        {
            end -= 1;
        }
        let visible = char_slice(&shown, self.view, end);
        s.push_clip(Rect::new(at.x + 1, at.y + 1, w - 2, h - 2));
        s.text(
            Point::new(at.x + 4, at.y + h / 2),
            visible,
            th.field_text,
            th.font_mono,
            Anchor::West,
        );
        if self.focused {
            let cx_px =
                at.x + 4 + s.text_width(char_slice(&shown, self.view, self.caret), th.font_mono);
            s.line(
                Point::new(cx_px, at.y + 3),
                Point::new(cx_px, at.y + h - 4),
                th.field_text,
            );
        }
        s.pop_clip();
    }

    fn on_focus(&mut self, gained: bool) {
        self.focused = gained;
    }

    fn on_mouse_down(
        &mut self,
        _p: Point,
        _origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        _ev: &mut Vec<Event>,
    ) {
        // The Python puts the caret at the end wherever you click. Landing on
        // the character clicked would want a measured column, and `paint` is
        // the only method with a surface — `TextArea` solves that by caching a
        // character width, but a proportional field has no single width to
        // cache, so this stays as it was.
        self.caret = char_len(&self.text);
    }

    fn on_key(
        &mut self,
        k: Key,
        ch: Option<char>,
        _m: Mods,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) -> bool {
        match k {
            Key::Backspace => {
                if self.caret > 0 {
                    let head = char_slice(&self.text, 0, self.caret - 1).to_string();
                    let tail = char_slice(&self.text, self.caret, char_len(&self.text)).to_string();
                    self.text = head + &tail;
                    self.caret -= 1;
                    ev.push(Event::new(self.base.id, EventKind::TextChanged));
                }
                true
            }
            Key::Left => {
                self.caret = self.caret.saturating_sub(1);
                true
            }
            Key::Right => {
                self.caret = (self.caret + 1).min(char_len(&self.text));
                true
            }
            Key::Enter => {
                // Consumed ONLY when this field submits. Otherwise the Desktop
                // gets to click the window's default button, which is what
                // Return in a login box is supposed to do.
                if self.submit_on_enter {
                    ev.push(Event::new(self.base.id, EventKind::Submitted));
                    true
                } else {
                    false
                }
            }
            Key::Char | Key::Space => {
                let c = match ch {
                    Some(c) if !c.is_control() => c,
                    _ => return false,
                };
                let head = char_slice(&self.text, 0, self.caret).to_string();
                let tail = char_slice(&self.text, self.caret, char_len(&self.text)).to_string();
                self.text = format!("{head}{c}{tail}");
                self.caret += 1;
                ev.push(Event::new(self.base.id, EventKind::TextChanged));
                true
            }
            _ => false,
        }
    }
}

// --- Icon ------------------------------------------------------------------

/// An indexed bitmap in a box — a KDX user icon, usually 32×32.
///
/// The image is an [`Rc`] because the same icon is drawn in a list row, in a
/// user window and in the sidebar at once, and a 32×32 palette image copied
/// three times per frame is three copies too many.
pub struct Icon {
    base: Base,
    img: Rc<IndexedImage>,
    scale: i32,
    border: bool,
}

impl Icon {
    pub fn new(id: WidgetId, at: Point, img: Rc<IndexedImage>, scale: i32) -> Icon {
        let scale = scale.max(1);
        let rect = Rect::new(at.x, at.y, img.w as i32 * scale, img.h as i32 * scale);
        Icon {
            base: Base::new(id, rect),
            img,
            scale,
            border: true,
        }
    }

    pub fn border(mut self, on: bool) -> Icon {
        self.border = on;
        self
    }

    /// Replace the picture, resizing the widget to suit — a user whose icon
    /// arrives after their record does.
    pub fn set_icon(&mut self, img: Rc<IndexedImage>) {
        self.base.rect.w = img.w as i32 * self.scale;
        self.base.rect.h = img.h as i32 * self.scale;
        self.img = img;
    }

    pub fn image(&self) -> &Rc<IndexedImage> {
        &self.img
    }
}

impl Widget for Icon {
    widget_boilerplate!();

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let r = Rect::new(at.x, at.y, self.base.rect.w, self.base.rect.h);
        s.fill(r, cx.theme.chrome);
        if self.img.w > 0 && self.img.h > 0 {
            s.blit_indexed(at, &self.img, self.scale, 1);
        }
        if self.border {
            s.outline(r, cx.theme.border);
        }
    }
}

// --- CheckBox --------------------------------------------------------------

/// A tick box with a label. The Folder Access privilege grid is made of these.
///
/// Clicking, or Space or Return while focused, toggles it and emits
/// [`EventKind::Toggled`].
pub struct CheckBox {
    base: Base,
    label: String,
    checked: bool,
    focused: bool,
}

impl CheckBox {
    /// Default width 170, the Python's — wide enough for a privilege name and
    /// narrow enough that four fit across the accounts window.
    pub fn new(id: WidgetId, at: Point, label: impl Into<String>, th: &Theme) -> CheckBox {
        CheckBox {
            base: Base::new(id, Rect::new(at.x, at.y, 170, th.row_h)),
            label: label.into(),
            checked: false,
            focused: false,
        }
    }

    pub fn checked(mut self, on: bool) -> CheckBox {
        self.checked = on;
        self
    }

    pub fn width(mut self, w: i32) -> CheckBox {
        self.base.rect.w = w;
        self
    }

    pub fn is_checked(&self) -> bool {
        self.checked
    }

    pub fn set_checked(&mut self, on: bool) {
        self.checked = on;
    }

    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn set_label(&mut self, label: impl Into<String>) {
        self.label = label.into();
    }

    fn toggle(&mut self, ev: &mut Vec<Event>) {
        self.checked = !self.checked;
        ev.push(Event::new(self.base.id, EventKind::Toggled(self.checked)));
    }
}

impl Widget for CheckBox {
    widget_boilerplate!();

    fn focusable(&self) -> bool {
        true
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let box_r = Rect::new(at.x, at.y + 2, 12, 12);
        s.fill(box_r, th.field_bg);
        s.bevel(box_r, th.bevel_lo, th.bevel_hi, false);
        if self.checked {
            // A tick drawn as two strokes, which is all a 12-pixel box has room
            // for and is what reads as a tick at this size.
            s.line(
                Point::new(at.x + 2, at.y + 8),
                Point::new(at.x + 5, at.y + 11),
                th.field_text,
            );
            s.line(
                Point::new(at.x + 5, at.y + 11),
                Point::new(at.x + 10, at.y + 4),
                th.field_text,
            );
        }
        if self.focused {
            s.outline(Rect::new(at.x - 2, at.y, 16, 16), th.select);
        }
        // DIVERGENCE, and a bug fix: the Python drew `self.label` raw, so a
        // privilege name longer than the box ran out of it and over whatever
        // sat to the right. Every other text-in-a-box in this file learned to
        // ellipsise after a report of exactly that; this one had not.
        let room = self.base.rect.w - 17 - 2;
        let label = fit_text(s, &self.label, room, th.font_small);
        s.text(
            Point::new(at.x + 17, at.y + self.base.rect.h / 2),
            &label,
            if self.base.enabled {
                th.text
            } else {
                th.text_dim
            },
            th.font_small,
            Anchor::West,
        );
    }

    fn on_focus(&mut self, gained: bool) {
        self.focused = gained;
    }

    fn on_mouse_down(
        &mut self,
        _p: Point,
        _origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        if self.base.enabled {
            self.toggle(ev);
        }
    }

    fn on_key(
        &mut self,
        k: Key,
        _ch: Option<char>,
        _m: Mods,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) -> bool {
        if matches!(k, Key::Enter | Key::Space) && self.base.enabled {
            self.toggle(ev);
            return true;
        }
        false
    }
}

// --- Scrollbar -------------------------------------------------------------

/// A vertical scrollbar: two arrow buttons and a proportional thumb.
///
/// It owns no data. The list it serves tells it `total`, `page` and `top` with
/// [`Scrollbar::set_range`], and it reports movement back as
/// [`EventKind::Scrolled`] — which is the event model's version of the
/// Python's `on_scroll` callback.
///
/// `page` is "rows shown at once" and is **not** [`Base::visible`]; the Python
/// named the field `page` for exactly that reason after the two were confused
/// once.
/// Which way a [`Scrollbar`] runs. All of its arithmetic is one-dimensional in
/// `total`/`page`/`top`, so the axis only chooses which of a rect's two
/// dimensions is the length it slides along and which is its fixed thickness.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Axis {
    Vertical,
    Horizontal,
}

pub struct Scrollbar {
    base: Base,
    axis: Axis,
    total: i32,
    page: i32,
    top: i32,
    /// (grab offset inside the thumb, top when the drag started).
    drag_from: Option<(i32, i32)>,
}

impl Scrollbar {
    /// 13 pixels, which is the thickness the KDX screenshots show and the width
    /// every list in this toolkit reserves at its right (and now bottom) edge.
    pub const W: i32 = 13;

    /// A vertical bar `h` tall at `at`. Kept as `new` — and kept Vertical — so
    /// every existing caller and every golden that assumes a Y-axis bar is
    /// untouched.
    pub fn new(id: WidgetId, at: Point, h: i32) -> Scrollbar {
        Scrollbar {
            base: Base::new(id, Rect::new(at.x, at.y, Self::W, h)),
            axis: Axis::Vertical,
            total: 0,
            page: 1,
            top: 0,
            drag_from: None,
        }
    }

    /// A horizontal bar `len` wide at `at` — the same widget laid on its side.
    pub fn horizontal(id: WidgetId, at: Point, len: i32) -> Scrollbar {
        Scrollbar {
            base: Base::new(id, Rect::new(at.x, at.y, len, Self::W)),
            axis: Axis::Horizontal,
            total: 0,
            page: 1,
            top: 0,
            drag_from: None,
        }
    }

    pub fn axis(&self) -> Axis {
        self.axis
    }

    /// The length the bar slides along: its height when vertical, its width when
    /// horizontal.
    fn extent(&self) -> i32 {
        match self.axis {
            Axis::Vertical => self.base.rect.h,
            Axis::Horizontal => self.base.rect.w,
        }
    }

    /// The fixed cross dimension — always [`Scrollbar::W`] in practice, but read
    /// from the rect so a caller that sizes it differently is honoured.
    fn thickness(&self) -> i32 {
        match self.axis {
            Axis::Vertical => self.base.rect.w,
            Axis::Horizontal => self.base.rect.h,
        }
    }

    /// A point's coordinate along the scroll axis.
    fn along(&self, p: Point) -> i32 {
        match self.axis {
            Axis::Vertical => p.y,
            Axis::Horizontal => p.x,
        }
    }

    /// The bar's own offset within its parent, along the scroll axis.
    fn rect_start(&self) -> i32 {
        match self.axis {
            Axis::Vertical => self.base.rect.y,
            Axis::Horizontal => self.base.rect.x,
        }
    }

    pub fn set_range(&mut self, total: i32, page: i32, top: i32) {
        self.total = total.max(0);
        self.page = page.max(1);
        self.top = top.max(0);
    }

    pub fn top(&self) -> i32 {
        self.top
    }

    pub fn total(&self) -> i32 {
        self.total
    }

    pub fn page(&self) -> i32 {
        self.page
    }

    /// Length of one arrow button along the axis.
    ///
    /// `min(thickness, extent / 3)` — square when there is room, and never more
    /// than a third of the bar, so a short scrollbar is still mostly track. On a
    /// very short bar this goes to zero and the arrows vanish rather than
    /// overlapping, which is the correct degenerate case and is why every user
    /// of it must tolerate a zero.
    fn arrow_h(&self) -> i32 {
        self.thickness().min(self.extent() / 3)
    }

    /// Length of the track between the two arrows. May be negative on an
    /// absurdly short bar; callers clamp.
    fn track_h(&self) -> i32 {
        self.extent() - 2 * self.arrow_h()
    }

    /// A small triangle inside an arrow button, pointing toward the low end
    /// (up / left) or the high end (down / right). Three lines widening away
    /// from the point — cheaper and crisper at this size than any glyph, and
    /// drawn along whichever axis the bar runs.
    fn arrow_tri(&self, s: &mut dyn Surface, r: Rect, toward_lo: bool, color: Color) {
        let (cxp, cyp) = (r.x + r.w / 2, r.y + r.h / 2);
        for i in 0..3 {
            let half = i;
            match self.axis {
                Axis::Vertical => {
                    let yy = if toward_lo { cyp - 2 + i } else { cyp + 2 - i };
                    s.line(Point::new(cxp - half, yy), Point::new(cxp + half, yy), color);
                }
                Axis::Horizontal => {
                    let xx = if toward_lo { cxp - 2 + i } else { cxp + 2 - i };
                    s.line(Point::new(xx, cyp - half), Point::new(xx, cyp + half), color);
                }
            }
        }
    }

    /// (offset of the thumb from the top of the track, thumb height).
    ///
    /// A full-height thumb when there is nothing to scroll, which is how a
    /// scrollbar says "this is all of it" without a special case in the paint.
    ///
    /// The 12-pixel floor is the Python's and it is a claim worth stating
    /// carefully: it is a *minimum grab area*, not a measured constant, and on
    /// a track shorter than 12 pixels the thumb is taller than the track. That
    /// is deliberate — a thumb you cannot hit is worse than one that overhangs
    /// — and it is why the drag arithmetic divides by `max(1, track - thumb)`.
    fn thumb(&self) -> (i32, i32) {
        let track = self.track_h().max(0);
        if self.total <= self.page {
            return (0, track);
        }
        let frac = self.page as f64 / self.total as f64;
        let hgt = 12.max((track as f64 * frac) as i32);
        let span = track - hgt;
        let maxtop = 1.max(self.total - self.page);
        let off = (span as f64 * (self.top as f64 / maxtop as f64)) as i32;
        (off, hgt)
    }

    /// Move to `top`, clamped, and say so if it actually moved.
    fn emit(&mut self, top: i32, ev: &mut Vec<Event>) {
        let maxtop = 0.max(self.total - self.page);
        let top = top.clamp(0, maxtop);
        if top != self.top {
            self.top = top;
            ev.push(Event::new(self.base.id, EventKind::Scrolled(top)));
        }
    }
}

impl Widget for Scrollbar {
    widget_boilerplate!();

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        let a = self.arrow_h();
        s.fill(Rect::new(at.x, at.y, w, h), th.chrome);
        let (off, hgt) = self.thumb();
        // The two arrow buttons and the thumb, positioned along the axis. `lo`
        // is the low end (top / left), `hi` the high end (bottom / right).
        let (lo_btn, hi_btn, tr) = match self.axis {
            Axis::Vertical => (
                Rect::new(at.x, at.y, w, a),
                Rect::new(at.x, at.y + h - a, w, a),
                Rect::new(at.x, at.y + a + off, w, hgt),
            ),
            Axis::Horizontal => (
                Rect::new(at.x, at.y, a, h),
                Rect::new(at.x + w - a, at.y, a, h),
                Rect::new(at.x + a + off, at.y, hgt, h),
            ),
        };
        for (r, toward_lo) in [(lo_btn, true), (hi_btn, false)] {
            s.fill(r, th.body_light);
            s.bevel(r, th.bevel_hi, th.bevel_lo, true);
            self.arrow_tri(s, r, toward_lo, th.text);
        }
        s.fill(tr, th.body_light);
        s.bevel(tr, th.bevel_hi, th.bevel_lo, true);
    }

    fn on_mouse_down(
        &mut self,
        p: Point,
        origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        let start = self.along(origin) + self.rect_start();
        let a = self.arrow_h();
        let rel = self.along(p) - start;
        let (off, hgt) = self.thumb();
        if rel < a {
            self.emit(self.top - 1, ev);
        } else if rel > self.extent() - a {
            self.emit(self.top + 1, ev);
        } else if rel < a + off {
            self.emit(self.top - self.page, ev); // page up
        } else if rel > a + off + hgt {
            self.emit(self.top + self.page, ev); // page down
        } else {
            self.drag_from = Some((rel - off, self.top));
        }
    }

    fn on_mouse_up(
        &mut self,
        _p: Point,
        _origin: Point,
        _b: MouseButton,
        _cx: &Ctx,
        _ev: &mut Vec<Event>,
    ) {
        self.drag_from = None;
    }

    fn on_mouse_move(&mut self, p: Point, origin: Point, _cx: &Ctx, ev: &mut Vec<Event>) {
        let Some((grab, _)) = self.drag_from else {
            return;
        };
        let start = self.along(origin) + self.rect_start();
        let a = self.arrow_h();
        let track = self.track_h().max(0);
        let (_, hgt) = self.thumb();
        let span = 1.max(track - hgt);
        let want = (self.along(p) - start - a) - grab;
        let maxtop = 0.max(self.total - self.page);
        let top = (want as f64 / span as f64 * maxtop as f64).round() as i32;
        self.emit(top, ev);
    }
}

// --- menu icons ------------------------------------------------------------

/// Every menu glyph is nine pixels wide and five tall.
pub const MENU_ICON_W: usize = 9;
/// See [`MENU_ICON_W`].
pub const MENU_ICON_H: usize = 5;

/// Little pictures for menu items.
///
/// The original client puts one beside most commands; these are drawn from
/// index maps rather than image files so the toolkit stays free of an image
/// decoder.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MenuIcon {
    Info = 0,
    User,
    File,
    Chat,
    News,
    Gear,
    Delete,
    Connect,
    Server,
    Down,
    Up,
}

impl MenuIcon {
    /// All eleven, in declaration order — for the golden sheet that proves they
    /// are glyphs and not noise.
    pub const ALL: [MenuIcon; 11] = [
        MenuIcon::Info,
        MenuIcon::User,
        MenuIcon::File,
        MenuIcon::Chat,
        MenuIcon::News,
        MenuIcon::Gear,
        MenuIcon::Delete,
        MenuIcon::Connect,
        MenuIcon::Server,
        MenuIcon::Down,
        MenuIcon::Up,
    ];

    fn entry(self) -> &'static ([[u8; MENU_ICON_W]; MENU_ICON_H], Color) {
        &MENU_ICON_ROWS[self as usize]
    }

    pub fn rows(self) -> &'static [[u8; MENU_ICON_W]; MENU_ICON_H] {
        &self.entry().0
    }

    pub fn color(self) -> Color {
        self.entry().1
    }

    /// The glyph as something [`Surface::blit_indexed`] can draw.
    ///
    /// Built per call, as `_menu_glyph` was: forty-five bytes and a two-entry
    /// palette, against a menu that is open for a second at a time. Index 0 is
    /// transparent.
    pub fn image(self) -> IndexedImage {
        let (rows, colour) = self.entry();
        let mut px = Vec::with_capacity(MENU_ICON_W * MENU_ICON_H);
        for row in rows {
            px.extend_from_slice(row);
        }
        IndexedImage::new(MENU_ICON_W, MENU_ICON_H, px, vec![None, Some(*colour)])
    }
}

/// The eleven glyphs, indexed by `MenuIcon as usize`, each with its colour.
///
/// **The Python's data was broken and is not copied.** `MENU_ICONS` stored each
/// picture as a space-separated string that `_menu_glyph` chunked by nine;
/// seven of the eleven had rows that were not nine characters long, so the
/// chunking slid every later row sideways and truncated the glyph. Measured:
///
/// ```text
/// info    [9,9,8,8,8]   RAGGED     chat    [9,9,9,9,9]  OK
/// user    [9,0,8,8,8,8] RAGGED     connect [9,9,9,9]    OK  (4 rows)
/// file    [9,9,8,8,8]   RAGGED     down    [9,9,9,9,9]  OK
/// news    [9,8,8,8,8]   RAGGED     up      [9,9,9,9,9]  OK
/// gear    [9,8,8,8,9]   RAGGED
/// delete  [9,9,9,9,8]   RAGGED
/// server  [9,9,9,9,8]   RAGGED
/// ```
///
/// Nobody noticed because a 9x5 glyph at that size looks like noise either way,
/// which is exactly why the fix is a fixed-width array the compiler checks
/// rather than a more careful string. `chat`, `down` and `up` are the Python's
/// unchanged; `connect` is the Python's four rows plus a fifth, so that all
/// eleven are the same height and one centring rule serves them all; the other
/// seven are redrawn from what their names say they are.
#[rustfmt::skip]
pub const MENU_ICON_ROWS: [([[u8; MENU_ICON_W]; MENU_ICON_H], Color); 11] = [
    // Info: a lower-case i: dot, gap, stem with a foot
    // ....#....
    // .........
    // ...##....
    // ....#....
    // ...###...
    ([
        [0,0,0,0,1,0,0,0,0],
        [0,0,0,0,0,0,0,0,0],
        [0,0,0,1,1,0,0,0,0],
        [0,0,0,0,1,0,0,0,0],
        [0,0,0,1,1,1,0,0,0],
    ], Color(0x4499FF)),
    // User: head and shoulders
    // ...###...
    // ...###...
    // .........
    // ..#####..
    // .#######.
    ([
        [0,0,0,1,1,1,0,0,0],
        [0,0,0,1,1,1,0,0,0],
        [0,0,0,0,0,0,0,0,0],
        [0,0,1,1,1,1,1,0,0],
        [0,1,1,1,1,1,1,1,0],
    ], Color(0xFFCC00)),
    // File: a page with a folded corner
    // .####....
    // .#..##...
    // .#...#...
    // .#...#...
    // .#####...
    ([
        [0,1,1,1,1,0,0,0,0],
        [0,1,0,0,1,1,0,0,0],
        [0,1,0,0,0,1,0,0,0],
        [0,1,0,0,0,1,0,0,0],
        [0,1,1,1,1,1,0,0,0],
    ], Color(0xDDDDDD)),
    // Chat: a speech bubble with a tail (the Python's, unchanged)
    // ########.
    // #......#.
    // ########.
    // ..##.....
    // .........
    ([
        [1,1,1,1,1,1,1,1,0],
        [1,0,0,0,0,0,0,1,0],
        [1,1,1,1,1,1,1,1,0],
        [0,0,1,1,0,0,0,0,0],
        [0,0,0,0,0,0,0,0,0],
    ], Color(0x66DD66)),
    // News: a framed page with two lines of type
    // #########
    // #.#####.#
    // #.......#
    // #.#####.#
    // #########
    ([
        [1,1,1,1,1,1,1,1,1],
        [1,0,1,1,1,1,1,0,1],
        [1,0,0,0,0,0,0,0,1],
        [1,0,1,1,1,1,1,0,1],
        [1,1,1,1,1,1,1,1,1],
    ], Color(0xCCCCCC)),
    // Gear: a cog with a hole in it
    // ..#.#.#..
    // .#######.
    // ###...###
    // .#######.
    // ..#.#.#..
    ([
        [0,0,1,0,1,0,1,0,0],
        [0,1,1,1,1,1,1,1,0],
        [1,1,1,0,0,0,1,1,1],
        [0,1,1,1,1,1,1,1,0],
        [0,0,1,0,1,0,1,0,0],
    ], Color(0xAAAAAA)),
    // Delete: an X
    // ##.....##
    // .##...##.
    // ..#####..
    // .##...##.
    // ##.....##
    ([
        [1,1,0,0,0,0,0,1,1],
        [0,1,1,0,0,0,1,1,0],
        [0,0,1,1,1,1,1,0,0],
        [0,1,1,0,0,0,1,1,0],
        [1,1,0,0,0,0,0,1,1],
    ], Color(0xFF5555)),
    // Connect: two plugs meeting
    // ..##.....
    // .####....
    // ..##..##.
    // .....####
    // .....##..
    ([
        [0,0,1,1,0,0,0,0,0],
        [0,1,1,1,1,0,0,0,0],
        [0,0,1,1,0,0,1,1,0],
        [0,0,0,0,0,1,1,1,1],
        [0,0,0,0,0,1,1,0,0],
    ], Color(0x66AAFF)),
    // Server: two boxes in a rack
    // #########
    // #.......#
    // #########
    // #.......#
    // #########
    ([
        [1,1,1,1,1,1,1,1,1],
        [1,0,0,0,0,0,0,0,1],
        [1,1,1,1,1,1,1,1,1],
        [1,0,0,0,0,0,0,0,1],
        [1,1,1,1,1,1,1,1,1],
    ], Color(0x88BBFF)),
    // Down: a downward arrow (the Python's, unchanged)
    // ...##....
    // ...##....
    // ...##....
    // ########.
    // ..####...
    ([
        [0,0,0,1,1,0,0,0,0],
        [0,0,0,1,1,0,0,0,0],
        [0,0,0,1,1,0,0,0,0],
        [1,1,1,1,1,1,1,1,0],
        [0,0,1,1,1,1,0,0,0],
    ], Color(0x66DD66)),
    // Up: an upward arrow (the Python's, unchanged)
    // ..####...
    // ########.
    // ...##....
    // ...##....
    // ...##....
    ([
        [0,0,1,1,1,1,0,0,0],
        [1,1,1,1,1,1,1,1,0],
        [0,0,0,1,1,0,0,0,0],
        [0,0,0,1,1,0,0,0,0],
        [0,0,0,1,1,0,0,0,0],
    ], Color(0xFFAA44)),
];

// --- Menu ------------------------------------------------------------------

/// One command in a [`Menu`].
///
/// `action` is the application's number, not the toolkit's: the toolkit hands
/// it straight back in [`EventKind::MenuPicked`] and never looks at it. That is
/// what replaces the Python's `(label, callable)` pair, which captured the
/// desktop and could not survive the borrow checker.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MenuItem {
    pub label: String,
    pub action: u32,
    pub icon: Option<MenuIcon>,
    pub enabled: bool,
}

impl MenuItem {
    pub fn new(label: impl Into<String>, action: u32) -> MenuItem {
        MenuItem {
            label: label.into(),
            action,
            icon: None,
            enabled: true,
        }
    }

    pub fn icon(mut self, i: MenuIcon) -> MenuItem {
        self.icon = Some(i);
        self
    }

    pub fn disabled(mut self) -> MenuItem {
        self.enabled = false;
        self
    }

    /// A separator. The Python spells it as a label of `"-"` and so do we —
    /// changing it to a variant would mean every caller that builds a menu from
    /// data has to learn a new spelling for a rule it already knows.
    pub fn separator() -> MenuItem {
        MenuItem {
            label: "-".into(),
            action: 0,
            icon: None,
            enabled: false,
        }
    }

    pub fn is_separator(&self) -> bool {
        self.label == "-"
    }
}

/// A popup list of commands, drawn above everything else.
///
/// Haxial's own documentation says its programs "rely heavily on Context Menus,
/// which help make the user interface less cluttered", and warns that without
/// them "it might seem like the program is missing functions". This is that
/// mechanism; the Desktop owns at most one `Menu` at a time and is what closes
/// it after a pick.
pub struct Menu {
    base: Base,
    items: Vec<MenuItem>,
    hover: Option<usize>,
    measured: bool,
}

impl Menu {
    /// Height of a separator row.
    const SEP_H: i32 = 5;
    /// Padding above the first item and below the last.
    const PAD: i32 = 4;
    /// Where an item's label starts, and where its glyph does.
    const TEXT_X: i32 = 20;
    const ICON_X: i32 = 6;
    /// The narrowest a menu is ever drawn — `22 + 80` in the Python.
    const MIN_W: i32 = 102;
    /// Row height assumed before [`Widget::measure`] has run. The real one
    /// comes from the theme; this only has to be close enough that a menu
    /// placed before it is measured is not placed absurdly.
    const PROVISIONAL_ROW_H: i32 = 18;

    pub fn new(id: WidgetId, at: Point, items: Vec<MenuItem>) -> Menu {
        // The Python's estimate, kept only as a starting size: `22 + max(80,
        // len(label) * 7)`. Seven pixels per character is right for the mono
        // font and wrong for the proportional bold font a menu actually draws
        // in, so a long label overflowed. `measure` fixes it with real metrics
        // before the menu is placed; see below.
        let widest = items
            .iter()
            .map(|i| char_len(&i.label) as i32 * 7)
            .max()
            .unwrap_or(0);
        let w = 22 + 80.max(widest);
        let h = Self::height_for(&items, Self::PROVISIONAL_ROW_H);
        Menu {
            base: Base::new(id, Rect::new(at.x, at.y, w, h)),
            items,
            hover: None,
            measured: false,
        }
    }

    fn height_for(items: &[MenuItem], row_h: i32) -> i32 {
        let seps = items.iter().filter(|i| i.is_separator()).count() as i32;
        let rows = items.len() as i32 - seps;
        Self::PAD + rows * row_h + seps * Self::SEP_H + Self::PAD
    }

    pub fn items(&self) -> &[MenuItem] {
        &self.items
    }

    pub fn hover(&self) -> Option<usize> {
        self.hover
    }

    /// The item at absolute y `py`, or `None` on a separator or off the end.
    fn item_at(&self, py: i32, origin: Point, th: &Theme) -> Option<usize> {
        let mut y = origin.y + self.base.rect.y + Self::PAD;
        for (i, it) in self.items.iter().enumerate() {
            let step = if it.is_separator() {
                Self::SEP_H
            } else {
                th.row_h
            };
            if py >= y && py < y + step {
                return if it.is_separator() { None } else { Some(i) };
            }
            y += step;
        }
        None
    }
}

impl Widget for Menu {
    widget_boilerplate!();

    /// Re-measure against real font metrics, once.
    ///
    /// DIVERGENCE, and a fix: `Menu.__init__` estimated its width as `22 +
    /// max(80, len(label) * 7)` and never corrected it, so a long command name
    /// ran out of its own menu. There is exactly one moment when a `Surface` is
    /// available before a popup is drawn — the Desktop calls this just before
    /// it re-clamps the popup onto the screen — and that is enough.
    fn measure(&mut self, s: &mut dyn Surface, cx: &Ctx) {
        if self.measured {
            return;
        }
        self.measured = true;
        let widest = self
            .items
            .iter()
            .filter(|i| !i.is_separator())
            .map(|i| s.text_width(&i.label, cx.theme.font))
            .max()
            .unwrap_or(0);
        self.base.rect.w = (Self::TEXT_X + widest + 8).max(Self::MIN_W);
        self.base.rect.h = Self::height_for(&self.items, cx.theme.row_h);
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        let r = Rect::new(at.x, at.y, w, h);
        s.fill(r, th.body_light);
        s.bevel(r, th.bevel_hi, th.bevel_lo, true);
        let mut y = at.y + Self::PAD;
        for (i, it) in self.items.iter().enumerate() {
            if it.is_separator() {
                s.line(
                    Point::new(at.x + 3, y + 2),
                    Point::new(at.x + w - 4, y + 2),
                    th.bevel_lo,
                );
                y += Self::SEP_H;
                continue;
            }
            if Some(i) == self.hover && it.enabled {
                s.fill(Rect::new(at.x + 2, y, w - 4, th.row_h), th.accent);
            }
            if let Some(icon) = it.icon {
                s.blit_indexed(
                    Point::new(at.x + Self::ICON_X, y + (th.row_h - MENU_ICON_H as i32) / 2),
                    &icon.image(),
                    1,
                    1,
                );
            }
            // Belt and braces: `measure` sizes the menu to its widest label, but
            // a menu drawn before it was measured (or one clamped narrower by
            // the screen edge) must still not paint over its own border.
            let label = fit_text(s, &it.label, w - Self::TEXT_X - 4, th.font);
            s.text(
                Point::new(at.x + Self::TEXT_X, y + th.row_h / 2),
                &label,
                if it.enabled { th.text } else { th.text_dim },
                th.font,
                Anchor::West,
            );
            y += th.row_h;
        }
    }

    fn on_mouse_move(&mut self, p: Point, origin: Point, cx: &Ctx, _ev: &mut Vec<Event>) {
        self.hover = self.item_at(p.y, origin, cx.theme);
    }

    fn on_mouse_down(
        &mut self,
        p: Point,
        origin: Point,
        _b: MouseButton,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        if let Some(i) = self.item_at(p.y, origin, cx.theme) {
            if self.items[i].enabled {
                ev.push(Event::new(
                    self.base.id,
                    EventKind::MenuPicked(self.items[i].action),
                ));
            }
        }
    }
}

// --- Light -----------------------------------------------------------------

/// An indexed bitmap of a shiny ball, for [`Light`].
///
/// Generated rather than hand-drawn so the light can be any size: the shade
/// index is the distance from a highlight up and to the left of centre, which
/// is what makes a flat circle read as a sphere.
///
/// ONE REPRESENTATION CHANGE from the Python, and it matters at the call site:
/// the Python used `None` both for "outside the circle" *and* as a palette that
/// started at the rim, so a reader had to know that palette index 0 was the rim
/// and `None` meant transparent. Here **index 0 is the transparent slot**, the
/// rim is 1 and the shades run `2..=shades`. [`LIGHT_GREY`], [`LIGHT_RED`] and
/// [`LIGHT_RED_OFF`] are shifted to match.
pub fn bulb(size: usize, shades: usize) -> Vec<u8> {
    let r = (size as f64 - 1.0) / 2.0;
    let hx = r - r * 0.40; // where the highlight sits
    let hy = hx;
    let span = r * 1.75; // highlight to far edge
    let mut px = Vec::with_capacity(size * size);
    for py in 0..size {
        for pxi in 0..size {
            let d = (((pxi as f64 - r).powi(2)) + ((py as f64 - r).powi(2))).sqrt();
            if d > r + 0.3 {
                px.push(0); // transparent
            } else if d > r - 0.8 {
                px.push(1); // rim
            } else {
                let h = (((pxi as f64 - hx).powi(2)) + ((py as f64 - hy).powi(2))).sqrt();
                let step = ((h / span).powf(1.35) * (shades as f64 - 1.0)) as usize;
                px.push(2 + step.min(shades - 2) as u8);
            }
        }
    }
    px
}

/// Rim, then bright to dark, with the transparent slot first.
///
/// The off state is the same ball unlit, which is what "grey when there is
/// nothing waiting" looks like.
pub const LIGHT_GREY: [Option<Color>; 7] = [
    None,
    Some(Color(0x101010)),
    Some(Color(0xF0F0F0)),
    Some(Color(0xC8C8C8)),
    Some(Color(0x9A9A9A)),
    Some(Color(0x6E6E6E)),
    Some(Color(0x4A4A4A)),
];

/// See [`LIGHT_GREY`].
pub const LIGHT_RED: [Option<Color>; 7] = [
    None,
    Some(Color(0x100000)),
    Some(Color(0xFFD0D0)),
    Some(Color(0xFF5A5A)),
    Some(Color(0xE01010)),
    Some(Color(0xA00000)),
    Some(Color(0x6A0000)),
];

/// See [`LIGHT_GREY`].
pub const LIGHT_RED_OFF: [Option<Color>; 7] = [
    None,
    Some(Color(0x100000)),
    Some(Color(0xA06060)),
    Some(Color(0x8A3030)),
    Some(Color(0x701010)),
    Some(Color(0x500000)),
    Some(Color(0x360000)),
];

/// The indicator lamp the original puts on its Messages button.
///
/// Grey while there is nothing waiting, flashing red while there is. It is
/// decorative, not a control: [`Widget::hit`] returns `None` so a click goes
/// through to the button underneath, which is what the original's does.
pub struct Light {
    base: Base,
    alert: bool,
    /// The ball, generated once. Only its palette changes between phases, so
    /// the pixels are never rebuilt and nothing is allocated per frame.
    img: IndexedImage,
    /// The phase the screen is currently showing, set by `paint`.
    drawn: Option<u8>,
}

impl Light {
    /// Phase changes per second.
    pub const RATE: f64 = 2.5;
    /// How many shades the ball is drawn in.
    pub const SHADES: usize = 6;

    /// `size` 15 is the Python's default and the size the Messages button has
    /// room for.
    pub fn new(id: WidgetId, at: Point, size: usize) -> Light {
        Light {
            base: Base::new(id, Rect::new(at.x, at.y, size as i32, size as i32)),
            alert: false,
            img: IndexedImage::new(size, size, bulb(size, Self::SHADES), LIGHT_GREY.to_vec()),
            drawn: None,
        }
    }

    pub fn set_alert(&mut self, on: bool) {
        self.alert = on;
    }

    pub fn is_alerting(&self) -> bool {
        self.alert
    }

    /// `None` when not alerting; `Some(0)` / `Some(1)` when it is.
    ///
    /// The Python computed this from `time.time()` inside the widget, which
    /// made both phases untestable without sleeping. Taking the frame's `now`
    /// through [`Ctx`] is what lets a golden at `now = 0.0` and another at
    /// `now = 0.2` pin them both.
    pub fn phase(&self, now: f64) -> Option<u8> {
        if !self.alert {
            return None;
        }
        Some(((now * Self::RATE).floor() as i64).rem_euclid(2) as u8)
    }
}

impl Widget for Light {
    widget_boilerplate!();

    /// Decorative, not a control: a click goes through to the button
    /// underneath.
    fn hit(&self, _p: Point, _origin: Point, _th: &Theme) -> Option<WidgetId> {
        None
    }

    /// Whether the screen is out of date — asked by the desktop before it draws.
    ///
    /// Deliberately not "am I blinking": a redraw here costs a redraw of the
    /// whole desktop, so the lamp asks for one when it changes colour, five
    /// times a second, rather than on all thirty frames.
    fn stale(&self, now: f64) -> bool {
        self.phase(now) != self.drawn
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let phase = self.phase(cx.now);
        self.drawn = phase;
        let pal = match phase {
            None => LIGHT_GREY,
            Some(0) => LIGHT_RED,
            Some(_) => LIGHT_RED_OFF,
        };
        // Cleared and refilled rather than indexed: the palette is the only
        // thing that changes between phases, and this cannot panic on a palette
        // that has been resized underneath us.
        self.img.palette.clear();
        self.img.palette.extend_from_slice(&pal);
        s.blit_indexed(at, &self.img, 1, 1);
    }
}

// --- tests -----------------------------------------------------------------
//
// Two kinds, and the split is deliberate. The layout tests draw nothing: they
// run against `NullSurface`, which measures text for real and discards every
// shape, so they can assert an exact caret column or an exact thumb height
// without a buffer anywhere. The goldens draw everything, because "does this
// look right" is not a property you can assert — it is a picture somebody has
// to look at, and a hash is only what stops it changing behind your back
// afterwards.
//
// The overflow cases are tested, not the comfortable ones. "Buttons look
// distorted", "buttons fall off windows" and "text keeps overflowing" were all
// real reports against the Python, and each one was a string that was longer
// than the box somebody had measured it against by eye.

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raster::{assert_golden, render_to_buffer, NullSurface};
    use crate::theme::Theme;

    fn ctx(th: &Theme) -> Ctx<'_> {
        Ctx {
            theme: th,
            now: 0.0,
        }
    }

    fn null() -> NullSurface {
        NullSurface::new(1.0)
    }

    // --- fit_text ----------------------------------------------------------

    #[test]
    fn fit_text_leaves_a_string_that_fits_alone() {
        let th = Theme::default();
        let mut s = null();
        assert_eq!(fit_text(&mut s, "Connect", 400, th.font), "Connect");
        assert_eq!(fit_text(&mut s, "", 400, th.font), "");
    }

    #[test]
    fn fit_text_ellipsises_and_the_result_fits() {
        let th = Theme::default();
        let mut s = null();
        // The overflow case, not the comfortable one: a server name in a
        // 60-pixel button.
        let out = fit_text(&mut s, "Related Servers/Sites", 60, th.font);
        assert!(out.ends_with("..."), "{out:?}");
        assert!(out.len() < "Related Servers/Sites".len());
        assert!(
            s.text_width(&out, th.font) <= 60,
            "{out:?} is {} px, room was 60",
            s.text_width(&out, th.font)
        );
    }

    #[test]
    fn fit_text_gives_nothing_at_zero_width_and_an_overflowing_mark_when_only_the_mark_fits() {
        let th = Theme::default();
        let mut s = null();
        assert_eq!(fit_text(&mut s, "anything", 0, th.font), "");
        assert_eq!(fit_text(&mut s, "anything", -20, th.font), "");
        // Narrower than "..." itself. The Python returns the ellipsis anyway
        // and so do we: a cell that silently draws nothing is worse than one
        // that overflows by two pixels. Documented on `fit_text`.
        let ell = s.text_width("...", th.font);
        let out = fit_text(&mut s, "anything", ell - 1, th.font);
        assert_eq!(out, "...");
    }

    #[test]
    fn fit_text_slices_by_character_not_by_byte() {
        let th = Theme::default();
        let mut s = null();
        // A byte slice through any of these panics. A KDX nickname is latin-1
        // off the wire and is exactly where that happens.
        for text in [
            "Ärger über Ölpreise",
            "日本語のテキスト",
            "naïve café — résumé",
        ] {
            for w in [1, 4, 12, 30, 77, 400] {
                let out = fit_text(&mut s, text, w, th.font);
                assert!(text.starts_with(out.trim_end_matches('.')) || out == "...");
            }
        }
    }

    #[test]
    fn fit_text_is_monotone_in_width() {
        // The binary search inside `fit_text` is only correct if prefix width
        // is monotone in prefix length; this is the visible consequence, and it
        // is checked over a corpus that VARIES THE CONDITION rather than over
        // the one string that happened to be handy.
        let th = Theme::default();
        let mut s = null();
        let corpus = [
            "MMMMMMMMMM",
            "iiiiiiiiii",
            "il1|il1|il1|",
            "Related Servers/Sites",
            "Ärger über Ölpreise",
            "▴ ▾ • │ arrows and bullets",
            "mixed ÅÄÖ MMM iii ▴▾ text",
        ];
        for text in corpus {
            let mut last = 0;
            for w in 0..=s.text_width(text, th.font) + 4 {
                let cut = fit_text(&mut s, text, w, th.font);
                let got = s.text_width(&cut, th.font);
                // Not "never shrinks" — the ellipsis makes a one-pixel-wider
                // budget occasionally buy a shorter string — but it must never
                // run away, and once the whole string fits it must stay whole.
                assert!(
                    got <= w.max(s.text_width("...", th.font)),
                    "{text:?} at {w}"
                );
                last = got;
            }
            assert_eq!(
                last,
                s.text_width(text, th.font),
                "{text:?} never became whole"
            );
        }
    }

    // --- the small widgets -------------------------------------------------

    #[test]
    fn a_button_clicks_only_when_the_release_lands_inside_it() {
        let th = Theme::default();
        let cx = ctx(&th);
        let mut b = Button::new(1, Point::new(10, 10), 80, "OK", &th);
        let origin = Point::new(100, 100);
        let inside = Point::new(120, 115);
        let outside = Point::new(400, 400);
        let mut ev = Vec::new();

        b.on_mouse_down(inside, origin, MouseButton::Primary, &cx, &mut ev);
        assert!(b.is_pressed());
        b.on_mouse_up(inside, origin, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(1, EventKind::Clicked)]);
        assert!(!b.is_pressed());

        // Press, slide off, release: nothing. Changing your mind is a gesture.
        ev.clear();
        b.on_mouse_down(inside, origin, MouseButton::Primary, &cx, &mut ev);
        b.on_mouse_up(outside, origin, MouseButton::Primary, &cx, &mut ev);
        assert!(ev.is_empty());

        // Disabled: no press, no click.
        ev.clear();
        b.base_mut().enabled = false;
        b.on_mouse_down(inside, origin, MouseButton::Primary, &cx, &mut ev);
        assert!(!b.is_pressed());
        b.on_mouse_up(inside, origin, MouseButton::Primary, &cx, &mut ev);
        assert!(ev.is_empty());
    }

    #[test]
    fn a_button_label_longer_than_the_button_is_ellipsised() {
        // "Buttons look distorted" / "text keeps overflowing": the drawn label
        // must fit inside w - 8 whatever the caller passes in.
        let th = Theme::default();
        let mut s = null();
        for w in [24, 40, 90, 200] {
            let label = fit_text(&mut s, "Disconnect from this server", w - 8, th.font);
            assert!(
                s.text_width(&label, th.font) <= (w - 8).max(s.text_width("...", th.font)),
                "w={w} label={label:?}"
            );
        }
    }

    #[test]
    fn a_checkbox_toggles_by_click_space_and_return() {
        let th = Theme::default();
        let cx = ctx(&th);
        let mut c = CheckBox::new(7, Point::new(0, 0), "Download Files", &th);
        let mut ev = Vec::new();
        assert!(!c.is_checked());

        c.on_mouse_down(
            Point::new(2, 2),
            Point::default(),
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert!(c.is_checked());
        assert_eq!(ev, vec![Event::new(7, EventKind::Toggled(true))]);

        ev.clear();
        assert!(c.on_key(Key::Space, Some(' '), Mods::default(), &cx, &mut ev));
        assert!(!c.is_checked());
        assert!(c.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev));
        assert!(c.is_checked());
        assert_eq!(ev.len(), 2);

        // Disabled boxes do not move, and do not claim the key either.
        ev.clear();
        c.base_mut().enabled = false;
        assert!(!c.on_key(Key::Space, Some(' '), Mods::default(), &cx, &mut ev));
        c.on_mouse_down(
            Point::new(2, 2),
            Point::default(),
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert!(c.is_checked());
        assert!(ev.is_empty());
    }

    #[test]
    fn a_text_field_edits_by_character_not_by_byte() {
        let th = Theme::default();
        let cx = ctx(&th);
        let mut f = TextField::new(3, Point::default(), 120, &th);
        let mut ev = Vec::new();
        for c in "Ärger".chars() {
            assert!(f.on_key(Key::Char, Some(c), Mods::default(), &cx, &mut ev));
        }
        assert_eq!(f.value(), "Ärger");
        assert_eq!(f.caret(), 5);
        // Left past the multi-byte character, then insert in front of it.
        for _ in 0..5 {
            f.on_key(Key::Left, None, Mods::default(), &cx, &mut ev);
        }
        assert_eq!(f.caret(), 0);
        f.on_key(Key::Char, Some('x'), Mods::default(), &cx, &mut ev);
        assert_eq!(f.value(), "xÄrger");
        // Backspace at the start does nothing and says nothing.
        f.on_key(Key::Left, None, Mods::default(), &cx, &mut ev);
        ev.clear();
        assert!(f.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev));
        assert!(ev.is_empty());
        // And at the end it removes one CHARACTER.
        for _ in 0..6 {
            f.on_key(Key::Right, None, Mods::default(), &cx, &mut ev);
        }
        f.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev);
        assert_eq!(f.value(), "xÄrge");
    }

    #[test]
    fn a_text_field_consumes_return_only_when_it_submits() {
        // This return value is the whole Enter fall-through: a field that does
        // not submit must leave the key for the window's default button.
        let th = Theme::default();
        let cx = ctx(&th);
        let mut ev = Vec::new();

        let mut plain = TextField::new(1, Point::default(), 100, &th);
        assert!(!plain.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev));
        assert!(ev.is_empty());

        let mut chat = TextField::new(2, Point::default(), 100, &th).submit_on_enter(true);
        assert!(chat.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev));
        assert_eq!(ev, vec![Event::new(2, EventKind::Submitted)]);
    }

    #[test]
    fn a_text_field_scrolls_its_view_to_keep_the_caret_visible() {
        // Measured, not assumed — and the assertion is the measured one: after
        // painting, what is between `view` and the caret fits in the box.
        let th = Theme::default();
        let cx = ctx(&th);
        let mut s = null();
        let mut f = TextField::new(1, Point::default(), 100, &th);
        f.set_value("kdx://someserver.example.org:10101/a/very/long/path");
        f.on_focus(true);
        f.paint(&mut s, Point::new(0, 0), &cx);
        assert!(f.view > 0, "the view never scrolled");
        let shown = f.shown();
        let head = char_slice(&shown, f.view, f.caret);
        assert!(
            s.text_width(head, th.font_mono) <= 100 - 8,
            "caret ran out of the box: {head:?}"
        );
        // Typing at the front scrolls it back.
        let mut ev = Vec::new();
        for _ in 0..60 {
            f.on_key(Key::Left, None, Mods::default(), &cx, &mut ev);
        }
        f.paint(&mut s, Point::new(0, 0), &cx);
        assert_eq!(f.view, 0);
    }

    #[test]
    fn a_secret_field_is_measured_as_stars() {
        let th = Theme::default();
        let mut f = TextField::new(1, Point::default(), 100, &th).secret(true);
        f.set_value("hunter2");
        assert_eq!(f.shown(), "*******");
        assert_eq!(f.value(), "hunter2");
    }

    // --- Scrollbar ---------------------------------------------------------

    #[test]
    fn a_scrollbar_thumb_fills_the_track_when_there_is_nothing_to_scroll() {
        let mut sb = Scrollbar::new(1, Point::default(), 120);
        let track = sb.track_h();
        for (total, page) in [(0, 10), (5, 10), (10, 10)] {
            sb.set_range(total, page, 0);
            assert_eq!(sb.thumb(), (0, track), "total={total} page={page}");
        }
    }

    #[test]
    fn a_scrollbar_thumb_moves_from_the_top_of_the_track_to_the_bottom() {
        // VARY THE CONDITION: a modest list, a page of one, and a list far
        // larger than any track. The property is the same in all three — top 0
        // puts the thumb at the top, and the last row puts its bottom edge on
        // the bottom of the track.
        for (total, page) in [(50, 10), (1000, 1), (2_000_000, 25)] {
            let mut sb = Scrollbar::new(1, Point::default(), 120);
            let track = sb.track_h();
            sb.set_range(total, page, 0);
            let (off0, h0) = sb.thumb();
            assert_eq!(off0, 0);
            assert!(h0 >= 12, "thumb {h0} px for total={total}");
            assert!(h0 <= track);
            sb.set_range(total, page, total - page);
            let (off1, h1) = sb.thumb();
            assert_eq!(h1, h0);
            assert_eq!(off1 + h1, track, "total={total} page={page}");
        }
    }

    #[test]
    fn a_scrollbar_shorter_than_its_own_minimum_thumb_still_answers() {
        // The 12-pixel floor is a minimum GRAB AREA, not a measured constant,
        // and on a track shorter than that the thumb overhangs. Stated on
        // `thumb`, checked here so nobody "fixes" it into a zero-height thumb
        // that cannot be grabbed.
        let mut sb = Scrollbar::new(1, Point::new(0, 0), 9);
        sb.set_range(400, 2, 100);
        let (off, h) = sb.thumb();
        assert!(h >= 12);
        assert!(off <= 0.max(sb.track_h()));
        // And a zero-height bar does not divide by zero or panic.
        let mut tiny = Scrollbar::new(1, Point::new(0, 0), 0);
        tiny.set_range(10, 1, 5);
        let _ = tiny.thumb();
    }

    #[test]
    fn a_scrollbar_reports_arrows_paging_and_dragging() {
        let th = Theme::default();
        let cx = ctx(&th);
        let mut sb = Scrollbar::new(9, Point::new(0, 0), 120);
        sb.set_range(100, 10, 50);
        let o = Point::default();
        let a = sb.arrow_h();
        let mut ev = Vec::new();

        sb.on_mouse_down(Point::new(0, a / 2), o, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(9, EventKind::Scrolled(49))]);

        ev.clear();
        sb.on_mouse_down(Point::new(0, 119), o, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(9, EventKind::Scrolled(50))]);

        // Above the thumb: a page up.
        ev.clear();
        sb.on_mouse_down(Point::new(0, a + 1), o, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(9, EventKind::Scrolled(40))]);

        // Grab the thumb and drag it to the bottom.
        ev.clear();
        let (off, hgt) = sb.thumb();
        sb.on_mouse_down(
            Point::new(0, a + off + hgt / 2),
            o,
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert!(ev.is_empty(), "grabbing the thumb is not a scroll");
        sb.on_mouse_move(Point::new(0, 400), o, &cx, &mut ev);
        assert_eq!(sb.top(), 90);
        sb.on_mouse_up(Point::new(0, 400), o, MouseButton::Primary, &cx, &mut ev);
        // Released: further movement is not a drag.
        let before = sb.top();
        sb.on_mouse_move(Point::new(0, 0), o, &cx, &mut ev);
        assert_eq!(sb.top(), before);
    }

    #[test]
    fn a_horizontal_scrollbar_reads_the_x_axis() {
        // The same scene as the vertical test, laid on its side: the arrows are
        // at the left and right ends and the pointer's x is what counts.
        let th = Theme::default();
        let cx = ctx(&th);
        let mut sb = Scrollbar::horizontal(9, Point::new(0, 0), 120);
        assert_eq!(sb.axis(), Axis::Horizontal);
        sb.set_range(100, 10, 50);
        let o = Point::default();
        let a = sb.arrow_h();
        let mut ev = Vec::new();

        // Left arrow → back one.
        sb.on_mouse_down(Point::new(a / 2, 0), o, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(9, EventKind::Scrolled(49))]);

        // Right arrow → forward one.
        ev.clear();
        sb.on_mouse_down(Point::new(119, 0), o, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(9, EventKind::Scrolled(50))]);

        // Left of the thumb but past the arrow → a page back.
        ev.clear();
        sb.on_mouse_down(Point::new(a + 1, 0), o, MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ev, vec![Event::new(9, EventKind::Scrolled(40))]);

        // Grab the thumb and drag it to the far right.
        ev.clear();
        let (off, hgt) = sb.thumb();
        sb.on_mouse_down(
            Point::new(a + off + hgt / 2, 0),
            o,
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert!(ev.is_empty(), "grabbing the thumb is not a scroll");
        sb.on_mouse_move(Point::new(400, 0), o, &cx, &mut ev);
        assert_eq!(sb.top(), 90);
    }

    // --- Menu --------------------------------------------------------------

    #[test]
    fn a_menu_widens_to_its_widest_label_when_it_is_measured() {
        let th = Theme::default();
        let cx = ctx(&th);
        let mut s = null();
        let items = vec![
            MenuItem::new("Get Info", 1),
            MenuItem::separator(),
            MenuItem::new("Disconnect From This Server And Forget It", 2),
        ];
        let mut m = Menu::new(1, Point::default(), items);
        let guessed = m.base().rect.w;
        m.measure(&mut s, &cx);
        let real = m.base().rect.w;
        let widest = s.text_width("Disconnect From This Server And Forget It", th.font);
        assert!(
            real >= widest + Menu::TEXT_X,
            "{real} < {widest} + text inset"
        );
        assert_ne!(
            real, guessed,
            "the seven-pixels-per-character guess survived"
        );
        // And measuring is idempotent.
        m.measure(&mut s, &cx);
        assert_eq!(m.base().rect.w, real);
    }

    #[test]
    fn a_menu_maps_a_click_to_the_item_under_it_across_separators() {
        let th = Theme::default();
        let cx = ctx(&th);
        let items = vec![
            MenuItem::new("A", 10),
            MenuItem::separator(),
            MenuItem::new("B", 11).disabled(),
            MenuItem::new("C", 12),
        ];
        let m = Menu::new(1, Point::new(0, 0), items);
        let o = Point::default();
        let r = th.row_h;
        assert_eq!(m.item_at(Menu::PAD, o, &th), Some(0));
        assert_eq!(m.item_at(Menu::PAD + r, o, &th), None, "the separator");
        assert_eq!(m.item_at(Menu::PAD + r + Menu::SEP_H, o, &th), Some(2));
        assert_eq!(m.item_at(Menu::PAD + 2 * r + Menu::SEP_H, o, &th), Some(3));
        assert_eq!(m.item_at(10_000, o, &th), None);

        let mut m = m;
        let mut ev = Vec::new();
        m.on_mouse_down(
            Point::new(5, Menu::PAD),
            o,
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert_eq!(ev, vec![Event::new(1, EventKind::MenuPicked(10))]);
        // A disabled item is not a command.
        ev.clear();
        m.on_mouse_down(
            Point::new(5, Menu::PAD + r + Menu::SEP_H),
            o,
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert!(ev.is_empty());
        // Hover follows the pointer and clears off the end.
        m.on_mouse_move(Point::new(5, Menu::PAD), o, &cx, &mut ev);
        assert_eq!(m.hover(), Some(0));
        m.on_mouse_move(Point::new(5, 10_000), o, &cx, &mut ev);
        assert_eq!(m.hover(), None);
    }

    #[test]
    fn every_menu_glyph_is_a_picture_and_not_noise() {
        // The Python's data was ragged and the chunk-by-9 silently truncated
        // seven of the eleven. The array type checks the width; this checks
        // that what is in it is actually drawn on.
        for icon in MenuIcon::ALL {
            let img = icon.image();
            assert_eq!(img.w, MENU_ICON_W);
            assert_eq!(img.h, MENU_ICON_H);
            assert_eq!(img.pixels.len(), MENU_ICON_W * MENU_ICON_H);
            assert!(
                img.pixels.iter().all(|&p| p <= 1),
                "{icon:?} has a stray index"
            );
            let ink = img.pixels.iter().filter(|&&p| p == 1).count();
            assert!((6..40).contains(&ink), "{icon:?} has {ink} lit pixels");
            let rows_with_ink = img
                .pixels
                .chunks(MENU_ICON_W)
                .filter(|r| r.contains(&1))
                .count();
            assert!(
                rows_with_ink >= 3,
                "{icon:?} lights only {rows_with_ink} rows"
            );
        }
    }

    // --- Light -------------------------------------------------------------

    #[test]
    fn a_light_is_dark_until_it_alerts_and_then_it_alternates() {
        let mut l = Light::new(1, Point::default(), 15);
        assert_eq!(l.phase(0.0), None);
        assert_eq!(l.phase(123.456), None);
        l.set_alert(true);
        // RATE is 2.5 phases per second, so a phase lasts 0.4 s. Worth pinning:
        // the port contract suggested goldens at now = 0.0 and now = 0.2, and
        // those are the SAME phase — 0.2 * 2.5 = 0.5, which floors to 0. The
        // sheet goldens below use 0.0 and 0.5 for that reason.
        assert_eq!(l.phase(0.0), Some(0));
        assert_eq!(l.phase(0.2), Some(0));
        assert_eq!(l.phase(0.399), Some(0));
        assert_eq!(l.phase(0.4), Some(1));
        assert_eq!(l.phase(0.5), Some(1));
        assert_eq!(l.phase(0.8), Some(0));
    }

    #[test]
    fn a_light_asks_for_a_redraw_only_when_its_colour_actually_changed() {
        let th = Theme::default();
        let mut s = null();
        let mut l = Light::new(1, Point::default(), 15);
        assert!(
            !l.stale(0.0),
            "a grey lamp that has never been drawn is grey"
        );
        l.set_alert(true);
        assert!(l.stale(0.0));
        l.paint(
            &mut s,
            Point::default(),
            &Ctx {
                theme: &th,
                now: 0.0,
            },
        );
        assert!(!l.stale(0.0), "same phase, already on screen");
        assert!(!l.stale(0.3), "still the same phase");
        assert!(l.stale(0.4), "the phase turned over");
    }

    #[test]
    fn a_light_is_not_clickable() {
        let th = Theme::default();
        let l = Light::new(1, Point::new(0, 0), 15);
        // Dead centre of it, and still nothing: the click belongs to the button
        // underneath.
        assert_eq!(l.hit(Point::new(7, 7), Point::default(), &th), None);
    }

    #[test]
    fn the_bulb_is_a_ball_with_transparent_corners_and_a_rim() {
        let px = bulb(15, Light::SHADES);
        assert_eq!(px.len(), 15 * 15);
        assert_eq!(px[0], 0, "the corner is outside the circle");
        assert_eq!(px[14], 0);
        assert_eq!(px[15 * 15 - 1], 0);
        assert!(px.contains(&1), "no rim");
        // The highlight is up and to the left of centre, so the brightest pixel
        // is there and the darkest is down and to the right. That gradient IS
        // the illusion; without it the lamp is a flat disc.
        let at = |x: usize, y: usize| px[y * 15 + x];
        assert!(at(4, 4) < at(10, 10), "the ball is lit from the wrong side");
        // Any size at all, which is why it is generated rather than drawn.
        for size in [5, 8, 15, 32] {
            assert_eq!(bulb(size, Light::SHADES).len(), size * size);
        }
    }

    // --- the tree ----------------------------------------------------------

    fn tree(th: &Theme) -> Panel {
        let mut root = Panel::new(100, Rect::new(0, 0, 300, 200));
        let mut inner = Panel::new(200, Rect::new(20, 20, 200, 100));
        inner
            .base_mut()
            .add(Box::new(Button::new(201, Point::new(5, 5), 60, "A", th)));
        inner
            .base_mut()
            .add(Box::new(Button::new(202, Point::new(5, 5), 60, "B", th)));
        root.base_mut().add(Box::new(inner));
        root.base_mut()
            .add(Box::new(Label::new(300, Point::new(250, 10), "hi")));
        root
    }

    #[test]
    fn find_and_locate_reach_every_node_with_the_right_origin() {
        let th = Theme::default();
        let mut root = tree(&th);
        assert!(find(&root, 202).is_some());
        assert!(find(&root, 999).is_none());
        let (w, origin) = locate_mut(&mut root, 202, Point::default()).unwrap();
        assert_eq!(w.base().id, 202);
        // `origin` is the PARENT's absolute origin: root(0,0) + inner(20,20).
        assert_eq!(origin, Point::new(20, 20));
        // And the typed lookup the application slice actually uses.
        assert_eq!(widget_mut::<Button>(&mut root, 201).unwrap().text(), "A");
        assert!(
            widget_mut::<Label>(&mut root, 201).is_none(),
            "downcast to the wrong type"
        );
    }

    #[test]
    fn hit_testing_prefers_the_child_drawn_on_top_and_skips_hidden_ones() {
        let th = Theme::default();
        let mut root = tree(&th);
        // 201 and 202 sit on top of each other; 202 was added last, so it is
        // drawn last, so it is hit first.
        assert_eq!(
            root.hit(Point::new(30, 30), Point::default(), &th),
            Some(202)
        );
        find_mut(&mut root, 202).unwrap().base_mut().visible = false;
        assert_eq!(
            root.hit(Point::new(30, 30), Point::default(), &th),
            Some(201)
        );
        find_mut(&mut root, 200).unwrap().base_mut().visible = false;
        assert_eq!(
            root.hit(Point::new(30, 30), Point::default(), &th),
            Some(100)
        );
        assert_eq!(root.hit(Point::new(-1, -1), Point::default(), &th), None);
    }

    /// A widget that eats wheel notches, for the bubbling test.
    struct Wheelie {
        base: Base,
        rows: i32,
        greedy: bool,
    }
    impl Widget for Wheelie {
        widget_boilerplate!();
        fn paint(&mut self, _s: &mut dyn Surface, _at: Point, _cx: &Ctx) {}
        fn on_wheel(&mut self, rows: i32, _cx: &Ctx, _ev: &mut Vec<Event>) -> bool {
            if self.greedy {
                self.rows += rows;
            }
            self.greedy
        }
    }

    #[test]
    fn a_wheel_notch_bubbles_outwards_until_something_wants_it() {
        let th = Theme::default();
        let cx = ctx(&th);
        let mut ev = Vec::new();
        let mut outer = Wheelie {
            base: Base::new(1, Rect::new(0, 0, 200, 200)),
            rows: 0,
            greedy: true,
        };
        let inner = Wheelie {
            base: Base::new(2, Rect::new(10, 10, 50, 50)),
            rows: 0,
            greedy: false,
        };
        outer.base_mut().add(Box::new(inner));

        // Over the uninterested child: the parent gets it.
        assert!(route_wheel(
            &mut outer,
            Point::new(20, 20),
            Point::default(),
            3,
            &cx,
            &mut ev
        ));
        assert_eq!(outer.rows, 3);
        assert_eq!(
            widget_mut::<Wheelie>(&mut outer, 2).unwrap().rows,
            0,
            "the child took a notch it said it did not want"
        );
        // Outside everything: nobody.
        assert!(!route_wheel(
            &mut outer,
            Point::new(500, 500),
            Point::default(),
            3,
            &cx,
            &mut ev
        ));

        // Now let the child want it, and the parent must not also get it.
        widget_mut::<Wheelie>(&mut outer, 2).unwrap().greedy = true;
        assert!(route_wheel(
            &mut outer,
            Point::new(20, 20),
            Point::default(),
            -1,
            &cx,
            &mut ev
        ));
        assert_eq!(widget_mut::<Wheelie>(&mut outer, 2).unwrap().rows, -1);
        assert_eq!(outer.rows, 3, "the notch was delivered twice");
    }

    #[test]
    fn staleness_is_asked_of_the_whole_tree_and_of_nothing_that_left_it() {
        let th = Theme::default();
        let mut root = Panel::new(1, Rect::new(0, 0, 100, 100));
        assert!(!any_stale(&root, 0.0));
        let mut lamp = Light::new(2, Point::new(4, 4), 15);
        lamp.set_alert(true);
        root.base_mut().add(Box::new(lamp));
        assert!(any_stale(&root, 0.0));
        // Hiding it is enough on its own: `draw_tree` will not paint a hidden
        // widget, so a hidden lamp that still reported itself stale would spin
        // the redraw loop for ever.
        find_mut(&mut root, 2).unwrap().base_mut().visible = false;
        assert!(!any_stale(&root, 0.0));
        find_mut(&mut root, 2).unwrap().base_mut().visible = true;
        assert!(any_stale(&root, 0.0));
        // Closing the window removes the lamp from the tree, and with it the
        // reason to redraw. `Desktop.blinkers` never did this, which is why a
        // closed window pinned the client at 30 fps for ever.
        let _ = root.base_mut().children.pop();
        let _ = th;
        assert!(!any_stale(&root, 0.0));
    }

    #[test]
    fn largest_of_role_finds_the_one_you_are_looking_at() {
        let th = Theme::default();
        let mut root = Panel::new(1, Rect::new(0, 0, 400, 300));
        root.base_mut()
            .add(Box::new(Button::new(2, Point::new(0, 0), 40, "small", &th)));
        root.base_mut().add(Box::new(
            Button::new(3, Point::new(0, 40), 200, "big", &th).height(60),
        ));
        assert_eq!(largest_of_role(&root, Role::Button), Some(3));
        assert_eq!(largest_of_role(&root, Role::List), None);
        // A hidden widget is not the one you are looking at.
        find_mut(&mut root, 3).unwrap().base_mut().visible = false;
        assert_eq!(largest_of_role(&root, Role::Button), Some(2));
    }

    #[test]
    fn retheme_moves_the_colours_a_widget_was_built_with() {
        let before = Theme::default();
        let after = Theme {
            accent: Color(0x0000FF),
            text: Color(0x00FF00),
            ..Theme::default()
        };

        let mut root = Panel::new(1, Rect::new(0, 0, 100, 100)).color(before.accent);
        // A label built with the theme's accent moves; one built with a colour
        // the theme never used stays where it is. That is the KDX wordmark, and
        // it is the whole reason `retheme` exists.
        root.base_mut().add(Box::new(
            Label::new(2, Point::default(), "KDX").color(before.accent),
        ));
        root.base_mut().add(Box::new(
            Label::new(3, Point::default(), "custom").color(Color(0x123456)),
        ));
        // A label with no colour of its own reads the theme every frame and has
        // nothing to move.
        root.base_mut()
            .add(Box::new(Label::new(4, Point::default(), "plain")));

        let moved = crate::theme::retheme(&mut root, &before, &after);
        assert_eq!(moved, 2);
        assert_eq!(
            root.base()
                .children
                .iter()
                .filter_map(|c| c.as_ref().as_any().downcast_ref::<Label>())
                .map(|l| l.color)
                .collect::<Vec<_>>(),
            vec![Some(after.accent), Some(Color(0x123456)), None]
        );
    }

    // --- goldens -----------------------------------------------------------
    //
    // One sheet with every small widget in both states, rendered twice at two
    // different clock phases. It is the artifact this file's claims about how
    // things look are made against: `target/golden/widgets_sheet_phase0.png`.

    const SHEET_W: i32 = 470;
    const SHEET_H: i32 = 430;

    /// An 8x8 two-colour bitmap, standing in for a KDX user icon so the golden
    /// covers `Icon` without needing a file on disk.
    fn stand_in_icon() -> Rc<IndexedImage> {
        let mut px = Vec::with_capacity(64);
        for y in 0..8usize {
            for x in 0..8usize {
                px.push(if (x / 2 + y / 2) % 2 == 0 { 1 } else { 2 });
            }
        }
        Rc::new(IndexedImage::new(
            8,
            8,
            px,
            vec![None, Some(Color(0x00CC44)), Some(Color(0x004422))],
        ))
    }

    fn build_sheet(th: &Theme) -> Panel {
        let mut root = Panel::new(0, Rect::new(0, 0, SHEET_W, SHEET_H));

        // Buttons: normal, pressed, disabled, default-ringed, and one whose
        // label does not fit.
        root.base_mut().add(Box::new(Button::new(
            1,
            Point::new(12, 12),
            90,
            "Connect",
            th,
        )));
        root.base_mut().add(Box::new(Button::new(
            2,
            Point::new(112, 12),
            90,
            "Pressed",
            th,
        )));
        let mut off = Button::new(3, Point::new(212, 12), 90, "Disabled", th);
        off.base_mut().enabled = false;
        root.base_mut().add(Box::new(off));
        root.base_mut().add(Box::new(
            Button::new(4, Point::new(322, 12), 90, "OK", th).default(true),
        ));
        root.base_mut().add(Box::new(Button::new(
            5,
            Point::new(12, 42),
            90,
            "Disconnect from this server",
            th,
        )));

        // Fields: empty, secret, focused with a caret, and one scrolled so far
        // that its start is off the left edge.
        root.base_mut()
            .add(Box::new(TextField::new(10, Point::new(112, 42), 120, th)));
        root.base_mut().add(Box::new(
            TextField::new(11, Point::new(242, 42), 120, th)
                .secret(true)
                .text("hunter2"),
        ));
        root.base_mut().add(Box::new(
            TextField::new(12, Point::new(12, 72), 160, th).text("guest"),
        ));
        root.base_mut().add(Box::new(
            TextField::new(13, Point::new(182, 72), 180, th)
                .text("kdx://someserver.example.org:10101/files"),
        ));

        // Check boxes: off, on, focused, and one whose label overflows.
        root.base_mut().add(Box::new(
            CheckBox::new(20, Point::new(12, 104), "Download Files", th).width(140),
        ));
        root.base_mut().add(Box::new(
            CheckBox::new(21, Point::new(162, 104), "Upload Files", th)
                .width(140)
                .checked(true),
        ));
        root.base_mut().add(Box::new(
            CheckBox::new(22, Point::new(312, 104), "Delete Files", th)
                .width(140)
                .checked(true),
        ));
        root.base_mut().add(Box::new(
            CheckBox::new(
                23,
                Point::new(12, 126),
                "Create Folders And Delete Them Again",
                th,
            )
            .width(140),
        ));

        // Labels: plain, coloured, capped.
        root.base_mut().add(Box::new(Label::new(
            30,
            Point::new(162, 133),
            "Plain label",
        )));
        root.base_mut().add(Box::new(
            Label::new(31, Point::new(262, 133), "KDX")
                .color(Color(0xCC2222))
                .font(th.font),
        ));
        root.base_mut().add(Box::new(
            Label::new(
                32,
                Point::new(312, 133),
                "the server refused the connection",
            )
            .max_w(140),
        ));

        // A menu with all eleven glyphs and a separator.
        let mut items: Vec<MenuItem> = MenuIcon::ALL
            .iter()
            .enumerate()
            .map(|(i, ic)| MenuItem::new(format!("{ic:?}"), 0x1000 + i as u32).icon(*ic))
            .collect();
        items.insert(6, MenuItem::separator());
        items[9] = items[9].clone().disabled();
        root.base_mut()
            .add(Box::new(Menu::new(40, Point::new(12, 156), items)));

        // Scrollbars at the top, the middle and the bottom of their range.
        for (n, (id, top)) in [(50u32, 0i32), (51, 45), (52, 90)].iter().enumerate() {
            let mut sb = Scrollbar::new(*id, Point::new(200 + n as i32 * 22, 156), 150);
            sb.set_range(100, 10, *top);
            root.base_mut().add(Box::new(sb));
        }

        // An icon at 1:1 and at 3x.
        root.base_mut().add(Box::new(Icon::new(
            60,
            Point::new(280, 156),
            stand_in_icon(),
            1,
        )));
        root.base_mut().add(Box::new(Icon::new(
            61,
            Point::new(300, 156),
            stand_in_icon(),
            3,
        )));

        // Three lamps: quiet, and two alerting so both phases are on one sheet.
        root.base_mut()
            .add(Box::new(Light::new(70, Point::new(280, 190), 15)));
        let mut alert = Light::new(71, Point::new(300, 190), 15);
        alert.set_alert(true);
        root.base_mut().add(Box::new(alert));
        let mut big = Light::new(72, Point::new(320, 190), 24);
        big.set_alert(true);
        root.base_mut().add(Box::new(big));

        root
    }

    fn draw_sheet(now: f64) -> crate::raster::Buffer {
        let th = Theme::default();
        let mut root = build_sheet(&th);
        let cx = Ctx { theme: &th, now };
        // Drive the states through the real input path rather than reaching
        // into private fields: a golden that was posed by hand does not prove
        // the input path puts the widget in that pose.
        let mut ev = Vec::new();
        let o = Point::default();
        find_mut(&mut root, 2).unwrap().on_mouse_down(
            Point::new(150, 20),
            o,
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        find_mut(&mut root, 12).unwrap().on_focus(true);
        find_mut(&mut root, 13).unwrap().on_focus(true);
        find_mut(&mut root, 22).unwrap().on_focus(true);
        widget_mut::<Menu>(&mut root, 40).unwrap().hover = Some(2);

        render_to_buffer(SHEET_W, SHEET_H, 1.0, |s| {
            // The menu is the one widget that has to be measured before it is
            // placed; the Desktop does this for a popup, and so do we.
            widget_mut::<Menu>(&mut root, 40).unwrap().measure(s, &cx);
            draw_tree(&mut root, s, Point::default(), &cx);
        })
    }

    #[test]
    fn golden_menu_icons() {
        // All eleven glyphs at eight times life size, because at life size a
        // 9x5 picture is indistinguishable from noise — which is precisely why
        // nobody noticed that seven of the Python's were sliding sideways. This
        // is the artifact that says they are glyphs.
        let th = Theme::default();
        let cell = 9 * 8 + 10;
        let rows = MenuIcon::ALL.len().div_ceil(6) as i32;
        let buf = render_to_buffer(cell * 6, rows * (5 * 8 + 22) + 10, 1.0, |s| {
            s.clear(th.chrome);
            for (i, icon) in MenuIcon::ALL.iter().enumerate() {
                let (col, row) = (i % 6, i / 6);
                let at = Point::new(col as i32 * cell + 5, row as i32 * (5 * 8 + 22) + 5);
                s.blit_indexed(at, &icon.image(), 8, 1);
                s.text(
                    Point::new(at.x, at.y + 5 * 8 + 8),
                    &format!("{icon:?}"),
                    th.text_dim,
                    th.font_small,
                    Anchor::NorthWest,
                );
            }
        });
        assert_golden("widgets_menu_icons", &buf, 0x6def_fe0d_5767_f212);
    }

    #[test]
    fn golden_widget_sheet_phase0() {
        assert_golden(
            "widgets_sheet_phase0",
            &draw_sheet(0.0),
            0xfc27_e140_61b0_95cd,
        );
    }

    #[test]
    fn golden_widget_sheet_phase1() {
        // 0.5 s, not the 0.2 s the port contract suggested: at RATE = 2.5 a
        // phase lasts 0.4 s, so 0.2 is the SAME phase as 0.0 and the two
        // goldens would have been identical. Varying the condition before
        // writing the number down is the standing lesson, and this is what it
        // caught here.
        assert_golden(
            "widgets_sheet_phase1",
            &draw_sheet(0.5),
            0x6180_8dea_0a11_f888,
        );
    }
}
