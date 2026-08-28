//! App root — the only file in the crate that knows a platform toolkit exists.
//!
//! A port of `impl/kdxui/app.py`, whose own doc comment says the same thing
//! about `tkinter`. Everything below this file speaks [`Key`], [`MouseButton`]
//! and logical pixels; nothing below it has heard of winit, exactly as
//! `widgets.py` spoke Tk keysyms and nothing else did.
//!
//! # Two halves, and the split is deliberate
//!
//! The port contract describes one `App` that both runs an event loop and can
//! "draw one frame into an offscreen buffer". Those are two different things and
//! they are separated here, because **the golden-image tests need the second
//! without the first**:
//!
//! * [`Ui`] is the client minus the platform — the windows, the theme, the font
//!   bank, the scale and the clock. It draws into a [`Buffer`] and has no
//!   window, no event loop and no `winit` type anywhere in its signature. Every
//!   test in the crate that wants a picture uses this.
//! * [`App`] is [`Ui`] plus an event loop and one presenting surface **per
//!   window**.
//!
//! The split is not cosmetic. On macOS an `EventLoop` may only be built on the
//! main thread and panics elsewhere, and on a headless build machine it cannot
//! be built at all — so a render path that went through the platform would make
//! every golden test a test of the display server.
//!
//! # One OS window per KDX window
//!
//! This crate used to put the whole client inside a single window and draw its
//! own title bars into it. It does not any more, and
//! [`crate::window`]'s module comment says why. What that costs *this* file is
//! the interesting part:
//!
//! * A [`Runner`] holds a `HashMap` of [`Host`]s — a `winit::Window`, a
//!   `softbuffer::Surface` and a [`Buffer`] each — keyed by the KDX
//!   [`WidgetId`], plus the reverse map from `winit::window::WindowId`. **Those
//!   are the only two places winit's own ids exist.**
//! * Windows are created by a *reconcile* pass, not by
//!   [`crate::window::WindowSet::add_window`]. `winit` will only build a window
//!   from an `&ActiveEventLoop`, and `add_window` is called from deep inside
//!   application code that has never heard of winit — which is precisely the
//!   property that keeps the test suite alive. So `add_window` records intent
//!   and [`Runner::reconcile`] makes the platform agree.
//! * A `Window` with no `Host` behind it is not a degraded window. It is the
//!   normal state of every window in every test, and it draws.
//!
//! # The redraw model, and the bug that must not come back
//!
//! `app.py` carries a fix whose *shape* is the requirement, not just its
//! comment:
//!
//! > `Desktop.draw` clears `dirty` when it finishes, and the app only draws when
//! > it is set. A check made at the end of a draw could never fire the next one,
//! > because the next draw is exactly what it would be asking for. A flashing
//! > title bar used to stop on whichever half of its cycle it happened to be
//! > drawn in, and started again only when unrelated traffic dirtied the
//! > desktop.
//!
//! So the decision to draw is made **before** drawing and never inside it:
//! [`crate::window::WindowSet::needs_redraw`] is asked on the 33 ms tick, and
//! only it asks the clock-driven widgets. Nothing in this file may test "is
//! anything animating" after a draw. The only thing this round changed is its
//! granularity — one desktop became one window.
//!
//! # Font scaling scales the WHOLE client
//!
//! `TkSurface`'s reasoning, carried across because it is the answer to "why not
//! just make the font bigger":
//!
//! > Every window in this client is laid out at fixed coordinates — 9 pt text in
//! > an 18-pixel row, buttons at x=84 — so making the text bigger by itself
//! > would push it out of everything it sits in. Instead the whole coordinate
//! > space is scaled at the one place every drawing call goes through: layouts
//! > stay exactly as written, and the client is simply drawn larger.
//!
//! # The scale invariant, stated once
//!
//! > **The logical client size is authoritative. The physical size is derived:
//! > `physical = logical x user_scale x os_scale(window)`.** A change in either
//! > scale changes the *physical* size and never the logical one. A user drag
//! > changes the *physical* size, and the logical one is recomputed by division
//! > and floor.
//!
//! Both directions:
//!
//! * The OS resizes a window → `logical = floor(physical / k)` → `Window::resize`
//!   → `reflow` → `WindowResized`. **FLOOR, never round**, for the reason it was
//!   always floored: claiming more room than exists puts a widget off the edge.
//! * `user_scale` changes → every window is asked to become
//!   `logical x new_k` physical pixels. Logical size unchanged, no reflow, no
//!   event. Every window simply gets bigger on screen, which is what a text-size
//!   setting means.
//! * One window crosses displays → only that window's `os_scale` moves. Its
//!   layout does not twitch and no other window notices.
//!
//! **There is one font bank for the whole client, shared by every window at
//! every scale.** `text.rs:301-312` keys the glyph cache on the *physical* em,
//! so *"12 px at scale 1.0 and 6 px at scale 2.0 share entries correctly and
//! nothing has to be cleared per frame."* A bank per window would duplicate
//! megabytes of glyph bitmaps, and clearing the cache on every
//! `ScaleFactorChanged` would re-rasterise every visible glyph thirty times a
//! second whenever two windows on two displays alternate frames. Neither is
//! done: the cache is trimmed only when the *user* changes the text size, and
//! never on a display factor change.

use std::collections::HashMap;
use std::error::Error;
use std::fmt;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::raster::{Buffer, RasterSurface};
use crate::surface::{Point, Rect, Surface};
use crate::text::FontBank;
use crate::theme::Theme;
use crate::widgets::{Ctx, Event, Key, Mods, MouseButton, WidgetId};
use crate::window::WindowSet;

/// One frame at roughly thirty a second — `app.py`'s `self.root.after(33, ...)`.
pub const TICK: Duration = Duration::from_millis(33);

/// The scale clamp, from `App.set_scale`.
pub const MIN_SCALE: f32 = 0.75;
/// See [`MIN_SCALE`].
pub const MAX_SCALE: f32 = 3.0;

// =============================================================================
// Ui — the client, minus the platform
// =============================================================================

/// The whole client except the windows it is presented in.
///
/// Owns the [`WindowSet`], the theme, the font bank and the text-size setting,
/// and can draw any window into a [`Buffer`] with no platform involved at all.
/// See the module comment for why this is a separate type from [`App`].
pub struct Ui {
    wins: WindowSet,
    theme: Theme,
    /// ONE bank, shared by every window at every scale. Held across frames: it
    /// caches rasterised glyphs, and rebuilding it every redraw would
    /// re-rasterise every visible character thirty times a second.
    fonts: FontBank,
    /// What the user asked for — the "text size" setting.
    user_scale: f32,
    start: Instant,
    /// A pinned clock, for tests.
    ///
    /// `Ctx::now` is an `f64` precisely so that a golden image can name the
    /// phase of a blinking lamp; a test that could only read the wall clock
    /// would have to sleep, and a test that sleeps to see an animation is a test
    /// that is sometimes wrong.
    clock: Option<f64>,
    /// Which modifiers are held **now**, as opposed to which were held when a
    /// key was pressed.
    ///
    /// Every other input in this toolkit is an event, and a modifier is the one
    /// thing a caller can need the *state* of: push-to-talk (§9.2's *Transmit
    /// Only When Key Is Down*) is not "a key was pressed", it is "a key is
    /// down", and there is no event for the middle of that.
    ///
    /// It is deliberately not a general held-key set. A printable key that is
    /// held is already delivered as a repeat, and the one gesture that needs
    /// state is this one — so the toolkit grows an accessor rather than a
    /// second input model.
    mods: Mods,
}

impl Ui {
    /// `w` and `h` are the LOGICAL SCREEN the windows are placed on — not a
    /// drawable.
    ///
    /// That is the change this round made to this constructor and it is worth
    /// being blunt about: there is no single buffer any more, so there is no
    /// single pixel size to give. Headless, this is what
    /// [`Ui::render_sheet`] composites onto and what the off-screen clamp
    /// measures against.
    pub fn new(w: u32, h: u32) -> Ui {
        Ui {
            wins: WindowSet::new(w as i32, h as i32),
            theme: Theme::default(),
            fonts: FontBank::new(),
            user_scale: 1.0,
            start: Instant::now(),
            clock: None,
            mods: Mods::default(),
        }
    }

    pub fn windows(&self) -> &WindowSet {
        &self.wins
    }

    pub fn windows_mut(&mut self) -> &mut WindowSet {
        &mut self.wins
    }

    pub fn theme(&self) -> &Theme {
        &self.theme
    }

    /// Which modifiers are held right now. See the field.
    pub fn mods(&self) -> Mods {
        self.mods
    }

    /// Told by the platform, on every change **and on losing focus**.
    ///
    /// The second half is not tidiness. A modifier released while another
    /// application has the keyboard is a release this process never hears, so
    /// without it somebody who holds the push-to-talk key and switches away has
    /// left their microphone open — and the client would go on transmitting
    /// with no way for them to know. Losing focus therefore lets go of
    /// everything.
    pub fn set_mods(&mut self, m: Mods) {
        self.mods = m;
    }

    /// Mutable access to the theme.
    ///
    /// A caller that swaps the palette wholesale should also run
    /// [`crate::theme::retheme`] over each window's `content`: a `Label` built
    /// with a colour keeps the colour it was born with. That is why the KDX
    /// wordmark stayed red through every theme.
    pub fn theme_mut(&mut self) -> &mut Theme {
        self.wins.mark_dirty();
        &mut self.theme
    }

    /// The text-size setting. This, and never [`Ui::scale_of`], is what
    /// *layout* is measured in: logical pixels are by definition independent of
    /// which monitor a window happens to be on, so a [`crate::text::Measurer`]
    /// must be too.
    pub fn user_scale(&self) -> f32 {
        self.user_scale
    }

    /// The one drawing and input factor for ONE window: the text-size setting
    /// times that window's display factor.
    pub fn scale_of(&self, win: WidgetId) -> f32 {
        self.user_scale * self.wins.window(win).map(|w| w.os_scale()).unwrap_or(1.0)
    }

    /// Draw everything this much bigger. 1.0 is the original size.
    ///
    /// The layouts are never touched and neither are the logical window sizes:
    /// each window is asked to become more device pixels, the surfaces scale,
    /// and input is divided by the same factor on the way in. Returns the
    /// clamped value actually set.
    pub fn set_scale(&mut self, scale: f32) -> f32 {
        // A non-finite request changes nothing. `f32::clamp` passes NaN
        // STRAIGHT THROUGH, and a NaN scale makes every physical coordinate NaN
        // and every rounded one 0 — a black window with no way back, from one
        // bad number in a settings file. The Python's
        // `max(0.75, min(3.0, scale))` happened to be safe because Python's
        // `min` returns its first argument when the comparison is false; that is
        // luck, not a decision, so it is written down here as one.
        if !scale.is_finite() {
            return self.user_scale;
        }
        let k = scale.clamp(MIN_SCALE, MAX_SCALE);
        if (k - self.user_scale).abs() > f32::EPSILON {
            self.user_scale = k;
            // A MEMORY TRIM, and only on this path. `text.rs:312` keys the
            // glyph cache on the PHYSICAL em, so entries at the old size are
            // correct, merely unwanted; the display-factor path must not do
            // this, or two windows on two displays would re-rasterise every
            // visible glyph on alternate frames for ever.
            self.fonts.clear_cache();
            self.wins.mark_dirty();
        }
        self.user_scale
    }

    /// Seconds since the client started, monotonic — the frame's `now`.
    pub fn now(&self) -> f64 {
        match self.clock {
            Some(t) => t,
            None => self.start.elapsed().as_secs_f64(),
        }
    }

    /// Pin the clock, so a golden test can name the phase of an animation.
    /// `None` puts the real clock back.
    pub fn set_clock(&mut self, now: Option<f64>) {
        self.clock = now;
    }

    /// Turn a physical position inside one window into a logical one — the seam
    /// the whole scaling model rests on. `app.py::App._at`, whose body is
    /// `event.x / k`, now per window.
    pub fn logical(&self, win: WidgetId, x: f64, y: f64) -> Point {
        let k = self.scale_of(win) as f64;
        Point::new((x / k).round() as i32, (y / k).round() as i32)
    }

    /// Ask, before drawing, whether this window's picture is out of date.
    pub fn needs_redraw(&self, win: WidgetId) -> bool {
        self.wins.needs_redraw(win, self.now())
    }

    /// A physical size, in logical pixels, for one window. It is the FRAME
    /// that the platform measures, so this is a frame size in and a frame size
    /// out; [`Ui::content_size`] is the one that takes the chrome off.
    ///
    /// **FLOOR, never round**, and it is a named function so that the rule can
    /// be tested rather than trusted: 801 device pixels at 2.0 is 400.5 logical
    /// ones, and claiming the 401st puts a widget off the edge of a window that
    /// does not have it.
    pub fn logical_size(&self, win: WidgetId, pw: u32, ph: u32) -> (i32, i32) {
        let k = self.scale_of(win);
        (
            (pw as f32 / k).floor() as i32,
            (ph as f32 / k).floor() as i32,
        )
    }

    /// The physical size one window's buffer must be: the FRAME's, because
    /// the frame is what an undecorated OS window's client area holds.
    ///
    /// This is the number that was short by a title bar for one whole round.
    /// `Window::rect` is the CONTENT size and always has been; asking the
    /// platform for that many pixels and then drawing chrome into them costs
    /// the bottom `title_h + 2` rows of every window.
    pub fn physical_size(&self, win: WidgetId) -> (u32, u32) {
        let k = self.scale_of(win);
        match self.wins.window(win) {
            Some(w) => {
                let (fw, fh) = w.frame_size(&self.theme);
                (
                    ((fw as f32 * k).round().max(1.0)) as u32,
                    ((fh as f32 * k).round().max(1.0)) as u32,
                )
            }
            None => (1, 1),
        }
    }

    /// Where a window's content starts inside its OS window, in logical
    /// pixels — [`crate::window::Window::content_origin`] against the live
    /// theme, so that the platform-facing half of `app` never has to reach for
    /// a `&Theme` it would then have to release before touching the `Ui` again.
    pub fn content_origin(&self) -> Point {
        crate::window::Window::content_origin(&self.theme)
    }

    /// A physical FRAME size turned into a logical CONTENT size — what
    /// `WindowEvent::Resized` has to be run through before
    /// [`crate::window::WindowSet::os_resized`] hears it.
    ///
    /// Floors first and subtracts second: the chrome is a fixed number of
    /// logical pixels, so subtracting it from a physical measurement would
    /// scale it by the display factor, and a window on a Retina panel would
    /// lose twice the title bar it has.
    pub fn content_size(&self, win: WidgetId, pw: u32, ph: u32) -> (i32, i32) {
        let (lw, lh) = self.logical_size(win, pw, ph);
        let (px, py) = crate::window::Window::chrome_pad(&self.theme);
        ((lw - px).max(0), (lh - py).max(0))
    }

    /// A press in one window's FRAME coordinates — the platform's own — with
    /// the chrome given first refusal. True when the chrome answered.
    ///
    /// [`Ui::mouse_down`] and every test that drives it keep taking CONTENT
    /// coordinates, and that is on purpose: a widget rect is content-relative,
    /// so a test that clicks a button at its declared position is clicking the
    /// same pixel a user does. Only the winit shell speaks frame coordinates.
    pub fn frame_mouse_down(
        &mut self,
        win: WidgetId,
        p: Point,
        b: MouseButton,
        ev: &mut Vec<Event>,
    ) -> bool {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.frame_mouse_down(win, p, b, &Ctx { theme, now }, ev)
    }

    /// Draw ONE window's client area into `buf`, which must already be its
    /// physical size.
    pub fn render_window_into(&mut self, win: WidgetId, buf: &mut Buffer) {
        self.render_window_menued(win, buf, false)
    }

    /// [`Ui::render_window_into`], optionally with the open menu drawn **into
    /// this window** on top of it.
    ///
    /// `with_menu` is the caller's decision and not this function's, because
    /// it is a question about the platform: a menu lives in its own window
    /// where one can be placed, and inside its owner where one cannot. See
    /// [`crate::window::WindowSet::popup_inside_owner`]. Every golden image in
    /// this workspace goes through the `false` path, so a menu never appears
    /// in one by surprise.
    pub fn render_window_menued(&mut self, win: WidgetId, buf: &mut Buffer, with_menu: bool) {
        let k = self.scale_of(win);
        let now = self.now();
        // Split the borrow by field: the windows are drawn while the theme is
        // read and the font bank is written, and all three live in `self`.
        let Ui {
            wins, theme, fonts, ..
        } = self;
        let cx = Ctx { theme, now };
        let mut s = RasterSurface::new(buf, fonts, k);
        wins.draw_window(win, &mut s, &cx);
        if with_menu {
            // Measure first, exactly as `render_sheet` does: `Menu::new` can
            // only guess its own width, so the clamp has to be applied to the
            // measured size and the origin re-read afterwards.
            if wins.popup_owner() == Some(win) {
                wins.measure_popup(&mut s, &cx);
                if let Some(at) = wins.popup_inside_owner() {
                    wins.draw_popup(&mut s, at, &cx);
                }
            }
        }
    }

    /// The same into a fresh buffer, optionally written as a PNG. This is what
    /// a per-window golden uses, and it is pixel-identical to the content region
    /// of the old whole-desktop picture, because no child coordinate moved.
    pub fn render_window(&mut self, win: WidgetId, path: Option<&Path>) -> Buffer {
        let (pw, ph) = self.physical_size(win);
        let mut buf = Buffer::new(pw, ph);
        self.render_window_into(win, &mut buf);
        write_png(&buf, path);
        buf
    }

    /// A CONTACT SHEET: every visible window drawn at its own rect onto one
    /// image the size of [`crate::window::WindowSet::screen`], with the popup
    /// menu on top.
    ///
    /// **THE RUNNING CLIENT NEVER DRAWS THIS.** There is no compositor in this
    /// program; each window is presented to the platform on its own. This exists
    /// so that a test and a screenshot can see the whole client at once, which
    /// is what the old `render_once` was actually for — and it is said here in
    /// as many words because in two years somebody will find this function and
    /// think it is the renderer.
    ///
    /// It DOES draw the title bars, because they are ours again. What it
    /// still cannot show is stacking: the windows go down in creation order,
    /// where on screen the window manager decides.
    ///
    /// It composites at [`Ui::user_scale`] and ignores per-window display
    /// factors, which is right for a sheet: a picture of two windows on two
    /// monitors at two densities is not a picture of anything.
    pub fn render_sheet(&mut self, path: Option<&Path>) -> Buffer {
        let k = self.user_scale;
        let (sw, sh) = self.wins.screen();
        let pw = ((sw as f32 * k).round().max(1.0)) as u32;
        let ph = ((sh as f32 * k).round().max(1.0)) as u32;
        let mut buf = Buffer::new(pw, ph);
        let now = self.now();
        {
            let Ui {
                wins, theme, fonts, ..
            } = self;
            let cx = Ctx { theme, now };
            let mut s = RasterSurface::new(&mut buf, fonts, k);
            s.clear(theme.black);
            // FRAME rects: the sheet is a picture of what is on screen, and
            // what is on screen is the frame. Clipping to `rect()` would cut
            // the title bar off every window in the picture.
            let order: Vec<(WidgetId, Rect)> = wins
                .iter()
                .filter(|w| w.visible())
                .map(|w| (w.id(), w.frame_rect(theme)))
                .collect();
            for (id, r) in order {
                s.push_clip(r);
                wins.draw_window_at(id, Point::new(r.x, r.y), &mut s, &cx);
                s.pop_clip();
            }
            if let Some(at) = wins.popup_origin() {
                wins.measure_popup(&mut s, &cx);
                // Measuring can change the size, and therefore the clamp.
                let at = wins.popup_origin().unwrap_or(at);
                wins.draw_popup(&mut s, at, &cx);
            }
        }
        write_png(&buf, path);
        buf
    }

    /// Measure the open popup against the real font bank, with no window in
    /// existence.
    ///
    /// A one-pixel buffer, because [`crate::widgets::Menu::measure`] only asks
    /// for text metrics and never paints. `NullSurface` would do as well, but it
    /// builds a `FontBank` of its own — three faces parsed — and this one has
    /// the warm cache the client is already drawing with.
    pub fn measure_popup(&mut self) {
        let Some(owner) = self.wins.popup_owner() else {
            return;
        };
        let k = self.scale_of(owner);
        let now = self.now();
        let mut buf = Buffer::new(1, 1);
        let Ui {
            wins, theme, fonts, ..
        } = self;
        let cx = Ctx { theme, now };
        let mut s = RasterSurface::new(&mut buf, fonts, k);
        wins.measure_popup(&mut s, &cx);
    }

    // --- input, per window, in that window's CLIENT logical pixels ---------
    //
    // Thin wrappers, but they exist so that a test can drive the client without
    // a window and get the same routing a real click gets, and so that `now`
    // comes from one place.
    //
    // The frame's context cannot be a `fn ctx(&self) -> Ctx<'_>` helper: that
    // borrows the whole of `self` immutably, and every caller below then needs
    // `wins` mutably. Splitting the struct at each call site is the price of
    // having the theme and the windows live in the same owner, and it is a
    // smaller price than an `Rc<Theme>`.

    pub fn mouse_down(&mut self, win: WidgetId, p: Point, b: MouseButton, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.on_mouse_down(win, p, b, &Ctx { theme, now }, ev);
    }

    pub fn mouse_up(&mut self, win: WidgetId, p: Point, b: MouseButton, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.on_mouse_up(win, p, b, &Ctx { theme, now }, ev);
    }

    pub fn mouse_move(&mut self, win: WidgetId, p: Point, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.on_mouse_move(win, p, &Ctx { theme, now }, ev);
    }

    pub fn wheel(&mut self, win: WidgetId, p: Point, rows: i32, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.on_wheel(win, p, rows, &Ctx { theme, now }, ev);
    }

    pub fn wheel_h(&mut self, win: WidgetId, p: Point, notches: i32, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.on_wheel_h(win, p, notches, &Ctx { theme, now }, ev);
    }

    pub fn key(&mut self, win: WidgetId, k: Key, ch: Option<char>, m: Mods, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.on_key(win, k, ch, m, &Ctx { theme, now }, ev);
    }

    /// Draw the open popup into `buf`, which must be its own physical size.
    pub fn render_popup_into(&mut self, buf: &mut Buffer) {
        let Some(owner) = self.wins.popup_owner() else {
            return;
        };
        let k = self.scale_of(owner);
        let now = self.now();
        let Ui {
            wins, theme, fonts, ..
        } = self;
        let cx = Ctx { theme, now };
        let mut s = RasterSurface::new(buf, fonts, k);
        wins.draw_popup(&mut s, Point::default(), &cx);
    }

    /// A press inside the popup menu, in the popup's own logical pixels.
    pub fn popup_down(&mut self, p: Point, b: MouseButton, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.popup_mouse_down(p, b, &Ctx { theme, now }, ev);
    }

    /// Motion inside the popup menu, in the popup's own logical pixels.
    pub fn popup_move(&mut self, p: Point, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { wins, theme, .. } = self;
        wins.popup_mouse_move(p, &Ctx { theme, now }, ev);
    }
}

fn write_png(buf: &Buffer, path: Option<&Path>) {
    let Some(p) = path else {
        return;
    };
    if let Some(dir) = p.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    if let Err(e) = buf.write_png(p) {
        eprintln!("kdx-ui: could not write {}: {e}", p.display());
    }
}

// =============================================================================
// Waker
// =============================================================================

/// What a worker thread uses to ask for a frame.
///
/// `app.py` had `App.call_soon`, a `queue.Queue` drained on the UI tick, because
/// *"anything that blocks — connecting a socket, a handshake — has to happen off
/// the UI thread, but the widgets it then updates are not thread-safe"*. This is
/// the half of that which belongs to the toolkit: the thread says *something
/// changed*, and the loop wakes up and redraws. The call queue itself and the
/// session pump are the application's, because a queue of
/// `FnOnce(&mut WindowSet)` is a queue of application logic and the toolkit has
/// no business owning it.
///
/// `Send + Clone`, and it works whether or not an event loop is running: the
/// flag alone bounds the delay at one tick, and the proxy — installed by
/// [`App::run`] — takes it to nothing.
#[derive(Clone)]
pub struct Waker {
    inner: Arc<WakerState>,
}

struct WakerState {
    flag: AtomicBool,
    proxy: Mutex<Option<winit::event_loop::EventLoopProxy<UserEvent>>>,
}

/// A waker nobody has woken yet — [`Waker::new`], as a trait.
impl Default for Waker {
    fn default() -> Waker {
        Waker::new()
    }
}

/// The only thing anyone sends down the event loop's user channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UserEvent {
    Wake,
}

impl Waker {
    /// A waker with no event loop behind it.
    ///
    /// Public because that is a *useful* state and not a broken one: `wake`
    /// sets the flag, nothing reads it, and an application driven by
    /// `Client::on_frame` in a test behaves exactly as it does under the real
    /// loop — which is the point of the tick, that correctness never depends on
    /// the wake arriving. [`App::new`] builds its own; this is for the callers
    /// that have no `App`.
    pub fn new() -> Waker {
        Waker {
            inner: Arc::new(WakerState {
                flag: AtomicBool::new(false),
                proxy: Mutex::new(None),
            }),
        }
    }

    /// Ask for a frame. Safe to call from any thread, at any time, including
    /// before [`App::run`] and after it has returned.
    pub fn wake(&self) {
        self.inner.flag.store(true, Ordering::Release);
        // A poisoned lock here means another thread panicked while installing
        // the proxy; the flag is already set, so the next tick still redraws.
        if let Ok(guard) = self.inner.proxy.lock() {
            if let Some(p) = guard.as_ref() {
                let _ = p.send_event(UserEvent::Wake);
            }
        }
    }

    /// True once per `wake`, consumed.
    fn take(&self) -> bool {
        self.inner.flag.swap(false, Ordering::AcqRel)
    }

    fn install(&self, proxy: winit::event_loop::EventLoopProxy<UserEvent>) {
        if let Ok(mut guard) = self.inner.proxy.lock() {
            *guard = Some(proxy);
        }
    }
}

// =============================================================================
// Errors
// =============================================================================

#[derive(Debug)]
pub enum AppError {
    /// The platform would not give us an event loop.
    EventLoop(String),
    /// The platform would not give us a window.
    Window(String),
    /// softbuffer would not give us something to draw into.
    Present(String),
}

impl fmt::Display for AppError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AppError::EventLoop(s) => write!(f, "event loop: {s}"),
            AppError::Window(s) => write!(f, "window: {s}"),
            AppError::Present(s) => write!(f, "present: {s}"),
        }
    }
}

impl Error for AppError {}

// =============================================================================
// App — Ui plus an event loop
// =============================================================================

/// The client, on a platform.
///
/// Build it, put windows on [`App::windows_mut`], then [`App::run`]. Everything
/// that does not need a platform is on [`Ui`] and reachable through
/// [`App::ui_mut`], which is what a test uses.
pub struct App {
    ui: Ui,
    waker: Waker,
}

impl App {
    /// `w` and `h` are the LOGICAL SCREEN, not a window size.
    ///
    /// **The `title` argument is gone**: there is no longer one window to title,
    /// and every KDX window carries its own. The primary monitor replaces these
    /// numbers as soon as there is an event loop to ask.
    ///
    /// Nothing platform-specific happens here: no event loop is built and no
    /// window is opened until [`App::run`]. That is what makes `App::new` usable
    /// on a build machine with no display, and off the main thread.
    pub fn new(w: u32, h: u32) -> App {
        App {
            ui: Ui::new(w, h),
            waker: Waker::new(),
        }
    }

    pub fn ui(&self) -> &Ui {
        &self.ui
    }

    pub fn ui_mut(&mut self) -> &mut Ui {
        &mut self.ui
    }

    pub fn windows_mut(&mut self) -> &mut WindowSet {
        self.ui.windows_mut()
    }

    pub fn theme_mut(&mut self) -> &mut Theme {
        self.ui.theme_mut()
    }

    pub fn scale(&self) -> f32 {
        self.ui.user_scale()
    }

    pub fn set_scale(&mut self, scale: f32) -> f32 {
        self.ui.set_scale(scale)
    }

    /// Clonable and `Send`: a worker thread that has just finished a handshake
    /// asks for a frame with it.
    pub fn waker(&self) -> Waker {
        self.waker.clone()
    }

    /// Draw the whole client offscreen as one contact sheet, and optionally
    /// write it as a PNG. No window, no event loop, no platform — and the
    /// running client never does it. See [`Ui::render_sheet`].
    pub fn render_sheet(&mut self, path: Option<&Path>) -> Buffer {
        self.ui.render_sheet(path)
    }

    /// Open the windows and run until the last one is closed.
    ///
    /// `on_event` is handed every [`Event`] the widgets produced, with the
    /// window set, in order. This is what replaces the Python's per-widget
    /// callbacks: a closure that captured the desktop and then mutated it is, in
    /// Rust, a borrow of the thing that owns the widget from inside the widget.
    pub fn run(
        self,
        on_event: impl FnMut(&mut WindowSet, &Event) + 'static,
    ) -> Result<(), AppError> {
        self.start(Some(Box::new(on_event)), None)
    }

    /// Run, handing the whole [`Ui`] and every widget [`Event`] since the last
    /// tick to one application closure, **once per tick, including ticks on
    /// which no event arrived**.
    ///
    /// [`App::run`]'s callback fires only when a widget produced an event, so
    /// an application whose work arrives from a worker thread has nowhere to do
    /// it: a [`Waker`] marks the windows dirty and the frame is redrawn from
    /// state that nothing updated. This is the other half of the [`Waker`]
    /// seam, and it is `impl/kdxui/app.py::App._tick`, which drains
    /// `self._calls` and pumps each session before it asks whether to draw.
    ///
    /// Called from `about_to_wait`, **before** the redraw decision, so a tick
    /// that changes something is drawn on that same tick and the rule that the
    /// decision to draw is made before drawing — never inside it — is
    /// untouched. It is also called before [`Runner::reconcile`], because a tick
    /// is what opens a window and a window opened this tick must exist on the
    /// platform before we ask whether to draw it.
    ///
    /// # What is and is not tested here
    ///
    /// `Runner` is private and an event loop cannot be built on a headless
    /// machine, so this crate gives it a compile-level guarantee and one unit
    /// test that [`App::run`]'s `pump` is inert when there is no event sink.
    /// The behaviour itself is exercised by `kdx-gui`, whose
    /// `tests/headless_client.rs` calls the same `Client::on_frame` this sink
    /// calls, and by running the client. Nothing more than that is claimed.
    pub fn run_with(
        self,
        on_frame: impl FnMut(&mut Ui, &[Event]) -> Next + 'static,
    ) -> Result<(), AppError> {
        self.start(None, Some(Box::new(on_frame)))
    }

    /// The body both of the above share: build the loop, install the proxy the
    /// [`Waker`] needs, and run until something exits it.
    fn start(
        self,
        on_event: Option<EventSink>,
        on_frame: Option<FrameSink>,
    ) -> Result<(), AppError> {
        use winit::event_loop::EventLoop;

        let event_loop = EventLoop::<UserEvent>::with_user_event()
            .build()
            .map_err(|e| AppError::EventLoop(e.to_string()))?;
        self.waker.install(event_loop.create_proxy());

        let mut runner = Runner {
            app: self,
            on_event,
            on_frame,
            by_os: HashMap::new(),
            hosts: HashMap::new(),
            can_hide: None,
            can_place: None,
            popup: None,
            popup_was_focused: false,
            events: Vec::new(),
            mods: Mods::default(),
            had_windows: false,
            error: None,
        };
        event_loop
            .run_app(&mut runner)
            .map_err(|e| AppError::EventLoop(e.to_string()))?;
        match runner.error.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

// =============================================================================
// The winit shell
// =============================================================================

type PlatformWindow = Rc<winit::window::Window>;
/// What the application does with the events the widgets produced. One callback
/// for the whole client, and not one per widget — see [`App::run`].
type EventSink = Box<dyn FnMut(&mut WindowSet, &Event)>;

/// What an application does once a tick.
///
/// `Continue` keeps the loop; `Exit` ends it — the only way an application can
/// close the client from outside this file, and what a client's own Exit button
/// needs (`impl/kdxui/app.py::App.quit`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Next {
    Continue,
    Exit,
}

/// The [`App::run_with`] sink: the whole [`Ui`], the tick's events, and an
/// answer about whether to keep going.
type FrameSink = Box<dyn FnMut(&mut Ui, &[Event]) -> Next>;
type SbSurface = softbuffer::Surface<PlatformWindow, PlatformWindow>;

/// Should this window have an OS window behind it?
///
/// Two answers meet here and the second one is the whole of the Dock bug.
/// Normally a hidden window keeps its host and is hidden with
/// `set_visible(false)`, because that is cheap and keeps the window where the
/// user put it. On a platform that **cannot** hide a window — Wayland, where a
/// toplevel has no map/unmap and winit's `set_visible` does nothing — a hidden
/// window must have no host at all, or minimising it puts a button in the Dock
/// and leaves the window sitting on the screen.
///
/// A free function with a test rather than an expression written out twice:
/// [`Runner::reconcile`] asks it once to decide what to destroy and once to
/// decide what to create, and the two answering differently is a window that
/// is created and destroyed on every frame.
fn wants_host(visible: bool, can_hide: bool) -> bool {
    visible || can_hide
}

/// What was last pushed to the platform for one window.
///
/// The alternative — pushing every property on every pass — makes a window
/// manager fight a redundant `set_outer_position` thirty times a second while
/// the user is dragging the window. Comparing is cheap and quiet.
#[derive(Clone, PartialEq)]
struct Applied {
    title: String,
    visible: bool,
    resizable: bool,
    /// Logical, outer position and CONTENT size — a mirror of `Window::rect`,
    /// so the two can be compared without converting. Everything actually
    /// pushed at the platform is the FRAME, and every such call multiplies
    /// through `Window::frame_size` at the point of use.
    rect: Rect,
    attention: bool,
    scale: f32,
}

/// One OS window and the thing that presents to it.
struct Host {
    win: PlatformWindow,
    /// One softbuffer `Context` per window. Slightly wasteful; the alternative
    /// binds the whole client's `Context` to whichever window happened to open
    /// first, which then cannot be closed for the life of the process. Measure
    /// before optimising, and if it does cost something, build the `Context`
    /// from the `ActiveEventLoop`'s display handle instead.
    _ctx: softbuffer::Context<PlatformWindow>,
    surface: SbSurface,
    /// Reused across frames, so a redraw does not allocate. Copied to
    /// softbuffer's buffer in one `copy_from_slice` — both are `[u32]` of
    /// `0x00RRGGBB`, which is the whole reason [`crate::theme::Color`] is that
    /// and not a struct of three bytes.
    buf: Buffer,
    /// The last cursor position in THIS window, in logical FRAME pixels — the
    /// coordinates the platform reports, with the chrome still on. winit
    /// reports presses without a position, unlike Tk, so the last move is what
    /// a click is at, and `Runner::content_of` is what takes the chrome off on
    /// the way to a widget.
    cursor: Point,
    occluded: bool,
    applied: Applied,
}

struct Runner {
    app: App,
    /// [`App::run`]'s sink, or `None` when the application took
    /// [`App::run_with`] instead — in which case [`Runner::pump`] is inert and
    /// events accumulate in `events` until the next tick drains them.
    on_event: Option<EventSink>,
    /// [`App::run_with`]'s sink. Exactly one of the two is `Some`.
    on_frame: Option<FrameSink>,
    /// The only place winit's ids are known — this and `popup`.
    by_os: HashMap<winit::window::WindowId, WidgetId>,
    hosts: HashMap<WidgetId, Host>,
    /// Whether this platform can hide a window without destroying it.
    ///
    /// `None` until the first window exists, because the answer comes from
    /// asking one. See [`Runner::reconcile`]'s step 1 for what it decides and
    /// why it is not a `cfg`.
    can_hide: Option<bool>,
    /// Whether this platform lets an application place a window.
    ///
    /// The menu's whole position depends on it. `with_position` is honoured on
    /// macOS, Windows and X11 and **ignored on Wayland**, where a toplevel has
    /// no position at all — and `inner_position`, which the menu's origin is
    /// measured from, is an error there for the same reason. So a menu got the
    /// compositor's idea of where a new window goes, which is the middle of
    /// the screen, and `reconcile_popup`'s careful owner-relative arithmetic
    /// was computed from a `(0, 0)` fallback and thrown away.
    ///
    /// Probed rather than `cfg`-ed, like [`Runner::can_hide`]: `inner_position`
    /// returning `Err` is winit's own way of saying the platform will not
    /// answer, and it answers correctly for XWayland too.
    can_place: Option<bool>,
    /// The popup menu's own OS window, when one is open.
    popup: Option<(winit::window::WindowId, Host)>,
    /// Whether the popup window has ever actually held focus.
    ///
    /// macOS will not make an undecorated, always-on-top window key, so the
    /// popup is told `Focused(false)` almost the instant it is created and,
    /// before this flag, dismissed itself: the Commands menu reported
    /// `menu_open = true` and then `false` about 40 ms later, and polling every
    /// 8 ms for 8 s never caught a popup window on screen. That made every
    /// command behind that menu — Messages, File Browser, File Transfers, News,
    /// Settings — unreachable on this platform.
    ///
    /// Losing focus is still a dismissal where a backend grants it in the first
    /// place; it just cannot be one for a window that never had it.
    popup_was_focused: bool,
    events: Vec<Event>,
    mods: Mods,
    /// Whether any window has ever existed on the platform.
    ///
    /// Without it, "no windows left, so exit" fires on the very first tick,
    /// before the application has had a chance to open its first one.
    had_windows: bool,
    error: Option<AppError>,
}

// `buttons_for` and `Window::set_enabled_buttons` are GONE, and their removal
// is the same correction as everything else in this round. They told the
// platform which of ITS title-bar buttons to enable, on windows the platform is
// now asked not to decorate at all: a call with no effect, whose existence
// implied the frame was somebody else's. The finding they carried —
// `window.py::Window.maximize_hit` reading `self.minimizable and ...`, so that a
// maximizable-but-not-minimizable window could never be maximized — lives where
// it belongs and where it can still be wrong, in `window.rs::Window::maximize_x`,
// which placement and hit testing both call.

/// Open one OS window and the surface that presents to it.
fn open_host(
    el: &winit::event_loop::ActiveEventLoop,
    attrs: winit::window::WindowAttributes,
    applied: Applied,
) -> Result<Host, AppError> {
    let win = Rc::new(
        el.create_window(attrs)
            .map_err(|e| AppError::Window(e.to_string()))?,
    );
    let ctx = softbuffer::Context::new(win.clone()).map_err(|e| AppError::Present(e.to_string()))?;
    let surface = softbuffer::Surface::new(&ctx, win.clone())
        .map_err(|e| AppError::Present(e.to_string()))?;
    Ok(Host {
        win,
        _ctx: ctx,
        surface,
        buf: Buffer::new(1, 1),
        cursor: Point::default(),
        occluded: false,
        applied,
    })
}

impl Runner {
    /// Hand every event the widgets produced to the application, in order.
    ///
    /// Returns immediately when there is no event sink, which is what makes
    /// [`App::run_with`] work: the events are left where they are and the tick
    /// in `about_to_wait` takes the whole batch at once. Taking the closure out
    /// and putting it back is not a flourish — `self.on_event.as_mut()` and
    /// `&mut self.app.ui` are two borrows of `self`.
    fn pump(&mut self) {
        let Some(mut sink) = self.on_event.take() else {
            return;
        };
        if !self.events.is_empty() {
            let events = std::mem::take(&mut self.events);
            for e in events.iter() {
                sink(self.app.ui.windows_mut(), e);
            }
            // Reuse the allocation.
            self.events = events;
            self.events.clear();
        }
        self.on_event = Some(sink);
    }

    /// Make the platform agree with the [`WindowSet`]. Idempotent.
    ///
    /// Called from `resumed`, from the tail of `window_event`, and from
    /// `about_to_wait` **after** the application's tick and **before** the
    /// redraw decision — because the tick is what opens windows, and a window
    /// opened this tick must exist before we ask whether to draw it.
    fn reconcile(&mut self, el: &winit::event_loop::ActiveEventLoop) {
        use winit::dpi::{PhysicalPosition, PhysicalSize};
        use winit::window::Window as WinitWindow;

        let live: Vec<WidgetId> = self.app.ui.windows().iter().map(|w| w.id()).collect();

        // 1. Hosts whose Window is gone. Dropping the Host closes the OS
        //    window, which is the whole mechanism — there is no `close()` call.
        //
        //    **And hosts whose window is hidden, on a platform that cannot
        //    hide one.** `Windows::minimize` sets `visible = false` and this
        //    loop used to mirror that with `set_visible(false)` and nothing
        //    else — which is correct on macOS and X11 and does *nothing* on
        //    Wayland, where a toplevel has no map/unmap and winit's
        //    `set_visible` is a no-op. The symptom was the bug report:
        //    minimising a window put a button in the Dock and left the window
        //    sitting on screen.
        //
        //    So where a window cannot be hidden it is **closed**, and
        //    reopened by step 2 when it is restored. Nothing is lost by that:
        //    the content, the size, the focus and the scroll positions all
        //    live in the `WindowSet` and never in the `Host`, and the one
        //    thing a destroyed window forgets — where the compositor put it —
        //    is a thing Wayland does not let an application choose in the
        //    first place (see the `set_outer_position` arm below).
        //
        //    Asked, not assumed by `cfg`: `is_visible()` returns `None`
        //    exactly where the platform will not report or control visibility,
        //    which is the same question in winit's own words, and it answers
        //    for XWayland and for whatever backend a future build picks
        //    without this file having to know their names.
        let can_hide = self.can_hide.unwrap_or(true);
        self.hosts.retain(|id, _| {
            live.contains(id)
                && self
                    .app
                    .ui
                    .windows()
                    .window(*id)
                    .is_some_and(|w| wants_host(w.visible(), can_hide))
        });
        let kept: Vec<WidgetId> = self.hosts.keys().copied().collect();
        self.by_os.retain(|_, id| kept.contains(id));

        // 2. Windows with no host.
        let guess = el
            .primary_monitor()
            .map(|m| m.scale_factor() as f32)
            .unwrap_or(1.0);
        for id in live.iter().copied() {
            if self.hosts.contains_key(&id) {
                continue;
            }
            let Some(w) = self.app.ui.windows().window(id) else {
                continue;
            };
            // A window that is hidden and cannot be hidden has no host at
            // all — see step 1. Creating one here and hiding it a moment
            // later is exactly the no-op that left docked windows on screen.
            if !wants_host(w.visible(), self.can_hide.unwrap_or(true)) {
                continue;
            }
            let want = Applied {
                title: w.title.clone(),
                visible: w.visible(),
                resizable: w.resizable,
                rect: w.rect(),
                attention: false,
                scale: self.app.ui.user_scale() * guess,
            };
            let (min_w, min_h) = (w.min_w, w.min_h);
            let (fw, fh) = w.frame_size(self.app.ui.theme());
            let k = want.scale;
            let attrs = WinitWindow::default_attributes()
                .with_title(want.title.clone())
                // UNDECORATED, and this is the line the whole round turns on.
                // The vendor's client asks the window system for a bare window
                // and paints its own bar into it: a close box, a broad striped
                // window-menu button, zoom and minimize at the right, and a
                // diagonal grip in the corner. The previous round read "real OS
                // window" as "system title bar" and deleted ours.
                //
                // WHAT IT COSTS ON macOS, checked rather than assumed:
                //
                //  * The drop shadow SURVIVES. `NSWindow` shadows a borderless
                //    window as it shadows any other, so the windows still sit
                //    on the desktop rather than looking pasted onto it.
                //  * The RESIZE EDGES DO NOT. AppKit's eight-way resize border
                //    belongs to the frame view, and a borderless window has
                //    none, so `with_resizable(true)` buys nothing the user can
                //    grab. Our grip in the bottom-right corner is the only
                //    way to resize with the mouse — which is also all the
                //    vendor's client offers, so the loss and the fidelity
                //    happen to point the same way.
                //  * FOCUS still works for these, and that is worth stating
                //    because it does NOT for the popup. A borderless window is
                //    `canBecomeKeyWindow` = false only when it is also
                //    non-activating or floating; a plain borderless window at
                //    the normal level takes key on a click like any other, so
                //    clicking a KDX window still delivers `Focused(true)` and
                //    `set_active` still hears it. The popup keeps its own
                //    `popup_was_focused` guard because it is BOTH borderless
                //    and `AlwaysOnTop`, and that combination is what macOS
                //    refuses to make key.
                .with_decorations(false)
                // The FRAME, not the content: an undecorated window's client
                // area has to hold the title bar we are about to draw into it,
                // or every window opens a title bar short.
                .with_inner_size(PhysicalSize::new(
                    (fw as f32 * k).max(1.0),
                    (fh as f32 * k).max(1.0),
                ))
                .with_position(PhysicalPosition::new(
                    want.rect.x as f32 * k,
                    want.rect.y as f32 * k,
                ))
                .with_resizable(want.resizable)
                .with_visible(want.visible);
            let mut host = match open_host(el, attrs, want) {
                Ok(h) => h,
                Err(e) => {
                    self.error = Some(e);
                    el.exit();
                    return;
                }
            };
            // A WINDOW IS CREATED BEFORE ITS SCALE IS KNOWN. The size above was
            // computed from a guess — the primary monitor's factor — and the
            // window may well have opened on another display. Read the real
            // factor and the real size back rather than assuming the size we
            // asked for is the size we got.
            let sf = host.win.scale_factor() as f32;
            self.app.ui.windows_mut().set_os_scale(id, sf);
            let k = self.app.ui.scale_of(id);
            host.applied.scale = k;
            // The minimum is a CONTENT minimum, so the chrome goes on top of
            // it too — otherwise a window can be dragged down to a frame the
            // size of its own minimum content and the bottom rows go missing.
            let (px, py) = crate::window::Window::chrome_pad(self.app.ui.theme());
            host.win.set_min_inner_size(Some(PhysicalSize::new(
                ((min_w + px) as f32 * k).max(1.0),
                ((min_h + py) as f32 * k).max(1.0),
            )));
            let inner = host.win.inner_size();
            let (lw, lh) = self.app.ui.content_size(id, inner.width, inner.height);
            self.app
                .ui
                .windows_mut()
                .os_resized(id, lw, lh, &mut self.events);
            if let Some(w) = self.app.ui.windows().window(id) {
                host.applied.rect = w.rect();
            }
            // The capability probe, taken from the first window there is:
            // `None` means the platform will neither report nor control
            // visibility, which is what step 1 turns into "close it instead".
            // Asked once — it is a property of the backend, not of a window.
            if self.can_hide.is_none() {
                self.can_hide = Some(host.win.is_visible().is_some());
            }
            if self.can_place.is_none() {
                self.can_place = Some(host.win.inner_position().is_ok());
            }
            self.by_os.insert(host.win.id(), id);
            self.hosts.insert(id, host);
            self.app.ui.windows_mut().mark_dirty_window(id);
        }

        // 3. Every pair: tell the platform only what changed.
        let pad = crate::window::Window::chrome_pad(self.app.ui.theme());
        for id in live.iter().copied() {
            let (want, min) = {
                let Some(w) = self.app.ui.windows().window(id) else {
                    continue;
                };
                (
                    Applied {
                        title: w.title.clone(),
                        visible: w.visible(),
                        resizable: w.resizable,
                        rect: w.rect(),
                        attention: w.attention,
                        scale: self.app.ui.scale_of(id),
                    },
                    (w.min_w, w.min_h),
                )
            };
            // Read before the host is borrowed mutably: both want `self`.
            let want_px = self.app.ui.physical_size(id);
            let Some(host) = self.hosts.get_mut(&id) else {
                continue;
            };
            if want == host.applied {
                continue;
            }
            let had = host.applied.clone();
            if want.title != had.title {
                host.win.set_title(&want.title);
            }
            if want.visible != had.visible {
                host.win.set_visible(want.visible);
            }
            if want.resizable != had.resizable {
                host.win.set_resizable(want.resizable);
            }
            let k = want.scale;
            if (want.rect.w, want.rect.h) != (had.rect.w, had.rect.h)
                || (want.scale - had.scale).abs() > f32::EPSILON
            {
                // The MINIMUM is logical too, and it has to be re-sent whenever
                // the requested size does — not only when the scale factor moves
                // (a Retina panel would otherwise get a minimum half the size it
                // should be) but also when the content grows. **A fixed-size
                // window on Wayland takes its size FROM the minimum**, so a
                // window whose content grew — the Dock gaining a button — but
                // kept the floor it was created with stays that first height for
                // ever. That is the whole of the Dock's entry cap: it never
                // grew past the minimum it had when the first window docked.
                host.win.set_min_inner_size(Some(PhysicalSize::new(
                    ((min.0 + pad.0) as f32 * k).max(1.0),
                    ((min.1 + pad.1) as f32 * k).max(1.0),
                )));
                // `physical_size` and not the arithmetic again — see the
                // `ScaleFactorChanged` arm for what a second copy of it cost.
                let _ = host.win.request_inner_size(PhysicalSize::new(want_px.0, want_px.1));
            }
            if (want.rect.x, want.rect.y) != (had.rect.x, had.rect.y) {
                // Unsupported on Wayland by design — the compositor owns
                // placement. There is nothing to detect and nothing to report:
                // this returns unit, and a warning once a frame during a drag
                // would be worse than the missing feature.
                host.win.set_outer_position(PhysicalPosition::new(
                    want.rect.x as f32 * k,
                    want.rect.y as f32 * k,
                ));
            }
            if want.attention != had.attention {
                use winit::window::UserAttentionType;
                host.win.request_user_attention(if want.attention {
                    Some(UserAttentionType::Informational)
                } else {
                    None
                });
            }
            host.applied = want;
        }

        // Raises are a queue and not a property, because two raises in one tick
        // are two raises and a property could only remember the last.
        for id in self.app.ui.windows_mut().take_raises() {
            if let Some(h) = self.hosts.get(&id) {
                h.win.focus_window();
            }
        }

        // A title-bar or grip press, handed to the WINDOW MANAGER.
        //
        // **This is the winit gesture and not our own arithmetic, and the
        // choice was made against how the original feels rather than on
        // principle.** `window.py::Desktop.on_mouse_move` kept `self.drag =
        // (win, dx, dy)` and assigned the window's rect on every motion event.
        // That is exactly right when a "window" is a rectangle in a buffer you
        // own and repaint yourself — which is what it was — and the drag feels
        // perfect there because the pointer and the rectangle are drawn in the
        // same frame. It is the wrong shape for a real OS window: the same code
        // becomes `set_outer_position` once per `CursorMoved`, the window is
        // moved by a second party a frame behind the pointer, and under a
        // compositor that batches it visibly trails. Wayland refuses the call
        // outright, which would be a title bar that cannot be dragged at all.
        //
        // `drag_window()` and `drag_resize_window()` hand the whole gesture to
        // the window manager, which is already the thing that knows about
        // snapping, edge resistance, multiple monitors and pointer capture, and
        // which moves the window at the compositor's own rate. Dragged side by
        // side with the vendor's client the difference is that ours snaps to
        // screen edges and theirs does not; that is the platform being itself,
        // and it is a better answer than a trailing window.
        //
        // The cost is stated on `WindowSet::take_drag`: the gesture ends
        // without a mouse-up we ever hear, so nothing may be left waiting for
        // one — which is why a chrome press never sets `mouse_target`. The
        // failures are ignored deliberately: a backend that does not support
        // the gesture (or a press that has already been released) returns
        // `Err`, and there is nothing useful to do about it once a frame.
        if let Some((id, kind)) = self.app.ui.windows_mut().take_drag() {
            use crate::window::DragKind;
            if let Some(h) = self.hosts.get(&id) {
                let _ = match kind {
                    DragKind::Move => h.win.drag_window(),
                    DragKind::ResizeSouthEast => {
                        h.win.drag_resize_window(winit::window::ResizeDirection::SouthEast)
                    }
                };
            }
        }

        // 4. The popup.
        self.reconcile_popup(el);
    }

    /// Where an in-window menu is drawn, when the menu is drawn in a window
    /// at all: `(owner, origin in the owner's FRAME coordinates)`.
    ///
    /// `None` means the menu gets its own OS window, which is the case on
    /// every platform that will place one and the fallback on the platforms
    /// that will not when the menu is too tall for its owner —
    /// [`WindowSet::popup_inside_owner`] says why that fallback exists.
    ///
    /// Asked in four places (what to create, what to draw, where to route a
    /// click, and what to redraw) and computed in one, because four copies of
    /// "is the menu inside" is four chances for the drawing and the hit
    /// testing to disagree by a title bar.
    fn menu_in_window(&self) -> Option<(WidgetId, Point)> {
        if self.can_place.unwrap_or(true) {
            return None;
        }
        let wins = self.app.ui.windows();
        let owner = wins.popup_owner()?;
        Some((owner, wins.popup_inside_owner()?))
    }

    /// The popup menu's own window: created on open, dropped on close.
    ///
    /// It cannot live inside its owner. The client's Commands menu is nineteen
    /// rows at an 18-pixel row height — over 340 logical pixels — and the
    /// sidebar it is opened from is barely 300 tall, so a menu clamped inside
    /// its owner would have commands nobody could click, and `menu.rs` has no
    /// scrolling by design.
    fn reconcile_popup(&mut self, el: &winit::event_loop::ActiveEventLoop) {
        use winit::dpi::{PhysicalPosition, PhysicalSize};
        use winit::window::{Window as WinitWindow, WindowLevel};

        if !self.app.ui.windows().menu_open() {
            self.popup = None; // dropping it closes it
            self.popup_was_focused = false;
            return;
        }
        // Sized before anything is decided: whether the menu fits inside its
        // owner is a question about its measured height, and `Menu::new` only
        // guesses. `measure_popup` takes any surface and needs no window.
        self.app.ui.measure_popup();
        if self.menu_in_window().is_some() {
            // Drawn into the owner instead. Dropping the host closes any
            // window a previous menu left open — which happens when a tall
            // menu is dismissed and a short one opens.
            self.popup = None;
            self.popup_was_focused = false;
            return;
        }
        if self.popup.is_some() {
            return;
        }
        let (Some((pw, ph)), Some(owner), Some(at)) = (
            self.app.ui.windows().popup_size(),
            self.app.ui.windows().popup_owner(),
            self.app.ui.windows().popup_at(),
        ) else {
            return;
        };
        let k = self.app.ui.scale_of(owner);
        // Owner-content to screen, in PHYSICAL pixels, and there are now TWO
        // steps rather than one. `inner_position` is the OS client area's
        // corner, which on an undecorated window is the FRAME's corner; `at` is
        // relative to the CONTENT, which starts a title bar further in. Missing
        // the second step puts every window menu a title bar too high — the
        // same off-by-a-title-bar that the inner size had.
        let o = self.app.ui.content_origin();
        let base = self
            .hosts
            .get(&owner)
            .and_then(|h| h.win.inner_position().ok())
            .map(|p| {
                (
                    p.x + (o.x as f32 * k).round() as i32,
                    p.y + (o.y as f32 * k).round() as i32,
                )
            })
            .unwrap_or((0, 0));
        let (sw, sh) = (
            (pw as f32 * k).round().max(1.0) as i32,
            (ph as f32 * k).round().max(1.0) as i32,
        );
        let (px, py) = clamp_to_monitor(
            el,
            base.0 + (at.x as f32 * k).round() as i32,
            base.1 + (at.y as f32 * k).round() as i32,
            sw,
            sh,
        );
        #[allow(unused_mut)]
        let mut attrs = WinitWindow::default_attributes()
            .with_decorations(false)
            .with_resizable(false)
            .with_window_level(WindowLevel::AlwaysOnTop)
            .with_inner_size(PhysicalSize::new(sw as u32, sh as u32))
            .with_position(PhysicalPosition::new(px, py));
        // Tell X11 what this window is FOR, so the window manager neither
        // decorates it nor tries to manage it as an application window. No
        // unsafe, no new crate: winit exposes the hint. Gated narrowly on the
        // platforms where winit itself builds its x11 backend.
        #[cfg(any(
            target_os = "linux",
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd",
            target_os = "dragonfly"
        ))]
        {
            use winit::platform::x11::{WindowAttributesExtX11, WindowType};
            attrs = attrs.with_x11_window_type(vec![WindowType::PopupMenu]);
        }
        let applied = Applied {
            title: String::new(),
            visible: true,
            resizable: false,
            rect: Rect::new(px, py, pw, ph),
            attention: false,
            scale: k,
        };
        match open_host(el, attrs, applied) {
            Ok(h) => {
                // Per popup, not per process: a menu that was dismissed by
                // losing focus must not leave the next one thinking it has
                // already been focused.
                self.popup_was_focused = false;
                self.popup = Some((h.win.id(), h));
            }
            Err(e) => {
                // A menu that will not open must not take the client with it.
                eprintln!("kdx-ui: could not open a menu window: {e}");
                self.app.ui.windows_mut().close_menu();
            }
        }
    }

    /// `p`, a FRAME point in window `id`, expressed in an in-window menu's own
    /// coordinates — or `None` if there is no such menu here or the point is
    /// outside it.
    ///
    /// The menu's own coordinates are what [`Ui::popup_move`] and
    /// [`Ui::popup_down`] take, because that is what they take from the menu's
    /// OS window, where the origin is the window's corner. Subtracting the
    /// origin is the whole of the difference between the two paths.
    fn in_window_menu_point(&self, id: WidgetId, p: Point) -> Option<Point> {
        let (owner, at) = self.menu_in_window()?;
        if owner != id {
            return None;
        }
        let (w, h) = self.app.ui.windows().popup_size()?;
        let inside =
            p.x >= at.x && p.y >= at.y && p.x < at.x.saturating_add(w) && p.y < at.y.saturating_add(h);
        inside.then(|| Point::new(p.x - at.x, p.y - at.y))
    }

    /// A frame point from the platform, in the content coordinates every
    /// widget below [`WindowSet::frame_mouse_down`] is measured in.
    fn content_of(&self, p: Point) -> Point {
        let o = self.app.ui.content_origin();
        Point::new(p.x - o.x, p.y - o.y)
    }

    fn redraw(&mut self, id: WidgetId) {
        // Read before the host is borrowed mutably: both want `self`.
        let with_menu = self.menu_in_window().is_some_and(|(o, _)| o == id);
        let Some(host) = self.hosts.get_mut(&id) else {
            return;
        };
        let size = host.win.inner_size();
        let (Some(w), Some(h)) = (
            std::num::NonZeroU32::new(size.width),
            std::num::NonZeroU32::new(size.height),
        ) else {
            return; // a minimized window has no pixels
        };
        if let Err(e) = host.surface.resize(w, h) {
            self.error = Some(AppError::Present(e.to_string()));
            return;
        }
        if host.buf.w != size.width || host.buf.h != size.height {
            host.buf = Buffer::new(size.width, size.height);
        }
        self.app.ui.render_window_menued(id, &mut host.buf, with_menu);
        present(host, &mut self.error);
    }

    fn redraw_popup(&mut self) {
        let Some((_, host)) = self.popup.as_mut() else {
            return;
        };
        let size = host.win.inner_size();
        let (Some(w), Some(h)) = (
            std::num::NonZeroU32::new(size.width),
            std::num::NonZeroU32::new(size.height),
        ) else {
            return;
        };
        if let Err(e) = host.surface.resize(w, h) {
            self.error = Some(AppError::Present(e.to_string()));
            return;
        }
        if host.buf.w != size.width || host.buf.h != size.height {
            host.buf = Buffer::new(size.width, size.height);
        }
        self.app.ui.render_popup_into(&mut host.buf);
        present(host, &mut self.error);
    }
}

/// The seam between our raster backend and the screen: a memcpy.
fn present(host: &mut Host, error: &mut Option<AppError>) {
    match host.surface.buffer_mut() {
        Ok(mut dst) => {
            dst.copy_from_slice(&host.buf.px);
            if let Err(e) = dst.present() {
                *error = Some(AppError::Present(e.to_string()));
            }
        }
        Err(e) => *error = Some(AppError::Present(e.to_string())),
    }
}

/// Keep a physical rectangle inside whichever monitor it starts on.
///
/// `winit` 0.30 exposes no work-area API, so the full monitor rectangle is used
/// and a taskbar may overlap a menu by a few pixels. That is said here rather
/// than discovered.
fn clamp_to_monitor(
    el: &winit::event_loop::ActiveEventLoop,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
) -> (i32, i32) {
    let mut best: Option<(i32, i32, i32, i32)> = None;
    for m in el.available_monitors() {
        let p = m.position();
        let s = m.size();
        let r = (p.x, p.y, s.width as i32, s.height as i32);
        let inside = x >= r.0 && x < r.0 + r.2 && y >= r.1 && y < r.1 + r.3;
        if inside || best.is_none() {
            best = Some(r);
            if inside {
                break;
            }
        }
    }
    let Some((mx, my, mw, mh)) = best else {
        return (x, y);
    };
    (
        x.min(mx + mw - w).max(mx),
        y.min(my + mh - h).max(my),
    )
}

impl winit::application::ApplicationHandler<UserEvent> for Runner {
    fn resumed(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        // The screen the windows are placed on, learnt from the platform. It is
        // what the off-screen clamp and a popup's own clamp measure against, and
        // until now it was a fiction the size of a buffer.
        if let Some(m) = event_loop.primary_monitor() {
            let k = m.scale_factor() as f32;
            let s = m.size();
            self.app.ui.windows_mut().set_screen(
                (s.width as f32 / k).floor() as i32,
                (s.height as f32 / k).floor() as i32,
            );
        }
        // `resumed` can arrive more than once. `reconcile` is idempotent, which
        // is exactly why it is the only way windows are created.
        self.reconcile(event_loop);
    }

    fn user_event(&mut self, _event_loop: &winit::event_loop::ActiveEventLoop, _e: UserEvent) {
        // A worker thread asked for a frame. Marking dirty is all this does;
        // `about_to_wait` decides whether to draw, because that is the one place
        // the decision is allowed to be made.
        self.app.ui.windows_mut().mark_dirty();
    }

    fn window_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        os_id: winit::window::WindowId,
        event: winit::event::WindowEvent,
    ) {
        use winit::event::{ElementState, WindowEvent};

        // The popup's window is not in `by_os`; it is its own thing, and it
        // never routes into a KDX window.
        if self.popup.as_ref().map(|(i, _)| *i) == Some(os_id) {
            self.popup_event(event);
            self.pump();
            self.reconcile(event_loop);
            return;
        }
        let Some(id) = self.by_os.get(&os_id).copied() else {
            return;
        };

        match event {
            WindowEvent::CloseRequested => {
                // The close button is disabled on a window that says it is not
                // closable, but a window manager can still send this.
                if self.app.ui.windows().window(id).map(|w| w.closable) == Some(true) {
                    self.app
                        .ui
                        .windows_mut()
                        .close_window(id, &mut self.events);
                }
            }

            WindowEvent::RedrawRequested => self.redraw(id),

            WindowEvent::Resized(size) => {
                // FLOOR, never round: claiming more room than exists puts a
                // widget off the edge. And the chrome comes off, because what
                // the platform just reported is the FRAME.
                let (lw, lh) = self.app.ui.content_size(id, size.width, size.height);
                self.app
                    .ui
                    .windows_mut()
                    .os_resized(id, lw, lh, &mut self.events);
                if let (Some(host), Some(w)) = (
                    self.hosts.get_mut(&id),
                    self.app.ui.windows().window(id),
                ) {
                    // The mirror agrees with the platform, so the next reconcile
                    // does not push this size straight back at it.
                    host.applied.rect.w = w.rect().w;
                    host.applied.rect.h = w.rect().h;
                }
            }

            WindowEvent::Moved(pos) => {
                let k = self.app.ui.scale_of(id);
                let (x, y) = ((pos.x as f32 / k).round() as i32, (pos.y as f32 / k).round() as i32);
                self.app.ui.windows_mut().os_moved(id, x, y);
                if let Some(host) = self.hosts.get_mut(&id) {
                    host.applied.rect.x = x;
                    host.applied.rect.y = y;
                }
            }

            WindowEvent::ScaleFactorChanged {
                scale_factor,
                mut inner_size_writer,
            } => {
                self.app
                    .ui
                    .windows_mut()
                    .set_os_scale(id, scale_factor as f32);
                let k = self.app.ui.scale_of(id);
                // `physical_size`, and NOT the arithmetic spelled out again
                // here — which is what it used to be, and which cost a live
                // debugging session. It read `w.rect()`, the CONTENT size,
                // where the platform is asking what INNER size this window
                // wants at the new factor; an undecorated window's inner size
                // is the FRAME. Every window came out exactly one `chrome_pad`
                // short, and because macOS sends `ScaleFactorChanged` when a
                // window lands on a Retina panel it fired on the FIRST frame of
                // every window. `kdx-gui` then persisted the shrunken size to
                // `~/.kdx/windows.tsv`, so every restart took another title bar
                // off, compounding, for ever.
                //
                // No test could have caught it, because there is no
                // scale-factor change without a platform — but having TWO
                // places compute a platform size is what made it possible, and
                // that is what is fixed here rather than the one number. The
                // scale is set above, so this reads the new factor.
                if self.app.ui.windows().window(id).is_some() {
                    let (pw, ph) = self.app.ui.physical_size(id);
                    let _ =
                        inner_size_writer.request_inner_size(winit::dpi::PhysicalSize::new(pw, ph));
                }
                // NO reflow: the logical size did not change. The glyphs are a
                // different physical size, so the picture is out of date.
                if let Some(host) = self.hosts.get_mut(&id) {
                    host.applied.scale = k;
                }
                self.app.ui.windows_mut().mark_dirty_window(id);
            }

            WindowEvent::Focused(true) => {
                self.app
                    .ui
                    .windows_mut()
                    .set_active(Some(id), &mut self.events);
            }

            // `active` is deliberately not cleared: the menu window taking
            // focus would otherwise deactivate the window it was opened from.
            //
            // The MODIFIERS are, and that one is load-bearing. A key released
            // while another application has the keyboard is a release this
            // process never hears, so somebody who holds push-to-talk and
            // switches away would have left their microphone open with no way
            // to know. Letting go of everything on focus loss is the only thing
            // that can close it.
            WindowEvent::Focused(false) => {
                self.mods = Mods::default();
                self.app.ui.set_mods(Mods::default());
            }

            WindowEvent::Occluded(hidden) => {
                if let Some(host) = self.hosts.get_mut(&id) {
                    host.occluded = hidden;
                }
            }

            WindowEvent::ModifiersChanged(m) => {
                let s = m.state();
                self.mods = Mods {
                    shift: s.shift_key(),
                    ctrl: s.control_key(),
                    alt: s.alt_key(),
                    meta: s.super_key(),
                };
                // Into the `Ui` as well, where a caller can ask what is held
                // *now* — push-to-talk is a state and not an event (§9.2).
                self.app.ui.set_mods(self.mods);
            }

            // From here to the wheel, `p` is in FRAME coordinates — the
            // platform reports a position inside an undecorated window's client
            // area, and that area is the frame. `Host::cursor` therefore holds
            // a frame point, and `content_of` is the one conversion.
            WindowEvent::CursorMoved { position, .. } => {
                let p = self.app.ui.logical(id, position.x, position.y);
                if let Some(host) = self.hosts.get_mut(&id) {
                    host.cursor = p;
                }
                // An in-window menu is on top of this window and takes the
                // pointer while it is over it — the same precedence the menu's
                // own OS window gets for free by being a window.
                if let Some(local) = self.in_window_menu_point(id, p) {
                    self.app.ui.popup_move(local, &mut self.events);
                    return;
                }
                let c = self.content_of(p);
                self.app.ui.mouse_move(id, c, &mut self.events);
            }

            WindowEvent::MouseInput { state, button, .. } => {
                let Some(b) = translate_button(button, self.mods) else {
                    return;
                };
                let p = self.hosts.get(&id).map(|h| h.cursor).unwrap_or_default();
                // An in-window menu, again: a press inside it picks a row, and
                // a press anywhere else dismisses it and then goes on to the
                // window, which is what a press in another window already does
                // through `WindowSet::on_mouse_down`.
                if self.menu_in_window().is_some() {
                    if let Some(local) = self.in_window_menu_point(id, p) {
                        if state == ElementState::Pressed {
                            if let Some(b) = translate_button(button, self.mods) {
                                self.app.ui.popup_down(local, b, &mut self.events);
                            }
                        }
                        self.pump();
                        self.reconcile(event_loop);
                        return;
                    }
                    if state == ElementState::Pressed {
                        self.app.ui.windows_mut().close_menu();
                    }
                }
                match state {
                    // THE SEAM. The chrome gets first refusal and routes into
                    // the content itself when it does not want the press; a
                    // release is delivered as-is, because a chrome press
                    // captures no widget and a widget that was captured wants
                    // its release wherever the pointer ended up.
                    ElementState::Pressed => {
                        self.app.ui.frame_mouse_down(id, p, b, &mut self.events);
                    }
                    ElementState::Released => {
                        let c = self.content_of(p);
                        self.app.ui.mouse_up(id, c, b, &mut self.events);
                    }
                }
            }

            WindowEvent::MouseWheel { delta, .. } => {
                let rows = wheel_rows(delta);
                if rows != 0 {
                    let p = self.hosts.get(&id).map(|h| h.cursor).unwrap_or_default();
                    let c = self.content_of(p);
                    // Shift turns the wheel on its side, which is how a
                    // mouse-only reader scrolls a table wider than its window.
                    if self.mods.shift {
                        self.app.ui.wheel_h(id, c, rows, &mut self.events);
                    } else {
                        self.app.ui.wheel(id, c, rows, &mut self.events);
                    }
                }
            }

            WindowEvent::KeyboardInput { event, .. } => {
                if event.state != ElementState::Pressed {
                    return;
                }
                if let Some((k, ch)) = translate_key(&event.logical_key) {
                    // Escape closes an in-window menu and goes no further.
                    // With the menu in its own window this is `popup_event`'s
                    // job and the key never reaches a KDX window at all; with
                    // the menu inside, the owner has the keyboard and would
                    // otherwise hand Escape to whatever widget has focus
                    // underneath the open menu.
                    if k == Key::Escape && self.menu_in_window().is_some() {
                        self.app.ui.windows_mut().close_menu();
                    } else {
                        let m = self.mods;
                        self.app.ui.key(id, k, ch, m, &mut self.events);
                    }
                }
            }

            _ => {}
        }

        self.pump();
        self.reconcile(event_loop);
    }

    fn about_to_wait(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        use winit::event_loop::ControlFlow;

        if self.error.is_some() {
            event_loop.exit();
            return;
        }
        // A worker thread may have asked for a frame while we were asleep. The
        // proxy usually gets there first; the flag is what makes a wake sent
        // before `run` — or while the proxy was being installed — still arrive.
        if self.app.waker.take() {
            self.app.ui.windows_mut().mark_dirty();
        }
        // THE APPLICATION'S TICK, and it is here rather than in `pump` because
        // `pump` only runs when a human touched something. See
        // [`App::run_with`]. It is before the redraw decision below, so a tick
        // that changes the screen is drawn on the same tick.
        //
        // The closure is taken out and put back for the same borrow reason
        // `pump` has, and the event vector is swapped rather than cloned.
        if let Some(mut f) = self.on_frame.take() {
            let events = std::mem::take(&mut self.events);
            let next = f(&mut self.app.ui, &events);
            self.events = events; // reuse the allocation
            self.events.clear();
            self.on_frame = Some(f);
            if next == Next::Exit {
                event_loop.exit();
                return;
            }
        }
        // AFTER the tick, because the tick is what opens windows, and a window
        // opened this tick has to exist before we ask whether to draw it.
        self.reconcile(event_loop);

        // The last window went away. `App::run_with` normally ends by answering
        // `Next::Exit`, but `App::run` has no such answer, and a client whose
        // windows have all been closed has nothing left to show.
        self.had_windows |= !self.hosts.is_empty();
        if self.had_windows && self.app.ui.windows().is_empty() {
            event_loop.exit();
            return;
        }

        // THE DECISION TO DRAW IS MADE HERE, BEFORE DRAWING, AND NOWHERE ELSE.
        // See the module comment: a check made at the end of a draw could never
        // fire the next one. The only thing that changed is that it is asked
        // once per window instead of once for a desktop.
        let ids: Vec<WidgetId> = self.hosts.keys().copied().collect();
        for id in ids {
            let occluded = self.hosts.get(&id).map(|h| h.occluded).unwrap_or(false);
            if !occluded && self.app.ui.needs_redraw(id) {
                if let Some(h) = self.hosts.get(&id) {
                    h.win.request_redraw();
                }
            }
        }
        if self.app.ui.windows().popup_dirty() {
            // Whichever surface the menu is actually on. An in-window menu is
            // part of its owner's frame, so a highlight that moved between
            // rows is a redraw of the owner and there is no popup host at all.
            match self.menu_in_window() {
                Some((owner, _)) => {
                    if let Some(h) = self.hosts.get(&owner) {
                        h.win.request_redraw();
                    }
                }
                None => {
                    if let Some((_, h)) = self.popup.as_ref() {
                        h.win.request_redraw();
                    }
                }
            }
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(Instant::now() + TICK));
    }
}

impl Runner {
    /// The popup window's own events.
    ///
    /// Four dismissal paths, and **all four are implemented on purpose**: a
    /// pick, Escape, a press in any other window (which
    /// [`WindowSet::on_mouse_down`] handles), and this window losing focus.
    /// Every backend fails one of them.
    fn popup_event(&mut self, event: winit::event::WindowEvent) {
        use winit::event::{ElementState, WindowEvent};

        match event {
            WindowEvent::RedrawRequested => self.redraw_popup(),

            WindowEvent::CloseRequested => {
                self.app.ui.windows_mut().close_menu();
            }

            WindowEvent::Focused(true) => self.popup_was_focused = true,

            // Only once the popup has actually held focus — see
            // `popup_was_focused`. The other three dismissals (a pick, Escape,
            // and a press in any other window via `WindowSet::on_mouse_down`)
            // are unaffected and are what dismisses it on macOS.
            WindowEvent::Focused(false) if self.popup_was_focused => {
                self.app.ui.windows_mut().close_menu();
            }

            WindowEvent::CursorMoved { position, .. } => {
                let owner = self.app.ui.windows().popup_owner().unwrap_or(0);
                let k = self.app.ui.scale_of(owner) as f64;
                let p = Point::new(
                    (position.x / k).round() as i32,
                    (position.y / k).round() as i32,
                );
                if let Some((_, h)) = self.popup.as_mut() {
                    h.cursor = p;
                }
                self.app.ui.popup_move(p, &mut self.events);
            }

            WindowEvent::MouseInput { state, button, .. } => {
                if state != ElementState::Pressed {
                    return;
                }
                let Some(b) = translate_button(button, self.mods) else {
                    return;
                };
                let p = self.popup.as_ref().map(|(_, h)| h.cursor).unwrap_or_default();
                self.app.ui.popup_down(p, b, &mut self.events);
            }

            WindowEvent::KeyboardInput { event, .. } => {
                if event.state != ElementState::Pressed {
                    return;
                }
                if let Some((Key::Escape, _)) = translate_key(&event.logical_key) {
                    self.app.ui.windows_mut().close_menu();
                }
            }

            _ => {}
        }
    }
}

/// A wheel event in list rows; negative scrolls up.
///
/// Normalised, because the platforms do not agree. `app.py::App._wheel`:
/// *"Windows sends one event of +-120 per notch; a macOS trackpad sends a
/// stream of small deltas as the fingers move. Treating both as 'three rows'
/// made a gentle two-finger scroll fly down the list, so a notch moves three
/// rows and a trackpad unit moves one."* The Python had to tell them apart by
/// the size of the delta; winit has already split them, so the rule is the same
/// one written more plainly — `LineDelta` is a notch, `PixelDelta` is a pad.
fn wheel_rows(delta: winit::event::MouseScrollDelta) -> i32 {
    use winit::event::MouseScrollDelta;
    match delta {
        MouseScrollDelta::LineDelta(_, y) => -3 * sign_i32(y as f64),
        MouseScrollDelta::PixelDelta(pos) => -sign_i32(pos.y),
    }
}

/// -1, 0 or 1 — and 0 for a delta of exactly nothing, so a stray zero-delta
/// wheel event does not scroll a list.
fn sign_i32(v: f64) -> i32 {
    if v > 0.0 {
        1
    } else if v < 0.0 {
        -1
    } else {
        0
    }
}

/// winit's buttons, in our vocabulary.
///
/// The Mac mouse of the day had one button, which is why Haxial calls the
/// right-hand one a "second-click"; `app.py` bound `<Button-3>`, `<Button-2>`
/// AND `<Control-Button-1>` to it, and all three arrive here as
/// [`MouseButton::Secondary`].
fn translate_button(b: winit::event::MouseButton, m: Mods) -> Option<MouseButton> {
    use winit::event::MouseButton as WB;
    match b {
        WB::Left if m.ctrl => Some(MouseButton::Secondary),
        WB::Left => Some(MouseButton::Primary),
        WB::Right => Some(MouseButton::Secondary),
        WB::Middle => Some(MouseButton::Middle),
        _ => None,
    }
}

/// winit's keys, in our vocabulary. `None` for a key the toolkit has no name
/// for, which is simply not delivered.
fn translate_key(k: &winit::keyboard::Key) -> Option<(Key, Option<char>)> {
    use winit::keyboard::{Key as WK, NamedKey as NK};
    let named = |k: Key| Some((k, None));
    match k {
        WK::Named(n) => match n {
            NK::Backspace => named(Key::Backspace),
            NK::Delete => named(Key::Delete),
            NK::ArrowLeft => named(Key::Left),
            NK::ArrowRight => named(Key::Right),
            NK::ArrowUp => named(Key::Up),
            NK::ArrowDown => named(Key::Down),
            NK::Home => named(Key::Home),
            NK::End => named(Key::End),
            NK::PageUp => named(Key::PageUp),
            NK::PageDown => named(Key::PageDown),
            NK::Enter => named(Key::Enter),
            NK::Escape => named(Key::Escape),
            NK::Tab => named(Key::Tab),
            NK::F1 => named(Key::F1),
            // Space carries its character as well as its name: a text field
            // inserts it, a checkbox toggles on it, and both read the same
            // event.
            NK::Space => Some((Key::Space, Some(' '))),
            _ => None,
        },
        WK::Character(s) => {
            let c = s.chars().next()?;
            // The Python's test is `char.isprintable()`; ours is
            // `!c.is_control()`, which is what keeps a stray control code out of
            // a chat line.
            if c.is_control() {
                None
            } else if c == ' ' {
                Some((Key::Space, Some(' ')))
            } else {
                Some((Key::Char, Some(c)))
            }
        }
        _ => None,
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    /// The Dock bug, as a truth table.
    ///
    /// `App::reconcile` used to mirror a docked window with
    /// `set_visible(false)` and nothing else, which is right on macOS and X11
    /// and does **nothing** on Wayland — a toplevel there has no map/unmap and
    /// winit's `set_visible` is a no-op, which `is_visible()` returning `None`
    /// is winit's own way of saying. So minimising a window put a button in
    /// the Dock and left the window on the screen.
    ///
    /// Measured rather than reasoned about, with
    /// `cargo run -p kdx-ui --example dock_probe` and the compositor's own
    /// toplevel list under Hyprland — two probe windows, one minimised two
    /// seconds in:
    ///
    /// | | before the minimise | after |
    /// |---|---|---|
    /// | with `can_hide = true` (the old behaviour) | 2 | **2** |
    /// | with `can_hide` probed (this) | 2 | **1** |
    ///
    /// What is testable without a display is the decision, and it is the
    /// decision that was wrong.
    #[test]
    fn a_window_that_cannot_be_hidden_is_closed_instead() {
        // A platform that can hide: the host stays either way, which is what
        // keeps a macOS window where the user left it.
        assert!(wants_host(true, true));
        assert!(wants_host(false, true), "a hidden window keeps its host");
        // A platform that cannot: a hidden window has no host at all.
        assert!(wants_host(true, false));
        assert!(!wants_host(false, false), "a hidden window is closed instead");
    }


    /// Modifier state is a *state*, and losing focus lets go of it.
    ///
    /// The second half is what push-to-talk hangs on: a key released while
    /// another application has the keyboard is a release this process never
    /// hears (§9.2's *Transmit Only When Key Is Down*), so a client that kept
    /// the last value would leave a microphone open with nothing able to shut
    /// it.
    #[test]
    fn modifiers_are_held_state_and_are_dropped_on_focus_loss() {
        let mut ui = Ui::new(320, 200);
        assert_eq!(ui.mods(), Mods::default(), "nothing is held to begin with");
        let held = Mods {
            ctrl: true,
            ..Mods::default()
        };
        ui.set_mods(held);
        assert_eq!(ui.mods(), held);
        assert!(ui.mods().ctrl);
        // What `WindowEvent::Focused(false)` does.
        ui.set_mods(Mods::default());
        assert!(!ui.mods().ctrl, "a held key must not survive losing focus");
    }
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
    use crate::raster::assert_golden;
    use crate::widgets::{Button, EventKind, Label, Widget};
    use crate::window::Window;

    // --- CR-1: the tick sink -----------------------------------------------

    /// A `Runner` with no platform behind it.
    ///
    /// Everything `pump` touches is here; `hosts` and `by_os` are empty, which
    /// is exactly their state before `resumed` arrives, and nothing below draws.
    fn headless_runner(on_event: Option<EventSink>, on_frame: Option<FrameSink>) -> Runner {
        Runner {
            app: App::new(64, 48),
            on_event,
            on_frame,
            by_os: HashMap::new(),
            hosts: HashMap::new(),
            can_hide: None,
            can_place: None,
            popup: None,
            popup_was_focused: false,
            events: Vec::new(),
            mods: Mods::default(),
            had_windows: false,
            error: None,
        }
    }

    /// The half of CR-1 that *is* reachable without an event loop.
    ///
    /// `run_with` leaves `on_event` as `None`, and the whole scheme depends on
    /// `pump` then leaving the events alone rather than dropping them: they are
    /// what the tick in `about_to_wait` hands to the application. The tick
    /// itself needs a running loop and is exercised by `kdx-gui`'s
    /// `tests/headless_client.rs`, which calls the same `Client::on_frame`.
    #[test]
    fn pump_is_inert_and_keeps_the_events_when_there_is_no_event_sink() {
        let mut r = headless_runner(None, Some(Box::new(|_ui, _ev| Next::Continue)));
        r.events.push(Event::new(1, EventKind::Clicked));
        r.events.push(Event::new(2, EventKind::Clicked));
        r.pump();
        assert_eq!(r.events.len(), 2, "run_with's events must survive pump");
    }

    /// And the other way round: `run`'s sink still sees everything, and `pump`
    /// still clears the vector after it has.
    #[test]
    fn pump_still_delivers_and_clears_for_run() {
        use std::cell::RefCell;
        use std::rc::Rc;

        let seen = Rc::new(RefCell::new(Vec::new()));
        let sink = {
            let seen = Rc::clone(&seen);
            Box::new(move |_d: &mut WindowSet, e: &Event| seen.borrow_mut().push(e.id))
        };
        let mut r = headless_runner(Some(sink), None);
        r.events.push(Event::new(7, EventKind::Clicked));
        r.pump();
        assert_eq!(*seen.borrow(), vec![7]);
        assert!(r.events.is_empty());
        // The sink was put back, so a second batch is delivered too.
        r.events.push(Event::new(8, EventKind::Clicked));
        r.pump();
        assert_eq!(*seen.borrow(), vec![7, 8]);
    }

    // The test that used to sit here — `the_declared_flags_become_the_platforms
    // _buttons` — asserted over `buttons_for`, which told the platform which of
    // ITS title-bar buttons to enable. Both are gone with the decorations. The
    // finding it carried is tested where it can still be broken, against the
    // buttons we draw: `window.rs::the_three_buttons_hit_where_they_are_drawn`.

    /// **The frame/content seam, at every scale** — the one number that was
    /// wrong for a whole round and that nothing but a picture reported.
    ///
    /// A press arrives from the platform in FRAME coordinates. At scale 1 the
    /// button in `one_window` sits at content `(8, 40)`, which is frame
    /// `(9, 59)` with the default theme, and it must be found there and NOT at
    /// `(8, 40)` — where the title bar is. Run at four scales, because the
    /// chrome is a fixed number of LOGICAL pixels and multiplying it by the
    /// display factor twice is the way this breaks quietly.
    #[test]
    fn a_frame_press_finds_the_button_below_the_title_bar_at_every_scale() {
        for &k in &[1.0f32, 1.5, 2.0, 3.0] {
            let mut ui = Ui::new(800, 600);
            ui.set_clock(Some(0.0));
            ui.set_scale(k);
            one_window(&mut ui, 1);
            let o = ui.content_origin();
            // Physical, as winit reports it: the button's centre, in frame
            // coordinates, times this window's factor.
            let (fx, fy) = ((8 + 40 + o.x) as f32 * k, (40 + 10 + o.y) as f32 * k);
            let p = ui.logical(1, fx as f64, fy as f64);

            let mut ev = Vec::new();
            assert!(
                !ui.frame_mouse_down(1, p, MouseButton::Primary, &mut ev),
                "scale {k}: the chrome swallowed a press meant for the content"
            );
            let c = Point::new(p.x - o.x, p.y - o.y);
            ui.mouse_up(1, c, MouseButton::Primary, &mut ev);
            assert!(
                ev.iter()
                    .any(|e| e.id == 11 && e.kind == crate::widgets::EventKind::Clicked),
                "scale {k}: the click missed the button (frame {p:?})"
            );

            // And the rows the content NO LONGER occupies are the title bar's:
            // bare bar, between the striped button and the zoom box, is a drag
            // and never reaches a widget. Before this round those same rows
            // were content, and the window was that much shorter than its
            // layout.
            let mut ev = Vec::new();
            let bar = Point::new(100, 12);
            assert!(
                ui.frame_mouse_down(1, bar, MouseButton::Primary, &mut ev),
                "scale {k}: {bar:?} is bare title bar in frame coordinates"
            );
            assert!(ev.is_empty(), "scale {k}: and no widget heard it");
            assert_eq!(
                ui.windows_mut().take_drag(),
                Some((1, crate::window::DragKind::Move))
            );
        }
    }

    /// **The round trip that was broken on the real platform.** Whatever
    /// [`Ui::physical_size`] hands the platform must come back through
    /// [`Ui::content_size`] as the size the window started with, at every
    /// scale — otherwise a window loses a little on every trip, and because
    /// `kdx-gui` persists what comes back, it loses it for ever.
    ///
    /// That is not a hypothetical. Before the fix, `WindowEvent::ScaleFactorChanged`
    /// answered the platform's "what inner size do you want?" with the CONTENT
    /// size, and macOS asks that on the first frame of every window on a Retina
    /// panel: every window opened exactly one `chrome_pad` short and wrote the
    /// short size to `~/.kdx/windows.tsv`, so each restart took another title
    /// bar off. It was found by running the client and diffing that file
    /// against the geometry constants, not by a test — no test can make a
    /// scale factor change. What a test CAN pin is the invariant the second
    /// copy of the arithmetic broke, and there is now only one copy.
    #[test]
    fn a_platform_size_survives_the_round_trip_at_every_scale() {
        for &k in &[1.0f32, 1.5, 2.0, 3.0] {
            let mut ui = Ui::new(1024, 768);
            ui.set_scale(k);
            one_window(&mut ui, 1);
            let before = ui.windows().window(1).unwrap().rect();
            let (pw, ph) = ui.physical_size(1);
            assert_eq!(
                ui.content_size(1, pw, ph),
                (before.w, before.h),
                "scale {k}: the window came back {:?} instead of {}x{}",
                ui.content_size(1, pw, ph),
                before.w,
                before.h
            );
        }
    }

    /// The buffer is the FRAME's size and a resize report is the FRAME's size,
    /// and `content_size` is the single place the two meet. Floors first and
    /// subtracts second: 801 physical at 2.0 is 400 logical frame pixels, and
    /// the chrome comes off THOSE, not off 801.
    #[test]
    fn a_platform_size_becomes_a_content_size_exactly_once() {
        let mut ui = Ui::new(1024, 768);
        one_window(&mut ui, 1);
        let (px, py) = crate::window::Window::chrome_pad(ui.theme());
        assert_eq!(ui.content_size(1, 400, 300), (400 - px, 300 - py));
        ui.set_scale(2.0);
        assert_eq!(ui.logical_size(1, 801, 601), (400, 300));
        assert_eq!(ui.content_size(1, 801, 601), (400 - px, 300 - py));
        // A window smaller than its own chrome reports no content rather than
        // negative content — which `set_screen` on a tiny display can ask for.
        assert_eq!(ui.content_size(1, 2, 2), (0, 0));
    }

    fn one_window(ui: &mut Ui, id: WidgetId) {
        let th = ui.theme().clone();
        let mut w = Window::new(id, Rect::new(6, 6, 180, 90), "Login");
        w.content_mut()
            .base_mut()
            .add(Box::new(Label::new(10, Point::new(8, 16), "Nickname:")));
        w.content_mut().base_mut().add(Box::new(
            Button::new(11, Point::new(8, 40), 80, "Connect", &th).default(true),
        ));
        ui.windows_mut().add_window(w);
    }

    // --- the scaling seam --------------------------------------------------

    /// **This assertion is the inverse of the one it replaces**, and the flip is
    /// the point of the round.
    ///
    /// `set_scale_clamps_and_the_desktop_shrinks_in_logical_pixels` used to
    /// assert that at 2.0 the logical size HALVED while the pixel size held:
    /// there was one fixed buffer, so the only thing that could give was the
    /// room measured in it. There is a window to grow now, so the logical size
    /// holds and the physical size doubles — which is what "make the text
    /// bigger" has always meant, and what the client could not previously do.
    #[test]
    fn set_scale_grows_the_pixels_and_leaves_the_logical_size_alone() {
        let mut ui = Ui::new(800, 600);
        one_window(&mut ui, 1);
        assert_eq!(ui.windows().window(1).unwrap().rect().w, 180);
        let (cx, cy) = crate::window::Window::chrome_pad(ui.theme());
        assert_eq!(ui.physical_size(1), ((180 + cx) as u32, (90 + cy) as u32));

        assert_eq!(ui.set_scale(2.0), 2.0);
        assert_eq!(
            ui.windows().window(1).unwrap().rect().w,
            180,
            "the LAYOUT does not move when the text size changes"
        );
        let (px, py) = crate::window::Window::chrome_pad(ui.theme());
        assert_eq!(
            ui.physical_size(1),
            (2 * (180 + px) as u32, 2 * (90 + py) as u32),
            "the window does"
        );
        // And the screen the windows are placed on is untouched: it is a
        // property of the display, not of the text size.
        assert_eq!(ui.windows().screen(), (800, 600));

        // The clamp, from both directions.
        assert_eq!(ui.set_scale(0.1), MIN_SCALE);
        assert_eq!(ui.set_scale(99.0), MAX_SCALE);
        // A nonsense request changes nothing at all — see `set_scale`.
        assert_eq!(ui.set_scale(2.0), 2.0);
        assert_eq!(ui.set_scale(f32::NAN), 2.0);
        assert_eq!(ui.set_scale(f32::INFINITY), 2.0);
        assert_eq!(ui.user_scale(), 2.0);
    }

    /// FLOOR, never round — "never claim more room than exists". 801 at 2.0 is
    /// 400.5 logical pixels, and 401 of them do not exist.
    #[test]
    fn the_logical_size_is_floored_not_rounded() {
        let mut ui = Ui::new(1024, 768);
        one_window(&mut ui, 1);
        ui.set_scale(2.0);
        assert_eq!(ui.logical_size(1, 801, 601), (400, 300));
    }

    /// A display scale factor and a user scale multiply into ONE number, which
    /// is the whole reason HiDPI needs no second code path — and it is now PER
    /// WINDOW, so a window dragged onto a second monitor changes nothing about
    /// any other window.
    #[test]
    fn the_display_factor_and_the_user_setting_are_one_scale() {
        let mut ui = Ui::new(1000, 800);
        one_window(&mut ui, 1);
        one_window(&mut ui, 2);
        ui.windows_mut().set_os_scale(1, 2.0);
        assert_eq!(ui.scale_of(1), 2.0);
        assert_eq!(ui.scale_of(2), 1.0, "the other window did not notice");
        ui.set_scale(1.5);
        assert_eq!(ui.scale_of(1), 3.0);
        assert_eq!(ui.scale_of(2), 1.5);
        // Layout is measured in the USER's scale and never in this one: logical
        // pixels are by definition independent of which monitor a window is on.
        assert_eq!(ui.user_scale(), 1.5);
        assert_eq!(ui.windows().window(1).unwrap().rect().w, 180);
    }

    /// Input is divided by the same factor on the way in — `app.py::App._at`.
    #[test]
    fn mouse_positions_come_in_through_the_same_factor() {
        let mut ui = Ui::new(400, 300);
        one_window(&mut ui, 1);
        assert_eq!(ui.logical(1, 100.0, 50.0), Point::new(100, 50));
        ui.set_scale(2.0);
        assert_eq!(ui.logical(1, 100.0, 50.0), Point::new(50, 25));
        ui.set_scale(0.75);
        assert_eq!(ui.logical(1, 100.0, 50.0), Point::new(133, 67));
    }

    /// A click at the physical position of a button reaches that button at
    /// EVERY scale. This is the seam the whole model rests on: if it moved, the
    /// text-size setting would make the client unusable rather than bigger.
    ///
    /// It is per window now, and the arithmetic got simpler rather than harder:
    /// a press arrives with the window it happened in, so the only conversion
    /// left is device pixels to logical ones.
    #[test]
    fn a_click_finds_the_same_widget_at_every_scale() {
        for &k in &[1.0f32, 1.5, 2.0, 3.0] {
            let mut ui = Ui::new(800, 600);
            ui.set_clock(Some(0.0));
            ui.set_scale(k);
            one_window(&mut ui, 1);
            // The button, in the window's own CLIENT pixels: at (8, 40), 80
            // wide and 20 tall.
            let (lx, ly) = (8 + 40, 40 + 10);
            // ...and where that lands inside the window at this scale.
            let (px, py) = ((lx as f32 * k) as f64, (ly as f32 * k) as f64);
            let p = ui.logical(1, px, py);
            let mut ev = Vec::new();
            ui.mouse_down(1, p, MouseButton::Primary, &mut ev);
            ui.mouse_up(1, p, MouseButton::Primary, &mut ev);
            assert!(
                ev.iter()
                    .any(|e| e.id == 11 && e.kind == crate::widgets::EventKind::Clicked),
                "scale {k}: the click missed the button (logical {p:?})"
            );
        }
    }

    /// The artifact for "the whole client is drawn larger, not just the text":
    /// the same window, the same layout, at 1.0 and at 2.0.
    #[test]
    fn golden_scaled_client() {
        let mut ui = Ui::new(400, 300);
        ui.set_clock(Some(0.0));
        one_window(&mut ui, 1);
        // The FRAME: 180x90 of content plus (2, title_h + 2) of chrome. This
        // number being the content's was the whole defect — every window on
        // screen was a title bar short of the room its widgets were laid out
        // for, and nothing but the picture said so.
        let (px, py) = crate::window::Window::chrome_pad(ui.theme());
        assert_eq!(ui.physical_size(1), ((180 + px) as u32, (90 + py) as u32));
        let one = ui.render_window(1, Some(&artifact_path("scale-1x.png")));
        assert_golden("scale-1x", &one, 0x1be3_4879_f96c_d539);

        // Twice the scale: the same logical window, drawn larger. Nothing in
        // its layout is touched, and the buffer is twice the size because the
        // WINDOW is now twice the size on screen.
        let mut ui = Ui::new(400, 300);
        ui.set_clock(Some(0.0));
        ui.set_scale(2.0);
        one_window(&mut ui, 1);
        assert_eq!(ui.windows().window(1).unwrap().rect().w, 180);
        assert_eq!(
            ui.physical_size(1),
            (2 * (180 + px) as u32, 2 * (90 + py) as u32)
        );
        let two = ui.render_window(1, Some(&artifact_path("scale-2x.png")));
        assert_golden("scale-2x", &two, 0x0383_4c7a_1b5a_cdeb);
    }

    // --- the headless path -------------------------------------------------

    #[test]
    fn render_writes_a_real_png_and_needs_no_platform() {
        let mut ui = Ui::new(200, 150);
        ui.set_clock(Some(0.0));
        one_window(&mut ui, 1);
        // **Per process**, not a fixed name. Two `cargo test` runs at once —
        // which is what a `$(cargo test ...)` inside a line that also runs
        // `cargo test` produces — both removed and rewrote the same
        // `kdx-ui-tests/window.png`, and this read it in the window between
        // one of them truncating it and finishing the write. It failed twice
        // with two different symptoms: once "window.png appeared" (gone) and
        // once "range end index 8 out of range for slice of length 0" (empty).
        let dir = std::env::temp_dir().join(format!("kdx-ui-tests-{}", std::process::id()));
        for (name, buf) in [
            ("window.png", {
                let p = dir.join("window.png");
                let _ = std::fs::remove_file(&p);
                (ui.render_window(1, Some(&p)), p)
            }),
            ("sheet.png", {
                let p = dir.join("sheet.png");
                let _ = std::fs::remove_file(&p);
                (ui.render_sheet(Some(&p)), p)
            }),
        ] {
            let (b, path) = buf;
            let bytes = std::fs::read(&path).unwrap_or_else(|_| panic!("{name} appeared"));
            assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
            assert!(b.px.iter().any(|&p| p != 0), "{name} drew nothing");
            let _ = std::fs::remove_file(&path);
        }
        let _ = std::fs::remove_dir_all(&dir);
        // The window's own picture is the window's own FRAME size; the sheet
        // is the screen's.
        let (px, _) = crate::window::Window::chrome_pad(ui.theme());
        assert_eq!((ui.render_window(1, None).w), (180 + px) as u32);
        assert_eq!((ui.render_sheet(None).w), 200);
    }

    /// The clock is pinnable, and that is the only reason a golden of an
    /// animation is a test rather than a wish.
    #[test]
    fn the_clock_can_be_pinned_and_let_go() {
        let mut ui = Ui::new(8, 8);
        ui.set_clock(Some(12.5));
        assert_eq!(ui.now(), 12.5);
        assert_eq!(ui.now(), 12.5, "a pinned clock does not drift mid-frame");
        ui.set_clock(None);
        assert!(ui.now() >= 0.0);
    }

    // --- the waker ---------------------------------------------------------

    #[test]
    fn a_worker_thread_can_ask_for_a_frame_before_the_loop_exists() {
        let app = App::new(32, 32);
        let w = app.waker();
        let w2 = w.clone();
        std::thread::spawn(move || w2.wake()).join().unwrap();
        assert!(w.take(), "the wake survived the thread");
        assert!(!w.take(), "and is consumed exactly once");
    }

    // --- the winit translation, which is the only untested-by-golden part ---

    #[test]
    fn keys_translate_and_unknown_ones_are_simply_not_delivered() {
        use winit::keyboard::{Key as WK, NamedKey as NK, SmolStr};
        assert_eq!(
            translate_key(&WK::Named(NK::Enter)),
            Some((Key::Enter, None))
        );
        assert_eq!(
            translate_key(&WK::Named(NK::ArrowUp)),
            Some((Key::Up, None))
        );
        assert_eq!(translate_key(&WK::Named(NK::F1)), Some((Key::F1, None)));
        // Space carries both its name and its character, because a checkbox
        // reads the first and a text field the second.
        assert_eq!(
            translate_key(&WK::Named(NK::Space)),
            Some((Key::Space, Some(' ')))
        );
        assert_eq!(
            translate_key(&WK::Character(SmolStr::new(" "))),
            Some((Key::Space, Some(' '))),
            "a space that arrives as a character is still a space"
        );
        assert_eq!(
            translate_key(&WK::Character(SmolStr::new("a"))),
            Some((Key::Char, Some('a')))
        );
        // Latin-1 off the wire is what KDX chat text is; it must survive.
        assert_eq!(
            translate_key(&WK::Character(SmolStr::new("ü"))),
            Some((Key::Char, Some('ü')))
        );
        // A control code is not a character anyone typed into a chat line.
        assert_eq!(translate_key(&WK::Character(SmolStr::new("\u{1}"))), None);
        assert_eq!(translate_key(&WK::Named(NK::F12)), None);
    }

    /// Haxial's "second-click": the right button, the middle button, and
    /// control-click on a Mac all mean the same thing.
    #[test]
    fn buttons_translate_and_control_click_is_a_second_click() {
        use winit::event::MouseButton as WB;
        let none = Mods::default();
        let ctrl = Mods {
            ctrl: true,
            ..Mods::default()
        };
        assert_eq!(translate_button(WB::Left, none), Some(MouseButton::Primary));
        assert_eq!(
            translate_button(WB::Left, ctrl),
            Some(MouseButton::Secondary)
        );
        assert_eq!(
            translate_button(WB::Right, none),
            Some(MouseButton::Secondary)
        );
        assert_eq!(
            translate_button(WB::Middle, none),
            Some(MouseButton::Middle)
        );
        assert_eq!(translate_button(WB::Back, none), None);
    }

    /// "Treating both as three rows made a gentle two-finger scroll fly down
    /// the list."
    #[test]
    fn a_notch_is_three_rows_and_a_trackpad_unit_is_one() {
        use winit::dpi::PhysicalPosition;
        use winit::event::MouseScrollDelta::{LineDelta, PixelDelta};
        assert_eq!(wheel_rows(LineDelta(0.0, 1.0)), -3);
        assert_eq!(wheel_rows(LineDelta(0.0, -1.0)), 3);
        // A notch is three rows however big the platform says the notch was.
        assert_eq!(wheel_rows(LineDelta(0.0, 5.0)), -3);
        assert_eq!(wheel_rows(PixelDelta(PhysicalPosition::new(0.0, 3.0))), -1);
        assert_eq!(wheel_rows(PixelDelta(PhysicalPosition::new(0.0, -0.5))), 1);
        // And a delta of exactly nothing scrolls nothing, rather than one row
        // in whichever direction a naive sign function happens to pick.
        assert_eq!(wheel_rows(LineDelta(0.0, 0.0)), 0);
        assert_eq!(wheel_rows(PixelDelta(PhysicalPosition::new(4.0, 0.0))), 0);
    }
}
