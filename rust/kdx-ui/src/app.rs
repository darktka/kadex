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
//! * [`Ui`] is the client minus the platform — the desktop, the theme, the font
//!   bank, the scale and the clock. It draws into a [`Buffer`] and has no
//!   window, no event loop and no `winit` type anywhere in its signature. Every
//!   test in the crate that wants a picture uses this.
//! * [`App`] is [`Ui`] plus a window, an event loop and a presenting surface.
//!
//! The split is not cosmetic. On macOS an `EventLoop` may only be built on the
//! main thread and panics elsewhere, and on a headless build machine it cannot
//! be built at all — so a `render_once` that went through the platform would
//! make every golden test a test of the display server. [`App::render_once`]
//! therefore forwards to [`Ui`] and never touches the loop.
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
//! [`Desktop::needs_redraw`] is asked on the 33 ms tick, and only it asks the
//! clock-driven widgets. Nothing in this file may test "is anything animating"
//! after a draw.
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
//! There is exactly one scale factor, `user_scale x window.scale_factor()`, it
//! lives in [`crate::raster::RasterSurface`], and this file is where it is
//! computed and where the two boundaries that must agree with it are crossed:
//! mouse positions are divided by it on the way in, and the desktop is told how
//! much room is left in **logical** pixels — floored, never rounded, because
//! claiming more room than exists puts a title bar off the edge.

use std::error::Error;
use std::fmt;
use std::path::Path;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::raster::{Buffer, RasterSurface};
use crate::surface::Point;
use crate::text::FontBank;
use crate::theme::Theme;
use crate::widgets::{Ctx, Event, Key, Mods, MouseButton};
use crate::window::Desktop;

/// One frame at roughly thirty a second — `app.py`'s `self.root.after(33, ...)`.
pub const TICK: Duration = Duration::from_millis(33);

/// The scale clamp, from `App.set_scale`.
pub const MIN_SCALE: f32 = 0.75;
/// See [`MIN_SCALE`].
pub const MAX_SCALE: f32 = 3.0;

// =============================================================================
// Ui — the client, minus the platform
// =============================================================================

/// The whole client except the window it is presented in.
///
/// Owns the desktop, the theme, the font bank and the scale, and can draw a
/// frame into a [`Buffer`] with no platform involved at all. See the module
/// comment for why this is a separate type from [`App`].
pub struct Ui {
    desktop: Desktop,
    theme: Theme,
    /// Held across frames: it caches rasterised glyphs, and rebuilding it every
    /// redraw would re-rasterise every visible character thirty times a second.
    fonts: FontBank,
    /// What the user asked for — the "text size" setting.
    user_scale: f32,
    /// What the display asked for. 1.0 until a real window says otherwise; a
    /// Retina panel makes it 2.0 and the client is drawn twice as big for free.
    window_scale: f32,
    /// The drawable, in PHYSICAL pixels.
    pixel_w: u32,
    pixel_h: u32,
    start: Instant,
    /// A pinned clock, for tests.
    ///
    /// `Ctx::now` is an `f64` precisely so that a golden image can name the
    /// phase of a blinking lamp or a flashing title bar; a test that could only
    /// read the wall clock would have to sleep, and a test that sleeps to see an
    /// animation is a test that is sometimes wrong.
    clock: Option<f64>,
}

impl Ui {
    /// A desktop of `w` x `h` physical pixels at scale 1.0.
    pub fn new(w: u32, h: u32) -> Ui {
        let theme = Theme::default();
        let mut desktop = Desktop::new(w as i32, h as i32);
        desktop.mark_dirty();
        Ui {
            desktop,
            theme,
            fonts: FontBank::new(),
            user_scale: 1.0,
            window_scale: 1.0,
            pixel_w: w,
            pixel_h: h,
            start: Instant::now(),
            clock: None,
        }
    }

    pub fn desktop(&self) -> &Desktop {
        &self.desktop
    }

    pub fn desktop_mut(&mut self) -> &mut Desktop {
        &mut self.desktop
    }

    pub fn theme(&self) -> &Theme {
        &self.theme
    }

    /// Mutable access to the theme.
    ///
    /// A caller that swaps the palette wholesale should also run
    /// [`crate::theme::retheme`] over each window: a `Label` built with a colour
    /// keeps the colour it was born with. That is why the KDX wordmark stayed
    /// red through every theme.
    pub fn theme_mut(&mut self) -> &mut Theme {
        self.desktop.mark_dirty();
        &mut self.theme
    }

    /// The one scale factor: what the user asked for, times what the display
    /// asked for.
    pub fn scale(&self) -> f32 {
        self.user_scale * self.window_scale
    }

    pub fn user_scale(&self) -> f32 {
        self.user_scale
    }

    /// Draw everything this much bigger. 1.0 is the original size.
    ///
    /// The layouts are never touched: the surface scales, the desktop is told
    /// how much room that leaves in logical pixels, and input is divided by the
    /// same factor on the way in. Returns the clamped value actually set.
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
        self.user_scale = scale.clamp(MIN_SCALE, MAX_SCALE);
        self.rescale();
        self.user_scale
    }

    /// The display's own factor changed, or a window was created on a display
    /// that has one.
    pub fn set_window_scale(&mut self, scale: f32) {
        if (scale - self.window_scale).abs() > f32::EPSILON {
            self.window_scale = scale.max(0.1);
            self.rescale();
        }
    }

    /// The drawable changed size, in PHYSICAL pixels.
    pub fn set_pixel_size(&mut self, w: u32, h: u32) {
        if (w, h) != (self.pixel_w, self.pixel_h) {
            self.pixel_w = w;
            self.pixel_h = h;
            self.rescale();
        }
    }

    pub fn pixel_size(&self) -> (u32, u32) {
        (self.pixel_w, self.pixel_h)
    }

    /// Retell the desktop how much room it has, and throw away the glyph cache.
    ///
    /// `App.set_scale` does both — `self.surface._fonts.clear()` because a cache
    /// keyed on the old physical size is a cache of the wrong bitmaps, and
    /// `desktop.set_size(...)` because at 150% there is less room measured in
    /// the units the windows are laid out in.
    fn rescale(&mut self) {
        self.fonts.clear_cache();
        let k = self.scale();
        // FLOOR, never round: never claim more room than exists.
        let lw = (self.pixel_w as f32 / k).floor() as i32;
        let lh = (self.pixel_h as f32 / k).floor() as i32;
        let th = self.theme.clone();
        self.desktop.set_size(lw, lh, &th);
        self.desktop.mark_dirty();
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

    /// Turn a physical position into a logical one — the seam the whole scaling
    /// model rests on. `app.py::App._at`, whose body is `event.x / k`.
    pub fn logical(&self, x: f64, y: f64) -> Point {
        let k = self.scale() as f64;
        Point::new((x / k).round() as i32, (y / k).round() as i32)
    }

    /// Ask, before drawing, whether the screen is out of date.
    pub fn needs_redraw(&self) -> bool {
        self.desktop.needs_redraw(self.now())
    }

    /// Draw one frame into `buf`, which must already be the physical size.
    pub fn render_into(&mut self, buf: &mut Buffer) {
        let k = self.scale();
        let now = self.now();
        // Split the borrow by field: the desktop is drawn while the theme is
        // read and the font bank is written, and all three live in `self`.
        let Ui {
            desktop,
            theme,
            fonts,
            ..
        } = self;
        let cx = Ctx { theme, now };
        let mut s = RasterSurface::new(buf, fonts, k);
        desktop.draw(&mut s, &cx);
    }

    /// Draw one frame into a fresh buffer, and optionally write it as a PNG.
    ///
    /// The headless path, and the one the round's artifacts come out of.
    pub fn render_once(&mut self, path: Option<&Path>) -> Buffer {
        let mut buf = Buffer::new(self.pixel_w.max(1), self.pixel_h.max(1));
        self.render_into(&mut buf);
        if let Some(p) = path {
            if let Some(dir) = p.parent() {
                let _ = std::fs::create_dir_all(dir);
            }
            if let Err(e) = buf.write_png(p) {
                eprintln!("kdx-ui: could not write {}: {e}", p.display());
            }
        }
        buf
    }

    // --- input, in logical pixels -----------------------------------------
    //
    // Thin wrappers, but they exist so that a test can drive the client without
    // a window and get the same routing a real click gets, and so that `now`
    // comes from one place.

    /// The frame's context, taken apart by hand.
    ///
    /// It cannot be a `fn ctx(&self) -> Ctx<'_>` helper: that borrows the whole
    /// of `self` immutably, and every caller below then needs `desktop`
    /// mutably. Splitting the struct at each call site is the price of having
    /// the theme and the desktop live in the same owner, and it is a smaller
    /// price than an `Rc<Theme>`.
    pub fn mouse_down(&mut self, p: Point, b: MouseButton, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { desktop, theme, .. } = self;
        desktop.on_mouse_down(p, b, &Ctx { theme, now }, ev);
    }

    pub fn mouse_up(&mut self, p: Point, b: MouseButton, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { desktop, theme, .. } = self;
        desktop.on_mouse_up(p, b, &Ctx { theme, now }, ev);
    }

    pub fn mouse_move(&mut self, p: Point, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { desktop, theme, .. } = self;
        desktop.on_mouse_move(p, &Ctx { theme, now }, ev);
    }

    pub fn wheel(&mut self, p: Point, rows: i32, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { desktop, theme, .. } = self;
        desktop.on_wheel(p, rows, &Ctx { theme, now }, ev);
    }

    pub fn key(&mut self, k: Key, ch: Option<char>, m: Mods, ev: &mut Vec<Event>) {
        let now = self.now();
        let Ui { desktop, theme, .. } = self;
        desktop.on_key(k, ch, m, &Ctx { theme, now }, ev);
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
/// the half of that which belongs to slice 1: the thread says *something
/// changed*, and the loop wakes up and redraws. The call queue itself and the
/// session pump are the application's, because a queue of `FnOnce(&mut Desktop)`
/// is a queue of application logic and the toolkit has no business owning it.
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
// App — Ui plus a window
// =============================================================================

/// The client in a window.
///
/// Build it, put windows on [`App::desktop_mut`], then [`App::run`]. Everything
/// that does not need a window is on [`Ui`] and reachable through
/// [`App::ui_mut`], which is what a test uses.
pub struct App {
    ui: Ui,
    title: String,
    waker: Waker,
}

impl App {
    /// `w` and `h` are the window's size in physical pixels.
    ///
    /// Nothing platform-specific happens here: no event loop is built and no
    /// window is opened until [`App::run`]. That is what makes `App::new` usable
    /// on a build machine with no display, and off the main thread.
    pub fn new(title: &str, w: u32, h: u32) -> App {
        App {
            ui: Ui::new(w, h),
            title: title.to_string(),
            waker: Waker::new(),
        }
    }

    pub fn ui(&self) -> &Ui {
        &self.ui
    }

    pub fn ui_mut(&mut self) -> &mut Ui {
        &mut self.ui
    }

    pub fn desktop_mut(&mut self) -> &mut Desktop {
        self.ui.desktop_mut()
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

    /// Draw one frame offscreen, and optionally write it as a PNG. No window, no
    /// event loop, no platform — see the module comment.
    pub fn render_once(&mut self, path: Option<&Path>) -> Buffer {
        self.ui.render_once(path)
    }

    /// Open a window and run until it is closed.
    ///
    /// `on_event` is handed every [`Event`] the widgets produced, with the
    /// desktop, in order. This is what replaces the Python's per-widget
    /// callbacks: a closure that captured the desktop and then mutated it is, in
    /// Rust, a borrow of the thing that owns the widget from inside the widget.
    pub fn run(self, on_event: impl FnMut(&mut Desktop, &Event) + 'static) -> Result<(), AppError> {
        self.start(Some(Box::new(on_event)), None)
    }

    /// Run, handing the whole [`Ui`] and every widget [`Event`] since the last
    /// tick to one application closure, **once per tick, including ticks on
    /// which no event arrived**.
    ///
    /// [`App::run`]'s callback fires only when a widget produced an event, so
    /// an application whose work arrives from a worker thread has nowhere to do
    /// it: a [`Waker`] marks the desktop dirty and the frame is redrawn from
    /// state that nothing updated. This is the other half of the [`Waker`]
    /// seam, and it is `impl/kdxui/app.py::App._tick`, which drains
    /// `self._calls` and pumps each session before it asks whether to draw.
    ///
    /// Called from `about_to_wait`, **before** the redraw decision, so a tick
    /// that changes something is drawn on that same tick and the rule that the
    /// decision to draw is made before drawing — never inside it — is
    /// untouched.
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
            window: None,
            gfx: None,
            events: Vec::new(),
            mods: Mods::default(),
            cursor: Point::default(),
            buf: Buffer::new(1, 1),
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
type EventSink = Box<dyn FnMut(&mut Desktop, &Event)>;

/// What an application does once a tick.
///
/// `Continue` keeps the loop; `Exit` ends it — the only way an application can
/// close the window from outside this file, and what a client's own Exit button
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

/// The window and the thing that presents to it.
///
/// Created in `resumed`, never before: winit's own advice, and softbuffer holds
/// the window handle, which is why the window lives in an `Rc`.
struct Gfx {
    _context: softbuffer::Context<PlatformWindow>,
    surface: SbSurface,
}

struct Runner {
    app: App,
    /// [`App::run`]'s sink, or `None` when the application took
    /// [`App::run_with`] instead — in which case [`Runner::pump`] is inert and
    /// events accumulate in `events` until the next tick drains them.
    on_event: Option<EventSink>,
    /// [`App::run_with`]'s sink. Exactly one of the two is `Some`.
    on_frame: Option<FrameSink>,
    window: Option<PlatformWindow>,
    gfx: Option<Gfx>,
    /// Reused across frames, so a redraw does not allocate.
    events: Vec<Event>,
    /// The buffer we draw into. Copied to softbuffer's in one `copy_from_slice`
    /// — both are `[u32]` of `0x00RRGGBB`, which is the whole reason
    /// [`crate::theme::Color`] is that and not a struct of three bytes.
    buf: Buffer,
    mods: Mods,
    /// The last cursor position, in LOGICAL pixels. winit reports presses
    /// without a position, unlike Tk, so the last move is what a click is at.
    cursor: Point,
    error: Option<AppError>,
}

impl Runner {
    /// Hand every event the widgets produced to the application, in order.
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
                sink(self.app.ui.desktop_mut(), e);
            }
            // Reuse the allocation.
            self.events = events;
            self.events.clear();
        }
        self.on_event = Some(sink);
    }

    fn redraw(&mut self) {
        let (Some(window), Some(gfx)) = (self.window.as_ref(), self.gfx.as_mut()) else {
            return;
        };
        let size = window.inner_size();
        let (Some(w), Some(h)) = (
            std::num::NonZeroU32::new(size.width),
            std::num::NonZeroU32::new(size.height),
        ) else {
            return; // a minimized window has no pixels
        };
        if let Err(e) = gfx.surface.resize(w, h) {
            self.error = Some(AppError::Present(e.to_string()));
            return;
        }
        self.app.ui.set_pixel_size(size.width, size.height);
        if self.buf.w != size.width || self.buf.h != size.height {
            self.buf = Buffer::new(size.width, size.height);
        }
        self.app.ui.render_into(&mut self.buf);
        match gfx.surface.buffer_mut() {
            Ok(mut dst) => {
                // The seam between our raster backend and the screen: a memcpy.
                dst.copy_from_slice(&self.buf.px);
                if let Err(e) = dst.present() {
                    self.error = Some(AppError::Present(e.to_string()));
                }
            }
            Err(e) => self.error = Some(AppError::Present(e.to_string())),
        }
    }
}

impl winit::application::ApplicationHandler<UserEvent> for Runner {
    fn resumed(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        use winit::dpi::PhysicalSize;
        use winit::window::Window as WinitWindow;

        if self.window.is_some() {
            return; // resumed can arrive more than once; do not build twice
        }
        let (w, h) = self.app.ui.pixel_size();
        let attrs = WinitWindow::default_attributes()
            .with_title(self.app.title.clone())
            .with_inner_size(PhysicalSize::new(w, h));
        let window = match event_loop.create_window(attrs) {
            Ok(win) => Rc::new(win),
            Err(e) => {
                self.error = Some(AppError::Window(e.to_string()));
                event_loop.exit();
                return;
            }
        };
        self.app.ui.set_window_scale(window.scale_factor() as f32);
        let size = window.inner_size();
        self.app.ui.set_pixel_size(size.width, size.height);

        match softbuffer::Context::new(window.clone())
            .and_then(|ctx| softbuffer::Surface::new(&ctx, window.clone()).map(|s| (ctx, s)))
        {
            Ok((ctx, surface)) => {
                self.gfx = Some(Gfx {
                    _context: ctx,
                    surface,
                })
            }
            Err(e) => {
                self.error = Some(AppError::Present(e.to_string()));
                event_loop.exit();
                return;
            }
        }
        self.window = Some(window);
        self.app.ui.desktop_mut().mark_dirty();
    }

    fn user_event(&mut self, _event_loop: &winit::event_loop::ActiveEventLoop, _e: UserEvent) {
        // A worker thread asked for a frame. Marking the desktop dirty is all
        // this does; `about_to_wait` decides whether to draw, because that is
        // the one place the decision is allowed to be made.
        self.app.ui.desktop_mut().mark_dirty();
    }

    fn window_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        _id: winit::window::WindowId,
        event: winit::event::WindowEvent,
    ) {
        use winit::event::{ElementState, WindowEvent};

        match event {
            WindowEvent::CloseRequested => event_loop.exit(),

            WindowEvent::RedrawRequested => self.redraw(),

            WindowEvent::Resized(size) => {
                self.app.ui.set_pixel_size(size.width, size.height);
                self.app.ui.desktop_mut().mark_dirty();
            }

            WindowEvent::ScaleFactorChanged { scale_factor, .. } => {
                self.app.ui.set_window_scale(scale_factor as f32);
            }

            WindowEvent::ModifiersChanged(m) => {
                let s = m.state();
                self.mods = Mods {
                    shift: s.shift_key(),
                    ctrl: s.control_key(),
                    alt: s.alt_key(),
                    meta: s.super_key(),
                };
            }

            WindowEvent::CursorMoved { position, .. } => {
                self.cursor = self.app.ui.logical(position.x, position.y);
                let p = self.cursor;
                self.app.ui.mouse_move(p, &mut self.events);
                self.pump();
            }

            WindowEvent::MouseInput { state, button, .. } => {
                let Some(b) = translate_button(button, self.mods) else {
                    return;
                };
                let p = self.cursor;
                match state {
                    ElementState::Pressed => self.app.ui.mouse_down(p, b, &mut self.events),
                    ElementState::Released => self.app.ui.mouse_up(p, b, &mut self.events),
                }
                self.pump();
            }

            WindowEvent::MouseWheel { delta, .. } => {
                let rows = wheel_rows(delta);
                if rows != 0 {
                    let p = self.cursor;
                    self.app.ui.wheel(p, rows, &mut self.events);
                    self.pump();
                }
            }

            WindowEvent::KeyboardInput { event, .. } => {
                if event.state != ElementState::Pressed {
                    return;
                }
                if let Some((k, ch)) = translate_key(&event.logical_key) {
                    let m = self.mods;
                    self.app.ui.key(k, ch, m, &mut self.events);
                    self.pump();
                }
            }

            _ => {}
        }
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
            self.app.ui.desktop_mut().mark_dirty();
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
        // THE DECISION TO DRAW IS MADE HERE, BEFORE DRAWING, AND NOWHERE ELSE.
        // See the module comment: a check made at the end of a draw could never
        // fire the next one.
        if self.app.ui.needs_redraw() {
            if let Some(w) = self.window.as_ref() {
                w.request_redraw();
            }
        }
        event_loop.set_control_flow(ControlFlow::WaitUntil(Instant::now() + TICK));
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
    use crate::surface::Rect;
    use crate::widgets::{Button, EventKind, Label, Widget, WidgetId};
    use crate::window::Window;

    // --- CR-1: the tick sink -----------------------------------------------

    /// A `Runner` with no platform behind it.
    ///
    /// Everything `pump` touches is here; `window` and `gfx` are `None`, which
    /// is exactly their state before `resumed` arrives, and nothing below draws.
    fn headless_runner(on_event: Option<EventSink>, on_frame: Option<FrameSink>) -> Runner {
        Runner {
            app: App::new("t", 64, 48),
            on_event,
            on_frame,
            window: None,
            gfx: None,
            events: Vec::new(),
            mods: Mods::default(),
            cursor: Point::default(),
            buf: Buffer::new(1, 1),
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
            Box::new(move |_d: &mut Desktop, e: &Event| seen.borrow_mut().push(e.id))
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

    fn one_window(ui: &mut Ui, id: WidgetId) {
        let th = ui.theme().clone();
        let mut w = Window::new(id, Rect::new(6, 6, 180, 90), "Login", &th);
        w.content_mut()
            .base_mut()
            .add(Box::new(Label::new(10, Point::new(8, 16), "Nickname:")));
        w.content_mut().base_mut().add(Box::new(
            Button::new(11, Point::new(8, 40), 80, "Connect", &th).default(true),
        ));
        ui.desktop_mut().add_window(w);
    }

    // --- the scaling seam --------------------------------------------------

    #[test]
    fn set_scale_clamps_and_the_desktop_shrinks_in_logical_pixels() {
        let mut ui = Ui::new(800, 600);
        assert_eq!(ui.desktop().size(), (800, 600));

        assert_eq!(ui.set_scale(2.0), 2.0);
        assert_eq!(ui.desktop().size(), (400, 300));
        // The buffer is exactly as many screen pixels as before: the CLIENT is
        // drawn larger, the window is not.
        assert_eq!(ui.pixel_size(), (800, 600));

        // The clamp, from both directions.
        assert_eq!(ui.set_scale(0.1), MIN_SCALE);
        assert_eq!(ui.set_scale(99.0), MAX_SCALE);
        // A nonsense request changes nothing at all — see `set_scale`.
        assert_eq!(ui.set_scale(2.0), 2.0);
        assert_eq!(ui.set_scale(f32::NAN), 2.0);
        assert_eq!(ui.set_scale(f32::INFINITY), 2.0);
        assert_eq!(ui.scale(), 2.0);
    }

    /// FLOOR, never round — "never claim more room than exists". 801 at 2.0 is
    /// 400.5 logical pixels, and 401 of them do not exist.
    #[test]
    fn the_logical_size_is_floored_not_rounded() {
        let mut ui = Ui::new(801, 601);
        ui.set_scale(2.0);
        assert_eq!(ui.desktop().size(), (400, 300));
    }

    /// A display scale factor and a user scale multiply into ONE number, which
    /// is the whole reason HiDPI needs no second code path.
    #[test]
    fn the_display_factor_and_the_user_setting_are_one_scale() {
        let mut ui = Ui::new(1000, 800);
        ui.set_window_scale(2.0);
        assert_eq!(ui.scale(), 2.0);
        assert_eq!(ui.desktop().size(), (500, 400));
        ui.set_scale(1.5);
        assert_eq!(ui.scale(), 3.0);
        assert_eq!(ui.desktop().size(), (333, 266));
    }

    /// Input is divided by the same factor on the way in — `app.py::App._at`.
    #[test]
    fn mouse_positions_come_in_through_the_same_factor() {
        let mut ui = Ui::new(400, 300);
        assert_eq!(ui.logical(100.0, 50.0), Point::new(100, 50));
        ui.set_scale(2.0);
        assert_eq!(ui.logical(100.0, 50.0), Point::new(50, 25));
        ui.set_scale(0.75);
        assert_eq!(ui.logical(100.0, 50.0), Point::new(133, 67));
    }

    /// A click at the physical position of a button reaches that button at
    /// EVERY scale. This is the seam the whole model rests on: if it moved, the
    /// text-size setting would make the client unusable rather than bigger.
    #[test]
    fn a_click_finds_the_same_widget_at_every_scale() {
        for &k in &[1.0f32, 1.5, 2.0, 3.0] {
            let mut ui = Ui::new(800, 600);
            ui.set_clock(Some(0.0));
            ui.set_scale(k);
            one_window(&mut ui, 1);
            // The button, in LOGICAL pixels: window at 6,6 + content at 1,19 +
            // button at 8,40, and 20 tall.
            let lx = 6 + 1 + 8 + 40;
            let ly = 6 + 19 + 40 + 10;
            // ...and where that lands on the screen at this scale.
            let (px, py) = ((lx as f32 * k) as f64, (ly as f32 * k) as f64);
            let p = ui.logical(px, py);
            let mut ev = Vec::new();
            ui.mouse_down(p, MouseButton::Primary, &mut ev);
            ui.mouse_up(p, MouseButton::Primary, &mut ev);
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
        let mut ui = Ui::new(200, 110);
        ui.set_clock(Some(0.0));
        one_window(&mut ui, 1);
        let one = ui.render_once(Some(&artifact_path("scale-1x.png")));
        assert_golden("scale-1x", &one, 0xbdaf2d0043e011af);

        // Twice the buffer AND twice the scale: the same logical desktop, drawn
        // larger. Nothing in the window's layout is touched.
        let mut ui = Ui::new(400, 220);
        ui.set_clock(Some(0.0));
        ui.set_scale(2.0);
        one_window(&mut ui, 1);
        assert_eq!(ui.desktop().size(), (200, 110));
        let two = ui.render_once(Some(&artifact_path("scale-2x.png")));
        assert_golden("scale-2x", &two, 0x3a848c1a35a84f67);
    }

    // --- the headless path -------------------------------------------------

    #[test]
    fn render_once_writes_a_real_png_and_needs_no_platform() {
        let mut ui = Ui::new(64, 48);
        ui.set_clock(Some(0.0));
        one_window(&mut ui, 1);
        let dir = std::env::temp_dir().join("kdx-ui-tests");
        let path = dir.join("render_once.png");
        let _ = std::fs::remove_file(&path);
        let buf = ui.render_once(Some(&path));
        assert_eq!((buf.w, buf.h), (64, 48));
        let bytes = std::fs::read(&path).expect("a file appeared");
        assert_eq!(&bytes[..8], b"\x89PNG\r\n\x1a\n");
        let _ = std::fs::remove_file(&path);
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
        let app = App::new("t", 32, 32);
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
