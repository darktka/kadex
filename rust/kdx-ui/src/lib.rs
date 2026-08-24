//! The KDX widget toolkit — a port of `impl/kdxui/`.
//!
//! Rectangles, lines and text drawn into a raw pixel buffer, and a small tree
//! of widgets on top of them: buttons, fields, lists, and the client's own
//! windows. It is what the vendor's client did on raw X11 and GDI, and it is
//! why the whole look is ours to reproduce.
//!
//! **The windows are the platform's; the chrome is ours.** Each KDX window is
//! a real top-level operating-system window — the vendor's client has fourteen
//! of them in a window dump, so a single canvas full of painted rectangles was
//! never right — and it is asked for UNDECORATED, with our own title bar drawn
//! inside it: a close box, a broad striped window-menu button, zoom and
//! minimize at the right, and a diagonal grip in the corner. That is what the
//! vendor draws and what a user running both clients side by side sees.
//!
//! Both halves of that sentence were got wrong once each, in consecutive
//! rounds, and [`window`]'s module comment records both mistakes and how each
//! was found out. The pattern they share is the one to watch for: something
//! inherited from one source and never put next to the thing being reproduced.
//!
//! **Nothing here knows what KDX is.** That is the line `kdxui/__init__.py`
//! already drew and it is the test for whether something belongs: a `ListView`
//! does not know it is showing users; a `Window` does not know it belongs to a
//! server. The client itself — the login window, the sidebar, chat, news,
//! files, transfers — is `impl/kdx_gui.py` and lands in a later slice as
//! `kdx-gui`.
//!
//! # Why this crate is not std-only
//!
//! `kdx-proto`, `kdx-net`, `kdx-cli` and `kdx-server` have no dependencies at
//! all, and that is the whole reason Rust was chosen: KDX's character was a
//! thing you downloaded and ran. A GUI cannot keep it. A window and a font
//! rasteriser are not in std, so this crate takes exactly three crates —
//! `winit`, `softbuffer` and `ab_glyph`, all with default features off — and
//! each one is argued by name in `Cargo.toml`. No GUI framework, no canvas
//! library, no async runtime, no image decoder. The other four crates are
//! untouched: a shared workspace lockfile does not put a dependency into a
//! binary, and `cargo tree -p kdx-proto -e normal` still prints one line.
//!
//! # The shape of it
//!
//! ```text
//!   theme (Color, FontSpec, Theme)  <-- hap
//!      ^
//!   surface (Point, Rect, Surface, IndexedImage)
//!      ^                    ^
//!   text (FontBank)      widgets (Widget, Base, Ctx, Event, small widgets)
//!      ^                    ^                    ^
//!   raster (Buffer, RasterSurface, NullSurface)  list (ListView, TextArea)
//!      ^                                          ^
//!   app (winit + softbuffer)  <--  window (Window, WindowSet)
//! ```
//!
//! Three structural divergences from the Python, all deliberate and all
//! explained where they live:
//!
//! * **No `THEME` global.** `&Theme` is passed in a per-frame `Ctx`. See
//!   [`theme`].
//! * **No callbacks.** Widgets append [`widgets::Event`]s to a `&mut Vec`; the
//!   application interprets them. A closure that captures the desktop and then
//!   mutates it is a borrow of the thing that owns the widget, from inside the
//!   widget, and it does not work.
//! * **Real clipping.** `TkSurface::push_clip` could only cull whole shapes,
//!   which caused two documented bugs; the raster backend clips for real.
//!
//! Everything except "does a window appear" is testable without a screen, and
//! the rule that keeps it that way is structural: **[`app::Ui`],
//! [`window::WindowSet`] and [`window::Window`] contain no `winit` type and no
//! `softbuffer` type. Every OS handle lives in `app`'s private `Runner`.**
//! [`raster::NullSurface`] measures and draws nothing,
//! [`app::Ui::render_window`] draws one window into a buffer,
//! [`app::Ui::render_sheet`] draws all of them onto one image, and
//! [`raster::assert_golden`] hashes a buffer and writes a PNG on a mismatch.

pub mod app;
pub mod hap;
pub mod list;
pub mod raster;
pub mod surface;
pub mod text;
pub mod theme;
pub mod widgets;
pub mod window;

pub use surface::{Anchor, IndexedImage, Point, Rect, Surface};
pub use theme::{retheme, Color, Family, FontSpec, Style, Theme, ThemeValue};
pub use widgets::{Base, Ctx, Event, EventKind, Key, Mods, MouseButton, Role, Widget, WidgetId};
