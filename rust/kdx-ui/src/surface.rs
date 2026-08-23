//! The drawing seam — the only place a widget touches a screen.
//!
//! A port of `impl/kdxui/surface.py`. Widgets draw through a narrow interface
//! of rectangles, lines and text, the same primitives Haxial's client used on
//! raw X11/GDI. Swapping the backend therefore does not touch any widget code:
//! `RasterSurface` puts pixels in a `softbuffer` window, `NullSurface` measures
//! and paints nothing, and neither is visible from a widget.
//!
//! Nothing above this file knows what is behind it. That is the whole point,
//! and it is what makes the toolkit testable without a screen.
//!
//! # Two things every implementer of [`Surface`] must get right
//!
//! **Empty rectangles.** Every primitive no-ops on a rectangle with `w <= 0`
//! or `h <= 0`, exactly as `TkSurface.fill` does (`if w <= 0 or h <= 0:
//! return`). This is not defensive coding: `Window::reflow` genuinely produces
//! negative widths on a window dragged smaller than its contents, and it does
//! so on the ordinary path, not on a broken one.
//!
//! **The clip stack.** [`Surface::push_clip`] intersects the requested
//! rectangle with whatever is already on top of the stack and pushes the
//! result; [`Surface::pop_clip`] on an empty stack is a no-op, as
//! `TkSurface.pop_clip`'s `if self._clip:` guard is. Every primitive is clipped
//! to the top of the stack.
//!
//! That last sentence is a **deliberate divergence** from the Python, and it is
//! an improvement rather than a port. `TkSurface.push_clip` culls, it does not
//! clip — "a Tk canvas item cannot be clipped once created, so this only skips
//! shapes that fall entirely outside the region". That limitation caused two
//! documented bugs (the striped window-menu button's diagonals smearing across
//! the title bar, and long list cells running under the scrollbar) and both
//! were worked around by hand in widget code. A raster backend has no such
//! excuse, so this trait promises a real clip. See the port contract §4.4.
//!
//! The hand-clipping in the widgets stays regardless: `fit_text` and
//! `ListView::fit` are not clipping, they are honesty — an ellipsis that says
//! the text goes on — and `Window::paint`'s point-by-point diagonals are cheap,
//! exact and easier to regression-test as a golden image than as trust in the
//! clip.
//!
//! # Coordinates
//!
//! **Every coordinate in this file is a LOGICAL pixel.** The logical-to-
//! physical conversion lives in `RasterSurface` and nowhere else, for the
//! reason `TkSurface` gives and which is worth repeating because it is the
//! answer to "why not just make the font bigger":
//!
//! > Every window in this client is laid out at fixed coordinates — 9 pt text
//! > in an 18-pixel row, buttons at x=84 — so making the text bigger by itself
//! > would push it out of everything it sits in. Instead the whole coordinate
//! > space is scaled at the one place every drawing call goes through: layouts
//! > stay exactly as written, and the client is simply drawn larger.

use crate::theme::{Color, FontSpec};

// --- coordinates -----------------------------------------------------------

/// A point in logical pixels.
///
/// Integers, where the Python passed floats (`event.x / k`) into hit tests and
/// compared `ax <= px < ax + w`. Rounding at the application boundary is
/// equivalent and takes float comparison out of every widget: nothing in this
/// UI is smaller than a logical pixel.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

impl Point {
    pub const fn new(x: i32, y: i32) -> Point {
        Point { x, y }
    }

    pub const fn offset(self, dx: i32, dy: i32) -> Point {
        Point {
            x: self.x.saturating_add(dx),
            y: self.y.saturating_add(dy),
        }
    }
}

/// A rectangle in logical pixels: origin plus size, with the size allowed to
/// be zero or negative.
///
/// Sizes go negative through ordinary arithmetic — `Window::reflow` subtracts
/// chrome from a frame the user has dragged smaller than its own title bar —
/// so "empty" is a normal state and not an error. [`is_empty`](Rect::is_empty)
/// is the test, and every drawing primitive checks it.
///
/// All the arithmetic here saturates rather than wrapping. A rectangle is
/// laid-out geometry, never network data, so no realistic call is anywhere
/// near `i32::MAX`; saturating simply means that a nonsense value produced by
/// a bad layout stays nonsense instead of panicking a release-mode-debug build
/// halfway through a frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, w: i32, h: i32) -> Rect {
        Rect { x, y, w, h }
    }

    /// The rectangle that covers nothing.
    pub const EMPTY: Rect = Rect::new(0, 0, 0, 0);

    /// One past the last column, i.e. exclusive.
    pub const fn right(self) -> i32 {
        self.x.saturating_add(self.w)
    }

    /// One past the last row, i.e. exclusive.
    pub const fn bottom(self) -> i32 {
        self.y.saturating_add(self.h)
    }

    pub const fn is_empty(self) -> bool {
        self.w <= 0 || self.h <= 0
    }

    /// Half-open on both axes: `x <= p.x < right`, `y <= p.y < bottom`.
    ///
    /// Written as range `contains` so the half-openness is impossible to
    /// misread; it is the same test `Widget.hit` makes in the Python. An empty
    /// rectangle contains nothing, which falls out of the ranges being empty
    /// and needs no special case.
    pub fn contains(self, p: Point) -> bool {
        (self.x..self.right()).contains(&p.x) && (self.y..self.bottom()).contains(&p.y)
    }

    pub fn intersects(self, other: Rect) -> bool {
        !self.intersect(other).is_empty()
    }

    /// The overlap, or [`Rect::EMPTY`] when there is none.
    ///
    /// [`Rect::EMPTY`] and never `None`, so clip-stack code has no `Option` to
    /// unwrap on every primitive — a clip that covers nothing and a clip that
    /// happens to be zero-sized should behave identically, and here they are
    /// the same value.
    pub fn intersect(self, other: Rect) -> Rect {
        let x = if self.x > other.x { self.x } else { other.x };
        let y = if self.y > other.y { self.y } else { other.y };
        let r = if self.right() < other.right() {
            self.right()
        } else {
            other.right()
        };
        let b = if self.bottom() < other.bottom() {
            self.bottom()
        } else {
            other.bottom()
        };
        if r <= x || b <= y {
            Rect::EMPTY
        } else {
            Rect::new(x, y, r.saturating_sub(x), b.saturating_sub(y))
        }
    }

    /// Shrink by `d` on all four sides; a negative `d` grows it.
    pub fn inset(self, d: i32) -> Rect {
        Rect::new(
            self.x.saturating_add(d),
            self.y.saturating_add(d),
            self.w.saturating_sub(d.saturating_mul(2)),
            self.h.saturating_sub(d.saturating_mul(2)),
        )
    }

    /// Translate by `origin` — a child rectangle placed against its parent's
    /// absolute position, which is the one coordinate conversion the whole
    /// widget tree does.
    pub fn at(self, origin: Point) -> Rect {
        Rect::new(
            self.x.saturating_add(origin.x),
            self.y.saturating_add(origin.y),
            self.w,
            self.h,
        )
    }
}

// --- text placement --------------------------------------------------------

/// Where a string sits relative to the point given to [`Surface::text`].
///
/// Four variants because four is what the widgets use: `NorthWest` (the
/// Python's default `"nw"`), `West` (labels and list cells), `Center` (buttons,
/// window titles, the progress-bar caption) and `East` (the `ListView`'s filter
/// caption). Tk accepted `"c"` and `"center"` as the same thing; so do we, with
/// one variant. A wider enum would be dead code whose semantics the first
/// implementer would have to invent.
///
/// The anchor positions the **font's line box**, not the string's ink box. If
/// it were the ink box, `"aaa"` and `"AAA"` would centre differently in the
/// same row. Widgets pass `y + self.h / 2` for vertical centring and expect
/// `West`, `Center` and `East` to do the rest.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Anchor {
    NorthWest,
    West,
    Center,
    East,
}

// --- indexed bitmaps -------------------------------------------------------

/// An indexed bitmap: a KDX user icon, a menu glyph, the indicator lamp.
///
/// Indexed rather than true-colour because that is what the era's icons were
/// and what the wire carries (§6.1): a small palette and one byte per pixel.
///
/// A palette entry of `None` is transparent, and **an index past the end of
/// the palette is transparent too** — `surface.py`'s rule, and it must stay,
/// because icon data arrives off the network and a short palette is a thing a
/// peer can send us. The same rule is why nothing here indexes a slice
/// directly.
#[derive(Clone, Debug, Default)]
pub struct IndexedImage {
    pub w: usize,
    pub h: usize,
    /// Row-major, exactly `w * h`.
    pub pixels: Vec<u8>,
    pub palette: Vec<Option<Color>>,
}

impl IndexedImage {
    /// `pixels` is normalised to exactly `w * h`: a short vector is zero-filled
    /// and a long one truncated.
    ///
    /// Normalising here rather than rejecting is the same judgement
    /// `surface.py` makes about a short palette. These bitmaps come off the
    /// network, and a peer that sends 900 bytes for a 32x32 icon should cost
    /// them a wrong-looking icon, not cost us the client. The fields are `pub`
    /// so a caller can still build a malformed one by hand; everything that
    /// reads them ([`at`](IndexedImage::at), [`Surface::blit_indexed`]) goes
    /// through `get` and copes.
    pub fn new(w: usize, h: usize, pixels: Vec<u8>, palette: Vec<Option<Color>>) -> IndexedImage {
        let mut pixels = pixels;
        pixels.resize(w.saturating_mul(h), 0);
        IndexedImage {
            w,
            h,
            pixels,
            palette,
        }
    }

    /// The colour at `(x, y)`, or `None` for transparent.
    ///
    /// Transparent covers all three ways a pixel can fail to be a colour: the
    /// palette entry is `None`, the index is past the end of the palette, or
    /// the coordinate is outside the bitmap.
    pub fn at(&self, x: usize, y: usize) -> Option<Color> {
        if x >= self.w || y >= self.h {
            return None;
        }
        let i = *self.pixels.get(y.checked_mul(self.w)?.checked_add(x)?)?;
        self.palette.get(i as usize).copied().flatten()
    }
}

// --- the seam --------------------------------------------------------------

/// The only interface a widget has to a screen.
///
/// Object-safe on purpose: widgets take `&mut dyn Surface`, so there is one
/// code path through the whole toolkit and no monomorphisation per backend.
/// The cost is a virtual call per primitive, which against a per-pixel raster
/// loop is not measurable.
///
/// **Every coordinate is a logical pixel** — see the module docs.
///
/// Note that the measuring calls take `&mut self`. That is not an oversight:
/// measuring a string rasterises nothing but it does fill the font bank's
/// metric cache, and a cache write is a mutation. Making measurement `&self`
/// would push a `RefCell` into the hottest path in the toolkit to buy nothing.
pub trait Surface {
    // --- required, backend-specific ---

    /// Fill `r` with `c`. No-ops when `r` is empty.
    fn fill(&mut self, r: Rect, c: Color);

    /// A one-pixel outline just *inside* `r` — the last row and column drawn
    /// are `r.right() - 1` and `r.bottom() - 1`. No-ops when `r` is empty.
    fn outline(&mut self, r: Rect, c: Color);

    /// From `a` to `b`, **inclusive of both ends**.
    ///
    /// Inclusive because that is what every caller in `widgets.py` and
    /// `window.py` assumes — a checkbox tick is two lines whose ends must
    /// meet, and a bevel is four lines that must close the corners.
    ///
    /// `surface.py::TkSurface.line` had to add a pixel to reach its second
    /// endpoint, and the comment on that correction is worth carrying because
    /// the bug it fixes is invisible until you look closely: the extension goes
    /// on **the axis the line actually runs along**. "Adding it to both made
    /// every horizontal bar slope down a pixel, which is what skewed the
    /// title-bar glyphs." A raster backend has the easier job — a horizontal or
    /// vertical line is a fill of a one-pixel-thick rectangle, which is exact
    /// and cannot slope — but the same trap is there for anyone implementing
    /// this against a shape-drawing backend.
    fn line(&mut self, a: Point, b: Point, c: Color);

    /// Draw `s` at `at`, positioned by `anchor`. An empty string draws nothing.
    fn text(&mut self, at: Point, s: &str, c: Color, font: FontSpec, anchor: Anchor);

    /// Advance width in **logical** pixels.
    ///
    /// Available without drawing, because wrapping, ellipsis and column layout
    /// all need it before anything is painted.
    ///
    /// A backend that scales must measure at the scaled size and divide back,
    /// rather than measure small and multiply. `surface.py::TkSurface.
    /// text_width`: "point sizes round, and a font at 13 pt is not exactly 1.5
    /// times the width of the same font at 9 pt."
    fn text_width(&mut self, s: &str, font: FontSpec) -> i32;

    /// `ascent + descent` of the **face**, in logical pixels.
    ///
    /// Not the ink box of any string: if it were, `"aaa"` and `"AAA"` would
    /// centre differently. See [`Anchor`].
    fn text_height(&mut self, font: FontSpec) -> i32;

    /// Push `r`, **intersected with whatever is already on the stack**.
    ///
    /// A clip never grows: pushing a rectangle bigger than the current one
    /// leaves the current one in force. Every primitive is clipped to the top
    /// of the stack.
    fn push_clip(&mut self, r: Rect);

    /// Pop the top clip. A no-op on an empty stack, matching
    /// `TkSurface.pop_clip`'s `if self._clip:` guard — an unbalanced pop is a
    /// bug in a widget, and taking the client down mid-frame is a worse way to
    /// report it than drawing one frame unclipped.
    fn pop_clip(&mut self);

    /// Paint the whole drawable with `c`, ignoring the clip stack.
    fn clear(&mut self, c: Color);

    /// The drawable area, in logical pixels.
    fn size(&self) -> (i32, i32);

    /// `user scale x window scale factor`.
    ///
    /// Widgets never need this — that is the point of drawing in logical
    /// pixels — but the application does, to divide mouse positions on the way
    /// in and to tell the desktop how much room is left.
    fn scale(&self) -> f32;

    // --- provided, backend-independent -------------------------------------
    //
    // The two helpers below are pure geometry over `fill` and `line`, so they
    // are written once here rather than once per backend. `surface.py` puts
    // them on the abstract base for exactly the same reason.

    /// A one-pixel 3D edge; the era-correct way to make a button look real.
    ///
    /// `raised` lights the top and left and shades the bottom and right, which
    /// reads as a surface standing proud of the panel; `raised == false` swaps
    /// them, which reads as a hole — a text field, a pressed button, the
    /// scrollbar trough.
    ///
    /// The draw order is top, left, bottom, right, and it is load-bearing at
    /// two pixels: the bottom-left and top-right corners are touched twice and
    /// the second colour wins, which is what gives the bevel its diagonal
    /// break. `widgets.py::Button.paint` and `Scrollbar.paint` both depend on
    /// the corners looking that way, so a backend must not reorder these.
    ///
    /// Ported from `surface.py::Surface.bevel`, plus one addition: the
    /// empty-rectangle guard. The Python has none, so a zero-width bevel there
    /// draws its "left" edge at `x + w - 1 == x - 1`, one pixel *outside* the
    /// rectangle. Nothing hits that today because no zero-width control exists,
    /// but `Window::reflow` produces negative sizes on the ordinary path and
    /// the trait's own rule is that a primitive no-ops on an empty rect.
    fn bevel(&mut self, r: Rect, hi: Color, lo: Color, raised: bool) {
        if r.is_empty() {
            return;
        }
        let (a, b) = if raised { (hi, lo) } else { (lo, hi) };
        let (x, y, w, h) = (r.x, r.y, r.w, r.h);
        self.line(Point::new(x, y), Point::new(x + w - 1, y), a);
        self.line(Point::new(x, y), Point::new(x, y + h - 1), a);
        self.line(
            Point::new(x, y + h - 1),
            Point::new(x + w - 1, y + h - 1),
            b,
        );
        self.line(
            Point::new(x + w - 1, y),
            Point::new(x + w - 1, y + h - 1),
            b,
        );
    }

    /// Draw an indexed bitmap as coalesced horizontal runs.
    ///
    /// One rectangle per pixel would be 1024 draw calls for a 32x32 icon;
    /// coalescing equal neighbours into runs cuts that to a few dozen for the
    /// flat-shaded icons KDX uses. A raster backend overrides this with a
    /// per-pixel loop, because there a one-pixel-tall `fill` costs more than a
    /// write — but the coalescing is the right default for any backend that
    /// draws shapes rather than pixels, and the override must produce the same
    /// picture.
    ///
    /// `sample` > 1 keeps every Nth pixel, which is how a 32x32 user icon fits
    /// an 18-pixel list row: KDX icons are flat-shaded, so dropping pixels
    /// reads better than any averaging would. The sampled bitmap is
    /// `w.div_ceil(sample)` by `h.div_ceil(sample)` — Python's `rows[::sample]`
    /// rounds up, and anything that reserves layout room for a sampled icon has
    /// to round up the same way.
    ///
    /// `scale` > 1 draws each (sampled) pixel as a `scale`-by-`scale` block.
    /// Both clamp to at least 1.
    ///
    /// Ported from `surface.py::Surface.blit_indexed`, run-for-run. The
    /// sentinel that closes the final run of each row is the Python's: a
    /// virtual "past the end" pixel that can equal nothing.
    ///
    /// **Measured, because "a few dozen" is a claim.** The Python's comment is
    /// carried above as written; these are the numbers it actually produces,
    /// dumped by the round's artifact rather than assumed:
    ///
    /// | bitmap | opaque pixels | fills |
    /// |---|---|---|
    /// | flat 32x32 icon, `sample = 1` | 380 | 78 |
    /// | the same icon into an 18 px row, `sample = 2` | 380 | 24 |
    /// | the 15 px indicator lamp, `sample = 1` | 177 | 64 |
    /// | a dithered 16x8, `sample = 1` | 128 | 128 |
    ///
    /// So "a few dozen" is right for a sampled icon and roughly doubles for one
    /// drawn at full size; the shaded sphere of the lamp coalesces far less
    /// well than a flat icon does, because its runs are two or three pixels
    /// long; and a dithered bitmap gets no help whatsoever. The saving is real
    /// but it is a property of KDX's flat-shaded artwork, not of the algorithm.
    fn blit_indexed(&mut self, at: Point, img: &IndexedImage, scale: i32, sample: i32) {
        let scale = scale.max(1);
        let sample = sample.max(1) as usize;
        if img.w == 0 || img.h == 0 {
            return;
        }
        let cols = img.w.div_ceil(sample);
        let rows = img.h.div_ceil(sample);
        for ry in 0..rows {
            let base = ry * sample * img.w;
            // `Option<u8>` and not `u8`, so that "past the end of the row" and
            // "past the end of a truncated pixel buffer" are the same
            // non-matching value and close the open run the same way. The
            // Python's rows carry a literal None for the pixels outside the
            // indicator lamp's circle, and this is the same idea.
            let mut val = img.pixels.get(base).copied();
            let mut start = 0usize;
            for rx in 1..=cols {
                let next = if rx < cols {
                    img.pixels.get(base + rx * sample).copied()
                } else {
                    None // the sentinel: nothing equals it, so the run closes
                };
                if next == val {
                    continue;
                }
                // A palette entry of None, or an index past the end of the
                // palette, is transparent — so the run is measured but not
                // drawn.
                if let Some(c) = val.and_then(|v| img.palette.get(v as usize).copied().flatten()) {
                    self.fill(
                        Rect::new(
                            at.x + start as i32 * scale,
                            at.y + ry as i32 * scale,
                            (rx - start) as i32 * scale,
                            scale,
                        ),
                        c,
                    );
                }
                start = rx;
                val = next;
            }
        }
    }
}

// --- tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::{Family, Style};

    const RED: Color = Color(0xFF0000);
    const GREEN: Color = Color(0x00FF00);
    const BLUE: Color = Color(0x0000FF);
    const HI: Color = Color(0x8F8F8F);
    const LO: Color = Color(0x111111);

    /// A `Surface` that draws nothing and remembers everything.
    ///
    /// This is how the two backend-independent helpers get asserted without a
    /// screen: `bevel` is four `line` calls in a fixed order with fixed
    /// colours, and `blit_indexed` is a specific set of `fill` calls. Both are
    /// pure geometry, so a log of calls is a complete description of what they
    /// did — a golden image would test the backend as well and tell us less.
    #[derive(Default)]
    struct Recorder {
        calls: Vec<Call>,
        clip: Vec<Rect>,
    }

    #[derive(Clone, PartialEq, Debug)]
    enum Call {
        Fill(Rect, Color),
        Outline(Rect, Color),
        Line(Point, Point, Color),
        Text(Point, String, Color, Anchor),
        Clear(Color),
        PushClip(Rect),
        PopClip,
    }

    impl Recorder {
        fn fills(&self) -> Vec<(Rect, Color)> {
            self.calls
                .iter()
                .filter_map(|c| match c {
                    Call::Fill(r, col) => Some((*r, *col)),
                    _ => None,
                })
                .collect()
        }

        fn lines(&self) -> Vec<(Point, Point, Color)> {
            self.calls
                .iter()
                .filter_map(|c| match c {
                    Call::Line(a, b, col) => Some((*a, *b, *col)),
                    _ => None,
                })
                .collect()
        }
    }

    impl Surface for Recorder {
        fn fill(&mut self, r: Rect, c: Color) {
            self.calls.push(Call::Fill(r, c));
        }
        fn outline(&mut self, r: Rect, c: Color) {
            self.calls.push(Call::Outline(r, c));
        }
        fn line(&mut self, a: Point, b: Point, c: Color) {
            self.calls.push(Call::Line(a, b, c));
        }
        fn text(&mut self, at: Point, s: &str, c: Color, _font: FontSpec, anchor: Anchor) {
            self.calls.push(Call::Text(at, s.to_string(), c, anchor));
        }
        /// Seven logical pixels per character — the fallback `TextArea` already
        /// carries (`chw or 7`). Nothing in this file's tests measures text;
        /// this exists so the trait can be implemented.
        fn text_width(&mut self, s: &str, _font: FontSpec) -> i32 {
            s.chars().count() as i32 * 7
        }
        fn text_height(&mut self, _font: FontSpec) -> i32 {
            14
        }
        fn push_clip(&mut self, r: Rect) {
            let r = match self.clip.last() {
                Some(top) => top.intersect(r),
                None => r,
            };
            self.clip.push(r);
            self.calls.push(Call::PushClip(r));
        }
        fn pop_clip(&mut self) {
            if self.clip.pop().is_some() {
                self.calls.push(Call::PopClip);
            }
        }
        fn clear(&mut self, c: Color) {
            self.calls.push(Call::Clear(c));
        }
        fn size(&self) -> (i32, i32) {
            (640, 480)
        }
        fn scale(&self) -> f32 {
            1.0
        }
    }

    fn font() -> FontSpec {
        FontSpec::new(Family::Sans, 12, Style::default())
    }

    // --- Rect ------------------------------------------------------------

    #[test]
    fn rect_edges_and_emptiness() {
        let r = Rect::new(10, 20, 30, 40);
        assert_eq!(r.right(), 40);
        assert_eq!(r.bottom(), 60);
        assert!(!r.is_empty());
        // Vary the condition: zero on either axis, and negative on either.
        assert!(Rect::new(0, 0, 0, 5).is_empty());
        assert!(Rect::new(0, 0, 5, 0).is_empty());
        assert!(Rect::new(0, 0, -5, 5).is_empty());
        assert!(Rect::new(0, 0, 5, -5).is_empty());
        assert!(Rect::EMPTY.is_empty());
    }

    #[test]
    fn rect_contains_is_half_open() {
        let r = Rect::new(10, 20, 4, 3);
        assert!(r.contains(Point::new(10, 20))); // top-left is in
        assert!(r.contains(Point::new(13, 22))); // last pixel is in
        assert!(!r.contains(Point::new(14, 22))); // right() is out
        assert!(!r.contains(Point::new(13, 23))); // bottom() is out
        assert!(!r.contains(Point::new(9, 20)));
        assert!(!r.contains(Point::new(10, 19)));
        // An empty rect contains nothing at all, including its own origin.
        assert!(!Rect::new(10, 20, 0, 0).contains(Point::new(10, 20)));
        assert!(!Rect::new(10, 20, -4, 3).contains(Point::new(10, 20)));
    }

    #[test]
    fn rect_intersect_overlap_and_miss() {
        let a = Rect::new(0, 0, 100, 50);
        assert_eq!(
            a.intersect(Rect::new(20, 10, 100, 100)),
            Rect::new(20, 10, 80, 40)
        );
        // Containment either way round.
        assert_eq!(
            a.intersect(Rect::new(10, 10, 10, 10)),
            Rect::new(10, 10, 10, 10)
        );
        assert_eq!(
            Rect::new(10, 10, 10, 10).intersect(a),
            Rect::new(10, 10, 10, 10)
        );
        // Disjoint, and merely touching, are both EMPTY — never a None to
        // unwrap and never a zero-size rect at some incidental origin.
        assert_eq!(a.intersect(Rect::new(200, 0, 10, 10)), Rect::EMPTY);
        assert_eq!(a.intersect(Rect::new(100, 0, 10, 10)), Rect::EMPTY);
        assert_eq!(a.intersect(Rect::new(0, 50, 10, 10)), Rect::EMPTY);
        // An empty operand cannot produce a non-empty result.
        assert_eq!(a.intersect(Rect::new(10, 10, -20, 20)), Rect::EMPTY);
        assert_eq!(Rect::EMPTY.intersect(a), Rect::EMPTY);
        assert!(a.intersects(Rect::new(20, 10, 100, 100)));
        assert!(!a.intersects(Rect::new(100, 0, 10, 10)));
    }

    #[test]
    fn rect_intersect_is_the_clip_stack_rule() {
        // Pushing a bigger rect must not widen the clip; that is the whole
        // contract on push_clip and it is this one call that enforces it.
        let narrow = Rect::new(10, 10, 20, 20);
        assert_eq!(narrow.intersect(Rect::new(0, 0, 1000, 1000)), narrow);
    }

    #[test]
    fn rect_inset_and_at() {
        assert_eq!(
            Rect::new(10, 20, 30, 40).inset(2),
            Rect::new(12, 22, 26, 36)
        );
        assert_eq!(
            Rect::new(10, 20, 30, 40).inset(-2),
            Rect::new(8, 18, 34, 44)
        );
        // Insetting past the middle is empty, not negative-looking nonsense at
        // some other origin: a 4-wide field inset by 3 has nothing left.
        assert!(Rect::new(0, 0, 4, 4).inset(3).is_empty());
        assert_eq!(
            Rect::new(1, 2, 3, 4).at(Point::new(10, 20)),
            Rect::new(11, 22, 3, 4)
        );
        assert_eq!(
            Rect::new(1, 2, 3, 4).at(Point::default()),
            Rect::new(1, 2, 3, 4)
        );
    }

    #[test]
    fn rect_arithmetic_saturates_rather_than_panicking() {
        let r = Rect::new(i32::MAX - 1, 0, 100, 10);
        assert_eq!(r.right(), i32::MAX);
        assert!(!r.contains(Point::new(i32::MIN, 0)));
        // `is_empty`, not `== EMPTY`: saturating arithmetic leaves the origin
        // wherever it clamped to, and only the emptiness is a property worth
        // promising. Asserting the exact value here was wrong the first time.
        assert!(Rect::new(i32::MIN, 0, 10, 10).inset(i32::MAX).is_empty());
        assert_eq!(Point::new(i32::MAX, 0).offset(10, 0).x, i32::MAX);
    }

    // --- IndexedImage ----------------------------------------------------

    #[test]
    fn indexed_image_normalises_and_reads_defensively() {
        // Short pixel buffers are zero-filled, long ones truncated.
        let short = IndexedImage::new(3, 2, vec![1, 2], vec![None, Some(RED), Some(GREEN)]);
        assert_eq!(short.pixels.len(), 6);
        assert_eq!(short.at(0, 0), Some(RED));
        assert_eq!(short.at(1, 0), Some(GREEN));
        assert_eq!(short.at(2, 0), None); // zero-filled, and palette[0] is None
        let long = IndexedImage::new(2, 1, vec![1, 1, 1, 1], vec![None, Some(RED)]);
        assert_eq!(long.pixels.len(), 2);
        // Out of range on either axis, and an index past the palette, are all
        // transparent rather than a panic — the icon came off the network.
        assert_eq!(short.at(3, 0), None);
        assert_eq!(short.at(0, 2), None);
        let past = IndexedImage::new(1, 1, vec![9], vec![Some(RED)]);
        assert_eq!(past.at(0, 0), None);
        // An empty palette makes everything transparent.
        let bare = IndexedImage::new(1, 1, vec![0], vec![]);
        assert_eq!(bare.at(0, 0), None);
    }

    // --- bevel -----------------------------------------------------------

    #[test]
    fn bevel_raised_draws_four_lines_in_order() {
        let mut s = Recorder::default();
        s.bevel(Rect::new(10, 20, 6, 4), HI, LO, true);
        assert_eq!(
            s.lines(),
            vec![
                // top, left: the lit pair
                (Point::new(10, 20), Point::new(15, 20), HI),
                (Point::new(10, 20), Point::new(10, 23), HI),
                // bottom, right: the shaded pair, drawn second so they own the
                // bottom-left and top-right corner pixels
                (Point::new(10, 23), Point::new(15, 23), LO),
                (Point::new(15, 20), Point::new(15, 23), LO),
            ]
        );
    }

    #[test]
    fn bevel_sunken_swaps_the_pair_and_nothing_else() {
        let mut s = Recorder::default();
        s.bevel(Rect::new(10, 20, 6, 4), HI, LO, false);
        let raised = {
            let mut r = Recorder::default();
            r.bevel(Rect::new(10, 20, 6, 4), HI, LO, true);
            r.lines()
        };
        let sunken = s.lines();
        assert_eq!(sunken.len(), raised.len());
        for (a, b) in raised.iter().zip(sunken.iter()) {
            assert_eq!((a.0, a.1), (b.0, b.1), "geometry must be identical");
            assert_ne!(a.2, b.2, "only the colours swap");
        }
    }

    #[test]
    fn bevel_of_one_pixel_is_four_degenerate_lines_at_one_point() {
        // The smallest non-empty case, and the one where every line collapses.
        // It must stay inside the rect: a bevel that drew at x - 1 here would
        // paint on its neighbour.
        let mut s = Recorder::default();
        s.bevel(Rect::new(5, 5, 1, 1), HI, LO, true);
        for (a, b, _) in s.lines() {
            assert_eq!(a, Point::new(5, 5));
            assert_eq!(b, Point::new(5, 5));
        }
        assert_eq!(s.lines().len(), 4);
    }

    #[test]
    fn bevel_no_ops_on_an_empty_rect() {
        // Vary the condition: zero and negative, on each axis. The Python has
        // no guard here and would draw its left edge at x - 1.
        for r in [
            Rect::new(10, 20, 0, 4),
            Rect::new(10, 20, 6, 0),
            Rect::new(10, 20, -6, 4),
            Rect::new(10, 20, 6, -4),
            Rect::EMPTY,
        ] {
            let mut s = Recorder::default();
            s.bevel(r, HI, LO, true);
            assert!(s.calls.is_empty(), "bevel drew something for {r:?}");
        }
    }

    // --- blit_indexed ----------------------------------------------------

    /// `w` by `h` from a row-major list of indices.
    fn img(w: usize, h: usize, px: &[u8], pal: &[Option<Color>]) -> IndexedImage {
        IndexedImage::new(w, h, px.to_vec(), pal.to_vec())
    }

    fn pal3() -> Vec<Option<Color>> {
        vec![None, Some(RED), Some(GREEN)]
    }

    #[test]
    fn blit_coalesces_equal_neighbours_into_one_fill() {
        let mut s = Recorder::default();
        // One row: RED RED RED GREEN GREEN -> two fills, not five.
        s.blit_indexed(
            Point::new(3, 7),
            &img(5, 1, &[1, 1, 1, 2, 2], &pal3()),
            1,
            1,
        );
        assert_eq!(
            s.fills(),
            vec![(Rect::new(3, 7, 3, 1), RED), (Rect::new(6, 7, 2, 1), GREEN),]
        );
    }

    #[test]
    fn blit_skips_transparent_runs_without_shifting_the_rest() {
        let mut s = Recorder::default();
        // index 0 is the transparent slot (palette[0] == None), which is the
        // representation the port uses for the indicator lamp's outside-the-
        // circle pixels. The GREEN run must still land at x + 3.
        s.blit_indexed(
            Point::new(0, 0),
            &img(5, 1, &[1, 0, 0, 2, 2], &pal3()),
            1,
            1,
        );
        assert_eq!(
            s.fills(),
            vec![(Rect::new(0, 0, 1, 1), RED), (Rect::new(3, 0, 2, 1), GREEN)]
        );
    }

    #[test]
    fn blit_treats_an_index_past_the_palette_as_transparent() {
        let mut s = Recorder::default();
        // surface.py's rule, and the reason it exists: icon data arrives off
        // the network, so a peer can send an index the palette does not cover.
        s.blit_indexed(Point::default(), &img(3, 1, &[7, 1, 7], &pal3()), 1, 1);
        assert_eq!(s.fills(), vec![(Rect::new(1, 0, 1, 1), RED)]);
    }

    #[test]
    fn blit_runs_do_not_cross_rows() {
        let mut s = Recorder::default();
        // Two rows of the same colour must be two fills. A run that wrapped
        // would draw one 4-wide bar across a 2-wide icon.
        s.blit_indexed(Point::new(1, 1), &img(2, 2, &[1, 1, 1, 1], &pal3()), 1, 1);
        assert_eq!(
            s.fills(),
            vec![(Rect::new(1, 1, 2, 1), RED), (Rect::new(1, 2, 2, 1), RED)]
        );
    }

    #[test]
    fn blit_scale_blocks_each_pixel() {
        let mut s = Recorder::default();
        s.blit_indexed(Point::new(10, 10), &img(2, 2, &[1, 2, 2, 1], &pal3()), 3, 1);
        assert_eq!(
            s.fills(),
            vec![
                (Rect::new(10, 10, 3, 3), RED),
                (Rect::new(13, 10, 3, 3), GREEN),
                (Rect::new(10, 13, 3, 3), GREEN),
                (Rect::new(13, 13, 3, 3), RED),
            ]
        );
    }

    #[test]
    fn blit_sample_keeps_every_nth_pixel_and_rounds_up() {
        let mut s = Recorder::default();
        // 5 wide sampled by 2 keeps columns 0, 2, 4 -> ceil(5/2) == 3, which is
        // what Python's row[::2] yields. Anything reserving layout room for a
        // sampled icon has to round up the same way.
        s.blit_indexed(
            Point::default(),
            &img(5, 1, &[1, 2, 1, 2, 1], &pal3()),
            1,
            2,
        );
        assert_eq!(s.fills(), vec![(Rect::new(0, 0, 3, 1), RED)]);

        // Rows are sampled the same way: 3 rows by 2 keeps rows 0 and 2.
        let mut s = Recorder::default();
        s.blit_indexed(Point::default(), &img(1, 3, &[1, 2, 2], &pal3()), 1, 2);
        assert_eq!(
            s.fills(),
            vec![(Rect::new(0, 0, 1, 1), RED), (Rect::new(0, 1, 1, 1), GREEN)]
        );
    }

    #[test]
    fn blit_sample_larger_than_the_image_keeps_one_pixel() {
        // The 32x32-into-an-18-pixel-row case taken to its limit. It must not
        // divide by zero, produce an empty picture, or read out of bounds.
        let mut s = Recorder::default();
        let px: Vec<u8> = (0..32 * 32).map(|_| 1u8).collect();
        s.blit_indexed(Point::new(2, 2), &img(32, 32, &px, &pal3()), 1, 64);
        assert_eq!(s.fills(), vec![(Rect::new(2, 2, 1, 1), RED)]);
    }

    #[test]
    fn blit_clamps_scale_and_sample_to_one() {
        let mut s = Recorder::default();
        s.blit_indexed(Point::default(), &img(2, 1, &[1, 1], &pal3()), 0, -4);
        assert_eq!(s.fills(), vec![(Rect::new(0, 0, 2, 1), RED)]);
    }

    #[test]
    fn blit_degenerate_inputs_draw_nothing() {
        // Vary the condition: no columns, no rows, neither, and an all-
        // transparent bitmap.
        for image in [
            img(0, 4, &[], &pal3()),
            img(4, 0, &[], &pal3()),
            img(0, 0, &[], &pal3()),
            img(3, 2, &[0, 0, 0, 0, 0, 0], &pal3()),
            img(2, 2, &[1, 1, 1, 1], &[]),
        ] {
            let mut s = Recorder::default();
            s.blit_indexed(Point::new(4, 4), &image, 2, 1);
            assert!(s.calls.is_empty(), "drew something for {image:?}");
        }
    }

    #[test]
    fn blit_survives_a_pixel_buffer_shorter_than_its_own_dimensions() {
        // Only reachable by building the struct by hand, since `new`
        // normalises — but the fields are pub, so it is reachable.
        let mut s = Recorder::default();
        let broken = IndexedImage {
            w: 4,
            h: 2,
            pixels: vec![1, 1, 1], // three of the eight promised
            palette: pal3(),
        };
        s.blit_indexed(Point::default(), &broken, 1, 1);
        // What it did draw must be truthful: the three real pixels, and no
        // second row at all.
        assert_eq!(s.fills(), vec![(Rect::new(0, 0, 3, 1), RED)]);
    }

    #[test]
    fn blit_worst_case_is_one_fill_per_pixel() {
        // The claim in the doc comment is that coalescing helps because KDX
        // icons are flat-shaded; the honest counterpart is that a dithered
        // bitmap gets no help at all. Assert the bound rather than assume it.
        let mut s = Recorder::default();
        let px: Vec<u8> = (0..8 * 8).map(|i| 1 + (i % 2) as u8).collect();
        s.blit_indexed(Point::default(), &img(8, 8, &px, &pal3()), 1, 1);
        assert_eq!(s.fills().len(), 64);
    }

    #[test]
    fn blit_of_a_flat_shaded_icon_is_a_few_dozen_fills_not_a_thousand() {
        // The measurement behind the doc comment. A 32x32 icon in the style
        // KDX uses — flat regions, a border, a couple of blocks — is drawn in
        // well under a hundred rectangles rather than 1024.
        let mut px = vec![0u8; 32 * 32];
        for y in 0..32usize {
            for x in 0..32usize {
                let edge = x == 0 || y == 0 || x == 31 || y == 31;
                let block = (8..24).contains(&x) && (8..24).contains(&y);
                px[y * 32 + x] = if edge {
                    1
                } else if block {
                    2
                } else {
                    0
                };
            }
        }
        let mut s = Recorder::default();
        s.blit_indexed(Point::default(), &img(32, 32, &px, &pal3()), 1, 1);
        let n = s.fills().len();
        assert!(n < 100, "{n} fills for a flat-shaded 32x32 icon");
        assert!(n > 0);
    }

    // --- the trait's own promises ----------------------------------------

    #[test]
    fn surface_is_object_safe() {
        // Widgets take `&mut dyn Surface`. If this file ever grows a generic
        // method or a `Self` return, this stops compiling — which is the point.
        let mut rec = Recorder::default();
        let s: &mut dyn Surface = &mut rec;
        s.fill(Rect::new(0, 0, 2, 2), BLUE);
        s.bevel(Rect::new(0, 0, 4, 4), HI, LO, true);
        s.blit_indexed(Point::default(), &img(1, 1, &[1], &pal3()), 1, 1);
        s.text(Point::default(), "kdx", RED, font(), Anchor::Center);
        assert_eq!(s.text_width("kdx", font()), 21);
        assert_eq!(s.text_height(font()), 14);
        assert_eq!(s.size(), (640, 480));
        assert_eq!(rec.calls.len(), 7); // 1 fill + 4 bevel lines + 1 fill + 1 text
    }

    #[test]
    fn clip_stack_intersects_and_tolerates_an_unbalanced_pop() {
        let mut s = Recorder::default();
        s.push_clip(Rect::new(0, 0, 100, 100));
        s.push_clip(Rect::new(50, 50, 100, 100));
        assert_eq!(s.clip.last().copied(), Some(Rect::new(50, 50, 50, 50)));
        s.push_clip(Rect::new(0, 0, 1000, 1000)); // must not widen it
        assert_eq!(s.clip.last().copied(), Some(Rect::new(50, 50, 50, 50)));
        s.pop_clip();
        s.pop_clip();
        s.pop_clip();
        s.pop_clip(); // one too many: a no-op, not a panic
        assert!(s.clip.is_empty());
    }
}
