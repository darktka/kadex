//! The software backend: [`Surface`] drawn into a plain `u32` pixel buffer.
//!
//! This is the other half of the drawing seam. `surface.rs` says what a widget
//! may ask for — rectangles, lines, text, a clip stack; this file is the only
//! place in the toolkit that decides which *pixel* changes colour. It is a port
//! of `impl/kdxui/surface.py::TkSurface`, with one structural difference that
//! runs through everything below: Tk was handed shapes and drew them later,
//! whereas we write words into memory now. That buys real clipping (§"Clipping
//! for real") and costs us the arithmetic Tk was doing on our behalf.
//!
//! # The buffer is the product, not the window
//!
//! [`Buffer`] is `0x00RRGGBB` words, which is byte-identical to what softbuffer
//! wants — so `app.rs` presents a frame with one `copy_from_slice` and no
//! conversion anywhere. It is *also* what a golden test renders into. That is
//! not a convenience; it is the whole test strategy of this crate. There is no
//! window in any test in `kdx-ui`, and [`render_to_buffer`] is a complete
//! rendering path with no platform underneath it: no event loop, no display
//! connection, nothing that needs a screen or a session. A test can therefore
//! run on a build machine, and a failure hands you a PNG you can look at rather
//! than a number you cannot.
//!
//! # Logical versus physical, and why the distinction stops here
//!
//! Everything above this file speaks **logical** pixels. `TkSurface`'s comment
//! is the reason and it is worth repeating rather than paraphrasing:
//!
//! > Every window in this client is laid out at fixed coordinates — 9 pt text
//! > in an 18-pixel row, buttons at x=84 — so making the text bigger by itself
//! > would push it out of everything it sits in. Instead the whole coordinate
//! > space is scaled at the one place every drawing call goes through: layouts
//! > stay exactly as written, and the client is simply drawn larger.
//!
//! So [`RasterSurface`] owns exactly one `scale`, every incoming coordinate is
//! multiplied by it on the way in, and the clip stack, the glyph cache and the
//! buffer itself are all **physical**. One scale factor serves two purposes at
//! once — the user's text-size setting and the display's own scale factor —
//! because `app.rs` sets it to the product of the two. The Python had no HiDPI
//! notion at all, because Tk hid it; a Retina display gets a 2x buffer here for
//! free, down the same code path.
//!
//! # Clipping for real — a deliberate divergence
//!
//! `TkSurface::push_clip` **culls**: "a Tk canvas item cannot be clipped once
//! created, so this only skips shapes that fall entirely outside the region".
//! Anything that merely overlapped was drawn in full, which produced two
//! documented bugs — the striped window-menu button's diagonals smearing across
//! the title bar, and long list cells running under the scrollbar — each worked
//! around by hand in widget code.
//!
//! Here a clip clips. `push_clip` intersects with the top of the stack, every
//! primitive is bounded by it, and *every write is additionally bounded by the
//! buffer itself*. That second check is not redundant belt-and-braces: it is the
//! rule that a widget drawing outside its rect — the bug class the Python hit
//! repeatedly, "buttons fall off windows", "text keeps overflowing" — can
//! corrupt the frame but can never index out of the `Vec`.
//!
//! The hand-clipping upstairs stays anyway. `fit_text` and `ListView::fit` are
//! not clipping; they are honesty, an ellipsis that says the text goes on.

use std::io::Write;
use std::path::{Path, PathBuf};

use crate::surface::{Anchor, IndexedImage, Point, Rect, Surface};
use crate::text::FontBank;
use crate::theme::{Color, FontSpec};

// --- the buffer ------------------------------------------------------------

/// A plain pixel buffer: `0x00RRGGBB`, **physical** pixels, row-major.
///
/// This is what softbuffer wants in a window and what a golden test hashes.
/// There is deliberately no third representation in the crate — no RGBA, no
/// premultiplied variant, no per-backend format — because every conversion
/// between two of them is a place where the picture on screen and the picture
/// under test can quietly stop being the same picture.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Buffer {
    pub w: u32,
    pub h: u32,
    pub px: Vec<u32>,
}

impl Buffer {
    /// A black buffer of this size. `w * h` words, allocated once.
    pub fn new(w: u32, h: u32) -> Buffer {
        Buffer {
            w,
            h,
            px: vec![0; (w as usize) * (h as usize)],
        }
    }

    /// Paint every pixel, ignoring any clip — this is the start of a frame.
    pub fn fill(&mut self, c: Color) {
        self.px.fill(c.0 & 0x00FF_FFFF);
    }

    /// FNV-1a 64 over the pixels, little-endian, seeded with the dimensions.
    ///
    /// Twelve lines and no dependency, which is the same argument that puts
    /// SHA-1 in `kdx-proto`: a hash used to compare two of our own renders does
    /// not need to resist an adversary, it needs to be reproducible and to be
    /// readable in the source.
    ///
    /// **The dimensions are hashed too, and that is a deliberate divergence
    /// from the port contract's "over the pixels".** Vary the condition before
    /// writing a rule down: a 20x10 buffer and a 10x20 buffer hold the same
    /// pixels in the same order, and so would a frame whose layout had been
    /// transposed by a bug. Pixels alone cannot tell those apart; four extra
    /// bytes of seed can. Nothing outside this crate computes the value, so the
    /// change costs no one anything — expected hashes are produced by
    /// `KDXUI_GOLDEN=write`, never by hand.
    pub fn hash(&self) -> u64 {
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mut feed = |b: u8| {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        };
        for b in self.w.to_le_bytes() {
            feed(b);
        }
        for b in self.h.to_le_bytes() {
            feed(b);
        }
        for p in &self.px {
            for b in p.to_le_bytes() {
                feed(b);
            }
        }
        h
    }

    /// How many pixels differ — the number a golden failure quotes.
    ///
    /// Two buffers of different sizes have nothing comparable in them, so the
    /// answer is "all of them": the larger pixel count. A caller looking at
    /// that number alongside two differing hashes wants to know whether one
    /// glyph moved or the whole frame did.
    pub fn diff(&self, other: &Buffer) -> usize {
        if self.w != other.w || self.h != other.h {
            return self.px.len().max(other.px.len());
        }
        self.px
            .iter()
            .zip(&other.px)
            .filter(|(a, b)| a != b)
            .count()
    }

    /// The pixel at `(x, y)`, or `None` outside the buffer. Tests only.
    pub fn at(&self, x: i32, y: i32) -> Option<u32> {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 {
            return None;
        }
        Some(self.px[y as usize * self.w as usize + x as usize] & 0x00FF_FFFF)
    }

    /// Write a PNG, with **stored** (uncompressed) deflate blocks.
    ///
    /// PNG rather than the two-line PPM the format would otherwise deserve,
    /// because the round's rule is that a screenshot written to a file *is* the
    /// artifact — and nobody can open a PPM. Everything a PNG needs beyond the
    /// pixels is a CRC-32 and an Adler-32, both a dozen lines, so this costs no
    /// dependency: an image crate would be a fourth supply-chain decision taken
    /// for the sake of test output.
    ///
    /// Stored blocks mean the file is a little larger than the pixels
    /// (`~1.001x` plus a filter byte per row) and that no compressor's version
    /// can ever change the bytes we write. For a golden artifact, reproducible
    /// beats small.
    pub fn write_png(&self, path: &Path) -> std::io::Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let mut f = std::fs::File::create(path)?;
        f.write_all(&self.png_bytes())?;
        f.flush()
    }

    /// The PNG as bytes, so a test can check the writer without a file.
    pub fn png_bytes(&self) -> Vec<u8> {
        // Colour type 2 (truecolour), 8 bits per sample: three bytes a pixel
        // and no palette. The alpha channel a PNG could carry has nothing to
        // put in it — Color has no alpha, by design.
        let mut raw = Vec::with_capacity((self.h as usize) * (self.w as usize * 3 + 1));
        for y in 0..self.h as usize {
            raw.push(0u8); // filter 0 (None) on every row: nothing to undo later
            let row = &self.px[y * self.w as usize..(y + 1) * self.w as usize];
            for p in row {
                raw.push((p >> 16) as u8);
                raw.push((p >> 8) as u8);
                raw.push(*p as u8);
            }
        }

        let mut out = Vec::with_capacity(raw.len() + 4096);
        out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);

        let mut ihdr = Vec::with_capacity(13);
        ihdr.extend_from_slice(&self.w.to_be_bytes());
        ihdr.extend_from_slice(&self.h.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]); // depth, colour type, deflate, filter, no interlace
        push_chunk(&mut out, b"IHDR", &ihdr);

        push_chunk(&mut out, b"IDAT", &zlib_stored(&raw));
        push_chunk(&mut out, b"IEND", &[]);
        out
    }
}

/// One PNG chunk: length, type, data, CRC-32 over type+data.
fn push_chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = crc32(0xffff_ffff, kind);
    crc = crc32(crc, data);
    out.extend_from_slice(&(!crc).to_be_bytes());
}

/// A zlib stream of stored deflate blocks: 0x78 0x01, blocks, Adler-32.
fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut z = Vec::with_capacity(raw.len() + raw.len() / 65535 * 5 + 16);
    z.push(0x78); // CM=8 (deflate), CINFO=7 (32 KiB window)
    z.push(0x01); // no preset dictionary, fastest level; makes FCHECK land right
    if raw.is_empty() {
        z.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    }
    let mut off = 0usize;
    while off < raw.len() {
        let n = (raw.len() - off).min(0xffff);
        let last = off + n == raw.len();
        z.push(if last { 1 } else { 0 }); // BFINAL, BTYPE=00 (stored)
        z.extend_from_slice(&(n as u16).to_le_bytes());
        z.extend_from_slice(&(!(n as u16)).to_le_bytes());
        z.extend_from_slice(&raw[off..off + n]);
        off += n;
    }
    z.extend_from_slice(&adler32(raw).to_be_bytes());
    z
}

/// CRC-32 (the PNG/zip polynomial), table built on the fly.
fn crc32(mut crc: u32, data: &[u8]) -> u32 {
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Adler-32, as zlib's trailer wants it.
fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for &x in data {
        a = (a + x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

// --- the raster backend ----------------------------------------------------

/// [`Surface`] on top of a [`Buffer`]. The only thing in the crate that knows
/// what a pixel is.
///
/// Borrows both the buffer and the font bank rather than owning them, because
/// the frame loop in `app.rs` keeps one of each across frames: the buffer to
/// avoid a re-allocation every redraw, and the bank because it caches glyphs
/// and would otherwise re-rasterise the entire visible text thirty times a
/// second.
pub struct RasterSurface<'a> {
    buf: &'a mut Buffer,
    fonts: &'a mut FontBank,
    /// user scale x the window's scale factor; see the module comment.
    scale: f32,
    /// The clip stack, in **physical** pixels, never empty: entry 0 is the
    /// whole buffer, so "the current clip" is always a rectangle and no
    /// primitive needs an `Option`.
    clip: Vec<Rect>,
}

impl<'a> RasterSurface<'a> {
    pub fn new(buf: &'a mut Buffer, fonts: &'a mut FontBank, scale: f32) -> RasterSurface<'a> {
        let all = Rect::new(0, 0, buf.w as i32, buf.h as i32);
        RasterSurface {
            buf,
            fonts,
            scale,
            clip: vec![all],
        }
    }

    /// Logical to physical. `TkSurface._p`, unchanged.
    #[inline]
    fn p(&self, v: i32) -> i32 {
        (v as f32 * self.scale).round() as i32
    }

    /// A rectangle in physical pixels.
    ///
    /// Both edges are converted independently — `p(x)` and `p(x + w)`, never
    /// `p(x) + p(w)` — which is `TkSurface.fill`'s `create_rectangle(p(x), p(y),
    /// p(x + w), p(y + h))`. At a fractional scale that is what makes two
    /// abutting rectangles still abut: the right edge of one and the left edge
    /// of the next are the same logical number and therefore round the same
    /// way. Adding rounded widths instead leaves a seam of background showing
    /// through, one pixel wide, wherever the rounding went the other way.
    #[inline]
    fn phys(&self, r: Rect) -> Rect {
        let x = self.p(r.x);
        let y = self.p(r.y);
        Rect::new(x, y, self.p(r.right()) - x, self.p(r.bottom()) - y)
    }

    /// Line and border thickness in physical pixels.
    ///
    /// `max(1, int(scale))` — `TkSurface.line`'s `width=max(1, int(self.scale))`,
    /// truncating exactly as Python's `int()` does, so 1.5x still draws
    /// hairlines and 2x draws two.
    #[inline]
    fn stroke(&self) -> i32 {
        (self.scale as i32).max(1)
    }

    #[inline]
    fn clip_top(&self) -> Rect {
        // Never empty: `new` seeds it and `pop_clip` refuses to pop entry 0.
        self.clip[self.clip.len() - 1]
    }
}

/// Fill a physical rectangle, clipped to `clip` **and** to the buffer.
///
/// A free function rather than a method so that the text loop can hold a
/// borrow of the font bank (which owns the glyph it is copying) while writing
/// into the buffer: two disjoint fields, which the borrow checker allows only
/// if nothing takes `&mut self` in between.
fn fill_phys(buf: &mut Buffer, clip: Rect, r: Rect, c: Color) {
    let r = r
        .intersect(clip)
        .intersect(Rect::new(0, 0, buf.w as i32, buf.h as i32));
    if r.is_empty() {
        return;
    }
    let v = c.0 & 0x00FF_FFFF;
    let stride = buf.w as usize;
    for y in r.y..r.bottom() {
        let row = y as usize * stride;
        buf.px[row + r.x as usize..row + r.right() as usize].fill(v);
    }
}

/// One pixel of antialiased glyph coverage, clipped to `clip` and the buffer.
///
/// The only blend in the toolkit. Everything else is opaque — the era's look is
/// flat colour — and a fully covered pixel takes the same path as a `fill`
/// would, so text on a flat background is byte-identical whether it arrived
/// through here or through `fill_phys`.
fn blend_phys(buf: &mut Buffer, clip: Rect, x: i32, y: i32, c: Color, cov: u8) {
    if cov == 0
        || x < clip.x
        || y < clip.y
        || x >= clip.right()
        || y >= clip.bottom()
        || x < 0
        || y < 0
        || x >= buf.w as i32
        || y >= buf.h as i32
    {
        return;
    }
    let i = y as usize * buf.w as usize + x as usize;
    buf.px[i] = if cov == 0xff {
        c.0 & 0x00FF_FFFF
    } else {
        Color::from_u32(buf.px[i]).blend(c, cov).0
    };
}

impl Surface for RasterSurface<'_> {
    fn fill(&mut self, r: Rect, c: Color) {
        // `TkSurface.fill`: `if w <= 0 or h <= 0: return`. Not defensive
        // coding — `Window.reflow` produces negative widths on a window
        // dragged small, every frame, and it is not a bug there.
        if r.is_empty() {
            return;
        }
        let pr = self.phys(r);
        fill_phys(self.buf, self.clip_top(), pr, c);
    }

    fn outline(&mut self, r: Rect, c: Color) {
        if r.is_empty() {
            return;
        }
        let pr = self.phys(r);
        let t = self.stroke().min(pr.w).min(pr.h).max(1);
        let clip = self.clip_top();
        // Four bars, drawn inwards from the edges. Tk drew a hairline here
        // whatever the scale (`create_rectangle(..., outline=colour)`); this
        // uses the same thickness as `line` instead, so that a bevelled edge
        // and an outlined box still look like the same weight of stroke at 2x.
        // A deliberate divergence, and invisible at scale 1 where every golden
        // in the crate runs.
        fill_phys(self.buf, clip, Rect::new(pr.x, pr.y, pr.w, t), c);
        fill_phys(self.buf, clip, Rect::new(pr.x, pr.bottom() - t, pr.w, t), c);
        fill_phys(
            self.buf,
            clip,
            Rect::new(pr.x, pr.y + t, t, pr.h - 2 * t),
            c,
        );
        fill_phys(
            self.buf,
            clip,
            Rect::new(pr.right() - t, pr.y + t, t, pr.h - 2 * t),
            c,
        );
    }

    fn line(&mut self, a: Point, b: Point, c: Color) {
        // `TkSurface.line` carried a correction worth reading before touching
        // this: "Tk's create_line stops one short of its end point, hence the
        // +1 - but the +1 goes on the axis the line actually runs along. Adding
        // it to both made every horizontal bar slope down a pixel, which is
        // what skewed the title-bar glyphs."
        //
        // None of that arithmetic survives the port, and that is the point: a
        // raster line is drawn inclusive of both endpoints because we place the
        // endpoints ourselves. A horizontal or vertical line is a one-pixel
        // fill of a rectangle, which is exact and *cannot* slope — the bug is
        // not fixed, it is made unrepresentable.
        let (x1, y1) = (self.p(a.x), self.p(a.y));
        let (x2, y2) = (self.p(b.x), self.p(b.y));
        let t = self.stroke();
        let clip = self.clip_top();
        if y1 == y2 {
            let x = x1.min(x2);
            fill_phys(self.buf, clip, Rect::new(x, y1, (x2 - x1).abs() + t, t), c);
            return;
        }
        if x1 == x2 {
            let y = y1.min(y2);
            fill_phys(self.buf, clip, Rect::new(x1, y, t, (y2 - y1).abs() + t), c);
            return;
        }
        // A general line: Bresenham, a `t` by `t` dab per step. The only
        // diagonals in the toolkit are the stripes on the window-menu button
        // and the resize grip, both a few pixels long.
        let (dx, sx) = ((x2 - x1).abs(), if x1 < x2 { 1 } else { -1 });
        let (dy, sy) = (-(y2 - y1).abs(), if y1 < y2 { 1 } else { -1 });
        let (mut x, mut y, mut err) = (x1, y1, dx + dy);
        loop {
            fill_phys(self.buf, clip, Rect::new(x, y, t, t), c);
            if x == x2 && y == y2 {
                break;
            }
            let e2 = 2 * err;
            if e2 >= dy {
                err += dy;
                x += sx;
            }
            if e2 <= dx {
                err += dx;
                y += sy;
            }
        }
    }

    fn text(&mut self, at: Point, s: &str, c: Color, font: FontSpec, anchor: Anchor) {
        if s.is_empty() {
            return;
        }
        let m = self.fonts.metrics(font, self.scale);
        let line_h = m.ascent + m.descent;
        let w = self.fonts.measure_px(font, s, self.scale);
        let (px, py) = (self.p(at.x), self.p(at.y));
        // Tk's model, and the widgets are written to it: the anchor positions
        // the FONT's line box, not the string's ink box. If it were the ink
        // box, "aaa" and "AAA" would centre differently and a column of list
        // cells would visibly jitter.
        let pen_x = match anchor {
            Anchor::NorthWest | Anchor::West => px,
            Anchor::Center => px - w / 2,
            Anchor::East => px - w,
        };
        let baseline = match anchor {
            Anchor::NorthWest => py + m.ascent,
            _ => py - line_h / 2 + m.ascent,
        };

        // The glyph placement itself belongs to `text.rs`, not here:
        // `draw_str` shapes, resolves the fallback face (a glyph the requested
        // family did not have was shaped from the other one) and applies the
        // synthetic-italic shear, then plots coverage. Doing any of that a
        // second time in this file is exactly how what was measured and what
        // gets drawn come apart — the classic bug in a toolkit like this one.
        let clip = self.clip_top();
        let scale = self.scale;
        let buf = &mut *self.buf;
        self.fonts
            .draw_str(font, s, scale, pen_x, baseline, &mut |x, y, cov| {
                blend_phys(buf, clip, x, y, c, cov);
            });
    }

    fn text_width(&mut self, s: &str, font: FontSpec) -> i32 {
        // `TkSurface.text_width`, and its reasoning is a real trap rather than
        // a nicety: "Measured at the scaled size and divided back rather than
        // measured small and multiplied: point sizes round, and a font at 13 pt
        // is not exactly 1.5 times the width of the same font at 9 pt."
        (self.fonts.measure_px(font, s, self.scale) as f32 / self.scale).round() as i32
    }

    fn text_height(&mut self, font: FontSpec) -> i32 {
        let m = self.fonts.metrics(font, self.scale);
        ((m.ascent + m.descent) as f32 / self.scale).round() as i32
    }

    fn push_clip(&mut self, r: Rect) {
        let pr = self.phys(r).intersect(self.clip_top());
        self.clip.push(pr);
    }

    fn pop_clip(&mut self) {
        // Entry 0 is the buffer and is not the caller's to pop. An unbalanced
        // pop is a widget bug; letting it uncover a *larger* area than the
        // frame started with would turn that bug into a corrupted screen.
        if self.clip.len() > 1 {
            self.clip.pop();
        }
    }

    fn clear(&mut self, c: Color) {
        // Ignores the clip stack, as `TkSurface.clear` does by deleting every
        // item on the canvas: this is the first call of a frame, before any
        // widget has pushed anything.
        self.buf.fill(c);
    }

    fn size(&self) -> (i32, i32) {
        // Floor, never round: claiming half a logical pixel of room that does
        // not exist puts the bottom row of a list under the edge of the window.
        (
            (self.buf.w as f32 / self.scale).floor() as i32,
            (self.buf.h as f32 / self.scale).floor() as i32,
        )
    }

    fn scale(&self) -> f32 {
        self.scale
    }

    fn blit_indexed(&mut self, at: Point, img: &IndexedImage, scale: i32, sample: i32) {
        // The default in `surface.rs` coalesces equal neighbours into runs,
        // because one canvas item per pixel would be 1024 items for a 32x32
        // icon. Here a run is not cheaper than a pixel — both end up as writes
        // into the buffer — so this walks pixels directly and skips the run
        // bookkeeping.
        //
        // It must land on exactly the same pixels as the default, and does:
        // both convert the SAME logical boundaries, `at.x + n * scale` for
        // integer n, through the same `p()`. A run's endpoints are a subset of
        // the per-pixel boundaries, so the two agree at every scale, not just
        // at integer ones. There is a test for it below, and agent 2's golden
        // asserts it again from the other side.
        let s = scale.max(1);
        let n = sample.max(1) as usize;
        if img.w == 0 || img.h == 0 {
            return;
        }
        let clip = self.clip_top();
        let (mut ry, mut sy) = (0i32, 0usize);
        while sy < img.h {
            let y0 = self.p(at.y + ry * s);
            let y1 = self.p(at.y + (ry + 1) * s);
            let (mut rx, mut sx) = (0i32, 0usize);
            while sx < img.w {
                // `img.at` is where the transparency rules live: a palette
                // entry of None is transparent, and so is an index past the end
                // of the palette — icon data arrives off the network.
                if let Some(c) = img.at(sx, sy) {
                    let x0 = self.p(at.x + rx * s);
                    let x1 = self.p(at.x + (rx + 1) * s);
                    fill_phys(self.buf, clip, Rect::new(x0, y0, x1 - x0, y1 - y0), c);
                }
                rx += 1;
                sx += n;
            }
            ry += 1;
            sy += n;
        }
    }
}

// --- measuring without drawing ---------------------------------------------

/// A [`Surface`] that measures text and paints nothing.
///
/// Layout in this toolkit is a function of text metrics — where a line wraps,
/// where an ellipsis goes, which character a click landed on, how wide a menu
/// has to be — and all of it is testable with no buffer, no golden image and no
/// window. Every widget agent's unit tests run against this: a wrapping bug
/// then fails as a wrong *number*, on the line that computed it, instead of as
/// a hash mismatch in a picture of a paragraph.
///
/// The font bank is real and the metrics are the same ones `RasterSurface`
/// draws with, which is the whole point — a measurement that only agreed with
/// itself would test nothing.
pub struct NullSurface {
    fonts: FontBank,
    scale: f32,
}

impl NullSurface {
    /// Reported size, in logical pixels. Large enough that nothing a widget
    /// test lays out will clamp against the edge of an imaginary screen, and
    /// small enough to stay well clear of overflow when something multiplies
    /// it by a scale.
    pub const W: i32 = 4096;
    pub const H: i32 = 4096;

    pub fn new(scale: f32) -> NullSurface {
        NullSurface {
            fonts: FontBank::new(),
            scale,
        }
    }
}

impl Surface for NullSurface {
    fn fill(&mut self, _r: Rect, _c: Color) {}
    fn outline(&mut self, _r: Rect, _c: Color) {}
    fn line(&mut self, _a: Point, _b: Point, _c: Color) {}
    fn text(&mut self, _at: Point, _s: &str, _c: Color, _f: FontSpec, _a: Anchor) {}
    fn blit_indexed(&mut self, _at: Point, _img: &IndexedImage, _scale: i32, _sample: i32) {}
    fn clear(&mut self, _c: Color) {}
    fn push_clip(&mut self, _r: Rect) {}
    fn pop_clip(&mut self) {}

    fn text_width(&mut self, s: &str, font: FontSpec) -> i32 {
        (self.fonts.measure_px(font, s, self.scale) as f32 / self.scale).round() as i32
    }

    fn text_height(&mut self, font: FontSpec) -> i32 {
        let m = self.fonts.metrics(font, self.scale);
        ((m.ascent + m.descent) as f32 / self.scale).round() as i32
    }

    fn size(&self) -> (i32, i32) {
        (NullSurface::W, NullSurface::H)
    }

    fn scale(&self) -> f32 {
        self.scale
    }
}

// --- rendering a frame with no screen --------------------------------------

/// Render into a fresh buffer of the given **logical** size at `scale`.
///
/// No window, no event loop, no display connection, no platform: this is the
/// path every test in the crate draws through, and it is also exactly what
/// `Ui::render_window` does with the windows it already owns.
///
/// A fresh [`FontBank`] is built per call — three faces parsed, a few
/// milliseconds — because a test wants a cold cache anyway: a golden that only
/// matches when some earlier test happened to warm the same glyph is not a
/// golden.
pub fn render_to_buffer(w: i32, h: i32, scale: f32, f: impl FnOnce(&mut dyn Surface)) -> Buffer {
    let pw = ((w as f32 * scale).round() as i32).max(0) as u32;
    let ph = ((h as f32 * scale).round() as i32).max(0) as u32;
    let mut buf = Buffer::new(pw, ph);
    let mut fonts = FontBank::new();
    {
        let mut s = RasterSurface::new(&mut buf, &mut fonts, scale);
        f(&mut s);
    }
    buf
}

/// Where a failing or freshly written golden is dumped.
fn golden_dir() -> PathBuf {
    // The workspace target directory, which is `rust/target`. Build output, so
    // it is gitignored: a golden artifact is something to look at after a
    // failure, not something to check in.
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join("target")
        .join("golden")
}

/// Raw pixels beside the PNG, so a later failure can say *how much* changed.
///
/// A PNG is for a human; this is for `diff`. Reading a PNG back would mean
/// owning an inflate, and the whole argument of `write_png` is that we do not
/// need one — so the reference image is kept in the one format we can always
/// read: `w`, `h`, then the pixels, all little-endian.
fn write_raw(path: &Path, buf: &Buffer) -> std::io::Result<()> {
    let mut out = Vec::with_capacity(8 + buf.px.len() * 4);
    out.extend_from_slice(&buf.w.to_le_bytes());
    out.extend_from_slice(&buf.h.to_le_bytes());
    for p in &buf.px {
        out.extend_from_slice(&p.to_le_bytes());
    }
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(path, out)
}

fn read_raw(path: &Path) -> Option<Buffer> {
    let d = std::fs::read(path).ok()?;
    if d.len() < 8 {
        return None;
    }
    let w = u32::from_le_bytes(d[0..4].try_into().ok()?);
    let h = u32::from_le_bytes(d[4..8].try_into().ok()?);
    let n = (w as usize).checked_mul(h as usize)?;
    if d.len() != 8 + n * 4 {
        return None;
    }
    let px = d[8..]
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .collect();
    Some(Buffer { w, h, px })
}

/// The golden check every implementer in this crate uses.
///
/// On a mismatch it writes `target/golden/<name>.png` and fails with that path,
/// both hashes and — when a reference is on disk — the differing-pixel count.
/// The first thing a failure hands you is therefore something you can look at,
/// which for a drawing bug is worth more than any assertion message.
///
/// **It never rewrites the expected value.** `KDXUI_GOLDEN=write` prints fresh
/// hashes and dumps every PNG; you paste the numbers in deliberately, having
/// looked at the pictures. A golden that updates itself is a test that agrees
/// with whatever the code does today.
pub fn assert_golden(name: &str, buf: &Buffer, expected: u64) {
    let dir = golden_dir();
    let png = dir.join(format!("{name}.png"));
    let raw = dir.join(format!("{name}.rgb"));
    let got = buf.hash();

    if std::env::var("KDXUI_GOLDEN").as_deref() == Ok("write") {
        let _ = buf.write_png(&png);
        let _ = write_raw(&raw, buf);
        // Printed, not written into the source: see above.
        println!("golden {name}: 0x{got:016x}  ->  {}", png.display());
        return;
    }
    if got == expected {
        return;
    }
    let _ = buf.write_png(&png);
    let delta = match read_raw(&raw) {
        Some(reference) => format!(
            "{} pixels differ from {}",
            buf.diff(&reference),
            raw.display()
        ),
        None => format!(
            "no reference pixels at {} — run with KDXUI_GOLDEN=write to make one",
            raw.display()
        ),
    };
    panic!(
        "golden {name} changed\n  expected 0x{expected:016x}\n  got      0x{got:016x}\n  \
         {delta}\n  wrote    {}",
        png.display()
    );
}

// --- tests -----------------------------------------------------------------
//
// Every test here runs headless, and most of them assert *exact* pixels rather
// than a hash: the first and last pixel of a line, the four corners of a bevel,
// the boundary of a clip. A hash tells you something moved; a coordinate tells
// you which way. The hashes are for the composed scenes at the end, where the
// interesting property is "all of this together still looks like this".

#[cfg(test)]
mod tests {
    use super::*;
    use crate::theme::Theme;

    const BLACK: Color = Color(0x00_0000);
    const WHITE: Color = Color(0xFF_FFFF);
    const RED: Color = Color(0xFF_0000);
    const BLUE: Color = Color(0x00_00FF);

    /// Every coordinate holding this colour, in row-major order.
    fn pixels_of(b: &Buffer, c: Color) -> Vec<(i32, i32)> {
        let mut v = Vec::new();
        for y in 0..b.h as i32 {
            for x in 0..b.w as i32 {
                if b.at(x, y) == Some(c.0) {
                    v.push((x, y));
                }
            }
        }
        v
    }

    fn count_of(b: &Buffer, c: Color) -> usize {
        b.px.iter().filter(|p| **p & 0x00FF_FFFF == c.0).count()
    }

    // --- fill ---------------------------------------------------------------

    #[test]
    fn fill_writes_exactly_its_rect() {
        let b = render_to_buffer(8, 8, 1.0, |s| s.fill(Rect::new(2, 3, 3, 2), WHITE));
        assert_eq!(
            pixels_of(&b, WHITE),
            vec![(2, 3), (3, 3), (4, 3), (2, 4), (3, 4), (4, 4)],
            "a fill covers x..x+w and y..y+h, both ends exclusive at the far edge"
        );
    }

    #[test]
    fn fill_ignores_empty_and_negative_rects() {
        // `Window.reflow` produces these every time a window is dragged small;
        // they are not an error, they are nothing to draw.
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.fill(Rect::new(1, 1, 0, 5), WHITE);
            s.fill(Rect::new(1, 1, 5, 0), WHITE);
            s.fill(Rect::new(1, 1, -4, -4), WHITE);
        });
        assert_eq!(count_of(&b, WHITE), 0);
    }

    #[test]
    fn fill_is_bounded_by_the_buffer_not_by_the_caller() {
        // The bug class this file exists to make impossible: a widget drawing
        // outside its rect. It may cover the frame; it may not index out of it.
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.fill(Rect::new(-100, -100, 1000, 1000), WHITE)
        });
        assert_eq!(count_of(&b, WHITE), 64);

        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.fill(Rect::new(-40, -40, 20, 20), WHITE); // entirely off to the north-west
            s.fill(Rect::new(80, 80, 20, 20), WHITE); // entirely off to the south-east
        });
        assert_eq!(count_of(&b, WHITE), 0);
    }

    #[test]
    fn fill_clipped_at_each_edge_in_turn() {
        // Vary the condition: one edge at a time, not one rectangle that
        // happens to overhang everywhere at once.
        for (r, want) in [
            (Rect::new(-2, 2, 4, 2), vec![(0, 2), (1, 2), (0, 3), (1, 3)]),
            (Rect::new(6, 2, 4, 2), vec![(6, 2), (7, 2), (6, 3), (7, 3)]),
            (Rect::new(2, -2, 2, 4), vec![(2, 0), (3, 0), (2, 1), (3, 1)]),
            (Rect::new(2, 6, 2, 4), vec![(2, 6), (3, 6), (2, 7), (3, 7)]),
        ] {
            let b = render_to_buffer(8, 8, 1.0, |s| s.fill(r, WHITE));
            assert_eq!(pixels_of(&b, WHITE), want, "rect {r:?}");
        }
    }

    // --- the clip stack -----------------------------------------------------

    #[test]
    fn clips_intersect_and_pop_back() {
        let b = render_to_buffer(10, 10, 1.0, |s| {
            s.push_clip(Rect::new(2, 2, 6, 6)); // 2..8 both axes
            s.fill(Rect::new(0, 0, 10, 10), RED); // -> the outer clip, 6x6
            s.push_clip(Rect::new(4, 0, 10, 4)); // x 4..10, y 0..4
            s.fill(Rect::new(0, 0, 10, 10), WHITE); // -> the intersection, 4x2
            s.pop_clip();
            s.pop_clip();
            s.fill(Rect::new(0, 9, 10, 1), BLUE); // no clip left: the whole row
        });
        assert_eq!(
            count_of(&b, WHITE),
            4 * 2,
            "the intersection of the two clips"
        );
        for (x, y) in pixels_of(&b, WHITE) {
            assert!(
                (4..8).contains(&x) && (2..4).contains(&y),
                "white at {x},{y}"
            );
        }
        assert_eq!(
            count_of(&b, RED),
            6 * 6 - 8,
            "the outer clip, less what the white covered"
        );
        assert_eq!(count_of(&b, BLUE), 10, "the stack is empty again");
    }

    #[test]
    fn a_clip_can_never_widen_past_the_buffer() {
        let b = render_to_buffer(6, 6, 1.0, |s| {
            s.push_clip(Rect::new(-50, -50, 500, 500));
            s.fill(Rect::new(-10, -10, 100, 100), WHITE);
            s.pop_clip();
            s.pop_clip(); // unbalanced: a widget bug, and it must stay harmless
            s.pop_clip();
            s.fill(Rect::new(0, 0, 6, 1), RED);
        });
        assert_eq!(count_of(&b, WHITE), 36 - 6);
        assert_eq!(count_of(&b, RED), 6);
    }

    // --- lines --------------------------------------------------------------

    #[test]
    fn horizontal_line_is_inclusive_and_does_not_slope() {
        // `TkSurface.line`: "Adding it to both made every horizontal bar slope
        // down a pixel, which is what skewed the title-bar glyphs."
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(1, 3), Point::new(6, 3), WHITE)
        });
        assert_eq!(
            pixels_of(&b, WHITE),
            vec![(1, 3), (2, 3), (3, 3), (4, 3), (5, 3), (6, 3)],
            "both endpoints drawn, one row only"
        );
    }

    #[test]
    fn a_line_drawn_backwards_covers_the_same_pixels() {
        let f = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(1, 3), Point::new(6, 3), WHITE)
        });
        let r = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(6, 3), Point::new(1, 3), WHITE)
        });
        assert_eq!(f.hash(), r.hash());
        let f = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(2, 1), Point::new(2, 6), WHITE)
        });
        let r = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(2, 6), Point::new(2, 1), WHITE)
        });
        assert_eq!(f.hash(), r.hash());
    }

    #[test]
    fn vertical_line_is_inclusive_and_one_pixel_wide() {
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(2, 1), Point::new(2, 5), WHITE)
        });
        assert_eq!(
            pixels_of(&b, WHITE),
            vec![(2, 1), (2, 2), (2, 3), (2, 4), (2, 5)]
        );
    }

    #[test]
    fn a_degenerate_line_is_one_pixel() {
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(4, 4), Point::new(4, 4), WHITE)
        });
        assert_eq!(pixels_of(&b, WHITE), vec![(4, 4)]);
    }

    #[test]
    fn diagonals_hit_every_step_and_both_ends() {
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(0, 0), Point::new(4, 4), WHITE)
        });
        assert_eq!(
            pixels_of(&b, WHITE),
            vec![(0, 0), (1, 1), (2, 2), (3, 3), (4, 4)]
        );
        // The other diagonal, and a shallow one, because a Bresenham that only
        // ever ran at 45 degrees has not been tested.
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(0, 4), Point::new(4, 0), WHITE)
        });
        assert_eq!(
            pixels_of(&b, WHITE),
            vec![(4, 0), (3, 1), (2, 2), (1, 3), (0, 4)]
        );
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.line(Point::new(0, 0), Point::new(6, 2), WHITE)
        });
        let p = pixels_of(&b, WHITE);
        assert_eq!(p.first(), Some(&(0, 0)));
        assert_eq!(p.last(), Some(&(6, 2)));
        assert_eq!(p.len(), 7, "one dab per column of a 7-column line");
    }

    #[test]
    fn a_diagonal_clipped_away_draws_nothing() {
        // The striped window-menu button, which under Tk smeared its diagonals
        // across the title bar because push_clip only culled.
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.push_clip(Rect::new(0, 0, 3, 3));
            s.line(Point::new(0, 7), Point::new(7, 0), WHITE);
            s.pop_clip();
        });
        assert_eq!(
            count_of(&b, WHITE),
            0,
            "the line crosses the clip's corner but misses it"
        );
    }

    // --- bevel and outline --------------------------------------------------

    #[test]
    fn bevel_corners_record_the_drawing_order() {
        // The provided `Surface::bevel` draws top, left, bottom, right. That
        // order decides two of the four corners, so pinning them here is what
        // keeps a raised button looking raised if anyone reorders the lines.
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.bevel(Rect::new(1, 1, 5, 4), WHITE, RED, true)
        });
        assert_eq!(b.at(1, 1), Some(WHITE.0), "top-left is the highlight");
        assert_eq!(
            b.at(5, 1),
            Some(RED.0),
            "top-right: the shadow's right edge wins"
        );
        assert_eq!(
            b.at(1, 4),
            Some(RED.0),
            "bottom-left: the shadow's bottom edge wins"
        );
        assert_eq!(b.at(5, 4), Some(RED.0), "bottom-right is the shadow");
        assert_eq!(b.at(3, 3), Some(BLACK.0), "a bevel is an edge, not a fill");
    }

    #[test]
    fn a_sunken_bevel_is_the_raised_one_with_the_colours_swapped() {
        let up = render_to_buffer(8, 8, 1.0, |s| {
            s.bevel(Rect::new(1, 1, 5, 4), WHITE, RED, true)
        });
        let dn = render_to_buffer(8, 8, 1.0, |s| {
            s.bevel(Rect::new(1, 1, 5, 4), RED, WHITE, false)
        });
        assert_eq!(up.hash(), dn.hash());
    }

    #[test]
    fn outline_is_a_border_and_nothing_else() {
        let b = render_to_buffer(8, 8, 1.0, |s| s.outline(Rect::new(1, 1, 5, 4), WHITE));
        assert_eq!(
            count_of(&b, WHITE),
            5 * 2 + (4 - 2) * 2,
            "perimeter of a 5x4 box"
        );
        assert_eq!(b.at(1, 1), Some(WHITE.0));
        assert_eq!(
            b.at(5, 4),
            Some(WHITE.0),
            "the far corner is inside the rect, not past it"
        );
        assert_eq!(b.at(6, 4), Some(BLACK.0), "and nothing is drawn beyond it");
        assert_eq!(b.at(3, 2), Some(BLACK.0), "hollow");
    }

    // --- indexed bitmaps ----------------------------------------------------

    /// A checked 4x3 image: index 0 transparent, 1 white, 2 red, 9 out of range.
    fn test_image() -> IndexedImage {
        IndexedImage::new(
            4,
            3,
            vec![1, 2, 0, 9, 2, 1, 2, 1, 0, 0, 1, 2],
            vec![None, Some(WHITE), Some(RED)],
        )
    }

    /// Delegates every required method and — deliberately — does NOT override
    /// `blit_indexed`, so the trait's run-coalescing default runs against the
    /// same backend the per-pixel override writes into.
    struct DefaultBlit<'s>(&'s mut dyn Surface);

    impl Surface for DefaultBlit<'_> {
        fn fill(&mut self, r: Rect, c: Color) {
            self.0.fill(r, c)
        }
        fn outline(&mut self, r: Rect, c: Color) {
            self.0.outline(r, c)
        }
        fn line(&mut self, a: Point, b: Point, c: Color) {
            self.0.line(a, b, c)
        }
        fn text(&mut self, at: Point, s: &str, c: Color, f: FontSpec, a: Anchor) {
            self.0.text(at, s, c, f, a)
        }
        fn text_width(&mut self, s: &str, f: FontSpec) -> i32 {
            self.0.text_width(s, f)
        }
        fn text_height(&mut self, f: FontSpec) -> i32 {
            self.0.text_height(f)
        }
        fn push_clip(&mut self, r: Rect) {
            self.0.push_clip(r)
        }
        fn pop_clip(&mut self) {
            self.0.pop_clip()
        }
        fn clear(&mut self, c: Color) {
            self.0.clear(c)
        }
        fn size(&self) -> (i32, i32) {
            self.0.size()
        }
        fn scale(&self) -> f32 {
            self.0.scale()
        }
    }

    #[test]
    fn the_per_pixel_blit_matches_the_coalescing_default() {
        // The override exists only because a run is no cheaper than a pixel
        // here. If it ever draws something different, the icon on screen and
        // the icon in a golden stop being the same icon.
        let img = test_image();
        for scale in [1.0f32, 1.5, 2.0] {
            for (sc, sa) in [(1, 1), (2, 1), (1, 2), (3, 2), (2, 3)] {
                let mine = render_to_buffer(20, 20, scale, |s| {
                    s.blit_indexed(Point::new(2, 3), &img, sc, sa)
                });
                let default = render_to_buffer(20, 20, scale, |s| {
                    let mut d = DefaultBlit(s);
                    d.blit_indexed(Point::new(2, 3), &img, sc, sa)
                });
                assert_eq!(
                    mine.hash(),
                    default.hash(),
                    "scale {scale}, blit scale {sc}, sample {sa}: {} pixels differ",
                    mine.diff(&default)
                );
            }
        }
    }

    #[test]
    fn blit_honours_scale_sample_and_transparency() {
        let img = test_image();
        let b = render_to_buffer(20, 20, 1.0, |s| {
            s.blit_indexed(Point::new(0, 0), &img, 2, 1)
        });
        // Every source pixel becomes a 2x2 block.
        assert_eq!(b.at(0, 0), Some(WHITE.0));
        assert_eq!(b.at(1, 1), Some(WHITE.0));
        assert_eq!(b.at(2, 0), Some(RED.0));
        assert_eq!(
            b.at(4, 0),
            Some(BLACK.0),
            "palette entry None is transparent"
        );
        assert_eq!(
            b.at(6, 0),
            Some(BLACK.0),
            "an index past the palette is transparent too"
        );
        assert_eq!(
            count_of(&b, WHITE),
            4 * 4,
            "four white source pixels, 2x2 each"
        );

        // sample=2 keeps source columns and rows 0, 2, 4... — `rows[::sample]`.
        let b = render_to_buffer(20, 20, 1.0, |s| {
            s.blit_indexed(Point::new(0, 0), &img, 1, 2)
        });
        assert_eq!(b.at(0, 0), Some(WHITE.0)); // src (0,0) = 1
        assert_eq!(b.at(1, 0), Some(BLACK.0)); // src (2,0) = 0, transparent
        assert_eq!(b.at(0, 1), Some(BLACK.0)); // src (0,2) = 0
        assert_eq!(b.at(1, 1), Some(WHITE.0)); // src (2,2) = 1
        assert_eq!(count_of(&b, WHITE), 2);

        // Both at once, which is how a 32x32 user icon reaches a taller row.
        let b = render_to_buffer(20, 20, 1.0, |s| {
            s.blit_indexed(Point::new(1, 1), &img, 2, 2)
        });
        assert_eq!(b.at(1, 1), Some(WHITE.0));
        assert_eq!(b.at(2, 2), Some(WHITE.0));
        assert_eq!(count_of(&b, WHITE), 2 * 4);
    }

    #[test]
    fn blit_scale_and_sample_are_clamped_and_a_degenerate_image_is_ignored() {
        let img = test_image();
        let zero = render_to_buffer(20, 20, 1.0, |s| {
            s.blit_indexed(Point::new(0, 0), &img, 0, 0)
        });
        let one = render_to_buffer(20, 20, 1.0, |s| {
            s.blit_indexed(Point::new(0, 0), &img, 1, 1)
        });
        assert_eq!(zero.hash(), one.hash());
        let empty = IndexedImage::new(0, 0, vec![], vec![Some(WHITE)]);
        let b = render_to_buffer(8, 8, 1.0, |s| {
            s.blit_indexed(Point::new(0, 0), &empty, 1, 1)
        });
        assert_eq!(count_of(&b, WHITE), 0);
    }

    #[test]
    fn a_blit_is_clipped_like_everything_else() {
        let img = test_image();
        let b = render_to_buffer(20, 20, 1.0, |s| {
            s.push_clip(Rect::new(0, 0, 2, 2));
            s.blit_indexed(Point::new(0, 0), &img, 2, 1);
            s.pop_clip();
        });
        assert_eq!(
            count_of(&b, WHITE),
            4,
            "the first source pixel's 2x2 block, and no more"
        );
    }

    // --- scale --------------------------------------------------------------

    #[test]
    fn a_logical_rect_scales_to_the_pixels_you_would_expect() {
        let b = render_to_buffer(8, 8, 2.0, |s| s.fill(Rect::new(1, 1, 2, 2), WHITE));
        assert_eq!((b.w, b.h), (16, 16));
        assert_eq!(count_of(&b, WHITE), 16);
        for (x, y) in pixels_of(&b, WHITE) {
            assert!((2..6).contains(&x) && (2..6).contains(&y), "{x},{y}");
        }
    }

    #[test]
    fn abutting_rects_leave_no_seam_at_a_fractional_scale() {
        // The reason `phys` converts both edges rather than adding a rounded
        // width: at 1.5x, p(3) = 5 must be both the right edge of the first
        // rectangle and the left edge of the second.
        let b = render_to_buffer(6, 4, 1.5, |s| {
            s.fill(Rect::new(0, 0, 3, 4), WHITE);
            s.fill(Rect::new(3, 0, 3, 4), WHITE);
        });
        assert_eq!(
            count_of(&b, WHITE),
            (b.w * b.h) as usize,
            "no gap and no overlap"
        );
    }

    #[test]
    fn size_reports_logical_pixels_and_never_rounds_up() {
        let mut buf = Buffer::new(101, 51);
        let mut fonts = FontBank::new();
        let s = RasterSurface::new(&mut buf, &mut fonts, 2.0);
        assert_eq!(
            s.size(),
            (50, 25),
            "floor: never claim room that does not exist"
        );
        assert_eq!(s.scale(), 2.0);
    }

    // --- text ---------------------------------------------------------------

    #[test]
    fn text_is_clipped_to_the_clip_rect() {
        // "text keeps overflowing" — the second of the two bugs the cull-only
        // clip caused. A glyph is now clipped like any other ink.
        let font = Theme::default().font;
        let b = render_to_buffer(80, 20, 1.0, |s| {
            s.push_clip(Rect::new(0, 0, 20, 20));
            s.text(
                Point::new(0, 2),
                "overflowing text",
                WHITE,
                font,
                Anchor::NorthWest,
            );
            s.pop_clip();
        });
        let ink: Vec<_> = (0..b.w as i32)
            .filter(|x| (0..b.h as i32).any(|y| b.at(*x, y) != Some(BLACK.0)))
            .collect();
        assert!(!ink.is_empty(), "something was drawn");
        assert!(ink.iter().all(|x| *x < 20), "no ink past the clip: {ink:?}");
    }

    #[test]
    fn text_anchors_put_the_ink_where_the_widget_expects_it() {
        let font = Theme::default().font;
        let ink_box = |b: &Buffer| {
            let (mut x0, mut y0, mut x1, mut y1) = (i32::MAX, i32::MAX, i32::MIN, i32::MIN);
            for y in 0..b.h as i32 {
                for x in 0..b.w as i32 {
                    if b.at(x, y) != Some(BLACK.0) {
                        x0 = x0.min(x);
                        y0 = y0.min(y);
                        x1 = x1.max(x);
                        y1 = y1.max(y);
                    }
                }
            }
            (x0, y0, x1, y1)
        };

        let nw = render_to_buffer(120, 40, 1.0, |s| {
            s.text(Point::new(10, 10), "Ay", WHITE, font, Anchor::NorthWest)
        });
        let (x0, y0, _, y1) = ink_box(&nw);
        assert!(x0 >= 10, "north-west starts at the pen: {x0}");
        assert!(y0 >= 10, "and below the given y: {y0}");
        assert!(y1 < 10 + 20, "within one line box of it: {y1}");

        let east = render_to_buffer(120, 40, 1.0, |s| {
            s.text(Point::new(100, 20), "Ay", WHITE, font, Anchor::East)
        });
        let (ex0, _, ex1, _) = ink_box(&east);
        assert!(ex1 <= 100, "east ends at the pen: {ex1}");
        assert!(ex0 < ex1);

        // Centre and West share the vertical rule (the line box is centred on
        // y), so their ink must sit on the same rows.
        let west = render_to_buffer(120, 40, 1.0, |s| {
            s.text(Point::new(10, 20), "Ay", WHITE, font, Anchor::West)
        });
        let centre = render_to_buffer(120, 40, 1.0, |s| {
            s.text(Point::new(60, 20), "Ay", WHITE, font, Anchor::Center)
        });
        let (_, wy0, _, wy1) = ink_box(&west);
        let (_, cy0, _, cy1) = ink_box(&centre);
        assert_eq!((wy0, wy1), (cy0, cy1));
    }

    #[test]
    fn an_empty_string_draws_nothing() {
        let font = Theme::default().font;
        let b = render_to_buffer(40, 20, 1.0, |s| {
            s.text(Point::new(4, 4), "", WHITE, font, Anchor::NorthWest)
        });
        assert_eq!(b.px.iter().filter(|p| **p != 0).count(), 0);
    }

    #[test]
    fn text_width_is_logical_at_every_scale() {
        // Measured at the physical size and divided back, so a layout computed
        // at 1x and one computed at 2x agree to within the rounding.
        // How far apart they may drift is a measurement, not a guess, and the
        // first version of this test guessed: it allowed 2 px and
        // "Hamburgefonstiv" came out 119 logical at 1x against 116 at 2x.
        //
        // That is not a bug, it is the arithmetic. Advances are rounded to
        // whole PHYSICAL pixels (text.rs, and three widgets depend on it), so
        // at 1x every glyph carries up to half a logical pixel of rounding and
        // at 2x only a quarter. The error therefore grows with the number of
        // glyphs, not with the width, and the honest bound is one logical pixel
        // per character. Measured today with `theme.font`: 15 chars drift by 3,
        // 3 chars by 1, 40 chars by 6 — comfortably inside it, and nowhere near
        // constant.
        let font = Theme::default().font;
        let mut buf = Buffer::new(4, 4);
        let mut fonts = FontBank::new();
        for s in [
            "W",
            "iii",
            "Hamburgefonstiv",
            "The quick brown fox jumps over a lazy dog",
        ] {
            let (w1, h1) = {
                let mut r = RasterSurface::new(&mut buf, &mut fonts, 1.0);
                (r.text_width(s, font), r.text_height(font))
            };
            let (w2, h2) = {
                let mut r = RasterSurface::new(&mut buf, &mut fonts, 2.0);
                (r.text_width(s, font), r.text_height(font))
            };
            let n = s.chars().count() as i32;
            assert!(w1 > 0 && h1 > 0, "{s:?}");
            assert!(
                (w1 - w2).abs() <= n,
                "{s:?}: {w1} at 1x against {w2} at 2x, {n} chars"
            );
            assert!((h1 - h2).abs() <= 1, "{s:?}: line height {h1} against {h2}");
        }
    }

    // --- the buffer itself --------------------------------------------------

    #[test]
    fn hash_notices_a_single_pixel_and_a_transposed_frame() {
        let mut a = Buffer::new(10, 20);
        let b = Buffer::new(10, 20);
        assert_eq!(a.hash(), b.hash());
        a.px[137] = 1;
        assert_ne!(a.hash(), b.hash());
        assert_eq!(a.diff(&b), 1);

        // Same pixels, different shape — the case that made the dimensions part
        // of the seed.
        let tall = Buffer::new(10, 20);
        let wide = Buffer::new(20, 10);
        assert_eq!(tall.px, wide.px);
        assert_ne!(tall.hash(), wide.hash());
        assert_eq!(tall.diff(&wide), 200);
    }

    #[test]
    fn diff_counts_every_differing_pixel() {
        let mut a = Buffer::new(4, 4);
        let mut b = Buffer::new(4, 4);
        assert_eq!(a.diff(&b), 0);
        a.fill(WHITE);
        assert_eq!(a.diff(&b), 16);
        b.fill(WHITE);
        b.px[0] = RED.0;
        assert_eq!(a.diff(&b), 1);
    }

    // --- the PNG writer -----------------------------------------------------

    /// Read back what `write_png` produced, checking every structure it claims:
    /// signature, chunk CRCs, IHDR, the zlib wrapper and its Adler-32, the
    /// stored-block framing and the per-row filter bytes.
    fn parse_png(d: &[u8]) -> Buffer {
        assert_eq!(
            &d[0..8],
            &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a],
            "signature"
        );
        let (mut i, mut idat, mut dims, mut seen_end) = (8usize, Vec::new(), (0u32, 0u32), false);
        while i < d.len() {
            let len = u32::from_be_bytes(d[i..i + 4].try_into().unwrap()) as usize;
            let kind = &d[i + 4..i + 8];
            let data = &d[i + 8..i + 8 + len];
            let crc = u32::from_be_bytes(d[i + 8 + len..i + 12 + len].try_into().unwrap());
            assert_eq!(
                crc,
                !crc32(crc32(0xffff_ffff, kind), data),
                "CRC of {kind:?}"
            );
            match kind {
                b"IHDR" => {
                    dims = (
                        u32::from_be_bytes(data[0..4].try_into().unwrap()),
                        u32::from_be_bytes(data[4..8].try_into().unwrap()),
                    );
                    assert_eq!(
                        &data[8..],
                        &[8, 2, 0, 0, 0],
                        "8-bit truecolour, no interlace"
                    );
                }
                b"IDAT" => idat.extend_from_slice(data),
                b"IEND" => seen_end = true,
                _ => panic!("unexpected chunk"),
            }
            i += 12 + len;
        }
        assert!(seen_end, "IEND");
        assert_eq!(&idat[0..2], &[0x78, 0x01], "zlib header");

        let (mut j, mut raw) = (2usize, Vec::new());
        loop {
            let hdr = idat[j];
            assert_eq!(hdr & 0b110, 0, "stored blocks only");
            let n = u16::from_le_bytes(idat[j + 1..j + 3].try_into().unwrap()) as usize;
            let nn = u16::from_le_bytes(idat[j + 3..j + 5].try_into().unwrap());
            assert_eq!(nn, !(n as u16), "LEN/NLEN");
            raw.extend_from_slice(&idat[j + 5..j + 5 + n]);
            j += 5 + n;
            if hdr & 1 == 1 {
                break;
            }
        }
        let adler = u32::from_be_bytes(idat[j..j + 4].try_into().unwrap());
        assert_eq!(adler, adler32(&raw), "Adler-32");
        assert_eq!(j + 4, idat.len(), "nothing trailing the zlib stream");

        let (w, h) = dims;
        let mut px = Vec::with_capacity((w * h) as usize);
        let stride = w as usize * 3 + 1;
        for y in 0..h as usize {
            assert_eq!(raw[y * stride], 0, "filter 0 on every row");
            for x in 0..w as usize {
                let o = y * stride + 1 + x * 3;
                px.push(((raw[o] as u32) << 16) | ((raw[o + 1] as u32) << 8) | (raw[o + 2] as u32));
            }
        }
        Buffer { w, h, px }
    }

    #[test]
    fn a_png_reads_back_as_the_pixels_that_were_written() {
        let b = render_to_buffer(23, 9, 1.0, |s| {
            s.clear(Color(0x33_3344));
            s.fill(Rect::new(2, 2, 9, 4), Color(0x88_0000));
            s.line(Point::new(0, 8), Point::new(22, 8), Color(0xFF_CC00));
            s.outline(Rect::new(12, 1, 10, 6), WHITE);
        });
        let bytes = b.png_bytes();
        assert_eq!(parse_png(&bytes), b);

        // And through the filesystem, byte for byte.
        let path = std::env::temp_dir().join("kdxui-raster-roundtrip.png");
        b.write_png(&path).unwrap();
        let read = std::fs::read(&path).unwrap();
        assert_eq!(read, bytes, "the file is exactly what png_bytes produced");
        assert_eq!(parse_png(&read), b);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn a_png_of_a_large_buffer_spans_several_stored_blocks() {
        // A stored block holds 65535 bytes; a 200x120 frame needs ten of them,
        // and the block framing is the part most likely to be wrong exactly
        // once, at the boundary.
        let b = render_to_buffer(300, 200, 1.0, |s| {
            s.clear(Color(0x12_3456));
            s.fill(Rect::new(10, 10, 280, 180), Color(0x65_4321));
        });
        assert!(
            b.px.len() * 3 > 65535 * 2,
            "three stored blocks, so two boundaries"
        );
        assert_eq!(parse_png(&b.png_bytes()), b);
    }

    #[test]
    fn a_zero_sized_buffer_still_writes_a_valid_png() {
        let b = Buffer::new(0, 0);
        let parsed = parse_png(&b.png_bytes());
        assert_eq!((parsed.w, parsed.h), (0, 0));
    }

    // --- the composed scenes ------------------------------------------------

    /// Everything this file draws, in one picture, at scale 1.
    fn geometry_scene(s: &mut dyn Surface) {
        s.clear(Color(0x22_2222));
        s.fill(Rect::new(4, 4, 40, 20), Color(0x33_3333));
        s.bevel(
            Rect::new(4, 4, 40, 20),
            Color(0x8F_8F8F),
            Color(0x11_1111),
            true,
        );
        s.bevel(
            Rect::new(52, 4, 40, 20),
            Color(0x8F_8F8F),
            Color(0x11_1111),
            false,
        );
        s.outline(Rect::new(4, 30, 88, 14), Color(0x88_0000));
        // Off every edge in turn: the clipping the module exists for.
        s.fill(Rect::new(-6, 50, 20, 8), Color(0xFF_CC00));
        s.fill(Rect::new(86, 50, 20, 8), Color(0xFF_CC00));
        s.fill(Rect::new(40, -4, 8, 20), Color(0x00_CC44));
        s.fill(Rect::new(40, 54, 8, 20), Color(0x00_CC44));
        // Diagonals, inside a clip that cuts them off.
        s.push_clip(Rect::new(20, 30, 40, 14));
        for i in 0..8 {
            s.line(
                Point::new(10 + i * 6, 28),
                Point::new(20 + i * 6, 46),
                Color(0x8F_8F8F),
            );
        }
        s.pop_clip();
        let img = IndexedImage::new(
            4,
            3,
            vec![1, 2, 0, 9, 2, 1, 2, 1, 0, 0, 1, 2],
            vec![None, Some(Color(0xFF_FFFF)), Some(Color(0xAA_0000))],
        );
        s.blit_indexed(Point::new(4, 48), &img, 2, 1);
        s.blit_indexed(Point::new(24, 48), &img, 3, 2);
    }

    #[test]
    fn golden_geometry() {
        // No text in this one, deliberately: a font bump must not be able to
        // mask a geometry regression.
        let b = render_to_buffer(96, 60, 1.0, geometry_scene);
        assert_golden("raster-geometry", &b, 0x2cf9_a72c_cd83_ff4a);
    }

    #[test]
    fn golden_geometry_2x() {
        let b = render_to_buffer(96, 60, 2.0, geometry_scene);
        assert_golden("raster-geometry-2x", &b, 0xf861_4974_1dba_a19a);
    }

    #[test]
    fn golden_text() {
        let th = Theme::default();
        let b = render_to_buffer(220, 64, 1.0, |s| {
            s.clear(th.body);
            s.text(
                Point::new(4, 4),
                "Anchor NW — jgpq",
                th.text,
                th.font,
                Anchor::NorthWest,
            );
            s.text(
                Point::new(4, 30),
                "west",
                th.text_dim,
                th.font_small,
                Anchor::West,
            );
            s.text(
                Point::new(110, 30),
                "centre",
                th.field_text,
                th.font_mono,
                Anchor::Center,
            );
            s.text(Point::new(216, 30), "east", th.text, th.font, Anchor::East);
            s.push_clip(Rect::new(0, 44, 90, 20));
            s.text(
                Point::new(4, 46),
                "clipped halfway through",
                th.text,
                th.font,
                Anchor::NorthWest,
            );
            s.pop_clip();
        });
        assert_golden("raster-text", &b, 0x9207_8b3b_a681_327c);
    }
}
