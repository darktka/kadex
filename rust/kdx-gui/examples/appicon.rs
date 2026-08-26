//! The application icon — **our** KDX wordmark, drawn with `kdx-ui`.
//!
//! ```text
//! cargo run -p kdx-gui --example appicon                    # the evidence sheet
//! cargo run -p kdx-gui --example appicon -- --iconset DIR    # the .icns inputs
//! ```
//!
//! `build-macos-app.sh` runs the second form and hands the directory to
//! `iconutil`. Nothing else in the tree draws artwork, and nothing here is
//! linked into the client: this is an example, so `cargo build` does not
//! compile it and the shipped binary does not carry it.
//!
//! # Why the icon is code and not a file
//!
//! An `.icns` checked into the tree is a picture nobody can diff, drawn once by
//! a tool nobody has, that drifts from the client the moment the theme moves.
//! This project already owns a rasteriser — the one the client paints every
//! window with — so the icon is drawn by it, from the same [`Theme`] the
//! windows use. Change `theme.rs`'s palette and the Dock icon changes with it,
//! because there is no second copy of the colours anywhere.
//!
//! # Why the mark is ours, and drawn rather than traced
//!
//! Haxial's own mark is almost certainly still under copyright — abandonware is
//! not public domain, and reimplementing a *protocol* from observed behaviour is
//! a different act from reproducing somebody's logo. So nothing here is
//! measured off a vendor screenshot. What is borrowed is an *era* and a
//! *palette*: hard edges, a one-way light source, a chamfered panel and a
//! sunken well, in the exact colours `Theme::default` already gives the client.
//!
//! # The construction
//!
//! Three things, and one mechanism drawn three times:
//!
//! * a **chamfered tile** — a panel standing proud, lit from the top left;
//! * a **sunken well** inside it, which is what every field and trough in this
//!   client looks like;
//! * the **wordmark** in it, `accent_hi` red, standing proud in turn.
//!
//! The mechanism is [`emboss`]: given a bitmap mask, a pixel is a *highlight*
//! when the edge of the shape is nearer above-or-left than below-or-right, a
//! *shadow* when it is nearer below-or-right, and the face colour when it is
//! more than the bevel's thickness from any edge. That is [`Surface::bevel`]'s
//! rule — light the top and left, shade the bottom and right — generalised from
//! a rectangle to any shape, which is what a diagonal-legged K needs.
//!
//! The letters themselves are convex quadrilaterals in a space where the cap
//! height is 1.0, so one description serves 16 px and 1024 px alike. They are
//! built from the stroke width rather than being frozen at one, because of the
//! only thing about a wordmark icon that is genuinely hard: **three letters
//! across a 16-pixel square is three pixels a letter.** At that size a 0.20
//! stroke is 0.8 px, and a mask sampled at pixel centres drops parts of it
//! altogether — a K with no leg. So the stroke is widened at small sizes until
//! it is at least [`MIN_STROKE_PX`] wide, the bevel is dropped below
//! [`BEVEL_MIN_STROKE`] px (a bevel needs a face left over between its two
//! edges), and the well is dropped below [`WELL_MIN_TILE`] px. Those three
//! rules are the whole of the per-size behaviour and each is one number.
//!
//! # The one thing here the toolkit could not do
//!
//! [`png_rgba`] — forty lines of PNG writer. `Buffer::write_png` exists and is
//! not usable here: `Color` has no alpha *by design* ("no third representation
//! in the crate"), so its PNG is opaque truecolour, and an opaque square is
//! precisely what a Dock icon must not be. The margin around the tile has to be
//! transparent or the icon reads as a black rectangle a size too large beside
//! every other app. Adding an alpha channel to the toolkit to serve one example
//! would be the tail wagging the dog, so the alpha lives here: the tile's mask
//! *is* the alpha channel, and the pixels come from the toolkit unchanged.

use std::path::{Path, PathBuf};

use kdx_ui::raster::{render_to_buffer, Buffer, RasterSurface};
use kdx_ui::text::FontBank;
use kdx_ui::{Color, Rect, Surface, Theme};

// =============================================================================
// The wordmark
// =============================================================================

/// A convex quadrilateral in wordmark space: cap height 1.0, x right, y down
/// with 0.0 at the cap line and 1.0 at the baseline.
type Quad = [(f32, f32); 4];

/// The design stroke, as a fraction of the cap height. A little heavier than a
/// text face, because this is a mark and it has to survive being 4 px tall.
const STROKE: f32 = 0.20;

/// Never let a stroke get thinner than this on screen. Below about a pixel a
/// mask sampled at pixel centres starts dropping whole strokes, and the failure
/// is not graceful — it is a letter with a limb missing.
const MIN_STROKE_PX: f32 = 1.25;

/// The heaviest the stroke may get while rescuing a small size. Past this the
/// counters close up and "KDX" becomes three blobs, which is worse than thin.
const MAX_STROKE: f32 = 0.34;

/// A bevel needs a highlight, a face and a shadow. Below three pixels of stroke
/// there is no face left between the two edges, so the mark is drawn flat.
const BEVEL_MIN_STROKE: i32 = 3;

/// Below this tile size the sunken well is dropped and the wordmark gets the
/// whole tile: at 16 px the well's own two bevels would cost four of the
/// fourteen pixels the letters have to live in.
const WELL_MIN_TILE: i32 = 56;

/// The gap between letters, in cap heights. Wide, because the sidebar's label
/// is `"K D X"` with spaces in it and this mark is meant to read as that.
const GAP: f32 = 0.22;

/// Advance widths, without the gap.
const W_K: f32 = 0.80;
const W_D: f32 = 0.76;
const W_X: f32 = 0.78;

/// How deep the D's corners are cut. A hard-edged octagonal bowl rather than a
/// curve: this toolkit has no curve primitive and never wanted one, and a
/// chamfer is what the era did with the same constraint.
const D_CHAMFER: f32 = 0.26;

/// `K`, from the stroke width up: a stem, an arm and a leg, the two diagonals
/// meeting the stem a hair past the middle so the junction does not bulge.
fn letter_k(s: f32) -> Vec<Quad> {
    let w = W_K;
    let mid = 0.5;
    vec![
        // stem
        [(0.0, 0.0), (s, 0.0), (s, 1.0), (0.0, 1.0)],
        // arm, up and to the right
        [
            (w - s, 0.0),
            (w, 0.0),
            (s + 0.02, mid + s / 2.0),
            (0.02, mid + s / 2.0),
        ],
        // leg, down and to the right
        [
            (0.02, mid - s / 2.0),
            (s + 0.02, mid - s / 2.0),
            (w, 1.0),
            (w - s, 1.0),
        ],
    ]
}

/// `D`, as a stem, two bars, a right stem and two 45-degree chamfers. The
/// chamfers are given a vertical thickness of `1.4 * s` because a 45-degree
/// stroke measured vertically is `sqrt(2)` times its perpendicular width, and
/// without that correction the diagonals read thinner than the bars they join.
fn letter_d(s: f32) -> Vec<Quad> {
    let w = W_D;
    let d = D_CHAMFER;
    let v = s * 1.4;
    vec![
        [(0.0, 0.0), (s, 0.0), (s, 1.0), (0.0, 1.0)],
        [(0.0, 0.0), (w - d, 0.0), (w - d, s), (0.0, s)],
        [(0.0, 1.0 - s), (w - d, 1.0 - s), (w - d, 1.0), (0.0, 1.0)],
        [(w - d, 0.0), (w, d), (w, d + v), (w - d, v)],
        [(w - s, d), (w, d), (w, 1.0 - d), (w - s, 1.0 - d)],
        [
            (w, 1.0 - d - v),
            (w, 1.0 - d),
            (w - d, 1.0),
            (w - d, 1.0 - v),
        ],
    ]
}

/// `X`: two crossing strokes, thickness measured horizontally, which is how a
/// bitmap face draws a diagonal and why the ends come out flat and hard.
fn letter_x(s: f32) -> Vec<Quad> {
    let w = W_X;
    vec![
        [(0.0, 0.0), (s, 0.0), (w, 1.0), (w - s, 1.0)],
        [(w - s, 0.0), (w, 0.0), (s, 1.0), (0.0, 1.0)],
    ]
}

/// The whole mark, laid out left to right, in cap-height units.
fn wordmark(s: f32) -> (Vec<Quad>, f32) {
    let mut out = Vec::new();
    let mut x = 0.0f32;
    for (w, quads) in [
        (W_K, letter_k(s)),
        (W_D, letter_d(s)),
        (W_X, letter_x(s)),
    ] {
        for q in quads {
            out.push([
                (q[0].0 + x, q[0].1),
                (q[1].0 + x, q[1].1),
                (q[2].0 + x, q[2].1),
                (q[3].0 + x, q[3].1),
            ]);
        }
        x += w + GAP;
    }
    (out, x - GAP)
}

/// The mark's total width for a cap height of 1.0. Used to fit it to a box
/// before anything is drawn.
fn wordmark_width(s: f32) -> f32 {
    wordmark(s).1
}

// =============================================================================
// Masks, and the bevel that works on any shape
// =============================================================================

/// A one-bit bitmap, in the buffer's own pixel coordinates.
struct Mask {
    w: i32,
    h: i32,
    on: Vec<bool>,
}

impl Mask {
    fn new(w: i32, h: i32) -> Mask {
        Mask {
            w,
            h,
            on: vec![false; (w.max(0) * h.max(0)) as usize],
        }
    }

    fn at(&self, x: i32, y: i32) -> bool {
        if x < 0 || y < 0 || x >= self.w || y >= self.h {
            return false;
        }
        self.on[(y * self.w + x) as usize]
    }

    fn set(&mut self, x: i32, y: i32) {
        if x >= 0 && y >= 0 && x < self.w && y < self.h {
            self.on[(y * self.w + x) as usize] = true;
        }
    }
}

/// Is the point inside this convex quadrilateral?
///
/// The sign of the cross product of each edge with the point: all one way and
/// the point is inside, mixed and it is out. Winding does not matter, which
/// means a quad above can be written in whichever order reads clearly.
fn inside(q: &Quad, px: f32, py: f32) -> bool {
    let (mut pos, mut neg) = (false, false);
    for i in 0..4 {
        let (ax, ay) = q[i];
        let (bx, by) = q[(i + 1) % 4];
        let c = (bx - ax) * (py - ay) - (by - ay) * (px - ax);
        if c > 0.0 {
            pos = true;
        } else if c < 0.0 {
            neg = true;
        }
    }
    !(pos && neg)
}

/// Sample a set of quads into a mask at pixel centres.
///
/// `ox`/`oy` and `h` map wordmark space onto pixels: `h` is the cap height in
/// pixels. Point sampling with no antialiasing at all, which is the whole
/// point — every edge in this client is hard, and a bevel drawn against a
/// feathered edge is mud.
fn rasterise(mask: &mut Mask, quads: &[Quad], ox: f32, oy: f32, h: f32) {
    // Bound the work to the mark's own box rather than walking the canvas: at
    // 1024 px that is the difference between a million point-in-polygon tests
    // and a quarter of one.
    let (mut x0, mut y0, mut x1, mut y1) = (f32::MAX, f32::MAX, f32::MIN, f32::MIN);
    for q in quads {
        for (x, y) in q {
            x0 = x0.min(*x);
            y0 = y0.min(*y);
            x1 = x1.max(*x);
            y1 = y1.max(*y);
        }
    }
    let px0 = ((ox + x0 * h).floor() as i32).max(0);
    let py0 = ((oy + y0 * h).floor() as i32).max(0);
    let px1 = ((ox + x1 * h).ceil() as i32 + 1).min(mask.w);
    let py1 = ((oy + y1 * h).ceil() as i32 + 1).min(mask.h);

    for py in py0..py1 {
        for px in px0..px1 {
            let ux = (px as f32 + 0.5 - ox) / h;
            let uy = (py as f32 + 0.5 - oy) / h;
            if quads.iter().any(|q| inside(q, ux, uy)) {
                mask.set(px, py);
            }
        }
    }
}

/// A rectangle with its four corners cut off at 45 degrees.
///
/// The tile shape, and the reason the icon needs an alpha channel at all. A
/// square is what the client's own panels are; the cut corners are what keeps
/// it from reading as a screenshot of one.
fn chamfered(mask: &mut Mask, r: Rect, cut: i32) {
    for y in r.y..r.bottom() {
        // Distance in from the nearer horizontal edge, so the cut is symmetric
        // top and bottom without writing it twice.
        let dy = (y - r.y).min(r.bottom() - 1 - y);
        let inset = (cut - dy).max(0);
        for x in (r.x + inset)..(r.right() - inset) {
            mask.set(x, y);
        }
    }
}

/// How far, in pixels, to the first pixel *outside* the mask in one direction,
/// giving up after `cap` steps. `cap + 1` means "further than we care about".
fn run(mask: &Mask, x: i32, y: i32, dx: i32, dy: i32, cap: i32) -> i32 {
    for d in 1..=cap {
        if !mask.at(x + dx * d, y + dy * d) {
            return d;
        }
    }
    cap + 1
}

/// Draw a mask as a bevelled solid: [`Surface::bevel`]'s rule for a shape that
/// is not a rectangle.
///
/// A pixel is a highlight when the nearest edge above or to the left is closer
/// than the nearest edge below or to the right, and a shadow when it is the
/// other way round; more than `t` pixels from any edge and it is the face.
/// `raised == false` swaps the pair, which is what turns a panel into a hole —
/// the same swap `bevel` makes, for the same reason.
///
/// Ties go to the highlight. That is not arbitrary: a stroke exactly `2t` wide
/// has no face pixels at all, and lighting it is the reading that keeps a thin
/// letter looking lit from the top left rather than smeared.
///
/// Runs of equal colour are coalesced into one `fill` each, for the reason
/// `Surface::blit_indexed` gives: one rectangle per pixel is a million draw
/// calls at 1024 px, and the flat-shaded artwork here coalesces about as well
/// as KDX's own icons do.
fn emboss(s: &mut dyn Surface, mask: &Mask, face: Color, hi: Color, lo: Color, t: i32, raised: bool) {
    let (up_c, down_c) = if raised { (hi, lo) } else { (lo, hi) };
    for y in 0..mask.h {
        let mut x = 0;
        while x < mask.w {
            if !mask.at(x, y) {
                x += 1;
                continue;
            }
            let c = shade_at(mask, x, y, face, up_c, down_c, t);
            let start = x;
            x += 1;
            while x < mask.w
                && mask.at(x, y)
                && shade_at(mask, x, y, face, up_c, down_c, t) == c
            {
                x += 1;
            }
            s.fill(Rect::new(start, y, x - start, 1), c);
        }
    }
}

fn shade_at(
    mask: &Mask,
    x: i32,
    y: i32,
    face: Color,
    up_c: Color,
    down_c: Color,
    t: i32,
) -> Color {
    if t <= 0 {
        return face;
    }
    let up = run(mask, x, y, 0, -1, t).min(run(mask, x, y, -1, 0, t));
    let down = run(mask, x, y, 0, 1, t).min(run(mask, x, y, 1, 0, t));
    if up > t && down > t {
        face
    } else if up <= down {
        up_c
    } else {
        down_c
    }
}

// =============================================================================
// The icon
// =============================================================================

/// One icon at one size, as pixels plus the alpha channel that goes with them.
struct Icon {
    buf: Buffer,
    alpha: Vec<u8>,
}

/// Draw the whole icon at `n` by `n` physical pixels.
///
/// Every dimension is a fraction of `n` and then rounded, so there is exactly
/// one layout and the sizes are the same picture rather than a family of them.
fn icon(n: i32, th: &Theme) -> Icon {
    // A Dock icon is not full-bleed: macOS expects a margin, and without one
    // this reads a size larger than every app beside it.
    //
    // EXCEPT AT 16 PX, WHERE THE MARGIN IS DROPPED. That margin buys a
    // comparison — this icon against the one next to it in the Dock — and 16 px
    // is the Finder's list view and the menu bar's recents, where nothing is
    // beside it to compare against. The two pixels it costs are fifteen per cent
    // of the letters' height at that size, which is the whole difference between
    // a K with a leg and a K without one.
    let m = if n <= 16 {
        0
    } else {
        ((n as f32) * 0.07).round().max(1.0) as i32
    };
    let tile = Rect::new(m, m, n - 2 * m, n - 2 * m);
    let cut = (((tile.w as f32) * 0.11).round() as i32).max(1);

    let mut tile_mask = Mask::new(n, n);
    chamfered(&mut tile_mask, tile, cut);

    // The tile's own bevel, and the well's, in that order; the well is skipped
    // outright at the small sizes (see WELL_MIN_TILE).
    let t_tile = (((tile.w as f32) * 0.022).round() as i32).max(1);
    let pad = (((tile.w as f32) * 0.055).round() as i32).max(1);

    // THE WELL IS A PLAQUE, NOT A SQUARE. The mark is 2.8 times as wide as it
    // is tall, so a square well leaves a third of the icon empty above and
    // below the letters and the whole thing reads as a mark that got lost. A
    // sunken strip the shape of what it holds is what a nameplate does, and it
    // is the same sunken well `Surface::bevel` draws for every field in the
    // client — just proportioned to its contents.
    let inner = tile.inset(t_tile + pad);

    // Fit by width — on a square the width always binds for a mark this wide —
    // and clamp the height so the plaque can never grow past two fifths of the
    // tile. The advance widths do not depend on the stroke (the strokes grow
    // inwards from each letter's own box), so this is measured once and stays
    // true after the stroke is widened below.
    let mark_w = wordmark_width(STROKE);
    let cap = (((inner.w as f32) * 0.90 / mark_w).min((inner.h as f32) * 0.40)).max(3.0);

    let well = if tile.w >= WELL_MIN_TILE {
        let hh = ((cap * 1.9).round() as i32).min(inner.h);
        Some(Rect::new(
            inner.x,
            inner.y + (inner.h - hh) / 2,
            inner.w,
            hh,
        ))
    } else {
        None
    };

    // WHEN THERE IS NO ROOM FOR A WELL, THE TILE IS THE WELL. The face goes to
    // `chrome` rather than `body`, which is the colour the well would have been
    // — and at 16 px that is not a tidiness point but the difference between red
    // on #333333 and red on #222222, four pixels of letter deep.
    let tile_face = if well.is_some() { th.body } else { th.chrome };

    // The box the mark is centred in: the plaque when there is one, otherwise
    // the tile inside its own bevel and not a pixel further in. Every pixel
    // spent on framing at 16 px comes off a letter four pixels tall.
    let (box_, cap) = match well {
        Some(w) => (w, cap),
        None => {
            let b = tile.inset(t_tile);
            (
                b,
                (((b.w as f32) * 0.94 / mark_w).min((b.h as f32) * 0.62)).max(3.0),
            )
        }
    };

    // The small-size rescue: widen the stroke until it is at least a pixel and
    // a quarter across, so no stroke can fall between two pixel centres.
    let stroke = (MIN_STROKE_PX / cap).clamp(STROKE, MAX_STROKE);
    let (quads, _) = wordmark(stroke);

    let mark_px_w = mark_w * cap;
    let ox = box_.x as f32 + ((box_.w as f32) - mark_px_w) / 2.0;
    let oy = box_.y as f32 + ((box_.h as f32) - cap) / 2.0;

    let mut mark_mask = Mask::new(n, n);
    rasterise(&mut mark_mask, &quads, ox, oy, cap);

    let stroke_px = (stroke * cap).round() as i32;
    let t_mark = if stroke_px >= BEVEL_MIN_STROKE {
        (stroke_px / 4).max(1)
    } else {
        0
    };

    // --- and now the pixels, all of them through the toolkit ----------------
    let buf = render_to_buffer(n, n, 1.0, |s| {
        // The margin is invisible (alpha 0 below); painting it the tile's own
        // colour rather than black means a viewer that ignores alpha shows a
        // dark square instead of a halo.
        s.clear(tile_face);
        emboss(s, &tile_mask, tile_face, th.bevel_hi, th.bevel_lo, t_tile, true);
        if let Some(w) = well {
            let mut wm = Mask::new(n, n);
            chamfered(&mut wm, w, 0);
            emboss(s, &wm, th.chrome, th.bevel_hi, th.bevel_lo, t_tile, false);
        }
        emboss(
            s,
            &mark_mask,
            th.accent_hi,
            th.accent_hi.shade(0.45),
            th.accent_hi.shade(-0.55),
            t_mark,
            true,
        );
    });

    let alpha = (0..n * n)
        .map(|i| {
            if tile_mask.on[i as usize] {
                255
            } else {
                0
            }
        })
        .collect();

    Icon { buf, alpha }
}

// =============================================================================
// PNG with an alpha channel
// =============================================================================

/// An 8-bit RGBA PNG, stored (uncompressed) deflate blocks, filter 0 rows.
///
/// `Buffer::png_bytes` in the toolkit does colour type 2 and cannot do this;
/// see the module comment for why an alpha channel does not belong in `Color`.
/// The rest of the argument is the same one that file makes: everything a PNG
/// needs beyond the pixels is a CRC-32 and an Adler-32, both a dozen lines, and
/// stored blocks mean no compressor's version can ever change the bytes — which
/// is what lets `build-macos-app.sh` compare this run's icons with last run's
/// and do nothing.
fn png_rgba(w: u32, h: u32, px: &[u32], alpha: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity((h as usize) * (w as usize * 4 + 1));
    for y in 0..h as usize {
        raw.push(0u8); // filter 0 (None)
        for x in 0..w as usize {
            let p = px[y * w as usize + x];
            raw.push((p >> 16) as u8);
            raw.push((p >> 8) as u8);
            raw.push(p as u8);
            raw.push(alpha[y * w as usize + x]);
        }
    }

    let mut z = vec![0x78u8, 0x01];
    let mut i = 0usize;
    loop {
        let n = (raw.len() - i).min(0xFFFF);
        let last = if i + n >= raw.len() { 1u8 } else { 0u8 };
        z.push(last);
        z.extend_from_slice(&(n as u16).to_le_bytes());
        z.extend_from_slice(&(!(n as u16)).to_le_bytes());
        z.extend_from_slice(&raw[i..i + n]);
        i += n;
        if last == 1 {
            break;
        }
    }
    z.extend_from_slice(&adler32(&raw).to_be_bytes());

    let mut out = Vec::with_capacity(z.len() + 128);
    out.extend_from_slice(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]); // 8-bit, truecolour with alpha
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc_in = Vec::with_capacity(4 + data.len());
    crc_in.extend_from_slice(kind);
    crc_in.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_in).to_be_bytes());
}

fn crc32(data: &[u8]) -> u32 {
    let mut c: u32 = 0xFFFF_FFFF;
    for b in data {
        c ^= *b as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
    }
    !c
}

fn adler32(data: &[u8]) -> u32 {
    let (mut a, mut b) = (1u32, 0u32);
    for x in data {
        a = (a + *x as u32) % 65521;
        b = (b + a) % 65521;
    }
    (b << 16) | a
}

// =============================================================================
// Outputs
// =============================================================================

/// Every image an `.icns` wants, as (file name, pixels).
///
/// Six distinct sizes and ten files: 32, 256 and 512 each appear twice, once as
/// a 1x and once as the 2x of the size below. Each is drawn once and written
/// twice, so the pair is the same bytes and `iconutil` cannot be handed two
/// slightly different pictures of the same square.
const ICONSET: &[(&str, i32)] = &[
    ("icon_16x16.png", 16),
    ("icon_16x16@2x.png", 32),
    ("icon_32x32.png", 32),
    ("icon_32x32@2x.png", 64),
    ("icon_128x128.png", 128),
    ("icon_128x128@2x.png", 256),
    ("icon_256x256.png", 256),
    ("icon_256x256@2x.png", 512),
    ("icon_512x512.png", 512),
    ("icon_512x512@2x.png", 1024),
];

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust19")
        .join(format!("{name}.png"))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let th = Theme::default();

    if let Some(p) = args.iter().position(|a| a == "--iconset") {
        let dir = PathBuf::from(args.get(p + 1).expect("--iconset needs a directory"));
        std::fs::create_dir_all(&dir).expect("create iconset directory");
        // Drawn once per distinct size, in ascending order, and cached: the two
        // files that share a size are byte-identical because they are the same
        // bytes.
        let mut cache: Vec<(i32, Vec<u8>)> = Vec::new();
        for (name, n) in ICONSET {
            let bytes = match cache.iter().find(|(s, _)| s == n) {
                Some((_, b)) => b.clone(),
                None => {
                    let ic = icon(*n, &th);
                    let b = png_rgba(*n as u32, *n as u32, &ic.buf.px, &ic.alpha);
                    cache.push((*n, b.clone()));
                    b
                }
            };
            std::fs::write(dir.join(name), &bytes).expect("write icon");
        }
        println!("{} icons -> {}", ICONSET.len(), dir.display());
        return;
    }

    // --- the evidence, for a person to look at ------------------------------
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());
    sheet(&th);
    sidebar_comparison(&th);
    println!("wrote {}", out("app-icon-sheet").display());
    println!("wrote {}", out("app-icon-small").display());
    println!("wrote {}", out("app-icon-alpha").display());
    println!("wrote {}", out("sidebar-wordmark").display());
}

/// Every size on one strip, on the client's own window colour, at 1:1 — the
/// picture that decides whether the small sizes are legible, which is the only
/// question about an app icon that cannot be answered by reasoning.
fn sheet(th: &Theme) {
    let sizes = [16, 32, 64, 128, 256, 512, 1024];
    let pad = 16;
    let w: i32 = sizes.iter().map(|s| s + pad).sum::<i32>() + pad;
    let h = 1024 + 2 * pad;

    let icons: Vec<(i32, Icon)> = sizes.iter().map(|n| (*n, icon(*n, th))).collect();

    let buf = render_to_buffer(w, h, 1.0, |s| {
        s.clear(th.body_light);
        let mut x = pad;
        for (n, ic) in &icons {
            blit(s, ic, *n, x, pad, 1);
            x += n + pad;
        }
    });
    let _ = buf.write_png(&out("app-icon-sheet"));

    // THE SIZES THAT DECIDE IT. 16 and 32 are the Dock's smallest and the
    // Finder's list view, and they are where a wordmark icon fails: three
    // letters across sixteen pixels is five pixels a letter. Each is shown at
    // 1:1 and again magnified with nearest-neighbour to 256 px, because a
    // 16-pixel square on a Retina display is too small to judge by eye and
    // magnifying it is the only way to see which pixels were actually set.
    let small = [(16, 16), (32, 8), (64, 4), (128, 2)];
    let cells: Vec<(i32, i32, Icon)> = small.iter().map(|(n, z)| (*n, *z, icon(*n, th))).collect();
    let cw = 256 + pad;
    let buf = render_to_buffer(pad + cw * cells.len() as i32, 256 + 128 + 3 * pad, 1.0, |s| {
        s.clear(th.body_light);
        for (i, (n, z, ic)) in cells.iter().enumerate() {
            let x = pad + (i as i32) * cw;
            blit(s, ic, *n, x + (256 - n) / 2, pad + (128 - n) / 2, 1);
            blit(s, ic, *n, x, pad * 2 + 128, *z);
        }
    });
    let _ = buf.write_png(&out("app-icon-small"));

    // The 256 alone, on white beside black: the transparent margin is invisible
    // against a dark ground, and "did the alpha channel actually come out" is
    // exactly the thing a dark ground hides.
    let one = icon(256, th);
    let buf = render_to_buffer(256 * 2 + 3 * pad, 256 + 2 * pad, 1.0, |s| {
        s.clear(Color::WHITE);
        s.fill(
            Rect::new(256 + 2 * pad, 0, 256 + 2 * pad, 256 + 2 * pad),
            Color::BLACK,
        );
        blit(s, &one, 256, pad, pad, 1);
        blit(s, &one, 256, 256 + 3 * pad, pad, 1);
    });
    let _ = buf.write_png(&out("app-icon-alpha"));
}

/// Composite one icon onto a sheet, `zoom` pixels per pixel.
///
/// By hand rather than through `blit_indexed`, for the one reason that matters
/// here: the sheets have no alpha channel, so the transparent margin has to be
/// skipped rather than painted, or every icon arrives in a box.
fn blit(s: &mut dyn Surface, ic: &Icon, n: i32, x0: i32, y0: i32, zoom: i32) {
    for y in 0..n {
        for x in 0..n {
            if ic.alpha[(y * n + x) as usize] != 0 {
                let c = Color::from_u32(ic.buf.px[(y * n + x) as usize]);
                s.fill(Rect::new(x0 + x * zoom, y0 + y * zoom, zoom, zoom), c);
            }
        }
    }
}

/// The sidebar's logo well, as the client draws it today and as it would look
/// with the wordmark in it — the same 162x52 panel, twice.
///
/// The left half is the **real** client: `Client::new_headless` builds the real
/// sidebar and `Ui::render_window` draws it, so what is on the left is what is
/// on screen right now, `Label("K D X")` and all. The right half is that same
/// buffer with the wordmark drawn into `shell.rs`'s `LOGO_PANEL` rect on top.
/// Nothing in `src/` is changed by this example; it photographs a proposal.
fn sidebar_comparison(th: &Theme) {
    kdx_gui::store::set_root(Some(scratch()));
    let mut ui = kdx_ui::app::Ui::new(1024, 768);
    ui.set_scale(1.0);
    let mut c = kdx_gui::shell::Client::new_headless(&mut ui, kdx_gui::Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let before = ui.render_window(kdx_gui::ids::SIDEBAR_WIN, None);
    let (w, h) = (before.w as i32, before.h as i32);

    // `shell.rs::LOGO_PANEL` — `Rect::new(1, 1, 162, 52)`, the well the label is
    // centred in, in the sidebar's CONTENT coordinates. `render_window` draws
    // the frame too, so the panel has to be moved by `Window::content_origin`
    // (1, title_h + 1) to land on it. Both numbers are read from the toolkit
    // rather than counted off the picture; `shell.rs` is not this round's to
    // change, so the rect is repeated here and nowhere else.
    let org = kdx_ui::window::Window::content_origin(th);
    let panel = Rect::new(1 + org.x, 1 + org.y, 162, 52);

    let (quads, mark_w) = wordmark(STROKE);
    let cap = ((panel.w - 28) as f32 / mark_w).min((panel.h as f32) * 0.58);
    let mut mask = Mask::new(w, h);
    rasterise(
        &mut mask,
        &quads,
        panel.x as f32 + ((panel.w as f32) - mark_w * cap) / 2.0,
        panel.y as f32 + ((panel.h as f32) - cap) / 2.0,
        cap,
    );

    let mut after = before.clone();
    {
        let mut fonts = FontBank::new();
        let mut s = RasterSurface::new(&mut after, &mut fonts, 1.0);
        // The well is repainted in its own colour first, because this is a
        // REPLACEMENT and not an overlay: `Label("K D X")` would go away in the
        // change this photographs, so it has to go away in the photograph.
        s.fill(panel, th.chrome);
        let stroke_px = (STROKE * cap).round() as i32;
        emboss(
            &mut s,
            &mask,
            th.accent_hi,
            th.accent_hi.shade(0.45),
            th.accent_hi.shade(-0.55),
            if stroke_px >= BEVEL_MIN_STROKE {
                (stroke_px / 4).max(1)
            } else {
                0
            },
            true,
        );
    }

    // The two sidebars side by side, and beneath them the well alone at 3x —
    // the well is 52 pixels tall and the whole question is what the letters do
    // in it, which is not decidable at 1:1 on a Retina display.
    let gap = 24;
    let zoom = 3;
    let col = (w).max(panel.w * zoom) + gap;
    let sheet = render_to_buffer(
        col * 2 + gap,
        h + panel.h * zoom + gap * 3,
        1.0,
        |s| {
            s.clear(th.body_light);
            for (i, b) in [&before, &after].into_iter().enumerate() {
                let x0 = gap + (i as i32) * col;
                for y in 0..h {
                    for x in 0..w {
                        let c = b.px[(y * w + x) as usize];
                        s.fill(Rect::new(x0 + x, gap + y, 1, 1), Color::from_u32(c));
                    }
                }
                for y in 0..panel.h {
                    for x in 0..panel.w {
                        let c = b.px[((y + panel.y) * w + x + panel.x) as usize];
                        s.fill(
                            Rect::new(
                                x0 + x * zoom,
                                gap * 2 + h + y * zoom,
                                zoom,
                                zoom,
                            ),
                            Color::from_u32(c),
                        );
                    }
                }
            }
        },
    );
    let _ = sheet.write_png(&out("sidebar-wordmark"));
}

fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/appicon-home");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::create_dir_all(&d);
    d
}
