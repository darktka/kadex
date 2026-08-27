//! The KDX wordmark, drawn rather than stored.
//!
//! **Ours, and drawn rather than traced.** Haxial's own mark is almost
//! certainly still under copyright — abandonware is not public domain, and
//! reimplementing a *protocol* from observed behaviour is a different act from
//! reproducing somebody's logo. Nothing here is measured off a vendor
//! screenshot. What is borrowed is an *era* and a *palette*: hard edges, a
//! one-way light source and a chamfered panel, in the colours
//! [`Theme::default`] already gives the client.
//!
//! # Why it is code and not a file
//!
//! A picture checked into the tree is one nobody can diff, drawn once by a tool
//! nobody has, that drifts from the client the moment the theme moves. This
//! project already owns a rasteriser — the one every window is painted with —
//! so the mark is drawn by it, from the same [`Theme`] the windows use. Change
//! `theme.rs`'s palette and the sidebar and the Dock icon change together,
//! because there is no second copy of the colours anywhere.
//!
//! # Where it came from, and why it is a module now
//!
//! All of this was written for `examples/appicon.rs`, which draws the macOS
//! `.icns` and an evidence sheet, and its `sidebar_comparison` photographed the
//! sidebar with the mark in it — *"the well is 52 pixels tall and the whole
//! question is what the letters do in it"*. The picture was made and the change
//! was not, so the client went on showing `Label("K D X")` and the comparison
//! went stale. It is a module so that the example and the sidebar draw the same
//! mark from the same code; the example keeps the icon's own tile, well and
//! PNG-with-alpha, which are its and nothing else's.
//!
//! # The construction
//!
//! [`emboss`] is the mechanism: given a bitmap [`Mask`], a pixel is a
//! *highlight* when the edge of the shape is nearer above-or-left than
//! below-or-right, a *shadow* when it is nearer below-or-right, and the face
//! colour when it is more than the bevel's thickness from any edge. That is
//! `Surface::bevel`'s rule — light the top and left, shade the bottom and
//! right — generalised from a rectangle to any shape, which is what a
//! diagonal-legged K needs.
//!
//! The letters are convex quadrilaterals in a space where the cap height is
//! 1.0, so one description serves 16 px and 1024 px alike. They are built from
//! the stroke width rather than being frozen at one, because of the only thing
//! about a wordmark that is genuinely hard: **three letters across a 16-pixel
//! square is three pixels a letter.** At that size a 0.20 stroke is 0.8 px and
//! a mask sampled at pixel centres drops parts of it altogether — a K with no
//! leg. So the stroke is widened at small sizes until it is at least
//! [`MIN_STROKE_PX`] wide, and the bevel is dropped below [`BEVEL_MIN_STROKE`]
//! px, because a bevel needs a face left over between its two edges.

use kdx_ui::raster::{Buffer, RasterSurface};
use kdx_ui::surface::IndexedImage;
use kdx_ui::text::FontBank;
use kdx_ui::{Color, Rect, Surface, Theme};

// =============================================================================
// The wordmark
// =============================================================================

/// A convex quadrilateral in wordmark space: cap height 1.0, x right, y down
/// with 0.0 at the cap line and 1.0 at the baseline.
pub type Quad = [(f32, f32); 4];

/// The design stroke, as a fraction of the cap height. A little heavier than a
/// text face, because this is a mark and it has to survive being 4 px tall.
pub const STROKE: f32 = 0.20;

/// Never let a stroke get thinner than this on screen. Below about a pixel a
/// mask sampled at pixel centres starts dropping whole strokes, and the failure
/// is not graceful — it is a letter with a limb missing.
pub const MIN_STROKE_PX: f32 = 1.25;

/// The heaviest the stroke may get while rescuing a small size. Past this the
/// counters close up and "KDX" becomes three blobs, which is worse than thin.
pub const MAX_STROKE: f32 = 0.34;

/// A bevel needs a highlight, a face and a shadow. Below three pixels of stroke
/// there is no face left between the two edges, so the mark is drawn flat.
pub const BEVEL_MIN_STROKE: i32 = 3;

/// Below this tile size the sunken well is dropped and the wordmark gets the
/// whole tile: at 16 px the well's own two bevels would cost four of the
/// fourteen pixels the letters have to live in.
pub const WELL_MIN_TILE: i32 = 56;

/// The gap between letters, in cap heights. Wide, because the sidebar's label
/// is `"K D X"` with spaces in it and this mark is meant to read as that.
pub const GAP: f32 = 0.22;

/// Advance widths, without the gap.
pub const W_K: f32 = 0.80;
pub const W_D: f32 = 0.76;
pub const W_X: f32 = 0.78;

/// How deep the D's corners are cut. A hard-edged octagonal bowl rather than a
/// curve: this toolkit has no curve primitive and never wanted one, and a
/// chamfer is what the era did with the same constraint.
pub const D_CHAMFER: f32 = 0.26;

/// `K`, from the stroke width up: a stem, an arm and a leg, the two diagonals
/// meeting the stem a hair past the middle so the junction does not bulge.
pub fn letter_k(s: f32) -> Vec<Quad> {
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
pub fn letter_d(s: f32) -> Vec<Quad> {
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
pub fn letter_x(s: f32) -> Vec<Quad> {
    let w = W_X;
    vec![
        [(0.0, 0.0), (s, 0.0), (w, 1.0), (w - s, 1.0)],
        [(w - s, 0.0), (w, 0.0), (s, 1.0), (0.0, 1.0)],
    ]
}

/// The whole mark, laid out left to right, in cap-height units.
pub fn wordmark(s: f32) -> (Vec<Quad>, f32) {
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
pub fn wordmark_width(s: f32) -> f32 {
    wordmark(s).1
}

// =============================================================================
// Masks, and the bevel that works on any shape
// =============================================================================

/// A one-bit bitmap, in the buffer's own pixel coordinates.
pub struct Mask {
    pub w: i32,
    pub h: i32,
    /// Row-major, `w * h`. `pub` because `examples/appicon` composites two
    /// masks — the tile's is the icon's alpha channel and the wordmark's is
    /// what it embosses inside it — and a reader for that is a second way to
    /// ask the same question as [`Mask::at`].
    pub on: Vec<bool>,
}

impl Mask {
    pub fn new(w: i32, h: i32) -> Mask {
        Mask {
            w,
            h,
            on: vec![false; (w.max(0) * h.max(0)) as usize],
        }
    }

    pub fn at(&self, x: i32, y: i32) -> bool {
        if x < 0 || y < 0 || x >= self.w || y >= self.h {
            return false;
        }
        self.on[(y * self.w + x) as usize]
    }

    pub fn set(&mut self, x: i32, y: i32) {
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
pub fn inside(q: &Quad, px: f32, py: f32) -> bool {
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
pub fn rasterise(mask: &mut Mask, quads: &[Quad], ox: f32, oy: f32, h: f32) {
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
pub fn chamfered(mask: &mut Mask, r: Rect, cut: i32) {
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
pub fn run(mask: &Mask, x: i32, y: i32, dx: i32, dy: i32, cap: i32) -> i32 {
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
pub fn emboss(s: &mut dyn Surface, mask: &Mask, face: Color, hi: Color, lo: Color, t: i32, raised: bool) {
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

pub fn shade_at(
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
// The sidebar's picture
// =============================================================================

/// The wordmark as an [`IndexedImage`] `w` by `h`, on `ground`.
///
/// An indexed image and not a `Buffer` because that is what the sidebar's well
/// already draws: `SB_BANNER` is an `IconView` over an `IndexedImage`, because
/// a server's §6.1a banner is one. Drawing our own mark into the same shape
/// means the "wordmark or the server's banner" swap needs no second path —
/// see `shell::set_banner`, which toggles two pictures where it used to toggle
/// a picture and a label.
///
/// Four colours, which is what the emboss produces: the ground, the face and
/// the two bevel edges. There is no quantiser here and there does not need to
/// be — this is drawn, not photographed, and it is drawn in the colours the
/// palette will hold.
///
/// The cap height is `0.58` of the well, and the mark is centred in it. Those
/// two numbers are `appicon.rs`'s `sidebar_comparison`, which is the picture
/// they were chosen against.
pub fn image(th: &Theme, w: i32, h: i32) -> IndexedImage {
    let (w, h) = (w.max(1), h.max(1));
    let (quads, mark_w) = wordmark(STROKE);
    // Whichever bound bites first: the width the well gives the mark, or the
    // proportion of its height the mark is allowed to take.
    let cap = ((w - 28) as f32 / mark_w).min(h as f32 * 0.58).max(1.0);
    let mut mask = Mask::new(w, h);
    rasterise(
        &mut mask,
        &quads,
        ((w as f32) - mark_w * cap) / 2.0,
        ((h as f32) - cap) / 2.0,
        cap,
    );

    let ground = th.chrome;
    let face = th.accent_hi;
    let hi = th.accent_hi.shade(0.45);
    let lo = th.accent_hi.shade(-0.55);
    let mut buf = Buffer::new(w as u32, h as u32);
    {
        let mut fonts = FontBank::new();
        let mut s = RasterSurface::new(&mut buf, &mut fonts, 1.0);
        s.fill(Rect::new(0, 0, w, h), ground);
        let stroke_px = (STROKE * cap).round() as i32;
        emboss(
            &mut s,
            &mask,
            face,
            hi,
            lo,
            if stroke_px >= BEVEL_MIN_STROKE {
                (stroke_px / 4).max(1)
            } else {
                0
            },
            true,
        );
    }

    // Back to indices. The palette is the four colours above and nothing else,
    // so an exact match is always found; a pixel that somehow is not one of
    // them takes the ground rather than being invented, which would be a
    // colour in the picture that is in no palette.
    let palette: Vec<Option<Color>> = vec![Some(ground), Some(face), Some(hi), Some(lo)];
    let want: Vec<u32> = [ground, face, hi, lo].iter().map(|c| c.0).collect();
    let pixels: Vec<u8> = buf
        .px
        .iter()
        .map(|p| want.iter().position(|c| c == p).unwrap_or(0) as u8)
        .collect();
    IndexedImage::new(w as usize, h as usize, pixels, palette)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The picture is the right size, uses the four colours it says it does,
    /// and has the mark in it.
    ///
    /// "Has the mark in it" is the assertion worth having and the hard one to
    /// write: what it comes to is that a good many pixels are the face colour
    /// and that they are not all in one row or column, which a blank, a solid
    /// fill and a single rule would each fail.
    #[test]
    fn the_sidebar_wordmark_is_drawn_and_is_four_colours() {
        let th = Theme::default();
        let img = image(&th, 162, 52);
        assert_eq!((img.w, img.h), (162, 52));
        assert_eq!(img.palette.len(), 4);
        assert!(img.pixels.iter().all(|&i| (i as usize) < 4), "an index with no colour");

        let face = img.pixels.iter().filter(|&&i| i == 1).count();
        assert!(face > 200, "only {face} pixels of wordmark in a 162x52 well");
        assert!(face < 162 * 52 / 2, "{face} pixels is not a wordmark, it is a fill");

        // Spread over both axes: three letters across, one cap tall.
        let rows: Vec<usize> = (0..img.h)
            .filter(|y| (0..img.w).any(|x| img.pixels[y * img.w + x] == 1))
            .collect();
        let cols: Vec<usize> = (0..img.w)
            .filter(|x| (0..img.h).any(|y| img.pixels[y * img.w + x] == 1))
            .collect();
        assert!(rows.len() > 12, "the mark is {} rows tall", rows.len());
        assert!(cols.len() > 60, "the mark is {} columns wide", cols.len());
        // Centred, to within a couple of pixels either way.
        let left = cols.first().copied().unwrap_or(0);
        let right = img.w - 1 - cols.last().copied().unwrap_or(0);
        assert!(left.abs_diff(right) <= 4, "{left} px left, {right} px right");
        let top = rows.first().copied().unwrap_or(0);
        let bottom = img.h - 1 - rows.last().copied().unwrap_or(0);
        assert!(top.abs_diff(bottom) <= 4, "{top} px above, {bottom} px below");
    }

    /// It survives a size nothing was designed for, which is what a resized
    /// sidebar or a future theme would hand it.
    #[test]
    fn a_small_or_odd_well_still_produces_a_picture() {
        let th = Theme::default();
        for (w, h) in [(162, 52), (60, 20), (40, 12), (1, 1), (300, 90)] {
            let img = image(&th, w, h);
            assert_eq!((img.w, img.h), (w as usize, h as usize), "{w}x{h}");
            assert_eq!(img.pixels.len(), (w * h) as usize);
        }
    }
}
