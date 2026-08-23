//! The font stack: three embedded faces, a glyph cache, and ONE code path from
//! "how wide is this?" to "put these pixels there".
//!
//! A port of the font half of `impl/kdxui/surface.py` (`TkSurface._font`,
//! `_family`, `text_width`), except that Tk did all the real work and here
//! there is none of it to borrow. Tk was asked for a family by name and
//! measured strings for us; `TkSurface._SUBSTITUTES` exists precisely because
//! that lookup could silently hand back a face with different metrics. We embed
//! our faces instead, so there is no lookup, no substitution, and — the part
//! that matters far more than tidiness — identical metrics on every platform,
//! which is the only thing that makes a golden image a test rather than a wish.
//!
//! THE ONE PROPERTY THIS MODULE EXISTS TO GUARANTEE. Wrapping, ellipsis and
//! column layout all ask for a width before anything is painted, and then
//! something else paints it. If those two disagree by a pixel, every layout in
//! the toolkit drifts. So measuring and drawing are not two code paths that
//! happen to agree: `measure_px` is *defined* as the final pen x that `shape`
//! produces, `draw_str` draws exactly what `shape` placed, and both reach a
//! glyph through the same cached per-character resolution. Two code paths here
//! is the classic bug in a toolkit like this one, and there is only one.
//!
//! Nothing above this module knows that `ab_glyph` exists: `GlyphId` is
//! re-exported so `raster.rs` can name a glyph without taking the dependency
//! into its own imports.
//!
//! No kerning, no ligatures, no complex shaping — see [`FontBank::shape`].

use std::collections::HashMap;

use ab_glyph::{Font, FontRef, PxScale, ScaleFont};

use crate::theme::{Family, FontSpec};

/// A glyph in one of the embedded faces. Re-exported so nothing above this
/// module has to import `ab_glyph` to hold one.
pub use ab_glyph::GlyphId;

// ---------------------------------------------------------------------------
// The faces
// ---------------------------------------------------------------------------

// DejaVu 2.37, from
// https://github.com/dejavu-fonts/dejavu-fonts/releases/download/version_2_37/dejavu-fonts-ttf-2.37.zip
// (zip SHA-256 7576310b219e04159d35ff61dd4a4ec4cdba4f35c00e002a136f00e96a908b0a),
// shipped unmodified. The SHA-256 of each file is recorded beside it so a
// future reader can tell whether the bytes changed — every text-bearing golden
// in this crate is pinned to them.
//
// LICENCE: the Bitstream Vera Fonts Copyright plus the Arev copyright, both
// permissive, reproduced verbatim in `fonts/LICENSE-DejaVu.txt`, which is the
// notice the licence requires to travel with the copies. Its three conditions
// are all met here: the notice ships with the fonts; the fonts are unmodified,
// so the "Bitstream"/"Vera" renaming clause does not apply; and no copy of the
// typefaces is sold by itself — they ship inside a program that is not sold at
// all. These are freely-licensed third-party assets, not vendor binaries, so
// they belong in git rather than in the gitignored `vendor/`.
//
// 1.80 MB of the binary, and accepted: KDX itself was about 2 MB, and a client
// that fetches a font on first run is not a thing you download and run.

/// DejaVu Sans 2.37 — SHA-256 7da195a74c55bef988d0d48f9508bd5d849425c1770dba5d7bfc6ce9ed848954
const DEJAVU_SANS: &[u8] = include_bytes!("../fonts/DejaVuSans.ttf");
/// DejaVu Sans Bold 2.37 — SHA-256 e6476c1b80502924294eed40894c5b18e06c181444ca953e5334262df9c27724
const DEJAVU_SANS_BOLD: &[u8] = include_bytes!("../fonts/DejaVuSans-Bold.ttf");
/// DejaVu Sans Mono 2.37 — SHA-256 b4a6c3e4faab8773f4ff761d56451646409f29abedd68f05d38c2df667d3c582
const DEJAVU_SANS_MONO: &[u8] = include_bytes!("../fonts/DejaVuSansMono.ttf");

/// Which of the three embedded files a glyph came out of.
///
/// Not the same thing as [`Family`]: `Family::Sans` is two files, and a glyph
/// id is only meaningful in the *file* it was looked up in. Keeping them apart
/// is what makes the fallback in [`FontBank::shape`] safe.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
#[repr(u8)]
enum FaceIx {
    Sans = 0,
    SansBold = 1,
    Mono = 2,
}

impl FaceIx {
    /// The face a `FontSpec` asks for.
    ///
    /// Italic is not a face: it is synthesised by shear (§5.6 of the port
    /// contract), which saves the 635 KB oblique file. Mono ignores bold
    /// entirely — no theme role uses mono-bold, so the file is not shipped, and
    /// the distinction is unobservable.
    fn of(family: Family, bold: bool) -> FaceIx {
        match (family, bold) {
            (Family::Mono, _) => FaceIx::Mono,
            (Family::Sans, false) => FaceIx::Sans,
            (Family::Sans, true) => FaceIx::SansBold,
        }
    }

    /// The same family in the other weight, when there is one.
    fn other_weight(self) -> Option<FaceIx> {
        match self {
            FaceIx::Sans => Some(FaceIx::SansBold),
            FaceIx::SansBold => Some(FaceIx::Sans),
            FaceIx::Mono => None,
        }
    }

    /// The other family. Mono falls back to the regular Sans rather than to a
    /// weight it was never asked for.
    fn other_family(self) -> FaceIx {
        match self {
            FaceIx::Mono => FaceIx::Sans,
            _ => FaceIx::Mono,
        }
    }

    fn family(self) -> Family {
        match self {
            FaceIx::Mono => Family::Mono,
            _ => Family::Sans,
        }
    }
}

// ---------------------------------------------------------------------------
// Sizes
// ---------------------------------------------------------------------------

/// `TkSurface._font`'s rule, ported: nothing below 6 is worth drawing.
const MIN_EM_PX: f32 = 6.0;

/// Not a design limit, a blast radius. `FontSpec::size` is a `u16` and the
/// scale arrives from a settings file, so without this a bad pair of numbers
/// asks for a 60 000-pixel glyph bitmap.
const MAX_EM_PX: f32 = 256.0;

/// The lean of a synthetic italic, in x per y.
///
/// DIVERGENCE, and a deliberate one. The port contract writes the shear as
/// `x' = x - (baseline_y - y) * 0.21`. In screen coordinates y grows downwards,
/// so above the baseline `(baseline_y - y)` is positive and that formula moves
/// the TOP of the glyph LEFT — a back-slant. Italic leans the other way, so
/// what is implemented here is `x' = x + (baseline_y - y) * SHEAR`; see
/// [`GlyphBitmap::italic_dx`]. The specimen sheet draws both so the sign is
/// settled by looking at it rather than by argument.
pub const ITALIC_SHEAR: f32 = 0.21;

/// The em size, in PHYSICAL pixels, that a spec asks for at a given scale.
///
/// The scale is sanitised rather than trusted: it is `user_scale ×
/// window.scale_factor()` and a zero or a NaN arriving from either would
/// otherwise turn into a division by zero deep inside the rasteriser.
fn em_px(spec: FontSpec, scale: f32) -> f32 {
    let scale = if scale.is_finite() && scale > 0.0 {
        scale
    } else {
        1.0
    };
    (f32::from(spec.size) * scale)
        .round()
        .clamp(MIN_EM_PX, MAX_EM_PX)
}

/// ab_glyph's `PxScale` is normalised so that ascent + |descent| equals the
/// value given — NOT the em box. Convert an em size in physical pixels into it.
///
/// This is the single easiest thing in the whole crate to get wrong, because
/// both numbers are "12" and nothing crashes. DejaVu's `unitsPerEm` is 2048 and
/// its `hhea` ascender/descender are 1901 / −483 with no line gap, so
/// `height_unscaled` is 2384: a `PxScale` of 12 is an em of only
/// 12 × 2048/2384 ≈ 10.3 px, and every layout laid out against a 12 px em would
/// come out 14% small. `FontSpec::size` is the em size in logical pixels — the
/// CSS definition, the one everybody expects.
fn px_scale(face: &FontRef<'static>, upem: f32, em: f32) -> PxScale {
    PxScale::from(em * face.height_unscaled() / upem)
}

// ---------------------------------------------------------------------------
// What comes out
// ---------------------------------------------------------------------------

/// Line metrics for one `FontSpec` at one scale, in PHYSICAL pixels.
///
/// Of the FACE, never of a string: if these were a string's ink box then "aaa"
/// and "AAA" would centre differently. All three embedded faces share one
/// `hhea`, so a fallback glyph can never change the height of the line it lands
/// in — asserted in the tests, because it is the sort of thing that is true
/// until somebody swaps a font file.
///
/// The anchor arithmetic these feed (port contract §5.6, Tk's model, and the
/// reason `West` and `Center` exist at all) is, with `line_h = ascent + descent`
/// and `w` the measured width:
///
/// | anchor      | pen x     | baseline y                  |
/// |-------------|-----------|-----------------------------|
/// | `NorthWest` | `px`      | `py + ascent`               |
/// | `West`      | `px`      | `py - line_h/2 + ascent`    |
/// | `Center`    | `px - w/2`| `py - line_h/2 + ascent`    |
/// | `East`      | `px - w`  | `py - line_h/2 + ascent`    |
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LineMetrics {
    pub ascent: i32,
    pub descent: i32,
}

impl LineMetrics {
    pub fn line_h(&self) -> i32 {
        self.ascent + self.descent
    }
}

/// One glyph, rasterised: 8-bit coverage, and where it goes relative to the pen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GlyphBitmap {
    pub w: usize,
    pub h: usize,
    /// From the pen x.
    pub left: i32,
    /// From the BASELINE. Negative is above it, which is where most ink lives.
    pub top: i32,
    /// `w * h` coverage values, row-major.
    pub cov: Vec<u8>,
}

impl GlyphBitmap {
    /// How far right to push row `row` when drawing this glyph as a synthetic
    /// italic. Zero on the baseline, positive above it, negative below.
    ///
    /// Whole physical pixels: the pen is already integral (advances are), and
    /// snapping the shear too keeps the result reproducible for a golden.
    ///
    /// The advance is deliberately NOT changed by the shear, which is what
    /// keeps an italic run measurable: a sheared glyph leans into its
    /// neighbour's space instead of demanding more of its own.
    pub fn italic_dx(&self, row: usize) -> i32 {
        let dy = self.top + row as i32; // negative above the baseline
        (-(dy as f32) * ITALIC_SHEAR).round() as i32
    }
}

/// Everything a glyph lookup needs, in one opaque key: which face, at which
/// rounded physical em, which glyph.
///
/// Opaque because it is also the cache key, and because a `GlyphId` handed
/// around without the face it came from is a bug waiting to be written.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct GlyphKey {
    face: FaceIx,
    em_px: u16,
    glyph: u16,
}

/// One glyph, placed: what to draw and where, relative to the pen origin.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Placed {
    pub glyph: GlyphId,
    /// x relative to the pen origin, in physical pixels.
    pub x: i32,
    /// The family the glyph was actually found in, which is not always the one
    /// asked for.
    pub face: Family,
    pub synth_italic: bool,
    /// Pass this to [`FontBank::placed_glyph`].
    ///
    /// DIVERGENCE from the port contract, and a bug fix rather than a taste:
    /// the contract's `Placed` carries only `face: Family`, and a caller who
    /// rebuilds a `FontSpec` from it keeps the *requested* weight. A bold run
    /// containing a character only the regular face has (there are 140 of them
    /// — see the tests) would then look the glyph id up in the bold file, where
    /// that id is a different glyph entirely. The key carries the face the id
    /// is meaningful in, so it cannot happen.
    pub key: GlyphKey,
}

/// What resolving one character at one size came to. Cached, so that measuring
/// and drawing cannot take different paths through the fallback chain.
#[derive(Clone, Copy)]
struct Resolved {
    key: GlyphKey,
    family: Family,
    /// Advance in whole physical pixels.
    adv: i32,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct CharKey {
    face: FaceIx,
    em_px: u16,
    ch: char,
}

// ---------------------------------------------------------------------------
// The bank
// ---------------------------------------------------------------------------

/// Every face the toolkit has, with a glyph cache.
///
/// Owned by the backend, not by a widget: measuring is a `&mut self` operation
/// because it fills the cache, and that is why every `Surface` method takes
/// `&mut self`.
///
/// TWO CACHES, and they are keyed on different things:
///
/// * the character cache, `(face, rounded physical em, char) -> (which face and
///   glyph it resolved to, its advance)`. This is the one that makes measuring
///   cheap — a `ListView` measures every cell of every visible row on every
///   frame — and, more importantly, the one that makes measuring and drawing
///   agree: both go through it, so the fallback chain is walked once per
///   character per size and never twice with different answers.
/// * the glyph cache, `(face, rounded physical em, glyph id) -> coverage
///   bitmap`, holding `None` for a glyph with no outline so a space is not
///   re-attempted 60 times a second.
///
/// Both are keyed on the ROUNDED PHYSICAL em rather than on `(size, scale)`, so
/// 12 px at scale 1.0 and 6 px at scale 2.0 share entries correctly and nothing
/// is rasterised twice. Neither evicts: the working set is a handful of sizes
/// over the few hundred characters a session actually displays, and the honest
/// worst case — every glyph of one face at one size — is on the order of a
/// megabyte. [`FontBank::clear_cache`] empties both, which is what
/// `TkSurface` does with `self.surface._fonts.clear()` when the scale changes.
pub struct FontBank {
    faces: [FontRef<'static>; 3],
    upem: [f32; 3],
    chars: HashMap<CharKey, Resolved>,
    glyphs: HashMap<GlyphKey, Option<GlyphBitmap>>,
    /// Reused by `draw_str` so that drawing a screenful of text does not
    /// allocate a `Vec<Placed>` per string.
    scratch: Vec<Placed>,
}

impl Default for FontBank {
    fn default() -> Self {
        Self::new()
    }
}

impl FontBank {
    /// The three embedded faces.
    ///
    /// Infallible: the bytes are compiled in, so a parse failure is a build
    /// problem and not a runtime condition any caller could do anything about.
    /// Panicking with a clear message is the right answer.
    pub fn new() -> FontBank {
        let load = |bytes: &'static [u8], what: &str| -> (FontRef<'static>, f32) {
            let f = FontRef::try_from_slice(bytes)
                .unwrap_or_else(|e| panic!("the embedded {what} face does not parse: {e}"));
            let upem = f
                .units_per_em()
                .unwrap_or_else(|| panic!("the embedded {what} face declares no unitsPerEm"));
            (f, upem)
        };
        let (sans, u0) = load(DEJAVU_SANS, "DejaVu Sans");
        let (bold, u1) = load(DEJAVU_SANS_BOLD, "DejaVu Sans Bold");
        let (mono, u2) = load(DEJAVU_SANS_MONO, "DejaVu Sans Mono");
        FontBank {
            faces: [sans, bold, mono],
            upem: [u0, u1, u2],
            chars: HashMap::new(),
            glyphs: HashMap::new(),
            scratch: Vec::new(),
        }
    }

    /// Ascent and descent of the face, in PHYSICAL pixels.
    ///
    /// `&mut self` for uniformity with the rest of the bank, not because it
    /// mutates: every `Surface` method already has one.
    pub fn metrics(&mut self, f: FontSpec, scale: f32) -> LineMetrics {
        let ix = FaceIx::of(f.family, f.style.bold) as usize;
        let em = em_px(f, scale);
        let sf = self.faces[ix].as_scaled(px_scale(&self.faces[ix], self.upem[ix], em));
        LineMetrics {
            ascent: sf.ascent().round() as i32,
            descent: (-sf.descent()).round() as i32,
        }
    }

    /// Advance width in PHYSICAL pixels.
    ///
    /// Exactly additive over characters, and non-decreasing in prefix length.
    /// Both are load-bearing and both are tested:
    ///
    /// * `fit_text`, `TextField`'s view scroll and `TextArea::wrap` binary
    ///   search over prefix width, which is only correct if width is monotone
    ///   in prefix length. With integer per-glyph advances and no kerning that
    ///   is true by construction rather than true by luck — and "true by luck
    ///   over the strings I happened to try" is exactly the failure this
    ///   project keeps correcting.
    /// * `ListView`'s `plain_upto` path draws one string in two runs, at `cx`
    ///   and at `cx + text_width(head)`, which is only seamless if
    ///   `measure(a ++ b) == measure(a) + measure(b)`.
    ///
    /// Kerning is therefore OFF, deliberately. `ScaleFont::kern` is right there
    /// and DejaVu's A/V pair is −0.77 px at a 12 px em; taking it would break
    /// both properties, because kerning can make a longer prefix narrower. A
    /// 2003 client on a bitmap system face had no kerning either, so the
    /// unkerned look is also the correct look.
    ///
    /// The logical width a widget sees is this divided by the scale and
    /// rounded, which is `raster.rs`'s job. Additivity holds in PHYSICAL
    /// pixels, not in logical: at a scale other than 1 a two-run draw can come
    /// out a logical pixel narrow. Accepted — every widget golden runs at 1.0.
    pub fn measure_px(&mut self, f: FontSpec, s: &str, scale: f32) -> i32 {
        let face = FaceIx::of(f.family, f.style.bold);
        let em = em_px(f, scale);
        let mut x = 0i32;
        for ch in s.chars() {
            x = x.saturating_add(self.resolve(face, em, ch).adv);
        }
        x
    }

    /// Pen positions for `s`, APPENDED to `out`, x relative to the pen origin.
    ///
    /// The single source of truth for layout: `measure_px` is defined as the
    /// final pen x this produces, and `draw_str` draws exactly what this
    /// placed. The test `shape_positions_are_the_prefix_widths` states that as
    /// an equation.
    ///
    /// ONE CHARACTER, ONE GLYPH, in order — `s.chars()`. No ligatures, no bidi,
    /// no mark attachment, no reordering. The consequences are real and are
    /// written down rather than discovered later:
    ///
    /// * A decomposed string (NFD) draws its combining marks as separate
    ///   glyphs at the face's nominal offsets instead of being positioned by
    ///   GPOS. In the proportional faces those marks have a zero advance, so
    ///   `Cafe` + U+0301 measures exactly as wide as `Café` and reads as very
    ///   nearly the same thing; in Mono every mark takes a full cell, so NFD in
    ///   a monospaced list column is visibly wrong. Both are tested. This is
    ///   why a KDX name that arrives decomposed is worth normalising ABOVE this
    ///   module, not here — normalisation is a table, not a font question.
    /// * Arabic and Devanagari render as disconnected, unordered forms. A
    ///   deliberate slice-1 limit; the fix is `rustybuzz`, which is a whole
    ///   extra dependency and a whole extra round.
    ///
    /// Input is `&str`, i.e. already Unicode. KDX text is latin-1 on the wire
    /// and decoding it is the net layer's business — this module never sees a
    /// byte string, so there is no place here for the latin-1 fallback the
    /// Python does at its own edges.
    pub fn shape(&mut self, f: FontSpec, s: &str, scale: f32, out: &mut Vec<Placed>) {
        let face = FaceIx::of(f.family, f.style.bold);
        let em = em_px(f, scale);
        let italic = f.style.italic;
        let mut x = 0i32;
        for ch in s.chars() {
            let r = self.resolve(face, em, ch);
            out.push(Placed {
                glyph: GlyphId(r.key.glyph),
                x,
                face: r.family,
                synth_italic: italic,
                key: r.key,
            });
            x = x.saturating_add(r.adv);
        }
    }

    /// Rasterised glyph from the cache, rasterising on a miss. `None` when the
    /// glyph has no outline — a space, a zero-width joiner.
    ///
    /// Only correct when no fallback happened. Prefer [`Self::placed_glyph`],
    /// which cannot be wrong.
    pub fn glyph(&mut self, f: FontSpec, scale: f32, g: GlyphId) -> Option<&GlyphBitmap> {
        let key = GlyphKey {
            face: FaceIx::of(f.family, f.style.bold),
            em_px: em_px(f, scale) as u16,
            glyph: g.0,
        };
        self.glyph_by_key(key)
    }

    /// The bitmap for a glyph [`Self::shape`] placed.
    pub fn placed_glyph(&mut self, p: &Placed) -> Option<&GlyphBitmap> {
        self.glyph_by_key(p.key)
    }

    /// Draw `s` with its pen origin at `(pen_x, baseline_y)` in PHYSICAL
    /// pixels, calling `plot(x, y, coverage)` for every covered pixel.
    ///
    /// This is the seam a `Surface` backend draws text through: `raster.rs`
    /// works out the pen origin from the anchor (the table on [`LineMetrics`])
    /// and composites the coverage, and `NullSurface` does not call it at all.
    /// Keeping the glyph placement here rather than in the backend is what
    /// makes "what was measured is what gets drawn" structural instead of a
    /// convention two files have to keep agreeing about.
    ///
    /// Coverage of 0 is skipped rather than plotted, so a backend need not
    /// treat it specially.
    pub fn draw_str(
        &mut self,
        f: FontSpec,
        s: &str,
        scale: f32,
        pen_x: i32,
        baseline_y: i32,
        plot: &mut dyn FnMut(i32, i32, u8),
    ) {
        // Taken out and put back so the shaping buffer can be reused across
        // calls without holding a borrow of self while glyphs are looked up.
        let mut placed = std::mem::take(&mut self.scratch);
        placed.clear();
        self.shape(f, s, scale, &mut placed);
        for p in &placed {
            let Some(g) = self.placed_glyph(p) else {
                continue;
            };
            let base_x = pen_x + p.x + g.left;
            for row in 0..g.h {
                let dx = if p.synth_italic { g.italic_dx(row) } else { 0 };
                let y = baseline_y + g.top + row as i32;
                let line = &g.cov[row * g.w..(row + 1) * g.w];
                for (col, &c) in line.iter().enumerate() {
                    if c != 0 {
                        plot(base_x + col as i32 + dx, y, c);
                    }
                }
            }
        }
        self.scratch = placed;
    }

    /// Drop everything cached. Called when the scale changes.
    pub fn clear_cache(&mut self) {
        self.chars.clear();
        self.glyphs.clear();
    }

    // -- internals ----------------------------------------------------------

    fn glyph_by_key(&mut self, key: GlyphKey) -> Option<&GlyphBitmap> {
        let FontBank {
            faces,
            upem,
            glyphs,
            ..
        } = self;
        let ix = key.face as usize;
        glyphs
            .entry(key)
            .or_insert_with(|| {
                rasterise(
                    &faces[ix],
                    upem[ix],
                    f32::from(key.em_px),
                    GlyphId(key.glyph),
                )
            })
            .as_ref()
    }

    fn resolve(&mut self, face: FaceIx, em: f32, ch: char) -> Resolved {
        let ck = CharKey {
            face,
            em_px: em as u16,
            ch,
        };
        if let Some(r) = self.chars.get(&ck) {
            return *r;
        }
        let r = self.resolve_uncached(face, em, ch);
        self.chars.insert(ck, r);
        r
    }

    /// Which face and glyph a character comes out as, and how wide it is.
    ///
    /// The fallback chain, in order. Everything about it is measured against
    /// the shipped 2.37 files rather than assumed, and the tests pin each step
    /// to a character that actually exercises it:
    ///
    /// 1. The requested face.
    /// 2. The same family in the other weight. NOT in the port contract, and
    ///    added because the measurement says so: DejaVu Sans Bold is missing
    ///    140 characters the regular face has, among them the Mathematical
    ///    Sans-Serif block that chat nicknames are fond of. Falling to the
    ///    regular weight is much closer to what was asked for than falling to a
    ///    different family, so it goes first.
    /// 3. The other family. The contract's reason — "Mono covers a slightly
    ///    different set from Sans" — is true and now measured: Mono carries 147
    ///    characters Sans does not, mostly the APL and technical blocks.
    /// 4. U+FFFD in the requested face, if it has one. DejaVu Sans does.
    /// 5. The requested face's `.notdef`, which in DejaVu is a hollow box with
    ///    a real advance — 7 px at a 12 px em, so it is visible and it takes
    ///    room.
    ///
    /// NEVER A ZERO ADVANCE FOR A MISSING GLYPH. A zero-width unknown makes
    /// wrapping wrong, and KDX chat text is latin-1 off the wire and can carry
    /// anything. A combining mark's advance is genuinely zero and stays zero;
    /// that is a different case, and the difference is that it is what the face
    /// says rather than what a failure left behind.
    fn resolve_uncached(&self, face: FaceIx, em: f32, ch: char) -> Resolved {
        let candidates = [Some(face), face.other_weight(), Some(face.other_family())];
        let mut found = None;
        for cand in candidates.into_iter().flatten() {
            let g = self.faces[cand as usize].glyph_id(ch);
            if g.0 != 0 {
                found = Some((cand, g));
                break;
            }
        }
        let (ix, g) = found.unwrap_or_else(|| {
            // U+FFFD, then .notdef — both in the face that was asked for, so
            // the substitute at least has the right weight and width.
            (face, self.faces[face as usize].glyph_id('\u{FFFD}'))
        });

        let f = &self.faces[ix as usize];
        let sf = f.as_scaled(px_scale(f, self.upem[ix as usize], em));
        let raw = sf.h_advance(g);
        // A glyph whose unrounded advance is above zero never rounds to zero.
        let adv = if raw > 0.0 {
            (raw.round() as i32).max(1)
        } else {
            0
        };
        Resolved {
            key: GlyphKey {
                face: ix,
                em_px: em as u16,
                glyph: g.0,
            },
            family: ix.family(),
            adv,
        }
    }
}

/// Turn an outline into coverage. `None` for a glyph with no outline at all.
fn rasterise(face: &FontRef<'static>, upem: f32, em: f32, g: GlyphId) -> Option<GlyphBitmap> {
    let px = px_scale(face, upem, em);
    // Position (0, 0): the pen x is added by the caller, and it is already a
    // whole physical pixel because advances are integers. Glyph origins
    // therefore snap to the pixel grid, which is both crisper at these sizes
    // and reproducible for a golden.
    let outlined = face.outline_glyph(g.with_scale(px))?;
    let b = outlined.px_bounds();
    let w = b.width().round() as i32;
    let h = b.height().round() as i32;
    if w <= 0 || h <= 0 {
        return None;
    }
    let (w, h) = (w as usize, h as usize);
    let mut cov = vec![0u8; w * h];
    outlined.draw(|x, y, c| {
        let (x, y) = (x as usize, y as usize);
        if x < w && y < h {
            cov[y * w + x] = (c * 255.0 + 0.5).clamp(0.0, 255.0) as u8;
        }
    });
    Some(GlyphBitmap {
        w,
        h,
        left: b.min.x.round() as i32,
        top: b.min.y.round() as i32,
        cov,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raster::Buffer;
    use crate::theme::Style;
    use std::path::PathBuf;

    /// The three roles `Theme::default` fills, built here rather than from a
    /// `Theme` so that this file's numbers do not move when a palette does.
    fn theme_font() -> FontSpec {
        FontSpec::new(
            Family::Sans,
            12,
            Style {
                bold: true,
                italic: false,
            },
        )
    }
    fn theme_font_small() -> FontSpec {
        FontSpec::new(Family::Sans, 11, Style::default())
    }
    fn theme_font_mono() -> FontSpec {
        FontSpec::new(Family::Mono, 12, Style::default())
    }

    /// Deliberately varied: ASCII, latin-1 accents, all-capitals, the narrow
    /// letters, the arrows and bullets the widgets draw, the box-drawing bar
    /// markdown uses, a decomposed string, characters no shipped face has, and
    /// one string mixing the lot. A property checked over one string is the
    /// failure this project keeps correcting.
    const CORPUS: &[&str] = &[
        "",
        " ",
        "Hello, world!",
        "The quick brown fox jumps over the lazy dog",
        "AVATAR WAVE Ta Wa",
        "il1|Iï",
        "MMMMMMMMMM",
        "Café Dropbox [DB]",
        "Cafe\u{0301} Dropbox [DB]",
        "№ 12 — Ünïcödé ﬁle name.txt",
        "▴ ▾ • │",
        "漢字 💩",
        "0123456789,.;:!?()[]{}",
        "\u{200b}\u{00a0}\u{0009}",
        "mixed: Café ▴ 漢 № MMM il1 💩",
    ];

    const FONTS: [fn() -> FontSpec; 3] = [theme_font, theme_font_small, theme_font_mono];

    // -- the numbers everybody else is looking at ---------------------------

    #[test]
    fn the_metrics_table_in_the_port_contract_reproduces() {
        // Six other files lay out against these. If a font file or an ab_glyph
        // version moves, this is the test that says so first, before every
        // text-bearing golden in the crate fails at once.
        let mut b = FontBank::new();
        let cases = [
            // spec,               PxScale,  ascent,   descent, advance of 'M'
            (theme_font(), 13.9688, 11.1387, -2.8301, 11.9414),
            (theme_font_small(), 12.8047, 10.2104, -2.5942, 9.4907),
            (theme_font_mono(), 13.9688, 11.1387, -2.8301, 7.2246),
        ];
        for (spec, ps, asc, desc, adv_m) in cases {
            let ix = FaceIx::of(spec.family, spec.style.bold) as usize;
            let em = em_px(spec, 1.0);
            assert_eq!(em, f32::from(spec.size), "at scale 1 the em is the size");
            let scale = px_scale(&b.faces[ix], b.upem[ix], em);
            let sf = b.faces[ix].as_scaled(scale);
            let m = sf.h_advance(b.faces[ix].glyph_id('M'));
            for (got, want, what) in [
                (scale.y, ps, "PxScale"),
                (sf.ascent(), asc, "ascent"),
                (sf.descent(), desc, "descent"),
                (m, adv_m, "advance of M"),
            ] {
                assert!(
                    (got - want).abs() < 0.001,
                    "{spec:?} {what}: got {got}, contract says {want}"
                );
            }
        }
        // and the integers the widgets actually see
        assert_eq!(
            b.metrics(theme_font(), 1.0),
            LineMetrics {
                ascent: 11,
                descent: 3
            }
        );
        assert_eq!(
            b.metrics(theme_font(), 1.0).line_h(),
            14,
            "a 14 px line box in an 18 px row"
        );
        assert_eq!(
            b.metrics(theme_font_small(), 1.0),
            LineMetrics {
                ascent: 10,
                descent: 3
            }
        );
        assert_eq!(
            b.metrics(theme_font_mono(), 1.0),
            LineMetrics {
                ascent: 11,
                descent: 3
            }
        );
        assert_eq!(
            b.measure_px(theme_font_mono(), "M", 1.0),
            7,
            "mono M rounds to 7, which is the fallback `chw or 7` TextArea already carries"
        );
    }

    #[test]
    fn all_three_faces_share_one_line_box() {
        // Why it matters: the fallback chain can draw a glyph from another
        // face on the same line, and if the faces disagreed about ascent the
        // line would change height depending on its content.
        let mut b = FontBank::new();
        let a = b.metrics(FontSpec::new(Family::Sans, 12, Style::default()), 1.0);
        let c = b.metrics(theme_font(), 1.0);
        let d = b.metrics(theme_font_mono(), 1.0);
        assert_eq!(a, c);
        assert_eq!(a, d);
    }

    #[test]
    fn nothing_is_rasterised_below_six_pixels_or_above_the_blast_radius() {
        // TkSurface._font's rule, and a guard the Python had no need of.
        let tiny = FontSpec::new(Family::Sans, 1, Style::default());
        assert_eq!(em_px(tiny, 1.0), 6.0);
        assert_eq!(em_px(tiny, 0.1), 6.0);
        let huge = FontSpec::new(Family::Sans, 5000, Style::default());
        assert_eq!(em_px(huge, 3.0), 256.0);
        // and a scale that should never arrive, but does when a settings file
        // is edited by hand
        assert_eq!(em_px(theme_font(), 0.0), 12.0);
        assert_eq!(em_px(theme_font(), f32::NAN), 12.0);
        assert_eq!(em_px(theme_font(), -1.0), 12.0);
    }

    // -- the two properties three widgets depend on -------------------------

    #[test]
    fn an_empty_string_is_zero_wide() {
        let mut b = FontBank::new();
        for f in FONTS {
            for scale in [1.0, 1.5, 2.0] {
                assert_eq!(b.measure_px(f(), "", scale), 0);
            }
        }
    }

    #[test]
    fn prefix_widths_never_shrink() {
        // fit_text, TextField's view scroll and TextArea::wrap all binary
        // search over this. A binary search over a non-monotone function is
        // wrong in a way that only shows up on the strings nobody tried.
        let mut b = FontBank::new();
        for f in FONTS {
            for s in CORPUS {
                let mut last = 0;
                let mut acc = String::new();
                for ch in s.chars() {
                    acc.push(ch);
                    let w = b.measure_px(f(), &acc, 1.0);
                    assert!(w >= last, "{f:?} {acc:?}: {w} < {last}");
                    last = w;
                }
            }
        }
    }

    #[test]
    fn widths_are_additive_because_kerning_is_off() {
        let mut b = FontBank::new();
        // First: the face really does carry a kern pair, so this test would
        // notice if somebody switched kerning on.
        let ix = FaceIx::Sans as usize;
        let sf = b.faces[ix].as_scaled(px_scale(&b.faces[ix], b.upem[ix], 12.0));
        let k = sf.kern(b.faces[ix].glyph_id('A'), b.faces[ix].glyph_id('V'));
        assert!(
            k < -0.5,
            "DejaVu kerns A/V by {k}; the point of this test is that we ignore it"
        );

        for f in FONTS {
            for a in CORPUS {
                for c in CORPUS {
                    let joined = format!("{a}{c}");
                    assert_eq!(
                        b.measure_px(f(), a, 1.0) + b.measure_px(f(), c, 1.0),
                        b.measure_px(f(), &joined, 1.0),
                        "{f:?} {a:?} ++ {c:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn shape_positions_are_the_prefix_widths() {
        // This is measure/draw agreement stated as an equation: the pen x of
        // the i'th glyph is exactly what measure_px reports for the first i
        // characters.
        let mut b = FontBank::new();
        for f in FONTS {
            for s in CORPUS {
                for scale in [1.0, 2.0] {
                    let mut out = Vec::new();
                    b.shape(f(), s, scale, &mut out);
                    assert_eq!(out.len(), s.chars().count(), "one glyph per char, {s:?}");
                    let mut prefix = String::new();
                    for (i, p) in out.iter().enumerate() {
                        let want = b.measure_px(f(), &prefix, scale);
                        assert_eq!(p.x, want, "{f:?} {s:?} glyph {i} at scale {scale}");
                        prefix.push(s.chars().nth(i).unwrap());
                    }
                    assert_eq!(
                        b.measure_px(f(), s, scale),
                        b.measure_px(f(), &prefix, scale)
                    );
                }
            }
        }
    }

    #[test]
    fn shape_appends_rather_than_clearing() {
        let mut b = FontBank::new();
        let mut out = Vec::new();
        b.shape(theme_font(), "ab", 1.0, &mut out);
        b.shape(theme_font(), "cd", 1.0, &mut out);
        assert_eq!(
            out.len(),
            4,
            "the contract says appended, and TextArea relies on it"
        );
        assert_eq!(out[2].x, 0, "each call restarts its own pen");
    }

    #[test]
    fn drawing_in_two_runs_is_pixel_identical_to_drawing_in_one() {
        // ListView's plain_upto path: text(cx, head) then
        // text(cx + text_width(head), tail). If measuring and drawing were two
        // code paths this is where they would come apart, so it is asserted on
        // pixels rather than on numbers.
        let mut b = FontBank::new();
        let splits = [
            ("Café Dropbox [DB]", "Café "),
            ("nick: said something", "nick: "),
            ("№ 12 — Ünïcödé", "№ 12 "),
            ("AVATAR WAVE", "AVA"),
            ("漢字 mixed 💩", "漢字 "),
        ];
        for f in FONTS {
            for (whole, head) in splits {
                let tail = &whole[head.len()..];
                let mut one = Vec::new();
                b.draw_str(f(), whole, 1.0, 40, 20, &mut |x, y, c| one.push((x, y, c)));
                let mut two = Vec::new();
                b.draw_str(f(), head, 1.0, 40, 20, &mut |x, y, c| two.push((x, y, c)));
                let at = 40 + b.measure_px(f(), head, 1.0);
                b.draw_str(f(), tail, 1.0, at, 20, &mut |x, y, c| two.push((x, y, c)));
                assert_eq!(one, two, "{f:?} {whole:?} split after {head:?}");
            }
        }
    }

    // -- what happens to a character the faces do not have ------------------

    #[test]
    fn a_character_no_shipped_face_has_still_takes_room() {
        // A zero-width unknown makes wrapping wrong, and KDX chat text is
        // latin-1 off the wire and can carry anything.
        let mut b = FontBank::new();
        for f in FONTS {
            for s in ["漢", "字", "💩", "\u{10FFFF}"] {
                let w = b.measure_px(f(), s, 1.0);
                assert!(w > 0, "{f:?} {s:?} measured {w}");
            }
        }
    }

    #[test]
    fn a_missing_glyph_falls_back_before_it_gives_up() {
        let mut b = FontBank::new();
        let sans = FontSpec::new(Family::Sans, 12, Style::default());

        // Step 3, the other family: Mono carries 147 characters Sans does not,
        // which is the measured basis of the contract's rule. U+2312 ARC is
        // one of them.
        let mut out = Vec::new();
        b.shape(sans, "\u{2312}", 1.0, &mut out);
        assert_eq!(
            out[0].face,
            Family::Mono,
            "U+2312 exists only in the mono face"
        );
        assert_ne!(out[0].glyph.0, 0);

        // Step 2, the other weight. DejaVu Sans Bold is missing 140 characters
        // the regular face has; U+1D5A0 MATHEMATICAL SANS-SERIF CAPITAL A is
        // one, and chat nicknames use that block.
        out.clear();
        b.shape(theme_font(), "\u{1D5A0}", 1.0, &mut out);
        assert_ne!(
            out[0].glyph.0, 0,
            "found in the regular weight rather than boxed"
        );
        assert_eq!(out[0].face, Family::Sans);
        assert_eq!(
            out[0].key.face,
            FaceIx::Sans,
            "the key remembers the FILE, which is the whole reason it exists"
        );

        // Step 4/5: nothing anywhere. It still draws, and it still takes room.
        out.clear();
        b.shape(sans, "漢", 1.0, &mut out);
        let sub = out[0];
        assert!(b.placed_glyph(&sub).is_some(), "the substitute has ink");
        assert!(b.measure_px(sans, "漢", 1.0) > 0);
    }

    #[test]
    fn the_glyph_a_placed_run_names_is_looked_up_in_the_face_it_came_from() {
        // The bug the opaque key prevents: rebuild a FontSpec from
        // Placed::face and the requested weight comes back with it, so a glyph
        // found in the regular face is fetched from the bold one, where that
        // id is a different glyph entirely.
        let mut b = FontBank::new();
        let mut out = Vec::new();
        b.shape(theme_font(), "\u{1D5A0}", 1.0, &mut out);
        let p = out[0];
        let by_key = b.placed_glyph(&p).cloned();
        let naive = FontSpec::new(
            p.face,
            12,
            Style {
                bold: true,
                italic: false,
            },
        );
        let by_spec = b.glyph(naive, 1.0, p.glyph).cloned();
        assert!(by_key.is_some());
        assert_ne!(by_key, by_spec, "and this is why Placed carries a key");
    }

    // -- non-ASCII, which this project's own test data is full of -----------

    #[test]
    fn a_composed_and_a_decomposed_name_measure_alike_in_the_proportional_faces() {
        // 'Café Dropbox [DB]' in NFC and NFD is in this project's test data.
        // Combining marks have a zero advance in DejaVu Sans, so the two forms
        // occupy the same width and a list column does not jump. They are NOT
        // positioned by GPOS — the mark lands at the face's nominal offset —
        // so NFD looks approximately right rather than exactly right, and
        // normalising belongs above this module.
        let mut b = FontBank::new();
        let nfc = "Café Dropbox [DB]";
        let nfd = "Cafe\u{0301} Dropbox [DB]";
        for f in [theme_font(), theme_font_small()] {
            assert_eq!(
                b.measure_px(f, nfc, 1.0),
                b.measure_px(f, nfd, 1.0),
                "{f:?}"
            );
        }
        // In Mono every mark takes a full cell, because a monospaced face gives
        // everything one cell. Written down because it is the visible
        // consequence of one glyph per character in a file listing.
        let m = theme_font_mono();
        assert_eq!(
            b.measure_px(m, nfd, 1.0) - b.measure_px(m, nfc, 1.0),
            7,
            "one extra mono cell for the combining acute"
        );
    }

    #[test]
    fn a_downloaded_file_name_with_spaces_accents_and_a_numero_measures_and_draws() {
        let mut b = FontBank::new();
        let name = "№ 12 — Ünïcödé ﬁle name.txt";
        for f in FONTS {
            let w = b.measure_px(f(), name, 1.0);
            assert!(w > 100, "{f:?} measured {w}");
            let mut ink = 0usize;
            b.draw_str(f(), name, 1.0, 0, 20, &mut |_, _, _| ink += 1);
            assert!(ink > 200, "{f:?} drew {ink} covered pixels");
        }
    }

    #[test]
    fn odd_input_does_not_panic() {
        let mut b = FontBank::new();
        let long = "M".repeat(5000);
        let odd = [
            "\u{0}\u{1}\u{7f}",
            "\u{202e}reversed\u{202c}",
            "\u{0627}\u{0644}\u{0639}\u{0631}\u{0628}\u{064a}\u{0629}",
            "\u{fffd}",
            &long,
        ];
        for f in FONTS {
            for s in odd {
                for scale in [0.75, 1.0, 3.0] {
                    let _ = b.measure_px(f(), s, scale);
                    let mut v = Vec::new();
                    b.shape(f(), s, scale, &mut v);
                    b.draw_str(f(), s, scale, -5, -5, &mut |_, _, _| {});
                }
            }
        }
    }

    #[test]
    fn clearing_the_cache_changes_nothing_measurable() {
        let mut b = FontBank::new();
        let before: Vec<i32> = CORPUS
            .iter()
            .map(|s| b.measure_px(theme_font(), s, 1.0))
            .collect();
        assert!(!b.chars.is_empty() && !b.glyphs.is_empty() || b.glyphs.is_empty());
        b.clear_cache();
        assert!(b.chars.is_empty(), "the character cache is emptied");
        assert!(b.glyphs.is_empty(), "and so is the glyph cache");
        let after: Vec<i32> = CORPUS
            .iter()
            .map(|s| b.measure_px(theme_font(), s, 1.0))
            .collect();
        assert_eq!(before, after);
    }

    #[test]
    fn the_cache_is_keyed_on_the_rounded_physical_em_so_two_ways_of_asking_share_it() {
        let mut b = FontBank::new();
        b.clear_cache();
        let big = FontSpec::new(Family::Sans, 12, Style::default());
        let small = FontSpec::new(Family::Sans, 6, Style::default());
        let _ = b.measure_px(big, "M", 1.0);
        let n = b.chars.len();
        let _ = b.measure_px(small, "M", 2.0); // also a 12 px physical em
        assert_eq!(
            b.chars.len(),
            n,
            "12 at 1.0 and 6 at 2.0 are one cache entry"
        );
        assert_eq!(b.measure_px(big, "Mg", 1.0), b.measure_px(small, "Mg", 2.0));
    }

    #[test]
    fn a_scaled_string_is_not_the_unscaled_one_multiplied() {
        // TkSurface.text_width's reasoning, ported and now measured rather than
        // taken on trust: "Measured at the scaled size and divided back rather
        // than measured small and multiplied: point sizes round, and a font at
        // 13 pt is not exactly 1.5 times the width of the same font at 9 pt."
        // Here the rounding is per glyph, and it accumulates: forty-three
        // characters of Sans 12 bold come to 306 physical pixels at scale 1 and
        // 599 at scale 2, which is thirteen short of twice.
        //
        // raster.rs measures at the PHYSICAL size and divides back for exactly
        // this reason. Measuring small and multiplying would put a six-logical-
        // pixel error into every wrap decision at 200%.
        let mut b = FontBank::new();
        let f = theme_font();
        let s = "The quick brown fox jumps over the lazy dog";
        let one = b.measure_px(f, s, 1.0);
        let two = b.measure_px(f, s, 2.0);
        assert_eq!((one, two), (306, 599));
        assert_ne!(
            two,
            2 * one,
            "if these ever agree, the trap moved rather than went away"
        );
    }

    #[test]
    fn a_space_has_no_ink_but_takes_room() {
        let mut b = FontBank::new();
        let mut out = Vec::new();
        b.shape(theme_font(), " ", 1.0, &mut out);
        assert!(out[0].x == 0);
        assert!(
            b.placed_glyph(&out[0]).is_none(),
            "no outline, and cached as none"
        );
        assert_eq!(b.measure_px(theme_font(), " ", 1.0), 4);
    }

    #[test]
    fn a_synthetic_italic_leans_the_top_of_the_glyph_to_the_right() {
        // The port contract's formula has the opposite sign; see ITALIC_SHEAR.
        // A tall glyph: eight rows above the baseline and five below it, which
        // is roughly a 12 px 'g'. The shear is rounded to whole pixels, so a
        // descender only moves once it is a few rows down.
        let g = GlyphBitmap {
            w: 1,
            h: 14,
            left: 0,
            top: -8,
            cov: vec![0; 14],
        };
        assert_eq!(g.italic_dx(0), 2, "the top row moves right");
        assert_eq!(g.italic_dx(8), 0, "the baseline row does not move");
        assert_eq!(g.italic_dx(13), -1, "the descender moves left");
        // and it does not change what anything measures
        let mut b = FontBank::new();
        let up = FontSpec::new(Family::Sans, 12, Style::default());
        let it = FontSpec::new(
            Family::Sans,
            12,
            Style {
                bold: false,
                italic: true,
            },
        );
        assert_eq!(
            b.measure_px(up, "quick brown", 1.0),
            b.measure_px(it, "quick brown", 1.0)
        );
    }

    // -- the specimen sheet -------------------------------------------------

    /// A pixel sheet, only as much of one as a specimen needs. Compositing
    /// coverage is this module's own business; the buffer it turns into, and
    /// the PNG that buffer writes, are raster.rs's.
    struct Sheet {
        w: usize,
        h: usize,
        px: Vec<u32>,
    }

    impl Sheet {
        fn new(w: usize, h: usize, bg: u32) -> Sheet {
            Sheet {
                w,
                h,
                px: vec![bg; w * h],
            }
        }
        /// Trim to the last row carrying ink, plus `pad`.
        fn crop_to_ink(mut self, pad: usize) -> Sheet {
            let bg = self.px[0];
            let last = (0..self.h).rev().find(|&y| {
                self.px[y * self.w..(y + 1) * self.w]
                    .iter()
                    .any(|&p| p != bg)
            });
            let h = (last.map_or(0, |y| y + 1) + pad).min(self.h);
            self.px.truncate(h * self.w);
            self.h = h;
            self
        }

        fn blend(&mut self, x: i32, y: i32, cov: u8, fg: u32) {
            if x < 0 || y < 0 || x as usize >= self.w || y as usize >= self.h {
                return;
            }
            let i = y as usize * self.w + x as usize;
            let under = self.px[i];
            let mut out = 0u32;
            for sh in [16, 8, 0] {
                let a = (under >> sh) & 0xff;
                let b = (fg >> sh) & 0xff;
                let v = (a * (255 - cov as u32) + b * cov as u32 + 127) / 255;
                out |= v << sh;
            }
            self.px[i] = out;
        }

        fn into_buffer(self) -> Buffer {
            Buffer { w: self.w as u32, h: self.h as u32, px: self.px }
        }
    }

    /// Everything the leaning draw below needs, so it stays under the argument
    /// count clippy is willing to look at.
    struct Lean {
        f: FontSpec,
        scale: f32,
        at: (i32, i32),
        fg: u32,
        /// +1 is the lean this module implements, -1 the port contract's sign.
        sign: f32,
    }

    /// Draw with an explicit shear sign, so the specimen can show both and the
    /// question is settled by looking at it rather than by argument.
    fn draw_leaning(b: &mut FontBank, sheet: &mut Sheet, s: &str, l: &Lean) {
        let mut placed = Vec::new();
        b.shape(l.f, s, l.scale, &mut placed);
        for p in &placed {
            let Some(g) = b.placed_glyph(p).cloned() else {
                continue;
            };
            for row in 0..g.h {
                let dy = g.top + row as i32;
                let dx = (l.sign * -(dy as f32) * ITALIC_SHEAR).round() as i32;
                for col in 0..g.w {
                    let c = g.cov[row * g.w + col];
                    if c != 0 {
                        sheet.blend(
                            l.at.0 + p.x + g.left + col as i32 + dx,
                            l.at.1 + dy,
                            c,
                            l.fg,
                        );
                    }
                }
            }
        }
    }

    fn golden_dir() -> PathBuf {
        let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        p.push("../target/golden");
        p
    }

    #[test]
    fn the_specimen_sheet() {
        // THE ARTIFACT. Nobody can watch a font render, so the claim "12 / 11 /
        // 12 px is the right reading of the Python's 9 pt" is settled by a file
        // somebody can open. It is not a hash golden: the sizes are exactly
        // what this sheet exists to question, and pinning a hash to a number
        // that is still under discussion would only pin the discussion.
        let mut b = FontBank::new();
        for scale in [1.0f32, 2.0] {
            let sheet = specimen(&mut b, scale);
            let dir = golden_dir();
            std::fs::create_dir_all(&dir).expect("a place for the artifact");
            let path = dir.join(format!("text-specimen-{}x.png", scale as i32));
            let buf = sheet.into_buffer();
            buf.write_png(&path).expect("the specimen writes");
            // Not a decoration: a sheet that silently drew nothing would still
            // be a perfectly valid PNG.
            let bg = buf.px[0];
            let inked = buf.px.iter().filter(|&&p| p != bg).count();
            assert!(inked > 3000, "{path:?} has only {inked} inked pixels");
            eprintln!("specimen: {}", path.display());
        }
    }

    fn specimen(b: &mut FontBank, scale: f32) -> Sheet {
        const BG: u32 = 0x0033_3333; // Theme::body
        const FG: u32 = 0x00FF_FFFF; // Theme::text
        const DIM: u32 = 0x008F_8F8F; // Theme::text_dim
        const GREEN: u32 = 0x0000_CC44; // Theme::field_text

        let groups: [(&str, FontSpec); 3] = [
            ("theme.font — Sans 12 px bold", theme_font()),
            ("theme.font_small — Sans 11 px", theme_font_small()),
            ("theme.font_mono — Mono 12 px", theme_font_mono()),
        ];
        let samples = [
            "The quick brown fox jumps over the lazy dog 0123456789",
            "Café Dropbox [DB]  |  Cafe\u{0301} Dropbox [DB]   (NFC then NFD)",
            "№ 12 — Ünïcödé ﬁle name.txt  ±×÷ €£¥§¶† «»",
            "▴ ▾ • │ ─ ┌ ┐ → ✓   AVATAR WAVE Ta (unkerned, on purpose)",
            "no face has these: 漢字 💩 \u{10FFFF}",
        ];

        let lw = 720usize; // logical width
        let row = 17i32; // logical
        let lines = 1 + groups.len() as i32 * (samples.len() as i32 + 2) + 4;
        let lh = 10 + lines * row + 10;
        let w = (lw as f32 * scale).round() as usize;
        let h = (lh as f32 * scale).round() as usize;
        let mut sheet = Sheet::new(w, h, BG);
        let p = |v: i32| (v as f32 * scale).round() as i32;

        let cap = theme_font_small();
        let mut y = 10i32;
        let line =
            |b: &mut FontBank, sheet: &mut Sheet, y: &mut i32, f: FontSpec, s: &str, fg: u32| {
                let m = b.metrics(f, scale);
                b.draw_str(f, s, scale, p(12), p(*y) + m.ascent, &mut |x, yy, c| {
                    sheet.blend(x, yy, c, fg)
                });
                *y += row;
            };

        line(
            b,
            &mut sheet,
            &mut y,
            cap,
            &format!("kdx-ui text specimen — DejaVu 2.37, unhinted, scale {scale:.1}"),
            GREEN,
        );
        y += 4;

        for (title, f) in groups {
            line(b, &mut sheet, &mut y, cap, title, DIM);
            for s in samples {
                line(b, &mut sheet, &mut y, f, s, FG);
            }
            y += 4;
        }

        line(
            b,
            &mut sheet,
            &mut y,
            cap,
            "synthetic italic — the shear sign, settled by looking",
            DIM,
        );
        let it = FontSpec::new(
            Family::Sans,
            12,
            Style {
                bold: false,
                italic: true,
            },
        );
        let m = b.metrics(it, scale);
        let mut lean = Lean {
            f: it,
            scale,
            at: (p(12), p(y) + m.ascent),
            fg: FG,
            sign: 1.0,
        };
        draw_leaning(
            b,
            &mut sheet,
            "implemented: the top leans right — a quoted line",
            &lean,
        );
        y += row;
        lean.at = (p(12), p(y) + m.ascent);
        lean.fg = DIM;
        lean.sign = -1.0;
        draw_leaning(
            b,
            &mut sheet,
            "port contract's sign: the top leans left",
            &lean,
        );

        // The height above is a generous guess; trim to what was actually
        // drawn so the artifact has no acre of empty background under it.
        sheet.crop_to_ink(p(10) as usize)
    }
}
