//! Colours, fonts and metrics — the single place the look is defined.
//!
//! A port of `impl/kdxui/theme.py`. The palette was sampled from screenshots
//! of the real KDX client (see `captures/`), so the default theme is faithful.
//! Everything the widgets draw goes through here, which is what makes a
//! different skin a data change rather than a code change.
//!
//! ## Two divergences from the Python, both deliberate
//!
//! **Colours are packed integers, not `"#rrggbb"` strings.** The Python passed
//! strings because that is what Tk wanted. Our backend hands softbuffer a
//! `[u32]` of `0x00RRGGBB` words, so a string here would mean parsing text on
//! the way to every rectangle. [`Color`] is byte-identical to a buffer word and
//! nothing converts anything. `parse`/`to_hex` survive for exactly two callers:
//! a theme written to and read back from a settings file, and test fixtures
//! that read better as `#ff0000` than as `0xFF0000`.
//!
//! **There is no `THEME` global, and `set_theme` is gone with it.** The
//! Python's `set_theme` had to copy field by field into one shared instance
//! because every module did `from .theme import THEME`, which binds the OBJECT
//! at import time — rebinding this module's global changed nothing anywhere
//! else, and swapping themes silently did not work. Rust cannot have that bug:
//! nothing here caches a `Theme`. A live widget tree sees a theme change
//! because **the theme is not stored by the tree at all** — the application
//! owns one `Theme`, and every `paint` and every input call is handed
//! `&Theme` inside the frame's [`Ctx`](crate::widgets::Ctx). Changing the look
//! is one assignment to the application's `Theme` plus a redraw; the next frame
//! reads the new values because it reads them fresh. What does *not* follow a
//! theme change on its own is a colour a widget was BUILT with, and that is
//! exactly and only what [`retheme`] is for.

use std::cell::Cell;

use crate::widgets::Widget;

// =============================================================================
// Color
// =============================================================================

/// A colour, `0x00RRGGBB` — byte-identical to what softbuffer wants in a buffer
/// word, so the raster backend never converts anything.
///
/// No alpha channel. The Python has none, 1-bit transparency (a palette entry
/// of `None`, see `Surface::blit_indexed`) is what the era's icons used, and an
/// alpha byte would put a blend in every `fill`. The one place the toolkit
/// blends at all is antialiased glyph coverage, and that is [`Color::blend`].
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Color(pub u32);

impl Color {
    pub const BLACK: Color = Color(0x00_00_00);
    pub const WHITE: Color = Color(0xFF_FF_FF);

    pub const fn rgb(r: u8, g: u8, b: u8) -> Color {
        Color(((r as u32) << 16) | ((g as u32) << 8) | b as u32)
    }

    /// Masks off anything above 24 bits.
    pub const fn from_u32(v: u32) -> Color {
        Color(v & 0x00FF_FFFF)
    }

    /// `"#rrggbb"` or `"rrggbb"`. `None` on anything else — a `.hap` is data off
    /// disk and a malformed one must not become a black window.
    pub fn parse(s: &str) -> Option<Color> {
        let h = s.strip_prefix('#').unwrap_or(s);
        if h.len() != 6 || !h.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(h, 16).ok().map(Color)
    }

    pub fn to_hex(self) -> String {
        format!("#{:02x}{:02x}{:02x}", self.r(), self.g(), self.b())
    }

    pub const fn r(self) -> u8 {
        (self.0 >> 16) as u8
    }
    pub const fn g(self) -> u8 {
        (self.0 >> 8) as u8
    }
    pub const fn b(self) -> u8 {
        self.0 as u8
    }

    // -------------------------------------------------------------------------
    // The arithmetic, ported from hap.py's module-level helpers.
    //
    // It lives on Color because both hap.rs and theme.rs need it and neither
    // should own the other's arithmetic. Every one of these is computed in f64
    // and only then narrowed, because the Python computed in f64 and the port
    // is checked against it colour by colour over 108 real .hap files; doing the
    // interpolation in f32 moves a truncation boundary and silently changes a
    // byte here and there. See the module tests.
    // -------------------------------------------------------------------------

    /// Perceptual brightness, 0.0..=1.0 — `hap.py::luminance`.
    pub fn luminance(self) -> f32 {
        (self.lum64() as f32).clamp(0.0, 1.0)
    }

    fn lum64(self) -> f64 {
        (0.299 * self.r() as f64 + 0.587 * self.g() as f64 + 0.114 * self.b() as f64) / 255.0
    }

    /// The smallest luminance gap at which text of one colour can be read on a
    /// ground of another.
    ///
    /// Perceptual luminance and not a WCAG contrast ratio: that wants a gamma
    /// curve this toolkit has nowhere else, and the question here is only
    /// whether eleven pixels of text can be read. A difference answers it.
    pub const MIN_CONTRAST: f32 = 0.22;

    /// `want`, or black or white when `want` cannot be read on `ground`.
    ///
    /// **A hundred `.hap` themes make this a recurring problem rather than a
    /// one-off.** A theme's author chose every colour in it against the grounds
    /// *they* pair it with; a widget that puts one of those colours on a ground
    /// its author never intended gets whatever falls out. It has now happened
    /// twice, and both times the picture is what found it: an inactive title
    /// bar whose caption vanished (`captures/rust23`), and the Launch box's
    /// warning line — dark red `accent_hi` on the dark body — which is the one
    /// line in this client that must not be skimmed (`captures/rust22`).
    ///
    /// This is deliberately a **last resort**, not a colouring scheme: the
    /// theme's own colour is returned untouched wherever it works, so a design
    /// keeps its look and only the unreadable cases move.
    pub fn readable_on(want: Color, ground: Color) -> Color {
        if (ground.luminance() - want.luminance()).abs() >= Color::MIN_CONTRAST {
            return want;
        }
        if ground.luminance() < 0.5 {
            Color::WHITE
        } else {
            Color::BLACK
        }
    }

    /// `(max - min) / max`, and 0 when max is 0 — `hap.py::saturation`.
    pub fn saturation(self) -> f32 {
        self.sat64() as f32
    }

    fn sat64(self) -> f64 {
        let (r, g, b) = (self.r(), self.g(), self.b());
        let hi = r.max(g).max(b) as f64;
        let lo = r.min(g).min(b) as f64;
        if hi == 0.0 {
            0.0
        } else {
            (hi - lo) / hi
        }
    }

    /// `t` of the way from `self` to `other` — `hap.py::mix`.
    ///
    /// Each channel truncates toward zero, which is `_hex`'s `int()`. Rounding
    /// would be the nicer arithmetic and it is NOT what is wanted: the whole
    /// derived half of a community theme is built out of this function, and the
    /// port is only checkable against the Python if it truncates where the
    /// Python truncated.
    pub fn mix(self, other: Color, t: f32) -> Color {
        // `t` is f32 because the contract says so, and f32 carries only about
        // seven significant decimal digits: 0.55f32 is really 0.55000001192,
        // and widening THAT to f64 turns hap.py's `20 - 20*0.55 == 9.0` into
        // 8.99999976, which truncates to 8 and quietly recolours a theme.
        // Not a theoretical worry - measured: over 20 000 varied synthetic
        // palettes run through both implementations, the naive widening
        // disagreed with the Python on 3 135 of them. Every amount this
        // function is ever given is a short decimal an author wrote down
        // (0.06, 0.10, 0.15, 0.25, 0.35, 0.45, 0.55, 0.70), so quantise back to
        // six places to recover the value that was meant. A `t` with genuine
        // sub-1e-6 precision moves by at most 1.3e-4 of one colour level, which
        // can only ever matter exactly at a truncation boundary - which is the
        // case this is here to get right.
        let t = ((t as f64) * 1e6).round() / 1e6;
        let c = |a: u8, b: u8| -> u8 {
            let v = a as f64 + (b as f64 - a as f64) * t;
            (v as i64).clamp(0, 255) as u8
        };
        Color::rgb(
            c(self.r(), other.r()),
            c(self.g(), other.g()),
            c(self.b(), other.b()),
        )
    }

    /// Lighter for a positive amount, darker for a negative one —
    /// `hap.py::shade`.
    pub fn shade(self, amount: f32) -> Color {
        let toward = if amount > 0.0 {
            Color::WHITE
        } else {
            Color::BLACK
        };
        self.mix(toward, amount.abs())
    }

    /// `over` composited on `self` at `coverage`/255.
    ///
    /// The one place the toolkit blends: antialiased glyph coverage. Everything
    /// else is opaque. Rounded, not truncated — this one has no Python original
    /// to agree with (Tk drew the glyphs), and a truncating blend darkens every
    /// piece of text on the screen by up to a level per channel.
    pub fn blend(self, over: Color, coverage: u8) -> Color {
        let c = coverage as u32;
        let inv = 255 - c;
        let ch = |a: u8, b: u8| -> u8 { ((a as u32 * inv + b as u32 * c + 127) / 255) as u8 };
        Color::rgb(
            ch(self.r(), over.r()),
            ch(self.g(), over.g()),
            ch(self.b(), over.b()),
        )
    }
}

// =============================================================================
// Fonts
// =============================================================================

/// Which face. A closed enum, **not a string**.
///
/// `TkSurface._family` and its `_SUBSTITUTES` table existed only because Tk
/// asked the host for a face by name and would silently substitute one with
/// different metrics ("the theme names DejaVu, which ships with the Linux
/// images but not with macOS"). We embed our faces, so there is no lookup, no
/// substitution, and — the reason this matters far more than tidiness —
/// identical metrics on every platform, which is the only thing that makes a
/// golden image a test rather than a wish.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum Family {
    Sans,
    Mono,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct Style {
    pub bold: bool,
    pub italic: bool,
}

/// A face at a size.
///
/// `size` is the **em size in LOGICAL pixels**, not points — the CSS meaning,
/// the one everybody expects. It is *not* ab_glyph's `PxScale`, which is
/// normalised so that ascent + |descent| equals the number given; the
/// conversion lives in one function in `text.rs` and nowhere else.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct FontSpec {
    pub family: Family,
    pub size: u16,
    pub style: Style,
}

impl FontSpec {
    pub const fn new(family: Family, size: u16, style: Style) -> FontSpec {
        FontSpec {
            family,
            size,
            style,
        }
    }

    /// markdown's `h1` is `size + 4`.
    pub const fn with_size(self, size: u16) -> FontSpec {
        FontSpec { size, ..self }
    }

    pub const fn bold(self) -> FontSpec {
        FontSpec {
            style: Style {
                bold: true,
                italic: self.style.italic,
            },
            ..self
        }
    }

    pub const fn italic(self) -> FontSpec {
        FontSpec {
            style: Style {
                bold: self.style.bold,
                italic: true,
            },
            ..self
        }
    }
}

// =============================================================================
// Theme
// =============================================================================

/// A theme value, for saving one and putting it back — `theme.py::theme_values`.
#[derive(Clone, PartialEq, Debug)]
pub enum ThemeValue {
    Color(Color),
    Font(FontSpec),
    Metric(i32),
    Name(String),
}

/// The whole look, as plain values.
///
/// Passed by reference in the frame's `Ctx`; see the module comment for why
/// there is no global.
#[derive(Clone, Debug, PartialEq)]
pub struct Theme {
    pub name: String,

    // --- palette ---
    pub black: Color,
    /// Window and panel interior.
    pub body: Color,
    pub body_light: Color,
    pub chrome: Color,
    /// KDX red.
    pub accent: Color,
    /// Active title bar — and, since the platform started drawing those, a
    /// general "this is the live one" highlight: a selected column header, the
    /// ring round a focused button, an error line in the connect box.
    pub accent_hi: Color,
    /// Title bar of a window asking for attention.
    ///
    /// PARSED AND KEPT, DRAWN BY NOBODY. Nothing paints a title bar any more,
    /// so nothing reads this; it stays because a `.hap` file names it and
    /// dropping a key would make our parse of a vendor theme a lie. Attention
    /// is asked of the platform now — `WindowSet::request_attention`, which
    /// bounces a Dock icon or flashes a taskbar button in whatever colour the
    /// desktop uses for that.
    pub flash: Color,
    /// Selected row.
    pub select: Color,
    pub select_text: Color,
    pub text: Color,
    /// A theme may colour caption text separately.
    pub title_text: Color,
    pub text_dim: Color,
    pub field_bg: Color,
    /// The green KDX uses in entry fields.
    pub field_text: Color,
    pub bevel_hi: Color,
    pub bevel_lo: Color,
    pub border: Color,

    // --- fonts ---
    pub font: FontSpec,
    pub font_small: FontSpec,
    pub font_mono: FontSpec,

    // --- metrics ---
    /// Window title bar height.
    pub title_h: i32,
    /// List row height.
    pub row_h: i32,
    pub button_h: i32,
    pub pad: i32,
}

impl Default for Theme {
    fn default() -> Theme {
        Theme {
            name: "kdx".to_string(),

            black: Color(0x000000),
            body: Color(0x333333),
            body_light: Color(0x444444),
            chrome: Color(0x222222),
            accent: Color(0x880000),
            accent_hi: Color(0xAA0000),
            flash: Color(0xFFCC00),
            select: Color(0xFFCC00),
            select_text: Color(0x000000),
            text: Color(0xFFFFFF),
            title_text: Color(0xFFFFFF),
            text_dim: Color(0x8F8F8F),
            field_bg: Color(0x000000),
            field_text: Color(0x00CC44),
            bevel_hi: Color(0x8F8F8F),
            bevel_lo: Color(0x111111),
            border: Color(0x000000),

            // The Python names Tk POINT sizes - ("DejaVu Sans", 9, "bold"),
            // ("DejaVu Sans", 8, ""), ("DejaVu Sans Mono", 9, "") - which Tk
            // then converted through the display's DPI. At the 96 dpi those
            // layouts were drawn on, 9 pt is 12 px and 8 pt is 10.67 px, so
            // these three numbers are DERIVED and not measured. They are
            // believed only as far as the specimen sheet in text.rs and the
            // desktop shot in window.rs bear them out; if those read wrong at
            // 11/10/11, change them here and say so.
            font: FontSpec::new(
                Family::Sans,
                12,
                Style {
                    bold: true,
                    italic: false,
                },
            ),
            font_small: FontSpec::new(Family::Sans, 11, Style::default()),
            font_mono: FontSpec::new(Family::Mono, 12, Style::default()),

            title_h: 18,
            row_h: 18,
            button_h: 20,
            pad: 6,
        }
    }
}

/// The colour roles, in `theme.py::ROLES` order, as accessors.
///
/// One list, used by `theme_values`, by `retheme` and by the tests, so a role
/// added to the struct and forgotten here shows up as a missing colour in the
/// remap rather than as a mystery.
macro_rules! color_roles {
    ($($name:ident),* $(,)?) => {
        impl Theme {
            /// Every colour role, by name. `retheme` builds its map from this.
            pub fn colors(&self) -> Vec<(&'static str, Color)> {
                vec![$((stringify!($name), self.$name)),*]
            }
        }
    };
}

color_roles!(
    black,
    body,
    body_light,
    chrome,
    accent,
    accent_hi,
    flash,
    select,
    select_text,
    text,
    title_text,
    text_dim,
    field_bg,
    field_text,
    bevel_hi,
    bevel_lo,
    border,
);

impl Theme {
    /// The whole look as name/value pairs — for saving, or for putting back.
    ///
    /// The order and the membership are `theme.py::ROLES`, which deliberately
    /// includes the metrics ("a taller row needs a taller title bar to look
    /// right") and deliberately leaves out `pad`. `pad` stays out here so the
    /// two agree; it is a layout constant nothing has ever wanted to theme.
    pub fn theme_values(&self) -> Vec<(&'static str, ThemeValue)> {
        let mut out: Vec<(&'static str, ThemeValue)> = self
            .colors()
            .into_iter()
            .map(|(k, c)| (k, ThemeValue::Color(c)))
            .collect();
        out.push(("font", ThemeValue::Font(self.font)));
        out.push(("font_small", ThemeValue::Font(self.font_small)));
        out.push(("font_mono", ThemeValue::Font(self.font_mono)));
        out.push(("title_h", ThemeValue::Metric(self.title_h)));
        out.push(("row_h", ThemeValue::Metric(self.row_h)));
        out.push(("button_h", ThemeValue::Metric(self.button_h)));
        out.push(("name", ThemeValue::Name(self.name.clone())));
        out
    }
}

// =============================================================================
// retheme
// =============================================================================

/// The value→value map a theme change implies — `theme.py::retheme`'s `swap`.
///
/// The first role holding a colour wins, and **it wins whether or not it
/// changes**. Two roles that were the same colour before are both asked to
/// become whatever the first of them becomes, because a remap by value has no
/// way to tell them apart; that limitation is the Python's and is kept, since
/// the alternative is widgets that remember which role built them.
///
/// # The unchanged role has to claim its colour too
///
/// This used to skip a role whose colour was unchanged and let the NEXT role
/// with the same old value take it, which is a different and much worse thing.
/// The default theme draws both `text` and `title_text` in white. Wearing
/// `Alternate Romp` — whose text is also white, but whose caption text is
/// `#05175f` — left `text` contributing nothing and `title_text` claiming white,
/// so every label built from `text` was repainted in the CAPTION colour: dark
/// navy on a dark navy window. Wearing a light theme after it then moved that
/// navy to the next theme's caption white, and the chat window's topic line went
/// white-on-white — invisible, and found by measuring the pixels of
/// `captures/rust23/gui-appearance-light.png` rather than by reading this code.
///
/// So a role claims its old value by being first, and a role that does not move
/// removes that value from play — which is exactly right: nothing built from it
/// should move either.
fn color_swap(before: &Theme, after: &Theme) -> Vec<(Color, Color)> {
    let a = after.colors();
    let mut swap: Vec<(Color, Color)> = Vec::new();
    let mut claimed: Vec<Color> = Vec::new();
    for (i, (_role, old)) in before.colors().into_iter().enumerate() {
        if claimed.contains(&old) {
            continue;
        }
        claimed.push(old);
        let new = a[i].1;
        if new != old {
            swap.push((old, new));
        }
    }
    swap
}

/// Move a live widget tree from one palette to another.
///
/// Most of the look is read from the theme while painting and follows a theme
/// change on its own. But plenty of widgets are BUILT with a colour — a `Label`
/// is given one when it is made — and those keep the colour they were born
/// with. The KDX wordmark stayed red through every theme because of it.
///
/// So: any colour a widget stores that the old theme used is moved to whatever
/// the new theme uses for that same role. It is a remap by value, which is
/// exactly how the windows were written — they take their colours from the
/// theme.
///
/// Row styles are deliberately NOT touched, and `ListView::remap_colors` is an
/// explicit no-op saying so. **They carry data, not decoration**: a KDX user
/// picks their own foreground and background (protocol.md §6.1), those arrive
/// from the server, and the stock pair happens to be the same yellow and black
/// the default theme uses for a selected row — so remapping them repainted real
/// people in the theme's colours.
///
/// Returns how many colours moved.
///
/// Divergence from the Python, forced and worth naming: `theme.py` reflected
/// over `vars(node)` and moved any attribute that held a matching string, so a
/// widget got remapped without knowing it existed. Rust has no such reflection,
/// so the trait carries `Widget::remap_colors` and a widget that stores a
/// colour must say so. The walk below is the other half the Python did by hand:
/// it recurses through `Base::children`, and a widget that owns children
/// OUTSIDE that vector — `Window`, whose content panel is a named field — is
/// responsible for forwarding into them from its own `remap_colors`.
/// `Desktop` is not a `Widget`; the application calls this once per window.
pub fn retheme(root: &mut dyn Widget, before: &Theme, after: &Theme) -> usize {
    let swap = color_swap(before, after);
    if swap.is_empty() {
        return 0;
    }
    let moved = Cell::new(0usize);
    // Interior mutability rather than a &mut closure because the trait method
    // takes `&dyn Fn` - it has to, or `remap_colors` could not be called on a
    // `dyn Widget` behind a `&mut` that the walk already holds.
    let f = |c: Color| -> Color {
        match swap.iter().find(|&&(old, _)| old == c) {
            Some(&(_, new)) => {
                moved.set(moved.get() + 1);
                new
            }
            None => c,
        }
    };
    visit(root, &f);
    moved.get()
}

fn visit(node: &mut dyn Widget, f: &dyn Fn(Color) -> Color) {
    node.remap_colors(f);
    for child in node.base_mut().children.iter_mut() {
        visit(child.as_mut(), f);
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {

    /// A colour that can be read on a ground is returned untouched; one that
    /// cannot is replaced by black or white, whichever the ground carries.
    ///
    /// **Untouched is the important half.** This is a last resort and not a
    /// colouring scheme: a theme whose author paired its colours deliberately
    /// must keep its look, and only the pairings nobody chose should move.
    #[test]
    fn a_colour_is_only_replaced_when_it_cannot_be_read() {
        let dark = Color(0x0022_2222);
        let light = Color(0x00EE_EEEE);
        // White on dark and black on light already work.
        assert_eq!(Color::readable_on(Color::WHITE, dark), Color::WHITE);
        assert_eq!(Color::readable_on(Color::BLACK, light), Color::BLACK);
        // The two that found this. KDX red on the shipped body is the Launch
        // box's warning line; it is too close and becomes white.
        let body = Color(0x0033_3333);
        let accent_hi = Color(0x00AA_0000);
        assert!(
            (body.luminance() - accent_hi.luminance()).abs() < Color::MIN_CONTRAST,
            "the case this exists for must actually be a close pair"
        );
        assert_eq!(Color::readable_on(accent_hi, body), Color::WHITE);
        // And on a light ground the same pair goes the other way.
        assert_eq!(Color::readable_on(Color(0x00CC_CCCC), light), Color::BLACK);
        // A colour that is different enough survives even if it is odd.
        let odd = Color(0x0000_FF00);
        assert_eq!(Color::readable_on(odd, dark), odd);
    }
    use super::*;

    #[test]
    fn colour_round_trips_through_text() {
        for v in [0x000000u32, 0xFFFFFF, 0x880000, 0x00CC44, 0x0A246A] {
            let c = Color(v);
            assert_eq!(Color::parse(&c.to_hex()), Some(c));
        }
        assert_eq!(Color::parse("ff0000"), Some(Color(0xFF0000)));
        assert_eq!(Color::parse("#FF0000"), Some(Color(0xFF0000)));
    }

    #[test]
    fn a_malformed_colour_is_none_not_black() {
        // A .hap is data off disk; the settings file it round-trips through is
        // text a user can edit. None here, never a silent black window.
        for bad in ["", "#", "#12345", "#1234567", "#gggggg", "red", "0x112233"] {
            assert_eq!(Color::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn channels_and_masking() {
        let c = Color::rgb(0x12, 0x34, 0x56);
        assert_eq!(c.0, 0x123456);
        assert_eq!((c.r(), c.g(), c.b()), (0x12, 0x34, 0x56));
        assert_eq!(Color::from_u32(0xFF12_3456), Color(0x123456));
    }

    #[test]
    fn luminance_and_saturation_anchor_points() {
        assert_eq!(Color::BLACK.luminance(), 0.0);
        assert_eq!(Color::WHITE.luminance(), 1.0);
        assert_eq!(Color::BLACK.saturation(), 0.0); // max == 0, not a divide
        assert_eq!(Color::WHITE.saturation(), 0.0); // grey is unsaturated
        assert_eq!(Color(0xFF0000).saturation(), 1.0);
        // #000005 is "fully saturated" and looks like black - the case hap.py
        // calls out, and the reason its accent search has a brightness floor
        // as well as a saturation one.
        assert_eq!(Color(0x000005).saturation(), 1.0);
        assert!(Color(0x000005).luminance() < 0.01);
    }

    #[test]
    fn mix_and_shade() {
        assert_eq!(Color::BLACK.mix(Color::WHITE, 0.0), Color::BLACK);
        assert_eq!(Color::BLACK.mix(Color::WHITE, 1.0), Color::WHITE);
        assert_eq!(Color::BLACK.mix(Color::WHITE, 0.5), Color(0x7F7F7F)); // truncates
        assert_eq!(Color(0x808080).shade(0.0), Color(0x808080));
        assert_eq!(Color(0x808080).shade(-1.0), Color::BLACK);
        assert_eq!(Color(0x808080).shade(1.0), Color::WHITE);
        // Truncation, not rounding: this is what the Python's int() does and
        // what the 108-file cross-check against it depends on.
        assert_eq!(Color(0x141414).mix(Color::BLACK, 0.55), Color(0x090909));
    }

    #[test]
    fn blend_is_the_only_alpha_in_the_toolkit() {
        let bg = Color(0x333333);
        let fg = Color::WHITE;
        assert_eq!(bg.blend(fg, 0), bg);
        assert_eq!(bg.blend(fg, 255), fg);
        let half = bg.blend(fg, 128);
        assert!(half.r() > bg.r() && half.r() < fg.r());
        // Rounded, so a mid-coverage grey lands where you would draw it.
        assert_eq!(Color::BLACK.blend(Color::WHITE, 128), Color(0x808080));
    }

    #[test]
    fn default_theme_is_the_pythons() {
        let t = Theme::default();
        assert_eq!(t.name, "kdx");
        assert_eq!(t.accent, Color(0x880000));
        assert_eq!(t.field_text, Color(0x00CC44));
        assert_eq!(t.colors().len(), 17);
        assert_eq!(t.theme_values().len(), 17 + 3 + 3 + 1); // ROLES, exactly
        assert_eq!(t.font.family, Family::Sans);
        assert!(t.font.style.bold);
        assert_eq!(t.font_mono.family, Family::Mono);
    }

    #[test]
    fn font_spec_builders() {
        let f = FontSpec::new(Family::Sans, 12, Style::default());
        assert_eq!(f.with_size(16).size, 16);
        assert!(f.bold().style.bold && !f.bold().style.italic);
        assert!(f.bold().italic().style.bold && f.bold().italic().style.italic);
    }

    // --- retheme over a live tree -------------------------------------------
    //
    // The mock is two widgets: one that STORES a colour, standing in for Label
    // and Panel, and one that stores none, standing in for every widget that
    // reads its colours from the theme each frame - and for ListView, whose
    // remap_colors is an explicit no-op because row styles carry data.

    use crate::surface::{Point, Rect, Surface};
    use crate::widgets::{Base, Ctx, Widget};

    struct Painted {
        base: Base,
        color: Color,
    }

    impl Painted {
        fn new(id: u32, color: Color) -> Painted {
            Painted {
                base: Base::new(id, Rect::new(0, 0, 10, 10)),
                color,
            }
        }
    }

    impl Widget for Painted {
        fn base(&self) -> &Base {
            &self.base
        }
        fn base_mut(&mut self) -> &mut Base {
            &mut self.base
        }
        fn paint(&mut self, _s: &mut dyn Surface, _at: Point, _cx: &Ctx) {}
        fn remap_colors(&mut self, f: &dyn Fn(Color) -> Color) {
            self.color = f(self.color);
        }
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }

    /// Stores nothing, so the default `remap_colors` applies - a widget that
    /// reads the theme while painting, and ListView, which must not be remapped.
    struct Themed {
        base: Base,
        /// Deliberately holds the same value a role does, and must not move:
        /// this is a user's own foreground off the wire, not decoration.
        row_fg: Color,
    }

    impl Widget for Themed {
        fn base(&self) -> &Base {
            &self.base
        }
        fn base_mut(&mut self) -> &mut Base {
            &mut self.base
        }
        fn paint(&mut self, _s: &mut dyn Surface, _at: Point, _cx: &Ctx) {}
        fn as_any(&self) -> &dyn std::any::Any {
            self
        }
        fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
            self
        }
    }

    #[test]
    fn retheme_moves_stored_colours_and_leaves_row_styles_alone() {
        let before = Theme::default();
        let mut after = before.clone();
        after.accent = Color(0x0A246A);
        after.body = Color(0xD4D0C8);

        let mut root = Painted::new(1, before.accent);
        // A child that was built with the old body colour, and a grandchild
        // that was built with a colour no role uses.
        let mut mid = Painted::new(2, before.body);
        mid.base.add(Box::new(Painted::new(3, Color(0x123456))));
        // The KDX wordmark: it was NOT built from a theme role, so it stays red
        // through every theme, which is the bug retheme exists for and the case
        // that proves remapping is by value.
        mid.base.add(Box::new(Painted::new(4, Color(0xCC0000))));
        // And a list, which stores a real person's colours.
        mid.base.add(Box::new(Themed {
            base: Base::new(5, Rect::new(0, 0, 10, 10)),
            row_fg: before.select,
        }));
        root.base.add(Box::new(mid));

        let moved = retheme(&mut root, &before, &after);
        assert_eq!(moved, 2, "the accent and the body, and nothing else");
        assert_eq!(root.color, Color(0x0A246A));

        let mid = root.base.children[0]
            .as_any()
            .downcast_ref::<Painted>()
            .unwrap();
        assert_eq!(mid.color, Color(0xD4D0C8));
        let untouched = mid.base.children[0]
            .as_any()
            .downcast_ref::<Painted>()
            .unwrap();
        assert_eq!(untouched.color, Color(0x123456));
        let wordmark = mid.base.children[1]
            .as_any()
            .downcast_ref::<Painted>()
            .unwrap();
        assert_eq!(wordmark.color, Color(0xCC0000));
        let rows = mid.base.children[2]
            .as_any()
            .downcast_ref::<Themed>()
            .unwrap();
        assert_eq!(
            rows.row_fg, before.select,
            "row styles carry data, not decoration"
        );
    }

    #[test]
    fn retheme_of_an_identical_theme_walks_nothing() {
        let t = Theme::default();
        let mut root = Painted::new(1, t.accent);
        assert_eq!(retheme(&mut root, &t, &t), 0);
        assert_eq!(root.color, t.accent);
    }

    #[test]
    fn swap_map_keeps_the_first_role_that_holds_a_colour() {
        let a = Theme::default();
        let mut b = a.clone();
        b.body = Color(0xD4D0C8);
        let swap = color_swap(&a, &b);
        assert_eq!(swap, vec![(Color(0x333333), Color(0xD4D0C8))]);

        // black, select_text, field_bg and border are ALL #000000 in the
        // default theme, and `black` is the first of them. It does not move, so
        // #000000 does not move — a later role that wants to take it away is
        // refused, because `black` still means #000000 in the new theme and
        // whatever was built from it is still right.
        let mut c = a.clone();
        c.select_text = Color(0x111111);
        c.border = Color(0x222222);
        let swap = color_swap(&a, &c);
        assert!(
            !swap.iter().any(|&(k, _)| k == Color::BLACK),
            "an unchanged first role must keep its value out of the map: {swap:?}"
        );

        // And when the first role IS the one that moves, it is the one that
        // decides — the later roles sharing the value follow it.
        let mut d = a.clone();
        d.black = Color(0x0A0A0A);
        d.select_text = Color(0x111111);
        let swap = color_swap(&a, &d);
        let blacks: Vec<_> = swap.iter().filter(|&&(k, _)| k == Color::BLACK).collect();
        assert_eq!(blacks.len(), 1, "one entry per OLD value");
        assert_eq!(blacks[0].1, Color(0x0A0A0A));

        assert!(color_swap(&a, &a).is_empty());
    }

    /// The bug the first wearable appearance found, in the two lines that cause
    /// it.
    ///
    /// `text` and `title_text` are both white in the theme the client ships.
    /// Wearing a theme whose text is ALSO white but whose caption text is not
    /// used to repaint every `text` label in the caption colour — the chat
    /// window's topic line went dark navy on a dark navy window, and wearing a
    /// light theme after that turned the same label white on near-white.
    ///
    /// Written against `Theme` values rather than a widget tree because it is
    /// the map that was wrong; `retheme_moves_stored_colours_and_leaves_row_styles_alone`
    /// covers the walk.
    #[test]
    fn an_unchanged_text_colour_is_not_stolen_by_the_caption() {
        let base = Theme {
            text: Color::WHITE,
            title_text: Color::WHITE,
            ..Theme::default()
        };

        let mut worn = base.clone();
        worn.body = Color(0x233765);
        worn.text = Color::WHITE; // the same white — this theme is dark too
        worn.title_text = Color(0x05175F); // but its captions are navy

        let swap = color_swap(&base, &worn);
        assert!(
            !swap.iter().any(|&(k, _)| k == Color::WHITE),
            "white does not move: `text` holds it and `text` did not change — \
             got {swap:?}"
        );

        // The walk over a real label, to be sure the map is the whole story.
        let mut root = Painted::new(1, base.text);
        retheme(&mut root, &base, &worn);
        assert_eq!(
            root.color,
            Color::WHITE,
            "a label built from `text` was repainted in the caption colour"
        );
    }
}
