//! Read a Haxial appearance file (`.hap`) and wear it.
//!
//! A port of `impl/kdxui/hap.py`, doc comment and honesty included.
//!
//! KDX let people theme the client, and a community made about a hundred of
//! them between 2003 and 2005; the Wineskin bundle in `vendor/` still carries
//! 108 files. This reads those files, so the same themes work in this client
//! twenty years later.
//!
//! # The format
//!
//! Recovered by inspection — it is not part of the wire protocol, so it lives
//! here rather than in `protocol.md`:
//!
//! ```text
//!     +0x00  "%HAP"
//!     +0x04  u16be  version (1)
//!     +0x2c  u32be  offset of the metadata section
//!     +0x30  u32be  its length
//!     +0x3c  u32be  offset of the colour section
//!     +0x40  u32be  its length (816 = 204 entries)
//!
//!     metadata  +0x00  u64be  created,  ms since 1900 (the protocol's epoch)
//!               +0x08  u64be  modified
//!               +0x22  u8     name length
//!               +0x23  u8     version length
//!               +0x24  u8     author length
//!               +0x25  u8     description length
//!               +0x34  the four strings, in that order, then 0-3 bytes of
//!                      padding to a multiple of four
//!
//! **Four strings, not two.** `hap.py` read a `u16be` name length at `+0x21`
//! and a `u16be` author length at `+0x24`, and the picker it fed showed authors
//! like `1.0Max Rudber` and `1.0Jason Toffale`. The `1.0` is the version string
//! sitting between the name and the author, and the length at `+0x24` is the
//! author's — so the slice started in the wrong place and ran the right
//! distance. It survived because byte `+0x21` is zero in every file (a name is
//! never longer than 255), which made the name come out right and left the
//! error entirely in the author.
//!
//! Measured, not guessed: across all 108 files in the bundle, the four bytes at
//! `+0x22..+0x26` sum to within 0-3 of the tail's length in EVERY one, and every
//! byte at `+0x21` is zero. `Alternate Romp` is the case that shows the shape —
//! its lengths are `0e 00 00 09`, so it has a name, no version, no author, and
//! a nine-byte description reading `by Haxial`, which the old code reported as
//! its author.
//!
//!     colours   204 x  00 RR GG BB
//! ```
//!
//! Files of a kilobyte are colour-only; the large ones carry images too, which
//! this does not read — the palette alone is what makes a theme recognisable.
//!
//! # Which colour is which
//!
//! The vendor's own editor (AppearanceEdit) names all 204 slots somewhere we
//! have not recovered, so **three anchors are identified and the rest derived**:
//!
//! * `standard.hap` is the Windows-classic look, whose system colours are
//!   documented. Slot **2** is `#d4d0c8` (3D face) and slot **12** is `#0a246a`
//!   (active caption) — those two values are unmistakable, and slot **13** is
//!   the caption text beside it.
//! * Those three hold across every theme checked by hand: *Black And White* has
//!   a white face and a black title bar, *Amber CRT* a near-black face and a
//!   dark amber title, *TRON* black with a red caption.
//!
//! Everything else — bevels, dimmed text, field colours — is derived from those
//! by contrast, and the accent is taken as the most saturated colour in the
//! palette, which is what gives *Amber CRT* its amber and *TRON* its cyan. That
//! is honest about what is known: a recognisable rendering of somebody's theme,
//! not a claim to have recovered Haxial's whole table.
//!
//! # Porting notes
//!
//! **Every offset here arrives from a file on disk**, so nothing slices without
//! checking first: a `.hap` is twenty-year-old data from a hundred different
//! authors, and a panic in a theme loader takes the client with it. Where the
//! Python leaned on Python's clamping slices (`tail[:nlen]` on a short tail
//! gives what is there), the clamp is written out, because the two have to
//! agree file for file — see the cross-check in `tests`.

use std::path::{Path, PathBuf};

use crate::theme::{Color, Theme};

pub const MAGIC: &[u8; 4] = b"%HAP";
pub const PALETTE_ENTRIES: usize = 204;
/// Window and panel background.
pub const SLOT_FACE: usize = 2;
/// Active title bar.
pub const SLOT_TITLE: usize = 12;
/// And the text on it.
pub const SLOT_TITLE_TEXT: usize = 13;
/// Where a theme's own colours live.
pub const ACCENT_SLOTS: usize = 21;
/// A fixed slot in every palette, greyscale ones included.
pub const FIXED_RED: Color = Color(0xFF0000);
/// Below this a colour is not visible as an accent.
pub const ACCENT_MIN_VALUE: u8 = 64;

/// The smallest file that can carry both section pointers.
const MIN_HEADER: usize = 0x48;
const OFF_META_PTR: usize = 0x2c;
const OFF_COLOUR_PTR: usize = 0x3c;
/// Fixed part of the metadata section, before the four strings.
const META_FIXED: usize = 0x34;
/// The four string lengths, one byte each, in the order the strings appear.
const META_LENGTHS: usize = 0x22;

#[derive(Debug)]
pub enum HapError {
    NotHap,
    Truncated,
    NoColourTable,
    Io(std::io::Error),
}

impl std::fmt::Display for HapError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HapError::NotHap => write!(f, "not a Haxial appearance file"),
            HapError::Truncated => write!(f, "truncated"),
            HapError::NoColourTable => write!(f, "no colour table"),
            HapError::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HapError {}

impl From<std::io::Error> for HapError {
    fn from(e: std::io::Error) -> HapError {
        HapError::Io(e)
    }
}

/// A parsed appearance file: what it says about itself, and its palette.
#[derive(Clone, Debug, PartialEq)]
pub struct Appearance {
    pub name: String,
    pub author: String,
    /// Milliseconds since 1900 — the protocol's epoch, the same one
    /// `kdx-proto` uses on the wire.
    pub created: u64,
    pub modified: u64,
    /// The theme's own version string — `"1.0"` in most of them, empty in
    /// plenty. Not the file format's version, which is the `1` at `+0x04`.
    pub version: String,
    /// What its author wrote about it. Often several lines, and sometimes a URL
    /// that stopped resolving fifteen years ago.
    pub description: String,
    /// Exactly [`PALETTE_ENTRIES`] long.
    pub palette: Vec<Color>,
    /// Empty when the appearance came from [`parse_bytes`] rather than a file.
    pub path: PathBuf,
}

fn be_u32(d: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(d.get(at..at + 4)?.try_into().ok()?))
}

fn be_u64(d: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_be_bytes(d.get(at..at + 8)?.try_into().ok()?))
}

/// Latin-1, which is what the era wrote and what cannot fail: every byte is a
/// code point. `hap.py` says `decode("latin-1", "replace")`; the `replace` was
/// belt and braces and never fires.
fn latin1(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| b as char).collect()
}

/// A `.hap` file on disk.
pub fn parse(path: &Path) -> Result<Appearance, HapError> {
    let data = std::fs::read(path)?;
    // The Python's fallback name: the file's own name without its extension.
    let fallback = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let fallback = match fallback.rsplit_once('.') {
        Some((stem, _)) => stem.to_string(),
        None => fallback,
    };
    let mut hap = parse_bytes(&data, &fallback)?;
    hap.path = path.to_path_buf();
    Ok(hap)
}

/// The same, from bytes already in hand.
///
/// Exists so a unit test can build a `.hap` from the layout in the doc comment
/// above without needing the gitignored `vendor/` — and so that a theme
/// arriving by some other route than a file needs no temporary file.
pub fn parse_bytes(data: &[u8], fallback_name: &str) -> Result<Appearance, HapError> {
    if data.get(..4) != Some(&MAGIC[..]) {
        return Err(HapError::NotHap);
    }
    if data.len() < MIN_HEADER {
        return Err(HapError::Truncated);
    }
    let meta_off = be_u32(data, OFF_META_PTR).ok_or(HapError::Truncated)? as usize;
    let meta_len = be_u32(data, OFF_META_PTR + 4).ok_or(HapError::Truncated)? as usize;
    let col_off = be_u32(data, OFF_COLOUR_PTR).ok_or(HapError::Truncated)? as usize;
    let col_len = be_u32(data, OFF_COLOUR_PTR + 4).ok_or(HapError::Truncated)? as usize;

    // checked_add, not `col_off + col_len`: both came off disk and a file that
    // says 0xFFFFFFFF twice must be rejected, not wrap into a valid-looking
    // range. The Python got this free from arbitrary-precision integers.
    let col_end = col_off
        .checked_add(col_len)
        .ok_or(HapError::NoColourTable)?;
    if col_end > data.len() || col_len < PALETTE_ENTRIES * 4 {
        return Err(HapError::NoColourTable);
    }

    let mut palette = Vec::with_capacity(PALETTE_ENTRIES);
    for i in 0..PALETTE_ENTRIES {
        let o = col_off + i * 4;
        // The leading byte of each quadruplet is not a colour channel and is
        // dropped, exactly as the Python drops it into `_a`.
        palette.push(Color::rgb(data[o + 1], data[o + 2], data[o + 3]));
    }

    let mut strings = [String::new(), String::new(), String::new(), String::new()];
    let mut created = 0u64;
    let mut modified = 0u64;
    let meta_end = meta_off.checked_add(meta_len);
    if meta_len >= META_FIXED && meta_end.is_some_and(|e| e <= data.len()) {
        let m = &data[meta_off..meta_end.unwrap()];
        created = be_u64(m, 0).unwrap_or(0);
        modified = be_u64(m, 8).unwrap_or(0);
        let tail = &m[META_FIXED..];
        // Name, version, author, description — one byte of length each, and the
        // strings laid end to end in the same order. Clamped by hand at every
        // step: a file whose declared lengths run past the section it is in
        // yields the bytes that ARE there rather than an error, because its
        // palette is perfectly readable and the palette is what a theme is.
        let mut at = 0usize;
        for (i, out) in strings.iter_mut().enumerate() {
            let len = m[META_LENGTHS + i] as usize;
            let start = at.min(tail.len());
            let end = at.saturating_add(len).min(tail.len());
            *out = latin1(&tail[start..end]);
            at = end;
        }
    }
    let [mut name, version, author, description] = strings;
    if name.is_empty() {
        name = fallback_name.to_string();
    }

    Ok(Appearance {
        name,
        author,
        version,
        description,
        created,
        modified,
        palette,
        path: PathBuf::new(),
    })
}

/// Build a [`Theme`] from a parsed appearance.
///
/// The three known slots set the shape of it; the rest follows from them, so
/// that a theme is always legible even where its author's intent is unknown to
/// us. Fonts and metrics are left alone — a `.hap` does not carry ours, so they
/// come through from `base` untouched.
pub fn to_theme(hap: &Appearance, base: &Theme) -> Theme {
    let pal = &hap.palette;
    let face = pal[SLOT_FACE];
    let title = pal[SLOT_TITLE];
    let title_text = pal[SLOT_TITLE_TEXT];
    let dark = face.luminance() < 0.5;
    let text = if dark { Color::WHITE } else { Color::BLACK };

    // What makes a theme itself: amber for Amber CRT, cyan for TRON, pink for
    // Electric pink. Taken from the low slots only - every palette carries the
    // same fixed block of "List Label" colours (red, orange, yellow, ...)
    // further down, and searching the whole table picked that same pure yellow
    // for all 106 themes. Pure red is skipped for the same reason: it is a
    // fixed slot, present even in the greyscale themes.
    // Bright as well as saturated: #000005 is "fully saturated" by the usual
    // definition and looks like black, which is how a greyscale theme ended up
    // claiming a blue accent.
    let mut accent = title;
    let mut best: Option<(f32, f32)> = None;
    for &c in pal.iter().take(ACCENT_SLOTS) {
        if c == FIXED_RED || c.r().max(c.g()).max(c.b()) < ACCENT_MIN_VALUE {
            continue;
        }
        let key = (c.saturation(), c.luminance());
        // Strictly greater, so the FIRST maximum wins - Python's `max` keeps
        // the earliest on a tie, and `Iterator::max_by` keeps the latest.
        // Measured before believing it: 56 of the 108 community palettes DO
        // tie for the top key, but in every one of the 56 the tied entries hold
        // the same colour value, so first-versus-last would not have changed a
        // single theme in the corpus. The Python's order is kept anyway - it
        // costs nothing, and "no palette I tried distinguishes them" is not the
        // same as "no palette does".
        let better = match best {
            None => true,
            Some(b) => key.0 > b.0 || (key.0 == b.0 && key.1 > b.1),
        };
        if better {
            best = Some(key);
            accent = c;
        }
    }
    if accent.saturation() < 0.15 {
        accent = title;
    }

    let mut theme = base.clone();
    theme.name = hap.name.clone();
    theme.black = Color::BLACK;
    theme.body = face;
    theme.body_light = face.shade(if dark { 0.10 } else { -0.06 });
    theme.chrome = face.shade(if dark { -0.25 } else { -0.12 });
    theme.accent = title;
    theme.accent_hi = title.shade(if title.luminance() < 0.6 { 0.15 } else { -0.15 });
    theme.flash = accent;
    theme.select = accent;
    theme.select_text = if accent.luminance() > 0.55 {
        Color::BLACK
    } else {
        Color::WHITE
    };
    theme.text = text;
    theme.text_dim = text.mix(face, 0.45);
    theme.field_bg = if dark {
        face.shade(-0.55)
    } else {
        Color::WHITE
    };
    theme.field_text = if accent.saturation() > 0.3 {
        accent
    } else {
        text
    };
    theme.bevel_hi = face.shade(0.35);
    theme.bevel_lo = face.shade(-0.45);
    theme.border = face.shade(-0.7);
    // The title bar is drawn with `accent_hi`, and its text with `text`, so a
    // theme whose caption text differs from its body text needs to say so.
    theme.title_text = title_text;
    theme
}

/// Every readable `.hap` in a folder, by name.
///
/// A theme we cannot read is not an error and is silently skipped — `hap.py`'s
/// rule, and it is right: these are twenty-year-old files from a hundred
/// different authors, and one bad file must not empty the Appearance list.
pub fn list_appearances(dir: &Path) -> Vec<Appearance> {
    let mut names: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .filter(|p| {
                p.extension()
                    .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("hap"))
            })
            .collect(),
        Err(_) => return Vec::new(),
    };
    // sorted(os.listdir(...)) - by file name, so the Appearance window lists
    // them the way a file manager would.
    names.sort();
    names.iter().filter_map(|p| parse(p).ok()).collect()
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a `.hap` from the layout in this module's doc comment, so the
    /// parser is checked against what is WRITTEN DOWN rather than against one
    /// file that happens to exist.
    ///
    /// Two of the four strings are empty here so that most tests can go on
    /// naming a name and an author; `synth4` writes all four, which is what the
    /// vendor's files carry and what the four-length layout has to be tested
    /// against.
    fn synth(name: &str, author: &str, palette: &[Color]) -> Vec<u8> {
        synth4(name, "", author, "", palette)
    }

    fn synth4(
        name: &str,
        version: &str,
        author: &str,
        description: &str,
        palette: &[Color],
    ) -> Vec<u8> {
        let strings = [name, version, author, description];
        let meta_off = 0x80usize;
        let meta_len = META_FIXED + strings.iter().map(|s| s.len()).sum::<usize>();
        let col_off = meta_off + meta_len;
        let col_len = PALETTE_ENTRIES * 4;

        let mut d = vec![0u8; col_off + col_len];
        d[..4].copy_from_slice(MAGIC);
        d[4..6].copy_from_slice(&1u16.to_be_bytes());
        d[OFF_META_PTR..OFF_META_PTR + 4].copy_from_slice(&(meta_off as u32).to_be_bytes());
        d[OFF_META_PTR + 4..OFF_META_PTR + 8].copy_from_slice(&(meta_len as u32).to_be_bytes());
        d[OFF_COLOUR_PTR..OFF_COLOUR_PTR + 4].copy_from_slice(&(col_off as u32).to_be_bytes());
        d[OFF_COLOUR_PTR + 4..OFF_COLOUR_PTR + 8].copy_from_slice(&(col_len as u32).to_be_bytes());

        let m = meta_off;
        d[m..m + 8].copy_from_slice(&3_268_000_000_000u64.to_be_bytes());
        d[m + 8..m + 16].copy_from_slice(&3_269_000_000_000u64.to_be_bytes());
        let mut at = m + META_FIXED;
        for (i, part) in strings.iter().enumerate() {
            d[m + META_LENGTHS + i] = part.len() as u8;
            d[at..at + part.len()].copy_from_slice(part.as_bytes());
            at += part.len();
        }

        for (i, c) in palette.iter().enumerate().take(PALETTE_ENTRIES) {
            let o = col_off + i * 4;
            d[o + 1] = c.r();
            d[o + 2] = c.g();
            d[o + 3] = c.b();
        }
        d
    }

    fn windows_classic() -> Vec<Color> {
        let mut pal = vec![Color(0x000000); PALETTE_ENTRIES];
        pal[SLOT_FACE] = Color(0xD4D0C8); // the 3D face colour
        pal[SLOT_TITLE] = Color(0x0A246A); // the active caption
        pal[SLOT_TITLE_TEXT] = Color(0xFFFFFF);
        pal[5] = Color(0xFF0000); // FIXED_RED, must be skipped
        pal[6] = Color(0x000010); // saturated but dark, must be skipped
                                  // The candidate that must win: brighter and MORE saturated than the
                                  // title bar itself, which is a candidate too (0x0A246A is 0.90
                                  // saturated) and beats a merely-colourful slot.
        pal[7] = Color(0x00A0FF);
        pal
    }

    #[test]
    fn a_synthetic_file_parses_and_the_three_anchors_land() {
        let d = synth("Windows Classic", "Haxial", &windows_classic());
        let hap = parse_bytes(&d, "fallback").expect("parses");
        assert_eq!(hap.name, "Windows Classic");
        assert_eq!(hap.author, "Haxial");
        assert_eq!(hap.created, 3_268_000_000_000);
        assert_eq!(hap.modified, 3_269_000_000_000);
        assert_eq!(hap.palette.len(), PALETTE_ENTRIES);
        assert_eq!(hap.palette[SLOT_FACE], Color(0xD4D0C8));
        assert_eq!(hap.palette[SLOT_TITLE], Color(0x0A246A));
        assert_eq!(hap.palette[SLOT_TITLE_TEXT], Color(0xFFFFFF));
    }

    #[test]
    fn a_nameless_file_falls_back_to_its_own_name() {
        let d = synth("", "", &windows_classic());
        assert_eq!(parse_bytes(&d, "Amber CRT").unwrap().name, "Amber CRT");
    }

    #[test]
    fn rubbish_is_rejected_and_never_panics() {
        assert!(matches!(parse_bytes(b"", "x"), Err(HapError::NotHap)));
        assert!(matches!(parse_bytes(b"%HA", "x"), Err(HapError::NotHap)));
        assert!(matches!(
            parse_bytes(b"NOPE...........", "x"),
            Err(HapError::NotHap)
        ));
        assert!(matches!(
            parse_bytes(b"%HAP\0\x01", "x"),
            Err(HapError::Truncated)
        ));

        // Every prefix of a good file, one byte at a time: none may panic and
        // none may claim a palette. Varying the condition rather than checking
        // one truncation point, which is the whole standing lesson.
        let good = synth("T", "A", &windows_classic());
        for n in 0..good.len() {
            match parse_bytes(&good[..n], "x") {
                Err(_) => {}
                Ok(_) => panic!("a {n}-byte prefix must not parse"),
            }
        }
        assert!(parse_bytes(&good, "x").is_ok());
    }

    #[test]
    fn a_lying_section_table_is_rejected_not_wrapped() {
        let mut d = synth("T", "A", &windows_classic());
        // Colour offset and length that would wrap a usize add.
        d[OFF_COLOUR_PTR..OFF_COLOUR_PTR + 8].copy_from_slice(&[0xFF; 8]);
        assert!(matches!(parse_bytes(&d, "x"), Err(HapError::NoColourTable)));

        // A colour section that is inside the file but too short for 204.
        let mut d = synth("T", "A", &windows_classic());
        d[OFF_COLOUR_PTR + 4..OFF_COLOUR_PTR + 8].copy_from_slice(&16u32.to_be_bytes());
        assert!(matches!(parse_bytes(&d, "x"), Err(HapError::NoColourTable)));
    }

    #[test]
    fn a_name_longer_than_its_section_yields_what_is_there() {
        let mut d = synth("Tron", "Bit", &windows_classic());
        let m = 0x80usize;
        d[m + META_LENGTHS] = 255;
        let hap = parse_bytes(&d, "x").unwrap();
        // The clamp: the name swallows what is there and the strings after it
        // start where it stopped, which is at the end. A palette that is
        // perfectly readable is still read.
        assert_eq!(hap.name, "TronBit");
        assert_eq!(hap.author, "");
        assert_eq!(hap.palette[SLOT_FACE], Color(0xD4D0C8));
    }

    /// The four strings, in the order the vendor's files carry them.
    ///
    /// This is the case `hap.py` got wrong and this module inherited: a `u16be`
    /// author length read at `+0x24` starts its slice at the VERSION, so the
    /// author came out as `1.0Max Rudber` — the version, then the author with
    /// as many characters cut off the end as the version added to the front.
    #[test]
    fn the_metadata_carries_four_strings() {
        let d = synth4(
            "Aluminum Alloy",
            "1.0",
            "Max Rudberg",
            "ported by abbaZaba",
            &windows_classic(),
        );
        let hap = parse_bytes(&d, "x").unwrap();
        assert_eq!(hap.name, "Aluminum Alloy");
        assert_eq!(hap.version, "1.0");
        assert_eq!(hap.author, "Max Rudberg");
        assert_eq!(hap.description, "ported by abbaZaba");
    }

    /// `Alternate Romp.hap`'s own lengths: `0e 00 00 09`.
    ///
    /// A name, no version, **no author**, and a nine-byte description reading
    /// `by Haxial`. The old two-length reading reported that description as the
    /// author and looked entirely correct doing it — which is why the four-byte
    /// layout was checked against all 108 files rather than against one.
    #[test]
    fn a_file_with_no_author_reports_none() {
        let d = synth4("Alternate Romp", "", "", "by Haxial", &windows_classic());
        let hap = parse_bytes(&d, "x").unwrap();
        assert_eq!(hap.name, "Alternate Romp");
        assert_eq!(hap.version, "");
        assert_eq!(hap.author, "");
        assert_eq!(hap.description, "by Haxial");
    }

    #[test]
    fn to_theme_derives_a_legible_look_and_picks_a_real_accent() {
        let hap = parse_bytes(&synth("WC", "H", &windows_classic()), "x").unwrap();
        let t = to_theme(&hap, &Theme::default());
        assert_eq!(t.name, "WC");
        assert_eq!(t.body, Color(0xD4D0C8));
        assert_eq!(t.accent, Color(0x0A246A));
        assert_eq!(t.title_text, Color(0xFFFFFF));
        // A light face means black text and a white field.
        assert_eq!(t.text, Color::BLACK);
        assert_eq!(t.field_bg, Color::WHITE);
        // FIXED_RED and the near-black blue are both skipped; slot 7 wins.
        assert_eq!(t.select, Color(0x00A0FF));
        // Fonts and metrics come through from the base untouched: a .hap
        // carries no fonts.
        let base = Theme::default();
        assert_eq!(t.font, base.font);
        assert_eq!(t.row_h, base.row_h);
        assert_eq!(t.pad, base.pad);
    }

    #[test]
    fn a_greyscale_theme_does_not_invent_an_accent() {
        // Every candidate unsaturated, so the accent must fall back to the
        // title bar rather than to whatever noise scored highest.
        let mut pal = vec![Color(0x000000); PALETTE_ENTRIES];
        pal[SLOT_FACE] = Color(0x202020);
        pal[SLOT_TITLE] = Color(0x606060);
        pal[SLOT_TITLE_TEXT] = Color(0xFFFFFF);
        pal[4] = Color(0xFF0000); // the fixed red, present even here
        pal[5] = Color(0x909090);
        let hap = parse_bytes(&synth("Grey", "", &pal), "x").unwrap();
        let t = to_theme(&hap, &Theme::default());
        assert_eq!(t.select, Color(0x606060));
        assert_eq!(t.text, Color::WHITE); // dark face
        assert_eq!(t.field_text, Color::WHITE); // unsaturated accent, so text
    }

    /// The 108 community files in the Wineskin bundle, if they are here.
    ///
    /// `vendor/` is gitignored and holds nobody's redistributable binaries, so
    /// this prints SKIP and passes when it is absent — the `kdx-proto`
    /// `capture.txt` precedent.
    fn vendor_dir() -> Option<PathBuf> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vendor/KDX Suite_mac/.KDX Suite.app/Contents/SharedSupport")
            .join("prefix/drive_c/KDX Client/Appearances");
        p.is_dir().then_some(p)
    }

    #[test]
    fn every_community_theme_parses_and_stays_legible() {
        let Some(dir) = vendor_dir() else {
            eprintln!("SKIP: no vendor/ appearances (vendor/ is gitignored)");
            return;
        };
        let all = list_appearances(&dir);
        assert!(
            all.len() > 100,
            "expected the whole bundle, got {}",
            all.len()
        );
        let base = Theme::default();
        for hap in &all {
            assert_eq!(hap.palette.len(), PALETTE_ENTRIES, "{}", hap.name);
            let t = to_theme(hap, &base);
            // The property to_theme CLAIMS: whatever the author's palette, the
            // body and the text on it are far enough apart to read.
            let d = (t.body.luminance() - t.text.luminance()).abs();
            assert!(d > 0.25, "{} body/text contrast {d}", hap.name);
            // And the same for a selected row, which is the other pair a
            // derived theme can get wrong.
            let ds = (t.select.luminance() - t.select_text.luminance()).abs();
            assert!(ds > 0.25, "{} select contrast {ds}", hap.name);
            // The four-string layout, checked against the corpus it was
            // measured on rather than only against a file this file writes: a
            // version leaking into the author is exactly what the old two-length
            // reading did, and `1.0` in front of a person's name is the shape it
            // took. `Alternate Romp` is the file that proves this is not merely
            // "authors do not begin with a digit" — its author is EMPTY and its
            // description is what the old code showed.
            assert!(
                !hap.author.starts_with(|c: char| c.is_ascii_digit()),
                "{}: author {:?} looks like a version",
                hap.name,
                hap.author
            );
        }
        // Every one of the 108 declares four lengths that fit the section they
        // are in; a single file that did not would leave a string empty here.
        let with_author = all.iter().filter(|h| !h.author.is_empty()).count();
        let with_version = all.iter().filter(|h| !h.version.is_empty()).count();
        // 37 and 39 of the 108, measured. The bound is well under both so that
        // it fails on a layout that has come adrift rather than on one file
        // somebody adds to the folder — a wrong reading empties these entirely,
        // it does not shave two off them.
        assert!(
            with_author >= 30 && with_version >= 30,
            "{with_author} named an author and {with_version} a version, out of {}",
            all.len()
        );
        eprintln!(
            "{} community appearances parsed; {with_author} name an author",
            all.len()
        );
    }

    #[test]
    fn standard_hap_is_the_windows_classic_look() {
        // The file the three anchors were identified from. If this ever stops
        // holding, the anchors are wrong and docs/THEMES.md has to change with them.
        let Some(dir) = vendor_dir() else {
            eprintln!("SKIP: no vendor/ appearances (vendor/ is gitignored)");
            return;
        };
        let hap = parse(&dir.join("standard.hap")).expect("standard.hap parses");
        assert_eq!(hap.palette[SLOT_FACE], Color(0xD4D0C8));
        assert_eq!(hap.palette[SLOT_TITLE], Color(0x0A246A));
    }
}
