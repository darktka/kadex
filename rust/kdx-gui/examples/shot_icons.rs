//! The user-icon path's artifacts: one contact sheet and one text log, into
//! `captures/rust12/`.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_icons [EXTRA.png ...]
//! ```
//!
//! Headless — no window, no event loop, no network. It decodes through the
//! real [`kdx_gui::icon::decode`], turns the result into the real
//! [`kdx_ui::IndexedImage`] the user list will draw, and blits it through the
//! same `RasterSurface` the client paints with. What comes out is what a person
//! would see in the identity window's preview.
//!
//! # Why this exists as well as `tests/icons.rs`
//!
//! The tests prove the numbers: palette sizes, indices in range, which error a
//! hostile file gets. They cannot prove the thing this feature is actually
//! for — that a photograph still *looks like itself* after being thrown at 1024
//! pixels and 256 colours. Nearest-neighbour resizing and a count-based
//! quantiser are both easy to get subtly wrong in a way that keeps every
//! assertion green: a transposed axis, an off-by-one palette (§6.1's own
//! history: two errors that cancelled in the header size and left every colour
//! shifted by one entry with a *perfect silhouette*), a blue-red swap. Every
//! one of those is obvious in a picture and invisible in a test.
//!
//! *Every overflow in this project has been found by a person looking at a
//! screen.*
//!
//! # The photograph
//!
//! `captures/rust12/icon_photo.png` is 480x320 of sky, sea and sand with
//! per-pixel noise — 13,369 distinct colours — written by zlib's own
//! compressor with the Paeth filter on every row. That last part is the point:
//! this project's own `Buffer::write_png` writes *stored* deflate with filter 0
//! and would exercise neither dynamic Huffman nor a single unfilter path, so it
//! is the right writer for a reproducible screenshot and the wrong one for a
//! decoder fixture. Extra paths on the command line are decoded too, which is
//! how a genuine camera photograph off this machine was run through without
//! committing somebody's picture to the repository.
//!
//! # The refusals are in the picture on purpose
//!
//! The bottom panel is every way this can fail, each with the exact sentence
//! [`kdx_gui::icon::IconError`]'s `Display` produces. Those sentences are the
//! whole user-facing surface of a decision to parse untrusted files, and a
//! sentence nobody has read is a sentence nobody has checked.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use kdx_gui::icon::{self, IconError};
use kdx_net::messages;
use kdx_ui::raster::{Buffer, RasterSurface};
use kdx_ui::text::FontBank;
use kdx_ui::theme::{Family, FontSpec, Style};
use kdx_ui::{Anchor, Color, Point, Rect, Surface, Theme};

const W: u32 = 1024;
const H: u32 = 800;

/// Where the artifacts go. `KDX_CAPTURES` overrides it, which is what lets
/// this example be run out of a scratch copy of the workspace while the other
/// five owners' modules are still landing — the pictures still arrive in the
/// repository's own `captures/rust12/` and not in a temporary directory.
fn captures() -> PathBuf {
    match std::env::var_os("KDX_CAPTURES") {
        Some(d) => PathBuf::from(d),
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust12"),
    }
}

fn main() {
    let th = Theme::default();
    let mut log = String::new();
    let _ = writeln!(
        log,
        "kdx-gui icon path — cargo run -p kdx-gui --example shot_icons\n\
         MAX_PNG_BYTES={} MAX_DECODED_BYTES={} MAX_DIM={} MAX_COLOURS={}\n\
         timings below are a {} build\n",
        icon::MAX_PNG_BYTES,
        icon::MAX_DECODED_BYTES,
        icon::MAX_DIM,
        icon::MAX_COLOURS,
        // Worth stating beside the numbers: the quantiser's snap loop is the
        // one part of this that is not trivially fast, and debug is roughly an
        // order of magnitude off what ships.
        if cfg!(debug_assertions) { "debug" } else { "release" }
    );

    // --- what gets decoded --------------------------------------------------
    let mut sources: Vec<(String, Vec<u8>)> = Vec::new();
    let photo = captures().join("icon_photo.png");
    match std::fs::read(&photo) {
        Ok(b) => sources.push(("photograph 480x320".into(), b)),
        Err(e) => eprintln!("no {}: {e}", photo.display()),
    }
    for arg in std::env::args().skip(1) {
        match std::fs::read(&arg) {
            Ok(b) => sources.push((
                format!(
                    "argv: {}",
                    Path::new(&arg).file_name().unwrap_or_default().to_string_lossy()
                ),
                b,
            )),
            Err(e) => eprintln!("no {arg}: {e}"),
        }
    }
    sources.push(("flat 4-colour 2x2".into(), rgb(2, 2, |x, y| {
        [0xE0_20_20, 0x20_A0_40, 0x20_40_E0, 0x10_10_10][(y * 2 + x) as usize]
    })));
    sources.push(("gradient 64x64".into(), rgb(64, 64, |x, y| {
        (x * 4) << 16 | (y * 4) << 8 | ((x ^ y) * 4)
    })));
    sources.push(("soft alpha over white".into(), rgba_disc(48)));
    sources.push(("greyscale ramp 16x16".into(), grey_ramp(16)));
    sources.push(("one pixel".into(), rgb(1, 1, |_, _| 0x40_80_C0)));
    sources.push(("wide 200x8".into(), rgb(200, 8, |x, y| {
        (x % 256) << 16 | (y * 30) << 8 | 0x60
    })));

    // --- decode, and time it ------------------------------------------------
    let mut cells: Vec<(String, String, messages::Icon)> = Vec::new();
    for (name, bytes) in &sources {
        let t0 = std::time::Instant::now();
        match icon::decode(bytes) {
            Ok(ic) => {
                let ms = t0.elapsed().as_secs_f64() * 1000.0;
                let block = icon::to_block(&ic);
                let facts = format!(
                    "{} colours, {}bpp, block {}",
                    ic.palette.len(),
                    ic.bpp,
                    match &block {
                        Ok(b) => format!("{} B", b.len()),
                        Err(e) => format!("REFUSED: {e}"),
                    }
                );
                let _ = writeln!(
                    log,
                    "OK   {name:<24} {} B on disk -> {} colours, {}bpp, {}, {ms:.2} ms",
                    bytes.len(),
                    ic.palette.len(),
                    ic.bpp,
                    match &block {
                        Ok(b) => format!("block {} B round-trips", b.len()),
                        Err(e) => format!("block REFUSED: {e}"),
                    }
                );
                cells.push((name.clone(), facts, ic));
            }
            Err(e) => {
                let _ = writeln!(log, "FAIL {name:<24} {e}");
                eprintln!("{name}: {e}");
            }
        }
    }

    // --- every way it can be refused ---------------------------------------
    //
    // Built here rather than borrowed from the tests, because what is being
    // photographed is the SENTENCE, and a sentence is only worth anything
    // beside the file that provoked it.
    let refusals: Vec<(String, IconError)> = vec![
        ("an empty file", icon::decode(&[])),
        ("a GIF", icon::decode(b"GIF89a\x01\x00\x01\x00\x00\x00\x00")),
        ("a PNG cut off after 40 bytes", {
            let full = rgb(16, 16, |x, y| (x << 20) | (y << 8));
            icon::decode(&full[..40])
        }),
        (
            "a header claiming 100000x100000 (67 bytes on disk)",
            icon::decode(&lying(100_000, 100_000)),
        ),
        (
            "8000x8000: legal dimensions, 183 MB decoded",
            icon::decode(&lying(8000, 8000)),
        ),
        ("a picture with no pixels", icon::decode(&lying(0, 4))),
    ]
    .into_iter()
    .filter_map(|(what, r)| r.err().map(|e| (what.to_string(), e)))
    .collect();

    let _ = writeln!(log, "\nrefusals, as the identity window shows them:");
    for (what, e) in &refusals {
        let _ = writeln!(log, "  {what}\n    {e}");
    }

    // --- draw ---------------------------------------------------------------
    let mut buf = Buffer::new(W, H);
    let mut fonts = FontBank::new();
    {
        let mut s = RasterSurface::new(&mut buf, &mut fonts, 1.0);
        s.fill(Rect::new(0, 0, W as i32, H as i32), th.body);
        let bold = FontSpec::new(Family::Sans, 13, Style { bold: true, italic: false });
        let small = FontSpec::new(Family::Sans, 11, Style::default());
        let mono = FontSpec::new(Family::Mono, 11, Style::default());

        s.text(
            Point::new(16, 14),
            "kdx-gui: a picture off the disk -> the 32x32 indexed block §6.1 puts on the wire",
            th.text,
            bold,
            Anchor::NorthWest,
        );
        s.text(
            Point::new(16, 32),
            "each cell: the icon at 4x, 2x and 1x, then its palette. \
             1x is the size other people see it at.",
            th.text_dim,
            small,
            Anchor::NorthWest,
        );

        for (i, (name, facts, ic)) in cells.iter().enumerate() {
            let (cx, cy) = (16 + (i % 3) as i32 * 332, 52 + (i / 3) as i32 * 172);
            s.fill(Rect::new(cx, cy, 320, 164), th.chrome);
            s.outline(Rect::new(cx, cy, 320, 164), th.border);
            // Clipped to the cell, because a label that escapes its box is the
            // bug this whole project keeps finding by looking at pictures. When
            // `text::clip` lands (owner 2), this becomes that call.
            s.push_clip(Rect::new(cx + 1, cy + 1, 318, 162));
            s.text(Point::new(cx + 8, cy + 6), name, th.text, bold, Anchor::NorthWest);
            s.text(Point::new(cx + 8, cy + 22), facts, th.text_dim, small, Anchor::NorthWest);

            let img = icon::to_image(ic);
            s.blit_indexed(Point::new(cx + 8, cy + 40), &img, 4, 1);
            s.blit_indexed(Point::new(cx + 144, cy + 40), &img, 2, 1);
            s.blit_indexed(Point::new(cx + 144, cy + 108), &img, 1, 1);
            // The user list draws at sample 2 to fit a 32x32 into an 18 px row;
            // beside the 1x it shows what decimation costs.
            s.blit_indexed(Point::new(cx + 182, cy + 108), &img, 1, 2);

            // The palette itself, 16 to a row. A shifted-by-one palette (§6.1's
            // old bug) shows here as a strip whose first swatch is missing.
            for (n, c) in ic.palette.iter().enumerate().take(256) {
                let (px, py) = (cx + 216 + (n % 16) as i32 * 6, cy + 40 + (n / 16) as i32 * 6);
                s.fill(Rect::new(px, py, 5, 5), Color::rgb(c[0], c[1], c[2]));
            }
            s.pop_clip();
        }

        // --- the refusals ---------------------------------------------------
        let ry = 52 + cells.len().div_ceil(3) as i32 * 172 + 4;
        // On `chrome`, not on the window set's `body`: `accent_hi` is where §5.5
        // puts this sentence, and the identity window's status label sits on a
        // window's content colour. Drawn on the darker ground the first time,
        // the red was barely legible — which is a fact about the pairing, and
        // the identity window is where it matters.
        s.fill(Rect::new(8, ry - 4, W as i32 - 16, H as i32 - ry - 4), th.chrome);
        s.text(
            Point::new(16, ry),
            "and every way it can be refused — this is the sentence the identity window shows:",
            th.text,
            bold,
            Anchor::NorthWest,
        );
        for (n, (what, e)) in refusals.iter().enumerate() {
            let y = ry + 20 + n as i32 * 26;
            s.text(Point::new(24, y), what, th.text_dim, mono, Anchor::NorthWest);
            s.text(
                Point::new(24, y + 12),
                &e.to_string(),
                th.accent_hi,
                small,
                Anchor::NorthWest,
            );
        }
    }

    let png = captures().join("icons.png");
    buf.write_png(&png).expect("the contact sheet writes");
    let txt = captures().join("icons.txt");
    std::fs::write(&txt, &log).expect("the log writes");
    print!("{log}");
    println!("wrote {}", png.display());
    println!("wrote {}", txt.display());
}

// =============================================================================
// Fixtures — see `tests/icons.rs` on why they are generated and not committed
// =============================================================================

/// Truecolour, through this project's own PNG writer.
fn rgb(w: u32, h: u32, f: impl Fn(u32, u32) -> u32) -> Vec<u8> {
    let mut b = Buffer::new(w, h);
    for y in 0..h {
        for x in 0..w {
            b.px[(y * w + x) as usize] = f(x, y);
        }
    }
    b.png_bytes()
}

/// A soft-edged disc on full transparency — the case where "keep the alpha" and
/// "composite over white" look completely different, and only one of them is
/// what everybody else will see.
fn rgba_disc(n: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    for y in 0..n {
        raw.push(0u8);
        for x in 0..n {
            let (dx, dy) = (x as f32 - n as f32 / 2.0, y as f32 - n as f32 / 2.0);
            let d = (dx * dx + dy * dy).sqrt() / (n as f32 / 2.0);
            let a = (255.0 * (1.0 - d).clamp(0.0, 1.0) * 1.6).min(255.0) as u8;
            raw.extend_from_slice(&[0x20, 0x40, 0xA0, a]);
        }
    }
    hand_png(n, n, 6, &raw)
}

/// Eight-bit greyscale, which `Transformations::normalize_to_color8` leaves as
/// one channel — the colour type the app contract's "exactly two reach our
/// code" did not count.
fn grey_ramp(n: u32) -> Vec<u8> {
    let mut raw = Vec::new();
    for y in 0..n {
        raw.push(0u8);
        for x in 0..n {
            raw.push(((x + y) * 255 / (2 * n - 2)) as u8);
        }
    }
    hand_png(n, n, 0, &raw)
}

/// A header that says one thing and a file that contains another.
fn lying(w: u32, h: u32) -> Vec<u8> {
    hand_png(w, h, 2, b"\0\0\0\0")
}

fn hand_png(w: u32, h: u32, colour: u8, raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, colour, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib_stored(raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    let mut crc = 0xFFFF_FFFFu32;
    for &b in kind.iter().chain(data) {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_be_bytes());
}

fn zlib_stored(raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    let mut rest = raw;
    loop {
        let n = rest.len().min(0xFFFF);
        let last = n == rest.len();
        out.push(u8::from(last));
        out.extend_from_slice(&(n as u16).to_le_bytes());
        out.extend_from_slice(&(!(n as u16)).to_le_bytes());
        out.extend_from_slice(&rest[..n]);
        rest = &rest[n..];
        if last {
            break;
        }
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &v in raw {
        a = (a + v as u32) % 65521;
        b = (b + a) % 65521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}
