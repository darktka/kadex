//! The user-icon path, end to end and without a screen or a socket.
//!
//! `kdx_gui::icon::decode` is pure, so every one of these runs in a few
//! milliseconds and none of them touches `~/.kdx`, a server, or a committed
//! binary fixture. **The fixtures are generated here**, for the reason the
//! slice-7 contract gives: a committed `.png` is a blob nobody in a review can
//! read, and the interesting inputs — a header that lies about its size, a
//! truncated file, a picture that is all one colour in its bottom three bits —
//! are easier to *state* in code than to describe in a filename.
//!
//! Two independent writers produce them, on purpose:
//!
//! * [`kdx_ui::raster::Buffer::png_bytes`], this project's own PNG writer, for
//!   every honest truecolour case. Our decoder reading our writer is a
//!   cross-check between two implementations in this tree that share no code.
//! * [`raw_png`] below, for everything `Buffer` cannot say: RGBA, greyscale,
//!   and a header that claims a size the file does not contain. `Buffer` only
//!   writes honest 8-bit truecolour, which is exactly right for a screenshot
//!   and useless for testing a decoder against a hostile file.
//!
//! The photograph — a real one, through a real encoder — is not here. It is
//! `examples/shot_icons.rs`, because what it proves (that a 24-bit photograph
//! comes out as a recognisable 32x32) is a thing a person has to look at.
//! Every overflow in this project has been found by somebody looking at a
//! screen.

use kdx_gui::icon::{self, IconError, MAX_DECODED_BYTES, MAX_DIM, MAX_PNG_BYTES};
use kdx_net::messages;
use kdx_ui::raster::Buffer;

// =============================================================================
// Fixtures
// =============================================================================

/// A truecolour PNG through this project's own writer, `f(x, y) -> 0xRRGGBB`.
fn rgb_png(w: u32, h: u32, f: impl Fn(u32, u32) -> u32) -> Vec<u8> {
    let mut b = Buffer::new(w, h);
    for y in 0..h {
        for x in 0..w {
            b.px[(y * w + x) as usize] = f(x, y);
        }
    }
    b.png_bytes()
}

/// A PNG built by hand, so the header can be made to disagree with the file.
///
/// `colour` and `depth` go into the IHDR unchecked and `raw` is the scanline
/// data verbatim (filter byte included, or not — a fixture that never reaches
/// `next_frame` does not need one). Stored deflate blocks, so no compressor is
/// involved and the bytes are the bytes.
fn raw_png(w: u32, h: u32, colour: u8, depth: u8, raw: &[u8]) -> Vec<u8> {
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[depth, colour, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &zlib_stored(raw));
    chunk(&mut out, b"IEND", &[]);
    out
}

/// One scanline of `channels`-channel 8-bit samples, filter byte 0 in front.
fn scanline(px: &[&[u8]]) -> Vec<u8> {
    let mut row = vec![0u8];
    for p in px {
        row.extend_from_slice(p);
    }
    row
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

// =============================================================================
// Hostile input — the whole reason this module has a dependency behind it
// =============================================================================

#[test]
fn nothing_at_all_is_a_sentence_and_not_a_panic() {
    let e = icon::decode(&[]).unwrap_err();
    assert!(matches!(e, IconError::Unreadable(_)), "{e:?}");
    // The person reads this, so it has to say something.
    assert!(e.to_string().contains("PNG"), "{e}");
}

#[test]
fn another_format_is_told_which_one_we_read() {
    // Tk read GIF and PPM as well, so somebody arriving from `impl/` or from
    // the vendor client will hand this window a `.gif`.
    let e = icon::decode(b"GIF89a\x01\x00\x01\x00\x00\x00\x00").unwrap_err();
    assert_eq!(
        e,
        IconError::Unreadable("that is not a PNG file; this client reads PNG".into())
    );
}

#[test]
fn a_truncated_file_is_a_message() {
    let full = rgb_png(8, 8, |x, y| (x << 16) | (y << 8) | 0x40);
    for cut in [9, 20, 33, 40, full.len() / 2, full.len() - 14] {
        match icon::decode(&full[..cut]) {
            Err(IconError::Unreadable(_)) => {}
            other => panic!("cut at {cut} of {}: {other:?}", full.len()),
        }
    }

    // And the condition varied, because the first draft of this test asserted
    // `full.len() - 1` and failed: dropping the last byte takes the IEND's CRC
    // with it, and the decoder does not care — every IDAT was present, so every
    // pixel was. That is correct behaviour and not truncation in any sense that
    // reaches a person, so it is written down rather than asserted away.
    assert!(icon::decode(&full[..full.len() - 1]).is_ok());
}

#[test]
fn a_header_that_lies_is_refused_before_the_decoder_sees_the_data() {
    // 100,000 x 100,000 with four bytes of nonsense where the pixels go: a few
    // hundred bytes on disk, 40 GB decoded. The IDAT is deliberately garbage,
    // so an `Unreadable` here would mean we had got as far as the data — and
    // getting that far is the bug this test exists to catch.
    let png = raw_png(100_000, 100_000, 2, 8, b"\0\0\0\0");
    assert!(png.len() < 100, "the whole attack is {} bytes", png.len());
    assert_eq!(
        icon::decode(&png).unwrap_err(),
        IconError::Dimensions {
            w: 100_000,
            h: 100_000
        }
    );
}

#[test]
fn one_pixel_over_the_line_is_refused_and_one_under_it_is_not() {
    // Vary the condition. A bound tested only far past itself is a bound whose
    // comparison could be the wrong one and never say so.
    let over = raw_png(MAX_DIM + 1, 4, 2, 8, b"\0");
    assert_eq!(
        icon::decode(&over).unwrap_err(),
        IconError::Dimensions {
            w: MAX_DIM + 1,
            h: 4
        }
    );
    // At exactly MAX_DIM the dimension check passes and the *next* one speaks,
    // which is the frame buffer. Different error, same refusal.
    let at = raw_png(MAX_DIM, MAX_DIM, 2, 8, b"\0");
    assert_eq!(
        icon::decode(&at).unwrap_err(),
        IconError::Bomb {
            needs: MAX_DIM as u64 * MAX_DIM as u64 * 3
        }
    );
}

#[test]
fn a_bomb_with_legal_dimensions_is_stopped_by_the_frame_buffer_check() {
    // This is the case `set_limits` does NOT catch: both axes are inside
    // MAX_DIM, so nothing about the header is suspicious, and the product is
    // 192 MiB. The crate would have handed us `output_buffer_size` and waited
    // for us to allocate it.
    let png = raw_png(8000, 8000, 2, 8, b"\0\0\0\0");
    let needs = 8000u64 * 8000 * 3;
    assert!(needs > MAX_DECODED_BYTES);
    assert_eq!(icon::decode(&png).unwrap_err(), IconError::Bomb { needs });
    assert!(
        icon::decode(&png).unwrap_err().to_string().contains("64.0M"),
        "the sentence names the ceiling"
    );
}

#[test]
fn no_pixels_at_all_is_empty_and_not_a_division() {
    // `imageload.py::load_indexed` raised ValueError("no pixels in %s") here,
    // and `resize` would divide by a zero height without this.
    for (w, h) in [(0, 8), (8, 0), (0, 0)] {
        assert_eq!(
            icon::decode(&raw_png(w, h, 2, 8, b"\0")).unwrap_err(),
            IconError::Empty,
            "{w}x{h}"
        );
    }
}

#[test]
fn a_missing_file_and_an_enormous_one_are_both_sentences() {
    let dir = std::env::temp_dir().join(format!("kdx-icon-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();

    let missing = dir.join("nothing-here.png");
    assert!(matches!(
        icon::load(&missing).unwrap_err(),
        IconError::Unreadable(_)
    ));

    // MAX_PNG_BYTES + 1, and the content is irrelevant: the length is checked
    // before a byte of it is parsed.
    let big = dir.join("huge.png");
    std::fs::write(&big, vec![0u8; MAX_PNG_BYTES as usize + 1]).unwrap();
    assert_eq!(
        icon::load(&big).unwrap_err(),
        IconError::TooBig {
            bytes: MAX_PNG_BYTES + 1
        }
    );

    // And one byte under it is let through to the decoder, which then has its
    // own opinion. Proves the comparison, not just that a big file is refused.
    let ok = dir.join("just-under.png");
    std::fs::write(&ok, vec![0u8; MAX_PNG_BYTES as usize]).unwrap();
    assert!(matches!(
        icon::load(&ok).unwrap_err(),
        IconError::Unreadable(_)
    ));

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn no_mutation_of_a_valid_file_can_panic() {
    // The claim in the module doc is "nothing here panics", and the honest way
    // to test a claim about *every* malformed file is to make a lot of them.
    // Deterministic, so a failure is reproducible from the seed alone.
    let good = rgb_png(16, 12, |x, y| (x * 16) << 16 | (y * 20) << 8 | 0x80);
    let mut seed = 0x243F_6A88_85A3_08D3u64;
    let mut ok = 0usize;
    for _ in 0..2000 {
        let mut bytes = good.clone();
        // xorshift64*, three bytes clobbered per round.
        for _ in 0..3 {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            let at = (seed as usize) % bytes.len();
            bytes[at] = (seed >> 32) as u8;
        }
        if icon::decode(&bytes).is_ok() {
            ok += 1;
        }
    }
    // Most mutations break a CRC and are refused; some land in a pixel and
    // decode fine. Both outcomes are correct — the point is that neither is a
    // panic, and that the loop got all the way here.
    assert!(ok < 2000);
}

// =============================================================================
// The decode itself
// =============================================================================

/// Every index in range, 32 rows of 32, and the palette within §6.1's limits.
fn well_formed(ic: &messages::Icon) {
    assert_eq!(ic.rows.len(), messages::ICON_H);
    assert!(ic.rows.iter().all(|r| r.len() == messages::ICON_W));
    assert!((1..=256).contains(&ic.palette.len()), "{}", ic.palette.len());
    assert!(ic
        .rows
        .iter()
        .flatten()
        .all(|&i| (i as usize) < ic.palette.len()));
    let four = ic.palette.len() <= 16;
    assert_eq!(ic.version, if four { 1 } else { 3 });
    assert_eq!(ic.bpp, if four { 4 } else { 8 });
}

#[test]
fn four_colours_land_in_four_quadrants() {
    // 2x2 scaled to 32x32 by `_resize`'s nearest-neighbour: the source pixel
    // for column x is `min(w - 1, x * w // 32)`, which is 0 for x < 16 and 1
    // after it. So the four colours become four exact 16x16 blocks, and any
    // rounding drift in the port shows up as a seam in the wrong place.
    let want = [0xFF_0000u32, 0x00_FF00, 0x00_00FF, 0x12_3456];
    let png = rgb_png(2, 2, |x, y| want[(y * 2 + x) as usize]);
    let ic = icon::decode(&png).unwrap();
    well_formed(&ic);
    assert_eq!(ic.palette.len(), 4);
    for y in 0..32 {
        for x in 0..32 {
            let q = (y / 16) * 2 + (x / 16);
            let c = ic.palette[ic.rows[y][x] as usize];
            let rgb = (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32;
            assert_eq!(rgb, want[q], "at {x},{y}");
        }
    }
}

#[test]
fn one_pixel_fills_the_icon() {
    let ic = icon::decode(&rgb_png(1, 1, |_, _| 0x80_40_20)).unwrap();
    well_formed(&ic);
    assert_eq!(ic.palette, vec![[0x80, 0x40, 0x20]]);
    assert!(ic.rows.iter().flatten().all(|&i| i == 0));
}

#[test]
fn nearest_neighbour_is_the_pythons_formula_and_not_a_near_miss() {
    // A size that divides badly on both axes, and every source pixel a
    // different colour, so the mapping is recoverable from the result. The
    // expectation is recomputed here from `_resize` rather than copied from a
    // run: a golden vector taken from our own output would agree with a wrong
    // port just as happily.
    let (w, h) = (7u32, 11u32);
    let col = |x: u32, y: u32| (x * 8 + 16) << 16 | (y * 8 + 16) << 8 | 0x99;
    let ic = icon::decode(&rgb_png(w, h, col)).unwrap();
    for y in 0..32usize {
        for x in 0..32usize {
            let sx = ((x * w as usize) / 32).min(w as usize - 1) as u32;
            let sy = ((y * h as usize) / 32).min(h as usize - 1) as u32;
            let c = ic.palette[ic.rows[y][x] as usize];
            let rgb = (c[0] as u32) << 16 | (c[1] as u32) << 8 | c[2] as u32;
            assert_eq!(rgb, col(sx, sy), "at {x},{y} -> {sx},{sy}");
        }
    }
}

#[test]
fn far_more_colours_than_the_palette_holds_still_come_out_legal() {
    // 1024 distinct colours, all spaced 8 apart, so `& 0xF8` does not merge a
    // single one of them: the coarse pass cannot help and the quantiser has to
    // fall through to "keep the 256 commonest and snap the rest". Every count
    // is 1, so the tie-break decides the whole palette — which is precisely the
    // case a HashMap would have made non-deterministic.
    let png = rgb_png(32, 32, |x, y| (x * 8) << 16 | (y * 8) << 8 | 0x08);
    let ic = icon::decode(&png).unwrap();
    well_formed(&ic);
    assert_eq!(ic.palette.len(), 256);
    // And it is stable: the same bytes give the same palette, twice.
    assert_eq!(icon::decode(&png).unwrap(), ic);
}

#[test]
fn the_five_bit_pass_alone_is_enough_when_it_can_be() {
    // 1024 colours that differ only below the fifth bit. `_quantise`'s comment
    // is that rounding to 5 bits "alone is usually enough for a 32x32"; here it
    // takes 1024 down to exactly one, which is the strongest form of that.
    // 512 distinct colours — the most that CAN differ only below the fifth
    // bit, since three channels of three free bits is 8*8*8. The first draft
    // of this test used 64 and proved nothing at all: the coarse pass never
    // ran, because it only runs above 256.
    let png = rgb_png(32, 32, |x, y| {
        let i = y * 32 + x;
        0x40_80_C0 | ((i & 7) << 16) | (((i >> 3) & 7) << 8) | ((i >> 6) & 7)
    });
    let ic = icon::decode(&png).unwrap();
    well_formed(&ic);
    assert_eq!(ic.palette, vec![[0x40, 0x80, 0xC0]]);
    assert_eq!(ic.bpp, 4, "one colour packs two pixels to the byte");
}

#[test]
fn a_tie_is_broken_by_first_appearance_in_the_image() {
    // Two colours, 512 pixels each. Nothing but the order they were first seen
    // in can decide which is palette entry 0, and row-major first-seen is what
    // Python's ordered dict plus stable sort gave `_quantise`.
    let top = rgb_png(2, 2, |_, y| if y == 0 { 0x11_22_33 } else { 0xAA_BB_CC });
    let bot = rgb_png(2, 2, |_, y| if y == 0 { 0xAA_BB_CC } else { 0x11_22_33 });
    assert_eq!(icon::decode(&top).unwrap().palette[0], [0x11, 0x22, 0x33]);
    assert_eq!(icon::decode(&bot).unwrap().palette[0], [0xAA, 0xBB, 0xCC]);
}

// =============================================================================
// The colour types the contract did not count
// =============================================================================

#[test]
fn greyscale_is_a_colour_type_too() {
    // A photograph saved as greyscale is not exotic, and EXPAND does not turn
    // 8-bit grey into RGB — so a decoder that assumed "RGB or RGBA" would read
    // one channel as three and produce stripes.
    let rows: Vec<u8> = (0..4u8)
        .flat_map(|y| scanline(&[&[y * 60], &[y * 60], &[y * 60], &[y * 60]]))
        .collect();
    let ic = icon::decode(&raw_png(4, 4, 0, 8, &rows)).unwrap();
    well_formed(&ic);
    assert_eq!(ic.palette.len(), 4);
    for c in &ic.palette {
        assert!(c[0] == c[1] && c[1] == c[2], "grey stayed grey: {c:?}");
    }
}

#[test]
fn a_fully_transparent_picture_comes_out_white_and_not_black() {
    // §6.1 has no transparent index, so the preview must show what the wire
    // will carry. Black would be what an un-composited RGBA read gives, and it
    // is the failure this test names.
    let rows: Vec<u8> = (0..2)
        .map(|_| scanline(&[&[0, 0, 0, 0], &[0, 0, 0, 0]]))
        .collect::<Vec<_>>()
        .concat();
    let ic = icon::decode(&raw_png(2, 2, 6, 8, &rows)).unwrap();
    assert_eq!(ic.palette, vec![[255, 255, 255]]);
}

#[test]
fn half_alpha_is_composited_over_white() {
    // 0x80 over white: 0*128/255 + 255*127/255, rounded = 127.
    let rows: Vec<u8> = (0..2)
        .map(|_| scanline(&[&[0, 0, 0, 0x80], &[255, 255, 255, 0xFF]]))
        .collect::<Vec<_>>()
        .concat();
    let ic = icon::decode(&raw_png(2, 2, 6, 8, &rows)).unwrap();
    assert!(ic.palette.contains(&[127, 127, 127]), "{:?}", ic.palette);
    assert!(ic.palette.contains(&[255, 255, 255]), "{:?}", ic.palette);
    assert_eq!(ic.palette.len(), 2);
}

#[test]
fn an_opaque_pixel_survives_the_compositing_unchanged() {
    // The rounding in `over_white` has to be exact at alpha 255, or every
    // opaque colour drifts by one and a flat-shaded icon gains a palette entry
    // per shade. Vary the channel value: one sample would not show a drift
    // that only bites in the middle of the range.
    for v in [0u8, 1, 63, 127, 128, 200, 254, 255] {
        let rows: Vec<u8> = (0..2)
            .map(|_| scanline(&[&[v, v, v, 255], &[v, v, v, 255]]))
            .collect::<Vec<_>>()
            .concat();
        let ic = icon::decode(&raw_png(2, 2, 6, 8, &rows)).unwrap();
        assert_eq!(ic.palette, vec![[v, v, v]], "alpha 255, value {v}");
    }
}

// =============================================================================
// What goes on the wire
// =============================================================================

#[test]
fn everything_this_module_decodes_round_trips_through_the_wire_block() {
    // Both depths: 4bpp packs two pixels to a byte and 8bpp does not, and the
    // packing is the half a round trip is most likely to catch.
    let small = icon::decode(&rgb_png(2, 2, |x, y| (x * 0x70) << 16 | (y * 0x50) << 8)).unwrap();
    let big = icon::decode(&rgb_png(32, 32, |x, y| (x * 8) << 16 | (y * 8) << 8 | 9)).unwrap();
    for ic in [small, big] {
        let block = icon::to_block(&ic).expect("builds and reads back");
        let back = messages::parse_icon_block(&block).expect("parses");
        assert_eq!(back.rows, ic.rows);
        assert_eq!(back.palette, ic.palette);
        assert_eq!(back.bpp, ic.bpp);
        // The count byte is entries MINUS ONE and indices are 0-based — the
        // two errors that once cancelled in the header size and left every
        // colour off by one entry with a perfect silhouette.
        assert_eq!(block[1] as usize, ic.palette.len() - 1);
        assert_eq!(block.len(), 2 + 3 * ic.palette.len() + 1024 / if ic.bpp == 4 { 2 } else { 1 });
    }
}

#[test]
fn to_block_refuses_what_build_set_identity_would_have_swallowed() {
    // `build_set_identity` substitutes the stock amber block on an encode
    // error and reports success, so this is the last place a broken icon can
    // be caught by us instead of by everybody else's client.
    let mut ic = icon::decode(&rgb_png(1, 1, |_, _| 0x336699)).unwrap();
    ic.rows[7][9] = 200; // one index past a one-entry palette
    let e = icon::to_block(&ic).unwrap_err();
    assert!(!e.is_empty(), "the status label needs a sentence");

    ic.palette.clear();
    assert!(icon::to_block(&ic).is_err());
}

#[test]
fn an_icon_becomes_something_the_toolkit_can_draw() {
    let ic = icon::decode(&rgb_png(2, 2, |x, y| (x * 0x60) << 16 | (y * 0x60) << 8 | 0x20)).unwrap();
    let img = icon::to_image(&ic);
    assert_eq!((img.w, img.h), (messages::ICON_W, messages::ICON_H));
    assert!(img.palette.iter().all(|c| c.is_some()), "§6.1 is opaque");
    assert_eq!(img.at(0, 0).unwrap().to_hex(), "#000020");
    assert_eq!(img.at(31, 31).unwrap().to_hex(), "#606020");
    assert!(img.at(32, 0).is_none(), "outside is transparent, not a panic");

    // The same function draws a PEER's icon, which can index past its palette.
    let hostile = messages::Icon {
        version: 3,
        bpp: 8,
        palette: vec![[1, 2, 3]],
        rows: vec![vec![250; messages::ICON_W]; messages::ICON_H],
    };
    assert!(icon::to_image(&hostile).at(4, 4).is_none());
}

// =============================================================================
// The decoder's own error text is untrusted input too
// =============================================================================

#[test]
fn the_decoders_own_message_is_bounded_before_it_reaches_a_label() {
    // `png`'s CRC arm formats a whole `ChunkType` — five fields of decoder
    // jargon — into its message, and `ChunkType` is `pub struct ChunkType(pub
    // [u8; 4])`, four bytes taken verbatim from the file. Flipping a byte
    // inside a chunk's DATA is what reaches that arm:
    //
    //   CRC error: expected 0x9704a594 have 0xe11e8d7 while decoding
    //   ChunkType { type: IDA\u{1}, critical: true, private: false,
    //   reserved: false, safecopy: false } chunk.
    //
    // 191 characters, part of them chosen by the picture. §4's rule is written
    // about strings off a socket and its reason applies letter for letter to a
    // string off a disk: this one is measured and drawn.
    let good = rgb_png(8, 8, |x, y| (x * 9) << 16 | (y * 9) << 8 | 0x30);
    let mut seen_long = false;
    for at in [40usize, 60, 80, 100] {
        let mut bad = good.clone();
        bad[at] ^= 0x55;
        let Err(e) = icon::decode(&bad) else { continue };
        let s = e.to_string();
        assert!(
            s.chars().count() <= icon::CLIP_MESSAGE + 40,
            "{} chars: {s:?}",
            s.chars().count()
        );
        assert!(!s.chars().any(char::is_control), "{s:?}");
        if s.contains("ChunkType") {
            seen_long = true;
            assert!(s.chars().count() > 150, "the long arm really is long: {s:?}");
        }
    }
    assert!(seen_long, "no mutation reached png's CRC arm — retune the offsets");
}

// =============================================================================
// The icon that outlives the run — `~/.kdx/icon.blk`
// =============================================================================
//
// Two halves of one bug were fixed together, and each is useless alone: an
// icon that is only sent has to be re-picked every run, and an icon that is
// only stored is worn by nobody. The **sending** half is proved in
// `tests/headless_client.rs`, which reads the login's own 100 out of a
// `session::Dial`; what is here is the storing half and the refusal to break
// on a bad file.
//
// Every one of these points `store::set_root` at a directory of its own first:
// without it they would read and write the person's real `~/.kdx` and could
// delete an icon somebody chose.

fn home(name: &str) -> std::path::PathBuf {
    let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d.clone()));
    d
}

/// A picture decoded, stored, and read back **as the same icon** — which is
/// what makes the preview, the wire and the file one thing rather than three.
#[test]
fn an_icon_survives_being_put_away_and_fetched_again() {
    let d = home("icon_round_trip");
    assert_eq!(kdx_gui::store::icon_path(), d.join("icon.blk"));
    assert!(icon::stored().is_none(), "a fresh home has no icon");

    let png = rgb_png(64, 64, |x, y| (x * 4) << 16 | (y * 4) << 8 | 0x80);
    let ic = icon::decode(&png).expect("a picture");
    icon::store(&ic).expect("stored");

    // **The bytes on disk are the bytes on the wire.** Not a private format:
    // what was written is exactly what `to_block` hands to a 100 Set Identity,
    // so "what is stored" and "what other people see" cannot drift apart.
    let raw = std::fs::read(kdx_gui::store::icon_path()).expect("a file");
    assert_eq!(raw, icon::to_block(&ic).expect("a block"));
    assert_eq!(messages::parse_icon_block(&raw).as_ref(), Some(&ic));

    let back = icon::stored().expect("it came back");
    assert_eq!(back, ic, "the icon changed on the way through the disk");
    // And it draws: the preview and the user list both go through this.
    assert_eq!(icon::to_image(&back).at(0, 0), icon::to_image(&ic).at(0, 0));
}

/// **A corrupt or truncated stored icon is ignored, never fatal.**
///
/// The worst it may cost is one run's icon, and the identity window's flat
/// swatch is what says so — see `icon::stored`, which argues why a startup that
/// stopped over a 1.8 kB cache of a picture would be out of all proportion.
#[test]
fn a_stored_icon_that_is_wrong_in_any_way_is_simply_absent() {
    home("icon_corrupt");
    let path = kdx_gui::store::icon_path();
    let ic = icon::decode(&rgb_png(32, 32, |x, y| (x << 16) | (y << 8))).expect("a picture");
    let good = icon::to_block(&ic).expect("a block");

    // Every prefix of a real block, which is every way a write can be cut short
    // — a full disk, a machine that lost power, a copy that stopped.
    for n in 0..good.len() {
        std::fs::write(&path, &good[..n]).unwrap();
        assert!(
            icon::stored().is_none(),
            "{n} of {} bytes parsed as an icon",
            good.len()
        );
    }
    // The whole thing still reads, so the loop above is not passing because
    // nothing ever parses.
    std::fs::write(&path, &good).unwrap();
    assert!(icon::stored().is_some());

    // Not a block at all; a directory where the file should be; and a file far
    // larger than any block, which is refused on its LENGTH before it is read.
    std::fs::write(&path, b"# kdx-gui settings\nname = wren\n").unwrap();
    assert!(icon::stored().is_none(), "a settings file read as an icon");
    std::fs::write(&path, vec![0u8; icon::MAX_BLOCK_BYTES + 1]).unwrap();
    assert!(icon::stored().is_none(), "an over-long file was parsed");
    std::fs::remove_file(&path).unwrap();
    std::fs::create_dir(&path).unwrap();
    assert!(icon::stored().is_none(), "a directory read as an icon");
}

/// A block whose palette and bitmap disagree — the shape a hand-edited or
/// half-written file has — is `None` rather than an icon with holes in it.
#[test]
fn a_block_that_contradicts_itself_is_not_an_icon() {
    home("icon_inconsistent");
    let path = kdx_gui::store::icon_path();
    let ic = icon::decode(&rgb_png(32, 32, |x, _| x << 16)).expect("a picture");
    let good = icon::to_block(&ic).expect("a block");

    // The palette count is a `u8` at +0x01 holding entries MINUS ONE, so
    // raising it moves the bitmap's start and leaves the wrong number of pixels.
    let mut lying = good.clone();
    lying[1] = 0xff;
    assert!(icon::stored().is_none() || messages::parse_icon_block(&lying).is_none());
    std::fs::write(&path, &lying).unwrap();
    assert!(icon::stored().is_none(), "a lying palette count parsed");

    // One byte of bitmap too many: neither 512 nor 1024, so no depth fits.
    let mut fat = good.clone();
    fat.push(0);
    std::fs::write(&path, &fat).unwrap();
    assert!(icon::stored().is_none(), "an over-long bitmap parsed");
}
