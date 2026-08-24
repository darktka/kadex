//! The server banner: §6.1a's **106 Server Icon**, decoded into something the
//! toolkit can draw.
//!
//! One server, one picture, shown where the KDX wordmark is —
//! `kdx_gui.py::_show_banner`: *"The wordmark, or this server's own banner when
//! it has one."* The Python holds it as `ServerState.icon` and swaps
//! `Sidebar.logo` for `Sidebar.banner` on a 106; this module is the decode half
//! of that, [`crate::state`] holds the result and [`crate::shell`] does the
//! swap.
//!
//! # Why this is not in `icon.rs`
//!
//! [`crate::icon`] is the *user* icon path — a PNG on the person's disk, a
//! quantiser, and §6.1's fixed 32x32 block. A banner shares neither end: it
//! never comes from a file, it is never encoded by us, and its size is not
//! fixed. The two blocks are also **not the same header**, which protocol.md
//! §6.1a states outright: a user icon omits width, height and depth because it
//! is always 32x32 at a depth its palette implies, and a banner says all three
//! because it is not.
//!
//! # The header, and the correction it needed
//!
//! protocol.md §6.1a's table:
//!
//! ```text
//!   +0x00  u8   version (1)
//!   +0x01  u8   width
//!   +0x02  u8   height
//!   +0x03  u8   bits per pixel
//!   +0x04  u8   ?? (0)
//!   +0x05  u8   palette entry count
//!   +0x06       that many RGB triples, 3 pad bytes, then the bitmap
//! ```
//!
//! That last line is **stale**, in exactly the way §6.1's own `CONFIRMED` note
//! says it is: *"An earlier revision read it as the entry count, skipped three
//! pad bytes, and treated index 0 as transparent. Those two mistakes cancel
//! exactly in the header size … 106 Server Icon (§6.1a) carries the same
//! convention and had the same bug."* So `+0x05` is the palette count **minus
//! one**, there are no pad bytes, and the indices are **0-based**:
//!
//! ```text
//!   +0x06       (that byte + 1) RGB triples, then the bitmap
//! ```
//!
//! `2 + 3n + 3` and `2 + 3(n + 1)` are the same number, which is why a banner
//! decoded under either rule has the right *shape* — and every colour in it
//! wrong by one entry. §6.1's note records how that was settled: rendering the
//! icons and looking at them. `examples/shot_banner.rs` renders this one for
//! the same reason.
//!
//! §6.1a's own `CONFIRMED` line — *"a public server's banner is 6188 bytes: a
//! 108-byte header (6 + 3x33 + 3) and 6080 pixels"* — reads the same way under
//! the correction: 34 entries and no padding is also 108 bytes, and the 34th
//! triple is `(143, 143, 143)`, a grey that belongs to the ramp its neighbours
//! are part of rather than the `00 00 00` padding would be. `tests/banner.rs`
//! asserts that byte-for-byte against `captures/public/server-106.bin`, and
//! `impl/kdx/messages.py::parse_server_icon` — written independently, before
//! this one — reads it the same way. **protocol.md's own §6.1a table is the
//! only thing left that does not.**
//!
//! # Everything here is peer-supplied
//!
//! A banner arrives from whatever board was dialled, before anybody has logged
//! in far enough to decide whether they trust it, and it is **measured and then
//! drawn**. Both numbers that decide how much work that is come out of the
//! payload, so:
//!
//! * `width` and `height` are `u8`, so the picture is at most 255x255 — but
//!   [`decode`] does not lean on that. It refuses unless the payload's length
//!   is **exactly** the header plus the bitmap the header describes, so a
//!   header claiming 255x255 with sixty bytes behind it is refused rather than
//!   zero-filled into 65,025 pixels.
//! * A banner larger than the panel it goes in is refused by [`fits`] and the
//!   wordmark stays. Nothing in the toolkit clips a `Panel`'s children, so a
//!   300x120 banner would paint straight over the ten sidebar buttons — and a
//!   client whose menu you cannot see because a server said so is a client a
//!   server can take away from you.
//!
//! Nothing here panics, allocates in proportion to a number the payload chose
//! before that number has been checked against the bytes behind it, or indexes
//! a slice without `get`.

use std::rc::Rc;

use kdx_ui::theme::Color;
use kdx_ui::IndexedImage;

/// 106 Server Icon (§6.1a).
///
/// `kdx_net::messages::op` names 100 to 109 and skips this one, and `kdx-net`
/// is not this round's to change — so the number lives beside the parser that
/// reads it, exactly as `session::PRIVATE_MESSAGE_IN` does for 301. When
/// `kdx-net` grows a `parse_server_icon`, this constant and [`decode`] go with
/// it and `state.rs`'s arm moves to a `NetEvent` variant.
pub const SERVER_ICON: u32 = 106;

/// The fixed part of the header: version, width, height, depth, `??`, and the
/// palette count byte (protocol.md §6.1a).
const HEADER: usize = 6;

/// Where the palette starts.
const PALETTE_OFF: usize = HEADER;

/// The version byte every captured banner carries. Not enforced — a version we
/// have not seen is not a reason to refuse a picture whose length agrees with
/// its own header — but carried, so [`Banner::version`] can be asserted.
pub const VERSION: u8 = 1;

/// The largest banner this client will put in the sidebar's logo panel.
///
/// The panel is the 162x52 one `shell::build_sidebar` draws at (1, 1), and the
/// picture is centred in it, so these are what fits with a pixel to spare on
/// each side. The vendor's own is 152x40 — Haxial's feature list gives that
/// size and §6.1a's capture is exactly it — so the bound refuses nothing that
/// has ever been seen and refuses everything that would paint over the buttons.
pub const MAX_W: usize = 160;
/// See [`MAX_W`].
pub const MAX_H: usize = 50;

/// A decoded 106, and the three numbers worth asserting about one.
///
/// The image is an [`Rc`] because that is what [`kdx_ui::widgets::Icon`] holds
/// and what the sidebar hands it on every refresh; only the UI thread ever
/// draws, and nothing sends a `ServerState` anywhere.
#[derive(Clone, Debug)]
pub struct Banner {
    pub version: u8,
    /// 4 or 8. Implied by the bitmap's length exactly as §6.1's is, and checked
    /// against the depth byte rather than taken from it — see [`decode`].
    pub bpp: u8,
    pub image: Rc<IndexedImage>,
}

impl Banner {
    pub fn w(&self) -> usize {
        self.image.w
    }

    pub fn h(&self) -> usize {
        self.image.h
    }
}

/// Decode a 106 payload, or `None` if it is not one.
///
/// `None` and not an error type: unlike [`crate::icon::load`], whose failures
/// are a sentence a person reads after choosing a file, nobody asked for this
/// picture and there is nothing for them to do about it. A banner that will not
/// decode leaves the wordmark up, which is what a server that sends no 106 at
/// all gets, and the two cases are deliberately indistinguishable on screen.
///
/// The order of the checks is the bound (see the module doc): the length is
/// reconciled with the header **before** any buffer is sized from it.
pub fn decode(payload: &[u8]) -> Option<Banner> {
    if payload.len() < HEADER {
        return None;
    }
    let version = payload[0];
    let w = payload[1] as usize;
    let h = payload[2] as usize;
    let depth = payload[3];
    // `+0x05` is the count MINUS ONE, so a byte of 0 is one entry and there is
    // no way to say "no palette" — the same encoding §6.1 uses at `+0x01`.
    let entries = payload[5] as usize + 1;
    if w == 0 || h == 0 {
        return None;
    }

    let pixels_off = PALETTE_OFF.checked_add(3usize.checked_mul(entries)?)?;
    let px = payload.get(pixels_off..)?;

    // The depth follows the bitmap's length, exactly as §6.1's does, and the
    // depth BYTE only has to agree with it. Deriving it is what makes the
    // length check total: `w * h` cannot overflow (both are bytes), and a
    // payload that is neither length is refused here rather than zero-filled
    // into a picture with a plausible header and nothing behind it.
    let full = w * h;
    let (bpp, vals) = if px.len() == full {
        (8u8, px.to_vec())
    } else if px.len() == full.div_ceil(2) {
        let mut vals = Vec::with_capacity(full);
        for &byte in px {
            vals.push(byte >> 4);
            vals.push(byte & 0x0f);
        }
        // An odd row length leaves the last nibble of the last byte unused.
        vals.truncate(full);
        (4u8, vals)
    } else {
        return None;
    };
    if depth != bpp {
        return None;
    }

    let palette: Vec<Option<Color>> = payload
        .get(PALETTE_OFF..pixels_off)?
        .chunks_exact(3)
        .map(|c| Some(Color::rgb(c[0], c[1], c[2])))
        .collect();
    // A pixel that indexes past the palette is transparent, not an error —
    // `IndexedImage`'s own rule, and the reason nothing here validates indices:
    // a malformed banner costs its server a hole in its picture and costs us
    // nothing.
    Some(Banner {
        version,
        bpp,
        image: Rc::new(IndexedImage::new(w, h, vals, palette)),
    })
}

/// Whether this banner may be drawn in the sidebar's logo panel.
///
/// Separate from [`decode`] because they answer different questions and one of
/// them is about **our** window rather than about the bytes: a 200x60 banner is
/// a perfectly well-formed 106 that this client has nowhere to put.
pub fn fits(b: &Banner) -> bool {
    b.w() <= MAX_W && b.h() <= MAX_H
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A banner with `entries` colours, `w` x `h`, 8bpp, every pixel index 1.
    fn block(w: u8, h: u8, entries: u8) -> Vec<u8> {
        let mut b = vec![VERSION, w, h, 8, 0, entries - 1];
        for i in 0..entries {
            b.extend_from_slice(&[i, i, i]);
        }
        b.extend(vec![1u8; w as usize * h as usize]);
        b
    }

    #[test]
    fn a_well_formed_banner_decodes_to_its_stated_size() {
        let d = decode(&block(152, 40, 34)).expect("a 152x40 banner");
        assert_eq!((d.w(), d.h()), (152, 40));
        assert_eq!(d.bpp, 8);
        assert_eq!(d.version, VERSION);
        assert_eq!(d.image.palette.len(), 34, "the count byte is entries - 1");
        assert!(fits(&d));
    }

    /// The correction §6.1 records: the count byte is one LESS than the number
    /// of entries, so the last triple is a colour and not padding. Under the
    /// stale reading the palette would be 33 long and every index off by one.
    #[test]
    fn the_last_triple_is_a_colour_and_not_padding() {
        let mut b = block(2, 1, 3);
        // Paint the two pixels with the first and the last palette entry.
        let n = b.len();
        b[n - 2] = 0;
        b[n - 1] = 2;
        let d = decode(&b).expect("a 2x1 banner");
        assert_eq!(d.image.palette.len(), 3);
        assert_eq!(d.image.at(0, 0), Some(Color::rgb(0, 0, 0)));
        assert_eq!(
            d.image.at(1, 0),
            Some(Color::rgb(2, 2, 2)),
            "the highest index must reach the last entry"
        );
    }

    /// Four bits per pixel, high nibble first — §6.1's packing, which §6.1a
    /// inherits and which the depth byte has to agree with.
    #[test]
    fn a_four_bit_banner_unpacks_high_nibble_first() {
        let mut b = vec![VERSION, 4, 1, 4, 0, 2];
        b.extend_from_slice(&[0, 0, 0, 1, 1, 1, 2, 2, 2]);
        b.extend_from_slice(&[0x12, 0x20]);
        let d = decode(&b).expect("a 4x1 banner");
        assert_eq!(d.bpp, 4);
        assert_eq!(d.image.pixels, vec![1, 2, 2, 0]);
    }

    /// The bound that matters: a header that claims a big picture with nothing
    /// behind it is refused, not zero-filled.
    #[test]
    fn a_header_that_lies_about_its_size_is_refused() {
        let mut b = block(255, 255, 2);
        b.truncate(HEADER + 6 + 60);
        assert!(decode(&b).is_none(), "65,025 pixels from 60 bytes");

        // One byte short and one byte long are both refused: an exact length is
        // the only thing that reconciles the header with the bytes.
        let good = block(8, 4, 2);
        assert!(decode(&good).is_some());
        assert!(decode(&good[..good.len() - 1]).is_none());
        let mut long = good.clone();
        long.push(0);
        assert!(decode(&long).is_none());
    }

    #[test]
    fn a_depth_that_disagrees_with_the_bitmap_is_refused() {
        let mut b = block(8, 4, 2);
        b[3] = 4; // says 4bpp, carries 8bpp
        assert!(decode(&b).is_none());
    }

    #[test]
    fn nothing_short_or_empty_panics() {
        for n in 0..HEADER + 4 {
            let b = block(4, 2, 2);
            let _ = decode(&b[..n.min(b.len())]);
        }
        assert!(decode(&[]).is_none());
        // A zero axis has no pixels and is not a picture.
        assert!(decode(&[VERSION, 0, 40, 8, 0, 0, 1, 2, 3]).is_none());
        assert!(decode(&[VERSION, 152, 0, 8, 0, 0, 1, 2, 3]).is_none());
    }

    /// The panel bound. A 106 this size is well formed and still must not be
    /// drawn, because nothing clips a `Panel`'s children.
    #[test]
    fn a_banner_too_big_for_the_panel_decodes_and_does_not_fit() {
        let big = decode(&block(200, 60, 2)).expect("well formed");
        assert!(!fits(&big));
        assert!(fits(&decode(&block(160, 50, 2)).expect("exactly the bound")));
        assert!(!fits(&decode(&block(161, 50, 2)).expect("one over")));
    }
}
