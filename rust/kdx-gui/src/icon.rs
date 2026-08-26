//! The user-icon path: a picture on the person's disk -> the 32x32 indexed
//! block §6.1 puts on the wire, and the [`IndexedImage`] the toolkit draws.
//!
//! Ported from `impl/kdxui/imageload.py` — `_resize`, `_quantise` and
//! `load_indexed` — with the one half that could not be ported replaced, and
//! the replacement is the whole reason this file has a dependency behind it.
//!
//! # What could not be ported: the decode
//!
//! `imageload.py::_pixels` never owned a decoder. It asked Tk, which reads PNG,
//! GIF and PPM itself, and the module's own doc says so: *"a user can pick a
//! picture without this project growing an image library."* There is no Tk
//! here. So the decode is the one thing in this file that is **invented**
//! rather than ported, and it is the reason `kdx-gui/Cargo.toml` grew the
//! slice's single new dependency. The argument for `png` over `zune-png`, and
//! over hand-writing inflate, is written out there and not repeated here.
//!
//! `_resize` and `_quantise` are ported line for line, and their output goes to
//! [`messages::build_icon_block`] unchanged.
//!
//! # Every input here is hostile
//!
//! This is the only place in the client that parses a file the **person**
//! chose, and "a picture someone sent me" is the normal way such a file
//! arrives. So the decoder is an attack surface we accepted deliberately, and
//! the order of the checks below is the mitigation:
//!
//! ```text
//!   1. the FILE's length          <= MAX_PNG_BYTES     cheapest bound there is
//!   2. the IHDR's w and h         <= MAX_DIM           before a decoder exists
//!   3. the crate's own budget      = MAX_DECODED_BYTES ancillary chunks
//!   4. the frame buffer we alloc  <= MAX_DECODED_BYTES the bomb, actually
//!   5. next_frame                                      any error is a message
//! ```
//!
//! Steps 1 and 2 happen before anything is allocated in proportion to a number
//! the file chose, which is the property that matters: a 64,000 x 64,000 PNG is
//! a few hundred bytes on disk and 16 GB decoded, and step 2 refuses it having
//! read 24 bytes.
//!
//! **Step 4 is load-bearing, and this is a correction to what the crate's
//! reputation suggests.** `Decoder::set_limits(Limits { bytes })` sounds like it
//! bounds the picture; read `png` 0.17.16 and it does not. The budget is spent
//! on the decoder's *own* allocations — one unfiltered row
//! (`decoder/mod.rs:364`) and the ancillary chunk buffers
//! (`decoder/stream.rs`) — while the frame buffer is the **caller's** to
//! allocate, because `next_frame(&mut buf)` takes it as an argument. So
//! `set_limits` stops a 600 MB `iCCP` chunk and nothing else, and the
//! `output_buffer_size` check at step 4 is what stops the bomb. Both are kept.
//! A bound read off a crate's summary instead of out of its source is exactly
//! the mistake this project keeps having to correct.
//!
//! # Nothing here panics
//!
//! A truncated, corrupt, lying or simply not-a-PNG file comes back as an
//! [`IconError`], whose [`fmt::Display`] is one plain sentence for the identity
//! window's status label. There is no `unwrap` on anything derived from the
//! file, and no arithmetic on a file-supplied number that is not already
//! bounded by step 2.
//!
//! # Where a failure has to surface
//!
//! In the picker, before the icon reaches [`messages::build_set_identity`].
//! That call **silently substitutes the stock template block** when an icon
//! will not encode, so an icon that failed here and was not refused here means
//! the person is told "saved" while three hundred strangers see amber. That is
//! also why [`to_block`] exists and why the identity window must call it rather
//! than [`messages::build_icon_block`] directly.

use std::collections::HashMap;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::rc::Rc;

use kdx_net::messages::{self, Icon, ICON_H, ICON_W};
use kdx_ui::theme::Color;
use kdx_ui::IndexedImage;

// =============================================================================
// The bounds, and what each one is for
// =============================================================================

/// The largest file this client will even open as an icon.
///
/// A 32x32 icon does not come out of an 80 MB file, and a length is the
/// cheapest bound there is — it costs one `stat` and refuses before a single
/// byte is parsed. It is deliberately generous compared with what an icon
/// needs: the point is to have a ceiling at all, not to guess what a
/// reasonable picture weighs.
pub const MAX_PNG_BYTES: u64 = 8 << 20;

/// The ceiling on memory a single decode may ask for.
///
/// Given to the crate as its own budget (which spends it on row and chunk
/// buffers) **and** checked by us against the frame buffer, which is the
/// number that actually matters — see the module doc. 64 MiB is enough for any
/// photograph a person would plausibly point at this window (a 4096x4096 RGBA
/// image is exactly 64 MiB) and small enough that a client that is also holding
/// a file transfer does not notice it.
pub const MAX_DECODED_BYTES: u64 = 64 << 20;

/// The largest picture, per axis, this client will decode.
///
/// This is the bound that actually stops the classic bomb, because it is
/// checked against the IHDR **before a decoder object exists**. 8192 is four
/// times the long edge of a 4K frame; nothing smaller would refuse a real
/// photograph, and nothing larger is a picture somebody meant as an icon.
pub const MAX_DIM: u32 = 8192;

/// `imageload.py::MAX_COLOURS`. The wire stores the palette count minus one in
/// a byte, so 256 is not a preference — it is the ceiling §6.1 has room for.
pub const MAX_COLOURS: usize = 256;

/// `imageload.py::SIZE`, and [`messages::ICON_W`] says the same thing from the
/// protocol's side. Asserted equal rather than written twice.
pub const SIZE: usize = ICON_W;
const _: () = assert!(SIZE == ICON_W && SIZE == ICON_H);

/// The eight bytes every PNG starts with.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];

/// How much of a foreign error string may reach a `Label`.
///
/// §4's rule is written about peer strings and its reason applies here word for
/// word: a string this client did not compose gets measured and drawn, so it is
/// capped at the call site by a named constant.
///
/// **200 because 191 was measured.** The longest real message this decoder
/// produces is `png`'s CRC arm, which formats a whole `ChunkType` — five fields
/// of decoder jargon — into the sentence:
///
/// ```text
/// could not read that picture: CRC error: expected 0x9704a594 have 0xe11e8d7
/// while decoding ChunkType { type: IDA\u{1}, critical: true, private: false,
/// reserved: false, safecopy: false } chunk.
/// ```
///
/// That is 191 characters, and `type:` is bytes the FILE chose. So the cap sits
/// just above what a real failure needs — nothing useful is normally cut — and
/// exists for the case where a future version of the crate is less restrained.
/// When `text::clip` lands (owner 2) this becomes
/// `text::clip(&s, CLIP_MESSAGE)` and [`sanitise`] goes away.
pub const CLIP_MESSAGE: usize = 200;

// =============================================================================
// What can go wrong, in the words the person reads
// =============================================================================

/// Why a picture did not become an icon.
///
/// Every variant carries the number or the text that makes its sentence
/// specific, because "could not load image" tells somebody nothing about
/// whether to try a different file or a different program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IconError {
    /// The file on disk is longer than [`MAX_PNG_BYTES`].
    TooBig { bytes: u64 },
    /// Could not be read, or is not a PNG, or the decoder refused it. Carries
    /// either an `io::Error`'s text or the crate's own, which is more specific
    /// than anything this module could invent about a malformed chunk.
    Unreadable(String),
    /// Over [`MAX_DIM`] on an axis.
    Dimensions { w: u32, h: u32 },
    /// Decoding would allocate more than [`MAX_DECODED_BYTES`].
    ///
    /// `needs` is the best number available at the point of refusal: the exact
    /// frame buffer when we got as far as computing it, and "more than the
    /// ceiling" when the crate's own budget refused first. The sentence says
    /// *at least* for that reason.
    Bomb { needs: u64 },
    /// Zero pixels on an axis. `imageload.py::load_indexed`'s
    /// `raise ValueError("no pixels in %s")`, ported.
    Empty,
}

impl fmt::Display for IconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooBig { bytes } => write!(
                f,
                "that file is {} and the limit is {} — an icon is 32x32, so it \
                 does not need to be a large picture",
                human(*bytes),
                human(MAX_PNG_BYTES)
            ),
            Self::Unreadable(why) => write!(f, "could not read that picture: {why}"),
            Self::Dimensions { w, h } => write!(
                f,
                "that picture is {w}x{h}; this client decodes up to {MAX_DIM} \
                 pixels on a side"
            ),
            Self::Bomb { needs } => write!(
                f,
                "that picture wants at least {} of memory to decode and the \
                 limit is {} — a small file can claim to be an enormous image",
                human(*needs),
                human(MAX_DECODED_BYTES)
            ),
            Self::Empty => write!(f, "that picture has no pixels in it"),
        }
    }
}

impl std::error::Error for IconError {}

/// `%dB` / `%.1fK` / `%.1fM` / `%.1fG`, the same shape `kdx-cli`'s file listing
/// uses, so two sizes shown by this client are shown the same way.
fn human(n: u64) -> String {
    const K: f64 = 1024.0;
    let v = n as f64;
    if n < 1024 {
        format!("{n}B")
    } else if v < K * K {
        format!("{:.1}K", v / K)
    } else if v < K * K * K {
        format!("{:.1}M", v / (K * K))
    } else {
        format!("{:.1}G", v / (K * K * K))
    }
}

// =============================================================================
// The picker's two entry points
// =============================================================================

/// A path the person typed or dropped -> the icon that goes on the wire.
///
/// The length is checked twice on purpose. `metadata` is the cheap early out
/// and is what makes [`IconError::TooBig`] carry the real size; the
/// `take(MAX_PNG_BYTES + 1)` is the one that is actually load-bearing, because
/// a file can grow between the `stat` and the `read` and a bound that can be
/// raced is not a bound.
pub fn load(path: &Path) -> Result<Icon, IconError> {
    if let Ok(md) = std::fs::metadata(path) {
        if md.len() > MAX_PNG_BYTES {
            return Err(IconError::TooBig { bytes: md.len() });
        }
    }
    let f = File::open(path).map_err(|e| IconError::Unreadable(sanitise(e.to_string())))?;
    let mut bytes = Vec::new();
    f.take(MAX_PNG_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| IconError::Unreadable(sanitise(e.to_string())))?;
    if bytes.len() as u64 > MAX_PNG_BYTES {
        return Err(IconError::TooBig {
            bytes: bytes.len() as u64,
        });
    }
    decode(&bytes)
}

/// The same from bytes, and **pure** — no socket, no disk, no clock. This is
/// the whole testable surface of the icon path, which is why the fixtures in
/// `tests/icons.rs` are generated in the test rather than committed as files.
pub fn decode(bytes: &[u8]) -> Result<Icon, IconError> {
    // --- step 0: is it a PNG at all --------------------------------------
    //
    // Worth its own sentence rather than letting the crate say "invalid
    // signature": Tk read GIF and PPM too, so somebody coming from the vendor
    // client or from `impl/` will point a `.gif` at this window, and the useful
    // thing to tell them is which format this build reads.
    if !bytes.starts_with(&PNG_SIGNATURE) {
        return Err(IconError::Unreadable(
            "that is not a PNG file; this client reads PNG".into(),
        ));
    }

    // --- step 2: the dimensions, before a decoder exists ------------------
    //
    // Step 1 (the file's length) belongs to `load`; `decode` is handed bytes
    // that are already bounded, or is being tested.
    if let Some((w, h)) = ihdr_size(bytes) {
        if w == 0 || h == 0 {
            return Err(IconError::Empty);
        }
        if w > MAX_DIM || h > MAX_DIM {
            return Err(IconError::Dimensions { w, h });
        }
    }
    // A `None` above means the file is not shaped like a PNG past its
    // signature. It is deliberately NOT an error here: the crate's own message
    // about which chunk is wrong is more use than anything this function could
    // say, and every bound below still applies.

    // --- step 3: the crate's budget ---------------------------------------
    let mut dec = png::Decoder::new(bytes);
    dec.set_limits(png::Limits {
        bytes: MAX_DECODED_BYTES as usize,
    });
    // EXPAND | STRIP_16: a palette becomes RGB, a sub-byte grey becomes 8-bit,
    // a tRNS becomes an alpha channel, and 16-bit samples come down to 8. Four
    // colour types can still reach us — grey, grey+alpha, RGB, RGBA — and a
    // photograph saved as greyscale is not exotic, so all four are handled
    // below. (The app contract predicted two; it did not count greyscale.)
    dec.set_transformations(png::Transformations::normalize_to_color8());

    let mut reader = dec.read_info().map_err(png_error)?;

    // --- step 2 again, this time as the decoder understood it -------------
    //
    // Free, and it does not assume our own IHDR walk and the crate's agree.
    let (w, h) = reader.info().size();
    if w == 0 || h == 0 {
        return Err(IconError::Empty);
    }
    if w > MAX_DIM || h > MAX_DIM {
        return Err(IconError::Dimensions { w, h });
    }

    // --- step 4: the frame buffer, which is ours to allocate --------------
    //
    // Cannot overflow: `w` and `h` are both <= MAX_DIM by the line above, so
    // the largest product possible here is 8192 * 8192 * 4 = 256 MiB.
    let need = reader.output_buffer_size() as u64;
    if need > MAX_DECODED_BYTES {
        return Err(IconError::Bomb { needs: need });
    }
    let (colour, depth) = reader.output_color_type();
    if depth != png::BitDepth::Eight {
        // Unreachable with STRIP_16 | EXPAND, and a refusal rather than an
        // assumption because the alternative is reading past a sample.
        return Err(IconError::Unreadable(format!(
            "unsupported bit depth {depth:?}"
        )));
    }
    let channels = match colour {
        png::ColorType::Grayscale => 1usize,
        png::ColorType::GrayscaleAlpha => 2,
        png::ColorType::Rgb => 3,
        png::ColorType::Rgba => 4,
        // Indexed cannot survive EXPAND, but saying so out loud costs one arm
        // and saves a panic if that ever stops being true.
        other => {
            return Err(IconError::Unreadable(format!(
                "unsupported colour type {other:?}"
            )))
        }
    };

    // --- step 5: the decode -----------------------------------------------
    let mut buf = vec![0u8; need as usize];
    let info = reader.next_frame(&mut buf).map_err(png_error)?;
    let (w, h) = (info.width as usize, info.height as usize);
    if w == 0 || h == 0 {
        return Err(IconError::Empty);
    }
    // `next_frame` may report a smaller frame than the buffer (an APNG's first
    // frame). Trust what it reported, and refuse if the rows it claims are not
    // in the buffer rather than indexing past the end.
    let stride = info.line_size;
    if stride < w * channels || stride.saturating_mul(h) > buf.len() {
        return Err(IconError::Unreadable(
            "the decoder reported a frame that does not fit its own buffer".into(),
        ));
    }

    let px = resize(&buf, w, h, stride, channels);
    let (rows, palette) = quantise(px, MAX_COLOURS);
    Ok(finish(rows, palette))
}

/// A string this client did not compose, made safe to put on a screen.
///
/// Two hazards were looked for here. **One is real and one is not, and saying
/// which is which is the point** — a bound written down from a guess is how
/// every correction in this project started.
///
/// * **Length: real, and measured.** `png`'s CRC arm formats a whole
///   `ChunkType` into its message and reaches 191 characters (see
///   [`CLIP_MESSAGE`]), part of it bytes taken from the file. An unbounded
///   string handed to a measuring function is §4's hazard exactly, and this is
///   where it is stopped.
/// * **Control characters: NOT reachable, as far as could be established.**
///   The obvious route is `ChunkType`, which is `pub struct ChunkType(pub
///   [u8; 4])` — four bytes verbatim from the file — but its `Debug` writes
///   each one through `char::escape_debug`, so a chunk type of four newlines
///   arrives as the eight printable characters `\n\n\n\n`. The other route,
///   an `io::Error`, does not carry the path at all. So the control pass below
///   is insurance against a future version of either, and **not** a fix for a
///   live bug; a probe that tried to provoke one is in the report.
///
/// Characters and never bytes: `s[..n]` inside a multi-byte character panics,
/// and a decoder message that already contains a `\u{...}` escape is exactly
/// the sort of string that is not all ASCII.
fn sanitise(s: String) -> String {
    let mut out = String::with_capacity(s.len().min(CLIP_MESSAGE * 4));
    for (n, c) in s.chars().enumerate() {
        if n == CLIP_MESSAGE {
            out.push('\u{2026}');
            break;
        }
        out.push(if c.is_control() { ' ' } else { c });
    }
    out
}

/// The crate's error, turned into ours.
///
/// `LimitsExceeded` becomes [`IconError::Bomb`] rather than a generic failure,
/// because a person who pointed this window at a booby-trapped file deserves to
/// read what was actually wrong with it. We cannot say how much it wanted —
/// the crate refused before we could compute a frame size — which is why the
/// sentence says *at least*.
fn png_error(e: png::DecodingError) -> IconError {
    match e {
        png::DecodingError::LimitsExceeded => IconError::Bomb {
            needs: MAX_DECODED_BYTES + 1,
        },
        other => IconError::Unreadable(sanitise(other.to_string())),
    }
}

// =============================================================================
// The IHDR, read by hand
// =============================================================================

/// `(width, height)` straight out of the IHDR, or `None` if the file is not
/// shaped like a PNG.
///
/// Fifteen lines and no allocation, and it buys the bound that matters most:
/// the dimensions are refused **before `png::Decoder` is constructed**, so a
/// 64,000 x 64,000 file is turned away having read 24 bytes. Doing this
/// ourselves is sound because the layout is not negotiable — the spec requires
/// IHDR to be the first chunk, with these exact 13 bytes.
///
/// | `+0x00` | 8 | the signature |
/// | `+0x08` | `u32be` | chunk length, which must be 13 |
/// | `+0x0c` | 4 | `"IHDR"` |
/// | `+0x10` | `u32be` | width |
/// | `+0x14` | `u32be` | height |
///
/// The CRC is deliberately not checked: this is a fast refusal, not a
/// validator, and the crate checks it a moment later on the same bytes.
fn ihdr_size(bytes: &[u8]) -> Option<(u32, u32)> {
    let head = bytes.get(..0x18)?;
    if head[0x08..0x0c] != [0, 0, 0, 13] || &head[0x0c..0x10] != b"IHDR" {
        return None;
    }
    let w = u32::from_be_bytes([head[0x10], head[0x11], head[0x12], head[0x13]]);
    let h = u32::from_be_bytes([head[0x14], head[0x15], head[0x16], head[0x17]]);
    Some((w, h))
}

// =============================================================================
// Resize — `imageload.py::_resize`, ported
// =============================================================================

/// Nearest-neighbour to [`SIZE`] x [`SIZE`], compositing any alpha over white.
///
/// The sampling is `_resize` unchanged:
/// `px[min(h - 1, y * h // size)][min(w - 1, x * w // size)]`, and its reason is
/// its own: *"KDX icons are small and flat-shaded; averaging would only blur
/// them."*
///
/// **Two things are done differently from the Python, both for the same
/// reason.** `_pixels` materialised the entire source image as a list of lists
/// of tuples before `_resize` touched it, and `load_indexed` composited
/// nothing because Tk's `get` had already thrown the alpha away. Here the
/// resize reads the decoder's own buffer directly and the alpha is composited
/// on the [`SIZE`]`*`[`SIZE`] result. Nearest-neighbour looks at 1024 pixels
/// whatever the source, so both the intermediate image and the compositing
/// stop costing anything in the size of the picture: a 4096x4096 photograph
/// does 1024 samples, not 16.7 million, and allocates nothing but the 1024.
///
/// Alpha over **white**, not over the theme's background, and not kept: §6.1's
/// block has no transparent index, so every pixel that goes on the wire is an
/// opaque palette entry. [`IndexedImage`]'s palette is `Vec<Option<Color>>` and
/// could hold transparency locally — that is deliberately not done, because the
/// preview must show what the wire will carry. A preview showing a transparent
/// logo while three hundred other people saw it on white would be the window
/// lying about the one thing it exists to show.
fn resize(buf: &[u8], w: usize, h: usize, stride: usize, channels: usize) -> Vec<[u8; 3]> {
    let mut out = Vec::with_capacity(SIZE * SIZE);
    for y in 0..SIZE {
        let sy = (y * h / SIZE).min(h - 1);
        let row = &buf[sy * stride..sy * stride + w * channels];
        for x in 0..SIZE {
            let sx = (x * w / SIZE).min(w - 1);
            let p = &row[sx * channels..sx * channels + channels];
            out.push(match channels {
                1 => [p[0], p[0], p[0]],
                2 => {
                    let g = over_white(p[0], p[1]);
                    [g, g, g]
                }
                3 => [p[0], p[1], p[2]],
                _ => [
                    over_white(p[0], p[3]),
                    over_white(p[1], p[3]),
                    over_white(p[2], p[3]),
                ],
            });
        }
    }
    out
}

/// One channel composited over opaque white: `v*a + 255*(1 - a)`, in integers,
/// rounded rather than truncated so a fully opaque pixel comes back unchanged.
fn over_white(v: u8, a: u8) -> u8 {
    let (v, a) = (v as u32, a as u32);
    ((v * a + 255 * (255 - a) + 127) / 255) as u8
}

// =============================================================================
// Quantise — `imageload.py::_quantise`, ported
// =============================================================================

/// Reduce to at most `limit` colours; returns the [`SIZE`] rows of indices and
/// the palette they index.
///
/// `_quantise` unchanged, including the order of its two attempts: count exact
/// colours, and only if there are too many, round every channel to 5 bits
/// (`& 0xF8`) and count again — *"which alone is usually enough for a 32x32"* —
/// then keep the `limit` commonest and snap what is left to the nearest kept
/// colour by squared RGB distance.
///
/// # The cost, written down because the order is what bounds it
///
/// This runs **after** [`resize`] and never before it. There are 1024 pixels by
/// then, so the snapping is at most 1024 x 256 = 262,144 distance
/// computations — microseconds, once, on a click. Run it on the source instead
/// and a 4096x4096 photograph is 4.3 billion.
///
/// # Ties, and why this is not a `HashMap`
///
/// Python's dicts preserve insertion order and its `sorted` is stable, so
/// `_quantise`'s "commonest first" resolves ties by **first appearance in the
/// image**, row-major. Iterating a Rust `HashMap` would resolve them by hash
/// seed instead, which is a different palette on every run — a flaky golden
/// screenshot and a test that passes by luck. So the counts are kept in a `Vec`
/// in first-seen order, with the map used only to find a colour's slot, and the
/// sort below is `sort_by_key`, which is stable.
fn quantise(px: Vec<[u8; 3]>, limit: usize) -> (Vec<Vec<u8>>, Vec<[u8; 3]>) {
    let mut px = px;
    let mut counts = tally(&px);
    if counts.len() > limit {
        for p in px.iter_mut() {
            *p = [p[0] & 0xF8, p[1] & 0xF8, p[2] & 0xF8];
        }
        counts = tally(&px);
    }

    counts.sort_by_key(|&(_, n)| std::cmp::Reverse(n));
    let keep: Vec<[u8; 3]> = counts.into_iter().take(limit).map(|(c, _)| c).collect();
    let index: HashMap<[u8; 3], u8> = keep
        .iter()
        .enumerate()
        .map(|(i, &c)| (c, i as u8))
        .collect();

    // Snapping is only ever asked about colours that were dropped, and a 32x32
    // has at most 1024 distinct ones, so this memo saves the repeated work
    // without bounding anything new.
    let mut snapped: HashMap<[u8; 3], u8> = HashMap::new();
    let rows = px
        .chunks(SIZE)
        .map(|row| {
            row.iter()
                .map(|c| match index.get(c) {
                    Some(&i) => i,
                    None => *snapped.entry(*c).or_insert_with(|| nearest(&keep, *c)),
                })
                .collect()
        })
        .collect();
    (rows, keep)
}

/// Colours and how often each occurs, in first-seen order. See [`quantise`] on
/// why the order is load-bearing.
fn tally(px: &[[u8; 3]]) -> Vec<([u8; 3], usize)> {
    let mut order: Vec<([u8; 3], usize)> = Vec::new();
    let mut at: HashMap<[u8; 3], usize> = HashMap::new();
    for &c in px {
        match at.get(&c) {
            Some(&i) => order[i].1 += 1,
            None => {
                at.insert(c, order.len());
                order.push((c, 1));
            }
        }
    }
    order
}

/// The kept colour closest to `c` by squared RGB distance — `_quantise`'s
/// `nearest`. `keep` is never empty: [`quantise`] is only reached with at least
/// one pixel, so there is always at least one colour to be nearest to.
fn nearest(keep: &[[u8; 3]], c: [u8; 3]) -> u8 {
    let mut best = 0usize;
    let mut best_d = u32::MAX;
    for (i, k) in keep.iter().enumerate() {
        let d: u32 = (0..3)
            .map(|j| {
                let v = k[j] as i32 - c[j] as i32;
                (v * v) as u32
            })
            .sum();
        if d < best_d {
            best_d = d;
            best = i;
        }
    }
    best as u8
}

// =============================================================================
// The icon that goes on the wire
// =============================================================================

/// The quantiser's output as a [`messages::Icon`].
///
/// `version` and `bpp` are filled in consistently with the palette — 4bpp and
/// version 1 up to 16 colours, 8bpp and version 3 above — but they are
/// **not** what decides the encoding: [`messages::build_icon_block`] derives the
/// depth from the palette size itself, which is what round-trips every captured
/// block. They are set here so that an `Icon` this module produced and an
/// `Icon` that came off the wire compare equal when they are the same picture.
fn finish(rows: Vec<Vec<u8>>, palette: Vec<[u8; 3]>) -> Icon {
    let four = palette.len() <= 16;
    Icon {
        version: if four { 1 } else { 3 },
        bpp: if four { 4 } else { 8 },
        palette,
        rows,
    }
}

/// The §6.1 block for a 100 Set Identity — built, then **read back** before it
/// is handed over.
///
/// The identity window calls this and never [`messages::build_icon_block`]
/// directly, and the reason is one line further down the call chain:
/// [`messages::build_set_identity`] *silently substitutes the stock template
/// block* when an icon will not encode. An icon that fails to encode and is not
/// refused here therefore ends as "saved" on this screen and as the amber stock
/// face on everybody else's.
///
/// The round trip through [`messages::parse_icon_block`] costs about 1.6 KB of
/// work, once, on a click. It is the last point at which a palette index that
/// is out of range, or a depth that disagrees with a palette, can be caught by
/// us rather than by three hundred strangers' clients.
///
/// `Err` is the sentence the identity window's status label shows.
pub fn to_block(icon: &Icon) -> Result<Vec<u8>, String> {
    let block = messages::build_icon_block(icon).map_err(|e| e.to_string())?;
    match messages::parse_icon_block(&block) {
        Some(back) if back.palette == icon.palette && back.rows == icon.rows => Ok(block),
        _ => Err(
            "this icon would not read back as a KDX icon block, so it was not sent \
             (that is a fault in this client, not in your picture)"
                .into(),
        ),
    }
}

// =============================================================================
// Drawing one
// =============================================================================

/// A §6.1 icon as something [`kdx_ui::Surface::blit_indexed`] can draw — the
/// identity window's preview, and every user's face in the user list.
///
/// Every palette entry is `Some`: §6.1 has no transparent index, and the alpha
/// a source picture had was composited over white in [`resize`]. Pixels that
/// index past the palette — which a *peer's* icon can do, since this same
/// function draws what 101/102/103 delivered — become `None` by way of
/// [`IndexedImage::at`]'s own out-of-range rule, so a malformed icon costs its
/// owner a hole in their face and costs us nothing.
///
/// Returns an [`Rc`], which is correct rather than a limitation: only the UI
/// thread ever draws, `ServerState` caches these per user id, and nothing in
/// this client sends a `ServerState` anywhere.
pub fn to_image(icon: &Icon) -> Rc<IndexedImage> {
    let palette = icon
        .palette
        .iter()
        .map(|c| Some(Color::rgb(c[0], c[1], c[2])))
        .collect();
    let pixels: Vec<u8> = icon.rows.iter().flatten().copied().collect();
    Rc::new(IndexedImage::new(ICON_W, ICON_H, pixels, palette))
}

// =============================================================================
// The icon that outlives the run
// =============================================================================

/// The largest a §6.1 icon block can be: the two header bytes, a full 256-entry
/// palette, and 8bpp indices for every one of the 32x32 pixels.
///
/// Computed rather than written down, so it cannot drift from [`SIZE`]. It is
/// the read cap for [`stored`]: a file this client wrote can never exceed it,
/// so anything larger is somebody else's file under our name and is refused
/// before it is parsed rather than after.
pub const MAX_BLOCK_BYTES: usize = 2 + 3 * MAX_COLOURS + SIZE * SIZE;

/// Write this icon to `~/.kdx/icon.blk` so the next run still has it.
///
/// **The block, and not the picture** — [`crate::store::icon_path`] carries the
/// argument. What is written is exactly what [`to_block`] hands to a 100 Set
/// Identity, so "what is stored" and "what other people see" are one array of
/// bytes and cannot drift.
///
/// `Err` is the sentence the identity window's status label shows, in the same
/// shape [`crate::store::Settings::save`] returns: a disk that is full or
/// read-only must say so on the line the person is already reading, not throw
/// away the icon in silence.
pub fn store(icon: &Icon) -> Result<(), String> {
    let block = to_block(icon)?;
    let path = crate::store::icon_path();
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    std::fs::write(&path, &block).map_err(|e| format!("{}: {e}", path.display()))
}

/// The icon `~/.kdx/icon.blk` holds, or `None`.
///
/// # `None` for every kind of wrong, and never a panic or a refusal to start
///
/// No file, an empty file, a file somebody truncated, a file that is not a
/// block at all, a block whose palette count and bitmap length disagree — all
/// of them are `None`, and `None` is the same state as "this person has never
/// picked an icon", which [`messages::build_set_identity`] already answers with
/// the stock template block. So the worst a corrupt icon file can do is put the
/// amber stock face on somebody's record for one run.
///
/// That is deliberate, and it is the one place this module does **not** explain
/// itself to the person: a startup that stops, or a modal apology, over a
/// 1.8 kB cache of a picture is out of all proportion to what was lost — and the
/// identity window shows the preview, so somebody who sees the flat swatch knows
/// at a glance that the icon is gone and can press Load again.
///
/// The size cap is checked against the **file's own length** before the bytes
/// are read, for [`MAX_PNG_BYTES`]'s reason: a length is the cheapest bound
/// there is, and this path runs on every start.
pub fn stored() -> Option<Icon> {
    let path = crate::store::icon_path();
    if std::fs::metadata(&path).ok()?.len() > MAX_BLOCK_BYTES as u64 {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    // The parser is `kdx_net`'s, not a second one written here: it is the same
    // function that reads a PEER's icon off a 101, it is tested against captured
    // blocks, and it already answers a short or inconsistent block with `None`.
    let icon = messages::parse_icon_block(&bytes)?;
    // `parse_icon_block` derives the depth from the bitmap's length, so a block
    // whose pixel count is neither 512 nor 1024 bytes is already `None` by the
    // time we get here. What is checked again is the shape `to_image` and
    // `build_icon_block` both assume — 32 rows of 32 — because a file is exactly
    // where a bound stops being enforced (§4).
    (icon.rows.len() == SIZE && icon.rows.iter().all(|r| r.len() == SIZE)).then_some(icon)
}

// =============================================================================
// Unit tests — the private half
// =============================================================================
//
// `tests/icons.rs` carries everything provable through the public surface. Two
// things are not: [`sanitise`]'s cap, which no public path can be made to
// exceed (an `io::Error` does not carry the path, and the longest message the
// decoder produces is 191 characters — a fact that could change under us, which
// is the whole reason the cap exists); and [`ihdr_size`], whose job is to be
// wrong about nothing before a decoder is constructed.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_cap_cuts_on_a_character_boundary_and_says_it_cut() {
        // Non-ASCII on purpose. `s[..n]` inside a multi-byte character panics,
        // and cutting a decoder message that already contains a `\u{...}`
        // escape, or an OS message in a non-English locale, is exactly where.
        let long = "ü".repeat(400);
        let out = sanitise(long);
        assert_eq!(out.chars().count(), CLIP_MESSAGE + 1);
        assert!(out.ends_with('\u{2026}'));
        assert!(out.chars().take(CLIP_MESSAGE).all(|c| c == 'ü'));
    }

    #[test]
    fn a_short_message_is_returned_whole_and_unmarked() {
        // Vary the condition: a cap tested only above itself would pass with a
        // comparison that truncated everything.
        assert_eq!(sanitise("plain".into()), "plain");
        let exact = "x".repeat(CLIP_MESSAGE);
        assert_eq!(sanitise(exact.clone()), exact, "exactly at the cap is whole");
        assert_eq!(sanitise(format!("{exact}y")).chars().count(), CLIP_MESSAGE + 1);
    }

    #[test]
    fn every_control_character_becomes_a_space() {
        let s = sanitise("a\nb\tc\rd\0e".into());
        assert_eq!(s, "a b c d e");
        assert!(!s.chars().any(char::is_control));
    }

    #[test]
    fn ihdr_size_reads_the_header_and_refuses_anything_else() {
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&[0, 0, 0, 13]);
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&1234u32.to_be_bytes());
        png.extend_from_slice(&5678u32.to_be_bytes());
        png.extend_from_slice(&[8, 2, 0, 0, 0]);
        assert_eq!(ihdr_size(&png), Some((1234, 5678)));

        // Short, wrong length, wrong chunk: `None` every time, and `None` means
        // "let the crate say what is wrong with it", never "assume zero".
        assert_eq!(ihdr_size(&png[..0x17]), None);
        let mut bad = png.clone();
        bad[0x0b] = 12;
        assert_eq!(ihdr_size(&bad), None);
        let mut other = png.clone();
        other[0x0c..0x10].copy_from_slice(b"IDAT");
        assert_eq!(ihdr_size(&other), None);
    }

    #[test]
    fn over_white_is_exact_at_both_ends() {
        for v in 0..=255u8 {
            assert_eq!(over_white(v, 255), v, "opaque {v} must not drift");
            assert_eq!(over_white(v, 0), 255, "fully transparent is white");
        }
    }
}
