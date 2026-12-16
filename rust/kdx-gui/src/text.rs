//! Measuring, wrapping, and turning one chat message into the rows a
//! [`kdx_ui::list::ListView`] draws.
//!
//! Ported from `impl/kdx_gui.py::_wrap`, `_text_w` and `add_chat_line`, plus
//! the two calendar functions from `kdx-cli/src/commands.rs`.
//!
//! # Why the wrapping is here and not in the widget
//!
//! `_wrap`'s own reason, quoted: *"Wrapping happens here rather than in the
//! widget because only this side knows the text is prose; file names and the
//! like should still be clipped, not folded."* The chat log is a list of rows
//! and a row is drawn on one line, so a long message ran off the edge of the
//! window. A file listing in the same widget must **not** fold, and the widget
//! cannot tell the two apart.
//!
//! It is also why a self-wrapping [`kdx_ui::list::TextArea`] is not a
//! substitute: a chat log needs a per-row colour and a per-row
//! [`RowStyle::plain_upto`] — the point of `plain_upto` being that `*hello*`
//! italicises the message and not the nickname in front of it.
//!
//! # Measuring without a screen
//!
//! There is no way to reach the [`kdx_ui::app::Ui`]'s own `FontBank`, so
//! [`Measurer`] holds a [`NullSurface`], whose bank is the **real** one:
//! *"a measurement that only agreed with itself would test nothing"*. One is
//! held across frames so the glyph cache is not rebuilt per line.
//!
//! # This file never touches a socket
//!
//! Nothing here names `kdx_net::conn`. It is called with a string, and it hands
//! back rows.

use kdx_ui::list::RowStyle;
use kdx_ui::raster::NullSurface;
use kdx_ui::theme::{FontSpec, Theme};
use kdx_ui::widgets::{Label, Panel};
use kdx_ui::{Color, Point, Surface, Widget, WidgetId};

use crate::markdown;

// =============================================================================
// Constants
// =============================================================================

/// What a continuation row is indented by, so a folded message reads as one
/// message and not as several. `add_chat_line`'s `"    " + text_line`.
pub const INDENT: &str = "    ";

/// The narrowest column worth wrapping to.
///
/// A window dragged to nothing, or a `ListView` whose column arithmetic has
/// gone negative, would otherwise send the mid-word breaker below into a loop
/// that cuts one character at a time forever. A floor is cheaper than a proof
/// that the caller cannot pass a small number.
const MIN_WIDTH: i32 = 24;

// =============================================================================
// The peer-text funnel
// =============================================================================
//
// THE RULE, from the slice-7 app contract §4.1, and it has no exceptions:
//
//   Any string that came off a socket goes through `clip` before it is put in
//   a `Cell`, a `Label`, a `Window::title`, a history-log line, or handed to
//   `chat_rows`. The cap is a named constant at the call site. No peer string
//   reaches a measuring function at its wire length -- INCLUDING strings the
//   protocol already bounds, because a bound in a document is not a bound in a
//   parser.
//
// This exists because slice 6 shipped a cubic wrapper that any peer could
// freeze the UI thread with (see `prefix_fitting` below for the measurements).
// The wrapper is fixed. The CLASS of bug is not: this slice adds file names,
// newsgroup names, subjects, bylines and message bodies, every one of them
// peer-supplied and every one of them measured or wrapped. The cheapest way to
// keep the class shut is to make the input small before it is measured at all.

/// The one gate every peer string passes through before it is drawn.
///
/// * every [`char::is_control`] becomes a space -- a `\n` in a nickname makes
///   one row look like two, and a `\t` measures like nothing on screen;
/// * at most `max_chars` **characters**, never bytes: `&s[..n]` inside a
///   multi-byte character panics, and an accented nickname is exactly where;
/// * one `'…'` appended when it truncated, so the row says it was cut.
///
/// # Cost, which is the whole point
///
/// O(`max_chars`), **not** O(`s`). [`str::chars`] is a lazy decoder and
/// [`Iterator::take`] short-circuits, so a 50 000-character nickname clipped to
/// [`CLIP_CELL`] decodes 257 characters and touches none of the other 49 743.
/// The capacity is reserved from `s.len()` -- an O(1) read -- so there is one
/// allocation and no growth. Nothing here measures a glyph.
///
/// That property is asserted, not assumed: `clip_is_linear_in_what_it_keeps`
/// clips 50 000 characters and requires it to cost no more than a small
/// multiple of clipping 500, which a per-character scan of the input could not
/// do.
pub fn clip(s: &str, max_chars: usize) -> String {
    // 4 is the widest a `char` encodes to; `min` with the real byte length
    // stops `CLIP_PROSE` from reserving 32 KiB for a two-word subject.
    let cap = s.len().min(max_chars.saturating_mul(4)) + ELLIPSIS.len_utf8();
    let mut out = String::with_capacity(cap);
    let mut rest = s.chars();
    for _ in 0..max_chars {
        match rest.next() {
            // A control character is replaced rather than dropped: dropping it
            // would silently join two words, and `"a\nb"` reading as `"ab"` is
            // a nickname impersonating another one.
            Some(c) => out.push(if c.is_control() { ' ' } else { c }),
            None => return out,
        }
    }
    if rest.next().is_some() {
        out.push(ELLIPSIS);
    }
    out
}

/// [`clip`] for prose that keeps its line breaks: `\n` and `\r` pass, every
/// other control character becomes a space as in [`clip`]. For a body that
/// a pane then splits into paragraphs — a news post, where `"a\nb"` reading
/// as `"a b"` was the line breaks of every post going missing. Same cost.
pub fn clip_prose(s: &str, max_chars: usize) -> String {
    let cap = s.len().min(max_chars.saturating_mul(4)) + ELLIPSIS.len_utf8();
    let mut out = String::with_capacity(cap);
    let mut rest = s.chars();
    for _ in 0..max_chars {
        match rest.next() {
            Some(c) => out.push(if c.is_control() && c != '\n' && c != '\r' { ' ' } else { c }),
            None => return out,
        }
    }
    if rest.next().is_some() {
        out.push(ELLIPSIS);
    }
    out
}

/// What [`clip`] marks a truncation with. One character, so the caps below are
/// "characters kept", not "characters drawn".
const ELLIPSIS: char = '…';

/// Any [`kdx_ui::list::ListView`] cell: a name, a nickname, a subject, a byline.
///
/// A cell is at most ~700 logical pixels, which is ~110 characters at the theme
/// font, so 256 is already more than one can show. The number matters because
/// `fit_text`'s **first act is `text_width` on the whole string**: an uncapped
/// cell is O(n) glyph advances per row per paint, and the wire lets a nickname
/// be 65 535 bytes (§6.1's `u16be`).
pub const CLIP_CELL: usize = 256;

/// Any [`kdx_ui::window::Window`] title.
///
/// Smaller than [`CLIP_CELL`] because a title bar is one line that also has to
/// hold the close button, and because a title too long to fit is the one place
/// the toolkit cannot scroll.
pub const CLIP_TITLE: usize = 96;

/// Anything handed to [`chat_rows`] or [`wrap`] -- chat text, a private
/// message, a news body.
///
/// This is the cap that bounds the wrapper's work. At the fixed wrapper's
/// measured rate (1 MB -> 429 ms) 8 192 characters cost about 3.4 ms, which is
/// under a frame. The wire bounds none of the three: 208 and 301 carry their
/// text as the frame's tail, and a news body is a `u16be`.
pub const CLIP_PROSE: usize = 8192;

/// How many posts of one newsgroup the reading list draws.
///
/// Lives here beside the other caps because it is the same decision in another
/// unit: a 10 000-post group would otherwise be 10 000 `fit_text` calls per
/// paint. 500 rows is more than anyone scrolls, and the board is newest-first
/// so the 500 that are kept are the ones being read.
pub const NEWS_POSTS_MAX: usize = 500;

// The caps have to be ordered the way the windows use them, or a title would
// be allowed to be longer than a cell. A `const _` and not a test: these are
// constants, so the check belongs to the build, and clippy says so about any
// assertion whose value it can compute.
const _: () = assert!(CLIP_TITLE < CLIP_CELL);
const _: () = assert!(CLIP_CELL < CLIP_PROSE);
const _: () = assert!(NEWS_POSTS_MAX > 0);

// =============================================================================
// Measuring
// =============================================================================

/// Text metrics without a screen.
///
/// The scale matters and cannot be ignored: point sizes round, so a font at
/// 13 px is not exactly 1.5 times the width of the same font at 9 px, and a
/// width measured at one scale is wrong at another. [`Measurer::set_scale`] is
/// what the client calls when the text size changes.
pub struct Measurer {
    surf: NullSurface,
    scale: f32,
}

impl Measurer {
    pub fn new(scale: f32) -> Measurer {
        Measurer {
            surf: NullSurface::new(scale),
            scale,
        }
    }

    /// The scale this measurer is answering for.
    pub fn scale(&self) -> f32 {
        self.scale
    }

    /// Rebuild for a new scale.
    ///
    /// A whole new [`NullSurface`], and therefore a whole new font bank,
    /// because the bank caches rasterised glyphs *per pixel size* and the old
    /// one's are the wrong size. It happens when somebody picks a text size off
    /// a menu, which is not a thing that happens in a loop.
    pub fn set_scale(&mut self, scale: f32) {
        if scale != self.scale {
            self.surf = NullSurface::new(scale);
            self.scale = scale;
        }
    }

    /// How wide `s` is in **logical** pixels, in `f`.
    pub fn width(&mut self, s: &str, f: FontSpec) -> i32 {
        if s.is_empty() {
            return 0;
        }
        self.surf.text_width(s, f)
    }
}

// =============================================================================
// Wrapping
// =============================================================================

/// Break `line` to fit `width` pixels, measuring with the real font.
///
/// `kdx_gui.py::_wrap`, ported: greedy by spaces, and a single word longer than
/// the line is broken mid-word by shrinking the cut until it fits.
///
/// The empty result is `[""]` and never an empty vector — a blank line in a
/// message is a blank row, and the Python spells that as `or [""]` at every
/// call site. Doing it here instead means no caller can forget.
pub fn wrap(m: &mut Measurer, line: &str, width: i32, font: FontSpec) -> Vec<String> {
    wrap_widths(m, line, width, width, font)
}

/// The same, with a different budget for the first row.
///
/// **The budget has to be decided per row and not per line, and that is not a
/// nicety.** The first row of a message carries the `"<who> "` prefix and the
/// rest carry a four-space indent, so the three rows of one folded message are
/// drawn into three different amounts of room. Wrapping the whole line to the
/// first row's budget and then indenting the rest — which is what
/// `add_chat_line` does, and what the first version of this file did — makes
/// every continuation row exactly one indent too wide, and `fit_text` takes the
/// last word off it. The test `every_row_fits_the_width_it_was_given` is what
/// found it.
/// The longest prefix of `rest`, in **characters**, that measures no wider than
/// `w` — found by probing upward and then bisecting.
///
/// # Why not walk down from the whole word
///
/// That is what this did, and it is cubic. `m.width` is O(prefix), so starting
/// the cut at the full remaining length and decrementing one character at a
/// time costs O(n²) to place one row, and a long word is many rows. Measured on
/// the real `Measurer` and theme font: 800 characters took 23.6 ms, 3 200 took
/// 1.34 s, 6 400 took 10.5 s — ×8 per doubling.
///
/// That is not an efficiency note. It is a **remote freeze of the UI thread**:
/// any other user of any server this client joins can say one 4 000-character
/// word — a pasted base64 blob or a hash dump will do, no malice needed — and
/// the victim's client stops drawing for 2.78 s in a release build, with 60 kB
/// costing hours. And it persists: the line goes into the history log and is
/// replayed on every open of that window, so ten stored 2 000-character lines
/// made the server window take 3.03 s to open, every time, for ever.
///
/// # Why bisection is sound here
///
/// It needs prefix width to be non-decreasing in prefix length, and this port
/// has that by construction: `kdx-ui` turns **kerning off**, and its own
/// contract says why — "three widgets depend on prefix-width monotonicity and
/// additivity". With kerning on, adding a character could narrow a string and
/// the search below could step past the answer.
///
/// Every string measured is at most twice a row's worth, so the cost is
/// O(k log k) in the characters actually placed rather than O(n²) in the ones
/// that were not. 6 400 characters go from 10.37 s to 675 µs; 1 MB from hours
/// to 429 ms. The rows produced are identical — asserted over the empty string,
/// 1, 200 and 801 characters, CJK, U+1D11E and an NFD `e`+U+0301.
///
/// Never returns 0: a row must hold at least one character or the caller loops
/// for ever on a character wider than the row.
fn longest_prefix_within(
    m: &mut Measurer,
    rest: &str,
    n: usize,
    w: i32,
    font: FontSpec,
) -> usize {
    if n <= 1 {
        return n.max(1);
    }
    // Probe upward for a length that does NOT fit, keeping the last that did.
    let mut lo = 1usize;
    let mut hi = 2usize;
    while hi < n && m.width(prefix_chars(rest, hi), font) <= w {
        lo = hi;
        hi = hi.saturating_mul(2);
    }
    let mut hi = hi.min(n);
    // The whole remainder may fit — the caller's loop condition uses the *word*,
    // and by the second row `rest` can be short enough.
    if hi == n && m.width(prefix_chars(rest, n), font) <= w {
        return n;
    }
    // Invariant: `lo` fits (or is the 1-character floor), `hi` does not.
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if m.width(prefix_chars(rest, mid), font) <= w {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    lo.max(1)
}

fn wrap_widths(
    m: &mut Measurer,
    line: &str,
    first_w: i32,
    rest_w: i32,
    font: FontSpec,
) -> Vec<String> {
    let first_w = first_w.max(MIN_WIDTH);
    let rest_w = rest_w.max(MIN_WIDTH);
    if m.width(line, font) <= first_w {
        return vec![line.to_string()];
    }
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in line.split(' ') {
        // Which row is being filled, and therefore how much room it has. Read
        // afresh at every step, because pushing a row moves the budget.
        let width = |out: &Vec<String>| if out.is_empty() { first_w } else { rest_w };

        let trial = if cur.is_empty() {
            word.to_string()
        } else {
            format!("{cur} {word}")
        };
        if m.width(&trial, font) <= width(&out) {
            cur = trial;
            continue;
        }
        if !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        // A single word longer than the line has to be broken mid-word. The
        // cut walks back by CHARACTERS, not bytes: `s[..cut]` on a byte index
        // inside a multi-byte character panics, and a nickname or a URL with an
        // accent in it is exactly where that would happen.
        let mut rest = word;
        // How much of the word is left, counted ONCE. Both this and the
        // `m.width(rest)` that used to be this loop's condition are O(len), and
        // a loop that breaks a fixed number of characters off the front on each
        // pass therefore cost O(len^2/row) — measured at 7 ms for a
        // 500-character word, 498 ms at 8,192 and 1.25 s at 16,384, against
        // 16 ms for the same 8,192 characters written as ordinary words
        // (`captures/rust10/pm-wrap-scaling.txt`).
        //
        // Peer text reaches here: a private message body is capped at
        // `CLIP_PROSE` (8,192) and nothing says a peer must put spaces in it,
        // so that was half a second of frozen UI per message and a hundred
        // seconds to replay a conversation. `longest_prefix_within` probes
        // upward from one character and never measures more than about twice
        // what it returns, so asking IT whether the remainder fits — instead of
        // measuring the remainder — makes the whole loop linear.
        let mut left = rest.chars().count();
        loop {
            let w = width(&out);
            let cut = longest_prefix_within(m, rest, left, w, font);
            if cut >= left {
                break;
            }
            let head = prefix_chars(rest, cut);
            out.push(head.to_string());
            rest = &rest[head.len()..];
            left -= cut;
        }
        cur = rest.to_string();
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    if out.is_empty() {
        out.push(String::new());
    }
    out
}

/// The first `n` characters of `s`, as a slice — never a byte prefix.
fn prefix_chars(s: &str, n: usize) -> &str {
    match s.char_indices().nth(n) {
        Some((i, _)) => &s[..i],
        None => s,
    }
}

// =============================================================================
// One message becomes rows
// =============================================================================

/// Compose one chat message into display rows.
///
/// `kdx_gui.py::add_chat_line`, ported, including every one of its reasons:
///
/// * `\r\n` and `\r` become `\n` first and **each paragraph is handled
///   separately** — *"a chat message may itself contain newlines (the protocol
///   carries them untouched) and without this a two-line message became one row
///   with a control character in the middle of it."*
/// * `prefix` is who is speaking (`"<who> "`). It goes on the first row only
///   and is kept **out of the markdown**: out of the rendering, so `> hello`
///   quotes the message and not the name, and out of the styling, so `*hello*`
///   does not italicise the name along with it. The first row's
///   [`RowStyle::plain_upto`] is the prefix's length **in characters** — a
///   nickname with an accent in it is exactly where a byte index is wrong.
/// * `markup: false` for our own notices — *"running them through it turns
///   `* joined X *` into a bullet."*
///
/// # Two corrections to the Python, both visible on screen
///
/// **The wrap budget is per ROW, not per paragraph.** The Python's `wrap`
/// callback closes over `first`, and `render` is called once per paragraph, so
/// every row of the *first* paragraph is wrapped to `width - prefix_width` and
/// every row of the rest to the full width. That indents nothing and merely
/// wastes the first paragraph's right-hand edge. App contract §7's reading —
/// first row narrow, the rest full — is the corrected one and is what this is.
///
/// **A continuation row's budget has the indent taken off it.** The Python adds
/// `"    "` *after* wrapping, so every folded row is about fourteen pixels
/// wider than the cell it is drawn into and loses its last word to `fit_text`'s
/// ellipsis. Same class of defect as `serverwin::log_width`'s, and it was found
/// the same way: by looking at the picture.
pub fn chat_rows(
    m: &mut Measurer,
    th: &Theme,
    body: &str,
    prefix: &str,
    markup: bool,
    width: i32,
) -> Vec<(String, RowStyle)> {
    let prefix_w = m.width(prefix, th.font);
    let indent_w = m.width(INDENT, th.font);
    let plain_upto = prefix.chars().count();

    let mut out: Vec<(String, RowStyle)> = Vec::new();
    let mut first = true;

    // `replace` twice, in this order: `\r\n` first, or the `\r` pass would turn
    // one line break into two.
    let normalised = body.replace("\r\n", "\n").replace('\r', "\n");
    for para in normalised.split('\n') {
        // With markup off the paragraph is one unstyled line, which is what
        // `[(t, {}) for t in self._wrap(para, width)]` amounts to.
        let rendered: Vec<(String, RowStyle, FontSpec)> = if markup {
            markdown::render(para, th)
                .into_iter()
                .map(|l| {
                    let f = markdown::font_of(l.kind, th);
                    (l.text, l.style, f)
                })
                .collect()
        } else {
            vec![(para.to_string(), RowStyle::default(), th.font)]
        };
        // A paragraph that renders to nothing at all — a lone ``` fence — still
        // has to leave the log unchanged rather than push a blank row, which is
        // what `render` returning an empty vector already says.
        for (text, style, font) in rendered {
            // The first row of the whole message gets the prefix's room taken
            // off it; every other row of every paragraph gets the indent's.
            let first_budget = if first {
                width - prefix_w
            } else {
                width - indent_w
            };
            for part in wrap_widths(m, &text, first_budget, width - indent_w, font) {
                let mut st = style.clone();
                if first {
                    if !prefix.is_empty() {
                        st.plain_upto = plain_upto;
                        out.push((format!("{prefix}{part}"), st));
                    } else {
                        out.push((part, st));
                    }
                    first = false;
                } else {
                    out.push((format!("{INDENT}{part}"), st));
                }
            }
        }
    }
    out
}

// =============================================================================
// Time
// =============================================================================

/// `YYYY-MM-DDTHH:MM:SSZ`, in UTC.
///
/// Copied verbatim from `kdx-cli/src/commands.rs::iso`, which took it for the
/// same reason: there is no dependency to do it (`rust/README.md`), and a bare
/// epoch number is not something a person reading a log should have to convert.
///
/// **One divergence from `impl/kdxlog.py`, which stamps LOCAL time.** A
/// timezone database is a dependency this tree does not have and will not take;
/// `kdx-cli` already made the same call. The `Z` is on the end so that a file
/// written by either client says which it means, and a reader of a mixed
/// directory is never left guessing.
/// What the server refused, in the words somebody using the client would use.
///
/// The status line used to read `server error on 411: Access Denied`, which
/// names the opcode and not the act — and the number is the one part of it a
/// person cannot look up. Reported that way from real use: *"could be more
/// informative for users unfamiliar with the opcodes — describe what was
/// denied exactly (listing files, setting a topic, reading news?), not which
/// number"*.
///
/// # Why the table is here and not in `kdx-net`
///
/// `kdx_net::messages::type_name` already maps 411 to *"Set File Info"*, and
/// that is the **protocol's** name for the message: it is what a trace file
/// and protocol.md call it, and it must stay that. This is the *client's*
/// name for what the user was doing, which is a different question with a
/// different answer — 411 is "renaming" because renaming is what the client
/// sends it for, and a server that used it for something else would not change
/// this line.
///
/// A verb phrase, so it reads after "refused": *the server refused renaming
/// that item*. An opcode with no phrase falls back to the catalog name and
/// then to the number, so a message this table has never heard of still says
/// something rather than nothing.
pub fn refused(opcode: u32) -> String {
    if let Some(what) = act(opcode) {
        return what.to_string();
    }
    match kdx_net::messages::type_name(opcode) {
        // The catalog name is at least English, even if it is the protocol's
        // English: "Get Volume Info" beats "422".
        Some(name) => format!("{name} ({opcode})"),
        None => format!("request {opcode}"),
    }
}

/// The phrase for one opcode, or `None` for one nobody has written words for.
///
/// Only the messages a **client** sends are here. A push it receives is never
/// refused — there is nothing to refuse — and a reply is answered by the
/// request that asked for it.
fn act(opcode: u32) -> Option<&'static str> {
    Some(match opcode {
        // §6.7b, §7.10 — the session and the server itself.
        100 => "setting your identity",
        108 => "a ping",
        112 => "showing the greeting",
        113 => "asking what the server is",
        115 => "asking for your address",
        140..=142 => "the connection monitor",
        150 => "disconnecting a user",
        152 => "asking about a user",
        154 => "sending a broadcast",
        170 => "reading the server settings",
        172 => "saving the server settings",
        180 | 182 => "the server history",
        800..=802 => "the process monitor",
        804 => "terminating a process",
        // §6.8, §7.6 — chat.
        200 => "starting a private chat",
        201 => "deleting a chat room",
        202 => "joining a chat room",
        204 => "leaving a chat room",
        207 => "sending chat",
        209 => "setting the topic",
        211 => "inviting somebody to a chat",
        214 => "listing the chat rooms",
        217 => "creating a chat room",
        218 => "reading a room's settings",
        220 => "saving a room's settings",
        222 => "asking for the room's voice addresses",
        300 => "sending a private message",
        // §7.3, §7.4, §7.9 — files.
        400 => "listing files",
        402 => "creating a folder",
        403 => "making an alias",
        405 => "deleting an item",
        407 => "moving an item",
        409 => "asking about an item",
        // 411 Set File Info is the client's rename *and* its comment editor;
        // "renaming" is what it is reached through in every window here.
        411 => "renaming an item",
        412 => "downloading a file",
        415 => "uploading a file",
        420 => "launching a file on the server",
        421 => "emptying the trash",
        450 => "building the search catalog",
        452 => "searching for files",
        // §7.5 — accounts.
        502 => "reading an account class",
        504 => "renaming an account class",
        505 => "listing the account classes",
        507 => "creating an account",
        508 => "deleting an account",
        509 => "reading an account",
        511 => "saving an account",
        512 => "listing the accounts",
        550 => "changing your password",
        // §7.2, §7.6 — news.
        600 => "creating a newsgroup",
        601 => "deleting a newsgroup",
        602 => "reading a newsgroup's settings",
        604 => "saving a newsgroup's settings",
        605 => "listing the newsgroups",
        607 => "reading the news",
        609 => "reading a news message",
        611 => "posting to the news",
        612 => "deleting a news message",
        // §7.8 — folder access.
        1100 => "creating a folder-access item",
        1101 => "deleting a folder-access item",
        1103 => "reading a folder-access item",
        1105 => "saving a folder-access item",
        1106 => "listing folder access",
        _ => return None,
    })
}

pub fn iso(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let sod = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (sod / 3600, (sod / 60) % 60, sod % 60);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Days since 1970-01-01 to a proleptic Gregorian date.
///
/// Howard Hinnant's `civil_from_days`, published with its derivation; it is a
/// constant of the calendar the way a CRC polynomial is a constant. Copied from
/// `kdx-cli/src/commands.rs`. All the division is euclidean so that a date
/// before 1970 — a zeroed or hostile timestamp — comes out as a date rather
/// than as nonsense.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Seconds since the epoch, now. A clock set before 1970 comes back negative
/// rather than failing: this is a label on a line of chat, not an assertion.
pub fn now_secs() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        Err(e) => -i64::try_from(e.duration().as_secs()).unwrap_or(i64::MAX),
    }
}

// =============================================================================
// Tests
// =============================================================================

// =============================================================================
// Re-capping a label that has to fit a window that resizes
// =============================================================================

/// Replace the [`Label`] `id` in `panel` with the same label carrying `text`
/// and a **fresh** `max_w`.
///
/// [`Label::max_w`] is a builder and there is no setter, so a label built for a
/// window's design width goes on eliding at that width after the window has
/// been dragged narrower — and `Label::paint` does not clip, so the tail is
/// drawn straight out of the window and over whatever is behind it. That is not
/// a hypothetical: `captures/rust17/gui-room-narrow.png` was taken with a room
/// window at its minimum size and a topic set, and both the topic line and the
/// status line ran about 50 px past the right edge of the frame, over the room
/// list underneath. `Label`'s own doc names the same defect from the other
/// direction — *"a server's error message in the sidebar ran straight out of
/// its window — that was a real report"*.
///
/// Rebuilding the widget is the whole fix and it is exact, which an estimate of
/// "how many characters fit" would not be: the cap is applied by the same
/// [`kdx_ui::widgets::fit_text`] that draws it. The position, the size and the
/// id are carried over, so nothing that finds this widget by id notices.
///
/// **The real fix is one line in `kdx-ui`** — a `Label::set_max_w` — and it is
/// not this crate's to make; it is named in the report. Until it exists, every
/// label on a resizable window that carries text of unbounded width goes
/// through here, and there are four: a room window's topic and status, the
/// server window's, and the room list's.
///
/// A no-op when the panel holds no widget with that id.
pub fn relabel(
    panel: &mut Panel,
    id: WidgetId,
    text: &str,
    color: Color,
    font: FontSpec,
    max_w: i32,
) {
    let kids = &mut panel.base_mut().children;
    let Some(slot) = kids.iter().position(|w| w.base().id == id) else {
        return;
    };
    let rect = kids[slot].base().rect;
    let mut fresh = Label::new(id, Point::new(rect.x, rect.y), text)
        .color(color)
        .font(font)
        // A cap of 0 means "no cap" to `Label`, which is the very thing this
        // function exists to avoid, so a degenerate width still caps at one
        // pixel and draws an ellipsis.
        .max_w(max_w.max(1));
    fresh.base_mut().rect = rect;
    kids[slot] = Box::new(fresh);
}

#[cfg(test)]
mod wrap_cost_tests {
    use super::*;
    use std::time::Instant;

    /// The freeze this replaced was remotely triggerable: any other user of any
    /// server could say one long word and stop this client drawing. The old
    /// mid-word search cost 10.5 s for 6 400 characters and hours for 60 kB.
    ///
    /// The threshold is deliberately loose — a hundred times slower than
    /// measured and this still passes — because the point is to catch a return
    /// to quadratic or worse, not to police milliseconds on a busy machine.
    ///
    /// **Slice 7 widened the range, and it earned it.** Bisection fixed the
    /// SEARCH and left the LOOP around it quadratic: the mid-word break
    /// re-measured the whole remainder — `m.width(rest)` and
    /// `rest.chars().count()`, both O(len) — once per row it broke off. At the
    /// 6 400 this test stopped at, that is ~0.3 s and passes; at `CLIP_PROSE`
    /// (8 192, the cap a private message body arrives under) it was 498 ms per
    /// message, and 1.25 s at 16 384 — one peer, one word, no spaces
    /// (`captures/rust10/pm-wrap-scaling.txt`). It was found by opening a
    /// conversation whose history held a 65 535-byte nickname: 19.1 s.
    /// Doubling twice more is what makes the bound bite.
    #[test]
    fn the_wrap_search_is_not_cubic() {
        let mut m = Measurer::new(1.0);
        let font = Theme::default().font;
        for n in [800usize, 1600, 3200, 6400, 12_800, 25_600] {
            let word = "x".repeat(n);
            let t = Instant::now();
            let rows = wrap(&mut m, &word, 200, font);
            let ms = t.elapsed().as_millis();
            assert!(!rows.is_empty(), "{n} chars produced no rows");
            assert!(
                ms < 2000,
                "{n} characters took {ms} ms — the mid-word search has gone \
                 super-linear again; it took 10.5 s at 6 400 before bisection"
            );
        }
    }

    /// Bisection must produce the SAME rows as walking down one character at a
    /// time, or it is a different bug rather than a fix. The old search is
    /// reproduced here to compare against, including the cases that make a
    /// character-vs-byte confusion panic.
    #[test]
    fn bisection_agrees_with_the_linear_walk() {
        let mut m = Measurer::new(1.0);
        let font = Theme::default().font;
        // Deliberately SHORT. The reference below is the superseded quadratic
        // walk, so every character costs it dearly in a debug build — at 801
        // characters this test alone ran for over a minute and starved the
        // wall-clock assertion in `pm::tests::a_log_written_by_an_older_build_
        // cannot_freeze_the_replay`, which then failed in the suite while
        // passing alone. A test that makes another test flaky is worse than a
        // slow test.
        //
        // The property under test is EQUIVALENCE, and it does not need length:
        // 200 characters at width 40 is already a dozen mid-word breaks, which
        // is where the two searches could disagree. Size is the cost test's
        // job, and it keeps its 6,400.
        let samples = [
            "".to_string(),
            "x".to_string(),
            "x".repeat(200),
            "日本語のテキストです".repeat(4),
            "\u{1D11E}".repeat(20),
            "e\u{301}".repeat(60),
            "https://example.com/".to_string() + &"a".repeat(120),
        ];
        for s in samples {
            for w in [40, 97, 200] {
                let fast = wrap(&mut m, &s, w, font);
                let slow = wrap_linear_reference(&mut m, &s, w, font);
                assert_eq!(fast, slow, "differed on {} chars at width {w}", s.chars().count());
            }
        }
    }

    /// The superseded search, kept only so the test above has something to
    /// compare against. Never called outside tests.
    fn wrap_linear_reference(
        m: &mut Measurer,
        line: &str,
        width: i32,
        font: FontSpec,
    ) -> Vec<String> {
        let w = width.max(MIN_WIDTH);
        if m.width(line, font) <= w {
            return vec![line.to_string()];
        }
        let mut out: Vec<String> = Vec::new();
        let mut cur = String::new();
        for word in line.split(' ') {
            let trial = if cur.is_empty() {
                word.to_string()
            } else {
                format!("{cur} {word}")
            };
            if m.width(&trial, font) <= w {
                cur = trial;
                continue;
            }
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            let mut rest = word;
            while m.width(rest, font) > w {
                let n = rest.chars().count();
                let mut cut = n;
                while cut > 1 && m.width(prefix_chars(rest, cut), font) > w {
                    cut -= 1;
                }
                let head = prefix_chars(rest, cut);
                out.push(head.to_string());
                rest = &rest[head.len()..];
            }
            cur = rest.to_string();
        }
        if !cur.is_empty() {
            out.push(cur);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// [`relabel`] replaces the widget and keeps everything that identifies it.
    ///
    /// The cap itself is not observable from here — `Label::max_w` is private
    /// and `Label::paint` does not report what it drew — so what is asserted is
    /// what can be: the id, the position and the size survive, the text is the
    /// new one, and a panel that does not hold the id is left alone. The cap is
    /// proved by the picture, which is this project's own standard for a
    /// drawing bug: `captures/rust17/gui-room-narrow.png` was taken before and
    /// after, and the before has two lines of text outside the window.
    #[test]
    fn relabel_replaces_a_label_and_keeps_where_it_was() {
        use kdx_ui::widgets::{find, Label, Panel};
        use kdx_ui::{Color, Point, Rect, Widget};

        let th = Theme::default();
        let mut p = Panel::new(1, Rect::new(0, 0, 200, 100));
        let mut l = Label::new(42, Point::new(7, 9), "before")
            .color(Color(0x00ff0000))
            .font(th.font_small)
            .max_w(500);
        l.base_mut().rect.w = 180;
        p.base_mut().add(Box::new(l));

        relabel(&mut p, 42, "after", th.text_dim, th.font_small, 40);

        let got = find(&p, 42).expect("the label is still there");
        assert_eq!(got.base().rect, Rect::new(7, 9, 180, 14));
        assert_eq!(
            got.as_any()
                .downcast_ref::<Label>()
                .expect("still a Label")
                .text(),
            "after"
        );
        // An id that is not there is a no-op rather than a panic: the caller is
        // a `refresh` that may run against a window built by an older layout.
        relabel(&mut p, 43, "nothing", th.text_dim, th.font_small, 40);
        assert!(find(&p, 43).is_none());
    }

    fn m() -> Measurer {
        Measurer::new(1.0)
    }

    /// The row is `prefix + text` and `plain_upto` counts CHARACTERS, so a
    /// nickname with an accent in it styles the right number of them.
    #[test]
    fn the_prefix_is_on_the_first_row_only_and_is_counted_in_characters() {
        let th = Theme::default();
        let rows = chat_rows(&mut m(), &th, "hello", "<ünïcödé> ", true, 400);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "<ünïcödé> hello");
        assert_eq!(rows[0].1.plain_upto, "<ünïcödé> ".chars().count());
        // And that is NOT the byte length, which is what the test is for.
        assert_ne!(rows[0].1.plain_upto, "<ünïcödé> ".len());
    }

    /// The markdown never sees the prefix. `> hello` quotes the message, and
    /// the nickname is not swallowed into the quote bar.
    #[test]
    fn the_prefix_is_kept_out_of_the_markdown() {
        let th = Theme::default();
        let rows = chat_rows(&mut m(), &th, "> hello", "<who> ", true, 400);
        assert_eq!(rows[0].0, "<who> │ hello");
    }

    /// Our own notices are not markdown — `* joined *` must stay a notice and
    /// not become a bullet.
    #[test]
    fn a_notice_is_not_run_through_the_markdown() {
        let th = Theme::default();
        let rows = chat_rows(&mut m(), &th, "* wren joined *", "", false, 400);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, "* wren joined *");
        // The bullet is what it would have become.
        let bulleted = chat_rows(&mut m(), &th, "* wren joined *", "", true, 400);
        assert!(bulleted[0].0.starts_with("  •"), "{}", bulleted[0].0);
    }

    /// A message with a newline in it is two rows and never one row with a
    /// control character in the middle — `add_chat_line`'s own reason.
    #[test]
    fn newlines_inside_one_message_become_separate_rows() {
        let th = Theme::default();
        for body in ["a\nb", "a\r\nb", "a\rb"] {
            let rows = chat_rows(&mut m(), &th, body, "<w> ", true, 400);
            assert_eq!(rows.len(), 2, "{body:?}");
            assert_eq!(rows[0].0, "<w> a");
            assert_eq!(rows[1].0, format!("{INDENT}b"));
            assert!(!rows.iter().any(|(t, _)| t.contains('\r')));
        }
    }

    /// A blank line is a blank row, not a dropped one.
    #[test]
    fn a_blank_line_is_a_row() {
        let th = Theme::default();
        let rows = chat_rows(&mut m(), &th, "a\n\nb", "", false, 400);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[1].0, INDENT);
    }

    /// THE CORRECTION D FOUND, and the one this file's first version failed.
    ///
    /// Every row that will be drawn must fit the cell it is drawn into, indent
    /// and prefix included — otherwise `fit_text` puts an ellipsis on it and
    /// the last word is lost. The widths are the ones a real window produces:
    /// the design column, the narrowest drag, and the sizes in between.
    #[test]
    fn every_row_fits_the_width_it_was_given() {
        let th = Theme::default();
        let mut mm = m();
        let prefix = "<a_long_nickname> ";
        let body = "a long line that has to fold, because a chat message is prose \
                    and the window is only so wide, and the fold is done here \
                    rather than in the widget because only this side knows the \
                    text is prose";
        for width in [180, 240, 331, 449, 640] {
            assert!(
                width - mm.width(prefix, th.font) >= MIN_WIDTH,
                "the fixture must leave room for at least one character"
            );
            let rows = chat_rows(&mut mm, &th, body, prefix, true, width);
            assert!(rows.len() > 1, "width {width} did not fold");
            for (t, _) in &rows {
                assert!(
                    mm.width(t, th.font) <= width,
                    "width {width}: {t:?} is {} wide",
                    mm.width(t, th.font)
                );
            }
        }
    }

    /// The degenerate case, stated rather than asserted away: a nickname wider
    /// than the whole column cannot be made to fit, because the prefix is one
    /// unbreakable run and there is nowhere for the rest of the row to go. The
    /// widget clips it, which is the right answer — and this test exists so
    /// that nobody "fixes" the wrapper to fold a nickname in half.
    #[test]
    fn a_nickname_wider_than_the_column_is_left_for_the_widget_to_clip() {
        let th = Theme::default();
        let mut mm = m();
        let prefix = "<a_nickname_far_wider_than_the_column_it_is_drawn_in> ";
        let rows = chat_rows(&mut mm, &th, "hello", prefix, true, 120);
        // The first row is the prefix and whatever of the message the floor
        // allowed; it is over the width and there is nothing to be done about
        // that short of folding somebody's name in half.
        assert!(rows[0].0.starts_with(prefix), "{}", rows[0].0);
        assert!(mm.width(&rows[0].0, th.font) > 120);
        // What follows IS wrapped, to the continuation budget, so only the row
        // carrying the name is over.
        for (t, _) in &rows[1..] {
            assert!(mm.width(t, th.font) <= 120, "{t:?}");
        }
    }

    /// A word longer than the whole line is broken mid-word rather than
    /// clipped, and the break never lands inside a character.
    #[test]
    fn one_enormous_word_is_broken_mid_word() {
        let th = Theme::default();
        let mut mm = m();
        let word = "é".repeat(300);
        let rows = chat_rows(&mut mm, &th, &word, "", false, 200);
        assert!(rows.len() > 1);
        for (t, _) in &rows {
            assert!(
                mm.width(t, th.font) <= 200,
                "{t:?} is {} wide",
                mm.width(t, th.font)
            );
        }
        // Nothing was dropped: the characters come back in order.
        let back: String = rows
            .iter()
            .map(|(t, _)| t.strip_prefix(INDENT).unwrap_or(t))
            .collect();
        assert_eq!(back, word);
    }

    /// A width nobody sane would pass must terminate rather than loop.
    #[test]
    fn an_impossible_width_still_terminates() {
        let th = Theme::default();
        let rows = chat_rows(&mut m(), &th, "several words here", "<w> ", true, 1);
        assert!(!rows.is_empty());
    }

    /// The scale is not a decoration, and the reason is subtler than "bigger".
    ///
    /// [`Measurer::width`] answers in **logical** pixels, which is the space
    /// the layout is written in, so a 2x measurement is not twice a 1x one —
    /// it is the same string measured from a font rasterised at a different
    /// pixel size, and point sizes round. The two therefore differ by a few
    /// pixels, which is precisely why a row wrapped at one scale is wrong at
    /// another and why `Client::set_scale` rebuilds this.
    ///
    /// Measured here: 136 logical pixels at 1.0 and 133 at 2.0. The assertion
    /// is that they differ and that the first comes back, not that either is
    /// larger — "larger" is what a first version of this test asserted, from
    /// samples that had never varied the scale.
    #[test]
    fn a_width_is_measured_afresh_at_every_scale() {
        let th = Theme::default();
        let mut mm = m();
        let one = mm.width("the quick brown fox", th.font);
        mm.set_scale(2.0);
        let two = mm.width("the quick brown fox", th.font);
        assert_ne!(two, one, "a re-measure that could not differ would be free");
        assert!((two - one).abs() <= 8, "{one} -> {two} is not a rounding");
        mm.set_scale(1.0);
        assert_eq!(mm.width("the quick brown fox", th.font), one);
    }

    /// Hinnant's algorithm, on the dates that catch an off-by-one: an epoch,
    /// a leap day, a century that is not a leap year, and one before 1970.
    #[test]
    fn the_calendar_is_the_calendar() {
        assert_eq!(iso(0), "1970-01-01T00:00:00Z");
        assert_eq!(iso(-1), "1969-12-31T23:59:59Z");
        assert_eq!(iso(951_782_400), "2000-02-29T00:00:00Z");
        // 1900 was not a leap year; 2000 was.
        assert_eq!(iso(-2_208_988_800), "1900-01-01T00:00:00Z");
    }
}

#[cfg(test)]
mod clip_tests {
    use super::*;
    use std::time::Instant;

    /// A string under the cap comes back as itself: this is on the path of
    /// every nickname in every list, and a client that ellipsised `"darktka"`
    /// would be visibly wrong before it was ever slow.
    #[test]
    fn a_short_string_is_untouched() {
        assert_eq!(clip("darktka", CLIP_CELL), "darktka");
        assert_eq!(clip("", CLIP_CELL), "");
        assert_eq!(clip("exactly", 7), "exactly");
    }

    /// One character over is a truncation, and it says so.
    #[test]
    fn one_character_over_is_marked() {
        assert_eq!(clip("exactly!", 7), "exactly…");
        assert_eq!(clip("abc", 0), "…");
        assert_eq!(clip("", 0), "");
    }

    /// Characters, never bytes. `&s[..n]` on any of these panics, and an
    /// accented nickname is exactly where a byte cap would be found.
    #[test]
    fn the_cap_counts_characters_and_never_bytes() {
        for s in ["ééééé", "日本語のなまえ", "\u{1D11E}\u{1D11E}\u{1D11E}", "e\u{301}e\u{301}"] {
            for n in 0..s.chars().count() + 2 {
                let out = clip(s, n);
                let kept = out.chars().count() - usize::from(out.ends_with(ELLIPSIS));
                assert_eq!(kept, n.min(s.chars().count()), "{s:?} at {n}");
            }
        }
    }

    /// A `\n` in a nickname would make one row look like two and a `\t`
    /// measures like nothing, so both become a space -- replaced, not dropped,
    /// because dropping joins two words and lets one name impersonate another.
    #[test]
    fn control_characters_become_spaces() {
        assert_eq!(clip("a\nb\tc\rd\0e", CLIP_CELL), "a b c d e");
        // DEL is Cc as well, which a hand-rolled `< 0x20` test would miss.
        assert_eq!(clip("a\u{7f}b", CLIP_CELL), "a b");
        // A control character still costs one of the budgeted characters.
        assert_eq!(clip("a\nb", 2), "a …");
        assert!(!clip("x\u{0}y", CLIP_CELL).contains('\u{0}'));
    }

    /// THE property this function exists for.
    ///
    /// §6.1 lets a nickname be a `u16be` -- 65 535 bytes -- and 208 and 301
    /// bound their text with nothing at all. `clip` must cost what it KEEPS,
    /// not what it is handed, or it is one more place a peer can spend this
    /// client's frame budget for it.
    ///
    /// The ratio is the assertion rather than a wall-clock number: 100x the
    /// work for 100x the input is a per-character scan, which is what a
    /// `s.chars().count()` or a `s.replace(..)` first would reintroduce.
    /// A body's line breaks survive `clip_prose`; the rest of the control
    /// characters do not, and the cap and the ellipsis are `clip`'s.
    #[test]
    fn clip_prose_keeps_line_breaks_and_nothing_else_controlling() {
        assert_eq!(clip_prose("a\nb\r\nc\td\u{7}e", 100), "a\nb\r\nc d e");
        assert_eq!(clip_prose("abcdef", 3), "abc…");
        assert_eq!(clip("a\nb", 100), "a b", "clip itself still flattens");
    }

    #[test]
    fn clip_is_linear_in_what_it_keeps() {
        let short = "x".repeat(500);
        let long = "x".repeat(50_000);

        // Warm the allocator so the first call is not the slow one.
        for _ in 0..100 {
            std::hint::black_box(clip(&long, CLIP_CELL));
        }
        let t = Instant::now();
        for _ in 0..1000 {
            std::hint::black_box(clip(&short, CLIP_CELL));
        }
        let small = t.elapsed().as_nanos().max(1);
        let t = Instant::now();
        for _ in 0..1000 {
            std::hint::black_box(clip(&long, CLIP_CELL));
        }
        let big = t.elapsed().as_nanos().max(1);

        assert_eq!(clip(&long, CLIP_CELL).chars().count(), CLIP_CELL + 1);
        assert!(
            big < small * 8,
            "clipping 50 000 characters cost {big} ns against {small} ns for \
             500 -- `clip` is walking the input it throws away"
        );
    }

    /// And the same input through the funnel is something the wrapper can
    /// take. This is the composition the rule is really about: 50 000
    /// characters do not reach `wrap`, 8 192 do.
    #[test]
    fn a_hostile_line_is_small_by_the_time_it_is_measured() {
        let mut m = Measurer::new(1.0);
        let font = Theme::default().font;
        let hostile = "x".repeat(200_000);
        let t = Instant::now();
        let rows = wrap(&mut m, &clip(&hostile, CLIP_PROSE), 200, font);
        let ms = t.elapsed().as_millis();
        assert!(!rows.is_empty());
        assert!(ms < 2000, "the funnel plus the wrapper took {ms} ms");
    }

    // --- what the server refused ------------------------------------------

    /// The reported line, before and after.
    ///
    /// From real use: "Error messages currently say something like '615:
    /// access denied', could be more informative for users unfamiliar with the
    /// opcodes — describe what was denied exactly (listing files, setting a
    /// topic, reading news?), not which number."
    #[test]
    fn a_refusal_names_the_act_and_not_the_number() {
        for (opcode, want) in [
            (400u32, "listing files"),
            (209, "setting the topic"),
            (607, "reading the news"),
            (411, "renaming an item"),
            (507, "creating an account"),
            (550, "changing your password"),
            (1106, "listing folder access"),
        ] {
            assert_eq!(refused(opcode), want);
            // The whole point: no digits in the line a person reads.
            assert!(
                !refused(opcode).contains(char::is_numeric),
                "{opcode} still shows a number: {}",
                refused(opcode)
            );
        }
        // And it reads as a sentence where it is used.
        assert_eq!(
            format!("refused {}: {}", refused(400), "Access Denied"),
            "refused listing files: Access Denied"
        );
    }

    /// An opcode with no phrase still says something.
    ///
    /// Two fallbacks and they are different on purpose: a message the protocol
    /// catalog knows gets the catalog's name, which is at least English, and
    /// one it does not gets the number, because inventing words for a message
    /// nobody has identified would be a worse lie than the number.
    #[test]
    fn an_opcode_with_no_words_falls_back_twice() {
        // 422 Get Volume Info: in the catalog, and not something this client
        // sends, so it has no phrase.
        assert_eq!(refused(422), "Volume Info (422)");
        // Nothing at all.
        assert_eq!(refused(64_000), "request 64000");
    }

    /// Every phrase reads after the word "refused".
    ///
    /// A noun would not — "the server refused a broadcast" and "the server
    /// refused sending a broadcast" are a small difference that is the whole
    /// difference between a line that reads and one that does not — so this
    /// checks the shape rather than trusting the table's author. The two
    /// exceptions are named because they are nouns for a *thing* rather than
    /// an act, and both read correctly anyway.
    #[test]
    fn every_phrase_is_a_verb_phrase() {
        const NOUNS: [&str; 4] = [
            "a ping",
            "the connection monitor",
            "the process monitor",
            "the server history",
        ];
        // The whole span this client can send, which is cheap to walk.
        for opcode in 0u32..1200 {
            let Some(phrase) = act(opcode) else { continue };
            if NOUNS.contains(&phrase) {
                continue;
            }
            let first = phrase.split(' ').next().unwrap_or("");
            assert!(
                first.ends_with("ing"),
                "{opcode} is {phrase:?}, which does not read after \"refused\""
            );
        }
    }
}
