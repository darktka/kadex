//! A very small Markdown renderer for the KDX UI — `impl/kdxui/markdown.py`.
//!
//! KDX itself has no markup: a news post or a message is plain text, and that
//! is what goes on the wire. This renders a *subset* for display only, so a
//! post written with a little structure reads like it was meant to, and a post
//! written without any is unchanged.
//!
//! Supported, deliberately: three heading levels, `**bold**`, `*italic*`,
//! `` `code` ``, `>` blockquote, `-` and `1.` lists, and ``` ``` ``` fenced
//! code. Not links — KDX has no link type and a URL is already clickable
//! through the text context menu.
//!
//! # What this file is NOT
//!
//! It is not a wrapper. The Python's `render(text, wrap=None)` takes a callback
//! and folds the wrapping into its output; here the caller does that, because
//! only `text.rs` owns a `Measurer` and only it knows the column width. So
//! [`render`] returns one [`Line`] per *logical* line and `text.rs` splits each
//! one, carrying the [`RowStyle`] onto every part — which is exactly what
//! `markdown.py`'s `out.extend((p, style) for p in parts)` does.
//!
//! It is also not a Markdown *parser*: the UI draws a whole row in one font, so
//! inline runs cannot each have their own. A line that is entirely bold is
//! drawn bold; otherwise the markers are simply removed so the text reads
//! cleanly (`markdown.py::_inline`). Everything below follows from that.
//!
//! # Why there are hand-written scanners and not regexes
//!
//! The Python is seven patterns: three compiled (`_BOLD`, `_ITALIC`, `_CODE`)
//! and four written inline (two `fullmatch` for the whole-line tests, two
//! `match` for the two list forms). This tree has no regex crate and will not
//! take one for display formatting — `rust/README.md`'s rule is that it ships
//! no parser it does not need — so each becomes a scanner or a `starts_with`.
//! They are ports, not reinventions, and the regex each one replaces is quoted
//! above it. Two properties of Python's `re` are load-bearing and are
//! reproduced deliberately rather than by accident:
//!
//! * `re.sub` scans **left to right, non-overlapping, and never rescans what
//!   it substituted**. So the inside of a `**…**` run is not searched for more
//!   bold — but it *is* searched by the italic pass, which runs over the whole
//!   of bold's output. `**a__b**` therefore keeps its `__`, and that is the
//!   Python's answer too.
//! * On a failed match the scanner advances by **one character**, not by the
//!   width of the marker it just tried. See `strip_bold` for why that is
//!   observable for italic and provably not for bold.
//!
//! # The one deliberate divergence, and it is in `\d`
//!
//! `^\d+\. ` matches Unicode decimal digits in Python: `١. x` (Arabic-Indic) is
//! an ordered-list item there and is plain body text here, because recognising
//! it needs the Unicode `Nd` table and this crate has no Unicode tables. The
//! near miss is worth naming: `char::is_numeric` is `Nd ∪ Nl ∪ No`, so it also
//! matches `½`, which Python does **not** treat as a list. Ours is ASCII, the
//! difference is two spaces of indent on a line nobody in this protocol's
//! lifetime has sent, and there is a test pinning both halves of it.
//!
//! Everything else is exact, including the parts that look like bugs. See
//! `is_space` for `\s`, and the `whole_*` tests for the line that is styled
//! italic while keeping its asterisks.

use kdx_ui::list::RowStyle;
use kdx_ui::theme::{FontSpec, Style, Theme};

// =============================================================================
// Python's character classes
// =============================================================================

/// Python's `\s` for `str`, which is **not** Rust's `char::is_whitespace`.
///
/// `re` uses `Py_UNICODE_ISSPACE`, which is the Unicode `White_Space` property
/// *plus* the four separators U+001C..U+001F. Rust's `is_whitespace` is the
/// property alone. The difference is reachable: `*\x1ca*` keeps its asterisks
/// under Python (the character after the opener is whitespace, so it does not
/// open) and would lose them under a naive port.
///
/// Measured, not remembered — the set was read off CPython with
/// `[c for c in map(chr, range(0x3001)) if re.fullmatch(r'\s', c)]` and is the
/// 29 characters listed by `White_Space` plus exactly those four.
///
/// `str.strip()` strips the same set (`str.isspace()` agrees with `\s` on every
/// one of the 29), so [`strip`] uses this predicate too.
fn is_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1c}'..='\u{1f}').contains(&c)
}

/// Python's `str.strip()`.
fn strip(s: &str) -> &str {
    s.trim_matches(is_space)
}

/// The character before byte `i`, or `None` at the start — a lookbehind.
///
/// Byte indices are safe here because every marker this file looks for is
/// ASCII, so `i` is always a character boundary; the *previous* character may
/// be any width, which is why this asks the iterator instead of `s[i - 1]`.
fn prev_char(s: &str, i: usize) -> Option<char> {
    s[..i].chars().next_back()
}

/// The character at byte `i`, or `None` at the end — a lookahead.
fn char_at(s: &str, i: usize) -> Option<char> {
    s[i..].chars().next()
}

// =============================================================================
// The inline passes
// =============================================================================

/// `_BOLD = re.compile(r"\*\*(.+?)\*\*|__(.+?)__")`, substituted.
///
/// At each position: if two identical markers open a run, the run closes at the
/// **first** following pair of the same marker with at least one character
/// between them (`.+?` is non-greedy), and the inside is emitted with the
/// markers gone. `.` never matches a newline, so a run cannot span lines even
/// though [`inline`] is callable on text that has some.
///
/// # Advancing by one character on a failed match, and why it cannot matter
///
/// Python's scanner retries at `i + 1`; the slice contract says "emit the
/// marker literally and continue after it", i.e. `i + 2`. They agree, and the
/// proof is short enough to keep: the two differ only if the run fails to open
/// at `i` and opens at `i + 1`, which needs `s[i..i+3] == "***"`. But then a
/// closing pair `j > i + 2` found for the opener at `i + 1` also closes the
/// opener at `i` — its content `s[i+2..j]` is non-empty because `j > i + 2` —
/// so `i` could not have failed. Verified as well as argued: `***`, `****`,
/// `*****`, `**a*` and `***a***` are all in the vector table.
///
/// So this follows the Python, which is the thing being ported.
fn strip_bold(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if (c == b'*' || c == b'_') && b.get(i + 1) == Some(&c) {
            if let Some(j) = find_pair(b, c, i + 2) {
                // The inside is emitted, NOT rescanned: `re.sub` continues at
                // the end of the match in its *input*.
                out.push_str(&s[i + 2..j]);
                i = j + 2;
                continue;
            }
        }
        let ch = char_at(s, i).expect("i is a character boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// The first `cc` pair at or after `from + 1`, with no newline in between.
///
/// `from` is where `.+?` starts, so the pair must begin at least one byte
/// later. One byte is one character: `from` is a boundary and the pair's first
/// byte is ASCII, so it is a boundary too.
fn find_pair(b: &[u8], c: u8, from: usize) -> Option<usize> {
    let mut j = from;
    while j + 1 < b.len() {
        if b[j] == b'\n' {
            // `.` does not match a newline, so no longer content can either.
            return None;
        }
        if j > from && b[j] == c && b[j + 1] == c {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// `_ITALIC`, substituted — the regex with the four lookarounds:
///
/// ```text
/// (?<!\*)\*(?!\s)(.+?)(?<!\s)\*(?!\*)|(?<!_)_(?!\s)(.+?)(?<!\s)_(?!_)
/// ```
///
/// A marker **opens** only if the character before it is not the same marker
/// and the character after it is not [whitespace](is_space). It **closes** at
/// the next same marker whose preceding character is not whitespace and whose
/// following character is not the same marker — "next", not "last", because
/// `.+?` is non-greedy, and the candidates that fail those two tests are
/// skipped rather than ending the search. `*a**b*` → `a*b*` is the case that
/// pins that: the `*` at index 2 is rejected (a `*` follows it) and the one at
/// index 3 accepted.
///
/// Runs on [`strip_bold`]'s output, as `_inline` does, which is why an
/// unmatched `**` reaching this pass can still be consumed one asterisk at a
/// time (`**a*` → `*a`).
fn strip_italic(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c == b'*' || c == b'_' {
            let m = c as char;
            let opens =
                prev_char(s, i) != Some(m) && char_at(s, i + 1).is_some_and(|ch| !is_space(ch));
            if opens {
                if let Some(j) = find_italic_close(s, c, i + 1) {
                    out.push_str(&s[i + 1..j]);
                    i = j + 1;
                    continue;
                }
            }
        }
        let ch = char_at(s, i).expect("i is a character boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// Where the italic run opened at `from - 1` closes, if it does.
fn find_italic_close(s: &str, c: u8, from: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut j = from;
    while j < b.len() {
        if b[j] == b'\n' {
            return None;
        }
        if j > from
            && b[j] == c
            && prev_char(s, j).is_some_and(|ch| !is_space(ch))
            && char_at(s, j + 1) != Some(c as char)
        {
            return Some(j);
        }
        j += 1;
    }
    None
}

/// ``_CODE = re.compile(r"`([^`]+)`")``, substituted.
///
/// `[^`]+` is *not* `.`: it matches a newline, so a code run can span lines
/// where a bold one cannot. That is visible in the fence vectors, where
/// ``` ``` ``` opening a block is scanned as two literal backticks followed by
/// a run reaching the closing fence.
fn strip_code(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'`' {
            // The content may not contain a backtick, so the closing one is the
            // very next; an empty run does not match and the scanner moves on
            // by a character, which is how ``a``b`` becomes `ab`.
            if let Some(off) = b[i + 1..].iter().position(|&x| x == b'`') {
                let j = i + 1 + off;
                if j > i + 1 {
                    out.push_str(&s[i + 1..j]);
                    i = j + 1;
                    continue;
                }
            }
        }
        let ch = char_at(s, i).expect("i is a character boundary");
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

/// What `markdown.py::_inline` returns: the text with its markers gone, and
/// whether the line was *entirely* one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inline {
    pub text: String,
    pub whole_bold: bool,
    pub whole_italic: bool,
}

/// Strip inline markers, and say whether the line is wholly bold or italic.
///
/// The two flags are computed on the **stripped input**, not on the output, and
/// they are independent of whether anything was substituted. That is not a
/// quirk to tidy away: `*a *` is a `\*[^*]+\*` full match, so the line is drawn
/// italic — while the `(?<!\s)` before the closing marker refuses to strip it,
/// so the asterisks stay on screen. Both halves are the Python's, both are in
/// the vector table, and a "fix" to either would be a divergence.
pub fn inline(text: &str) -> Inline {
    let t = strip(text);
    Inline {
        // `re.fullmatch(r"\*\*.+\*\*|__.+__", …)`
        whole_bold: whole_pair(t, "**") || whole_pair(t, "__"),
        // `re.fullmatch(r"\*[^*]+\*|_[^_]+_", …)`
        whole_italic: whole_single(t, '*') || whole_single(t, '_'),
        text: strip_code(&strip_italic(&strip_bold(text))),
    }
}

/// `\*\*.+\*\*` (or the `__` alternative) as a full match.
///
/// `len >= 5` is what stops the opener and the closer overlapping *and* what
/// rejects `****`: two markers each side plus `.+`'s one character is five
/// bytes, all of them ASCII. `.` still does not match a newline.
fn whole_pair(t: &str, m: &str) -> bool {
    t.len() >= 5 && t.starts_with(m) && t.ends_with(m) && !t[2..t.len() - 2].contains('\n')
}

/// `\*[^*]+\*` (or the `_` alternative) as a full match. `[^*]` matches a
/// newline; only the marker itself is excluded, which is what makes `***`
/// fail here and `*a\nb*` succeed.
fn whole_single(t: &str, m: char) -> bool {
    t.len() >= 3 && t.starts_with(m) && t.ends_with(m) && !t[1..t.len() - 1].contains(m)
}

// =============================================================================
// Blocks
// =============================================================================

/// The eight styles `markdown.py::render` builds its `styles` dict from.
///
/// `Bold` and `Italic` are not block kinds in the Python — they are what the
/// `body` kind becomes when `_inline` reports the whole line was one run. Named
/// here because a test that asserts on a picture proves nothing about a font
/// (see the module tests), and a caller may want to know.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Body,
    Bold,
    Italic,
    H1,
    H2,
    H3,
    Quote,
    Code,
}

/// One display line, before wrapping.
#[derive(Clone, Debug)]
pub struct Line {
    /// Markers removed, list bullets and quote bars already folded in.
    pub text: String,
    pub kind: Kind,
    /// What the [`ListView`](kdx_ui::list::ListView) row wants.
    pub style: RowStyle,
}

/// Markdown → one [`Line`] per logical line. `markdown.py::render`, minus its
/// `wrap` callback (see the module comment).
///
/// An empty input is one empty body line, because `"".split("\n") == [""]` —
/// and a blank line in a message is a blank row, not a missing one.
pub fn render(text: &str, th: &Theme) -> Vec<Line> {
    let mut out = Vec::new();
    let mut fenced = false;
    for raw in text.split('\n') {
        // `raw.rstrip("\r")` removes *every* trailing carriage return, not one.
        let line = raw.trim_end_matches('\r');

        // The fence test comes first, so the line that closes a block is
        // recognised inside one — and either way the fence line is dropped.
        if strip(line).starts_with("```") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            // Verbatim, and NOT through `inline`: markers inside a code block
            // are the point of the code block.
            out.push(line_of(line.to_string(), Kind::Code, th));
            continue;
        }

        let st = strip(line);
        let (mut kind, body) = if let Some(r) = st.strip_prefix("### ") {
            (Kind::H3, r.to_string())
        } else if let Some(r) = st.strip_prefix("## ") {
            (Kind::H2, r.to_string())
        } else if let Some(r) = st.strip_prefix("# ") {
            (Kind::H1, r.to_string())
        } else if let Some(r) = st.strip_prefix("> ") {
            (Kind::Quote, format!("│ {r}"))
        } else if is_bullet(st) {
            (Kind::Body, format!("  • {}", &st[2..]))
        } else if is_ordered(st) {
            (Kind::Body, format!("  {st}"))
        } else {
            // NOTE the asymmetry, which is the Python's: every branch above
            // uses the STRIPPED line, and this one uses the original. A body
            // line keeps its leading and trailing spaces; a heading does not.
            (Kind::Body, line.to_string())
        };

        let ink = inline(&body);
        if kind == Kind::Body {
            if ink.whole_bold {
                kind = Kind::Bold;
            } else if ink.whole_italic {
                kind = Kind::Italic;
            }
        }
        out.push(line_of(ink.text, kind, th));
    }
    out
}

/// `re.match(r"^[-*+] ", stripped)`. Byte indexing is safe: both the marker and
/// the space are ASCII.
fn is_bullet(st: &str) -> bool {
    let b = st.as_bytes();
    b.len() >= 2 && matches!(b[0], b'-' | b'*' | b'+') && b[1] == b' '
}

/// `re.match(r"^\d+\. ", stripped)`, ASCII-only — the divergence argued in the
/// module comment.
fn is_ordered(st: &str) -> bool {
    let n = st.bytes().take_while(u8::is_ascii_digit).count();
    n > 0 && st[n..].starts_with(". ")
}

fn line_of(text: String, kind: Kind, th: &Theme) -> Line {
    Line {
        text,
        kind,
        style: style(kind, th),
    }
}

/// The `styles` dict of `markdown.py::render`, as a function.
///
/// # Why the fonts are built from parts instead of from `th.font`
///
/// The Python writes `family, size, _ = THEME.font` and then names the weight
/// itself: `(family, size, "bold")`, `(family, size, "italic")`. It **throws
/// the theme font's own weight away**, and that is visible — the KDX theme's
/// body font is bold (`("DejaVu Sans", 9, "bold")`, `theme.rs`'s
/// `Style { bold: true }`), so its quote and italic styles are italic and *not*
/// bold. `th.font.italic()` would keep the bold and diverge. So each style is
/// built with [`FontSpec::new`] and an explicit [`Style`], exactly as the
/// Python builds its tuple.
///
/// # The consequence nobody would notice from a screenshot
///
/// Because the body font is already bold, [`Kind::Bold`] — a whole-line
/// `**…**` paragraph — draws *identically* to [`Kind::Body`] under the default
/// theme, where `Body` has no font at all and inherits that same bold face.
/// That is the Python's behaviour and it is ported, not fixed: under a `.hap`
/// appearance with a non-bold face the two differ, and that is the condition a
/// picture-based test would never vary. The test
/// `whole_line_bold_is_invisible_under_the_default_theme_and_visible_under_another`
/// asserts on the [`FontSpec`], not on pixels.
pub fn style(kind: Kind, th: &Theme) -> RowStyle {
    let f = th.font;
    let sized = |d: i32, bold: bool, italic: bool| {
        FontSpec::new(
            f.family,
            (f.size as i32 + d).clamp(1, u16::MAX as i32) as u16,
            Style { bold, italic },
        )
    };
    match kind {
        Kind::Body => RowStyle::default(),
        Kind::Bold => RowStyle {
            font: Some(sized(0, true, false)),
            ..RowStyle::default()
        },
        Kind::Italic => RowStyle {
            font: Some(sized(0, false, true)),
            ..RowStyle::default()
        },
        Kind::H1 => RowStyle {
            font: Some(sized(4, true, false)),
            fg: Some(th.text),
            ..RowStyle::default()
        },
        Kind::H2 => RowStyle {
            font: Some(sized(2, true, false)),
            fg: Some(th.text),
            ..RowStyle::default()
        },
        Kind::H3 => RowStyle {
            font: Some(sized(0, true, false)),
            fg: Some(th.text),
            ..RowStyle::default()
        },
        Kind::Quote => RowStyle {
            font: Some(sized(0, false, true)),
            fg: Some(th.text_dim),
            ..RowStyle::default()
        },
        Kind::Code => RowStyle {
            font: Some(th.font_mono),
            fg: Some(th.field_text),
            ..RowStyle::default()
        },
    }
}

/// The font a [`Kind`] is measured and wrapped with.
///
/// `markdown.py::render` wraps with `style.get("font", THEME.font)`: a body row
/// carries no font of its own and is drawn in the theme's, so it must be
/// *measured* in the theme's too. Wrapping a body line against a bold face when
/// the row will be drawn in a regular one is how a wrap comes out one word
/// short on every line, so this exists to keep `text.rs` from having to know
/// the rule.
pub fn font_of(kind: Kind, th: &Theme) -> FontSpec {
    style(kind, th).font.unwrap_or(th.font)
}

// =============================================================================
// Tests
// =============================================================================
//
// Four layers, in the order they earn their keep:
//
// 1. VECTORS GENERATED FROM THE PYTHON (`python_vectors`). 135 inputs, each
//    checked twice — once through `inline` and once through `render`. They were
//    produced by running the seven regexes and `render`'s branch structure out
//    of `impl/kdxui/markdown.py` in CPython and printing what came back, which
//    is the same layer-2 argument `rust/gen_vectors.py` makes for the protocol:
//    agreeing with the Python is not agreeing with ourselves. The table is
//    inline rather than in `tests/markdown_vectors.txt` because this slice gave
//    this agent exactly one file; the contract's checked-in copy is the same
//    data.
//
// 2. FONTS, NOT PIXELS. §10.3 of the app contract: whole-line bold looks like
//    body text under the default theme, so a golden proves nothing. These
//    assert on the `FontSpec` and vary the theme.
//
// 3. PROPERTIES over 20 000 seeded pseudo-random strings: the output is always
//    the input with only markers deleted, every marker deleted is one of the
//    three, and nothing panics. A byte-index bug inside a multi-byte character
//    cannot survive this — slicing a `str` off a boundary panics, which is why
//    the alphabet is two thirds non-ASCII.
//
// 4. THE NAMED TRAPS: NFC against NFD, `\x1c` as whitespace, the Arabic-Indic
//    digit divergence, and the line that is styled italic while keeping its
//    asterisks.

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_ui::theme::Family;

    // --- the table ---------------------------------------------------------

    /// `i <TAB> input <TAB> output <TAB> whole_bold <TAB> whole_italic` and
    /// `r <TAB> input <TAB> kinds <TAB> line <TAB> line …`, with `\\`, `\t`,
    /// `\n`, `\r` and `\uXXXX` escaped so a control character or an invisible
    /// space is readable here rather than being a hole in the source.
    const VECTORS: &str = r##"
i	plain text	plain text	0	0
r	plain text	body	plain text
i	**bold**	bold	1	0
r	**bold**	bold	bold
i	__bold__	bold	1	0
r	__bold__	bold	bold
i	*italic*	italic	0	1
r	*italic*	italic	italic
i	_italic_	italic	0	1
r	_italic_	italic	italic
i	`code`	code	0	0
r	`code`	body	code
i	***a***	a	1	0
r	***a***	bold	a
i	****	**	0	0
r	****	body	**
i	*****	*	1	0
r	*****	bold	*
i	**a*	*a	0	0
r	**a*	body	*a
i	**a**b**c**	abc	1	0
r	**a**b**c**	bold	abc
i	**a	**a	0	0
r	**a	body	**a
i	a**	a**	0	0
r	a**	body	a**
i	**	**	0	0
r	**	body	**
i	*	*	0	0
r	*	body	*
i	_	_	0	0
r	_	body	_
i	`	`	0	0
r	`	body	`
i	``	``	0	0
r	``	body	``
i	`a``b`	ab	0	0
r	`a``b`	body	ab
i	**a b**	a b	1	0
r	**a b**	bold	a b
i	** a **	 a 	1	0
r	** a **	bold	 a 
i	a**b**c	abc	0	0
r	a**b**c	body	abc
i	snake_case_word	snakecaseword	0	0
r	snake_case_word	body	snakecaseword
i	snake__case__word	snakecaseword	0	0
r	snake__case__word	body	snakecaseword
i	a_b_c	abc	0	0
r	a_b_c	body	abc
i	*a*b*c*	abc	0	0
r	*a*b*c*	body	abc
i	* leading star and a space	* leading star and a space	0	0
r	* leading star and a space	body	  • leading star and a space
i	- bullet	- bullet	0	0
r	- bullet	body	  • bullet
i	+ bullet	+ bullet	0	0
r	+ bullet	body	  • bullet
i	1. one	1. one	0	0
r	1. one	body	  1. one
i	12. twelve	12. twelve	0	0
r	12. twelve	body	  12. twelve
i	1.no space	1.no space	0	0
r	1.no space	body	1.no space
i	> quote	> quote	0	0
r	> quote	quote	│ quote
i	>quote	>quote	0	0
r	>quote	body	>quote
i	# h1	# h1	0	0
r	# h1	h1	h1
i	## h2	## h2	0	0
r	## h2	h2	h2
i	### h3	### h3	0	0
r	### h3	h3	h3
i	#no space	#no space	0	0
r	#no space	body	#no space
i	####  h4ish	####  h4ish	0	0
r	####  h4ish	body	####  h4ish
i	   # indented h1	   # indented h1	0	0
r	   # indented h1	h1	indented h1
i	**a `b` c**	a b c	1	0
r	**a `b` c**	bold	a b c
i	`*not italic*`	not italic	0	0
r	`*not italic*`	body	not italic
i	*a `b` c*	a b c	0	1
r	*a `b` c*	italic	a b c
i	> **bold quote**	> bold quote	0	0
r	> **bold quote**	quote	│ bold quote
i	- **bold bullet**	- bold bullet	0	0
r	- **bold bullet**	body	  • bold bullet
i	*a	*a	0	0
r	*a	body	*a
i	a*	a*	0	0
r	a*	body	a*
i	* a*	* a*	0	1
r	* a*	body	  • a*
i	*a *	*a *	0	1
r	*a *	italic	*a *
i	*a*	a	0	1
r	*a*	italic	a
i	_a_	a	0	1
r	_a_	italic	a
i	__a__	a	1	0
r	__a__	bold	a
i	___a___	a	1	0
r	___a___	bold	a
i	a*b*c	abc	0	0
r	a*b*c	body	abc
i	a *b* c	a b c	0	0
r	a *b* c	body	a b c
i	a * b * c	a * b * c	0	0
r	a * b * c	body	a * b * c
i	**_x_**	x	1	0
r	**_x_**	bold	x
i	*__x__*	x	0	1
r	*__x__*	italic	x
i	**a__b**	a__b	1	0
r	**a__b**	bold	a__b
i	__a**b__	a**b	1	0
r	__a**b__	bold	a**b
i	*é*	é	0	1
r	*é*	italic	é
i	*é*	é	0	1
r	*é*	italic	é
i	**é**	é	1	0
r	**é**	bold	é
i	*ä ö ü*	ä ö ü	0	1
r	*ä ö ü*	italic	ä ö ü
i	`é`	é	0	0
r	`é`	body	é
i	*漢字*	漢字	0	1
r	*漢字*	italic	漢字
i	**漢**字	漢字	0	0
r	**漢**字	body	漢字
i	> │ already	> │ already	0	0
r	> │ already	quote	│ │ already
i	\ttabbed	\ttabbed	0	0
r	\ttabbed	body	\ttabbed
i	 	 	0	0
r	 	body	 
i	\t\t	\t\t	0	0
r	\t\t	body	\t\t
i	**bold** and *italic* and `code`	bold and italic and code	0	0
r	**bold** and *italic* and `code`	body	bold and italic and code
i	*multi* *runs* *here*	multi runs here	0	0
r	*multi* *runs* *here*	body	multi runs here
i	**one** **two**	one two	1	0
r	**one** **two**	bold	one two
i	**a**	a	1	0
r	**a**	bold	a
i	*a**b*	a*b*	0	0
r	*a**b*	body	a*b*
i	a**b*c	a*bc	0	0
r	a**b*c	body	a*bc
i	**\ta**	\ta	1	0
r	**\ta**	bold	\ta
i	*\ta*	*\ta*	0	1
r	*\ta*	italic	*\ta*
i	*a\t*	*a\t*	0	1
r	*a\t*	italic	*a\t*
i	line one\nline two	line one\nline two	0	0
r	line one\nline two	body,body	line one	line two
i	```\ncode **kept**\n```	``\ncode kept\n``	0	0
r	```\ncode **kept**\n```	code	code **kept**
i	```py\nx = *1*\n```	``py\nx = 1\n``	0	0
r	```py\nx = *1*\n```	code	x = *1*
i	before\n```\nin\n```\nafter	before\n``\nin\n``\nafter	0	0
r	before\n```\nin\n```\nafter	body,code,body	before	in	after
i	```\nunclosed **fence**	```\nunclosed fence	0	0
r	```\nunclosed **fence**	code	unclosed **fence**
i	a\r	a\r	0	0
r	a\r	body	a
i	a\r\r	a\r\r	0	0
r	a\r\r	body	a
i	é́	é́	0	0
r	é́	body	é́
i	#	#	0	0
r	#	body	#
i	# 	# 	0	0
r	# 	body	# 
i	> 	> 	0	0
r	> 	body	> 
i	>	>	0	0
r	>	body	>
i	-	-	0	0
r	-	body	-
i	- 	- 	0	0
r	- 	body	- 
i	* 	* 	0	0
r	* 	body	* 
i	1. 	1. 	0	0
r	1. 	body	1. 
i	0. zero	0. zero	0	0
r	0. zero	body	  0. zero
i	é	é	0	0
r	é	body	é
i	é	é	0	0
r	é	body	é
i	*́a*	́a	0	1
r	*́a*	italic	́a
i	_é_	é	0	1
r	_é_	italic	é
i	á_b_	áb	0	0
r	á_b_	body	áb
i	*\u00A0a*	*\u00A0a*	0	1
r	*\u00A0a*	italic	*\u00A0a*
i	*a\u00A0*	*a\u00A0*	0	1
r	*a\u00A0*	italic	*a\u00A0*
i	*\u3000a*	*\u3000a*	0	1
r	*\u3000a*	italic	*\u3000a*
i	*\u001Ca*	*\u001Ca*	0	1
r	*\u001Ca*	italic	*\u001Ca*
i	*a\u001C*	*a\u001C*	0	1
r	*a\u001C*	italic	*a\u001C*
i	*\u200Ba*	\u200Ba	0	1
r	*\u200Ba*	italic	\u200Ba
i	*a\u200B*	a\u200B	0	1
r	*a\u200B*	italic	a\u200B
i	 *a* 	 a 	0	1
r	 *a* 	italic	 a 
i	\u00A0*a*\u00A0	\u00A0a\u00A0	0	1
r	\u00A0*a*\u00A0	italic	\u00A0a\u00A0
i	\u001C*a*\u001C	\u001Ca\u001C	0	1
r	\u001C*a*\u001C	italic	\u001Ca\u001C
i	١. arabic digit list	١. arabic digit list	0	0
r	١. arabic digit list	body	  ١. arabic digit list
i	½. half	½. half	0	0
r	½. half	body	½. half
i	3١. mixed	3١. mixed	0	0
r	3١. mixed	body	  3١. mixed
i	`é`	é	0	0
r	`é`	body	é
i	**á**	á	1	0
r	**á**	bold	á
i	```	```	0	0
r	```		
i	"quoted" text	"quoted" text	0	0
r	"quoted" text	body	"quoted" text
i	100% * 2 = 200%	100% * 2 = 200%	0	0
r	100% * 2 = 200%	body	100% * 2 = 200%
i	a**b__c**d__e	ab_cd_e	0	0
r	a**b__c**d__e	body	ab_cd_e
i	*a*_b_`c`	abc	0	0
r	*a*_b_`c`	body	abc
i	> - **nested bullet in a quote**	> - nested bullet in a quote	0	0
r	> - **nested bullet in a quote**	quote	│ - nested bullet in a quote
i	  ### indented h3  	  ### indented h3  	0	0
r	  ### indented h3  	h3	indented h3
i	###  double space	###  double space	0	0
r	###  double space	h3	 double space
i	###	###	0	0
r	###	body	###
i	*_a_*	_a_	0	1
r	*_a_*	italic	_a_
i	_*a*_	*a*	0	1
r	_*a*_	italic	*a*
i	**`a`**	a	1	0
r	**`a`**	bold	a
i	`**a**`	a	0	0
r	`**a**`	body	a
i	``a``	`a`	0	0
r	``a``	body	`a`
i	a`b	a`b	0	0
r	a`b	body	a`b
i	1. **bold item**	1. bold item	0	0
r	1. **bold item**	body	  1. bold item
i	- *italic item*	- italic item	0	0
r	- *italic item*	body	  • italic item
i	# H\nbody\n> q\n- l\n1. o\n```\nc\n```\nend	# H\nbody\n> q\n- l\n1. o\n``\nc\n``\nend	0	0
r	# H\nbody\n> q\n- l\n1. o\n```\nc\n```\nend	h1,body,quote,body,body,code,body	H	body	│ q	  • l	  1. o	c	end
"##;

    /// The table's escape scheme, reversed. Deliberately strict: an unknown
    /// escape is a corrupt table, not a character to pass through.
    fn unescape(s: &str) -> String {
        let b = s.as_bytes();
        let mut out = String::with_capacity(s.len());
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'\\' {
                match b[i + 1] {
                    b'n' => {
                        out.push('\n');
                        i += 2;
                    }
                    b't' => {
                        out.push('\t');
                        i += 2;
                    }
                    b'r' => {
                        out.push('\r');
                        i += 2;
                    }
                    b'\\' => {
                        out.push('\\');
                        i += 2;
                    }
                    b'u' => {
                        let n = u32::from_str_radix(&s[i + 2..i + 6], 16).expect("hex");
                        out.push(char::from_u32(n).expect("scalar"));
                        i += 6;
                    }
                    other => panic!("bad escape \\{}", other as char),
                }
            } else {
                let ch = char_at(s, i).unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
        }
        out
    }

    fn kind_name(k: Kind) -> &'static str {
        match k {
            Kind::Body => "body",
            Kind::Bold => "bold",
            Kind::Italic => "italic",
            Kind::H1 => "h1",
            Kind::H2 => "h2",
            Kind::H3 => "h3",
            Kind::Quote => "quote",
            Kind::Code => "code",
        }
    }

    /// The inputs where our answer is deliberately not the Python's, listed one
    /// by one so that a second divergence cannot appear without this test
    /// naming it.
    ///
    /// Both are the ASCII-only `\d` argued in the module comment: Python reads
    /// U+0661 as a decimal digit, makes the line an ordered-list item and
    /// indents it by two spaces, and we leave it as body text. The vector table
    /// keeps the PYTHON's answer — it is generated from the Python and must not
    /// be edited to agree with us — and this list is where the difference is
    /// admitted.
    const DIVERGENT: [&str; 2] = ["\u{661}. arabic digit list", "3\u{661}. mixed"];

    /// Every vector, both ways round. One failure names the input in its
    /// escaped form, because a diff of two invisible spaces is unreadable.
    #[test]
    fn python_vectors() {
        let th = Theme::default();
        let mut inline_cases = 0;
        let mut render_cases = 0;
        let mut divergent_seen = 0;
        for row in VECTORS.lines() {
            if row.is_empty() {
                continue;
            }
            let f: Vec<&str> = row.split('\t').collect();
            let src = unescape(f[1]);
            match f[0] {
                "i" => {
                    let got = inline(&src);
                    assert_eq!(got.text, unescape(f[2]), "inline text of [{}]", f[1]);
                    assert_eq!(got.whole_bold, f[3] == "1", "whole_bold of [{}]", f[1]);
                    assert_eq!(got.whole_italic, f[4] == "1", "whole_italic of [{}]", f[1]);
                    inline_cases += 1;
                }
                "r" => {
                    let lines = render(&src, &th);
                    if DIVERGENT.contains(&src.as_str()) {
                        // Body text, un-indented, and nothing else about the
                        // line changes.
                        assert_eq!(lines.len(), 1);
                        assert_eq!(lines[0].text, src, "the divergence moved");
                        assert_eq!(lines[0].kind, Kind::Body);
                        divergent_seen += 1;
                        render_cases += 1;
                        continue;
                    }
                    if f[2].is_empty() {
                        // A lone fence renders nothing at all.
                        assert!(lines.is_empty(), "expected no lines for [{}]", f[1]);
                        render_cases += 1;
                        continue;
                    }
                    let kinds: Vec<&str> = f[2].split(',').collect();
                    assert_eq!(lines.len(), kinds.len(), "line count of [{}]", f[1]);
                    for (n, (l, k)) in lines.iter().zip(kinds).enumerate() {
                        assert_eq!(kind_name(l.kind), k, "kind of line {n} of [{}]", f[1]);
                        assert_eq!(l.text, unescape(f[3 + n]), "line {n} of [{}]", f[1]);
                    }
                    render_cases += 1;
                }
                other => panic!("bad row type {other}"),
            }
        }
        // The table is data; a truncated one must fail loudly rather than pass
        // by testing nothing.
        assert_eq!(inline_cases, render_cases);
        assert!(inline_cases >= 130, "only {inline_cases} vectors");
        // Both listed divergences must actually be exercised: a table that
        // stopped containing them would make the list a lie.
        assert_eq!(divergent_seen, DIVERGENT.len());
    }

    // --- layer 2: the FontSpec, not the picture -----------------------------

    /// A theme whose body face is NOT bold — the condition the default theme
    /// never varies, and §10.3's example of a value read from samples that all
    /// shared one.
    fn plain_theme() -> Theme {
        Theme {
            font: FontSpec::new(Family::Sans, 12, Style::default()),
            ..Theme::default()
        }
    }

    #[test]
    fn whole_line_bold_is_invisible_under_the_default_theme_and_visible_under_another() {
        let def = Theme::default();
        assert!(def.font.style.bold, "the KDX theme's body font is bold");
        // Body has no font of its own, so it is drawn in the theme's — which is
        // already bold. The two are indistinguishable, exactly as in the
        // Python, and that is why this is not asserted from a golden.
        assert_eq!(font_of(Kind::Body, &def), font_of(Kind::Bold, &def));

        let plain = plain_theme();
        assert_ne!(font_of(Kind::Body, &plain), font_of(Kind::Bold, &plain));
        assert!(font_of(Kind::Bold, &plain).style.bold);
    }

    #[test]
    fn italic_and_quote_drop_the_themes_weight_as_the_python_does() {
        // `markdown.py` writes `family, size, _ = THEME.font` and then names the
        // weight itself: `(family, size, "italic")`. `th.font.italic()` would
        // keep the bold and be a divergence.
        let def = Theme::default();
        for k in [Kind::Italic, Kind::Quote] {
            let f = style(k, &def).font.expect("has a font");
            assert!(f.style.italic, "{k:?} is italic");
            assert!(
                !f.style.bold,
                "{k:?} is not bold, though the theme's font is"
            );
            assert_eq!(f.size, def.font.size);
        }
        assert_eq!(style(Kind::Quote, &def).fg, Some(def.text_dim));
        assert_eq!(style(Kind::Italic, &def).fg, None);
    }

    #[test]
    fn heading_sizes_and_code_face() {
        let th = Theme::default();
        let s = th.font.size;
        assert_eq!(style(Kind::H1, &th).font.unwrap().size, s + 4);
        assert_eq!(style(Kind::H2, &th).font.unwrap().size, s + 2);
        assert_eq!(style(Kind::H3, &th).font.unwrap().size, s);
        for k in [Kind::H1, Kind::H2, Kind::H3] {
            let f = style(k, &th).font.unwrap();
            assert!(f.style.bold && !f.style.italic);
            assert_eq!(style(k, &th).fg, Some(th.text));
        }
        assert_eq!(style(Kind::Code, &th).font, Some(th.font_mono));
        assert_eq!(style(Kind::Code, &th).fg, Some(th.field_text));
        // Body carries nothing at all: no font, no colour, no icon. A row that
        // says nothing is what lets the list draw it in the theme's own text.
        let body = style(Kind::Body, &th);
        assert!(body.font.is_none() && body.fg.is_none() && body.bg.is_none());
        assert_eq!(body.plain_upto, 0);
    }

    #[test]
    fn a_theme_with_a_tiny_font_cannot_underflow_a_heading() {
        // `size + 4` on a u16 is fine; the clamp is for the other direction, and
        // for a theme file that says 0.
        let th = Theme {
            font: FontSpec::new(Family::Sans, 1, Style::default()),
            ..Theme::default()
        };
        assert_eq!(style(Kind::H1, &th).font.unwrap().size, 5);
        assert_eq!(style(Kind::H3, &th).font.unwrap().size, 1);
    }

    // --- layer 3: properties ------------------------------------------------

    /// xorshift64*. Seeded and reproducible on purpose: a property test that
    /// fails once and never again has told nobody anything.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x >> 12;
            x ^= x << 25;
            x ^= x >> 27;
            self.0 = x;
            x.wrapping_mul(0x2545_F491_4F6C_DD1D)
        }
        fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T {
            &xs[(self.next() % xs.len() as u64) as usize]
        }
    }

    /// Two thirds non-ASCII, and every one of them chosen for a reason: `é` is
    /// two bytes, `漢` three, `𝄞` four, U+0301 is a combining mark that follows
    /// a marker in NFD text, U+200B is invisible but is NOT whitespace, and
    /// U+00A0 and U+001C are whitespace to Python's `\s` while only one of them
    /// is whitespace to Rust.
    const ALPHABET: [char; 16] = [
        '*', '_', '`', 'a', 'b', ' ', '\t', '\n', '\r', 'é', '漢', '𝄞', '\u{301}', '\u{200b}',
        '\u{a0}', '\u{1c}',
    ];

    fn fuzz_string(r: &mut Rng, max: usize) -> String {
        let n = (r.next() % max as u64) as usize;
        (0..n).map(|_| *r.pick(&ALPHABET)).collect()
    }

    /// Greedy subsequence match, which is exact for "is `out` a subsequence of
    /// `src`", plus the stronger claim that every character it had to skip was
    /// a marker.
    fn only_markers_removed(src: &str, out: &str) -> bool {
        let mut it = out.chars();
        let mut want = it.next();
        for c in src.chars() {
            if want == Some(c) {
                want = it.next();
            } else if !matches!(c, '*' | '_' | '`') {
                return false;
            }
        }
        want.is_none()
    }

    #[test]
    fn inline_only_ever_deletes_markers() {
        let mut r = Rng(0x5EED_1234_ABCD_0001);
        for _ in 0..20_000 {
            let s = fuzz_string(&mut r, 24);
            let got = inline(&s);
            assert!(
                only_markers_removed(&s, &got.text),
                "{:?} -> {:?} removed something that was not a marker",
                s,
                got.text
            );
            // Nothing is ever added, and the three passes only ever shorten.
            assert!(got.text.chars().count() <= s.chars().count());
        }
    }

    /// The same claim stated the way the byte-index bug would break it: the
    /// output's characters are the input's, in order, with only markers gone.
    /// A slice taken off a UTF-8 boundary panics before this can even compare.
    #[test]
    fn inline_never_splits_a_character() {
        let mut r = Rng(0xC0FF_EE00_1234_5678);
        for _ in 0..20_000 {
            let s = fuzz_string(&mut r, 40);
            let out = inline(&s).text;
            let mut a = s.chars().filter(|c| !matches!(c, '*' | '_' | '`'));
            let mut b = out.chars().filter(|c| !matches!(c, '*' | '_' | '`'));
            loop {
                match (a.next(), b.next()) {
                    (None, None) => break,
                    (x, y) => assert_eq!(x, y, "non-marker characters differ for {s:?}"),
                }
            }
        }
    }

    #[test]
    fn render_never_panics_and_keeps_its_lines() {
        let th = Theme::default();
        let mut r = Rng(0x1234_5678_9ABC_DEF0);
        for _ in 0..20_000 {
            let s = fuzz_string(&mut r, 60);
            let lines = render(&s, &th);
            // One line in, at most one line out: `render` never invents a row,
            // and only a fence line removes one.
            assert!(lines.len() <= s.split('\n').count());
            for l in &lines {
                assert!(!l.text.contains('\n'), "a rendered line kept a newline");
            }
        }
    }

    // --- layer 4: the named traps -------------------------------------------

    #[test]
    fn nfc_and_nfd_are_treated_alike() {
        let th = Theme::default();
        // é as one scalar and as e + U+0301. The marker either side is ASCII,
        // the combining mark is neither whitespace nor a marker, so both are
        // italic and both keep their character sequence intact.
        for body in ["é", "e\u{301}", "\u{301}a", "a\u{301}"] {
            let src = format!("*{body}*");
            let got = inline(&src);
            assert_eq!(got.text, body, "{src:?}");
            assert!(got.whole_italic, "{src:?}");
            let l = &render(&src, &th)[0];
            assert_eq!(l.text, body);
            assert_eq!(l.kind, Kind::Italic);
            let src = format!("**{body}**");
            assert_eq!(inline(&src).text, body);
            assert!(inline(&src).whole_bold);
        }
        // And the decomposed form of a NON-marker is never mistaken for one.
        assert_eq!(inline("e\u{301}_x_").text, "e\u{301}x");
    }

    #[test]
    fn pythons_whitespace_class_includes_the_four_separators() {
        // `is_space` is `\s`, not `char::is_whitespace`. U+001C is the one that
        // separates them, and it is reachable: it refuses to open a run.
        assert!(
            !'\u{1c}'.is_whitespace(),
            "Rust does not call this whitespace"
        );
        assert!(is_space('\u{1c}'), "Python's \\s does");
        assert_eq!(inline("*\u{1c}a*").text, "*\u{1c}a*");
        assert_eq!(inline("*\u{a0}a*").text, "*\u{a0}a*");
        // …and `strip` uses the same set, so the whole-line test still fires.
        assert!(inline("\u{1c}*a*\u{1c}").whole_italic);
        // U+200B is invisible and is NOT whitespace to either language.
        assert_eq!(inline("*\u{200b}a*").text, "\u{200b}a");
    }

    #[test]
    fn ascii_only_ordered_lists_are_the_documented_divergence() {
        let th = Theme::default();
        // ASCII: a list, indented by two spaces.
        assert_eq!(render("1. one", &th)[0].text, "  1. one");
        assert_eq!(render("12. twelve", &th)[0].text, "  12. twelve");
        // Arabic-Indic: Python's `\d` matches and indents it; ours does not.
        // The whole of the difference is those two spaces.
        assert_eq!(render("\u{661}. arabic", &th)[0].text, "\u{661}. arabic");
        // The near miss `char::is_numeric` would have got wrong in the other
        // direction: U+00BD is `No`, not `Nd`, and Python does NOT list it.
        assert_eq!(render("\u{bd}. half", &th)[0].text, "\u{bd}. half");
    }

    #[test]
    fn a_line_can_be_styled_italic_and_still_show_its_asterisks() {
        // `*a *` is a `\*[^*]+\*` full match, so the row is italic; the closing
        // marker is preceded by a space, so `_ITALIC` refuses to strip it. Both
        // halves are the Python's and neither is a bug to fix.
        let th = Theme::default();
        let l = &render("*a *", &th)[0];
        assert_eq!(l.text, "*a *");
        assert_eq!(l.kind, Kind::Italic);
    }

    #[test]
    fn markers_inside_words_are_stripped_because_the_python_strips_them() {
        // No word-boundary lookaround anywhere in `_ITALIC`, so `snake_case`
        // loses its underscores. This is the most surprising thing the port
        // does and it is faithful.
        assert_eq!(inline("snake_case_word").text, "snakecaseword");
        assert_eq!(inline("a_b_c").text, "abc");
        assert_eq!(inline("*a*b*c*").text, "abc");
    }

    #[test]
    fn unterminated_and_overlapping_runs() {
        // Every one of these is in the vector table too; they are repeated here
        // because a table row is data and a named test is a claim.
        assert_eq!(inline("**a").text, "**a");
        assert_eq!(inline("a**").text, "a**");
        assert_eq!(inline("**").text, "**");
        assert_eq!(inline("****").text, "**");
        assert_eq!(inline("*****").text, "*");
        assert_eq!(inline("***a***").text, "a");
        assert_eq!(inline("**a*").text, "*a");
        assert_eq!(inline("*a**b*").text, "a*b*");
        assert_eq!(inline("a**b*c").text, "a*bc");
        assert_eq!(inline("`").text, "`");
        assert_eq!(inline("``").text, "``");
        assert_eq!(inline("`a``b`").text, "ab");
        // The inside of a bold run is not rescanned for bold, but the italic
        // pass does see it.
        assert_eq!(inline("**a__b**").text, "a__b");
        assert_eq!(inline("*_a_*").text, "_a_");
    }

    #[test]
    fn code_crosses_a_newline_and_bold_does_not() {
        // `[^`]+` matches a newline; `.` does not. This is why the opening
        // fence of a block, run through `inline`, eats everything to the
        // closing one — and why `render` handles fences itself instead.
        assert_eq!(inline("`a\nb`").text, "a\nb");
        assert_eq!(inline("**a\nb**").text, "**a\nb**");
        assert_eq!(inline("*a\nb*").text, "*a\nb*");
    }

    #[test]
    fn fences_and_the_lines_around_them() {
        let th = Theme::default();
        let out = render("before\n```\nin **kept**\n```\nafter", &th);
        let got: Vec<(&str, Kind)> = out.iter().map(|l| (l.text.as_str(), l.kind)).collect();
        assert_eq!(
            got,
            vec![
                ("before", Kind::Body),
                ("in **kept**", Kind::Code),
                ("after", Kind::Body),
            ]
        );
        // An unclosed fence runs to the end, and the fence line itself is never
        // drawn.
        assert_eq!(render("```\nx", &th).len(), 1);
        assert!(render("```", &th).is_empty());
    }

    #[test]
    fn empty_input_is_one_empty_body_line() {
        let th = Theme::default();
        let out = render("", &th);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, "");
        assert_eq!(out[0].kind, Kind::Body);
        // A blank line inside a message is a blank row, not a missing one.
        assert_eq!(render("a\n\nb", &th).len(), 3);
    }

    #[test]
    fn a_body_line_keeps_its_spaces_and_a_heading_does_not() {
        let th = Theme::default();
        assert_eq!(render("  spaced  ", &th)[0].text, "  spaced  ");
        assert_eq!(render("   # indented  ", &th)[0].text, "indented");
        assert_eq!(render("   # indented  ", &th)[0].kind, Kind::H1);
        // Carriage returns: `rstrip("\r")` removes all of them, and a lone \r
        // is not a line break.
        assert_eq!(render("a\r\r", &th)[0].text, "a");
        assert_eq!(render("a\r\nb", &th).len(), 2);
    }

    #[test]
    fn blocks_need_their_space() {
        let th = Theme::default();
        for (src, want, kind) in [
            ("# h", "h", Kind::H1),
            ("## h", "h", Kind::H2),
            ("### h", "h", Kind::H3),
            ("#no", "#no", Kind::Body),
            ("#### h", "#### h", Kind::Body),
            ("> q", "│ q", Kind::Quote),
            (">q", ">q", Kind::Body),
            ("- b", "  • b", Kind::Body),
            ("* b", "  • b", Kind::Body),
            ("+ b", "  • b", Kind::Body),
            ("-b", "-b", Kind::Body),
            ("1. o", "  1. o", Kind::Body),
            ("1.o", "1.o", Kind::Body),
        ] {
            let l = &render(src, &th)[0];
            assert_eq!((l.text.as_str(), l.kind), (want, kind), "for {src:?}");
        }
    }

    #[test]
    fn a_quote_bar_is_not_mistaken_for_one_already_there() {
        let th = Theme::default();
        assert_eq!(render("> │ already", &th)[0].text, "│ │ already");
    }

    #[test]
    fn row_styles_carry_no_icon_and_no_plain_prefix() {
        // `plain_upto` is the chat prefix's business (`text.rs::chat_rows`), not
        // markdown's: this file never sees the "<who> " part.
        let th = Theme::default();
        for k in [Kind::Body, Kind::H1, Kind::Quote, Kind::Code, Kind::Bold] {
            let s = style(k, &th);
            assert!(s.icon.is_none());
            assert_eq!(s.plain_upto, 0);
            assert_eq!(s.bg, None);
        }
    }
}
