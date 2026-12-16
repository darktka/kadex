//! The IRC line format, and the two things a bridge has to get right about it.
//!
//! RFC 1459 §2.3.1 and what twenty-five years of servers actually accept. This
//! is the half both programs share: `kdxrelay` is a client speaking it and
//! `kdxirc` is a server speaking it, and a parser that disagreed with a
//! formatter across that boundary would be two bugs that hide each other.
//!
//! `impl/kdxirc.py::parse_irc` is the original, and `impl/kdxrelay.py` imports
//! it from there for exactly this reason.

/// One parsed line: the optional prefix, the command, and the parameters with
/// the trailing one already joined.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Line {
    /// What came after the `:` at the front, or empty. `nick!user@host` on a
    /// message from a server; empty on almost everything a client sends.
    pub prefix: String,
    /// Upper-cased, always. A command is case-insensitive on the wire and
    /// every comparison in both programs is against an upper-case literal, so
    /// it is folded once here rather than at forty call sites.
    pub command: String,
    pub params: Vec<String>,
}

impl Line {
    /// The nickname out of a `nick!user@host` prefix, or the whole prefix when
    /// it has no `!` — which is what a server's own prefix looks like.
    pub fn nick(&self) -> &str {
        match self.prefix.split_once('!') {
            Some((nick, _)) => nick,
            None => &self.prefix,
        }
    }

    /// Parameter `i`, or `""`. Every use of these is "the target" or "the
    /// text", and a line that is missing one is a line to ignore rather than
    /// to fail on: the wire is full of numerics nobody has heard of.
    pub fn arg(&self, i: usize) -> &str {
        self.params.get(i).map(String::as_str).unwrap_or("")
    }
}

/// Parse one line, without its `\r\n`.
///
/// `impl/kdxirc.py::parse_irc`, and its shape: a leading `:prefix`, a command,
/// space-separated parameters, and a final parameter introduced by `:` that
/// runs to the end of the line and may contain spaces.
///
/// **Never fails.** A line that is nothing but spaces gives an empty command,
/// which every caller ignores. There is nothing useful to do with a malformed
/// IRC line but drop it, and a `Result` would be a decision every call site
/// has to make the same way.
pub fn parse(line: &str) -> Line {
    let line = line.trim_end_matches(['\r', '\n']);
    let mut rest = line;
    let mut prefix = String::new();
    if let Some(tail) = rest.strip_prefix(':') {
        let (p, r) = tail.split_once(' ').unwrap_or((tail, ""));
        prefix = p.to_string();
        rest = r;
    }
    let rest = rest.trim_start_matches(' ');

    // The trailing parameter is split off FIRST, because it may contain
    // spaces and colons and everything else. ` :` and not `:` — a colon
    // inside a word is not a trailing marker, which is how `PRIVMSG #a :b`
    // and `PRIVMSG #a b:c` both mean what they look like.
    let (head, trailing) = match rest.strip_prefix(':') {
        // A line whose FIRST parameter is trailing: `QUIT :bye`, and also the
        // degenerate `:bye` with no command, which falls out as an empty
        // command and is dropped upstream.
        Some(t) => ("", Some(t.to_string())),
        None => match rest.split_once(" :") {
            Some((h, t)) => (h, Some(t.to_string())),
            None => (rest, None),
        },
    };

    let mut words = head.split_whitespace();
    let command = words.next().unwrap_or("").to_ascii_uppercase();
    let mut params: Vec<String> = words.map(str::to_string).collect();
    if let Some(t) = trailing {
        params.push(t);
    }
    Line {
        prefix,
        command,
        params,
    }
}

/// Build one line, `\r\n` included.
///
/// `trailing` is the last parameter and is written with its `:` when it is
/// present, which is what makes a message with spaces in it one parameter.
/// **It is written even when it is empty**: `PRIVMSG #a :` is a legal empty
/// message and `PRIVMSG #a` is a malformed line.
pub fn build(command: &str, params: &[&str], trailing: Option<&str>) -> String {
    let mut out = String::with_capacity(64);
    out.push_str(command);
    for p in params {
        out.push(' ');
        out.push_str(p);
    }
    if let Some(t) = trailing {
        out.push_str(" :");
        out.push_str(t);
    }
    out.push_str("\r\n");
    out
}

/// The same with a `:prefix` at the front, which is what a **server** sends.
pub fn build_from(prefix: &str, command: &str, params: &[&str], trailing: Option<&str>) -> String {
    format!(":{prefix} {}", build(command, params, trailing))
}

/// The most text one `PRIVMSG` carries here.
///
/// A line on the wire is 512 bytes including the prefix, the command, the
/// target and the `\r\n`, and a server adds a prefix of its own choosing that
/// this end cannot measure — so the text is kept well short of the limit
/// rather than computed against it. `impl/kdxrelay.py`'s number.
pub const MAX_LINE: usize = 400;

/// Split long text into IRC-sized pieces, **between words**.
///
/// A relay that truncates loses what somebody said; one that splits
/// mid-character produces mojibake. This breaks at the last space that fits,
/// falls back to a hard cut when a single word is longer than the limit, and
/// counts **bytes** because that is what the wire limit is in — a paragraph of
/// Japanese is three bytes a character and a split by characters would send
/// lines three times too long.
///
/// Embedded newlines become separate lines, because IRC has no way to carry
/// one and a `\n` in a `PRIVMSG` is how a client gets disconnected.
pub fn split_line(text: &str, limit: usize) -> Vec<String> {
    let mut out = Vec::new();
    for para in text.replace('\r', "\n").split('\n') {
        let mut para = para.to_string();
        while para.len() > limit {
            // The last space at or before the limit, on a character boundary.
            // The last space at or before the limit. `take_while` on
            // `char_indices` is not a `DoubleEndedIterator`, so the last one
            // is found by folding rather than by `next_back`.
            let space = para
                .char_indices()
                .take_while(|(i, _)| *i <= limit)
                .filter(|(_, c)| *c == ' ')
                .map(|(i, _)| i)
                .fold(None, |_, i| Some(i));
            // No space to break at: a hard cut at the last character boundary
            // that fits, which keeps the UTF-8 valid.
            let cut = space.unwrap_or_else(|| {
                para.char_indices()
                    .take_while(|(i, c)| i + c.len_utf8() <= limit)
                    .map(|(i, c)| i + c.len_utf8())
                    .fold(0, |_, e| e)
            });
            if cut == 0 {
                break;
            }
            out.push(para[..cut].trim_end().to_string());
            para = para[cut..].trim_start().to_string();
        }
        if !para.trim().is_empty() {
            out.push(para);
        }
    }
    out.retain(|s| !s.trim().is_empty());
    out
}

/// The CTCP wrapper `/me` travels in: `\x01ACTION …\x01`.
pub const ACTION_PREFIX: &str = "\u{1}ACTION ";

/// Unwrap a CTCP ACTION, or `None` for anything else.
///
/// **`None` for every other CTCP too**, and that is deliberate: `VERSION`,
/// `PING` and the rest are requests for this program to answer, and a bridge
/// that repeated them into a chat room would put control characters in front
/// of people. Only ACTION means something a person said.
pub fn as_action(text: &str) -> Option<&str> {
    text.strip_prefix(ACTION_PREFIX)
        .and_then(|t| t.strip_suffix('\u{1}'))
}

/// Whether this is any CTCP at all, ACTION included.
pub fn is_ctcp(text: &str) -> bool {
    text.starts_with('\u{1}')
}

/// Wrap text as a CTCP ACTION.
pub fn action(text: &str) -> String {
    format!("{ACTION_PREFIX}{text}\u{1}")
}

/// A nickname that an IRC server will accept, from a name that came from KDX.
///
/// RFC 2812 §2.3.1 allows letters, digits and `[]\`_^{|}-`, and not a leading
/// digit. A KDX name is §2 UTF-8 and may be anything at all — *"Wren (away)"*,
/// an empty string, an emoji — so it is folded rather than refused: a person
/// whose name does not survive is still a person whose messages have to be
/// carried.
///
/// Everything unusable becomes `-`, runs of those collapse, and the result is
/// capped at [`NICK_MAX`]. A name that folds to nothing gets `fallback`, which
/// the caller makes unique.
pub fn sanitise_nick(name: &str, fallback: &str) -> String {
    let ok = |c: char| c.is_ascii_alphanumeric() || "[]\\`_^{|}-".contains(c);
    let mut out = String::with_capacity(NICK_MAX);
    let mut last_dash = false;
    for c in name.chars() {
        if ok(c) {
            out.push(c);
            last_dash = false;
        } else if !last_dash && !out.is_empty() {
            out.push('-');
            last_dash = true;
        }
        if out.len() >= NICK_MAX {
            break;
        }
    }
    let out = out.trim_matches('-').to_string();
    // A leading digit is not a nickname; prefixing rather than dropping keeps
    // "007" recognisable as itself.
    let out = match out.chars().next() {
        Some(c) if c.is_ascii_digit() => format!("_{out}"),
        _ => out,
    };
    if out.is_empty() {
        fallback.to_string()
    } else {
        out.chars().take(NICK_MAX).collect()
    }
}

/// How long a nickname may be. Networks differ — 9 in RFC 1459, 16 or 30 on
/// most modern ones — and 16 is the value `impl/kdxrelay.py` truncates to.
pub const NICK_MAX: usize = 16;

/// Are these the same IRC name?
///
/// IRC folds case, and it folds `[]\` onto `{}|` as well because of an old
/// Scandinavian convention that RFC 2812 §2.2 makes normative. A bridge that
/// used plain lowercase would fail to recognise its own nickname coming back
/// on a network that had rewritten it.
pub fn same_name(a: &str, b: &str) -> bool {
    fn fold(s: &str) -> String {
        s.chars()
            .map(|c| match c {
                '[' => '{',
                ']' => '}',
                '\\' => '|',
                '~' => '^',
                c => c.to_ascii_lowercase(),
            })
            .collect()
    }
    fold(a) == fold(b)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The four shapes a line comes in.
    #[test]
    fn a_line_parses_into_its_parts() {
        let l = parse(":nick!user@host PRIVMSG #room :hello there\r\n");
        assert_eq!(l.prefix, "nick!user@host");
        assert_eq!(l.nick(), "nick");
        assert_eq!(l.command, "PRIVMSG");
        assert_eq!(l.params, ["#room", "hello there"]);

        // No prefix, which is what a client sends.
        let l = parse("JOIN #room");
        assert_eq!(l.prefix, "");
        assert_eq!(l.command, "JOIN");
        assert_eq!(l.params, ["#room"]);

        // A server prefix with no `!`.
        let l = parse(":irc.example.net 001 wren :Welcome");
        assert_eq!(l.nick(), "irc.example.net");
        assert_eq!(l.command, "001");
        assert_eq!(l.params, ["wren", "Welcome"]);

        // Lower case on the wire is the same command.
        assert_eq!(parse("privmsg #a :b").command, "PRIVMSG");
    }

    /// The trailing parameter, which is the part a naive split gets wrong.
    #[test]
    fn the_trailing_parameter_keeps_its_spaces_and_colons() {
        let l = parse("PRIVMSG #room :see http://example.com/a:b and: that");
        assert_eq!(l.arg(0), "#room");
        assert_eq!(l.arg(1), "see http://example.com/a:b and: that");

        // A colon inside a word is not a marker.
        let l = parse("PRIVMSG #room hello:there");
        assert_eq!(l.params, ["#room", "hello:there"]);

        // The whole parameter list may be trailing.
        let l = parse("QUIT :gone fishing");
        assert_eq!(l.command, "QUIT");
        assert_eq!(l.arg(0), "gone fishing");

        // An empty trailing parameter is a parameter.
        let l = parse("PRIVMSG #room :");
        assert_eq!(l.params, ["#room", ""]);

        // And nothing at all is not a crash.
        assert_eq!(parse("").command, "");
        assert_eq!(parse("   ").command, "");
        assert_eq!(parse(":only-a-prefix").command, "");
        assert_eq!(parse("PING").arg(0), "");
    }

    /// What is built parses back to what it was built from.
    #[test]
    fn building_and_parsing_are_inverses() {
        for (cmd, params, trailing) in [
            ("PRIVMSG", vec!["#room"], Some("hello there")),
            ("JOIN", vec!["#room"], None),
            ("USER", vec!["kdx", "0", "*"], Some("KDX relay")),
            ("PRIVMSG", vec!["#room"], Some("")),
            // A message that is nothing but a colon.
            ("PRIVMSG", vec!["#room"], Some(":")),
        ] {
            let built = build(cmd, &params, trailing);
            assert!(built.ends_with("\r\n"), "{built:?}");
            let back = parse(&built);
            assert_eq!(back.command, cmd);
            let mut want: Vec<String> = params.iter().map(|s| s.to_string()).collect();
            if let Some(t) = trailing {
                want.push(t.to_string());
            }
            assert_eq!(back.params, want, "{built:?}");
        }
        // And with a prefix, which is the server's shape.
        let back = parse(&build_from("wren!kdx@relay", "PRIVMSG", &["#room"], Some("hi")));
        assert_eq!(back.nick(), "wren");
        assert_eq!(back.arg(1), "hi");
    }

    /// Splitting is between words, in bytes, and never mid-character.
    #[test]
    fn long_text_splits_between_words() {
        let words = "alpha bravo charlie delta echo foxtrot golf hotel india";
        let parts = split_line(words, 20);
        assert!(parts.len() > 2, "{parts:?}");
        for p in &parts {
            assert!(p.len() <= 20, "{p:?} is {} bytes", p.len());
        }
        // Nothing lost and nothing invented: the words come back in order.
        let rejoined: Vec<&str> = parts.iter().flat_map(|p| p.split(' ')).collect();
        assert_eq!(rejoined, words.split(' ').collect::<Vec<_>>());

        // A single word longer than the limit is cut, not dropped.
        let long = "x".repeat(50);
        let parts = split_line(&long, 20);
        assert_eq!(parts.concat(), long);
        assert!(parts.iter().all(|p| p.len() <= 20));

        // **Bytes, not characters.** Five three-byte characters is fifteen
        // bytes, and a limit of ten has to break it — a `chars()` count would
        // send the lot.
        let jp = "日本語です　これは長い行";
        for p in split_line(jp, 10) {
            assert!(p.len() <= 10, "{p:?} is {} bytes", p.len());
            // Valid UTF-8 by construction: `String` cannot hold anything else,
            // so reaching here at all is the assertion.
            assert!(!p.is_empty());
        }

        // Newlines become separate lines: a `\n` inside a PRIVMSG is how a
        // client gets disconnected.
        assert_eq!(split_line("one\ntwo\r\nthree", 400), ["one", "two", "three"]);
        // And empty input is no lines at all rather than one empty one.
        assert!(split_line("", 400).is_empty());
        assert!(split_line("   \n  ", 400).is_empty());
    }

    /// CTCP: ACTION is a thing somebody said, and nothing else is.
    #[test]
    fn only_action_survives_ctcp() {
        assert_eq!(as_action(&action("waves")), Some("waves"));
        assert_eq!(as_action("hello"), None);
        assert_eq!(as_action("\u{1}VERSION\u{1}"), None);
        assert!(is_ctcp("\u{1}VERSION\u{1}"));
        assert!(is_ctcp(&action("waves")));
        assert!(!is_ctcp("hello"));
        // An unterminated ACTION is not one — a stray \x01 must not become a
        // message with a control character in it.
        assert_eq!(as_action("\u{1}ACTION waves"), None);
    }

    /// A KDX name becomes something an IRC server will take.
    #[test]
    fn a_kdx_name_becomes_a_nickname() {
        for (name, want) in [
            ("wren", "wren"),
            ("Wren (away)", "Wren-away"),
            ("a  b", "a-b"),
            ("...", "kdx"),
            ("", "kdx"),
            ("日本語", "kdx"),
            ("007", "_007"),
            ("[bot]", "[bot]"),
            ("a_b^c|d", "a_b^c|d"),
        ] {
            let got = sanitise_nick(name, "kdx");
            assert_eq!(got, want, "{name:?}");
            assert!(got.len() <= NICK_MAX);
            assert!(!got.is_empty());
            assert!(
                !got.chars().next().is_some_and(|c| c.is_ascii_digit()),
                "{got:?} starts with a digit"
            );
        }
        // Long names are cut to the cap rather than refused.
        let long = sanitise_nick(&"n".repeat(60), "kdx");
        assert_eq!(long.len(), NICK_MAX);
    }

    /// IRC's case folding, including the three characters nobody expects.
    #[test]
    fn names_fold_the_way_irc_folds_them() {
        assert!(same_name("Wren", "wren"));
        assert!(same_name("#Room", "#room"));
        // RFC 2812 §2.2: `[]\` are the upper case of `{}|`.
        assert!(same_name("a[b]c\\d", "a{b}c|d"));
        assert!(!same_name("wren", "wren_"));
    }
}
