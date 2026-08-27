//! KDX names into IRC names, and back.
//!
//! **The awkward part of the whole gateway**, and `impl/kdxirc.py` says why:
//! KDX allows spaces, punctuation and §2 UTF-8 in a display name, and IRC
//! allows almost none of it. `-=Welcome to L00ph0le's Lounge=-` is a real KDX
//! user name.
//!
//! Two rules follow, and neither is obvious until it has gone wrong:
//!
//! * **A mangled name has to be unique**, because an IRC client addresses
//!   people by nickname and two people who fold together are one person who
//!   gets both of somebody's messages.
//! * **It has to be stable for as long as they are connected.** Mangling
//!   afresh each time would let a room change channel the moment another room
//!   appeared to collide with it, and an IRC client would have no idea the two
//!   were the same place. So the caller caches, and everything here takes the
//!   set of names already handed out.

/// The longest nickname this gateway hands out. `impl/kdxirc.py`'s 24, which
/// is what it advertises in its 005 `NICKLEN`.
pub const NICK_MAX: usize = 24;

/// The longest channel name.
pub const CHANNEL_MAX: usize = 32;

/// Is this character allowed in an IRC nickname? RFC 2812 §2.3.1.
fn nick_ok(c: char) -> bool {
    c.is_ascii_alphanumeric() || "[]\\`_^{|}-".contains(c)
}

/// A KDX display name as a legal, stable, unique IRC nickname.
///
/// Spaces become underscores, runs of underscores collapse, anything else
/// illegal is **dropped** — not replaced, because a name that is mostly emoji
/// would otherwise become mostly punctuation. A name that folds to nothing is
/// `kdxuser`, and a collision gets a `-2`, `-3` … suffix.
///
/// A leading digit or dash is not a nickname (RFC 2812), so one gets a leading
/// underscore rather than being cut: `007` is recognisably `_007`, and
/// `-=Welcome…` keeps its words.
pub fn mangle_nick(name: &str, taken: &[String]) -> String {
    // **Fold, then trim, then cut — in that order**, which is
    // `impl/kdxirc.py`'s. Cutting first spends the cap on leading punctuation
    // that is about to be thrown away: `-=Welcome to L00ph0le's Lounge=-` cut
    // first is `Welcome_to_L00ph0les_Lo` and trimmed first is
    // `Welcome_to_L00ph0les_Lou`, which is one more letter of somebody's name
    // for no cost at all.
    //
    // The scan is bounded even so. A §6.1 name is length-prefixed and cannot
    // be enormous, but nothing here should be a function of how long a peer
    // decided to make it.
    let mut out = String::new();
    for c in name.trim().chars().take(NICK_MAX * 8) {
        if c == ' ' {
            if !out.ends_with('_') {
                out.push('_');
            }
        } else if nick_ok(c) {
            out.push(c);
        }
    }
    let nick: String = out
        .trim_matches(['_', '-'])
        .chars()
        .take(NICK_MAX)
        .collect();
    // The cut can expose a trailing separator that the trim above could not
    // see, so it is trimmed again — at the end only, because a leading one is
    // already gone.
    let mut nick = nick.trim_end_matches(['_', '-']).to_string();
    if nick.is_empty() {
        nick = "kdxuser".to_string();
    }
    if nick.starts_with(|c: char| c.is_ascii_digit()) || nick.starts_with('-') {
        let head: String = nick.chars().take(NICK_MAX - 1).collect();
        nick = format!("_{head}");
    }
    unique(nick, taken, NICK_MAX)
}

/// A KDX room name as a legal, stable, unique IRC channel.
///
/// `#` and then the same folding, because a channel name may not contain a
/// space, a comma or a `\x07` and everything else is a matter of taste.
/// `Public Chat` is `#Public_Chat`; a room called `#general` on the KDX side
/// does not get two hashes.
pub fn mangle_channel(name: &str, taken: &[String]) -> String {
    let mut out = String::with_capacity(CHANNEL_MAX);
    for c in name.trim().trim_start_matches('#').chars() {
        if c == ' ' {
            if !out.ends_with('_') {
                out.push('_');
            }
        } else if !c.is_whitespace() && !",\u{7}:".contains(c) && !c.is_control() {
            out.push(c);
        }
        if out.len() >= CHANNEL_MAX - 1 {
            break;
        }
    }
    let body = out.trim_matches('_');
    let body = if body.is_empty() { "room" } else { body };
    unique(format!("#{body}"), taken, CHANNEL_MAX)
}

/// `want`, or `want-2`, `want-3` … until it is not in `taken`.
///
/// The comparison is [`crate::irc::same_name`]'s, because that is the one an
/// IRC server uses: two names that differ only in case, or only in `[` against
/// `{`, are the same name and would be the same collision.
fn unique(want: String, taken: &[String], max: usize) -> String {
    if !taken.iter().any(|t| crate::irc::same_name(t, &want)) {
        return want;
    }
    for n in 2..1000 {
        let suffix = format!("-{n}");
        let head: String = want.chars().take(max.saturating_sub(suffix.len())).collect();
        let cand = format!("{head}{suffix}");
        if !taken.iter().any(|t| crate::irc::same_name(t, &cand)) {
            return cand;
        }
    }
    // A thousand people called the same thing. Not reachable on a KDX server —
    // §6.2's user list is bounded far below it — and a name is still better
    // than a panic.
    want
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> Vec<String> {
        Vec::new()
    }

    /// The names KDX actually produces.
    #[test]
    fn a_kdx_name_becomes_a_nickname() {
        for (name, want) in [
            ("wren", "wren"),
            ("A Person", "A_Person"),
            // A real KDX user name, from `impl/kdxirc.py`'s own comment.
            ("-=Welcome to L00ph0le's Lounge=-", "Welcome_to_L00ph0les_Lou"),
            ("  padded  ", "padded"),
            ("a   b", "a_b"),
            ("007", "_007"),
            ("日本語", "kdxuser"),
            ("", "kdxuser"),
            ("!!!", "kdxuser"),
            ("[bot]", "[bot]"),
        ] {
            let got = mangle_nick(name, &none());
            assert_eq!(got, want, "{name:?}");
            assert!(got.len() <= NICK_MAX, "{got:?} is {} long", got.len());
            assert!(!got.is_empty());
            assert!(got.chars().all(nick_ok), "{got:?} has an illegal character");
            assert!(
                !got.starts_with(|c: char| c.is_ascii_digit()) && !got.starts_with('-'),
                "{got:?} starts with a digit or a dash"
            );
        }
    }

    /// Two people with the same name are two people.
    ///
    /// The failure this prevents is not cosmetic: an IRC client addresses
    /// somebody by nickname, so two users who folded together would be one
    /// person receiving both of somebody's private messages.
    #[test]
    fn a_collision_gets_a_suffix_and_stays_inside_the_cap() {
        let mut taken: Vec<String> = Vec::new();
        for want in ["wren", "wren-2", "wren-3"] {
            let got = mangle_nick("wren", &taken);
            assert_eq!(got, want, "{taken:?}");
            taken.push(got);
        }
        // Case and IRC's own folding count as a collision — and the SPELLING
        // is the person's own. Somebody called WREN is WREN-4, not wren-4:
        // the fold decides whether two names clash, never what they look
        // like.
        assert_eq!(mangle_nick("WREN", &taken), "WREN-4");
        let taken = vec!["a{b}c".to_string()];
        assert_eq!(mangle_nick("a[b]c", &taken), "a[b]c-2");

        // A name at the cap still fits once suffixed: the head is cut, the
        // suffix is not.
        let long = "n".repeat(40);
        let first = mangle_nick(&long, &none());
        assert_eq!(first.len(), NICK_MAX);
        let second = mangle_nick(&long, std::slice::from_ref(&first));
        assert!(second.len() <= NICK_MAX, "{second:?}");
        assert!(second.ends_with("-2"), "{second:?}");
        assert_ne!(first, second);
    }

    /// Room names become channels.
    #[test]
    fn a_room_becomes_a_channel() {
        for (name, want) in [
            ("Public Chat", "#Public_Chat"),
            ("general", "#general"),
            // Already hashed on the KDX side: one hash, not two.
            ("#general", "#general"),
            ("", "#room"),
            ("   ", "#room"),
            // A comma would split a JOIN into two channels; a colon would end
            // the parameter list.
            ("a,b:c", "#abc"),
            // UTF-8 is allowed in a channel name and is kept, unlike in a
            // nickname — RFC 2812 forbids only space, comma, colon and BEL.
            ("café", "#café"),
        ] {
            let got = mangle_channel(name, &none());
            assert_eq!(got, want, "{name:?}");
            assert!(got.starts_with('#'));
            assert!(got.len() <= CHANNEL_MAX);
            assert!(!got.contains(' ') && !got.contains(',') && !got.contains(':'));
        }
        // And collisions, which is the case the cache exists for.
        let taken = vec!["#Public_Chat".to_string()];
        assert_eq!(mangle_channel("Public  Chat", &taken), "#Public_Chat-2");
    }
}
