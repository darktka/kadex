//! Accepting a connection — the responder half of protocol.md §4.
//!
//! The client speaks first (§4: a bare connection is accepted, held open, and
//! sent **zero bytes**). We read its opener, answer with a 36-byte challenge,
//! read its 44-byte token, and either accept with a 44-byte proof or refuse
//! with 44 bytes of subtype `0x01`. None of it uses the §3 frame layer: the
//! four messages carry their own keyless obfuscation (§4.1a) and only the
//! token's first sixteen bytes are enciphered.
//!
//! Two rules make the difference between a vendor client that logs in and one
//! that hangs up with nothing to say:
//!
//! * the accept signs the **caller's opener nonces**, not our challenge
//!   nonces (§8.1, §8.2);
//! * its twenty story bytes sit at the position the **caller** demanded in
//!   its opener at +0x14, not one we pick (§4.1a, §8.2).
//!
//! Get the second wrong and the original 1.620 client hangs up on the accept
//! with *"Received data that was invalid according to the protocol (ID 4/116
//! @ TRN1071)"* while everything looks fine on our side. Finding it needed a
//! differential MITM harness that narrowed the fault to twenty bytes. It is
//! the same class of invisible failure as the §3 reply rule one layer up —
//! an echo the peer demands and our own client never checks — which is why
//! the tests below read the accept's bytes off the wire rather than asking
//! our own client whether it was happy.
//!
//! Everything a peer sends arrives from a socket: the login field's size is
//! the version's low byte, the demanded story position is a whole u32, and a
//! server that panics on either is a denial of service. Nothing here indexes
//! with a wire value, allocates from one, or unwraps one.

// `kdx-server` is a binary-only crate — a `[[bin]]` and no `[lib]` — so rustc
// measures every item here against what `main` happens to reach and calls the
// rest dead. This module is a library: its callers are the session loop, the
// file service, a DCC listener and a probe, not `main`. The allow is scoped to
// this file and should be deleted the day the crate grows a `[lib]` target,
// where the public surface is the point rather than an accident of reachability.
#![allow(dead_code)]

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::TcpStream;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use kdx_net::conn::{Conn, ConnError, Dir, Trace};
use kdx_net::handshake as hs;
use kdx_proto::keyderive::{GUEST_KEY, MASTER_LEN};
use kdx_proto::keysched::expand;

// The names the porting notes give these in `kdx_net::handshake`, so that
// moving the module there is a one-line change at every call site. Re-exports
// are not "uses" to a binary crate's dead-code pass; see the note above.
#[allow(unused_imports)]
pub use responder::{
    build_challenge, build_nonce, build_refusal, challenge_nonce, check_magics,
    check_token_subtype, demanded_pos, nonce_words, opener_field_len, opener_rest_len,
    parse_opener, verify_token,
    Opener, OpenerError, OpenerShape, TokenReject, NONCE_CLOCK_SKEW, NONCE_LEN, NONCE_TAG,
    OPENER_MAX, REFUSAL_LEN, SERVER_CHALLENGE_VERSION, STORY_POSITIONS,
};

// ===========================================================================
// The byte layouts a responder needs.
//
// **This module belongs in `kdx-net/src/handshake.rs`**, beside the initiator
// twins it mirrors. A DCC listener (kdx-gui) and a voice listener need the
// identical bytes, and §8.2 records what happens when a responder's bytes get
// copied instead of shared: there are *two* responder paths in
// `impl/kdx/dcc.py`, and "fixing one and testing through the other is how the
// demanded-position rule appeared to still be broken after it had been
// found". `handshake.rs`'s own header already commits to that rule for the
// initiator — "There is deliberately **one** driver".
//
// It sits here because this slice of the port owns exactly one file. Nothing
// outside the module depends on where it lives: moving it is a cut-and-paste
// plus a `pub use`, and the names below are the ones the porting notes give
// it in `kdx_net::handshake`.
// ===========================================================================
pub mod responder {
    use kdx_net::handshake as hs;
    use kdx_proto::cipher::ExpandedKey;
    use kdx_proto::keyderive::MASTER_LEN;

    // --- constants ---------------------------------------------------------

    /// The version word in a **server's** challenge (§8.2 `CONFIRMED`: "the
    /// DCC challenge uses version `0x01100000`, **not** the `0x01200000` a
    /// *server* sends"). A DCC or voice responder sends
    /// [`hs::VERSION_NO_LOGIN`] instead.
    pub const SERVER_CHALLENGE_VERSION: u32 = 0x0120_0000;

    /// The two bytes that end nonce word 0 in every capture, from both ends
    /// (§4.1a: 95 of 98, the exceptions being no-login openers). A tag, not
    /// entropy — and **not checked** by the vendor client (§8.1 keeps that as
    /// an explicit negative). Written for wire fidelity, never required on
    /// the way in.
    pub const NONCE_TAG: [u8; 2] = [0x03, 0xA2];

    /// The twelve nonce bytes a challenge carries at +0x18.
    pub const NONCE_LEN: usize = 12;

    /// How many story positions a challenge may demand: `len - 19` = 1720
    /// (§4.1a). [`hs::STORY_POS_MAX`] is the largest, inclusive; this is the
    /// count, and it is the modulus a responder reduces a peer's field20 by.
    ///
    /// The two differ by one and the Python wrote the count as `len - 20` in
    /// five places, which is a responder that refuses a spec-following
    /// caller.
    pub const STORY_POSITIONS: usize = hs::STORY_POS_MAX + 1;

    /// The largest opener that can exist: the version's low byte is a u8, so
    /// the name is at most 255 bytes, its field at most 256, and the message
    /// at most 292 (§4.1a). This is the bound a responder sizes its read
    /// buffer from — the length field is the peer's, and it is never allowed
    /// to size an allocation.
    pub const OPENER_MAX: usize = hs::OPENER_BASE + 256;

    /// A refusal is the same 44 bytes as a token, with subtype `0x01` (§7.4).
    pub const REFUSAL_LEN: usize = hs::TOKEN_LEN;

    /// How far our challenge's word 1 may sit from the peer's, in either
    /// direction (§4.1a: "the difference is a few hundred").
    /// `kdxsrv.make_nonce` draws from `random.randint(-1500, 1500)`.
    pub const NONCE_CLOCK_SKEW: i32 = 1500;

    // --- errors ------------------------------------------------------------

    /// What can be wrong with an opener's *bytes*. A login that is merely
    /// unusable — outside 3..=31, or naming no account — is not one of these:
    /// that is a refusal, and it happens two messages later (§4.4).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OpenerError {
        /// +4 was not `%TXP`, or +8 was not `%KDX`: not a KDX peer, or a port
        /// scan. Carries whichever of the two failed.
        NotKdx([u8; 4]),
        /// An opener whose declared login field the buffer does not reach.
        ShortOpener { got: usize, want: usize },
    }

    impl std::fmt::Display for OpenerError {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::NotKdx(m) => write!(
                    f,
                    "expected the %TXP%KDX magics at offset 4 of the opener, got {m:02x?}; \
                     this is not a KDX peer, or not the KDX port"
                ),
                Self::ShortOpener { got, want } => write!(
                    f,
                    "this opener's version declares a {want}-byte message and only {got} \
                     bytes arrived"
                ),
            }
        }
    }

    impl std::error::Error for OpenerError {}

    /// Why a peer's token did not verify.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum TokenReject {
        /// Not 44 bytes.
        BadLength(usize),
        /// `[0..20]` does not match `E_k(SHA1(master ⋈ our nonces))` followed
        /// by the digest's tail — the wrong key, which for an account means
        /// the wrong password (§4.3).
        KeyMismatch,
        /// `[20..40]` is not `story[pos..pos+20]`: the peer does not hold the
        /// blob, or answered at a position we did not ask for (§4.1a).
        StoryMismatch,
        /// Byte 40 was not [`hs::SUBTYPE_TOKEN`]. Advisory only — see
        /// [`check_token_subtype`].
        BadSubtype(u8),
    }

    impl std::fmt::Display for TokenReject {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::BadLength(n) => write!(f, "a token is 44 bytes and this one is {n}"),
                Self::KeyMismatch => write!(
                    f,
                    "the token does not match this account's key: the password is wrong, \
                     or the transfer key belongs to another session"
                ),
                Self::StoryMismatch => write!(
                    f,
                    "the token quotes the story blob at a position other than the one the \
                     challenge asked for"
                ),
                Self::BadSubtype(b) => {
                    write!(f, "a token carries subtype 0x10 at byte 40, and this one 0x{b:02x}")
                }
            }
        }
    }

    impl std::error::Error for TokenReject {}

    // --- the opener (§4.1a, §7.4, §8.1, §9.2) ------------------------------

    /// Which of the four §4.1a shapes an opener is.
    ///
    /// The discriminator is the **version's low byte** and the login field,
    /// never the message's byte count: a peer may declare a field its message
    /// does not fill, and `kdx.handshake.build_opener` can be talked into
    /// exactly that (a 44-byte body at version `0x01100000`). Size the
    /// message from the version and that opener is simply short by eight
    /// bytes we never read; size it from what arrived and the peer is telling
    /// us how much to believe.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OpenerShape {
        /// A named account (§4.1a).
        Login,
        /// 36 bytes, version low byte 0: DCC (§8.1) or tracker (§7.9a).
        NoLogin,
        /// 44 bytes at `0x01100005`, empty name, a non-zero user id at +37
        /// (§7.4).
        Transfer { user_id: u32 },
        /// 44 bytes at `0x01100005`, empty name, id field all zero (§9.2).
        Voice,
    }

    /// A deframed opener, parsed.
    #[derive(Debug, Clone)]
    pub struct Opener {
        /// u32be at +0x0c. Only the low byte is meaningful (§4.1a); the high
        /// three are recorded and never gated on — every initiator we have
        /// seen sends `0x0110`, and refusing anything else is a check that
        /// can only turn away a real peer (§6.10 of the porting notes).
        pub version: u32,
        /// u32be at +0x14: the story position the **caller** demands of us.
        /// The load-bearing field of this whole module.
        pub field20: u32,
        /// The three session words, little-endian at +0x18 (§4.1a). Opaque:
        /// they are copied verbatim into the SHA-1 input.
        pub words: [u32; 3],
        /// `version & 0xFF` — the login's length in bytes.
        pub name_len: usize,
        /// `round4(name_len)`; 0 for the no-login shape.
        pub field_len: usize,
        /// The name, **truncated at the first NUL** inside `name_len` bytes.
        /// Raw bytes and not a `String`: `from_utf8_lossy` maps every invalid
        /// byte to U+FFFD, so two distinct logins can collide into one.
        pub login: Vec<u8>,
        pub shape: OpenerShape,
        /// `field20 % STORY_POSITIONS` — where our accept's slice must sit.
        pub demanded: usize,
        /// The whole deframed message, for a lookup that wants a field this
        /// struct does not name.
        pub raw: Vec<u8>,
    }

    impl Opener {
        /// The login rendered for a **log line** and nothing else.
        ///
        /// Lossy, so it must never reach a lookup, a comparison or a path.
        pub fn login_lossy(&self) -> String {
            String::from_utf8_lossy(&self.login).into_owned()
        }

        /// Whether this login's byte length can authenticate against a real
        /// server: 3..=31 (§4.1a `CONFIRMED`, swept 3..48 against a real
        /// 1.620 server — 32 and longer are refused with subtype `0x01`
        /// **even for accounts it created**).
        ///
        /// Measured on the NUL-truncated name rather than on `name_len`. The
        /// two agree for every real opener; they differ only for a name with
        /// an embedded NUL, where the truncated form is the one we would look
        /// up, so it is the one worth measuring.
        pub fn login_len_ok(&self) -> bool {
            (hs::LOGIN_MIN..=hs::LOGIN_MAX).contains(&self.login.len())
        }
    }

    /// The login field a version declares: `round4(version & 0xFF)` (§4.1a).
    ///
    /// **Not** [`hs::login_field_len`]: that one has a `max(4, …)` floor
    /// because a *sender* never builds a zero-length field, and applying it
    /// here would make a 36-byte DCC opener demand four bytes that will never
    /// arrive. The two agree for every name of one byte or more, which
    /// `opener_field_len_agrees_with_the_senders_rule` pins.
    pub fn opener_field_len(version: u32) -> usize {
        // round4, written as the division it is: the low byte is at most
        // 255, so nothing here can overflow.
        let n = (version & 0xFF) as usize;
        n.div_ceil(4) * 4
    }

    /// How many more bytes to read after the first 36.
    pub fn opener_rest_len(version: u32) -> usize {
        opener_field_len(version)
    }

    /// `field20 % STORY_POSITIONS` (§4.1a, §8.2).
    ///
    /// The modulus is ours, not the spec's — §4.1a states the rule as
    /// `story[field20 : field20+20]`, and every captured field20 is in
    /// `0x000..0x6a0`, well under 1720, so no capture can tell the two apart.
    /// It is protective: without it `field20 = 1725` makes Python's
    /// `STORY[1725:1745]` return **14** bytes and `b[20:40] = <14 bytes>`
    /// *shrinks* the bytearray, sending a 38-byte accept that desynchronises
    /// the stream. Rust would not shrink — [`hs::story_slice`] zero-fills —
    /// but a zero-filled proof is one the peer cannot verify, and it is
    /// refused with no reason given. The modulus makes the case unreachable.
    pub fn demanded_pos(field20: u32) -> usize {
        (field20 % STORY_POSITIONS as u32) as usize
    }

    /// The `%TXP%KDX` check, shared by [`parse_opener`] and the socket driver
    /// so that both name the same bytes when they fail.
    pub fn check_magics(plain: &[u8]) -> Result<(), OpenerError> {
        let four = |o: usize| -> [u8; 4] {
            let mut m = [0u8; 4];
            if let Some(s) = plain.get(o..o + 4) {
                m.copy_from_slice(s);
            }
            m
        };
        if plain.len() < 12 {
            return Err(OpenerError::ShortOpener {
                got: plain.len(),
                want: hs::OPENER_BASE,
            });
        }
        // Report whichever magic failed rather than always the first: an
        // error that quotes `%TXP` about a broken `%KDX` sends the reader to
        // the wrong offset.
        if four(4) != hs::MAGIC_TXP {
            return Err(OpenerError::NotKdx(four(4)));
        }
        if four(8) != hs::MAGIC_KDX {
            return Err(OpenerError::NotKdx(four(8)));
        }
        Ok(())
    }

    /// Parse a deframed opener. Errors; never panics.
    pub fn parse_opener(plain: &[u8]) -> Result<Opener, OpenerError> {
        if plain.len() < hs::OPENER_BASE {
            return Err(OpenerError::ShortOpener {
                got: plain.len(),
                want: hs::OPENER_BASE,
            });
        }
        check_magics(plain)?;

        let be = |o: usize| u32::from_be_bytes([plain[o], plain[o + 1], plain[o + 2], plain[o + 3]]);
        let le = |o: usize| u32::from_le_bytes([plain[o], plain[o + 1], plain[o + 2], plain[o + 3]]);

        let version = be(12);
        let name_len = (version & 0xFF) as usize;
        let field_len = opener_field_len(version);
        let want = hs::OPENER_BASE + field_len;
        if plain.len() < want {
            return Err(OpenerError::ShortOpener {
                got: plain.len(),
                want,
            });
        }
        // [0x10] is zero in every capture and is not checked; field20's range
        // is the caller's free choice (§4.1a: ninety openers, ninety values).
        let field20 = be(20);
        let words = [le(24), le(28), le(32)];

        // The name is NUL-terminated *within* `name_len`, and truncating at
        // the NUL is what makes a transfer opener recognisable at all: it
        // declares version 0x01100005, so `name_len` is nominally 5, and
        // `plain[0x24..0x29]` for user 975 is `00 00 00 03 cf`. Read as raw
        // bytes that is a five-character login. Truncated at the NUL it is
        // the empty name that identifies a transfer link (§7.4) — and byte
        // 0x24 is zero on a transfer opener whatever the id, so the
        // truncation always fires.
        let name = &plain[hs::OPENER_BASE..hs::OPENER_BASE + name_len];
        let login = name.split(|&b| b == 0).next().unwrap_or(&[]).to_vec();

        let user_id = match plain.get(37..41) {
            Some(b) => u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            None => 0,
        };
        let shape = if name_len == 0 {
            // A 36-byte opener: DCC (§8.1) or tracker (§7.9a). There is
            // nothing after +0x24 at all.
            OpenerShape::NoLogin
        } else if !login.is_empty() {
            OpenerShape::Login
        } else if field_len >= 8 && user_id != 0 {
            // The id is a u32be at **offset 37**, unaligned — one zero byte,
            // the id, then padding. Every id below 256 hides the byte order,
            // because its one significant byte lands on offset 40 either way
            // and a local server numbers its sessions 1, 2, 3 (§7.4).
            OpenerShape::Transfer { user_id }
        } else if field_len >= 8 {
            OpenerShape::Voice
        } else {
            // An empty name in a four-byte field. No lookup will match it,
            // and calling it a login is what makes it refusable rather than
            // an unnamed fifth shape.
            OpenerShape::Login
        };

        Ok(Opener {
            version,
            field20,
            words,
            name_len,
            field_len,
            login,
            shape,
            demanded: demanded_pos(field20),
            raw: plain.to_vec(),
        })
    }

    // --- the challenge (§4.1a, §8.2) ---------------------------------------

    /// The twelve nonce bytes, with every random input stated so a vector can
    /// pin them (§4.1a).
    ///
    /// * word 0 = `w0_high` big-endian, then [`NONCE_TAG`];
    /// * word 1 = the peer's word 1 **read big-endian** plus `skew`,
    ///   wrapping, written big-endian;
    /// * word 2 = `w2` big-endian, free.
    ///
    /// None of this is validated by anything we have met — §8.1 keeps "the
    /// `03 a2` tag in nonce word 0 is **not checked**" as an explicit
    /// negative, and `kdx/dcc.py`'s responders send three fully random words
    /// to a real 1.620 client that completes the handshake anyway. The shape
    /// is free, matches every capture, and is worth sending; it must never be
    /// *required* on the way in, and a handshake that fails must never be
    /// diagnosed as a nonce problem.
    ///
    /// (`kdxsrv.make_nonce`'s docstring says a real client checks this and
    /// refuses three random words. That finding was withdrawn — §8.1 — and
    /// the same withdrawn claim is repeated in `conn.rs`'s `session_words`
    /// doc comment, which will mislead the next reader.)
    pub fn build_nonce(peer_words: [u32; 3], w0_high: u16, skew: i16, w2: u32) -> [u8; NONCE_LEN] {
        let mut n = [0u8; NONCE_LEN];
        n[0..2].copy_from_slice(&w0_high.to_be_bytes());
        n[2..4].copy_from_slice(&NONCE_TAG);
        // The endianness trap. The same four bytes at opener +0x1c are read
        // twice, two different ways: little-endian (or better, verbatim) for
        // the SHA-1 input, and **big-endian** for the clock relation, because
        // that is the reading in which `52 7f 93 24` and `52 7f 90 f2` are "a
        // few hundred apart" (§4.1a). `peer_words` holds the little-endian
        // reading, so the big-endian one is its byte swap.
        let theirs = peer_words[1].swap_bytes();
        let w1 = theirs.wrapping_add(skew as i32 as u32);
        n[4..8].copy_from_slice(&w1.to_be_bytes());
        n[8..12].copy_from_slice(&w2.to_be_bytes());
        n
    }

    /// The same, drawing `w0_high`, `skew` (uniform in ±[`NONCE_CLOCK_SKEW`])
    /// and `w2` from `rand`.
    ///
    /// The source is a parameter because our challenge nonce is what binds
    /// the peer's token: a predictable one turns a captured token into a
    /// replayable one. See [`super::OsRandom`], which reads `/dev/urandom`.
    pub fn challenge_nonce(peer_words: [u32; 3], rand: &mut dyn FnMut() -> u32) -> [u8; NONCE_LEN] {
        let w0_high = (rand() & 0xFFFF) as u16;
        // The span is 3001 values, which fits an i16 in both directions. The
        // modulo bias is a fraction of a nanosecond of clock skew on a field
        // nothing validates, and buying it off with a rejection loop would
        // make the draw count depend on the draw.
        let span = (2 * NONCE_CLOCK_SKEW + 1) as u32;
        let skew = ((rand() % span) as i32 - NONCE_CLOCK_SKEW) as i16;
        build_nonce(peer_words, w0_high, skew, rand())
    }

    /// The same twelve bytes as the three integers the token hash uses: both
    /// ends read them little-endian (§4.1a), so the hash agrees whatever the
    /// fields mean.
    pub fn nonce_words(nonce: &[u8; NONCE_LEN]) -> [u32; 3] {
        let le = |o: usize| u32::from_le_bytes([nonce[o], nonce[o + 1], nonce[o + 2], nonce[o + 3]]);
        [le(0), le(4), le(8)]
    }

    /// The 36-byte challenge, unframed. Dword 0 is left zero for
    /// [`hs::frame`] to replace.
    ///
    /// `story_pos` is written as a u32be at +0x14, whose low half is the
    /// u16be at +0x16 the vendor client actually reads (§4.1a, §8.2: "the
    /// position read as a `u16be` at +0x16 and the `u32be` at +0x14 are the
    /// same number"). Writing the u32 with a zero high half satisfies both
    /// readings; `kdx/dcc.py` writes only the u16 and `kdxsrv` only the u32.
    ///
    /// A position past [`hs::STORY_POS_MAX`] is the caller's mistake and not
    /// a peer's, so this saturates rather than truncating — but pick from
    /// `0..=STORY_POS_MAX`, which includes 1719.
    pub fn build_challenge(
        version: u32,
        nonce: &[u8; NONCE_LEN],
        story_pos: usize,
    ) -> [u8; hs::CHALLENGE_LEN] {
        let mut ch = [0u8; hs::CHALLENGE_LEN];
        ch[4..8].copy_from_slice(&hs::MAGIC_TXP);
        ch[8..12].copy_from_slice(&hs::MAGIC_KDX);
        ch[12..16].copy_from_slice(&version.to_be_bytes());
        // [0x10] stays zero, as it is in every captured challenge.
        let pos = u32::try_from(story_pos).unwrap_or(u32::MAX);
        ch[20..24].copy_from_slice(&pos.to_be_bytes());
        ch[24..36].copy_from_slice(nonce);
        ch
    }

    // --- verifying the peer's token (§4.3) ---------------------------------

    /// Fold two equal-length byte strings into one difference. Constant time:
    /// the peer controls the token and may retry as often as it likes, and
    /// `memcmp`'s early exit is a length oracle on the proof.
    fn ct_diff(a: &[u8], b: &[u8]) -> u8 {
        let mut diff = 0u8;
        for (x, y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        // Unequal lengths are caught before this is called; folding the
        // difference in makes that a compile-time-visible fact rather than a
        // convention.
        diff | ((a.len() != b.len()) as u8)
    }

    /// Check a peer's token against `master` and the position **we**
    /// demanded.
    ///
    /// Compares 20 bytes, not 16: `[16..20]` is the digest's tail travelling
    /// in the clear, so it is free extra binding. `kdx/dcc.py` checks only 16
    /// and `DCCServer._finish` checks no story slice at all; `kdxsrv` checks
    /// both over 20 bytes and is the one to port. A peer that cannot quote
    /// the blob has not proved it is a KDX peer.
    ///
    /// `our_words` are the nonces from **our** challenge — each side signs
    /// the other's (§4.3, §8.2).
    pub fn verify_token(
        token: &[u8],
        master: &[u8; MASTER_LEN],
        ek: &ExpandedKey,
        our_words: [u32; 3],
        story_pos: usize,
    ) -> Result<(), TokenReject> {
        // Checked first and reported as its own variant so that every other
        // path compares the same number of bytes.
        if token.len() != hs::TOKEN_LEN {
            return Err(TokenReject::BadLength(token.len()));
        }
        let want = hs::token_for(master, ek, our_words, story_pos);
        let key = ct_diff(&token[0..20], &want[0..20]);
        let story = ct_diff(&token[20..40], &want[20..40]);
        if key != 0 {
            return Err(TokenReject::KeyMismatch);
        }
        if story != 0 {
            return Err(TokenReject::StoryMismatch);
        }
        Ok(())
    }

    /// The token's subtype byte, checked separately **and not gated on** by
    /// [`super::accept`].
    ///
    /// Neither Python responder looks at byte 40 of an inbound token, and
    /// every real token carries `0x10`. Gating on it would be a behaviour
    /// change against the vendor with no evidence either way, and the two
    /// real checks — the key and the story — already reject anything that is
    /// not a token. It is exposed so a probe can tighten it later.
    pub fn check_token_subtype(token: &[u8]) -> Result<(), TokenReject> {
        match token.get(40) {
            Some(&hs::SUBTYPE_TOKEN) => Ok(()),
            Some(&other) => Err(TokenReject::BadSubtype(other)),
            None => Err(TokenReject::BadLength(token.len())),
        }
    }

    /// The 44-byte blanket refusal, unframed: magics, `version`, subtype
    /// `0x01` at +40, zero elsewhere (§7.4).
    ///
    /// It names no cause, deliberately: §7.4 is `CONFIRMED` that the vendor
    /// returns the same value for a wrong password, an unknown login, a wrong
    /// transfer key and a wrong user id, "so it identifies nothing beyond
    /// refused". The client reads byte 40 and nothing else, so the magics and
    /// the version are cosmetic — kept because a trace of a refusal that
    /// carries them is readable.
    pub fn build_refusal(version: u32) -> [u8; REFUSAL_LEN] {
        let mut msg = [0u8; REFUSAL_LEN];
        msg[4..8].copy_from_slice(&hs::MAGIC_TXP);
        msg[8..12].copy_from_slice(&hs::MAGIC_KDX);
        msg[12..16].copy_from_slice(&version.to_be_bytes());
        msg[40] = hs::SUBTYPE_REFUSED;
        msg
    }
}

// ===========================================================================
// The socket driver.
// ===========================================================================

/// Per-read timeout. The Python's `handshake.run(sock, lookup, timeout=15)`.
pub const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(15);

/// Total wall clock for all four messages.
///
/// The Python has no such bound, and a socket timeout cannot supply one: it
/// applies per *read*, so a peer dribbling one byte every fourteen seconds
/// resets it forever and holds a thread for as long as it likes. The deadline
/// is checked between reads, which is why this module has its own read loop.
pub const HANDSHAKE_DEADLINE: Duration = Duration::from_secs(30);

/// How many handshakes a listener will run at once, by default.
///
/// Policy, not a recovered constant: both Python accept loops spawn a thread
/// per connection with no cap at all. A handshake is where a server does
/// unbounded work on behalf of someone who has not authenticated, so the cap
/// belongs next to it — see [`Gate`].
pub const DEFAULT_MAX_IN_FLIGHT: usize = 64;

/// Which kind of responder this is. It chooses the challenge's version word
/// and nothing else — the four message layouts are identical (§8.1, §8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// A KDX server: challenge version `0x01200000` (§8.2).
    Server,
    /// A DCC or voice listener: challenge version `0x01100000` (§8.2).
    Peer,
}

impl Role {
    pub fn challenge_version(self) -> u32 {
        match self {
            Role::Server => SERVER_CHALLENGE_VERSION,
            Role::Peer => hs::VERSION_NO_LOGIN,
        }
    }
}

/// The two bounds on one handshake. Separated from the constants so a test
/// can shorten them and a listener can lengthen them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The socket timeout for one read, and for one write.
    pub read_timeout: Duration,
    /// Wall clock for the whole exchange, from the first read.
    pub deadline: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            read_timeout: HANDSHAKE_READ_TIMEOUT,
            deadline: HANDSHAKE_DEADLINE,
        }
    }
}

/// Who the far end turned out to be.
///
/// Returned *with* the key, so nothing has to be looked up a second time and
/// nothing travels through shared mutable state. The Python passes the
/// transfer's owner from `Server._key_for` to `Server._session` through
/// `self._pending_transfer`, an attribute on the one object every session
/// thread shares: two simultaneous transfer connections can swap owners.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Identity {
    /// A named account. `login` is the store's **canonical** spelling and not
    /// the bytes the peer sent, because the vendor's comparison is
    /// case-insensitive (§4.3) — see [`same_login`].
    Account { login: String },
    /// A file-transfer link owned by this live session (§7.4).
    Transfer { user_id: u32 },
    /// A DCC control link on the guest key (§8.1).
    Guest,
    /// A voice link keyed with an SKPK we issued (§9.2).
    Voice,
}

/// What a key lookup returns.
pub struct Credentials {
    /// Exactly 32 bytes. `keysched::round_keys` indexes `master[0x18..0x20]`
    /// and `key_state` reads 32, so anything shorter panics — which is why
    /// this is an array and never a slice. A store that can hold a short key
    /// must reject it at load, not here.
    pub master: [u8; MASTER_LEN],
    pub identity: Identity,
}

impl Credentials {
    /// A named account's key (§4.4: `SHA1(password)` and four derived words).
    pub fn account(master: [u8; MASTER_LEN], login: impl Into<String>) -> Self {
        Self {
            master,
            identity: Identity::Account {
                login: login.into(),
            },
        }
    }

    /// The guest key, which is what a DCC control link and a tracker link are
    /// keyed with (§8.1, §4.4: a hard-coded literal in all four binaries).
    pub fn guest() -> Self {
        Self {
            master: GUEST_KEY,
            identity: Identity::Guest,
        }
    }

    /// A transfer link's key: the 32 bytes we handed that session in its
    /// Server Info (105), `SHA1(password)[0..16] ‖ 16 random bytes` (§7.4).
    pub fn transfer(master: [u8; MASTER_LEN], user_id: u32) -> Self {
        Self {
            master,
            identity: Identity::Transfer { user_id },
        }
    }

    /// A voice link's key: the first 32 bytes of the SKPK we sent that peer
    /// (§9.2).
    pub fn voice(master: [u8; MASTER_LEN]) -> Self {
        Self {
            master,
            identity: Identity::Voice,
        }
    }
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is not printed. A debug line is the easiest place to leak
        // one into a log, and `Accounts.dat` keys decrypt recorded sessions
        // (§4.3).
        f.debug_struct("Credentials")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// How the caller finds the key for an opener.
///
/// It takes the whole [`Opener`] because a login connection names an account
/// while a transfer connection carries an empty login and the owning
/// session's id at +37 (§7.4), and a DCC listener chooses between the guest
/// key and an SKPK from the shape alone (§8.1).
///
/// Returning `None` is **not** a fast path: the caller still sends a
/// challenge and still reads a token before refusing (§4.4). An early
/// disconnect would let anyone enumerate accounts.
///
/// There is no guest *login* path. §4.4 documents a guest connection to a
/// server, but how a guest names itself in a **server** opener is not
/// recovered: the Python treats any empty login as a transfer opener and
/// refuses a 36-byte no-login opener outright. [`OpenerShape::NoLogin`]
/// therefore reaches this lookup, which by default should return `None`
/// (matching today); an operator who enables guests maps it to
/// [`Credentials::guest`].
pub trait KeyLookup {
    fn key_for(&self, opener: &Opener) -> Option<Credentials>;
}

impl<F: Fn(&Opener) -> Option<Credentials>> KeyLookup for F {
    fn key_for(&self, opener: &Opener) -> Option<Credentials> {
        self(opener)
    }
}

/// Compare two logins the way the vendor does: **case-insensitively over
/// bytes** (§4.3 `CONFIRMED`, read from the key schedule's sole caller —
/// `key32` is `account_record + 0x74`, supplied "after a case-insensitive
/// comparison of the login name held at `account + 0x58`").
///
/// `kdxsrv.server` does `self.accounts.get(login)` on a plain dict and is
/// case-*sensitive*, so protocol.md wins here. ASCII folding only: this
/// stands in for a 2004 C++ `stricmp`, which did no Unicode case folding, and
/// guessing otherwise would let two accounts that a real server considers
/// distinct collide.
///
/// Note the ambiguity it creates: if a store holds two accounts differing
/// only by case, the lookup is nondeterministic. A store must refuse the
/// second at creation time.
pub fn same_login(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// A completed handshake.
pub struct Accepted {
    /// Already wrapped with the key, and with the counter the handshake left
    /// behind. [`Conn::next_seq`] pre-increments, so with the challenge's
    /// counter *S* the first §3 frame carries *S+3* — the same convention the
    /// initiator follows (`conn.rs`: "with base *B* the opener carries *B+1*,
    /// the token *B+2* and the first application frame *B+3*").
    ///
    /// The socket's read timeout has been cleared; its write timeout is
    /// [`Limits::read_timeout`]. A session loop wanting an idle policy sets
    /// its own.
    ///
    /// **The reply rule (§3, §8.1) is the session layer's, and it is invisible
    /// when wrong.** A reply echoes the request's frame reference in `field0`
    /// **and** sets the header counter to 1; a push uses the connection's own
    /// counter and 0. [`Conn::send_message`] can only do the second — it
    /// always draws `next_seq()` with counter 0 — so a reply must go out as
    /// `conn.write_all(&frame::encode(conn.key(), msgtype, payload,
    /// request_field0, 1))`. A byte-perfect 401 with our own reference, or
    /// with the right reference and a zero counter, leaves the original
    /// client's File Browser on *"Waiting for list…"* with the listing already
    /// delivered.
    pub conn: Conn,
    pub identity: Identity,
    /// The key the connection is running under. A transfer link needs it to
    /// decide the §7.4 double-encryption layer; a session needs it for
    /// nothing else.
    pub master: [u8; MASTER_LEN],
    /// Kept because the session layer wants `shape` and `field20`, and a
    /// transfer service wants the user id inside `shape`.
    pub opener: Opener,
}

impl fmt::Debug for Accepted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // No key, for the reason `Conn`'s own Debug gives.
        f.debug_struct("Accepted")
            .field("identity", &self.identity)
            .field("shape", &self.opener.shape)
            .field("field20", &self.opener.field20)
            .field("conn", &self.conn)
            .finish()
    }
}

#[derive(Debug)]
pub enum AcceptError {
    Conn(ConnError),
    /// +4 was not `%TXP%KDX`: not a KDX peer, or a port scan.
    NotKdx([u8; 4]),
    /// The opener did not parse.
    Malformed(&'static str),
    /// A login outside 3..=31 bytes, which a real server refuses with subtype
    /// `0x01` whether or not the account exists (§4.1a).
    LoginOutOfRange(usize),
    /// No key: unknown account, unknown or zero user id, no guest configured.
    /// Carries a lossy rendering of the login **for the log line only**.
    NoKey { shape: OpenerShape, login: String },
    /// The token did not verify.
    BadToken(TokenReject),
}

impl fmt::Display for AcceptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conn(e) => write!(f, "{e}"),
            Self::NotKdx(m) => write!(
                f,
                "expected the %TXP%KDX magics at offset 4 of the opener and got {m:02x?}; \
                 this is not a KDX peer, or not the KDX port"
            ),
            Self::Malformed(what) => write!(f, "{what}"),
            Self::LoginOutOfRange(n) => write!(
                f,
                "the login is {n} bytes; a real server refuses anything outside {}-{}, \
                 even for an account it created itself",
                hs::LOGIN_MIN,
                hs::LOGIN_MAX
            ),
            Self::NoKey { shape, login } => match shape {
                OpenerShape::Login => write!(f, "no account named {login:?}"),
                OpenerShape::Transfer { user_id } => {
                    write!(f, "no live session with user id {user_id}")
                }
                OpenerShape::NoLogin => write!(
                    f,
                    "a no-login opener arrived and no guest key is configured for it"
                ),
                OpenerShape::Voice => write!(f, "no voice key for this peer"),
            },
            Self::BadToken(why) => write!(f, "{why}"),
        }
    }
}

impl std::error::Error for AcceptError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conn(e) => Some(e),
            Self::BadToken(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ConnError> for AcceptError {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}

impl From<io::Error> for AcceptError {
    fn from(e: io::Error) -> Self {
        Self::Conn(ConnError::Io(e))
    }
}

impl From<OpenerError> for AcceptError {
    fn from(e: OpenerError) -> Self {
        match e {
            OpenerError::NotKdx(m) => Self::NotKdx(m),
            OpenerError::ShortOpener { .. } => Self::Malformed(
                "an opener declared a login field its message does not reach",
            ),
        }
    }
}

/// Run opener → challenge → token → accept on `stream` (§4.1a).
///
/// On every refusal *after the challenge has gone out* this sends the 44-byte
/// subtype-`0x01` message before returning, and ignores any error from that
/// write: the peer may already be gone, and a refusal we could not deliver is
/// not a second failure.
///
/// The order of operations is fidelity **and** an anti-oracle, and it must not
/// be optimised. The Python looks the key up before the challenge and does not
/// branch on it: it challenges, reads 44 bytes, and only then refuses. So an
/// unknown account, a wrong password, a wrong transfer key and a wrong user id
/// all cost the same four messages and come back as the same `0x01` (§7.4).
pub fn accept(
    stream: TcpStream,
    role: Role,
    lookup: &dyn KeyLookup,
    trace: Option<&mut Trace>,
) -> Result<Accepted, AcceptError> {
    accept_with(stream, role, lookup, trace, Limits::default())
}

/// The same, with the timeouts stated.
pub fn accept_with(
    mut stream: TcpStream,
    role: Role,
    lookup: &dyn KeyLookup,
    mut trace: Option<&mut Trace>,
    limits: Limits,
) -> Result<Accepted, AcceptError> {
    let started = Instant::now();
    // `Instant + Duration` panics on overflow, and this is the only addition
    // here that could: `checked_add` keeps a caller's absurd deadline from
    // being a crash. A deadline in the past simply fails the first read.
    let deadline = started.checked_add(limits.deadline).unwrap_or(started);
    // A peer that never reads can otherwise block `write_all` forever (§6.2
    // of the porting notes); the Python leaves the socket's timeout on for
    // sends too.
    stream.set_write_timeout(Some(limits.read_timeout))?;

    let opener = read_opener_with(&mut stream, deadline, limits.read_timeout)?;
    trace_hs(&mut trace, Dir::HsRx, &opener.raw);

    // Decided before the challenge and acted on after the token, so that
    // every refusal looks alike from the outside.
    let outcome: Result<Credentials, AcceptError> =
        if matches!(opener.shape, OpenerShape::Login) && !opener.login_len_ok() {
            // §4.1a is `CONFIRMED` that a real server refuses 32+ and 1-2 at
            // any field size, whether or not the account exists. The Python
            // just looks up, so its behaviour depends on what happens to be
            // in the store.
            Err(AcceptError::LoginOutOfRange(opener.login.len()))
        } else {
            lookup.key_for(&opener).ok_or_else(|| AcceptError::NoKey {
                shape: opener.shape,
                login: opener.login_lossy(),
            })
        };

    let mut rng = OsRandom::new();
    let nonce = challenge_nonce(opener.words, &mut || rng.next_u32());
    // Drawn freshly per connection. §8.1 keeps as a negative that "the
    // **challenge's** story position may be set to anything" — the client
    // answers whatever we ask — but a constant position would make a captured
    // token replayable against us, and this is the only freshness the peer's
    // token has. 0..=STORY_POS_MAX inclusive: 1719 is legal.
    let story_pos = (rng.next_u32() % STORY_POSITIONS as u32) as usize;
    let seq = rng.next_u32();
    // Every word above came off the OS, or it did not, and until now nothing
    // asked. `OsRandom` has reported `degraded` since it was written and
    // `session.rs` consults it before minting a transfer key, but *this* path
    // — the one where the answer decides whether a captured token can be
    // replayed against us — drew the words and never looked. A silent fall
    // back to `conn::random_u32`, whose successive draws are *related*, is the
    // worst kind of failure to leave unsaid: the wire looks identical, the
    // handshake succeeds, and the one property the challenge nonce exists for
    // is gone.
    //
    // All five words come out of a single 32-byte refill, so one question
    // covers the nonce, the story position and the sequence base together.
    warn_if_entropy_degraded(&rng);

    let challenge = build_challenge(role.challenge_version(), &nonce, story_pos);
    trace_hs(&mut trace, Dir::HsTx, &challenge);
    // A local constant of known length; `None` is unreachable and saying so
    // here keeps the `expect` off anything that arrived from the socket.
    let wire = hs::frame(&challenge, seq).expect("a 36-byte challenge is a whole number of dwords");
    stream.write_all(&wire)?;

    let mut raw = [0u8; hs::TOKEN_LEN];
    read_exact_by(&mut stream, &mut raw, 0, deadline, limits.read_timeout)?;
    let (token, _) = hs::deframe(&raw).expect("44 bytes is a whole number of dwords");
    trace_hs(&mut trace, Dir::HsRx, &token);

    let creds = match outcome {
        Ok(c) => c,
        Err(why) => {
            // Do the work anyway. Without this the no-account path skips a
            // key expansion and a SHA-1, so "no such account" and "wrong
            // password" — which §7.4 is at pains to make indistinguishable —
            // differ by a measurable amount of time. The result is discarded
            // and the outcome is already decided.
            // `black_box` because the result is unused and the release
            // profile turns LTO on: without it the optimiser is free to
            // delete the very work this line exists to spend.
            let blank = [0u8; MASTER_LEN];
            let _ = std::hint::black_box(verify_token(
                &token,
                &blank,
                &expand(&blank),
                nonce_words(&nonce),
                story_pos,
            ));
            refuse(&mut stream, role, seq, &mut trace);
            return Err(why);
        }
    };

    let ek = expand(&creds.master);
    // The subtype byte at [40] is deliberately not gated on; see
    // `check_token_subtype`.
    if let Err(why) = verify_token(
        &token,
        &creds.master,
        &ek,
        nonce_words(&nonce),
        story_pos,
    ) {
        refuse(&mut stream, role, seq, &mut trace);
        return Err(AcceptError::BadToken(why));
    }

    // THE RULE. The accept is a proof, not an acknowledgement: it signs the
    // **caller's opener nonces** (§8.1, §8.2, both `CONFIRMED` against a real
    // login capture) and quotes the story where the **caller** asked, at
    // `opener +0x14 mod 1720` — not at the position we demanded of it. Answer
    // anywhere else and a real 1.620 client hangs up on the accept with no
    // diagnosis; our own client checks the subtype byte and nothing else, so
    // two clean-room peers agree with each other while a real one refuses.
    // `impl/tests/test_accept_position.py` pins it against captured bytes.
    let accept_msg = hs::token_for(&creds.master, &ek, opener.words, opener.demanded);
    trace_hs(&mut trace, Dir::HsTx, &accept_msg);
    // `frame_token`, not `frame`: an accept keeps its own dword 0, which is
    // the first word of `E_k`. Overwrite it and the peer's twenty-byte
    // comparison is handed four bytes of counter where ciphertext should be,
    // and it hangs up with no diagnostic.
    let wire = hs::frame_token(&accept_msg).expect("a 44-byte accept is a whole number of dwords");
    stream.write_all(&wire)?;

    // The handshake's deadline dies with the handshake: a session may
    // legitimately say nothing for minutes, and a timeout part-way through a
    // §3 frame consumes bytes and leaves no findable boundary. The write
    // timeout stays, because a server thread must not be parked forever by a
    // peer that has stopped reading.
    stream.set_read_timeout(None)?;

    Ok(Accepted {
        // The counter advances by two — the challenge's and the accept's,
        // whose value `frame_token` throws away — and is handed on, so the
        // first §3 frame carries seq+3.
        conn: Conn::from_parts(stream, ek, creds.master, seq.wrapping_add(2)),
        identity: creds.identity,
        master: creds.master,
        opener,
    })
}

/// Just the first message, for a listener that must choose a key before it can
/// challenge — the DCC listener's guest-versus-SKPK decision (§8.1).
/// [`accept`] calls this; it is public so a probe can too.
pub fn read_opener(stream: &mut TcpStream, deadline: Instant) -> Result<Opener, AcceptError> {
    read_opener_with(stream, deadline, HANDSHAKE_READ_TIMEOUT)
}

/// The same, with the per-read timeout stated.
///
/// The opener is read in two goes and the second read's size comes from the
/// **version**, never from what arrived: there is no length prefix and no
/// delimiter, so a responder that trusted the byte count would be told the
/// count by the attacker. `kdx.handshake.build_opener` can be talked into a
/// 44-byte message at version `0x01100000`; sized from the version that is an
/// opener with eight bytes left in the stream, which then become the front of
/// the token read and fail verification. There is nothing to resynchronise, so
/// a failed handshake closes rather than recovers.
///
/// Both reads are bounded twice over: in size by [`OPENER_MAX`], which is a
/// fixed 292-byte buffer and not an allocation sized from the version's low
/// byte, and in time by `deadline` — checked *between* reads, so a peer that
/// dribbles a byte per window cannot extend it, and a peer that says nothing
/// at all is let go of after `per_read`.
///
/// It leaves the socket carrying whatever read timeout its last read set,
/// which near the deadline is a very short one. [`accept_with`] clears it
/// before handing the connection on; a listener that calls this on its own —
/// the §8.1 DCC case, which must see the opener before it can choose a key —
/// must set its own timeout before it reads again, or inherit a stranger's.
pub fn read_opener_with(
    stream: &mut TcpStream,
    deadline: Instant,
    per_read: Duration,
) -> Result<Opener, AcceptError> {
    // A fixed 292-byte buffer. The length that sizes this read is the
    // version's low byte — an attacker-controlled value — and `vec![0; n]`
    // from a wire value is how a server is made to allocate on command.
    let mut wire = [0u8; OPENER_MAX];
    read_exact_by(stream, &mut wire[..hs::OPENER_BASE], 0, deadline, per_read)?;

    // Deframe a *copy* to reach the version at +0x0c. `apply_keystream` is an
    // involution, so deframing these bytes here and again over the whole
    // message would re-obfuscate the first 36: keep the wire bytes and
    // deframe once, over everything.
    let (head, _) = hs::deframe(&wire[..hs::OPENER_BASE])
        .expect("36 bytes is a whole number of dwords");
    // Fail before reading the field the version asks for. `%TXP` is the only
    // inbound field worth refusing on (`conn.rs` takes the same position for
    // the initiator), and at a listening port this is a scan as often as it
    // is a bug.
    responder::check_magics(&head)?;

    let version = u32::from_be_bytes([head[12], head[13], head[14], head[15]]);
    // At most 256, so `total` is at most OPENER_MAX and the slice below is in
    // bounds for every version a u32 can hold.
    let total = hs::OPENER_BASE + opener_rest_len(version);
    if total > hs::OPENER_BASE {
        // `already = 36`, so a timeout here is reported as `Desynchronised`
        // rather than as an ordinary timeout a caller might retry into a
        // stream that no longer has a message boundary where it thinks.
        read_exact_by(
            stream,
            &mut wire[hs::OPENER_BASE..total],
            hs::OPENER_BASE,
            deadline,
            per_read,
        )?;
    }
    let (plain, _) =
        hs::deframe(&wire[..total]).expect("36 + round4(u8) is a whole number of dwords");
    Ok(parse_opener(&plain)?)
}

/// Send the blanket refusal and forget about it.
///
/// Framed with `seq + 1` — a refusal is framed normally where an accept keeps
/// its own dword 0 — and the counter advances on this path too. `OSError` is
/// swallowed exactly as `kdxsrv._refuse` swallows it: the peer may already be
/// gone.
fn refuse(stream: &mut TcpStream, role: Role, seq: u32, trace: &mut Option<&mut Trace>) {
    let msg = build_refusal(role.challenge_version());
    trace_hs(trace, Dir::HsTx, &msg);
    if let Some(wire) = hs::frame(&msg, seq.wrapping_add(1)) {
        let _ = stream.write_all(&wire);
    }
}

fn trace_hs(trace: &mut Option<&mut Trace>, dir: Dir, bytes: &[u8]) {
    if let Some(f) = trace.as_mut() {
        // Handshake messages carry no §3 header, so they have no message
        // type; `conn.rs` traces them as 0 and a trace file means the same
        // thing in both directions of the port.
        f(dir, 0, bytes);
    }
}

/// Whether an error is a socket timeout.
///
/// Both kinds matter: `std` maps a `SO_RCVTIMEO` expiry to `WouldBlock` on
/// Unix and to `TimedOut` on Windows. `conn.rs` has the same three lines and
/// keeps them private.
fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Fill `buf`, re-checking the wall-clock deadline between reads.
///
/// `kdx_net::conn::read_exact` is public precisely so a server need not write
/// this, and this returns exactly the [`ConnError`] values it does, for the
/// same reasons: `Closed { got, want }` because "closed after 12/16" and
/// "closed after 0/16" are different bugs, `Desynchronised` because a timeout
/// that arrives after bytes were consumed leaves a stream with no findable
/// boundary, and `Interrupted` retried rather than reported.
///
/// What it cannot do is the one thing a server needs: a socket timeout is per
/// *read*, so a peer sending one byte every fourteen seconds resets it
/// forever. Bounding that means re-reading the clock between iterations, and
/// there is no way to hand that to a function that owns the loop. Sizes here
/// are 36, at most 256, and 44, so a dribbling peer could otherwise hold a
/// thread for an hour on 336 bytes.
fn read_exact_by(
    stream: &mut TcpStream,
    buf: &mut [u8],
    already: usize,
    deadline: Instant,
    per_read: Duration,
) -> Result<(), ConnError> {
    let want = buf.len();
    let mut got = 0;
    while got < want {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(if already + got > 0 {
                ConnError::Desynchronised
            } else {
                ConnError::Io(io::Error::new(
                    ErrorKind::TimedOut,
                    "the handshake deadline expired",
                ))
            });
        }
        // Never zero: a zero timeout means non-blocking to a Rust socket and
        // is refused as `InvalidInput`.
        stream.set_read_timeout(Some(left.min(per_read)))?;
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(ConnError::Closed { got, want }),
            Ok(n) => got += n,
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(ref e) if is_timeout(e) && already + got > 0 => {
                return Err(ConnError::Desynchronised)
            }
            Err(e) => return Err(ConnError::Io(e)),
        }
    }
    Ok(())
}

// --- entropy ---------------------------------------------------------------

/// Random words for the challenge, from the OS where there is one.
///
/// This matters more here than it ever did for the client. Our challenge
/// nonce is what binds the peer's token, so a predictable one turns a captured
/// token into a replayable one — where an initiator's own nonces bind nothing
/// (`conn.rs`: "whether the *initiator's* nonce quality matters at all is not
/// established"). The Python uses `random.getrandbits`, a Mersenne Twister,
/// and `conn::random_u32` seeds from `RandomState`, whose `new()` increments a
/// per-thread counter by 1 per call — successive draws are *related*.
///
/// So: `/dev/urandom` through `std::fs`, which needs no crate, read a buffer
/// at a time. Where there is no such file the fallback is `conn::random_u32`
/// and [`OsRandom::degraded`] says so, because a server that quietly drops to
/// a hash of the clock should be able to say it in its log.
pub struct OsRandom {
    buf: [u8; 32],
    next: usize,
    degraded: bool,
}

impl OsRandom {
    pub fn new() -> Self {
        Self {
            buf: [0u8; 32],
            // Empty: the first draw refills.
            next: 32,
            degraded: false,
        }
    }

    /// One 32-bit word.
    pub fn next_u32(&mut self) -> u32 {
        if self.next + 4 > self.buf.len() {
            self.refill();
        }
        let mut w = [0u8; 4];
        w.copy_from_slice(&self.buf[self.next..self.next + 4]);
        self.next += 4;
        u32::from_be_bytes(w)
    }

    /// Whether the last refill fell back off the OS source.
    pub fn degraded(&self) -> bool {
        self.degraded
    }

    fn refill(&mut self) {
        self.next = 0;
        if fill_from_os(&mut self.buf) {
            self.degraded = false;
            return;
        }
        // Fill from the fallback rather than leaving the buffer stale, and
        // let the next refill try the OS again: a source that is missing on
        // this platform is retried once every eight words, which is cheap,
        // and one that failed transiently recovers by itself.
        self.degraded = true;
        for chunk in self.buf.chunks_mut(4) {
            chunk.copy_from_slice(&kdx_net::conn::random_u32().to_be_bytes());
        }
    }
}

impl Default for OsRandom {
    fn default() -> Self {
        Self::new()
    }
}

/// True if `buf` was filled from the OS.
fn fill_from_os(buf: &mut [u8]) -> bool {
    match std::fs::File::open("/dev/urandom") {
        // `read_exact` here is `std::io::Read`'s: the file is not a socket,
        // it has no timeout, and a short read from it is a real failure.
        Ok(mut f) => f.read_exact(buf).is_ok(),
        Err(_) => false,
    }
}

/// Set by whichever handshake first drew off the fallback.
static ENTROPY_WARNED: AtomicBool = AtomicBool::new(false);

/// Whether *this* caller is the one that gets to say it: true exactly once per
/// process, to whichever thread asks first.
///
/// One line per process and not per connection. A missing `/dev/urandom` is a
/// property of the host, it does not change while the daemon runs, and a line
/// per handshake would be a log flood any peer could turn on by connecting.
/// `swap` is a read-modify-write, so exactly one of any number of concurrent
/// handshakes sees `false`; `Relaxed` because the flag orders nothing but
/// itself, the same ordering [`Gate`] uses for the same reason.
fn entropy_warning_is_due() -> bool {
    !ENTROPY_WARNED.swap(true, Ordering::Relaxed)
}

/// Say, once, that the challenges this process sends are not coming from the
/// OS.
///
/// [`OsRandom`]'s own doc has always ended "a server that quietly drops to a
/// hash of the clock should be able to say it in its log", and nothing said
/// it: the flag was written, exported and — on the challenge path — never
/// read. The challenge nonce is the only freshness binding the peer's token
/// (§4.3: each side signs the other's words), so on a host with no
/// `/dev/urandom` a token captured off the wire becomes replayable, and the
/// operator had no way to know they were on such a host.
///
/// **Said, not enforced.** Refusing the connection was the other option and it
/// is the wrong one here: `/dev/urandom` is missing on a *platform*, not on a
/// connection, so refusing would turn one absent file into a server that
/// answers nobody — and it would do it silently too, since §4.4 gives every
/// refusal the same four messages and the same 44 bytes. `session.rs` already
/// refuses each *login* that reaches it, because a transfer key is a
/// credential rather than a nonce (§7.4) and a guessable one is worse than no
/// session; the responder paths that never reach a session — DCC, voice,
/// tracker (§8.1, §9.2, §7.9a) — are the ones this line is really for.
fn warn_if_entropy_degraded(rng: &OsRandom) {
    if !rng.degraded() || !entropy_warning_is_due() {
        return;
    }
    // `crate::warn` rather than a bare `eprintln!`: the operator's log is one
    // stamped line per event, and a line that does not match the others is a
    // line their tooling drops. It is the only thing this module borrows from
    // `main.rs`; the block this file marks for a move to `kdx-net` is
    // `responder`, and the entropy source and its log line stay here with the
    // socket driver.
    crate::warn(
        "/dev/urandom could not be read: this process's challenge nonces come from a hash \
         of the clock, which is guessable, so a login token captured from this server can \
         be replayed against it. Logins that reach the session layer are refused as well, \
         because a transfer key must not be guessable. Said once per process.",
    );
}

// --- admission -------------------------------------------------------------

/// A cap on handshakes running at once.
///
/// The listen loop is not this module's job, but the unbounded work is: a
/// handshake spends a thread, a socket and 30 seconds on behalf of someone
/// who has not authenticated, and both Python accept loops spawn one per
/// connection with no cap at all. Over the cap, close the socket immediately
/// without reading — a refusal is a message, and a peer we will not talk to
/// does not get one.
///
/// [`Gate::new`] is `const` so that the gate can be a `static`: a [`Slot`]
/// borrows its gate, and only a `'static` one can be moved into the thread
/// whose lifetime it is meant to bound.
///
/// ```ignore
/// static GATE: Gate = Gate::new(DEFAULT_MAX_IN_FLIGHT);
///
/// for stream in listener.incoming().flatten() {
///     match GATE.enter() {
///         // The slot moves into the thread and frees itself when the
///         // handshake ends, panic or not.
///         Some(slot) => { thread::spawn(move || { let _slot = slot; serve(stream) }); }
///         // Over the cap: close without reading. A refusal is a message,
///         // and a peer we will not talk to does not get one.
///         None => drop(stream),
///     }
/// }
/// ```
pub struct Gate {
    in_flight: AtomicUsize,
    cap: usize,
}

impl Gate {
    pub const fn new(cap: usize) -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            cap,
        }
    }

    /// A slot, or `None` if the cap is reached. The slot frees itself when it
    /// is dropped, including on a panic, so a handshake that dies cannot leak
    /// one.
    pub fn enter(&self) -> Option<Slot<'_>> {
        self.in_flight
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                if n < self.cap {
                    Some(n + 1)
                } else {
                    None
                }
            })
            .ok()
            .map(|_| Slot { gate: self })
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Relaxed)
    }

    pub fn cap(&self) -> usize {
        self.cap
    }
}

/// One in-flight handshake's place in a [`Gate`].
pub struct Slot<'a> {
    gate: &'a Gate,
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        self.gate.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

// --- tests -----------------------------------------------------------------
//
// The golden transcript below was produced by driving `kdxsrv.handshake.run`
// with a scripted peer, and every line of it reproduces from the Python. The
// Python is checked against the vendor's own binaries in both directions, so
// agreeing with it is not agreeing with ourselves.
//
// The accept's story position is checked by reading the bytes off the wire,
// never by asking our own client whether it was satisfied: our client checks
// the accept's subtype byte and nothing else, which is exactly how this rule
// stayed hidden while two clean-room peers agreed with each other.

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_net::conn::OpenerSpec;
    use kdx_proto::keyderive::master_key;
    use std::net::{Shutdown, SocketAddr, TcpListener};
    use std::sync::atomic::AtomicU32;
    use std::sync::Arc;
    use std::thread;

    const WORDS: [u32; 3] = [0x0102_0304, 0x0506_0708, 0x090a_0b0c];
    const NONCE: [u8; NONCE_LEN] = [
        0xaa, 0xbb, 0x03, 0xa2, 0x52, 0x7f, 0x90, 0xf2, 0xde, 0xad, 0xbe, 0xef,
    ];
    const SEQ: u32 = 0x9988_7766;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn admin() -> [u8; MASTER_LEN] {
        master_key(b"adminpass")
    }

    // -- the golden transcript ----------------------------------------------

    #[test]
    fn the_opener_of_the_golden_transcript_parses() {
        let framed = hex(
            "313d44d4472e8a70e1bea8e088fc21ed13d88c4827b1630d4b60088996c15b8d\
             318609811a7e22e19834e788",
        );
        let (plain, _) = hs::deframe(&framed).expect("44 bytes");
        // Framed with the peer's own counter; the responder ignores dword 0.
        assert_eq!(hexs(&plain[4..]), "25545850254b445801100005000000000000020504030201080706050c0b0a0961646d696e000000");
        let op = parse_opener(&plain).expect("a login opener");
        assert_eq!(op.version, 0x0110_0005);
        assert_eq!(op.field20, 0x0000_0205);
        assert_eq!(op.words, WORDS);
        assert_eq!(op.name_len, 5);
        assert_eq!(op.field_len, 8);
        assert_eq!(op.login, b"admin");
        assert_eq!(op.shape, OpenerShape::Login);
        assert_eq!(op.demanded, 517);
    }

    #[test]
    fn the_challenge_of_the_golden_transcript() {
        assert_eq!(
            nonce_words(&NONCE),
            [0xa203_bbaa, 0xf290_7f52, 0xefbe_adde]
        );
        let ch = build_challenge(SERVER_CHALLENGE_VERSION, &NONCE, hs::STORY_POS_MAX);
        assert_eq!(
            hexs(&ch),
            "0000000025545850254b44580120000000000000000006b7aabb03a2527f90f2deadbeef"
        );
        // 0x6b7 = 1719 at +0x14, whose low half is the u16be at +0x16 the
        // vendor client reads.
        assert_eq!(u16::from_be_bytes([ch[22], ch[23]]), 1719);
        let wire = hs::frame(&ch, SEQ).expect("36 bytes");
        assert_eq!(
            hexs(&wire),
            "b99700f6567a1234c3179918cd9a02f899744e6832e8e3ffcf6910aa99dbfe7a49e49b67"
        );
        let (back, seq) = hs::deframe(&wire).expect("36 bytes");
        assert_eq!(seq, SEQ);
        assert_eq!(
            hexs(&back),
            "b99700f625545850254b44580120000000000000000006b7aabb03a2527f90f2deadbeef"
        );
    }

    #[test]
    fn the_token_of_the_golden_transcript_verifies() {
        let master = admin();
        assert_eq!(
            hexs(&master),
            "74913f5cd5f61ec0bcfdb775414c2fb3d161b62074913f5cd5f61ec022feae01"
        );
        let ek = expand(&master);
        let token = hex(
            "14f1b2cd2577276af24c1c3d3d8656bff3ac88a468a52e259083000854a0183e\
             9003000c4e80002010000000",
        );
        // [20:40] = STORY[1719:1739], the last legal position.
        assert_eq!(
            hexs(&token[20..40]),
            "68a52e259083000854a0183e9003000c4e800020"
        );
        assert_eq!(
            verify_token(&token, &master, &ek, nonce_words(&NONCE), 1719),
            Ok(())
        );
        assert_eq!(check_token_subtype(&token), Ok(()));
    }

    #[test]
    fn the_accept_of_the_golden_transcript() {
        let master = admin();
        let ek = expand(&master);
        // The caller's opener nonces, at the position the caller demanded.
        let accept = hs::token_for(&master, &ek, WORDS, demanded_pos(0x0000_0205));
        assert_eq!(
            hexs(&accept),
            "59742b63b7d212180c3af860160732dc0b981cff7275707465642e20224d7920\
             62757a7a6572277310000000"
        );
        // `rupted. "My buzzer's` — STORY[517:537].
        assert_eq!(&accept[20..40], &hs::story_slice(517));
        let wire = hs::frame_token(&accept).expect("44 bytes");
        assert_eq!(
            hexs(&wire),
            "59742b63053a8d2669eb7e94dda464bc9cdee9c75cfb429c387880689874dc28\
             1606e8f28d954afbc1cf2388"
        );
        // Dword 0 is kept, because it is the first word of E_k.
        assert_eq!(wire[0..4], accept[0..4]);
    }

    #[test]
    fn the_refusal_of_the_golden_transcript() {
        let msg = build_refusal(SERVER_CHALLENGE_VERSION);
        assert_eq!(
            hexs(&msg),
            "0000000025545850254b445801200000000000000000000000000000000000000000000000000000\
             01000000"
        );
        let wire = hs::frame(&msg, SEQ.wrapping_add(1)).expect("44 bytes");
        assert_eq!(
            hexs(&wire),
            "b99700f7567a1236c317991ccd9a030099744e7832e8e56865d21348cba46f08\
             974926882e9295885c257388"
        );
        assert_eq!(msg[40], hs::SUBTYPE_REFUSED);
    }

    // -- the opener, parsed -------------------------------------------------

    #[test]
    fn every_opener_shape_is_told_apart_by_its_version_and_its_field() {
        let cases: [(&str, OpenerShape, &[u8], usize); 7] = [
            (
                // login "admin": 44 bytes, version 0x01100005, field20 0x205
                "0000000025545850254b445801100005000000000000020504030201080706050c0b0a0961646d696e000000",
                OpenerShape::Login,
                b"admin",
                517,
            ),
            (
                // "abcd" fills its field exactly and carries no terminator
                "0000000025545850254b445801100004000000000000020504030201080706050c0b0a0961626364",
                OpenerShape::Login,
                b"abcd",
                517,
            ),
            (
                // 31 characters, the longest a real server accepts
                "0000000025545850254b44580110001f000000000000020504030201080706050c0b0a0961626364656667686\
                 96a6b6c6d6e6f707172737475767778797a41424344450000",
                OpenerShape::Login,
                b"abcdefghijklmnopqrstuvwxyzABCDE",
                517,
            ),
            (
                // DCC or tracker: 36 bytes, no login field at all
                "0000000025545850254b445801100000000000000000020504030201080706050c0b0a09",
                OpenerShape::NoLogin,
                b"",
                517,
            ),
            (
                // transfer, user 975: the id straddles offsets 39-40
                "0000000025545850254b445801100005000000000000033204030201080706050c0b0a0900000003cf000000",
                OpenerShape::Transfer { user_id: 975 },
                b"",
                818,
            ),
            (
                // transfer, user 1: the byte order every id below 256 hides
                "0000000025545850254b445801100005000000000000033204030201080706050c0b0a090000000001000000",
                OpenerShape::Transfer { user_id: 1 },
                b"",
                818,
            ),
            (
                // voice: the same 44 bytes with an empty id field
                "0000000025545850254b445801100005000000000000020104030201080706050c0b0a090000000000000000",
                OpenerShape::Voice,
                b"",
                513,
            ),
        ];
        for (plain, shape, login, demanded) in cases {
            let plain = hex(&plain.replace([' ', '\n'], ""));
            let op = parse_opener(&plain).expect("a well-formed opener");
            assert_eq!(op.shape, shape, "{}", hexs(&plain));
            assert_eq!(op.login, login, "{}", hexs(&plain));
            assert_eq!(op.demanded, demanded, "{}", hexs(&plain));
            assert_eq!(op.words, WORDS);
            assert_eq!(op.raw, plain);
        }
    }

    #[test]
    fn a_transfer_opener_is_recognised_by_the_nul_and_not_by_its_length() {
        // Version 0x01100005 nominally names a five-character login, and
        // `plain[36..41]` for user 975 is `00 00 00 03 cf`. Read raw that is
        // a login; truncated at the NUL it is the empty name that identifies
        // a transfer link (§7.4).
        let plain = hex("0000000025545850254b445801100005000000000000033204030201080706050c0b0a0900000003cf000000");
        let op = parse_opener(&plain).expect("a transfer opener");
        assert_eq!(op.name_len, 5);
        assert_eq!(&plain[36..41], &hex("00000003cf")[..]);
        assert!(op.login.is_empty());
        assert_eq!(op.shape, OpenerShape::Transfer { user_id: 975 });
    }

    #[test]
    fn opener_field_len_agrees_with_the_senders_rule() {
        // The responder's rule is the sender's without the `max(4, …)` floor,
        // and the floor is the whole difference: at a zero-length name the
        // sender would never build a field and the responder must not wait
        // for one.
        for n in 1..=255usize {
            assert_eq!(
                opener_field_len(hs::opener_version(n)),
                hs::login_field_len(n),
                "name of {n} bytes"
            );
        }
        assert_eq!(opener_field_len(hs::VERSION_NO_LOGIN), 0);
        assert_eq!(hs::login_field_len(0), 4);
        assert_eq!(opener_field_len(hs::VERSION_FIELD8), 8);
        assert_eq!(opener_rest_len(0xFFFF_FFFF), 256);
        assert_eq!(hs::OPENER_BASE + opener_field_len(0xFFFF_FFFF), OPENER_MAX);
    }

    #[test]
    fn a_demanded_position_is_always_answerable() {
        assert_eq!(STORY_POSITIONS, 1720);
        assert_eq!(hs::STORY_POS_MAX, 1719);
        assert_eq!(demanded_pos(0), 0);
        assert_eq!(demanded_pos(1719), 1719);
        assert_eq!(demanded_pos(1720), 0);
        assert_eq!(demanded_pos(0xFFFF_FFFF), (0xFFFF_FFFFu32 % 1720) as usize);
        // Every value of the field, including the ones no honest peer sends,
        // has twenty real story bytes behind it.
        for f in [0u32, 1, 1719, 1720, 1725, 0x0205, 0x0332, u32::MAX] {
            let p = demanded_pos(f);
            assert!(p <= hs::STORY_POS_MAX);
            assert_eq!(hs::story_slice(p).to_vec(), hs::STORY[p..p + 20].to_vec());
        }
    }

    #[test]
    fn a_short_or_alien_opener_is_refused_and_never_panics() {
        assert!(matches!(
            parse_opener(&[]),
            Err(OpenerError::ShortOpener { got: 0, want: 36 })
        ));
        assert!(matches!(
            parse_opener(&[0u8; 35]),
            Err(OpenerError::ShortOpener { got: 35, want: 36 })
        ));
        // %TXP intact, %KDX corrupted: the error names the bytes that failed.
        let mut plain =
            hex("0000000025545850254b445801100000000000000000020504030201080706050c0b0a09");
        plain[8] = b'X';
        match parse_opener(&plain) {
            // The bytes reported are the ones that failed, at +8, not the
            // intact %TXP at +4.
            Err(OpenerError::NotKdx(m)) => assert_eq!(&m, b"XKDX"),
            other => panic!("{other:?}"),
        }
        // A version that declares a field the message does not reach.
        let mut plain =
            hex("0000000025545850254b445801100000000000000000020504030201080706050c0b0a09");
        plain[15] = 0xFF;
        assert!(matches!(
            parse_opener(&plain),
            Err(OpenerError::ShortOpener {
                got: 36,
                want: 292
            })
        ));
    }

    // -- the challenge nonce ------------------------------------------------

    #[test]
    fn the_nonce_carries_the_tag_and_tracks_the_peers_clock() {
        // The peer's word 1 read BIG-endian, which is the reading in which
        // two ends are "a few hundred apart" (§4.1a).
        let peer = [0x0000_0000u32, 0x24_93_7f_52, 0];
        let n = build_nonce(peer, 0xaabb, 0, 0xdead_beef);
        assert_eq!(&n[0..2], &[0xaa, 0xbb]);
        assert_eq!(&n[2..4], &NONCE_TAG);
        assert_eq!(hexs(&n[4..8]), "527f9324");
        // A negative skew wraps rather than panicking.
        let n = build_nonce([0, 0, 0], 0, -1, 0);
        assert_eq!(hexs(&n[4..8]), "ffffffff");
        let n = build_nonce(peer, 0, -1500, 0);
        assert_eq!(
            u32::from_be_bytes([n[4], n[5], n[6], n[7]]),
            0x527f_9324u32.wrapping_sub(1500)
        );
    }

    #[test]
    fn the_nonce_source_is_a_parameter() {
        let draws = [0xffff_aaaa, 3000, 0x1234_5678];
        let mut i = 0;
        let n = challenge_nonce(WORDS, &mut || {
            let v = draws[i];
            i += 1;
            v
        });
        assert_eq!(i, 3);
        assert_eq!(&n[0..2], &[0xaa, 0xaa]);
        assert_eq!(&n[2..4], &NONCE_TAG);
        // 3000 % 3001 - 1500 = +1500, the top of the window.
        let theirs = WORDS[1].swap_bytes();
        assert_eq!(
            u32::from_be_bytes([n[4], n[5], n[6], n[7]]),
            theirs.wrapping_add(1500)
        );
        assert_eq!(hexs(&n[8..12]), "12345678");
        // And the skew stays inside the window for every draw.
        for r in [0u32, 1, 1500, 3000, 3001, u32::MAX] {
            let n = challenge_nonce(WORDS, &mut || r);
            let got = u32::from_be_bytes([n[4], n[5], n[6], n[7]]);
            let d = got.wrapping_sub(WORDS[1].swap_bytes()) as i32;
            assert!(
                d.unsigned_abs() <= NONCE_CLOCK_SKEW as u32,
                "skew {d} from draw {r}"
            );
        }
    }

    #[test]
    fn the_entropy_warning_is_said_once_and_not_once_per_connection() {
        // A healthy source is asked *first* — `warn_if_entropy_degraded` reads
        // `degraded()` before it touches the flag — so the socket tests in this
        // file cannot spend the one line on a host that has /dev/urandom.
        let healthy = OsRandom {
            buf: [0u8; 32],
            next: 32,
            degraded: false,
        };
        warn_if_entropy_degraded(&healthy);

        // Whether *this* call is the one that gets to speak depends on the
        // host: on a machine with no /dev/urandom a handshake above will
        // already have claimed it. Only the second answer is worth asserting,
        // and it is `false` either way — which is the property that matters,
        // because a line per connection is a log flood any peer could switch on
        // by connecting.
        let _first = entropy_warning_is_due();
        assert!(
            !entropy_warning_is_due(),
            "the degraded-entropy line is said once per process, not per peer"
        );
    }

    #[test]
    fn the_os_random_source_produces_different_words() {
        let mut r = OsRandom::new();
        let a: Vec<u32> = (0..16).map(|_| r.next_u32()).collect();
        let mut b = OsRandom::new();
        let b: Vec<u32> = (0..16).map(|_| b.next_u32()).collect();
        assert_ne!(a, b);
        assert!(a.windows(2).any(|w| w[0] != w[1]));
    }

    // -- verifying a token --------------------------------------------------

    #[test]
    fn a_token_is_rejected_for_the_key_the_story_and_the_length() {
        let master = admin();
        let ek = expand(&master);
        let words = nonce_words(&NONCE);
        let good = hs::token_for(&master, &ek, words, 1719);
        assert_eq!(verify_token(&good, &master, &ek, words, 1719), Ok(()));

        // Wrong password.
        let other = master_key(b"secondpass");
        assert_eq!(
            verify_token(&good, &other, &expand(&other), words, 1719),
            Err(TokenReject::KeyMismatch)
        );
        // Right key, a position we did not ask for.
        assert_eq!(
            verify_token(&good, &master, &ek, words, 1718),
            Err(TokenReject::StoryMismatch)
        );
        // Right key, no story slice at all — what our own responders used to
        // send, and what `DCCServer._finish` still does not check.
        let mut empty = good;
        empty[20..40].fill(0);
        assert_eq!(
            verify_token(&empty, &master, &ek, words, 1719),
            Err(TokenReject::StoryMismatch)
        );
        assert_eq!(
            verify_token(&good[..43], &master, &ek, words, 1719),
            Err(TokenReject::BadLength(43))
        );
        assert_eq!(
            verify_token(&[], &master, &ek, words, 1719),
            Err(TokenReject::BadLength(0))
        );
        // The subtype is parsed and deliberately not gated on.
        let mut wrong = good;
        wrong[40] = 0x01;
        assert_eq!(verify_token(&wrong, &master, &ek, words, 1719), Ok(()));
        assert_eq!(
            check_token_subtype(&wrong),
            Err(TokenReject::BadSubtype(0x01))
        );
    }

    // -- a scripted peer ----------------------------------------------------

    /// The initiator half, driven by hand.
    ///
    /// Our own client would do, and one test below uses it — but it checks
    /// the accept's subtype byte and nothing else, so it cannot see the rule
    /// this module exists to get right. These tests read the bytes.
    struct Peer {
        stream: TcpStream,
        /// The counter the responder framed its challenge with.
        challenge_seq: u32,
    }

    impl Peer {
        fn dial(addr: SocketAddr) -> Peer {
            Peer {
                stream: TcpStream::connect(addr).expect("loopback connect"),
                challenge_seq: 0,
            }
        }

        fn send(&mut self, bytes: &[u8]) {
            self.stream.write_all(bytes).expect("write");
        }

        fn send_opener(&mut self, plain: &[u8]) {
            let wire = hs::frame(plain, 0x1122_3344).expect("framable");
            self.send(&wire);
        }

        fn read_challenge(&mut self) -> hs::Challenge {
            let mut raw = [0u8; hs::CHALLENGE_LEN];
            self.stream.read_exact(&mut raw).expect("a challenge");
            let (plain, seq) = hs::deframe(&raw).expect("36 bytes");
            self.challenge_seq = seq;
            hs::parse_challenge(&plain).expect("a challenge")
        }

        fn send_token(&mut self, master: &[u8; MASTER_LEN], ch: &hs::Challenge, pos: usize) {
            let tok = hs::token_for(master, &expand(master), ch.words, pos);
            self.send(&hs::frame_token(&tok).expect("44 bytes"));
        }

        /// The fourth message, deframed. `None` if the responder hung up.
        fn read_reply(&mut self) -> Option<Vec<u8>> {
            let mut raw = [0u8; hs::TOKEN_LEN];
            self.stream.read_exact(&mut raw).ok()?;
            Some(hs::deframe(&raw).expect("44 bytes").0)
        }
    }

    /// One hostile peer's half of a handshake.
    type Script = Box<dyn FnOnce(&mut Peer) + Send>;

    fn listener() -> (TcpListener, SocketAddr) {
        let l = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let a = l.local_addr().expect("the bound address");
        (l, a)
    }

    /// Short bounds, so a test that means to hang does not take 30 seconds.
    fn quick() -> Limits {
        Limits {
            read_timeout: Duration::from_millis(250),
            deadline: Duration::from_millis(1500),
        }
    }

    fn admin_lookup(opener: &Opener) -> Option<Credentials> {
        if same_login(&opener.login, b"admin") {
            Some(Credentials::account(admin(), "admin"))
        } else {
            None
        }
    }

    fn login_opener(name: &[u8], field20: u32) -> Vec<u8> {
        hs::build_opener_raw(
            name,
            WORDS,
            hs::opener_version(name.len()),
            field20,
            hs::login_field_len(name.len()),
            None,
        )
        .expect("a login opener")
    }

    // -- the rule that matters ----------------------------------------------

    #[test]
    fn the_accept_quotes_the_story_where_the_caller_asked() {
        // Ported from `impl/tests/test_accept_position.py`'s second half. The
        // outcome is not the assertion: the *bytes* are, because our own
        // client would accept any of these.
        for field20 in [0x0000_0205u32, 0, 1719, 1720, 0xFFFF_FFFF] {
            let (l, addr) = listener();
            let peer = thread::spawn(move || {
                let mut p = Peer::dial(addr);
                p.send_opener(&login_opener(b"admin", field20));
                let ch = p.read_challenge();
                p.send_token(&admin(), &ch, usize::from(ch.story_pos));
                (p.read_reply(), ch)
            });
            let (stream, _) = l.accept().expect("accept");
            let got = accept_with(stream, Role::Server, &admin_lookup, None, quick())
                .expect("a good login");
            let (reply, ch) = peer.join().expect("the peer thread");
            let reply = reply.expect("an accept");

            let want = demanded_pos(field20);
            assert_eq!(
                hexs(&reply[20..40]),
                hexs(&hs::story_slice(want)),
                "field20 {field20:#x} -> position {want}"
            );
            assert_eq!(reply[40], hs::SUBTYPE_TOKEN);
            // And the proof signs the caller's opener nonces, not ours.
            let master = admin();
            let mine = hs::token_for(&master, &expand(&master), WORDS, want);
            assert_eq!(hexs(&reply[0..20]), hexs(&mine[0..20]));
            assert_ne!(ch.words, WORDS, "the challenge nonces are our own");
            assert_eq!(got.opener.demanded, want);
        }
    }

    #[test]
    fn the_counter_carries_on_into_the_frames() {
        let (l, addr) = listener();
        let seen = Arc::new(AtomicU32::new(0));
        let peer_seen = Arc::clone(&seen);
        let peer = thread::spawn(move || {
            let mut p = Peer::dial(addr);
            p.send_opener(&login_opener(b"admin", 0x205));
            let ch = p.read_challenge();
            p.send_token(&admin(), &ch, usize::from(ch.story_pos));
            p.read_reply().expect("an accept");
            peer_seen.store(p.challenge_seq, Ordering::Relaxed);
            // Read one §3 frame as a client would.
            let master = admin();
            let mut c = Conn::from_parts(p.stream, expand(&master), master, 0);
            let (hdr, payload) = c.read_frame().expect("one frame");
            (hdr.field0, hdr.msgtype, payload)
        });
        let (stream, _) = l.accept().expect("accept");
        let mut got =
            accept_with(stream, Role::Server, &admin_lookup, None, quick()).expect("a good login");
        // Read before sending: `send_message` pre-increments.
        let left_behind = got.conn.seq();
        got.conn.send_message(105, b"hello").expect("send");
        let (field0, msgtype, payload) = peer.join().expect("the peer thread");
        let challenge_seq = seen.load(Ordering::Relaxed);
        // §3.3's convention, unchanged from the initiator's: the challenge is
        // S, the accept S+1, the first application frame S+3 — because
        // `next_seq` pre-increments and the handshake leaves S+2 behind.
        assert_eq!(left_behind, challenge_seq.wrapping_add(2));
        assert_eq!(field0, challenge_seq.wrapping_add(3));
        assert_eq!((msgtype, payload), (105, b"hello".to_vec()));
    }

    // -- the four shapes, end to end ----------------------------------------

    #[test]
    fn our_own_client_logs_in_over_the_loopback() {
        let (l, addr) = listener();
        let client = thread::spawn(move || {
            Conn::connect_with(
                "127.0.0.1",
                addr.port(),
                &admin(),
                &OpenerSpec::login("admin"),
            )
            .map(|c| c.seq())
        });
        let (stream, _) = l.accept().expect("accept");
        let got = accept_with(stream, Role::Server, &admin_lookup, None, quick()).expect("a login");
        let client_seq = client.join().expect("the client thread").expect("a login");
        assert_eq!(got.identity, Identity::Account { login: "admin".into() });
        assert_eq!(got.opener.login, b"admin");
        // The client's own counter is its own; only ours is asserted above.
        assert!(client_seq != 0 || got.conn.seq() != 0);
    }

    #[test]
    fn the_other_three_shapes_reach_the_lookup_with_what_they_need() {
        let skpk = [0x5Au8; MASTER_LEN];
        let lookup = move |o: &Opener| -> Option<Credentials> {
            match o.shape {
                // §8.1: a DCC or tracker link is keyed with the guest key.
                OpenerShape::NoLogin => Some(Credentials::guest()),
                // §7.4: the id selects the session whose transfer key we
                // check against. The key is what authenticates; the id is
                // not a credential.
                OpenerShape::Transfer { user_id: 975 } => {
                    Some(Credentials::transfer(master_key(b"pw"), 975))
                }
                // §9.2: keyed with the SKPK we issued that peer.
                OpenerShape::Voice => Some(Credentials::voice(skpk)),
                _ => None,
            }
        };
        let cases: [(OpenerSpec<'_>, [u8; MASTER_LEN], Identity, Role); 3] = [
            (
                OpenerSpec::dcc(),
                GUEST_KEY,
                Identity::Guest,
                Role::Peer,
            ),
            (
                OpenerSpec::transfer(975),
                master_key(b"pw"),
                Identity::Transfer { user_id: 975 },
                Role::Server,
            ),
            (OpenerSpec::voice(), skpk, Identity::Voice, Role::Peer),
        ];
        for (spec, master, identity, role) in cases {
            let (l, addr) = listener();
            let spec_owned = spec.clone();
            let client = thread::spawn(move || {
                Conn::connect_with("127.0.0.1", addr.port(), &master, &spec_owned).is_ok()
            });
            let (stream, _) = l.accept().expect("accept");
            let got = accept_with(stream, role, &lookup, None, quick())
                .unwrap_or_else(|e| panic!("{identity:?}: {e}"));
            assert_eq!(got.identity, identity);
            assert!(client.join().expect("the client thread"));
        }
    }

    // -- refusals -----------------------------------------------------------

    /// Drive one hostile or refused handshake and return what came back.
    fn run_peer<F>(script: F, lookup: &dyn KeyLookup, role: Role) -> (Result<Accepted, AcceptError>, Option<Vec<u8>>)
    where
        F: FnOnce(&mut Peer) + Send + 'static,
    {
        let (l, addr) = listener();
        let peer = thread::spawn(move || {
            let mut p = Peer::dial(addr);
            script(&mut p);
            p.read_reply()
        });
        let (stream, _) = l.accept().expect("accept");
        let got = accept_with(stream, role, lookup, None, quick());
        let reply = peer.join().expect("the peer thread");
        (got, reply)
    }

    #[test]
    fn an_unknown_account_still_gets_a_challenge_and_a_refusal() {
        // §4.4 and §7.4: the challenge goes out and the token is read even
        // when there is no key, so an early disconnect cannot be used to
        // enumerate accounts. This is fidelity as well as hygiene.
        let (got, reply) = run_peer(
            |p| {
                p.send_opener(&login_opener(b"nobody", 0x205));
                let ch = p.read_challenge();
                p.send_token(&master_key(b"whatever"), &ch, usize::from(ch.story_pos));
            },
            &admin_lookup,
            Role::Server,
        );
        assert!(matches!(got, Err(AcceptError::NoKey { .. })), "{got:?}");
        let reply = reply.expect("a refusal");
        assert_eq!(reply[40], hs::SUBTYPE_REFUSED);
        assert_eq!(&reply[4..12], b"%TXP%KDX");
    }

    #[test]
    fn a_wrong_password_is_the_same_forty_four_bytes() {
        let (got, reply) = run_peer(
            |p| {
                p.send_opener(&login_opener(b"admin", 0x205));
                let ch = p.read_challenge();
                p.send_token(&master_key(b"wrong"), &ch, usize::from(ch.story_pos));
            },
            &admin_lookup,
            Role::Server,
        );
        assert!(
            matches!(got, Err(AcceptError::BadToken(TokenReject::KeyMismatch))),
            "{got:?}"
        );
        assert_eq!(reply.expect("a refusal")[40], hs::SUBTYPE_REFUSED);
    }

    #[test]
    fn a_token_that_answers_the_wrong_story_position_is_refused() {
        let (got, reply) = run_peer(
            |p| {
                p.send_opener(&login_opener(b"admin", 0x205));
                let ch = p.read_challenge();
                // The right key, twenty bytes of the blob from somewhere
                // else. `DCCServer._finish` accepts this.
                let elsewhere = (usize::from(ch.story_pos) + 7) % STORY_POSITIONS;
                p.send_token(&admin(), &ch, elsewhere);
            },
            &admin_lookup,
            Role::Server,
        );
        assert!(
            matches!(got, Err(AcceptError::BadToken(TokenReject::StoryMismatch))),
            "{got:?}"
        );
        assert_eq!(reply.expect("a refusal")[40], hs::SUBTYPE_REFUSED);
    }

    #[test]
    fn a_login_outside_the_window_is_refused_the_way_the_vendor_refuses_it() {
        // §4.1a: 32 and longer are refused *even for accounts the server
        // created*, and 1-2 at any field size. The refusal arrives after the
        // challenge and the token, like every other one.
        for name in [b"ab".to_vec(), vec![b'x'; 32]] {
            let n = name.len();
            let lookup = move |o: &Opener| -> Option<Credentials> {
                // A store that holds the account anyway, so the refusal can
                // only come from the length rule.
                Some(Credentials::account(admin(), o.login_lossy()))
            };
            let opener = login_opener(&name, 0x205);
            let (got, reply) = run_peer(
                move |p| {
                    p.send_opener(&opener);
                    let ch = p.read_challenge();
                    p.send_token(&admin(), &ch, usize::from(ch.story_pos));
                },
                &lookup,
                Role::Server,
            );
            assert!(
                matches!(got, Err(AcceptError::LoginOutOfRange(got_n)) if got_n == n),
                "{n}: {got:?}"
            );
            assert_eq!(reply.expect("a refusal")[40], hs::SUBTYPE_REFUSED);
        }
    }

    #[test]
    fn a_transfer_opener_with_no_owner_is_refused_like_everything_else() {
        // §7.4: id 0, and an id with no live session, are both refused — and
        // neither may distinguish itself from a wrong key. Id 0 is not even a
        // transfer shape: an all-zero field is a voice opener (§9.2).
        for (id, shape) in [
            (0u32, OpenerShape::Voice),
            (4242, OpenerShape::Transfer { user_id: 4242 }),
        ] {
            let opener = hs::build_opener_raw(
                b"",
                WORDS,
                hs::VERSION_FIELD8,
                hs::FIELD20_TRANSFER,
                8,
                if id == 0 { None } else { Some(id) },
            )
            .expect("a transfer opener");
            let lookup = |o: &Opener| -> Option<Credentials> {
                match o.shape {
                    OpenerShape::Transfer { user_id: 975 } => {
                        Some(Credentials::transfer(master_key(b"pw"), 975))
                    }
                    _ => None,
                }
            };
            let (got, reply) = run_peer(
                move |p| {
                    p.send_opener(&opener);
                    let ch = p.read_challenge();
                    p.send_token(&master_key(b"pw"), &ch, usize::from(ch.story_pos));
                },
                &lookup,
                Role::Server,
            );
            match got {
                Err(AcceptError::NoKey { shape: got_shape, .. }) => {
                    assert_eq!(got_shape, shape, "id {id}")
                }
                other => panic!("id {id}: {other:?}"),
            }
            assert_eq!(reply.expect("a refusal")[40], hs::SUBTYPE_REFUSED);
        }
    }

    // -- hostile input ------------------------------------------------------

    #[test]
    fn nothing_a_peer_can_send_makes_the_responder_panic() {
        let dcc_body =
            hs::build_opener_raw(b"", WORDS, hs::VERSION_NO_LOGIN, 0x205, 0, None).expect("dcc");
        let mut not_kdx = login_opener(b"admin", 0x205);
        not_kdx[4] = b'H';

        let cases: Vec<(&str, Script)> = vec![
            (
                "connect and close",
                Box::new(|p: &mut Peer| {
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
            (
                "35 bytes then close",
                Box::new(|p: &mut Peer| {
                    let wire = hs::frame(&login_opener(b"admin", 0x205), 1).expect("framable");
                    p.send(&wire[..35]);
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
            (
                "a 256-byte field with four bytes behind it",
                Box::new(|p: &mut Peer| {
                    // version 0x011000ff: 256 more bytes are declared and 4
                    // arrive. The read is bounded by the version, not by the
                    // peer's generosity.
                    let mut plain = login_opener(b"admin", 0x205);
                    plain[15] = 0xFF;
                    let wire = hs::frame(&plain, 1).expect("framable");
                    p.send(&wire[..40]);
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
            (
                "a 44-byte body at version 0x01100000",
                Box::new(move |p: &mut Peer| {
                    // §5.7: `build_opener(marker=…)` without a version builds
                    // exactly this. Sized from the version it is a 36-byte
                    // opener with 8 bytes left over, which then become the
                    // front of the token read.
                    let mut plain = dcc_body.clone();
                    plain.extend_from_slice(&[0u8; 8]);
                    p.send(&hs::frame(&plain, 1).expect("framable"));
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
            (
                "%TXP corrupted",
                Box::new(move |p: &mut Peer| {
                    p.send_opener(&not_kdx);
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
            (
                "a 43-byte token",
                Box::new(|p: &mut Peer| {
                    p.send_opener(&login_opener(b"admin", 0x205));
                    let ch = p.read_challenge();
                    let tok = hs::token_for(
                        &admin(),
                        &expand(&admin()),
                        ch.words,
                        usize::from(ch.story_pos),
                    );
                    let wire = hs::frame_token(&tok).expect("44 bytes");
                    p.send(&wire[..43]);
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
            (
                "44 bytes of zeros for a token",
                Box::new(|p: &mut Peer| {
                    p.send_opener(&login_opener(b"admin", 0x205));
                    p.read_challenge();
                    p.send(&[0u8; 44]);
                }),
            ),
            (
                "an opener framed as a token",
                Box::new(|p: &mut Peer| {
                    // Dword 0 kept, so the keystream is seeded from a word
                    // the responder has no reason to expect.
                    let plain = login_opener(b"admin", 0x205);
                    p.send(&hs::frame_token(&plain).expect("framable"));
                    p.stream.shutdown(Shutdown::Both).expect("shutdown");
                }),
            ),
        ];

        for (what, script) in cases {
            let (got, _) = run_peer(script, &admin_lookup, Role::Server);
            assert!(got.is_err(), "{what} was accepted");
            // Every one of them has something to say.
            let msg = got.expect_err("an error").to_string();
            assert!(!msg.is_empty(), "{what} produced an empty diagnosis");
        }
    }

    #[test]
    fn a_dribbling_peer_is_stopped_by_the_deadline() {
        // A socket timeout cannot do this: the peer sends a byte inside every
        // per-read window, so only the wall clock ends it.
        let (l, addr) = listener();
        let limits = Limits {
            read_timeout: Duration::from_millis(200),
            deadline: Duration::from_millis(500),
        };
        let peer = thread::spawn(move || {
            let mut p = Peer::dial(addr);
            let wire = hs::frame(&login_opener(b"admin", 0x205), 1).expect("framable");
            for b in wire.iter() {
                if p.stream.write_all(&[*b]).is_err() {
                    return;
                }
                thread::sleep(Duration::from_millis(80));
            }
        });
        let (stream, _) = l.accept().expect("accept");
        let started = Instant::now();
        let got = accept_with(stream, Role::Server, &admin_lookup, None, limits);
        let took = started.elapsed();
        assert!(
            matches!(got, Err(AcceptError::Conn(ConnError::Desynchronised))),
            "{got:?}"
        );
        assert!(took < Duration::from_secs(3), "took {took:?}");
        let _ = peer.join();
    }

    #[test]
    fn a_peer_that_says_nothing_is_let_go_of() {
        // The other half of the dribbling test: a peer that connects, holds the
        // socket open and never speaks. This one is ended by the *per-read*
        // timeout rather than by the deadline, which is why the deadline here
        // is a long one — it proves the read is bounded on its own, and that a
        // thread-per-connection listener cannot be pinned by an open socket
        // with nothing on it.
        let (l, addr) = listener();
        let limits = Limits {
            read_timeout: Duration::from_millis(200),
            deadline: Duration::from_secs(30),
        };
        let peer = thread::spawn(move || {
            let p = Peer::dial(addr);
            // Held open and silent. Dropping it at once would be an EOF, which
            // is the case the next test covers.
            thread::sleep(Duration::from_millis(900));
            drop(p);
        });
        let (stream, _) = l.accept().expect("accept");
        let started = Instant::now();
        let got = accept_with(stream, Role::Server, &admin_lookup, None, limits);
        let took = started.elapsed();
        match got {
            Err(AcceptError::Conn(ConnError::Io(ref e))) => {
                assert!(is_timeout(e), "expected a timeout, got {e:?}")
            }
            other => panic!("expected a read timeout, got {other:?}"),
        }
        // Well inside the 30-second deadline: the per-read bound ended it.
        assert!(took < Duration::from_secs(5), "took {took:?}");
        let _ = peer.join();
    }

    #[test]
    fn a_peer_that_hangs_up_says_how_far_it_got() {
        let (got, _) = run_peer(
            |p: &mut Peer| {
                p.stream.shutdown(Shutdown::Both).expect("shutdown");
            },
            &admin_lookup,
            Role::Server,
        );
        assert!(
            matches!(
                got,
                Err(AcceptError::Conn(ConnError::Closed { got: 0, want: 36 }))
            ),
            "{got:?}"
        );
    }

    #[test]
    fn read_opener_can_be_used_on_its_own() {
        // What a DCC listener needs: the opener, before any key is chosen
        // (§8.1 — the guest-versus-SKPK decision is made from the shape).
        let (l, addr) = listener();
        let peer = thread::spawn(move || {
            let mut p = Peer::dial(addr);
            p.send_opener(&hs::build_opener_raw(
                b"",
                WORDS,
                hs::VERSION_FIELD8,
                hs::FIELD20_VOICE,
                8,
                None,
            )
            .expect("a voice opener"));
            thread::sleep(Duration::from_millis(50));
        });
        let (mut stream, _) = l.accept().expect("accept");
        let deadline = Instant::now() + Duration::from_secs(2);
        let op = read_opener(&mut stream, deadline).expect("an opener");
        assert_eq!(op.shape, OpenerShape::Voice);
        assert_eq!(op.field20, hs::FIELD20_VOICE);
        assert_eq!(op.demanded, 513);
        let _ = peer.join();
    }

    // -- admission ----------------------------------------------------------

    #[test]
    fn the_gate_caps_handshakes_and_frees_on_drop() {
        let gate = Gate::new(2);
        let a = gate.enter().expect("the first slot");
        let b = gate.enter().expect("the second slot");
        assert_eq!(gate.in_flight(), 2);
        assert!(gate.enter().is_none());
        drop(a);
        assert_eq!(gate.in_flight(), 1);
        let c = gate.enter().expect("a freed slot");
        assert!(gate.enter().is_none());
        drop((b, c));
        assert_eq!(gate.in_flight(), 0);
        assert_eq!(gate.cap(), 2);
    }

    #[test]
    fn logins_match_the_way_the_vendor_matches_them() {
        // §4.3: the key schedule's caller compares the login name
        // case-insensitively. ASCII only — a 2004 `stricmp` did no Unicode
        // folding.
        assert!(same_login(b"Admin", b"admin"));
        assert!(same_login(b"ADMIN", b"admin"));
        assert!(!same_login(b"admin ", b"admin"));
        assert!(same_login(b"STRASSE", b"strasse"));
        // ...and only ASCII: a real stricmp folded no accents either.
        assert!(!same_login("\u{c4}".as_bytes(), "\u{e4}".as_bytes()));
    }

    #[test]
    fn a_role_only_changes_the_challenges_version() {
        assert_eq!(Role::Server.challenge_version(), 0x0120_0000);
        assert_eq!(Role::Peer.challenge_version(), 0x0110_0000);
        assert_eq!(Role::Peer.challenge_version(), hs::VERSION_NO_LOGIN);
        let a = build_challenge(Role::Server.challenge_version(), &NONCE, 5);
        let b = build_challenge(Role::Peer.challenge_version(), &NONCE, 5);
        assert_eq!(a[..12], b[..12]);
        assert_eq!(a[16..], b[16..]);
        assert_ne!(a[12..16], b[12..16]);
    }

    #[test]
    fn neither_credentials_nor_the_accept_print_a_key() {
        let c = Credentials::account(admin(), "admin");
        let s = format!("{c:?}");
        assert!(!s.contains("74913f5c"), "{s}");
        assert!(!s.contains(&format!("{:?}", admin())), "{s}");
        assert!(s.contains("admin"), "{s}");
    }
}
