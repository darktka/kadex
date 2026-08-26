//! Handshake — protocol.md §4.
//!
//! The client speaks first. It sends an opener naming the account, reads a
//! 36-byte challenge, answers with a 44-byte token proving it holds both the
//! account key and the story blob, and reads a 44-byte accept. There is no
//! banner and no greeting: a bare connection receives nothing until we send
//! (§4).
//!
//! None of this uses the §3 frame layer. Handshake messages carry their own
//! keyless obfuscation (§4.1a) and only the token's first sixteen bytes are
//! enciphered, so this module sits on `kdx-proto` for SHA-1 and one block of
//! the cipher and does the rest itself.
//!
//! The story check runs in **both** directions (§8.2). Our opener names, at
//! +0x14, the position at which we demand the peer prove it holds the blob;
//! the peer's challenge names the position it demands of us, and our token
//! must answer *there*. Answering anywhere else is refused with no
//! diagnostic, which is the mistake this module is most careful about.
//!
//! This module is bytes only. It builds and parses the four messages and says
//! what is legal; the socket conversation that carries them is
//! `Conn::run_handshake` in `conn.rs`, and so are the timeouts, the entropy
//! and the trace hook. There is deliberately **one** driver: this module used
//! to carry a second one, and the two had already drifted apart on hostile
//! input — one refused an impossible story position, the other answered it
//! with zeroes and reported the peer's blanket refusal as a wrong password.
//! Two drivers that disagree is how a confident wrong diagnosis reaches a
//! user.

use kdx_proto::cipher::{encrypt_block, ExpandedKey};
use kdx_proto::sha1::sha1;

// --- constants -------------------------------------------------------------

/// The framing XOR (§4.1a). It appears exactly once in each of the four
/// vendor binaries and both ends use it in the same place: a fixed framing
/// constant, not a key, and undoing it is not an attack.
pub const MAGIC_XOR: u32 = 0x201F_7790;

/// The additive term of the framing keystream's LCG, read from
/// `0x080ec2a8`–`0x080ec347` (§4.1a).
pub const LCG_ADD: u32 = 0x4878;

/// Opener and challenge magic at +0x04 (§4.1a). The only field our client
/// validates on the way in.
pub const MAGIC_TXP: [u8; 4] = *b"%TXP";

/// Opener and challenge magic at +0x08 (§4.1a).
pub const MAGIC_KDX: [u8; 4] = *b"%KDX";

/// Subtype at byte 40 marking a token, and the accept that answers it (§4.1a).
pub const SUBTYPE_TOKEN: u8 = 0x10;

/// The refusal subtype (§7.4). It is generic: it identifies nothing beyond
/// "refused", which is why the error text below talks about causes instead.
pub const SUBTYPE_REFUSED: u8 = 0x01;

/// The "Sale of the Cesspool" text at `0x080ab5a0`, byte-identical in the
/// vendor's client and server (§4.1a). Both ends hold it and each proves it
/// by quoting twenty bytes of it at a position the other names. Embedded
/// rather than loaded at runtime, per the port's "constant tables ship as
/// data" rule.
pub const STORY: &[u8] = include_bytes!("../story.bin");

/// Bytes of the story quoted in a token (§4.1a).
pub const STORY_SLICE_LEN: usize = 20;

/// The largest story position that has twenty bytes behind it, **inclusive**.
///
/// The blob is 1739 bytes and a slice is 20, so 0..=1719 are all answerable
/// and 1719 is the last of them — exactly protocol.md §4.1a's `random mod
/// (len − 19)`. The Python said `% (len − 20)` in five places and so could
/// neither demand nor choose 1719; naming this constant is what exposed it,
/// and it was corrected there (`impl/kdx/handshake.py::story_positions`).
/// Everything here that
/// validates a demanded position accepts `0..=STORY_POS_MAX`, and anything
/// that chooses one picks from the same range.
///
/// Named for the maximum rather than the count because the two differ by one
/// and the count was being read as a bound: `conn.rs` had already spelled
/// this expression out again to use it as an inclusive `max`.
pub const STORY_POS_MAX: usize = STORY.len() - STORY_SLICE_LEN;

/// Everything in an opener before the login field (§4.1a).
pub const OPENER_BASE: usize = 36;

/// The challenge is always 36 bytes (§4.1).
pub const CHALLENGE_LEN: usize = 36;

/// Token and accept are always 44 bytes (§4.1a).
pub const TOKEN_LEN: usize = 44;

/// The SHA-1 input: eight key words plus three session words (§4.3).
pub const HASH_INPUT_LEN: usize = 44;

/// The client version in an opener; the low byte carries the login's length
/// (§4.1a).
pub const VERSION_BASE: u32 = 0x0110_0000;

/// The version of an opener with no login field at all — DCC and tracker
/// (§8.1, §7.9a).
pub const VERSION_NO_LOGIN: u32 = 0x0110_0000;

/// The version transfer and voice openers send (§7.4, §9.2).
///
/// A **constant**, not a name length: it makes the peer read an eight-byte
/// login field, which is then empty, and that emptiness is how a responder
/// tells a transfer opener from a five-character login.
pub const VERSION_FIELD8: u32 = 0x0110_0005;

/// The story position our login and DCC openers demand of the peer.
///
/// Free choice of the caller — ninety real openers carry ninety different
/// values (§4.1a) — and 517 is simply the one this implementation has always
/// sent. It resembles the superseded `0x000002LL` "login length" reading of
/// this field only by coincidence.
pub const FIELD20_LOGIN: u32 = 0x0000_0205;

/// The value observed on a transfer opener (§7.4). The server ignores field20
/// on a transfer link, because a transfer accept carries no proof.
pub const FIELD20_TRANSFER: u32 = 0x0000_0332;

/// The value captured between two real Windows clients on a voice link (§9.2).
pub const FIELD20_VOICE: u32 = 0x0000_0201;

/// The shortest login that can authenticate (§4.1a). One- and two-character
/// accounts are created and listed by the server and then refused at every
/// login attempt, at any field size and any version.
pub const LOGIN_MIN: usize = 3;

/// The longest login that can authenticate (§4.1a): 3 to 31 succeed against a
/// real 1.620 server and 32 and longer are refused with subtype `0x01`. The
/// Python enforces only the lower bound; see the note on [`build_opener`].
pub const LOGIN_MAX: usize = 31;

/// Where a client listens for Direct Client Connections, and so where voice
/// is dialled too (§8, §9.2). Informational here; the dialling lives in
/// `conn.rs`.
pub const DCC_PORT: u16 = 10600;

// --- errors ----------------------------------------------------------------

#[derive(Debug)]
pub enum HandshakeError {
    /// A login under 3 characters; created and listed by servers, never able
    /// to authenticate (§4.1a).
    LoginTooShort(usize),
    /// A login over 31 characters, which a real server refuses (§4.1a).
    LoginTooLong(usize),
    /// A transfer opener bearing user id 0 is refused by the server (§7.4).
    UserIdZero,
    /// Something that has to live in the opener's login field does not fit
    /// it: either the login itself, or the §7.4 transfer user id, which needs
    /// eight bytes there and carries no login at all.
    ///
    /// `what` names which of the two, because they send a reader to different
    /// parts of protocol.md and an error that says "login" about a user id
    /// sends them to the wrong one. The variant keeps its login-shaped
    /// *identifier* only because `conn.rs` matches on it by name and this
    /// module does not own that file; the text a user sees is `what`.
    LoginOverflowsField {
        what: &'static str,
        need: usize,
        field: usize,
    },
    /// A handshake message whose length is not a whole number of dwords.
    BadLength(usize),
    /// The challenge did not start with %TXP.
    NotKdx([u8; 4]),
    /// The peer refused: the accept's subtype byte, `0x01` in every case seen.
    Refused(u8),
    Io(std::io::Error),
}

impl std::fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LoginTooShort(n) => write!(
                f,
                "login is {n} characters; the server requires at least {LOGIN_MIN}"
            ),
            Self::LoginTooLong(n) => write!(
                f,
                "login is {n} characters; the server refuses anything over {LOGIN_MAX}"
            ),
            Self::UserIdZero => write!(
                f,
                "a transfer opener needs this session's own user id, and 0 is refused; \
                 wait for Server Info (105) before opening the transfer connection"
            ),
            Self::LoginOverflowsField { what, need, field } => write!(
                f,
                "the {what} needs {need} bytes, and this opener declares a \
                 {field}-byte login field"
            ),
            Self::BadLength(n) => write!(
                f,
                "a handshake message is a whole number of dwords, and this one is {n} bytes"
            ),
            Self::NotKdx(m) => write!(
                f,
                "expected the %TXP magic at offset 4 of the challenge, got {m:02x?}"
            ),
            // Subtype 0x01 is the blanket refusal: it carries no reason, so
            // the useful thing to say is what is actually being refused
            // rather than to print a byte. Every cause seen so far is about
            // the account, not about the connection.
            Self::Refused(sub) => write!(
                f,
                "the server refused this login (subtype 0x{sub:02x}). It got as far as the \
                 password check, so the address and port are right; the usual causes are a \
                 wrong password, an account that does not exist on this server, or a login \
                 outside {LOGIN_MIN}-{LOGIN_MAX} characters"
            ),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for HandshakeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for HandshakeError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

// --- framing (§4.1a) -------------------------------------------------------

/// Whether a buffer can carry the framing at all: a dword 0 to seed from, and
/// nothing left over after the whole dwords that follow it.
fn framable(len: usize) -> bool {
    len >= 4 && len % 4 == 0
}

/// XOR every dword after the first with the LCG keystream seeded from dword 0.
///
/// Everything is big-endian, which is what protocol.md states. The Python
/// writes little-endian and byte-swaps on both sides of every read and write,
/// so the swaps cancel and the bytes are the same; carrying that idiom across
/// only half-way produces a message that frames correctly and deframes to
/// garbage.
///
/// This is an involution on the body, so one routine both frames and deframes.
fn apply_keystream(buf: &mut [u8]) {
    let mut x = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    for group in buf[4..].chunks_exact_mut(4) {
        x = x.wrapping_mul(2).wrapping_add(LCG_ADD);
        for (b, k) in group.iter_mut().zip(x.to_be_bytes()) {
            *b ^= k;
        }
    }
}

/// Apply the §4.1a obfuscation, replacing dword 0 with the sequence word.
/// `None` if `plain` is not a whole number of dwords, or is under 4 bytes.
pub fn frame(plain: &[u8], seq: u32) -> Option<Vec<u8>> {
    if !framable(plain.len()) {
        return None;
    }
    let mut buf = plain.to_vec();
    buf[0..4].copy_from_slice(&(seq ^ MAGIC_XOR).to_be_bytes());
    apply_keystream(&mut buf);
    Some(buf)
}

/// Frame a token message: dword 0 is the first word of `E_k` and is kept, and
/// the keystream is seeded from it (§4.1a).
///
/// This is the whole difference between a login and a refusal with no
/// diagnostic. Overwrite dword 0 here and the server's twenty-byte crypto
/// comparison fails, having been handed four bytes of sequence word where the
/// ciphertext should be.
pub fn frame_token(plain: &[u8]) -> Option<Vec<u8>> {
    if !framable(plain.len()) {
        return None;
    }
    let mut buf = plain.to_vec();
    apply_keystream(&mut buf);
    Some(buf)
}

/// Undo either kind of framing. Returns the plaintext and the sequence word
/// the header decodes to, which is meaningless for a token message — there
/// dword 0 is ciphertext, not a counter.
///
/// Dword 0 of the returned buffer is the wire's, not the sender's plaintext:
/// nothing reads a handshake message's dword 0, since the opener builds it as
/// zero and every parser here starts at offset 4.
pub fn deframe(msg: &[u8]) -> Option<(Vec<u8>, u32)> {
    if !framable(msg.len()) {
        return None;
    }
    let mut buf = msg.to_vec();
    apply_keystream(&mut buf);
    let seq = u32::from_be_bytes([msg[0], msg[1], msg[2], msg[3]]) ^ MAGIC_XOR;
    Some((buf, seq))
}

// --- the opener (§4.1a) ----------------------------------------------------

/// How a connection identifies itself in its opener. One variant per shape in
/// §2.3 of the porting notes; the version, the field20 and the login field all
/// follow from the variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenerKind<'a> {
    /// A named login (§4.1a). The field and version follow the name's length.
    Login(&'a str),
    /// DCC or tracker (§8.1, §7.9a): 36 bytes, no login field.
    NoLogin,
    /// A file-transfer link (§7.4): the session's own user id at [37..41].
    Transfer { user_id: u32 },
    /// A voice link (§9.2): eight zero bytes at [36..44].
    Voice,
}

/// The opener version for a login of `n` bytes: `0x01100000 | n` (§4.1a).
///
/// The low byte is the name's length, full stop. Two other formulas —
/// `2·(field/4)+1` and `1 | (1 << field/4)` — are still standing in
/// protocol.md and both agree with this one at 3 and 5 characters, which were
/// the only lengths anyone had tried. Captures of the original client logging
/// in with 9, 12, 13, 16 and 17 characters put `0x09`, `0x0c`, `0x0d`, `0x10`
/// and `0x11` on the wire.
///
/// Written as an OR where the Python writes an addition: identical for every
/// length that fits the low byte, and it cannot overflow on one that does not.
pub fn opener_version(name_len: usize) -> u32 {
    VERSION_BASE | (name_len as u32)
}

/// The login field size for a name of `n` bytes: `max(4, round4(n))` (§4.1a).
///
/// A name whose length is an exact multiple of 4 fills its field exactly and
/// carries **no NUL terminator**. Reserving one — `round4(n + 1)` — pushes 4-,
/// 8- and 12-character logins into the next field size; the server sizes the
/// name from the message length, so it then reads the wrong name and rejects
/// the token. Before this was found, those three lengths could never connect.
pub fn login_field_len(name_len: usize) -> usize {
    let rounded = (name_len.saturating_add(3) / 4) * 4;
    if rounded < 4 {
        4
    } else {
        rounded
    }
}

/// Build the client's first message (§4.1a). Dword 0 is left zero for
/// [`frame`] to fill.
///
/// Login names are sent as UTF-8. The Python encodes them latin-1, which
/// raises rather than sends for anything above U+00FF and disagrees with
/// `impl/kdxsrv`, which decodes UTF-8; protocol.md §2 is `CONFIRMED` that
/// strings are UTF-8, so protocol.md wins. The field size and the version
/// then follow the name's **byte** length, which is what the server measures.
///
/// The 3..=31 length window is enforced here. The lower bound is the Python's;
/// the upper is protocol.md's rule (§4.1a) and a deliberate addition, since a
/// long enough name would also spill its length out of the version's low byte
/// and produce an opener the peer cannot size.
pub fn build_opener(kind: OpenerKind<'_>, words: [u32; 3]) -> Result<Vec<u8>, HandshakeError> {
    match kind {
        OpenerKind::Login(name) => {
            let name = name.as_bytes();
            if name.len() < LOGIN_MIN {
                // The Python lets an *empty* name through here, but only
                // because its voice link borrows the login path; voice has its
                // own variant below, so an empty login is a mistake and says so.
                return Err(HandshakeError::LoginTooShort(name.len()));
            }
            if name.len() > LOGIN_MAX {
                return Err(HandshakeError::LoginTooLong(name.len()));
            }
            build_opener_raw(
                name,
                words,
                opener_version(name.len()),
                FIELD20_LOGIN,
                login_field_len(name.len()),
                None,
            )
        }
        // No login field at all, and field20 stays the ordinary 0x205: it is
        // the position we demand of the peer, not a DCC-specific value. A real
        // client answered our DCC opener at 517 while its own challenge asked
        // for 1478, which is the observation that first revealed the two-way
        // rule (§8.2).
        OpenerKind::NoLogin => {
            build_opener_raw(b"", words, VERSION_NO_LOGIN, FIELD20_LOGIN, 0, None)
        }
        OpenerKind::Transfer { user_id } => build_opener_raw(
            b"",
            words,
            VERSION_FIELD8,
            FIELD20_TRANSFER,
            8,
            Some(user_id),
        ),
        OpenerKind::Voice => build_opener_raw(b"", words, VERSION_FIELD8, FIELD20_VOICE, 8, None),
    }
}

/// The same, with the version, field20 and login-field size stated outright —
/// for probing and for replaying a captured opener.
///
/// Structural errors only: this is the door you knock on to send an opener a
/// real server would refuse, so it does not apply the 3..=31 login window that
/// [`build_opener`] does.
///
/// `field_len` of 0 gives the 36-byte no-login shape. `user_id` writes the
/// transfer field of §7.4 and needs a field of at least 8 bytes.
pub fn build_opener_raw(
    login: &[u8],
    words: [u32; 3],
    version: u32,
    field20: u32,
    field_len: usize,
    user_id: Option<u32>,
) -> Result<Vec<u8>, HandshakeError> {
    // Two separate limits, and neither is about the field's own encoding.
    // The framing works a dword at a time (§4.1a), so a field that is not a
    // whole number of dwords cannot be carried at all. The 256 is downstream
    // of the version, whose low byte holds the **name's** length and not the
    // field's — see `opener_version`, and the 9/12/13/16/17-character captures
    // behind it. The longest name that byte can describe is 255, the largest
    // field that holds one is `login_field_len(255)` = 256, and an opener past
    // that is unsendable rather than merely unusual.
    if field_len % 4 != 0 || field_len > 256 {
        return Err(HandshakeError::BadLength(OPENER_BASE + field_len));
    }
    if login.len() > field_len {
        // The Python's `b[36:36+len(name)] = name` silently *grows* the
        // bytearray here, which is a slice-assignment artifact and not an
        // intent: the message would go out longer than its version claims.
        return Err(HandshakeError::LoginOverflowsField {
            what: "login",
            need: login.len(),
            field: field_len,
        });
    }
    // The id is a u32 at [37..41] (§7.4), so the field has to reach byte 44.
    // Nothing about this is a login, and the error must not say it is.
    if user_id.is_some() && field_len < 8 {
        return Err(HandshakeError::LoginOverflowsField {
            what: "transfer user id",
            need: 8,
            field: field_len,
        });
    }

    let mut b = vec![0u8; OPENER_BASE + field_len];
    // [0..4] is left zero: `frame` replaces it with the sequence word.
    b[4..8].copy_from_slice(&MAGIC_TXP);
    b[8..12].copy_from_slice(&MAGIC_KDX);
    b[12..16].copy_from_slice(&version.to_be_bytes());
    // [16..20] is zero.
    b[20..24].copy_from_slice(&field20.to_be_bytes());
    // The session words are read and written little-endian at both ends and
    // are carried into the SHA-1 input the same way, so on the wire they are
    // twelve opaque bytes copied verbatim (§4.1a: no byte-order conversion).
    for (i, w) in words.iter().enumerate() {
        b[24 + 4 * i..28 + 4 * i].copy_from_slice(&w.to_le_bytes());
    }
    b[OPENER_BASE..OPENER_BASE + login.len()].copy_from_slice(login);

    if let Some(id) = user_id {
        // A transfer opener bearing id 0 — or another session's id — is
        // refused (§7.4), so the fallback of "1" a fresh local server makes
        // work is a fallback and not a default.
        if id == 0 {
            return Err(HandshakeError::UserIdZero);
        }
        // The id is a u32 **big-endian at offset 37**: one zero byte, the id,
        // then padding. Unaligned, and every id below 256 hides it — its one
        // significant byte lands on offset 40 whether the field is read this
        // way or as a little-endian u32 at [40..44], and a local server
        // numbers its sessions 1, 2, 3, so no local experiment can tell them
        // apart. Clients written the other way worked against a fresh server
        // and failed against any server with more than 255 past connections.
        // Settled by capturing the original client as user 975, whose opener
        // ends `00 00 00 03 cf 00 00 00` (§7.4).
        b[37..41].copy_from_slice(&id.to_be_bytes());
    }
    Ok(b)
}

// --- the challenge (§4.1, §8.2) --------------------------------------------

/// The peer's 36-byte challenge, after deframing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Challenge {
    pub magic1: [u8; 4],
    pub magic2: [u8; 4],
    /// `0x01200000` from a server, `0x01100000` from a DCC or voice peer.
    /// Recorded, never checked: the two legitimate values differ by which kind
    /// of peer answered, which is the one thing the dialler already knows.
    pub version: u32,
    /// The peer's story challenge, as a u32be at +0x14.
    pub field20: u32,
    /// The peer's nonces, little-endian, carried verbatim into the hash.
    pub words: [u32; 3],
    /// The position the peer demands, as a u16be at +0x16 (§8.2).
    pub story_pos: u16,
}

/// Parse a deframed challenge. `None` if it is shorter than 36 bytes.
///
/// `field20` and `story_pos` overlap on purpose: §8.2 records the position in
/// the low 16 bits of the u32 at +0x14, so the u16be at +0x16 is the same
/// number. They can only differ if a peer sets the high half, which no capture
/// does — and `story_pos` is the one the client acts on.
pub fn parse_challenge(plain: &[u8]) -> Option<Challenge> {
    if plain.len() < CHALLENGE_LEN {
        return None;
    }
    let word = |o: usize| u32::from_le_bytes([plain[o], plain[o + 1], plain[o + 2], plain[o + 3]]);
    let mut magic1 = [0u8; 4];
    magic1.copy_from_slice(&plain[4..8]);
    let mut magic2 = [0u8; 4];
    magic2.copy_from_slice(&plain[8..12]);
    Some(Challenge {
        magic1,
        magic2,
        version: u32::from_be_bytes([plain[12], plain[13], plain[14], plain[15]]),
        field20: u32::from_be_bytes([plain[20], plain[21], plain[22], plain[23]]),
        words: [word(24), word(28), word(32)],
        story_pos: u16::from_be_bytes([plain[22], plain[23]]),
    })
}

// --- the token (§4.3) ------------------------------------------------------

/// The 44-byte SHA-1 input: eight key words interleaved with three session
/// words at offsets 4, 16 and 28 (§4.3).
///
/// A pure byte copy, because both the key words and the session words are
/// read and written little-endian; going through `u32` would change nothing
/// and could only introduce an endianness to get wrong.
pub fn token_hash_input(master: &[u8; 32], words: [u32; 3]) -> [u8; HASH_INPUT_LEN] {
    let mut b = [0u8; HASH_INPUT_LEN];
    b[0..4].copy_from_slice(&master[0..4]);
    b[4..8].copy_from_slice(&words[0].to_le_bytes());
    b[8..16].copy_from_slice(&master[4..12]);
    b[16..20].copy_from_slice(&words[1].to_le_bytes());
    b[20..28].copy_from_slice(&master[12..20]);
    b[28..32].copy_from_slice(&words[2].to_le_bytes());
    b[32..44].copy_from_slice(&master[20..32]);
    b
}

/// The 20 story bytes at `pos`, zero-filled where the blob does not reach.
///
/// `pos` arrives from the network — it is whatever the peer's challenge asked
/// for — so this clamps instead of slicing and never panics.
pub fn story_slice(pos: usize) -> [u8; STORY_SLICE_LEN] {
    let mut out = [0u8; STORY_SLICE_LEN];
    if pos < STORY.len() {
        let end = (pos + STORY_SLICE_LEN).min(STORY.len());
        out[..end - pos].copy_from_slice(&STORY[pos..end]);
    }
    out
}

/// Whether a position a peer demands can be answered at all: does it have
/// twenty story bytes behind it (§4.1a, §8.2)?
///
/// The rule lives here, next to the blob and to [`STORY_POS_MAX`], so that
/// both directions of the §8.2 exchange and every driver agree on what
/// "legal" means. A peer past this is not asking a hard question but an
/// impossible one, and saying so is worth more than answering it out of
/// [`story_slice`]'s zero fill and reading back a bare `0x01` — a refusal
/// carries no reason, so a token the peer cannot match is indistinguishable
/// from a wrong password.
pub fn story_pos_ok(pos: u16) -> bool {
    usize::from(pos) <= STORY_POS_MAX
}

/// Assemble the 44-byte token message (§4.3). Not yet framed.
pub fn build_token_message(
    enc16: &[u8; 16],
    digest_tail4: &[u8; 4],
    story_pos: usize,
) -> [u8; TOKEN_LEN] {
    let mut b = [0u8; TOKEN_LEN];
    b[0..16].copy_from_slice(enc16);
    // The digest's last four bytes travel in the clear: only the first sixteen
    // go through the cipher, because the cipher's block is sixteen bytes and
    // the digest is twenty.
    b[16..20].copy_from_slice(digest_tail4);
    // The load-bearing field. protocol.md's captured pre-framing token shows
    // `[20:40] = zero`, which is a stale capture from before the story check
    // was recovered; a token with zeros here is refused.
    b[20..40].copy_from_slice(&story_slice(story_pos));
    b[40] = SUBTYPE_TOKEN;
    b
}

/// The whole proof in one step: SHA-1 the interleave, encrypt the first 16
/// digest bytes, attach the digest tail and the story slice.
///
/// `words` are the **peer's** nonces: each side signs the other side's
/// (§8.1, §8.2).
pub fn token_for(
    master: &[u8; 32],
    ek: &ExpandedKey,
    words: [u32; 3],
    story_pos: usize,
) -> [u8; TOKEN_LEN] {
    let digest = sha1(&token_hash_input(master, words));
    let enc16 = encrypt_block(ek, &digest[0..16]);
    let mut tail = [0u8; 4];
    tail.copy_from_slice(&digest[16..20]);
    build_token_message(&enc16, &tail, story_pos)
}

// --- tests -----------------------------------------------------------------
//
// The vectors are the Python's, and the Python is checked against the vendor's
// own binaries in both directions, so agreeing with them is not agreeing with
// ourselves. The captured triple and password below are the ones protocol.md
// §4.1a quotes.

// ===========================================================================
// The byte layouts a responder needs.
//
// **This arrived here from `kdx-server/src/accept.rs`**, where it sat while
// only one program had a responder in it. Its own note there said where it
// belonged and why: "A DCC listener (kdx-gui) and a voice listener need the
// identical bytes, and §8.2 records what happens when a responder's bytes get
// copied instead of shared" — there are *two* responder paths in
// `impl/kdx/dcc.py`, and "fixing one and testing through the other is how the
// demanded-position rule appeared to still be broken after it had been found".
//
// The DCC and voice listeners in `crate::dcc` are the second and third callers
// that made the move worth making, and they call the same functions the server
// does. `kdx-server`'s `accept` re-exports every name from here, so the socket
// driver, the admission gate and the entropy source stayed with it — those are
// a *server's* concerns, and a client answering one DCC call needs none of
// them.
// ===========================================================================
pub mod responder {
    use super as hs;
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

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_proto::keyderive::{master_key, GUEST_KEY};
    use kdx_proto::keysched::expand;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const WORDS: [u32; 3] = [0x0102_0304, 0x0506_0708, 0x090a_0b0c];

    #[test]
    fn frame_matches_the_python() {
        let plain: Vec<u8> = (0..36u8).collect();
        let framed = frame(&plain, 0x1122_3344).expect("36 bytes is framable");
        assert_eq!(
            hexs(&framed),
            "313d44d4667fd427ccfce6b385e12fe703c99e5b33a4771f577a109382db43971dac21ab"
        );
        let (back, seq) = deframe(&framed).expect("framed is framable");
        assert_eq!(seq, 0x1122_3344);
        // Dword 0 comes back as the wire's word, not the plaintext's.
        assert_eq!(hexs(&back[0..4]), "313d44d4");
        assert_eq!(back[4..], plain[4..]);
    }

    #[test]
    fn frame_token_keeps_dword0() {
        let plain: Vec<u8> = (0..44u8).collect();
        let framed = frame_token(&plain).expect("44 bytes is framable");
        assert_eq!(
            hexs(&framed),
            "0001020304074a79080deb7f0c07056f10054d2b143c10ff184b4c531cb9eb17\
             216b10ab26b18baf2d0089a3"
        );
        let (back, _) = deframe(&framed).expect("framed is framable");
        assert_eq!(back, plain);
    }

    #[test]
    fn framing_refuses_a_length_it_cannot_carry() {
        assert!(frame(&[0u8; 35], 1).is_none());
        assert!(frame(&[], 1).is_none());
        assert!(frame_token(&[0u8; 43]).is_none());
        assert!(deframe(&[0u8; 3]).is_none());
    }

    #[test]
    fn openers_match_the_python() {
        let cases: [(OpenerKind<'_>, &str); 10] = [
            (
                OpenerKind::Login("bob"),
                "0000000025545850254b445801100003000000000000020504030201080706050c0b0a09626f6200",
            ),
            (
                OpenerKind::Login("abcd"),
                "0000000025545850254b445801100004000000000000020504030201080706050c0b0a0961626364",
            ),
            (
                OpenerKind::Login("admin"),
                "0000000025545850254b445801100005000000000000020504030201080706050c0b0a0961646d696e000000",
            ),
            (
                OpenerKind::Login("abcdefgh"),
                "0000000025545850254b445801100008000000000000020504030201080706050c0b0a096162636465666768",
            ),
            (
                OpenerKind::Login("abcdefghi"),
                "0000000025545850254b445801100009000000000000020504030201080706050c0b0a09616263646566676869000000",
            ),
            (
                OpenerKind::Login("abcdefghijkl"),
                "0000000025545850254b44580110000c000000000000020504030201080706050c0b0a096162636465666768696a6b6c",
            ),
            (
                OpenerKind::Login("abcdefghijklm"),
                "0000000025545850254b44580110000d000000000000020504030201080706050c0b0a096162636465666768696a6b6c6d000000",
            ),
            (
                OpenerKind::NoLogin,
                "0000000025545850254b445801100000000000000000020504030201080706050c0b0a09",
            ),
            (
                OpenerKind::Transfer { user_id: 975 },
                "0000000025545850254b445801100005000000000000033204030201080706050c0b0a0900000003cf000000",
            ),
            (
                OpenerKind::Voice,
                "0000000025545850254b445801100005000000000000020104030201080706050c0b0a090000000000000000",
            ),
        ];
        for (kind, want) in cases {
            let got = build_opener(kind, WORDS).expect("a shape the vectors cover");
            assert_eq!(hexs(&got), want, "{kind:?}");
        }
    }

    #[test]
    fn a_transfer_id_below_256_still_straddles_offset_39() {
        // The capture this comes from (`captures/up4-cli.log`) is exactly the
        // one that cannot distinguish the byte order; the 975 vector above is
        // the one that can.
        let got = build_opener(OpenerKind::Transfer { user_id: 1 }, WORDS).expect("id 1");
        assert_eq!(hexs(&got[36..44]), "0000000001000000");
    }

    #[test]
    fn a_name_that_fills_its_field_carries_no_terminator() {
        for (name, field, version) in [
            ("abc", 4usize, 0x0110_0003u32),
            ("abcd", 4, 0x0110_0004),
            ("abcde", 8, 0x0110_0005),
            ("abcdefgh", 8, 0x0110_0008),
            ("abcdefghi", 12, 0x0110_0009),
        ] {
            assert_eq!(login_field_len(name.len()), field, "{name}");
            assert_eq!(opener_version(name.len()), version, "{name}");
        }
    }

    #[test]
    fn openers_that_cannot_authenticate_are_refused_here() {
        for bad in ["a", "ab", ""] {
            match build_opener(OpenerKind::Login(bad), WORDS) {
                Err(HandshakeError::LoginTooShort(n)) => assert_eq!(n, bad.len()),
                other => panic!("{bad:?} gave {other:?}"),
            }
        }
        let long = "x".repeat(32);
        assert!(matches!(
            build_opener(OpenerKind::Login(&long), WORDS),
            Err(HandshakeError::LoginTooLong(32))
        ));
        assert!(build_opener(OpenerKind::Login(&"x".repeat(31)), WORDS).is_ok());
        assert!(matches!(
            build_opener(OpenerKind::Transfer { user_id: 0 }, WORDS),
            Err(HandshakeError::UserIdZero)
        ));
    }

    #[test]
    fn raw_openers_refuse_what_they_cannot_build() {
        // The Python would silently grow its buffer here and send an opener
        // longer than its version claims.
        assert!(matches!(
            build_opener_raw(b"abcde", WORDS, 0x0110_0005, FIELD20_LOGIN, 4, None),
            Err(HandshakeError::LoginOverflowsField {
                what: "login",
                need: 5,
                field: 4
            })
        ));
        // The §7.4 user id lives at [37..41] and is not a login; an error
        // that says "login" about it sends the reader to the wrong field.
        let e = build_opener_raw(b"", WORDS, VERSION_FIELD8, FIELD20_TRANSFER, 4, Some(3))
            .expect_err("an 8-byte id cannot live in a 4-byte field");
        assert!(
            matches!(
                e,
                HandshakeError::LoginOverflowsField {
                    need: 8,
                    field: 4,
                    ..
                }
            ),
            "{e:?}"
        );
        assert!(e.to_string().contains("transfer user id"), "{e}");
        assert!(matches!(
            build_opener_raw(b"", WORDS, VERSION_BASE, FIELD20_LOGIN, 6, None),
            Err(HandshakeError::BadLength(42))
        ));
        // A replay of the DCC shape, stated outright rather than by variant.
        let raw = build_opener_raw(b"", WORDS, VERSION_NO_LOGIN, FIELD20_LOGIN, 0, None).unwrap();
        assert_eq!(raw, build_opener(OpenerKind::NoLogin, WORDS).unwrap());
    }

    #[test]
    fn challenge_parses_the_captured_bytes() {
        let plain = hex("0000000025545850254b4458012000000000000000000205b7ec03a248f6582168966df5");
        let ch = parse_challenge(&plain).expect("36 bytes");
        assert_eq!(ch.magic1, MAGIC_TXP);
        assert_eq!(ch.magic2, MAGIC_KDX);
        assert_eq!(ch.version, 0x0120_0000);
        assert_eq!(ch.field20, 517);
        assert_eq!(ch.story_pos, 517);
        assert_eq!(ch.words, [0xa203_ecb7, 0x2158_f648, 0xf56d_9668]);
        assert!(parse_challenge(&plain[..35]).is_none());
    }

    #[test]
    fn the_whole_client_proof() {
        // protocol.md §4.1a's captured nonce triple, and the password the
        // test server uses.
        let master = master_key(b"adminpass");
        assert_eq!(
            hexs(&master),
            "74913f5cd5f61ec0bcfdb775414c2fb3d161b62074913f5cd5f61ec022feae01"
        );
        let plain = hex("0000000025545850254b4458012000000000000000000205b7ec03a248f6582168966df5");
        let ch = parse_challenge(&plain).expect("36 bytes");

        let hin = token_hash_input(&master, ch.words);
        assert_eq!(
            hexs(&hin),
            "74913f5cb7ec03a2d5f61ec0bcfdb77548f65821414c2fb3d161b62068966df5\
             74913f5cd5f61ec022feae01"
        );
        let digest = kdx_proto::sha1::sha1(&hin);
        assert_eq!(hexs(&digest), "75fea19ca9dbafacec52d2d5244c6d40ee7ef4e1");

        let ek = expand(&master);
        let tok = token_for(&master, &ek, ch.words, ch.story_pos as usize);
        assert_eq!(
            hexs(&tok),
            "b1c3e541b1ed48a65d61d26edee07b13ee7ef4e17275707465642e20224d7920\
             62757a7a6572277310000000"
        );
        // The framed token ends 0x88: the LCG multiplies by 2, so the seed is
        // shifted out and the later words converge (§4.1a). A useful eyeball
        // check that the keystream is right, and not a trailer.
        let framed = frame_token(&tok).expect("44 bytes");
        assert_eq!(
            hexs(&framed),
            "b1c3e541d2655a5c9a71bc0250c15e43f23c67f94af01edc146f0be8c05bed28\
             a6580af2ed290efb00b69b88"
        );
    }

    #[test]
    fn token_under_the_guest_key() {
        // The DCC and tracker links key everything with the guest master key,
        // whatever password the caller was constructed with (§8.1).
        let ek = expand(&GUEST_KEY);
        let tok = token_for(&GUEST_KEY, &ek, WORDS, 517);
        assert_eq!(
            hexs(&tok),
            "764e5529658320881a47dff7d7015e253cdde8a27275707465642e20224d7920\
             62757a7a6572277310000000"
        );
    }

    #[test]
    fn the_story_blob_is_the_vendors() {
        assert_eq!(STORY.len(), 1739);
        assert_eq!(
            hexs(&kdx_proto::sha1::sha1(STORY)),
            "1329310c762d94242b8bf5c3aa5a25784cb61081"
        );
        assert_eq!(
            hexs(&story_slice(0)),
            "546869732070726f6772616d20696e636c756469"
        );
        assert_eq!(
            hexs(&story_slice(517)),
            "7275707465642e20224d792062757a7a65722773"
        );
    }

    #[test]
    fn a_demanded_position_past_the_end_does_not_panic() {
        // The position arrives from the peer, so every value of it must be
        // answerable, including the ones no honest peer sends.
        let tail = story_slice(1730);
        assert_eq!(&tail[..9], &STORY[1730..]);
        assert_eq!(&tail[9..], &[0u8; 11]);
        assert_eq!(story_slice(STORY.len()), [0u8; 20]);
        assert_eq!(story_slice(usize::MAX), [0u8; 20]);
        assert_eq!(story_slice(0xffff), [0u8; 20]);
    }

    #[test]
    fn the_last_answerable_position_is_1719() {
        // protocol.md §4.1a chooses `random mod (len - 19)`: 1739 - 20 = 1719
        // is a real position with a full twenty bytes behind it, ending
        // exactly at the end of the blob. The Python's `% (len - 20)` simply
        // never demands it, which is why nothing on the wire shows the
        // difference and why the constant has to say which of the two it is.
        assert_eq!(STORY_POS_MAX, 1719);
        assert_eq!(story_slice(STORY_POS_MAX)[..], STORY[1719..]);
        assert!(story_pos_ok(0));
        assert!(story_pos_ok(1719));
        // One past the end: nineteen real bytes and a zero, which would send a
        // token no honest peer can match.
        assert!(!story_pos_ok(1720));
        assert!(!story_pos_ok(u16::MAX));
    }

    #[test]
    fn a_refusal_talks_about_causes_rather_than_a_byte() {
        // Subtype 0x01 carries no reason (§7.4), so the only useful thing the
        // message can do is name what is actually being refused.
        let text = HandshakeError::Refused(SUBTYPE_REFUSED).to_string();
        assert!(text.contains("subtype 0x01"), "{text}");
        assert!(text.contains("wrong password"), "{text}");
    }
}
