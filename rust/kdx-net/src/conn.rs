//! Connections — protocol.md §3 and §4.
//!
//! A [`Conn`] is one KDX link: the socket, the key its frames are enciphered
//! under, and the sequence counter that both the frame header and its padding
//! are seeded from. Five kinds of link share all of that and differ only in
//! the key and in the opener they send — a login (§4), a Direct Client
//! Connection (§8.1), a tracker (§7.9a), a voice link (§9.2) and a file
//! transfer (§7.4).
//!
//! The counter is the part to get right. It is drawn once, at the start of the
//! handshake, and the *same* counter carries on into the §3 frames: the opener
//! takes the first value, the token the second, and the first application
//! frame the third. §3.3 describes `field0` as a per-frame sequence with a
//! large non-zero per-connection base, and the handshake is where that base is
//! established — there is no second counter anywhere.
//!
//! The byte layouts all live in [`crate::handshake`]; this module sequences
//! them, owns the socket, and holds the two things a Server Info (105) hands
//! over: the file-transfer key and this session's own user id (§7.4).
//!
//! Nothing here interprets a payload. `read_frame` returns the header and the
//! plaintext bytes, and `messages` decides what they mean.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use kdx_proto::cipher::{decrypt_block, ecb_decrypt, ExpandedKey, BLOCK_LEN};
use kdx_proto::frame::{self, Header, HEADER_LEN};
use kdx_proto::header;
use kdx_proto::keyderive::{master_key, GUEST_KEY, MASTER_LEN};
use kdx_proto::keysched::expand;

use crate::handshake as hs;

// --- constants -------------------------------------------------------------

/// How long to wait for a host that is listed but not answering — in total,
/// across every address its name resolves to.
///
/// Long enough for a slow link and short enough that a dead host in a tracker
/// listing does not look like a frozen client. It replaced a scatter of 10s
/// literals in the Python, which decided this in several places at once.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// The read timeout a freshly connected [`Conn`] carries, matching the
/// Python's `read_frame(timeout=10)` default.
///
/// Per *read*, not per frame: a peer trickling one byte every nine seconds
/// keeps a ten-second read alive indefinitely. That is the socket's behaviour
/// in both implementations and it is not a total budget.
pub const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// What a transfer connection uses instead (§7.4).
///
/// [`Conn::connect_transfer`] leaves this on the finished socket in both
/// directions, which is what the Python does: `download(timeout=15)` and
/// `upload(timeout=15)` hand 15 to `create_connection`, and a socket timeout
/// stays on the socket for every read and send that follows. It is shorter
/// than [`DEFAULT_READ_TIMEOUT`] is long, on purpose — a transfer link is a
/// server streaming a file off a disk and silence there means something is
/// wrong, where a control connection may legitimately say nothing for
/// minutes.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(15);

/// The largest payload an inbound frame may claim, before the read is sized
/// from it.
///
/// **Not a protocol constant.** §7.4 puts the vendor's *download* block at
/// 64 KiB, but a legitimate 417 upload frame carries a whole file in one go —
/// the Python's `UPLOAD_CHUNK` is 64 MiB and has been exercised to 16 MB — so
/// there is no recovered maximum to use. This is policy, chosen to match what
/// the upload side already assumes. See [`Conn::set_max_payload`].
pub const DEFAULT_MAX_PAYLOAD: u32 = 64 << 20;

/// Server Info (§6.2), the frame that carries the transfer key.
const SERVER_INFO: u32 = 105;

/// Where our own user id sits in a Server Info payload: a u64 big-endian at
/// +0x20 (§7.4).
const SERVER_INFO_USER_ID: usize = 0x20;

/// The header's outer-loop counter at +0x08 (§3.1).
///
/// §3.3 reads it as the frame builder's outer-loop counter, "initialised to 1
/// before the loop" — so it counts fragments *within one message*, not frames
/// within a connection, and a vendor frame carries 1 here nearly always rather
/// than only on the first one. Every frame we send carries 0 instead, and real
/// servers and the real client both accept it; fragmentation is `CONFIRMED` to
/// exist but its rule is not recovered, so there is nothing to count yet.
/// Kept at 0 so the Rust and the Python produce identical bytes — but a
/// byte-exactness comparison against a *vendor* capture will differ in exactly
/// this field, and nowhere else.
const FRAGMENT_COUNTER: u16 = 0;

// --- tracing ---------------------------------------------------------------

/// Which direction and which link a traced byte string came from.
///
/// A transfer or voice link is a second socket and is invisible in a
/// control-connection trace unless it says so itself, which is why the
/// handshake and transfer directions exist separately from `Tx`/`Rx`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    /// An application frame we sent (§3).
    Tx,
    /// An application frame we read (§3).
    Rx,
    /// A handshake message we sent, before framing (§4.1a).
    HsTx,
    /// A handshake message we read, after deframing (§4.1a).
    HsRx,
    /// A note about a transfer link rather than a message on one (§7.4).
    Xfer,
}

impl fmt::Display for Dir {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The Python's trace files carry these same five direction strings,
        // so a line means the same thing in either tool. The *payloads* are
        // not interchangeable and a parser for one file will mis-read the
        // other's handshake lines: the Python hands its hook labelled hex
        // (`b"opener " + opener.hex()`), which `kdx_gui.py`'s writer then
        // hexes a second time, and it never traces the token at all, where
        // these pass the raw bytes and trace all four handshake messages.
        f.write_str(match self {
            Self::Tx => "TX",
            Self::Rx => "RX",
            Self::HsTx => "HS-TX",
            Self::HsRx => "HS-RX",
            Self::Xfer => "XFER",
        })
    }
}

/// The trace hook: `f(direction, msgtype, bytes)`.
///
/// The message type is signed because a [`Dir::Xfer`] note is not a message:
/// `-1` is "here is the key and address this transfer link is using" and `-2`
/// is "its handshake failed", the pair the Python writes so that a refusal on
/// a second socket can be told apart from a wrong opener (§7.4). Both come
/// from [`Conn::connect_transfer_with_trace`]. Handshake messages trace as
/// type 0.
pub type Trace = Box<dyn FnMut(Dir, i64, &[u8]) + Send>;

// --- errors ----------------------------------------------------------------

#[derive(Debug)]
pub enum ConnError {
    Io(io::Error),
    /// The peer closed part-way through a fixed-size read. Carries the counts,
    /// because "closed after 12/16" and "closed after 0/16" are different
    /// bugs: the first is a peer that died mid-frame, the second a peer that
    /// hung up cleanly.
    Closed { got: usize, want: usize },
    /// A read timed out after some bytes of a frame had been consumed, so the
    /// stream is now part-way through a frame with no way to find the next
    /// boundary. The connection cannot be reused.
    Desynchronised,
    /// The challenge did not start with `%TXP` — not a KDX peer, or the wrong
    /// port.
    NotKdx([u8; 4]),
    /// The accept's subtype was not `0x10`. `0x01` is the blanket refusal
    /// (§7.4), which names no cause at all.
    Refused { subtype: u8 },
    /// The challenge named a story position past the end of the blob, so no
    /// twenty bytes exist to quote (§4.1a).
    BadStoryPos { pos: u16, max: u16 },
    /// A login of one or two characters. Such accounts are created and listed
    /// by a server and then refused at every login attempt (§4.1a).
    LoginTooShort(usize),
    /// A login over 31 characters, which a real 1.620 server refuses (§4.1a).
    /// The Python enforces only the lower bound; this is the swept rule.
    LoginTooLong(usize),
    /// Text above U+00FF was handed to [`latin1`], which has one byte per code
    /// point and nowhere to put the rest.
    LoginNotLatin1,
    /// An inbound header claimed a payload larger than `max_payload`. The
    /// length field arrives from the network and sizes an allocation, so it is
    /// checked before it is believed.
    FrameTooLarge { length: u32, max: u32 },
    /// A transfer opener needs this session's own user id, in 1..=0xFFFF_FFFF
    /// (§7.4).
    BadUserId(u64),
    /// A handshake message that is too short or not a whole number of dwords,
    /// or a ciphertext length that is not a block multiple.
    Malformed(&'static str),
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::Closed { got, want } => {
                write!(f, "the peer closed after {got}/{want} bytes")
            }
            Self::Desynchronised => write!(
                f,
                "a read timed out part-way through a frame, which consumed bytes and left the \
                 stream with no findable frame boundary; this connection cannot be reused"
            ),
            Self::NotKdx(m) => write!(
                f,
                "expected the %TXP magic at offset 4 of the challenge and got {m:02x?}; \
                 this is not a KDX peer, or not the KDX port"
            ),
            // Subtype 0x01 is the server's blanket refusal: it carries no
            // reason, so the useful thing is to say what is being refused
            // rather than to print a byte. Every cause seen so far is about
            // the account, not the connection.
            Self::Refused { subtype } => write!(
                f,
                "the server refused this login (subtype 0x{subtype:02x}). It got as far as the \
                 password check, so the address and port are right; the usual causes are a \
                 wrong password, an account that does not exist on this server, or a login \
                 outside {}-{} characters",
                hs::LOGIN_MIN,
                hs::LOGIN_MAX
            ),
            Self::BadStoryPos { pos, max } => write!(
                f,
                "the peer demanded the story text at position {pos}, and the blob ends at {max}; \
                 there are no twenty bytes there to quote"
            ),
            Self::LoginTooShort(n) => write!(
                f,
                "the login is {n} characters; the server requires at least {}",
                hs::LOGIN_MIN
            ),
            Self::LoginTooLong(n) => write!(
                f,
                "the login is {n} characters; the server refuses anything over {}",
                hs::LOGIN_MAX
            ),
            Self::LoginNotLatin1 => write!(
                f,
                "this text has a character above U+00FF and latin-1 has one byte per code point"
            ),
            Self::FrameTooLarge { length, max } => write!(
                f,
                "an inbound frame claimed a {length}-byte payload and the limit is {max}; \
                 the stream cannot be resynchronised past it, so the connection is finished"
            ),
            Self::BadUserId(id) => write!(
                f,
                "a transfer opener carries this session's own user id (§7.4) and {id} is not \
                 one; read Server Info (105) on the control connection first"
            ),
            Self::Malformed(what) => write!(f, "{what}"),
        }
    }
}

impl std::error::Error for ConnError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ConnError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<hs::HandshakeError> for ConnError {
    fn from(e: hs::HandshakeError) -> Self {
        match e {
            hs::HandshakeError::LoginTooShort(n) => Self::LoginTooShort(n),
            hs::HandshakeError::LoginTooLong(n) => Self::LoginTooLong(n),
            hs::HandshakeError::UserIdZero => Self::BadUserId(0),
            hs::HandshakeError::LoginOverflowsField { .. } => {
                Self::Malformed("the login does not fit the login field the opener declares")
            }
            hs::HandshakeError::BadLength(_) => {
                Self::Malformed("a handshake message is a whole number of dwords, and this is not")
            }
            hs::HandshakeError::NotKdx(m) => Self::NotKdx(m),
            hs::HandshakeError::Refused(subtype) => Self::Refused { subtype },
            hs::HandshakeError::Io(e) => Self::Io(e),
        }
    }
}

// --- entropy ---------------------------------------------------------------

/// A 32-bit nonce word, from `std` alone: there is no random-number crate here
/// on purpose.
///
/// `RandomState` is what `HashMap` seeds itself from — the OS gives the
/// process a seed and every `new()` differs from the last — and the clock
/// separates two calls that land in the same nanosecond-free instant. This is
/// the Python's security level, which used `random.getrandbits(32)`: a
/// Mersenne Twister, not a cryptographic source.
///
/// Whether the *initiator's* nonce quality matters at all is not established
/// (§4.1a). Each side signs the other side's words, so it is the peer's nonces
/// that bind our token — but a repeated word would still make two of our
/// sessions look alike on the wire, which is reason enough not to count.
pub fn random_u32() -> u32 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    // Two calls inside one process must not agree even if the clock does not
    // move between them.
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let mut h = RandomState::new().build_hasher();
    h.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        h.write_u128(d.as_nanos());
    }
    let v = h.finish();
    // Fold, because a hasher's low word is not always its best one.
    (v ^ (v >> 32)) as u32
}

/// The three session words an opener carries (§4.1a).
///
/// Ours are fully random, and a real server and a real DCC peer both accept
/// that. §4.1a is `CONFIRMED` that a vendor client's word 0 ends `03 a2` and
/// that its word 1 tracks the peer's within a few hundred — a tag and a shared
/// clock — but nothing we have met *checks* either on the way in. That is a
/// property of the initiator role, not of the protocol: our **server** does
/// build its nonces the vendor's way, because a real client validates the
/// accept and refuses three random words. Do not "fix" this one in the wrong
/// direction.
pub fn session_words() -> [u32; 3] {
    std::array::from_fn(|_| random_u32())
}

/// Encode text the way the Python encodes a password before deriving the
/// master key from it (§4.4): one byte per code point, and an error above
/// U+00FF.
///
/// Offered rather than applied, because it is genuinely undetermined. The key
/// is `SHA1(password_bytes)`, so a non-ASCII password encoded any other way
/// derives a *different* key and is refused with the same blanket `0x01` as a
/// wrong one — while protocol.md §2 is `CONFIRMED` that KDX strings are UTF-8
/// and calls latin-1 unusable on the send side. Every password we have tested
/// against a vendor server is ASCII, where the two agree. Callers that want
/// the Python's exact behaviour pass `latin1(pw)?` to [`Conn::connect_login`];
/// callers that trust §2 pass `pw.as_bytes()`.
pub fn latin1(text: &str) -> Result<Vec<u8>, ConnError> {
    text.chars()
        .map(|c| {
            if (c as u32) <= 0xFF {
                Ok(c as u8)
            } else {
                Err(ConnError::LoginNotLatin1)
            }
        })
        .collect()
}

// --- the opener ------------------------------------------------------------

/// Everything that varies between a login, a DCC or tracker link, a voice link
/// and a file-transfer link (§4.1a, §7.4, §8.1, §9.2).
///
/// The four constructors below are the shapes that have been seen on a wire;
/// the fields are public so a prober can send something else.
#[derive(Clone, Debug)]
pub struct OpenerSpec<'a> {
    /// The account name. Empty for DCC, tracker, voice and transfer links.
    pub login: &'a str,
    /// The story position **we** demand the peer prove it holds (§4.1a). Our
    /// own free choice, not a flag: ninety captured openers carry ninety
    /// different values. It matters to whatever answers us, and on a transfer
    /// link the server ignores it outright.
    pub field20: u32,
    /// Transfer only: our own user id, written at opener +37 (§7.4). Zero
    /// means "not a transfer opener".
    pub marker: u32,
    /// The 36-byte no-login opener (§8.1).
    pub dcc: bool,
    /// Force the login field size. Voice uses 8 with nothing in it (§9.2).
    pub field_len: Option<usize>,
    /// Force the version word. Transfer and voice send `0x01100005`, where
    /// that 5 is a constant and not a name length (§7.4, §9.2).
    pub version: Option<u32>,
}

impl<'a> OpenerSpec<'a> {
    /// A named login (§4.1a): the version and the field size follow the name.
    pub fn login(name: &'a str) -> Self {
        Self {
            login: name,
            field20: hs::FIELD20_LOGIN,
            marker: 0,
            dcc: false,
            field_len: None,
            version: None,
        }
    }

    /// The 36-byte no-login opener a DCC or tracker link sends (§8.1, §7.9a).
    pub fn dcc() -> Self {
        Self {
            login: "",
            field20: hs::FIELD20_LOGIN,
            marker: 0,
            dcc: true,
            field_len: None,
            version: None,
        }
    }

    /// A voice link (§9.2): 44 bytes, an eight-byte field with nothing in it.
    pub fn voice() -> Self {
        Self {
            login: "",
            field20: hs::FIELD20_VOICE,
            marker: 0,
            dcc: false,
            field_len: Some(8),
            version: Some(hs::VERSION_FIELD8),
        }
    }

    /// A file-transfer link (§7.4), carrying this session's own user id.
    pub fn transfer(user_id: u32) -> Self {
        Self {
            login: "",
            field20: hs::FIELD20_TRANSFER,
            marker: user_id,
            dcc: false,
            field_len: Some(8),
            version: Some(hs::VERSION_FIELD8),
        }
    }
}

/// Turn a spec into opener bytes, deferring every byte of the layout to
/// [`crate::handshake`].
///
/// The login is sent as its UTF-8 bytes. The Python encodes latin-1 here; §2
/// is `CONFIRMED` that KDX strings are UTF-8, `impl/kdxsrv` decodes UTF-8, and
/// the two agree for every ASCII name — which is every name in every capture.
/// The version and the field size follow the name's **byte** length either
/// way, because that is what the server measures.
fn build_opener(spec: &OpenerSpec<'_>, words: [u32; 3]) -> Result<Vec<u8>, ConnError> {
    let name = spec.login.as_bytes();

    // All four conditions matter (§4.1a). `dcc` and `marker` exempt the
    // keyless links, and the `name` test exempts an *empty* login — which is
    // what lets a voice opener through, since it is neither a DCC nor a
    // transfer. Drop any one of them and either transfers break or a
    // one-character login wastes a round trip to learn what is already known.
    if !spec.dcc && spec.marker == 0 && !name.is_empty() && name.len() < hs::LOGIN_MIN {
        return Err(ConnError::LoginTooShort(name.len()));
    }
    if name.len() > hs::LOGIN_MAX {
        return Err(ConnError::LoginTooLong(name.len()));
    }

    if spec.dcc {
        // No login field at all, and field20 stays whatever we chose: it is
        // the position we demand of the peer, not a DCC-specific value.
        return Ok(hs::build_opener_raw(
            b"",
            words,
            spec.version.unwrap_or(hs::VERSION_NO_LOGIN),
            spec.field20,
            0,
            None,
        )?);
    }

    let field_len = if spec.marker != 0 {
        // A transfer opener's field is the eight bytes the user id lives in
        // (§7.4), whatever else was asked for.
        8
    } else {
        spec.field_len
            .unwrap_or_else(|| hs::login_field_len(name.len()))
    };
    let version = spec
        .version
        .unwrap_or_else(|| hs::opener_version(name.len()));
    let user_id = if spec.marker != 0 {
        Some(spec.marker)
    } else {
        None
    };
    Ok(hs::build_opener_raw(
        name, words, version, spec.field20, field_len, user_id,
    )?)
}

// --- the connection --------------------------------------------------------

/// One KDX connection: a socket, the key its frames are enciphered under, and
/// the sequence counter both the frame header and its padding are seeded from.
pub struct Conn {
    stream: TcpStream,
    ek: ExpandedKey,
    master: [u8; MASTER_LEN],
    seq: u32,
    host: String,
    port: u16,
    /// The 32 bytes a Server Info (105) hands over, which key a transfer link
    /// (§7.4). `None` until one has been read — the Python leaves the
    /// attribute undefined until then and raises `AttributeError` from
    /// `download()`, which is the same condition said less clearly.
    transfer_master: Option<[u8; MASTER_LEN]>,
    /// Our own user id, from the same 105 (§7.4).
    user_id: Option<u64>,
    max_payload: u32,
    trace: Option<Trace>,
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Neither the key nor the master key is printed: a debug line is the
        // easiest place to leak one into a log.
        f.debug_struct("Conn")
            .field("addr", &format_args!("{}:{}", self.host, self.port))
            .field("seq", &self.seq)
            .field("user_id", &self.user_id)
            .field("has_transfer_key", &self.transfer_master.is_some())
            .field("max_payload", &self.max_payload)
            .field("traced", &self.trace.is_some())
            .finish()
    }
}

impl Conn {
    // -- opening ------------------------------------------------------------

    /// Log in to a KDX server (§4): keyed by `SHA1(password)` (§4.4), with the
    /// account name in the opener.
    ///
    /// The password is bytes, not text, because the key is a hash of exactly
    /// these bytes and an encoding chosen here would be invisible until the
    /// server answered `0x01`. See [`latin1`].
    pub fn connect_login(
        host: &str,
        port: u16,
        login: &str,
        password: &[u8],
    ) -> Result<Conn, ConnError> {
        let master = master_key(password);
        Self::connect_with(host, port, &master, &OpenerSpec::login(login))
    }

    /// Dial another client's DCC port (§8). No login, so the link is keyed
    /// with the guest key — the constant every vendor binary carries inline —
    /// and the opener is the 36-byte no-login shape.
    pub fn connect_dcc(host: &str, port: u16) -> Result<Conn, ConnError> {
        Self::connect_with(host, port, &GUEST_KEY, &OpenerSpec::dcc())
    }

    /// Dial a KDX tracker (§7.9a).
    ///
    /// Byte-identical to [`Conn::connect_dcc`] — a tracker takes the same
    /// no-login opener and the same guest key, which is why the manual tells
    /// you to leave login and password empty for one. Kept as its own name
    /// because "connected to a tracker" and "connected to a peer" are
    /// different things to say to a user.
    pub fn connect_tracker(host: &str, port: u16) -> Result<Conn, ConnError> {
        Self::connect_with(host, port, &GUEST_KEY, &OpenerSpec::dcc())
    }

    /// Dial a peer's voice port (§9.2).
    ///
    /// Keyed by the first 32 bytes of the **dialled** peer's SKPK (117), not
    /// by the guest key and not by the initiator's own SKPK. Decoding a voice
    /// link with the initiator's key yields nothing at all, which once made
    /// the whole capture look like a dead end.
    pub fn connect_voice(host: &str, port: u16, skpk: &[u8]) -> Result<Conn, ConnError> {
        // The SKPK arrived in a 117 frame, so its length is the peer's word
        // and not ours to assume.
        if skpk.len() < MASTER_LEN {
            return Err(ConnError::Malformed(
                "a voice link is keyed by the first 32 bytes of the peer's SKPK (117), \
                 and this one is shorter than that",
            ));
        }
        let mut master = [0u8; MASTER_LEN];
        master.copy_from_slice(&skpk[..MASTER_LEN]);
        Self::connect_with(host, port, &master, &OpenerSpec::voice())
    }

    /// Open a file-transfer connection (§7.4): keyed by the 32 bytes Server
    /// Info handed over, and carrying this session's user id in the opener.
    ///
    /// The host and port are the control connection's — see [`Conn::addr`].
    /// The returned connection carries [`TRANSFER_TIMEOUT`] in both
    /// directions, which is the timeout the Python's `download()` and
    /// `upload()` leave on their socket.
    pub fn connect_transfer(
        host: &str,
        port: u16,
        transfer_master: &[u8; MASTER_LEN],
        user_id: u32,
    ) -> Result<Conn, ConnError> {
        Self::connect_transfer_with_trace(host, port, transfer_master, user_id, None)
    }

    /// The same, bracketed by the two [`Dir::Xfer`] notes.
    ///
    /// A transfer link is a second socket, so it is invisible in a
    /// control-connection trace unless it says so itself — and §7.4 is
    /// explicit that the refusal subtype `0x01` names no cause at all, so a
    /// wrong transfer key, a wrong user id and a wrong opener are one single
    /// symptom on the wire. The `-1` note (the key and address this link is
    /// using) and the `-2` note (the handshake failed, and how) are the only
    /// things that tell them apart, which is why the Python writes exactly
    /// this pair and why they are worth carrying across.
    ///
    /// The `-1` note contains the transfer key. That is deliberate — it is
    /// half of what the note is for — and it is why tracing is off unless a
    /// caller asks for it: a trace file is a debugging artefact and not a log.
    ///
    /// It is written before the dial, where the Python writes it after: an
    /// address that refuses the connection deserves a line naming it just as
    /// much as one that refuses the handshake, and it makes `-2` cover both
    /// stages. The text stays the Python's, since the error it quotes already
    /// says which stage produced it.
    pub fn connect_transfer_with_trace(
        host: &str,
        port: u16,
        transfer_master: &[u8; MASTER_LEN],
        user_id: u32,
        mut trace: Option<Trace>,
    ) -> Result<Conn, ConnError> {
        // The Python falls back to `self.user_id or 1`, a fossil of the era
        // when this field was thought to be a constant. It is right only for
        // the first session on a freshly started server; anywhere else the
        // server refuses with `0x01`, which is indistinguishable from a wrong
        // key. A loud failure beats a refusal that names the wrong cause.
        if user_id == 0 {
            return Err(ConnError::BadUserId(0));
        }
        if let Some(f) = trace.as_mut() {
            let key: String = transfer_master.iter().map(|b| format!("{b:02x}")).collect();
            f(
                Dir::Xfer,
                -1,
                format!("key={key} addr={host}:{port}").as_bytes(),
            );
        }
        match Self::connect_inner(
            host,
            port,
            transfer_master,
            &OpenerSpec::transfer(user_id),
            trace,
        ) {
            Ok(mut conn) => {
                // The Python's transfer socket keeps the timeout it was
                // created with for every read and send after the handshake
                // (§7.4); ours is created by the shared path, so it is set
                // here instead of being inherited.
                conn.set_read_timeout(Some(TRANSFER_TIMEOUT))?;
                conn.set_write_timeout(Some(TRANSFER_TIMEOUT))?;
                Ok(conn)
            }
            Err((e, mut trace)) => {
                if let Some(f) = trace.as_mut() {
                    f(Dir::Xfer, -2, format!("handshake failed: {e}").as_bytes());
                }
                Err(e)
            }
        }
    }

    /// The general form the five above are thin wrappers over.
    pub fn connect_with(
        host: &str,
        port: u16,
        master: &[u8; MASTER_LEN],
        spec: &OpenerSpec<'_>,
    ) -> Result<Conn, ConnError> {
        Self::connect_with_trace(host, port, master, spec, None)
    }

    /// The same, with the trace hook installed before the handshake runs.
    ///
    /// The Python sets `client.trace` on the object and then calls `connect`,
    /// so a trace covers the opener and the token too. A Rust constructor
    /// returns the object only after the handshake, so the hook has to arrive
    /// here or those four messages cannot be captured at all — and they are
    /// the ones worth capturing, because a refusal says nothing about which of
    /// the key or the opener was wrong (§7.4).
    pub fn connect_with_trace(
        host: &str,
        port: u16,
        master: &[u8; MASTER_LEN],
        spec: &OpenerSpec<'_>,
        trace: Option<Trace>,
    ) -> Result<Conn, ConnError> {
        Self::connect_inner(host, port, master, spec, trace).map_err(|(e, _)| e)
    }

    /// Dial and hand shake, giving the trace hook back if it fails.
    ///
    /// The hook is moved into the [`Conn`], and a [`Conn`] whose handshake
    /// failed is dropped — taking with it the ability to write the one note
    /// that says so. So the failure path returns the hook rather than dropping
    /// it; [`Conn::connect_transfer_with_trace`] is the caller with something
    /// to say (§7.4).
    fn connect_inner(
        host: &str,
        port: u16,
        master: &[u8; MASTER_LEN],
        spec: &OpenerSpec<'_>,
        trace: Option<Trace>,
    ) -> Result<Conn, (ConnError, Option<Trace>)> {
        // The Python's `create_connection(timeout=...)` leaves the timeout on
        // the socket for the handshake that follows, so both directions carry
        // it. TCP_NODELAY is deliberately *not* set: the Python does not set
        // it either, and the vendor's split header/data writes still arrive as
        // one frame.
        let stream = match dial(host, port).and_then(|s| {
            s.set_write_timeout(Some(CONNECT_TIMEOUT))?;
            s.set_read_timeout(Some(CONNECT_TIMEOUT))?;
            Ok(s)
        }) {
            Ok(s) => s,
            Err(e) => return Err((e, trace)),
        };

        let mut conn = Conn {
            stream,
            ek: expand(master),
            master: *master,
            // Drawn once, here, and carried through the handshake into the §3
            // frames (§3.3). The Python seeds a counter in its constructor and
            // then throws it away when the handshake returns its own; there is
            // only ever one counter, so there is only one place to draw it.
            seq: random_u32(),
            host: host.to_string(),
            port,
            transfer_master: None,
            user_id: None,
            max_payload: DEFAULT_MAX_PAYLOAD,
            trace,
        };
        match conn
            .run_handshake(spec)
            .and_then(|()| conn.set_read_timeout(Some(DEFAULT_READ_TIMEOUT)))
        {
            Ok(()) => Ok(conn),
            Err(e) => Err((e, conn.trace.take())),
        }
    }

    /// Wrap a socket whose handshake someone else already ran — the server
    /// side, which learns the key *during* the handshake rather than before
    /// it.
    ///
    /// `seq` is the counter the handshake left behind, not the next frame's
    /// number: [`Conn::next_seq`] pre-increments.
    pub fn from_parts(
        stream: TcpStream,
        ek: ExpandedKey,
        master: [u8; MASTER_LEN],
        seq: u32,
    ) -> Conn {
        let (host, port) = match stream.peer_addr() {
            Ok(a) => (a.ip().to_string(), a.port()),
            // An accepted socket always has a peer, but asking can still fail
            // if it died between accept and here, and that is not a reason to
            // refuse to wrap it.
            Err(_) => (String::new(), 0),
        };
        Conn {
            stream,
            ek,
            master,
            seq,
            host,
            port,
            transfer_master: None,
            user_id: None,
            max_payload: DEFAULT_MAX_PAYLOAD,
            trace: None,
        }
    }

    /// Run opener → challenge → token → accept (§4.1a) on the open socket.
    ///
    /// Every byte layout here belongs to [`crate::handshake`]; what this adds
    /// is the trace hook, the read diagnostics of [`read_exact`], and the
    /// story-position check below.
    fn run_handshake(&mut self, spec: &OpenerSpec<'_>) -> Result<(), ConnError> {
        let words = session_words();
        let opener = build_opener(spec, words)?;

        // The client speaks first. protocol.md's §4.1a exchange table opens
        // with a row 0 showing an 8-byte greeting `01000b0000005309` from the
        // server, and §4's own `CONFIRMED` opening paragraph contradicts it:
        // a bare connection is accepted, held open, and sent zero bytes. The
        // Python never reads a greeting and logs in to real servers. Reading
        // one here would block forever.
        let seq = self.next_seq();
        let msg = hs::frame(&opener, seq)
            .ok_or(ConnError::Malformed("the opener is not a whole number of dwords"))?;
        self.trace_out(Dir::HsTx, 0, &opener);
        self.write_all(&msg)?;

        let mut raw = [0u8; hs::CHALLENGE_LEN];
        read_exact(&mut self.stream, &mut raw, 0)?;
        let (plain, _) = hs::deframe(&raw).ok_or(ConnError::Malformed(
            "the challenge is not a whole number of dwords",
        ))?;
        self.trace_out(Dir::HsRx, 0, &plain);
        let ch = hs::parse_challenge(&plain).ok_or(ConnError::Malformed(
            "the challenge is shorter than its 36 bytes",
        ))?;
        // %TXP is the only field checked, deliberately: the version differs
        // between a server and a DCC peer, and field20 is the peer's free
        // choice (§4.1a).
        if ch.magic1 != hs::MAGIC_TXP {
            return Err(ConnError::NotKdx(ch.magic1));
        }

        // `story_pos` is a u16 straight off the wire. The Python indexes the
        // blob with it and lets a short slice *shrink* the token — position
        // 1720 yields a 43-byte handshake message, which desynchronises the
        // stream, and 1740 and up raise. A vendor server never does this, but
        // a DCC peer is another client, and nothing arriving from a socket is
        // allowed to make us send nonsense. protocol.md §4.1a chooses
        // `random mod (len - 19)`, so the last position that has twenty bytes
        // behind it is 1719 and it is legal even though our own server never
        // picks it.
        // The constant, not the expression again: the two were written out
        // separately and would have drifted the moment either moved.
        let max = hs::STORY_POS_MAX as u16;
        if ch.story_pos > max {
            return Err(ConnError::BadStoryPos {
                pos: ch.story_pos,
                max,
            });
        }

        // Each side signs the *other* side's nonces and answers at the
        // position the other side named (§4.3, §8.2).
        let tok = hs::token_for(&self.master, &self.ek, ch.words, ch.story_pos as usize);
        // The token's framing throws this value away — a token keeps its own
        // dword 0, which is the first word of the ciphertext — but the counter
        // still advances, because it runs on into the §3 frames and the port
        // is only byte-comparable with the Python if it does (§3.3).
        self.next_seq();
        let msg = hs::frame_token(&tok)
            .ok_or(ConnError::Malformed("the token is not 44 bytes"))?;
        self.trace_out(Dir::HsTx, 0, &tok);
        self.write_all(&msg)?;

        let mut raw = [0u8; hs::TOKEN_LEN];
        read_exact(&mut self.stream, &mut raw, 0)?;
        let (accept, _) = hs::deframe(&raw).ok_or(ConnError::Malformed(
            "the accept is not a whole number of dwords",
        ))?;
        self.trace_out(Dir::HsRx, 0, &accept);
        // One byte deep, as the Python is. The accept is a proof — it signs
        // our nonces and quotes the story at the position we demanded at
        // opener +0x14 — and we check none of it, so a peer holding no key at
        // all can complete a handshake with us and only fail on the first real
        // frame. Our *server* has to produce a correct accept because a vendor
        // client does check (§8.2); this asymmetry is deliberate on the client
        // side and is the obvious candidate for later strictness.
        match accept.get(40) {
            Some(&hs::SUBTYPE_TOKEN) => Ok(()),
            Some(&subtype) => Err(ConnError::Refused { subtype }),
            None => Err(ConnError::Malformed("the accept is shorter than 41 bytes")),
        }
    }

    // -- traffic ------------------------------------------------------------

    /// Encipher and send one §3 frame. Consumes one sequence number.
    pub fn send_message(&mut self, msgtype: u32, payload: &[u8]) -> Result<(), ConnError> {
        self.trace_out(Dir::Tx, i64::from(msgtype), payload);
        let wire = self.encode_message(msgtype, payload);
        self.write_all(&wire)
    }

    /// Build a wire frame without sending it, consuming one sequence number.
    ///
    /// Uploads need this: the whole file goes in one 417 frame (§7.4) and that
    /// frame is handed to the socket in slices, so the bytes have to exist
    /// before the first write.
    pub fn encode_message(&mut self, msgtype: u32, payload: &[u8]) -> Vec<u8> {
        // One value, two uses: the sequence number is the header's field0
        // *and* the seed of the LCG that fills the short final block (§3.2).
        // If they ever drift apart the frame still decodes, but its padding
        // stops being what a vendor client would emit — and byte-exactness
        // against a capture is the only check that catches a key-schedule or
        // framing regression.
        let field0 = self.next_seq();
        frame::encode(&self.ek, msgtype, payload, field0, FRAGMENT_COUNTER)
    }

    /// Raw write, for the sliced sends above. Does not touch the counter.
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<(), ConnError> {
        self.stream.write_all(bytes)?;
        Ok(())
    }

    /// Read exactly one §3 frame: the header block, then the padded payload.
    ///
    /// The header is deciphered on its own because its length field is the
    /// only way to know how much more to read; because the cipher is ECB that
    /// is identical to deciphering the whole frame at once. A zero-length
    /// frame reads no body at all, which is how a 414 or a 417 terminates a
    /// transfer.
    ///
    /// `field0` and the counter come back in the header and are never
    /// validated: the peer has its own sequence and neither side checks the
    /// other's.
    pub fn read_frame(&mut self) -> Result<(Header, Vec<u8>), ConnError> {
        let mut hdr_wire = [0u8; HEADER_LEN];
        read_exact(&mut self.stream, &mut hdr_wire, 0)?;
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(&self.ek, &hdr_wire)));

        // The length arrives from the network and is about to size an
        // allocation, so it is checked before it is believed: a corrupt or
        // hostile header claiming 0xFFFFFFFF asks for 4 GiB. `kdx_proto`'s
        // own `decode` refuses a length that overruns its buffer, but that
        // check cannot apply here — the buffer is sized *from* the length.
        // Past this point the stream cannot be resynchronised, so the
        // connection is finished rather than the frame skipped.
        if hdr.length > self.max_payload {
            return Err(ConnError::FrameTooLarge {
                length: hdr.length,
                max: self.max_payload,
            });
        }

        let len = hdr.length as usize;
        let payload = if len > 0 {
            // Padded to the cipher's block, not to the header's length: the
            // two are both 16 and only one of them is the reason (§3.2).
            let pad = (BLOCK_LEN - len % BLOCK_LEN) % BLOCK_LEN;
            // A u32 length plus its padding overflows a 32-bit `usize`, and
            // the length came off the wire. Unreachable at the default limit
            // and one line to make it stay unreachable at any other.
            let total = len.checked_add(pad).ok_or(ConnError::FrameTooLarge {
                length: hdr.length,
                max: self.max_payload,
            })?;
            let mut body = vec![0u8; total];
            read_exact(&mut self.stream, &mut body, HEADER_LEN)?;
            let mut plain = ecb_decrypt(&self.ek, &body).ok_or(ConnError::Malformed(
                "a frame body is a whole number of 16-byte blocks, and this one is not",
            ))?;
            plain.truncate(len);
            plain
        } else {
            Vec::new()
        };

        self.capture_server_info(hdr.msgtype, &payload);
        self.trace_out(Dir::Rx, i64::from(hdr.msgtype), &payload);
        Ok((hdr, payload))
    }

    /// Steal the transfer key and our user id out of a Server Info (§7.4,
    /// §6.2).
    ///
    /// A codec with a side effect, and deliberately so: *every* path that
    /// reads frames — a CLI, a GUI reader thread, a test script — needs the
    /// transfer key, and a download opened without it fails at its handshake
    /// with the same generic refusal as a wrong password. Putting it in one
    /// caller would mean the others silently could not transfer.
    ///
    /// The two fields are guarded independently. A short 105 sets what it can
    /// and skips the rest; it is never an error.
    fn capture_server_info(&mut self, msgtype: u32, payload: &[u8]) {
        if msgtype != SERVER_INFO {
            return;
        }
        // `SHA1(password)[0:16] || 16 random session bytes`, fresh per login
        // (§7.4). A second 105 would rekey future transfers, which is
        // untested and harmless: the key it carries is the current one.
        if payload.len() >= MASTER_LEN {
            let mut key = [0u8; MASTER_LEN];
            key.copy_from_slice(&payload[..MASTER_LEN]);
            self.transfer_master = Some(key);
        }
        if payload.len() >= SERVER_INFO_USER_ID + 8 {
            let mut id = [0u8; 8];
            id.copy_from_slice(&payload[SERVER_INFO_USER_ID..SERVER_INFO_USER_ID + 8]);
            self.user_id = Some(u64::from_be_bytes(id));
        }
    }

    // -- counter ------------------------------------------------------------

    /// Advance and return the sequence number.
    ///
    /// Pre-increment: the value returned is the one that goes on the wire, and
    /// the base drawn at connect time is never itself sent (§3.3). With base
    /// *B* the opener carries *B+1*, the token *B+2* and the first application
    /// frame *B+3*.
    pub fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1);
        self.seq
    }

    /// The last sequence number used, which is the base until the first
    /// message goes out.
    pub fn seq(&self) -> u32 {
        self.seq
    }

    // -- state captured from 105 --------------------------------------------

    /// The key a transfer link is opened under (§7.4), once a Server Info has
    /// been read.
    pub fn transfer_master(&self) -> Option<&[u8; MASTER_LEN]> {
        self.transfer_master.as_ref()
    }

    /// This session's own user id (§7.4). A u64 on the wire.
    pub fn user_id(&self) -> Option<u64> {
        self.user_id
    }

    /// The same id narrowed to the u32 a transfer opener's field holds (§7.4).
    ///
    /// The narrowing is a real truncation point, if an unreachable one: no
    /// server has ever numbered a session above 2^32. Both the missing id and
    /// the out-of-range one fail here rather than at the peer, which answers
    /// either with the blanket `0x01`.
    pub fn transfer_user_id(&self) -> Result<u32, ConnError> {
        match self.user_id {
            Some(id) if id > 0 && id <= u64::from(u32::MAX) => Ok(id as u32),
            Some(id) => Err(ConnError::BadUserId(id)),
            None => Err(ConnError::BadUserId(0)),
        }
    }

    /// The 32-byte master key this connection is keyed with (§4.4).
    pub fn master(&self) -> &[u8; MASTER_LEN] {
        &self.master
    }

    /// The expanded key (§5.3). A reader thread clones this rather than
    /// holding a lock on the whole connection.
    pub fn key(&self) -> &ExpandedKey {
        &self.ek
    }

    /// The host and port this connection was opened to — what a transfer link
    /// needs, since it is a second connection to the same place (§7.4).
    pub fn addr(&self) -> (&str, u16) {
        (&self.host, self.port)
    }

    // -- plumbing -----------------------------------------------------------

    /// `None` blocks forever, which is what a background reader wants: a
    /// timeout part-way through a frame consumes bytes and desynchronises the
    /// stream, and on Unix it arrives as an `io::Error` that is easy to
    /// mistake for a disconnect.
    pub fn set_read_timeout(&mut self, t: Option<Duration>) -> Result<(), ConnError> {
        check_timeout(t)?;
        self.stream.set_read_timeout(t)?;
        Ok(())
    }

    pub fn set_write_timeout(&mut self, t: Option<Duration>) -> Result<(), ConnError> {
        check_timeout(t)?;
        self.stream.set_write_timeout(t)?;
        Ok(())
    }

    /// The largest payload an inbound frame may claim. See
    /// [`DEFAULT_MAX_PAYLOAD`]: policy, not a recovered constant.
    pub fn set_max_payload(&mut self, max: u32) {
        self.max_payload = max;
    }

    pub fn max_payload(&self) -> u32 {
        self.max_payload
    }

    /// A second handle on the same socket, so one thread can read while
    /// another shuts the socket down to wake it.
    pub fn try_clone_stream(&self) -> Result<TcpStream, ConnError> {
        Ok(self.stream.try_clone()?)
    }

    /// Shut the socket down in both directions.
    ///
    /// Closing a socket does not wake a read blocked on it in another thread,
    /// so without this a reader lingers until the peer says something. The
    /// error is worth returning but rarely worth acting on: a socket that is
    /// already gone is not a failure at close time, which is why the Python
    /// wraps both the shutdown and the close in "ignore it".
    pub fn shutdown(&self) -> Result<(), ConnError> {
        self.stream.shutdown(Shutdown::Both)?;
        Ok(())
    }

    pub fn peer_addr(&self) -> Result<SocketAddr, ConnError> {
        Ok(self.stream.peer_addr()?)
    }

    /// Capture hook. Off unless set; never on by default, because a trace of a
    /// live session contains other people's messages.
    pub fn set_trace(&mut self, f: Option<Trace>) {
        self.trace = f;
    }

    fn trace_out(&mut self, dir: Dir, msgtype: i64, bytes: &[u8]) {
        if let Some(f) = self.trace.as_mut() {
            f(dir, msgtype, bytes);
        }
    }
}

// --- socket helpers --------------------------------------------------------

/// Connect to the first address that answers, within [`CONNECT_TIMEOUT`] for
/// the whole list.
///
/// `TcpStream::connect` would try every address with no bound on the total,
/// and `connect_timeout` bounds one address at a time, so the total is kept
/// here: a deadline is fixed once and each candidate is given only what is
/// left of it. A host with both an A and a AAAA record, one of which
/// blackholes, is exactly the tracker-listing case — spending the full timeout
/// on every candidate would take two or three times the number
/// [`CONNECT_TIMEOUT`] names, which is the frozen client that constant exists
/// to prevent. This is stricter than the Python, whose `create_connection`
/// spends its timeout again on each address.
///
/// The budget starts *after* resolution: `to_socket_addrs` blocks in the
/// resolver and std gives no way to bound that, and a budget already spent on
/// DNS would fail every candidate untried and report a timeout against a host
/// nothing had dialled.
fn dial(host: &str, port: u16) -> Result<TcpStream, ConnError> {
    let addrs = (host, port).to_socket_addrs()?;
    // Held as a start plus a saturating subtraction rather than as an
    // `Instant + Duration` deadline, because that addition is the one
    // arithmetic here that can panic on overflow. `elapsed` saturates.
    let started = Instant::now();
    let mut last: Option<io::Error> = None;
    for addr in addrs {
        let left = CONNECT_TIMEOUT.saturating_sub(started.elapsed());
        // `connect_timeout` refuses a zero duration with `InvalidInput`, and
        // the budget running out is not bad input: stop and report the last
        // real failure, which is the timeout that consumed it.
        if left.is_zero() {
            break;
        }
        match TcpStream::connect_timeout(&addr, left) {
            Ok(s) => return Ok(s),
            Err(e) => last = Some(e),
        }
    }
    Err(ConnError::Io(last.unwrap_or_else(|| {
        io::Error::new(
            ErrorKind::NotFound,
            format!("no address for {host}:{port}"),
        )
    })))
}

/// Whether an error is a socket timeout.
///
/// Both kinds have to be handled: `std` maps a `SO_RCVTIMEO` expiry to
/// `WouldBlock` on Unix and to `TimedOut` on Windows, and a client that knows
/// only one of them treats the other as an unexplained I/O failure.
fn is_timeout(e: &io::Error) -> bool {
    matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut)
}

/// Zero is `InvalidInput` to a Rust socket, where `settimeout(0)` in Python
/// means non-blocking. Nothing in the Python passes 0, but saying so here
/// beats surfacing an `InvalidInput` from three layers down.
fn check_timeout(t: Option<Duration>) -> Result<(), ConnError> {
    if t == Some(Duration::ZERO) {
        return Err(ConnError::Io(io::Error::new(
            ErrorKind::InvalidInput,
            "a zero timeout would make the socket non-blocking; pass None to block instead",
        )));
    }
    Ok(())
}

/// Fill `buf` completely, or say how far it got.
///
/// Hand-written rather than `Read::read_exact` for three reasons, each of
/// which has cost someone an afternoon:
///
/// * the "closed after 12/16" diagnostic, which `read_exact` collapses into a
///   bare `UnexpectedEof`;
/// * `Interrupted` (EINTR) must be retried rather than reported — Python
///   retries it inside `recv` since PEP 475, so the reference implementation
///   has no visible handling of it at all;
/// * `already` says how many bytes of *this frame* were consumed before the
///   call, so a timeout that arrives mid-frame can be reported as
///   [`ConnError::Desynchronised`] rather than as an ordinary timeout the
///   caller might retry into a stream that no longer has a frame boundary
///   where it thinks.
fn read_exact(stream: &mut TcpStream, buf: &mut [u8], already: usize) -> Result<(), ConnError> {
    let want = buf.len();
    let mut got = 0;
    while got < want {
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

// --- tests -----------------------------------------------------------------
//
// A loopback pair stands in for a peer: everything below either builds bytes
// the Python's vectors already fix, or drives `read_frame` with frames
// `kdx-proto` built, so nothing here is the port agreeing with itself about
// the wire.

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    const WORDS: [u32; 3] = [0x0102_0304, 0x0506_0708, 0x090a_0b0c];

    /// A connected pair keyed alike, with the far end left raw so a test can
    /// write whatever bytes it wants to.
    fn pair(seq: u32) -> (Conn, TcpStream, ExpandedKey) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let client = TcpStream::connect(addr).expect("loopback connect");
        let (server, _) = listener.accept().expect("loopback accept");
        let master = master_key(b"secret");
        let ek = expand(&master);
        (
            Conn::from_parts(client, ek.clone(), master, seq),
            server,
            ek,
        )
    }

    #[test]
    fn openers_match_the_python() {
        // Hand-typed bytes, *not* read from `tests/vectors.txt` — nothing
        // here reads that file yet, and saying otherwise hid a disagreement
        // for a while: `gen_net_vectors.py` builds its marker row without a
        // `version` or a `field20`, so the file's transfer opener came out at
        // 0x01100000/0x00000205. These bytes are the right ones. §7.4 records
        // a captured transfer opener at version 0x01100005 with field20
        // 0x00000332, and `client.py`'s `download()` passes exactly those, so
        // the generator is the side that disagrees with both.
        //
        // What the test is for: `OpenerSpec` and `handshake::OpenerKind` are
        // two doors to one layout and have to agree, since a caller may take
        // either.
        let cases: [(OpenerSpec<'_>, &str); 5] = [
            (
                OpenerSpec::login("bob"),
                "0000000025545850254b445801100003000000000000020504030201080706050c0b0a09626f6200",
            ),
            (
                OpenerSpec::login("abcd"),
                "0000000025545850254b445801100004000000000000020504030201080706050c0b0a0961626364",
            ),
            (
                OpenerSpec::dcc(),
                "0000000025545850254b445801100000000000000000020504030201080706050c0b0a09",
            ),
            (
                OpenerSpec::transfer(975),
                "0000000025545850254b445801100005000000000000033204030201080706050c0b0a0900000003cf000000",
            ),
            (
                OpenerSpec::voice(),
                "0000000025545850254b445801100005000000000000020104030201080706050c0b0a090000000000000000",
            ),
        ];
        for (spec, want) in cases {
            let got = build_opener(&spec, WORDS).expect("a shape the vectors cover");
            assert_eq!(hexs(&got), want, "{spec:?}");
        }
    }

    #[test]
    fn the_login_window_is_enforced_locally() {
        assert!(matches!(
            build_opener(&OpenerSpec::login("ab"), WORDS),
            Err(ConnError::LoginTooShort(2))
        ));
        let long = "a".repeat(hs::LOGIN_MAX + 1);
        assert!(matches!(
            build_opener(&OpenerSpec::login(&long), WORDS),
            Err(ConnError::LoginTooLong(32))
        ));
        // The guard has four conditions, and these three shapes each trip a
        // different one: an empty login is not a short login.
        assert!(build_opener(&OpenerSpec::dcc(), WORDS).is_ok());
        assert!(build_opener(&OpenerSpec::voice(), WORDS).is_ok());
        assert!(build_opener(&OpenerSpec::transfer(1), WORDS).is_ok());
    }

    #[test]
    fn a_transfer_opener_needs_a_real_user_id() {
        assert!(matches!(
            Conn::connect_transfer("127.0.0.1", 1, &[0u8; MASTER_LEN], 0),
            Err(ConnError::BadUserId(0))
        ));
    }

    #[test]
    fn the_counter_pre_increments_and_wraps() {
        let (mut c, _srv, _ek) = pair(0x3202_A560);
        // §3.3's worked example: the base is never sent.
        assert_eq!(c.next_seq(), 0x3202_A561);
        assert_eq!(c.next_seq(), 0x3202_A562);
        assert_eq!(c.seq(), 0x3202_A562);

        let (mut c, _srv, _ek) = pair(u32::MAX);
        assert_eq!(c.next_seq(), 0);
    }

    #[test]
    fn encode_message_ties_field0_to_the_padding_seed() {
        let (mut c, _srv, ek) = pair(41);
        let wire = c.encode_message(200, b"hello");
        // Same seed in the header and in the LCG pad, which is what
        // `frame::encode` guarantees when it is handed one value.
        assert_eq!(wire, frame::encode(&ek, 200, b"hello", 42, 0));
        assert_eq!(c.seq(), 42);
    }

    #[test]
    fn read_frame_reads_one_frame_and_steals_the_transfer_key() {
        let (mut c, mut srv, ek) = pair(0);
        let mut payload = vec![0u8; 0x28];
        payload[..MASTER_LEN].copy_from_slice(&[0xAB; MASTER_LEN]);
        payload[SERVER_INFO_USER_ID..].copy_from_slice(&975u64.to_be_bytes());
        srv.write_all(&frame::encode(&ek, SERVER_INFO, &payload, 7, 0))
            .expect("write");

        let (hdr, got) = c.read_frame().expect("one frame");
        assert_eq!(hdr.msgtype, SERVER_INFO);
        assert_eq!(hdr.field0, 7);
        assert_eq!(got, payload);
        assert_eq!(c.transfer_master(), Some(&[0xAB; MASTER_LEN]));
        assert_eq!(c.user_id(), Some(975));
        assert_eq!(c.transfer_user_id().expect("a usable id"), 975);
    }

    #[test]
    fn a_short_server_info_sets_what_it_can() {
        let (mut c, mut srv, ek) = pair(0);
        srv.write_all(&frame::encode(&ek, SERVER_INFO, &[0xCD; MASTER_LEN], 1, 0))
            .expect("write");
        c.read_frame().expect("one frame");
        assert_eq!(c.transfer_master(), Some(&[0xCD; MASTER_LEN]));
        assert_eq!(c.user_id(), None);
        // And the id is then the loud failure, not the Python's fallback of 1.
        assert!(matches!(
            c.transfer_user_id(),
            Err(ConnError::BadUserId(0))
        ));
    }

    #[test]
    fn a_zero_length_frame_reads_no_body() {
        let (mut c, mut srv, ek) = pair(0);
        // How a 414 or a 417 says a transfer is over (§7.4).
        srv.write_all(&frame::encode(&ek, 417, b"", 3, 0))
            .expect("write");
        let (hdr, payload) = c.read_frame().expect("one frame");
        assert_eq!((hdr.msgtype, hdr.length), (417, 0));
        assert!(payload.is_empty());
    }

    #[test]
    fn an_oversized_length_is_refused_before_it_is_allocated() {
        let (mut c, mut srv, ek) = pair(0);
        c.set_max_payload(16);
        srv.write_all(&frame::encode(&ek, 300, &[0u8; 32], 1, 0))
            .expect("write");
        assert!(matches!(
            c.read_frame(),
            Err(ConnError::FrameTooLarge {
                length: 32,
                max: 16
            })
        ));
    }

    #[test]
    fn a_peer_that_hangs_up_mid_header_says_how_far_it_got() {
        let (mut c, mut srv, _ek) = pair(0);
        srv.write_all(&[0u8; 8]).expect("write");
        srv.shutdown(Shutdown::Both).expect("shutdown");
        assert!(matches!(
            c.read_frame(),
            Err(ConnError::Closed { got: 8, want: 16 })
        ));
    }

    #[test]
    fn a_timeout_mid_frame_is_desynchronisation_and_at_a_boundary_is_not() {
        let (mut c, mut srv, ek) = pair(0);
        c.set_read_timeout(Some(Duration::from_millis(50)))
            .expect("a timeout");
        // Nothing consumed yet: an ordinary timeout the caller may retry.
        match c.read_frame() {
            Err(ConnError::Io(e)) => assert!(is_timeout(&e), "{e}"),
            other => panic!("expected a timeout, got {other:?}"),
        }
        // A whole header and part of a body: the stream is now mid-frame.
        let wire = frame::encode(&ek, 300, &[0u8; 32], 1, 0);
        srv.write_all(&wire[..HEADER_LEN + 8]).expect("write");
        assert!(matches!(c.read_frame(), Err(ConnError::Desynchronised)));
        drop(srv);
    }

    #[test]
    fn a_zero_timeout_is_refused_here_rather_than_in_libc() {
        let (mut c, _srv, _ek) = pair(0);
        assert!(c.set_read_timeout(Some(Duration::ZERO)).is_err());
        assert!(c.set_write_timeout(Some(Duration::ZERO)).is_err());
        assert!(c.set_read_timeout(None).is_ok());
    }

    #[test]
    fn the_trace_hook_sees_both_directions() {
        use std::sync::mpsc;
        let (mut c, mut srv, ek) = pair(0);
        let (tx, rx) = mpsc::channel();
        c.set_trace(Some(Box::new(move |dir, msgtype, bytes| {
            let _ = tx.send((dir, msgtype, bytes.to_vec()));
        })));
        c.send_message(105, b"out").expect("send");
        srv.write_all(&frame::encode(&ek, 106, b"in", 1, 0))
            .expect("write");
        c.read_frame().expect("one frame");
        assert_eq!(rx.recv().expect("a tx trace"), (Dir::Tx, 105, b"out".to_vec()));
        assert_eq!(rx.recv().expect("an rx trace"), (Dir::Rx, 106, b"in".to_vec()));
    }

    #[test]
    fn a_failed_transfer_handshake_writes_both_xfer_notes() {
        use std::sync::mpsc;
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        // A peer that accepts and then says nothing is the shape a refusal
        // takes when the far end is not a KDX server at all; what matters is
        // that the handshake fails on a socket the control-connection trace
        // never sees, which is the case §7.4's blanket `0x01` cannot explain.
        let peer = std::thread::spawn(move || {
            if let Ok((s, _)) = listener.accept() {
                let _ = s.shutdown(Shutdown::Both);
            }
        });
        let (tx, rx) = mpsc::channel();
        let err = Conn::connect_transfer_with_trace(
            "127.0.0.1",
            addr.port(),
            &[0x5A; MASTER_LEN],
            975,
            Some(Box::new(move |dir, msgtype, bytes| {
                let _ = tx.send((dir, msgtype, bytes.to_vec()));
            })),
        )
        .expect_err("a peer that hung up");

        let (dir, msgtype, note) = rx.recv().expect("the -1 note");
        assert_eq!((dir, msgtype), (Dir::Xfer, -1));
        let note = String::from_utf8(note).expect("the note is text");
        assert_eq!(
            note,
            format!("key={} addr=127.0.0.1:{}", "5a".repeat(32), addr.port())
        );
        // The opener is traced before it is written, so it is on the file even
        // when the write is what failed.
        assert_eq!(rx.recv().expect("the opener").0, Dir::HsTx);
        let (dir, msgtype, why) = rx.recv().expect("the -2 note");
        assert_eq!((dir, msgtype), (Dir::Xfer, -2));
        assert_eq!(
            String::from_utf8(why).expect("the note is text"),
            format!("handshake failed: {err}")
        );
        peer.join().expect("the peer thread");
    }

    #[test]
    fn latin1_stops_at_the_first_byte_it_cannot_carry() {
        assert_eq!(latin1("caf\u{e9}").expect("latin-1"), b"caf\xe9");
        assert!(matches!(latin1("\u{2122}"), Err(ConnError::LoginNotLatin1)));
    }

    #[test]
    fn random_words_differ() {
        let a = session_words();
        let b = session_words();
        assert_ne!(a, b);
        assert!(a[0] != a[1] || a[1] != a[2]);
    }
}
