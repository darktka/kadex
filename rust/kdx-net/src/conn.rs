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
//!
//! There are two ways to read a frame, and the difference is memory rather
//! than meaning. [`Conn::read_frame`] hands back a whole `Vec`, which is what
//! a message link wants and what everything on one uses. A transfer link
//! (§7.4) carries a whole file in a single 414, so a `Vec` there is the file:
//! [`Conn::read_frame_streaming`] deciphers that payload a cipher block at a
//! time and hands it out in slices, and [`Conn::read_frame_to`] pours it
//! straight into a `Write`. Both read the same bytes off the same wire and
//! neither changes what the other does.

use std::fmt;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use kdx_proto::cipher::{decrypt_block, ExpandedKey, BLOCK_LEN};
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
/// **Not a protocol constant, and there is no recovered maximum for it to
/// be.** §7.4 is `CONFIRMED` that a data frame carries the whole remaining
/// file in one go in *both* directions — a 5,000,003-byte file is one 414 of
/// 5,000,003, and the Python sends an upload as one 417 — so the largest
/// legitimate frame is the largest file, and no ceiling was ever observed.
///
/// The one number §7.4 does record, the vendor's `0x10000`, is **not** it: it
/// is the size of a single socket *write* in the bulk sender, and reading it
/// as a "64 KiB download block" is the mistake §7.4 spends a paragraph
/// retracting — a mistake an earlier revision of this very comment repeated.
/// A cap built from it would refuse the vendor's own shape.
///
/// So this is policy: 64 MiB, the Python's `UPLOAD_CHUNK`, which is what the
/// upload side already assumes and which has been exercised to 16 MB. A
/// transfer link does not keep it: `files::download_payload_cap` replaces it
/// with the size the 413 announced, the one number both ends have already
/// agreed on (§7.4). See [`Conn::set_max_payload`].
pub const DEFAULT_MAX_PAYLOAD: u32 = 64 << 20;

/// How much of a streamed payload [`Conn::read_frame_to`] moves at a time.
///
/// 64 KiB: `files::UPLOAD_SLICE` on this port's sending side, and `0x10000`
/// on the vendor's. §7.4 reads that number off the bulk sender's transfer
/// state and is careful about what it means — the size of one **socket
/// write**, chosen freely by the sender, and never a frame or block size — so
/// nothing obliges a *reader* to use it and no byte on the wire changes if it
/// does not. It is here so that a transfer driven by either end of this port
/// moves in the same steps as the vendor's.
///
/// What it buys is the whole point of the streaming reader: the memory of a
/// download stops depending on the file. Measured against `kdx-server`,
/// [`Conn::read_frame_to`] peaks at 1.7 MB of RSS for a 200 MB file and at
/// 1.7 MB for a 3,000,000,000-byte one, where [`Conn::read_frame`] peaks a
/// little over the file itself.
pub const STREAM_SLICE: usize = 64 << 10;

/// Server Info (§6.2), the frame that carries the transfer key.
const SERVER_INFO: u32 = 105;

/// Where our own user id sits in a Server Info payload: a u64 big-endian at
/// +0x20 (§7.4).
const SERVER_INFO_USER_ID: usize = 0x20;

/// How much of a Server Info a streaming read has to keep to learn both of the
/// things [`Conn::capture_server_info`] wants: the 32-byte transfer key at +0
/// and the u64 user id at +0x20 (§7.4).
const SERVER_INFO_HEAD: usize = SERVER_INFO_USER_ID + 8;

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

/// The header counter a **reply** carries (§3.1, §8).
///
/// A reply echoes the request's frame reference in `field0` **and** sets this
/// field to 1; a server-initiated push keeps its own reference and leaves the
/// counter 0. Both halves are load-bearing and both fail invisibly: a
/// byte-perfect 401 carrying our own reference — or the right reference and a
/// zero counter — leaves the vendor client's File Browser on *"Waiting for
/// list…"* forever, with the correct listing already delivered and decrypted.
/// Our own client never notices, because it reads replies in order and ignores
/// the tag, so no test built only from this port can catch it.
pub const REPLY_COUNTER: u16 = 1;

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
    /// The stream is part-way through a frame with no way to find the next
    /// boundary, so the connection cannot be reused.
    ///
    /// Two things produce it. A read that times out after some bytes of a
    /// frame have been consumed — the original cause, and what [`read_exact`]
    /// reports. And a [`FrameBody`] dropped before it was drained, which
    /// leaves the rest of that payload unread on the socket: the next
    /// [`Conn::read_frame`] would decipher file bytes as a header and believe
    /// whatever length fell out. Both are the same condition and neither is
    /// recoverable, which is why they are one variant.
    Desynchronised,
    /// The challenge did not start with `%TXP` — not a KDX peer, or the wrong
    /// port.
    NotKdx([u8; 4]),
    /// The accept said `0x10` and then did not prove it (§4.3, §8.2).
    ///
    /// A peer that reached this **answered** — it is not a refusal and not a
    /// network failure — but its 44 bytes do not carry
    /// `E_k(SHA1(master ⋈ our nonces))`, or do not quote the story blob at the
    /// position we demanded. Either it holds a different key or it is not a
    /// KDX peer at all.
    AcceptNotProved {
        why: hs::responder::TokenReject,
    },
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
                "the stream is part-way through a frame with no findable boundary after it, so \
                 this connection cannot be reused; either a read timed out after consuming part \
                 of a frame, or a streamed frame body was dropped before it had been drained"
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
            Self::AcceptNotProved { why } => write!(
                f,
                "the peer accepted and then failed to prove it ({why}). It answered \
                 the handshake but cannot show it holds this key, so it is either \
                 keyed differently or not a KDX peer"
            ),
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
    /// Whether a [`FrameBody`] has left part of a frame on the socket.
    ///
    /// A streaming read hands the payload out in slices, so a caller that
    /// stops early — a full disk, a cancelled download, an error from its own
    /// sink — leaves the rest of the frame unread. There is no way to find
    /// the next frame's boundary after that: the very next header would be
    /// deciphered out of file bytes, and its length field would size a read
    /// from whatever they happened to be. So the connection is marked and
    /// every later read refuses with [`ConnError::Desynchronised`] instead.
    ///
    /// Set when a body with bytes outstanding is handed out and cleared when
    /// the last of that body is delivered; nothing else touches it. It can
    /// never be true for a caller that only uses [`Conn::read_frame`].
    mid_frame: bool,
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
            .field("mid_frame", &self.mid_frame)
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
            mid_frame: false,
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
            mid_frame: false,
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
        // The subtype first, because `0x01` is a refusal with a name and
        // everything below would report it as a bad proof instead (§7.4: the
        // blanket refusal is the same value for a wrong password, an unknown
        // login, a wrong transfer key and a wrong user id).
        match accept.get(40) {
            Some(&hs::SUBTYPE_TOKEN) => {}
            Some(&subtype) => return Err(ConnError::Refused { subtype }),
            None => return Err(ConnError::Malformed("the accept is shorter than 41 bytes")),
        }

        // **And then the proof, which this used not to look at at all.**
        //
        // The accept is the same 44-byte shape as the token and carries the
        // same two claims in the other direction: `[0..20]` is
        // `E_k(SHA1(master ⋈ our opener nonces))` with the digest's tail in
        // the clear, and `[20..40]` is twenty bytes of the story blob at the
        // position **we** demanded in our own opener at `+0x14` (§4.3, §8.2).
        // A peer that cannot produce both does not hold the key and has not
        // read the blob.
        //
        // Checking none of it meant a peer holding no key completed our
        // handshake and failed only on the first real frame — which for a DCC
        // dial is a stranger who gets to speak to our voice code, and for a
        // transfer is a file written from a link nobody authenticated. Our own
        // *server* has always had to produce a correct accept, because a
        // vendor client checks (§8.2); the asymmetry was on this side.
        //
        // # Measured before it was switched on, against three vendor binaries
        //
        // The reason it stayed off was that nothing had confirmed a *server's*
        // accept is a proof — §4 says the token signs the initiator's nonces,
        // and §8.2 says the story slice sits at the demanded position, but the
        // second was recorded for a DCC peer only. Both now hold for every
        // vendor link this port opens, measured on a native x86-64 host with
        // `spec.field20` as the position:
        //
        // | link | `field20` | key | digest tail | story slice |
        // |---|---|---|---|---|
        // | `KDXServer.lexe` login | `0x205` | ✓ | ✓ | ✓ |
        // | its §7.4 transfer link | `0x332` | ✓ | ✓ | ✓ |
        // | `KDXTrackerServ.lexe` | `0x205` | ✓ | ✓ | ✓ |
        //
        // The position is the opener's `field20` and not the challenge's: the
        // two are unrelated, and a transfer link proves it — its challenge
        // carries whatever the server chose while its accept quotes 818.
        hs::responder::verify_token(&accept, &self.master, &self.ek, words, spec.field20 as usize)
            .map_err(|why| ConnError::AcceptNotProved { why })?;
        Ok(())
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

    /// Encipher and send one §3 frame as a **reply** to `reference` (§8).
    ///
    /// [`Conn::send_message`] is the *push* shape and is the only shape the
    /// client path ever needs: it draws `field0` from [`Conn::next_seq`] and
    /// leaves the header counter at 0. A server answering a request must do
    /// the opposite — echo the request's `field0` and set the counter to
    /// [`REPLY_COUNTER`] — and there is no way to say that with the push API.
    ///
    /// **Does not consume a sequence number.** `field0` on a reply is the
    /// peer's request/response tag, not a number of ours (§3.3 against §8), and
    /// `impl/kdxsrv`'s `User.send` leaves `self.seq` untouched on a reply too.
    ///
    /// On a transfer connection (§7.4) *every* frame the server sends is a
    /// reply: the 413, each 414 of the data run, and the zero-length 414 that
    /// ends it. The vendor's bulk sender echoes the reference as its ordinary
    /// builder does, and a client that checks — the vendor's does — refuses a
    /// 414 under any other reference.
    pub fn send_reply(
        &mut self,
        msgtype: u32,
        payload: &[u8],
        reference: u32,
    ) -> Result<(), ConnError> {
        self.trace_out(Dir::Tx, i64::from(msgtype), payload);
        let wire = self.encode_reply(msgtype, payload, reference);
        self.write_all(&wire)
    }

    /// Build a reply frame without sending it.
    ///
    /// `&self`, not `&mut self`: a reply advances no counter, so there is
    /// nothing here to mutate.
    ///
    /// Note that [`frame::encode`] seeds the LCG that fills the short final
    /// block from `field0` (§3.2), so a reply's padding is seeded by the
    /// **echoed** reference rather than by any number of ours. That is what the
    /// Python does — `encode_frame(ek, t, p, seq=ref, counter=1)` — and it is
    /// byte-visible, so the two implementations only agree if this does.
    pub fn encode_reply(&self, msgtype: u32, payload: &[u8], reference: u32) -> Vec<u8> {
        frame::encode(&self.ek, msgtype, payload, reference, REPLY_COUNTER)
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
    ///
    /// **The payload is one allocation of its full size**, so this is the
    /// wrong reader for a §7.4 transfer link, where one 414 is a whole file.
    /// [`Conn::read_frame_streaming`] is the one for that; everything on a
    /// message link belongs here.
    pub fn read_frame(&mut self) -> Result<(Header, Vec<u8>), ConnError> {
        if self.mid_frame {
            return Err(ConnError::Desynchronised);
        }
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
            let total = padded_len(len).ok_or(ConnError::FrameTooLarge {
                length: hdr.length,
                max: self.max_payload,
            })?;
            let mut body = vec![0u8; total];
            read_exact(&mut self.stream, &mut body, HEADER_LEN)?;
            // Deciphered **where it lies**. §5 is ECB: a block's plaintext
            // depends on that block and the key and on nothing else, so this
            // produces the same bytes `ecb_decrypt` did — but `ecb_decrypt`
            // returns a fresh `Vec`, which meant a 1 GiB frame held a gibibyte
            // of ciphertext and a gibibyte of plaintext at the same instant.
            // Measured: `kdx files get` of a 1 GiB file peaked at 2.1 GB of
            // footprint, and 1.05 GB of it was this line. That is not the fix
            // for a transfer — [`FrameBody`] is — but it is free, it changes
            // no byte, and it applies to every caller.
            //
            // `padded_len` returns a whole number of blocks, so
            // `chunks_exact_mut` leaves no remainder behind; the `Malformed`
            // refusal that used to guard this was unreachable for the same
            // reason.
            for block in body.chunks_exact_mut(BLOCK_LEN) {
                let plain = decrypt_block(&self.ek, block);
                block.copy_from_slice(&plain);
            }
            body.truncate(len);
            body
        } else {
            Vec::new()
        };

        self.capture_server_info(hdr.msgtype, &payload);
        self.trace_out(Dir::Rx, i64::from(hdr.msgtype), &payload);
        Ok((hdr, payload))
    }

    // -- streaming reads ----------------------------------------------------

    /// Read one §3 frame's header and hand back a reader for its payload,
    /// which is never materialised whole (§3.1, §7.4).
    ///
    /// This exists because a transfer link is not a message link. §7.4 is
    /// `CONFIRMED` that a 414 is never chunked — a 3 GB file is one 3 GB
    /// frame — and [`Conn::read_frame`] answers with a `Vec`, so reading that
    /// frame means holding the file. The sending side already refuses to:
    /// `files::DownloadStream` builds the header from the size the 413
    /// announced and streams the body to the socket, and §7.4 says the reader
    /// may do exactly the same in reverse, because §5 is ECB and a block
    /// deciphers on its own. This is that reverse.
    ///
    /// Four things differ from [`Conn::read_frame`], and each of them is the
    /// price of not holding the payload:
    ///
    /// * **The body is not traced.** The hook takes a `&[u8]` and there is no
    ///   payload to hand it; passing an empty slice would write a zero-length
    ///   414 into a trace file, which is the shape that *ends* a transfer
    ///   (§7.4). A transfer link's own trace is the pair of [`Dir::Xfer`]
    ///   notes from [`Conn::connect_transfer_with_trace`].
    /// * **A Server Info is snooped from its first 0x28 bytes**, as they pass,
    ///   rather than from a finished payload. A 105 read through this path
    ///   still leaves the transfer key and the user id on the connection —
    ///   the invariant [`Conn::capture_server_info`] exists for — provided
    ///   the caller reads at least that far.
    /// * **An abandoned body poisons the connection.** See
    ///   [`Conn::mid_frame`]: the rest of the payload is still on the socket
    ///   and nothing can find the next boundary past it.
    /// * **The borrow is exclusive** for as long as the body lives, which is
    ///   what stops a second read from interleaving with a half-read frame.
    ///
    /// The bound is the same one and is applied in the same place: a header
    /// claiming more than [`Conn::max_payload`] is refused before a byte of
    /// its body is read. Nothing sized by the peer is allocated here at all —
    /// the reader is a fixed 40-odd bytes of counters and two cipher blocks —
    /// but the limit is what the caller said it would accept, so it is still
    /// what the caller gets.
    pub fn read_frame_streaming(&mut self) -> Result<FrameBody<'_>, ConnError> {
        self.stream_body(false)
    }

    /// [`Conn::read_frame_streaming`], but the §3.2 tail padding is **handed
    /// to the caller** instead of being read and dropped (§3.2, §7.4).
    ///
    /// One caller needs this and the rule it breaks is worth stating plainly:
    /// §3.1 says a payload ends at the declared length, and every reader on a
    /// message link must believe that. A **double-encrypted 414** is the one
    /// frame where the bytes past the declared length are not padding in any
    /// meaningful sense. The vendor's server declares the file's *true* size
    /// there while writing `round16(size)` bytes, and the file's own cipher
    /// layer — applied by the sender *before* the frame layer, over the padded
    /// chunk — has its final block straddling the boundary: `size % 16` file
    /// bytes inside the declared length and `16 - size % 16` zero bytes past
    /// it. A reader that drops the tail cannot undo that block at all, so the
    /// last few bytes of every such file are lost. Measured against a stock
    /// server in `captures/414-double-truesize-probe.log`: a 34-byte file's
    /// 414 declares 34, carries 48 bytes, and re-enciphering all 48 gives the
    /// file followed by fourteen zeros.
    ///
    /// So this is not a general-purpose door. [`Header::length`] still holds
    /// the declared length, and a caller that reads past it is taking
    /// responsibility for knowing why the extra bytes mean something —
    /// [`files::Download`] trims back to the size the 413 promised the moment
    /// the cipher layer is off. Everything else on the connection is
    /// identical: the same cap on the same field, the same 105 snoop, the same
    /// `mid_frame` poisoning of an abandoned body, the same exclusive borrow.
    ///
    /// [`files::Download`]: crate::files::Download
    pub fn read_frame_streaming_padded(&mut self) -> Result<FrameBody<'_>, ConnError> {
        self.stream_body(true)
    }

    /// The body of both streaming readers. `keep_padding` is the only
    /// difference, and it moves exactly one number: what the caller is owed.
    fn stream_body(&mut self, keep_padding: bool) -> Result<FrameBody<'_>, ConnError> {
        if self.mid_frame {
            return Err(ConnError::Desynchronised);
        }
        let mut hdr_wire = [0u8; HEADER_LEN];
        read_exact(&mut self.stream, &mut hdr_wire, 0)?;
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(&self.ek, &hdr_wire)));

        // The same check as [`Conn::read_frame`]'s and for a weaker reason
        // than its own: nothing here is allocated from the length. It stays
        // because the cap is the caller's statement of what this exchange may
        // carry — on a transfer link `files::download_payload_cap` sets it to
        // the size the 413 announced — and a frame claiming more than that is
        // a peer disagreeing about the file, whether or not it costs memory.
        if hdr.length > self.max_payload {
            return Err(ConnError::FrameTooLarge {
                length: hdr.length,
                max: self.max_payload,
            });
        }
        let len = hdr.length as usize;
        let total = padded_len(len).ok_or(ConnError::FrameTooLarge {
            length: hdr.length,
            max: self.max_payload,
        })?;
        // A zero-length frame — the 414 or 417 that ends a transfer — leaves
        // nothing on the socket, so it never marks the connection.
        self.mid_frame = total > 0;
        // The whole of `keep_padding`. `read_chunk` already reads and
        // deciphers `total` bytes either way — the tail has to come off the
        // socket before the next header can be found — and trims what it hands
        // back to `left` in the two places a final block is delivered. Owing
        // the caller `total` instead of `len` stops both trims, and nothing
        // else in the reader has to know which mode it is in.
        let owed = if keep_padding { total } else { len };
        Ok(FrameBody {
            conn: self,
            hdr,
            left: owed,
            wire_left: total,
            total,
            cin: [0u8; BLOCK_LEN],
            cin_len: 0,
            pout: [0u8; BLOCK_LEN],
            pout_off: 0,
            pout_len: 0,
            head: [0u8; SERVER_INFO_HEAD],
            head_len: 0,
        })
    }

    /// Read one §3 frame and pour its payload into `sink`, returning the
    /// header (§7.4).
    ///
    /// The whole of [`Conn::read_frame_streaming`] for a caller whose answer
    /// to "where does this go" is a file: a download's data frame becomes one
    /// call and one [`STREAM_SLICE`] buffer, whatever the file weighs.
    ///
    /// A failure from `sink` — a full disk — arrives as [`ConnError::Io`] and
    /// leaves the connection marked, because the rest of the frame is still on
    /// the socket. That is the honest outcome: there is nothing to resume, and
    /// §7.4 has no download resume either.
    ///
    /// The payload arrives at `sink` **unchanged**: the §3.2 tail padding is
    /// dropped, and everything above the frame layer — the optional second
    /// cipher layer of a 414, trimming a payload to the size a 413 promised —
    /// belongs to the caller, exactly as it does with [`Conn::read_frame`].
    pub fn read_frame_to<W: Write + ?Sized>(
        &mut self,
        sink: &mut W,
    ) -> Result<Header, ConnError> {
        let mut body = self.read_frame_streaming()?;
        let hdr = *body.header();
        // One buffer, sized once, whatever the frame claims. Heap rather than
        // stack because 64 KiB of stack is a lot to ask of a thread whose size
        // this file does not choose.
        let mut buf = vec![0u8; STREAM_SLICE];
        loop {
            let n = body.read_chunk(&mut buf)?;
            if n == 0 {
                return Ok(hdr);
            }
            sink.write_all(&buf[..n])?;
        }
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

// --- a frame body, read in slices ------------------------------------------

/// One §3 frame's payload, deciphered a block at a time as it is asked for
/// (§7.4).
///
/// Handed out by [`Conn::read_frame_streaming`], which has already read the
/// header and checked its length against the cap. Read it with
/// [`FrameBody::read_chunk`], or through the [`Read`] implementation, until it
/// answers 0.
///
/// Nothing here scales with the frame: two cipher blocks, a 40-byte window on
/// a possible Server Info, and four counters. A 3 GB frame and a 3-byte frame
/// cost the same.
///
/// **Drain it or lose the connection.** Whatever is left of the payload stays
/// on the socket, and there is no framing that could find the next header past
/// it — so a body that is dropped early marks the connection and every later
/// read answers [`ConnError::Desynchronised`]. Reading to 0 clears the mark;
/// so does the zero-length frame that ends a transfer, which never sets it.
///
/// ```no_run
/// # use std::fs::File;
/// # use kdx_net::conn::{Conn, ConnError, STREAM_SLICE};
/// # fn go(conn: &mut Conn, out: &mut File) -> Result<(), ConnError> {
/// use std::io::Write;
/// let mut body = conn.read_frame_streaming()?;
/// let msgtype = body.header().msgtype;
/// let mut buf = vec![0u8; STREAM_SLICE];
/// loop {
///     let n = body.read_chunk(&mut buf)?;
///     if n == 0 {
///         break;
///     }
///     out.write_all(&buf[..n])?;
/// }
/// # let _ = msgtype;
/// # Ok(())
/// # }
/// ```
pub struct FrameBody<'a> {
    /// Borrowed for as long as the body lives, so no second read can
    /// interleave with a half-read frame.
    conn: &'a mut Conn,
    hdr: Header,
    /// Plaintext payload bytes still owed to the caller.
    left: usize,
    /// Ciphertext bytes still to take off the socket: the payload plus its
    /// §3.2 tail padding, which is read and thrown away rather than delivered.
    wire_left: usize,
    /// What `wire_left` began as, for the `Closed { got, want }` diagnostic.
    total: usize,
    /// Ciphertext that arrived without completing a block. A socket read
    /// stops where it likes and the cipher does not, so up to 15 bytes wait
    /// here for the next one.
    cin: [u8; BLOCK_LEN],
    cin_len: usize,
    /// A deciphered block the caller's buffer had no room for — only ever the
    /// case for a caller reading in pieces smaller than a block.
    pout: [u8; BLOCK_LEN],
    pout_off: usize,
    pout_len: usize,
    /// The front of the payload, kept only for a 105. See
    /// [`Conn::read_frame_streaming`]: a streamed Server Info must still leave
    /// the transfer key and the user id behind.
    head: [u8; SERVER_INFO_HEAD],
    head_len: usize,
}

impl fmt::Debug for FrameBody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameBody")
            .field("msgtype", &self.hdr.msgtype)
            .field("field0", &self.hdr.field0)
            .field("length", &self.hdr.length)
            .field("left", &self.left)
            .finish()
    }
}

impl FrameBody<'_> {
    /// The frame's header, already deciphered. A 414 must be checked against
    /// the 412's reference before its bytes are believed (§7.4), and this is
    /// where that check reads it.
    pub fn header(&self) -> &Header {
        &self.hdr
    }

    /// Payload bytes not yet handed over. Counts down to 0, which is when the
    /// connection is usable again.
    pub fn remaining(&self) -> usize {
        self.left
    }

    /// Fill as much of `out` as the next read yields, and return how much that
    /// was. `Ok(0)` means the payload is finished — never that the peer is
    /// slow.
    ///
    /// Any buffer size works and none of them change the bytes: whole blocks
    /// are read straight into `out` and deciphered where they lie, and a
    /// caller with less than a block of room gets one block at a time out of
    /// [`FrameBody::pout`]. What a large buffer buys is fewer `read` calls,
    /// not less memory — nothing here allocates.
    ///
    /// The errors are [`Conn::read_frame`]'s, in the same words:
    /// [`ConnError::Closed`] with the counts for a peer that hung up
    /// mid-frame, [`ConnError::Desynchronised`] for a timeout — which past
    /// the header is always mid-frame — and [`ConnError::Io`] for the rest.
    pub fn read_chunk(&mut self, out: &mut [u8]) -> Result<usize, ConnError> {
        loop {
            // 1. Whatever a previous call deciphered and had no room to give
            //    back. Always the front of the queue: it is older wire.
            if self.pout_off < self.pout_len {
                let n = (self.pout_len - self.pout_off).min(out.len());
                if n == 0 {
                    return Ok(0);
                }
                out[..n].copy_from_slice(&self.pout[self.pout_off..self.pout_off + n]);
                self.pout_off += n;
                self.left -= n;
                self.delivered(&out[..n]);
                return Ok(n);
            }
            if self.left == 0 || out.is_empty() {
                return Ok(0);
            }
            // The last payload byte and the last wire byte are in the same
            // cipher block — the §3.2 padding is under 16 bytes and fills out
            // the block the payload ends in — so payload cannot outlive wire.
            // A refusal rather than a spin, because "unreachable" is a claim
            // about this file and not about the next edit of it.
            if self.wire_left == 0 {
                return Err(ConnError::Malformed(
                    "a frame body ran out of wire before it ran out of payload",
                ));
            }

            // 2. The fast path, and the reason this type exists: whole blocks
            //    read into the caller's own buffer and deciphered in place,
            //    so a gigabyte crosses this function without ever being
            //    copied. `room` and `wire_left` are both whole numbers of
            //    blocks, so `want` is one too.
            let room = out.len() - out.len() % BLOCK_LEN;
            if self.cin_len == 0 && room >= BLOCK_LEN {
                let want = room.min(self.wire_left);
                let got = self.total - self.wire_left;
                let n = read_body(&mut self.conn.stream, &mut out[..want], got, self.total)?;
                self.wire_left -= n;
                // A socket read stops where it likes. The whole blocks are
                // deciphered now; the ragged tail waits for the next read.
                let whole = n - n % BLOCK_LEN;
                if n > whole {
                    self.cin[..n - whole].copy_from_slice(&out[whole..n]);
                    self.cin_len = n - whole;
                }
                for block in out[..whole].chunks_exact_mut(BLOCK_LEN) {
                    let plain = decrypt_block(&self.conn.ek, block);
                    block.copy_from_slice(&plain);
                }
                // `whole` exceeds `left` only in the final block, where the
                // excess is the §3.2 padding: read, counted, and not given to
                // the caller.
                let give = whole.min(self.left);
                if give == 0 {
                    // A read too short to finish a block. Nothing to hand
                    // back yet, and `Ok(0)` here would read as end-of-frame.
                    continue;
                }
                self.left -= give;
                self.delivered(&out[..give]);
                return Ok(give);
            }

            // 3. A block at a time, for a caller reading in pieces smaller
            //    than a block or for the tail a short read left behind.
            let want = (BLOCK_LEN - self.cin_len).min(self.wire_left);
            let end = self.cin_len + want;
            let got = self.total - self.wire_left;
            let n = read_body(
                &mut self.conn.stream,
                &mut self.cin[self.cin_len..end],
                got,
                self.total,
            )?;
            self.wire_left -= n;
            self.cin_len += n;
            if self.cin_len == BLOCK_LEN {
                self.pout = decrypt_block(&self.conn.ek, &self.cin);
                self.cin_len = 0;
                self.pout_off = 0;
                // Trimmed to what is still owed, which is how the padding in
                // a final block is dropped on this path.
                self.pout_len = BLOCK_LEN.min(self.left);
            }
        }
    }

    /// Book-keeping for bytes just handed to the caller: keep the front of a
    /// Server Info, and, on the last of them, release the connection.
    ///
    /// The 105 snoop is [`Conn::capture_server_info`]'s invariant kept alive
    /// on this path — *every* path that reads frames leaves the transfer key
    /// behind, or the ones that do not silently cannot transfer. A payload
    /// shorter than [`SERVER_INFO_HEAD`], or a caller that stops before it,
    /// sets what it can, exactly as a short 105 does.
    fn delivered(&mut self, bytes: &[u8]) {
        if self.hdr.msgtype == SERVER_INFO && self.head_len < SERVER_INFO_HEAD {
            let take = (SERVER_INFO_HEAD - self.head_len).min(bytes.len());
            self.head[self.head_len..self.head_len + take].copy_from_slice(&bytes[..take]);
            self.head_len += take;
        }
        if self.left == 0 && self.wire_left == 0 {
            self.conn.mid_frame = false;
            let head = self.head;
            self.conn.capture_server_info(self.hdr.msgtype, &head[..self.head_len]);
        }
    }
}

/// So that `io::copy` and everything else that takes a reader can drain a
/// frame body.
///
/// The mapping keeps a real I/O failure as itself and wraps the protocol
/// errors, which have no `ErrorKind` that would not lie: a caller that wants
/// to tell [`ConnError::Desynchronised`] from a closed socket should use
/// [`FrameBody::read_chunk`], and one that does not can ignore this note.
impl Read for FrameBody<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        self.read_chunk(out).map_err(|e| match e {
            ConnError::Io(e) => e,
            other => io::Error::other(other),
        })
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

/// The wire length of a `len`-byte payload (§3.2).
///
/// Padded to the **cipher's** block and not to the header's length: the two
/// are both 16 and only one of them is the reason. `None` when a `u32` length
/// plus its padding overflows a 32-bit `usize` — the length came off the wire,
/// so it is checked rather than trusted. Unreachable at the default limit and
/// one line to make it stay unreachable at any other.
///
/// One function because the two readers must agree about it: a buffered read
/// that consumed a different number of bytes from a streamed one would leave
/// the stream where the other could not find a frame.
fn padded_len(len: usize) -> Option<usize> {
    let pad = (BLOCK_LEN - len % BLOCK_LEN) % BLOCK_LEN;
    len.checked_add(pad)
}

/// The most any one `read` here may ask the kernel for, whatever the buffer
/// holds.
///
/// **A platform limit, not a protocol one, and it fails hard rather than
/// slowly.** macOS refuses `read(2)` outright with `EINVAL` when the count is
/// over `INT_MAX`; measured on 26.5 against a socket with five bytes waiting,
/// a count of 2,147,483,647 reads them and 2,147,483,648 comes back *Invalid
/// argument (os error 22)* with nothing consumed. Linux does not error but
/// truncates the count at 0x7ffff000 and returns a short read.
///
/// That is a §7.4 problem and not a hypothetical one, because §7.4 is
/// `CONFIRMED` that a data frame carries the whole file: [`Conn::read_frame`]
/// sizes one buffer from the header and hands the whole of it to a single
/// `read`, so on macOS every download of a file over 2 GiB failed before a
/// byte moved. It reported *"the transfer failed after 0 bytes: Invalid
/// argument (os error 22)"*, which reads as a broken server rather than as a
/// buffer too large to pass to the kernel in one piece.
///
/// Both loops below already handle a short read, so clamping changes only how
/// many times they go round: 1 GiB, which no message link comes near
/// ([`DEFAULT_MAX_PAYLOAD`] is 64 MiB) and which costs a 3 GB transfer two
/// extra syscalls.
const READ_SPAN_MAX: usize = 1 << 30;

/// How much of `buf` to offer the kernel in one call. See [`READ_SPAN_MAX`].
fn read_span(buf: &mut [u8]) -> &mut [u8] {
    let n = buf.len().min(READ_SPAN_MAX);
    &mut buf[..n]
}

/// One `read` on a frame body, with [`read_exact`]'s diagnostics and none of
/// its insistence on filling the buffer.
///
/// A streaming reader must hand bytes over as they arrive, so it cannot wait
/// for a full buffer the way [`read_exact`] does — but the three things that
/// function was written for still apply, and `got`/`want` count the whole
/// body rather than this call:
///
/// * `Ok(0)` is a peer that hung up **mid-frame**, and the counts say how far
///   it got, because "closed after 12/16" and "closed after 0/16" are
///   different bugs;
/// * `Interrupted` (EINTR) is retried rather than reported;
/// * a timeout past the header is always mid-frame — bytes are already
///   consumed and there is no boundary to retry from — so it is
///   [`ConnError::Desynchronised`] and never a timeout the caller might retry.
fn read_body(
    stream: &mut TcpStream,
    buf: &mut [u8],
    got: usize,
    want: usize,
) -> Result<usize, ConnError> {
    loop {
        match stream.read(read_span(buf)) {
            Ok(0) => return Err(ConnError::Closed { got, want }),
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(ref e) if is_timeout(e) => return Err(ConnError::Desynchronised),
            Err(e) => return Err(ConnError::Io(e)),
        }
    }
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
///   where it thinks;
/// * and, since §7.4's data frames are the size of a file, no single `read`
///   may ask for more than [`READ_SPAN_MAX`] — `std`'s own `read_exact` hands
///   the kernel the whole remaining buffer, which macOS refuses with `EINVAL`
///   above `INT_MAX`.
///
/// Public because the SERVER needs exactly this and copying it is how the two
/// drift: the diagnostics above - `Closed { got, want }` and the mid-frame
/// `Desynchronised` - are the whole value, and a second implementation would
/// get one of them subtly wrong.
pub fn read_exact(stream: &mut TcpStream, buf: &mut [u8], already: usize) -> Result<(), ConnError> {
    let want = buf.len();
    let mut got = 0;
    while got < want {
        match stream.read(read_span(&mut buf[got..])) {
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
    fn a_reply_echoes_the_reference_at_counter_one_and_burns_no_sequence() {
        // §8, and the half of the framing rule a server gets wrong invisibly.
        let (mut conn, _far, ek) = pair(0x3095_1824);
        let reference = 0x3095_1825u32;

        let reply = conn.encode_reply(401, b"listing", reference);
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(&ek, &reply[..HEADER_LEN])));
        assert_eq!(hdr.field0, reference, "field0 is the request's, verbatim");
        assert_eq!(hdr.counter, REPLY_COUNTER, "a reply's counter is 1");
        assert_eq!(hdr.msgtype, 401);
        assert_eq!(hdr.length, 7);
        assert_eq!(conn.seq(), 0x3095_1824, "a reply consumes no sequence number");

        // A push over the same connection is the other shape entirely, and the
        // next sequence number is still the one the reply did not take.
        let push = conn.encode_message(401, b"listing");
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(&ek, &push[..HEADER_LEN])));
        assert_eq!(hdr.field0, 0x3095_1825, "a push draws its own reference");
        assert_eq!(hdr.counter, FRAGMENT_COUNTER, "a push leaves the counter 0");

        // The padding is seeded from field0 (§3.2), so the same payload under
        // the two shapes differs past the header even when the references
        // happen to coincide — which is why `encode_reply` may not be faked by
        // rewinding the counter and calling `encode_message`.
        assert_ne!(reply, push);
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

    /// A peer that says `0x10` and cannot prove it is refused (§4.3, §8.2).
    ///
    /// This is the whole of the "one byte deep" weakness, driven: the peer
    /// below answers the opener with a well-formed challenge and then an
    /// accept whose subtype is right and whose forty bytes are nothing —
    /// exactly what a peer holding no key produces, and exactly what this
    /// client used to complete a handshake with.
    ///
    /// The three cases are the three ways an accept can be wrong, kept apart
    /// on purpose: an accept that proves the *key* and quotes the wrong story
    /// is a KDX peer answering the wrong question, one that proves neither is
    /// a stranger, and the good one is the control — without it a client that
    /// refused *every* accept would pass.
    ///
    /// The peer's own challenge names story position 999 while the accept has
    /// to answer at the caller's `field20` of 517. That is not decoration: the
    /// two positions are unrelated (§8.2), and a client that checked the
    /// accept against the challenge's would pass the first two cases and fail
    /// the third.
    #[test]
    fn an_accept_that_cannot_prove_itself_is_refused() {
        use crate::handshake::responder as resp;
        use kdx_proto::keysched::expand as expand_key;

        /// What the far end fills the accept's forty bytes with.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        enum Proof {
            /// Nothing: a peer with no key at all.
            None,
            /// The right key, the wrong story position.
            WrongStory,
            /// Everything right.
            Good,
        }

        // `connect_login` takes a **password** and derives the key (§4.4), so
        // the peer has to derive the same one rather than reusing the bytes.
        const PASSWORD: &[u8] = b"a password";
        let master = kdx_proto::keyderive::master_key(PASSWORD);
        for (proof, want) in [
            (Proof::None, Some(resp::TokenReject::KeyMismatch)),
            (Proof::WrongStory, Some(resp::TokenReject::StoryMismatch)),
            (Proof::Good, None),
        ] {
            let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
            let addr = listener.local_addr().expect("the bound address");
            let peer = std::thread::spawn(move || {
                let (mut s, _) = listener.accept().expect("a caller");
                // The opener says who is calling: its nonces are what the
                // accept must sign, and its field20 is where the story slice
                // must come from. Read through `crate::accept`, which is the
                // responder every other program here uses — a hand-rolled
                // reader would have to know how a login's length changes the
                // opener's size, and getting that wrong is a test that hangs.
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                let Ok(o) = crate::accept::read_opener(&mut s, deadline) else {
                    return;
                };

                let ch = resp::build_challenge(
                    resp::SERVER_CHALLENGE_VERSION,
                    &[0xA5u8; resp::NONCE_LEN],
                    999,
                );
                let _ = s.write_all(&hs::frame(&ch, 1).expect("framed"));

                // Read the caller's token and ignore it: this peer is being
                // checked, not checking.
                let mut tok = [0u8; hs::TOKEN_LEN];
                if s.read_exact(&mut tok).is_err() {
                    return;
                }

                let ek = expand_key(&master);
                let accept = match proof {
                    Proof::None => {
                        let mut a = [0u8; hs::TOKEN_LEN];
                        a[40] = hs::SUBTYPE_TOKEN;
                        a
                    }
                    Proof::WrongStory => hs::token_for(&master, &ek, o.words, 4),
                    Proof::Good => hs::token_for(&master, &ek, o.words, o.field20 as usize),
                };
                let _ = s.write_all(&hs::frame_token(&accept).expect("framed"));
                // Hold the socket open long enough for the caller to read it.
                std::thread::sleep(std::time::Duration::from_millis(100));
            });

            let got = Conn::connect_login("127.0.0.1", addr.port(), "tester", PASSWORD);
            match want {
                Some(reject) => match got {
                    Err(ConnError::AcceptNotProved { why }) => assert_eq!(why, reject, "{proof:?}"),
                    Err(other) => panic!("{proof:?}: {other}"),
                    Ok(_) => panic!("{proof:?} was accepted"),
                },
                None => {
                    got.unwrap_or_else(|e| panic!("the control case failed: {e}"));
                }
            }
            peer.join().expect("the peer thread");
        }
    }


    // -- streaming reads ----------------------------------------------------

    /// A payload with no repeating structure, so that a block delivered twice
    /// or dropped is visible in the comparison rather than hidden by it.
    fn pattern(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + i / 251) as u8).collect()
    }

    /// Drain a whole frame through `chunk`-sized reads.
    fn drain(c: &mut Conn, chunk: usize) -> (Header, Vec<u8>) {
        let mut body = c.read_frame_streaming().expect("a frame");
        let hdr = *body.header();
        let mut got = Vec::new();
        let mut buf = vec![0u8; chunk];
        loop {
            let n = body.read_chunk(&mut buf).expect("a slice");
            if n == 0 {
                break;
            }
            assert!(n <= chunk);
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(body.remaining(), 0, "a drained body owes nothing");
        (hdr, got)
    }

    #[test]
    fn a_streamed_frame_is_the_buffered_one_read_in_slices() {
        // The lengths that exercise §3.2's padding — a block short, a block
        // exactly, a block over — against buffer sizes above, below and
        // athwart the cipher block. All 56 combinations must produce the one
        // payload `frame::encode` was given.
        for len in [0usize, 1, 15, 16, 17, 31, 4099] {
            let payload = pattern(len);
            for chunk in [1usize, 7, 15, 16, 17, 64, 4096, 40_000] {
                let (mut c, mut srv, ek) = pair(0);
                srv.write_all(&frame::encode(&ek, 414, &payload, 9, REPLY_COUNTER))
                    .expect("write");
                let (hdr, got) = drain(&mut c, chunk);
                assert_eq!(hdr.msgtype, 414);
                assert_eq!(hdr.field0, 9, "a 414 echoes the 412's reference");
                assert_eq!(hdr.length as usize, len);
                assert_eq!(got, payload, "len {len} in {chunk}-byte reads");
            }
        }
    }

    #[test]
    fn the_two_readers_agree_byte_for_byte() {
        // The same frame twice, once each way. This is the claim that lets a
        // download change readers without changing what lands on disk.
        let payload = pattern(5003);
        let (mut c, mut srv, ek) = pair(0);
        let wire = frame::encode(&ek, 414, &payload, 3, REPLY_COUNTER);
        srv.write_all(&wire).expect("write");
        srv.write_all(&wire).expect("write");
        let (buffered_hdr, buffered) = c.read_frame().expect("the buffered read");
        let (streamed_hdr, streamed) = drain(&mut c, 300);
        assert_eq!(buffered, payload);
        assert_eq!(streamed, buffered);
        assert_eq!(streamed_hdr, buffered_hdr);
    }

    #[test]
    fn a_streamed_frame_leaves_the_next_one_where_it_should_be() {
        // The §3.2 padding is read and dropped, not left on the socket: if it
        // were, this second frame would decipher out of the wrong offset.
        let (mut c, mut srv, ek) = pair(0);
        srv.write_all(&frame::encode(&ek, 414, &pattern(17), 4, REPLY_COUNTER))
            .expect("write");
        srv.write_all(&frame::encode(&ek, 414, b"", 4, REPLY_COUNTER))
            .expect("write");
        srv.write_all(&frame::encode(&ek, 200, b"after", 5, 0))
            .expect("write");

        let mut first = Vec::new();
        let hdr = c.read_frame_to(&mut first).expect("the data frame");
        assert_eq!((hdr.msgtype, hdr.length), (414, 17));
        assert_eq!(first, pattern(17));

        // The zero-length 414 that ends a transfer (§7.4): no body at all, and
        // nothing left behind either.
        let (hdr, empty) = drain(&mut c, 64);
        assert_eq!((hdr.msgtype, hdr.length), (414, 0));
        assert!(empty.is_empty());

        let (hdr, payload) = c.read_frame().expect("the buffered read still works");
        assert_eq!((hdr.msgtype, payload.as_slice()), (200, b"after".as_slice()));
    }

    #[test]
    fn a_frame_bigger_than_the_socket_buffer_streams_through() {
        // Past any loopback buffer, so the reader really is taking short reads
        // and re-entering `read_chunk` with a straddling block held back.
        let payload = pattern(1 << 20);
        let (mut c, mut srv, ek) = pair(0);
        let wire = frame::encode(&ek, 414, &payload, 11, REPLY_COUNTER);
        let writer = std::thread::spawn(move || {
            srv.write_all(&wire).expect("write");
            srv
        });
        let (hdr, got) = drain(&mut c, STREAM_SLICE);
        assert_eq!(hdr.length as usize, payload.len());
        assert_eq!(got, payload);
        drop(writer.join().expect("the writer thread"));
    }

    #[test]
    fn a_streamed_frame_is_refused_over_the_cap_before_its_body_is_read() {
        // The same bound as the buffered reader's, for a different reason:
        // nothing here is allocated from the length, but the cap is still what
        // the caller said this exchange may carry (§7.4).
        let (mut c, mut srv, ek) = pair(0);
        c.set_max_payload(16);
        srv.write_all(&frame::encode(&ek, 414, &[0u8; 32], 1, REPLY_COUNTER))
            .expect("write");
        assert!(matches!(
            c.read_frame_streaming().err(),
            Some(ConnError::FrameTooLarge {
                length: 32,
                max: 16
            })
        ));
    }

    #[test]
    fn an_abandoned_body_stops_the_connection_rather_than_desynchronising_it() {
        let (mut c, mut srv, ek) = pair(0);
        srv.write_all(&frame::encode(&ek, 414, &pattern(4096), 1, REPLY_COUNTER))
            .expect("write");
        srv.write_all(&frame::encode(&ek, 200, b"after", 2, 0))
            .expect("write");
        {
            let mut body = c.read_frame_streaming().expect("a frame");
            let mut buf = [0u8; 32];
            assert_eq!(body.read_chunk(&mut buf).expect("a slice"), 32);
            // and then the caller gives up: a full disk, a cancel key.
        }
        // The rest of that payload is still on the socket, so the frame after
        // it cannot be found. Both readers say so, and neither reads a header
        // out of file bytes.
        assert!(matches!(c.read_frame(), Err(ConnError::Desynchronised)));
        assert!(matches!(
            c.read_frame_streaming().err(),
            Some(ConnError::Desynchronised)
        ));
    }

    #[test]
    fn a_streamed_server_info_still_leaves_the_transfer_key_behind() {
        // The invariant `capture_server_info` exists for: *every* path that
        // reads frames learns the transfer key, or the ones that do not
        // silently cannot transfer (§7.4).
        let (mut c, mut srv, ek) = pair(0);
        let mut payload = vec![0u8; SERVER_INFO_HEAD];
        payload[..MASTER_LEN].copy_from_slice(&[0xAB; MASTER_LEN]);
        payload[SERVER_INFO_USER_ID..].copy_from_slice(&975u64.to_be_bytes());
        srv.write_all(&frame::encode(&ek, SERVER_INFO, &payload, 7, 0))
            .expect("write");
        // Five bytes at a time, so the id is assembled from nine separate
        // deliveries and not from one buffer that happened to be big enough.
        let (_, got) = drain(&mut c, 5);
        assert_eq!(got, payload);
        assert_eq!(c.transfer_master(), Some(&[0xAB; MASTER_LEN]));
        assert_eq!(c.user_id(), Some(975));
    }

    #[test]
    fn a_streamed_body_says_how_far_a_dying_peer_got() {
        let (mut c, mut srv, ek) = pair(0);
        let wire = frame::encode(&ek, 414, &pattern(32), 1, REPLY_COUNTER);
        srv.write_all(&wire[..HEADER_LEN + 8]).expect("write");
        srv.shutdown(Shutdown::Both).expect("shutdown");
        let mut body = c.read_frame_streaming().expect("the header arrived");
        let mut buf = [0u8; 64];
        assert!(matches!(
            body.read_chunk(&mut buf),
            Err(ConnError::Closed { got: 8, want: 32 })
        ));
    }

    #[test]
    fn a_streamed_body_reads_like_any_other_reader() {
        // `io::copy` is the whole reason for the `Read` implementation.
        let (mut c, mut srv, ek) = pair(0);
        let payload = pattern(3001);
        srv.write_all(&frame::encode(&ek, 414, &payload, 1, REPLY_COUNTER))
            .expect("write");
        let mut sink = Vec::new();
        let mut body = c.read_frame_streaming().expect("a frame");
        let n = std::io::copy(&mut body, &mut sink).expect("copy");
        assert_eq!(n, payload.len() as u64);
        assert_eq!(sink, payload);
    }

    #[test]
    fn no_single_read_asks_the_kernel_for_more_than_it_will_take() {
        // §7.4 makes a frame the size of a file, so this is the difference
        // between a 3 GB download and *"the transfer failed after 0 bytes:
        // Invalid argument (os error 22)"* — macOS refuses a `read` count over
        // INT_MAX outright rather than shortening it.
        let mut small = [0u8; 64];
        assert_eq!(read_span(&mut small).len(), 64, "a short buffer is untouched");
        assert!(
            READ_SPAN_MAX < i32::MAX as usize,
            "the clamp has to sit under the platform's own cap, not on it"
        );
        // Allocated and never written to, so this costs address space and not
        // memory: `vec![0u8; n]` is untouched zero pages, and slicing does not
        // touch them.
        let mut huge = vec![0u8; READ_SPAN_MAX + 1];
        assert_eq!(read_span(&mut huge).len(), READ_SPAN_MAX);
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
