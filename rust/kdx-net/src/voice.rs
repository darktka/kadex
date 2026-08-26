//! Voice: 117 SKPK, and the four messages a call is made of (§9).
//!
//! A port of `impl/kdx/voice.py` and the SKPK half of `impl/kdx/dcc.py`. The
//! audio device is deliberately **not** here and not in this crate: this module
//! deals in PCM samples, which is what makes a whole call testable with no
//! sound hardware anywhere near it (`tests/voice_call.rs` places one).
//!
//! # Where a call runs
//!
//! Not on the server connection, and not on the DCC control link either.
//! **Voice opens a second TCP connection to the peer's DCC port** (§9.2),
//! exactly as a file transfer opens a second connection to the server (§7.4),
//! and the two are told apart by the opener: 44 bytes at version `0x01100005`
//! is voice, 36 bytes at `0x01100000` is a control link. The control link stays
//! up beside it.
//!
//! # What keys it
//!
//! The voice connection is keyed by the **peer's SKPK**, not by the guest key
//! and not by the initiator's own. Both sides send a 117 on the control link;
//! the voice connection decrypts under the one sent by *the side being dialled*.
//! Decoding the capture with the initiator's SKPK yields nothing, which is what
//! made an earlier extraction attempt look like a dead end (§9.2).
//!
//! # The sequence
//!
//! ```text
//! initiator -> peer :  1000 Start Voice        (empty)
//! peer -> initiator :  1001 Start Voice (R)    00 00 00 00 accept
//!                                              00 64 00 07 refuse
//! initiator -> peer :  1002 Set Voice Format   rate / "ADPC" / latency
//! initiator -> peer :  1003 Voice Data         2760-byte ADPCM frames
//! ```
//!
//! **The 1001 payload is a result, not settings.** An earlier draft read
//! `00 64 00 07` as `100` = the Sensitivity field the Voice Controls window
//! shows (which does default to 100) and `7` as a rate selector. That was a
//! coincidence: setting the peer's Sensitivity to 50 and repeating the capture
//! produced `00 00 00 00`, not `00 32 …`. The variable that actually changed
//! the payload was whether the peer had its **Voice Controls window open** —
//! the same condition behind the vendor's *"The remote user does not have
//! his/her Voice Controls window open."* refusal (§9.3).

use kdx_proto::keyderive::{master_key, MASTER_LEN};

use crate::conn::random_u32;

/// The opcodes (§9).
pub mod op {
    /// 1000 Start Voice — empty payload.
    pub const START: u32 = 1000;
    /// 1001 Start Voice (R) — four bytes, a result.
    pub const START_REPLY: u32 = 1001;
    /// 1002 Set Voice Format — 24 bytes.
    pub const SET_FORMAT: u32 = 1002;
    /// 1003 Voice Data — one ADPCM frame.
    pub const DATA: u32 = 1003;
    /// 117 SKPK, which travels on the **control** link, not on this one.
    pub const SKPK: u32 = 117;
}

/// A client listens for DCC on TCP 10600 by default (§8), and the setting —
/// *Settings → More Settings → "Enable DCC On Port"* — is ticked out of the box,
/// so a freshly installed vendor client is DCC-reachable.
pub const DCC_PORT: u16 = crate::handshake::DCC_PORT;

/// The client version an SKPK advertises, as KDX writes it: `0x0654` = 1620 =
/// 1.620, the last release.
///
/// A real client compares this against its own and says *"The other person is
/// running an older version of KDX Client. Some functions may not work."* when
/// ours is lower — which it did, because the Python used to send `0x0640`
/// (1.600). The link worked regardless; the warning was the only symptom (§8.2).
pub const CLIENT_VERSION: u16 = 0x0654;

/// An SKPK is 48 bytes.
pub const SKPK_LEN: usize = 48;

/// Where the DCC port sits in an SKPK.
const SKPK_PORT: usize = 0x22;
/// A `1`, in every capture. Its meaning is not recovered.
const SKPK_ONE: usize = 0x24;
/// Where the client version sits.
const SKPK_VERSION: usize = 0x28;

/// The four 32-bit words of the guest key an SKPK replaces with fresh ones.
///
/// `CONFIRMED` (§9.2): structurally the SKPK's key is `master_key("")` with
/// words 1, 3, 4 and 7 left alone and words 0, 2, 5 and 6 replaced per session.
/// Why those four and not eight is not recovered; what matters is that a real
/// client accepts a key built this way, and that ours looks like theirs on the
/// wire rather than like 32 random bytes.
const FRESH_WORDS: [usize; 4] = [0, 2, 5, 6];

/// A peer's SKPK, read (§9.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skpk {
    /// The 32-byte master key **a voice connection to that peer** is keyed
    /// with. Not the guest key, and not ours.
    pub key: [u8; MASTER_LEN],
    /// The DCC port to dial for voice, `u16be` at `+0x22` (observed `0x2968`
    /// = 10600).
    pub port: u16,
    /// `u16be` at `+0x28`: `0x0654` is 1.620.
    pub version: u16,
}

/// Build our own SKPK.
///
/// `port` is the port **we** listen on, because this tells the peer where to
/// dial us for voice; a client that advertised the port it happened to be
/// dialled from would be unreachable.
pub fn build_skpk(port: u16) -> Vec<u8> {
    build_skpk_with(port, CLIENT_VERSION, random_u32)
}

/// The same, with the version and the randomness supplied — which is what lets
/// a test assert on every byte.
pub fn build_skpk_with(port: u16, version: u16, mut rand: impl FnMut() -> u32) -> Vec<u8> {
    let guest = master_key(b"");
    let mut out = vec![0u8; SKPK_LEN];
    out[..MASTER_LEN].copy_from_slice(&guest);
    for w in FRESH_WORDS {
        out[w * 4..w * 4 + 4].copy_from_slice(&rand().to_be_bytes());
    }
    out[SKPK_PORT..SKPK_PORT + 2].copy_from_slice(&port.to_be_bytes());
    out[SKPK_ONE] = 1;
    out[SKPK_VERSION..SKPK_VERSION + 2].copy_from_slice(&version.to_be_bytes());
    out
}

/// Read a peer's SKPK.
///
/// Refuses anything shorter than 48 bytes rather than filling in the parts that
/// are missing: the key is what a whole voice link hangs on, and half a key is
/// not something to guess at. A payload that is *longer* is accepted and its
/// tail ignored — the same rule the rest of this crate applies to a record that
/// has grown.
pub fn parse_skpk(payload: &[u8]) -> Option<Skpk> {
    if payload.len() < SKPK_LEN {
        return None;
    }
    let mut key = [0u8; MASTER_LEN];
    key.copy_from_slice(&payload[..MASTER_LEN]);
    Some(Skpk {
        key,
        port: u16::from_be_bytes([payload[SKPK_PORT], payload[SKPK_PORT + 1]]),
        version: u16::from_be_bytes([payload[SKPK_VERSION], payload[SKPK_VERSION + 1]]),
    })
}

// -----------------------------------------------------------------------------
// 1002 Set Voice Format
// -----------------------------------------------------------------------------

/// The FourCC 1002 announces: ADPCM (§9.3).
pub const CODEC_ADPCM: [u8; 4] = *b"ADPC";

/// A 1002 is 24 bytes.
pub const FORMAT_LEN: usize = 24;

const FMT_RATE: usize = 0x0e;
const FMT_CODEC: usize = 0x10;
const FMT_LATENCY: usize = 0x14;
const FMT_TAIL: usize = 0x16;

/// The two bytes after the latency, `01 10` in the capture. Not decoded.
pub const FORMAT_TAIL: [u8; 2] = [0x01, 0x10];

/// What 1002 announces (§9.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Format {
    /// Sample rate in Hz — `0x2b11` = 11025 in the capture.
    pub rate: u16,
    /// The codec's FourCC. [`CODEC_ADPCM`] is the only one observed.
    pub codec: [u8; 4],
    /// Latency in ms — `0x01f4` = 500.
    pub latency_ms: u16,
}

impl Default for Format {
    /// What the vendor's Voice Controls window shows out of the box, and what
    /// the capture carries: *Rate: 11025 Hz (5.3KB/sec)*, *Latency: 500 ms*.
    fn default() -> Format {
        Format {
            rate: crate::adpcm::RATE,
            codec: CODEC_ADPCM,
            latency_ms: crate::adpcm::LATENCY_MS,
        }
    }
}

impl Format {
    /// How many PCM samples one frame holds at this rate and latency.
    ///
    /// Rounded **up to a multiple of 16**, which is what makes the vendor's
    /// 11025 Hz at 500 ms come to 5520 samples rather than 5512 (§9.3). A frame
    /// is also a whole number of bytes by construction, since 16 samples are 8
    /// bytes.
    pub fn frame_samples(&self) -> usize {
        let raw = self.rate as usize * self.latency_ms as usize / 1000;
        raw.div_ceil(16) * 16
    }

    /// The 1003 payload size this format implies: two samples to the byte.
    pub fn frame_bytes(&self) -> usize {
        self.frame_samples() / 2
    }
}

/// Build a 1002 (§9.3). Reproduces the captured bytes exactly.
pub fn build_format(f: &Format) -> Vec<u8> {
    let mut b = vec![0u8; FORMAT_LEN];
    b[FMT_RATE..FMT_RATE + 2].copy_from_slice(&f.rate.to_be_bytes());
    b[FMT_CODEC..FMT_CODEC + 4].copy_from_slice(&f.codec);
    b[FMT_LATENCY..FMT_LATENCY + 2].copy_from_slice(&f.latency_ms.to_be_bytes());
    b[FMT_TAIL..FMT_TAIL + 2].copy_from_slice(&FORMAT_TAIL);
    b
}

/// Read a 1002.
///
/// The vendor's own handler requires **at least 24 bytes**
/// (`cmp dword [ebp+0x18], 0x17` at `0x80943a0`, §9), so a shorter payload is
/// refused here rather than read as zeros — a rate of 0 would divide by nothing
/// and a frame size of 0 would spin.
pub fn parse_format(payload: &[u8]) -> Option<Format> {
    if payload.len() < FORMAT_LEN {
        return None;
    }
    let mut codec = [0u8; 4];
    codec.copy_from_slice(&payload[FMT_CODEC..FMT_CODEC + 4]);
    Some(Format {
        rate: u16::from_be_bytes([payload[FMT_RATE], payload[FMT_RATE + 1]]),
        codec,
        latency_ms: u16::from_be_bytes([payload[FMT_LATENCY], payload[FMT_LATENCY + 1]]),
    })
}

// -----------------------------------------------------------------------------
// 1000 / 1001
// -----------------------------------------------------------------------------

/// The 1001 payload that accepts a call: the peer's Voice Controls window is
/// open (§9.3).
pub const REPLY_ACCEPT: [u8; 4] = [0, 0, 0, 0];

/// The 1001 payload observed when it is not.
pub const REPLY_REFUSE: [u8; 4] = [0x00, 0x64, 0x00, 0x07];

/// What a 1001 said.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartReply {
    pub accepted: bool,
    /// The two `u16be` fields as they arrived, so a caller can report a code
    /// nobody has seen before rather than calling it a refusal with no detail.
    pub code: (u16, u16),
}

/// Read a 1001 (§9.3).
///
/// **Only `(0, 0)` accepts.** Anything else is a refusal, including a code this
/// port has never met: a call that went ahead on an unrecognised answer would
/// stream audio at somebody whose window is shut.
pub fn parse_start_reply(payload: &[u8]) -> Option<StartReply> {
    if payload.len() < 4 {
        return None;
    }
    let a = u16::from_be_bytes([payload[0], payload[1]]);
    let b = u16::from_be_bytes([payload[2], payload[3]]);
    Some(StartReply {
        accepted: (a, b) == (0, 0),
        code: (a, b),
    })
}

/// Why a call did not happen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The peer answered 1001 with something other than `(0, 0)`.
    Refused((u16, u16)),
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Refusal::Refused(code) if *code == (0x64, 0x07) => write!(
                f,
                "the peer refused: its Voice Controls window is not open"
            ),
            Refusal::Refused((a, b)) => {
                write!(f, "the peer refused with an unrecognised code ({a}, {b})")
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counting_rand() -> impl FnMut() -> u32 {
        let mut n = 0u32;
        move || {
            n += 1;
            0x1111_1111 * n
        }
    }

    #[test]
    fn an_skpk_is_the_guest_key_with_four_words_replaced() {
        let guest = master_key(b"");
        let s = build_skpk_with(10600, CLIENT_VERSION, counting_rand());
        assert_eq!(s.len(), SKPK_LEN);
        for w in 0..8 {
            let ours = &s[w * 4..w * 4 + 4];
            let theirs = &guest[w * 4..w * 4 + 4];
            if FRESH_WORDS.contains(&w) {
                assert_ne!(ours, theirs, "word {w} should be fresh");
            } else {
                assert_eq!(ours, theirs, "word {w} should be the guest key's");
            }
        }
        // The tail, byte for byte.
        assert_eq!(&s[0x20..0x22], &[0, 0], "the tail starts zeroed");
        assert_eq!(&s[0x22..0x24], &[0x29, 0x68], "10600 as u16be");
        assert_eq!(s[0x24], 1);
        assert_eq!(&s[0x25..0x28], &[0, 0, 0]);
        assert_eq!(&s[0x28..0x2a], &[0x06, 0x54], "1.620");
        assert_eq!(&s[0x2a..], &[0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn an_skpk_round_trips() {
        let s = build_skpk(9999);
        let p = parse_skpk(&s).expect("48 bytes");
        assert_eq!(p.port, 9999);
        assert_eq!(p.version, CLIENT_VERSION);
        assert_eq!(&p.key[..], &s[..32]);
        // Two of ours differ, because four words are per-session.
        assert_ne!(build_skpk(9999), build_skpk(9999));
    }

    #[test]
    fn a_short_skpk_is_refused_rather_than_padded() {
        let s = build_skpk(10600);
        assert!(parse_skpk(&s[..47]).is_none());
        assert!(parse_skpk(&[]).is_none());
        // A longer one is read and its tail ignored.
        let mut long = s.clone();
        long.extend_from_slice(&[0xAA; 16]);
        assert_eq!(parse_skpk(&long), parse_skpk(&s));
    }

    /// The captured 1002, byte for byte (§9.3).
    #[test]
    fn a_1002_is_the_captured_twenty_four_bytes() {
        let b = build_format(&Format::default());
        #[rustfmt::skip]
        let want: [u8; 24] = [
            // +0x00  fourteen bytes nobody has decoded, zero in the capture
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0x2b, 0x11,             // +0x0e  11025 Hz
            b'A', b'D', b'P', b'C', // +0x10  the codec
            0x01, 0xf4,             // +0x14  500 ms
            0x01, 0x10,             // +0x16  not decoded
        ];
        assert_eq!(b, want);
        assert_eq!(parse_format(&b), Some(Format::default()));
    }

    #[test]
    fn a_1002_shorter_than_the_vendors_own_bound_is_refused() {
        let b = build_format(&Format::default());
        // The vendor's handler wants 24; 23 is what its own comparison rejects.
        assert!(parse_format(&b[..23]).is_none());
        assert!(parse_format(&[]).is_none());
    }

    #[test]
    fn a_frame_is_the_rate_times_the_latency_rounded_up_to_sixteen() {
        let f = Format::default();
        assert_eq!(f.frame_samples(), crate::adpcm::FRAME_SAMPLES);
        assert_eq!(f.frame_bytes(), crate::adpcm::FRAME_BYTES);
        // 11025 * 0.5 = 5512.5, and the vendor sends 5520 — which is 5512
        // rounded up to a multiple of 16, not 5513 and not 5512.
        assert_eq!(f.frame_samples(), 5520);
        // A different latency follows the same rule.
        let quick = Format {
            latency_ms: 100,
            ..Format::default()
        };
        assert_eq!(quick.frame_samples(), 1104); // 1102 -> 1104
        assert_eq!(quick.frame_bytes() * 2, quick.frame_samples());
    }

    #[test]
    fn only_zero_zero_accepts() {
        let ok = parse_start_reply(&REPLY_ACCEPT).unwrap();
        assert!(ok.accepted);
        assert_eq!(ok.code, (0, 0));

        let no = parse_start_reply(&REPLY_REFUSE).unwrap();
        assert!(!no.accepted);
        assert_eq!(no.code, (0x64, 0x07));

        // An answer nobody has seen is a refusal, not an acceptance.
        let odd = parse_start_reply(&[0x00, 0x01, 0x00, 0x00]).unwrap();
        assert!(!odd.accepted, "an unrecognised 1001 must not start a call");
        assert!(parse_start_reply(&[0, 0, 0]).is_none());
    }

    #[test]
    fn a_refusal_says_which_one_it_is() {
        let known = Refusal::Refused((0x64, 0x07)).to_string();
        assert!(known.contains("Voice Controls window is not open"), "{known}");
        let odd = Refusal::Refused((1, 2)).to_string();
        assert!(odd.contains("unrecognised"), "{odd}");
    }
}
