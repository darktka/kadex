//! Frames — protocol.md §3.
//!
//! A 16-byte header then a payload padded to a multiple of 16. Both are
//! enciphered with the §5.1 block cipher in ECB; the header additionally
//! carries the keyless obfuscation in `header.rs`, applied underneath.
//!
//! Padding is not random: it is an ANSI C `rand()` LCG seeded from the frame
//! reference, the same word four times per block (§3.2). It is reproduced
//! exactly so that what this sends is byte-identical to what the original
//! client sends.

use crate::cipher::{ecb_decrypt, ecb_encrypt, ExpandedKey};
use crate::header;

pub const HEADER_LEN: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The frame reference. A reply echoes the request's.
    pub field0: u32,
    pub msgtype: u32,
    pub counter: u16,
    /// The `u16be` at `+0x0a` — **unidentified, and zero in everything ever
    /// measured**, including a 22 MB single-frame reply (§3.3).
    ///
    /// Carried rather than dropped. It used to be neither read nor written, so
    /// a peer that set it would have been invisible: the two bytes went in one
    /// side of the parser and never came out, and every question about what it
    /// might be had to be answered by not having the data. Reading it costs
    /// nothing and makes the answer checkable.
    pub word_0a: u16,
    pub length: u32,
}

impl Header {
    pub fn to_bytes(self) -> [u8; HEADER_LEN] {
        let mut out = [0u8; HEADER_LEN];
        out[0..4].copy_from_slice(&self.field0.to_be_bytes());
        out[4..8].copy_from_slice(&self.msgtype.to_be_bytes());
        out[8..10].copy_from_slice(&self.counter.to_be_bytes());
        out[10..12].copy_from_slice(&self.word_0a.to_be_bytes());
        out[12..16].copy_from_slice(&self.length.to_be_bytes());
        out
    }

    pub fn from_bytes(b: &[u8; HEADER_LEN]) -> Self {
        Self {
            field0: u32::from_be_bytes([b[0], b[1], b[2], b[3]]),
            msgtype: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
            counter: u16::from_be_bytes([b[8], b[9]]),
            word_0a: u16::from_be_bytes([b[10], b[11]]),
            length: u32::from_be_bytes([b[12], b[13], b[14], b[15]]),
        }
    }
}

/// The padding filler: `rand()`'s LCG seeded from the frame reference, each
/// word repeated four times.
pub fn lcg_pad(field0: u32, n: usize) -> Vec<u8> {
    let mut x = field0;
    let mut out = Vec::with_capacity(n + 16);
    while out.len() < n {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let w = x.to_le_bytes();
        for _ in 0..4 {
            out.extend_from_slice(&w);
        }
    }
    out.truncate(n);
    out
}

/// Encipher one frame, ready for the wire.
pub fn encode(
    ek: &ExpandedKey,
    msgtype: u32,
    payload: &[u8],
    field0: u32,
    counter: u16,
) -> Vec<u8> {
    let head = header::encode(
        &Header {
            field0,
            msgtype,
            counter,
            // Zero, as every frame either implementation has ever seen carries
            // — this is not a field a sender has anything to put in.
            word_0a: 0,
            length: payload.len() as u32,
        }
        .to_bytes(),
    );
    let pad = (16 - payload.len() % 16) % 16;
    let mut body = Vec::with_capacity(HEADER_LEN + payload.len() + pad);
    body.extend_from_slice(&head);
    body.extend_from_slice(payload);
    if pad > 0 {
        body.extend_from_slice(&lcg_pad(field0, pad));
    }
    ecb_encrypt(ek, &body).expect("padded to a block boundary")
}

/// Decipher one whole frame. `None` if it is not a block multiple or claims a
/// length longer than it carries.
pub fn decode(ek: &ExpandedKey, wire: &[u8]) -> Option<(Header, Vec<u8>)> {
    if wire.len() < HEADER_LEN {
        return None;
    }
    let plain = ecb_decrypt(ek, wire)?;
    let mut head = [0u8; HEADER_LEN];
    head.copy_from_slice(&plain[..HEADER_LEN]);
    let hdr = Header::from_bytes(&header::decode(&head));
    let body = &plain[HEADER_LEN..];
    let len = hdr.length as usize;
    if len > body.len() {
        return None; // a length that overruns the frame is not ours to trust
    }
    Some((hdr, body[..len].to_vec()))
}

/// Just the payload of a frame whose header has already been dealt with.
pub fn decrypt_payload(ek: &ExpandedKey, wire: &[u8]) -> Option<Vec<u8>> {
    if wire.len() < HEADER_LEN {
        return None;
    }
    ecb_decrypt(ek, &wire[HEADER_LEN..])
}

#[cfg(test)]
mod header_tests {
    use super::*;

    /// **All sixteen bytes survive the round trip**, `+0x0a` included.
    ///
    /// It used to be neither read nor written: `from_bytes` skipped bytes 10
    /// and 11 and `to_bytes` left them zero. That is fine for every frame
    /// anyone has ever seen — §3.3 measured it zero on everything from a
    /// 0-byte Pong to a 22 MB file list — and it is exactly why it was worth
    /// fixing. A field nobody parses is a field nobody can find out about, and
    /// the question of what it was could only be answered by not having the
    /// data.
    #[test]
    fn every_header_byte_is_carried_in_both_directions() {
        let raw: [u8; HEADER_LEN] = [
            0x12, 0x34, 0x56, 0x78, // field0
            0x00, 0x00, 0x01, 0x95, // msgtype 405
            0x00, 0x01, // +0x08, the reply marker
            0xbe, 0xef, // +0x0a, which nothing sets and this must not lose
            0x00, 0x00, 0x10, 0x00, // length
        ];
        let h = Header::from_bytes(&raw);
        assert_eq!(h.field0, 0x1234_5678);
        assert_eq!(h.msgtype, 405);
        assert_eq!(h.counter, 1);
        assert_eq!(h.word_0a, 0xbeef);
        assert_eq!(h.length, 0x1000);
        assert_eq!(h.to_bytes(), raw, "a header byte was dropped");
    }

    /// What this project sends keeps `+0x0a` at zero, which is what the vendor
    /// sends. Carrying the field is for reading, not for inventing a value.
    #[test]
    fn what_we_build_leaves_the_unknown_half_word_alone() {
        let ek = crate::keysched::expand(&[0u8; 32]);
        let out = encode(&ek, 401, b"hello", 0x0123_4567, 1);
        let (h, body) = decode(&ek, &out).expect("our own frame decodes");
        assert_eq!(h.word_0a, 0, "we must not put anything at +0x0a");
        assert_eq!(h.counter, 1);
        assert_eq!(h.msgtype, 401);
        assert_eq!(h.field0, 0x0123_4567);
        assert_eq!(body, b"hello");
    }
}
