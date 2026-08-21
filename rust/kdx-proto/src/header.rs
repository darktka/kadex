//! The frame-header obfuscation — protocol.md §3.2.
//!
//! Keyless: four big-endian words are rotated and XORed with fixed constants,
//! so anyone can undo it. It is not encryption and is not treated as any.

const K: [u32; 4] = [0x6e7d_fd34, 0xe152_da04, 0xa95a_759b, 0x0699_2e25];

fn words(b: &[u8; 16]) -> [u32; 4] {
    let mut w = [0u32; 4];
    for i in 0..4 {
        w[i] = u32::from_be_bytes([b[i * 4], b[i * 4 + 1], b[i * 4 + 2], b[i * 4 + 3]]);
    }
    w
}

fn bytes(w: [u32; 4]) -> [u8; 16] {
    let mut out = [0u8; 16];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&w[i].to_be_bytes());
    }
    out
}

/// Plaintext header -> what goes on the wire.
pub fn encode(header: &[u8; 16]) -> [u8; 16] {
    let p = words(header);
    bytes([
        p[1].rotate_right(19) ^ K[0],
        p[2].rotate_left(26) ^ K[1],
        p[0].rotate_left(7) ^ K[2],
        p[3].rotate_right(3) ^ K[3],
    ])
}

/// What came off the wire -> the plaintext header.
pub fn decode(wire: &[u8; 16]) -> [u8; 16] {
    let w = words(wire);
    bytes([
        (w[2] ^ K[2]).rotate_right(7),
        (w[0] ^ K[0]).rotate_left(19),
        (w[1] ^ K[1]).rotate_right(26),
        (w[3] ^ K[3]).rotate_left(3),
    ])
}
