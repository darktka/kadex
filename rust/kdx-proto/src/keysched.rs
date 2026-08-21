//! Master key -> cipher context — protocol.md §5.3.
//!
//! Three phases, all driven by constant tables that ship beside this file as
//! data (`tables/`). The tables are data, not code: they are the vendor's
//! constants, the same way a Unicode table or a CRC polynomial is.
//!
//!   1. the 32-byte master key selects and XORs its way to 16 state bytes
//!   2. those fill four 256-entry S-boxes through chains of byte permutations
//!   3. twenty blocks of eight chains produce the 40 round-key words

use crate::cipher::ExpandedKey;

const SBOX1: &[u8; 256] = include_bytes!("../tables/sbox1.bin");
const SBOX2: &[u8; 256] = include_bytes!("../tables/sbox2.bin");
const SOURCE_RAW: &[u8; 4096] = include_bytes!("../tables/source.bin");
const MIX: &[u8; 1024] = include_bytes!("../tables/mix.bin");
const DATA: &[u8; 512] = include_bytes!("../tables/data.bin");
/// Per key byte: four (state position, mixing column) pairs. u8 then u16le.
const PHASE1: &[u8; 384] = include_bytes!("../tables/phase1.bin");
/// One constant per chain: 20 blocks of 8.
const PHASE3_CONSTS: &[u8; 160] = include_bytes!("../tables/phase3_consts.bin");

fn source(i: usize) -> u32 {
    let o = i * 4;
    u32::from_le_bytes([
        SOURCE_RAW[o],
        SOURCE_RAW[o + 1],
        SOURCE_RAW[o + 2],
        SOURCE_RAW[o + 3],
    ])
}

/// Phase 1 writes into a stack frame whose 16 state bytes live at raw offsets
/// 17..=31 and 33 — offset 32 is skipped, which is why this is not a range.
fn state_positions() -> [usize; 16] {
    let mut p = [0usize; 16];
    for (i, slot) in p.iter_mut().take(15).enumerate() {
        *slot = 17 + i;
    }
    p[15] = 33;
    p
}

/// Phase 1: the 16-byte key state.
pub fn key_state(master: &[u8]) -> [u8; 16] {
    let mut raw = [0u8; 64];
    for (i, &k) in master.iter().enumerate().take(32) {
        if k == 0 {
            continue; // a zero key byte contributes nothing at all
        }
        let idx = MIX[k as usize] as usize;
        for pair in 0..4 {
            let o = (i * 4 + pair) * 3;
            let pos = PHASE1[o] as usize;
            let col = u16::from_le_bytes([PHASE1[o + 1], PHASE1[o + 2]]) as usize;
            raw[pos] ^= MIX[col + idx];
        }
    }
    let mut state = [0u8; 16];
    for (i, &p) in state_positions().iter().enumerate() {
        state[i] = raw[p];
    }
    state
}

/// Per output S-box: which quarter of the pool, which parity of the seed
/// table, and the three byte permutations along the chain.
const FILL: [(usize, usize, u8, u8, u8); 4] = [
    (0, 1, 2, 1, 1),
    (1, 0, 2, 2, 1),
    (2, 0, 1, 1, 2),
    (3, 1, 1, 2, 2),
];

fn sbox(which: u8, i: u8) -> u8 {
    if which == 1 {
        SBOX1[i as usize]
    } else {
        SBOX2[i as usize]
    }
}

/// Phase 2: fill the four key-dependent S-boxes.
pub fn sboxes(state: &[u8; 16]) -> [[u32; 256]; 4] {
    let mut out = [[0u32; 256]; 4];
    for (k, &(quarter, parity, b1, b2, b3)) in FILL.iter().enumerate() {
        let base = quarter * 256;
        let (a, b, c, d) = (state[k], state[k + 4], state[k + 8], state[k + 12]);
        for n in 0..256usize {
            let mut t = a ^ DATA[2 * n + parity];
            t = b ^ sbox(b1, t);
            t = c ^ sbox(b2, t);
            t = d ^ sbox(b3, t);
            out[k][n] = source(base + t as usize);
        }
    }
    out
}

/// The three byte permutations for chain j (mod 4), as in phase 2.
const P3_SBOX: [(u8, u8, u8); 4] = [(2, 1, 1), (2, 2, 1), (1, 1, 2), (1, 2, 2)];

/// Phase 3: the 40 round-key words.
pub fn round_keys(master: &[u8]) -> [u32; 40] {
    let mut out = [0u32; 40];
    for blk in 0..20usize {
        let mut acc = [0u32; 2];
        for j in 0..8usize {
            let (b1, b2, b3) = P3_SBOX[j % 4];
            let mut t = master[0x18 + j] ^ PHASE3_CONSTS[blk * 8 + j];
            t = sbox(b1, t) ^ master[0x10 + j];
            t = sbox(b2, t) ^ master[0x08 + j];
            t = sbox(b3, t) ^ master[j];
            acc[j / 4] ^= source((j % 4) * 256 + t as usize);
        }
        let mut a = acc[0];
        let mut b = acc[1];
        b = b.rotate_left(8);
        a = a.wrapping_add(b);
        b = b.wrapping_add(a);
        b = b.rotate_left(9);
        out[blk * 2] = a;
        out[blk * 2 + 1] = b;
    }
    out
}

/// The whole cipher context for a master key.
pub fn expand(master: &[u8]) -> ExpandedKey {
    let s = sboxes(&key_state(master));
    let mut k = [0u32; 64];
    k[..40].copy_from_slice(&round_keys(master));
    ExpandedKey { s, k }
}
