//! The KDX block cipher — protocol.md §5.1.
//!
//! 128 bits over four little-endian words A,B,C,D, keyed by an expanded
//! context: four 256-entry u32 S-boxes and 40 subkey words. Sixteen half
//! rounds alternate which pair they update, and the output words come out in
//! the order C,D,A,B — which is easy to miss and produces a cipher that
//! round-trips with itself while agreeing with nothing else.
//!
//! ECB, because that is what the protocol does. Not a recommendation: see
//! docs/IDEAS.md §0 on running KDX inside a tunnel.

pub const BLOCK_LEN: usize = 16;

/// The ~4 KB cipher context: S-boxes and subkeys.
#[derive(Clone)]
pub struct ExpandedKey {
    pub s: [[u32; 256]; 4],
    pub k: [u32; 64],
}

impl ExpandedKey {
    /// Read a raw 0x1100-byte context, as captured from a live session.
    pub fn from_context(blob: &[u8]) -> Option<Self> {
        if blob.len() < 0x1100 {
            return None;
        }
        let mut s = [[0u32; 256]; 4];
        for (box_i, base) in [0x000usize, 0x400, 0x800, 0xc00].iter().enumerate() {
            for (i, slot) in s[box_i].iter_mut().enumerate() {
                let o = base + i * 4;
                *slot = u32::from_le_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]);
            }
        }
        let mut k = [0u32; 64];
        for (i, slot) in k.iter_mut().enumerate() {
            let o = 0x1000 + i * 4;
            *slot = u32::from_le_bytes([blob[o], blob[o + 1], blob[o + 2], blob[o + 3]]);
        }
        Some(Self { s, k })
    }

    /// The same context as a flat 0x1100-byte blob.
    pub fn to_context(&self) -> Vec<u8> {
        let mut out = vec![0u8; 0x1100];
        for (box_i, base) in [0x000usize, 0x400, 0x800, 0xc00].iter().enumerate() {
            for (i, word) in self.s[box_i].iter().enumerate() {
                let o = base + i * 4;
                out[o..o + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        for (i, word) in self.k.iter().enumerate() {
            let o = 0x1000 + i * 4;
            out[o..o + 4].copy_from_slice(&word.to_le_bytes());
        }
        out
    }

    #[inline]
    fn f(&self, x: u32, r: usize) -> u32 {
        self.s[r & 3][(x & 0xff) as usize]
            ^ self.s[(r + 1) & 3][((x >> 8) & 0xff) as usize]
            ^ self.s[(r + 2) & 3][((x >> 16) & 0xff) as usize]
            ^ self.s[(r + 3) & 3][((x >> 24) & 0xff) as usize]
    }
}

fn load(block: &[u8]) -> [u32; 4] {
    let mut w = [0u32; 4];
    for i in 0..4 {
        w[i] = u32::from_le_bytes([
            block[i * 4],
            block[i * 4 + 1],
            block[i * 4 + 2],
            block[i * 4 + 3],
        ]);
    }
    w
}

fn store(w: [u32; 4]) -> [u8; BLOCK_LEN] {
    let mut out = [0u8; BLOCK_LEN];
    for i in 0..4 {
        out[i * 4..i * 4 + 4].copy_from_slice(&w[i].to_le_bytes());
    }
    out
}

pub fn encrypt_block(ek: &ExpandedKey, block: &[u8]) -> [u8; BLOCK_LEN] {
    let k = &ek.k;
    let [mut a, mut b, mut c, mut d] = load(block);
    a ^= k[0];
    b ^= k[1];
    c ^= k[2];
    d ^= k[3];
    for half in 0..16usize {
        let (ka, kb) = (k[8 + 2 * half], k[9 + 2 * half]);
        if half % 2 == 0 {
            let fb = ek.f(b, 1);
            let s = ek.f(a, 0).wrapping_add(fb);
            c = (c ^ s.wrapping_add(ka)).rotate_left(31);
            d = d.rotate_left(1) ^ fb.wrapping_add(s).wrapping_add(kb);
        } else {
            let fd = ek.f(d, 1);
            let s = ek.f(c, 0).wrapping_add(fd);
            a = (a ^ s.wrapping_add(ka)).rotate_left(31);
            b = b.rotate_left(1) ^ fd.wrapping_add(s).wrapping_add(kb);
        }
    }
    c ^= k[4];
    d ^= k[5];
    a ^= k[6];
    b ^= k[7];
    store([c, d, a, b])
}

pub fn decrypt_block(ek: &ExpandedKey, block: &[u8]) -> [u8; BLOCK_LEN] {
    let k = &ek.k;
    let [mut c, mut d, mut a, mut b] = load(block);
    c ^= k[4];
    d ^= k[5];
    a ^= k[6];
    b ^= k[7];
    for half in (0..16usize).rev() {
        let (ka, kb) = (k[8 + 2 * half], k[9 + 2 * half]);
        if half % 2 == 0 {
            let fb = ek.f(b, 1);
            let s = ek.f(a, 0).wrapping_add(fb);
            c = c.rotate_right(31) ^ s.wrapping_add(ka);
            d = (d ^ fb.wrapping_add(s).wrapping_add(kb)).rotate_right(1);
        } else {
            let fd = ek.f(d, 1);
            let s = ek.f(c, 0).wrapping_add(fd);
            a = a.rotate_right(31) ^ s.wrapping_add(ka);
            b = (b ^ fd.wrapping_add(s).wrapping_add(kb)).rotate_right(1);
        }
    }
    a ^= k[0];
    b ^= k[1];
    c ^= k[2];
    d ^= k[3];
    store([a, b, c, d])
}

/// ECB over whole blocks. `None` if the input is not a multiple of 16.
pub fn ecb_encrypt(ek: &ExpandedKey, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % BLOCK_LEN != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(BLOCK_LEN) {
        out.extend_from_slice(&encrypt_block(ek, chunk));
    }
    Some(out)
}

pub fn ecb_decrypt(ek: &ExpandedKey, data: &[u8]) -> Option<Vec<u8>> {
    if data.len() % BLOCK_LEN != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(data.len());
    for chunk in data.chunks_exact(BLOCK_LEN) {
        out.extend_from_slice(&decrypt_block(ek, chunk));
    }
    Some(out)
}
