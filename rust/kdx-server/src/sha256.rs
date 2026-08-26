//! SHA-256 (FIPS 180-4), HMAC-SHA-256 (RFC 2104) and PBKDF2 (RFC 8018).
//!
//! Here rather than in `kdx-proto` because **KDX does not use any of it**.
//! `kdx-proto` carries SHA-1 for the reason protocol.md §4.4 gives — the 2004
//! protocol derives its master key from `SHA1(password)` — and nothing on the
//! wire needs a second hash. This is the store's, and only the store's:
//! [`crate::scrypt`] is built on PBKDF2 and PBKDF2 is built on HMAC, and
//! [`crate::store`] is what wants scrypt. `impl/` draws the same line, putting
//! its at-rest cryptography in `kdxsrv/` and leaving `kdx/` alone.
//!
//! Transcribed from the published standards rather than pulled in, for the
//! reason `rust/README.md` gives about every other constant here: a KDX binary
//! that needs a package manager to build is not the thing being aimed at. That
//! makes the vectors load-bearing rather than decorative — the tests below run
//! FIPS 180-4's own SHA-256 examples, RFC 4231's HMAC cases and RFC 7914's
//! PBKDF2-HMAC-SHA-256 case, which is the one the scrypt above it depends on.
//!
//! **Not a general-purpose cryptography library and not offered as one.** It is
//! the smallest correct thing that lets a server encrypt its own state file.

pub const DIGEST_LEN: usize = 32;
/// The compression function's input size, and so HMAC's block size.
pub const BLOCK_LEN: usize = 64;

/// FIPS 180-4 §4.2.2 — the first thirty-two bits of the fractional parts of the
/// cube roots of the first sixty-four primes.
const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// FIPS 180-4 §5.3.3 — the fractional parts of the square roots of the first
/// eight primes.
const H0: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// A running SHA-256, so that a caller hashing several pieces does not have to
/// concatenate them first.
///
/// HMAC needs exactly this: the inner hash is `(key ^ ipad) ‖ message`, and a
/// PBKDF2 over a megabyte of scrypt output would otherwise copy that megabyte
/// once per block. The buffer is one compression block and never grows.
#[derive(Clone)]
pub struct Sha256 {
    h: [u32; 8],
    /// Bytes not yet compressed; always fewer than [`BLOCK_LEN`] between calls.
    buf: [u8; BLOCK_LEN],
    buf_len: usize,
    /// Total bytes fed in, for the length field the padding carries.
    len: u64,
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Sha256 {
    pub fn new() -> Self {
        Self {
            h: H0,
            buf: [0u8; BLOCK_LEN],
            buf_len: 0,
            len: 0,
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        self.len = self.len.wrapping_add(data.len() as u64);
        // Top up a part-filled buffer first, then take whole blocks straight
        // from the caller's slice, then keep the remainder.
        if self.buf_len > 0 {
            let take = (BLOCK_LEN - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == BLOCK_LEN {
                let block = self.buf;
                compress(&mut self.h, &block);
                self.buf_len = 0;
            }
        }
        while data.len() >= BLOCK_LEN {
            let (block, rest) = data.split_at(BLOCK_LEN);
            // `split_at` guarantees the length, so this cannot fail.
            let mut b = [0u8; BLOCK_LEN];
            b.copy_from_slice(block);
            compress(&mut self.h, &b);
            data = rest;
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    /// FIPS 180-4 §5.1.1: a `0x80` byte, zeros, and the **bit** length as a
    /// `u64be`.
    pub fn finish(mut self) -> [u8; DIGEST_LEN] {
        let bits = self.len.wrapping_mul(8);
        self.update(&[0x80]);
        // 56 and not 0: the last block has to leave room for the eight length
        // bytes, so a buffer already past 56 gets a whole extra block.
        while self.buf_len != 56 {
            self.update(&[0x00]);
        }
        // Straight into the buffer: `update` would add these eight to `len`,
        // and `len` has already been read.
        self.buf[56..64].copy_from_slice(&bits.to_be_bytes());
        let block = self.buf;
        compress(&mut self.h, &block);

        let mut out = [0u8; DIGEST_LEN];
        for (i, word) in self.h.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

/// FIPS 180-4 §6.2.2, one 64-byte block.
fn compress(h: &mut [u32; 8], block: &[u8; BLOCK_LEN]) {
    let mut w = [0u32; 64];
    for (i, word) in block.chunks_exact(4).enumerate() {
        w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = *h;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = (e & f) ^ ((!e) & g);
        let t1 = hh
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(K[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = (a & b) ^ (a & c) ^ (b & c);
        let t2 = s0.wrapping_add(maj);
        hh = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1);
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2);
    }
    for (slot, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
        *slot = slot.wrapping_add(add);
    }
}

/// One-shot SHA-256.
pub fn sha256(data: &[u8]) -> [u8; DIGEST_LEN] {
    let mut s = Sha256::new();
    s.update(data);
    s.finish()
}

/// HMAC-SHA-256 (RFC 2104).
///
/// A key longer than the block is hashed first and a shorter one is zero-padded
/// — both are the RFC's rule, and the first is the one an implementation
/// forgets, because no test with a short key can see it. RFC 4231's case 6 uses
/// a 131-byte key for exactly that reason and is run below.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; DIGEST_LEN] {
    let mut block = [0u8; BLOCK_LEN];
    if key.len() > BLOCK_LEN {
        block[..DIGEST_LEN].copy_from_slice(&sha256(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut ipad = [0x36u8; BLOCK_LEN];
    let mut opad = [0x5cu8; BLOCK_LEN];
    for i in 0..BLOCK_LEN {
        ipad[i] ^= block[i];
        opad[i] ^= block[i];
    }

    let mut inner = Sha256::new();
    inner.update(&ipad);
    inner.update(message);
    let inner = inner.finish();

    let mut outer = Sha256::new();
    outer.update(&opad);
    outer.update(&inner);
    outer.finish()
}

/// PBKDF2-HMAC-SHA-256 (RFC 8018 §5.2), filling `out`.
///
/// `iterations` of 0 would return the salt's first block unchanged, which is a
/// silent no-op rather than a weak KDF, so it is clamped to 1. scrypt's use of
/// PBKDF2 is with `c = 1` and the work elsewhere (RFC 7914 §6), which is why
/// that clamp is not academic here: **one** is the value this crate actually
/// passes.
///
/// The output length is bounded by the same `(2^32 - 1) * hLen` the RFC states.
/// Nothing in this crate comes near it — scrypt asks for `p * 128 * r` bytes —
/// but a caller that did would silently get a repeated block from the wrapped
/// counter, so it is an error instead.
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32, out: &mut [u8]) {
    let c = iterations.max(1);
    let blocks = out.len().div_ceil(DIGEST_LEN);
    assert!(
        blocks <= u32::MAX as usize,
        "PBKDF2 asked for more than (2^32-1)*32 bytes"
    );

    // The salt and the block index, hashed together once per block. Built here
    // and rewritten in place so a long output does not reallocate.
    let mut seed = Vec::with_capacity(salt.len() + 4);
    seed.extend_from_slice(salt);
    seed.extend_from_slice(&[0u8; 4]);
    let index_at = salt.len();

    for (block, chunk) in out.chunks_mut(DIGEST_LEN).enumerate() {
        // RFC 8018 counts from 1, and an off-by-one here produces a
        // plausible-looking key that no other implementation agrees with.
        let i = block as u32 + 1;
        seed[index_at..].copy_from_slice(&i.to_be_bytes());

        let mut u = hmac_sha256(password, &seed);
        let mut acc = u;
        for _ in 1..c {
            u = hmac_sha256(password, &u);
            for (a, b) in acc.iter_mut().zip(u.iter()) {
                *a ^= b;
            }
        }
        let take = chunk.len();
        chunk.copy_from_slice(&acc[..take]);
    }
}

// ---------------------------------------------------------------------------
// tests — the standards' own vectors, and nothing self-referential
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// FIPS 180-4's own three examples, plus the empty string.
    #[test]
    fn sha256_matches_fips_180_4() {
        for (input, want) in [
            (
                "",
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "abc",
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
        ] {
            assert_eq!(hex(&sha256(input.as_bytes())), want, "{input:?}");
        }
        // FIPS 180-4's long example: a million 'a'. It is the only vector here
        // that drives the multi-block path more than a handful of times, and
        // it is fed in awkward pieces on purpose — 1, 63, 64 and 65 bytes at a
        // time — because a streaming hash that is right for whole blocks and
        // wrong at a boundary passes every one-shot test there is.
        let want = "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";
        assert_eq!(hex(&sha256(&vec![b'a'; 1_000_000])), want);
        for piece in [1usize, 63, 64, 65, 1000] {
            let mut s = Sha256::new();
            let mut left = 1_000_000;
            while left > 0 {
                let n = piece.min(left);
                s.update(&vec![b'a'; n]);
                left -= n;
            }
            assert_eq!(hex(&s.finish()), want, "fed {piece} bytes at a time");
        }
    }

    /// The padding boundary, where a length that no longer fits forces a whole
    /// extra block. 55, 56, 57 and 64 bytes are the four cases.
    #[test]
    fn the_padding_block_boundary_is_right() {
        // Cross-checked against the one-shot path fed in two pieces, and
        // against `sha256` of the same bytes — three routes to one answer.
        for n in [54usize, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128] {
            let data = vec![b'x'; n];
            let one = sha256(&data);
            let mut s = Sha256::new();
            s.update(&data[..n / 2]);
            s.update(&data[n / 2..]);
            assert_eq!(hex(&s.finish()), hex(&one), "{n} bytes");
        }
        // And the two documented digests either side of the boundary, so the
        // agreement above is with something outside this file.
        assert_eq!(
            hex(&sha256(&[b'a'; 55])),
            "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
        );
        assert_eq!(
            hex(&sha256(&[b'a'; 56])),
            "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
        );
    }

    /// RFC 4231's HMAC-SHA-256 test cases 1–7.
    ///
    /// Case 6 is the one that matters most: a 131-byte key, longer than the
    /// 64-byte block, which has to be hashed before it is padded. An
    /// implementation that skips that step passes cases 1 to 5.
    #[test]
    fn hmac_matches_rfc_4231() {
        let cases: [(&str, &str, &str); 7] = [
            (
                "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b",
                "4869205468657265", // "Hi There"
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                "4a656665", // "Jefe"
                "7768617420646f2079612077616e7420666f72206e6f7468696e673f",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                &"dd".repeat(50),
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                "0102030405060708090a0b0c0d0e0f10111213141516171819",
                &"cd".repeat(50),
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c",
                "546573742057697468205472756e636174696f6e",
                // Case 5 is truncated to 128 bits in the RFC; the full digest
                // is asserted by prefix below.
                "a3b6167473100ee06e0c796c2955552b",
            ),
            (
                &"aa".repeat(131),
                "54657374205573696e67204c6172676572205468616e20426c6f636b2d53697a\
                 65204b6579202d2048617368204b6579204669727374",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                &"aa".repeat(131),
                "5468697320697320612074657374207573696e672061206c6172676572207468\
                 616e20626c6f636b2d73697a65206b657920616e642061206c61726765722074\
                 68616e20626c6f636b2d73697a6520646174612e20546865206b6579206e6565\
                 647320746f20626520686173686564206265666f7265206265696e6720757365\
                 642062792074686520484d414320616c676f726974686d2e",
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];
        for (i, (key, data, want)) in cases.iter().enumerate() {
            let data: String = data.chars().filter(|c| !c.is_whitespace()).collect();
            let got = hmac_sha256(&unhex(key), &unhex(&data));
            assert!(
                hex(&got).starts_with(want),
                "RFC 4231 case {}: got {}, want {want}",
                i + 1,
                hex(&got)
            );
        }
    }

    /// PBKDF2-HMAC-SHA-256, from RFC 7914 §11's first scrypt example — the
    /// exact call scrypt makes, so this is not a general vector but *the* one
    /// the layer above depends on.
    #[test]
    fn pbkdf2_matches_rfc_7914() {
        // scrypt("", "", N=16, r=1, p=1) begins with
        //   PBKDF2-HMAC-SHA-256(P="", S="", c=1, dkLen = p*128*r = 128)
        let mut out = [0u8; 64];
        pbkdf2_hmac_sha256(b"", b"", 1, &mut out);
        assert_eq!(
            hex(&out),
            "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad\
             89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7",
            "PBKDF2-HMAC-SHA-256(\"\", \"\", c=1), the first 64 bytes"
        );
        // The published PBKDF2-HMAC-SHA-256 case with a real iteration count,
        // which is the only one here that exercises the XOR chain at length.
        let mut long_run = [0u8; 32];
        pbkdf2_hmac_sha256(b"password", b"salt", 4096, &mut long_run);
        assert_eq!(
            hex(&long_run),
            "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
        );
        // A four-block output must be four *different* blocks: a counter that
        // does not advance gives the same 32 bytes over and over, which looks
        // like a key and is not one.
        let mut long = [0u8; 128];
        pbkdf2_hmac_sha256(b"", b"", 1, &mut long);
        assert_eq!(hex(&long[..32]), hex(&out[..32]), "block 1 is unchanged");
        for i in 1..4 {
            assert_ne!(
                hex(&long[i * 32..(i + 1) * 32]),
                hex(&long[..32]),
                "block {} repeats block 1: the counter is not advancing",
                i + 1
            );
        }
        // An output that is not a whole number of blocks stops where it was
        // asked to, and is a prefix of the longer one.
        let mut ragged = [0u8; 100];
        pbkdf2_hmac_sha256(b"", b"", 1, &mut ragged);
        assert_eq!(hex(&ragged), hex(&long[..100]));
    }

    /// The iteration count really iterates, and zero does not silently mean
    /// "no work at all".
    #[test]
    fn more_iterations_are_a_different_key_and_zero_is_one() {
        let mut a = [0u8; 32];
        let mut b = [0u8; 32];
        let mut z = [0u8; 32];
        pbkdf2_hmac_sha256(b"pw", b"salt", 1, &mut a);
        pbkdf2_hmac_sha256(b"pw", b"salt", 2, &mut b);
        pbkdf2_hmac_sha256(b"pw", b"salt", 0, &mut z);
        assert_ne!(hex(&a), hex(&b));
        assert_eq!(hex(&z), hex(&a), "0 iterations is clamped to 1");
    }
}
