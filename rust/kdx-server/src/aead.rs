//! ChaCha20-Poly1305 (RFC 8439), for the store's encryption at rest.
//!
//! `impl/kdxsrv/aead.py` word for word, and that file's own opening sentence is
//! the one worth repeating here: *"This is a transcription of a public
//! specification, not a design"*. The construction, the constants and the
//! padding rules are RFC 8439's, and **nothing here is KDX's own
//! cryptography** — that lives in `kdx-proto` and is a 2004 block cipher this
//! has no relationship to. The wire protocol is fixed and gets no say in what
//! a server does with its own state file.
//!
//! Written out rather than pulled in for the reason `rust/README.md` gives
//! about the whole port. The vectors below are RFC 8439's own §2.3.2, §2.4.2,
//! §2.5.2 and §2.8.2, and `gen_store_vectors.py` adds a differential run
//! against the Python at every length where the two padding rules bite.
//!
//! # What this is not
//!
//! Not constant-time in its tag *computation* — the 130-bit arithmetic below
//! is ordinary `u64`/`u128` work, and a platform with data-dependent multiply
//! timing would leak through it. The tag *comparison* is constant-time, which
//! is the part an attacker can actually query: [`open`] is the oracle, and
//! answering it byte by byte is what forges a tag. Everything else here runs on
//! a key the attacker does not have and a file they already hold.

use core::fmt;

/// The AEAD key: 32 bytes, from [`crate::scrypt`].
pub const KEY_LEN: usize = 32;
/// RFC 8439's 96-bit nonce.
pub const NONCE_LEN: usize = 12;
/// The Poly1305 tag appended to every ciphertext.
pub const TAG_LEN: usize = 16;
/// One ChaCha20 keystream block.
pub const BLOCK_LEN: usize = 64;

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439 §2.3)
// ---------------------------------------------------------------------------

/// `"expand 32-byte k"`, the four constant words of the state (§2.3).
const SIGMA: [u32; 4] = [0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574];

/// One 64-byte keystream block (§2.3).
///
/// **Twenty rounds here, eight in [`crate::scrypt`]'s Salsa core.** The two
/// look alike and are not interchangeable; each says its own count where it is
/// written.
fn chacha20_block(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN]) -> [u8; BLOCK_LEN] {
    let mut state = [0u32; 16];
    state[..4].copy_from_slice(&SIGMA);
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes([
            key[i * 4],
            key[i * 4 + 1],
            key[i * 4 + 2],
            key[i * 4 + 3],
        ]);
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes([
            nonce[i * 4],
            nonce[i * 4 + 1],
            nonce[i * 4 + 2],
            nonce[i * 4 + 3],
        ]);
    }

    let mut x = state;
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(16);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(12);
            x[$a] = x[$a].wrapping_add(x[$b]);
            x[$d] = (x[$d] ^ x[$a]).rotate_left(8);
            x[$c] = x[$c].wrapping_add(x[$d]);
            x[$b] = (x[$b] ^ x[$c]).rotate_left(7);
        }};
    }
    // Ten double rounds — columns, then diagonals — is twenty rounds (§2.3).
    for _ in 0..10 {
        qr!(0, 4, 8, 12);
        qr!(1, 5, 9, 13);
        qr!(2, 6, 10, 14);
        qr!(3, 7, 11, 15);
        qr!(0, 5, 10, 15);
        qr!(1, 6, 11, 12);
        qr!(2, 7, 8, 13);
        qr!(3, 4, 9, 14);
    }

    let mut out = [0u8; BLOCK_LEN];
    for i in 0..16 {
        let word = x[i].wrapping_add(state[i]);
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// ChaCha20 over `data`, in place (§2.4).
///
/// Encryption and decryption are the same call — the cipher XORs a keystream —
/// which is exactly why the tag matters: without it, an attacker who knows the
/// plaintext can turn the ciphertext into any other plaintext of the same
/// length by XOR alone.
///
/// The block counter is a `u32` and wraps at 256 GiB of keystream. A store that
/// large is not a thing, and the wrap would silently repeat the keystream, so
/// [`seal`] refuses the input rather than reaching it.
pub fn chacha20(key: &[u8; KEY_LEN], counter: u32, nonce: &[u8; NONCE_LEN], data: &mut [u8]) {
    for (i, chunk) in data.chunks_mut(BLOCK_LEN).enumerate() {
        // `wrapping_add` cannot bite: `seal` and `open` bound the length.
        let stream = chacha20_block(key, counter.wrapping_add(i as u32), nonce);
        for (b, s) in chunk.iter_mut().zip(stream.iter()) {
            *b ^= s;
        }
    }
}

// ---------------------------------------------------------------------------
// Poly1305 (RFC 8439 §2.5)
// ---------------------------------------------------------------------------

/// The accumulator: a 130-bit number as three little-endian `u64` limbs.
///
/// **`u128` arithmetic rather than the usual five 26-bit limbs**, because this
/// file is read far more often than it is run and the schoolbook version is
/// the one a reader can check against the specification line by line. The
/// 26-bit layout exists to keep the carries inside a 32-bit multiply on
/// machines that have no 64x64 one; nothing this port targets is such a
/// machine, and a store is sealed once at shutdown.
type Acc = [u64; 3];

/// `acc += n`, where `n` is a 130-bit value in the same form.
fn acc_add(acc: &mut Acc, n: &Acc) {
    let mut carry = 0u128;
    for i in 0..3 {
        let sum = u128::from(acc[i]) + u128::from(n[i]) + carry;
        acc[i] = sum as u64;
        carry = sum >> 64;
    }
}

/// `acc = (acc * r) mod (2^130 - 5)`, with `r` a clamped 124-bit value.
///
/// The reduction is the identity `2^130 ≡ 5`: split the 256-bit product at bit
/// 130, and the high part comes back multiplied by five. Applied twice, which
/// is enough — the first fold leaves at most 2^133, the second at most 2^130 +
/// a little, and [`acc_freeze`] takes the rest.
fn acc_mul(acc: &mut Acc, r: &[u64; 2]) {
    // Schoolbook 3x2. The widest partial is 2^64 * 2^64, so every product is
    // taken in `u128` and the column sums cannot overflow one either: three
    // 128-bit values plus carries stay under 2^130.
    let mut p = [0u128; 5];
    for (i, &a) in acc.iter().enumerate() {
        for (j, &b) in r.iter().enumerate() {
            p[i + j] += u128::from(a) * u128::from(b);
        }
    }
    // Normalise the columns into 64-bit limbs.
    let mut limb = [0u64; 5];
    let mut carry = 0u128;
    for i in 0..5 {
        let v = p[i] + carry;
        limb[i] = v as u64;
        carry = v >> 64;
    }
    debug_assert_eq!(carry, 0, "a 130-bit times a 124-bit does not reach 320 bits");

    // Fold bits 130 and above back down, twice.
    let mut lo: Acc = [limb[0], limb[1], limb[2] & 0b11];
    let mut hi: [u64; 3] = [
        (limb[2] >> 2) | (limb[3] << 62),
        (limb[3] >> 2) | (limb[4] << 62),
        limb[4] >> 2,
    ];
    // Each fold shrinks the high part sharply — the first leaves at most a
    // couple of bits above 2^130 and the second leaves none — so this
    // terminates in two or three passes. It is a loop and not two unrolled
    // steps because dropping the last carry is a silent wrong answer, and a
    // bound with an assertion says so rather than hoping.
    let mut passes = 0;
    while hi != [0, 0, 0] {
        let mut five = [0u64; 3];
        let mut carry = 0u128;
        for i in 0..3 {
            let v = u128::from(hi[i]) * 5 + carry;
            five[i] = v as u64;
            carry = v >> 64;
        }
        debug_assert_eq!(carry, 0, "the folded high part times five stays in 192 bits");
        acc_add(&mut lo, &five);
        hi = [lo[2] >> 2, 0, 0];
        lo[2] &= 0b11;
        passes += 1;
        assert!(passes <= 4, "the 2^130 = 5 fold is not converging");
    }
    *acc = lo;
}

/// Reduce fully mod `2^130 - 5` and return the low 128 bits.
///
/// One conditional subtraction is enough because the caller's accumulator is
/// already below `2 * (2^130 - 5)`. It is written **branchlessly on the
/// value** — the mask, not an `if` — so that the subtraction does not depend on
/// secret data in a way a reader has to reason about, even though nothing here
/// is an oracle.
fn acc_freeze(acc: &Acc) -> u128 {
    // g = acc + 5, and if that carried past bit 130 then acc >= p.
    let mut g = *acc;
    acc_add(&mut g, &[5, 0, 0]);
    let ge_p = (g[2] >> 2) & 1;
    // mask is all ones when acc >= p.
    let mask = 0u64.wrapping_sub(ge_p);
    let out = [
        (acc[0] & !mask) | (g[0] & mask),
        (acc[1] & !mask) | (g[1] & mask),
        (acc[2] & !mask) | (g[2] & mask),
    ];
    // The top two bits are the 2^128 and 2^129 places and are dropped: the tag
    // is `(h + s) mod 2^128`.
    u128::from(out[0]) | (u128::from(out[1]) << 64)
}

/// Poly1305 (§2.5). `key` is `r ‖ s`, 32 bytes, and is **one-time**.
///
/// Reusing `(key, nonce)` for two messages hands an attacker the pair of tags
/// that recovers `r`; the AEAD below derives a fresh one-time key from the
/// nonce for exactly that reason.
pub fn poly1305(key: &[u8; 32], message: &[u8]) -> [u8; TAG_LEN] {
    // The clamp (§2.5): the top four bits of each of r's four words, and the
    // bottom two bits of three of them, are cleared. Without it the reduction
    // above is not the only thing that changes — the security argument is
    // stated for clamped r.
    let mut r = u128::from_le_bytes(key[..16].try_into().expect("16 bytes"));
    r &= 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffff;
    let r = [r as u64, (r >> 64) as u64];
    let s = u128::from_le_bytes(key[16..32].try_into().expect("16 bytes"));

    let mut acc: Acc = [0, 0, 0];
    for block in message.chunks(TAG_LEN) {
        // The `0x01` byte past the block's own bytes is what makes a short
        // final block unambiguous: a 15-byte block and a 16-byte one whose
        // last byte is zero are otherwise the same number.
        let mut buf = [0u8; 17];
        buf[..block.len()].copy_from_slice(block);
        buf[block.len()] = 1;
        let n: Acc = [
            u64::from_le_bytes(buf[0..8].try_into().expect("8")),
            u64::from_le_bytes(buf[8..16].try_into().expect("8")),
            u64::from(buf[16]),
        ];
        acc_add(&mut acc, &n);
        acc_mul(&mut acc, &r);
    }
    acc_freeze(&acc).wrapping_add(s).to_le_bytes()
}

// ---------------------------------------------------------------------------
// The AEAD (RFC 8439 §2.8)
// ---------------------------------------------------------------------------

/// The most this will seal or open in one call.
///
/// ChaCha20's block counter is a `u32`, so the keystream repeats after
/// `2^32 * 64` bytes and a longer message would be encrypted with a keystream
/// it had already used. 1 GiB is far below that and far above any server state
/// file; the point is that the limit is stated and refused rather than reached.
/// It is also the bound on what [`open`] will hold in memory for a file that
/// claims to be a store.
pub const MAX_MESSAGE: usize = 1 << 30;

/// Why an [`open`] failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AeadError {
    /// Shorter than the tag it must carry.
    TooShort(usize),
    /// Past [`MAX_MESSAGE`].
    TooLong(usize),
    /// The tag did not verify: a wrong key, or the bytes were changed.
    ///
    /// **Deliberately one variant for both.** Telling them apart is telling an
    /// attacker which half of the guess was right.
    Unauthenticated,
}

impl fmt::Display for AeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort(n) => write!(f, "{n} bytes is too short to carry a {TAG_LEN}-byte tag"),
            Self::TooLong(n) => write!(f, "{n} bytes is past the {MAX_MESSAGE} this build seals"),
            Self::Unauthenticated => write!(
                f,
                "authentication failed: the passphrase is wrong or the file has been changed"
            ),
        }
    }
}

impl std::error::Error for AeadError {}

/// The one-time Poly1305 key for a nonce: the first 32 bytes of block 0 (§2.6).
fn poly_key(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN]) -> [u8; 32] {
    let block = chacha20_block(key, 0, nonce);
    let mut out = [0u8; 32];
    out.copy_from_slice(&block[..32]);
    out
}

/// What the tag is taken over (§2.8): the AAD and the ciphertext, each padded
/// to a 16-byte boundary, then both lengths as `u64le`.
///
/// The padding and the trailing lengths are what stop a byte moving from the
/// end of the AAD to the front of the ciphertext without changing the tag.
fn mac_data(aad: &[u8], ciphertext: &[u8]) -> Vec<u8> {
    let pad = |n: usize| (16 - n % 16) % 16;
    let mut m = Vec::with_capacity(
        aad.len() + pad(aad.len()) + ciphertext.len() + pad(ciphertext.len()) + 16,
    );
    m.extend_from_slice(aad);
    m.resize(m.len() + pad(aad.len()), 0);
    m.extend_from_slice(ciphertext);
    m.resize(m.len() + pad(ciphertext.len()), 0);
    m.extend_from_slice(&(aad.len() as u64).to_le_bytes());
    m.extend_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    m
}

/// AEAD seal (§2.8): ciphertext ‖ 16-byte tag.
///
/// The counter starts at **1**, because block 0 is spent on the one-time
/// Poly1305 key. Starting at 0 encrypts the plaintext with the very bytes the
/// tag key came from.
pub fn seal(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if plaintext.len() > MAX_MESSAGE {
        return Err(AeadError::TooLong(plaintext.len()));
    }
    let otk = poly_key(key, nonce);
    let mut out = plaintext.to_vec();
    chacha20(key, 1, nonce, &mut out);
    let tag = poly1305(&otk, &mac_data(aad, &out));
    out.extend_from_slice(&tag);
    Ok(out)
}

/// AEAD open (§2.8). The tag is checked **before** anything is decrypted.
pub fn open(
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    sealed: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, AeadError> {
    if sealed.len() < TAG_LEN {
        return Err(AeadError::TooShort(sealed.len()));
    }
    if sealed.len() > MAX_MESSAGE + TAG_LEN {
        return Err(AeadError::TooLong(sealed.len()));
    }
    let (ciphertext, tag) = sealed.split_at(sealed.len() - TAG_LEN);
    let otk = poly_key(key, nonce);
    let want = poly1305(&otk, &mac_data(aad, ciphertext));
    // Constant time: a comparison that stopped at the first wrong byte lets an
    // attacker find a valid tag one byte at a time, and this is the one
    // function here an attacker can call repeatedly.
    let mut diff = 0u8;
    for (a, b) in tag.iter().zip(want.iter()) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(AeadError::Unauthenticated);
    }
    let mut out = ciphertext.to_vec();
    chacha20(key, 1, nonce, &mut out);
    Ok(out)
}

// ---------------------------------------------------------------------------
// tests — RFC 8439's own vectors
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn key32(s: &str) -> [u8; KEY_LEN] {
        unhex(s).try_into().expect("32 bytes")
    }

    fn nonce12(s: &str) -> [u8; NONCE_LEN] {
        unhex(s).try_into().expect("12 bytes")
    }

    /// RFC 8439 §2.3.2 — the block function's worked example.
    #[test]
    fn chacha20_block_matches_rfc_8439_section_2_3_2() {
        let key = key32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = nonce12("000000090000004a00000000");
        assert_eq!(
            hex(&chacha20_block(&key, 1, &nonce)),
            "10f1e7e4d13b5915500fdd1fa32071c4\
             c7d1f4c733c068030422aa9ac3d46c4e\
             d28264460 79faa0914c2d705d98b02a2\
             b5129cd1de164eb9cbd083e8a2503c4e"
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
        );
    }

    /// RFC 8439 §2.4.2 — encryption of the sunscreen paragraph.
    #[test]
    fn chacha20_matches_rfc_8439_section_2_4_2() {
        let key = key32("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f");
        let nonce = nonce12("000000000000004a00000000");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you \
                      only one tip for the future, sunscreen would be it.";
        // The RFC's plaintext has single spaces; the continuation above adds
        // none because the string literal is joined at the backslash.
        let mut data = plain.to_vec();
        chacha20(&key, 1, &nonce, &mut data);
        assert_eq!(
            hex(&data),
            "6e2e359a2568f98041ba0728dd0d6981\
             e97e7aec1d4360c20a27afccfd9fae0b\
             f91b65c5524733ab8f593dabcd62b357\
             1639d624e65152ab8f530c359f0861d8\
             07ca0dbf500d6a6156a38e088a22b65e\
             52bc514d16ccf806818ce91ab7793736\
             5af90bbf74a35be6b40b8eedf2785e42\
             874d"
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
        );
        // And it is its own inverse.
        chacha20(&key, 1, &nonce, &mut data);
        assert_eq!(data, plain.to_vec());
    }

    /// RFC 8439 §2.5.2 — Poly1305 over "Cryptographic Forum Research Group".
    #[test]
    fn poly1305_matches_rfc_8439_section_2_5_2() {
        let key = key32("85d6be7857556d337f4452fe42d506a80103808afb0db2fd4abff6af4149f51b");
        let tag = poly1305(&key, b"Cryptographic Forum Research Group");
        assert_eq!(hex(&tag), "a8061dc1305136c6c22b8baf0c0127a9");
    }

    /// RFC 8439 §2.8.2 — the whole AEAD, seal and open.
    #[test]
    fn aead_matches_rfc_8439_section_2_8_2() {
        let key = key32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = nonce12("070000004041424344454647");
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let plain = b"Ladies and Gentlemen of the class of '99: If I could offer you \
                      only one tip for the future, sunscreen would be it.";

        let sealed = seal(&key, &nonce, plain, &aad).expect("seals");
        assert_eq!(
            hex(&sealed[..sealed.len() - TAG_LEN]),
            "d31a8d34648e60db7b86afbc53ef7ec2\
             a4aded51296e08fea9e2b5a736ee62d6\
             3dbea45e8ca9671282fafb69da92728b\
             1a71de0a9e060b2905d6a5b67ecd3b36\
             92ddbd7f2d778b8c9803aee328091b58\
             fab324e4fad675945585808b4831d7bc\
             3ff4def08e4b7a9de576d26586cec64b\
             6116"
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect::<String>()
        );
        assert_eq!(
            hex(&sealed[sealed.len() - TAG_LEN..]),
            "1ae10b594f09e26a7e902ecbd0600691"
        );

        assert_eq!(
            open(&key, &nonce, &sealed, &aad).expect("opens"),
            plain.to_vec()
        );
    }

    /// Every bit that the tag is supposed to cover, covered.
    #[test]
    fn a_changed_byte_anywhere_fails_to_open() {
        let key = key32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = nonce12("070000004041424344454647");
        let aad = unhex("50515253c0c1c2c3c4c5c6c7");
        let sealed = seal(&key, &nonce, b"the state file", &aad).expect("seals");

        // A flipped bit in the ciphertext, and one in the tag.
        for at in [0usize, 7, sealed.len() - 1] {
            let mut bad = sealed.clone();
            bad[at] ^= 0x01;
            assert_eq!(
                open(&key, &nonce, &bad, &aad),
                Err(AeadError::Unauthenticated),
                "a flip at {at} opened"
            );
        }
        // A changed AAD — this is the store header, so it is the check that
        // stops the KDF parameters being downgraded by an editor.
        let mut other_aad = aad.clone();
        other_aad[0] ^= 0x01;
        assert_eq!(
            open(&key, &nonce, &sealed, &other_aad),
            Err(AeadError::Unauthenticated)
        );
        // A different key, and a different nonce.
        let mut other_key = key;
        other_key[0] ^= 0x01;
        assert_eq!(
            open(&other_key, &nonce, &sealed, &aad),
            Err(AeadError::Unauthenticated)
        );
        let mut other_nonce = nonce;
        other_nonce[0] ^= 0x01;
        assert_eq!(
            open(&key, &other_nonce, &sealed, &aad),
            Err(AeadError::Unauthenticated)
        );
        // Truncated to less than a tag.
        assert_eq!(
            open(&key, &nonce, &sealed[..TAG_LEN - 1], &aad),
            Err(AeadError::TooShort(TAG_LEN - 1))
        );
    }

    /// The lengths where Poly1305's padding rule and ChaCha's block boundary
    /// both bite, in both the AAD and the message.
    ///
    /// `docs/HANDOFF.md` rule 2 applied to a cipher: 0, 1, 15, 16, 17, 63, 64, 65,
    /// 127, 128 and 129 are where a wrong pad, a missing `0x01` marker or an
    /// off-by-one block counter shows up, and nowhere else.
    #[test]
    fn every_padding_boundary_round_trips() {
        let key = key32("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
        let nonce = nonce12("070000004041424344454647");
        for n in [0usize, 1, 15, 16, 17, 31, 63, 64, 65, 127, 128, 129, 1000] {
            for a in [0usize, 1, 15, 16, 17] {
                let plain: Vec<u8> = (0..n).map(|i| (i % 251) as u8).collect();
                let aad: Vec<u8> = (0..a).map(|i| (i % 253) as u8).collect();
                let sealed = seal(&key, &nonce, &plain, &aad).expect("seals");
                assert_eq!(sealed.len(), n + TAG_LEN, "n={n} a={a}");
                assert_eq!(
                    open(&key, &nonce, &sealed, &aad).expect("opens"),
                    plain,
                    "n={n} a={a}"
                );
                // And the ciphertext is not the plaintext, for anything with
                // bytes in it — a keystream that came out zero would round
                // trip perfectly and encrypt nothing.
                if n > 0 {
                    assert_ne!(&sealed[..n], &plain[..], "n={n}: nothing was encrypted");
                }
            }
        }
    }

    /// The 130-bit arithmetic, at the places carries actually happen.
    ///
    /// A message of all-`0xff` blocks drives the accumulator to the top of its
    /// range on every iteration, which is where a missing fold or a wrong mask
    /// in [`acc_freeze`] shows. These are pinned against
    /// `impl/kdxsrv/aead.py`, which is checked against the RFC in
    /// `impl/tests/test_aead.py` — see `gen_store_vectors.py`.
    #[test]
    fn poly1305_carries_at_the_top_of_the_range() {
        let key: [u8; 32] = [0xff; 32];
        // r is clamped, so an all-ones key is a legal one.
        for (n, want) in [
            (1usize, "23feffef23f8ffef23f8ffef23f8ffef"),
            (15, "fbff27e6030028e6030028e6030028ee"),
            (16, "fbffff17faffff17faffff17faffff17"),
            (17, "7cfe7ff768f81f2763f8bf565df85f86"),
            (32, "5400801f3f00204f3900c07e330060ae"),
            (64, "900fe32bc15fa8d7bca8efe4c7e37eb1"),
        ] {
            let tag = poly1305(&key, &vec![0xffu8; n]);
            assert_eq!(hex(&tag), want, "{n} bytes of 0xff");
        }
    }
}
