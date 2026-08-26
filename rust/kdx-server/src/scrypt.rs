//! scrypt (RFC 7914), for turning an operator's passphrase into a file key.
//!
//! Wanted for one reason, and it is the reason [`crate::store`] gives at
//! length: the store holds §4.4 master keys, which are unsalted SHA-1 of the
//! password, so whoever holds the file can grind weak passwords offline. The
//! protocol fixes that derivation on the wire and it can only be strengthened
//! at rest. scrypt is memory-hard, so grinding the *passphrase* costs memory as
//! well as time, and the cost is chosen by the person who set it rather than by
//! 2004.
//!
//! Four layers, smallest first: the Salsa20/8 core (§3), `BlockMix` over `2r`
//! of those blocks (§4), `ROMix` over `N` of *those* (§5), and the PBKDF2
//! sandwich that is scrypt itself (§6). Each has its own vector from the RFC's
//! §§8–11 below, which is what makes a failure legible: a wrong Salsa core and
//! a wrong shuffle in `BlockMix` both come out as "the final key is different",
//! and one test each says which.
//!
//! Transcribed from RFC 7914 for `sha256.rs`'s reason. **Not offered as a
//! general-purpose implementation**: it is not constant-time against a cache
//! adversary (`ROMix`'s second loop indexes `V` by a value derived from the
//! password, which is inherent to scrypt and is what its own security argument
//! accepts), and it holds the whole `128 * r * N` array in memory, which is the
//! point of it.

use crate::sha256::pbkdf2_hmac_sha256;

/// One Salsa20 block, and so one `BlockMix` element (RFC 7914 §3).
pub const BLOCK: usize = 64;

/// The Salsa20/8 core (RFC 7914 §3): eight rounds over sixteen little-endian
/// words, then the input added back.
///
/// **Eight, not twenty.** scrypt uses a reduced-round Salsa deliberately — the
/// core is a mixing function here and not a cipher — and running twenty
/// produces a perfectly plausible KDF that no other implementation agrees with.
fn salsa20_8(block: &mut [u8; BLOCK]) {
    let mut x = [0u32; 16];
    for (i, word) in block.chunks_exact(4).enumerate() {
        x[i] = u32::from_le_bytes([word[0], word[1], word[2], word[3]]);
    }
    let input = x;

    // The Salsa quarter-round, `wrapping_add` throughout: Salsa is defined over
    // Z/2^32 and a debug build would otherwise panic on the first carry. Each
    // step reads two words into a temporary before writing the third, so no
    // statement both borrows and mutates the array.
    macro_rules! qr {
        ($a:expr, $b:expr, $c:expr, $d:expr) => {{
            let t = x[$a].wrapping_add(x[$d]).rotate_left(7);
            x[$b] ^= t;
            let t = x[$b].wrapping_add(x[$a]).rotate_left(9);
            x[$c] ^= t;
            let t = x[$c].wrapping_add(x[$b]).rotate_left(13);
            x[$d] ^= t;
            let t = x[$d].wrapping_add(x[$c]).rotate_left(18);
            x[$a] ^= t;
        }};
    }
    for _ in 0..4 {
        // Columns.
        qr!(0, 4, 8, 12);
        qr!(5, 9, 13, 1);
        qr!(10, 14, 2, 6);
        qr!(15, 3, 7, 11);
        // Rows.
        qr!(0, 1, 2, 3);
        qr!(5, 6, 7, 4);
        qr!(10, 11, 8, 9);
        qr!(15, 12, 13, 14);
    }

    for i in 0..16 {
        let sum = x[i].wrapping_add(input[i]);
        block[i * 4..i * 4 + 4].copy_from_slice(&sum.to_le_bytes());
    }
}

/// `BlockMix` (RFC 7914 §4), in place over `2r` blocks.
///
/// `scratch` is `2r` blocks of working room, supplied by the caller so that
/// `ROMix`'s two loops do not allocate `N` times each.
///
/// The **shuffle at the end is the whole function**: the even-indexed outputs
/// come first and the odd ones after. Leaving it out gives a `BlockMix` that
/// mixes perfectly well, passes any round-trip test, and is not scrypt's.
fn block_mix(b: &mut [u8], scratch: &mut [u8], r: usize) {
    let blocks = 2 * r;
    let mut x = [0u8; BLOCK];
    // X starts as the *last* block, not the first.
    x.copy_from_slice(&b[(blocks - 1) * BLOCK..blocks * BLOCK]);

    for i in 0..blocks {
        for (xb, bb) in x.iter_mut().zip(&b[i * BLOCK..(i + 1) * BLOCK]) {
            *xb ^= bb;
        }
        salsa20_8(&mut x);
        // Y[i] goes to its shuffled home directly: even i to the front half,
        // odd i to the back half.
        let to = if i % 2 == 0 { i / 2 } else { r + i / 2 };
        scratch[to * BLOCK..(to + 1) * BLOCK].copy_from_slice(&x);
    }
    b.copy_from_slice(scratch);
}

/// The little-endian integer in the **last** 64-byte block, modulo `n`
/// (RFC 7914 §5's `Integerify`).
///
/// Only the low 64 bits are read: `N` is bounded well below `2^64` here (see
/// [`scrypt`]), and the RFC's own definition is the whole `128r`-byte value
/// taken little-endian, whose low word is what any `mod N` for a power-of-two
/// `N` depends on.
fn integerify(b: &[u8], r: usize) -> u64 {
    let last = (2 * r - 1) * BLOCK;
    let mut word = [0u8; 8];
    word.copy_from_slice(&b[last..last + 8]);
    u64::from_le_bytes(word)
}

/// `ROMix` (RFC 7914 §5): fill `V` with `N` successive `BlockMix` states, then
/// walk it in an order the data itself chooses.
///
/// The second loop is where the memory-hardness lives. `j` is derived from the
/// block being mixed, so an attacker who kept less than the whole of `V` has to
/// recompute the missing entries, and the recomputation is the cost.
fn ro_mix(b: &mut [u8], n: u64, r: usize) {
    let stride = 128 * r;
    // `n` is bounded by the caller, and this is the allocation the whole
    // construction is about: 32 MiB at the store's own parameters.
    let mut v = vec![0u8; stride * n as usize];
    let mut scratch = vec![0u8; stride];

    for i in 0..n as usize {
        v[i * stride..(i + 1) * stride].copy_from_slice(b);
        block_mix(b, &mut scratch, r);
    }
    for _ in 0..n {
        // `n` is a power of two (checked in `scrypt`), so this mask is the
        // modulo — and it is the modulo the RFC specifies, not a convenience.
        let j = (integerify(b, r) & (n - 1)) as usize;
        for (bb, vb) in b.iter_mut().zip(&v[j * stride..(j + 1) * stride]) {
            *bb ^= vb;
        }
        block_mix(b, &mut scratch, r);
    }
}

/// Why a set of parameters was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScryptError {
    /// `N` must be a power of two greater than 1 — `ROMix` masks rather than
    /// divides, and a non-power-of-two silently changes what the walk covers.
    BadCost(u64),
    /// `r` or `p` was zero, or the two together ask for more memory than this
    /// build will hand out.
    BadSize { r: u32, p: u32 },
    /// `128 * r * N` bytes is more than [`MAX_MEMORY`].
    TooMuchMemory(u64),
}

impl core::fmt::Display for ScryptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BadCost(n) => write!(f, "scrypt N must be a power of two above 1, not {n}"),
            Self::BadSize { r, p } => write!(f, "scrypt r={r} p={p} is not usable"),
            Self::TooMuchMemory(bytes) => write!(
                f,
                "scrypt with these parameters wants {bytes} bytes, past the {MAX_MEMORY} this build allows"
            ),
        }
    }
}

impl std::error::Error for ScryptError {}

/// The most memory this build will let a set of stored parameters ask for.
///
/// **A read of the store's own header chooses `N`, `r` and `p`** — that is what
/// makes an old file readable after the defaults change — so those three
/// numbers arrive from a file that anyone who can reach the file can edit.
/// `log2(N) = 63, r = 255` is a legal-looking header that asks for terabytes,
/// and the allocation happens before the passphrase is ever checked, so it is a
/// crash the attacker gets for free. 1 GiB is far above anything an operator
/// would choose (the default is 32 MiB) and far below anything that takes the
/// machine down.
///
/// `impl/kdxsrv/store.py` passes `maxmem` to `hashlib.scrypt` for the same
/// reason, but computes it *from the header's own numbers*, which grants
/// whatever the file asks for. This is a fixed ceiling instead.
pub const MAX_MEMORY: u64 = 1 << 30;

/// scrypt (RFC 7914 §6), filling `out`.
///
/// `n` is the cost, a power of two; `r` the block factor; `p` the parallelism —
/// which is honoured sequentially here, because `p` is 1 in everything this
/// crate writes and a thread per block would be machinery for nothing.
pub fn scrypt(
    passphrase: &[u8],
    salt: &[u8],
    n: u64,
    r: u32,
    p: u32,
    out: &mut [u8],
) -> Result<(), ScryptError> {
    if n < 2 || !n.is_power_of_two() {
        return Err(ScryptError::BadCost(n));
    }
    if r == 0 || p == 0 {
        return Err(ScryptError::BadSize { r, p });
    }
    // Both products are computed in `u64` and checked before anything is
    // allocated: `128 * r * p` as a `usize` on a 32-bit host would wrap for
    // large `r`, and the wrapped value is a *small* allocation followed by an
    // out-of-bounds walk.
    let per = 128u64
        .checked_mul(u64::from(r))
        .ok_or(ScryptError::BadSize { r, p })?;
    let romix = per
        .checked_mul(n)
        .ok_or(ScryptError::TooMuchMemory(u64::MAX))?;
    let buffer = per
        .checked_mul(u64::from(p))
        .ok_or(ScryptError::TooMuchMemory(u64::MAX))?;
    if romix > MAX_MEMORY || buffer > MAX_MEMORY {
        return Err(ScryptError::TooMuchMemory(romix.max(buffer)));
    }
    // Checked above, so neither narrowing truncates.
    let per = per as usize;

    let mut b = vec![0u8; buffer as usize];
    pbkdf2_hmac_sha256(passphrase, salt, 1, &mut b);
    for chunk in b.chunks_mut(per) {
        ro_mix(chunk, n, r as usize);
    }
    pbkdf2_hmac_sha256(passphrase, &b, 1, out);
    Ok(())
}

// ---------------------------------------------------------------------------
// tests — RFC 7914's own worked examples, one per layer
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

    /// The 128-byte `B` that RFC 7914 §§9 and 10 both work from.
    ///
    /// **Derived, not transcribed**, and that is what makes it trustworthy:
    /// it is `PBKDF2-HMAC-SHA-256("", "", c=1, dkLen=128)`, which is the first
    /// step of the RFC's own `scrypt("", "", N=16, r=1, p=1)` example, and it
    /// is checked against the §8 vector on the way — with `r = 1` the first
    /// `BlockMix` step is `Salsa20/8(B[0] xor B[1])`, and §8's worked input is
    /// exactly that XOR. So a typo in these 128 bytes cannot pass: it would
    /// have to be a typo that leaves both the PBKDF2 output and the §8 input
    /// intact.
    ///
    /// The first draft of these two tests hand-copied the bytes and got the
    /// second half wrong, which failed as "BlockMix is broken" while §11's
    /// three end-to-end vectors passed beside it — a wrong test that reads
    /// exactly like a wrong implementation.
    fn rfc_7914_block() -> Vec<u8> {
        let b = unhex(
            "f7ce0b653d2d72a4108cf5abe912ffdd777616dbbb27a70e8204f3ae2d0f6fad
             89f68f4811d1e87bcc3bd7400a9ffd29094f0184639574f39ae5a1315217bcd7
             894991447213bb226c25b54da86370fbcd984380374666bb8ffcb5bf40c254b0
             67d27c51ce4ad5fed829c90b505a571b7f4d1cad6a523cda770e67bceaaf7e89",
        );
        // 1. It is what PBKDF2 produces, which `sha256.rs` checks against
        //    OpenSSL's answer for the same call.
        let mut want = vec![0u8; 128];
        crate::sha256::pbkdf2_hmac_sha256(b"", b"", 1, &mut want);
        assert_eq!(hex(&b), hex(&want), "§9's B is scrypt's first PBKDF2 step");
        // 2. And its two halves XOR to the §8 vector's input.
        let x: Vec<u8> = b[..64].iter().zip(&b[64..]).map(|(p, q)| p ^ q).collect();
        assert_eq!(
            hex(&x),
            "7e879a214f3ec9867ca940e641718f26baee555b8c61c1b50df846116dcd3b1d\
             ee24f319df9b3d8514121e4b5ac5aa3276021d2909c74829edebc68db8b8c25e",
            "§9's B[0] xor B[1] is §8's worked input"
        );
        b
    }

    /// RFC 7914 §8 — the Salsa20/8 core's worked example.
    ///
    /// The innermost layer, and the one whose failure is least legible from
    /// above: a wrong round count or a transposed quarter-round index gives a
    /// key that is wrong and looks like every other wrong key.
    #[test]
    fn salsa20_8_matches_rfc_7914_section_8() {
        let mut block: [u8; BLOCK] = unhex(
            "7e879a214f3ec9867ca940e641718f26
             baee555b8c61c1b50df84611 6dcd3b1d
             ee24f319df9b3d8514121e4b 5ac5aa32
             76021d2909c74829edebc68d b8b8c25e",
        )
        .try_into()
        .expect("64 bytes");
        salsa20_8(&mut block);
        assert_eq!(
            hex(&block),
            "a41f859c6608cc993b81cacb020cef05\
             044b2181a2fd337dfd7b1c6396682f29\
             b4393168e3c9e6bcfe6bc5b7a06d96ba\
             e424cc102c91745c24ad673dc7618f81"
        );
    }

    /// RFC 7914 §9 — `BlockMix` with `r = 1`, over its own worked input.
    ///
    /// This is the one that catches a missing shuffle. With `r = 1` the output
    /// is `(Y[0], Y[1])`, which is what an unshuffled implementation also
    /// produces — so the vector is necessary but not sufficient, and
    /// [`ro_mix_matches_rfc_7914_section_10`] with `r = 1` and the scrypt
    /// vectors with `r = 8` are what pin the halves apart.
    #[test]
    fn block_mix_matches_rfc_7914_section_9() {
        let mut b = rfc_7914_block();
        let mut scratch = vec![0u8; b.len()];
        block_mix(&mut b, &mut scratch, 1);
        // The RFC prints this as B'[0] then B'[1].
        assert_eq!(
            hex(&b),
            "a41f859c6608cc993b81cacb020cef05\
             044b2181a2fd337dfd7b1c6396682f29\
             b4393168e3c9e6bcfe6bc5b7a06d96ba\
             e424cc102c91745c24ad673dc7618f81\
             20edc975323881a80540f64c162dcd3c\
             21077cfe5f8d5fe2b1a4168f953678b7\
             7d3b3d803b60e4ab920996e59b4d53b6\
             5d2a225877d5edf5842cb9f14eefe425"
        );
    }

    /// RFC 7914 §10 — `ROMix` with `N = 16`, `r = 1`.
    #[test]
    fn ro_mix_matches_rfc_7914_section_10() {
        let mut b = rfc_7914_block();
        ro_mix(&mut b, 16, 1);
        assert_eq!(
            hex(&b),
            "79ccc193629debca047f0b70604bf6b6\
             2ce3dd4a9626e355fafc6198e6ea2b46\
             d58413673b99b029d665c357601fb426\
             a0b2f4bba200ee9f0a43d19b571a9c71\
             ef1142e65d5a266fddca832ce59faa7c\
             ac0b9cf1be2bffca300d01ee387619c4\
             ae12fd4438f203a0e4e1c47ec314861f\
             4e9087cb33396a6873e8f9d2539a4b8e"
        );
    }

    /// RFC 7914 §11's first three worked scrypt examples.
    ///
    /// The fourth (`N = 2^20`, 1 GiB) is deliberately not run: it is a minute
    /// and a gigabyte to re-derive a constant, and it exercises no path the
    /// third does not.
    #[test]
    fn scrypt_matches_rfc_7914_section_11() {
        let mut out = [0u8; 64];

        scrypt(b"", b"", 16, 1, 1, &mut out).expect("N=16 r=1 p=1");
        assert_eq!(
            hex(&out),
            "77d6576238657b203b19ca42c18a0497\
             f16b4844e3074ae8dfdffa3fede21442\
             fcd0069ded0948f8326a753a0fc81f17\
             e8d3e0fb2e0d3628cf35e20c38d18906"
        );

        // p = 16, which is the only vector here that runs the `chunks_mut`
        // loop more than once — with p = 1 a `ROMix` applied to the whole
        // buffer instead of to each block is indistinguishable.
        scrypt(b"password", b"NaCl", 1024, 8, 16, &mut out).expect("N=1024 r=8 p=16");
        assert_eq!(
            hex(&out),
            "fdbabe1c9d3472007856e7190d01e9fe\
             7c6ad7cbc8237830e77376634b373162\
             2eaf30d92e22a3886ff109279d9830da\
             c727afb94a83ee6d8360cbdfa2cc0640"
        );

        // N = 16384, r = 8 — the store's own shape, one power of two below its
        // default cost.
        scrypt(b"pleaseletmein", b"SodiumChloride", 16384, 8, 1, &mut out)
            .expect("N=16384 r=8 p=1");
        assert_eq!(
            hex(&out),
            "7023bdcb3afd7348461c06cd81fd38eb\
             fda8fbba904f8e3ea9b543f6545da1f2\
             d5432955613f0fcf62d49705242a9af9\
             e61e85dc0d651e40dfcf017b45575887"
        );
    }

    /// The parameters arrive from a file, so the refusals matter as much as
    /// the arithmetic.
    #[test]
    fn hostile_parameters_are_refused_before_anything_is_allocated() {
        let mut out = [0u8; 32];
        // Not a power of two: `ROMix` masks rather than divides, so this would
        // silently walk a different subset of V.
        assert_eq!(
            scrypt(b"pw", b"salt", 1000, 8, 1, &mut out),
            Err(ScryptError::BadCost(1000))
        );
        for bad in [0u64, 1] {
            assert_eq!(
                scrypt(b"pw", b"salt", bad, 8, 1, &mut out),
                Err(ScryptError::BadCost(bad))
            );
        }
        assert_eq!(
            scrypt(b"pw", b"salt", 16, 0, 1, &mut out),
            Err(ScryptError::BadSize { r: 0, p: 1 })
        );
        assert_eq!(
            scrypt(b"pw", b"salt", 16, 8, 0, &mut out),
            Err(ScryptError::BadSize { r: 8, p: 0 })
        );
        // The header field that costs a machine its memory: log2(N) = 40 with
        // r = 8 is 128 TiB, and the allocation would happen before the
        // passphrase was checked.
        assert!(matches!(
            scrypt(b"pw", b"salt", 1 << 40, 8, 1, &mut out),
            Err(ScryptError::TooMuchMemory(_))
        ));
        // And through `r` and `p` rather than through N, which is the same
        // ceiling by another route.
        assert!(matches!(
            scrypt(b"pw", b"salt", 16, u32::MAX, u32::MAX, &mut out),
            Err(ScryptError::TooMuchMemory(_))
        ));
        // The largest thing that *is* allowed is right at the line, and the
        // first thing past it is not — so the bound is the bound and not an
        // approximation of one. 128 * 8 * N = 1 GiB at N = 2^20.
        assert!(matches!(
            scrypt(b"pw", b"salt", 1 << 21, 8, 1, &mut out),
            Err(ScryptError::TooMuchMemory(_))
        ));
    }

    /// A different passphrase, salt or cost is a different key. Cheap, and it
    /// is the assertion that fails if a parameter is quietly ignored.
    #[test]
    fn every_parameter_changes_the_answer() {
        let mut base = [0u8; 32];
        scrypt(b"pw", b"salt", 16, 2, 1, &mut base).expect("base");
        for (pw, salt, n, r, p) in [
            (&b"pX"[..], &b"salt"[..], 16u64, 2u32, 1u32),
            (b"pw", b"salX", 16, 2, 1),
            (b"pw", b"salt", 32, 2, 1),
            (b"pw", b"salt", 16, 3, 1),
            (b"pw", b"salt", 16, 2, 2),
        ] {
            let mut other = [0u8; 32];
            scrypt(pw, salt, n, r, p, &mut other).expect("a variant");
            assert_ne!(
                hex(&base),
                hex(&other),
                "{pw:?} {salt:?} N={n} r={r} p={p} gave the base key"
            );
        }
    }
}
