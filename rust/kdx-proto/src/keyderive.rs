//! Master key derivation — protocol.md §4.4.
//!
//! A password becomes a 32-byte master key with no salt and no server
//! contact: `SHA1(pw) ‖ SHA1(pw)[0..4] ‖ SHA1(pw)[4..8] ‖ BE(FNV1(pw))`.
//! An empty password is the guest key, a fixed constant.

use crate::sha1::sha1;

pub const MASTER_LEN: usize = 32;
const FNV_PRIME: u32 = 0x0100_0193;

/// The key for an empty password.
///
/// It looks like `SHA1("")` shuffled, and it is not: protocol.md §4.4 records
/// it as a **literal** hard-coded in all four vendor binaries, appearing as
/// inline `mov` immediates. Deriving it by the rule above gives the right
/// bytes in the wrong order, which is a guest login that fails and nothing to
/// say why - so it is written out here exactly as the spec has it.
pub const GUEST_KEY: [u8; MASTER_LEN] = [
    0xda, 0x39, 0xa3, 0xee, 0xca, 0xae, 0xbe, 0x6e, 0x5e, 0x6b, 0x4b, 0x0d, 0xba, 0x8e, 0x29, 0xba,
    0x32, 0x55, 0xbf, 0xef, 0x18, 0xa2, 0xb5, 0xc4, 0x95, 0x60, 0x18, 0x90, 0xaf, 0xd8, 0x07, 0x09,
];

/// 32-bit FNV-1 — multiply *then* XOR, seeded with 1 (§4.4).
pub fn fnv1(data: &[u8]) -> u32 {
    let mut h: u32 = 1;
    for &b in data {
        h = h.wrapping_mul(FNV_PRIME);
        h ^= b as u32;
    }
    h
}

/// The 32-byte master key for a password.
pub fn master_key(password: &[u8]) -> [u8; MASTER_LEN] {
    if password.is_empty() {
        return GUEST_KEY;
    }
    let d = sha1(password);
    let mut out = [0u8; MASTER_LEN];
    out[..20].copy_from_slice(&d);
    out[20..24].copy_from_slice(&d[0..4]);
    out[24..28].copy_from_slice(&d[4..8]);
    out[28..32].copy_from_slice(&fnv1(password).to_be_bytes());
    out
}
