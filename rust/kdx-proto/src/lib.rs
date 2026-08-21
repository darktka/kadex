//! The KDX wire protocol, from `protocol.md`.
//!
//! A port of the Python in `impl/kdx/`, which is itself written from the
//! specification rather than from any vendor binary. Nothing here depends on
//! another crate: a KDX client should stay a thing you download and run.
//!
//! What is here so far is the bottom of the stack — the cipher, the key
//! schedule and the framing — which is the part everything else stands on and
//! the part with byte-exact vectors to check against.

pub mod cipher;
pub mod frame;
pub mod header;
pub mod keyderive;
pub mod keysched;
pub mod sha1;

pub use cipher::{decrypt_block, ecb_decrypt, ecb_encrypt, encrypt_block, ExpandedKey};
pub use frame::{decode, encode, Header};
pub use keyderive::{fnv1, master_key, GUEST_KEY};
pub use keysched::expand;

/// The expanded key for a password, in one step.
pub fn key_for_password(password: &[u8]) -> ExpandedKey {
    expand(&master_key(password))
}
