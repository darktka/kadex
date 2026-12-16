//! The server's persistent state, encrypted at rest.
//!
//! `kadexd` used to forget everything on exit: [`crate::state::MemoryStore`] is a
//! `Store` whose `load` is `None` and whose `save` throws the snapshot away,
//! and the trait beside it said *"the seam that lets a sealed on-disk store
//! arrive later"*. This is that store.
//!
//! # Two facts force the design, and neither is a choice
//!
//! **Passwords are never stored and never in memory.** KDX proves a login with
//! a symmetric token, so the server has to hold the account's *master key* —
//! `SHA1(pw) ‖ SHA1(pw)[0..4] ‖ SHA1(pw)[4..8] ‖ BE(FNV1(pw))` (§4.4) — to
//! check it. That is a one-way function of the password, so a stolen store
//! yields master keys and not passwords, and 550 Change Own Password
//! conveniently arrives carrying the **new master key** rather than a password.
//! A running server never sees one.
//!
//! **The file is encrypted anyway**, because that derivation is unsalted and
//! SHA-1-based: whoever holds the file can grind weak passwords offline, and
//! the protocol fixes the derivation on the wire so it can only be strengthened
//! at rest. [`crate::scrypt`] turns the operator's passphrase into the file key
//! — memory-hard, so grinding *that* is expensive — and
//! [`crate::aead`] seals the contents with the header as associated data, so
//! the KDF parameters cannot be downgraded by an editor.
//!
//! # The file
//!
//! ```text
//! "KDXSTORE" ‖ u8 version ‖ u8 log2(N) ‖ u8 r ‖ u8 p ‖ salt[16] ‖ nonce[12]
//!            ‖ ChaCha20-Poly1305(scrypt(passphrase), payload) ‖ tag[16]
//! ```
//!
//! The 40-byte header is authenticated but not secret. **Byte for byte
//! `impl/kdxsrv/store.py`'s envelope**, and `gen_store_vectors.py` proves it:
//! the Python seals bytes that this opens and this seals bytes that the Python
//! opens, at every length where the padding rules bite.
//!
//! # Why the payload is not the Python's JSON
//!
//! [`VERSION`] is **2** and the Python writes 1, and the difference is the
//! payload. The Python's is `json.dumps(state)`; this port has no JSON parser
//! and adding one is not a small thing — escapes, surrogate pairs, number
//! syntax, all in code that reads a file an attacker may have edited. The
//! porting rules already took this decision once for `kdx-proto`'s constant
//! tables: *"the two JSON tables in `impl/kdx/tables/` become `.bin` here so
//! the crate needs no JSON parser"*.
//!
//! So the two servers do not share a state file, and **both say so plainly**
//! rather than failing strangely: the Python already refuses an unknown version
//! with *"store version 2 is not supported"*, and [`StoreError::PythonStore`]
//! is this side's half. What they do share is the envelope, which is where all
//! the cryptography is.
//!
//! # Randomness, and the one platform this refuses to run on
//!
//! A salt and a nonce come from `/dev/urandom` and from nowhere else.
//! `kdx_net::conn::random_u32` exists and is explicitly **not** a cryptographic
//! source — its own documentation says so — and it would be actively dangerous
//! here: ChaCha20-Poly1305 under a repeated `(key, nonce)` leaks the XOR of the
//! two plaintexts and hands over the material to forge tags, and this file is
//! rewritten every time the janitor runs.
//!
//! There is no `/dev/urandom` on Windows and `std` exposes no other source, so
//! a Windows build **refuses to open a store** instead of falling back to
//! something weaker. That costs Windows the persistence it never had; a silent
//! fallback would cost every platform the encryption.

use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use crate::aead;
use crate::scrypt;
use crate::state::{
    privileges, Account, AccountClass, BoardState, Chat, ClassId, FolderAccessItem, Newsgroup,
    Post, Snapshot, Store, StoreError as StateStoreError,
};

/// The file's first eight bytes, shared with `impl/kdxsrv/store.py`.
pub const MAGIC: [u8; 8] = *b"KDXSTORE";

/// This port's store version.
///
/// **1 is the Python's**, and its payload is JSON. See the module docs for why
/// they are different formats inside one envelope, and
/// [`StoreError::PythonStore`] for what happens when one meets the other.
pub const VERSION: u8 = 2;

/// Magic 8, parameters 4, salt 16, nonce 12.
pub const HEADER_LEN: usize = 40;
const SALT_AT: usize = 12;
const SALT_LEN: usize = 16;
const NONCE_AT: usize = 28;

/// scrypt cost. `N = 2^15` with `r = 8` is ~32 MiB and well under a second on
/// anything this runs on; the store is opened once at startup and sealed by the
/// janitor, so there is no reason to be timid. `impl/kdxsrv/store.py`'s numbers,
/// kept the same so that a reader comparing the two files finds nothing to
/// wonder about.
pub const LOG_N: u8 = 15;
/// See [`LOG_N`].
pub const R: u8 = 8;
/// See [`LOG_N`].
pub const P: u8 = 1;

/// The payload's own magic, so a decrypt that succeeded against the wrong
/// format still fails legibly.
const SNAP_MAGIC: [u8; 8] = *b"KDXSNAP\x01";

/// The most a stored payload may be, decoded or encoded.
///
/// The length fields inside the payload come from a file, so a corrupted one
/// can claim a `u32`'s worth of accounts. Nothing is ever allocated from a
/// declared count — the decoder pushes as it reads — but a bound on the whole
/// makes the failure a message instead of a machine.
const MAX_PAYLOAD: usize = 1 << 28;

/// Why a store could not be opened, read or written.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// The first eight bytes are not [`MAGIC`].
    NotAStore,
    /// The header says version 1, which is `impl/kdxsrv`'s JSON store.
    PythonStore,
    /// Some other version, from a newer build.
    Version(u8),
    /// The header is shorter than [`HEADER_LEN`] plus a tag.
    Truncated(usize),
    /// The passphrase is wrong, or the file was changed. **One variant for
    /// both**, as [`aead::AeadError::Unauthenticated`] is and for its reason.
    Locked,
    /// The header's own KDF parameters are unusable — see
    /// [`scrypt::MAX_MEMORY`], which is the ceiling that stops a hand-edited
    /// header asking for a terabyte before the passphrase is ever checked.
    Parameters(scrypt::ScryptError),
    /// The plaintext is not a [`Snapshot`]: a truncated payload, a length that
    /// overruns, or a walk that did not land on the end.
    Corrupt(&'static str),
    /// This build has no cryptographic random source. See the module docs.
    NoEntropy,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::NotAStore => write!(f, "not a KDX store file (no {:?} magic)", "KDXSTORE"),
            Self::PythonStore => write!(
                f,
                "this is impl/kdxsrv's store (version 1, a JSON payload) and kadexd \
                 reads version {VERSION}; the two servers do not share a state file"
            ),
            Self::Version(v) => write!(f, "store version {v} is not supported (this build reads {VERSION})"),
            Self::Truncated(n) => write!(f, "{n} bytes is too short to be a store"),
            Self::Locked => write!(
                f,
                "the store did not unlock: the passphrase is wrong, or the file has been changed"
            ),
            Self::Parameters(e) => write!(f, "the store's own KDF parameters are unusable: {e}"),
            Self::Corrupt(why) => write!(f, "the store decrypted but does not decode: {why}"),
            Self::NoEntropy => write!(
                f,
                "no cryptographic random source: /dev/urandom is not readable, so a \
                 store cannot be sealed safely on this machine"
            ),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// This module's error as the `Store` trait's.
///
/// The trait has three variants and this file has ten, so the ones it has no
/// place for arrive as `Io` carrying their own words. `Locked` and `Corrupt`
/// map straight across, because those two are what a caller branches on.
impl From<StoreError> for StateStoreError {
    fn from(e: StoreError) -> Self {
        match e {
            StoreError::Io(io) => Self::Io(io),
            StoreError::Locked => Self::Locked,
            StoreError::Corrupt(what) => Self::Corrupt(what),
            other => Self::Io(std::io::Error::other(other.to_string())),
        }
    }
}

/// The one message that has to carry a number, so it cannot be a
/// `&'static str`.
fn too_big(n: usize, verb: &str) -> StateStoreError {
    StateStoreError::Io(std::io::Error::other(format!(
        "{n} bytes is past the {MAX_PAYLOAD} this build {verb}"
    )))
}

// ---------------------------------------------------------------------------
// randomness
// ---------------------------------------------------------------------------

/// `n` bytes from the operating system's own pool, or [`StoreError::NoEntropy`].
///
/// Opened per call rather than kept: a long-lived handle to `/dev/urandom` is a
/// file descriptor that survives a `chroot` and outlives the reason it was
/// opened, and a store is sealed a handful of times an hour.
fn os_random(n: usize) -> Result<Vec<u8>, StoreError> {
    let mut f = fs::File::open("/dev/urandom").map_err(|_| StoreError::NoEntropy)?;
    let mut out = vec![0u8; n];
    f.read_exact(&mut out).map_err(|_| StoreError::NoEntropy)?;
    // A pool that hands back all zeros is not a pool. Cheap, and it is the one
    // failure that would otherwise be invisible.
    if out.iter().all(|&b| b == 0) {
        return Err(StoreError::NoEntropy);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// the envelope
// ---------------------------------------------------------------------------

/// Seal `payload` into the on-disk format under a key already derived.
///
/// The nonce is fresh per call and the salt is the one the key was derived
/// from, which is what makes a fixed key safe across saves: a repeated
/// `(key, nonce)` is the failure this construction has, and twelve random bytes
/// per seal is what avoids it.
fn seal_with(
    key: &[u8; 32],
    salt: &[u8; SALT_LEN],
    params: (u8, u8, u8),
    payload: &[u8],
) -> Result<Vec<u8>, StoreError> {
    let nonce_bytes = os_random(aead::NONCE_LEN)?;
    let nonce: [u8; aead::NONCE_LEN] = nonce_bytes.try_into().expect("12 bytes");
    let header = header_bytes(VERSION, params, salt, &nonce);
    let sealed = aead::seal(key, &nonce, payload, &header)
        .map_err(|_| StoreError::Corrupt("the payload is too large to seal"))?;
    let mut out = header.to_vec();
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// The forty-byte header, which is also the associated data.
///
/// One function, so that the layout is written down once and
/// [`parse_header`]'s offsets have something to be the inverse of. `version` is
/// a parameter rather than [`VERSION`] because the interop test builds the
/// Python's header — the same layout with a 1 in it — through this exact code
/// rather than through a copy of it; a copy is how two "identical" layouts come
/// to differ.
fn header_bytes(
    version: u8,
    params: (u8, u8, u8),
    salt: &[u8; SALT_LEN],
    nonce: &[u8; aead::NONCE_LEN],
) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[..8].copy_from_slice(&MAGIC);
    header[8..12].copy_from_slice(&[version, params.0, params.1, params.2]);
    header[SALT_AT..SALT_AT + SALT_LEN].copy_from_slice(salt);
    header[NONCE_AT..NONCE_AT + aead::NONCE_LEN].copy_from_slice(nonce);
    header
}

/// The header's fields, checked.
struct Envelope {
    salt: [u8; SALT_LEN],
    nonce: [u8; aead::NONCE_LEN],
    log_n: u8,
    r: u8,
    p: u8,
}

/// Read and check a header. **Nothing is derived and nothing is decrypted
/// here**, so a file that is not a store costs one read and no scrypt.
fn parse_header(blob: &[u8]) -> Result<Envelope, StoreError> {
    if blob.len() < HEADER_LEN + aead::TAG_LEN {
        return Err(StoreError::Truncated(blob.len()));
    }
    if blob[..8] != MAGIC {
        return Err(StoreError::NotAStore);
    }
    match blob[8] {
        VERSION => {}
        1 => return Err(StoreError::PythonStore),
        v => return Err(StoreError::Version(v)),
    }
    let mut salt = [0u8; SALT_LEN];
    salt.copy_from_slice(&blob[SALT_AT..SALT_AT + SALT_LEN]);
    let mut nonce = [0u8; aead::NONCE_LEN];
    nonce.copy_from_slice(&blob[NONCE_AT..NONCE_AT + aead::NONCE_LEN]);
    Ok(Envelope {
        salt,
        nonce,
        log_n: blob[9],
        r: blob[10],
        p: blob[11],
    })
}

/// scrypt the passphrase with a header's own parameters.
///
/// The parameters come from the file, which is why [`scrypt::MAX_MEMORY`]
/// exists: `log2(N) = 63` is four bytes of a header and a machine's worth of
/// allocation, and it would happen before the passphrase was ever checked.
fn derive(passphrase: &[u8], env: &Envelope) -> Result<[u8; 32], StoreError> {
    let mut key = [0u8; 32];
    // `1u64 << 63` is the widest a `u8` exponent can name and does not
    // overflow; anything at all large is refused by the memory ceiling next.
    let n = 1u64
        .checked_shl(u32::from(env.log_n))
        .ok_or(StoreError::Parameters(scrypt::ScryptError::BadCost(0)))?;
    scrypt::scrypt(
        passphrase,
        &env.salt,
        n,
        u32::from(env.r),
        u32::from(env.p),
        &mut key,
    )
    .map_err(StoreError::Parameters)?;
    Ok(key)
}

// ---------------------------------------------------------------------------
// the payload codec
// ---------------------------------------------------------------------------

/// A cursor that refuses rather than panicking.
///
/// Every read is bounds-checked and the walk is required to land exactly on the
/// end of the payload ([`Reader::finish`]) — `docs/HANDOFF.md` rule 4, applied to a
/// file instead of to a frame. A decoder that stops early looks perfectly
/// healthy when you only print the first account.
struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], StoreError> {
        let end = self
            .at
            .checked_add(n)
            .ok_or(StoreError::Corrupt("a length overflowed"))?;
        let out = self
            .b
            .get(self.at..end)
            .ok_or(StoreError::Corrupt("a field runs past the end"))?;
        self.at = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, StoreError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, StoreError> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }

    fn u32(&mut self) -> Result<u32, StoreError> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }

    fn u64(&mut self) -> Result<u64, StoreError> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8")))
    }

    fn bool(&mut self) -> Result<bool, StoreError> {
        // Anything but 0 and 1 is a corrupt file rather than "truthy": a
        // silently-accepted 0x37 is a field somebody edited.
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(StoreError::Corrupt("a flag byte is neither 0 nor 1")),
        }
    }

    /// A `u32be` length and that many UTF-8 bytes.
    ///
    /// Invalid UTF-8 is a refusal and not a lossy decode: a name that came out
    /// of the store differing from the one that went in would make an account
    /// unfindable by the login its owner types.
    fn string(&mut self) -> Result<String, StoreError> {
        let n = self.u32()? as usize;
        let raw = self.take(n)?;
        String::from_utf8(raw.to_vec()).map_err(|_| StoreError::Corrupt("a string is not UTF-8"))
    }

    fn bytes<const N: usize>(&mut self) -> Result<[u8; N], StoreError> {
        Ok(self.take(N)?.try_into().expect("N"))
    }

    /// A `u32be` count, then that many records — **read one at a time**.
    ///
    /// The count never sizes an allocation: `with_capacity(count)` on a file
    /// that says four billion is the whole machine, and the records themselves
    /// are what bound it because each one has to come out of the remaining
    /// bytes.
    fn list<T>(
        &mut self,
        mut one: impl FnMut(&mut Self) -> Result<T, StoreError>,
    ) -> Result<Vec<T>, StoreError> {
        let count = self.u32()?;
        let mut out = Vec::new();
        for _ in 0..count {
            out.push(one(self)?);
        }
        Ok(out)
    }

    fn finish(self) -> Result<(), StoreError> {
        if self.at == self.b.len() {
            Ok(())
        } else {
            Err(StoreError::Corrupt(
                "the decode did not land on the end of the payload",
            ))
        }
    }
}

/// The write half of [`Reader`].
#[derive(Default)]
struct Writer(Vec<u8>);

impl Writer {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bool(&mut self, v: bool) {
        self.0.push(u8::from(v));
    }
    fn string(&mut self, s: &str) {
        // Saturating, so a string past 4 GiB writes a length it does not have
        // rather than wrapping to a small one. Unreachable — nothing here gets
        // near it — and cheaper than an error path that can never fire.
        self.u32(u32::try_from(s.len()).unwrap_or(u32::MAX));
        self.0.extend_from_slice(s.as_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        self.0.extend_from_slice(b);
    }
    fn list<T>(&mut self, items: &[T], mut one: impl FnMut(&mut Self, &T)) {
        self.u32(u32::try_from(items.len()).unwrap_or(u32::MAX));
        for item in items {
            one(self, item);
        }
    }
}

/// Encode a [`Snapshot`].
///
/// Field order is this function and [`decode`] and nothing else — there is no
/// derive and no schema, exactly as `state.rs` says: *"`Snapshot` is
/// deliberately serialisation-agnostic … so the format is a decision made once,
/// inside the implementation that needs one"*. The two functions are written
/// beside each other so that a field added to one and forgotten in the other is
/// visible; the round-trip test is what catches it if it is not.
pub fn encode(snap: &Snapshot) -> Vec<u8> {
    let mut w = Writer::default();
    w.bytes(&SNAP_MAGIC);
    w.string(&snap.name);
    w.string(&snap.description);
    w.string(&snap.greeting);

    w.list(&snap.classes, |w, c| {
        w.string(&c.name);
        w.bytes(&c.perms);
        w.string(&c.modified_by);
        w.u64(c.timestamp);
    });

    w.list(&snap.accounts, |w, a| {
        w.string(&a.login);
        w.bytes(&a.master);
        w.string(&a.realname);
        w.bytes(&a.perms);
        w.bytes(&a.perms_mask);
        w.u8(a.class_id);
        w.string(&a.comments);
        w.string(&a.modified_by);
        w.u64(a.created);
        w.u64(a.modified);
        w.u64(a.last_login);
        w.bool(a.is_owner);
    });

    w.u32(snap.board.next_group);
    w.list(&snap.board.groups, |w, g| {
        w.u32(g.id);
        w.string(&g.name);
        w.string(&g.description);
        w.u64(g.timestamp);
        w.u32(g.read_mask);
        w.u32(g.post_mask);
        w.u16(g.archive_kb);
        w.u16(g.unknown_30);
        w.u32(g.next_id);
        w.list(&g.messages, |w, m| {
            w.u32(m.id);
            w.u32(m.group_id);
            w.u64(m.timestamp);
            w.string(&m.from);
            w.string(&m.login);
            w.string(&m.title);
            w.string(&m.body);
        });
    });

    w.list(&snap.chats, |w, c| {
        w.u32(c.id);
        w.string(&c.name);
        w.string(&c.description);
        w.string(&c.topic);
        w.bool(c.private);
        w.bool(c.voice);
        w.u32(c.read_mask);
        w.u32(c.send_mask);
        w.u32(c.topic_mask);
    });

    w.list(&snap.folder_access, |w, i| {
        w.u32(i.id);
        w.u32(i.folder_id);
        w.string(&i.name);
        w.string(&i.description);
        for mask in i.class_privileges {
            w.u32(mask);
        }
        w.u32(i.owner_privileges);
    });

    w.0
}

/// Decode a [`Snapshot`]. See [`encode`] for the field order.
pub fn decode(payload: &[u8]) -> Result<Snapshot, StoreError> {
    let mut r = Reader::new(payload);
    if r.take(SNAP_MAGIC.len())? != SNAP_MAGIC {
        return Err(StoreError::Corrupt(
            "the payload is not a kadexd snapshot (no KDXSNAP magic)",
        ));
    }
    let name = r.string()?;
    let description = r.string()?;
    let greeting = r.string()?;

    let classes = r.list(|r| {
        Ok(AccountClass {
            name: r.string()?,
            perms: r.bytes::<{ privileges::PERM_LEN }>()?,
            modified_by: r.string()?,
            timestamp: r.u64()?,
        })
    })?;

    let accounts = r.list(|r| {
        Ok(Account {
            login: r.string()?,
            master: r.bytes::<32>()?,
            realname: r.string()?,
            perms: r.bytes::<{ privileges::PERM_LEN }>()?,
            perms_mask: r.bytes::<{ privileges::PERM_LEN }>()?,
            class_id: r.u8()? as ClassId,
            comments: r.string()?,
            modified_by: r.string()?,
            created: r.u64()?,
            modified: r.u64()?,
            last_login: r.u64()?,
            is_owner: r.bool()?,
        })
    })?;

    let next_group = r.u32()?;
    let groups = r.list(|r| {
        let id = r.u32()?;
        let name = r.string()?;
        let description = r.string()?;
        let timestamp = r.u64()?;
        let read_mask = r.u32()?;
        let post_mask = r.u32()?;
        let archive_kb = r.u16()?;
        let unknown_30 = r.u16()?;
        let next_id = r.u32()?;
        let messages = r.list(|r| {
            Ok(Post {
                id: r.u32()?,
                group_id: r.u32()?,
                timestamp: r.u64()?,
                from: r.string()?,
                login: r.string()?,
                title: r.string()?,
                body: r.string()?,
            })
        })?;
        Ok(Newsgroup {
            id,
            name,
            description,
            timestamp,
            read_mask,
            post_mask,
            archive_kb,
            unknown_30,
            messages,
            next_id,
        })
    })?;

    let chats = r.list(|r| {
        Ok(Chat {
            id: r.u32()?,
            name: r.string()?,
            description: r.string()?,
            topic: r.string()?,
            private: r.bool()?,
            voice: r.bool()?,
            read_mask: r.u32()?,
            send_mask: r.u32()?,
            topic_mask: r.u32()?,
        })
    })?;

    let folder_access = r.list(|r| {
        let id = r.u32()?;
        let folder_id = r.u32()?;
        let name = r.string()?;
        let description = r.string()?;
        let mut class_privileges = [0u32; 32];
        for slot in class_privileges.iter_mut() {
            *slot = r.u32()?;
        }
        Ok(FolderAccessItem {
            id,
            folder_id,
            name,
            description,
            class_privileges,
            owner_privileges: r.u32()?,
        })
    })?;

    r.finish()?;
    Ok(Snapshot {
        name,
        description,
        greeting,
        classes,
        accounts,
        board: BoardState { next_group, groups },
        chats,
        folder_access,
    })
}

// ---------------------------------------------------------------------------
// the Store
// ---------------------------------------------------------------------------

/// A [`Store`] backed by one encrypted file.
///
/// The key is derived **once**, at [`FileStore::open`], and held for the life of
/// the process: scrypt at these parameters is 32 MiB and a fraction of a second,
/// and the janitor saves every few seconds. What is fresh per save is the nonce,
/// which is the value that has to be.
pub struct FileStore {
    path: PathBuf,
    key: [u8; 32],
    salt: [u8; SALT_LEN],
    /// The parameters the key was derived under, written back into every
    /// header this store seals. **The file's own**, for an existing file:
    /// re-sealing at this build's defaults would rewrite the header the key no
    /// longer matches, and the next start would not open it.
    log_n: u8,
    r: u8,
    p: u8,
}

/// **The key is not printed.** `Debug` is derived nowhere near this type on
/// purpose: a `{:?}` in a log line, or an `expect_err` in a test, would put the
/// file key into a terminal and from there into a transcript.
impl std::fmt::Debug for FileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl FileStore {
    /// Open, or prepare, the store at `path`.
    ///
    /// An existing file has its header read and its passphrase **checked here**
    /// — a wrong one is an error at startup, with the socket not yet open,
    /// rather than a puzzle at the first save. A file that is not there is not
    /// an error: a fresh salt is drawn and the first save creates it.
    pub fn open(path: &Path, passphrase: &[u8]) -> Result<FileStore, StoreError> {
        Self::open_with(path, passphrase, LOG_N, R, P)
    }

    /// [`FileStore::open`] with the cost chosen by the caller, for a **new**
    /// file.
    ///
    /// An existing file is always opened with **its own** header's parameters,
    /// whatever is passed here — that is what makes a store written by an
    /// older build still readable after the defaults change, and it is why
    /// [`scrypt::MAX_MEMORY`] exists.
    ///
    /// The tests use it to run at `log2(N) = 8` instead of 15. That is not
    /// only for speed: a store sealed at a cost the constants do not name and
    /// then read back is the proof that the read path honours the header
    /// rather than the constants, which no test at the default cost can tell
    /// apart.
    pub fn open_with(
        path: &Path,
        passphrase: &[u8],
        log_n: u8,
        r: u8,
        p: u8,
    ) -> Result<FileStore, StoreError> {
        match fs::read(path) {
            Ok(blob) => {
                let env = parse_header(&blob)?;
                let key = derive(passphrase, &env)?;
                // The trial decrypt *is* the passphrase check; there is
                // nothing else it could be, since the key is never stored.
                let payload = aead::open(&key, &env.nonce, &blob[HEADER_LEN..], &blob[..HEADER_LEN])
                    .map_err(|_| StoreError::Locked)?;
                // And the payload has to decode, or a later `load` would fail
                // after the server had already announced itself as persistent.
                decode(&payload)?;
                Ok(FileStore {
                    path: path.to_path_buf(),
                    key,
                    salt: env.salt,
                    log_n: env.log_n,
                    r: env.r,
                    p: env.p,
                })
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let salt_bytes = os_random(SALT_LEN)?;
                let salt: [u8; SALT_LEN] = salt_bytes.try_into().expect("16 bytes");
                let env = Envelope {
                    salt,
                    nonce: [0u8; aead::NONCE_LEN],
                    log_n,
                    r,
                    p,
                };
                let key = derive(passphrase, &env)?;
                Ok(FileStore {
                    path: path.to_path_buf(),
                    key,
                    salt,
                    log_n,
                    r,
                    p,
                })
            }
            Err(e) => Err(StoreError::Io(e)),
        }
    }
}

impl Store for FileStore {
    fn load(&self) -> Result<Option<Snapshot>, StateStoreError> {
        let blob = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(StateStoreError::Io(e)),
        };
        if blob.len() > MAX_PAYLOAD {
            return Err(too_big(blob.len(), "reads"));
        }
        let env = parse_header(&blob)?;
        // **The salt has to be the one this store was opened with.** The
        // passphrase is not kept — only the key it produced — so a file that
        // was replaced between `open` and here cannot be answered at all, and
        // decrypting it against the old key would fail as "the passphrase is
        // wrong", which is the one thing it is not. Saying what happened is
        // the difference between an operator finding the swapped file and an
        // operator retyping a correct passphrase.
        if env.salt != self.salt {
            return Err(StateStoreError::Corrupt(
                "the store file changed underneath this server: a different salt",
            ));
        }
        let payload = aead::open(&self.key, &env.nonce, &blob[HEADER_LEN..], &blob[..HEADER_LEN])
            .map_err(|_| StateStoreError::Locked)?;
        Ok(Some(decode(&payload)?))
    }

    /// Write the snapshot **atomically**, so a crash cannot leave a truncated
    /// store where a whole one used to be.
    ///
    /// `.new` beside the file and then a rename, which is atomic within a
    /// filesystem. `0600` from creation and not afterwards: a file created
    /// world-readable and fixed a moment later has a window in it, and this one
    /// holds every account's master key.
    fn save(&self, snap: &Snapshot) -> Result<(), StateStoreError> {
        let payload = encode(snap);
        if payload.len() > MAX_PAYLOAD {
            return Err(too_big(payload.len(), "writes"));
        }
        let blob = seal_with(&self.key, &self.salt, (self.log_n, self.r, self.p), &payload)?;

        let mut tmp = self.path.clone().into_os_string();
        tmp.push(".new");
        let tmp = PathBuf::from(tmp);
        let write = || -> std::io::Result<()> {
            let mut f = open_private(&tmp)?;
            f.write_all(&blob)?;
            f.flush()?;
            f.sync_all()?;
            Ok(())
        };
        if let Err(e) = write() {
            // Leave nothing half-written behind for the next start to find.
            let _ = fs::remove_file(&tmp);
            return Err(StateStoreError::Io(e));
        }
        fs::rename(&tmp, &self.path).map_err(StateStoreError::Io)?;
        Ok(())
    }

    fn persistent(&self) -> bool {
        true
    }
}

/// Create-or-truncate at mode `0600` where the platform has modes.
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{ServerConfig, State};

    /// A temporary directory that removes itself.
    struct Dir(PathBuf);

    impl Dir {
        fn new(tag: &str) -> Dir {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "kadexd-store-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("a temp dir");
            Dir(p)
        }
        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// `log2(N) = 8` — 32 KiB and instantaneous, where the default is 32 MiB
    /// and a fraction of a second **per call**, and these tests open a store
    /// dozens of times.
    ///
    /// It is also the stronger test: a file sealed at a cost the constants do
    /// not name proves the read path takes its parameters from the header.
    const TEST_LOG_N: u8 = 8;

    fn open_cheap(path: &Path, passphrase: &[u8]) -> Result<FileStore, StoreError> {
        FileStore::open_with(path, passphrase, TEST_LOG_N, R, P)
    }

    /// A snapshot with something in every field, and with **distinct string
    /// lengths** so a wrong stride cannot walk correctly by coincidence
    /// (`docs/HANDOFF.md` rule 5).
    fn full_snapshot() -> Snapshot {
        let state = State::in_memory(ServerConfig {
            name: "A Server".to_string(),
            description: "with a description".to_string(),
            greeting: "and a greeting\nover two lines".to_string(),
            ..ServerConfig::default()
        });
        let mut snap = state.snapshot();
        // Accounts: one owner, one ordinary, one with awkward text.
        snap.accounts.push(Account {
            login: "ab".to_string(),
            master: [7u8; 32],
            realname: "cdefg".to_string(),
            perms: privileges::STOCK_USER,
            perms_mask: privileges::FULL_OVERRIDE,
            class_id: 1,
            comments: "hijklmnop".to_string(),
            modified_by: "qrs".to_string(),
            created: 1,
            modified: 2,
            last_login: 3,
            is_owner: false,
        });
        snap.accounts.push(Account {
            login: "café".to_string(),
            master: [0u8; 32],
            // §2: bytes, not characters — a name whose byte length is not its
            // character count is what a `chars()`-based length would break on.
            realname: "smørrebrød 日本語".to_string(),
            perms: privileges::STOCK_GUEST,
            perms_mask: [0u8; privileges::PERM_LEN],
            class_id: 2,
            comments: String::new(),
            modified_by: String::new(),
            created: u64::MAX,
            modified: 0,
            last_login: 0,
            is_owner: true,
        });
        // News: a group with two posts, one of them long enough to be past
        // every `u8` and `u16` a smaller test would leave undiscriminated.
        snap.board.groups.push(Newsgroup {
            id: 4,
            name: "Group".to_string(),
            description: "d".repeat(300),
            timestamp: 0x0000_03a2_51fd_7b80,
            read_mask: 0x8000_0000,
            post_mask: 0xc000_0000,
            archive_kb: 1024,
            unknown_30: 2,
            next_id: 9,
            messages: vec![
                Post {
                    id: 1,
                    group_id: 4,
                    timestamp: 5,
                    from: "Alice".to_string(),
                    login: "alice".to_string(),
                    title: "t".to_string(),
                    body: "b".repeat(70_000),
                },
                Post {
                    id: 8,
                    group_id: 4,
                    timestamp: 6,
                    from: String::new(),
                    login: String::new(),
                    title: String::new(),
                    body: String::new(),
                },
            ],
        });
        snap.chats.push(Chat {
            id: 42,
            name: "Private 1".to_string(),
            description: String::new(),
            topic: "a topic".to_string(),
            private: true,
            voice: false,
            read_mask: 0x8000_0000,
            send_mask: 0xffff_ffff,
            topic_mask: 0,
        });
        snap
    }

    #[test]
    fn a_snapshot_round_trips_through_the_codec() {
        let snap = full_snapshot();
        let bytes = encode(&snap);
        let back = decode(&bytes).expect("decodes");

        // Field by field, because a `PartialEq` that a future field is added
        // outside would pass silently.
        assert_eq!(back.name, snap.name);
        assert_eq!(back.description, snap.description);
        assert_eq!(back.greeting, snap.greeting);
        assert_eq!(back.classes.len(), snap.classes.len());
        for (a, b) in back.classes.iter().zip(&snap.classes) {
            assert_eq!(a.name, b.name);
            assert_eq!(a.perms, b.perms);
            assert_eq!(a.modified_by, b.modified_by);
            assert_eq!(a.timestamp, b.timestamp);
        }
        assert_eq!(back.accounts.len(), snap.accounts.len());
        for (a, b) in back.accounts.iter().zip(&snap.accounts) {
            assert_eq!(a.login, b.login);
            assert_eq!(a.master, b.master);
            assert_eq!(a.realname, b.realname);
            assert_eq!(a.perms, b.perms);
            assert_eq!(a.perms_mask, b.perms_mask);
            assert_eq!(a.class_id, b.class_id);
            assert_eq!(a.comments, b.comments);
            assert_eq!(a.modified_by, b.modified_by);
            assert_eq!((a.created, a.modified, a.last_login), (b.created, b.modified, b.last_login));
            assert_eq!(a.is_owner, b.is_owner);
        }
        assert_eq!(back.board.next_group, snap.board.next_group);
        assert_eq!(back.board.groups.len(), snap.board.groups.len());
        for (a, b) in back.board.groups.iter().zip(&snap.board.groups) {
            assert_eq!((a.id, a.next_id), (b.id, b.next_id));
            assert_eq!((&a.name, &a.description), (&b.name, &b.description));
            assert_eq!(a.timestamp, b.timestamp);
            assert_eq!((a.read_mask, a.post_mask), (b.read_mask, b.post_mask));
            assert_eq!((a.archive_kb, a.unknown_30), (b.archive_kb, b.unknown_30));
            assert_eq!(a.messages.len(), b.messages.len());
            for (m, n) in a.messages.iter().zip(&b.messages) {
                assert_eq!((m.id, m.group_id, m.timestamp), (n.id, n.group_id, n.timestamp));
                assert_eq!((&m.from, &m.login, &m.title), (&n.from, &n.login, &n.title));
                assert_eq!(m.body, n.body, "a 70 000-byte body");
            }
        }
        assert_eq!(back.chats.len(), snap.chats.len());
        for (a, b) in back.chats.iter().zip(&snap.chats) {
            assert_eq!((a.id, &a.name, &a.topic), (b.id, &b.name, &b.topic));
            assert_eq!((a.private, a.voice), (b.private, b.voice));
            assert_eq!(
                (a.read_mask, a.send_mask, a.topic_mask),
                (b.read_mask, b.send_mask, b.topic_mask)
            );
        }
        assert_eq!(back.folder_access.len(), snap.folder_access.len());
        for (a, b) in back.folder_access.iter().zip(&snap.folder_access) {
            assert_eq!((a.id, a.folder_id), (b.id, b.folder_id));
            assert_eq!((&a.name, &a.description), (&b.name, &b.description));
            assert_eq!(a.class_privileges, b.class_privileges);
            assert_eq!(a.owner_privileges, b.owner_privileges);
        }

        // And encoding what came back gives the same bytes, which is the check
        // that no field was dropped on the way *in* either.
        assert_eq!(encode(&back), bytes);
    }

    /// A payload with a byte missing, an extra byte, or a mangled field is a
    /// refusal — never a half-read snapshot.
    #[test]
    fn a_corrupt_payload_is_refused_rather_than_half_read() {
        let bytes = encode(&full_snapshot());

        // Truncated anywhere.
        for cut in [0usize, 8, 40, bytes.len() / 2, bytes.len() - 1] {
            assert!(
                decode(&bytes[..cut]).is_err(),
                "a payload cut at {cut} decoded"
            );
        }
        // One byte too many — the walk has to land exactly on the end.
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(matches!(decode(&longer), Err(StoreError::Corrupt(_))));

        // The wrong magic.
        let mut wrong = bytes.clone();
        wrong[3] ^= 0xff;
        assert!(matches!(decode(&wrong), Err(StoreError::Corrupt(_))));

        // A string length that runs past the end. The first string's length is
        // the `u32be` right after the magic.
        let mut huge = bytes.clone();
        huge[8..12].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(decode(&huge), Err(StoreError::Corrupt(_))));

        // A count that claims more records than there are bytes for. Four
        // billion classes must be a message and not an allocation.
        let mut many = bytes.clone();
        let at = 8 + 4 + 8 // magic + name
            + 4 + "with a description".len()
            + 4 + "and a greeting\nover two lines".len();
        many[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(decode(&many), Err(StoreError::Corrupt(_))));
    }

    #[test]
    fn a_store_survives_a_restart() {
        let dir = Dir::new("restart");
        let path = dir.file("state.kdx");
        let snap = full_snapshot();

        let store = open_cheap(&path, b"a passphrase").expect("prepares");
        assert!(store.persistent());
        assert!(store.load().expect("no file yet").is_none());
        store.save(&snap).expect("saves");

        // A second process: nothing in memory, only the passphrase.
        let reopened = open_cheap(&path, b"a passphrase").expect("opens");
        let back = reopened.load().expect("loads").expect("a snapshot");
        assert_eq!(encode(&back), encode(&snap));

        // And the file really is a store, with the shape the Python's is.
        let blob = fs::read(&path).expect("the file");
        assert_eq!(&blob[..8], &MAGIC);
        assert_eq!(blob[8], VERSION);
        // The cost this store was opened with, written back — not the build's
        // default. A save that rewrote the header at `LOG_N` would leave a
        // file whose key no longer matches its own parameters, and the next
        // start would report a wrong passphrase for a correct one.
        assert_eq!((blob[9], blob[10], blob[11]), (TEST_LOG_N, R, P));
        assert!(blob.len() > HEADER_LEN + aead::TAG_LEN);
        // Nothing recognisable in it: the greeting is plain text in the
        // snapshot and must not be plain text in the file.
        assert!(
            !blob.windows(8).any(|w| w == b"greeting"),
            "the payload is not encrypted"
        );
    }

    #[test]
    fn a_wrong_passphrase_is_refused_and_says_nothing_else() {
        let dir = Dir::new("wrong-pw");
        let path = dir.file("state.kdx");
        open_cheap(&path, b"right")
            .expect("prepares")
            .save(&full_snapshot())
            .expect("saves");

        let err = open_cheap(&path, b"wrong").expect_err("must not open");
        assert!(matches!(err, StoreError::Locked), "{err:?}");
        // The message names neither which byte failed nor what was expected.
        let said = err.to_string();
        assert!(said.contains("passphrase is wrong"), "{said}");
        assert!(!said.contains("tag"), "{said}");

        // An empty passphrase is a passphrase, not a special case.
        open_cheap(&path, b"").expect_err("empty is not right either");
    }

    #[test]
    fn a_tampered_file_is_refused_wherever_it_was_touched() {
        let dir = Dir::new("tamper");
        let path = dir.file("state.kdx");
        open_cheap(&path, b"pw")
            .expect("prepares")
            .save(&full_snapshot())
            .expect("saves");
        let good = fs::read(&path).expect("the file");

        // The KDF parameters are in the authenticated header, which is the
        // point of passing it as AAD: an editor cannot turn log2(N) down to 1
        // and leave a file that still opens.
        for at in [9usize, 10, 11, 12, 28, HEADER_LEN, good.len() - 1] {
            let mut bad = good.clone();
            bad[at] ^= 0x01;
            fs::write(&path, &bad).expect("write");
            let err = open_cheap(&path, b"pw").expect_err("a changed byte at {at}");
            assert!(
                matches!(err, StoreError::Locked | StoreError::Parameters(_)),
                "byte {at}: {err:?}"
            );
        }
    }

    #[test]
    fn a_file_that_is_not_this_stores_says_which_kind_it_is_not() {
        let dir = Dir::new("kinds");

        // Not a store at all.
        let junk = dir.file("junk");
        fs::write(&junk, vec![0u8; 200]).expect("write");
        assert!(matches!(
            open_cheap(&junk, b"pw"),
            Err(StoreError::NotAStore)
        ));

        // Too short to be one.
        let short = dir.file("short");
        fs::write(&short, b"KDXSTORE").expect("write");
        assert!(matches!(
            open_cheap(&short, b"pw"),
            Err(StoreError::Truncated(8))
        ));

        // The Python's, which is a real file somebody may well have.
        let python = dir.file("python");
        let mut blob = Vec::new();
        blob.extend_from_slice(&MAGIC);
        blob.extend_from_slice(&[1, LOG_N, R, P]);
        blob.extend_from_slice(&[0u8; SALT_LEN + aead::NONCE_LEN + aead::TAG_LEN]);
        fs::write(&python, &blob).expect("write");
        let err = open_cheap(&python, b"pw").expect_err("version 1");
        assert!(matches!(err, StoreError::PythonStore), "{err:?}");
        let said = err.to_string();
        assert!(said.contains("impl/kdxsrv"), "{said}");
        assert!(said.contains("do not share"), "{said}");

        // And a version from the future.
        blob[8] = 99;
        let future = dir.file("future");
        fs::write(&future, &blob).expect("write");
        assert!(matches!(
            open_cheap(&future, b"pw"),
            Err(StoreError::Version(99))
        ));
    }

    /// A header claiming a cost nobody could pay is refused **before** the
    /// allocation, which is the whole reason [`scrypt::MAX_MEMORY`] exists.
    #[test]
    fn a_hand_edited_cost_cannot_take_the_machine_down() {
        let dir = Dir::new("cost");
        let path = dir.file("state.kdx");
        open_cheap(&path, b"pw")
            .expect("prepares")
            .save(&full_snapshot())
            .expect("saves");

        let mut blob = fs::read(&path).expect("the file");
        blob[9] = 40; // log2(N) = 40 with r = 8 is 128 TiB
        fs::write(&path, &blob).expect("write");
        let err = open_cheap(&path, b"pw").expect_err("must refuse");
        assert!(matches!(err, StoreError::Parameters(_)), "{err:?}");
        assert!(err.to_string().contains("KDF parameters"), "{err}");
    }

    /// Two saves must not reuse a nonce. A repeated `(key, nonce)` under
    /// ChaCha20-Poly1305 leaks the XOR of the two payloads and hands over the
    /// material to forge a tag — and the janitor rewrites this file every few
    /// seconds, so it is not a theoretical pairing.
    #[test]
    fn every_save_draws_a_fresh_nonce() {
        let dir = Dir::new("nonce");
        let path = dir.file("state.kdx");
        let store = open_cheap(&path, b"pw").expect("prepares");
        let snap = full_snapshot();

        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..8 {
            store.save(&snap).expect("saves");
            let blob = fs::read(&path).expect("the file");
            let nonce = blob[NONCE_AT..NONCE_AT + aead::NONCE_LEN].to_vec();
            assert!(seen.insert(nonce), "a nonce came back a second time");
            // The salt does *not* change — the key is derived once — which is
            // exactly why the nonce must.
            assert_eq!(&blob[SALT_AT..SALT_AT + SALT_LEN], &store.salt);
        }
        // And every save is still readable.
        assert_eq!(
            encode(&store.load().expect("loads").expect("a snapshot")),
            encode(&snap)
        );
    }

    /// **The whole point of the slice**: a server built on this store finds
    /// its accounts, classes, newsgroups, chats and folder-access items where
    /// it left them.
    ///
    /// Driven through `State` rather than through `encode`/`decode` directly,
    /// because that is the join that matters — `State::new` composing a loaded
    /// `Snapshot` back into an `Inner`, and `State::autosave` deciding whether
    /// there is anything to write. Either half can be perfectly correct while
    /// the pair loses a field.
    #[test]
    fn a_server_finds_its_state_where_it_left_it() {
        use crate::state::{Account, AccountClass};

        let dir = Dir::new("restart-state");
        let path = dir.file("state.kdx");
        let cfg = ServerConfig {
            name: "The First Name".to_string(),
            ..ServerConfig::default()
        };

        // First run: a fresh store, and some state made through the ordinary
        // API rather than poked into a snapshot.
        {
            let store = open_cheap(&path, b"pw").expect("prepares");
            let state = State::new(cfg.clone(), Box::new(store)).expect("a server");
            state
                .create_account(Account {
                    login: "bob".to_string(),
                    master: [3u8; 32],
                    realname: "Bob".to_string(),
                    perms: privileges::STOCK_USER,
                    perms_mask: privileges::FULL_OVERRIDE,
                    class_id: privileges::USER_CLASS,
                    comments: "a comment".to_string(),
                    modified_by: "root".to_string(),
                    created: 11,
                    modified: 12,
                    last_login: 0,
                    is_owner: false,
                })
                .expect("creates");
            // Through the 172 path, which is what a real server changes it
            // with — and which marks the state dirty, the thing `autosave`
            // reads.
            state.set_identity(String::new(), "a description".to_string(), "welcome".to_string());
            state.autosave().expect("saves");
        }

        // Second run: nothing but the file and the passphrase. The config
        // passed in carries a *different* name on purpose — a stored value has
        // to win, or an operator's `--name` would silently overwrite what the
        // server was renamed to with a 172.
        let store = open_cheap(&path, b"pw").expect("opens");
        let state = State::new(
            ServerConfig {
                name: "A Different Name".to_string(),
                ..ServerConfig::default()
            },
            Box::new(store),
        )
        .expect("a server");

        let bob = state.account("bob").expect("bob came back");
        assert_eq!(bob.realname, "Bob");
        assert_eq!(bob.master, [3u8; 32]);
        assert_eq!(bob.class_id, privileges::USER_CLASS);
        assert_eq!(bob.comments, "a comment");
        assert_eq!((bob.created, bob.modified), (11, 12));
        assert!(!bob.is_owner);
        assert_eq!(state.with_config(|c| c.name.clone()), "The First Name");
        assert_eq!(state.with_config(|c| c.greeting.clone()), "welcome");

        // The stock furniture is there once and not twice: a load that fell
        // through to `Inner::fresh` would seed a second set.
        assert_eq!(
            state.classes().len(),
            privileges::STOCK_CLASS_COUNT,
            "the twelve stock classes, not twenty-four"
        );
        let names: Vec<String> = state.classes().iter().map(|c: &AccountClass| c.name.clone()).collect();
        assert!(names.contains(&"Administrator".to_string()), "{names:?}");
        assert!(!state.folder_access().is_empty(), "the §7.8 items came back");
    }

    /// `autosave` writes only when something changed, and the final one at
    /// shutdown is the same call.
    #[test]
    fn autosave_writes_when_there_is_something_to_write_and_not_otherwise() {
        let dir = Dir::new("dirty");
        let path = dir.file("state.kdx");
        let store = open_cheap(&path, b"pw").expect("prepares");
        let state = State::new(ServerConfig::default(), Box::new(store)).expect("a server");

        // **A fresh server writes nothing at all.** `Inner::fresh` is not
        // dirty, so a `--store` server that starts and stops without anything
        // happening leaves no file — and loses nothing by it, because what it
        // would have written is the stock furniture the next start seeds
        // again. Worth pinning: the alternative reading, that a store must
        // exist from the first tick, would have this test creating a file and
        // is not what the dirty flag means.
        state.autosave().expect("the first save");
        assert!(!path.exists(), "an untouched server wrote a store");

        // Something changed: a write.
        state.set_identity(
            String::new(),
            "now with a description".to_string(),
            String::new(),
        );
        state.autosave().expect("a real save");
        let first = fs::read(&path).expect("the file");

        // Nothing changed since: no write, so the bytes — nonce included — do
        // not move. That is a better observable than an mtime: a save that
        // rewrote identical plaintext would still draw a fresh nonce and
        // change every byte after the header, so an equal file really does
        // mean nothing was written.
        state.autosave().expect("a quiet save");
        assert_eq!(fs::read(&path).expect("the file"), first, "an idle save wrote");

        // And a second change writes again.
        state.set_identity(String::new(), "changed again".to_string(), String::new());
        state.autosave().expect("a real save");
        assert_ne!(fs::read(&path).expect("the file"), first, "a dirty save did not write");
    }

    /// The write is atomic and the mode is right from the first byte.
    #[test]
    fn the_file_is_written_atomically_and_privately() {
        let dir = Dir::new("atomic");
        let path = dir.file("state.kdx");
        let store = open_cheap(&path, b"pw").expect("prepares");
        store.save(&full_snapshot()).expect("saves");

        // No `.new` left behind.
        let mut tmp = path.clone().into_os_string();
        tmp.push(".new");
        assert!(!PathBuf::from(tmp).exists(), "a temporary file survived");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "the store must not be readable by others");
        }
    }
}

// ---------------------------------------------------------------------------
// interop with impl/kdxsrv — the vectors from `rust/gen_store_vectors.py`
// ---------------------------------------------------------------------------

#[cfg(test)]
mod interop {
    use super::*;
    use crate::aead;

    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        if b.is_empty() {
            return "-".to_string();
        }
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// Every record of one kind, as whitespace-separated fields.
    fn of(kind: &str) -> Vec<Vec<String>> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors/store.txt");
        let text = fs::read_to_string(path).unwrap_or_else(|e| panic!("{path}: {e}"));
        let recs: Vec<Vec<String>> = text
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split_whitespace().map(str::to_string).collect())
            .filter(|r: &Vec<String>| r.first().map(String::as_str) == Some(kind))
            .collect();
        assert!(!recs.is_empty(), "no {kind} vectors: regenerate the file");
        recs
    }

    fn key32(s: &str) -> [u8; 32] {
        unhex(s).try_into().expect("32 bytes")
    }

    /// ChaCha20 alone, at every length where a block boundary bites.
    #[test]
    fn chacha20_agrees_with_the_python() {
        for r in of("chacha20") {
            let key = key32(&r[1]);
            let counter: u32 = r[2].parse().expect("a counter");
            let nonce: [u8; aead::NONCE_LEN] = unhex(&r[3]).try_into().expect("12 bytes");
            let plain = unhex(&r[4]);
            let mut data = plain.clone();
            aead::chacha20(&key, counter, &nonce, &mut data);
            assert_eq!(hex(&data), r[5], "chacha20 counter={counter} n={}", plain.len());
            // And back, since the cipher is its own inverse.
            aead::chacha20(&key, counter, &nonce, &mut data);
            assert_eq!(hex(&data), hex(&plain));
        }
    }

    /// Poly1305 alone. The all-`0xff` key is the one that exercises every
    /// carry in the 130-bit arithmetic, and the all-zero key is the degenerate
    /// clamp where `r` is 0 and the tag is `s`.
    #[test]
    fn poly1305_agrees_with_the_python() {
        for r in of("poly1305") {
            let key = key32(&r[1]);
            let msg = unhex(&r[2]);
            assert_eq!(
                hex(&aead::poly1305(&key, &msg)),
                r[3],
                "poly1305 over {} bytes",
                msg.len()
            );
        }
    }

    /// The sealed form, which is where the padding of *both* the AAD and the
    /// ciphertext and the two trailing lengths all have to agree at once.
    #[test]
    fn the_aead_agrees_with_the_python() {
        for r in of("aead") {
            let key = key32(&r[1]);
            let nonce: [u8; aead::NONCE_LEN] = unhex(&r[2]).try_into().expect("12 bytes");
            let aad = unhex(&r[3]);
            let plain = unhex(&r[4]);
            let want = unhex(&r[5]);
            let got = aead::seal(&key, &nonce, &plain, &aad).expect("seals");
            assert_eq!(
                hex(&got),
                hex(&want),
                "aead n={} aad={}",
                plain.len(),
                aad.len()
            );
            assert_eq!(
                aead::open(&key, &nonce, &want, &aad).expect("opens the Python's"),
                plain
            );
        }
    }

    /// scrypt as `store.derive` calls it, at four different parameter sets.
    #[test]
    fn scrypt_agrees_with_the_python() {
        for r in of("scrypt") {
            let phrase = unhex(&r[1]);
            let salt = unhex(&r[2]);
            let log_n: u32 = r[3].parse().expect("log2(N)");
            let rr: u32 = r[4].parse().expect("r");
            let p: u32 = r[5].parse().expect("p");
            let mut key = [0u8; 32];
            scrypt::scrypt(&phrase, &salt, 1u64 << log_n, rr, p, &mut key).expect("derives");
            assert_eq!(hex(&key), r[6], "scrypt log2(N)={log_n} r={rr} p={p}");
        }
    }

    /// **The whole envelope, in both directions at once.**
    ///
    /// With the salt and the nonce fixed, sealing is a pure function, so one
    /// byte-for-byte comparison says both "this opens what the Python wrote"
    /// and "the Python opens what this writes". The vector was produced by
    /// calling `impl/kdxsrv/store.seal` itself with its randomness swapped
    /// out, so what is being matched is the header a real Python server
    /// writes and not this author's idea of one.
    ///
    /// The parameters vary across the rows, which is what proves the read path
    /// takes `log2(N)`, `r` and `p` out of the file rather than from the
    /// constants at the top of this module.
    #[test]
    fn the_envelope_is_byte_for_byte_the_pythons() {
        for r in of("envelope") {
            let phrase = unhex(&r[1]);
            let salt: [u8; SALT_LEN] = unhex(&r[2]).try_into().expect("16 bytes");
            let nonce: [u8; aead::NONCE_LEN] = unhex(&r[3]).try_into().expect("12 bytes");
            let log_n: u8 = r[4].parse().expect("log2(N)");
            let rr: u8 = r[5].parse().expect("r");
            let p: u8 = r[6].parse().expect("p");
            let payload = unhex(&r[7]);
            let want = unhex(&r[8]);

            // Read it as this port reads a file: header first, parameters out
            // of the header, key derived from those, then open.
            //
            // The Python writes version 1 in its header and this port reads 2,
            // so `parse_header` would refuse the vector on that alone — which
            // is the correct behaviour for a *file* and the wrong thing to
            // assert here, where what is under test is the envelope and not
            // the payload format. The version byte is checked separately, just
            // below, and then set aside.
            assert_eq!(&want[..8], &MAGIC, "the magic is shared");
            assert_eq!(want[8], 1, "the Python writes version 1");
            assert_eq!((want[9], want[10], want[11]), (log_n, rr, p));
            assert_eq!(&want[SALT_AT..SALT_AT + SALT_LEN], &salt);
            assert_eq!(&want[NONCE_AT..NONCE_AT + aead::NONCE_LEN], &nonce);

            let env = Envelope {
                salt,
                nonce,
                log_n,
                r: rr,
                p,
            };
            let key = derive(&phrase, &env).expect("derives");
            let opened = aead::open(&key, &nonce, &want[HEADER_LEN..], &want[..HEADER_LEN])
                .expect("opens the Python's envelope");
            assert_eq!(hex(&opened), hex(&payload));

            // And the same bytes come back out of this side. `seal_with`
            // draws its own nonce and so cannot be compared to a fixed vector;
            // what it is *made of* can, and that is the whole of the envelope:
            // `header_bytes` — the same function `seal_with` calls — with the
            // version the Python writes, then `aead::seal` over it as
            // associated data. (`seal_with` itself is checked by
            // `a_store_survives_a_restart`, which reads back what it wrote,
            // and by `every_save_draws_a_fresh_nonce`.)
            let header = header_bytes(1, (log_n, rr, p), &salt, &nonce);
            assert_eq!(hex(&header), hex(&want[..HEADER_LEN]), "the header layout");
            let mut whole = header.to_vec();
            whole.extend_from_slice(&aead::seal(&key, &nonce, &payload, &header).expect("seals"));
            assert_eq!(
                hex(&whole),
                hex(&want),
                "the two envelopes differ for {} bytes of payload",
                payload.len()
            );
        }
    }
}
