//! §7.5 accounts and account classes, on the wire.
//!
//! 502/503 and 504 for a class, 505/506 for the class list, 507/508/509/510/511
//! for an account, 512/513 for the account list, 515 for a deletion, and
//! 550/551 for a password change.
//!
//! # Here rather than only in the server, for `folder.rs`'s reason
//!
//! `kdx-server` owned every one of these because nothing else needed them. A
//! client that edits accounts needs to *read* a 503, a 506, a 510 and a 513 and
//! to *write* a 504, a 507 and a 511 — and two implementations of one record is
//! how they drift. `kdx-server` converts its own state types and calls these.
//!
//! # Three shapes of the same subject, and none of them is the others
//!
//! * a **503** class record is `0x38` bytes with the id at `+0x30`, the name
//!   length at `+0x34` and a **second** string's length at `+0x36`;
//! * a **506** list record is `0x30` bytes with the name length at `+0x2c` and
//!   **no id at all** — the id *is* the index;
//! * a **504** restates the two lengths at `+0x34` and `+0x35`, which is
//!   neither of the above.
//!
//! Getting any of the three from either of the others is the mistake this
//! module exists to make impossible.
//!
//! # The two bitmaps are not copies of each other
//!
//! `+0x00` is the privilege **values** and `+0x10` is the **override mask**: a
//! bit clear in the mask means *inherit this one from the class*. Dropping the
//! mask — as an earlier parser in this project did — turns every account a real
//! client creates into one whose unticked privileges are revoked outright
//! rather than inherited, which is how a Guest-class account loses chat.

use crate::messages::{be32, be64, round4, text, wire_capped};

/// The message types (§7.5).
pub mod op {
    /// 502 Get Account Class — a **`u8`** class id, not a `u32be`.
    pub const GET_CLASS: u32 = 502;
    /// 503 Account Class Info.
    pub const CLASS_INFO: u32 = 503;
    /// 504 Set Account Class.
    pub const SET_CLASS: u32 = 504;
    /// 505 Get Account Class List — empty.
    pub const GET_CLASS_LIST: u32 = 505;
    /// 506 Account Class List.
    pub const CLASS_LIST: u32 = 506;
    /// 507 Create Account.
    pub const CREATE: u32 = 507;
    /// 508 Delete Account — the **raw login**, no length prefix.
    pub const DELETE: u32 = 508;
    /// 509 Get Account — the raw login, as 508.
    pub const GET: u32 = 509;
    /// 510 Account Info.
    pub const INFO: u32 = 510;
    /// 511 Set Account.
    pub const SET: u32 = 511;
    /// 512 Get Account List — empty.
    pub const GET_LIST: u32 = 512;
    /// 513 Account List.
    pub const LIST: u32 = 513;
    /// 515 Account Deleted — the raw login, **pushed**, and the whole answer to
    /// a successful 508: there is no type-1.
    pub const DELETED: u32 = 515;
    /// 550 Change Own Password — a bare 32-byte master key.
    pub const CHANGE_PASSWORD: u32 = 550;
    /// 551 Change Own Password Done — empty.
    pub const PASSWORD_CHANGED: u32 = 551;
}

/// How many bytes a privilege bitmap is, wherever it appears.
pub const PERM_LEN: usize = 16;

/// The fixed part of a 507 / 510 / 511 account record.
pub const ACCOUNT_HEAD: usize = 0x80;

/// The fixed part of a 503 class record.
pub const CLASS_INFO_HEAD: usize = 0x38;

/// The fixed part of a 506 list record.
pub const CLASS_LIST_HEAD: usize = 0x30;

/// The fixed part of a 513 list record.
pub const ACCOUNT_LIST_HEAD: usize = 0x28;

/// What a 510 puts where the master key lives when the account has a password.
///
/// **Neither this nor the all-zero form is ever a key**: the key never leaves
/// the server, not even for an administrator — §4.4 makes it, and not the
/// password, the thing the handshake proves.
pub const MASKED_KEY: [u8; 32] = {
    let mut k = [0u8; 32];
    k[0] = 1;
    k
};

/// One account, as 507, 510 and 511 carry it.
///
/// # `head` is why this round-trips
///
/// The fixed part is kept **verbatim** and the known fields are written into a
/// copy of it, rather than a fresh block of zeros. §7.5 leaves several bytes of
/// this record undecoded and the vendor fills some of them; a builder that
/// zeroed them would send a record subtly unlike the one it was handed, which
/// is the opposite of what fetch-modify-send is for. It is also what makes a
/// byte-exact test against a capture possible at all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountRecord {
    /// The `0x80` fixed part as it arrived, or zeros for a record built fresh.
    pub head: Vec<u8>,
    /// `+0x00` — the privilege **values**.
    pub perms: [u8; PERM_LEN],
    /// `+0x10` — the **override mask**. A clear bit inherits from the class.
    pub mask: [u8; PERM_LEN],
    /// `+0x20`, 32 bytes. [`MASKED_KEY`] in a 510 for an account that has a
    /// password, all zeros for one whose key is `master_key("")`.
    pub master: [u8; 32],
    /// `+0x40`.
    pub created: u64,
    /// `+0x48`.
    pub modified: u64,
    /// `+0x50` — 0 until the account first logs in.
    pub last_login: u64,
    /// `+0x76`.
    pub class_id: u8,
    /// String 1 at `+0x7a`. **On a 511 this is the NEW login**, which is what
    /// makes one 511 both an edit and a rename.
    pub login: String,
    /// String 2 at `+0x7b`.
    pub realname: String,
    /// String 3 at `+0x7c` — the editor's *Comments* box, round-tripped
    /// untouched.
    pub comments: String,
    /// String 4 at `+0x7d`.
    ///
    /// **On a 511 this alone identifies the account being edited.** The
    /// vendor's client sends it empty on a 507 and the server fills it with the
    /// caller's login on the way back out.
    pub identifies: String,
}

impl Default for AccountRecord {
    fn default() -> Self {
        AccountRecord {
            head: vec![0u8; ACCOUNT_HEAD],
            perms: [0; PERM_LEN],
            mask: [0; PERM_LEN],
            master: [0; 32],
            created: 0,
            modified: 0,
            last_login: 0,
            class_id: 0,
            login: String::new(),
            realname: String::new(),
            comments: String::new(),
            identifies: String::new(),
        }
    }
}

/// Build a 507 / 510 / 511 record.
pub fn build_account(a: &AccountRecord) -> Vec<u8> {
    let parts = [
        wire_capped(&a.login, 0xFF),
        wire_capped(&a.realname, 0xFF),
        wire_capped(&a.comments, 0xFF),
        wire_capped(&a.identifies, 0xFF),
    ];
    let mut rec = a.head.clone();
    rec.resize(ACCOUNT_HEAD, 0);
    rec[0x00..0x10].copy_from_slice(&a.perms);
    rec[0x10..0x20].copy_from_slice(&a.mask);
    rec[0x20..0x40].copy_from_slice(&a.master);
    rec[0x40..0x48].copy_from_slice(&a.created.to_be_bytes());
    rec[0x48..0x50].copy_from_slice(&a.modified.to_be_bytes());
    rec[0x50..0x58].copy_from_slice(&a.last_login.to_be_bytes());
    rec[0x76] = a.class_id;
    for (i, p) in parts.iter().enumerate() {
        // `wire_capped` bounds each to 0xFF.
        rec[0x7a + i] = p.len() as u8;
    }
    for p in &parts {
        rec.extend_from_slice(p);
    }
    // Padded to 4, as the vendor pads: `acct-510-eve.bin` is 160 bytes where
    // `0x80 + 3 + 21 + 0 + 5` is 157.
    rec.resize(round4(rec.len()), 0);
    rec
}

/// Read a 507 / 510 / 511 record.
pub fn parse_account(payload: &[u8]) -> Option<AccountRecord> {
    if payload.len() < ACCOUNT_HEAD {
        return None;
    }
    let lens: [usize; 4] = [
        *payload.get(0x7a)? as usize,
        *payload.get(0x7b)? as usize,
        *payload.get(0x7c)? as usize,
        *payload.get(0x7d)? as usize,
    ];
    let mut at = ACCOUNT_HEAD;
    let mut take = |n: usize| -> Option<String> {
        let s = text(payload.get(at..at.checked_add(n)?)?);
        at += n;
        Some(s)
    };
    let login = take(lens[0])?;
    let realname = take(lens[1])?;
    let comments = take(lens[2])?;
    let identifies = take(lens[3])?;
    let mut out = AccountRecord {
        head: payload.get(..ACCOUNT_HEAD)?.to_vec(),
        created: be64(payload, 0x40)?,
        modified: be64(payload, 0x48)?,
        last_login: be64(payload, 0x50)?,
        class_id: *payload.get(0x76)?,
        login,
        realname,
        comments,
        identifies,
        ..AccountRecord::default()
    };
    out.perms.copy_from_slice(payload.get(0x00..0x10)?);
    out.mask.copy_from_slice(payload.get(0x10..0x20)?);
    out.master.copy_from_slice(payload.get(0x20..0x40)?);
    Some(out)
}

/// One row of a 513 Account List.
///
/// | `+0x00` | `u64be` | **modified** — the 510's `+0x48`, not created |
/// | `+0x08` | `u64be` | last login; 0 until the account first logs in |
/// | `+0x18` | `u32be` | `??` flags |
/// | `+0x20` | `u8` | class id |
/// | `+0x21` | `u8` | `0xff` on class 0 and 0 otherwise — `??` |
/// | `+0x24` | `u8` | login length |
/// | `+0x25` | `u8` | real-name length |
/// | `+0x28` | | the two strings, record padded to 4 |
///
/// The two lengths are at `+0x24`/`+0x25` and **not** at `+0x26`/`+0x27`; the
/// class is at `+0x20` and not `+0x22`. Read wrongly, every row comes back with
/// an empty login and nothing complains, because zero is a legal length.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccountRow {
    /// The `0x28` fixed part as it arrived — see [`AccountRecord::head`].
    pub head: Vec<u8>,
    pub modified: u64,
    pub last_login: u64,
    pub class_id: u8,
    pub login: String,
    pub realname: String,
}

/// Read a 513.
pub fn parse_account_list(payload: &[u8]) -> Option<(u32, Vec<AccountRow>)> {
    let count = be32(payload, 0)?;
    let mut out = Vec::with_capacity((count as usize).min(64));
    let mut off = 4usize;
    for _ in 0..count {
        let head_end = off.checked_add(ACCOUNT_LIST_HEAD)?;
        if head_end > payload.len() {
            break;
        }
        let ll = *payload.get(off + 0x24)? as usize;
        let rl = *payload.get(off + 0x25)? as usize;
        let a = head_end.checked_add(ll)?;
        let b = a.checked_add(rl)?;
        if b > payload.len() {
            break;
        }
        out.push(AccountRow {
            head: payload.get(off..head_end)?.to_vec(),
            modified: be64(payload, off)?,
            last_login: be64(payload, off + 0x08)?,
            class_id: *payload.get(off + 0x20)?,
            login: text(payload.get(head_end..a)?),
            realname: text(payload.get(a..b)?),
        });
        off = round4(b);
    }
    Some((count, out))
}

/// Build a 513.
pub fn build_account_list(rows: &[AccountRow]) -> Vec<u8> {
    let mut out = (rows.len().min(u32::MAX as usize) as u32)
        .to_be_bytes()
        .to_vec();
    for r in rows {
        let login = wire_capped(&r.login, 0xFF);
        let real = wire_capped(&r.realname, 0xFF);
        let mut rec = r.head.clone();
        rec.resize(ACCOUNT_LIST_HEAD, 0);
        rec[0x00..0x08].copy_from_slice(&r.modified.to_be_bytes());
        rec[0x08..0x10].copy_from_slice(&r.last_login.to_be_bytes());
        rec[0x20] = r.class_id;
        rec[0x24] = login.len() as u8;
        rec[0x25] = real.len() as u8;
        rec.extend_from_slice(&login);
        rec.extend_from_slice(&real);
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

/// One account class.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AccountClass {
    /// The fixed part as it arrived — see [`AccountRecord::head`]. Its length
    /// says which record it came from: `0x38` for a 503, `0x30` for a 506.
    pub head: Vec<u8>,
    /// The 16-byte privilege bitmap at `+0x00`.
    pub perms: [u8; PERM_LEN],
    /// `+0x10`.
    pub timestamp: u64,
    /// `+0x30` in a **503**. A 506 record has none: the id *is* the index.
    pub id: u8,
    pub name: String,
    /// The second string a 503 carries at `+0x36` — the login of whoever last
    /// changed the class. A 506 does not carry it.
    pub changed_by: String,
}

/// Read a 503 Account Class Info.
pub fn parse_class_info(payload: &[u8]) -> Option<AccountClass> {
    if payload.len() < CLASS_INFO_HEAD {
        return None;
    }
    let nl = *payload.get(0x34)? as usize;
    let sl = *payload.get(0x36)? as usize;
    let a = CLASS_INFO_HEAD.checked_add(nl)?;
    let b = a.checked_add(sl)?;
    let mut out = AccountClass {
        head: payload.get(..CLASS_INFO_HEAD)?.to_vec(),
        timestamp: be64(payload, 0x10)?,
        id: *payload.get(0x30)?,
        name: text(payload.get(CLASS_INFO_HEAD..a)?),
        changed_by: payload.get(a..b).map(text).unwrap_or_default(),
        ..AccountClass::default()
    };
    out.perms.copy_from_slice(payload.get(0x00..0x10)?);
    Some(out)
}

/// Build a 503.
pub fn build_class_info(c: &AccountClass) -> Vec<u8> {
    let name = wire_capped(&c.name, 0xFF);
    let by = wire_capped(&c.changed_by, 0xFF);
    let mut rec = c.head.clone();
    rec.resize(CLASS_INFO_HEAD, 0);
    rec[0x00..0x10].copy_from_slice(&c.perms);
    rec[0x10..0x18].copy_from_slice(&c.timestamp.to_be_bytes());
    rec[0x30] = c.id;
    rec[0x34] = name.len() as u8;
    rec[0x36] = by.len() as u8;
    rec.extend_from_slice(&name);
    rec.extend_from_slice(&by);
    rec.resize(round4(rec.len()), 0);
    rec
}

/// Build a 504 Set Account Class.
///
/// **The two lengths are restated at `+0x34` and `+0x35`** — not at `+0x34` and
/// `+0x36` where a 503 puts them. That is not a transcription slip in this
/// project's notes; it is what the vendor's client sends, and a 504 built from
/// a 503's header without moving the second length is refused.
///
/// The server appends the caller's login as the second string on the way back
/// out, so a client sends its own idea of it and does not depend on it.
pub fn build_set_class(c: &AccountClass) -> Vec<u8> {
    let name = wire_capped(&c.name, 0xFF);
    let by = wire_capped(&c.changed_by, 0xFF);
    let mut rec = c.head.clone();
    rec.resize(CLASS_INFO_HEAD, 0);
    rec[0x00..0x10].copy_from_slice(&c.perms);
    rec[0x10..0x18].copy_from_slice(&c.timestamp.to_be_bytes());
    rec[0x30] = c.id;
    rec[0x34] = name.len() as u8;
    // The 504's second length lives here and NOT at +0x36; clear that one, or a
    // record built from a 503's header carries both.
    rec[0x35] = by.len() as u8;
    rec[0x36] = 0;
    rec.extend_from_slice(&name);
    rec.extend_from_slice(&by);
    rec.resize(round4(rec.len()), 0);
    rec
}

/// Read a 506 Account Class List.
///
/// **The class id is a real field at `+0x28`**, not merely the index.
///
/// §7.5 records it as the index and that reading agrees on every stock server,
/// because the twelve classes come back in order — the same shape as §1's
/// recurring failure, where a fixture holds a field constant and a variable
/// looks like a constant. `acct-506-fresh.bin` carries 0 through 11 at `+0x28`,
/// so the field is there to be read and this reads it.
///
/// It matters that they agree, too: the id is how §7.6's newsgroup masks and
/// §7.8's folder masks number their slots, so all three line up untranslated.
pub fn parse_class_list(payload: &[u8]) -> Option<(u32, Vec<AccountClass>)> {
    let count = be32(payload, 0)?;
    let mut out = Vec::with_capacity((count as usize).min(32));
    let mut off = 4usize;
    for i in 0..count {
        let head_end = off.checked_add(CLASS_LIST_HEAD)?;
        if head_end > payload.len() {
            break;
        }
        let nl = *payload.get(off + 0x2c)? as usize;
        let end = head_end.checked_add(nl)?;
        if end > payload.len() {
            break;
        }
        let mut c = AccountClass {
            head: payload.get(off..head_end)?.to_vec(),
            timestamp: be64(payload, off + 0x10)?,
            // **`+0x28`, and not the index.** `acct-506-fresh.bin` carries 0
            // through 11 there across its twelve classes, so the field is real
            // — the two readings agree only because a stock list happens to be
            // in order, which is §1's recurring failure exactly. `i` is kept as
            // the fallback for a record too short to hold it.
            id: payload
                .get(off + 0x28)
                .copied()
                .unwrap_or_else(|| i.min(u8::MAX as u32) as u8),
            name: text(payload.get(head_end..end)?),
            ..AccountClass::default()
        };
        c.perms.copy_from_slice(payload.get(off..off + 0x10)?);
        out.push(c);
        off = round4(end);
    }
    Some((count, out))
}

/// Build a 506.
pub fn build_class_list(classes: &[AccountClass]) -> Vec<u8> {
    let mut out = (classes.len().min(u32::MAX as usize) as u32)
        .to_be_bytes()
        .to_vec();
    for c in classes {
        let name = wire_capped(&c.name, 0xFF);
        let mut rec = c.head.clone();
        rec.resize(CLASS_LIST_HEAD, 0);
        rec[0x00..0x10].copy_from_slice(&c.perms);
        rec[0x10..0x18].copy_from_slice(&c.timestamp.to_be_bytes());
        rec[0x28] = c.id;
        rec[0x2c] = name.len() as u8;
        rec.extend_from_slice(&name);
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

/// Build a 502: a **`u8`** class id.
///
/// Not a `u32be` — a `u32be` probe returns the Administrator record for classes
/// 0, 1, 2 and 11 alike and reads exactly like a server that ignores the field.
pub fn build_get_class(class_id: u8) -> [u8; 1] {
    [class_id]
}

/// Read a 502.
pub fn parse_get_class(payload: &[u8]) -> Option<u8> {
    payload.first().copied()
}

/// The raw login a 508, a 509 or a 515 carries — no length prefix, and the
/// frame's own length delimits it.
pub fn build_login_only(login: &str) -> Vec<u8> {
    wire_capped(login, 0xFF)
}

/// Read one.
pub fn parse_login_only(payload: &[u8]) -> String {
    text(payload)
}

/// Build a 550 Change Own Password: a bare 32-byte master key.
///
/// The plaintext never leaves the client — §4.4 derives the key here, which is
/// why a running server never sees a password at all.
pub fn build_change_password(master: &[u8; 32]) -> [u8; 32] {
    *master
}
