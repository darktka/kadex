//! §7.8 Folder Access — the per-folder ACL, on the wire.
//!
//! 1100 Create, 1101 Delete → 1102 Deleted, 1103 Get → 1104 Info, 1105 Set,
//! 1106 Get List → 1107 List.
//!
//! # Why this is here and not only in the server
//!
//! It was in `kdx-server`'s `records` module, which holds *"ONLY the records
//! `kdx-net` does not already carry"* — and that was right for as long as no
//! client could edit the table. It is not right any more: the client needs to
//! read a 1104 to fill an editor and to write one back, and two implementations
//! of one record is how they drift. `kdx-server` now converts its own state
//! type and calls these.
//!
//! # The handle is the NAME, and the number is not a handle
//!
//! 1101, 1103 and 1105's identifying string all take the item's **raw name**,
//! and that is the only thing the protocol addresses an item by.
//!
//! There is a `u32be` in each record that looks like an id — at `+0x00` in a
//! 1107 record and at `+0x04` in a 1104, which is itself worth stating because
//! the same field in two places reads like a misreading. But the vendor's own
//! frames say it is **not unique**: across seven captured 1107s it is 1 for
//! `[Default]`, 2 for `DB`, and **0 for `UL` and for every item the server
//! created** (`captures/fa-1107-multi.bin` has six such items, all 0). Nothing
//! may key on it, and this port does not: `kdx-server` matches an edit by name.
//!
//! It is carried because a record has to round-trip, and it is called `id`
//! because that is what it looks like. What it means is `OPEN`.
//!
//! # The reply's lengths are `u16be`, the request's are `u8`
//!
//! `+0xac` name, `+0xae` description, `+0xb0` identifying name — each a `u16be`
//! whose high byte is zero in every capture, so a `u8` at `+0xad`/`+0xaf`/`+0xb1`
//! reads the same value and cannot be told apart by any observed frame.
//! `fa-1104-B255.bin` is the one that shows the shape: `0004 00ff 0000` for a
//! four-byte name and a **255**-byte description.
//!
//! §7.8 measured the asymmetry directly — a size-consistent `u16be` description
//! in a **1100** was refused while the `u8` form stored 44 characters, and the
//! reply side round-trips 255. Since the request caps at 255, the two readings
//! can never disagree on a value that got in; this writes and reads the `u16be`
//! because that is what the vendor's records are.
//!
//! # What the fifteen bits are
//!
//! Bits 31..17 of each `u32be` mask, and **the bit order is not the menu
//! order** — the in/out operations are paired (§7.8). [`FOLDER_PRIVILEGES`] is
//! that order and is the only place in this workspace that knows it.

use crate::messages::{be16, be32, round4, text, wire_capped};

/// The message types (§7.8).
pub mod op {
    /// 1100 Create Folder Access — the `0xb8` record, id ignored.
    pub const CREATE: u32 = 1100;
    /// 1101 Delete Folder Access — the item's **raw name**, no length prefix.
    pub const DELETE: u32 = 1101;
    /// 1102 Folder Access Deleted — a `u32be` item id.
    pub const DELETED: u32 = 1102;
    /// 1103 Get Folder Access — the item's raw name, as 1101.
    pub const GET: u32 = 1103;
    /// 1104 Folder Access Info — the `0xb8` record.
    pub const INFO: u32 = 1104;
    /// 1105 Set Folder Access — the record plus an identifying name.
    pub const SET: u32 = 1105;
    /// 1106 Get Folder Access List — empty.
    pub const GET_LIST: u32 = 1106;
    /// 1107 Folder Access List — `u32be` count then `0x14`-header records.
    pub const LIST: u32 = 1107;
}

/// The fixed part of a 1100 / 1104 / 1105 record.
pub const RECORD_HEAD: usize = 0xb8;

/// How many per-class masks a record carries.
pub const CLASS_SLOTS: usize = 32;

/// The fifteen §7.8 privileges, **most significant bit first** — index `i` is
/// bit `31 - i`.
///
/// `CONFIRMED` for eleven of them and `LIKELY` for four; §7.8 names which, and
/// the one residual assumption is the ordering *within* the pair {19, 18}.
pub const FOLDER_PRIVILEGES: [&str; 15] = [
    "see_folder",           // 31 — isolated by creating an item with only it
    "see_folder_content",   // 30
    "read_files",           // 29
    "create_files",         // 28
    "create_folders",       // 27
    "move_in",              // 26
    "move_out",             // 25  LIKELY
    "alias_in",             // 24
    "alias_out",            // 23
    "duplicate_in",         // 22
    "duplicate_out",        // 21
    "delete_items",         // 20
    "rename_items",         // 19  LIKELY
    "set_item_attributes",  // 18  LIKELY
    "modify_file_contents", // 17  LIKELY
];

/// All fifteen: `0xfffe0000`, which is what the Administrator class holds in
/// every stock item.
pub const FOLDER_ALL: u32 = 0xfffe_0000;

/// A mask from privilege names. An unknown name contributes nothing.
pub fn folder_privilege_mask(names: &[&str]) -> u32 {
    let mut m = 0u32;
    for n in names {
        if let Some(i) = FOLDER_PRIVILEGES.iter().position(|p| p == n) {
            // Bounded by the array's 15 entries, so `31 - i` cannot underflow.
            m |= 1u32 << (31 - i as u32);
        }
    }
    m
}

/// The inverse of [`folder_privilege_mask`].
pub fn decode_folder_privileges(mask: u32) -> Vec<&'static str> {
    FOLDER_PRIVILEGES
        .iter()
        .enumerate()
        .filter(|(i, _)| mask & (1u32 << (31 - *i as u32)) != 0)
        .map(|(_, n)| *n)
        .collect()
}

/// Is one bit set? Named so a call site reads like the privilege it asks about.
pub fn folder_allows(mask: u32, name: &str) -> bool {
    let bit = folder_privilege_mask(&[name]);
    bit != 0 && mask & bit != 0
}

/// One Folder Access item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FolderAccess {
    /// The number at `+0x04` (1104) or `+0x00` (1107 record).
    ///
    /// **Not a handle** — see this module's header. Carried so a record
    /// round-trips; never keyed on.
    pub id: u32,
    /// §7.8's *linked folder id*, which §6.3 confirms a 401 carries at `+0x30`
    /// and which the vendor client uses as a **direct icon selector**.
    pub folder_id: u32,
    /// Class 0 first.
    pub class_privileges: [u32; CLASS_SLOTS],
    /// The `[Owner]` entry at `+0x8c`.
    pub owner_privileges: u32,
    pub name: String,
    pub description: String,
}

impl Default for FolderAccess {
    fn default() -> Self {
        FolderAccess {
            id: 0,
            folder_id: 0,
            class_privileges: [0; CLASS_SLOTS],
            owner_privileges: 0,
            name: String::new(),
            description: String::new(),
        }
    }
}

impl FolderAccess {
    /// The mask governing one class. A class past the 32 slots gets nothing —
    /// **not** everything, which is the direction a bounds slip must fail in.
    pub fn mask_for_class(&self, class_id: u8) -> u32 {
        self.class_privileges
            .get(class_id as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Set one class's mask, ignoring a class past the slots.
    pub fn set_mask_for_class(&mut self, class_id: u8, mask: u32) {
        if let Some(slot) = self.class_privileges.get_mut(class_id as usize) {
            *slot = mask;
        }
    }
}

/// Build a 1104 Folder Access Info — the record 1100 and 1105 also carry.
///
/// **Padded to 4**, because the vendor pads: `captures/rust21`'s three 1104s
/// are 196, 204 and 284 bytes where `0xb8 + name + description` is 194, 201 and
/// 281. A reader driven by the length fields cannot notice a trailing
/// difference, which is how an implementation comes to omit it.
pub fn build_folder_access_info(it: &FolderAccess) -> Vec<u8> {
    build_record(it, None)
}

/// Build a 1100 Create Folder Access.
///
/// The id is **not** sent: it is the server's handle, and a client that chose
/// its own could collide with an item it cannot see.
pub fn build_create_folder_access(it: &FolderAccess) -> Vec<u8> {
    let mut fresh = it.clone();
    fresh.id = 0;
    build_record(&fresh, None)
}

/// Build an 1105 Set Folder Access: the record plus the **identifying name**,
/// which says which item is being edited.
///
/// Without it the record's own name field would have to be both the identifier
/// and the new value, so nothing could be renamed.
pub fn build_set_folder_access(it: &FolderAccess, identifies: &str) -> Vec<u8> {
    build_record(it, Some(identifies))
}

fn build_record(it: &FolderAccess, identifies: Option<&str>) -> Vec<u8> {
    let name = wire_capped(&it.name, 0xFF);
    let desc = wire_capped(&it.description, 0xFF);
    let ident = identifies.map(|s| wire_capped(s, 0xFF)).unwrap_or_default();
    let mut body = vec![0u8; RECORD_HEAD];
    // `+0x00` stays zero — `??`, and zero in every capture.
    body[0x04..0x08].copy_from_slice(&it.id.to_be_bytes());
    body[0x08..0x0c].copy_from_slice(&it.folder_id.to_be_bytes());
    for (i, mask) in it.class_privileges.iter().enumerate() {
        let off = 0x0c + 4 * i;
        body[off..off + 4].copy_from_slice(&mask.to_be_bytes());
    }
    body[0x8c..0x90].copy_from_slice(&it.owner_privileges.to_be_bytes());
    // **`u16be`, not `u8`** — see the header. `wire_capped` bounds each to
    // 0xFF, so the high byte is always zero and this is byte-identical to
    // writing the low one; it is written as the vendor writes it.
    body[0xac..0xae].copy_from_slice(&(name.len() as u16).to_be_bytes());
    body[0xae..0xb0].copy_from_slice(&(desc.len() as u16).to_be_bytes());
    if !ident.is_empty() {
        body[0xb0..0xb2].copy_from_slice(&(ident.len() as u16).to_be_bytes());
    }
    body.extend_from_slice(&name);
    body.extend_from_slice(&desc);
    body.extend_from_slice(&ident);
    body.resize(round4(body.len()), 0);
    body
}

/// Read a 1100 / 1104 / 1105 record.
pub fn parse_folder_access_info(payload: &[u8]) -> Option<FolderAccess> {
    parse_set_folder_access(payload).map(|(it, _)| it)
}

/// Read an 1105: the record and the identifying name.
///
/// An 1105 with no third string is a client that means *"keep the name"*; the
/// empty identifier is returned as such rather than treated as an error, and it
/// is the caller's business what to do about it.
pub fn parse_set_folder_access(payload: &[u8]) -> Option<(FolderAccess, String)> {
    if payload.len() < RECORD_HEAD {
        return None;
    }
    let nl = be16(payload, 0xac)? as usize;
    let dl = be16(payload, 0xae)? as usize;
    let il = be16(payload, 0xb0)? as usize;
    let a = RECORD_HEAD.checked_add(nl)?;
    let b = a.checked_add(dl)?;
    let c = b.checked_add(il)?;
    if b > payload.len() {
        return None;
    }
    let mut class_privileges = [0u32; CLASS_SLOTS];
    for (i, slot) in class_privileges.iter_mut().enumerate() {
        *slot = be32(payload, 0x0c + 4 * i)?;
    }
    let ident = match payload.get(b..c) {
        Some(bytes) => text(bytes),
        None => String::new(),
    };
    Some((
        FolderAccess {
            // `+0x04`, not `+0x00`. See this module's header.
            id: be32(payload, 0x04)?,
            folder_id: be32(payload, 0x08)?,
            class_privileges,
            owner_privileges: be32(payload, 0x8c)?,
            name: text(payload.get(RECORD_HEAD..a)?),
            description: text(payload.get(a..b)?),
        },
        ident,
    ))
}

/// The fixed part of one 1107 record.
pub const LIST_RECORD_HEAD: usize = 0x14;

/// Build a 1107 Folder Access List.
///
/// **The two string lengths here are `u16be`**, at `+0x10` and `+0x12`, where
/// the 1104's are `u8`s at `+0xad`/`+0xaf`. Same subject, two records, two
/// conventions — §7.8 records both and this is the one place that has to know.
pub fn build_folder_access_list(items: &[FolderAccess]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + items.len() * 0x20);
    out.extend_from_slice(&(items.len().min(u32::MAX as usize) as u32).to_be_bytes());
    for it in items {
        let name = wire_capped(&it.name, 0xFFFF);
        let desc = wire_capped(&it.description, 0xFFFF);
        let mut rec = vec![0u8; LIST_RECORD_HEAD];
        // `+0x00` here, unlike the 1104.
        rec[0x00..0x04].copy_from_slice(&it.id.to_be_bytes());
        rec[0x04..0x08].copy_from_slice(&it.folder_id.to_be_bytes());
        rec[0x10..0x12].copy_from_slice(&(name.len() as u16).to_be_bytes());
        rec[0x12..0x14].copy_from_slice(&(desc.len() as u16).to_be_bytes());
        rec.extend_from_slice(&name);
        rec.extend_from_slice(&desc);
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

/// Read a 1107.
///
/// Only the id, the folder id and the two strings: a list record has no masks,
/// which is why an editor has to follow up with a 1103 per item.
pub fn parse_folder_access_list(payload: &[u8]) -> Option<(u32, Vec<FolderAccess>)> {
    let count = be32(payload, 0)?;
    let mut out = Vec::with_capacity((count as usize).min(16));
    let mut off = 4usize;
    for _ in 0..count {
        let head_end = off.checked_add(LIST_RECORD_HEAD)?;
        if head_end > payload.len() {
            break;
        }
        let nl = be16(payload, off + 0x10)? as usize;
        let dl = be16(payload, off + 0x12)? as usize;
        let a = head_end.checked_add(nl)?;
        let b = a.checked_add(dl)?;
        if b > payload.len() {
            break;
        }
        out.push(FolderAccess {
            id: be32(payload, off)?,
            folder_id: be32(payload, off + 0x04)?,
            class_privileges: [0; CLASS_SLOTS],
            owner_privileges: 0,
            name: text(payload.get(head_end..a)?),
            description: text(payload.get(a..b)?),
        });
        off = round4(b);
    }
    Some((count, out))
}

/// Build a 1102 Folder Access Deleted.
///
/// **This payload is invented.** §7.8's table names the opcode and describes
/// nothing, and no 1102 has been captured. A `u32be` item id is what
/// `impl/kdxsrv` chose and what this reproduces so the two agree; nothing may
/// depend on it, and the number it carries is not a handle anyway (see the
/// header). A client that wants to know what the table looks like afterwards
/// should send a 1106.
pub fn build_folder_access_deleted(item_id: u32) -> [u8; 4] {
    item_id.to_be_bytes()
}

/// Read a 1102.
pub fn parse_folder_access_deleted(payload: &[u8]) -> Option<u32> {
    be32(payload, 0)
}
