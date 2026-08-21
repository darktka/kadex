//! News — newsgroups and the posts in them (protocol.md §7.2, §7.6).
//!
//! A KDX board is two nested lists and nothing more. 605 asks for the groups
//! and 606 answers with one record each; 607 asks for a group's posts by id
//! and 608 answers with one record each, oldest first. 600/604/601 create,
//! reconfigure and delete a group, 611 posts, 612 deletes a post, and 602/603
//! and 609/610 fetch one group or one post on its own.
//!
//! **There is no threading on the wire** (§7.2, `CONFIRMED`). 611 carries a
//! group, a title and a body and nothing else — no parent id, no thread id, no
//! reference to what is being answered. `news-reply-608.bin` was made by
//! posting a message and then a `Re:` answer to it through the real server:
//! the two records differ only in title, timestamp and body, and the words at
//! record `+0x10` and `+0x14` are 0 for the answer exactly as for the original.
//! `Re:` is a client convention. Do not add a parent field to [`NewsMessage`].
//!
//! Both directions live here, as in [`crate::messages`]: the layouts are the
//! same whichever way a record travels — 603 Newsgroup Info *is* the record
//! 600 and 604 send — so the builders a server needs sit next to the parsers a
//! client needs, which is the only thing that keeps the two from drifting.
//!
//! **Everything here is big-endian, without exception**: `u64be` timestamps,
//! `u32be` ids and counts, `u16be` body length, archive size and message
//! count. The little-endian parts of KDX — the §3.2 frame padding's LCG and
//! the key schedule — are inside `kdx-proto` and never reach this module. The
//! two 8-byte access bitmaps are **not** integers: they are byte arrays
//! indexed `byte[id/8] bit (1 << (id%8))`, copied verbatim and never loaded as
//! a `u64`.
//!
//! Timestamps are carried raw, as the `u64be` milliseconds since 1900 the wire
//! holds (§6.3); convert at the display edge with
//! [`crate::messages::kdx_to_unix_ms`].
//!
//! One inherent cost worth stating, since no single field looks oversized: a
//! 64 MiB 608 payload made of minimum-length records is about two million
//! [`NewsMessage`] values with four `String`s each, a few hundred megabytes of
//! heap. The design allows it and the Python does the same; a caller that
//! cares lowers [`Conn::set_max_payload`] on the control connection.

use crate::conn::{Conn, ConnError};
use crate::messages::{be16, be32, be64, round4, text, wire_capped};

// --- constants -------------------------------------------------------------

/// The news message types (protocol.md §1, §7.2, §7.6).
///
/// The names are already in [`crate::messages::type_name`] for display; these
/// are for call sites, mirroring [`crate::messages::op`].
pub mod op {
    /// 600 Create Newsgroup — the §7.6 record with a group id of 0.
    pub const CREATE_NEWSGROUP: u32 = 600;
    /// 601 Delete Newsgroup — `u32be` group id.
    pub const DELETE_NEWSGROUP: u32 = 601;
    /// 602 Get Newsgroup — `u32be` group id; answered with 603.
    pub const GET_NEWSGROUP: u32 = 602;
    /// 603 Newsgroup Info — the §7.6 record.
    pub const NEWSGROUP_INFO: u32 = 603;
    /// 604 Set Newsgroup — the same record with the group id filled in.
    pub const SET_NEWSGROUP: u32 = 604;
    /// 605 Get Newsgroup List — empty payload.
    pub const GET_NEWSGROUP_LIST: u32 = 605;
    /// 606 Newsgroup List — a count, then one record per group.
    pub const NEWSGROUP_LIST: u32 = 606;
    /// 607 Get News Messages — `u32be` group id.
    pub const GET_NEWS_MESSAGES: u32 = 607;
    /// 608 News Messages — a 0x10 header, then one record per post.
    pub const NEWS_MESSAGES: u32 = 608;
    /// 609 Get News Message — group id and 1-based message id.
    pub const GET_NEWS_MESSAGE: u32 = 609;
    /// 610 News Message — one post; shape unverified, see [`super::parse_news_message`].
    pub const NEWS_MESSAGE: u32 = 610;
    /// 611 Post News Message.
    pub const POST_NEWS_MESSAGE: u32 = 611;
    /// 612 Delete News Message.
    pub const DELETE_NEWS_MESSAGE: u32 = 612;
    /// 613 News Message Posted — an acknowledgement, **not** proof the post
    /// landed; see [`super::post_news_message`].
    pub const NEWS_MESSAGE_POSTED: u32 = 613;
    /// 614 News Message Deleted.
    pub const NEWS_MESSAGE_DELETED: u32 = 614;
}

/// The archive size a newly created group gets, in KB (§7.6, "default 50").
///
/// The stock group's own `+0x32` reads `0x0032`, which is what makes the
/// 16-bit reading in [`ARCHIVE_MAX_KB`]'s note decidable.
pub const ARCHIVE_DEFAULT_KB: u16 = 50;

/// The largest archive a server keeps, in KB (§7.6).
///
/// Clamped **client-side** by [`build_newsgroup`], which is why the cap cannot
/// be re-derived by driving a server through this crate or through `impl/kdx`:
/// the client clamps first, so the server never sees the larger value.
/// protocol.md §7.6 cites "a write of 4464 comes back as 1024" as the
/// evidence; that experiment distinguishes nothing, because 70000 was clamped
/// to 1024 before it reached the wire and 4464 is only `70000 & 0xffff`
/// computed for the log line. The conclusion still holds — it rests on the
/// probe's phase 6, where writing the stock group's own `00 01 00 32` reads
/// back `00 00 00 32`.
pub const ARCHIVE_MAX_KB: u16 = 1024;

/// The client's cap on a 611 title, in bytes (§7.2).
pub const TITLE_MAX: usize = 0x80;

/// The client's cap on a 611 body, in bytes (§7.2).
pub const BODY_MAX: usize = 0x4000;

/// The fixed part of the newsgroup record 600 Create, 604 Set and 603
/// Newsgroup Info all share (§7.6).
pub const NEWSGROUP_RECORD_LEN: usize = 0x40;

/// The fixed part of one 606 Newsgroup List record (§7.2).
pub const GROUP_RECORD_HEAD: usize = 0x18;

/// The 608 payload header (§7.2). **0x10 bytes**, not 0x28 — see
/// [`parse_news_messages`].
pub const MESSAGES_HEADER_LEN: usize = 0x10;

/// The fixed part of one 608 record (§7.2).
pub const MESSAGE_RECORD_HEAD: usize = 0x20;

/// The fixed part of a 611 request; the vendor's handler at `0x0805d758`
/// refuses anything shorter (§7.2).
pub const POST_REQUEST_HEAD: usize = 0x10;

/// The word at 608 header `+0x04`: 7 in every capture, and a constant rather
/// than a count — see [`parse_news_messages`].
pub const MESSAGES_HEADER_WORD: u32 = 7;

/// The word at 608 record `+0x08`: 1 in all nine captured records.
pub const MESSAGE_FLAG: u32 = 1;

/// An access bitmap is 8 bytes, one bit per account class (§7.6).
pub const ACCESS_MASK_LEN: usize = 8;

/// The stock read bitmap: every account class may read (§7.6).
pub const READ_ALL: [u8; ACCESS_MASK_LEN] = [0xff; ACCESS_MASK_LEN];

/// The stock post bitmap: class 0 — Administrator — only (§7.6).
///
/// Byte 0 bit `0x01` is class 0. This is why a well-formed post to a fresh
/// server's `General News` from any other class is acknowledged and dropped;
/// see [`post_news_message`].
pub const POST_ADMIN_ONLY: [u8; ACCESS_MASK_LEN] = [0x01, 0, 0, 0, 0, 0, 0, 0];

/// The one group a fresh server has, `General News` (§7.2).
///
/// Every other group id comes from a 606 record. Ids are assigned by the
/// server and there is no pattern to count on, exactly as with chat ids.
pub const STOCK_GROUP_ID: u32 = 1;

// --- types -----------------------------------------------------------------

/// One 606 Newsgroup List record: the group that 601, 602, 607 and 611 address
/// by [`group_id`](Newsgroup::group_id).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Newsgroup {
    /// Record `+0x08`. **Not** the record's index: a group keeps its id across
    /// creates and deletes.
    pub group_id: u32,
    /// Record `+0x00`, milliseconds since 1900 (§6.3).
    pub timestamp: u64,
    /// Record `+0x10`, the server's own post count for the group.
    ///
    /// Advisory. protocol.md does not document this field at all, and a
    /// `u32be` at the unaligned `+0x0e` fits every capture equally well — the
    /// two readings only diverge above 65535 posts in one group. The
    /// authoritative count is 608's.
    pub messages: u16,
    /// Record `+0x18`, `u8` length at `+0x16`.
    pub name: String,
    /// Follows the name with no separator, `u8` length at `+0x17` — which is
    /// **not** a pad byte; see [`parse_newsgroup_record`].
    pub description: String,
}

/// The result of walking a 606 payload.
#[derive(Clone, Debug, Default)]
pub struct NewsgroupList {
    /// The `u32be` the payload declares. Attacker-controlled and never used to
    /// size anything; compare it against `groups.len()` and no more.
    pub count: u32,
    pub groups: Vec<Newsgroup>,
    /// How far the walk got. `impl/public_readonly_check.py` uses exactly this
    /// to call a walk EXACT or MISALIGNED against a live public server, and
    /// that check is what caught the missing description length.
    pub consumed: usize,
    /// Set when the walk did not land exactly on the end of the payload, or
    /// when the declared count and the records read disagree.
    pub desync: Option<String>,
}

/// The 0x40-byte newsgroup record: 603 Newsgroup Info inbound, 600 Create and
/// 604 Set outbound (§7.6, `CONFIRMED`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewsgroupInfo {
    /// `+0x00`; 0 in a 600 Create.
    pub group_id: u32,
    /// `+0x10`, `u64be` milliseconds since 1900 (§6.3).
    ///
    /// Undocumented in protocol.md and not exposed by the Python either, but a
    /// real 603 carries it: a server's stock group reads
    /// `00 00 03 a2 72 a9 1f 92`, the same magnitude as the 606 timestamps. It
    /// is zero on a group created by this client because we send zeros there
    /// and the server keeps them. Read-only, therefore: see
    /// [`build_newsgroup`].
    pub timestamp: u64,
    /// `+0x18`, per account class; see [`mask_classes`].
    pub read_mask: [u8; ACCESS_MASK_LEN],
    /// `+0x20`, per account class.
    pub post_mask: [u8; ACCESS_MASK_LEN],
    /// `+0x30`. A stock group holds 1; a value a client writes is discarded
    /// and reads back as 0. Exposed rather than enforced — a peer that
    /// disagrees should be visible.
    pub unknown_30: u16,
    /// `+0x32`, in KB, raw as received. May exceed [`ARCHIVE_MAX_KB`]: the
    /// clamp belongs on the way out, not on the way in.
    pub archive_kb: u16,
    /// `+0x40`, `u8` length at `+0x3c`.
    pub name: String,
    /// Follows the name, `u8` length at `+0x3d`.
    pub description: String,
}

/// What 600 Create and 604 Set send.
///
/// [`Default`] reproduces the Python's default kwargs exactly, so
/// `NewsgroupSpec { name, ..Default::default() }` is `build_create_newsgroup`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewsgroupSpec {
    /// 0 creates; anything else edits that group.
    pub group_id: u32,
    pub name: String,
    pub description: String,
    /// **`u32`, not `u16`**, and clamped to [`ARCHIVE_MAX_KB`] by
    /// [`build_newsgroup`]. The Python's `max(0, min(int(archive_kb), 1024))`
    /// takes any integer, so passing 70000 has to put 1024 on the wire; a
    /// `u16` field would make a caller's cast produce 4464 instead and quietly
    /// change what is sent.
    pub archive_kb: u32,
    pub read_mask: [u8; ACCESS_MASK_LEN],
    pub post_mask: [u8; ACCESS_MASK_LEN],
    /// Always 0 from us. The server clears it anyway.
    pub unknown_30: u16,
}

/// **Not derived.** A derived `Default` gives an archive of 0 and two empty
/// bitmaps, which is a group nobody may read and that keeps nothing — the
/// Python's defaults are the stock ones and so are these: 50 KB, everyone
/// reads, class 0 posts.
impl Default for NewsgroupSpec {
    fn default() -> Self {
        Self {
            group_id: 0,
            name: String::new(),
            description: String::new(),
            archive_kb: ARCHIVE_DEFAULT_KB as u32,
            read_mask: READ_ALL,
            post_mask: POST_ADMIN_ONLY,
            unknown_30: 0,
        }
    }
}

/// One 608 record — one post.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewsMessage {
    /// `+0x0c`, 1-based **within its group**.
    ///
    /// Ids are never reused after a delete, or a stale client's 609 would
    /// fetch the wrong post (`impl/kdxsrv/news.py`). Take an id from a 608
    /// record; never count.
    pub id: u32,
    /// `+0x00`, milliseconds since 1900 (§6.3).
    pub timestamp: u64,
    /// `+0x08`, 1 in every capture. Kept so that a peer which disagrees is
    /// visible rather than silently ignored.
    pub flag: u32,
    /// The poster's **display name**, `u8` length at `+0x1c`.
    ///
    /// Not an application name. `impl/news_reply_probe.py` set the identity
    /// "probe" on the account "admin" and the record carries "probe", "admin";
    /// the earlier capture reads "News", "admin" only because that probe's
    /// identity was "News", which is what made an app-name reading look
    /// plausible. The server's own Welcome post is "KDX"/"KDX".
    pub from: String,
    /// The poster's account **login**, `u8` length at `+0x1d`.
    pub login: String,
    /// `u8` length at `+0x1e`.
    pub title: String,
    /// `u16be` length at `+0x18` — the trap; see [`parse_news_message_record`].
    pub body: String,
}

/// The result of walking a 608 payload.
#[derive(Clone, Debug, Default)]
pub struct NewsMessages {
    /// Header `+0x00`.
    pub group_id: u32,
    /// Header `+0x04`: [`MESSAGES_HEADER_WORD`] in every capture. Diagnostic
    /// only — it is emphatically not the count.
    pub header_word: u32,
    /// Header `+0x0c`. The count.
    pub count: u32,
    /// Oldest first, which is the order they were posted in. `impl/kdx_gui.py`
    /// re-sorts newest-first for display; that is a UI decision, not a wire
    /// fact.
    pub messages: Vec<NewsMessage>,
    pub consumed: usize,
    pub desync: Option<String>,
}

/// A decoded 611 Post News Message, for the server direction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PostRequest {
    pub group_id: u32,
    pub title: String,
    pub body: String,
}

// --- access masks (§7.6) ---------------------------------------------------

/// An 8-byte access bitmap from account class ids: byte `id / 8`, bit
/// `1 << (id % 8)`, so class 0 — Administrator — is byte 0 bit `0x01`.
///
/// Ids of 64 and up are ignored rather than refused, as in the Python: the
/// bitmap has nowhere to put them and a class list is not a place to fail.
pub fn class_mask(class_ids: &[u8]) -> [u8; ACCESS_MASK_LEN] {
    let mut mask = [0u8; ACCESS_MASK_LEN];
    for &cid in class_ids {
        let cid = cid as usize;
        if cid < 8 * ACCESS_MASK_LEN {
            mask[cid / 8] |= 1 << (cid % 8);
        }
    }
    mask
}

/// The class ids an 8-byte bitmap allows — the inverse of [`class_mask`].
pub fn mask_classes(mask: &[u8; ACCESS_MASK_LEN]) -> Vec<u8> {
    (0u8..(8 * ACCESS_MASK_LEN) as u8)
        .filter(|&cid| mask[(cid / 8) as usize] & (1 << (cid % 8)) != 0)
        .collect()
}

// --- 606 Newsgroup List (§7.2) ---------------------------------------------

/// One 606 record at `off`, with the padded stride the walk advances by.
///
/// | `+0x00` | `u64be` | timestamp, ms since 1900 (§6.3) |
/// | `+0x08` | `u32be` | group id — what 601/602/607/611 take |
/// | `+0x0c` | `u32be` | 0 in every captured record |
/// | `+0x10` | `u16be` | messages in the group |
/// | `+0x12` | 4 | 0 in every captured record |
/// | `+0x16` | `u8` | name length |
/// | `+0x17` | `u8` | **description** length |
/// | `+0x18` | | the name, then the description, no separator |
///
/// Stride `round4(0x18 + name + description)`.
///
/// **`+0x17` is the description length and not a pad byte.** protocol.md §7.2
/// and §7.6 both say pad, and both are wrong; this is the one place where the
/// standing "protocol.md wins" rule does not apply, because the captures
/// settle it. The only group on a fresh server, `General News`, has an empty
/// description, so the short stride `round4(0x18 + name)` happened to be right
/// for the single record anyone had. Against `preterhuman/news-606.bin` the
/// second record's name comes out garbage: record 1 there is `nl=0x0c,
/// dl=0x07` with "Yeah..." after "General News", and only the
/// description-aware stride (43→44, 89→92, 62→64, 68) lands on 272 of 272
/// bytes.
///
/// `None` if the 0x18 header or the declared strings overrun the payload. The
/// Python's slicing clamps instead, returning a short string and then
/// advancing by the *declared* stride — the record is half-read and the walk
/// jumps past the end with nothing to show for it.
pub fn parse_newsgroup_record(payload: &[u8], off: usize) -> Option<(Newsgroup, usize)> {
    let head_end = off.checked_add(GROUP_RECORD_HEAD)?;
    if head_end > payload.len() {
        return None;
    }
    // Every offset below is inside the header, which is now known to fit.
    let name_len = *payload.get(off + 0x16)? as usize;
    let desc_len = *payload.get(off + 0x17)? as usize;

    // Bounded by two u8s, so the sum cannot overflow a usize.
    let declared = GROUP_RECORD_HEAD + name_len + desc_len;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let name = text(payload.get(head_end..head_end + name_len)?);
    let description = text(payload.get(head_end + name_len..end)?);

    let group = Newsgroup {
        group_id: be32(payload, off + 0x08)?,
        timestamp: be64(payload, off)?,
        messages: be16(payload, off + 0x10)?,
        name,
        description,
    };
    Some((group, round4(declared)))
}

/// 606 Newsgroup List: a `u32be` count at `+0x00`, then the records back to
/// back from `+0x04`.
///
/// The count is attacker-controlled and is never used to size an allocation:
/// the loop stops at the first record that does not fit, so the payload bounds
/// the work. A disagreement between the count and the records read is reported
/// through [`NewsgroupList::desync`] and nowhere else.
///
/// The walk checks itself against the one objective thing available — whether
/// it lands exactly on the end of the payload. As in
/// [`crate::messages::parse_user_list`], **do not add a content heuristic**:
/// a guess about what a name should look like cannot tell a bad walk from an
/// unusual name, and one such guess has already raised a false alarm on a real
/// server.
pub fn parse_newsgroup_list(payload: &[u8]) -> NewsgroupList {
    let Some(count) = be32(payload, 0) else {
        // A list with no groups is four zero bytes, so anything shorter is
        // broken rather than empty. The Python's be32 would return 0 here and
        // then report 4 bytes consumed out of 0 or 1.
        return NewsgroupList {
            desync: Some(format!(
                "{}-byte payload is too short for the u32be group count",
                payload.len()
            )),
            ..Default::default()
        };
    };
    let mut groups = Vec::new();
    let mut off = 4usize;
    let mut desync = None;
    for _ in 0..count {
        // Saturating rather than `off + HEAD`: the stride's rounding can carry
        // `off` up to three bytes past the end of the payload.
        if payload.len().saturating_sub(off) < GROUP_RECORD_HEAD {
            break;
        }
        match parse_newsgroup_record(payload, off) {
            // The stride cannot be 0 — the minimum is 0x18 — but a future edit
            // must not be able to turn this walk into a hang.
            Some((group, size)) if size > 0 => {
                groups.push(group);
                off += size;
            }
            _ => {
                desync = Some(format!(
                    "the group record at offset {} declares more than the {} bytes of payload \
                     that remain - the record stride is wrong for this server",
                    off,
                    payload.len().saturating_sub(off)
                ));
                break;
            }
        }
    }
    if desync.is_none() && off != payload.len() {
        desync = Some(format!(
            "walk consumed {} of {} bytes - the record stride is wrong for this server",
            off,
            payload.len()
        ));
    }
    if desync.is_none() && u64::from(count) != groups.len() as u64 {
        desync = Some(format!(
            "the payload declares {} groups and holds {}",
            count,
            groups.len()
        ));
    }
    NewsgroupList {
        count,
        groups,
        consumed: off,
        desync,
    }
}

/// 606, for a server: the count, then one padded record per group.
pub fn build_newsgroup_list(groups: &[Newsgroup]) -> Vec<u8> {
    let mut out = Vec::new();
    // The count a reader sizes its walk by has to be the records actually
    // written, not what a caller believes it passed.
    out.extend_from_slice(&(groups.len() as u32).to_be_bytes());
    for g in groups {
        let name = wire_capped(&g.name, 255);
        let desc = wire_capped(&g.description, 255);
        let mut rec = vec![0u8; GROUP_RECORD_HEAD];
        rec[0x00..0x08].copy_from_slice(&g.timestamp.to_be_bytes());
        rec[0x08..0x0c].copy_from_slice(&g.group_id.to_be_bytes());
        rec[0x10..0x12].copy_from_slice(&g.messages.to_be_bytes());
        rec[0x16] = name.len() as u8;
        rec[0x17] = desc.len() as u8;
        rec.extend_from_slice(&name);
        rec.extend_from_slice(&desc);
        // 606 and 608 records are padded; the §7.6 newsgroup record is not.
        // The asymmetry is real — see build_newsgroup.
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

// --- 603 / 600 / 604, the newsgroup record (§7.6) --------------------------

/// 603 Newsgroup Info — the 0x40-byte record 600 Create and 604 Set also send
/// (§7.6, `CONFIRMED`).
///
/// | `+0x00` | `u32be` | group id (0 when creating) |
/// | `+0x10` | `u64be` | timestamp, undocumented; see [`NewsgroupInfo::timestamp`] |
/// | `+0x18` | 8 | read-access bitmap |
/// | `+0x20` | 8 | post-access bitmap |
/// | `+0x30` | `u16be` | unknown; write-discarded |
/// | `+0x32` | `u16be` | archive size in KB |
/// | `+0x3c` | `u8` | name length |
/// | `+0x3d` | `u8` | description length |
/// | `+0x40` | | name, then description |
///
/// **The archive size is 16 bits at `+0x32`, not 32 at `+0x30`.** Both
/// readings agree on anything a client writes, because the high half is then
/// zero. They disagree on the stock group's own `00 01 00 32`: as a `u32be`
/// that is 65586, as a `u16be` at `+0x32` it is 50, the documented default.
/// `impl/newsgroup_probe.py` phase 6 writes exactly those four bytes and the
/// server stores 50, clearing `+0x30` to zero.
///
/// `None` below 0x40 bytes or if the two declared strings overrun. Note that
/// `impl/kdxsrv` sends 603 in the **606 list shape**, 36 bytes for a fresh
/// group, which this refuses — that server is wrong (protocol.md, the live
/// capture and `impl/kdx` all agree on the 0x40 record) and must not be used
/// to "fix" this parser.
pub fn parse_newsgroup_info(payload: &[u8]) -> Option<NewsgroupInfo> {
    if payload.len() < NEWSGROUP_RECORD_LEN {
        return None;
    }
    let name_len = *payload.get(0x3c)? as usize;
    let desc_len = *payload.get(0x3d)? as usize;
    // Two u8s on top of a constant: no overflow, and the payload is already
    // known to hold the fixed part.
    let end = NEWSGROUP_RECORD_LEN + name_len + desc_len;
    if end > payload.len() {
        return None;
    }
    let name_end = NEWSGROUP_RECORD_LEN + name_len;

    let mut read_mask = [0u8; ACCESS_MASK_LEN];
    let mut post_mask = [0u8; ACCESS_MASK_LEN];
    // Copied verbatim: these are bit arrays, not integers, and loading either
    // as a u64 would make class 0 depend on the host's byte order.
    read_mask.copy_from_slice(payload.get(0x18..0x18 + ACCESS_MASK_LEN)?);
    post_mask.copy_from_slice(payload.get(0x20..0x20 + ACCESS_MASK_LEN)?);

    Some(NewsgroupInfo {
        group_id: be32(payload, 0x00)?,
        timestamp: be64(payload, 0x10)?,
        read_mask,
        post_mask,
        unknown_30: be16(payload, 0x30)?,
        archive_kb: be16(payload, 0x32)?,
        name: text(payload.get(NEWSGROUP_RECORD_LEN..name_end)?),
        description: text(payload.get(name_end..end)?),
    })
}

/// The 0x40-byte newsgroup record plus the name and description, **unpadded**.
///
/// The payload of 600 Create (group id 0) and 604 Set (group id filled in).
///
/// Not padded, and that is not an oversight: `newsgroup-probe.log` phase 4
/// sent `0x40 + 19 + 19 = 102` bytes and the rename took effect. It is the
/// opposite of 1100 Create Folder Access (§7.8), which requires an exactly
/// `round4` length. Do not "helpfully" pad here.
///
/// `+0x10` is left zero. A real 603 carries a timestamp there, but the Python
/// sends zeros and the server keeps them, so a client has nothing to say in
/// that field and sending a guess would be a change no capture supports.
///
/// The archive size is clamped to [`ARCHIVE_MAX_KB`] **before** it reaches the
/// wire, as the Python's `max(0, min(int(archive_kb), 1024))` does: 70000 has
/// to go out as 1024, not as `70000 & 0xffff`.
pub fn build_newsgroup(spec: &NewsgroupSpec) -> Vec<u8> {
    let name = wire_capped(&spec.name, 255);
    let desc = wire_capped(&spec.description, 255);
    let mut body = vec![0u8; NEWSGROUP_RECORD_LEN];
    body[0x00..0x04].copy_from_slice(&spec.group_id.to_be_bytes());
    body[0x18..0x20].copy_from_slice(&spec.read_mask);
    body[0x20..0x28].copy_from_slice(&spec.post_mask);
    body[0x30..0x32].copy_from_slice(&spec.unknown_30.to_be_bytes());
    let archive = spec.archive_kb.min(ARCHIVE_MAX_KB as u32) as u16;
    body[0x32..0x34].copy_from_slice(&archive.to_be_bytes());
    body[0x3c] = name.len() as u8;
    body[0x3d] = desc.len() as u8;
    body.extend_from_slice(&name);
    body.extend_from_slice(&desc);
    body
}

/// 600 Create Newsgroup with the stock defaults — 50 KB archived, everyone
/// reads, class 0 posts. The Python's `build_create_newsgroup(name, desc)`.
pub fn build_create_newsgroup(name: &str, description: &str) -> Vec<u8> {
    build_newsgroup(&NewsgroupSpec {
        name: name.to_owned(),
        description: description.to_owned(),
        ..Default::default()
    })
}

/// 604 Set Newsgroup — the client's *Edit Newsgroup* — with the same defaults
/// and the group id filled in.
///
/// A 604 replaces the whole record, so this resets the archive size and both
/// bitmaps to the stock defaults. A caller editing a group that has been
/// configured should build a [`NewsgroupSpec`] from the group's own 603
/// instead.
pub fn build_set_newsgroup(group_id: u32, name: &str, description: &str) -> Vec<u8> {
    build_newsgroup(&NewsgroupSpec {
        group_id,
        name: name.to_owned(),
        description: description.to_owned(),
        ..Default::default()
    })
}

/// 603, for a server: the **0x40-byte record**, not the 606 list shape.
///
/// `impl/kdxsrv/records.py:newsgroup_info` builds the 606 list record here — a
/// 0x18 header with the id at `+0x08` — and is wrong: protocol.md §7.6, the
/// live 603 capture and `impl/kdx/messages.py` all say 603 is this record. The
/// visible consequence today is that a fresh group's 603 from `kdxsrv` is 36
/// bytes, [`parse_newsgroup_info`] refuses it, and the GUI's Edit Newsgroup
/// window comes up empty. **A Rust client tested only against `impl/kdxsrv`
/// will therefore look broken here; do not "fix" it to match that server.**
///
/// The fields go out as they are held, with no clamp. The clamp is the
/// client's, on its way out through [`build_newsgroup`]; a server reporting a
/// value it stored should report what it stored, and a server that will not
/// keep an absurd archive size should refuse it at storage time rather than
/// silently describe itself inaccurately.
pub fn build_newsgroup_info(info: &NewsgroupInfo) -> Vec<u8> {
    let name = wire_capped(&info.name, 255);
    let desc = wire_capped(&info.description, 255);
    let mut body = vec![0u8; NEWSGROUP_RECORD_LEN];
    body[0x00..0x04].copy_from_slice(&info.group_id.to_be_bytes());
    body[0x10..0x18].copy_from_slice(&info.timestamp.to_be_bytes());
    body[0x18..0x20].copy_from_slice(&info.read_mask);
    body[0x20..0x28].copy_from_slice(&info.post_mask);
    body[0x30..0x32].copy_from_slice(&info.unknown_30.to_be_bytes());
    body[0x32..0x34].copy_from_slice(&info.archive_kb.to_be_bytes());
    body[0x3c] = name.len() as u8;
    body[0x3d] = desc.len() as u8;
    body.extend_from_slice(&name);
    body.extend_from_slice(&desc);
    body
}

// --- 608 News Messages (§7.2) ----------------------------------------------

/// One 608 record at `off`, with the padded stride.
///
/// | `+0x00` | `u64be` | timestamp (§6.3) |
/// | `+0x08` | `u32be` | 1 in every capture |
/// | `+0x0c` | `u32be` | message id, 1-based within the group |
/// | `+0x10` | `u32be` | 0 — proven **not** a parent id |
/// | `+0x14` | `u32be` | 0 — ditto |
/// | `+0x18` | `u16be` | body length |
/// | `+0x1c` | `u8` | poster display-name length |
/// | `+0x1d` | `u8` | poster login length |
/// | `+0x1e` | `u8` | title length |
/// | `+0x20` | | display name, login, title, **then the body** |
///
/// Stride `round4(0x20 + name + login + title + body)`. Verified against three
/// captures with per-record pads of 3, 3, 1 / 3, 2, 3 / 3, 3, **0** — the last
/// shows the pad is `round4` and not "at least one byte".
///
/// **The body length is a `u16be` at `+0x18` and never a `u8` at `+0x19`.**
/// A 408-byte post read as a `u8` gives 152 (`408 & 0xff`), so the body is
/// truncated *and* the stride is 256 bytes short, and every later record in
/// the payload is then read from the middle of this one's body. Both readings
/// agree while bodies stay under 256 bytes, which every early test post was —
/// the bug hid for days behind two readings that agreed.
/// `captures/news-608-long.bin` exists precisely to pin this down: its record
/// 2 has a 408-byte body and record 3 must still come out as "After Long".
pub fn parse_news_message_record(payload: &[u8], off: usize) -> Option<(NewsMessage, usize)> {
    let head_end = off.checked_add(MESSAGE_RECORD_HEAD)?;
    if head_end > payload.len() {
        return None;
    }
    // Inside the header, which is now known to fit.
    let body_len = be16(payload, off + 0x18)? as usize;
    let name_len = *payload.get(off + 0x1c)? as usize;
    let login_len = *payload.get(off + 0x1d)? as usize;
    let title_len = *payload.get(off + 0x1e)? as usize;

    // 0x20 + 3*255 + 65535 is about 66 KB: three u8s and a u16 cannot overflow
    // a usize. `off` can, so it is the one that is checked.
    let declared = MESSAGE_RECORD_HEAD + name_len + login_len + title_len + body_len;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let mut p = head_end;
    let from = text(payload.get(p..p + name_len)?);
    p += name_len;
    let login = text(payload.get(p..p + login_len)?);
    p += login_len;
    let title = text(payload.get(p..p + title_len)?);
    p += title_len;
    let body = text(payload.get(p..end)?);
    debug_assert_eq!(p + body_len, end);

    let message = NewsMessage {
        id: be32(payload, off + 0x0c)?,
        timestamp: be64(payload, off)?,
        flag: be32(payload, off + 0x08)?,
        from,
        login,
        title,
        body,
    };
    Some((message, round4(declared)))
}

/// 608 News Messages: a 0x10-byte payload header, then one uniform record per
/// message, oldest first.
///
/// | header `+0x00` | `u32be` | newsgroup id |
/// | header `+0x04` | `u32be` | 7 — a constant, **not** a count |
/// | header `+0x08` | `u32be` | 0 |
/// | header `+0x0c` | `u32be` | message count |
///
/// **The header is 0x10 bytes and there is exactly one record shape.** An
/// earlier draft read it as 0x28, which consumes the first record's timestamp,
/// flag and id and shifts every remaining field of that record by exactly 0x18
/// (`+0x18`→`+0x00`, `+0x1c`→`+0x04`, `+0x20`→`+0x08`) — which is what made
/// the stock Welcome post look like a second, "laxer" structure needing a
/// content-sniffing plausibility fallback. It is an ordinary record: message
/// id 1, poster "KDX"/"KDX", a 2092-byte body. **Do not add a second shape or
/// a sniffing fallback.**
///
/// **The count is at `+0x0c`, not `+0x04`.** Reading `+0x04` yields 7 messages
/// on a group with 3 and walks off the end of the payload.
///
/// As with 606, the count sizes nothing: the payload bounds the work and a
/// disagreement is reported through [`NewsMessages::desync`].
pub fn parse_news_messages(payload: &[u8]) -> NewsMessages {
    if payload.len() < MESSAGES_HEADER_LEN {
        return NewsMessages {
            desync: Some(format!(
                "{}-byte payload is shorter than the {}-byte 608 header",
                payload.len(),
                MESSAGES_HEADER_LEN
            )),
            ..Default::default()
        };
    }
    // The header is known to fit, so none of these three can be None.
    let group_id = be32(payload, 0x00).unwrap_or(0);
    let header_word = be32(payload, 0x04).unwrap_or(0);
    let count = be32(payload, 0x0c).unwrap_or(0);

    let mut messages = Vec::new();
    let mut off = MESSAGES_HEADER_LEN;
    let mut desync = None;
    for _ in 0..count {
        if payload.len().saturating_sub(off) < MESSAGE_RECORD_HEAD {
            break;
        }
        match parse_news_message_record(payload, off) {
            // The minimum stride is 0x20, so this can never be 0; asserting it
            // anyway keeps a future edit from introducing a hang.
            Some((message, size)) if size > 0 => {
                messages.push(message);
                off += size;
            }
            _ => {
                desync = Some(format!(
                    "the message record at offset {} declares more than the {} bytes of payload \
                     that remain - the record stride is wrong for this server",
                    off,
                    payload.len().saturating_sub(off)
                ));
                break;
            }
        }
    }
    if desync.is_none() && off != payload.len() {
        desync = Some(format!(
            "walk consumed {} of {} bytes - the record stride is wrong for this server",
            off,
            payload.len()
        ));
    }
    if desync.is_none() && u64::from(count) != messages.len() as u64 {
        desync = Some(format!(
            "the payload declares {} messages and holds {}",
            count,
            messages.len()
        ));
    }
    NewsMessages {
        group_id,
        header_word,
        count,
        messages,
        consumed: off,
        desync,
    }
}

/// 610 News Message: the 608 shape carrying one record; returns that record.
///
/// **Unverified against the vendor.** No 610 from a real server appears in any
/// capture in this repository, and §7.6 documents only the request. This is
/// what `impl/kdx/events.py` assumes (it parses 610 with the 608 parser) and
/// what `impl/kdxsrv/records.py` builds (a one-record 608), and it is the only
/// evidence there is. A peer that sends something else will produce a desync
/// here rather than a plausible-looking record — a headerless variant is not
/// guessed at, because guessing is how the 0x28-header reading above happened.
///
/// `None` if the payload does not hold a whole record. A caller that wants to
/// see *why* should call [`parse_news_messages`] and read its `desync`.
pub fn parse_news_message(payload: &[u8]) -> Option<NewsMessage> {
    parse_news_messages(payload).messages.into_iter().next()
}

/// 608, for a server: the header, then one padded record per message.
///
/// The body length goes out as a `u16be`; writing only its low byte truncates
/// any post over 255 bytes and desynchronises the reader, which is the same
/// trap [`parse_news_message_record`] carries from the other side.
pub fn build_news_messages(group_id: u32, msgs: &[NewsMessage]) -> Vec<u8> {
    let mut out = vec![0u8; MESSAGES_HEADER_LEN];
    out[0x00..0x04].copy_from_slice(&group_id.to_be_bytes());
    out[0x04..0x08].copy_from_slice(&MESSAGES_HEADER_WORD.to_be_bytes());
    out[0x0c..0x10].copy_from_slice(&(msgs.len() as u32).to_be_bytes());
    for m in msgs {
        let from = wire_capped(&m.from, 255);
        let login = wire_capped(&m.login, 255);
        let title = wire_capped(&m.title, 255);
        // The length field is 16 bits, so this is the largest body that can be
        // described; the vendor's own cap on a post is BODY_MAX, enforced by
        // the poster rather than here.
        let body = wire_capped(&m.body, 0xffff);
        let mut rec = vec![0u8; MESSAGE_RECORD_HEAD];
        rec[0x00..0x08].copy_from_slice(&m.timestamp.to_be_bytes());
        rec[0x08..0x0c].copy_from_slice(&MESSAGE_FLAG.to_be_bytes());
        rec[0x0c..0x10].copy_from_slice(&m.id.to_be_bytes());
        rec[0x18..0x1a].copy_from_slice(&(body.len() as u16).to_be_bytes());
        rec[0x1c] = from.len() as u8;
        rec[0x1d] = login.len() as u8;
        rec[0x1e] = title.len() as u8;
        rec.extend_from_slice(&from);
        rec.extend_from_slice(&login);
        rec.extend_from_slice(&title);
        rec.extend_from_slice(&body);
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

/// 610, for a server: one message in the 608 shape. See
/// [`parse_news_message`] for how firm that shape is.
pub fn build_news_message(group_id: u32, msg: &NewsMessage) -> Vec<u8> {
    build_news_messages(group_id, std::slice::from_ref(msg))
}

// --- 611 Post News Message (§7.2) ------------------------------------------

/// 611 Post News Message.
///
/// | `+0x00` | `u32be` | newsgroup id |
/// | `+0x04` | 8 | zero |
/// | `+0x0c` | `u16be` | body length |
/// | `+0x0e` | `u8` | title length |
/// | `+0x10` | | the title, then the body |
///
/// Its own layout, **not** the 608 record's, and not padded. The title is
/// capped at [`TITLE_MAX`] bytes and the body at [`BODY_MAX`], both by byte
/// and not by character, as the vendor does.
///
/// There is no builder for this in `impl/kdx/messages.py` — the Python
/// assembles it inline in `client.py`, which is why it has never had a unit
/// test and is invisible to `gen_net_vectors.py`.
pub fn build_post_news(group_id: u32, title: &str, body: &str) -> Vec<u8> {
    let t = wire_capped(title, TITLE_MAX);
    let b = wire_capped(body, BODY_MAX);
    let mut out = vec![0u8; POST_REQUEST_HEAD];
    out[0x00..0x04].copy_from_slice(&group_id.to_be_bytes());
    // Both casts are safe by the caps just applied: BODY_MAX fits a u16 and
    // TITLE_MAX a u8.
    out[0x0c..0x0e].copy_from_slice(&(b.len() as u16).to_be_bytes());
    out[0x0e] = t.len() as u8;
    out.extend_from_slice(&t);
    out.extend_from_slice(&b);
    out
}

/// 611, for a server: the group, the title and the body.
///
/// `None` below [`POST_REQUEST_HEAD`] bytes — which is what the vendor's own
/// handler at `0x0805d758` requires — or on a declared length that overruns
/// the payload. A server built on this must additionally enforce the
/// [`TITLE_MAX`] / [`BODY_MAX`] caps and its own post ACL before storing
/// anything: the caps here are the *client's*, and a peer is not obliged to
/// have applied them.
pub fn parse_post_news(payload: &[u8]) -> Option<PostRequest> {
    if payload.len() < POST_REQUEST_HEAD {
        return None;
    }
    let body_len = be16(payload, 0x0c)? as usize;
    let title_len = *payload.get(0x0e)? as usize;
    let title_end = POST_REQUEST_HEAD + title_len;
    let end = title_end + body_len;
    if end > payload.len() {
        return None;
    }
    Some(PostRequest {
        group_id: be32(payload, 0x00)?,
        title: text(payload.get(POST_REQUEST_HEAD..title_end)?),
        body: text(payload.get(title_end..end)?),
    })
}

// --- the small requests and replies (§7.2, §7.6) ---------------------------

/// 605 Get Newsgroup List takes an empty payload.
pub const GET_NEWSGROUP_LIST_PAYLOAD: &[u8] = &[];

/// 602 Get Newsgroup: the group id.
pub fn build_get_newsgroup(group_id: u32) -> [u8; 4] {
    group_id.to_be_bytes()
}

/// 601 Delete Newsgroup: the group id.
pub fn build_delete_newsgroup(group_id: u32) -> [u8; 4] {
    group_id.to_be_bytes()
}

/// 607 Get News Messages: the group id.
pub fn build_get_news_messages(group_id: u32) -> [u8; 4] {
    group_id.to_be_bytes()
}

/// Two `u32be` in eight bytes — the shape 609 and 612 share.
fn two_ids(a: u32, b: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&a.to_be_bytes());
    out[4..8].copy_from_slice(&b.to_be_bytes());
    out
}

/// 609 Get News Message: the group id and the 1-based message id.
pub fn build_get_news_message(group_id: u32, message_id: u32) -> [u8; 8] {
    two_ids(group_id, message_id)
}

/// 612 Delete News Message: the group id and the message id.
pub fn build_delete_news_message(group_id: u32, message_id: u32) -> [u8; 8] {
    two_ids(group_id, message_id)
}

/// 613 News Message Posted: the group id `impl/kdxsrv` sends.
///
/// **The vendor's payload is unrecovered** — no 613 from a real server has
/// been captured, so this shape comes from our own Python server alone.
/// Callers must not require it: treat 613 as a bare acknowledgement and read
/// the id only if it is there.
pub fn parse_news_posted(payload: &[u8]) -> Option<u32> {
    be32(payload, 0)
}

/// 614 News Message Deleted: `(group id, message id)`. Unrecovered from the
/// vendor in the same way as [`parse_news_posted`].
pub fn parse_news_deleted(payload: &[u8]) -> Option<(u32, u32)> {
    Some((be32(payload, 0)?, be32(payload, 4)?))
}

/// 613, for a server.
pub fn build_news_posted(group_id: u32) -> [u8; 4] {
    group_id.to_be_bytes()
}

/// 614, for a server.
pub fn build_news_deleted(group_id: u32, message_id: u32) -> [u8; 8] {
    two_ids(group_id, message_id)
}

// --- requests (the port of client.py's news methods) -----------------------
//
// Free functions rather than methods on `Conn`, so that conn.rs stays about
// transport. All of them are fire-and-forget, exactly as the Python is: the
// reply arrives as an ordinary inbound frame and nothing correlates it with
// the request that caused it.

/// 605 -> 606 Newsgroup List.
pub fn get_newsgroup_list(conn: &mut Conn) -> Result<(), ConnError> {
    conn.send_message(op::GET_NEWSGROUP_LIST, GET_NEWSGROUP_LIST_PAYLOAD)
}

/// 602 -> 603 Newsgroup Info.
pub fn get_newsgroup(conn: &mut Conn, group_id: u32) -> Result<(), ConnError> {
    conn.send_message(op::GET_NEWSGROUP, &build_get_newsgroup(group_id))
}

/// 600 Create Newsgroup -> a 606 refresh pushed to every connected client.
///
/// The id in `spec` is forced to 0: 0 is what makes the record a create, and
/// sending a create with an id set is how a caller reusing a 603 accidentally
/// asks for something the server has no handler for.
pub fn create_newsgroup(conn: &mut Conn, spec: &NewsgroupSpec) -> Result<(), ConnError> {
    let mut spec = spec.clone();
    spec.group_id = 0;
    conn.send_message(op::CREATE_NEWSGROUP, &build_newsgroup(&spec))
}

/// 604 Set Newsgroup -> a 606 refresh.
///
/// Refuses a zero id rather than sending it: a 604 with id 0 is a 600 Create
/// wearing the wrong opcode, and the server would answer it with a bare type-1
/// error naming no cause.
pub fn set_newsgroup(conn: &mut Conn, spec: &NewsgroupSpec) -> Result<(), ConnError> {
    if spec.group_id == 0 {
        return Err(ConnError::Malformed(
            "604 Set Newsgroup needs the group id; 0 is what makes a record a 600 Create",
        ));
    }
    conn.send_message(op::SET_NEWSGROUP, &build_newsgroup(spec))
}

/// 601 Delete Newsgroup -> a 606 refresh.
pub fn delete_newsgroup(conn: &mut Conn, group_id: u32) -> Result<(), ConnError> {
    conn.send_message(op::DELETE_NEWSGROUP, &build_delete_newsgroup(group_id))
}

/// 607 -> 608 News Messages, every post in the group.
pub fn get_news_messages(conn: &mut Conn, group_id: u32) -> Result<(), ConnError> {
    conn.send_message(op::GET_NEWS_MESSAGES, &build_get_news_messages(group_id))
}

/// 609 -> 610 News Message. Message ids are 1-based within their group and are
/// never reused, so take one from a 608 record rather than counting.
pub fn get_news_message(conn: &mut Conn, group_id: u32, message_id: u32) -> Result<(), ConnError> {
    conn.send_message(
        op::GET_NEWS_MESSAGE,
        &build_get_news_message(group_id, message_id),
    )
}

/// 612 -> 614 News Message Deleted.
pub fn delete_news_message(
    conn: &mut Conn,
    group_id: u32,
    message_id: u32,
) -> Result<(), ConnError> {
    conn.send_message(
        op::DELETE_NEWS_MESSAGE,
        &build_delete_news_message(group_id, message_id),
    )
}

/// 611 Post News Message -> 613 News Message Posted.
///
/// **613 is not proof the post landed.** A well-formed post is acknowledged
/// with 613 and then *silently discarded* unless the account's class bit is
/// set in the group's post bitmap (`0x0805d81e` tests `bit[class]` of the
/// per-group ACL). A stock `General News` grants post rights to class 0 only,
/// so a non-admin gets 613 and no message. This is an authorisation outcome,
/// not a format error, and nothing on the wire distinguishes the two.
///
/// The server also never pushes a new post: after 613 a client has to re-issue
/// 607 to see its own message. `impl/kdx_gui.py` does it on an 0.8-second
/// timer. 600, 601 and 604 *do* trigger a 606 refresh push, so groups and
/// posts behave differently here.
pub fn post_news_message(
    conn: &mut Conn,
    group_id: u32,
    title: &str,
    body: &str,
) -> Result<(), ConnError> {
    conn.send_message(
        op::POST_NEWS_MESSAGE,
        &build_post_news(group_id, title, body),
    )
}

// --- tests -----------------------------------------------------------------
//
// The golden byte strings are the Python's output, generated from
// `impl/kdx/messages.py` and `client.py`. `impl/kdx` is checked against the
// vendor's own 2004 binaries in both directions, so agreeing with it is not
// agreeing with ourselves. The capture-backed tests read the vendor's own
// bytes, which this repository does not redistribute: they print SKIP and pass
// when the file is absent, as `kdx-proto/tests/capture.rs` does.
//
// The synthetic payloads are written with literal offsets rather than through
// the builders above, deliberately. `impl/tests/test_news_parsers.py` records
// why: an earlier version of that file constructed its inputs with the same
// layout assumptions its parser used, so it passed while the model was wrong -
// including for the one case that mattered, a body over 255 bytes.

#[cfg(test)]
mod tests {
    use super::*;

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn capture(rel: &str) -> Option<Vec<u8>> {
        let path = format!("{}/../../captures/{}", env!("CARGO_MANIFEST_DIR"), rel);
        match std::fs::read(&path) {
            Ok(b) => Some(b),
            Err(_) => {
                println!("SKIP: {path} is not in this checkout");
                None
            }
        }
    }

    /// One 606 record, offsets spelled out rather than taken from a builder.
    fn synth_group(gid: u32, messages: u16, name: &str, desc: &str) -> Vec<u8> {
        let mut rec = vec![0u8; 0x18];
        rec[0x08..0x0c].copy_from_slice(&gid.to_be_bytes());
        rec[0x10..0x12].copy_from_slice(&messages.to_be_bytes());
        rec[0x16] = name.len() as u8;
        rec[0x17] = desc.len() as u8;
        rec.extend_from_slice(name.as_bytes());
        rec.extend_from_slice(desc.as_bytes());
        rec.resize((rec.len() + 3) & !3, 0);
        rec
    }

    /// One 608 record, likewise.
    fn synth_message(id: u32, from: &str, login: &str, title: &str, body: &str) -> Vec<u8> {
        let mut rec = vec![0u8; 0x20];
        rec[0x08..0x0c].copy_from_slice(&1u32.to_be_bytes());
        rec[0x0c..0x10].copy_from_slice(&id.to_be_bytes());
        rec[0x18..0x1a].copy_from_slice(&(body.len() as u16).to_be_bytes());
        rec[0x1c] = from.len() as u8;
        rec[0x1d] = login.len() as u8;
        rec[0x1e] = title.len() as u8;
        rec.extend_from_slice(from.as_bytes());
        rec.extend_from_slice(login.as_bytes());
        rec.extend_from_slice(title.as_bytes());
        rec.extend_from_slice(body.as_bytes());
        rec.resize((rec.len() + 3) & !3, 0);
        rec
    }

    fn synth_messages_payload(group_id: u32, count: u32, recs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![0u8; 0x10];
        out[0x00..0x04].copy_from_slice(&group_id.to_be_bytes());
        out[0x04..0x08].copy_from_slice(&7u32.to_be_bytes());
        out[0x0c..0x10].copy_from_slice(&count.to_be_bytes());
        for r in recs {
            out.extend_from_slice(r);
        }
        out
    }

    // -- golden bytes from the Python ---------------------------------------

    #[test]
    fn newsgroup_records_match_the_python() {
        let a = build_create_newsgroup("General News", "");
        assert_eq!(a.len(), 76);
        assert_eq!(
            hexs(&a),
            concat!(
                "00000000",                                 // +0x00 id 0 - this is a create
                "0000000000000000000000000000000000000000", // +0x04..+0x18, timestamp included
                "ffffffffffffffff",                         // read: every class
                "0100000000000000",                         // post: class 0 only
                "0000000000000000",                         // +0x28, zero
                "00000032",                                 // +0x30 unknown 0, +0x32 archive 50
                "0000000000000000",                         // +0x34, zero
                "0c000000",                                 // name 12, description 0
                "47656e6572616c204e657773",                 // "General News"
            )
        );

        // Identical to the live 603 read back in captures/newsgroup-probe.log
        // phase 3, which is what makes 603 and the 600/604 record the same
        // record.
        let b = build_newsgroup(&NewsgroupSpec {
            group_id: 2,
            name: "Probe Group".into(),
            description: "made by the probe".into(),
            archive_kb: 123,
            read_mask: [0x05, 0, 0, 0, 0, 0, 0, 0],
            post_mask: [0x04, 0, 0, 0, 0, 0, 0, 0],
            unknown_30: 0,
        });
        assert_eq!(b.len(), 92);
        assert_eq!(
            hexs(&b),
            concat!(
                "00000002",                                 // +0x00 group 2 - an edit
                "0000000000000000000000000000000000000000", // +0x04..+0x18
                "0500000000000000",                         // read: classes 0 and 2
                "0400000000000000",                         // post: class 2
                "0000000000000000",
                "0000007b", // +0x30 unknown 0, +0x32 archive 123
                "0000000000000000",
                "0b110000",                           // name 11, description 17
                "50726f62652047726f7570",             // "Probe Group"
                "6d616465206279207468652070726f6265", // "made by the probe"
            )
        );
        // build_set_newsgroup is the same record with the stock defaults.
        assert_eq!(
            hexs(&build_set_newsgroup(2, "Probe Group", "made by the probe")),
            hexs(&build_newsgroup(&NewsgroupSpec {
                group_id: 2,
                name: "Probe Group".into(),
                description: "made by the probe".into(),
                ..Default::default()
            }))
        );
    }

    #[test]
    fn the_archive_size_is_clamped_before_it_reaches_the_wire() {
        // The Python's max(0, min(int(archive_kb), 1024)). Sent as 70000 this
        // has to go out as 1024 and never as 70000 & 0xffff = 4464, which is
        // what a u16 field plus a caller's cast would produce.
        let c = build_newsgroup(&NewsgroupSpec {
            name: "x".into(),
            description: "y".into(),
            archive_kb: 70000,
            ..Default::default()
        });
        assert_eq!(c.len(), 66);
        assert_eq!(be16(&c, 0x32), Some(1024));
        assert_eq!(
            hexs(&c),
            concat!(
                "00000000",
                "0000000000000000000000000000000000000000",
                "ffffffffffffffff",
                "0100000000000000",
                "0000000000000000",
                "00000400", // +0x32 reads 1024, not 4464
                "0000000000000000",
                "01010000", // name 1, description 1
                "7879",     // "x" "y"
            )
        );
        // 66 is not a multiple of 4: the newsgroup record is sent unpadded,
        // unlike the 606 and 608 records. newsgroup-probe.log phase 4 sent 102
        // bytes and the rename took effect.
        assert_ne!(c.len() % 4, 0);
    }

    #[test]
    fn post_news_matches_the_python() {
        // The 44 bytes impl/kdx/client.py builds, which are also record id 2
        // of captures/news-608.bin.
        let p = build_post_news(1, "Alpha One", "BODY text alpha one");
        assert_eq!(p.len(), 44);
        assert_eq!(
            hexs(&p),
            concat!(
                "00000001",                               // group 1
                "0000000000000000",                       // +0x04, zero
                "0013",                                   // body length 19, u16be
                "09",                                     // title length 9
                "00",                                     // +0x0f, zero
                "416c706861204f6e65",                     // "Alpha One"
                "424f4459207465787420616c706861206f6e65", // "BODY text alpha one"
            )
        );
        // Unpadded, like the newsgroup record and unlike a 606/608 record:
        // exactly the header plus the two strings, whatever that comes to.
        let q = build_post_news(1, "T", "body");
        assert_eq!(q.len(), POST_REQUEST_HEAD + 1 + 4);
        assert_ne!(q.len() % 4, 0);
    }

    #[test]
    fn the_611_caps_are_byte_caps() {
        let long_title = "t".repeat(300);
        let long_body = "b".repeat(BODY_MAX + 10);
        let p = build_post_news(1, &long_title, &long_body);
        assert_eq!(p[0x0e] as usize, TITLE_MAX);
        assert_eq!(be16(&p, 0x0c), Some(BODY_MAX as u16));
        assert_eq!(p.len(), POST_REQUEST_HEAD + TITLE_MAX + BODY_MAX);
        // A byte cap, so it splits a multi-byte character in half exactly as
        // the vendor does; the point is that it must not panic.
        let p2 = build_post_news(1, "héllo", "é");
        assert_eq!(p2[0x0e], 6);
    }

    #[test]
    fn access_masks_index_by_class_id() {
        assert_eq!(hexs(&class_mask(&[0])), "0100000000000000");
        assert_eq!(hexs(&class_mask(&[])), "0000000000000000");
        assert_eq!(hexs(&READ_ALL), "ffffffffffffffff");
        assert_eq!(hexs(&POST_ADMIN_ONLY), "0100000000000000");
        // byte id/8, bit 1 << (id%8): class 7 is byte 0 bit 0x80 and class 8
        // is byte 1 bit 0x01. Ids of 64 and up have nowhere to go and are
        // dropped rather than refused, as in the Python.
        assert_eq!(
            hexs(&class_mask(&[0, 7, 8, 63, 64, 200])),
            "8101000000000080"
        );
        assert_eq!(mask_classes(&READ_ALL), (0u8..64).collect::<Vec<u8>>());
        assert_eq!(mask_classes(&POST_ADMIN_ONLY), vec![0]);
        assert_eq!(mask_classes(&class_mask(&[3, 40])), vec![3, 40]);
    }

    #[test]
    fn the_defaults_are_the_stock_ones_and_not_a_derived_zero() {
        let d = NewsgroupSpec::default();
        assert_eq!(d.archive_kb, ARCHIVE_DEFAULT_KB as u32);
        assert_eq!(d.read_mask, READ_ALL);
        assert_eq!(d.post_mask, POST_ADMIN_ONLY);
        assert_eq!(d.group_id, 0);
    }

    // -- the 603 record ------------------------------------------------------

    #[test]
    fn the_stock_groups_archive_word_reads_50_and_not_65586() {
        // protocol.md §7.6 quotes the stock group's four bytes at +0x30 as
        // 00 01 00 32. As a u32be at +0x30 that is 65586; as a u16be at +0x32
        // it is 50, the documented default, and the server stores 50.
        let mut rec = vec![0u8; NEWSGROUP_RECORD_LEN];
        rec[0x30..0x34].copy_from_slice(&[0x00, 0x01, 0x00, 0x32]);
        rec[0x18..0x20].copy_from_slice(&READ_ALL);
        rec[0x20..0x28].copy_from_slice(&POST_ADMIN_ONLY);
        rec[0x00..0x04].copy_from_slice(&STOCK_GROUP_ID.to_be_bytes());
        rec[0x3c] = 12;
        rec.extend_from_slice(b"General News");
        let info = parse_newsgroup_info(&rec).expect("a whole 0x40 record");
        assert_eq!(info.archive_kb, ARCHIVE_DEFAULT_KB);
        assert_eq!(info.unknown_30, 1);
        assert_eq!(info.group_id, STOCK_GROUP_ID);
        assert_eq!(info.name, "General News");
        assert_eq!(info.description, "");
        assert_eq!(mask_classes(&info.read_mask).len(), 64);
        assert_eq!(mask_classes(&info.post_mask), vec![0]);
    }

    #[test]
    fn newsgroup_info_is_the_0x40_record_and_not_the_606_list_shape() {
        // impl/kdxsrv builds 603 in the 606 list shape - a 0x18 header with
        // the id at +0x08 - which comes out as 36 bytes for a fresh group.
        // That is the server being wrong, and it has to be refused rather than
        // parsed into a plausible record.
        let list_shaped = synth_group(2, 0, "General News", "");
        assert_eq!(list_shaped.len(), 36);
        assert_eq!(parse_newsgroup_info(&list_shaped), None);

        // What a server should send instead.
        let info = NewsgroupInfo {
            group_id: 2,
            timestamp: 3_986_983_024_023,
            read_mask: class_mask(&[0, 1]),
            post_mask: POST_ADMIN_ONLY,
            unknown_30: 0,
            archive_kb: 123,
            name: "Probe Group".into(),
            description: "made by the probe".into(),
        };
        let built = build_newsgroup_info(&info);
        assert_eq!(built.len(), NEWSGROUP_RECORD_LEN + 11 + 17);
        assert_eq!(be32(&built, 0x00), Some(2));
        assert_eq!(built[0x3c], 11);
        assert_eq!(built[0x3d], 17);
        assert_eq!(parse_newsgroup_info(&built), Some(info));
    }

    #[test]
    fn a_client_built_record_parses_back_as_itself() {
        let built = build_set_newsgroup(4, "Chat Quotes", "Chat logs.");
        let info = parse_newsgroup_info(&built).expect("our own record");
        assert_eq!(info.group_id, 4);
        assert_eq!(info.name, "Chat Quotes");
        assert_eq!(info.description, "Chat logs.");
        assert_eq!(info.archive_kb, ARCHIVE_DEFAULT_KB);
        // Zero at +0x10 because that is what we send and what the server keeps
        // for a group we created; a stock group's own 603 has a real one.
        assert_eq!(info.timestamp, 0);
        assert_eq!(info.unknown_30, 0);
    }

    // -- the two walks -------------------------------------------------------

    #[test]
    fn the_606_walk_needs_the_description_length() {
        // The regression that hid behind General News having no description:
        // a stride of round4(0x18 + name) is right for one record and wrong
        // for the next, and every later name is garbage.
        let mut payload = 2u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&synth_group(1, 74, "General News", "Yeah..."));
        payload.extend_from_slice(&synth_group(
            2,
            16,
            "Related Servers/Sites",
            "Post servers.",
        ));
        let got = parse_newsgroup_list(&payload);
        assert_eq!(got.desync, None);
        assert_eq!(got.consumed, payload.len());
        assert_eq!(got.count, 2);
        assert_eq!(got.groups.len(), 2);
        assert_eq!(got.groups[0].description, "Yeah...");
        assert_eq!(got.groups[1].name, "Related Servers/Sites");
        assert_eq!(got.groups[1].group_id, 2);
        assert_eq!(got.groups[1].messages, 16);
        // The first record is 0x18 + 12 + 7 = 43 bytes, padded to 44.
        assert_eq!(
            parse_newsgroup_record(&payload, 4).map(|(_, size)| size),
            Some(44)
        );
        // And what a server would build from the same groups is the same bytes.
        assert_eq!(hexs(&build_newsgroup_list(&got.groups)), hexs(&payload));
    }

    #[test]
    fn a_body_over_255_bytes_is_a_u16_length() {
        // The u8-vs-u16 trap with no vendor content in it. 300 & 0xff is 44,
        // so a u8 reading truncates the body to 44 bytes AND leaves the stride
        // 256 short, which reads the next record out of the middle of this
        // one's body.
        let body = "z".repeat(300);
        let payload = synth_messages_payload(
            9,
            2,
            &[
                synth_message(1, "probe", "admin", "long", &body),
                synth_message(2, "probe", "admin", "after", "short"),
            ],
        );
        let got = parse_news_messages(&payload);
        assert_eq!(got.desync, None);
        assert_eq!(got.consumed, payload.len());
        assert_eq!(got.group_id, 9);
        assert_eq!(got.header_word, MESSAGES_HEADER_WORD);
        assert_eq!(got.messages.len(), 2);
        assert_eq!(got.messages[0].body.len(), 300);
        assert_eq!(got.messages[0].title, "long");
        assert_eq!(got.messages[1].title, "after");
        assert_eq!(got.messages[1].body, "short");
        assert_eq!(got.messages[1].id, 2);
        // Round-tripping through the server builder gives the same bytes.
        assert_eq!(hexs(&build_news_messages(9, &got.messages)), hexs(&payload));
    }

    #[test]
    fn the_608_count_is_at_0x0c_and_the_header_is_0x10() {
        let payload =
            synth_messages_payload(1, 1, &[synth_message(1, "KDX", "KDX", "Welcome", "hello")]);
        // +0x04 is the constant 7 and not the count: reading it there would
        // ask for seven messages from a payload holding one.
        assert_eq!(be32(&payload, 0x04), Some(7));
        assert_eq!(be32(&payload, 0x0c), Some(1));
        let got = parse_news_messages(&payload);
        assert_eq!(got.count, 1);
        assert_eq!(got.messages.len(), 1);
        assert_eq!(got.desync, None);
        // The first record starts at 0x10, so its own timestamp, flag and id
        // are its own - not header fields. A 0x28 header would shift every
        // remaining field of this record by exactly 0x18 and make the stock
        // Welcome post look like a different structure.
        assert_eq!(got.messages[0].id, 1);
        assert_eq!(got.messages[0].flag, MESSAGE_FLAG);
        assert_eq!(got.messages[0].from, "KDX");
        assert_eq!(got.messages[0].login, "KDX");
        assert_eq!(got.messages[0].title, "Welcome");
        // 610 is the same shape carrying one record.
        assert_eq!(parse_news_message(&payload).as_ref(), got.messages.first());
        let one = build_news_message(1, &got.messages[0]);
        assert_eq!(hexs(&one), hexs(&payload));
    }

    #[test]
    fn a_count_that_disagrees_with_the_payload_is_reported_and_never_trusted() {
        // A count of four billion must not size anything; the payload bounds
        // the work and the mismatch is a diagnostic.
        let mut payload = u32::MAX.to_be_bytes().to_vec();
        payload.extend_from_slice(&synth_group(1, 1, "General News", ""));
        let got = parse_newsgroup_list(&payload);
        assert_eq!(got.count, u32::MAX);
        assert_eq!(got.groups.len(), 1);
        assert_eq!(got.consumed, payload.len());
        assert!(got.desync.unwrap().contains("declares 4294967295 groups"));

        // The other direction: more records present than declared, so the walk
        // stops early and lands short of the end.
        let mut payload = 1u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&synth_group(1, 1, "One", ""));
        payload.extend_from_slice(&synth_group(2, 1, "Two", ""));
        let got = parse_newsgroup_list(&payload);
        assert_eq!(got.groups.len(), 1);
        assert!(got.desync.unwrap().contains("walk consumed"));

        let payload = synth_messages_payload(1, u32::MAX, &[]);
        let got = parse_news_messages(&payload);
        assert!(got.messages.is_empty());
        assert!(got.desync.unwrap().contains("declares 4294967295 messages"));
    }

    #[test]
    fn a_length_that_overruns_stops_the_walk_rather_than_half_reading_it() {
        // A record declaring a 200-byte name in a payload that holds four.
        // The count is at +0x00, so the only record starts at 4 and its name
        // length sits at 4 + 0x16.
        let mut payload = 1u32.to_be_bytes().to_vec();
        payload.extend_from_slice(&synth_group(1, 1, "Name", ""));
        payload[4 + 0x16] = 200;
        let got = parse_newsgroup_list(&payload);
        assert!(got.groups.is_empty());
        assert!(got.desync.unwrap().contains("declares more than"));

        // The same in a 608 record: a body length past the end of the payload.
        let mut rec = synth_message(1, "a", "b", "c", "d");
        rec[0x18..0x1a].copy_from_slice(&60000u16.to_be_bytes());
        let payload = synth_messages_payload(1, 1, &[rec]);
        let got = parse_news_messages(&payload);
        assert!(got.messages.is_empty());
        assert!(got.desync.unwrap().contains("declares more than"));
        assert_eq!(parse_news_message(&payload), None);
    }

    #[test]
    fn short_payloads_are_refused_rather_than_zero_filled() {
        // The Python's be32 returns 0 for a short slice, which turns a broken
        // frame into a plausible-looking record.
        for n in 0..4usize {
            let got = parse_newsgroup_list(&vec![0u8; n]);
            assert!(got.desync.is_some(), "{n} bytes should not parse as a list");
            assert_eq!(got.consumed, 0);
            assert!(got.groups.is_empty());
        }
        assert_eq!(parse_newsgroup_list(&[0, 0, 0, 0]).desync, None);

        for n in 0..MESSAGES_HEADER_LEN {
            let got = parse_news_messages(&vec![0u8; n]);
            assert!(got.desync.is_some(), "{n} bytes should not parse as 608");
            assert_eq!(got.consumed, 0);
        }
        assert_eq!(parse_news_messages(&[0u8; 16]).desync, None);

        assert_eq!(parse_newsgroup_info(&[0u8; 0x3f]), None);
        assert!(parse_newsgroup_info(&[0u8; 0x40]).is_some());
        assert_eq!(parse_newsgroup_record(&[0u8; 0x17], 0), None);
        assert_eq!(parse_news_message_record(&[0u8; 0x1f], 0), None);
        // An offset near the top of the address space must not overflow.
        assert_eq!(parse_newsgroup_record(&[0u8; 0x40], usize::MAX), None);
        assert_eq!(parse_news_message_record(&[0u8; 0x40], usize::MAX), None);

        for n in 0..POST_REQUEST_HEAD {
            assert_eq!(parse_post_news(&vec![0u8; n]), None, "{n} bytes");
        }
        for n in 0..4usize {
            assert_eq!(parse_news_posted(&vec![0u8; n]), None);
        }
        for n in 0..8usize {
            assert_eq!(parse_news_deleted(&vec![0u8; n]), None);
        }
    }

    #[test]
    fn latin1_bodies_do_not_become_replacement_characters() {
        // text() falls back to latin-1 for the whole buffer, so a body from a
        // pre-Unicode client reads as "é" and not U+FFFD.
        let mut rec = vec![0u8; 0x20];
        rec[0x18..0x1a].copy_from_slice(&1u16.to_be_bytes());
        rec[0x1c] = 1;
        rec.extend_from_slice(&[0xe9, 0xe9]);
        rec.resize(round4(rec.len()), 0);
        let payload = synth_messages_payload(1, 1, &[rec]);
        let got = parse_news_messages(&payload);
        assert_eq!(got.messages[0].from, "é");
        assert_eq!(got.messages[0].body, "é");
        assert_eq!(got.desync, None);
    }

    // -- the small payloads --------------------------------------------------

    #[test]
    fn the_small_requests_and_replies() {
        assert!(GET_NEWSGROUP_LIST_PAYLOAD.is_empty());
        assert_eq!(hexs(&build_get_newsgroup(1)), "00000001");
        assert_eq!(hexs(&build_delete_newsgroup(2)), "00000002");
        assert_eq!(hexs(&build_get_news_messages(3)), "00000003");
        assert_eq!(hexs(&build_get_news_message(1, 2)), "0000000100000002");
        assert_eq!(hexs(&build_delete_news_message(1, 2)), "0000000100000002");
        assert_eq!(hexs(&build_news_posted(7)), "00000007");
        assert_eq!(hexs(&build_news_deleted(7, 8)), "0000000700000008");
        assert_eq!(parse_news_posted(&build_news_posted(7)), Some(7));
        assert_eq!(parse_news_deleted(&build_news_deleted(7, 8)), Some((7, 8)));
    }

    #[test]
    fn a_611_round_trips_through_the_server_parser() {
        let built = build_post_news(1, "Alpha One", "BODY text alpha one");
        assert_eq!(
            parse_post_news(&built),
            Some(PostRequest {
                group_id: 1,
                title: "Alpha One".into(),
                body: "BODY text alpha one".into(),
            })
        );
        // A declared length that overruns is refused, not clamped.
        let mut broken = built.clone();
        broken[0x0e] = 200;
        assert_eq!(parse_post_news(&broken), None);
        let mut broken = built.clone();
        broken[0x0c..0x0e].copy_from_slice(&9000u16.to_be_bytes());
        assert_eq!(parse_post_news(&broken), None);
    }

    // -- the vendor's own bytes ---------------------------------------------

    #[test]
    fn real_606_captures_walk_exactly() {
        if let Some(b) = capture("news-606.bin") {
            let got = parse_newsgroup_list(&b);
            assert_eq!(got.desync, None);
            assert_eq!(got.count, 1);
            assert_eq!(got.consumed, b.len());
            assert_eq!(got.consumed, 40);
            let g = &got.groups[0];
            assert_eq!(g.group_id, STOCK_GROUP_ID);
            assert_eq!(g.name, "General News");
            assert_eq!(g.description, "");
            assert_eq!(g.messages, 1);
        }
        if let Some(b) = capture("preterhuman/news-606.bin") {
            // The public server, whose groups have descriptions - the capture
            // that proves +0x17 is a length and not a pad byte.
            let got = parse_newsgroup_list(&b);
            assert_eq!(got.desync, None);
            assert_eq!(got.count, 4);
            assert_eq!(got.consumed, b.len());
            assert_eq!(got.consumed, 272);
            assert_eq!(got.groups[0].description, "Yeah...");
            assert_eq!(got.groups[1].name, "Related Servers/Sites");
            assert_eq!(got.groups[1].description.len(), 44);
            assert_eq!(
                got.groups.iter().map(|g| g.messages).collect::<Vec<_>>(),
                vec![74, 16, 38, 77]
            );
            assert_eq!(
                got.groups.iter().map(|g| g.group_id).collect::<Vec<_>>(),
                vec![1, 2, 3, 4]
            );
            // A server rebuilding what it read gives the same bytes back.
            assert_eq!(hexs(&build_newsgroup_list(&got.groups)), hexs(&b));
        }
    }

    #[test]
    fn real_608_captures_walk_exactly() {
        if let Some(b) = capture("news-608.bin") {
            let got = parse_news_messages(&b);
            assert_eq!(got.desync, None);
            assert_eq!(got.count, 3);
            assert_eq!(got.consumed, b.len());
            assert_eq!(got.consumed, 2288);
            assert_eq!(got.group_id, STOCK_GROUP_ID);
            assert_eq!(got.header_word, MESSAGES_HEADER_WORD);
            assert_eq!(
                got.messages
                    .iter()
                    .map(|m| m.title.as_str())
                    .collect::<Vec<_>>(),
                vec!["Welcome", "Alpha One", "Beta Two"]
            );
            assert_eq!(
                got.messages.iter().map(|m| m.id).collect::<Vec<_>>(),
                vec![1, 2, 3]
            );
            // The stock Welcome post is an ordinary record, not a second shape:
            // message id 1, posted by the server as itself, 2092-byte body.
            assert_eq!(got.messages[0].from, "KDX");
            assert_eq!(got.messages[0].login, "KDX");
            assert_eq!(got.messages[0].body.len(), 2092);
            assert!(got.messages.iter().all(|m| m.flag == MESSAGE_FLAG));
            assert_eq!(got.messages[1].body, "BODY text alpha one");
            // The bytes client.py would have sent to make record 2.
            let post = build_post_news(STOCK_GROUP_ID, "Alpha One", "BODY text alpha one");
            let sent = parse_post_news(&post).expect("our own 611");
            assert_eq!(sent.title, got.messages[1].title);
            assert_eq!(sent.body, got.messages[1].body);
            assert_eq!(hexs(&build_news_messages(1, &got.messages)), hexs(&b));
        }
        if let Some(b) = capture("news-608-long.bin") {
            // The capture that exists to pin the u16 body length down.
            let got = parse_news_messages(&b);
            assert_eq!(got.desync, None);
            assert_eq!(got.consumed, b.len());
            assert_eq!(got.consumed, 2704);
            assert_eq!(got.messages[1].title, "Long Body");
            assert_eq!(got.messages[1].body.len(), 408);
            assert!(got.messages[1].body.ends_with("fit in one. "));
            // The record after a 408-byte body must still line up: a u8
            // reading would have taken 152 here and read this one out of the
            // middle of the previous body.
            assert_eq!(got.messages[2].title, "After Long");
            assert_eq!(got.messages[2].body, "this one comes after the long body");
        }
        if let Some(b) = capture("news-reply-608.bin") {
            let got = parse_news_messages(&b);
            assert_eq!(got.desync, None);
            assert_eq!(got.consumed, b.len());
            assert_eq!(got.consumed, 2352);
            // The two strings before the title are the poster's display NAME
            // and account LOGIN: this probe ran as identity "probe" on account
            // "admin", where the earlier capture's "News"/"admin" left an
            // app-name reading looking plausible.
            assert_eq!(got.messages[1].from, "probe");
            assert_eq!(got.messages[1].login, "admin");
            assert_eq!(got.messages[1].title, "Reply probe original");
            // A reply is an ordinary post whose title says what it answers.
            assert_eq!(got.messages[2].title, "Re: Reply probe original");
            assert_eq!(got.messages[2].from, "probe");
            // The last record's pad is 0 bytes, which is what shows the stride
            // is round4 and not "at least one byte".
            assert_eq!(got.consumed % 4, 0);
        }
    }
}
