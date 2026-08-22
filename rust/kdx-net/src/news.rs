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
//! **A 613 push does not carry a post; it causes the client to ask for one.**
//! The vendor 1.620 client answers every 613 News Message Posted with a 609
//! Get News Message for the `(group, message)` the push names and renders the
//! 610 that comes back — `captures/rust5/tapA-full.txt` shows
//! `613 (12 bytes) -> 609 (8 bytes) -> 610` on both of the links it tapped. A
//! server whose 610 the client cannot read therefore has a News window that
//! never changes, however correct its 613 is, and the group is re-read with a
//! 607 only when the user reconnects. 614 is the opposite case and is why
//! deleting a post worked while posting one only looked as though it did: a
//! 614 carries everything a client needs to drop a row, so no 609 follows it.
//!
//! Both directions live here, as in [`crate::messages`]: the layouts are the
//! same whichever way a record travels — 603 Newsgroup Info *is* the record
//! 600 and 604 send — so the builders a server needs sit next to the parsers a
//! client needs, which is the only thing that keeps the two from drifting.
//!
//! **Everything here is big-endian, without exception**: `u64be` timestamps,
//! `u32be` ids, counts and the two access masks, `u16be` body length, archive
//! size and message count. The little-endian parts of KDX — the §3.2 frame
//! padding's LCG and the key schedule — are inside `kdx-proto` and never reach
//! this module.
//!
//! **A newsgroup's access masks are two `u32be` words, read at `+0x18` and
//! post at `+0x1c`, with bit 31 = class 0** (§7.6) — the same convention 217
//! Create Chat uses for its three masks. A newsgroup simply has two where a
//! chat has three, so [`class_mask`] here and `state::class_allowed` in
//! `kdx-server` speak about the same bits.
//!
//! This module used to read `+0x18` and `+0x20` as two 8-byte per-class
//! bitmaps indexed `byte[id/8] bit (1 << (id%8))`. That was wrong, and it was
//! not a cosmetic kind of wrong: the vendor client's own *Administrator: Read,
//! Post* record, `80000000` at `+0x18` and `80000000` at `+0x1c`, decodes
//! under the old rule as "classes 7 and 39 may read, nobody may post", which
//! locked the creator out of the group he had just made. The eight bytes at
//! `+0x20` are `OPEN` and are not decoded at all; see
//! [`parse_newsgroup_info`].
//!
//! Timestamps are carried raw, as the `u64be` milliseconds since 1900 the wire
//! holds (§6.3); convert at the display edge with
//! [`crate::messages::kdx_to_unix_ms`].
//!
//! **A newsgroup's timestamp is its newest post's, not its own age** — 606
//! `+0x00` and 603 `+0x10` are one number in two records, and both are 0 until
//! somebody posts. A server that stamps `now` when a group is created or
//! edited therefore diverges from the vendor in eight bytes of every 606 and
//! every 603 it sends, on the field a reader is most likely to believe. See
//! [`NewsgroupInfo::timestamp`] for what a stock vendor server does.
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
    /// 610 News Message — one post as a **bare record**, carrying none of
    /// 608's header; see [`super::parse_news_message`].
    pub const NEWS_MESSAGE: u32 = 610;
    /// 611 Post News Message.
    pub const POST_NEWS_MESSAGE: u32 = 611;
    /// 612 Delete News Message.
    pub const DELETE_NEWS_MESSAGE: u32 = 612;
    /// 613 News Message Posted — a **push to every connected client**, not a
    /// reply to the 611 that caused it; see [`super::parse_news_notice`].
    pub const NEWS_MESSAGE_POSTED: u32 = 613;
    /// 614 News Message Deleted — pushed the same way, same twelve bytes.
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

/// How many account classes an access mask can name: one per bit of the
/// `u32be`, so 32 (§7.6).
///
/// Class 0 is bit 31 and class 31 is bit 0; a class id of 32 or more has no
/// slot on the wire at all. The superseded 8-byte reading appeared to have
/// room for 64, which is how [`class_mask`] came to accept ids the record
/// cannot carry.
pub const ACCESS_CLASSES: u8 = 32;

/// Read access for every account class (§7.6).
///
/// This is what a stock server's `General News` holds at `+0x18` — and, since
/// its `+0x1c` is the second half of the same `ff ff ff ff ff ff ff ff`, at
/// `+0x1c` too: every class may read *and* post there.
pub const READ_ALL: u32 = 0xffff_ffff;

/// Post access for class 0 — Administrator — only (§7.6).
///
/// **Bit 31 is class 0**, so this is `0x8000_0000`: the value the vendor
/// client's *New Newsgroup* dialog writes at `+0x1c` when it is set to
/// *Administrator: Post* and nothing else. A post from a class the mask does
/// not name is acknowledged with 613 and dropped; see [`post_news_message`].
pub const POST_ADMIN_ONLY: u32 = 1 << 31;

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
    /// Record `+0x00`, milliseconds since 1900 (§6.3): the **newest post's**
    /// timestamp, and 0 for a group nobody has posted to.
    ///
    /// Not the group's creation time. A group created on a stock vendor server
    /// and left alone carries zeros here; the value that appears with the
    /// first post is that post's own 608 `+0x00`, byte for byte. 603 repeats
    /// the same number at its `+0x10` — see [`NewsgroupInfo::timestamp`], which
    /// carries the evidence for both.
    pub timestamp: u64,
    /// Record `+0x10`, the server's own post count for the group.
    ///
    /// Advisory. protocol.md does not document this field at all, and a
    /// `u32be` at the unaligned `+0x0e` fits every capture equally well — the
    /// two readings only diverge above 65535 posts in one group. The
    /// authoritative count is 608's.
    ///
    /// It is what the vendor client's News window shows in its *Count* column,
    /// and 603 repeats it at `+0x30`; see [`NewsgroupInfo::unknown_30`].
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
///
/// The eight bytes at `+0x20` deliberately have no field here. Nothing is
/// known about them beyond that a stock vendor server holds
/// `01 00 00 00 00 00 00 00`, the vendor client writes zeros, and the server
/// keeps whichever it is given (§7.6, `OPEN`). Naming them would be claiming
/// to know what they mean, and the last thing this record was given a
/// confident name for was the post mask.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NewsgroupInfo {
    /// `+0x00`; 0 in a 600 Create.
    pub group_id: u32,
    /// `+0x10`, `u64be` milliseconds since 1900 (§6.3): **the newest post's
    /// timestamp, and 0 until the group has one.**
    ///
    /// One number in two records — the group's 606 record carries the same
    /// eight bytes at `+0x00` ([`Newsgroup::timestamp`]) — and a server-owned
    /// field: what a client writes here is discarded.
    ///
    /// Undocumented in §7.6, and this doc comment used to guess: *"a server's
    /// stock group reads `00 00 03 a2 72 a9 1f 92` … it is zero on a group
    /// created by this client because we send zeros there and the server keeps
    /// them."* Both halves were wrong, and the second half is the expensive
    /// one — "the server keeps what it is given" reads as "so a server may put
    /// what it likes there", which is how ours came to send a group's creation
    /// time. Four questions to a stock vendor server settle it, each of them a
    /// dump of its 603 beside its 606 for the same group:
    ///
    /// 1. A group **just created** reads `00`×8 here — and `00`×8 at its 606
    ///    `+0x00` as well, so this is not a creation time the server knows and
    ///    withholds. It knows none.
    /// 2. **One 611 later** both fields read the same value byte for byte, and
    ///    that value is the new post's own 608 `+0x00`. A second and a third
    ///    post move both again, each time to the newest post's stamp.
    /// 3. **A 604 does not move it**, and neither does deleting the newest
    ///    post: it is written when a post is accepted and never recomputed.
    /// 4. **A 600 carrying `00 00 00 00 11 22 33 44`** here creates a group
    ///    whose 603 reads `00`×8. The server does not keep what it is given.
    ///
    /// `captures/newsgroup-probe.log` already holds half of question 1 (its
    /// phase 1 stock group is non-zero, its phase 3 created group is zero);
    /// the posts and the echo test come from a live run against a stock vendor
    /// server, and questions 2 and 4 are what make the difference between "the
    /// server stores our eight bytes" and "the server owns them".
    ///
    /// Read-only for a client, therefore, which is why [`NewsgroupSpec`] has
    /// no field that could fill it; see [`build_newsgroup`].
    pub timestamp: u64,
    /// `+0x18`, `u32be`: the classes that may read, **bit 31 = class 0**
    /// (§7.6). See [`mask_classes`].
    pub read_mask: u32,
    /// `+0x1c`, `u32be`: the classes that may post, same convention.
    ///
    /// `+0x1c` and not `+0x20`: see [`parse_newsgroup_info`] for the three
    /// vendor observations that settle it.
    pub post_mask: u32,
    /// `+0x30`, `u16be`: **the number of posts in the group**, on the evidence
    /// of one experiment — the same count the group's 606 record carries at
    /// `+0x10` and the vendor client's News window shows in its *Count*
    /// column.
    ///
    /// The name stays `unknown_30` because §7.6 still calls it unknown and
    /// renaming a public field is not this change's business. The run that
    /// pinned [`NewsgroupInfo::timestamp`] read this in the same dumps: 0 on a
    /// fresh group, then 1, 2, 3 as three posts arrived and 2, 1 as two were
    /// deleted, equal to 606's count at every step. That also explains §7.6's
    /// *"a value a client writes is discarded and reads back as 0"* — the
    /// group it was tried on was empty — and the stock `General News`'s 1,
    /// which is its one Welcome post.
    ///
    /// Still carried raw and exposed rather than enforced: a peer that
    /// disagrees should be visible, and one experiment is not a name.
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
    /// `+0x18`, bit 31 = class 0 (§7.6). Build one with [`class_mask`].
    pub read_mask: u32,
    /// `+0x1c`, same convention.
    pub post_mask: u32,
    /// Always 0 from us. Nothing is lost by that: the server ignores what it
    /// is given here and reports its own post count (see
    /// [`NewsgroupInfo::unknown_30`]).
    pub unknown_30: u16,
}

/// **Not derived.** A derived `Default` gives an archive of 0 and two zero
/// masks, which is a group nobody may read and that keeps nothing. These are
/// the useful defaults instead: 50 KB archived, every class reads, class 0
/// posts.
///
/// That *intent* is the Python's; the bytes are no longer identical to it, and
/// the difference is the point of the §7.6 correction.
/// `impl/kdx/messages.py` defaults to `read_mask=b"\xff" * 8` and
/// `post_mask=b"\x01" + b"\x00" * 7` and writes them at `+0x18` and `+0x20`.
/// Read correctly those bytes are read `ffffffff`, post `ffffffff` and
/// `01 00 …` in the unknown eight — that is a group *everyone* may post to,
/// and it is the stock `General News` record byte for byte, which is exactly
/// why the wrong reading looked right for so long. This sends `ffffffff` at
/// `+0x18`, `80000000` at `+0x1c` and zeros at `+0x20`, which is the shape the
/// vendor client's own dialog writes.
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
    /// `+0x08`: **the group the post belongs to**, and never a constant.
    ///
    /// This field was called `flag`, and a `MESSAGE_FLAG` constant of 1 was
    /// written here by both builders, on the strength of a comment that read
    /// *"the word at 608 record `+0x08`: 1 in all nine captured records"*. All
    /// nine of those records came from group id 1, where a constant 1 and the
    /// group id are the same four bytes — the claim was settled by which
    /// captures happened to exist and not by anything on the wire. Three fresh
    /// groups on a stock vendor server, ids 3, 4 and 5 with one post each,
    /// read 3, 4 and 5 here (`captures/rust5/plus08-is-groupid.txt`), and the
    /// vendor's 608 and 610 for its group 2 both read 2 (`probe608.txt`,
    /// `probe610.txt`).
    ///
    /// A parser fills this from the record. **A builder does not read it**:
    /// [`build_news_messages`] and [`build_news_message`] write their own
    /// `group_id` argument at `+0x08`, because a 608's header and every record
    /// under it name one group in every capture and a 610 has no header that
    /// could disagree. Those four bytes are the *only* place a 610 names its
    /// group, which is what a client answering a 613 with a 609 needs in order
    /// to know which window the reply belongs in.
    pub group_id: u32,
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

/// A `u32be` access mask from account class ids: **class 0 is bit 31**, class
/// 1 bit 30, and so on (§7.6).
///
/// The same convention as 217 Create Chat's three masks, and the one
/// `kdx-server`'s `state::class_allowed` tests a class against — a newsgroup
/// mask and a chat mask are interchangeable bit for bit.
///
/// Ids of 32 and up are ignored rather than refused: the mask has nowhere to
/// put them and a class list is not a place to fail. The bound is not
/// decorative — `1 << (31 - 32)` would panic in debug and name the wrong class
/// in release.
pub fn class_mask(class_ids: &[u8]) -> u32 {
    let mut mask = 0u32;
    for &cid in class_ids {
        if cid < ACCESS_CLASSES {
            mask |= 1u32 << (31 - u32::from(cid));
        }
    }
    mask
}

/// The class ids a mask allows — the inverse of [`class_mask`].
pub fn mask_classes(mask: u32) -> Vec<u8> {
    (0..ACCESS_CLASSES)
        .filter(|&cid| mask & (1u32 << (31 - u32::from(cid))) != 0)
        .collect()
}

// --- 606 Newsgroup List (§7.2) ---------------------------------------------

/// One 606 record at `off`, with the padded stride the walk advances by.
///
/// | `+0x00` | `u64be` | newest post's timestamp, 0 if none (§6.3) |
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
/// | `+0x10` | `u64be` | newest post's timestamp, 0 if none; undocumented in §7.6 |
/// | `+0x18` | `u32be` | read access mask, bit 31 = class 0 |
/// | `+0x1c` | `u32be` | post access mask, bit 31 = class 0 |
/// | `+0x20` | 8 | unknown; not decoded |
/// | `+0x30` | `u16be` | unknown; write-discarded |
/// | `+0x32` | `u16be` | archive size in KB |
/// | `+0x3c` | `u8` | name length |
/// | `+0x3d` | `u8` | description length |
/// | `+0x40` | | name, then description |
///
/// **The two access masks are `u32be` words at `+0x18` and `+0x1c`** — not
/// two 8-byte per-class bitmaps at `+0x18` and `+0x20`, which is what this
/// parser used to believe. Three observations settle it (§7.6), each of them a
/// vendor client driving a stock vendor server, and each reproducible:
///
/// 1. The vendor client's *New Newsgroup* dialog, asked for *Administrator:
///    Read, Post*, sends `80000000` at `+0x18`, `80000000` at `+0x1c` and
///    zeros at `+0x20`.
/// 2. A stock vendor server stores those bytes verbatim and then lets
///    Administrator both read and post — the vendor's own writer and its own
///    reader agreeing on one round trip.
/// 3. The stock `General News` holds `ff ff ff ff ff ff ff ff` at `+0x18` and
///    `01 00 00 00 …` at `+0x20`, and the vendor client's Edit dialog shows
///    **every** class as *Read, Post*. That needs `ffffffff`/`ffffffff` to be
///    the two masks, and it rules `+0x20` out as the post mask: `01 00 00 00`
///    would grant post to one class where the dialog grants it to all.
///
/// Under the old reading the client's own `80000000`/`80000000` decoded as
/// "classes 7 and 39 may read, nobody may post", so a client was denied access
/// to the group it had just created. The eight bytes at `+0x20` are `OPEN`;
/// they are stepped over here rather than decoded, and [`NewsgroupInfo`] has
/// no field for them.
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

    Some(NewsgroupInfo {
        group_id: be32(payload, 0x00)?,
        timestamp: be64(payload, 0x10)?,
        // Two adjacent u32be words, not one 8-byte bitmap: the read mask ends
        // at +0x1c, where the post mask begins.
        read_mask: be32(payload, 0x18)?,
        post_mask: be32(payload, 0x1c)?,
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
/// The two masks go out as `u32be` at `+0x18` and `+0x1c` and `+0x20..+0x28`
/// is left zero, exactly as the vendor client writes them; see
/// [`parse_newsgroup_info`] for why that is where they live.
///
/// `+0x10` is left zero, and [`NewsgroupSpec`] has no field that could fill
/// it. A real 603 carries the group's newest-post timestamp there
/// ([`NewsgroupInfo::timestamp`]), but those eight bytes are the server's: a
/// 600 whose `+0x10` reads `00 00 00 00 11 22 33 44` creates a group whose 603
/// reads `00`×8 on a stock vendor server, so what a client sends is discarded
/// rather than stored. The absent field is the point — a caller that builds a
/// [`NewsgroupSpec`] out of a group's own 603, which is exactly what
/// [`build_set_newsgroup`] tells it to do, cannot hand the timestamp back.
///
/// The archive size is clamped to [`ARCHIVE_MAX_KB`] **before** it reaches the
/// wire, as the Python's `max(0, min(int(archive_kb), 1024))` does: 70000 has
/// to go out as 1024, not as `70000 & 0xffff`.
pub fn build_newsgroup(spec: &NewsgroupSpec) -> Vec<u8> {
    let name = wire_capped(&spec.name, 255);
    let desc = wire_capped(&spec.description, 255);
    let mut body = vec![0u8; NEWSGROUP_RECORD_LEN];
    body[0x00..0x04].copy_from_slice(&spec.group_id.to_be_bytes());
    body[0x18..0x1c].copy_from_slice(&spec.read_mask.to_be_bytes());
    body[0x1c..0x20].copy_from_slice(&spec.post_mask.to_be_bytes());
    // +0x20..+0x28 stays zero. Those eight bytes are `OPEN` (§7.6): a stock
    // server holds 01 00 00 00 00 00 00 00 there, the vendor client writes
    // zeros, and the server keeps whichever it is given. Writing the vendor
    // client's zeros is the one choice that claims nothing.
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
/// access masks to the defaults. A caller editing a group that has been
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
///
/// `+0x10` likewise goes out as it is held — which means a server holding the
/// wrong thing sends the wrong thing, and this is the one field where that has
/// already happened. It is the group's **newest post's** timestamp, 0 before
/// the first post, the same number that group's 606 record carries at `+0x00`,
/// and never the time the group was created or last edited
/// ([`NewsgroupInfo::timestamp`]). It is deliberately *not* forced to zero
/// here: a stock `General News` sends a real timestamp, so zeroing it would
/// trade our divergence for the opposite one.
pub fn build_newsgroup_info(info: &NewsgroupInfo) -> Vec<u8> {
    let name = wire_capped(&info.name, 255);
    let desc = wire_capped(&info.description, 255);
    let mut body = vec![0u8; NEWSGROUP_RECORD_LEN];
    body[0x00..0x04].copy_from_slice(&info.group_id.to_be_bytes());
    body[0x10..0x18].copy_from_slice(&info.timestamp.to_be_bytes());
    body[0x18..0x1c].copy_from_slice(&info.read_mask.to_be_bytes());
    body[0x1c..0x20].copy_from_slice(&info.post_mask.to_be_bytes());
    // As in build_newsgroup: +0x20..+0x28 is unknown and goes out zero. A
    // server that stored a group created through this crate has nothing else
    // to put there - it never received anything for those bytes.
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
/// | `+0x08` | `u32be` | **group id** — not a constant, see [`NewsMessage::group_id`] |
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
/// shows the pad is `round4` and not "at least one byte". The pad bytes
/// themselves are **not** zero on a vendor server: the group-2 608 in
/// `captures/rust5/probe608.txt` pads one record with `72 20` ("r ") and the
/// next with `bb ec`, leftover buffer. Nothing reads them, and no reading of
/// this record may depend on them.
///
/// **`+0x08` is the group id.** It was read as a constant 1 until three vendor
/// groups with ids 3, 4 and 5 were made and posted into; see
/// [`NewsMessage::group_id`] for the measurement and for what the old claim
/// rested on. The same four bytes are the whole of a 610's group field, so
/// this is not a diagnostic-only field there.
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
        group_id: be32(payload, off + 0x08)?,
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
/// group id and message id and shifts every remaining field of it by 0x18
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

/// 610 News Message: **one bare record and nothing else** — the record of
/// [`parse_news_message_record`] with no 608 header in front of it (§7.6,
/// `CONFIRMED`, where the byte table below is also written down).
///
/// | `+0x00` | `u64be` | timestamp (§6.3) |
/// | `+0x08` | `u32be` | **group id** |
/// | `+0x0c` | `u32be` | message id |
/// | `+0x10` | `u32be` | 0 |
/// | `+0x14` | `u32be` | 0 |
/// | `+0x18` | `u16be` | body length |
/// | `+0x1c` | `u8` | poster display-name length |
/// | `+0x1d` | `u8` | poster login length |
/// | `+0x1e` | `u8` | title length |
/// | `+0x20` | | display name, login, title, then the body, padded to 4 |
///
/// **This used to read a 610 as a one-record 608, and the comment that said so
/// claimed the shape had never been captured.** It had not been looked for.
/// One probe against a stock `KDXServer.lexe` and one against ours, on the
/// same post in the same group, recovered it (`captures/rust5/probe610.txt`):
///
/// ```text
///                 vendor            ours
/// length          76                92
/// payload         the bare record   that record behind the 608's 0x10 header
/// record +0x08    the group id      the constant 1
/// ```
///
/// Both differences are load-bearing, which is the part no reasoning would
/// have produced. `captures/rust5/fix610_proxy.py` forwards a vendor client's
/// session byte for byte and rewrites nothing but the 610; against the same
/// server, in the same session, in the same client process:
///
/// * strip the header **and** write the group id → the post appears;
/// * strip the header only → the window stays frozen;
/// * write the group id only → the window stays frozen.
///
/// The client reaches this parser because it answers a 613 push with a 609 and
/// draws what the 610 replies (see the module header), so an unreadable 610 is
/// a News board that never changes rather than a cosmetic defect.
///
/// **A payload holding anything after the record is refused.** The record
/// parser has already checked that the payload holds all of *this* record, so
/// what is left to reject is a tail — and the tail case is exactly our own old
/// bytes: a 0x10-byte 608 header followed by a record parses at offset 0 as a
/// record with no strings and an empty body, because the header's zeros sit
/// where the three length bytes belong. "Read the first record and ignore the
/// rest" would turn the shape this function was written to stop sending into a
/// plausible-looking empty post. A caller that wants a run of records wants
/// [`parse_news_messages`], which reports *why* a walk failed through its
/// `desync`.
pub fn parse_news_message(payload: &[u8]) -> Option<NewsMessage> {
    let (message, stride) = parse_news_message_record(payload, 0)?;
    if payload.len() > stride {
        return None;
    }
    Some(message)
}

/// One padded 608/610 record — **the same bytes in both**, which is why both
/// builders go through here and neither writes a record of its own.
///
/// 610 is this record alone and 608 is a header followed by a run of them, so
/// any difference between the two can only be a bug. It was two bugs:
/// [`build_news_message`] delegated to [`build_news_messages`] and so shipped
/// a header no 610 carries, and both wrote a constant 1 at `+0x08` where the
/// group id belongs. Sharing the writer makes the first impossible to
/// reintroduce and the second impossible to fix in only one of the two places.
///
/// `group_id` is written at `+0x08` and `m.group_id` is not read: see
/// [`NewsMessage::group_id`]. The body length goes out as a `u16be`; writing
/// only its low byte truncates any post over 255 bytes and desynchronises the
/// reader, which is the same trap [`parse_news_message_record`] carries from
/// the other side.
///
/// The pad is zeros. A vendor server's is leftover buffer — `72 20`, `bb ec`
/// in `captures/rust5/probe608.txt` — so a test that pins vendor bytes must
/// not treat the pad as part of what is being matched.
fn build_news_message_record(group_id: u32, m: &NewsMessage) -> Vec<u8> {
    let from = wire_capped(&m.from, 255);
    let login = wire_capped(&m.login, 255);
    let title = wire_capped(&m.title, 255);
    // The length field is 16 bits, so this is the largest body that can be
    // described; the vendor's own cap on a post is BODY_MAX, enforced by the
    // poster rather than here.
    let body = wire_capped(&m.body, 0xffff);
    let mut rec = vec![0u8; MESSAGE_RECORD_HEAD];
    rec[0x00..0x08].copy_from_slice(&m.timestamp.to_be_bytes());
    // The group id, from the argument. Four bytes, and both of the things that
    // kept a vendor client's News window frozen were here or in front of it.
    rec[0x08..0x0c].copy_from_slice(&group_id.to_be_bytes());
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
    rec
}

/// 608, for a server: the header, then one padded record per message.
///
/// Every record's `+0x08` carries `group_id`, the same value the header opens
/// with. That is what a stock server sends — its 608 for group 2 reads
/// `00 00 00 02` in the header and in all five records
/// (`captures/rust5/probe608.txt`) — and it is a change from the constant 1
/// this builder used to write, which was indistinguishable from the group id
/// as long as every capture came from group 1.
pub fn build_news_messages(group_id: u32, msgs: &[NewsMessage]) -> Vec<u8> {
    let mut out = vec![0u8; MESSAGES_HEADER_LEN];
    out[0x00..0x04].copy_from_slice(&group_id.to_be_bytes());
    out[0x04..0x08].copy_from_slice(&MESSAGES_HEADER_WORD.to_be_bytes());
    out[0x0c..0x10].copy_from_slice(&(msgs.len() as u32).to_be_bytes());
    for m in msgs {
        out.extend_from_slice(&build_news_message_record(group_id, m));
    }
    out
}

/// 610, for a server: **the bare record**, no header (§7.6).
///
/// Not a one-record 608, which is what this used to build: the vendor's 610
/// for a given post is 76 bytes where ours was 92, and the vendor client
/// cannot read the longer one — see [`parse_news_message`] for the capture and
/// for the proxy run that showed the header and the `+0x08` group id are each
/// necessary and only jointly sufficient.
///
/// The signature keeps the group id because the record needs it and a 610 has
/// nowhere else to put it: `group_id` here is the group the 609 asked about.
pub fn build_news_message(group_id: u32, msg: &NewsMessage) -> Vec<u8> {
    build_news_message_record(group_id, msg)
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

// --- 613 and 614, the news notifications (§7.2) -----------------------------

/// The payload 613 News Message Posted and 614 News Message Deleted share, in
/// bytes (§7.2, `CONFIRMED`).
pub const NEWS_NOTICE_LEN: usize = 12;

/// What a 613 or a 614 carries (§7.2, `CONFIRMED`).
///
/// | `+0x00` | `u32be` | newsgroup id |
/// | `+0x04` | `u32be` | the message that appeared or disappeared |
/// | `+0x08` | `u32be` | messages in the group **after** the change |
///
/// One shape for both types: 613 names the post that was just made, 614 the
/// post that was just removed, and the third word is the new count either way.
/// Twelve bytes exactly — see [`parse_news_notice`] for why the length is
/// checked rather than trusted.
///
/// Recovered by driving a stock `KDXServer.lexe` with two logged-in clients
/// and dumping both links frame by frame, header included
/// (`impl` has no probe for this; the run is described in
/// [`parse_news_notice`]). It replaces a doc comment that said the vendor's
/// payload had never been captured, which was true of the archive and not of
/// the server sitting in `vendor/`.
///
/// **`message_id` is an id and not a second count**, and the two are easy to
/// confuse because on a stock `General News` they agree for every post anyone
/// tries first: its Welcome post is id 1, so post two is id 2 in a group of 2
/// and post three is id 3 in a group of 3. They come apart the moment the
/// group is not `General News`. Measured on a brand-new group: the first post
/// is **id 2** in a group of 1, the next two are ids 3 and 4, and after
/// deleting id 3 the next post is id 5 in a group of 3. Sending the count here
/// would name a message that exists on a fresh group and the wrong one
/// everywhere else.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NewsNotice {
    /// The group the change happened in — `+0x00`.
    pub group_id: u32,
    /// The post that was made (613) or removed (614) — `+0x04`. Ids are the
    /// server's to assign, are 1-based within their group, are never reused,
    /// and do not start at 1 on a group the server did not create itself.
    pub message_id: u32,
    /// How many messages the group holds **after** the change — `+0x08`. The
    /// same number that group's 606 record then carries at `+0x10` and its 608
    /// header at `+0x0c`, so a client can update its Count column from this
    /// alone without re-issuing 605 or 607.
    pub count: u32,
}

/// 613 or 614 — the twelve bytes of [`NewsNotice`] (§7.2, `CONFIRMED`).
///
/// **These arrive as pushes, not as replies.** Counter 0 and the server's own
/// per-connection reference, so a client waiting for a reply-framed 613
/// correlated on its 611's reference waits forever; `kdx-cli`'s `news post`
/// already learned that the expensive way. They go to **every** connected
/// client, the poster included and clients that have never sent a news request
/// at all — an observer that had issued neither 605 nor 607 received them.
///
/// The recovering run, against a stock `KDXServer.lexe` in the container
/// `docker/vendor_server.sh` builds: two clean-room `impl/kdx` clients log in,
/// one posts and deletes while the other only listens, and every inbound frame
/// on both links is printed with its full header. A 611 from the poster
/// produced a 12-byte 613 on both links — `00000001 00000002 00000002` for the
/// second post into `General News` — and a 612 produced a 12-byte 614,
/// `00000001 00000001 00000002`, group 1, the message just deleted, two left.
/// The frames are in `captures/vendor-613-614-notify.log`, which also carries
/// the negative result [`create_newsgroup`], [`set_newsgroup`] and
/// [`delete_newsgroup`] cite: 600, 604 and 601 push nothing at all.
///
/// **The length is checked exactly.** A shorter payload cannot be a 613 and a
/// longer one is not the message this parser claims to read; both are refused
/// rather than read from the first twelve bytes and hoped for. The shape this
/// replaced accepted any payload of four bytes or more, which is how a 4-byte
/// 613 of our own went unnoticed for as long as it did.
pub fn parse_news_notice(payload: &[u8]) -> Option<NewsNotice> {
    if payload.len() != NEWS_NOTICE_LEN {
        return None;
    }
    Some(NewsNotice {
        group_id: be32(payload, 0x00)?,
        message_id: be32(payload, 0x04)?,
        count: be32(payload, 0x08)?,
    })
}

/// 613 or 614, for a server: the twelve bytes of a [`NewsNotice`].
pub fn build_news_notice(notice: &NewsNotice) -> [u8; NEWS_NOTICE_LEN] {
    let mut out = [0u8; NEWS_NOTICE_LEN];
    out[0x00..0x04].copy_from_slice(&notice.group_id.to_be_bytes());
    out[0x04..0x08].copy_from_slice(&notice.message_id.to_be_bytes());
    out[0x08..0x0c].copy_from_slice(&notice.count.to_be_bytes());
    out
}

/// 613 News Message Posted, for a server: the group, the id the new post was
/// given, and the group's count including it.
///
/// **Push this to every connected session, the poster's included**, with
/// counter 0 and the sender's own reference — not as a reply to the 611. A
/// server that answers 611 with a reply-framed 613 leaves the Count at 0 and
/// the message pane empty until the user reconnects, which is the bug this
/// shape was recovered to fix.
///
/// **It is necessary and not sufficient.** The comment this replaces said the
/// vendor client redraws its News window "from this and from nothing else",
/// which was inference from a fixed defect rather than an observation: the
/// client answers the 613 with a 609 for the `(group, message)` it names and
/// draws the **610** that comes back (`captures/rust5/tapA-full.txt`). Our 613
/// is byte-identical to the vendor's and the window still never moved, because
/// our 610 was the wrong shape — six posts, count frozen, in the same client
/// process where the same client updated fine against a stock server. See
/// [`parse_news_message`]. A server that sends this must be able to answer the
/// 609 that follows it.
pub fn build_news_posted(group_id: u32, message_id: u32, count: u32) -> [u8; NEWS_NOTICE_LEN] {
    build_news_notice(&NewsNotice {
        group_id,
        message_id,
        count,
    })
}

/// 614 News Message Deleted, for a server: the group, the post that went, and
/// the count left behind. Pushed exactly as [`build_news_posted`] is.
///
/// A stock server sends **nothing at all** — no 614, no type-1, no error — for
/// a 612 it cannot carry out, so a server that has nothing to delete should
/// stay silent rather than invent a notification. Measured three ways against
/// `KDXServer.lexe`: a message id the group does not hold, the message id 0,
/// and a group id no server ever issued. All three drew silence, watched six
/// seconds each (`captures/vendor-613-614-notify.log`).
pub fn build_news_deleted(group_id: u32, message_id: u32, count: u32) -> [u8; NEWS_NOTICE_LEN] {
    build_news_notice(&NewsNotice {
        group_id,
        message_id,
        count,
    })
}

/// The newsgroup id out of a 613, for a caller that wants only that.
///
/// A narrow view onto [`parse_news_notice`] and bound by the same exact length
/// check; [`NewsNotice`] is what a client that means to update a window wants.
pub fn parse_news_posted(payload: &[u8]) -> Option<u32> {
    Some(parse_news_notice(payload)?.group_id)
}

/// `(group id, message id)` out of a 614 — the same narrow view as
/// [`parse_news_posted`], dropping the count.
pub fn parse_news_deleted(payload: &[u8]) -> Option<(u32, u32)> {
    let n = parse_news_notice(payload)?;
    Some((n.group_id, n.message_id))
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

/// 600 Create Newsgroup -> a type-1 `0/0` naming 600, and **nothing else**
/// (§7.2, `CONFIRMED`).
///
/// No 606 refresh follows, to the requester or to anybody: a stock
/// `KDXServer.lexe` answers the create with `00000000 00000258` and stops
/// there, and an observer watched for eight seconds after the create received
/// no frame at all. A client that wants the new group in its list re-issues
/// 605 itself. See [`parse_news_notice`] for the run and the artifact.
///
/// This replaces a comment that promised "a 606 refresh pushed to every
/// connected client", which no server has ever sent.
///
/// The id in `spec` is forced to 0: 0 is what makes the record a create, and
/// sending a create with an id set is how a caller reusing a 603 accidentally
/// asks for something the server has no handler for.
pub fn create_newsgroup(conn: &mut Conn, spec: &NewsgroupSpec) -> Result<(), ConnError> {
    let mut spec = spec.clone();
    spec.group_id = 0;
    conn.send_message(op::CREATE_NEWSGROUP, &build_newsgroup(&spec))
}

/// 604 Set Newsgroup -> a type-1 `0/0` naming 604, and **nothing else**
/// (§7.6, `CONFIRMED`).
///
/// The ack is the whole answer: `00000000 0000025c` and no 606, not to the
/// editor and not to anyone watching. Measured on a stock `KDXServer.lexe`
/// with a second client idle on the same server; see [`parse_news_notice`].
///
/// The editor's own window is therefore *not* redrawn by the server. That
/// looks like a gap and is not one — it is what the vendor does, and the
/// vendor client re-reads the list on its own. The comment this replaces
/// reasoned from "the ack carries no list, so a server has to push it to
/// somebody" to a pushed 606; the reasoning was sound and the conclusion was
/// wrong, which is why it is measured now rather than argued.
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

/// 601 Delete Newsgroup -> a type-1 `0/0` naming 601, and **nothing else**
/// (§7.2, `CONFIRMED`).
///
/// `00000000 00000259` on the requester's link and silence on the observer's.
/// The settling run this comment used to ask for has been run — the one in
/// [`parse_news_notice`] — and it answered no 606 for 601, exactly as for 600
/// and 604.
pub fn delete_newsgroup(conn: &mut Conn, group_id: u32) -> Result<(), ConnError> {
    conn.send_message(op::DELETE_NEWSGROUP, &build_delete_newsgroup(group_id))
}

/// 607 -> 608 News Messages, every post in the group.
pub fn get_news_messages(conn: &mut Conn, group_id: u32) -> Result<(), ConnError> {
    conn.send_message(op::GET_NEWS_MESSAGES, &build_get_news_messages(group_id))
}

/// 609 -> 610 News Message. Message ids are 1-based within their group and are
/// never reused, so take one from a 608 record rather than counting.
///
/// **This is what a client sends when a 613 arrives**, and the 610 that comes
/// back is a bare record (module header, [`parse_news_message`]) — a client
/// that treats 613 as the whole notification shows a post only after the next
/// 607.
pub fn get_news_message(conn: &mut Conn, group_id: u32, message_id: u32) -> Result<(), ConnError> {
    conn.send_message(
        op::GET_NEWS_MESSAGE,
        &build_get_news_message(group_id, message_id),
    )
}

/// 612 -> a pushed 614 News Message Deleted, and no reply.
///
/// Framed exactly as the 613 in [`post_news_message`] is: counter 0, the
/// server's own reference, every connected client, and no type-1 alongside it.
/// A 612 naming a message the group does not hold draws **nothing at all**.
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

/// 611 Post News Message -> a pushed 613 News Message Posted, and no reply.
///
/// **There is no type-1 for a 611.** A stock `KDXServer.lexe` answers the post
/// with the 613 alone — no `0/0` ack, no 606 — so a caller that waits for a
/// type-1 before believing the post went out waits forever.
///
/// **613 is not framed as a reply either**, so it cannot be correlated with
/// the 611's reference; see [`parse_news_notice`] for the framing and for the
/// run that recovered it.
///
/// **A 613 alone is not proof the post landed.** A well-formed post may be
/// acknowledged with 613 and then *silently discarded* unless the account's
/// class bit is set in the group's post mask — the `u32be` at record `+0x1c`,
/// bit 31 = class 0 (§7.6; `0x0805d81e` tests `bit[class]` of the per-group
/// ACL). This is an authorisation outcome, not a format error, and nothing on
/// the wire distinguishes the two.
///
/// The explanation that used to sit here — *"a stock `General News` grants
/// post rights to class 0 only, so a non-admin gets 613 and no message"* — is
/// `OPEN` and no longer supported: it came from reading `+0x20` as the post
/// mask. The stock group's post mask at `+0x1c` is `ffffffff`, every class,
/// and the vendor client's Edit dialog agrees. The 613-without-a-message
/// behaviour was observed and the handler's `bit[class]` test is read from the
/// binary; only the class-0 story died with the old reading, so a client must
/// still expect 613 without the message appearing and must not conclude from a
/// silent drop that it knows which mask refused it.
///
/// What *is* now measurable is the 613's third word. It carries the group's
/// message count after the change, so a client that keeps the count it last
/// saw can tell a stored post from a dropped one: the count advances for a
/// post that landed and would not for one that did not. On this run it
/// advanced every time, including into a group whose post mask was all zeros
/// — a class-0 account is not refused by an empty mask, so the run did not
/// reproduce a drop and does not contradict the observation of one either.
///
/// The paragraph this replaces said *"the server also never pushes a new
/// post: after 613 a client has to re-issue 607 to see its own message"*, and
/// that 600, 601 and 604 *do* push a 606. **Both halves were exactly backwards
/// and both are now measured.** The server pushes 613 to every client for
/// every post, and pushes nothing whatsoever for 600, 601 or 604. The polling
/// `impl/kdx_gui.py` does on an 0.8-second timer is a workaround for a push
/// this project was not listening for, not for one the vendor omits.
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
// agreeing with ourselves.
//
// **With one exception: the two access masks (§7.6).** There the Python is
// wrong, so the goldens below differ from it at `+0x18..+0x28` and nowhere
// else, and the authority for those sixteen bytes is the vendor client's own
// record rather than `impl/kdx`. See
// `the_vendor_clients_own_record_lets_the_administrator_read_and_post`. The capture-backed tests read the vendor's own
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

    /// The inverse of [`hexs`], so a capture's bytes can be pasted as the
    /// hexdump they were printed as rather than hand-transcribed into a byte
    /// array. Whitespace is ignored; anything else panics the test.
    fn unhex(s: &str) -> Vec<u8> {
        let digits: Vec<u8> = s
            .bytes()
            .filter(|c| !c.is_ascii_whitespace())
            .collect::<Vec<u8>>();
        assert_eq!(digits.len() % 2, 0, "an even number of hex digits");
        digits
            .chunks(2)
            .map(|pair| {
                let t = std::str::from_utf8(pair).expect("ascii hex");
                u8::from_str_radix(t, 16).unwrap_or_else(|_| panic!("{t:?} is not hex"))
            })
            .collect()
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

    /// One 608 record, likewise. `gid` goes to `+0x08`, which is the group id
    /// and was long written here as a literal 1 - a helper that hard-codes the
    /// value under test cannot fail when the value is wrong.
    fn synth_message(
        gid: u32,
        id: u32,
        from: &str,
        login: &str,
        title: &str,
        body: &str,
    ) -> Vec<u8> {
        let mut rec = vec![0u8; 0x20];
        rec[0x08..0x0c].copy_from_slice(&gid.to_be_bytes());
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

    /// The stock `General News` 603 record a fresh vendor server sends
    /// (§7.6), offsets spelled out.
    ///
    /// The sixteen bytes from `+0x18` are written as *bytes* and never through
    /// [`NewsgroupSpec`]'s mask fields: what they mean is the thing under
    /// test, so building them out of the reading being tested would prove
    /// nothing.
    ///
    /// `+0x10` is the stock group's real timestamp from
    /// `captures/newsgroup-probe.log`. It used to be left zero here, which
    /// made the helper agree with the wrong story about that field — the one
    /// record in the repository that disproves "the vendor sends zeros at
    /// `+0x10`" was the one the tests had quietly zeroed.
    fn stock_general_news() -> Vec<u8> {
        let mut rec = vec![0u8; NEWSGROUP_RECORD_LEN];
        rec[0x00..0x04].copy_from_slice(&STOCK_GROUP_ID.to_be_bytes());
        rec[0x10..0x18].copy_from_slice(&[0x00, 0x00, 0x03, 0xa2, 0x72, 0xa9, 0x1f, 0x92]);
        rec[0x18..0x20].copy_from_slice(&[0xff; 8]);
        rec[0x20..0x28].copy_from_slice(&[0x01, 0, 0, 0, 0, 0, 0, 0]);
        rec[0x30..0x34].copy_from_slice(&[0x00, 0x01, 0x00, 0x32]);
        rec[0x3c] = 12;
        rec.extend_from_slice(b"General News");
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
    fn newsgroup_records_are_pinned_byte_for_byte() {
        let a = build_create_newsgroup("General News", "");
        assert_eq!(a.len(), 76);
        assert_eq!(
            hexs(&a),
            concat!(
                "00000000",                                 // +0x00 id 0 - this is a create
                "0000000000000000000000000000000000000000", // +0x04..+0x18, timestamp included
                "ffffffff",                                 // +0x18 read: every class
                "80000000",                                 // +0x1c post: class 0, bit 31
                "0000000000000000",                         // +0x20 unknown, written zero
                "0000000000000000",                         // +0x28, zero
                "00000032",                                 // +0x30 unknown 0, +0x32 archive 50
                "0000000000000000",                         // +0x34, zero
                "0c000000",                                 // name 12, description 0
                "47656e6572616c204e657773",                 // "General News"
            )
        );

        // The record `impl/newsgroup_probe.py` phase 3 sent and
        // captures/newsgroup-probe.log shows read back - which is what makes
        // 603 and the 600/604 record the same record - with the two masks
        // written the way §7.6 now says. The probe's own mask bytes are not
        // reused here: it sent 05 00 00 00 00 00 00 00 at +0x18 and
        // 04 00 00 00 00 00 00 00 at +0x20, which read correctly is read
        // 0x05000000, post 0x00000000, and a "post bitmap" that landed
        // entirely in the unknown eight bytes where it decided nothing.
        //
        // Read and post are given different values on purpose: a builder that
        // wrote one word twice, or wrote the two in the wrong order, would
        // still pass a test in which they are equal.
        let b = build_newsgroup(&NewsgroupSpec {
            group_id: 2,
            name: "Probe Group".into(),
            description: "made by the probe".into(),
            archive_kb: 123,
            read_mask: class_mask(&[0, 2]),
            post_mask: POST_ADMIN_ONLY,
            unknown_30: 0,
        });
        assert_eq!(b.len(), 92);
        assert_eq!(
            hexs(&b),
            concat!(
                "00000002",                                 // +0x00 group 2 - an edit
                "0000000000000000000000000000000000000000", // +0x04..+0x18
                "a0000000",                                 // +0x18 read: classes 0 and 2
                "80000000",                                 // +0x1c post: class 0
                "0000000000000000",                         // +0x20 unknown, written zero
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
                "ffffffff", // +0x18 read
                "80000000", // +0x1c post
                "0000000000000000",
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
    fn access_masks_count_down_from_bit_31() {
        assert_eq!(class_mask(&[0]), 0x8000_0000);
        assert_eq!(class_mask(&[]), 0);
        assert_eq!(READ_ALL, 0xffff_ffff);
        assert_eq!(POST_ADMIN_ONLY, 0x8000_0000);
        // Class 0 is bit 31 and class 31 is bit 0, so an id of 32 or more has
        // no slot at all and is dropped rather than refused. The superseded
        // reading accepted ids up to 63 and put class 7 where the vendor puts
        // class 0 - which is the whole bug, visible in one line:
        assert_eq!(class_mask(&[7]), 0x0100_0000);
        assert_eq!(mask_classes(0x8000_0000), vec![0]);

        assert_eq!(class_mask(&[0, 1, 31]), 0xc000_0001);
        assert_eq!(class_mask(&[32, 63, 64, 200]), 0);
        assert_eq!(
            mask_classes(READ_ALL),
            (0u8..ACCESS_CLASSES).collect::<Vec<u8>>()
        );
        assert_eq!(mask_classes(POST_ADMIN_ONLY), vec![0]);
        assert_eq!(mask_classes(class_mask(&[3, 30])), vec![3, 30]);
        assert_eq!(mask_classes(0), Vec::<u8>::new());
    }

    #[test]
    fn the_vendor_clients_own_record_lets_the_administrator_read_and_post() {
        // The 600 the vendor client's New Newsgroup dialog sends when it is
        // asked for "Administrator: Read, Post" and nothing else (§7.6): the
        // read mask at +0x18 and the post mask at +0x1c are both 80000000 and
        // the eight unknown bytes at +0x20 are zero. A stock vendor server
        // stores it verbatim and then lets Administrator read AND post.
        //
        // Written at literal offsets and not through build_newsgroup, for the
        // reason this module's test banner gives: a record built with the same
        // layout the parser assumes proves only that the two agree.
        let mut vendor = vec![0u8; NEWSGROUP_RECORD_LEN];
        vendor[0x18..0x1c].copy_from_slice(&[0x80, 0x00, 0x00, 0x00]);
        vendor[0x1c..0x20].copy_from_slice(&[0x80, 0x00, 0x00, 0x00]);
        vendor[0x32..0x34].copy_from_slice(&ARCHIVE_DEFAULT_KB.to_be_bytes());
        vendor[0x3c] = 10;
        vendor.extend_from_slice(b"Admin Only");
        assert_eq!(vendor.len(), NEWSGROUP_RECORD_LEN + 10);

        let info = parse_newsgroup_info(&vendor).expect("the vendor client's own record");
        assert_eq!(info.read_mask, 0x8000_0000);
        assert_eq!(info.post_mask, 0x8000_0000);
        assert_eq!(mask_classes(info.read_mask), vec![0]);
        assert_eq!(mask_classes(info.post_mask), vec![0]);

        // The same test kdx-server's state::class_allowed applies, spelled out
        // here rather than imported: this crate owns the wire convention and
        // has to pin it on its own bytes.
        let allows = |mask: u32, class_id: u8| {
            class_id < ACCESS_CLASSES && mask & (1u32 << (31 - u32::from(class_id))) != 0
        };
        assert!(
            allows(info.read_mask, 0),
            "Administrator must be able to read"
        );
        assert!(
            allows(info.post_mask, 0),
            "Administrator must be able to post"
        );
        assert!(
            !allows(info.read_mask, 1),
            "no other class was granted read"
        );
        assert!(
            !allows(info.post_mask, 1),
            "no other class was granted post"
        );

        // The bug, pinned. Under the superseded reading these same bytes were
        // two 8-byte bitmaps at +0x18 and +0x20 indexed byte[id/8], bit
        // 1 << (id%8): the 80 in byte 0 of +0x18 is class 7, the 80 in its
        // byte 4 is class 39, and +0x20 - all zeros - meant nobody may post.
        // "Classes 7 and 39 may read, nobody may post" is how the creator got
        // locked out of the group he had just made.
        assert_ne!(info.post_mask, 0, "the old reading read the post mask as 0");
        assert!(!mask_classes(info.read_mask).contains(&7));

        // And the other direction: asking this crate for the same group gives
        // the vendor client's bytes back, in a 600 and in a 603 alike.
        let built = build_newsgroup(&NewsgroupSpec {
            name: "Admin Only".into(),
            read_mask: class_mask(&[0]),
            post_mask: class_mask(&[0]),
            ..Default::default()
        });
        assert_eq!(hexs(&built), hexs(&vendor));
        assert_eq!(
            hexs(&built),
            concat!(
                "00000000",                                 // +0x00 id 0 - a create
                "0000000000000000000000000000000000000000", // +0x04..+0x18
                "80000000",                                 // +0x18 read: class 0
                "80000000",                                 // +0x1c post: class 0
                "0000000000000000",                         // +0x20 unknown, written zero
                "0000000000000000",                         // +0x28
                "00000032",                                 // +0x30 unknown 0, +0x32 archive 50
                "0000000000000000",                         // +0x34
                "0a000000",                                 // name 10, description 0
                "41646d696e204f6e6c79",                     // "Admin Only"
            )
        );
        let echoed = build_newsgroup_info(&info);
        assert_eq!(hexs(&echoed), hexs(&vendor));
        assert_eq!(&echoed[0x20..0x28], &[0u8; 8]);
        assert_eq!(parse_newsgroup_info(&echoed), Some(info));
    }

    #[test]
    fn the_defaults_are_read_all_and_admin_post_and_not_a_derived_zero() {
        let d = NewsgroupSpec::default();
        assert_eq!(d.archive_kb, ARCHIVE_DEFAULT_KB as u32);
        assert_eq!(d.read_mask, READ_ALL);
        assert_eq!(d.post_mask, POST_ADMIN_ONLY);
        assert_eq!(d.group_id, 0);
        // These are *not* the stock group's masks - General News lets every
        // class post. They are what the old defaults meant to say, written in
        // the bits that say it: everyone reads, Administrator posts.
        assert_eq!(mask_classes(d.read_mask).len(), ACCESS_CLASSES as usize);
        assert_eq!(mask_classes(d.post_mask), vec![0]);
    }

    // -- the 603 record ------------------------------------------------------

    #[test]
    fn the_stock_groups_archive_word_reads_50_and_not_65586() {
        // protocol.md §7.6 quotes the stock group's four bytes at +0x30 as
        // 00 01 00 32. As a u32be at +0x30 that is 65586; as a u16be at +0x32
        // it is 50, the documented default, and the server stores 50.
        let info = parse_newsgroup_info(&stock_general_news()).expect("a whole 0x40 record");
        assert_eq!(info.archive_kb, ARCHIVE_DEFAULT_KB);
        assert_eq!(info.unknown_30, 1);
        assert_eq!(info.group_id, STOCK_GROUP_ID);
        assert_eq!(info.name, "General News");
        assert_eq!(info.description, "");
    }

    #[test]
    fn the_stock_groups_masks_are_both_every_class_and_0x20_is_not_one() {
        // General News holds ff ff ff ff ff ff ff ff from +0x18 and
        // 01 00 00 00 00 00 00 00 from +0x20, and the vendor client's own Edit
        // dialog shows EVERY class as "Read, Post". That is only possible if
        // the eight ff bytes are the two masks - ffffffff read, ffffffff post
        // - and it is impossible if +0x20 is the post mask, since 01 00 00 00
        // grants post to one class where the dialog grants it to all of them.
        let info = parse_newsgroup_info(&stock_general_news()).expect("a whole 0x40 record");
        assert_eq!(info.read_mask, READ_ALL);
        assert_eq!(info.post_mask, READ_ALL);
        assert_eq!(mask_classes(info.read_mask).len(), ACCESS_CLASSES as usize);
        assert_eq!(mask_classes(info.post_mask).len(), ACCESS_CLASSES as usize);

        // The 01 at +0x20 is carried nowhere: it is not a mask, it has no
        // field, and moving it must not move any decision. Under the old
        // reading this byte alone decided who could post.
        let mut without = stock_general_news();
        without[0x20..0x28].copy_from_slice(&[0u8; 8]);
        assert_eq!(
            parse_newsgroup_info(&without),
            parse_newsgroup_info(&stock_general_news())
        );
    }

    #[test]
    fn the_603_timestamp_is_the_newest_posts_and_not_the_groups_age() {
        // Two 603 records a stock vendor server sent for the SAME newsgroup,
        // before and after a single 611, written at literal offsets rather
        // than through the builders - the builders are what they check. The
        // group was made with the vendor client's own defaults (Administrator
        // reads and posts, 50 KB archived).
        //
        // Exactly two fields move between the two records: +0x10 and +0x30.
        let vendor = |stamp: [u8; 8], posts: u16| {
            let mut r = vec![0u8; NEWSGROUP_RECORD_LEN];
            r[0x00..0x04].copy_from_slice(&2u32.to_be_bytes());
            r[0x10..0x18].copy_from_slice(&stamp);
            r[0x18..0x1c].copy_from_slice(&[0x80, 0x00, 0x00, 0x00]);
            r[0x1c..0x20].copy_from_slice(&[0x80, 0x00, 0x00, 0x00]);
            r[0x30..0x32].copy_from_slice(&posts.to_be_bytes());
            r[0x32..0x34].copy_from_slice(&ARCHIVE_DEFAULT_KB.to_be_bytes());
            r[0x3c] = 8;
            r[0x3d] = 15;
            r.extend_from_slice(b"TS Probetimestamp probe");
            r
        };
        // The eight bytes the post's own 608 record carried at its +0x00.
        const AFTER_THE_POST: [u8; 8] = [0x00, 0x00, 0x03, 0xa2, 0x7a, 0xc9, 0x2d, 0xf2];

        let fresh = parse_newsgroup_info(&vendor([0u8; 8], 0)).expect("a whole 0x40 record");
        assert_eq!(
            fresh.timestamp, 0,
            "a group nobody has posted to has no timestamp - not a creation time"
        );
        assert_eq!(fresh.unknown_30, 0);

        let posted = parse_newsgroup_info(&vendor(AFTER_THE_POST, 1)).expect("a whole record");
        assert_eq!(
            posted.timestamp,
            u64::from_be_bytes(AFTER_THE_POST),
            "one 611 later, +0x10 is that post's own stamp"
        );
        assert_eq!(posted.unknown_30, 1, "and +0x30 has counted it");
        // The post moved two fields, not the record.
        assert_eq!(posted.name, fresh.name);
        assert_eq!(posted.description, fresh.description);
        assert_eq!(posted.read_mask, fresh.read_mask);
        assert_eq!(posted.post_mask, fresh.post_mask);
        assert_eq!(posted.archive_kb, fresh.archive_kb);

        // Both records rebuilt byte for byte, which is the whole claim: a
        // server that holds the right number sends the vendor's bytes.
        assert_eq!(
            hexs(&build_newsgroup_info(&fresh)),
            hexs(&vendor([0u8; 8], 0))
        );
        assert_eq!(
            hexs(&build_newsgroup_info(&posted)),
            hexs(&vendor(AFTER_THE_POST, 1))
        );

        // Why +0x10 is not simply forced to zero here. "The vendor sends
        // zeros" is true only of a group with no posts; the stock General News
        // has its Welcome post, so its own 603 carries that post's stamp, and
        // a builder that zeroed the field would trade our divergence for the
        // opposite one.
        let stock = parse_newsgroup_info(&stock_general_news()).expect("a whole record");
        assert_ne!(stock.timestamp, 0);
        assert_eq!(
            &build_newsgroup_info(&stock)[0x10..0x18],
            &stock_general_news()[0x10..0x18]
        );

        // One number, two records: what a server puts at 603 +0x10 is what it
        // must put at that group's 606 +0x00 (the record starts at +0x04, past
        // the count).
        let list = build_newsgroup_list(&[Newsgroup {
            group_id: posted.group_id,
            timestamp: posted.timestamp,
            messages: posted.unknown_30,
            name: posted.name.clone(),
            description: posted.description.clone(),
        }]);
        assert_eq!(&list[0x04..0x0c], &AFTER_THE_POST);

        // And a client cannot hand the timestamp back even holding the record
        // it came in: NewsgroupSpec has no field for it, so a 600 or 604 built
        // from this 603 leaves +0x10 zero. (A stock vendor server discards a
        // non-zero +0x10 in a create in any case - one carrying
        // 00 00 00 00 11 22 33 44 makes a group whose 603 reads zeros.)
        let echo = build_newsgroup(&NewsgroupSpec {
            group_id: posted.group_id,
            name: posted.name.clone(),
            description: posted.description.clone(),
            archive_kb: u32::from(posted.archive_kb),
            read_mask: posted.read_mask,
            post_mask: posted.post_mask,
            ..Default::default()
        });
        assert_eq!(&echo[0x10..0x18], &[0u8; 8]);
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
        // The two masks are two words, and the unknown eight bytes after them
        // go out zero.
        assert_eq!(be32(&built, 0x18), Some(class_mask(&[0, 1])));
        assert_eq!(be32(&built, 0x1c), Some(POST_ADMIN_ONLY));
        assert_eq!(&built[0x20..0x28], &[0u8; 8]);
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
        assert_eq!(info.read_mask, READ_ALL);
        assert_eq!(info.post_mask, POST_ADMIN_ONLY);
        // Zero at +0x10 because a client never fills it: those eight bytes
        // are the group's newest-post timestamp and the server owns them. A
        // stock group's own 603 carries a real one.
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
                synth_message(9, 1, "probe", "admin", "long", &body),
                synth_message(9, 2, "probe", "admin", "after", "short"),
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
        let payload = synth_messages_payload(
            1,
            1,
            &[synth_message(1, 1, "KDX", "KDX", "Welcome", "hello")],
        );
        // +0x04 is the constant 7 and not the count: reading it there would
        // ask for seven messages from a payload holding one.
        assert_eq!(be32(&payload, 0x04), Some(7));
        assert_eq!(be32(&payload, 0x0c), Some(1));
        let got = parse_news_messages(&payload);
        assert_eq!(got.count, 1);
        assert_eq!(got.messages.len(), 1);
        assert_eq!(got.desync, None);
        // The first record starts at 0x10, so its own timestamp, group id and
        // message id are its own - not header fields. A 0x28 header would
        // shift every remaining field of this record by exactly 0x18 and make
        // the stock Welcome post look like a different structure.
        assert_eq!(got.messages[0].id, 1);
        assert_eq!(got.messages[0].group_id, 1);
        assert_eq!(got.messages[0].from, "KDX");
        assert_eq!(got.messages[0].login, "KDX");
        assert_eq!(got.messages[0].title, "Welcome");
        // 610 is NOT this shape: it is the record alone. A one-record 608 is
        // refused rather than read for its first record, because these very
        // bytes are what a 610 of ours used to be.
        assert_eq!(parse_news_message(&payload), None);
        let one = build_news_message(1, &got.messages[0]);
        assert_eq!(hexs(&one), hexs(&payload[MESSAGES_HEADER_LEN..]));
        assert_eq!(parse_news_message(&one).as_ref(), got.messages.first());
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
        let mut rec = synth_message(1, 1, "a", "b", "c", "d");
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
        // §7.6: a 613/614 payload is exactly NEWS_NOTICE_LEN. Anything
        // shorter is refused rather than read for the fields that happen to
        // fit -- the old 4- and 8-byte readings were this project's own
        // invention and both were wrong.
        for n in 0..NEWS_NOTICE_LEN {
            assert_eq!(parse_news_posted(&vec![0u8; n]), None, "{n} bytes");
            assert_eq!(parse_news_deleted(&vec![0u8; n]), None, "{n} bytes");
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
        // The 12-byte notice: group id, the message the change is about, and
        // the group's count afterwards.
        assert_eq!(
            hexs(&build_news_posted(7, 8, 3)),
            "000000070000000800000003"
        );
        assert_eq!(
            hexs(&build_news_deleted(7, 8, 2)),
            "000000070000000800000002"
        );
        assert_eq!(parse_news_posted(&build_news_posted(7, 8, 3)), Some(7));
        assert_eq!(
            parse_news_deleted(&build_news_deleted(7, 8, 2)),
            Some((7, 8))
        );
    }

    #[test]
    fn a_613_round_trips_all_three_words() {
        // The three fields are distinct numbers on the wire, so the test uses
        // three distinct values: a builder that swapped two of them would
        // still pass if id and count agreed, and on a stock `General News`
        // they DO agree for every post anyone tries first (§7.2).
        let notice = NewsNotice {
            group_id: 0x0102_0304,
            message_id: 0x0506_0708,
            count: 0x090a_0b0c,
        };
        let wire = build_news_notice(&notice);
        assert_eq!(wire.len(), NEWS_NOTICE_LEN);
        assert_eq!(hexs(&wire), "0102030405060708090a0b0c");
        assert_eq!(parse_news_notice(&wire), Some(notice));

        // The vendor's own bytes, from `captures/vendor-613-614-notify.log`:
        // a fresh group 5, its third post given id 4, three messages after.
        let vendor = [
            0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x03,
        ];
        assert_eq!(
            parse_news_notice(&vendor),
            Some(NewsNotice {
                group_id: 5,
                message_id: 4,
                count: 3,
            })
        );
        assert_eq!(build_news_posted(5, 4, 3), vendor);
        // The 614 for deleting id 3 out of that same group.
        let vendor_del = [
            0x00, 0x00, 0x00, 0x05, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x02,
        ];
        assert_eq!(build_news_deleted(5, 3, 2), vendor_del);
        assert_eq!(parse_news_deleted(&vendor_del), Some((5, 3)));
        assert_eq!(parse_news_posted(&vendor_del), Some(5));
    }

    #[test]
    fn a_613_of_the_wrong_length_is_refused_at_either_end() {
        // Short AND long. The short half was already covered by the bounds
        // test; the long half is the one that matters for a parser that used
        // to read the first four bytes of whatever arrived, because a longer
        // payload is not the message this parser claims to read and reading
        // its head silently turns a protocol change into wrong numbers on a
        // user's screen.
        for n in 0..NEWS_NOTICE_LEN {
            assert_eq!(parse_news_notice(&vec![0u8; n]), None, "{n} bytes");
        }
        for n in NEWS_NOTICE_LEN + 1..NEWS_NOTICE_LEN + 40 {
            assert_eq!(parse_news_notice(&vec![0u8; n]), None, "{n} bytes");
            assert_eq!(parse_news_posted(&vec![0u8; n]), None, "{n} bytes");
            assert_eq!(parse_news_deleted(&vec![0u8; n]), None, "{n} bytes");
        }
        // Exactly 12 is the only accepted length.
        assert!(parse_news_notice(&[0u8; NEWS_NOTICE_LEN]).is_some());

        // The two shapes this project used to send are both refused now: the
        // 4-byte "613" and the 8-byte "614" were our own invention and are
        // what left the vendor client's News window empty (§7.2).
        assert_eq!(parse_news_notice(&[0, 0, 0, 1]), None);
        assert_eq!(parse_news_notice(&[0, 0, 0, 1, 0, 0, 0, 2]), None);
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

    /// A stock `KDXServer.lexe`'s own 610 and its own 608 record for a group
    /// that is **not** group 1 — the two things this file had wrong, pinned
    /// against bytes that neither builder nor parser here produced.
    ///
    /// Both dumps are of one post made through the vendor server into its
    /// group id 2 and read back two ways: `captures/rust5/probe610.txt` (a 609
    /// answered) and `probe608.txt` (a 607 answered). The hex is transcribed
    /// into the source rather than read through [`capture`] at run time
    /// because `captures/` is gitignored — vendor bytes are not redistributed
    /// — and a test that skips is no defence against the failure this pins.
    /// **Every other 608 record in this repository comes from group id 1**,
    /// where the group id and a constant 1 are the same four bytes, so a
    /// round trip through our own builder and our own parser agreed with
    /// itself for as long as the shape was wrong. These 172 bytes are the only
    /// thing in the file that can tell the two apart.
    #[test]
    fn the_vendors_610_is_a_bare_record_carrying_its_group_id() {
        // captures/rust5/probe610.txt, the vendor half: 76 bytes, where ours
        // was 92 for the same post.
        let vendor_610 = unhex(concat!(
            "000003a27be29845", // +0x00 timestamp
            "00000002",         // +0x08 GROUP ID - 2, not 1
            "00000006",         // +0x0c message id
            "0000000000000000", // +0x10, +0x14: zero
            "000d",             // +0x18 body length, 13
            "0000",             // +0x1a
            "08",               // +0x1c "from" length
            "05",               // +0x1d login length
            "10",               // +0x1e title length
            "00",               // +0x1f
            "70726f6265363130", // "probe610"
            "61646d696e",       // "admin"
            "70726f6265363130207375626a656374", // "probe610 subject"
            "70726f626536313020626f6479",       // "probe610 body"
            "0000",             // pad to round4(74)
        ));
        assert_eq!(vendor_610.len(), 76);

        // The parser reads the whole thing with no header to step over, and
        // +0x08 is the group, not a flag: `assert_ne` against 1 is the point
        // of choosing a capture from group 2.
        let got = parse_news_message(&vendor_610).expect("a bare 610 record");
        assert_ne!(got.group_id, 1);
        assert_eq!(
            got,
            NewsMessage {
                id: 6,
                timestamp: 0x0000_03a2_7be2_9845,
                group_id: 2,
                from: "probe610".into(),
                login: "admin".into(),
                title: "probe610 subject".into(),
                body: "probe610 body".into(),
            }
        );

        // And the builder writes those bytes back. The two pad bytes happen to
        // be zero in this capture, which is luck rather than a rule - see
        // `build_news_message_record` - so the load-bearing part is the 74
        // bytes before them and the round4 length.
        let built = build_news_message(2, &got);
        assert_eq!(built.len(), 76);
        assert_eq!(hexs(&built[..74]), hexs(&vendor_610[..74]));
        assert_eq!(hexs(&built), hexs(&vendor_610));

        // The shape this replaced, exactly as it went out: the same record
        // behind a 0x10-byte 608 header, 92 bytes. The vendor client could not
        // read it, and neither will this parser - which is what stops a
        // self-consistent wrong shape from passing again.
        let wrapped = build_news_messages(2, std::slice::from_ref(&got));
        assert_eq!(wrapped.len(), 92);
        assert_eq!(parse_news_message(&wrapped), None);
        // One record, two carriers: 610 is the tail of the 608 byte for byte.
        assert_eq!(hexs(&wrapped[MESSAGES_HEADER_LEN..]), hexs(&vendor_610));

        // captures/rust5/probe608.txt, the vendor's first record for the same
        // group: +0x08 is 2 here too, so this is not a 610-only field.
        let vendor_608_rec = unhex(concat!(
            "000003a27bd82e8a", // +0x00 timestamp
            "00000002",         // +0x08 GROUP ID
            "00000002",         // +0x0c message id
            "0000000000000000", // +0x10, +0x14
            "002c",             // +0x18 body length, 44
            "0000",             // +0x1a
            "06",               // +0x1c
            "05",               // +0x1d
            "07",               // +0x1e
            "00",               // +0x1f
            "736565646572",     // "seeder"
            "61646d696e",       // "admin"
            "57656c636f6d65",   // "Welcome"
            // "This board is watched by two vendor clients."
            "5468697320626f61726420697320776174636865642062792074776f2076",
            "656e646f7220636c69656e74732e",
            "7220", // the vendor's pad: "r ", leftover buffer and not zeros
        ));
        assert_eq!(vendor_608_rec.len(), 96);
        let (rec, stride) =
            parse_news_message_record(&vendor_608_rec, 0).expect("the vendor's 608 record");
        assert_eq!(stride, 96);
        assert_eq!(rec.group_id, 2);
        assert_eq!(rec.id, 2);
        assert_eq!(rec.from, "seeder");
        assert_eq!(rec.body.len(), 44);

        // A server rebuilding it writes the group id at +0x08 in the 608 too,
        // and the 0x10 header repeats it. Only the pad differs, because ours
        // is zeros and the vendor's is whatever was in its buffer.
        let ours = build_news_messages(2, &[rec]);
        assert_eq!(be32(&ours, 0x00), Some(2));
        assert_eq!(be32(&ours, 0x04), Some(MESSAGES_HEADER_WORD));
        assert_eq!(be32(&ours, 0x0c), Some(1));
        let body_end = MESSAGES_HEADER_LEN + 94;
        assert_eq!(
            hexs(&ours[MESSAGES_HEADER_LEN..body_end]),
            hexs(&vendor_608_rec[..94])
        );
        assert_eq!(hexs(&ours[body_end..]), "0000");
    }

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
            // Record +0x08 is the group id, and this capture is group 1 -
            // which is precisely why it could be read as a constant 1 for so
            // long. It is pinned against a group whose id is NOT 1 in
            // `the_vendors_610_is_a_bare_record_carrying_its_group_id`.
            assert!(got
                .messages
                .iter()
                .all(|m| m.group_id == STOCK_GROUP_ID));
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
