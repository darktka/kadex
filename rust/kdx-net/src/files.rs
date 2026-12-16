//! Files — listings, downloads and uploads (protocol.md §6.3, §7.3, §7.4).
//!
//! Three things live here. The **path encoding** of §7.3, which is how every
//! file request names an item: a list of components, never a host path, so
//! nothing on the wire has a path separator in it. The **item record** of
//! §6.3, which 401 File List and 410 File/Folder Info are both made of. And
//! the **transfer messages** — 412/413/414 down, 415/416/417/418 up — which
//! travel on a second connection of their own (§7.4).
//!
//! What that second connection needs is already built: [`Conn::connect_transfer`]
//! keys it from the 32 bytes Server Info handed over and puts this session's
//! own user id in the opener. This module is the message layer on top, plus
//! the thin [`start_download`] / [`start_upload`] seam that opens the link,
//! sends the request and checks the reply. The data loop stays with the
//! caller: a CLI wants progress and a cancel key, a GUI wants neither in the
//! same shape, and neither wants a whole file in memory.
//!
//! **Every integer here is big-endian.** What is worth saying instead is that
//! a §6.3 record puts five different widths next to each other — `u64be` size,
//! two `u64be` timestamps, a `u32be` kind word, a `u16be` id and then bare
//! `u8` bytes for the subtype and the three string lengths — so an offset read
//! at the wrong width lands on plausible-looking garbage rather than failing.
//! The only little-endian values anywhere near this are the handshake's three
//! session words, which `handshake.rs` owns.
//!
//! A transfer link is **single-use**: one 412 or one 415, and then it is
//! closed. [`Download`] and [`Upload`] own their [`Conn`] for that reason and
//! never hand it back.
//!
//! **A data frame is one frame, in both directions.** §7.4 is `CONFIRMED` that
//! a 414 carries the whole remaining file however large it is, exactly as a
//! 417 does: the receiver reads a data frame's payload as a raw stream of the
//! length the metadata reply already announced, so a second data frame's
//! 16-byte header is swallowed as file bytes and everything after it lands
//! where nothing expects it. Measured against the vendor client, same client
//! and same file with only the frame count changed: 65,536 bytes in one frame
//! finishes and 65,537 in two gives *"Error. 0/64.0K"*. Any chunking happens
//! at the socket ([`UPLOAD_SLICE`]) and never at the frame — see
//! [`DownloadStream`], which builds the header from a size known before a byte
//! of the file is read.

use std::fmt;
use std::io::Write;

use kdx_proto::cipher::{ecb_decrypt, ecb_encrypt, encrypt_block, ExpandedKey, BLOCK_LEN};
use kdx_proto::frame::{lcg_pad, Header, HEADER_LEN};
use kdx_proto::header;
use kdx_proto::keyderive::MASTER_LEN;

use crate::conn::{Conn, ConnError, REPLY_COUNTER, STREAM_SLICE};
use crate::messages::{
    be16, be32, be64, kdx_now, kdx_to_unix_ms, parse_error, round4, text, wire, wire_capped,
    ErrorMsg,
};

// --- constants -------------------------------------------------------------

/// The file-subsystem message types (§1 catalog, §7.3, §7.4).
pub mod op {
    /// 400 Get File List — a §7.3 path, or an empty payload for the root.
    pub const GET_FILE_LIST: u32 = 400;
    /// 401 File List — `u32be` count then §6.3 records.
    pub const FILE_LIST: u32 = 401;
    /// 402 Create Folder — a `0x18` header, then the name, the parent path and
    /// an optional owner login ([`super::build_create_folder`]).
    ///
    /// §7.3 marked this body a `GUESS` and this comment said so long after the
    /// capture that settled it; the entry is `CONFIRMED` there now, under a
    /// `SUPERSEDED` note that exists precisely because the stale reading had
    /// already sent one reader hunting for evidence that was in hand.
    pub const CREATE_FOLDER: u32 = 402;
    /// 403 Create Alias — a 407 body exactly ([`super::build_fs_move`]).
    pub const CREATE_ALIAS: u32 = 403;
    /// 405 Move To Trash — the client's **Delete** ([`super::build_fs_items`]).
    ///
    /// 404, 406 and 408 are in the §1 catalog and are **not dispatched** by the
    /// 1.620 server; they fall through to the unknown-opcode path (§7.3).
    pub const MOVE_TO_TRASH: u32 = 405;
    /// 407 Move File/Folder — destination path **first** ([`super::build_fs_move`]).
    pub const MOVE: u32 = 407;
    /// 411 Set File/Folder Info — how the client renames
    /// ([`super::build_set_file_info`]).
    pub const SET_FILE_INFO: u32 = 411;
    /// 450 Generate Catalog — empty; answered by 451 pushes (§7.9).
    pub const GENERATE_CATALOG: u32 = 450;
    /// 451 Generate Catalog (S) — a `u32be` state and a `u32be` count. A
    /// **push**, not a reply (§7.9).
    pub const GENERATE_CATALOG_PROGRESS: u32 = 451;
    /// 452 File Search — needs a catalog first ([`super::build_file_search`]).
    pub const FILE_SEARCH: u32 = 452;
    /// 453 File Search (R) ([`super::build_file_search_reply`]).
    pub const FILE_SEARCH_R: u32 = 453;
    /// 409 Get File/Folder Info — a §7.3 path.
    pub const GET_FILE_INFO: u32 = 409;
    /// 410 File/Folder Info — one §6.3 record, with the type tag a listing
    /// leaves out.
    pub const FILE_INFO: u32 = 410;
    /// 412 Download File — handler `0x8050984` (§7.4).
    pub const DOWNLOAD: u32 = 412;
    /// 413 Download File (R) — the metadata before the data run.
    pub const DOWNLOAD_R: u32 = 413;
    /// 414 Download File (D) — raw file bytes; bulk sender `0x80868b4`.
    pub const DOWNLOAD_D: u32 = 414;
    /// 415 Upload File.
    pub const UPLOAD: u32 = 415;
    /// 416 Upload File (R) — the resume point.
    pub const UPLOAD_R: u32 = 416;
    /// 417 Upload File (D) — handler `0x08051dec`.
    pub const UPLOAD_D: u32 = 417;
    /// 418 Upload File (C) — a length-0 confirmation.
    pub const UPLOAD_C: u32 = 418;
    /// 420 Launch File — **runs a program on the SERVER's host**
    /// ([`super::build_launch_file`]).
    ///
    /// `CONFIRMED` (§7.11): an 8-byte zero header then the full item path.
    /// It needs the launch privilege, and the vendor's client shows a warning
    /// and greys the command out for anything that is not executable. The
    /// server accepts the request with a kind-0 reply; whether the process
    /// actually spawns was not verified in the headless container, so a client
    /// that reports "launched" rather than "launch requested" would be
    /// claiming more than anyone has seen.
    pub const LAUNCH_FILE: u32 = 420;
}

/// The fixed part of a §6.3 item record, before the three string bodies.
pub const FILE_RECORD_HEAD: usize = 0x38;

/// What a folder reports at `+0x00` (§6.3, `captures/real-401.bin`).
///
/// Not zero, and not the folder's real size: every folder in every capture
/// says 4096. [`build_file_record`] overrides whatever a caller passes.
pub const FOLDER_SIZE: u64 = 4096;

/// The word at `+0x2c` on a folder (§6.3); files carry 0.
pub const FOLDER_WORD: u32 = 0x0000_FFFF;

/// `+0x20` on a file (§6.3). Bit 0 is the part that matters — see
/// [`FileItem::is_folder`].
pub const KIND_FILE: u32 = 0x0000_0001;
/// `+0x20` on an ordinary folder (§6.3).
pub const KIND_FOLDER: u32 = 0x0000_0002;
/// `+0x20` on the server's own `Uploads [UL]` / `Admin Dropbox [DB]` (§6.3).
/// The high bits are what distinguishes them from a folder someone made.
pub const KIND_SHARE_FOLDER: u32 = 0x0100_0002;

/// `+0x34` on a plain folder (§7.3 table, `captures/real-401.bin` record 2).
pub const SUBTYPE_PLAIN_FOLDER: u8 = 3;
/// `+0x34` on a drop box (record 1).
pub const SUBTYPE_DROP_BOX: u8 = 4;
/// `+0x34` on an uploads folder (record 0).
pub const SUBTYPE_UPLOADS: u8 = 5;
/// `+0x34` on a file the server has settled a **kind** for — in every capture
/// so far, text (§7.3's table, `captures/real-401.bin` record 3).
///
/// §6.3's table says "0 on files" and §7.3's says `0x10`, and this constant's
/// comment used to call §6.3 stale. It is not stale. **The byte is the kind**,
/// and the two tables were read from two captures holding two different kinds
/// of file: §7.3's listing has one file, `hello.txt` — text, `0x10`, and no
/// string 2 — while §6.3's has `small.bin` and `mid.bin`, unknown binaries
/// carrying `exttype/bin` as string 2. A stock vendor server listing `blob.bin`
/// beside `readme.txt` sends **both** bytes in one 401, so neither table is
/// wrong and 0 is a value a listing really carries. `kdx-server` names that 0
/// `SUBTYPE_UNTYPED_FILE` and decides which files get it; this module only has
/// to be able to *send* it.
///
/// Which is why 0 cannot also mean "the caller filled nothing in" — that job
/// belongs to [`SUBTYPE_UNSET`].
///
/// A **410 Info** is a different question and answers `0x10` for any file,
/// `blob.bin` included. Nothing observed moves it, and [`build_file_info`] is
/// unaffected by any of this: its callers set the byte.
pub const SUBTYPE_FILE: u8 = 0x10;

/// `+0x34` meaning **"encoder, choose"**. Not a value any record carries.
///
/// `build_record_head` fills in a subtype for an item that has not set one,
/// so that a `FileItem::default()` cannot go out as a record the vendor client
/// stalls on. It used to spell "unset" as **0** — and 0 is precisely what a
/// listing puts on a file with no settled kind (see [`SUBTYPE_FILE`]), so a
/// caller could not say it: every binary we listed went out as `0x10`, the
/// client drew a text document where the vendor draws a blank sheet, and its
/// Kind column came up empty.
///
/// **Why a sentinel and not an `Option<u8>` or an enum.** [`FileItem`] mirrors
/// a §6.3 record, and `+0x34` there is one byte with no absent state; the
/// parser must be able to report whatever byte arrived, so an `Option` would be
/// `Some` on every read and the `None` arm would exist for the encoder alone —
/// a two-mode struct where the wire has one mode. An enum has the same problem
/// plus an `Other(u8)` arm for the values no capture has pinned yet. The
/// sentinel keeps the field a plain byte, which is also what lets `kdx-server`
/// keep assigning a `u8` to it.
///
/// **Why `0xFF`.** The values ever observed are 0, 3, 4, 5 and `0x10` — a small
/// enumeration at the bottom of the byte — and `0xFF` is the far end of it. The
/// cost is stated plainly: an item parsed from a record whose `+0x34` really is
/// `0xFF` re-encodes as 3 or `0x10` rather than `0xFF`. No capture carries it,
/// and nothing here re-encodes what it parsed except the round-trip test, so
/// the trade is one unsendable value nobody has seen against one unsendable
/// value the vendor sends every time it lists a binary.
pub const SUBTYPE_UNSET: u8 = 0xFF;

/// The most bytes a §7.3 path component can carry: its length is a `u8`.
pub const PATH_COMPONENT_MAX: usize = 0xFF;
/// The most components a §7.3 path block can declare: the count is a `u16be`.
pub const PATH_COMPONENTS_MAX: usize = 0xFFFF;
/// The longest path block a 415 can point at: its length is the `u16be` at
/// `+0x46` (§7.4).
pub const PATH_BLOCK_MAX: usize = 0xFFFF;

/// The 412 header, before the path (§7.4).
///
/// Exact: a payload with no 24-byte header is silently dropped, and a header
/// *longer* than 24 bytes is refused with a type-1 error.
pub const DOWNLOAD_HEADER_LEN: usize = 24;
/// The "whole file" range marker at 412 `[8..16]` (§7.4). There is no offset
/// that makes a server start part-way through — see [`build_download_request`].
pub const DOWNLOAD_WHOLE_FILE: [u8; 8] = [0xFF; 8];
/// Where the 412 flag byte sits (§7.4).
pub const DOWNLOAD_FLAG_OFF: usize = 0x17;
/// The only bit of that byte that does anything: the server puts the file
/// through a second cipher layer (§7.4). Bits 1-7 change nothing.
pub const DOWNLOAD_FLAG_DOUBLE_ENCRYPT: u8 = 0x01;
/// The fixed part of a 413 payload, before the name and the mime string
/// (§7.4, `captures/real-413.bin`).
pub const DOWNLOAD_REPLY_HEAD: usize = 0x4c;

/// The fixed part of a 415 payload, before its four strings (§7.4).
pub const UPLOAD_HEADER_LEN: usize = 0x4c;
/// A 416 payload is exactly this long (§7.4).
pub const UPLOAD_READY_LEN: usize = 24;

/// Where a 415 declares the byte length of its **trailing** path block (§7.4).
///
/// The block's length is this field and is never derived from the payload's
/// end: the four strings sit between the header and the block, so the only way
/// to find where the path starts is to add up the four `u8` lengths at
/// [`UPLOAD_STRING_LENS`], and the only way to know where it stops is this.
pub const UPLOAD_PATH_LEN_OFF: usize = 0x46;
/// The four `u8` string lengths — filename, mime, Mac type, Mac creator — in
/// the order their strings follow the header (§7.4).
pub const UPLOAD_STRING_LENS: usize = 0x48;
/// `+0x30` of a 415, which a real client sets to [`KIND_FILE`] (§7.4).
pub const UPLOAD_KIND_OFF: usize = 0x30;

/// How much of the one data frame to hand the socket per write — **in either
/// direction** (§7.4).
///
/// **Not a protocol constant, and above all not a frame size.** §7.4 is
/// `CONFIRMED` for both directions that the whole remaining file goes in a
/// *single* data frame however large it is — one 417 up, one 414 down — and
/// that a second data frame kills the transfer. The slicing happens at the
/// socket and never at the frame. This is `impl/kdx/client.py`'s `SLICE`, and
/// it exists so that progress and a Pause key stay responsive while one 16 MB
/// frame is written.
///
/// **This constant replaced `TRANSFER_BLOCK`, and that removal is the fix for
/// a bug, not tidying.** `TRANSFER_BLOCK` held the same 64 KiB and its doc
/// comment called it *"the vendor's download block: `[conn+0x1a0] = 0x10000`"*
/// — which reads as a frame size and was implemented as one, so downloads went
/// out in 64 KiB 414 frames and the vendor client refused every file over
/// 65,536 bytes with *"Error. 0/64.0K"*. `[conn+0x1a0]` is the size of one
/// **socket write** in the bulk sender at `0x80868b4`; nothing ever observed
/// tied it to a frame boundary, and it agreed with every experiment only
/// because no test file exceeded one write. There is one number here with one
/// meaning, so there is one constant: whatever the sender happens to be
/// writing, a data frame is still one frame.
///
/// The name is the 417 side's and is historical; a 414 run uses it for exactly
/// the same job. See [`DownloadStream`] for the download half.
pub const UPLOAD_SLICE: usize = 64 << 10;

/// The most a single §3 frame can declare: the payload length at `+0x0c` is a
/// `u32be` (§3.1).
///
/// This is the one real ceiling on "a data frame is never chunked". §7.4 says a
/// 5 GB file is one 5 GB frame, and 5 GB does not fit this field.
///
/// **What a vendor server does above it is measured, and it is neither of the
/// two things this comment used to offer** — it does not reach for the fragment
/// counter at `+0x08`, and it is not that nobody ever tried. Asked for a sparse
/// file of 4 GiB + 1 bytes, a stock `KDXServer.lexe` declares the true size as
/// the `u64be` the 413 has always carried (`00000001 00000001`) and then puts
/// **`size mod 2^32`** in the 414's length field — 1 — while streaming the
/// whole file regardless: 64 KiB read straight off that socket after the header
/// is the file's own content, every cipher block alike and deciphering to the
/// zeros a sparse file holds (`captures/414-over-4gib-vendor-probe.log`). So
/// the data run really is a raw stream, the length field is unusable above the
/// ceiling, and a receiver up there has only the 413's `u64` to go by.
///
/// [`DownloadStream::new`] **refuses** such a file rather than copying that.
/// A truncated length disagrees with the 413 by exactly 4 GiB and no reader
/// that believes frame lengths can follow it — [`Download::next_chunk`] would
/// take one byte and then read file data as the next frame header. Serving one
/// correctly means a run sized by the 413 rather than by the frame, at both
/// ends; until that exists, refusing is the honest answer and it is what
/// `kdx-server` turns into a 1/20 before the 413 goes out.
pub const FRAME_PAYLOAD_MAX: u64 = u32::MAX as u64;

/// The floor under [`download_payload_cap`].
///
/// A transfer link carries short **control** frames beside its data run — a
/// type-1 refusal is eight bytes (§7.10), a 416 is 24, a 413 is at most
/// `0x4c + 255 + 255` — and sizing the cap from the file alone would make a
/// three-byte download refuse the very frame that explains why it failed.
/// Seven times the largest control frame §7.4 has, and still nothing next to a
/// message cap.
pub const TRANSFER_CONTROL_FLOOR: u32 = 4096;

/// What [`UploadRequest::new`] sends as the mime type, and what
/// `impl/kdxsrv` falls back to in a 413 when a file has no derived type tag.
pub const DEFAULT_MIME: &str = "application/octet-stream";

/// What a fresh share holds (§7.3).
///
/// The `[UL]`/`[DB]` suffixes are the upload and drop-box folder types named
/// in the 1.520 manual, and clients address these folders by these exact
/// names — they are not decoration and must not be localised.
pub const STOCK_FOLDERS: [&str; 2] = ["Uploads [UL]", "Admin Dropbox [DB]"];

/// The download permission bit, at account record `+0x45` (§7.4).
pub const PERM_DOWNLOAD: u8 = 0x20;
/// The upload permission bit, at the same byte (§7.4).
pub const PERM_UPLOAD: u8 = 0x10;

// --- errors ----------------------------------------------------------------

/// Refusals from the §7.3 / §7.4 encoders.
///
/// Every one of these is a field that cannot hold the value it was given, not
/// a malformed input from the wire. They exist because `as u8` and `as u16`
/// **truncate silently** in Rust where the Python raises: a 300-byte name
/// written through a `u8` length becomes a 44-byte name followed by 256 bytes
/// the peer reads as further components, which is a parser-confusion
/// primitive rather than a cosmetic bug.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathError {
    /// A component longer than the `u8` length byte can describe (§7.3).
    ComponentTooLong { index: usize, len: usize },
    /// More components than the `u16be` count can describe (§7.3).
    TooManyComponents(usize),
    /// The encoded path block exceeds the `u16be` at 415 `+0x46` (§7.4).
    PathBlockTooLong(usize),
    /// A string longer than its `u8` length byte in a 415 header (§7.4).
    StringTooLong { what: &'static str, len: usize },
    /// A path where a command needs one and an empty path means something
    /// else — 420 Launch File, whose empty path names the server root (§7.11).
    ///
    /// Not a field that cannot hold its value, which is what the rest of this
    /// enum is, but a request that would go out well-formed and mean the wrong
    /// thing. That is worse than a truncation and belongs in the same place.
    EmptyPath { what: &'static str },
    /// A file larger than the 415 header's size field can describe (§7.4).
    ///
    /// Unreachable as this module encodes that field — see
    /// [`build_upload_request`], which writes a full `u64be` — and kept
    /// because it documents the boundary. A port that goes back to the
    /// `u32be`-at-`+0x04` reading **must** return this for `size >= 2^32`
    /// rather than truncate.
    SizeTooLarge(u64),
}

impl fmt::Display for PathError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ComponentTooLong { index, len } => write!(
                f,
                "path component {index} is {len} bytes and a §7.3 component length is a u8, so \
                 {PATH_COMPONENT_MAX} is the ceiling; note that the limit counts UTF-8 bytes and \
                 not characters"
            ),
            Self::TooManyComponents(n) => write!(
                f,
                "a §7.3 path declares its component count in a u16be and this path has {n} \
                 components"
            ),
            Self::PathBlockTooLong(n) => write!(
                f,
                "the encoded path block is {n} bytes and a 415 declares its length in the u16be \
                 at +0x46 (§7.4)"
            ),
            Self::StringTooLong { what, len } => write!(
                f,
                "the {what} is {len} bytes and a 415 gives it a u8 length byte (§7.4)"
            ),
            Self::EmptyPath { what } => write!(
                f,
                "{what} needs a path and was given none; an empty §7.3 path means the server root"
            ),
            Self::SizeTooLarge(n) => {
                write!(f, "{n} bytes does not fit the 415 header's size field (§7.4)")
            }
        }
    }
}

impl std::error::Error for PathError {}

/// What can go wrong between opening a transfer link and holding the file.
#[derive(Debug)]
pub enum FileError {
    Conn(ConnError),
    Path(PathError),
    /// The server answered the request with a type-1 error (§7.10).
    ///
    /// Worth keeping separate from everything else: §7.4's blanket `0x01`
    /// handshake refusal names no cause at all, but a type-1 does, and
    /// reporting "expected 413, got 1" instead sends the reader off to debug
    /// our framing when the answer was inside the frame.
    Refused(ErrorMsg),
    /// A frame of the wrong type arrived where the exchange expects one kind.
    Unexpected { expected: u32, got: u32 },
    /// A 414 arrived under a frame reference that is not the 413's.
    ///
    /// **Not in the porting specification**, which folds this into
    /// `Unexpected`. It is separate because the message type is *right* in
    /// this case, so an `Unexpected { expected: 414, got: 414 }` would print
    /// nonsense. §7.4 is explicit that field0 carries the transfer reference
    /// and §4's reply rule says a reply echoes the request's; the Python
    /// checks neither, which has never mattered on a single-use socket with
    /// nothing else in flight.
    WrongReference { expected: u32, got: u32 },
    /// A payload too short or the wrong shape for its documented layout.
    Malformed(&'static str),
    /// The 414 run ended before `size` bytes arrived (§7.4).
    ///
    /// Never returned by the **reading** side: [`Download::next_chunk`] ends
    /// the run and [`Download::complete`] says whether it ended early, because
    /// only the caller's loop knows it has stopped asking. It lives here so
    /// that the CLI has one error type and does not invent a second — the
    /// Python returns the short file silently and reports nothing at all.
    ///
    /// The **writing** side does return it, from [`DownloadStream::finish`]: a
    /// sender that declared *n* bytes in a frame header and then read fewer
    /// off the disk cannot patch it up, because the length is already on the
    /// wire and the reader is counting.
    Truncated { got: u64, want: u64 },
    /// A 414 header claimed more than this transfer can possibly carry (§7.4).
    ///
    /// The data direction of a transfer link is bounded by the size the 413
    /// announced, plus the one cipher block a peer that declares the padded
    /// length is over by — see [`download_payload_cap`], which is what
    /// [`start_download`] sets on the link. A length field arriving from the
    /// network sizes an allocation, so "not a message cap" must not become "no
    /// cap": a hostile 413 of 40 bytes followed by a 414 claiming 4 GiB is a
    /// memory bomb, and this is the refusal.
    Oversized { length: u32, cap: u32 },
    /// A file too large for a single data frame's length field (§3.1, §7.4).
    ///
    /// See [`FRAME_PAYLOAD_MAX`], which records what a vendor server does with
    /// one instead: it truncates the field to `size mod 2^32` and streams the
    /// file anyway. Refusing is still the honest answer here — chunking is the
    /// bug this module exists to not have, and a truncated `u32` puts a length
    /// on the wire that disagrees with the 413 by exactly 4 GiB.
    Unframeable { size: u64 },
    /// More body bytes were handed to [`DownloadStream::body`] than its header
    /// declared (§7.4).
    Overrun { extra: u64 },
}

impl fmt::Display for FileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conn(e) => write!(f, "{e}"),
            Self::Path(e) => write!(f, "{e}"),
            Self::Refused(e) => write!(f, "the server refused the transfer: {e}"),
            Self::Unexpected { expected, got } => write!(
                f,
                "expected a type-{expected} frame on the transfer link and got type {got}"
            ),
            Self::WrongReference { expected, got } => write!(
                f,
                "a transfer frame arrived under reference {got} and this transfer is {expected}; \
                 a reply echoes its request's field0 (§4, §7.4)"
            ),
            Self::Malformed(what) => write!(f, "{what}"),
            Self::Truncated { got, want } => write!(
                f,
                "the data run ended after {got} of the {want} bytes the reply promised"
            ),
            Self::Oversized { length, cap } => write!(
                f,
                "a 414 header claimed a payload of {length} bytes and this transfer's data \
                 frames are bounded at {cap} by the size the 413 announced (§7.4); a transfer \
                 link is not a message link, but nor is it unbounded"
            ),
            Self::Unframeable { size } => write!(
                f,
                "{size} bytes cannot go in one 414: §7.4 is CONFIRMED that a data frame is \
                 never chunked and §3.1 gives a frame's payload length a u32be, so \
                 {FRAME_PAYLOAD_MAX} is the ceiling; a vendor server truncates the field to \
                 size mod 2^32 and streams the file regardless, which no reader that believes \
                 frame lengths can follow"
            ),
            Self::Overrun { extra } => write!(
                f,
                "{extra} bytes more than the 414 header declared were handed to the encoder, \
                 and that length is already on the wire (§7.4)"
            ),
        }
    }
}

impl std::error::Error for FileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conn(e) => Some(e),
            Self::Path(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ConnError> for FileError {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}

impl From<PathError> for FileError {
    fn from(e: PathError) -> Self {
        Self::Path(e)
    }
}

// --- §7.3 paths ------------------------------------------------------------

/// The result of walking a §7.3 path block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ParsedPath {
    pub components: Vec<String>,
    /// Set when the declared count, the declared lengths and the buffer length
    /// do not agree. The components recovered so far are still here — a
    /// disagreement is a diagnostic, not a reason to throw away what parsed.
    pub desync: Option<String>,
}

/// Encode a component list as a §7.3 path block.
///
/// | `+0x00` | `u16be` | component count |
///
/// then, `count` times, a record of `3 + len` bytes:
///
/// | `+0x00` | 2 | `0000` — a type/pad word, zero in every capture |
/// | `+0x02` | `u8` | the component's byte length |
/// | `+0x03` | `len` | its UTF-8 bytes, with no terminator |
///
/// **The `0000` prefixes each component, not the block.** A single-component
/// path makes the two readings identical, which is how the Python's own
/// docstring came to describe one pad word per block while its code emits one
/// per component; §7.3 states the per-component reading and gives the
/// two-component example that separates them. The bytes below are the code's,
/// verified against `impl/`:
///
/// ```text
/// []                           -> 0000
/// ["Uploads [UL]"]             -> 0001 0000 0c "Uploads [UL]"
/// ["Uploads [UL]","hello.txt"] -> 0002 0000 0c "Uploads [UL]" 0000 09 "hello.txt"
/// ```
///
/// An empty list encodes as the two-byte `0000`. That is a path naming the
/// root, and it is **not** what 400 Get File List sends for the root — see
/// [`build_get_file_list`].
///
/// The length limits are checked rather than truncated: see [`PathError`].
pub fn build_path<S: AsRef<str>>(components: &[S]) -> Result<Vec<u8>, PathError> {
    if components.len() > PATH_COMPONENTS_MAX {
        return Err(PathError::TooManyComponents(components.len()));
    }
    let mut out = Vec::with_capacity(path_block_len(components));
    // Checked directly above, so this cannot truncate.
    out.extend_from_slice(&(components.len() as u16).to_be_bytes());
    for (index, component) in components.iter().enumerate() {
        let b = component.as_ref().as_bytes();
        // Bytes, not characters: a 200-character name can be 600 bytes, and
        // that expansion is exactly what a truncating `as u8` would hide.
        if b.len() > PATH_COMPONENT_MAX {
            return Err(PathError::ComponentTooLong {
                index,
                len: b.len(),
            });
        }
        out.extend_from_slice(&[0, 0, b.len() as u8]);
        out.extend_from_slice(b);
    }
    Ok(out)
}

/// How long [`build_path`] will make that block, without building it.
///
/// A 415 declares the length of its trailing path block in the `u16be` at
/// `+0x46` (§7.4), and the header is written before the block, so the number
/// has to exist first.
///
/// Saturating rather than wrapping: an overflowing sum is unreachable — the
/// components are already in memory — and a saturated result still fails the
/// range check it feeds rather than passing a small one.
pub fn path_block_len<S: AsRef<str>>(components: &[S]) -> usize {
    let mut n = 2usize;
    for c in components {
        // `str::len` is a byte count, which is what the length fields count.
        n = n.saturating_add(3).saturating_add(c.as_ref().len());
    }
    n
}

/// Decode a §7.3 path block, **driven by the buffer and not by the declared
/// count**.
///
/// A payload under 2 bytes is the server root, as `impl/kdxsrv/files.py`
/// treats it; a lone stray byte is still the root but is reported in `desync`,
/// so [`parse_path_strict`] can refuse it.
///
/// The count is a `u16be` and so cannot ask for an unbounded allocation, but a
/// component length is a `u8` that can still run past the end of the buffer.
/// The Python truncates the slice there — `parse_path(b"\x00\x01\x00\x00\xffAB")`
/// returns `["AB"]`, a two-byte component where 255 were declared — and this
/// refuses the component and says so instead. A truncated *or* an over-stated
/// count must not read past the end in either direction.
///
/// **A parsed component is not a path component.** Anything that reaches a
/// filesystem has to go through the equivalent of `impl/kdxsrv`'s
/// `Tree::resolve`: reject empty, `.`, `..`, and anything holding `/` or `\`,
/// then check the *canonicalised* result is still inside the root. Inspecting
/// the strings is not enough on its own — a symlink inside the share points
/// outside it with no `".."` anywhere. That matters to a server, and it
/// matters to a client too: a hostile server can put `../../.ssh/authorized_keys`
/// in a listing, and a downloader that joins it onto an output directory will
/// write there.
pub fn parse_path(payload: &[u8]) -> ParsedPath {
    let mut out = ParsedPath::default();
    if payload.len() < 2 {
        if !payload.is_empty() {
            out.desync = Some(format!(
                "a {}-byte path block is neither the empty root nor a u16be count",
                payload.len()
            ));
        }
        return out;
    }
    // Cannot be None: the payload is at least two bytes long.
    let count = be16(payload, 0).unwrap_or(0) as usize;
    let mut off = 2usize;
    while out.components.len() < count && off + 3 <= payload.len() {
        let len = payload[off + 2] as usize;
        // `off + 3` is inside the payload by the loop guard, so this sum is
        // bounded by payload.len() + 255 and cannot overflow.
        let end = off + 3 + len;
        if end > payload.len() {
            out.desync = Some(format!(
                "the component at offset {} declares {} bytes and {} remain",
                off,
                len,
                payload.len() - (off + 3)
            ));
            return out;
        }
        out.components.push(text(&payload[off + 3..end]));
        off = end;
    }
    if out.components.len() != count {
        out.desync = Some(format!(
            "the block declares {} components and {} are on the wire",
            count,
            out.components.len()
        ));
    } else if off != payload.len() {
        out.desync = Some(format!(
            "walk consumed {} of {} bytes",
            off,
            payload.len()
        ));
    }
    out
}

/// [`parse_path`], returning `None` when the walk did not consume the block
/// exactly.
///
/// For a request a server is about to act on: a path block that does not add
/// up is a client this server does not understand, and guessing at what it
/// meant is how a resolver ends up outside its root.
pub fn parse_path_strict(payload: &[u8]) -> Option<Vec<String>> {
    let parsed = parse_path(payload);
    match parsed.desync {
        None => Some(parsed.components),
        Some(_) => None,
    }
}

// --- §7.3 file management: 402, 403, 405, 407, 411, and §7.9's 452/453 -----
//
// Every request here is [`build_path`] underneath, and three of them are
// nothing else. What differs is how many blocks there are and what each one
// means, which is why they are parsed by one walker rather than three.

/// Decode one §7.3 path block starting at `off`, and say where the next begins.
///
/// [`parse_path`] reads a payload that is exactly one block; these requests put
/// two or three back to back, and a walker that cannot report where it stopped
/// cannot find the second. Returns `None` for a block that runs off the end or
/// declares more components than the buffer holds — never a partial path, since
/// a truncated path is how a resolver ends up somewhere the client did not name.
pub fn parse_path_at(payload: &[u8], off: usize) -> Option<(Vec<String>, usize)> {
    let count = be16(payload, off)? as usize;
    let mut components = Vec::with_capacity(count.min(PATH_WALK_GUESS));
    // `+2` for the count, then `3 + len` per component.
    let mut p = off.checked_add(2)?;
    for _ in 0..count {
        // The pad word and the length byte must all be present before the
        // length byte is believed.
        let len = *payload.get(p.checked_add(2)?)? as usize;
        let start = p.checked_add(3)?;
        let end = start.checked_add(len)?;
        components.push(text(payload.get(start..end)?));
        p = end;
    }
    Some((components, p))
}

/// How many components to reserve for before the buffer has been read.
///
/// The declared count is a `u16be` off the network and reserving on it is a
/// 64 KB allocation per frame for free; this is a guess that a real path beats
/// almost never, and `Vec` grows when it does.
const PATH_WALK_GUESS: usize = 8;

/// Every §7.3 path block in a payload, in order.
///
/// The shape the file-management requests share: a run of blocks, each meaning
/// something different by its position. Returns `None` unless the walk lands
/// exactly on the end — a trailing byte is a client this server does not
/// understand, and §5.2's rule is to refuse rather than to guess.
pub fn parse_path_run(payload: &[u8]) -> Option<Vec<Vec<String>>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off < payload.len() {
        let (comps, next) = parse_path_at(payload, off)?;
        // A zero-length step cannot happen — a block is at least its two count
        // bytes — but a walker that can loop forever on hostile input is worth
        // one comparison to rule out.
        if next <= off {
            return None;
        }
        out.push(comps);
        off = next;
    }
    (off == payload.len()).then_some(out)
}

/// 405 Move To Trash — a parent folder path, then the item names.
///
/// The names are **one block whose components are the names**, not one block
/// per name (§7.3's own example, where both blocks happen to hold one entry):
///
/// ```text
/// 0001 0000 0c "Uploads [UL]"      <- the parent folder
/// 0001 0000 09 "alpha.txt"         <- the items in it
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsItems {
    /// The folder the items are in.
    pub parent: Vec<String>,
    /// The item names, which are **not** paths: a name here is a leaf of
    /// `parent` and a server must join rather than resolve it.
    pub names: Vec<String>,
}

/// 407 Move File/Folder and 403 Create Alias — [`FsItems`] with a destination
/// in front of it.
///
/// **Destination first.** §7.3 records that destination-last is rejected, so
/// the order is not a convention this port may tidy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FsMove {
    /// The folder the items are going to.
    pub dest: Vec<String>,
    /// The folder they are in now.
    pub parent: Vec<String>,
    /// Their names.
    pub names: Vec<String>,
}

/// Build a 405 body.
pub fn build_fs_items<S: AsRef<str>, T: AsRef<str>>(
    parent: &[S],
    names: &[T],
) -> Result<Vec<u8>, PathError> {
    let mut out = build_path(parent)?;
    out.extend_from_slice(&build_path(names)?);
    Ok(out)
}

/// Read a 405 body — **exactly two blocks**.
///
/// `impl/kdxsrv/fileops.py` folds any further blocks into the name list, on the
/// grounds that a client sending one block per item means the same thing. This
/// refuses instead, for the reason §5.2 gives: a body that is not the shape
/// §7.3 documents is a client this server does not understand, and two blocks
/// is what the vendor client sends. Refusing also lets a caller check the whole
/// request by re-encoding it, which is the only practical way to catch a
/// component whose bytes are not valid UTF-8 — `text` falls back to latin-1 per
/// byte and never fails, so `\xE9` decodes to "é" and would reach a syscall as
/// `C3 A9`, a different filename from the one that was asked for.
pub fn parse_fs_items(payload: &[u8]) -> Option<FsItems> {
    let blocks = parse_path_run(payload)?;
    let [parent, names] = <[Vec<String>; 2]>::try_from(blocks).ok()?;
    Some(FsItems { parent, names })
}

/// Build a 407 or 403 body — the destination folder first.
pub fn build_fs_move<S: AsRef<str>, T: AsRef<str>, U: AsRef<str>>(
    dest: &[S],
    parent: &[T],
    names: &[U],
) -> Result<Vec<u8>, PathError> {
    let mut out = build_path(dest)?;
    out.extend_from_slice(&build_fs_items(parent, names)?);
    Ok(out)
}

/// Read a 407 or 403 body — **exactly three blocks**, destination first.
///
/// Strict for [`parse_fs_items`]'s reasons.
pub fn parse_fs_move(payload: &[u8]) -> Option<FsMove> {
    let blocks = parse_path_run(payload)?;
    let [dest, parent, names] = <[Vec<String>; 3]>::try_from(blocks).ok()?;
    Some(FsMove {
        dest,
        parent,
        names,
    })
}

/// The fixed part of a 402 Create Folder request (§7.3).
pub const CREATE_FOLDER_HEAD: usize = 0x18;

/// 402 Create Folder, decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateFolder {
    /// The folder to create it in.
    pub parent: Vec<String>,
    /// The new folder's name — a single component, never a path.
    pub name: String,
    /// The owner login, or empty. Stored by a real server; this port carries it
    /// so a request can be re-encoded exactly, and does nothing else with it.
    pub owner: String,
}

/// Build a 402 body: a `0x18` header, then the name, the parent path and the
/// owner login **in that order**.
///
/// | `+0x14` | `u16be` | the path block's length |
/// | `+0x16` | `u8` | the new name's length |
/// | `+0x17` | `u8` | the owner login's length |
///
/// The name comes before the path it goes in, which reads backwards and is
/// what the capture shows.
pub fn build_create_folder<S: AsRef<str>>(
    parent: &[S],
    name: &str,
    owner: &str,
) -> Result<Vec<u8>, PathError> {
    let path = build_path(parent)?;
    if path.len() > u16::MAX as usize {
        return Err(PathError::PathBlockTooLong(path.len()));
    }
    let nm = wire(name);
    if nm.len() > PATH_COMPONENT_MAX {
        return Err(PathError::StringTooLong {
            what: "folder name",
            len: nm.len(),
        });
    }
    let ow = wire(owner);
    if ow.len() > PATH_COMPONENT_MAX {
        return Err(PathError::StringTooLong {
            what: "owner login",
            len: ow.len(),
        });
    }
    let mut out = vec![0u8; CREATE_FOLDER_HEAD];
    out[0x14..0x16].copy_from_slice(&(path.len() as u16).to_be_bytes());
    out[0x16] = nm.len() as u8;
    out[0x17] = ow.len() as u8;
    out.extend_from_slice(&nm);
    out.extend_from_slice(&path);
    out.extend_from_slice(&ow);
    Ok(out)
}

/// Read a 402 body.
///
/// The path block is located by the **`u16be` at `+0x14`**, not by walking to
/// the end: the owner login follows it and a walk would swallow it. The two
/// readings agree on every request under 256 bytes of path, which is every
/// request anyone is likely to send by hand — see the `deep` vector, which is
/// there to disagree.
pub fn parse_create_folder(payload: &[u8]) -> Option<CreateFolder> {
    if payload.len() < CREATE_FOLDER_HEAD {
        return None;
    }
    let path_len = be16(payload, 0x14)? as usize;
    let name_len = *payload.get(0x16)? as usize;
    let owner_len = *payload.get(0x17)? as usize;
    let name_end = CREATE_FOLDER_HEAD.checked_add(name_len)?;
    let name = text(payload.get(CREATE_FOLDER_HEAD..name_end)?);
    let path_end = name_end.checked_add(path_len)?;
    let block = payload.get(name_end..path_end)?;
    // The declared length has to bound a whole block and nothing more, so this
    // is `parse_path` over exactly that slice rather than a walk from `+0x18`.
    let parent = parse_path_strict(block)?;
    let owner_end = path_end.checked_add(owner_len)?;
    let owner = text(payload.get(path_end..owner_end)?);
    Some(CreateFolder {
        parent,
        name,
        owner,
    })
}

/// The fixed part of a 411 Set File/Folder Info request (§7.3).
pub const SET_FILE_INFO_HEAD: usize = 0x34;

/// What `+0x28` carries: which fields the request is setting.
///
/// Only ever 1 in a capture, which is the rename. A server that acts on any
/// other value is acting on a field nobody has decoded.
pub const SET_FILE_INFO_RENAME: u32 = 1;

/// 411 Set File/Folder Info, decoded — the client's **Rename**.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetFileInfo {
    /// The item's full path, not its parent.
    pub path: Vec<String>,
    /// What to call it now — a single component.
    pub new_name: String,
    /// `+0x28`, the fields-present flag. [`SET_FILE_INFO_RENAME`] is the only
    /// value observed; it is carried rather than asserted so a handler can
    /// refuse what it does not understand instead of a parser hiding it.
    pub fields: u32,
}

/// Build a 411 body.
///
/// | `+0x28` | `u32be` | 1, the fields-present flag |
/// | `+0x2e` | `u16be` | the path block's length |
/// | `+0x31` | `u8` | the new name's length |
/// | `+0x34` | | the path, then the new name |
///
/// There is **no Rename opcode** (§7.3): the vendor client renames by editing
/// the name in the item's Get-Info window, which sends this.
pub fn build_set_file_info<S: AsRef<str>>(
    path: &[S],
    new_name: &str,
) -> Result<Vec<u8>, PathError> {
    let block = build_path(path)?;
    if block.len() > u16::MAX as usize {
        return Err(PathError::PathBlockTooLong(block.len()));
    }
    let nm = wire(new_name);
    if nm.len() > PATH_COMPONENT_MAX {
        return Err(PathError::StringTooLong {
            what: "new name",
            len: nm.len(),
        });
    }
    let mut out = vec![0u8; SET_FILE_INFO_HEAD];
    out[0x28..0x2c].copy_from_slice(&SET_FILE_INFO_RENAME.to_be_bytes());
    out[0x2e..0x30].copy_from_slice(&(block.len() as u16).to_be_bytes());
    out[0x31] = nm.len() as u8;
    out.extend_from_slice(&block);
    out.extend_from_slice(&nm);
    Ok(out)
}

/// Read a 411 body.
pub fn parse_set_file_info(payload: &[u8]) -> Option<SetFileInfo> {
    if payload.len() < SET_FILE_INFO_HEAD {
        return None;
    }
    let fields = be32(payload, 0x28)?;
    let block_len = be16(payload, 0x2e)? as usize;
    let name_len = *payload.get(0x31)? as usize;
    let block_end = SET_FILE_INFO_HEAD.checked_add(block_len)?;
    let path = parse_path_strict(payload.get(SET_FILE_INFO_HEAD..block_end)?)?;
    let name_end = block_end.checked_add(name_len)?;
    let new_name = text(payload.get(block_end..name_end)?);
    Some(SetFileInfo {
        path,
        new_name,
        fields,
    })
}

/// The zero header a 420 Launch File body opens with (§7.11).
pub const LAUNCH_FILE_HEAD: usize = 8;

/// Build a 420 body: eight zero bytes, then the **full item path** (§7.3).
///
/// The full path and not parent-plus-name. §7.11 says so under its own
/// correction — *"my earlier probe wrongly used the parent+names shape"* — and
/// that is the whole difference between this and [`build_fs_items`], which is
/// the shape every other item command takes. A caller that passed the parent
/// here would send a well-formed message that names the wrong thing.
///
/// **This is remote execution on somebody else's machine.** Nothing in this
/// function can make that safe and it does not try; what it does is refuse to
/// build a body for an empty path, because a 420 with no path names the server
/// root and there is no useful reading of "run the root".
pub fn build_launch_file<S: AsRef<str>>(path: &[S]) -> Result<Vec<u8>, PathError> {
    if path.is_empty() {
        return Err(PathError::EmptyPath {
            what: "420 Launch File",
        });
    }
    let block = build_path(path)?;
    let mut out = vec![0u8; LAUNCH_FILE_HEAD];
    out.extend_from_slice(&block);
    Ok(out)
}

/// Read a 420 body — the path it names, or `None`.
///
/// Here so a server can refuse it *knowingly*. `impl/kdxsrv` refuses 420 on
/// purpose — *"a server that executes what a client names is a remote shell
/// with extra steps"* — and a refusal that says which item was asked for is
/// worth more in a log than one that says a number.
pub fn parse_launch_file(payload: &[u8]) -> Option<Vec<String>> {
    parse_path_strict(payload.get(LAUNCH_FILE_HEAD..)?)
}

/// The fixed part of a 452 File Search request (§7.9).
pub const FILE_SEARCH_HEAD: usize = 0x58;

/// Build a 452 body: a `0x58` header with the term's length at `+0x54`.
///
/// The server refuses this unless a catalog has been generated (450) and the
/// account holds the search privilege (§7.9).
pub fn build_file_search(term: &str) -> Vec<u8> {
    let t = wire_capped(term, PATH_COMPONENT_MAX);
    let mut out = vec![0u8; FILE_SEARCH_HEAD];
    // `wire_capped` bounds this to 0xFF, so the cast cannot truncate.
    out[0x54] = t.len() as u8;
    out.extend_from_slice(&t);
    out
}

/// Read a 452 body — the search term.
pub fn parse_file_search(payload: &[u8]) -> Option<String> {
    if payload.len() < FILE_SEARCH_HEAD {
        return None;
    }
    let len = *payload.get(0x54)? as usize;
    let end = FILE_SEARCH_HEAD.checked_add(len)?;
    Some(text(payload.get(FILE_SEARCH_HEAD..end)?))
}

/// The fixed part of one 453 hit (§7.9).
pub const SEARCH_HIT_HEAD: usize = 0x38;

/// One hit in a 453 File Search (R).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    /// `u32be` at `+0x04` — and a `u32be`, so a file over 4 GiB is reported
    /// truncated by the vendor's own field. [`build_file_search_reply`] clamps
    /// rather than wrapping, so a huge file reads as huge and not as tiny.
    pub size: u64,
    /// `u64be` at `+0x08` (§6.3 time).
    pub created: u64,
    /// `u64be` at `+0x10`.
    pub modified: u64,
    /// The hit's **full path from the share root**, not a name.
    pub path: Vec<String>,
}

/// Build a 453: a `u32be` count, then each hit's header and full path, **each
/// record padded to a 4-byte boundary**.
///
/// # The padding is the whole correctness of this function
///
/// §7.9 marks it `CONFIRMED` against a vendor 453 that carried two hits, and
/// `impl/kdx/messages.py::parse_file_search` aligns. `impl/kdxsrv`'s own
/// builder did **not** pad until this port was written, and the two halves of
/// that project therefore disagreed for any hit whose path block was not
/// already a multiple of four: the parser read the next record one to three
/// bytes early and, with two hits, off the end of the payload into an
/// `IndexError`. A one-hit search cannot show it, which is why it survived —
/// the evidence standard's rule 3 exactly.
pub fn build_file_search_reply(hits: &[SearchHit]) -> Result<Vec<u8>, PathError> {
    let mut out = Vec::with_capacity(4 + hits.len() * (SEARCH_HIT_HEAD + 8));
    // A count that cannot describe the list is a caller bug, not a wire fact;
    // truncating it would announce fewer hits than follow and desynchronise
    // every reader.
    if hits.len() > u32::MAX as usize {
        return Err(PathError::TooManyComponents(hits.len()));
    }
    out.extend_from_slice(&(hits.len() as u32).to_be_bytes());
    for hit in hits {
        let block = build_path(&hit.path)?;
        let mut rec = vec![0u8; SEARCH_HIT_HEAD];
        let size = u32::try_from(hit.size).unwrap_or(u32::MAX);
        rec[0x04..0x08].copy_from_slice(&size.to_be_bytes());
        rec[0x08..0x10].copy_from_slice(&hit.created.to_be_bytes());
        rec[0x10..0x18].copy_from_slice(&hit.modified.to_be_bytes());
        rec.extend_from_slice(&block);
        let pad = round4(rec.len()) - rec.len();
        rec.resize(rec.len() + pad, 0);
        out.extend_from_slice(&rec);
    }
    Ok(out)
}

/// Read a 453.
///
/// Stops at the first record that does not add up rather than returning a
/// half-read list, and returns what came before it: a truncated reply is worth
/// its complete prefix, and the count is reported separately so a caller can
/// see that it was cut short.
pub fn parse_file_search_reply(payload: &[u8]) -> Option<(u32, Vec<SearchHit>)> {
    let count = be32(payload, 0)?;
    let mut out = Vec::with_capacity((count as usize).min(PATH_WALK_GUESS));
    let mut off = 4usize;
    for _ in 0..count {
        let head_end = off.checked_add(SEARCH_HIT_HEAD)?;
        if head_end > payload.len() {
            break;
        }
        let size = match be32(payload, off + 0x04) {
            Some(s) => u64::from(s),
            None => break,
        };
        let (created, modified) = match (be64(payload, off + 0x08), be64(payload, off + 0x10)) {
            (Some(c), Some(m)) => (c, m),
            _ => break,
        };
        let (path, next) = match parse_path_at(payload, head_end) {
            Some(p) => p,
            None => break,
        };
        out.push(SearchHit {
            size,
            created,
            modified,
            path,
        });
        off = round4(next);
    }
    Some((count, out))
}

// --- §6.3 the item record, 400 / 401 / 409 / 410 ---------------------------

/// One entry in a 401 File List or a 410 File/Folder Info (§6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileItem {
    /// `u64be` at `+0x00`. Folders report [`FOLDER_SIZE`], not 0.
    pub size: u64,
    /// `u64be` at `+0x08` — milliseconds since 1900-01-01 UTC (§6.3).
    pub created: u64,
    /// `u64be` at `+0x10`, same encoding.
    pub modified: u64,
    /// `u32be` at `+0x20`. Kept whole rather than masked to its low byte: the
    /// high bits are what distinguish the server's own share folders
    /// ([`KIND_SHARE_FOLDER`]) from an ordinary one.
    pub kind_word: u32,
    /// `u32be` at `+0x2c`: [`FOLDER_WORD`] on folders, 0 on files.
    ///
    /// A second, independent folder signal, which the Python drops entirely.
    /// [`FileItem::is_folder`] stays on `kind_word` because that is the
    /// `CONFIRMED` rule — but carrying this costs four bytes and would have
    /// made the `0x00000044` case visible at once.
    pub folder_word: u32,
    /// `u16be` at `+0x30`. `0x2b`/`0x2c` on the server's own two root folders,
    /// 0 on everything else.
    pub id: u16,
    /// `u8` at `+0x34`: 3 plain folder, 4 drop box, 5 uploads, `0x10` a file
    /// the server has a kind for, 0 a file it has none for.
    ///
    /// [`SUBTYPE_UNSET`] leaves the choice to the encoder and is what
    /// [`FileItem::default`] carries; every other value, **0 included**,
    /// reaches the wire as written.
    pub subtype: u8,
    /// String 1.
    pub name: String,
    /// String 2 — the derived type tag (`"folder"`, `"exttype/bin"`).
    ///
    /// §7.3 says a 401 never carries this — *"a listing carries no type
    /// string, on files as well as folders"* — and that is true only of the
    /// capture it was written from, whose one file is text. §6.3's listing
    /// carries `exttype/bin` on its two binaries, and its 292-byte walk only
    /// closes with those strings present; a stock vendor server sends the tag
    /// on `blob.bin` and nothing on `readme.txt` in the same 401. So the rule
    /// is **a file the server has no settled kind for carries the tag**, which
    /// is the same split [`SUBTYPE_FILE`] describes for `+0x34`, and a
    /// container carries nothing in a listing.
    ///
    /// A 410 Info carries it on everything: `"folder"` on a container, the
    /// derived type on a file. [`build_file_record`] suppresses this field,
    /// [`build_file_record_tagged`] and [`build_file_info`] send it.
    ///
    /// `LIKELY` (§6.3) that the tag is derived from the extension rather than
    /// being the mime type given at upload: files uploaded as
    /// `application/octet-stream` come back as `exttype/bin`.
    pub type_tag: String,
    /// String 3 — zero-length in every capture, carried so that a walk which
    /// meets one does not lose it.
    pub extra: String,
}

/// Every field zero **except the subtype**, which is [`SUBTYPE_UNSET`].
///
/// Hand-written for that one field: a derived `Default` would put 0 there, and
/// 0 is a subtype a listing really sends (see [`SUBTYPE_FILE`]), so it cannot
/// double as "not filled in". Nothing else about a `Default`-built item moves —
/// it is still a container with a zero kind word, which `build_record_head`
/// fills in as it always has.
impl Default for FileItem {
    fn default() -> Self {
        Self {
            size: 0,
            created: 0,
            modified: 0,
            kind_word: 0,
            folder_word: 0,
            id: 0,
            subtype: SUBTYPE_UNSET,
            name: String::new(),
            type_tag: String::new(),
            extra: String::new(),
        }
    }
}

impl FileItem {
    /// Whether this entry is a container.
    ///
    /// **Bit 0, not equality with 2.** A public server's top-level share came
    /// back as `0x00000044` and was shown as an unopenable file until the test
    /// was widened; asking for its listing returns 184 children. Treating an
    /// unknown kind as a container also fails safely — at worst a listing is
    /// empty, where the other way round a real folder is unreachable.
    pub fn is_folder(&self) -> bool {
        self.kind_word & 1 == 0
    }

    /// The low byte of [`FileItem::kind_word`] — 1 file, 2 folder.
    pub fn kind(&self) -> u8 {
        (self.kind_word & 0xFF) as u8
    }

    /// The creation time as Unix milliseconds, or `None` for the protocol's
    /// "no timestamp" (§6.3).
    pub fn created_unix_ms(&self) -> Option<i64> {
        kdx_to_unix_ms(self.created)
    }

    /// The modification time; see [`FileItem::created_unix_ms`].
    pub fn modified_unix_ms(&self) -> Option<i64> {
        kdx_to_unix_ms(self.modified)
    }
}

/// The result of walking a 401 payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct FileList {
    /// The `u32be` the server declared.
    ///
    /// Kept separately from `items.len()` on purpose: the two **may
    /// legitimately disagree**, and the disagreement is the diagnostic. It is
    /// never a reason to trust `count` — see [`parse_file_list`].
    pub count: u32,
    pub items: Vec<FileItem>,
    pub desync: Option<String>,
}

/// The 400 Get File List payload: a §7.3 path, or an **empty** payload for the
/// root.
///
/// Empty and not the two-byte `0000`. `impl/kdx/client.py` sends `b""` for a
/// falsy path and §7.3 says "an empty payload means the server root"; a server
/// accepts both (`parse_path` reads a block under two bytes as the root, and a
/// declared count of 0 as the same thing), but only the empty form is what the
/// Python puts on the wire and byte-exactness is the rule here.
pub fn build_get_file_list<S: AsRef<str>>(path: &[S]) -> Result<Vec<u8>, PathError> {
    if path.is_empty() {
        return Ok(Vec::new());
    }
    build_path(path)
}

/// One §6.3 record at `off`, with the **4-byte-padded** stride the walk
/// advances by.
///
/// | `+0x00` | `u64be` | size in bytes; folders report 4096 |
/// | `+0x08` | `u64be` | created, ms since 1900-01-01 UTC |
/// | `+0x10` | `u64be` | modified, same encoding |
/// | `+0x18` | 8 | `??` — zero in every capture |
/// | `+0x20` | `u32be` | kind; bit 0 set means a file |
/// | `+0x24` | 8 | `??` — zero in every capture |
/// | `+0x2c` | `u32be` | `0000ffff` on folders, 0 on files |
/// | `+0x30` | `u16be` | item id |
/// | `+0x32` | 2 | `??` — zero |
/// | `+0x34` | `u8` | subtype |
/// | `+0x35` | `u8` | length of string 1, the name |
/// | `+0x36` | `u8` | length of string 2, the type tag |
/// | `+0x37` | `u8` | length of string 3 |
/// | `+0x38` | | the three bodies in order, then padding to 4 |
///
/// Stride is `round4(0x38 + l1 + l2 + l3)`. **A fixed 72 desynchronises.** An
/// earlier draft read a fixed 72-byte record carrying just a name, which works
/// only for entries with one string — folders — and comes apart on the first
/// *file*, because a file also carries a type tag. It was derived from a
/// capture holding nothing but folders.
///
/// The size is the `u64be` at `+0x00` and **not** a `u32be` at `+0x04`: every
/// capture had a zero high dword because every file observed was under 4 GiB,
/// which makes the two readings identical, and a 5 GiB sparse file returns
/// 1 GiB under the old one. Haxial's own feature page claims "huge
/// multi-terabyte sized files (64-bit)".
///
/// `None` if the fixed part does not fit or the declared strings run past the
/// end of the payload. The Python slices instead, which silently truncates: a
/// record declaring a 255-byte name in a payload holding two returns a
/// plausible-looking item called `"AB"`. Refusing is this port's rule for
/// anything off a socket, and it changes behaviour only for input that is
/// already broken.
///
/// The padding is skipped by arithmetic and never read. It carries
/// uninitialised server memory — record 1 of `captures/real-401.bin` has
/// `7b 6c` in its two pad bytes, a fragment of a neighbouring timestamp — so
/// any check on it fires spuriously and any structure found across it is
/// noise.
pub fn parse_file_record(payload: &[u8], off: usize) -> Option<(FileItem, usize)> {
    let head_end = off.checked_add(FILE_RECORD_HEAD)?;
    if head_end > payload.len() {
        return None;
    }
    // Every offset below is inside the fixed part, which is now known to fit.
    let l1 = payload[off + 0x35] as usize;
    let l2 = payload[off + 0x36] as usize;
    let l3 = payload[off + 0x37] as usize;
    // Three u8 lengths, so the sum is bounded by 0x38 + 765 and cannot
    // overflow; `checked_add` guards the offset arithmetic, which can, on a
    // 32-bit target with a raised `Conn::set_max_payload`.
    let declared = FILE_RECORD_HEAD + l1 + l2 + l3;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let mut p = head_end;
    let mut strings = [String::new(), String::new(), String::new()];
    for (slot, n) in strings.iter_mut().zip([l1, l2, l3]) {
        *slot = text(payload.get(p..p + n)?);
        p += n;
    }
    let [name, type_tag, extra] = strings;
    let item = FileItem {
        size: be64(payload, off)?,
        created: be64(payload, off + 0x08)?,
        modified: be64(payload, off + 0x10)?,
        kind_word: be32(payload, off + 0x20)?,
        folder_word: be32(payload, off + 0x2c)?,
        id: be16(payload, off + 0x30)?,
        subtype: payload[off + 0x34],
        name,
        type_tag,
        extra,
    };
    Some((item, round4(declared)))
}

/// Walk a 401 payload: a `u32be` count, then variable-length §6.3 records.
///
/// **The count never sizes an allocation.** It is a `u32be` and can be
/// `0xFFFFFFFF`, so `Vec::with_capacity(count)` on a twelve-byte frame is a
/// four-billion-element allocation on a peer's say-so. The walk is driven by
/// the buffer and the `Vec` is left to grow; `count` is reported as the server
/// stated it, and a disagreement with `items.len()` is the diagnostic rather
/// than a reason to believe either.
///
/// A payload under four bytes has no count at all: that is reported as desync
/// rather than read as 0 the way the Python's `be32` does. A four-byte
/// `00000000` is a legal listing of an empty folder and is clean.
///
/// The end-of-walk check is `parse_user_list`'s: a walk that consumes 280 of
/// 284 bytes is the signature of a stride that is wrong for this server, and
/// it is the check that caught the fixed-72 bug.
pub fn parse_file_list(payload: &[u8]) -> FileList {
    let mut out = FileList::default();
    if payload.is_empty() {
        // An empty folder is four zero bytes, not nothing: §7.3 gives 401 a
        // u32be count with no "length 0 when empty" rule of the kind §7.9a
        // gives a tracker listing. A body that never arrived would otherwise
        // render as an empty folder with no diagnostic anywhere.
        out.desync = Some("a 401 payload with no count at all".to_string());
        return out;
    }
    let Some(count) = be32(payload, 0) else {
        out.desync = Some(format!(
            "{}-byte payload, and a 401 begins with a u32be entry count",
            payload.len()
        ));
        return out;
    };
    out.count = count;
    let mut off = 4usize;
    while off + FILE_RECORD_HEAD <= payload.len() {
        // The stride cannot be zero — round4(0x38 + …) is at least 0x38 — but
        // an infinite loop on a network payload is a hang rather than a
        // crash, so the guard is made rather than assumed.
        match parse_file_record(payload, off) {
            Some((item, stride)) if stride > 0 => {
                out.items.push(item);
                off += stride;
            }
            _ => {
                out.desync = Some(format!(
                    "the record at offset {} declares more than the {} bytes of payload that \
                     remain - the record stride is wrong for this server",
                    off,
                    payload.len().saturating_sub(off)
                ));
                break;
            }
        }
    }
    if out.desync.is_none() {
        if off != payload.len() {
            out.desync = Some(format!(
                "walk consumed {} of {} bytes - the record stride is wrong for this server",
                off,
                payload.len()
            ));
        } else if out.items.len() as u64 != u64::from(count) {
            out.desync = Some(format!(
                "the listing declares {} entries and {} records are on the wire",
                count,
                out.items.len()
            ));
        }
    }
    out
}

/// A 410 File/Folder Info reply: one record of the same shape as a listing's,
/// but carrying the type tag a listing leaves out (§7.3).
pub fn parse_file_info(payload: &[u8]) -> Option<FileItem> {
    parse_file_record(payload, 0).map(|(item, _)| item)
}

/// The fixed part of a §6.3 record, with the three string lengths left at 0
/// for the caller to fill in.
///
/// The constants here are **load-bearing and not cosmetic**: with them wrong
/// the original client shows "Waiting for list…" and never populates its file
/// browser (`impl/kdxsrv/records.py`).
fn build_record_head(item: &FileItem) -> [u8; FILE_RECORD_HEAD] {
    let mut rec = [0u8; FILE_RECORD_HEAD];
    let is_folder = item.is_folder();
    // §6.3: a folder reports 4096 whatever it really holds. `impl/kdxsrv`
    // computes 0 in `describe` and overrides it here on the way out, so the
    // override belongs to the encoder and not to the caller.
    let size = if is_folder { FOLDER_SIZE } else { item.size };
    // A zero kind word is not a value any capture carries — §6.3 has 1 for a
    // file and 2, 0x01000002 or 0x44 for a container — so a `Default`-built
    // item is filled in rather than sent as a record the vendor client
    // stalls on.
    let kind_word = if item.kind_word == 0 {
        if is_folder {
            KIND_FOLDER
        } else {
            KIND_FILE
        }
    } else {
        item.kind_word
    };
    // The subtype is filled in for the same reason but off a **different**
    // marker: SUBTYPE_UNSET, never 0. 0 is what the vendor puts on a file it
    // has no kind for, so reading it as "the caller said nothing" made it
    // unsendable and turned every listed binary into a text document in the
    // vendor client. Everything else — 0, 3, 4, 5, 0x10, and a value no capture
    // has pinned yet — is the caller's and is copied out untouched.
    let subtype = if item.subtype == SUBTYPE_UNSET {
        if is_folder {
            SUBTYPE_PLAIN_FOLDER
        } else {
            SUBTYPE_FILE
        }
    } else {
        item.subtype
    };
    rec[0x00..0x08].copy_from_slice(&size.to_be_bytes());
    rec[0x08..0x10].copy_from_slice(&item.created.to_be_bytes());
    rec[0x10..0x18].copy_from_slice(&item.modified.to_be_bytes());
    rec[0x20..0x24].copy_from_slice(&kind_word.to_be_bytes());
    // Derived rather than copied from `item.folder_word`: §6.3 documents this
    // word as a function of folder-ness alone, and every captured record
    // agrees, so deriving it keeps the two folder signals from disagreeing on
    // anything we send.
    if is_folder {
        rec[0x2c..0x30].copy_from_slice(&FOLDER_WORD.to_be_bytes());
    }
    rec[0x30..0x32].copy_from_slice(&item.id.to_be_bytes());
    rec[0x34] = subtype;
    rec
}

/// One §6.3 record as a 401 carries it, padded to four bytes.
///
/// Strings 2 and 3 are suppressed: a real listing sends **no type string**, on
/// files as well as folders, and all three lengths after the name are zero.
/// [`build_file_info`] is the one that carries the tag.
pub fn build_file_record(item: &FileItem) -> Vec<u8> {
    let name = wire_capped(&item.name, PATH_COMPONENT_MAX);
    let mut rec = build_record_head(item).to_vec();
    // Capped at 255 just above, so this cannot truncate.
    rec[0x35] = name.len() as u8;
    rec.extend_from_slice(&name);
    rec.resize(round4(rec.len()), 0);
    rec
}

/// 401 File List: the `u32be` count, then the records.
pub fn build_file_list(items: &[FileItem]) -> Vec<u8> {
    let mut out = Vec::new();
    // The count is what a client sizes its walk by, so it is the number of
    // records actually written.
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        out.extend_from_slice(&build_file_record(item));
    }
    out
}

/// One §6.3 record **carrying the derived type tag as string 2**, padded to
/// four bytes.
///
/// [`build_file_record`] suppresses the tag on §7.3's authority — *"a listing
/// carries no type string — all three lengths after the name are zero, on files
/// as well as folders"*. That sentence is stale, and §6.3's own capture
/// contradicts it arithmetically. The walk in §6.3 consumed **292 of 292
/// bytes** for four entries whose table lists `small.bin` and `mid.bin` with
/// the tag `exttype/bin`:
///
/// ```text
/// with tags:    round4(56+9+11)=76  round4(56+7+11)=76  round4(56+11)=68  round4(56+11)=68  = 288 + 4 = 292 ok
/// without:      round4(56+9)=68     round4(56+7)=64     68                68                 = 268 + 4 = 272 no
/// ```
///
/// So a real 1.620 listing does carry string 2 on a file with a settled type,
/// and does not on a folder or on the in-progress `big.bin.prt`. Not fatal
/// either way — the vendor client populates its browser from a tagless listing
/// — but its "Kind" column comes up empty.
///
/// **The tag is suppressed on a container here**, exactly as the capture has
/// it, so a caller that fills `type_tag` in for every item (a 410 wants
/// `"folder"` there) cannot accidentally put it in a listing. That is the same
/// kind of rule the encoder already applies to the size and the `+0x2c` word:
/// derived from folder-ness, not copied from the caller.
///
/// **On a file the tag is the caller's, copied through and not derived.** The
/// only thing that happens to it is [`wire_capped`]'s cap at
/// [`PATH_COMPONENT_MAX`], because string 2's length is a `u8`; an empty
/// `type_tag` stays empty and produces no string 2 at all, which is what the
/// vendor sends for a file it has a kind for. Deriving a tag here would put
/// this module in the business of guessing types, and the extension-to-type
/// table is the server's (`kdx-server`'s `type_tag`), not the wire's.
///
/// The **subtype** is the caller's in the same way — see [`SUBTYPE_UNSET`].
/// Together those two are the whole listing half of the vendor's shape:
/// `0x00` plus `exttype/bin` for a file with no settled kind, `0x10` and no
/// string 2 for one with a kind.
///
/// [`build_file_record`] is left exactly as it was so that no existing vector
/// moves.
pub fn build_file_record_tagged(item: &FileItem) -> Vec<u8> {
    let name = wire_capped(&item.name, PATH_COMPONENT_MAX);
    let tag = if item.is_folder() {
        Vec::new()
    } else {
        wire_capped(&item.type_tag, PATH_COMPONENT_MAX)
    };
    let mut rec = build_record_head(item).to_vec();
    // Both capped at 255 just above, so neither of these truncates.
    rec[0x35] = name.len() as u8;
    rec[0x36] = tag.len() as u8;
    rec.extend_from_slice(&name);
    rec.extend_from_slice(&tag);
    rec.resize(round4(rec.len()), 0);
    rec
}

/// 401 File List built from [`build_file_record_tagged`].
///
/// Beside [`build_file_list`] rather than replacing it: the tagless form is
/// what every vector in this port was generated against, and the count and the
/// record loop belong together in one place rather than being written a second
/// time in `kdx-server`.
pub fn build_file_list_tagged(items: &[FileItem]) -> Vec<u8> {
    let mut out = Vec::new();
    // The count is what a client sizes its walk by, so it is the number of
    // records actually written.
    out.extend_from_slice(&(items.len() as u32).to_be_bytes());
    for item in items {
        out.extend_from_slice(&build_file_record_tagged(item));
    }
    out
}

/// 410 File/Folder Info: the same record **with** the type tag as string 2.
///
/// A listing omits the tag; Info is where it appears — `"folder"` for a
/// folder, the derived type for a file, and `"file"` when nothing better is
/// known, which is what `impl/kdxsrv` sends.
pub fn build_file_info(item: &FileItem) -> Vec<u8> {
    let name = wire_capped(&item.name, PATH_COMPONENT_MAX);
    let tag = if item.is_folder() {
        wire("folder")
    } else if item.type_tag.is_empty() {
        wire("file")
    } else {
        wire_capped(&item.type_tag, PATH_COMPONENT_MAX)
    };
    let mut rec = build_record_head(item).to_vec();
    // Both capped at 255 above.
    rec[0x35] = name.len() as u8;
    rec[0x36] = tag.len() as u8;
    rec.extend_from_slice(&name);
    rec.extend_from_slice(&tag);
    rec.resize(round4(rec.len()), 0);
    rec
}

// --- 412 / 413 / 414 download (§7.4) ---------------------------------------

/// The 413 Download File (R) payload (§7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadReply {
    /// `u64be` at `+0x00` — how many file bytes the 414 run will carry.
    pub size: u64,
    pub created: u64,
    pub modified: u64,
    /// `u32be` at `+0x30`: 1, the same "is a file" word a listing carries.
    pub kind_word: u32,
    pub name: String,
    pub mime: String,
}

/// The 412 Download File payload: a 24-byte fixed header, then the §7.3 path
/// of the **file** (not of its folder).
///
/// | `+0x00` | 8 | zero |
/// | `+0x08` | 8 | [`DOWNLOAD_WHOLE_FILE`] — the range marker |
/// | `+0x10` | 7 | zero |
/// | `+0x17` | 1 | flags; only bit 0 does anything |
/// | `+0x18` | | the §7.3 path |
///
/// The header length is exact: a payload with no 24-byte header is silently
/// dropped and a longer header is refused with a type-1 error.
///
/// With `double_encrypt` the server puts the file through a **second** layer
/// of the block cipher inside the frame encryption it already has, in the
/// cipher's *decrypt* direction — see [`Download::next_chunk`], which undoes
/// it. Bits 1-7 of the flag byte change nothing.
///
/// **There is no resume parameter and there must not be one.** No field of
/// this header makes a server start part-way through a file: tested against a
/// 4096-byte file whose every 16-byte window is unique, a candidate offset
/// written as `u64be`/`u64le` at `[8..16]`, `u32be` at `[8..12]` or
/// `[12..16]`, `u64be` at `[0..8]` or `[16..24]`, each with the flag set and
/// clear, always returns the whole file from 0. A client that has to continue
/// an interrupted download fetches it again. **Uploads resume; downloads do
/// not** (§7.4).
pub fn build_download_request<S: AsRef<str>>(
    path: &[S],
    double_encrypt: bool,
) -> Result<Vec<u8>, PathError> {
    let block = build_path(path)?;
    let mut out = vec![0u8; DOWNLOAD_HEADER_LEN];
    out[8..16].copy_from_slice(&DOWNLOAD_WHOLE_FILE);
    out[DOWNLOAD_FLAG_OFF] = if double_encrypt {
        DOWNLOAD_FLAG_DOUBLE_ENCRYPT
    } else {
        0
    };
    out.extend_from_slice(&block);
    Ok(out)
}

/// The 412 Download File payload as a **server** reads it (§7.4).
///
/// The mirror of [`build_download_request`]; every other message in this module
/// has both directions and 412 had only the encode side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadRequest {
    /// The whole flag byte at `+0x17`, kept so a log can show what arrived.
    /// Only bit 0 acts — see [`DOWNLOAD_FLAG_DOUBLE_ENCRYPT`].
    pub flags: u8,
    /// `flags & DOWNLOAD_FLAG_DOUBLE_ENCRYPT != 0`.
    pub double_encrypt: bool,
    /// The §7.3 path of the **file**, from `+0x18`, decoded leniently.
    ///
    /// **Not fit to reach a filesystem.** [`parse_path`] falls back to latin-1
    /// per byte for invalid UTF-8 and never fails, so a component of `\xE9`
    /// becomes `"é"` — a *different* name on disk from the one the peer asked
    /// for. A server must put the raw block through the strict decode its own
    /// resolver owns (`kdx-server`'s `files_srv::request_path`), which re-encodes
    /// and compares, and use these components for nothing but a log line.
    pub path: ParsedPath,
}

/// Read a 412 payload, or `None` if there is no 24-byte header.
///
/// `None` means **answer nothing at all**. §7.4 is explicit that a request
/// without the fixed header is *silently dropped* by the vendor — no reply, no
/// type-1 — so a caller must not turn this into an error frame. A header
/// *longer* than 24 bytes is a different case and is refused with a type-1,
/// which in practice means: the path is parsed at exactly `+0x18` and a block
/// that does not decode there is a refusal.
///
/// Nothing here is indexed: the one byte read is guarded by the length check,
/// and the tail slice is taken with `get`.
pub fn parse_download_request(payload: &[u8]) -> Option<DownloadRequest> {
    if payload.len() < DOWNLOAD_HEADER_LEN {
        return None;
    }
    let flags = *payload.get(DOWNLOAD_FLAG_OFF)?;
    Some(DownloadRequest {
        flags,
        // Bits 1-7 change nothing (§7.4), so they are recorded and masked out
        // rather than being allowed to mean anything.
        double_encrypt: flags & DOWNLOAD_FLAG_DOUBLE_ENCRYPT != 0,
        path: parse_path(payload.get(DOWNLOAD_HEADER_LEN..)?),
    })
}

/// The 413 payload, read at its **fixed** offsets (§7.4).
///
/// | `+0x00` | `u64be` | file size in bytes |
/// | `+0x18` | `u64be` | created |
/// | `+0x20` | `u64be` | modified |
/// | `+0x30` | `u32be` | 1 — the "is a file" word |
/// | `+0x48` | `u8` | name length |
/// | `+0x49` | `u8` | mime length, then two pad bytes |
/// | `+0x4c` | | name, then mime; the payload ends there, **unpadded** |
///
/// The transfer *reference* is the frame's `field0` and is not in the payload;
/// [`Download`] keeps it.
///
/// **Not the Python's backward scan.** `impl/kdx`'s parser strips trailing
/// zeros, walks back while the bytes are printable ASCII, and reads the two
/// length bytes four before where it stopped — a heuristic that accepts almost
/// any layout, which is why protocol.md §7.4 calls it out: the original client
/// does not, and hangs up mid-transfer on a reply of the wrong shape. It
/// breaks on any **non-ASCII filename**, which §2 is `CONFIRMED` to be legal:
/// `café.txt` comes back as a name of `".txttext/plain"` and an empty mime,
/// and a 5 GiB file comes back as 1 GiB because the same parser reads the size
/// as a `u32be` at `+0x04`. `impl/kdxsrv/records.py::download_reply` already
/// *builds* at these offsets, so the two Python halves disagree with each
/// other and the server half is the correct one.
///
/// `None` for a payload under `0x4c` bytes, or one shorter than
/// `0x4c + name + mime`. Trailing bytes past the two strings are ignored
/// rather than refused — they are not a shape any real server sends, but they
/// do not make the metadata unreadable.
///
/// `size` is attacker-controlled and about to size a download. It must not be
/// narrowed into a `usize` and pre-allocated: a `u64::MAX` here is a one-frame
/// allocation bomb. Accumulate as the bytes arrive, or stream to a sink, and
/// impose whatever ceiling the caller has. It is also the **only** bound the
/// 414 run has — see [`download_payload_cap`], which is the ceiling
/// [`start_download`] puts on the link the moment this parses.
pub fn parse_download_reply(payload: &[u8]) -> Option<DownloadReply> {
    if payload.len() < DOWNLOAD_REPLY_HEAD {
        return None;
    }
    let name_len = payload[0x48] as usize;
    let mime_len = payload[0x49] as usize;
    // Two u8 lengths on top of a constant, so no overflow is possible.
    let name_end = DOWNLOAD_REPLY_HEAD + name_len;
    let mime_end = name_end + mime_len;
    if mime_end > payload.len() {
        return None;
    }
    Some(DownloadReply {
        size: be64(payload, 0x00)?,
        created: be64(payload, 0x18)?,
        modified: be64(payload, 0x20)?,
        kind_word: be32(payload, 0x30)?,
        name: text(&payload[DOWNLOAD_REPLY_HEAD..name_end]),
        mime: text(&payload[name_end..mime_end]),
    })
}

/// The 413 encode side, for `kdx-server` (§7.4).
///
/// Byte for byte what a live 1.620 server sent for a 40-byte `hello.txt`
/// (`captures/real-413.bin`, 95 bytes). The payload is **not** padded.
pub fn build_download_reply(
    size: u64,
    name: &str,
    mime: &str,
    created: u64,
    modified: u64,
) -> Vec<u8> {
    let n = wire_capped(name, PATH_COMPONENT_MAX);
    let m = wire_capped(mime, PATH_COMPONENT_MAX);
    let mut body = vec![0u8; DOWNLOAD_REPLY_HEAD];
    body[0x00..0x08].copy_from_slice(&size.to_be_bytes());
    body[0x18..0x20].copy_from_slice(&created.to_be_bytes());
    body[0x20..0x28].copy_from_slice(&modified.to_be_bytes());
    body[0x30..0x34].copy_from_slice(&KIND_FILE.to_be_bytes());
    // Capped at 255 above, so neither of these truncates.
    body[0x48] = n.len() as u8;
    body[0x49] = m.len() as u8;
    body.extend_from_slice(&n);
    body.extend_from_slice(&m);
    body
}

// --- the one 414: how long it is, and how to write it without holding it ----

/// `size` rounded up to a whole number of cipher blocks, or `None` if that
/// overflows a `u64`.
///
/// The cipher is ECB over 16-byte blocks (§5.1), so this is the number of
/// bytes a double-encrypted 414 puts on the wire. It is **not** the number
/// such a frame declares — see [`download_frame_len`] — and the only caller
/// left is [`download_payload_cap`], which uses it to decide what to accept.
fn round16(size: u64) -> Option<u64> {
    let block = BLOCK_LEN as u64;
    Some(size.checked_add(block - 1)? / block * block)
}

/// What the **one** 414 of a download declares in its length field, for a file
/// of `size` (§7.4).
///
/// **The file's true size — under the double-encryption flag as well as
/// without it.** §3.1 gives `+0x0c` the payload length *before* padding, and
/// the flag does not change what that field means. What it changes is who does
/// the padding: the file's own cipher layer has already rounded the data up to
/// a whole 16-byte block before the frame layer ever sees it, so the padding is
/// on the wire either way and only the number in the header differs.
///
/// **This used to return `round16(size)` under the flag, and this comment used
/// to call that deliberate.** It is not what the vendor does. Measured against
/// a stock `KDXServer.lexe` on a local container, one flagged fetch each, the
/// 414 header read decrypted off the transfer link
/// (`captures/414-double-truesize-probe.log`):
///
/// | file | the vendor's 414 declares | `round16`, which this returned |
/// |---|---|---|
/// | 34 bytes | 34 (`0x22`) | 48 (`0x30`) |
/// | 200,003 bytes | 200,003 (`0x30d43`) | 200,016 (`0x30d50`) |
///
/// **Not one byte of the body moves**, which is exactly why every transfer
/// test passed with the wrong number: `round16` is idempotent, so a payload
/// declared as 200,003 is padded back up to 200,016 by §3.2 and one declared
/// as 200,016 already is, and the same ciphertext bytes land after the header
/// either way. Two implementations making the same mistake round-trip
/// perfectly. The only reader that can tell them apart is one that sizes the
/// file from the 414 rather than from the 413 — and it sees the difference as
/// 13 or 14 trailing bytes of cipher padding written into the file.
///
/// `None` when the size does not fit the frame header's `u32be` length field
/// ([`FRAME_PAYLOAD_MAX`]). That is a real boundary and not a defensive one:
/// §7.4 says a 5 GB file is one 5 GB frame, and 5 GB is larger than that field
/// can describe.
///
/// **The flag is gone from the signature** rather than kept and ignored: there
/// is one answer for both, and a parameter that no longer changes it is how a
/// padded length finds its way back in. [`download_payload_cap`] still takes
/// one, for a different question — what this end will *accept* — and the two
/// deliberately do not agree.
pub fn download_frame_len(size: u64) -> Option<u32> {
    u32::try_from(size).ok()
}

/// The largest 414 this transfer will **accept**, for
/// [`Conn::set_max_payload`] (§7.4).
///
/// **A transfer link is not a message link.** A frame's declared length sizes
/// an allocation the moment it is believed, so [`Conn`] refuses anything over
/// its cap — and the default cap is chosen for control messages, which a
/// single 414 of a 5,000,003-byte file is nowhere near. Inheriting the message
/// cap in the data direction means refusing the vendor's own shape; dropping
/// the cap instead means a peer's `u32` sizes a `Vec`. The bound that is both
/// safe and correct is the one number this exchange already agreed on: **the
/// size the 413 announced**, which is known before the first 414 arrives.
///
/// **What this accepts is one cipher block wider than what
/// [`download_frame_len`] declares, and that gap is deliberate.** The vendor
/// declares the true size under the double-encryption flag and so does this
/// port now — but a peer that declares the *padded* length is over the file by
/// at most 15 bytes while sending byte-for-byte the right body: `impl/kdxsrv`
/// does it today and this project's own server did it until the vendor was
/// measured. Refusing a transfer over a rounding difference costs a download;
/// accepting it costs one block of allocation. Anything above `round16(size)`
/// is [`FileError::Oversized`] and always was.
///
/// Saturates at [`FRAME_PAYLOAD_MAX`] rather than wrapping, and never falls
/// below [`TRANSFER_CONTROL_FLOOR`] so that a tiny file can still be told why
/// it failed.
///
/// This cap is **not** the peak memory of a download any more. It used to be:
/// [`Conn::read_frame`] hands back a whole payload, so a 3 GB file cost 3 GB,
/// and this paragraph said the fix was a streaming frame *reader* on [`Conn`]
/// to match what the writer here already does (see [`DownloadStream`], which
/// never buffers a file). That reader exists —
/// [`Conn::read_frame_streaming`], [`Conn::read_frame_to`] and
/// [`Conn::read_frame_streaming_padded`] — and [`Download::stream_to`] is the
/// download built on it: one 64 KiB buffer, flat in the file size. What the
/// cap still is, and all it ever was, is the largest frame this link will
/// accept from the peer.
pub fn download_payload_cap(size: u64, double_encrypt: bool) -> u32 {
    // `round16` is what a peer may legitimately have declared, not what this
    // end declares; `download_frame_len` is the declaration and refuses the
    // same ceiling by returning `None`.
    let widest = if double_encrypt { round16(size) } else { Some(size) };
    widest
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(u32::MAX)
        .max(TRANSFER_CONTROL_FLOOR)
}

/// The 414 data run as **one frame**, built from a size known before a byte of
/// the file is read and handed to the socket in slices (§7.4).
///
/// This exists because [`Conn::encode_message`] and [`Conn::encode_reply`]
/// take a payload, and a payload is a `Vec` — which for the one-frame rule
/// means holding the whole file in memory to send it. §7.4 says the split
/// plainly: *"the frame length is known before a byte of the file is read — it
/// is the size the 413 has already reported — so a sender builds the header
/// from that size and then streams the body to the socket"*. A 3 GB file is
/// one 3 GB frame on the wire and must not be one 3 GB buffer in memory. (The
/// example is 3 GB rather than §7.4's old 5 GB because 5 GB does not fit a
/// `u32be` length at all — see [`download_frame_len`], which refuses it, and
/// [`FRAME_PAYLOAD_MAX`] for what a vendor server does above that ceiling,
/// which is measured now rather than open.)
///
/// It is a frame-layer object living in the message layer on purpose: a 414 is
/// the only message in this protocol whose payload is unbounded and whose
/// length is known in advance, so there is exactly one caller and the shape of
/// the API is §7.4's rather than §3's.
///
/// The header goes out first, then every byte the file gives, then
/// [`DownloadStream::finish`] closes the frame. Nothing is buffered but the
/// short final cipher block:
///
/// ```no_run
/// # use std::fs::File;
/// # use std::io::Read;
/// # use kdx_net::conn::Conn;
/// # use kdx_net::files::{DownloadStream, FileError, UPLOAD_SLICE};
/// # fn go(conn: &mut Conn, file: &mut File, size: u64, reference: u32) -> Result<(), FileError> {
/// let mut run = DownloadStream::new(conn.key(), reference, size, false)?;
/// conn.write_all(run.header())?;
/// let mut buf = vec![0u8; UPLOAD_SLICE];
/// while run.remaining() > 0 {
///     // Never more than the header promised: `body` refuses the rest.
///     let want = usize::try_from(run.remaining()).unwrap_or(usize::MAX).min(buf.len());
///     match file.read(&mut buf[..want]) {
///         Ok(0) => break, // the file shrank under us; `finish` says so
///         Ok(n) => conn.write_all(&run.body(&buf[..n])?)?,
///         Err(_) => break,
///     }
/// }
/// conn.write_all(&run.finish()?)?;
/// # Ok(())
/// # }
/// ```
///
/// A 414 is always a **reply**: it echoes the 412's reference in `field0` and
/// carries [`REPLY_COUNTER`] (§4's reply rule, §7.4), and the vendor client
/// refuses a 414 under any other reference. That is not a parameter here
/// because there is no other shape a data frame can have.
///
/// **The header declares the file's true size whether the second cipher layer
/// is on or off, and the body is a whole number of blocks either way.** With
/// the layer on, `size` file bytes are followed by the zeros this pads the
/// final short block with (see [`DownloadStream::finish`]), so the frame's
/// §3.2 padding region is where the file cipher's last block lands — and the
/// wire carries `round16(size)` payload bytes under a header that says `size`.
/// That is the vendor's shape, measured
/// (`captures/414-double-truesize-probe.log`); see [`download_frame_len`] for
/// the numbers and for what this port used to declare instead.
pub struct DownloadStream {
    /// The transfer link's key. A clone of ~4 KB, taken once per transfer, so
    /// that the caller can go on using its [`Conn`] mutably while this holds
    /// it — `conn.key()` borrows the connection every write would need.
    key: ExpandedKey,
    /// Echoed in `field0` and, because [`kdx_proto::frame::encode`] seeds the
    /// §3.2 padding LCG from `field0`, the seed of the frame's tail padding.
    reference: u32,
    double_encrypt: bool,
    /// The enciphered header, ready for the wire.
    header: [u8; HEADER_LEN],
    /// What that header declared, which is what the reader will count.
    payload_len: u32,
    /// File bytes still expected.
    remaining: u64,
    size: u64,
    /// File bytes accepted but not yet a whole cipher block. A fixed block
    /// rather than a `Vec`: it is never longer than one, and the encoder must
    /// not allocate per call on a 5 GB file.
    carry: [u8; BLOCK_LEN],
    carry_len: usize,
}

impl fmt::Debug for DownloadStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The key is not printed: a debug line is the easiest place to leak
        // one into a log.
        f.debug_struct("DownloadStream")
            .field("reference", &self.reference)
            .field("payload_len", &self.payload_len)
            .field("remaining", &self.remaining)
            .field("double_encrypt", &self.double_encrypt)
            .finish()
    }
}

impl DownloadStream {
    /// Frame the header for a file of `size` on a link keyed by `key`.
    ///
    /// [`FileError::Unframeable`] for a file too large for the frame header's
    /// `u32be` length — see [`download_frame_len`]. Nothing is allocated for
    /// the body, here or ever: `size` is a counter.
    pub fn new(
        key: &ExpandedKey,
        reference: u32,
        size: u64,
        double_encrypt: bool,
    ) -> Result<Self, FileError> {
        // The declared length is the size, with the flag and without it: the
        // padding is the frame layer's business and §3.1's field counts the
        // payload before it (§7.4, and `download_frame_len`).
        let payload_len = download_frame_len(size).ok_or(FileError::Unframeable { size })?;
        let plain = Header {
            field0: reference,
            msgtype: op::DOWNLOAD_D,
            counter: REPLY_COUNTER,
            word_0a: 0,
            length: payload_len,
        }
        .to_bytes();
        // The same two steps `frame::encode` does to a header, in the same
        // order: the keyless §3.2 obfuscation underneath, the block cipher on
        // top. Doing it here rather than calling `encode` with an empty
        // payload is the whole point — `encode` would write `length: 0`.
        Ok(Self {
            key: key.clone(),
            reference,
            double_encrypt,
            header: encrypt_block(key, &header::encode(&plain)),
            payload_len,
            remaining: size,
            size,
            carry: [0u8; BLOCK_LEN],
            carry_len: 0,
        })
    }

    /// The enciphered 16-byte frame header. Write it once, before any body.
    pub fn header(&self) -> &[u8; HEADER_LEN] {
        &self.header
    }

    /// The payload length that header declared.
    pub fn payload_len(&self) -> u32 {
        self.payload_len
    }

    /// File bytes still owed to the frame.
    pub fn remaining(&self) -> u64 {
        self.remaining
    }

    /// Encipher the next `chunk` of file bytes and return the wire bytes for
    /// it.
    ///
    /// Returns fewer bytes than it was given whenever the chunk does not end
    /// on a cipher block: up to 15 bytes are held back until the next call or
    /// [`DownloadStream::finish`]. Feeding it one byte at a time and feeding
    /// it [`UPLOAD_SLICE`] at a time produce the same wire bytes.
    ///
    /// [`FileError::Overrun`] if the caller offers more than the header
    /// declared. The length is on the wire already, so writing the extra bytes
    /// would desynchronise the reader exactly the way a second data frame
    /// does — which is the bug this type exists to make impossible.
    pub fn body(&mut self, chunk: &[u8]) -> Result<Vec<u8>, FileError> {
        let n = chunk.len() as u64;
        if n > self.remaining {
            return Err(FileError::Overrun {
                extra: n - self.remaining,
            });
        }
        self.remaining -= n;
        let mut out = Vec::with_capacity(chunk.len() + BLOCK_LEN);
        let mut rest = chunk;
        if self.carry_len > 0 {
            let take = (BLOCK_LEN - self.carry_len).min(rest.len());
            self.carry[self.carry_len..self.carry_len + take].copy_from_slice(&rest[..take]);
            self.carry_len += take;
            rest = &rest[take..];
            if self.carry_len == BLOCK_LEN {
                let block = self.carry;
                self.carry_len = 0;
                out.extend_from_slice(&self.seal(&block)?);
            }
        }
        let whole = rest.len() - rest.len() % BLOCK_LEN;
        if whole > 0 {
            out.extend_from_slice(&self.seal(&rest[..whole])?);
        }
        // **Appended, not assigned.** A chunk that the carry swallowed whole
        // leaves `rest` empty, and writing `carry_len = tail.len()` there
        // throws away the bytes just accepted: fed one byte at a time, a
        // 15-byte file came out as a different frame from the same 15 bytes
        // fed at once. Either the branch above emptied the carry or it
        // consumed everything, so this cannot overflow the block.
        let tail = &rest[whole..];
        self.carry[self.carry_len..self.carry_len + tail.len()].copy_from_slice(tail);
        self.carry_len += tail.len();
        Ok(out)
    }

    /// Close the frame: the short final block, its padding, and nothing else.
    ///
    /// At most 16 bytes come back, and they are the frame's padding region
    /// either way: the declared length is the file's true size with the flag
    /// set and clear, so these bytes are never counted in it. What differs is
    /// what they *are*. Without `double_encrypt` they are §3.2's own fill,
    /// drawn from the `rand()` LCG seeded on the frame reference, so that what
    /// this sends is byte-identical to what the vendor sends. With it they are
    /// **zeros run through the file's cipher layer** — added to the plaintext
    /// before the layer, which is what makes the last short block of the file
    /// recoverable at all, since a reader can only undo the layer a whole block
    /// at a time.
    ///
    /// That is measured and not assumed: a flagged fetch of a 34-byte file from
    /// a stock vendor server, re-enciphered whole, is the 34 file bytes
    /// followed by exactly 14 zero bytes
    /// (`captures/414-double-truesize-probe.log`). The vendor pads the same way
    /// and puts the same block in the same place.
    ///
    /// [`FileError::Truncated`] if the file came up short. The header promised
    /// a length and the reader is counting to it, so there is no correct
    /// recovery inside the frame: the caller must close the link. Zero-filling
    /// the difference is worse than it looks — the shortfall can be gigabytes,
    /// and the client would silently store a file that is mostly zeros with no
    /// diagnostic anywhere.
    pub fn finish(mut self) -> Result<Vec<u8>, FileError> {
        if self.remaining > 0 {
            return Err(FileError::Truncated {
                got: self.size - self.remaining,
                want: self.size,
            });
        }
        if self.carry_len == 0 {
            // The payload landed on a block boundary, so §3.2 asks for no
            // padding at all and the frame is already complete — with the
            // cipher layer on as much as off, since the layer pads to the same
            // boundary and there is nothing left to pad.
            return Ok(Vec::new());
        }
        let pad = BLOCK_LEN - self.carry_len;
        if self.double_encrypt {
            // Zeros, before the layer. A client trims to the 413's size and so
            // never looks at them, and zeros are what `impl/kdxsrv` writes and
            // what the vendor was measured writing
            // (`captures/414-double-truesize-probe.log`).
            self.carry[self.carry_len..].fill(0);
        } else {
            self.carry[self.carry_len..].copy_from_slice(&lcg_pad(self.reference, pad));
        }
        let block = self.carry;
        self.seal(&block)
    }

    /// One or more whole plaintext blocks, enciphered for the wire.
    ///
    /// With `double_encrypt` the file bytes go through the cipher's *decrypt*
    /// direction first and the frame cipher on top — the layering §7.4
    /// describes, which [`Download::next_chunk`] undoes in the other order.
    /// The two cancel, because both layers use this link's one key, and the
    /// cancellation is deliberately **not** shortcut here: the day the layers
    /// take different keys, code that skipped the round trip is silently wrong
    /// and this is silently slow.
    ///
    /// Both `None` arms are unreachable — every caller passes whole blocks —
    /// and are refusals rather than `unwrap`s because "unreachable" is a claim
    /// about this file and not about the next edit of it.
    fn seal(&self, plain: &[u8]) -> Result<Vec<u8>, FileError> {
        let payload = if self.double_encrypt {
            ecb_decrypt(&self.key, plain).ok_or(FileError::Malformed(
                "a 414 body is enciphered a whole block at a time, and this is not one",
            ))?
        } else {
            plain.to_vec()
        };
        ecb_encrypt(&self.key, &payload).ok_or(FileError::Malformed(
            "a 414 body is enciphered a whole block at a time, and this is not one",
        ))
    }
}

/// A transfer link that has been opened, has sent its 412 and has read its
/// 413. The 414 loop is the caller's — see [`Download::next_chunk`].
///
/// The link is **single-use**: it carries one file and is then closed. Do not
/// issue a second 412 on it.
pub struct Download {
    pub conn: Conn,
    pub meta: DownloadReply,
    /// The frame reference the 413 arrived under, which every 414 of this
    /// transfer echoes (§4's reply rule, §7.4).
    pub reference: u32,
    double_encrypt: bool,
    done: u64,
}

impl fmt::Debug for Download {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Download")
            .field("name", &self.meta.name)
            .field("size", &self.meta.size)
            .field("done", &self.done)
            .field("reference", &self.reference)
            .field("double_encrypt", &self.double_encrypt)
            .finish()
    }
}

impl Download {
    /// Read **one** 414 frame and return its file bytes.
    ///
    /// Undoes the optional second cipher layer, trims the tail to
    /// `meta.size`, and returns `Ok(None)` at the end of the run — either on
    /// the zero-length 414 that terminates it (§7.4) or once `meta.size` bytes
    /// have been handed out, whichever comes first. The loop, the progress
    /// reporting, the sink and the cancellation all belong to the caller.
    ///
    /// The end-on-`size` case is what the Python's loop does, and it is why
    /// the terminating zero-length 414 is normally never read: a zero-byte
    /// file never enters the loop at all. Both are harmless because the socket
    /// is closed straight afterwards.
    ///
    /// With `double_encrypt`, the wire form is
    ///
    /// ```text
    /// wire      = frame_encrypt( D_transfer_key( pad16(chunk) ) )
    /// recovered = E_transfer_key( frame_decrypt(wire) )
    /// ```
    ///
    /// so recovery is an ECB **encrypt** under the transfer key, and only then
    /// is the tail trimmed. The order matters: the server pads the chunk to 16
    /// before applying the layer (`impl/kdxsrv/server.py::_send_download`), so
    /// trimming first would leave a partial block. Found with chosen
    /// plaintext — a file of 256 zero bytes comes back as one 16-byte block
    /// repeated, which is ECB with a constant input, and that block is
    /// `D_k(0…0)` for this session's transfer key.
    ///
    /// **What the flag costs a reader, now that the declared length is the
    /// file's true size** (see [`download_frame_len`]): a payload of `size`
    /// bytes is short of the layer's final block by `16 - size % 16` bytes.
    /// Those bytes are on the wire — they are the frame's §3.2 padding region,
    /// which under this flag is the file cipher's own last block — and
    /// [`Conn::read_frame`] reads them, deciphers them and then drops them,
    /// because §3.1 says a payload ends at the declared length. So a file whose
    /// size *is* a whole number of blocks decodes here, and one whose size is
    /// not cannot: the last `size % 16` file bytes are inside a cipher block
    /// this end no longer holds. Refused rather than half-recovered, because
    /// handing back a block that could not be undone is silent corruption of
    /// the end of every such file.
    ///
    /// Reading the vendor's shape at *every* size needs a frame reader that
    /// keeps the padding. That reader now exists —
    /// [`Conn::read_frame_streaming_padded`] — and [`Download::stream_to`] is
    /// the method built on it, so **a client that wants the vendor's shape at
    /// any size should use `stream_to`**, which also happens to be the one
    /// that does not hold the file. This method is left as it is rather than
    /// rebuilt on the padded reader: it answers with a `Vec`, so it can only
    /// serve a caller that wants the whole payload resident, and that caller
    /// is better served by `stream_to` for a different reason as well.
    /// Measured with a stock vendor server:
    /// `captures/414-double-truesize-probe.log`, a 34-byte file whose 414
    /// declares 34 and whose 48 wire bytes re-encipher to the file and 14
    /// zeros. A peer that declares the **padded** length instead sends a whole
    /// number of blocks and reads correctly here; `impl/kdxsrv` does that
    /// today, and this port's own server did until the vendor was measured.
    ///
    /// A server sending more bytes than the 413 promised is trimmed rather
    /// than trusted; one sending fewer ends the run with
    /// [`Download::complete`] false.
    ///
    /// **One frame is the normal case, however large the file.** §7.4 is
    /// `CONFIRMED` that a 414 is never chunked, so a 5,000,003-byte file
    /// arrives as one 5,000,003-byte frame and this returns it in one call.
    /// The loop is kept because the rule is about what a *server* may send and
    /// not about what a client may read: a chunked run still decodes, ends on
    /// the size, and costs nothing to accept. What must **not** be inherited
    /// here is the message payload cap — see [`download_payload_cap`], which
    /// [`start_download`] sets on the link, and [`FileError::Oversized`],
    /// which is what a frame claiming more than the 413 announced becomes.
    pub fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, FileError> {
        if self.done >= self.meta.size {
            return Ok(None);
        }
        let (hdr, payload) =
            read_expecting(&mut self.conn, op::DOWNLOAD_D).map_err(|e| self.oversized(e))?;
        if hdr.field0 != self.reference {
            return Err(FileError::WrongReference {
                expected: self.reference,
                got: hdr.field0,
            });
        }
        if payload.is_empty() {
            // The terminator. `complete()` is what says whether it arrived
            // where it should have.
            return Ok(None);
        }
        // The header's length and the payload the frame layer handed over are
        // the same number or this frame is not readable. `Conn::read_frame`
        // makes them the same — it reads `round16(length)` bytes and trims to
        // `length` — so this cannot fire through it today; it stays because
        // the alternative is picking one of two numbers that disagree, and
        // both choices are wrong. Believing the header over a shorter body
        // walks the file counter past the end of the frame; believing the body
        // over the header hides a peer that contradicts itself, and a data run
        // cannot be resynchronised past either (§3.1, §7.4).
        if payload.len() as u64 != u64::from(hdr.length) {
            return Err(FileError::Malformed(
                "a 414's declared length and the payload its frame carried disagree, and a data \
                 run cannot be resynchronised past that (§3.1)",
            ));
        }
        let mut chunk = if self.double_encrypt {
            // Whole blocks only. Under the vendor's true-size declaration a
            // ragged payload is not a broken peer — it is the last block of
            // the file's own cipher layer, half of it in the frame padding
            // this reader never sees. See this method's doc comment; it is
            // refused rather than truncated into looking right.
            ecb_encrypt(self.conn.key(), &payload).ok_or(FileError::Malformed(
                "a double-encrypted 414 whose declared length is the file's true size leaves the \
                 last block of the file's cipher layer in the frame padding, and a payload \
                 trimmed to that length is not a whole number of 16-byte blocks - use \
                 Download::stream_to, which reads the padding and undoes the layer as it \
                 streams (§7.4)",
            ))?
        } else {
            payload
        };
        // Computed in u64 and clamped before it is narrowed: `size - done`
        // cannot underflow here (the guard above), and a peer sending more
        // than it promised must be trimmed rather than believed.
        let remaining = self.meta.size - self.done;
        if (chunk.len() as u64) > remaining {
            chunk.truncate(remaining as usize);
        }
        self.done += chunk.len() as u64;
        Ok(Some(chunk))
    }

    /// The whole download, poured into `sink`, holding **one 64 KiB buffer**
    /// however large the file is (§7.4).
    ///
    /// [`Download::next_chunk`] answers with a `Vec`, and §7.4 is `CONFIRMED`
    /// that a 414 is never chunked, so "one chunk" and "the whole file" are the
    /// same thing: fetching a 3 GB file through `next_chunk` means holding 3 GB.
    /// Measured before this existed — `kdx files get` of a 1 GiB file peaked at
    /// 1,075,511,296 bytes of RSS, and the same fetch through this method peaks
    /// at about 1.7 MB and is *faster*, because the file is never copied.
    ///
    /// What it does that a bare [`Conn::read_frame_to`] would not:
    ///
    /// * **Checks the frame before a byte reaches `sink`.** The message type
    ///   and field0 are read off the header, so a 414 under somebody else's
    ///   reference never lands in the caller's file (§7.4, §4's reply rule).
    /// * **Steps over a type-1 `0/0`.** §7.10's success acknowledgement can
    ///   arrive ahead of the data and is not a failure; a type-1 that *is* a
    ///   failure becomes [`FileError::Refused`], the same as in `next_chunk`.
    ///   Its payload is drained into a fixed 32-byte buffer — a vendor error is
    ///   24 bytes and an ack 8 — and never into the sink.
    /// * **Undoes the second cipher layer as it streams.** See below.
    /// * **Trims to the size the 413 promised**, so a server sending more than
    ///   it announced writes no more than it announced.
    ///
    /// **`double_encrypt` streams too, and it is the reason
    /// [`Conn::read_frame_streaming_padded`] exists.** The layer is ECB, so a
    /// block can be undone alone and the whole payload never has to be
    /// resident; what a naive stream cannot do is reach the layer's *final*
    /// block, which under the vendor's true-size declaration lies half past the
    /// declared length, inside the frame's §3.2 padding. The padded reader
    /// hands that region over, all `round16(size)` bytes are ECB-**encrypted**
    /// as they pass, and the trim to `meta.size` at the end is what drops the
    /// zero fill. That closes a real hole: before it, this client could not
    /// finish an encrypted download from a stock vendor server of *any* file
    /// whose size is not a multiple of 16.
    ///
    /// A block that a socket read split is carried across calls rather than
    /// assumed away, because "the reader always returns whole blocks" is a
    /// claim about `conn.rs` today and not about its next edit.
    ///
    /// [`Download::complete`] still says whether the run ended where it should
    /// have; a short run is not an error here, for the reason
    /// [`FileError::Truncated`] gives.
    pub fn stream_to<W: Write + ?Sized>(&mut self, sink: &mut W) -> Result<(), FileError> {
        // Cloned once per download, and only when it is going to be used: the
        // frame body borrows the connection for as long as it lives, so the
        // key cannot be read off it while the bytes it protects are moving.
        // ~4 KB, against a file measured in gigabytes.
        let ek = self.double_encrypt.then(|| self.conn.key().clone());
        let mut buf = vec![0u8; STREAM_SLICE];
        // Carried between `read_chunk` calls under `double_encrypt` only: a
        // socket read stops where it likes and ECB does not.
        let mut carry = [0u8; BLOCK_LEN];
        let mut carry_len = 0usize;

        while self.done < self.meta.size {
            let mut body = if self.double_encrypt {
                self.conn.read_frame_streaming_padded()
            } else {
                self.conn.read_frame_streaming()
            }
            .map_err(|e| as_oversized(FileError::Conn(e)))?;
            let hdr = *body.header();

            if hdr.msgtype == crate::messages::op::ERROR {
                // Drained, not sunk, and drained *completely*: a body left
                // half-read poisons the connection (see [`FrameBody`]), and a
                // 0/0 ack is the one frame here that the run is expected to
                // carry on past. Eight bytes is §7.10's ack and twenty-four is
                // what a vendor error measures; the fixed buffer keeps the
                // first thirty-two, which is every type-1 either end has ever
                // sent, and reads any surplus to the floor rather than
                // believing a length that says a type-1 is longer than that.
                let mut err = [0u8; 32];
                let mut got = 0usize;
                loop {
                    let n = if got < err.len() {
                        body.read_chunk(&mut err[got..])?
                    } else {
                        body.read_chunk(&mut buf)?
                    };
                    if n == 0 {
                        break;
                    }
                    got += n;
                }
                let got = got.min(err.len());
                match parse_error(&err[..got]) {
                    Some(e) if !e.failed() => continue,
                    Some(e) => return Err(FileError::Refused(e)),
                    None => {
                        return Err(FileError::Malformed(
                            "a type-1 error is eight bytes - major, minor and the opcode \
                             answered (§7.10) - and this one is shorter",
                        ))
                    }
                }
            }
            if hdr.msgtype != op::DOWNLOAD_D {
                return Err(FileError::Unexpected {
                    expected: op::DOWNLOAD_D,
                    got: hdr.msgtype,
                });
            }
            if hdr.field0 != self.reference {
                return Err(FileError::WrongReference {
                    expected: self.reference,
                    got: hdr.field0,
                });
            }
            if hdr.length == 0 {
                // The terminator (§7.4). `complete()` judges it.
                return Ok(());
            }

            loop {
                let n = body.read_chunk(&mut buf)?;
                if n == 0 {
                    break;
                }
                let Some(ek) = ek.as_ref() else {
                    emit(sink, &mut self.done, self.meta.size, &buf[..n])?;
                    continue;
                };
                let mut pos = 0;
                if carry_len > 0 {
                    let take = (BLOCK_LEN - carry_len).min(n);
                    carry[carry_len..carry_len + take].copy_from_slice(&buf[..take]);
                    carry_len += take;
                    pos = take;
                    if carry_len == BLOCK_LEN {
                        let plain = encrypt_block(ek, &carry);
                        emit(sink, &mut self.done, self.meta.size, &plain)?;
                        carry_len = 0;
                    }
                }
                let rest = &mut buf[pos..n];
                let whole = rest.len() - rest.len() % BLOCK_LEN;
                for block in rest[..whole].chunks_exact_mut(BLOCK_LEN) {
                    let plain = encrypt_block(ek, block);
                    block.copy_from_slice(&plain);
                }
                emit(sink, &mut self.done, self.meta.size, &rest[..whole])?;
                if whole < rest.len() {
                    carry_len = rest.len() - whole;
                    carry[..carry_len].copy_from_slice(&rest[whole..]);
                }
            }
        }
        Ok(())
    }

    /// Say what a refused frame length means **here**.
    ///
    /// [`Conn`] refuses an over-long frame before it sizes an allocation from
    /// it, which is the check that matters, but it can only say "the peer
    /// claimed more than the limit". On a transfer link that limit is the file
    /// itself, and the sentence a reader needs is §7.4's — so the generic
    /// refusal is re-said in the terms of this exchange and every other error
    /// is passed through untouched.
    fn oversized(&self, e: FileError) -> FileError {
        as_oversized(e)
    }

    /// File bytes handed out so far.
    pub fn done(&self) -> u64 {
        self.done
    }

    /// Whether `done() == meta.size`.
    ///
    /// False after the run has ended means the server stopped early, which the
    /// Python reports not at all: its loop breaks on anything that is not a
    /// non-empty 414 and then returns the short file silently. A caller that
    /// wants the difference raises [`FileError::Truncated`] from here.
    pub fn complete(&self) -> bool {
        self.done == self.meta.size
    }
}

/// Open a transfer link, send the 412 and read the 413 (§7.4).
///
/// `transfer_master` is the **first 32 bytes of the Server Info (105)
/// payload** and not the login key: `SHA1(password)[0:16] ‖ 16 random session
/// bytes`, freshly generated by the server per login. `user_id` is this
/// session's own id, the `u64be` at 105 `+0x20`, which the opener carries as a
/// `u32be` at offset 37. Both come off a [`Conn`] that has read a 105 —
/// [`Conn::transfer_master`] and [`Conn::transfer_user_id`].
///
/// A hard-coded user id of 1 is the classic failure and is why
/// [`Conn::connect_transfer`] refuses 0 loudly: every transfer ever tested was
/// made by the first session on a fresh server, and any later session sends
/// its own id — 3, 5, 7 — and is refused with accept subtype `0x01`, which
/// reads exactly like a wrong key. The symptom on a busy public server is that
/// downloads never work, because a guest is never user 1.
///
/// The path is built **before** the socket is opened, so a name too long for
/// its length byte costs no connection.
pub fn start_download<S: AsRef<str>>(
    host: &str,
    port: u16,
    transfer_master: &[u8; MASTER_LEN],
    user_id: u32,
    path: &[S],
    double_encrypt: bool,
) -> Result<Download, FileError> {
    let request = build_download_request(path, double_encrypt)?;
    let mut conn = Conn::connect_transfer(host, port, transfer_master, user_id)?;
    // Nothing but the 413 may arrive before the size is known, and a 413 is at
    // most `0x4c + 255 + 255` bytes because both its string lengths are `u8`
    // (§7.4). Until this exchange has agreed on a size there is no reason to
    // let a peer size a 64 MiB allocation, so the link starts at the control
    // floor and is opened to the file below.
    conn.set_max_payload(TRANSFER_CONTROL_FLOOR);
    conn.send_message(op::DOWNLOAD, &request)?;
    let (hdr, payload) = read_expecting(&mut conn, op::DOWNLOAD_R)?;
    let meta = parse_download_reply(&payload).ok_or(FileError::Malformed(
        "a 413 is a 0x4c-byte header and two declared strings (§7.4), and this payload is \
         shorter than the lengths it declares",
    ))?;
    // §7.4: **the payload cap does not apply in the data direction.** The whole
    // file comes in one 414 however large it is, so a cap sized for control
    // messages refuses the vendor's own shape — and a link with no cap at all
    // lets a peer's `u32` size a `Vec`. The bound is the size this 413 just
    // announced, which is the number both ends have already agreed on, widened
    // by one cipher block under the flag for a peer that declares the padded
    // length (`download_payload_cap`).
    conn.set_max_payload(download_payload_cap(meta.size, double_encrypt));
    Ok(Download {
        conn,
        meta,
        reference: hdr.field0,
        double_encrypt,
        done: 0,
    })
}

/// Read one frame from a transfer link and insist it is the type this step of
/// the exchange expects.
///
/// A type-1 that *failed* becomes [`FileError::Refused`] rather than "expected
/// 413, got 1": the server has said why in a form it already knows how to
/// name, and throwing that away sends the reader off to debug our framing when
/// the answer was in the frame (§7.10). A type-1 that did **not** fail is the
/// 0/0 ack every request receives, and is stepped over.
/// [`Download::oversized`] as a plain function, because a streamed read holds
/// the connection borrowed and so cannot also borrow `self` to re-say its
/// error. It never needed `self`: the rewrite is a `match` on the error alone.
fn as_oversized(e: FileError) -> FileError {
    match e {
        FileError::Conn(ConnError::FrameTooLarge { length, max }) => {
            FileError::Oversized { length, cap: max }
        }
        other => other,
    }
}

/// Write file bytes to a download's sink, trimmed to what the 413 promised.
///
/// The trim is the same rule [`Download::next_chunk`] applies and for the same
/// reason: a peer sending more than it announced is trimmed rather than
/// believed, so no server can make a client write a file bigger than the one it
/// agreed to fetch (§7.4). A sink failure — a full disk — surfaces as
/// [`ConnError::Io`], which is how [`Conn::read_frame_to`] reports the same
/// thing.
fn emit<W: Write + ?Sized>(
    sink: &mut W,
    done: &mut u64,
    size: u64,
    bytes: &[u8],
) -> Result<(), FileError> {
    if *done >= size {
        return Ok(());
    }
    let room = size - *done;
    let take = if bytes.len() as u64 > room {
        room as usize
    } else {
        bytes.len()
    };
    sink.write_all(&bytes[..take])
        .map_err(|e| FileError::Conn(ConnError::Io(e)))?;
    *done += take as u64;
    Ok(())
}

fn read_expecting(conn: &mut Conn, expected: u32) -> Result<(Header, Vec<u8>), FileError> {
    loop {
        let (hdr, payload) = conn.read_frame()?;
        if hdr.msgtype == crate::messages::op::ERROR {
            match parse_error(&payload) {
                // 0/0 is the success ack EVERY request receives (§7.10), so a
                // type-1 arriving is not the same as the request failing.
                // Reading the ever-present ack as an error concludes the
                // opposite of the truth, which this tree has done before - and
                // this function did it again until a review caught it. Step
                // over an ack and keep waiting for the frame we asked for.
                Some(e) if !e.failed() => continue,
                Some(e) => return Err(FileError::Refused(e)),
                None => {
                    return Err(FileError::Malformed(
                        "a type-1 error is eight bytes - major, minor and the opcode answered \
                         (§7.10) - and this one is shorter",
                    ))
                }
            }
        }
        if hdr.msgtype != expected {
            return Err(FileError::Unexpected {
                expected,
                got: hdr.msgtype,
            });
        }
        return Ok((hdr, payload));
    }
}

// --- 415 / 416 / 417 / 418 upload (§7.4) -----------------------------------

/// Everything a 415 header and its four strings carry (§7.4).
#[derive(Debug, Clone)]
pub struct UploadRequest<'a> {
    /// Destination **folder** path (§7.3); empty is the root.
    pub dest: &'a [&'a str],
    pub filename: &'a str,
    /// Defaults to [`DEFAULT_MIME`].
    pub mime: &'a str,
    /// Mac file type; may be empty.
    pub ftype: &'a str,
    /// Mac creator; may be empty.
    pub creator: &'a str,
    pub size: u64,
    /// A KDX timestamp — milliseconds since 1900-01-01 UTC (§6.3).
    pub created: u64,
    pub modified: u64,
}

impl<'a> UploadRequest<'a> {
    /// `dest`/`filename`/`size`, [`DEFAULT_MIME`], no Mac type or creator, and
    /// **both timestamps set to now**.
    ///
    /// Now, and not the Python's default. `impl/kdx`'s `build_upload_request`
    /// carries `created=modified=0x000003a251fd7b80`, which decodes to
    /// 2026-08-14 11:19:12 UTC — the instant the capture was taken — and
    /// `client.upload` never overrides it, so every file the Python client
    /// uploads is stamped with that moment on the server. This is a deliberate
    /// divergence: it changes bytes, but only bytes the client is free to
    /// choose, and a caller with the file's real times should pass them.
    pub fn new(dest: &'a [&'a str], filename: &'a str, size: u64) -> Self {
        let now = kdx_now();
        Self {
            dest,
            filename,
            mime: DEFAULT_MIME,
            ftype: "",
            creator: "",
            size,
            created: now,
            modified: now,
        }
    }
}

/// The 415 Upload File payload: a `0x4c` header, four strings, then the
/// destination §7.3 path.
///
/// | `+0x00` | `u64be` | file size — see below |
/// | `+0x18` | `u64be` | created |
/// | `+0x20` | `u64be` | modified |
/// | `+0x30` | `u32be` | 1 |
/// | `+0x46` | `u16be` | byte length of the **trailing path block** |
/// | `+0x48` | `u8` | filename length |
/// | `+0x49` | `u8` | mime length |
/// | `+0x4a` | `u8` | Mac type length, may be 0 |
/// | `+0x4b` | `u8` | Mac creator length, may be 0 |
/// | `+0x4c` | | filename, mime, type, creator, **then** the path |
///
/// The four strings come first and the path block is **last**; its length is
/// declared at `+0x46` and is not derived from the payload's end. Offsets
/// `+0x18`, `+0x20` and `+0x30` are identical to a 413's: the two messages are
/// the same struct read in opposite directions.
///
/// **The size is written as a `u64be` at `+0x00`.** protocol.md §7.4 documents
/// a `u32be` at `+0x04`, and for any value under 2^32 the two are
/// byte-identical — the header is zero-filled, so `u64be(size)` at `+0x00` and
/// `u32be(size)` at `+0x04` produce the same eight bytes, which keeps this
/// byte-exact against the Python and against every capture. The wide reading
/// is an **inference and not `CONFIRMED`**: 413's size is a confirmed `u64be`
/// at `+0x00`, this header is otherwise offset-for-offset identical to it, and
/// the same "a zero high dword made two readings look alike" mistake has
/// already been found twice in this area (§6.3's listing size, and the
/// Python's own 413 parser). It has not been separated experimentally because
/// no test file exceeded 4 GiB. Writing it wide costs nothing and makes the
/// >4 GiB case correct instead of silently truncated.
pub fn build_upload_request(req: &UploadRequest<'_>) -> Result<Vec<u8>, PathError> {
    // The block's length goes in the header at +0x46 and the strings are
    // written before it, so it is measured and range-checked first.
    let path_len = path_block_len(req.dest);
    if path_len > PATH_BLOCK_MAX {
        return Err(PathError::PathBlockTooLong(path_len));
    }
    let strings = [
        ("filename", wire(req.filename)),
        ("mime type", wire(req.mime)),
        ("Mac file type", wire(req.ftype)),
        ("Mac creator", wire(req.creator)),
    ];
    for (what, b) in &strings {
        // Each has a u8 length byte at +0x48..+0x4b. `as u8` here would
        // produce a header that disagrees with its own payload, which is
        // exactly the shape the original server kills a connection over.
        if b.len() > PATH_COMPONENT_MAX {
            return Err(PathError::StringTooLong {
                what,
                len: b.len(),
            });
        }
    }
    let path = build_path(req.dest)?;
    debug_assert_eq!(path.len(), path_len, "path_block_len must match build_path");

    let mut head = vec![0u8; UPLOAD_HEADER_LEN];
    head[0x00..0x08].copy_from_slice(&req.size.to_be_bytes());
    head[0x18..0x20].copy_from_slice(&req.created.to_be_bytes());
    head[0x20..0x28].copy_from_slice(&req.modified.to_be_bytes());
    head[0x30..0x34].copy_from_slice(&KIND_FILE.to_be_bytes());
    // Range-checked above, so neither of these narrowings truncates.
    head[0x46..0x48].copy_from_slice(&(path_len as u16).to_be_bytes());
    for (i, (_, b)) in strings.iter().enumerate() {
        head[0x48 + i] = b.len() as u8;
    }
    for (_, b) in &strings {
        head.extend_from_slice(b);
    }
    head.extend_from_slice(&path);
    Ok(head)
}

/// The 415 Upload File payload as a **server** reads it (§7.4).
///
/// The mirror of [`build_upload_request`], and it has to walk rather than
/// index: the four strings sit between the fixed header and the destination
/// path, each with its own `u8` length, so the path block does not begin at a
/// constant offset. [`UploadHeader::path_at`] is where that walk ended.
///
/// # The path is handed back twice, and only one of them may touch a disk
///
/// [`UploadHeader::dest`] is the lenient decode, for a log line, exactly as
/// [`DownloadRequest::path`] is: [`parse_path`] falls back to latin-1 per byte
/// and never fails, so a component of `\xE9` becomes `"é"` — a *different*
/// name on disk from the one the peer asked for. A server resolves
/// `payload[path_at..path_at + path_len]` through its own strict decode
/// (`kdx-server`'s `files_srv::request_path`) and uses these components for
/// nothing else.
///
/// # What is not checked here
///
/// [`UploadHeader::filename`] is a name off the wire and this parser does not
/// judge it. `.`, `..`, a path separator, a leading dot and an over-long
/// component are all `check_component`'s to refuse, in the one place that rule
/// lives; a second copy of it here is a second place for it to be wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadHeader {
    /// The file's **total** size, `u64be` at `+0x00` — not the size of what is
    /// about to arrive. A resumed upload sends `size - resume` bytes and still
    /// declares `size` here, which is what makes the completed length
    /// checkable at the end.
    ///
    /// Read wide for [`build_upload_request`]'s reason: §7.4 documents a
    /// `u32be` at `+0x04`, the header is zero-filled, and the two readings are
    /// byte-identical below 2^32.
    ///
    /// **Attacker-controlled and about to size a disk write.** Nothing may be
    /// allocated from it.
    pub size: u64,
    /// `u64be` at `+0x18` — milliseconds since 1900-01-01 UTC (§6.3).
    pub created: u64,
    /// `u64be` at `+0x20`.
    pub modified: u64,
    /// `u32be` at `+0x30`, [`KIND_FILE`] in every 415 seen. Kept rather than
    /// asserted: §7.4 records the value and not a rule that a server checks it.
    pub kind_word: u32,
    /// The name the file is to be stored under, from `+0x4c`.
    pub filename: String,
    /// The mime type the client guessed; [`DEFAULT_MIME`] when it did not.
    pub mime: String,
    /// Mac file type; may be empty.
    pub ftype: String,
    /// Mac creator; may be empty.
    pub creator: String,
    /// Where the destination path block starts in the payload — after the
    /// header and the four strings.
    pub path_at: usize,
    /// Its declared byte length, the `u16be` at `+0x46`.
    pub path_len: usize,
    /// The destination **folder**, decoded leniently. See the type's docs.
    pub dest: ParsedPath,
}

/// Read a 415 payload, or `None` if it is not one.
///
/// `None` covers a payload shorter than the `0x4c` header, four string lengths
/// that run past its end, and a declared path block that does the same. **It
/// means answer nothing at all**, as it does for [`parse_download_request`]:
/// §7.4 is `CONFIRMED` that the vendor silently drops a transfer request
/// without its fixed header, so a caller must not turn this into an error
/// frame.
///
/// Nothing is indexed and nothing is allocated from a declared length: every
/// slice is taken with `get`, every offset is added with `checked_add`, and the
/// only allocations are the four strings, each bounded by a `u8`.
pub fn parse_upload_request(payload: &[u8]) -> Option<UploadHeader> {
    if payload.len() < UPLOAD_HEADER_LEN {
        return None;
    }
    let size = be64(payload, 0x00)?;
    let created = be64(payload, 0x18)?;
    let modified = be64(payload, 0x20)?;
    let kind_word = be32(payload, UPLOAD_KIND_OFF)?;
    let path_len = be16(payload, UPLOAD_PATH_LEN_OFF)? as usize;

    // Four `u8` lengths, then the four strings in the same order, then the
    // path. The walk is what finds the block; the declared length is what ends
    // it.
    let mut at = UPLOAD_HEADER_LEN;
    let mut strings: [String; 4] = Default::default();
    for (i, slot) in strings.iter_mut().enumerate() {
        let n = *payload.get(UPLOAD_STRING_LENS + i)? as usize;
        let end = at.checked_add(n)?;
        *slot = text(payload.get(at..end)?);
        at = end;
    }
    let path_at = at;
    let block = payload.get(path_at..path_at.checked_add(path_len)?)?;
    let [filename, mime, ftype, creator] = strings;
    Some(UploadHeader {
        size,
        created,
        modified,
        kind_word,
        filename,
        mime,
        ftype,
        creator,
        path_at,
        path_len,
        dest: parse_path(block),
    })
}

/// The largest 417 this link will accept, given how much of the file is still
/// owed (§7.4).
///
/// [`download_payload_cap`] the other way round, and it does the same two jobs:
/// it is what [`Conn::set_max_payload`] is told, so a peer that declares more
/// than the file it announced is refused at the header — and because a 417 is
/// read straight to disk, that cap is also the only thing standing between a
/// declared size and an unbounded write. A client that says "20 bytes" and then
/// streams gigabytes is stopped by the first frame header, before a byte of its
/// body is read.
///
/// **No `round16` here, unlike the download side.** That allowance exists
/// because a *sender* may declare the padded length of a double-encrypted 414;
/// nothing in §7.4 double-encrypts an upload, and the §3.2 padding of a 417 is
/// past the declared length rather than inside it, so a peer with a whole file
/// to send has no reason to declare more than it holds.
///
/// Saturates at [`FRAME_PAYLOAD_MAX`] — a file at or above 4 GiB cannot be
/// declared in one frame at all (§3.1) — and never falls below
/// [`TRANSFER_CONTROL_FLOOR`], so the terminator and any type-1 still fit.
///
/// [`Conn::set_max_payload`]: crate::conn::Conn::set_max_payload
pub fn upload_payload_cap(remaining: u64) -> u32 {
    u32::try_from(remaining)
        .unwrap_or(u32::MAX)
        .max(TRANSFER_CONTROL_FLOOR)
}

/// The 416 resume point: how many bytes of this file the server already holds
/// (§7.4).
///
/// | `+0x00` | `u64be` | the resume point — see below |
/// | `+0x08` | 8 | `FF`×8, the same "whole range" marker 412 carries |
/// | `+0x10` | 8 | zero |
///
/// **`[8..16]` is not the offset**, though this parser's ancestor read it as
/// one. Those bytes stay `0xFF..FF` even while the server is holding a partial
/// file. Verified by interrupting a 200000-byte upload mid-frame and asking
/// again: the reply was `00000000 00018000 ffffffff ffffffff 00000000
/// 00000000`, and sending 417 from 98304 completed the file byte for byte.
///
/// Read as a `u64be` at `+0x00` where §7.4 documents a `u32be` at `+0x04`, for
/// the reason [`build_upload_request`] gives: the two are identical for every
/// value under 2^32, including the live example above, and the wide reading is
/// the one that does not silently truncate. An inference, not `CONFIRMED`.
///
/// `None` for a payload under 24 bytes. **Clamp what comes back to the size of
/// the file being sent** before it indexes anything: an unclamped offset is a
/// slice start past the end, which panics in Rust and silently uploads nothing
/// in Python. [`start_upload`] does the clamping, so [`Upload::offset`] is
/// always valid.
pub fn parse_upload_ready(payload: &[u8]) -> Option<u64> {
    if payload.len() < UPLOAD_READY_LEN {
        return None;
    }
    be64(payload, 0x00)
}

/// The 416 encode side, for `kdx-server` (§7.4).
pub fn build_upload_ready(offset: u64) -> [u8; UPLOAD_READY_LEN] {
    let mut body = [0u8; UPLOAD_READY_LEN];
    body[0x00..0x08].copy_from_slice(&offset.to_be_bytes());
    body[0x08..0x10].copy_from_slice(&DOWNLOAD_WHOLE_FILE);
    body
}

/// A transfer link that has sent its 415 and read its 416.
///
/// The data frame is the caller's, because §7.4 is `CONFIRMED` that the whole
/// remaining file goes in **one** 417 however large it is — 32 KB in one frame
/// succeeds, the same 32 KB in two frames fails, and 8 KB in two fails as
/// well, so it is the frame *count* and not any byte limit. The server reads
/// the payload as a raw stream, so a second non-empty 417 is parsed as a
/// framed message over that stream and kills the connection. The slicing
/// happens at the socket:
///
/// ```no_run
/// # use kdx_net::files::{op, Upload, UPLOAD_SLICE};
/// # fn go(up: &mut Upload, body: &[u8]) -> Result<(), kdx_net::conn::ConnError> {
/// let frame = up.conn.encode_message(op::UPLOAD_D, body);
/// for part in frame.chunks(UPLOAD_SLICE) {
///     up.conn.write_all(part)?;
/// }
/// # Ok(())
/// # }
/// ```
///
/// Like a [`Download`], the link is **single-use**.
pub struct Upload {
    pub conn: Conn,
    /// The 416 resume point, already clamped to the file size.
    pub offset: u64,
    /// The frame reference the 416 arrived under (§4's reply rule).
    pub reference: u32,
}

impl fmt::Debug for Upload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Upload")
            .field("offset", &self.offset)
            .field("reference", &self.reference)
            .finish()
    }
}

impl Upload {
    /// Send the terminating **zero-length 417** and read the 418 (§7.4).
    ///
    /// A length-0 417 is what ends the file; the server answers with a
    /// length-0 418 and the transfer is done.
    pub fn finish(&mut self) -> Result<(), FileError> {
        self.conn.send_message(op::UPLOAD_D, &[])?;
        read_expecting(&mut self.conn, op::UPLOAD_C)?;
        Ok(())
    }
}

/// Open a transfer link, send the 415 and read the 416 (§7.4).
///
/// The returned [`Upload::offset`] is the server's resume point clamped to
/// `req.size`, so the caller can slice from it without checking: an upload
/// that was interrupted continues from where it stopped instead of starting
/// over, which is the one direction that resumes — see
/// [`build_download_request`] for why the other does not.
///
/// See [`start_download`] for what `transfer_master` and `user_id` are and
/// where they come from.
pub fn start_upload(
    host: &str,
    port: u16,
    transfer_master: &[u8; MASTER_LEN],
    user_id: u32,
    req: &UploadRequest<'_>,
) -> Result<Upload, FileError> {
    let request = build_upload_request(req)?;
    let mut conn = Conn::connect_transfer(host, port, transfer_master, user_id)?;
    conn.send_message(op::UPLOAD, &request)?;
    let (hdr, payload) = read_expecting(&mut conn, op::UPLOAD_R)?;
    let offset = parse_upload_ready(&payload).ok_or(FileError::Malformed(
        "a 416 is 24 bytes (§7.4) and this payload is shorter",
    ))?;
    Ok(Upload {
        conn,
        // Clamped here so that `offset` can never index past the end of the
        // caller's buffer. The Python clamps at the call site; this is the one
        // place it is defensive where the Rust must not be less so.
        offset: offset.min(req.size),
        reference: hdr.field0,
    })
}

// --- tests -----------------------------------------------------------------
//
// The byte vectors are the Python's, produced by running `impl/kdx.messages`
// directly. `impl/kdx` is checked against the vendor's own binaries in both
// directions, so agreeing with it is not agreeing with ourselves. The
// capture-backed tests read the vendor's own bytes, which this repository does
// not redistribute: they print SKIP and pass when the file is absent, as
// `kdx-proto/tests/capture.rs` does.

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::{TcpListener, TcpStream};

    use kdx_proto::cipher::{decrypt_block, ecb_decrypt, ExpandedKey};
    use kdx_proto::frame;
    use kdx_proto::keyderive::master_key;
    use kdx_proto::keysched::expand;

    use crate::messages::KDX_EPOCH_TO_UNIX_MS;

    fn hexs(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// 420 Launch File, byte for byte against `impl/kdx/messages.py`.
    ///
    /// The three vectors were printed by `build_launch_file` in the Python, so
    /// agreeing with them is agreeing with the implementation that has been
    /// checked in both directions against the vendor's binaries — not with
    /// ourselves.
    #[test]
    fn a_420_is_eight_zeroes_and_the_full_path() {
        for (path, want) in [
            (vec!["a"], "0000000000000000000100000161"),
            (
                vec!["Public", "tools", "run.sh"],
                "000000000000000000030000065075626c6963000005746f6f6c7300000672756e2e7368",
            ),
            // UTF-8, where the length counts BYTES and not characters: `ünï` is
            // three characters and five bytes.
            (vec!["ünï"], "00000000000000000001000005c3bc6ec3af"),
        ] {
            let body = build_launch_file(&path).expect("a path");
            assert_eq!(hexs(&body), want, "{path:?}");
            // The header is zero and the path starts right after it — the
            // **full** path, which is what §7.11 corrected itself about.
            assert_eq!(&body[..LAUNCH_FILE_HEAD], &[0u8; LAUNCH_FILE_HEAD]);
            let read: Vec<String> = path.iter().map(|s| s.to_string()).collect();
            assert_eq!(parse_launch_file(&body), Some(read));
        }
    }

    /// An empty path is refused rather than sent as "the server root".
    #[test]
    fn a_420_with_nothing_to_run_is_refused() {
        let empty: [&str; 0] = [];
        let err = build_launch_file(&empty).expect_err("nothing to run");
        assert!(matches!(err, PathError::EmptyPath { .. }), "{err:?}");
        // And the message says which command and why, since this one reaches a
        // status line.
        let said = err.to_string();
        assert!(said.contains("420"), "{said}");
        assert!(said.contains("server root"), "{said}");
        // A body too short to hold even the header reads as nothing.
        assert_eq!(parse_launch_file(&[0u8; 4]), None);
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

    /// The capture's timestamp for `hello.txt`, which both real-401 record 3
    /// and real-413 carry.
    const HELLO_TIME: u64 = 0x0000_03a2_6c7b_0d88;

    // -- §7.3 paths ---------------------------------------------------------

    #[test]
    fn path_encoding_matches_the_python() {
        let none: [&str; 0] = [];
        assert_eq!(hexs(&build_path(&none).expect("the root")), "0000");
        assert_eq!(
            hexs(&build_path(&["Uploads [UL]"]).expect("one component")),
            "000100000c55706c6f616473205b554c5d"
        );
        // The two-component case is the one that separates "0000 per block"
        // from "0000 per component" - the reading the Python's own docstring
        // gets wrong while its code gets it right.
        assert_eq!(
            hexs(&build_path(&["Uploads [UL]", "hello.txt"]).expect("two components")),
            "000200000c55706c6f616473205b554c5d00000968656c6c6f2e747874"
        );
        // A String is a component too, and the length measured is the block's.
        let owned = vec![String::from("Uploads [UL]")];
        assert_eq!(build_path(&owned).expect("owned").len(), 17);
        for case in [&none[..], &["Uploads [UL]"][..], &["a", "b", "c"][..]] {
            assert_eq!(path_block_len(case), build_path(case).expect("built").len());
        }
    }

    #[test]
    fn path_encoding_refuses_what_its_length_fields_cannot_hold() {
        // `as u8` would turn a 256-byte name into a zero-length one followed
        // by 256 bytes the peer reads as further components.
        let long = "a".repeat(256);
        assert_eq!(
            build_path(&["ok", long.as_str()]),
            Err(PathError::ComponentTooLong {
                index: 1,
                len: 256
            })
        );
        assert!(build_path(&["a".repeat(255)]).is_ok());
        // Bytes and not characters: 200 three-byte characters is 600 bytes,
        // and measuring `chars().count()` would let this through.
        let wide = "\u{4f60}".repeat(200);
        assert_eq!(
            build_path(&[wide.as_str()]),
            Err(PathError::ComponentTooLong {
                index: 0,
                len: 600
            })
        );
        let too_many = vec![""; PATH_COMPONENTS_MAX + 1];
        assert_eq!(
            build_path(&too_many),
            Err(PathError::TooManyComponents(PATH_COMPONENTS_MAX + 1))
        );
    }

    #[test]
    fn parse_path_walks_the_buffer_and_not_the_count() {
        let block = build_path(&["Uploads [UL]", "hello.txt"]).expect("two components");
        let parsed = parse_path(&block);
        assert_eq!(parsed.desync, None);
        assert_eq!(parsed.components, vec!["Uploads [UL]", "hello.txt"]);
        assert_eq!(
            parse_path_strict(&block).as_deref(),
            Some(&["Uploads [UL]".to_string(), "hello.txt".to_string()][..])
        );

        // Under two bytes is the root, as impl/kdxsrv reads it.
        assert_eq!(parse_path(&[]), ParsedPath::default());
        assert_eq!(parse_path_strict(&[]), Some(Vec::new()));
        // A declared count of zero is the root too.
        assert_eq!(parse_path_strict(&[0, 0]), Some(Vec::new()));

        // A component length that runs past the end. The Python truncates the
        // slice and returns ["AB"]; this refuses it and says where.
        let overrun = [0x00, 0x01, 0x00, 0x00, 0xff, b'A', b'B'];
        let parsed = parse_path(&overrun);
        assert!(parsed.components.is_empty());
        assert!(parsed.desync.expect("an overrun").contains("255 bytes"));
        assert_eq!(parse_path_strict(&overrun), None);

        // An over-stated count: two components on the wire, one declared.
        // The walk stops after one and leaves five bytes unconsumed.
        let over = [
            0x00, 0x01, 0x00, 0x00, 0x02, b'A', b'B', 0x00, 0x00, 0x02, b'C', b'D',
        ];
        let parsed = parse_path(&over);
        assert_eq!(parsed.components, vec!["AB"]);
        assert!(parsed.desync.expect("unconsumed bytes").contains("7 of 12"));

        // An under-stated count: nine declared, one on the wire.
        let under = [0x00, 0x09, 0x00, 0x00, 0x02, b'A', b'B'];
        let parsed = parse_path(&under);
        assert_eq!(parsed.components, vec!["AB"]);
        assert!(parsed.desync.expect("a short block").contains("declares 9"));

        // A stray single byte is the root, but a strict reader refuses it.
        assert!(parse_path(&[0x00]).components.is_empty());
        assert_eq!(parse_path_strict(&[0x00]), None);

        // Non-ASCII survives the round trip; §2 makes UTF-8 legal.
        let block = build_path(&["caf\u{e9}", "\u{4f60}\u{597d}.bin"]).expect("utf-8");
        assert_eq!(
            parse_path_strict(&block).expect("utf-8 parses"),
            vec!["caf\u{e9}", "\u{4f60}\u{597d}.bin"]
        );
    }

    // -- §6.3 records -------------------------------------------------------

    #[test]
    fn get_file_list_sends_nothing_at_all_for_the_root() {
        // Not the two-byte 0000: impl/kdx sends b"" and §7.3 says an empty
        // payload means the server root.
        let none: [&str; 0] = [];
        assert!(build_get_file_list(&none).expect("the root").is_empty());
        assert_eq!(
            hexs(&build_get_file_list(&["Uploads [UL]"]).expect("a folder")),
            "000100000c55706c6f616473205b554c5d"
        );
    }

    #[test]
    fn a_real_401_walks_exactly() {
        let Some(payload) = capture("real-401.bin") else {
            return;
        };
        assert_eq!(payload.len(), 284);
        let list = parse_file_list(&payload);
        assert_eq!(list.desync, None, "the walk must land on the end");
        assert_eq!(list.count, 4);
        assert_eq!(list.items.len(), 4);

        let names: Vec<&str> = list.items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Uploads [UL]",
                "Admin Dropbox [DB]",
                "Plain Folder",
                "hello.txt"
            ]
        );
        // No type string anywhere in *this* listing - which is where §7.3's
        // "a listing carries no type string" came from. Its one file is
        // `hello.txt`, text, and a file the server has a kind for carries no
        // string 2; §6.3's binaries and the vendor's `blob.bin` do. See
        // `a_listing_sends_both_of_the_vendors_file_subtypes`.
        assert!(list.items.iter().all(|i| i.type_tag.is_empty()));
        assert!(list.items.iter().all(|i| i.extra.is_empty()));

        let shape: Vec<(u64, u32, u32, u16, u8, bool)> = list
            .items
            .iter()
            .map(|i| {
                (
                    i.size,
                    i.kind_word,
                    i.folder_word,
                    i.id,
                    i.subtype,
                    i.is_folder(),
                )
            })
            .collect();
        assert_eq!(
            shape,
            vec![
                (4096, KIND_SHARE_FOLDER, FOLDER_WORD, 0x2b, SUBTYPE_UPLOADS, true),
                (4096, KIND_SHARE_FOLDER, FOLDER_WORD, 0x2c, SUBTYPE_DROP_BOX, true),
                (4096, KIND_FOLDER, FOLDER_WORD, 0, SUBTYPE_PLAIN_FOLDER, true),
                // 0x10 and not 0: §6.3's "0 on files" is the stale half of
                // protocol.md's own disagreement with §7.3.
                (40, KIND_FILE, 0, 0, SUBTYPE_FILE, false),
            ]
        );
        assert_eq!(list.items[3].kind(), 1);
        assert_eq!(list.items[0].kind(), 2);

        // The strides: a fixed 72 works for none of the four.
        let mut strides = Vec::new();
        let mut off = 4usize;
        while let Some((_, stride)) = parse_file_record(&payload, off) {
            strides.push(stride);
            off += stride;
            if off + FILE_RECORD_HEAD > payload.len() {
                break;
            }
        }
        assert_eq!(strides, vec![0x44, 0x4c, 0x44, 0x44]);
        assert_eq!(off, payload.len());

        // 2026 under the 1900 epoch; the low dword alone as a Unix time gives
        // 2008, and the high dword 0x3a2 is not padding.
        let modified = list.items[3].modified_unix_ms().expect("a timestamp");
        assert!(modified > 1_700_000_000_000, "{modified}");
        assert_eq!(list.items[3].modified, HELLO_TIME);

        // The two pad bytes of record 1 are a fragment of a neighbouring
        // timestamp - uninitialised server memory. Never read, never tested
        // for structure; asserted here only so the fact stays recorded.
        assert_eq!(hexs(&payload[0x92..0x94]), "7b6c");

        // real-401-with-file.bin is byte-identical, so it is the same vector.
        if let Some(other) = capture("real-401-with-file.bin") {
            assert_eq!(other, payload);
        }
    }

    #[test]
    fn a_real_401_rebuilds_byte_for_byte() {
        let Some(payload) = capture("real-401.bin") else {
            return;
        };
        let list = parse_file_list(&payload);
        let built = build_file_list(&list.items);
        assert_eq!(built.len(), payload.len());
        // Everything but record 1's two pad bytes, which carry the server's
        // uninitialised memory and which we write as zeros.
        let mut expected = payload.clone();
        expected[0x92] = 0;
        expected[0x93] = 0;
        assert_eq!(hexs(&built), hexs(&expected));

        // 410 is the same record with the type tag a listing omits.
        let info = build_file_info(&list.items[3]);
        let back = parse_file_info(&info).expect("our own 410 parses");
        assert_eq!(back.name, "hello.txt");
        assert_eq!(back.type_tag, "file");
        assert_eq!(back.size, 40);
        let folder = build_file_info(&list.items[2]);
        assert_eq!(
            parse_file_info(&folder).expect("a folder's 410").type_tag,
            "folder"
        );
    }

    #[test]
    fn a_folder_reports_4096_however_big_it_says_it_is() {
        // impl/kdxsrv computes 0 in describe() and overrides it here, so the
        // override belongs to the encoder and not to the caller.
        let item = FileItem {
            size: 17,
            kind_word: KIND_FOLDER,
            name: "Plain Folder".into(),
            ..FileItem::default()
        };
        let rec = build_file_record(&item);
        let (back, stride) = parse_file_record(&rec, 0).expect("our own record parses");
        assert_eq!(back.size, FOLDER_SIZE);
        assert_eq!(back.folder_word, FOLDER_WORD);
        assert_eq!(back.subtype, SUBTYPE_PLAIN_FOLDER);
        assert_eq!(stride, rec.len());
        // A Default-built item is a folder (bit 0 clear) and gets the folder
        // constants rather than a zero kind word the vendor client stalls on.
        let blank = build_file_record(&FileItem::default());
        let (back, _) = parse_file_record(&blank, 0).expect("a blank record parses");
        assert_eq!(back.kind_word, KIND_FOLDER);
        assert_eq!(back.subtype, SUBTYPE_PLAIN_FOLDER);
    }

    #[test]
    fn a_record_that_overruns_its_payload_is_refused() {
        // A record declaring a 255-byte name in a payload holding two. The
        // Python slices, which truncates, and returns a plausible item called
        // "AB"; nothing off a socket may be half-read here.
        let mut payload = vec![0u8; FILE_RECORD_HEAD + 2];
        payload[0x35] = 255;
        payload[FILE_RECORD_HEAD] = b'A';
        payload[FILE_RECORD_HEAD + 1] = b'B';
        assert_eq!(parse_file_record(&payload, 0), None);
        // And an offset past the end cannot panic or wrap.
        assert_eq!(parse_file_record(&payload, usize::MAX), None);
        assert_eq!(parse_file_record(&payload, payload.len()), None);
    }

    #[test]
    fn a_declared_count_never_sizes_an_allocation() {
        // 0xFFFFFFFF entries in a four-byte frame. `Vec::with_capacity(count)`
        // here is a four-billion-element allocation on a peer's say-so.
        let list = parse_file_list(&[0xff, 0xff, 0xff, 0xff]);
        assert_eq!(list.count, u32::MAX);
        assert!(list.items.is_empty());
        // The disagreement is the diagnostic, and it is reported.
        assert!(list.desync.expect("count vs records").contains("4294967295"));

        // An empty folder is a legal listing and is clean.
        let empty = parse_file_list(&[0, 0, 0, 0]);
        assert_eq!((empty.count, empty.items.len()), (0, 0));
        assert_eq!(empty.desync, None);
        // Under four bytes there is no count at all - including no bytes,
        // which is a body that never arrived rather than an empty folder. An
        // empty folder says so in four zero bytes, checked just above.
        assert!(parse_file_list(&[]).desync.is_some());
        assert!(parse_file_list(&[1, 2, 3]).desync.is_some());

        // A record that overruns stops the walk and names the bytes that
        // remain, not the payload total.
        let mut payload = vec![0u8; 4 + FILE_RECORD_HEAD * 2];
        payload[0..4].copy_from_slice(&2u32.to_be_bytes());
        payload[4 + FILE_RECORD_HEAD + 0x35] = 200;
        let list = parse_file_list(&payload);
        assert_eq!(list.items.len(), 1);
        let desync = list.desync.expect("the second record overruns");
        assert!(desync.contains("offset 60"), "{desync}");
        assert!(desync.contains("56 bytes"), "{desync}");
    }

    // -- 412 / 413 ----------------------------------------------------------

    #[test]
    fn download_request_matches_the_python() {
        let path = ["Uploads [UL]", "hello.txt"];
        let req = build_download_request(&path, false).expect("a two-part path");
        assert_eq!(
            hexs(&req),
            "0000000000000000ffffffffffffffff0000000000000000\
             000200000c55706c6f616473205b554c5d00000968656c6c6f2e747874"
        );
        assert_eq!(req.len(), DOWNLOAD_HEADER_LEN + path_block_len(&path));
        // Only the flag byte changes.
        let flagged = build_download_request(&path, true).expect("a two-part path");
        assert_eq!(flagged[DOWNLOAD_FLAG_OFF], DOWNLOAD_FLAG_DOUBLE_ENCRYPT);
        assert_eq!(
            hexs(&flagged[..DOWNLOAD_FLAG_OFF]),
            hexs(&req[..DOWNLOAD_FLAG_OFF])
        );
        assert_eq!(hexs(&flagged[24..]), hexs(&req[24..]));
    }

    #[test]
    fn a_real_413_parses_at_its_fixed_offsets() {
        let Some(payload) = capture("real-413.bin") else {
            return;
        };
        assert_eq!(payload.len(), 95);
        assert_eq!(payload.len(), DOWNLOAD_REPLY_HEAD + 9 + 10);
        let meta = parse_download_reply(&payload).expect("a real 413 parses");
        assert_eq!(meta.size, 40);
        assert_eq!(meta.name, "hello.txt");
        assert_eq!(meta.mime, "text/plain");
        assert_eq!(meta.kind_word, KIND_FILE);
        assert_eq!(meta.created, HELLO_TIME);
        assert_eq!(meta.modified, HELLO_TIME);
        // And impl/kdxsrv's builder reproduces it byte for byte, which is the
        // half of the Python that reads this layout correctly.
        assert_eq!(
            hexs(&build_download_reply(
                40,
                "hello.txt",
                "text/plain",
                HELLO_TIME,
                HELLO_TIME
            )),
            hexs(&payload)
        );
    }

    #[test]
    fn the_pythons_backward_scan_gets_these_wrong_and_we_must_not() {
        // Four replies built at the documented offsets. Every one of them
        // comes back wrong from impl/kdx's heuristic, which strips trailing
        // zeros, walks back over printable ASCII and reads the two length
        // bytes four before where it stopped (§7.4).
        //
        // café.txt: the Python stops at the first non-ASCII byte and returns
        // a name of ".txttext/plain" with an empty mime.
        let reply = build_download_reply(40, "caf\u{e9}.txt", "text/plain", 0, 0);
        let meta = parse_download_reply(&reply).expect("a utf-8 name");
        assert_eq!((meta.name.as_str(), meta.mime.as_str()), ("caf\u{e9}.txt", "text/plain"));

        let reply = build_download_reply(7, "\u{4f60}\u{597d}.bin", DEFAULT_MIME, 0, 0);
        let meta = parse_download_reply(&reply).expect("a CJK name");
        assert_eq!(meta.name, "\u{4f60}\u{597d}.bin");
        assert_eq!(meta.mime, DEFAULT_MIME);
        assert_eq!(meta.size, 7);

        // 5 GiB. The u32be at +0x04 that the Python reads gives 1 GiB - the
        // same "a zero high dword made two readings look alike" mistake §6.3
        // records for a listing.
        let five_gib = 5u64 << 30;
        let reply = build_download_reply(five_gib, "hello.txt", "text/plain", 0, 0);
        let meta = parse_download_reply(&reply).expect("a large file");
        assert_eq!(meta.size, five_gib);
        assert_ne!(meta.size, 1 << 30);

        // An empty mime is legal and is the one case the heuristic gets right
        // by luck.
        let reply = build_download_reply(3, "a.txt", "", 0, 0);
        let meta = parse_download_reply(&reply).expect("an empty mime");
        assert_eq!((meta.name.as_str(), meta.mime.as_str()), ("a.txt", ""));
    }

    #[test]
    fn download_reply_refuses_a_payload_that_does_not_hold_its_strings() {
        let reply = build_download_reply(40, "hello.txt", "text/plain", 0, 0);
        assert!(parse_download_reply(&reply[..reply.len() - 1]).is_none());
        assert!(parse_download_reply(&reply[..DOWNLOAD_REPLY_HEAD]).is_none());
        assert!(parse_download_reply(&[]).is_none());
        // The whole header must be there before the two length bytes are read.
        assert!(parse_download_reply(&[0u8; DOWNLOAD_REPLY_HEAD - 1]).is_none());
        assert!(parse_download_reply(&[0u8; DOWNLOAD_REPLY_HEAD]).is_some());
        // Trailing bytes past the strings are not the shape a real server
        // sends, but they do not make the metadata unreadable.
        let mut padded = reply.clone();
        padded.extend_from_slice(&[0u8; 4]);
        assert_eq!(parse_download_reply(&padded), parse_download_reply(&reply));
    }

    // -- 415 / 416 ----------------------------------------------------------

    #[test]
    fn upload_request_matches_the_python() {
        // The Python's own default timestamps, passed explicitly here: they
        // are a capture artefact and UploadRequest::new deliberately does not
        // reproduce them. See the note on UploadRequest::new.
        let dest = ["Uploads [UL]"];
        let req = UploadRequest {
            created: 0x0000_03a2_51fd_7b80,
            modified: 0x0000_03a2_51fd_7b80,
            ..UploadRequest::new(&dest, "hello.txt", 40)
        };
        let body = build_upload_request(&req).expect("a one-part destination");
        assert_eq!(body.len(), 126);
        assert_eq!(
            hexs(&body),
            "0000000000000028000000000000000000000000000000000000\
             03a251fd7b80000003a251fd7b800000000000000000000000010000000000\
             0000000000000000000000000000110918000068656c6c6f2e747874617070\
             6c69636174696f6e2f6f637465742d73747265616d\
             000100000c55706c6f616473205b554c5d"
        );
        // The path block's length is declared at +0x46 and is the block's own
        // 17 bytes, not the distance to the end of the payload.
        assert_eq!(be16(&body, 0x46), Some(17));
        assert_eq!(&body[0x48..0x4c], &[9, 0x18, 0, 0]);
        // The size lands in the same eight bytes either way: u64be at +0x00
        // and the documented u32be at +0x04 are byte-identical below 2^32.
        assert_eq!(hexs(&body[..8]), "0000000000000028");
    }

    #[test]
    fn upload_request_defaults_to_now_and_not_to_the_captures_instant() {
        let dest = ["Uploads [UL]"];
        let req = UploadRequest::new(&dest, "hello.txt", 40);
        assert_eq!(req.mime, DEFAULT_MIME);
        assert!(req.ftype.is_empty() && req.creator.is_empty());
        assert_eq!(req.created, req.modified);
        // 0x3a251fd7b80 is 2026-08-14 11:19:12 UTC - the moment impl/kdx's
        // capture was taken, and what every file the Python uploads is
        // stamped with on the server.
        assert_ne!(req.created, 0x0000_03a2_51fd_7b80);
        assert!(req.created > KDX_EPOCH_TO_UNIX_MS);
    }

    #[test]
    fn upload_request_refuses_fields_that_would_disagree_with_the_header() {
        let dest = ["Uploads [UL]"];
        let long = "a".repeat(256);
        let base = UploadRequest::new(&dest, "hello.txt", 40);
        let component = "a".repeat(255);
        assert_eq!(
            build_upload_request(&UploadRequest {
                filename: long.as_str(),
                ..base.clone()
            }),
            Err(PathError::StringTooLong {
                what: "filename",
                len: 256
            })
        );
        assert_eq!(
            build_upload_request(&UploadRequest {
                mime: long.as_str(),
                ..base.clone()
            }),
            Err(PathError::StringTooLong {
                what: "mime type",
                len: 256
            })
        );
        assert_eq!(
            build_upload_request(&UploadRequest {
                creator: long.as_str(),
                ..base.clone()
            }),
            Err(PathError::StringTooLong {
                what: "Mac creator",
                len: 256
            })
        );
        // A path block past the u16be at +0x46. A 255-byte component costs
        // 258 bytes, so 255 of them overflow the field - and the check has to
        // happen before the header is filled in, since the length is written
        // at +0x46 and the strings come first.
        let deep: Vec<&str> = vec![component.as_str(); 255];
        assert_eq!(
            build_upload_request(&UploadRequest { dest: &deep, ..base }),
            Err(PathError::PathBlockTooLong(2 + 255 * 258))
        );
    }

    #[test]
    fn upload_ready_reads_the_live_example_and_not_the_ff_marker() {
        // §7.4's dump after interrupting a 200000-byte upload.
        let live = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
            0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(parse_upload_ready(&live), Some(98304));
        // [8..16] stays 0xFF..FF even while the server holds a partial file:
        // it is the "whole range" marker, not a length and not the offset.
        assert_eq!(hexs(&build_upload_ready(98304)), hexs(&live));
        assert_eq!(parse_upload_ready(&build_upload_ready(0)), Some(0));
        assert_eq!(parse_upload_ready(&live[..23]), None);
        assert_eq!(parse_upload_ready(&[]), None);
        assert_eq!(build_upload_ready(0).len(), UPLOAD_READY_LEN);
    }

    // -- the download loop --------------------------------------------------

    /// A [`Conn`] on a loopback socket with its far end left raw, so a test
    /// can put whatever frames it likes on the wire. Stands in for the
    /// transfer link, whose handshake needs a peer that holds the key.
    fn pair() -> (Conn, TcpStream, ExpandedKey) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let client = TcpStream::connect(addr).expect("loopback connect");
        let (server, _) = listener.accept().expect("loopback accept");
        let master = master_key(b"transfer");
        let ek = expand(&master);
        (Conn::from_parts(client, ek.clone(), master, 0), server, ek)
    }

    fn download_of(size: u64, double_encrypt: bool) -> (Download, TcpStream, ExpandedKey) {
        let (mut conn, far, ek) = pair();
        // What `start_download` does the moment the 413 parses, done here too
        // so that these tests read the wire under the same limit the real
        // client does rather than under `Conn`'s message default.
        conn.set_max_payload(download_payload_cap(size, double_encrypt));
        let meta = DownloadReply {
            size,
            created: HELLO_TIME,
            modified: HELLO_TIME,
            kind_word: KIND_FILE,
            name: "hello.txt".into(),
            mime: "text/plain".into(),
        };
        (
            Download {
                conn,
                meta,
                reference: 0x1234,
                double_encrypt,
                done: 0,
            },
            far,
            ek,
        )
    }

    fn put(far: &mut TcpStream, ek: &ExpandedKey, msgtype: u32, field0: u32, payload: &[u8]) {
        far.write_all(&frame::encode(ek, msgtype, payload, field0, 0))
            .expect("loopback write");
    }

    #[test]
    fn the_data_run_trims_to_the_size_the_reply_promised() {
        let body: Vec<u8> = (0..40u8).collect();
        let (mut dl, mut far, ek) = download_of(40, false);
        // A server that sends more than it promised is trimmed, not trusted.
        let mut over = body.clone();
        over.extend_from_slice(&[0xaa; 24]);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &over);
        assert_eq!(dl.next_chunk().expect("one chunk"), Some(body.clone()));
        assert_eq!(dl.done(), 40);
        assert!(dl.complete());
        // The run ends on size without reading the terminator, which is what
        // the Python's loop does and why the zero-length 414 is normally
        // never seen.
        assert_eq!(dl.next_chunk().expect("the end"), None);
    }

    #[test]
    fn a_run_that_stops_early_is_visible_rather_than_silent() {
        let (mut dl, mut far, ek) = download_of(40, false);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &[7u8; 8]);
        assert_eq!(dl.next_chunk().expect("a short chunk").map(|c| c.len()), Some(8));
        // A zero-length 414 ends the run wherever it arrives (§7.4).
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &[]);
        assert_eq!(dl.next_chunk().expect("the terminator"), None);
        assert_eq!(dl.done(), 8);
        // The Python returns the short file and says nothing; this is how a
        // caller tells the difference and raises Truncated.
        assert!(!dl.complete());
        let err = FileError::Truncated {
            got: dl.done(),
            want: dl.meta.size,
        };
        assert!(err.to_string().contains("8 of the 40"));
    }

    #[test]
    fn a_zero_byte_file_never_reads_a_frame_at_all() {
        let (mut dl, _far, _ek) = download_of(0, false);
        assert_eq!(dl.next_chunk().expect("nothing to read"), None);
        assert!(dl.complete());
    }

    #[test]
    fn the_double_encrypt_layer_is_undone_by_encrypting() {
        // The server pads the chunk to 16 and runs it through the cipher's
        // DECRYPT direction under the transfer key, so the client recovers it
        // by ECB-encrypting, and only then trims (§7.4).
        let body: Vec<u8> = (0..40u8).collect();
        let (mut dl, mut far, ek) = download_of(40, true);
        let mut padded = body.clone();
        padded.resize(48, 0);
        let wire = ecb_decrypt(&ek, &padded).expect("a block multiple");
        assert_ne!(wire[..40], body[..]);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &wire);
        assert_eq!(dl.next_chunk().expect("one chunk"), Some(body));
        assert!(dl.complete());
    }

    #[test]
    fn a_double_encrypted_payload_that_is_not_a_block_multiple_is_refused() {
        let (mut dl, mut far, ek) = download_of(40, true);
        // Either a broken peer or the vendor's true-size declaration of a file
        // whose size is not a multiple of 16 - the test below separates the
        // two - and in both cases `ecb_encrypt` returning None must never
        // become an unwrap.
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &[0u8; 24]);
        assert!(matches!(
            dl.next_chunk(),
            Err(FileError::Malformed(_))
        ));
    }

    #[test]
    fn the_double_encrypted_414_declares_the_true_size_the_way_the_vendor_does() {
        // Measured against a stock KDXServer.lexe on a local container, one
        // flagged fetch each, the 414 header read decrypted off the transfer
        // link (`captures/414-double-truesize-probe.log`):
        //
        //   34-byte file       414 declares 34     (0x22),     48 wire bytes
        //   200,003-byte file  414 declares 200003 (0x30d43), 200,016 wire
        //
        // This port declared `round16` of both - 48 and 200,016 - and a test
        // in this module pinned that as intended. The body never moved: what
        // changed is one field, and the two files below are the vendor's own
        // two sizes.
        assert_eq!(download_frame_len(34), Some(34));
        assert_eq!(download_frame_len(200_003), Some(200_003));

        let ek = expand(&master_key(b"transfer"));
        let reference = 0x1234u32;
        let file = ramp(34);
        let mut run = DownloadStream::new(&ek, reference, 34, true).expect("framable");
        assert_eq!(run.payload_len(), 34, "the vendor's number, not round16");
        let flagged_header = *run.header();
        let mut wire = flagged_header.to_vec();
        wire.extend_from_slice(&run.body(&file).expect("the whole file"));
        wire.extend_from_slice(&run.finish().expect("the run is complete"));
        // 48 bytes of body under a header that says 34: `round16` is
        // idempotent, so this is the same byte count the padded declaration
        // laid down and the stream stays in sync under either number. That is
        // exactly why every passing transfer test missed the difference.
        assert_eq!(wire.len(), HEADER_LEN + 48);

        let mut head = [0u8; HEADER_LEN];
        head.copy_from_slice(&wire[..HEADER_LEN]);
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(&ek, &head)));
        assert_eq!(hdr.msgtype, op::DOWNLOAD_D);
        assert_eq!(hdr.field0, reference);
        assert_eq!(hdr.length, 34, "the file's true size (§7.4)");

        // The body, undone the way §7.4 says a client undoes it: the frame
        // layer first, the file's own layer over **all 48** bytes, and only
        // then the trim. The 14 bytes past the file are zeros, which is what
        // the vendor's own 48 bytes recovered to.
        let inner = ecb_decrypt(&ek, &wire[HEADER_LEN..]).expect("a block multiple");
        let recovered = ecb_encrypt(&ek, &inner).expect("a block multiple");
        assert_eq!(&recovered[..34], &file[..]);
        assert_eq!(&recovered[34..], &[0u8; 14]);

        // And the header is the same 16 bytes with the flag clear. That is the
        // whole of the fix: the flag changes who pads, not what the length
        // field means (§3.1).
        let plain = DownloadStream::new(&ek, reference, 34, false).expect("framable");
        assert_eq!(plain.header(), &flagged_header);
    }

    #[test]
    fn a_true_size_414_is_refused_rather_than_half_undone_and_a_padded_one_still_reads() {
        // Two shapes reach a client under this flag and differ only in the
        // header's length field: the vendor's `size`, which is what
        // `DownloadStream` now writes, and `round16(size)`, which
        // `impl/kdxsrv` still writes and this port's own server wrote until
        // the vendor was measured.
        //
        // A file that is a whole number of blocks is the same frame under
        // both. A file that is not leaves the last block of the file's own
        // cipher layer half in the payload and half in the frame padding, and
        // `Conn::read_frame` drops the padding - so this end can read the
        // padded shape and refuses the true one instead of handing back a
        // block it could not undo. That is `next_chunk`'s limit and it is
        // deliberate; the way to read the vendor's shape at any size is
        // `Download::stream_to`, which is built on the padded frame reader and
        // is pinned by
        // `stream_to_reads_the_vendors_double_encrypted_414_that_next_chunk_cannot`
        // below. This test stays because the refusal must remain a refusal:
        // handing back a block that could not be undone would be silent
        // corruption of the end of every such file.

        // 32 bytes: a whole number of blocks, so our own writer and our own
        // reader meet in the middle.
        let (mut dl, mut far, ek) = download_of(32, true);
        let body = ramp(32);
        let mut run = DownloadStream::new(&ek, 0x1234, 32, true).expect("framable");
        let mut wire = run.header().to_vec();
        wire.extend_from_slice(&run.body(&body).expect("the whole file"));
        wire.extend_from_slice(&run.finish().expect("the run is complete"));
        far.write_all(&wire).expect("loopback write");
        assert_eq!(dl.next_chunk().expect("one 414"), Some(body.clone()));
        assert!(dl.complete());

        // 34 bytes: the vendor's shape, and the one this end cannot undo. The
        // refusal names the cause rather than blaming the peer for not
        // padding, which is what it used to say.
        let (mut dl, mut far, ek) = download_of(34, true);
        let body = ramp(34);
        let mut run = DownloadStream::new(&ek, 0x1234, 34, true).expect("framable");
        let mut wire = run.header().to_vec();
        wire.extend_from_slice(&run.body(&body).expect("the whole file"));
        wire.extend_from_slice(&run.finish().expect("the run is complete"));
        far.write_all(&wire).expect("loopback write");
        match dl.next_chunk() {
            Err(FileError::Malformed(m)) => {
                assert!(m.contains("frame padding"), "{m}");
                assert_eq!(dl.done(), 0, "nothing half-undone was handed over");
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // The same 34 bytes under the padded declaration still read, trimmed
        // by the 413's size. That is the shape our client has always been able
        // to read, and it must go on working while `impl/kdxsrv` sends it.
        let (mut dl, mut far, ek) = download_of(34, true);
        let payload = ecb_decrypt(&ek, &pad16(&body)).expect("a block multiple");
        assert_eq!(payload.len(), 48);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &payload);
        assert_eq!(dl.next_chunk().expect("one 414"), Some(body));
        assert!(dl.complete());
    }

    #[test]
    fn stream_to_moves_the_same_bytes_next_chunk_does_without_holding_them() {
        // The sink form has to agree with the buffered one frame for frame, or
        // the CLI quietly writes a different file than the tests check.
        for &(size, double) in &[
            (0u64, false),
            (1, false),
            (32, false),
            (34, false),
            (4096, false),
            // Whole blocks: the one flagged shape `next_chunk` can also read,
            // so both forms are checked against each other here.
            (32, true),
        ] {
            let body = ramp(size as usize);

            let (mut want, mut far, ek) = download_of(size, double);
            if size > 0 {
                let mut run = DownloadStream::new(&ek, 0x1234, size, double).expect("framable");
                let mut wire = run.header().to_vec();
                wire.extend_from_slice(&run.body(&body).expect("the whole file"));
                wire.extend_from_slice(&run.finish().expect("complete"));
                far.write_all(&wire).expect("loopback write");
            }
            let mut buffered = Vec::new();
            while let Some(c) = want.next_chunk().expect("a chunk") {
                buffered.extend_from_slice(&c);
            }
            assert_eq!(buffered, body, "next_chunk, size {size} double {double}");

            let (mut dl, mut far, ek) = download_of(size, double);
            if size > 0 {
                let mut run = DownloadStream::new(&ek, 0x1234, size, double).expect("framable");
                let mut wire = run.header().to_vec();
                wire.extend_from_slice(&run.body(&body).expect("the whole file"));
                wire.extend_from_slice(&run.finish().expect("complete"));
                far.write_all(&wire).expect("loopback write");
            }
            let mut streamed = Vec::new();
            dl.stream_to(&mut streamed).expect("the run");
            assert_eq!(streamed, body, "stream_to, size {size} double {double}");
            assert_eq!(dl.done(), size);
            assert!(dl.complete(), "size {size} double {double}");
        }
    }

    #[test]
    fn stream_to_reads_the_vendors_double_encrypted_414_that_next_chunk_cannot() {
        // The hole this closes, and the whole reason
        // `Conn::read_frame_streaming_padded` exists. A stock server declares
        // the file's true size and writes `round16(size)` bytes; for any size
        // that is not a multiple of 16 the file cipher's final block straddles
        // the declared length, so a reader that drops the §3.2 padding cannot
        // undo it. `next_chunk` refuses such a frame - the assertion two tests
        // up still pins that - and this end used to have no way to read one at
        // all. Measured shape: `captures/414-double-truesize-probe.log`, a
        // 34-byte file whose 414 declares 34, carries 48 bytes, and
        // re-enciphers to the file followed by fourteen zeros.
        for size in [1u64, 15, 17, 34, 200, 4095] {
            let body = ramp(size as usize);
            let (mut dl, mut far, ek) = download_of(size, true);
            let mut run = DownloadStream::new(&ek, 0x1234, size, true).expect("framable");
            assert_eq!(
                u64::from(run.payload_len()),
                size,
                "the vendor declares the true size (§7.4)"
            );
            let mut wire = run.header().to_vec();
            wire.extend_from_slice(&run.body(&body).expect("the whole file"));
            wire.extend_from_slice(&run.finish().expect("complete"));
            // More bytes on the wire than the header declares, which is the
            // point: the surplus is the last block of the file's own layer.
            assert_eq!(wire.len(), HEADER_LEN + round16(size).unwrap() as usize);
            far.write_all(&wire).expect("loopback write");

            let mut got = Vec::new();
            dl.stream_to(&mut got).expect("the run");
            assert_eq!(got, body, "size {size}");
            assert_eq!(dl.done(), size);
            assert!(dl.complete(), "size {size}");
        }

        // And the padded declaration `impl/kdxsrv` still sends keeps working
        // through the same path: there the frame carries no surplus at all, so
        // the padded reader has nothing extra to hand over and the trim to the
        // 413's size is what drops the fill.
        let body = ramp(34);
        let (mut dl, mut far, ek) = download_of(34, true);
        let payload = ecb_decrypt(&ek, &pad16(&body)).expect("a block multiple");
        assert_eq!(payload.len(), 48);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &payload);
        let mut got = Vec::new();
        dl.stream_to(&mut got).expect("the run");
        assert_eq!(got, body);
    }

    #[test]
    fn stream_to_checks_the_frame_before_a_byte_reaches_the_sink() {
        // A 0/0 is §7.10's success acknowledgement and may arrive ahead of the
        // data; reading it as a failure concludes the opposite of the truth,
        // which this tree has done before. It is stepped over, and its payload
        // must not land in the caller's file.
        let body = ramp(40);
        let (mut dl, mut far, ek) = download_of(40, false);
        put(
            &mut far,
            &ek,
            crate::messages::op::ERROR,
            0x1234,
            &crate::messages::build_error(0, 0, op::DOWNLOAD),
        );
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &body);
        let mut got = Vec::new();
        dl.stream_to(&mut got).expect("the run");
        assert_eq!(got, body, "the ack's eight bytes are not file content");

        // A type-1 that did fail names its cause.
        let (mut dl, mut far, ek) = download_of(40, false);
        put(
            &mut far,
            &ek,
            crate::messages::op::ERROR,
            0x1234,
            &crate::messages::build_error(1, 20, op::DOWNLOAD),
        );
        let mut got = Vec::new();
        match dl.stream_to(&mut got) {
            Err(FileError::Refused(e)) => assert_eq!((e.major, e.minor, e.opcode), (1, 20, 412)),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(got.is_empty());

        // A 414 under somebody else's reference is not this transfer's data and
        // must not be written (§7.4, §4's reply rule).
        let (mut dl, mut far, ek) = download_of(40, false);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x9999, &body);
        let mut got = Vec::new();
        assert!(matches!(
            dl.stream_to(&mut got),
            Err(FileError::WrongReference {
                expected: 0x1234,
                got: 0x9999
            })
        ));
        assert!(got.is_empty(), "nothing reached the sink");

        // A frame of another type stops the run rather than being sunk.
        let (mut dl, mut far, ek) = download_of(40, false);
        put(&mut far, &ek, op::FILE_LIST, 0x1234, &[0u8; 4]);
        let mut got = Vec::new();
        assert!(matches!(
            dl.stream_to(&mut got),
            Err(FileError::Unexpected {
                expected: 414,
                got: 401
            })
        ));
        assert!(got.is_empty());

        // A server sending more than the 413 promised is trimmed, not trusted -
        // the same rule `next_chunk` applies, so a streamed fetch cannot be
        // made to write a bigger file than the one that was agreed.
        let (mut dl, mut far, ek) = download_of(40, false);
        let mut over = body.clone();
        over.extend_from_slice(&[0xaa; 24]);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &over);
        let mut got = Vec::new();
        dl.stream_to(&mut got).expect("the run");
        assert_eq!(got, body);
        assert_eq!(dl.done(), 40);
    }

    #[test]
    fn a_frame_of_the_wrong_shape_stops_the_run() {
        // A type-1 mid-run names its cause where "expected 414, got 1" would
        // not (§7.10).
        let (mut dl, mut far, ek) = download_of(40, false);
        put(
            &mut far,
            &ek,
            crate::messages::op::ERROR,
            0x1234,
            &crate::messages::build_error(1, 20, op::DOWNLOAD),
        );
        match dl.next_chunk() {
            Err(FileError::Refused(e)) => {
                assert_eq!((e.major, e.minor, e.opcode), (1, 20, 412));
                assert!(e.to_string().contains("Access Denied"));
            }
            other => panic!("expected a refusal, got {other:?}"),
        }

        // A frame of another type is reported as such.
        let (mut dl, mut far, ek) = download_of(40, false);
        put(&mut far, &ek, op::FILE_LIST, 0x1234, &[0u8; 4]);
        assert!(matches!(
            dl.next_chunk(),
            Err(FileError::Unexpected {
                expected: 414,
                got: 401
            })
        ));

        // And a 414 belonging to some other transfer. Free to check, and the
        // field exists to be checked (§4's reply rule).
        let (mut dl, mut far, ek) = download_of(40, false);
        put(&mut far, &ek, op::DOWNLOAD_D, 0x9999, &[0u8; 16]);
        assert!(matches!(
            dl.next_chunk(),
            Err(FileError::WrongReference {
                expected: 0x1234,
                got: 0x9999
            })
        ));
    }

    // -- the one 414 (§7.4) -------------------------------------------------

    /// A chunk zero-padded up to a whole number of cipher blocks, which is
    /// what a server does to the data *before* the second cipher layer.
    fn pad16(b: &[u8]) -> Vec<u8> {
        let mut v = b.to_vec();
        let n = v.len().div_ceil(BLOCK_LEN) * BLOCK_LEN;
        v.resize(n, 0);
        v
    }

    fn ramp(size: usize) -> Vec<u8> {
        // 251 is prime and coprime with 16, so no cipher block repeats and a
        // chunk pasted back at the wrong offset cannot look right.
        (0..size).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn a_65537_byte_download_is_one_frame_and_not_two() {
        // The row that proved the bug against the vendor client: 65,536 bytes
        // in one frame finishes, 65,537 in two gives "Error. 0/64.0K". The
        // frame here is built the way a server must build it — header from the
        // size, body handed over in UPLOAD_SLICE writes — and read back
        // through the real client loop.
        let body = ramp(65537);
        let (mut dl, far, ek) = download_of(65537, false);
        assert_eq!(dl.conn.max_payload(), 65537, "the cap is the file, §7.4");

        let mut run = DownloadStream::new(&ek, 0x1234, 65537, false).expect("65537 fits a u32");
        let mut wire = run.header().to_vec();
        for part in body.chunks(UPLOAD_SLICE) {
            wire.extend_from_slice(&run.body(part).expect("a body slice"));
        }
        wire.extend_from_slice(&run.finish().expect("the run is complete"));
        // One header and one padded payload: 16 + round16(65537). Two frames
        // would be 32 bytes of header and are what the vendor client refuses.
        assert_eq!(wire.len(), HEADER_LEN + 65552);

        // 64 KiB does not fit a loopback socket buffer and this test is
        // single-threaded, so the writer gets a thread of its own.
        let mut far = far;
        let writer = std::thread::spawn(move || {
            far.write_all(&wire).expect("loopback write");
            far
        });
        let chunk = dl
            .next_chunk()
            .expect("one 414")
            .expect("carrying the whole file");
        assert_eq!(chunk.len(), 65537, "one frame carried all of it");
        assert_eq!(chunk, body);
        assert!(dl.complete());
        // And the run ends on the size without a second frame existing at all.
        assert_eq!(dl.next_chunk().expect("the end"), None);
        let _far = writer.join().expect("the writer thread");
    }

    #[test]
    fn the_streamed_frame_is_byte_for_byte_the_frame_the_encoder_would_have_built() {
        // The point of DownloadStream is that it never holds the file, not
        // that it produces different bytes: whatever slices the caller happens
        // to write in, the wire form is exactly what `Conn::encode_reply`
        // would have produced from the whole payload at once - the §3.2
        // padding included, which is seeded from the reference and is the part
        // a hand-rolled encoder gets wrong.
        let ek = expand(&master_key(b"transfer"));
        let reference = 0x00be_ef00u32;
        for size in [0usize, 1, 15, 16, 17, 4096, 65536, 65537, 200_003] {
            let body = ramp(size);
            for double in [false, true] {
                // With the flag the payload bytes are D_k(pad16(file)), which
                // is `round16(size)` of them; without it they are the file and
                // §3.2 pads the frame. **The header declares `size` either
                // way** (§7.4), which is why the flagged arm cannot go through
                // `frame::encode`: that declares `payload.len()`, and for the
                // flagged payload that is the padded number this port used to
                // send. So the flagged arm is built by hand from the same two
                // steps `frame::encode` takes.
                let payload = if double {
                    ecb_decrypt(&ek, &pad16(&body)).expect("a block multiple")
                } else {
                    body.clone()
                };
                let want = if double {
                    let head = Header {
                        field0: reference,
                        msgtype: op::DOWNLOAD_D,
                        counter: REPLY_COUNTER,
                        word_0a: 0,
                        length: size as u32,
                    };
                    let mut w = encrypt_block(&ek, &header::encode(&head.to_bytes())).to_vec();
                    w.extend_from_slice(&ecb_encrypt(&ek, &payload).expect("a block multiple"));
                    w
                } else {
                    frame::encode(&ek, op::DOWNLOAD_D, &payload, reference, REPLY_COUNTER)
                };
                let slices: &[usize] = if size <= 4096 {
                    &[1, 3, 15, 16, 17, 4096, UPLOAD_SLICE]
                } else {
                    &[4096, UPLOAD_SLICE, usize::MAX]
                };
                for &slice in slices {
                    let mut run = DownloadStream::new(&ek, reference, size as u64, double)
                        .expect("these all fit a u32");
                    // The declared length is the file's size, not the
                    // payload's length: those differ by up to 15 bytes under
                    // the flag, and it is the vendor's number.
                    assert_eq!(run.payload_len() as usize, size);
                    let mut got = run.header().to_vec();
                    // `chunks` panics on 0, and an empty body yields nothing
                    // whatever the slice.
                    for part in body.chunks(slice.min(body.len().max(1))) {
                        got.extend_from_slice(&run.body(part).expect("a body slice"));
                    }
                    assert_eq!(run.remaining(), 0);
                    got.extend_from_slice(&run.finish().expect("the run is complete"));
                    assert_eq!(got, want, "size {size}, double {double}, slice {slice}");
                }
            }
        }
    }

    #[test]
    fn a_414_claiming_more_than_the_413_announced_is_refused() {
        // The other half of "the payload cap does not apply here": a transfer
        // link is not a message link, but nor is it unbounded. The 413 has
        // already named the only number a data frame may claim.
        let (mut dl, mut far, ek) = download_of(200_003, false);
        assert_eq!(dl.conn.max_payload(), 200_003);
        // Only a header goes on the wire. The refusal has to happen before the
        // length sizes an allocation, so the 300,000 bytes it claims never
        // have to exist - which is exactly what makes an unbounded reader a
        // memory bomb rather than a slow download.
        let liar = DownloadStream::new(&ek, 0x1234, 300_000, false).expect("300000 fits a u32");
        far.write_all(liar.header()).expect("loopback write");
        match dl.next_chunk() {
            Err(FileError::Oversized { length, cap }) => {
                assert_eq!((length, cap), (300_000, 200_003));
            }
            other => panic!("expected an oversize refusal, got {other:?}"),
        }
        let e = FileError::Oversized {
            length: 300_000,
            cap: 200_003,
        };
        assert!(e.to_string().contains("413"), "{e}");

        // A small file still hears a type-1: the cap has a floor under it so
        // that an eight-byte refusal is not itself refused (§7.10).
        assert_eq!(download_payload_cap(3, false), TRANSFER_CONTROL_FLOOR);
        let (mut dl, mut far, ek) = download_of(3, false);
        put(
            &mut far,
            &ek,
            crate::messages::op::ERROR,
            0x1234,
            &crate::messages::build_error(1, 20, op::DOWNLOAD),
        );
        assert!(matches!(dl.next_chunk(), Err(FileError::Refused(_))));
    }

    #[test]
    fn the_data_direction_is_bounded_by_the_413_and_not_by_the_message_cap() {
        // 5,000,003 bytes is one frame of 5,000,003 (§7.4) and is larger than
        // any cap sized for control messages - 1 MiB in this project's own
        // server. A reader that inherits the message cap refuses the vendor's
        // own shape; this is the number it must use instead.
        assert_eq!(download_payload_cap(5_000_003, false), 5_000_003);
        assert!(u64::from(download_payload_cap(5_000_003, false)) > (1 << 20));
        // Nor is `Conn`'s own default a ceiling here: it is 64 MiB, chosen for
        // messages, and a 200 MiB file is still one frame of 200 MiB.
        assert!(download_payload_cap(200 << 20, false) > crate::conn::DEFAULT_MAX_PAYLOAD);
        // What this end DECLARES is the file's true size, with the second
        // cipher layer and without it - the vendor's rule (§7.4). This test
        // used to assert the other thing here: `download_frame_len(200_003,
        // true)` was `Some(200_016)`, the `round16` padded length, and the
        // doc comment above it called that deliberate.
        assert_eq!(download_frame_len(200_003), Some(200_003));
        // What it ACCEPTS is one cipher block wider under the flag, so a peer
        // that still declares the padded length - `impl/kdxsrv` today, and
        // this project's server until the vendor was measured - is read
        // instead of refused over 13 bytes.
        assert_eq!(download_payload_cap(200_003, false), 200_003);
        assert_eq!(download_payload_cap(200_003, true), 200_016);
        assert_eq!(download_payload_cap(5_000_003, true), 5_000_016);
        // Small files sit on the control floor, and nothing saturates or wraps
        // at the top.
        assert_eq!(download_payload_cap(0, false), TRANSFER_CONTROL_FLOOR);
        assert_eq!(download_payload_cap(u64::MAX, false), u32::MAX);
        assert_eq!(download_payload_cap(u64::MAX, true), u32::MAX);
    }

    #[test]
    fn a_file_too_large_for_one_frames_length_field_is_refused_not_truncated() {
        // §3.1 gives a frame's payload length a u32be, so the one-frame rule
        // has a ceiling that §7.4's "a 5 GB file is one 5 GB frame" is already
        // over. A stock vendor server truncates the field to `size mod 2**32`
        // and streams the file anyway - measured on a sparse 4 GiB + 1 file,
        // captures/414-over-4gib-vendor-probe.log - which leaves a length on
        // the wire that disagrees with the 413 by exactly 4 GiB. No reader
        // that believes frame lengths can follow that, and chunking is the bug
        // this module exists not to have, so it is refused and said so.
        let ek = expand(&master_key(b"transfer"));
        assert_eq!(download_frame_len(FRAME_PAYLOAD_MAX), Some(u32::MAX));
        assert_eq!(download_frame_len(FRAME_PAYLOAD_MAX + 1), None);
        // The flag no longer moves this ceiling. It used to: the declaration
        // was `round16(size)`, which overflows the field one block early, so
        // `FRAME_PAYLOAD_MAX` with the flag was `None` and a file 15 bytes
        // under the ceiling was refused for a length that never went on the
        // wire. The padding is outside the declared number now.
        assert!(DownloadStream::new(&ek, 1, FRAME_PAYLOAD_MAX, true).is_ok());
        let five_gb = 5_000_000_000u64;
        match DownloadStream::new(&ek, 1, five_gb, false) {
            Err(FileError::Unframeable { size }) => assert_eq!(size, five_gb),
            other => panic!("expected a refusal, got {other:?}"),
        }
        assert!(FileError::Unframeable { size: five_gb }
            .to_string()
            .contains("u32be"));

        // Just under the ceiling the header is framed from the size alone and
        // nothing is allocated for the body - which is the whole point: a
        // 4 GB download is a 4 GB frame and a 16-byte object.
        let run = DownloadStream::new(&ek, 1, 4_000_000_000, false).expect("under the ceiling");
        assert_eq!(run.payload_len(), 4_000_000_000);
        assert_eq!(run.remaining(), 4_000_000_000);
    }

    #[test]
    fn a_streamed_body_that_disagrees_with_its_header_is_refused() {
        let ek = expand(&master_key(b"transfer"));
        // More than the header declared. The length is already on the wire and
        // the reader is counting to it, so the extra bytes are the same desync
        // a second data frame causes.
        let mut run = DownloadStream::new(&ek, 1, 40, false).expect("framable");
        run.body(&[0u8; 24]).expect("the first 24");
        assert!(matches!(
            run.body(&[0u8; 24]),
            Err(FileError::Overrun { extra: 8 })
        ));
        // Fewer, which is a file that shrank under the sender: the frame
        // cannot be closed and the caller must close the link.
        let mut run = DownloadStream::new(&ek, 1, 40, false).expect("framable");
        run.body(&[0u8; 24]).expect("the first 24");
        match run.finish() {
            Err(FileError::Truncated { got, want }) => assert_eq!((got, want), (24, 40)),
            other => panic!("expected a truncation, got {other:?}"),
        }
    }

    #[test]
    fn errors_say_which_field_refused_the_value() {
        assert!(PathError::ComponentTooLong { index: 1, len: 300 }
            .to_string()
            .contains("300 bytes"));
        assert!(PathError::TooManyComponents(70000)
            .to_string()
            .contains("u16be"));
        assert!(PathError::PathBlockTooLong(70000)
            .to_string()
            .contains("+0x46"));
        assert!(PathError::SizeTooLarge(1).to_string().contains("§7.4"));
        let e: FileError = PathError::TooManyComponents(70000).into();
        assert!(matches!(e, FileError::Path(_)));
        assert!(e.to_string().contains("u16be"));
        assert!(FileError::Unexpected {
            expected: 413,
            got: 1
        }
        .to_string()
        .contains("type-413"));
        assert!(FileError::WrongReference {
            expected: 1,
            got: 2
        }
        .to_string()
        .contains("field0"));
    }

    // --- the three additions the server port needed -----------------------

    #[test]
    fn the_412_parse_is_the_inverse_of_the_412_build() {
        let path = ["Uploads [UL]".to_string(), "hello.txt".to_string()];
        for double in [false, true] {
            let wire = build_download_request(&path, double).expect("encodes");
            let req = parse_download_request(&wire).expect("parses");
            assert_eq!(req.double_encrypt, double);
            assert_eq!(req.path.components, path);
            assert!(req.path.desync.is_none());
        }
    }

    #[test]
    fn a_412_without_its_header_is_dropped_rather_than_refused() {
        // §7.4: under 24 bytes the vendor answers nothing at all, so the parse
        // has to be able to say "there was no request here" distinctly from
        // "the request was bad".
        for n in 0..DOWNLOAD_HEADER_LEN {
            assert_eq!(parse_download_request(&vec![0u8; n]), None, "{n} bytes");
        }
        // Exactly 24 is a legal request naming the root, which resolves to a
        // folder and is refused later as "no such file" — not here.
        let req = parse_download_request(&[0u8; DOWNLOAD_HEADER_LEN]).expect("parses");
        assert!(req.path.components.is_empty());
    }

    #[test]
    fn only_bit_0_of_the_412_flag_byte_acts() {
        let mut wire = build_download_request(&["a".to_string()], false).expect("encodes");
        wire[DOWNLOAD_FLAG_OFF] = 0xFE;
        let req = parse_download_request(&wire).expect("parses");
        assert_eq!(req.flags, 0xFE);
        assert!(!req.double_encrypt, "bits 1-7 change nothing (§7.4)");
        wire[DOWNLOAD_FLAG_OFF] = 0xFF;
        assert!(parse_download_request(&wire).expect("parses").double_encrypt);
    }

    #[test]
    fn the_tagged_record_reproduces_the_292_byte_walk_of_63() {
        // §6.3's capture: four entries, 292 of 292 bytes consumed. The
        // arithmetic only closes with string 2 present on the two files that
        // have a settled type, which is what `build_file_record_tagged` sends
        // and what `build_file_record` suppresses.
        let file = |name: &str, tag: &str, size: u64| FileItem {
            size,
            kind_word: KIND_FILE,
            subtype: SUBTYPE_FILE,
            name: name.to_string(),
            type_tag: tag.to_string(),
            ..FileItem::default()
        };
        let items = vec![
            file("small.bin", "exttype/bin", 3),
            file("mid.bin", "exttype/bin", 1234),
            file("big.bin.prt", "", 0),
            FileItem {
                kind_word: KIND_FOLDER,
                subtype: SUBTYPE_PLAIN_FOLDER,
                name: "ProbeFolder".to_string(),
                // A caller may well have "folder" here for a 410; a listing
                // must still not carry it.
                type_tag: "folder".to_string(),
                ..FileItem::default()
            },
        ];
        let payload = build_file_list_tagged(&items);
        assert_eq!(payload.len(), 292, "§6.3 walked 292 of 292 bytes");
        assert_eq!(build_file_list(&items).len(), 272, "the tagless form is 272");

        // And it parses back to what went in, with the tag on the two files.
        let back = parse_file_list(&payload);
        assert!(back.desync.is_none(), "{:?}", back.desync);
        assert_eq!(back.count, 4);
        let tags: Vec<&str> = back.items.iter().map(|i| i.type_tag.as_str()).collect();
        assert_eq!(tags, ["exttype/bin", "exttype/bin", "", ""]);
        assert_eq!(back.items[3].size, FOLDER_SIZE);
    }

    #[test]
    fn a_listing_sends_both_of_the_vendors_file_subtypes() {
        // Read off a stock vendor server listing two files in one 401:
        //
        //   blob.bin    kind=00000001 +0x30=0000 +0x34=00 tag "exttype/bin"
        //   readme.txt  kind=00000001 +0x30=0000 +0x34=10 no tag
        //
        // Both bytes in one reply, which is what settles §6.3's "0 on files"
        // against §7.3's `0x10`: neither table is stale, the byte is the kind
        // the server settled on. Ours sent `0x10` for both, because the encoder
        // read a subtype of 0 as "the caller said nothing" - so the client drew
        // a text document where the vendor draws a blank sheet, and its Kind
        // column was empty because the tag went out with it.
        //
        // Timestamps are left at zero so the vector is about `+0x20`, `+0x30`,
        // `+0x34` and the two strings and nothing else. `0x00` is spelled as a
        // literal here on purpose: `kdx-server` owns the name for it
        // (`SUBTYPE_UNTYPED_FILE`) together with the rule for which files get
        // it, and this module only has to be able to send the byte.
        let blob = FileItem {
            size: 3,
            kind_word: KIND_FILE,
            subtype: 0x00,
            name: "blob.bin".to_string(),
            type_tag: "exttype/bin".to_string(),
            ..FileItem::default()
        };
        let readme = FileItem {
            size: 5,
            kind_word: KIND_FILE,
            subtype: SUBTYPE_FILE,
            name: "readme.txt".to_string(),
            // A file the server has a kind for carries no string 2.
            type_tag: String::new(),
            ..FileItem::default()
        };
        let payload = build_file_list_tagged(&[blob.clone(), readme.clone()]);
        assert_eq!(
            hexs(&payload),
            concat!(
                "0000000200000000000000030000000000000000000000000000000000000000",
                "00000000000000010000000000000000000000000000000000080b00626c6f62",
                "2e62696e657874747970652f62696e0000000000000000050000000000000000",
                "0000000000000000000000000000000000000001000000000000000000000000",
                "00000000100a0000726561646d652e7478740000",
            )
        );

        // The four pinned facts, named rather than left inside the hex: the
        // records are at 4 and 4+round4(0x38+8+11).
        let (blob_rec, readme_rec) = (&payload[4..4 + 0x4c], &payload[4 + 0x4c..]);
        for rec in [blob_rec, readme_rec] {
            assert_eq!(hexs(&rec[0x20..0x24]), "00000001", "kind");
            assert_eq!(hexs(&rec[0x30..0x32]), "0000", "item id");
        }
        assert_eq!(blob_rec[0x34], 0x00, "a file with no settled kind");
        assert_eq!(readme_rec[0x34], SUBTYPE_FILE, "a file with one");

        // And it walks back to what went in, tag and all.
        let back = parse_file_list(&payload);
        assert_eq!(back.desync, None, "the walk must land on the end");
        assert_eq!(back.items, vec![blob.clone(), readme.clone()]);

        // The tag is copied through and never derived: a tag this port could
        // not have guessed survives, and one that is empty stays empty.
        let odd = FileItem {
            type_tag: "exttype/made-up".to_string(),
            ..blob.clone()
        };
        assert_eq!(
            parse_file_info(&build_file_record_tagged(&odd))
                .expect("our own record parses")
                .type_tag,
            "exttype/made-up"
        );

        // Nothing else moves. A caller that fills nothing in still gets the
        // subtype it got before this change...
        let unsaid = FileItem {
            kind_word: KIND_FILE,
            name: "quiet.bin".to_string(),
            ..FileItem::default()
        };
        assert_eq!(build_file_record_tagged(&unsaid)[0x34], SUBTYPE_FILE);
        assert_eq!(build_file_record(&unsaid)[0x34], SUBTYPE_FILE);
        // ...and a 410 for the same binary keeps `0x10` and its tag, which is
        // the half of the vendor's shape that was already right.
        let info = build_file_info(&FileItem {
            subtype: SUBTYPE_FILE,
            ..blob
        });
        assert_eq!(info[0x34], SUBTYPE_FILE);
        assert_eq!(
            parse_file_info(&info).expect("our own 410 parses").type_tag,
            "exttype/bin"
        );
    }

    // --- §7.4: reading a 415 -----------------------------------------------

    /// The four refusals, each an offset that a lenient reader would have
    /// invented a value for.
    #[test]
    fn a_415_that_does_not_add_up_is_none_rather_than_a_guess() {
        let good = build_upload_request(&UploadRequest {
            dest: &["Uploads [UL]"],
            filename: "hello.txt",
            mime: "text/plain",
            ftype: "TEXT",
            creator: "ttxt",
            size: 1147,
            created: 1,
            modified: 2,
        })
        .expect("encodes");
        assert!(parse_upload_request(&good).is_some(), "the control case");

        // Shorter than the fixed header.
        assert_eq!(parse_upload_request(&good[..UPLOAD_HEADER_LEN - 1]), None);
        // A string length that runs past the end. `0xff` for the filename is
        // more than the payload holds, and the Python's `body[a:b]` would hand
        // back a short slice and carry on with a truncated name.
        let mut short_string = good.clone();
        short_string[UPLOAD_STRING_LENS] = 0xff;
        assert_eq!(parse_upload_request(&short_string), None);
        // A declared path block that runs past the end. This is the one that
        // matters most: it is the length the *server* slices the destination
        // out of.
        let mut long_block = good.clone();
        long_block[UPLOAD_PATH_LEN_OFF] = 0xff;
        long_block[UPLOAD_PATH_LEN_OFF + 1] = 0xff;
        assert_eq!(parse_upload_request(&long_block), None);
        // An empty payload is not a 415 either — and it is what a peer that
        // sends a bare 415 header sends.
        assert_eq!(parse_upload_request(&[]), None);
    }

    /// The path block is found by **walking** the four strings, not by
    /// indexing a constant.
    ///
    /// Rule 5 of `docs/HANDOFF.md`: give the strings distinct lengths, or a wrong
    /// stride walks correctly by coincidence. 2/5/9/3 here, and the assertion
    /// is on the offset itself rather than only on what came out of it.
    #[test]
    fn the_415_path_block_starts_after_four_strings_of_different_lengths() {
        let req = UploadRequest {
            dest: &["a", "bb", "ccc"],
            filename: "ab",
            mime: "cdefg",
            ftype: "hijklmnop",
            creator: "qrs",
            size: 7,
            created: 8,
            modified: 9,
        };
        let body = build_upload_request(&req).expect("encodes");
        let head = parse_upload_request(&body).expect("parses");
        assert_eq!(head.path_at, UPLOAD_HEADER_LEN + 2 + 5 + 9 + 3);
        assert_eq!(head.filename, "ab");
        assert_eq!(head.mime, "cdefg");
        assert_eq!(head.ftype, "hijklmnop");
        assert_eq!(head.creator, "qrs");
        assert_eq!(head.dest.components, ["a", "bb", "ccc"]);
        // Every byte accounted for (rule 4).
        assert_eq!(head.path_at + head.path_len, body.len());
    }

    /// An upload into the share root: the destination block is the two zero
    /// bytes `build_path(&[])` writes, and the components are empty.
    #[test]
    fn a_415_for_the_root_carries_an_empty_path_block_and_not_no_block() {
        let empty: [&str; 0] = [];
        let body = build_upload_request(&UploadRequest::new(&empty, "a.txt", 0)).expect("encodes");
        let head = parse_upload_request(&body).expect("parses");
        assert_eq!(head.path_len, 2, "a count of zero is still two bytes");
        assert!(head.dest.components.is_empty());
        assert_eq!(head.path_at + head.path_len, body.len());
    }

    /// A filename this parser will not judge, and a `size` nothing may be
    /// allocated from.
    #[test]
    fn a_415_hands_a_hostile_name_and_a_huge_size_straight_through() {
        // `check_component` is the one place that rule lives (kdx-server), so
        // the parser's job here is to hand the bytes back unchanged rather
        // than to sanitise them halfway.
        let body = build_upload_request(&UploadRequest {
            dest: &[],
            filename: "../../etc/passwd",
            mime: DEFAULT_MIME,
            ftype: "",
            creator: "",
            size: u64::MAX,
            created: 0,
            modified: 0,
        })
        .expect("encodes");
        let head = parse_upload_request(&body).expect("parses");
        assert_eq!(head.filename, "../../etc/passwd");
        assert_eq!(head.size, u64::MAX);
        // And the cap it feeds saturates rather than wrapping to nothing.
        assert_eq!(upload_payload_cap(head.size), u32::MAX);
    }

    /// The cap a 417 is read under: the file's remainder, floored so that a
    /// refusal still fits and saturated so that a huge declaration cannot
    /// wrap.
    #[test]
    fn the_417_cap_is_the_remainder_floored_and_saturated() {
        assert_eq!(upload_payload_cap(0), TRANSFER_CONTROL_FLOOR);
        assert_eq!(upload_payload_cap(1), TRANSFER_CONTROL_FLOOR);
        assert_eq!(
            upload_payload_cap(u64::from(TRANSFER_CONTROL_FLOOR) + 1),
            TRANSFER_CONTROL_FLOOR + 1
        );
        assert_eq!(upload_payload_cap(200_003), 200_003);
        assert_eq!(upload_payload_cap(FRAME_PAYLOAD_MAX), u32::MAX);
        // Above the frame ceiling it stops at the ceiling instead of wrapping
        // to a small number, which is the failure mode `as u32` would have.
        assert_eq!(upload_payload_cap(FRAME_PAYLOAD_MAX + 1), u32::MAX);
        assert_eq!(upload_payload_cap(u64::MAX), u32::MAX);
        // Unlike the download side there is no `round16` allowance: nothing
        // in §7.4 double-encrypts an upload. 200 003 is deliberately not a
        // multiple of 16, which is the only size at which the two differ.
        assert_eq!(download_payload_cap(200_003, true), 200_016);
        assert_eq!(upload_payload_cap(200_003), 200_003);
    }
}
