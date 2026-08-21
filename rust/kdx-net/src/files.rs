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

use std::fmt;

use kdx_proto::cipher::ecb_encrypt;
use kdx_proto::frame::Header;
use kdx_proto::keyderive::MASTER_LEN;

use crate::conn::{Conn, ConnError};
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
    /// 402 Create Folder. §7.3 marks its body a `GUESS`; nothing here builds
    /// one, and the code is named so a dispatcher can answer it.
    pub const CREATE_FOLDER: u32 = 402;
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
/// `+0x34` on a **file**.
///
/// §6.3's table in protocol.md still says "0 on files" and §7.3's table says
/// `0x10`. `captures/real-401.bin` record 3 (`hello.txt`) reads `0x10` and
/// `impl/kdxsrv` writes `0x10`, so §7.3 and the capture win; §6.3's claim is
/// stale. The Python's `parse_file_record` carries the stale wording as a
/// comment while its own parse returns 16, which is why the comment is not
/// carried across.
pub const SUBTYPE_FILE: u8 = 0x10;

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

/// The vendor's download block: `[conn+0x1a0] = 0x10000`, 64 KiB (§7.4).
/// `impl/kdxsrv/server.py` mirrors it, so a server built on this module sends
/// the same shape.
pub const TRANSFER_BLOCK: usize = 0x10000;

/// How much of the one 417 frame to hand the socket per write.
///
/// **Not a protocol constant.** §7.4 is `CONFIRMED` that the whole remaining
/// file goes in a *single* 417 frame however large — a second one kills the
/// connection — so the slicing happens at the socket and never at the frame.
/// This is `impl/kdx/client.py`'s `SLICE`, and it exists so that progress and
/// a Pause key stay responsive while one 16 MB frame is written.
pub const UPLOAD_SLICE: usize = 64 << 10;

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
    /// Never returned by this module: [`Download::next_chunk`] ends the run
    /// and [`Download::complete`] says whether it ended early, because only
    /// the caller's loop knows it has stopped asking. It lives here so that
    /// the CLI has one error type and does not invent a second — the Python
    /// returns the short file silently and reports nothing at all.
    Truncated { got: u64, want: u64 },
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

// --- §6.3 the item record, 400 / 401 / 409 / 410 ---------------------------

/// One entry in a 401 File List or a 410 File/Folder Info (§6.3).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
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
    /// `u8` at `+0x34`: 3 plain folder, 4 drop box, 5 uploads, `0x10` file.
    pub subtype: u8,
    /// String 1.
    pub name: String,
    /// String 2 — the derived type tag (`"folder"`, `"exttype/bin"`).
    ///
    /// **Always empty in a 401**: a listing carries no type string, on files
    /// as well as folders. It appears only in 410 Info, so a browser that
    /// shows a type column has to fetch a 410 per item or derive the tag
    /// itself. `LIKELY` (§6.3) that the tag is derived from the extension
    /// rather than being the mime type given at upload: files uploaded as
    /// `application/octet-stream` come back as `exttype/bin`.
    pub type_tag: String,
    /// String 3 — zero-length in every capture, carried so that a walk which
    /// meets one does not lose it.
    pub extra: String,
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
    // stalls on. Same for the subtype, where 0 is §6.3's stale claim about
    // files (see SUBTYPE_FILE) and never appears on the wire.
    let kind_word = if item.kind_word == 0 {
        if is_folder {
            KIND_FOLDER
        } else {
            KIND_FILE
        }
    } else {
        item.kind_word
    };
    let subtype = if item.subtype == 0 {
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
/// impose whatever ceiling the caller has.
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
    /// A payload whose length is not a block multiple is a hostile or broken
    /// peer, since a real server always pads: it becomes
    /// [`FileError::Malformed`] and never a panic. A server sending more bytes
    /// than the 413 promised is trimmed rather than trusted; one sending fewer
    /// ends the run with [`Download::complete`] false.
    pub fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, FileError> {
        if self.done >= self.meta.size {
            return Ok(None);
        }
        let (hdr, payload) = read_expecting(&mut self.conn, op::DOWNLOAD_D)?;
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
        let mut chunk = if self.double_encrypt {
            ecb_encrypt(self.conn.key(), &payload).ok_or(FileError::Malformed(
                "a double-encrypted 414 payload is a whole number of 16-byte blocks, and this \
                 one is not - a real server pads the chunk before applying the layer (§7.4)",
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
    conn.send_message(op::DOWNLOAD, &request)?;
    let (hdr, payload) = read_expecting(&mut conn, op::DOWNLOAD_R)?;
    let meta = parse_download_reply(&payload).ok_or(FileError::Malformed(
        "a 413 is a 0x4c-byte header and two declared strings (§7.4), and this payload is \
         shorter than the lengths it declares",
    ))?;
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

    use kdx_proto::cipher::{ecb_decrypt, ExpandedKey};
    use kdx_proto::frame;
    use kdx_proto::keyderive::master_key;
    use kdx_proto::keysched::expand;

    use crate::messages::KDX_EPOCH_TO_UNIX_MS;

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
        // A listing carries no type string, on files as well as folders.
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
        let (conn, far, ek) = pair();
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
        // A real server always pads, so this is a hostile or broken peer -
        // and ecb_encrypt returning None must never become an unwrap.
        put(&mut far, &ek, op::DOWNLOAD_D, 0x1234, &[0u8; 24]);
        assert!(matches!(
            dl.next_chunk(),
            Err(FileError::Malformed(_))
        ));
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
}
