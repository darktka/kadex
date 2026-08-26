//! §6.7/§6.7a — the `%KDXSSTG` server settings blob, 170/171/172/173.
//!
//! # Settings are written **whole**
//!
//! There is no per-field update message. A client reads a 171, edits the blob
//! it was given, and sends the whole thing back as a 172 — which is also what
//! keeps the parts nobody has decoded (greeting, allow/deny lists, trackers,
//! history) intact. That makes this the strictest fetch-modify-send in the
//! protocol: everything this module does not understand has to survive it.
//!
//! The blob is byte-for-byte the server's own `KDXServer.stg`, so the on-wire
//! message and the on-disk file are one serialisation.
//!
//! # The read blob and the write blob differ in a fixed way
//!
//! §6.7a measured it by saving *unchanged* settings from the vendor's client and
//! diffing the 172 against the 171 it had just received — five bytes and a
//! four-byte tail:
//!
//! | Offset | in a 171 | in a 172 |
//! |---|---|---|
//! | `+0x28` | 0 | 4 |
//! | `+0x34` | `strings_end` | `strings_end + 4` |
//! | `+0x44` | `strings_end` | 0 |
//! | `+0x68` | a status word the server fills in | 0 |
//! | tail | — | four zero bytes appended |
//!
//! # What this refuses, and why refusing is the safe direction
//!
//! A blob carrying bytes **after** the string area is refused rather than
//! rewritten. A stock server's section offsets all point at the end, but one
//! with a greeting or an address list would produce such a blob — and
//! rewriting the length words while dropping what follows them would corrupt
//! that server's settings silently. Refusing costs a client the ability to edit
//! that server; guessing costs the server its configuration.

use crate::messages::{be16, be32, round4, text, wire_capped};

/// The message types.
pub mod op {
    /// 170 Get Server Settings — empty.
    pub const GET: u32 = 170;
    /// 171 Server Settings Info — the whole blob.
    pub const INFO: u32 = 171;
    /// 172 Set Server Settings — the whole blob, transformed.
    pub const SET: u32 = 172;
    /// 173 Set Server Settings Done — empty.
    pub const SAVED: u32 = 173;
}

/// `%KDXSSTG`.
pub const MAGIC: [u8; 8] = *b"%KDXSSTG";

/// The header size the blob declares at `+0x0c`, always.
pub const HEADER_SIZE: u32 = 0x70;

/// Where the string-length table starts.
pub const LENGTH_TABLE: usize = 0xc0;

/// Where the strings themselves start.
pub const STRINGS: usize = 0xcc;

/// The two entries of the length table this module names. The other ten are
/// carried and not interpreted.
const NAME_LEN_AT: usize = 0xc2;
const DESC_LEN_AT: usize = 0xc3;

/// The settings a client can edit, and the blob they came out of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// **The whole 171, verbatim.** Everything below is a view of it, and
    /// [`build_set`] edits a copy of this rather than composing a new one.
    pub blob: Vec<u8>,
    pub name: String,
    pub description: String,
    /// `u16be` at `+0x96`. Changing it makes a real server bind the new port
    /// after a restart, so this is persisted and acted on rather than echoed.
    pub port: u16,
}

/// Where the strings end, which is also the blob's length in a 171.
fn strings_end(blob: &[u8]) -> Option<usize> {
    let table = blob.get(LENGTH_TABLE..LENGTH_TABLE + 12)?;
    let total: usize = table.iter().map(|b| *b as usize).sum();
    Some(round4(STRINGS + total))
}

/// Read a 171.
///
/// `None` for anything that is not a `%KDXSSTG` blob, or whose declared string
/// lengths do not fit — a settings blob is the one message where acting on a
/// half-understood record rewrites a server's configuration.
pub fn parse_info(blob: &[u8]) -> Option<Settings> {
    if blob.get(..8)? != MAGIC {
        return None;
    }
    if be32(blob, 0x0c)? != HEADER_SIZE {
        return None;
    }
    let end = strings_end(blob)?;
    if end > blob.len() {
        return None;
    }
    let table = blob.get(LENGTH_TABLE..LENGTH_TABLE + 12)?;
    // The strings are laid out in table order, so a name at index 2 starts
    // after whatever indices 0 and 1 declared.
    let before: usize = table[..2].iter().map(|b| *b as usize).sum();
    let nl = *blob.get(NAME_LEN_AT)? as usize;
    let dl = *blob.get(DESC_LEN_AT)? as usize;
    let a = STRINGS + before;
    let b = a.checked_add(nl)?;
    let c = b.checked_add(dl)?;
    if c > blob.len() {
        return None;
    }
    Some(Settings {
        blob: blob.to_vec(),
        name: text(blob.get(a..b)?),
        description: text(blob.get(b..c)?),
        port: be16(blob, 0x96)?,
    })
}

/// Why a 172 could not be built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetError {
    /// The blob carries bytes after the string area — see the module header.
    TrailingSection(usize),
    /// A name or description longer than its `u8` length can describe.
    StringTooLong { what: &'static str, len: usize },
    /// The blob does not parse.
    Malformed,
}

/// Build a 172 from a 171 and the edited fields.
///
/// The strings are rebuilt in place, which moves everything after them — so
/// this rewrites the four length words as well, and that is exactly why a blob
/// with anything past the string area is refused instead.
pub fn build_set(s: &Settings) -> Result<Vec<u8>, SetError> {
    let Some(end) = strings_end(&s.blob) else {
        return Err(SetError::Malformed);
    };
    if s.blob.len() > end {
        return Err(SetError::TrailingSection(s.blob.len() - end));
    }
    let name = wire_capped(&s.name, 0xFF);
    let desc = wire_capped(&s.description, 0xFF);
    if s.name.len() > 0xFF {
        return Err(SetError::StringTooLong {
            what: "server name",
            len: s.name.len(),
        });
    }
    if s.description.len() > 0xFF {
        return Err(SetError::StringTooLong {
            what: "description",
            len: s.description.len(),
        });
    }

    let table = s.blob.get(LENGTH_TABLE..LENGTH_TABLE + 12).ok_or(SetError::Malformed)?;
    let before: usize = table[..2].iter().map(|b| *b as usize).sum();
    let old_nl = s.blob[NAME_LEN_AT] as usize;
    let old_dl = s.blob[DESC_LEN_AT] as usize;
    let after_at = STRINGS + before + old_nl + old_dl;
    let tail: Vec<u8> = s.blob.get(after_at..end).unwrap_or(&[]).to_vec();

    let mut out = s.blob[..STRINGS + before].to_vec();
    out.extend_from_slice(&name);
    out.extend_from_slice(&desc);
    out.extend_from_slice(&tail);
    out[NAME_LEN_AT] = name.len() as u8;
    out[DESC_LEN_AT] = desc.len() as u8;
    out[0x96..0x98].copy_from_slice(&s.port.to_be_bytes());
    // Pad the string area back to 4, since `strings_end` is a round4.
    out.resize(round4(out.len()), 0);
    let new_end = out.len() as u32;

    // §6.7a's five bytes, and then the four-byte tail.
    out[0x10..0x14].copy_from_slice(&(new_end - HEADER_SIZE).to_be_bytes());
    for at in [0x14, 0x1c, 0x24] {
        out[at..at + 4].copy_from_slice(&new_end.to_be_bytes());
    }
    out[0x28..0x2c].copy_from_slice(&4u32.to_be_bytes());
    out[0x34..0x38].copy_from_slice(&(new_end + 4).to_be_bytes());
    out[0x44..0x48].copy_from_slice(&0u32.to_be_bytes());
    out[0x68..0x6c].copy_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&[0u8; 4]);
    Ok(out)
}

/// Build a 171 from scratch — what a server that has no `.stg` file sends.
///
/// **Only the fields this module names are filled in**, and every other byte is
/// zero. That is honest rather than lazy: a blob with invented values in the
/// eleven `??` words would be this server asserting things about itself that
/// nobody has decoded, and a client editing it would send them back.
///
/// The two `??` timestamps at `+0x10` and `+0x18` are left zero for the same
/// reason. A real server's carry `0x3a2`-shaped values; what they are is `OPEN`.
pub fn build_info(name: &str, description: &str, port: u16) -> Vec<u8> {
    let nm = wire_capped(name, 0xFF);
    let ds = wire_capped(description, 0xFF);
    let mut out = vec![0u8; STRINGS];
    out[..8].copy_from_slice(&MAGIC);
    out[0x0c..0x10].copy_from_slice(&HEADER_SIZE.to_be_bytes());
    out[0x96..0x98].copy_from_slice(&port.to_be_bytes());
    // The table is twelve `u8`s and this server uses two of them; the strings
    // follow in table order, so with indices 0 and 1 empty the name is first.
    out[NAME_LEN_AT] = nm.len() as u8;
    out[DESC_LEN_AT] = ds.len() as u8;
    out.extend_from_slice(&nm);
    out.extend_from_slice(&ds);
    out.resize(round4(out.len()), 0);
    let end = out.len() as u32;
    out[0x10..0x14].copy_from_slice(&(end - HEADER_SIZE).to_be_bytes());
    for at in [0x14usize, 0x1c, 0x24] {
        out[at..at + 4].copy_from_slice(&end.to_be_bytes());
    }
    // §6.7a's read-blob values: `+0x28` is 0 and `+0x44` is strings_end. A
    // server that sent the WRITE blob's values here would be answering a 170
    // with a 172.
    out[0x44..0x48].copy_from_slice(&end.to_be_bytes());
    out
}

/// Read a 172 a client sent back: the blob is everything but the four-byte
/// tail, and the transform's own bytes are undone.
///
/// **The tail is dropped and not trusted as data.** §6.7a says a 172 is the
/// blob plus four zero bytes; a server that kept them would grow its settings
/// file by four bytes on every save.
pub fn parse_set(payload: &[u8]) -> Option<Settings> {
    // A 172 is at least a header and the four-byte tail.
    let body = payload.get(..payload.len().checked_sub(4)?)?;
    let mut s = parse_info(body)?;
    // Put the read blob's values back, so what is stored is what a 170 should
    // answer with rather than what a 172 carried.
    let end = strings_end(&s.blob)? as u32;
    let blob = &mut s.blob;
    blob[0x28..0x2c].copy_from_slice(&0u32.to_be_bytes());
    blob[0x34..0x38].copy_from_slice(&end.to_be_bytes());
    blob[0x44..0x48].copy_from_slice(&end.to_be_bytes());
    Some(s)
}

/// Build a 107 Server Greeting: four zero bytes, then the text.
///
/// **No length prefix** — the payload's own length delimits it — and it must
/// carry PUSH framing: it is sent unasked at login and again as the whole
/// answer to a 112, with no type-1 beside it.
pub fn build_greeting(text: &str) -> Vec<u8> {
    let mut out = vec![0u8; 4];
    out.extend_from_slice(&wire_capped(text, 0x4000));
    out
}

/// Read a 107.
pub fn parse_greeting(payload: &[u8]) -> String {
    payload.get(4..).map(text).unwrap_or_default()
}
