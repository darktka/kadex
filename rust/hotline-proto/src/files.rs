//! Files on the wire (`docs/hotline-protocol.md` §9): paths, listing entries,
//! dates, the HTXF header, and the flattened file object a transfer
//! carries. Byte layout only; `hotline-net::transfer` moves the bytes.

use crate::DecodeError;

/// A folder's type code in a listing (§9.2).
pub const FLDR: [u8; 4] = *b"fldr";

/// The Mac epoch, 1904-01-01 00:00, as Unix seconds (§9.3a).
pub const MAC_EPOCH_UNIX: i64 = -2_082_844_800;

/// A type and creator for a file name, by its extension — the table Mobius
/// uses (§9.2), so a file this client uploads is typed the way the server
/// would have typed it. `TEXT`/`TTXT` for anything else.
pub fn type_for_name(name: &[u8]) -> ([u8; 4], [u8; 4]) {
    let lower = String::from_utf8_lossy(name).to_ascii_lowercase();
    let ext = lower.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    let (t, c): (&[u8; 4], &[u8; 4]) = match ext {
        "sit" => (b"SIT!", b"SIT!"),
        "pdf" => (b"PDF ", b"CARO"),
        "gif" => (b"GIFf", b"ogle"),
        "txt" => (b"TEXT", b"ttxt"),
        "zip" => (b"ZIP ", b"SITx"),
        "tgz" => (b"Gzip", b"SITx"),
        "hqx" => (b"TEXT", b"SITx"),
        "jpg" | "jpeg" => (b"JPEG", b"ogle"),
        "img" => (b"rohd", b"ddsk"),
        "sea" => (b"APPL", b"aust"),
        "mov" => (b"MooV", b"TVOD"),
        _ => (b"TEXT", b"TTXT"),
    };
    (*t, *c)
}

// ===========================================================================
// §9.1 paths
// ===========================================================================

/// Encode a 202 File Path: a count, then `00 00`, a ONE-byte length, and
/// the name, per component. A component over 255 bytes cannot be carried
/// and is refused rather than cut.
pub fn encode_file_path(components: &[&[u8]]) -> Result<Vec<u8>, DecodeError> {
    let mut out = Vec::new();
    out.extend_from_slice(&(components.len() as u16).to_be_bytes());
    for c in components {
        if c.len() > 255 {
            return Err(DecodeError::Size { declared: 255, got: c.len() });
        }
        out.extend_from_slice(&[0, 0, c.len() as u8]);
        out.extend_from_slice(c);
    }
    Ok(out)
}

/// Decode a 202. Empty data is the root.
pub fn decode_file_path(data: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
    if data.is_empty() {
        return Ok(Vec::new());
    }
    if data.len() < 2 {
        return Err(DecodeError::Short(data.len()));
    }
    let count = u16::from_be_bytes([data[0], data[1]]) as usize;
    let mut out = Vec::with_capacity(count.min(64));
    let mut at = 2;
    for n in 0..count {
        if data.len() < at + 3 {
            return Err(DecodeError::FieldShort { index: n, at });
        }
        let len = data[at + 2] as usize;
        at += 3;
        if data.len() < at + len {
            return Err(DecodeError::FieldShort { index: n, at });
        }
        out.push(data[at..at + len].to_vec());
        at += len;
    }
    if at != data.len() {
        return Err(DecodeError::Trailing(data.len() - at));
    }
    Ok(out)
}

// ===========================================================================
// §9.2 a listing entry
// ===========================================================================

/// One 200 File Name With Info.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileEntry {
    pub type_code: [u8; 4],
    pub creator: [u8; 4],
    /// Bytes for a file (data and resource forks together); the number of
    /// entries for a folder.
    pub size: u32,
    pub script: u16,
    pub name: Vec<u8>,
}

impl FileEntry {
    pub const HEAD: usize = 20;

    pub fn decode(data: &[u8]) -> Result<FileEntry, DecodeError> {
        if data.len() < Self::HEAD {
            return Err(DecodeError::Short(data.len()));
        }
        let name_len = u16::from_be_bytes([data[18], data[19]]) as usize;
        if data.len() != Self::HEAD + name_len {
            return Err(DecodeError::Size { declared: Self::HEAD + name_len, got: data.len() });
        }
        Ok(FileEntry {
            type_code: data[0..4].try_into().unwrap(),
            creator: data[4..8].try_into().unwrap(),
            size: u32::from_be_bytes(data[8..12].try_into().unwrap()),
            script: u16::from_be_bytes([data[16], data[17]]),
            name: data[Self::HEAD..].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEAD + self.name.len());
        out.extend_from_slice(&self.type_code);
        out.extend_from_slice(&self.creator);
        out.extend_from_slice(&self.size.to_be_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&self.script.to_be_bytes());
        out.extend_from_slice(&(self.name.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.name);
        out
    }

    pub fn is_folder(&self) -> bool {
        self.type_code == FLDR
    }

    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    /// The four letters as text, for a type column.
    pub fn type_text(&self) -> String {
        String::from_utf8_lossy(&self.type_code).trim_end().to_string()
    }
}

// ===========================================================================
// §9.3a dates
// ===========================================================================

/// An 8-byte date as Unix seconds: the u32 at +4 is seconds since the Mac
/// epoch. The zone is the server's, which the wire does not say.
pub fn time_to_unix(b: &[u8]) -> Option<i64> {
    if b.len() != 8 {
        return None;
    }
    let secs = u32::from_be_bytes(b[4..8].try_into().unwrap()) as i64;
    Some(MAC_EPOCH_UNIX + secs)
}

/// The 8 bytes for a Unix time: the year, `00 00`, and seconds since the
/// Mac epoch. A time before 1904 or past 2040 cannot be carried; it is
/// clamped rather than wrapped.
pub fn unix_to_time(unix: i64) -> [u8; 8] {
    let secs = (unix - MAC_EPOCH_UNIX).clamp(0, u32::MAX as i64) as u32;
    // Civil year from Unix days (Howard Hinnant's algorithm), enough for the
    // redundant field nobody reads.
    let days = unix.div_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    if mp >= 10 {
        year += 1;
    }
    let mut out = [0u8; 8];
    out[..2].copy_from_slice(&(year.clamp(0, u16::MAX as i64) as u16).to_be_bytes());
    out[4..].copy_from_slice(&secs.to_be_bytes());
    out
}

// ===========================================================================
// §9.4 the HTXF header
// ===========================================================================

pub const HTXF_LEN: usize = 16;

/// The 16 bytes a client writes first on the transfer connection.
pub fn htxf_header(reference: u32, data_size: u32) -> [u8; HTXF_LEN] {
    let mut out = [0u8; HTXF_LEN];
    out[..4].copy_from_slice(b"HTXF");
    out[4..8].copy_from_slice(&reference.to_be_bytes());
    out[8..12].copy_from_slice(&data_size.to_be_bytes());
    out
}

// ===========================================================================
// §9.5 the flattened file object
// ===========================================================================

pub const FILP_HEADER_LEN: usize = 24;
pub const FORK_HEADER_LEN: usize = 16;
/// The INFO fork's fixed part, before the name.
pub const INFO_FORK_MIN: usize = 72;

pub const FORK_INFO: [u8; 4] = *b"INFO";
pub const FORK_DATA: [u8; 4] = *b"DATA";
pub const FORK_MACR: [u8; 4] = *b"MACR";

/// The `FILP` header: the fork count is all it says.
pub fn decode_filp_header(b: &[u8; FILP_HEADER_LEN]) -> Result<u16, DecodeError> {
    if &b[..4] != b"FILP" {
        return Err(DecodeError::IsReply(b[0]));
    }
    Ok(u16::from_be_bytes([b[22], b[23]]))
}

pub fn encode_filp_header(fork_count: u16) -> [u8; FILP_HEADER_LEN] {
    let mut out = [0u8; FILP_HEADER_LEN];
    out[..4].copy_from_slice(b"FILP");
    out[4..6].copy_from_slice(&1u16.to_be_bytes());
    out[22..].copy_from_slice(&fork_count.to_be_bytes());
    out
}

/// A fork header: its type and how many bytes follow.
pub fn decode_fork_header(b: &[u8; FORK_HEADER_LEN]) -> ([u8; 4], u32) {
    (b[..4].try_into().unwrap(), u32::from_be_bytes(b[12..16].try_into().unwrap()))
}

pub fn encode_fork_header(fork: [u8; 4], size: u32) -> [u8; FORK_HEADER_LEN] {
    let mut out = [0u8; FORK_HEADER_LEN];
    out[..4].copy_from_slice(&fork);
    out[12..].copy_from_slice(&size.to_be_bytes());
    out
}

/// The INFO fork: what the file is called and when it was touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfoFork {
    pub platform: [u8; 4],
    pub type_code: [u8; 4],
    pub creator: [u8; 4],
    pub flags: [u8; 4],
    pub platform_flags: [u8; 4],
    pub created: [u8; 8],
    pub modified: [u8; 8],
    pub name_script: u16,
    pub name: Vec<u8>,
    pub comment: Vec<u8>,
}

impl InfoFork {
    /// What this client writes for a file it uploads: the Mac platform (what
    /// Mobius writes too), a plain text type unless the caller knows better,
    /// both dates the local modification time, no comment.
    pub fn new(name: &[u8], type_code: [u8; 4], creator: [u8; 4], modified_unix: i64) -> InfoFork {
        let when = unix_to_time(modified_unix);
        InfoFork {
            platform: *b"AMAC",
            type_code,
            creator,
            flags: [0; 4],
            platform_flags: [0, 0, 1, 0],
            created: when,
            modified: when,
            name_script: 0,
            name: name.to_vec(),
            comment: Vec::new(),
        }
    }

    pub fn decode(b: &[u8]) -> Result<InfoFork, DecodeError> {
        if b.len() < INFO_FORK_MIN {
            return Err(DecodeError::Short(b.len()));
        }
        let name_len = u16::from_be_bytes([b[70], b[71]]) as usize;
        let name_end = INFO_FORK_MIN + name_len;
        if b.len() < name_end {
            return Err(DecodeError::FieldShort { index: 0, at: INFO_FORK_MIN });
        }
        // The comment and its length may be absent altogether on an old
        // writer (§9.5).
        let comment = if b.len() >= name_end + 2 {
            let len = u16::from_be_bytes([b[name_end], b[name_end + 1]]) as usize;
            if b.len() < name_end + 2 + len {
                return Err(DecodeError::FieldShort { index: 1, at: name_end + 2 });
            }
            b[name_end + 2..name_end + 2 + len].to_vec()
        } else {
            Vec::new()
        };
        Ok(InfoFork {
            platform: b[0..4].try_into().unwrap(),
            type_code: b[4..8].try_into().unwrap(),
            creator: b[8..12].try_into().unwrap(),
            flags: b[12..16].try_into().unwrap(),
            platform_flags: b[16..20].try_into().unwrap(),
            created: b[52..60].try_into().unwrap(),
            modified: b[60..68].try_into().unwrap(),
            name_script: u16::from_be_bytes([b[68], b[69]]),
            name: b[INFO_FORK_MIN..name_end].to_vec(),
            comment,
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.wire_len());
        out.extend_from_slice(&self.platform);
        out.extend_from_slice(&self.type_code);
        out.extend_from_slice(&self.creator);
        out.extend_from_slice(&self.flags);
        out.extend_from_slice(&self.platform_flags);
        out.extend_from_slice(&[0; 32]);
        out.extend_from_slice(&self.created);
        out.extend_from_slice(&self.modified);
        out.extend_from_slice(&self.name_script.to_be_bytes());
        out.extend_from_slice(&(self.name.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.name);
        out.extend_from_slice(&(self.comment.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.comment);
        out
    }

    /// `74 + name + comment`, what the INFO fork header's size says.
    pub fn wire_len(&self) -> usize {
        INFO_FORK_MIN + self.name.len() + 2 + self.comment.len()
    }

    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

/// The bytes before a file's data in an upload: the FILP header, the INFO
/// fork with its header, and the DATA fork header. The data follows, then
/// nothing (this client has no resource forks to send).
pub fn encode_flat_file_prefix(info: &InfoFork, data_size: u32) -> Vec<u8> {
    let body = info.encode();
    let mut out = Vec::with_capacity(FILP_HEADER_LEN + FORK_HEADER_LEN * 2 + body.len());
    out.extend_from_slice(&encode_filp_header(2));
    out.extend_from_slice(&encode_fork_header(FORK_INFO, body.len() as u32));
    out.extend_from_slice(&body);
    out.extend_from_slice(&encode_fork_header(FORK_DATA, data_size));
    out
}

/// The 108 Transfer Size of an upload: the prefix and the data.
pub fn upload_transfer_size(info: &InfoFork, data_size: u32) -> u32 {
    (FILP_HEADER_LEN + FORK_HEADER_LEN * 2 + info.wire_len()) as u32 + data_size
}

// ===========================================================================
// §9.6 resume data
// ===========================================================================

/// An `RFLT` saying the data fork is already had up to `offset`.
pub fn resume_data(offset: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(42 + 16);
    out.extend_from_slice(b"RFLT");
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&[0; 34]);
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&FORK_DATA);
    out.extend_from_slice(&offset.to_be_bytes());
    out.extend_from_slice(&[0; 8]);
    out
}

/// The DATA fork's offset out of an `RFLT`, if it has one.
pub fn resume_offset(b: &[u8]) -> Option<u32> {
    if b.len() < 42 || &b[..4] != b"RFLT" {
        return None;
    }
    let forks = u16::from_be_bytes([b[40], b[41]]) as usize;
    (0..forks)
        .map(|i| 42 + i * 16)
        .filter(|&at| b.len() >= at + 16)
        .find(|&at| b[at..at + 4] == FORK_DATA)
        .map(|at| u32::from_be_bytes(b[at + 4..at + 8].try_into().unwrap()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §9.1: a one-byte length, `00 00` before it, and the root is nothing.
    #[test]
    fn a_file_path_has_one_byte_lengths() {
        let p = encode_file_path(&[b"Uploads", b"sub folder"]).unwrap();
        let mut want = vec![0, 2, 0, 0, 7];
        want.extend_from_slice(b"Uploads");
        want.extend_from_slice(&[0, 0, 10]);
        want.extend_from_slice(b"sub folder");
        assert_eq!(p, want);
        let back = decode_file_path(&p).unwrap();
        assert_eq!(back, vec![b"Uploads".to_vec(), b"sub folder".to_vec()]);
        assert_eq!(decode_file_path(&[]).unwrap(), Vec::<Vec<u8>>::new());
        assert_eq!(encode_file_path(&[]).unwrap(), vec![0, 0]);
        assert!(encode_file_path(&[&[b'x'; 256]]).is_err(), "256 bytes cannot be carried");
        assert!(matches!(decode_file_path(&[0, 1, 0, 0, 9, b'a']), Err(DecodeError::FieldShort { .. })));
    }

    /// §9.2, byte for byte, a file and a folder.
    #[test]
    fn a_listing_entry_round_trips() {
        let bytes: Vec<u8> = [
            b"TEXT".as_slice(),
            b"ttxt",
            &[0, 0, 0x10, 0x00],
            &[0; 4],
            &[0, 0],
            &[0, 9],
            b"notes.txt",
        ]
        .concat();
        let e = FileEntry::decode(&bytes).unwrap();
        assert_eq!(e.type_code, *b"TEXT");
        assert_eq!(e.size, 4096);
        assert_eq!(e.name(), "notes.txt");
        assert!(!e.is_folder());
        assert_eq!(e.type_text(), "TEXT");
        assert_eq!(e.encode(), bytes);
        let f = FileEntry { type_code: FLDR, creator: [0; 4], size: 3, script: 0, name: b"Uploads".to_vec() };
        assert!(FileEntry::decode(&f.encode()).unwrap().is_folder());
        assert!(matches!(FileEntry::decode(&bytes[..19]), Err(DecodeError::Short(19))));
        assert!(matches!(FileEntry::decode(&bytes[..25]), Err(DecodeError::Size { .. })));
    }

    /// §9.3a: seconds since 1904 in the second word; the year is redundant.
    #[test]
    fn dates_are_mac_epoch_seconds() {
        // 2026-08-29 00:00:00 UTC = 1787961600 Unix.
        let unix = 1_787_961_600i64;
        let b = unix_to_time(unix);
        assert_eq!(&b[..2], &2026u16.to_be_bytes());
        assert_eq!(&b[2..4], &[0, 0]);
        assert_eq!(time_to_unix(&b), Some(unix));
        assert_eq!(time_to_unix(&[0; 8]), Some(MAC_EPOCH_UNIX));
        assert_eq!(time_to_unix(&[0; 7]), None);
        // Before the epoch clamps to it; the year field still says 1970.
        assert_eq!(time_to_unix(&unix_to_time(0)), Some(0));
        assert_eq!(&unix_to_time(0)[..2], &1970u16.to_be_bytes());
        assert_eq!(&unix_to_time(-3_000_000_000)[4..], &[0; 4]);
    }

    /// §9.4 and §9.5, byte for byte.
    #[test]
    fn the_transfer_headers_and_the_container() {
        let h = htxf_header(0xdead_beef, 100);
        assert_eq!(&h[..4], b"HTXF");
        assert_eq!(&h[4..8], &[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(&h[8..12], &[0, 0, 0, 100]);
        assert_eq!(&h[12..], &[0; 4]);

        let info = InfoFork::new(b"hi.txt", *b"TEXT", *b"ttxt", 1_787_961_600);
        let body = info.encode();
        assert_eq!(body.len(), 72 + 6 + 2);
        assert_eq!(info.wire_len(), 80);
        assert_eq!(&body[..4], b"AMAC");
        assert_eq!(&body[70..72], &[0, 6]);
        assert_eq!(&body[72..78], b"hi.txt");
        assert_eq!(&body[78..80], &[0, 0]);
        assert_eq!(InfoFork::decode(&body).unwrap(), info);
        // A writer that stops after the name is still read.
        let short = InfoFork::decode(&body[..78]).unwrap();
        assert_eq!(short.name, b"hi.txt");
        assert!(short.comment.is_empty());
        assert!(matches!(InfoFork::decode(&body[..71]), Err(DecodeError::Short(71))));

        let prefix = encode_flat_file_prefix(&info, 5);
        assert_eq!(prefix.len(), 24 + 16 + 80 + 16);
        assert_eq!(&prefix[..4], b"FILP");
        assert_eq!(&prefix[4..6], &[0, 1]);
        assert_eq!(&prefix[22..24], &[0, 2]);
        let filp: &[u8; 24] = prefix[..24].try_into().unwrap();
        assert_eq!(decode_filp_header(filp).unwrap(), 2);
        let ih: &[u8; 16] = prefix[24..40].try_into().unwrap();
        assert_eq!(decode_fork_header(ih), (FORK_INFO, 80));
        let dh: &[u8; 16] = prefix[120..136].try_into().unwrap();
        assert_eq!(decode_fork_header(dh), (FORK_DATA, 5));
        assert_eq!(upload_transfer_size(&info, 5), 136 + 5);
        let mut bad = *filp;
        bad[0] = b'X';
        assert!(decode_filp_header(&bad).is_err());
    }

    /// §9.6.
    #[test]
    fn resume_data_round_trips() {
        let r = resume_data(12_345);
        assert_eq!(r.len(), 58);
        assert_eq!(&r[..4], b"RFLT");
        assert_eq!(&r[40..42], &[0, 1]);
        assert_eq!(&r[42..46], b"DATA");
        assert_eq!(resume_offset(&r), Some(12_345));
        assert_eq!(resume_offset(b"nope"), None);
    }
}
