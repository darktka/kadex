//! The transfer connection (`docs/hotline-protocol.md` §9.4–§9.6): the second
//! socket to port + 1, the HTXF header, and the flattened file object read
//! from it or written to it. The negotiation — the 202 or 203 and its
//! reply — happens on the transaction connection and is the caller's;
//! [`download_fields`] and [`upload_fields`] build those requests and
//! [`Ticket`] reads their replies, so a synchronous caller and the GUI's
//! worker build the same bytes.
//!
//! Nothing here allocates the file: [`copy_fork`] streams between a reader
//! and a writer in slices, telling the caller after each so a progress
//! counter can move and a cancel can land.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use hotline_proto::files::{
    decode_filp_header, decode_fork_header, encode_file_path, encode_flat_file_prefix, htxf_header,
    upload_transfer_size, InfoFork, FILP_HEADER_LEN, FORK_DATA, FORK_HEADER_LEN, FORK_INFO, FORK_MACR,
};
use hotline_proto::{field, Field, Transaction};

use crate::Error;

/// How long a read or a write on the transfer socket may block.
pub const TRANSFER_TIMEOUT: Duration = Duration::from_secs(15);

/// How much is moved per [`copy_fork`] step.
pub const SLICE: usize = 64 * 1024;

/// The reply to a 202 or a 203: what the second connection is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ticket {
    pub reference: u32,
    /// The 108: bytes the transfer connection will carry (a download), or
    /// the 108 the client itself declared (an upload).
    pub transfer_size: u32,
    /// The 207 of a download reply: the data fork's bytes. Zero on an
    /// upload reply.
    pub file_size: u32,
    /// The 116: how many transfers are queued ahead of this one. A server
    /// that limits transfers per user or in all still hands out the ticket
    /// and takes the second connection, and sends nothing on it until the
    /// turn comes (§9.4); Mobius always says 0.
    pub waiting: u16,
    /// The 203 of an upload reply: the data fork offset to resume from.
    pub resume_from: Option<u32>,
}

impl Ticket {
    /// Read a 202/203 reply. The 107 is the one field that must be there.
    pub fn from_reply(t: &Transaction) -> Result<Ticket, Error> {
        let reference = t
            .field(field::REF_NUM)
            .and_then(Field::as_int)
            .ok_or_else(|| Error::Protocol("the transfer reply carries no 107 Ref Num".to_string()))?;
        Ok(Ticket {
            reference,
            transfer_size: t.field(field::TRANSFER_SIZE).and_then(Field::as_int).unwrap_or(0),
            file_size: t.field(field::FILE_SIZE).and_then(Field::as_int).unwrap_or(0),
            waiting: t.field(field::WAITING_COUNT).and_then(Field::as_int).unwrap_or(0).min(u16::MAX as u32) as u16,
            resume_from: t
                .field(field::FILE_RESUME_DATA)
                .and_then(|f| hotline_proto::files::resume_offset(&f.data)),
        })
    }
}

/// The fields of a 202 Download File for `name` in `path` (§9.4).
pub fn download_fields(path: &[&[u8]], name: &[u8], resume_from: Option<u32>) -> Result<Vec<Field>, Error> {
    let mut fields = vec![Field::new(field::FILE_NAME, name)];
    if !path.is_empty() {
        fields.push(Field::new(field::FILE_PATH, encode_file_path(path)?));
    }
    if let Some(offset) = resume_from {
        fields.push(Field::new(field::FILE_RESUME_DATA, hotline_proto::files::resume_data(offset)));
    }
    Ok(fields)
}

/// The fields of a 203 Upload File: the name, the destination folder, and
/// the 108 for a file of `data_size` bytes described by `info` (§9.6).
pub fn upload_fields(path: &[&[u8]], name: &[u8], info: &InfoFork, data_size: u32) -> Result<Vec<Field>, Error> {
    let mut fields = vec![
        Field::new(field::FILE_NAME, name),
        Field::int(field::TRANSFER_SIZE, upload_transfer_size(info, data_size)),
    ];
    if !path.is_empty() {
        fields.push(Field::new(field::FILE_PATH, encode_file_path(path)?));
    }
    Ok(fields)
}

/// Open the transfer connection and write the HTXF header (§9.4). `addr`
/// is the transfer port — the transaction port plus one.
pub fn connect<A: ToSocketAddrs>(addr: A, reference: u32, data_size: u32) -> Result<TcpStream, Error> {
    let mut last = None;
    for a in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&a, TRANSFER_TIMEOUT) {
            Ok(s) => {
                s.set_read_timeout(Some(TRANSFER_TIMEOUT))?;
                s.set_write_timeout(Some(TRANSFER_TIMEOUT))?;
                let mut s = s;
                s.write_all(&htxf_header(reference, data_size))?;
                return Ok(s);
            }
            Err(e) => last = Some(e),
        }
    }
    Err(Error::Io(last.unwrap_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "the address resolved to nothing")
    })))
}

/// What a download's container said before its data (§9.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incoming {
    pub fork_count: u16,
    pub info: InfoFork,
    /// The DATA fork's bytes, which follow.
    pub data_size: u32,
}

/// Read the FILP header, the INFO fork and the DATA fork's header. The data
/// is next on the reader, `data_size` bytes of it.
pub fn read_container<R: Read>(r: &mut R) -> Result<Incoming, Error> {
    let mut filp = [0u8; FILP_HEADER_LEN];
    r.read_exact(&mut filp)?;
    let fork_count = decode_filp_header(&filp)
        .map_err(|_| Error::Protocol("the transfer did not begin with a FILP header".to_string()))?;
    let mut fh = [0u8; FORK_HEADER_LEN];
    r.read_exact(&mut fh)?;
    let (kind, size) = decode_fork_header(&fh);
    if kind != FORK_INFO {
        return Err(Error::Protocol(format!("the first fork is {kind:?}, not INFO")));
    }
    if size as usize > hotline_proto::files::INFO_FORK_MIN + 2 * 65_537 {
        return Err(Error::Protocol(format!("an INFO fork of {size} bytes is not one")));
    }
    let mut body = vec![0u8; size as usize];
    r.read_exact(&mut body)?;
    let info = InfoFork::decode(&body)?;
    r.read_exact(&mut fh)?;
    let (kind, data_size) = decode_fork_header(&fh);
    if kind != FORK_DATA {
        return Err(Error::Protocol(format!("the second fork is {kind:?}, not DATA")));
    }
    Ok(Incoming { fork_count, info, data_size })
}

/// Move exactly `n` bytes from `r` to `w`, at most [`SLICE`] at a time,
/// calling `step` with the running total after each; `step` answering
/// `false` stops the copy and is reported as [`Error::Cancelled`].
pub fn copy_fork<R: Read, W: Write>(r: &mut R, w: &mut W, n: u64, mut step: impl FnMut(u64) -> bool) -> Result<u64, Error> {
    let mut buf = vec![0u8; SLICE];
    let mut done = 0u64;
    while done < n {
        let want = ((n - done) as usize).min(SLICE);
        r.read_exact(&mut buf[..want])?;
        w.write_all(&buf[..want])?;
        done += want as u64;
        if !step(done) {
            return Err(Error::Cancelled);
        }
    }
    Ok(done)
}

/// After the data of a download: the MACR header and the resource fork,
/// if the container said there is a third fork, read and dropped — this
/// client keeps no resource forks. Mobius writes a MACR header even with
/// two forks (§9.4); an EOF here is not an error either way.
pub fn skip_trailer<R: Read>(r: &mut R, fork_count: u16) -> Result<u64, Error> {
    let mut fh = [0u8; FORK_HEADER_LEN];
    match r.read_exact(&mut fh) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(0),
        Err(e) => return Err(e.into()),
    }
    let (kind, size) = decode_fork_header(&fh);
    if kind != FORK_MACR || fork_count < 3 {
        return Ok(0);
    }
    let mut sink = io::sink();
    match copy_fork(r, &mut sink, size as u64, |_| true) {
        Ok(n) => Ok(n),
        Err(Error::Closed) => Ok(0),
        Err(e) => Err(e),
    }
}

/// Write an upload's container prefix (§9.6). The data follows, through
/// [`copy_fork`], and then nothing.
pub fn write_prefix<W: Write>(w: &mut W, info: &InfoFork, data_size: u32) -> Result<(), Error> {
    w.write_all(&encode_flat_file_prefix(info, data_size))?;
    Ok(())
}

// ===========================================================================
// §9.7 folders: a conversation per item on the second connection
// ===========================================================================

/// The two-byte actions the client answers a folder item with, and the
/// server answers an uploaded item with.
pub const ACTION_SEND: [u8; 2] = [0, 1];
pub const ACTION_RESUME: [u8; 2] = [0, 2];
pub const ACTION_NEXT: [u8; 2] = [0, 3];

/// One item the server announces in a folder download (§9.7): its path
/// relative to the folder, and whether it is a folder itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FolderItem {
    pub is_folder: bool,
    pub path: Vec<Vec<u8>>,
}

/// The fields of a 210 Download Folder / 213 Upload Folder request.
pub fn folder_download_fields(path: &[&[u8]], name: &[u8]) -> Result<Vec<Field>, Error> {
    download_fields(path, name, None)
}

/// A 213: the folder's name, where it goes, the total of its files' bytes
/// and how many items (files and folders, the folder itself excluded).
pub fn folder_upload_fields(path: &[&[u8]], name: &[u8], total_bytes: u32, items: u16) -> Result<Vec<Field>, Error> {
    let mut fields = vec![
        Field::new(field::FILE_NAME, name),
        Field::int(field::TRANSFER_SIZE, total_bytes),
        Field::u16(field::FOLDER_ITEM_COUNT, items),
        Field::u16(field::FILE_TRANSFER_OPTIONS, 1),
    ];
    if !path.is_empty() {
        fields.push(Field::new(field::FILE_PATH, encode_file_path(path)?));
    }
    Ok(fields)
}

/// Read one item header of a folder download: `size u16`, `type u16`, and
/// a §9.1 path of `size - 2` bytes.
pub fn read_folder_item<R: Read>(r: &mut R) -> Result<FolderItem, Error> {
    let mut head = [0u8; 4];
    r.read_exact(&mut head)?;
    let size = u16::from_be_bytes([head[0], head[1]]) as usize;
    let kind = u16::from_be_bytes([head[2], head[3]]);
    if size < 2 {
        return Err(Error::Protocol(format!("a folder item header of {size} bytes")));
    }
    let mut path = vec![0u8; size - 2];
    r.read_exact(&mut path)?;
    let path = hotline_proto::files::decode_file_path(&path)?;
    Ok(FolderItem { is_folder: kind == 1, path })
}

/// Write one item header of a folder upload: `data_size u16` (the item's
/// bytes after it), `is_folder u16`, `count u16`, then the components as
/// `00 00 len name` — the §9.1 shape without its leading count, which is
/// the separate word before it here.
pub fn write_folder_item<W: Write>(w: &mut W, item: &FolderItem) -> Result<(), Error> {
    let mut body = Vec::new();
    body.extend_from_slice(&(if item.is_folder { 1u16 } else { 0 }).to_be_bytes());
    body.extend_from_slice(&(item.path.len() as u16).to_be_bytes());
    for c in &item.path {
        if c.len() > 255 {
            return Err(Error::Protocol("a folder item name over 255 bytes".to_string()));
        }
        body.extend_from_slice(&[0, 0, c.len() as u8]);
        body.extend_from_slice(c);
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    w.write_all(&out)?;
    Ok(())
}

/// Read the two-byte action the peer answers with.
pub fn read_action<R: Read>(r: &mut R) -> Result<[u8; 2], Error> {
    let mut a = [0u8; 2];
    r.read_exact(&mut a)?;
    Ok(a)
}

#[cfg(test)]
mod folder_tests {
    use super::*;

    /// A folder item header round-trips through the upload writer and the
    /// download reader — they are the same shape but for the leading word.
    #[test]
    fn a_folder_item_round_trips() {
        let item = FolderItem { is_folder: false, path: vec![b"sub".to_vec(), b"a b.txt".to_vec()] };
        let mut up = Vec::new();
        write_folder_item(&mut up, &item).unwrap();
        // data_size(2) | is_folder(2) | count(2) | 00 00 03 sub | 00 00 07 a b.txt
        assert_eq!(&up[..2], &[0, 4 + 6 + 10]);
        assert_eq!(&up[2..4], &[0, 0]);
        assert_eq!(&up[4..6], &[0, 2]);
        // The download form: size = 2 + path bytes, type, then the §9.1 path
        // with its count.
        let path = hotline_proto::files::encode_file_path(&[b"sub", b"a b.txt"]).unwrap();
        let mut down = Vec::new();
        down.extend_from_slice(&((2 + path.len()) as u16).to_be_bytes());
        down.extend_from_slice(&[0, 1]);
        down.extend_from_slice(&path);
        let got = read_folder_item(&mut &down[..]).unwrap();
        assert_eq!(got, FolderItem { is_folder: true, ..item.clone() });
        assert_eq!(read_action(&mut &ACTION_NEXT[..]).unwrap(), ACTION_NEXT);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A container written by [`write_prefix`] reads back through
    /// [`read_container`], and the data after it through [`copy_fork`].
    #[test]
    fn a_written_container_reads_back() {
        let info = InfoFork::new(b"a b.txt", *b"TEXT", *b"ttxt", 1_700_000_000);
        let data = b"hello, wire";
        let mut wire = Vec::new();
        write_prefix(&mut wire, &info, data.len() as u32).unwrap();
        wire.extend_from_slice(data);
        // What Mobius appends even with two forks.
        wire.extend_from_slice(&hotline_proto::files::encode_fork_header(FORK_MACR, 0));

        let mut r = &wire[..];
        let inc = read_container(&mut r).unwrap();
        assert_eq!(inc.fork_count, 2);
        assert_eq!(inc.info, info);
        assert_eq!(inc.data_size, data.len() as u32);
        let mut out = Vec::new();
        let mut steps = Vec::new();
        let n = copy_fork(&mut r, &mut out, inc.data_size as u64, |d| {
            steps.push(d);
            true
        })
        .unwrap();
        assert_eq!(n, data.len() as u64);
        assert_eq!(out, data);
        assert_eq!(steps, vec![data.len() as u64]);
        assert_eq!(skip_trailer(&mut r, inc.fork_count).unwrap(), 0);
        assert!(r.is_empty());
    }

    /// A cancel mid-copy stops with what was moved counted.
    #[test]
    fn a_cancelled_copy_stops_where_it_was() {
        let data = vec![7u8; SLICE * 3];
        let mut r = &data[..];
        let mut out = Vec::new();
        let err = copy_fork(&mut r, &mut out, data.len() as u64, |d| d < SLICE as u64 * 2).unwrap_err();
        assert!(matches!(err, Error::Cancelled));
        assert_eq!(out.len(), SLICE * 2);
    }

    /// A third fork is read and dropped; a short one is refused.
    #[test]
    fn a_resource_fork_is_skipped() {
        let mut wire = Vec::new();
        wire.extend_from_slice(&hotline_proto::files::encode_fork_header(FORK_MACR, 5));
        wire.extend_from_slice(b"rsrc!");
        let mut r = &wire[..];
        assert_eq!(skip_trailer(&mut r, 3).unwrap(), 5);
        assert!(r.is_empty());
        let mut none: &[u8] = &[];
        assert_eq!(skip_trailer(&mut none, 3).unwrap(), 0);
    }

    /// The requests, and a reply read into a ticket.
    #[test]
    fn requests_and_tickets() {
        let f = download_fields(&[b"Uploads"], b"x.txt", None).unwrap();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].id, field::FILE_NAME);
        assert_eq!(f[1].id, field::FILE_PATH);
        let f = download_fields(&[], b"x.txt", Some(100)).unwrap();
        assert_eq!(f.iter().map(|x| x.id).collect::<Vec<_>>(), [field::FILE_NAME, field::FILE_RESUME_DATA]);
        let info = InfoFork::new(b"x.txt", *b"TEXT", *b"ttxt", 0);
        let f = upload_fields(&[], b"x.txt", &info, 10).unwrap();
        assert_eq!(f[1].id, field::TRANSFER_SIZE);
        assert_eq!(f[1].as_int(), Some(upload_transfer_size(&info, 10)));

        let reply = Transaction::reply(
            1,
            vec![
                Field::new(field::REF_NUM, [1, 2, 3, 4]),
                Field::u16(field::WAITING_COUNT, 0),
                Field::int(field::TRANSFER_SIZE, 200),
                Field::int(field::FILE_SIZE, 150),
            ],
        );
        let t = Ticket::from_reply(&reply).unwrap();
        assert_eq!(t, Ticket { reference: 0x0102_0304, transfer_size: 200, file_size: 150, waiting: 0, resume_from: None });
        assert!(Ticket::from_reply(&Transaction::reply(1, vec![])).is_err());
        let resumed = Transaction::reply(
            1,
            vec![Field::new(field::REF_NUM, [0, 0, 0, 9]), Field::new(field::FILE_RESUME_DATA, hotline_proto::files::resume_data(77))],
        );
        assert_eq!(Ticket::from_reply(&resumed).unwrap().resume_from, Some(77));
    }
}
