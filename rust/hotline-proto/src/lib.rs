//! The Hotline wire format: the handshake, the transaction, the field, and
//! the few structures that live inside fields. Written from
//! `docs/hotline-protocol.md` (§2, §3, §5.1), and nothing here touches a socket —
//! `hotline-net` does that.
//!
//! # Shape
//!
//! Everything a client says or hears after the twelve-byte handshake is a
//! [`Transaction`]: a 20-byte header and a list of [`Field`]s, each a two-byte
//! id, a two-byte size and its data. A request carries a type and an id the
//! client picked; the reply carries **only the id** (its type is zero), so a
//! reader matches replies to requests by id and this crate does not pretend
//! otherwise. A push from the server is a request with no reply expected.
//!
//! Integers are big-endian and **two bytes when the value fits, else four**
//! (§2.1); a reader takes either. Strings are raw bytes with no terminator
//! and no declared encoding (§2.2); [`Field::text`] decodes as UTF-8 with
//! replacement, which is what a modern peer sends and merely ugly for a 1997
//! one.

use std::fmt;

pub mod files;
pub mod news;
pub mod tracker;

// ===========================================================================
// §3.1 handshake
// ===========================================================================

/// What the client sends first: `TRTP`, `HOTL`, version 1, sub-version 2.
pub const CLIENT_HANDSHAKE: [u8; 12] = [
    0x54, 0x52, 0x54, 0x50, // TRTP
    0x48, 0x4F, 0x54, 0x4C, // HOTL
    0x00, 0x01, // version
    0x00, 0x02, // sub-version
];

/// The server's answer is eight bytes: `TRTP` and a u32 error code.
pub const SERVER_HANDSHAKE_LEN: usize = 8;

/// Read the server's handshake reply: `Ok(())` for an accepted connection,
/// `Err(code)` for the non-zero error code the server sent — after which it
/// closes the connection, so the caller should too.
pub fn check_server_handshake(reply: &[u8; SERVER_HANDSHAKE_LEN]) -> Result<(), HandshakeError> {
    if reply[..4] != *b"TRTP" {
        return Err(HandshakeError::NotHotline(reply[..4].try_into().unwrap()));
    }
    match u32::from_be_bytes(reply[4..8].try_into().unwrap()) {
        0 => Ok(()),
        code => Err(HandshakeError::Refused(code)),
    }
}

/// Why a handshake did not go through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HandshakeError {
    /// The first four bytes back were not `TRTP`: whatever is listening on
    /// that port, it is not a Hotline server.
    NotHotline([u8; 4]),
    /// A Hotline server said no, with this code.
    Refused(u32),
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            HandshakeError::NotHotline(tag) => {
                write!(f, "not a Hotline server (the reply began {tag:02x?}, not TRTP)")
            }
            HandshakeError::Refused(code) => write!(f, "the server refused the handshake (code {code})"),
        }
    }
}

impl std::error::Error for HandshakeError {}

// ===========================================================================
// §3.4 transaction types
// ===========================================================================

/// Transaction types (§3.4), by Mobius's names.
pub mod tran {
    pub const ERROR: u16 = 0;
    pub const GET_MSGS: u16 = 101;
    pub const NEW_MSG: u16 = 102;
    pub const OLD_POST_NEWS: u16 = 103;
    pub const SERVER_MSG: u16 = 104;
    pub const CHAT_SEND: u16 = 105;
    pub const CHAT_MSG: u16 = 106;
    pub const LOGIN: u16 = 107;
    pub const SEND_INSTANT_MSG: u16 = 108;
    pub const SHOW_AGREEMENT: u16 = 109;
    pub const DISCONNECT_USER: u16 = 110;
    pub const DISCONNECT_MSG: u16 = 111;
    pub const INVITE_NEW_CHAT: u16 = 112;
    pub const INVITE_TO_CHAT: u16 = 113;
    pub const REJECT_CHAT_INVITE: u16 = 114;
    pub const JOIN_CHAT: u16 = 115;
    pub const LEAVE_CHAT: u16 = 116;
    pub const NOTIFY_CHAT_CHANGE_USER: u16 = 117;
    pub const NOTIFY_CHAT_DELETE_USER: u16 = 118;
    pub const NOTIFY_CHAT_SUBJECT: u16 = 119;
    pub const SET_CHAT_SUBJECT: u16 = 120;
    pub const AGREED: u16 = 121;
    pub const SERVER_BANNER: u16 = 122;
    pub const GET_FILE_NAME_LIST: u16 = 200;
    pub const DOWNLOAD_FILE: u16 = 202;
    pub const UPLOAD_FILE: u16 = 203;
    pub const DELETE_FILE: u16 = 204;
    pub const NEW_FOLDER: u16 = 205;
    pub const GET_FILE_INFO: u16 = 206;
    pub const SET_FILE_INFO: u16 = 207;
    pub const MOVE_FILE: u16 = 208;
    pub const MAKE_FILE_ALIAS: u16 = 209;
    pub const DOWNLOAD_FLDR: u16 = 210;
    pub const DOWNLOAD_INFO: u16 = 211;
    pub const DOWNLOAD_BANNER: u16 = 212;
    pub const UPLOAD_FLDR: u16 = 213;
    pub const GET_USER_NAME_LIST: u16 = 300;
    pub const NOTIFY_CHANGE_USER: u16 = 301;
    pub const NOTIFY_DELETE_USER: u16 = 302;
    pub const GET_CLIENT_INFO_TEXT: u16 = 303;
    pub const SET_CLIENT_USER_INFO: u16 = 304;
    pub const LIST_USERS: u16 = 348;
    pub const UPDATE_USER: u16 = 349;
    pub const NEW_USER: u16 = 350;
    pub const DELETE_USER: u16 = 351;
    pub const GET_USER: u16 = 352;
    pub const SET_USER: u16 = 353;
    pub const USER_ACCESS: u16 = 354;
    pub const USER_BROADCAST: u16 = 355;
    pub const GET_NEWS_CAT_NAME_LIST: u16 = 370;
    pub const GET_NEWS_ART_NAME_LIST: u16 = 371;
    pub const DEL_NEWS_ITEM: u16 = 380;
    pub const NEW_NEWS_FLDR: u16 = 381;
    pub const NEW_NEWS_CAT: u16 = 382;
    pub const GET_NEWS_ART_DATA: u16 = 400;
    pub const POST_NEWS_ART: u16 = 410;
    pub const DEL_NEWS_ART: u16 = 411;
    pub const KEEP_ALIVE: u16 = 500;

    /// A name for a type, for traces and messages.
    pub fn name(t: u16) -> &'static str {
        match t {
            ERROR => "Error",
            GET_MSGS => "Get Messages",
            NEW_MSG => "New Message",
            OLD_POST_NEWS => "Old Post News",
            SERVER_MSG => "Server Message",
            CHAT_SEND => "Chat Send",
            CHAT_MSG => "Chat Message",
            LOGIN => "Login",
            SEND_INSTANT_MSG => "Send Instant Message",
            SHOW_AGREEMENT => "Show Agreement",
            DISCONNECT_USER => "Disconnect User",
            DISCONNECT_MSG => "Disconnect Message",
            INVITE_NEW_CHAT => "Invite New Chat",
            INVITE_TO_CHAT => "Invite To Chat",
            REJECT_CHAT_INVITE => "Reject Chat Invite",
            JOIN_CHAT => "Join Chat",
            LEAVE_CHAT => "Leave Chat",
            NOTIFY_CHAT_CHANGE_USER => "Notify Chat Change User",
            NOTIFY_CHAT_DELETE_USER => "Notify Chat Delete User",
            NOTIFY_CHAT_SUBJECT => "Notify Chat Subject",
            SET_CHAT_SUBJECT => "Set Chat Subject",
            AGREED => "Agreed",
            SERVER_BANNER => "Server Banner",
            GET_FILE_NAME_LIST => "Get File Name List",
            DOWNLOAD_FILE => "Download File",
            UPLOAD_FILE => "Upload File",
            DELETE_FILE => "Delete File",
            NEW_FOLDER => "New Folder",
            GET_FILE_INFO => "Get File Info",
            SET_FILE_INFO => "Set File Info",
            MOVE_FILE => "Move File",
            MAKE_FILE_ALIAS => "Make File Alias",
            DOWNLOAD_FLDR => "Download Folder",
            DOWNLOAD_INFO => "Download Info",
            DOWNLOAD_BANNER => "Download Banner",
            UPLOAD_FLDR => "Upload Folder",
            GET_USER_NAME_LIST => "Get User Name List",
            NOTIFY_CHANGE_USER => "Notify Change User",
            NOTIFY_DELETE_USER => "Notify Delete User",
            GET_CLIENT_INFO_TEXT => "Get Client Info Text",
            SET_CLIENT_USER_INFO => "Set Client User Info",
            LIST_USERS => "List Users",
            UPDATE_USER => "Update User",
            NEW_USER => "New User",
            DELETE_USER => "Delete User",
            GET_USER => "Get User",
            SET_USER => "Set User",
            USER_ACCESS => "User Access",
            USER_BROADCAST => "User Broadcast",
            GET_NEWS_CAT_NAME_LIST => "Get News Category Name List",
            GET_NEWS_ART_NAME_LIST => "Get News Article Name List",
            DEL_NEWS_ITEM => "Delete News Item",
            NEW_NEWS_FLDR => "New News Folder",
            NEW_NEWS_CAT => "New News Category",
            GET_NEWS_ART_DATA => "Get News Article Data",
            POST_NEWS_ART => "Post News Article",
            DEL_NEWS_ART => "Delete News Article",
            KEEP_ALIVE => "Keep Alive",
            _ => "?",
        }
    }
}

/// Field ids (§3.4).
pub mod field {
    pub const ERROR: u16 = 100;
    pub const DATA: u16 = 101;
    pub const USER_NAME: u16 = 102;
    pub const USER_ID: u16 = 103;
    pub const USER_ICON_ID: u16 = 104;
    pub const USER_LOGIN: u16 = 105;
    pub const USER_PASSWORD: u16 = 106;
    pub const REF_NUM: u16 = 107;
    pub const TRANSFER_SIZE: u16 = 108;
    pub const CHAT_OPTIONS: u16 = 109;
    pub const USER_ACCESS: u16 = 110;
    pub const USER_ALIAS: u16 = 111;
    pub const USER_FLAGS: u16 = 112;
    pub const OPTIONS: u16 = 113;
    pub const CHAT_ID: u16 = 114;
    pub const CHAT_SUBJECT: u16 = 115;
    pub const WAITING_COUNT: u16 = 116;
    /// Two names for one id (§3.4): the banner type in a 122, and *no
    /// agreement* in a 109.
    pub const BANNER_TYPE: u16 = 152;
    pub const NO_SERVER_AGREEMENT: u16 = 152;
    pub const VERSION: u16 = 160;
    pub const COMMUNITY_BANNER_ID: u16 = 161;
    pub const SERVER_NAME: u16 = 162;
    pub const FILE_NAME_WITH_INFO: u16 = 200;
    pub const FILE_NAME: u16 = 201;
    pub const FILE_PATH: u16 = 202;
    pub const FILE_RESUME_DATA: u16 = 203;
    pub const FILE_TRANSFER_OPTIONS: u16 = 204;
    pub const FILE_TYPE_STRING: u16 = 205;
    pub const FILE_CREATOR_STRING: u16 = 206;
    pub const FILE_SIZE: u16 = 207;
    pub const FILE_CREATE_DATE: u16 = 208;
    pub const FILE_MODIFY_DATE: u16 = 209;
    pub const FILE_COMMENT: u16 = 210;
    pub const FILE_NEW_NAME: u16 = 211;
    pub const FILE_NEW_PATH: u16 = 212;
    pub const FILE_TYPE: u16 = 213;
    pub const QUOTING_MSG: u16 = 214;
    pub const AUTOMATIC_RESPONSE: u16 = 215;
    pub const FOLDER_ITEM_COUNT: u16 = 220;
    pub const USER_NAME_WITH_INFO: u16 = 300;
    pub const NEWS_ART_LIST_DATA: u16 = 321;
    pub const NEWS_CAT_NAME: u16 = 322;
    pub const NEWS_CAT_LIST_DATA15: u16 = 323;
    pub const NEWS_PATH: u16 = 325;
    pub const NEWS_ART_ID: u16 = 326;
    pub const NEWS_ART_DATA_FLAV: u16 = 327;
    pub const NEWS_ART_TITLE: u16 = 328;
    pub const NEWS_ART_POSTER: u16 = 329;
    pub const NEWS_ART_DATE: u16 = 330;
    pub const NEWS_ART_PREV_ART: u16 = 331;
    pub const NEWS_ART_NEXT_ART: u16 = 332;
    pub const NEWS_ART_DATA: u16 = 333;
    pub const NEWS_ART_FLAGS: u16 = 334;
    pub const NEWS_ART_PARENT_ART: u16 = 335;
    pub const NEWS_ART_1ST_CHILD_ART: u16 = 336;
    pub const NEWS_ART_RECURSE_DEL: u16 = 337;
}

/// User flags (§5.1): a u16 bitmap, bit `i` = `1 << i`.
pub mod flags {
    pub const AWAY: u16 = 1 << 0;
    pub const ADMIN: u16 = 1 << 1;
    pub const REFUSE_PM: u16 = 1 << 2;
    pub const REFUSE_CHAT: u16 = 1 << 3;
}

/// The 113 Options bitmap a client sends in a 121 or 304 (§4.4).
pub mod options {
    pub const REFUSE_PM: u16 = 1 << 0;
    pub const REFUSE_CHAT: u16 = 1 << 1;
    pub const AUTO_RESPONSE: u16 = 1 << 2;
}

/// Access bits (§2.4), for [`Access::has`].
pub mod access {
    pub const DELETE_FILE: u8 = 0;
    pub const UPLOAD_FILE: u8 = 1;
    pub const DOWNLOAD_FILE: u8 = 2;
    pub const RENAME_FILE: u8 = 3;
    pub const MOVE_FILE: u8 = 4;
    pub const CREATE_FOLDER: u8 = 5;
    pub const DELETE_FOLDER: u8 = 6;
    pub const RENAME_FOLDER: u8 = 7;
    pub const MOVE_FOLDER: u8 = 8;
    pub const READ_CHAT: u8 = 9;
    pub const SEND_CHAT: u8 = 10;
    pub const OPEN_CHAT: u8 = 11;
    pub const CLOSE_CHAT: u8 = 12;
    pub const SHOW_IN_LIST: u8 = 13;
    pub const CREATE_USER: u8 = 14;
    pub const DELETE_USER: u8 = 15;
    pub const OPEN_USER: u8 = 16;
    pub const MODIFY_USER: u8 = 17;
    pub const CHANGE_OWN_PASS: u8 = 18;
    pub const NEWS_READ_ART: u8 = 20;
    pub const NEWS_POST_ART: u8 = 21;
    pub const DISCONNECT_USER: u8 = 22;
    pub const CANNOT_BE_DISCONNECTED: u8 = 23;
    pub const GET_CLIENT_INFO: u8 = 24;
    pub const UPLOAD_ANYWHERE: u8 = 25;
    pub const ANY_NAME: u8 = 26;
    pub const NO_AGREEMENT: u8 = 27;
    pub const SET_FILE_COMMENT: u8 = 28;
    pub const SET_FOLDER_COMMENT: u8 = 29;
    pub const VIEW_DROP_BOXES: u8 = 30;
    pub const MAKE_ALIAS: u8 = 31;
    pub const BROADCAST: u8 = 32;
    pub const NEWS_DELETE_ART: u8 = 33;
    pub const NEWS_CREATE_CAT: u8 = 34;
    pub const NEWS_DELETE_CAT: u8 = 35;
    pub const NEWS_CREATE_FLDR: u8 = 36;
    pub const NEWS_DELETE_FLDR: u8 = 37;
    pub const UPLOAD_FOLDER: u8 = 38;
    pub const DOWNLOAD_FOLDER: u8 = 39;
    pub const SEND_PRIV_MSG: u8 = 40;
}

/// The 8-byte access bitmap (§2.4): bit `i` is bit `7 - i % 8` of byte
/// `i / 8`, most significant first.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Access(pub [u8; 8]);

impl Access {
    /// Read one out of a 110 field. Anything but exactly eight bytes is
    /// `None`; a client with no bitmap assumes nothing is allowed and lets
    /// the server's error replies say otherwise.
    pub fn from_bytes(b: &[u8]) -> Option<Access> {
        b.try_into().ok().map(Access)
    }

    pub fn has(&self, bit: u8) -> bool {
        let i = bit as usize;
        i < 64 && self.0[i / 8] & (0x80 >> (i % 8)) != 0
    }

    pub fn set(&mut self, bit: u8) {
        let i = bit as usize;
        if i < 64 {
            self.0[i / 8] |= 0x80 >> (i % 8);
        }
    }
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Access({:02x?})", self.0)
    }
}

// ===========================================================================
// §2.3 obfuscation
// ===========================================================================

/// The login and the password in a 107, each byte `255 - b` (§2.3). Its own
/// inverse.
pub fn obfuscate(clear: &[u8]) -> Vec<u8> {
    clear.iter().map(|b| 255 - b).collect()
}

// ===========================================================================
// §3.3 field
// ===========================================================================

/// One field: an id and its bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct Field {
    pub id: u16,
    pub data: Vec<u8>,
}

impl Field {
    pub fn new(id: u16, data: impl Into<Vec<u8>>) -> Field {
        Field { id, data: data.into() }
    }

    /// An integer, two bytes when it fits (§2.1), else four.
    pub fn int(id: u16, v: u32) -> Field {
        let data = match u16::try_from(v) {
            Ok(short) => short.to_be_bytes().to_vec(),
            Err(_) => v.to_be_bytes().to_vec(),
        };
        Field { id, data }
    }

    /// Always two bytes: a user id, an icon id, a flags word.
    pub fn u16(id: u16, v: u16) -> Field {
        Field { id, data: v.to_be_bytes().to_vec() }
    }

    pub fn text(id: u16, s: &str) -> Field {
        Field { id, data: s.as_bytes().to_vec() }
    }

    /// The data as an integer: two or four bytes (§2.1), and — because a
    /// one-byte flag is what a 109 carries in 152 — one.
    pub fn as_int(&self) -> Option<u32> {
        match self.data.len() {
            1 => Some(self.data[0] as u32),
            2 => Some(u16::from_be_bytes([self.data[0], self.data[1]]) as u32),
            4 => Some(u32::from_be_bytes(self.data[..4].try_into().unwrap())),
            _ => None,
        }
    }

    /// The data as text, UTF-8 with replacement (§2.2).
    pub fn as_text(&self) -> String {
        String::from_utf8_lossy(&self.data).into_owned()
    }

    /// Encoded length on the wire.
    pub fn wire_len(&self) -> usize {
        4 + self.data.len()
    }
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Short and mostly-printable data reads better as text.
        let printable = self.data.iter().all(|b| (0x20..0x7f).contains(b) || *b == b'\r');
        if printable && !self.data.is_empty() && self.data.len() <= 64 {
            write!(f, "{}={:?}", self.id, self.as_text())
        } else {
            write!(f, "{}={:02x?}", self.id, self.data)
        }
    }
}

// ===========================================================================
// §3.2 transaction
// ===========================================================================

/// The fixed header before the fields.
pub const HEADER_LEN: usize = 20;

/// A field's data is at most this long (§3.3).
pub const FIELD_MAX: usize = 0xFFFF;

/// One transaction. A request has a `ty` and an `id`; a reply has `id` and,
/// on failure, a non-zero `error` with a 100 field of text; a push has a
/// `ty` and an `id` nobody answers.
#[derive(Clone, PartialEq, Eq)]
pub struct Transaction {
    pub is_reply: bool,
    pub ty: u16,
    pub id: u32,
    pub error: u32,
    pub fields: Vec<Field>,
}

impl Transaction {
    pub fn request(ty: u16, id: u32, fields: Vec<Field>) -> Transaction {
        Transaction { is_reply: false, ty, id, error: 0, fields }
    }

    pub fn reply(id: u32, fields: Vec<Field>) -> Transaction {
        Transaction { is_reply: true, ty: 0, id, error: 0, fields }
    }

    /// The first field with this id, if any.
    pub fn field(&self, id: u16) -> Option<&Field> {
        self.fields.iter().find(|f| f.id == id)
    }

    /// Every field with this id, in order — a 300 reply is one 300 field per
    /// user.
    pub fn each(&self, id: u16) -> impl Iterator<Item = &Field> {
        self.fields.iter().filter(move |f| f.id == id)
    }

    /// The 100 Error text of a failed reply, if this is one.
    pub fn error_text(&self) -> Option<String> {
        if self.error == 0 {
            return None;
        }
        Some(
            self.field(field::ERROR)
                .map(Field::as_text)
                .unwrap_or_else(|| format!("error {}", self.error)),
        )
    }

    /// The bytes after the header: `param_count` and the fields (§3.2).
    fn payload_len(&self) -> usize {
        2 + self.fields.iter().map(Field::wire_len).sum::<usize>()
    }

    /// Encode. `total_size` and `data_size` are set equal (§3.2): nothing
    /// here splits a transaction.
    pub fn encode(&self) -> Vec<u8> {
        let payload = self.payload_len();
        let mut out = Vec::with_capacity(HEADER_LEN + payload);
        out.push(0);
        out.push(self.is_reply as u8);
        out.extend_from_slice(&self.ty.to_be_bytes());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.error.to_be_bytes());
        out.extend_from_slice(&(payload as u32).to_be_bytes());
        out.extend_from_slice(&(payload as u32).to_be_bytes());
        out.extend_from_slice(&(self.fields.len() as u16).to_be_bytes());
        for f in &self.fields {
            debug_assert!(f.data.len() <= FIELD_MAX, "a field longer than its size word");
            out.extend_from_slice(&f.id.to_be_bytes());
            out.extend_from_slice(&(f.data.len() as u16).to_be_bytes());
            out.extend_from_slice(&f.data);
        }
        out
    }

    /// How long the whole transaction is, from its header alone: `20 +
    /// total_size`. What a reader uses to know how much to wait for.
    pub fn wire_len(header: &[u8; HEADER_LEN]) -> usize {
        HEADER_LEN + u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize
    }

    /// Decode one transaction from exactly its bytes (header and
    /// `total_size` more, as [`Transaction::wire_len`] says).
    pub fn decode(bytes: &[u8]) -> Result<Transaction, DecodeError> {
        if bytes.len() < HEADER_LEN + 2 {
            return Err(DecodeError::Short(bytes.len()));
        }
        let header: &[u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
        let want = Transaction::wire_len(header);
        if want != bytes.len() {
            return Err(DecodeError::Size { declared: want, got: bytes.len() });
        }
        let is_reply = match header[1] {
            0 => false,
            1 => true,
            other => return Err(DecodeError::IsReply(other)),
        };
        let ty = u16::from_be_bytes([header[2], header[3]]);
        let id = u32::from_be_bytes(header[4..8].try_into().unwrap());
        let error = u32::from_be_bytes(header[8..12].try_into().unwrap());
        let count = u16::from_be_bytes([bytes[20], bytes[21]]) as usize;

        let mut fields = Vec::with_capacity(count.min(64));
        let mut at = HEADER_LEN + 2;
        for n in 0..count {
            if bytes.len() < at + 4 {
                return Err(DecodeError::FieldShort { index: n, at });
            }
            let fid = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
            let len = u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]) as usize;
            at += 4;
            if bytes.len() < at + len {
                return Err(DecodeError::FieldShort { index: n, at });
            }
            fields.push(Field::new(fid, &bytes[at..at + len]));
            at += len;
        }
        if at != bytes.len() {
            return Err(DecodeError::Trailing(bytes.len() - at));
        }
        Ok(Transaction { is_reply, ty, id, error, fields })
    }
}

impl fmt::Debug for Transaction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.is_reply {
            write!(f, "reply #{}", self.id)?;
            if self.error != 0 {
                write!(f, " error {}", self.error)?;
            }
        } else {
            write!(f, "{} {} #{}", self.ty, tran::name(self.ty), self.id)?;
        }
        write!(f, " {:?}", self.fields)
    }
}

/// What was wrong with bytes that claimed to be a transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// Fewer than the 22 bytes a transaction needs.
    Short(usize),
    /// `total_size` and the bytes given disagree.
    Size { declared: usize, got: usize },
    /// The `is_reply` byte was neither 0 nor 1.
    IsReply(u8),
    /// A field's prefix or data ran past the end.
    FieldShort { index: usize, at: usize },
    /// Bytes after the last field that `param_count` did not account for.
    Trailing(usize),
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecodeError::Short(n) => write!(f, "{n} bytes is shorter than a transaction (22)"),
            DecodeError::Size { declared, got } => {
                write!(f, "the header declares {declared} bytes, {got} were given")
            }
            DecodeError::IsReply(b) => write!(f, "is_reply byte {b:#04x} is neither 0 nor 1"),
            DecodeError::FieldShort { index, at } => {
                write!(f, "field {index} at offset {at} runs past the end")
            }
            DecodeError::Trailing(n) => write!(f, "{n} bytes after the last field"),
        }
    }
}

impl std::error::Error for DecodeError {}

// ===========================================================================
// §5.1 the user entry
// ===========================================================================

/// One 300 User Name With Info (§5.1): what a 300 reply and a 115 reply are
/// lists of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UserEntry {
    pub id: u16,
    pub icon: u16,
    pub flags: u16,
    pub name: Vec<u8>,
}

impl UserEntry {
    /// Decode the data of one 300 field.
    pub fn decode(data: &[u8]) -> Result<UserEntry, DecodeError> {
        if data.len() < 8 {
            return Err(DecodeError::Short(data.len()));
        }
        let name_len = u16::from_be_bytes([data[6], data[7]]) as usize;
        if data.len() != 8 + name_len {
            return Err(DecodeError::Size { declared: 8 + name_len, got: data.len() });
        }
        Ok(UserEntry {
            id: u16::from_be_bytes([data[0], data[1]]),
            icon: u16::from_be_bytes([data[2], data[3]]),
            flags: u16::from_be_bytes([data[4], data[5]]),
            name: data[8..].to_vec(),
        })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + self.name.len());
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&self.icon.to_be_bytes());
        out.extend_from_slice(&self.flags.to_be_bytes());
        out.extend_from_slice(&(self.name.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.name);
        out
    }

    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }

    pub fn is_admin(&self) -> bool {
        self.flags & flags::ADMIN != 0
    }

    pub fn is_away(&self) -> bool {
        self.flags & flags::AWAY != 0
    }
}

// ===========================================================================
// §10 a path field (news path; file paths have the same shape)
// ===========================================================================

/// Decode a 325 News Path: `count u16`, then per component `00 00`, `len
/// u16`, `name` (§10).
pub fn decode_path(data: &[u8]) -> Result<Vec<Vec<u8>>, DecodeError> {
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
        if data.len() < at + 4 {
            return Err(DecodeError::FieldShort { index: n, at });
        }
        let len = u16::from_be_bytes([data[at + 2], data[at + 3]]) as usize;
        at += 4;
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

/// Encode a path the way [`decode_path`] reads one.
pub fn encode_path(components: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(components.len() as u16).to_be_bytes());
    for c in components {
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&(c.len() as u16).to_be_bytes());
        out.extend_from_slice(c);
    }
    out
}

// ===========================================================================
// tests
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// §3.1: the twelve bytes, and the two replies.
    #[test]
    fn the_handshake_bytes() {
        assert_eq!(&CLIENT_HANDSHAKE[..4], b"TRTP");
        assert_eq!(&CLIENT_HANDSHAKE[4..8], b"HOTL");
        assert_eq!(&CLIENT_HANDSHAKE[8..], &[0, 1, 0, 2]);
        assert_eq!(check_server_handshake(b"TRTP\0\0\0\0"), Ok(()));
        assert_eq!(
            check_server_handshake(b"TRTP\0\0\0\x01"),
            Err(HandshakeError::Refused(1))
        );
        assert_eq!(
            check_server_handshake(b"HTTP/1.1"),
            Err(HandshakeError::NotHotline(*b"HTTP"))
        );
    }

    /// §2.3.
    #[test]
    fn obfuscation_is_its_own_inverse() {
        let clear = b"admin";
        let ob = obfuscate(clear);
        assert_eq!(ob, vec![0xff - b'a', 0xff - b'd', 0xff - b'm', 0xff - b'i', 0xff - b'n']);
        assert_eq!(obfuscate(&ob), clear);
        assert_eq!(obfuscate(b""), Vec::<u8>::new());
    }

    /// §2.1: two bytes when it fits, four when not; a reader takes either.
    #[test]
    fn integers_are_two_or_four_bytes() {
        assert_eq!(Field::int(104, 0x1234).data, [0x12, 0x34]);
        assert_eq!(Field::int(104, 0x1_0000).data, [0, 1, 0, 0]);
        assert_eq!(Field::int(104, 0xFFFF).data, [0xff, 0xff]);
        assert_eq!(Field::new(104, [0x12, 0x34]).as_int(), Some(0x1234));
        assert_eq!(Field::new(104, [0, 0, 0x12, 0x34]).as_int(), Some(0x1234));
        assert_eq!(Field::new(152, [1]).as_int(), Some(1));
        assert_eq!(Field::new(104, [1, 2, 3]).as_int(), None);
    }

    /// §3.2/§3.3, byte for byte: a 107 with two fields.
    #[test]
    fn a_transaction_encodes_as_the_spec_draws_it() {
        let t = Transaction::request(
            tran::LOGIN,
            7,
            vec![Field::new(field::USER_LOGIN, obfuscate(b"ab")), Field::u16(field::VERSION, 190)],
        );
        let bytes = t.encode();
        let expect: Vec<u8> = vec![
            0, 0, // flags, is_reply
            0x00, 0x6B, // 107
            0, 0, 0, 7, // id
            0, 0, 0, 0, // error
            0, 0, 0, 14, // total_size: 2 + (4+2) + (4+2)
            0, 0, 0, 14, // data_size
            0, 2, // param_count
            0x00, 0x69, 0, 2, 0xff - b'a', 0xff - b'b', // 105, 2 bytes
            0x00, 0xA0, 0, 2, 0x00, 0xBE, // 160, 2 bytes
        ];
        assert_eq!(bytes, expect);
        let header: &[u8; HEADER_LEN] = bytes[..HEADER_LEN].try_into().unwrap();
        assert_eq!(Transaction::wire_len(header), bytes.len());
        assert_eq!(Transaction::decode(&bytes).unwrap(), t);
    }

    /// A reply's type is 0 (§3.2); an error reply is `error` = 1 and a 100.
    #[test]
    fn replies_and_error_replies() {
        let ok = Transaction::reply(9, vec![]);
        let bytes = ok.encode();
        assert_eq!(bytes.len(), 22);
        assert_eq!(bytes[1], 1);
        assert_eq!(&bytes[2..4], &[0, 0]);
        let back = Transaction::decode(&bytes).unwrap();
        assert!(back.is_reply && back.ty == 0 && back.id == 9);
        assert_eq!(back.error_text(), None);

        let mut bad = Transaction::reply(9, vec![Field::text(field::ERROR, "Incorrect login.")]);
        bad.error = 1;
        let back = Transaction::decode(&bad.encode()).unwrap();
        assert_eq!(back.error_text().as_deref(), Some("Incorrect login."));
    }

    /// Every way the bytes can lie about their length is refused, not
    /// panicked on.
    #[test]
    fn malformed_transactions_are_errors() {
        let good = Transaction::request(105, 1, vec![Field::text(101, "hi")]).encode();
        assert_eq!(Transaction::decode(&good[..21]), Err(DecodeError::Short(21)));
        assert!(matches!(
            Transaction::decode(&good[..good.len() - 1]),
            Err(DecodeError::Size { .. })
        ));
        // Header says the right total but a field's size word overshoots.
        let mut lying = good.clone();
        lying[24] = 0x10; // the field's size: 0x1000 instead of 2
        assert!(matches!(Transaction::decode(&lying), Err(DecodeError::FieldShort { index: 0, .. })));
        // param_count 0 with a field's bytes still there.
        let mut extra = good.clone();
        extra[21] = 0;
        assert_eq!(Transaction::decode(&extra), Err(DecodeError::Trailing(6)));
        // is_reply neither 0 nor 1.
        let mut flag = good.clone();
        flag[1] = 2;
        assert_eq!(Transaction::decode(&flag), Err(DecodeError::IsReply(2)));
    }

    /// Repeated ids are kept and iterated in order (§3.3).
    #[test]
    fn repeated_fields_are_all_kept() {
        let t = Transaction::reply(
            3,
            vec![Field::text(300, "a"), Field::text(115, "subj"), Field::text(300, "b")],
        );
        let back = Transaction::decode(&t.encode()).unwrap();
        let names: Vec<String> = back.each(300).map(Field::as_text).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(back.field(300).map(Field::as_text).as_deref(), Some("a"));
        assert_eq!(back.field(999), None);
    }

    /// §5.1, byte for byte.
    #[test]
    fn a_user_entry_round_trips() {
        let bytes = [
            0x00, 0x05, // id 5
            0x00, 0x91, // icon 145
            0x00, 0x02, // flags: admin
            0x00, 0x04, b'w', b'r', b'e', b'n',
        ];
        let u = UserEntry::decode(&bytes).unwrap();
        assert_eq!(u, UserEntry { id: 5, icon: 145, flags: flags::ADMIN, name: b"wren".to_vec() });
        assert!(u.is_admin() && !u.is_away());
        assert_eq!(u.encode(), bytes);
        assert!(matches!(UserEntry::decode(&bytes[..7]), Err(DecodeError::Short(7))));
        assert!(matches!(UserEntry::decode(&bytes[..10]), Err(DecodeError::Size { .. })));
    }

    /// §2.4: bit 0 is 0x80 of byte 0; bit 40 (send private message) is 0x80
    /// of byte 5.
    #[test]
    fn the_access_bitmap_is_msb_first() {
        let mut a = Access::default();
        a.set(access::DELETE_FILE);
        a.set(access::SEND_PRIV_MSG);
        a.set(access::NO_AGREEMENT);
        assert_eq!(a.0, [0x80, 0, 0, 0x10, 0, 0x80, 0, 0]);
        assert!(a.has(0) && a.has(40) && a.has(27));
        assert!(!a.has(1) && !a.has(63) && !a.has(200));
        assert_eq!(Access::from_bytes(&[0; 7]), None);
    }

    /// §10, from the hex example Mobius's `field.go` gives for a category
    /// under two bundles.
    #[test]
    fn a_news_path_decodes_mobius_example() {
        let hex = "0003 0000 0010 546f70204c6576656c2042756e646c65 \
                   0000 0013 5365636f6e64204c6576656c2042756e646c65 \
                   0000 000f 4e65737465642043617465676f7279";
        let bytes: Vec<u8> = hex
            .split_whitespace()
            .flat_map(|w| (0..w.len()).step_by(2).map(move |i| u8::from_str_radix(&w[i..i + 2], 16).unwrap()))
            .collect();
        let path = decode_path(&bytes).unwrap();
        let names: Vec<String> = path.iter().map(|c| String::from_utf8_lossy(c).into_owned()).collect();
        assert_eq!(names, ["Top Level Bundle", "Second Level Bundle", "Nested Category"]);
        let parts: Vec<&[u8]> = path.iter().map(Vec::as_slice).collect();
        assert_eq!(encode_path(&parts), bytes);
        assert_eq!(decode_path(&[]).unwrap(), Vec::<Vec<u8>>::new());
    }
}
