//! Messages — the login conversation and the chat room (protocol.md §6, §7.10).
//!
//! What a client says once the handshake in `handshake.rs` has finished: it
//! announces itself with 100 Set Identity, the server answers with 101 User
//! List and 105 Server Info, and from there the two ends trade user-list
//! changes and chat text. The frame layer that carries all of it is
//! `kdx_proto::frame`; nothing here touches the wire.
//!
//! Both directions live in this module. The layouts are the same whichever way
//! a record travels — 100 Set Identity *is* a §6.1 user record — so the
//! builders a server needs sit next to the parsers a client needs, which is
//! also the only way to keep the two from drifting apart.
//!
//! **Everything here is big-endian, without exception.** The mixed endianness
//! elsewhere in the stack is real but it is not here: the frame padding's LCG
//! writes its word little-endian (§3.2) and the key schedule is little-endian
//! internally, both inside `kdx-proto`. Byte arrays that are not integers —
//! RGB triples, the 32-byte transfer key, icon palettes and bitmaps — have no
//! endianness and are copied verbatim.

use std::borrow::Cow;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

// --- constants -------------------------------------------------------------

/// Message type codes this module speaks (protocol.md §1).
///
/// Named rather than spelled out at each call site because the numbers are
/// close together and a typo produces a frame a server answers with a type-1
/// error and no other diagnostic.
pub mod op {
    /// Error / acknowledgement (§7.10).
    ///
    /// Deliberately **not** in the §1 catalog: the vendor's own name table
    /// jumps from 0 to 100, so both binaries would print "Unknown!" for it.
    /// It is still the reply every request receives.
    pub const ERROR: u32 = 1;
    /// 100 Set Identity — a §6.1 user record sent by the client (§6.1).
    pub const SET_IDENTITY: u32 = 100;
    /// 101 User List — a bare concatenation of §6.1 records.
    pub const USER_LIST: u32 = 101;
    /// 102 User Changed — one §6.1 record, same shape as 103.
    pub const USER_CHANGED: u32 = 102;
    /// 103 User Joined — one §6.1 record (§6.10).
    pub const USER_JOINED: u32 = 103;
    /// 104 User Departed — an id and a constant word, **not** a record (§6.10).
    pub const USER_DEPARTED: u32 = 104;
    /// 105 Server Info — the transfer key and our own id (§6.2, §7.4).
    pub const SERVER_INFO: u32 = 105;
    /// 107 Server Greeting — four zero bytes then a tail string.
    pub const SERVER_GREETING: u32 = 107;
    /// 108 Ping; the server answers 109 with an empty payload (§7.10).
    pub const PING: u32 = 108;
    /// 109 Pong.
    pub const PONG: u32 = 109;
    /// 202 Join Chat.
    pub const JOIN_CHAT: u32 = 202;
    /// 203 Chat Window Info — the room a 202 landed in (§6.4).
    pub const CHAT_WINDOW_INFO: u32 = 203;
    /// 204 Leave Chat.
    pub const LEAVE_CHAT: u32 = 204;
    /// 205 Chat User Joined (§6.10).
    pub const CHAT_USER_JOINED: u32 = 205;
    /// 206 Chat User Departed (§6.10).
    pub const CHAT_USER_DEPARTED: u32 = 206;
    /// 207 Send Chat Text — client to server (§6.5).
    pub const SEND_CHAT_TEXT: u32 = 207;
    /// 208 Receive Chat Text — the server's push to the room (§6.5).
    pub const RECV_CHAT_TEXT: u32 = 208;

    // --- the rest of §6.8, §6.9, §7.6 and §7.7 ------------------------------
    //
    // These arrived here from `kdx-gui/src/session.rs`, where they sat while
    // only one program needed them and where that file's own comment said what
    // was wrong with it: *"a bare 215 in one file and a bare 215 in another is
    // a number nothing compares"*. There are three programs now — the client,
    // the daemon and the IRC gateway — so the numbers live in the crate that
    // owns the protocol, and the reasoning about each stays where it was
    // written.
    //
    // **`captures/rust15/EVIDENCE.txt` is the authority for what each does**,
    // not `analysis/router-map.json`: 201, 204, 217 and 220 are absent from
    // that map and all four demonstrably work against a stock 1.620 server.

    /// 200 Create Private Chat → 216. An empty request.
    pub const CREATE_PRIVATE_CHAT: u32 = 200;
    /// 201 Delete Chat — a bare chat id. The stock Public Chat is refused.
    pub const DELETE_CHAT: u32 = 201;
    /// 209 Set Chat Topic (§7.6).
    pub const SET_CHAT_TOPIC: u32 = 209;
    /// 210 Chat Topic Changed — the push a 209 produces, to every member
    /// **including the setter** (§6.10).
    pub const CHAT_TOPIC_CHANGED: u32 = 210;
    /// 211 Chat Invite.
    pub const CHAT_INVITE: u32 = 211;
    /// 212 Chat Invitation — what the invitee receives.
    pub const CHAT_INVITATION: u32 = 212;
    /// 214 Get Chat List → 215.
    pub const GET_CHAT_LIST: u32 = 214;
    /// 215 Chat List (§6.8) — every room this account may see. A **reply and
    /// never a push**: a stock server sends one only in answer to a 214.
    pub const CHAT_LIST: u32 = 215;
    /// 216 Private Chat — the answer to a 200, carrying the new room.
    pub const PRIVATE_CHAT: u32 = 216;
    /// 217 Create Chat.
    pub const CREATE_CHAT: u32 = 217;
    /// 218 Get Chat → 219.
    pub const GET_CHAT: u32 = 218;
    /// 219 Chat Info — a room's settings.
    pub const CHAT_INFO: u32 = 219;
    /// 220 Set Chat — fetch-modify-send over a 219.
    pub const SET_CHAT: u32 = 220;
    /// 221 Chat Deleted.
    pub const CHAT_DELETED: u32 = 221;

    /// 222 Get Chat DCC Addresses — ask the server for the DCC endpoints of the
    /// other members of a **voice** chat, so a caller can mesh with them (§9).
    pub const GET_CHAT_DCC: u32 = 222;

    /// 223 Chat DCC Addresses — the reply to 222.
    pub const CHAT_DCC: u32 = 223;
    /// 300 Send Private Message (§7.7).
    pub const SEND_PRIVATE_MESSAGE: u32 = 300;
    /// 301 Incoming Private Message (§7.7).
    pub const PRIVATE_MESSAGE_IN: u32 = 301;
}

/// The Public Chat of a fresh server (§6.8).
///
/// The three stock rooms are 1, 2 and 3, and that is the end of the pattern: a
/// room created with 217 came back as `1993642396`. Take every other chat id
/// from the 215 Chat List record rather than counting.
pub const PUBLIC_CHAT: u32 = 1;

/// A user icon is always 32x32 (§6.1): the 1.520 manual says so and every
/// captured bitmap is exactly 1024 pixels. The icon block states neither
/// dimension, so this is what makes its depth recoverable from its length.
pub const ICON_W: usize = 32;
/// Icon height; see [`ICON_W`].
pub const ICON_H: usize = 32;

/// Where a §6.1 user record's variable part starts: the icon block, then the
/// three strings.
pub const USER_STRINGS_OFF: usize = 0x1c;

/// Where a client listens for Direct Client Connections (§8), and the value
/// baked into the Set Identity template at `+0x08`.
///
/// Taken from `handshake::DCC_PORT` so the two cannot drift: the port a client
/// advertises here is the port `conn.rs` has to be listening on.
pub const DEFAULT_DCC_PORT: u32 = crate::handshake::DCC_PORT as u32;

/// What a client that has never been given colours sends (§6.1, `CONFIRMED`):
/// its name black on the amber the vendor's Settings window shows by default.
///
/// Measured, not assumed: in `captures/user-101-colors.bin` the account that
/// never touched its colours reads back `#000000` on `#ffcc00`, and
/// `impl/kdxsrv` seeds a new connection with the same pair. Named here because
/// the value otherwise exists only inside the Set Identity template blob
/// (`tables/setident.bin`, `+0x0e` and `+0x11`), where nothing that builds a
/// record from scratch can find it — see [`UserRecord::default`].
pub const DEFAULT_FOREGROUND: [u8; 3] = [0x00, 0x00, 0x00];

/// The other half of [`DEFAULT_FOREGROUND`]: `#ffcc00`, the Settings window's
/// amber.
pub const DEFAULT_BACKGROUND: [u8; 3] = [0xff, 0xcc, 0x00];

/// The word 104 User Departed carries after the id (§6.10, `CONFIRMED`).
///
/// It read `07000000` for every departure kind tested — clean socket close,
/// admin kick, and kick with the ban flag — so it is a constant and **not** a
/// reason code. Written by [`build_user_departed`]; read back into
/// [`UserDeparted::flags`], which is where a peer that disagrees would show up.
pub const USER_DEPARTED_WORD: u32 = 0x0700_0000;

/// How long a type 1 is when it carries a refusal: eight bytes of codes then
/// sixteen more (§7.10).
///
/// Named rather than spelled `24` inside [`build_error`] because the length is
/// the *whole* difference between an acknowledgement and a refusal on the wire,
/// and a reader who sees a bare number there has no way to tell it is
/// load-bearing. See [`build_error`] for the measurement.
pub const ERROR_FAILURE_LEN: usize = 24;

/// How long a type 1 is when it is the 0/0 acknowledgement most requests get:
/// just the two codes and the opcode. The other half of [`ERROR_FAILURE_LEN`].
pub const ERROR_ACK_LEN: usize = 8;

/// Milliseconds between 1900-01-01 and 1970-01-01, the NTP epoch offset
/// (§6.3): 2208988800 seconds. Proleptic Gregorian and no leap seconds, which
/// is what Python's `datetime` arithmetic in `impl/` does.
pub const KDX_EPOCH_TO_UNIX_MS: u64 = 2_208_988_800_000;

/// What a 1.620 server reports as its version at 105 `+0x28`: 0x0654 is 1620
/// (`impl/kdxsrv/records.py`). The public 1.6xx server sends the same word.
pub const VERSION_WORD: u16 = 0x0654;

/// The server's cap on private-message and broadcast text (§7.7).
///
/// Recorded here because it is the neighbouring limit and gets assumed to
/// apply to chat: it does **not**. Chat text (207/208) is a tail string bounded
/// only by the frame's `u32be` length, and no cap has ever been measured for
/// it — see [`build_chat_text`].
pub const PM_MAX: usize = 0x4000;

/// The 100 Set Identity template, byte for byte as `impl/kdx` ships it: 551
/// bytes, SHA-1 `d30f19300ef7ac6bf2e8af8d204920f6809870bb`.
///
/// A 28-byte §6.1 header followed by the 523-byte stock icon block and nothing
/// else — it carries **no name**, so the name length of 6 at `+0x18` is stale
/// and [`build_set_identity`] always overwrites it. Shipped as data per
/// `rust/README.md`'s "constant tables ship as data"; the icon is the amber
/// default the vendor's Settings window shows.
const SETIDENT_TEMPLATE: &[u8; 551] = include_bytes!("../tables/setident.bin");

/// The stock icon block: everything after the template's 28-byte header, which
/// is exactly the 523 bytes its `+0x0c` length field declares.
fn template_icon_block() -> &'static [u8] {
    &SETIDENT_TEMPLATE[USER_STRINGS_OFF..]
}

// --- strings (§2, §6.5) ----------------------------------------------------

/// A wire string: UTF-8, falling back to latin-1 for 8-bit text from older
/// clients (§2, `CONFIRMED`).
///
/// The fallback decodes the **whole** buffer one byte per character, mapping
/// into U+0000..U+00FF, which is what makes a pre-Unicode client's name
/// readable. It is deliberately not `String::from_utf8_lossy`: that keeps the
/// valid UTF-8 around the bad bytes and puts U+FFFD in their place, so
/// `b"\xe9"` would render as a replacement glyph where the Python — and this —
/// give "é". Never fails and never allocates a replacement character.
pub fn text(raw: &[u8]) -> String {
    match core::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => raw.iter().map(|&b| b as char).collect(),
    }
}

/// A string for the wire: UTF-8 bytes, no length and no terminator (§2).
///
/// UTF-8 rather than latin-1 matters on the send side and not only for
/// display: latin-1 cannot encode anything above U+00FF, so a chat message
/// containing "™" would have failed instead of being sent.
pub fn wire(s: &str) -> Vec<u8> {
    s.as_bytes().to_vec()
}

/// As [`wire`], truncated to `limit` **bytes**.
///
/// The protocol's length fields count bytes (§2), so a cap is a byte cap: it
/// can and does split a multi-byte character in half, and the vendor does the
/// same. `wire_capped("héllo", 2)` is `68 c3`, a half-formed UTF-8 sequence, on
/// purpose. This works on `s.as_bytes()` and never on `&s[..limit]`, because
/// `str` slicing panics on a non-character boundary and this limit can come
/// from a caller holding network-derived data.
pub fn wire_capped(s: &str, limit: usize) -> Vec<u8> {
    let b = s.as_bytes();
    b[..b.len().min(limit)].to_vec()
}

// --- integers (§0: all big-endian) -----------------------------------------

/// A `u16be` at `off`, or `None` if it does not fit in `b`.
///
/// The Python is `int.from_bytes(b[off:off+2], "big")`, which silently returns
/// 0 for a short or out-of-range slice and so turns a malformed frame into a
/// plausible-looking record. A length that overruns its frame is refused here
/// instead (`rust/README.md`), and every caller in this module propagates the
/// `None` rather than substituting a zero.
pub fn be16(b: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    Some(u16::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

/// A `u32be` at `off`; see [`be16`].
pub fn be32(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    Some(u32::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

/// A `u64be` at `off`; see [`be16`].
pub fn be64(b: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    Some(u64::from_be_bytes(b.get(off..end)?.try_into().ok()?))
}

// --- alignment (§6.1) ------------------------------------------------------

/// Round a record length up to the 4-byte boundary records sit on (§6.1).
///
/// The padding is part of the stride, not decoration: a walk that adds the
/// declared length instead desynchronises on the first record whose strings do
/// not happen to end on a boundary. Not universal, though — the client's own
/// 100 payload is sent unpadded; see [`build_set_identity`].
pub const fn round4(n: usize) -> usize {
    n.saturating_add(3) & !3
}

/// The number of zero bytes that take `n` up to that boundary.
pub fn pad4(n: usize) -> usize {
    (4 - n % 4) % 4
}

// --- colours (§6.1) --------------------------------------------------------

/// Three raw bytes — R, G, B — at `off`.
///
/// Colours are carried as `[u8; 3]` rather than as the Python's "#rrggbb"
/// strings, and converted only at the display edge: the wire has no hex in it.
pub fn rgb_at(b: &[u8], off: usize) -> Option<[u8; 3]> {
    let end = off.checked_add(3)?;
    b.get(off..end)?.try_into().ok()
}

/// A colour as `"#rrggbb"`, lowercase — the form the vendor's Settings window
/// shows and the form `impl/` carries internally.
pub fn rgb_to_hex(c: [u8; 3]) -> String {
    format!("#{:02x}{:02x}{:02x}", c[0], c[1], c[2])
}

/// The whitespace `bytes.fromhex` skips, which is CPython's `Py_ISSPACE`: the
/// six ASCII whitespace characters and nothing wider. Rust's
/// `u8::is_ascii_whitespace` leaves out the vertical tab, so it cannot stand in
/// for this on its own.
const fn fromhex_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

/// `"#rrggbb"` or `"rrggbb"` back to three bytes; anything unparseable is
/// black.
///
/// As forgiving as the Python's `hex_rgb`, which this has to match because the
/// value comes from a user's config file rather than from the wire: it strips
/// leading `#` characters, hex-decodes, takes the first three bytes and
/// right-pads with zeros, and gives `[0, 0, 0]` on any failure. It never
/// panics.
///
/// Spelled out as a loop rather than done with `chunks_exact` because
/// `bytes.fromhex` skips whitespace **between** digit pairs: `"ff 00 00"` is
/// red under `impl/`, and a hand-edited config file is exactly where a stray
/// space turns up. Whitespace *inside* a pair is still an error there — Python
/// raises on `"f f00 00"` — so it is one here, and so is an odd digit left over
/// once the whitespace is skipped.
pub fn hex_to_rgb(s: &str) -> [u8; 3] {
    let v = s.trim_start_matches('#').as_bytes();
    let mut out = [0u8; 3];
    let mut byte = 0usize;
    let mut i = 0usize;
    while i < v.len() {
        if fromhex_space(v[i]) {
            i += 1;
            continue;
        }
        let hi = (v[i] as char).to_digit(16);
        // `get` and not `v[i + 1]`: a lone trailing digit is the odd-length
        // case, which Python refuses rather than half-reading.
        let lo = v.get(i + 1).and_then(|&b| (b as char).to_digit(16));
        let (Some(h), Some(l)) = (hi, lo) else {
            return [0, 0, 0];
        };
        // Python decodes the whole string before `[:3]` drops the tail, so a
        // bad digit past the third byte is still an error; a good one is simply
        // not kept.
        if byte < 3 {
            out[byte] = (h * 16 + l) as u8;
        }
        byte += 1;
        i += 2;
    }
    out
}

// --- timestamps (§6.3) -----------------------------------------------------

/// A KDX timestamp as Unix milliseconds, or `None` for 0.
///
/// `CONFIRMED` (§6.3): timestamps are `u64be` **milliseconds since 1900-01-01
/// UTC**. Successive file entries differ by exactly `0x3e8` (1000) per second
/// of wall clock, and a captured value resolves to the run's real date under a
/// 1900 epoch and under no other tried — 1970 gives 2096, 1904 gives 2030. An
/// earlier draft read the *low dword alone* as a Unix time, got 2008 for a 2026
/// capture and filed the mismatch as unexplained: the high dword (`0x3a2` in
/// 2026 captures) is not padding.
///
/// 0 is the protocol's "no timestamp" and callers rely on getting `None` for
/// it, as they do from the Python.
pub fn kdx_to_unix_ms(kdx_ms: u64) -> Option<i64> {
    if kdx_ms == 0 {
        return None;
    }
    // A KDX value above i64::MAX cannot be a date anyone means; it can only
    // arrive from a corrupt or hostile frame, so it is refused rather than
    // wrapped into a negative Unix time.
    let ms = i64::try_from(kdx_ms).ok()?;
    Some(ms - KDX_EPOCH_TO_UNIX_MS as i64)
}

/// Unix milliseconds as a KDX timestamp, saturating at 0 for dates before
/// 1900, which the field cannot represent. A `SystemTime` that far back is
/// reachable on a misconfigured clock, so this saturates rather than wraps.
pub fn unix_ms_to_kdx(unix_ms: i64) -> u64 {
    let t = unix_ms.saturating_add(KDX_EPOCH_TO_UNIX_MS as i64);
    if t < 0 {
        0
    } else {
        t as u64
    }
}

/// Now, as a KDX timestamp. `std::time` only: a date library would be a
/// dependency, and the point of the port is a binary with none.
pub fn kdx_now() -> u64 {
    match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => unix_ms_to_kdx(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        // A clock set before 1970. Saturating twice is harmless: the result is
        // 0, which is exactly the protocol's "no timestamp".
        Err(e) => unix_ms_to_kdx(-i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX)),
    }
}

// --- the message-type catalog (§1) -----------------------------------------

/// The §1 catalog, in code order so [`type_name`] can binary-search it.
///
/// Decoded from the vendor's own name table; 164 codes are assigned and the
/// other 944 slots below 1108 are not, which is why the lookup is fallible.
/// The vendor's binaries answer "Unknown!" for an unassigned code — including
/// for type 1, the error/ack, which is genuinely absent from the table.
const TYPE_NAMES: &[(u32, &str)] = &[
    (0, "None"),
    (100, "Set Identity"),
    (101, "User List"),
    (102, "User Changed"),
    (103, "User Joined"),
    (104, "User Departed"),
    (105, "Server Info"),
    (106, "Server Icon"),
    (107, "Server Greeting"),
    (108, "Ping"),
    (109, "Pong"),
    (110, "Set Mini User Icon"),
    (111, "Mini User Icon Changed"),
    (112, "Get Server Greeting"),
    (113, "Get Extra Server Info"),
    (114, "Extra Server Info"),
    (115, "Get My Address"),
    (116, "Your Address"),
    (117, "SKPK"),
    (140, "Open Connection Monitor"),
    (141, "Close Connection Monitor"),
    (142, "Get Connection Monitor Info"),
    (143, "Connection Monitor Info"),
    (150, "Disconnect User"),
    (151, "Disconnect Message"),
    (152, "Get User Info"),
    (153, "User Info"),
    (154, "Send Broadcast Message"),
    (155, "Rcv Broadcast Message"),
    (170, "Get Server Settings"),
    (171, "Server Settings Info"),
    (172, "Set Server Settings"),
    (173, "Set Server Settings Done"),
    (174, "Shutdown Server"),
    (175, "Upgrade Server Software"),
    (180, "Server History Join"),
    (181, "Server History Join (R)"),
    (182, "Server History Leave"),
    (183, "Server History Added"),
    (184, "Login"),
    (185, "Disconnected"),
    (186, "Abort File Download"),
    (187, "Abort File Upload"),
    (188, "Finished File Download"),
    (189, "Finished File Upload"),
    (190, "Server Started"),
    (191, "Login Failed"),
    (200, "Create Private Chat"),
    (201, "Delete Chat"),
    (202, "Join Chat"),
    (203, "Chat Window Info"),
    (204, "Leave Chat"),
    (205, "Chat User Joined"),
    (206, "Chat User Departed"),
    (207, "Send Chat Text"),
    (208, "Receive Chat Text"),
    (209, "Set Chat Topic"),
    (210, "Chat Topic Changed"),
    (211, "Chat Invite"),
    (212, "Chat Invitation"),
    (213, "Must Join Chat"),
    (214, "Get Chat List"),
    (215, "Chat List"),
    (216, "Create Private Chat (R)"),
    (217, "Create Chat"),
    (218, "Get Chat"),
    (219, "Chat Info"),
    (220, "Set Chat"),
    (221, "Chat Deleted"),
    (222, "Get Chat DCC Addresses"),
    (223, "Chat DCC Addresses"),
    (300, "Send Private Message"),
    (301, "Incoming Private Message"),
    (400, "Get File List"),
    (401, "File List"),
    (402, "Create Folder"),
    (403, "Create Alias"),
    (404, "Delete File/Folder"),
    (405, "Move To Trash"),
    (406, "Rename File/Folder"),
    (407, "Move File/Folder"),
    (408, "Copy File/Folder"),
    (409, "Get File/Folder Info"),
    (410, "File/Folder Info"),
    (411, "Set File/Folder Info"),
    (412, "Download File"),
    (413, "Download File (R)"),
    (414, "Download File (D)"),
    (415, "Upload File"),
    (416, "Upload File (R)"),
    (417, "Upload File (D)"),
    (418, "Upload File (C)"),
    (419, "Notify Speed Limit"),
    (420, "Launch File"),
    (421, "Empty Trash"),
    (422, "Volume Info"),
    (423, "Set Volume Info"),
    (450, "Generate Catalog"),
    (451, "Generate Catalog (S)"),
    (452, "File Search"),
    (453, "File Search (R)"),
    (502, "Get Account Class"),
    (503, "Account Class Info"),
    (504, "Set Account Class"),
    (505, "Get Account Class List"),
    (506, "Account Class List"),
    (507, "Create Account"),
    (508, "Delete Account"),
    (509, "Get Account"),
    (510, "Account Info"),
    (511, "Set Account"),
    (512, "Get Account List"),
    (513, "Account List"),
    (514, "Account Changed"),
    (515, "Account Deleted"),
    (550, "Change Own Password"),
    (551, "Change Own Password Done"),
    (600, "Create Newsgroup"),
    (601, "Delete Newsgroup"),
    (602, "Get Newsgroup"),
    (603, "Newsgroup Info"),
    (604, "Set Newsgroup"),
    (605, "Get Newsgroup List"),
    (606, "Newsgroup List"),
    (607, "Get News Messages"),
    (608, "News Messages"),
    (609, "Get News Message"),
    (610, "News Message"),
    (611, "Post News Message"),
    (612, "Delete News Message"),
    (613, "News Message Posted"),
    (614, "News Message Deleted"),
    (700, "Get Tracker Group List"),
    (701, "Tracker Group List"),
    (702, "Get Tracker Server List"),
    (703, "Tracker Server List"),
    (710, "Get TrackerServ Settings"),
    (711, "TrackerServ Settings Info"),
    (712, "Set TrackerServ Settings"),
    (713, "Set TrackerServ Settings Done"),
    (720, "Get TrackerServ Statistics"),
    (721, "TrackerServ Statistics"),
    (800, "Open Process Monitor"),
    (801, "Close Process Monitor"),
    (802, "Get Process List"),
    (803, "Process List"),
    (804, "Exit/Terminate Process"),
    (900, "Open View Display"),
    (901, "Close View Display"),
    (902, "View Display Params"),
    (903, "View Display Update"),
    (904, "View Display Mouse"),
    (905, "View Display Keyboard"),
    (1000, "Start Voice"),
    (1001, "Start Voice (R)"),
    (1002, "Set Voice Format"),
    (1003, "Voice Data"),
    (1100, "Create Folder Access"),
    (1101, "Delete Folder Access"),
    (1102, "Folder Access Deleted"),
    (1103, "Get Folder Access"),
    (1104, "Folder Access Info"),
    (1105, "Set Folder Access"),
    (1106, "Get Folder Access List"),
    (1107, "Folder Access List"),
];

/// The §1 catalog name for a message type, or `None` for an unassigned code.
///
/// `type_name(1)` is `None` on purpose: the ack/error type is not in the
/// vendor's table (§7.10), so the error path must not depend on this lookup.
pub fn type_name(msgtype: u32) -> Option<&'static str> {
    TYPE_NAMES
        .binary_search_by_key(&msgtype, |&(code, _)| code)
        .ok()
        .map(|i| TYPE_NAMES[i].1)
}

// --- types -----------------------------------------------------------------

/// A 32x32 user icon (§6.1) or a server banner (§6.1a), unpacked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Icon {
    /// 1 is seen with 4bpp and 3 with 8bpp. Carried through rather than
    /// trusted: the depth follows from the bitmap's length, not from this.
    pub version: u8,
    /// 4 or 8, implied by the bitmap size — the block never states it.
    pub bpp: u8,
    /// 1..=256 entries. The wire stores the count **minus one**; see
    /// [`parse_icon_block`].
    pub palette: Vec<[u8; 3]>,
    /// [`ICON_H`] rows of [`ICON_W`] **0-based** palette indices.
    pub rows: Vec<Vec<u8>>,
}

/// One user, as it appears in 101/102/103 and as a client sends it in 100
/// (§6.1).
///
/// `Default` is written out below rather than derived; see the note there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserRecord {
    /// Assigned from 1 per connection; 0 in an outbound 100.
    pub user_id: u32,
    /// Where this user listens for DCC (§8). 0 means no listener advertised.
    pub dcc_port: u32,
    /// The user's own name colour (§6.1, `CONFIRMED`).
    pub foreground: [u8; 3],
    pub background: [u8; 3],
    pub name: String,
    /// String 2 — a status line, e.g. "kdx.preterhuman.net".
    pub status: String,
    /// String 3 — unidentified and empty in every capture, in both directions.
    pub extra: String,
    pub icon: Option<Icon>,
}

/// **Not derived.** A derived `Default` gives `[0, 0, 0]` for both colours, and
/// `UserRecord { name, ..Default::default() }` — the shape a server builds a
/// record in — would then put `00 00 00` at `+0x11` and render every user's
/// name black on black. §6.1's never-configured default is
/// [`DEFAULT_FOREGROUND`] on [`DEFAULT_BACKGROUND`], so that is what a blank
/// record carries.
///
/// `dcc_port` stays 0 and does **not** get [`DEFAULT_DCC_PORT`]: 0 is the
/// protocol's "no listener advertised" (§8), and filling in 10600 for a user
/// who never claimed it points a DCC attempt at a dead port. The colours are
/// different because §6.1 has a confirmed default and the port has none.
impl Default for UserRecord {
    fn default() -> Self {
        Self {
            user_id: 0,
            dcc_port: 0,
            foreground: DEFAULT_FOREGROUND,
            background: DEFAULT_BACKGROUND,
            name: String::new(),
            status: String::new(),
            extra: String::new(),
            icon: None,
        }
    }
}

/// The result of walking a 101/102/103 payload.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserList {
    pub users: Vec<UserRecord>,
    /// Set when the walk did not land exactly on the end of the payload.
    ///
    /// That is the only objective check there is, and it is the only one made:
    /// see the note on [`parse_user_list`].
    pub desync: Option<String>,
}

/// 105 Server Info (§6.2, §7.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerInfo {
    /// The file-transfer master key (§7.4). Opaque: the client stores it and
    /// hands it to transfer connections.
    pub transfer_key: [u8; 32],
    /// **Our own** id on this connection, which is where a client learns it.
    pub user_id: u64,
    /// 0x0654 is 1.620.
    pub version: u16,
    pub name: String,
    pub description: String,
    pub hostname: String,
}

/// 203 Chat Window Info (§6.4), and the 216 that answers 200 (§6.9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatWindowInfo {
    /// KDX milliseconds since 1900 (§6.3); see [`kdx_to_unix_ms`]. Zero on a
    /// 216, which is otherwise this same record.
    pub timestamp: u64,
    pub chat_id: u32,
    /// `+0x0c` — the second word of a private chat's 8-byte token, 0 for a
    /// permanent room. The same word the 215 record carries at `+0x04`.
    pub token: u32,
    /// `+0x14` — [`CHAT_FLAG_PRIVATE`] / [`CHAT_FLAG_VOICE`], as a half-word.
    pub flags: u16,
    pub members: Vec<u32>,
    pub name: String,
    /// `0x24 + 4*members + name_len`, the payload this was read from.
    pub record_len: usize,
}

/// 207 / 208 chat text (§6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatText {
    pub chat_id: u32,
    /// Meaningful on 208; sent as 0 on 207, where the server takes the sender
    /// from the connection.
    pub sender_id: u32,
    /// `??` — flags or style (§6.5). Zero in every capture.
    pub flags: u32,
    pub text: String,
}

/// 205 Chat User Joined / 206 Chat User Departed (§6.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChatUser {
    pub chat_id: u32,
    pub user_id: u32,
}

/// 104 User Departed (§6.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserDeparted {
    pub user_id: u32,
    /// The trailing word, `07000000` for every departure kind tested — clean
    /// close, admin kick, and kick with the ban flag — so **not** a reason
    /// code. 0 when the peer sent the 4-byte short form.
    pub flags: u32,
}

/// Why an icon could not be encoded. Decoding failures are plain `None`: a
/// user whose icon will not parse is still a user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconError {
    /// Not [`ICON_W`] x [`ICON_H`].
    WrongSize,
    /// A palette outside 1..=256 entries; the wire stores the count minus one
    /// in a byte, so 256 is the ceiling and 0 has no representation.
    PaletteSize(usize),
    /// A pixel indexes past the end of the palette.
    IndexOutOfPalette(u8),
}

impl fmt::Display for IconError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WrongSize => write!(f, "a KDX user icon is exactly {ICON_W}x{ICON_H} (§6.1)"),
            Self::PaletteSize(n) => write!(f, "palette has {n} entries; 1 to 256"),
            Self::IndexOutOfPalette(v) => write!(f, "pixel index {v} is outside the palette"),
        }
    }
}

impl std::error::Error for IconError {}

// --- icons (§6.1) ----------------------------------------------------------

/// One §6.1 icon block.
///
/// | `+0x00` | `u8` | version (1 with 4bpp, 3 with 8bpp) |
/// | `+0x01` | `u8` | palette entries **minus one** |
/// | `+0x02` | | that many + 1 RGB triples |
/// | | | then the 32x32 bitmap, **0-based** indices |
///
/// There is no padding between the palette and the bitmap, and the depth
/// follows from what is left: 512 pixel bytes is two pixels per byte, high
/// nibble first; 1024 is one byte each.
///
/// The count byte is one less than the number of entries. An earlier revision
/// read it as the entry count, skipped three pad bytes, and treated index 0 as
/// transparent — and the two mistakes cancel exactly in the header size, since
/// `2 + 3n + 3` and `2 + 3(n+1)` are the same number. Every icon therefore
/// decoded to the right *shape* with every colour off by one entry: a 4-colour
/// icon survives that almost unharmed, a 256-colour one comes out as confetti,
/// and the giveaway was that the silhouette was perfect. protocol.md §6.1
/// still carries a superseded `CONFIRMED` paragraph claiming 1-based indices;
/// the layout table in the same section says 0-based, `impl/` implements
/// 0-based, and rendering the icons settled it — under this rule `xen`'s icon
/// is a clean Rubik's cube.
///
/// `None` for a block under 5 bytes, for a palette that does not fit, and for
/// a pixel count that is neither 512 nor 1024. The Python instead returns a
/// record with an `error` string and no rows; here the caller keeps the user
/// and loses only the picture.
pub fn parse_icon_block(block: &[u8]) -> Option<Icon> {
    if block.len() < 5 {
        return None;
    }
    let entries = block[1] as usize + 1;
    let header = 2 + 3 * entries;
    let palette: Vec<[u8; 3]> = block
        .get(2..header)?
        .chunks_exact(3)
        .map(|c| [c[0], c[1], c[2]])
        .collect();
    let px = block.get(header..)?;
    let (bpp, vals) = if px.len() == ICON_W * ICON_H / 2 {
        let mut vals = Vec::with_capacity(ICON_W * ICON_H);
        for &byte in px {
            vals.push(byte >> 4);
            vals.push(byte & 0x0f);
        }
        (4u8, vals)
    } else if px.len() == ICON_W * ICON_H {
        (8u8, px.to_vec())
    } else {
        return None;
    };
    let rows = vals.chunks(ICON_W).map(|r| r.to_vec()).collect();
    Some(Icon {
        version: block[0],
        bpp,
        palette,
        rows,
    })
}

/// The encode side of §6.1's icon block, the inverse of [`parse_icon_block`].
///
/// The version is **derived from the palette size**, not taken from
/// `icon.version`: up to 16 colours pack two pixels per byte and are version 1,
/// more take a byte each and are version 3. That is what the Python does and
/// what round-trips every captured block; an icon whose stated version
/// disagreed with its palette would be re-encoded to the depth its palette
/// implies.
pub fn build_icon_block(icon: &Icon) -> Result<Vec<u8>, IconError> {
    if icon.rows.len() != ICON_H || icon.rows.iter().any(|r| r.len() != ICON_W) {
        return Err(IconError::WrongSize);
    }
    if icon.palette.is_empty() || icon.palette.len() > 256 {
        return Err(IconError::PaletteSize(icon.palette.len()));
    }
    let four = icon.palette.len() <= 16;
    let mut out = Vec::with_capacity(2 + 3 * icon.palette.len() + ICON_W * ICON_H);
    out.push(if four { 1 } else { 3 });
    out.push((icon.palette.len() - 1) as u8);
    for colour in &icon.palette {
        out.extend_from_slice(colour);
    }
    let flat: Vec<u8> = icon.rows.iter().flatten().copied().collect();
    if let Some(&bad) = flat.iter().find(|&&v| v as usize >= icon.palette.len()) {
        return Err(IconError::IndexOutOfPalette(bad));
    }
    if four {
        // ICON_W * ICON_H is even, so no pixel is left without a partner.
        for pair in flat.chunks_exact(2) {
            out.push((pair[0] << 4) | pair[1]);
        }
    } else {
        out.extend_from_slice(&flat);
    }
    Ok(out)
}

// --- 100 Set Identity (§6.1) -----------------------------------------------

/// The 100 payload: a §6.1 user record carrying the name, the two colours, the
/// icon and the DCC port this client listens on.
///
/// `dcc_port` of 0 leaves the template's [`DEFAULT_DCC_PORT`] in place rather
/// than advertising "no DCC listener" — the Python only writes `+0x08` when
/// the port is truthy, and the vendor client does claim 10600 whether or not
/// it has opened a listener. Stated here rather than left as an accident of
/// falsiness. The matching hard-won note is on the server side: ignoring the
/// inbound `+0x08` leaves every user advertising the default, so a peer
/// dialling from the user list reaches whatever is on 10600 — usually the
/// dialler's own listener.
///
/// The payload is **unpadded**, unlike the records a server puts in a 101
/// (§6.1 pads to 4). The vendor server accepts it, verified live, and the
/// frame layer pads to 16 with the LCG filler regardless, so rounding it here
/// would change bytes on the wire for no reason.
///
/// The name is capped at 255 bytes even though its length field is a `u16be`.
/// That is the Python's conservatism rather than a protocol limit, kept for
/// byte-parity; the other two user-record strings are genuinely `u8`-counted.
///
/// An icon that will not encode falls back to the stock template block, since
/// a Set Identity has to be *some* record; a caller that cares should call
/// [`build_icon_block`] itself first.
pub fn build_set_identity(
    name: &str,
    foreground: Option<[u8; 3]>,
    background: Option<[u8; 3]>,
    icon: Option<&Icon>,
    dcc_port: u32,
) -> Vec<u8> {
    let mut head = [0u8; USER_STRINGS_OFF];
    head.copy_from_slice(&SETIDENT_TEMPLATE[..USER_STRINGS_OFF]);
    let block: Vec<u8> = match icon {
        Some(i) => build_icon_block(i).unwrap_or_else(|_| template_icon_block().to_vec()),
        None => template_icon_block().to_vec(),
    };
    if let Some(fg) = foreground {
        head[0x0e..0x11].copy_from_slice(&fg);
    }
    if let Some(bg) = background {
        head[0x11..0x14].copy_from_slice(&bg);
    }
    if dcc_port != 0 {
        head[0x08..0x0c].copy_from_slice(&dcc_port.to_be_bytes());
    }
    let nb = wire_capped(name, 255);
    // Both lengths are bounded above by construction: an icon block is at most
    // 2 + 768 + 1024 bytes and the name at most 255, so neither `as` truncates.
    head[0x0c..0x0e].copy_from_slice(&(block.len() as u16).to_be_bytes());
    head[0x18..0x1a].copy_from_slice(&(nb.len() as u16).to_be_bytes());
    let mut out = Vec::with_capacity(head.len() + block.len() + nb.len());
    out.extend_from_slice(&head);
    out.extend_from_slice(&block);
    out.extend_from_slice(&nb);
    out
}

// --- 101 / 102 / 103 the user list (§6.1) ----------------------------------

/// One §6.1 user record at `off`, with the **padded** length the walk advances
/// by.
///
/// | `+0x00` | `u32be` | user id |
/// | `+0x04` | 4 | `??` — zero on most records, `0b 00 00 00` on one public user |
/// | `+0x08` | `u32be` | DCC listen port (§8) |
/// | `+0x0c` | `u16be` | icon block length; 0 = no icon |
/// | `+0x0e` | 3 | foreground colour, RGB |
/// | `+0x11` | 3 | background colour, RGB |
/// | `+0x14` | 4 | `??` — `ff 00 00 00` and `00 00 ff 04` observed |
/// | `+0x18` | `u16be` | name length — 16-bit, unlike the other two |
/// | `+0x1a` | `u8` | length of string 2, a status line |
/// | `+0x1b` | `u8` | length of string 3 |
/// | `+0x1c` | | the icon block, then the three strings |
///
/// Length is `round4(0x1c + icon_len + name_len + len2 + len3)`. The `+0x0c`
/// length is what makes the record variable: an earlier draft placed the icon
/// at a fixed `+0x27` for 512 bytes with the name at `+0x227`, which is a
/// coincidence of one icon size (`0x1c + 523 = 0x227`) and desynchronises on
/// the first record of any server whose users have different icons.
///
/// `None` if the header does not fit or the declared strings run past the end
/// of the payload. The Python reads on regardless and returns a
/// plausible-looking record built from whatever bytes follow; refusing is this
/// port's rule for anything arriving from a socket, and it changes behaviour
/// only for input that is already broken.
pub fn parse_user_record(payload: &[u8], off: usize) -> Option<(UserRecord, usize)> {
    let head_end = off.checked_add(USER_STRINGS_OFF)?;
    if head_end > payload.len() {
        return None;
    }
    // Every offset below is inside the header, which is now known to fit, so
    // none of these additions can overflow.
    let icon_len = be16(payload, off + 0x0c)? as usize;
    let foreground = rgb_at(payload, off + 0x0e)?;
    let background = rgb_at(payload, off + 0x11)?;
    let name_len = be16(payload, off + 0x18)? as usize;
    let len2 = *payload.get(off + 0x1a)? as usize;
    let len3 = *payload.get(off + 0x1b)? as usize;

    // Bounded by two u16s and two u8s, so this sum cannot overflow a usize.
    let declared = USER_STRINGS_OFF + icon_len + name_len + len2 + len3;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let mut p = head_end + icon_len;
    let icon = if icon_len > 0 {
        parse_icon_block(payload.get(head_end..p)?)
    } else {
        None
    };
    let name = text(payload.get(p..p + name_len)?);
    p += name_len;
    let status = text(payload.get(p..p + len2)?);
    p += len2;
    let extra = text(payload.get(p..p + len3)?);

    let record = UserRecord {
        user_id: be32(payload, off)?,
        dcc_port: be32(payload, off + 0x08)?,
        foreground,
        background,
        name,
        status,
        extra,
        icon,
    };
    // The padded length, which is the stride even though the last record of a
    // payload may be the one that reveals a stride error; see parse_user_list.
    Some((record, round4(declared)))
}

/// A bare concatenation of §6.1 records — no outer count, no separator, no
/// terminator. The payload of 101 User List, and of 102 / 103 with one record.
///
/// The walk checks itself against the one objective thing available: whether it
/// lands exactly on the end of the payload. An earlier version *also* rejected
/// names it judged unprintable, and raised a false alarm on a real server where
/// the walk was perfect and the "unprintable" bytes were UTF-8 in a user's name
/// (`BH@K§_ita™ [ø] - MBP`). A guess about content cannot tell a bad walk from
/// an unusual name, so it no longer decides — **do not add a printability
/// heuristic.**
///
/// Two deviations from the Python, both for input that is already broken:
/// a record whose declared strings overrun the payload stops the walk and is
/// reported rather than pushed half-read, and any non-empty payload that
/// yields no records is reported as desync (the Python stays quiet below 4
/// bytes).
pub fn parse_user_list(payload: &[u8]) -> UserList {
    let mut users = Vec::new();
    let mut off = 0usize;
    let mut desync = None;
    while off + USER_STRINGS_OFF <= payload.len() {
        match parse_user_record(payload, off) {
            Some((record, size)) if size > 0 => {
                users.push(record);
                off += size;
            }
            _ => {
                desync = Some(format!(
                    "the record at offset {} declares more than the {} bytes of payload that \
                     remain - the record stride is wrong for this server",
                    off,
                    // What remains, not the total: the total names a number the
                    // broken record never claimed and points a reader at the
                    // wrong end of the payload. The loop guard keeps `off`
                    // inside the payload; saturating rather than trusting that.
                    payload.len().saturating_sub(off)
                ));
                break;
            }
        }
    }
    if desync.is_none() {
        if users.is_empty() && !payload.is_empty() {
            desync = Some(format!(
                "{}-byte payload but not one complete record",
                payload.len()
            ));
        } else if off != payload.len() {
            desync = Some(format!(
                "walk consumed {} of {} bytes - the record stride is wrong for this server",
                off,
                payload.len()
            ));
        }
    }
    UserList { users, desync }
}

// --- 104 User Departed (§6.10) ---------------------------------------------

/// 104 User Departed: the id that left, then a constant word.
///
/// **Not the mirror of 103.** Only the id is sent, because the client already
/// holds the record; a reader that expects a §6.1 record here drops every
/// departure on the floor. A real server and [`build_user_departed`] send 8
/// bytes; `impl/kdxsrv` sends only 4, so the trailing word stays optional here
/// and reads as 0 when absent.
pub fn parse_user_departed(payload: &[u8]) -> Option<UserDeparted> {
    Some(UserDeparted {
        user_id: be32(payload, 0)?,
        flags: be32(payload, 4).unwrap_or(0),
    })
}

// --- 105 Server Info (§6.2, §7.4) ------------------------------------------

/// 105 Server Info.
///
/// | `0x00` | 32 | the file-transfer master key (§7.4) |
/// | `0x20` | `u64be` | **our own** user id on this connection |
/// | `0x28` | `u16be` | server version word, 0x0654 = 1.620 |
/// | `0x2a` | 2 | `??` — `0001` from one real server, `0000` from the other |
/// | `0x2c` | 24 | `??` — zeros |
/// | `0x44` | `u32be` | `??` — constant 0x00000002 |
/// | `0x48` | `u8` x3 | lengths of name, description and hostname |
/// | `0x4b` | 1 | pad |
/// | `0x4c` | | the three strings, concatenated |
///
/// **Three `u8` lengths, not a little-endian `u32`.** protocol.md §6.2 marks
/// the byte at `0x48` a `GUESS` between "a `u8` length followed by three
/// reserved bytes" and "a little-endian `u32` length — which would make the
/// protocol mixed-endian", and its own sample (`"New Server"`, 10/0/0) is the
/// degenerate case that fits both. `captures/preterhuman/server-105.bin`
/// settles it: `0x48..0x4c` is `10 9e 13 00`, so 16 + 158 + 19 = 193, and
/// `0x4c + 193` is exactly that payload's 269 bytes, with the strings visibly
/// `"higher intellect"`, a description, and `"kdx.preterhuman.net"`. Under the
/// little-endian `u32` reading the name would be 0x00139e10 bytes long.
/// Nothing in this module is little-endian.
///
/// Sequencing (§7.1, `CONFIRMED`): a real server sends 105 only **after** the
/// client sends 100 Set Identity. A client that logs in and waits gets 101 and
/// nothing else, never learns the transfer key, and can never start a
/// download. `impl/kdxsrv` sends 105 unprompted and the vendor client accepts
/// that, so a client must not depend on the order — it must send 100 to
/// provoke the reply.
///
/// The whole 0x4c-byte header and all three strings must be present or this is
/// `None`. The Python returns a half-filled record for a short payload, with
/// the id and the version as `None` and the strings empty; that hands a caller
/// a `ServerInfo` naming no server and no id, which is worse than saying the
/// frame was not one.
pub fn parse_server_info(payload: &[u8]) -> Option<ServerInfo> {
    let transfer_key = server_info_transfer_key(payload)?;
    let user_id = be64(payload, 0x20)?;
    let version = be16(payload, 0x28)?;
    let lens = [
        *payload.get(0x48)? as usize,
        *payload.get(0x49)? as usize,
        *payload.get(0x4a)? as usize,
    ];
    let mut p: usize = 0x4c;
    let mut strings = [String::new(), String::new(), String::new()];
    for (slot, n) in strings.iter_mut().zip(lens) {
        *slot = text(payload.get(p..p.checked_add(n)?)?);
        p += n;
    }
    let [name, description, hostname] = strings;
    Some(ServerInfo {
        transfer_key,
        user_id,
        version,
        name,
        description,
        hostname,
    })
}

/// Just the 32-byte transfer key, for a connection that wants it before it
/// cares about the rest.
///
/// `impl/kdx/client.py` snoops **every** 105 for this and for the `u64be` id at
/// `+0x20`, whether or not anything else parses the frame: the key is needed
/// before any transfer connection can open (§7.4), and the id is needed to tell
/// your own chat lines from other people's.
pub fn server_info_transfer_key(payload: &[u8]) -> Option<[u8; 32]> {
    payload.get(..32)?.try_into().ok()
}

// --- 202 / 203 / 204 joining a chat (§6.4, §6.8) ---------------------------

/// 202 Join Chat: the chat id and a zero word. The reply is 203 to the joiner
/// and 205 to everyone already in the room.
pub fn build_join_chat(chat_id: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&chat_id.to_be_bytes());
    out
}

/// 204 Leave Chat: the same first word, and nothing else. `impl/kdxsrv` reads
/// only that word and falls back to [`PUBLIC_CHAT`] on a shorter payload.
pub fn build_leave_chat(chat_id: u32) -> [u8; 4] {
    chat_id.to_be_bytes()
}

/// 203 Chat Window Info — the room a 202 landed in (§6.4).
///
/// | `+0x00` | `u64be` | timestamp, KDX ms since 1900 (§6.3) |
/// | `+0x08` | `u32be` | chat id |
/// | `+0x0c` | `u32be` | a private chat's second token word, else 0 |
/// | `+0x10` | 4 | `??` — zeros |
/// | `+0x14` | `u16be` | flags |
/// | `+0x16` | `u16be` | **member count** |
/// | `+0x18` | 8 | `??` — zeros |
/// | `+0x20` | `u8` | name length |
/// | `+0x21` | 3 | pad |
/// | `+0x24` | `u32be` x count | the members' user ids |
/// | after | | the chat name |
///
/// Length is `0x24 + 4*count + name_len`, with no trailing pad. An earlier
/// draft recorded a **fixed 51 bytes**, which is this formula with one member
/// and an 11-character name — the only case our test server ever produced,
/// because nobody else was ever in the room. `captures/public/chat-203.bin` is
/// 63 bytes with four members.
///
/// **The member count is a `u16be` at `+0x16`, not a `u32be` at `+0x14`.**
/// §6.4 reads the whole word and every capture in this tree agrees with it,
/// because every one of them is a permanent room, where the high half is zero
/// and the two readings are the same number. A private chat's 203 reads
/// `00 01 00 02` there and a voice chat's `00 02 00 01`
/// (`captures/rust15/c3-layout.txt` §5, `c6-send.txt`): the high half is the
/// flags half-word the 215 record carries at `+0x0c`. Under the old reading
/// those become 65538 and 131073 members, the bounds check below refuses the
/// record, and a client silently drops the 203 for **every private and every
/// voice room it joins** — the two kinds a user has to be told about.
///
/// `count` is attacker-controlled, so it is checked against the payload before
/// anything is allocated: the Python does not check and would happily try to
/// read `4 * 0xffff` ids from a 4-byte payload.
pub fn parse_chat_window_info(payload: &[u8]) -> Option<ChatWindowInfo> {
    let timestamp = be64(payload, 0)?;
    let chat_id = be32(payload, 0x08)?;
    let count = be16(payload, 0x16)? as usize;
    let name_len = *payload.get(0x20)? as usize;
    let ids_at = 0x24usize;
    let body = ids_at.checked_add(count.checked_mul(4)?)?;
    let record_len = body.checked_add(name_len)?;
    if record_len > payload.len() {
        return None;
    }
    let members = payload
        .get(ids_at..body)?
        .chunks_exact(4)
        .map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
        .collect();
    Some(ChatWindowInfo {
        timestamp,
        chat_id,
        token: be32(payload, 0x0c)?,
        flags: be16(payload, 0x14)?,
        members,
        name: text(payload.get(body..record_len)?),
        record_len,
    })
}

/// 205 Chat User Joined / 206 Chat User Departed (§6.10).
///
/// A real server sends 12 bytes — `00000001 00000002 00000000`, the third word
/// being flags — and `impl/kdxsrv` sends only the first 8. Both forms parse;
/// nothing has ever been observed in the third word, so it is not carried.
pub fn parse_chat_user(payload: &[u8]) -> Option<ChatUser> {
    Some(ChatUser {
        chat_id: be32(payload, 0)?,
        user_id: be32(payload, 4)?,
    })
}

// --- 207 / 208 chat text (§6.5) --------------------------------------------

/// 207 Send Chat Text: the chat id, **eight zero bytes**, then the text.
///
/// The two header words after the id are the sender id and the flags of §6.5.
/// Only the server-to-client (208) form is `CONFIRMED`; the client-side fields
/// are provisional, and zeros are what has been verified to work against the
/// vendor server — which takes the sender from the connection and ignores what
/// is written here.
///
/// There is deliberately **no length cap**, unlike private messages and
/// broadcasts, which the server caps at [`PM_MAX`] (§7.7). The text is a tail
/// string bounded only by the frame's `u32be` length (§3.1); no equivalent cap
/// has ever been measured for chat, so none is invented here.
pub fn build_chat_text(chat_id: u32, text: &str) -> Vec<u8> {
    let body = wire(text);
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&chat_id.to_be_bytes());
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(&body);
    out
}

/// 208 Receive Chat Text, and an inbound 207 (§6.5).
///
/// | `+0x00` | `u32be` | chat id |
/// | `+0x04` | `u32be` | sender user id |
/// | `+0x08` | `u32be` | `??` — flags/style, 0 in every capture |
/// | `+0x0c` | rest | the message text, `payload_len - 12` bytes |
///
/// The text is a **tail string**: no length prefix and no terminator, bounded
/// by the frame's own `u32be` length (§3.1). That is why chat text is not
/// subject to the 255-byte ceiling the length-table strings have.
///
/// Worth knowing on the server side: `impl/kdxsrv` echoes the 208 back to the
/// sender as well, so a client renders what the server sends rather than its
/// own copy, and the room's ordering comes from the server.
pub fn parse_chat_text(payload: &[u8]) -> Option<ChatText> {
    Some(ChatText {
        chat_id: be32(payload, 0)?,
        sender_id: be32(payload, 4)?,
        flags: be32(payload, 8)?,
        text: text(payload.get(12..)?),
    })
}

// --- the chat room, beyond joining it (§6.8, §7.6, §7.11) ------------------
//
// Everything below was measured against a stock KDXServer 1.620 in docker on
// 2026-08-24; the run is `captures/rust15/` and its index is that directory's
// `EVIDENCE.txt`. Where protocol.md and a capture disagree the doc comment
// says so and gives the bytes, because two of the shapes here were `GUESS` in
// §6.10 and one of the "verified live" rows in §7.6 is wrong.

/// A chat's flags: the `u32be` at a 215 record's `+0x0c` and the `u16be` at a
/// chat record's `+0x28` carry the same two bits.
///
/// A private chat, the kind 200 makes. `CONFIRMED` — the room 200 created
/// listed with `+0x0c = 1` (`captures/rust15/c3-layout.txt` §8).
pub const CHAT_FLAG_PRIVATE: u32 = 1;

/// A voice chat: the stock *Voice Chat* holds it, and a 217 that sets the
/// half-word to 2 produces a room that lists with it — so it is the client's
/// *Voice Chat* checkbox and not a read-only property of the stock room
/// (`captures/rust15/c3-layout.txt` §2, `c7-tail.txt`).
pub const CHAT_FLAG_VOICE: u32 = 2;

/// Every account class may act: `0xffffffff`, which is what the stock *Public
/// Chat* and *Voice Chat* hold in all three masks.
pub const CHAT_ALL_CLASSES: u32 = 0xffff_ffff;

/// Class 0 alone — bit 31 (§7.6). The stock *Admin Lounge*, whose description
/// is "For the administrators only!", holds exactly this in all three.
pub const CHAT_ADMIN_ONLY: u32 = 1 << 31;

/// The fixed part of one 215 Chat List record.
/// The fixed part of a 300/301 private message (§7.7).
pub const PM_HEADER: usize = 0x10;

/// 300 Send Private Message (§7.7): a `u32be` target, twelve zero bytes, then
/// the text with **no length prefix** — the frame's own length is the only
/// bound, which is why every reader of one clips.
///
/// The text is not capped here. The server caps it at [`PM_MAX`] and says so;
/// a client that silently truncated what somebody typed would be the worse of
/// the two behaviours.
pub fn build_private_message(target: u32, text: &str) -> Vec<u8> {
    let mut out = vec![0u8; PM_HEADER];
    out[..4].copy_from_slice(&target.to_be_bytes());
    out.extend_from_slice(text.as_bytes());
    out
}

/// 301 Incoming Private Message: the same layout with the **sender's** id
/// written over the target's.
///
/// `None` under seventeen bytes — §7.7 gives header-plus-one-character as the
/// minimum, and a 301 with an empty tail carries no message at all.
///
/// The body is UTF-8 when it is UTF-8 and latin-1 otherwise, which is
/// [`text`]'s own fallback: the vendor client is a Mac application of 2001 and
/// its users' clients still send high-bit bytes in Latin-1. Dropping such a
/// message, or replacing it with `U+FFFD`, would lose what somebody wrote; a
/// mojibake accent is recoverable and a dropped message is not.
pub fn parse_private_message(payload: &[u8]) -> Option<(u32, String)> {
    if payload.len() < PM_HEADER + 1 {
        return None;
    }
    let from = be32(payload, 0)?;
    Some((from, text(payload.get(PM_HEADER..)?)))
}

pub const CHAT_LIST_HEAD: usize = 0x14;

/// The fixed part of the chat record 219 returns and 217/220 send.
pub const CHAT_RECORD_HEAD: usize = 0x30;

/// One record of a 215 Chat List (§6.8).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatListEntry {
    /// What 202, 218, 220, 201 and 211 all address the room by.
    pub chat_id: u32,
    /// `+0x04` — the second word of a private chat's 8-byte token, and 0 for
    /// every permanent room. Nothing has ever needed it; it is carried because
    /// a chat that has one is exactly a chat 200 made.
    pub token: u32,
    /// `+0x0c` — [`CHAT_FLAG_PRIVATE`] / [`CHAT_FLAG_VOICE`].
    pub flags: u32,
    /// `+0x10` — how many people are in the room *now*. This is the "Users"
    /// column a rooms window wants and it was inside §6.8's "14 bytes ??":
    /// chat 1 read 0 with nobody in it and 2 with two sessions joined.
    pub members: u16,
    pub name: String,
    pub description: String,
}

impl ChatListEntry {
    /// A room 200 made, which is listed like any other but has a token.
    pub fn is_private(&self) -> bool {
        self.flags & CHAT_FLAG_PRIVATE != 0
    }

    /// A room whose joiners are expected to mesh over DCC (§8.3).
    pub fn is_voice(&self) -> bool {
        self.flags & CHAT_FLAG_VOICE != 0
    }
}

/// The result of walking a 215 payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatList {
    /// The `u32be` the payload declares. Attacker-controlled and never used to
    /// size anything; compare it against `chats.len()` and no more.
    pub count: u32,
    pub chats: Vec<ChatListEntry>,
    /// How far the walk got, for the same self-check
    /// [`crate::news::parse_newsgroup_list`] makes.
    pub consumed: usize,
    /// Set when the walk did not land exactly on the end of the payload, or
    /// when the declared count and the records read disagree.
    pub desync: Option<String>,
}

/// One 215 record, and the stride to the next.
///
/// | `+0x00` | `u32be` | chat id |
/// | `+0x04` | `u32be` | a private chat's second token word, else 0 |
/// | `+0x08` | 4 | `??` — zero in every record seen |
/// | `+0x0c` | `u32be` | flags |
/// | `+0x10` | `u16be` | member count |
/// | `+0x12` | `u8` | name length |
/// | `+0x13` | `u8` | description length |
/// | `+0x14` | | the name, then the description, no separator |
///
/// Stride `round4(0x14 + name + description)`. **The padding is not
/// cosmetic**: §6.8 does not mention it and the three stock rooms are all
/// accidentally 4-aligned (44, 72 and 60 bytes), so a reader that ignores it
/// walks the whole stock list correctly and then lands three bytes inside the
/// first room anybody creates. That is precisely what happened to the probe
/// that found this — `captures/rust15/c2-invite.txt` reads ids like 262991 and
/// names like `''` from the middle of a perfectly good payload.
pub fn parse_chat_record(payload: &[u8], off: usize) -> Option<(ChatListEntry, usize)> {
    let head_end = off.checked_add(CHAT_LIST_HEAD)?;
    if head_end > payload.len() {
        return None;
    }
    let name_len = *payload.get(off + 0x12)? as usize;
    let desc_len = *payload.get(off + 0x13)? as usize;
    // Bounded by two u8s, so the sum cannot overflow a usize.
    let declared = CHAT_LIST_HEAD + name_len + desc_len;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let entry = ChatListEntry {
        chat_id: be32(payload, off)?,
        token: be32(payload, off + 0x04)?,
        flags: be32(payload, off + 0x0c)?,
        members: be16(payload, off + 0x10)?,
        name: text(payload.get(head_end..head_end + name_len)?),
        description: text(payload.get(head_end + name_len..end)?),
    };
    Some((entry, round4(declared)))
}

/// 215 Chat List: a `u32be` count at `+0x00`, then the padded records.
///
/// **215 is a reply and never a push.** It answers 214 with the request's
/// frame reference and counter 1, and a stock server sends it at no other
/// time: not when a 217 creates a room, not when a 220 edits one, not when a
/// 201 deletes one, and not to other sessions when any of those happen
/// (`captures/rust15/c1-ops.txt`). §7.6's "217 Create Chat → 215 refresh" is
/// wrong — see [`build_create_chat`] — so a client that wants a fresh list
/// asks for one.
///
/// The count is attacker-controlled and sizes nothing: the walk stops at the
/// first record that does not fit and reports the disagreement through
/// [`ChatList::desync`].
pub fn parse_chat_list(payload: &[u8]) -> ChatList {
    let Some(count) = be32(payload, 0) else {
        return ChatList {
            desync: Some(format!(
                "a 215 is at least four bytes of count; this one is {}",
                payload.len()
            )),
            ..Default::default()
        };
    };
    let mut chats = Vec::new();
    let mut off = 4usize;
    let mut desync = None;
    for _ in 0..count {
        match parse_chat_record(payload, off) {
            Some((entry, stride)) => {
                chats.push(entry);
                match off.checked_add(stride) {
                    Some(next) => off = next,
                    None => break,
                }
            }
            None => break,
        }
    }
    if off != payload.len() {
        desync = Some(format!(
            "the walk stopped at {} of {} bytes",
            off,
            payload.len()
        ));
    }
    if desync.is_none() && u64::from(count) != chats.len() as u64 {
        desync = Some(format!(
            "the payload declares {} chats and holds {}",
            count,
            chats.len()
        ));
    }
    ChatList {
        count,
        chats,
        consumed: off,
        desync,
    }
}

/// 215, for a server: the count, then one padded record per room.
pub fn build_chat_list(chats: &[ChatListEntry]) -> Vec<u8> {
    let mut out = Vec::new();
    // The count a reader sizes its walk by has to be the records actually
    // written, not what a caller believes it passed.
    out.extend_from_slice(&(chats.len() as u32).to_be_bytes());
    for c in chats {
        let name = wire_capped(&c.name, 255);
        let desc = wire_capped(&c.description, 255);
        let mut rec = vec![0u8; CHAT_LIST_HEAD];
        rec[0x00..0x04].copy_from_slice(&c.chat_id.to_be_bytes());
        rec[0x04..0x08].copy_from_slice(&c.token.to_be_bytes());
        rec[0x0c..0x10].copy_from_slice(&c.flags.to_be_bytes());
        rec[0x10..0x12].copy_from_slice(&c.members.to_be_bytes());
        rec[0x12] = name.len() as u8;
        rec[0x13] = desc.len() as u8;
        rec.extend_from_slice(&name);
        rec.extend_from_slice(&desc);
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

/// 214 Get Chat List. The payload is **ignored**, not merely empty: a stock
/// server answered a four-byte `ffffffff` with the list
/// (`captures/rust15/c3-layout.txt` §7). An empty one is what the client
/// sends, so it is what this sends.
pub fn build_get_chat_list() -> [u8; 0] {
    []
}

// --- 217 / 218 / 219 / 220 the chat record (§7.6, §7.11) -------------------

/// The 0x30-byte chat record: 219 Chat Info inbound, 217 Create and 220 Set
/// outbound.
///
/// One record serves all three, which is the **fetch-modify-send** idiom §7.11
/// names: 220 takes back what 218 returned, and 217 is the same record with
/// the id left at 0. Verified end to end — a 220 built from a 219 with one
/// mask and the description changed moved both, and a re-read returned the new
/// values (`captures/rust15/c1-ops.txt` §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatInfo {
    /// `+0x00`. **0 when creating**; 217 assigns a large, unsequenced id.
    pub chat_id: u32,
    /// `+0x04` — a private chat's second token word, 0 otherwise.
    pub token: u32,
    /// `+0x14` — the classes that may **see and join** the room, bit 31 =
    /// class 0 (§7.6, [`crate::news::class_mask`]).
    ///
    /// `CONFIRMED` by permission and not by echo: a chat whose mask omitted
    /// the guest's class was **absent from the guest's own 215** and its 202
    /// was refused, while the administrator listed and joined it normally
    /// (`captures/rust15/c4-masks.txt`).
    pub join_mask: u32,
    /// `+0x18` — the classes that may **send text**.
    ///
    /// `CONFIRMED` — of three rooms that all admitted class 2 through
    /// `join_mask`, only the one that also named it here accepted the guest's
    /// 207; the other two answered `1/20`
    /// (`captures/rust15/c6-send.txt`).
    pub send_mask: u32,
    /// `+0x1c` — the classes that may **set the topic**, per §7.6.
    ///
    /// `CONFIRMED`. It could not be measured at first, because the only
    /// non-administrator account a stock server ships is refused 209 in a room
    /// with `0xffffffff` in all three masks — that refusal is the *account*
    /// privilege *Can Set Chat Topic* (§7.2), which Guest lacks, and it hid
    /// whatever the chat's own mask would have said. An account carrying that
    /// privilege and nothing else settles it: a room naming its class here and
    /// nowhere else accepted its 209, and a room excluding its class here alone
    /// refused with `1/20` (`captures/rust16/g2-scope.txt`, and independently
    /// `captures/rust18/v1-vendor.txt`, where `vtopic` sets the topic of
    /// `R_all` and `R_nosend` and is refused by `R_notopic`).
    pub topic_mask: u32,
    /// `+0x28` — [`CHAT_FLAG_PRIVATE`] / [`CHAT_FLAG_VOICE`], as a half-word
    /// here and as a full word in the 215 record.
    pub flags: u16,
    pub name: String,
    pub description: String,
}

/// A room everyone can see, join and speak in, whose topic only an
/// administrator sets.
///
/// The masks deliberately do **not** default to zero the way a derived
/// `Default` would leave them. A chat with three zero masks is invisible to
/// every class including the one that made it — c4's `AllOff` room was absent
/// from the guest's list and refused its every request — and a builder whose
/// default is an unusable room is a trap, exactly as a derived
/// [`UserRecord`] default would paint every name black on black.
impl Default for ChatInfo {
    fn default() -> Self {
        ChatInfo {
            chat_id: 0,
            token: 0,
            join_mask: CHAT_ALL_CLASSES,
            send_mask: CHAT_ALL_CLASSES,
            topic_mask: CHAT_ADMIN_ONLY,
            flags: 0,
            name: String::new(),
            description: String::new(),
        }
    }
}

/// 219 Chat Info, and the body of a 217 or a 220 (§7.6).
///
/// | `+0x00` | `u32be` | chat id, 0 when creating |
/// | `+0x04` | `u32be` | a private chat's second token word |
/// | `+0x08` | 12 | `??` — zero in every record seen |
/// | `+0x14` | `u32be` | join mask, bit 31 = class 0 |
/// | `+0x18` | `u32be` | send mask |
/// | `+0x1c` | `u32be` | set-topic mask |
/// | `+0x20` | 8 | `??` — **discarded by the server** |
/// | `+0x28` | `u16be` | flags |
/// | `+0x2a` | `u8` | name length |
/// | `+0x2b` | `u8` | description length |
/// | `+0x2c` | 4 | `??` — zero |
/// | `+0x30` | | the name, then the description; **no padding** |
///
/// **There really are three masks, and only three.** §7.6 records them and
/// §7.6's own newsgroup note warns that the last time this document described
/// per-class masks it described them wrongly — two `u32be` had been written up
/// as two 8-byte bitmaps. So this was measured rather than believed: a 217
/// carrying `80000000 / 40000000 / 20000000` at `+0x14`/`+0x18`/`+0x1c` and
/// `deadbeef` at `+0x20` with `cafebabe` at `+0x24` came back from 218 with
/// the three distinct words intact **and both extras zeroed**
/// (`captures/rust15/c1-ops.txt` §3). Three is a real difference from a
/// newsgroup's two, not the old mistake wearing a new hat.
///
/// Bit 31 is class 0 as §7.6 says: the stock *Admin Lounge* — "For the
/// administrators only!" — holds `80000000` in all three where the two rooms
/// open to everybody hold `ffffffff`.
///
/// Trailing bytes after the two strings are tolerated, since a stock server
/// tolerates them in a 217 and creates the room anyway.
pub fn parse_chat_info(payload: &[u8]) -> Option<ChatInfo> {
    if payload.len() < CHAT_RECORD_HEAD {
        return None;
    }
    let name_len = *payload.get(0x2a)? as usize;
    let desc_len = *payload.get(0x2b)? as usize;
    let name_end = CHAT_RECORD_HEAD + name_len;
    let end = name_end + desc_len;
    if end > payload.len() {
        return None;
    }
    Some(ChatInfo {
        chat_id: be32(payload, 0x00)?,
        token: be32(payload, 0x04)?,
        join_mask: be32(payload, 0x14)?,
        send_mask: be32(payload, 0x18)?,
        topic_mask: be32(payload, 0x1c)?,
        flags: be16(payload, 0x28)?,
        name: text(payload.get(CHAT_RECORD_HEAD..name_end)?),
        description: text(payload.get(name_end..end)?),
    })
}

/// The chat record, for a 219 reply or a 217 / 220 request.
///
/// The eight bytes at `+0x20` and the word at `+0x2c` are written as zeros and
/// have no field in [`ChatInfo`]: a stock server discards whatever is put
/// there, so carrying a value would be inventing one.
pub fn build_chat_info(info: &ChatInfo) -> Vec<u8> {
    let name = wire_capped(&info.name, 255);
    let desc = wire_capped(&info.description, 255);
    let mut out = vec![0u8; CHAT_RECORD_HEAD];
    out[0x00..0x04].copy_from_slice(&info.chat_id.to_be_bytes());
    out[0x04..0x08].copy_from_slice(&info.token.to_be_bytes());
    out[0x14..0x18].copy_from_slice(&info.join_mask.to_be_bytes());
    out[0x18..0x1c].copy_from_slice(&info.send_mask.to_be_bytes());
    out[0x1c..0x20].copy_from_slice(&info.topic_mask.to_be_bytes());
    out[0x28..0x2a].copy_from_slice(&info.flags.to_be_bytes());
    out[0x2a] = name.len() as u8;
    out[0x2b] = desc.len() as u8;
    out.extend_from_slice(&name);
    out.extend_from_slice(&desc);
    out
}

/// 217 Create Chat — the client's *Create Permanent Chat*.
///
/// **The answer is an 8-byte type-1 `0/0`, not a 215.** §7.6's table says
/// "215 refresh" and that is wrong: the creator gets an acknowledgement with
/// its own frame reference and counter 1, every other session gets nothing at
/// all, and the room appears only in the next list anybody asks for
/// (`captures/rust15/c1-ops.txt` §1). A client that waits for a pushed 215
/// after creating a room waits forever.
///
/// A name whose declared length runs past the payload is refused `1/2`; a name
/// that duplicates an existing room's is **accepted**, so two rooms may share
/// a name and only the id tells them apart.
pub fn build_create_chat(name: &str, description: &str) -> Vec<u8> {
    build_chat_info(&ChatInfo {
        name: name.to_string(),
        description: description.to_string(),
        ..Default::default()
    })
}

/// 220 Set Chat — the record 218 returned, edited (§7.11).
///
/// It moves the masks, the two strings and the flags word alike: a 220 that
/// set `flags` to [`CHAT_FLAG_VOICE`] turned a plain room into one that lists
/// as a voice chat (`captures/rust15/c7-tail.txt`). The room is identified by
/// the record's own `chat_id`, and a record naming an id that does not exist
/// is refused `1/12` — which is what a hand-built record with a zero id gets.
pub fn build_set_chat(info: &ChatInfo) -> Vec<u8> {
    build_chat_info(info)
}

/// 218 Get Chat: the chat id and nothing else. The reply is 219; an unknown id
/// is refused `1/12` and an empty payload `1/2`.
pub fn build_get_chat(chat_id: u32) -> [u8; 4] {
    chat_id.to_be_bytes()
}

/// 201 Delete Chat: the chat id.
///
/// `CONFIRMED` — **the stock Public Chat is refused**, exactly as §7.11 says,
/// and the code is `1/20` *Access Denied* rather than a "not permanent" of its
/// own. A created room is deleted with an 8-byte `0/0`, an unknown id is
/// refused `1/12`, and an empty payload `1/2`.
pub fn build_delete_chat(chat_id: u32) -> [u8; 4] {
    chat_id.to_be_bytes()
}

/// The `u32be` chat id a 201 or a 218 carries, for a server reading one.
///
/// A payload shorter than four bytes is `None`, which is the `1/2` a stock
/// server answers.
pub fn parse_chat_id(payload: &[u8]) -> Option<u32> {
    be32(payload, 0)
}

// --- 222 / 223 chat DCC addresses (§9.1) -----------------------------------

/// The fixed part of one 223 record: id, then reserved, then two `u8` lengths.
pub const CHAT_DCC_HEAD: usize = 0x10;

/// One member's DCC endpoint, out of a 223 (§9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatDccPeer {
    /// The member's user id — the §6.1 id, so the caller can match it to a name
    /// it already has from the user list.
    pub user_id: u32,
    /// `host:port`, exactly as the server formats it — the source address of
    /// that member's control connection, and the DCC port it advertised in its
    /// 100 Set Identity. Dial it with [`crate::conn::Conn::connect_dcc`] after
    /// splitting the port off the end.
    pub address: String,
    /// The record's second string, unidentified and empty in every capture. A
    /// KDX record of this shape carries two `u8`-prefixed strings; only the
    /// first has ever held anything.
    pub extra: String,
}

impl ChatDccPeer {
    /// The `host` and `port` of [`ChatDccPeer::address`], split on the **last**
    /// colon so an IPv6 host survives.
    pub fn host_port(&self) -> Option<(&str, u16)> {
        let (host, port) = self.address.rsplit_once(':')?;
        Some((host, port.parse().ok()?))
    }
}

/// 222 Get Chat DCC Addresses: the `u32be` chat id, and nothing else.
///
/// `CONFIRMED` against a stock 1.620 server (`captures/rust-dcc222/`): a
/// four-byte chat id is the whole request. An empty payload is refused `1/2`,
/// so the id is not optional.
pub fn build_get_chat_dcc(chat_id: u32) -> [u8; 4] {
    chat_id.to_be_bytes()
}

/// 223 Chat DCC Addresses: **concatenated [`ChatDccPeer`] records, no count
/// header**, delimited by the payload length (§9.1).
///
/// `CONFIRMED` — driven with two and three members in the stock *Voice Chat*
/// room. Each record is
///
/// | `+0x00` | `u32be` | member user id |
/// | `+0x04` | 8 | `??` — zero in every capture |
/// | `+0x0c` | `u16be` | `??` — zero |
/// | `+0x0e` | `u8` | length of the address string |
/// | `+0x0f` | `u8` | length of a second string, always 0 |
/// | `+0x10` | | `host:port`, then the second string |
///
/// padded to a 4-byte boundary. **The pad bytes are not zero** — they read
/// `cc`, `00` and `ff` across three runs, i.e. uninitialised server memory, the
/// same trait §6.3's records have. The reply lists the **other** members, not
/// the asker.
///
/// A record whose declared strings overrun the payload ends the walk, and what
/// was read so far is returned — the same tolerance [`parse_user_list`] uses.
pub fn parse_chat_dcc(payload: &[u8]) -> Vec<ChatDccPeer> {
    let mut out = Vec::new();
    let mut off = 0;
    while off + CHAT_DCC_HEAD <= payload.len() {
        let Some(user_id) = be32(payload, off) else { break };
        let al = payload[off + 0x0e] as usize;
        let bl = payload[off + 0x0f] as usize;
        let a = off + CHAT_DCC_HEAD;
        let b = a + al;
        let c = b + bl;
        if c > payload.len() {
            break;
        }
        out.push(ChatDccPeer {
            user_id,
            address: text(&payload[a..b]),
            extra: text(&payload[b..c]),
        });
        off = round4(c);
    }
    out
}

/// Build a 223, for a server answering a 222.
///
/// The pad bytes are written **zero** here, though a stock server leaves
/// uninitialised memory in them — a clean-room server does not get to reach
/// into freed heap, and a reader ignores them, so zero is both honest and safe.
pub fn build_chat_dcc(peers: &[ChatDccPeer]) -> Vec<u8> {
    let mut out = Vec::new();
    for p in peers {
        let addr = wire_capped(&p.address, 0xFF);
        let extra = wire_capped(&p.extra, 0xFF);
        let mut rec = vec![0u8; CHAT_DCC_HEAD];
        rec[0x00..0x04].copy_from_slice(&p.user_id.to_be_bytes());
        rec[0x0e] = addr.len() as u8;
        rec[0x0f] = extra.len() as u8;
        rec.extend_from_slice(&addr);
        rec.extend_from_slice(&extra);
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

// --- 200 / 216 the private chat (§6.9) -------------------------------------

/// 200 Create Private Chat: an empty request. The reply is 216.
pub fn build_create_private_chat() -> [u8; 0] {
    []
}

/// 216 Create Private Chat (R) — **a 203 Chat Window Info record** (§6.4) with
/// a zero timestamp, so it is parsed by [`parse_chat_window_info`].
///
/// §6.9 describes it as its own layout with "an 8-byte token at `+0x08`" and
/// "the name at `+0x28`", and both halves are the one-member case of §6.4's
/// formula: the id is at `+0x08` because that is where a 203's id is, and the
/// name is at `0x24 + 4*members`, which is `0x28` only while the creator is
/// alone in the room. That is the same trap §6.4 already recorded once, when a
/// 203 was written down as a fixed 51 bytes. The token's second word lands in
/// [`ChatWindowInfo::token`].
///
/// The id is a capability, not a membership list: an outsider who was never
/// invited joins with a plain 202 and gets the room's 203
/// (`captures/rust15/c3-layout.txt` §5). The creator is already a member, so
/// its own 202 is refused `1/13`.
pub fn parse_private_chat(payload: &[u8]) -> Option<ChatWindowInfo> {
    parse_chat_window_info(payload)
}

// --- 209 / 210 the topic (§6.10, §7.6) -------------------------------------

/// 210 Chat Topic Changed — who set what, and when.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatTopic {
    /// KDX milliseconds since 1900 (§6.3); see [`kdx_to_unix_ms`].
    pub timestamp: u64,
    pub chat_id: u32,
    /// The user id that set it.
    pub user_id: u32,
    /// May be empty: a 209 with a zero length clears the topic and the push
    /// still goes out.
    pub topic: String,
    /// The setter's **nickname** — the Set Identity name, not the login.
    pub nickname: String,
}

/// 209 Set Chat Topic: the chat id, then the topic length at `+0x0a` and the
/// topic from `+0x0c` (§7.6).
///
/// `CONFIRMED` live in this shape. One caution about the length: the byte at
/// `+0x0b` is zero, so `u8` at `+0x0a` and `u16be` at `+0x0a` cannot be told
/// apart by a topic that is also the tail of the payload, which every topic so
/// far has been. The `u8` reading is the one taken, because the 210 this
/// request produces carries **two `u8` lengths** at `+0x18` and `+0x19` and
/// the request's `+0x0a`/`+0x0b` sit in exactly that relationship to its
/// bodies at `+0x0c`.
///
/// **A 209 answers nothing.** It produces a pushed 210 to every member of the
/// room *including the sender*, and no reply — the sender is not exempt, in
/// the same way the news 613 push is sent to the client that posted (§7.6). A
/// chat id that does not exist, and a payload too short to parse, produce
/// silence rather than a type-1 (`captures/rust15/c3-layout.txt` §7).
pub fn build_set_chat_topic(chat_id: u32, topic: &str) -> Vec<u8> {
    let body = wire_capped(topic, 255);
    let mut out = vec![0u8; 0x0c];
    out[0x00..0x04].copy_from_slice(&chat_id.to_be_bytes());
    out[0x0a] = body.len() as u8;
    out.extend_from_slice(&body);
    out
}

/// An inbound 209, for a server: the chat id and the topic.
pub fn parse_set_chat_topic(payload: &[u8]) -> Option<(u32, String)> {
    let len = *payload.get(0x0a)? as usize;
    let end = 0x0cusize.checked_add(len)?;
    if end > payload.len() {
        return None;
    }
    Some((be32(payload, 0)?, text(payload.get(0x0c..end)?)))
}

/// 210 Chat Topic Changed (§6.10, which had it as `GUESS`).
///
/// | `+0x00` | `u64be` | timestamp, KDX ms since 1900 |
/// | `+0x08` | `u32be` | chat id |
/// | `+0x0c` | `u32be` | the setter's user id |
/// | `+0x10` | 8 | `??` — zero |
/// | `+0x18` | `u8` | topic length |
/// | `+0x19` | `u8` | the setter's nickname length |
/// | `+0x1a` | 2 | pad |
/// | `+0x1c` | | the topic, then the nickname |
///
/// Length is `0x1c + topic + nickname`, exact on both captures: 42 bytes for
/// `"Topic One"` set by `"Actor"`, and 33 for an empty topic set by the same
/// name — which is also what disentangled the two length bytes, since the
/// zero moved to `+0x18` and left the 5 at `+0x19`.
///
/// It is **not** the 209 request echoed back, which is the natural guess and
/// the one `kdx-server`'s `state::records::build_chat_topic` makes: that
/// builder emits the request's own shape for a 210, and no vendor client can
/// read it. (Nothing sends it yet, so nothing is broken today.)
pub fn parse_chat_topic(payload: &[u8]) -> Option<ChatTopic> {
    let topic_len = *payload.get(0x18)? as usize;
    let name_len = *payload.get(0x19)? as usize;
    let topic_end = 0x1cusize + topic_len;
    let end = topic_end + name_len;
    if end > payload.len() {
        return None;
    }
    Some(ChatTopic {
        timestamp: be64(payload, 0)?,
        chat_id: be32(payload, 0x08)?,
        user_id: be32(payload, 0x0c)?,
        topic: text(payload.get(0x1c..topic_end)?),
        nickname: text(payload.get(topic_end..end)?),
    })
}

/// 210, for a server: the push every member of the room gets, the setter
/// included.
pub fn build_chat_topic_changed(t: &ChatTopic) -> Vec<u8> {
    let topic = wire_capped(&t.topic, 255);
    let nick = wire_capped(&t.nickname, 255);
    let mut out = vec![0u8; 0x1c];
    out[0x00..0x08].copy_from_slice(&t.timestamp.to_be_bytes());
    out[0x08..0x0c].copy_from_slice(&t.chat_id.to_be_bytes());
    out[0x0c..0x10].copy_from_slice(&t.user_id.to_be_bytes());
    out[0x18] = topic.len() as u8;
    out[0x19] = nick.len() as u8;
    out.extend_from_slice(&topic);
    out.extend_from_slice(&nick);
    out
}

// --- 211 / 212 the invitation (§6.10, §7.6) --------------------------------

/// 212 Chat Invitation — the room somebody is asking you into.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChatInvitation {
    /// Join it with 202.
    pub chat_id: u32,
    /// The second token word when the room is a private chat, else 0.
    pub token: u32,
    pub inviter_id: u32,
    /// `+0x0c`. 1 on a 211 naming one user and 2 on the next one, which names
    /// two — so it is either the invitees in that request or the inviter's
    /// invitations so far, and both readings fit every observation. Carried
    /// rather than named.
    pub serial: u32,
    pub name: String,
}

/// 211 Chat Invite: the chat id at `+0x00`, a `u16be` user count at `+0x08`,
/// and the ids from `+0x10` (§7.6).
///
/// `CONFIRMED` in exactly the documented shape — and the shape matters more
/// than usual, because getting it wrong is **silent**. A count written as a
/// `u32be` at `+0x08` puts zero in the `u16be` the server reads, so nobody is
/// invited and nothing at all comes back; naming a user id that does not exist
/// does the same. Only a payload under 0x10 bytes earns a `1/2`.
///
/// Permanent rooms can be invited into as well as the private room 200 makes.
/// The inviter is not invited to its own room even when it names itself, and
/// gets no reply either way: 212 goes to the invitees and to nobody else.
pub fn build_chat_invite(chat_id: u32, user_ids: &[u32]) -> Vec<u8> {
    let mut out = vec![0u8; 0x10];
    out[0x00..0x04].copy_from_slice(&chat_id.to_be_bytes());
    let count = u16::try_from(user_ids.len()).unwrap_or(u16::MAX);
    out[0x08..0x0a].copy_from_slice(&count.to_be_bytes());
    for id in user_ids.iter().take(count as usize) {
        out.extend_from_slice(&id.to_be_bytes());
    }
    out
}

/// An inbound 211, for a server.
///
/// The count sizes nothing: the walk is bounded by the payload and stops
/// early, as every list parser here does.
pub fn parse_chat_invite(payload: &[u8]) -> Option<(u32, Vec<u32>)> {
    if payload.len() < 0x10 {
        return None;
    }
    let count = be16(payload, 0x08)? as usize;
    let mut ids = Vec::new();
    for i in 0..count {
        let off = 0x10usize.checked_add(i.checked_mul(4)?)?;
        match be32(payload, off) {
            Some(id) => ids.push(id),
            None => break,
        }
    }
    Some((be32(payload, 0)?, ids))
}

/// 212 Chat Invitation, pushed to each invitee (§6.10, which had it as
/// `GUESS`).
///
/// | `+0x00` | `u32be` | chat id |
/// | `+0x04` | `u32be` | a private chat's second token word, else 0 |
/// | `+0x08` | `u32be` | the inviter's user id |
/// | `+0x0c` | `u32be` | see [`ChatInvitation::serial`] |
/// | `+0x10` | 8 | `??` — `0001` then zeros |
/// | `+0x19` | `u8` | name length |
/// | `+0x1c` | | the chat's name |
///
/// Length is `0x1c + name`: 32 bytes for `"Odd1"` and 37 for `"Private 3"`.
/// The `u8` at `+0x18` is zero in both, in the same "two lengths, bodies at
/// `+0x1c`" arrangement 210 uses — so the name is read from the **second** of
/// the pair, not the first.
///
/// `kdx-server`'s `state::records::build_chat_invite` puts the inviter at
/// `+0x04` and the name length at `+0x14` with the name at `+0x18`, none of
/// which is where a real server puts them. (Nothing sends it yet.)
pub fn parse_chat_invitation(payload: &[u8]) -> Option<ChatInvitation> {
    let name_len = *payload.get(0x19)? as usize;
    let end = 0x1cusize + name_len;
    if end > payload.len() {
        return None;
    }
    Some(ChatInvitation {
        chat_id: be32(payload, 0x00)?,
        token: be32(payload, 0x04)?,
        inviter_id: be32(payload, 0x08)?,
        serial: be32(payload, 0x0c)?,
        name: text(payload.get(0x1c..end)?),
    })
}

/// 212, for a server.
pub fn build_chat_invitation(inv: &ChatInvitation) -> Vec<u8> {
    let name = wire_capped(&inv.name, 255);
    let mut out = vec![0u8; 0x1c];
    out[0x00..0x04].copy_from_slice(&inv.chat_id.to_be_bytes());
    out[0x04..0x08].copy_from_slice(&inv.token.to_be_bytes());
    out[0x08..0x0c].copy_from_slice(&inv.inviter_id.to_be_bytes());
    out[0x0c..0x10].copy_from_slice(&inv.serial.to_be_bytes());
    // The half-word a real server sets; zero everywhere else in the record.
    out[0x10..0x12].copy_from_slice(&1u16.to_be_bytes());
    out[0x19] = name.len() as u8;
    out.extend_from_slice(&name);
    out
}

// --- 221 Chat Deleted ------------------------------------------------------

/// 221 Chat Deleted: the chat id, then a constant word that read `00000001` on
/// every capture.
///
/// Pushed to the **members of the deleted room and to nobody else** — a
/// session that was not in it learns nothing, not even if it is the one that
/// sent the 201, which gets its `0/0` and no push
/// (`captures/rust15/c3-layout.txt` §6). So a rooms window is refreshed by
/// asking, and a chat window is closed by this.
pub fn parse_chat_deleted(payload: &[u8]) -> Option<u32> {
    be32(payload, 0)
}

/// 221, for a server.
pub fn build_chat_deleted(chat_id: u32) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&chat_id.to_be_bytes());
    out[7] = 1;
    out
}

// --- type 1, the error / ack (§7.10) ---------------------------------------

/// 1 Error / acknowledgement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrorMsg {
    pub major: u16,
    pub minor: u16,
    /// The opcode being answered.
    pub opcode: u32,
}

impl ErrorMsg {
    /// Whether this is the success ack.
    ///
    /// `0/0` is what **every** request receives, so "a type-1 frame arrived" is
    /// not "the request failed". Earlier sessions read the ever-present ack as
    /// an error and concluded the opposite of the truth, which is what made a
    /// corrupt account-class rename look confirmed.
    pub fn ok(&self) -> bool {
        (self.major, self.minor) == (0, 0)
    }

    /// Whether the request actually failed.
    pub fn failed(&self) -> bool {
        !self.ok()
    }

    /// Haxial's own wording where their error page names the code, else
    /// `"error {major}/{minor}"`.
    pub fn message(&self) -> Cow<'static, str> {
        match error_name(self.major, self.minor) {
            Some(name) => Cow::Borrowed(name),
            None => Cow::Owned(format!("error {}/{}", self.major, self.minor)),
        }
    }
}

impl fmt::Display for ErrorMsg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // An unnamed code has nothing to say but its numbers, and `message()`
        // has already said them - printing "error 3/104 (3/104)" makes the
        // reader look for two different codes.
        match error_name(self.major, self.minor) {
            Some(name) => write!(
                f,
                "{} ({}/{}) answering {}",
                name, self.major, self.minor, self.opcode
            ),
            None => write!(f, "error {}/{} answering {}", self.major, self.minor, self.opcode),
        }
    }
}

/// The wording Haxial's own error page gives a code, written there as
/// "ID major/minor" (`analysis/haxial-site/errors.txt`, archived 2008).
///
/// Three codes are named on that page which the Python's table omits — `4/103`
/// *Invalid network address*, `5/101` and `5/102` — and they are included here
/// on the grounds that the vendor's page is the source and the omission was an
/// oversight. This is the one place where the Rust says something different
/// from the Python, and it changes only a user-visible string.
///
/// Codes seen live but absent from the page (§7.10): `1/10` on 409 with a
/// malformed path and on 1100 with a bad record, and `3/118` on 402 Create
/// Folder at the volume root. Class 3 is undocumented entirely, so those
/// format as `error 3/118` rather than being guessed at.
pub fn error_name(major: u16, minor: u16) -> Option<&'static str> {
    Some(match (major, minor) {
        (0, 0) => "OK",
        (1, 4) => "Operation is unimplemented",
        (1, 20) => "Access Denied",
        (2, 101) => "Not enough memory",
        // Seen live against the vendor server (§7.10): class 3 is "it is not
        // there", and 4/119 is the server's own automatic flood ban - a
        // different mechanism from the administrator's ban of §7.10, and one
        // that needs no privilege at all.
        (3, 103) => "No such file",
        (3, 104) => "No such folder",
        (4, 119) => "Banned for flooding",
        (4, 103) => "Invalid network address",
        (4, 106) => "Remote host terminated connection",
        (4, 107) => "Remote host refused connection",
        (4, 108) => "Connection timed out",
        (4, 109) => "Connection aborted for unknown reason",
        (5, 101) => "Failed to open sound output",
        (5, 102) => "Failed to open sound input",
        _ => return None,
    })
}

/// Type 1: `u16be` major, `u16be` minor, `u32be` opcode answered — 8 bytes,
/// `CONFIRMED` (§7.10).
///
/// A payload under 8 bytes is **refused**. The Python reads the codes from the
/// first four bytes and reports the opcode as `None` below 8, but an
/// acknowledgement that cannot say what it acknowledges is not usable, no real
/// server sends a short one, and refusing keeps `opcode` a plain `u32` for
/// every caller.
///
/// An earlier reading treated the first six bytes as padding and recovered only
/// the opcode, which distinguished success from failure but never *why*.
pub fn parse_error(payload: &[u8]) -> Option<ErrorMsg> {
    Some(ErrorMsg {
        major: be16(payload, 0)?,
        minor: be16(payload, 2)?,
        opcode: be32(payload, 4)?,
    })
}

// --- the encode side, for kdx-server ---------------------------------------
//
// The layouts above are the same whichever way a record travels, so these are
// ports of `impl/kdxsrv/records.py` rather than new derivations. They are here
// now, before there is a server to use them, so that the two directions cannot
// drift apart.

/// One §6.1 record for a connected user, padded to 4 bytes.
///
/// Set Identity (100) already is a record in this shape, so the same builder
/// makes both and only the id, the port and the two extra strings are added
/// here — which is also why a user with no icon of their own still carries the
/// template's stock one.
///
/// The padding is the difference from [`build_set_identity`], which sends its
/// record unpadded; both behaviours are deliberate and verified against the
/// vendor in the direction each is used.
pub fn build_user_record(u: &UserRecord) -> Vec<u8> {
    // build_set_identity always returns at least its 28-byte header, so the
    // fixed-offset writes below cannot be out of range.
    let mut body = build_set_identity(
        &u.name,
        Some(u.foreground),
        Some(u.background),
        u.icon.as_ref(),
        // 0 keeps the template's port; the real one is written just below,
        // where a 0 must be preserved as "no DCC listener advertised".
        0,
    );
    body[0x00..0x04].copy_from_slice(&u.user_id.to_be_bytes());
    body[0x08..0x0c].copy_from_slice(&u.dcc_port.to_be_bytes());
    let status = wire_capped(&u.status, 255);
    let extra = wire_capped(&u.extra, 255);
    // Both lengths are genuinely `u8`-counted here, unlike the name's `u16be`.
    body[0x1a] = status.len() as u8;
    body[0x1b] = extra.len() as u8;
    body.extend_from_slice(&status);
    body.extend_from_slice(&extra);
    body.resize(round4(body.len()), 0);
    body
}

/// 101 / 103: the records concatenated, with no count and no separator.
pub fn build_user_list(users: &[UserRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for u in users {
        out.extend_from_slice(&build_user_record(u));
    }
    out
}

/// 104: the id that left, then the constant word (§6.10).
///
/// **Eight bytes, four more than `impl/kdxsrv` sends.** The Python sends the id
/// alone and the vendor client accepts that, so the short form is verified on
/// the wire — but protocol.md §6.10 is `CONFIRMED` that a real server sends
/// eight, and the spec wins over the Python where the two disagree
/// (`rust/README.md`). The full form is what a peer reading a fixed 8 bytes
/// expects, and a peer reading only the id ignores the tail exactly as
/// [`parse_user_departed`] does when it is absent.
pub fn build_user_departed(user_id: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(8);
    out.extend_from_slice(&user_id.to_be_bytes());
    out.extend_from_slice(&USER_DEPARTED_WORD.to_be_bytes());
    out
}

/// 105 Server Info (§6.2, §7.4).
///
/// The `0x00000002` at `+0x44` is reproduced blind: it is constant in every
/// capture and unidentified, and the vendor client is demonstrably picky about
/// constants elsewhere — §6.3's file records leave it stuck on "Waiting for
/// list..." when one is wrong.
///
/// `+0x2a` is left zero, and that is not a deviation from some one true value:
/// the two real servers captured here disagree about the field. The 1.620
/// server protocol.md §6.2 tabulates (`captures/local-105.bin`) has `00 01`
/// there; the public server (`captures/preterhuman/server-105.bin`) has
/// `00 00`. Both report `0x0654` at `+0x28`, so it does not track the version
/// either. Zero is what `impl/kdxsrv` sends, what the vendor client accepts,
/// and what one real server sends, so it stays — the surrounding argument about
/// reproducing captured constants does not reach a field the captures
/// contradict each other on.
pub fn build_server_info(
    transfer_key: &[u8; 32],
    user_id: u64,
    version: u16,
    name: &str,
    description: &str,
    hostname: &str,
) -> Vec<u8> {
    let mut body = vec![0u8; 0x4c];
    body[0x00..0x20].copy_from_slice(transfer_key);
    body[0x20..0x28].copy_from_slice(&user_id.to_be_bytes());
    body[0x28..0x2a].copy_from_slice(&version.to_be_bytes());
    body[0x44..0x48].copy_from_slice(&2u32.to_be_bytes());
    let parts = [
        wire_capped(name, 255),
        wire_capped(description, 255),
        wire_capped(hostname, 255),
    ];
    for (i, p) in parts.iter().enumerate() {
        body[0x48 + i] = p.len() as u8;
    }
    for p in &parts {
        body.extend_from_slice(p);
    }
    body
}

/// 203 Chat Window Info (§6.4), sent when a client joins a chat.
pub fn build_chat_window_info(chat_id: u32, name: &str, members: &[u32], when: u64) -> Vec<u8> {
    let nb = wire_capped(name, 255);
    let mut body = vec![0u8; 0x24];
    body[0x00..0x08].copy_from_slice(&when.to_be_bytes());
    body[0x08..0x0c].copy_from_slice(&chat_id.to_be_bytes());
    // The count is what a client sizes its read by, so it has to be the number
    // of ids actually written, not what a caller believes it passed. It is the
    // LOW half-word at +0x16; the high half is the flags this builder leaves
    // at 0, which is right for a permanent room and is the only kind a server
    // of ours has. The bytes are unchanged from when this wrote a u32be at
    // +0x14 - the change is that the field it writes is now the field a real
    // server writes.
    let count = u16::try_from(members.len()).unwrap_or(u16::MAX);
    body[0x16..0x18].copy_from_slice(&count.to_be_bytes());
    body[0x20] = nb.len() as u8;
    for uid in members.iter().take(count as usize) {
        body.extend_from_slice(&uid.to_be_bytes());
    }
    body.extend_from_slice(&nb);
    body
}

/// 208: the push a server makes to the room, sender included (§6.5).
pub fn build_chat_text_push(chat_id: u32, sender_id: u32, text: &str) -> Vec<u8> {
    let body = wire(text);
    let mut out = Vec::with_capacity(12 + body.len());
    out.extend_from_slice(&chat_id.to_be_bytes());
    out.extend_from_slice(&sender_id.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// 107 Server Greeting: four zero bytes, then the text as a tail string.
pub fn build_greeting(text: &str) -> Vec<u8> {
    let mut out = vec![0u8; 4];
    out.extend_from_slice(&wire(text));
    out
}

/// Type 1 (§7.10). `build_error(0, 0, op)` is the acknowledgement most requests
/// get, not an error.
///
/// **A failure is twenty-four bytes; an acknowledgement is eight.** The two
/// codes and the opcode they answer are the first eight either way, and a
/// refusal carries sixteen more.
///
/// This returned a flat `[u8; 8]` for every case until the 507–515 recovery,
/// and that was a value read from captures that all shared one condition — the
/// news and file refusals this function was first written against were never
/// measured for length, so eight was recorded as *the* size of a type 1 rather
/// than as the size of the one shape that had been looked at. Varying the
/// condition falsified it: the whole 507/508/509/511/512 matrix against a stock
/// 1.620 server answers a refusal with `00 01 00 0d 00 00 01 fb` followed by
/// sixteen zero bytes, and answers a success with eight bytes and nothing else
/// (`captures/accounts/EVIDENCE.txt`). §7.10 had recorded that shape already;
/// this tree declined to follow it on the grounds that nothing measured
/// depended on the length, and that reason expired the moment the account
/// refusals started being matched code for code. `impl/kdxsrv/records.py`
/// moved first, which is what left the two implementations disagreeing with
/// each other while both test suites stayed green — see `error_codes_match`
/// in `kdx-net/tests/vectors.rs`, whose expectations are generated from the
/// Python and are what caught it.
///
/// What the sixteen bytes are *for* is unrecovered, so they go out as zeros.
/// One capture is not zero: a 502 naming an out-of-range account class
/// answered `00 00 56 41 00 00 01 bd` there — ASCII `"VA"` and 445, which
/// looks like the `(ID 4/116 @ TRN1071)` source tag the vendor's error dialogs
/// print. Nothing in this tree can produce that, and the day something needs
/// to is the day this grows a parameter rather than a second builder.
///
/// The vendor's own client accepts both lengths — it read our eight-byte
/// refusals for four slices without complaint — so this cannot regress it.
pub fn build_error(major: u16, minor: u16, opcode: u32) -> Vec<u8> {
    // 24 up front for the common failure; an ack truncates rather than
    // reallocating, and neither path can write past the end.
    let mut out = vec![0u8; ERROR_FAILURE_LEN];
    out[0..2].copy_from_slice(&major.to_be_bytes());
    out[2..4].copy_from_slice(&minor.to_be_bytes());
    out[4..8].copy_from_slice(&opcode.to_be_bytes());
    if (major, minor) == (0, 0) {
        out.truncate(ERROR_ACK_LEN);
    }
    out
}

// --- tests -----------------------------------------------------------------
//
// The vectors are the Python's. `impl/kdx` is checked against the vendor's own
// binaries in both directions - our client drives their server, their client
// drives our server - so agreeing with it is not agreeing with ourselves. The
// capture-backed tests read the vendor's own bytes, which this repository does
// not redistribute: they print SKIP and pass when the file is absent, as
// `kdx-proto/tests/capture.rs` does.

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_proto::sha1::sha1;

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

    #[test]
    fn strings_follow_the_python_and_not_from_utf8_lossy() {
        assert_eq!(text(b"\xe9"), "é");
        assert_eq!(text("higher intellect".as_bytes()), "higher intellect");
        // A byte cap splits a multi-byte character in half, on purpose.
        assert_eq!(hexs(&wire_capped("héllo", 2)), "68c3");
        assert_eq!(hexs(&wire("hé™")), "68c3a9e284a2");
        // The whole buffer falls back to latin-1, rather than U+FFFD in place
        // of the bad bytes with the valid UTF-8 kept around them.
        assert_eq!(text(b"a\xe9b"), "aéb");
    }

    #[test]
    fn integer_readers_refuse_what_does_not_fit() {
        let b = [0x01u8, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        assert_eq!(be16(&b, 0), Some(0x0102));
        assert_eq!(be32(&b, 4), Some(0x0506_0708));
        assert_eq!(be64(&b, 0), Some(0x0102_0304_0506_0708));
        assert_eq!(be16(&b, 7), None);
        assert_eq!(be32(&b, 5), None);
        assert_eq!(be64(&b, 1), None);
        assert_eq!(be16(&b, usize::MAX), None);
    }

    #[test]
    fn alignment_and_colours() {
        assert_eq!(round4(0), 0);
        assert_eq!(round4(1), 4);
        assert_eq!(round4(553), 556);
        assert_eq!(pad4(553), 3);
        assert_eq!(pad4(556), 0);
        assert_eq!(rgb_to_hex([0, 0xff, 0]), "#00ff00");
        assert_eq!(hex_to_rgb("#00ff00"), [0, 0xff, 0]);
        assert_eq!(hex_to_rgb("00ff00"), [0, 0xff, 0]);
        // Forgiving in exactly the Python's ways, because this value comes
        // from a config file rather than from the wire.
        assert_eq!(hex_to_rgb("ff"), [0xff, 0, 0]);
        assert_eq!(hex_to_rgb("00ff00ff"), [0, 0xff, 0]);
        assert_eq!(hex_to_rgb("nonsense"), [0, 0, 0]);
        assert_eq!(hex_to_rgb("#fff"), [0, 0, 0]);
        assert_eq!(hex_to_rgb(""), [0, 0, 0]);
        // bytes.fromhex skips whitespace between pairs but not inside one, and
        // every line here is what impl/kdx's hex_rgb returns for that string.
        assert_eq!(hex_to_rgb("ff 00 00"), [0xff, 0, 0]);
        assert_eq!(hex_to_rgb("  ffcc00\n"), [0xff, 0xcc, 0]);
        assert_eq!(hex_to_rgb("ff\u{b}00\u{c}00"), [0xff, 0, 0]);
        assert_eq!(hex_to_rgb("f f00 00"), [0, 0, 0]);
        assert_eq!(hex_to_rgb("ff 0"), [0, 0, 0]);
        assert_eq!(hex_to_rgb("ff cc 00 zz"), [0, 0, 0]);
        assert_eq!(hex_to_rgb("0xffcc00"), [0, 0, 0]);
        // A leading space is not stripped, so the '#' is a hex digit that is
        // not one and the whole value is refused - as in the Python.
        assert_eq!(hex_to_rgb(" #ff0000"), [0, 0, 0]);
    }

    #[test]
    fn a_blank_user_record_is_amber_and_not_black_on_black() {
        // §6.1's never-configured default. A derived Default would put
        // 00 00 00 at +0x11 and render every name black on black.
        let u = UserRecord::default();
        assert_eq!(rgb_to_hex(u.foreground), "#000000");
        assert_eq!(rgb_to_hex(u.background), "#ffcc00");
        assert_eq!(u.dcc_port, 0);
        // What actually reaches the wire: the amber pair at +0x0e and +0x11.
        let rec = build_user_record(&u);
        assert_eq!(hexs(&rec[0x0e..0x14]), "000000ffcc00");
    }

    #[test]
    fn timestamps_use_the_1900_epoch() {
        // The 203 capture's timestamp, which is 2026 under a 1900 epoch.
        let kdx = 3_986_983_024_023u64;
        let unix = kdx_to_unix_ms(kdx).expect("a non-zero timestamp");
        assert_eq!(unix, kdx as i64 - KDX_EPOCH_TO_UNIX_MS as i64);
        assert_eq!(unix_ms_to_kdx(unix), kdx);
        // 0 is "no timestamp", which callers rely on.
        assert_eq!(kdx_to_unix_ms(0), None);
        // Dates before 1900 have no representation and must not wrap.
        assert_eq!(unix_ms_to_kdx(i64::MIN), 0);
        assert_eq!(unix_ms_to_kdx(-(KDX_EPOCH_TO_UNIX_MS as i64)), 0);
        assert!(kdx_now() > KDX_EPOCH_TO_UNIX_MS);
    }

    #[test]
    fn the_catalog_has_no_entry_for_the_error_type() {
        assert_eq!(type_name(101), Some("User List"));
        assert_eq!(type_name(208), Some("Receive Chat Text"));
        assert_eq!(type_name(1107), Some("Folder Access List"));
        // Type 1 is the ack every request gets and is still absent from the
        // vendor's own name table (§7.10).
        assert_eq!(type_name(op::ERROR), None);
        assert_eq!(type_name(999), None);
    }

    #[test]
    fn set_identity_matches_the_python() {
        let a = build_set_identity("Me", None, None, None, 0);
        assert_eq!(a.len(), 553);
        assert_eq!(hexs(&sha1(&a)), "4c2111cdb1d8cbc1eccae16aaafbf75f20b6ad82");
        assert_eq!(
            hexs(&a[..USER_STRINGS_OFF]),
            "000000000000000000002968020b000000ffcc000000000000020000"
        );
        // "Me" is appended raw, with no terminator and no padding.
        assert_eq!(hexs(&a[a.len() - 8..]), "1222211112224d65");

        let b = build_set_identity("Me", Some([0, 0xff, 0]), Some([0, 0, 0xff]), None, 10601);
        assert_eq!(hexs(&sha1(&b)), "262cb0f5838602243f9f30f41ca5ffa0c9755222");
        assert_eq!(
            hexs(&b[..USER_STRINGS_OFF]),
            "000000000000000000002969020b00ff000000ff0000000000020000"
        );
    }

    #[test]
    fn a_zero_dcc_port_keeps_the_templates_10600() {
        let a = build_set_identity("Me", None, None, None, 0);
        assert_eq!(be32(&a, 0x08), Some(DEFAULT_DCC_PORT));
        let b = build_set_identity("Me", None, None, None, 1);
        assert_eq!(be32(&b, 0x08), Some(1));
    }

    #[test]
    fn set_identity_round_trips_through_the_record_parser() {
        let payload = build_set_identity("Me", Some([1, 2, 3]), Some([4, 5, 6]), None, 10601);
        // The 100 payload is unpadded, so the walk lands three bytes short of
        // the padded stride - which is exactly what a desync looks like.
        let (rec, size) = parse_user_record(&payload, 0).expect("our own record parses");
        assert_eq!(rec.name, "Me");
        assert_eq!(rec.dcc_port, 10601);
        assert_eq!(rec.foreground, [1, 2, 3]);
        assert_eq!(rec.background, [4, 5, 6]);
        assert_eq!(rec.status, "");
        assert_eq!(size, round4(payload.len()));
        let icon = rec.icon.expect("the template carries the stock icon");
        assert_eq!(icon.version, 1);
        assert_eq!(icon.bpp, 4);
        assert_eq!(
            icon.palette,
            vec![[0xff, 0xff, 0xff], [0xff, 0xcc, 0x00], [0x00, 0x00, 0x00]]
        );
        assert_eq!(icon.rows.len(), ICON_H);
    }

    #[test]
    fn the_stock_icon_block_round_trips() {
        let block = template_icon_block();
        assert_eq!(block.len(), 523);
        let icon = parse_icon_block(block).expect("the template's own icon parses");
        // 2 + 3*3 + 512: three entries, and the bitmap uses only 1 and 2 -
        // which is exactly why it never disproved the 1-based theory.
        assert_eq!(icon.palette.len(), 3);
        assert!(icon.rows.iter().flatten().all(|&v| v == 1 || v == 2));
        assert_eq!(build_icon_block(&icon).as_deref(), Ok(block));
    }

    #[test]
    fn icon_encoding_refuses_what_it_cannot_represent() {
        let good = parse_icon_block(template_icon_block()).expect("stock icon");
        let mut short = good.clone();
        short.rows.pop();
        assert_eq!(build_icon_block(&short), Err(IconError::WrongSize));
        let mut empty = good.clone();
        empty.palette.clear();
        assert_eq!(build_icon_block(&empty), Err(IconError::PaletteSize(0)));
        let mut bad = good;
        bad.rows[0][0] = 9;
        assert_eq!(build_icon_block(&bad), Err(IconError::IndexOutOfPalette(9)));
        // A pixel count that is neither 512 nor 1024 is not an icon.
        assert_eq!(parse_icon_block(&[1, 0, 0, 0, 0]), None);
        assert_eq!(parse_icon_block(&[1, 0]), None);
    }

    #[test]
    fn chat_builders_match_the_python() {
        assert_eq!(
            hexs(&build_chat_text(1, "hi")),
            "0000000100000000000000006869"
        );
        assert_eq!(
            hexs(&build_chat_text(1, "hé™")),
            "00000001000000000000000068c3a9e284a2"
        );
        assert_eq!(hexs(&build_join_chat(PUBLIC_CHAT)), "0000000100000000");
        assert_eq!(hexs(&build_leave_chat(PUBLIC_CHAT)), "00000001");
    }

    #[test]
    fn chat_text_is_a_tail_string() {
        // The §6.5 capture: a 25-byte payload for 13 bytes of text.
        let mut payload = Vec::new();
        payload.extend_from_slice(&hexbytes("000000010000000100000000"));
        payload.extend_from_slice(b"CHATMARKER123");
        assert_eq!(payload.len(), 25);
        let m = parse_chat_text(&payload).expect("the captured payload parses");
        assert_eq!(m.chat_id, 1);
        assert_eq!(m.sender_id, 1);
        assert_eq!(m.flags, 0);
        assert_eq!(m.text, "CHATMARKER123");
        // The header alone is a legal empty message; anything shorter is not.
        assert!(parse_chat_text(&payload[..12]).is_some());
        assert!(parse_chat_text(&payload[..11]).is_none());
    }

    fn hexbytes(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).expect("hex"))
            .collect()
    }

    #[test]
    fn errors_and_acks() {
        let e = parse_error(&hexbytes("000100140000019b")).expect("8 bytes");
        assert_eq!((e.major, e.minor, e.opcode), (1, 20, 411));
        assert!(e.failed() && !e.ok());
        assert_eq!(e.message(), "Access Denied");
        assert_eq!(e.to_string(), "Access Denied (1/20) answering 411");

        let ack = parse_error(&hexbytes("0000000000000064")).expect("8 bytes");
        assert!(ack.ok());
        assert_eq!(ack.message(), "OK");
        assert_eq!(ack.opcode, op::SET_IDENTITY);

        // Class 3 is undocumented, so it says so rather than guessing.
        let unknown = parse_error(&hexbytes("0003007600000192")).expect("8 bytes");
        assert_eq!(unknown.message(), "error 3/118");
        // Nothing arriving from a socket may panic, short frames included.
        assert!(parse_error(&hexbytes("00010014")).is_none());
        assert!(parse_error(&[]).is_none());
    }

    #[test]
    fn a_desync_report_counts_the_bytes_that_remain() {
        // Two bare 28-byte records - no icon, no strings - then a third that
        // declares a 200-byte name it does not have. The walk stops at offset
        // 56 with 28 bytes left, and the number in the message has to be those
        // 28 and not the payload's 84: the total names a length the broken
        // record never claimed and sends a reader to the wrong record.
        let mut payload = vec![0u8; 84];
        payload[56 + 0x18..56 + 0x1a].copy_from_slice(&200u16.to_be_bytes());
        let list = parse_user_list(&payload);
        assert_eq!(list.users.len(), 2);
        let desync = list.desync.expect("the third record overruns");
        assert!(desync.contains("offset 56"), "{desync}");
        assert!(desync.contains("28 bytes of payload that remain"), "{desync}");
        assert!(!desync.contains("84"), "{desync}");
    }

    #[test]
    fn the_word_at_0x2a_is_not_the_same_on_both_real_servers() {
        // Why build_server_info leaves +0x2a zero: the field is unidentified in
        // §6.2 and the two real servers in the tree disagree about it, so there
        // is no captured constant to reproduce. Both say 0x0654 at +0x28.
        if let Some(p) = capture("local-105.bin") {
            assert_eq!(p.len(), 86);
            assert_eq!(hexs(&p[0x28..0x2c]), "06540001");
        }
        if let Some(p) = capture("preterhuman/server-105.bin") {
            assert_eq!(p.len(), 269);
            assert_eq!(hexs(&p[0x28..0x2c]), "06540000");
        }
    }

    #[test]
    fn user_departed_tolerates_both_lengths() {
        // What a real server sends (§6.10).
        let long = parse_user_departed(&hexbytes("0000000707000000")).expect("8 bytes");
        assert_eq!((long.user_id, long.flags), (7, 0x0700_0000));
        // What impl/kdxsrv sends.
        let short = parse_user_departed(&hexbytes("00000007")).expect("4 bytes");
        assert_eq!((short.user_id, short.flags), (7, 0));
        assert!(parse_user_departed(&hexbytes("000007")).is_none());
    }

    #[test]
    fn chat_window_info_refuses_an_attacker_controlled_count() {
        // A four-word payload claiming 0xffffffff members: the Python would
        // try to read 4 * 0xffffffff ids.
        let mut payload = vec![0u8; 0x24];
        payload[0x14..0x18].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(parse_chat_window_info(&payload).is_none());
        // A name length past the end is refused the same way.
        let mut payload = vec![0u8; 0x24];
        payload[0x20] = 1;
        assert!(parse_chat_window_info(&payload).is_none());
        // The empty room: no members and no name.
        let payload = vec![0u8; 0x24];
        let info = parse_chat_window_info(&payload).expect("a 0x24-byte room");
        assert_eq!(info.record_len, 0x24);
        assert!(info.members.is_empty());
    }

    #[test]
    fn a_record_that_overruns_its_payload_is_refused() {
        let mut payload = build_set_identity("Me", None, None, None, 0);
        // Claim a name one byte longer than the payload can hold.
        let claimed = be16(&payload, 0x18).expect("a name length") + 1;
        payload[0x18..0x1a].copy_from_slice(&claimed.to_be_bytes());
        assert!(parse_user_record(&payload, 0).is_none());
        let list = parse_user_list(&payload);
        assert!(list.users.is_empty());
        assert!(list.desync.is_some(), "a broken record must be reported");
        // A payload too short for a header is reported too, where the Python
        // stays quiet below four bytes.
        assert!(parse_user_list(&[0u8; 3]).desync.is_some());
        assert!(parse_user_list(&[]).desync.is_none());
    }

    #[test]
    fn encode_side_matches_impl_kdxsrv() {
        let u = UserRecord {
            user_id: 7,
            dcc_port: 10600,
            foreground: [0, 0xff, 0],
            background: [0, 0, 0xff],
            name: "Me".into(),
            status: "hi".into(),
            extra: String::new(),
            icon: None,
        };
        let rec = build_user_record(&u);
        assert_eq!(rec.len(), 556);
        assert_eq!(
            hexs(&sha1(&rec)),
            "faa9e4c9e98c85a4a618b1447a654d6ae4c62489"
        );
        assert_eq!(
            hexs(&rec[..USER_STRINGS_OFF]),
            "000000070000000000002968020b00ff000000ff0000000000020200"
        );
        // The record is padded to 4 where the 100 payload is not.
        assert_eq!(hexs(&rec[rec.len() - 8..]), "1112224d65686900");
        // And it round-trips.
        let (back, size) = parse_user_record(&rec, 0).expect("our own record parses");
        assert_eq!(size, rec.len());
        assert_eq!(back.user_id, 7);
        assert_eq!(back.name, "Me");
        assert_eq!(back.status, "hi");
        assert_eq!(back.dcc_port, 10600);
        assert_eq!(parse_user_list(&build_user_list(&[u])).desync, None);

        let mut key = [0u8; 32];
        for (i, b) in key.iter_mut().enumerate() {
            *b = i as u8;
        }
        let si = build_server_info(
            &key,
            928,
            VERSION_WORD,
            "higher intellect",
            "desc",
            "kdx.preterhuman.net",
        );
        assert_eq!(si.len(), 115);
        assert_eq!(hexs(&sha1(&si)), "433f2810b496474f6a32d8672bb597699df8c5c2");
        let parsed = parse_server_info(&si).expect("our own 105 parses");
        assert_eq!(parsed.user_id, 928);
        assert_eq!(parsed.version, VERSION_WORD);
        assert_eq!(parsed.name, "higher intellect");
        assert_eq!(parsed.hostname, "kdx.preterhuman.net");
        assert_eq!(parsed.transfer_key, key);

        let cwi =
            build_chat_window_info(1, "Public Chat", &[1, 833, 892, 928], 0x0000_03a2_51fd_7b80);
        assert_eq!(
            hexs(&cwi),
            "000003a251fd7b800000000100000000000000000000000400000000000000000b\
             00000000000001000003410000037c000003a05075626c69632043686174"
        );
        let back = parse_chat_window_info(&cwi).expect("our own 203 parses");
        assert_eq!(back.members, vec![1, 833, 892, 928]);
        assert_eq!(back.name, "Public Chat");
        assert_eq!(back.record_len, cwi.len());

        assert_eq!(
            hexs(&build_chat_text_push(1, 2, "hi")),
            "0000000100000002000000006869"
        );
        assert_eq!(hexs(&build_greeting("hi")), "000000006869");
        // Twenty-four for a refusal, eight for the 0/0 acknowledgement — the
        // length is the only thing that separates them, so both are asserted
        // here rather than just the one this test used to carry.
        assert_eq!(
            hexs(&build_error(1, 20, 411)),
            "000100140000019b00000000000000000000000000000000"
        );
        assert_eq!(hexs(&build_error(0, 0, 411)), "000000000000019b");
        assert_eq!(build_error(1, 20, 411).len(), ERROR_FAILURE_LEN);
        assert_eq!(build_error(0, 0, 411).len(), ERROR_ACK_LEN);
        // Eight bytes: protocol.md §6.10 over impl/kdxsrv's four. See
        // build_user_departed.
        assert_eq!(hexs(&build_user_departed(7)), "0000000707000000");
        let back = parse_user_departed(&build_user_departed(7)).expect("our own 104 parses");
        assert_eq!((back.user_id, back.flags), (7, USER_DEPARTED_WORD));
    }

    #[test]
    fn a_real_servers_user_list_walks_exactly() {
        let Some(payload) = capture("preterhuman/user-101.bin") else {
            return;
        };
        assert_eq!(payload.len(), 3148);
        let list = parse_user_list(&payload);
        assert_eq!(list.desync, None, "the walk must land on the end");
        let ids: Vec<u32> = list.users.iter().map(|u| u.user_id).collect();
        assert_eq!(ids, vec![1, 833, 892, 925, 928]);
        let names: Vec<&str> = list.users.iter().map(|u| u.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "netfreak",
                "-=Welcome to L00ph0le's Lounge=-",
                "xen",
                "unnamed",
                "preterhuman",
            ]
        );
        // The record sizes and icon lengths are the point: a fixed stride
        // works for none of these.
        let mut sizes = Vec::new();
        let mut icon_lens = Vec::new();
        let mut off = 0;
        while let Some((_, size)) = parse_user_record(&payload, off) {
            icon_lens.push(be16(&payload, off + 0x0c).expect("an icon length"));
            sizes.push(size);
            off += size;
            if off >= payload.len() {
                break;
            }
        }
        assert_eq!(sizes, vec![56, 664, 1828, 36, 564]);
        assert_eq!(icon_lens, vec![0, 541, 1794, 0, 523]);
        assert_eq!(off, payload.len());

        assert!(list.users[0].icon.is_none());
        assert_eq!(list.users[0].status, "kdx.preterhuman.net");
        let lounge = list.users[1].icon.as_ref().expect("a 4bpp icon");
        assert_eq!((lounge.bpp, lounge.palette.len()), (4, 9));
        let xen = list.users[2].icon.as_ref().expect("an 8bpp icon");
        assert_eq!((xen.bpp, xen.palette.len(), xen.version), (8, 256, 3));
        assert_eq!(rgb_to_hex(list.users[2].foreground), "#ff0000");
        assert_eq!(rgb_to_hex(list.users[2].background), "#ffffff");
        // Both depths re-encode to the bytes they came from.
        for (i, len) in [(1usize, 541usize), (2, 1794)] {
            let icon = list.users[i].icon.as_ref().expect("an icon");
            let block = build_icon_block(icon).expect("a captured icon re-encodes");
            assert_eq!(block.len(), len);
        }
        let mut off = 0;
        for (i, size) in sizes.iter().enumerate() {
            let icon_len = icon_lens[i] as usize;
            if icon_len > 0 {
                let block = &payload[off + USER_STRINGS_OFF..off + USER_STRINGS_OFF + icon_len];
                let icon = parse_icon_block(block).expect("a captured icon parses");
                assert_eq!(build_icon_block(&icon).as_deref(), Ok(block));
            }
            off += size;
        }
    }

    #[test]
    fn a_utf8_name_is_not_a_desync() {
        let Some(payload) = capture("public/user-101-b.bin") else {
            return;
        };
        let list = parse_user_list(&payload);
        assert_eq!(list.desync, None);
        assert_eq!(list.users.len(), 6);
        assert_eq!(list.users[3].name, "BH@K§_ita™ [ø] - MBP");
        assert_eq!(
            list.users[3].status,
            "120TB ITALIAN SERVER - ask for access (Wired)"
        );
    }

    #[test]
    fn the_colour_probe_reads_back_what_the_vendor_client_sent() {
        let Some(payload) = capture("user-101-colors.bin") else {
            return;
        };
        let list = parse_user_list(&payload);
        assert_eq!(list.desync, None);
        let probe = list
            .users
            .iter()
            .find(|u| u.name == "ColorProbe")
            .expect("the probe account");
        assert_eq!(rgb_to_hex(probe.foreground), "#00ff00");
        assert_eq!(rgb_to_hex(probe.background), "#0000ff");
        let reader = list
            .users
            .iter()
            .find(|u| u.name == "Reader")
            .expect("the reader account");
        // A client that has never been given colours sends the Settings
        // window's default amber.
        assert_eq!(rgb_to_hex(reader.foreground), "#000000");
        assert_eq!(rgb_to_hex(reader.background), "#ffcc00");
    }

    #[test]
    fn a_real_servers_105_has_three_u8_lengths() {
        let Some(payload) = capture("preterhuman/server-105.bin") else {
            return;
        };
        assert_eq!(payload.len(), 269);
        // The bytes that settle the GUESS in §6.2: 16 + 158 + 19 = 193, and
        // 0x4c + 193 is the whole payload.
        assert_eq!(hexs(&payload[0x48..0x4c]), "109e1300");
        let info = parse_server_info(&payload).expect("a real 105 parses");
        assert_eq!(info.user_id, 928);
        assert_eq!(info.version, 0x0654);
        assert_eq!(info.name, "higher intellect");
        assert_eq!(info.description.len(), 158);
        assert_eq!(info.hostname, "kdx.preterhuman.net");
        assert_eq!(server_info_transfer_key(&payload), Some(info.transfer_key));
    }

    #[test]
    fn a_public_chat_with_four_people_in_it() {
        let Some(payload) = capture("public/chat-203.bin") else {
            return;
        };
        assert_eq!(payload.len(), 63);
        let info = parse_chat_window_info(&payload).expect("a real 203 parses");
        assert_eq!(info.chat_id, PUBLIC_CHAT);
        assert_eq!(info.members, vec![1, 833, 892, 928]);
        assert_eq!(info.name, "Public Chat");
        assert_eq!(info.record_len, 63);
        // 2026 under the 1900 epoch; 1970 would put it in 2096.
        assert!(kdx_to_unix_ms(info.timestamp).expect("a timestamp") > 1_700_000_000_000);
    }

    // -- the chat room, beyond joining it -----------------------------------
    //
    // Every vector below is a stock KDXServer 1.620's own bytes, recorded on
    // 2026-08-24 by `captures/rust15/`; the probe and section each one comes
    // from is named where it is used. They are pasted rather than read from
    // files because they are small and because a vector that is present is a
    // vector that runs - the capture-backed tests above SKIP when the file is
    // not in the checkout, and these are the only evidence for shapes §6.10
    // still records as `GUESS`.

    /// The 372-byte 215 from `c3-layout.txt` §7: the three stock rooms, three
    /// rooms whose records are 27 bytes, a voice room, a private room, and two
    /// created ones - nine in all.
    fn chat_list_vector() -> Vec<u8> {
        hexbytes(concat!(
            "000000090000000100000000000000000000000000020b0d5075626c",
            "69632043686174466f7220616c6c2075736572730000000200000000",
            "000000000000000200000a2a566f6963652043686174566f69636520",
            "43686174207769746820616e796f6e652077686f206a6f696e732074",
            "68697320636861740000000300000000000000000000000000000c1c",
            "41646d696e204c6f756e6765466f72207468652061646d696e697374",
            "7261746f7273206f6e6c7921c830e08e000000000000000000000000",
            "000104034f646431616263003a6a82cf000000000000000000000000",
            "000006014f64643333336600816487bb000000000000000000000002",
            "00000a09566f69636550726f6265666c6167732074776f00db63a7c1",
            "af15f1be000000000000000100020900507269766174652031000000",
            "b69b06e400000000000000000000000000000501547261696c780000",
            "e54242a200000000000000000000000000000b045075626c69632043",
            "6861746475706500"
        ))
    }

    #[test]
    fn chat_list_records_are_four_byte_aligned() {
        let payload = chat_list_vector();
        assert_eq!(payload.len(), 372);
        let list = parse_chat_list(&payload);
        assert_eq!(list.count, 9);
        assert_eq!(list.consumed, payload.len());
        assert_eq!(list.desync, None, "the walk must land on the last byte");
        let names: Vec<&str> = list.chats.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "Public Chat",
                "Voice Chat",
                "Admin Lounge",
                "Odd1",
                "Odd333",
                "VoiceProbe",
                "Private 1",
                "Trail",
                "Public Chat",
            ]
        );
        // The three stock rooms are 44, 72 and 60 bytes, so a walk that never
        // pads reads all of them and then lands three bytes inside `Odd1`'s
        // successor. That is what happened to the probe that found this.
        assert_eq!(list.chats[3].chat_id, 0xc830_e08e);
        assert_eq!(list.chats[4].chat_id, 0x3a6a_82cf);
        assert_eq!(list.chats[3].description, "abc");
        assert_eq!(list.chats[4].description, "f");
        // Two rooms share the name "Public Chat": 217 does not refuse a
        // duplicate, so only the id tells them apart.
        assert_eq!(list.chats[0].chat_id, PUBLIC_CHAT);
        assert_ne!(list.chats[8].chat_id, PUBLIC_CHAT);
        // The flags word, and the member count that was inside §6.8's "??".
        assert!(list.chats[1].is_voice() && !list.chats[1].is_private());
        assert!(list.chats[5].is_voice(), "217 honours the flags half-word");
        assert!(list.chats[6].is_private(), "the room 200 made");
        assert_eq!(list.chats[6].token, 0xaf15_f1be);
        assert_eq!(list.chats[0].members, 2, "two sessions were in Public Chat");
        assert_eq!(list.chats[6].members, 2);
        assert_eq!(list.chats[3].members, 1, "one session had joined Odd1");
        assert_eq!(list.chats[4].members, 0, "and nobody was in Odd333");
        // Nothing else in the tree carries a token; a permanent room has none.
        assert_eq!(list.chats[0].token, 0);
    }

    #[test]
    fn chat_list_rebuilds_the_vendors_own_bytes() {
        let payload = chat_list_vector();
        let list = parse_chat_list(&payload);
        assert_eq!(
            hexs(&build_chat_list(&list.chats)),
            hexs(&payload),
            "the builder must agree with a real server byte for byte, padding \
             and all"
        );
    }

    #[test]
    fn chat_list_refuses_short_and_over_long_records() {
        // Under four bytes there is not even a count.
        assert!(parse_chat_list(&[]).desync.is_some());
        assert!(parse_chat_list(&[0, 0, 0]).desync.is_some());
        // A count with no records: the walk is honest about stopping.
        let list = parse_chat_list(&hexbytes("00000001"));
        assert!(list.chats.is_empty());
        assert!(list.desync.is_some());
        // A name length that runs past the payload takes the record with it
        // rather than returning a truncated name.
        let mut rec = vec![0u8; 4 + CHAT_LIST_HEAD];
        rec[0..4].copy_from_slice(&1u32.to_be_bytes());
        rec[4 + 0x12] = 1;
        assert!(parse_chat_record(&rec, 4).is_none());
        assert!(parse_chat_list(&rec).chats.is_empty());
        // Bytes after the last record are a desync, not a silent success.
        let mut over = build_chat_list(&[ChatListEntry {
            chat_id: 7,
            name: "x".into(),
            ..Default::default()
        }]);
        over.push(0);
        assert!(parse_chat_list(&over).desync.is_some());
        // An offset past the end of a payload cannot panic or wrap.
        assert!(parse_chat_record(&over, usize::MAX).is_none());
    }

    #[test]
    fn the_chat_record_carries_three_masks_and_discards_the_rest() {
        // `c1-ops.txt` §3: a 217 sent 80000000/40000000/20000000 at
        // +0x14/+0x18/+0x1c and deadbeef/cafebabe at +0x20/+0x24. This is what
        // 218 gave back.
        let payload = hexbytes(concat!(
            "475cbe8f00000000000000000000000000000000",
            "800000004000000020000000",
            "00000000000000000000091400000000",
            "4d61736b50726f6265",
            "74687265652064697374696e6374206d61736b73"
        ));
        assert_eq!(payload.len(), 77);
        let info = parse_chat_info(&payload).expect("a real 219 parses");
        assert_eq!(info.chat_id, 0x475c_be8f);
        assert_eq!(info.join_mask, 0x8000_0000);
        assert_eq!(info.send_mask, 0x4000_0000);
        assert_eq!(info.topic_mask, 0x2000_0000);
        assert_eq!(info.name, "MaskProbe");
        assert_eq!(info.description, "three distinct masks");
        assert_eq!(info.flags, 0);
        // deadbeef and cafebabe are simply gone: three masks, not five, and
        // not the two-8-byte-bitmaps shape §7.6 once recorded for newsgroups.
        assert_eq!(&payload[0x20..0x28], &[0u8; 8]);
        // bit 31 is class 0, the same convention a newsgroup mask uses.
        assert_eq!(crate::news::mask_classes(info.join_mask), vec![0]);
        assert_eq!(crate::news::mask_classes(info.send_mask), vec![1]);
        assert_eq!(crate::news::mask_classes(info.topic_mask), vec![2]);
        assert_eq!(crate::news::class_mask(&[0]), CHAT_ADMIN_ONLY);
        // 219 is the 217/220 record, so it round trips through the builder.
        assert_eq!(hexs(&build_chat_info(&info)), hexs(&payload));
        assert_eq!(hexs(&build_set_chat(&info)), hexs(&payload));
    }

    #[test]
    fn a_default_chat_is_one_somebody_can_enter() {
        // Three zero masks make a room invisible to every class including the
        // one that created it, which is what a derived Default would build.
        let spec = ChatInfo::default();
        assert_eq!(spec.join_mask, CHAT_ALL_CLASSES);
        assert_eq!(spec.send_mask, CHAT_ALL_CLASSES);
        assert_eq!(spec.topic_mask, CHAT_ADMIN_ONLY);
        let body = build_create_chat("Lobby", "somewhere to talk");
        assert_eq!(body.len(), CHAT_RECORD_HEAD + 5 + 17);
        let back = parse_chat_info(&body).expect("what we build, we read");
        assert_eq!(back.chat_id, 0, "217 leaves the id to the server");
        assert_eq!(back.join_mask, CHAT_ALL_CLASSES);
        assert_eq!(back.topic_mask, CHAT_ADMIN_ONLY);
        assert_eq!(back.name, "Lobby");
        assert_eq!(back.description, "somewhere to talk");
    }

    #[test]
    fn chat_record_refuses_short_and_over_long_payloads() {
        assert!(parse_chat_info(&[]).is_none());
        assert!(parse_chat_info(&[0u8; CHAT_RECORD_HEAD - 1]).is_none());
        // A bare header is a legal record with two empty strings.
        let head = vec![0u8; CHAT_RECORD_HEAD];
        assert!(parse_chat_info(&head).is_some());
        // A declared name past the end is refused, as the vendor refuses it.
        let mut bad = head.clone();
        bad[0x2a] = 1;
        assert!(parse_chat_info(&bad).is_none());
        let mut bad = head.clone();
        bad[0x2b] = 200;
        assert!(parse_chat_info(&bad).is_none());
        // Trailing junk is tolerated, because a stock server tolerates it.
        let mut trailing = build_create_chat("Trail", "x");
        trailing.extend_from_slice(&[0u8; 7]);
        assert_eq!(parse_chat_info(&trailing).expect("tolerated").name, "Trail");
        // The two lengths are u8s, so a longer name is cut, not misdeclared.
        let long = build_create_chat(&"n".repeat(300), "");
        assert_eq!(long[0x2a], 255);
        assert_eq!(long.len(), CHAT_RECORD_HEAD + 255);
        assert_eq!(parse_chat_info(&long).expect("still a record").name.len(), 255);
    }

    #[test]
    fn a_topic_push_names_the_setter_and_not_the_request() {
        // `c1-ops.txt` §5: "Topic One" set by the session identified as
        // "Actor", pushed to the sender as well as to everyone else.
        let payload = hexbytes(concat!(
            "000003a285b66a9f000000010000000300000000000000000905",
            "0000546f706963204f6e654163746f72"
        ));
        assert_eq!(payload.len(), 42);
        let t = parse_chat_topic(&payload).expect("a real 210 parses");
        assert_eq!(t.chat_id, PUBLIC_CHAT);
        assert_eq!(t.user_id, 3);
        assert_eq!(t.topic, "Topic One");
        assert_eq!(t.nickname, "Actor");
        assert!(kdx_to_unix_ms(t.timestamp).expect("a timestamp") > 1_700_000_000_000);
        assert_eq!(hexs(&build_chat_topic_changed(&t)), hexs(&payload));

        // `c3-layout.txt` §7: an empty topic. This is what tells the two
        // length bytes apart - the zero moves to +0x18 and leaves the 5 at
        // +0x19, where a single u16be length could not put it.
        let cleared = hexbytes(concat!(
            "000003a285bac33700000001000000010000000000000000",
            "000500004163746f72"
        ));
        assert_eq!(cleared.len(), 33);
        let t = parse_chat_topic(&cleared).expect("an empty topic is a topic");
        assert_eq!(t.topic, "");
        assert_eq!(t.nickname, "Actor");
        assert_eq!(hexs(&build_chat_topic_changed(&t)), hexs(&cleared));
    }

    #[test]
    fn topic_requests_and_pushes_refuse_what_does_not_fit() {
        let req = build_set_chat_topic(7, "hello");
        assert_eq!(hexs(&req), "00000007000000000000050068656c6c6f");
        assert_eq!(parse_set_chat_topic(&req), Some((7, "hello".to_string())));
        // Clearing the topic is a real request, not an empty one.
        assert_eq!(parse_set_chat_topic(&build_set_chat_topic(7, "")), Some((7, String::new())));
        assert!(parse_set_chat_topic(&[]).is_none());
        assert!(parse_set_chat_topic(&req[..req.len() - 1]).is_none());
        // The length is a u8, so a longer topic is cut rather than declared
        // wrongly - a declared length past the end is what the vendor refuses.
        let long = build_set_chat_topic(7, &"t".repeat(300));
        assert_eq!(long[0x0a], 255);
        assert_eq!(long.len(), 0x0c + 255);
        // The 210 side refuses the same way.
        assert!(parse_chat_topic(&[0u8; 0x1b]).is_none());
        assert!(parse_chat_topic(&[0u8; 0x1c]).is_some());
        let mut bad = vec![0u8; 0x1c];
        bad[0x18] = 1;
        assert!(parse_chat_topic(&bad).is_none());
    }

    #[test]
    fn an_invitation_reads_its_name_from_the_second_length_byte() {
        // `c3-layout.txt` §3: user 1 invited user 2 into the permanent room
        // "Odd1". The invitee got this; the inviter got nothing.
        let payload = hexbytes(concat!(
            "c830e08e00000000000000010000000100010000000000000004",
            "00004f646431"
        ));
        assert_eq!(payload.len(), 32);
        let inv = parse_chat_invitation(&payload).expect("a real 212 parses");
        assert_eq!(inv.chat_id, 0xc830_e08e);
        assert_eq!(inv.token, 0, "a permanent room has no token");
        assert_eq!(inv.inviter_id, 1);
        assert_eq!(inv.name, "Odd1");
        assert_eq!(hexs(&build_chat_invitation(&inv)), hexs(&payload));
        // The byte at +0x18 is zero and the length is at +0x19: reading the
        // first of the pair would make every invitation nameless.
        assert_eq!(payload[0x18], 0);
        assert_eq!(payload[0x19], 4);
        assert!(parse_chat_invitation(&payload[..0x1b]).is_none());
        let mut bad = vec![0u8; 0x1c];
        bad[0x19] = 1;
        assert!(parse_chat_invitation(&bad).is_none());
    }

    #[test]
    fn an_invite_counts_its_users_in_a_half_word() {
        let body = build_chat_invite(0xc830_e08e, &[2]);
        assert_eq!(hexs(&body), "c830e08e00000000000100000000000000000002");
        assert_eq!(parse_chat_invite(&body), Some((0xc830_e08e, vec![2])));
        // Writing the count as a u32be at +0x08 leaves zero in the u16be a
        // server reads, and a stock server then invites nobody and says
        // nothing at all - the failure this shape has to be protected from.
        let mut u32_count = body.clone();
        u32_count[0x08..0x0c].copy_from_slice(&1u32.to_be_bytes());
        assert_eq!(parse_chat_invite(&u32_count), Some((0xc830_e08e, vec![])));
        // Several invitees, and a payload too short to hold a header.
        let many = build_chat_invite(9, &[4, 5, 6]);
        assert_eq!(many.len(), 0x10 + 12);
        assert_eq!(parse_chat_invite(&many), Some((9, vec![4, 5, 6])));
        assert!(parse_chat_invite(&many[..0x0f]).is_none());
        // A count that outruns the payload stops the walk instead of sizing
        // an allocation from it.
        let mut lying = build_chat_invite(9, &[4]);
        lying[0x08..0x0a].copy_from_slice(&u16::MAX.to_be_bytes());
        assert_eq!(parse_chat_invite(&lying), Some((9, vec![4])));
    }

    #[test]
    fn a_private_chat_reply_is_a_chat_window_record() {
        // `c3-layout.txt` §5: the 216 for "Private 1", 49 bytes.
        let payload = hexbytes(concat!(
            "0000000000000000db63a7c1af15f1be000000000000000100000000",
            "000000000900000000000001507269766174652031"
        ));
        let payload = &payload[..];
        assert_eq!(payload.len(), 49);
        let info = parse_private_chat(payload).expect("a real 216 parses");
        assert_eq!(info.chat_id, 0xdb63_a7c1);
        assert_eq!(info.token, 0xaf15_f1be);
        assert_eq!(info.members, vec![1]);
        assert_eq!(info.name, "Private 1");
        assert_eq!(info.record_len, 49);
        // §6.9 puts the name at a fixed +0x28, which is 0x24 + 4*1: true only
        // while the creator is alone in the room.
        assert_eq!(0x24 + 4 * info.members.len(), 0x28);
    }

    #[test]
    fn a_chat_window_count_is_the_low_half_word() {
        // `c3-layout.txt` §5: the same private room's 203, seen by a second
        // session that joined it. +0x14 reads 00 01 00 02.
        let private = hexbytes(concat!(
            "0000000000000000db63a7c1af15f1be000000000001000200000000",
            "00000000090000000000000100000002507269766174652031"
        ));
        let private = &private[..];
        assert_eq!(be32(private, 0x14), Some(0x0001_0002));
        let info = parse_chat_window_info(private).expect("a private room's 203");
        assert_eq!(info.flags, CHAT_FLAG_PRIVATE as u16);
        assert_eq!(info.members, vec![1, 2]);
        assert_eq!(info.name, "Private 1");
        assert_eq!(info.record_len, 53);

        // `c6-send.txt`: a voice room's 203 reads 00 02 00 01 there.
        let voice = hexbytes(concat!(
            "000000000000000032f523a200000000000000000002000100000000",
            "00000000060000000000000747566f696365"
        ));
        let voice = &voice[..];
        assert_eq!(be32(voice, 0x14), Some(0x0002_0001));
        let info = parse_chat_window_info(voice).expect("a voice room's 203");
        assert_eq!(info.flags, CHAT_FLAG_VOICE as u16);
        assert_eq!(info.members, vec![7]);
        assert_eq!(info.name, "GVoice");
        // Under the old u32be-at-+0x14 reading both of these claim tens of
        // thousands of members, fail the bounds check, and vanish.
        assert!(0x24 + 4 * 0x0001_0002usize > private.len());
        assert!(0x24 + 4 * 0x0002_0001usize > voice.len());
    }

    #[test]
    fn the_small_chat_requests_and_the_delete_push() {
        assert_eq!(build_get_chat_list(), []);
        assert_eq!(build_create_private_chat(), []);
        assert_eq!(hexs(&build_get_chat(0x475c_be8f)), "475cbe8f");
        assert_eq!(hexs(&build_delete_chat(PUBLIC_CHAT)), "00000001");
        assert_eq!(parse_chat_id(&build_get_chat(9)), Some(9));
        assert!(parse_chat_id(&[0, 0, 0]).is_none());
        // `c3-layout.txt` §6: the 221 a member of a deleted room receives.
        let payload = hexbytes("05f3bcef00000001");
        assert_eq!(parse_chat_deleted(&payload), Some(0x05f3_bcef));
        assert_eq!(hexs(&build_chat_deleted(0x05f3_bcef)), hexs(&payload));
        assert!(parse_chat_deleted(&payload[..3]).is_none());
    }
}

// --- §6.7b the user record, 152 / 153 --------------------------------------

/// The fixed part of a 153 User Info record, before the five string bodies.
pub const USER_INFO_HEAD: usize = 0x44;

/// Everything the vendor's *User Info* window shows about one connected user
/// (§6.7b) — the answer to a 152.
///
/// # Five strings at four irregular offsets
///
/// The lengths sit at `+0x3b`, `+0x3d`, `+0x3f`, `+0x40` and `+0x41`: two gaps
/// of two and then three bytes in a row. That is not a guess about padding, it
/// is what four captured records carry, and a port that "tidied" it into five
/// consecutive bytes would read the address length out of a byte the vendor
/// leaves zero.
///
/// **The five were disambiguated by making each different** (§6.7b). On a stock
/// server `admin`'s real name and its class name are both `"Administrator"`, so
/// strings 3 and 5 are identical and a swapped mapping passes unnoticed —
/// `captures/user-153-uid1.bin` is exactly that trap, and
/// `captures/user-153-dave.bin` is the one where somebody set the real name to
/// `"Zed Realname"` and separated them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UserInfo {
    /// `u32be` at `+0x00`.
    pub user_id: u32,
    /// `u64be` at `+0x08` — ms since 1900 (§6.3).
    pub connected: u64,
    /// `u64be` at `+0x10`. `??` in the spec; carried so a record can be
    /// re-encoded exactly rather than guessed at.
    pub second: u64,
    /// `u64be` at `+0x18` — changes between reads, so `LIKELY` last activity.
    pub last_active: u64,
    /// String 1: `"127.0.0.1:47604"`.
    pub address: String,
    /// String 2: the Set Identity name.
    pub nickname: String,
    /// String 3: the **account's** real name, which is not the nickname.
    pub realname: String,
    /// String 4: the login.
    pub login: String,
    /// String 5: the account class's name.
    pub class_name: String,
}

/// The five length offsets, in string order. Named once so the parser and the
/// builder cannot disagree about them.
const USER_INFO_LENS: [usize; 5] = [0x3b, 0x3d, 0x3f, 0x40, 0x41];

/// Build a 152 Get User Info request: a bare `u32be` user id (§7.9).
pub fn build_get_user_info(user_id: u32) -> [u8; 4] {
    user_id.to_be_bytes()
}

/// Read a 152.
pub fn parse_get_user_info(payload: &[u8]) -> Option<u32> {
    be32(payload, 0)
}

/// Build a 153 (§6.7b), padded to a 4-byte boundary.
///
/// Every string is capped at 255 bytes because each length field is a `u8`,
/// and [`wire_capped`] cuts at the **byte**, splitting a multi-byte character
/// if that is where 255 falls — which is what the vendor does and why that
/// function says so.
///
/// # Building from a record you decoded is lossy, and nothing does it
///
/// A field cut mid-character is invalid UTF-8, and [`text`] falls back to
/// latin-1 over the **whole** field rather than per character. So the string
/// that comes back is not a prefix of the one that went in: 255 bytes decode
/// as 255 latin-1 characters, which re-encode as up to 510 UTF-8 bytes, which
/// this function cuts to 255 again — **a different 255**. It does not settle;
/// each round mangles further.
///
/// That is a property of the pair and not a defect in either, because the two
/// directions have different callers and no caller chains them: a **server**
/// builds a 153 out of its own state, where the strings are valid UTF-8, and a
/// **client** parses one and displays it. Nothing in this tree re-encodes a
/// record it decoded. What is guaranteed is the invariant that protects the
/// wire — no field this function emits is ever longer than its `u8` can
/// count, whatever it is handed.
pub fn build_user_info(u: &UserInfo) -> Vec<u8> {
    let parts = [
        wire_capped(&u.address, 0xFF),
        wire_capped(&u.nickname, 0xFF),
        wire_capped(&u.realname, 0xFF),
        wire_capped(&u.login, 0xFF),
        wire_capped(&u.class_name, 0xFF),
    ];
    let mut body = vec![0u8; USER_INFO_HEAD];
    body[0x00..0x04].copy_from_slice(&u.user_id.to_be_bytes());
    body[0x08..0x10].copy_from_slice(&u.connected.to_be_bytes());
    body[0x10..0x18].copy_from_slice(&u.second.to_be_bytes());
    body[0x18..0x20].copy_from_slice(&u.last_active.to_be_bytes());
    for (off, part) in USER_INFO_LENS.iter().zip(parts.iter()) {
        // `wire_capped` bounds each to 0xFF, so this cannot truncate.
        body[*off] = part.len() as u8;
    }
    for p in &parts {
        body.extend_from_slice(p);
    }
    body.resize(round4(body.len()), 0);
    body
}

/// Read a 153.
///
/// `None` for a record that does not add up, rather than a half-read one: the
/// five lengths and the payload are checked against each other before any of
/// them is believed, which is the walk-proves-itself rule the evidence standard
/// asks for.
pub fn parse_user_info(payload: &[u8]) -> Option<UserInfo> {
    if payload.len() < USER_INFO_HEAD {
        return None;
    }
    let mut out = UserInfo {
        user_id: be32(payload, 0x00)?,
        connected: be64(payload, 0x08)?,
        second: be64(payload, 0x10)?,
        last_active: be64(payload, 0x18)?,
        ..UserInfo::default()
    };
    let mut off = USER_INFO_HEAD;
    let mut got: [String; 5] = Default::default();
    for (i, at) in USER_INFO_LENS.iter().enumerate() {
        let len = *payload.get(*at)? as usize;
        let end = off.checked_add(len)?;
        got[i] = text(payload.get(off..end)?);
        off = end;
    }
    // The record is padded to 4, so the walk lands on the last string's end and
    // the payload runs to the next boundary — anything else is a record this
    // reader does not understand.
    if round4(off) != round4(payload.len()) || off > payload.len() {
        return None;
    }
    let [address, nickname, realname, login, class_name] = got;
    out.address = address;
    out.nickname = nickname;
    out.realname = realname;
    out.login = login;
    out.class_name = class_name;
    Some(out)
}

// --- §7.10 disconnect, ban and broadcast — 150 / 151 / 154 / 155 -----------

/// The longest ban a real server keeps: `0x80000` seconds, a little over six
/// days. §7.10, read out of the vendor's own 150 handler and then measured.
pub const BAN_MAX: u32 = 0x80000;

/// The fixed part of a 150 Disconnect User.
pub const DISCONNECT_HEAD: usize = 0x18;

/// The fixed part of a 155 Rcv Broadcast — **28 bytes, not the 16 a 154 uses**.
pub const BROADCAST_PUSH_HEAD: usize = 28;

/// The fixed part of a 154 Send Broadcast.
pub const BROADCAST_HEAD: usize = 16;

/// 150 Disconnect User, decoded (§7.10).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DisconnectUser {
    /// `u32be` at `+0x00`.
    pub user_id: u32,
    /// `u32be` at `+0x08` — **seconds**, not a flag.
    ///
    /// 0 disconnects and nothing more; anything else bans the target's
    /// **address** until that many seconds from now. Two things to know before
    /// testing one, both from §7.10: the ban is by address and not by account,
    /// so a second account on the same machine goes with it — and a real server
    /// exempts loopback outright, so a ban tried over `127.0.0.1` appears to do
    /// nothing at all.
    pub ban_seconds: u32,
    /// `+0x11` bit `0x01`: the target is cut off **without being told why**.
    pub quiet: bool,
    /// The `u8` length at `+0x14`, three pad bytes, and the text from `+0x18`.
    pub message: String,
}

/// Build a 150.
///
/// The duration is clamped to [`BAN_MAX`] here rather than left to the server,
/// because a client that sends more has asked for something no server will do
/// and should not be told it worked.
pub fn build_disconnect_user(d: &DisconnectUser) -> Vec<u8> {
    let msg = wire_capped(&d.message, 0xFF);
    let mut out = vec![0u8; DISCONNECT_HEAD];
    out[0x00..0x04].copy_from_slice(&d.user_id.to_be_bytes());
    if d.ban_seconds != 0 {
        out[0x08..0x0c].copy_from_slice(&d.ban_seconds.min(BAN_MAX).to_be_bytes());
    }
    if d.quiet {
        out[0x11] = 0x01;
    }
    // `wire_capped` bounds it to 0xFF, so this cannot truncate.
    out[0x14] = msg.len() as u8;
    out.extend_from_slice(&msg);
    out
}

/// Read a 150.
///
/// **A bare user id is refused**, which is the shape §7.10 records as the reason
/// the first probe of this opcode was answered with silence: the vendor wants
/// the whole `0x18` header.
pub fn parse_disconnect_user(payload: &[u8]) -> Option<DisconnectUser> {
    if payload.len() < DISCONNECT_HEAD {
        return None;
    }
    let len = *payload.get(0x14)? as usize;
    let end = DISCONNECT_HEAD.checked_add(len)?;
    Some(DisconnectUser {
        user_id: be32(payload, 0x00)?,
        ban_seconds: be32(payload, 0x08)?.min(BAN_MAX),
        quiet: payload.get(0x11).is_some_and(|b| b & 0x01 != 0),
        message: text(payload.get(DISCONNECT_HEAD..end)?),
    })
}

/// Build a 151 Disconnect Message — what the target is told before the socket
/// goes.
///
/// §7.10 has it *"carrying the text and the admin's name"* and nothing more
/// precise, so this is the 150's own shape with the two strings appended, which
/// is what `impl/kdxsrv` sends. `LIKELY`, and said so at the call site.
pub fn build_disconnect_message(by: &str, message: &str) -> Vec<u8> {
    let who = wire_capped(by, 0xFF);
    let msg = wire_capped(message, 0xFF);
    let mut out = vec![0u8; DISCONNECT_HEAD];
    out[0x14] = msg.len() as u8;
    out[0x15] = who.len() as u8;
    out.extend_from_slice(&msg);
    out.extend_from_slice(&who);
    out
}

/// Read a 151: the message, then who sent it.
pub fn parse_disconnect_message(payload: &[u8]) -> Option<(String, String)> {
    if payload.len() < DISCONNECT_HEAD {
        return None;
    }
    let ml = *payload.get(0x14)? as usize;
    let wl = *payload.get(0x15)? as usize;
    let a = DISCONNECT_HEAD.checked_add(ml)?;
    let b = a.checked_add(wl)?;
    Some((
        text(payload.get(DISCONNECT_HEAD..a)?),
        payload.get(a..b).map(text).unwrap_or_default(),
    ))
}

/// Build a 154 Send Broadcast Message: a 16-byte header then the text.
pub fn build_broadcast_request(text: &str) -> Vec<u8> {
    let mut out = vec![0u8; BROADCAST_HEAD];
    out.extend_from_slice(&wire_capped(text, 0x4000));
    out
}

/// Read a 154.
pub fn parse_broadcast_request(payload: &[u8]) -> Option<String> {
    Some(text(payload.get(BROADCAST_HEAD..)?))
}

/// Build a 155 Rcv Broadcast Message.
///
/// **28 bytes of header, not 16.** §7.10 is `CONFIRMED` on this and on how it
/// was found: broadcasting `"ABCDEFGH"` produced a 36-byte payload with the
/// text at offset 28, and reading it with the 154's header leaves twelve NUL
/// bytes in front of the message. Two shapes for one message is exactly the
/// kind of thing a port carries over by assuming symmetry.
pub fn build_broadcast_push(from: u32, text: &str) -> Vec<u8> {
    let mut out = vec![0u8; BROADCAST_PUSH_HEAD];
    out[0x00..0x04].copy_from_slice(&from.to_be_bytes());
    out.extend_from_slice(&wire_capped(text, 0x4000));
    out
}

/// Read a 155: the sender's user id and the text.
pub fn parse_broadcast_push(payload: &[u8]) -> Option<(u32, String)> {
    Some((
        be32(payload, 0)?,
        text(payload.get(BROADCAST_PUSH_HEAD..)?),
    ))
}

// --- §7.9 the two monitors — 143 and 803 -----------------------------------

/// The fixed part of one 143 record.
pub const CONNECTION_HEAD: usize = 0x68;

/// The `0x20` preamble a 803 opens with, before any process record.
pub const PROCESS_PREAMBLE: usize = 0x20;

/// The fixed part of one 803 record.
pub const PROCESS_HEAD: usize = 0x3c;

/// One row of the Connection Monitor (§7.9's 143).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Connection {
    /// `u32be` at `+0x00` — sequential per server, and **not** the user id.
    pub id: u32,
    /// `u32be` at `+0x04`. `LIKELY` a task; 0 in every stock record captured.
    pub task: u32,
    /// `u64be` at `+0x08` — the detail pane draws this as the login time.
    pub connected: u64,
    /// `u64be` at `+0x10`.
    pub second: u64,
    /// `u64be` at `+0x18` — drawn as idle time.
    pub idle_since: u64,
    pub nickname: String,
    pub login: String,
    pub class_name: String,
    /// `"host:port"`.
    pub address: String,
}

/// Read a 143 Connection Monitor Info.
///
/// # No preamble, no count, and a `0x68` header
///
/// §7.9 is `CONFIRMED` on all three: the reader consumes the buffer, and each
/// record is a `0x68` header, four `u8` string lengths at `+0x60`, the strings,
/// and padding to **4**.
///
/// # The reading this is not
///
/// `impl/kdx/messages.py::parse_connection_monitor` and
/// `impl/kdxsrv/records.py::connection_monitor` both use a **4-byte preamble,
/// a `0x64` header, lengths at `+0x5c` and padding to 8** — and every string
/// still comes out right most of the time, because the two errors cancel: `+4`
/// on where a record starts and `-4` on where its lengths are.
///
/// They come apart when
/// `roundup8` and `roundup4` of a record's end differ by anything but 4 —
/// which, since a true record ends at `0x68 + S` and `0x68` is a multiple of
/// 8, is **`S mod 8` in `{0, 5, 6, 7}`**.
///
/// `captures/rust8/EVIDENCE.txt` wrote that set as `{4, 1, 2, 3}`, the
/// complement, because it derived it from `u = 100 + S` and left the old
/// reading's own 4-byte preamble out. The correction matters in a practical
/// way: `captures/mon-143.bin`'s string totals are 42 and 35 — `S mod 8` of 2
/// and 3 — so the vendor's own capture is in the **agreeing** set and does not
/// discriminate the two readings at all. `kdx-net/tests/monitors.rs` builds the
/// case that does, and measures the residues rather than re-deriving them.
///
/// On a divergent residue the vendor's own client drew **one** row where a
/// stock server had five. So this does not port either Python function.
pub fn parse_connection_monitor(payload: &[u8]) -> Vec<Connection> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + CONNECTION_HEAD <= payload.len() {
        let lens: [usize; 4] = match payload.get(off + 0x60..off + 0x64) {
            Some(b) => [b[0] as usize, b[1] as usize, b[2] as usize, b[3] as usize],
            None => break,
        };
        let total: usize = lens.iter().sum();
        let body = off + CONNECTION_HEAD;
        if body + total > payload.len() {
            // A record that claims more than the buffer holds ends the walk
            // rather than being half-read: there is no count to check it
            // against, so the buffer IS the check.
            break;
        }
        let (Some(id), Some(task)) = (be32(payload, off), be32(payload, off + 0x04)) else {
            break;
        };
        let mut at = body;
        let mut take = |n: usize| {
            let s = text(payload.get(at..at + n).unwrap_or(&[]));
            at += n;
            s
        };
        out.push(Connection {
            id,
            task,
            connected: be64(payload, off + 0x08).unwrap_or(0),
            second: be64(payload, off + 0x10).unwrap_or(0),
            idle_since: be64(payload, off + 0x18).unwrap_or(0),
            nickname: take(lens[0]),
            login: take(lens[1]),
            class_name: take(lens[2]),
            address: take(lens[3]),
        });
        off = round4(body + total);
    }
    out
}

/// Build a 143. The inverse of [`parse_connection_monitor`].
pub fn build_connection_monitor(rows: &[Connection]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rows {
        let parts = [
            wire_capped(&r.nickname, 0xFF),
            wire_capped(&r.login, 0xFF),
            wire_capped(&r.class_name, 0xFF),
            wire_capped(&r.address, 0xFF),
        ];
        let mut rec = vec![0u8; CONNECTION_HEAD];
        rec[0x00..0x04].copy_from_slice(&r.id.to_be_bytes());
        rec[0x04..0x08].copy_from_slice(&r.task.to_be_bytes());
        rec[0x08..0x10].copy_from_slice(&r.connected.to_be_bytes());
        rec[0x10..0x18].copy_from_slice(&r.second.to_be_bytes());
        rec[0x18..0x20].copy_from_slice(&r.idle_since.to_be_bytes());
        for (i, p) in parts.iter().enumerate() {
            // `wire_capped` bounds each to 0xFF.
            rec[0x60 + i] = p.len() as u8;
        }
        for p in &parts {
            rec.extend_from_slice(p);
        }
        rec.resize(round4(rec.len()), 0);
        out.extend_from_slice(&rec);
    }
    out
}

/// What a 803 says about the host, before any process.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct HostMemory {
    /// `u64be` at `+0x00`.
    pub in_use: u64,
    /// `u64be` at `+0x08`.
    pub total: u64,
    /// `u32be` at `+0x1c` — **the record count**, and the field that makes the
    /// preamble more than filler.
    pub count: u32,
}

/// One row of the Process Monitor (§7.9's 803).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Process {
    /// The command line.
    pub command: String,
    /// Who it runs as.
    pub owner: String,
}

/// Read a 803 Process List.
///
/// The `0x20` preamble is **not filler**: `+0x1c` is the record count, and a
/// client given twenty zero bytes there draws an empty window over a full list.
pub fn parse_process_list(payload: &[u8]) -> Option<(HostMemory, Vec<Process>)> {
    if payload.len() < PROCESS_PREAMBLE {
        return None;
    }
    let head = HostMemory {
        in_use: be64(payload, 0x00)?,
        total: be64(payload, 0x08)?,
        count: be32(payload, 0x1c)?,
    };
    let mut out = Vec::new();
    let mut off = PROCESS_PREAMBLE;
    for _ in 0..head.count {
        if off + PROCESS_HEAD > payload.len() {
            break;
        }
        let ol = *payload.get(off + 0x39)? as usize;
        let cl = *payload.get(off + 0x3a)? as usize;
        let body = off + PROCESS_HEAD;
        if body + ol + cl > payload.len() {
            break;
        }
        // **The length bytes and the string bodies are in OPPOSITE orders**:
        // the owner's length is at `+0x39` and the command's at `+0x3a`, and
        // the bodies are the **command first**, then the owner.
        //
        // This is not a subtlety that can be reasoned past — the comment here
        // originally said so and the code below still read them in the length
        // order, which slices both strings at the right lengths in the wrong
        // places. The rendered window showed a process owned by `"sh /"` whose
        // command was `"mnt/src/docker/tier1_capture.shroot"`, i.e. the real
        // command's tail with the real owner glued on. Nothing about the bytes
        // is malformed and no length check can catch it; a person looking at
        // the screen caught it, which is what `captures/`'s own rule is for.
        let command = text(payload.get(body..body + cl)?);
        let owner = text(payload.get(body + cl..body + cl + ol)?);
        out.push(Process { command, owner });
        off = round4(body + ol + cl);
    }
    Some((head, out))
}
