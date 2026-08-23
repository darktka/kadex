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

/// 203 Chat Window Info (§6.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChatWindowInfo {
    /// KDX milliseconds since 1900 (§6.3); see [`kdx_to_unix_ms`].
    pub timestamp: u64,
    pub chat_id: u32,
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
/// | `+0x0c` | 8 | `??` — zeros |
/// | `+0x14` | `u32be` | member count |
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
/// `count` is attacker-controlled, so it is checked against the payload before
/// anything is allocated: the Python does not check and would happily try to
/// read `4 * 0xffffffff` ids from a 4-byte payload.
pub fn parse_chat_window_info(payload: &[u8]) -> Option<ChatWindowInfo> {
    let timestamp = be64(payload, 0)?;
    let chat_id = be32(payload, 0x08)?;
    let count = be32(payload, 0x14)? as usize;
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
    // of ids actually written, not what a caller believes it passed.
    body[0x14..0x18].copy_from_slice(&(members.len() as u32).to_be_bytes());
    body[0x20] = nb.len() as u8;
    for uid in members {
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
}
