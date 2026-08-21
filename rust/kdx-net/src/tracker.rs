//! The KDX Tracker directory: 700-703 (protocol.md §7.9a).
//!
//! A tracker is a third Haxial program, `KDXTrackerServ`, listening on TCP
//! 10800 and holding a directory of servers. Servers put themselves in it over
//! **UDP**; clients read it over an ordinary KDX connection, which is all this
//! module deals with. The link itself is [`Conn::connect_tracker`] — the same
//! 36-byte no-login opener DCC uses, keyed with the guest master key, which is
//! why the manual tells you to leave login and password empty for a tracker.
//!
//! Two round trips, and nothing else exists here: 700 asks for the group list
//! and 701 answers it; 702 names one group and 703 lists the servers in it.
//!
//! **A tracker is the least trustworthy peer in the protocol.** There is no
//! login, so anyone can stand one up, and its address arrives from a forum
//! post rather than from anything the user already trusts. Everything below
//! treats every field as adversarial: no declared count ever sizes an
//! allocation, every read is a `get`, and a record whose strings overrun the
//! payload is refused rather than shortened. Two things the module cannot do
//! for its caller:
//!
//! * **Bound the payload.** A 64 MiB 701 of minimal 8-byte records is ~8.4M
//!   [`TrackerGroup`]s. Nothing here allocates per *declared* record, so this
//!   is amplification and not a panic, but a caller opening a tracker link
//!   should still call [`Conn::set_max_payload`] with something sane: a real
//!   701 is 136 bytes and a real 703 is 92, so 1 MiB is already generous.
//! * **Sanitise the strings.** [`text`] never fails, so a hostile group or
//!   server name can carry NULs, newlines and `ESC [` sequences straight
//!   through. The parser's job is to reproduce the bytes; escaping belongs at
//!   the display edge, in whatever prints them.
//!
//! The address and port in a 703 record are likewise entirely the tracker's
//! choice — `0.0.0.0`, a LAN address, port 22 — and are neither filtered nor
//! rewritten here, because a tracker on a LAN legitimately lists
//! `127.0.0.1:10700`, which is exactly what the capture contains.
//! [`TrackerServer::addr`] is something a caller chooses to dial; this module
//! never dials it.
//!
//! Endianness is stated per field below because §7.9a mixes widths inside one
//! message: the two counts that look like `u32be` are `u16be` followed by two
//! zero bytes, and that is how the group count was misread for a while.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::conn::{Conn, ConnError};
use crate::messages::{self, be16, be32, be64, kdx_to_unix_ms, round4, text, wire_capped};

// --- constants -------------------------------------------------------------

/// Where `KDXTrackerServ` listens (§7.9a, `CONFIRMED`): it prints
/// `KDX TrackerServ started on <addr>:10800` at startup.
pub const TRACKER_PORT: u16 = 10800;

/// The four message types §7.9a uses. The §1 catalog names are in
/// [`messages::type_name`], which already carries 700-703; this is only the
/// numbers, so there is no second name table to drift.
pub mod op {
    /// 700 Get Group List (client -> tracker). Empty payload.
    pub const GET_GROUP_LIST: u32 = 700;
    /// 701 Group List (R).
    pub const GROUP_LIST: u32 = 701;
    /// 702 Get Server List (client -> tracker). Names one group.
    pub const GET_SERVER_LIST: u32 = 702;
    /// 703 Server List (R).
    pub const SERVER_LIST: u32 = 703;
}

/// The fixed part of a 701 record: through the two length bytes at `+0x06` and
/// `+0x07`, with the name starting at `+0x08` (§7.9a).
pub const GROUP_RECORD_HEADER: usize = 0x08;

/// The fixed part of a 703 record, name starting at `+0x22` (§7.9a).
pub const SERVER_RECORD_HEADER: usize = 0x22;

/// The fixed part of a 702 request: two zero bytes, the name length, one more
/// zero, then the name (§7.9a).
pub const SERVER_LIST_REQ_HEADER: usize = 0x04;

/// The longest group name a 702 can carry, because its length field is a `u8`.
pub const GROUP_NAME_MAX: usize = 255;

/// What the 1.520 manual's Trackers panel allows a *server* to register itself
/// under: "You can type up to 6 groups."
///
/// Informational. It is a registration limit on the far side of the UDP path
/// and constrains nothing this module parses — it is named here only so that
/// nobody re-derives it from [`TrackerServer::field18`], which reads `0x06`
/// and is **not** a group count; see that field.
pub const MAX_GROUPS_PER_SERVER: usize = 6;

/// How many unrelated frames [`read_groups`] and [`read_servers`] will step
/// over before giving up.
///
/// A tracker link carries nothing but the two request/response pairs — no user
/// list, no chat, no pings — so anything else arriving is already a surprise.
/// The cap exists so that a peer which answers every request with an endless
/// stream of some other type cannot hold a caller in `read_frame` forever.
pub const MAX_UNRELATED_FRAMES: usize = 64;

// --- types -----------------------------------------------------------------

/// One group in a 701 listing (§7.9a).
///
/// A stock tracker ships eight — Business, Chat, Education, Games, General,
/// Macintosh, Trackers, Windows — each with an empty description. No capture
/// in the tree exercises a **non-empty** description, so that branch of
/// [`parse_group_record`] is written from the layout and has never been seen
/// against real bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TrackerGroup {
    pub name: String,
    pub description: String,
    /// Servers registered in this group — the client's "Count" column.
    ///
    /// **`u16be` at `+0x00`, not `u32be`**, and the two are indistinguishable
    /// in a single capture: a group holding one server carries
    /// `00 01 00 00`, which read as a `u32be` is 65536. What settled it was a
    /// differential — `trk-rx-701-3.bin` and `trk-701-populated.bin` are
    /// byte-identical except at offset `0x44`, where those four bytes changed
    /// from `00 00 00 00` after one server registered in General. §7.9a notes
    /// that a count above 255 would also separate this from a `u8` at `+0x01`.
    pub servers: u16,
}

/// One server in a 703 listing (§7.9a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackerServer {
    pub name: String,
    pub description: String,
    /// `+0x1c`, four bytes in network order.
    ///
    /// Attacker-chosen, like everything else in the record: read, carried, and
    /// never dialled by this module. See [`TrackerServer::addr`].
    pub address: Ipv4Addr,
    /// `+0x20` `u16be`. `0x29cc` = 10700 in the capture. 0 is representable
    /// and undialable; it is let through so that `connect` is the thing that
    /// fails, rather than the parser inventing a rule.
    pub port: u16,
    /// `+0x10` `u16be`, users online. Same shape as [`TrackerGroup::servers`]
    /// and read the same way.
    ///
    /// **A snapshot, minutes stale, not a live figure.** §7.9a: the count
    /// follows the server's UDP *registration*, which repeats about every
    /// seven minutes, and it took about that long to catch up after a third
    /// user joined. A listing showing the wrong number of users is the
    /// protocol working as designed.
    pub users: u16,
    /// `+0x00` `u64be` — a KDX timestamp, milliseconds since 1900-01-01 UTC
    /// (§6.3). 0 means none; use [`TrackerServer::timestamp_unix_ms`].
    ///
    /// **protocol.md and the Python disagree here, and this reads neither of
    /// them.** §7.9a's table has `+0x00 u32be` ("constant for a given server
    /// across every registration it sends; not a timestamp in any epoch
    /// tried"); `impl/kdx/messages.py:552` reads `+0x04` instead and calls it
    /// `field04`. Both halves are non-zero in the capture, so one of the two
    /// is silently discarding half a field. Taken whole it is
    /// `00 00 03 a2 63 c8 eb 06` = 3995993697030 ms, which under the 1900
    /// epoch is 2026-08-17 22:14:57 UTC — 28 minutes before the capture file
    /// was written, exactly right for a server that had been up a while and
    /// re-registers every seven minutes. 1904 gives 2030 and 1970 gives 2096.
    ///
    /// This is the *same* bug [`kdx_to_unix_ms`] already records having been
    /// found and fixed elsewhere: the Python's `field04` is precisely the low
    /// dword that read as 2023 for a 2026 capture, and `0x000003a2` is the
    /// 2026 high dword throughout the capture corpus. It also explains the
    /// field's one recorded property — a server-online-since time is constant
    /// across registrations while the server stays up.
    ///
    /// Named `timestamp` and not `registered` on purpose: the byte range is
    /// not in doubt, but *which* time it is remains a reading of the evidence
    /// rather than something §7.9a says, and §7.9a is still the specification.
    /// It is very likely the client's "Date Online" column.
    pub timestamp: u64,
    /// `+0x18` `u8`. Reads `0x06` in the only capture and is explained by
    /// nothing. Carried rather than dropped so a second capture can be
    /// compared against it.
    ///
    /// It is **not** the number of groups the server registered in, tempting
    /// though [`MAX_GROUPS_PER_SERVER`] makes that: the paired 701 shows a
    /// count of 1 in General and 0 in the other seven, so the server that sent
    /// this `0x06` was registered in exactly one group.
    pub field18: u8,
    /// `+0x1b` `u8`, zero in the only capture and named by neither document.
    ///
    /// Worth carrying because of its position: `+0x19 / +0x1a / +0x1b` is the
    /// same shape as the three-`u8` length table §6.3 puts at `+0x35..+0x37`
    /// in a file record, so it may be a third string length. The capture
    /// cannot tell the two hypotheses apart — with `xlen = 0` both give the
    /// same 88-byte stride — and it is deliberately **not** added to the
    /// stride, because §7.9a's `round4(0x22 + name + description)` is the
    /// specification and a flag byte here would desynchronise the walk on the
    /// first tracker that set it. If a 703 walk ever desyncs, this and
    /// [`TrackerServer::field18`] are the first bytes to look at, which is
    /// what the desync message says.
    pub field1b: u8,
}

impl TrackerServer {
    /// Where to dial to join this server.
    ///
    /// Both halves come from the tracker, so this is a value the caller
    /// chooses to connect to and should show the user first; nothing in this
    /// module dials it.
    pub fn addr(&self) -> SocketAddrV4 {
        SocketAddrV4::new(self.address, self.port)
    }

    /// [`TrackerServer::timestamp`] as Unix milliseconds, `None` when the
    /// field is 0 (§6.3's "no timestamp").
    pub fn timestamp_unix_ms(&self) -> Option<i64> {
        kdx_to_unix_ms(self.timestamp)
    }
}

/// The result of walking a 701 payload. Mirrors [`messages::UserList`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GroupList {
    pub groups: Vec<TrackerGroup>,
    /// The `u32be` the tracker declared at `+0x00`, kept even when it
    /// disagrees with `groups.len()` — the disagreement *is* the diagnostic,
    /// so it is reported rather than resolved.
    pub declared: u32,
    /// Set when the walk did not land exactly on the end of the payload, or
    /// when the declared count and the walk disagree.
    pub desync: Option<String>,
}

/// The result of walking a 703 payload; see [`GroupList`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServerList {
    pub servers: Vec<TrackerServer>,
    pub declared: u32,
    pub desync: Option<String>,
}

/// What a tracker round trip can fail with.
#[derive(Debug)]
pub enum TrackerError {
    Conn(ConnError),
    /// The tracker answered our request with a type-1 frame carrying a real
    /// failure (§7.10). The `0/0` acknowledgement is **not** this: it is what
    /// every request receives, and treating it as an error would fail every
    /// successful call. See [`messages::ErrorMsg::ok`].
    Rejected(messages::ErrorMsg),
    /// Too many unrelated frames arrived before the answer did; carries the
    /// number stepped over. A tracker link is request/response and should be
    /// quiet, so this is a peer that is not behaving like a tracker.
    NoReply { skipped: usize },
}

impl fmt::Display for TrackerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conn(e) => write!(f, "{e}"),
            Self::Rejected(e) => write!(f, "the tracker refused the request: {e}"),
            Self::NoReply { skipped } => write!(
                f,
                "no reply after {skipped} unrelated frames; a tracker link carries nothing but \
                 the 700/701 and 702/703 pairs, so this peer is not answering as a tracker"
            ),
        }
    }
}

impl std::error::Error for TrackerError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Conn(e) => Some(e),
            _ => None,
        }
    }
}

impl From<ConnError> for TrackerError {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}

// --- the send side ---------------------------------------------------------

/// 700 Get Group List: the payload is empty (§7.9a). `trk-tx-700-0.bin` is
/// zero bytes.
pub const fn build_group_list_request() -> [u8; 0] {
    []
}

/// 702 Get Server List: two zero bytes, the group name's **byte** length, one
/// more zero, then the name (§7.9a).
///
/// **Not padded.** The original client sends 11 bytes for "General", not
/// `round4(11)` = 12. That is the same asymmetry
/// [`messages::build_set_identity`] records: *reply* records are padded to a
/// 4-byte boundary, the client's own *request* payloads are not.
///
/// The cap is [`wire_capped`] and so is a **byte** cap that can split a
/// character in half — `build_server_list_request("Café")` puts `nlen = 5` on
/// the wire, the byte length. That is deliberate: `&group[..n]` would panic on
/// a non-character boundary, and this name can come straight back out of a
/// parsed 701, which is network data. Capping also keeps the length field
/// honest: a bare `as u8` on a 256-byte name would wrap to 0 and leave the
/// name itself on the wire as stray bytes.
///
/// An empty group name is legal on the wire (`00 00 00 00`) and is the
/// tracker's problem, not ours.
pub fn build_server_list_request(group: &str) -> Vec<u8> {
    let name = wire_capped(group, GROUP_NAME_MAX);
    let mut out = Vec::with_capacity(SERVER_LIST_REQ_HEADER + name.len());
    // `wire_capped` bounds this by GROUP_NAME_MAX = 255, so the cast is exact.
    out.extend_from_slice(&[0, 0, name.len() as u8, 0]);
    out.extend_from_slice(&name);
    out
}

// --- 701 Group List (R) ----------------------------------------------------

/// One 701 record at `off` (§7.9a):
///
/// | Offset | Size | Meaning |
/// |---|---|---|
/// | `+0x00` | `u16be` | servers in the group |
/// | `+0x02` | 4 | zero in every capture; ignored, not validated |
/// | `+0x06` | `u8` | name length, bytes |
/// | `+0x07` | `u8` | description length, bytes |
/// | `+0x08` | | name, then description |
///
/// Returns the group and its **padded** stride, `round4(0x08 + nlen + dlen)`,
/// which is 8..=520. `None` when the header does not fit or the declared
/// strings run past the end of the payload.
///
/// The Python takes the two strings with plain slices, which silently
/// truncate: a record declaring `nlen = 200, dlen = 200` with four bytes left
/// comes back from `impl/` as a complete-looking `{'name': 'Chat'}` built from
/// a lie. Its own `parse_server_record` refuses the same shape, so the two
/// parsers in that one file disagree about the same hazard. Both refuse here.
pub fn parse_group_record(payload: &[u8], off: usize) -> Option<(TrackerGroup, usize)> {
    let head_end = off.checked_add(GROUP_RECORD_HEADER)?;
    if head_end > payload.len() {
        return None;
    }
    // Every offset below is inside a header now known to fit, so none of these
    // additions can overflow.
    let servers = be16(payload, off)?;
    let nlen = *payload.get(off + 0x06)? as usize;
    let dlen = *payload.get(off + 0x07)? as usize;

    // Bounded by two u8s on top of a constant, so this sum cannot overflow.
    let declared = GROUP_RECORD_HEADER + nlen + dlen;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let name = text(payload.get(head_end..head_end + nlen)?);
    let description = text(payload.get(head_end + nlen..end)?);

    Some((
        TrackerGroup {
            name,
            description,
            servers,
        },
        round4(declared),
    ))
}

/// 701 Group List (R): a `u32be` count at `+0x00`, then that many records
/// (§7.9a).
///
/// The walk is bounded by the **payload**, never by the count: `declared`
/// arrives from the network, and `Vec::with_capacity(declared)` on a hostile
/// `0xFFFF_FFFF` asks for hundreds of gigabytes from a four-byte frame — an
/// instant abort, with `panic = "abort"` set in the release profile so there
/// is nothing to catch. Nothing here reserves capacity anywhere.
///
/// Both directions of a count/record mismatch are reported rather than
/// swallowed. The Python treats the count as an upper bound and stays silent
/// either way, so a hostile tracker sending `count = 0` in front of a perfectly
/// good listing renders there as an empty directory with no diagnostic
/// anywhere. Here the records are read and the disagreement is named.
pub fn parse_group_list(payload: &[u8]) -> GroupList {
    let Some(declared) = be32(payload, 0) else {
        return GroupList {
            desync: Some(format!(
                "{}-byte 701 payload, with no room for the u32be record count it opens with",
                payload.len()
            )),
            ..GroupList::default()
        };
    };
    let mut groups = Vec::new();
    let mut off = 4usize;
    let mut desync = None;

    while off + GROUP_RECORD_HEADER <= payload.len() {
        match parse_group_record(payload, off) {
            // `size > 0` is guaranteed by `round4` over a header floor of 8,
            // so `off` strictly increases and the loop terminates. Guarded
            // anyway, as `parse_user_list` does: a later change that computed
            // the stride from a declared length alone would reintroduce an
            // infinite loop reachable from one crafted frame.
            Some((group, size)) if size > 0 => {
                groups.push(group);
                off += size;
            }
            _ => {
                desync = Some(format!(
                    "the 701 record at offset {} declares more than the {} bytes of payload that \
                     remain - the record stride is wrong for this tracker",
                    off,
                    payload.len().saturating_sub(off)
                ));
                break;
            }
        }
    }
    if desync.is_none() {
        desync = walk_desync("701", groups.len(), declared, off, payload);
    }
    GroupList {
        groups,
        declared,
        desync,
    }
}

// --- 703 Server List (R) ---------------------------------------------------

/// One 703 record at `off` (§7.9a):
///
/// | Offset | Size | Meaning |
/// |---|---|---|
/// | `+0x00` | `u64be` | KDX timestamp (§6.3); see [`TrackerServer::timestamp`] |
/// | `+0x08` | 8 | zero in the capture |
/// | `+0x10` | `u16be` | users online |
/// | `+0x12` | 6 | zero in the capture |
/// | `+0x18` | `u8` | `0x06`, unexplained |
/// | `+0x19` | `u8` | name length, bytes |
/// | `+0x1a` | `u8` | description length, bytes |
/// | `+0x1b` | `u8` | zero, unexplained |
/// | `+0x1c` | 4 | IPv4 address, network order |
/// | `+0x20` | `u16be` | TCP port |
/// | `+0x22` | | name, then description |
///
/// Returns the server and its padded stride, `round4(0x22 + nlen + dlen)`,
/// which is 0x24..=0x214. `None` when the header does not fit or the declared
/// strings overrun the payload.
///
/// The Python indexes `payload[off + 0x19]` bare, before anything has checked
/// that `off` is in range, and is safe only because its one internal caller
/// guards `off + 0x22 <= len(payload)` first — called directly it raises
/// `IndexError`, and the same line in Rust would be a panic on data from a
/// socket. Every read below is a `get` and every offset a `checked_add`.
///
/// The address is built from the four bytes as they lie
/// (`Ipv4Addr::from([u8; 4])`) and never by reading a `u32be` and shifting: the
/// field has no endianness to get wrong, and giving it one is how a byte order
/// gets flipped on some future edit.
pub fn parse_server_record(payload: &[u8], off: usize) -> Option<(TrackerServer, usize)> {
    let head_end = off.checked_add(SERVER_RECORD_HEADER)?;
    if head_end > payload.len() {
        return None;
    }
    // The header is now known to fit, so the fixed offsets into it cannot
    // overflow and cannot be out of range.
    let timestamp = be64(payload, off)?;
    let users = be16(payload, off + 0x10)?;
    let field18 = *payload.get(off + 0x18)?;
    let nlen = *payload.get(off + 0x19)? as usize;
    let dlen = *payload.get(off + 0x1a)? as usize;
    let field1b = *payload.get(off + 0x1b)?;
    let octets: [u8; 4] = payload.get(off + 0x1c..off + 0x20)?.try_into().ok()?;
    let port = be16(payload, off + 0x20)?;

    // Two u8s on top of a constant: no overflow possible.
    let declared = SERVER_RECORD_HEADER + nlen + dlen;
    let end = off.checked_add(declared)?;
    if end > payload.len() {
        return None;
    }
    let name = text(payload.get(head_end..head_end + nlen)?);
    let description = text(payload.get(head_end + nlen..end)?);

    Some((
        TrackerServer {
            name,
            description,
            address: Ipv4Addr::from(octets),
            port,
            users,
            timestamp,
            field18,
            field1b,
        },
        round4(declared),
    ))
}

/// 703 Server List (R): a `u32be` count then that many records (§7.9a).
///
/// **An empty payload is an empty group, not an error and not a desync** —
/// §7.9a: "Length 0 when the group is empty", which is what the client shows
/// as `(empty)`, and it is what a stock tracker returns for seven of its eight
/// groups until a server registers itself over UDP.
///
/// Bounds and mismatch reporting are [`parse_group_list`]'s; see there.
pub fn parse_server_list(payload: &[u8]) -> ServerList {
    if payload.is_empty() {
        return ServerList::default();
    }
    let Some(declared) = be32(payload, 0) else {
        return ServerList {
            desync: Some(format!(
                "{}-byte 703 payload, with no room for the u32be record count it opens with",
                payload.len()
            )),
            ..ServerList::default()
        };
    };
    let mut servers = Vec::new();
    let mut off = 4usize;
    let mut desync = None;

    while off + SERVER_RECORD_HEADER <= payload.len() {
        match parse_server_record(payload, off) {
            // See parse_group_list: round4 over a 0x22 floor cannot be 0.
            Some((server, size)) if size > 0 => {
                servers.push(server);
                off += size;
            }
            _ => {
                desync = Some(format!(
                    "the 703 record at offset {} declares more than the {} bytes of payload that \
                     remain - {}",
                    off,
                    payload.len().saturating_sub(off),
                    STRIDE_HINT
                ));
                break;
            }
        }
    }
    if desync.is_none() {
        desync = walk_desync("703", servers.len(), declared, off, payload)
            .map(|why| format!("{why} - {STRIDE_HINT}"));
    }
    ServerList {
        servers,
        declared,
        desync,
    }
}

/// What to look at first when a 703 walk goes wrong, said in the message
/// itself so that an unreproducible field report becomes a one-line diagnosis.
///
/// The stride is `round4(0x22 + name + description)` and the two bytes that
/// could change it are the two nobody has explained; see
/// [`TrackerServer::field1b`].
const STRIDE_HINT: &str = "if this tracker's records are a different size, +0x18 and +0x1b are \
                           the unexplained bytes, and +0x1b may be a third string length that \
                           belongs in the stride";

/// The two checks a walk can make on itself once it has run to completion:
/// whether it consumed the whole payload, and whether it found as many records
/// as the count claimed.
///
/// Deliberately **no printability heuristic** on the names.
/// [`messages::parse_user_list`] records an earlier version that rejected names
/// it judged unprintable and raised a false alarm on a real server where the
/// walk was perfect and the "unprintable" bytes were UTF-8 in a user's name.
/// A guess about content cannot tell a bad walk from an unusual name, and that
/// reasoning applies verbatim to group and server names — do not re-add one.
fn walk_desync(
    which: &str,
    found: usize,
    declared: u32,
    off: usize,
    payload: &[u8],
) -> Option<String> {
    if off != payload.len() {
        return Some(format!(
            "the {which} walk consumed {} of {} bytes - the record stride is wrong for this \
             tracker",
            off,
            payload.len()
        ));
    }
    // usize on any target this builds for holds a u32, and the walk is bounded
    // by the payload, so `found` cannot be the side that overflows.
    if found as u64 != u64::from(declared) {
        return Some(format!(
            "the {which} header declares {declared} records and the payload holds {found}"
        ));
    }
    None
}

// --- request helpers -------------------------------------------------------

/// Send 700 Get Group List.
///
/// Returns the frame reference the request went out under, which the matching
/// 701 echoes back in its header `field0` (§7.9a, `CONFIRMED`). See
/// [`read_groups`] for why that is worth having.
pub fn request_groups(conn: &mut Conn) -> Result<u32, ConnError> {
    conn.send_message(op::GET_GROUP_LIST, &build_group_list_request())?;
    // `send_message` pre-increments, so the number it just used is `seq()`.
    Ok(conn.seq())
}

/// Send 702 Get Server List for one group; see [`request_groups`].
pub fn request_servers(conn: &mut Conn, group: &str) -> Result<u32, ConnError> {
    conn.send_message(op::GET_SERVER_LIST, &build_server_list_request(group))?;
    Ok(conn.seq())
}

/// Read frames until the one answering `reference` with type `expected`
/// arrives. Blocking.
///
/// **Replies are matched on `field0`, which the Python does not do at all.**
/// §7.9a marks the correlation `CONFIRMED` — the vendor client numbered its
/// requests `0c75bd81/82/83` and each 701/703 came back carrying the number of
/// the request that asked for it — and says why it matters: a client may have
/// several group requests outstanding. `impl/kdx/events.py` dispatches purely
/// on opcode, so two overlapping 702s cannot be told apart there. This is the
/// port following the specification, not a port of existing behaviour.
///
/// A type-1 frame answering our reference ends the wait, but only if it
/// carries a real failure: `0/0` is the acknowledgement **every** request
/// receives (§7.10), and reading the ever-present ack as an error is a mistake
/// this tree has made before — see [`messages::ErrorMsg::ok`]. An ack is
/// stepped over like any other unrelated frame.
///
/// Connection errors propagate rather than being retried: past a
/// `FrameTooLarge` or a `Desynchronised` the stream has no findable frame
/// boundary and reading on would be reading garbage.
fn await_reply(conn: &mut Conn, expected: u32, reference: u32) -> Result<Vec<u8>, TrackerError> {
    let mut skipped = 0usize;
    loop {
        let (hdr, payload) = conn.read_frame()?;
        if hdr.msgtype == expected && hdr.field0 == reference {
            return Ok(payload);
        }
        if hdr.msgtype == messages::op::ERROR && hdr.field0 == reference {
            if let Some(err) = messages::parse_error(&payload) {
                if err.failed() {
                    return Err(TrackerError::Rejected(err));
                }
            }
        }
        skipped += 1;
        if skipped >= MAX_UNRELATED_FRAMES {
            return Err(TrackerError::NoReply { skipped });
        }
    }
}

/// Send 700 and read until the matching 701 arrives. Blocking.
///
/// Set a read timeout with [`Conn::set_read_timeout`] first if a hung tracker
/// must not hang the caller, and see the module note about
/// [`Conn::set_max_payload`].
pub fn read_groups(conn: &mut Conn) -> Result<GroupList, TrackerError> {
    let reference = request_groups(conn)?;
    let payload = await_reply(conn, op::GROUP_LIST, reference)?;
    Ok(parse_group_list(&payload))
}

/// Send 702 for one group and read until the matching 703 arrives. Blocking;
/// see [`read_groups`].
pub fn read_servers(conn: &mut Conn, group: &str) -> Result<ServerList, TrackerError> {
    let reference = request_servers(conn, group)?;
    let payload = await_reply(conn, op::SERVER_LIST, reference)?;
    Ok(parse_server_list(&payload))
}

// --- tests -----------------------------------------------------------------
//
// The strongest vectors here are the *original client's* own 702 requests, so
// building one is checked byte for byte against the vendor's bytes rather than
// against our own idea of the format. Those two files and the 701 differential
// are local-only - `captures/` is gitignored and only `trk-701-populated.bin`
// and `trk-703-oneserver.bin` were committed with `git add -f` - so the tests
// that need them print SKIP and pass when they are absent, as the rest of the
// crate does. The 702 bytes are additionally asserted against a literal, which
// is what `impl/tests/test_tracker.py` does and what keeps that assertion
// alive in a fresh checkout.

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_proto::frame;
    use kdx_proto::keyderive::master_key;
    use kdx_proto::keysched::expand;
    use std::net::{TcpListener, TcpStream};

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

    const STOCK_GROUPS: [&str; 8] = [
        "Business",
        "Chat",
        "Education",
        "Games",
        "General",
        "Macintosh",
        "Trackers",
        "Windows",
    ];

    /// One 701 record, for the hostile cases: `servers`, then the two lengths
    /// as declared (which the strings need not honour), then the strings.
    fn group_record(servers: u16, nlen: u8, dlen: u8, strings: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; GROUP_RECORD_HEADER];
        r[0..2].copy_from_slice(&servers.to_be_bytes());
        r[6] = nlen;
        r[7] = dlen;
        r.extend_from_slice(strings);
        while r.len() % 4 != 0 {
            r.push(0);
        }
        r
    }

    /// One 703 record; see [`group_record`].
    fn server_record(nlen: u8, dlen: u8, strings: &[u8]) -> Vec<u8> {
        let mut r = vec![0u8; SERVER_RECORD_HEADER];
        r[0x19] = nlen;
        r[0x1a] = dlen;
        r[0x1c..0x20].copy_from_slice(&[127, 0, 0, 1]);
        r[0x20..0x22].copy_from_slice(&10700u16.to_be_bytes());
        r.extend_from_slice(strings);
        while r.len() % 4 != 0 {
            r.push(0);
        }
        r
    }

    fn with_count(count: u32, body: &[u8]) -> Vec<u8> {
        let mut p = count.to_be_bytes().to_vec();
        p.extend_from_slice(body);
        p
    }

    #[test]
    fn a_stock_tracker_lists_eight_groups() {
        let Some(payload) = capture("tracker/trk-701-populated.bin") else {
            return;
        };
        assert_eq!(payload.len(), 136);
        let list = parse_group_list(&payload);
        assert_eq!(list.declared, 8);
        assert_eq!(
            list.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            STOCK_GROUPS
        );
        assert!(list.groups.iter().all(|g| g.description.is_empty()));
        // Only General holds a server. As a u32be the same four bytes are
        // 65536, which is how the field was found; see TrackerGroup::servers.
        assert_eq!(
            list.groups.iter().map(|g| g.servers).collect::<Vec<_>>(),
            vec![0, 0, 0, 0, 1, 0, 0, 0]
        );
        assert_eq!(list.desync, None, "the walk must land on the end");
    }

    #[test]
    fn the_same_tracker_before_the_server_registered() {
        // The other half of the differential that pins the u16be: identical to
        // trk-701-populated.bin except for General's count at offset 0x44.
        let Some(payload) = capture("tracker/trk-rx-701-3.bin") else {
            return;
        };
        let list = parse_group_list(&payload);
        assert_eq!(
            list.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(),
            STOCK_GROUPS
        );
        assert_eq!(
            list.groups.iter().map(|g| g.servers).collect::<Vec<_>>(),
            vec![0u16; 8]
        );
        assert_eq!(list.desync, None);
    }

    #[test]
    fn a_702_matches_the_original_clients_own_bytes() {
        // Hex literals as well as the capture: these are the vendor's frames
        // and the files are not committed, so a fresh checkout would otherwise
        // lose the single most valuable assertion in this area.
        assert_eq!(
            build_server_list_request("General"),
            b"\x00\x00\x07\x00General"
        );
        assert_eq!(build_server_list_request("Chat"), b"\x00\x00\x04\x00Chat");
        assert_eq!(build_server_list_request("General").len(), 11);

        for (group, file) in [
            ("General", "tracker/trk-tx-702-1.bin"),
            ("Chat", "tracker/trk-tx-702-2.bin"),
        ] {
            let Some(want) = capture(file) else { continue };
            assert_eq!(build_server_list_request(group), want, "{file}");
        }
    }

    #[test]
    fn a_700_has_no_payload() {
        assert!(build_group_list_request().is_empty());
        if let Some(want) = capture("tracker/trk-tx-700-0.bin") {
            assert_eq!(&build_group_list_request()[..], &want[..]);
        }
    }

    #[test]
    fn one_registered_server() {
        let Some(payload) = capture("tracker/trk-703-oneserver.bin") else {
            return;
        };
        assert_eq!(payload.len(), 92);
        let list = parse_server_list(&payload);
        assert_eq!(list.declared, 1);
        assert_eq!(list.desync, None);
        assert_eq!(list.servers.len(), 1);
        let s = &list.servers[0];
        assert_eq!(s.name, "Recovery Test Server");
        assert_eq!(s.description, "a vector for the tracker record");
        assert_eq!(s.address, Ipv4Addr::new(127, 0, 0, 1));
        assert_eq!(s.port, 10700);
        assert_eq!(s.addr().to_string(), "127.0.0.1:10700");
        assert_eq!(s.users, 0);
        // The unexplained pair, carried so a second capture can be diffed.
        assert_eq!((s.field18, s.field1b), (0x06, 0x00));
        // One u64be, not either document's half of it: 2026-08-17 22:14:57
        // UTC under the 1900 epoch, half an hour before the file was written.
        assert_eq!(s.timestamp, 3_995_993_697_030);
        assert_eq!(s.timestamp_unix_ms(), Some(1_787_004_897_030));
        // The Python's field04 is the low dword of this, and on its own it
        // reads as 2023 for a 2026 capture.
        assert_eq!(s.timestamp as u32, 0x63c8_eb06);
        // round4(0x22 + 20 + 31) = 88, and 4 + 88 is the whole payload.
        assert_eq!(parse_server_record(&payload, 4).map(|(_, n)| n), Some(88));
    }

    #[test]
    fn an_empty_703_is_an_empty_group_and_not_an_error() {
        // What a stock tracker returns for seven of its eight groups.
        let list = parse_server_list(b"");
        assert!(list.servers.is_empty());
        assert_eq!(list.declared, 0);
        assert_eq!(list.desync, None);
        for file in ["tracker/trk-rx-703-4.bin", "tracker/trk-rx-703-5.bin"] {
            if let Some(payload) = capture(file) {
                assert!(payload.is_empty(), "{file}");
                assert_eq!(parse_server_list(&payload).desync, None, "{file}");
            }
        }
    }

    #[test]
    fn a_huge_count_never_sizes_an_allocation() {
        // Four bytes asking for 4 billion records. Nothing reserves capacity,
        // so the payload bounds the walk and this is a quick empty answer
        // rather than an abort - `panic = "abort"` means there would be
        // nothing to catch.
        let list = parse_group_list(&[0xff, 0xff, 0xff, 0xff]);
        assert!(list.groups.is_empty());
        assert_eq!(list.declared, 0xFFFF_FFFF);
        assert!(list.desync.is_some(), "4294967295 declared, none found");

        let list = parse_server_list(&[0xff, 0xff, 0xff, 0xff]);
        assert!(list.servers.is_empty());
        assert_eq!(list.declared, 0xFFFF_FFFF);
        assert!(list.desync.is_some());

        let one = with_count(0xFFFF_FFFF, &group_record(1, 4, 0, b"Chat"));
        let list = parse_group_list(&one);
        assert_eq!(list.groups.len(), 1);
        assert!(list.desync.is_some());
    }

    #[test]
    fn a_count_of_zero_in_front_of_a_listing_is_reported() {
        // The nastier direction of the mismatch: `impl/` shows this as an
        // empty directory with no diagnostic anywhere, because it treats the
        // count as an upper bound and never reports a disagreement.
        let payload = with_count(0, &group_record(0, 4, 0, b"Chat"));
        let list = parse_group_list(&payload);
        assert_eq!(list.groups.len(), 1);
        assert_eq!(list.declared, 0);
        let why = list.desync.expect("0 declared, 1 found");
        assert!(why.contains("declares 0 records"), "{why}");
        assert!(why.contains("holds 1"), "{why}");

        let payload = with_count(0, &server_record(4, 0, b"Chat"));
        let list = parse_server_list(&payload);
        assert_eq!(list.servers.len(), 1);
        assert!(list.desync.is_some());
    }

    #[test]
    fn a_record_declaring_more_string_than_exists_is_refused() {
        // The §4.2 case, measured: `impl/` returns
        // {'name': 'Chat', 'description': '', 'servers': 0} here - a
        // complete-looking record built from a lie.
        let payload = with_count(1, &group_record(0, 200, 200, b"Chat"));
        assert_eq!(parse_group_record(&payload, 4), None);
        let list = parse_group_list(&payload);
        assert!(list.groups.is_empty(), "{:?}", list.groups);
        let why = list.desync.expect("the record overruns");
        assert!(why.contains("offset 4"), "{why}");
        assert!(why.contains("12 bytes of payload that remain"), "{why}");

        // The same shape in a 703: the header fits, the strings do not.
        let payload = with_count(1, &server_record(200, 200, b"Chat"));
        assert_eq!(parse_server_record(&payload, 4), None);
        let list = parse_server_list(&payload);
        assert!(list.servers.is_empty());
        let why = list.desync.expect("the record overruns");
        assert!(why.contains("+0x1b"), "the hint names the suspect bytes: {why}");
    }

    #[test]
    fn nothing_short_or_out_of_range_panics() {
        for n in 0..8usize {
            let short = vec![0u8; n];
            let g = parse_group_list(&short);
            assert!(g.groups.is_empty());
            let s = parse_server_list(&short);
            assert!(s.servers.is_empty());
            // Two short payloads are legitimate and the rest are not: an
            // empty 703 is an empty group, and a bare `00 00 00 00` is a
            // count of zero with the zero records it promised.
            assert_eq!(s.desync.is_none(), n == 0 || n == 4, "{n}");
            assert_eq!(g.desync.is_none(), n == 4, "{n}");
        }
        // A payload too short to hold the count says that, rather than
        // reporting a walk that consumed four bytes of a three-byte payload.
        let why = parse_group_list(&[0, 0, 0]).desync.expect("no count");
        assert!(why.contains("3-byte 701 payload"), "{why}");
        // The Python's `payload[off + 0x19]` raises IndexError for both of
        // these; the same line in Rust would be a panic on socket data.
        assert_eq!(parse_server_record(&[0u8; 4], 0), None);
        assert_eq!(parse_group_record(&[0u8; 4], 0), None);
        assert_eq!(parse_server_record(&[0u8; 64], usize::MAX - 1), None);
        assert_eq!(parse_group_record(&[0u8; 64], usize::MAX - 1), None);
        assert_eq!(parse_server_record(&[0u8; 64], usize::MAX), None);
    }

    #[test]
    fn the_702_name_cap_is_a_byte_cap() {
        let long = "x".repeat(300);
        let req = build_server_list_request(&long);
        assert_eq!(req[2], 0xff, "the u8 length must not wrap");
        assert_eq!(req.len(), SERVER_LIST_REQ_HEADER + GROUP_NAME_MAX);
        // A byte cap, so it can split a character: nlen is the byte length.
        assert_eq!(build_server_list_request("Café"), b"\x00\x00\x05\x00Caf\xc3\xa9");
        // Legal on the wire, and the tracker's problem rather than ours.
        assert_eq!(build_server_list_request(""), b"\x00\x00\x00\x00");
    }

    #[test]
    fn a_hostile_name_reaches_the_caller_verbatim() {
        // The parser reproduces the bytes; escaping belongs at the display
        // edge. A name is up to 255 bytes and may hold anything at all.
        let nasty = b"\x1b]0;pwned\x07\nx";
        let payload = with_count(1, &group_record(0, nasty.len() as u8, 0, nasty));
        let list = parse_group_list(&payload);
        assert_eq!(list.desync, None);
        assert_eq!(list.groups[0].name.as_bytes(), nasty);
    }

    #[test]
    fn a_utf8_name_is_not_a_desync() {
        // messages.rs records a printability heuristic that raised a false
        // alarm on a real server; the same reasoning applies here.
        let name = "BH@K§_ita™".as_bytes();
        let payload = with_count(1, &group_record(3, name.len() as u8, 0, name));
        let list = parse_group_list(&payload);
        assert_eq!(list.desync, None);
        assert_eq!(list.groups[0].name, "BH@K§_ita™");
        assert_eq!(list.groups[0].servers, 3);
    }

    #[test]
    fn a_description_that_is_not_empty_round_trips() {
        // No capture exercises this branch of the 701 layout - the stock eight
        // groups all have empty descriptions - so it is checked against the
        // layout alone and is marked here as the one untested-against-vendor
        // path in the module.
        let payload = with_count(1, &group_record(2, 4, 5, b"Chatabout"));
        let list = parse_group_list(&payload);
        assert_eq!(list.desync, None);
        assert_eq!(list.groups[0].name, "Chat");
        assert_eq!(list.groups[0].description, "about");
        assert_eq!(list.groups[0].servers, 2);
        // round4(8 + 4 + 5) = 20, which is the stride the walk must take.
        assert_eq!(parse_group_record(&payload, 4).map(|(_, n)| n), Some(20));
    }

    #[test]
    fn a_zero_port_is_carried_rather_than_filtered() {
        // Undialable, but inventing a rule here would also reject the
        // 127.0.0.1 a tracker on a LAN legitimately lists.
        let mut rec = server_record(0, 0, b"");
        rec[0x1c..0x20].copy_from_slice(&[0, 0, 0, 0]);
        rec[0x20..0x22].copy_from_slice(&[0, 0]);
        let list = parse_server_list(&with_count(1, &rec));
        assert_eq!(list.desync, None);
        assert_eq!(list.servers[0].addr().to_string(), "0.0.0.0:0");
        // 0 is §6.3's "no timestamp" and comes back as None, not as 1900.
        assert_eq!(list.servers[0].timestamp_unix_ms(), None);
    }

    // -- the request helpers, over loopback ---------------------------------

    fn pair(seq: u32) -> (Conn, TcpStream, kdx_proto::cipher::ExpandedKey) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let client = TcpStream::connect(addr).expect("loopback connect");
        let (server, _) = listener.accept().expect("loopback accept");
        let master = master_key(b"");
        let ek = expand(&master);
        (
            Conn::from_parts(client, ek.clone(), master, seq),
            server,
            ek,
        )
    }

    #[test]
    fn a_reply_is_matched_on_field0_and_not_on_its_opcode() {
        use std::io::Write;
        let (mut c, mut trk, ek) = pair(40);
        let want = with_count(1, &group_record(1, 4, 0, b"Chat"));

        // In order: the ack every request receives, a 701 answering some
        // *other* outstanding request, then ours. `impl/kdx/events.py`
        // dispatches on opcode alone and would take the middle one.
        for f in [
            frame::encode(&ek, messages::op::ERROR, &messages::build_error(0, 0, 700), 41, 0),
            frame::encode(&ek, op::GROUP_LIST, &with_count(0, b""), 0x0c75_bd81, 0),
            frame::encode(&ek, op::GROUP_LIST, &want, 41, 0),
        ] {
            trk.write_all(&f).expect("write");
        }

        let list = read_groups(&mut c).expect("the matching 701");
        assert_eq!(list.groups.len(), 1);
        assert_eq!(list.groups[0].name, "Chat");
    }

    #[test]
    fn a_real_failure_ends_the_wait_and_the_ok_ack_does_not() {
        use std::io::Write;
        let (mut c, mut trk, ek) = pair(0);
        let err = messages::build_error(1, 20, 702);
        trk.write_all(&frame::encode(&ek, messages::op::ERROR, &err, 1, 0))
            .expect("write");
        match read_servers(&mut c, "General") {
            Err(TrackerError::Rejected(e)) => {
                assert_eq!((e.major, e.minor, e.opcode), (1, 20, 702));
                assert!(e.failed());
            }
            other => panic!("expected a rejection, got {other:?}"),
        }
    }

    #[test]
    fn an_endless_stream_of_the_wrong_frames_gives_up() {
        use std::io::Write;
        let (mut c, mut trk, ek) = pair(0);
        // One more than the cap, so the loop must stop on its own rather than
        // on the socket running dry.
        for i in 0..(MAX_UNRELATED_FRAMES as u32 + 1) {
            trk.write_all(&frame::encode(&ek, op::GROUP_LIST, b"", 0xdead_0000 + i, 0))
                .expect("write");
        }
        match read_groups(&mut c) {
            Err(TrackerError::NoReply { skipped }) => {
                assert_eq!(skipped, MAX_UNRELATED_FRAMES)
            }
            other => panic!("expected NoReply, got {other:?}"),
        }
    }

    #[test]
    fn the_request_helpers_report_the_reference_they_used() {
        let (mut c, _trk, _ek) = pair(0x0c75_bd80);
        // send_message pre-increments, so the first frame goes out as ...81 -
        // which is the number §7.9a saw the vendor client use.
        assert_eq!(request_groups(&mut c).expect("sent"), 0x0c75_bd81);
        assert_eq!(request_servers(&mut c, "Chat").expect("sent"), 0x0c75_bd82);
        assert_eq!(request_servers(&mut c, "General").expect("sent"), 0x0c75_bd83);
    }

    #[test]
    fn the_port_and_the_catalog_agree_with_the_python() {
        assert_eq!(TRACKER_PORT, 10800);
        assert_eq!(messages::type_name(op::GET_GROUP_LIST), Some("Get Tracker Group List"));
        assert_eq!(messages::type_name(op::GROUP_LIST), Some("Tracker Group List"));
        assert_eq!(
            messages::type_name(op::GET_SERVER_LIST),
            Some("Get Tracker Server List")
        );
        assert_eq!(messages::type_name(op::SERVER_LIST), Some("Tracker Server List"));
        assert_eq!(MAX_GROUPS_PER_SERVER, 6);
    }
}
