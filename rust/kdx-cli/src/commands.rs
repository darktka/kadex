//! What each `kdx` subcommand does (§6, §7).
//!
//! Everything here writes **records** to stdout: one per line, fields
//! separated by tabs, no headers and no box drawing, so that `kdx users >
//! file` holds users and nothing else. Anything addressed to a person — what
//! is being dialled, which column is which, how a wait ended — goes to stderr
//! and is silenced by `--quiet`. A warning about a *desync* is not a note and
//! is never silenced: it says the records above it may be wrong.
//!
//! Two rules follow from that split and are worth stating because they are
//! easy to undo:
//!
//! * **Every field is escaped.** Chat text is a tail string (§6.5) and a news
//!   body is a `u16be`-counted one (§7.2); both routinely contain newlines,
//!   and one unescaped newline turns one record into two. [`field`] is the
//!   only way text reaches stdout.
//! * **Every command has a deadline.** A read is given what is left of the
//!   command's budget and no more, so nothing here can wait forever on a
//!   server that has stopped talking. This is a tool for scripts.
//!
//! Sequencing: `Session::open` logs in and *then* sends 100 Set Identity,
//! because protocol.md §7.1 is `CONFIRMED` that a real server sends 105 Server
//! Info only after it has seen one — a client that logs in and waits gets 101
//! and nothing else, never learns the transfer key, and can never download.
//! Verified again here against the vendor's 2004 server: nothing at all
//! arrives until the 100 goes out, and 101 then 105 follow together.
//!
//! Replies are matched on the frame reference (§4: "a reply echoes the
//! request's"), not on the opcode alone. The vendor server does echo it — a
//! 400/605/607 numbered `c0305b1b/1c/1d` came back as 401/606/608 carrying
//! those same numbers — and matching on it is what keeps a late reply to an
//! earlier request from being read as the answer to this one. `impl/kdx`
//! dispatches on opcode only, so this is the port following the specification
//! rather than porting the Python's behaviour. The one measured exception is
//! 613 News Message Posted, which the vendor server numbers from its own
//! counter rather than ours; see [`news_post`].

use std::collections::HashMap;
use std::fs::File;
use std::io::{BufWriter, ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use kdx_net::conn::{self, Conn, ConnError};
use kdx_net::files;
use kdx_net::messages::{self, op};
use kdx_net::news;
use kdx_net::tracker;
use kdx_proto::frame::Header;

// --- the context main.rs hands over ----------------------------------------

/// Everything the commands need from the command line.
pub struct Ctx {
    pub host: String,
    pub port: u16,
    pub login: String,
    pub password: String,
    pub name: String,
    pub quiet: bool,
}

// --- budgets ---------------------------------------------------------------

/// How long to wait for a push the server owes us after 100 Set Identity —
/// 101 and 105 (§7.1). Both arrive in the same burst on a healthy server;
/// this is the ceiling, not the expected wait.
const PUSH_WAIT: Duration = Duration::from_secs(5);

/// How long to wait for the reply to a request we sent.
const REPLY_WAIT: Duration = Duration::from_secs(15);

/// How long `watch` and `chat` stream when no duration is given. Finite on
/// purpose: a command that hangs forever is unusable in a script.
const DEFAULT_STREAM_SECS: u64 = 30;

/// The ceiling on a streaming duration. `Instant + Duration` **panics** on
/// overflow, and the number comes from the command line, so it is clamped
/// rather than trusted: 30 days is past any plausible use and far below the
/// overflow.
const MAX_STREAM_SECS: u64 = 30 * 24 * 60 * 60;

/// How often `files get` reports progress to stderr.
const PROGRESS_EVERY: Duration = Duration::from_millis(500);

/// The floor on a socket timeout. Zero means *non-blocking* to a socket and
/// is refused by `Conn::set_read_timeout`, so a budget down to its last
/// microsecond still asks for a millisecond.
const MIN_TIMEOUT: Duration = Duration::from_millis(1);

/// A note for a person, on stderr, unless `--quiet`.
macro_rules! note {
    ($ctx:expr, $($arg:tt)*) => {
        if !$ctx.quiet {
            eprintln!($($arg)*);
        }
    };
}

// --- stdout ----------------------------------------------------------------

/// Why a command stopped.
///
/// `Closed` is `kdx watch | head -5`: the reader went away, which is not a
/// failure and must not be reported as one. `println!` *panics* on a broken
/// pipe, which is why nothing here uses it.
enum Out {
    Closed,
    Failed(String),
}

impl From<String> for Out {
    fn from(m: String) -> Self {
        Out::Failed(m)
    }
}

/// One record on stdout.
fn out(line: &str) -> Result<(), Out> {
    let mut sink = std::io::stdout().lock();
    match writeln!(sink, "{line}") {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == ErrorKind::BrokenPipe => Err(Out::Closed),
        Err(e) => Err(Out::Failed(format!("cannot write to stdout: {e}"))),
    }
}

/// Turn an inner result into the one main.rs expects, swallowing a closed
/// pipe.
fn run(r: Result<(), Out>) -> Result<(), String> {
    match r {
        Ok(()) | Err(Out::Closed) => Ok(()),
        Err(Out::Failed(m)) => Err(m),
    }
}

/// One field of a tab-separated line, with everything that would break the
/// line format escaped.
///
/// The backslash is escaped too, so the transformation is reversible: without
/// that a name containing a literal `\n` and one containing a newline would
/// arrive at the script identically.
fn field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

// --- time ------------------------------------------------------------------

/// `YYYY-MM-DDTHH:MM:SSZ`, with milliseconds when asked.
///
/// Hand-rolled because there is no dependency to do it (`rust/README.md`) and
/// because a bare epoch number is not something a script should have to turn
/// back into a date. UTC only: the wire carries UTC (§6.3) and a local
/// timezone would make two runs of the same command disagree.
fn iso(unix_ms: i64, with_ms: bool) -> String {
    let secs = unix_ms.div_euclid(1000);
    let ms = unix_ms.rem_euclid(1000);
    let days = secs.div_euclid(86_400);
    let sod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (sod / 3600, (sod / 60) % 60, sod % 60);
    if with_ms {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}.{ms:03}Z")
    } else {
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
    }
}

/// Days since 1970-01-01 to a proleptic Gregorian date.
///
/// Howard Hinnant's `civil_from_days`, published with the derivation; it is a
/// constant of the calendar the way a CRC polynomial is a constant. All the
/// division is euclidean so that a date before 1970 — a zeroed or hostile
/// timestamp — comes out as a date rather than as nonsense.
fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// A wire timestamp (§6.3: milliseconds since 1900) as a date, or `-` for the
/// protocol's "no timestamp" and for anything that cannot be one.
fn when(kdx_ms: u64) -> String {
    match messages::kdx_to_unix_ms(kdx_ms) {
        Some(ms) => iso(ms, false),
        None => "-".to_string(),
    }
}

/// Now, for the leading column of a streamed line.
fn stamp() -> String {
    let ms = match SystemTime::now().duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        // A clock set before 1970. Not a reason to fail; it is a label.
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    };
    iso(ms, true)
}

/// A streaming duration: the caller's, or the default, clamped so the deadline
/// arithmetic cannot overflow.
fn window(ctx: &Ctx, seconds: Option<u64>) -> Duration {
    let asked = seconds.unwrap_or(DEFAULT_STREAM_SECS);
    if asked > MAX_STREAM_SECS {
        note!(
            ctx,
            "note: {asked}s is longer than the {MAX_STREAM_SECS}s ceiling; using that"
        );
    }
    Duration::from_secs(asked.min(MAX_STREAM_SECS))
}

// --- the session -----------------------------------------------------------

/// One inbound frame, or `None` when the deadline arrived first.
type Next = Result<Option<(Header, Vec<u8>)>, String>;

/// A logged-in control connection and what has been learnt over it.
struct Session {
    conn: Conn,
    /// user id -> display name, from every 101, 102 and 103 that goes past
    /// (§6.1). A chat line carries a sender id and nothing else (§6.5), so
    /// without this table `chat` can only print numbers.
    names: HashMap<u32, String>,
    /// How many users the last 101 listed.
    listed: Option<usize>,
}

impl Session {
    /// Log in (§4) and announce ourselves (§6.1).
    fn open(ctx: &Ctx) -> Result<Session, String> {
        // The password is *bytes*: the key is `SHA1` of exactly these bytes
        // (§4.4), so the encoding chosen here is invisible until the server
        // answers with its blanket refusal. latin-1 is what `impl/kdx`
        // encodes with and byte-parity with it is the rule of this port; every
        // password ever tested against a vendor server is ASCII, where latin-1
        // and §2's UTF-8 agree.
        let password =
            conn::latin1(&ctx.password).map_err(|e| format!("cannot use this password: {e}"))?;
        note!(
            ctx,
            "connecting to {}:{} as {}",
            ctx.host,
            ctx.port,
            if ctx.login.is_empty() {
                // No login at all is the tracker/DCC shape (§7.9a, §8); saying
                // "as " with nothing after it reads like a bug.
                "no account"
            } else {
                ctx.login.as_str()
            }
        );
        let mut conn = Conn::connect_login(&ctx.host, ctx.port, &ctx.login, &password)
            .map_err(|e| format!("cannot log in to {}:{}: {e}", ctx.host, ctx.port))?;
        // A name is what other people see; the login is the fallback because
        // an empty 100 makes this client invisible in everyone's user list.
        let ident = if ctx.name.is_empty() {
            ctx.login.as_str()
        } else {
            ctx.name.as_str()
        };
        // dcc_port 0 leaves the template's default in place rather than
        // advertising "no listener"; the vendor client claims 10600 whether or
        // not it has opened one (§6.1), and this client never opens one.
        let ident_frame = messages::build_set_identity(ident, None, None, None, 0);
        conn.send_message(op::SET_IDENTITY, &ident_frame)
            .map_err(|e| format!("cannot send 100 Set Identity: {e}"))?;
        Ok(Session {
            conn,
            names: HashMap::new(),
            listed: None,
        })
    }

    /// Read one frame, giving the socket what is left of the budget.
    ///
    /// `Ok(None)` is the deadline, not a failure. A timeout that arrives
    /// *part way through* a frame is `ConnError::Desynchronised` and is a
    /// failure: the stream has no findable boundary left.
    fn next(&mut self, deadline: Instant) -> Next {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(None);
        }
        self.conn
            .set_read_timeout(Some(left.max(MIN_TIMEOUT)))
            .map_err(|e| format!("cannot set a read timeout: {e}"))?;
        match self.conn.read_frame() {
            Ok((hdr, payload)) => {
                self.learn(hdr.msgtype, &payload);
                Ok(Some((hdr, payload)))
            }
            // Both spellings: a `SO_RCVTIMEO` expiry is `WouldBlock` on Unix
            // and `TimedOut` on Windows.
            Err(ConnError::Io(ref e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("{e}")),
        }
    }

    /// Keep the id -> name table current from whatever goes past.
    fn learn(&mut self, msgtype: u32, payload: &[u8]) {
        match msgtype {
            op::USER_LIST => {
                let list = messages::parse_user_list(payload);
                self.listed = Some(list.users.len());
                for u in list.users {
                    self.names.insert(u.user_id, u.name);
                }
            }
            op::USER_CHANGED | op::USER_JOINED => {
                if let Some((u, _)) = messages::parse_user_record(payload, 0) {
                    self.names.insert(u.user_id, u.name);
                }
            }
            // A departure deliberately does *not* forget the name: the frame
            // that says someone left is printed after the removal, and it
            // should still be able to name them.
            _ => {}
        }
    }

    /// Send a request and return the reference its reply will echo (§4).
    fn send(&mut self, msgtype: u32, payload: &[u8]) -> Result<u32, String> {
        self.conn
            .send_message(msgtype, payload)
            .map_err(|e| format!("cannot send {} ({msgtype}): {e}", named(msgtype)))?;
        // `send_message` pre-increments, so the number it just used is `seq()`.
        Ok(self.conn.seq())
    }

    /// Read until the frame we are waiting for arrives, or the deadline does.
    ///
    /// `reference` is `Some` for a reply and `None` for a push, which answers
    /// nothing and so echoes nothing. A type-1 frame answering our reference
    /// ends the wait — but only if it carries a real failure: `0/0` is the
    /// acknowledgement *every* request receives (§7.10), and reading the
    /// ever-present ack as an error is a mistake this tree has made before.
    fn wait_for(
        &mut self,
        want: u32,
        reference: Option<u32>,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, String> {
        while let Some((hdr, payload)) = self.next(deadline)? {
            if hdr.msgtype == want && reference.map_or(true, |r| hdr.field0 == r) {
                return Ok(Some(payload));
            }
            if hdr.msgtype == op::ERROR && reference.is_some_and(|r| hdr.field0 == r) {
                if let Some(err) = messages::parse_error(&payload) {
                    if err.failed() {
                        return Err(format!("the server refused the request: {err}"));
                    }
                }
            }
        }
        Ok(None)
    }

    /// [`Session::wait_for`], with the timeout turned into the error message
    /// it deserves.
    fn expect(
        &mut self,
        want: u32,
        reference: Option<u32>,
        deadline: Instant,
        secs: u64,
    ) -> Result<Vec<u8>, String> {
        match self.wait_for(want, reference, deadline)? {
            Some(p) => Ok(p),
            None => Err(format!(
                "no {} ({want}) arrived within {secs}s",
                named(want)
            )),
        }
    }

    /// Shut the socket down. A socket that is already gone is not a failure at
    /// close time, which is why the Python wraps both halves in "ignore it".
    fn close(self) {
        let _ = self.conn.shutdown();
    }
}

/// A message type's §1 catalog name, or `type N` for one the table does not
/// hold. Type 1 is deliberately not in that table (§7.10).
fn named(msgtype: u32) -> String {
    match messages::type_name(msgtype) {
        Some(n) => n.to_string(),
        None if msgtype == op::ERROR => "Error/Ack".to_string(),
        None => format!("type {msgtype}"),
    }
}

/// Report a parser's disagreement with the wire. Never silenced: it says the
/// records around it may be wrong.
fn desync(what: &str, why: &Option<String>) {
    if let Some(d) = why {
        eprintln!("warning: {what} did not add up: {d}");
    }
}

// --- users -----------------------------------------------------------------

/// Connect, wait for the 101 the server pushes after 100, print it, hang up.
pub fn users(ctx: &Ctx) -> Result<(), String> {
    run(do_users(ctx))
}

fn do_users(ctx: &Ctx) -> Result<(), Out> {
    let mut s = Session::open(ctx)?;
    let deadline = Instant::now() + PUSH_WAIT;
    let payload = s.expect(op::USER_LIST, None, deadline, PUSH_WAIT.as_secs())?;
    let list = messages::parse_user_list(&payload);
    desync("the user list", &list.desync);
    note!(
        ctx,
        "{} user(s); columns: id, name, status, extra, dcc_port, foreground, background",
        list.users.len()
    );
    for u in &list.users {
        out(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            u.user_id,
            field(&u.name),
            field(&u.status),
            field(&u.extra),
            u.dcc_port,
            messages::rgb_to_hex(u.foreground),
            messages::rgb_to_hex(u.background),
        ))?;
    }
    s.close();
    Ok(())
}

// --- info ------------------------------------------------------------------

/// Connect, wait for the 105, print it as `key<TAB>value` records, hang up.
pub fn info(ctx: &Ctx) -> Result<(), String> {
    run(do_info(ctx))
}

fn do_info(ctx: &Ctx) -> Result<(), Out> {
    let mut s = Session::open(ctx)?;
    let deadline = Instant::now() + PUSH_WAIT;
    // 101 arrives first on the vendor server, so the user count is usually
    // already known by the time the 105 lands; it is reported only if it is.
    let payload = s.expect(op::SERVER_INFO, None, deadline, PUSH_WAIT.as_secs())?;
    let Some(si) = messages::parse_server_info(&payload) else {
        return Err(Out::Failed(format!(
            "the 105 Server Info is {} bytes and does not hold the 0x4c-byte header and the \
             three strings it declares (§6.2)",
            payload.len()
        )));
    };
    note!(ctx, "columns: field, value");
    let mut rows = vec![
        ("address".to_string(), format!("{}:{}", ctx.host, ctx.port)),
        ("name".to_string(), field(&si.name)),
        ("description".to_string(), field(&si.description)),
        ("hostname".to_string(), field(&si.hostname)),
        // 0x0654 is 1620 decimal, which is the "1.620" the vendor's own
        // About window shows (§6.2). The raw word is printed too, because a
        // server that is not 1.620 is the interesting case.
        (
            "version".to_string(),
            format!("{}.{:03}", si.version / 1000, si.version % 1000),
        ),
        ("version_word".to_string(), format!("0x{:04x}", si.version)),
        ("user_id".to_string(), si.user_id.to_string()),
    ];
    if let Some(n) = s.listed {
        rows.push(("users".to_string(), n.to_string()));
    }
    for (k, v) in &rows {
        out(&format!("{k}\t{v}"))?;
    }
    s.close();
    Ok(())
}

// --- watch -----------------------------------------------------------------

/// Stream every frame as it arrives: time, type, name, length, summary.
pub fn watch(ctx: &Ctx, seconds: Option<u64>) -> Result<(), String> {
    run(do_watch(ctx, seconds))
}

fn do_watch(ctx: &Ctx, seconds: Option<u64>) -> Result<(), Out> {
    let span = window(ctx, seconds);
    let mut s = Session::open(ctx)?;
    note!(
        ctx,
        "watching for {}s; columns: time, type, name, length, summary",
        span.as_secs()
    );
    note!(
        ctx,
        "logged in and sent 100 Set Identity, which is what makes 101 and 105 arrive (§7.1); \
         no chat has been joined, so no 208 will show here"
    );
    let deadline = Instant::now() + span;
    let mut seen = 0usize;
    while let Some((hdr, payload)) = s.next(deadline)? {
        seen += 1;
        let name = messages::type_name(hdr.msgtype).unwrap_or(match hdr.msgtype {
            // §7.10's ack/error is not in the vendor's type table, and the
            // error path must not depend on that lookup.
            op::ERROR => "Error/Ack",
            _ => "?",
        });
        out(&format!(
            "{}\t{}\t{}\t{}\t{}",
            stamp(),
            hdr.msgtype,
            name,
            hdr.length,
            field(&summarise(&s.names, hdr.msgtype, &payload)),
        ))?;
    }
    note!(ctx, "{seen} frame(s) in {}s", span.as_secs());
    s.close();
    Ok(())
}

/// A one-line summary of a payload, for the last column of `watch`.
///
/// Anything not decoded here falls back to [`preview`] rather than to nothing:
/// an unknown type is exactly the case this tool exists for, and its printable
/// runs are usually enough to recognise what it is.
fn summarise(names: &HashMap<u32, String>, msgtype: u32, payload: &[u8]) -> String {
    let who = |id: u32| match names.get(&id) {
        Some(n) => format!("{id} ({n})"),
        None => id.to_string(),
    };
    match msgtype {
        op::ERROR => match messages::parse_error(payload) {
            Some(e) => format!("{e}"),
            None => format!("a malformed type-1: {}", preview(payload)),
        },
        op::SET_IDENTITY | op::USER_CHANGED | op::USER_JOINED => {
            match messages::parse_user_record(payload, 0) {
                Some((u, _)) => format!(
                    "user {} name={:?} status={:?} dcc={}",
                    u.user_id, u.name, u.status, u.dcc_port
                ),
                None => format!("an unreadable user record: {}", preview(payload)),
            }
        }
        op::USER_LIST => {
            let list = messages::parse_user_list(payload);
            let who: Vec<String> = list
                .users
                .iter()
                .map(|u| format!("{} ({})", u.name, u.user_id))
                .collect();
            let mut line = format!("{} user(s): {}", list.users.len(), who.join(", "));
            if let Some(d) = list.desync {
                line.push_str(&format!(" [desync: {d}]"));
            }
            line
        }
        op::USER_DEPARTED => match messages::parse_user_departed(payload) {
            Some(d) => format!("user {} left (flags 0x{:08x})", who(d.user_id), d.flags),
            None => format!("an unreadable 104: {}", preview(payload)),
        },
        op::SERVER_INFO => match messages::parse_server_info(payload) {
            Some(si) => format!(
                "{:?} version {}.{:03}, our user id is {}, transfer key received",
                si.name,
                si.version / 1000,
                si.version % 1000,
                si.user_id
            ),
            None => format!("a short 105: {}", preview(payload)),
        },
        op::SERVER_GREETING => format!("{:?}", messages::text(payload)),
        op::CHAT_WINDOW_INFO => match messages::parse_chat_window_info(payload) {
            Some(c) => format!(
                "chat {} {:?}, {} member(s), {}",
                c.chat_id,
                c.name,
                c.members.len(),
                when(c.timestamp)
            ),
            None => format!("an unreadable 203: {}", preview(payload)),
        },
        op::CHAT_USER_JOINED | op::CHAT_USER_DEPARTED => match messages::parse_chat_user(payload) {
            Some(c) => format!("chat {} user {}", c.chat_id, who(c.user_id)),
            None => format!("an unreadable 205/206: {}", preview(payload)),
        },
        op::SEND_CHAT_TEXT | op::RECV_CHAT_TEXT => match messages::parse_chat_text(payload) {
            Some(c) => format!("chat {} from {}: {:?}", c.chat_id, who(c.sender_id), c.text),
            None => format!("an unreadable 207/208: {}", preview(payload)),
        },
        files::op::FILE_LIST => {
            let list = files::parse_file_list(payload);
            let names: Vec<String> = list
                .items
                .iter()
                .take(8)
                .map(|i| {
                    if i.is_folder() {
                        format!("{}/", i.name)
                    } else {
                        i.name.clone()
                    }
                })
                .collect();
            let mut line = format!("{} item(s): {}", list.items.len(), names.join(", "));
            if list.items.len() > 8 {
                line.push_str(", ...");
            }
            if let Some(d) = list.desync {
                line.push_str(&format!(" [desync: {d}]"));
            }
            line
        }
        files::op::FILE_INFO => match files::parse_file_info(payload) {
            Some(i) => format!("{:?} {} bytes, {}", i.name, i.size, when(i.modified)),
            None => format!("an unreadable 410: {}", preview(payload)),
        },
        files::op::DOWNLOAD_R => match files::parse_download_reply(payload) {
            Some(r) => format!("{:?} {} bytes, {:?}", r.name, r.size, r.mime),
            None => format!("an unreadable 413: {}", preview(payload)),
        },
        news::op::NEWSGROUP_LIST => {
            let list = news::parse_newsgroup_list(payload);
            let names: Vec<String> = list
                .groups
                .iter()
                .map(|g| format!("{} ({} msg)", g.name, g.messages))
                .collect();
            let mut line = format!("{} group(s): {}", list.groups.len(), names.join(", "));
            if let Some(d) = list.desync {
                line.push_str(&format!(" [desync: {d}]"));
            }
            line
        }
        // 608 and 610 do **not** share a parser, and this arm used to give
        // them one. A 608 is a 0x10 header then N records; a 610 is a single
        // bare record with no header at all (§7.6). Fed a real 610, the list
        // parser reads the record's timestamp as the header — the high word
        // becomes the group and the message id becomes the count — and then
        // starts walking records 0x10 bytes into the first one. The Python's
        // equivalent parser, handed the vendor's own 76-byte 610 for group 4
        // message 2, reported a count of 2 and a message id of 168103680 with
        // an empty title and body (`captures/rust5/py610-vendor.txt`): not a
        // failure, a plausible-looking lie. That is why the two are split here
        // even though the wrong version compiled and printed something.
        news::op::NEWS_MESSAGES => {
            let msgs = news::parse_news_messages(payload);
            let titles: Vec<String> = msgs
                .messages
                .iter()
                .take(5)
                .map(|m| format!("#{} {:?}", m.id, m.title))
                .collect();
            let mut line = format!(
                "group {}, {} message(s): {}",
                msgs.group_id,
                msgs.messages.len(),
                titles.join(", ")
            );
            if msgs.messages.len() > 5 {
                line.push_str(", ...");
            }
            if let Some(d) = msgs.desync {
                line.push_str(&format!(" [desync: {d}]"));
            }
            line
        }
        // The 610 carries the group id at record +0x08, so a summary can name
        // the group even though the frame has no header to read it from.
        news::op::NEWS_MESSAGE => match news::parse_news_message(payload) {
            Some(m) => format!("group {} message #{} {:?}", m.group_id, m.id, m.title),
            None => format!("an unreadable 610: {}", preview(payload)),
        },
        news::op::NEWS_MESSAGE_POSTED => match news::parse_news_posted(payload) {
            Some(g) => format!("posted into group {g}"),
            None => format!("an unreadable 613: {}", preview(payload)),
        },
        news::op::NEWS_MESSAGE_DELETED => match news::parse_news_deleted(payload) {
            Some((g, m)) => format!("group {g} message {m} deleted"),
            None => format!("an unreadable 614: {}", preview(payload)),
        },
        _ if payload.is_empty() => String::new(),
        _ => preview(payload),
    }
}

/// The fallback summary: the printable runs of a payload, then its first bytes
/// in hex if it has none.
///
/// This is what `impl/chat_probe.py` prints while probing an unknown message,
/// and it is what makes a type nothing decodes still worth a line.
fn preview(payload: &[u8]) -> String {
    const MIN_RUN: usize = 4;
    let mut runs: Vec<String> = Vec::new();
    let mut cur = String::new();
    for &b in payload {
        if (0x20..0x7f).contains(&b) {
            cur.push(b as char);
        } else if cur.len() >= MIN_RUN {
            runs.push(std::mem::take(&mut cur));
        } else {
            cur.clear();
        }
    }
    if cur.len() >= MIN_RUN {
        runs.push(cur);
    }
    if runs.is_empty() {
        let n = payload.len().min(24);
        let hex: String = payload[..n].iter().map(|b| format!("{b:02x}")).collect();
        if payload.len() > n {
            format!("{hex}...")
        } else {
            hex
        }
    } else {
        let more = runs.len() > 6;
        runs.truncate(6);
        let mut line = runs.join(" | ");
        if more {
            line.push_str(" | ...");
        }
        line
    }
}

// --- chat ------------------------------------------------------------------

/// Join the public room (§6.4), optionally say one thing, then stream it.
pub fn chat(ctx: &Ctx, say: Option<&str>, seconds: Option<u64>) -> Result<(), String> {
    run(do_chat(ctx, say, seconds))
}

fn do_chat(ctx: &Ctx, say: Option<&str>, seconds: Option<u64>) -> Result<(), Out> {
    let span = window(ctx, seconds);
    let mut s = Session::open(ctx)?;

    // Wait for the 101 before joining, so that the first chat line already has
    // names to print rather than bare ids (§6.5 carries only the sender id).
    let settle = Instant::now() + PUSH_WAIT;
    let _ = s.wait_for(op::USER_LIST, None, settle)?;

    let joined = s.send(
        op::JOIN_CHAT,
        &messages::build_join_chat(messages::PUBLIC_CHAT),
    )?;
    let info = s.wait_for(
        op::CHAT_WINDOW_INFO,
        Some(joined),
        Instant::now() + REPLY_WAIT,
    )?;
    match info.as_deref().and_then(messages::parse_chat_window_info) {
        Some(c) => note!(
            ctx,
            "joined chat {} {:?} with {} member(s)",
            c.chat_id,
            c.name,
            c.members.len()
        ),
        None => note!(
            ctx,
            "no 203 Chat Window Info came back for the join; streaming anyway"
        ),
    }

    if let Some(text) = say {
        s.send(
            op::SEND_CHAT_TEXT,
            &messages::build_chat_text(messages::PUBLIC_CHAT, text),
        )?;
        note!(ctx, "said {text:?}");
    }

    note!(
        ctx,
        "listening for {}s; columns: time, event, user_id, name, text",
        span.as_secs()
    );
    let deadline = Instant::now() + span;
    while let Some((hdr, payload)) = s.next(deadline)? {
        // A 207 is what the *client* sends; a server echoes 208. Both are
        // read, because `impl/kdxsrv` and the vendor server differ on which
        // the sender gets back and neither should be silently dropped.
        let line = match hdr.msgtype {
            op::RECV_CHAT_TEXT | op::SEND_CHAT_TEXT => {
                messages::parse_chat_text(&payload).map(|c| ("say", c.sender_id, c.text))
            }
            op::CHAT_USER_JOINED => {
                messages::parse_chat_user(&payload).map(|c| ("join", c.user_id, String::new()))
            }
            op::CHAT_USER_DEPARTED => {
                messages::parse_chat_user(&payload).map(|c| ("part", c.user_id, String::new()))
            }
            op::USER_DEPARTED => {
                messages::parse_user_departed(&payload).map(|d| ("quit", d.user_id, String::new()))
            }
            _ => None,
        };
        if let Some((event, id, text)) = line {
            let name = s.names.get(&id).cloned().unwrap_or_else(|| "?".to_string());
            out(&format!(
                "{}\t{event}\t{id}\t{}\t{}",
                stamp(),
                field(&name),
                field(&text)
            ))?;
        }
    }
    // Leaving is a courtesy the room sees as a 206; the socket closing would
    // do it too, but only after the server notices.
    let _ = s.send(
        op::LEAVE_CHAT,
        &messages::build_leave_chat(messages::PUBLIC_CHAT),
    );
    s.close();
    Ok(())
}

// --- news ------------------------------------------------------------------

/// 605 -> 606: every newsgroup on the server (§7.2).
pub fn news_list(ctx: &Ctx) -> Result<(), String> {
    run(do_news_list(ctx))
}

fn do_news_list(ctx: &Ctx) -> Result<(), Out> {
    let mut s = Session::open(ctx)?;
    let list = fetch_groups(&mut s)?;
    note!(ctx, "columns: group_id, messages, name, description");
    for g in &list {
        out(&format!(
            "{}\t{}\t{}\t{}",
            g.group_id,
            g.messages,
            field(&g.name),
            field(&g.description)
        ))?;
    }
    s.close();
    Ok(())
}

/// The 606 listing, parsed.
fn fetch_groups(s: &mut Session) -> Result<Vec<news::Newsgroup>, String> {
    let reference = s.send(
        news::op::GET_NEWSGROUP_LIST,
        news::GET_NEWSGROUP_LIST_PAYLOAD,
    )?;
    let payload = s.expect(
        news::op::NEWSGROUP_LIST,
        Some(reference),
        Instant::now() + REPLY_WAIT,
        REPLY_WAIT.as_secs(),
    )?;
    let list = news::parse_newsgroup_list(&payload);
    desync("the newsgroup list", &list.desync);
    Ok(list.groups)
}

/// Turn what the user typed into a group id.
///
/// A name first and a number second: group names are what a person has in
/// front of them, and a server is free to call a group "1". The match is exact
/// first and case-insensitive after, so an exact name always wins.
fn resolve_group(s: &mut Session, group: &str) -> Result<(u32, String), String> {
    let groups = fetch_groups(s)?;
    if let Some(g) = groups.iter().find(|g| g.name == group) {
        return Ok((g.group_id, g.name.clone()));
    }
    if let Some(g) = groups.iter().find(|g| g.name.eq_ignore_ascii_case(group)) {
        return Ok((g.group_id, g.name.clone()));
    }
    if let Ok(id) = group.parse::<u32>() {
        if let Some(g) = groups.iter().find(|g| g.group_id == id) {
            return Ok((g.group_id, g.name.clone()));
        }
    }
    let known: Vec<String> = groups
        .iter()
        .map(|g| format!("{} ({})", g.name, g.group_id))
        .collect();
    Err(format!(
        "no newsgroup called {group:?} on this server; it has {}",
        if known.is_empty() {
            "none".to_string()
        } else {
            known.join(", ")
        }
    ))
}

/// 607 -> 608: every post in one group (§7.2).
pub fn news_read(ctx: &Ctx, group: &str) -> Result<(), String> {
    run(do_news_read(ctx, group))
}

fn do_news_read(ctx: &Ctx, group: &str) -> Result<(), Out> {
    let mut s = Session::open(ctx)?;
    let (id, name) = resolve_group(&mut s, group)?;
    let msgs = fetch_messages(&mut s, id)?;
    note!(
        ctx,
        "{} message(s) in {name:?} ({id}); columns: message_id, posted, from, login, title, body",
        msgs.len()
    );
    for m in &msgs {
        out(&format!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            m.id,
            when(m.timestamp),
            field(&m.from),
            field(&m.login),
            field(&m.title),
            field(&m.body)
        ))?;
    }
    s.close();
    Ok(())
}

/// The 608 for one group, oldest first as the wire has it.
fn fetch_messages(s: &mut Session, group_id: u32) -> Result<Vec<news::NewsMessage>, String> {
    let reference = s.send(
        news::op::GET_NEWS_MESSAGES,
        &news::build_get_news_messages(group_id),
    )?;
    let payload = s.expect(
        news::op::NEWS_MESSAGES,
        Some(reference),
        Instant::now() + REPLY_WAIT,
        REPLY_WAIT.as_secs(),
    )?;
    let msgs = news::parse_news_messages(&payload);
    desync("the message list", &msgs.desync);
    Ok(msgs.messages)
}

/// 611 -> 613, and then 607 again to find out whether it actually landed.
///
/// What stood here was §7.2's claim that a refused post is *"acknowledged with
/// 613 and then silently discarded"*, so that nothing on the wire tells success
/// from refusal. **That claim is disputed and this command no longer relies on
/// it.** `kdx-server`'s `session.rs` records a run in which an ordinary
/// account's 611 into a group whose post mask excluded its class came back as
/// a reply-framed type-1, `0001 0014 0000 0263` — error 20 against the 611 —
/// with the group's count unmoved; protocol.md §7.2 still tags the opposite
/// reading `CONFIRMED`. The two have not been reconciled, and no text artifact
/// for the falsifying run is in `captures/`, so **neither is repeated here as
/// fact**. What is safe to say is that our own server refuses with an error,
/// which this command already surfaces.
///
/// The re-read stays regardless of how that is settled, for a reason that does
/// not depend on it: it is what turns "the server said yes" into the message id
/// the caller can quote. Nothing is pushed to the poster's own 607 view, so
/// without the re-read there is no id to print.
pub fn news_post(ctx: &Ctx, group: &str, title: &str, body: &str) -> Result<(), String> {
    run(do_news_post(ctx, group, title, body))
}

fn do_news_post(ctx: &Ctx, group: &str, title: &str, body: &str) -> Result<(), Out> {
    if title.is_empty() {
        return Err(Out::Failed("a post needs a title".to_string()));
    }
    let mut s = Session::open(ctx)?;
    let (id, name) = resolve_group(&mut s, group)?;

    // What was there before, so that the message found afterwards can be
    // identified as ours rather than as an older post with the same title.
    let before = fetch_messages(&mut s, id)?;
    let highest = before.iter().map(|m| m.id).max().unwrap_or(0);

    // The builders cap the title at 0x80 bytes and the body at 0x4000 (§7.2);
    // a caller that hands over more would have it silently truncated, so it is
    // said here rather than discovered later.
    if title.len() > news::TITLE_MAX {
        note!(
            ctx,
            "note: the title is {} bytes and the server's field holds {}; it will be cut",
            title.len(),
            news::TITLE_MAX
        );
    }
    if body.len() > news::BODY_MAX {
        note!(
            ctx,
            "note: the body is {} bytes and the server's field holds {}; it will be cut",
            body.len(),
            news::BODY_MAX
        );
    }

    s.send(
        news::op::POST_NEWS_MESSAGE,
        &news::build_post_news(id, title, body),
    )?;
    // **The 613 is not matched on the reference, unlike every other reply
    // here.** protocol.md lists it as the response to a 611, and the vendor
    // server numbers it from its own counter instead of echoing ours:
    // measured live, a 611 sent as `74277567` was answered by a 613 carrying
    // `360d122d`, the next number after the server's own 101 and 105 pushes.
    // 401, 606 and 608 all echo. Matching on the reference here waits out the
    // whole budget and then reports a post that in fact landed.
    let acked = s.wait_for(
        news::op::NEWS_MESSAGE_POSTED,
        None,
        Instant::now() + REPLY_WAIT,
    )?;
    if acked.is_none() {
        note!(
            ctx,
            "no 613 News Message Posted came back; checking the group anyway"
        );
    }

    let after = fetch_messages(&mut s, id)?;
    let mine = after
        .iter()
        .filter(|m| m.id > highest && m.title == title)
        .max_by_key(|m| m.id);
    let Some(m) = mine else {
        return Err(Out::Failed(format!(
            "the server acknowledged the post and {name:?} does not hold it. Against our own \
             server a class the group's post mask excludes is refused with a type-1 error and \
             not acknowledged, so this is not that; §7.2 also describes a server that \
             acknowledges and discards, and the two readings are unreconciled. Either way the \
             post is not there"
        )));
    };
    note!(ctx, "columns: group_id, message_id, posted, title");
    out(&format!(
        "{id}\t{}\t{}\t{}",
        m.id,
        when(m.timestamp),
        field(&m.title)
    ))?;
    s.close();
    Ok(())
}

// --- files -----------------------------------------------------------------

/// Split a `/`-separated path into §7.3 components.
///
/// Empty components are dropped, so `/Uploads [UL]/` and `Uploads [UL]` are
/// the same path and the empty string is the server root — which 400 asks for
/// with an **empty payload** and not with a zero-component block.
fn components(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .map(str::to_string)
        .collect()
}

/// 400 -> 401: one folder's contents (§7.3).
pub fn files_ls(ctx: &Ctx, path: &str) -> Result<(), String> {
    run(do_files_ls(ctx, path))
}

fn do_files_ls(ctx: &Ctx, path: &str) -> Result<(), Out> {
    let where_ = components(path);
    let request =
        files::build_get_file_list(&where_).map_err(|e| format!("cannot ask for {path:?}: {e}"))?;
    let mut s = Session::open(ctx)?;
    let reference = s.send(files::op::GET_FILE_LIST, &request)?;
    let payload = s.expect(
        files::op::FILE_LIST,
        Some(reference),
        Instant::now() + REPLY_WAIT,
        REPLY_WAIT.as_secs(),
    )?;
    let list = files::parse_file_list(&payload);
    desync("the file list", &list.desync);
    note!(
        ctx,
        "{} item(s) in {}; columns: kind, size, modified, name, type",
        list.items.len(),
        if where_.is_empty() {
            "the server root".to_string()
        } else {
            format!("{:?}", where_.join("/"))
        }
    );
    for i in &list.items {
        out(&format!(
            "{}\t{}\t{}\t{}\t{}",
            if i.is_folder() { "d" } else { "f" },
            i.size,
            when(i.modified),
            field(&i.name),
            field(&i.type_tag)
        ))?;
    }
    s.close();
    Ok(())
}

/// Fetch a file over the **separate** transfer connection (§7.4).
pub fn files_get(ctx: &Ctx, path: &str, dest: Option<&str>) -> Result<(), String> {
    run(do_files_get(ctx, path, dest))
}

/// A `BufWriter` that says how far it has got, every [`PROGRESS_EVERY`].
///
/// The download loop used to count chunks and print between them. There is no
/// "between them" any more — `Download::stream_to` is one call for the whole
/// file (§7.4: a 414 is never chunked) — so the progress note moves to where
/// the bytes actually pass. Same cadence, same wording, and the byte count is
/// now the one the *sink* has really taken rather than the one the decoder has
/// handed over.
///
/// `quiet` is copied rather than borrowed so this can be handed to `stream_to`
/// as a plain sink; `note!` cannot be used here for the same reason.
struct Progress<W: Write> {
    inner: W,
    done: u64,
    size: u64,
    last: Instant,
    quiet: bool,
}

impl<W: Write> Write for Progress<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.done += n as u64;
        if !self.quiet && self.last.elapsed() >= PROGRESS_EVERY {
            self.last = Instant::now();
            eprintln!("{}/{} bytes", self.done, self.size);
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn do_files_get(ctx: &Ctx, path: &str, dest: Option<&str>) -> Result<(), Out> {
    let where_ = components(path);
    let Some(leaf) = where_.last().cloned() else {
        return Err(Out::Failed(format!(
            "{path:?} names no file; a download needs a path, not the server root"
        )));
    };
    // The destination is built from what the *caller* asked for and never from
    // the name in the 413. A hostile or broken server can answer with any name
    // it likes, and joining that onto a directory is how a downloader writes
    // outside it (§7.3's note about `../../.ssh/authorized_keys` in a
    // listing). This is the client side of the same rule.
    if leaf == ".." {
        return Err(Out::Failed(
            "\"..\" is not a file name this client will write to".to_string(),
        ));
    }
    let target: PathBuf = match dest {
        Some(d) => {
            let p = Path::new(d);
            if p.is_dir() {
                p.join(&leaf)
            } else {
                p.to_path_buf()
            }
        }
        None => PathBuf::from(&leaf),
    };

    // Checked before anything is dialled, the way `files::start_download`
    // builds its path before opening its socket: a missing output directory
    // would otherwise cost a login, a transfer link and a 413 whose answer is
    // then thrown away.
    if let Some(dir) = target.parent() {
        if !dir.as_os_str().is_empty() && !dir.is_dir() {
            return Err(Out::Failed(format!(
                "there is no directory {} to write {} into",
                dir.display(),
                target.display()
            )));
        }
    }

    let mut s = Session::open(ctx)?;
    // A transfer link is keyed by the 32 bytes of the 105 and carries this
    // session's own user id in its opener (§7.4). `Conn` snoops both out of
    // every 105 that goes past, so the wait below is what makes a download
    // possible at all; without it the transfer handshake is refused with the
    // blanket 0x01, which names no cause.
    let deadline = Instant::now() + PUSH_WAIT;
    if s.wait_for(op::SERVER_INFO, None, deadline)?.is_none() {
        return Err(Out::Failed(format!(
            "no 105 Server Info arrived within {}s, so the transfer key and this session's user \
             id are unknown and no transfer link can be opened (§7.4)",
            PUSH_WAIT.as_secs()
        )));
    }
    let Some(key) = s.conn.transfer_master().copied() else {
        return Err(Out::Failed(
            "the 105 carried no transfer key (§7.4)".to_string(),
        ));
    };
    // Never 1-by-default: every transfer ever tested was made by the first
    // session on a fresh server, and any later session sends its own id and is
    // refused in a way that reads exactly like a wrong key.
    let user_id = s
        .conn
        .transfer_user_id()
        .map_err(|e| format!("cannot open a transfer link: {e}"))?;

    note!(
        ctx,
        "opening a transfer link to {}:{} as user {user_id}",
        ctx.host,
        ctx.port
    );
    let mut dl = files::start_download(&ctx.host, ctx.port, &key, user_id, &where_, false)
        .map_err(|e| format!("cannot start the download of {path:?}: {e}"))?;
    note!(
        ctx,
        "{:?} is {} bytes, type {:?}; writing to {}",
        dl.meta.name,
        dl.meta.size,
        dl.meta.mime,
        target.display()
    );

    let file =
        File::create(&target).map_err(|e| format!("cannot create {}: {e}", target.display()))?;
    // Streamed, not accumulated. §7.4 is `CONFIRMED` that a 414 is never
    // chunked, so `Download::next_chunk` — which answers with a `Vec` — hands
    // back the *whole file* in one call, and this loop used to hold a
    // gigabyte to write a gigabyte. `stream_to` moves it in 64 KiB slices:
    // measured on a 1 GiB fetch, 1,075,511,296 bytes of peak RSS became about
    // 1.7 MB, and the same number holds for a 3 GB file, because it no longer
    // depends on the size at all.
    //
    // Every read on this link still carries `TRANSFER_TIMEOUT` in both
    // directions, so a server that stops sending fails the transfer rather
    // than hanging the command; a big file is bounded by progress, not by a
    // wall-clock budget it could legitimately exceed.
    let size = dl.meta.size;
    let mut sink = Progress {
        inner: BufWriter::new(file),
        done: 0,
        size,
        last: Instant::now(),
        quiet: ctx.quiet,
    };
    dl.stream_to(&mut sink)
        .map_err(|e| format!("the transfer failed after {} bytes: {e}", dl.done()))?;
    sink.flush()
        .map_err(|e| format!("cannot write to {}: {e}", target.display()))?;
    drop(sink);

    let done = dl.done();
    let complete = dl.complete();
    let _ = dl.conn.shutdown();
    if !complete {
        return Err(Out::Failed(format!(
            "the server sent {done} of the {} bytes it promised and then stopped; the partial \
             file is at {}. There is no download resume in this protocol (§7.4) - fetch it again",
            dl.meta.size,
            target.display()
        )));
    }
    note!(ctx, "columns: path, bytes, destination");
    out(&format!(
        "{}\t{done}\t{}",
        field(path),
        field(&target.display().to_string())
    ))?;
    s.close();
    Ok(())
}

// --- tracker ---------------------------------------------------------------

/// Ask a **tracker** (§7.9a) for its groups, or for one group's servers.
///
/// A tracker is not a server: it takes the same no-login opener and the same
/// guest key as a DCC peer, which is why the vendor's manual tells you to
/// leave the login and password empty for one. The login and password in
/// [`Ctx`] are therefore unused here, and the port is the tracker's — 10800 by
/// convention, not 10700.
pub fn tracker(ctx: &Ctx, group: Option<&str>) -> Result<(), String> {
    run(do_tracker(ctx, group))
}

fn do_tracker(ctx: &Ctx, group: Option<&str>) -> Result<(), Out> {
    note!(
        ctx,
        "connecting to the tracker at {}:{} (no login: a tracker takes the guest key, §7.9a)",
        ctx.host,
        ctx.port
    );
    if ctx.port == 10700 {
        note!(
            ctx,
            "note: {} is the KDX *server* port; a tracker usually listens on {}",
            ctx.port,
            tracker::TRACKER_PORT
        );
    }
    let mut conn = Conn::connect_tracker(&ctx.host, ctx.port)
        .map_err(|e| format!("cannot reach a tracker at {}:{}: {e}", ctx.host, ctx.port))?;
    // The listing is one frame and a public tracker's can be large, so the
    // read timeout is the reply budget rather than the connection's default.
    conn.set_read_timeout(Some(REPLY_WAIT))
        .map_err(|e| format!("cannot set a read timeout: {e}"))?;

    match group {
        None => {
            let list = tracker::read_groups(&mut conn)
                .map_err(|e| format!("no group list came back from the tracker: {e}"))?;
            desync("the tracker group list", &list.desync);
            note!(
                ctx,
                "{} group(s); columns: name, servers, description",
                list.groups.len()
            );
            for g in &list.groups {
                out(&format!(
                    "{}\t{}\t{}",
                    field(&g.name),
                    g.servers,
                    field(&g.description)
                ))?;
            }
        }
        Some(name) => {
            let list = tracker::read_servers(&mut conn, name)
                .map_err(|e| format!("no server list came back for {name:?}: {e}"))?;
            desync("the tracker server list", &list.desync);
            note!(
                ctx,
                "{} server(s) in {name:?}; columns: name, address, port, users, updated, \
                 description",
                list.servers.len()
            );
            for srv in &list.servers {
                out(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}",
                    field(&srv.name),
                    srv.address,
                    srv.port,
                    srv.users,
                    when(srv.timestamp),
                    field(&srv.description)
                ))?;
            }
        }
    }
    let _ = conn.shutdown();
    Ok(())
}

// --- tests -----------------------------------------------------------------
//
// Only the pure helpers are tested here: everything else in this file is a
// conversation with a server, and the crate has no place to put a fake one.
// What was checked against the vendor's own 2004 binary is written up in the
// commit that added this file.

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_field_never_breaks_the_line_format() {
        assert_eq!(field("plain"), "plain");
        assert_eq!(field("two\nlines"), "two\\nlines");
        assert_eq!(field("a\tb"), "a\\tb");
        assert_eq!(field("back\\slash"), "back\\\\slash");
        assert_eq!(field("bell\u{7}"), "bell\\x07");
        // Text above ASCII is left alone: §2 is CONFIRMED that KDX strings are
        // UTF-8 and a terminal reads them.
        assert_eq!(field("caf\u{e9}"), "caf\u{e9}");
    }

    #[test]
    fn dates_come_out_as_dates() {
        // 1970-01-01T00:00:00Z, and one second before it.
        assert_eq!(iso(0, false), "1970-01-01T00:00:00Z");
        assert_eq!(iso(-1000, false), "1969-12-31T23:59:59Z");
        assert_eq!(iso(1_755_000_000_123, true), "2025-08-12T12:00:00.123Z");
        // A KDX timestamp of 0 is the protocol's "no timestamp" (§6.3).
        assert_eq!(when(0), "-");
        // 2026-08-21T00:00:00Z as milliseconds since 1900.
        let kdx = messages::unix_ms_to_kdx(1_787_270_400_000);
        assert_eq!(when(kdx), "2026-08-21T00:00:00Z");
    }

    #[test]
    fn a_path_splits_the_way_a_server_expects() {
        assert!(components("").is_empty());
        assert!(components("/").is_empty());
        assert_eq!(components("Uploads [UL]"), vec!["Uploads [UL]"]);
        assert_eq!(
            components("/Uploads [UL]/hello.txt"),
            vec!["Uploads [UL]", "hello.txt"]
        );
    }

    #[test]
    fn a_preview_says_something_about_any_payload() {
        assert_eq!(preview(b"\x00\x00hello there\x00"), "hello there");
        // Nothing printable: the head, in hex.
        assert_eq!(preview(&[0u8, 1, 2]), "000102");
        assert!(preview(&[0u8; 64]).ends_with("..."));
        assert_eq!(preview(b""), "");
    }

    /// `watch` must read a 610 as one bare record, and must **refuse** the
    /// shape we used to send.
    ///
    /// Both payloads here are transcribed from `captures/rust5/probe610.txt`,
    /// which caught the defect by putting the two servers' answers to the same
    /// 609 side by side:
    ///
    /// * the vendor's 76 bytes — a bare record, timestamp first, the group id
    ///   at record `+0x08`;
    /// * ours, 92 bytes — a 0x10-byte 608 header in front of it, and a literal
    ///   `00000001` at record `+0x08` where the group id belongs. Group 2, so
    ///   the constant and the group are different bytes and the bug is visible.
    ///
    /// This arm used to be `NEWS_MESSAGES | NEWS_MESSAGE`, one parser for both.
    /// Handed the vendor's record it read the timestamp's high word as a group
    /// and the message id as a count, then walked records from the middle of
    /// the first one — and printed something plausible rather than failing,
    /// which is why nothing caught it. The second half of this test is the one
    /// that matters: a round trip against our own old shape passed happily.
    #[test]
    fn a_610_is_one_bare_record_and_the_old_wrapped_shape_is_refused() {
        let names = HashMap::new();
        // Rebuilt field by field from the capture rather than pasted as one
        // hex blob, so that the byte table above cannot quietly disagree with
        // the strings this claims to hold.
        let vendor = {
            let mut r = vec![0u8; 0x20];
            r[0x00..0x08].copy_from_slice(&0x0000_03a2_7be2_9845u64.to_be_bytes());
            r[0x08..0x0c].copy_from_slice(&2u32.to_be_bytes());
            r[0x0c..0x10].copy_from_slice(&6u32.to_be_bytes());
            r[0x18..0x1a].copy_from_slice(&13u16.to_be_bytes());
            r[0x1c] = 8;
            r[0x1d] = 5;
            r[0x1e] = 16;
            r.extend_from_slice(b"probe610");
            r.extend_from_slice(b"admin");
            r.extend_from_slice(b"probe610 subject");
            r.extend_from_slice(b"probe610 body");
            r.resize(76, 0);
            r
        };
        assert_eq!(vendor.len(), 76, "the vendor's 610 is 76 bytes");

        // The group and the message id both come off the record, and neither
        // is 1: a constant would show here.
        assert_eq!(
            summarise(&names, news::op::NEWS_MESSAGE, &vendor),
            "group 2 message #6 \"probe610 subject\""
        );

        // Our old 610: the same record with a 608 header bolted on and the
        // constant 1 at +0x08. As a 610 it must be refused outright.
        let mut wrapped = vec![0u8; 0x10];
        wrapped[0x00..0x04].copy_from_slice(&2u32.to_be_bytes());
        wrapped[0x04..0x08].copy_from_slice(&7u32.to_be_bytes());
        wrapped[0x0c..0x10].copy_from_slice(&1u32.to_be_bytes());
        let mut old_record = vendor.clone();
        old_record[0x08..0x0c].copy_from_slice(&1u32.to_be_bytes());
        wrapped.extend_from_slice(&old_record);
        assert_eq!(wrapped.len(), 92, "our old 610 was 92 bytes");

        let said = summarise(&names, news::op::NEWS_MESSAGE, &wrapped);
        assert!(
            said.starts_with("an unreadable 610"),
            "a 608-shaped payload must not read as a 610; got {said:?}"
        );

        // The 608 arm is untouched and still walks the same bytes as a list.
        let listed = summarise(&names, news::op::NEWS_MESSAGES, &wrapped);
        assert!(
            listed.starts_with("group 2, 1 message(s)"),
            "the 608 arm still reads a header and one record; got {listed:?}"
        );
        assert!(!listed.contains("desync"), "one record must walk cleanly");
    }

    #[test]
    fn a_streaming_window_is_always_finite() {
        let ctx = Ctx {
            host: String::new(),
            port: 0,
            login: String::new(),
            password: String::new(),
            name: String::new(),
            quiet: true,
        };
        assert_eq!(window(&ctx, None).as_secs(), DEFAULT_STREAM_SECS);
        assert_eq!(window(&ctx, Some(5)).as_secs(), 5);
        // `Instant + Duration` panics on overflow and this number comes from
        // the command line.
        assert_eq!(window(&ctx, Some(u64::MAX)).as_secs(), MAX_STREAM_SECS);
        let _ = Instant::now() + window(&ctx, Some(u64::MAX));
    }
}
