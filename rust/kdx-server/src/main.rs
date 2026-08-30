//! `kadexd` — the daemon that ties the KDX server together (protocol.md §3, §4,
//! §6, §7.10).
//!
//! This file owns four things and deliberately nothing else: the command line,
//! the listening socket, the thread each connection runs on, and the log. The
//! protocol lives next door — [`accept`] is the responder half of the §4
//! handshake, [`state`] is everything the server remembers and everything it
//! says, [`session`] is the per-connection message loop and [`files_srv`] is
//! the §7.4 transfer service. Nothing in here parses a payload or builds one.
//!
//! # Why 0.0.0.0 by default
//!
//! The only test that matters for a KDX server is whether the vendor's own
//! 1.620 client can use it, and that client runs as a 32-bit Linux binary
//! inside a container while this daemon runs on the host. The container reaches
//! the host as `host.docker.internal`, which arrives on a real interface and
//! not on loopback — a daemon bound to `127.0.0.1` is invisible to it, and the
//! failure looks like "connection refused" with nothing else to go on. So the
//! default is `0.0.0.0:10700`, and `--listen` narrows it.
//!
//! # Who gets in
//!
//! Three things stand between a socket and a handshake, and all three are here
//! because this is where connections arrive: the §7.10 ban list, a global cap
//! on handshakes in flight ([`GATE`]), and — because a global cap cannot tell
//! sixty-four callers from one caller with sixty-four sockets — a cap per
//! source address ([`PER_IP`]) and a short deadline for a peer that has not
//! sent its first byte ([`FIRST_BYTE_BUDGET`]). Each of those four says at its
//! own definition what it costs an attacker and what it costs a real client.
//!
//! # Shutdown, and the signal that is not handled
//!
//! There is no `SIGINT` handler. Installing one needs `libc` and an `unsafe`
//! block, and this port has neither (`rust/README.md`). Ctrl-C therefore ends
//! the process the way it always did. The *clean* path is a `quit` typed on
//! stdin: it stops the accept loop, closes every live socket so the session
//! threads unwind, flushes the store and returns from `main`. Everything that
//! must survive a restart is in [`state::Snapshot`], and a store that persists
//! is written by the janitor as it goes — so an abrupt death costs at most the
//! last few seconds, and today, with [`state::MemoryStore`], costs everything
//! by design.
//!
//! # Panics
//!
//! Nothing here unwraps a value that came from a socket. The release profile
//! sets `panic = "abort"`, so a panic on one connection thread is not a
//! contained failure — it is the whole daemon, and the no-panic rule is the
//! only thing standing between a hostile length field and a denial of service.
//! Under the default (unwinding) profile a panicking session thread dies alone
//! and the listener carries on, which is what the tests see; do not let that
//! comfort read as isolation in production.

mod accept;
mod aead;
mod files_srv;
mod scrypt;
mod session;
mod sha256;
mod state;
mod store;

/// End-to-end tests for the chat relay: a line this server accepts is a line
/// every member of the room receives. Test-only, and it lives beside `main`
/// rather than inside `session` because it drives the *whole* daemon — the
/// listener, the handshake and the fan-out — through the same entry points
/// `run` uses.
#[cfg(test)]
mod chatflow;

use std::fmt;
use std::io::{self, BufRead, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use accept::{AcceptError, Credentials, Identity, KeyLookup, Opener, OpenerShape, Role, Slot};
use kdx_net::files::{self, FileItem};
use state::{privileges, Account, AccountError, ClassId, ServerConfig, State, UserId};

/// The version this binary reports. `Cargo.toml` is the one place it lives.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// protocol.md §3: 10700/tcp, and the vendor server's own `setport` usage text
/// reads `setport 10700`.
const DEFAULT_LISTEN: &str = "0.0.0.0:10700";

/// It ran and stopped when it was asked to.
const EXIT_OK: u8 = 0;
/// Something the person at the keyboard can fix: a bad flag, a login the
/// protocol cannot carry, a directory that is not there.
const EXIT_USAGE: u8 = 1;
/// The daemon could not start or could not keep running — the port is taken,
/// the share is unreadable, the listener died.
const EXIT_FAIL: u8 = 2;

/// How often the janitor wakes (see [`janitor`]).
const JANITOR_TICK: Duration = Duration::from_secs(5);

/// The slice the janitor and the accept loop sleep in while watching for a
/// stop, so `quit` is felt within a quarter second rather than a tick.
const STOP_POLL: Duration = Duration::from_millis(250);

/// How many consecutive *unrecognised* `accept()` failures end the loop.
///
/// A listener can fail transiently — `EMFILE` when the process is out of
/// descriptors, `ECONNABORTED` when a peer leaves between the SYN and the
/// accept — and treating those as fatal would let one burst of load kill a
/// server that was about to recover. A listener can also fail *permanently*,
/// and a `loop { accept() }` over a broken listener is a hot spin that pins a
/// core and fills a disk with log lines. Backing off and giving up after a run
/// of failures covers both.
const ACCEPT_FAILURES_MAX: u32 = 64;

/// Whether an `accept()` failure is one to sit out rather than count.
///
/// This distinction is the whole safety of [`ACCEPT_FAILURES_MAX`]. Running
/// out of descriptors is not evidence that the listener is broken; it is
/// evidence that the machine is busy, and it is *reachable by any peer* --
/// open sockets and say nothing and the count climbs. Counting it would hand
/// a stranger the decision of when this daemon stops listening. A peer
/// leaving between the SYN and the accept is ordinary, and a signal is not an
/// error at all. Everything else is unexplained, and a run of unexplained
/// failures is the broken listener the cap exists for.
fn accept_failure_is_transient(e: &io::Error) -> bool {
    if matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted | io::ErrorKind::Interrupted
    ) {
        return true;
    }
    // No stable `ErrorKind` names descriptor exhaustion, which is precisely
    // the case that must not be fatal, so it is matched by number. `EMFILE`
    // (this process is at its limit) and `ENFILE` (the system is) carry these
    // values on both platforms this is built for.
    const EMFILE: i32 = 24;
    const ENFILE: i32 = 23;
    matches!(e.raw_os_error(), Some(EMFILE) | Some(ENFILE))
}

/// A cap on handshakes running at once.
///
/// `static` because [`accept::Slot`] borrows its gate and only a `'static`
/// borrow can be moved into the thread whose lifetime the slot is meant to
/// bound. See [`accept::Gate`] for why the cap belongs next to the handshake:
/// that is where a server does unbounded work for someone who has not
/// authenticated.
///
/// **Handshakes, and not live connections.** The slot used to be held for the
/// whole session, which quietly turned a cap on *unauthenticated work* into a
/// cap of 64 on *everything*: [`state::ServerConfig::max_users`] (256) could
/// never be reached, `state::AdmitError::Full` was unreachable code, 64
/// concurrent §7.4 transfer links locked every account out of logging in, and
/// the refusal said "64 handshakes already in flight" when nothing at all was
/// handshaking. [`serve`] now drops the slot the moment `accept` returns, and
/// what bounds *sessions* is the user table — an admission that happens within
/// a few instructions of the handshake, in `session::serve`.
///
/// One thing that leaves unbounded on purpose: a §7.4 transfer link is not a
/// roster entry, so nothing counts it. It is at least authenticated — it is
/// keyed with a live session's transfer key — but a cap on concurrent
/// transfers is a real thing to want, and it belongs where transfers are
/// served rather than here, where it would be the same mistake again.
///
/// **A global count alone is a denial of service**, which is what
/// [`FIRST_BYTE_BUDGET`] and [`PER_IP`] are for: this counter cannot tell 64
/// callers apart from one caller with 64 sockets, and it starts counting
/// before anyone has said anything.
static GATE: accept::Gate = accept::Gate::new(accept::DEFAULT_MAX_IN_FLIGHT);

/// How long a peer has to send its **first byte**, measured from the moment
/// the connection was accepted.
///
/// **This closes a denial of service that cost an attacker nothing.** The
/// [`GATE`] slot is taken before a byte is read and held for the whole
/// handshake, whose only bound was [`accept::HANDSHAKE_DEADLINE`] — 30
/// seconds. Sixty-four sockets that connected and then said *nothing at all*
/// therefore held every slot on the server for half a minute each, and
/// re-dialling kept them held: measured, 64 silent sockets refused 165 of 167
/// login attempts over 45 seconds, at a cost of 64 TCP connections and zero
/// bytes sent. The dribble defence in `accept.rs` does not help, because it
/// bounds a peer that *is* sending; this is the peer that never starts.
///
/// Five seconds, and not the thirty the whole handshake gets, because the
/// opener is the first thing a KDX client writes: it has the 40-odd bytes
/// ready before it calls `connect`, and the TCP handshake that just completed
/// already proves the round trip. Five seconds is two orders of magnitude
/// more than a loaded link needs and still cuts what one silent socket can
/// hold by six times. It is deliberately *not* [`accept::HANDSHAKE_READ_TIMEOUT`]
/// (15 s): that timeout is the Python's, it applies to every read including
/// the ones that follow a challenge across a slow link, and shortening it
/// would change how this server treats a peer that is talking.
const FIRST_BYTE_BUDGET: Duration = Duration::from_secs(5);

/// How many handshakes one **source IP** may have in flight at once.
///
/// The other half of the same denial of service: [`GATE`] is global, so one
/// peer could take all 64 slots. A cap per source makes the attack cost
/// addresses rather than sockets — sixty-four connections from one host now
/// hold twenty-four slots instead of sixty-four, and filling the gate takes
/// three distinct addresses re-dialling every [`FIRST_BYTE_BUDGET`].
///
/// Not one or two, because a handshake is measured in milliseconds and
/// legitimate peers really do overlap: every §7.4 transfer link is its own
/// handshake (§4.1a), and the case this daemon is built for puts a whole
/// container of vendor clients behind **one** address (`host.docker.internal`
/// — see the module header). Concurrent *handshakes* from one host are an
/// unusual burst; concurrent *sessions* are not, and this does not bound
/// sessions.
///
/// # Why it is not eight, and specifically not the same eight
///
/// It was 8, which is also [`files_srv::MAX_TRANSFERS_PER_SESSION`] — the
/// number that file documents as the most transfer links **one session** may
/// hold. Since each of those links is its own handshake, a single client doing
/// exactly what it is permitted to do filled its own address's gate to the
/// brim, and its ninth connection *of any kind* — the control link it is
/// already logged in on, a second client behind the same NAT, one retry — was
/// dropped without a byte being read. Two limits that bound different things
/// had been spelled with the same number by coincidence, and the coincidence
/// was load-bearing.
///
/// It was never observed to bite: 24 simultaneous logins from one address all
/// succeeded, because a handshake lasts milliseconds and eight transfer links
/// are never all *in flight* in the same instant. That is what makes it the
/// shape of fault that waits for a slow disk or a loaded link and then refuses
/// a legitimate client at its documented maximum — which is exactly the day
/// nobody is reading `warning:` lines.
///
/// **Twenty-four**, three times that transfer maximum: room for two clients
/// behind one address each opening a full eight-link burst *and* the control
/// link each of them is logged in on — eighteen — with slack above it. The
/// price is that filling the global gate now takes three flooding addresses
/// instead of eight, and that is worth paying: the attack this number defeats
/// needs it to be well under 64, not down at 8, while the refusal it was
/// causing hit a real client following the documentation.
const MAX_IN_FLIGHT_PER_IP: usize = 24;

// The relation, machine-checked, because the two numbers live in two files and
// the fault they caused together was invisible from either one of them. A
// source must be able to hold every transfer link one of its sessions may open
// *and* the control link that session runs on, or a client at its own
// documented limit locks itself out.
const _: () = assert!(
    MAX_IN_FLIGHT_PER_IP > files_srv::MAX_TRANSFERS_PER_SESSION + 1,
    "MAX_IN_FLIGHT_PER_IP must leave room for one session's transfer links plus its \
     control link, or a client at its documented maximum is refused"
);

// And it must stay a fraction of the global gate, or it stops being a cap on
// anything: at accept::DEFAULT_MAX_IN_FLIGHT one address could hold every slot,
// which is the denial of service it exists to prevent.
const _: () = assert!(
    MAX_IN_FLIGHT_PER_IP * 2 <= accept::DEFAULT_MAX_IN_FLIGHT,
    "MAX_IN_FLIGHT_PER_IP must be well under the global gate, or one address can fill \
     it alone"
);

/// See [`MAX_IN_FLIGHT_PER_IP`].
static PER_IP: PeerGate = PeerGate::new(MAX_IN_FLIGHT_PER_IP);

/// What the per-source cap counts one of.
///
/// An IPv4 address is one host. **An IPv6 address is not**: the smallest block
/// anybody is assigned is a /64, so a peer on IPv6 has 2^64 source addresses
/// and a cap per *address* would be no cap at all. The low 64 bits are dropped
/// and the prefix is counted.
///
/// An IPv4-mapped address (`::ffff:a.b.c.d`, which is how a dual-stack listener
/// reports an IPv4 peer) is unwrapped first, and that is not a nicety: masking
/// it would fold **every** IPv4 client onto `::`, and the whole internet would
/// then share one cap of eight.
fn source_key(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(_) => ip,
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => {
                let mut o = a.octets();
                o[8..].fill(0);
                IpAddr::V6(Ipv6Addr::from(o))
            }
        },
    }
}

/// A cap on handshakes in flight **per source address**.
///
/// A `Vec` and not a map: `HashMap::new` is not `const`, and this has to be a
/// `static` for the same reason [`GATE`] does — a [`PeerSlot`] borrows its gate
/// and only a `'static` borrow can be moved into the session thread whose
/// lifetime bounds it. The table is not a cache and never grows past the live
/// set: a row exists only while it counts at least one handshake and is removed
/// when the count reaches zero, so it is never longer than the number of
/// handshakes in flight — which [`GATE`] caps. That bound is the point: a
/// per-source table that *remembered* every address it had seen would be a
/// second, slower denial of service reached from the same sockets.
struct PeerGate {
    cap: usize,
    live: Mutex<Vec<Source>>,
}

/// One source address with a handshake in flight.
struct Source {
    ip: IpAddr,
    live: usize,
    /// Whether this source has already had a refusal logged. **A refusal must
    /// not cost a disk write per socket**: measured, a 64-socket flood from one
    /// address was refused 37,044 times in fifty seconds, and each refusal was
    /// a line on stderr — which is a log file on any real deployment. That
    /// turns a cheap connection into an I/O amplifier and buries the log the
    /// operator needs. One line per flood is enough to say what is happening,
    /// and the flag goes when the row does, so a source that quietly stops and
    /// comes back is announced again.
    warned: bool,
}

/// What [`PeerGate::enter`] found.
enum Entry<'a> {
    Slot(PeerSlot<'a>),
    /// Over the cap. `first` is true only for the first refusal in this run of
    /// them, which is the one worth a log line — see [`Source::warned`].
    Full { first: bool },
}

impl PeerGate {
    const fn new(cap: usize) -> PeerGate {
        PeerGate {
            cap,
            live: Mutex::new(Vec::new()),
        }
    }

    /// A slot for `ip`, or the refusal.
    fn enter(&self, ip: IpAddr) -> Entry<'_> {
        // Counted per [`source_key`], not per address: over IPv6 one peer owns
        // more addresses than there are sockets in the world.
        let ip = source_key(ip);
        let mut live = self.lock();
        if let Some(row) = live.iter_mut().find(|s| s.ip == ip) {
            if row.live >= self.cap {
                let first = !row.warned;
                row.warned = true;
                return Entry::Full { first };
            }
            row.live = row.live.saturating_add(1);
        } else {
            live.push(Source {
                ip,
                live: 1,
                warned: false,
            });
        }
        Entry::Slot(PeerSlot { gate: self, ip })
    }

    /// The lock, with a poisoned one taken anyway.
    ///
    /// A panic on a session thread must not turn a rate limiter into a total
    /// outage: the guarded value is a counter table, nothing here can leave it
    /// half-updated (every mutation is one statement under the lock), and
    /// `unwrap` on the `Result` would hand a panicking session the power to
    /// stop every future connection. Under the release profile's
    /// `panic = "abort"` this can never be observed at all.
    fn lock(&self) -> MutexGuard<'_, Vec<Source>> {
        self.live.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// How many distinct addresses are handshaking right now — the number the
    /// console's `status` reports, and the one that says whether a busy gate is
    /// a busy server or one host flooding it.
    fn sources(&self) -> usize {
        self.lock().len()
    }

    fn cap(&self) -> usize {
        self.cap
    }
}

/// One in-flight handshake's place in a [`PeerGate`], freed on drop — panic or
/// not, exactly like [`accept::Slot`].
struct PeerSlot<'a> {
    gate: &'a PeerGate,
    ip: IpAddr,
}

impl Drop for PeerSlot<'_> {
    fn drop(&mut self) {
        let mut live = self.gate.lock();
        if let Some(i) = live.iter().position(|s| s.ip == self.ip) {
            if let Some(row) = live.get_mut(i) {
                row.live = row.live.saturating_sub(1);
                if row.live == 0 {
                    // The row goes when it counts nothing, so the table stays
                    // the size of the live set. Order does not matter, so
                    // `swap_remove` and not `remove`.
                    live.swap_remove(i);
                }
            }
        }
    }
}

/// "Say this at most once a minute."
///
/// The same problem [`Source::warned`] solves, for a line that belongs to no
/// one source: with the global gate full, every arriving connection would write
/// one, and arriving connections are what an attacker has an unlimited supply
/// of. A log nobody can read is a log that has failed, and a log file that
/// fills a disk is a second outage.
///
/// A monotonic [`Instant`] and not the wall clock the log is stamped with: a
/// system clock that steps — by NTP, by a container starting with a bad one —
/// would either silence this line for as long as the step or stop throttling it
/// at all, and both of those are the failure it exists to prevent.
/// `Mutex::new` is `const`, which is what lets this be a `static`.
struct Throttle {
    last: Mutex<Option<Instant>>,
    every: Duration,
}

impl Throttle {
    const fn new(every: Duration) -> Throttle {
        Throttle {
            last: Mutex::new(None),
            every,
        }
    }

    /// True at most once per interval, and for exactly one caller: the check
    /// and the update are under one lock, so two threads refused in the same
    /// instant cannot both log. A poisoned lock is taken anyway, for the reason
    /// [`PeerGate::lock`] gives.
    fn ready(&self) -> bool {
        let now = Instant::now();
        let mut last = self.last.lock().unwrap_or_else(|e| e.into_inner());
        match *last {
            // `duration_since` saturates rather than panicking, and `Instant`
            // is monotonic, so this cannot be negative anyway.
            Some(t) if now.duration_since(t) < self.every => false,
            _ => {
                *last = Some(now);
                true
            }
        }
    }
}

/// See [`Throttle`]. A minute, because this line says "the server is at its
/// limit", which is a state and not an event: the first one is the news.
static GATE_FULL_SAID: Throttle = Throttle::new(Duration::from_secs(60));

/// Both halves of a peer's admission to the handshake, so that one `drop`
/// releases what one connection took.
struct Admission {
    _gate: Slot<'static>,
    _per_ip: PeerSlot<'static>,
}

// ===========================================================================
// the command line
// ===========================================================================

/// A parsed command line.
#[derive(Debug)]
struct Args {
    listen: SocketAddr,
    /// The folder to share (§7.3). `None` means no file service at all, which
    /// is what `impl/kdxsrv`'s `Tree(root) if root else None` means too: a
    /// server with nothing to serve answers 400 with an error rather than
    /// pretending to an empty share.
    root: Option<PathBuf>,
    name: String,
    /// The 107 Server Greeting (protocol.md §7.9, §7.10). Empty means none:
    /// `session::serve` pushes a 107 at login only when there is text, and
    /// that is what an unset flag should mean.
    greeting: String,
    /// `--admin LOGIN --admin-password PASSWORD`, both or neither.
    admin: Option<(String, String)>,
    /// `--account LOGIN:PASSWORD:CLASS`, repeatable — the ordinary accounts.
    ///
    /// **For testing what a limited account may do**, which is the one thing
    /// `--admin` cannot help with: the owner is subject to neither the §7.5
    /// account bitmap nor the §7.8 folder ACL, so a server that can only seed
    /// an owner can only ever be tested from the one account every gate lets
    /// through. Six file-write handlers landed with their privilege checks
    /// unexercised for exactly that reason.
    accounts: Vec<SeedAccount>,
    /// `--store PATH`, and the passphrase that unlocks it.
    ///
    /// `None` is [`state::MemoryStore`]: the server forgets accounts, classes,
    /// newsgroups, chats and folder-access items when it stops, which is what
    /// it did before there was a store at all.
    ///
    /// **The passphrase is never an argument.** `ps` shows another user's
    /// command line on every Unix, so it comes from the environment
    /// ([`STORE_PASSPHRASE_ENV`]) or from a file, and `--store` without either
    /// is an error rather than an unencrypted store — there is no such thing
    /// here, and inventing one would be the quiet default everybody ends up
    /// running.
    store: Option<(PathBuf, String)>,
    /// [`state::ServerConfig::max_sessions_per_ip`]. `None` keeps the default.
    max_sessions_per_ip: Option<usize>,
    /// [`state::ServerConfig::max_sessions_per_account`].
    max_sessions_per_account: Option<usize>,
}

/// Where `--store`'s passphrase comes from when `--store-passphrase-file` is
/// not given.
///
/// An environment variable and not an argument: `/proc/<pid>/cmdline` is world
/// readable on Linux and `ps -ef` prints another user's command line on every
/// Unix, so a passphrase on the command line is a passphrase every account on
/// the machine has. The environment is not perfect either — `/proc/<pid>/environ`
/// is readable by the same user and by root — which is why the file form exists
/// beside it and is what a service manager should use.
pub const STORE_PASSPHRASE_ENV: &str = "KDX_STORE_PASSPHRASE";

/// One `--account LOGIN:PASSWORD:CLASS`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SeedAccount {
    login: String,
    password: String,
    /// The class whose bitmap this account gets, as a **template**: the account
    /// carries a snapshot of the class's bits, which is the shape every locally
    /// created account has (`Account::with_class_template`).
    class_id: ClassId,
    /// Extra §7.5 bits set on top of the class, by the names in
    /// `privileges::BITS`.
    ///
    /// **This is what makes a privilege test able to discriminate.** The three
    /// stock classes give only two distinct file-privilege masks between them —
    /// Administrator's everything, and User's and Guest's identical nothing —
    /// so a test built on classes alone can show that five opcodes are gated
    /// but not that each is gated on a *different* bit. Any one of them wired
    /// to any other bit User lacks would pass just the same. One named grant
    /// per account turns that into an exact question: give an account `delete`
    /// and nothing else, and exactly one of the six must open.
    ///
    /// `true` sets the bit, `false` clears it — see [`parse_account`] for why
    /// clearing has to be possible as well.
    grants: Vec<(&'static str, bool)>,
}

/// Read `LOGIN:PASSWORD:CLASS`.
///
/// # Which colon is which
///
/// The login is taken from the **left** and the class from the **right**, so a
/// password may contain colons and the other two may not. That is not a
/// compromise: §7.5's `validate_login` already forbids `:` in a login, and a
/// class is a bare word or a number, so the only field that could ever want one
/// is the password — and a rule that silently mangles a password produces a
/// server nobody can log in to and no message saying why.
///
/// The class is a stock name or a number. The nine "Custom Class N" a real
/// server ships are reachable only by number (§7.5), which is what they are
/// called on the wire anyway.
fn parse_account(spec: &str) -> Result<SeedAccount, String> {
    let bad = |why: &str| {
        Err(format!(
            "--account {spec:?}: {why}. The form is LOGIN:PASSWORD:CLASS, where \
             CLASS is admin, user, guest or a class number 0–{max}; a password \
             may contain colons, a login and a class may not",
            max = privileges::STOCK_CLASS_COUNT - 1
        ))
    };
    let Some((login, rest)) = spec.split_once(':') else {
        return bad("no colon");
    };
    let Some((password, class)) = rest.rsplit_once(':') else {
        return bad("only one colon");
    };
    state::validate_login(login)
        .map_err(|e: AccountError| format!("--account {spec:?}: {e} (3–31 bytes, no NUL, no ':')"))?;
    // An optional `+name,name` after the class: bits to set on top of it.
    let (class, grant_list) = match class.split_once('+') {
        Some((c, g)) => (c, g),
        None => (class, ""),
    };
    let mut grants = Vec::new();
    for want in grant_list.split(',').filter(|g| !g.trim().is_empty()) {
        let want = want.trim().to_ascii_lowercase();
        // A leading `-` clears instead of setting. The stock classes give only
        // two distinct file-privilege masks, and both of the non-administrator
        // ones carry upload and download — so without a way to take a bit AWAY
        // there is no such thing as an account with exactly one file privilege,
        // and "exactly one" is the only shape that can prove two opcodes do not
        // share a gate.
        let (name, set) = match want.strip_prefix('-') {
            Some(rest) => (rest.trim().to_string(), false),
            None => (want, true),
        };
        match privileges::BITS.iter().find(|(n, _, _)| *n == name) {
            Some((n, _, _)) => grants.push((*n, set)),
            None => return bad("unknown privilege after '+'"),
        }
    }
    let class_id = match class.trim().to_ascii_lowercase().as_str() {
        "admin" | "administrator" => privileges::ADMIN_CLASS,
        "user" => privileges::USER_CLASS,
        "guest" => privileges::GUEST_CLASS,
        other => match other.parse::<u8>() {
            Ok(n) if (n as usize) < privileges::STOCK_CLASS_COUNT => n,
            _ => return bad("unknown class"),
        },
    };
    Ok(SeedAccount {
        login: login.to_string(),
        password: password.to_string(),
        class_id,
        grants,
    })
}

/// The three things a command line can ask for.
#[derive(Debug)]
enum Action {
    Run(Box<Args>),
    Help,
    Version,
}

fn main() -> ExitCode {
    // `args_os` would let a non-UTF-8 argument through, but a `--name` ends up
    // in a 105 Server Info and a `--admin` in an opener, both of which are
    // UTF-8 by protocol.md §2. Refusing at the door gives a better message than
    // a lossy conversion, which would silently rename the server.
    let mut args = Vec::new();
    for (i, a) in std::env::args_os().enumerate().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                fail(&format!(
                    "argument {i} is not valid UTF-8 ({}); KDX strings are UTF-8 (protocol.md §2)",
                    bad.to_string_lossy()
                ));
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }

    match parse(&args) {
        Ok(Action::Help) => {
            print!("{USAGE}");
            ExitCode::from(EXIT_OK)
        }
        Ok(Action::Version) => {
            println!("kadexd {VERSION}");
            ExitCode::from(EXIT_OK)
        }
        Ok(Action::Run(a)) => match run(*a) {
            Ok(()) => ExitCode::from(EXIT_OK),
            Err(e) => {
                fail(&e);
                ExitCode::from(EXIT_FAIL)
            }
        },
        Err(e) => {
            fail(&e);
            note("try `kadexd --help`.");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

const USAGE: &str = "\
kadexd — a KDX server (protocol.md)

Usage: kadexd [OPTIONS]

Options:
  --listen ADDR:PORT      where to listen (default 0.0.0.0:10700). A bare port
                          or ':PORT' means every interface; a name is resolved.
  --root DIR              the folder to share over the file subsystem. Without
                          it the server runs with no files at all.
  --name NAME             what the server calls itself in 105 Server Info.
  --greeting TEXT         the 107 Server Greeting: pushed at login and sent
                          again whenever a client asks with a 112.
  --greeting-file PATH    the same greeting, read from a UTF-8 file. One
                          trailing newline is dropped. Not with --greeting.
  --admin LOGIN           seed an owner account with every privilege.
  --admin-password PASS   its password. Required with --admin; pass an empty
                          string to mean an empty password, and read the
                          warning that comes back.
  --admin-password-file PATH
                          the same password, read from a file; one trailing
                          newline is dropped. Not with --admin-password. The
                          form for a service manager or a container secret,
                          which keeps the password out of `ps`.
  --account L:P:CLASS     seed an ordinary account: login, password, and a
                          class (admin, user, guest, or a number 0-11). May be
                          given more than once. The password may contain
                          colons; the login and class may not. This is a class
                          TEMPLATE and never the owner flag, so even
                          ':admin' stays subject to folder access.
                          Add '+priv,priv' after the class to set individual
                          privilege bits on top of it, by the names in §7.5,
                          and '-priv' to clear one -- e.g.
                          --account bob:pw:guest+delete,-upload. For testing
                          exactly which bit gates what.
  --store PATH            keep accounts, classes, newsgroups, chats and
                          folder access in an encrypted file, so a restart
                          finds them where they were left. Without it the
                          server forgets everything when it stops.
  --store-passphrase-file PATH
                          the passphrase that unlocks it, from a file; one
                          trailing newline is dropped. Or set
                          $KDX_STORE_PASSPHRASE. NEVER an argument: `ps` shows
                          another user's command line. There is no
                          unencrypted store -- the file holds every account's
                          master key.
  --max-sessions-per-ip N    how many live sessions one address may hold
                          (default 32; 0 means no limit). Raise it for a site
                          whose users all arrive from one NAT.
  --max-sessions-per-account N
                          how many live sessions one account may hold
                          (default 8; 0 means no limit). The guest class is
                          exempt: it is one name for everybody.
  -h, --help              this text
  -V, --version           the version and nothing else

The default is every interface on purpose: the vendor's 1.620 client runs in a
container and reaches this daemon as host.docker.internal, which is not
loopback. Bind narrower with --listen once that is not the point.

Type 'quit' on stdin to stop cleanly. There is no signal handler — installing
one needs unsafe code, and this port has none — so Ctrl-C is the abrupt path.
Other console commands: status, users, help.
";

/// Split the command line into an [`Action`], or say what is wrong with it.
///
/// Hand-written, like `kdx-cli`'s, because a KDX binary that needs a package
/// manager to build is not the thing being aimed at (`rust/README.md`). Both
/// `--flag value` and `--flag=value` are accepted; an unknown flag is an error
/// rather than something ignored, since a typo'd `--listen` that is skipped
/// silently binds the default and looks like the flag did nothing.
fn parse(args: &[String]) -> Result<Action, String> {
    let mut listen = DEFAULT_LISTEN.to_string();
    let mut root: Option<String> = None;
    let mut name = ServerConfig::default().name;
    let mut greeting: Option<String> = None;
    let mut greeting_file: Option<String> = None;
    let mut admin: Option<String> = None;
    let mut admin_password: Option<String> = None;
    let mut admin_password_file: Option<String> = None;
    let mut accounts: Vec<SeedAccount> = Vec::new();
    let mut max_sessions_per_ip: Option<usize> = None;
    let mut max_sessions_per_account: Option<usize> = None;
    let mut store: Option<String> = None;
    let mut store_passphrase_file: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        // `--flag=value` is split here so every flag below reads the same way.
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
            _ => (arg, None),
        };
        // Consume the next argument as this flag's value. A flag at the end of
        // the line with nothing after it is an error and not an empty string:
        // `--admin-password` alone would otherwise quietly create an account
        // with no password.
        let mut value = |what: &str| -> Result<String, String> {
            if let Some(v) = inline.clone() {
                return Ok(v);
            }
            i += 1;
            args.get(i)
                .cloned()
                .ok_or_else(|| format!("{what} needs a value"))
        };

        // A limit flag. 0 is legal and means "no limit", which is why this
        // cannot just be `parse().unwrap_or(default)`: a typo that silently
        // became a default would be a limit the operator believes is in force.
        fn count(what: &str, v: &str) -> Result<usize, String> {
            v.parse::<usize>()
                .map_err(|_| format!("{what} needs a whole number (0 means no limit), not {v:?}"))
        }

        match flag {
            "-h" | "--help" | "help" => return Ok(Action::Help),
            "-V" | "--version" => return Ok(Action::Version),
            "--listen" => listen = value("--listen")?,
            "--root" => root = Some(value("--root")?),
            "--name" => name = value("--name")?,
            "--greeting" => greeting = Some(value("--greeting")?),
            "--greeting-file" => greeting_file = Some(value("--greeting-file")?),
            "--admin" => admin = Some(value("--admin")?),
            "--admin-password" => admin_password = Some(value("--admin-password")?),
            "--admin-password-file" => {
                admin_password_file = Some(value("--admin-password-file")?)
            }
            "--account" => accounts.push(parse_account(&value("--account")?)?),
            "--store" => store = Some(value("--store")?),
            "--store-passphrase-file" => {
                store_passphrase_file = Some(value("--store-passphrase-file")?)
            }
            "--max-sessions-per-ip" => {
                max_sessions_per_ip = Some(count("--max-sessions-per-ip", &value("--max-sessions-per-ip")?)?)
            }
            "--max-sessions-per-account" => {
                max_sessions_per_account =
                    Some(count("--max-sessions-per-account", &value("--max-sessions-per-account")?)?)
            }
            other => {
                return Err(if other.starts_with('-') {
                    format!("unknown option {other:?}")
                } else {
                    format!("unexpected argument {other:?}; kadexd takes options only")
                })
            }
        }
        i += 1;
    }

    // The admin password may come from a file instead, for the same reason the
    // store passphrase may: a service manager or a container runtime hands a
    // secret over as a file, and an argument is on show in `ps`. Read the way
    // `--store-passphrase-file` is read — one trailing newline dropped, nothing
    // else touched — so the two files are written the same way. One source or
    // none: with both, one of them would silently lose.
    let admin_password = match (admin_password, admin_password_file) {
        (Some(_), Some(_)) => {
            return Err(
                "--admin-password and --admin-password-file both set the same password; pass one"
                    .to_string(),
            )
        }
        (Some(pw), None) => Some(pw),
        (None, Some(p)) => {
            let text = std::fs::read_to_string(&p)
                .map_err(|e| format!("--admin-password-file {p:?}: {e}"))?;
            Some(text.strip_suffix('\n').unwrap_or(&text).to_string())
        }
        (None, None) => None,
    };

    // Both or neither. One without the other is always a mistake, and the two
    // mistakes fail differently: a login with no password would create an
    // account anyone can use, and a password with no login would be silently
    // discarded.
    let admin = match (admin, admin_password) {
        (Some(login), Some(password)) => {
            // §7.5, and `state::validate_login`: a login outside 3..=31 bytes
            // cannot be carried by an opener at all (§4.1a), so an account
            // created with one could never be logged into. Refusing here is the
            // difference between "that name is too long" now and a handshake
            // that fails with nothing to say later.
            state::validate_login(&login).map_err(|e: AccountError| {
                format!("--admin {login:?}: {e} (3–31 bytes, no NUL, no ':')")
            })?;
            Some((login, password))
        }
        (Some(_), None) => {
            return Err("--admin needs --admin-password or --admin-password-file (use \
                        --admin-password '' to mean an empty password)"
                .to_string())
        }
        (None, Some(_)) => return Err("a password was given without --admin".to_string()),
        (None, None) => None,
    };

    // One greeting or none. Accepting both and preferring one would make the
    // other disappear silently, and "the greeting I set is not the one they
    // see" is a fault nobody can diagnose from the outside.
    let greeting = match (greeting, greeting_file) {
        (Some(_), Some(_)) => {
            return Err(
                "--greeting and --greeting-file both set the same text; pass one".to_string(),
            )
        }
        (Some(text), None) => text,
        (None, Some(path)) => read_greeting(Path::new(&path))?,
        (None, None) => String::new(),
    };
    // The 107 is pushed inside the login sequence and its `?` fails the login
    // (`session::serve`), so a greeting too large to send would refuse every
    // account on the server and say nothing about why. A 107 payload is four
    // zero bytes and then the text (`kdx_net::messages::build_greeting`), and
    // the ceiling is the outbound cap every connection is built with.
    let cap = ServerConfig::default().max_payload as usize;
    if greeting.len().saturating_add(4) > cap {
        return Err(format!(
            "the greeting is {} bytes; a 107 Server Greeting here cannot carry more than {}",
            greeting.len(),
            cap.saturating_sub(4)
        ));
    }

    // The environment is read **here** and passed in, so that `resolve_store`
    // is a function of its arguments: a test that set the variable would
    // otherwise race every other test in the process, since the environment is
    // shared and `cargo test` runs threads.
    let store = resolve_store(
        store,
        store_passphrase_file,
        std::env::var(STORE_PASSPHRASE_ENV).ok(),
    )?;

    Ok(Action::Run(Box::new(Args {
        listen: parse_listen(&listen)?,
        root: root.map(PathBuf::from),
        name,
        greeting,
        admin,
        accounts,
        store,
        max_sessions_per_ip,
        max_sessions_per_account,
    })))
}

/// `--store` and where its passphrase comes from.
///
/// Three ways this can be wrong and all three are errors rather than defaults:
/// a store with no passphrase (there is no unencrypted form), a passphrase with
/// no store (silently discarded otherwise, and the operator would believe the
/// server was persistent), and both sources at once (one of them would win and
/// the other would look as though it had not been read).
///
/// The passphrase is **not trimmed of anything but one trailing newline**. A
/// file written with `printf '%s\n' "$PW"` and one written with `printf '%s'`
/// have to mean the same passphrase, and anything more — stripping spaces, say
/// — would make a passphrase that ends in a space unusable and un-diagnosable.
fn resolve_store(
    path: Option<String>,
    passphrase_file: Option<String>,
    from_env: Option<String>,
) -> Result<Option<(PathBuf, String)>, String> {
    let from_file = match passphrase_file {
        Some(p) => {
            let text = std::fs::read_to_string(&p)
                .map_err(|e| format!("--store-passphrase-file {p:?}: {e}"))?;
            Some(text.strip_suffix('\n').unwrap_or(&text).to_string())
        }
        None => None,
    };

    let passphrase = match (from_env, from_file) {
        (Some(_), Some(_)) => {
            return Err(format!(
                "both ${STORE_PASSPHRASE_ENV} and --store-passphrase-file are set; pass one"
            ))
        }
        (Some(v), None) | (None, Some(v)) => Some(v),
        (None, None) => None,
    };

    match (path, passphrase) {
        (Some(p), Some(pw)) => Ok(Some((PathBuf::from(p), pw))),
        (Some(_), None) => Err(format!(
            "--store needs a passphrase: set ${STORE_PASSPHRASE_ENV} or pass --store-passphrase-file PATH. There is no unencrypted store — the file holds every account's master key (§4.4)"
        )),
        (None, Some(_)) => Err(
            "a store passphrase was given without --store, so nothing would be saved; pass --store PATH"
                .to_string(),
        ),
        (None, None) => Ok(None),
    }
}

/// Read a greeting out of a file.
///
/// `read_to_string` and not `read`: protocol.md §2 makes every KDX string
/// UTF-8 and §7.9's greeting is one, so a file in some other encoding is
/// refused here rather than lossily converted — the alternative is a U+FFFD in
/// front of every user who logs in.
///
/// A greeting is a message of the day and is routinely several lines
/// (protocol.md §7.9: a two-line greeting written through 172 and read back
/// through 171 "returns it exactly, newline included"), so interior newlines
/// are kept. The **last** one is dropped, because every text editor writes one
/// and nobody typing a greeting into a file means to end it with a blank line.
fn read_greeting(path: &Path) -> Result<String, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("--greeting-file {}: {e}", path.display()))?;
    let text = text.strip_suffix('\n').unwrap_or(&text);
    // CRLF, in the same breath: a file written on Windows ends `\r\n`, and a
    // stray CR in a dialog is a visible box in the vendor client.
    let text = text.strip_suffix('\r').unwrap_or(text);
    Ok(text.to_string())
}

/// `ADDR:PORT`, `:PORT`, a bare `PORT`, or a name to resolve.
///
/// The bare and `:PORT` forms mean every interface, which is the default this
/// daemon wants and the form a shell script reaches for. A name goes through
/// `ToSocketAddrs` and takes the first address, so `--listen localhost:10700`
/// does what it looks like.
fn parse_listen(s: &str) -> Result<SocketAddr, String> {
    if let Ok(a) = s.parse::<SocketAddr>() {
        return Ok(a);
    }
    if let Ok(port) = s.parse::<u16>() {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
    }
    if let Some(rest) = s.strip_prefix(':') {
        if let Ok(port) = rest.parse::<u16>() {
            return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
        }
    }
    match s.to_socket_addrs() {
        Ok(mut it) => it
            .next()
            .ok_or_else(|| format!("--listen {s:?} resolved to no address")),
        Err(e) => Err(format!("--listen {s:?}: {e}")),
    }
}

// ===========================================================================
// running
// ===========================================================================

/// Build the state, bind the socket, and serve until something says stop.
fn run(a: Args) -> Result<(), String> {
    let cfg = ServerConfig {
        name: a.name,
        // §7.10: pushed as a 107 at login and answered again on a 112, which is
        // what the vendor client's Commands > server > Show Greeting sends.
        // Empty until this flag existed, so Show Greeting had nothing to show.
        greeting: a.greeting,
        port: a.listen.port(),
        // What 105 reports as the server's host — cosmetic, and only knowable
        // when the operator named a concrete address. `0.0.0.0` is not a host
        // anyone can dial, so it is left empty rather than advertised.
        hostname: if a.listen.ip().is_unspecified() {
            String::new()
        } else {
            a.listen.ip().to_string()
        },
        // Defaults live on `ServerConfig`; a flag only overrides one. A site
        // behind a single NAT is the case that needs --max-sessions-per-ip
        // raised, and it is named in --help for that reason.
        max_sessions_per_ip: a
            .max_sessions_per_ip
            .unwrap_or(ServerConfig::default().max_sessions_per_ip),
        max_sessions_per_account: a
            .max_sessions_per_account
            .unwrap_or(ServerConfig::default().max_sessions_per_account),
        ..ServerConfig::default()
    };

    // With `--store`, the janitor's `autosave` starts doing something and a
    // restart finds the accounts, classes, newsgroups, chats and folder-access
    // items where they were left. Without it, `MemoryStore`, which is what
    // this daemon did for its whole life until now.
    //
    // **Opened before the socket is bound**, so a wrong passphrase or an
    // unreadable file is a start that failed rather than a server that came up
    // and then could not save. `FileStore::open` does the trial decrypt for
    // exactly that.
    //
    // `loaded` is whether the store held accounts from an earlier run, and it
    // decides what a seed flag means below.
    let (state, loaded) = match &a.store {
        Some((path, passphrase)) => {
            let store = store::FileStore::open(path, passphrase.as_bytes())
                .map_err(|e| format!("--store {}: {e}", path.display()))?;
            let fresh = !path.exists();
            let state = State::new(cfg, Box::new(store))
                .map_err(|e| format!("--store {}: {e}", path.display()))?;
            note(&format!(
                "store {} ({})",
                path.display(),
                if fresh { "new" } else { "loaded" }
            ));
            (Arc::new(state), !fresh)
        }
        None => {
            warn("no --store: accounts, classes, news and chats are forgotten on exit");
            (Arc::new(State::in_memory(cfg)), false)
        }
    };

    // A seed flag on a store that already holds that login is **not an
    // error**: a service manager runs the same command line on every start,
    // and the second start of `--store s --admin root --admin-password-file f`
    // used to die at the door with "account exists" — a persistent server that
    // could be started exactly once. The account in the store is what the
    // operator has been administering since; the flag seeded it and is done.
    // It is a note and not silence so a changed password in the file is seen to
    // do nothing. On a fresh store or no store the flag creates the account,
    // and a login given twice on one command line is still refused.
    let already = |login: &str| loaded && state.account(login).is_some();

    for acct in &a.accounts {
        if already(&acct.login) {
            note(&format!(
                "account {:?} is already in the store; --account left it as it is",
                acct.login
            ));
            continue;
        }
        seed_account(&state, acct)?;
    }

    if let Some((login, password)) = a.admin {
        if already(&login) {
            note(&format!(
                "owner account {login:?} is already in the store; --admin left it as it is"
            ));
        } else {
            seed_admin(&state, &login, &password)?;
        }
        // **A guard against a regression, not a live fault.** `Account::owner`
        // used to take `privileges::ALL` and nothing else, and one bit in that
        // fold is a restriction rather than a grant: §7.5 byte 7 `0x02`, *Dont
        // Show Greeting*, which both `session::serve` and the 112 handler
        // honour. So the one account this daemon could create was the one
        // account that never saw the greeting the operator had just configured
        // — and the operator, testing with it, concluded `--greeting` did
        // nothing. `state::Account::owner` now clears that bit by hand, which
        // is where the fix belongs; this stays because the failure it warns
        // about is otherwise completely silent, and because the bitmap is not
        // this file's to keep an eye on any other way.
        let hushed = state.account(&login).is_some_and(|acc| {
            privileges::has_bit(&acc.perms, privileges::bit::DONT_SHOW_GREETING)
        });
        if hushed && state.with_config(|c| !c.greeting.is_empty()) {
            warn(&format!(
                "--admin {login:?} carries Dont Show Greeting (§7.5 byte 7 0x02), \
                 so that account is not shown the greeting — at login or on a 112"
            ));
        }
    }

    // Open the share before binding: a `--root` that cannot be opened — a path
    // that is a file, a directory nothing may read — should fail the start,
    // not the first 400 that arrives.
    let share = match a.root.as_deref() {
        Some(root) => Some(open_share(root)?),
        None => {
            warn("no --root: this server has no files to serve (§7.3)");
            None
        }
    };

    let listener = TcpListener::bind(a.listen)
        .map_err(|e| format!("cannot listen on {}: {e}", a.listen))?;
    // Ask the socket what it actually got. With `--listen 0` the kernel picks
    // the port, and the log line is the only way anyone learns which.
    let bound = listener.local_addr().unwrap_or(a.listen);

    let stop = Arc::new(Stop::new(bound));
    say(
        &state,
        format!(
            "started on {bound} as {:?} (max {} in flight)",
            state.with_config(|c| c.name.clone()),
            GATE.cap()
        ),
    );
    if bound.ip().is_unspecified() {
        note("listening on every interface: the vendor client in a container reaches this as host.docker.internal");
    }

    // Two helper threads, both watching the same flag. Neither is joined: the
    // janitor exits on its own within `STOP_POLL`, and the console is parked in
    // a blocking read on stdin that nothing but input can wake — joining it
    // would hang `quit` until someone pressed return a second time.
    spawn_named("kadexd-janitor", {
        let state = Arc::clone(&state);
        let stop = Arc::clone(&stop);
        move || janitor(&state, &stop)
    });
    spawn_named("kadexd-console", {
        let state = Arc::clone(&state);
        let stop = Arc::clone(&stop);
        move || console(&state, &stop)
    });

    // Held, not returned on: a dead listener still gets the orderly shutdown
    // below -- sockets closed, accounts saved -- and only then fails the run.
    let outcome = accept_loop(&listener, &state, share.as_ref(), &stop);

    // Everything below is the clean path; an abrupt death skips all of it and
    // loses only what a persistent store had not yet been told about.
    say(&state, "stopping");
    // Close every live socket so the session threads' blocking reads return
    // and they unwind through their own cleanup. Threads are detached, so this
    // is a request and not a join: the process exits when `main` returns and
    // whatever has not finished by then is finished for it.
    let live = state.user_ids();
    for id in &live {
        if let Some(h) = state.handle(*id) {
            h.shutdown();
        }
    }
    if !live.is_empty() {
        note(&format!("closed {} connection(s)", live.len()));
    }
    if let Err(e) = state.autosave() {
        warn(&format!("final save failed: {e}"));
    }
    note("stopped");
    outcome
}

/// Create the built-in owner (§7.5): every mapped privilege, the Administrator
/// class, and *Protected Account* — the bit the vendor's 150 handler tests to
/// let the owner kick a *Cannot Be Disconnected* account.
///
/// The password is turned into the 32-byte master key here and dropped
/// (§4.4). A running server never holds one: a login is proved by a symmetric
/// token over that key, so the key is all the server can use and all it should
/// keep.
fn seed_admin(state: &State, login: &str, password: &str) -> Result<(), String> {
    if password.is_empty() {
        warn(&format!(
            "--admin {login:?} has an EMPTY password: anyone who can reach this port is an administrator"
        ));
    }
    state
        .create_account(Account::owner(login, password.as_bytes(), login))
        .map_err(|e| format!("cannot create the admin account {login:?}: {e}"))?;
    note(&format!("seeded owner account {login:?}"));
    Ok(())
}

/// Create one `--account`.
///
/// **A class template, not the owner flag.** An account seeded as `:admin` gets
/// the Administrator class's *bitmap* and is still an ordinary account: it is
/// subject to the §7.8 folder ACL, which only `is_owner` bypasses
/// (`Share::who` says why that flag and no other). So `--account
/// root2:pw:admin` is the right way to test what the account bitmap alone
/// permits, and `--admin` remains the only way to make an owner.
fn seed_account(state: &State, a: &SeedAccount) -> Result<(), String> {
    if a.password.is_empty() {
        warn(&format!(
            "--account {:?} has an EMPTY password: anyone who can reach this port can be it",
            a.login
        ));
    }
    let perms = match a.class_id {
        privileges::ADMIN_CLASS => privileges::STOCK_ADMINISTRATOR,
        privileges::USER_CLASS => privileges::STOCK_USER,
        // The nine custom classes a stock server ships all carry Guest's mask
        // (§7.5), so this is faithful rather than a fallback.
        _ => privileges::STOCK_GUEST,
    };
    let mut perms = perms;
    for (name, set) in &a.grants {
        // Looked up again rather than carried as a `Bit`, so `SeedAccount`
        // stays a plain description of what the flag said.
        if let Some((_, index, mask)) = privileges::BITS.iter().find(|(n, _, _)| n == name) {
            if *set {
                perms[*index] |= *mask;
            } else {
                perms[*index] &= !*mask;
            }
        }
    }
    state
        .create_account(
            Account::from_password(&a.login, a.password.as_bytes(), &a.login)
                .with_class_template(a.class_id, perms),
        )
        .map_err(|e| format!("cannot create the account {:?}: {e}", a.login))?;
    note(&format!(
        "seeded account {:?} in class {}{}",
        a.login,
        a.class_id,
        if a.grants.is_empty() {
            String::new()
        } else {
            format!(
                " with {}",
                a.grants
                    .iter()
                    .map(|(n, set)| format!("{}{n}", if *set { '+' } else { '-' }))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        }
    ));
    Ok(())
}

/// Accept until the listener dies or [`Stop`] is raised.
///
/// One thread per connection. That is the vendor's shape and both Python
/// servers', and it is the right one here for a reason beyond fidelity: a KDX
/// session is a blocking read on a socket that may say nothing for minutes,
/// and the file transfers of §7.4 are long copies. What a thread-per-connection
/// server must not do is let one peer's stalled socket wedge another's, which
/// is [`state::State`]'s rule about never writing while its lock is held, not
/// this loop's.
fn accept_loop(
    listener: &TcpListener,
    state: &Arc<State>,
    share: Option<&Arc<Share>>,
    stop: &Arc<Stop>,
) -> Result<(), String> {
    let mut failures: u32 = 0;
    let mut waiting_out = false;
    loop {
        if stop.raised() {
            return Ok(());
        }
        let (stream, peer) = match listener.accept() {
            Ok(pair) => {
                failures = 0;
                waiting_out = false;
                pair
            }
            Err(e) => {
                // The wake-up connection `Stop::raise` makes lands here as a
                // perfectly ordinary accept, so the flag is re-checked first.
                if stop.raised() {
                    return Ok(());
                }
                if accept_failure_is_transient(&e) {
                    // Load, and load passes. Said once per spell rather than
                    // once per failure: a descriptor famine produces one of
                    // these every time round the loop for as long as it lasts.
                    if !waiting_out {
                        warn(&format!("accept is failing on a transient cause, waiting it out: {e}"));
                        waiting_out = true;
                    }
                    thread::sleep(STOP_POLL);
                    continue;
                }
                failures = failures.saturating_add(1);
                warn(&format!("accept failed ({failures}): {e}"));
                if failures >= ACCEPT_FAILURES_MAX {
                    // Returned, not swallowed. A listener this daemon can no
                    // longer use is a failed run: it must leave through the
                    // clean path *and* exit non-zero, or `Restart=on-failure`
                    // and launchd `KeepAlive` read the corpse as a success and
                    // leave the port dark.
                    return Err(format!(
                        "giving up on the listener after {failures} consecutive failures: {e}"
                    ));
                }
                // Spinning on a failure burns a core and writes a log line per
                // microsecond, which is worse than the original fault.
                thread::sleep(STOP_POLL);
                continue;
            }
        };

        // `Stop::raise` dials the listener to wake it. That connection is ours,
        // it will never speak KDX, and it must not be logged as a peer.
        if stop.raised() {
            drop(stream);
            return Ok(());
        }

        // A ban is by IP and it is checked before a byte is read (§7.10). Over
        // the cap it is the same policy: close without reading. A refusal is a
        // message, and a peer we will not talk to does not get one.
        //
        // **This line is not throttled and the two below it are**, which is a
        // gap and not a decision: `say` writes to the server's history, so a
        // banned address that re-dials in a loop pushes one 183 per connection
        // to every account watching a 180 (§7.10) — one cheap socket, a frame
        // to every administrator. Silencing it would change what goes on the
        // wire for a banned peer, so it is reported rather than done here.
        let host = peer.ip().to_string();
        if state.is_banned(&host) {
            say(state, format!("{host} refused: banned"));
            drop(stream);
            continue;
        }
        // The per-source cap first, and the global gate second: a flooding
        // address is then turned away without ever touching the global
        // counter, so `status` and the refusal below keep saying how busy the
        // *server* is rather than how busy one attacker is.
        let per_ip = match PER_IP.enter(peer.ip()) {
            Entry::Slot(slot) => slot,
            Entry::Full { first } => {
                // Once per run of refusals, not once per socket: see
                // [`Source::warned`].
                if first {
                    warn(&format!(
                        "{host} refused: {} handshakes already in flight from that address \
                         (further refusals from it are not logged until it goes quiet)",
                        PER_IP.cap()
                    ));
                }
                drop(stream);
                continue;
            }
        };
        let Some(gate) = GATE.enter() else {
            // Throttled for the same reason, by the clock rather than by a
            // per-source flag: this refusal is not a property of any one
            // address, and it takes three of them to reach it
            // ([`MAX_IN_FLIGHT_PER_IP`]).
            if GATE_FULL_SAID.ready() {
                warn(&format!(
                    "{host} refused: {} handshakes already in flight (at most one such line a \
                     minute)",
                    GATE.cap()
                ));
            }
            drop(stream);
            continue;
        };
        let admission = Admission {
            _gate: gate,
            _per_ip: per_ip,
        };

        let st = Arc::clone(state);
        let sh = share.map(Arc::clone);
        let spawned = thread::Builder::new()
            .name(format!("kadexd-session {peer}"))
            // The admission moves into the thread, which frees both halves as
            // soon as the handshake is over — not when the session is (see
            // [`GATE`]).
            .spawn(move || serve(st, sh, stream, peer, admission));
        if let Err(e) = spawned {
            // The closure — and with it the socket and both gate slots — has
            // already been dropped, so the peer sees a closed connection and
            // neither cap leaks. Out of threads is out of memory; do not make
            // it worse by retrying.
            warn(&format!("{peer}: cannot start a session thread: {e}"));
        }
    }
}

/// One connection, from the first byte to the last.
///
/// The handshake decides *who* this is (§4.1a) and everything after it is the
/// session layer's. There are two kinds of accepted connection and they have
/// almost nothing in common: a control link carrying §3 frames for a logged-in
/// account, and a file-transfer link keyed with that session's transfer key
/// (§7.4).
fn serve(
    state: Arc<State>,
    share: Option<Arc<Share>>,
    stream: TcpStream,
    peer: SocketAddr,
    admission: Admission,
) {
    // KDX is a request/response protocol over small frames, and Nagle's
    // algorithm delays a reply that has nothing to be coalesced with. Failing
    // to set it is not worth refusing the connection over.
    let _ = stream.set_nodelay(true);
    let host = peer.ip().to_string();

    // Before the handshake, because the handshake's own clock is thirty
    // seconds long and a peer that has sent nothing has not earned thirty
    // seconds of a gate slot (see [`FIRST_BYTE_BUDGET`]). Nothing is consumed
    // and nothing is sent: this is a peek, and `accept` reads the same first
    // byte again.
    if let Err(why) = wait_for_first_byte(&stream, FIRST_BYTE_BUDGET) {
        // stderr and not the server's history: a socket that says nothing is
        // a port scan, a health check or a load balancer, and there are a lot
        // of them on an open port. Pushing one 183 per probe (§7.10) would let
        // an unauthenticated peer fill every history watcher's window.
        warn(&format!("{host} dropped: {why}"));
        return;
    }

    let lookup = AccountKeys { state: &state };
    let accepted = accept::accept(stream, Role::Server, &lookup, None);
    // **Here, and not at the end of this function.** The gates bound the work
    // done for a peer who has not authenticated, and that work is over: what
    // follows is a session for someone who has proved they hold an account
    // key, and it is bounded by the roster (`max_users`) instead. Holding the
    // slot for the whole session capped live connections at 64 — see [`GATE`].
    drop(admission);
    let accepted = match accepted {
        Ok(a) => a,
        Err(e) => {
            // `AcceptError`'s Display quotes the peer's login with `{:?}`, so a
            // login carrying newlines cannot forge a second log line. Every
            // peer-supplied string logged anywhere in this file goes through
            // the same escaping for the same reason — an audit line is also
            // pushed to every 180 Server History watcher as a 183 (§7.10).
            match e {
                // Not a KDX peer at all: a port scan, a browser, a health
                // check. Common enough on an open port that it does not belong
                // in the server's own history.
                AcceptError::NotKdx(_) | AcceptError::Conn(_) => {
                    warn(&format!("{host} dropped: {e}"))
                }
                _ => say(&state, format!("{host} refused: {e}")),
            }
            return;
        }
    };

    match accepted.identity.clone() {
        Identity::Account { login } => {
            say(&state, format!("{host} logged in as {login:?}"));
            run_session(Arc::clone(&state), share, accepted);
            say(&state, format!("{host} left ({login:?})"));
        }
        Identity::Transfer { user_id } => {
            // §7.4: a transfer link belongs to a session that is already logged
            // in, and it is keyed with the 32 bytes that session was handed in
            // its 105. It carries no login of its own.
            let who = state
                .with_user(user_id, |u| u.name.clone())
                .unwrap_or_default();
            note(&format!("{host} transfer link for {who:?} (id {user_id})"));
            run_transfer(&state, share, accepted, user_id);
        }
        // `AccountKeys` never returns either, so neither can arrive; the arm
        // exists so that adding a guest or voice key to the lookup is a
        // compile error here and not a silently ignored connection.
        Identity::Guest | Identity::Voice => {
            warn(&format!("{host}: no service for {:?}", accepted.identity));
        }
    }
}

/// Wait for the peer to say **something**, or give up on it.
///
/// `budget` is a parameter and not [`FIRST_BYTE_BUDGET`] read directly for the
/// reason `accept::Limits` is a struct: a test that had to wait five real
/// seconds to prove a five-second rule would be a test nobody runs.
///
/// # Why a peek
///
/// The byte is not ours to consume — the handshake needs it, and the opener is
/// parsed as one 44-byte message (§4.1a). `TcpStream::peek` leaves it in the
/// kernel's buffer, so this costs the connection nothing and puts nothing on
/// the wire in either direction. What it buys is the difference between a peer
/// who is talking and a peer who is only holding a slot.
///
/// The socket's read timeout is cleared on the way out so that
/// [`accept::accept`] finds it as it would have; it sets its own before every
/// read regardless, and this is belt and braces rather than a requirement.
fn wait_for_first_byte(stream: &TcpStream, budget: Duration) -> Result<(), String> {
    let started = Instant::now();
    // `Instant + Duration` panics on overflow. Nothing here should be near it,
    // and nothing in a server may panic (see the module header).
    let deadline = started.checked_add(budget).unwrap_or(started);
    let mut probe = [0u8; 1];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!("it sent nothing in {}s", budget.as_secs_f32()));
        }
        // Never zero: a zero timeout means *non-blocking* to a Rust socket,
        // and this loop would then spin. The same rule `accept.rs`'s read loop
        // follows.
        if let Err(e) = stream.set_read_timeout(Some(left.max(Duration::from_millis(1)))) {
            return Err(format!("cannot set a first-byte timeout: {e}"));
        }
        match stream.peek(&mut probe) {
            Ok(0) => return Err("it closed without sending anything".to_string()),
            Ok(_) => {
                let _ = stream.set_read_timeout(None);
                return Ok(());
            }
            // A signal, not the peer. Retry until the budget is spent rather
            // than treat it as silence.
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
            // A read timeout arrives as `WouldBlock` on Unix and `TimedOut` on
            // Windows; both mean the budget expired, and the loop's own clock
            // says so on the next turn.
            Err(ref e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(format!("{e}")),
        }
    }
}

// ===========================================================================
// the handshake's key lookup (§4.1a, §4.3, §4.4)
// ===========================================================================

/// Finds the master key a connection should be checked against.
///
/// Returning `None` is **not** a fast path — [`accept::accept`] still sends a
/// challenge, still reads a token and still spends the same SHA-1 before
/// refusing, so an unknown account and a wrong password cost the same and look
/// the same. Anything added here must keep that property: a check that returns
/// early is an account-enumeration oracle.
struct AccountKeys<'a> {
    state: &'a State,
}

impl KeyLookup for AccountKeys<'_> {
    fn key_for(&self, opener: &Opener) -> Option<Credentials> {
        match opener.shape {
            OpenerShape::Login => {
                // **Strict UTF-8, never lossy.** `from_utf8_lossy` maps every
                // invalid byte to U+FFFD, so two distinct logins collide into
                // one and a peer could reach an account by sending garbage that
                // folds onto its name. protocol.md §2 makes KDX strings UTF-8,
                // so a login that is not is not a login.
                let login = std::str::from_utf8(&opener.login).ok()?;
                // §4.3 `CONFIRMED`: the vendor compares logins
                // **case-insensitively** — the key schedule's sole caller is
                // handed the account key "after a case-insensitive comparison
                // of the login name". `impl/kdxsrv` does
                // `self.accounts.get(login)` on a plain dict and is
                // case-*sensitive*; protocol.md wins.
                //
                // **[`State::account_folded`], not an exact hit with a walk
                // behind it.** This used to try `State::account` first and fall
                // back to `accounts_sorted().find(same_login)`, which was wrong
                // twice over: `accounts_sorted` **clones every account in the
                // store, master keys included**, to answer a question about one
                // of them — a copy of every secret in the process, made on
                // every mistyped login — and it ran *only on a miss*, so an
                // exact hit cost one map lookup and everything else cost a full
                // scan. That difference is measurable, and it is exactly the
                // account-enumeration oracle this type's header says must not
                // exist. `account_folded` clones one account and walks the
                // same table whether or not it finds anything.
                let account = self.state.account_folded(login)?;
                // *Can Login* (§7.5, byte 0 bit `0x08`, grade C). An account
                // without it is refused here, which makes it indistinguishable
                // from a wrong password — the same refusal every other failure
                // gets. Enforcing it at the handshake fails closed; the session
                // layer may well refuse it again with a better message, and the
                // two do not conflict.
                //
                // **The effective bitmap, not `account.perms`.** The record's
                // `+0x00` values are only half the answer now that `+0x10` is
                // known to be an override mask rather than "the same bitmap
                // again": what an account may do is
                // `(class & !mask) | (values & mask)`. The vendor's own stock
                // `guest` carries an all-zero **pair** and takes *Can Login*
                // from the Guest class, so reading the raw values here refused
                // every account the vendor's editor creates with an inheriting
                // mask — silently, with the same refusal a wrong password
                // gets. `session.rs` already materialises the effective bitmap
                // into `UserEntry::perms`; this is the gate that was still on
                // the raw values, and it sits *before* that code ever runs.
                // See `an_account_that_inherits_can_login_from_its_class_is_admitted`.
                let effective = self.state.effective_perms(&account);
                if !privileges::has_bit(&effective, privileges::bit::LOGIN) {
                    return None;
                }
                // The store's **canonical** spelling, not the bytes the peer
                // sent: everything downstream keys off this string.
                Some(Credentials::account(account.master, account.login))
            }
            OpenerShape::Transfer { user_id } => {
                // §7.4: keyed with the live session's transfer key — the 32
                // bytes handed out in its 105 — and not with the account key.
                // An id with no live session has no key, which is the refusal.
                let key = self.state.with_user(user_id, |u| u.transfer_key)?;
                Some(Credentials::transfer(key, user_id))
            }
            // §4.4 documents a guest connection to a server, but how a guest
            // names itself in a *server* opener is not recovered, and the voice
            // link (§9.2) has never been driven end to end. Both are refused
            // rather than guessed: a wrong guess here is an unauthenticated
            // session, not a cosmetic bug.
            OpenerShape::NoLogin | OpenerShape::Voice => None,
        }
    }
}

// ===========================================================================
// THE SEAM
//
// Everything this file needs from the two modules it does not own, in one
// place: the share, the session loop and the transfer service.
// ===========================================================================

/// The shared folder (§7.3), wearing the shape the session loop asks for.
///
/// **This adapter exists because the two sides do not quite meet.**
/// `session.rs` declares a [`session::FileService`] that *returns data* —
/// `list` hands back a `Vec<FileItem>` and the session loop frames the 401
/// itself, through the `Responder` that owns the §8 reply rule. `files_srv.rs`
/// offers pieces rather than that shape: a [`files_srv::Tree`] that reads the
/// disk and answers the §7.8 questions about it. The daemon assembles them
/// here.
///
/// The order is deliberate and is the one thing this adapter must not lose:
/// **the ACL check comes before the disk work.** `impl/kdxsrv` reads the
/// directory first and asks about `see_folder` afterwards, which discloses
/// whether a folder exists — and how long it takes to read — to an account with
/// no right to see it.
///
/// **Every §7.8 decision here is [`files_srv::Tree`]'s to make.** This adapter
/// chooses *which* question to ask — [`Share::may_learn_of`] for whether a name
/// may be known to exist at all, `see_folder` on the folder a 400 wants to read
/// — and never how to answer one. That
/// is not tidiness: the rule was written out three times, once here, once in
/// `files_srv`'s own 400/409 handlers and once in its `serve_download`, and one
/// of those spellings decided by the name the *client* used. It let a Guest
/// read a drop box (see [`Share::may`]). Two of the three are gone — the dead
/// handlers with them — and what is left asks `Tree::may_in` and
/// `Tree::visible_in`, which resolve the path before they judge it. That is the
/// same rule the transfer link's 412 gate asks, through `Tree::folder_mask_at`.
/// The most hits one 453 will carry.
///
/// **Ours**, and it bounds work rather than politeness: a search walks the
/// whole share, so the cap is what stops one 88-byte request from reading every
/// directory on the server and framing a reply out of it. `impl/kdxsrv` uses
/// 200 and this matches it, because a person scanning a result list does not
/// read past the first screen and a client that wanted more would refine the
/// term. A truncated result is not marked as truncated on the wire — §7.9 gives
/// no field for it — so the server says so in its own log instead.
const SEARCH_HIT_LIMIT: usize = 200;

struct Share {
    tree: Arc<files_srv::Tree>,
}

impl Share {
    /// The two facts the §7.8 ACL is evaluated against, read out of the live
    /// session.
    ///
    /// `admin` is the built-in owner and nothing else. That is the faithful
    /// port of `impl/kdxsrv`'s `account.admin`, which is the flag
    /// [`files_srv::Tree::may_in`] means by "administrators are not subject to
    /// the folder ACL". `state.rs` is emphatic that `is_owner` grants nothing,
    /// and that stands where it is said — in the §7.5 *account bitmap*. This is
    /// the §7.8 *folder* table, a different table with a different rule, and it
    /// needs some flag to mean "not subject to the ACL": nothing else in the
    /// account record can, because the ACL is indexed by class and every class
    /// including Administrator is an ordinary row in it.
    ///
    /// A user who is no longer in the roster — deleted or kicked between the
    /// request and here — is refused rather than given the benefit of the
    /// doubt.
    fn who(state: &State, user_id: UserId) -> Result<(bool, ClassId), session::FileFault> {
        state
            .with_user(user_id, |u| (u.is_owner, u.class_id))
            .ok_or(session::FileFault::Denied)
    }

    /// May this account do `privilege` where this path **lands** (§7.8)?
    ///
    /// One line of forwarding, and it is the whole point of the line:
    /// [`files_srv::Tree::may_in`] resolves the path and matches the folder it
    /// landed in against the ACL's own folders, where the free function
    /// `files_srv::may_in_folder` compares the item's name against the path the
    /// **client typed**. That comparison was the bypass, and it was reachable
    /// from three call sites that each spelled the rule for themselves:
    ///
    /// * **case.** `Admin Dropbox [DB]` matched the `DB` item; `admin dropbox
    ///   [db]` matched nothing, fell through to `[Default]` — whose stock mask
    ///   grants see-folder, see-folder-content and read-files to *every* class
    ///   — and then resolved into the real drop box on any case-insensitive
    ///   filesystem, which is macOS and Windows both. Demonstrated as a Guest
    ///   on a stock share, download included.
    /// * **links.** `ln -s "Admin Dropbox [DB]" mailbox`, then `400 mailbox`:
    ///   the same hole with no case-folding needed, on every filesystem. §7.3's
    ///   403 Create Alias makes symlinks a *feature*, so a client can dig this
    ///   one itself wherever it may upload — including one level down, inside a
    ///   folder it is allowed to read.
    ///
    /// **Not a local fix.** The rule is `files_srv`'s and the two callers that
    /// matter are this adapter and that file's own `serve_download`; a landing
    /// rule written out here as well would be the fourth spelling of the thing
    /// that already broke from having three.
    fn may(
        &self,
        acl: &[state::FolderAccessItem],
        admin: bool,
        class_id: ClassId,
        path: &[String],
        privilege: &str,
    ) -> Result<bool, session::FileFault> {
        self.tree
            .may_in(acl, admin, class_id, path, privilege)
            .map_err(fault)
    }

    /// May this account learn that **something is here under this name** (§7.8)?
    ///
    /// The gate is the **parent's**, and the privilege is `see_folder_content`.
    /// What discloses an item is the listing it would appear in, so the folder
    /// whose listing would carry it is the folder the ACL is asked about — the
    /// same reasoning `files_srv::serve_download` uses when it gates a 412 on
    /// the file's parent. A drop box's own mask **has** `see_folder`, which is
    /// how it stays visible in the root listing, and lacks
    /// `see_folder_content`, "which is what makes a drop box a drop box"
    /// (protocol.md §7.8).
    ///
    /// # One rule, and both requests ask it here
    ///
    /// This was spelled out in `Share`'s `info` alone, and its `list` asked
    /// a *different* question — `see_folder` on the requested path, which a
    /// drop box grants — read the disk, and only then hid the names in
    /// `Tree::visible_in`. The content gate therefore hid the answer after the
    /// disk call had already given it. Measured on a stock share as an ordinary
    /// account, one probe per guess:
    ///
    /// ```text
    /// 400 "Admin Dropbox [DB]/PayrollQ3"    (there)      -> 401, 0 entries
    /// 400 "Admin Dropbox [DB]/PayrollQ4"    (not there)  -> error 3/104
    /// 400 "Admin Dropbox [DB]/payslip.txt"  (there)      -> error 3/104
    /// 400 "Admin Dropbox [DB]/nope.txt"     (not there)  -> error 3/104
    /// ```
    ///
    /// Files never leaked — `Tree::list` on a file is `NotAFolder`, which is the
    /// same `3/104` a missing folder gets — but **every subfolder name inside a
    /// drop box could be enumerated a guess at a time**, and nothing noticed: a
    /// 401 is a success, so no refusal was logged and no 183 was pushed to the
    /// history watchers (§7.10). The 409 probes were already indistinguishable
    /// (`1/20` for all four), because `info` asked this rule.
    ///
    /// Which is the point of it being a function. The two handlers answer
    /// different requests but share exactly one question — *may this account
    /// find out that this name is taken?* — and a rule written out twice is a
    /// rule that drifts, which is how these two came to disagree in the first
    /// place. `1/20` here is not a policy choice; it is whatever 409 already
    /// said, and it will stay whatever 409 says.
    ///
    /// The root has no parent and its existence is not a secret from a
    /// connection attached to this share, so it is judged by its own
    /// `see_folder` — which is what a 400 for the root asks of it anyway.
    fn may_learn_of(
        &self,
        acl: &[state::FolderAccessItem],
        admin: bool,
        class_id: ClassId,
        path: &[String],
    ) -> Result<bool, session::FileFault> {
        match path.split_last() {
            Some((_, parent)) => Ok(self.may(acl, admin, class_id, parent, "see_folder")?
                && self.may(acl, admin, class_id, parent, "see_folder_content")?),
            None => self.may(acl, admin, class_id, path, "see_folder"),
        }
    }
}

impl session::FileService for Share {
    fn list(
        &self,
        state: &State,
        user_id: UserId,
        path: &[String],
    ) -> Result<Vec<FileItem>, session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        // **The parent's gate first, and before the disk work**, which is the
        // only place it can go: `Tree::list` answers "there is no such folder"
        // for a name that is not taken and a listing for one that is, so a
        // check that runs after it cannot make the two look alike however much
        // it hides. This is the one question a 400 and a 409 must answer
        // identically — see [`Share::may_learn_of`], which is where the leak
        // it closes is written out.
        if !self.may_learn_of(&acl, admin, class_id, path)? {
            return Err(session::FileFault::Denied);
        }
        // Then the folder's own `see_folder`, and **where it lands, not what
        // it was called** (see [`Share::may`]): `admin dropbox [db]` and a
        // symlink named `mailbox` both reach the drop box, and both used to be
        // judged by `[Default]`. This is the same question `visible_in` asks of
        // every child folder in a listing, so a folder that would have been
        // hidden one level up cannot be listed by naming it directly either.
        if !self.may(&acl, admin, class_id, path, "see_folder")? {
            return Err(session::FileFault::Denied);
        }
        let items = self.tree.list(path).map_err(fault)?;
        // A drop box is a folder things go into and cannot be read back out of
        // (§7.8), which is this call and not the one above. `visible_in` and
        // not the free `visible_items`, for the same reason: it judges each
        // child folder by where *it* lands, so an alias in a listing cannot be
        // the way around a `see_folder` its target does not grant.
        self.tree
            .visible_in(&acl, admin, class_id, path, items)
            .map_err(fault)
    }

    /// 409 Get File/Folder Info → 410 (§7.3).
    ///
    /// **The gate is [`Share::may_learn_of`]'s**, which is the parent's
    /// `see_folder_content`. This handler used to ask `see_folder` about the
    /// item's *own* path, which was the drop-box leak:
    /// `files_srv::folder_access_for` keys on `path.first()`, so for
    /// `Admin Dropbox [DB]/secret.txt` the item that governs is the drop box
    /// itself — and a drop box's mask has `see_folder`. Any account could
    /// therefore confirm every filename in a drop box and read back each one's
    /// size and both timestamps, one 409 at a time, and nothing noticed: a 410
    /// is a success, so no refusal was logged and no history line was pushed.
    ///
    /// The rule that replaced it now lives on `may_learn_of` because a 400 has
    /// to ask exactly the same thing; what stays here is the second check, the
    /// one only a 409 needs.
    fn info(
        &self,
        state: &State,
        user_id: UserId,
        path: &[String],
    ) -> Result<FileItem, session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        // Before the disk work, as in `list`, and judged by where the path
        // lands: a 409 for `admin dropbox [db]/secret.txt` came back as a 410
        // carrying the size and both timestamps, because the misspelling was
        // judged by `[Default]`. The parent gate was right and was being asked
        // about the wrong folder.
        if !self.may_learn_of(&acl, admin, class_id, path)? {
            return Err(session::FileFault::Denied);
        }
        let item = self.tree.info(path).map_err(fault)?;
        // A folder `list` would have hidden stays hidden here. `visible_in`
        // drops a child folder whose own `see_folder` is clear, and a 409 must
        // not be the way around that — it is the same leak one level up. Files
        // are governed by the parent, which was checked above.
        if item.is_folder() && !self.may(&acl, admin, class_id, path, "see_folder")? {
            return Err(session::FileFault::Denied);
        }
        Ok(item)
    }

    // -- the writes (§7.3) --------------------------------------------------
    //
    // Every one of them asks two questions before it touches the disk, and in
    // this order:
    //
    //   1. `may_learn_of` on the folder being written to, because a write is
    //      also a *probe*: "create a folder called X" answers "is X taken?"
    //      for an account that may not list the folder, and "move Y here"
    //      answers it too. That is the drop-box enumeration hole again, dug
    //      from the other side, and it is the reason these are not gated on
    //      the write privilege alone.
    //   2. the §7.8 privilege for the operation itself, through `Share::may`
    //      so it is judged by where the path LANDS and not by how the client
    //      spelled it.
    //
    // The account-class bitmap (§7.5) is checked by the handler in
    // `session.rs` before either, because it does not depend on the path.

    fn create_folder(
        &self,
        state: &State,
        user_id: UserId,
        parent: &[String],
        name: &str,
    ) -> Result<(), session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        if !self.may_learn_of(&acl, admin, class_id, parent)? {
            return Err(session::FileFault::Denied);
        }
        if !self.may(&acl, admin, class_id, parent, "create_folders")? {
            return Err(session::FileFault::Denied);
        }
        self.tree.create_folder(parent, name).map_err(fault)
    }

    fn trash(
        &self,
        state: &State,
        user_id: UserId,
        parent: &[String],
        names: &[String],
    ) -> Result<usize, session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        if !self.may_learn_of(&acl, admin, class_id, parent)? {
            return Err(session::FileFault::Denied);
        }
        if !self.may(&acl, admin, class_id, parent, "delete_items")? {
            return Err(session::FileFault::Denied);
        }
        let mut gone = 0usize;
        for name in names {
            // One failure does not fail the request: see `FileService::trash`.
            // The name is *not* logged per item here — the handler logs the
            // count and the folder, and a per-item line is how a client makes
            // this server write its history for it.
            if self.tree.trash(parent, name).is_ok() {
                gone += 1;
            }
        }
        Ok(gone)
    }

    fn move_items(
        &self,
        state: &State,
        user_id: UserId,
        dest: &[String],
        parent: &[String],
        names: &[String],
        link: bool,
    ) -> Result<usize, session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        // **Both ends, and both gates on each.** §7.8 splits every one of these
        // into an `_out` on the source and an `_in` on the destination, which
        // is what lets a drop box be a folder you may move things INTO and not
        // out of. Asking only one end is how that distinction is lost.
        if !self.may_learn_of(&acl, admin, class_id, parent)?
            || !self.may_learn_of(&acl, admin, class_id, dest)?
        {
            return Err(session::FileFault::Denied);
        }
        let (out, into) = if link {
            ("alias_out", "alias_in")
        } else {
            ("move_out", "move_in")
        };
        if !self.may(&acl, admin, class_id, parent, out)?
            || !self.may(&acl, admin, class_id, dest, into)?
        {
            return Err(session::FileFault::Denied);
        }
        let mut moved = 0usize;
        for name in names {
            if self.tree.move_item(dest, parent, name, link).is_ok() {
                moved += 1;
            }
        }
        Ok(moved)
    }

    fn rename(
        &self,
        state: &State,
        user_id: UserId,
        path: &[String],
        new_name: &str,
    ) -> Result<(), session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        // The gate is the PARENT's `rename_items`, because that is the folder
        // whose listing changes. `path` is the item's own path, so the parent
        // is everything but its last component; a request to rename the root
        // has no parent and is refused by the tree.
        let Some((_, parent)) = path.split_last() else {
            return Err(session::FileFault::BadPath);
        };
        if !self.may_learn_of(&acl, admin, class_id, path)? {
            return Err(session::FileFault::Denied);
        }
        if !self.may(&acl, admin, class_id, parent, "rename_items")? {
            return Err(session::FileFault::Denied);
        }
        self.tree.rename(path, new_name).map_err(fault)
    }

    /// 421 Empty Trash.
    ///
    /// **No §7.8 check**, and that is deliberate rather than an omission: the
    /// trash is not a folder anybody can name, so there is no ACL entry
    /// governing it and no path to judge. What gates this is §7.5's *Can Empty
    /// Trash*, which `session.rs` has already checked — and which the stock
    /// class bitmaps give to Administrator alone.
    fn empty_trash(&self, state: &State, user_id: UserId) -> Result<usize, session::FileFault> {
        // Still resolved through `who`, so an account that has been deleted or
        // kicked between the request and here is refused rather than served.
        let _ = Share::who(state, user_id)?;
        self.tree.empty_trash().map_err(fault)
    }

    fn search(
        &self,
        state: &State,
        user_id: UserId,
        term: &str,
    ) -> Result<Vec<files::SearchHit>, session::FileFault> {
        let (admin, class_id) = Share::who(state, user_id)?;
        let acl = state.folder_access();
        let hits = self.tree.search(term, SEARCH_HIT_LIMIT).map_err(fault)?;
        let mut out = Vec::with_capacity(hits.len());
        for (item, path) in hits {
            // **Every hit is filtered as if it had been asked for by name**,
            // which is `may_learn_of` — the same rule a 409 answers. A search
            // that skipped this would hand an ordinary account the complete
            // contents of every drop box on the server in one reply, which is
            // precisely the enumeration `may_learn_of` was written to stop,
            // and it would do it in one request rather than one guess at a
            // time.
            if !self.may_learn_of(&acl, admin, class_id, &path)? {
                continue;
            }
            out.push(files::SearchHit {
                size: item.size,
                created: item.created,
                modified: item.modified,
                path,
            });
        }
        Ok(out)
    }

}

/// A file-system refusal as the session loop's error codes (§7.10).
///
/// The two enums were written independently and one is finer than the other,
/// so the flattening is stated here rather than left to whichever arm happens
/// to catch it. It follows `files_srv::TreeError::wire_code`, which is the
/// side that was derived from what a real server was seen to send.
fn fault(e: files_srv::TreeError) -> session::FileFault {
    use files_srv::TreeError as T;
    match e {
        // A path we could not read is a client we do not understand: `1/10`.
        T::BadComponent { .. } | T::TooDeep(_) | T::TooLong(_) | T::MalformedPath(_) => {
            session::FileFault::BadPath
        }
        // An escape attempt is refused on permission grounds; saying so tells
        // an attacker nothing they did not already know.
        T::Escapes => session::FileFault::Denied,
        T::NotFound | T::Unnameable => session::FileFault::NotFound,
        T::NotAFolder => session::FileFault::NotAFolder,
        // `FileFault` has no "not a regular file". The caller asked for a file
        // and there is not one there, which is what `3/103` says.
        T::NotAFile => session::FileFault::NotFound,
        // Something broke on our side. "Access denied" is the least
        // informative true thing to answer with.
        T::Io(_) => session::FileFault::Denied,
    }
}

/// Open the shared folder (§7.3).
///
/// `Tree::open` creates the root if it is missing and, when it is empty, the
/// two folders a fresh vendor share holds — `Uploads [UL]` and
/// `Admin Dropbox [DB]`, whose bracketed tags are what §7.8 links a Folder
/// Access item to. It also canonicalises, which is the check every later path
/// resolution rests on. The **canonical** root is what gets logged, so a
/// mistyped `--root` that has just been created is visible in the first line
/// the daemon prints.
fn open_share(root: &Path) -> Result<Arc<Share>, String> {
    let tree = files_srv::Tree::open(root, true)
        .map_err(|e| format!("cannot share {}: {e}", root.display()))?;
    note(&format!("sharing {}", tree.root().display()));
    Ok(Arc::new(Share {
        tree: Arc::new(tree),
    }))
}

/// Run one logged-in control connection to its end (§6, §7).
fn run_session(state: Arc<State>, share: Option<Arc<Share>>, accepted: accept::Accepted) {
    // `no_share()` rather than an `Option`: a server with nothing shared is a
    // legitimate configuration and still has to *answer* a 400 and a 409 — with
    // `1/20`, which is what `impl/kdxsrv` does when `self.files is None`.
    // Leaving the client waiting is worse than any error code.
    let files: Arc<dyn session::FileService> = match share {
        Some(s) => s,
        None => session::no_share(),
    };
    if let Err(e) = session::serve(accepted, state, files) {
        // A session that ends badly is one connection's problem. It is logged
        // and nothing else happens: the peer is already gone or about to be.
        warn(&format!("session ended: {e}"));
    }
}

/// Run one file-transfer connection to its end (§7.4).
fn run_transfer(
    state: &State,
    share: Option<Arc<Share>>,
    accepted: accept::Accepted,
    user_id: u32,
) {
    let Some(share) = share else {
        // No `--root`, so there is nothing to transfer. The link is dropped
        // without a reply: it exists only because a 412 or a 415 was answered,
        // and a server with no share never answered one.
        warn(&format!(
            "transfer link for user {user_id} dropped: this server has no --root"
        ));
        return;
    };

    // §7.4: a transfer link authenticates by **user id**, so the privileges it
    // runs under are that session's — read out here, once, and carried on the
    // connection. `impl/kdxsrv` stashes the owner in `self._pending_transfer`
    // on the shared server object *while the handshake runs*, so two transfer
    // links handshaking at once swap owners and connection A enforces user B's
    // privileges. The key is still right, so it is not key confusion; it is
    // privilege confusion, and a low-privilege account can provoke it by
    // opening a link at the same moment an administrator does.
    let binding = state.with_user(user_id, |u| files_srv::TransferBinding {
        user_id,
        login: u.login.clone(),
        class_id: u.class_id,
        admin: u.is_owner,
        // §5.2: the account's **own** bitmap, materialised into the session at
        // login exactly as the vendor materialises one at `+0x44`, is what is
        // enforced from — not its class's.
        class_bitmap: u.perms,
    });
    let Some(who) = binding else {
        // The session went away between the handshake and here. Its transfer
        // key went with it, so this can only be a race, but it costs nothing
        // to say so.
        warn(&format!(
            "transfer link dropped: user {user_id} is no longer connected"
        ));
        return;
    };

    let acl = state.folder_access();
    let mut conn = accepted.conn;
    if let Err(e) = files_srv::serve_transfer(&mut conn, &share.tree, &acl, &who) {
        warn(&format!("transfer for {:?} ended: {e}", who.login));
    }
}

// ===========================================================================
// stopping
// ===========================================================================

/// The stop flag, and the trick that makes a blocking `accept()` notice it.
///
/// `TcpListener::accept` cannot be interrupted and `std` has no way to close a
/// listener out from under another thread. Setting the flag and then dialling
/// our own listener wakes it with one throwaway connection, which the accept
/// loop recognises by re-checking the flag before it reads anything.
struct Stop {
    raised: AtomicBool,
    /// Where to dial to wake the loop. Not the bind address: `0.0.0.0` is not
    /// a destination on every platform, so an unspecified bind is woken
    /// through loopback on the same port.
    wake: SocketAddr,
}

impl Stop {
    fn new(bound: SocketAddr) -> Stop {
        let wake = if bound.ip().is_unspecified() {
            match bound.ip() {
                IpAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), bound.port()),
                IpAddr::V6(_) => {
                    SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), bound.port())
                }
            }
        } else {
            bound
        };
        Stop {
            raised: AtomicBool::new(false),
            wake,
        }
    }

    fn raised(&self) -> bool {
        self.raised.load(Ordering::Relaxed)
    }

    /// Raise the flag and wake the accept loop.
    ///
    /// The connection is made with a timeout and its result ignored: if it
    /// fails the loop is either already gone or will notice the flag on its
    /// next accept, and a shutdown that hangs waiting to talk to itself would
    /// be worse than one that is a little late.
    fn raise(&self) {
        self.raised.store(true, Ordering::Relaxed);
        if let Ok(s) = TcpStream::connect_timeout(&self.wake, Duration::from_millis(500)) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }
}

/// Housekeeping. Everything here is a safety net, not a mechanism.
///
/// * **Expired bans** are dropped so the list does not grow forever (§7.10).
/// * **Sockets that have already failed a write** are shut down. A
///   [`state::Handle`] marks itself dead on the first failed write — a partial
///   frame cannot be resynchronised — but its session thread may be parked in a
///   blocking read that nothing will ever satisfy. Shutting the socket makes
///   that read return so the thread unwinds through its own cleanup and sends
///   its own 104. This deliberately does *not* call `State::reap_dead`: pulling
///   the entry out from under a live session thread would leave the departure
///   unannounced, and a user nobody was told had left is worse than one who
///   lingers for a moment.
/// * **The store** is written if anything changed. A no-op with
///   [`state::MemoryStore`], which is what runs today.
fn janitor(state: &Arc<State>, stop: &Arc<Stop>) {
    while !stop.raised() {
        // Sleep in slices so `quit` is felt within `STOP_POLL` rather than a
        // whole tick.
        let mut slept = Duration::ZERO;
        while slept < JANITOR_TICK && !stop.raised() {
            thread::sleep(STOP_POLL);
            slept += STOP_POLL;
        }
        if stop.raised() {
            return;
        }

        state.sweep_bans();
        for id in state.user_ids() {
            if let Some(h) = state.handle(id) {
                if h.is_dead() {
                    h.shutdown();
                }
            }
        }
        if let Err(e) = state.autosave() {
            // Left dirty on purpose: `autosave` retries on the next tick.
            warn(&format!("save failed: {e}"));
        }
    }
}

/// A few words typed on stdin, because there is no signal handler.
///
/// EOF ends this thread and **does not** stop the server: a daemon started with
/// its stdin on `/dev/null` — which is every `&` in every harness script in
/// `docker/` — would otherwise shut down the instant it started. Only the words
/// below do anything, so a stray keystroke cannot end a session either.
fn console(state: &Arc<State>, stop: &Arc<Stop>) {
    for line in io::stdin().lock().lines() {
        let Ok(line) = line else { return };
        match line.trim() {
            "" => {}
            "quit" | "stop" | "exit" => {
                note("stopping on console request");
                stop.raise();
                return;
            }
            "status" => {
                let (name, port) = state.with_config(|c| (c.name.clone(), c.port));
                note(&format!(
                    "{name:?} on port {port}: {} user(s), {} account(s), {} ban(s), \
                     {} handshake(s) in flight from {} address(es)",
                    state.user_count(),
                    state.account_count(),
                    state.bans().len(),
                    GATE.in_flight(),
                    PER_IP.sources()
                ));
                // **A limiter nobody can see is indistinguishable from a
                // server that loses messages.** That is not a hypothetical: the
                // reported defect *"kdx-server drops relayed chat under
                // load"* was this server answering `4/119` to 220 of 250 chat
                // lines, correctly and on the wire, while its own operator's
                // only view of it was a single history line written when the
                // run began. Both counters are printed every time, including
                // when they are zero — a zero is the answer to "is the
                // limiter eating my chat?", and a line that appears only when
                // something is wrong is a line nobody learns to look for.
                note(&format!(
                    "  flood budget: {} request(s) refused, {} fan-out(s) refused (4/119)",
                    session::refused_by_budget(),
                    session::refused_by_fanout()
                ));
            }
            "users" => {
                for id in state.user_ids() {
                    if let Some(line) = state.with_user(id, |u| {
                        format!(
                            "  {id}\t{:?}\t{:?}\t{}",
                            u.login,
                            u.name,
                            u.handle.address_string()
                        )
                    }) {
                        note(&line);
                    }
                }
            }
            "help" => note("commands: quit, status, users, help"),
            other => note(&format!("unknown console command {other:?}; try 'help'")),
        }
    }
}

/// Spawn a named thread and carry on if the OS says no.
///
/// A daemon that cannot start its janitor still serves connections, which is
/// better than one that refuses to start at all; the log line is what tells
/// anyone the safety net is missing.
fn spawn_named<F: FnOnce() + Send + 'static>(name: &str, f: F) {
    if let Err(e) = thread::Builder::new().name(name.to_string()).spawn(f) {
        warn(&format!("cannot start the {name} thread: {e}"));
    }
}

// ===========================================================================
// the log
//
// stderr, one line per event, timestamped. This is how anyone debugging a
// vendor client that will not log in sees what happened, so the interesting
// events are the boring ones: a connection, a refusal and why, a login, a
// departure.
// ===========================================================================

/// An event worth remembering: stderr **and** the server's own history, which
/// 180 Server History Join replays and 183 pushes live (§7.10).
///
/// Connections, logins, refusals and departures go here. Internal failures do
/// not: a history line is visible to any account with *View Server History*,
/// and our own I/O errors are not their business.
fn say(state: &State, line: impl Into<String>) {
    let line = line.into();
    stamped("", &line);
    state.say(line);
}

/// Operational chatter: stderr only.
fn note(line: &str) {
    stamped("", line);
}

/// Something went wrong. Still stderr, still one line — a daemon that writes a
/// backtrace into a pipe is a daemon nobody can read.
fn warn(line: &str) {
    stamped("warning: ", line);
}

/// A usage or startup failure, on the way to a non-zero exit.
fn fail(line: &str) {
    stamped("error: ", line);
}

fn stamped(prefix: &str, line: &str) {
    // A failed write to stderr is not worth a second failure, and it must never
    // panic: stderr can be a closed pipe, and `println!`-style panics on one.
    let _ = writeln!(io::stderr().lock(), "{} {prefix}{line}", Stamp::now());
}

/// `YYYY-MM-DDThh:mm:ssZ`, from `SystemTime` and integer arithmetic.
///
/// UTC, and no attempt at a local zone: a log that says `Z` is unambiguous
/// wherever it is read, and reading the host's zone database is not something
/// this crate is going to do without a dependency.
struct Stamp(u64);

impl Stamp {
    fn now() -> Stamp {
        Stamp(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                // A clock before 1970 is a broken clock, not a reason to fail.
                .unwrap_or(0),
        )
    }
}

impl fmt::Display for Stamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let secs = self.0 as i64;
        let days = secs.div_euclid(86_400);
        let sod = secs.rem_euclid(86_400);
        let (y, m, d) = civil_from_days(days);
        write!(
            f,
            "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
            sod / 3600,
            (sod % 3600) / 60,
            sod % 60
        )
    }
}

/// Days since 1970-01-01 to a civil date, by Howard Hinnant's published
/// algorithm. Pure integer arithmetic: no division by zero, no overflow for any
/// value a `u64` of seconds can produce, and so no panic.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Shift the epoch to 0000-03-01 so that the leap day lands at the end of
    // the year and every month has a fixed length from the start of it.
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11], March = 0
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

// ===========================================================================
// tests
//
// What is testable in this file is the command line and the clock; everything
// else is a socket. The seam functions are exercised by the modules on the
// other side of them — with one exception, which is why one test here builds a
// share and a roster entry: [`Share`] is a *copy* of the §7.8 checks
// `files_srv` makes, nothing on the far side exercises this copy, and the two
// diverging is precisely how the drop box leaked.
// ===========================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_string()).collect()
    }

    fn parsed(s: &[&str]) -> Args {
        match parse(&args(s)) {
            Ok(Action::Run(a)) => *a,
            other => panic!("expected a run, got {other:?}"),
        }
    }

    // --- --store, and where its passphrase may come from -------------------

    /// A temporary file holding `body`, removed on drop.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(tag: &str, body: &str) -> TempFile {
            let mut p = std::env::temp_dir();
            p.push(format!(
                "kadexd-arg-{tag}-{}-{:?}",
                std::process::id(),
                std::thread::current().id()
            ));
            std::fs::write(&p, body).expect("a temp file");
            TempFile(p)
        }
        fn path(&self) -> String {
            self.0.display().to_string()
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// The three ways `--store` can be wrong, each an error rather than a
    /// default.
    #[test]
    fn a_store_without_a_passphrase_is_an_error_and_never_an_unencrypted_file() {
        // No passphrase anywhere.
        let e = resolve_store(Some("/tmp/s".into()), None, None).expect_err("no passphrase");
        assert!(e.contains(STORE_PASSPHRASE_ENV), "{e}");
        assert!(e.contains("no unencrypted store"), "{e}");

        // A passphrase and no store: silently discarded otherwise, and the
        // operator would believe the server was persistent.
        let e = resolve_store(None, None, Some("pw".into())).expect_err("no --store");
        assert!(e.contains("--store"), "{e}");

        // Both sources at once: one would win and the other would look as
        // though it had not been read.
        let f = TempFile::new("both", "from-the-file");
        let e = resolve_store(Some("/tmp/s".into()), Some(f.path()), Some("from-the-env".into()))
            .expect_err("two sources");
        assert!(e.contains("pass one"), "{e}");

        // Neither: no store, no error. This is what every existing invocation
        // does and it must go on meaning `MemoryStore`.
        assert_eq!(resolve_store(None, None, None).expect("no store"), None);
    }

    /// Both sources work, and the file's trailing newline handling is the
    /// thing to get right.
    #[test]
    fn a_passphrase_comes_from_the_environment_or_from_a_file() {
        let got = resolve_store(Some("/tmp/s".into()), None, Some("from-the-env".into()))
            .expect("the env")
            .expect("a store");
        assert_eq!(got, (PathBuf::from("/tmp/s"), "from-the-env".to_string()));

        // `printf '%s\n' "$PW"` and `printf '%s' "$PW"` have to mean the same
        // passphrase, so exactly one trailing newline is dropped.
        for (body, want) in [
            ("secret\n", "secret"),
            ("secret", "secret"),
            // Two newlines means the passphrase ends in one. Dropping both
            // would make a file written by `echo` twice unusable.
            ("secret\n\n", "secret\n"),
            // And nothing else is trimmed: a passphrase that ends in a space
            // is a passphrase, and one that had been silently trimmed would
            // be un-diagnosable — the file opens for nobody and says only
            // that the passphrase is wrong.
            ("secret \n", "secret "),
            ("  padded  ", "  padded  "),
            // An empty file is an empty passphrase, which is a passphrase.
            ("", ""),
        ] {
            let f = TempFile::new("pw", body);
            let got = resolve_store(Some("/tmp/s".into()), Some(f.path()), None)
                .unwrap_or_else(|e| panic!("{body:?}: {e}"))
                .expect("a store");
            assert_eq!(got.1, want, "from a file holding {body:?}");
        }

        // A file that is not there names itself.
        let e = resolve_store(Some("/tmp/s".into()), Some("/nonexistent/pw".into()), None)
            .expect_err("no such file");
        assert!(e.contains("--store-passphrase-file"), "{e}");
        assert!(e.contains("/nonexistent/pw"), "{e}");
    }

    /// The flags reach the parser, in both spellings.
    #[test]
    fn the_store_flags_parse() {
        let f = TempFile::new("parse", "from-the-file\n");
        let a = parsed(&["--store", "/tmp/state.kdx", "--store-passphrase-file", &f.path()]);
        assert_eq!(
            a.store,
            Some((PathBuf::from("/tmp/state.kdx"), "from-the-file".to_string()))
        );
        let a = parsed(&[
            "--store=/tmp/state.kdx",
            &format!("--store-passphrase-file={}", f.path()),
        ]);
        assert_eq!(a.store.expect("a store").0, PathBuf::from("/tmp/state.kdx"));

        // Nothing given, nothing set — the default every existing invocation
        // gets.
        assert_eq!(parsed(&[]).store, None);

        // And each needs a value.
        for flag in ["--store", "--store-passphrase-file"] {
            assert!(parse(&args(&[flag])).is_err(), "{flag} took no value");
        }
    }

    /// `--admin-password-file` reads the way the passphrase file does: one
    /// trailing newline dropped and nothing else, and never beside the
    /// argument form.
    #[test]
    fn the_admin_password_may_come_from_a_file() {
        for (body, want) in [("pw\n", "pw"), ("pw", "pw"), ("pw\n\n", "pw\n"), (" pw \n", " pw ")] {
            let f = TempFile::new("adminpw", body);
            let a = parsed(&["--admin", "root", "--admin-password-file", &f.path()]);
            assert_eq!(
                a.admin,
                Some(("root".to_string(), want.to_string())),
                "from a file holding {body:?}"
            );
        }
        let f = TempFile::new("adminpw-both", "pw\n");
        // Both forms at once: one would silently lose.
        let e = parse(&args(&[
            "--admin",
            "root",
            "--admin-password",
            "pw",
            "--admin-password-file",
            &f.path(),
        ]))
        .expect_err("both forms");
        assert!(e.contains("pass one"), "{e}");
        // The file without --admin is the same mistake as the argument without.
        assert!(parse(&args(&["--admin-password-file", &f.path()])).is_err());
        // A file that is not there names itself.
        let e = parse(&args(&["--admin", "root", "--admin-password-file", "/nonexistent/pw"]))
            .expect_err("no such file");
        assert!(e.contains("--admin-password-file"), "{e}");
        assert!(parse(&args(&["--admin-password-file"])).is_err(), "took no value");
    }

    #[test]
    fn a_descriptor_famine_is_waited_out_and_never_counted_as_a_broken_listener() {
        // The distinction this asserts is the whole safety of
        // `ACCEPT_FAILURES_MAX`. Running out of descriptors is reachable by any
        // peer -- open sockets, say nothing -- so counting it towards the
        // give-up budget hands a stranger the decision of when this daemon
        // stops listening. Measured before the split: 64 consecutive EMFILEs
        // retired the listener in about 16 seconds, and `run` then returned
        // `Ok(())`, so the process exited 0 and `Restart=on-failure` read the
        // corpse as a success.
        //
        // EMFILE and ENFILE have no stable `ErrorKind`, which is exactly why
        // they are matched by number and why this test exists.
        for raw in [24 /* EMFILE */, 23 /* ENFILE */] {
            assert!(
                accept_failure_is_transient(&io::Error::from_raw_os_error(raw)),
                "errno {raw} is load, not damage"
            );
        }
        for kind in [io::ErrorKind::ConnectionAborted, io::ErrorKind::Interrupted] {
            assert!(
                accept_failure_is_transient(&io::Error::from(kind)),
                "{kind:?} is ordinary"
            );
        }

        // And the other half: an unexplained failure must still count, or the
        // cap protects nothing and a permanently broken listener becomes a hot
        // spin that pins a core and fills a disk.
        for kind in [
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::AddrNotAvailable,
            io::ErrorKind::InvalidInput,
        ] {
            assert!(
                !accept_failure_is_transient(&io::Error::from(kind)),
                "{kind:?} says nothing about load and must be counted"
            );
        }
    }

    #[test]
    fn the_session_caps_are_flags_with_zero_meaning_no_limit() {
        // Defaults, so a server that is never configured is still bounded:
        // before these existed, 301 sessions from one address on one account
        // were admitted in 0.42 s, and each one is a socket and a thread.
        let d = ServerConfig::default();
        assert_eq!(d.max_sessions_per_ip, 32);
        assert_eq!(d.max_sessions_per_account, 8);

        let a = parsed(&[
            "--max-sessions-per-ip",
            "4",
            "--max-sessions-per-account",
            "0",
        ]);
        assert_eq!(a.max_sessions_per_ip, Some(4));
        // Zero is a legal value meaning "no limit", which is why the flag
        // parses rather than falling back to a default: a typo that silently
        // became a default would be a limit the operator believes is in force.
        assert_eq!(a.max_sessions_per_account, Some(0));

        assert!(parse(&args(&["--max-sessions-per-ip", "lots"])).is_err());
        assert!(parse(&args(&["--max-sessions-per-ip", "-1"])).is_err());
    }

    #[test]
    fn the_default_is_every_interface_on_10700() {
        // The vendor client in a container reaches the host on a real
        // interface, never on loopback. This is the whole reason for the
        // default and it is worth a test that fails loudly if someone
        // "hardens" it to 127.0.0.1.
        let a = parsed(&[]);
        assert!(a.listen.ip().is_unspecified());
        assert_eq!(a.listen.port(), state::PORT);
        assert_eq!(a.listen.port(), 10700);
    }

    #[test]
    fn listen_accepts_the_four_spellings() {
        assert_eq!(parsed(&["--listen", "127.0.0.1:1"]).listen.port(), 1);
        assert_eq!(parsed(&["--listen=127.0.0.1:2"]).listen.port(), 2);
        assert!(parsed(&["--listen", "3"]).listen.ip().is_unspecified());
        assert!(parsed(&["--listen", ":4"]).listen.ip().is_unspecified());
        assert_eq!(parsed(&["--listen", ":4"]).listen.port(), 4);
    }

    #[test]
    fn a_flag_with_no_value_is_an_error_and_not_an_empty_string() {
        // `--admin-password` swallowing the end of the line would create an
        // account with no password and say nothing about it.
        for flag in ["--listen", "--root", "--name", "--admin", "--admin-password"] {
            assert!(parse(&args(&[flag])).is_err(), "{flag} took no value");
        }
    }

    #[test]
    fn admin_needs_both_halves() {
        assert!(parse(&args(&["--admin", "root"])).is_err());
        assert!(parse(&args(&["--admin-password", "pw"])).is_err());
        let a = parsed(&["--admin", "root", "--admin-password", "pw"]);
        assert_eq!(a.admin, Some(("root".to_string(), "pw".to_string())));
        // An empty password is allowed, because the vendor allows one — but it
        // has to be asked for explicitly.
        let a = parsed(&["--admin", "root", "--admin-password", ""]);
        assert_eq!(a.admin, Some(("root".to_string(), String::new())));
    }

    #[test]
    fn a_login_the_opener_cannot_carry_is_refused_at_the_door() {
        // §4.1a: 3..=31 bytes. An account outside that window can be created
        // and then never logged into, and the failure has nothing to say.
        for bad in ["ab", "x".repeat(32).as_str(), "has:colon"] {
            assert!(
                parse(&args(&["--admin", bad, "--admin-password", "pw"])).is_err(),
                "{bad:?} was accepted"
            );
        }
    }

    #[test]
    fn unknown_flags_are_errors() {
        assert!(parse(&args(&["--lisen", "1"])).is_err());
        assert!(parse(&args(&["subcommand"])).is_err());
    }

    #[test]
    fn help_and_version_win_wherever_they_appear() {
        assert!(matches!(
            parse(&args(&["--root", "/tmp", "--help"])),
            Ok(Action::Help)
        ));
        assert!(matches!(parse(&args(&["-V"])), Ok(Action::Version)));
    }

    #[test]
    fn the_clock_reads_back() {
        // Three dates that catch the usual off-by-ones: the epoch, a leap day,
        // and a year boundary an hour before midnight.
        assert_eq!(Stamp(0).to_string(), "1970-01-01T00:00:00Z");
        assert_eq!(Stamp(951_782_400).to_string(), "2000-02-29T00:00:00Z");
        assert_eq!(Stamp(1_735_689_599).to_string(), "2024-12-31T23:59:59Z");
        assert_eq!(Stamp(1_755_734_400).to_string(), "2025-08-21T00:00:00Z");
    }

    #[test]
    fn the_wake_address_is_dialable() {
        // `0.0.0.0` is not a destination on every platform, so an unspecified
        // bind has to be woken through loopback or `quit` hangs until the next
        // connection arrives.
        let s = Stop::new("0.0.0.0:10700".parse().expect("a literal address"));
        assert_eq!(s.wake, "127.0.0.1:10700".parse().expect("loopback"));
        let s = Stop::new("[::]:10700".parse().expect("a literal address"));
        assert_eq!(s.wake, "[::1]:10700".parse().expect("loopback"));
        // A concrete bind is dialled where it was bound.
        let s = Stop::new("10.0.0.1:1".parse().expect("a literal address"));
        assert_eq!(s.wake, "10.0.0.1:1".parse().expect("the same address"));
    }

    #[test]
    fn raising_stop_wakes_a_blocked_accept() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let bound = listener.local_addr().expect("bound");
        let stop = Arc::new(Stop::new(bound));
        let state = Arc::new(State::in_memory(ServerConfig::default()));

        let s = Arc::clone(&stop);
        let waker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            s.raise();
        });
        // Without the wake-up connection this blocks until the test harness
        // gives up.
        accept_loop(&listener, &state, None, &stop).expect("a stop is not a failure");
        waker.join().expect("the waker thread");
        assert!(stop.raised());
    }

    // --- the unauthenticated denial of service ----------------------------

    #[test]
    fn one_address_cannot_take_the_whole_gate() {
        // The measured attack: 64 sockets from one host, zero bytes sent, and
        // 165 of 167 logins refused over 45 seconds. A slot is now per source
        // as well as global, so those 64 sockets hold `MAX_IN_FLIGHT_PER_IP`
        // and the rest of the gate stays open.
        let gate = PeerGate::new(3);
        let a: IpAddr = "10.0.0.1".parse().expect("a literal address");
        let b: IpAddr = "10.0.0.2".parse().expect("a literal address");

        let held: Vec<PeerSlot<'_>> = (0..3)
            .map(|i| match gate.enter(a) {
                Entry::Slot(s) => s,
                Entry::Full { .. } => panic!("slot {i}"),
            })
            .collect();
        // Refused — and only the first refusal is worth a log line, or a flood
        // of 37,000 sockets is a flood of 37,000 disk writes.
        assert!(matches!(gate.enter(a), Entry::Full { first: true }));
        assert!(matches!(gate.enter(a), Entry::Full { first: false }));
        // …and the flood does not touch anybody else's share.
        let other = match gate.enter(b) {
            Entry::Slot(s) => s,
            Entry::Full { .. } => panic!("a different address is unaffected"),
        };

        drop(held);
        drop(other);
        // Every row goes when it counts nothing: the table is the live set and
        // not a memory of every address ever seen, which would be a second
        // denial of service reached from the same sockets. The "already told
        // you" flag goes with it, so a source that stops and comes back is
        // announced again.
        assert_eq!(gate.sources(), 0);
        let back = gate.enter(a);
        assert!(matches!(back, Entry::Slot(_)), "a freed slot is reusable");
        let _keep: Vec<PeerSlot<'_>> = [back, gate.enter(a), gate.enter(a)]
            .into_iter()
            .filter_map(|e| match e {
                Entry::Slot(s) => Some(s),
                Entry::Full { .. } => None,
            })
            .collect();
        assert!(matches!(gate.enter(a), Entry::Full { first: true }));
    }

    #[test]
    fn the_busy_line_is_said_at_most_once_an_interval() {
        // The other half of "a refusal must not cost a disk write": the global
        // gate's refusal belongs to no one source, so it is throttled by the
        // clock instead.
        let t = Throttle::new(Duration::from_secs(3600));
        assert!(t.ready(), "the first one is the news");
        assert!(!t.ready());
        assert!(!t.ready());
        // A zero interval is not a special case: it just always fires.
        let always = Throttle::new(Duration::from_secs(0));
        assert!(always.ready());
        assert!(always.ready());
    }

    #[test]
    fn one_ipv6_peer_cannot_walk_around_the_cap_with_its_own_prefix() {
        // A /64 is the smallest block anybody is assigned, so counting IPv6
        // *addresses* would cap nothing: the peer just picks another one.
        let a: IpAddr = "2001:db8:1:2::1".parse().expect("a literal address");
        let b: IpAddr = "2001:db8:1:2:ffff:ffff:ffff:ffff"
            .parse()
            .expect("a literal address");
        let elsewhere: IpAddr = "2001:db8:1:3::1".parse().expect("a literal address");
        assert_eq!(source_key(a), source_key(b), "the same /64 is one source");
        assert_ne!(source_key(a), source_key(elsewhere));

        let gate = PeerGate::new(1);
        let _held = match gate.enter(a) {
            Entry::Slot(s) => s,
            Entry::Full { .. } => panic!("the first"),
        };
        assert!(
            matches!(gate.enter(b), Entry::Full { .. }),
            "another address in the same /64"
        );
        assert!(
            matches!(gate.enter(elsewhere), Entry::Slot(_)),
            "a different /64"
        );

        // An IPv4 peer on a dual-stack listener arrives as `::ffff:a.b.c.d`.
        // Masking that would fold every IPv4 client in the world onto `::` and
        // give the lot of them one cap between them.
        let mapped: IpAddr = "::ffff:10.0.0.1".parse().expect("a literal address");
        assert_eq!(
            source_key(mapped),
            "10.0.0.1".parse::<IpAddr>().expect("a literal address")
        );
        assert_ne!(
            source_key(mapped),
            source_key("::ffff:10.0.0.2".parse().expect("a literal address"))
        );
    }

    #[test]
    fn a_silent_peer_is_dropped_without_waiting_for_the_handshake() {
        // The gap this closes: the gate slot was taken before a byte was read
        // and released only when the handshake ended, so a peer that never
        // spoke held it for the full `accept::HANDSHAKE_DEADLINE` (30 s) at a
        // cost of one connection and no bytes.
        let l = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = l.local_addr().expect("bound");

        // Says nothing at all.
        let _mute = TcpStream::connect(addr).expect("connect");
        let (server, _) = l.accept().expect("accept");
        let started = Instant::now();
        let budget = Duration::from_millis(200);
        assert!(wait_for_first_byte(&server, budget).is_err());
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "a silent peer must not cost anything like a handshake deadline"
        );

        // One byte is enough to be a peer that is talking: the dribble defence
        // in `accept.rs` takes it from here, and the byte is still there for
        // the opener because this is a peek and not a read.
        let mut talker = TcpStream::connect(addr).expect("connect");
        talker.write_all(b"K").expect("a byte");
        let (server, _) = l.accept().expect("accept");
        assert!(wait_for_first_byte(&server, budget).is_ok());
        let mut back = [0u8; 1];
        {
            use std::io::Read;
            server
                .set_read_timeout(Some(Duration::from_secs(5)))
                .expect("a timeout");
            (&server).read_exact(&mut back).expect("the peeked byte");
        }
        assert_eq!(&back, b"K", "the peek must not consume the opener");

        // A peer that hangs up without speaking is not worth a handshake
        // either, and it is worth a different log line.
        let gone = TcpStream::connect(addr).expect("connect");
        let (server, _) = l.accept().expect("accept");
        drop(gone);
        assert!(wait_for_first_byte(&server, budget).is_err());
    }

    /// `LOGIN:PASSWORD:CLASS`, and which colon belongs to which field.
    #[test]
    fn an_account_spec_splits_login_left_and_class_right() {
        let a = parse_account("bob:hunter2:user").expect("a plain spec");
        assert_eq!(a.login, "bob");
        assert_eq!(a.password, "hunter2");
        assert_eq!(a.class_id, privileges::USER_CLASS);

        // The whole reason for splitting from both ends: a password may hold
        // colons, and a rule that took the SECOND colon would silently give
        // this account the password "a" and refuse the class "b:c".
        let a = parse_account("bob:a:b:c:guest").expect("colons in the password");
        assert_eq!((a.login.as_str(), a.password.as_str()), ("bob", "a:b:c"));
        assert_eq!(a.class_id, privileges::GUEST_CLASS);

        // An empty password is legal and warned about at seed time, as
        // `--admin-password ''` is.
        assert_eq!(parse_account("bob::user").expect("empty").password, "");

        // Class by name, in any case, and by number for the nine customs.
        for (spec, want) in [
            ("bob:p:admin", privileges::ADMIN_CLASS),
            ("bob:p:Administrator", privileges::ADMIN_CLASS),
            ("bob:p:GUEST", privileges::GUEST_CLASS),
            ("bob:p:0", privileges::ADMIN_CLASS),
            ("bob:p:11", 11),
        ] {
            assert_eq!(parse_account(spec).expect(spec).class_id, want, "{spec}");
        }

        // The grant suffix, which is what lets a test ask an exact question.
        let a = parse_account("bob:pw:guest+delete").expect("one grant");
        assert_eq!(a.grants, vec![("delete", true)]);
        let a = parse_account("bob:pw:guest+delete,RENAME , move").expect("three");
        assert_eq!(
            a.grants,
            vec![("delete", true), ("rename", true), ("move", true)]
        );
        // A `-` takes one away, which is how an account ends up with exactly
        // one file privilege.
        let a = parse_account("bob:pw:guest+delete,-upload,-download").expect("mixed");
        assert_eq!(
            a.grants,
            vec![("delete", true), ("upload", false), ("download", false)]
        );
        assert!(parse_account("bob:pw:guest+").expect("an empty list").grants.is_empty());

        for bad in [
            "bob",                  // no colon at all
            "bob:pw",               // only one
            "bob:pw:wheel",         // a class nobody has
            "bob:pw:guest+fly",     // a privilege nobody has
            "bob:pw:12",            // past the twelve a stock server ships
            "bob:pw:-1",
            "b:pw:user",            // a login under the 3-byte floor (§4.1a)
            ":pw:user",
        ] {
            assert!(parse_account(bad).is_err(), "{bad:?} should be refused");
        }
    }

    /// A seeded `:admin` gets the class's bits and is **not** the owner.
    ///
    /// The distinction the §7.8 gate turns on: `Share::who` reads `is_owner`,
    /// and only that flag bypasses the folder ACL. An account seeded into the
    /// Administrator class has every account-bitmap privilege and is still
    /// subject to folder access, which is what makes it useful for testing.
    #[test]
    fn a_seeded_account_takes_its_class_but_never_the_owner_flag() {
        let state = State::in_memory(ServerConfig::default());
        seed_account(
            &state,
            &SeedAccount {
                login: "boss".to_string(),
                password: "pw".to_string(),
                class_id: privileges::ADMIN_CLASS,
                grants: Vec::new(),
            },
        )
        .expect("seeded");
        let a = state.account("boss").expect("it is there");
        assert_eq!(a.class_id, privileges::ADMIN_CLASS);
        assert_eq!(a.perms, privileges::STOCK_ADMINISTRATOR, "the class template");
        assert!(!a.is_owner, "a class is not the owner flag");

        // And a User-class account gets User's bitmap, which is the fixture
        // every privilege test on this server depends on: it may upload and it
        // may not move, rename or delete (§7.5).
        seed_account(
            &state,
            &SeedAccount {
                login: "plain".to_string(),
                password: "pw".to_string(),
                class_id: privileges::USER_CLASS,
                grants: Vec::new(),
            },
        )
        .expect("seeded");
        let u = state.account("plain").expect("it is there");
        assert!(privileges::has_bit(&u.perms, privileges::bit::UPLOAD));
        for denied in [
            privileges::bit::MOVE,
            privileges::bit::RENAME,
            privileges::bit::DELETE,
            privileges::bit::CREATE_ALIAS,
            privileges::bit::MODIFY_SERVER_SETTINGS,
        ] {
            assert!(!privileges::has_bit(&u.perms, denied), "User must not hold {denied:?}");
        }
    }

    #[test]
    fn the_seeded_admin_is_the_protected_owner() {
        let state = State::in_memory(ServerConfig::default());
        seed_admin(&state, "root", "pw").expect("seeded");
        let a = state.account("root").expect("stored");
        assert!(a.is_owner);
        assert!(a.protected(), "§7.5: the owner carries Protected Account");
        assert!(privileges::has_bit(&a.perms, privileges::bit::LOGIN));
        // The account `--admin` creates has to be able to *use* this server,
        // and for two bits it could not. Both were `state::Account::owner`'s to
        // fix and both are fixed; this is the check that says so from the side
        // that creates the account.
        //
        //   * §7.5 byte 9 `0x40` is what the 505 Get Account Class List
        //     handler tests (`session.rs`). `privileges::ALL` is folded from
        //     `BITS`, which deliberately omits this position because its label
        //     is inferred — so the only account kadexd could create was refused
        //     its own class list, and the vendor client's Create Newsgroup
        //     stayed greyed out. The stock Administrator class carries byte
        //     9 = 0xe0, so a real server's administrator holds it.
        assert!(
            privileges::has_bit(&a.perms, privileges::bit::UNNAMED_9_40),
            "the owner must be able to read the account class list (505)"
        );
        //   * §7.5 byte 7 `0x02` *Dont Show Greeting* is a restriction that
        //     `ALL` set, so `--admin` never saw `--greeting` — no 107 at login
        //     and nothing back from a 112. The stock Administrator's byte 7 is
        //     0x0d, which does not have it.
        assert!(
            !privileges::has_bit(&a.perms, privileges::bit::DONT_SHOW_GREETING),
            "the owner must be shown the greeting (§7.9, §7.10)"
        );
        // The password is gone: only the §4.4 master key is kept.
        assert_eq!(a.master, kdx_proto::master_key(b"pw"));
        // A second one with the same login is refused rather than overwriting.
        assert!(seed_admin(&state, "root", "pw2").is_err());
    }

    #[test]
    fn the_key_lookup_folds_case_and_refuses_everything_else() {
        // §4.3 `CONFIRMED`: the vendor's login comparison is
        // case-insensitive. `impl/kdxsrv` is case-*sensitive*; protocol.md
        // wins, and this is the test that says so.
        let state = State::in_memory(ServerConfig::default());
        state
            .create_account(Account::from_password("Alice", b"pw", ""))
            .expect("created");
        let keys = AccountKeys { state: &state };

        let found = keys.key_for(&login_opener(b"alice")).expect("case-folded");
        assert_eq!(found.master, kdx_proto::master_key(b"pw"));
        assert_eq!(
            found.identity,
            // The **store's** spelling, not the peer's.
            Identity::Account {
                login: "Alice".to_string()
            }
        );
        assert!(keys.key_for(&login_opener(b"Alice")).is_some());
        assert!(keys.key_for(&login_opener(b"bob")).is_none());
        // Not UTF-8: refused rather than folded onto U+FFFD, where two
        // distinct logins would collide into one.
        assert!(keys.key_for(&login_opener(&[0xff, 0xfe, 0xfd])).is_none());
        // No live session, so no transfer key (§7.4).
        let mut t = login_opener(b"");
        t.shape = OpenerShape::Transfer { user_id: 7 };
        assert!(keys.key_for(&t).is_none());
        // Guest and voice openers are refused, not guessed at.
        let mut g = login_opener(b"");
        g.shape = OpenerShape::NoLogin;
        assert!(keys.key_for(&g).is_none());
    }

    #[test]
    fn an_account_without_can_login_is_refused_like_a_wrong_password() {
        // §7.5, byte 0 bit 0x08. Fails closed: the refusal is the same
        // subtype-0x01 every other failure gets, so it is not an oracle.
        let state = State::in_memory(ServerConfig::default());
        let mut a = Account::from_password("nolo", b"pw", "");
        a.perms[0] &= !0x08;
        state.create_account(a).expect("created");
        let keys = AccountKeys { state: &state };
        assert!(keys.key_for(&login_opener(b"nolo")).is_none());
    }

    #[test]
    fn an_account_that_inherits_can_login_from_its_class_is_admitted() {
        // The vendor's own stock `guest` ships with an all-zero **pair** — no
        // privilege values and no override mask — and takes everything from
        // its class (`captures/accounts/EVIDENCE.txt`, the two-bitmap section).
        // Byte 0 `0x08` *Can Login* is not in its record at all; it is in the
        // Guest class, whose byte 0 is `0x28` like all three stock classes.
        //
        // So the gate below this test's subject **must** read the effective
        // bitmap. Reading `account.perms` refuses every account the vendor's
        // editor creates with an inheriting mask — fail-closed, and completely
        // silent: the peer gets the same subtype-0x01 a wrong password gets,
        // and the operator sees an account that exists, lists, and cannot log
        // in. It is the one gate that was still on the raw values after the
        // override mask landed in `state.rs`.
        let state = State::in_memory(ServerConfig::default());
        let mut a = Account::from_password("inherit", b"pw", "");
        a.perms = [0u8; privileges::PERM_LEN];
        a.perms_mask = [0u8; privileges::PERM_LEN];
        a.class_id = privileges::GUEST_CLASS;
        state.create_account(a).expect("created");

        // The premise, asserted rather than assumed: the record itself does
        // not carry the bit, and the effective bitmap does.
        let stored = state.account("inherit").expect("stored");
        assert!(
            !privileges::has_bit(&stored.perms, privileges::bit::LOGIN),
            "the record's own values must not carry Can Login, or this proves nothing"
        );
        assert!(privileges::has_bit(
            &state.effective_perms(&stored),
            privileges::bit::LOGIN
        ));

        let keys = AccountKeys { state: &state };
        assert!(
            keys.key_for(&login_opener(b"inherit")).is_some(),
            "an account inheriting Can Login from its class must be admitted"
        );
    }

    #[test]
    fn a_class_that_withholds_can_login_refuses_an_inheriting_account() {
        // The other direction, so the test above cannot be satisfied by a gate
        // that simply stopped checking. Same all-zero pair, but the class is
        // edited to drop byte 0 `0x08`, and the account must be refused.
        let state = State::in_memory(ServerConfig::default());
        let guest = state.class(privileges::GUEST_CLASS).expect("stock class");
        let mut withheld = guest.perms;
        withheld[0] &= !0x08;
        state
            .set_class(privileges::GUEST_CLASS, guest.name, withheld, "root")
            .expect("class edited");
        let mut a = Account::from_password("nolo2", b"pw", "");
        a.perms = [0u8; privileges::PERM_LEN];
        a.perms_mask = [0u8; privileges::PERM_LEN];
        a.class_id = privileges::GUEST_CLASS;
        state.create_account(a).expect("created");
        let keys = AccountKeys { state: &state };
        assert!(keys.key_for(&login_opener(b"nolo2")).is_none());
    }

    // --- the greeting (§7.9, §7.10) ---------------------------------------

    #[test]
    fn a_greeting_comes_from_one_flag_or_the_other_and_never_both() {
        // No flag is no greeting, which is what makes `session::serve` skip the
        // 107 push entirely.
        assert_eq!(parsed(&[]).greeting, "");
        assert_eq!(parsed(&["--greeting", "hello"]).greeting, "hello");
        // Several lines is the ordinary case: §7.9's greeting is a message of
        // the day and a real server returns one "exactly, newline included".
        assert_eq!(parsed(&["--greeting", "a\nb"]).greeting, "a\nb");
        // Both would make one of them vanish silently.
        assert!(parse(&args(&["--greeting", "x", "--greeting-file", "y"])).is_err());
        // A file that is not there fails the start, not the first login.
        assert!(parse(&args(&["--greeting-file", "/no/such/kadexd-greeting"])).is_err());
    }

    #[test]
    fn a_greeting_file_keeps_its_newlines_but_not_the_last_one() {
        let dir = TempDir::new("greeting");
        let path = dir.0.join("motd.txt");
        let name = path.to_string_lossy().into_owned();

        std::fs::write(&path, "line one\nline two\n").expect("write");
        assert_eq!(
            parsed(&["--greeting-file", name.as_str()]).greeting,
            "line one\nline two"
        );
        // CRLF too: a stray CR is a visible box in the vendor client's dialog.
        std::fs::write(&path, "one\r\ntwo\r\n").expect("write");
        assert_eq!(
            parsed(&["--greeting-file", name.as_str()]).greeting,
            "one\r\ntwo"
        );
        // Not UTF-8: refused rather than lossily converted, which would put a
        // U+FFFD in front of every user who logs in (protocol.md §2).
        std::fs::write(&path, [0xff, 0xfe, 0xfd]).expect("write");
        assert!(parse(&args(&["--greeting-file", name.as_str()])).is_err());
    }

    #[test]
    fn a_greeting_too_large_for_a_107_is_refused_at_the_door() {
        // The 107 is pushed inside the login sequence and its `?` fails the
        // login, so an unsendable greeting would refuse every account on the
        // server and give no reason.
        let big = "x".repeat(ServerConfig::default().max_payload as usize);
        assert!(parse(&args(&["--greeting", &big])).is_err());
    }

    // --- the §7.8 drop box, on the control link ---------------------------

    #[test]
    fn a_drop_box_does_not_answer_409_about_what_is_inside_it() {
        // The leak this replaced: `info` gated on `see_folder` evaluated on the
        // item's own path, `folder_access_for` keys on `path.first()`, and the
        // drop box's own mask **has** `see_folder`. So a 409 for
        // `Admin Dropbox [DB]/secret.txt` came back as a 410 carrying the size
        // and both timestamps — for any account, silently, because a 410 is a
        // success and nothing logs one.
        let dir = TempDir::new("dropbox");
        let share = open_share(dir.0.as_path()).expect("a share");
        let state = State::in_memory(ServerConfig::default());
        let db = "Admin Dropbox [DB]";
        std::fs::write(dir.0.join(db).join("secret.txt"), b"hi").expect("a file in the drop box");
        std::fs::write(dir.0.join("public.txt"), b"hi").expect("a file in the root");

        let (user, _keepalive) = joined(&state, 1, false);
        let (owner, _keepalive2) = joined(&state, 2, true);
        let inside = comps(&[db, "secret.txt"]);

        use session::FileService;
        assert!(
            matches!(
                share.info(&state, user, &inside),
                Err(session::FileFault::Denied)
            ),
            "§7.8: a drop box is a folder whose contents cannot be read back"
        );
        // The listing said the same thing before this fix and still does.
        assert!(share
            .list(&state, user, &comps(&[db]))
            .expect("a listing")
            .is_empty());

        // Everything that was legitimate stays legitimate: the drop box itself
        // is visible in the root listing, so its own 409 is answered…
        assert_eq!(
            share.info(&state, user, &comps(&[db])).expect("the drop box").name,
            db
        );
        // …the root answers…
        assert!(share.info(&state, user, &[]).is_ok());
        // …an ordinary file answers…
        assert_eq!(
            share
                .info(&state, user, &comps(&["public.txt"]))
                .expect("a file in the root")
                .size,
            2
        );
        // …and an administrator, who is not subject to the folder ACL, still
        // sees inside the drop box.
        assert_eq!(
            share.info(&state, owner, &inside).expect("the owner sees it").name,
            "secret.txt"
        );
    }

    #[test]
    fn a_drop_box_is_the_drop_box_however_it_is_spelled() {
        // **The demonstrated bypass.** §7.8 links an item to a folder by name,
        // and `folder_access_for` compared that name to the path the *client*
        // typed. `admin dropbox [db]` matched no item, fell through to
        // `[Default]` — whose stock mask grants see-folder, see-folder-content
        // and read-files to every class — and then resolved into the real drop
        // box on any case-insensitive filesystem. A Guest read the drop box
        // with a listing and downloaded from it.
        let dir = TempDir::new("spelling");
        let share = open_share(dir.0.as_path()).expect("a share");
        let state = State::in_memory(ServerConfig::default());
        let db = "Admin Dropbox [DB]";
        std::fs::write(dir.0.join(db).join("secret.txt"), b"hi").expect("a file in the drop box");
        let (user, _keepalive) = joined(&state, 1, false);
        let (owner, _keepalive2) = joined(&state, 2, true);

        use session::FileService;
        // The spelling that always worked.
        assert!(share
            .list(&state, user, &comps(&[db]))
            .expect("a listing")
            .is_empty());

        // The rule that was applied, kept here so this test cannot pass
        // vacuously: asked about the *spelling*, §7.8 hands the misspelling to
        // `[Default]`, which permits everything the drop box denies.
        let shouted = comps(&["admin dropbox [db]"]);
        let acl = state.folder_access();
        let asked = |p: &[String], privilege| {
            files_srv::may_in_folder(&acl, false, privileges::USER_CLASS, p, privilege)
        };
        assert!(
            asked(&shouted, "see_folder_content"),
            "the misspelling really does fall through to [Default]"
        );
        assert!(
            !asked(&comps(&[db]), "see_folder_content"),
            "and the drop box really does deny it"
        );

        // `Tree::list` is case-insensitive here only because the filesystem is;
        // where it is not, this half of the test proves nothing and the symlink
        // below still does.
        if share.tree.list(&shouted).is_ok() {
            assert!(
                share
                    .list(&state, user, &shouted)
                    .expect("a listing")
                    .is_empty(),
                "§7.8: the drop box governs its own contents under any spelling"
            );
            assert!(
                matches!(
                    share.info(&state, user, &comps(&["admin dropbox [db]", "secret.txt"])),
                    Err(session::FileFault::Denied)
                ),
                "and a 409 must not read them back either"
            );
        }

        // The same hole with no case-folding needed, on every filesystem: §7.3's
        // 403 Create Alias makes symlinks a feature, so a client can dig this
        // itself wherever it may upload.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(db, dir.0.join("mailbox")).expect("a symlink");
            assert!(
                share
                    .list(&state, user, &comps(&["mailbox"]))
                    .expect("a listing")
                    .is_empty(),
                "§7.8: a link into the drop box is judged by where it lands"
            );
            assert!(matches!(
                share.info(&state, user, &comps(&["mailbox", "secret.txt"])),
                Err(session::FileFault::Denied)
            ));
            // One level down, inside a folder the account may read: the whole
            // path has to be resolved, not just its first component.
            std::os::unix::fs::symlink(
                dir.0.join(db),
                dir.0.join("Uploads [UL]").join("mailbox"),
            )
            .expect("a symlink");
            assert!(share
                .list(&state, user, &comps(&["Uploads [UL]", "mailbox"]))
                .expect("a listing")
                .is_empty());

            // An administrator is not subject to the folder ACL, by either
            // name — the fix must not have turned the owner's own access off.
            assert_eq!(
                share
                    .list(&state, owner, &comps(&["mailbox"]))
                    .expect("a listing")
                    .len(),
                1
            );
        }

        // And nothing legitimate moved: the uploads folder is still listable
        // under its own name, and the root still lists both stock folders.
        assert!(share.list(&state, user, &comps(&["Uploads [UL]"])).is_ok());
        assert!(share.list(&state, user, &[]).expect("the root").len() >= 2);
    }

    #[test]
    fn a_path_that_is_not_there_is_judged_by_the_folder_it_would_be_in() {
        // Otherwise "denied" and "not found" answer different questions and the
        // pair is an existence oracle over exactly what §7.8 hides: ask a 409
        // about `<drop box>/guess.txt` and the error code says whether the file
        // is there. The rule that applies must not depend on the leaf existing.
        let dir = TempDir::new("missing");
        let share = open_share(dir.0.as_path()).expect("a share");
        let state = State::in_memory(ServerConfig::default());
        let db = "Admin Dropbox [DB]";
        std::fs::write(dir.0.join(db).join("there.txt"), b"hi").expect("a file");
        let (user, _keepalive) = joined(&state, 1, false);

        use session::FileService;
        for leaf in ["there.txt", "not-there.txt"] {
            assert!(
                matches!(
                    share.info(&state, user, &comps(&[db, leaf])),
                    Err(session::FileFault::Denied)
                ),
                "{leaf}: the drop box governs whether or not the file exists"
            );
        }
        // A name nothing resolves is judged as written, which is what it was
        // before: `[Default]` lets it through and the disk call answers 3/103.
        assert!(matches!(
            share.info(&state, user, &comps(&["no-such-folder", "x"])),
            Err(session::FileFault::NotFound)
        ));
    }

    #[test]
    fn a_400_inside_a_drop_box_cannot_tell_a_name_that_is_taken_from_one_that_is_not() {
        // **The leak this replaced.** `list` gated on `see_folder` evaluated on
        // the *requested* path — which a drop box grants, that being how it
        // stays visible in the root listing — read the disk, and only then
        // applied `see_folder_content` in `visible_in`. So the content gate hid
        // the names *after* the disk call had already said whether the name was
        // taken. Measured on a stock share, one probe per guess:
        //
        //     400 "Admin Dropbox [DB]/PayrollQ3"   (there)      -> 401, 0 entries
        //     400 "Admin Dropbox [DB]/PayrollQ4"   (not there)  -> error 3/104
        //
        // Every subfolder name inside a drop box could be enumerated that way,
        // and nothing noticed: a 401 is a success, so no refusal was logged and
        // no 183 was pushed to the history watchers (§7.10).
        let dir = TempDir::new("enumerate");
        let share = open_share(dir.0.as_path()).expect("a share");
        let state = State::in_memory(ServerConfig::default());
        let db = "Admin Dropbox [DB]";
        std::fs::create_dir(dir.0.join(db).join("PayrollQ3")).expect("a folder in the drop box");
        std::fs::write(dir.0.join(db).join("PayrollQ3").join("q3.csv"), b"hi").expect("its file");
        std::fs::write(dir.0.join(db).join("payslip.txt"), b"hi").expect("a file in the drop box");
        let (user, _keepalive) = joined(&state, 1, false);
        let (owner, _keepalive2) = joined(&state, 2, true);

        // present/absent x folder/file. Only the first of the four ever
        // answered differently, and that one difference is the whole leak.
        let folder_there = comps(&[db, "PayrollQ3"]);
        let folder_gone = comps(&[db, "PayrollQ4"]);
        let file_there = comps(&[db, "payslip.txt"]);
        let file_gone = comps(&[db, "nope.txt"]);
        let probes = [&folder_there, &folder_gone, &file_there, &file_gone];

        let acl = state.folder_access();
        // **Non-vacuity, one: the gate the old code used lets all four
        // through**, so it was never what refused any of them. Without this the
        // test would pass on a `list` that simply denied everything.
        for probe in probes {
            assert!(
                share
                    .tree
                    .may_in(&acl, false, privileges::USER_CLASS, probe, "see_folder")
                    .expect("a landing"),
                "{probe:?}: the drop box's own mask has see_folder — that is how \
                 it stays visible in the root listing (§7.8)"
            );
        }
        // **Non-vacuity, two: the disk really does tell the four apart.** These
        // are the four answers the old `list` handed straight back, and they
        // are exactly the oracle: `Ok` for a name that is taken, `NotFound` for
        // one that is not.
        assert!(
            share.tree.list(&folder_there).is_ok(),
            "the folder is really there and is really readable"
        );
        assert!(matches!(
            share.tree.list(&folder_gone),
            Err(files_srv::TreeError::NotFound)
        ));
        assert!(matches!(
            share.tree.list(&file_there),
            Err(files_srv::TreeError::NotAFolder)
        ));
        assert!(matches!(
            share.tree.list(&file_gone),
            Err(files_srv::TreeError::NotFound)
        ));

        // And the answer the account gets, which must not depend on any of
        // that. `1/20` is not a number chosen here — it is whatever 409 says,
        // asserted alongside so the two cannot drift apart again (§7.8).
        use session::FileService;
        for probe in probes {
            assert_eq!(
                share.list(&state, user, probe).err(),
                Some(session::FileFault::Denied),
                "{probe:?}: a 400 inside a drop box must not say whether the name is taken"
            );
            assert_eq!(
                share.info(&state, user, probe).err(),
                Some(session::FileFault::Denied),
                "{probe:?}: and a 409 must keep answering the same way"
            );
        }

        // Nothing legitimate moved.
        //
        // The drop box itself still answers a 401 with nothing in it, which is
        // the §7.8 behaviour a vendor client draws…
        assert!(share
            .list(&state, user, &comps(&[db]))
            .expect("the drop box lists")
            .is_empty());
        // …outside it, where the parent's own listing already discloses the
        // names, a 400 still says what is there and what is not…
        assert_eq!(
            share
                .list(&state, user, &comps(&["Uploads [UL]"]))
                .expect("the uploads folder lists")
                .len(),
            0
        );
        assert!(matches!(
            share.list(&state, user, &comps(&["Uploads [UL]", "nothing-here"])),
            Err(session::FileFault::NotFound)
        ));
        // …the root still lists both stock folders…
        assert!(share.list(&state, user, &[]).expect("the root").len() >= 2);
        // …and an administrator is not subject to the folder ACL, so the fix
        // did not turn the owner's own access off.
        assert_eq!(
            share
                .list(&state, owner, &folder_there)
                .expect("the owner sees inside")
                .len(),
            1
        );
    }

    // --- scaffolding -------------------------------------------------------

    /// A throwaway directory. No `tempfile` crate — this port has no
    /// dependencies (`rust/README.md`) — and the process id plus a counter is
    /// enough to keep two tests in one binary apart.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("kadexd-{}-{tag}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).expect("a temp dir");
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn comps(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_string()).collect()
    }

    /// One user in the roster, because [`Share::who`] reads the ACL's two facts
    /// out of the live session and refuses a user who is not there.
    ///
    /// The socket is real and is handed back: a [`state::Handle`] owns it, and a
    /// closed peer would only matter if anything wrote to it, which nothing
    /// here does.
    fn joined(state: &State, id: UserId, owner: bool) -> (UserId, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = l.local_addr().expect("bound");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = l.accept().expect("accept");
        let peer = server.peer_addr().expect("peer addr");
        let handle = state::Handle::new(
            id,
            peer,
            kdx_proto::expand(&[0x5a; 32]),
            0,
            server,
            1 << 20,
        );
        let now = kdx_net::messages::kdx_now();
        let entry = state::UserEntry {
            handle,
            login: format!("u{id}"),
            name: format!("u{id}"),
            status: String::new(),
            extra: String::new(),
            foreground: kdx_net::messages::DEFAULT_FOREGROUND,
            background: kdx_net::messages::DEFAULT_BACKGROUND,
            icon: None,
            dcc_port: 0,
            connected_at: now,
            last_active: now,
            chats: [session::PUBLIC_CHAT].into_iter().collect(),
            transfer_key: [0u8; 32],
            perms: privileges::STOCK_USER,
            class_id: privileges::USER_CLASS,
            is_owner: owner,
        };
        let (id, _) = state.admit(entry).expect("admitted");
        (id, client)
    }

    /// A §4.1a login opener carrying `login`, with the fields this file's
    /// lookup reads. The handshake's own parsing is `accept.rs`'s to test.
    fn login_opener(login: &[u8]) -> Opener {
        Opener {
            version: 0x0110_0000 | login.len() as u32,
            field20: 0,
            words: [0; 3],
            name_len: login.len(),
            field_len: login.len().div_ceil(4) * 4,
            login: login.to_vec(),
            shape: OpenerShape::Login,
            demanded: 0,
            raw: Vec::new(),
        }
    }
}
