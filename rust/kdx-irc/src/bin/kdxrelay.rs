//! `kdxrelay` — one KDX room mirrored into one IRC channel, both ways.
//!
//! ```text
//! kdxrelay --kdx kdx.example.net:10700 --login relay --password secret \
//!          --irc irc.example.net:6697 --irc-tls --channel #ourhouse
//! ```
//!
//! `IRC-RELAY.md` is the manual and `impl/kdxrelay.py` is what this is a port
//! of. The short of it: this is a **bot**, not a server feature. The original
//! KDX has *Make IRC Gateway* in a chat room's settings, implemented in the
//! KDX server; this logs in as an ordinary user and needs no server change, so
//! it works against the stock vendor server and against somebody else's board.
//!
//! # The shape, and why it is three threads and no async
//!
//! * **The KDX thread** owns the `Conn` and is the only thing that touches it.
//!   It reads frames with a short timeout and, between reads, drains a queue
//!   of lines the IRC side has handed it. A `Conn` is not `Sync` and a
//!   blocking read must not stop the other direction, so this is the same
//!   shape `kdx-gui/src/session.rs` uses for the same reason.
//! * **The IRC reader and the IRC sender**, inside [`kdx_irc::link::Link`].
//!
//! Nothing here is async and nothing here needs to be: two connections and a
//! few lines a second is not a scheduling problem.
//!
//! # What crosses, and what does not
//!
//! Chat, both ways, with the speaker's name on it. `/me` crosses as an action.
//! Private messages, files and voice do **not**, and are not meant to: a relay
//! is one room to one channel. `IRC-GATEWAY.md`'s program is the other one, for
//! when an IRC client should be a full KDX user.

use std::collections::HashMap;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kdx_irc::link::{Config, Handler, Link};
use kdx_irc::log::{self, Kind, Log};
use kdx_net::conn::{Conn, ConnError};
use kdx_net::messages::{self, op};

/// How long the KDX read waits before looking at the outbound queue.
///
/// Short enough that a line typed on IRC reaches the room without a visible
/// pause, long enough that an idle relay is not a spin. It is not a timeout in
/// the sense of "the connection has failed" — `read_frame` returning
/// `WouldBlock` at a frame boundary is the ordinary state of an idle link.
const KDX_TICK: Duration = Duration::from_millis(120);

/// How long to wait before each KDX reconnection, in seconds.
const BACKOFF: [u64; 5] = [2, 5, 10, 30, 60];

/// The public room every KDX server has.
const PUBLIC_CHAT: u32 = messages::PUBLIC_CHAT;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match Args::parse(&args) {
        Ok(None) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Ok(Some(a)) => match run(a) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("kdxrelay: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("kdxrelay: {e}");
            eprintln!("try `kdxrelay --help`.");
            ExitCode::from(2)
        }
    }
}

const USAGE: &str = "\
kdxrelay — mirror a KDX room into an IRC channel, both ways (IRC-RELAY.md)

Usage: kdxrelay [OPTIONS]

The KDX side:
  --kdx HOST[:PORT]     the KDX server (default 127.0.0.1:10700)
  --login LOGIN         the account to use. Empty is a guest login.
  --password PASS       its password. Give the relay an ACCOUNT OF ITS OWN:
                        everything it can do is what that account can do, and
                        a relay does not need to be an administrator.
  --name NAME           what KDX users see it called (default 'IRC Relay')
  --chat N              which room; 1 is the public one (default 1)

The IRC side:
  --irc HOST[:PORT]     the IRC server (default 127.0.0.1:6667, or 6697
                        with --irc-tls)
  --irc-tls             connect over TLS, verifying the certificate. This
                        build has no TLS of its own and runs `openssl
                        s_client`, so the machine's own trust store is what
                        checks it.
  --irc-insecure        do not verify the certificate. For a local server with
                        a self-signed one, and for nothing else.
  --irc-password PASS   a server password, if the network wants one
  --nick NICK           who it is on IRC (default 'kdxrelay')
  --channel #NAME       where it sits (default '#kdx')

Both:
  --log-dir DIR         where the bridged conversation is kept, in the format
                        the client and the gateway use. '' turns it off.
                        (default ~/.kdx/relaylogs)
  -h, --help            this
  -V, --version         the version

Tell people. Everything said in the room is repeated to the channel and the
other way about, and neither side can see who is on the far one. Say so in the
topic on both sides.

The channel's rules are not yours. On a network you do not run this is a
guest: check that bots are allowed, and expect to have to register the nick.
";

// =============================================================================
// The arguments
// =============================================================================

#[derive(Debug)]
struct Args {
    kdx_host: String,
    kdx_port: u16,
    login: String,
    password: String,
    name: String,
    chat: u32,
    irc: Config,
    log_dir: Option<std::path::PathBuf>,
}

impl Args {
    /// `Ok(None)` is `--help` or `--version`, both of which have already been
    /// dealt with by the time this returns.
    fn parse(args: &[String]) -> Result<Option<Args>, String> {
        let mut kdx = "127.0.0.1:10700".to_string();
        let mut login = String::new();
        let mut password = String::new();
        let mut name = "IRC Relay".to_string();
        let mut chat = PUBLIC_CHAT;
        let mut irc_addr: Option<String> = None;
        let mut tls = false;
        let mut verify = true;
        let mut irc_password: Option<String> = None;
        let mut nick = "kdxrelay".to_string();
        let mut channel = "#kdx".to_string();
        let mut log_dir = default_log_dir();

        let mut i = 0;
        while i < args.len() {
            let (flag, inline) = match args[i].split_once('=') {
                Some((f, v)) if f.starts_with("--") => (f, Some(v.to_string())),
                _ => (args[i].as_str(), None),
            };
            let mut value = |what: &str| -> Result<String, String> {
                if let Some(v) = inline.clone() {
                    return Ok(v);
                }
                i += 1;
                args.get(i)
                    .cloned()
                    .ok_or_else(|| format!("{what} needs a value"))
            };
            match flag {
                "-h" | "--help" | "help" => return Ok(None),
                "-V" | "--version" => {
                    println!("kdxrelay {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                "--kdx" => kdx = value("--kdx")?,
                "--login" => login = value("--login")?,
                "--password" => password = value("--password")?,
                "--name" => name = value("--name")?,
                "--chat" => {
                    let v = value("--chat")?;
                    chat = v
                        .parse()
                        .map_err(|_| format!("--chat needs a room id, not {v:?}"))?;
                }
                "--irc" => irc_addr = Some(value("--irc")?),
                "--irc-tls" => tls = true,
                "--irc-insecure" => verify = false,
                "--irc-password" => irc_password = Some(value("--irc-password")?),
                "--nick" => nick = value("--nick")?,
                "--channel" => channel = value("--channel")?,
                "--log-dir" => {
                    let v = value("--log-dir")?;
                    log_dir = (!v.is_empty()).then(|| std::path::PathBuf::from(v));
                }
                other => {
                    return Err(if other.starts_with('-') {
                        format!("unknown option {other:?}")
                    } else {
                        format!("unexpected argument {other:?}; kdxrelay takes options only")
                    })
                }
            }
            i += 1;
        }

        // The default port follows `--irc-tls`, which is why it is resolved
        // here and not in the defaults above: `--irc-tls` may come after
        // `--irc`, and 6667-with-TLS is a connection that hangs.
        let irc_addr = irc_addr.unwrap_or_else(|| {
            if tls {
                "127.0.0.1:6697".to_string()
            } else {
                "127.0.0.1:6667".to_string()
            }
        });
        let (irc_host, irc_port) = split_addr(&irc_addr, if tls { 6697 } else { 6667 })?;
        let (kdx_host, kdx_port) = split_addr(&kdx, 10700)?;

        if !verify && !tls {
            return Err("--irc-insecure without --irc-tls: there is no certificate \
                        to not verify on a plain connection"
                .to_string());
        }
        if !channel.starts_with('#') && !channel.starts_with('&') {
            return Err(format!(
                "--channel {channel:?} is not a channel name; they begin with # or &"
            ));
        }

        Ok(Some(Args {
            kdx_host,
            kdx_port,
            login,
            password,
            name,
            chat,
            irc: Config {
                host: irc_host,
                port: irc_port,
                nick,
                channel,
                tls,
                verify,
                password: irc_password,
                realname: "KDX relay".to_string(),
            },
            log_dir,
        }))
    }
}

/// `host`, `host:port`, or `[v6]:port`.
fn split_addr(s: &str, default_port: u16) -> Result<(String, u16), String> {
    if let Some(rest) = s.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("{s:?}: an address opening with '[' needs a closing ']'"))?;
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| format!("{s:?}: {p:?} is not a port"))?,
            None => default_port,
        };
        return Ok((host.to_string(), port));
    }
    match s.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => Ok((
            h.to_string(),
            p.parse().map_err(|_| format!("{s:?}: {p:?} is not a port"))?,
        )),
        _ => Ok((s.to_string(), default_port)),
    }
}

fn default_log_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|h| h.join(".kdx").join("relaylogs"))
}

// =============================================================================
// The relay
// =============================================================================

/// Everything both sides share.
struct Relay {
    /// Lines from IRC waiting to go to KDX. The KDX thread is the only reader.
    to_kdx: Mutex<Vec<String>>,
    log: Option<Log>,
    /// Our own KDX user id, so our own lines are not sent back to IRC.
    ///
    /// `0` until a user list has arrived and told us — a KDX id is never 0, so
    /// it doubles as "not known yet" without an `Option` and a lock.
    me: AtomicU32,
    stop: AtomicBool,
}

impl Handler for Relay {
    /// Somebody said something on IRC.
    fn on_message(&self, who: &str, text: &str, action: bool) {
        // The shape the KDX side sees. `<who> text` for a message and
        // `* who text` for an action, which is what `impl/kdxrelay.py` sends
        // and what a KDX client's own transcript looks like.
        let line = if action {
            format!("* {who} {text}")
        } else {
            format!("<{who}> {text}")
        };
        recover(self.to_kdx.lock()).push(line);
        if let Some(log) = &self.log {
            log.append(
                who,
                text,
                if action { Kind::Action } else { Kind::Msg },
                log::now(),
            );
        }
    }

    fn on_state(&self, text: &str) {
        note(text);
        if let Some(log) = &self.log {
            log.append("", text, Kind::Note, log::now());
        }
    }
}

impl Relay {
    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Take everything IRC has queued for KDX.
    fn take_for_kdx(&self) -> Vec<String> {
        std::mem::take(&mut *recover(self.to_kdx.lock()))
    }
}

fn run(mut a: Args) -> Result<(), String> {
    let log = a.log_dir.as_ref().map(|d| {
        Log::open(
            d,
            &format!("{}_{}", a.kdx_host, a.kdx_port),
            &format!("relay-{}", log::safe_name(&a.irc.channel)),
        )
    });
    if let Some(l) = &log {
        note(&format!("keeping the conversation in {}", l.path().display()));
    }

    let relay = Arc::new(Relay {
        to_kdx: Mutex::new(Vec::new()),
        log,
        me: AtomicU32::new(0),
        stop: AtomicBool::new(false),
    });

    // Read out of `a` before `a.irc` is moved into the link.
    let channel = a.irc.channel.clone();
    let (kdx_host, kdx_port, chat) = (a.kdx_host.clone(), a.kdx_port, a.chat);
    let irc = std::mem::replace(
        &mut a.irc,
        Config {
            host: String::new(),
            port: 0,
            nick: String::new(),
            channel: String::new(),
            tls: false,
            verify: true,
            password: None,
            realname: String::new(),
        },
    );
    let link = Link::new(irc, Arc::clone(&relay) as Arc<dyn Handler>);
    {
        let l = Arc::clone(&link);
        std::thread::Builder::new()
            .name("kdxrelay-irc".into())
            .spawn(move || l.run())
            .map_err(|e| format!("cannot start the IRC thread: {e}"))?;
    }

    note(&format!(
        "relaying KDX chat {chat} on {kdx_host}:{kdx_port} <-> {channel}"
    ));

    // The KDX side, on this thread, reconnecting on its own.
    let mut attempt = 0usize;
    while !relay.stopping() {
        match kdx_session(&a, &relay, &link) {
            Ok(()) => attempt = 0,
            Err(why) => relay.on_state(&format!("KDX: {why}")),
        }
        if relay.stopping() {
            break;
        }
        let delay = BACKOFF[attempt.min(BACKOFF.len() - 1)];
        attempt += 1;
        relay.on_state(&format!("KDX: reconnecting in {delay}s"));
        std::thread::sleep(Duration::from_secs(delay));
    }
    link.close();
    Ok(())
}

/// One KDX connection, from login until it ends.
fn kdx_session(a: &Args, relay: &Arc<Relay>, link: &Arc<Link>) -> Result<(), String> {
    relay.on_state(&format!(
        "KDX: connecting to {}:{} as {}",
        a.kdx_host,
        a.kdx_port,
        if a.login.is_empty() {
            "a guest"
        } else {
            a.login.as_str()
        }
    ));
    // The password is bytes: the key is SHA1 of exactly these (§4.4).
    let password = kdx_net::conn::latin1(&a.password)
        .map_err(|e| format!("cannot use this password: {e}"))?;
    let mut conn = Conn::connect_login(&a.kdx_host, a.kdx_port, &a.login, &password)
        .map_err(|e| format!("cannot log in: {e}"))?;

    // A name is what other people see. Without a 100 this account is in
    // everybody's user list with no name at all (§6.1, §7.1) — and the 100 is
    // also what makes the 101 and 105 arrive.
    conn.send_message(
        op::SET_IDENTITY,
        // No colours, no icon, and the DCC port left at the template's
        // default: a relay is not a person and never opens a listener.
        &messages::build_set_identity(&a.name, None, None, None, 0),
    )
    .map_err(|e| format!("cannot set the identity: {e}"))?;
    conn.send_message(op::JOIN_CHAT, &messages::build_join_chat(a.chat))
        .map_err(|e| format!("cannot join chat {}: {e}", a.chat))?;
    relay.me.store(0, Ordering::Relaxed);
    relay.on_state(&format!("KDX: joined chat {} as {}", a.chat, a.name));

    let mut names: HashMap<u32, String> = HashMap::new();
    loop {
        if relay.stopping() {
            return Ok(());
        }
        // Anything IRC has for us, first: a line typed there should not wait
        // for a KDX frame to arrive before it is sent.
        for line in relay.take_for_kdx() {
            if let Err(e) = conn.send_message(
                op::SEND_CHAT_TEXT,
                &messages::build_chat_text(a.chat, &line),
            ) {
                return Err(format!("cannot send: {e}"));
            }
        }

        conn.set_read_timeout(Some(KDX_TICK))
            .map_err(|e| format!("cannot set a read timeout: {e}"))?;
        let (hdr, payload) = match conn.read_frame() {
            Ok(f) => f,
            // An idle link times out at a frame boundary, which is not a
            // failure — it is what an empty room looks like.
            Err(ConnError::Io(ref e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.to_string()),
        };
        on_kdx_frame(a, relay, link, &mut names, hdr.msgtype, &payload);
    }
}

/// One frame from the KDX server.
fn on_kdx_frame(
    a: &Args,
    relay: &Arc<Relay>,
    link: &Arc<Link>,
    names: &mut HashMap<u32, String>,
    msgtype: u32,
    payload: &[u8],
) {
    match msgtype {
        // The roster, and every change to it. A chat line carries a sender id
        // and nothing else (§6.5), so without this table the relay can only
        // say "someone".
        op::USER_LIST => {
            let list = messages::parse_user_list(payload);
            for u in list.users {
                if u.name == a.name && relay.me.load(Ordering::Relaxed) == 0 {
                    // **Our own id.** Found by name, which is the only handle
                    // this connection has on itself: §6.2's 105 carries a user
                    // id, but a relay that logged in before its 105 arrived
                    // would have missed it, and the name is one this program
                    // chose a moment ago.
                    relay.me.store(u.user_id, Ordering::Relaxed);
                }
                names.insert(u.user_id, u.name);
            }
        }
        op::USER_CHANGED | op::USER_JOINED => {
            if let Some((u, _)) = messages::parse_user_record(payload, 0) {
                names.insert(u.user_id, u.name);
            }
        }
        op::USER_DEPARTED => {
            if let Some(d) = messages::parse_user_departed(payload) {
                names.remove(&d.user_id);
            }
        }
        // What the relay exists for.
        op::RECV_CHAT_TEXT | op::SEND_CHAT_TEXT => {
            let me = relay.me.load(Ordering::Relaxed);
            let Some((who, text)) = relayed(a.chat, me, names, payload) else {
                return;
            };
            link.say(&format!("<{who}> {text}"), false);
            if let Some(log) = &relay.log {
                log.append(&who, &text, Kind::Msg, log::now());
            }
        }
        _ => {}
    }
}

/// Should this chat frame go to IRC, and from whom?
///
/// **The loop-prevention decision, and it is why this is a function.** A relay
/// that repeats its own lines back to the side they came from is not a bridge
/// with a bug, it is a message that goes round for ever and takes a channel
/// with it — and it is the one failure that cannot be found by looking, because
/// it needs both sides connected to happen at all. Written out so a test can
/// hold it still.
///
/// Four reasons to say nothing:
///
/// * a frame that is not a chat line at all;
/// * a line in **another room** — a KDX connection carries every room it has
///   joined on one socket (§6.5), so the id is checked and not assumed;
/// * a line from **us**, which is what stops the loop. `me` is 0 until the
///   user list has arrived, and a KDX user id is never 0, so an unknown id
///   cannot accidentally match one;
/// * an empty line, which a server will carry and IRC will not.
///
/// The name is looked up rather than carried: §6.5's record has the sender's
/// **id** and nothing else, so without the roster this could only say
/// "someone" — which is also what it says for an id it has not been told
/// about, rather than dropping what they said.
fn relayed(
    chat: u32,
    me: u32,
    names: &HashMap<u32, String>,
    payload: &[u8],
) -> Option<(String, String)> {
    let c = messages::parse_chat_text(payload)?;
    if c.chat_id != chat {
        return None;
    }
    if c.sender_id != 0 && c.sender_id == me {
        return None;
    }
    let text = c.text.trim_end();
    if text.is_empty() {
        return None;
    }
    let who = names
        .get(&c.sender_id)
        .cloned()
        .unwrap_or_else(|| "someone".to_string());
    Some((who, text.to_string()))
}

/// One line of narration, timestamped from the start of the run.
fn note(text: &str) {
    use std::sync::OnceLock;
    static START: OnceLock<Instant> = OnceLock::new();
    let start = START.get_or_init(Instant::now);
    println!("[*] {:6.1}s {text}", start.elapsed().as_secs_f32());
}

fn recover<T>(r: Result<T, std::sync::PoisonError<T>>) -> T {
    r.unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    fn parsed(v: &[&str]) -> Args {
        Args::parse(&args(v)).expect("parses").expect("not --help")
    }

    #[test]
    fn the_defaults_are_a_local_server_and_a_local_ircd() {
        let a = parsed(&[]);
        assert_eq!((a.kdx_host.as_str(), a.kdx_port), ("127.0.0.1", 10700));
        assert_eq!((a.irc.host.as_str(), a.irc.port), ("127.0.0.1", 6667));
        assert_eq!(a.chat, PUBLIC_CHAT);
        assert_eq!(a.irc.channel, "#kdx");
        assert!(!a.irc.tls && a.irc.verify);
    }

    /// `--irc-tls` moves the default IRC port, **whichever order it is given
    /// in**.
    ///
    /// The trap it avoids: 6667 with TLS is a connection that opens and then
    /// hangs, because the server is waiting for a plaintext NICK and the
    /// client is waiting for a ServerHello. Neither end says anything, and the
    /// symptom is a relay that never joins.
    #[test]
    fn tls_moves_the_default_port_from_either_side_of_the_flag() {
        assert_eq!(parsed(&["--irc-tls"]).irc.port, 6697);
        // The flag AFTER the address, which is the order that catches a
        // default resolved too early.
        assert_eq!(parsed(&["--irc", "irc.example.net", "--irc-tls"]).irc.port, 6697);
        assert_eq!(parsed(&["--irc-tls", "--irc", "irc.example.net"]).irc.port, 6697);
        // And an explicit port always wins.
        assert_eq!(parsed(&["--irc", "irc.example.net:7000", "--irc-tls"]).irc.port, 7000);
    }

    #[test]
    fn addresses_parse_in_their_three_spellings() {
        assert_eq!(split_addr("host", 10700).unwrap(), ("host".into(), 10700));
        assert_eq!(split_addr("host:1", 10700).unwrap(), ("host".into(), 1));
        assert_eq!(split_addr("[::1]:2", 10700).unwrap(), ("::1".into(), 2));
        assert_eq!(split_addr("[::1]", 10700).unwrap(), ("::1".into(), 10700));
        assert!(split_addr("host:notaport", 10700).is_err());
        assert!(split_addr("[::1", 10700).is_err());
    }

    /// The two refusals that stop a relay that would not work.
    #[test]
    fn a_relay_that_could_not_work_is_refused_at_the_door() {
        // `--irc-insecure` on a plain connection is somebody who thinks they
        // have TLS.
        let e = Args::parse(&args(&["--irc-insecure"])).expect_err("no TLS to be insecure about");
        assert!(e.contains("--irc-tls"), "{e}");

        // A channel that is not a channel. IRC would answer this with a
        // numeric nobody reads, and the relay would sit there joined to
        // nothing.
        let e = Args::parse(&args(&["--channel", "ourhouse"])).expect_err("not a channel");
        assert!(e.contains("begin with #"), "{e}");
        // `&` is a channel too — a local one, and rare, but refusing it would
        // be this program inventing a rule IRC does not have.
        assert_eq!(parsed(&["--channel", "&local"]).irc.channel, "&local");

        // A flag with no value, and a stray word.
        assert!(Args::parse(&args(&["--nick"])).is_err());
        assert!(Args::parse(&args(&["--nope"])).is_err());
        assert!(Args::parse(&args(&["irc.example.net"])).is_err());
    }

    /// `--help` is not a parse failure and not a run.
    #[test]
    fn help_is_answered_and_not_run() {
        assert!(Args::parse(&args(&["--help"])).expect("ok").is_none());
        assert!(Args::parse(&args(&["-h"])).expect("ok").is_none());
        // And it says the things somebody has to be told, which is the whole
        // reason it is prose rather than a flag list.
        assert!(USAGE.contains("ACCOUNT OF ITS OWN"), "the account warning");
        assert!(USAGE.contains("Tell people"), "the privacy warning");
        assert!(USAGE.contains("guest"), "the good-manners warning");
    }

    /// **The loop, which is the one failure a bridge must not have.**
    ///
    /// Driven at the decision rather than through two sockets: what has to be
    /// true is that a line this relay itself put into the room does not come
    /// back out towards IRC, and that is a property of four numbers.
    #[test]
    fn our_own_line_does_not_go_back_to_irc() {
        let mut names = HashMap::new();
        names.insert(7u32, "wren".to_string());
        names.insert(41u32, "IRC Relay".to_string());
        let frame = |sender: u32, chat: u32, text: &str| {
            let mut p = Vec::new();
            p.extend_from_slice(&chat.to_be_bytes());
            p.extend_from_slice(&sender.to_be_bytes());
            p.extend_from_slice(&0u32.to_be_bytes());
            p.extend_from_slice(text.as_bytes());
            p
        };

        // Somebody else, in our room: relayed, with their name on it.
        assert_eq!(
            relayed(PUBLIC_CHAT, 41, &names, &frame(7, PUBLIC_CHAT, "hello")),
            Some(("wren".to_string(), "hello".to_string()))
        );
        // **Us.** This is the one that matters.
        assert_eq!(relayed(PUBLIC_CHAT, 41, &names, &frame(41, PUBLIC_CHAT, "<x> y")), None);
        // Another room on the same connection.
        assert_eq!(relayed(PUBLIC_CHAT, 41, &names, &frame(7, 9, "hello")), None);
        // An id nobody has told us about is still a person: what they said is
        // carried, under a name that says we do not know.
        assert_eq!(
            relayed(PUBLIC_CHAT, 41, &names, &frame(99, PUBLIC_CHAT, "hello")),
            Some(("someone".to_string(), "hello".to_string()))
        );
        // Empty, and whitespace-only, are nothing to say.
        assert_eq!(relayed(PUBLIC_CHAT, 41, &names, &frame(7, PUBLIC_CHAT, "")), None);
        assert_eq!(relayed(PUBLIC_CHAT, 41, &names, &frame(7, PUBLIC_CHAT, "  \r\n")), None);
        // A frame too short to be a chat line.
        assert_eq!(relayed(PUBLIC_CHAT, 41, &names, &[0, 0, 1]), None);

        // **Before the roster arrives, `me` is 0 — and nothing is dropped for
        // it.** A KDX user id is never 0, so an unknown sender cannot match an
        // unknown self, and the relay carries lines from the first frame
        // rather than swallowing them until it has learnt its own id.
        assert!(relayed(PUBLIC_CHAT, 0, &names, &frame(7, PUBLIC_CHAT, "early")).is_some());
        assert!(relayed(PUBLIC_CHAT, 0, &names, &frame(0, PUBLIC_CHAT, "early")).is_some());
    }

    /// A line from IRC becomes the line KDX sees, and is logged.
    #[test]
    fn an_irc_line_is_queued_for_kdx_in_the_shape_kdx_shows() {
        let relay = Relay {
            to_kdx: Mutex::new(Vec::new()),
            log: None,
            me: AtomicU32::new(0),
            stop: AtomicBool::new(false),
        };
        relay.on_message("wren", "hello all", false);
        relay.on_message("wren", "waves", true);
        assert_eq!(relay.take_for_kdx(), ["<wren> hello all", "* wren waves"]);
        // And taking empties it: a line must not be sent twice.
        assert!(relay.take_for_kdx().is_empty());
    }
}
