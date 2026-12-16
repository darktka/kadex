//! `kdxirc` — an IRC server that is a KDX client, so any IRC client is a KDX
//! user.
//!
//! ```text
//! kdxirc --kdx kdx.example.net:10700 --listen 127.0.0.1:6667
//! ```
//!
//! Then point an IRC client at `127.0.0.1:6667` with the **server password**
//! set to `login:password`, and you are on the KDX server: rooms are channels,
//! users are nicks, private messages are queries. `docs/IRC-GATEWAY.md` is the
//! manual and `impl/kdxirc.py` is what this is a port of.
//!
//! # One KDX session per connection, and why that is the whole design
//!
//! This is not a bot with an account, and it is not a service that logs in
//! once and fans out. Every IRC connection opens **its own KDX session with
//! its own login**, so everything somebody can do through the gateway is
//! exactly what their own KDX account can do. That is what makes it safe to
//! run against a board you do not own: there is no shared privilege to leak
//! and no way to act as anybody but yourself.
//!
//! # The shape: two threads per client, no async
//!
//! * **The IRC reader** is the accepted connection's own thread. It reads
//!   lines and hands them to [`Client::on_irc_line`], which never blocks on
//!   anything.
//! * **The KDX pump** owns the `Conn` and is the only thing that touches it.
//!   It drains the command queue the IRC side fills, then reads a frame with a
//!   short timeout. Same shape as `kdxrelay` and as `kdx-gui/src/session.rs`,
//!   and for the same reason: a `Conn` is not `Sync` and a blocking read must
//!   not stop the other direction.
//!
//! [`kdx_irc::gateway`] holds all of the translation and none of the sockets,
//! so the state machine is tested without a network. This file is the sockets.
//!
//! # No TLS, deliberately, and what to do instead
//!
//! `impl/kdxirc.py` can serve TLS with `--tls-cert`/`--tls-key`. This does
//! not, and it is not an oversight: the trick that gives the *client* side TLS
//! without a crate — spawning `openssl s_client` — has no server-side twin.
//! `openssl s_server` cannot be handed an already-accepted socket; it binds a
//! port of its own and accepts for itself, which is a different program, not a
//! filter.
//!
//! The honest answer is a TLS terminator in front, which is also better advice
//! than a self-signed certificate every IRC client refuses:
//!
//! ```text
//! # stunnel, listening on 6697 and forwarding to this on 6667
//! [kdxirc]
//! accept  = 6697
//! connect = 127.0.0.1:6667
//! cert    = /etc/letsencrypt/live/HOST/fullchain.pem
//! key     = /etc/letsencrypt/live/HOST/privkey.pem
//! ```
//!
//! And **the KDX connection behind it is not encrypted either way** — §4 is a
//! challenge-response over a plaintext socket and there is no transport
//! security in the protocol at all. The MOTD says so to every user who
//! connects, because that is where somebody is when the question matters.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::ExitCode;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kdx_irc::gateway::{Client, Kdx};
use kdx_irc::wire::split_addr;
use kdx_net::conn::{Conn, ConnError};
use kdx_net::messages::{self, op};

/// How long the KDX read waits before looking at the outbound queue.
///
/// Short enough that a line typed on IRC reaches the room without a visible
/// pause, long enough that an idle session is not a spin. `WouldBlock` at a
/// frame boundary is the ordinary state of an idle link, not a failure.
const KDX_TICK: Duration = Duration::from_millis(120);

/// How long an unregistered connection may sit there.
///
/// A client that connects and sends nothing is holding a thread and a socket.
/// Every IRC client sends NICK and USER immediately; thirty seconds is far
/// past any of them and short enough that a port scan does not accumulate.
const REGISTER_TIMEOUT: Duration = Duration::from_secs(30);

/// The longest IRC line accepted, before the `\r\n`.
///
/// RFC 1459 says 512 and this is generous with it rather than strict, because
/// clients do overrun. What it is really for is the case where somebody who is
/// not an IRC client connects and sends a gigabyte without a newline in it:
/// [`BufRead::read_line`] would grow a `String` until the process died.
const MAX_LINE: usize = 8192;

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
                eprintln!("kdxirc: {e}");
                ExitCode::from(1)
            }
        },
        Err(e) => {
            eprintln!("kdxirc: {e}");
            eprintln!("try `kdxirc --help`.");
            ExitCode::from(2)
        }
    }
}

const USAGE: &str = "\
kdxirc — be an IRC server, speak KDX out the back (docs/IRC-GATEWAY.md)

Usage: kdxirc [OPTIONS]

  --kdx HOST[:PORT]     the KDX server every client is connected to
                        (default 127.0.0.1:10700)
  --listen ADDR[:PORT]  where to accept IRC clients (default 127.0.0.1:6667)
  --max-clients N       how many at once (default 32)
  --backlog N           earlier lines replayed when you join a channel; 0
                        turns the replay off (default 50)
  --log-dir DIR         where conversations are kept, in the format the client
                        and the relay use. '' turns it off.
                        (default ~/.kdx/irclogs)
  -h, --help            this
  -V, --version         the version

Connecting. Point an IRC client at the listening address with the SERVER
PASSWORD set to 'login:password' — the KDX account, not an IRC one. 'guest',
or no password at all, logs in as the server's guest ACCOUNT (an EMPTY login
is not a guest login; a real server refuses it). Each connection opens its own
KDX session, so you can do exactly what your own account can do and nothing
more — and a guest session has no privacy at all, because the key an empty
password derives is a constant every KDX binary carries.

Then: /join #public, /list for the other rooms, /msg someone hello.

Bind to localhost. The default is 127.0.0.1 on purpose. This speaks plain IRC
and there is no TLS in this build (the module docs say why, and give an
stunnel recipe); the KDX connection behind it is not encrypted either, because
KDX has no transport security at all. Anything reachable from outside should
be reached through a tunnel or a terminator you control.
";

// =============================================================================
// The arguments
// =============================================================================

#[derive(Debug, Clone)]
struct Args {
    kdx_host: String,
    kdx_port: u16,
    listen: String,
    max_clients: usize,
    log_dir: Option<std::path::PathBuf>,
    backlog: usize,
}

impl Args {
    /// `Ok(None)` is `--help` or `--version`, both already dealt with.
    fn parse(args: &[String]) -> Result<Option<Args>, String> {
        let mut kdx = "127.0.0.1:10700".to_string();
        let mut listen = "127.0.0.1:6667".to_string();
        let mut max_clients = 32usize;
        let mut log_dir = default_log_dir();
        let mut backlog = kdx_irc::gateway::BACKLOG;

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
                    println!("kdxirc {}", env!("CARGO_PKG_VERSION"));
                    return Ok(None);
                }
                "--kdx" => kdx = value("--kdx")?,
                // `--bind` is `impl/kdxirc.py`'s spelling and is kept, because
                // muscle memory is a reason.
                "--listen" | "--bind" => listen = value("--listen")?,
                "--backlog" => {
                    let v = value("--backlog")?;
                    backlog = v
                        .parse()
                        .map_err(|_| format!("--backlog needs a number, not {v:?}"))?;
                }
                "--max-clients" => {
                    let v = value("--max-clients")?;
                    max_clients = v
                        .parse()
                        .map_err(|_| format!("--max-clients needs a number, not {v:?}"))?;
                    if max_clients == 0 {
                        return Err("--max-clients 0 would accept nobody".to_string());
                    }
                }
                "--log-dir" => {
                    let v = value("--log-dir")?;
                    log_dir = (!v.is_empty()).then(|| std::path::PathBuf::from(v));
                }
                other => {
                    return Err(if other.starts_with('-') {
                        format!("unknown option {other:?}")
                    } else {
                        format!("unexpected argument {other:?}; kdxirc takes options only")
                    })
                }
            }
            i += 1;
        }

        let (kdx_host, kdx_port) = split_addr(&kdx, 10700)?;
        let (lh, lp) = split_addr(&listen, 6667)?;
        Ok(Some(Args {
            kdx_host,
            kdx_port,
            listen: format!("{lh}:{lp}"),
            max_clients,
            log_dir,
            backlog,
        }))
    }
}

fn default_log_dir() -> Option<std::path::PathBuf> {
    std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .map(|h| h.join(".kdx").join("irclogs"))
}

// =============================================================================
// The listener
// =============================================================================

fn run(a: Args) -> Result<(), String> {
    let listener = TcpListener::bind(&a.listen)
        .map_err(|e| format!("cannot listen on {}: {e}", a.listen))?;
    let label = format!("{}:{}", a.kdx_host, a.kdx_port);
    eprintln!("kdxirc: listening on {} for {label}", a.listen);
    eprintln!("kdxirc: server password is 'login:password'; 'guest' for a guest");

    let live = Arc::new(AtomicUsize::new(0));
    for stream in listener.incoming() {
        let sock = match stream {
            Ok(s) => s,
            // One failed accept is not a reason to stop listening: a client
            // that hung up between the SYN and the accept produces exactly
            // this and there is nothing to do about it but carry on.
            Err(e) => {
                eprintln!("kdxirc: accept failed: {e}");
                continue;
            }
        };
        let peer = sock
            .peer_addr()
            .map(|p| p.to_string())
            .unwrap_or_else(|_| "?".to_string());
        if live.load(Ordering::Relaxed) >= a.max_clients {
            // Said, not dropped silently. A client that is refused shows the
            // reason; a client whose connection just closes shows "connection
            // reset" and somebody goes looking at their firewall.
            let mut sock = sock;
            let _ = sock.write_all(b"ERROR :too many connections to this gateway\r\n");
            eprintln!("kdxirc: refused {peer}: at the {} client limit", a.max_clients);
            continue;
        }
        live.fetch_add(1, Ordering::Relaxed);
        let a = a.clone();
        let label = label.clone();
        let live_thread = Arc::clone(&live);
        let peer_thread = peer.clone();
        // Detached: a client's threads end when its connection does, and the
        // listener never waits for one. Nothing outside a session needs to
        // know how it ended.
        let spawned = std::thread::Builder::new()
            .name(format!("irc {peer}"))
            .spawn(move || {
                // Release the live-client slot on **every** exit, an unwind out
                // of serve() included. The counter gates new connections, so a
                // slot that leaks — the increment above never reversed — narrows
                // the server permanently and, once `max_clients` leak, refuses
                // everyone until restart.
                struct Slot(Arc<AtomicUsize>);
                impl Drop for Slot {
                    fn drop(&mut self) {
                        self.0.fetch_sub(1, Ordering::Relaxed);
                    }
                }
                let _slot = Slot(live_thread);
                eprintln!("kdxirc: {peer_thread} connected");
                if let Err(e) = serve(sock, &a, &label) {
                    eprintln!("kdxirc: {peer_thread}: {e}");
                }
                eprintln!("kdxirc: {peer_thread} gone");
            });
        if spawned.is_err() {
            // The worker never started — under thread exhaustion, say — so
            // nothing will release the slot the increment above took. Undo it
            // here, or the limit ratchets down for good.
            live.fetch_sub(1, Ordering::Relaxed);
            eprintln!("kdxirc: {peer}: could not start a session thread");
        }
    }
    Ok(())
}

/// One accepted IRC connection, from the first byte to the last.
fn serve(sock: TcpStream, a: &Args, label: &str) -> Result<(), String> {
    let writer = sock
        .try_clone()
        .map_err(|e| format!("cannot split the connection: {e}"))?;
    let shutter = sock
        .try_clone()
        .map_err(|e| format!("cannot split the connection: {e}"))?;
    let mut client = Client::new(Box::new(writer), label, a.log_dir.clone());
    client.set_backlog(a.backlog);
    let client = Arc::new(client);

    // The KDX pump. It waits for the Connect the IRC side produces on
    // registration, then owns the connection for the rest of the session.
    let pump = {
        let client = Arc::clone(&client);
        let a = a.clone();
        std::thread::Builder::new()
            .name("kdx pump".to_string())
            .spawn(move || {
                let why = pump(&client, &a).err().unwrap_or_default();
                if !client.quitting() {
                    client.on_kdx_closed(if why.is_empty() { "closed" } else { &why });
                }
                // Unblock the IRC reader, which is sitting in a read that will
                // not return on its own.
                let _ = shutter.shutdown(std::net::Shutdown::Both);
            })
            .map_err(|e| format!("cannot start the KDX thread: {e}"))?
    };

    // This thread is the IRC reader.
    //
    // Bounded per line rather than per stream: `read_until` on an unbounded
    // reader would grow a buffer until the process died if whatever connected
    // is not an IRC client and never sends a newline.
    let mut reader = BufReader::new(sock);
    let mut buf = Vec::with_capacity(256);
    loop {
        buf.clear();
        let n = match (&mut reader).take(MAX_LINE as u64).read_until(b'\n', &mut buf) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        if !buf.ends_with(b"\n") {
            // An overlong line: drop it and the rest of it, rather than
            // parsing the front of something that was never a line.
            let mut junk = Vec::new();
            let _ = (&mut reader)
                .take(1 << 20)
                .read_until(b'\n', &mut junk);
            continue;
        }
        // **Lossy, not strict.** IRC has no encoding: a 1990s client sends
        // Latin-1 and a modern one sends UTF-8, and a gateway that dropped the
        // connection over a byte would drop it over somebody's name.
        let line = String::from_utf8_lossy(&buf);
        client.on_irc_line(&line);
        if client.quitting() {
            break;
        }
    }
    // The reader has stopped, so this connection is over whatever the far end
    // thinks. Saying so is what lets the KDX thread out of its wait rather
    // than leaving it to time out thirty seconds later.
    client.hang_up();
    let _ = reader.get_ref().shutdown(std::net::Shutdown::Both);
    let _ = pump.join();
    Ok(())
}

// =============================================================================
// The KDX side
// =============================================================================

/// Own the KDX connection for the life of one IRC client.
fn pump(client: &Arc<Client>, a: &Args) -> Result<(), String> {
    let mut conn = match wait_for_login(client, a)? {
        Some(c) => c,
        // Registration never finished, or the client hung up first.
        None => return Ok(()),
    };

    while !client.quitting() {
        // Anything the IRC side has for us, first: a line typed there should
        // not wait for a KDX frame to arrive before it is sent.
        for cmd in client.take_kdx() {
            send(&mut conn, cmd)?;
        }
        conn.set_read_timeout(Some(KDX_TICK))
            .map_err(|e| format!("cannot set a read timeout: {e}"))?;
        let (hdr, payload) = match conn.read_frame() {
            Ok(f) => f,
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
        client.on_kdx_frame(hdr.msgtype, &payload);
    }
    Ok(())
}

/// Wait for the IRC side to finish registering, then log in.
///
/// **The one command answered rather than sent.** Everything else in
/// [`Kdx`] is fire-and-forget, because the KDX server's answer to it arrives
/// as a frame like any other; a login either happens or the session has
/// nothing behind it, so [`Client::on_kdx_connected`] is told which.
fn wait_for_login(client: &Arc<Client>, a: &Args) -> Result<Option<Conn>, String> {
    let deadline = Instant::now() + REGISTER_TIMEOUT;
    loop {
        if client.quitting() {
            return Ok(None);
        }
        for cmd in client.take_kdx() {
            let Kdx::Connect { login, password } = cmd else {
                // Anything queued before the Connect is from a client that
                // sent commands while unregistered, which the gateway already
                // refuses with a 451. Nothing to do with it here.
                continue;
            };
            let pw = match kdx_net::conn::latin1(&password) {
                Ok(p) => p,
                Err(e) => {
                    client.on_kdx_connected(Err(format!("that password cannot be sent: {e}")));
                    return Ok(None);
                }
            };
            return match Conn::connect_login(&a.kdx_host, a.kdx_port, &login, &pw) {
                Ok(c) => {
                    client.on_kdx_connected(Ok(()));
                    Ok(Some(c))
                }
                Err(e) => {
                    client.on_kdx_connected(Err(e.to_string()));
                    Ok(None)
                }
            };
        }
        if Instant::now() >= deadline {
            return Err("the client never registered".to_string());
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// One queued command, on the wire.
fn send(conn: &mut Conn, cmd: Kdx) -> Result<(), String> {
    let (msgtype, payload) = match cmd {
        // Handled by `wait_for_login`; a second one cannot happen, because the
        // IRC side only registers once.
        Kdx::Connect { .. } => return Ok(()),
        Kdx::Identity(name) => (
            op::SET_IDENTITY,
            // No colours and no icon: an IRC client has neither to offer. The
            // DCC port is 0 — this session never opens a listener, and §8's 0
            // is "no listener advertised" rather than a port to be dialled.
            messages::build_set_identity(&name, None, None, None, 0),
        ),
        Kdx::Join(id) => (op::JOIN_CHAT, messages::build_join_chat(id).to_vec()),
        Kdx::Leave(id) => (op::LEAVE_CHAT, messages::build_leave_chat(id).to_vec()),
        Kdx::Say(id, text) => (op::SEND_CHAT_TEXT, messages::build_chat_text(id, &text)),
        Kdx::Pm(uid, text) => (
            op::SEND_PRIVATE_MESSAGE,
            messages::build_private_message(uid, &text),
        ),
        Kdx::ChatList => (op::GET_CHAT_LIST, Vec::new()),
        Kdx::Topic(id, topic) => (
            op::SET_CHAT_TOPIC,
            messages::build_set_chat_topic(id, &topic),
        ),
    };
    conn.send_message(msgtype, &payload)
        .map_err(|e| format!("cannot send {msgtype}: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: &[&str]) -> Result<Option<Args>, String> {
        Args::parse(&v.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn the_defaults_are_local_and_the_flags_override_them() {
        let a = args(&[]).unwrap().unwrap();
        assert_eq!(a.kdx_host, "127.0.0.1");
        assert_eq!(a.kdx_port, 10700);
        // **Localhost by default**, because this speaks plain IRC over a
        // plaintext KDX link and a default of 0.0.0.0 would put somebody's
        // password on the wire of whatever network they happened to be on.
        assert_eq!(a.listen, "127.0.0.1:6667");

        let a = args(&["--kdx", "example.net", "--listen", "0.0.0.0:7000"])
            .unwrap()
            .unwrap();
        assert_eq!((a.kdx_host.as_str(), a.kdx_port), ("example.net", 10700));
        assert_eq!(a.listen, "0.0.0.0:7000");

        // `--flag=value` as well as `--flag value`.
        let a = args(&["--max-clients=4", "--log-dir=", "--backlog", "0"])
            .unwrap()
            .unwrap();
        assert_eq!(a.max_clients, 4);
        assert_eq!(a.log_dir, None);
        assert_eq!(a.backlog, 0);

        // `--bind` is the Python's spelling for the same thing.
        assert_eq!(args(&["--bind", "0.0.0.0"]).unwrap().unwrap().listen, "0.0.0.0:6667");
    }

    #[test]
    fn a_bad_argument_is_refused_rather_than_guessed_at() {
        assert!(args(&["--max-clients", "lots"]).is_err());
        assert!(args(&["--backlog", "some"]).is_err());
        assert!(args(&["--max-clients", "0"]).is_err());
        assert!(args(&["--kdx"]).is_err());
        assert!(args(&["--nonsense"]).is_err());
        assert!(args(&["positional"]).is_err());
        assert!(args(&["--help"]).unwrap().is_none());
    }
}
