//! The Hotline session worker: `hotline-net` on one side, the shell's
//! [`NetEvent`]/[`NetCmd`] vocabulary on the other.
//!
//! [`crate::session`] is the seam — a worker thread turns what the server
//! sends into events, and `state::apply` folds them into a `ServerState`
//! that the windows draw. This file is a second worker for that seam,
//! speaking `hotline-protocol.md` instead of `protocol.md`; nothing above the
//! seam knows which one it is talking to, which is what puts a Hotline
//! server's chat in the same tabbed window as a KDX one.
//!
//! # The same rules as the KDX worker
//!
//! **Every transaction is handed up.** [`decode`] has an arm for what this
//! build understands and delivers the rest as [`NetEvent::Hotline`] — never
//! as [`NetEvent::Frame`], whose `msgtype` the shell reads as a KDX opcode.
//! **One thread, blocking.** The read loop peeks with a short timeout so the
//! command queue is looked at every [`POLL`], and gives a transaction that
//! has begun the long [`FRAME_TIMEOUT`]. **It never reconnects**; that is a
//! person's decision.
//!
//! # What maps onto what
//!
//! | Hotline | event |
//! |---|---|
//! | the 107's reply, 354, 109, 300 (the login sequence) | `Opened`, `ServerInfo`, `Greeting` (the agreement), `Users` |
//! | 301 Notify Change User | `UserChanged` — an arrival or a rename, as on KDX |
//! | 302 Notify Delete User | `UserGone` |
//! | 106 Chat Message | `ChatLine` — the server wrote the name in (§6.1) |
//! | 104 Server Message with a sender | `Pm` |
//! | 104 without one (a broadcast, a ban notice) | `ChatLine` in the public chat, marked `***` |
//! | an error reply | `Error` |
//!
//! A Hotline user id is a u16 and a chat id four bytes; both ride in the
//! `u32` the events carry. The public chat, which has no id on the wire, is
//! [`PUBLIC_CHAT`] here so that the public tab is the same tab either way.

use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use hotline_net::{self as hl, Conn, Error, Login};
use hotline_proto::{field, tran, Field, Transaction, UserEntry};
use kdx_net::messages::{UserRecord, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, PUBLIC_CHAT};

use crate::session::{Dial, NetCmd, NetEvent, Out, Wake, FRAME_TIMEOUT, MAX_BURST, POLL};

/// How often a 500 Keep Alive goes out (`hotline-protocol.md` §4.5).
pub const KEEPALIVE: Duration = Duration::from_secs(300);

/// The icon id this client claims. Hotline icons are numbers into a set the
/// client ships; this client ships none and shows none, so the number only
/// matters to the people looking at us from a vendor client.
pub const ICON: u16 = 128;

/// What an admin's name is coloured (§5.1: the vendor client shows the
/// names of users who may disconnect others in red). KDX carries a colour
/// per user; Hotline carries a flag, and this is the flag as a colour.
pub const ADMIN_FOREGROUND: [u8; 3] = [0xcc, 0x00, 0x00];

/// Dial, log in, hand the welcome up, then pump.
pub(crate) fn worker<W: Wake>(d: Dial, cmds: &Receiver<NetCmd>, mut out: Out<W>, trace: Option<PathBuf>) {
    let addr = format!("{}:{}", d.host, d.port);

    // The trace file first, for `session::worker`'s reason: a `--trace` that
    // cannot be written should fail before a password crosses the wire.
    let tracer: Option<Box<dyn Write + Send>> = match trace {
        Some(ref p) => match trace_file(p) {
            Ok(f) => Some(Box::new(f)),
            Err(e) => {
                out.send(NetEvent::Failed {
                    why: format!("cannot write the trace to {}: {e}", p.display()),
                });
                out.flush();
                return;
            }
        },
        None => None,
    };

    let mut conn = match Conn::connect(addr.as_str()) {
        Ok(c) => c,
        Err(e) => {
            out.send(NetEvent::Failed {
                why: format!("cannot connect to {addr}: {e}"),
            });
            out.flush();
            return;
        }
    };
    if let Some(t) = tracer {
        conn.set_trace(t);
    }

    // A name is what other people see; the login is the fallback, as on KDX.
    let name = if d.nick.is_empty() { d.login.clone() } else { d.nick.clone() };
    let who = Login {
        login: d.login.clone(),
        password: d.password.clone(),
        name,
        icon: ICON,
    };
    let welcome = match hl::login(&mut conn, &who) {
        Ok(w) => w,
        Err(e) => {
            out.send(NetEvent::Failed {
                why: format!("cannot log in to {addr}: {e}"),
            });
            out.flush();
            return;
        }
    };

    out.send(NetEvent::Opened {
        host: d.host.clone(),
        port: d.port,
    });
    // The 107 reply's name and version, in the shape a KDX 105 has. The
    // description slot carries the version because a Hotline server has no
    // description of its own to put there.
    out.send(NetEvent::ServerInfo {
        name: welcome.server_name.clone(),
        description: format!("Hotline server, version {}", welcome.server_version),
    });
    // The agreement is a greeting: kept and shown on request, not shoved
    // into the transcript. Line endings are `\r` on the wire (§2.2).
    if let Some(text) = welcome.agreement.as_deref() {
        out.send(NetEvent::Greeting(mac_lines(text)));
    }
    out.send(NetEvent::Users(welcome.users.iter().map(record).collect()));
    // Whatever arrived during the login sequence — a 301 for somebody who
    // came in meanwhile, the 122 banner — in the order it came.
    for t in welcome.pending {
        out.send(decode(t));
    }
    out.flush();

    pump(conn, cmds, &mut out);
}

/// The read/write loop. Ends by returning, always after exactly one
/// [`NetEvent::Closed`]. The shape is `session::pump`'s.
pub(crate) fn pump<W: Wake>(mut conn: Conn, cmds: &Receiver<NetCmd>, out: &mut Out<W>) {
    let peeker = match conn.try_clone_stream() {
        Ok(s) => s,
        Err(e) => {
            out.send(NetEvent::Closed {
                why: format!("cannot watch the socket: {e}"),
            });
            out.flush();
            return;
        }
    };

    let mut burst = 0usize;
    let mut last_alive = Instant::now();
    loop {
        if out.is_gone() {
            let _ = conn.shutdown();
            return;
        }

        // Commands first, so a line typed while the socket is idle does not
        // wait a poll interval to leave.
        loop {
            match cmds.try_recv() {
                Ok(NetCmd::Close) | Err(TryRecvError::Disconnected) => {
                    let _ = conn.shutdown();
                    out.send(NetEvent::Closed { why: String::new() });
                    out.flush();
                    return;
                }
                Ok(c) => {
                    if let Err(e) = send_cmd(&mut conn, out, c) {
                        out.send(NetEvent::Closed { why: format!("{e}") });
                        out.flush();
                        return;
                    }
                }
                Err(TryRecvError::Empty) => break,
            }
        }

        if last_alive.elapsed() >= KEEPALIVE {
            if let Err(e) = hl::keep_alive(&mut conn) {
                out.send(NetEvent::Closed { why: format!("{e}") });
                out.flush();
                return;
            }
            last_alive = Instant::now();
        }

        if let Err(e) = conn.set_timeout(POLL) {
            out.send(NetEvent::Closed {
                why: format!("cannot set a poll timeout: {e}"),
            });
            out.flush();
            return;
        }
        let mut one = [0u8; 1];
        match peeker.peek(&mut one) {
            Ok(0) => {
                out.send(NetEvent::Closed {
                    why: "the server closed the connection".to_string(),
                });
                out.flush();
                return;
            }
            Ok(_) => {}
            Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                out.flush();
                burst = 0;
                continue;
            }
            Err(e) => {
                out.send(NetEvent::Closed { why: format!("{e}") });
                out.flush();
                return;
            }
        }

        if let Err(e) = conn.set_timeout(FRAME_TIMEOUT) {
            out.send(NetEvent::Closed {
                why: format!("cannot set a frame timeout: {e}"),
            });
            out.flush();
            return;
        }
        match conn.read() {
            Ok(t) => {
                out.send(decode(t));
                burst += 1;
                if burst >= MAX_BURST {
                    out.flush();
                    burst = 0;
                }
            }
            Err(e) => {
                out.send(NetEvent::Closed { why: format!("{e}") });
                out.flush();
                return;
            }
        }
    }
}

/// One command as one transaction.
fn send_cmd<W: Wake>(conn: &mut Conn, out: &mut Out<W>, c: NetCmd) -> Result<(), Error> {
    match c {
        NetCmd::Chat { chat_id, text } => {
            // The public chat has no id on the wire (§6.1); a private chat's
            // four bytes ride in the u32.
            let mut fields = vec![Field::text(field::DATA, &text)];
            if chat_id != PUBLIC_CHAT {
                fields.push(Field::new(field::CHAT_ID, chat_id.to_be_bytes()));
            }
            conn.send(tran::CHAT_SEND, fields)?;
        }
        NetCmd::Join { chat_id } => {
            conn.send(tran::JOIN_CHAT, vec![Field::new(field::CHAT_ID, chat_id.to_be_bytes())])?;
        }
        NetCmd::Leave { chat_id } => {
            conn.send(tran::LEAVE_CHAT, vec![Field::new(field::CHAT_ID, chat_id.to_be_bytes())])?;
        }
        NetCmd::Pm { to, text } => {
            conn.send(
                tran::SEND_INSTANT_MSG,
                vec![Field::u16(field::USER_ID, to as u16), Field::text(field::DATA, &text)],
            )?;
        }
        // KDX bytes for a KDX feature. Not sent — a Hotline server would
        // read them as a malformed transaction — and not dropped silently
        // either: the window that asked gets a refusal it can show.
        NetCmd::Raw { msgtype, .. } => {
            out.send(NetEvent::Error {
                opcode: msgtype,
                text: "not available on a Hotline server yet".to_string(),
            });
        }
        NetCmd::Close => {}
    }
    Ok(())
}

/// One transaction as one event. Nothing returns nothing.
pub(crate) fn decode(t: Transaction) -> NetEvent {
    if t.is_reply {
        // A reply to something this worker sent: a keep-alive's, a chat's
        // (none), a join's. An error is worth showing; the rest is kept for
        // the features that will ask.
        return match t.error_text() {
            Some(text) => NetEvent::Error { opcode: 0, text },
            None => NetEvent::Hotline(t),
        };
    }
    match t.ty {
        tran::NOTIFY_CHANGE_USER => match user_of(&t) {
            Some(u) => NetEvent::UserChanged(u),
            None => NetEvent::Hotline(t),
        },
        tran::NOTIFY_DELETE_USER => match int(&t, field::USER_ID) {
            Some(id) => NetEvent::UserGone(id),
            None => NetEvent::Hotline(t),
        },
        tran::CHAT_MSG => NetEvent::ChatLine {
            chat_id: int(&t, field::CHAT_ID).unwrap_or(PUBLIC_CHAT),
            text: chat_text(&text(&t, field::DATA)),
        },
        tran::SERVER_MSG => {
            let body = text(&t, field::DATA);
            match (int(&t, field::USER_ID), int(&t, field::OPTIONS)) {
                // §7: a private message, or an auto-reply, which reads as one.
                (Some(from), Some(1)) => NetEvent::Pm { from, text: body },
                // §7: "<name> does not accept private messages."
                (Some(_), Some(2)) => NetEvent::Error { opcode: t.ty as u32, text: body },
                (Some(from), _) => NetEvent::Pm { from, text: body },
                // §6.2: a broadcast, or the notice before a ban.
                (None, _) => NetEvent::ChatLine {
                    chat_id: PUBLIC_CHAT,
                    text: format!("*** {}", mac_lines(&body)),
                },
            }
        }
        tran::DISCONNECT_MSG => NetEvent::ChatLine {
            chat_id: PUBLIC_CHAT,
            text: format!("*** disconnected by the server: {}", mac_lines(&text(&t, field::DATA))),
        },
        // A 109 after login — a server that re-sends the agreement.
        tran::SHOW_AGREEMENT => match t.field(field::DATA) {
            Some(f) => NetEvent::Greeting(mac_lines(&f.as_text())),
            None => NetEvent::Hotline(t),
        },
        _ => NetEvent::Hotline(t),
    }
}

/// A 301's four fields as a user record (§5.2), by id and never by position.
fn user_of(t: &Transaction) -> Option<UserRecord> {
    let id = int(t, field::USER_ID)?;
    let entry = UserEntry {
        id: id as u16,
        icon: int(t, field::USER_ICON_ID).unwrap_or(0) as u16,
        flags: int(t, field::USER_FLAGS).unwrap_or(0) as u16,
        name: t.field(field::USER_NAME).map(|f| f.data.clone()).unwrap_or_default(),
    };
    Some(record(&entry))
}

/// A 300 entry as the record the user list draws.
pub(crate) fn record(u: &UserEntry) -> UserRecord {
    UserRecord {
        user_id: u.id as u32,
        dcc_port: 0,
        foreground: if u.is_admin() { ADMIN_FOREGROUND } else { DEFAULT_FOREGROUND },
        background: DEFAULT_BACKGROUND,
        name: u.name(),
        status: if u.is_away() { "away".to_string() } else { String::new() },
        extra: String::new(),
        icon: None,
    }
}

fn int(t: &Transaction, id: u16) -> Option<u32> {
    t.field(id).and_then(Field::as_int)
}

fn text(t: &Transaction, id: u16) -> String {
    t.field(id).map(Field::as_text).unwrap_or_default()
}

/// `\r` line endings (§2.2) as the `\n` everything above the seam breaks on.
fn mac_lines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// A 106's text as a transcript line: the leading `\r` and the padding the
/// server right-aligns a short name with (§6.1) are for a fixed-pitch
/// transcript this client does not have, so they go; the name stays.
fn chat_text(s: &str) -> String {
    mac_lines(s).trim_start().to_string()
}

fn trace_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "# Hotline session trace: direction, transaction, hex")?;
    Ok(f)
}

// Keep the type in scope for the `peek` above without a use that clippy
// would call unused on some platforms.
#[allow(dead_code)]
fn _peeker_is_a_stream(s: &TcpStream) -> &TcpStream {
    s
}

#[cfg(test)]
mod tests {
    //! A fake Hotline server on a loopback listener, the way `hotline-net`'s
    //! tests have one, driving the real worker through the real `Out`.

    use super::*;
    use crate::session::{Inbound, Protocol};
    use hotline_proto::{flags, obfuscate, CLIENT_HANDSHAKE, HEADER_LEN};
    use std::io::Read;
    use std::net::TcpListener;
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;

    struct Counter(Arc<Mutex<usize>>);
    impl Wake for Counter {
        fn wake(&self) {
            *self.0.lock().unwrap() += 1;
        }
    }

    fn srv_read(s: &mut TcpStream) -> Transaction {
        let mut header = [0u8; HEADER_LEN];
        s.read_exact(&mut header).expect("a header");
        let want = Transaction::wire_len(&header);
        let mut bytes = vec![0u8; want];
        bytes[..HEADER_LEN].copy_from_slice(&header);
        s.read_exact(&mut bytes[HEADER_LEN..]).expect("a body");
        Transaction::decode(&bytes).expect("a transaction")
    }

    fn srv_write(s: &mut TcpStream, t: &Transaction) {
        s.write_all(&t.encode()).expect("written");
    }

    fn entry(id: u16, name: &str, flags: u16) -> UserEntry {
        UserEntry { id, icon: 145, flags, name: name.as_bytes().to_vec() }
    }

    /// What the fake server saw from the client, for the test to check.
    #[derive(Default)]
    struct Seen {
        login: Option<Transaction>,
        agreed: Option<Transaction>,
        chat: Option<Transaction>,
        pm: Option<Transaction>,
        closed: bool,
    }

    fn fake_server() -> (u16, thread::JoinHandle<Seen>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut seen = Seen::default();
            let mut hs = [0u8; 12];
            s.read_exact(&mut hs).unwrap();
            assert_eq!(hs, CLIENT_HANDSHAKE);
            s.write_all(b"TRTP\0\0\0\0").unwrap();

            let t = srv_read(&mut s);
            srv_write(
                &mut s,
                &Transaction::reply(
                    t.id,
                    vec![
                        Field::u16(field::VERSION, 190),
                        Field::u16(field::COMMUNITY_BANNER_ID, 0),
                        Field::text(field::SERVER_NAME, "Fake Hotline"),
                    ],
                ),
            );
            seen.login = Some(t);
            srv_write(&mut s, &Transaction::request(tran::USER_ACCESS, 0xA1, vec![Field::new(field::USER_ACCESS, [0u8; 8])]));
            srv_write(
                &mut s,
                &Transaction::request(tran::SHOW_AGREEMENT, 0xA2, vec![Field::text(field::DATA, "Be kind.\rBe brief.\r")]),
            );
            let t = srv_read(&mut s);
            srv_write(&mut s, &Transaction::reply(t.id, vec![]));
            seen.agreed = Some(t);
            let t = srv_read(&mut s);
            srv_write(
                &mut s,
                &Transaction::reply(
                    t.id,
                    vec![
                        Field::new(field::USER_NAME_WITH_INFO, entry(1, "sysop", flags::ADMIN).encode()),
                        Field::new(field::USER_NAME_WITH_INFO, entry(2, "wren", flags::AWAY).encode()),
                    ],
                ),
            );

            // Pushes: an arrival, a chat line, a PM, a broadcast, a departure,
            // and a transaction nothing decodes.
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::NOTIFY_CHANGE_USER,
                    0xB1,
                    vec![
                        Field::text(field::USER_NAME, "rook"),
                        Field::u16(field::USER_ID, 9),
                        Field::u16(field::USER_ICON_ID, 1),
                        Field::u16(field::USER_FLAGS, 0),
                    ],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(tran::CHAT_MSG, 0xB2, vec![Field::text(field::DATA, "\r         rook:  hello")]),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::SERVER_MSG,
                    0xB3,
                    vec![
                        Field::text(field::DATA, "psst"),
                        Field::text(field::USER_NAME, "rook"),
                        Field::u16(field::USER_ID, 9),
                        Field::u16(field::OPTIONS, 1),
                    ],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::SERVER_MSG,
                    0xB4,
                    vec![Field::text(field::DATA, "server going down"), Field::new(field::CHAT_OPTIONS, [0])],
                ),
            );
            srv_write(&mut s, &Transaction::request(tran::NOTIFY_DELETE_USER, 0xB5, vec![Field::u16(field::USER_ID, 9)]));
            srv_write(&mut s, &Transaction::request(tran::SERVER_BANNER, 0xB6, vec![Field::text(field::BANNER_TYPE, "JPEG")]));

            // Then what the client sends: a chat line, a PM, and a close.
            seen.chat = Some(srv_read(&mut s));
            seen.pm = Some(srv_read(&mut s));
            let mut one = [0u8; 1];
            seen.closed = matches!(s.read(&mut one), Ok(0) | Err(_));
            seen
        });
        (port, h)
    }

    fn dial(port: u16) -> Dial {
        Dial {
            protocol: Protocol::Hotline,
            host: "127.0.0.1".into(),
            port,
            login: "admin".into(),
            password: "pw".into(),
            nick: "kdx".into(),
            foreground: [0; 3],
            background: [0; 3],
            icon: None,
        }
    }

    /// Wait for the next event, or say what was expected.
    fn next(rx: &mpsc::Receiver<Inbound>) -> NetEvent {
        rx.recv_timeout(Duration::from_secs(10)).expect("an event in time").ev
    }

    #[test]
    fn the_login_becomes_the_kdx_events_and_the_pushes_follow() {
        let (port, server) = fake_server();
        let (tx, rx) = mpsc::channel();
        let (ctx, crx) = mpsc::channel();
        let wakes = Arc::new(Mutex::new(0));
        let out = Out::new(7, tx, Counter(wakes.clone()));
        let w = thread::spawn(move || worker(dial(port), &crx, out, None));

        // The login sequence, in the shell's vocabulary.
        assert!(matches!(next(&rx), NetEvent::Opened { ref host, port: p } if host == "127.0.0.1" && p == port));
        match next(&rx) {
            NetEvent::ServerInfo { name, description } => {
                assert_eq!(name, "Fake Hotline");
                assert!(description.contains("190"), "{description}");
            }
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::Greeting(text) => assert_eq!(text, "Be kind.\nBe brief.\n"),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::Users(list) => {
                assert_eq!(list.len(), 2);
                assert_eq!(list[0].name, "sysop");
                assert_eq!(list[0].foreground, ADMIN_FOREGROUND, "an admin is red");
                assert_eq!(list[1].name, "wren");
                assert_eq!(list[1].foreground, DEFAULT_FOREGROUND);
                assert_eq!(list[1].status, "away");
            }
            other => panic!("{other:?}"),
        }

        // The pushes.
        match next(&rx) {
            NetEvent::UserChanged(u) => assert!(u.user_id == 9 && u.name == "rook"),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatLine { chat_id, text } => {
                assert_eq!(chat_id, PUBLIC_CHAT);
                assert_eq!(text, "rook:  hello", "the \\r and the padding go, the name stays");
            }
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::Pm { from, text } => assert!(from == 9 && text == "psst"),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatLine { chat_id, text } => {
                assert_eq!(chat_id, PUBLIC_CHAT);
                assert_eq!(text, "*** server going down");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(next(&rx), NetEvent::UserGone(9)));
        // The banner is kept, not dropped, and not a KDX `Frame`.
        match next(&rx) {
            NetEvent::Hotline(t) => assert_eq!(t.ty, tran::SERVER_BANNER),
            other => panic!("{other:?}"),
        }

        // Commands the other way.
        ctx.send(NetCmd::Chat { chat_id: PUBLIC_CHAT, text: "hi all".into() }).unwrap();
        ctx.send(NetCmd::Pm { to: 9, text: "back at you".into() }).unwrap();
        ctx.send(NetCmd::Raw { msgtype: 600, payload: vec![] }).unwrap();
        match next(&rx) {
            NetEvent::Error { opcode, text } => assert!(opcode == 600 && text.contains("Hotline"), "{text}"),
            other => panic!("{other:?}"),
        }
        ctx.send(NetCmd::Close).unwrap();
        match next(&rx) {
            NetEvent::Closed { why } => assert!(why.is_empty(), "a deliberate close has no reason"),
            other => panic!("{other:?}"),
        }
        w.join().unwrap();

        let seen = server.join().unwrap();
        let login = seen.login.unwrap();
        assert_eq!(obfuscate(&login.field(field::USER_LOGIN).unwrap().data), b"admin");
        assert_eq!(obfuscate(&login.field(field::USER_PASSWORD).unwrap().data), b"pw");
        let agreed = seen.agreed.unwrap();
        assert_eq!(agreed.field(field::USER_NAME).unwrap().as_text(), "kdx");
        let chat = seen.chat.unwrap();
        assert_eq!(chat.ty, tran::CHAT_SEND);
        assert_eq!(chat.field(field::DATA).unwrap().as_text(), "hi all");
        assert!(chat.field(field::CHAT_ID).is_none(), "the public chat has no id on the wire");
        let pm = seen.pm.unwrap();
        assert_eq!(pm.ty, tran::SEND_INSTANT_MSG);
        assert_eq!(pm.field(field::USER_ID).unwrap().as_int(), Some(9));
        assert_eq!(pm.field(field::DATA).unwrap().as_text(), "back at you");
        assert!(seen.closed);
        // A burst of pushes woke the UI a handful of times, not once per event.
        let n = *wakes.lock().unwrap();
        assert!(n >= 1 && n < 8, "{n} wakes");
    }

    #[test]
    fn a_refused_login_is_failed_and_terminal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hs = [0u8; 12];
            s.read_exact(&mut hs).unwrap();
            s.write_all(b"TRTP\0\0\0\0").unwrap();
            let t = srv_read(&mut s);
            let mut bad = Transaction::reply(t.id, vec![Field::text(field::ERROR, "Incorrect login.")]);
            bad.error = 1;
            srv_write(&mut s, &bad);
        });
        let (tx, rx) = mpsc::channel();
        let (_ctx, crx) = mpsc::channel();
        let out = Out::new(1, tx, Counter(Arc::new(Mutex::new(0))));
        worker(dial(port), &crx, out, None);
        match next(&rx) {
            NetEvent::Failed { why } => assert!(why.contains("Incorrect login."), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "nothing follows a Failed");
        server.join().unwrap();
    }

    #[test]
    fn decode_keeps_the_public_chat_on_the_public_tab_and_private_ids_whole() {
        let pub_line = Transaction::request(tran::CHAT_MSG, 1, vec![Field::text(field::DATA, "\r  a:  b")]);
        assert!(matches!(decode(pub_line), NetEvent::ChatLine { chat_id, .. } if chat_id == PUBLIC_CHAT));
        let priv_line = Transaction::request(
            tran::CHAT_MSG,
            1,
            vec![Field::new(field::CHAT_ID, [0xde, 0xad, 0xbe, 0xef]), Field::text(field::DATA, "x")],
        );
        assert!(matches!(decode(priv_line), NetEvent::ChatLine { chat_id: 0xdead_beef, .. }));
        // A 301 with its fields in the 121's order decodes the same as the
        // server's order (§5.2).
        let t = Transaction::request(
            tran::NOTIFY_CHANGE_USER,
            1,
            vec![
                Field::u16(field::USER_ID, 3),
                Field::u16(field::USER_FLAGS, flags::ADMIN),
                Field::text(field::USER_NAME, "z"),
            ],
        );
        match decode(t) {
            NetEvent::UserChanged(u) => assert!(u.user_id == 3 && u.name == "z" && u.foreground == ADMIN_FOREGROUND),
            other => panic!("{other:?}"),
        }
        // A 301 with no id is not a user.
        let t = Transaction::request(tran::NOTIFY_CHANGE_USER, 1, vec![Field::text(field::USER_NAME, "z")]);
        assert!(matches!(decode(t), NetEvent::Hotline(_)));
        // An error reply is an error; a plain reply is kept.
        let mut e = Transaction::reply(4, vec![Field::text(field::ERROR, "no")]);
        e.error = 1;
        assert!(matches!(decode(e), NetEvent::Error { text, .. } if text == "no"));
        assert!(matches!(decode(Transaction::reply(4, vec![])), NetEvent::Hotline(_)));
    }
}
