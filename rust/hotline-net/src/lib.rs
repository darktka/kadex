//! A Hotline client connection, from `docs/hotline-protocol.md` §1, §3 and §4:
//! dial, shake hands, send requests, read whatever comes back — replies and
//! pushes alike — and run the 1.5+ login sequence to a first user list.
//!
//! # Every transaction is handed up
//!
//! [`Conn::read`] returns the next transaction on the wire, whatever it is.
//! There is no arm that drops one: a push the caller has no use for is still
//! the caller's to ignore, not this crate's to hide, for the reason
//! `kdx-gui/src/session.rs` gives — a message a layer below the UI silently
//! filtered is a bug that cannot be seen from above. [`login`] is the one
//! place that reads several transactions itself, and it returns every push
//! it saw in [`Welcome::pending`] rather than losing them.
//!
//! # Blocking, one thread
//!
//! `std::net` only. Reads carry a timeout so a server that stops talking is
//! an error and not a hang; a caller that wants to wait for pushes sets a
//! long one and treats [`Error::Timeout`] as "nothing yet".

pub mod tracker;
pub mod transfer;

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use hotline_proto::{
    check_server_handshake, field, obfuscate, tran, Access, DecodeError, Field, HandshakeError,
    Transaction, UserEntry, CLIENT_HANDSHAKE, HEADER_LEN, SERVER_HANDSHAKE_LEN,
};

/// The transaction port (§1). The transfer port is one more.
pub const DEFAULT_PORT: u16 = 5500;

/// What this client says it is in the 107's 160 Version (§4.4): 1.9, the
/// number a stock 1.9 client sends and what Mobius answers with.
pub const CLIENT_VERSION: u16 = 190;

/// How long to wait for the server's eight handshake bytes and, by default,
/// for each transaction.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(20);

/// A transaction longer than this is refused unread (§12: nothing a client
/// asks for is anywhere near it; a server that sends one is broken or
/// hostile).
pub const MAX_TRANSACTION: usize = 16 << 20;

/// What can go wrong on a connection.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// The read timed out with nothing read — "nothing yet" for a caller
    /// waiting on pushes, a fault for one waiting on a reply.
    Timeout,
    /// The peer closed the connection.
    Closed,
    Handshake(HandshakeError),
    Decode(DecodeError),
    /// A header announced more than [`MAX_TRANSACTION`] bytes.
    TooLong(usize),
    /// The server answered a request with an error reply (§3.5); the text
    /// is the server's.
    Refused(String),
    /// The login sequence did not go as §4 says, and this is where it went
    /// wrong.
    Protocol(String),
    /// A transfer's caller said stop ([`transfer::copy_fork`]).
    Cancelled,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Timeout => write!(f, "the server sent nothing in time"),
            Error::Closed => write!(f, "the server closed the connection"),
            Error::Handshake(e) => write!(f, "{e}"),
            Error::Decode(e) => write!(f, "malformed transaction: {e}"),
            Error::TooLong(n) => write!(f, "a transaction of {n} bytes is past the {MAX_TRANSACTION} this client reads"),
            Error::Refused(text) => write!(f, "the server refused: {text}"),
            Error::Protocol(what) => write!(f, "{what}"),
            Error::Cancelled => write!(f, "cancelled"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Error {
        match e.kind() {
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => Error::Timeout,
            io::ErrorKind::UnexpectedEof => Error::Closed,
            _ => Error::Io(e),
        }
    }
}

impl From<HandshakeError> for Error {
    fn from(e: HandshakeError) -> Error {
        Error::Handshake(e)
    }
}

impl From<DecodeError> for Error {
    fn from(e: DecodeError) -> Error {
        Error::Decode(e)
    }
}

/// One connection to a Hotline server, past the handshake.
pub struct Conn {
    stream: TcpStream,
    next_id: u32,
    /// Where a hex trace of both directions goes, if anywhere (`--trace`):
    /// the text artifact §13 asks for.
    trace: Option<Box<dyn Write + Send>>,
    /// The server's eight handshake bytes, kept so a trace armed after
    /// [`connect`](Conn::connect) — which is the only time it can be — still
    /// begins with the handshake. §13 item 1 is those bytes.
    handshake: [u8; SERVER_HANDSHAKE_LEN],
}

impl fmt::Debug for Conn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conn")
            .field("peer", &self.stream.peer_addr().ok())
            .field("next_id", &self.next_id)
            .finish()
    }
}

impl Conn {
    /// Dial and shake hands (§3.1). `addr` is anything `ToSocketAddrs`
    /// takes; [`DEFAULT_PORT`] is the caller's to add.
    pub fn connect<A: ToSocketAddrs>(addr: A) -> Result<Conn, Error> {
        let mut last = None;
        for a in addr.to_socket_addrs()? {
            match TcpStream::connect_timeout(&a, DEFAULT_TIMEOUT) {
                Ok(s) => return Conn::from_stream(s),
                Err(e) => last = Some(e),
            }
        }
        Err(Error::Io(last.unwrap_or_else(|| {
            io::Error::new(io::ErrorKind::NotFound, "the address resolved to nothing")
        })))
    }

    /// Shake hands over an already-open stream — how the tests hand one in.
    pub fn from_stream(stream: TcpStream) -> Result<Conn, Error> {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(DEFAULT_TIMEOUT))?;
        stream.set_write_timeout(Some(DEFAULT_TIMEOUT))?;
        let mut conn = Conn { stream, next_id: 1, trace: None, handshake: [0; SERVER_HANDSHAKE_LEN] };
        conn.stream.write_all(&CLIENT_HANDSHAKE)?;
        conn.stream.read_exact(&mut conn.handshake)?;
        check_server_handshake(&conn.handshake)?;
        Ok(conn)
    }

    /// Send a hex trace to `w`: the handshake that already happened, then
    /// everything from here on.
    pub fn set_trace(&mut self, mut w: Box<dyn Write + Send>) {
        let _ = writeln!(w, "> handshake");
        let _ = writeln!(w, "  {}", hex(&CLIENT_HANDSHAKE));
        let _ = writeln!(w, "< handshake");
        let _ = writeln!(w, "  {}", hex(&self.handshake));
        self.trace = Some(w);
    }

    /// How long one [`read`](Conn::read) waits.
    pub fn set_timeout(&mut self, d: Duration) -> Result<(), Error> {
        self.stream.set_read_timeout(Some(d))?;
        Ok(())
    }

    pub fn peer(&self) -> Option<std::net::SocketAddr> {
        self.stream.peer_addr().ok()
    }

    /// A second handle on the socket, for a reader that wants to `peek`
    /// without consuming — a `dup(2)`; the two share every socket option.
    pub fn try_clone_stream(&self) -> io::Result<TcpStream> {
        self.stream.try_clone()
    }

    /// Close both directions. There is no logout transaction (§4.6): this
    /// is how a client leaves.
    pub fn shutdown(&self) -> io::Result<()> {
        self.stream.shutdown(std::net::Shutdown::Both)
    }

    /// Send a request and return the id it went out under — what its reply
    /// will carry. Ids count from 1 and never repeat on a connection.
    pub fn send(&mut self, ty: u16, fields: Vec<Field>) -> Result<u32, Error> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1).max(1);
        let t = Transaction::request(ty, id, fields);
        self.write(&t)?;
        Ok(id)
    }

    /// Send a transaction as it is — a reply, or a request with an id of
    /// the caller's choosing.
    pub fn write(&mut self, t: &Transaction) -> Result<(), Error> {
        let bytes = t.encode();
        self.trace_line('>', t, &bytes);
        self.stream.write_all(&bytes)?;
        Ok(())
    }

    /// The next transaction, whatever it is (see the module note).
    pub fn read(&mut self) -> Result<Transaction, Error> {
        let mut header = [0u8; HEADER_LEN];
        self.stream.read_exact(&mut header)?;
        let want = Transaction::wire_len(&header);
        if want > MAX_TRANSACTION {
            return Err(Error::TooLong(want));
        }
        let mut bytes = vec![0u8; want];
        bytes[..HEADER_LEN].copy_from_slice(&header);
        self.stream.read_exact(&mut bytes[HEADER_LEN..])?;
        let t = Transaction::decode(&bytes)?;
        self.trace_line('<', &t, &bytes);
        Ok(t)
    }

    /// Read until the reply to `id` arrives, handing every other transaction
    /// seen on the way to `aside` — pushes, and replies to other requests.
    /// A reply with an error becomes [`Error::Refused`].
    pub fn read_reply(&mut self, id: u32, aside: &mut Vec<Transaction>) -> Result<Transaction, Error> {
        loop {
            let t = self.read()?;
            if t.is_reply && t.id == id {
                return match t.error_text() {
                    Some(text) => Err(Error::Refused(text)),
                    None => Ok(t),
                };
            }
            aside.push(t);
        }
    }

    fn trace_line(&mut self, dir: char, t: &Transaction, bytes: &[u8]) {
        let Some(w) = self.trace.as_mut() else { return };
        let _ = writeln!(w, "{dir} {t:?}");
        for chunk in bytes.chunks(16) {
            let _ = writeln!(w, "  {}", hex(chunk));
        }
        let _ = w.flush();
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")
}

/// Who to log in as (§4.2, §4.4).
#[derive(Clone, Debug, Default)]
pub struct Login {
    /// The account. Empty means the server's guest account.
    pub login: String,
    pub password: String,
    /// The display name, sent in the 121 (1.5+ flow).
    pub name: String,
    pub icon: u16,
}

/// What the login sequence learned (§4.2–§4.4, §5.1).
#[derive(Debug, Default)]
pub struct Welcome {
    pub server_name: String,
    /// The server's 160 Version; Mobius says 190.
    pub server_version: u32,
    /// The 354's bitmap, or `None` if the server sent no 354 before the
    /// agreement — in which case nothing is assumed allowed.
    pub access: Option<Access>,
    /// The 109's text, or `None` when the server said there is none (152 = 1)
    /// or sent no 109 at all.
    pub agreement: Option<String>,
    /// The first 300 reply, in the server's order. This client is in it.
    pub users: Vec<UserEntry>,
    /// Every transaction read during the sequence that was not part of it:
    /// 301s and 302s from users coming and going meanwhile, a 104 broadcast,
    /// a 122 banner — the caller's to apply on top of `users`, in order.
    pub pending: Vec<Transaction>,
}

/// The 1.5+ login sequence (§4.1): 107 → its reply, the 354 and 109 that
/// follow → 121 → its reply → 300 → its reply.
///
/// The 109 is **accepted on the caller's behalf** — by sending the 121 —
/// because a client that has to show an agreement first can still do so
/// with [`Welcome::agreement`]: the one thing acceptance changes on the
/// server is being listed, and a person who then declines is one who
/// disconnects (§4.4). What this cannot do is *not* list the user while the
/// text is being read; for that a client would run the steps itself with
/// [`Conn::send`] and [`Conn::read_reply`].
pub fn login(conn: &mut Conn, who: &Login) -> Result<Welcome, Error> {
    let mut w = Welcome::default();

    // 107. Login and password obfuscated (§2.3); a 160 selects the 1.5+ flow
    // (§4.4), so the name and icon wait for the 121.
    let id = conn.send(
        tran::LOGIN,
        vec![
            Field::new(field::USER_LOGIN, obfuscate(who.login.as_bytes())),
            Field::new(field::USER_PASSWORD, obfuscate(who.password.as_bytes())),
            Field::u16(field::VERSION, CLIENT_VERSION),
        ],
    )?;
    let reply = conn.read_reply(id, &mut w.pending)?;
    w.server_name = reply.field(field::SERVER_NAME).map(Field::as_text).unwrap_or_default();
    w.server_version = reply.field(field::VERSION).and_then(Field::as_int).unwrap_or(0);

    // The 354 and the 109 (§4.3), in that order in Mobius but taken in any:
    // read until the 109, keeping whatever else arrives.
    loop {
        let t = conn.read()?;
        if t.is_reply {
            w.pending.push(t);
            continue;
        }
        match t.ty {
            tran::USER_ACCESS => {
                w.access = t.field(field::USER_ACCESS).and_then(|f| Access::from_bytes(&f.data));
            }
            tran::SHOW_AGREEMENT => {
                // Field 152 = 1 means none (§4.3); the text is in 101.
                let none = t.field(field::NO_SERVER_AGREEMENT).and_then(Field::as_int) == Some(1);
                w.agreement = if none {
                    None
                } else {
                    t.field(field::DATA).map(Field::as_text)
                };
                break;
            }
            _ => w.pending.push(t),
        }
    }

    // 121 (§4.4): the name and icon, and no options set.
    let id = conn.send(
        tran::AGREED,
        vec![
            Field::text(field::USER_NAME, &who.name),
            Field::u16(field::USER_ICON_ID, who.icon),
            Field::u16(field::OPTIONS, 0),
        ],
    )?;
    conn.read_reply(id, &mut w.pending)?;

    // 300 (§5.1).
    let id = conn.send(tran::GET_USER_NAME_LIST, vec![])?;
    let reply = conn.read_reply(id, &mut w.pending)?;
    for f in reply.each(field::USER_NAME_WITH_INFO) {
        w.users.push(UserEntry::decode(&f.data)?);
    }
    Ok(w)
}

/// Say something in the public chat (§6.1). No reply comes; the line comes
/// back as a 106 like everyone else's.
pub fn send_chat(conn: &mut Conn, text: &str, emote: bool) -> Result<(), Error> {
    let mut fields = vec![Field::text(field::DATA, text)];
    if emote {
        fields.push(Field::u16(field::CHAT_OPTIONS, 1));
    }
    conn.send(tran::CHAT_SEND, fields)?;
    Ok(())
}

/// A 500 (§4.5); the reply is read by whoever reads next.
pub fn keep_alive(conn: &mut Conn) -> Result<u32, Error> {
    conn.send(tran::KEEP_ALIVE, vec![])
}

#[cfg(test)]
mod tests {
    //! A fake server on a loopback listener speaking §3–§5 as the spec draws
    //! them, so the whole login sequence runs without Docker. What it cannot
    //! prove is that the spec matches Mobius; §13 is for that.

    use super::*;
    use std::net::TcpListener;
    use std::thread;

    /// Read one transaction on the server side.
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

    fn user(id: u16, name: &str, flags: u16) -> UserEntry {
        UserEntry { id, icon: 145, flags, name: name.as_bytes().to_vec() }
    }

    /// A server that runs §4.1 to the letter, with a 301 push arriving in
    /// the middle of the sequence, and then echoes one chat line as a 106.
    fn fake_server(agreement: Option<&'static str>) -> (std::net::SocketAddr, thread::JoinHandle<Vec<Transaction>>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("a client");
            let mut got = Vec::new();

            // §3.1
            let mut hs = [0u8; 12];
            s.read_exact(&mut hs).unwrap();
            assert_eq!(hs, CLIENT_HANDSHAKE);
            s.write_all(b"TRTP\0\0\0\0").unwrap();

            // §4.2: a 107 with obfuscated login/password and a 160.
            let t = srv_read(&mut s);
            assert_eq!(t.ty, tran::LOGIN);
            assert_eq!(obfuscate(&t.field(field::USER_LOGIN).unwrap().data), b"admin");
            assert_eq!(obfuscate(&t.field(field::USER_PASSWORD).unwrap().data), b"pw");
            assert_eq!(t.field(field::VERSION).unwrap().as_int(), Some(190));
            assert!(t.field(field::USER_NAME).is_none(), "1.5+ flow: the name waits for the 121");
            got.push(t.clone());
            srv_write(
                &mut s,
                &Transaction::reply(
                    t.id,
                    vec![
                        Field::u16(field::VERSION, 190),
                        Field::u16(field::COMMUNITY_BANNER_ID, 0),
                        Field::text(field::SERVER_NAME, "Fake Board"),
                    ],
                ),
            );
            // §4.3: 354, then — a push from someone else's login, between —
            // the 109.
            let mut access = Access::default();
            access.set(hotline_proto::access::SEND_CHAT);
            srv_write(
                &mut s,
                &Transaction::request(tran::USER_ACCESS, 0xAAAA, vec![Field::new(field::USER_ACCESS, access.0)]),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::NOTIFY_CHANGE_USER,
                    0xBBBB,
                    vec![
                        Field::u16(field::USER_ID, 3),
                        Field::text(field::USER_NAME, "rook"),
                        Field::u16(field::USER_ICON_ID, 1),
                        Field::u16(field::USER_FLAGS, 0),
                    ],
                ),
            );
            let show = match agreement {
                Some(text) => vec![Field::text(field::DATA, text)],
                None => vec![Field::new(field::NO_SERVER_AGREEMENT, [1])],
            };
            srv_write(&mut s, &Transaction::request(tran::SHOW_AGREEMENT, 0xCCCC, show));

            // §4.4: the 121 with the name.
            let t = srv_read(&mut s);
            assert_eq!(t.ty, tran::AGREED);
            assert_eq!(t.field(field::USER_NAME).unwrap().as_text(), "wren");
            assert_eq!(t.field(field::USER_ICON_ID).unwrap().as_int(), Some(145));
            got.push(t.clone());
            srv_write(&mut s, &Transaction::reply(t.id, vec![]));

            // §5.1: two users, this one second.
            let t = srv_read(&mut s);
            assert_eq!(t.ty, tran::GET_USER_NAME_LIST);
            got.push(t.clone());
            srv_write(
                &mut s,
                &Transaction::reply(
                    t.id,
                    vec![
                        Field::new(field::USER_NAME_WITH_INFO, user(1, "sysop", hotline_proto::flags::ADMIN).encode()),
                        Field::new(field::USER_NAME_WITH_INFO, user(2, "wren", 0).encode()),
                    ],
                ),
            );

            // §6.1: a 105 → a formatted 106 to everyone.
            let t = srv_read(&mut s);
            assert_eq!(t.ty, tran::CHAT_SEND);
            let text = t.field(field::DATA).unwrap().as_text();
            got.push(t);
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::CHAT_MSG,
                    0xDDDD,
                    vec![Field::text(field::DATA, &format!("\r{:>13.13}:  {text}", "wren"))],
                ),
            );
            got
        });
        (addr, handle)
    }

    #[test]
    fn the_login_sequence_reaches_a_user_list() {
        let (addr, server) = fake_server(Some("Be nice.\r"));
        let mut conn = Conn::connect(addr).expect("connected and shaken");
        let who = Login { login: "admin".into(), password: "pw".into(), name: "wren".into(), icon: 145 };
        let w = login(&mut conn, &who).expect("logged in");

        assert_eq!(w.server_name, "Fake Board");
        assert_eq!(w.server_version, 190);
        assert_eq!(w.agreement.as_deref(), Some("Be nice.\r"));
        let access = w.access.expect("a 354");
        assert!(access.has(hotline_proto::access::SEND_CHAT));
        assert!(!access.has(hotline_proto::access::DELETE_FILE));
        let names: Vec<String> = w.users.iter().map(UserEntry::name).collect();
        assert_eq!(names, ["sysop", "wren"]);
        assert!(w.users[0].is_admin() && !w.users[1].is_admin());
        // The 301 that arrived mid-sequence was kept, not dropped.
        assert_eq!(w.pending.len(), 1);
        assert_eq!(w.pending[0].ty, tran::NOTIFY_CHANGE_USER);
        assert_eq!(w.pending[0].field(field::USER_NAME).unwrap().as_text(), "rook");

        send_chat(&mut conn, "hello", false).unwrap();
        let t = conn.read().unwrap();
        assert_eq!(t.ty, tran::CHAT_MSG);
        assert_eq!(t.field(field::DATA).unwrap().as_text(), "\r         wren:  hello");

        let got = server.join().unwrap();
        // Ids count from 1 on this connection.
        let ids: Vec<u32> = got.iter().map(|t| t.id).collect();
        assert_eq!(ids, [1, 2, 3, 4]);
    }

    /// A trace armed after the handshake still begins with it (§13 item 1).
    #[test]
    fn the_trace_begins_with_the_handshake() {
        use std::sync::{Arc, Mutex};

        struct Shared(Arc<Mutex<Vec<u8>>>);
        impl Write for Shared {
            fn write(&mut self, b: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let (addr, server) = fake_server(None);
        let mut conn = Conn::connect(addr).unwrap();
        let log = Arc::new(Mutex::new(Vec::new()));
        conn.set_trace(Box::new(Shared(log.clone())));
        let who = Login { login: "admin".into(), password: "pw".into(), name: "wren".into(), icon: 145 };
        login(&mut conn, &who).unwrap();
        send_chat(&mut conn, "x", false).unwrap();
        let _ = conn.read().unwrap();
        server.join().unwrap();

        let text = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines[0], "> handshake");
        assert_eq!(lines[1], "  54 52 54 50 48 4f 54 4c 00 01 00 02");
        assert_eq!(lines[2], "< handshake");
        assert_eq!(lines[3], "  54 52 54 50 00 00 00 00");
        assert!(lines[4].starts_with("> 107 Login #1"), "{}", lines[4]);
    }

    #[test]
    fn no_agreement_is_none_not_empty() {
        let (addr, server) = fake_server(None);
        let mut conn = Conn::connect(addr).unwrap();
        let who = Login { login: "admin".into(), password: "pw".into(), name: "wren".into(), icon: 145 };
        let w = login(&mut conn, &who).unwrap();
        assert_eq!(w.agreement, None);
        send_chat(&mut conn, "x", false).unwrap();
        let _ = conn.read().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn a_wrong_password_is_the_servers_text() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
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
        let mut conn = Conn::connect(addr).unwrap();
        let who = Login { login: "admin".into(), password: "no".into(), ..Login::default() };
        match login(&mut conn, &who) {
            Err(Error::Refused(text)) => assert_eq!(text, "Incorrect login."),
            other => panic!("expected the server's refusal, got {other:?}"),
        }
        server.join().unwrap();
    }

    #[test]
    fn not_a_hotline_server_is_said_so() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hs = [0u8; 12];
            s.read_exact(&mut hs).unwrap();
            s.write_all(b"HTTP/1.1").unwrap();
        });
        match Conn::connect(addr) {
            Err(Error::Handshake(HandshakeError::NotHotline(tag))) => assert_eq!(&tag, b"HTTP"),
            other => panic!("{other:?}"),
        }
        server.join().unwrap();
    }

    #[test]
    fn a_header_past_the_cap_is_refused_unread() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hs = [0u8; 12];
            s.read_exact(&mut hs).unwrap();
            s.write_all(b"TRTP\0\0\0\0").unwrap();
            let mut header = [0u8; HEADER_LEN];
            header[12..16].copy_from_slice(&u32::MAX.to_be_bytes());
            s.write_all(&header).unwrap();
            // Keep the socket open so the client's refusal is about the
            // header, not a close.
            let mut sink = [0u8; 1];
            let _ = s.read(&mut sink);
        });
        let mut conn = Conn::connect(addr).unwrap();
        assert!(matches!(conn.read(), Err(Error::TooLong(_))));
        drop(conn);
        server.join().unwrap();
    }
}
