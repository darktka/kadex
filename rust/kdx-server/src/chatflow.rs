//! End-to-end tests for the one property a chat server has to have: **a line
//! this server accepted is a line every member of the room receives.**
//!
//! This module exists because slice 6's verifier used `kadexd` as a fixture and
//! found it losing relayed chat — *"a raw observer saw 92 of 15,556 lines, and
//! 30 of a paced 250"* — and none of the four mechanisms that could have been
//! responsible ([`crate::session::Budget`], [`crate::state::OUTBOX_MAX_BYTES`],
//! the per-room membership check, or a swallowed per-recipient error in
//! [`crate::state::State::push`]) could be told apart from the outside. The
//! tests below tell them apart by **counting both ends of the same run**: what
//! the speaker was told about each line, and what the observer received.
//!
//! # Why the server is started in-process
//!
//! The verifier's own scripts (`rust/target/artifacts/verify/loss_control.rs`)
//! spawn `target/release/kadexd` and parse its log for the bound port. That works
//! and it is not reproducible from `cargo test`: it needs a release build that
//! may not exist, and a test that silently prints `SKIP: no kadexd` is a test
//! that passes when the server is broken. [`Server::start`] binds a loopback
//! port, builds the same [`State`](crate::state::State) `main` builds, and runs
//! [`crate::accept_loop`] on a thread — the real handshake, the real session
//! loop, the real fan-out. The only thing not exercised is argument parsing.
//!
//! # Why the speaker reads its own replies
//!
//! The whole question is whether a lost line was *refused* or *dropped*. §7.10
//! makes that observable: every 207 is answered with a type 1 — `0/0` for
//! accepted, `4/119` for refused by the flood budget, `1/20` for refused on
//! membership. A test that only counts 208s at the observer cannot tell a
//! server that dropped the line from a server that said no; counting the type 1
//! at the speaker is what makes "silent loss" a falsifiable claim.

use std::io::Write;
use std::net::{SocketAddr, TcpListener};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use kdx_net::conn::{latin1, Conn};
use kdx_net::messages::{self, op};

use crate::state::{ServerConfig, State, PUBLIC_CHAT};
use crate::Stop;

// ===========================================================================
// the fixture
// ===========================================================================

/// A `kadexd` on a loopback port, stopped when it is dropped.
struct Server {
    port: u16,
    state: Arc<State>,
    stop: Arc<Stop>,
    thread: Option<JoinHandle<()>>,
}

impl Server {
    /// Start one with the stock config and a single owner account.
    ///
    /// `--root` is deliberately absent: nothing here asks for a file, and a
    /// share would put a temporary directory in the way of a test about chat.
    fn start() -> Server {
        Server::with_config(ServerConfig::default())
    }

    fn with_config(cfg: ServerConfig) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let bound: SocketAddr = listener.local_addr().expect("bound");
        let state = Arc::new(State::in_memory(cfg));
        crate::seed_admin(&state, "admin", "adminpass").expect("the owner account");
        let stop = Arc::new(Stop::new(bound));
        let thread = {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            thread::Builder::new()
                .name("kadexd-test-accept".into())
                .spawn(move || {
                    let _ = crate::accept_loop(&listener, &state, None, &stop);
                })
                .expect("an accept thread")
        };
        Server {
            port: bound.port(),
            state,
            stop,
            thread: Some(thread),
        }
    }

    /// A logged-in control connection that has joined Public Chat.
    ///
    /// The 202 is sent even though §4.5 seeds every session into Public Chat
    /// at login, because that is what a real client does and because the 207
    /// handler's membership test is one of the suspects.
    fn client(&self, nick: &str) -> Conn {
        let mut c = Conn::connect_login(
            "127.0.0.1",
            self.port,
            "admin",
            &latin1("adminpass").expect("an ASCII password"),
        )
        .expect("the handshake");
        c.send_message(
            op::SET_IDENTITY,
            &messages::build_set_identity(nick, None, None, None, 0),
        )
        .expect("100");
        c.send_message(op::JOIN_CHAT, &messages::build_join_chat(PUBLIC_CHAT))
            .expect("202");
        c.set_read_timeout(Some(Duration::from_millis(250)))
            .expect("a read timeout");
        // **Drain the two logins' own type 1s before handing the connection
        // back.** Left on the socket they are read by the first two chat lines
        // instead, which shifts every line's verdict two lines late — the
        // first run of this module reported seven "accepted but undelivered"
        // lines that were nothing of the kind, and the shape of the list
        // (`[23, 39, 76, 113, …]`, one per token refill) was the giveaway. A
        // harness that mis-attributes a reply is a harness that invents a bug.
        drain(&mut c);
        c
    }
}

/// Read and discard whatever the login left on the link, until it goes quiet.
///
/// Counting the expected replies instead would be wrong twice over: a 202 is
/// answered with a **205**, not a type 1 (§6.5), so a drain that waited for two
/// type 1s would wait for one that never comes; and the roster pushes a 103 for
/// every arrival, so how many frames are waiting depends on who else is logged
/// in. Reading until silence needs to know neither.
fn drain(c: &mut Conn) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        // The read timeout set by `Server::client` is what ends this.
        if c.read_frame().is_err() {
            return;
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.raise();
        for id in self.state.user_ids() {
            if let Some(h) = self.state.handle(id) {
                h.shutdown();
            }
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// What one side of a run saw, so a failure prints the whole picture rather
/// than one number.
#[derive(Default, Debug)]
struct Tally {
    /// 207s put on the wire by the speaker.
    sent: usize,
    /// Type 1 `0/0` — the server accepted the line (§7.10).
    acked: usize,
    /// Type 1 `4/119` — the flood budget refused it.
    flooding: usize,
    /// Type 1 `1/20` — membership or the send mask refused it.
    denied: usize,
    /// Any other type 1.
    other_error: Vec<(u16, u16)>,
    /// Line numbers the server answered `0/0` to, in send order.
    accepted: Vec<u32>,
    /// Line numbers the observer received, in arrival order.
    seen: Vec<u32>,
}

impl Tally {
    /// Lines the server said yes to and then did not deliver. **This is the
    /// number the whole module is about**; anything above zero is silent loss.
    fn silently_lost(&self) -> Vec<u32> {
        self.accepted
            .iter()
            .copied()
            .filter(|i| !self.seen.contains(i))
            .collect()
    }
}

/// Speak `n` lines into Public Chat `gap` apart, each carrying `pad` bytes of
/// filler, with an observer counting.
///
/// `pad` is a parameter because the budget is priced in **fanned-out bytes**
/// (`session::Fanout`): a run of short lines and a run of full-size ones are
/// two different experiments, and a harness that could only do the first would
/// have nothing to say about the second.
///
/// The speaker reads its own type 1 for every line before sending the next, so
/// the pacing is real and every line's verdict is recorded. The observer runs
/// on its own thread because a 208 arrives while the speaker is still speaking
/// and a single-threaded reader would only ever see the tail.
fn run(srv: &Server, n: u32, gap: Duration, pad: usize) -> Tally {
    let mut obs = srv.client("observer");
    let seen: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let seen = Arc::clone(&seen);
        let done = Arc::clone(&done);
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                match obs.read_frame() {
                    Ok((h, p)) if h.msgtype == op::RECV_CHAT_TEXT => {
                        if let Some(ct) = messages::parse_chat_text(&p) {
                            if let Some(i) = line_number(&ct.text) {
                                seen.lock().expect("the tally").push(i);
                            }
                        }
                    }
                    _ => {}
                }
            }
            obs
        })
    };

    let mut speaker = srv.client("speaker");
    let mut t = Tally::default();
    for i in 0..n {
        let payload =
            messages::build_chat_text(PUBLIC_CHAT, &format!("L{i} {}", "x".repeat(pad)));
        if speaker.send_message(op::SEND_CHAT_TEXT, &payload).is_err() {
            break;
        }
        t.sent += 1;
        // The speaker's own 208 comes back too (§6.5: the room *including* the
        // sender), so read until the type 1 rather than taking the next frame.
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            match speaker.read_frame() {
                Ok((h, p)) if h.msgtype == op::ERROR => {
                    let Some(e) = messages::parse_error(&p) else { break };
                    match (e.major, e.minor) {
                        (0, 0) => {
                            t.acked += 1;
                            t.accepted.push(i);
                        }
                        (4, 119) => t.flooding += 1,
                        (1, 20) => t.denied += 1,
                        pair => t.other_error.push(pair),
                    }
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        thread::sleep(gap);
    }

    // Everything accepted has been fanned out by the time its ack was written,
    // but the observer's socket is a different socket; give it a moment to
    // drain before the count is taken.
    thread::sleep(Duration::from_millis(400));
    done.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    t.seen = seen.lock().expect("the tally").clone();
    t
}

/// `"L17 x"` -> `17`. Anything else is not one of ours.
fn line_number(text: &str) -> Option<u32> {
    text.split_whitespace()
        .next()?
        .strip_prefix('L')?
        .parse()
        .ok()
}

/// Write one run's numbers where a person can read them.
///
/// *"Every experiment ends in a text artifact."* The path is under
/// `captures/rust10/`, and a failure to write it is not a failure of the test:
/// the assertions below are the gate, this is the evidence.
fn artifact(name: &str, body: &str) {
    print!("{body}");
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust10");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    if let Ok(mut f) = std::fs::File::create(dir.join(name)) {
        let _ = f.write_all(body.as_bytes());
    }
}

// ===========================================================================
// the tests
// ===========================================================================

/// **The regression test for the reported defect.** 250 lines, 3 ms apart —
/// the verifier's own pacing — and every one of them must arrive.
///
/// Before the fix this printed `250 sent, 30 acked, 220 refused 4/119`: the
/// flood budget was refusing a machine-paced run at 333 lines a second, which
/// is what a *test* does and not what a person does. The refusals were visible
/// on the wire (§7.10) and invisible to the verifier's harness, which read no
/// replies — so "silent loss" was the right description of the experience and
/// the wrong description of the protocol.
#[test]
fn a_paced_run_arrives_whole() {
    let srv = Server::start();
    let t = run(&srv, 250, Duration::from_millis(3), 1);
    let body = format!(
        "kadexd chat relay, 250 lines paced 3 ms apart, one observer\n\
         \n\
         sent           {}\n\
         acked   0/0    {}\n\
         refused 4/119  {}\n\
         refused 1/20   {}\n\
         other type 1   {:?}\n\
         observer saw   {}\n\
         accepted-but-undelivered {:?}\n",
        t.sent,
        t.acked,
        t.flooding,
        t.denied,
        t.other_error,
        t.seen.len(),
        t.silently_lost()
    );
    artifact("chat-relay-paced250.txt", &body);
    assert_eq!(t.sent, 250);
    assert_eq!(t.denied, 0, "the speaker joined the room");
    assert_eq!(
        t.flooding, 0,
        "3 ms apart is a person with a script, not a flood"
    );
    assert_eq!(t.acked, 250, "every line accepted");
    assert!(
        t.silently_lost().is_empty(),
        "accepted lines that never reached the observer: {:?}",
        t.silently_lost()
    );
    assert_eq!(t.seen.len(), 250);
}

/// The same run with no pacing at all: as fast as one connection can push
/// 207s, which is a flood by any definition.
///
/// The property is **not** that everything arrives — a flood budget that never
/// refuses is not a flood budget. It is that **every line is accounted for**:
/// each 207 is either acked and delivered, or refused with `4/119` on the wire.
/// The sum has to be the number sent, with nothing unexplained in between.
#[test]
fn a_flood_is_refused_and_never_silently_dropped() {
    let srv = Server::start();
    // 16 KiB a line, because the budget prices bytes: 400 *short* lines to a
    // two-person room is a quarter of a megabyte and is not a flood by any
    // measure this server takes. Shouting at full frame size is.
    let t = run(&srv, 400, Duration::ZERO, 16 << 10);
    let body = format!(
        "kadexd chat relay, 400 lines of 16 KiB as fast as one connection can send them\n\
         \n\
         sent           {}\n\
         acked   0/0    {}\n\
         refused 4/119  {}\n\
         refused 1/20   {}\n\
         other type 1   {:?}\n\
         observer saw   {}\n\
         accepted-but-undelivered {:?}\n",
        t.sent,
        t.acked,
        t.flooding,
        t.denied,
        t.other_error,
        t.seen.len(),
        t.silently_lost()
    );
    artifact("chat-relay-flood400.txt", &body);
    assert_eq!(
        t.acked + t.flooding,
        t.sent,
        "every 207 answered, and answered with one of the two codes"
    );
    assert!(t.other_error.is_empty(), "{:?}", t.other_error);
    assert!(
        t.silently_lost().is_empty(),
        "accepted lines that never reached the observer: {:?}",
        t.silently_lost()
    );
}

/// A line accepted for a room with **two** listeners reaches both of them.
///
/// [`State::push`](crate::state::State::push) swallows per-recipient errors,
/// which is right for a dead socket and would be silent loss for a live one.
#[test]
fn every_member_of_the_room_gets_the_line() {
    let srv = Server::start();
    let mut a = srv.client("a");
    let mut b = srv.client("b");
    let mut speaker = srv.client("speaker");
    speaker
        .send_message(
            op::SEND_CHAT_TEXT,
            &messages::build_chat_text(PUBLIC_CHAT, "L0 hello"),
        )
        .expect("207");
    for (who, c) in [("a", &mut a), ("b", &mut b), ("speaker", &mut speaker)] {
        let mut got = None;
        let deadline = Instant::now() + Duration::from_secs(3);
        while Instant::now() < deadline && got.is_none() {
            if let Ok((h, p)) = c.read_frame() {
                if h.msgtype == op::RECV_CHAT_TEXT {
                    got = messages::parse_chat_text(&p).map(|ct| ct.text);
                }
            }
        }
        assert_eq!(got.as_deref(), Some("L0 hello"), "{who} missed the line");
    }
}

/// The counter behind the fix: how many lines the budget refused, per opcode,
/// so an operator can see a limiter working instead of guessing.
#[test]
fn refusals_are_counted_where_an_operator_can_see_them() {
    let srv = Server::start();
    let before = crate::session::refused_by_fanout();
    let t = run(&srv, 400, Duration::ZERO, 16 << 10);
    let after = crate::session::refused_by_fanout();
    let body = format!(
        "fan-out refusals counted server-wide: {} (speaker saw {} x 4/119)\n",
        after - before,
        t.flooding
    );
    artifact("chat-relay-refusal-counter.txt", &body);
    // `>=` and not `==`, and the reason is the counter's whole point: it is
    // **server-wide**, so another test's server — or, in production, another
    // connection — is free to add to it while this run is in flight. What can
    // never happen is a refusal the speaker was told about that the server did
    // not count, and that is what this asserts. An `==` here would be a test
    // that passes only when it runs alone, which is a test that will be
    // deleted the first time `cargo test` is run in parallel.
    assert!(
        after - before >= t.flooding as u64,
        "the speaker saw {} refusals; the server counted {}",
        t.flooding,
        after - before
    );
    assert!(t.flooding > 0, "the run has to refuse something to prove this");
}

/// A slow reader is dropped, and it is dropped **loudly**: the connection
/// closes, so the peer learns of it at the socket, and the server says so in
/// its own history (§7.10) instead of quietly deleting frames.
///
/// This is the one loss this server does by design, and the design is
/// *disconnect*, never *discard* — see [`crate::state::OUTBOX_MAX_BYTES`].
#[test]
fn a_backlogged_peer_is_disconnected_rather_than_quietly_skipped() {
    use crate::state::{Handle, OUTBOX_MAX_FRAMES};
    let l = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
    let addr = l.local_addr().expect("bound");
    let _client = std::net::TcpStream::connect(addr).expect("connect");
    let (server, _) = l.accept().expect("accept");
    let peer = server.peer_addr().expect("peer addr");
    let h = Handle::new(1, peer, kdx_proto::expand(&[0x11; 32]), 0, server, 1 << 20);
    // The reader never reads. Fill past the frame bound; the write side blocks
    // once the kernel buffers are full and the queue then grows to its cap.
    let big = vec![0u8; 64 << 10];
    let mut refusals = 0usize;
    let mut pushes = 0usize;
    for _ in 0..(OUTBOX_MAX_FRAMES * 4) {
        match h.push(op::RECV_CHAT_TEXT, &big) {
            Ok(()) => pushes += 1,
            Err(_) => {
                refusals += 1;
                break;
            }
        }
    }
    assert!(refusals > 0, "{pushes} pushes and the queue never filled");
    assert!(h.is_dead(), "a peer that overran its queue is marked dead");
}

/// Two speakers in the same room, each paced, both delivered whole.
///
/// The budget is per connection, so two people talking at a rate that is fine
/// for one of them has to stay fine for both — a bucket shared by accident
/// would show up here and nowhere else.
#[test]
fn two_speakers_do_not_share_one_budget() {
    let srv = Server::start();
    let mut obs = srv.client("observer");
    let seen = Arc::new(AtomicUsize::new(0));
    let done = Arc::new(AtomicBool::new(false));
    let watcher = {
        let seen = Arc::clone(&seen);
        let done = Arc::clone(&done);
        thread::spawn(move || {
            while !done.load(Ordering::Relaxed) {
                if let Ok((h, _)) = obs.read_frame() {
                    if h.msgtype == op::RECV_CHAT_TEXT {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        })
    };
    let mut hands = Vec::new();
    for k in 0..2 {
        let port = srv.port;
        hands.push(thread::spawn(move || {
            let mut c = Conn::connect_login(
                "127.0.0.1",
                port,
                "admin",
                &latin1("adminpass").expect("an ASCII password"),
            )
            .expect("the handshake");
            c.send_message(
                op::SET_IDENTITY,
                &messages::build_set_identity(&format!("s{k}"), None, None, None, 0),
            )
            .expect("100");
            c.send_message(op::JOIN_CHAT, &messages::build_join_chat(PUBLIC_CHAT))
                .expect("202");
            c.set_read_timeout(Some(Duration::from_millis(250)))
                .expect("a read timeout");
            drain(&mut c);
            let mut acked = 0usize;
            for i in 0..60 {
                let p = messages::build_chat_text(PUBLIC_CHAT, &format!("L{i} from {k}"));
                if c.send_message(op::SEND_CHAT_TEXT, &p).is_err() {
                    break;
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                while Instant::now() < deadline {
                    match c.read_frame() {
                        Ok((h, p)) if h.msgtype == op::ERROR => {
                            if let Some(e) = messages::parse_error(&p) {
                                if (e.major, e.minor) == (0, 0) {
                                    acked += 1;
                                }
                            }
                            break;
                        }
                        Ok(_) => continue,
                        Err(_) => break,
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
            acked
        }));
    }
    let acked: usize = hands.into_iter().map(|h| h.join().unwrap_or(0)).sum();
    thread::sleep(Duration::from_millis(400));
    done.store(true, Ordering::Relaxed);
    let _ = watcher.join();
    assert_eq!(acked, 120, "both speakers accepted whole");
    assert_eq!(
        seen.load(Ordering::Relaxed),
        120,
        "and the observer heard all of it"
    );
}

/// A client that has just walked a file share can still speak.
///
/// The end-to-end form of
/// [`crate::session::tests::browsing_files_does_not_silence_you_in_chat`], and
/// it is here as well as there because this is the shape a person meets it in:
/// open the File Browser, click through a few folders, type a line, be told you
/// are *banned for flooding*.
#[test]
fn browsing_the_share_does_not_silence_you_in_chat() {
    let srv = Server::start();
    let mut obs = srv.client("observer");
    let mut c = srv.client("browser");
    // One file browser walking a share. There is no `--root` here, so each 400
    // is answered `1/20` — which is fine and is the point: the *budget* is
    // spent before the share is consulted, so this drains the allowance
    // exactly as a successful browse would.
    let browsed = 40;
    for _ in 0..browsed {
        c.send_message(kdx_net::files::op::GET_FILE_LIST, &[])
            .expect("400");
    }
    drain(&mut c);
    c.send_message(
        op::SEND_CHAT_TEXT,
        &messages::build_chat_text(PUBLIC_CHAT, "L0 after browsing"),
    )
    .expect("207");

    let mut verdict = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while verdict.is_none() && Instant::now() < deadline {
        if let Ok((h, p)) = c.read_frame() {
            if h.msgtype == op::ERROR {
                verdict = messages::parse_error(&p).map(|e| (e.major, e.minor));
            }
        }
    }
    let mut heard = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    while !heard && Instant::now() < deadline {
        if let Ok((h, p)) = obs.read_frame() {
            heard = h.msgtype == op::RECV_CHAT_TEXT
                && messages::parse_chat_text(&p).is_some_and(|ct| ct.text == "L0 after browsing");
        }
    }
    artifact(
        "chat-crosstalk.txt",
        &format!(
            "kadexd: {browsed} x 400 Get File List, then one 207 Send Chat Text\n\
             \n\
             the 207 was answered {verdict:?}   (want Some((0, 0)))\n\
             the observer heard it: {heard}\n\
             \n\
             Before the split this was Some((4, 119)) and false: one token\n\
             bucket covered both opcodes, so a file browser spent the\n\
             allowance a chat line needed and the person was told they were\n\
             banned for flooding.\n"
        ),
    );
    assert_eq!(
        verdict,
        Some((0, 0)),
        "browsing must not spend the conversation budget"
    );
    assert!(heard, "and the line must actually be delivered");
}

/// The verifier's own experiment, at its own scale: four connections shouting
/// as fast as they can for five seconds, one observer counting.
///
/// `#[ignore]`d because it is five seconds of deliberate load and it asserts
/// nothing a bounded test cannot; it exists to produce
/// `captures/rust10/chat-relay-shout4.txt`, which is the number directly
/// comparable to the report this work started from — *"a raw observer saw 92 of
/// 15,556 lines"*. Run it with `cargo test -p kdx-server -- --ignored`.
#[test]
#[ignore]
fn four_shouters_and_one_observer() {
    let srv = Server::start();
    let mut obs = srv.client("observer");
    let got = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(AtomicUsize::new(0));
    let acked = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));

    let mut hands = Vec::new();
    for k in 0..4 {
        let (stop, acked, refused) = (Arc::clone(&stop), Arc::clone(&acked), Arc::clone(&refused));
        let port = srv.port;
        hands.push(thread::spawn(move || {
            let mut c = Conn::connect_login(
                "127.0.0.1",
                port,
                "admin",
                &latin1("adminpass").expect("an ASCII password"),
            )
            .expect("the handshake");
            c.send_message(
                op::SET_IDENTITY,
                &messages::build_set_identity(&format!("shout{k}"), None, None, None, 0),
            )
            .expect("100");
            c.send_message(op::JOIN_CHAT, &messages::build_join_chat(PUBLIC_CHAT))
                .expect("202");
            c.set_read_timeout(Some(Duration::from_millis(100)))
                .expect("a read timeout");
            drain(&mut c);
            let mut sent = 0usize;
            while !stop.load(Ordering::Relaxed) && sent < 4000 {
                let text = format!("flood {k} line {sent} {}", "x".repeat(200));
                if c
                    .send_message(op::SEND_CHAT_TEXT, &messages::build_chat_text(PUBLIC_CHAT, &text))
                    .is_err()
                {
                    break;
                }
                sent += 1;
                if let Ok((h, p)) = c.read_frame() {
                    if h.msgtype == op::ERROR {
                        match messages::parse_error(&p).map(|e| (e.major, e.minor)) {
                            Some((0, 0)) => acked.fetch_add(1, Ordering::Relaxed),
                            Some((4, 119)) => refused.fetch_add(1, Ordering::Relaxed),
                            _ => 0,
                        };
                    }
                }
            }
            sent
        }));
    }

    let end = Instant::now() + Duration::from_secs(5);
    while Instant::now() < end {
        if let Ok((h, _)) = obs.read_frame() {
            if h.msgtype == op::RECV_CHAT_TEXT {
                got.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    let sent: usize = hands.into_iter().map(|h| h.join().unwrap_or(0)).sum();
    thread::sleep(Duration::from_millis(500));
    let body = format!(
        "kadexd: 4 connections shouting 200-byte lines for 5 s, 1 observer\n\
         \n\
         207s sent      {sent}\n\
         acked   0/0    {}\n\
         refused 4/119  {}\n\
         observer saw   {} x 208\n\
         \n\
         acked + refused is short of sent because a shouter stops reading its\n\
         own replies when it hits its 4000-line cap; the observer's count is\n\
         the one to read, and it never falls below the acks.\n\
         \n\
         Slice 6's verifier ran this experiment before the conversation and\n\
         work budgets were split and reported: 15,556 lines shouted, observer\n\
         saw 92. Every one of the rest was answered 4/119 on the wire, and\n\
         nothing on the server's side said so out loud.\n",
        acked.load(Ordering::Relaxed),
        refused.load(Ordering::Relaxed),
        got.load(Ordering::Relaxed)
    );
    artifact("chat-relay-shout4.txt", &body);
}
