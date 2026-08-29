//! The session worker against a real KDX server: **this repository's own
//! `kdxd`**, started by this test on a port the kernel picks.
//!
//! A public KDX server is read-only and is never a test target. Nothing here
//! needs one: `kdxd` speaks the same §3 framing, the same §4 handshake and the
//! same §6 messages, it is in this tree, and it can be killed. The vendor's
//! 1.620 server in `docker/` is the other option and is the one to reach for
//! when a *shape* is in question; what is in question here is the client's
//! threading, so the cheaper fixture is the right one.
//!
//! **A missing fixture is not a broken port.** If `kdxd` has not been built,
//! this prints `SKIP` and returns, which is what `kdx-proto`'s capture test and
//! `kdx-net`'s live test already do. `cargo test` at the workspace root builds
//! every member's binaries before it runs any test, so in the normal case it is
//! there.
//!
//! Artefacts, both required by §8 of the slice contract:
//!
//! * `<target>/artifacts/session-trace.txt` — every frame of the traced
//!   session, written by `session::dial`'s own `--trace` path;
//! * this test's own narration on stdout, which is why every step prints. Run
//!   it with `-- --nocapture` and redirect.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use kdx_gui::session::{self, Dial, Inbound, NetCmd, NetEvent};
use kdx_net::messages::PUBLIC_CHAT;

/// How long any one thing is given before the test calls it a failure. A local
/// server on loopback answers in single-digit milliseconds; ten seconds is a
/// hang, not a slow machine.
const PATIENCE: Duration = Duration::from_secs(10);

// --- the fixture -----------------------------------------------------------

/// A running `kdxd`, killed when this drops.
///
/// In a guard rather than at the end of the test on purpose: a failing
/// assertion unwinds, and a daemon left listening after a failed test run is
/// the sort of thing that makes the *next* run fail for an unrelated reason.
struct Kdxd {
    child: Child,
    addr: String,
}

impl Drop for Kdxd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `<target>/<profile>/deps/<this test>` -> `<target>/<profile>`.
fn profile_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.parent()?.to_path_buf())
}

fn start_kdxd() -> Option<Kdxd> {
    let dir = profile_dir()?;
    let bin = dir.join(if cfg!(windows) { "kdxd.exe" } else { "kdxd" });
    if !bin.exists() {
        println!("SKIP: no kdxd at {} — build it with `cargo build -p kdx-server`", bin.display());
        return None;
    }
    // Port 0: the kernel picks, and the log line is the only place it is said.
    // Loopback only, because a test must not put a server on the network.
    let mut child = Command::new(&bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--admin",
            "admin",
            "--admin-password",
            "adminpass",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;

    let stderr = child.stderr.take().expect("stderr was piped");
    let (tx, rx) = mpsc::channel();
    // On its own thread: reading the pipe in the test would block the test if
    // the server never printed the line, which is the failure this is trying to
    // report rather than reproduce.
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = line.split_once("started on ") {
                let addr = rest.1.split_whitespace().next().unwrap_or("").to_string();
                let _ = tx.send(addr);
                // Keep draining, or a chatty server fills the pipe and blocks.
            }
        }
    });

    match rx.recv_timeout(PATIENCE) {
        Ok(addr) if !addr.is_empty() => {
            println!("kdxd listening on {addr}");
            Some(Kdxd { child, addr })
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("kdxd never said where it was listening");
        }
    }
}

// --- driving a session -----------------------------------------------------

fn split(addr: &str) -> (String, u16) {
    let (h, p) = addr.rsplit_once(':').expect("host:port");
    (h.to_string(), p.parse().expect("a port"))
}

fn dial_of(addr: &str, nick: &str) -> Dial {
    let (host, port) = split(addr);
    Dial {
        protocol: kdx_gui::session::Protocol::Kdx,
        host,
        port,
        login: "admin".to_string(),
        password: "adminpass".to_string(),
        nick: nick.to_string(),
        foreground: [0x00, 0x00, 0x00],
        background: [0xff, 0xcc, 0x00],
        // No icon: these tests assert what comes back off a live link, and a
        // 100 carrying the stock template block is exactly the record a client
        // that has never picked a picture sends.
        icon: None,
    }
}

/// Drain the queue, printing everything that goes past, until `want` accepts.
///
/// One helper and not one per session, because **the sessions interleave**:
/// two workers write into one queue and the order between them is whatever the
/// two servers' threads did. A first draft waited for session 1's `Opened` and
/// then for session 2's, which threw session 2's away while waiting for
/// session 1's and then timed out looking for it — a bug that only exists
/// because there is more than one session, which is exactly what this test is
/// here to exercise.
///
/// Printing every event is the point of the narration artefact: the order in
/// which a real server pushes 101, 105, 203 and the type-1 acknowledgements is
/// the thing a reader of this test wants to see, and it is not written down
/// anywhere else.
fn until<T>(
    rx: &Receiver<Inbound>,
    what: &str,
    mut want: impl FnMut(&Inbound) -> Option<T>,
) -> T {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(inb) => {
                println!("  [{}] {}", inb.server, describe(&inb.ev));
                if let Some(v) = want(&inb) {
                    return v;
                }
                if let NetEvent::Failed { why } = &inb.ev {
                    panic!("session {} failed while waiting for {what}: {why}", inb.server);
                }
            }
            Err(RecvTimeoutError::Timeout) => panic!("no {what} within {PATIENCE:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("every worker ended before {what}"),
        }
    }
}

/// One line per event, short enough to read a whole session at once.
fn describe(ev: &NetEvent) -> String {
    match ev {
        NetEvent::Opened { host, port } => format!("Opened {host}:{port}"),
        NetEvent::Failed { why } => format!("Failed: {why}"),
        NetEvent::Users(u) => format!(
            "Users({}) {:?}",
            u.len(),
            u.iter().map(|x| x.name.as_str()).collect::<Vec<_>>()
        ),
        NetEvent::UserChanged(u) => format!("UserChanged {} {:?}", u.user_id, u.name),
        NetEvent::UserGone(id) => format!("UserGone {id}"),
        NetEvent::ServerInfo { name, description } => {
            format!("ServerInfo {name:?} {description:?}")
        }
        NetEvent::Greeting(g) => format!("Greeting {g:?}"),
        NetEvent::ChatInfo {
            chat_id,
            name,
            members,
        } => format!("ChatInfo {chat_id} {name:?} members={members:?}"),
        NetEvent::ChatJoined { chat_id, user } => format!("ChatJoined {chat_id} {user}"),
        NetEvent::ChatParted { chat_id, user } => format!("ChatParted {chat_id} {user}"),
        NetEvent::Chat {
            chat_id,
            sender,
            text,
        } => format!("Chat {chat_id} from {sender}: {text:?}"),
        NetEvent::ChatList(c) => format!(
            "ChatList({}) {:?}",
            c.len(),
            c.iter().map(|x| x.name.as_str()).collect::<Vec<_>>()
        ),
        NetEvent::ChatTopic {
            chat_id,
            user,
            topic,
            nickname,
        } => format!("ChatTopic {chat_id} by {user} ({nickname:?}): {topic:?}"),
        NetEvent::ChatInvitation {
            chat_id,
            inviter,
            name,
        } => format!("ChatInvitation {chat_id} {name:?} from {inviter}"),
        NetEvent::ChatDeleted { chat_id } => format!("ChatDeleted {chat_id}"),
        NetEvent::Error { opcode, text } => format!("Error answering {opcode}: {text}"),
        // Slice 7's two. `TransferReady` names no secret on purpose: the whole
        // reason `Secret32` writes its own `Debug` is that this line is one of
        // the places a derived one would put the master key on a screen.
        NetEvent::Pm { from, text } => format!("Pm from {from}: {text:?}"),
        NetEvent::TransferReady { user_id, .. } => {
            format!("TransferReady for user {user_id}")
        }
        NetEvent::Frame { msgtype, payload } => {
            format!("Frame {msgtype} len={}", payload.len())
        }
        NetEvent::ChatLine { chat_id, text } => format!("ChatLine in {chat_id}: {text:?}"),
        NetEvent::Hotline(t) => format!("Hotline {t:?}"),
        NetEvent::Listing(items) => format!("Listing of {} items", items.len()),
        NetEvent::TransferTicket { id, reference, .. } => format!("TransferTicket {id} ref {reference}"),
        NetEvent::TransferRefused { id, why } => format!("TransferRefused {id}: {why}"),
        NetEvent::FileOpNote(text) => format!("FileOpNote: {text}"),
        NetEvent::FileInfo { path, item } => format!("FileInfo {path:?}: {}", item.is_ok()),
        NetEvent::UserInfo { user_id, text, .. } => format!("UserInfo {user_id}: {}", text.is_ok()),
        NetEvent::ListingRefused { why } => format!("ListingRefused: {why}"),
        NetEvent::NewsGroups(groups) => format!("NewsGroups: {}", groups.len()),
        NetEvent::NewsMessages { group_id, messages } => format!("NewsMessages in {group_id}: {}", messages.len()),
        NetEvent::Closed { why } => {
            if why.is_empty() {
                "Closed (we asked)".to_string()
            } else {
                format!("Closed: {why}")
            }
        }
    }
}

// --- the test --------------------------------------------------------------

#[test]
fn two_sessions_against_our_own_kdxd() {
    let Some(server) = start_kdxd() else {
        return;
    };

    let trace = profile_dir()
        .expect("a profile directory")
        .parent()
        .expect("a target directory")
        .join("artifacts")
        .join("session-trace.txt");
    // Start from nothing, so the artefact is this run and not this run plus
    // every run before it. The writer itself appends, deliberately — see
    // `session::trace_writer`.
    let _ = std::fs::remove_file(&trace);

    // One receiver for every session, exactly as the shell has: the sender is
    // cloned into each worker and `Inbound::server` is what tells them apart.
    let (tx, rx) = mpsc::channel();
    // `App::new` opens no window and builds no event loop, so a `Waker` costs
    // nothing on a machine with no display — which is where this runs.
    let waker = kdx_ui::app::App::new(1, 1).waker();

    println!("dialling {} twice", server.addr);
    let one = session::dial(
        1,
        dial_of(&server.addr, "alice"),
        tx.clone(),
        waker.clone(),
        Some(trace.clone()),
    );
    let two = session::dial(2, dial_of(&server.addr, "bob"), tx.clone(), waker, None);

    // -- both come up, and both are in the room ----------------------------
    //
    // **One drain, not three.** Everything both workers produce lands in one
    // queue, so a wait that is looking for a 105 also *consumes* the 101 that
    // went past on the way — the second draft of this test waited for the
    // Server Info first and then looked for a user list that it had already
    // thrown away. A compound predicate over one pass has nowhere for an event
    // to go missing.
    let mut up = [false; 3];
    let mut info = String::new();
    let mut seen: Vec<String> = Vec::new();
    until(&rx, "both sessions up, named, and in the room", |i| {
        match &i.ev {
            NetEvent::Opened { .. } => up[i.server as usize] = true,
            // Session 1's view of who is here: its own 101, plus a 102 for
            // every later 100 anyone sends. Either can be the event that
            // completes the pair, so both are taken.
            NetEvent::Users(us) if i.server == 1 => {
                seen.extend(us.iter().map(|u| u.name.clone()));
            }
            NetEvent::UserChanged(u) if i.server == 1 => seen.push(u.name.clone()),
            NetEvent::ServerInfo { name, .. } if i.server == 1 => info = name.clone(),
            _ => {}
        }
        (up[1]
            && up[2]
            && !info.is_empty()
            && seen.iter().any(|n| n == "alice")
            && seen.iter().any(|n| n == "bob"))
        .then_some(())
    });
    println!("both sessions are up on {info:?}, and each knows both nicks");

    // -- a chat line crosses the server -------------------------------------
    //
    // This is the whole seam in one move: a `NetCmd` written by session 1's
    // thread, a 208 read by session 2's, and two `Inbound`s that cannot be
    // confused because each carries its own id.
    let line = "the quick brown fox — \u{fc}n\u{ef}c\u{f6}d\u{e9}";
    assert!(
        one.send(NetCmd::Chat {
            chat_id: PUBLIC_CHAT,
            text: line.to_string(),
        }),
        "the worker is alive, so the command queues"
    );

    let mut heard = [false; 3];
    until(&rx, "the chat line on both sessions", |i| {
        if let NetEvent::Chat { sender, text, .. } = &i.ev {
            if text == line {
                assert_ne!(*sender, 0, "a 208 names its sender (\u{a7}6.5)");
                heard[i.server as usize] = true;
            }
        }
        (heard[1] && heard[2]).then_some(())
    });
    println!("both sessions received the line verbatim");

    // -- hanging up is deliberate and says so -------------------------------
    one.close();
    let why = until(&rx, "session 1's Closed", |i| match &i.ev {
        NetEvent::Closed { why } if i.server == 1 => Some(why.clone()),
        _ => None,
    });
    assert_eq!(why, "", "an empty reason is how the shell knows it was us");

    // Session 2 is still live and still hears the server: session 1 leaving is
    // a 104, and it arrives on a session nobody touched.
    until(&rx, "session 1's departure on session 2", |i| {
        (i.server == 2 && matches!(i.ev, NetEvent::UserGone(_))).then_some(())
    });
    println!("session 2 saw session 1 leave");

    two.close();
    until(&rx, "session 2's Closed", |i| match &i.ev {
        NetEvent::Closed { why } if i.server == 2 => Some(why.clone()),
        _ => None,
    });

    // Both workers have returned, so every clone of the sender is gone except
    // the one this test holds. Dropping it proves there is no third thread
    // still attached to the queue.
    drop(tx);
    drop(one);
    drop(two);
    assert!(
        rx.recv().is_err(),
        "no worker outlives its session: the queue is closed once both have ended"
    );

    // -- the artefact -------------------------------------------------------
    let body = std::fs::read_to_string(&trace).expect("the trace was written");
    let tx_lines = body.lines().filter(|l| l.starts_with("TX ")).count();
    let rx_lines = body.lines().filter(|l| l.starts_with("RX ")).count();
    assert!(tx_lines >= 2, "at least the 100 and the 202 went out");
    assert!(rx_lines >= 3, "at least a 101, a 105 and a 203 came back");
    assert!(
        body.contains("Receive Chat Text"),
        "the traced session is the one that said something"
    );
    println!(
        "trace: {} lines ({tx_lines} out, {rx_lines} in) at {}",
        body.lines().count(),
        trace.display()
    );
}
