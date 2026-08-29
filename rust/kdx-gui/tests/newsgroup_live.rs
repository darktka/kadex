//! Making a newsgroup, configuring who may read it, and posting to it —
//! against **this repository's own `kdxd`**, started by this test on a port the
//! kernel picks.
//!
//! # Why this test exists at all
//!
//! Everything in `tests/newsgroup_admin.rs` is our writer read back by our own
//! reader, and protocol.md is explicit about what that is worth:
//!
//! > A round-trip test cannot stand in for this. Our own writer and our own
//! > reader agree on any shape at all, including a wrong one; the 610 of §7.6
//! > round-tripped green through this tree's tests for as long as it was broken
//! > on the wire.
//!
//! So this one hands the bytes to a **server** and asks it what it stored. It
//! is still not the vendor — for that, point `docker/vendor_server.sh` at it —
//! but it is a different process with its own parser, and it is what says the
//! access masks land where §7.6 puts them rather than merely where we put them.
//!
//! **A public KDX server is read-only and is never a test target.** This one
//! creates, edits and deletes newsgroups and posts to them; it must only ever
//! be pointed at a server this tree started.
//!
//! **A missing fixture is not a broken port.** With no `kdxd` built this prints
//! `SKIP` and returns, as `session_live.rs` and `kdx-net`'s live test do.
//!
//! The artefact is the narration on stdout: run with
//! `cargo test -p kdx-gui --test newsgroup_live -- --nocapture`.

use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

use kdx_gui::newsgroup;
use kdx_gui::session::{self, Dial, Inbound, NetCmd, NetEvent};
use kdx_net::news::{self as wire, NewsgroupSpec};

const PATIENCE: Duration = Duration::from_secs(10);

// --- the fixture ------------------------------------------------------------

/// A running `kdxd`, killed when this drops — in a guard rather than at the end
/// of the test, because a failing assertion unwinds and a daemon left listening
/// makes the *next* run fail for an unrelated reason.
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
    // Port 0: the kernel picks. Loopback only — a test must not put a server on
    // the network.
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
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = line.split_once("started on ") {
                let addr = rest.1.split_whitespace().next().unwrap_or("").to_string();
                let _ = tx.send(addr);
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

// --- driving ----------------------------------------------------------------

fn dial_of(addr: &str) -> Dial {
    let (h, p) = addr.rsplit_once(':').expect("host:port");
    Dial {
        protocol: kdx_gui::session::Protocol::Kdx,
        host: h.to_string(),
        port: p.parse().expect("a port"),
        login: "admin".to_string(),
        password: "adminpass".to_string(),
        nick: "ng-live".to_string(),
        foreground: [0x00, 0x00, 0x00],
        background: [0xff, 0xcc, 0x00],
        icon: None,
    }
}

/// Wait for the first frame of type `msgtype`, printing everything on the way.
fn until_frame(rx: &Receiver<Inbound>, msgtype: u32) -> Vec<u8> {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(inb) => match &inb.ev {
                NetEvent::Frame { msgtype: t, payload } => {
                    println!("  <- {t} ({} bytes)", payload.len());
                    if *t == msgtype {
                        return payload.clone();
                    }
                }
                NetEvent::Error { opcode, text } => {
                    panic!("the server refused {opcode}: {text} (waiting for {msgtype})")
                }
                NetEvent::Failed { why } => panic!("session failed: {why}"),
                // A NAME and not `{other:?}`: a `UserRecord`'s derived `Debug`
                // prints a whole 32x32 icon, and a thousand palette indices in
                // the artefact is a thousand lines nobody reads.
                other => println!("  <- {}", short(other)),
            },
            Err(RecvTimeoutError::Timeout) => panic!("no {msgtype} within {PATIENCE:?}"),
            Err(RecvTimeoutError::Disconnected) => panic!("the worker ended before {msgtype}"),
        }
    }
}

/// One short word per event, so the artefact stays readable: a `UserRecord`'s
/// derived `Debug` is a 32x32 bitmap and this file is meant to be read.
fn short(ev: &NetEvent) -> String {
    match ev {
        NetEvent::Opened { host, port } => format!("Opened {host}:{port}"),
        NetEvent::Users(u) => format!("Users({})", u.len()),
        NetEvent::UserChanged(u) => format!("UserChanged {} {:?}", u.user_id, u.name),
        NetEvent::UserGone(id) => format!("UserGone {id}"),
        NetEvent::ServerInfo { name, .. } => format!("ServerInfo {name:?}"),
        NetEvent::Greeting(_) => "Greeting".to_string(),
        NetEvent::ChatInfo { chat_id, name, .. } => format!("ChatInfo {chat_id} {name:?}"),
        NetEvent::TransferReady { .. } => "TransferReady".to_string(),
        NetEvent::Closed { why } => format!("Closed {why:?}"),
        other => format!("{other:?}"),
    }
}

/// **The whole round: create a group, read it back, post to it, delete it.**
///
/// Every frame this sends is built by the code the two windows call —
/// [`newsgroup::Action::request`] for 600/604/601 — so what is proved is not
/// that `kdx_net::news` can encode a record but that *this client's editor*
/// produces one a server accepts.
#[test]
fn a_newsgroup_made_by_this_client_is_readable_and_postable() {
    let Some(server) = start_kdxd() else { return };
    let (tx, rx) = mpsc::channel();
    // `App::new` opens no window and builds no event loop, so a `Waker` costs
    // nothing on a machine with no display — which is where this runs.
    let waker = kdx_ui::app::App::new(1, 1).waker();
    let link = session::dial(1, dial_of(&server.addr), tx, waker, None);
    // The login itself, which is also the 100 that now carries an icon.
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left).expect("an event") {
            Inbound { ev: NetEvent::Opened { host, port }, .. } => {
                println!("logged in to {host}:{port} as admin");
                break;
            }
            Inbound { ev: NetEvent::Failed { why }, .. } => panic!("could not log in: {why}"),
            _ => {}
        }
    }

    let send = |op: u32, payload: Vec<u8>| {
        println!("  -> {op} ({} bytes)", payload.len());
        assert!(
            link.send(NetCmd::Raw { msgtype: op, payload }),
            "the worker is gone"
        );
    };

    // The editor's own commands go through the worker that renders them, so
    // the 600/604/601 on the wire are the ones a click would make.
    let command = |act: newsgroup::Action, what: &str| {
        let cmd = act.command().unwrap_or_else(|| panic!("{what}"));
        println!("  -> {cmd:?}");
        assert!(link.send(cmd), "the worker is gone");
    };

    // --- 600 Create Newsgroup, exactly as the editor builds it --------------
    //
    // Class 0 reads and posts, class 1 reads. Two distinguishable masks, so a
    // server that mixed them up cannot pass.
    let spec = NewsgroupSpec {
        group_id: 0,
        name: "Live Test Group".to_string(),
        description: "made by kdx-gui's newsgroup editor".to_string(),
        archive_kb: 200,
        read_mask: wire::class_mask(&[0, 1]),
        post_mask: wire::class_mask(&[0]),
        unknown_30: 0,
    };
    command(
        newsgroup::Action::Save {
            server: 1,
            spec: Box::new(spec.clone()),
        },
        "a 600",
    );

    // --- 605, straight behind it on the same link ---------------------------
    //
    // §7.6: a 600 answers the requester with an eight-byte type-1 and pushes
    // NOTHING to anybody, the creator included. This is the re-ask
    // `Client::after_newsgroup_change` makes, and it is sent immediately rather
    // than on a timer because one session is one ordered stream handled in
    // order — if that were not so, this assertion is where it would show.
    send(605, wire::GET_NEWSGROUP_LIST_PAYLOAD.to_vec());
    let list = wire::parse_newsgroup_list(&until_frame(&rx, 606));
    assert_eq!(list.desync, None, "the 606 walk desynchronised");
    let made = list
        .groups
        .iter()
        .find(|g| g.name == spec.name)
        .unwrap_or_else(|| {
            panic!(
                "the group this client just created is not in the list: {:?}",
                list.groups.iter().map(|g| g.name.as_str()).collect::<Vec<_>>()
            )
        })
        .clone();
    println!("created group {} {:?}", made.group_id, made.name);
    assert_eq!(made.description, spec.description);

    // --- 602 -> 603: what did the SERVER store? -----------------------------
    //
    // This is the assertion the whole file is for. Under the reading
    // protocol.md carried for months — two 8-byte per-class bitmaps at `+0x18`
    // and `+0x20` — the two words this client wrote would have decoded as
    // classes nobody has, and the account that made the group would have been
    // refused `1/20` on it.
    send(602, wire::build_get_newsgroup(made.group_id).to_vec());
    let info = wire::parse_newsgroup_info(&until_frame(&rx, 603)).expect("a 603");
    assert_eq!(info.group_id, made.group_id);
    assert_eq!(info.name, spec.name, "the name did not round-trip");
    assert_eq!(info.description, spec.description);
    assert_eq!(
        wire::mask_classes(info.read_mask),
        vec![0, 1],
        "read mask came back {:#010x}",
        info.read_mask
    );
    assert_eq!(
        wire::mask_classes(info.post_mask),
        vec![0],
        "post mask came back {:#010x}",
        info.post_mask
    );
    // A u16be at +0x32, not a u32be at +0x30.
    assert_eq!(info.archive_kb, 200, "the archive size did not round-trip");

    // --- 611: post to it, which is what could not be tested before ----------
    send(
        611,
        wire::build_post_news(made.group_id, "Hello", "The first post in a group this client made."),
    );
    let notice = wire::parse_news_notice(&until_frame(&rx, 613)).expect("a 613");
    assert_eq!(notice.group_id, made.group_id, "the 613 named another group");
    assert_eq!(notice.count, 1, "the group's count after one post");
    println!("posted message {} ({} in the group)", notice.message_id, notice.count);

    send(607, wire::build_get_news_messages(made.group_id).to_vec());
    let msgs = wire::parse_news_messages(&until_frame(&rx, 608));
    assert_eq!(msgs.messages.len(), 1, "{:?}", msgs.messages);
    assert_eq!(msgs.messages[0].title, "Hello");

    // --- 604 Set Newsgroup, from the same builder ---------------------------
    let edited = NewsgroupSpec {
        group_id: made.group_id,
        name: "Live Test Group (edited)".to_string(),
        archive_kb: 1024,
        read_mask: wire::READ_ALL,
        ..spec.clone()
    };
    command(
        newsgroup::Action::Save {
            server: 1,
            spec: Box::new(edited.clone()),
        },
        "a 604",
    );
    send(602, wire::build_get_newsgroup(made.group_id).to_vec());
    let info = wire::parse_newsgroup_info(&until_frame(&rx, 603)).expect("a 603");
    assert_eq!(info.name, edited.name, "the rename did not take");
    assert_eq!(info.archive_kb, 1024);
    assert_eq!(info.read_mask, wire::READ_ALL);
    assert_eq!(
        wire::mask_classes(info.post_mask),
        vec![0],
        "the post mask was not preserved across a 604"
    );

    // --- 601 Delete Newsgroup, and the 605 behind it ------------------------
    command(
        newsgroup::Action::Delete {
            server: 1,
            group_id: made.group_id,
        },
        "a 601",
    );
    send(605, wire::GET_NEWSGROUP_LIST_PAYLOAD.to_vec());
    let list = wire::parse_newsgroup_list(&until_frame(&rx, 606));
    assert!(
        !list.groups.iter().any(|g| g.group_id == made.group_id),
        "the group survived its own 601"
    );
    println!("deleted group {}; {} left", made.group_id, list.groups.len());

    link.send(NetCmd::Close);
}

/// **The icon reaches the server at LOGIN, and every other client sees it.**
///
/// This is the other half of the round, and it belongs on a live link because
/// what was broken was not the encoder: `session::worker` built the login's 100
/// with `None` for the icon while passing both colours, so the picture was on
/// nobody's record until the person opened the settings window and pressed
/// Apply — once per connection.
///
/// Two sessions, so the assertion is made from the OUTSIDE: session two reads
/// session one's face out of a 101/103 rather than out of anything session one
/// believes about itself.
#[test]
fn an_icon_in_the_dial_is_on_the_record_every_other_client_sees() {
    let Some(server) = start_kdxd() else { return };
    let waker = kdx_ui::app::App::new(1, 1).waker();
    let (tx, rx) = mpsc::channel();

    // A picture through the real path: decode, quantise, and the §6.1 block
    // `to_block` checks by reading back.
    let mut png = kdx_ui::raster::Buffer::new(4, 4);
    for (i, p) in png.px.iter_mut().enumerate() {
        *p = [0x00ff_0000u32, 0x0000_ff00, 0x0000_00ff, 0x00ff_ffff][i % 4];
    }
    let mine = kdx_gui::icon::decode(&png.png_bytes()).expect("a picture");
    assert!(mine.palette.len() >= 2, "a flat icon would prove nothing");

    let mut wearing = dial_of(&server.addr);
    wearing.nick = "has-a-face".to_string();
    wearing.icon = Some(mine.clone());
    let one = session::dial(1, wearing, tx.clone(), waker.clone(), None);

    // A second account would need creating; the same login twice is enough,
    // because what is being read is the OTHER session's user record.
    let mut plain = dial_of(&server.addr);
    plain.nick = "watcher".to_string();
    let two = session::dial(2, plain, tx, waker, None);

    // Session two's own view: whichever record names `has-a-face`, from its
    // 101 or from the 103 that announces the join, whichever order they land in.
    let deadline = Instant::now() + PATIENCE;
    let mut seen = None;
    while seen.is_none() && Instant::now() < deadline {
        let left = deadline.saturating_duration_since(Instant::now());
        let Ok(inb) = rx.recv_timeout(left) else { break };
        if inb.server != 2 {
            continue;
        }
        let records = match &inb.ev {
            NetEvent::Users(v) => v.clone(),
            NetEvent::UserChanged(u) => vec![u.clone()],
            NetEvent::Failed { why } => panic!("session 2 failed: {why}"),
            _ => continue,
        };
        for r in records {
            println!("  [2] sees {:?} icon={}", r.name, r.icon.is_some());
            if r.name == "has-a-face" {
                seen = Some(r);
                break;
            }
        }
    }
    let record = seen.expect("session 2 never saw a user called has-a-face");

    // The face on somebody else's screen is the face that was picked. This
    // assertion failed before the fix: the record carried the stock template
    // block, because the login's 100 passed `None`.
    let got = record.icon.expect("the record carries no icon block at all");
    assert_eq!(got, mine, "the icon on the wire is not the one that was picked");
    println!(
        "session 2 sees session 1's own {}-colour icon on its user record",
        got.palette.len()
    );

    one.send(NetCmd::Close);
    two.send(NetCmd::Close);
}
