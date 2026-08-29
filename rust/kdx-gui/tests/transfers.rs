//! The transfer engine, twice: once with nothing behind it and once against a
//! real §7.4 peer.
//!
//! # What is proved here and what is proved elsewhere
//!
//! `transfer.rs` and `xferwin.rs` carry unit tests for everything that is pure
//! — `human_size`, `check_upload_size`, `download_target`, the phase machine,
//! the sink, and the row diff. This file is for the two things a unit test
//! cannot reach: **a real transfer link**, and **the fact that starting one
//! does not block the caller**.
//!
//! # The peer
//!
//! `kdxd` from this tree, started by this test on a port the kernel picks, with
//! its own `--root` full of files this test wrote. **A public KDX server is
//! read-only and is never a test target for anything in this slice** — and this
//! half of the slice is the half that writes, so that rule is not a formality
//! here.
//!
//! **A missing fixture is not a broken port.** With no `kdxd` built, every live
//! test prints `SKIP` and passes, which is what `kdx-proto`'s capture test and
//! `tests/session_live.rs` already do. `cargo test` at the workspace root
//! builds every member's binaries first, so in the normal case it is there.
//!
//! # The upload direction, and why it is not here
//!
//! `kdxd` **does not implement 415/416/417/418**: `files_srv.rs`'s transfer
//! dispatch answers `files::op::UPLOAD => Ok(())` and lets the link close, with
//! a comment saying what to wire in when the upload half lands. So there is no
//! peer in this tree that can receive an upload, and this file cannot test one.
//! The upload path was verified instead against the **vendor's own 1.620
//! server** in `docker/vendor_server.sh`, at 0, 1, 4096, 65537 and 200003
//! bytes, each one fetched back over a fresh §7.4 link and compared byte for
//! byte as well as by md5; see `captures/rust10/transfers-live.txt` and the
//! slice report. [`upload_against_a_vendor_server`] is that run, kept
//! here and `#[ignore]`d, driven by `KDX_VENDOR=host:port` — it is `#[ignore]`d
//! rather than SKIP-on-absent because a container is not a build artefact and
//! `cargo test` must not start one.
//!
//! # The artefact
//!
//! Every experiment ends in a text artifact: this one writes
//! `captures/rust10/transfers-live-download.txt`, a line per file with its
//! size, the two md5 sums and the verdict. The byte comparison in the assertions is the
//! stronger check — it is every byte rather than 128 bits of them — and the md5
//! is what goes in the report, where a reader can check it against `md5` on
//! their own copy.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::time::{Duration, Instant};

use kdx_gui::session::{self, Dial, Inbound, NetEvent, SessionHandle};
use kdx_gui::state::Creds;
use kdx_gui::transfer::{
    self, check_upload_size, download_target, part_path, Dir, Phase, Transfer, TransferEvent,
    XferMsg, UPLOAD_MAX_RESIDENT,
};
use kdx_gui::xferwin;
use kdx_ui::app::Waker;

/// How long any one thing is given before the test calls it a failure. A local
/// server on loopback answers in single-digit milliseconds; twenty seconds is a
/// hang, not a slow machine — and it is longer than `TRANSFER_TIMEOUT`, so a
/// transfer that ends by timing itself out is still seen ending.
const PATIENCE: Duration = Duration::from_secs(20);

/// The three sizes that caught the framing bug, plus the two edges either side
/// of "is there a frame at all".
///
/// 4096 is one page and a whole number of cipher blocks; 65537 is one byte past
/// a 64 KiB socket slice, which is where a reader that assumed one read per
/// frame came apart; 200003 is neither, and is the size §7.4's own upload
/// resume example uses. 0 and 1 are here because a zero-length file is the one
/// case that never enters the data loop at all.
const SIZES: [u64; 5] = [0, 1, 4096, 65537, 200003];

/// Big enough that a cancel lands in the middle of it: `Download::stream_to`
/// hands the sink at most 64 KiB at a time, so this is 256 steps, and a poll
/// every millisecond cannot miss all of them.
const BIG: u64 = 16 << 20;

// =============================================================================
// Pure — no socket, no screen
// =============================================================================

#[test]
fn the_upload_ceiling_is_at_64_mib_and_says_why() {
    assert!(check_upload_size(UPLOAD_MAX_RESIDENT).is_ok());
    assert!(check_upload_size(UPLOAD_MAX_RESIDENT - 1).is_ok());
    let e = check_upload_size(UPLOAD_MAX_RESIDENT + 1).expect_err("one byte over the ceiling");
    // A ceiling with no cause attached reads like an arbitrary limit somebody
    // should raise, and raising this one is precisely the wrong fix.
    assert!(e.contains("twice"), "{e}");
    assert!(e.contains("kdx-net"), "{e}");
}

#[test]
fn a_download_destination_is_a_leaf_of_the_folder_and_nothing_else() {
    let dir = Path::new("/tmp/KDX-Downloads");
    assert_eq!(
        download_target(dir, "hello.txt").expect("an ordinary name"),
        dir.join("hello.txt")
    );
    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "a\\b",
        "a\0b",
        "../../.ssh/authorized_keys",
    ] {
        assert!(download_target(dir, bad).is_err(), "{bad:?} must be refused");
    }
    assert!(download_target(dir, &"a".repeat(300)).is_err());
}

/// The no-repaint-per-block property, stated as a test: the row a
/// `poll_transfers` diff compares does not change for a sub-percent advance and
/// does change at the boundary.
#[test]
fn the_row_diff_is_a_whole_percent_wide() {
    let t = Transfer::new(
        1,
        1,
        Dir::Down,
        "big.bin".to_string(),
        vec!["big.bin".to_string()],
        PathBuf::from("/tmp/big.bin"),
        1_000_000,
    );
    let ts = vec![t];
    ts[0].done.store(300_000, Ordering::Relaxed);
    let at_thirty = xferwin::rows(&ts);
    ts[0].done.store(309_999, Ordering::Relaxed);
    assert!(xferwin::rows_eq(&at_thirty, &xferwin::rows(&ts)));
    ts[0].done.store(310_000, Ordering::Relaxed);
    assert!(!xferwin::rows_eq(&at_thirty, &xferwin::rows(&ts)));
}

// =============================================================================
// The fixture
// =============================================================================

/// A running `kdxd` and the directory it shares, both gone when this drops.
///
/// In a guard rather than at the end of the test on purpose: a failing
/// assertion unwinds, and a daemon left listening after a failed run is the
/// sort of thing that makes the *next* run fail for an unrelated reason.
struct Kdxd {
    child: Child,
    addr: String,
    root: PathBuf,
}

impl Drop for Kdxd {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn profile_dir() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.parent()?.to_path_buf())
}

/// Deterministic bytes, so a comparison means something and a rerun compares
/// the same thing. A multiplicative step, taken a byte at a time — this is a
/// fixture, not a generator anybody should reuse.
fn filler(n: u64) -> Vec<u8> {
    let mut v = Vec::with_capacity(n as usize);
    let mut x: u32 = 0x1234_5678;
    for _ in 0..n {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        v.push((x >> 24) as u8);
    }
    v
}

fn start_kdxd(what: &str) -> Option<Kdxd> {
    let dir = profile_dir()?;
    let bin = dir.join(if cfg!(windows) { "kdxd.exe" } else { "kdxd" });
    if !bin.exists() {
        println!(
            "SKIP: no kdxd at {} - build it with `cargo build -p kdx-server`",
            bin.display()
        );
        return None;
    }
    let root = dir.join(format!("xfer-root-{what}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("a share to serve");
    for n in SIZES {
        fs::write(root.join(format!("size-{n}.bin")), filler(n)).expect("a fixture file");
    }
    fs::write(root.join("big.bin"), filler(BIG)).expect("the big fixture");

    // Port 0: the kernel picks. Loopback only, because a test must not put a
    // server on the network.
    let mut child = Command::new(&bin)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--root",
            root.to_str().expect("a utf-8 path"),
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
    // On its own thread: reading the pipe here would block the test if the
    // server never printed the line, which is the failure this is trying to
    // report rather than reproduce.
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
            println!("kdxd listening on {addr}, sharing {}", root.display());
            Some(Kdxd { child, addr, root })
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&root);
            panic!("kdxd never said where it was listening");
        }
    }
}

fn split(addr: &str) -> (String, u16) {
    let (h, p) = addr.rsplit_once(':').expect("host:port");
    (h.to_string(), p.parse().expect("a port"))
}

/// A logged-in session, and the transfer credentials it snooped out of the 105.
///
/// **This is the whole reason `NetEvent::TransferReady` exists.** The 32 bytes
/// and the user id are read off the `Conn` by `pump`, which is the only thing
/// that holds one; without them `connect_transfer` is refused with the blanket
/// `0x01`, which names no cause and reads exactly like a wrong password.
fn login(addr: &str) -> (SessionHandle, Receiver<Inbound>, Creds) {
    let (host, port) = split(addr);
    let (tx, rx) = mpsc::channel();
    let d = Dial {
        protocol: kdx_gui::session::Protocol::Kdx,
        host: host.clone(),
        port,
        login: "admin".to_string(),
        password: "adminpass".to_string(),
        nick: "xfer-test".to_string(),
        foreground: [0x00, 0x00, 0x00],
        background: [0xff, 0xcc, 0x00],
        // No icon: these tests assert what comes back off a live link, and a
        // 100 carrying the stock template block is exactly the record a client
        // that has never picked a picture sends.
        icon: None,
    };
    let handle = session::dial(1, d, tx, Waker::new(), None);

    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(inb) => match inb.ev {
                NetEvent::TransferReady { master, user_id } => {
                    println!("105 gave a transfer key and user id {user_id}");
                    return (
                        handle,
                        rx,
                        Creds {
                            master,
                            user_id,
                            host,
                            port,
                        },
                    );
                }
                NetEvent::Failed { why } => panic!("the session failed: {why}"),
                _ => {}
            },
            Err(RecvTimeoutError::Timeout) => {
                panic!("no 105 Server Info within {PATIENCE:?}, so no transfer link is possible")
            }
            Err(RecvTimeoutError::Disconnected) => panic!("the worker ended before the 105"),
        }
    }
}

/// Drain the transfer channel until this transfer ends, folding every event
/// into `t` exactly as `Client::on_frame` does.
///
/// Folding through [`Transfer::apply`] and not by hand is the point: the test
/// then exercises the same state machine the client runs, so a phase this file
/// asserts is a phase the window would show.
fn settle(t: &mut Transfer, rx: &Receiver<XferMsg>) -> Phase {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(m) => {
                assert_eq!(m.id, t.id, "an event for somebody else's transfer");
                let terminal = !matches!(m.what, TransferEvent::Started { .. });
                t.apply(m.what);
                if terminal {
                    return t.phase.clone();
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                panic!("{} never ended within {PATIENCE:?}", t.name)
            }
            Err(RecvTimeoutError::Disconnected) => panic!("the transfer thread vanished"),
        }
    }
}

/// `md5` on a Mac, `md5sum` on Linux, and `None` where there is neither.
///
/// Shelled out rather than implemented: the assertions compare **every byte**,
/// which is the stronger check, and the sum exists only so a reader of the
/// artefact can repeat it by hand on their own copy of the file.
fn md5_of(p: &Path) -> Option<String> {
    for (bin, args) in [("md5", vec!["-q"]), ("md5sum", vec![])] {
        if let Ok(o) = Command::new(bin).args(&args).arg(p).output() {
            if o.status.success() {
                let s = String::from_utf8_lossy(&o.stdout);
                if let Some(first) = s.split_whitespace().next() {
                    return Some(first.to_string());
                }
            }
        }
    }
    None
}

/// The download half's own file.
///
/// **Not `transfers-live.txt`.** That name holds the round's combined record —
/// both directions, assembled once from a run of this file and of the vendor
/// test below — and `cargo test` runs only the half that has a peer in this
/// tree, so writing it here would quietly replace a two-direction record with
/// a one-direction one every time anybody ran the suite.
fn artifact(lines: &[String]) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust10");
    let _ = fs::create_dir_all(&dir);
    let path = dir.join("transfers-live-download.txt");
    let mut body = String::from(
        "# kdx-gui downloads, live against kdxd from this tree.\n\
         # The upload half has no peer here (see this file's module doc) and is\n\
         # in transfers-live-upload.txt; transfers-live.txt is both together.\n\
         # columns: direction, bytes, md5(source), md5(destination), verdict\n",
    );
    for l in lines {
        body.push_str(l);
        body.push('\n');
    }
    let _ = fs::write(&path, body);
    println!("wrote {}", path.display());
}

// =============================================================================
// Live: downloads
// =============================================================================

/// Every size, byte for byte, through the same seam the File Browser uses.
///
/// The destination is built with [`download_target`] from the leaf **this test
/// asked for**, never from the name in the 413 — the rule `kdx-cli::do_files_get`
/// states and this file inherits.
#[test]
fn downloads_at_every_size_arrive_byte_for_byte() {
    let Some(server) = start_kdxd("dl") else { return };
    let (link, _rx, creds) = login(&server.addr);
    let into = server.root.join("downloaded");
    fs::create_dir_all(&into).expect("a destination folder");

    let (xtx, xrx): (Sender<XferMsg>, Receiver<XferMsg>) = mpsc::channel();
    let mut report = Vec::new();

    for (i, n) in SIZES.iter().enumerate() {
        let leaf = format!("size-{n}.bin");
        let local = download_target(&into, &leaf).expect("a plain leaf");
        let mut t = Transfer::new(
            i as u64 + 1,
            1,
            Dir::Down,
            leaf.clone(),
            vec![leaf.clone()],
            local.clone(),
            0,
        );

        // The property the UI thread depends on: this returns at once, whatever
        // the file weighs. Nothing here is on the UI thread, but the call is
        // the same call, and a `start_download` that had crept into it would
        // show up as tens of milliseconds even on loopback.
        let began = Instant::now();
        transfer::spawn_download(
            t.id,
            t.server,
            &creds,
            t.remote.clone(),
            t.local.clone(),
            false,
            t.counter(),
            t.cancel_flag(),
            t.pause_flag(),
            xtx.clone(),
            Waker::new(),
        )
        .expect("a thread for the transfer");
        let spawn_cost = began.elapsed();
        assert!(
            spawn_cost < Duration::from_millis(100),
            "spawn_download blocked for {spawn_cost:?}"
        );

        let phase = settle(&mut t, &xrx);
        assert_eq!(phase, Phase::Done, "{leaf} did not finish");
        assert_eq!(t.size, *n, "the 413 announced a different size");
        assert_eq!(t.done_now(), *n);
        assert_eq!(t.fraction(), 1.0);

        let want = fs::read(server.root.join(&leaf)).expect("the source file");
        let got = fs::read(&local).expect("the downloaded file");
        assert_eq!(got.len() as u64, *n, "{leaf} is the wrong length");
        assert_eq!(got, want, "{leaf} differs from the source");
        // The `.part` file is gone: the destination path only ever holds a
        // complete file, and the rename is what makes that true.
        assert!(!part_path(&local).exists(), "a .part file survived success");

        let src = md5_of(&server.root.join(&leaf)).unwrap_or_else(|| "n/a".into());
        let dst = md5_of(&local).unwrap_or_else(|| "n/a".into());
        assert_eq!(src, dst, "{leaf}: md5 differs");
        println!("down {n:>7} {src} {dst} identical");
        report.push(format!("down\t{n}\t{src}\t{dst}\tidentical"));
    }

    artifact(&report);
    link.close();
}

/// Cancel, mid-stream, and what it leaves behind.
///
/// Both halves of [`Transfer::cancel`] are exercised: the flag, which the sink
/// sees on its next write, and the socket shutdown, which is what would end a
/// transfer whose link had stalled. The transfer must end **by itself and
/// quickly** — the 15-second `TRANSFER_TIMEOUT` is the fallback, not the
/// mechanism, so the deadline here is well inside it.
#[test]
fn a_cancelled_download_stops_quickly_and_leaves_a_part_file() {
    let Some(server) = start_kdxd("cancel") else {
        return;
    };
    let (link, _rx, creds) = login(&server.addr);
    let into = server.root.join("cancelled");
    fs::create_dir_all(&into).expect("a destination folder");

    let (xtx, xrx) = mpsc::channel();
    let leaf = "big.bin".to_string();
    let local = download_target(&into, &leaf).expect("a plain leaf");
    let mut t = Transfer::new(
        1,
        1,
        Dir::Down,
        leaf.clone(),
        vec![leaf.clone()],
        local.clone(),
        0,
    );
    transfer::spawn_download(
        t.id,
        t.server,
        &creds,
        t.remote.clone(),
        t.local.clone(),
        false,
        t.counter(),
        t.cancel_flag(),
            t.pause_flag(),
        xtx,
        Waker::new(),
    )
    .expect("a thread for the transfer");

    // Wait for the `Started` and then for the bar to be somewhere in the
    // middle. `stream_to` moves at most 64 KiB per sink write, so a 16 MiB file
    // is 256 steps and a millisecond poll cannot miss all of them.
    let deadline = Instant::now() + PATIENCE;
    let mut started = false;
    loop {
        assert!(Instant::now() < deadline, "the transfer never got going");
        if let Ok(m) = xrx.try_recv() {
            // `|=`, not `=`: a terminal event arriving here would otherwise
            // unset the flag and leave this loop waiting for a transfer that
            // has already ended.
            started |= matches!(m.what, TransferEvent::Started { .. });
            let terminal = !matches!(m.what, TransferEvent::Started { .. });
            t.apply(m.what);
            assert!(!terminal, "{leaf} ended before it could be cancelled: {:?}", t.phase);
        }
        let done = t.done_now();
        if started && done > 0 && done < BIG {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let at = t.done_now();
    println!("cancelling {leaf} after {at} of {BIG} bytes");

    let cancelled_at = Instant::now();
    t.cancel();
    assert!(t.cancelled());
    assert_eq!(t.phase, Phase::Cancelled);

    let phase = settle(&mut t, &xrx);
    let took = cancelled_at.elapsed();
    assert_eq!(phase, Phase::Cancelled, "cancel must not become a failure");
    // The flag is seen on the sink's next write, which on a moving link is the
    // next 64 KiB. Two seconds is orders of magnitude of slack, and it is well
    // inside the 15-second timeout that would otherwise be doing the work.
    assert!(took < Duration::from_secs(2), "cancel took {took:?}");
    assert!(t.done_now() < BIG, "a cancelled transfer completed anyway");

    // **The defined state.** The destination never existed; the partial bytes
    // are beside it under `.part`, and there are as many of them as the window
    // last showed.
    assert!(!local.exists(), "a cancelled download must not create {local:?}");
    let part = part_path(&local);
    let left = fs::metadata(&part).expect("the partial file").len();
    assert_eq!(
        left,
        t.done_now(),
        "the .part file and the counter must agree"
    );
    assert!(left >= at, "the .part file lost bytes the counter had counted");
    // And it is a prefix of the real file, not a hole with bytes in it.
    let want = fs::read(server.root.join(&leaf)).expect("the source");
    let got = fs::read(&part).expect("the partial");
    assert_eq!(got[..], want[..got.len()], "the partial file is not a prefix");

    println!("cancel took {took:?}, left {left} bytes in {}", part.display());
    link.close();
}

/// A transfer that cannot start says so in the window rather than sitting in
/// `Opening` for ever.
#[test]
fn a_download_that_fails_is_reported_and_not_swallowed() {
    let Some(server) = start_kdxd("fail") else {
        return;
    };
    let (link, _rx, creds) = login(&server.addr);
    let into = server.root.join("failed");
    fs::create_dir_all(&into).expect("a destination folder");

    let (xtx, xrx) = mpsc::channel();
    let leaf = "there-is-no-such-file.bin".to_string();
    let local = download_target(&into, &leaf).expect("a plain leaf");
    let mut t = Transfer::new(
        1,
        1,
        Dir::Down,
        leaf.clone(),
        vec![leaf.clone()],
        local.clone(),
        0,
    );
    transfer::spawn_download(
        t.id,
        t.server,
        &creds,
        t.remote.clone(),
        t.local.clone(),
        false,
        t.counter(),
        t.cancel_flag(),
            t.pause_flag(),
        xtx,
        Waker::new(),
    )
    .expect("a thread for the transfer");

    match settle(&mut t, &xrx) {
        Phase::Failed(why) => {
            println!("failed as it should: {why}");
            // The sentence reaches the row and the note line, which is the
            // whole requirement: a failure is reported in the window.
            let ts = vec![t];
            let rows = xferwin::rows(&ts);
            assert!(
                rows[0].0[4].as_str().starts_with("failed: "),
                "{:?}",
                rows[0].0[4]
            );
            assert!(xferwin::note_for(&ts[0]).contains("stopped after"));
        }
        other => panic!("a missing file should fail, not {other:?}"),
    }
    // Nothing was created for a transfer that never started.
    assert!(!local.exists());
    link.close();
}

/// The upload half, against the **vendor's own 1.620 server**, because `kdxd`
/// does not implement 415 (see this file's module doc).
///
/// `#[ignore]`d and driven by `KDX_VENDOR=host:port`, with `KDX_VENDOR_LOGIN`
/// and `KDX_VENDOR_PASSWORD` defaulting to the pair `docker/vendor_server.sh`
/// seeds. A container is not a build artefact and `cargo test` must not start
/// one, which is why this is `#[ignore]` rather than SKIP-on-absent.
///
/// **Never a public server.** The address is taken from the environment on
/// purpose: nothing in this tree points it anywhere by default.
#[test]
#[ignore = "needs docker/vendor_server.sh; set KDX_VENDOR=host:port"]
fn upload_against_a_vendor_server() {
    let Ok(addr) = std::env::var("KDX_VENDOR") else {
        println!("SKIP: set KDX_VENDOR=host:port");
        return;
    };
    let login_name = std::env::var("KDX_VENDOR_LOGIN").unwrap_or_else(|_| "admin".into());
    let password = std::env::var("KDX_VENDOR_PASSWORD").unwrap_or_else(|_| "adminpass".into());
    let dest: Vec<String> = std::env::var("KDX_VENDOR_DEST")
        .unwrap_or_else(|_| "Uploads [UL]".into())
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();

    let (host, port) = split(&addr);
    let (tx, rx) = mpsc::channel();
    let d = Dial {
        protocol: kdx_gui::session::Protocol::Kdx,
        host: host.clone(),
        port,
        login: login_name,
        password,
        nick: "xfer-test".to_string(),
        foreground: [0x00, 0x00, 0x00],
        background: [0xff, 0xcc, 0x00],
        // No icon: these tests assert what comes back off a live link, and a
        // 100 carrying the stock template block is exactly the record a client
        // that has never picked a picture sends.
        icon: None,
    };
    let link = session::dial(1, d, tx, Waker::new(), None);
    let creds = {
        let deadline = Instant::now() + PATIENCE;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match rx.recv_timeout(left) {
                Ok(inb) => match inb.ev {
                    NetEvent::TransferReady { master, user_id } => {
                        break Creds {
                            master,
                            user_id,
                            host: host.clone(),
                            port,
                        }
                    }
                    NetEvent::Failed { why } => panic!("the session failed: {why}"),
                    _ => {}
                },
                Err(e) => panic!("no 105 from the vendor server: {e}"),
            }
        }
    };

    let scratch = profile_dir().expect("a target dir").join("xfer-up");
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).expect("a scratch dir");
    let (xtx, xrx) = mpsc::channel();
    let mut report = Vec::new();

    for (i, n) in SIZES.iter().enumerate() {
        let leaf = format!("up-{n}.bin");
        let local = scratch.join(&leaf);
        fs::write(&local, filler(*n)).expect("a fixture file");
        let mut t = Transfer::new(
            i as u64 + 1,
            1,
            Dir::Up,
            leaf.clone(),
            dest.clone(),
            local.clone(),
            *n,
        );
        transfer::spawn_upload(
            t.id,
            t.server,
            &creds,
            dest.clone(),
            local.clone(),
            t.counter(),
            t.cancel_flag(),
            xtx.clone(),
            Waker::new(),
        )
        .expect("a thread for the transfer");
        let phase = settle(&mut t, &xrx);
        assert_eq!(phase, Phase::Done, "{leaf} did not finish");
        assert_eq!(t.done_now(), *n);

        // Fetch it back over a fresh transfer link and compare every byte. A
        // server that accepted the frame and wrote nothing would otherwise
        // look exactly like a success.
        let back = scratch.join(format!("back-{n}.bin"));
        let mut path = dest.clone();
        path.push(leaf.clone());
        let mut d2 = Transfer::new(100 + i as u64, 1, Dir::Down, leaf.clone(), path.clone(), back.clone(), 0);
        transfer::spawn_download(
            d2.id,
            d2.server,
            &creds,
            path,
            back.clone(),
            false,
            d2.counter(),
            d2.cancel_flag(),
            d2.pause_flag(),
            xtx.clone(),
            Waker::new(),
        )
        .expect("a thread for the transfer");
        assert_eq!(settle(&mut d2, &xrx), Phase::Done, "{leaf} would not come back");

        let src = md5_of(&local).unwrap_or_else(|| "n/a".into());
        let dst = md5_of(&back).unwrap_or_else(|| "n/a".into());
        assert_eq!(fs::read(&local).unwrap(), fs::read(&back).unwrap());
        assert_eq!(src, dst, "{leaf}: md5 differs after a round trip");
        println!("up   {n:>7} {src} {dst} identical");
        report.push(format!("up\t{n}\t{src}\t{dst}\tidentical (vendor 1.620)"));
    }

    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust10");
    let _ = fs::create_dir_all(&dir);
    let _ = fs::write(
        dir.join("transfers-live-upload.txt"),
        format!(
            "# kdx-gui uploads, live against the vendor's 1.620 server in docker.\n\
             # columns: direction, bytes, md5(local), md5(fetched back), verdict\n{}\n",
            report.join("\n")
        ),
    );
    link.close();
}
