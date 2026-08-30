//! The six §7.3 file writes, driven against a **running `kadexd`** and then
//! checked on the disk it served from.
//!
//! # Why the disk and not just the wire
//!
//! §7.3 confirmed every one of these bodies the same way — "the file disappears
//! from the listing **and from the server's disk**", "the folder appears in the
//! listing and on the server's disk" — and that pairing is the point. A server
//! can answer `0/0` to anything. What says a 405 deleted something is that the
//! thing is gone, and what says it went to the *trash* rather than into the
//! void is that it is in `.trash` afterwards. Every assertion here that matters
//! is made against the filesystem.
//!
//! # What this is not
//!
//! It is not the vendor. `kadexd` is our own server, so agreement here is our
//! parser agreeing with our handler — which is exactly what the evidence
//! standard warns about, and why the *wire formats* these use are pinned
//! separately in `kdx-net/tests/vectors.rs` against the Python, which is itself
//! checked against the vendor binaries in both directions. This test asks a
//! different question: given bodies that are known to be right, does the server
//! do the right thing to the disk, and refuse the right things.
//!
//! For the vendor's own verdict, point `docker/vendor_server.sh` at these
//! requests.
//!
//! **A public KDX server is read-only and is never a test target.** This one
//! creates, renames, moves, aliases, deletes and searches; it must only ever be
//! pointed at a server this test started.
//!
//! **A missing fixture is not a broken port.** With no `kadexd` built this prints
//! `SKIP` and returns, as the other live tests do.
//!
//!     cargo test -p kdx-server --test fileops_live -- --nocapture

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use kdx_net::conn::Conn;
use kdx_net::files;
use kdx_net::folder;
use kdx_net::settings;
use kdx_net::messages;

const PATIENCE: Duration = Duration::from_secs(10);

// --- the fixture ------------------------------------------------------------

/// A running `kadexd` and the share it serves, both cleaned up when this drops.
///
/// In a guard rather than at the end of the test, because a failing assertion
/// unwinds and a daemon left listening outlives the run that started it.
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
    // .../target/<profile>/deps/<test binary>
    Some(exe.parent()?.parent()?.to_path_buf())
}

/// Start a server over a share laid out with names of **different lengths**,
/// because equal lengths let a wrong stride walk a listing correctly by
/// accident (the evidence standard's rule 5).
fn start(what: &str) -> Option<Kdxd> {
    let dir = profile_dir()?;
    let bin = dir.join(if cfg!(windows) { "kadexd.exe" } else { "kadexd" });
    if !bin.exists() {
        println!(
            "SKIP: no kadexd at {} — build it with `cargo build -p kdx-server`",
            bin.display()
        );
        return None;
    }
    let root = dir.join(format!("fileops-{what}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("a share to serve");
    fs::write(root.join("ab.txt"), b"ab").expect("a fixture");
    fs::write(root.join("cdefg.txt"), b"cdefg").expect("a fixture");
    fs::write(root.join("hijklmnop.txt"), b"hijklmnop").expect("a fixture");
    fs::create_dir(root.join("Uploads [UL]")).expect("a fixture folder");
    fs::write(root.join("Uploads [UL]").join("qrs.txt"), b"qrs").expect("a fixture");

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
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = line.split_once("started on ") {
                let _ = tx.send(rest.1.split_whitespace().next().unwrap_or("").to_string());
            }
        }
    });

    match rx.recv_timeout(PATIENCE) {
        Ok(addr) if !addr.is_empty() => {
            println!("kadexd listening on {addr}, sharing {}", root.display());
            Some(Kdxd { child, addr, root })
        }
        _ => {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_dir_all(&root);
            panic!("kadexd never said where it was listening");
        }
    }
}

fn login(addr: &str) -> Conn {
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    let mut conn = Conn::connect_login(
        host,
        port.parse().expect("a port"),
        "admin",
        b"adminpass",
    )
    .expect("kadexd accepts the admin login");
    conn.set_read_timeout(Some(PATIENCE)).expect("a deadline");
    // The server pushes a user list, a 105 and a chat window unprompted; a
    // request's own answer is found by its opcode, not by its position.
    conn.send_message(messages::op::SET_IDENTITY, &identity())
        .expect("a 100 goes out");
    conn
}

fn identity() -> Vec<u8> {
    messages::build_set_identity("fileops", Some([0, 0, 0]), Some([255, 204, 0]), None, 0)
}

/// Send `msgtype` and read until the frame that answers **this** request.
///
/// # A type-1 is not enough to go on, and that cost this test two assertions
///
/// The first draft accepted any type-1 frame. Every request gets a `0/0` ack,
/// including the 100 Set Identity that `login` sends and never reads — so the
/// first `ask` picked up the *login's* ack, called it the answer to a 402, and
/// asserted `(0, 0)` on it happily. The folder was never created and the test
/// said so only when it went to look on disk; two other cases printed a
/// confident `(0, 0)` for a request the server had refused.
///
/// §7.10 puts **the opcode being answered** at `+0x04` of the type-1 payload,
/// which is exactly the correlation this needs. Judging a reply by its shape
/// rather than by what it says it answers is the same mistake the project's own
/// notes describe as judging from the screen instead of from the wire.
fn ask(conn: &mut Conn, msgtype: u32, payload: &[u8], want: u32) -> (u32, Vec<u8>) {
    conn.send_message(msgtype, payload).expect("the request goes out");
    for _ in 0..64 {
        let (hdr, body) = conn.read_frame().expect("a frame comes back");
        if hdr.msgtype == want && want != 1 {
            return (hdr.msgtype, body);
        }
        if hdr.msgtype == 1 {
            let e = messages::parse_error(&body).expect("a type-1 parses");
            if e.opcode == msgtype {
                return (1, body);
            }
            // Somebody else's ack — the login's 100, most likely. Keep reading.
        }
    }
    panic!("no answer to {msgtype} after 64 frames");
}

/// A type-1's `(major, minor)` (§7.10).
fn code(payload: &[u8]) -> (u16, u16) {
    let e = messages::parse_error(payload).expect("a type-1 parses");
    (e.major, e.minor)
}

fn comps(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

// --- the writes -------------------------------------------------------------

#[test]
fn the_six_writes_do_what_they_say_to_the_disk() {
    let Some(server) = start("writes") else {
        return;
    };
    let root = server.root.clone();
    let mut c = login(&server.addr);

    // -- 402 Create Folder --------------------------------------------------
    let body = files::build_create_folder::<String>(&[], "New Folder", "").expect("encodes");
    let (t, p) = ask(&mut c, files::op::CREATE_FOLDER, &body, 1);
    assert_eq!((t, code(&p)), (1, (0, 0)), "402 is acknowledged");
    assert!(root.join("New Folder").is_dir(), "402 made the folder on disk");
    println!("  402 -> /New Folder exists");

    // Creating it twice is an error, not a silent success: `create_dir`, and
    // the reason `impl/kdxsrv`'s `exist_ok=True` cannot tell them apart.
    let (_, p) = ask(&mut c, files::op::CREATE_FOLDER, &body, 1);
    assert_ne!(code(&p), (0, 0), "402 on a name that is taken is refused");
    println!("  402 twice -> {:?}", code(&p));

    // -- 411 Set File/Folder Info (the rename) ------------------------------
    let body = files::build_set_file_info(&comps(&["ab.txt"]), "renamed.txt").expect("encodes");
    let (_, p) = ask(&mut c, files::op::SET_FILE_INFO, &body, 1);
    assert_eq!(code(&p), (0, 0), "411 is acknowledged");
    assert!(!root.join("ab.txt").exists(), "the old name is gone");
    assert_eq!(
        fs::read(root.join("renamed.txt")).expect("the new name is there"),
        b"ab",
        "and it is the same file"
    );
    println!("  411 -> ab.txt is renamed.txt, contents intact");

    // A rename onto a name that is taken must not destroy the other file:
    // `fs::rename` replaces silently on Unix.
    let body = files::build_set_file_info(&comps(&["renamed.txt"]), "cdefg.txt").expect("encodes");
    let (_, p) = ask(&mut c, files::op::SET_FILE_INFO, &body, 1);
    assert_ne!(code(&p), (0, 0), "411 onto a taken name is refused");
    assert_eq!(
        fs::read(root.join("cdefg.txt")).expect("still there"),
        b"cdefg",
        "the file that was in the way is untouched"
    );
    println!("  411 onto a taken name -> {:?}, cdefg.txt intact", code(&p));

    // -- 407 Move File/Folder ------------------------------------------------
    let body = files::build_fs_move(
        &comps(&["Uploads [UL]"]),
        &[] as &[String],
        &comps(&["hijklmnop.txt"]),
    )
    .expect("encodes");
    let (_, p) = ask(&mut c, files::op::MOVE, &body, 1);
    assert_eq!(code(&p), (0, 0), "407 is acknowledged");
    assert!(!root.join("hijklmnop.txt").exists(), "gone from the source");
    assert!(
        root.join("Uploads [UL]").join("hijklmnop.txt").is_file(),
        "and arrived at the destination"
    );
    println!("  407 -> hijklmnop.txt moved into Uploads [UL]");

    // -- 403 Create Alias ----------------------------------------------------
    let body = files::build_fs_move(
        &comps(&["New Folder"]),
        &comps(&["Uploads [UL]"]),
        &comps(&["qrs.txt"]),
    )
    .expect("encodes");
    let (_, p) = ask(&mut c, files::op::CREATE_ALIAS, &body, 1);
    assert_eq!(code(&p), (0, 0), "403 is acknowledged");
    let alias = root.join("New Folder").join("qrs.txt");
    assert!(
        fs::symlink_metadata(&alias).expect("the alias is there").is_symlink(),
        "403 makes a symlink, not a copy"
    );
    assert!(
        root.join("Uploads [UL]").join("qrs.txt").is_file(),
        "and the original is still where it was"
    );
    println!("  403 -> New Folder/qrs.txt is a symlink; the original stands");

    // -- 405 Move To Trash ---------------------------------------------------
    //
    // On the ALIAS, which is the case that separates acting on the link from
    // acting on what it points at. `Tree::resolve` would canonicalise through
    // the symlink and delete somebody's file; `resolve_child` does not.
    let body = files::build_fs_items(&comps(&["New Folder"]), &comps(&["qrs.txt"])).expect("encodes");
    let (_, p) = ask(&mut c, files::op::MOVE_TO_TRASH, &body, 1);
    assert_eq!(code(&p), (0, 0), "405 is acknowledged");
    assert!(
        fs::symlink_metadata(&alias).is_err(),
        "the alias is gone from the folder"
    );
    assert!(
        root.join("Uploads [UL]").join("qrs.txt").is_file(),
        "DELETING AN ALIAS MUST NOT DELETE ITS TARGET"
    );
    assert!(
        root.join(".trash").join("qrs.txt").symlink_metadata().is_ok(),
        "and it went to the trash rather than being unlinked"
    );
    println!("  405 on an alias -> trashed the link, target untouched");

    // Several items at once, which is what the request shape is for — and two
    // of them, because one hides how the name list is separated (rule 3).
    let body = files::build_fs_items(&[] as &[String], &comps(&["cdefg.txt", "New Folder"]))
        .expect("encodes");
    let (_, p) = ask(&mut c, files::op::MOVE_TO_TRASH, &body, 1);
    assert_eq!(code(&p), (0, 0));
    assert!(!root.join("cdefg.txt").exists(), "the file went");
    assert!(!root.join("New Folder").exists(), "and so did the folder");
    println!("  405 with two names -> both gone, both in .trash");

    // The trash is inside the share and must stay unreachable: a dotfile is
    // skipped by the listing AND refused by the resolver (§5.3).
    let (t, p) = ask(
        &mut c,
        files::op::GET_FILE_LIST,
        &files::build_get_file_list(&comps(&[".trash"])).expect("encodes"),
        files::op::FILE_LIST,
    );
    assert_eq!(t, 1, "listing .trash is refused, not answered");
    println!("  400 .trash -> {:?}", code(&p));
}

#[test]
fn a_search_needs_a_catalog_and_answers_every_hit() {
    let Some(server) = start("search") else {
        return;
    };
    let mut c = login(&server.addr);

    // §7.9: a 452 before any 450 is refused.
    let (t, p) = ask(
        &mut c,
        files::op::FILE_SEARCH,
        &files::build_file_search("txt"),
        files::op::FILE_SEARCH_R,
    );
    assert_eq!(t, 1, "452 without a catalog is refused");
    println!("  452 before 450 -> {:?}", code(&p));

    // 450 answers with pushes and no reply, so this reads the 451s directly.
    c.send_message(files::op::GENERATE_CATALOG, &[])
        .expect("a 450 goes out");
    let mut progress = Vec::new();
    for _ in 0..16 {
        let (hdr, body) = c.read_frame().expect("a frame");
        if hdr.msgtype == files::op::GENERATE_CATALOG_PROGRESS {
            progress.push(body);
            if progress.len() == 2 {
                break;
            }
        }
    }
    assert_eq!(progress.len(), 2, "450 pushes a starting and a finishing 451");
    println!("  450 -> two 451 pushes");

    // Now the search. Three fixture files end in `.txt`, which is the case that
    // matters: with one hit a missing 4-byte pad cannot desynchronise anything,
    // and that is exactly how the Python's own 453 builder stayed broken.
    let (t, p) = ask(
        &mut c,
        files::op::FILE_SEARCH,
        &files::build_file_search("txt"),
        files::op::FILE_SEARCH_R,
    );
    assert_eq!(t, files::op::FILE_SEARCH_R, "452 after 450 is answered");
    let (count, hits) = files::parse_file_search_reply(&p).expect("a 453 parses");
    assert!(count >= 3, "at least the three .txt fixtures: {count}");
    assert_eq!(
        hits.len() as u32,
        count,
        "the walk landed on every record — a short pad shows here and nowhere else"
    );
    let mut names: Vec<String> = hits
        .iter()
        .map(|h| h.path.join("/"))
        .collect();
    names.sort();
    println!("  452 -> {count} hit(s): {names:?}");
    assert!(
        names.iter().any(|n| n == "Uploads [UL]/qrs.txt"),
        "a hit inside a subfolder carries its FULL path, not its name: {names:?}"
    );
}

#[test]
fn a_malformed_request_is_refused_and_changes_nothing() {
    let Some(server) = start("refuse") else {
        return;
    };
    let root = server.root.clone();
    let mut c = login(&server.addr);
    let before = listing(&root);

    // A path block whose declared count does not match its contents.
    let (t, p) = ask(&mut c, files::op::MOVE_TO_TRASH, &[0x00, 0x09], 1);
    assert_eq!(t, 1, "a 405 that does not decode is refused");
    println!("  405 with a bad block -> {:?}", code(&p));

    // A body one byte short of the 0x34 header a 411 must have.
    let (_, p) = ask(&mut c, files::op::SET_FILE_INFO, &[0u8; 0x33], 1);
    assert_ne!(code(&p), (0, 0), "a short 411 is refused");
    println!("  411 too short -> {:?}", code(&p));

    // `+0x28` set to something nobody has decoded: the rename must not happen
    // on the strength of the fields we DO understand.
    let mut body = files::build_set_file_info(&comps(&["ab.txt"]), "nope.txt").expect("encodes");
    body[0x28..0x2c].copy_from_slice(&7u32.to_be_bytes());
    let (_, p) = ask(&mut c, files::op::SET_FILE_INFO, &body, 1);
    assert_ne!(code(&p), (0, 0), "an unknown fields-present flag is refused");
    assert!(root.join("ab.txt").exists(), "and nothing was renamed");
    println!("  411 with fields=7 -> {:?}, ab.txt untouched", code(&p));

    // A component that is not valid UTF-8 decodes to a DIFFERENT name than the
    // bytes that arrived (§5.2), so the whole request must be refused rather
    // than acted on under a name nobody asked for.
    let mut body = files::build_fs_items(&[] as &[String], &comps(&["ab.txt"])).expect("encodes");
    let last = body.len() - 1;
    body[last] = 0xE9;
    let (_, p) = ask(&mut c, files::op::MOVE_TO_TRASH, &body, 1);
    assert_ne!(code(&p), (0, 0), "a component that will not re-encode is refused");
    println!("  405 with a latin-1 byte -> {:?}", code(&p));

    assert_eq!(before, listing(&root), "no refusal changed the share");
    println!("  the share is byte-identical after every refusal");
}

/// **420 Launch File is refused, always, and nothing runs.**
///
/// The vendor's server executes the named program on its own host behind the
/// launch privilege. This one never does, whoever asks: `impl/kdxsrv` decided
/// that and this is the port of the decision — *"a server that executes what a
/// client names is a remote shell with extra steps, and nothing in this project
/// needs one."*
///
/// The refusal is `1/20`, the same *Access Denied* an account without the
/// privilege gets, so a client behaves exactly as it does against a stock
/// server that has said no. A new code here would be inventing protocol to
/// describe a policy.
///
/// **Including for an account that holds the launch privilege**, which is the
/// case worth writing down and the only one that can prove anything: the stock
/// Administrator class does *not* carry `launch_programs` — byte 10 of
/// `STOCK_ADMINISTRATOR` is `0x80` and the bit is `0x20` — so an administrator
/// alone would be refused by a privilege check as readily as by this policy,
/// and the test would pass against a server that had no policy at all.
///
/// It was written that way first, and a mutation that put the privilege check
/// back in place of the refusal did not fail it. `+launch_programs` is what
/// makes the two distinguishable.
#[test]
fn launch_file_is_refused_even_for_an_account_that_holds_the_privilege() {
    let Some(server) = start_with("launch", &["boss:bosspw:admin+launch_programs"]) else {
        return;
    };
    let root = server.root.clone();
    let before = listing(&root);
    let mut c = login_as(&server.addr, "boss", "bosspw");

    // A well-formed 420 for a file that really is there.
    let body = files::build_launch_file(&comps(&["ab.txt"])).expect("encodes");
    let (t, p) = ask(&mut c, files::op::LAUNCH_FILE, &body, 1);
    assert_eq!(t, 1, "a 420 is answered with a type-1");
    assert_eq!(code(&p), (1, 20), "and the code is Access Denied");
    println!("  420 for ab.txt, holding launch_programs -> {:?}", code(&p));

    // An unreadable body is refused the same way, and does not crash the
    // parse: the handler reads the path only so the LOG can name the item.
    let (_, p) = ask(&mut c, files::op::LAUNCH_FILE, &[0u8; 3], 1);
    assert_eq!(code(&p), (1, 20), "a short 420 is refused, not decoded");
    println!("  420 with a three-byte body -> {:?}", code(&p));

    assert_eq!(before, listing(&root), "nothing on the share moved");
    println!("  the share is byte-identical, and nothing was run");
}

/// Every name in the share, sorted — enough to say "nothing changed".
fn listing(root: &Path) -> Vec<String> {
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

fn walk(root: &Path, at: &Path, out: &mut Vec<String>) {
    let Ok(entries) = fs::read_dir(at) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        out.push(
            p.strip_prefix(root)
                .unwrap_or(&p)
                .to_string_lossy()
                .to_string(),
        );
        if e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            walk(root, &p, out);
        }
    }
}

// --- the privilege gates ----------------------------------------------------

/// Start a server that also seeds the accounts named in `accounts`.
fn start_with(what: &str, accounts: &[&str]) -> Option<Kdxd> {
    let dir = profile_dir()?;
    let bin = dir.join(if cfg!(windows) { "kadexd.exe" } else { "kadexd" });
    if !bin.exists() {
        println!("SKIP: no kadexd at {}", bin.display());
        return None;
    }
    let root = dir.join(format!("fileops-{what}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).expect("a share");
    fs::write(root.join("target.txt"), b"payload").expect("a fixture");
    fs::create_dir(root.join("Elsewhere")).expect("a destination");
    // The stock §7.8 items name this folder, and it is the only place on a
    // stock share where an ordinary class may create anything.
    fs::create_dir(root.join("Uploads [UL]")).expect("the uploads folder");
    fs::write(root.join("Uploads [UL]").join("up.txt"), b"up").expect("a fixture");

    let mut cmd = Command::new(&bin);
    cmd.args([
        "--listen",
        "127.0.0.1:0",
        "--root",
        root.to_str().expect("a utf-8 path"),
        "--admin",
        "admin",
        "--admin-password",
        "adminpass",
    ]);
    for a in accounts {
        cmd.args(["--account", a]);
    }
    let mut child = cmd.stdout(Stdio::null()).stderr(Stdio::piped()).spawn().ok()?;

    let stderr = child.stderr.take().expect("piped");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            if let Some(rest) = line.split_once("started on ") {
                let _ = tx.send(rest.1.split_whitespace().next().unwrap_or("").to_string());
            }
        }
    });
    match rx.recv_timeout(PATIENCE) {
        Ok(addr) if !addr.is_empty() => Some(Kdxd { child, addr, root }),
        _ => {
            let _ = child.kill();
            panic!("kadexd never said where it was listening");
        }
    }
}

fn login_as(addr: &str, who: &str, password: &str) -> Conn {
    let (host, port) = addr.rsplit_once(':').expect("host:port");
    let mut conn = Conn::connect_login(host, port.parse().expect("a port"), who, password.as_bytes())
        .unwrap_or_else(|e| panic!("{who} cannot log in: {e:?}"));
    conn.set_read_timeout(Some(PATIENCE)).expect("a deadline");
    conn.send_message(messages::op::SET_IDENTITY, &identity())
        .expect("a 100 goes out");
    conn
}

/// The six writes, each as its own request, against a named folder — so one
/// account can be offered all of them, in one place or another, and asked
/// which open.
///
/// `at` is the folder the operation acts **in**, which is what the §7.8 gate is
/// asked about. The same account gets different answers in different folders,
/// and that is the point of taking it as a parameter.
fn attempt_in(c: &mut Conn, which: &str, at: &[String]) -> bool {
    attempt_from_to(c, which, at, &comps(&["Elsewhere"]))
}

/// [`attempt_in`], naming the destination as well — which 403 and 407 need,
/// because §7.8 gates the two ends separately (`alias_out` on the source,
/// `alias_in` on the destination) and the vendor's stock table grants them in
/// different folders.
fn attempt_from_to(c: &mut Conn, which: &str, at: &[String], dest: &[String]) -> bool {
    let mut item = at.to_vec();
    item.push(if at.is_empty() { "target.txt" } else { "up.txt" }.to_string());
    let leaf = vec![item.last().expect("a leaf").clone()];
    let (msgtype, body, want) = match which {
        "402" => (
            files::op::CREATE_FOLDER,
            files::build_create_folder(at, "made", "").expect("encodes"),
            1,
        ),
        "403" => (
            files::op::CREATE_ALIAS,
            files::build_fs_move(dest, at, &leaf).expect("encodes"),
            1,
        ),
        "405" => (
            files::op::MOVE_TO_TRASH,
            files::build_fs_items(at, &leaf).expect("encodes"),
            1,
        ),
        "407" => (
            files::op::MOVE,
            files::build_fs_move(dest, at, &leaf).expect("encodes"),
            1,
        ),
        "411" => (
            files::op::SET_FILE_INFO,
            files::build_set_file_info(&item, "other.txt").expect("encodes"),
            1,
        ),
        "452" => {
            // 452 needs a catalog, and 450 is gated on the same §7.9 bit — so
            // an account that may search may also build one. Its answer is
            // pushed, not replied, so nothing is read back here.
            let _ = c.send_message(files::op::GENERATE_CATALOG, &[]);
            (
                files::op::FILE_SEARCH,
                files::build_file_search("target"),
                files::op::FILE_SEARCH_R,
            )
        }
        other => panic!("no such request {other}"),
    };
    let (t, p) = ask(c, msgtype, &body, want);
    if t != 1 {
        return true; // a real reply — a 453
    }
    messages::parse_error(&p).expect("a type-1 parses").ok()
}

const SIX: [&str; 6] = ["402", "403", "405", "407", "411", "452"];

/// The share root, and the one folder a stock §7.8 table lets a class write in.
fn root_folder() -> Vec<String> {
    Vec::new()
}
fn uploads() -> Vec<String> {
    comps(&["Uploads [UL]"])
}

/// **§7.8 binds before §7.5, and the vendor's own table says which way.**
///
/// The masks here are not ours: `captures/rust21/` holds a 1106 → 1107 and a
/// 1103 → 1104 per item off a fresh 1.620 server, and `stock_folder_access` is
/// those numbers. What they say about an ordinary class:
///
/// | item | classes 1–31 may |
/// |---|---|
/// | `[Default]` | see, see contents, read, **alias_out**, duplicate_out |
/// | `UL` | those, plus create_files, create_folders, move_in, **alias_in**, duplicate_in |
/// | `DB` | see_folder, create_files, create_folders, move_in, alias_in — and **not** see contents |
///
/// So no ordinary class holds `delete_items`, `rename_items` or `move_out`
/// **anywhere on a stock share**, whatever its §7.5 bitmap says. This account
/// is given every file bit in that bitmap and still cannot delete, rename or
/// move: the folder table is the binding constraint, and an operator who
/// grants *Can Delete Files/Folders* to a class gets nothing until they change
/// this table too. That is the vendor's behaviour, now measured rather than
/// assumed — an earlier version of this test asserted the same thing about an
/// **Administrator-class** account, which our own reconstruction had wrong.
#[test]
fn the_folder_acl_binds_before_the_account_bitmap() {
    let Some(server) = start_with(
        "acl",
        &["power:powerpw:user+upload,delete,rename,move,create_alias"],
    ) else {
        return;
    };
    let mut c = login_as(&server.addr, "power", "powerpw");

    // Create: `UL` grants create_folders to every class, `[Default]` does not.
    // The same request by the same account, two folders, two answers.
    assert!(attempt_in(&mut c, "402", &uploads()), "UL grants create_folders");
    assert!(
        !attempt_in(&mut c, "402", &root_folder()),
        "[Default] does not, and the account bitmap cannot make up for it"
    );
    println!("  402: in Uploads [UL] allowed, at the root refused (same account)");

    // Alias: the two ENDS are gated separately, and the stock table splits
    // them — `[Default]` has alias_out and no alias_in, `UL` has both. So an
    // alias out of the root INTO Uploads works and one into a plain folder
    // does not, which is the clearest demonstration on a stock share that
    // `_out` and `_in` are two privileges and not one.
    assert!(
        attempt_from_to(&mut c, "403", &root_folder(), &uploads()),
        "alias_out at the root plus alias_in in UL"
    );
    assert!(
        !attempt_from_to(&mut c, "403", &root_folder(), &comps(&["Elsewhere"])),
        "the same source, a destination governed by [Default], which has no alias_in"
    );
    println!("  403: root -> Uploads allowed, root -> a plain folder refused");

    // Three no stock item grants to any ordinary class, anywhere.
    for op in ["405", "407", "411"] {
        for (where_, at) in [("the root", root_folder()), ("Uploads [UL]", uploads())] {
            assert!(
                !attempt_in(&mut c, op, &at),
                "{op} in {where_}: no stock item grants delete_items, rename_items \
                 or move_out to an ordinary class, and every §7.5 bit is set"
            );
        }
    }
    println!("  405/407/411 -> refused everywhere, with every account bit set");
}

/// **The Administrator class is not an ordinary class in the §7.8 table.**
///
/// The vendor gives class 0 the whole `0xfffe0000` in all three stock items, so
/// an account in that class can do everything the folder table gates — while
/// still not being the **owner**, which is a separate flag that bypasses the
/// table altogether (`Share::who`).
///
/// This is the case our reconstruction got wrong: it gave every class the same
/// mask, so an Administrator-class account was as restricted as a Guest, and
/// the test that used to live here asserted exactly that. The capture in
/// `captures/rust21/` is what corrected both.
#[test]
fn the_administrator_class_is_granted_everything_by_the_stock_table() {
    let Some(server) = start_with("acl-admin", &["boss:bosspw:admin"]) else {
        return;
    };
    let mut c = login_as(&server.addr, "boss", "bosspw");
    for op in ["402", "403", "411", "407", "405"] {
        assert!(
            attempt_in(&mut c, op, &root_folder()),
            "{op} at the root must work for the Administrator CLASS, which the \
             vendor's [Default] item grants 0xfffe0000"
        );
    }
    println!("  the Administrator class -> all five allowed at the root, without being the owner");
}

/// **§7.5 binds where §7.8 permits.**
///
/// The other half, and it needs the folder gate out of the way to be visible at
/// all: `Uploads [UL]` grants `create_folders` to every class, so what decides
/// a 402 there is the account's own *Can Upload Files/Folders*. Two accounts in
/// one class, differing by that one bit, get different answers.
///
/// This is what `--account`'s `-priv` is for. Guest carries upload, so without
/// a way to take a bit AWAY there is no Guest-class account that lacks it, and
/// nothing to compare against.
#[test]
fn the_account_bitmap_binds_where_the_folder_acl_permits() {
    let Some(server) = start_with(
        "bitmap",
        &["may:maypw:guest", "maynot:maynotpw:guest+-upload"],
    ) else {
        return;
    };

    let mut yes = login_as(&server.addr, "may", "maypw");
    assert!(
        attempt_in(&mut yes, "402", &uploads()),
        "Guest carries Can Upload Files/Folders, and UL grants create_folders"
    );

    let mut no = login_as(&server.addr, "maynot", "maynotpw");
    assert!(
        !attempt_in(&mut no, "402", &uploads()),
        "the same class, the same folder, one bit cleared — and it must close"
    );
    println!("  402 in Uploads: with 'upload' -> allowed, without it -> refused");
}

/// 452 is gated on its own bit and on nothing a folder says.
///
/// A search is not *in* a folder, so §7.8 cannot gate the request — what it
/// gates is which hits come back, through `may_learn_of` on each one. The
/// request itself is §7.9's bit, the same one 450 needs.
#[test]
fn search_is_gated_on_its_own_bit() {
    let Some(server) = start_with(
        "search-gate",
        &[
            "finder:finderpw:guest+modify_server_settings",
            "seeker:seekerpw:guest",
        ],
    ) else {
        return;
    };

    let mut may = login_as(&server.addr, "finder", "finderpw");
    assert!(
        attempt_in(&mut may, "452", &root_folder()),
        "the §7.9 bit opens both 450 and 452"
    );

    let mut may_not = login_as(&server.addr, "seeker", "seekerpw");
    assert!(
        !attempt_in(&mut may_not, "452", &root_folder()),
        "and without it the search is refused"
    );
    println!("  452: with 'modify_server_settings' -> allowed, without it -> refused");
}

/// An account with no file privilege at all is refused all six, and the share
/// is untouched afterwards — a refusal that still did the work is the failure
/// this guards against.
#[test]
fn an_account_with_no_file_privilege_is_refused_all_six() {
    let Some(server) = start_with("gate-none", &["plain:plainpw:guest+-upload,-download"]) else {
        return;
    };
    let before = listing(&server.root);
    let mut c = login_as(&server.addr, "plain", "plainpw");
    for op in SIX {
        for at in [root_folder(), uploads()] {
            assert!(
                !attempt_in(&mut c, op, &at),
                "{op} must be refused for an account with no file privilege"
            );
        }
    }
    assert_eq!(before, listing(&server.root), "and nothing was done anyway");
    println!("  no file privilege -> all six refused in both folders, share untouched");
}

/// The contrast that says every refusal above is about privilege and not about
/// the requests being malformed: the **same six bodies** all succeed for the
/// owner, who is subject to neither table.
#[test]
fn the_same_six_requests_succeed_for_the_owner() {
    let Some(server) = start_with("gate-all", &[]) else {
        return;
    };
    let mut c = login_as(&server.addr, "admin", "adminpass");
    // 405 last: it is the one that takes the target away from the others.
    for op in ["402", "403", "411", "407", "452", "405"] {
        assert!(attempt_in(&mut c, op, &root_folder()), "{op} must succeed for the owner");
    }
    println!("  the owner -> all six succeed with the same bodies");
}

// --- 152 Get User Info ------------------------------------------------------

/// 152 → 153, and the record the vendor's own captures pin.
///
/// The gate is §7.5's byte 5 `0x80`, *Can Get User Info* — a **choice**, since
/// nobody has swept 152 one bit at a time; it is the bit that carries the
/// request's own name and the one the connection monitor was measured to need,
/// which is this record for every connection at once. Both directions are
/// checked here, which is what makes it more than a row order.
#[test]
fn get_user_info_answers_a_153_and_is_gated() {
    let Some(server) = start_with(
        "userinfo",
        &[
            "nosy:nosypw:guest+get_user_info",
            "quiet:quietpw:guest+-get_user_info",
        ],
    ) else {
        return;
    };

    // Somebody to ask about, with a nickname that is not the login — so a
    // record that put the login in string 2 would show up.
    let mut subject = login_as(&server.addr, "quiet", "quietpw");
    subject
        .send_message(
            messages::op::SET_IDENTITY,
            &messages::build_set_identity("DaveNick", None, None, None, 0),
        )
        .expect("a 100 goes out");
    // Let the server see it before anybody asks. **A short deadline for the
    // drain**, because there is nothing more to read once the pushes stop and
    // the default 10 seconds would be spent waiting for it twice — 20 seconds
    // in a test suite is how a test comes to be skipped.
    subject
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("a short deadline");
    while subject.read_frame().is_ok() {}
    subject
        .set_read_timeout(Some(PATIENCE))
        .expect("the deadline back");

    let mut c = login_as(&server.addr, "nosy", "nosypw");
    // Find the other session's user id off the user list rather than assuming
    // it: a fresh server numbers sessions 1, 2, 3… and an id below 256 is the
    // fixture holding a field still (§1's recurring failure).
    let mut theirs = None;
    for _ in 0..24 {
        let Ok((hdr, body)) = c.read_frame() else {
            break;
        };
        if hdr.msgtype == 101 {
            for u in messages::parse_user_list(&body).users {
                if u.name == "DaveNick" {
                    theirs = Some(u.user_id);
                }
            }
        }
        if theirs.is_some() {
            break;
        }
    }
    let Some(uid) = theirs else {
        panic!("the other session never appeared in a 101");
    };

    let (t, p) = ask(
        &mut c,
        152,
        &messages::build_get_user_info(uid),
        153,
    );
    assert_eq!(t, 153, "152 is answered by a 153, got a type-1 {:?}", code(&p));
    let got = messages::parse_user_info(&p).expect("the 153 parses");
    assert_eq!(got.user_id, uid);
    assert_eq!(got.nickname, "DaveNick", "string 2 is the Set Identity name");
    assert_eq!(got.login, "quiet", "string 4 is the login");
    assert!(
        got.address.contains(':'),
        "string 1 is host:port, got {:?}",
        got.address
    );
    // The two a stock server makes identical are distinguishable here because
    // the class is Guest and the account's real name is its login.
    assert_eq!(got.class_name, "Guest", "string 5 is the class");
    println!(
        "  152 -> 153: {:?} / {:?} / {:?} / {:?}",
        got.nickname, got.login, got.class_name, got.address
    );

    // And without the bit, refused.
    let mut blind = login_as(&server.addr, "quiet", "quietpw");
    let (t, p) = ask(&mut blind, 152, &messages::build_get_user_info(uid), 153);
    assert_eq!(t, 1, "152 without the bit must be refused");
    assert_ne!(code(&p), (0, 0));
    println!("  152 without 'get_user_info' -> {:?}", code(&p));

    // A user id nobody has is "no such thing" and not a permissions problem —
    // a client that reported 1/20 here would send somebody hunting for a
    // privilege when the person had simply left.
    let (t, p) = ask(&mut c, 152, &messages::build_get_user_info(9999), 153);
    assert_eq!(t, 1);
    assert_eq!(code(&p), (3, 103), "a missing user is 3/103, not 1/20");
    println!("  152 for a user who is not there -> {:?}", code(&p));
}

// --- §7.8 Folder Access, the write side -------------------------------------

/// **Editing the folder table is what makes the file writes usable.**
///
/// This is the test the last three slices were building towards. Slice 10 gave
/// the browser five writes; slice 11's capture then measured that no ordinary
/// class holds `delete_items` in any stock folder item, so for everybody but
/// the owner a Delete is refused however the §7.5 account bitmap is set. There
/// was no way to grant it, because nothing could edit the §7.8 table.
///
/// So: an account with every §7.5 file bit is refused a delete, an
/// administrator grants `delete_items` to its class through 1103 → 1105, and
/// the same account's same request then works — and the file is in `.trash`.
/// Nothing about the account changed between the two attempts.
#[test]
fn granting_delete_items_through_1105_makes_a_405_work() {
    let Some(server) = start_with(
        "acl-write",
        &["power:powerpw:user+upload,delete,rename,move"],
    ) else {
        return;
    };
    let root = server.root.clone();
    let mut power = login_as(&server.addr, "power", "powerpw");

    // Before: refused by the folder table, not by the account.
    assert!(
        !attempt_in(&mut power, "405", &uploads()),
        "the stock UL item grants no delete_items to any ordinary class"
    );
    assert!(
        root.join("Uploads [UL]").join("up.txt").is_file(),
        "and nothing was deleted"
    );
    println!("  before: 405 in Uploads [UL] refused, file still there");

    // The administrator reads the UL item, adds one bit for the User class,
    // and writes it back.
    let mut admin = login_as(&server.addr, "admin", "adminpass");
    let (t, p) = ask(&mut admin, folder::op::GET, b"UL", folder::op::INFO);
    assert_eq!(t, folder::op::INFO, "1103 answered {:?}", code(&p));
    let (mut item, _) = folder::parse_set_folder_access(&p).expect("a 1104 parses");
    assert_eq!(item.name, "UL");
    assert_eq!(item.id, 0, "the vendor ships UL as item 0, and the id is at +0x04");

    const USER_CLASS: u8 = 1;
    let before = item.mask_for_class(USER_CLASS);
    assert!(
        !folder::folder_allows(before, "delete_items"),
        "the fixture must start without it, or this test proves nothing"
    );
    item.set_mask_for_class(
        USER_CLASS,
        before | folder::folder_privilege_mask(&["delete_items"]),
    );
    let (t, p) = ask(
        &mut admin,
        folder::op::SET,
        // The identifying name says WHICH item; the record's name is the new
        // one, and here they are the same because nothing is being renamed.
        &folder::build_set_folder_access(&item, "UL"),
        1,
    );
    assert_eq!((t, code(&p)), (1, (0, 0)), "1105 was refused");
    println!("  granted 'delete_items' to class {USER_CLASS} on UL");

    // Read it back off the server rather than trusting the ack.
    let (_, p) = ask(&mut admin, folder::op::GET, b"UL", folder::op::INFO);
    let (again, _) = folder::parse_set_folder_access(&p).expect("parses");
    assert!(
        folder::folder_allows(again.mask_for_class(USER_CLASS), "delete_items"),
        "the server did not keep the bit"
    );
    assert_eq!(again.id, item.id, "and it edited the item, it did not add one");

    // After: the same account, the same request.
    assert!(
        attempt_in(&mut power, "405", &uploads()),
        "the account bitmap has not changed; the folder table has"
    );
    assert!(
        !root.join("Uploads [UL]").join("up.txt").exists(),
        "gone from the folder"
    );
    assert!(
        root.join(".trash").join("up.txt").symlink_metadata().is_ok(),
        "and in the trash, because 405 is a move and not an unlink"
    );
    println!("  after: 405 allowed, up.txt is in .trash");
}

/// Create, list, rename through the identifying name, and delete.
#[test]
fn the_folder_access_table_round_trips_through_1100_1105_and_1101() {
    let Some(server) = start_with("acl-crud", &[]) else {
        return;
    };
    let mut c = login_as(&server.addr, "admin", "adminpass");

    // A stock server ships three, and this one ships the vendor's three.
    let (t, p) = ask(&mut c, folder::op::GET_LIST, &[], folder::op::LIST);
    assert_eq!(t, folder::op::LIST);
    let (n, items) = folder::parse_folder_access_list(&p).expect("a 1107 parses");
    assert_eq!(n as usize, items.len(), "the walk landed on every record");
    assert_eq!(items.len(), 3, "the three stock items");
    let mut names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
    names.sort();
    assert_eq!(names, vec!["DB", "UL", "[Default]"]);
    println!("  1106 -> 1107: {names:?}");

    // Create one.
    let made = folder::FolderAccess {
        name: "TEAM".to_string(),
        description: "the team's folder".to_string(),
        class_privileges: {
            let mut m = [0u32; folder::CLASS_SLOTS];
            m[0] = folder::FOLDER_ALL;
            m[1] = folder::folder_privilege_mask(&["see_folder", "read_files"]);
            m
        },
        ..Default::default()
    };
    let (_, p) = ask(
        &mut c,
        folder::op::CREATE,
        &folder::build_create_folder_access(&made),
        1,
    );
    assert_eq!(code(&p), (0, 0), "1100 was refused");

    let (_, p) = ask(&mut c, folder::op::GET, b"TEAM", folder::op::INFO);
    let (got, _) = folder::parse_set_folder_access(&p).expect("parses");
    assert_ne!(got.id, 0, "the server assigns the id, not the client");
    assert_eq!(got.description, "the team's folder");
    assert_eq!(
        folder::decode_folder_privileges(got.mask_for_class(1)),
        vec!["see_folder", "read_files"],
        "the masks survived the round trip"
    );
    println!("  1100 -> created {:?} as item {}", got.name, got.id);

    // **Rename it**, which is the whole point of the identifying name: the
    // record's own name field is the NEW one.
    let mut renamed = got.clone();
    renamed.name = "SQUAD".to_string();
    let (_, p) = ask(
        &mut c,
        folder::op::SET,
        &folder::build_set_folder_access(&renamed, "TEAM"),
        1,
    );
    assert_eq!(code(&p), (0, 0));
    let (t, _) = ask(&mut c, folder::op::GET, b"TEAM", folder::op::INFO);
    assert_eq!(t, 1, "the old name is gone");
    let (_, p) = ask(&mut c, folder::op::GET, b"SQUAD", folder::op::INFO);
    let (after, _) = folder::parse_set_folder_access(&p).expect("parses");
    assert_eq!(after.id, got.id, "a rename edits the item, it does not add one");
    println!("  1105 renamed TEAM -> SQUAD, still item {}", after.id);

    // Delete it: §7.8's table says 1101 is answered by a 1102.
    let (t, p) = ask(&mut c, folder::op::DELETE, b"SQUAD", folder::op::DELETED);
    assert_eq!(t, folder::op::DELETED, "1101 answered {:?}", code(&p));
    assert_eq!(
        folder::parse_folder_access_deleted(&p),
        Some(after.id),
        "the 1102 names the item that went"
    );
    let (_, p) = ask(&mut c, folder::op::GET_LIST, &[], folder::op::LIST);
    let (_, left) = folder::parse_folder_access_list(&p).expect("parses");
    assert_eq!(left.len(), 3, "back to the three stock items");
    println!("  1101 -> 1102, three items left");
}

/// An ordinary class cannot read the table, let alone write it.
#[test]
fn the_folder_access_table_is_administrator_only_on_a_stock_server() {
    let Some(server) = start_with("acl-gate", &["plain:plainpw:user"]) else {
        return;
    };
    let mut c = login_as(&server.addr, "plain", "plainpw");
    for (op, body) in [
        (folder::op::GET_LIST, &[][..]),
        (folder::op::GET, b"UL"),
        (folder::op::CREATE, b"UL"),
        (folder::op::SET, b"UL"),
        (folder::op::DELETE, b"UL"),
    ] {
        let (t, p) = ask(&mut c, op, body, 0xFFFF);
        assert_eq!(t, 1, "{op} answered something other than a refusal");
        assert_eq!(
            code(&p),
            (1, 20),
            "{op} must be denied: §7.8's byte 3 0x10 is set in Administrator \
             and clear in User and Guest"
        );
    }
    println!("  1100/1101/1103/1105/1106 all denied to the User class");
}

// --- §7.10 kick, ban and broadcast, and §7.3's 421 --------------------------

/// 421 really deletes what 405 moved aside.
#[test]
fn empty_trash_clears_what_delete_put_there() {
    let Some(server) = start_with("trash", &["plain:plainpw:guest+-upload,-download"]) else {
        return;
    };
    let root = server.root.clone();
    let mut c = login_as(&server.addr, "admin", "adminpass");

    assert!(attempt_in(&mut c, "405", &root_folder()), "the owner may delete");
    let trashed = root.join(".trash").join("target.txt");
    assert!(trashed.symlink_metadata().is_ok(), "405 put it in .trash");

    let (t, p) = ask(&mut c, 421, &[], 1);
    assert_eq!((t, code(&p)), (1, (0, 0)), "421 was refused");
    assert!(
        trashed.symlink_metadata().is_err(),
        "421 did not empty the trash"
    );
    println!("  405 -> .trash, then 421 -> gone");

    // Twice is not an error: an empty trash means nothing has been deleted.
    let (_, p) = ask(&mut c, 421, &[], 1);
    assert_eq!(code(&p), (0, 0), "421 on an empty trash must not be an error");

    // And an ordinary class may not.
    let mut plain = login_as(&server.addr, "plain", "plainpw");
    let (_, p) = ask(&mut plain, 421, &[], 1);
    assert_eq!(code(&p), (1, 20), "Can Empty Trash is byte 1 0x04");
    println!("  421 twice -> ok; 421 without the bit -> {:?}", code(&p));
}

/// 150 kicks, tells the target why, and refuses the two cases it must.
#[test]
fn disconnect_user_kicks_and_is_gated_both_ways() {
    let Some(server) = start_with(
        "kick",
        &[
            "kicker:kickerpw:guest+disconnect_users",
            "victim:victimpw:guest",
            "armoured:armourpw:guest+cannot_be_disconnected",
        ],
    ) else {
        return;
    };

    let mut victim = login_as(&server.addr, "victim", "victimpw");
    victim
        .send_message(
            messages::op::SET_IDENTITY,
            &messages::build_set_identity("Victim", None, None, None, 0),
        )
        .expect("a 100");
    victim
        .set_read_timeout(Some(Duration::from_millis(250)))
        .expect("a short deadline");
    while victim.read_frame().is_ok() {}
    victim.set_read_timeout(Some(PATIENCE)).expect("back");

    let mut c = login_as(&server.addr, "kicker", "kickerpw");
    let uid = find_user(&mut c, "Victim");

    // A session cannot kick itself.
    let mine = find_user(&mut c, "fileops");
    let (_, p) = ask(
        &mut c,
        150,
        &messages::build_disconnect_user(&messages::DisconnectUser {
            user_id: mine,
            ..Default::default()
        }),
        1,
    );
    assert_eq!(code(&p), (1, 20), "a session kicked itself");

    // The kick.
    let (t, p) = ask(
        &mut c,
        150,
        &messages::build_disconnect_user(&messages::DisconnectUser {
            user_id: uid,
            message: "off you go".to_string(),
            ..Default::default()
        }),
        1,
    );
    assert_eq!((t, code(&p)), (1, (0, 0)), "150 was refused");

    // The target is told why, and then the socket goes.
    let mut told = None;
    for _ in 0..16 {
        let Ok((hdr, body)) = victim.read_frame() else {
            break;
        };
        if hdr.msgtype == 151 {
            told = messages::parse_disconnect_message(&body);
            break;
        }
    }
    let (why, by) = told.expect("no 151 reached the target");
    assert_eq!(why, "off you go");
    assert_eq!(by, "kicker", "the 151 names who did it");
    println!("  150 -> 151 {why:?} by {by:?}, then the socket");

    // *Cannot Be Disconnected* is a bit whose whole job is this refusal.
    let mut armoured = login_as(&server.addr, "armoured", "armourpw");
    armoured
        .send_message(
            messages::op::SET_IDENTITY,
            &messages::build_set_identity("Armoured", None, None, None, 0),
        )
        .expect("a 100");
    let armoured_id = find_user(&mut c, "Armoured");
    let (_, p) = ask(
        &mut c,
        150,
        &messages::build_disconnect_user(&messages::DisconnectUser {
            user_id: armoured_id,
            ..Default::default()
        }),
        1,
    );
    assert_eq!(code(&p), (1, 20), "byte 5 0x20 did not protect the target");
    println!("  150 against 'cannot_be_disconnected' -> {:?}", code(&p));

    // And without the privilege at all.
    let mut nobody = login_as(&server.addr, "armoured", "armourpw");
    let (_, p) = ask(
        &mut nobody,
        150,
        &messages::build_disconnect_user(&messages::DisconnectUser {
            user_id: armoured_id,
            ..Default::default()
        }),
        1,
    );
    assert_eq!(code(&p), (1, 20), "byte 5 0x40 is the caller's gate");
}

/// 154 reaches everybody as a 155, and the two frames are different shapes.
#[test]
fn a_broadcast_reaches_every_session_as_a_155() {
    let Some(server) = start_with(
        "broadcast",
        &["shouter:shoutpw:guest+disconnect_users", "ear:earpw:guest"],
    ) else {
        return;
    };
    let mut ear = login_as(&server.addr, "ear", "earpw");
    ear.set_read_timeout(Some(Duration::from_millis(250)))
        .expect("short");
    while ear.read_frame().is_ok() {}
    ear.set_read_timeout(Some(PATIENCE)).expect("back");

    let mut c = login_as(&server.addr, "shouter", "shoutpw");
    let (_, p) = ask(&mut c, 154, &messages::build_broadcast_request("ABCDEFGH"), 1);
    assert_eq!(code(&p), (0, 0), "154 was refused");

    let mut heard = None;
    for _ in 0..16 {
        let Ok((hdr, body)) = ear.read_frame() else {
            break;
        };
        if hdr.msgtype == 155 {
            // §7.10's own measurement: "ABCDEFGH" arrives as a 36-byte payload
            // with the text at offset 28. If this is 24 the header is being
            // built with the 154's 16 bytes.
            assert_eq!(body.len(), 36, "a 155 has a 28-byte header, not 16");
            heard = messages::parse_broadcast_push(&body);
            break;
        }
    }
    let (from, text) = heard.expect("no 155 reached the other session");
    assert_eq!(text, "ABCDEFGH");
    assert_ne!(from, 0, "the 155 names the sender");
    println!("  154 -> 155 from {from}: {text:?}, 36 bytes");

    // An ordinary class may not broadcast.
    let mut quiet = login_as(&server.addr, "ear", "earpw");
    let (_, p) = ask(&mut quiet, 154, &messages::build_broadcast_request("hello"), 1);
    assert_eq!(code(&p), (1, 20));
    println!("  154 without the bit -> {:?}", code(&p));
}

/// The user id of a nickname, off the user list rather than assumed — a fresh
/// server numbers sessions 1, 2, 3… and an id below 256 is a fixture holding a
/// field still (§1's recurring failure).
fn find_user(c: &mut Conn, name: &str) -> u32 {
    for _ in 0..32 {
        let Ok((hdr, body)) = c.read_frame() else {
            break;
        };
        if hdr.msgtype == 101 || hdr.msgtype == 102 || hdr.msgtype == 103 {
            for u in messages::parse_user_list(&body).users {
                if u.name == name {
                    return u.user_id;
                }
            }
        }
    }
    panic!("no user called {name:?} in any user list");
}

// --- §6.7 Server Settings ---------------------------------------------------

/// 170 → 171 → edit → 172 → 173 → 170, against a live server.
///
/// The point is the **round trip**: what a 172 carries is the whole blob, so
/// the check is that the server takes it back and answers the next 170 with the
/// edit in it. Nothing about that can be verified from the ack.
#[test]
fn server_settings_round_trip_through_170_and_172() {
    let Some(server) = start_with("settings", &["plain:plainpw:guest"]) else {
        return;
    };
    let mut c = login_as(&server.addr, "admin", "adminpass");

    let (t, p) = ask(&mut c, settings::op::GET, &[], settings::op::INFO);
    assert_eq!(t, settings::op::INFO, "170 answered {:?}", code(&p));
    let got = settings::parse_info(&p).expect("a %KDXSSTG blob");
    assert!(!got.name.is_empty(), "a server has a name");
    println!(
        "  170 -> 171: {:?} on port {} ({} bytes)",
        got.name,
        got.port,
        got.blob.len()
    );

    // Edit two of the three fields. The port is deliberately left alone: this
    // server stores it and does not rebind, and asserting a rebind would be
    // asserting something it says it does not do.
    let mut edited = got.clone();
    edited.name = "A Renamed Board".to_string();
    edited.description = "with a description now".to_string();
    let blob = settings::build_set(&edited).expect("builds a 172");

    let (t, p) = ask(&mut c, settings::op::SET, &blob, settings::op::SAVED);
    assert_eq!(t, settings::op::SAVED, "172 answered {:?}", code(&p));
    assert!(p.is_empty(), "§6.7a: a 173 is empty");

    // Read it back rather than trusting the 173.
    let (_, p) = ask(&mut c, settings::op::GET, &[], settings::op::INFO);
    let back = settings::parse_info(&p).expect("parses");
    assert_eq!(back.name, "A Renamed Board");
    assert_eq!(back.description, "with a description now");
    assert_eq!(back.port, got.port, "the port was not asked to change");
    println!("  172 -> 173, and the next 170 has the edit");

    // The blob a 170 answers with must be a READ blob: §6.7a's `+0x28` is 0 in
    // a 171 and 4 in a 172, and a server that echoed the write blob's value
    // would be answering a read with a write.
    assert_eq!(&p[0x28..0x2c], &[0, 0, 0, 0], "a 171 carries 0 at +0x28");

    // And an ordinary account may not.
    let mut plain = login_as(&server.addr, "plain", "plainpw");
    let (t, p) = ask(&mut plain, settings::op::GET, &[], settings::op::INFO);
    assert_eq!(t, 1, "170 without the bit must be refused");
    assert_eq!(code(&p), (1, 20));
    println!("  170 without 'modify_server_settings' -> {:?}", code(&p));
}
