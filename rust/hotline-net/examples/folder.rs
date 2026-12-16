//! Folder transfers against Mobius in Docker — `docs/hotline-protocol.md` §9.7:
//!
//! ```text
//! cargo run -p hotline-net --example folder -- 127.0.0.1 --trace-dir ../captures/hotline
//! ```
//!
//! As `admin`: a local folder of two files and a subfolder with one more
//! is uploaded (213 and the per-item conversation on port + 1), listed
//! (200 with a 202), downloaded back (210 and the conversation the other
//! way) into a scratch folder, compared byte for byte, and deleted (204).
//! The transaction trace goes to `TRACE_DIR/folder.txt`.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::transfer::{self as hx, FolderItem, Ticket, ACTION_NEXT, ACTION_RESUME, ACTION_SEND};
use hotline_net::{login, Conn, Login, DEFAULT_PORT};
use hotline_proto::files::{type_for_name, FileEntry, InfoFork};
use hotline_proto::{field, tran, Field};

const FOLDER: &str = "kdx probe folder";

/// The tree that goes up: (relative path, bytes).
fn tree() -> Vec<(&'static str, &'static [u8])> {
    vec![
        ("one.txt", b"first file\r"),
        ("two.txt", b"second file, a little longer than the first\r"),
        ("sub/three.txt", b"third, in a subfolder\r"),
    ]
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut host = None;
    let mut trace_dir = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace-dir" => {
                i += 1;
                trace_dir = args.get(i).cloned();
            }
            other => host = Some(other.to_string()),
        }
        i += 1;
    }
    let Some(host) = host else {
        eprintln!("usage: folder HOST[:PORT] [--trace-dir DIR]");
        return ExitCode::from(1);
    };
    let (hostname, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse::<u16>().unwrap_or(DEFAULT_PORT)),
        None => (host.clone(), DEFAULT_PORT),
    };
    let addr = format!("{hostname}:{port}");
    let xfer_addr = format!("{hostname}:{}", port + 1);

    let mut fails = 0u8;
    macro_rules! check {
        ($what:expr, $ok:expr, $seen:expr) => {
            if $ok {
                println!("PASS  {}: {}", $what, $seen);
            } else {
                println!("FAIL  {}: {}", $what, $seen);
                fails += 1;
            }
        };
    }

    let mut c = match Conn::connect(addr.as_str()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot connect to {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(dir) = trace_dir.as_deref() {
        match File::create(format!("{dir}/folder.txt")) {
            Ok(f) => c.set_trace(Box::new(f)),
            Err(e) => {
                eprintln!("trace: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Err(e) = login(&mut c, &Login { login: "admin".into(), password: "admin".into(), name: "kdx-folder".into(), icon: 145 }) {
        eprintln!("login: {e}");
        return ExitCode::from(1);
    }
    let _ = c.set_timeout(Duration::from_secs(10));
    let mut aside = Vec::new();

    // Tidy from an earlier run.
    let id = c.send(tran::DELETE_FILE, vec![Field::new(field::FILE_NAME, FOLDER)]).unwrap();
    let _ = c.read_reply(id, &mut aside);

    // 1. Upload: 213, then the conversation. Folders before the files in
    //    them, as a walk gives them.
    let items: Vec<FolderItem> = vec![
        FolderItem { is_folder: false, path: vec![b"one.txt".to_vec()] },
        FolderItem { is_folder: false, path: vec![b"two.txt".to_vec()] },
        FolderItem { is_folder: true, path: vec![b"sub".to_vec()] },
        FolderItem { is_folder: false, path: vec![b"sub".to_vec(), b"three.txt".to_vec()] },
    ];
    let total: u32 = tree().iter().map(|(_, b)| b.len() as u32).sum();
    let fields = hx::folder_upload_fields(&[], FOLDER.as_bytes(), total, items.len() as u16).unwrap();
    let id = c.send(tran::UPLOAD_FLDR, fields).unwrap();
    let ticket = match c.read_reply(id, &mut aside).and_then(|r| Ticket::from_reply(&r)) {
        Ok(t) => t,
        Err(e) => {
            println!("FAIL  213 reply: {e}");
            return ExitCode::from(1);
        }
    };
    check!("213 reply: a 107", true, format!("{ticket:?}"));
    let mut up = hx::connect(xfer_addr.as_str(), ticket.reference, total).expect("the transfer connection");
    let first = hx::read_action(&mut up);
    check!("upload: the server opens with 00 03", first.as_ref().ok() == Some(&ACTION_NEXT), format!("{first:?}"));
    let mut sent = 0usize;
    for item in &items {
        hx::write_folder_item(&mut up, item).unwrap();
        let action = hx::read_action(&mut up).expect("an action");
        if item.is_folder {
            check!(format!("upload: folder {:?} answered with 00 03", item.path.iter().map(|p| String::from_utf8_lossy(p)).collect::<Vec<_>>()), action == ACTION_NEXT, format!("{action:?}"));
            continue;
        }
        let rel = item.path.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect::<Vec<_>>().join("/");
        let body = tree().iter().find(|(p, _)| *p == rel).map(|(_, b)| *b).unwrap();
        match action {
            ACTION_SEND => {}
            ACTION_RESUME => {
                let mut len = [0u8; 2];
                up.read_exact(&mut len).unwrap();
                let mut rflt = vec![0u8; u16::from_be_bytes(len) as usize];
                up.read_exact(&mut rflt).unwrap();
                println!("      (server asked to resume {rel}; sending whole)");
            }
            other => {
                println!("      (server answered {other:?} for {rel}; skipping)");
                continue;
            }
        }
        let name = item.path.last().unwrap();
        let (t, cr) = type_for_name(name);
        let info = InfoFork::new(name, t, cr, 1_787_961_600);
        let size = hotline_proto::files::upload_transfer_size(&info, body.len() as u32);
        up.write_all(&size.to_be_bytes()).unwrap();
        hx::write_prefix(&mut up, &info, body.len() as u32).unwrap();
        up.write_all(body).unwrap();
        let after = hx::read_action(&mut up);
        check!(format!("upload: {rel} taken, then 00 03"), after.as_ref().ok() == Some(&ACTION_NEXT), format!("{after:?}"));
        sent += 1;
    }
    drop(up);
    check!("upload: three files sent", sent == 3, format!("{sent}"));
    std::thread::sleep(Duration::from_millis(500));

    // 2. Listed: the folder at the root with 3 entries; inside, two files
    //    and a folder.
    let id = c.send(tran::GET_FILE_NAME_LIST, vec![]).unwrap();
    let root = c.read_reply(id, &mut aside).expect("the root");
    let mine = root.each(field::FILE_NAME_WITH_INFO).filter_map(|f| FileEntry::decode(&f.data).ok()).find(|e| e.name == FOLDER.as_bytes());
    check!("200: the folder, fldr, 3 entries", mine.as_ref().is_some_and(|e| e.is_folder() && e.size == 3), format!("{mine:?}"));
    let id = c
        .send(tran::GET_FILE_NAME_LIST, vec![Field::new(field::FILE_PATH, hotline_proto::files::encode_file_path(&[FOLDER.as_bytes()]).unwrap())])
        .unwrap();
    let inside = c.read_reply(id, &mut aside).expect("inside");
    let names: Vec<(String, bool, u32)> = inside
        .each(field::FILE_NAME_WITH_INFO)
        .filter_map(|f| FileEntry::decode(&f.data).ok())
        .map(|e| (e.name(), e.is_folder(), e.size))
        .collect();
    check!(
        "200 inside: one.txt, two.txt and sub (a folder of 1)",
        names.iter().any(|(n, f, s)| n == "one.txt" && !f && *s == 11) && names.iter().any(|(n, f, s)| n == "sub" && *f && *s == 1),
        format!("{names:?}")
    );

    // 3. Download it back: 210, then the conversation the other way.
    let id = c.send(tran::DOWNLOAD_FLDR, hx::folder_download_fields(&[], FOLDER.as_bytes()).unwrap()).unwrap();
    let reply = c.read_reply(id, &mut aside).expect("the 210 reply");
    let ticket = Ticket::from_reply(&reply).expect("a ticket");
    let items_declared = reply.field(field::FOLDER_ITEM_COUNT).and_then(Field::as_int).unwrap_or(0);
    check!(
        "210 reply: 107, 108 = the files' bytes, 220 = 4 items, 116",
        ticket.transfer_size == total && items_declared == 4 && reply.field(field::WAITING_COUNT).is_some(),
        format!("{reply:?}")
    );
    let scratch = std::env::temp_dir().join("kdx-hotline-folder-probe");
    let _ = fs::remove_dir_all(&scratch);
    fs::create_dir_all(&scratch).unwrap();
    let mut down = hx::connect(xfer_addr.as_str(), ticket.reference, ticket.transfer_size).expect("the transfer connection");
    down.write_all(&ACTION_SEND).unwrap();
    let mut got = 0u32;
    let mut files_got = 0usize;
    for n in 0..items_declared {
        let item = match hx::read_folder_item(&mut down) {
            Ok(i) => i,
            Err(e) => {
                println!("FAIL  item {n}: {e}");
                break;
            }
        };
        let rel: PathBuf = item.path.iter().map(|p| String::from_utf8_lossy(p).into_owned()).collect();
        let local = scratch.join(&rel);
        if item.is_folder {
            fs::create_dir_all(&local).unwrap();
            down.write_all(&ACTION_NEXT).unwrap();
            println!("      folder {}", rel.display());
            continue;
        }
        down.write_all(&ACTION_SEND).unwrap();
        let mut size = [0u8; 4];
        down.read_exact(&mut size).unwrap();
        let inc = hx::read_container(&mut down).expect("a container");
        if let Some(p) = local.parent() {
            fs::create_dir_all(p).unwrap();
        }
        let mut f = File::create(&local).unwrap();
        let n = hx::copy_fork(&mut down, &mut f, inc.data_size as u64, |_| true).unwrap();
        got += n as u32;
        if inc.fork_count == 3 {
            let _ = hx::skip_trailer(&mut down, 3);
        }
        down.write_all(&ACTION_NEXT).unwrap();
        files_got += 1;
        println!("      file {} ({} bytes; the u32 before it said {})", rel.display(), n, u32::from_be_bytes(size));
    }
    drop(down);
    check!("download: three files, all the bytes", files_got == 3 && got == total, format!("{files_got} files, {got} bytes"));
    let same = tree().iter().all(|(p, b)| fs::read(scratch.join(Path::new(p))).map(|d| d == *b).unwrap_or(false));
    check!("download: every file equals what went up", same, format!("under {}", scratch.display()));

    // 4. Tidy.
    let id = c.send(tran::DELETE_FILE, vec![Field::new(field::FILE_NAME, FOLDER)]).unwrap();
    let gone = c.read_reply(id, &mut aside);
    check!("204 on the folder", gone.is_ok(), format!("{gone:?}"));

    for t in aside {
        println!("      (aside) {t:?}");
    }
    println!("{}", if fails == 0 { "all passed" } else { "failures above" });
    ExitCode::from(fails)
}
