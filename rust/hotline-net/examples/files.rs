//! Files against Mobius in Docker — `docs/hotline-protocol.md` §9, §13 item 7:
//!
//! ```text
//! cargo run -p hotline-net --example files -- 127.0.0.1 --trace-dir ../captures/hotline
//! ```
//!
//! As `admin` (who may upload anywhere): list the root; upload a small
//! file with a space in its name; list again and find it with the right
//! size and type; ask for its info (206); download it and compare the
//! bytes; read the trailing MACR header. The transaction trace goes to
//! `TRACE_DIR/files.txt`; the transfer connections' bytes are hex-dumped
//! into `files-up.txt` and `files-down.txt` (the prefix, not the data).

use std::fs::File;
use std::io::{Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::transfer::{self, Ticket};
use hotline_net::{login, Conn, Login, DEFAULT_PORT};
use hotline_proto::files::{time_to_unix, FileEntry, InfoFork, FLDR};
use hotline_proto::{field, tran, Field};

const NAME: &[u8] = b"kdx probe.txt";
const BODY: &[u8] = b"Hello from the KDX client.\rThis is a small text file with a space in its name.\r";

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
        eprintln!("usage: files HOST[:PORT] [--trace-dir DIR]");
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
        match File::create(format!("{dir}/files.txt")) {
            Ok(f) => c.set_trace(Box::new(f)),
            Err(e) => {
                eprintln!("trace: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Err(e) = login(&mut c, &Login { login: "admin".into(), password: "admin".into(), name: "kdx-files".into(), icon: 145 }) {
        eprintln!("login: {e}");
        return ExitCode::from(1);
    }
    let _ = c.set_timeout(Duration::from_secs(10));
    let mut aside = Vec::new();

    // 1. The root listing.
    let id = c.send(tran::GET_FILE_NAME_LIST, vec![]).unwrap();
    let listing = match c.read_reply(id, &mut aside) {
        Ok(r) => r,
        Err(e) => {
            println!("FAIL  200 reply: {e}");
            return ExitCode::from(1);
        }
    };
    let entries: Vec<FileEntry> = listing.each(field::FILE_NAME_WITH_INFO).filter_map(|f| FileEntry::decode(&f.data).ok()).collect();
    for e in &entries {
        println!("      {:<24} {:>8} {} {}", e.name(), e.size, e.type_text(), if e.is_folder() { "(folder)" } else { "" });
    }
    check!(
        "200: every 200 decodes",
        listing.each(field::FILE_NAME_WITH_INFO).count() == entries.len(),
        format!("{} entries", entries.len())
    );

    // 1a. A folder, made if the root has none (Mobius ships one text file):
    //     205, then the listing shows it as fldr with a count of 0.
    const FOLDER: &[u8] = b"kdx probe folder";
    if !entries.iter().any(|e| e.name == FOLDER) {
        let id = c.send(tran::NEW_FOLDER, vec![Field::new(field::FILE_NAME, FOLDER)]).unwrap();
        let made = c.read_reply(id, &mut aside);
        check!("205 New Folder: an empty reply", made.is_ok(), format!("{made:?}"));
    }
    let id = c.send(tran::GET_FILE_NAME_LIST, vec![]).unwrap();
    let listing = c.read_reply(id, &mut aside).expect("the listing with the folder");
    let folder = listing
        .each(field::FILE_NAME_WITH_INFO)
        .filter_map(|f| FileEntry::decode(&f.data).ok())
        .find(|e| e.name == FOLDER);
    check!(
        "200: a folder is type fldr, four zero creator bytes, size = its entry count",
        folder.as_ref().is_some_and(|e| e.type_code == FLDR && e.creator == [0; 4] && e.size == 0 && e.is_folder()),
        format!("{folder:?}")
    );
    // Its listing, by path: empty.
    let id = c
        .send(tran::GET_FILE_NAME_LIST, vec![Field::new(field::FILE_PATH, hotline_proto::files::encode_file_path(&[FOLDER]).unwrap())])
        .unwrap();
    let inside = c.read_reply(id, &mut aside);
    check!(
        "200 with a 202 path: the folder's own (empty) listing",
        inside.as_ref().is_ok_and(|r| r.each(field::FILE_NAME_WITH_INFO).count() == 0),
        format!("{inside:?}")
    );

    // If a probe file is already there from a previous run, delete it first
    // (204), so the upload is not refused for a conflict.
    if entries.iter().any(|e| e.name == NAME) {
        let id = c.send(tran::DELETE_FILE, vec![Field::new(field::FILE_NAME, NAME)]).unwrap();
        let _ = c.read_reply(id, &mut aside);
        println!("      (removed a probe file from an earlier run)");
    }

    // 2. Upload: 203, then the container and the data on port + 1.
    let info = InfoFork::new(NAME, *b"TEXT", *b"ttxt", 1_787_961_600);
    let fields = transfer::upload_fields(&[], NAME, &info, BODY.len() as u32).unwrap();
    let declared = fields.iter().find(|f| f.id == field::TRANSFER_SIZE).and_then(Field::as_int).unwrap();
    let id = c.send(tran::UPLOAD_FILE, fields).unwrap();
    let ticket = match c.read_reply(id, &mut aside).and_then(|r| Ticket::from_reply(&r)) {
        Ok(t) => t,
        Err(e) => {
            println!("FAIL  203 reply: {e}");
            return ExitCode::from(1);
        }
    };
    check!("203 reply: a 107 and no resume data", ticket.resume_from.is_none(), format!("{ticket:?}"));
    let mut up = match transfer::connect(xfer_addr.as_str(), ticket.reference, declared) {
        Ok(s) => s,
        Err(e) => {
            println!("FAIL  transfer connect: {e}");
            return ExitCode::from(1);
        }
    };
    let mut prefix = Vec::new();
    transfer::write_prefix(&mut prefix, &info, BODY.len() as u32).unwrap();
    dump(trace_dir.as_deref(), "files-up", &[&hotline_proto::files::htxf_header(ticket.reference, declared), &prefix]);
    let sent = up.write_all(&prefix).and_then(|_| up.write_all(BODY));
    check!("upload: the container and the data went out", sent.is_ok(), format!("{} bytes", prefix.len() + BODY.len()));
    drop(up);
    // The server renames name.incomplete on completion; give it a moment.
    std::thread::sleep(Duration::from_millis(500));

    // 3. The listing shows it, right size and type.
    let id = c.send(tran::GET_FILE_NAME_LIST, vec![]).unwrap();
    let listing = c.read_reply(id, &mut aside).expect("the second 200");
    let mine = listing
        .each(field::FILE_NAME_WITH_INFO)
        .filter_map(|f| FileEntry::decode(&f.data).ok())
        .find(|e| e.name == NAME);
    check!(
        "200 after the upload: the file, its data size, its type from the extension",
        mine.as_ref().is_some_and(|e| e.size == BODY.len() as u32 && e.type_code == *b"TEXT"),
        format!("{mine:?}")
    );

    // 4. Its info.
    let id = c.send(tran::GET_FILE_INFO, vec![Field::new(field::FILE_NAME, NAME)]).unwrap();
    let info_reply = c.read_reply(id, &mut aside);
    let modified = info_reply.as_ref().ok().and_then(|r| r.field(field::FILE_MODIFY_DATE)).and_then(|f| time_to_unix(&f.data));
    check!(
        "206: 201, 205/206 strings, 213 type, 208/209 dates, 207 size",
        info_reply.as_ref().is_ok_and(|r| {
            r.field(field::FILE_NAME).is_some()
                && r.field(field::FILE_TYPE_STRING).is_some()
                && r.field(field::FILE_TYPE).map(|f| f.data == b"TEXT").unwrap_or(false)
                && r.field(field::FILE_SIZE).and_then(Field::as_int) == Some(BODY.len() as u32)
                && modified.is_some()
        }),
        format!("{info_reply:?}; modified = {modified:?} unix")
    );

    // 5. Download it back and compare.
    let id = c.send(tran::DOWNLOAD_FILE, transfer::download_fields(&[], NAME, None).unwrap()).unwrap();
    let ticket = match c.read_reply(id, &mut aside).and_then(|r| Ticket::from_reply(&r)) {
        Ok(t) => t,
        Err(e) => {
            println!("FAIL  202 reply: {e}");
            return ExitCode::from(1);
        }
    };
    check!(
        "202 reply: 107, 108 = container + data, 207 = the data",
        ticket.file_size == BODY.len() as u32 && ticket.transfer_size == declared,
        format!("{ticket:?}, we declared {declared}")
    );
    let mut down = match transfer::connect(xfer_addr.as_str(), ticket.reference, ticket.transfer_size) {
        Ok(s) => s,
        Err(e) => {
            println!("FAIL  transfer connect: {e}");
            return ExitCode::from(1);
        }
    };
    // Everything the server sends, kept for the dump and read from a cursor.
    let mut all = Vec::new();
    let _ = down.read_to_end(&mut all);
    dump(trace_dir.as_deref(), "files-down", &[&all]);
    let mut cur = &all[..];
    let inc = match transfer::read_container(&mut cur) {
        Ok(i) => i,
        Err(e) => {
            println!("FAIL  container: {e}");
            return ExitCode::from(1);
        }
    };
    check!(
        "download: FILP with 2 forks, INFO naming the file, DATA sized right",
        inc.fork_count == 2 && inc.info.name == NAME && inc.data_size == BODY.len() as u32,
        format!("forks {}, name {:?}, data {}", inc.fork_count, inc.info.name(), inc.data_size)
    );
    let mut body = Vec::new();
    let copied = transfer::copy_fork(&mut cur, &mut body, inc.data_size as u64, |_| true);
    check!("download: the bytes are the bytes", copied.is_ok() && body == BODY, format!("{} bytes back", body.len()));
    let trailer_before = cur.len();
    let skipped = transfer::skip_trailer(&mut cur, inc.fork_count);
    check!(
        "download: a MACR header follows the data (16 bytes, size 0), past the 108",
        trailer_before == 16 && skipped.is_ok() && cur.is_empty() && all.len() as u32 == ticket.transfer_size + 16,
        format!("{trailer_before} bytes after the data; {} in all vs 108 = {}", all.len(), ticket.transfer_size)
    );

    // 6. Tidy the folder away (204 on a folder; bit 6). The file stays for
    //    the next run to delete and re-make.
    let id = c.send(tran::DELETE_FILE, vec![Field::new(field::FILE_NAME, FOLDER)]).unwrap();
    let gone = c.read_reply(id, &mut aside);
    check!("204 on the folder: an empty reply", gone.is_ok(), format!("{gone:?}"));

    for t in aside {
        println!("      (aside) {t:?}");
    }
    println!("{}", if fails == 0 { "all passed" } else { "failures above" });
    ExitCode::from(fails)
}

/// Hex-dump the given byte runs into `TRACE_DIR/<tag>.txt`.
fn dump(dir: Option<&str>, tag: &str, runs: &[&[u8]]) {
    let Some(dir) = dir else { return };
    let Ok(mut f) = File::create(format!("{dir}/{tag}.txt")) else { return };
    for run in runs {
        let _ = writeln!(f, "# {} bytes", run.len());
        for chunk in run.chunks(16) {
            let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
            let text: String = chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
            let _ = writeln!(f, "  {:<47}  {text}", hex.join(" "));
        }
    }
}
