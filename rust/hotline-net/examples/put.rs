//! Put one local file on a Hotline server's root (`docs/hotline-protocol.md`
//! §9.6), streamed: a 203, then the container and the data on port + 1.
//! For seeding a test server with something big enough to cancel a
//! download of and Retry.
//!
//! `cargo run -p hotline-net --example put -- HOST[:PORT] LOCAL_FILE [LOGIN PASSWORD]`

use std::fs::File;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::transfer::{self, Ticket};
use hotline_net::{login, Conn, Login, DEFAULT_PORT};
use hotline_proto::files::{type_for_name, InfoFork};
use hotline_proto::{field, tran, Field};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(host), Some(local)) = (args.first(), args.get(1)) else {
        eprintln!("usage: put HOST[:PORT] LOCAL_FILE [LOGIN PASSWORD]");
        return ExitCode::from(1);
    };
    let user = args.get(2).cloned().unwrap_or_else(|| "admin".to_string());
    let pass = args.get(3).cloned().unwrap_or_else(|| "admin".to_string());
    let (host_only, port) = match host.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(DEFAULT_PORT)),
        None => (host.clone(), DEFAULT_PORT),
    };
    let name = std::path::Path::new(local).file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let mut file = match File::open(local) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("cannot open {local}: {e}");
            return ExitCode::from(1);
        }
    };
    let size = match file.metadata().map(|m| m.len()).map(u32::try_from) {
        Ok(Ok(n)) => n,
        _ => {
            eprintln!("{local}: not a file of under 4 GiB");
            return ExitCode::from(1);
        }
    };

    let mut c = match Conn::connect((host_only.as_str(), port)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot connect to {host}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = login(&mut c, &Login { login: user, password: pass, name: "kdx-put".into(), icon: 145 }) {
        eprintln!("login: {e}");
        return ExitCode::from(1);
    }
    let _ = c.set_timeout(Duration::from_secs(30));
    let mut aside = Vec::new();

    let (t, cr) = type_for_name(name.as_bytes());
    let info = InfoFork::new(name.as_bytes(), t, cr, 0);
    let fields = transfer::upload_fields(&[], name.as_bytes(), &info, size).unwrap();
    let declared = fields.iter().find(|f| f.id == field::TRANSFER_SIZE).and_then(Field::as_int).unwrap();
    let id = c.send(tran::UPLOAD_FILE, fields).unwrap();
    let ticket = match c.read_reply(id, &mut aside).and_then(|r| Ticket::from_reply(&r)) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("203: {e}");
            return ExitCode::from(1);
        }
    };
    let mut up = match transfer::connect((host_only.as_str(), port + 1), ticket.reference, declared) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("transfer connect: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = transfer::write_prefix(&mut up, &info, size).map_err(|e| format!("{e}")).and_then(|_| {
        let mut left = size as u64;
        let mut buf = vec![0u8; 65_536];
        while left > 0 {
            let want = (left as usize).min(buf.len());
            file.read_exact(&mut buf[..want]).map_err(|e| format!("{e}"))?;
            up.write_all(&buf[..want]).map_err(|e| format!("{e}"))?;
            left -= want as u64;
        }
        up.flush().map_err(|e: io::Error| format!("{e}"))
    }) {
        eprintln!("upload: {e}");
        return ExitCode::from(1);
    }
    drop(up);
    // The server renames name.incomplete on completion; give it a moment.
    std::thread::sleep(Duration::from_millis(500));
    println!("put {name} ({size} bytes) on {host}");
    ExitCode::SUCCESS
}
