//! Log in to a Hotline server and print who is there — the first milestone
//! of `docs/hotline-protocol.md` §13, run against Mobius in Docker:
//!
//! ```text
//! docker run --rm -p 5500:5500 -p 5501:5501 ghcr.io/jhalter/mobius-hotline-server:latest
//! cargo run -p hotline-net --example users -- 127.0.0.1 admin admin [--trace FILE] [--say TEXT]
//! ```
//!
//! With `--trace` the whole exchange is hex-dumped to FILE, which is the
//! capture §13 asks to keep. With `--say` it says one line in the public
//! chat and waits for it to come back as a 106, then a little longer for
//! anything else, and prints every push it sees.

use std::fs::File;
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::{login, send_chat, Conn, Login, DEFAULT_PORT};
use hotline_proto::{field, tran, Field};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut positional = Vec::new();
    let mut trace = None;
    let mut say = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace" => {
                i += 1;
                trace = args.get(i).cloned();
            }
            "--say" => {
                i += 1;
                say = args.get(i).cloned();
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }
    let (host, account, password) = match positional.as_slice() {
        [h, a, p] => (h.clone(), a.clone(), p.clone()),
        [h] => (h.clone(), String::new(), String::new()),
        _ => {
            eprintln!("usage: users HOST[:PORT] [LOGIN PASSWORD] [--trace FILE] [--say TEXT]");
            return ExitCode::from(1);
        }
    };
    let addr = if host.contains(':') { host } else { format!("{host}:{DEFAULT_PORT}") };

    let mut conn = match Conn::connect(addr.as_str()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot connect to {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(path) = trace {
        match File::create(&path) {
            Ok(f) => conn.set_trace(Box::new(f)),
            Err(e) => {
                eprintln!("--trace {path}: {e}");
                return ExitCode::from(1);
            }
        }
    }
    let who = Login { login: account, password, name: "kdx".into(), icon: 145 };
    let w = match login(&mut conn, &who) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("login failed: {e}");
            return ExitCode::from(1);
        }
    };

    println!("server\t{}\t(version {})", w.server_name, w.server_version);
    match &w.agreement {
        Some(text) => println!("agreement\t{} bytes", text.len()),
        None => println!("agreement\tnone"),
    }
    match &w.access {
        Some(a) => println!("access\t{:02x?}", a.0),
        None => println!("access\tnot sent"),
    }
    println!("id\ticon\tflags\tname");
    for u in &w.users {
        println!("{}\t{}\t{:#06x}\t{}", u.id, u.icon, u.flags, u.name());
    }
    for t in &w.pending {
        println!("pending\t{t:?}");
    }

    if let Some(text) = say {
        if let Err(e) = send_chat(&mut conn, &text, false) {
            eprintln!("chat: {e}");
            return ExitCode::from(1);
        }
        let _ = conn.set_timeout(Duration::from_secs(3));
        loop {
            match conn.read() {
                Ok(t) if t.ty == tran::CHAT_MSG => {
                    let line = t.field(field::DATA).map(Field::as_text).unwrap_or_default();
                    println!("chat\t{:?}", line);
                }
                Ok(t) => println!("push\t{t:?}"),
                Err(hotline_net::Error::Timeout) => break,
                Err(e) => {
                    eprintln!("read: {e}");
                    return ExitCode::from(1);
                }
            }
        }
    }
    ExitCode::SUCCESS
}
