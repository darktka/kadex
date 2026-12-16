//! The flat message board, live (`docs/hotline-protocol.md` §10.1): post a
//! multi-line text with a 103 and read the board back with a 101, printing
//! the bytes of the newest post escaped — which shows what the server
//! did to the line breaks.
//!
//! `cargo run -p hotline-net --example board -- HOST[:PORT]`

use std::process::ExitCode;
use std::time::Duration;

use hotline_net::{login, Conn, Login};
use hotline_proto::{field, tran, Field};

fn main() -> ExitCode {
    let Some(host) = std::env::args().nth(1) else {
        eprintln!("usage: board HOST[:PORT]");
        return ExitCode::from(1);
    };
    let addr = if host.contains(':') { host } else { format!("{host}:5500") };
    let mut c = match Conn::connect(addr.as_str()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot connect to {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = login(&mut c, &Login { login: "admin".into(), password: "admin".into(), name: "kdx-board".into(), icon: 145 }) {
        eprintln!("login: {e}");
        return ExitCode::from(1);
    }
    let _ = c.set_timeout(Duration::from_secs(10));
    let mut aside = Vec::new();

    let text = "first line\rsecond line\r\rsecond paragraph";
    let id = c.send(tran::OLD_POST_NEWS, vec![Field::text(field::DATA, text)]).unwrap();
    println!("103 reply: {:?}", c.read_reply(id, &mut aside).map(|t| t.fields.len()));
    let id = c.send(tran::GET_MSGS, vec![]).unwrap();
    match c.read_reply(id, &mut aside) {
        Ok(t) => {
            let board = t.field(field::DATA).map(Field::as_text).unwrap_or_default();
            let head: String = board.chars().take(200).collect();
            println!("101 head, escaped: {head:?}");
            for (name, n) in [("\\r", board.matches('\r').count()), ("\\n", board.matches('\n').count())] {
                println!("{name}: {n}");
            }
        }
        Err(e) => println!("101: {e}"),
    }
    ExitCode::SUCCESS
}
