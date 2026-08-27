//! §3.3's `+0x08`: a fragment index, or reply-versus-push?
//!
//! Fires several requests whose replies differ in size by five orders of
//! magnitude and prints the two header half-words of everything that comes
//! back. A fragment index counts frames; a reply marker does not.
//!
//! ```text
//! cargo run -p kdx-net --example counter_probe -- HOST:PORT LOGIN PASSWORD [FOLDER]
//! ```
//!
//! `FOLDER` should be a folder in the server's share with as many items in it
//! as you can bear to create — that is the whole experiment. Twenty thousand
//! files produced a 1.9 MB reply and two hundred thousand produced 22 MB, both
//! in a single frame with the field pinned at 1
//! (`captures/rust-frag/EVIDENCE.txt`).
use std::time::{Duration, Instant};
use kdx_net::conn::{Conn, ConnError};
use kdx_net::{files, messages, settings};

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let addr = a.first().cloned().unwrap_or_else(|| "127.0.0.1:10700".into());
    let (host, port) = match addr.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(10700)),
        None => (addr.clone(), 10700),
    };
    let login = a.get(1).cloned().unwrap_or_else(|| "guest".into());
    let password = a.get(2).cloned().unwrap_or_default();
    let folder = a.get(3).cloned();

    let mut conn = Conn::connect_login(&host, port, &login, password.as_bytes()).expect("login");
    conn.set_max_payload(256 << 20);
    conn.send_message(
        messages::op::SET_IDENTITY,
        &messages::build_set_identity("CounterProbe", None, None, None, 0),
    ).expect("100");

    let requests: Vec<(u32, Vec<u8>, &str)> = vec![
        (messages::op::PING, Vec::new(), "108 Ping"),
        (settings::op::GET, Vec::new(), "170 Get Server Settings"),
        (messages::op::GET_CHAT_LIST, Vec::new(), "214 Get Chat List"),
        (113, Vec::new(), "113 Get Extra Server Info"),
        (115, Vec::new(), "115 Get My Address"),
        (files::op::GET_FILE_LIST, Vec::new(), "400 root"),
        (messages::op::PING, Vec::new(), "108 Ping again"),
    ];
    let mut requests = requests;
    // The big one goes second to last, so a Pong after it shows the field is
    // not left changed by whatever the large reply did.
    if let Some(f) = &folder {
        let body = files::build_get_file_list(std::slice::from_ref(f)).expect("path");
        requests.insert(requests.len() - 1, (files::op::GET_FILE_LIST, body, "400 the big folder"));
    }
    for (op, body, what) in &requests {
        println!("-> {what}");
        conn.send_message(*op, body).expect("send");
    }

    let end = Instant::now() + Duration::from_secs(120);
    let mut quiet = 0;
    while Instant::now() < end {
        conn.set_read_timeout(Some(Duration::from_millis(500))).ok();
        match conn.read_frame() {
            Ok((h, p)) => {
                quiet = 0;
                println!(
                    "   type {:4}  field0 {:08x}  +0x08 {:5}  +0x0a {:5}  length {:9}",
                    h.msgtype, h.field0, h.counter, h.word_0a, h.length
                );
                let _ = p;
            }
            Err(ConnError::Io(ref e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut) =>
            {
                quiet += 1;
                if quiet > 6 { break; }
            }
            Err(e) => { println!("   error: {e}"); break; }
        }
    }
}
