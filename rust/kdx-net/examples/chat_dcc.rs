//! 222/223 Get Chat DCC Addresses, driven against a live server (§9.1).
//!
//! Three logins join the stock *Voice Chat* (id 2), each advertising a DCC port
//! in its 100 Set Identity, then the first asks 222 and prints the 223. Point
//! it at a vendor `KDXServer.lexe` or at `kdxd` on 127.0.0.1:10700.
//!
//! This is the reproduction behind `captures/rust-dcc222/EVIDENCE.txt`.
use std::time::{Duration, Instant};
use kdx_net::conn::{Conn, ConnError};
use kdx_net::messages::{self, op};

fn drain(conn: &mut Conn, secs_ms: u64) -> Vec<(u32, Vec<u8>)> {
    let end = Instant::now() + Duration::from_millis(secs_ms);
    let mut out = Vec::new();
    while Instant::now() < end {
        conn.set_read_timeout(Some(Duration::from_millis(300))).ok();
        match conn.read_frame() {
            Ok((h, p)) => out.push((h.msgtype, p)),
            Err(ConnError::Io(ref e))
                if matches!(e.kind(), std::io::ErrorKind::WouldBlock
                                    | std::io::ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    out
}

fn join_voice(login: &str, pw: &str, name: &str, dcc: u32) -> (Conn, u32) {
    let mut conn = Conn::connect_login("127.0.0.1", 10700, login, pw.as_bytes()).expect("login");
    conn.send_message(op::SET_IDENTITY,
        &messages::build_set_identity(name, None, None, None, dcc)).expect("100");
    // learn our own id from 105
    let mut me = 0;
    for (t, p) in drain(&mut conn, 1500) {
        if t == op::SERVER_INFO {
            if let Some(info) = messages::parse_server_info(&p) { me = info.user_id as u32; }
        }
    }
    conn.send_message(op::JOIN_CHAT, &messages::build_join_chat(2)).expect("202");
    drain(&mut conn, 1000);
    (conn, me)
}

fn hex(p: &[u8]) -> String { p.iter().map(|b| format!("{b:02x}")).collect() }

fn main() {
    let (mut a, a_id) = join_voice("admin", "hunter2xK!", "Alice", 10601);
    let (mut b, b_id) = join_voice("admin", "hunter2xK!", "Bob", 10602);
    let (mut c, c_id) = join_voice("admin", "hunter2xK!", "Carol", 9);
    println!("Alice {a_id} (dcc 10601), Bob {b_id} (dcc 10602), Carol {c_id} (dcc 9)");
    drain(&mut a, 800); drain(&mut b, 800); drain(&mut c, 800);

    println!("-> Alice asks 222 for voice chat 2 (payload = u32be chat_id)");
    a.send_message(222, &2u32.to_be_bytes()).expect("222");
    for (t, p) in drain(&mut a, 2500) {
        println!("223 payload len {}: {}", p.len(), hex(&p));
        if t == 223 { io_write(&p); }
    }
    // Control: 222 for the non-voice public chat, and for a missing chat.
    for (label, cid) in [("public chat 1 (not voice)", 1u32), ("missing chat 99", 99)] {
        a.send_message(222, &cid.to_be_bytes()).expect("222");
        for (t, p) in drain(&mut a, 1500) {
            println!("222 {label} -> type {t} {}", hex(&p));
        }
    }
    let _ = (b_id, c_id, &mut b, &mut c);
}

fn io_write(p: &[u8]) {
    let _ = p; // captured separately; see captures/rust-dcc222/
}
