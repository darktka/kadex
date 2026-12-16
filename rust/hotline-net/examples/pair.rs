//! Two sessions on one server, in one process — the rest of
//! `docs/hotline-protocol.md` §13, against Mobius in Docker:
//!
//! ```text
//! cargo run -p hotline-net --example pair -- 127.0.0.1 --trace-dir ../captures/hotline
//! ```
//!
//! A logs in as `admin`, B as `guest` with a name longer than thirteen
//! columns, and then:
//!
//! 1. A's 300 lists both (item 3: two entries, a boundary crossed).
//! 2. A sees B's 301 — as a push pending from the login, or read after
//!    (item 4).
//! 3. B says a line plainly and one as an emote; A reads both 106s
//!    (item 5, with the name truncated to 13).
//! 4. B disconnects; A reads the 302 (item 4).
//!
//! Each step prints PASS or FAIL with what was seen, and each session's
//! trace goes to `TRACE_DIR/pair-a.txt` and `pair-b.txt`. The exit code is
//! the number of failures.

use std::fs::File;
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::{login, send_chat, Conn, Error, Login, DEFAULT_PORT};
use hotline_proto::{field, tran, Field, Transaction};

/// A name of more than thirteen columns, so the 106 shows the truncation.
const LONG_NAME: &str = "kdx-second-session";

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
        eprintln!("usage: pair HOST[:PORT] [--trace-dir DIR]");
        return ExitCode::from(1);
    };
    let addr = if host.contains(':') { host } else { format!("{host}:{DEFAULT_PORT}") };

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

    // A.
    let mut a = match connect(&addr, trace_dir.as_deref(), "pair-a") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("A: {e}");
            return ExitCode::from(1);
        }
    };
    let wa = match login(&mut a, &Login { login: "admin".into(), password: "admin".into(), name: "kdx".into(), icon: 145 }) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("A login: {e}");
            return ExitCode::from(1);
        }
    };
    println!("A in as admin: {} users, agreement {}", wa.users.len(), describe_agreement(&wa.agreement));

    // Mobius admits one connection per address every two seconds (§12) and
    // closes a faster one at the handshake; B waits its turn.
    println!("waiting 3 s for the server's per-address connection limit");
    std::thread::sleep(Duration::from_secs(3));

    // B, with the guest account (empty login means the guest, §4.2 — but
    // Mobius's guest is named `guest`, so say so) and the long name.
    let mut b = match connect(&addr, trace_dir.as_deref(), "pair-b") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("B: {e}");
            return ExitCode::from(1);
        }
    };
    let wb = match login(&mut b, &Login { login: "guest".into(), password: String::new(), name: LONG_NAME.into(), icon: 128 }) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("B login: {e}");
            return ExitCode::from(1);
        }
    };
    // Item 2, the other half: a guest should be shown an agreement (Mobius
    // ships an Agreement.txt), where admin's 152 = 1 said none.
    check!(
        "item 2: guest's 109 differs from admin's",
        wb.agreement.is_some() != wa.agreement.is_some(),
        format!("admin {}, guest {}", describe_agreement(&wa.agreement), describe_agreement(&wb.agreement))
    );
    let b_id = wb.users.iter().find(|u| u.name == LONG_NAME.as_bytes()).map(|u| u.id);
    check!(
        "item 3: B's 300 lists both sessions",
        wb.users.len() >= 2 && b_id.is_some(),
        format!("{:?}", wb.users.iter().map(|u| (u.id, u.name())).collect::<Vec<_>>())
    );

    // Item 4: A hears B arrive. The 301 may already be in A's socket.
    let _ = a.set_timeout(Duration::from_secs(5));
    let joined = wait_for(&mut a, |t| {
        t.ty == tran::NOTIFY_CHANGE_USER && t.field(field::USER_NAME).map(|f| f.data == LONG_NAME.as_bytes()).unwrap_or(false)
    });
    check!(
        "item 4: A sees B's 301",
        joined.is_some(),
        joined.as_ref().map(|t| format!("{t:?}")).unwrap_or_else(|| "nothing in 5 s".into())
    );

    // Item 5: a plain line and an emote, read by A.
    let _ = send_chat(&mut b, "hello from the second session", false);
    let plain = wait_for(&mut a, |t| t.ty == tran::CHAT_MSG);
    let plain_text = plain.as_ref().and_then(|t| t.field(field::DATA)).map(Field::as_text).unwrap_or_default();
    let want = format!("\r{:>13.13}:  hello from the second session", LONG_NAME);
    check!("item 5: plain 106 formatted by the server, name cut to 13", plain_text == want, format!("{plain_text:?}"));
    let _ = send_chat(&mut b, "waves", true);
    let emote = wait_for(&mut a, |t| t.ty == tran::CHAT_MSG);
    let emote_text = emote.as_ref().and_then(|t| t.field(field::DATA)).map(Field::as_text).unwrap_or_default();
    let want = format!("\r*** {LONG_NAME} waves");
    check!("item 5: emote 106", emote_text == want, format!("{emote_text:?}"));

    // Item 4: B leaves, A hears the 302.
    drop(b);
    let left = wait_for(&mut a, |t| t.ty == tran::NOTIFY_DELETE_USER);
    let left_id = left.as_ref().and_then(|t| t.field(field::USER_ID)).and_then(Field::as_int);
    check!(
        "item 4: A sees B's 302 with B's id",
        left_id.is_some() && left_id == b_id.map(u32::from),
        format!("302 user id {left_id:?}, B was {b_id:?}")
    );

    println!("{}", if fails == 0 { "all passed" } else { "failures above" });
    ExitCode::from(fails)
}

fn connect(addr: &str, trace_dir: Option<&str>, tag: &str) -> Result<Conn, String> {
    let mut c = Conn::connect(addr).map_err(|e| format!("cannot connect to {addr}: {e}"))?;
    if let Some(dir) = trace_dir {
        let path = format!("{dir}/{tag}.txt");
        let f = File::create(&path).map_err(|e| format!("{path}: {e}"))?;
        c.set_trace(Box::new(f));
    }
    Ok(c)
}

fn describe_agreement(a: &Option<String>) -> String {
    match a {
        Some(t) => format!("{} bytes of text", t.len()),
        None => "none (152 = 1)".into(),
    }
}

/// Read until `pred` matches, printing what else goes by; `None` on
/// timeout or a closed socket.
fn wait_for(conn: &mut Conn, pred: impl Fn(&Transaction) -> bool) -> Option<Transaction> {
    loop {
        match conn.read() {
            Ok(t) if pred(&t) => return Some(t),
            Ok(t) => println!("      (also) {t:?}"),
            Err(Error::Timeout) => return None,
            Err(e) => {
                println!("      read: {e}");
                return None;
            }
        }
    }
}
