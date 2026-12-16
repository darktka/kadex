//! The away flag on the wire — `docs/hotline-protocol.md` §5.1a, §13 item 6,
//! against Mobius in Docker. Six minutes:
//!
//! ```text
//! cargo run -p hotline-net --example idle -- 127.0.0.1 --trace-dir ../captures/hotline
//! ```
//!
//! A watches. B logs in and sends nothing but a 500 Keep Alive every
//! minute. After 300 s A must see a 301 for B with flags bit 0 set; B's
//! next 500 must clear nothing (15 s of silence); B's 105 must clear it,
//! as a 301 with bit 0 clear.

use std::fs::File;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use hotline_net::{keep_alive, login, send_chat, Conn, Error, Login, DEFAULT_PORT};
use hotline_proto::{field, flags, tran, Field, Transaction};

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
        eprintln!("usage: idle HOST[:PORT] [--trace-dir DIR]");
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

    let mut a = match connect(&addr, trace_dir.as_deref(), "idle-a") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("A: {e}");
            return ExitCode::from(1);
        }
    };
    if let Err(e) = login(&mut a, &Login { login: "admin".into(), password: "admin".into(), name: "kdx-a".into(), icon: 145 }) {
        eprintln!("A login: {e}");
        return ExitCode::from(1);
    }
    println!("waiting 3 s for the server's per-address connection limit");
    std::thread::sleep(Duration::from_secs(3));
    let mut b = match connect(&addr, trace_dir.as_deref(), "idle-b") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("B: {e}");
            return ExitCode::from(1);
        }
    };
    let wb = match login(&mut b, &Login { login: "guest".into(), password: String::new(), name: "kdx-b".into(), icon: 128 }) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("B login: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(b_id) = wb.users.iter().find(|u| u.name == b"kdx-b").map(|u| u.id as u32) else {
        eprintln!("B is not in its own list");
        return ExitCode::from(1);
    };
    let _ = a.set_timeout(Duration::from_secs(70));
    let _ = b.set_timeout(Duration::from_millis(200));
    // A hears B arrive: flags clear.
    let arrived = wait_for(&mut a, Duration::from_secs(10), |t| t.ty == tran::NOTIFY_CHANGE_USER && user_of(t) == Some(b_id));
    check!(
        "B arrives with bit 0 clear",
        arrived.as_ref().and_then(flags_of).map(|f| f & flags::AWAY == 0).unwrap_or(false),
        format!("{arrived:?}")
    );

    // B keeps alive every 60 s and A waits for the away 301, up to 6 min.
    let start = Instant::now();
    let mut next_alive = Instant::now() + Duration::from_secs(60);
    let mut away = None;
    while start.elapsed() < Duration::from_secs(390) {
        if Instant::now() >= next_alive {
            let _ = keep_alive(&mut b);
            drain(&mut b);
            next_alive += Duration::from_secs(60);
            println!("      B sent a 500 at {} s", start.elapsed().as_secs());
        }
        match a.read() {
            Ok(t) if t.ty == tran::NOTIFY_CHANGE_USER && user_of(&t) == Some(b_id) => {
                away = Some((start.elapsed(), t));
                break;
            }
            Ok(t) => println!("      (also) {t:?}"),
            Err(Error::Timeout) => continue,
            Err(e) => {
                println!("      A read: {e}");
                break;
            }
        }
    }
    let _ = a.set_timeout(Duration::from_secs(20));
    check!(
        "after ~300 s a 301 for B with bit 0 set, keep-alives notwithstanding",
        away.as_ref().map(|(at, t)| flags_of(t).map(|f| f & flags::AWAY != 0).unwrap_or(false) && *at >= Duration::from_secs(290)).unwrap_or(false),
        away.as_ref().map(|(at, t)| format!("at {} s: {t:?}", at.as_secs())).unwrap_or_else(|| "nothing in 390 s".into())
    );

    // A 500 clears nothing.
    let _ = keep_alive(&mut b);
    drain(&mut b);
    let _ = a.set_timeout(Duration::from_secs(15));
    let after_alive = wait_for(&mut a, Duration::from_secs(15), |t| t.ty == tran::NOTIFY_CHANGE_USER && user_of(t) == Some(b_id));
    check!("a 500 from B clears nothing in 15 s", after_alive.is_none(), format!("{after_alive:?}"));

    // A 105 clears it.
    let _ = send_chat(&mut b, "back", false);
    let _ = a.set_timeout(Duration::from_secs(10));
    let back = wait_for(&mut a, Duration::from_secs(10), |t| t.ty == tran::NOTIFY_CHANGE_USER && user_of(t) == Some(b_id));
    check!(
        "a 105 from B clears it: a 301 with bit 0 clear",
        back.as_ref().and_then(flags_of).map(|f| f & flags::AWAY == 0).unwrap_or(false),
        format!("{back:?}")
    );

    println!("{}", if fails == 0 { "all passed" } else { "failures above" });
    ExitCode::from(fails)
}

fn user_of(t: &Transaction) -> Option<u32> {
    t.field(field::USER_ID).and_then(Field::as_int)
}

fn flags_of(t: &Transaction) -> Option<u16> {
    t.field(field::USER_FLAGS).and_then(Field::as_int).map(|f| f as u16)
}

fn drain(conn: &mut Conn) {
    while let Ok(t) = conn.read() {
        println!("      (B also) {t:?}");
    }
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

fn wait_for(conn: &mut Conn, patience: Duration, pred: impl Fn(&Transaction) -> bool) -> Option<Transaction> {
    let deadline = Instant::now() + patience;
    let _ = conn.set_timeout(patience);
    while Instant::now() < deadline {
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
    None
}
