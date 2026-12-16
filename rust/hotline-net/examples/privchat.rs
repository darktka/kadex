//! Private chats between two sessions, against Mobius in Docker —
//! `docs/hotline-protocol.md` §8 on the wire:
//!
//! ```text
//! cargo run -p hotline-net --example privchat -- 127.0.0.1 --trace-dir ../captures/hotline
//! ```
//!
//! A (`admin`) invites B (`guest`) into a new chat (112); B gets the 113
//! and joins (115), whose reply lists both; A gets the 117; B says a line
//! in the room (105 with 114) and A gets the 106 with 114; B sets the
//! subject (120) and A gets the 119; B leaves (116) and A gets the 118.
//! Each step prints PASS or FAIL; the traces go to `TRACE_DIR/privchat-a.txt`
//! and `privchat-b.txt`.

use std::fs::File;
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::{login, Conn, Error, Login, DEFAULT_PORT};
use hotline_proto::{field, tran, Field, Transaction, UserEntry};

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
        eprintln!("usage: privchat HOST[:PORT] [--trace-dir DIR]");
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

    let mut a = match connect(&addr, trace_dir.as_deref(), "privchat-a") {
        Ok(c) => c,
        Err(e) => {
            eprintln!("A: {e}");
            return ExitCode::from(1);
        }
    };
    let wa = match login(&mut a, &Login { login: "admin".into(), password: "admin".into(), name: "kdx-a".into(), icon: 145 }) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("A login: {e}");
            return ExitCode::from(1);
        }
    };
    let a_id = wa.users.iter().find(|u| u.name == b"kdx-a").map(|u| u.id as u32);
    println!("waiting 3 s for the server's per-address connection limit");
    std::thread::sleep(Duration::from_secs(3));
    let mut b = match connect(&addr, trace_dir.as_deref(), "privchat-b") {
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
        eprintln!("B is not in its own user list: {:?}", wb.users);
        return ExitCode::from(1);
    };
    let _ = a.set_timeout(Duration::from_secs(5));
    let _ = b.set_timeout(Duration::from_secs(5));
    // A hears B arrive; clear it.
    let _ = wait_for(&mut a, |t| t.ty == tran::NOTIFY_CHANGE_USER);

    // 1. A invites B into a new chat: the 112 reply names the room and A.
    let mut aside = Vec::new();
    let id = a.send(tran::INVITE_NEW_CHAT, vec![Field::u16(field::USER_ID, b_id as u16)]).unwrap();
    let reply = match a.read_reply(id, &mut aside) {
        Ok(r) => r,
        Err(e) => {
            println!("FAIL  112 reply: {e}");
            return ExitCode::from(1);
        }
    };
    let chat = reply.field(field::CHAT_ID).map(|f| f.data.clone()).unwrap_or_default();
    let reply_me = reply.field(field::USER_ID).and_then(Field::as_int);
    check!(
        "112 reply: 4-byte chat id, our own 103, 102/104/112",
        chat.len() == 4 && reply_me == a_id && reply.field(field::USER_NAME).is_some() && reply.field(field::USER_FLAGS).is_some(),
        format!("{reply:?}")
    );

    // 2. B gets the 113 with the chat id and A's name and id.
    let invite = wait_for(&mut b, |t| t.ty == tran::INVITE_TO_CHAT);
    check!(
        "113 to B: 114 = the chat, 103 = A, 102 = A's name",
        invite.as_ref().is_some_and(|t| t.field(field::CHAT_ID).map(|f| f.data == chat).unwrap_or(false)
            && t.field(field::USER_ID).and_then(Field::as_int) == a_id
            && t.field(field::USER_NAME).map(|f| f.data == b"kdx-a").unwrap_or(false)),
        invite.as_ref().map(|t| format!("{t:?}")).unwrap_or_else(|| "nothing in 5 s".into())
    );

    // 3. B joins: the reply has the subject (empty) and both members; A
    //    gets a 117 for B.
    let id = b.send(tran::JOIN_CHAT, vec![Field::new(field::CHAT_ID, chat.clone())]).unwrap();
    let joined = b.read_reply(id, &mut aside);
    let members: Vec<u32> = joined
        .as_ref()
        .map(|r| {
            r.each(field::USER_NAME_WITH_INFO)
                .filter_map(|f| UserEntry::decode(&f.data).ok())
                .map(|u| u.id as u32)
                .collect()
        })
        .unwrap_or_default();
    check!(
        "115 reply: 115 subject and one 300 per member (A and B)",
        joined.as_ref().is_ok_and(|r| r.field(field::CHAT_SUBJECT).is_some()) && members.contains(&b_id) && a_id.is_some_and(|a| members.contains(&a)),
        format!("members {members:?}, reply {joined:?}")
    );
    let seen117 = wait_for(&mut a, |t| t.ty == tran::NOTIFY_CHAT_CHANGE_USER);
    check!(
        "117 to A: 114 = the chat, 103 = B, 102/104/112",
        seen117.as_ref().is_some_and(|t| t.field(field::CHAT_ID).map(|f| f.data == chat).unwrap_or(false)
            && t.field(field::USER_ID).and_then(Field::as_int) == Some(b_id)
            && t.field(field::USER_NAME).is_some()),
        seen117.as_ref().map(|t| format!("{t:?}")).unwrap_or_else(|| "nothing in 5 s".into())
    );

    // 4. B says a line in the room; A's 106 carries the chat id.
    b.send(tran::CHAT_SEND, vec![Field::text(field::DATA, "in the room"), Field::new(field::CHAT_ID, chat.clone())]).unwrap();
    let line = wait_for(&mut a, |t| t.ty == tran::CHAT_MSG);
    check!(
        "106 to A with 114 = the chat and the formatted line",
        line.as_ref().is_some_and(|t| t.field(field::CHAT_ID).map(|f| f.data == chat).unwrap_or(false)
            && t.field(field::DATA).map(Field::as_text).unwrap_or_default() == "\r        kdx-b:  in the room"),
        line.as_ref().map(|t| format!("{t:?}")).unwrap_or_else(|| "nothing in 5 s".into())
    );

    // 5. B sets the subject; A gets the 119 (and so does B).
    b.send(tran::SET_CHAT_SUBJECT, vec![Field::new(field::CHAT_ID, chat.clone()), Field::text(field::CHAT_SUBJECT, "plans")]).unwrap();
    let subj = wait_for(&mut a, |t| t.ty == tran::NOTIFY_CHAT_SUBJECT);
    check!(
        "119 to A: 114 = the chat, 115 = the subject",
        subj.as_ref().is_some_and(|t| t.field(field::CHAT_ID).map(|f| f.data == chat).unwrap_or(false)
            && t.field(field::CHAT_SUBJECT).map(Field::as_text).unwrap_or_default() == "plans"),
        subj.as_ref().map(|t| format!("{t:?}")).unwrap_or_else(|| "nothing in 5 s".into())
    );
    let subj_b = wait_for(&mut b, |t| t.ty == tran::NOTIFY_CHAT_SUBJECT);
    check!("119 to B too (the setter)", subj_b.is_some(), format!("{subj_b:?}"));

    // 6. B leaves; A gets the 118.
    b.send(tran::LEAVE_CHAT, vec![Field::new(field::CHAT_ID, chat.clone())]).unwrap();
    let left = wait_for(&mut a, |t| t.ty == tran::NOTIFY_CHAT_DELETE_USER);
    check!(
        "118 to A: 114 = the chat, 103 = B",
        left.as_ref().is_some_and(|t| t.field(field::CHAT_ID).map(|f| f.data == chat).unwrap_or(false)
            && t.field(field::USER_ID).and_then(Field::as_int) == Some(b_id)),
        left.as_ref().map(|t| format!("{t:?}")).unwrap_or_else(|| "nothing in 5 s".into())
    );
    for t in aside {
        println!("      (aside) {t:?}");
    }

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
