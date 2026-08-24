//! The chat-room codecs, driven against a **real vendor `KDXServer.lexe`**.
//!
//! Every other check on these codecs is against something this project wrote:
//! the unit vectors replay bytes a capture once held, and the live GUI test
//! talks to `kdxd`, which is the same team's work on both ends. This one puts
//! the 2004 binary on the far end and lets it judge, which is the only way to
//! learn that a builder is one field out — the defect class that has cost this
//! project the most (a reply framed as a push, a record one field short).
//!
//! It is an example rather than a test on purpose: it **creates and deletes
//! rooms**, so it must never be pointed at a public server, and a `cargo test`
//! that silently needs a container is a test that rots. Start the oracle first,
//! from the repository root:
//!
//! ```text
//! docker run --rm -d -p 10700:10700 -v "$PWD:/mnt/src" \
//!     --name kdx-vendor kdx-ui:latest sh /mnt/src/docker/vendor_server.sh
//! cargo run -p kdx-net --example vendor_chat_oracle
//! ```
//!
//! `KDX_ORACLE` overrides `host:port` so the identical run can be pointed at
//! this tree's own `kdxd` and the two transcripts diffed.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::TcpStream;
use std::time::Duration;

use kdx_net::conn::{Conn, ConnError};
use kdx_net::messages::{self, op, ChatInfo};

const LOGIN: &str = "admin";
const PASSWORD: &[u8] = b"adminpass";
const READ_TIMEOUT: Duration = Duration::from_millis(900);

// The opcodes this round added, which neither `op` nor `records::op` names.
const GET_CHAT_LIST: u32 = 214;
const CHAT_LIST: u32 = 215;
const CREATE_CHAT: u32 = 217;
const GET_CHAT: u32 = 218;
const CHAT_INFO: u32 = 219;
const SET_CHAT: u32 = 220;
const DELETE_CHAT: u32 = 201;
const CHAT_DELETED: u32 = 221;
const SET_CHAT_TOPIC: u32 = 209;
const CHAT_TOPIC: u32 = 210;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Read whatever the server has to say until it goes quiet.
fn drain(conn: &mut Conn) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    loop {
        match conn.read_frame() {
            Ok((h, p)) => out.push((h.msgtype, p)),
            Err(ConnError::Io(ref e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                return out;
            }
            Err(e) => {
                println!("    !! read failed: {e}");
                return out;
            }
        }
    }
}

fn ack(frames: &[(u32, Vec<u8>)]) -> String {
    for (t, p) in frames {
        if *t == op::ERROR {
            if let Some(e) = messages::parse_error(p) {
                return if e.ok() {
                    "0/0 ok".into()
                } else {
                    format!("{}/{}", e.major, e.minor)
                };
            }
        }
    }
    "(no type-1)".into()
}

fn first(frames: &[(u32, Vec<u8>)], t: u32) -> Option<&Vec<u8>> {
    frames.iter().find(|(k, _)| *k == t).map(|(_, p)| p)
}

/// The requests this round's builders make, as bytes, for a harness that can
/// reach a vendor server when this host cannot.
///
/// Each line is `name offset hex`. `offset` is where the chat id sits in the
/// payload, for the replayer to patch once the server has assigned one, and
/// `-1` when the request names no room. Every builder below writes the id at
/// `+0x00`, which is worth saying out loud: it is the reason a replayer needs
/// one rule rather than seven.
fn dump() {
    let info = ChatInfo {
        name: "OracleRoom".into(),
        description: "made by kdx-net".into(),
        join_mask: 0xffff_ffff,
        send_mask: 0xdfff_ffff,
        topic_mask: 0x8000_0000,
        ..ChatInfo::default()
    };
    let mut edit = info.clone();
    edit.name = "OracleRoom2".into();
    edit.flags = messages::CHAT_FLAG_VOICE as u16;
    edit.topic_mask = 0xffff_ffff;

    let rows: Vec<(&str, i32, Vec<u8>)> = vec![
        ("214_get_chat_list", -1, messages::build_get_chat_list().to_vec()),
        ("217_create_chat", -1, messages::build_chat_info(&info)),
        ("218_get_chat", 0, messages::build_get_chat(0).to_vec()),
        ("202_join_chat", 0, messages::build_join_chat(0).to_vec()),
        ("207_chat_text", 0, messages::build_chat_text(0, "hello")),
        ("209_set_topic", 0, messages::build_set_chat_topic(0, "the oracle was here")),
        ("220_set_chat", 0, messages::build_chat_info(&edit)),
        ("204_leave_chat", 0, messages::build_leave_chat(0).to_vec()),
        ("201_delete_chat", 0, messages::build_delete_chat(0).to_vec()),
    ];
    for (name, off, bytes) in rows {
        println!("{name} {off} {}", hex(&bytes));
    }
}

/// Read `name hex` lines of payloads a **vendor server actually sent** and put
/// each through this crate's parser and then its builder again.
///
/// A parser that reads a record is weak evidence; a builder that reproduces the
/// vendor's own bytes from what the parser understood is the strong kind, since
/// any field silently dropped or misplaced shows up as a diff.
fn check(path: &str) {
    let text = std::fs::read_to_string(path).expect("the capture file");
    let mut pass = 0usize;
    let mut fail = 0usize;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((name, h)) = line.split_once(' ') else { continue };
        let raw: Vec<u8> = (0..h.len() / 2)
            .map(|i| u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).expect("hex"))
            .collect();
        let (parsed, rebuilt): (String, Option<Vec<u8>>) = match name {
            "215" => {
                let l = messages::parse_chat_list(&raw);
                (
                    format!("{} rooms, desync={:?}", l.chats.len(), l.desync),
                    Some(messages::build_chat_list(&l.chats)),
                )
            }
            "219" => match messages::parse_chat_info(&raw) {
                Some(i) => (
                    format!(
                        "#{} {:?} +14={:08x} +18={:08x} +1c={:08x} flags={:#06x}",
                        i.chat_id, i.name, i.join_mask, i.send_mask, i.topic_mask, i.flags
                    ),
                    Some(messages::build_chat_info(&i)),
                ),
                None => ("REFUSED BY PARSER".into(), None),
            },
            "203" | "216" => match messages::parse_chat_window_info(&raw) {
                Some(w) => (
                    format!(
                        "#{} {:?} {} members flags={:#06x}",
                        w.chat_id,
                        w.name,
                        w.members.len(),
                        w.flags
                    ),
                    // The builder takes the fields rather than the struct and
                    // writes flags 0, so this is byte-exact for a permanent
                    // room and deliberately not for a private or voice one --
                    // which is itself worth seeing in the transcript.
                    Some(messages::build_chat_window_info(
                        w.chat_id,
                        &w.name,
                        &w.members,
                        w.timestamp,
                    )),
                ),
                None => ("REFUSED BY PARSER".into(), None),
            },
            "210" => match messages::parse_chat_topic(&raw) {
                Some(t) => (
                    format!("#{} {:?} by {:?}", t.chat_id, t.topic, t.nickname),
                    Some(messages::build_chat_topic_changed(&t)),
                ),
                None => ("REFUSED BY PARSER".into(), None),
            },
            "212" => match messages::parse_chat_invitation(&raw) {
                Some(i) => (
                    format!("#{} from {:?}", i.chat_id, i.name),
                    Some(messages::build_chat_invitation(&i)),
                ),
                None => ("REFUSED BY PARSER".into(), None),
            },
            "221" => match messages::parse_chat_deleted(&raw) {
                Some(id) => (format!("#{id}"), Some(messages::build_chat_deleted(id).to_vec())),
                None => ("REFUSED BY PARSER".into(), None),
            },
            other => (format!("(no parser wired for {other})"), None),
        };
        match rebuilt {
            Some(ours) if ours == raw => {
                pass += 1;
                println!("  {name:<4} {} bytes  BYTE-IDENTICAL   {parsed}", raw.len());
            }
            Some(ours) => {
                fail += 1;
                println!("  {name:<4} {} bytes  DIFFERS          {parsed}", raw.len());
                println!("       vendor {}", hex(&raw));
                println!("       ours   {}", hex(&ours));
            }
            None => {
                fail += 1;
                println!("  {name:<4} {} bytes  {parsed}", raw.len());
            }
        }
    }
    println!("\n{pass} round-tripped byte-for-byte, {fail} did not");
}

fn main() {
    let mode: Vec<String> = std::env::args().skip(1).collect();
    if mode.first().map(String::as_str) == Some("dump") {
        dump();
        return;
    }
    if mode.first().map(String::as_str) == Some("check") {
        check(mode.get(1).expect("check needs a capture file"));
        return;
    }
    let target = std::env::var("KDX_ORACLE").unwrap_or_else(|_| "127.0.0.1:10700".into());
    let (host, port) = target.rsplit_once(':').expect("host:port");
    let port: u16 = port.parse().expect("a port");

    let addr = format!("{host}:{port}");
    let resolved = std::net::ToSocketAddrs::to_socket_addrs(&addr)
        .ok()
        .and_then(|mut a| a.next());
    let Some(sock) = resolved else {
        eprintln!("SKIP: cannot resolve {target}");
        return;
    };
    if TcpStream::connect_timeout(&sock, Duration::from_secs(2)).is_err() {
        eprintln!("SKIP: nothing listening on {target}; see this file's header");
        return;
    }

    let mut conn = Conn::connect_login(host, port, LOGIN, PASSWORD).expect("the login handshake");
    conn.set_read_timeout(Some(READ_TIMEOUT)).expect("a timeout");
    println!("== kdx-net chat codecs against {target} ==\n");

    let ident = messages::build_set_identity("oracle", None, None, None, 0);
    conn.send_message(op::SET_IDENTITY, &ident).expect("100");
    drain(&mut conn);

    // ---- 214 -> 215, and the rebuild ------------------------------------
    let req = messages::build_get_chat_list();
    conn.send_message(GET_CHAT_LIST, &req).expect("214");
    let frames = drain(&mut conn);
    let raw = first(&frames, CHAT_LIST).cloned().unwrap_or_default();
    let list = messages::parse_chat_list(&raw);
    println!(
        "214 -> 215: {} bytes, {} records, desync={:?}",
        raw.len(),
        list.chats.len(),
        list.desync
    );
    for c in &list.chats {
        println!(
            "    #{:<10} flags={:#06x} members={:<3} {:?}",
            c.chat_id, c.flags, c.members, c.name
        );
    }
    let rebuilt = messages::build_chat_list(&list.chats);
    println!(
        "    rebuild through build_chat_list: {}",
        if rebuilt == raw {
            "BYTE-IDENTICAL".to_string()
        } else {
            format!(
                "DIFFERS\n      vendor {}\n      ours   {}",
                hex(&raw),
                hex(&rebuilt)
            )
        }
    );

    // ---- 217, with three masks the server must keep ----------------------
    let mut want = ChatInfo {
        name: "OracleRoom".into(),
        description: "made by kdx-net".into(),
        join_mask: 0xffff_ffff,
        send_mask: 0xdfff_ffff,  // every class but 2
        topic_mask: 0x8000_0000, // class 0 only
        ..ChatInfo::default()
    };
    let body = messages::build_chat_info(&want);
    conn.send_message(CREATE_CHAT, &body).expect("217");
    let frames = drain(&mut conn);
    println!(
        "\n217 create ({} bytes): reply {}   pushes {:?}",
        body.len(),
        ack(&frames),
        frames
            .iter()
            .map(|(t, _)| *t)
            .filter(|t| *t != op::ERROR)
            .collect::<Vec<_>>()
    );

    // Which id did it get? Only a fresh 214 can say - 217 pushes no 215.
    let before: Vec<u32> = list.chats.iter().map(|c| c.chat_id).collect();
    conn.send_message(GET_CHAT_LIST, &req).expect("214");
    let frames = drain(&mut conn);
    let after = messages::parse_chat_list(
        first(&frames, CHAT_LIST)
            .cloned()
            .unwrap_or_default()
            .as_slice(),
    );
    let Some(made) = after
        .chats
        .iter()
        .find(|c| !before.contains(&c.chat_id))
        .cloned()
    else {
        println!("!! the room did not appear in the next 215; stopping");
        return;
    };
    println!("    the room is #{} {:?}", made.chat_id, made.name);

    // ---- 218 -> 219: does the record come back the way we wrote it? ------
    conn.send_message(GET_CHAT, &messages::build_get_chat(made.chat_id))
        .expect("218");
    let frames = drain(&mut conn);
    match first(&frames, CHAT_INFO)
        .and_then(|p| messages::parse_chat_info(p).map(|i| (p.clone(), i)))
    {
        Some((raw219, got)) => {
            want.chat_id = made.chat_id;
            println!("\n218 -> 219 ({} bytes)", raw219.len());
            println!(
                "    masks  +14={:08x} +18={:08x} +1c={:08x}",
                got.join_mask, got.send_mask, got.topic_mask
            );
            println!(
                "    flags={:#06x} name={:?} desc={:?}",
                got.flags, got.name, got.description
            );
            let same = got.join_mask == want.join_mask
                && got.send_mask == want.send_mask
                && got.topic_mask == want.topic_mask
                && got.name == want.name
                && got.description == want.description;
            println!(
                "    the three masks and both strings survived 217: {}",
                if same { "YES" } else { "NO" }
            );
            let ours = messages::build_chat_info(&got);
            println!(
                "    rebuild through build_chat_info: {}",
                if ours == raw219 {
                    "BYTE-IDENTICAL".to_string()
                } else {
                    format!(
                        "DIFFERS\n      vendor {}\n      ours   {}",
                        hex(&raw219),
                        hex(&ours)
                    )
                }
            );
        }
        None => println!("\n218 -> 219: NO 219, reply {}", ack(&frames)),
    }

    // ---- 202 -> 203 ------------------------------------------------------
    conn.send_message(op::JOIN_CHAT, &messages::build_join_chat(made.chat_id))
        .expect("202");
    let frames = drain(&mut conn);
    match first(&frames, op::CHAT_WINDOW_INFO).and_then(|p| messages::parse_chat_window_info(p)) {
        Some(w) => println!(
            "\n202 -> 203: name={:?} members={} flags={:#06x}",
            w.name,
            w.members.len(),
            w.flags
        ),
        None => println!("\n202 -> 203: NOT PARSED, reply {}", ack(&frames)),
    }

    // ---- 209 -> a pushed 210, and no reply -------------------------------
    let t = messages::build_set_chat_topic(made.chat_id, "the oracle was here");
    conn.send_message(SET_CHAT_TOPIC, &t).expect("209");
    let frames = drain(&mut conn);
    match first(&frames, CHAT_TOPIC)
        .and_then(|p| messages::parse_chat_topic(p).map(|x| (p.clone(), x)))
    {
        Some((raw210, topic)) => println!(
            "\n209 ({} bytes) -> pushed 210 ({} bytes): topic={:?} by={:?} chat=#{}\n    \
             a type-1 as well? {}",
            t.len(),
            raw210.len(),
            topic.topic,
            topic.nickname,
            topic.chat_id,
            if frames.iter().any(|(k, _)| *k == op::ERROR) {
                "YES"
            } else {
                "no - a push and nothing else"
            }
        ),
        None => println!("\n209 -> 210: NO 210, reply {}", ack(&frames)),
    }

    // ---- 207 -> 208 ------------------------------------------------------
    conn.send_message(
        op::SEND_CHAT_TEXT,
        &messages::build_chat_text(made.chat_id, "hello"),
    )
    .expect("207");
    let frames = drain(&mut conn);
    println!(
        "\n207: 208 back? {}   reply {}",
        if first(&frames, op::RECV_CHAT_TEXT).is_some() {
            "yes"
        } else {
            "no"
        },
        ack(&frames)
    );

    // ---- 220: change the flags and the masks, then read them back --------
    let mut edit = want.clone();
    edit.flags = messages::CHAT_FLAG_VOICE as u16;
    edit.topic_mask = 0xffff_ffff;
    edit.name = "OracleRoom2".into();
    conn.send_message(SET_CHAT, &messages::build_set_chat(&edit))
        .expect("220");
    let frames = drain(&mut conn);
    let reply = ack(&frames);
    conn.send_message(GET_CHAT, &messages::build_get_chat(made.chat_id))
        .expect("218");
    let frames = drain(&mut conn);
    match first(&frames, CHAT_INFO).and_then(|p| messages::parse_chat_info(p)) {
        Some(got) => println!(
            "\n220 (reply {reply}) then 218: name={:?} flags={:#06x} +1c={:08x}  \
             -- took the edit: {}",
            got.name,
            got.flags,
            got.topic_mask,
            got.name == edit.name && got.flags == edit.flags && got.topic_mask == edit.topic_mask
        ),
        None => println!("\n220 then 218: no 219"),
    }

    // ---- 204, then 201 ---------------------------------------------------
    conn.send_message(op::LEAVE_CHAT, &messages::build_leave_chat(made.chat_id))
        .expect("204");
    drain(&mut conn);
    conn.send_message(DELETE_CHAT, &messages::build_delete_chat(made.chat_id))
        .expect("201");
    let frames = drain(&mut conn);
    println!(
        "\n201 delete: reply {}   221 to the deleter? {}",
        ack(&frames),
        match first(&frames, CHAT_DELETED).and_then(|p| messages::parse_chat_deleted(p)) {
            Some(id) => format!("yes, #{id}"),
            None => "no".into(),
        }
    );

    // ---- 201 on the stock Public Chat ------------------------------------
    conn.send_message(
        DELETE_CHAT,
        &messages::build_delete_chat(messages::PUBLIC_CHAT),
    )
    .expect("201 public");
    println!(
        "201 on the stock Public Chat: reply {}",
        ack(&drain(&mut conn))
    );

    // ---- and the list is short again -------------------------------------
    conn.send_message(GET_CHAT_LIST, &req).expect("214");
    let frames = drain(&mut conn);
    let end = messages::parse_chat_list(
        first(&frames, CHAT_LIST)
            .cloned()
            .unwrap_or_default()
            .as_slice(),
    );
    let names: BTreeMap<u32, String> = end
        .chats
        .iter()
        .map(|c| (c.chat_id, c.name.clone()))
        .collect();
    println!(
        "\nfinal 215: {} rooms {:?} desync={:?}",
        end.chats.len(),
        names.values().collect::<Vec<_>>(),
        end.desync
    );
}
