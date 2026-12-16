//! Logging in to a real Haxial KDX server.
//!
//! Every other test in this workspace checks the port against something we
//! wrote: the generated vectors check it against the Python, and
//! `kdx-proto/tests/capture.txt` checks it against bytes a vendor binary once
//! produced. Both are recordings. This one is the live thing — the 2004
//! `KDXServer.lexe` on the other end of a socket, deciding for itself whether
//! what we sent is a KDX login.
//!
//! It is `#[ignore]`d because it needs that server. From the **repository
//! root**, start one:
//!
//! ```text
//! docker run --rm -d -p 10700:10700 \
//!     -v "$PWD:/mnt/src" --name kdx-vendor kdx-ui:latest \
//!     (see the harness note below)
//! ```
//!
//! Give it about twenty seconds — `docker logs kdx-vendor` says `[*] server up`
//! when it is ready — and then, from `rust/`:
//!
//! ```text
//! cargo test -p kdx-net --test live -- --ignored --nocapture
//! ```
//!
//! The harness that creates the `admin` account with the password below is
//! part of the project's private working tree; start the vendor server however
//! you have it, or make the account yourself. Stop it again
//! with `docker rm -f kdx-vendor`.
//!
//! Like `kdx-proto`'s capture test, this says `SKIP` and returns when there is
//! nothing to talk to rather than failing: a missing server is a missing
//! fixture, not a broken port.
//!
//! **It is read-only.** It logs in, names itself, reads what the server pushes
//! and hangs up. It posts no news, sends no chat, creates no account and
//! changes no setting, so a server can be reused across runs.

use std::collections::BTreeMap;
use std::io::ErrorKind;
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};

use kdx_net::conn::{Conn, ConnError};
use kdx_net::messages::{self, op};
use kdx_proto::sha1::sha1;

/// Where the vendor server is expected to be listening.
const HOST: &str = "127.0.0.1";
const PORT: u16 = 10700;

/// The account the vendor server was set up with.
const LOGIN: &str = "admin";
/// Bytes, not text: the master key is `SHA1` of exactly these (§4.4). ASCII, so
/// the latin-1 question [`kdx_net::conn::latin1`] exists for does not arise.
const PASSWORD: &[u8] = b"adminpass";

/// What we call ourselves in the 100 Set Identity, and what has to come back in
/// the user list. Distinctive on purpose — finding *some* name in the roster
/// would prove nothing, since the server puts a record there for us the moment
/// we connect.
const NICK: &str = "kdx-net live test";

/// Long enough to tell a slow container from a dead port, short enough that a
/// developer with no server waits a moment rather than a minute.
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Per read, and the loop below stops as soon as it has what it needs, so this
/// is only ever paid once — on the last read, when the server has run out of
/// things to push.
const READ_TIMEOUT: Duration = Duration::from_secs(5);

/// The whole conversation. A server that answers but never sends 105 must fail
/// the test rather than hang it.
const BUDGET: Duration = Duration::from_secs(30);

/// Is anything listening? A bare TCP connect, opened and dropped, the same
/// check the runbook makes with `socket.create_connection`.
fn listening() -> bool {
    match (HOST, PORT).to_socket_addrs() {
        // The probe socket is closed again at the end of this expression: the
        // server sees a bare connect with no handshake, which it tolerates.
        Ok(addrs) => addrs
            .into_iter()
            .any(|a| TcpStream::connect_timeout(&a, PROBE_TIMEOUT).is_ok()),
        Err(_) => false,
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Name a frame the way the vendor's own catalog does, for the transcript this
/// prints under `--nocapture`. Type 1 is deliberately absent from that catalog
/// (§7.10), hence the fallback.
fn label(msgtype: u32) -> String {
    match messages::type_name(msgtype) {
        Some(name) => format!("{msgtype} {name}"),
        None if msgtype == op::ERROR => format!("{msgtype} Error/Ack"),
        None => format!("{msgtype} (unassigned)"),
    }
}

#[test]
#[ignore = "needs the vendor KDX server on 127.0.0.1:10700; see the file's docs"]
fn logs_in_to_the_vendor_server() {
    if !listening() {
        eprintln!(
            "SKIP: nothing listening on {HOST}:{PORT} - start the vendor server first, \
             see the instructions at the top of this file"
        );
        return;
    }

    // --- §4, the handshake -------------------------------------------------
    //
    // Four messages, and everything below the protocol has to be right for all
    // four: the challenge is enciphered under `SHA1(password)` run through the
    // key schedule (§4.4, §5.3), our token quotes twenty bytes of `story.bin`
    // from the position the server names (§4.1a), and the opener's field
    // layout is measured by the server, not by us. A single wrong byte in any
    // of that ends here as `Refused { subtype: 0x01 }` - the blanket refusal,
    // which names no cause. Getting past it is the first thing this test
    // proves, and it is not a small one.
    let started = Instant::now();
    let mut conn = match Conn::connect_login(HOST, PORT, LOGIN, PASSWORD) {
        Ok(c) => c,
        Err(e) => panic!(
            "the login handshake failed against the real server: {e}\n\
             this is a port bug, not a test bug - compare against the Python with \
             `impl/kdx/client.py` before changing anything here"
        ),
    };
    // The sequence number is printed rather than asserted on. Its base is drawn
    // at random per connection and the opener and token took the first two
    // values (§3.3), so there is no value to check it against - but seeing it
    // differ from run to run is how you tell a real session from a replay, and
    // whether the counter carried over correctly is settled below by the server
    // accepting the frames it seeds.
    println!(
        "[*] handshake accepted as {LOGIN:?} in {:?}; sequence now {}",
        started.elapsed(),
        conn.seq()
    );

    conn.set_read_timeout(Some(READ_TIMEOUT))
        .expect("a read timeout on a live socket");

    // --- 100 Set Identity --------------------------------------------------
    //
    // Not optional, and not politeness: §7.1 is CONFIRMED that a real server
    // sends Server Info (105) only *after* the client sends 100. A client that
    // logs in and waits gets 101 and nothing else, never learns its transfer
    // key and can never download. So the frame that provokes the reply is also
    // the first frame we encipher under the session key - if the framing or
    // the padding LCG (§3.2) were wrong, the server would drop the connection
    // here rather than answer.
    let ident = messages::build_set_identity(NICK, None, None, None, 0);
    conn.send_message(op::SET_IDENTITY, &ident)
        .expect("sending 100 Set Identity");
    println!("[*] -> {} ({} bytes)", label(op::SET_IDENTITY), ident.len());

    // --- what the server pushes back ---------------------------------------
    let mut info: Option<messages::ServerInfo> = None;
    let mut greeting: Option<String> = None;
    let mut transcript: Vec<String> = Vec::new();
    // Keyed by id, because the roster arrives as a list and is then amended:
    // our own record is in the 101 before our name is, and the server corrects
    // it with a 102/103 once the 100 lands.
    let mut roster: BTreeMap<u32, String> = BTreeMap::new();

    let deadline = Instant::now() + BUDGET;
    while Instant::now() < deadline {
        let (hdr, payload) = match conn.read_frame() {
            Ok(frame) => frame,
            // A timeout at a frame boundary means the server has said all it
            // means to say; the assertions below decide whether that was
            // enough. Anything else is a real failure and is reported with the
            // transcript, since "which frame did we get to" is the whole
            // diagnosis.
            Err(ConnError::Io(ref e))
                if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) =>
            {
                println!("[*] the server went quiet");
                break;
            }
            Err(e) => panic!("reading the server's pushes failed: {e}\nso far: {transcript:?}"),
        };
        transcript.push(label(hdr.msgtype));
        println!("[*] <- {} ({} bytes)", label(hdr.msgtype), payload.len());

        match hdr.msgtype {
            // Every request is acknowledged with a type 1, and 0/0 is the
            // success ack rather than an error (§7.10) - reading the
            // ever-present ack as a failure is a mistake this codebase has
            // made before. A non-zero one answering our 100 is fatal.
            op::ERROR => {
                let ack = messages::parse_error(&payload).expect("an 8-byte type 1 payload");
                assert!(
                    ack.ok(),
                    "the server rejected our Set Identity: {ack}\nso far: {transcript:?}"
                );
            }
            op::SERVER_INFO => {
                info = Some(
                    messages::parse_server_info(&payload)
                        .expect("a 105 payload the §6.2 layout can read"),
                );
            }
            op::USER_LIST => {
                let list = messages::parse_user_list(&payload);
                assert!(
                    list.desync.is_none(),
                    "the 101 record walk did not land on the end of the payload: {}\n\
                     the §6.1 stride is wrong for this server",
                    list.desync.unwrap_or_default()
                );
                assert!(!list.users.is_empty(), "a 101 lists at least ourselves");
                for u in list.users {
                    roster.insert(u.user_id, u.name);
                }
            }
            // One record each, the same shape as a 101 entry (§6.1). This is
            // where our own name arrives once the server has processed the 100.
            op::USER_JOINED | op::USER_CHANGED => {
                let (u, _) =
                    messages::parse_user_record(&payload, 0).expect("a §6.1 record in a 102/103");
                roster.insert(u.user_id, u.name);
            }
            // Not a record - an id and a constant word (§6.10).
            op::USER_DEPARTED => {
                if let Some(d) = messages::parse_user_departed(&payload) {
                    roster.remove(&d.user_id);
                }
            }
            op::SERVER_GREETING => {
                // Four zero bytes, then the text.
                greeting = payload.get(4..).map(messages::text);
            }
            _ => {}
        }

        // Stop as soon as both halves of the proof are in hand, rather than
        // sitting out a read timeout for frames the server may never send. The
        // id is narrowed with `try_from` and not with `as`: it arrived from a
        // socket, and a truncating cast here would silently look up the wrong
        // user rather than fail.
        if let Some(id) = info.as_ref().and_then(|i| u32::try_from(i.user_id).ok()) {
            if roster.get(&id).is_some_and(|n| n == NICK) {
                break;
            }
        }
    }

    // --- what a successful login actually proves ---------------------------

    let info = info.unwrap_or_else(|| {
        panic!(
            "no Server Info (105) arrived, or it did not parse.\nframes seen: {transcript:?}\n\
             §7.1: the server sends 105 only in answer to 100 Set Identity"
        )
    });

    // The transfer key is `SHA1(password)[0:16] ‖ 16 random session bytes`,
    // generated by the server per login (§7.4). The first half is the strongest
    // single assertion in this file: the server independently computed SHA-1 of
    // the same password bytes we did and put the answer on the wire, so the
    // digest, the encoding of the password and the frame we decrypted it out of
    // are all confirmed at once, by arithmetic the server did on its own.
    let digest = sha1(PASSWORD);
    assert_eq!(
        &info.transfer_key[..16],
        &digest[..16],
        "the transfer key should open with SHA1(password)[0:16] (§7.4); \
         got {} against {}",
        hex(&info.transfer_key[..16]),
        hex(&digest[..16])
    );
    // The other half is a fresh session value, not a derivation - it is
    // different every login. All we can say is that the server filled it in.
    assert!(
        info.transfer_key[16..].iter().any(|&b| b != 0),
        "the session half of the transfer key is all zeroes: {}",
        hex(&info.transfer_key[16..])
    );
    // `read_frame` snoops every 105 for exactly these two fields so that a
    // download can be opened without the caller having parsed anything (§7.4).
    // If the snoop and the parser ever disagree, one of them is reading the
    // wrong offset.
    assert_eq!(
        conn.transfer_master(),
        Some(&info.transfer_key),
        "the connection's snooped transfer key and the parsed one are the same bytes"
    );

    // Our own id, which is where a client learns it and what a transfer opener
    // has to carry (§7.4). A server hands these out from 1 per connection, so
    // zero means we read the wrong offset.
    assert!(info.user_id > 0, "the server gave us user id 0");
    assert_eq!(
        conn.user_id(),
        Some(info.user_id),
        "snoop agrees with parse"
    );
    let me = conn
        .transfer_user_id()
        .expect("our own id, narrowed to the u32 a transfer opener carries");

    // The three strings after the 0x4c-byte header. The name is the one the
    // server operator set; that it is non-empty and readable text means the
    // three `u8` lengths at +0x48 were read from the right place, because a
    // one-byte error there yields either an empty string or mojibake.
    assert!(
        !info.name.is_empty(),
        "Server Info carried no server name; the §6.2 string lengths are misread"
    );
    // The `u16be` at +0x28. Checked for being *there* rather than for a value:
    // 0x0654 is 1.620 and pinning it would fail against any other build, while
    // a zero here is the signature of reading the wrong two bytes.
    assert!(
        info.version != 0,
        "Server Info reported version 0; the +0x28 word is misread"
    );
    println!(
        "[*] server {:?} v{:#06x}, description {:?}, hostname {:?}",
        info.name, info.version, info.description, info.hostname
    );
    println!(
        "[*] we are user id {me}, transfer key {}...",
        hex(&info.transfer_key[..8])
    );
    if let Some(g) = &greeting {
        println!("[*] greeting {g:?}");
    }

    // And the round trip: a record we built, sent, and got back out of the
    // server's own roster. That closes the loop the other assertions leave
    // open - 105 proves the server read our *handshake*, this proves it read
    // and re-emitted a §6.1 record we encoded ourselves.
    let mine = roster.get(&me).unwrap_or_else(|| {
        panic!(
            "the server's roster has no record for our own id {me}.\n\
             roster: {roster:?}\nframes seen: {transcript:?}"
        )
    });
    assert_eq!(
        mine, NICK,
        "the name we set with 100 should come back in the roster.\n\
         roster: {roster:?}\nframes seen: {transcript:?}"
    );
    println!("[*] roster: {roster:?}");

    // --- log out -----------------------------------------------------------
    //
    // Closing the socket is how a KDX client leaves; there is no goodbye
    // message. The server notices and pushes a 104 to everyone else. Nothing
    // this session did is persisted, so the server is exactly as it was.
    conn.shutdown().expect("closing the connection");
    println!(
        "[*] logged out; {} frames in {:?}",
        transcript.len(),
        started.elapsed()
    );
}
