//! A voice call between two clean-room endpoints (§8, §9).
//!
//! **No server.** DCC is peer to peer: one side listens, the other dials, they
//! swap SKPKs on the control link, the caller opens a *second* connection to
//! the same port keyed by the **callee's** SKPK, and 440 Hz goes down it and
//! comes back out of the codec. `impl/tests/test_dcc_voice.py` is the same test
//! in the reference implementation, and this is its port.
//!
//! # What it is really checking
//!
//! Not the codec — `tests/adpcm.rs` does that against the vendor's own captured
//! audio. These are the joints between the four things this slice added:
//!
//! * **The two kinds of link are told apart by the opener, and keyed
//!   differently.** A control link takes the guest key; a voice link takes the
//!   32 bytes of the SKPK the listener sent (§9.2). Getting that backwards
//!   produces a handshake that fails with no diagnosis, which is exactly what
//!   made an earlier extraction attempt look like a dead end.
//! * **The SKPK advertises the port we listen on.** `bind(0)` here, so the port
//!   is one the kernel chose and cannot be the one anybody hard-coded.
//! * **A responder that says nothing leaves a real peer waiting** (§8.2), so the
//!   listener opens with its SKPK and its identity; the test reads both off the
//!   wire rather than trusting that they were sent.
//! * **The negotiation is 1000 → 1001 → 1002 → 1003**, and only `(0, 0)` on the
//!   1001 starts a call.

use std::net::TcpStream;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use kdx_net::adpcm;
use kdx_net::conn::Conn;
use kdx_net::dcc::{Identity, Incoming, Listener};
use kdx_net::messages;
use kdx_net::voice::{self, op, Format};

/// Wait for the listener to report something, or say what it was waiting for.
fn next_link(rx: &Receiver<Incoming>, what: &str) -> Incoming {
    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Incoming::Failed { addr, why }) => panic!("{what}: {addr} failed — {why}"),
        Ok(other) => other,
        Err(e) => panic!("{what}: nothing arrived ({e})"),
    }
}

/// Read frames until one is `msgtype`, or give up.
fn read_until(conn: &mut Conn, msgtype: u32, what: &str) -> Vec<u8> {
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        match conn.read_frame() {
            Ok((h, payload)) if h.msgtype == msgtype => return payload,
            Ok(_) => continue,
            Err(e) => panic!("{what}: {e}"),
        }
    }
    panic!("{what}: no {msgtype} arrived");
}

fn tone(hz: f64, n: usize) -> Vec<i16> {
    (0..n)
        .map(|i| {
            let t = i as f64 / adpcm::RATE as f64;
            (12000.0 * (2.0 * std::f64::consts::PI * hz * t).sin()) as i16
        })
        .collect()
}

fn crossing_hz(pcm: &[i16]) -> f64 {
    let n = pcm.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
    n as f64 / 2.0 / (pcm.len() as f64 / adpcm::RATE as f64)
}

// =============================================================================

/// The whole call, end to end.
#[test]
fn a_call_between_two_clean_room_clients() {
    // --- Bob listens -------------------------------------------------------
    let (bob, rx) = Listener::bind(
        0,
        Identity {
            name: "Bob".to_string(),
            port: 0,
        },
    )
    .expect("bind");
    let port = bob.port();
    assert_ne!(port, 0, "the kernel should have chosen a port");

    // --- Alice dials the control link (§8.1) -------------------------------
    let mut alice = Conn::connect_dcc("127.0.0.1", port).expect("the DCC handshake");
    alice
        .send_message(op::SKPK, &voice::build_skpk(9999))
        .expect("our own SKPK");

    // Bob's side of it, with the SKPK and identity §8.2 says a responder owes
    // a peer that would otherwise sit at "Logged in. Waiting for info…".
    let Incoming::Control {
        conn: mut bob_control,
        skpk: bobs_skpk,
        ..
    } = next_link(&rx, "the control link")
    else {
        panic!("the control link arrived as something else");
    };

    // --- and reads what Bob opened with ------------------------------------
    let payload = read_until(&mut alice, op::SKPK, "Bob's SKPK");
    let bob_skpk = voice::parse_skpk(&payload).expect("48 bytes");
    assert_eq!(
        bob_skpk.port, port,
        "the SKPK must advertise the port Bob LISTENS on, which is where voice is dialled"
    );
    assert_eq!(bob_skpk.version, voice::CLIENT_VERSION);
    assert_eq!(
        &bob_skpk.key[..],
        &bobs_skpk[..32],
        "the key Alice will use is the one Bob's listener holds"
    );

    let ident = read_until(&mut alice, messages::op::SET_IDENTITY, "Bob's identity");
    assert!(
        String::from_utf8_lossy(&ident).contains("Bob"),
        "the identity should name the listener"
    );

    // Alice's own SKPK reached Bob, on the control link and not on the voice
    // one — which is the whole reason a voice link can be keyed at all.
    let payload = read_until(&mut bob_control, op::SKPK, "Alice's SKPK");
    assert_eq!(voice::parse_skpk(&payload).expect("48 bytes").port, 9999);

    // --- the voice link: a SECOND connection, keyed by Bob's SKPK (§9.2) ---
    let mut call = Conn::connect_voice("127.0.0.1", bob_skpk.port, &bob_skpk.key)
        .expect("the voice handshake");
    let Incoming::Voice {
        conn: mut bob_voice,
        ..
    } = next_link(&rx, "the voice link")
    else {
        panic!("the voice link arrived as something else");
    };

    // --- 1000 -> 1001 -> 1002 ----------------------------------------------
    call.send_message(op::START, &[]).expect("1000");
    let started = read_until(&mut bob_voice, op::START, "1000 at Bob");
    assert!(started.is_empty(), "1000 carries no payload");

    // Bob's Voice Controls window is open, so he accepts (§9.3).
    bob_voice
        .send_message(op::START_REPLY, &voice::REPLY_ACCEPT)
        .expect("1001");
    let reply = read_until(&mut call, op::START_REPLY, "1001 at Alice");
    let reply = voice::parse_start_reply(&reply).expect("four bytes");
    assert!(reply.accepted, "the call was refused: {:?}", reply.code);

    let fmt = Format::default();
    call.send_message(op::SET_FORMAT, &voice::build_format(&fmt))
        .expect("1002");
    let got = read_until(&mut bob_voice, op::SET_FORMAT, "1002 at Bob");
    assert_eq!(voice::parse_format(&got).expect("24 bytes"), fmt);

    // --- 1003, and the tone comes back out ---------------------------------
    let sent = tone(440.0, fmt.frame_samples() * 2);
    for chunk in sent.chunks(fmt.frame_samples()) {
        call.send_message(op::DATA, &adpcm::encode_frame(chunk))
            .expect("1003");
    }

    let mut heard: Vec<i16> = Vec::new();
    let mut frames = 0;
    while frames < 2 {
        let payload = read_until(&mut bob_voice, op::DATA, "1003 at Bob");
        assert_eq!(
            payload.len(),
            fmt.frame_bytes(),
            "a frame should be what 1002 announced"
        );
        heard.extend(adpcm::decode_frame(&payload));
        frames += 1;
    }

    let hz = crossing_hz(&heard);
    assert!(
        (420.0..=460.0).contains(&hz),
        "{hz:.0} Hz came back, not 440"
    );
    // Past each frame's onset, where the decoder is climbing from a zeroed
    // predictor at maximum steps — which is the design, not a fault (§9.3).
    let mut err = 0i32;
    for (i, frame) in heard.chunks(fmt.frame_samples()).enumerate() {
        for (j, s) in frame.iter().enumerate().skip(48) {
            let want = sent[i * fmt.frame_samples() + j];
            err = err.max((*s as i32 - want as i32).abs());
        }
    }
    assert!(err < 800, "peak error {err}/12000 is too high for 4-bit ADPCM");
}

/// A voice link keyed with the **wrong** SKPK does not come up.
///
/// This is the negative that gives the test above its meaning: two clean-room
/// peers agreeing with each other proves nothing if any key would have done.
/// §9.2 records the same mistake from the other side — decoding the capture
/// with the *initiator's* SKPK yields nothing, "which is what made an earlier
/// extraction attempt look like a dead end".
#[test]
fn a_voice_link_keyed_with_the_wrong_skpk_is_refused() {
    let (bob, rx) = Listener::bind(
        0,
        Identity {
            name: "Bob".to_string(),
            port: 0,
        },
    )
    .expect("bind");

    // Alice's own SKPK, which is emphatically not Bob's.
    let wrong = voice::build_skpk(1234);
    let dialled = Conn::connect_voice("127.0.0.1", bob.port(), &wrong[..32]);
    assert!(
        dialled.is_err(),
        "a voice link keyed with the wrong SKPK completed the handshake"
    );
    // `next_link` panics on a failure, because in every other test a failure is
    // the bug; here it is the point, so the channel is read directly.
    match rx.recv_timeout(Duration::from_secs(10)) {
        Ok(Incoming::Voice { .. }) => panic!("the listener accepted the wrong key"),
        Ok(Incoming::Control { .. }) => panic!("a voice opener was answered as a control link"),
        Ok(Incoming::Failed { why, .. }) => assert!(
            why.contains("token does not match"),
            "refused, but for the wrong reason: {why}"
        ),
        Err(e) => panic!("the listener said nothing at all about it ({e})"),
    }
}

/// A control link on the guest key comes up, and a *second* one does too —
/// a listener answers more than one peer.
#[test]
fn two_peers_can_hold_control_links_at_once() {
    let (bob, rx) = Listener::bind(
        0,
        Identity {
            name: "Bob".to_string(),
            port: 0,
        },
    )
    .expect("bind");
    let mut peers: Vec<Conn> = (0..2)
        .map(|_| Conn::connect_dcc("127.0.0.1", bob.port()).expect("a DCC link"))
        .collect();
    let mut links = Vec::new();
    for _ in 0..2 {
        match next_link(&rx, "a control link") {
            Incoming::Control { conn, skpk, .. } => links.push((conn, skpk)),
            _ => panic!("not a control link"),
        }
    }
    // One SKPK for the listener's whole life, not one per peer: a peer handed
    // one an hour ago must still be able to call.
    assert_eq!(links[0].1, links[1].1);
    assert_eq!(links[0].1, bob.skpk());
    for p in &mut peers {
        assert!(!read_until(p, op::SKPK, "an SKPK per peer").is_empty());
    }
}

/// Closing the listener stops it, and the links it already handed over survive.
#[test]
fn dropping_the_listener_stops_it_but_not_the_calls() {
    let (bob, rx) = Listener::bind(
        0,
        Identity {
            name: "Bob".to_string(),
            port: 0,
        },
    )
    .expect("bind");
    let port = bob.port();
    let mut alice = Conn::connect_dcc("127.0.0.1", port).expect("a DCC link");
    let Incoming::Control {
        conn: mut bob_side, ..
    } = next_link(&rx, "the control link")
    else {
        panic!("not a control link");
    };
    drop(bob);

    // The port is free, so nothing is listening on it any more.
    assert!(
        TcpStream::connect(("127.0.0.1", port)).is_err()
            || Conn::connect_dcc("127.0.0.1", port).is_err(),
        "the listener kept answering after it was dropped"
    );
    // And the link that was already up still carries a frame.
    alice.send_message(op::SKPK, &voice::build_skpk(1)).unwrap();
    assert_eq!(
        read_until(&mut bob_side, op::SKPK, "a frame after the listener closed").len(),
        voice::SKPK_LEN
    );
}

/// **A full mesh**: three nodes, three voice links, and audio every way.
///
/// §9 on what a KDX conference is: *"in order for everyone in the conversation
/// to hear everyone else, they must connect to everyone else"*. There is no
/// server-side mixing anywhere in this protocol, so a three-way call is three
/// links and each node holds two of them.
///
/// It is here and not in `kdx-gui` because this layer has no bookkeeping to get
/// wrong: each node dials whom it means to dial and holds the `Conn` it got
/// back, so what is being tested is the **wire** — that three simultaneous
/// voice links on three listeners each carry their own audio and do not get
/// crossed. Whether a client can tell *which* peer an arriving link belongs to
/// is a different question with a worse answer (`kdx-gui`'s
/// `two_peers_at_one_address_are_not_guessed_between`), and it is not this
/// one's.
#[test]
fn three_nodes_hold_a_full_mesh() {
    // Three listeners.
    let mut nodes = Vec::new();
    for who in ["A", "B", "C"] {
        let (l, rx) = Listener::bind(
            0,
            Identity {
                name: who.to_string(),
                port: 0,
            },
        )
        .expect("bind");
        nodes.push((who, l, rx));
    }
    let ports: Vec<u16> = nodes.iter().map(|(_, l, _)| l.port()).collect();

    // Every pair: a control link, an SKPK each way, then a voice link. Dialled
    // in one direction per pair — three edges, not six, which is what "connect
    // to everyone else" means once everybody has done it.
    // **In two phases, and that is not tidiness.** A listener's channel hands
    // links over in the order they arrived, so doing control-then-voice per
    // pair leaves node C's queue reading control, voice, control, voice — and a
    // reader that wants the second control gets the first voice. All the
    // controls, then all the voices, keeps each drain of one kind.
    const EDGES: [(usize, usize); 3] = [(0, 1), (0, 2), (1, 2)];
    let mut controls: Vec<Conn> = Vec::new();
    for (from, to) in EDGES {
        let mut control =
            Conn::connect_dcc("127.0.0.1", ports[to]).expect("the DCC handshake");
        control
            .send_message(op::SKPK, &voice::build_skpk(ports[from]))
            .expect("our SKPK");
        let Incoming::Control { .. } = next_link(&nodes[to].2, "a control link") else {
            panic!("not a control link");
        };
        controls.push(control);
    }

    let mut calls: Vec<(usize, usize, Conn)> = Vec::new();
    for (i, (from, to)) in EDGES.into_iter().enumerate() {
        let payload = read_until(&mut controls[i], op::SKPK, "the callee's SKPK");
        let skpk = voice::parse_skpk(&payload).expect("48 bytes");
        assert_eq!(skpk.port, ports[to], "{} advertised the wrong port", nodes[to].0);
        let call = Conn::connect_voice("127.0.0.1", skpk.port, &skpk.key)
            .expect("the voice handshake");
        calls.push((from, to, call));
    }

    // The callee side of each, in the order they were made.
    let mut answered: Vec<Conn> = Vec::new();
    for (_, to, _) in &calls {
        let Incoming::Voice { conn, .. } = next_link(&nodes[*to].2, "a voice link") else {
            panic!("not a voice link");
        };
        answered.push(conn);
    }
    // The control links are held for the life of the calls, as a client holds
    // them: §9.2 is explicit that the control link stays up alongside.
    assert_eq!(controls.len(), 3);
    assert_eq!(calls.len(), 3, "three edges");
    assert_eq!(answered.len(), 3);

    // Each caller starts its call; each callee accepts. Every node is now in
    // two of the three.
    for (i, (_, _, call)) in calls.iter_mut().enumerate() {
        call.send_message(op::START, &[]).expect("1000");
        let started = read_until(&mut answered[i], op::START, "1000 at the callee");
        assert!(started.is_empty());
        answered[i]
            .send_message(op::START_REPLY, &voice::REPLY_ACCEPT)
            .expect("1001");
        let reply = read_until(call, op::START_REPLY, "1001 at the caller");
        assert!(voice::parse_start_reply(&reply).expect("four bytes").accepted);
        call.send_message(op::SET_FORMAT, &voice::build_format(&Format::default()))
            .expect("1002");
        let got = read_until(&mut answered[i], op::SET_FORMAT, "1002 at the callee");
        assert_eq!(voice::parse_format(&got).expect("24 bytes"), Format::default());
    }

    // **Audio down every edge, at its own pitch**, so a crossed link shows up
    // as the wrong tone rather than as no tone at all.
    let fmt = Format::default();
    let pitches = [300.0, 600.0, 900.0];
    for (i, (_, _, call)) in calls.iter_mut().enumerate() {
        let pcm = tone(pitches[i], fmt.frame_samples());
        call.send_message(op::DATA, &adpcm::encode_frame(&pcm))
            .expect("1003");
    }
    for (i, conn) in answered.iter_mut().enumerate() {
        let payload = read_until(conn, op::DATA, "1003 at the callee");
        assert_eq!(payload.len(), fmt.frame_bytes());
        let hz = crossing_hz(&adpcm::decode_frame(&payload));
        assert!(
            (hz - pitches[i]).abs() < pitches[i] * 0.10,
            "edge {i} carried {hz:.0} Hz, not {} — the links are crossed",
            pitches[i]
        );
    }

    // And back the other way, because a voice link is two-way: the callee
    // speaks and the caller hears.
    for (i, conn) in answered.iter_mut().enumerate() {
        let pcm = tone(pitches[i], fmt.frame_samples());
        conn.send_message(op::DATA, &adpcm::encode_frame(&pcm))
            .expect("1003 back");
    }
    for (i, (_, _, call)) in calls.iter_mut().enumerate() {
        let payload = read_until(call, op::DATA, "1003 at the caller");
        let hz = crossing_hz(&adpcm::decode_frame(&payload));
        assert!(
            (hz - pitches[i]).abs() < pitches[i] * 0.10,
            "edge {i} carried {hz:.0} Hz backwards, not {}",
            pitches[i]
        );
    }
}

// ===========================================================================
// §9.1 — 222/223 Get Chat DCC Addresses, against bytes the vendor server sent
// ===========================================================================

/// A real 223 from a stock 1.620 *Voice Chat* with two other members in it.
///
/// Captured by `kdx-net/examples/dcc222_two.rs` and saved to
/// `captures/rust-dcc222/223-two-members.bin`; inlined here so the format is
/// pinned even when `captures/` is absent. Alice (the asker, id 32) is **not**
/// in it — the reply lists the others: Bob (33, dcc 10602) and Carol (34, dcc
/// 9). The trailing `cc` after Bob's string is the server's uninitialised pad
/// byte, which is exactly why this is worth a fixture: a builder that assumed
/// zero padding would still parse, but a parser that trusted the pad would not.
const VENDOR_223: &str = concat!(
    "00000021000000000000000000000f003132372e302e302e313a3130363032cc",
    "00000022000000000000000000000b003132372e302e302e313a3900",
);

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
        .collect()
}

#[test]
fn a_vendor_223_parses_into_peers() {
    use kdx_net::messages::parse_chat_dcc;
    let peers = parse_chat_dcc(&unhex(VENDOR_223));
    assert_eq!(peers.len(), 2, "two other members");
    assert_eq!(peers[0].user_id, 33);
    assert_eq!(peers[0].address, "127.0.0.1:10602");
    assert_eq!(peers[0].extra, "", "the second string is empty");
    assert_eq!(peers[0].host_port(), Some(("127.0.0.1", 10602)));
    assert_eq!(peers[1].user_id, 34);
    assert_eq!(peers[1].address, "127.0.0.1:9");
    assert_eq!(peers[1].host_port(), Some(("127.0.0.1", 9)));
}

/// What we build, a vendor server would have accepted — except the pad, which
/// we zero and it leaves as heap junk. So the round trip holds through our
/// parser, and the bytes match the vendor's everywhere but the two pad slots.
#[test]
fn build_and_parse_are_inverse_and_match_the_vendor_but_for_padding() {
    use kdx_net::messages::{build_chat_dcc, parse_chat_dcc, ChatDccPeer};
    let peers = vec![
        ChatDccPeer { user_id: 33, address: "127.0.0.1:10602".into(), extra: String::new() },
        ChatDccPeer { user_id: 34, address: "127.0.0.1:9".into(), extra: String::new() },
    ];
    let built = build_chat_dcc(&peers);
    assert_eq!(parse_chat_dcc(&built), peers, "round trip");

    let vendor = unhex(VENDOR_223);
    assert_eq!(built.len(), vendor.len(), "same length");
    // Every byte but the two pad slots (Bob's at 0x1f, Carol's record has none
    // — it ends flush). Bob's record is round4(16+15)=32, so index 31 is pad.
    for (i, (b, v)) in built.iter().zip(&vendor).enumerate() {
        if i == 31 {
            assert_eq!(*b, 0, "we zero the pad");
            assert_eq!(*v, 0xcc, "the vendor left heap junk");
        } else {
            assert_eq!(b, v, "byte {i:#x} differs");
        }
    }
}

/// The request is a bare chat id, and an empty payload is not it.
#[test]
fn a_222_request_is_the_chat_id() {
    use kdx_net::messages::build_get_chat_dcc;
    assert_eq!(build_get_chat_dcc(2), [0, 0, 0, 2]);
}

/// A truncated record ends the walk without panicking, and keeps what parsed.
#[test]
fn a_short_223_record_is_tolerated() {
    use kdx_net::messages::parse_chat_dcc;
    let mut bytes = unhex(VENDOR_223);
    bytes.truncate(bytes.len() - 4); // cut into Carol's address
    let peers = parse_chat_dcc(&bytes);
    assert_eq!(peers.len(), 1, "Bob survived, Carol's record was short");
    assert_eq!(peers[0].user_id, 33);
    // And an empty payload is no peers, not a panic.
    assert!(parse_chat_dcc(&[]).is_empty());
    assert!(parse_chat_dcc(&[0, 0, 0, 5]).is_empty());
}
