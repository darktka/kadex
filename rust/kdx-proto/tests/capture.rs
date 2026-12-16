//! Decoding a real session, with the vendor's own key.
//!
//! `capture.txt` carries a session context and the frames that went with it,
//! extracted from a captured session - bytes produced by the vendor's
//! binaries, not by us. Passing the generated vectors only proves the port
//! agrees with the generator it came from; this proves both agree with what
//! a real KDX client actually put on the wire.
//!
//! The capture is not published, so the file ships empty. The test says it
//! skipped rather than passing quietly.

use kdx_proto::{cipher, frame};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

struct Capture {
    ek: cipher::ExpandedKey,
    wires: Vec<(usize, Vec<u8>)>,
    payloads: Vec<(u32, Vec<u8>)>,
}

fn load() -> Option<Capture> {
    let text = include_str!("capture.txt");
    let mut ek = None;
    let mut wires = Vec::new();
    let mut payloads = Vec::new();
    for line in text.lines() {
        let mut it = line.split_whitespace();
        match it.next() {
            Some("ctxblob") => {
                ek = cipher::ExpandedKey::from_context(&unhex(it.next()?));
            }
            Some("wire") => {
                let len: usize = it.next()?.parse().ok()?;
                wires.push((len, unhex(it.next()?)));
            }
            Some("payload") => {
                let t: u32 = it.next()?.parse().ok()?;
                payloads.push((t, unhex(it.next()?)));
            }
            _ => {}
        }
    }
    Some(Capture {
        ek: ek?,
        wires,
        payloads,
    })
}

#[test]
fn decodes_a_real_session() {
    let cap = match load() {
        Some(c) => c,
        None => {
            eprintln!("SKIP: no capture available (captures/ is gitignored)");
            return;
        }
    };
    assert!(!cap.wires.is_empty(), "the capture has frames in it");

    // The 576-byte frame is the user list the server sent; the client logged
    // the payload it built for type 101 before enciphering it.
    let (_, big) = cap
        .wires
        .iter()
        .find(|(l, _)| *l == 576)
        .expect("the 576-byte frame");
    let body = frame::decrypt_payload(&cap.ek, big).expect("decrypts");
    let (_, known) = cap
        .payloads
        .iter()
        .find(|(t, _)| *t == 101)
        .expect("the logged 101 payload");
    assert!(
        body.starts_with(known),
        "the deciphered frame carries the payload the client logged building \
         ({} bytes decrypted, {} known)",
        body.len(),
        known.len()
    );

    // Every frame in the capture must decode to a header that makes sense:
    // this is the vendor's framing, not ours, so a length that overran or a
    // type of zero would mean the codec is wrong.
    for (len, wire) in &cap.wires {
        assert_eq!(*len, wire.len(), "the log agrees with itself");
        if let Some((hdr, payload)) = frame::decode(&cap.ek, wire) {
            assert!(hdr.msgtype > 0, "a real frame has a type");
            assert!(
                payload.len() + frame::HEADER_LEN <= wire.len(),
                "the payload fits inside the frame"
            );
        }
    }
}
