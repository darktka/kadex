//! The port checked against the Python it came from, byte for byte.
//!
//! `vectors.txt` is produced by `rust/gen_vectors.py` from `impl/kdx/`, which
//! is itself checked against the vendor binaries in both directions - our
//! client drives their server, their client drives our server. So agreeing
//! with it is not agreeing with ourselves.
//!
//! Every line is `kind` then hex fields, which keeps the parser here to a
//! `split_whitespace` and leaves the file readable by anything.

use kdx_proto::{cipher, frame, header, keyderive, keysched, sha1};

/// Hex to bytes; "-" is how the generator writes an empty byte string, since
/// an empty field cannot survive `split_whitespace`.
fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{:02x}", x)).collect()
}

fn vectors() -> Vec<Vec<String>> {
    let text = include_str!("vectors.txt");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().map(str::to_string).collect())
        .collect()
}

fn field(rec: &[String], i: usize) -> String {
    rec.get(i).cloned().unwrap_or_default()
}

#[test]
fn every_vector_is_covered() {
    let mut seen = std::collections::BTreeMap::new();
    for rec in vectors() {
        *seen.entry(rec[0].clone()).or_insert(0usize) += 1;
    }
    // If the generator grows a kind that nothing here checks, say so rather
    // than passing quietly on the ones we happen to know about.
    let known = [
        "sha1", "fnv1", "master", "ctx", "state", "rk", "header", "lcg",
        "block", "frame",
    ];
    for kind in seen.keys() {
        assert!(known.contains(&kind.as_str()), "no test for vectors of kind {kind}");
    }
    for kind in known {
        assert!(seen.contains_key(kind), "no vectors of kind {kind} in the file");
    }
}

#[test]
fn sha1_matches() {
    for rec in vectors().iter().filter(|r| r[0] == "sha1") {
        let (input, want) = (unhex(&field(rec, 1)), field(rec, 2));
        assert_eq!(hex(&sha1::sha1(&input)), want, "sha1 of {} bytes", input.len());
    }
}

#[test]
fn fnv1_matches() {
    for rec in vectors().iter().filter(|r| r[0] == "fnv1") {
        let (input, want) = (unhex(&field(rec, 1)), field(rec, 2));
        assert_eq!(keyderive::fnv1(&input).to_string(), want, "fnv1 of {input:?}");
    }
}

#[test]
fn master_keys_match() {
    for rec in vectors().iter().filter(|r| r[0] == "master") {
        let (pw, want) = (field(rec, 1), field(rec, 2));
        assert_eq!(hex(&keyderive::master_key(&unhex(&pw))), want, "password {pw:?}");
    }
}

#[test]
fn key_schedule_matches() {
    for rec in vectors().iter().filter(|r| r[0] == "ctx") {
        let master = unhex(&field(rec, 1));
        let ctx = keysched::expand(&master).to_context();
        assert_eq!(hex(&sha1::sha1(&ctx)), field(rec, 2), "context for {}", field(rec, 1));
    }
    for rec in vectors().iter().filter(|r| r[0] == "state") {
        let master = unhex(&field(rec, 1));
        assert_eq!(hex(&keysched::key_state(&master)), field(rec, 2), "phase 1");
    }
    for rec in vectors().iter().filter(|r| r[0] == "rk") {
        let master = unhex(&field(rec, 1));
        let words = keysched::round_keys(&master);
        let mut got = Vec::new();
        for w in words {
            got.extend_from_slice(&w.to_le_bytes());
        }
        assert_eq!(hex(&got), field(rec, 2), "phase 3");
    }
}

#[test]
fn header_obfuscation_matches_and_round_trips() {
    for rec in vectors().iter().filter(|r| r[0] == "header") {
        let plain: [u8; 16] = unhex(&field(rec, 1)).try_into().expect("16 bytes");
        let wire = header::encode(&plain);
        assert_eq!(hex(&wire), field(rec, 2), "header encode");
        assert_eq!(header::decode(&wire), plain, "header decode undoes encode");
    }
}

#[test]
fn padding_matches() {
    for rec in vectors().iter().filter(|r| r[0] == "lcg") {
        let f0: u32 = field(rec, 1).parse().unwrap();
        let n: usize = field(rec, 2).parse().unwrap();
        assert_eq!(hex(&frame::lcg_pad(f0, n)), field(rec, 3), "lcg {f0} {n}");
    }
}

#[test]
fn blocks_match_and_round_trip() {
    for rec in vectors().iter().filter(|r| r[0] == "block") {
        let ek = keysched::expand(&unhex(&field(rec, 1)));
        let pt = unhex(&field(rec, 2));
        let ct = cipher::encrypt_block(&ek, &pt);
        assert_eq!(hex(&ct), field(rec, 3), "encrypt {}", field(rec, 2));
        assert_eq!(hex(&cipher::decrypt_block(&ek, &ct)), field(rec, 2), "decrypt");
    }
}

#[test]
fn whole_frames_match_and_round_trip() {
    for rec in vectors().iter().filter(|r| r[0] == "frame") {
        let ek = keysched::expand(&unhex(&field(rec, 1)));
        let msgtype: u32 = field(rec, 2).parse().unwrap();
        let field0: u32 = field(rec, 3).parse().unwrap();
        let counter: u16 = field(rec, 4).parse().unwrap();
        let payload = unhex(&field(rec, 5));
        let want = field(rec, 6);
        let wire = frame::encode(&ek, msgtype, &payload, field0, counter);
        assert_eq!(hex(&wire), want, "frame {msgtype} encode");

        let (hdr, body) = frame::decode(&ek, &wire).expect("decodes");
        assert_eq!(hdr.msgtype, msgtype);
        assert_eq!(hdr.field0, field0);
        assert_eq!(hdr.counter, counter);
        assert_eq!(hdr.length as usize, payload.len());
        assert_eq!(body, payload, "payload survives the round trip");
    }
}

#[test]
fn refuses_what_it_cannot_trust() {
    let ek = keysched::expand(&keyderive::master_key(b"x"));
    assert!(cipher::ecb_encrypt(&ek, &[0u8; 17]).is_none(), "not a block multiple");
    assert!(cipher::ecb_decrypt(&ek, &[0u8; 3]).is_none());
    assert!(frame::decode(&ek, &[0u8; 8]).is_none(), "shorter than a header");
    // A frame whose header claims more payload than it carries must not be
    // believed: that length is attacker-controlled.
    let mut wire = frame::encode(&ek, 101, b"short", 0, 0);
    let plain = cipher::ecb_decrypt(&ek, &wire).unwrap();
    let mut head: [u8; 16] = plain[..16].try_into().unwrap();
    head = header::decode(&head);
    let mut hdr = frame::Header::from_bytes(&head);
    hdr.length = 9999;
    let mut forged = header::encode(&hdr.to_bytes()).to_vec();
    forged.extend_from_slice(&plain[16..]);
    wire = cipher::ecb_encrypt(&ek, &forged).unwrap();
    assert!(frame::decode(&ek, &wire).is_none(), "an overlong length is refused");
}
