//! §6.7's `%KDXSSTG` blob, read from **bytes the vendor's own server sent**.
//!
//! # Why this one is the strictest fetch-modify-send in the protocol
//!
//! Settings are written **whole**: there is no per-field update message, so a
//! client reads a 171 and sends the entire blob back. Everything this codec does
//! not understand — greeting, allow/deny lists, trackers, history — has to
//! survive that round trip, and getting it wrong rewrites a server's
//! configuration rather than merely failing.

use std::path::{Path, PathBuf};

use kdx_net::settings as s;

fn cap(name: &str) -> Option<Vec<u8>> {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures")
        .join(name);
    std::fs::read(p).ok()
}

/// A stock server's 171 parses, and the fields §6.7 names come out.
#[test]
fn the_vendors_171_parses() {
    let Some(raw) = cap("srv-171.bin") else {
        println!("SKIP: no srv-171.bin");
        return;
    };
    assert_eq!(raw.len(), 216, "§6.7's 216-byte stock blob");
    let got = s::parse_info(&raw).expect("a %KDXSSTG blob parses");
    assert_eq!(got.name, "New Server", "the stock name");
    assert_eq!(got.description, "", "and no description");
    assert_eq!(got.port, 10700, "+0x96 is the listen port");
    assert_eq!(&got.blob, &raw, "the whole blob is carried verbatim");
}

/// **Saving unchanged settings reproduces §6.7a's five bytes and the tail.**
#[test]
fn an_unchanged_save_applies_exactly_the_documented_transform() {
    let Some(raw) = cap("srv-171.bin") else {
        return;
    };
    let got = s::parse_info(&raw).expect("parses");
    let out = s::build_set(&got).expect("builds");

    assert_eq!(out.len(), raw.len() + 4, "a 172 is four bytes longer");
    let end = raw.len() as u32;
    assert_eq!(&out[..raw.len()][0x28..0x2c], &4u32.to_be_bytes(), "+0x28 is 4");
    assert_eq!(&out[0x34..0x38], &(end + 4).to_be_bytes(), "+0x34 is strings_end + 4");
    assert_eq!(&out[0x44..0x48], &[0, 0, 0, 0], "+0x44 is zeroed");
    assert_eq!(&out[0x68..0x6c], &[0, 0, 0, 0], "+0x68 is zeroed");
    assert_eq!(&out[raw.len()..], &[0, 0, 0, 0], "and four zero bytes are appended");

    // Everything else is the blob it came from. The five documented offsets are
    // the ONLY differences, which is what "written whole" has to mean.
    let documented = [0x28usize, 0x34, 0x44, 0x68];
    for (i, (a, b)) in out[..raw.len()].iter().zip(raw.iter()).enumerate() {
        let in_field = documented.iter().any(|d| (*d..d + 4).contains(&i));
        assert!(
            in_field || a == b,
            "byte {i:#x} differs and is not one of §6.7a's five: {a:#04x} vs {b:#04x}"
        );
    }
}

/// A rename moves the strings and the length words follow.
#[test]
fn a_rename_moves_the_strings_and_the_lengths_follow() {
    let Some(raw) = cap("srv-171.bin") else {
        return;
    };
    let mut got = s::parse_info(&raw).expect("parses");
    got.name = "A Much Longer Board Name".to_string();
    got.description = "with a description".to_string();
    let out = s::build_set(&got).expect("builds");

    // The 172 carries the 4-byte tail, so the blob proper is what precedes it.
    let body = &out[..out.len() - 4];
    let back = s::parse_info(body).expect("our own 172's body parses");
    assert_eq!(back.name, "A Much Longer Board Name");
    assert_eq!(back.description, "with a description");
    assert_eq!(back.port, 10700, "the port survived the move");
    assert_eq!(
        body.len() % 4,
        0,
        "the string area is padded to 4, which is what strings_end rounds to"
    );
    // §6.7: strings_end is the blob's length, and three offsets carry it.
    let end = body.len() as u32;
    for at in [0x14usize, 0x1c, 0x24] {
        assert_eq!(
            u32::from_be_bytes(body[at..at + 4].try_into().unwrap()),
            end,
            "+{at:#x} should be strings_end"
        );
    }
    assert_eq!(
        u32::from_be_bytes(body[0x10..0x14].try_into().unwrap()),
        end - s::HEADER_SIZE,
        "+0x10 is the body size"
    );
}

/// The port is editable and lands where §6.7 puts it.
#[test]
fn the_port_is_written_at_0x96() {
    let Some(raw) = cap("srv-171.bin") else {
        return;
    };
    let mut got = s::parse_info(&raw).expect("parses");
    got.port = 10777;
    let out = s::build_set(&got).expect("builds");
    assert_eq!(&out[0x96..0x98], &10777u16.to_be_bytes());
}

/// **A blob with anything after the string area is refused**, not rewritten.
#[test]
fn a_blob_with_a_trailing_section_is_refused() {
    let Some(raw) = cap("srv-171.bin") else {
        return;
    };
    let mut got = s::parse_info(&raw).expect("parses");
    // A greeting or an address list would produce this. Rewriting the length
    // words while dropping what follows them corrupts that server's settings
    // silently, which is worse than being unable to edit it.
    got.blob.extend_from_slice(b"a greeting nobody has decoded");
    match s::build_set(&got) {
        Err(s::SetError::TrailingSection(n)) => assert_eq!(n, 29),
        other => panic!("a trailing section was not refused: {other:?}"),
    }
}

/// Anything that is not a `%KDXSSTG` blob is refused.
#[test]
fn a_non_blob_is_refused() {
    assert!(s::parse_info(&[]).is_none());
    assert!(s::parse_info(b"not the magic at all").is_none());
    if let Some(mut raw) = cap("srv-171.bin") {
        raw[0] = b'X';
        assert!(s::parse_info(&raw).is_none(), "the magic is checked");
    }
}

/// A 107 has no length prefix.
#[test]
fn a_greeting_is_four_zeros_and_then_the_text() {
    let out = s::build_greeting("welcome to the board");
    assert_eq!(&out[..4], &[0, 0, 0, 0]);
    assert_eq!(&out[4..], b"welcome to the board");
    assert_eq!(s::parse_greeting(&out), "welcome to the board");
    // An empty payload is an empty greeting and not a parse failure.
    assert_eq!(s::parse_greeting(&[]), "");
}

/// **The vendor client's own Save, reproduced byte for byte.**
///
/// `settings-rx-171.bin` is what a real server sent and
/// `settings-172-client.bin` is what the vendor's own client sent back after
/// pressing Save with nothing changed. If this builder reproduces the second
/// from the first, then every one of §6.7a's five bytes is in the right place
/// and everything else — including the greeting section this blob carries and
/// this codec does not decode — survived untouched.
///
/// This is a stronger check than every other test in this file put together:
/// the others say our transform is self-consistent, and this one says it is the
/// vendor's.
#[test]
fn our_172_is_the_vendor_clients_172() {
    let (Some(rx), Some(tx)) = (cap("settings-rx-171.bin"), cap("settings-172-client.bin")) else {
        println!("SKIP: need both settings captures");
        return;
    };
    let got = s::parse_info(&rx).expect("the 171 parses");
    match s::build_set(&got) {
        Ok(ours) => assert_eq!(
            ours, tx,
            "our 172 is not the one the vendor's client sent for the same 171"
        ),
        // A greeting blob has a section after the strings, which this builder
        // refuses on purpose. If that is what happens, say so precisely rather
        // than letting the test read as coverage it is not.
        Err(s::SetError::TrailingSection(n)) => panic!(
            "refused this 171: it carries {n} bytes after the string area, so \
             the builder cannot edit it — which is the documented refusal, but \
             it means this capture cannot check the transform"
        ),
        Err(other) => panic!("refused: {other:?}"),
    }
}
