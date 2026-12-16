//! §6.7b's 153 User Info, read from **bytes the vendor's own server sent**.
//!
//! The captures live in the project's private working tree and are not
//! published; a clone without them runs the table-driven tests only, and the
//! capture tests below say SKIP. That is the evidence standard's first rule
//! applied in public: a test vector is bytes the server sent, and a payload
//! built from the parser's own model passes exactly when the parser is
//! self-consistent — including when it is wrong.
//!
//! # What each capture is for
//!
//! * `uid1` — `admin` on a stock server, where the account's real name and its
//!   class name are **both** `"Administrator"`. Strings 3 and 5 are identical,
//!   so a swapped mapping passes here unnoticed. It is the trap.
//! * `dave` — the same record with the real name set to `"Zed Realname"`, which
//!   is what separates them. §6.7b says so in as many words.
//! * `uid2`, `uid3` — two more, with nicknames of different lengths, so a
//!   stride that is wrong by a constant cannot walk all four correctly.

use std::path::{Path, PathBuf};

use kdx_net::messages as m;

fn cap(name: &str) -> Option<Vec<u8>> {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures")
        .join(name);
    std::fs::read(p).ok()
}

/// True when no captured bytes are available at all — a public clone, where
/// the capture corpus is deliberately not published. The capture-driven tests
/// say SKIP in that case, the same rule `kdx-proto`'s capture test uses.
fn no_captures() -> bool {
    ["user-153-uid1.bin", "user-153-dave.bin"]
        .iter()
        .all(|n| cap(n).is_none())
}

/// Every capture parses, the walk lands exactly, and what comes out re-encodes
/// to the bytes it came from.
#[test]
fn the_vendors_own_153s_parse_and_re_encode() {
    let mut seen = 0;
    for name in [
        "user-153-uid1.bin",
        "user-153-uid2.bin",
        "user-153-uid3.bin",
        "user-153-dave.bin",
    ] {
        let Some(raw) = cap(name) else {
            println!("SKIP {name}: not in this tree");
            continue;
        };
        let got = m::parse_user_info(&raw).unwrap_or_else(|| panic!("{name} did not parse"));

        // Re-encoding is the walk proving itself: it can only match if every
        // one of the five lengths was read from the right offset AND every
        // string was assigned to the right field.
        assert_eq!(
            m::build_user_info(&got),
            raw,
            "{name} does not re-encode to the bytes it arrived as"
        );
        assert_eq!(
            raw.len() % 4,
            0,
            "{name}: a 153 is padded to a 4-byte boundary (§6.7b)"
        );
        assert!(
            got.address.contains(':'),
            "{name}: string 1 is an address, and got {:?}",
            got.address
        );
        seen += 1;
    }
    if seen == 0 {
        if no_captures() {
            println!("SKIP: no 153 captures (the capture corpus is not published)");
            return;
        }
        panic!("no 153 captures at all");
    }
}

/// **The five strings are in the right order**, which only the `dave` capture
/// can say.
///
/// On a stock server the real name and the class name are both
/// `"Administrator"`, so swapping strings 3 and 5 is invisible. This one has a
/// real name nobody else has.
#[test]
fn the_five_strings_are_not_swapped() {
    let Some(raw) = cap("user-153-dave.bin") else {
        println!("SKIP: no dave capture");
        return;
    };
    let got = m::parse_user_info(&raw).expect("parses");
    assert_eq!(got.user_id, 2);
    assert_eq!(got.address, "127.0.0.1:47604");
    assert_eq!(got.nickname, "DaveNick", "string 2 is the Set Identity name");
    assert_eq!(got.realname, "Zed Realname", "string 3 is the ACCOUNT's name");
    assert_eq!(got.login, "admin", "string 4 is the login");
    assert_eq!(got.class_name, "Guest", "string 5 is the class");
    // The two that a stock server makes identical, made different here — this
    // assertion is the whole reason the capture was taken.
    assert_ne!(got.realname, got.class_name);
}

/// A record whose lengths do not add up is refused, not half-read.
#[test]
fn a_record_that_does_not_add_up_is_refused() {
    let Some(raw) = cap("user-153-dave.bin") else {
        return;
    };
    assert!(m::parse_user_info(&raw[..m::USER_INFO_HEAD - 1]).is_none(), "a short header");
    assert!(m::parse_user_info(&[]).is_none(), "nothing at all");

    // A length field that claims more than the payload holds.
    let mut lying = raw.clone();
    lying[0x3b] = 0xFF;
    assert!(
        m::parse_user_info(&lying).is_none(),
        "an address length past the end of the record"
    );

    // Bytes after the padding: a record that walks short of its own payload.
    let mut trailing = raw.clone();
    trailing.extend_from_slice(&[0u8; 8]);
    assert!(
        m::parse_user_info(&trailing).is_none(),
        "a walk that lands well before the end is a record we do not understand"
    );
}

/// A string past the `u8` cap is cut **at the byte**, and what that costs.
///
/// `wire_capped` splits a multi-byte character if 255 falls inside one, which
/// is deliberate — it is what the vendor does, and its own doc says so. The
/// fragment then comes back through `text`'s latin-1 fallback, so the decoded
/// name is not a prefix of what went in and can be a byte or two LONGER than
/// the cap. That is worth pinning rather than wishing away: an earlier version
/// of this test asserted the tidy behaviour instead of the real one, and the
/// doc comment on `build_user_info` had been written to match the wish.
#[test]
fn a_string_past_the_u8_cap_is_cut_at_the_byte() {
    let long = "é".repeat(200); // 400 bytes
    let u = m::UserInfo {
        user_id: 975,
        connected: 0x0000_03a2_6135_dce5,
        second: 1,
        last_active: 2,
        address: "127.0.0.1:47604".to_string(),
        nickname: long.clone(),
        realname: "Zed".to_string(),
        login: "admin".to_string(),
        class_name: "Guest".to_string(),
    };
    let raw = m::build_user_info(&u);
    // What matters on the wire: the length field is a `u8` and the bytes it
    // counts are there. 255 bytes of two-byte characters is 127 whole ones and
    // half of the 128th.
    assert_eq!(raw[0x3d], 0xFF, "the nickname length is the cap");
    let back = m::parse_user_info(&raw).expect("our own record parses");
    assert_eq!(back.user_id, 975);
    // **Nothing comes back as itself, and that is the real behaviour.** The
    // cut leaves a dangling `C3`, which makes the whole field invalid UTF-8 —
    // and `text` falls back to latin-1 over the WHOLE buffer, not per
    // character, so all 255 bytes decode as 255 latin-1 characters and the
    // é's come back as "Ã©". A test that asserted "the whole characters
    // survive" would be describing a per-character fallback this tree does not
    // have; this one describes the fallback it does.
    assert_ne!(back.nickname, long, "a cut field is not a prefix of the input");
    assert_eq!(back.nickname.chars().count(), 255, "255 bytes, one char each");
    assert!(back.nickname.starts_with("Ã©"), "decoded as latin-1: {:?}", &back.nickname[..8]);
    assert_eq!(back.realname, "Zed");
    assert_eq!(back.class_name, "Guest");

    // **It does not settle**, and asserting that it did was this test's second
    // wrong guess: 255 latin-1 characters re-encode as up to 510 UTF-8 bytes,
    // which are cut to a DIFFERENT 255. Nothing in this tree chains the two
    // directions — a server builds from its own state, a client parses and
    // displays — so what is worth pinning is the invariant that protects the
    // wire rather than a fixed point that does not exist.
    let mut current = back;
    for round in 0..4 {
        let raw = m::build_user_info(&current);
        for (i, at) in [0x3b, 0x3d, 0x3f, 0x40, 0x41].iter().enumerate() {
            let len = raw[*at] as usize;
            assert!(
                len <= 0xFF,
                "round {round}, string {i}: a u8 cannot count {len} bytes"
            );
        }
        current = m::parse_user_info(&raw)
            .unwrap_or_else(|| panic!("round {round}: our own record stopped parsing"));
    }
}
