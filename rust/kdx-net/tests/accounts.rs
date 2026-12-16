//! §7.5's account and class records, read from **bytes the vendor's own server
//! sent**. The captures live in the project's private working tree and are not
//! published; a clone without them runs the table-driven tests only, and the
//! capture tests below say SKIP.
//!
//! | file | what it settles |
//! |---|---|
//! | `acct-506-fresh.bin` | the twelve classes a fresh 1.620 server ships |
//! | `acct-503-c0/c1/c3.bin` | three class records, three different name lengths |
//! | `acct-503-renamed.bin` | the **second string** — who last changed the class |
//! | `acct-510-eve.bin`, `acct-510-zo.bin` | two account records |
//! | `acct-513-fresh/multi/after-e2.bin` | three account lists, of growing size |
//! | `acct-error-e1.bin` | a type-1 |
//!
//! # Three shapes of one subject
//!
//! A 503 record is `0x38` with the id at `+0x30` and lengths at `+0x34`/`+0x36`;
//! a 506 record is `0x30` with the name length at `+0x2c` and **no id at all**;
//! a 504 restates the lengths at `+0x34`/`+0x35`. Any two of the three look
//! close enough to substitute, and none of them may be.

use std::path::{Path, PathBuf};

use kdx_net::account as a;
use kdx_net::messages;

/// The vendor **pads records with whatever was in its buffer**, not with
/// zeros: `acct-503-c0.bin` ends `40`, `acct-510-eve.bin` ends `c3 61 bb`, and
/// `mon-143.bin` pads with `2211` and `11`. So a byte-exact comparison is not
/// the right check — it would be asserting that we reproduce an artefact.
///
/// What is asserted instead is the whole meaningful record: the same length, so
/// every offset and every pad landed where the vendor put them, and identical
/// bytes up to the end of the last string.
fn same_but_for_padding(ours: &[u8], vendor: &[u8], body: usize, what: &str) {
    assert_eq!(
        ours.len(),
        vendor.len(),
        "{what}: our record is a different length from the vendor's"
    );
    assert_eq!(
        &ours[..body],
        &vendor[..body],
        "{what}: the records differ before the padding"
    );
    assert!(
        ours[body..].iter().all(|b| *b == 0),
        "{what}: we should pad with zeros even though the vendor does not"
    );
}

fn cap(name: &str) -> Option<Vec<u8>> {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures")
        .join(name);
    std::fs::read(p).ok()
}


/// True when no captured bytes are available at all — a public clone, where
/// the capture corpus is deliberately not published. Every test that reads a
/// capture says SKIP in that case rather than failing: a missing fixture is
/// not a broken parser, the same rule `kdx-proto`'s capture test uses.
fn no_captures() -> bool {
    [
        "acct-506-fresh.bin",
        "acct-503-c0.bin",
        "acct-510-eve.bin",
        "acct-513-fresh.bin",
    ]
    .iter()
    .all(|n| cap(n).is_none())
}

/// Every captured 513 walks to the end and re-encodes.
#[test]
fn the_vendors_own_513s_walk_and_re_encode() {
    let mut seen = 0;
    for name in [
        "acct-513-fresh.bin",
        "acct-513-multi.bin",
        "acct-513-after-e2.bin",
    ] {
        let Some(raw) = cap(name) else {
            println!("SKIP {name}");
            continue;
        };
        let (count, rows) = a::parse_account_list(&raw).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(
            rows.len() as u32,
            count,
            "{name}: the walk stopped early — {} of {count}",
            rows.len()
        );
        // A list's records are padded individually, so the meaningful prefix
        // is not contiguous; the length is what says every stride was right.
        assert_eq!(
            a::build_account_list(&rows).len(),
            raw.len(),
            "{name}: our 513 is a different length for the same rows"
        );
        for r in &rows {
            assert!(!r.login.is_empty(), "{name}: an account with no login");
        }
        seen += 1;
    }
    if seen == 0 {
        if no_captures() {
            println!("SKIP: no 513 captures (the capture corpus is not published)");
            return;
        }
        panic!("no 513 captures");
    }
}

/// The 506 the vendor ships, and the id-is-the-index rule.
#[test]
fn the_vendors_506_has_twelve_classes_and_no_id_field() {
    let Some(raw) = cap("acct-506-fresh.bin") else {
        println!("SKIP");
        return;
    };
    let (count, classes) = a::parse_class_list(&raw).expect("parses");
    assert_eq!(count, 12, "a fresh server ships twelve classes");
    assert_eq!(classes.len(), 12, "and the walk found all of them");
    assert_eq!(
        a::build_class_list(&classes).len(),
        raw.len(),
        "our 506 is a different length for the same twelve classes"
    );
    assert_eq!(classes[0].name, "Administrator");
    assert_eq!(classes[1].name, "User");
    assert_eq!(classes[2].name, "Guest");
    // The id is the INDEX — the record carries none — and that is what makes
    // §7.6's newsgroup masks and §7.8's folder masks agree with it untranslated.
    for (i, c) in classes.iter().enumerate() {
        assert_eq!(c.id as usize, i, "class {i} reports id {}", c.id);
    }
    // The nine unnamed ones all carry Guest's mask (§7.5).
    for c in &classes[3..] {
        assert_eq!(
            c.perms, classes[2].perms,
            "{:?} should carry Guest's bitmap",
            c.name
        );
    }
}

/// A 503 carries the id AND a second string; a 506 record carries neither.
#[test]
fn a_503_carries_the_id_and_the_second_string() {
    let mut seen = 0;
    for (name, want_id) in [
        ("acct-503-c0.bin", Some(0u8)),
        ("acct-503-c1.bin", Some(1)),
        ("acct-503-c3.bin", Some(3)),
    ] {
        let Some(raw) = cap(name) else {
            continue;
        };
        let c = a::parse_class_info(&raw).unwrap_or_else(|| panic!("{name}"));
        if let Some(id) = want_id {
            assert_eq!(c.id, id, "{name}: the id lives at +0x30");
        }
        assert!(!c.name.is_empty(), "{name}: a class with no name");
        same_but_for_padding(
            &a::build_class_info(&c),
            &raw,
            0x38 + c.name.len() + c.changed_by.len(),
            name,
        );
        seen += 1;
    }
    if seen == 0 {
        if no_captures() {
            println!("SKIP: no 503 captures (the capture corpus is not published)");
            return;
        }
        panic!("no 503 captures");
    }

    // The renamed one is the capture that proves the second string exists at
    // all: a stock class has never been changed, so it comes back empty and a
    // parser that ignored the field would look right on every other record.
    if let Some(raw) = cap("acct-503-renamed.bin") {
        let c = a::parse_class_info(&raw).expect("parses");
        assert!(
            !c.changed_by.is_empty(),
            "the renamed class's second string is empty — the field at +0x36 is \
             being ignored, which every stock record would hide"
        );
        same_but_for_padding(
            &a::build_class_info(&c),
            &raw,
            0x38 + c.name.len() + c.changed_by.len(),
            "acct-503-renamed.bin",
        );
    }
}

/// **A 504 is not a 503 with a different opcode.**
#[test]
fn a_504_restates_the_lengths_in_a_different_place() {
    let c = a::AccountClass {
        id: 3,
        name: "Custom Class 1".to_string(),
        changed_by: "admin".to_string(),
        ..Default::default()
    };
    let info = a::build_class_info(&c);
    let set = a::build_set_class(&c);
    assert_eq!(info[0x34], set[0x34], "the name length is at +0x34 in both");
    assert_eq!(
        info[0x36], 5,
        "a 503 puts the second length at +0x36"
    );
    assert_eq!(set[0x35], 5, "and a 504 puts it at +0x35");
    assert_eq!(set[0x36], 0, "leaving +0x36 clear");
    assert_ne!(
        info, set,
        "the two records must not be byte-identical, or the distinction is lost"
    );
}

/// A 510 round-trips, **including the override mask**.
#[test]
fn the_vendors_own_510s_re_encode_with_both_bitmaps() {
    let mut seen = 0;
    for name in ["acct-510-eve.bin", "acct-510-zo.bin"] {
        let Some(raw) = cap(name) else {
            continue;
        };
        let rec = a::parse_account(&raw).unwrap_or_else(|| panic!("{name}"));
        same_but_for_padding(
            &a::build_account(&rec),
            &raw,
            0x80 + rec.login.len() + rec.realname.len() + rec.comments.len()
                + rec.identifies.len(),
            name,
        );
        assert!(!rec.login.is_empty(), "{name}: no login");
        // **Neither capture can say anything about the override mask**, and
        // that is worth stating rather than asserting past.
        //
        // Both committed 510s are accounts whose two bitmaps are entirely
        // zero — an account that inherits everything from its class — so a
        // parser that read the mask from the wrong offset, or did not read it
        // at all, passes here exactly as one that reads it correctly. The
        // defect this field exists to prevent (unticked privileges revoked
        // outright instead of inherited, which is how a Guest-class account
        // loses chat) would be invisible to these bytes.
        //
        // *Experiment:* create an account through the vendor's own editor with
        // one privilege ticked and one untouched, then capture its 510. That is
        // the frame that discriminates, and it does not exist yet.
        assert_eq!(
            rec.perms, [0u8; a::PERM_LEN],
            "{name}: this capture is supposed to be an all-inheriting account; \
             if that has changed the note above needs revisiting"
        );
        assert_eq!(rec.mask, [0u8; a::PERM_LEN], "{name}: likewise the mask");
        // What CAN be checked from here: a record built with the two bitmaps
        // DIFFERENT round-trips with both intact, which is the property a
        // dropped mask breaks.
        let mut probe = rec.clone();
        probe.perms[1] = 0x30;
        probe.mask[1] = 0x10;
        let back = a::parse_account(&a::build_account(&probe)).expect("round trip");
        assert_eq!(back.perms[1], 0x30, "{name}: the values were lost");
        assert_eq!(
            back.mask[1], 0x10,
            "{name}: the OVERRIDE MASK was lost — the defect the captures cannot see"
        );
        // The key is masked and is never a key (§4.4).
        assert!(
            rec.master == a::MASKED_KEY || rec.master == [0u8; 32],
            "{name}: a 510 carries a masked key, not a real one"
        );
        seen += 1;
    }
    if seen == 0 {
        if no_captures() {
            println!("SKIP: no 510 captures (the capture corpus is not published)");
            return;
        }
        panic!("no 510 captures");
    }
}

/// The captured type-1.
#[test]
fn the_captured_ack_says_what_it_is() {
    let Some(raw) = cap("acct-error-e1.bin") else {
        return;
    };
    let e = messages::parse_error(&raw).expect("a type-1 parses");
    println!("  acct-error-e1: {}/{} for opcode {}", e.major, e.minor, e.opcode);
    assert!(e.opcode >= 500 && e.opcode < 560, "an account opcode");
}

/// A record that does not add up is refused, not half-read.
#[test]
fn a_short_record_is_refused() {
    assert!(a::parse_account(&[0u8; 0x7f]).is_none());
    assert!(a::parse_class_info(&[0u8; 0x37]).is_none());
    // A length that claims more than the payload holds.
    let mut lying = a::build_account(&a::AccountRecord {
        login: "bob".to_string(),
        ..Default::default()
    });
    lying[0x7a] = 0xFF;
    assert!(a::parse_account(&lying).is_none(), "a login past the end");
}
