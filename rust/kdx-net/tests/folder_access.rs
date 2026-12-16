//! §7.8's records, read from **bytes the vendor's own server sent**.
//!
//! The captures live in the project's private working tree and are not
//! published; a clone without them runs the table-driven tests only, and the
//! capture tests below say SKIP. What they hold, for reference:
//!
//! | file | what it settles |
//! |---|---|
//! | `fa-1107-fresh.bin` | the three stock items a fresh 1.620 server ships |
//! | `fa-1107-multi.bin` | seven items, six of them created — **all with 0 in the id field** |
//! | `fa-1107-boundary.bin` | nine items, one with a **255**-byte description |
//! | `fa-1104-UL.bin` | a stock item's full record |
//! | `fa-1104-B255.bin` | a 255-byte description in a 1104: `0004 00ff` at `+0xac` |
//! | `fa-error-e1.bin` | the type-1 a good 1100 is acked with |
//! | `fa-error-e2.bin` | the `1/10` a malformed one gets |
//!
//! # What the multi and boundary captures are for
//!
//! One record cannot show a stride: a walk that is wrong by a constant lands
//! correctly on a single-item list every time. These have seven and nine, with
//! name and description lengths of 9/88, 2/8, 9/4, 5/17, 2/15, 3/17, 2/11 and a
//! 4/255 — different enough that no wrong stride walks them all.
//!
//! And the 255 is what discriminates the length WIDTH. §7.8's reply side is
//! `u16be` at `+0xac`/`+0xae` where the request side is `u8`; every value a
//! request can carry has a zero high byte, so the two readings agree on
//! everything except the shape of the record.

use std::path::{Path, PathBuf};

use kdx_net::folder as f;
use kdx_net::messages;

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
    ["fa-1107-fresh.bin", "fa-1104-UL.bin"]
        .iter()
        .all(|n| cap(n).is_none())
}

/// Every captured 1107 walks to the end and re-encodes to the bytes it came as.
#[test]
fn the_vendors_own_1107s_walk_and_re_encode() {
    let mut seen = 0;
    for (name, want) in [
        ("fa-1107-fresh.bin", 3usize),
        ("fa-1107-multi.bin", 7),
        ("fa-1107-boundary.bin", 9),
    ] {
        let Some(raw) = cap(name) else {
            println!("SKIP {name}");
            continue;
        };
        let (count, items) = f::parse_folder_access_list(&raw)
            .unwrap_or_else(|| panic!("{name} did not parse"));
        assert_eq!(count as usize, want, "{name}: the count field");
        assert_eq!(
            items.len(),
            want,
            "{name}: the walk stopped early — a wrong stride shows here and \
             nowhere on a one-item list"
        );
        assert_eq!(
            f::build_folder_access_list(&items),
            raw,
            "{name} does not re-encode to the bytes it arrived as"
        );
        seen += 1;
    }
    if seen == 0 {
        if no_captures() {
            println!("SKIP: no 1107 captures (the capture corpus is not published)");
            return;
        }
        panic!("no 1107 captures at all");
    }
}

/// **The number in a 1107 record is not a handle.**
///
/// The vendor gives `[Default]` 1 and `DB` 2 and gives **`UL` and every item it
/// created a 0**. Anything keyed on it would collide on a stock share the
/// moment somebody added an item.
#[test]
fn the_id_field_is_not_unique_and_must_not_be_keyed_on() {
    let Some(raw) = cap("fa-1107-multi.bin") else {
        return;
    };
    let (_, items) = f::parse_folder_access_list(&raw).expect("parses");
    let zeros = items.iter().filter(|i| i.id == 0).count();
    assert!(
        zeros >= 5,
        "the capture is supposed to hold several id-0 items; got {zeros}"
    );
    let named: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
    assert!(named.contains(&"UL"), "{named:?}");
    assert_eq!(
        items.iter().find(|i| i.name == "UL").map(|i| i.id),
        Some(0),
        "UL is a STOCK item and its number is 0, which is what makes the field \
         useless as a key"
    );
    // The names, by contrast, are unique — which is why 1101, 1103 and 1105
    // all address an item by name.
    let mut sorted = named.clone();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted.len(), named.len(), "two items shared a name: {named:?}");
}

/// A 1104 round-trips, including a 255-byte description.
#[test]
fn the_vendors_own_1104s_re_encode() {
    let mut seen = 0;
    for name in ["fa-1104-UL.bin", "fa-1104-B255.bin"] {
        let Some(raw) = cap(name) else {
            println!("SKIP {name}");
            continue;
        };
        let got = f::parse_folder_access_info(&raw).unwrap_or_else(|| panic!("{name}"));
        assert_eq!(
            f::build_folder_access_info(&got),
            raw,
            "{name} does not re-encode byte for byte"
        );
        assert_eq!(raw.len() % 4, 0, "{name}: a 1104 is padded to 4");
        seen += 1;
    }
    if seen == 0 {
        if no_captures() {
            println!("SKIP: no 1104 captures (the capture corpus is not published)");
            return;
        }
        panic!("no 1104 captures at all");
    }

    // The one that discriminates the length width.
    if let Some(raw) = cap("fa-1104-B255.bin") {
        let got = f::parse_folder_access_info(&raw).expect("parses");
        assert_eq!(got.name, "B255");
        assert_eq!(
            got.description.len(),
            255,
            "the reply side carries a 255-byte description"
        );
        assert_eq!(&raw[0xac..0xb0], &[0x00, 0x04, 0x00, 0xff], "u16be pairs");
    }
}

/// `UL`'s stock masks, from a second capture of a different server run.
#[test]
fn uls_stock_masks_agree_with_the_other_capture() {
    let Some(raw) = cap("fa-1104-UL.bin") else {
        return;
    };
    let got = f::parse_folder_access_info(&raw).expect("parses");
    assert_eq!(got.folder_id, 43, "§7.8's linked folder id for UL");
    assert_eq!(got.mask_for_class(0), f::FOLDER_ALL, "class 0 holds everything");
    assert_eq!(
        got.mask_for_class(1),
        0xfde0_0000,
        "and an ordinary class holds ten of the fifteen"
    );
    for denied in ["move_out", "delete_items", "rename_items"] {
        assert!(
            !f::folder_allows(got.mask_for_class(1), denied),
            "no ordinary class holds {denied} in a stock item"
        );
    }
}

/// The two captured type-1s: what a good 1100 is acked with, and what a bad one
/// gets.
#[test]
fn the_captured_acks_say_what_they_are() {
    if let Some(raw) = cap("fa-error-e1.bin") {
        let e = messages::parse_error(&raw).expect("a type-1 parses");
        assert!(e.ok(), "e1 is the success ack: {e:?}");
        assert_eq!(e.opcode, 1100, "and it names the 1100 it answers");
    }
    if let Some(raw) = cap("fa-error-e2.bin") {
        let e = messages::parse_error(&raw).expect("parses");
        assert_eq!((e.major, e.minor), (1, 10), "e2 is the malformed-record code");
        assert_eq!(e.opcode, 1100);
    }
}
