//! §7.9's two monitors, read from **bytes the vendor's own server sent**.
//!
//! `captures/mon-143.bin` and `captures/mon-803.bin`, both committed.
//!
//! # Why the 143 capture matters more than most
//!
//! There are two readings of a 143 in this project's history and **they agree
//! most of the time**. The superseded one — still live in
//! `impl/kdx/messages.py::parse_connection_monitor` — uses a 4-byte preamble, a
//! `0x64` header, lengths at `+0x5c` and padding to 8; the two errors cancel,
//! `+4` on where a record starts against `-4` on where its lengths are, so
//! every string comes out right unless the four strings' total length `S` has
//! `S mod 8` in `{1, 2, 3, 4}`.
//!
//! On such a residue the vendor's own client drew **one** row where a stock
//! server had five. This file pins the reading that walks the capture exactly.

use std::path::{Path, PathBuf};

use kdx_net::messages as m;

fn cap(name: &str) -> Option<Vec<u8>> {
    let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures")
        .join(name);
    std::fs::read(p).ok()
}

/// The vendor's 143 walks to the end and re-encodes.
#[test]
fn the_vendors_143_walks_and_re_encodes() {
    let Some(raw) = cap("mon-143.bin") else {
        println!("SKIP: no mon-143.bin");
        return;
    };
    let rows = m::parse_connection_monitor(&raw);
    assert_eq!(rows.len(), 2, "the capture holds two connections");

    // **The walk consumes the buffer exactly**, which is the check that
    // matters when there is no count field to compare against — the buffer IS
    // the count. Our own encoding of the same rows is the same LENGTH, which
    // says every offset and every pad landed where the vendor put it.
    let ours = m::build_connection_monitor(&rows);
    assert_eq!(
        ours.len(),
        raw.len(),
        "our 143 is a different length from the vendor's for the same two rows"
    );
    // Byte-exact is not asserted, and that is a fact about the vendor rather
    // than a weakened test: it pads with **junk**, not zeros — `2211` after the
    // first record and `11` after the second, which is whatever was in its
    // buffer. So the two differ in exactly the bytes nobody reads, and a
    // builder that reproduced them would be reproducing an artefact.
    for (i, (a, b)) in ours.iter().zip(raw.iter()).enumerate() {
        let in_pad = (0x092..0x094).contains(&i) || (0x11f..0x120).contains(&i);
        assert!(in_pad || a == b, "byte {i:#x} differs outside the padding");
    }

    // The four strings, in the right fields. The nicknames differ in LENGTH
    // (9 and 2), which is what makes a wrong stride visible.
    assert_eq!(rows[0].nickname, "AliceNick");
    assert_eq!(rows[1].nickname, "Bo");
    for r in &rows {
        assert_eq!(r.login, "admin");
        assert_eq!(r.class_name, "Administrator");
        assert!(
            r.address.starts_with("127.0.0.1:"),
            "string 4 is the address: {:?}",
            r.address
        );
    }
    // Sequential per server, and NOT the user id.
    assert_eq!(rows[0].id, 1);
    assert_eq!(rows[1].id, 2);
}

/// **Where the two readings actually come apart** — and it is not where this
/// project's own notes said.
///
/// `captures/rust8/EVIDENCE.txt` derived the divergent set as `S mod 8 in
/// {4,1,2,3}` from `u = 100 + S`, which leaves out the old reading's 4-byte
/// preamble: its first record ends at `4 + 0x64 + S = 104 + S`, and 104 is a
/// multiple of 8, so `u mod 8` **is** `S mod 8` and the set is the complement:
///
/// ```text
/// S mod 8 in {0, 5, 6, 7}
/// ```
///
/// That matters because `mon-143.bin`'s string totals are 42 and 35 — `S mod 8`
/// of 2 and 3, both in the AGREEING set. The vendor's own capture does not
/// discriminate the two readings, and a test written to expect it to fails.
/// This builds the case that does.
#[test]
fn the_two_143_readings_come_apart_at_the_residues_nobody_wrote_down() {
    // Built rather than captured, and it is a demonstration rather than a
    // vector: what is being shown is that two READINGS of the same bytes
    // differ, which does not depend on where the bytes came from.
    let row = |nick: &str, pad: usize| m::Connection {
        id: 1,
        nickname: nick.to_string(),
        login: "admin".to_string(),
        class_name: "Administrator".to_string(),
        address: "x".repeat(pad),
        ..Default::default()
    };

    // The old reading: 4-byte preamble, 0x64 header, lengths at +0x5c, pad 8.
    let read_old = |raw: &[u8]| {
        let mut off = 4usize;
        let mut out: Vec<String> = Vec::new();
        while off + 0x64 <= raw.len() {
            let lens: Vec<usize> =
                raw[off + 0x5c..off + 0x60].iter().map(|b| *b as usize).collect();
            let total: usize = lens.iter().sum();
            let body = off + 0x64;
            if body + total > raw.len() {
                break;
            }
            out.push(String::from_utf8_lossy(&raw[body..body + lens[0]]).to_string());
            off = (body + total + 7) & !7;
        }
        out
    };

    let mut diverged = Vec::new();
    let mut agreed = Vec::new();
    for target in 0..8usize {
        // "Al" + "admin" + "Administrator" is 20; pad the address to land on
        // the residue under test.
        let pad = (target + 8).wrapping_sub(20 % 8) % 8 + 16;
        let rows = vec![row("Al", pad), row("Bo", pad)];
        let raw = m::build_connection_monitor(&rows);
        let s_mod = (2 + 5 + 13 + pad) % 8;
        let right: Vec<String> = m::parse_connection_monitor(&raw)
            .into_iter()
            .map(|c| c.nickname)
            .collect();
        assert_eq!(right, vec!["Al", "Bo"], "the correct reading, S%8={s_mod}");
        if read_old(&raw) == right {
            agreed.push(s_mod);
        } else {
            diverged.push(s_mod);
        }
    }
    diverged.sort_unstable();
    diverged.dedup();
    agreed.sort_unstable();
    agreed.dedup();
    println!("  diverge at S%8 = {diverged:?}, agree at {agreed:?}");
    assert_eq!(
        diverged,
        vec![0, 5, 6, 7],
        "the divergent residues are not what was measured"
    );
    assert_eq!(agreed, vec![1, 2, 3, 4]);
}

/// The vendor's 803, including the preamble that is not filler.
#[test]
fn the_vendors_803_carries_a_count_and_two_memory_figures() {
    let Some(raw) = cap("mon-803.bin") else {
        println!("SKIP: no mon-803.bin");
        return;
    };
    let (host, procs) = m::parse_process_list(&raw).expect("a 803 parses");
    assert!(host.total > 0, "the preamble carries a memory total");
    assert!(
        host.in_use > 0 && host.in_use <= host.total,
        "in use {} of {}",
        host.in_use,
        host.total
    );
    assert_eq!(
        procs.len() as u32,
        host.count,
        "the walk landed on every record the count claims — the preamble's \
         +0x1c is the field that makes it more than filler"
    );
    assert!(!procs.is_empty());

    // **The lengths and the bodies are in opposite orders**: the owner's length
    // is at `+0x39` and the command's at `+0x3a`, and the bodies are the
    // command first. Reading them in the length order slices both strings at
    // the right lengths in the wrong places, and nothing about the result is
    // malformed — the first version of this parser produced a process owned by
    // `"sh /"` running `"mnt/src/docker/tier1_capture.shroot"`, which is the
    // real command's tail with the real owner glued on. No length check can
    // catch that; the rendered window did.
    for p in &procs {
        assert!(!p.command.is_empty(), "a process with no command line");
        assert!(
            !p.owner.contains('/'),
            "the owner looks like part of a path — the two strings are swapped: \
             command {:?}, owner {:?}",
            p.command,
            p.owner
        );
    }
    assert!(
        procs.iter().any(|p| p.owner == "root"),
        "the capture's processes all run as root: {:?}",
        procs.iter().map(|p| &p.owner).collect::<Vec<_>>()
    );
    assert!(
        procs.iter().any(|p| p.command.contains("KDXServer")),
        "the vendor's own server should be in its own process list: {:?}",
        procs.iter().map(|p| &p.command).collect::<Vec<_>>()
    );
}
