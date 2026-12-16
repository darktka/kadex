//! `kdx-net` checked against the Python it came from, byte for byte.
//!
//! `vectors.txt` is produced by `rust/gen_net_vectors.py` from `impl/kdx/` and
//! `impl/kdxsrv/`, which are themselves checked against the vendor binaries in
//! both directions — our client drives their server, their client drives our
//! server. So agreeing with the file is not agreeing with ourselves, which is
//! the whole reason the expectations live here and not hand-typed in the
//! modules.
//!
//! Every line is `kind` then whitespace-separated fields, so the parser is a
//! `split_whitespace` and the file stays readable by anything. Bytes are hex,
//! an empty byte string is `-`, and text — a name, a colour string, a
//! diagnostic — is the hex of its UTF-8 so that no field can contain a space.
//!
//! [`every_vector_is_covered`] is the load-bearing test: it fails both when the
//! generator grows a kind nothing here reads and when a kind nothing produces
//! is still listed. A whole section of `kdx-proto`'s file went missing once and
//! that is what caught it.

use kdx_net::files;
use kdx_net::handshake as hs;
use kdx_net::messages as msg;
use kdx_net::news;
use kdx_proto::keysched;
use std::collections::BTreeMap;

/// Hex to bytes; `-` is how the generator writes an empty byte string, since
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

/// Bytes back to the form the generator writes: hex, and `-` for an empty
/// byte string. The inverse of [`unhex`], so a comparison against a field is a
/// string comparison and an empty result is not silently equal to a missing
/// one.
fn hex(b: &[u8]) -> String {
    if b.is_empty() {
        return "-".to_string();
    }
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A text field: the generator writes the hex of the UTF-8, so a name with a
/// space or a `™` in it survives the round trip through a whitespace-split
/// file.
fn utext(s: &str) -> String {
    String::from_utf8(unhex(s)).expect("a text field is UTF-8")
}

fn vectors() -> Vec<Vec<String>> {
    let text = include_str!("vectors.txt");
    text.lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| l.split_whitespace().map(str::to_string).collect())
        .collect()
}

fn of(kind: &str) -> Vec<Vec<String>> {
    vectors().into_iter().filter(|r| r[0] == kind).collect()
}

fn field(rec: &[String], i: usize) -> String {
    rec.get(i).cloned().unwrap_or_default()
}

fn num<T: std::str::FromStr>(rec: &[String], i: usize) -> T
where
    T::Err: std::fmt::Debug,
{
    field(rec, i).parse().expect("a number")
}

/// A `-`-or-comma-separated id list, the form the generator writes chat
/// membership and user-list indices in.
fn csv(s: &str) -> Vec<u32> {
    if s == "-" {
        return Vec::new();
    }
    s.split(',').map(|v| v.parse().expect("an id")).collect()
}

fn master32(s: &str) -> [u8; 32] {
    unhex(s).try_into().expect("a 32-byte master key")
}

fn rgb(s: &str) -> [u8; 3] {
    unhex(s).try_into().expect("an RGB triple")
}

/// The three session words an opener or a token carries. Each record states
/// its own rather than sharing a constant, so a vector is readable on its own
/// line and nothing here has to agree with a number typed in two files.
fn words(rec: &[String], i: usize) -> [u32; 3] {
    [num(rec, i), num(rec, i + 1), num(rec, i + 2)]
}

#[test]
fn every_vector_is_covered() {
    let mut seen = BTreeMap::new();
    for rec in vectors() {
        *seen.entry(rec[0].clone()).or_insert(0usize) += 1;
    }
    // If the generator grows a kind that nothing here checks, say so rather
    // than passing quietly on the ones we happen to know about — and if a kind
    // listed here stops being produced, say that too. A whole section going
    // missing is invisible otherwise.
    let known = [
        "challenge", "chattext207", "chattext208", "chattextparse",
        "chatuserparse", "chatwindow", "chatwindowparse", "deframe", "departed",
        "departedparse", "error", "errorname", "errorparse", "frame",
        "frame_refused", "frametoken", "greeting", "hexrgb", "icon", "iconbad",
        "iconbuild_refused", "icondec", "iconenc", "joinchat", "kdxtime",
        "kdxtime_decode", "leavechat", "newsgroup", "newsnotice", "newsrecord",
        "opener",
        "opener_refused",
        "openerkind", "rgbhex", "round4", "serverinfo", "serverinfoparse", "setident", "story",
        "storylen", "storysha", "textdec", "token", "tokinput", "typename",
        "typename_none", "userlist", "userlistparse", "userparse", "userrec",
        "wire",
        // §7.3 file management and §7.9 search.
        "createfolder", "filesearch", "fsitems", "fsmove", "path",
        "searchreply", "setfileinfo",
        // §7.4 the transfer connection.
        "uploadready", "uploadrequest",
    ];
    for kind in seen.keys() {
        assert!(
            known.contains(&kind.as_str()),
            "no test for vectors of kind {kind}"
        );
    }
    for kind in known {
        assert!(
            seen.contains_key(kind),
            "no vectors of kind {kind} in the file"
        );
    }
}

// === handshake — protocol.md §4 ============================================

#[test]
fn handshake_framing_matches() {
    for rec in of("frame") {
        let plain = unhex(&field(&rec, 1));
        let seq: u32 = num(&rec, 2);
        let framed = hs::frame(&plain, seq).expect("a framable length");
        assert_eq!(hex(&framed), field(&rec, 3), "frame of {} bytes", plain.len());
    }
    for rec in of("frametoken") {
        let plain = unhex(&field(&rec, 1));
        let framed = hs::frame_token(&plain).expect("a framable length");
        assert_eq!(hex(&framed), field(&rec, 2), "frame_token");
        // Dword 0 is the ciphertext and must survive: overwrite it and the
        // peer's twenty-byte comparison fails with no diagnostic (§4.1a).
        assert_eq!(framed[..4], plain[..4], "frame_token keeps dword 0");
    }
}

#[test]
fn handshake_deframing_matches() {
    for rec in of("deframe") {
        let framed = unhex(&field(&rec, 1));
        let (back, seq) = hs::deframe(&framed).expect("a framable length");
        assert_eq!(hex(&back), field(&rec, 2), "deframe");
        assert_eq!(seq, num::<u32>(&rec, 3), "the sequence word");
    }
}

#[test]
fn framing_refuses_what_it_cannot_carry() {
    for rec in of("frame_refused") {
        let plain = unhex(&field(&rec, 1));
        assert!(hs::frame(&plain, 1).is_none(), "{} bytes", plain.len());
        assert!(hs::frame_token(&plain).is_none(), "{} bytes", plain.len());
    }
}

#[test]
fn openers_match() {
    for rec in of("opener") {
        let login = unhex(&field(&rec, 1));
        let version: u32 = num(&rec, 2);
        let field20: u32 = num(&rec, 3);
        let field_len: usize = num(&rec, 4);
        let marker: u32 = num(&rec, 5);
        let dcc: u32 = num(&rec, 6);
        // The 36-byte no-login shape is a zero-length login field, not a flag.
        assert_eq!(dcc == 1, field_len == 0, "dcc is field_len 0");
        let user_id = if marker == 0 { None } else { Some(marker) };
        let got = hs::build_opener_raw(&login, words(&rec, 7), version, field20, field_len, user_id)
            .expect("a shape the Python built");
        assert_eq!(hex(&got), field(&rec, 10), "opener {version:#x} field {field_len}");
    }
}

#[test]
fn typed_openers_match() {
    for rec in of("openerkind") {
        let arg = field(&rec, 2);
        let w = words(&rec, 3);
        let name;
        let kind = match field(&rec, 1).as_str() {
            "login" => {
                name = utext(&arg);
                hs::OpenerKind::Login(&name)
            }
            "dcc" => hs::OpenerKind::NoLogin,
            "transfer" => hs::OpenerKind::Transfer {
                user_id: arg.parse().expect("a user id"),
            },
            "voice" => hs::OpenerKind::Voice,
            other => panic!("no opener kind {other}"),
        };
        let got = hs::build_opener(kind, w).expect("a shape the Python built");
        assert_eq!(hex(&got), field(&rec, 6), "{kind:?}");
    }
}

#[test]
fn logins_that_cannot_authenticate_are_refused() {
    for rec in of("opener_refused") {
        let name = utext(&field(&rec, 1));
        let w = [1u32, 2, 3];
        assert!(
            matches!(
                hs::build_opener(hs::OpenerKind::Login(&name), w),
                Err(hs::HandshakeError::LoginTooShort(_))
            ),
            "{name:?} must not be sendable"
        );
    }
}

#[test]
fn challenges_parse() {
    for rec in of("challenge") {
        let plain = unhex(&field(&rec, 1));
        let ch = hs::parse_challenge(&plain).expect("36 bytes");
        assert_eq!(hex(&ch.magic1), field(&rec, 2));
        assert_eq!(hex(&ch.magic2), field(&rec, 3));
        assert_eq!(ch.version, num::<u32>(&rec, 4), "version");
        assert_eq!(ch.field20, num::<u32>(&rec, 5), "field20");
        assert_eq!(ch.words, words(&rec, 6), "session words");
        assert_eq!(ch.story_pos, num::<u16>(&rec, 9), "story position");
        // Nothing short of 36 bytes is a challenge; the length is the peer's.
        assert!(hs::parse_challenge(&plain[..35]).is_none());
    }
}

#[test]
fn the_story_blob_is_the_vendors() {
    let len: usize = num(&of("storylen")[0], 1);
    assert_eq!(hs::STORY.len(), len);
    assert_eq!(hex(&kdx_proto::sha1::sha1(hs::STORY)), field(&of("storysha")[0], 1));
    for rec in of("story") {
        let pos: usize = num(&rec, 1);
        assert_eq!(hex(&hs::story_slice(pos)), field(&rec, 2), "story at {pos}");
    }
}

#[test]
fn the_token_hash_input_matches() {
    for rec in of("tokinput") {
        let master = master32(&field(&rec, 1));
        let got = hs::token_hash_input(&master, words(&rec, 2));
        assert_eq!(hex(&got), field(&rec, 5), "the §4.3 interleave");
    }
}

#[test]
fn whole_tokens_match() {
    for rec in of("token") {
        let master = master32(&field(&rec, 1));
        let ek = keysched::expand(&master);
        let story_pos: usize = num(&rec, 5);
        let got = hs::token_for(&master, &ek, words(&rec, 2), story_pos);
        assert_eq!(hex(&got), field(&rec, 6), "token at story {story_pos}");
    }
}

// === strings, numbers and colours — §2, §6.1, §6.3 =========================

#[test]
fn wire_strings_match() {
    for rec in of("wire") {
        let s = utext(&field(&rec, 1));
        let limit = field(&rec, 2);
        // `-` is the uncapped form; the Python spells both as one function
        // with `limit=None`, and a cap of 0 is not a case either side sends.
        let got = if limit == "-" {
            msg::wire(&s)
        } else {
            msg::wire_capped(&s, limit.parse().expect("a byte cap"))
        };
        assert_eq!(hex(&got), field(&rec, 3), "wire({s:?}, {limit})");
    }
}

#[test]
fn wire_strings_decode() {
    for rec in of("textdec") {
        let raw = unhex(&field(&rec, 1));
        assert_eq!(
            hex(msg::text(&raw).as_bytes()),
            field(&rec, 2),
            "decoding {raw:02x?}"
        );
    }
}

#[test]
fn record_alignment_matches() {
    for rec in of("round4") {
        let n: usize = num(&rec, 1);
        assert_eq!(msg::round4(n), num::<usize>(&rec, 2), "round4({n})");
        assert_eq!(msg::pad4(n), num::<usize>(&rec, 3), "pad4({n})");
    }
}

#[test]
fn colours_match() {
    for rec in of("rgbhex") {
        assert_eq!(msg::rgb_to_hex(rgb(&field(&rec, 1))), utext(&field(&rec, 2)));
    }
    for rec in of("hexrgb") {
        let s = utext(&field(&rec, 1));
        assert_eq!(msg::hex_to_rgb(&s), rgb(&field(&rec, 2)), "hex_to_rgb({s:?})");
    }
}

#[test]
fn timestamps_match_in_both_directions() {
    for rec in of("kdxtime") {
        let secs: i64 = num(&rec, 1);
        let got = msg::unix_ms_to_kdx(secs * 1000);
        assert_eq!(hex(&got.to_be_bytes()), field(&rec, 2), "unix {secs}s");
    }
    for rec in of("kdxtime_decode") {
        let kdx = u64::from_be_bytes(unhex(&field(&rec, 1)).try_into().expect("8 bytes"));
        let want = field(&rec, 2);
        match msg::kdx_to_unix_ms(kdx) {
            // 0 is the protocol's "no timestamp", and callers rely on it.
            None => assert_eq!(want, "-", "{kdx} decoded to nothing"),
            Some(ms) => assert_eq!(ms.to_string(), want, "kdx {kdx}"),
        }
    }
}

// === the §1 catalog and the §7.10 ack ======================================

#[test]
fn the_message_catalog_matches() {
    for rec in of("typename") {
        let code: u32 = num(&rec, 1);
        assert_eq!(msg::type_name(code), Some(utext(&field(&rec, 2)).as_str()), "type {code}");
    }
    for rec in of("typename_none") {
        let code: u32 = num(&rec, 1);
        assert_eq!(msg::type_name(code), None, "type {code} is unassigned");
    }
}

#[test]
fn error_codes_match() {
    // Only the Python's table is a vector. The Rust names three more codes
    // Haxial's own error page carries — 4/103, 5/101, 5/102 — which is the one
    // place it says something the Python does not; `messages.rs` tests those.
    for rec in of("errorname") {
        let (major, minor): (u16, u16) = (num(&rec, 1), num(&rec, 2));
        assert_eq!(
            msg::error_name(major, minor),
            Some(utext(&field(&rec, 3)).as_str()),
            "error {major}/{minor}"
        );
    }
    for rec in of("error") {
        let got = msg::build_error(num(&rec, 1), num(&rec, 2), num(&rec, 3));
        assert_eq!(hex(&got), field(&rec, 4), "type 1 payload");
    }
    for rec in of("errorparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_error(&payload).expect("8 bytes");
        assert_eq!(got.major, num::<u16>(&rec, 2));
        assert_eq!(got.minor, num::<u16>(&rec, 3));
        assert_eq!(got.opcode, num::<u32>(&rec, 4));
        assert_eq!(got.ok(), num::<u8>(&rec, 5) == 1, "0/0 is the ack, not a failure");
        assert_eq!(got.message(), utext(&field(&rec, 6)));
    }
}

// === icons — §6.1 ==========================================================

/// The icons the file defines, by the id the records that carry one refer to.
///
/// `version` and `bpp` are filled in from the palette size because that is what
/// [`msg::build_icon_block`] derives them from; an icon definition states
/// neither, and nothing reads these two on the encode side.
fn icons() -> BTreeMap<String, msg::Icon> {
    of("icon")
        .into_iter()
        .map(|rec| {
            let palette: Vec<[u8; 3]> = unhex(&field(&rec, 2))
                .chunks_exact(3)
                .map(|c| [c[0], c[1], c[2]])
                .collect();
            let rows: Vec<Vec<u8>> = unhex(&field(&rec, 3))
                .chunks(msg::ICON_W)
                .map(<[u8]>::to_vec)
                .collect();
            let four = palette.len() <= 16;
            let icon = msg::Icon {
                version: if four { 1 } else { 3 },
                bpp: if four { 4 } else { 8 },
                palette,
                rows,
            };
            (field(&rec, 1), icon)
        })
        .collect()
}

#[test]
fn icon_definitions_are_well_formed() {
    for (id, icon) in icons() {
        assert_eq!(icon.rows.len(), msg::ICON_H, "icon {id} height");
        assert!(icon.rows.iter().all(|r| r.len() == msg::ICON_W), "icon {id} width");
        assert!(!icon.palette.is_empty() && icon.palette.len() <= 256, "icon {id} palette");
        // The definitions are what the encode vectors below are built from, so
        // an icon that will not survive its own round trip would make every
        // record carrying it meaningless.
        let block = msg::build_icon_block(&icon).expect("a legal icon");
        let back = msg::parse_icon_block(&block).expect("what we just built");
        assert_eq!(back.palette, icon.palette, "icon {id} palette round trip");
        assert_eq!(back.rows, icon.rows, "icon {id} bitmap round trip");
    }
}

#[test]
fn icon_blocks_encode_and_decode() {
    let table = icons();
    for rec in of("iconenc") {
        let id = field(&rec, 1);
        let icon = table.get(&id).unwrap_or_else(|| panic!("no icon {id}"));
        let got = msg::build_icon_block(icon).expect("a legal icon");
        assert_eq!(hex(&got), field(&rec, 2), "icon {id} block");
    }
    for rec in of("icondec") {
        let block = unhex(&field(&rec, 1));
        let got = msg::parse_icon_block(&block).expect("a decodable block");
        assert_eq!(got.version, num::<u8>(&rec, 2), "version");
        // The depth follows from the bitmap's length; the block never says it.
        assert_eq!(got.bpp, num::<u8>(&rec, 3), "bits per pixel");
        let pal: Vec<u8> = got.palette.iter().flatten().copied().collect();
        assert_eq!(hex(&pal), field(&rec, 4), "palette");
        let flat: Vec<u8> = got.rows.iter().flatten().copied().collect();
        assert_eq!(hex(&flat), field(&rec, 5), "bitmap");
    }
    for rec in of("iconbad") {
        let block = unhex(&field(&rec, 1));
        assert!(
            msg::parse_icon_block(&block).is_none(),
            "{} bytes must not decode to an icon",
            block.len()
        );
    }
}

#[test]
fn icon_blocks_refuse_what_they_cannot_encode() {
    let grey = [0x80u8, 0x80, 0x80];
    for rec in of("iconbuild_refused") {
        let what = field(&rec, 1);
        let (rows, palette): (Vec<Vec<u8>>, Vec<[u8; 3]>) = match what.as_str() {
            "wrongsize" => (vec![vec![0; 32]; 31], vec![grey]),
            "wrongwidth" => (vec![vec![0; 31]; 32], vec![grey]),
            "palette_empty" => (vec![vec![0; 32]; 32], Vec::new()),
            "palette_257" => (vec![vec![0; 32]; 32], vec![grey; 257]),
            "index_past_palette" => (vec![vec![1; 32]; 32], vec![grey]),
            other => panic!("no refusal case {other}"),
        };
        let icon = msg::Icon {
            version: 1,
            bpp: 4,
            palette,
            rows,
        };
        assert!(msg::build_icon_block(&icon).is_err(), "{what} must be refused");
    }
}

// === 100 Set Identity and the §6.1 user record =============================

fn opt_rgb(s: &str) -> Option<[u8; 3]> {
    if s == "-" {
        None
    } else {
        Some(rgb(s))
    }
}

#[test]
fn set_identity_matches() {
    let table = icons();
    for rec in of("setident") {
        let name = utext(&field(&rec, 1));
        let id = field(&rec, 5);
        let icon = if id == "-" {
            None
        } else {
            Some(table.get(&id).unwrap_or_else(|| panic!("no icon {id}")))
        };
        let got = msg::build_set_identity(
            &name,
            opt_rgb(&field(&rec, 2)),
            opt_rgb(&field(&rec, 3)),
            icon,
            num(&rec, 4),
        );
        assert_eq!(hex(&got), field(&rec, 6), "100 for {name:?}");
    }
}

/// The users the file defines, in the order `userrec` states them — which is
/// the order the `userlist` records index into.
fn user_records() -> Vec<msg::UserRecord> {
    let table = icons();
    of("userrec")
        .into_iter()
        .map(|rec| {
            let id = field(&rec, 8);
            msg::UserRecord {
                user_id: num(&rec, 1),
                dcc_port: num(&rec, 2),
                foreground: rgb(&field(&rec, 3)),
                background: rgb(&field(&rec, 4)),
                name: utext(&field(&rec, 5)),
                status: utext(&field(&rec, 6)),
                extra: utext(&field(&rec, 7)),
                icon: if id == "-" {
                    None
                } else {
                    Some(table.get(&id).unwrap_or_else(|| panic!("no icon {id}")).clone())
                },
            }
        })
        .collect()
}

#[test]
fn user_records_build() {
    for (rec, user) in of("userrec").iter().zip(user_records()) {
        let got = msg::build_user_record(&user);
        assert_eq!(hex(&got), field(rec, 9), "record for {:?}", user.name);
        // §6.1 records sit on a 4-byte boundary; the stride depends on it.
        assert_eq!(got.len() % 4, 0, "a record is padded to 4");
    }
}

#[test]
fn user_lists_build() {
    let users = user_records();
    for rec in of("userlist") {
        let picked: Vec<msg::UserRecord> = csv(&field(&rec, 1))
            .iter()
            .map(|&i| users[i as usize].clone())
            .collect();
        assert_eq!(hex(&msg::build_user_list(&picked)), field(&rec, 2));
    }
}

#[test]
fn user_records_parse() {
    for rec in of("userparse") {
        let payload = unhex(&field(&rec, 1));
        let off: usize = num(&rec, 2);
        let (got, size) = msg::parse_user_record(&payload, off).expect("a whole record");
        assert_eq!(got.user_id, num::<u32>(&rec, 3));
        assert_eq!(got.dcc_port, num::<u32>(&rec, 4));
        assert_eq!(got.foreground, rgb(&field(&rec, 5)));
        assert_eq!(got.background, rgb(&field(&rec, 6)));
        assert_eq!(got.name, utext(&field(&rec, 7)));
        assert_eq!(got.status, utext(&field(&rec, 8)));
        assert_eq!(got.extra, utext(&field(&rec, 9)));
        // The **padded** length: the walk advances by this, and a stride that
        // ignores the padding desynchronises on the first unaligned record.
        assert_eq!(size, num::<usize>(&rec, 10), "record stride");
        assert_eq!(got.icon.is_some(), num::<u8>(&rec, 11) == 1, "icon");
    }
}

#[test]
fn user_lists_parse() {
    for rec in of("userlistparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_user_list(&payload);
        assert_eq!(got.users.len(), num::<usize>(&rec, 2), "user count");
        let want = field(&rec, 3);
        match got.desync {
            // The walk's one objective check: did it land on the end?
            None => assert_eq!(want, "-", "unexpected desync"),
            Some(text) => assert_eq!(hex(text.as_bytes()), want, "the diagnostic itself"),
        }
    }
}

// === 104 User Departed — §6.10 =============================================

#[test]
fn user_departed_matches() {
    for rec in of("departed") {
        // Eight bytes, not the four `impl/kdxsrv` sends: §6.10 is CONFIRMED
        // that a real server sends the id then a constant word, and the spec
        // wins over the Python. The generator says so at the same place.
        let got = msg::build_user_departed(num(&rec, 1));
        assert_eq!(hex(&got), field(&rec, 2), "104 payload");
    }
    for rec in of("departedparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_user_departed(&payload).expect("at least an id");
        assert_eq!(got.user_id, num::<u32>(&rec, 2));
        // Absent on the four-byte form the Python sends, and read as 0 there.
        assert_eq!(got.flags, num::<u32>(&rec, 3), "the trailing word");
    }
}

// === 105 Server Info — §6.2, §7.4 ==========================================

#[test]
fn server_info_matches() {
    for rec in of("serverinfo") {
        let got = msg::build_server_info(
            &master32(&field(&rec, 1)),
            num(&rec, 2),
            num(&rec, 3),
            &utext(&field(&rec, 4)),
            &utext(&field(&rec, 5)),
            &utext(&field(&rec, 6)),
        );
        assert_eq!(hex(&got), field(&rec, 7), "105 payload");
    }
    for rec in of("serverinfoparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_server_info(&payload).expect("a whole 105");
        assert_eq!(hex(&got.transfer_key), field(&rec, 2), "the transfer key");
        assert_eq!(got.user_id, num::<u64>(&rec, 3), "our own id");
        assert_eq!(got.version, num::<u16>(&rec, 4));
        assert_eq!(got.name, utext(&field(&rec, 5)));
        assert_eq!(got.description, utext(&field(&rec, 6)));
        assert_eq!(got.hostname, utext(&field(&rec, 7)));
        // The same 32 bytes a connection steals out of a 105 before anything
        // else parses it (§7.4).
        assert_eq!(msg::server_info_transfer_key(&payload), Some(got.transfer_key));
    }
}

// === chat — §6.4, §6.5, §6.8, §6.10 ========================================

#[test]
fn joining_and_leaving_match() {
    for rec in of("joinchat") {
        assert_eq!(hex(&msg::build_join_chat(num(&rec, 1))), field(&rec, 2));
    }
    for rec in of("leavechat") {
        assert_eq!(hex(&msg::build_leave_chat(num(&rec, 1))), field(&rec, 2));
    }
}

#[test]
fn chat_window_info_matches() {
    for rec in of("chatwindow") {
        let got = msg::build_chat_window_info(
            num(&rec, 1),
            &utext(&field(&rec, 2)),
            &csv(&field(&rec, 3)),
            num(&rec, 4),
        );
        assert_eq!(hex(&got), field(&rec, 5), "203 payload");
    }
    for rec in of("chatwindowparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_chat_window_info(&payload).expect("a whole 203");
        assert_eq!(got.chat_id, num::<u32>(&rec, 2));
        assert_eq!(got.timestamp, num::<u64>(&rec, 3));
        assert_eq!(got.members, csv(&field(&rec, 4)), "the room's members");
        assert_eq!(got.name, utext(&field(&rec, 5)));
        // `0x24 + 4*count + name_len`, and not the fixed 51 an earlier draft
        // recorded from the one room that only ever held one person.
        assert_eq!(got.record_len, num::<usize>(&rec, 6), "record length");
    }
}

#[test]
fn chat_membership_parses() {
    for rec in of("chatuserparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_chat_user(&payload).expect("8 bytes");
        assert_eq!(got.chat_id, num::<u32>(&rec, 2));
        assert_eq!(got.user_id, num::<u32>(&rec, 3));
    }
}

#[test]
fn chat_text_matches() {
    for rec in of("chattext207") {
        let got = msg::build_chat_text(num(&rec, 1), &utext(&field(&rec, 2)));
        assert_eq!(hex(&got), field(&rec, 3), "207 payload");
    }
    for rec in of("chattext208") {
        let got = msg::build_chat_text_push(
            num(&rec, 1),
            num(&rec, 2),
            &utext(&field(&rec, 3)),
        );
        assert_eq!(hex(&got), field(&rec, 4), "208 payload");
    }
    for rec in of("chattextparse") {
        let payload = unhex(&field(&rec, 1));
        let got = msg::parse_chat_text(&payload).expect("a 12-byte header and a tail");
        assert_eq!(got.chat_id, num::<u32>(&rec, 2));
        assert_eq!(got.sender_id, num::<u32>(&rec, 3));
        assert_eq!(got.flags, num::<u32>(&rec, 4));
        // A tail string: no length prefix, no terminator, no 255-byte ceiling.
        assert_eq!(got.text, utext(&field(&rec, 5)));
    }
}

// === 107 Server Greeting ===================================================

#[test]
fn greetings_match() {
    for rec in of("greeting") {
        let got = msg::build_greeting(&utext(&field(&rec, 1)));
        assert_eq!(hex(&got), field(&rec, 2), "107 payload");
    }
}

// === newsgroups — protocol.md §7.6 =========================================

/// The 0x40-byte record 600 Create, 604 Set and 603 Info all carry.
///
/// This record went a long time with no vector while its two access masks were
/// being decoded wrongly — as 8-byte bitmaps at `+0x18`/`+0x20` rather than two
/// `u32be` words at `+0x18`/`+0x1c` — and because nothing checked the Rust
/// against the Python, both sides held the same mistake and agreed with each
/// other perfectly. That is what this section is for.
///
/// The masks travel as **class-id lists**, not as words: a vector then says
/// which classes it means, and a bit-order slip cannot be written identically
/// The 12-byte 613 / 614 news notification (§7.6).
///
/// Both implementations shipped a 4-byte 613 and an 8-byte 614, sent as replies,
/// for as long as they had news at all — and agreed with each other the whole
/// time, which is exactly why a round-trip test never caught it. A stock server
/// pushes twelve bytes: group id, message id, and the group's message count
/// *after* the change.
///
/// Every row gives the three words distinct values, so a builder that wrote the
/// group id twice or swapped the message id and the count fails here rather than
/// passing on a coincidence.
#[test]
fn news_notice_records_match() {
    for rec in of("newsnotice") {
        let group_id: u32 = num(&rec, 1);
        let message_id: u32 = num(&rec, 2);
        let count: u32 = num(&rec, 3);
        let want = unhex(&field(&rec, 4));

        assert_eq!(want.len(), news::NEWS_NOTICE_LEN, "a notice is twelve bytes");
        // 613 and 614 share one payload, so both builders must produce it.
        assert_eq!(news::build_news_posted(group_id, message_id, count), *want);
        assert_eq!(news::build_news_deleted(group_id, message_id, count), *want);

        let got = news::parse_news_notice(&want).expect("a twelve-byte notice parses");
        assert_eq!(got.group_id, group_id);
        assert_eq!(got.message_id, message_id);
        assert_eq!(got.count, count);
    }
}

/// The news message record — the unit **both** 608 and 610 are built from
/// (§7.2, §7.6).
///
/// The record this round got wrong, in both implementations at once, in two
/// ways that hid each other. `+0x08` was written as a literal 1 by both
/// builders, and every capture that "confirmed" the constant came from group
/// id 1, where a constant 1 and the group id are the same four bytes. On top of
/// that our server wrapped its 610 in a 0x10-byte 608 header while our client
/// parsed a 610 with the 608 parser, so the wrong writer and the wrong reader
/// agreed and every round-trip test in both languages passed. Nothing compared
/// the Rust against the Python at the byte level, because this record had no
/// vector — which is the same hole, and the same fix, as the newsgroup record
/// above.
///
/// The vector carries the **bare record**. Both carriers are checked against
/// that one set of bytes: the 610 must be the record alone, and the 608 must be
/// a 0x10 header in front of it. A vector that pinned only one of the two would
/// leave the divergence that broke a vendor client's News window expressible.
#[test]
fn news_message_records_match() {
    for rec in of("newsrecord") {
        let group_id: u32 = num(&rec, 1);
        let id: u32 = num(&rec, 2);
        let timestamp: u64 = num(&rec, 3);
        let from = utext(&field(&rec, 4));
        let login = utext(&field(&rec, 5));
        let title = utext(&field(&rec, 6));
        let body = utext(&field(&rec, 7));
        let want = unhex(&field(&rec, 8));

        let msg = news::NewsMessage {
            id,
            timestamp,
            // A builder never reads this field — it writes its own argument at
            // `+0x08`. It is set to a value that is *not* the group on purpose:
            // if a builder ever started reading it, these vectors would fail
            // rather than pass on the two agreeing.
            group_id: 0xdead_beef,
            from: from.clone(),
            login: login.clone(),
            title: title.clone(),
            body: body.clone(),
        };

        // The 610 is the bare record and nothing else.
        assert_eq!(
            news::build_news_message(group_id, &msg),
            *want,
            "the 610 for group {group_id} message {id} is the bare record"
        );
        // The 608 is a 0x10 header, then the same record byte for byte.
        let mut framed = vec![0u8; news::MESSAGES_HEADER_LEN];
        framed[0x00..0x04].copy_from_slice(&group_id.to_be_bytes());
        framed[0x04..0x08].copy_from_slice(&news::MESSAGES_HEADER_WORD.to_be_bytes());
        framed[0x0c..0x10].copy_from_slice(&1u32.to_be_bytes());
        framed.extend_from_slice(&want);
        assert_eq!(news::build_news_messages(group_id, &[msg]), framed);

        // `+0x08` is the group, in the bytes themselves. This is the assertion
        // the old code could not have made.
        assert_eq!(want[0x08..0x0c], group_id.to_be_bytes());
        assert_eq!(want.len() % 4, 0, "a record is padded to four");

        // And it reads back, from the bare record, with the group recovered
        // from `+0x08` — the only place a 610 names its group.
        let got = news::parse_news_message(&want).expect("a bare record parses");
        assert_eq!(got.group_id, group_id);
        assert_eq!(got.id, id);
        assert_eq!(got.timestamp, timestamp);
        assert_eq!(got.from, from);
        assert_eq!(got.login, login);
        assert_eq!(got.title, title);
        assert_eq!(got.body, body);

        // The list parser must find the same one message under the header.
        let list = news::parse_news_messages(&framed);
        assert_eq!(list.group_id, group_id);
        assert_eq!(list.messages.len(), 1);
        assert_eq!(list.messages[0].group_id, group_id);
        assert_eq!(list.messages[0].body, body);
        assert!(list.desync.is_none(), "one record must walk cleanly");

        // A 610 is one record: the list shape must be refused outright rather
        // than read as a record with empty strings, which is what the framed
        // bytes parse as at offset 0 if the length check is dropped.
        assert!(
            news::parse_news_message(&framed).is_none(),
            "a 608 is not a 610"
        );
    }
}

/// into both implementations and pass. `Edges` carries classes 0, 1 and 31, so
/// both ends of the word are pinned and a mask built low-bit-first would fail.
#[test]
fn newsgroup_records_match() {
    for rec in of("newsgroup") {
        let group_id: u32 = num(&rec, 1);
        let archive_kb: u32 = num(&rec, 2);
        let read: Vec<u32> = csv(&field(&rec, 3));
        let post: Vec<u32> = csv(&field(&rec, 4));
        let name = utext(&field(&rec, 5));
        let description = utext(&field(&rec, 6));
        let want = unhex(&field(&rec, 7));

        let ids = |v: &[u32]| v.iter().map(|&c| c as u8).collect::<Vec<u8>>();
        let read_mask = news::class_mask(&ids(&read));
        let post_mask = news::class_mask(&ids(&post));

        let built = news::build_newsgroup(&news::NewsgroupSpec {
            group_id,
            name: name.clone(),
            description: description.clone(),
            archive_kb,
            read_mask,
            post_mask,
            unknown_30: 0,
        });
        assert_eq!(hex(&built), hex(&want), "600/604 record for {name:?}");

        // And back: the masks must survive the round trip as the same class
        // lists, which is the half a builder alone cannot prove.
        let got = news::parse_newsgroup_info(&built).expect("a 0x40-byte record");
        assert_eq!(got.group_id, group_id, "group id for {name:?}");
        assert_eq!(got.read_mask, read_mask, "read mask for {name:?}");
        assert_eq!(got.post_mask, post_mask, "post mask for {name:?}");
        assert_eq!(
            news::mask_classes(got.read_mask),
            ids(&read),
            "read classes"
        );
        assert_eq!(
            news::mask_classes(got.post_mask),
            ids(&post),
            "post classes"
        );
        assert_eq!(got.name, name, "name");
        assert_eq!(got.description, description, "description");
        // The archive size is clamped on the way out, not echoed (§7.6).
        assert_eq!(
            u32::from(got.archive_kb),
            archive_kb.min(u32::from(news::ARCHIVE_MAX_KB)),
            "archive for {name:?}"
        );
        // `+0x20` is OPEN and we write the vendor client's zeroes there. If a
        // future finding gives those eight bytes a meaning, this is the line
        // that will need revisiting rather than quietly disagreeing.
        assert_eq!(&built[0x20..0x28], &[0u8; 8], "the open eight for {name:?}");
    }
}

// ===========================================================================
// §7.3 file management, and §7.9's search — 402, 403, 405, 407, 411, 452, 453
// ===========================================================================

/// Text fields in these records are the hex of their UTF-8, so a name can hold
/// a space without breaking `split_whitespace`.
fn utf8(s: &str) -> String {
    String::from_utf8(unhex(s)).expect("UTF-8")
}

/// A run of hex-encoded names starting at `i`, `count` of them. `-` is the
/// empty list, which is how the generator writes a path with no components.
fn names(rec: &[String], i: usize, count: usize) -> Vec<String> {
    if count == 0 {
        return Vec::new();
    }
    (0..count).map(|k| utf8(&field(rec, i + k))).collect()
}

/// The path encoding both ways, on the cases that discriminate: a single
/// component cannot tell the per-component pad word from a per-block one, so
/// the multi-component vectors are the ones that mean anything (§7.3).
#[test]
fn path_blocks_match_the_python() {
    let recs = of("path");
    assert!(recs.len() >= 5, "too few path vectors to discriminate");
    let mut saw_multi = false;
    for r in &recs {
        let count: usize = num(r, 1);
        let comps = if field(r, 2) == "-" {
            Vec::new()
        } else {
            names(r, 2, count)
        };
        let want = unhex(&field(r, 2 + count.max(1)));
        let got = files::build_path(&comps).expect("a path this short encodes");
        assert_eq!(hex(&got), hex(&want), "build_path {comps:?}");
        assert_eq!(
            files::parse_path_strict(&want).as_deref(),
            Some(comps.as_slice()),
            "parse_path_strict {comps:?}"
        );
        saw_multi |= count > 1;
    }
    assert!(saw_multi, "no multi-component path vector: nothing discriminates");
}

/// 402 Create Folder. The `deep` vector is the one that matters: its path
/// block is over 255 bytes, where the `u16be` at `+0x14` and a `u8` at `+0x15`
/// stop agreeing.
#[test]
fn create_folder_matches_the_python() {
    let recs = of("createfolder");
    assert!(!recs.is_empty());
    let mut saw_long_block = false;
    for r in &recs {
        let name = utf8(&field(r, 1));
        let owner = if field(r, 2) == "-" {
            String::new()
        } else {
            utf8(&field(r, 2))
        };
        let count: usize = num(r, 3);
        let parent = if field(r, 4) == "-" {
            Vec::new()
        } else {
            names(r, 4, count)
        };
        let want = unhex(&field(r, 4 + count.max(1)));
        let got = files::build_create_folder(&parent, &name, &owner).expect("encodes");
        assert_eq!(hex(&got), hex(&want), "402 for {name:?} in {parent:?}");

        let back = files::parse_create_folder(&want).expect("parses");
        assert_eq!(back.name, name);
        assert_eq!(back.owner, owner);
        assert_eq!(back.parent, parent);
        saw_long_block |= files::path_block_len(&parent) > 0xFF;
    }
    assert!(
        saw_long_block,
        "no vector with a path block over 255 bytes: the u16 at +0x14 is untested"
    );
}

/// 405 Move To Trash. Every vector's name list is walked, and at least one
/// carries several names of different lengths — one name hides how records are
/// separated, and equal lengths let a wrong stride walk correctly by accident.
#[test]
fn move_to_trash_matches_the_python() {
    let recs = of("fsitems");
    assert!(!recs.is_empty());
    let mut saw_several = false;
    for r in &recs {
        let pcount: usize = num(r, 1);
        let parent = if field(r, 2) == "-" {
            Vec::new()
        } else {
            names(r, 2, pcount)
        };
        let i = 2 + pcount.max(1);
        let ncount: usize = num(r, i);
        let items = names(r, i + 1, ncount);
        let want = unhex(&field(r, i + 1 + ncount));

        let got = files::build_fs_items(&parent, &items).expect("encodes");
        assert_eq!(hex(&got), hex(&want), "405 for {items:?} in {parent:?}");

        let back = files::parse_fs_items(&want).expect("parses");
        assert_eq!(back.parent, parent);
        assert_eq!(back.names, items);
        saw_several |= items.len() > 1;
    }
    assert!(saw_several, "no multi-item vector: the repeat step is untested");
}

/// 407 Move and 403 Create Alias — one body, and the destination is first.
#[test]
fn move_and_alias_match_the_python() {
    let recs = of("fsmove");
    assert!(!recs.is_empty());
    for r in &recs {
        let dcount: usize = num(r, 1);
        let dest = if field(r, 2) == "-" {
            Vec::new()
        } else {
            names(r, 2, dcount)
        };
        let i = 2 + dcount.max(1);
        let pcount: usize = num(r, i);
        let parent = if field(r, i + 1) == "-" {
            Vec::new()
        } else {
            names(r, i + 1, pcount)
        };
        let j = i + 1 + pcount.max(1);
        let ncount: usize = num(r, j);
        let items = names(r, j + 1, ncount);
        let want = unhex(&field(r, j + 1 + ncount));

        let got = files::build_fs_move(&dest, &parent, &items).expect("encodes");
        assert_eq!(hex(&got), hex(&want), "407 {items:?}: {parent:?} -> {dest:?}");

        let back = files::parse_fs_move(&want).expect("parses");
        assert_eq!(back.dest, dest, "the destination is FIRST (§7.3)");
        assert_eq!(back.parent, parent);
        assert_eq!(back.names, items);
    }
}

/// 411 Set File/Folder Info — the rename.
#[test]
fn set_file_info_matches_the_python() {
    let recs = of("setfileinfo");
    assert!(!recs.is_empty());
    for r in &recs {
        let new_name = utf8(&field(r, 1));
        let count: usize = num(r, 2);
        let path = names(r, 3, count);
        let want = unhex(&field(r, 3 + count));

        let got = files::build_set_file_info(&path, &new_name).expect("encodes");
        assert_eq!(hex(&got), hex(&want), "411 {path:?} -> {new_name:?}");

        let back = files::parse_set_file_info(&want).expect("parses");
        assert_eq!(back.path, path);
        assert_eq!(back.new_name, new_name);
        assert_eq!(back.fields, files::SET_FILE_INFO_RENAME);
    }
}

/// 452 File Search.
#[test]
fn file_search_matches_the_python() {
    let recs = of("filesearch");
    assert!(!recs.is_empty());
    for r in &recs {
        let term = if field(r, 1) == "-" {
            String::new()
        } else {
            utf8(&field(r, 1))
        };
        let want = unhex(&field(r, 2));
        assert_eq!(hex(&files::build_file_search(&term)), hex(&want), "452 {term:?}");
        assert_eq!(files::parse_file_search(&want).as_deref(), Some(term.as_str()));
    }
}

/// 453 File Search (R), including the padding that `impl/kdxsrv` was missing.
///
/// The three-hit vector is the load-bearing one: with one hit there is no next
/// record for a missing pad to desynchronise.
#[test]
fn file_search_reply_matches_the_python() {
    let recs = of("searchreply");
    assert!(!recs.is_empty());
    let mut saw_several = false;
    for r in &recs {
        let count: u32 = num(r, 1);
        let want = unhex(&field(r, 2));
        assert_eq!(want.len() % 4, 0, "every 453 record is padded to 4 (§7.9)");

        let (n, hits) = files::parse_file_search_reply(&want).expect("parses");
        assert_eq!(n, count);
        assert_eq!(hits.len() as u32, count, "the walk landed on every record");

        // Round the other way too: what we parsed must rebuild the bytes we
        // were given, which is what says the padding is ours as well as theirs.
        let got = files::build_file_search_reply(&hits).expect("encodes");
        assert_eq!(hex(&got), hex(&want), "453 with {count} hit(s)");
        saw_several |= count > 1;
    }
    assert!(
        saw_several,
        "no multi-hit 453 vector: a missing pad cannot show with one record"
    );
}

/// 415 Upload File, both directions, against the Python's own bytes.
///
/// The encode side is `build_upload_request` and the decode side is
/// `parse_upload_request`, and the vector is what makes the pair non-circular:
/// the bytes come from `impl/kdx/messages.py`, which the vendor's own server
/// accepts (`impl/upload_test.py` round-trips a file byte for byte), so
/// agreeing with them is not agreeing with ourselves.
///
/// The **path offset** is the whole point. Four strings of independent lengths
/// sit between the fixed header and the destination path, so a parser that
/// reads the path at a constant offset lands inside a string; the vectors vary
/// the four lengths on purpose, including a row where two of them are at the
/// `u8` cap.
#[test]
fn upload_request_matches_the_python() {
    let recs = of("uploadrequest");
    assert!(!recs.is_empty());
    let mut saw_a_long_block = false;
    for r in &recs {
        let filename = utf8(&field(r, 1));
        let mime = utf8(&field(r, 2));
        let ftype = if field(r, 3) == "-" {
            String::new()
        } else {
            utf8(&field(r, 3))
        };
        let creator = if field(r, 4) == "-" {
            String::new()
        } else {
            utf8(&field(r, 4))
        };
        let size: u64 = num(r, 5);
        let count: usize = num(r, 6);
        let dest = names(r, 7, count);
        let want = unhex(&field(r, 7 + count.max(1)));

        // Encode: byte for byte what the Python builds.
        let refs: Vec<&str> = dest.iter().map(|s| s.as_str()).collect();
        let req = files::UploadRequest {
            dest: &refs,
            filename: &filename,
            mime: &mime,
            ftype: &ftype,
            creator: &creator,
            size,
            // The Python's own default, so the vector's timestamp bytes are
            // reproduced rather than stamped with now.
            created: 0x0000_03a2_51fd_7b80,
            modified: 0x0000_03a2_51fd_7b80,
        };
        let got = files::build_upload_request(&req).expect("encodes");
        assert_eq!(hex(&got), hex(&want), "415 for {filename:?}");

        // Decode: every field back out, and the path block found by walking
        // rather than by indexing.
        let head = files::parse_upload_request(&want).expect("parses");
        assert_eq!(head.size, size, "415 size for {filename:?}");
        assert_eq!(head.filename, filename);
        assert_eq!(head.mime, mime);
        assert_eq!(head.ftype, ftype);
        assert_eq!(head.creator, creator);
        assert_eq!(head.kind_word, files::KIND_FILE);
        assert_eq!(head.created, 0x0000_03a2_51fd_7b80);
        assert_eq!(head.modified, 0x0000_03a2_51fd_7b80);
        assert_eq!(head.dest.components, dest, "the destination folder");

        // The walk lands exactly on the end of the payload: the strings, the
        // declared block and the header account for every byte. This is
        // docs/HANDOFF.md's rule 4 — a parser that stops early looks fine when you
        // only print the first field.
        assert_eq!(
            head.path_at + head.path_len,
            want.len(),
            "415 for {filename:?}: {} header+strings and {} of path, in {} bytes",
            head.path_at,
            head.path_len,
            want.len()
        );
        // And the declared block is the one `build_path` would produce.
        assert_eq!(
            hex(&want[head.path_at..]),
            hex(&files::build_path(&refs).expect("a block")),
        );
        saw_a_long_block |= head.path_len > 0xff;
    }
    assert!(
        saw_a_long_block,
        "no 415 vector with a path block over 255 bytes: a u8 read of the \
         u16be at +0x46 agrees with a u16be one below 256"
    );
}

/// 416 Upload File (R) — the resume point, at the offset that was wrong for a
/// whole revision (§7.4).
#[test]
fn upload_ready_matches_the_python() {
    let recs = of("uploadready");
    assert!(!recs.is_empty());
    for r in &recs {
        let resume: u64 = num(r, 1);
        let want = unhex(&field(r, 2));
        assert_eq!(want.len(), files::UPLOAD_READY_LEN);
        assert_eq!(hex(&files::build_upload_ready(resume)), hex(&want), "416");
        assert_eq!(files::parse_upload_ready(&want), Some(resume));
        // `[8..16]` stays the "whole range" marker whatever the resume point
        // is — the bytes an earlier parser read as the offset.
        assert_eq!(&want[8..16], &files::DOWNLOAD_WHOLE_FILE);
    }
}
