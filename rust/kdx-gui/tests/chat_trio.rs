//! The chat trio and Delete Message, through the **real input path**.
//!
//! # The three traps this file exists for
//!
//! **The flags word.** A 220 Set Chat that rebuilds its record from the
//! controls zeroes `+0x28`, which silently un-voices a voice room. The form has
//! to round-trip the 219 it was filled from.
//!
//! **Three masks, not three levels.** A newsgroup's two masks collapse into
//! three levels because post-without-read is meaningless; a room's three are
//! independent — join-without-send is a lecture — and carrying the newsgroup's
//! UI across would make that room unreachable.
//!
//! **The 216's token.** A 211 after a 200 is addressed by the word at `+0x08`
//! of the 216, which is the first word of the chat's token and not a chat id
//! from a 215.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, CheckBox, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

fn home(name: &str) {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d));
}

fn ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

fn client(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    home(name);
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let (link, rx) = session::fake_link(1);
    let mut st = ServerState::new(1, "kdxd.local", 4000);
    st.name = "Test Board".to_string();
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Opened {
                host: "kdxd.local".to_string(),
                port: 4000,
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);
    (ui, c, rx)
}

fn sent(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        if let NetCmd::Raw { msgtype, payload } = cmd {
            out.push((msgtype, payload));
        }
    }
    out
}


const EDIT: WidgetId = ids::ROOM_EDIT_WIN;
const E_CLASSES: WidgetId = EDIT + 0x01;
const E_NAME: WidgetId = EDIT + 0x02;
const E_SAVE: WidgetId = EDIT + 0x05;
const E_PRIVATE: WidgetId = EDIT + 0x07;
const E_VOICE: WidgetId = EDIT + 0x08;
const E_MASK: WidgetId = EDIT + 0x10;

const ROOM_DEL: WidgetId = ids::ROOM_DELETE_WIN;
const RD_OK: WidgetId = ROOM_DEL + 0x03;
const RD_CANCEL: WidgetId = ROOM_DEL + 0x04;

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    // Absolute rect, origin accumulated through the tree — a chat tab's widgets
    // live in a nested panel inside the one Chat window.
    use kdx_ui::Widget;
    fn walk(node: &dyn Widget, id: WidgetId, ox: i32, oy: i32) -> Option<Rect> {
        let r = node.base().rect;
        let (ax, ay) = (ox + r.x, oy + r.y);
        if node.base().id == id {
            return Some(Rect::new(ax, ay, r.w, r.h));
        }
        for c in node.base().children.iter() {
            if let Some(f) = walk(c.as_ref(), id, ax, ay) {
                return Some(f);
            }
        }
        None
    }
    let w = ui.windows().window(win).expect("window");
    walk(&w.content, id, 0, 0).expect("widget")
}

fn click_in(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = rect_of(ui, win, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn double_row(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    let r = rect_of(ui, win, list);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    for _ in 0..2 {
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(win, p, &mut ev);
        ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
        c.on_frame(ui, &ev);
    }
}

fn deliver(c: &mut Client, ui: &mut Ui, msgtype: u32, payload: Vec<u8>) {
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame { msgtype, payload },
        })
        .unwrap();
    c.on_frame(ui, &[]);
}

fn box_on(ui: &Ui, win: WidgetId, id: WidgetId) -> bool {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id)
        .expect("a check box")
        .as_any()
        .downcast_ref::<CheckBox>()
        .expect("a CheckBox")
        .is_checked()
}

fn class_list(names: &[&str]) -> Vec<u8> {
    let mut out = (names.len() as u32).to_be_bytes().to_vec();
    for n in names {
        let b = n.as_bytes();
        let mut rec = vec![0u8; 0x30];
        rec[0x2c] = b.len() as u8;
        rec.extend_from_slice(b);
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        out.extend_from_slice(&rec);
    }
    out
}

/// A voice room whose three masks differ, so a UI that conflated them shows up.
fn a_room() -> kdx_net::messages::ChatInfo {
    kdx_net::messages::ChatInfo {
        chat_id: 9,
        token: 0,
        join_mask: kdx_net::news::class_mask(&[0, 1, 2]),
        send_mask: kdx_net::news::class_mask(&[0, 1]),
        topic_mask: kdx_net::news::class_mask(&[0]),
        flags: kdx_net::messages::CHAT_FLAG_VOICE as u16,
        name: "Voice Chat".to_string(),
        description: "talk to anyone who joins".to_string(),
    }
}

/// Open Room Settings by calling the module, then answer its two requests.
fn settings(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    let (mut ui, mut c, rx) = client(name);
    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::roomedit::open(&mut ui, 1, 9, "Voice Chat", &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);
    deliver(&mut c, &mut ui, 506, class_list(&["Administrator", "User", "Guest"]));
    deliver(
        &mut c,
        &mut ui,
        219,
        kdx_net::messages::build_chat_info(&a_room()),
    );
    (ui, c, rx)
}

// =============================================================================

/// **The three masks are independent and are shown per class.**
#[test]
fn the_three_masks_are_independent() {
    let (mut ui, mut c, _rx) = settings("room_masks");

    // Class 0 holds all three.
    for i in 0..3 {
        assert!(box_on(&ui, EDIT, E_MASK + i), "class 0 mask {i}");
    }
    // Class 1 may join and send and NOT set the topic — the combination a
    // three-level control could not express.
    double_row(&mut c, &mut ui, EDIT, E_CLASSES, 1);
    assert!(box_on(&ui, EDIT, E_MASK), "class 1 may join");
    assert!(box_on(&ui, EDIT, E_MASK + 1), "class 1 may send");
    assert!(!box_on(&ui, EDIT, E_MASK + 2), "class 1 may NOT set the topic");
    // Class 2 may join and not send: a lecture, and the other combination the
    // newsgroup's levels would have collapsed.
    double_row(&mut c, &mut ui, EDIT, E_CLASSES, 2);
    assert!(box_on(&ui, EDIT, E_MASK), "class 2 may join");
    assert!(!box_on(&ui, EDIT, E_MASK + 1), "class 2 may NOT send");
}

/// **A 220 keeps the flags word**, which is what makes a voice room one.
#[test]
fn saving_keeps_the_flags_word() {
    let (mut ui, mut c, rx) = settings("room_flags");
    assert!(box_on(&ui, EDIT, E_VOICE), "the 219 said this is a voice room");
    assert!(!box_on(&ui, EDIT, E_PRIVATE));
    let _ = sent(&rx);

    // Save without touching anything.
    click_in(&mut c, &mut ui, EDIT, E_SAVE);
    let out = sent(&rx);
    let (t, body) = out.iter().find(|(t, _)| *t == 220).expect("a 220 went out");
    assert_eq!(*t, 220);
    let back = kdx_net::messages::parse_chat_info(body).expect("parses");
    assert_eq!(
        u32::from(back.flags) & kdx_net::messages::CHAT_FLAG_VOICE,
        kdx_net::messages::CHAT_FLAG_VOICE,
        "the 220 un-voiced the room — the flags word was rebuilt instead of \
         round-tripped"
    );
    assert_eq!(back.chat_id, 9, "and it names the room");
    assert_eq!(back.join_mask, a_room().join_mask, "the masks came through");
    assert_eq!(back.send_mask, a_room().send_mask);
    assert_eq!(back.topic_mask, a_room().topic_mask);
}

/// Ticking a box for one class survives looking at another.
#[test]
fn a_mask_edit_survives_a_class_change() {
    let (mut ui, mut c, rx) = settings("room_writeback");
    double_row(&mut c, &mut ui, EDIT, E_CLASSES, 2);
    assert!(!box_on(&ui, EDIT, E_MASK + 1), "class 2 starts unable to send");
    click_in(&mut c, &mut ui, EDIT, E_MASK + 1);
    double_row(&mut c, &mut ui, EDIT, E_CLASSES, 0);
    double_row(&mut c, &mut ui, EDIT, E_CLASSES, 2);
    assert!(
        box_on(&ui, EDIT, E_MASK + 1),
        "class 2's grant was thrown away by looking at class 0"
    );
    let _ = sent(&rx);
    click_in(&mut c, &mut ui, EDIT, E_SAVE);
    let out = sent(&rx);
    let (_, body) = out.iter().find(|(t, _)| *t == 220).expect("a 220");
    let back = kdx_net::messages::parse_chat_info(body).expect("parses");
    assert!(
        back.send_mask & kdx_net::news::class_mask(&[2]) != 0,
        "class 2's send grant is not in the 220"
    );
}

/// The private and voice boxes reach the flags word.
#[test]
fn the_two_flag_boxes_reach_the_wire() {
    let (mut ui, mut c, rx) = settings("room_toggle");
    click_in(&mut c, &mut ui, EDIT, E_PRIVATE);
    click_in(&mut c, &mut ui, EDIT, E_VOICE);
    let _ = sent(&rx);
    click_in(&mut c, &mut ui, EDIT, E_SAVE);
    let out = sent(&rx);
    let (_, body) = out.iter().find(|(t, _)| *t == 220).expect("a 220");
    let back = kdx_net::messages::parse_chat_info(body).expect("parses");
    let f = u32::from(back.flags);
    assert_eq!(f & kdx_net::messages::CHAT_FLAG_PRIVATE, 1, "private went on");
    assert_eq!(f & kdx_net::messages::CHAT_FLAG_VOICE, 0, "voice went off");
}

/// A 219 for another room does not fill this form in.
#[test]
fn a_219_for_another_room_is_ignored() {
    let (mut ui, mut c, _rx) = client("room_wrong");
    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::roomedit::open(&mut ui, 1, 9, "Voice Chat", &mut ev);
    c.on_frame(&mut ui, &ev);
    let mut other = a_room();
    other.chat_id = 77;
    other.name = "Somewhere Else".to_string();
    deliver(&mut c, &mut ui, 219, kdx_net::messages::build_chat_info(&other));
    let w = ui.windows().window(EDIT).expect("window");
    let name = find(&w.content, E_NAME)
        .expect("the name field")
        .as_any()
        .downcast_ref::<TextField>()
        .expect("a field")
        .value()
        .to_string();
    assert!(
        name.is_empty(),
        "a 219 for room 77 filled the form for room 9: {name:?}"
    );
}

/// Delete Room asks first, and Cancel is the default.
#[test]
fn delete_room_asks_and_then_sends_a_201() {
    let (mut ui, mut c, rx) = client("room_delete");
    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::rooms::open_delete(&mut ui, 1, 9, "Voice Chat", &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);

    click_in(&mut c, &mut ui, ROOM_DEL, RD_CANCEL);
    assert!(sent(&rx).is_empty(), "Cancel sent a 201");

    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::rooms::open_delete(&mut ui, 1, 9, "Voice Chat", &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);
    click_in(&mut c, &mut ui, ROOM_DEL, RD_OK);
    let out: Vec<NetCmd> = rx.try_iter().collect();
    match &out[0] {
        NetCmd::Raw { msgtype, payload } => {
            assert_eq!(*msgtype, 201);
            assert_eq!(payload.as_slice(), &9u32.to_be_bytes(), "a bare u32be chat id");
        }
        other => panic!("expected a raw 201 first, got {other:?}"),
    }
    // A 221 goes to the room's MEMBERS only, so a client that was not in it has
    // to re-list — a `RoomList`, which the KDX worker sends as a 214.
    assert!(
        out.iter().any(|c| matches!(c, NetCmd::RoomList)),
        "no room-list request followed the 201: {out:?}"
    );
}

/// Invite To New Chat… is one command to the session, naming the person.
///
/// The 200 → 216 → 211 dance — **the 216's token is what the 211 is
/// addressed by** — is the KDX worker's now (`session::drain_cmds`, tested
/// there with a loopback server), because the worker is the one thing that
/// sees the 216; a Hotline worker makes a single 112 of the same command.
#[test]
fn invite_to_new_chat_is_one_command_naming_the_person() {
    let (mut ui, mut c, rx) = client("private_chat");
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Users(vec![kdx_net::messages::UserRecord {
                user_id: 12,
                name: "Friend".to_string(),
                ..Default::default()
            }]),
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);

    // Second-click the user list and pick the command.
    let win = ids::CHAT_WIN;
    let list = ids::user_list(1);
    let r = rect_of(&ui, win, list);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Secondary, &mut ev);
    c.on_frame(&mut ui, &ev);
    let items = kdx_gui::menu::user_context_menu(Some(0));
    ui.measure_popup();
    let y = {
        const PAD: i32 = 4;
        const SEP_H: i32 = 5;
        let row_h = ui.theme().row_h;
        let mut y = PAD;
        let mut found = None;
        for it in &items {
            let step = if it.is_separator() { SEP_H } else { row_h };
            if !it.is_separator() && it.label == "Invite To New Chat…" && found.is_none() {
                found = Some(y + step / 2);
            }
            y += step;
        }
        found.expect("Invite To New Chat… is on the user menu")
    };
    let mut ev: Vec<Event> = Vec::new();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);

    let out: Vec<NetCmd> = rx.try_iter().collect();
    assert_eq!(out.len(), 1, "one command: {out:?}");
    assert!(
        matches!(out[0], NetCmd::NewPrivateChat { invite: 12 }),
        "a private room for the person who was clicked: {out:?}"
    );
    // Nothing is sent by the shell when the 216 lands: that half moved to
    // the worker with the first.
    deliver(
        &mut c,
        &mut ui,
        216,
        kdx_net::messages::build_chat_window_info(0xDEAD_BEEF, "Private", &[], 0),
    );
    assert!(sent(&rx).is_empty(), "the shell answered a 216 itself");
}
