//! The §7.8 Folder Access editor, driven through the **real input path**.
//!
//! `fileops_window.rs`'s harness, minus the file browser: this window is opened
//! from the Commands menu rather than from a list, so what has to be driven is
//! the sidebar and the window's own controls.
//!
//! # The two things most likely to be wrong, and why
//!
//! **The identifying name.** An 1105 carries a third string saying which item
//! it edits, so the record's own name field can be the *new* name. A window
//! that sent the Name box as the identifier would look for a name that does not
//! exist yet and rename nothing — and would look correct in every test that
//! never renames.
//!
//! **The write-back on a class change.** The fifteen check boxes show one
//! class's mask. Switching class redraws them, so unless the boxes are folded
//! back into the record first, ticking class 1's boxes and then looking at
//! class 2 silently throws class 1's edits away.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_net::folder::{self as wire, FolderAccess};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, CheckBox, Label, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::FOLDER_ACL_WIN;
const F_ITEMS: WidgetId = WIN + 0x01;
const F_CLASSES: WidgetId = WIN + 0x02;
const F_NAME: WidgetId = WIN + 0x03;
const F_DESC: WidgetId = WIN + 0x04;
const F_STATUS: WidgetId = WIN + 0x05;
const F_REFRESH: WidgetId = WIN + 0x06;
const F_NEW: WidgetId = WIN + 0x07;
const F_SAVE: WidgetId = WIN + 0x08;
const F_DELETE: WidgetId = WIN + 0x09;
const F_PRIV: WidgetId = WIN + 0x20;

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

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = rect_of(ui, win, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn double_click_row(c: &mut Client, ui: &mut Ui, list: WidgetId, row: usize) {
    let r = rect_of(ui, WIN, list);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    for _ in 0..2 {
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(WIN, p, &mut ev);
        ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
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

fn set_field(ui: &mut Ui, id: WidgetId, text: &str) {
    let w = ui.windows_mut().window_mut(WIN).expect("window");
    widget_mut::<TextField>(w.content_mut(), id)
        .expect("a field")
        .set_value(text);
}

fn label_text(ui: &Ui, id: WidgetId) -> String {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, id)
        .expect("widget")
        .as_any()
        .downcast_ref::<Label>()
        .expect("a label")
        .text()
        .to_string()
}

fn box_at(ui: &Ui, i: usize) -> bool {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, F_PRIV + i as WidgetId)
        .expect("a check box")
        .as_any()
        .downcast_ref::<CheckBox>()
        .expect("a CheckBox")
        .is_checked()
}

fn toggle(c: &mut Client, ui: &mut Ui, name: &str) {
    let i = wire::FOLDER_PRIVILEGES
        .iter()
        .position(|p| *p == name)
        .expect("a privilege");
    click(c, ui, WIN, F_PRIV + i as WidgetId);
}

/// An item as a 1107 lists it — no masks, which is why an editor follows up
/// with a 1103.
fn listed(id: u32, folder_id: u32, name: &str) -> FolderAccess {
    FolderAccess {
        id,
        folder_id,
        name: name.to_string(),
        description: format!("the {name} folder"),
        ..Default::default()
    }
}

/// Open the window and answer the two requests it makes.
fn editor(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    let (mut ui, mut c, rx) = client(name);
    // **The SERVER menu, not Commands.** `Folder Access…` is one of the
    // per-server administration commands, which is where the vendor puts it —
    // and it is the sidebar's server row that opens that menu.
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::SB_SERVER);
    // Rebuilt with the same `Facts` the client used, so the height check below
    // is comparing the popup against the menu it actually opened.
    let rows = [kdx_gui::menu::ServerRow {
        label: "Test Board (kdxd.local:4000)",
        name: "Test Board",
        users: 0,
        up: true,
    }];
    let items = kdx_gui::menu::server_menu(&kdx_gui::menu::Facts {
        servers: &rows,
        active: Some(0),
        scale: 1.0,
        has_greeting: false,
        avail_h: ui.windows().screen().1,
        row_h: ui.theme().row_h,
    });
    let y = {
        const PAD: i32 = 4;
        const SEP_H: i32 = 5;
        let row_h = ui.theme().row_h;
        let mut y = PAD;
        let mut found = None;
        for it in &items {
            let step = if it.is_separator() { SEP_H } else { row_h };
            if !it.is_separator() && it.label == "Folder Access…" && found.is_none() {
                found = Some(y + step / 2);
            }
            y += step;
        }
        found.expect("Folder Access… is in the server menu")
    };
    let mut ev: Vec<Event> = Vec::new();
    ui.measure_popup();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert!(
        ui.windows().window(WIN).is_some(),
        "Folder Access… opened nothing"
    );
    (ui, c, rx)
}

// =============================================================================

/// Opening asks for both halves: the items and the class names.
#[test]
fn opening_asks_for_the_items_and_the_class_names() {
    let (mut ui, mut c, rx) = editor("acl_open");
    let out = sent(&rx);
    let ops: Vec<u32> = out.iter().map(|(t, _)| *t).collect();
    assert!(
        ops.contains(&wire::op::GET_LIST),
        "no 1106 went out: {ops:?}"
    );
    assert!(
        ops.contains(&505),
        "no 505 went out — the grid would show privileges of a NUMBER: {ops:?}"
    );

    // A 1107 fills the list.
    deliver(
        &mut c,
        &mut ui,
        wire::op::LIST,
        wire::build_folder_access_list(&[
            listed(1, 0, "[Default]"),
            listed(0, 43, "UL"),
            listed(2, 44, "DB"),
        ]),
    );
    let w = ui.windows().window(WIN).expect("window");
    let lv = find(&w.content, F_ITEMS)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView");
    assert_eq!(lv.rows().len(), 3);
    assert_eq!(lv.rows()[1][0].as_str(), "UL");
    assert_eq!(lv.rows()[1][1].as_str(), "43", "the linked folder id");
}

/// Double-clicking an item asks for it by its **raw name** — §7.8's table says
/// 1103 takes the name with no length prefix and no path block.
#[test]
fn opening_an_item_sends_a_1103_with_the_raw_name() {
    let (mut ui, mut c, rx) = editor("acl_load");
    deliver(
        &mut c,
        &mut ui,
        wire::op::LIST,
        wire::build_folder_access_list(&[listed(1, 0, "[Default]"), listed(0, 43, "UL")]),
    );
    let _ = sent(&rx);
    double_click_row(&mut c, &mut ui, F_ITEMS, 1);
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, wire::op::GET);
    assert_eq!(out[0].1, b"UL", "the raw name, not a length-prefixed string");
}

/// A 1104 fills the grid, and switching class redraws it from the same record
/// with no round trip.
#[test]
fn the_grid_shows_the_selected_classs_mask() {
    let (mut ui, mut c, rx) = editor("acl_grid");
    deliver(
        &mut c,
        &mut ui,
        506,
        class_list(&["Administrator", "User", "Guest"]),
    );
    let mut item = listed(0, 43, "UL");
    item.set_mask_for_class(0, wire::FOLDER_ALL);
    item.set_mask_for_class(1, wire::folder_privilege_mask(&["see_folder", "read_files"]));
    deliver(
        &mut c, &mut ui, wire::op::INFO, wire::build_folder_access_info(&item));
    let _ = sent(&rx);

    // Class 0 is selected by default: everything ticked.
    assert!(box_at(&ui, 0), "see_folder for class 0");
    assert!(box_at(&ui, 11), "delete_items for class 0");

    // Class 1: two ticked and the rest clear, and NOTHING on the wire.
    double_click_row(&mut c, &mut ui, F_CLASSES, 1);
    assert!(sent(&rx).is_empty(), "switching class sent a frame");
    assert!(box_at(&ui, 0), "see_folder for class 1");
    assert!(!box_at(&ui, 1), "see_folder_content is clear for class 1");
    assert!(box_at(&ui, 2), "read_files for class 1");
    assert!(!box_at(&ui, 11), "delete_items is clear for class 1");
}

/// **Edits survive a class change**, which they only can if the boxes are
/// folded back into the record before the grid is redrawn.
#[test]
fn ticking_a_box_then_changing_class_keeps_the_edit() {
    let (mut ui, mut c, rx) = editor("acl_writeback");
    deliver(
        &mut c, &mut ui, 506, class_list(&["Administrator", "User", "Guest"]));
    let mut item = listed(0, 43, "UL");
    item.set_mask_for_class(0, wire::FOLDER_ALL);
    deliver(
        &mut c, &mut ui, wire::op::INFO, wire::build_folder_access_info(&item));

    // Grant delete_items to class 1, then look at class 2, then come back.
    double_click_row(&mut c, &mut ui, F_CLASSES, 1);
    assert!(
        !box_at(&ui, 11),
        "class 1 starts with nothing — if this is already ticked the grid is \
         still showing class 0 and the rest of this test proves nothing"
    );
    toggle(&mut c, &mut ui, "delete_items");
    assert!(box_at(&ui, 11), "the box did not tick");
    double_click_row(&mut c, &mut ui, F_CLASSES, 2);
    assert!(!box_at(&ui, 11), "class 2 has it too?");
    double_click_row(&mut c, &mut ui, F_CLASSES, 1);
    assert!(
        box_at(&ui, 11),
        "class 1's edit was thrown away by looking at class 2"
    );

    // And it reaches the wire.
    let _ = sent(&rx);
    click(&mut c, &mut ui, WIN, F_SAVE);
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, wire::op::SET);
    let (saved, _) = wire::parse_set_folder_access(&out[0].1).expect("parses");
    assert!(
        wire::folder_allows(saved.mask_for_class(1), "delete_items"),
        "class 1's grant is not in the 1105"
    );
    assert_eq!(
        saved.mask_for_class(0),
        wire::FOLDER_ALL,
        "and the other 31 masks came through untouched"
    );
}

/// **A rename identifies the item by the name it was LOADED under.**
#[test]
fn a_rename_identifies_the_old_name_and_carries_the_new_one() {
    let (mut ui, mut c, rx) = editor("acl_rename");
    let item = listed(7, 5, "TEAM");
    deliver(
        &mut c, &mut ui, wire::op::INFO, wire::build_folder_access_info(&item));
    let _ = sent(&rx);

    set_field(&mut ui, F_NAME, "SQUAD");
    set_field(&mut ui, F_DESC, "renamed");
    click(&mut c, &mut ui, WIN, F_SAVE);

    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, wire::op::SET, "a loaded item is an 1105");
    let (saved, ident) = wire::parse_set_folder_access(&out[0].1).expect("parses");
    assert_eq!(saved.name, "SQUAD", "the record carries the NEW name");
    assert_eq!(
        ident, "TEAM",
        "and the identifier is the OLD one — sending the Name box here would \
         look for a name that does not exist yet and rename nothing"
    );
    assert_eq!(saved.id, 7, "the id came back from the 1104");
    assert_eq!(saved.description, "renamed");
}

/// **New** makes the next Save a 1100, with no identifier.
#[test]
fn new_then_save_sends_a_1100() {
    let (mut ui, mut c, rx) = editor("acl_new");
    // Load one first, so a stale record would show up.
    deliver(
        &mut c,
        &mut ui,
        wire::op::INFO,
        wire::build_folder_access_info(&listed(7, 5, "TEAM")),
    );
    click(&mut c, &mut ui, WIN, F_NEW);
    let _ = sent(&rx);

    set_field(&mut ui, F_NAME, "FRESH");
    click(&mut c, &mut ui, WIN, F_SAVE);
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, wire::op::CREATE, "a new item is a 1100");
    let (made, ident) = wire::parse_set_folder_access(&out[0].1).expect("parses");
    assert_eq!(made.name, "FRESH");
    assert!(ident.is_empty(), "a create identifies nothing");
    assert_eq!(made.id, 0, "the server assigns the id, not the client");

    // An empty name is refused here rather than on the wire.
    click(&mut c, &mut ui, WIN, F_NEW);
    let _ = sent(&rx);
    click(&mut c, &mut ui, WIN, F_SAVE);
    assert!(sent(&rx).is_empty(), "an unnamed item reached the wire");
    assert!(!label_text(&ui, F_STATUS).is_empty(), "and nothing said why");
}

/// Delete takes the loaded item's raw name, and refuses when nothing is loaded.
#[test]
fn delete_sends_a_1101_for_the_loaded_item() {
    let (mut ui, mut c, rx) = editor("acl_delete");
    // Opening sent a 1106 and a 505; drain them, or "nothing was sent" is a
    // statement about the wrong two frames.
    let _ = sent(&rx);
    click(&mut c, &mut ui, WIN, F_DELETE);
    assert!(sent(&rx).is_empty(), "Delete with nothing loaded sent a frame");

    deliver(
        &mut c,
        &mut ui,
        wire::op::INFO,
        wire::build_folder_access_info(&listed(7, 5, "TEAM")),
    );
    let _ = sent(&rx);
    click(&mut c, &mut ui, WIN, F_DELETE);
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, wire::op::DELETE);
    assert_eq!(out[0].1, b"TEAM");

    // The 1102 that answers it re-lists rather than guessing.
    let _ = sent(&rx);
    deliver(
        &mut c,
        &mut ui,
        wire::op::DELETED,
        wire::build_folder_access_deleted(7).to_vec(),
    );
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "the 1102 sent no 1106: {out:?}");
    assert_eq!(out[0].0, wire::op::GET_LIST);
}

/// A refusal names the bit rather than saying "access denied".
#[test]
fn a_refusal_names_the_privilege_that_gates_the_table() {
    let (mut ui, mut c, rx) = editor("acl_denied");
    let _ = sent(&rx);
    deliver(
        &mut c,
        &mut ui,
        1,
        kdx_net::messages::build_error(1, 20, wire::op::GET_LIST),
    );
    let line = label_text(&ui, F_STATUS);
    assert!(
        line.contains("0x10") && line.contains("Administrator"),
        "the refusal does not say which privilege: {line:?}"
    );
    // Refresh still works as a command.
    click(&mut c, &mut ui, WIN, F_REFRESH);
    let out = sent(&rx);
    assert_eq!(out[0].0, wire::op::GET_LIST);
}

/// A 506 payload, the shape `kdx-server`'s `build_account_class_list` writes.
///
/// **506 and not 505.** 505 is the request and 506 is the reply; delivering the
/// request's number left the class list empty, so clicking a class row did
/// nothing and the grid went on showing class 0 — which read as "the grid does
/// not follow the selection" rather than as "there are no classes".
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
