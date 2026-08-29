//! Get Info, driven through the **real input path** — for an item and for a
//! person, which are one command and two frames.
//!
//! `fileops_window.rs`'s harness, for its reasons; what is different is that
//! this one has to build a **user list** as well as a listing, because the same
//! menu entry appears on both and the shell picks the frame off whichever
//! `Context` it is holding.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{files, ids, menu, Args};
use kdx_net::files::{
    self as netfiles, FileItem, FOLDER_SIZE, KIND_FILE, KIND_FOLDER, SUBTYPE_FILE,
    SUBTYPE_PLAIN_FOLDER,
};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, Label, MenuItem, MouseButton};
use kdx_ui::{Event, Point, Rect, WidgetId};

// =============================================================================
// The harness
// =============================================================================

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

fn folder(name: &str) -> FileItem {
    FileItem {
        size: FOLDER_SIZE,
        created: 0,
        modified: 0,
        kind_word: KIND_FOLDER,
        folder_word: 0,
        id: 0,
        subtype: SUBTYPE_PLAIN_FOLDER,
        name: name.to_string(),
        type_tag: String::new(),
        extra: String::new(),
    }
}

fn file(name: &str, size: u64) -> FileItem {
    FileItem {
        size,
        created: 0,
        modified: 0,
        kind_word: KIND_FILE,
        folder_word: 0,
        id: 0,
        subtype: SUBTYPE_FILE,
        name: name.to_string(),
        type_tag: String::new(),
        extra: String::new(),
    }
}

/// A client with one connection, standing in `Uploads [UL]`, showing one folder
/// and two files whose names are **different lengths** — equal lengths let a
/// wrong row land on the right answer by coincidence.
fn browser(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    home(name);
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let (link, rx) = session::fake_link(1);
    let mut st = ServerState::new(1, "kdxd.local", 4000);
    st.name = "Test Board".to_string();
    st.path = vec!["Uploads [UL]".to_string()];
    st.listing = vec![folder("demos"), file("ab.txt", 2), file("cdefg.txt", 5000)];
    files::sort_listing(&mut st.listing);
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
    sidebar(&mut c, &mut ui, "File Browser");
    assert!(
        ui.windows().window(ids::files_win(1)).is_some(),
        "the browser did not open"
    );
    let _ = sent(&rx);
    (ui, c, rx)
}

/// The rows as the browser draws them: `[ up ]`, then folders, then files.
const UP_ROW: usize = 0;
const FOLDER_ROW: usize = 1;
const CDEFG_ROW: usize = 3;

/// What went to the link, as the frames the KDX worker makes of it: a raw
/// command as it is, and a `FileInfo` as the 409 it becomes.
fn sent(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        match cmd {
            NetCmd::Raw { msgtype, payload } => out.push((msgtype, payload)),
            NetCmd::UserInfo { user_id } => {
                out.push((152, kdx_net::messages::build_get_user_info(user_id).to_vec()))
            }
            NetCmd::FileInfo { path } => out.push((
                netfiles::op::GET_FILE_INFO,
                netfiles::build_path(&path).expect("a §7.3 path"),
            )),
            _ => {}
        }
    }
    out
}

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    // Absolute rect, origin accumulated — a chat tab's widgets sit in a nested
    // panel inside the one Chat window.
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

fn row_y(ui: &Ui, win: WidgetId, list: WidgetId, row: usize) -> i32 {
    let r = rect_of(ui, win, list);
    let h = ui.theme().row_h;
    let y = r.y + h + 1 + row as i32 * h + h / 2;
    assert!(y < r.y + r.h, "row {row} is below the list");
    y
}

fn second_click_row(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    // **x from the list's own rect**, not a constant. The browser's listing
    // starts near the left edge so 60 lands inside it; the server window's user
    // list does not, and a hardcoded 60 opened the CHAT's menu instead — which
    // failed only because this file compares the popup's height against the
    // menu it expected. Without that check it would have picked whatever item
    // sat at the same height and looked like it worked.
    let r = rect_of(ui, win, list);
    let p = Point::new(r.x + 20, row_y(ui, win, list, row));
    if ui.windows().menu_open() {
        let mut dismiss: Vec<Event> = Vec::new();
        ui.mouse_down(win, p, MouseButton::Secondary, &mut dismiss);
        c.on_frame(ui, &dismiss);
    }
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Secondary, &mut ev);
    c.on_frame(ui, &ev);
}

fn menu_y(items: &[MenuItem], row_h: i32, label: &str) -> i32 {
    const PAD: i32 = 4;
    const SEP_H: i32 = 5;
    let mut y = PAD;
    let mut found = None;
    for it in items {
        let step = if it.is_separator() { SEP_H } else { row_h };
        if !it.is_separator() && it.label == label && found.is_none() {
            found = Some(y + step / 2);
        }
        y += step;
    }
    found.unwrap_or_else(|| panic!("no item {label:?}"))
}

fn pick(c: &mut Client, ui: &mut Ui, items: &[MenuItem], label: &str) {
    assert!(ui.windows().menu_open(), "no menu is open");
    ui.measure_popup();
    let (_, h) = ui.windows().popup_size().expect("a measured popup");
    assert_eq!(
        h,
        menu::menu_height(items, ui.theme().row_h),
        "the client opened a menu of a different shape"
    );
    let y = menu_y(items, ui.theme().row_h, label);
    let mut ev: Vec<Event> = Vec::new();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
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

fn sidebar(c: &mut Client, ui: &mut Ui, name: &str) {
    let i = ids::SIDEBAR_ITEMS
        .iter()
        .position(|s| *s == name)
        .expect("a sidebar button");
    click(c, ui, ids::SIDEBAR_WIN, ids::sb_item(i));
}



fn label_text(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id)
        .expect("widget")
        .as_any()
        .downcast_ref::<Label>()
        .expect("a label")
        .text()
        .to_string()
}

/// Second-click a row and pick one of the browser's commands.
fn command_on(c: &mut Client, ui: &mut Ui, row: usize, label: &str) {
    let win = ids::files_win(1);
    let list = ids::files_list(1);
    second_click_row(c, ui, win, list, row);
    let target = match row {
        UP_ROW => None,
        FOLDER_ROW => Some(menu::FileTarget::Folder),
        _ => Some(menu::FileTarget::File),
    };
    let items = menu::files_context_menu(target);
    pick(c, ui, &items, label);
}


// =============================================================================
// Get Info
// =============================================================================

const INFO_WIN: WidgetId = ids::INFO_WIN;
const I_LIST: WidgetId = INFO_WIN + 0x01;
const I_MSG: WidgetId = INFO_WIN + 0x02;

/// The rows the window is showing, as `(field, value)`.
fn rows(ui: &Ui) -> Vec<(String, String)> {
    let w = ui.windows().window(INFO_WIN).expect("the info window");
    find(&w.content, I_LIST)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView")
        .rows()
        .iter()
        .map(|r| (r[0].as_str().to_string(), r[1].as_str().to_string()))
        .collect()
}

fn value(ui: &Ui, field: &str) -> String {
    rows(ui)
        .into_iter()
        .find(|(k, _)| k == field)
        .unwrap_or_else(|| panic!("no {field:?} row in {:?}", rows(ui)))
        .1
}

/// **A 409 goes out, the window opens before the answer, and the 410 fills it.**
#[test]
fn get_info_on_a_file_asks_409_and_shows_the_410() {
    let (mut ui, mut c, rx) = browser("info_file");
    command_on(&mut c, &mut ui, CDEFG_ROW, "Get Info");

    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, netfiles::op::GET_FILE_INFO);
    assert_eq!(
        netfiles::parse_path_strict(&out[0].1),
        Some(vec!["Uploads [UL]".to_string(), "cdefg.txt".to_string()]),
        "a 409 takes the item's OWN full path, and the one that was clicked"
    );

    // The window is up before the reply, saying what it asked — a command that
    // showed nothing until the server answered would look like it did nothing.
    assert!(ui.windows().window(INFO_WIN).is_some(), "nothing opened");
    assert!(
        label_text(&ui, INFO_WIN, I_MSG).contains("cdefg.txt"),
        "the window does not say what it asked about"
    );

    // A 410 for that file, with a type tag the LISTING did not carry — which is
    // the whole reason a 409 exists (§7.3).
    let mut item = file("cdefg.txt", 5_000);
    item.type_tag = "exttype/txt".to_string();
    deliver(&mut c, &mut ui, netfiles::op::FILE_INFO, netfiles::build_file_info(&item));
    c.on_frame(&mut ui, &[]);

    assert_eq!(value(&ui, "Name"), "cdefg.txt");
    assert_eq!(value(&ui, "Kind"), "File");
    assert_eq!(value(&ui, "Type"), "exttype/txt", "the tag a 401 left blank");
    assert_eq!(value(&ui, "Where"), "/Uploads [UL]");
    assert!(value(&ui, "Size").contains("4.9"), "{:?}", value(&ui, "Size"));
}

/// A folder's size is not drawn as a number.
///
/// §6.3: every folder in every capture reports 4096, which is not its size.
/// Showing "4.0 KB" would be this client presenting a constant as a fact.
#[test]
fn a_folders_reported_size_is_not_drawn_as_one() {
    let (mut ui, mut c, rx) = browser("info_folder");
    command_on(&mut c, &mut ui, FOLDER_ROW, "Get Info");
    let _ = sent(&rx);
    let mut item = folder("demos");
    item.type_tag = "folder".to_string();
    deliver(&mut c, &mut ui, netfiles::op::FILE_INFO, netfiles::build_file_info(&item));
    c.on_frame(&mut ui, &[]);

    assert_eq!(value(&ui, "Kind"), "Folder");
    assert_eq!(
        value(&ui, "Size"),
        "—",
        "a folder's 4096 is §6.3's constant, not its size"
    );
}

/// **The same menu entry on the user list sends a 152 instead.**
#[test]
fn get_info_on_a_user_asks_152_and_shows_the_153() {
    let (mut ui, mut c, rx) = browser("info_user");

    // A user list, delivered the way one arrives.
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Users(vec![kdx_net::messages::UserRecord {
                user_id: 3,
                name: "DaveNick".to_string(),
                ..Default::default()
            }]),
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);

    // Second-click the user list and pick the same command.
    let win = ids::CHAT_WIN;
    let list = ids::user_list(1);
    second_click_row(&mut c, &mut ui, win, list, 0);
    let items = menu::user_context_menu(Some(0));
    pick(&mut c, &mut ui, &items, "Get Info");

    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, 152, "the user list's Get Info is a 152");
    assert_eq!(
        kdx_net::messages::parse_get_user_info(&out[0].1),
        Some(3),
        "and it names the user that was clicked"
    );

    deliver(
        &mut c,
        &mut ui,
        153,
        kdx_net::messages::build_user_info(&kdx_net::messages::UserInfo {
            user_id: 3,
            connected: 0x0000_03a2_6135_dce5,
            second: 0,
            last_active: 0x0000_03a2_6135_e86f,
            address: "127.0.0.1:47604".to_string(),
            nickname: "DaveNick".to_string(),
            realname: "Zed Realname".to_string(),
            login: "admin".to_string(),
            class_name: "Guest".to_string(),
        }),
    );
    c.on_frame(&mut ui, &[]);

    // The five strings in the right rows — the mapping §6.7b needed a special
    // capture to pin, so a window that swapped two of them would be showing
    // somebody the wrong account.
    assert_eq!(value(&ui, "Nickname"), "DaveNick");
    assert_eq!(value(&ui, "Login"), "admin");
    assert_eq!(value(&ui, "Real name"), "Zed Realname");
    assert_eq!(value(&ui, "Account class"), "Guest");
    assert_eq!(value(&ui, "Address"), "127.0.0.1:47604");
    assert!(
        value(&ui, "Last active").contains("likely"),
        "§6.7b calls that field LIKELY and the window must not present it as fact"
    );
}

/// A reply for something the window is not waiting for does not fill it in.
#[test]
fn a_reply_for_another_subject_does_not_land() {
    let (mut ui, mut c, rx) = browser("info_wrong");
    command_on(&mut c, &mut ui, CDEFG_ROW, "Get Info");
    let _ = sent(&rx);

    // A 153 arrives while a 410 is what was asked for.
    deliver(
        &mut c,
        &mut ui,
        153,
        kdx_net::messages::build_user_info(&kdx_net::messages::UserInfo {
            user_id: 3,
            nickname: "Somebody Else".to_string(),
            ..Default::default()
        }),
    );
    c.on_frame(&mut ui, &[]);
    assert!(
        rows(&ui).is_empty(),
        "a 153 filled a window that asked a 409: {:?}",
        rows(&ui)
    );
}

/// A refusal is shown, and somebody else's ack is not mistaken for one.
#[test]
fn a_refusal_is_shown_and_another_opcodes_ack_is_ignored() {
    let (mut ui, mut c, rx) = browser("info_refused");
    command_on(&mut c, &mut ui, CDEFG_ROW, "Get Info");
    let _ = sent(&rx);
    let asked = label_text(&ui, INFO_WIN, I_MSG);

    // The ack of the 100 every session sends at login: a type-1 `0/0` like any
    // other, and §7.10's opcode at +0x04 is all that separates them.
    deliver(&mut c, &mut ui, 1, kdx_net::messages::build_error(0, 0, 100));
    c.on_frame(&mut ui, &[]);
    assert_eq!(
        label_text(&ui, INFO_WIN, I_MSG),
        asked,
        "somebody else's ack changed the window"
    );

    deliver(
        &mut c,
        &mut ui,
        1,
        kdx_net::messages::build_error(3, 103, netfiles::op::GET_FILE_INFO),
    );
    c.on_frame(&mut ui, &[]);
    assert!(
        label_text(&ui, INFO_WIN, I_MSG).contains("not there"),
        "a 3/103 is not reported: {:?}",
        label_text(&ui, INFO_WIN, I_MSG)
    );
}

fn deliver(c: &mut Client, ui: &mut Ui, msgtype: u32, payload: Vec<u8>) {
    c.sender().send(Inbound { server: 1, ev: NetEvent::Frame { msgtype, payload } }).unwrap();
    c.on_frame(ui, &[]);
}
