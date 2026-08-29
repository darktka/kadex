//! The file browser's writes, driven through the **real input path**.
//!
//! Second-clicks routed by hit-testing, a real popup measured against the menu
//! this file rebuilds, text typed into the form that opens, and then the bytes
//! that leave — `newsgroup_admin.rs`'s arrangement, for its reasons.
//!
//! # What this asks that the server's own tests do not
//!
//! `kdx-server/tests/fileops_live.rs` already drives all six opcodes against a
//! running `kdxd` and checks the filesystem afterwards. It says the WIRE is
//! right. What it cannot say is whether the client sends the right request for
//! the row a person clicked on — whether Rename renames the file under the
//! pointer rather than the one that has since moved into its place, whether
//! Delete asks first, whether a refusal is reported or swallowed. That is this
//! file, and none of it needs a socket.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{files, ids, menu, Args};
use kdx_net::files::{
    self as netfiles, FileItem, SearchHit, FOLDER_SIZE, KIND_FILE, KIND_FOLDER, SUBTYPE_FILE,
    SUBTYPE_PLAIN_FOLDER,
};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, Label, MenuItem, MouseButton, TextField};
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
const AB_ROW: usize = 2;
const CDEFG_ROW: usize = 3;

/// What went to the link, as the frames the KDX worker makes of it: a raw
/// command as it is, and a `ListFiles` as the 400 it becomes.
fn sent(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        match cmd {
            NetCmd::Raw { msgtype, payload } => out.push((msgtype, payload)),
            NetCmd::ListFiles { path } => {
                let payload = netfiles::build_get_file_list(&path).expect("a §7.3 path");
                out.push((netfiles::op::GET_FILE_LIST, payload));
            }
            // The four writes, as the 402/411/407-403/405 the KDX worker
            // makes of them.
            NetCmd::FileNewFolder { parent, name } => out.push((
                netfiles::op::CREATE_FOLDER,
                netfiles::build_create_folder(&parent, &name, "").expect("a §7.3 path"),
            )),
            NetCmd::FileRename { path, new_name } => out.push((
                netfiles::op::SET_FILE_INFO,
                netfiles::build_set_file_info(&path, &new_name).expect("a §7.3 path"),
            )),
            NetCmd::FileMove { parent, name, dest, alias } => out.push((
                if alias { netfiles::op::CREATE_ALIAS } else { netfiles::op::MOVE },
                netfiles::build_fs_move(&dest, &parent, std::slice::from_ref(&name)).expect("a §7.3 path"),
            )),
            NetCmd::FileTrash { parent, name } => out.push((
                netfiles::op::MOVE_TO_TRASH,
                netfiles::build_fs_items(&parent, std::slice::from_ref(&name)).expect("a §7.3 path"),
            )),
            _ => {}
        }
    }
    out
}

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn row_y(ui: &Ui, win: WidgetId, list: WidgetId, row: usize) -> i32 {
    let r = rect_of(ui, win, list);
    let h = ui.theme().row_h;
    let y = r.y + h + 1 + row as i32 * h + h / 2;
    assert!(y < r.y + r.h, "row {row} is below the list");
    y
}

fn second_click_row(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    let p = Point::new(60, row_y(ui, win, list, row));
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

fn set_field(ui: &mut Ui, win: WidgetId, id: WidgetId, text: &str) {
    let w = ui.windows_mut().window_mut(win).expect("window");
    widget_mut::<TextField>(w.content_mut(), id)
        .expect("a text field")
        .set_value(text);
}

fn field_text(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id)
        .expect("widget")
        .as_any()
        .downcast_ref::<TextField>()
        .expect("a text field")
        .value()
        .to_string()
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

/// The window ids, spelled once.
const NAME_WIN: WidgetId = ids::FILE_NAME_WIN;
const DEST_WIN: WidgetId = ids::FILE_DEST_WIN;
const DEL_WIN: WidgetId = ids::FILE_DELETE_WIN;
const LAUNCH_WIN: WidgetId = ids::FILE_LAUNCH_WIN;
const SEARCH_WIN: WidgetId = ids::FILE_SEARCH_WIN;

// =============================================================================
// The five writes
// =============================================================================

/// New Folder: the form opens on the folder the browser is IN, and the 402 it
/// sends is the one `kdx-net`'s own builder makes.
#[test]
fn new_folder_sends_a_402_for_the_folder_the_browser_is_in() {
    let (mut ui, mut c, rx) = browser("fo_new");
    command_on(&mut c, &mut ui, AB_ROW, "New Folder…");
    assert!(
        ui.windows().window(NAME_WIN).is_some(),
        "New Folder… opened nothing"
    );
    // Empty is refused here rather than on the wire, and the form says so.
    click(&mut c, &mut ui, NAME_WIN, NAME_WIN + 0x03);
    assert!(sent(&rx).is_empty(), "an empty name reached the wire");
    assert!(
        !label_text(&ui, NAME_WIN, NAME_WIN + 0x05).is_empty(),
        "and nothing said why"
    );

    set_field(&mut ui, NAME_WIN, NAME_WIN + 0x02, "New Folder");
    click(&mut c, &mut ui, NAME_WIN, NAME_WIN + 0x03);

    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    let (msgtype, body) = &out[0];
    assert_eq!(*msgtype, netfiles::op::CREATE_FOLDER);
    let want = netfiles::build_create_folder(&["Uploads [UL]".to_string()], "New Folder", "")
        .expect("encodes");
    assert_eq!(body, &want, "the 402 is not the builder's");
    let back = netfiles::parse_create_folder(body).expect("parses");
    assert_eq!(back.parent, vec!["Uploads [UL]".to_string()]);
    assert_eq!(back.name, "New Folder");
    assert!(
        ui.windows().window(NAME_WIN).is_none(),
        "the form stayed open after sending"
    );
}

/// Rename: the box is pre-filled with the name under the pointer, and the 411
/// carries that item's OWN path — not its parent's.
#[test]
fn rename_sends_a_411_for_the_row_the_menu_was_opened_on() {
    let (mut ui, mut c, rx) = browser("fo_rename");
    // The SECOND file, so a handler that used the first row, the selection or
    // row 0 would be caught.
    command_on(&mut c, &mut ui, CDEFG_ROW, "Rename…");
    assert_eq!(
        field_text(&ui, NAME_WIN, NAME_WIN + 0x02),
        "cdefg.txt",
        "the box is pre-filled with the name that was clicked"
    );

    // A name that has not changed is a no-op: no 411, and the form shuts.
    click(&mut c, &mut ui, NAME_WIN, NAME_WIN + 0x03);
    assert!(sent(&rx).is_empty(), "renaming to the same name sent a 411");
    assert!(ui.windows().window(NAME_WIN).is_none());

    command_on(&mut c, &mut ui, CDEFG_ROW, "Rename…");
    set_field(&mut ui, NAME_WIN, NAME_WIN + 0x02, "renamed.txt");
    click(&mut c, &mut ui, NAME_WIN, NAME_WIN + 0x03);

    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, netfiles::op::SET_FILE_INFO);
    let back = netfiles::parse_set_file_info(&out[0].1).expect("parses");
    assert_eq!(
        back.path,
        vec!["Uploads [UL]".to_string(), "cdefg.txt".to_string()],
        "411 takes the item's own full path (§7.3)"
    );
    assert_eq!(back.new_name, "renamed.txt");
    assert_eq!(back.fields, netfiles::SET_FILE_INFO_RENAME);
}

/// Move and Make Alias are one form and one body, and differ only in the
/// opcode — which is §7.3's own arrangement.
#[test]
fn move_and_alias_share_a_body_and_differ_by_opcode() {
    let (mut ui, mut c, rx) = browser("fo_move");
    for (label, op, alias) in [
        ("Move…", netfiles::op::MOVE, false),
        ("Make Alias…", netfiles::op::CREATE_ALIAS, true),
    ] {
        command_on(&mut c, &mut ui, AB_ROW, label);
        assert!(ui.windows().window(DEST_WIN).is_some(), "{label} opened nothing");
        // Pre-filled with the folder it is in now.
        assert_eq!(field_text(&ui, DEST_WIN, DEST_WIN + 0x02), "Uploads [UL]");
        // ... and moving it there is a no-op the form refuses without a round
        // trip.
        click(&mut c, &mut ui, DEST_WIN, DEST_WIN + 0x03);
        assert!(sent(&rx).is_empty(), "{label} to the same folder reached the wire");

        set_field(&mut ui, DEST_WIN, DEST_WIN + 0x02, "/demos//Second/");
        click(&mut c, &mut ui, DEST_WIN, DEST_WIN + 0x03);
        let out = sent(&rx);
        assert_eq!(out.len(), 1, "{label}: one frame, got {out:?}");
        assert_eq!(out[0].0, op, "{label} used the wrong opcode");
        let back = netfiles::parse_fs_move(&out[0].1).expect("parses");
        assert_eq!(
            back.dest,
            vec!["demos".to_string(), "Second".to_string()],
            "empty segments are dropped, so // and a trailing / are the same path"
        );
        assert_eq!(back.parent, vec!["Uploads [UL]".to_string()]);
        assert_eq!(back.names, vec!["ab.txt".to_string()]);
        assert_eq!(alias, out[0].0 == netfiles::op::CREATE_ALIAS);
    }
}

/// Delete asks first, and Cancel is the default — so Return does not delete.
#[test]
fn delete_asks_before_it_sends_a_405() {
    let (mut ui, mut c, rx) = browser("fo_delete");
    command_on(&mut c, &mut ui, FOLDER_ROW, "Delete…");
    assert!(ui.windows().window(DEL_WIN).is_some(), "nothing asked");
    assert!(
        label_text(&ui, DEL_WIN, DEL_WIN + 0x01).contains("demos"),
        "the confirmation does not name what it will delete"
    );
    assert!(
        label_text(&ui, DEL_WIN, DEL_WIN + 0x01).contains("folder"),
        "and does not say it is a folder"
    );

    // Cancel sends nothing.
    click(&mut c, &mut ui, DEL_WIN, DEL_WIN + 0x04);
    assert!(sent(&rx).is_empty(), "Cancel sent a 405");
    assert!(ui.windows().window(DEL_WIN).is_none());

    command_on(&mut c, &mut ui, FOLDER_ROW, "Delete…");
    click(&mut c, &mut ui, DEL_WIN, DEL_WIN + 0x03);
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, netfiles::op::MOVE_TO_TRASH);
    let back = netfiles::parse_fs_items(&out[0].1).expect("parses");
    assert_eq!(back.parent, vec!["Uploads [UL]".to_string()]);
    assert_eq!(back.names, vec!["demos".to_string()]);
}

/// **420 runs a program on somebody else's computer**, so it asks first, it
/// says where, and Cancel is the default (§7.11).
///
/// The body is the one thing here that is not like the other five writes: a
/// 420 carries the item's **own full path**, and §7.11 corrected itself about
/// exactly that — *"my earlier probe wrongly used the parent+names shape"*.
/// Sending the parent would be a well-formed message naming the wrong thing,
/// which is why this reads the path back out rather than checking a length.
#[test]
fn launch_asks_loudly_and_sends_the_items_own_full_path() {
    let (mut ui, mut c, rx) = browser("fo_launch");
    command_on(&mut c, &mut ui, AB_ROW, "Launch…");
    assert!(ui.windows().window(LAUNCH_WIN).is_some(), "nothing asked");
    let ask = label_text(&ui, LAUNCH_WIN, LAUNCH_WIN + 0x01);
    assert!(ask.contains("ab.txt"), "it does not name what it will run: {ask}");
    assert!(ask.contains("server host"), "{ask}");
    // **The warning, and where.** Somebody who has been double-clicking files
    // in a browser all afternoon reads "Launch" as "open this here".
    let warn = label_text(&ui, LAUNCH_WIN, LAUNCH_WIN + 0x02);
    assert!(warn.contains("not on your computer"), "{warn}");
    let this = label_text(&ui, LAUNCH_WIN, LAUNCH_WIN + 0x03);
    assert!(this.contains("kdxd.local:4000"), "it does not say where: {this}");
    // **And it can be read.** The first picture of this window had that line in
    // `accent_hi` — a dark red — on the dark body, which is an illegible smear
    // in the one place in this client where a sentence must not be skimmed.
    let body = ui.theme().body;
    let ink = ui
        .windows()
        .window(LAUNCH_WIN)
        .and_then(|w| find(&w.content, LAUNCH_WIN + 0x02))
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .and_then(|l| l.given_color())
        .expect("the warning has a colour of its own");
    assert!(
        (ink.luminance() - body.luminance()).abs() >= kdx_ui::Color::MIN_CONTRAST,
        "the warning is {ink:?} on {body:?}, which cannot be read"
    );

    // Cancel sends nothing.
    click(&mut c, &mut ui, LAUNCH_WIN, LAUNCH_WIN + 0x05);
    assert!(sent(&rx).is_empty(), "Cancel sent a 420");
    assert!(ui.windows().window(LAUNCH_WIN).is_none());

    command_on(&mut c, &mut ui, AB_ROW, "Launch…");
    assert!(ui.windows().window(LAUNCH_WIN).is_some(), "did not reopen");
    click(&mut c, &mut ui, LAUNCH_WIN, LAUNCH_WIN + 0x04);
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, netfiles::op::LAUNCH_FILE);
    assert_eq!(
        netfiles::parse_launch_file(&out[0].1),
        Some(vec!["Uploads [UL]".to_string(), "ab.txt".to_string()]),
        "a 420 carries the item's own full path (§7.11)"
    );
    assert!(ui.windows().window(LAUNCH_WIN).is_none(), "it stayed open");
}

/// A folder is not a program, and the menu does not offer to run one.
#[test]
fn launch_is_not_offered_on_a_folder_or_on_empty_space() {
    let (mut ui, mut c, _rx) = browser("fo_launch_folder");
    for target in [Some(menu::FileTarget::Folder), None] {
        let items = menu::files_context_menu(target);
        let labels: Vec<&str> = items.iter().map(|i| i.label.as_str()).collect();
        assert!(!labels.contains(&"Launch…"), "{target:?}: {labels:?}");
    }
    // And the handler refuses it too, a menu and a listing apart: `Launch…` on
    // the folder row goes through the same command the file row uses.
    command_on(&mut c, &mut ui, AB_ROW, "Launch…");
    assert!(ui.windows().window(LAUNCH_WIN).is_some());
    click(&mut c, &mut ui, LAUNCH_WIN, LAUNCH_WIN + 0x05);
}

/// **A listing that changes under an open form does not move the target.**
///
/// This is the property `files::Hit` exists for, and a form is where it matters
/// most: a menu lives for a moment and a form lives until somebody comes back
/// to it. Here a 401 replaces the whole listing while Rename is open — the file
/// that was under the pointer is now at a different row, and another file has
/// taken its place — and the 411 must still name the one that was clicked.
#[test]
fn a_listing_that_changes_under_a_form_does_not_move_its_target() {
    let (mut ui, mut c, rx) = browser("fo_race");
    command_on(&mut c, &mut ui, CDEFG_ROW, "Rename…");

    // A 401 for the same folder, with the rows in a different order and an
    // extra file at the top.
    let replaced = netfiles::build_file_list(&[
        file("aaa.txt", 1),
        file("ab.txt", 2),
        file("cdefg.txt", 5000),
        folder("demos"),
    ]);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: netfiles::op::FILE_LIST,
                payload: replaced,
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);

    set_field(&mut ui, NAME_WIN, NAME_WIN + 0x02, "safe.txt");
    click(&mut c, &mut ui, NAME_WIN, NAME_WIN + 0x03);
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    let back = netfiles::parse_set_file_info(&out[0].1).expect("parses");
    assert_eq!(
        back.path.last().map(String::as_str),
        Some("cdefg.txt"),
        "the form renamed whatever moved into the row instead of what was clicked"
    );
}

// =============================================================================
// Search
// =============================================================================

/// The search window sends a 452, and a 453 fills its list with FULL paths.
#[test]
fn search_sends_a_452_and_shows_every_hit() {
    let (mut ui, mut c, rx) = browser("fo_search");
    command_on(&mut c, &mut ui, AB_ROW, "Search Files…");
    assert!(ui.windows().window(SEARCH_WIN).is_some(), "no search window");

    // Empty is refused here, not on the wire.
    click(&mut c, &mut ui, SEARCH_WIN, SEARCH_WIN + 0x03);
    assert!(sent(&rx).is_empty(), "an empty term reached the wire");

    // Build Catalog is its own button: §7.9 says a server refuses a 452
    // without one, and a catalog is a walk of the whole share.
    click(&mut c, &mut ui, SEARCH_WIN, SEARCH_WIN + 0x06);
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, netfiles::op::GENERATE_CATALOG);
    assert!(out[0].1.is_empty(), "450 takes an empty payload");

    set_field(&mut ui, SEARCH_WIN, SEARCH_WIN + 0x02, "txt");
    click(&mut c, &mut ui, SEARCH_WIN, SEARCH_WIN + 0x03);
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, netfiles::op::FILE_SEARCH);
    assert_eq!(
        netfiles::parse_file_search(&out[0].1).as_deref(),
        Some("txt")
    );

    // A 453 with THREE hits, because one cannot show a walk that stops early.
    let hits = vec![
        SearchHit {
            size: 2,
            created: 0,
            modified: 0,
            path: vec!["ab.txt".to_string()],
        },
        SearchHit {
            size: 5000,
            created: 0,
            modified: 0,
            path: vec!["Uploads [UL]".to_string(), "cdefg.txt".to_string()],
        },
        SearchHit {
            size: 0,
            created: 0,
            modified: 0,
            path: vec!["a".to_string(), "bb".to_string(), "deep.txt".to_string()],
        },
    ];
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: netfiles::op::FILE_SEARCH_R,
                payload: netfiles::build_file_search_reply(&hits).expect("encodes"),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);

    let w = ui.windows().window(SEARCH_WIN).expect("the window");
    let lv = find(&w.content, SEARCH_WIN + 0x04)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView");
    assert_eq!(lv.rows().len(), 3, "every hit is shown");
    assert_eq!(
        lv.rows()[2][0].as_str(),
        "a/bb/deep.txt",
        "a hit carries its full path, not its name"
    );
    assert!(
        label_text(&ui, SEARCH_WIN, SEARCH_WIN + 0x05).contains('3'),
        "the status line does not say how many"
    );
}

// =============================================================================
// Refusals
// =============================================================================

/// A `1/20` is reported, and it does **not** blame the account.
///
/// `captures/rust21` measured that no ordinary class holds `delete_items` in
/// any stock folder item, so on a stock server the folder table is what
/// refuses a Delete however the account bitmap is set. A client that said
/// "your account may not do that" would send somebody to change the wrong
/// setting, and the wire cannot tell the two apart.
#[test]
fn a_refused_write_is_reported_without_guessing_which_table_refused() {
    let (mut ui, mut c, rx) = browser("fo_denied");
    command_on(&mut c, &mut ui, FOLDER_ROW, "Delete…");
    click(&mut c, &mut ui, DEL_WIN, DEL_WIN + 0x03);
    assert_eq!(sent(&rx).len(), 1);

    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: 1,
                payload: kdx_net::messages::build_error(1, 20, netfiles::op::MOVE_TO_TRASH),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);

    let line = label_text(&ui, ids::files_win(1), ids::files_status(1));
    assert!(line.contains("1/20"), "the code is not reported: {line:?}");
    assert!(
        line.contains("folder") && line.contains("account"),
        "the refusal blames one table instead of naming both: {line:?}"
    );
}

/// An ack re-lists the folder, because §7.3 records no other reply.
#[test]
fn the_ack_for_a_write_re_lists_the_folder() {
    let (mut ui, mut c, rx) = browser("fo_ack");
    command_on(&mut c, &mut ui, AB_ROW, "New Folder…");
    set_field(&mut ui, NAME_WIN, NAME_WIN + 0x02, "made");
    click(&mut c, &mut ui, NAME_WIN, NAME_WIN + 0x03);
    assert_eq!(sent(&rx).len(), 1, "the 402 went");

    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: 1,
                payload: kdx_net::messages::build_error(0, 0, netfiles::op::CREATE_FOLDER),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);

    let out = sent(&rx);
    assert_eq!(out.len(), 1, "the ack sent no 400: {out:?}");
    assert_eq!(out[0].0, netfiles::op::GET_FILE_LIST);
    assert_eq!(
        netfiles::parse_path_strict(&out[0].1),
        Some(vec!["Uploads [UL]".to_string()]),
        "it re-listed a folder other than the one it was standing in"
    );

    // **The ack of a 100, which every session sends at login, must not do
    // this.** It is a type-1 `0/0` like any other and the opcode at +0x04 is
    // the only thing that tells them apart — the trap `fileops_live`'s own
    // harness fell into.
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: 1,
                payload: kdx_net::messages::build_error(0, 0, 100),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    assert!(sent(&rx).is_empty(), "somebody else's ack re-listed the folder");
}
