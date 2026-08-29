//! Making, editing and deleting a newsgroup — 600, 604 and 601 (§7.6).
//!
//! These three were greyed `DEFERRED` rows until now, and the consequence was
//! not only a missing feature: **a newsgroup could not be created from this
//! client at all**, so posting could only ever be exercised against a group
//! somebody else had made. That is what this file is here to keep true.
//!
//! Driven through the real [`Client`]: real second-clicks on the real news
//! tree, real menu picks, real fields typed into, and the payloads read back
//! with `kdx_net::news`'s own parser — so a change to the record's shape breaks
//! these tests rather than being papered over by a hand-written fixture.
//!
//! # The two corrections §7.6 paid for are asserted here by VALUE
//!
//! * the access masks are two `u32be` at `+0x18` and `+0x1c`, **bit 31 =
//!   class 0** — not two 8-byte per-class bitmaps. Under the old reading the
//!   client that created a newsgroup was locked out of it, so
//!   [`a_created_group_does_not_lock_its_creator_out`] reads the bytes at those
//!   two offsets and decodes them back to class ids.
//! * the archive size is a `u16be` at `+0x32`, not a `u32be` at `+0x30`.
//!
//! # No socket
//!
//! Every session is [`session::fake_link`], whose worker is a channel this file
//! reads. **A public KDX server is read-only and is never a test target** — and
//! this is the file that would create and delete things on one.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, menu, news, newsgroup, Args};
use kdx_net::messages::be32;
use kdx_net::news::{self as wire, Newsgroup, NewsgroupInfo};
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

fn group(id: u32, name: &str) -> Newsgroup {
    Newsgroup {
        group_id: id,
        timestamp: 0,
        messages: 0,
        name: name.to_string(),
        description: format!("everything about {name}"),
    }
}

/// A client with one live connection, a News window open, and two groups in the
/// tree — delivered as a real 606 and walked back by the real parser.
fn board(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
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
    push(
        &c,
        NetEvent::Opened {
            host: "kdxd.local".to_string(),
            port: 4000,
        },
    );
    push(
        &c,
        frame(
            wire::op::NEWSGROUP_LIST,
            wire::build_newsgroup_list(&[group(1, "General News"), group(7, "chatter")]),
        ),
    );
    c.on_frame(&mut ui, &[]);
    sidebar(&mut c, &mut ui, "News");
    assert!(news::is_open(&ui), "News did not open");
    let _ = sent(&rx);
    (ui, c, rx)
}

fn push(c: &Client, ev: NetEvent) {
    c.sender().send(Inbound { server: 1, ev }).unwrap();
}

fn frame(msgtype: u32, payload: Vec<u8>) -> NetEvent {
    NetEvent::Frame { msgtype, payload }
}

/// A 506 payload: `u32be` count, then a 0x30 record per class with the `u8`
/// name length at `+0x2c` and the name at `+0x30`, padded to 4 — the shape
/// `kdx-server`'s own `records::build_account_class_list` writes.
fn class_list(names: &[&str]) -> Vec<u8> {
    let mut out = (names.len() as u32).to_be_bytes().to_vec();
    for n in names {
        let mut rec = vec![0u8; 0x30];
        rec[0x2c] = n.len() as u8;
        rec.extend_from_slice(n.as_bytes());
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        out.extend_from_slice(&rec);
    }
    out
}

/// What went to the link, as the frames the KDX worker makes of it: a raw
/// command as it is, and a `NewsLoad` as the 607 it becomes.
fn sent(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        match cmd {
            NetCmd::Raw { msgtype, payload } => out.push((msgtype, payload)),
            NetCmd::NewsLoad { group } => out.push((
                kdx_net::news::op::GET_NEWS_MESSAGES,
                kdx_net::news::build_get_news_messages(group).to_vec(),
            )),
            NetCmd::NewsGroups => out.push((
                kdx_net::news::op::GET_NEWSGROUP_LIST,
                kdx_net::news::GET_NEWSGROUP_LIST_PAYLOAD.to_vec(),
            )),
            // The editor's two, as the 600/604 and the 601 the KDX worker makes.
            NetCmd::NewsGroupSave { spec } => out.push((
                if spec.group_id == 0 { kdx_net::news::op::CREATE_NEWSGROUP } else { kdx_net::news::op::SET_NEWSGROUP },
                kdx_net::news::build_newsgroup(&spec),
            )),
            NetCmd::NewsGroupDelete { group_id } => out.push((
                kdx_net::news::op::DELETE_NEWSGROUP,
                kdx_net::news::build_delete_newsgroup(group_id).to_vec(),
            )),
            _ => {}
        }
    }
    out
}

// --- driving ----------------------------------------------------------------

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
    // A press of any button while a popup is up is a dismissal and is
    // swallowed — `context_menus.rs` says why at length.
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

/// Press one item in the popup the client opened, having first checked that the
/// popup really is the menu this file rebuilt — a height comparison, because
/// `WindowSet` keeps its popup private. `context_menus.rs` explains it.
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

/// Double-click one row of the access grid, which is what cycles it.
fn double_click_row(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    let p = Point::new(60, row_y(ui, win, list, row));
    for _ in 0..2 {
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(win, p, &mut ev);
        ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
        c.on_frame(ui, &ev);
    }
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

fn grid_rows(ui: &Ui) -> Vec<(String, String)> {
    let w = ui.windows().window(newsgroup::WIN).expect("the editor");
    find(&w.content, newsgroup::WIN + 0x04)
        .expect("the grid")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView")
        .rows()
        .iter()
        .map(|r| (r[0].as_str().to_string(), r[1].as_str().to_string()))
        .collect()
}

fn status(ui: &Ui) -> String {
    let Some(w) = ui.windows().window(newsgroup::WIN) else {
        return String::new();
    };
    find(&w.content, newsgroup::WIN + 0x05)
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

const F_NAME: WidgetId = newsgroup::WIN + 0x01;
const F_DESC: WidgetId = newsgroup::WIN + 0x02;
const F_ARCHIVE: WidgetId = newsgroup::WIN + 0x03;
const ACCESS: WidgetId = newsgroup::WIN + 0x04;
const B_SAVE: WidgetId = newsgroup::WIN + 0x06;
const TREE: WidgetId = news::WIN + 0x01;

/// Open the editor from the tree's own menu, on a group row or a server row.
fn open_editor(c: &mut Client, ui: &mut Ui, row: usize, label: &str) {
    let node = if row == 0 {
        menu::NewsNode::Server
    } else {
        menu::NewsNode::Group
    };
    second_click_row(c, ui, news::WIN, TREE, row);
    let items = menu::news_tree_context_menu(Some(node));
    pick(c, ui, &items, label);
}

// =============================================================================
// Creating
// =============================================================================

/// The whole of a create, and the two §7.6 corrections asserted by value.
///
/// **This is the test the round was asked for.** Under the reading protocol.md
/// carried for months — two 8-byte per-class bitmaps at `+0x18` and `+0x20` —
/// the vendor client's own `80000000`/`80000000` decodes as *"classes 7 and 39
/// may read, nobody may post"*, and a client that created a newsgroup was
/// refused `1/20` the moment it clicked on it. So the bytes are read back off
/// the wire at `+0x18` and `+0x1c` and decoded with [`wire::mask_classes`], and
/// the class that made the group has to be in both.
#[test]
fn a_created_group_does_not_lock_its_creator_out() {
    let (mut ui, mut c, rx) = board("ng_create");
    open_editor(&mut c, &mut ui, 0, "New Newsgroup…");
    assert!(newsgroup::is_open(&ui), "New Newsgroup… opened no window");
    // A create has no group, so 505 goes out and nothing else — no 602.
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "opening the editor sent {out:?}");
    assert_eq!(out[0].0, 505, "the editor asks for the account classes");

    push(&c, frame(506, class_list(&["Administrator", "User", "Guest"])));
    c.on_frame(&mut ui, &[]);
    assert_eq!(
        grid_rows(&ui),
        vec![
            ("Administrator".to_string(), "Read and post".to_string()),
            ("User".to_string(), "Read only".to_string()),
            ("Guest".to_string(), "Read only".to_string()),
        ],
        "the defaults are not a stock group's: everyone reads, class 0 posts"
    );

    set_field(&mut ui, newsgroup::WIN, F_NAME, "  Trading Post  ");
    set_field(&mut ui, newsgroup::WIN, F_DESC, "for sale, wanted, gone");
    set_field(&mut ui, newsgroup::WIN, F_ARCHIVE, "200");
    // Guest up one level, by the only interaction that changes one:
    // "Read only" -> "Read and post", `_ng_cycle`'s `(level + 1) % 3`.
    double_click_row(&mut c, &mut ui, newsgroup::WIN, ACCESS, 2);
    assert_eq!(grid_rows(&ui)[2].1, "Read and post");

    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    assert!(!newsgroup::is_open(&ui), "Create left the window up");

    let out = sent(&rx);
    assert_eq!(out.len(), 2, "Create sent {out:?}");
    let (op, body) = &out[0];
    assert_eq!(*op, 600, "a group with id 0 is a 600 Create Newsgroup");
    assert_eq!(be32(body, 0), Some(0), "a create carries group id 0");

    // **The two masks, at the two offsets §7.6 corrected.**
    let read = be32(body, 0x18).expect("a read mask at +0x18");
    let post = be32(body, 0x1c).expect("a post mask at +0x1c");
    // Three classes were listed, so three bits are set and the twenty-nine
    // classes this server does not have get nothing — the vendor's own writer,
    // whose `80000000`/`80000000` names exactly what its dialog showed.
    assert_eq!(
        wire::mask_classes(read),
        vec![0, 1, 2],
        "read mask {read:#010x}"
    );
    assert_eq!(
        wire::mask_classes(post),
        vec![0, 2],
        "post mask {post:#010x}"
    );
    assert!(
        wire::mask_classes(read).contains(&0) && wire::mask_classes(post).contains(&0),
        "the administrator that made this group cannot read or post in it"
    );
    // The eight bytes at +0x20 are `OPEN` and the vendor client writes zeros.
    assert_eq!(&body[0x20..0x28], &[0u8; 8], "+0x20 is not the post mask");

    // **The archive size is a u16be at +0x32**, not a u32be at +0x30.
    assert_eq!(&body[0x30..0x34], &[0, 0, 0, 200], "count then archive");
    assert_eq!(&body[0x34..0x3c], &[0u8; 8]);

    // Trimmed, and both lengths where §7.6 puts them.
    assert_eq!(body[0x3c] as usize, "Trading Post".len());
    assert_eq!(body[0x3d] as usize, "for sale, wanted, gone".len());
    assert_eq!(&body[0x40..0x40 + 12], b"Trading Post");

    // **And then a 605**, because 600 pushes nothing to anybody — the creator
    // included (§7.6). Without this the group the person just made would not
    // appear in their own tree.
    assert_eq!(out[1].0, 605, "the create was not followed by a 605");
}

/// An account whose 505 was refused still gets a usable form, and Save does not
/// lock the group down.
///
/// This is the one place this port deliberately diverges from
/// `kdx_gui.py::newsgroup_window`, whose `save` rebuilds both masks from
/// `win.levels` — a dict built from `st.classes`. With no class list that is
/// `{}`, so both masks go out as 0 and the group is one nobody may read: §7.6's
/// lockout by a different road.
#[test]
fn a_form_with_no_class_list_still_sends_workable_masks() {
    let (mut ui, mut c, rx) = board("ng_noclasses");
    open_editor(&mut c, &mut ui, 0, "New Newsgroup…");
    let _ = sent(&rx);
    // The 506 never comes: this account may not ask (§7.5's byte 9 `0x40`).
    let rows = grid_rows(&ui);
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows[0].0.contains("has not listed"), "{rows:?}");
    assert!(rows[1].0.contains("all read"), "{rows:?}");

    set_field(&mut ui, newsgroup::WIN, F_NAME, "quiet corner");
    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    let out = sent(&rx);
    assert_eq!(out[0].0, 600);
    let body = &out[0].1;
    assert_eq!(
        be32(body, 0x18),
        Some(wire::READ_ALL),
        "a group nobody may read"
    );
    assert_eq!(
        be32(body, 0x1c),
        Some(wire::POST_ADMIN_ONLY),
        "a group nobody may post to"
    );
}

/// The three refusals the form makes, each on its own status line and none of
/// them reaching the wire.
#[test]
fn the_form_refuses_what_the_wire_would_cut() {
    let (mut ui, mut c, rx) = board("ng_refusals");
    open_editor(&mut c, &mut ui, 0, "New Newsgroup…");
    let _ = sent(&rx);

    // A group with no name is a row in the tree with nothing in it.
    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    assert_eq!(status(&ui), "a newsgroup needs a name");
    assert!(sent(&rx).is_empty(), "an empty name reached the wire");

    // 255 is what a `u8` length carries; 256 is refused rather than trimmed.
    set_field(&mut ui, newsgroup::WIN, F_NAME, &"n".repeat(256));
    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    assert!(status(&ui).contains("256 bytes"), "{}", status(&ui));
    assert!(sent(&rx).is_empty(), "an over-long name reached the wire");

    set_field(&mut ui, newsgroup::WIN, F_NAME, "fine");
    set_field(&mut ui, newsgroup::WIN, F_ARCHIVE, "lots");
    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    assert_eq!(status(&ui), "archive size must be a whole number of KB");
    assert!(sent(&rx).is_empty(), "a nonsense archive reached the wire");

    // An empty box is the default, not zero — the Python's `or
    // ARCHIVE_DEFAULT_KB` — and the size is a u16be at +0x32.
    set_field(&mut ui, newsgroup::WIN, F_ARCHIVE, "");
    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    let out = sent(&rx);
    assert_eq!(out[0].0, 600);
    assert_eq!(
        &out[0].1[0x32..0x34],
        &wire::ARCHIVE_DEFAULT_KB.to_be_bytes()
    );
}

/// 70000 KB has to arrive as the clamped 1024 and not as `70000 & 0xffff`.
///
/// The clamp is `build_newsgroup`'s and the `u32` in `NewsgroupSpec` is what
/// makes it reachable; what is asserted here is that this window does not undo
/// either by casting on the way in.
#[test]
fn an_archive_past_the_cap_is_clamped_and_said() {
    let (mut ui, mut c, rx) = board("ng_archive");
    open_editor(&mut c, &mut ui, 0, "New Newsgroup…");
    let _ = sent(&rx);
    set_field(&mut ui, newsgroup::WIN, F_NAME, "big");
    set_field(&mut ui, newsgroup::WIN, F_ARCHIVE, "70000");
    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    let out = sent(&rx);
    assert_eq!(
        &out[0].1[0x32..0x34],
        &wire::ARCHIVE_MAX_KB.to_be_bytes(),
        "70000 was cast rather than clamped"
    );
}

// =============================================================================
// Editing
// =============================================================================

/// Edit reads the group with a 602, fills the form from the 603, and writes it
/// back with a 604 carrying the same id.
#[test]
fn edit_reads_the_record_and_writes_it_back_under_the_same_id() {
    let (mut ui, mut c, rx) = board("ng_edit");
    open_editor(&mut c, &mut ui, 2, "Edit Newsgroup…");
    assert!(newsgroup::is_open(&ui));
    assert_eq!(newsgroup::editing(), Some((1, 7)), "the wrong group");

    // 505 for the names and 602 for the record, in that order — behind the 607
    // the second-click itself produced, because selecting a group asks for its
    // board and that belongs to the click and not to the menu.
    let out = sent(&rx);
    assert_eq!(
        out.iter().map(|f| f.0).collect::<Vec<_>>(),
        vec![607, 505, 602],
        "{out:?}"
    );
    assert_eq!(be32(&out[2].1, 0), Some(7), "the 602 named another group");
    assert!(status(&ui).contains("reading"), "{}", status(&ui));

    push(&c, frame(506, class_list(&["Administrator", "User", "Guest"])));
    push(
        &c,
        frame(
            wire::op::NEWSGROUP_INFO,
            wire::build_newsgroup_info(&NewsgroupInfo {
                group_id: 7,
                timestamp: 0,
                read_mask: wire::class_mask(&[0, 1, 2]),
                post_mask: wire::class_mask(&[0, 1]),
                unknown_30: 4,
                archive_kb: 512,
                name: "chatter renamed".to_string(),
                description: "the general group".to_string(),
            }),
        ),
    );
    c.on_frame(&mut ui, &[]);

    // The record wins over the 606 the form opened with: this window shows the
    // group as the SERVER has it.
    assert_eq!(field_text(&ui, newsgroup::WIN, F_NAME), "chatter renamed");
    assert_eq!(field_text(&ui, newsgroup::WIN, F_ARCHIVE), "512");
    assert_eq!(
        grid_rows(&ui),
        vec![
            ("Administrator".to_string(), "Read and post".to_string()),
            ("User".to_string(), "Read and post".to_string()),
            ("Guest".to_string(), "Read only".to_string()),
        ],
        "the 603's two masks did not decode into three levels"
    );
    assert_eq!(status(&ui), "", "the reading line was not cleared");

    click(&mut c, &mut ui, newsgroup::WIN, B_SAVE);
    let out = sent(&rx);
    assert_eq!(out[0].0, 604, "an edit is a 604 Set Newsgroup");
    assert_eq!(be32(&out[0].1, 0), Some(7), "the 604 carries the group id");
    assert_eq!(
        be32(&out[0].1, 0x18),
        Some(wire::class_mask(&[0, 1, 2])),
        "the read mask was not round-tripped"
    );
    assert_eq!(
        &out[0].1[0x32..0x34],
        &512u16.to_be_bytes(),
        "the archive size was not round-tripped"
    );
    // The count the server sent back is NOT echoed: `+0x30` is derived and a
    // client's value is discarded (§7.6).
    assert_eq!(&out[0].1[0x30..0x32], &[0, 0]);
    assert_eq!(out[1].0, 605, "the edit was not followed by a 605");
}

/// A 603 for some other group, and a 603 that arrives after the form is shut,
/// are both ignored rather than written into whatever is on screen.
#[test]
fn a_603_for_another_group_does_not_fill_this_form() {
    let (mut ui, mut c, rx) = board("ng_stray");
    open_editor(&mut c, &mut ui, 2, "Edit Newsgroup…");
    let _ = sent(&rx);
    let info = |gid: u32, name: &str| {
        frame(
            wire::op::NEWSGROUP_INFO,
            wire::build_newsgroup_info(&NewsgroupInfo {
                group_id: gid,
                timestamp: 0,
                read_mask: 0,
                post_mask: 0,
                unknown_30: 0,
                archive_kb: 999,
                name: name.to_string(),
                description: String::new(),
            }),
        )
    };
    push(&c, info(1, "somebody else's group"));
    c.on_frame(&mut ui, &[]);
    assert_eq!(
        field_text(&ui, newsgroup::WIN, F_NAME),
        "chatter",
        "a 603 for group 1 rewrote the form open on group 7"
    );

    c.close_for_test(&mut ui, newsgroup::WIN);
    assert_eq!(newsgroup::editing(), None, "the form did not let go");
    // A late 603 with the form shut must not panic and must not resurrect it.
    push(&c, info(7, "too late"));
    c.on_frame(&mut ui, &[]);
    assert!(!newsgroup::is_open(&ui));
}

// =============================================================================
// Deleting
// =============================================================================

/// Delete asks first, and Cancel is the button Return presses.
#[test]
fn delete_asks_and_sends_601_and_then_605() {
    let (mut ui, mut c, rx) = board("ng_delete");
    // A board loaded for the group about to go, so the drop can be seen.
    push(
        &c,
        frame(
            wire::op::NEWS_MESSAGES,
            wire::build_news_messages(7, &[]),
        ),
    );
    c.on_frame(&mut ui, &[]);
    assert!(c.server(1).unwrap().news_msgs.contains_key(&7));

    second_click_row(&mut c, &mut ui, news::WIN, TREE, 2);
    let items = menu::news_tree_context_menu(Some(menu::NewsNode::Group));
    pick(&mut c, &mut ui, &items, "Delete Newsgroup");
    assert!(newsgroup::is_delete_open(&ui), "no confirmation appeared");
    assert!(sent(&rx).is_empty(), "the 601 went out without being asked");

    // Cancel first: the group survives.
    click(&mut c, &mut ui, newsgroup::DELETE_WIN, newsgroup::DELETE_WIN + 0x03);
    assert!(!newsgroup::is_delete_open(&ui));
    assert!(sent(&rx).is_empty(), "Cancel sent a 601");

    second_click_row(&mut c, &mut ui, news::WIN, TREE, 2);
    pick(&mut c, &mut ui, &items, "Delete Newsgroup");
    click(&mut c, &mut ui, newsgroup::DELETE_WIN, newsgroup::DELETE_WIN + 0x02);
    let out = sent(&rx);
    assert_eq!(out[0].0, 601, "Delete is a 601 Delete Newsgroup");
    assert_eq!(out[0].1, 7u32.to_be_bytes(), "a bare u32be group id");
    assert_eq!(out[1].0, 605, "the delete was not followed by a 605");
    assert!(
        !c.server(1).unwrap().news_msgs.contains_key(&7),
        "the board of a deleted group is still loaded"
    );
}

/// Edit and Delete need a group, and say so rather than acting on nothing.
#[test]
fn edit_and_delete_refuse_a_server_node() {
    let (mut ui, mut c, rx) = board("ng_noselection");
    for cmd in [
        menu::Command::NewsgroupEdit,
        menu::Command::NewsgroupDelete,
    ] {
        second_click_row(&mut c, &mut ui, news::WIN, TREE, 0);
        // Picked off the SERVER menu, which does not offer either — so the
        // action is delivered the way a stale `Context` would deliver it.
        ui.windows_mut().close_menu();
        let action = match cmd {
            menu::Command::NewsgroupEdit => ids::act::NEWSGROUP_EDIT,
            _ => ids::act::NEWSGROUP_DELETE,
        };
        let ev = vec![Event::new(
            news::WIN,
            kdx_ui::widgets::EventKind::MenuPicked(action),
        )];
        c.on_frame(&mut ui, &ev);
        assert!(!newsgroup::is_open(&ui), "{cmd:?} opened a form on nothing");
        assert!(!newsgroup::is_delete_open(&ui));
        assert!(sent(&rx).is_empty(), "{cmd:?} put a frame on the wire");
    }
}
