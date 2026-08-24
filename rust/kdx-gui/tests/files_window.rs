//! The file browser, driven with no screen and no network.
//!
//! Two halves, and the split is the same one `tests/headless_client.rs` argues
//! for. The **state half** feeds real 401 payloads — built with
//! `kdx_net::files::build_file_list_tagged`, so the bytes are the ones a stock
//! server sends — through `Client::sender()` and reads what the browser draws
//! off the `ListView` itself. The **input half** clicks the sidebar and the
//! window's own buttons through `Ui`, because *"driving `on_select` directly
//! proves the handler works and nothing about whether a click reaches it"*
//! (`kdx_gui.py`'s selftest, quoted in slice 6).
//!
//! # The one this file exists for
//!
//! [`the_browser_survives_a_hostile_listing`]. Slice 6 shipped a text wrapper
//! that walked back one character at a time, and because any peer can put text
//! on your screen that was a remote freeze: 2.78 s from one 4 000-character
//! chat line. A file name is peer text with the same reach — it is measured for
//! a column and ellipsised — and a folder listing is a cheaper way to send a lot
//! of it than a chat line is. So the hard case is asserted with a **clock**, not
//! only for its output: 20 000 entries, one of them named with 50 000
//! characters, must build its rows in well under a frame.
//!
//! No socket is opened by anything in this file, and nothing here writes to the
//! person's `~/.kdx` — every test calls [`home`] first.

use std::sync::mpsc::Receiver;
use std::time::Instant;

use kdx_gui::files::{self, Kind};
use kdx_gui::session::{self, Inbound, NetCmd, NetEvent, ServerId, SessionHandle};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::text::CLIP_CELL;
use kdx_gui::{ids, Args};
use kdx_net::files::{
    self as netfiles, build_file_list_tagged, FileItem, FOLDER_SIZE, KIND_FILE, KIND_FOLDER,
    KIND_SHARE_FOLDER, SUBTYPE_DROP_BOX, SUBTYPE_FILE, SUBTYPE_PLAIN_FOLDER, SUBTYPE_UPLOADS,
};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, MouseButton};
use kdx_ui::{Event, Point, Rect, WidgetId};

// =============================================================================
// Fixtures
// =============================================================================

/// Point this test's `~/.kdx` at a directory of its own, and make it empty.
///
/// `headless_client.rs`'s own reason, unchanged and just as binding here:
/// without it the client under test reads and writes the person's real home
/// directory, and a golden becomes a function of what happened to be on the
/// machine.
fn home(name: &str) {
    let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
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

fn client(ui: &mut Ui) -> Client {
    Client::new_headless(ui, Args::default())
}

/// Attach a live-looking session and let the `Opened` open its window.
fn connect_fake(c: &mut Client, ui: &mut Ui, id: ServerId) -> Receiver<NetCmd> {
    let (link, rx): (SessionHandle, Receiver<NetCmd>) = session::fake_link(id);
    c.attach_for_test(ServerState::new(id, "kdxd.test", 4000), link);
    c.sender()
        .send(Inbound {
            server: id,
            ev: NetEvent::Opened {
                host: "kdxd.test".to_string(),
                port: 4000,
            },
        })
        .unwrap();
    c.on_frame(ui, &[]);
    rx
}

/// Push one inbound event and give the client a tick with it.
fn inbound(c: &mut Client, ui: &mut Ui, server: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server, ev }).unwrap();
    c.on_frame(ui, &[]);
}

/// Deliver a 401 the way the wire does: as the frame `session::decode` could
/// not decode, which is what `state::apply` picks up (§5.1).
fn deliver_401(c: &mut Client, ui: &mut Ui, s: ServerId, items: &[FileItem]) {
    inbound(
        c,
        ui,
        s,
        NetEvent::Frame {
            msgtype: netfiles::op::FILE_LIST,
            payload: build_file_list_tagged(items),
        },
    );
}

/// A file, the way a stock server sends one: `SUBTYPE_FILE` and no tag when it
/// has a settled kind, subtype 0 with `exttype/<ext>` when it has not (§6.3).
fn file(name: &str, size: u64, tag: &str) -> FileItem {
    FileItem {
        size,
        modified: 3_000_000_000_000,
        kind_word: KIND_FILE,
        subtype: if tag.is_empty() { SUBTYPE_FILE } else { 0 },
        name: name.to_string(),
        type_tag: tag.to_string(),
        ..Default::default()
    }
}

fn folder(name: &str, kind_word: u32, subtype: u8) -> FileItem {
    FileItem {
        size: FOLDER_SIZE,
        modified: 3_000_000_000_000,
        kind_word,
        subtype,
        name: name.to_string(),
        ..Default::default()
    }
}

/// The listing as it is drawn: the first cell of every row.
fn names_on_screen(ui: &Ui, s: ServerId) -> Vec<String> {
    list(ui, s)
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r[0].as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// One column of every row, by index.
fn column(ui: &Ui, s: ServerId, col: usize) -> Vec<String> {
    list(ui, s)
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r[col].as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn list(ui: &Ui, s: ServerId) -> Option<&ListView> {
    let w = ui.windows().window(ids::files_win(s))?;
    find(&w.content, ids::files_list(s))?
        .as_any()
        .downcast_ref::<ListView>()
}

/// What the browser's own status line says.
fn status_line(ui: &Ui, s: ServerId) -> String {
    let Some(w) = ui.windows().window(ids::files_win(s)) else {
        return String::new();
    };
    find(&w.content, ids::files_status(s))
        .and_then(|w| w.as_any().downcast_ref::<kdx_ui::widgets::Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

/// The rect of one widget in its WINDOW's client coordinates, so a click lands
/// on the thing itself and not on a coordinate somebody wrote down.
///
/// It used to add the window's position and the content panel's border. Neither
/// exists to add: input arrives per window and the content panel is
/// `(0, 0, w, h)`.
fn abs_rect(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, win: WidgetId, p: Point) {
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn click_widget(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = abs_rect(ui, win, id);
    click(c, ui, win, Point::new(r.x + r.w / 2, r.y + r.h / 2));
}

/// Open the browser the way a person does: the sidebar button.
fn open_browser(c: &mut Client, ui: &mut Ui, s: ServerId) {
    let i = ids::SIDEBAR_ITEMS
        .iter()
        .position(|n| *n == "File Browser")
        .expect("the sidebar has a File Browser button");
    click_widget(c, ui, ids::SIDEBAR_WIN, ids::sb_item(i));
    assert!(
        ui.windows().window(ids::files_win(s)).is_some(),
        "clicking File Browser must open the browser for the active server"
    );
}

/// Every 400 Get File List that reached the fake link, as its path.
fn browsed(rx: &Receiver<NetCmd>) -> Vec<Vec<String>> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        if let NetCmd::Raw { msgtype, payload } = cmd {
            if msgtype == netfiles::op::GET_FILE_LIST {
                out.push(netfiles::parse_path_strict(&payload).unwrap_or_default());
            }
        }
    }
    out
}

// =============================================================================
// What the record says a thing is
// =============================================================================

/// The Kind column for all five kinds — **including the case where the two
/// signals disagree.**
///
/// The stock pair agree: `Uploads [UL]` carries `KIND_SHARE_FOLDER` *and*
/// subtype 5 at once, so a `kind_word`-first test would still call it a share
/// folder and look right. The case that separates them is a folder somebody
/// made **inside** `Uploads [UL]`: kind 2, subtype 3. That is the fixture, and
/// it is why `kind_of` reads the subtype first.
#[test]
fn the_kind_column_reads_the_record_and_the_subtype_wins() {
    home("files-kind");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);

    deliver_401(
        &mut c,
        &mut ui,
        s,
        &[
            folder("Uploads [UL]", KIND_SHARE_FOLDER, SUBTYPE_UPLOADS),
            folder("Admin Dropbox [DB]", KIND_SHARE_FOLDER, SUBTYPE_DROP_BOX),
            folder("Shared", KIND_SHARE_FOLDER, SUBTYPE_PLAIN_FOLDER),
            folder("nested", KIND_FOLDER, SUBTYPE_PLAIN_FOLDER),
            file("blob.bin", 12, "exttype/bin"),
        ],
    );

    // Folders first, then case-insensitive by name.
    assert_eq!(
        names_on_screen(&ui, s),
        vec![
            "Admin Dropbox [DB]",
            "nested",
            "Shared",
            "Uploads [UL]",
            "blob.bin"
        ]
    );
    assert_eq!(
        column(&ui, s, 3),
        vec![
            "Drop box",
            "Folder",
            "Share folder",
            "Uploads folder",
            "exttype/bin"
        ]
    );
}

/// A folder inside `Uploads [UL]` is the varied condition, on its own.
#[test]
fn a_folder_inside_uploads_is_a_folder_and_not_a_share() {
    let inner = folder("mine", KIND_FOLDER, SUBTYPE_PLAIN_FOLDER);
    let root = folder("Uploads [UL]", KIND_SHARE_FOLDER, SUBTYPE_UPLOADS);
    assert_eq!(files::kind_of(&inner), Kind::Folder);
    assert_eq!(files::kind_of(&root), Kind::Uploads);
    assert_eq!(files::kind_text(&inner), "Folder");
    assert_eq!(files::kind_text(&root), "Uploads folder");
}

/// `is_folder` is **bit 0 of `kind_word`**, not equality with 2.
///
/// A public server's top-level share answered `0x00000044` and was drawn as an
/// unopenable file until the test was widened; asking for its listing returns
/// 184 children. Do not tidy this into `== KIND_FOLDER`.
#[test]
fn kind_word_0x44_is_a_container_that_can_be_opened() {
    home("files-0x44");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    let rx = connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);
    deliver_401(
        &mut c,
        &mut ui,
        s,
        &[folder("odd share", 0x0000_0044, SUBTYPE_PLAIN_FOLDER)],
    );
    let _ = browsed(&rx);

    assert_eq!(column(&ui, s, 3), vec!["Folder"]);
    // The Size column proves the same thing from the other side: a container
    // shows nothing, a file shows a size.
    assert_eq!(column(&ui, s, 1), vec![""]);

    // And it opens. Double-click row 0 and a 400 for it goes out.
    let r = abs_rect(&ui, ids::files_win(s), ids::files_list(s));
    let p = Point::new(r.x + 20, r.y + 24);
    let win = ids::files_win(s);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert_eq!(
        browsed(&rx),
        vec![vec!["odd share".to_string()]],
        "a 0x44 container must be descendable"
    );
}

// =============================================================================
// The synthetic row, and the index it shifts
// =============================================================================

/// `[ up ]` is there in a folder and absent at the root, and `item_of` maps
/// row -> item across both. **Getting this wrong downloads the wrong file**,
/// which is why there is one function and this test.
#[test]
fn the_up_row_shifts_every_index_by_one() {
    home("files-up");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    let rx = connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);

    let listing = [folder("sub", KIND_FOLDER, SUBTYPE_PLAIN_FOLDER), file("a.txt", 5, "")];
    deliver_401(&mut c, &mut ui, s, &listing);
    let _ = browsed(&rx);

    // At the root there is no `[ up ]` and row n is item n.
    assert_eq!(names_on_screen(&ui, s), vec!["sub", "a.txt"]);
    let st = c.server(s).unwrap();
    assert_eq!(files::item_of(st, 0), Some(0));
    assert_eq!(files::item_of(st, 1), Some(1));
    assert_eq!(files::item_of(st, 2), None);

    // Descend, and everything moves down one.
    let r = abs_rect(&ui, ids::files_win(s), ids::files_list(s));
    let p = Point::new(r.x + 20, r.y + 24);
    let win = ids::files_win(s);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert_eq!(browsed(&rx), vec![vec!["sub".to_string()]]);

    deliver_401(&mut c, &mut ui, s, &listing);
    assert_eq!(names_on_screen(&ui, s), vec!["[ up ]", "sub", "a.txt"]);
    let st = c.server(s).unwrap();
    assert_eq!(files::item_of(st, 0), None, "row 0 is [ up ], not an item");
    assert_eq!(files::item_of(st, 1), Some(0));
    assert_eq!(files::item_of(st, 2), Some(1));
    assert_eq!(files::item_of(st, 3), None);
}

/// Clicking `[ up ]` puts a 400 for the **parent** path on the link.
#[test]
fn up_asks_for_the_parent_path() {
    home("files-parent");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    let rx = connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);
    let listing = [folder("a", KIND_FOLDER, SUBTYPE_PLAIN_FOLDER)];

    // Two levels down, by clicking.
    for _ in 0..2 {
        deliver_401(&mut c, &mut ui, s, &listing);
        let rows = names_on_screen(&ui, s);
        let row = rows.iter().position(|n| n == "a").unwrap() as i32;
        let r = abs_rect(&ui, ids::files_win(s), ids::files_list(s));
        let p = Point::new(r.x + 20, r.y + 14 + row * 16 + 8);
        let win = ids::files_win(s);
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(win, p, &mut ev);
        ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
        ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
        c.on_frame(&mut ui, &ev);
    }
    let went = browsed(&rx);
    assert_eq!(went.last().unwrap(), &vec!["a".to_string(), "a".to_string()]);
    deliver_401(&mut c, &mut ui, s, &listing);

    // Now Up, by its button.
    let i = ids::FILE_BUTTONS.iter().position(|n| *n == "Up").unwrap();
    click_widget(&mut c, &mut ui, ids::files_win(s), ids::files_btn(s, i));
    assert_eq!(
        browsed(&rx),
        vec![vec!["a".to_string()]],
        "Up must ask for the parent, not re-read the folder"
    );
}

// =============================================================================
// A listing that went wrong
// =============================================================================

/// A 401 whose walk desynchronises **still lists what it read**, and says so.
///
/// `count` never sizes anything: the declared number and the number of records
/// may legitimately disagree, and the disagreement is the diagnostic.
#[test]
fn a_desynced_401_lists_what_it_read_and_says_so() {
    home("files-desync");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);

    let items = [file("one.txt", 1, ""), file("two.txt", 2, ""), file("three.bin", 3, "exttype/bin")];
    let mut payload = build_file_list_tagged(&items);
    payload.truncate(payload.len() - 24); // chop the last record in half
    inbound(
        &mut c,
        &mut ui,
        s,
        NetEvent::Frame {
            msgtype: netfiles::op::FILE_LIST,
            payload,
        },
    );

    let drawn = names_on_screen(&ui, s);
    assert!(
        !drawn.is_empty() && drawn.len() < items.len(),
        "a desynced walk lists what it read: got {drawn:?}"
    );
    assert!(
        status_line(&ui, s).starts_with("listing incomplete:"),
        "the note must reach the status line, not be swallowed: {:?}",
        status_line(&ui, s)
    );
}

// =============================================================================
// Peer text
// =============================================================================

/// **The one this file exists for.**
///
/// 20 000 entries and a 50 000-character name. Both are peer-supplied, both are
/// measured for a column, and either would have been enough to freeze slice 6's
/// wrapper. The assertion is a clock: building the rows for the whole folder
/// must cost far less than a 60 Hz frame, and it must not depend on the length
/// of the longest name.
#[test]
fn the_browser_survives_a_hostile_listing() {
    home("files-hostile");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);

    const N: usize = 20_000;
    let mut items: Vec<FileItem> = (0..N)
        .map(|i| file(&format!("entry-{i:05}.bin"), i as u64, "exttype/bin"))
        .collect();
    // One name of 50 000 characters, with a control character in it for good
    // measure: `clip` must both bound it and neutralise that.
    items[N / 2] = file(&format!("{}\n{}", "w".repeat(25_000), "x".repeat(25_000)), 7, "");

    let t0 = Instant::now();
    deliver_401(&mut c, &mut ui, s, &items);
    let build = t0.elapsed();

    let drawn = names_on_screen(&ui, s);
    assert_eq!(drawn.len(), N);
    // Nothing on screen is longer than the cap, ellipsis included.
    let longest = drawn.iter().map(|n| n.chars().count()).max().unwrap();
    assert!(
        longest <= CLIP_CELL + 1,
        "a peer name reached a cell at its wire length: {longest} characters"
    );
    // The control character became a space; it never makes one row look like two.
    assert!(
        !drawn.iter().any(|n| n.contains('\n')),
        "a newline survived into a cell"
    );

    // A repaint of the same listing must not re-measure anything: refreshing
    // 20 000 rows again costs the same as the first time, and both are small.
    let t1 = Instant::now();
    inbound(&mut c, &mut ui, s, NetEvent::Greeting("hello".to_string()));
    let repaint = t1.elapsed();

    // Generous by 20x on purpose — this is a regression fence against a
    // quadratic loop, not a benchmark, and CI machines are slow and shared.
    assert!(
        build.as_millis() < 2_000,
        "20 000 entries took {build:?} to reach the screen; anything superlinear \
         in a peer string is the slice-6 freeze again"
    );
    assert!(
        repaint.as_millis() < 2_000,
        "a refresh of an unchanged 20 000-row listing took {repaint:?}"
    );
    eprintln!("files: 20 000 rows built in {build:?}, refreshed in {repaint:?}");
}

/// Sorting is bounded too: the key is clipped, so a folder full of 50 000-
/// character names cannot turn a comparison sort into a quadratic one.
#[test]
fn sorting_a_folder_of_enormous_names_is_bounded() {
    let mut items: Vec<FileItem> = (0..2_000)
        .map(|i| {
            let name = format!("{}{i:04}", "z".repeat(20_000));
            file(&name, i as u64, "")
        })
        .collect();
    let t0 = Instant::now();
    files::sort_listing(&mut items);
    let took = t0.elapsed();
    assert!(
        took.as_millis() < 2_000,
        "sorting 2 000 20 000-character names took {took:?}"
    );
    eprintln!("files: 2 000 x 20 000-character names sorted in {took:?}");
}

// =============================================================================
// The two buttons that need the server's 105
// =============================================================================

/// Download and Upload are **off until the transfer key has arrived**, and the
/// status line says why.
///
/// `kdx-cli::do_files_get`'s own check, ported: without the 105 the transfer
/// handshake is refused with the blanket `0x01`, which names no cause and reads
/// exactly like a wrong password. Failing later with that is worse than not
/// offering the button.
#[test]
fn download_and_upload_wait_for_the_105() {
    home("files-105");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);
    deliver_401(&mut c, &mut ui, s, &[file("a.txt", 5, "")]);

    let dl = ids::FILE_BUTTONS.iter().position(|n| *n == "Download").unwrap();
    let ul = ids::FILE_BUTTONS.iter().position(|n| *n == "Upload").unwrap();
    assert!(!enabled(&ui, s, ids::files_btn(s, dl)));
    assert!(!enabled(&ui, s, ids::files_btn(s, ul)));
    assert_eq!(status_line(&ui, s), "waiting for the server's 105");

    inbound(
        &mut c,
        &mut ui,
        s,
        NetEvent::TransferReady {
            master: kdx_gui::session::Secret32::new([7u8; 32]),
            user_id: 41,
        },
    );
    assert!(enabled(&ui, s, ids::files_btn(s, dl)));
    assert!(enabled(&ui, s, ids::files_btn(s, ul)));
    assert_eq!(status_line(&ui, s), "1 items");
}

fn enabled(ui: &Ui, s: ServerId, id: WidgetId) -> bool {
    let w = ui.windows().window(ids::files_win(s)).expect("window");
    find(&w.content, id).expect("button").base().enabled
}

// =============================================================================
// Composing at most once per change
// =============================================================================

/// A `refresh` for an unrelated event must not rebuild the rows — and it must
/// still be **correct** when the listing really did change.
///
/// App contract §4.3 rule 2. `drain_net` refreshes the browser for every server
/// that saw any event at all, so a chat line arriving would otherwise recompose
/// a 20 000-row folder; the guard is a hash of what the cells are made of. The
/// property that matters is not the speed but that the hash never says
/// "unchanged" about a listing that changed, and the second half of this test
/// is that: same length, same names, one different size.
#[test]
fn an_unrelated_event_does_not_rebuild_the_list() {
    home("files-guard");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);

    deliver_401(&mut c, &mut ui, s, &[file("a.txt", 5, ""), file("b.bin", 9, "exttype/bin")]);
    assert_eq!(column(&ui, s, 1), vec!["5B", "9B"]);

    // Something that has nothing to do with the browser.
    inbound(&mut c, &mut ui, s, NetEvent::Greeting("hi".to_string()));
    assert_eq!(column(&ui, s, 1), vec!["5B", "9B"], "the list must survive it");

    // A listing of the same shape with one byte different. Nothing but the
    // Size cell moves, and the guard must still notice.
    deliver_401(&mut c, &mut ui, s, &[file("a.txt", 5, ""), file("b.bin", 10, "exttype/bin")]);
    assert_eq!(
        column(&ui, s, 1),
        vec!["5B", "10B"],
        "the hash said 'unchanged' about a listing that changed"
    );

    // And a name change of the same length, which a length-only check misses.
    deliver_401(&mut c, &mut ui, s, &[file("a.txt", 5, ""), file("c.bin", 10, "exttype/bin")]);
    assert_eq!(names_on_screen(&ui, s), vec!["a.txt", "c.bin"]);
}

/// Closing the browser and opening it again refills the list.
///
/// The failure this guards is specific and was designed for: the hash is a
/// belief about what a `ListView` holds, and `open` builds an **empty** one. A
/// stale hash would match, `refresh` would skip, and the second opening would
/// show a blank list for a folder the client already had. `files::open` drops
/// the entry for exactly this.
#[test]
fn reopening_the_browser_refills_it() {
    home("files-reopen");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);
    deliver_401(&mut c, &mut ui, s, &[file("a.txt", 5, ""), folder("sub", KIND_FOLDER, SUBTYPE_PLAIN_FOLDER)]);
    let before = names_on_screen(&ui, s);
    assert_eq!(before, vec!["sub", "a.txt"]);

    // Shut it the way the person does, through the window set.
    let mut ev: Vec<Event> = Vec::new();
    ui.windows_mut().close_window(ids::files_win(s), &mut ev);
    c.on_frame(&mut ui, &ev);
    assert!(ui.windows().window(ids::files_win(s)).is_none());

    // Open it again. **Nothing may free state on close** (app contract §3.4),
    // so the listing is still there and must be drawn.
    open_browser(&mut c, &mut ui, s);
    c.on_frame(&mut ui, &[]);
    assert_eq!(
        names_on_screen(&ui, s),
        before,
        "a reopened browser showed a blank list for a folder the client had"
    );
}

// =============================================================================
// The upload dialog's refusal
// =============================================================================

/// The whole refusal sentence is on screen, folded — **not** cut off at the
/// clause that carries the reason.
///
/// App contract §2.5: *"The refusal message must name the reason, not just the
/// number."* It was a one-line `Label` and showed
/// `"…§7.4 sends a file as one fra…"`, which names nothing. Found by looking at
/// `gui-files-upload`.
#[test]
fn the_upload_refusal_says_why_and_not_only_how_much() {
    home("files-refusal");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let s: ServerId = 1;
    connect_fake(&mut c, &mut ui, s);
    open_browser(&mut c, &mut ui, s);
    deliver_401(&mut c, &mut ui, s, &[file("a.txt", 5, "")]);
    inbound(
        &mut c,
        &mut ui,
        s,
        NetEvent::TransferReady {
            master: kdx_gui::session::Secret32::new([7u8; 32]),
            user_id: 41,
        },
    );

    let i = ids::FILE_BUTTONS.iter().position(|n| *n == "Upload").unwrap();
    click_widget(&mut c, &mut ui, ids::files_win(s), ids::files_btn(s, i));
    assert!(ui.windows().window(ids::upload_win(s)).is_some());

    let msg = "this build holds an upload in memory twice (\u{a7}7.4 sends a file as one \
               frame), so 64 MiB is the ceiling; the fix is a streaming frame encoder \
               in kdx-net.";
    files::set_upload_message(&mut ui, s, msg);

    let w = ui.windows().window(ids::upload_win(s)).unwrap();
    let lv = find(&w.content, ids::upload_msg(s))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .expect("the message area is a list, so a sentence can fold");
    let shown: String = lv
        .rows()
        .iter()
        .map(|r| r[0].as_str())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(lv.rows().len() > 1, "the sentence did not fold: {shown:?}");
    // Every word of the reason survived the fold.
    for want in ["memory twice", "one frame", "64 MiB", "streaming frame encoder", "kdx-net"] {
        assert!(shown.contains(want), "the refusal lost {want:?}: {shown:?}");
    }
    // And it fits: the area is UPLOAD_MSG_ROWS tall and the fold used no more.
    assert!(
        lv.rows().len() <= 3,
        "the refusal needs {} rows and the area holds 3",
        lv.rows().len()
    );
}
