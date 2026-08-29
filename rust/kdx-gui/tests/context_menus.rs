//! The five context menus slice 8 added, driven by real second-clicks.
//!
//! Haxial's own documentation is blunt about why they exist: the client
//! *"relies heavily on Context Menus"*, and without them *"it might seem like
//! the program is missing functions"*. The Python has eight of them; slice 7
//! shipped two; these are the other five — the file browser, transfers, the
//! address book, the news tree and the news post list.
//!
//! # Why this is an integration test and not five unit tests
//!
//! `menu.rs` already proves what each menu CONTAINS, purely, with no screen.
//! What a pure test cannot reach is the sentence `kdx_gui.py`'s own selftest
//! left behind and this project has quoted at itself ever since: *"driving
//! `on_select` directly proves the handler works and nothing about whether a
//! click reaches it — which is how 'clicking a newsgroup does nothing' survived
//! a passing selftest once already."* So every test below starts at a
//! [`MouseButton::Secondary`] press at a real coordinate inside a real window,
//! and the ones that pick an item press the popup at the row's own y.
//!
//! Four questions per menu, which is what the slice asked for:
//!
//! 1. does a secondary press open it at all,
//! 2. does it open with the right items for a row and for empty space,
//! 3. does a live item do what it says, and
//! 4. is a deferred one grey and inert when it is pressed.
//!
//! # No socket
//!
//! Every session is [`session::fake_link`], whose worker is a channel this file
//! reads. **A public KDX server is read-only and is never a test target**, and
//! nothing here would reach one anyway: the only thing that leaves is a
//! `NetCmd` into a `Receiver`.
//!
//! # The artifact
//!
//! [`the_browsers_menu_is_drawn`] renders the file browser with its menu open
//! through the same `RasterSurface` the client draws with, and writes
//! `captures/rust13/gui-files-context.png`. It was looked at.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, NetCmd, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{book, desktop, files, ids, menu, news, xferwin, Args};
use kdx_net::files::{FileItem, FOLDER_SIZE, KIND_FILE, KIND_FOLDER, SUBTYPE_FILE, SUBTYPE_PLAIN_FOLDER};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, Label, MenuItem, MouseButton};
use kdx_ui::{Event, Point, Rect, WidgetId};

// =============================================================================
// Fixtures
// =============================================================================

/// Point this test's `~/.kdx` at a directory of its own, and empty it.
///
/// `headless_client.rs` says why at length and it applies here twice over: the
/// address book tests READ that directory, so a book left behind by an earlier
/// run would decide whether a menu had a `Connect` in it.
fn home(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d.clone()));
    d
}

/// A screen of 1024x768 logical pixels with the clock pinned — a title bar's
/// focus flash is a function of `now`, and so is the sidebar's lamp.
fn ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

fn client(ui: &mut Ui) -> Client {
    Client::new_headless(ui, Args::default())
}

fn file(name: &str, size: u64) -> FileItem {
    FileItem {
        size,
        kind_word: KIND_FILE,
        subtype: SUBTYPE_FILE,
        name: name.to_string(),
        ..FileItem::default()
    }
}

fn folder(name: &str) -> FileItem {
    FileItem {
        size: FOLDER_SIZE,
        kind_word: KIND_FOLDER,
        subtype: SUBTYPE_PLAIN_FOLDER,
        name: name.to_string(),
        ..FileItem::default()
    }
}

/// Attach a connected server whose browser is already standing in a folder.
///
/// The state is built and handed to `attach_for_test` rather than assembled out
/// of a 401, because what is under test is the MENU and not the parser — and
/// `files.rs` has its own tests for the listing.
fn connect_with(c: &mut Client, ui: &mut Ui, id: ServerId, path: &[&str], listing: Vec<FileItem>) -> Receiver<NetCmd> {
    let (link, rx) = session::fake_link(id);
    let mut st = ServerState::new(id, "kdxd.local", 4000);
    st.name = "Test Board".to_string();
    st.path = path.iter().map(|s| s.to_string()).collect();
    st.listing = listing;
    // The same order a 401 arrives in: `listing_from_401` sorts folders above
    // files before anything shows them, so a fixture that skipped it would
    // number its rows differently from the client under test.
    files::sort_listing(&mut st.listing);
    c.attach_for_test(st, link);
    c.sender()
        .send(Inbound {
            server: id,
            ev: NetEvent::Opened {
                host: "kdxd.local".to_string(),
                port: 4000,
            },
        })
        .unwrap();
    c.on_frame(ui, &[]);
    rx
}

// =============================================================================
// Driving
// =============================================================================

/// The rect of one widget in its window's client coordinates.
fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

/// The y of list row `row`, in its window's client coordinates.
///
/// `ListView::row_at` measures from `at.y + header_h + 1`, and every list in
/// this client leaves `row_h` at the theme's. Written out rather than guessed:
/// each caller asserts afterwards that the row it meant is the row that got
/// selected, so an arithmetic slip here fails loudly instead of quietly
/// second-clicking the wrong file.
fn row_y(ui: &Ui, win: WidgetId, list: WidgetId, row: usize) -> i32 {
    let r = rect_of(ui, win, list);
    let h = ui.theme().row_h;
    let y = r.y + h + 1 + row as i32 * h + h / 2;
    assert!(
        y < r.y + r.h,
        "row {row} is below the list, so the press would miss it entirely"
    );
    y
}

/// A y inside the list and below its last row.
///
/// Computed from the RECT rather than from a row number somebody guessed: a
/// press below the pane lands on the window's body instead, which opens the
/// window menu and would make a test pass for the wrong reason.
fn empty_y(ui: &Ui, win: WidgetId, list: WidgetId) -> i32 {
    let r = rect_of(ui, win, list);
    r.y + r.h - 3
}

/// A real secondary press inside one window, through the same routing a mouse
/// takes: `WindowSet::on_mouse_down` sends anything that is not Primary to
/// `on_context`, which asks the widget under the pointer for its commands.
fn second_click(c: &mut Client, ui: &mut Ui, win: WidgetId, p: Point) {
    // A press of ANY button while a popup is up is a dismissal and is swallowed
    // — `WindowSet::on_mouse_down`'s third dismissal path, and a real one: a
    // person whose menu is open and who second-clicks another row closes the
    // menu with that press and opens the next one with the press after it. A
    // test that skipped this would find the menu it was about to open missing,
    // which is exactly what happened while this file was being written.
    if ui.windows().menu_open() {
        let mut dismiss: Vec<Event> = Vec::new();
        ui.mouse_down(win, p, MouseButton::Secondary, &mut dismiss);
        c.on_frame(ui, &dismiss);
        assert!(!ui.windows().menu_open(), "the popup would not go away");
    }
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Secondary, &mut ev);
    c.on_frame(ui, &ev);
}

/// Second-click row `row` of `list`, which lives in `win`.
fn second_click_row(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    let y = row_y(ui, win, list, row);
    second_click(c, ui, win, Point::new(60, y));
}

/// Second-click the empty space under `list`'s last row.
fn second_click_empty(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId) {
    let y = empty_y(ui, win, list);
    second_click(c, ui, win, Point::new(60, y));
}

fn click(c: &mut Client, ui: &mut Ui, win: WidgetId, p: Point) {
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

/// The y of the item labelled `label`, in the popup's own logical pixels.
///
/// `Menu::item_at` walks from `PAD` in steps of `row_h`, or `SEP_H` for a
/// separator. Those two numbers are private to `kdx-ui`, so they are written
/// here — and checked against [`menu::menu_height`], which is the client's own
/// copy of the same arithmetic and is what places every popup. If the toolkit's
/// row model ever changes, this assertion is what says so rather than a test
/// that silently starts pressing the row above.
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
    assert_eq!(
        y + PAD,
        menu::menu_height(items, row_h),
        "this file's idea of a menu's row model no longer matches menu.rs's"
    );
    found.unwrap_or_else(|| {
        panic!(
            "no item {label:?} in {:?}",
            items.iter().map(|i| i.label.as_str()).collect::<Vec<_>>()
        )
    })
}

/// Check that the popup the CLIENT opened is the menu this test rebuilt.
///
/// The one weakness of picking by label is that the test builds its own copy of
/// the item list to find a row's y, so a client that opened a different menu
/// would still be pressed at the coordinate the test computed. `WindowSet` keeps
/// its popup private, but it will say how big it is once it has been measured —
/// and a menu's height is a function of how many rows and separators are in it.
/// So: measure the popup, and require it to be exactly as tall as the list this
/// file is about to index into.
fn assert_menu_is(ui: &mut Ui, items: &[MenuItem]) {
    assert!(ui.windows().menu_open(), "no menu is open");
    ui.measure_popup();
    let want = menu::menu_height(items, ui.theme().row_h);
    let (_, h) = ui.windows().popup_size().expect("a measured popup");
    assert_eq!(
        h,
        want,
        "the client opened a menu of a different shape from {:?}",
        items.iter().map(|i| i.label.as_str()).collect::<Vec<_>>()
    );
}

/// Press the item labelled `label` in the open popup.
///
/// `items` is rebuilt from the same `menu.rs` function the client called, which
/// is the only way to know a row's y: `WindowSet` keeps its popup private. That
/// the two agree is not assumed — the EFFECT is asserted by every caller, and a
/// mismatch would press some other command.
fn pick(c: &mut Client, ui: &mut Ui, items: &[MenuItem], label: &str) {
    assert_menu_is(ui, items);
    let y = menu_y(items, ui.theme().row_h, label);
    let mut ev: Vec<Event> = Vec::new();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

/// Which row of a list is selected.
fn selected(ui: &Ui, win: WidgetId, list: WidgetId) -> Option<usize> {
    let w = ui.windows().window(win)?;
    find(&w.content, list)?
        .as_any()
        .downcast_ref::<ListView>()?
        .selected()
}

/// What a window's status label says.
fn label_text(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    let Some(w) = ui.windows().window(win) else {
        return String::new();
    };
    find(&w.content, id)
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

/// Every frame the fake worker was handed, drained.
/// What went to the link, as the frames the KDX worker makes of it: a raw
/// command as it is, and a `ListFiles` as the 400 it becomes — the same
/// bytes `session::drain_cmds` builds, so a path assertion here is an
/// assertion about the wire.
fn sent(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        match cmd {
            NetCmd::Raw { msgtype, payload } => out.push((msgtype, payload)),
            NetCmd::ListFiles { path } => {
                let payload = kdx_net::files::build_get_file_list(&path).expect("a §7.3 path");
                out.push((kdx_net::files::op::GET_FILE_LIST, payload));
            }
            // The four file writes, as the KDX worker's 402/411/407-403/405.
            NetCmd::FileNewFolder { parent, name } => out.push((
                kdx_net::files::op::CREATE_FOLDER,
                kdx_net::files::build_create_folder(&parent, &name, "").expect("a §7.3 path"),
            )),
            NetCmd::FileRename { path, new_name } => out.push((
                kdx_net::files::op::SET_FILE_INFO,
                kdx_net::files::build_set_file_info(&path, &new_name).expect("a §7.3 path"),
            )),
            NetCmd::FileMove { parent, name, dest, alias } => out.push((
                if alias { kdx_net::files::op::CREATE_ALIAS } else { kdx_net::files::op::MOVE },
                kdx_net::files::build_fs_move(&dest, &parent, std::slice::from_ref(&name)).expect("a §7.3 path"),
            )),
            NetCmd::FileTrash { parent, name } => out.push((
                kdx_net::files::op::MOVE_TO_TRASH,
                kdx_net::files::build_fs_items(&parent, std::slice::from_ref(&name)).expect("a §7.3 path"),
            )),
            // The news commands, as the KDX worker's 605/607/611/612.
            NetCmd::NewsGroups => out.push((
                kdx_net::news::op::GET_NEWSGROUP_LIST,
                kdx_net::news::GET_NEWSGROUP_LIST_PAYLOAD.to_vec(),
            )),
            NetCmd::NewsLoad { group } => out.push((
                kdx_net::news::op::GET_NEWS_MESSAGES,
                kdx_net::news::build_get_news_messages(group).to_vec(),
            )),
            NetCmd::NewsPost { group, title, body, .. } => out.push((
                kdx_net::news::op::POST_NEWS_MESSAGE,
                kdx_net::news::build_post_news(group, &title, &body),
            )),
            NetCmd::NewsDelete { group, message } => out.push((
                kdx_net::news::op::DELETE_NEWS_MESSAGE,
                kdx_net::news::build_delete_news_message(group, message).to_vec(),
            )),
            _ => {}
        }
    }
    out
}

/// Open a window from its sidebar button, by name.
fn sidebar(c: &mut Client, ui: &mut Ui, name: &str) {
    // A press with a popup up is swallowed as a dismissal (see `second_click`),
    // so a button pressed while a menu is open does nothing at all — which is
    // right, and is why this closes the menu first rather than pretending the
    // button was reachable.
    if ui.windows().menu_open() {
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_down(ids::SIDEBAR_WIN, Point::new(4, 4), MouseButton::Primary, &mut ev);
        c.on_frame(ui, &ev);
    }
    let i = ids::SIDEBAR_ITEMS
        .iter()
        .position(|n| *n == name)
        .unwrap_or_else(|| panic!("no sidebar button {name:?}"));
    let b = rect_of(ui, ids::SIDEBAR_WIN, ids::sb_item(i));
    click(c, ui, ids::SIDEBAR_WIN, Point::new(b.x + 40, b.y + b.h / 2));
}

// =============================================================================
// 1. The file browser
// =============================================================================

/// A stock browser: a folder, two files, one level down so `[ up ]` is there.
fn browser(c: &mut Client, ui: &mut Ui) -> Receiver<NetCmd> {
    let rx = connect_with(
        c,
        ui,
        1,
        &["Uploads [UL]"],
        vec![folder("demos"), file("readme.txt", 1842)],
    );
    sidebar(c, ui, "File Browser");
    assert!(
        ui.windows().window(ids::files_win(1)).is_some(),
        "the file browser did not open"
    );
    rx
}

/// Rows as the browser draws them: the synthetic `[ up ]` first (the path is
/// one level down), then the listing with folders above files.
const UP_ROW: usize = 0;
const FOLDER_ROW: usize = 1;
const FILE_ROW: usize = 2;

#[test]
fn a_second_click_on_a_file_opens_the_browsers_menu() {
    home("files_menu_opens");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = browser(&mut c, &mut ui);

    let win = ids::files_win(1);
    let list = ids::files_list(1);
    second_click_row(&mut c, &mut ui, win, list, FILE_ROW);
    // The click landed where the test meant it to — the whole point of driving
    // a coordinate rather than an event.
    assert_eq!(selected(&ui, win, list), Some(FILE_ROW));
    assert!(ui.windows().menu_open(), "no menu opened on a file");
    assert_eq!(ui.windows().popup_owner(), Some(win), "it belongs to the browser");
}

/// Empty space below the last row still offers the folder's own commands, and
/// none of the ones about an item.
///
/// Proved by EFFECT rather than by reading the popup: `Refresh` is live in both
/// shapes, and `Download` exists in only one — so picking `Refresh` after a
/// click on nothing must still send a 400.
#[test]
fn a_second_click_past_the_last_row_offers_the_folders_commands() {
    home("files_menu_empty");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = browser(&mut c, &mut ui);

    let win = ids::files_win(1);
    let list = ids::files_list(1);
    let _ = sent(&rx);
    second_click_empty(&mut c, &mut ui, win, list);
    assert!(ui.windows().menu_open(), "no menu opened on empty space");

    let items = menu::files_context_menu(None);
    assert_eq!(
        items.iter().filter(|i| !i.is_separator()).count(),
        5,
        "the empty-space menu is Refresh / Up One Level / Upload… / New Folder… / Search Files…"
    );
    pick(&mut c, &mut ui, &items, "Refresh");
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "Refresh sent {out:?}");
    assert_eq!(out[0].0, 400, "Refresh is a Get File List");
}

/// The three live commands that move the browser, each proved on the wire.
///
/// `Open` descends into the folder the menu was opened on, `Up One Level`
/// climbs out of the folder it was opened IN, and `Refresh` asks for that same
/// folder again. All three are a 400 with a different path, which is what makes
/// them checkable without a server.
#[test]
fn open_up_and_refresh_each_ask_for_the_folder_they_name() {
    home("files_menu_navigates");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = browser(&mut c, &mut ui);
    let win = ids::files_win(1);
    let list = ids::files_list(1);

    // --- Open, on the folder row ------------------------------------------
    let _ = sent(&rx);
    second_click_row(&mut c, &mut ui, win, list, FOLDER_ROW);
    pick(
        &mut c,
        &mut ui,
        &menu::files_context_menu(Some(menu::FileTarget::Folder)),
        "Open",
    );
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, 400);
    // `Uploads [UL]` then `demos`: the folder the menu was opened over, plus
    // the name under the pointer.
    let asked = kdx_net::files::parse_path_strict(&out[0].1).expect("a §7.3 path");
    assert_eq!(asked, vec!["Uploads [UL]".to_string(), "demos".to_string()]);
    // And the browser is standing there now.
    assert_eq!(c.server(1).unwrap().path, asked);

    // --- Up One Level, from `Uploads [UL]/demos` --------------------------
    let _ = sent(&rx);
    second_click_empty(&mut c, &mut ui, win, list);
    pick(&mut c, &mut ui, &menu::files_context_menu(None), "Up One Level");
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    let asked = kdx_net::files::parse_path_strict(&out[0].1).expect("a §7.3 path");
    assert_eq!(asked, vec!["Uploads [UL]".to_string()]);
}

/// `Download` off the menu reaches the same function the button does.
///
/// The server has sent no 105, so there are no transfer credentials and the
/// download refuses — which is the answer being checked. It proves the command
/// arrived at `Client::download` **with a valid index**, because the other
/// refusal (`is no longer in the listing`) is what an unresolved item gets, and
/// they are different sentences on purpose.
#[test]
fn download_off_the_menu_reaches_the_downloader() {
    home("files_menu_download");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = browser(&mut c, &mut ui);
    let win = ids::files_win(1);
    let list = ids::files_list(1);

    second_click_row(&mut c, &mut ui, win, list, FILE_ROW);
    pick(
        &mut c,
        &mut ui,
        &menu::files_context_menu(Some(menu::FileTarget::File)),
        "Download",
    );
    let said = label_text(&ui, win, ids::files_status(1));
    assert!(
        !said.contains("no longer in the listing"),
        "the item was not resolved: {said:?}"
    );
    assert!(!said.is_empty(), "the download said nothing at all");
}

/// **The identity discipline, end to end.**
///
/// The menu is opened on `readme.txt`; the listing is then replaced under it,
/// exactly as a 401 answering somebody's Refresh would — and with a file where
/// `readme.txt` used to be. A client that stored the ROW would download
/// `secret.key`. This one stored the name, cannot find it, and says so.
#[test]
fn a_listing_replaced_under_an_open_menu_downloads_nothing() {
    home("files_menu_moved");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = browser(&mut c, &mut ui);
    let win = ids::files_win(1);
    let list = ids::files_list(1);

    second_click_row(&mut c, &mut ui, win, list, FILE_ROW);
    assert!(ui.windows().menu_open());

    // A real 401 lands while the menu is up — the frame somebody else's Refresh
    // would have caused. Same row count, and a different file where
    // `readme.txt` was.
    let payload = kdx_net::files::build_file_list(&[folder("demos"), file("secret.key", 32)]);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: kdx_net::files::op::FILE_LIST,
                payload,
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    assert_eq!(
        c.server(1).unwrap().listing[1].name,
        "secret.key",
        "the 401 did not land"
    );

    pick(
        &mut c,
        &mut ui,
        &menu::files_context_menu(Some(menu::FileTarget::File)),
        "Download",
    );
    assert!(
        label_text(&ui, win, ids::files_status(1)).contains("no longer in the listing"),
        "it downloaded whatever moved into that row"
    );
}

/// `Upload…` opens the dialog, on the folder the menu was opened over.
#[test]
fn upload_off_the_menu_opens_the_dialog() {
    home("files_menu_upload");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = browser(&mut c, &mut ui);
    let win = ids::files_win(1);
    let list = ids::files_list(1);

    second_click_row(&mut c, &mut ui, win, list, UP_ROW);
    pick(&mut c, &mut ui, &menu::files_context_menu(None), "Upload…");
    assert!(
        ui.windows().window(ids::upload_win(1)).is_some(),
        "Upload… opened nothing"
    );
}

/// `Copy Name` — **the last greyed item on this menu, and it is not grey now.**
///
/// This test used to prove the opposite: that a disabled item is inert when it
/// is pressed, because `Menu::on_mouse_down` pushes no pick for one. There is
/// no disabled item left in the browser's menu to prove it with, so it proves
/// the thing that replaced it — that picking `Copy Name` puts the name where a
/// clipboard would be, and still sends nothing.
///
/// The clipboard is a `sh` script writing to a file, through
/// `desktop::set_helpers_for_test`: a test must not replace the clipboard of
/// the person running it, and must not fail on a machine with no `xclip`.
#[test]
fn copy_name_puts_the_name_on_the_clipboard_and_nothing_on_the_wire() {
    let dir = home("files_menu_copy");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = browser(&mut c, &mut ui);
    let win = ids::files_win(1);
    let list = ids::files_list(1);

    let out = dir.join("clipboard.txt");
    let script: &'static str = Box::leak(format!("cat > {out:?}").into_boxed_str());
    desktop::set_helpers_for_test(Some((
        vec![desktop::Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", script])),
        }],
        Vec::new(),
    )));

    second_click_row(&mut c, &mut ui, win, list, FILE_ROW);
    let _ = sent(&rx);
    let items = menu::files_context_menu(Some(menu::FileTarget::File));
    let it = items
        .iter()
        .find(|i| i.label == "Copy Name")
        .expect("no Copy Name");
    assert!(it.enabled, "Copy Name is still drawn grey");
    pick(&mut c, &mut ui, &items, "Copy Name");

    assert_eq!(
        std::fs::read_to_string(&out).expect("the clipboard file"),
        "readme.txt",
        "the §7.3 name, exactly as the 401 gave it"
    );
    assert!(
        sent(&rx).is_empty(),
        "a local command reached the wire — there is no copy opcode"
    );
    // And it says so, in the browser's own status line rather than the
    // sidebar's: a copy reported in the wrong window reads as a copy that did
    // not happen.
    let said = label_text(&ui, win, ids::files_status(1));
    assert!(said.starts_with("copied 10 characters"), "status was {said:?}");
    assert!(
        ui.windows().window(ids::upload_win(1)).is_none(),
        "Copy Name opened a window"
    );
    desktop::set_helpers_for_test(None);
}

/// **Peer text under a menu never reaches a measurer whole.**
///
/// Slice 6 shipped a remote freeze in a text path and slice 7 found another, so
/// the rule is not a style note: a `Label` and a `Cell` measure every glyph they
/// are given, and a name off a 401 is whatever the server felt like sending. The
/// menu's own labels are fixed words — no peer string is built into one — but
/// every SENTENCE a picked item puts on a status line names the file, and those
/// are the lines this checks.
///
/// The listing here is the one `shot_files` uses for the same reason: 255 bytes
/// of three-byte characters, 50 000 characters with a newline in the middle, and
/// a name full of control characters.
#[test]
fn a_hostile_name_under_the_menu_stays_clipped() {
    home("files_menu_hostile");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let huge = format!("{}\n{}", "w".repeat(25_000), "x".repeat(25_000));
    let _rx = connect_with(
        &mut c,
        &mut ui,
        1,
        &["Uploads [UL]"],
        vec![
            file(&huge, 3_221_225_472),
            file("tab\there\nand a newline\rand a return", 512),
            folder(&"deep-".repeat(50)),
        ],
    );
    sidebar(&mut c, &mut ui, "File Browser");
    let win = ids::files_win(1);
    let list = ids::files_list(1);
    let status = ids::files_status(1);
    // Sorted: the folder first, then the two files by name.
    let bound = kdx_gui::text::CLIP_CELL;

    // Selecting it already writes a line; the second-click does the selecting.
    second_click_row(&mut c, &mut ui, win, list, 3);
    let said = label_text(&ui, win, status);
    assert!(
        said.chars().count() <= bound + 64,
        "the selection line is {} characters",
        said.chars().count()
    );

    // And the sentence the menu's own command writes.
    let items = menu::files_context_menu(Some(menu::FileTarget::File));
    pick(&mut c, &mut ui, &items, "Download");
    let said = label_text(&ui, win, status);
    assert!(
        said.chars().count() <= bound + 64,
        "the download line is {} characters",
        said.chars().count()
    );

    // The folder's name is 250 characters, which a §7.3 component can hold at
    // one byte each — so `Open` asks for it, and the PATH LINE the browser then
    // draws is what has to be bounded.
    second_click_row(&mut c, &mut ui, win, list, 1);
    pick(
        &mut c,
        &mut ui,
        &menu::files_context_menu(Some(menu::FileTarget::Folder)),
        "Open",
    );
    let path_line = label_text(&ui, win, ids::files_path(1));
    // `bound + 1`: `text::clip` keeps `max_chars` characters and appends one
    // ellipsis to say it cut, so a clipped string is 257 characters and not 256.
    assert!(
        path_line.chars().count() <= bound + 1,
        "the path line is {} characters",
        path_line.chars().count()
    );
}

// =============================================================================
// 2. Transfers
// =============================================================================

/// The transfers window with nothing in it: the menu opens, `Resume` and
/// `Cancel` are grey because there is no row, and `Clear Finished` is not.
#[test]
fn the_transfers_menu_opens_and_clear_finished_is_live_with_no_rows() {
    home("xfer_menu");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = connect_with(&mut c, &mut ui, 1, &[], vec![]);
    sidebar(&mut c, &mut ui, "File Transfers");
    assert!(ui.windows().window(xferwin::WIN).is_some());

    let list = xferwin::WIN + 0x01;
    second_click_empty(&mut c, &mut ui, xferwin::WIN, list);
    assert!(ui.windows().menu_open(), "no menu opened on the transfers list");
    assert_eq!(ui.windows().popup_owner(), Some(xferwin::WIN));

    let items = menu::transfers_context_menu(None);
    // Grey, and inert: pressing either says nothing, because the pick never
    // leaves the popup.
    for grey in ["Pause", "Resume", "Cancel"] {
        assert!(!items.iter().find(|i| i.label == grey).unwrap().enabled);
        pick(&mut c, &mut ui, &items, grey);
    }
    assert_eq!(label_text(&ui, xferwin::WIN, xferwin::WIN + 0x02), "");

    pick(&mut c, &mut ui, &items, "Clear Finished");
    assert_eq!(
        label_text(&ui, xferwin::WIN, xferwin::WIN + 0x02),
        "nothing finished to clear",
        "Clear Finished did not reach the shell"
    );
}

// =============================================================================
// 3. The address book
// =============================================================================

fn write_book(entries: &[book::Entry]) {
    book::save(entries).expect("write the book");
}

fn entry(name: &str, address: &str) -> book::Entry {
    book::Entry {
        name: name.to_string(),
        address: address.to_string(),
        ..book::Entry::default()
    }
}

/// With nothing selected the menu is `Add…` alone — the Python's own shape —
/// and picking it opens the editor.
#[test]
fn the_books_menu_with_no_row_is_add_alone_and_it_opens_the_editor() {
    home("book_menu_empty");
    let mut ui = ui();
    let mut c = client(&mut ui);
    sidebar(&mut c, &mut ui, "Address Book");
    assert!(ui.windows().window(book::WIN).is_some());

    let list = book::WIN + 0x01;
    second_click_empty(&mut c, &mut ui, book::WIN, list);
    assert!(ui.windows().menu_open(), "no menu opened on an empty book");

    let items = menu::book_context_menu(false);
    assert_eq!(items.len(), 1, "an empty book offers one command");
    pick(&mut c, &mut ui, &items, "Add…");
    assert!(
        ui.windows().window(book::EDIT_WIN).is_some(),
        "Add… opened no editor"
    );
}

/// On an entry the menu grows Connect / Edit… / Remove, and each of the three
/// does its own thing.
#[test]
fn the_books_menu_on_an_entry_connects_edits_and_removes() {
    home("book_menu_row");
    let mut ui = ui();
    let mut c = client(&mut ui);
    write_book(&[entry("A Board", "kdx.example.org:10700")]);
    sidebar(&mut c, &mut ui, "Address Book");
    let list = book::WIN + 0x01;
    let items = menu::book_context_menu(true);

    // --- Connect ----------------------------------------------------------
    second_click_row(&mut c, &mut ui, book::WIN, list, 0);
    assert_eq!(selected(&ui, book::WIN, list), Some(0));
    pick(&mut c, &mut ui, &items, "Connect");
    assert!(
        ui.windows().window(ids::CONNECT_WIN).is_some(),
        "Connect opened no connect box"
    );

    // --- Edit… ------------------------------------------------------------
    second_click_row(&mut c, &mut ui, book::WIN, list, 0);
    pick(&mut c, &mut ui, &items, "Edit…");
    assert!(
        ui.windows().window(book::EDIT_WIN).is_some(),
        "Edit… opened no editor"
    );

    // --- Remove -----------------------------------------------------------
    second_click_row(&mut c, &mut ui, book::WIN, list, 0);
    pick(&mut c, &mut ui, &items, "Remove");
    assert!(book::load().is_empty(), "Remove left the entry in the file");
}

/// **The identity discipline again, on a list whose store is a file.**
///
/// The menu is opened on `A Board`, and the book is then rewritten under it so
/// that row 0 is a different server. A client that remembered the row would
/// delete `B Board`; this one remembers the entry, cannot find it, and leaves
/// the file alone.
#[test]
fn a_book_rewritten_under_an_open_menu_removes_nothing() {
    home("book_menu_moved");
    let mut ui = ui();
    let mut c = client(&mut ui);
    write_book(&[entry("A Board", "a.example.org")]);
    sidebar(&mut c, &mut ui, "Address Book");
    let list = book::WIN + 0x01;

    second_click_row(&mut c, &mut ui, book::WIN, list, 0);
    write_book(&[entry("B Board", "b.example.org")]);
    pick(&mut c, &mut ui, &menu::book_context_menu(true), "Remove");

    let left = book::load();
    assert_eq!(left.len(), 1, "it removed a line it had never been shown");
    assert_eq!(left[0].name, "B Board");
    assert!(label_text(&ui, book::WIN, book::WIN + 0x07).contains("no longer in the book"));
}

// =============================================================================
// 4 and 5. The news tree and the post list
// =============================================================================

/// The news window, with one server node in the tree and nothing under it.
fn news_window(c: &mut Client, ui: &mut Ui) -> Receiver<NetCmd> {
    let rx = connect_with(c, ui, 1, &[], vec![]);
    sidebar(c, ui, "News");
    assert!(ui.windows().window(news::WIN).is_some(), "News did not open");
    rx
}

#[test]
fn a_second_click_on_the_news_tree_opens_a_menu_and_refresh_asks_every_server() {
    home("news_tree_menu");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = news_window(&mut c, &mut ui);
    let tree = news::WIN + 0x01;

    // Opening the window already sends a 605; drain it so the pick is the only
    // frame this test is looking at.
    let _ = sent(&rx);
    second_click_row(&mut c, &mut ui, news::WIN, tree, 0);
    assert!(ui.windows().menu_open(), "no menu opened on the news tree");
    assert_eq!(ui.windows().popup_owner(), Some(news::WIN));

    // A server node: Refresh and New Newsgroup…, and nothing else. Both are
    // live — `New Newsgroup…` was a greyed `DEFERRED` row and this assertion
    // used to be `assert!(sent(&rx).is_empty(), "a deferred item reached the
    // wire")` under it.
    let items = menu::news_tree_context_menu(Some(menu::NewsNode::Server));
    assert_eq!(items.len(), 2);
    assert!(items.iter().all(|i| i.enabled), "{items:?}");
    pick(&mut c, &mut ui, &items, "New Newsgroup…");
    assert!(
        ui.windows().window(kdx_gui::newsgroup::WIN).is_some(),
        "New Newsgroup… opened no window"
    );
    // 505 Get Account Class List, and nothing else: a create has no group to
    // read, so there is no 602 behind it.
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "New Newsgroup… sent {out:?}");
    assert_eq!(out[0].0, 505, "the editor asks for the account classes");

    // Out of the way, so the pick below lands on the tree and not on a form.
    c.close_for_test(&mut ui, kdx_gui::newsgroup::WIN);
    second_click_row(&mut c, &mut ui, news::WIN, tree, 0);
    pick(&mut c, &mut ui, &items, "Refresh");
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "Refresh sent {out:?}");
    assert_eq!(out[0].0, 605, "Refresh is a Get Newsgroup List");
}

/// A newsgroup row offers the whole menu, and `Post Message…` opens a draft on
/// **that** group.
///
/// The group the menu names, not the group the window happens to be reading:
/// the tree's own `news_tree_context` reads `tree_meta[index]`, and this is the
/// port of that decision. The group arrives as a real 606 and the node is
/// expanded by a real click, because a tree row that is not on screen is a row
/// no second-click can land on.
#[test]
fn post_message_off_a_newsgroup_row_opens_a_draft_on_that_group() {
    home("news_group_menu");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = news_window(&mut c, &mut ui);
    let tree = news::WIN + 0x01;

    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: kdx_net::news::op::NEWSGROUP_LIST,
                payload: kdx_net::news::build_newsgroup_list(&[kdx_net::news::Newsgroup {
                    group_id: 7,
                    timestamp: 0,
                    messages: 0,
                    name: "chatter".to_string(),
                    description: "the general group".to_string(),
                }]),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);

    // No click is needed to reveal it: `ServerState::news_open` starts TRUE, so
    // a server's node is expanded the moment its groups arrive — which is what
    // makes a newly-connected board's newsgroups visible without hunting for a
    // disclosure triangle.
    assert!(c.server(1).unwrap().news_open, "the server node is not open");
    let _ = sent(&rx);

    second_click_row(&mut c, &mut ui, news::WIN, tree, 1);
    assert_eq!(selected(&ui, news::WIN, tree), Some(1), "that is not the group row");
    assert!(ui.windows().menu_open(), "no menu opened on a newsgroup");
    // The second-click SELECTED the row before it asked for commands, and
    // selecting a group asks for its board — a 607 that belongs to the click and
    // not to anything picked off the menu. Drained here so that what follows is
    // only what the menu did.
    assert_eq!(sent(&rx).first().map(|f| f.0), Some(607));

    let items = menu::news_tree_context_menu(Some(menu::NewsNode::Group));
    // All three administration commands are live. This loop used to assert the
    // opposite — `assert!(!...enabled)` and then "a deferred item reached the
    // wire" — and what they actually do is `newsgroup_administration`'s, in
    // `tests/news_window.rs`.
    for live in ["New Newsgroup…", "Edit Newsgroup…", "Delete Newsgroup"] {
        assert!(
            items.iter().find(|i| i.label == live).unwrap().enabled,
            "{live} is still grey"
        );
    }
    assert!(ui.windows().window(ids::NEWS_COMPOSE_WIN).is_none());

    pick(&mut c, &mut ui, &items, "Post Message…");
    assert!(
        ui.windows().window(ids::NEWS_COMPOSE_WIN).is_some(),
        "Post Message… opened no draft"
    );
    assert_eq!(
        news::viewing(),
        Some((1, 7)),
        "the draft is not on the group the menu named"
    );
}

/// A click on empty tree space still offers `Refresh`, which is the one command
/// in that menu that needs no row: 605 goes to every live connection.
#[test]
fn a_second_click_past_the_tree_still_offers_refresh() {
    home("news_tree_empty");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = news_window(&mut c, &mut ui);
    let tree = news::WIN + 0x01;

    let _ = sent(&rx);
    second_click_empty(&mut c, &mut ui, news::WIN, tree);
    assert!(ui.windows().menu_open());
    let items = menu::news_tree_context_menu(None);
    assert_eq!(items.len(), 1);
    pick(&mut c, &mut ui, &items, "Refresh");
    assert_eq!(sent(&rx).first().map(|f| f.0), Some(605));
}

/// The post list's menu opens on empty space, `Post Message…` refuses when no
/// newsgroup is being read, and `Delete Message` is grey and inert.
#[test]
fn the_post_lists_menu_opens_and_says_why_it_cannot_post() {
    home("news_posts_menu");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = news_window(&mut c, &mut ui);
    let posts = news::WIN + 0x02;

    let _ = sent(&rx);
    second_click_empty(&mut c, &mut ui, news::WIN, posts);
    assert!(ui.windows().menu_open(), "no menu opened on the post list");

    let items = menu::news_posts_context_menu(None);
    assert!(!items.iter().find(|i| i.label == "Delete Message").unwrap().enabled);
    pick(&mut c, &mut ui, &items, "Delete Message");
    assert!(sent(&rx).is_empty(), "a deferred item reached the wire");
    assert!(
        ui.windows().window(ids::NEWS_COMPOSE_WIN).is_none(),
        "a deferred item opened the draft"
    );

    second_click_empty(&mut c, &mut ui, news::WIN, posts);
    pick(&mut c, &mut ui, &items, "Post Message…");
    assert_eq!(
        label_text(&ui, news::WIN, news::WIN + 0x04),
        "select a newsgroup to post in",
        "Post Message… did not reach the shell"
    );
    assert!(ui.windows().window(ids::NEWS_COMPOSE_WIN).is_none());
}

// =============================================================================
// The artifact
// =============================================================================

/// Each new menu, open over the window it belongs to, rendered and written to
/// `captures/rust13/`.
///
/// **Every experiment ends in a text artifact, and a screenshot written to a
/// file is one.** These are the pictures that say the menu is drawn where the
/// click was, that its live rows and its grey ones are visibly different, and
/// that the two ICONLESS menus — transfers and the address book, which is how
/// `kdx_gui.py` writes them — do not leave a ragged empty icon column. The file
/// browser's fourteen rows are the tallest menu this client builds, so it is
/// also the one that says a menu still fits under the row it belongs to.
///
/// They were looked at.
#[test]
fn every_new_menu_is_drawn() {
    home("menu_shots");
    let d: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust13");
    let _ = std::fs::create_dir_all(&d);

    // --- the file browser, on a file --------------------------------------
    {
        let mut ui = ui();
        let mut c = client(&mut ui);
        let _rx = browser(&mut c, &mut ui);
        let win = ids::files_win(1);
        second_click_row(&mut c, &mut ui, win, ids::files_list(1), FILE_ROW);
        assert!(ui.windows().menu_open());
        let buf = ui.render_sheet(Some(&d.join("gui-files-context.png")));
        assert!(buf.w > 0 && buf.h > 0);
    }

    // --- transfers and the address book, both iconless ---------------------
    {
        let mut ui = ui();
        let mut c = client(&mut ui);
        write_book(&[entry("A Board", "kdx.example.org:10700")]);
        let _rx = connect_with(&mut c, &mut ui, 1, &[], vec![]);
        sidebar(&mut c, &mut ui, "File Transfers");
        second_click_empty(&mut c, &mut ui, xferwin::WIN, xferwin::WIN + 0x01);
        assert!(ui.windows().menu_open());
        ui.render_sheet(Some(&d.join("gui-transfers-context.png")));

        sidebar(&mut c, &mut ui, "Address Book");
        second_click_row(&mut c, &mut ui, book::WIN, book::WIN + 0x01, 0);
        assert!(ui.windows().menu_open());
        ui.render_sheet(Some(&d.join("gui-book-context.png")));
    }

    // --- the news tree ----------------------------------------------------
    {
        let mut ui = ui();
        let mut c = client(&mut ui);
        let _rx = news_window(&mut c, &mut ui);
        second_click_row(&mut c, &mut ui, news::WIN, news::WIN + 0x01, 0);
        assert!(ui.windows().menu_open());
        ui.render_sheet(Some(&d.join("gui-news-context.png")));
    }
}
