//! The four commands that talk to the desktop, driven through the **real input
//! path**: `Copy All`, `Copy Description`, `Open URL`, and the one that talks to
//! nobody, `Refresh User List`.
//!
//! `Copy Name` is in `context_menus.rs`, where the browser's harness already
//! lives.
//!
//! # The clipboard here is a file
//!
//! `desktop::set_helpers_for_test` puts a `sh` script in place of `pbcopy` and
//! of `open`. Two reasons, and both matter: a test must not replace the
//! clipboard of the person running it, and a test must not fail on a machine
//! with no `xclip` installed. What it gives up is proof that `pbcopy` itself
//! works — which is `desktop`'s own `the_real_clipboard_round_trips`, ignored by
//! default and run deliberately.
//!
//! # What is actually being tested
//!
//! Not "does `Command::spawn` work". These are the joints:
//!
//! * **The subject.** Every one of these commands acts on what the menu was
//!   opened over, and the action number cannot carry it — `EventKind::MenuPicked`
//!   is a `u32`. So the shell remembers a *context*, and a command that read the
//!   selection instead would act on the wrong room, the wrong person, or the
//!   wrong line, and would look right in any test that only ever has one.
//! * **`Open URL` finds the URL again.** The menu numbered the URLs it found in
//!   the line; the shell re-finds them in the context. Both call
//!   `desktop::urls`, and the test checks the SECOND one, because an off-by-one
//!   between the two ends is invisible when there is only ever one URL.
//! * **Nothing reaches the wire.** None of these has an opcode. A client that
//!   sent a 108 for `Refresh User List` — which is what this command's own seam
//!   used to promise — would be pinging a server and calling it a refresh.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::{ChatRoom, ServerState};
use kdx_gui::{desktop, ids, menu, Args};
use kdx_net::messages::{UserRecord, PUBLIC_CHAT};
use kdx_ui::app::Ui;
use kdx_ui::list::RowStyle;
use kdx_ui::widgets::{find, Label, MenuItem, MouseButton};
use kdx_ui::{Event, Point, Rect, WidgetId};

/// A line with two URLs in it, which is what makes the second one worth asking
/// for.
const LINE_WITH_URLS: &str =
    "<sysop> the rules are at http://example.com/rules and the mirror is www.example.org/m";

fn home(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d.clone()));
    d
}

fn ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

/// A `sh` script that appends its stdin to `out`, standing in for `pbcopy`, and
/// one that appends its argument, standing in for `open`.
fn fake_desktop(dir: &Path) -> (PathBuf, PathBuf) {
    let clip = dir.join("clipboard.txt");
    let opened = dir.join("opened.txt");
    let clip_script: &'static str = Box::leak(format!("cat > {clip:?}").into_boxed_str());
    // `$0` is the path and `$1` the URL, so neither is parsed by the shell —
    // and a URL that arrived from a chat line is exactly the string that must
    // not be.
    let open_script: &'static str =
        Box::leak(format!("printf '%s' \"$1\" > {opened:?}").into_boxed_str());
    desktop::set_helpers_for_test(Some((
        vec![desktop::Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", clip_script])),
        }],
        vec![desktop::Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", open_script, "sh"])),
        }],
    )));
    (clip, opened)
}

fn user(id: u32, name: &str, status: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        status: status.to_string(),
        ..Default::default()
    }
}

/// A client with one server, four people on it, and a public chat with three
/// lines — the second of which carries two URLs.
fn board(name: &str) -> (Ui, Client, Receiver<NetCmd>, PathBuf, PathBuf) {
    let dir = home(name);
    let (clip, opened) = fake_desktop(&dir);
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let users = vec![
        user(1, "sysop", "the operator"),
        user(2, "thistle", "away until Tuesday"),
        user(3, "marrow", ""),
    ];
    let mut st = ServerState::new(1, "127.0.0.1", 10600);
    st.name = "Test Board".to_string();
    st.label = "Test Board (127.0.0.1:10600)".to_string();
    st.link = LinkState::Up;
    st.users = users.clone();
    st.chats.insert(
        PUBLIC_CHAT,
        ChatRoom {
            name: "Public Chat".to_string(),
            members: users.iter().map(|u| u.user_id).collect(),
            rows: vec![
                ("<sysop> welcome".to_string(), RowStyle::default()),
                (LINE_WITH_URLS.to_string(), RowStyle::default()),
                ("<marrow> thanks".to_string(), RowStyle::default()),
            ],
            topic: String::new(),
            topic_by: String::new(),
            joined: true,
        },
    );

    let (link, rx) = session::fake_link(1);
    c.attach_for_test(st.clone(), link);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Opened {
                host: st.host.clone(),
                port: st.port,
            },
        })
        .unwrap();
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Users(users),
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);
    (ui, c, rx, clip, opened)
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
    // The absolute rect in the window's content coordinates. The origin is
    // accumulated through the tree because a chat tab's widgets live in a nested
    // panel and their own rects are relative to it.
    use kdx_ui::Widget;
    fn walk(node: &dyn Widget, id: WidgetId, ox: i32, oy: i32) -> Option<Rect> {
        let r = node.base().rect;
        let (ax, ay) = (ox + r.x, oy + r.y);
        if node.base().id == id {
            return Some(Rect::new(ax, ay, r.w, r.h));
        }
        for c in node.base().children.iter() {
            if let Some(found) = walk(c.as_ref(), id, ax, ay) {
                return Some(found);
            }
        }
        None
    }
    let w = ui.windows().window(win).expect("window");
    walk(&w.content, id, 0, 0).expect("widget")
}

/// The chat log's row height, and the user list's — **they are not the same**,
/// and the user list has a header band where the log has none.
/// `serverwin` builds the log with `.headers(false)` and the list with
/// `.row_h(34)`, so a test that used one geometry for both would click the
/// header, get row 0, and pass every assertion that only ever has one row worth
/// looking at. That is exactly what the first draft of this file did.
const LOG_ROW_H: i32 = 18;
const USER_ROW_H: i32 = 34;

/// A second-click on row `row` of a list, which is what opens a context menu.
fn second_click_row(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    let r = rect_of(ui, win, list);
    let (h, header) = if list == ids::user_list(1) {
        (USER_ROW_H, ui.theme().row_h)
    } else {
        (LOG_ROW_H, 0)
    };
    // The +1 keeps the point off the boundary between two rows.
    let p = Point::new(r.x + 20, r.y + header + 1 + row as i32 * h + h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Secondary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Secondary, &mut ev);
    c.on_frame(ui, &ev);
}

/// Where an item sits in an open popup, in the popup's own coordinates.
fn menu_y(items: &[MenuItem], row_h: i32, label: &str) -> i32 {
    const PAD: i32 = 4;
    const SEP_H: i32 = 5;
    let mut y = PAD;
    for it in items {
        let step = if it.is_separator() { SEP_H } else { row_h };
        if !it.is_separator() && it.label == label {
            return y + step / 2;
        }
        y += step;
    }
    panic!("no {label:?} in {:?}", items.iter().map(|i| &i.label).collect::<Vec<_>>())
}

fn pick(c: &mut Client, ui: &mut Ui, items: &[MenuItem], label: &str) {
    assert!(ui.windows().menu_open(), "no menu is open");
    // **The popup that is open, measured against the one rebuilt here.** These
    // tests pick by y out of their own copy of the items, so if the shell built
    // a different menu — a different row under the pointer, a line with no URLs
    // in it — every click would land on the wrong item and the failure would
    // arrive somewhere else entirely. The height is the cheapest thing that
    // differs, and it differs by a whole row.
    ui.measure_popup();
    const PAD: i32 = 4;
    const SEP_H: i32 = 5;
    let row_h = ui.theme().row_h;
    let want: i32 = 2 * PAD
        + items
            .iter()
            .map(|i| if i.is_separator() { SEP_H } else { row_h })
            .sum::<i32>();
    assert_eq!(
        ui.windows().popup_size().map(|s| s.1),
        Some(want),
        "the open menu is not the menu these items describe — {:?}",
        items.iter().map(|i| &i.label).collect::<Vec<_>>()
    );
    let y = menu_y(items, ui.theme().row_h, label);
    let mut ev: Vec<Event> = Vec::new();
    ui.measure_popup();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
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

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Wait for the fake opener to have written, up to two seconds.
///
/// **`desktop::open_url` deliberately does not wait for its child**: a browser
/// runs for hours and a `wait()` on one would block the frame. So the URL is on
/// its way when the command returns, not arrived — and a test that read the
/// file straight away read an empty one. That is not a flaw in the test; it is
/// the design, and this is what testing it honestly costs.
fn read_when_written(path: &Path) -> String {
    for _ in 0..200 {
        let got = read(path);
        if !got.is_empty() {
            return got;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    read(path)
}

// =============================================================================

/// `Copy All` copies the transcript **of the room the menu was opened over**,
/// and says how much.
#[test]
fn copy_all_copies_the_whole_transcript() {
    let (mut ui, mut c, rx, clip, _opened) = board("desktop-copy-all");
    let win = ids::CHAT_WIN;
    second_click_row(&mut c, &mut ui, win, ids::chat_log(1), 0);
    let items = menu::chat_context_menu(Some(0), Some("<sysop> welcome"));
    pick(&mut c, &mut ui, &items, "Copy All");

    assert_eq!(
        read(&clip),
        format!("<sysop> welcome\n{LINE_WITH_URLS}\n<marrow> thanks"),
        "the rows as they are on screen, joined by newlines"
    );
    assert!(sent(&rx).is_empty(), "there is no copy opcode");
    let said = label_text(&ui, win, ids::srv_status(1));
    assert!(
        said.starts_with("copied ") && said.contains(" characters"),
        "status was {said:?}"
    );
    desktop::set_helpers_for_test(None);
}

/// `Copy Description` copies string 2 of the §6.1 record of the person the menu
/// was opened over — **the person, not the selected row**.
#[test]
fn copy_description_copies_that_persons_status() {
    let (mut ui, mut c, rx, clip, _opened) = board("desktop-copy-desc");
    let win = ids::CHAT_WIN;
    // Row 1 is `thistle`. The list is sorted the way the window sorts it, so
    // the assertion below is on WHAT WAS COPIED and not on an index: if the
    // command read the selection or the wrong row, it would copy the operator's
    // line instead and this would say so.
    second_click_row(&mut c, &mut ui, win, ids::user_list(1), 1);
    let items = menu::user_context_menu(Some(1));
    pick(&mut c, &mut ui, &items, "Copy Description");

    assert_eq!(read(&clip), "away until Tuesday");
    assert!(sent(&rx).is_empty(), "there is no copy opcode");
    desktop::set_helpers_for_test(None);
}

/// A person with no description gets a refusal, not an empty clipboard.
#[test]
fn copying_an_empty_description_says_so() {
    let (mut ui, mut c, _rx, clip, _opened) = board("desktop-copy-empty");
    let win = ids::CHAT_WIN;
    second_click_row(&mut c, &mut ui, win, ids::user_list(1), 2); // marrow, ""
    let items = menu::user_context_menu(Some(2));
    pick(&mut c, &mut ui, &items, "Copy Description");

    assert_eq!(read(&clip), "", "nothing should have been spawned at all");
    let said = label_text(&ui, ids::SIDEBAR_WIN, ids::SB_STATUS);
    assert!(
        said.contains("no description"),
        "the status line said {said:?}"
    );
    desktop::set_helpers_for_test(None);
}

/// The menu grows one `Open` item per URL, and picking the SECOND one opens the
/// second URL.
///
/// The second and not the first: the menu numbers what it finds and the shell
/// finds it again, and an off-by-one between those two ends is invisible when a
/// line has only one URL in it.
#[test]
fn open_url_opens_the_url_that_was_picked() {
    let (mut ui, mut c, rx, _clip, opened) = board("desktop-open-url");
    let win = ids::CHAT_WIN;
    second_click_row(&mut c, &mut ui, win, ids::chat_log(1), 1);
    let items = menu::chat_context_menu(Some(1), Some(LINE_WITH_URLS));

    let opens: Vec<&str> = items
        .iter()
        .filter(|i| i.label.starts_with("Open "))
        .map(|i| i.label.as_str())
        .collect();
    assert_eq!(
        opens,
        vec![
            "Open http://example.com/rules",
            "Open www.example.org/m"
        ],
        "one item per URL, in the order they appear in the line"
    );

    pick(&mut c, &mut ui, &items, "Open www.example.org/m");
    assert_eq!(
        read_when_written(&opened),
        "http://www.example.org/m",
        "`www.` is normalised to http, which is what kdx_gui.py::open_url does"
    );
    assert!(sent(&rx).is_empty(), "there is no open-url opcode");
    let said = label_text(&ui, win, ids::srv_status(1));
    assert!(
        said.contains("http://www.example.org/m"),
        "the status line should name the WHOLE url, not the elided label: {said:?}"
    );
    desktop::set_helpers_for_test(None);
}

/// The menu, drawn. `captures/rust23/gui-chat-urls.png`.
///
/// The one thing a person has to look at rather than assert on: two `Open`
/// items where there used to be one greyed `Open URL`, an elided label on the
/// long one, and the icon beside them. Every overflow in this project has been
/// found by somebody looking at a screen.
#[test]
fn the_chat_menu_with_two_urls_is_drawn() {
    let (mut ui, mut c, _rx, _clip, _opened) = board("desktop-shot");
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust23");
    let _ = std::fs::create_dir_all(&d);
    second_click_row(&mut c, &mut ui, ids::CHAT_WIN, ids::chat_log(1), 1);
    assert!(ui.windows().menu_open());
    let buf = ui.render_sheet(Some(&d.join("gui-chat-urls.png")));
    assert!(buf.w > 0 && buf.h > 0);
    desktop::set_helpers_for_test(None);
}

/// A line with no URL in it grows no `Open` items at all.
#[test]
fn a_line_with_no_url_offers_nothing_to_open() {
    let (mut ui, mut c, _rx, _clip, _opened) = board("desktop-no-url");
    second_click_row(&mut c, &mut ui, ids::CHAT_WIN, ids::chat_log(1), 0);
    let items = menu::chat_context_menu(Some(0), Some("<sysop> welcome"));
    assert!(
        !items.iter().any(|i| i.label.starts_with("Open ")),
        "an Open item appeared for a line with no URL"
    );
    // Four: Copy Line, Copy All, a separator, Clear Text.
    assert_eq!(items.len(), 4);
    desktop::set_helpers_for_test(None);
}

/// `Refresh User List` sends **nothing**.
///
/// 108 is Ping and 109 is Pong (§7.9); `kdx_gui.py::refresh_users` re-renders
/// what it holds. A client that sent a 108 here would be pinging a server and
/// calling it a refresh, which is what this command's own seam used to promise.
#[test]
fn refresh_user_list_sends_nothing_and_says_what_it_drew() {
    let (mut ui, mut c, rx, _clip, _opened) = board("desktop-refresh");
    let win = ids::CHAT_WIN;
    second_click_row(&mut c, &mut ui, win, ids::user_list(1), 0);
    let items = menu::user_context_menu(Some(0));
    pick(&mut c, &mut ui, &items, "Refresh User List");

    assert!(
        sent(&rx).is_empty(),
        "Refresh User List put something on the wire"
    );
    let said = label_text(&ui, win, ids::srv_status(1));
    assert_eq!(said, "3 people on the list");
    desktop::set_helpers_for_test(None);
}

/// A clipboard that is not there is reported, and nothing else breaks.
#[test]
fn a_missing_clipboard_helper_is_reported_on_the_status_line() {
    let (mut ui, mut c, _rx, _clip, _opened) = board("desktop-no-helper");
    desktop::set_helpers_for_test(Some((
        vec![desktop::Helper {
            program: "kdx-no-such-clipboard",
            args: &[],
        }],
        Vec::new(),
    )));
    let win = ids::CHAT_WIN;
    second_click_row(&mut c, &mut ui, win, ids::chat_log(1), 0);
    let items = menu::chat_context_menu(Some(0), Some("<sysop> welcome"));
    pick(&mut c, &mut ui, &items, "Copy All");

    let said = label_text(&ui, win, ids::srv_status(1));
    assert!(
        said.starts_with("copy failed:") && said.contains("kdx-no-such-clipboard"),
        "the failure should name what it looked for: {said:?}"
    );
    desktop::set_helpers_for_test(None);
}
