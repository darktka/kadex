
// Re-baselined for the tabbed Chat window. Every golden was RENDERED AND LOOKED
// AT before its hash was changed, which is the only thing that makes a golden
// worth having: each server's public chat is a TAB in the one Chat window now,
// not a window of its own, so `gui-server` shows the "Chat" window with a tab
// strip (the board's name on the tab) above the transcript-and-user-list it
// always had, and nothing inside moved — markdown still styles the message and
// not the nickname, the user colours are the ones each user announced, "two
// lines\nin one message" is still two lines, and the Commands menu still shows
// exactly Connect/Address Book/Messages/File Browser/File Transfers/News/
// Settings live with History/Appearance/Voice Controls/Show Greeting grey.
//! The client, driven with no screen and no network.
//!
//! Two layers, and between them everything except "does a window appear" is
//! covered.
//!
//! **The drawing half** — four goldens through the real [`Ui`], hashed and
//! written to `rust/target/golden/` on a mismatch. `Ui::set_clock(Some(0.0))`
//! comes first, always: the flashing title bar and the lamp are functions of
//! `now`, and a golden of an animation is a wish unless the clock is pinned.
//! `KDXUI_GOLDEN=write` prints fresh hashes to paste in **after looking at the
//! pictures**.
//!
//! **The event half** — real mouse and key input driven into `Ui`, whose events
//! are handed to the same `Client::on_frame` the winit shell calls. That is
//! deliberate and it is `kdx_gui.py`'s selftest's own lesson: *"driving
//! `on_select` directly proves the handler works and nothing about whether a
//! click reaches it — which is how 'clicking a newsgroup does nothing' survived
//! a passing selftest once already."*
//!
//! **No socket is opened by anything in this file.** Sessions are
//! [`session::fake_link`], whose worker is the test; inbound events are pushed
//! through a clone of the client's own `Sender<Inbound>`. That is the entire
//! double — no trait, no mock object — and it cannot drift from the real seam
//! because it *is* the real seam.

use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, NetCmd, NetEvent, ServerId, SessionHandle};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_net::messages::{self, UserRecord, PUBLIC_CHAT};
use kdx_ui::app::Ui;
use kdx_ui::list::{ListView, TextArea};
use kdx_ui::raster::assert_golden;
use kdx_ui::widgets::{find, Key, Mods, MouseButton};
use kdx_ui::{Event, Point, Rect};

// =============================================================================
// Fixtures
// =============================================================================

/// Point this test's `~/.kdx` at a directory of its own, and make it empty.
///
/// **Every test calls this, and it is not tidiness.** Without it the client
/// under test writes conversation logs, a settings file and an address book
/// into the person's real home directory — and, worse for a golden, *reads*
/// them: the first version of `gui-server` had forty lines of replayed history
/// in it from an earlier run of the same test, which made the picture a
/// function of what happened to be on the machine. It was found by looking at
/// the PNG.
///
/// The root is thread-local and the harness runs one test per thread, so each
/// one gets a directory named after itself and nothing races.
fn home(name: &str) {
    let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d));
}

/// A screen of 1024x768 LOGICAL pixels with the clock pinned.
///
/// The size is no longer multiplied by the scale, and that inversion is the
/// whole of §4: the logical size is authoritative and the physical size is
/// derived, because there is a window to grow now where there used to be one
/// fixed buffer. `Ui::new` takes the screen the windows are placed on, and
/// 1024x768 is what `main.rs` passes for the same reason.
fn ui_at(scale: f32) -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    ui.set_clock(Some(0.0));
    ui
}

fn ui() -> Ui {
    ui_at(1.0)
}

/// A client with the connect box open, as a person meets it.
fn client(ui: &mut Ui) -> Client {
    Client::new_headless(ui, Args::default())
}

fn user(id: u32, name: &str, fg: [u8; 3], bg: [u8; 3], status: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        status: status.to_string(),
        foreground: fg,
        background: bg,
        icon: face(id),
        ..Default::default()
    }
}

/// A 32x32 §6.1 icon for user `id`, or `None` for the three drawn without one.
///
/// Through the real [`messages::build_icon_block`] and back through
/// [`messages::parse_icon_block`], so the pixels in the picture are pixels that
/// survived the wire format rather than a struct assembled beside the parser.
/// Three users have none, because a list where every row has a picture would
/// not show what a row without one does.
///
/// The shape — a border, both diagonals and a centred block — is chosen to be
/// *judged*: a picture drawn one row high, one column wide, or with its axes
/// swapped is obvious in the golden rather than merely different from it.
fn face(id: u32) -> Option<messages::Icon> {
    if matches!(id, 4 | 5 | 7) {
        return None;
    }
    let hue = |n: u32| [(n * 53 % 256) as u8, (n * 97 % 256) as u8, (n * 29 % 256) as u8];
    let palette = vec![[0x11, 0x11, 0x11], hue(id), hue(id + 7), [0xEE, 0xEE, 0xEE]];
    let rows: Vec<Vec<u8>> = (0..32)
        .map(|y: usize| {
            (0..32)
                .map(|x: usize| {
                    if y == 0 || x == 0 || y == 31 || x == 31 {
                        3
                    } else if x == y || x + y == 31 {
                        2
                    } else if (8..24).contains(&x) && (8..24).contains(&y) {
                        1
                    } else {
                        0
                    }
                })
                .collect()
        })
        .collect();
    let icon = messages::Icon {
        version: 1,
        bpp: 4,
        palette,
        rows,
    };
    messages::parse_icon_block(&messages::build_icon_block(&icon).expect("well formed"))
}

/// A 152x40 §6.1a banner payload — the size the vendor's own is, built rather
/// than read off disk so the goldens do not depend on a capture.
///
/// `captures/public/server-106.bin` is the real one and is decoded by
/// `tests/banner.rs`; this is for the pictures.
fn banner_payload() -> Vec<u8> {
    let (w, h) = (152usize, 40usize);
    let entries: usize = 16;
    // The count byte is entries MINUS ONE (§6.1a, corrected by §6.1's own note),
    // and 16 entries means 4bpp — two pixels to a byte, high nibble first.
    let mut p = vec![1u8, w as u8, h as u8, 4, 0, (entries - 1) as u8];
    for i in 0..entries {
        let v = (i * 17) as u8;
        p.extend_from_slice(&[v, (v / 2) + 0x40, 0x20]);
    }
    let mut px = Vec::with_capacity(w * h / 2);
    for y in 0..h {
        for x in (0..w).step_by(2) {
            let idx = |x: usize, y: usize| -> u8 {
                if y == 0 || x == 0 || y == h - 1 || x == w - 1 {
                    15
                } else {
                    ((x / 8 + y / 8) % 15) as u8
                }
            };
            px.push((idx(x, y) << 4) | idx(x + 1, y));
        }
    }
    p.extend_from_slice(&px);
    p
}

/// Attach a live-looking session whose worker is this test.
///
/// The state goes in through `Client::attach_for_test`, which fills the same
/// fields `dial` does, and the window is opened by the `Opened` that follows —
/// through `on_frame`, so nothing here takes a shortcut the real path does not.
fn connect_fake(
    c: &mut Client,
    ui: &mut Ui,
    id: ServerId,
    host: &str,
    port: u16,
) -> Receiver<NetCmd> {
    let (link, rx) = session::fake_link(id);
    c.attach_for_test(ServerState::new(id, host, port), link);
    let tx = c.sender();
    tx.send(Inbound {
        server: id,
        ev: NetEvent::Opened {
            host: host.to_string(),
            port,
        },
    })
    .unwrap();
    c.on_frame(ui, &[]);
    rx
}

/// Push one inbound event and let the client have a tick with it.
fn inbound(c: &mut Client, ui: &mut Ui, server: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server, ev }).unwrap();
    c.on_frame(ui, &[]);
}

/// Every row of a server's chat log, as it is drawn.
/// What one server window's status label says.
///
/// It carries the announced name and the link state now — `serverwin::title_for`
/// gave both up so that the OS title could be the stable `Chat: host:port` the
/// vendor writes and a window manager can be searched for.
fn status_of(ui: &Ui, s: ServerId) -> String {
    let Some(w) = ui.windows().window(ids::CHAT_WIN) else {
        return String::new();
    };
    find(&w.content, ids::srv_status(s))
        .and_then(|w| w.as_any().downcast_ref::<kdx_ui::widgets::Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

fn chat_on_screen(ui: &Ui, s: ServerId) -> Vec<String> {
    let Some(w) = ui.windows().window(ids::CHAT_WIN) else {
        return Vec::new();
    };
    find(&w.content, ids::chat_log(s))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r[0].as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// Every name in a server's user list, as it is drawn.
fn users_on_screen(ui: &Ui, s: ServerId) -> Vec<String> {
    let Some(w) = ui.windows().window(ids::CHAT_WIN) else {
        return Vec::new();
    };
    find(&w.content, ids::user_list(s))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r[0].as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

/// The rect of one widget in its WINDOW's client coordinates, so a test can
/// click on the thing itself rather than on a coordinate somebody wrote down.
///
/// Used to add the window's own position and the content panel's border. It
/// adds neither now: input arrives per window and the content panel is
/// `(0, 0, w, h)`, so a widget's parent-relative rect IS its client rect. That
/// is the offset arithmetic §3 said would disappear.
fn abs_rect(ui: &Ui, win: kdx_ui::WidgetId, id: kdx_ui::WidgetId) -> Rect {
    // Origin accumulated through the tree — a chat tab's widgets live in a
    // nested panel and their own rects are relative to it.
    use kdx_ui::Widget;
    fn walk(node: &dyn Widget, id: kdx_ui::WidgetId, ox: i32, oy: i32) -> Option<Rect> {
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

/// A real press and release inside one window, through its own routing.
fn click(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, p: Point) {
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

/// Type a string into whatever has focus IN THAT WINDOW, a character at a time.
///
/// Focus is per window now, because the operating system decides which window
/// gets the keyboard and a global focus would let a keystroke land in a window
/// that is not receiving any.
fn type_text(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, s: &str) {
    let mut ev: Vec<Event> = Vec::new();
    for ch in s.chars() {
        ui.key(win, Key::Char, Some(ch), Mods::default(), &mut ev);
    }
    c.on_frame(ui, &ev);
}

fn press(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, k: Key) {
    let mut ev: Vec<Event> = Vec::new();
    ui.key(win, k, None, Mods::default(), &mut ev);
    c.on_frame(ui, &ev);
}

// =============================================================================
// 1. THE CORRECTION
// =============================================================================

/// **The bug this whole slice is shaped around.**
///
/// `kdx_gui.py` routes every handler through `self.win`, which is a
/// `_NoWindows()` when the acting server is not the one on screen — so an
/// inbound message for a background server was dropped by a guard that looked
/// sensible. Here: a chat line arrives for a server whose window has been
/// closed, it lands in that server's transcript anyway, and it is on screen the
/// moment the window is opened again.
#[test]
fn a_line_for_a_closed_window_is_kept_and_appears_when_it_is_reopened() {
    home("a_line_for_a_closed_window_is_kept_and_appears_when_it_is_reopened");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = connect_fake(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Users(vec![user(7, "wren", [0xFF, 0xFF, 0xFF], [0, 0, 0], "")]),
    );
    assert!(ui.windows().window(ids::CHAT_WIN).is_some());

    // Close the window the way a person does.
    let mut ev = Vec::new();
    ui.windows_mut().close_window(ids::CHAT_WIN, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert!(ui.windows().window(ids::CHAT_WIN).is_none());

    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Chat {
            chat_id: PUBLIC_CHAT,
            sender: 7,
            text: "said while nobody was looking".into(),
        },
    );

    // It is in the state, with no window anywhere.
    let rows = &c.server(1).unwrap().chats[&PUBLIC_CHAT].rows;
    assert!(
        rows.iter().any(|(t, _)| t.contains("said while nobody")),
        "the line was dropped: {rows:?}"
    );

    // And on screen the moment the window comes back — through the same
    // `Opened` path a reconnect takes.
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Opened {
            host: "127.0.0.1".into(),
            port: 10600,
        },
    );
    assert!(chat_on_screen(&ui, 1)
        .iter()
        .any(|t| t.contains("said while nobody")));
}

/// Two connections share nothing. A second server's user list must not touch
/// the first's — which is what per-server ids and per-server windows buy.
#[test]
fn a_second_servers_users_never_reach_the_firsts_list() {
    home("a_second_servers_users_never_reach_the_firsts_list");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _a = connect_fake(&mut c, &mut ui, 1, "a.example", 10700);
    let _b = connect_fake(&mut c, &mut ui, 2, "b.example", 10700);

    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Users(vec![user(1, "alice", [0xFF; 3], [0; 3], "")]),
    );
    inbound(
        &mut c,
        &mut ui,
        2,
        NetEvent::Users(vec![
            user(1, "bob", [0xFF; 3], [0; 3], ""),
            user(2, "carol", [0xFF; 3], [0; 3], ""),
        ]),
    );

    assert_eq!(users_on_screen(&ui, 1), vec!["alice"]);
    assert_eq!(users_on_screen(&ui, 2), vec!["bob", "carol"]);
    assert_eq!(c.server(1).unwrap().users.len(), 1);
    assert_eq!(c.server(2).unwrap().users.len(), 2);

    // And a chat line for one lands only in that one.
    inbound(
        &mut c,
        &mut ui,
        2,
        NetEvent::Chat {
            chat_id: PUBLIC_CHAT,
            sender: 1,
            text: "on b only".into(),
        },
    );
    assert!(chat_on_screen(&ui, 1).iter().all(|t| !t.contains("on b")));
    assert!(chat_on_screen(&ui, 2).iter().any(|t| t.contains("on b")));
}

/// Two connections are two public-chat tabs in the ONE Chat window — the whole
/// point of the fold: six connections would be six tabs, not six windows.
#[test]
fn two_servers_are_two_public_tabs_in_one_window() {
    home("two_servers_are_two_public_tabs_in_one_window");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _a = connect_fake(&mut c, &mut ui, 1, "a.example", 10700);
    let _b = connect_fake(&mut c, &mut ui, 2, "b.example", 10700);

    let w = ui.windows().window(ids::CHAT_WIN).expect("the Chat window");
    assert!(
        find(&w.content, ids::server_win(1)).is_some(),
        "server 1 has no public tab"
    );
    assert!(
        find(&w.content, ids::server_win(2)).is_some(),
        "server 2 has no public tab"
    );
    // And it is exactly ONE window, not two.
    assert_eq!(
        ui.windows()
            .iter()
            .filter(|win| win.id() == ids::CHAT_WIN)
            .count(),
        1,
        "the two public chats did not share one window"
    );
}

/// An `Inbound` for an id nobody has is dropped, silently and deliberately:
/// ids are never reused, so it can only be a frame that raced its own teardown.
#[test]
fn an_inbound_for_an_unknown_server_changes_nothing_at_all() {
    home("an_inbound_for_an_unknown_server_changes_nothing_at_all");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = connect_fake(&mut c, &mut ui, 1, "a.example", 10700);
    let before = chat_on_screen(&ui, 1);
    let windows = ui.windows().iter().count();

    inbound(
        &mut c,
        &mut ui,
        99,
        NetEvent::Chat {
            chat_id: PUBLIC_CHAT,
            sender: 1,
            text: "from nowhere".into(),
        },
    );
    assert_eq!(chat_on_screen(&ui, 1), before);
    assert_eq!(ui.windows().iter().count(), windows);
    assert!(c.server(99).is_none());
}

// =============================================================================
// 2. SENDING, AND THE ABSENCE OF A LOCAL ECHO
// =============================================================================

/// Typing and pressing Send produces **exactly one** `NetCmd::Chat`, clears the
/// entry, and puts **nothing** on screen.
///
/// The last part is the one worth a test: a client that echoes locally *and*
/// receives the server's echo shows every line twice, and this server echoes.
/// The line appears when the 208 comes back, and this drives that too.
#[test]
fn send_produces_one_command_clears_the_box_and_does_not_echo() {
    home("send_produces_one_command_clears_the_box_and_does_not_echo");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = connect_fake(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Users(vec![user(1, "me", [0xFF; 3], [0; 3], "")]),
    );

    // Click into the entry, type, and click Send — all through the window set's
    // own hit-testing, so this exercises the routing and not a shortcut.
    let entry = abs_rect(&ui, ids::CHAT_WIN, ids::chat_entry(1));
    click(&mut c, &mut ui, ids::CHAT_WIN, Point::new(entry.x + 8, entry.y + 8));
    type_text(&mut c, &mut ui, ids::CHAT_WIN, "hello there");

    let before = chat_on_screen(&ui, 1).len();
    let send = abs_rect(&ui, ids::CHAT_WIN, ids::send_btn(1));
    click(&mut c, &mut ui, ids::CHAT_WIN, Point::new(send.x + 20, send.y + 8));

    let cmds: Vec<NetCmd> = rx.try_iter().collect();
    assert_eq!(cmds.len(), 1, "{cmds:?}");
    match &cmds[0] {
        NetCmd::Chat { chat_id, text } => {
            assert_eq!(*chat_id, PUBLIC_CHAT);
            assert_eq!(text, "hello there");
        }
        other => panic!("{other:?}"),
    }

    // The box is empty and the log has not grown.
    let w = ui.windows().window(ids::CHAT_WIN).unwrap();
    let t = find(&w.content, ids::chat_entry(1))
        .unwrap()
        .as_any()
        .downcast_ref::<TextArea>()
        .unwrap();
    assert_eq!(t.text(), "");
    assert_eq!(
        chat_on_screen(&ui, 1).len(),
        before,
        "a local echo appeared"
    );

    // The server's echo is what makes it appear.
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Chat {
            chat_id: PUBLIC_CHAT,
            sender: 1,
            text: "hello there".into(),
        },
    );
    let rows = chat_on_screen(&ui, 1);
    assert_eq!(
        rows.iter().filter(|t| t.contains("hello there")).count(),
        1,
        "{rows:?}"
    );
    assert!(rows.last().unwrap().starts_with("<me> "));
}

/// Return in the entry is the same as pressing Send, and an empty line is not
/// sent at all — `_make_chat_window`'s `send`, which strips and drops.
#[test]
fn return_sends_and_an_empty_line_does_not() {
    home("return_sends_and_an_empty_line_does_not");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = connect_fake(&mut c, &mut ui, 1, "127.0.0.1", 10600);

    let entry = abs_rect(&ui, ids::CHAT_WIN, ids::chat_entry(1));
    click(&mut c, &mut ui, ids::CHAT_WIN, Point::new(entry.x + 8, entry.y + 8));
    press(&mut c, &mut ui, ids::CHAT_WIN, Key::Enter);
    assert!(rx.try_iter().next().is_none(), "an empty line was sent");

    type_text(&mut c, &mut ui, ids::CHAT_WIN, "   spaced   ");
    press(&mut c, &mut ui, ids::CHAT_WIN, Key::Enter);
    let cmds: Vec<NetCmd> = rx.try_iter().collect();
    assert_eq!(cmds.len(), 1);
    match &cmds[0] {
        NetCmd::Chat { text, .. } => assert_eq!(text, "spaced"),
        other => panic!("{other:?}"),
    }
}

/// A dead link disables Send and the entry, retitles the window, and **leaves
/// the transcript readable**. Losing a conversation because a socket dropped is
/// worse than leaving the window there.
#[test]
fn a_closed_link_disables_send_and_keeps_the_log() {
    home("a_closed_link_disables_send_and_keeps_the_log");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = connect_fake(&mut c, &mut ui, 1, "The Board", 10600);
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Users(vec![user(1, "me", [0xFF; 3], [0; 3], "")]),
    );
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Chat {
            chat_id: PUBLIC_CHAT,
            sender: 1,
            text: "said before the drop".into(),
        },
    );
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Closed {
            why: "the server closed the connection".into(),
        },
    );

    let w = ui.windows().window(ids::CHAT_WIN).expect("kept");
    // The public chat is a tab now: the Chat window's own title is the constant
    // `Chat` and does NOT move when the link drops. The address lives on the
    // tab, and the disconnected state on the status line (checked below).
    assert_eq!(w.title, "Chat", "{}", w.title);
    assert!(
        status_of(&ui, 1).contains("disconnected"),
        "the status line must say the link is down: {:?}",
        status_of(&ui, 1)
    );
    let w = ui.windows().window(ids::CHAT_WIN).expect("kept");
    let enabled = |id| find(&w.content, id).unwrap().base().enabled;
    assert!(!enabled(ids::send_btn(1)));
    assert!(!enabled(ids::chat_entry(1)));

    let rows = chat_on_screen(&ui, 1);
    assert!(rows.iter().any(|t| t.contains("said before the drop")));
    assert!(rows.iter().any(|t| t.contains("* disconnected:")));

    // And typing into it sends nothing. `TextArea` does not honour `enabled`
    // itself — see `serverwin::send` — so this is the refusal that matters.
    let entry = abs_rect(&ui, ids::CHAT_WIN, ids::chat_entry(1));
    click(&mut c, &mut ui, ids::CHAT_WIN, Point::new(entry.x + 8, entry.y + 8));
    type_text(&mut c, &mut ui, ids::CHAT_WIN, "anyone there");
    press(&mut c, &mut ui, ids::CHAT_WIN, Key::Enter);
    assert!(rx.try_iter().next().is_none(), "a dead link took a line");
}

/// The history is replayed once, dimmed, and separated by a rule.
///
/// `kdx_gui.py::replay_chat`, and its reason: *"Marked as history and separated
/// from live text: a line from last week that looks exactly like a line from
/// now is worse than no history."* The folder is keyed on the **address**, so
/// a server that renames itself keeps its transcript.
#[test]
fn a_rooms_history_is_replayed_once_and_marked_as_history() {
    home("replay");
    // Written by hand in `kdxlog.py`'s format, which is the point: this is the
    // file the Python writes, read by this client.
    let dir = kdx_gui::store::history_dir().join(kdx_gui::store::history_key("h.example", 10700));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("Public_Chat.log"),
        "2026-08-20T09:14:02Z\tmsg\twren\tso the transfer worked after all\n\
         2026-08-20T09:14:35Z\tsys\t\t* Someone joined *\n",
    )
    .unwrap();

    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = connect_fake(&mut c, &mut ui, 1, "h.example", 10700);

    let rows = chat_on_screen(&ui, 1);
    assert!(
        rows.iter().any(|t| t.contains("so the transfer worked")),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|t| t.contains("*** 09:14 * Someone joined *")),
        "{rows:?}"
    );
    assert!(
        rows.iter()
            .any(|t| t.starts_with("--- above is from before,")),
        "{rows:?}"
    );

    // Dimmed, so it cannot be mistaken for something said now. Asserted on the
    // colour rather than on a picture: a golden would agree with whatever the
    // theme happens to be.
    let w = ui.windows().window(ids::CHAT_WIN).unwrap();
    let lv = find(&w.content, ids::chat_log(1))
        .unwrap()
        .as_any()
        .downcast_ref::<ListView>()
        .unwrap();
    assert_eq!(lv.styles()[0].fg, Some(ui.theme().text_dim));

    // ONCE. Closing and reopening the window must not replay it a second time,
    // which is `self._replayed`.
    let before = chat_on_screen(&ui, 1).len();
    let mut ev = Vec::new();
    ui.windows_mut().close_window(ids::CHAT_WIN, &mut ev);
    c.on_frame(&mut ui, &ev);
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::Opened {
            host: "h.example".into(),
            port: 10700,
        },
    );
    assert_eq!(chat_on_screen(&ui, 1).len(), before, "replayed twice");
}

// =============================================================================
// 3. THE CONNECT BOX AND THE SIDEBAR
// =============================================================================

/// Escape fires Cancel; the WindowSet finds the button by the name `Cancel`, and
/// there is no other mechanism — which is why the spelling is load-bearing.
#[test]
fn escape_cancels_the_connect_box_and_return_connects() {
    home("escape_cancels_the_connect_box_and_return_connects");
    let mut ui = ui();
    let mut c = client(&mut ui);
    assert!(kdx_gui::connect::is_open(&ui));

    press(&mut c, &mut ui, kdx_gui::connect::WIN, Key::Escape);
    assert!(!kdx_gui::connect::is_open(&ui), "Escape did not cancel");

    // Reopen through the sidebar's own button, and Return dials.
    let btn = abs_rect(&ui, ids::SIDEBAR_WIN, ids::sb_item(1));
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, Point::new(btn.x + 40, btn.y + 9));
    assert!(kdx_gui::connect::is_open(&ui));

    // An address that cannot resolve: the worker fails, and the point is that
    // Return REACHED the dial, not that the dial succeeded. Nothing here opens
    // a socket to anywhere reachable.
    press(&mut c, &mut ui, kdx_gui::connect::WIN, Key::Enter);
    assert_eq!(c.servers().len(), 1, "Return did not press Connect");
    assert_eq!(c.servers()[0].host, "127.0.0.1");
}

/// The sidebar buttons that used to say `"a later slice"` open their windows.
///
/// **This test was the other way round in slice 6**, and the change is the
/// slice: the ten buttons stayed in the bar because the bar is the look, and
/// four of them said what they were instead of doing it. `menu::DEFERRED` still
/// carries the ones that have not landed — they are menu items now, not
/// buttons, which is why the bar has none left to check.
#[test]
fn a_deferred_sidebar_button_says_so() {
    home("a_deferred_sidebar_button_says_so");
    let mut ui = ui();
    let mut c = client(&mut ui);
    // File Transfers and News are the two that need no connection at all: the
    // transfers window lists every server's and the news tree has a node per
    // connection, so both are meaningful with none.
    for (i, win) in [(4usize, kdx_gui::xferwin::WIN), (7, kdx_gui::news::WIN)] {
        let btn = abs_rect(&ui, ids::SIDEBAR_WIN, ids::sb_item(i));
        click(&mut c, &mut ui, ids::SIDEBAR_WIN, Point::new(btn.x + 40, btn.y + 9));
        assert!(
            ui.windows().window(win).is_some(),
            "{} did not open its window",
            ids::SIDEBAR_ITEMS[i]
        );
    }
}

/// **The lamp.** With nothing alerting, a drawn window is not asking to be
/// drawn again.
///
/// Measured on the window's own answer and not by counting frames over a
/// wall-clock window: that is the check that "measured the wrong thing and
/// passed by luck", read 11 on one run and 35 on the next, and had nothing to
/// do with the lamp.
#[test]
fn nothing_asks_for_a_frame_when_nothing_is_alerting() {
    home("nothing_asks_for_a_frame_when_nothing_is_alerting");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let _rx = connect_fake(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    // The sheet draws every window, which is what clears every window's dirty
    // flag; the question is then asked of the window the lamp is IN.
    ui.render_sheet(None);
    assert!(
        !ui.needs_redraw(ids::SIDEBAR_WIN),
        "a still window asked for a frame"
    );
    // And the clock moving does not change that, which is the part a lamp
    // WOULD change.
    ui.set_clock(Some(1.0));
    assert!(!ui.needs_redraw(ids::SIDEBAR_WIN));
    ui.set_clock(Some(60.0));
    assert!(!ui.needs_redraw(ids::SIDEBAR_WIN));
}

/// The lamp sits over the Messages button and must not eat its click.
/// `Light::hit` returns `None` for exactly this reason — a widget six pixels
/// over the Answer button once did eat one.
#[test]
fn the_lamp_does_not_eat_the_click_meant_for_the_button_beneath_it() {
    home("the_lamp_does_not_eat_the_click_meant_for_the_button_beneath_it");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let lamp = abs_rect(&ui, ids::SIDEBAR_WIN, ids::SB_LAMP);
    // The middle of the lamp, which is inside the Messages button.
    let messages = abs_rect(&ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    let p = Point::new(lamp.x + lamp.w / 2, lamp.y + lamp.h / 2);
    assert!(
        messages.contains(p),
        "the fixture must aim through the lamp"
    );

    click(&mut c, &mut ui, ids::SIDEBAR_WIN, p);
    // What proves the click arrived is what the button does. In slice 6 that
    // was a status line saying "a later slice"; it is the inbox now, and the
    // property under test — a widget six pixels over a button must not eat its
    // click — is the same one either way.
    assert!(
        kdx_gui::pm::is_inbox_open(&ui),
        "the click did not reach the button under the lamp"
    );
}

/// The picker names the server once it has one, and `Disconnect` reaches the
/// worker as a `Close`.
#[test]
fn the_sidebar_names_the_server_and_disconnect_reaches_the_worker() {
    home("the_sidebar_names_the_server_and_disconnect_reaches_the_worker");
    let mut ui = ui();
    let mut c = client(&mut ui);
    let rx = connect_fake(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    inbound(
        &mut c,
        &mut ui,
        1,
        NetEvent::ServerInfo {
            name: "The Sample Board".into(),
            description: String::new(),
        },
    );
    let w = ui.windows().window(ids::SIDEBAR_WIN).unwrap();
    let picker = find(&w.content, ids::SB_SERVER)
        .unwrap()
        .as_any()
        .downcast_ref::<kdx_ui::widgets::Button>()
        .unwrap();
    assert!(
        picker.text().contains("The Sample Board"),
        "{}",
        picker.text()
    );

    // Through the menu action, which is what a pick produces.
    c.on_frame(
        &mut ui,
        &[Event::new(
            0,
            kdx_ui::EventKind::MenuPicked(kdx_gui::ids::act::DISCONNECT),
        )],
    );
    let cmds: Vec<NetCmd> = rx.try_iter().collect();
    assert!(
        matches!(cmds.as_slice(), [NetCmd::Close]),
        "Disconnect sent {cmds:?}"
    );
}

// =============================================================================
// 4. THE GOLDENS
// =============================================================================
//
// Four pictures of the real client. They are hashes of a whole frame, so they
// notice a moved pixel and say nothing about which one — which is why the
// behaviour above is asserted as values and only the composed scenes are
// hashed. On a mismatch the failure hands you `target/golden/<name>.png` to
// look at.

/// One server, mid-conversation, with the colours people picked for themselves.
fn furnished(c: &mut Client, ui: &mut Ui) {
    let _rx = connect_fake(c, ui, 1, "127.0.0.1", 10600);
    inbound(
        c,
        ui,
        1,
        NetEvent::ServerInfo {
            name: "The Sample Board".into(),
            description: "a board that exists to be photographed".into(),
        },
    );
    inbound(
        c,
        ui,
        1,
        NetEvent::Users(vec![
            user(1, "sysop", [0xFF, 0xCC, 0x00], [0, 0, 0], "the operator"),
            user(2, "thistle", [0x66, 0xDD, 0xFF], [0x11; 3], ""),
            user(3, "marrow", [0xFF; 3], [0x88, 0, 0], "away"),
            user(4, "quill", [0xFF; 3], [0xFF; 3], ""),
            user(5, "", [0, 0, 0], [0, 0, 0], ""),
            user(
                6,
                "rook",
                [0xCC, 0xCC, 0xFF],
                [0x22, 0x22, 0x44],
                "on the phone",
            ),
            user(7, "wren", [0xFF, 0xAA, 0x44], [0, 0, 0], ""),
            user(8, "hob", [0x00, 0xCC, 0x44], [0, 0, 0], ""),
        ]),
    );
    // 106 (§6.1a). Delivered as a raw frame, which is how it arrives: `kdx-net`
    // decodes 100..=109 and skips this one, so `state::apply` takes it out of
    // `NetEvent::Frame` and `banner::decode` reads it.
    inbound(
        c,
        ui,
        1,
        NetEvent::Frame {
            msgtype: kdx_gui::banner::SERVER_ICON,
            payload: banner_payload(),
        },
    );
    for (who, what) in [
        (1u32, "**Welcome** to the board."),
        (1, "# House rules"),
        (1, "> be civil, and do not paste your password"),
        (2, "type `/help` for the commands"),
        (3, "- read the rules"),
        (3, "- then say hello"),
        (6, "*is anyone there*"),
        (7, "here. what does __this__ do?"),
        (2, "two lines\nin one message"),
        (
            8,
            "a long line that has to fold, because a chat message is prose and \
             the window is only so wide, and the fold is done here rather than \
             in the widget because only this side knows the text is prose",
        ),
    ] {
        inbound(
            c,
            ui,
            1,
            NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: who,
                text: what.into(),
            },
        );
    }
}

// ALL FOUR HASHES BELOW WERE RE-BLESSED IN THE ROUND THAT PUT THE WINDOW FRAME
// BACK, and each picture was rendered and LOOKED AT first rather than
// re-hashed. What was there: every window carries the vendor's own title bar
// again — a close box at the far left, the broad striped window-menu button
// beside it, the title centred in the room between the controls, and zoom and
// minimize boxes at the right — over an undecorated OS window, with a
// diagonal-dash resize grip in the bottom-right corner of every resizable one.
//
// Three details worth naming, because they are the ones that would be wrong if
// the wiring were wrong. The KDX main window shows the striped button and a
// LONE minimize bar: it declares `maximizable(false)` and `resizable(false)`,
// so it draws no zoom box and no grip, which is the fixed button bar the
// original has. The Chat window's grip is visible OVER its content's corner,
// which is only true because the grip is painted after the content and not
// inside `paint_chrome`. And in `gui-menu` the Commands menu still hangs
// directly under the Commands button rather than a title bar too high, which
// is the content-origin inset in `popup_origin` doing its job.

#[test]
fn golden_connect() {
    home("golden_connect");
    let mut ui = ui();
    let _c = client(&mut ui);
    let buf = ui.render_sheet(None);
    // Updated deliberately, having looked at the picture: the ten sidebar
    // buttons carry the glyph each command already has on a menu
    // (`ids::SIDEBAR_ICONS`), in the left margin, with the labels still
    // centred in the whole button so the column stays aligned. All four
    // goldens moved because all four have the sidebar in them.
    //
    // Before that, and the reason still holds: the sidebar's well
    // holds the DRAWN wordmark now — `wordmark::image`, chamfered and
    // embossed in the theme's own accent — where it held `Label("K D X")`,
    // which was a font's idea of a mark with spaces in it to widen it.
    // Nothing else moved: the well is the same 162x52 and every button under
    // it is where it was.
    //
    // The previous update, kept because the reason still holds: the line that
    // read "A tracker is a directory of servers — a later slice" is a
    // **checkbox**, and the slice arrived.
    assert_golden("gui-connect", &buf, 0x5f2fc9c3ebfa6059);
}

#[test]
fn golden_server() {
    home("golden_server");
    let mut ui = ui();
    let mut c = client(&mut ui);
    // The connect box is NOT closed by hand: `NetEvent::Opened` closes it, and
    // a picture that took a shortcut past that would not be a picture of the
    // client.
    furnished(&mut c, &mut ui);
    let buf = ui.render_sheet(None);
    // Re-blessed for slice 8, having looked at the picture: every user who
    // sent an icon (§6.1) now has it drawn beside their name at 1:1 in a 34 px
    // row, the user list is 36 px wider and the log 36 px narrower to pay for
    // it, its heading carries the count as `refresh_chat_members` does, and the
    // wordmark has been replaced by this board's 152x40 banner (§6.1a).
    //
    // Re-blessed for slice 9, having looked at it again: the window is 22 px
    // taller and carries the row of commands `_make_chat_window` draws under
    // its entry — `Rooms…`, `Topic…`, `Invite…` live and `Leave` GREY, because
    // the public room cannot be left — and a topic line under them, reading
    // `No topic` because this fixture's room has none. The log, the user list
    // and the entry are untouched: the 22 px came off the bottom of the frame
    // and not off the transcript. That change IS the slice.
    assert_golden("gui-server", &buf, 0xb336c8368067e412);
}

#[test]
fn golden_menu() {
    home("golden_menu");
    let mut ui = ui();
    let mut c = client(&mut ui);
    // The connect box is NOT closed by hand: `NetEvent::Opened` closes it, and
    // a picture that took a shortcut past that would not be a picture of the
    // client.
    furnished(&mut c, &mut ui);
    // Through a real click on the Commands button, so the popup is where the
    // client puts it and not where the test thinks it should be.
    let btn = abs_rect(&ui, ids::SIDEBAR_WIN, ids::sb_item(0));
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, Point::new(btn.x + 40, btn.y + 9));
    assert!(ui.windows().menu_open(), "the Commands menu did not open");
    let buf = ui.render_sheet(None);
    // Re-blessed for slice 7, having looked at the picture: Messages…, File
    // Browser…, File Transfers…, News… and Settings… are drawn live instead of
    // grey, and History…, Appearance… and Voice Controls… are still grey. That
    // change IS the slice.
    // Re-blessed for slice 8: the banner over the sidebar's buttons. The menu
    // itself is unchanged.
    // Re-blessed for slice 9, having looked at the picture: `Chat Rooms…` is
    // drawn live between `File Browser…` and `File Transfers…`, which is the
    // one new line, and the chat window behind it carries its button row.
    // Updated deliberately, having looked at the picture: **nothing on this
    // menu is greyed for being unbuilt any more.** `Voice Controls…` was the
    // last one, and slice 22 built it. The one grey row left is `Show Greeting`,
    // and that is a *state* rather than a deferral — this server sent no 107, so
    // there is nothing to show.
    assert_golden("gui-menu", &buf, 0xdc98081df7044e76);
}

/// The whole client drawn twice as big: a doubled contact sheet at
/// `set_scale(2.0)`, so the screen still has 1024x768 LOGICAL pixels and every
/// layout number is untouched. A picture that is merely bigger is the point — if a layout
/// changed, the scaling seam is wrong.
#[test]
fn golden_scale_2x() {
    home("golden_scale_2x");
    let mut ui = ui();
    let mut c = client(&mut ui);
    // The connect box is NOT closed by hand: `NetEvent::Opened` closes it, and
    // a picture that took a shortcut past that would not be a picture of the
    // client.
    furnished(&mut c, &mut ui);
    // AFTER the client, and that is a correction. This test used to say
    // `ui_at(2.0)`, which set the scale and then handed the `Ui` to
    // `Client::new` — whose first act is `ui.set_scale(settings.scale)`, and
    // the settings file this test writes is empty, so the scale went straight
    // back to 1.0. The old picture was 2048x1536 only because `Ui::new` took a
    // PIXEL size then; it was a 1x drawing on a big canvas and the name on it
    // was a lie. Now the screen is 1024x768 logical whatever the scale is, so
    // the doubling has to be asked for after the client has had its say — and
    // 2048x1536 out of `render_sheet` is evidence the scale really is 2.0.
    ui.set_scale(2.0);
    let buf = ui.render_sheet(None);
    assert_eq!(buf.w, 2048);
    assert_eq!(buf.h, 1536);
    // Re-blessed for slice 8, for `golden_server`'s reasons at twice the size —
    // which is the point of this one: an icon blitted at `scale` and a banner
    // centred in a panel are both places a scaling seam could go wrong, and
    // this picture is merely the other one doubled.
    // Re-blessed for slice 9, for `golden_server`'s reasons at twice the size.
    // The button row and the topic line are the new things to check here, and
    // they are drawn at exactly twice the size with the same layout — which is
    // what this picture is for.
    assert_golden("gui-scale-2x", &buf, 0x476dd669ad1d6fd1);
}

/// The layouts are the same at both scales, which is the property the picture
/// above can only suggest. Asserted on the numbers, in logical pixels.
#[test]
fn the_layout_is_identical_at_every_scale() {
    home("the_layout_is_identical_at_every_scale");
    let mut shapes = Vec::new();
    for scale in [1.0, 1.25, 2.0] {
        let mut ui = ui_at(scale);
        let mut c = client(&mut ui);
        let _rx = connect_fake(&mut c, &mut ui, 1, "127.0.0.1", 10600);
        shapes.push((
            scale,
            abs_rect(&ui, ids::CHAT_WIN, ids::chat_log(1)),
            abs_rect(&ui, ids::CHAT_WIN, ids::user_list(1)),
            abs_rect(&ui, ids::SIDEBAR_WIN, ids::sb_item(0)),
        ));
    }
    let first = shapes[0];
    for s in &shapes[1..] {
        assert_eq!(s.1, first.1, "the chat log moved at scale {}", s.0);
        assert_eq!(s.2, first.2, "the user list moved at scale {}", s.0);
        assert_eq!(s.3, first.3, "the sidebar moved at scale {}", s.0);
    }
}

/// A `SessionHandle` whose worker has gone refuses the send rather than
/// queueing into a channel nobody reads.
#[test]
fn a_handle_whose_worker_has_gone_refuses() {
    home("a_handle_whose_worker_has_gone_refuses");
    let (link, rx): (SessionHandle, Receiver<NetCmd>) = session::fake_link(1);
    assert!(link.send(NetCmd::Join { chat_id: 1 }));
    drop(rx);
    assert!(!link.send(NetCmd::Join { chat_id: 1 }));
}

// =============================================================================
// Connect on startup
// =============================================================================

/// An address-book entry marked *Connect when the client starts* is dialled
/// before the first frame, and one that is not marked is left alone.
///
/// Asked for from real use: *"Address book could include a 'connect on startup'
/// option so that users don't have to connect manually to their favorite
/// servers."*
///
/// **No socket is opened by this test either**, and that wants saying because
/// it looks as though one must be. `Client::dial` returns at once — it spawns
/// the worker and creates the connection's state and windows — so what is
/// asserted here is that the client *started* the connections, which is the
/// decision this feature is. Whether a dial to `127.0.0.1:1` succeeds is the
/// operating system's business and would make this a test of that.
#[test]
fn the_book_dials_its_marked_entries_at_startup() {
    home("the_book_dials_its_marked_entries_at_startup");

    let mark = |name: &str, address: &str, auto: bool| kdx_gui::book::Entry {
        name: name.to_string(),
        address: address.to_string(),
        login: "wren".to_string(),
        password: "pw".to_string(),
        nick: "Wren".to_string(),
        comments: String::new(),
        tracker: false,
        autoconnect: auto,
    };
    // Two marked and one not, and the unmarked one is in the MIDDLE so that a
    // client which simply dialled the first N entries would fail.
    kdx_gui::book::save(&[
        mark("first", "127.0.0.1:1", true),
        mark("skipped", "127.0.0.1:2", false),
        mark("second", "127.0.0.1:3", true),
    ])
    .expect("the book is written");

    let mut ui = ui();
    let c = client(&mut ui);

    // Two connections, and they are the two that were marked.
    //
    // `Client::servers` and not a window: `dial` returns at once and creates
    // the connection's state and its worker, and the windows arrive when the
    // server answers — which nothing here does, because nothing here opens a
    // socket. What is being asserted is the decision, which is this list.
    let addresses: Vec<String> = c
        .servers()
        .iter()
        .map(|st| format!("{}:{}", st.host, st.port))
        .collect();
    assert_eq!(addresses, ["127.0.0.1:1", "127.0.0.1:3"], "in book order");

    // And the connect box is gone: the screen is not empty any more, and a box
    // left showing the last entry greyed out reads as a stalled connection.
    assert!(
        ui.windows().window(kdx_gui::connect::WIN).is_none(),
        "the connect box was left open over two live connections"
    );
}

/// A book with nothing marked leaves the client exactly as it was.
///
/// The control, and it is the one that would catch "dial everything".
#[test]
fn a_book_with_nothing_marked_dials_nothing() {
    home("a_book_with_nothing_marked_dials_nothing");
    kdx_gui::book::save(&[kdx_gui::book::Entry {
        name: "manual".to_string(),
        address: "127.0.0.1:1".to_string(),
        login: "wren".to_string(),
        password: "pw".to_string(),
        nick: String::new(),
        comments: String::new(),
        tracker: false,
        autoconnect: false,
    }])
    .expect("the book is written");

    let mut ui = ui();
    let c = client(&mut ui);
    assert!(c.servers().is_empty(), "an unmarked entry was dialled");
    // The connect box is still there, which is what an empty screen needs.
    assert!(ui.windows().window(kdx_gui::connect::WIN).is_some());
}
