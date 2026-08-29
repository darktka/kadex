//! Private messages, driven with no screen and no network.
//!
//! Owner 6's two halves were built separately, so the **icon** half of the app
//! contract's `tests/pm_and_icons.rs` lives in `tests/icons.rs` beside
//! `icon.rs`, and this file is the messages half. Nothing else moved.
//!
//! Everything here goes through the real [`Ui`] and the same
//! `Client::on_frame` the winit shell calls, because that is `kdx_gui.py`'s
//! selftest's own lesson: *"driving `on_select` directly proves the handler
//! works and nothing about whether a click reaches it — which is how 'clicking
//! a newsgroup does nothing' survived a passing selftest once already."*
//!
//! **No socket is opened by anything in this file.** Sessions are
//! [`session::fake_link`], whose worker is the test, and inbound frames are
//! pushed through a clone of the client's own `Sender<Inbound>` — the real
//! seam, not a mock of it.

use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, NetCmd, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::{self, ServerState};
use kdx_gui::{ids, pm, Args};
use kdx_net::messages::UserRecord;
use kdx_ui::app::Ui;
use kdx_ui::list::{ListView, TextArea};
use kdx_ui::widgets::{find, widget_mut, Button, Key, Light, Mods, MouseButton};
use kdx_ui::{Event, Point, Widget};

// =============================================================================
// Fixtures
// =============================================================================

/// Point this test's `~/.kdx` at a directory of its own, and make it empty.
///
/// **Every test calls this.** `Client::new` reads a settings file and this
/// slice writes conversation logs; without it the client under test writes into
/// the person's real home directory and — worse — *reads* it, which makes the
/// assertion below a function of whatever happened to be on the machine.
fn home(name: &str) {
    let d = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home/pm")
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

fn user(id: u32, name: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        ..Default::default()
    }
}

/// Attach a live-looking session whose worker is this test, **without** opening
/// its window: the `Opened` that would open one is deliberately not sent, which
/// is the state the mandatory test needs.
fn attach_silent(c: &mut Client, id: ServerId, host: &str, port: u16) -> Receiver<NetCmd> {
    let (link, rx) = session::fake_link(id);
    let mut st = ServerState::new(id, host, port);
    st.link = session::LinkState::Up;
    c.attach_for_test(st, link);
    rx
}

/// The same, and then a window, which is what `Opened` does in the real client.
fn attach(c: &mut Client, ui: &mut Ui, id: ServerId, host: &str, port: u16) -> Receiver<NetCmd> {
    let rx = attach_silent(c, id, host, port);
    push(
        c,
        id,
        NetEvent::Opened {
            host: host.to_string(),
            port,
        },
    );
    c.on_frame(ui, &[]);
    rx
}

fn push(c: &Client, id: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server: id, ev }).unwrap();
}

/// A 301 exactly as it arrives off the wire: built with the §7.7 codec and put
/// through `session::decode`'s own path via [`NetEvent::Pm`].
fn pm_in(from: u32, text: &str) -> NetEvent {
    let payload = state::build_private_message(from, text);
    let (from, text) = state::parse_private_message(&payload).expect("a valid 301");
    NetEvent::Pm { from, text }
}

/// The middle of a widget, in its WINDOW's client coordinates — so a click
/// lands on the thing rather than on a number somebody wrote down.
///
/// The window's own position is no longer added: every KDX window is a real
/// operating-system window, input arrives per window, and the content panel is
/// `(0, 0, w, h)`.
/// A widget's absolute rect in its window's content coordinates, origin
/// accumulated through the tree (a chat tab's widgets sit in a nested panel).
fn abs_rect(ui: &Ui, win: kdx_ui::WidgetId, id: kdx_ui::WidgetId) -> kdx_ui::Rect {
    use kdx_ui::Widget;
    fn walk(node: &dyn Widget, id: kdx_ui::WidgetId, ox: i32, oy: i32) -> Option<kdx_ui::Rect> {
        let r = node.base().rect;
        let (ax, ay) = (ox + r.x, oy + r.y);
        if node.base().id == id {
            return Some(kdx_ui::Rect::new(ax, ay, r.w, r.h));
        }
        for c in node.base().children.iter() {
            if let Some(f) = walk(c.as_ref(), id, ax, ay) {
                return Some(f);
            }
        }
        None
    }
    let w = ui.windows().window(win).expect("the window");
    walk(&w.content, id, 0, 0).expect("the widget")
}

fn centre(ui: &Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) -> Point {
    let r = abs_rect(ui, win, widget);
    Point::new(r.x + r.w / 2, r.y + r.h / 2)
}

/// Click the middle of a widget. The window and the widget are passed rather
/// than a point, because `click(&mut c, &mut ui, centre(&ui, …))` does not
/// borrow-check: arguments are evaluated left to right and `&mut ui` comes
/// first.
fn click(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) {
    let at = centre(ui, win, widget);
    click_at(c, ui, win, at);
}

/// The middle of one ROW of a list, in its window's client coordinates.
///
/// `centre` gives the middle of the whole widget, which for a 196 px list is
/// row five — past the end of a one-row inbox, where a click selects nothing.
/// `ListView::row_at` measures from `origin.y + header_h + 1`, so this does
/// too rather than from a number somebody wrote down.
fn row_point(ui: &Ui, win: kdx_ui::WidgetId, list: kdx_ui::WidgetId, row: i32) -> Point {
    let w = ui.windows().window(win).expect("the window");
    let lv = find(&w.content, list)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView");
    // The header/no-header question comes from the widget; the position from its
    // ABSOLUTE rect, so a list nested in a chat tab is clicked where it is drawn.
    let _ = lv.base().rect;
    let r = abs_rect(ui, win, list);
    // `ListView` does not report whether it has a header band, so this is
    // derived from the only thing that can be seen from outside: a headerless
    // list is built with `Column::new("", …)` and every headed one names its
    // columns. The two lists this file clicks are the inbox (headed) and the
    // user list (headed); the transcript is headerless and is never clicked.
    let headed = lv.columns().iter().any(|c| !c.title.is_empty());
    let header = if headed { ui.theme().row_h } else { 0 };
    let rh = ui.theme().row_h;
    Point::new(r.x + 20, r.y + header + 1 + row * rh + rh / 2)
}

fn click_row(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, list: kdx_ui::WidgetId, row: i32) {
    let at = row_point(ui, win, list, row);
    click_at(c, ui, win, at);
}

fn double_click_row(
    c: &mut Client,
    ui: &mut Ui,
    win: kdx_ui::WidgetId,
    list: kdx_ui::WidgetId,
    row: i32,
) {
    let at = row_point(ui, win, list, row);
    click_at(c, ui, win, at);
    click_at(c, ui, win, at);
}

fn click_at(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, at: Point) {
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, at, &mut ev);
    ui.mouse_down(win, at, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, at, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn lamp_is_alerting(ui: &Ui) -> bool {
    find(
        &ui.windows().window(ids::SIDEBAR_WIN).expect("sidebar").content,
        ids::SB_LAMP,
    )
    .expect("the lamp")
    .as_any()
    .downcast_ref::<Light>()
    .expect("a Light")
    .is_alerting()
}

fn rows(ui: &Ui, win: kdx_ui::WidgetId, list: kdx_ui::WidgetId) -> Vec<String> {
    let Some(w) = ui.windows().window(win) else {
        return Vec::new();
    };
    find(&w.content, list)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| {
                    r.iter()
                        .map(|c| c.as_str())
                        .collect::<Vec<_>>()
                        .join(" | ")
                })
                .collect()
        })
        .unwrap_or_default()
}

// =============================================================================
// §7.7 on the wire
// =============================================================================

/// The byte layout, straight from protocol.md §7.7: a `u32be` id at `+0x00`,
/// twelve zero bytes, then the text with no length prefix.
#[test]
fn a_300_is_the_layout_protocol_md_gives() {
    let p = state::build_private_message(0x0102_0304, "hi");
    assert_eq!(&p[..4], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(&p[4..0x10], &[0u8; 12]);
    assert_eq!(&p[0x10..], b"hi");
    assert_eq!(p.len(), 0x12);
}

/// 301 is the same record with the SENDER's id written over the target's, so
/// build and parse are each other's inverse.
#[test]
fn a_301_round_trips() {
    for (id, body) in [
        (1u32, "hello"),
        (41, "a message with\nnewlines in it"),
        (0xFFFF_FFFF, "ünïcödé — and an em dash"),
    ] {
        let p = state::build_private_message(id, body);
        assert_eq!(state::parse_private_message(&p), Some((id, body.to_string())));
    }
}

/// *"the minimum payload is 17 bytes (header + at least one character)"*, so
/// sixteen is refused rather than read as an empty message. A refusal is
/// `NetEvent::Frame`, not a dropped frame — `session::decode`'s own rule.
#[test]
fn seventeen_bytes_is_the_minimum_and_sixteen_is_refused() {
    let mut p = vec![0u8; 16];
    p[3] = 7;
    assert_eq!(state::parse_private_message(&p), None);
    p.push(b'x');
    assert_eq!(state::parse_private_message(&p), Some((7, "x".to_string())));
    assert_eq!(state::parse_private_message(&[]), None);
}

/// A body that is not UTF-8 still reaches the person. §7.7 gives the text as
/// raw bytes to the end of the payload and names no encoding, and a client on
/// a latin-1 desktop is exactly what put the byte there.
#[test]
fn a_latin_1_body_falls_back_rather_than_being_dropped() {
    let mut p = state::build_private_message(3, "");
    p.extend_from_slice(&[0xE9, 0x21]); // é! in latin-1, invalid UTF-8
    let (from, text) = state::parse_private_message(&p).expect("not dropped");
    assert_eq!(from, 3);
    assert_eq!(text, "é!");
}

// =============================================================================
// THE MANDATORY ONE
// =============================================================================

/// **A private message for a server with no window on screen still arrives.**
///
/// This is the whole reason the file exists. `impl/kdx_gui.py::on_private_message`
/// began with `w = self.win.get("pm")`, and `self.win` is a `_NoWindows()` for
/// any server that is not the one in view — so `self._open("pm", …)` returned
/// `None` and a background server's private messages were **dropped entirely**.
///
/// Here the server has no window of any kind: no server window, no inbox, no
/// conversation. Nothing has ever been opened for it. The 301 must still land
/// in that server's thread, raise its unread count, and light the lamp.
#[test]
fn a_message_for_a_server_with_no_window_still_arrives() {
    home("a_message_for_a_server_with_no_window_still_arrives");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach_silent(&mut c, 1, "127.0.0.1", 10600);

    // Nothing of this server's is on screen, and that is the point.
    assert!(ui.windows().window(ids::CHAT_WIN).is_none());
    assert!(!pm::is_inbox_open(&ui));
    assert!(!lamp_is_alerting(&ui));

    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "are you there?"));
    c.on_frame(&mut ui, &[]);

    let st = c.server(1).expect("the state");
    let thread = st.pm_threads.get(&41).expect("the thread");
    assert!(
        thread.iter().any(|(t, _)| t.contains("are you there?")),
        "the message was dropped: {thread:?}"
    );
    assert!(thread[0].0.starts_with("wren: "), "{:?}", thread[0].0);
    assert_eq!(st.pm_unread.get(&41), Some(&1));
    assert_eq!(c.unread_messages(), 1);
    assert!(lamp_is_alerting(&ui), "the lamp is the only sign there was");

    // And still nothing was opened over whatever the person was doing.
    assert!(!pm::is_inbox_open(&ui));
    assert!(ui.windows().window(ids::pm_win(1, 0)).is_none());
}

/// The same, with two servers, one of which is in front. The background one's
/// message must not land in the foreground one's thread — which is the other
/// half of what `_acting` and `_state_field` were for.
#[test]
fn two_servers_messages_do_not_mix() {
    home("two_servers_messages_do_not_mix");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _a = attach(&mut c, &mut ui, 1, "a.example", 10600);
    let _b = attach_silent(&mut c, 2, "b.example", 10600);

    push(&c, 1, NetEvent::Users(vec![user(7, "from-a")]));
    push(&c, 2, NetEvent::Users(vec![user(7, "from-b")]));
    push(&c, 1, pm_in(7, "this is A"));
    push(&c, 2, pm_in(7, "this is B"));
    c.on_frame(&mut ui, &[]);

    let a = c.server(1).unwrap();
    let b = c.server(2).unwrap();
    assert!(a.pm_threads[&7][0].0.contains("this is A"));
    assert!(b.pm_threads[&7][0].0.contains("this is B"));
    assert!(!a.pm_threads[&7][0].0.contains("this is B"));
    assert_eq!(c.unread_messages(), 2);
}

/// The lamp goes out when the last unread message is read, and reading is
/// opening the conversation. `refresh_message_light`, ported.
#[test]
fn the_lamp_goes_out_when_the_conversation_is_opened() {
    home("the_lamp_goes_out_when_the_conversation_is_opened");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "hello"));
    c.on_frame(&mut ui, &[]);
    assert!(lamp_is_alerting(&ui));

    // Through the inbox, with real clicks: open it from the sidebar, then
    // double-click the one row in it.
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    assert!(pm::is_inbox_open(&ui), "the Messages button did not open it");
    let list_rows = rows(&ui, pm::WIN, pm::WIN + 0x01);
    assert_eq!(list_rows.len(), 1, "{list_rows:?}");
    assert!(list_rows[0].contains("wren"), "{list_rows:?}");
    assert!(list_rows[0].contains("1 new"), "{list_rows:?}");

    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    assert!(
        ui.windows().window(ids::pm_win(1, 0)).is_some(),
        "the conversation did not open"
    );
    assert_eq!(c.unread_messages(), 0);
    assert!(!lamp_is_alerting(&ui), "the lamp is still lit after reading");
    // And the count went out of the inbox with it.
    assert!(!rows(&ui, pm::WIN, pm::WIN + 0x01)[0].contains("new"));
}

// =============================================================================
// Sending
// =============================================================================

/// Typing and pressing Return puts a 300 on the link — a real key event
/// through the real `Ui`, and the payload is checked byte for byte.
///
/// And **our own copy is in the transcript**, because 300 is not echoed back.
/// `shell::send_chat` deliberately does not echo, for the opposite reason; the
/// contrast is the one place the two look inconsistent and are not.
#[test]
fn a_typed_message_goes_out_as_a_300_and_is_echoed_locally() {
    home("a_typed_message_goes_out_as_a_300_and_is_echoed_locally");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "hello"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);

    let win = ids::pm_win(1, 0);
    // The keyboard is already in the box — a message window that makes you
    // click first feels broken — so this types straight into it.
    // Focus is per window now: `WindowSet::focus()` answers for the ACTIVE
    // window, and the conversation is the one that was just built.
    assert_eq!(ui.windows().focus(), Some(win + 0x02));
    let mut ev: Vec<Event> = Vec::new();
    for ch in "yes, here".chars() {
        ui.key(win, Key::Char, Some(ch), Mods::default(), &mut ev);
    }
    ui.key(win, Key::Enter, None, Mods::default(), &mut ev);
    c.on_frame(&mut ui, &ev);

    // A `NetCmd::Pm`, which the KDX worker sends as a 300 and a Hotline
    // worker as a 108 — the shell no longer builds the KDX bytes itself.
    let sent: Vec<NetCmd> = rx.try_iter().collect();
    let pm = sent
        .iter()
        .find_map(|c| match c {
            NetCmd::Pm { to, text } => Some((*to, text.clone())),
            _ => None,
        })
        .expect("no private message reached the link");
    assert_eq!(pm, (41, "yes, here".to_string()));
    // And the wire form the KDX worker makes of it is still the 300 it was.
    assert_eq!(
        state::parse_private_message(&state::build_private_message(pm.0, &pm.1)),
        Some((41, "yes, here".to_string()))
    );

    // The local echo, and the box is empty again.
    let thread = &c.server(1).unwrap().pm_threads[&41];
    assert!(thread.iter().any(|(t, _)| t.starts_with("me: yes, here")), "{thread:?}");
    let t = find(&ui.windows().window(win).unwrap().content, win + 0x02)
        .unwrap()
        .as_any()
        .downcast_ref::<TextArea>()
        .unwrap();
    assert_eq!(t.text(), "");
}

/// A link that has gone down refuses the send rather than dropping it into a
/// socket that is not there. `TextArea` ignores `Base::enabled` — kdx-ui's own
/// gap, named in the report — so the refusal is repeated by hand, and this is
/// the test that says it must be.
#[test]
fn a_dead_link_refuses_the_send() {
    home("a_dead_link_refuses_the_send");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "hello"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let win = ids::pm_win(1, 0);
    let before = c.server(1).unwrap().pm_threads[&41].len();

    push(&c, 1, NetEvent::Closed { why: "the peer hung up".into() });
    c.on_frame(&mut ui, &[]);
    let _ = rx.try_iter().count();

    // The title says so, and the Send button is grey.
    let w = ui.windows().window(win).expect("the window stays");
    assert!(w.title.contains("(disconnected)"), "{}", w.title);
    assert!(
        !find(&w.content, win + 0x03).unwrap().base().enabled,
        "Send is still live on a dead link"
    );

    // Type into it anyway — which is possible, because `TextArea` does not
    // honour `enabled` — and press the button.
    if let Some(w) = ui.windows_mut().window_mut(win) {
        if let Some(t) = widget_mut::<TextArea>(w.content_mut(), win + 0x02) {
            t.set_text("anyone?");
        }
    }
    let mut ev: Vec<Event> = Vec::new();
    ui.key(win, Key::Enter, None, Mods::default(), &mut ev);
    c.on_frame(&mut ui, &ev);

    assert!(
        rx.try_iter().next().is_none(),
        "a dead link took a message anyway"
    );
    assert_eq!(
        c.server(1).unwrap().pm_threads[&41].len(),
        before,
        "a refused message was echoed into the transcript"
    );
}

// =============================================================================
// The windows themselves
// =============================================================================

/// **Nothing is ever opened by an arriving message**, and the window that is
/// already there flashes instead. *"A window appearing over whatever you were
/// doing, because someone else typed, is the kind of thing that makes a
/// messenger unpleasant to leave running."*
#[test]
fn an_arriving_message_flashes_and_opens_nothing() {
    home("an_arriving_message_flashes_and_opens_nothing");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    c.on_frame(&mut ui, &[]);
    // The sidebar is on screen and nothing of ours is, so it is what asks to be
    // noticed. `flash` was a countdown of frames of a title bar we painted; the
    // operating system owns that now, and `attention` is the flag the Runner
    // mirrors onto `Window::request_user_attention`.
    ui.windows_mut().window_mut(ids::SIDEBAR_WIN).unwrap().attention = false;

    push(&c, 1, pm_in(41, "knock knock"));
    c.on_frame(&mut ui, &[]);

    assert!(!pm::is_inbox_open(&ui), "an inbox opened by itself");
    assert!(ui.windows().window(ids::pm_win(1, 0)).is_none());
    assert!(
        ui.windows().window(ids::SIDEBAR_WIN).unwrap().attention,
        "nothing asked to be noticed, so nothing said the message had come"
    );
}

/// A conversation keeps its transcript when its window is shut and gets it back
/// when it is opened again. App contract §3.3 step 4: **nothing may free state
/// on close.**
#[test]
fn closing_a_conversation_keeps_it() {
    home("closing_a_conversation_keeps_it");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "first"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let win = ids::pm_win(1, 0);

    click(&mut c, &mut ui, win, win + 0x04);
    assert!(ui.windows().window(win).is_none(), "Close did not close it");

    // It kept accumulating with the window shut, which is the property.
    push(&c, 1, pm_in(41, "second"));
    c.on_frame(&mut ui, &[]);
    assert_eq!(c.server(1).unwrap().pm_unread.get(&41), Some(&1));

    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let shown = rows(&ui, win, win + 0x01);
    assert!(shown.iter().any(|r| r.contains("first")), "{shown:?}");
    assert!(shown.iter().any(|r| r.contains("second")), "{shown:?}");
    // And the SLOT was not reused: the same correspondent gets the same window.
    assert_eq!(c.server(1).unwrap().pm_order, vec![41]);
}

/// The inbox row is resolved through the table that was DRAWN, so a message
/// arriving between the paint and the click cannot make the click open somebody
/// else's conversation.
#[test]
fn a_click_opens_the_row_that_was_on_screen() {
    home("a_click_opens_the_row_that_was_on_screen");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(7, "alpha"), user(9, "omega")]));
    push(&c, 1, pm_in(7, "from alpha"));
    push(&c, 1, pm_in(9, "from omega"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));

    // Both unread, so the order inside the group is by user id: alpha (7)
    // first. Read alpha, which drops it below omega.
    assert_eq!(pm::row_at(0), Some((1, 7)));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    assert!(ui.windows().window(ids::pm_win(1, 0)).is_some());
    assert_eq!(c.server(1).unwrap().pm_order, vec![7]);

    // Now row 0 is omega, because it is the one with something unread in it.
    assert_eq!(pm::row_at(0), Some((1, 9)));
    let names = rows(&ui, pm::WIN, pm::WIN + 0x01);
    assert!(names[0].contains("omega"), "{names:?}");
    assert!(names[1].contains("alpha"), "{names:?}");
}

/// `New…` with nothing selected says what to do rather than doing nothing —
/// `pm_compose_window`'s own status line.
#[test]
fn new_with_no_selection_says_what_to_do() {
    home("new_with_no_selection_says_what_to_do");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));

    click(&mut c, &mut ui, pm::WIN, pm::WIN + 0x02);
    assert!(ui.windows().window(ids::pm_win(1, 0)).is_none());

    // Select a user in the server window, and now it opens a conversation with
    // them — the Python's fallback, driven the way a person drives it.
    click_row(&mut c, &mut ui, ids::CHAT_WIN, ids::user_list(1), 0);
    // Selecting in the server window raised it over the inbox, and the inbox's
    // buttons are under it. Bring it back the way a person would.
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    click(&mut c, &mut ui, pm::WIN, pm::WIN + 0x02);
    assert!(
        ui.windows().window(ids::pm_win(1, 0)).is_some(),
        "New... did not open the selected user's conversation"
    );
}

/// **Double-clicking a name in the user list writes to them.**
///
/// `kdx_gui.py::user_list_window` binds `on_activate` to `pm_compose_window`,
/// and this said *"private messages are a later slice"* for several slices
/// after they stopped being one — a sentence on screen that had gone false,
/// and the kind nobody catches because nobody double-clicks a name twice.
#[test]
fn double_clicking_a_user_opens_a_conversation_with_them() {
    home("double_clicking_a_user_opens_a_conversation_with_them");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    c.on_frame(&mut ui, &[]);
    assert!(ui.windows().window(ids::pm_win(1, 0)).is_none());

    double_click_row(&mut c, &mut ui, ids::CHAT_WIN, ids::user_list(1), 0);
    let w = ui
        .windows()
        .window(ids::pm_win(1, 0))
        .expect("double-clicking a user opened nothing");
    assert!(w.title.contains("wren"), "{}", w.title);
}

/// …but not on your own row. A server will deliver a 300 addressed to your own
/// id and the reply then arrives from you, which is a conversation with a
/// ghost — the same refusal `Send Message…` makes at the other door.
#[test]
fn double_clicking_yourself_says_so_rather_than_opening_a_window() {
    home("double_clicking_yourself_says_so_rather_than_opening_a_window");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    // **Our own id arrives with the transfer key**, which is the only place
    // this client is told what it is: §7.4's 105 carries both.
    push(
        &c,
        1,
        NetEvent::TransferReady {
            master: kdx_gui::session::Secret32::new([7u8; 32]),
            user_id: 41,
        },
    );
    c.on_frame(&mut ui, &[]);

    double_click_row(&mut c, &mut ui, ids::CHAT_WIN, ids::user_list(1), 0);
    assert!(
        ui.windows().window(ids::pm_win(1, 0)).is_none(),
        "it opened a conversation with the user themselves"
    );
}

/// The transcript survives a 65,535-byte nickname — the largest §6.1 permits —
/// without the row being handed to `fit_text` at its wire length.
#[test]
fn a_huge_nickname_does_not_reach_the_widgets() {
    home("a_huge_nickname_does_not_reach_the_widgets");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    let huge = "n".repeat(65_535);
    push(&c, 1, NetEvent::Users(vec![user(41, &huge)]));
    push(&c, 1, pm_in(41, "hello from a very long name"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);

    let win = ids::pm_win(1, 0);
    let w = ui.windows().window(win).expect("the conversation");
    assert!(
        w.title.chars().count() < 200,
        "{} characters of title",
        w.title.chars().count()
    );
    for r in rows(&ui, win, win + 0x01) {
        assert!(r.chars().count() <= 257, "{} characters of row", r.chars().count());
    }
    for r in rows(&ui, pm::WIN, pm::WIN + 0x01) {
        assert!(r.chars().count() <= 600, "{} characters of cell", r.chars().count());
    }
    // The window still draws — which is the only way to know the clipping did
    // not merely move the problem.
    ui.render_sheet(None);
}

/// A conversation's geometry survives being dragged to the smallest size the
/// window allows, and `relayout` is idempotent: the second call must move
/// nothing, or the box walks up the window one drag at a time.
#[test]
fn a_conversation_survives_being_dragged_small() {
    home("a_conversation_survives_being_dragged_small");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "hello"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let win = ids::pm_win(1, 0);

    // Four lines in the box, which is the height `on_grew` caps at and the one
    // that fails first in a short window: `captures/rust10/gui-pm-narrow.png`
    // showed it sitting on top of the Close button with the line being typed
    // cut off by the window's edge.
    pm::on_grew(&mut ui, 1, 0, 4);

    for (w, h) in [(280, 170), (400, 250), (700, 600), (280, 170)] {
        ui.windows_mut().window_mut(win).unwrap().resize(w, h);
        pm::relayout(&mut ui, win);
        let first = geometry(&ui, win);
        pm::relayout(&mut ui, win);
        assert_eq!(first, geometry(&ui, win), "relayout moved things at {w}x{h}");
        let content_h = ui.windows().window(win).unwrap().content.base().rect.h;
        let (list, entry) = first;
        assert!(list.h >= 40, "the transcript vanished at {w}x{h}");
        assert!(
            entry.y + entry.h <= content_h,
            "the box ran off the bottom at {w}x{h}"
        );
        // And it does not sit on the buttons underneath it. Fitting inside the
        // content panel is not enough — the panel's bottom strip belongs to
        // Close and to the status line.
        let close = ui
            .windows()
            .window(win)
            .and_then(|x| find(&x.content, win + 0x04))
            .expect("the Close button")
            .base()
            .rect;
        assert!(
            entry.y + entry.h <= close.y,
            "the box covered the Close button at {w}x{h}: box {:?}, button {:?}",
            entry,
            close
        );
        ui.render_sheet(None);
    }
}

fn geometry(ui: &Ui, win: kdx_ui::WidgetId) -> (kdx_ui::Rect, kdx_ui::Rect) {
    let w = ui.windows().window(win).unwrap();
    let g = |id| find(&w.content, id).unwrap().base().rect;
    (g(win + 0x01), g(win + 0x02))
}

/// The history is filed under the server's ADDRESS and not its announced name,
/// because a server can rename itself and a history that moved when it did
/// would not be a history. `store::history_key`, used through the real path.
#[test]
fn history_is_keyed_on_the_address_not_the_name() {
    home("history_is_keyed_on_the_address_not_the_name");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(
        &c,
        1,
        NetEvent::ServerInfo {
            name: "The First Name".into(),
            description: String::new(),
        },
    );
    push(&c, 1, pm_in(41, "before the rename"));
    c.on_frame(&mut ui, &[]);
    // The server renames itself. The file must not move.
    push(
        &c,
        1,
        NetEvent::ServerInfo {
            name: "A Completely Different Name".into(),
            description: String::new(),
        },
    );
    push(&c, 1, pm_in(41, "after the rename"));
    c.on_frame(&mut ui, &[]);

    let dir = kdx_gui::store::history_dir()
        .join(kdx_gui::store::safe_name(&kdx_gui::store::history_key("127.0.0.1", 10600)));
    let path = dir.join(format!("{}.log", kdx_gui::store::safe_name(&pm::log_target("wren"))));
    let body = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    assert!(body.contains("before the rename"), "{body}");
    assert!(body.contains("after the rename"), "one file, not two:\n{body}");
    assert!(body.lines().all(|l| l.split('\t').count() >= 4), "{body}");
}

/// A conversation opened for the second time replays that file — and only once
/// per correspondent per run, or a window reopened three times shows its
/// history three times.
#[test]
fn history_is_replayed_once_when_a_conversation_opens() {
    home("history_is_replayed_once_when_a_conversation_opens");
    // Write a log by hand, as a previous run would have left it.
    let key = kdx_gui::store::history_key("127.0.0.1", 10600);
    let log = kdx_gui::store::Log::new(
        &kdx_gui::store::history_dir(),
        &key,
        &pm::log_target("wren"),
    );
    assert!(log.append("wren", "from last week", kdx_gui::store::LogKind::Msg, 0));

    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "and today"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let win = ids::pm_win(1, 0);

    let shown = rows(&ui, win, win + 0x01);
    let old = shown.iter().filter(|r| r.contains("from last week")).count();
    assert_eq!(old, 1, "{shown:?}");
    assert!(
        shown.iter().any(|r| r.contains("above is from before")),
        "history must be marked as history: {shown:?}"
    );
    // Closed and opened again: still once.
    click(&mut c, &mut ui, win, win + 0x04);
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let shown = rows(&ui, win, win + 0x01);
    assert_eq!(
        shown.iter().filter(|r| r.contains("from last week")).count(),
        1,
        "{shown:?}"
    );
}

/// The window menu's Close, the button's Close and the window set's own close box
/// all clear the registry entry, so the next open builds a window rather than
/// raising an id that has gone.
#[test]
fn the_registry_lets_go_when_a_conversation_is_closed() {
    home("the_registry_lets_go_when_a_conversation_is_closed");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "hello"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let win = ids::pm_win(1, 0);

    let mut ev = Vec::new();
    ui.windows_mut().close_window(win, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert!(ui.windows().window(win).is_none());

    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    assert!(
        ui.windows().window(win).is_some(),
        "the registry kept a stale id and nothing opened"
    );
    // Exactly one window with that id, not two.
    assert_eq!(
        ui.windows().iter().filter(|w| w.id() == win).count(),
        1
    );
}

/// The inbox says how many conversations there are and how many are unread —
/// `_fill_pm_inbox`'s line, and its `(no conversations yet)` placeholder.
#[test]
fn the_inbox_says_what_is_in_it() {
    home("the_inbox_says_what_is_in_it");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    assert_eq!(
        rows(&ui, pm::WIN, pm::WIN + 0x01),
        vec!["(no conversations yet) |  | ".to_string()]
    );
    assert_eq!(status_of(&ui), "0 conversations");
    assert_eq!(pm::row_at(0), None, "the placeholder is not a conversation");

    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "one"));
    push(&c, 1, pm_in(41, "two"));
    c.on_frame(&mut ui, &[]);
    assert_eq!(status_of(&ui), "1 conversation, 2 unread");
}

fn status_of(ui: &Ui) -> String {
    find(&ui.windows().window(pm::WIN).unwrap().content, pm::WIN + 0x05)
        .unwrap()
        .as_any()
        .downcast_ref::<kdx_ui::widgets::Label>()
        .unwrap()
        .text()
        .to_string()
}

/// The Send button is a `Button` named `Send` and the close one is named
/// `Close` — which is not cosmetic: `WindowSet::on_key` finds a button called
/// `Cancel` or `Close` for Escape, and the default button for Return.
#[test]
fn escape_and_return_find_the_buttons_they_need() {
    home("escape_and_return_find_the_buttons_they_need");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let _rx = attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    push(&c, 1, NetEvent::Users(vec![user(41, "wren")]));
    push(&c, 1, pm_in(41, "hello"));
    c.on_frame(&mut ui, &[]);
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    let inbox = ui.windows().window(pm::WIN).unwrap();
    let names: Vec<String> = [0x02u32, 0x03, 0x04]
        .iter()
        .map(|o| {
            find(&inbox.content, pm::WIN + o)
                .unwrap()
                .as_any()
                .downcast_ref::<Button>()
                .unwrap()
                .text()
                .to_string()
        })
        .collect();
    assert_eq!(names, vec!["New...", "Open Conversation", "Close"]);

    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, 0);
    let win = ids::pm_win(1, 0);
    let w = ui.windows().window(win).unwrap();
    let send = find(&w.content, win + 0x03)
        .unwrap()
        .as_any()
        .downcast_ref::<Button>()
        .unwrap();
    assert_eq!(send.text(), "Send");
    assert!(send.is_default(), "Return must reach Send");
    let close = find(&w.content, win + 0x04)
        .unwrap()
        .as_any()
        .downcast_ref::<Button>()
        .unwrap();
    assert_eq!(close.text(), "Close");
}
