//! §7.10's kick, ban and broadcast, and §7.3's Empty Trash, through the **real
//! input path**.
//!
//! `folderacl_window.rs`'s harness. What these three ask is narrow and worth
//! asking anyway: a kick carries a **duration in seconds** where a flag would
//! be the obvious guess, a broadcast is irreversible, and Empty Trash is the
//! one file operation that cannot be undone — so all three have a default
//! button that does nothing.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, widget_mut, MouseButton, TextField};
use kdx_ui::{Event, Point, WidgetId};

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

/// A widget's absolute rect in its window's content coordinates, origin
/// accumulated through the tree (a chat tab's widgets sit in a nested panel).
fn abs_rect(ui: &Ui, win: WidgetId, id: WidgetId) -> kdx_ui::Rect {
    use kdx_ui::Widget;
    fn walk(node: &dyn Widget, id: WidgetId, ox: i32, oy: i32) -> Option<kdx_ui::Rect> {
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
    let w = ui.windows().window(win).expect("window");
    walk(&w.content, id, 0, 0).expect("widget")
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


const KICK: WidgetId = ids::KICK_WIN;
const K_MSG: WidgetId = KICK + 0x02;
const K_BAN: WidgetId = KICK + 0x03;
const K_QUIET: WidgetId = KICK + 0x04;
const K_OK: WidgetId = KICK + 0x05;
const K_CANCEL: WidgetId = KICK + 0x06;

const CAST: WidgetId = ids::BROADCAST_WIN;
const B_TEXT: WidgetId = CAST + 0x01;
const B_OK: WidgetId = CAST + 0x02;

const TRASH: WidgetId = ids::EMPTY_TRASH_WIN;
const T_OK: WidgetId = TRASH + 0x03;
const T_CANCEL: WidgetId = TRASH + 0x04;

fn set_in(ui: &mut Ui, win: WidgetId, id: WidgetId, text: &str) {
    let w = ui.windows_mut().window_mut(win).expect("window");
    widget_mut::<TextField>(w.content_mut(), id)
        .expect("a field")
        .set_value(text);
}

fn click_in(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = {
        let w = ui.windows().window(win).expect("window");
        find(&w.content, id).expect("widget").base().rect
    };
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

/// A client with one user in its list, and the kick form open on them.
fn kicking(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    let (mut ui, mut c, rx) = client(name);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Users(vec![kdx_net::messages::UserRecord {
                user_id: 7,
                name: "Nuisance".to_string(),
                ..Default::default()
            }]),
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);

    // Second-click the user list and pick Kick / Ban… The user list is a tab
    // in the one Chat window now, so its widgets live in a nested panel.
    let win = ids::CHAT_WIN;
    let list = ids::user_list(1);
    let r = abs_rect(&ui, win, list);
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
            if !it.is_separator() && it.label == "Kick / Ban…" && found.is_none() {
                found = Some(y + step / 2);
            }
            y += step;
        }
        found.expect("Kick / Ban… is on the user menu")
    };
    let mut ev: Vec<Event> = Vec::new();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert!(ui.windows().window(KICK).is_some(), "Kick / Ban… opened nothing");
    (ui, c, rx)
}

/// **The ban field is seconds, not a flag** — and the default is 0.
#[test]
fn a_kick_carries_a_duration_and_the_default_is_no_ban() {
    let (mut ui, mut c, rx) = kicking("kick_plain");
    let _ = sent(&rx);

    // Cancel is the default and sends nothing.
    click_in(&mut c, &mut ui, KICK, K_CANCEL);
    assert!(sent(&rx).is_empty(), "Cancel sent a 150");
    assert!(ui.windows().window(KICK).is_none());

    let (mut ui, mut c, rx) = kicking("kick_send");
    let _ = sent(&rx);
    set_in(&mut ui, KICK, K_MSG, "behave");
    click_in(&mut c, &mut ui, KICK, K_OK);

    let out = sent(&rx);
    assert_eq!(out.len(), 1, "one frame: {out:?}");
    assert_eq!(out[0].0, 150);
    let req = kdx_net::messages::parse_disconnect_user(&out[0].1).expect("parses");
    assert_eq!(req.user_id, 7, "it names the row that was clicked");
    assert_eq!(req.message, "behave");
    assert_eq!(req.ban_seconds, 0, "an untouched box is a kick and not a ban");
    assert!(!req.quiet);
}

/// A duration and the quiet flag both reach the wire, and the duration is
/// clamped rather than wrapped.
#[test]
fn a_ban_carries_its_seconds_and_is_clamped() {
    let (mut ui, mut c, rx) = kicking("kick_ban");
    let _ = sent(&rx);
    set_in(&mut ui, KICK, K_BAN, "300");
    click_in(&mut c, &mut ui, KICK, K_QUIET);
    click_in(&mut c, &mut ui, KICK, K_OK);
    let out = sent(&rx);
    let req = kdx_net::messages::parse_disconnect_user(&out[0].1).expect("parses");
    assert_eq!(req.ban_seconds, 300, "§7.10's +0x08 is SECONDS");
    assert!(req.quiet, "the flag is +0x11 bit 0");

    // Past the cap, and past what a u32 holds.
    let (mut ui, mut c, rx) = kicking("kick_clamp");
    let _ = sent(&rx);
    set_in(&mut ui, KICK, K_BAN, "99999999");
    click_in(&mut c, &mut ui, KICK, K_OK);
    let out = sent(&rx);
    let req = kdx_net::messages::parse_disconnect_user(&out[0].1).expect("parses");
    assert_eq!(
        req.ban_seconds,
        kdx_net::messages::BAN_MAX,
        "a duration past the cap is clamped, not wrapped"
    );

    // Nonsense is 0 — "I did not mean to ban anybody" — and not a refusal.
    let (mut ui, mut c, rx) = kicking("kick_junk");
    let _ = sent(&rx);
    set_in(&mut ui, KICK, K_BAN, "soon");
    click_in(&mut c, &mut ui, KICK, K_OK);
    let out = sent(&rx);
    let req = kdx_net::messages::parse_disconnect_user(&out[0].1).expect("parses");
    assert_eq!(req.ban_seconds, 0);
}

/// A broadcast sends a 154 with the 16-byte header.
#[test]
fn a_broadcast_sends_a_154() {
    let (mut ui, mut c, rx) = client("broadcast");
    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::admin::open_broadcast(&mut ui, 1, &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);

    // Empty is refused here rather than on the wire.
    click_in(&mut c, &mut ui, CAST, B_OK);
    assert!(sent(&rx).is_empty(), "an empty broadcast reached the wire");

    set_in(&mut ui, CAST, B_TEXT, "server going down at six");
    click_in(&mut c, &mut ui, CAST, B_OK);
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, 154);
    assert_eq!(
        kdx_net::messages::parse_broadcast_request(&out[0].1).as_deref(),
        Some("server going down at six")
    );
    assert_eq!(out[0].1.len(), 16 + 24, "a 154 has a 16-byte header");
}

/// Empty Trash asks first, and Cancel is the default.
#[test]
fn empty_trash_asks_before_it_sends_a_421() {
    let (mut ui, mut c, rx) = client("trash");
    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::admin::open_empty_trash(&mut ui, 1, &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);

    click_in(&mut c, &mut ui, TRASH, T_CANCEL);
    assert!(sent(&rx).is_empty(), "Cancel sent a 421");

    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::admin::open_empty_trash(&mut ui, 1, &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);
    click_in(&mut c, &mut ui, TRASH, T_OK);
    let out = sent(&rx);
    assert_eq!(out.len(), 1);
    assert_eq!(out[0].0, 421);
    assert!(out[0].1.is_empty(), "421 takes an empty payload");
}

/// **An incoming broadcast reaches every room, as a note.**
#[test]
fn an_incoming_155_is_noted_in_every_room() {
    let (mut ui, mut c, _rx) = client("cast_in");
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Users(vec![kdx_net::messages::UserRecord {
                user_id: 3,
                name: "Boss".to_string(),
                ..Default::default()
            }]),
        })
        .unwrap();
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: 155,
                payload: kdx_net::messages::build_broadcast_push(3, "back at six"),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);

    let st = c.server(1).expect("the server");
    assert!(
        st.status.contains("back at six"),
        "the broadcast is not on the status line: {:?}",
        st.status
    );
    assert!(
        st.status.contains("Boss"),
        "and it does not say who sent it: {:?}",
        st.status
    );
}

/// **A 151 says who cut you off, and why** — otherwise being kicked and being
/// unplugged look identical.
#[test]
fn a_151_records_why_the_session_ended() {
    let (mut ui, mut c, _rx) = client("kicked");
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame {
                msgtype: 151,
                payload: kdx_net::messages::build_disconnect_message("admin", "behave"),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let st = c.server(1).expect("the server");
    assert!(st.status.contains("admin"), "{:?}", st.status);
    assert!(st.status.contains("behave"), "{:?}", st.status);
}
