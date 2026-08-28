//! What a hostile or merely enormous server does to the UI thread.
//!
//! `tests/rooms.rs` already proves a 65,535-byte room *name* does not stall the
//! thread. The two sizes it does not cover are the ones a rooms window is most
//! exposed to, because neither is bounded by anything in §6.8 or §6.10:
//!
//! * **how many rooms a 215 may carry** — the count is a `u32be` the peer
//!   chooses, and every record has to be measured before the list can be drawn;
//! * **how long a topic may be** — 209 caps it at a `u8`, but the 210 that
//!   comes *back* carries its own length byte and arrives from the network, and
//!   a client that concatenates topics into a transcript can be handed one per
//!   push forever.
//!
//! This client draws on one thread: everything below runs on the thread that
//! would otherwise be painting, so a linear-in-the-wrong-thing walk here is a
//! frozen window rather than a slow one. The budgets are deliberately loose —
//! they are looking for an algorithm that is quadratic or that measures a whole
//! string per row, not for a regression of a few milliseconds on a busy laptop.

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_net::messages::{self, ChatListEntry};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, Event, EventKind, Label};
use kdx_ui::WidgetId;

/// Loose on purpose: see the module note. A quadratic walk over 10,000 rooms
/// takes minutes, not seconds, so this separates the two answers without
/// pinning a number nobody can reproduce on other hardware.
const BUDGET: Duration = Duration::from_secs(5);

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
    ui.set_clock(Some(0.0));
    ui
}

fn connected(ui: &mut Ui) -> (Client, Receiver<NetCmd>) {
    let mut c = Client::new_headless(ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(ui, &mut ev);
    c.on_frame(ui, &ev);
    let (link, rx) = session::fake_link(1);
    let mut st = ServerState::new(1, "kdx.example.org", 10600);
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Opened {
                host: "kdx.example.org".into(),
                port: 10600,
            },
        })
        .unwrap();
    c.on_frame(ui, &[]);
    (c, rx)
}

fn inbound(c: &mut Client, ui: &mut Ui, ev: NetEvent) {
    c.sender().send(Inbound { server: 1, ev }).unwrap();
    c.on_frame(ui, &[]);
}

fn click(c: &mut Client, ui: &mut Ui, id: WidgetId) {
    c.on_frame(
        ui,
        &[Event {
            id,
            kind: EventKind::Clicked,
        }],
    );
}

/// The room list, opened by a real click on the chat window's own button --
/// the same path `tests/rooms.rs` uses, so this measures the window a person
/// would be looking at.
fn open_rooms(c: &mut Client, ui: &mut Ui) {
    click(c, ui, ids::srv_btn(1, 0));
    assert!(
        ui.windows().window(ids::rooms_win(1)).is_some(),
        "the Rooms… button did not open the room list"
    );
}

/// What a `Label` is actually holding, which is the only way to tell a topic
/// that was clipped from one that was dropped.
fn label_of(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    find(&ui.windows().window(win).expect("the window").content, id)
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

/// Select a row the way the widget would, then hand over the event it emits.
fn select(c: &mut Client, ui: &mut Ui, win: WidgetId, list: WidgetId, row: usize) {
    if let Some(w) = ui.windows_mut().window_mut(win) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), list) {
            lv.set_selected(Some(row));
        }
    }
    c.on_frame(
        ui,
        &[Event {
            id: list,
            kind: EventKind::Selected(row),
        }],
    );
}

/// Ten thousand rooms, built and parsed by `kdx-net` the way a real 215 would
/// be, then handed to the window that draws them.
///
/// The list is opened FIRST and the rooms arrive second, which is the order
/// that hurts: the window is on screen and every inbound record has to be
/// folded into a live `ListView` rather than into a table nobody is looking at.
#[test]
fn ten_thousand_rooms_do_not_stall_the_thread() {
    home("rooms-load-many");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    open_rooms(&mut c, &mut ui);

    let many: Vec<ChatListEntry> = (0..10_000u32)
        .map(|i| ChatListEntry {
            chat_id: 1_000_000 + i,
            token: 0,
            flags: 0,
            members: (i % 500) as u16,
            name: format!("Room number {i}"),
            description: format!("the {i}th room this server is pretending to have"),
        })
        .collect();

    // Through the wire codecs, so this is a real 215 and not a hand-made table.
    let payload = messages::build_chat_list(&many);
    let parsed = messages::parse_chat_list(&payload);
    assert!(parsed.desync.is_none(), "{:?}", parsed.desync);
    assert_eq!(parsed.chats.len(), 10_000);

    let started = Instant::now();
    inbound(&mut c, &mut ui, NetEvent::ChatList(parsed.chats));
    let landed = started.elapsed();
    assert!(
        landed < BUDGET,
        "a 215 of 10,000 rooms took {landed:?} to land, which is a frozen window"
    );

    // And it must still PAINT, which is the half a table-only test would miss:
    // the room list measures text to fit its columns.
    let started = Instant::now();
    for _ in 0..3 {
        c.on_frame(&mut ui, &[]);
    }
    let painted = started.elapsed();
    assert!(
        painted < BUDGET,
        "three frames over 10,000 rooms took {painted:?}"
    );

    // The window is still there: a client that had unwound out of the draw
    // would pass the timings above and be useless.
    assert!(
        ui.windows().window(ids::rooms_win(1)).is_some(),
        "the room list vanished under 10,000 rooms"
    );
    println!("10,000 rooms: landed in {landed:?}, three frames in {painted:?}");
}

/// A 100 kB topic, which no 209 could have sent — the cap there is a `u8` —
/// and which a peer speaking the protocol badly can still push as a 210.
///
/// The topic is drawn on a one-line label at the foot of the window and is
/// written into the transcript, so the risk is a full-string measure per frame.
#[test]
fn a_hundred_kilobyte_topic_does_not_stall_the_thread() {
    home("rooms-load-topic");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    open_rooms(&mut c, &mut ui);

    let room = 1_993_642_396u32;
    inbound(
        &mut c,
        &mut ui,
        NetEvent::ChatList(vec![ChatListEntry {
            chat_id: room,
            token: 0,
            flags: 0,
            members: 1,
            name: "The Room".into(),
            description: String::new(),
        }]),
    );

    // JOIN it, so the room's own window exists. Without this the topic has no
    // label to be drawn on and the timing below would be measuring nothing --
    // the first draft of this test passed in two milliseconds for exactly that
    // reason.
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 0);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    let win = ids::room_win(1, 0);
    assert!(
        ui.windows()
            .window(ids::CHAT_WIN)
            .is_some_and(|w| find(&w.content, win).is_some()),
        "the room tab did not open, so the topic line is not on screen"
    );
    inbound(&mut c, &mut ui, NetEvent::ChatInfo {
        chat_id: room,
        name: "The Room".into(),
        members: vec![7],
    });

    let huge = "T".repeat(100_000);
    let started = Instant::now();
    inbound(
        &mut c,
        &mut ui,
        NetEvent::ChatTopic {
            chat_id: room,
            user: 7,
            topic: huge.clone(),
            nickname: "someone".into(),
        },
    );
    for _ in 0..3 {
        c.on_frame(&mut ui, &[]);
    }
    let took = started.elapsed();
    assert!(
        took < BUDGET,
        "a 100 kB topic took {took:?} to land and paint"
    );
    // And the label really did take it: a topic silently dropped would also be
    // fast. It must be CLIPPED rather than stored whole, which is the rule
    // `text::relabel` exists for.
    // `chatwin`'s topic line is the room block's +0x05, now inside CHAT_WIN.
    let shown = label_of(&ui, ids::CHAT_WIN, win + 0x05);
    assert!(
        shown.len() < 4_096,
        "the topic line is holding {} bytes; it must be clipped before it is drawn",
        shown.len()
    );
    println!("a 100 kB topic: landed and painted three times in {took:?}; the line holds {} bytes", shown.len());
}

/// A room NAME of 50,000 characters, arriving in the list rather than in a 203.
///
/// `tests/rooms.rs` covers the 203 path with 65,535 bytes; this is the other
/// door into the same labels, and it is the one a 215 opens for every row at
/// once rather than one window at a time.
#[test]
fn fifty_thousand_character_room_names_do_not_stall_the_thread() {
    home("rooms-load-names");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    open_rooms(&mut c, &mut ui);

    // 255 is all a 215 record's length byte can carry, so a name this long
    // cannot be BUILT by our codec - it is what a peer that ignores the field
    // width would have to be doing, and the client must survive being told it.
    let names: Vec<ChatListEntry> = (0..40u32)
        .map(|i| ChatListEntry {
            chat_id: 500 + i,
            token: 0,
            flags: 0,
            members: 0,
            name: "N".repeat(50_000),
            description: "D".repeat(50_000),
        })
        .collect();

    let started = Instant::now();
    inbound(&mut c, &mut ui, NetEvent::ChatList(names));
    for _ in 0..3 {
        c.on_frame(&mut ui, &[]);
    }
    let took = started.elapsed();
    assert!(
        took < BUDGET,
        "forty rooms named with 50,000 characters took {took:?}"
    );
    println!("40 x 50,000-character names: landed and painted in {took:?}");
}
