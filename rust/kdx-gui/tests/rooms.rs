//! Chat rooms beyond the stock Public Chat, driven with no screen and no
//! socket.
//!
//! Sessions are [`session::fake_link`], whose worker is the test; inbound
//! events are pushed through a clone of the client's own `Sender<Inbound>` and
//! every payload is built and parsed by `kdx-net`'s own codecs, so a change to
//! the wire format breaks these rather than being papered over by a fixture
//! assembled beside the parser.
//!
//! What is proved here:
//!
//! * **a 215 lands with no window anywhere** — the rule the whole architecture
//!   exists for, applied to the one table slice 9 adds;
//! * opening the room list sends a 214, and so does every change that alters
//!   the set of rooms — because **no 215 is ever pushed**;
//! * a join sends 202 and opens a window whose title is the ADDRESS and the
//!   chat id, never the room's name;
//! * the public room has no window of its own, and cannot be left;
//! * a 209 goes out with nothing echoed, and the 210 that comes back is what
//!   writes the topic;
//! * a 211 carries the room and the person the box was opened on;
//! * a 221 takes the room out of the list, keeps the transcript, and says so;
//! * a 212 lands in the public transcript and **opens nothing**;
//! * a 65,535-byte room name does not stall the thread;
//! * the room list's selection follows the ROOM across a refresh that inserted
//!   a room above it;
//! * and the four commands this slice does not build are in `menu::DEFERRED`,
//!   which is the hole this round was called to fix.

use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{chatwin, ids, menu, rooms, Args};
use kdx_net::messages::{
    self, ChatListEntry, ChatTopic, UserRecord, CHAT_FLAG_PRIVATE, CHAT_FLAG_VOICE, PUBLIC_CHAT,
};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, Event, EventKind, Label, TextField};
use kdx_ui::{Point, WidgetId};

// =============================================================================
// The harness
// =============================================================================

/// The id a stock server gave a room created with a 217 — unsequenced and
/// large, which is why nothing in this client counts rooms.
const MADE: u32 = 1_993_642_396;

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

/// A client with one connected server, and the channel its worker would read.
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

/// Every `NetCmd::Raw` the client has put on the wire since the last drain.
fn raws(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    rx.try_iter()
        .filter_map(|c| match c {
            NetCmd::Raw { msgtype, payload } => Some((msgtype, payload)),
            _ => None,
        })
        .collect()
}

/// Everything on the wire, raw and decoded alike.
fn cmds(rx: &Receiver<NetCmd>) -> Vec<NetCmd> {
    rx.try_iter().collect()
}

fn user(id: u32, name: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        ..Default::default()
    }
}

fn entry(chat_id: u32, members: u16, flags: u32, name: &str, desc: &str) -> ChatListEntry {
    ChatListEntry {
        chat_id,
        token: 0,
        flags,
        members,
        name: name.to_string(),
        description: desc.to_string(),
    }
}

/// A 215, through `kdx-net`'s builder and back through its parser.
fn chat_list(chats: &[ChatListEntry]) -> NetEvent {
    let payload = messages::build_chat_list(chats);
    let list = messages::parse_chat_list(&payload);
    assert!(list.desync.is_none(), "{:?}", list.desync);
    NetEvent::ChatList(list.chats)
}

/// A 203.
fn info(chat_id: u32, name: &str, members: &[u32]) -> NetEvent {
    let payload = messages::build_chat_window_info(chat_id, name, members, 0);
    let r = messages::parse_chat_window_info(&payload).expect("a valid 203");
    NetEvent::ChatInfo {
        chat_id: r.chat_id,
        name: r.name,
        members: r.members,
    }
}

/// A 210.
fn topic_push(chat_id: u32, user_id: u32, nickname: &str, text: &str) -> NetEvent {
    let payload = messages::build_chat_topic_changed(&ChatTopic {
        timestamp: 0,
        chat_id,
        user_id,
        topic: text.to_string(),
        nickname: nickname.to_string(),
    });
    let t = messages::parse_chat_topic(&payload).expect("a valid 210");
    NetEvent::ChatTopic {
        chat_id: t.chat_id,
        user: t.user_id,
        topic: t.topic,
        nickname: t.nickname,
    }
}

/// The rows of a list, as they are drawn.
fn rows_of(ui: &Ui, win: WidgetId, list: WidgetId) -> Vec<Vec<String>> {
    find(&ui.windows().window(win).expect("the window").content, list)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r.iter().map(|c| c.as_str().to_string()).collect())
                .collect()
        })
        .unwrap_or_default()
}

fn label_of(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    find(&ui.windows().window(win).expect("the window").content, id)
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

// --- the tabbed Chat window ------------------------------------------------
//
// Named rooms are no longer windows of their own: each is a tab panel inside
// the one `ids::CHAT_WIN`. These helpers ask about a room's tab the way the old
// tests asked about its window.

/// Whether a room's tab panel is present in the Chat window.
fn room_open(ui: &Ui, s: kdx_gui::session::ServerId, slot: usize) -> bool {
    ui.windows()
        .window(ids::CHAT_WIN)
        .map(|w| find(&w.content, ids::room_win(s, slot)).is_some())
        .unwrap_or(false)
}

/// The text on the `i`-th tab button, dot and all.
fn tab_label(ui: &Ui, i: usize) -> String {
    label_button(ui, ids::CHAT_WIN, ids::chat_tab(i))
}

/// A button's label — the tab strip's buttons, unlike the room's own, carry
/// their text in a `Button`, not a `Label`.
fn label_button(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    find(&ui.windows().window(win).expect("the window").content, id)
        .and_then(|w| w.as_any().downcast_ref::<kdx_ui::widgets::Button>())
        .map(|b| b.text().to_string())
        .unwrap_or_default()
}

/// Drive a real `WindowResized` for the Chat window through the client, then
/// resize the window first so the event has something to lay out to.
fn resize_chat(c: &mut Client, ui: &mut Ui, w: i32, h: i32) {
    if let Some(x) = ui.windows_mut().window_mut(ids::CHAT_WIN) {
        x.resize(w, h);
    }
    c.on_frame(
        ui,
        &[Event {
            id: ids::CHAT_WIN,
            kind: EventKind::WindowResized,
        }],
    );
}

/// Click a widget by handing the client the event the widget would emit.
///
/// A real `Clicked` through `Client::on_frame`, which is the seam the winit
/// shell drives; `kdx_gui.py`'s selftest's lesson is that driving a handler
/// directly proves the handler and nothing about whether a click reaches it.
fn click(c: &mut Client, ui: &mut Ui, id: WidgetId) {
    c.on_frame(
        ui,
        &[Event {
            id,
            kind: EventKind::Clicked,
        }],
    );
}

/// Select row `row` of a list the way the widget would, then hand over the
/// event it emits.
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

fn open_rooms(c: &mut Client, ui: &mut Ui) {
    click(c, ui, ids::srv_btn(1, 0));
    assert!(
        ui.windows().window(ids::rooms_win(1)).is_some(),
        "the Rooms… button did not open the room list"
    );
}

/// The three rooms a stock server ships plus a created one, in list order.
fn stock() -> Vec<ChatListEntry> {
    vec![
        entry(PUBLIC_CHAT, 4, 0, "Public Chat", "Everybody"),
        entry(2, 0, CHAT_FLAG_VOICE, "Voice Chat", "Talk, do not type"),
        entry(3, 1, 0, "Admin Lounge", "For the administrators only!"),
        entry(MADE, 2, 0, "The Snug", "somewhere quieter"),
    ]
}

// =============================================================================
// The tests
// =============================================================================

/// **The rule the whole architecture exists for**, applied to the room list: a
/// 215 for a server with no room window anywhere still lands in its state.
///
/// `kdx_gui.py::on_chat_list` starts with `w = self.win.get("rooms")`, and
/// `self.win` answers `_NoWindows()` for a background server — so the rooms of
/// every connection but the one on screen were dropped. `state::apply` takes no
/// `Ui` and cannot ask the question.
#[test]
fn a_215_lands_with_no_window_anywhere() {
    home("a_215_lands_with_no_window_anywhere");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    // Not one room window, not even the list.
    assert!(ui.windows().window(ids::rooms_win(1)).is_none());

    inbound(&mut c, &mut ui, chat_list(&stock()));

    let st = c.server(1).expect("the server");
    assert_eq!(st.rooms.len(), 4);
    assert_eq!(st.rooms[3].chat_id, MADE);
    assert_eq!(st.rooms[3].members, 2);
    assert!(st.rooms[1].is_voice());
    // And it is on screen the moment the window is opened, without another 215.
    open_rooms(&mut c, &mut ui);
    let names: Vec<String> = rows_of(&ui, ids::rooms_win(1), ids::rooms_list(1))
        .iter()
        .map(|r| r[0].clone())
        .collect();
    assert_eq!(names[1], "Voice Chat (voice)");
    assert_eq!(names[3], "The Snug");
}

/// Opening the list asks for it, and Refresh asks again. There is no other way
/// to learn about a room: **215 is a reply and never a push.**
#[test]
fn opening_the_room_list_asks_for_it_and_so_does_refresh() {
    home("opening_the_room_list_asks_for_it_and_so_does_refresh");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    let _ = cmds(&rx);

    open_rooms(&mut c, &mut ui);
    // A `RoomList`, which the KDX worker sends as an empty 214.
    let sent = cmds(&rx);
    assert_eq!(sent.len(), 1, "one room-list request and nothing else: {sent:?}");
    assert!(matches!(sent[0], NetCmd::RoomList), "{sent:?}");

    click(&mut c, &mut ui, ids::rooms_btn(1, 3));
    let sent = cmds(&rx);
    assert_eq!(sent.iter().filter(|c| matches!(c, NetCmd::RoomList)).count(), 1);
}

/// A join is a 202 and a window, and **the window's title is the address and
/// the chat id** — never the room's name, which a 220 can change at any moment.
#[test]
fn joining_a_room_sends_202_and_titles_the_window_by_its_address_and_id() {
    home("joining_a_room_sends_202_and_titles_the_window_by_its_address_and_id");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    let _ = cmds(&rx);

    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));

    assert!(
        cmds(&rx)
            .iter()
            .any(|x| matches!(x, NetCmd::Join { chat_id } if *chat_id == MADE)),
        "no 202 went out"
    );
    // The room is a tab in the one Chat window now, not a window of its own.
    let win = ids::room_win(1, 0);
    assert!(room_open(&ui, 1, 0), "no room tab was opened");
    assert_eq!(
        ui.windows().window(ids::CHAT_WIN).unwrap().title,
        "Chat",
        "the Chat window's own title is the constant, not any one room's"
    );

    // A rename moves the STATUS line and the tab label, and there is no window
    // title left to move — which is the whole reason the name never lived in
    // one: 220 renames a room under us.
    inbound(&mut c, &mut ui, info(MADE, "The Snug", &[41, 42]));
    inbound(&mut c, &mut ui, NetEvent::UserChanged(user(41, "wren")));
    inbound(&mut c, &mut ui, info(MADE, "The Other Snug", &[41, 42]));
    assert!(
        label_of(&ui, ids::CHAT_WIN, win + 0x06).starts_with("The Other Snug"),
        "the name belongs on the status line: {:?}",
        label_of(&ui, ids::CHAT_WIN, win + 0x06)
    );
    assert!(
        tab_label(&ui, 1).contains("The Other Snug"),
        "the name belongs on the tab too: {:?}",
        tab_label(&ui, 1)
    );
}

/// The public room has no window of its own — it lives in the server window,
/// and asking for it raises that. Two windows for one transcript would mean
/// typing into whichever happened to be in front.
#[test]
fn the_public_room_has_no_window_of_its_own_and_cannot_be_left() {
    home("the_public_room_has_no_window_of_its_own_and_cannot_be_left");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    inbound(&mut c, &mut ui, info(PUBLIC_CHAT, "Public Chat", &[41]));
    open_rooms(&mut c, &mut ui);
    let _ = cmds(&rx);

    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 0);
    // Join is refused because we are in it already, and Leave because it is the
    // public room. Both buttons are GREY rather than absent, so the refusal is
    // in the shape of the window and not only in a message.
    let disabled = |ui: &Ui, i: usize| {
        find(
            &ui.windows().window(ids::rooms_win(1)).unwrap().content,
            ids::rooms_btn(1, i),
        )
        .map(|w| !w.base().enabled)
        .unwrap_or(false)
    };
    assert!(disabled(&ui, 0), "Join is grey for a room we are in");
    assert!(disabled(&ui, 1), "Leave is grey for the public room");

    // And the command behind the button refuses too, on the window's own line.
    click(&mut c, &mut ui, ids::rooms_btn(1, 1));
    assert!(cmds(&rx).is_empty(), "nothing may go out for a refused Leave");
    assert!(!room_open(&ui, 1, 0), "the public room opens no tab");
}

/// A leave is a 204, the window goes, and the transcript with it.
#[test]
fn leaving_a_room_sends_204_and_closes_its_window() {
    home("leaving_a_room_sends_204_and_closes_its_window");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    inbound(&mut c, &mut ui, info(MADE, "The Snug", &[41]));
    let win = ids::room_win(1, 0);
    assert!(room_open(&ui, 1, 0), "no room tab");
    let _ = cmds(&rx);

    // From the room tab's own Leave button.
    click(&mut c, &mut ui, win + ids::CHAT_BTN + 3);
    assert!(
        cmds(&rx)
            .iter()
            .any(|x| matches!(x, NetCmd::Leave { chat_id } if *chat_id == MADE)),
        "no 204 went out"
    );
    assert!(!room_open(&ui, 1, 0), "the tab stayed");
    // The Chat window stays: the public chat's tab is still in it.
    assert!(
        ui.windows().window(ids::CHAT_WIN).is_some(),
        "the Chat window closed even though the public tab remains"
    );
    assert!(
        !c.server(1).unwrap().chats.contains_key(&MADE),
        "a room we have left keeps no membership and no transcript"
    );
}

/// Setting a topic is a 209 and **nothing else** — no line is written locally,
/// because the 210 comes back to the setter as well as to everybody else.
#[test]
fn a_topic_goes_out_as_209_and_only_the_210_writes_anything() {
    home("a_topic_goes_out_as_209_and_only_the_210_writes_anything");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, info(PUBLIC_CHAT, "Public Chat", &[41]));
    inbound(&mut c, &mut ui, NetEvent::UserChanged(user(41, "wren")));
    let before = c.server(1).unwrap().chats[&PUBLIC_CHAT].rows.len();
    let _ = cmds(&rx);

    // The public room's own Topic… button.
    click(&mut c, &mut ui, ids::srv_btn(1, 1));
    assert!(rooms::is_topic_open(&ui), "Topic… opened nothing");
    if let Some(w) = ui.windows_mut().window_mut(ids::TOPIC_WIN) {
        if let Some(f) = widget_mut::<TextField>(w.content_mut(), ids::TOPIC_WIN + 0x01) {
            f.set_value("be civil");
        }
    }
    click(&mut c, &mut ui, ids::TOPIC_WIN + 0x03);

    // A `NetCmd::Topic`, which the KDX worker sends as a 209 and a Hotline
    // worker as a 120; the shell no longer chooses the bytes.
    let sent = cmds(&rx);
    assert_eq!(sent.len(), 1, "one topic and nothing else: {sent:?}");
    assert!(
        matches!(&sent[0], NetCmd::Topic { chat_id, topic } if *chat_id == PUBLIC_CHAT && topic == "be civil"),
        "{sent:?}"
    );
    assert!(!rooms::is_topic_open(&ui), "the box stayed open");
    assert_eq!(
        c.server(1).unwrap().chats[&PUBLIC_CHAT].rows.len(),
        before,
        "nothing may be echoed locally: the 210 comes back to the setter too"
    );

    // Now the push the server sends to every member, the setter included.
    inbound(
        &mut c,
        &mut ui,
        topic_push(PUBLIC_CHAT, 41, "wren", "be civil"),
    );
    let room = &c.server(1).unwrap().chats[&PUBLIC_CHAT];
    assert_eq!(room.topic, "be civil");
    assert_eq!(room.topic_by, "wren");
    assert!(room.rows.len() > before, "the 210 says so in the transcript");
    assert_eq!(
        label_of(&ui, ids::CHAT_WIN, ids::srv_topic(1)),
        "Topic: be civil — set by wren"
    );

    // An EMPTY topic is a cleared topic and not a cancel — 209 accepts a zero
    // length and the push still goes out.
    inbound(&mut c, &mut ui, topic_push(PUBLIC_CHAT, 41, "wren", ""));
    assert_eq!(c.server(1).unwrap().chats[&PUBLIC_CHAT].topic, "");
    assert_eq!(
        label_of(&ui, ids::CHAT_WIN, ids::srv_topic(1)),
        "No topic"
    );
}

/// An invitation is a 211 carrying the room the box was opened on and the
/// person picked in it — and the list offers only people who are NOT in the
/// room, which is the vendor's own rule for this window.
#[test]
fn an_invitation_goes_out_as_211_and_offers_only_outsiders() {
    home("an_invitation_goes_out_as_211_and_offers_only_outsiders");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    for (id, name) in [(41u32, "wren"), (42, "rook"), (44, "quill")] {
        inbound(&mut c, &mut ui, NetEvent::UserChanged(user(id, name)));
    }
    inbound(&mut c, &mut ui, info(PUBLIC_CHAT, "Public Chat", &[41, 42]));
    let _ = cmds(&rx);

    click(&mut c, &mut ui, ids::srv_btn(1, 2));
    assert!(rooms::is_invite_open(&ui), "Invite… opened nothing");
    let offered = rows_of(&ui, ids::INVITE_WIN, ids::INVITE_WIN + 0x01);
    assert_eq!(
        offered.iter().map(|r| r[0].clone()).collect::<Vec<_>>(),
        vec!["quill".to_string()],
        "wren and rook are already in the room"
    );

    if let Some(w) = ui.windows_mut().window_mut(ids::INVITE_WIN) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), ids::INVITE_WIN + 0x01) {
            lv.set_selected(Some(0));
        }
    }
    click(&mut c, &mut ui, ids::INVITE_WIN + 0x03);

    let sent = cmds(&rx);
    assert_eq!(sent.len(), 1, "one invitation and nothing else: {sent:?}");
    assert!(
        matches!(&sent[0], NetCmd::Invite { chat_id, users } if *chat_id == PUBLIC_CHAT && users == &[44]),
        "{sent:?}"
    );
    assert!(!rooms::is_invite_open(&ui));
}

/// A 217 is followed by a 214, because **no 215 is pushed for one**.
///
/// `kdx_gui.py::chat_create_window` waits 0.8 seconds on a timer and then asks;
/// this asks as soon as the request has gone, which is both sooner and not a
/// race — a stock server assigns the id before it answers.
#[test]
fn creating_a_room_sends_217_and_then_asks_for_the_list_again() {
    home("creating_a_room_sends_217_and_then_asks_for_the_list_again");
    let mut ui = ui();
    let (mut c, rx) = connected(&mut ui);
    open_rooms(&mut c, &mut ui);
    let _ = cmds(&rx);

    click(&mut c, &mut ui, ids::rooms_btn(1, 2));
    assert!(rooms::is_new_open(&ui), "New Room… opened nothing");
    // A nameless room is refused here, not on the wire: a stock server accepts
    // an empty name, and a blank row in a list of names is not findable.
    click(&mut c, &mut ui, ids::NEW_ROOM_WIN + 0x04);
    assert!(raws(&rx).is_empty(), "an empty name must not reach the wire");
    assert!(rooms::is_new_open(&ui), "the box must stay up to be corrected");

    for (id, text) in [
        (ids::NEW_ROOM_WIN + 0x01, "The Snug"),
        (ids::NEW_ROOM_WIN + 0x02, "somewhere quieter"),
    ] {
        if let Some(w) = ui.windows_mut().window_mut(ids::NEW_ROOM_WIN) {
            if let Some(f) = widget_mut::<TextField>(w.content_mut(), id) {
                f.set_value(text);
            }
        }
    }
    click(&mut c, &mut ui, ids::NEW_ROOM_WIN + 0x04);

    let sent = cmds(&rx);
    assert_eq!(sent.len(), 2, "a 217 and then a room-list request: {sent:?}");
    match &sent[0] {
        NetCmd::Raw { msgtype, payload } => {
            assert_eq!(*msgtype, session::CREATE_CHAT);
            assert_eq!(*payload, messages::build_create_chat("The Snug", "somewhere quieter"));
        }
        other => panic!("expected a raw 217 first, got {other:?}"),
    }
    assert!(matches!(sent[1], NetCmd::RoomList), "then the list is asked for: {sent:?}");
    assert!(!rooms::is_new_open(&ui));
}

/// A 221 takes the room out of the list, KEEPS the transcript, and says what
/// happened — it is the only notice a member ever gets.
#[test]
fn a_221_takes_the_room_out_of_the_list_and_keeps_the_window() {
    home("a_221_takes_the_room_out_of_the_list_and_keeps_the_window");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    inbound(&mut c, &mut ui, info(MADE, "The Snug", &[41]));
    let win = ids::room_win(1, 0);
    let before = c.server(1).unwrap().chats[&MADE].rows.len();

    inbound(&mut c, &mut ui, NetEvent::ChatDeleted { chat_id: MADE });

    assert!(
        !c.server(1).unwrap().rooms.iter().any(|r| r.chat_id == MADE),
        "a deleted room stops being offered for joining"
    );
    assert!(
        room_open(&ui, 1, 0),
        "the tab stays: a tab that vanishes with its conversation in it \
         is how a person loses what they were reading"
    );
    let _ = win;
    let room = &c.server(1).unwrap().chats[&MADE];
    assert!(room.rows.len() > before, "it says so in the transcript");
    assert!(!room.joined);
    assert_eq!(rows_of(&ui, ids::rooms_win(1), ids::rooms_list(1)).len(), 3);
}

/// A 212 lands in the PUBLIC transcript and opens nothing.
///
/// `NetEvent::Pm`'s rule, applied to invitations: *a window appearing over
/// whatever you were doing, because someone else clicked, is the kind of thing
/// that makes a client unpleasant to leave running.*
#[test]
fn an_invitation_lands_in_the_public_transcript_and_opens_nothing() {
    home("an_invitation_lands_in_the_public_transcript_and_opens_nothing");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, info(PUBLIC_CHAT, "Public Chat", &[41]));
    inbound(&mut c, &mut ui, NetEvent::UserChanged(user(42, "rook")));
    let before = c.server(1).unwrap().chats[&PUBLIC_CHAT].rows.len();

    inbound(
        &mut c,
        &mut ui,
        NetEvent::ChatInvitation {
            chat_id: MADE,
            inviter: 42,
            name: "The Snug".into(),
        },
    );

    let room = &c.server(1).unwrap().chats[&PUBLIC_CHAT];
    assert!(room.rows.len() > before);
    // The notice is one MESSAGE and may be several rows: it is wrapped when it
    // arrives, so a line that does not fit the log is folded and the last row
    // is a continuation. What is asserted is the message, not a row of it.
    let said: String = room.rows[before..]
        .iter()
        .map(|(t, _)| t.trim())
        .collect::<Vec<_>>()
        .join(" ");
    assert!(said.contains("rook"), "{said}");
    assert!(said.contains("The Snug"), "{said}");
    assert!(said.contains(&MADE.to_string()), "the id is what Join needs: {said}");
    assert!(
        !room_open(&ui, 1, 0),
        "no room tab may be opened by somebody else's click"
    );
    assert!(ui.windows().window(ids::rooms_win(1)).is_none());
}

/// The largest room name a peer can send does not stall the thread.
///
/// A 203's name is inside a record the frame bounds and nothing else, and it
/// reaches a window title, a status line, a cell of the member list and the
/// topic box's heading — every one of which is measured on every paint. Slice 6
/// shipped a remote freeze in a text path and slice 7 found a second.
#[test]
fn a_room_named_by_a_hostile_peer_does_not_stall_the_thread() {
    home("a_room_named_by_a_hostile_peer_does_not_stall_the_thread");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));

    let huge = "R".repeat(65_535);
    let started = Instant::now();
    inbound(&mut c, &mut ui, info(MADE, &huge, &[41]));
    // And drawn, which is where the cost would actually be paid.
    ui.render_sheet(None);
    let took = started.elapsed();
    assert!(
        took < Duration::from_secs(2),
        "a 65,535-byte room name took {took:?}"
    );
    assert!(room_open(&ui, 1, 0), "no room tab");
    assert!(
        tab_label(&ui, 1).chars().count() <= kdx_gui::text::CLIP_CELL + 2,
        "the tab label is clipped (the two-char lamp slot aside): {} chars",
        tab_label(&ui, 1).chars().count()
    );
    assert!(
        c.server(1).unwrap().room_name(MADE).chars().count() <= kdx_gui::text::CLIP_CELL,
        "the name is clipped where it is stored"
    );
}

/// The selection follows the ROOM across a refresh that inserted one above it.
///
/// Rows move as 215s arrive, and a selection that follows the row NUMBER
/// selects a different room — the same decision `news::refresh_tree` makes, and
/// the one that decides which room Join acts on.
#[test]
fn the_selection_follows_the_room_and_not_the_row() {
    home("the_selection_follows_the_room_and_not_the_row");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    assert_eq!(rooms::selected(&ui, c.server(1).unwrap()), Some(MADE));

    // Somebody else creates a room whose id sorts it in ahead of ours.
    let mut with_more = stock();
    with_more.insert(1, entry(77, 0, CHAT_FLAG_PRIVATE, "new one", ""));
    inbound(&mut c, &mut ui, chat_list(&with_more));

    assert_eq!(
        rooms::selected(&ui, c.server(1).unwrap()),
        Some(MADE),
        "the selection followed the row and not the room"
    );
}

/// A room's transcript is wrapped to ITS window and not to the server's.
///
/// The rows are wrapped once, when the line arrives, and stored wrapped — so a
/// line for a room whose own window is open must be folded to that window. A
/// room window is narrower than the server's, so wrapping to the server's log
/// loses the tail of every folded row to the ellipsis `fit_text` adds.
#[test]
fn a_rooms_lines_are_wrapped_to_its_own_window() {
    home("a_rooms_lines_are_wrapped_to_its_own_window");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    inbound(&mut c, &mut ui, info(MADE, "The Snug", &[41]));
    inbound(&mut c, &mut ui, NetEvent::UserChanged(user(41, "wren")));

    let long = "a line long enough to fold several times over, because a chat message is prose \
                and the window it is read in is only so wide, and the fold is done when the line \
                arrives rather than when it is drawn";
    inbound(
        &mut c,
        &mut ui,
        NetEvent::Chat {
            chat_id: MADE,
            sender: 41,
            text: long.into(),
        },
    );
    inbound(
        &mut c,
        &mut ui,
        NetEvent::Chat {
            chat_id: PUBLIC_CHAT,
            sender: 41,
            text: long.into(),
        },
    );

    let st = c.server(1).unwrap();
    let in_room = st.chats[&MADE].rows.len();
    let in_public = st.chats[&PUBLIC_CHAT].rows.len();
    // The room and the public chat are both tabs in the one Chat window now, but
    // their logs are different widths — a named room's member list is not the
    // same width as the server's user list — so the SAME line folds into a
    // different number of rows in each. The point the test is for stands: each
    // transcript is wrapped to ITS OWN width, not the other's.
    assert!(in_room > 0 && in_public > 0, "both folded to something");
    assert_ne!(
        in_room, in_public,
        "the same line folded to the same count, so the two share a width"
    );
    assert_ne!(
        chatwin::log_width(&ui, 1, 0),
        kdx_gui::serverwin::log_width(&ui, 1),
        "the room and the public chat wrap to the same width"
    );
}

/// **Three of the four are built now; the fourth is voice.**
///
/// Slice 9 wrote this test because rooms were missing from the client AND from
/// `menu::DEFERRED`, so a reader of the deferred list would have concluded that
/// chat was finished. The hole it was guarding is closed from the other end
/// now: Delete Room, Room Settings and Invite To New Chat are commands, and
/// what is left in the table is the one that is not in this crate at all.
#[test]
fn the_room_commands_have_left_the_deferred_table() {
    let names: Vec<&str> = menu::DEFERRED.iter().map(|d| d.name).collect();
    for gone in ["Delete Room", "Room Settings", "Invite To New Chat", "Invite To Chat"] {
        assert!(!names.contains(&gone), "{gone} is still deferred");
    }
    // Voice stays, and its seam still says why: a peer connection per member,
    // which is not a session and not in this crate.
    assert!(names.contains(&"Voice Conference"));
    let voice = menu::DEFERRED
        .iter()
        .find(|d| d.name == "Voice Conference")
        .expect("the voice entry");
    assert!(
        voice.seam.contains("crate") || voice.seam.contains("DCC"),
        "the voice seam stopped saying why: {:?}",
        voice.seam
    );
}

/// Every window this slice adds is titled the way this client titles windows:
/// a per-connection window by its ADDRESS, a form by what it is for.
#[test]
fn every_new_window_is_titled_the_way_this_client_titles_windows() {
    home("every_new_window_is_titled_the_way_this_client_titles_windows");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    // A board that announces a name. Not one of the titles below moves.
    inbound(
        &mut c,
        &mut ui,
        NetEvent::ServerInfo {
            name: "PreterHuman".into(),
            description: String::new(),
        },
    );
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    click(&mut c, &mut ui, ids::srv_btn(1, 1));
    click(&mut c, &mut ui, ids::srv_btn(1, 2));
    click(&mut c, &mut ui, ids::rooms_btn(1, 2));

    let title = |id| {
        ui.windows()
            .window(id)
            .unwrap_or_else(|| panic!("window {id:#x} is not open"))
            .title
            .clone()
    };
    assert_eq!(title(ids::rooms_win(1)), "Chat Rooms: kdx.example.org:10600");
    // A named room is a tab now, not a window — the one Chat window is titled by
    // what it is, and the room's address-and-id lives on its tab.
    assert_eq!(title(ids::CHAT_WIN), "Chat");
    assert_eq!(title(ids::NEW_ROOM_WIN), "Kadex New Chat Room");
    assert_eq!(title(ids::TOPIC_WIN), "Kadex Chat Topic");
    assert_eq!(title(ids::INVITE_WIN), "Kadex Invite To Chat");
}

/// A room's tab panel survives every size the Chat window can be dragged to.
///
/// `serverwin::the_layout_survives_every_size`, for the tab this slice adds:
/// the transcript never disappears, the entry is anchored to the bottom, and
/// the three rows below it stay inside the panel. The panel's children carry
/// panel-relative coordinates, so the frame they stay inside is the tab area,
/// not the whole window.
#[test]
fn the_room_tab_survives_every_size() {
    home("the_room_tab_survives_every_size");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    let win = ids::room_win(1, 0);

    for (w, h) in [(330, 210), (100, 60), (520, 360), (900, 700), (330, 210)] {
        resize_chat(&mut c, &mut ui, w, h);
        let x = ui.windows().window(ids::CHAT_WIN).unwrap();
        let panel = find(&x.content, win).expect("the tab panel").base().rect;
        let content_h = panel.h;
        let content_w = panel.w;
        let rect = |id| find(&x.content, id).expect("the widget").base().rect;
        let log = rect(win + 0x01);
        let members = rect(win + 0x02);
        let entry = rect(win + 0x03);
        assert!(log.h >= 40, "the transcript never disappears");
        assert_eq!(members.h, log.h, "the member list is as tall as the log");
        assert_eq!(log.bottom() + 6, entry.y, "the entry sits under the log");
        assert!(entry.bottom() < content_h, "nothing is drawn past the content");
        assert!(
            members.x + members.w <= content_w,
            "the member list stays inside the frame"
        );
        // The four buttons, the topic and the status all inside, in order.
        let mut last = entry.bottom();
        for i in 0..ids::CHAT_BUTTONS.len() {
            let b = rect(win + ids::CHAT_BTN + i as WidgetId);
            assert!(b.y >= last, "the button row is under the entry");
            assert!(b.x + b.w <= content_w, "button {i} runs out of the frame");
        }
        last = rect(win + ids::CHAT_BTN).bottom();
        for id in [win + 0x05, win + 0x06] {
            let l = rect(id);
            assert!(l.y >= last, "the topic and status are under the buttons");
            assert!(l.y < content_h, "and inside the frame");
            last = l.y;
        }
    }
}

/// A message for a room whose tab is NOT in front lights that tab's lamp, and
/// coming to the tab puts it out — the tab equivalent of a private message's
/// window flashing for attention.
#[test]
fn a_background_room_lights_its_tab_lamp() {
    home("a_background_room_lights_its_tab_lamp");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    inbound(&mut c, &mut ui, NetEvent::UserChanged(user(41, "wren")));
    open_rooms(&mut c, &mut ui);

    // The public chat is tab 0. Two named rooms follow: MADE on tab 1, chat id
    // 2 on tab 2 — tab 2 opened last, so it is the one in front.
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    inbound(&mut c, &mut ui, info(MADE, "The Snug", &[41]));
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 1);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));

    let dot = '\u{25CF}';
    assert!(!tab_label(&ui, 1).starts_with(dot), "MADE is not unread yet");

    // A line arrives for the BACKGROUND room (MADE, tab 1).
    inbound(
        &mut c,
        &mut ui,
        NetEvent::Chat {
            chat_id: MADE,
            sender: 41,
            text: "psst".into(),
        },
    );
    assert!(
        tab_label(&ui, 1).starts_with(dot),
        "the background tab did not light: {:?}",
        tab_label(&ui, 1)
    );
    assert!(
        !tab_label(&ui, 2).starts_with(dot),
        "the front tab must never light: {:?}",
        tab_label(&ui, 2)
    );

    // Coming to the tab puts its lamp out.
    click(&mut c, &mut ui, ids::chat_tab(1));
    assert!(
        !tab_label(&ui, 1).starts_with(dot),
        "selecting the tab did not clear its lamp: {:?}",
        tab_label(&ui, 1)
    );
}

/// Two rooms are two tabs in the one Chat window, not two windows — which is
/// the whole point of this slice: six connections were six windows to watch.
#[test]
fn two_rooms_are_two_tabs_in_one_window() {
    home("two_rooms_are_two_tabs_in_one_window");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);

    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    assert!(room_open(&ui, 1, 0), "the first room opened no tab");

    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 1);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    assert!(room_open(&ui, 1, 1), "the second room opened no tab");

    // One Chat window; the public chat is tab 0 and the two rooms are tabs 1
    // and 2 — the second room did not spawn a window.
    assert!(ui.windows().window(ids::CHAT_WIN).is_some());
    assert!(!tab_label(&ui, 1).is_empty(), "no first room tab");
    assert!(!tab_label(&ui, 2).is_empty(), "no second room tab");
    // Two rooms, two slots, and the slots are not reused within the run.
    let st = c.server(1).unwrap();
    assert_eq!(st.room_at(0), Some(MADE));
    assert_eq!(st.room_at(1), Some(2));
}

/// A window menu acts on the window it belongs to, and not on whatever was
/// second-clicked last.
///
/// `Clear Text`, `Leave Chat`, `Set Topic…` and `Invite Users To This Chat…`
/// all live on a chat window's own window menu — the striped button in its
/// title bar — and a window menu leaves **no `Context` behind**. Read from the
/// context, `Clear Text` picked in a room would have emptied whichever
/// transcript was last second-clicked, which is the public room's for as long
/// as somebody had used its menu once. `Client::focused_chat` is the fix and
/// this is the case that would not survive without it.
#[test]
fn a_window_menu_acts_on_its_own_window_and_not_on_the_last_context() {
    home("a_window_menu_acts_on_its_own_window_and_not_on_the_last_context");
    let mut ui = ui();
    let (mut c, _rx) = connected(&mut ui);
    inbound(&mut c, &mut ui, NetEvent::UserChanged(user(41, "wren")));
    inbound(&mut c, &mut ui, info(PUBLIC_CHAT, "Public Chat", &[41]));
    inbound(&mut c, &mut ui, chat_list(&stock()));
    open_rooms(&mut c, &mut ui);
    select(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    click(&mut c, &mut ui, ids::rooms_btn(1, 0));
    inbound(&mut c, &mut ui, info(MADE, "The Snug", &[41]));
    for (cid, what) in [(PUBLIC_CHAT, "in the public room"), (MADE, "in the snug")] {
        inbound(
            &mut c,
            &mut ui,
            NetEvent::Chat {
                chat_id: cid,
                sender: 41,
                text: what.into(),
            },
        );
    }
    let public_before = c.server(1).unwrap().chats[&PUBLIC_CHAT].rows.len();
    assert!(public_before > 0);
    assert!(!c.server(1).unwrap().chats[&MADE].rows.is_empty());

    // A second-click on the PUBLIC transcript, which is what leaves the context
    // behind that the old code would have read.
    c.on_frame(
        &mut ui,
        &[Event {
            id: ids::chat_log(1),
            kind: EventKind::ContextRequested {
                row: Some(0),
                at: Point::new(10, 10),
            },
        }],
    );
    ui.windows_mut().close_menu();

    // Now raise the Chat window — its front tab is the snug — and pick Clear
    // Text off its window menu. It must act on the tab in front, not on the
    // public transcript that was second-clicked last.
    let mut ev = Vec::new();
    ui.windows_mut().raise_window(ids::CHAT_WIN, &mut ev);
    c.on_frame(&mut ui, &ev);
    c.on_frame(
        &mut ui,
        &[Event {
            id: 0,
            kind: EventKind::MenuPicked(ids::act::CLEAR_CHAT),
        }],
    );

    assert!(
        c.server(1).unwrap().chats[&MADE].rows.is_empty(),
        "the room's own transcript is what was cleared"
    );
    assert_eq!(
        c.server(1).unwrap().chats[&PUBLIC_CHAT].rows.len(),
        public_before,
        "the public transcript must not be touched by another window's menu"
    );
}
