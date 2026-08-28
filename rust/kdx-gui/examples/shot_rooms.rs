//! The chat-room windows' artifacts, written to `captures/rust17/`.
//!
//! Headless: no window, no event loop, no display server, no network. It
//! furnishes a real [`Client`] through the same `Sender<Inbound>` a worker
//! writes into, opens the real windows with real clicks, and renders through
//! the same `RasterSurface` the client draws with — so what comes out is what a
//! person would see rather than a reconstruction of it.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_rooms
//! ```
//!
//! **The hard case is photographed, not the happy one.** *Every overflow in
//! this project has been found by a person looking at a screen*, so:
//!
//! * `gui-rooms` — the room list holding the three rooms a stock server ships,
//!   a private one, a voice one, and one whose name and description are far
//!   longer than the columns that draw them. Every one of those strings was
//!   chosen by whoever created the room.
//! * `gui-room` — one room's own window, with a topic, a member list, and a
//!   **65,535-byte** name in the 203 that named it. Every byte of that name is
//!   a window title, a status line and a topic-box heading, and `fit_text`
//!   measures a whole string before it bisects. If `state::room_name`'s clip
//!   were not there this picture is where it would show.
//! * `gui-room-narrow` — the same window dragged to `min_w` x `min_h` with a
//!   four-line entry in it, which is where the transcript, the members, the
//!   entry, the four buttons, the topic and the status all fail at once if they
//!   are going to.
//! * `gui-room-new`, `gui-room-topic`, `gui-room-invite` — the three boxes,
//!   each opened the way a person opens it.
//! * `gui-rooms-menu` — the room list's context menu, which is where the two
//!   deferred commands are visible as grey rather than absent.

use std::path::{Path, PathBuf};

use kdx_gui::shell::Client;
use kdx_gui::session::{self, Inbound, LinkState, NetEvent, ServerId};
use kdx_gui::state::ServerState;
use kdx_gui::{chatwin, ids, rooms, Args};
use kdx_net::messages::{
    self, ChatListEntry, ChatTopic, UserRecord, CHAT_FLAG_PRIVATE, CHAT_FLAG_VOICE, PUBLIC_CHAT,
};
use kdx_ui::app::Ui;
use kdx_ui::list::TextArea;
use kdx_ui::widgets::{find, widget_mut, EventKind, MouseButton};
use kdx_ui::{Event, Point, Widget};

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust17")
        .join(format!("{name}.png"))
}

/// The id a stock server gave a room created with a 217 — unsequenced and
/// large, which is why nothing in this client counts rooms.
const MADE: u32 = 1_993_642_396;
const PRIVATE: u32 = 262_991;

fn main() {
    // `store::set_root` FIRST, always: without it this reads and writes the
    // person's real `~/.kdx`, and the pictures would contain whatever history
    // happened to be on the machine.
    kdx_gui::store::set_root(Some(scratch()));
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());

    let mut ui = ui_at(1.0);
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);
    furnish(&mut c, &mut ui, 1, "kdx.example.org", 10600, "The Sample Board");

    // Five people on the SERVER and four in the room: `quill` is the one the
    // invite box is allowed to offer, which is the vendor's own rule for that
    // window — *"users who are already in the chat do not appear in the list"*.
    for (id, name) in [
        (41u32, "wren"),
        (42, "rook"),
        (43, "marrow"),
        (7, "sysop"),
        (44, "quill"),
    ] {
        push(&c, 1, NetEvent::UserChanged(user(id, name)));
    }
    push(&c, 1, chat_list());
    c.on_frame(&mut ui, &[]);

    // --- the room list, opened from the chat window's own button -----------
    click(&mut c, &mut ui, ids::server_win(1), ids::srv_btn(1, 0));
    assert!(
        ui.windows().window(ids::rooms_win(1)).is_some(),
        "the Rooms… button did not open the list"
    );
    // Select the room with the over-long description, so the status line under
    // the list has the whole of it to say.
    click_row(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    ui.render_sheet(Some(&out("gui-rooms")));

    // --- its context menu, where the deferred pair is grey -----------------
    context_row(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    assert!(ui.windows().menu_open(), "the room list's menu did not open");
    ui.render_sheet(Some(&out("gui-rooms-menu")));
    ui.windows_mut().close_menu();

    // --- one room's own window ---------------------------------------------
    //
    // Joined with a double-click on its row, which is `_make_rooms_window`'s
    // `on_activate`, and then furnished the way a server furnishes it: a 203
    // naming the room and everybody in it, some text, and a 210 topic.
    double_click_row(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_list(1), 3);
    // The room is a tab in the one Chat window now: `win` is its widget-id base,
    // `chat` is the window those widgets live in.
    let win = ids::room_win(1, 0);
    let cwin = ids::CHAT_WIN;
    assert!(
        ui.windows()
            .window(cwin)
            .is_some_and(|w| find(&w.content, win).is_some()),
        "the room did not open"
    );

    // The name a peer can send: §6.1's strings are `u16be`, so this is the
    // largest a 203 can name a room. It is the title, the status line and the
    // topic box's heading.
    let huge = "R".repeat(65_535);
    push(
        &c,
        1,
        info(MADE, &huge, &[41, 42, 43, 7]),
    );
    for (who, what) in [
        (41u32, "this is a room of its own, not the public one"),
        (42, "and its member list is the ROOM's, which the server window's is not"),
        (43, "a line long enough to fold, because a chat message is prose and this window is narrower than the server's, so the wrap has to be this window's own or every line loses its tail"),
    ] {
        push(&c, 1, NetEvent::UserChanged(user(who, name_of(who))));
        push(&c, 1, chat(MADE, who, what));
    }
    push(&c, 1, topic(MADE, 7, "sysop", "what is being discussed, at the foot of the window"));
    c.on_frame(&mut ui, &[]);
    ui.render_sheet(Some(&out("gui-room")));

    // --- the same, at the smallest size, with a four-line box --------------
    {
        let text = "four lines of it, typed with alt-Return between each\nsecond line\nthird line\nand the fourth, which is where a chat box stops growing";
        if let Some(w) = ui.windows_mut().window_mut(cwin) {
            if let Some(t) = widget_mut::<TextArea>(w.content_mut(), win + 0x03) {
                t.set_text(text);
            }
        }
        // `Grew` is reported from the paint that discovers the row count; the
        // count is known here, so the handler is called directly. It is the
        // same function the event runs through.
        chatwin::on_grew(&mut ui, 1, 0, 4);
        // Through `Window::resize`, which is what a window manager's drag calls,
        // so `reflow` runs exactly as it would under the mouse; then the
        // `WindowResized`, which is what the shell lays the front tab out on.
        if let Some(w) = ui.windows_mut().window_mut(cwin) {
            w.resize(330, 260);
        }
        c.on_frame(
            &mut ui,
            &[Event {
                id: cwin,
                kind: EventKind::WindowResized,
            }],
        );
        ui.render_sheet(Some(&out("gui-room-narrow")));
    }

    // --- the topic box, opened from that window's Topic… button ------------
    click(&mut c, &mut ui, cwin, win + ids::CHAT_BTN + 1);
    assert!(rooms::is_topic_open(&ui), "Topic… did not open the box");
    ui.render_sheet(Some(&out("gui-room-topic")));
    close(&mut c, &mut ui, ids::TOPIC_WIN);

    // --- the invite box, opened from the same window's Invite… button ------
    //
    // A room was chosen first, so the list offers PEOPLE — and only the ones
    // not already in it, which is the vendor's own rule for this window.
    click(&mut c, &mut ui, cwin, win + ids::CHAT_BTN + 2);
    assert!(rooms::is_invite_open(&ui), "Invite… did not open the box");
    ui.render_sheet(Some(&out("gui-room-invite")));
    close(&mut c, &mut ui, ids::INVITE_WIN);

    // --- the new-room box, opened from the room list's New Room… button ----
    click(&mut c, &mut ui, ids::rooms_win(1), ids::rooms_btn(1, 2));
    assert!(rooms::is_new_open(&ui), "New Room… did not open the box");
    ui.render_sheet(Some(&out("gui-room-new")));

    for n in [
        "gui-rooms",
        "gui-rooms-menu",
        "gui-room",
        "gui-room-narrow",
        "gui-room-topic",
        "gui-room-invite",
        "gui-room-new",
    ] {
        println!("wrote {}", out(n).display());
    }
}

// --- the events, built with the real codecs and parsed back ----------------
//
// Everything below goes out as bytes and comes back through `kdx-net`'s own
// parser, so what these pictures contain is what a server would have sent and
// not what this file believes a record looks like.

/// A 215 with the three stock rooms, a created one, a private one and a voice
/// one — and one room whose two strings are far longer than their columns.
fn chat_list() -> NetEvent {
    let entry = |chat_id, members, flags, name: &str, description: &str| ChatListEntry {
        chat_id,
        token: 0,
        flags,
        members,
        name: name.to_string(),
        description: description.to_string(),
    };
    let chats = [
        entry(PUBLIC_CHAT, 8, 0, "Public Chat", "Everybody"),
        entry(2, 0, CHAT_FLAG_VOICE, "Voice Chat", "Talk, do not type"),
        entry(3, 1, 0, "Admin Lounge", "For the administrators only!"),
        entry(
            MADE,
            4,
            0,
            "a room whose name is much longer than the column that draws it",
            "and a description to match, which is the field a stranger has the most room in and \
             therefore the one worth photographing at length",
        ),
        entry(PRIVATE, 2, CHAT_FLAG_PRIVATE, "Private 1", ""),
        entry(9, 3, CHAT_FLAG_PRIVATE | CHAT_FLAG_VOICE, "both at once", ""),
    ];
    let payload = messages::build_chat_list(&chats);
    NetEvent::ChatList(messages::parse_chat_list(&payload).chats)
}

/// A 203, through `build_chat_window_info` and back.
fn info(chat_id: u32, name: &str, members: &[u32]) -> NetEvent {
    let payload = messages::build_chat_window_info(chat_id, name, members, 0);
    let r = messages::parse_chat_window_info(&payload).expect("a valid 203");
    NetEvent::ChatInfo {
        chat_id: r.chat_id,
        name: r.name,
        members: r.members,
    }
}

/// A 208.
fn chat(chat_id: u32, sender: u32, text: &str) -> NetEvent {
    // `build_chat_text` writes the 207 a CLIENT sends, which carries no sender
    // — the server takes that from the connection — so the id is written into
    // the record's `+0x04` afterwards, which is what a 208 carries.
    let mut payload = messages::build_chat_text(chat_id, text);
    payload[0x04..0x08].copy_from_slice(&sender.to_be_bytes());
    let r = messages::parse_chat_text(&payload).expect("a valid 208");
    NetEvent::Chat {
        chat_id: r.chat_id,
        sender: r.sender_id,
        text: r.text,
    }
}

/// A 210.
fn topic(chat_id: u32, user_id: u32, nickname: &str, text: &str) -> NetEvent {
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

fn name_of(id: u32) -> &'static str {
    match id {
        41 => "wren",
        42 => "rook",
        43 => "marrow",
        44 => "quill",
        _ => "sysop",
    }
}

// --- the harness ------------------------------------------------------------

fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-rooms-home");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::create_dir_all(&d);
    d
}

fn ui_at(scale: f32) -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    // Pinned before anything is drawn: a picture of an animation taken at
    // whatever time it happened to be is not reproducible.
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

fn push(c: &Client, id: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server: id, ev }).ok();
}

fn furnish(c: &mut Client, ui: &mut Ui, id: ServerId, host: &str, port: u16, name: &str) {
    let (link, rx) = session::fake_link(id);
    // Kept alive for the run: dropping the receiver makes the handle report
    // itself dead, which is not what is being photographed.
    std::mem::forget(rx);
    let mut st = ServerState::new(id, host, port);
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    push(
        c,
        id,
        NetEvent::Opened {
            host: host.to_string(),
            port,
        },
    );
    push(
        c,
        id,
        NetEvent::ServerInfo {
            name: name.to_string(),
            description: String::new(),
        },
    );
    push(c, id, info(PUBLIC_CHAT, "Public Chat", &[41, 42, 43, 7]));
    c.on_frame(ui, &[]);
}

fn close(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId) {
    let mut ev = Vec::new();
    ui.windows_mut().close_window(win, &mut ev);
    c.on_frame(ui, &ev);
}

fn centre(ui: &Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) -> Point {
    // Accumulate the origin through the tree: a chat tab's widgets sit in a
    // nested panel, so their own rects are relative to it, not to the window.
    fn walk(node: &dyn Widget, id: kdx_ui::WidgetId, ox: i32, oy: i32) -> Option<(i32, i32, i32, i32)> {
        let r = node.base().rect;
        let (ax, ay) = (ox + r.x, oy + r.y);
        if node.base().id == id {
            return Some((ax, ay, r.w, r.h));
        }
        for c in node.base().children.iter() {
            if let Some(f) = walk(c.as_ref(), id, ax, ay) {
                return Some(f);
            }
        }
        None
    }
    let w = ui.windows().window(win).expect("the window");
    let (x, y, rw, rh) = walk(&w.content, widget, 0, 0).expect("the widget");
    Point::new(x + rw / 2, y + rh / 2)
}

/// The middle of one ROW of a list — `ListView::row_at`'s own arithmetic.
fn row_point(ui: &Ui, win: kdx_ui::WidgetId, list: kdx_ui::WidgetId, row: i32) -> Point {
    let w = ui.windows().window(win).expect("the window");
    let lv = find(&w.content, list)
        .expect("the list")
        .as_any()
        .downcast_ref::<kdx_ui::list::ListView>()
        .expect("a ListView");
    let r = lv.base().rect;
    let headed = lv.columns().iter().any(|c| !c.title.is_empty());
    let rh = ui.theme().row_h;
    Point::new(
        r.x + 20,
        r.y + if headed { rh } else { 0 } + 1 + row * rh + rh / 2,
    )
}

fn click_at(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, at: Point) {
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, at, &mut ev);
    ui.mouse_down(win, at, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, at, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn click(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) {
    let at = centre(ui, win, widget);
    click_at(c, ui, win, at);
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

/// A second-click, which is how every context menu in this client is opened.
fn context_row(
    c: &mut Client,
    ui: &mut Ui,
    win: kdx_ui::WidgetId,
    list: kdx_ui::WidgetId,
    row: i32,
) {
    let at = row_point(ui, win, list, row);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, at, &mut ev);
    ui.mouse_down(win, at, MouseButton::Secondary, &mut ev);
    ui.mouse_up(win, at, MouseButton::Secondary, &mut ev);
    c.on_frame(ui, &ev);
}
