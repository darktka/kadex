//! The whole client against a real **Hotline** server: connect with a
//! `hotline://` address, appear in the user list, say a line, and see it come
//! back — in the same tabbed Chat window a KDX server gets, through the same
//! `Client`, with `hlsession::worker` under `session::dial` instead of the
//! KDX worker. `tests/live_client.rs` is the KDX twin of this file.
//!
//! **The server is Mobius in Docker on `127.0.0.1:5500`**
//! (`hotline-protocol.md` §0), which this project runs; no public Hotline
//! server is a target. If nothing answers on 5500 this prints `SKIP` and
//! returns — a missing fixture is not a broken port.
//!
//! Mobius admits one connection per address every two seconds (§12), and
//! the reachability probe below is a connection, so the client waits three
//! before it dials.

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use kdx_gui::session::Protocol;
use kdx_gui::shell::Client;
use kdx_gui::{ids, store, Args};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, Key, Mods, MouseButton};
use kdx_ui::{Event, Point, Rect};

const PATIENCE: Duration = Duration::from_secs(10);
const MOBIUS: &str = "127.0.0.1:5500";

fn mobius_is_up() -> bool {
    let addr: SocketAddr = MOBIUS.parse().unwrap();
    TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok()
}

fn pump_until(c: &mut Client, ui: &mut Ui, what: &str, mut done: impl FnMut(&Client, &Ui) -> bool) -> bool {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        c.on_frame(ui, &[]);
        if done(c, ui) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    eprintln!("gave up waiting for {what}");
    false
}

fn abs_rect(ui: &Ui, win: kdx_ui::WidgetId, id: kdx_ui::WidgetId) -> Rect {
    use kdx_ui::Widget;
    fn walk(node: &dyn Widget, id: kdx_ui::WidgetId, ox: i32, oy: i32) -> Option<Rect> {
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

fn rows(ui: &Ui, list: kdx_ui::WidgetId) -> Vec<String> {
    let Some(w) = ui.windows().window(ids::CHAT_WIN) else {
        return Vec::new();
    };
    find(&w.content, list)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| lv.rows().iter().map(|r| r[0].as_str().to_string()).collect())
        .unwrap_or_default()
}

fn status_of(ui: &Ui, s: kdx_gui::session::ServerId) -> String {
    let Some(w) = ui.windows().window(ids::CHAT_WIN) else {
        return String::new();
    };
    find(&w.content, ids::srv_status(s))
        .and_then(|w| w.as_any().downcast_ref::<kdx_ui::widgets::Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

fn click(ui: &mut Ui, win: kdx_ui::WidgetId, r: Rect, dx: i32, dy: i32, ev: &mut Vec<Event>) {
    let p = Point::new(r.x + dx, r.y + dy);
    ui.mouse_move(win, p, ev);
    ui.mouse_down(win, p, MouseButton::Primary, ev);
    ui.mouse_up(win, p, MouseButton::Primary, ev);
}

#[test]
fn the_client_logs_into_mobius_and_holds_a_conversation() {
    if !mobius_is_up() {
        println!("SKIP: nothing on {MOBIUS} — run Mobius in Docker first (hotline-protocol.md §0)");
        return;
    }
    // The probe was a connection; the server's per-address limit (§12).
    std::thread::sleep(Duration::from_secs(3));

    let mut log = String::from(
        "kdx-gui against Mobius in Docker: the whole client, a real socket,\n\
         real widgets, no window — and not a KDX server.\n\n",
    );

    let home = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/test-home/hotline_live");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    store::set_root(Some(home.clone()));

    let mut ui = Ui::new(1024, 768);
    ui.set_clock(Some(0.0));
    // What `main.rs` builds from
    //   kdx-gui --connect hotline://127.0.0.1 --login admin --password admin --name integrator
    let mut c = Client::new_headless(
        &mut ui,
        Args {
            connect: Some(("127.0.0.1".to_string(), 5500)),
            protocol: Protocol::Hotline,
            login: Some("admin".to_string()),
            password: Some("admin".to_string()),
            name: Some("integrator".to_string()),
            ..Args::default()
        },
    );

    // --- 1. the login sequence opens the same window ------------------------
    assert!(
        pump_until(&mut c, &mut ui, "the chat window", |_, ui| ui
            .windows()
            .window(ids::CHAT_WIN)
            .map_or(false, |w| find(&w.content, ids::server_win(1)).is_some())),
        "the client never opened a window for the connection"
    );
    assert!(!kdx_gui::connect::is_open(&ui), "the connect box stayed open");
    assert!(
        pump_until(&mut c, &mut ui, "the server's name", |c, _| c
            .server(1)
            .is_some_and(|s| !s.name.is_empty())),
        "no server name arrived"
    );
    let st = c.server(1).unwrap();
    log.push_str(&format!(
        "connected; the server calls itself {:?} ({})\n",
        st.name, st.description
    ));
    assert_eq!(st.name, "My Hotline server", "Mobius's default name");
    assert!(st.description.contains("Hotline"), "{}", st.description);

    // --- 2. we are in the user list -----------------------------------------
    assert!(
        pump_until(&mut c, &mut ui, "our own nick", |_, ui| rows(ui, ids::user_list(1))
            .iter()
            .any(|n| n == "integrator")),
        "we never appeared in the user list: {:?}",
        rows(&ui, ids::user_list(1))
    );
    log.push_str(&format!("the user list on screen: {:?}\n", rows(&ui, ids::user_list(1))));

    // --- 3. say something, by typing it and clicking Send -------------------
    let said = "hello from the kdx client — ünïcödé";
    let win = ids::CHAT_WIN;
    let mut ev: Vec<Event> = Vec::new();
    let entry = abs_rect(&ui, win, ids::chat_entry(1));
    click(&mut ui, win, entry, 8, 8, &mut ev);
    for ch in said.chars() {
        ui.key(win, Key::Char, Some(ch), Mods::default(), &mut ev);
    }
    c.on_frame(&mut ui, &ev);
    let before = rows(&ui, ids::chat_log(1)).len();
    let mut ev: Vec<Event> = Vec::new();
    let send = abs_rect(&ui, win, ids::send_btn(1));
    click(&mut ui, win, send, 20, 8, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert_eq!(rows(&ui, ids::chat_log(1)).len(), before, "the client echoed its own line locally");

    // --- 4. and it comes back, formatted by the SERVER ----------------------
    //
    // `hotline-protocol.md` §6.1: the 106 carries `name:  text`, and the
    // client shows it as it is — no `<name> ` of its own.
    assert!(
        pump_until(&mut c, &mut ui, "the server's echo", |_, ui| rows(ui, ids::chat_log(1))
            .iter()
            .any(|t| t.contains("hello from the kdx client"))),
        "the line never came back: {:?}",
        rows(&ui, ids::chat_log(1))
    );
    let shown = rows(&ui, ids::chat_log(1));
    log.push_str("the chat log on screen:\n");
    for r in &shown {
        log.push_str(&format!("  | {r}\n"));
    }
    let line = shown.iter().find(|t| t.contains("hello from the kdx client")).unwrap();
    assert!(line.starts_with("integrator:  "), "{line}");
    assert!(!line.starts_with('<'), "a KDX-style byline was added to a server-formatted line: {line}");
    assert!(line.contains("ünïcödé"), "unicode did not survive Mobius: {line}");

    // --- 4a. a private chat, from the other side ---------------------------
    //
    // A second, raw session invites us (§8). The invitation is a notice in
    // the public transcript and a row in Rooms…; Join opens the room's tab,
    // the other side's line lands in it, its subject becomes the topic, and
    // its leaving says so.
    std::thread::sleep(Duration::from_secs(3));
    let mut b = hotline_net::Conn::connect(MOBIUS).expect("a second connection");
    let wb = hotline_net::login(
        &mut b,
        &hotline_net::Login { login: "guest".into(), password: String::new(), name: "kdx-b".into(), icon: 128 },
    )
    .expect("B logged in");
    let b_id = wb.users.iter().find(|u| u.name == b"kdx-b").map(|u| u.id).expect("B's id");
    let a_id = c.server(1).unwrap().users.iter().find(|u| u.name == "integrator").map(|u| u.user_id).expect("our id");
    log.push_str(&format!("\nB (id {b_id}) is on; we are id {a_id}\n"));
    let _ = b.set_timeout(Duration::from_secs(5));
    let mut aside = Vec::new();
    let id = b.send(hotline_proto::tran::INVITE_NEW_CHAT, vec![hotline_proto::Field::u16(hotline_proto::field::USER_ID, a_id as u16)]).unwrap();
    let reply = b.read_reply(id, &mut aside).expect("the 112 reply");
    let chat = reply.field(hotline_proto::field::CHAT_ID).and_then(hotline_proto::Field::as_int).expect("a chat id");

    assert!(
        pump_until(&mut c, &mut ui, "the invitation", |c, _| c
            .server(1)
            .and_then(|s| s.chats.get(&kdx_net::messages::PUBLIC_CHAT))
            .is_some_and(|r| r.rows.iter().any(|(t, _)| t.contains("invites you")))),
        "no invitation notice: {:?}",
        rows(&ui, ids::chat_log(1))
    );
    let note = rows(&ui, ids::chat_log(1)).into_iter().find(|t| t.contains("invites you")).unwrap();
    log.push_str(&format!("{note}\n"));
    assert!(note.contains("kdx-b"), "{note}");

    // Rooms… offers it; Join opens its tab.
    c.on_frame(&mut ui, &[Event { id: ids::srv_btn(1, 0), kind: kdx_ui::EventKind::Clicked }]);
    assert!(ui.windows().window(ids::rooms_win(1)).is_some(), "Rooms… opened nothing");
    assert!(
        pump_until(&mut c, &mut ui, "the room list", |_, ui| ui
            .windows()
            .window(ids::rooms_win(1))
            .and_then(|w| find(&w.content, ids::rooms_list(1)))
            .and_then(|w| w.as_any().downcast_ref::<ListView>())
            .is_some_and(|lv| lv.rows().iter().any(|r| r.iter().any(|cell| cell.as_str().contains("Private chat"))))),
        "the private chat is not offered in Rooms…"
    );
    if let Some(w) = ui.windows_mut().window_mut(ids::rooms_win(1)) {
        if let Some(lv) = kdx_ui::widgets::widget_mut::<ListView>(w.content_mut(), ids::rooms_list(1)) {
            lv.set_selected(Some(0));
        }
    }
    c.on_frame(&mut ui, &[Event { id: ids::rooms_list(1), kind: kdx_ui::EventKind::Selected(0) }]);
    c.on_frame(&mut ui, &[Event { id: ids::rooms_btn(1, 0), kind: kdx_ui::EventKind::Clicked }]);
    assert!(
        pump_until(&mut c, &mut ui, "the room tab", |c, ui| ui
            .windows()
            .window(ids::CHAT_WIN)
            .is_some_and(|w| find(&w.content, ids::room_win(1, 0)).is_some())
            && c.server(1).and_then(|s| s.chats.get(&chat)).is_some_and(|r| r.joined && r.members.len() == 2)),
        "no room tab with both members: {:?}",
        c.server(1).and_then(|s| s.chats.get(&chat)).map(|r| (r.joined, r.members.clone()))
    );
    log.push_str(&format!("joined chat {chat:#x}: members {:?}\n", c.server(1).unwrap().chats[&chat].members));
    // B hears us arrive.
    let seen117 = loop {
        match b.read() {
            Ok(t) if t.ty == hotline_proto::tran::NOTIFY_CHAT_CHANGE_USER => break true,
            Ok(_) => continue,
            Err(_) => break false,
        }
    };
    assert!(seen117, "B never got the 117 for our join");

    // B speaks in the room, sets its subject, and leaves.
    let chat_bytes = chat.to_be_bytes();
    b.send(
        hotline_proto::tran::CHAT_SEND,
        vec![hotline_proto::Field::text(hotline_proto::field::DATA, "in the room"), hotline_proto::Field::new(hotline_proto::field::CHAT_ID, chat_bytes)],
    )
    .unwrap();
    b.send(
        hotline_proto::tran::SET_CHAT_SUBJECT,
        vec![hotline_proto::Field::new(hotline_proto::field::CHAT_ID, chat_bytes), hotline_proto::Field::text(hotline_proto::field::CHAT_SUBJECT, "plans")],
    )
    .unwrap();
    assert!(
        pump_until(&mut c, &mut ui, "the room line and subject", |c, _| c
            .server(1)
            .and_then(|s| s.chats.get(&chat))
            .is_some_and(|r| r.topic == "plans" && r.rows.iter().any(|(t, _)| t.contains("kdx-b:  in the room")))),
        "the room did not get the line and the subject: {:?}",
        c.server(1).and_then(|s| s.chats.get(&chat)).map(|r| (r.topic.clone(), r.rows.iter().map(|(t, _)| t.clone()).collect::<Vec<_>>()))
    );
    b.send(hotline_proto::tran::LEAVE_CHAT, vec![hotline_proto::Field::new(hotline_proto::field::CHAT_ID, chat_bytes)]).unwrap();
    assert!(
        pump_until(&mut c, &mut ui, "B leaving the room", |c, _| c
            .server(1)
            .and_then(|s| s.chats.get(&chat))
            .is_some_and(|r| r.members.len() == 1 && r.rows.iter().any(|(t, _)| t.contains("kdx-b left")))),
        "the room did not see B leave"
    );
    log.push_str("the room's transcript:\n");
    for (t, _) in &c.server(1).unwrap().chats[&chat].rows {
        log.push_str(&format!("  | {t}\n"));
    }
    drop(b);

    // --- 5. the picture ------------------------------------------------------
    let shot = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../captures/hotline/gui-hotline.png");
    let _ = std::fs::create_dir_all(shot.parent().unwrap());
    ui.render_sheet(Some(&shot));
    log.push_str(&format!("\nheadless render of this frame: {}\n", shot.display()));

    // --- 6. hang up ----------------------------------------------------------
    c.on_frame(&mut ui, &[Event::new(0, kdx_ui::EventKind::MenuPicked(ids::act::DISCONNECT))]);
    assert!(
        pump_until(&mut c, &mut ui, "the disconnect", |_, ui| status_of(ui, 1).contains("disconnected")),
        "the window never said it was disconnected"
    );
    assert!(rows(&ui, ids::chat_log(1)).iter().any(|t| t.contains("* disconnected *")));
    log.push_str("\nhung up; the window and its transcript stayed.\n");

    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/artifacts");
    let _ = std::fs::create_dir_all(&out);
    if let Ok(mut f) = std::fs::File::create(out.join("gui-hotline-live.txt")) {
        let _ = f.write_all(log.as_bytes());
    }
    print!("{log}");
}
