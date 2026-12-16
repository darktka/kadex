//! The whole client against a real **Hotline** server: connect with a
//! `hotline://` address, appear in the user list, say a line, and see it come
//! back — in the same tabbed Chat window a KDX server gets, through the same
//! `Client`, with `hlsession::worker` under `session::dial` instead of the
//! KDX worker. `tests/live_client.rs` is the KDX twin of this file.
//!
//! **The server is Mobius in Docker on `127.0.0.1:5500`**
//! (`docs/hotline-protocol.md` §0), which this project runs; no public Hotline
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
        println!("SKIP: nothing on {MOBIUS} — run Mobius in Docker first (docs/hotline-protocol.md §0)");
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
            .is_some_and(|w| find(&w.content, ids::server_win(1)).is_some())),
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
    // `docs/hotline-protocol.md` §6.1: the 106 carries `name:  text`, and the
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
    // As `admin` too: B makes a news category later, which a guest may not.
    let wb = hotline_net::login(
        &mut b,
        &hotline_net::Login { login: "admin".into(), password: "admin".into(), name: "kdx-b".into(), icon: 128 },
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

    // --- 4a'. news, through the News window --------------------------------
    //
    // B makes a category and posts an article in it (§10, raw); the client
    // opens its News window, the tree lists the category as a group, and
    // selecting it loads the board — a 371 and a 400 — with the article's
    // title, poster and body.
    const NEWS_CAT: &str = "kdx gui news";
    {
        use hotline_proto::news::TEXT_PLAIN;
        let path = hotline_proto::encode_path(&[NEWS_CAT.as_bytes()]);
        // Tidy from an earlier run, then make it.
        let id = b.send(hotline_proto::tran::DEL_NEWS_ITEM, vec![hotline_proto::Field::new(hotline_proto::field::NEWS_PATH, path.clone())]).unwrap();
        let _ = b.read_reply(id, &mut aside);
        let id = b
            .send(
                hotline_proto::tran::NEW_NEWS_CAT,
                vec![hotline_proto::Field::text(hotline_proto::field::NEWS_CAT_NAME, NEWS_CAT), hotline_proto::Field::new(hotline_proto::field::NEWS_PATH, hotline_proto::encode_path(&[]))],
            )
            .unwrap();
        b.read_reply(id, &mut aside).expect("the category");
        let id = b
            .send(
                hotline_proto::tran::POST_NEWS_ART,
                vec![
                    hotline_proto::Field::new(hotline_proto::field::NEWS_PATH, path),
                    hotline_proto::Field::int(hotline_proto::field::NEWS_ART_ID, 0),
                    hotline_proto::Field::text(hotline_proto::field::NEWS_ART_TITLE, "gui probe"),
                    hotline_proto::Field::new(hotline_proto::field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
                    hotline_proto::Field::text(hotline_proto::field::NEWS_ART_DATA, "read me\rin the News window"),
                ],
            )
            .unwrap();
        b.read_reply(id, &mut aside).expect("the article");
        log.push_str("B made a news category with one article\n");
    }
    c.on_frame(&mut ui, &[Event { id: ids::sb_item(7), kind: kdx_ui::EventKind::Clicked }]);
    assert!(ui.windows().window(kdx_gui::news::WIN).is_some(), "News opened nothing");
    assert!(
        pump_until(&mut c, &mut ui, "the newsgroups", |c, _| c
            .server(1)
            .is_some_and(|s| s.newsgroups.iter().any(|g| g.name == NEWS_CAT))),
        "the category is not a group: {:?}",
        c.server(1).map(|s| s.newsgroups.iter().map(|g| g.name.clone()).collect::<Vec<_>>())
    );
    let group = c.server(1).unwrap().newsgroups.iter().find(|g| g.name == NEWS_CAT).map(|g| g.group_id).unwrap();
    let row = 1 + c.server(1).unwrap().newsgroups.iter().position(|g| g.group_id == group).unwrap();
    log.push_str(&format!("the news tree: {:?}\n", c.server(1).unwrap().newsgroups.iter().map(|g| (g.group_id, g.name.clone(), g.messages)).collect::<Vec<_>>()));
    // Selecting the group's row in the tree loads its board.
    c.on_frame(&mut ui, &[Event { id: kdx_gui::news::WIN + 0x01, kind: kdx_ui::EventKind::Selected(row) }]);
    assert!(
        pump_until(&mut c, &mut ui, "the board", |c, _| c
            .server(1)
            .and_then(|s| s.news_msgs.get(&group))
            .is_some_and(|m| m.iter().any(|p| p.title == "gui probe"))),
        "the board did not load: {:?}",
        c.server(1).and_then(|s| s.news_msgs.get(&group)).map(|m| m.iter().map(|p| p.title.clone()).collect::<Vec<_>>())
    );
    let post = c.server(1).unwrap().news_msgs[&group].iter().find(|p| p.title == "gui probe").unwrap().clone();
    assert_eq!(post.from, "kdx-b");
    assert_eq!(post.body, "read me\nin the News window");
    assert!(post.timestamp > 0, "a news date");
    log.push_str(&format!("the board: {} by {}: {:?}\n", post.title, post.from, post.body));
    {
        let path = hotline_proto::encode_path(&[NEWS_CAT.as_bytes()]);
        let id = b.send(hotline_proto::tran::DEL_NEWS_ITEM, vec![hotline_proto::Field::new(hotline_proto::field::NEWS_PATH, path)]).unwrap();
        let _ = b.read_reply(id, &mut aside);
    }

    // --- 4b. a file, through the browser ------------------------------------
    //
    // B makes sure the probe file is on the server (§9.6, raw), then the
    // client opens its File Browser, sees the listing, double-clicks the
    // file, and the bytes land in KDX-Downloads through the Hotline transfer
    // thread — the same rows, the same transfers window, as a KDX download.
    const PROBE: &str = "kdx probe.txt";
    const PROBE_BODY: &[u8] = b"Hello from the KDX client.\rThis is a small text file with a space in its name.\r";
    {
        use hotline_net::transfer as hx;
        use hotline_proto::files::{InfoFork, FileEntry};
        let id = b.send(hotline_proto::tran::GET_FILE_NAME_LIST, vec![]).unwrap();
        let listing = b.read_reply(id, &mut aside).expect("B's listing");
        let present = listing
            .each(hotline_proto::field::FILE_NAME_WITH_INFO)
            .filter_map(|f| FileEntry::decode(&f.data).ok())
            .any(|e| e.name == PROBE.as_bytes());
        if !present {
            let info = InfoFork::new(PROBE.as_bytes(), *b"TEXT", *b"ttxt", 1_787_961_600);
            let fields = hx::upload_fields(&[], PROBE.as_bytes(), &info, PROBE_BODY.len() as u32).unwrap();
            let declared = fields.iter().find(|f| f.id == hotline_proto::field::TRANSFER_SIZE).and_then(hotline_proto::Field::as_int).unwrap();
            let id = b.send(hotline_proto::tran::UPLOAD_FILE, fields).unwrap();
            let ticket = b.read_reply(id, &mut aside).and_then(|r| hx::Ticket::from_reply(&r)).expect("an upload ticket");
            let mut up = hx::connect((("127.0.0.1"), 5501u16), ticket.reference, declared).expect("the transfer connection");
            hx::write_prefix(&mut up, &info, PROBE_BODY.len() as u32).unwrap();
            std::io::Write::write_all(&mut up, PROBE_BODY).unwrap();
            drop(up);
            std::thread::sleep(Duration::from_millis(500));
            log.push_str("B put the probe file on the server\n");
        }
    }
    drop(b);

    c.on_frame(&mut ui, &[Event { id: ids::sb_item(5), kind: kdx_ui::EventKind::Clicked }]);
    assert!(ui.windows().window(ids::files_win(1)).is_some(), "File Browser opened nothing");
    assert!(
        pump_until(&mut c, &mut ui, "the listing", |c, _| c
            .server(1)
            .is_some_and(|s| s.listing.iter().any(|it| it.name == PROBE))),
        "the probe file is not in the listing: {:?}",
        c.server(1).map(|s| s.listing.iter().map(|it| it.name.clone()).collect::<Vec<_>>())
    );
    let listing = &c.server(1).unwrap().listing;
    log.push_str(&format!(
        "the listing: {:?}\n",
        listing.iter().map(|it| format!("{} ({} bytes, {})", it.name, it.size, if it.is_folder() { "folder" } else { &it.type_tag })).collect::<Vec<_>>()
    ));
    let item = listing.iter().position(|it| it.name == PROBE).unwrap();
    assert_eq!(listing[item].size, PROBE_BODY.len() as u64);
    assert!(!listing[item].is_folder());

    let target = kdx_gui::transfer::downloads_dir().join(PROBE);
    let _ = std::fs::remove_file(&target);
    // A double-click on the row is `Activated`, which is Download for a file.
    c.on_frame(&mut ui, &[Event { id: ids::files_list(1), kind: kdx_ui::EventKind::Activated(item) }]);
    assert!(
        pump_until(&mut c, &mut ui, "the download", |_, _| std::fs::metadata(&target).map(|m| m.len() == PROBE_BODY.len() as u64).unwrap_or(false)),
        "the file did not arrive at {}",
        target.display()
    );
    let got = std::fs::read(&target).unwrap();
    assert_eq!(got, PROBE_BODY, "the bytes are the bytes");
    assert!(
        ui.windows().window(kdx_gui::xferwin::WIN).is_some(),
        "a download the person asked for opens the transfers window"
    );
    log.push_str(&format!("downloaded {PROBE} to {}: {} bytes, equal\n", target.display(), got.len()));

    // --- 4c. a folder, up through the dialog and down through the browser --
    //
    // §9.7: the Upload dialog takes a directory on a Hotline server, the
    // browser lists it, and Download on its row brings the whole tree back.
    const UP: &str = "kdx gui folder";
    let src = home.join(UP);
    let _ = std::fs::remove_dir_all(&src);
    std::fs::create_dir_all(src.join("sub")).unwrap();
    std::fs::write(src.join("a.txt"), b"alpha\r").unwrap();
    std::fs::write(src.join("b.txt"), b"beta, a longer one\r").unwrap();
    std::fs::write(src.join("sub").join("c.txt"), b"gamma in a subfolder\r").unwrap();
    {
        // Tidy an earlier run's copy off the server first (raw, as admin).
        let mut aside2 = Vec::new();
        // B closed a moment ago: the per-address limit (§12) again.
        std::thread::sleep(Duration::from_secs(3));
        let mut b2 = hotline_net::Conn::connect(MOBIUS).expect("a tidying connection");
        hotline_net::login(&mut b2, &hotline_net::Login { login: "admin".into(), password: "admin".into(), name: "kdx-tidy".into(), icon: 128 })
            .expect("tidy login");
        let id = b2.send(hotline_proto::tran::DELETE_FILE, vec![hotline_proto::Field::new(hotline_proto::field::FILE_NAME, UP)]).unwrap();
        let _ = b2.read_reply(id, &mut aside2);
    }
    c.on_frame(&mut ui, &[Event { id: ids::files_btn(1, 4), kind: kdx_ui::EventKind::Clicked }]);
    assert!(ui.windows().window(ids::upload_win(1)).is_some(), "Upload opened no dialog");
    if let Some(w) = ui.windows_mut().window_mut(ids::upload_win(1)) {
        if let Some(f) = kdx_ui::widgets::widget_mut::<kdx_ui::widgets::TextField>(w.content_mut(), ids::upload_local(1)) {
            f.set_value(src.display().to_string());
        }
    }
    c.on_frame(&mut ui, &[Event { id: ids::upload_btn(1), kind: kdx_ui::EventKind::Clicked }]);
    assert!(ui.windows().window(ids::upload_win(1)).is_none(), "the dialog stayed open: {:?}", {
        ui.windows().window(ids::upload_win(1)).and_then(|w| find(&w.content, ids::upload_msg(1))).and_then(|l| l.as_any().downcast_ref::<kdx_ui::widgets::Label>()).map(|l| l.text().to_string())
    });
    // Refresh the listing until the folder shows, with its three entries.
    let mut listed = false;
    for _ in 0..40 {
        c.on_frame(&mut ui, &[Event { id: ids::files_btn(1, 1), kind: kdx_ui::EventKind::Clicked }]);
        pump_until(&mut c, &mut ui, "a listing", |c, _| c.server(1).is_some_and(|s| s.listing_note.is_none()));
        std::thread::sleep(Duration::from_millis(250));
        c.on_frame(&mut ui, &[]);
        if c.server(1).is_some_and(|s| s.listing.iter().any(|it| it.name == UP && it.is_folder())) {
            listed = true;
            break;
        }
    }
    assert!(listed, "the uploaded folder never appeared: {:?}", c.server(1).map(|s| s.listing.iter().map(|it| it.name.clone()).collect::<Vec<_>>()));
    log.push_str(&format!("uploaded the folder {UP}; it is listed\n"));

    // Select its row and press Download.
    let row = c.server(1).unwrap().listing.iter().position(|it| it.name == UP).unwrap();
    let list_row = {
        // The browser draws an `[ up ]` row above the listing when it is not
        // at the root; at the root the rows and the listing line up.
        let at_root = c.server(1).unwrap().path.is_empty();
        if at_root { row } else { row + 1 }
    };
    if let Some(w) = ui.windows_mut().window_mut(ids::files_win(1)) {
        if let Some(lv) = kdx_ui::widgets::widget_mut::<ListView>(w.content_mut(), ids::files_list(1)) {
            lv.set_selected(Some(list_row));
        }
    }
    let target_dir = kdx_gui::transfer::downloads_dir().join(UP);
    let _ = std::fs::remove_dir_all(&target_dir);
    c.on_frame(&mut ui, &[Event { id: ids::files_btn(1, 3), kind: kdx_ui::EventKind::Clicked }]);
    assert!(
        pump_until(&mut c, &mut ui, "the folder download", |_, _| std::fs::read(target_dir.join("sub").join("c.txt")).map(|d| d == b"gamma in a subfolder\r").unwrap_or(false)
            && std::fs::read(target_dir.join("a.txt")).map(|d| d == b"alpha\r").unwrap_or(false)
            && std::fs::read(target_dir.join("b.txt")).map(|d| d == b"beta, a longer one\r").unwrap_or(false)),
        "the folder did not come back under {}",
        target_dir.display()
    );
    log.push_str(&format!("downloaded the folder to {}: three files, equal\n", target_dir.display()));

    // --- 4c'. Get Info on the probe file, through the info window ----------
    //
    // §9.3: a 206, answered with the name, the friendly type and the code,
    // the dates and the size, into the same window a KDX 410 fills.
    {
        let mut ev = Vec::new();
        kdx_gui::info::open(
            &mut ui,
            kdx_gui::info::Subject::File { server: 1, path: vec![PROBE.to_string()] },
            "asking…",
            &mut ev,
        );
        c.on_frame(&mut ui, &ev);
    }
    // The command the menu would have sent, straight to the link.
    assert!(c.send_command(1, kdx_gui::session::NetCmd::FileInfo { path: vec![PROBE.to_string()] }), "not connected");
    assert!(
        pump_until(&mut c, &mut ui, "the info", |_, ui| {
            ui.windows()
                .window(ids::INFO_WIN)
                .and_then(|w| find(&w.content, ids::INFO_WIN + 0x01))
                .and_then(|w| w.as_any().downcast_ref::<ListView>())
                .is_some_and(|lv| lv.rows().iter().any(|r| r.iter().any(|cell| cell.as_str().contains("Text File"))))
        }),
        "the info window never filled in"
    );
    let info_rows: Vec<String> = ui
        .windows()
        .window(ids::INFO_WIN)
        .and_then(|w| find(&w.content, ids::INFO_WIN + 0x01))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| lv.rows().iter().map(|r| r.iter().map(|c| c.as_str().to_string()).collect::<Vec<_>>().join(": ")).collect())
        .unwrap_or_default();
    log.push_str(&format!("info on {PROBE}: {info_rows:?}\n"));
    assert!(info_rows.iter().any(|r| r.contains("79")), "no size in {info_rows:?}");

    // --- 4c'. Get Info on a person: a 303 (§5.3) into the same window ------
    let someone = c.server(1).and_then(|s| s.users.first().map(|u| u.user_id)).expect("a user in the list");
    {
        let mut ev = Vec::new();
        kdx_gui::info::open(&mut ui, kdx_gui::info::Subject::User { server: 1, user_id: someone }, "asking…", &mut ev);
        c.on_frame(&mut ui, &ev);
    }
    assert!(c.send_command(1, kdx_gui::session::NetCmd::UserInfo { user_id: someone }), "not connected");
    assert!(
        pump_until(&mut c, &mut ui, "the user info", |_, ui| {
            ui.windows()
                .window(ids::INFO_WIN)
                .and_then(|w| find(&w.content, ids::INFO_WIN + 0x01))
                .and_then(|w| w.as_any().downcast_ref::<ListView>())
                .is_some_and(|lv| lv.rows().iter().any(|r| r.iter().any(|cell| cell.as_str().contains("Nickname"))))
        }),
        "the info window never filled in for user {someone}"
    );
    let who_rows: Vec<String> = ui
        .windows()
        .window(ids::INFO_WIN)
        .and_then(|w| find(&w.content, ids::INFO_WIN + 0x01))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| lv.rows().iter().map(|r| r.iter().map(|c| c.as_str().to_string()).collect::<Vec<_>>().join(": ")).collect())
        .unwrap_or_default();
    log.push_str(&format!("info on user {someone}: {who_rows:?}\n"));
    assert!(who_rows.len() > 2, "the 303's text is missing: {who_rows:?}");

    // --- 4d. the file operations, through their forms ----------------------
    //
    // §9.3: New Folder (205), Rename (207 with a 211), Delete (204), each
    // followed by the re-listing the worker asks for, which is how the
    // browser learns a write went through.
    const OP: &str = "kdx op folder";
    const OP2: &str = "kdx op renamed";
    let listed = |c: &Client, name: &str| c.server(1).is_some_and(|s| s.listing.iter().any(|it| it.name == name));
    {
        let mut ev = Vec::new();
        kdx_gui::fileops::open_name(&mut ui, 1, &[], None, &mut ev);
        c.on_frame(&mut ui, &ev);
    }
    if let Some(w) = ui.windows_mut().window_mut(ids::FILE_NAME_WIN) {
        if let Some(f) = kdx_ui::widgets::widget_mut::<kdx_ui::widgets::TextField>(w.content_mut(), ids::FILE_NAME_WIN + 0x02) {
            f.set_value(OP);
        }
    }
    c.on_frame(&mut ui, &[Event { id: ids::FILE_NAME_WIN + 0x03, kind: kdx_ui::EventKind::Clicked }]);
    assert!(pump_until(&mut c, &mut ui, "the new folder", |c, _| listed(c, OP)), "New Folder made nothing: {:?}", c.server(1).map(|s| s.listing.iter().map(|it| it.name.clone()).collect::<Vec<_>>()));
    log.push_str(&format!("made the folder {OP}\n"));

    {
        let mut ev = Vec::new();
        kdx_gui::fileops::open_name(&mut ui, 1, &[], Some(OP), &mut ev);
        c.on_frame(&mut ui, &ev);
    }
    if let Some(w) = ui.windows_mut().window_mut(ids::FILE_NAME_WIN) {
        if let Some(f) = kdx_ui::widgets::widget_mut::<kdx_ui::widgets::TextField>(w.content_mut(), ids::FILE_NAME_WIN + 0x02) {
            f.set_value(OP2);
        }
    }
    c.on_frame(&mut ui, &[Event { id: ids::FILE_NAME_WIN + 0x03, kind: kdx_ui::EventKind::Clicked }]);
    assert!(pump_until(&mut c, &mut ui, "the rename", |c, _| listed(c, OP2) && !listed(c, OP)), "Rename changed nothing");
    log.push_str(&format!("renamed it to {OP2}\n"));

    {
        let mut ev = Vec::new();
        kdx_gui::fileops::open_delete(&mut ui, 1, &[], OP2, true, &mut ev);
        c.on_frame(&mut ui, &ev);
    }
    c.on_frame(&mut ui, &[Event { id: ids::FILE_DELETE_WIN + 0x03, kind: kdx_ui::EventKind::Clicked }]);
    assert!(pump_until(&mut c, &mut ui, "the delete", |c, _| !listed(c, OP2)), "Delete removed nothing");
    log.push_str("deleted it\n");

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
