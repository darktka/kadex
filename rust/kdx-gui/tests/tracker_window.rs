//! The server browser, driven against **the vendor's own tracker bytes**
//! (§7.9a).
//!
//! `captures/tracker/trk-701-populated.bin` and `trk-703-oneserver.bin` are two
//! of the handful of files in `captures/` committed on purpose — they came off
//! a real `KDXTrackerServ` with a real server registered in it, and they are
//! what `kdx_net::tracker`'s own parser tests are pinned to. This stands a
//! listener up that answers 700 with the first and 702 with the second, and
//! drives the client at it through the connect box.
//!
//! So what is under test is the whole road: the Tracker checkbox, the worker
//! thread, the frame-reference correlation, both parsers, and the two lists on
//! screen — against bytes nobody in this repository wrote.
//!
//! # The fake tracker is a real responder
//!
//! It answers the §8.1 handshake with `kdx_net::accept` on the **guest key**,
//! which is what §7.9a says a tracker link is keyed with ("the manual's
//! instruction to leave login and password empty is literal"), and then speaks
//! ordinary §3 frames. Nothing about it is stubbed except the two payloads, and
//! those are the vendor's.
//!
//! It also **echoes the request's frame reference**, because that is the thing
//! §7.9a marks `CONFIRMED` and the Python does not do: "the vendor client
//! numbered its requests `0c75bd81/82/83` and each 701/703 came back carrying
//! the number of the request that asked for it". A tracker that answered with
//! its own reference would make `read_groups` wait for ever, so this test would
//! fail — which is the point of writing it this way round.

use std::io::Read;
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_net::accept::{accept, Credentials, Opener, Role};
use kdx_net::tracker::op as trop;
use kdx_proto::frame;
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, CheckBox, Label, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::TRACKER_WIN;
const T_GROUPS: WidgetId = WIN + 0x01;
const T_SERVERS: WidgetId = WIN + 0x02;
const T_STATUS: WidgetId = WIN + 0x03;
const T_CLOSE: WidgetId = WIN + 0x06;

const C_ADDRESS: WidgetId = ids::CONNECT_WIN + 0x11;
const C_TRACKER: WidgetId = ids::CONNECT_WIN + 0x21;
const C_CONNECT: WidgetId = ids::CONNECT_WIN + 0x32;

fn capture(rel: &str) -> Option<Vec<u8>> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures").join(rel);
    std::fs::read(p).ok()
}

fn home(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d.clone()));
    d
}

/// A tracker that answers with the captured payloads.
struct FakeTracker {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl FakeTracker {
    fn start(groups: Vec<u8>, servers: Vec<u8>) -> FakeTracker {
        let sock = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
        let port = sock.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            for stream in sock.incoming() {
                if flag.load(Ordering::Relaxed) {
                    return;
                }
                let Ok(stream) = stream else { continue };
                let (g, s) = (groups.clone(), servers.clone());
                std::thread::spawn(move || serve(stream, g, s));
            }
        });
        FakeTracker { port, stop }
    }
}

impl Drop for FakeTracker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve(stream: TcpStream, groups: Vec<u8>, servers: Vec<u8>) {
    // §7.9a: the guest key, and the peer's challenge version — the same shape
    // §8.1 uses for DCC, which is why `Role::Peer` is right here.
    let lookup = |_: &Opener| Some(Credentials::guest());
    let Ok(accepted) = accept(stream, Role::Peer, &lookup, None) else {
        return;
    };
    let mut conn = accepted.conn;
    let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
    loop {
        let Ok((hdr, _)) = conn.read_frame() else {
            return;
        };
        let payload = match hdr.msgtype {
            trop::GET_GROUP_LIST => groups.clone(),
            trop::GET_SERVER_LIST => servers.clone(),
            _ => continue,
        };
        let reply = match hdr.msgtype {
            trop::GET_GROUP_LIST => trop::GROUP_LIST,
            _ => trop::SERVER_LIST,
        };
        // **The request's reference, echoed, with the counter at 1** — §3's
        // reply rule (§8.1), and §7.9a's correlation. `send_message` cannot do
        // it: it always draws its own reference with counter 0.
        let wire = frame::encode(conn.key(), reply, &payload, hdr.field0, 1);
        if conn.write_all(&wire).is_err() {
            return;
        }
    }
}

fn ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = rect_of(ui, win, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn click_row(c: &mut Client, ui: &mut Ui, list: WidgetId, row: usize) {
    let r = rect_of(ui, WIN, list);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn rows(ui: &Ui, list: WidgetId) -> Vec<Vec<String>> {
    let Some(w) = ui.windows().window(WIN) else {
        return Vec::new();
    };
    find(&w.content, list)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r.iter().map(|c| c.as_str().to_string()).collect())
                .collect()
        })
        .unwrap_or_default()
}

fn status(ui: &Ui) -> String {
    let Some(w) = ui.windows().window(WIN) else {
        return String::new();
    };
    find(&w.content, T_STATUS)
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

fn pump(c: &mut Client, ui: &mut Ui, secs: u64, done: impl Fn(&Ui) -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        c.on_frame(ui, &[]);
        if done(ui) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Open the browser the way a person does: tick Tracker, type the address,
/// press Connect.
fn browse(name: &str, port: u16) -> (Ui, Client) {
    home(name);
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    // The connect box is already open — the client opens it on the first frame.
    {
        let w = ui.windows_mut().window_mut(ids::CONNECT_WIN).expect("connect");
        widget_mut::<TextField>(w.content_mut(), C_ADDRESS)
            .expect("the address field")
            .set_value(format!("127.0.0.1:{port}"));
        widget_mut::<CheckBox>(w.content_mut(), C_TRACKER)
            .expect("the tracker box")
            .set_checked(true);
    }
    click(&mut c, &mut ui, ids::CONNECT_WIN, C_CONNECT);
    (ui, c)
}

// =============================================================================

/// The whole road: a real handshake, the vendor's 701, the vendor's 703.
#[test]
fn a_tracker_is_browsed_from_the_connect_box() {
    let (Some(groups), Some(servers)) = (
        capture("tracker/trk-701-populated.bin"),
        capture("tracker/trk-703-oneserver.bin"),
    ) else {
        println!("SKIP: the tracker captures are not in this checkout");
        return;
    };
    let tracker = FakeTracker::start(groups, servers);
    let (mut ui, mut c) = browse("tracker-browse", tracker.port);

    assert!(
        ui.windows().window(WIN).is_some(),
        "ticking Tracker should open the browser and not dial a server"
    );
    // The eight groups a stock tracker ships, in order, with General's one
    // server counted — which is the `u16be` a whole differential settled.
    assert!(
        pump(&mut c, &mut ui, 15, |ui| rows(ui, T_GROUPS).len() == 8),
        "the groups never arrived; status is {:?}",
        status(&ui)
    );
    let g = rows(&ui, T_GROUPS);
    assert_eq!(
        g.iter().map(|r| r[0].as_str()).collect::<Vec<_>>(),
        [
            "Business",
            "Chat",
            "Education",
            "Games",
            "General",
            "Macintosh",
            "Trackers",
            "Windows"
        ]
    );
    assert_eq!(
        g.iter().map(|r| r[1].as_str()).collect::<Vec<_>>(),
        ["0", "0", "0", "0", "1", "0", "0", "0"],
        "only General holds a server, and the count is a u16be"
    );

    // Clicking General asks for its servers, and the answer is the vendor's
    // 703: one server, with its address and its stale user count.
    click_row(&mut c, &mut ui, T_GROUPS, 4);
    assert!(
        pump(&mut c, &mut ui, 15, |ui| !rows(ui, T_SERVERS).is_empty()),
        "the servers never arrived; status is {:?}",
        status(&ui)
    );
    let s = rows(&ui, T_SERVERS);
    assert_eq!(s.len(), 1);
    assert_eq!(s[0][0], "Recovery Test Server");
    assert_eq!(s[0][1], "127.0.0.1:10700");
    assert_eq!(s[0][2], "0");
    // The stamp reads 2026 under the 1900 epoch, which is the reading
    // `TrackerServer::timestamp` argues for and the reason the column is headed
    // "Online since" rather than being called a fact.
    assert!(s[0][3].starts_with("2026-08-17"), "the date read {:?}", s[0][3]);
    assert!(status(&ui).contains("General"), "status was {:?}", status(&ui));
}

/// A **Hotline** tracker in the same browser (`docs/hotline-protocol.md` §11):
/// `hotline://` with the Tracker box ticked, one group for the whole
/// listing, and the servers in it read across two batches. Picking one
/// fills the connect box with a `hotline://` address, so Connect dials
/// the right protocol.
#[test]
fn a_hotline_tracker_is_browsed_as_one_group() {
    use hotline_proto::tracker::{encode_batch_header, BatchHeader, TrackerEntry, CLIENT_HELLO};
    use std::io::Write;

    let listener = TcpListener::bind("127.0.0.1:0").expect("a listener");
    let port = listener.local_addr().unwrap().port();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    // Serves the same listing to every asker until told to stop.
    std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        while !stopped.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let mut hello = [0u8; 6];
                    if s.read_exact(&mut hello).is_err() || hello != CLIENT_HELLO {
                        continue;
                    }
                    let _ = s.write_all(b"HTRK\x00\x01");
                    let a = TrackerEntry {
                        address: std::net::Ipv4Addr::new(127, 0, 0, 1),
                        port: 5500,
                        users: 3,
                        tls_port: 0,
                        name: b"Board One".to_vec(),
                        description: b"the first".to_vec(),
                    };
                    let b = TrackerEntry { port: 5600, users: 0, name: b"Board Two".to_vec(), description: Vec::new(), ..a.clone() };
                    // Two servers as two batches of one: §11.1's batching.
                    let _ = s.write_all(&encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 2, batch_size: 1 }));
                    let _ = s.write_all(&a.encode());
                    let _ = s.write_all(&encode_batch_header(&BatchHeader { message_type: 1, data_size: 0, server_count: 2, batch_size: 1 }));
                    let _ = s.write_all(&b.encode());
                }
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
    });

    home("tracker-hotline");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    {
        let w = ui.windows_mut().window_mut(ids::CONNECT_WIN).expect("connect");
        widget_mut::<TextField>(w.content_mut(), C_ADDRESS)
            .expect("the address field")
            .set_value(format!("hotline://127.0.0.1:{port}"));
        widget_mut::<CheckBox>(w.content_mut(), C_TRACKER)
            .expect("the tracker box")
            .set_checked(true);
    }
    click(&mut c, &mut ui, ids::CONNECT_WIN, C_CONNECT);
    assert!(ui.windows().window(WIN).is_some(), "the browser did not open");

    assert!(
        pump(&mut c, &mut ui, 15, |ui| rows(ui, T_GROUPS).len() == 1),
        "the group never arrived; status is {:?}",
        status(&ui)
    );
    let g = rows(&ui, T_GROUPS);
    assert_eq!(g[0][0], kdx_gui::trackers::HOTLINE_GROUP);
    assert_eq!(g[0][1], "2", "the whole listing's count");

    click_row(&mut c, &mut ui, T_GROUPS, 0);
    assert!(
        pump(&mut c, &mut ui, 15, |ui| rows(ui, T_SERVERS).len() == 2),
        "the servers never arrived; status is {:?}",
        status(&ui)
    );
    let s = rows(&ui, T_SERVERS);
    assert_eq!(s[0][0], "Board One");
    assert_eq!(s[0][1], "127.0.0.1:5500");
    assert_eq!(s[0][2], "3");
    assert_eq!(s[0][3], "", "a Hotline listing carries no time");
    assert_eq!(s[1][0], "Board Two");
    assert_eq!(s[1][1], "127.0.0.1:5600");

    // Picking Board Two fills the connect box with a hotline:// address.
    let r = rect_of(&ui, WIN, T_SERVERS);
    let row_h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + row_h + 1 + row_h + row_h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    let address = {
        let w = ui.windows().window(ids::CONNECT_WIN).expect("the connect box");
        find(&w.content, C_ADDRESS)
            .and_then(|f| f.as_any().downcast_ref::<TextField>())
            .map(|f| f.value().to_string())
            .unwrap_or_default()
    };
    assert_eq!(address, "hotline://127.0.0.1:5600", "the scheme travels with the address");
    stop.store(true, Ordering::Relaxed);
}

/// Double-clicking a server hands it to the connect box rather than dialling.
#[test]
fn a_server_is_connected_through_the_connect_box() {
    let (Some(groups), Some(servers)) = (
        capture("tracker/trk-701-populated.bin"),
        capture("tracker/trk-703-oneserver.bin"),
    ) else {
        println!("SKIP: the tracker captures are not in this checkout");
        return;
    };
    let tracker = FakeTracker::start(groups, servers);
    let (mut ui, mut c) = browse("tracker-connect", tracker.port);
    assert!(pump(&mut c, &mut ui, 15, |ui| rows(ui, T_GROUPS).len() == 8));
    click_row(&mut c, &mut ui, T_GROUPS, 4);
    assert!(pump(&mut c, &mut ui, 15, |ui| !rows(ui, T_SERVERS).is_empty()));

    // Double-click the one server.
    for _ in 0..2 {
        click_row(&mut c, &mut ui, T_SERVERS, 0);
    }
    // The connect box is back, holding the address — and **no session has been
    // started**: a tracker lists servers that want an account, so the login
    // boxes belong in front of somebody first.
    let addr = {
        let w = ui.windows().window(ids::CONNECT_WIN).expect("the connect box");
        find(&w.content, C_ADDRESS)
            .and_then(|w| w.as_any().downcast_ref::<TextField>())
            .map(|f| f.value().to_string())
            .unwrap_or_default()
    };
    assert_eq!(addr, "127.0.0.1:10700");
    // And the tracker box is clear again, or pressing Connect would reopen the
    // browser on a server.
    let ticked = {
        let w = ui.windows().window(ids::CONNECT_WIN).expect("the connect box");
        find(&w.content, C_TRACKER)
            .and_then(|w| w.as_any().downcast_ref::<CheckBox>())
            .map(|b| b.is_checked())
            .unwrap_or(true)
    };
    assert!(!ticked, "the Tracker box is still ticked for a server row");
}

/// A tracker that is not there says so, and does not leave the window empty
/// and silent.
#[test]
fn a_tracker_that_refuses_the_connection_is_reported() {
    home("tracker-dead");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    {
        let w = ui.windows_mut().window_mut(ids::CONNECT_WIN).expect("connect");
        // Port 1: nothing listens, and the refusal is immediate.
        widget_mut::<TextField>(w.content_mut(), C_ADDRESS)
            .expect("address")
            .set_value("127.0.0.1:1");
        widget_mut::<CheckBox>(w.content_mut(), C_TRACKER)
            .expect("tracker box")
            .set_checked(true);
    }
    click(&mut c, &mut ui, ids::CONNECT_WIN, C_CONNECT);
    assert!(
        pump(&mut c, &mut ui, 15, |ui| status(ui).contains("127.0.0.1:1")),
        "the window said {:?}",
        status(&ui)
    );
    assert!(rows(&ui, T_GROUPS).is_empty());
}

/// A tracker that answers the handshake and then says nothing leaves the window
/// waiting rather than pretending.
#[test]
fn a_silent_tracker_leaves_the_window_asking() {
    // No payloads: every request is read and never answered.
    let sock = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = sock.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in sock.incoming() {
            let Ok(mut stream) = stream else { continue };
            std::thread::spawn(move || {
                let lookup = |_: &Opener| Some(Credentials::guest());
                if let Ok(a) = accept(
                    stream.try_clone().expect("clone"),
                    Role::Peer,
                    &lookup,
                    None,
                ) {
                    // Hold it open and read into the void.
                    let mut conn = a.conn;
                    let _ = conn.set_read_timeout(Some(Duration::from_secs(30)));
                    let mut sink = [0u8; 64];
                    while stream.read(&mut sink).is_ok() {}
                }
            });
        }
    });
    let (mut ui, mut c) = browse("tracker-silent", port);
    // Two seconds is long enough for a reply that was coming.
    let until = Instant::now() + Duration::from_secs(2);
    while Instant::now() < until {
        c.on_frame(&mut ui, &[]);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(rows(&ui, T_GROUPS).is_empty(), "rows appeared from nothing");
    let said = status(&ui);
    assert!(
        said.contains("connected") || said.contains("asking"),
        "the window should still be waiting, and said {said:?}"
    );

    // And closing it is not blocked by the outstanding question.
    click(&mut c, &mut ui, WIN, T_CLOSE);
    assert!(ui.windows().window(WIN).is_none(), "Close left it open");
}
