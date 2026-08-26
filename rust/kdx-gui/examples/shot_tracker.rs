//! The server browser, photographed against the vendor's own tracker bytes.
//! `captures/rust23/`.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_tracker
//! ```
//!
//! Headless: no window, no event loop, no display server. A listener answers
//! 700 and 702 with `captures/tracker/trk-701-populated.bin` and
//! `trk-703-oneserver.bin` — two of the handful of files in `captures/`
//! committed on purpose, off a real `KDXTrackerServ` — and the client is driven
//! at it through the connect box with real clicks.
//!
//! So the picture is of the client reading a real tracker's answer, not of a
//! window filled in by hand. It skips, saying so, when the captures are not in
//! the checkout.

use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_net::accept::{accept, Credentials, Opener, Role};
use kdx_net::tracker::op as trop;
use kdx_proto::frame;
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, CheckBox, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::TRACKER_WIN;
const T_GROUPS: WidgetId = WIN + 0x01;
const T_SERVERS: WidgetId = WIN + 0x02;
const C_ADDRESS: WidgetId = ids::CONNECT_WIN + 0x11;
const C_TRACKER: WidgetId = ids::CONNECT_WIN + 0x21;
const C_CONNECT: WidgetId = ids::CONNECT_WIN + 0x32;

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust23")
        .join(format!("{name}.png"))
}

fn capture(rel: &str) -> Option<Vec<u8>> {
    std::fs::read(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../captures")
            .join(rel),
    )
    .ok()
}

fn serve(stream: TcpStream, groups: Vec<u8>, servers: Vec<u8>) {
    let lookup = |_: &Opener| Some(Credentials::guest());
    let Ok(a) = accept(stream, Role::Peer, &lookup, None) else {
        return;
    };
    let mut conn = a.conn;
    let _ = conn.set_read_timeout(Some(Duration::from_secs(20)));
    while let Ok((hdr, _)) = conn.read_frame() {
        let (reply, payload) = match hdr.msgtype {
            trop::GET_GROUP_LIST => (trop::GROUP_LIST, groups.clone()),
            trop::GET_SERVER_LIST => (trop::SERVER_LIST, servers.clone()),
            _ => continue,
        };
        // The request's own reference, echoed — §7.9a's correlation.
        let wire = frame::encode(conn.key(), reply, &payload, hdr.field0, 1);
        if conn.write_all(&wire).is_err() {
            return;
        }
    }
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

fn rows(ui: &Ui, list: WidgetId) -> usize {
    ui.windows()
        .window(WIN)
        .and_then(|w| find(&w.content, list))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| lv.rows().len())
        .unwrap_or(0)
}

fn pump(c: &mut Client, ui: &mut Ui, secs: u64, done: impl Fn(&Ui) -> bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        c.on_frame(ui, &[]);
        if done(ui) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    let (Some(groups), Some(servers)) = (
        capture("tracker/trk-701-populated.bin"),
        capture("tracker/trk-703-oneserver.bin"),
    ) else {
        println!("SKIP: the tracker captures are not in this checkout");
        return;
    };
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());
    let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-tracker");
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch).unwrap();
    kdx_gui::store::set_root(Some(scratch));

    let sock = TcpListener::bind(("127.0.0.1", 0)).expect("bind");
    let port = sock.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in sock.incoming().flatten() {
            let (g, s) = (groups.clone(), servers.clone());
            std::thread::spawn(move || serve(stream, g, s));
        }
    });

    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    let mut c = Client::new_headless(&mut ui, Args::default());

    // The connect box, with the Tracker checkbox ticked — the picture of the
    // control that stood here as a label reading "a later slice" for six
    // slices.
    {
        let w = ui.windows_mut().window_mut(ids::CONNECT_WIN).expect("connect");
        widget_mut::<TextField>(w.content_mut(), C_ADDRESS)
            .expect("address")
            .set_value(format!("127.0.0.1:{port}"));
        widget_mut::<CheckBox>(w.content_mut(), C_TRACKER)
            .expect("the tracker box")
            .set_checked(true);
    }
    c.on_frame(&mut ui, &[]);
    ui.render_sheet(Some(&out("gui-tracker-connect")));

    click(&mut c, &mut ui, ids::CONNECT_WIN, C_CONNECT);
    pump(&mut c, &mut ui, 15, |ui| rows(ui, T_GROUPS) == 8);

    // General is the one group with a server in it, and clicking it asks.
    let r = rect_of(&ui, WIN, T_GROUPS);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + 4 * h + h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    pump(&mut c, &mut ui, 15, |ui| rows(ui, T_SERVERS) > 0);
    ui.render_sheet(Some(&out("gui-tracker")));

    println!(
        "groups {}, servers {}",
        rows(&ui, T_GROUPS),
        rows(&ui, T_SERVERS)
    );
    for n in ["gui-tracker-connect", "gui-tracker"] {
        if out(n).exists() {
            println!("wrote {}", out(n).display());
        }
    }
}
