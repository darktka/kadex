//! The UPnP Journal, driven through the real input path against a stub router.
//!
//! `kdx-net/tests/upnp.rs` proves the protocol half — the SOAP body, the 718,
//! the removal. This proves the client half, which is a different set of
//! claims and every one of them is about what a person sees:
//!
//! * Opening Voice Controls asks the router for **the port it actually bound**,
//!   which is not always the one it wanted.
//! * The journal window shows the search, line by line, and follows the tail.
//! * `Remove` gives the rule back, and the window says so.
//! * **The setting is a switch, not a preference for next time**: turning it
//!   off gives back the rule that is already held.
//! * A client that has quit has no rule left on the router. The original leaves
//!   its mappings behind for ever; this is the test that says this one does not.
//!
//! # There is no router on this machine and there must not need to be
//!
//! A stub gateway on loopback answers SSDP and then HTTP, and the client is
//! pointed at it with `Client::set_upnp_search`. Nothing leaves this machine —
//! see `upnp::Search`, whose whole reason for having a third state is that a
//! test suite must not multicast onto somebody's network.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::upnp::Search;
use kdx_gui::{ids, upnpwin, Args};
use kdx_ui::app::{Next, Ui};
use kdx_ui::widgets::{find, CheckBox, Label, MouseButton};
use kdx_ui::{Event, Point, Rect, WidgetId};

const VWIN: WidgetId = ids::VOICE_WIN;
const V_UPNP: WidgetId = VWIN + 0x15;
const V_JOURNAL: WidgetId = VWIN + 0x16;
const V_STATE: WidgetId = VWIN + 0x01;
const V_CLOSE: WidgetId = VWIN + 0x08;

const UWIN: WidgetId = ids::UPNP_WIN;
const U_AGAIN: WidgetId = UWIN + 0x03;
const U_REMOVE: WidgetId = UWIN + 0x04;

// =============================================================================
// A router that is not there
// =============================================================================

const DESC: &str = r#"<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0"><device><serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL>
</service></serviceList></device></root>"#;

struct Gateway {
    ssdp: SocketAddr,
    /// Every SOAP action the router was asked for, in order.
    asked: Receiver<String>,
    /// How many `AddPortMapping`s it has agreed to, so a test can watch for
    /// the second one without racing the first.
    added: Arc<AtomicUsize>,
}

impl Gateway {
    fn start() -> Gateway {
        let http = TcpListener::bind(("127.0.0.1", 0)).expect("bind http");
        let http_port = http.local_addr().unwrap().port();
        let ssdp = UdpSocket::bind(("127.0.0.1", 0)).expect("bind ssdp");
        let ssdp_addr = ssdp.local_addr().unwrap();
        let (tx, asked) = channel();
        let added = Arc::new(AtomicUsize::new(0));

        std::thread::spawn(move || {
            let mut buf = [0u8; 2048];
            while let Ok((n, who)) = ssdp.recv_from(&mut buf) {
                if !String::from_utf8_lossy(&buf[..n]).starts_with("M-SEARCH") {
                    continue;
                }
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:{http_port}/desc.xml\r\n\r\n"
                );
                let _ = ssdp.send_to(reply.as_bytes(), who);
            }
        });

        let counter = Arc::clone(&added);
        std::thread::spawn(move || {
            for stream in http.incoming().flatten() {
                let (tx, counter) = (tx.clone(), Arc::clone(&counter));
                std::thread::spawn(move || serve(stream, tx, counter));
            }
        });

        Gateway {
            ssdp: ssdp_addr,
            asked,
            added,
        }
    }

    /// Every action asked for so far, drained.
    fn actions(&self) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(a) = self.asked.try_recv() {
            out.push(a);
        }
        out
    }
}

fn serve(mut sock: std::net::TcpStream, tx: Sender<String>, added: Arc<AtomicUsize>) {
    let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let Ok(n) = sock.read(&mut buf) else { return };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&raw);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let want: usize = kdx_net::upnp::header(head, "Content-Length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        if body.len() >= want {
            break;
        }
    }
    let text = String::from_utf8_lossy(&raw).into_owned();
    let head = text.split_once("\r\n\r\n").map(|(h, _)| h).unwrap_or(&text);

    let reply = if head.starts_with("GET") {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{DESC}",
            DESC.len()
        )
    } else {
        let action = kdx_net::upnp::header(head, "SOAPACTION")
            .unwrap_or_default()
            .trim_matches('"')
            .rsplit('#')
            .next()
            .unwrap_or("")
            .to_string();
        if action == "AddPortMapping" {
            added.fetch_add(1, Ordering::SeqCst);
        }
        let _ = tx.send(action.clone());
        let body = match action.as_str() {
            "GetExternalIPAddress" => "<?xml version=\"1.0\"?><s:Envelope><s:Body>\
                 <u:GetExternalIPAddressResponse><NewExternalIPAddress>203.0.113.7\
                 </NewExternalIPAddress></u:GetExternalIPAddressResponse></s:Body></s:Envelope>"
                .to_string(),
            _ => format!("<?xml version=\"1.0\"?><s:Envelope><s:Body><u:{action}Response/>\
                 </s:Body></s:Envelope>"),
        };
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    let _ = sock.write_all(reply.as_bytes());
}

// =============================================================================
// The client
// =============================================================================

fn home(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d.clone()));
    d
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

fn state_line(ui: &Ui) -> String {
    ui.windows()
        .window(VWIN)
        .and_then(|w| find(&w.content, V_STATE))
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

fn pump(c: &mut Client, ui: &mut Ui, secs: u64, done: impl Fn(&Client, &Ui) -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        c.on_frame(ui, &[]);
        if done(c, ui) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    false
}

/// A client with Voice Controls open and the router pointed at `gw`.
///
/// **The search is set before the window opens**, because opening it is what
/// asks: `open_voice` starts the listener and then hands the port it actually
/// got to the router, which is the sequence under test.
fn open_voice(ui: &mut Ui, gw: &Gateway, name: &str) -> Client {
    let _ = home(name);
    std::env::set_var("KDX_NO_AUDIO", "1");
    let mut c = Client::new_headless(ui, Args::default());
    c.set_upnp_search(Search::At(gw.ssdp));
    c.open_voice_for_test(ui);
    c
}

// =============================================================================

/// Opening Voice Controls asks the router, and the journal shows the whole
/// search.
#[test]
fn opening_voice_controls_asks_the_router_for_the_port_it_bound() {
    let gw = Gateway::start();
    // **Take 10600 first**, so the listener has to fall back to whatever the
    // kernel gives it. Without this the wanted port and the bound port are the
    // same number and the assertion below proves nothing — which is exactly
    // the shape of the bug it is here to catch.
    let squatter = TcpListener::bind(("0.0.0.0", kdx_net::voice::DCC_PORT));
    let mut ui = ui();
    let mut c = open_voice(&mut ui, &gw, "upnp-open");

    let port = c.voice_for_test().port().expect("the listener bound a port");
    if squatter.is_ok() {
        assert_ne!(
            port,
            kdx_net::voice::DCC_PORT,
            "10600 was taken, so the listener should be somewhere else"
        );
    }
    assert!(
        pump(&mut c, &mut ui, 15, |c, _| c.router_for_test().mapped_port().is_some()),
        "the router never answered: {:?}",
        c.router_for_test().lines()
    );
    // **The port that was bound, not the one that was wanted.** 10600 may be
    // taken by another copy of this client, and a rule for a port nothing is
    // on is worse than no rule.
    assert_eq!(c.router_for_test().mapped_port(), Some(port));

    let actions = gw.actions();
    assert!(actions.contains(&"AddPortMapping".to_string()), "{actions:?}");
    assert!(
        actions.contains(&"GetExternalIPAddress".to_string()),
        "the external address is what somebody gives a friend: {actions:?}"
    );

    // The state line says the port AND whether it can be reached, which is the
    // whole point of saying it at all.
    let state = state_line(&ui);
    assert!(state.contains(&format!("port {port}")), "{state}");
    assert!(state.contains("forwarded"), "{state}");

    // And the journal, opened from the button in Voice Controls — the vendor's
    // own route to it, and the only one.
    click(&mut c, &mut ui, VWIN, V_JOURNAL);
    assert!(upnpwin::is_open(&ui), "the journal did not open");
    let rows = upnpwin::rows(&ui);
    let log = rows.join("\n");
    assert!(log.contains("Sent discover packet."), "{log}");
    assert!(log.contains("Received good discover reply."), "{log}");
    assert!(log.contains("Received reply, all done."), "{log}");
    // Every line is stamped, so the intervals can be read.
    assert!(rows.iter().all(|r| r.len() > 8), "{rows:?}");
}

/// `Remove` gives the rule back and the window says so.
#[test]
fn remove_gives_the_rule_back() {
    let gw = Gateway::start();
    let mut ui = ui();
    let mut c = open_voice(&mut ui, &gw, "upnp-remove");
    assert!(pump(&mut c, &mut ui, 15, |c, _| c
        .router_for_test()
        .mapped_port()
        .is_some()));
    let _ = gw.actions();

    click(&mut c, &mut ui, VWIN, V_JOURNAL);
    click(&mut c, &mut ui, UWIN, U_REMOVE);
    assert_eq!(c.router_for_test().mapped_port(), None, "taken at the press");

    assert!(
        pump(&mut c, &mut ui, 15, |_, _| gw
            .actions()
            .contains(&"DeletePortMapping".to_string())),
        "the router was never asked to delete"
    );
    // The window follows: no rule, so nothing to remove.
    c.on_frame(&mut ui, &[]);
    let remove = ui
        .windows()
        .window(UWIN)
        .and_then(|w| find(&w.content, U_REMOVE))
        .map(|w| w.base().enabled)
        .unwrap_or(true);
    assert!(!remove, "Remove is still live with no mapping to remove");
}

/// **The setting is a switch.** Turning it off gives back the rule already
/// held; a version that only stopped asking would leave it there until the
/// next restart.
#[test]
fn turning_the_setting_off_gives_back_the_rule_already_held() {
    let gw = Gateway::start();
    let mut ui = ui();
    let mut c = open_voice(&mut ui, &gw, "upnp-off");
    assert!(pump(&mut c, &mut ui, 15, |c, _| c
        .router_for_test()
        .mapped_port()
        .is_some()));
    let _ = gw.actions();

    // Through the checkbox, with a real click.
    click(&mut c, &mut ui, VWIN, V_UPNP);
    let ticked = ui
        .windows()
        .window(VWIN)
        .and_then(|w| find(&w.content, V_UPNP))
        .and_then(|w| w.as_any().downcast_ref::<CheckBox>())
        .map(|cb| cb.is_checked())
        .unwrap_or(true);
    assert!(!ticked, "the box did not come off");
    assert_eq!(c.router_for_test().mapped_port(), None);
    assert!(
        pump(&mut c, &mut ui, 15, |_, _| gw.actions()
            .contains(&"DeletePortMapping".to_string())),
        "the rule was left on the router"
    );

    // And it is remembered, so it is off on the next run.
    assert!(!kdx_gui::store::Settings::load().upnp);

    // Nothing more is asked while it is off, however many times Try Again is
    // pressed — the button is dead, and the router hears nothing.
    let before = gw.added.load(Ordering::SeqCst);
    click(&mut c, &mut ui, VWIN, V_JOURNAL);
    click(&mut c, &mut ui, UWIN, U_AGAIN);
    pump(&mut c, &mut ui, 2, |_, _| false);
    assert_eq!(gw.added.load(Ordering::SeqCst), before, "it asked anyway");
}

/// **Quitting gives the rule back.** The original client leaves its mappings on
/// the router for ever; this is the test that says this one does not.
#[test]
fn quitting_takes_the_rule_off_the_router() {
    let gw = Gateway::start();
    let mut ui = ui();
    let mut c = open_voice(&mut ui, &gw, "upnp-quit");
    assert!(pump(&mut c, &mut ui, 15, |c, _| c
        .router_for_test()
        .mapped_port()
        .is_some()));
    let _ = gw.actions();

    c.quit_for_test();
    assert_eq!(c.on_frame(&mut ui, &[]), Next::Exit);
    // Synchronous, so by the time the tick that quits has returned the router
    // has already been told — there is no later tick to do it on.
    assert!(
        gw.actions().contains(&"DeletePortMapping".to_string()),
        "the rule outlived the client"
    );
    assert_eq!(c.router_for_test().mapped_port(), None);
}

/// Closing Voice Controls stops answering **and** stops advertising.
#[test]
fn closing_voice_controls_takes_the_rule_off_too() {
    let gw = Gateway::start();
    let mut ui = ui();
    let mut c = open_voice(&mut ui, &gw, "upnp-close");
    assert!(pump(&mut c, &mut ui, 15, |c, _| c
        .router_for_test()
        .mapped_port()
        .is_some()));
    let _ = gw.actions();

    click(&mut c, &mut ui, VWIN, V_CLOSE);
    assert!(!kdx_gui::voicewin::is_open(&ui));
    assert_eq!(c.voice_for_test().port(), None, "still listening");
    assert!(
        pump(&mut c, &mut ui, 15, |_, _| gw.actions()
            .contains(&"DeletePortMapping".to_string())),
        "a rule pointing at a closed socket was left behind"
    );
}

/// A client that is not allowed onto a network does not go onto one.
#[test]
fn a_headless_client_with_no_gateway_asks_nobody() {
    let gw = Gateway::start();
    let _ = home("upnp-nowhere");
    std::env::set_var("KDX_NO_AUDIO", "1");
    let mut ui = ui();
    // `new_headless` sets `Search::Nowhere`; this one does NOT undo it.
    let mut c = Client::new_headless(&mut ui, Args::default());
    c.open_voice_for_test(&mut ui);
    pump(&mut c, &mut ui, 2, |_, _| false);

    assert_eq!(c.router_for_test().mapped_port(), None);
    assert!(c.router_for_test().lines().is_empty(), "it searched anyway");
    assert!(gw.actions().is_empty());
    // And the state line says nothing about forwarding rather than claiming
    // the port is unreachable — see `voicewin::reach`.
    let state = state_line(&ui);
    assert!(!state.contains("forwarded"), "{state}");
}

/// A journal line longer than a row is wrapped, not elided.
#[test]
fn the_journal_wraps_rather_than_losing_the_end_of_a_line() {
    let gw = Gateway::start();
    let mut ui = ui();
    let mut c = open_voice(&mut ui, &gw, "upnp-wrap");
    assert!(pump(&mut c, &mut ui, 15, |c, _| c
        .router_for_test()
        .mapped_port()
        .is_some()));
    click(&mut c, &mut ui, VWIN, V_JOURNAL);

    let rows = upnpwin::rows(&ui);
    // The `Connecting to router at http://127.0.0.1:PORT/desc.xml...` line is
    // the long one, and the END of it is the part that identifies the device.
    assert!(
        rows.iter().any(|r| r.contains("desc.xml")),
        "the url's tail was lost: {rows:?}"
    );
    assert!(
        rows.iter().all(|r| r.chars().count() <= 84),
        "a row is over the wrap width: {rows:?}"
    );
    // `Try Again` while a mapping is held asks again rather than sitting dead:
    // the commonest reason to press it is that the rule stopped working.
    let again = ui
        .windows()
        .window(UWIN)
        .and_then(|w| find(&w.content, U_AGAIN))
        .map(|w| w.base().enabled)
        .unwrap_or(false);
    assert!(again, "Try Again is dead with a mapping held");
}
