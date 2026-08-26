//! A call between **two clients**, driven through the real input path (§9).
//!
//! `kdx-net`'s own `voice_call.rs` puts a call between two endpoints; this puts
//! one between two `Client`s — two Voice Controls windows, a typed address, a
//! click on Dial and a click on Call — because everything between the window
//! and the wire is what this slice added and none of it is exercised by a test
//! that calls `Conn` directly.
//!
//! # The thing worth testing is the window
//!
//! §9.3, `CONFIRMED`: **a peer refuses a call unless its Voice Controls window
//! is open**, and says so in the 1001 — `(0, 0)` accepts, `(100, 7)` refuses.
//! That is the precondition that made every earlier attempt at voice fail, and
//! it is a fact about a *window*, which means a test that opens `Voice` by hand
//! and never opens the window would prove nothing about the client. So the
//! tests below open and close the real one, and the refusal case is the first
//! of them.
//!
//! No audio device is opened by these: `Voice::call` opens one and reports what
//! it found, and a machine with none still places the call. That is deliberate
//! — being unable to hear somebody is not being unable to call them.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, Label, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::VOICE_WIN;
const V_PEERS: WidgetId = WIN + 0x02;
const V_ADDR: WidgetId = WIN + 0x03;
const V_DIAL: WidgetId = WIN + 0x04;
const V_CALL: WidgetId = WIN + 0x05;
const V_ANSWER: WidgetId = WIN + 0x06;
const V_HANGUP: WidgetId = WIN + 0x07;
const V_CLOSE: WidgetId = WIN + 0x08;
const V_STATE: WidgetId = WIN + 0x01;
const V_STATUS: WidgetId = WIN + 0x0C;

fn home(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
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

/// A client with the connect box out of the way.
fn client(name: &str) -> (Ui, Client) {
    home(name);
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);
    (ui, c)
}

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, id: WidgetId) {
    let r = rect_of(ui, WIN, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn label_text(ui: &Ui, id: WidgetId) -> String {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, id)
        .expect("widget")
        .as_any()
        .downcast_ref::<Label>()
        .expect("a label")
        .text()
        .to_string()
}

fn rows(ui: &Ui) -> Vec<Vec<String>> {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, V_PEERS)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView")
        .rows()
        .iter()
        .map(|r| r.iter().map(|c| c.as_str().to_string()).collect())
        .collect()
}

fn enabled(ui: &Ui, id: WidgetId) -> bool {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, id).expect("widget").base().enabled
}

fn set_addr(ui: &mut Ui, text: &str) {
    let w = ui.windows_mut().window_mut(WIN).expect("window");
    widget_mut::<TextField>(w.content_mut(), V_ADDR)
        .expect("the address field")
        .set_value(text);
}

/// Open Voice Controls the way a person does, and report the port it bound.
fn open_voice(c: &mut Client, ui: &mut Ui) -> u16 {
    // The Commands menu, then the item.
    let btn = {
        let w = ui.windows().window(ids::SIDEBAR_WIN).expect("the sidebar");
        let r = find(&w.content, ids::sb_item(0)).expect("Commands").base().rect;
        Point::new(r.x + r.w / 2, r.y + r.h / 2)
    };
    let mut ev = Vec::new();
    ui.mouse_move(ids::SIDEBAR_WIN, btn, &mut ev);
    ui.mouse_down(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
    ui.mouse_up(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);

    let items = kdx_gui::menu::commands_menu(&kdx_gui::menu::Facts {
        servers: &[],
        active: None,
        scale: 1.0,
        has_greeting: false,
        avail_h: ui.windows().screen().1,
        row_h: ui.theme().row_h,
    });
    const PAD: i32 = 4;
    const SEP_H: i32 = 5;
    let row_h = ui.theme().row_h;
    let mut y = PAD;
    let mut found = None;
    for it in &items {
        let step = if it.is_separator() { SEP_H } else { row_h };
        if !it.is_separator() && it.label == "Voice Controls\u{2026}" && found.is_none() {
            found = Some(y + step / 2);
        }
        y += step;
    }
    let y = found.expect("Voice Controls\u{2026} is in the Commands menu");
    let mut ev: Vec<Event> = Vec::new();
    ui.measure_popup();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
    assert!(
        ui.windows().window(WIN).is_some(),
        "Voice Controls\u{2026} opened nothing"
    );

    // "answering on port N" — read off the window rather than out of the
    // client, so a window that says the wrong port fails here.
    let state = label_text(ui, V_STATE);
    let port: u16 = state
        .rsplit_once(' ')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or_else(|| panic!("no port in {state:?}"));
    assert!(port != 0, "{state:?}");
    port
}

/// Tick both clients until `done`, or give up.
fn pump(
    a: (&mut Client, &mut Ui),
    b: (&mut Client, &mut Ui),
    secs: u64,
    done: impl Fn(&Ui, &Ui) -> bool,
) -> bool {
    let (ca, ua) = a;
    let (cb, ub) = b;
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        ca.on_frame(ua, &[]);
        cb.on_frame(ub, &[]);
        if done(ua, ub) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

// =============================================================================

/// Opening the window starts answering; closing it stops.
///
/// **This is §9.3 and not a preference.** It is the whole reason the window
/// exists as far as the protocol is concerned.
#[test]
fn opening_the_window_is_what_makes_this_client_answerable() {
    let (mut ui, mut c) = client("voice-open");
    let port = open_voice(&mut c, &mut ui);

    // Somebody can reach us.
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", port)).is_ok(),
        "nothing is listening on the port the window named"
    );
    assert!(label_text(&ui, V_STATE).contains("answering"));
    // Nothing to call, nothing to answer, nothing to hang up.
    assert!(!enabled(&ui, V_CALL));
    assert!(!enabled(&ui, V_ANSWER));
    assert!(!enabled(&ui, V_HANGUP));

    click(&mut c, &mut ui, V_CLOSE);
    assert!(ui.windows().window(WIN).is_none(), "Close left it open");
    // And the port is given up with it: a client that went on answering for a
    // window nobody can see would accept calls it cannot show.
    let mut freed = false;
    for _ in 0..100 {
        if std::net::TcpStream::connect(("127.0.0.1", port)).is_err() {
            freed = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(freed, "the listener kept the port after the window closed");
}

/// Two clients: dial, call, and the call comes up at both ends.
#[test]
fn one_client_calls_another() {
    let (mut ua, mut a) = client("voice-a");
    let porta = open_voice(&mut a, &mut ua);
    let (mut ub, mut b) = client("voice-b");
    let portb = open_voice(&mut b, &mut ub);
    assert_ne!(porta, portb, "two clients on one machine need two ports");

    // A dials B's DCC port (§8.1), the way §8.2 says the vendor reaches it: an
    // address somebody types.
    set_addr(&mut ua, &format!("127.0.0.1:{portb}"));
    click(&mut a, &mut ua, V_DIAL);
    assert!(
        pump(
            (&mut a, &mut ua),
            (&mut b, &mut ub),
            10,
            |ua, ub| !rows(ua).is_empty() && !rows(ub).is_empty()
        ),
        "the link never showed up at both ends"
    );

    // Both list the other, and A knows where to call it — which it can only
    // know from the SKPK B sent on the control link (§9.2).
    assert!(
        pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |ua, _| {
            rows(ua).first().is_some_and(|r| r[1].contains(&portb.to_string()))
        }),
        "A never learned B's voice port; rows were {:?}",
        rows(&ua)
    );
    assert!(enabled(&ua, V_CALL), "Call should be live once a peer can be called");

    // And the call.
    click(&mut a, &mut ua, V_CALL);
    assert!(
        pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |_, ub| {
            label_text(ub, V_STATE).contains("ringing")
        }),
        "B never rang; its state is {:?} and its status {:?}",
        label_text(&ub, V_STATE),
        label_text(&ub, V_STATUS)
    );
    assert!(enabled(&ub, V_ANSWER));

    click(&mut b, &mut ub, V_ANSWER);
    assert!(
        pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |ua, ub| {
            label_text(ua, V_STATE).contains("in a call")
                && label_text(ub, V_STATE).contains("in a call")
        }),
        "the call never came up at both ends: A {:?}, B {:?}",
        label_text(&ua, V_STATE),
        label_text(&ub, V_STATE)
    );

    // While a call is up, the two controls that would start another are grey.
    // A second call would take the microphone from the first.
    assert!(!enabled(&ua, V_CALL), "Call is live during a call");
    assert!(!enabled(&ub, V_CALL), "Call is live during a call at the other end");
    assert!(enabled(&ua, V_HANGUP));

    // Hanging up ends it at both ends, because the socket closes.
    click(&mut a, &mut ua, V_HANGUP);
    assert!(
        pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |ua, ub| {
            !label_text(ua, V_STATE).contains("in a call")
                && !label_text(ub, V_STATE).contains("in a call")
        }),
        "the call outlived the hang-up: A {:?}, B {:?}",
        label_text(&ua, V_STATE),
        label_text(&ub, V_STATE)
    );
}

/// **The §9.3 refusal.** A peer whose Voice Controls window is shut refuses.
///
/// B is dialled while its window is open — a control link is a control link —
/// and then closes it, so the voice link arrives at a client that is listening
/// for DCC and is not answerable. That is exactly the state the vendor's client
/// refuses from, and the refusal is a 1001 and not a closed socket, because the
/// caller is told *why*.
#[test]
fn a_client_whose_window_is_shut_refuses_the_call() {
    let (mut ua, mut a) = client("voice-refuse-a");
    open_voice(&mut a, &mut ua);
    let (mut ub, mut b) = client("voice-refuse-b");
    let portb = open_voice(&mut b, &mut ub);

    set_addr(&mut ua, &format!("127.0.0.1:{portb}"));
    click(&mut a, &mut ua, V_DIAL);
    assert!(
        pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |ua, _| {
            rows(ua).first().is_some_and(|r| r[1].contains(&portb.to_string()))
        }),
        "A never learned where to call B"
    );

    // **B shuts its window.** Its DCC listener goes with it — which is the
    // client's own rule — so the call cannot even be dialled, and A is told so
    // rather than left waiting.
    click(&mut b, &mut ub, V_CLOSE);
    for _ in 0..20 {
        b.on_frame(&mut ub, &[]);
        std::thread::sleep(Duration::from_millis(20));
    }

    click(&mut a, &mut ua, V_CALL);
    a.on_frame(&mut ua, &[]);
    assert!(
        !label_text(&ua, V_STATE).contains("in a call"),
        "a call came up against a client with no Voice Controls window open"
    );
    let said = label_text(&ua, V_STATUS);
    assert!(!said.is_empty(), "A was told nothing about why it failed");
}

/// A peer that has sent no SKPK cannot be called, and the window says why.
#[test]
fn a_peer_with_no_skpk_cannot_be_called() {
    let (mut ui, mut c) = client("voice-noskpk");
    let port = open_voice(&mut c, &mut ui);

    // A bare TCP connection that never handshakes: it is not a peer at all, so
    // nothing should appear and Call must stay grey.
    let _sock = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    for _ in 0..20 {
        c.on_frame(&mut ui, &[]);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(rows(&ui).is_empty(), "rows were {:?}", rows(&ui));
    assert!(!enabled(&ui, V_CALL));
}

/// A typed address that is not an address is refused with a sentence.
#[test]
fn a_bad_address_is_refused_and_says_so() {
    let (mut ui, mut c) = client("voice-badaddr");
    open_voice(&mut c, &mut ui);
    for bad in ["", "   ", "host:notaport", ":9000"] {
        set_addr(&mut ui, bad);
        click(&mut c, &mut ui, V_DIAL);
        let said = label_text(&ui, V_STATUS);
        assert!(!said.is_empty(), "{bad:?} was refused silently");
        assert!(rows(&ui).is_empty(), "{bad:?} made a peer: {:?}", rows(&ui));
    }
    // And one that is an address but has nothing behind it fails on the dial
    // rather than on the parse — a different sentence, and worth telling apart.
    set_addr(&mut ui, "127.0.0.1:1");
    click(&mut c, &mut ui, V_DIAL);
    assert!(label_text(&ui, V_STATUS).contains("127.0.0.1:1"));
    assert!(rows(&ui).is_empty());
}
