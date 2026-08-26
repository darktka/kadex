//! Voice Controls, photographed with a real call up. `captures/rust23/`.
//!
//! Two clients on one machine, dialling and calling each other through the same
//! clicks a person makes, and the picture is taken while the call is live —
//! there is no way to fake the state, because every line of that window is
//! written from `call::Voice` and `call::Voice` only ever gets there by holding
//! a socket open.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_voice
//! ```
//!
//! **The hard case, not the happy one** (app contract §7): the ringing picture
//! is a client whose devices could not be opened, because that is the state
//! most people will meet — a machine with no microphone permission — and a
//! window that said nothing about it would send silence and look fine.
//!
//! # The meters in the conference shot are feedback, and that is honest
//!
//! Three clients on one machine share one speaker and one microphone, so what
//! each of them plays the other two hear and send back. The Mic and Mix meters
//! sit high for that reason and not because anybody is talking — it is a real
//! loop, and it is what running a conference on one machine sounds like.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, widget_mut, Label, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::VOICE_WIN;
const V_STATE: WidgetId = WIN + 0x01;
const V_ADDR: WidgetId = WIN + 0x03;
const V_DIAL: WidgetId = WIN + 0x04;
const V_CALL: WidgetId = WIN + 0x05;
const V_CONF: WidgetId = WIN + 0x0D;
const V_ANSWER: WidgetId = WIN + 0x06;

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust23")
        .join(format!("{name}.png"))
}

fn scratch(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/shot-voice")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn client(name: &str) -> (Ui, Client) {
    kdx_gui::store::set_root(Some(scratch(name)));
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);
    (ui, c)
}

fn rect_of(ui: &Ui, id: WidgetId) -> Rect {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, id: WidgetId) {
    let r = rect_of(ui, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn state(ui: &Ui) -> String {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, V_STATE)
        .expect("the state line")
        .as_any()
        .downcast_ref::<Label>()
        .expect("a label")
        .text()
        .to_string()
}

fn open_voice(c: &mut Client, ui: &mut Ui) -> u16 {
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
    let mut ev: Vec<Event> = Vec::new();
    ui.measure_popup();
    let y = found.expect("Voice Controls\u{2026}");
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
    state(ui)
        .rsplit_once(' ')
        .and_then(|(_, n)| n.parse().ok())
        .unwrap_or(0)
}

fn pump(a: (&mut Client, &mut Ui), b: (&mut Client, &mut Ui), secs: u64, done: impl Fn(&Ui, &Ui) -> bool) {
    let (ca, ua) = a;
    let (cb, ub) = b;
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        ca.on_frame(ua, &[]);
        cb.on_frame(ub, &[]);
        if done(ua, ub) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn main() {
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());

    let (mut ua, mut a) = client("a");
    open_voice(&mut a, &mut ua);
    let (mut ub, mut b) = client("b");
    let portb = open_voice(&mut b, &mut ub);

    // Dial, then call, then answer — through the same clicks a person makes.
    {
        let w = ua.windows_mut().window_mut(WIN).expect("window");
        widget_mut::<TextField>(w.content_mut(), V_ADDR)
            .expect("the address field")
            .set_value(format!("127.0.0.1:{portb}"));
    }
    click(&mut a, &mut ua, V_DIAL);
    pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |ua, _| {
        find(&ua.windows().window(WIN).unwrap().content, V_CALL)
            .map(|w| w.base().enabled)
            .unwrap_or(false)
    });

    click(&mut a, &mut ua, V_CALL);
    pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |_, ub| {
        state(ub).contains("ringing")
    });
    // Ringing, at B — the picture of a call arriving.
    ub.render_sheet(Some(&out("gui-voice-ringing")));

    click(&mut b, &mut ub, V_ANSWER);
    pump((&mut a, &mut ua), (&mut b, &mut ub), 10, |ua, ub| {
        state(ua).contains("in a call") && state(ub).contains("in a call")
    });
    // Let a frame or two of audio move, so the meters have something in them
    // and the frame counters are not zero.
    let until = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < until {
        a.on_frame(&mut ua, &[]);
        b.on_frame(&mut ub, &[]);
        std::thread::sleep(Duration::from_millis(20));
    }
    ua.render_sheet(Some(&out("gui-voice-call")));

    // --- and a conference: a third client, called at the same time ---------
    //
    // The picture the mesh is for. A holds two voice links, one microphone
    // fanned out to both and one mixer summing what comes back — §9's "in
    // order for everyone in the conversation to hear everyone else, they must
    // connect to everyone else", from the middle of it.
    let (mut uc, mut c) = client("c");
    let portc = open_voice(&mut c, &mut uc);
    {
        let w = ua.windows_mut().window_mut(WIN).expect("window");
        widget_mut::<TextField>(w.content_mut(), V_ADDR)
            .expect("the address field")
            .set_value(format!("127.0.0.1:{portc}"));
    }
    click(&mut a, &mut ua, V_DIAL);
    // Three clients now, so the pump has to tick all three.
    let until = Instant::now() + Duration::from_secs(10);
    while Instant::now() < until {
        a.on_frame(&mut ua, &[]);
        b.on_frame(&mut ub, &[]);
        c.on_frame(&mut uc, &[]);
        if find(&ua.windows().window(WIN).unwrap().content, V_CONF)
            .map(|w| w.base().enabled)
            .unwrap_or(false)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    click(&mut a, &mut ua, V_CONF);
    let until = Instant::now() + Duration::from_secs(6);
    while Instant::now() < until {
        for (cl, u) in [(&mut a, &mut ua), (&mut b, &mut ub), (&mut c, &mut uc)] {
            cl.on_frame(u, &[]);
            if state(u).contains("ringing") {
                let r = {
                    let w = u.windows().window(WIN).expect("window");
                    find(&w.content, V_ANSWER).expect("Answer").base().rect
                };
                let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
                let mut ev: Vec<Event> = Vec::new();
                u.mouse_move(WIN, p, &mut ev);
                u.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
                u.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
                cl.on_frame(u, &ev);
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    ua.render_sheet(Some(&out("gui-voice-conference")));

    println!("A: {}", state(&ua));
    println!("B: {}", state(&ub));
    println!("C: {}", state(&uc));
    for n in ["gui-voice-ringing", "gui-voice-call", "gui-voice-conference"] {
        if out(n).exists() {
            println!("wrote {}", out(n).display());
        }
    }
}
