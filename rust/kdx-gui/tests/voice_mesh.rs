//! **Three clients in a conference** (§9).
//!
//! §9 on what a KDX conference is: *"in order for everyone in the conversation
//! to hear everyone else, they must connect to everyone else"*. There is no
//! server-side mixing anywhere in this protocol — the server's only part is
//! handing out addresses — so a three-way call is **three** voice links, each
//! client holding two of them and summing what arrives.
//!
//! That is the whole of what this file tests, and it is three separate claims:
//!
//! 1. **The topology.** Every client ends up with a call to each of the others.
//!    Two clients agreeing proves nothing here: a mesh is the first thing that
//!    can be wrong in a way a pair cannot show.
//! 2. **Fan-out.** One frame of microphone reaches *every* peer. A conference
//!    where the second person hears you and the third does not is the failure
//!    this catches, and it is invisible in a two-party call.
//! 3. **Fan-in.** Two people talking at once arrive as two lanes and come out
//!    summed rather than one-of-them or garbled.
//!
//! # Why there is no microphone in here, and why there must not be
//!
//! `KDX_NO_AUDIO` is set for the whole file, so no device is opened at all.
//! That is not a convenience — **the first version of this file could not
//! measure anything**, and the reason is worth writing down. With the real
//! devices open:
//!
//! * every client's microphone was already sending the room to everybody, so
//!   the mixer had a lane per peer before the test had spoken a word, and
//!   "wait until two lanes appear" was satisfied by silence;
//! * the speaker thread was draining the mixer at the sound card's rate the
//!   whole time, so what a test read was whatever had not been played yet.
//!
//! Both of those are the client working correctly. With no device there is no
//! speaker to drain the mixer and no microphone to fill it, so what the test
//! puts in is exactly what it gets out. `Voice::speak_for_test` puts a frame
//! through the same `fan_out` the capture thread calls, and
//! `take_mixed_for_test` reads the mixer the way the speaker thread does — so
//! what is skipped is the device, not the path.
//!
//! `tests/voice_window.rs` opens the real devices and asserts nothing about
//! audio, which is the other half of the same division.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, Label, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::VOICE_WIN;
const V_STATE: WidgetId = WIN + 0x01;
const V_PEERS: WidgetId = WIN + 0x02;
const V_ADDR: WidgetId = WIN + 0x03;
const V_DIAL: WidgetId = WIN + 0x04;
const V_CONF: WidgetId = WIN + 0x0D;
const V_ANSWER: WidgetId = WIN + 0x06;
const V_HANGUP: WidgetId = WIN + 0x07;

/// One client and its screen, with a name for failure messages.
struct Node {
    who: &'static str,
    ui: Ui,
    client: Client,
    port: u16,
}

/// No sound devices, for the whole file. See the note at the top.
///
/// Set once, from every test, because a test binary runs its tests on threads
/// of one process and there is no "before all" — and because setting it twice
/// is harmless where forgetting it once makes a test that measures the room.
fn silence_the_devices() {
    // SAFETY: `set_var` is unsound only against a concurrent `getenv` in
    // another thread. Every test here sets it to the same value before doing
    // anything else, and nothing in this file ever unsets it.
    unsafe { std::env::set_var("KDX_NO_AUDIO", "1") };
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

fn rect_of(ui: &Ui, id: WidgetId) -> Rect {
    let w = ui.windows().window(WIN).expect("the voice window");
    find(&w.content, id).expect("widget").base().rect
}

fn label_text(ui: &Ui, id: WidgetId) -> String {
    let w = ui.windows().window(WIN).expect("the voice window");
    find(&w.content, id)
        .expect("widget")
        .as_any()
        .downcast_ref::<Label>()
        .expect("a label")
        .text()
        .to_string()
}

impl Node {
    fn new(who: &'static str, home_name: &str) -> Node {
        silence_the_devices();
        home(home_name);
        let mut ui = Ui::new(1024, 768);
        ui.set_scale(1.0);
        ui.set_clock(Some(0.0));
        let mut client = Client::new_headless(&mut ui, Args::default());
        let mut ev = Vec::new();
        kdx_gui::connect::close(&mut ui, &mut ev);
        client.on_frame(&mut ui, &ev);

        // Voice Controls, through the Commands menu — the real road, because
        // opening the window is what makes a client answerable at all (§9.3).
        let btn = {
            let w = ui.windows().window(ids::SIDEBAR_WIN).expect("the sidebar");
            let r = find(&w.content, ids::sb_item(0)).expect("Commands").base().rect;
            Point::new(r.x + r.w / 2, r.y + r.h / 2)
        };
        let mut ev = Vec::new();
        ui.mouse_move(ids::SIDEBAR_WIN, btn, &mut ev);
        ui.mouse_down(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
        ui.mouse_up(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
        client.on_frame(&mut ui, &ev);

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
        client.on_frame(&mut ui, &ev);

        // **From the client, not from the label.** Parsing the port off the
        // end of the state line broke twice — once when the line grew "in a
        // conference of 2", once when it grew " · forwarded" — and both times
        // the failure was five tests deep in a mesh that had never started.
        // The port is a fact the client holds; a sentence about it is not.
        let port = client
            .voice_for_test()
            .port()
            .unwrap_or_else(|| panic!("{who}: not listening — {:?}", label_text(&ui, V_STATE)));
        Node {
            who,
            ui,
            client,
            port,
        }
    }

    fn click(&mut self, id: WidgetId) {
        let r = rect_of(&self.ui, id);
        let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
        let mut ev: Vec<Event> = Vec::new();
        self.ui.mouse_move(WIN, p, &mut ev);
        self.ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
        self.ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
        self.client.on_frame(&mut self.ui, &ev);
    }

    fn dial(&mut self, port: u16) {
        {
            let w = self.ui.windows_mut().window_mut(WIN).expect("window");
            widget_mut::<TextField>(w.content_mut(), V_ADDR)
                .expect("the address field")
                .set_value(format!("127.0.0.1:{port}"));
        }
        self.click(V_DIAL);
    }

    fn tick(&mut self) {
        self.client.on_frame(&mut self.ui, &[]);
    }

    fn rows(&self) -> Vec<Vec<String>> {
        let w = self.ui.windows().window(WIN).expect("window");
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

    /// How many peers this client can call — i.e. have sent it an SKPK.
    fn callable(&self) -> usize {
        self.rows().iter().filter(|r| r[1].contains(':')).count()
    }

    /// How many calls are up, read off the window rather than out of the
    /// client: "in a conference of 2" is what a person sees.
    fn calls(&self) -> usize {
        let s = label_text(&self.ui, V_STATE);
        // The number after "of", not the last word on the line — the last word
        // is the PORT, and reading it gave a conference of 10600.
        if let Some(rest) = s.split_once("in a conference of ") {
            rest.1
                .split_whitespace()
                .next()
                .and_then(|n| n.parse().ok())
                .unwrap_or(0)
        } else if s.starts_with("in a call") {
            1
        } else {
            0
        }
    }

    fn state(&self) -> String {
        label_text(&self.ui, V_STATE)
    }
}

/// Tick every node until `done`, or give up.
fn pump(nodes: &mut [&mut Node], secs: u64, done: impl Fn(&[&mut Node]) -> bool) -> bool {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        for n in nodes.iter_mut() {
            n.tick();
        }
        if done(nodes) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

/// Everybody answers whatever is ringing, for as long as anything rings.
fn answer_all(nodes: &mut [&mut Node], secs: u64) {
    let until = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < until {
        let mut rang = false;
        for n in nodes.iter_mut() {
            n.tick();
            if n.state().contains("ringing") {
                n.click(V_ANSWER);
                rang = true;
            }
        }
        if !rang {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// Speak one frame from each of `talkers`, then pump until `heard` is
/// satisfied.
///
/// One frame each and not a stream: with `KDX_NO_AUDIO` set there is no speaker
/// draining the mixer, so a frame that arrives stays there to be measured. A
/// stream would only pile up against `mixer::LANE_CAP` and make which frame is
/// being read a matter of timing.
fn speak_and_hear(
    nodes: &mut [&mut Node],
    talkers: &[(usize, Vec<i16>)],
    secs: u64,
    heard: impl Fn(&[&mut Node]) -> bool,
) -> bool {
    for (who, pcm) in talkers {
        nodes[*who].client.voice_for_test().speak_for_test(pcm);
    }
    pump(nodes, secs, heard)
}

/// The mix at one node, as a run long enough to measure but short enough to
/// come out of one frame.
const LISTEN: usize = 1024;

fn tone(hz: f64, n: usize, amplitude: f64) -> Vec<i16> {
    (0..n)
        .map(|i| {
            let t = i as f64 / kdx_net::adpcm::RATE as f64;
            (amplitude * (2.0 * std::f64::consts::PI * hz * t).sin()) as i16
        })
        .collect()
}

fn crossing_hz(pcm: &[i16]) -> f64 {
    let n = pcm.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
    n as f64 / 2.0 / (pcm.len() as f64 / kdx_net::adpcm::RATE as f64)
}

// =============================================================================

/// **A conference from one client**: two voice links, at once, from one press.
#[test]
fn one_client_conferences_with_two_others() {
    let mut a = Node::new("A", "mesh-a");
    let mut b = Node::new("B", "mesh-b");
    let mut c = Node::new("C", "mesh-c");
    let (pb, pc) = (b.port, c.port);

    // Every pair holds a DCC control link. §9 says a voice ROOM would automate
    // this by handing out addresses through 222/223 — which is not recovered,
    // so they are typed.
    a.dial(pb);
    a.dial(pc);
    b.dial(pc);
    assert!(
        pump(&mut [&mut a, &mut b, &mut c], 15, |n| {
            n[0].callable() == 2 && n[1].callable() == 2 && n[2].callable() == 2
        }),
        "the links never settled: A {:?}, B {:?}, C {:?}",
        a.rows(),
        b.rows(),
        c.rows()
    );

    // One press: a voice link per peer, both at once.
    a.click(V_CONF);
    answer_all(&mut [&mut a, &mut b, &mut c], 4);
    assert_eq!(a.calls(), 2, "A: {:?}", a.state());
    assert_eq!(b.calls(), 1, "B: {:?}", b.state());
    assert_eq!(c.calls(), 1, "C: {:?}", c.state());
    // Two edges, and A is the one holding them both.
    assert!(a.state().contains("in a conference of 2"), "A: {:?}", a.state());
}

/// **Two peers at one address are not guessed between** (§9.2).
///
/// This is the limit of what a voice link can be attributed with, and it is a
/// property of the protocol rather than of this client: the opener carries no
/// user id, no name and no reference to the control link, and it is keyed with
/// *our* SKPK, which is the same for every peer we have handed it to. So when
/// two peers share an address — loopback here, one NAT in the world — an
/// arriving call cannot be told from either of them.
///
/// The client says **"maybe on it"** against both rows rather than picking one,
/// and will not conference them, because calling somebody who is already on the
/// call is how a mesh grows a duplicate edge.
///
/// The first version guessed: it took the first free candidate, attributed A's
/// call to C, showed the wrong row in a call, and then called A a second time.
/// This test is what that cost.
#[test]
fn two_peers_at_one_address_are_not_guessed_between() {
    let mut a = Node::new("A", "mesh-amb-a");
    let mut b = Node::new("B", "mesh-amb-b");
    let mut c = Node::new("C", "mesh-amb-c");
    let (pb, pc) = (b.port, c.port);
    a.dial(pb);
    a.dial(pc);
    b.dial(pc);
    assert!(pump(&mut [&mut a, &mut b, &mut c], 15, |n| {
        n[0].callable() == 2 && n[1].callable() == 2
    }));

    a.click(V_CONF);
    answer_all(&mut [&mut a, &mut b, &mut c], 4);

    // A dialled, so A knows exactly who: both its rows are a claim.
    assert!(
        a.rows().iter().all(|r| r[2] == "in a call"),
        "A should know who it called: {:?}",
        a.rows()
    );
    // B was called, and both its peers are at 127.0.0.1 — so it says so.
    assert!(
        b.rows().iter().all(|r| r[2] == "maybe on it"),
        "B should not have guessed: {:?}",
        b.rows()
    );
    // And it will not conference, because it cannot tell who is already on.
    b.click(V_CONF);
    b.tick();
    assert_eq!(b.calls(), 1, "B conferenced anyway: {:?}", b.state());
    assert_eq!(a.calls(), 2, "A grew a duplicate edge: {:?}", a.state());
}

/// **Fan-out**: one frame of microphone reaches every peer, not just the first.
#[test]
fn one_frame_of_microphone_reaches_everybody() {
    let mut a = Node::new("A", "mesh-out-a");
    let mut b = Node::new("B", "mesh-out-b");
    let mut c = Node::new("C", "mesh-out-c");
    let (pb, pc) = (b.port, c.port);
    a.dial(pb);
    a.dial(pc);
    assert!(
        pump(&mut [&mut a, &mut b, &mut c], 15, |n| n[0].callable() == 2),
        "A never learned where to call both"
    );
    a.click(V_CONF);
    answer_all(&mut [&mut a, &mut b, &mut c], 4);
    assert_eq!(a.calls(), 2, "A: {:?}", a.state());

    // A speaks. Both B and C must hear it — a conference where the second
    // person hears you and the third does not is what this exists to catch,
    // and it cannot happen in a two-party call.
    let said = tone(440.0, kdx_net::adpcm::FRAME_SAMPLES, 9000.0);
    assert!(
        speak_and_hear(
            &mut [&mut a, &mut b, &mut c],
            &[(0, said)],
            15,
            |n| n[1].client.voice_for_test().mixer_lanes() == 1
                && n[2].client.voice_for_test().mixer_lanes() == 1
        ),
        "one of them heard nothing: B has {} lanes, C has {}",
        b.client.voice_for_test().mixer_lanes(),
        c.client.voice_for_test().mixer_lanes()
    );

    // And it is the tone that was spoken, not merely *something*.
    for n in [&b, &c] {
        let heard = n.client.voice_for_test().take_mixed_for_test(LISTEN);
        let hz = crossing_hz(&heard);
        assert!(
            (400.0..=480.0).contains(&hz),
            "{} heard {hz:.0} Hz, not 440",
            n.who
        );
    }
}

/// **Fan-in**: two people talking at once arrive as two lanes and come out
/// summed.
#[test]
fn two_people_talking_at_once_are_summed() {
    let mut a = Node::new("A", "mesh-in-a");
    let mut b = Node::new("B", "mesh-in-b");
    let mut c = Node::new("C", "mesh-in-c");
    let (pb, pc) = (b.port, c.port);
    a.dial(pb);
    a.dial(pc);
    assert!(
        pump(&mut [&mut a, &mut b, &mut c], 15, |n| n[0].callable() == 2),
        "A never learned where to call both"
    );
    a.click(V_CONF);
    answer_all(&mut [&mut a, &mut b, &mut c], 4);
    assert_eq!(a.calls(), 2);

    // B and C both speak, at two different pitches, so the sum can be told
    // from either one of them alone.
    let n = kdx_net::adpcm::FRAME_SAMPLES;
    assert!(
        speak_and_hear(
            &mut [&mut a, &mut b, &mut c],
            &[(1, tone(300.0, n, 6000.0)), (2, tone(900.0, n, 6000.0))],
            15,
            |nodes| nodes[0].client.voice_for_test().mixer_lanes() == 2
        ),
        "A has {} lanes, not two",
        a.client.voice_for_test().mixer_lanes()
    );

    let heard = a.client.voice_for_test().take_mixed_for_test(LISTEN);
    let hz = crossing_hz(&heard);
    // A sum of 300 and 900 crosses zero more often than 300 alone and less
    // often than 900 alone — which is the cheap way to say "both are in there"
    // without a spectrum. Either one missing lands on 300 or on 900.
    assert!(
        hz > 350.0 && hz < 850.0,
        "the mix reads {hz:.0} Hz — 300 alone or 900 alone, not both"
    );
    let loudest = heard.iter().map(|s| s.unsigned_abs()).max().unwrap_or(0);
    assert!(
        loudest > 6000,
        "the mix peaks at {loudest}, quieter than one speaker — it is being \
         averaged rather than added"
    );
}

/// Hanging up on one peer leaves the rest of the conference alone.
#[test]
fn dropping_one_peer_keeps_the_conference() {
    let mut a = Node::new("A", "mesh-drop-a");
    let mut b = Node::new("B", "mesh-drop-b");
    let mut c = Node::new("C", "mesh-drop-c");
    let (pb, pc) = (b.port, c.port);
    a.dial(pb);
    a.dial(pc);
    assert!(pump(&mut [&mut a, &mut b, &mut c], 15, |n| n[0].callable() == 2));
    a.click(V_CONF);
    answer_all(&mut [&mut a, &mut b, &mut c], 4);
    assert_eq!(a.calls(), 2);

    // Double-click the first peer's row: in a mesh that is "drop this one".
    let r = rect_of(&a.ui, V_PEERS);
    let h = a.ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + h / 2);
    for _ in 0..2 {
        let mut ev: Vec<Event> = Vec::new();
        a.ui.mouse_move(WIN, p, &mut ev);
        a.ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
        a.ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
        a.client.on_frame(&mut a.ui, &ev);
    }
    assert!(
        pump(&mut [&mut a, &mut b, &mut c], 10, |n| n[0].calls() == 1),
        "A still has {} calls: {:?}",
        a.calls(),
        a.state()
    );
    // The other one is untouched, and A's microphone is still open for it.
    assert_eq!(a.calls(), 1, "A: {:?}", a.state());

    // And Hang Up ends the rest.
    a.click(V_HANGUP);
    assert!(
        pump(&mut [&mut a, &mut b, &mut c], 10, |n| n[0].calls() == 0),
        "A: {:?}",
        a.state()
    );
}
