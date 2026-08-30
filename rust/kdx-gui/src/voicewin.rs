//! Voice Controls (§9), and the one window whose being open is a protocol fact.
//!
//! Ported from `impl/kdx_gui.py::voice_window`. Everything here is local: no
//! frame goes to a server, because a call does not go through one.
//!
//! # This window IS the precondition
//!
//! §9.3, `CONFIRMED`: *"the remote peer must have its Voice Controls window
//! open, or the initiator refuses with «The remote user does not have his/her
//! Voice Controls window open.»"* The peer says so in the 1001 — `(0, 0)`
//! accepts, `(100, 7)` refuses — and it is the precondition that made every
//! earlier attempt at voice fail: the clean-room peer had no such window, so
//! the vendor's client aborted with a protocol breach **before sending
//! anything**, and §9.1 spent a day in front of *"An unknown error has occurred
//! (protocol breach). (ID 1/3)"* looking for a reply it had mishandled.
//!
//! So opening this window starts the DCC listener and sets
//! [`crate::call::Voice::answerable`]; closing it stops answering. That is not
//! a design decision made here — it is what the vendor's client does, read off
//! the wire.
//!
//! # Where a call comes from
//!
//! An address somebody types. §8.2: outbound DCC in the vendor's client "is
//! reached through **Connect… → Type**, whose choices are Auto-Detect, Server,
//! **Client/DCC**, Tracker and GConsole. It is *not* in the user-list context
//! menu … which is where this was looked for and not found for some time." The
//! only server-mediated route is 222/223, and it is a room feature, not a
//! user-list one: a client in a voice chat asks the server for that room's
//! members' DCC addresses (§9.1, now recovered). It says nothing about dialling
//! an arbitrary user, so the user list still has no voice command.
//!
//! So this window has a **Dial** box for reaching one peer by address, and
//! auto-dialling a whole voice room from its 223 is a feature still to be built
//! on top of the recovered 222/223.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{
    find, widget_mut, Button, CheckBox, Event, EventKind, Label, Panel, TextField,
};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::call::{PeerId, Voice};
use crate::ids;
use crate::text as gtext;

const WIN: WidgetId = ids::VOICE_WIN;
const V_STATE: WidgetId = WIN + 0x01;
const V_PEERS: WidgetId = WIN + 0x02;
const V_ADDR: WidgetId = WIN + 0x03;
const V_DIAL: WidgetId = WIN + 0x04;
const V_CALL: WidgetId = WIN + 0x05;
const V_CONF: WidgetId = WIN + 0x0D;
const V_MODE: WidgetId = WIN + 0x0E;
const V_MUTE: WidgetId = WIN + 0x0F;
const V_LESS: WidgetId = WIN + 0x10;
const V_MORE: WidgetId = WIN + 0x11;
const V_SENS: WidgetId = WIN + 0x12;
const V_MIC: WidgetId = WIN + 0x13;
const V_SPK: WidgetId = WIN + 0x14;
const V_ANSWER: WidgetId = WIN + 0x06;
const V_HANGUP: WidgetId = WIN + 0x07;
const V_CLOSE: WidgetId = WIN + 0x08;
const V_DEVICES: WidgetId = WIN + 0x09;
const V_SEND_METER: WidgetId = WIN + 0x0A;
const V_RECV_METER: WidgetId = WIN + 0x0B;
const V_STATUS: WidgetId = WIN + 0x0C;
const V_UPNP: WidgetId = WIN + 0x15;
const V_JOURNAL: WidgetId = WIN + 0x16;
const V_LABEL: WidgetId = WIN + 0x40;

const W: i32 = 500;
/// 416 and not 386: the UPnP row went in **below** the meters, and the Python
/// records what happens when it does not — *"BELOW the call buttons at y=228,
/// not across them: the first version of this row sat on top of Answer, and
/// every click meant for it went to the journal instead."*
const H: i32 = 416;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

pub fn open(ui: &mut Ui, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let mut win = Window::new(WIN, Rect::new(300, 160, W, H), "Kadex Voice Controls");
    win.min_w = 380;
    win.min_h = 260;
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(V_STATE, Point::new(10, 10), "starting…")
                .color(th.text)
                .max_w(W - 20),
        ));
        c.base_mut().add(Box::new(
            Label::new(V_DEVICES, Point::new(10, 26), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));

        let mut lv = ListView::new(
            V_PEERS,
            Rect::new(8, 46, W - 16, 110),
            vec![
                Column::new("Peer", 130),
                Column::new("Call on", 120),
                Column::new("State", 90),
                // **Who is talking.** In a mesh this is the column somebody
                // actually looks at: everyone is mixed into one speaker, so a
                // level per lane is the only way to tell four people apart.
                Column::new("Level", 90),
            ],
            &th,
        );
        lv.set_rows(Vec::new(), Vec::new());
        c.base_mut().add(Box::new(lv));

        c.base_mut().add(Box::new(
            Label::new(V_LABEL, Point::new(10, 168), "Dial:")
                .color(th.text)
                .font(th.font_small),
        ));
        c.base_mut().add(Box::new(
            TextField::new(V_ADDR, Point::new(52, 163), W - 52 - 90, &th)
                .text(format!("127.0.0.1:{}", kdx_net::voice::DCC_PORT))
                .submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            V_DIAL,
            Point::new(W - 84, 163),
            74,
            "Dial",
            &th,
        )));

        // --- the transmit gate (§9.2, §9.3) ------------------------------
        //
        // A row of controls rather than a settings window: the vendor puts
        // Sensitivity in Voice Controls, and a gate somebody cannot see is a
        // gate they will think is a broken microphone.
        c.base_mut().add(Box::new(Button::new(
            V_MODE,
            Point::new(10, 190),
            132,
            "Voice activated",
            &th,
        )));
        c.base_mut().add(Box::new(Button::new(
            V_MUTE,
            Point::new(148, 190),
            72,
            "Mute",
            &th,
        )));
        c.base_mut().add(Box::new(Button::new(
            V_LESS,
            Point::new(226, 190),
            26,
            "-",
            &th,
        )));
        c.base_mut().add(Box::new(
            Label::new(V_SENS, Point::new(258, 195), "sensitivity 100")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(110),
        ));
        c.base_mut().add(Box::new(Button::new(
            V_MORE,
            Point::new(368, 190),
            26,
            "+",
            &th,
        )));

        // --- the devices (§9's Voice Settings panel) ----------------------
        //
        // Two buttons that cycle rather than two popup lists: this toolkit has
        // no combo box, a device list is two or three entries on any real
        // machine, and a button that shows what is chosen and picks the next
        // one needs no new widget. The label carries the name because that is
        // what somebody recognises; the UID is what is stored.
        for (id, y, what) in [(V_MIC, 220, "Mic"), (V_SPK, 244, "Out")] {
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(10, y),
                W - 20,
                format!("{what}: system default"),
                &th,
            )));
        }

        // The meters. Two `Label`s and not a widget of their own: a level is a
        // number that changes forty times a second, and a bar drawn out of
        // block characters costs nothing to redraw and nothing to invent.
        for (id, y, what) in [(V_SEND_METER, 274, "Mic"), (V_RECV_METER, 292, "Them")] {
            c.base_mut().add(Box::new(
                Label::new(id, Point::new(10, y), format!("{what}  "))
                    .color(th.text_dim)
                    .font(th.font_mono)
                    .max_w(W - 20),
            ));
        }

        // --- the router (the vendor's "Configure UPnP Router for DCC") ----
        //
        // In this window and not in Settings, because it is about THIS port:
        // the listener above says "answering on port 10600", and behind a NAT
        // that sentence is only true if a rule exists. The two live together
        // so that the claim and the thing that makes it true are read at once.
        c.base_mut().add(Box::new(
            CheckBox::new(
                V_UPNP,
                Point::new(10, 312),
                "Configure UPnP router for DCC",
                &th,
            )
            .width(250),
        ));
        c.base_mut().add(Box::new(Button::new(
            V_JOURNAL,
            Point::new(W - 150, 308),
            140,
            "UPnP Journal…",
            &th,
        )));

        c.base_mut().add(Box::new(
            Label::new(V_STATUS, Point::new(10, H - 62), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        for (i, (id, t)) in [
            (V_CALL, "Call"),
            (V_CONF, "Conference"),
            (V_ANSWER, "Answer"),
            (V_HANGUP, "Hang Up"),
        ]
        .into_iter()
        .enumerate()
        {
            // 88 wide and 94 apart: `Conference` is the longest label this
            // window has, and at 80 it was drawn `Confere…`.
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(10 + i as i32 * 94, H - 40),
                88,
                t,
                &th,
            )));
        }
        c.base_mut().add(Box::new(Button::new(
            V_CLOSE,
            Point::new(W - 90, H - 40),
            80,
            "Close",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(V_ADDR));
    id
}

/// Write the whole window from [`Voice`], which is the only way anything here
/// is written. Called every tick.
pub fn refresh(ui: &mut Ui, voice: &Voice, router: &crate::upnp::Router) {
    if !is_open(ui) {
        return;
    }
    let rows: Vec<Vec<Cell>> = voice
        .peers
        .iter()
        .map(|p| {
            vec![
                Cell::Text(gtext::clip(&p.who, gtext::CLIP_CELL)),
                Cell::Text(match &p.voice_addr {
                    Some((h, port)) => format!("{h}:{port}"),
                    // A peer that has not sent a 117 cannot be called: there is
                    // nowhere to dial and nothing to key it with (§9.2).
                    None => "no SKPK yet".to_string(),
                }),
                Cell::Text(if p.in_call {
                    "in a call".to_string()
                } else if p.maybe_in_call {
                    // **A different claim, and drawn as one.** A call is up
                    // from this address and more than one peer is at it, so
                    // which of them is on it is not something a voice link
                    // says (§9.2). "in a call" here would be a guess.
                    "maybe on it".to_string()
                } else if voice.is_ringing() == Some(p.id) {
                    "ringing".to_string()
                } else {
                    "linked".to_string()
                }),
                Cell::Text(if p.in_call {
                    bar(voice.peer_level(p.id), 8)
                } else {
                    String::new()
                }),
            ]
        })
        .collect();
    let styles = vec![RowStyle::default(); rows.len()];

    let n = voice.call_count();
    let state = match voice.port() {
        None => "not listening — no DCC port".to_string(),
        Some(port) => {
            // **A list of true things joined, not a sentence with holes in
            // it.** Every clause here is independent of the others, and the
            // version that built one string arm by arm produced "answering ·
            // answering on port 10600" when there was no call — a stutter the
            // screenshot showed and the code did not.
            //
            // **Ringing is said whatever else is true.** It used to be a third
            // arm of one match, so a call arriving while a call was already up
            // said "in a call" and nothing else — invisible, in the one state
            // where a mesh makes it commonest: somebody joining a conference
            // that has started. Three clients found it; two never could.
            let mut parts: Vec<String> = Vec::new();
            match n {
                0 => {}
                // A conference says how many, because "in a call" with four
                // people in it is what a mesh has to make visible.
                1 => parts.push("in a call".to_string()),
                n => parts.push(format!("in a conference of {n}")),
            }
            if voice.is_ringing().is_some() {
                parts.push("a call is ringing".to_string());
            }
            parts.push(format!("answering on port {port}"));
            // **Whether that port can be reached from outside**, said in the
            // same breath as the port. "Answering on port 10600" is the
            // sentence somebody reads before telling a friend to call them,
            // and behind a NAT it is true and useless at the same time.
            if let Some(r) = reach(router, port) {
                parts.push(r.to_string());
            }
            parts.join(" · ")
        }
    };
    let devices = format!(
        "speaker: {} · microphone: {}",
        match &voice.sink_name {
            Ok(n) => n.to_string(),
            Err(e) => gtext::clip(e, gtext::CLIP_CELL),
        },
        match &voice.source_name {
            Ok(n) => n.to_string(),
            Err(e) => gtext::clip(e, gtext::CLIP_CELL),
        }
    );

    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    let c = w.content_mut();
    if let Some(lv) = widget_mut::<ListView>(c, V_PEERS) {
        lv.set_rows(rows, styles);
    }
    gtext::relabel(c, V_STATE, &state, th.text, th.font, W - 20);
    gtext::relabel(c, V_DEVICES, &devices, th.text_dim, th.font_small, W - 20);
    // **The mic meter says both things**: how loud you are, and whether any of
    // it is leaving. A meter that moved while the gate was shut would be a
    // client telling somebody they are being heard when they are not — and one
    // that went dead while muted would look like a broken microphone, which is
    // why the level is measured before the gate and not after.
    let mic = format!(
        "{}  {}",
        meter("Mic ", voice.meters.send_level()),
        match voice.why_quiet() {
            None if n > 0 => "sending".to_string(),
            None => String::new(),
            Some(why) => format!("not sending: {why}"),
        }
    );
    // **`relabel` and not `set_text` for a Label, `set_text` for a Button.**
    // `text::relabel` replaces the widget with a fresh `Label` — that is what it
    // is for, since a Label's elision width is fixed when it is built — so
    // calling it on the mode BUTTON deleted the button. It was there for one
    // render and the picture showed it missing.
    gtext::relabel(c, V_SEND_METER, &mic, th.text_dim, th.font_mono, W - 20);
    // "Them" in a call, "Mix" in a conference: what comes out of the speaker
    // is everybody summed (§9 has no server-side mixing), and calling that one
    // person's level would be a lie the moment a third joins.
    gtext::relabel(
        c,
        V_RECV_METER,
        &meter(if n > 1 { "Mix " } else { "Them" }, voice.meters.recv_level()),
        th.text_dim,
        th.font_mono,
        W - 20,
    );
    // A control that cannot do anything says so by being grey, which is this
    // whole file's rule and the client's.
    // **Callable, not "no call up"**: in a mesh, another peer can always be
    // added. What cannot be added is a peer that is already on it, or one that
    // has sent no SKPK, or a ninth.
    let spare = voice.call_count() < crate::call::MAX_MESH;
    let can_call = spare
        && voice
            .peers
            .iter()
            .any(|p| p.voice_addr.is_some() && !p.in_call && !p.maybe_in_call);
    for (id, on) in [
        (V_CALL, can_call),
        // Conference is Call for everybody at once, so it needs two people
        // to be worth offering.
        // Live whenever anybody can be called, not only when two can: adding
        // the ONE peer who is missing from a conference is the commonest press
        // of it, and requiring two made that press impossible.
        (V_CONF, can_call),
        (V_ANSWER, voice.is_ringing().is_some() && spare),
        (V_HANGUP, voice.call_count() > 0 || voice.is_ringing().is_some()),
    ] {
        if let Some(b) = kdx_ui::widgets::find_mut(c, id) {
            b.base_mut().enabled = on;
        }
    }
    // The three gate controls, written from state like everything else.
    let mode = voice.mode();
    if let Some(b) = widget_mut::<Button>(c, V_MODE) {
        b.set_text(mode.label());
    }
    if let Some(b) = widget_mut::<Button>(c, V_MUTE) {
        b.set_text(if voice.muted() { "Unmute" } else { "Mute" });
    }
    let sens = voice.sensitivity().0;
    gtext::relabel(
        c,
        V_SENS,
        &match mode {
            // The dial only does anything in one mode, and a control that
            // cannot do anything says so rather than sitting there looking
            // adjustable.
            crate::gate::Mode::Voice => format!("sensitivity {sens}"),
            other => format!("sensitivity {sens} (unused in {})", other.label()),
        },
        th.text_dim,
        th.font_small,
        140,
    );
    for (id, on) in [
        (V_LESS, mode == crate::gate::Mode::Voice && sens > 0),
        (V_MORE, mode == crate::gate::Mode::Voice && sens < 100),
    ] {
        if let Some(b) = kdx_ui::widgets::find_mut(c, id) {
            b.base_mut().enabled = on;
        }
    }

    // The two device buttons. A device that is chosen and **not here** is said
    // so on the button rather than left reading like everything is fine: it is
    // the commonest state there is, because a headset gets unplugged.
    for (id, chosen, list, what) in [
        (V_MIC, &voice.source_device, crate::audio::input_devices(), "Mic"),
        (V_SPK, &voice.sink_device, crate::audio::output_devices(), "Out"),
    ] {
        let text = match chosen {
            None => format!("{what}: system default"),
            Some(uid) => match list.iter().find(|d| &d.uid == uid) {
                Some(d) => format!("{what}: {}", gtext::clip(&d.name, gtext::CLIP_CELL)),
                None => format!("{what}: {uid} — not connected"),
            },
        };
        if let Some(b) = widget_mut::<Button>(c, id) {
            b.set_text(text);
        }
        if let Some(b) = kdx_ui::widgets::find_mut(c, id) {
            // Nothing to cycle through where a platform cannot list devices —
            // the pipe backends hand audio to a program that picks its own.
            b.base_mut().enabled = !list.is_empty();
        }
    }
    ui.windows_mut().mark_dirty();
}

/// The device after `chosen` in `list`, wrapping through **"system default"**.
///
/// The default is a real position in the cycle and not a special case at one
/// end: it is what most people want, it is what an unplugged device falls back
/// to, and a cycle that could not reach it would strand somebody on a device
/// that is no longer there.
pub fn next_device(list: &[crate::audio::Device], chosen: Option<&str>) -> Option<String> {
    if list.is_empty() {
        return None;
    }
    match chosen {
        None => Some(list[0].uid.clone()),
        Some(uid) => match list.iter().position(|d| d.uid == uid) {
            // Past the end is back to the default.
            Some(i) if i + 1 < list.len() => Some(list[i + 1].uid.clone()),
            Some(_) => None,
            // Chosen but not in the list: it has been unplugged, so the next
            // press starts the cycle again rather than going nowhere.
            None => Some(list[0].uid.clone()),
        },
    }
}

/// A level as a bar of `cells` cells, for a list column.
fn bar(level: f32, cells: usize) -> String {
    let filled = ((level.clamp(0.0, 1.0).sqrt()) * cells as f32).round() as usize;
    format!(
        "{}{}",
        "#".repeat(filled.min(cells)),
        "-".repeat(cells - filled.min(cells))
    )
}

/// A level, as a bar of twenty cells.
///
/// **Square-rooted, not linear.** Speech sits around 0.02 to 0.15 RMS, so a
/// linear bar for a person talking normally shows two cells out of twenty and
/// looks broken. The root spreads the quiet end, which is the end a level meter
/// is for: it is there to answer "is my microphone working", not "how loud
/// exactly".
fn meter(what: &str, level: f32) -> String {
    const CELLS: usize = 20;
    let filled = ((level.clamp(0.0, 1.0).sqrt()) * CELLS as f32).round() as usize;
    format!(
        "{what} [{}{}] {:>3}%",
        "#".repeat(filled.min(CELLS)),
        "-".repeat(CELLS - filled.min(CELLS)),
        (level * 100.0).round() as i32
    )
}

/// What to add after the port: whether the router is forwarding it.
///
/// Deliberately says nothing when UPnP is off — somebody who turned it off has
/// forwarded the port by hand or decided not to, and a client telling them
/// every tick that it is "not forwarded" would be nagging about a decision they
/// already made.
fn reach(router: &crate::upnp::Router, port: u16) -> Option<&'static str> {
    if !router.can_ask() {
        return None;
    }
    if router.busy() {
        return Some("asking the router");
    }
    match router.mapped_port() {
        Some(p) if p == port => Some("forwarded"),
        // Holding a rule for a DIFFERENT port is not "forwarded": the listener
        // moved (10600 was taken) and the rule has not caught up.
        Some(_) => Some("not forwarded"),
        // Nothing has been asked yet, so there is nothing to report — and a
        // client that said "not forwarded" here would be reporting a search
        // that has not happened.
        None if router.lines().is_empty() => None,
        None => Some("not forwarded"),
    }
}

/// Tick or clear the UPnP box, from the setting.
///
/// Its own function and not part of [`refresh`]: the box is a **setting**, not
/// a reading of state, and writing it every tick would fight somebody who has
/// just clicked it — the click and the redraw are two different frames, and
/// the redraw would win.
pub fn set_upnp(ui: &mut Ui, on: bool) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(cb) = widget_mut::<CheckBox>(w.content_mut(), V_UPNP) {
        cb.set_checked(on);
    }
    ui.windows_mut().mark_dirty();
}

pub fn set_status(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    gtext::relabel(
        w.content_mut(),
        V_STATUS,
        &clipped,
        th.text_dim,
        th.font_small,
        W - 20,
    );
    ui.windows_mut().mark_dirty();
}

/// What a click here means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Dial the address in the box.
    Dial(String),
    /// Call the selected peer.
    Call(PeerId),
    /// Call everybody who can be called — the mesh (§9).
    Conference,
    Answer,
    /// Hang up on everybody.
    HangUp,
    /// Hang up on one peer, leaving the rest of the mesh alone.
    Drop(PeerId),
    /// Cycle the transmit mode (§9.2).
    NextMode,
    /// Mute or unmute the microphone.
    ToggleMute,
    /// Nudge the sensitivity by this much, clamped to 0..=100 (§9.3).
    Sensitivity(i16),
    /// Move to the next microphone, or the next speaker.
    NextInput,
    NextOutput,
    /// Turn the router request on or off, and act on it either way.
    Upnp(bool),
    /// Open the UPnP Journal.
    Journal,
    Close,
}

pub fn on_event(ui: &Ui, voice: &Voice, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, V_CLOSE) => Action::Close,
        (EventKind::Clicked, V_ANSWER) => Action::Answer,
        (EventKind::Clicked, V_HANGUP) => Action::HangUp,
        (EventKind::Clicked, V_DIAL) | (EventKind::Submitted, V_ADDR) => {
            Action::Dial(typed(ui).unwrap_or_default())
        }
        (EventKind::Clicked, V_MODE) => Action::NextMode,
        (EventKind::Clicked, V_MUTE) => Action::ToggleMute,
        (EventKind::Clicked, V_JOURNAL) => Action::Journal,
        (EventKind::Toggled(on), V_UPNP) => Action::Upnp(*on),
        (EventKind::Clicked, V_MIC) => Action::NextInput,
        (EventKind::Clicked, V_SPK) => Action::NextOutput,
        (EventKind::Clicked, V_LESS) => Action::Sensitivity(-10),
        (EventKind::Clicked, V_MORE) => Action::Sensitivity(10),
        (EventKind::Clicked, V_CONF) => Action::Conference,
        (EventKind::Clicked, V_CALL) => selected(ui, voice)
            .map(Action::Call)
            .unwrap_or(Action::None),
        // Double-clicking a peer calls it — or hangs up on it, if it is
        // already on the call. One row, one conversation, and the same gesture
        // both ways: a mesh needs a way to drop one person without ending the
        // conference, and the row is where that person is.
        (EventKind::Activated(row), V_PEERS) => voice
            .peers
            .get(*row)
            .map(|p| {
                if p.in_call {
                    Action::Drop(p.id)
                } else {
                    Action::Call(p.id)
                }
            })
            .unwrap_or(Action::None),
        _ => Action::None,
    }
}

fn typed(ui: &Ui) -> Option<String> {
    let w = ui.windows().window(WIN)?;
    Some(
        find(&w.content, V_ADDR)?
            .as_any()
            .downcast_ref::<TextField>()?
            .value()
            .trim()
            .to_string(),
    )
}

/// The selected peer, or the only callable one when nothing is selected.
fn selected(ui: &Ui, voice: &Voice) -> Option<PeerId> {
    let w = ui.windows().window(WIN)?;
    let row = find(&w.content, V_PEERS)?
        .as_any()
        .downcast_ref::<ListView>()?
        .selected();
    match row {
        Some(r) => voice.peers.get(r).map(|p| p.id),
        // Nothing selected and one peer that can be called: call it. Making
        // somebody click a row when there is only one is a step for nothing.
        None => {
            let callable: Vec<&crate::call::Peer> = voice
                .peers
                .iter()
                .filter(|p| p.voice_addr.is_some())
                .collect();
            (callable.len() == 1).then(|| callable[0].id)
        }
    }
}

/// Split `host:port`, defaulting the port to the DCC one (§8).
///
/// IPv6 in brackets is accepted because `kdx-cli` accepts it and a peer on a
/// modern network may well have no other address.
pub fn split_addr(text: &str) -> Result<(String, u16), String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("type an address to dial".to_string());
    }
    if let Some(rest) = text.strip_prefix('[') {
        let (host, after) = rest
            .split_once(']')
            .ok_or_else(|| format!("{text}: an address opening with '[' needs a closing ']'"))?;
        if host.is_empty() {
            return Err(format!("{text}: the brackets hold no address"));
        }
        let port = match after.strip_prefix(':') {
            Some(p) => p
                .parse()
                .map_err(|_| format!("{text}: {p:?} is not a port"))?,
            None => kdx_net::voice::DCC_PORT,
        };
        return Ok((host.to_string(), port));
    }
    match text.rsplit_once(':') {
        // Two colons and no brackets is a bare IPv6 address, which has no port
        // in it — `::1:10600` is an address, not a host and a port.
        Some(_) if text.matches(':').count() > 1 => {
            Ok((text.to_string(), kdx_net::voice::DCC_PORT))
        }
        Some((host, port)) => {
            let port: u16 = port
                .parse()
                .map_err(|_| format!("{text}: {port:?} is not a port"))?;
            if host.is_empty() {
                return Err(format!("{text}: there is no host in front of the port"));
            }
            Ok((host.to_string(), port))
        }
        None => Ok((text.to_string(), kdx_net::voice::DCC_PORT)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_defaults_to_the_dcc_port() {
        let dcc = kdx_net::voice::DCC_PORT;
        assert_eq!(split_addr("10.0.0.5"), Ok(("10.0.0.5".into(), dcc)));
        assert_eq!(split_addr(" host.example "), Ok(("host.example".into(), dcc)));
        assert_eq!(split_addr("10.0.0.5:9000"), Ok(("10.0.0.5".into(), 9000)));
        // IPv6, with and without a port.
        assert_eq!(split_addr("[::1]:9000"), Ok(("::1".into(), 9000)));
        assert_eq!(split_addr("[::1]"), Ok(("::1".into(), dcc)));
        assert_eq!(split_addr("fe80::1"), Ok(("fe80::1".into(), dcc)));
        // And the refusals, each with its own sentence.
        assert!(split_addr("").is_err());
        assert!(split_addr("   ").is_err());
        assert!(split_addr("host:notaport").is_err());
        assert!(split_addr(":9000").is_err());
        assert!(split_addr("[::1").is_err());
        assert!(split_addr("[]:1").is_err());
        // 70000 does not fit a u16, and saying so beats wrapping to 4464.
        assert!(split_addr("host:70000").is_err());
    }

    fn dev(uid: &str) -> crate::audio::Device {
        crate::audio::Device {
            name: format!("{uid} the device"),
            uid: uid.to_string(),
        }
    }

    /// The device cycle passes through "system default" and comes back.
    #[test]
    fn the_device_cycle_includes_the_default() {
        let list = [dev("a"), dev("b")];
        // Default -> first -> second -> default -> first ...
        assert_eq!(next_device(&list, None).as_deref(), Some("a"));
        assert_eq!(next_device(&list, Some("a")).as_deref(), Some("b"));
        assert_eq!(next_device(&list, Some("b")), None, "past the end is the default");
        assert_eq!(next_device(&list, None).as_deref(), Some("a"));
    }

    /// A chosen device that has been unplugged does not strand the cycle.
    #[test]
    fn an_unplugged_device_starts_the_cycle_again() {
        let list = [dev("a"), dev("b")];
        // "c" was chosen and is no longer in the list.
        assert_eq!(next_device(&list, Some("c")).as_deref(), Some("a"));
        // And with nothing to pick from, there is nothing to pick.
        assert_eq!(next_device(&[], Some("c")), None);
        assert_eq!(next_device(&[], None), None);
    }

    #[test]
    fn the_meter_spreads_the_quiet_end() {
        // Silence is empty and full scale is full.
        assert!(meter("Mic ", 0.0).contains("[--------------------]"));
        assert!(meter("Mic ", 1.0).contains("[####################]"));
        // Ordinary speech — around 0.05 RMS — has to be visible, which is the
        // whole reason the scale is not linear: 0.05 linear is one cell.
        let speech = meter("Mic ", 0.05);
        let filled = speech.matches('#').count();
        assert!(
            (3..=8).contains(&filled),
            "speech should read as a few cells, got {filled}: {speech}"
        );
        // The percentage stays honest even though the bar is not.
        assert!(speech.contains("5%"), "{speech}");
    }
}
