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
//! only server-mediated route is 222/223, whose payload is unrecovered — a
//! server answers a 222 with error `0x14` because DCC is peer to peer.
//!
//! So this window has a **Dial** box, and the user list has no voice command.
//! Putting one there would be inventing a route the protocol does not have.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Panel, TextField};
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
const V_ANSWER: WidgetId = WIN + 0x06;
const V_HANGUP: WidgetId = WIN + 0x07;
const V_CLOSE: WidgetId = WIN + 0x08;
const V_DEVICES: WidgetId = WIN + 0x09;
const V_SEND_METER: WidgetId = WIN + 0x0A;
const V_RECV_METER: WidgetId = WIN + 0x0B;
const V_STATUS: WidgetId = WIN + 0x0C;
const V_LABEL: WidgetId = WIN + 0x40;

const W: i32 = 460;
const H: i32 = 320;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

pub fn open(ui: &mut Ui, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let mut win = Window::new(WIN, Rect::new(300, 160, W, H), "KDX Voice Controls");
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
                Column::new("Peer", 150),
                Column::new("Call on", 130),
                Column::new("State", 130),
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

        // The meters. Two `Label`s and not a widget of their own: a level is a
        // number that changes forty times a second, and a bar drawn out of
        // block characters costs nothing to redraw and nothing to invent.
        for (id, y, what) in [(V_SEND_METER, 196, "Mic"), (V_RECV_METER, 214, "Them")] {
            c.base_mut().add(Box::new(
                Label::new(id, Point::new(10, y), format!("{what}  "))
                    .color(th.text_dim)
                    .font(th.font_mono)
                    .max_w(W - 20),
            ));
        }

        c.base_mut().add(Box::new(
            Label::new(V_STATUS, Point::new(10, H - 62), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        for (i, (id, t)) in [(V_CALL, "Call"), (V_ANSWER, "Answer"), (V_HANGUP, "Hang Up")]
            .into_iter()
            .enumerate()
        {
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(10 + i as i32 * 96, H - 40),
                90,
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
pub fn refresh(ui: &mut Ui, voice: &Voice) {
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
                } else if voice.is_ringing() == Some(p.id) {
                    "ringing".to_string()
                } else {
                    "linked".to_string()
                }),
            ]
        })
        .collect();
    let styles = vec![RowStyle::default(); rows.len()];

    let state = match (voice.port(), voice.in_call(), voice.is_ringing()) {
        (None, _, _) => "not listening — no DCC port".to_string(),
        (Some(p), Some(_), _) => format!("in a call · answering on port {p}"),
        (Some(p), None, Some(_)) => format!("a call is ringing · answering on port {p}"),
        (Some(p), None, None) => format!("answering on port {p}"),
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
    gtext::relabel(
        c,
        V_SEND_METER,
        &meter("Mic ", voice.meters.send_level()),
        th.text_dim,
        th.font_mono,
        W - 20,
    );
    gtext::relabel(
        c,
        V_RECV_METER,
        &meter("Them", voice.meters.recv_level()),
        th.text_dim,
        th.font_mono,
        W - 20,
    );
    // A control that cannot do anything says so by being grey, which is this
    // whole file's rule and the client's.
    let can_call = voice.in_call().is_none()
        && voice.is_ringing().is_none()
        && voice.peers.iter().any(|p| p.voice_addr.is_some());
    for (id, on) in [
        (V_CALL, can_call),
        (V_ANSWER, voice.is_ringing().is_some()),
        (V_HANGUP, voice.in_call().is_some() || voice.is_ringing().is_some()),
    ] {
        if let Some(b) = kdx_ui::widgets::find_mut(c, id) {
            b.base_mut().enabled = on;
        }
    }
    ui.windows_mut().mark_dirty();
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
    Answer,
    HangUp,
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
        (EventKind::Clicked, V_CALL) => selected(ui, voice)
            .map(Action::Call)
            .unwrap_or(Action::None),
        // Double-clicking a peer calls it, which is what a list of people to
        // call should do.
        (EventKind::Activated(row), V_PEERS) => voice
            .peers
            .get(*row)
            .map(|p| Action::Call(p.id))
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
