//! The UPnP Journal — the vendor's own window, and its own name for it.
//!
//! Ported from `kdx_gui.py::upnp_window`. One list of lines, three buttons, and
//! nothing on the wire: `crate::upnp::Router` does the talking and this shows
//! what it said.
//!
//! # Why a window at all, for a feature that is supposed to just work
//!
//! Because it very often does not, and when it does not the client has no way
//! to tell the difference between "your router said no" and "you are not
//! reachable and nobody knows why". Every line here comes from
//! [`kdx_net::upnp::Journal`], which is written at each step of the search for
//! exactly this reason: *"a router that does not answer, answers with something
//! else, or refuses the mapping. A line of «it did not work» helps nobody."*
//!
//! The one that matters most is the refusal. A router answers a taken port with
//! HTTP 500 and **UPnP error 718** buried in the body; that lands here as
//! `AddPortMapping failed: HTTP 500 (UPnP error 718: ConflictInMappingEntry)`,
//! which is a thing somebody can go and fix on their router. Without this
//! window it would be one word in a status bar.
//!
//! # One column, no header, wrapped
//!
//! A journal line is a sentence, not a record, so it is drawn as a sentence:
//! the Python wraps each one to the list's width and pushes the pieces in as
//! rows, and so does this. A column head over a log would be a label for
//! nothing.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Panel};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::text as gtext;

const WIN: WidgetId = ids::UPNP_WIN;
const U_LIST: WidgetId = WIN + 0x01;
const U_STATE: WidgetId = WIN + 0x02;
const U_AGAIN: WidgetId = WIN + 0x03;
const U_REMOVE: WidgetId = WIN + 0x04;
const U_COPY: WidgetId = WIN + 0x05;
const U_CLOSE: WidgetId = WIN + 0x06;

/// The Python's 520x320, widened: its lines are the same lines and its font is
/// not, and at 520 the longest of them — the "Router failed to reply" sentence
/// with its advice — wrapped to three rows.
const W: i32 = 600;
const H: i32 = 340;

/// What one row of the list may hold before it is wrapped onto the next.
///
/// Characters and not pixels, because the wrap here is done on the string:
/// this toolkit's `Label` elides, and a log that elided would hide the end of
/// the one line somebody opened the window to read.
const WRAP: usize = 84;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

pub fn open(ui: &mut Ui, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let mut win = Window::new(WIN, Rect::new(240, 120, W, H), "Kadex UPnP Journal");
    win.min_w = 420;
    win.min_h = 240;
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(U_STATE, Point::new(10, 8), "")
                .color(th.text)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        // No header: see this file's head.
        let mut lv = ListView::new(
            U_LIST,
            Rect::new(8, 26, W - 16, H - 26 - 52),
            vec![Column::new("", W - 36)],
            &th,
        )
        .headers(false);
        lv.set_rows(Vec::new(), Vec::new());
        c.base_mut().add(Box::new(lv));

        for (i, (id, t)) in [(U_AGAIN, "Try Again"), (U_REMOVE, "Remove"), (U_COPY, "Copy")]
            .into_iter()
            .enumerate()
        {
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(10 + i as i32 * 96, H - 38),
                90,
                t,
                &th,
            )));
        }
        c.base_mut().add(Box::new(
            Button::new(U_CLOSE, Point::new(W - 100, H - 38), 90, "Close", &th).default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(U_LIST));
    id
}

/// Write the whole window from the router, which is the only way it is written.
pub fn refresh(ui: &mut Ui, router: &crate::upnp::Router) {
    if !is_open(ui) {
        return;
    }
    let lines = router.lines();
    let rows: Vec<Vec<Cell>> = if lines.is_empty() {
        // The Python's own empty state. A blank list would read as a window
        // that failed to load rather than one with nothing to show yet.
        vec![vec![Cell::Text("UPnP journal is empty.".to_string())]]
    } else {
        lines
            .iter()
            .flat_map(|l| wrap(l, WRAP))
            .map(|piece| vec![Cell::Text(piece)])
            .collect()
    };
    let styles = vec![RowStyle::default(); rows.len()];

    let state = state_line(router);
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    let c = w.content_mut();
    if let Some(lv) = widget_mut::<ListView>(c, U_LIST) {
        lv.set_rows(rows, styles);
        // Follow the tail: a journal is read from the bottom, and a list that
        // stayed at the top would show the discovery packet for ever while the
        // answer arrived out of sight.
        lv.scroll_to_bottom();
    }
    gtext::relabel(c, U_STATE, &state, th.text, th.font_small, W - 20);
    // What can be done right now. `Remove` with no mapping and `Try Again`
    // while a search is out are both presses that would do nothing.
    for (id, on) in [
        (U_AGAIN, !router.busy() && router.can_ask()),
        (U_REMOVE, router.mapped_port().is_some()),
        (U_COPY, !router.lines().is_empty()),
    ] {
        if let Some(b) = kdx_ui::widgets::find_mut(c, id) {
            b.base_mut().enabled = on;
        }
    }
    ui.windows_mut().mark_dirty();
}

/// The one line above the log: where things stand, not what happened.
pub fn state_line(router: &crate::upnp::Router) -> String {
    if !router.enabled {
        return "UPnP is off — the DCC port is not being forwarded".to_string();
    }
    if !router.can_ask() {
        return "UPnP is not asked for in this build".to_string();
    }
    if router.busy() {
        return "asking the router…".to_string();
    }
    match router.mapped_port() {
        Some(p) => format!("the router is forwarding TCP {p} to this machine"),
        None if router.lines().is_empty() => "nothing has been asked of the router yet".to_string(),
        // Asked and not holding a rule: the log below says which of the several
        // reasons it was, and pointing at it beats guessing here.
        None => "not forwarded — the journal below says why".to_string(),
    }
}

/// Break a sentence at spaces, at most `width` characters a piece.
///
/// A word longer than `width` is cut rather than left to overflow: a URL from a
/// router's `LOCATION` header can be sixty characters with no space in it, and
/// a line that ignored the width would be elided by the `Label` instead —
/// which loses the end, which for a URL is the part that identifies the device.
fn wrap(line: &str, width: usize) -> Vec<String> {
    if line.chars().count() <= width {
        return vec![line.to_string()];
    }
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    for word in line.split(' ') {
        let mut word = word;
        // The long-word case, taken first so the loop below always has
        // something that fits.
        while word.chars().count() > width {
            if !cur.is_empty() {
                out.push(std::mem::take(&mut cur));
            }
            let cut = word
                .char_indices()
                .nth(width)
                .map(|(i, _)| i)
                .unwrap_or(word.len());
            out.push(word[..cut].to_string());
            word = &word[cut..];
        }
        let would = cur.chars().count() + usize::from(!cur.is_empty()) + word.chars().count();
        if would > width && !cur.is_empty() {
            out.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(' ');
        }
        cur.push_str(word);
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// What a click here means.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Ask the router again.
    Again,
    /// Give the rule back.
    Remove,
    /// The whole journal onto the clipboard — it is what somebody pastes into
    /// a forum post about their router.
    Copy,
    Close,
}

pub fn on_event(_ui: &Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, U_AGAIN) => Action::Again,
        (EventKind::Clicked, U_REMOVE) => Action::Remove,
        (EventKind::Clicked, U_COPY) => Action::Copy,
        (EventKind::Clicked, U_CLOSE) => Action::Close,
        _ => Action::None,
    }
}

/// The list's rows, for a test that has to read what is on screen.
pub fn rows(ui: &Ui) -> Vec<String> {
    let Some(w) = ui.windows().window(WIN) else {
        return Vec::new();
    };
    find(&w.content, U_LIST)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| match r.first() {
                    Some(Cell::Text(t)) => t.clone(),
                    _ => String::new(),
                })
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_sentence_is_broken_at_spaces() {
        assert_eq!(wrap("short", 10), vec!["short"]);
        assert_eq!(
            wrap("one two three four", 9),
            vec!["one two", "three", "four"]
        );
        // Nothing is lost and nothing is duplicated, whatever the width.
        let long = "Router failed to reply; it may not exist or may not support \
                    UPnP. You will have to forward the port yourself.";
        for width in [12, 20, 40, 84] {
            let pieces = wrap(long, width);
            assert!(pieces.iter().all(|p| p.chars().count() <= width), "{width}");
            assert_eq!(pieces.join(" "), long, "at width {width}");
        }
    }

    /// A router's LOCATION url has no spaces in it and is longer than a row.
    #[test]
    fn a_word_too_long_to_fit_is_cut_rather_than_elided() {
        let url = "http://192.168.1.1:5000/rootDesc-0123456789-0123456789.xml";
        let pieces = wrap(&format!("Connecting to router at {url}..."), 20);
        assert!(pieces.iter().all(|p| p.chars().count() <= 20), "{pieces:?}");
        // The END of the url is what identifies the device, so it must survive.
        assert!(
            pieces.iter().any(|p| p.contains("0123456789.xml")),
            "{pieces:?}"
        );
    }

    /// Wrapping must not slice a multi-byte character in half.
    #[test]
    fn a_line_of_wide_characters_is_cut_on_a_boundary() {
        let wide = "日本語".repeat(20);
        let pieces = wrap(&wide, 10);
        assert!(pieces.iter().all(|p| p.chars().count() <= 10));
        assert_eq!(pieces.concat(), wide);
    }

    #[test]
    fn the_state_line_says_where_things_stand() {
        let mut r = crate::upnp::Router::new();
        assert!(state_line(&r).contains("nothing has been asked"));
        r.enabled = false;
        assert!(state_line(&r).contains("UPnP is off"));
    }
}
