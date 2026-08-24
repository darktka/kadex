//! The seams between the files, which no single file's own tests can cover.
//!
//! Slice 5 was written by seven agents in parallel against one contract, each
//! testing their own file. That leaves a specific gap: `window.rs` was written
//! and tested while `list.rs` did not yet exist, so `Window::reflow`,
//! `largest_of_role` and the Enter fall-through were all checked against a
//! local stub that reported `Role::List`. The stub proved the *contract*; these
//! tests prove the two real files meet across it.
//!
//! Everything here is headless — `NullSurface` measures and paints nothing, so
//! layout and routing are testable with no buffer and no screen.

use kdx_ui::list::{Cell, Column, ListView, RowStyle, TextArea};
use kdx_ui::raster::NullSurface;
use kdx_ui::widgets::{
    draw_tree, largest_of_role, route_wheel, widget_mut, Button, Ctx, Event, EventKind, Key, Label,
    Mods, MouseButton, Role, Scrollbar,
};
use kdx_ui::window::{Window, WindowSet};
use kdx_ui::{retheme, Color, Point, Rect, Theme, Widget};

const LIST: u32 = 100;
const AREA: u32 = 101;
const OK: u32 = 102;
const NAME: u32 = 103;

fn ctx(th: &Theme) -> Ctx<'_> {
    Ctx {
        theme: th,
        now: 0.0,
    }
}

fn rows(n: usize) -> Vec<Vec<Cell>> {
    (0..n)
        .map(|i| vec![Cell::from(format!("row {i}")), Cell::from(format!("{i}"))])
        .collect()
}

/// A window laid out the way a real KDX window is: a list filling most of it,
/// a button underneath, and a label under that.
fn window_with_list(th: &Theme) -> Window {
    let mut w = Window::new(1, Rect::new(0, 0, 300, 240), "Users");
    let mut lv = ListView::new(
        LIST,
        Rect::new(8, 8, 280, 150),
        vec![Column::new("Name", 180), Column::new("ID", 80)],
        th,
    );
    lv.set_rows(rows(40), vec![]);
    w.content_mut().base_mut().add(Box::new(lv));
    w.content_mut().base_mut().add(Box::new(
        Button::new(OK, Point::new(8, 166), 80, "OK", th).default(true),
    ));
    w.content_mut()
        .base_mut()
        .add(Box::new(Label::new(NAME, Point::new(8, 196), "40 users")));
    w
}

// --- window.rs <-> list.rs -------------------------------------------------

#[test]
fn reflow_grows_a_real_list_and_moves_its_scrollbar() {
    // `window.rs`'s heuristic: the biggest list or text area is the main area
    // and takes the new room. It was written against a stub; this is the real
    // ListView going through it.
    let th = Theme::default();
    let mut w = window_with_list(&th);
    w.resize(400, 340); // +100 wide, +100 tall

    let lv = widget_mut::<ListView>(w.content_mut(), LIST).expect("the list is still there");
    let r = lv.base().rect;
    assert_eq!((r.w, r.h), (380, 250), "the main area takes the new room");
    // on_stretch moved the bar to the new right edge and grew the LAST column
    assert_eq!(lv.columns()[0].w, 180, "the first column is untouched");
    assert_eq!(lv.columns()[1].w, 180, "the last column grew by dw");
    let bar = lv
        .base()
        .children
        .first()
        .expect("a list has a scrollbar")
        .base()
        .rect;
    assert_eq!(bar, Rect::new(380 - Scrollbar::W - 1, 1, Scrollbar::W, 248));
}

#[test]
fn reflow_moves_what_is_below_the_list_down() {
    let th = Theme::default();
    let mut w = window_with_list(&th);
    w.resize(400, 340);
    let c = w.content_mut();
    let btn = kdx_ui::widgets::find(c, OK).unwrap().base().rect;
    let lbl = kdx_ui::widgets::find(c, NAME).unwrap().base().rect;
    assert_eq!(btn.y, 266, "the button moved down with the list");
    assert_eq!(lbl.y, 296);
    assert_eq!(btn.x, 8, "and not sideways");
}

#[test]
fn shrinking_past_the_minimum_does_not_invert_the_list() {
    // The condition that a "make it bigger" test never reaches. `min_w`/`min_h`
    // are 180/90, so this asks for less than the window will accept.
    let th = Theme::default();
    let mut w = window_with_list(&th);
    w.resize(40, 20);
    assert_eq!(
        (w.rect().w, w.rect().h),
        (w.min_w, w.min_h),
        "the window refuses to go below its own minimum"
    );
    let lv = widget_mut::<ListView>(w.content_mut(), LIST).unwrap();
    let r = lv.base().rect;
    // FINDING, reported rather than fixed: `reflow` subtracts the FULL height
    // the window lost from the main area, even though the window stopped at
    // `min_h` — so a 240-tall window dragged to its 90-tall minimum leaves the
    // list exactly 0 pixels tall while the button and label below it are still
    // drawn. Nothing breaks: every primitive no-ops on an empty rect, which the
    // port contract calls for by name and which is why this is a layout
    // question rather than a crash. The Python does the same. Clamping the main
    // area to a minimum, or deriving `min_h` from the content, is a design
    // decision for the application slice and not something to invent here.
    assert!(r.w > 0, "the width still survives: {r:?}");
    assert!(r.h >= 0, "and the height does not go inside out: {r:?}");
    assert!(
        lv.visible_rows() >= 1,
        "there is always at least one row of room"
    );
    // and the whole thing still paints at that size
    let mut s = NullSurface::new(1.0);
    draw_tree(w.content_mut(), &mut s, Point::default(), &ctx(&th));
}

#[test]
fn a_text_area_is_a_main_area_too() {
    // `Role::List | Role::TextBox` is the reflow test, and only `list.rs`
    // supplies either. A compose window is the TextBox half.
    let th = Theme::default();
    let mut w = Window::new(1, Rect::new(0, 0, 300, 240), "Compose");
    let ta = TextArea::new(AREA, Rect::new(8, 8, 280, 180));
    w.content_mut().base_mut().add(Box::new(ta));
    w.content_mut().base_mut().add(Box::new(Button::new(
        OK,
        Point::new(8, 196),
        80,
        "Send",
        &th,
    )));
    w.resize(360, 300);
    let r = kdx_ui::widgets::find(w.content_mut(), AREA)
        .unwrap()
        .base()
        .rect;
    assert_eq!((r.w, r.h), (340, 240));
}

#[test]
fn the_biggest_real_list_is_the_one_the_desktop_finds() {
    // `largest_of_role` is how arrow keys reach a list without clicking a row
    // first. Two real lists, and the bigger one must win.
    let th = Theme::default();
    let mut w = Window::new(1, Rect::new(0, 0, 400, 300), "Files");
    let mut small = ListView::new(
        200,
        Rect::new(8, 8, 100, 60),
        vec![Column::new("A", 80)],
        &th,
    );
    small.set_rows(rows(3), vec![]);
    let mut big = ListView::new(
        201,
        Rect::new(8, 80, 380, 200),
        vec![Column::new("B", 300)],
        &th,
    );
    big.set_rows(rows(30), vec![]);
    w.content_mut().base_mut().add(Box::new(small));
    w.content_mut().base_mut().add(Box::new(big));
    assert_eq!(largest_of_role(w.content_mut(), Role::List), Some(201));
}

// --- Desktop routing into a real list --------------------------------------

#[test]
fn arrow_keys_with_nothing_focused_reach_the_active_windows_list() {
    // "arrow keys should work on the window you are looking at without having
    // to click a row first."
    let th = Theme::default();
    let mut d = WindowSet::new(640, 480);
    d.add_window(window_with_list(&th));
    let mut ev = Vec::new();
    d.set_focus(None);
    d.on_key(1, Key::Down, None, Mods::default(), &ctx(&th), &mut ev);
    let lv = widget_mut::<ListView>(d.window_mut(1).unwrap().content_mut(), LIST).unwrap();
    assert_eq!(lv.selected(), Some(0));
    assert!(ev.contains(&Event::new(LIST, EventKind::Selected(0))));
}

#[test]
fn enter_falls_through_to_the_default_button_when_the_list_declines_it() {
    // The whole point of `on_key` returning a bool. A list with no selection
    // has nothing to activate and says so, and only then does the window's
    // default button fire.
    let th = Theme::default();
    let mut d = WindowSet::new(640, 480);
    d.add_window(window_with_list(&th));
    let mut ev = Vec::new();
    d.set_focus(Some(LIST));

    d.on_key(1, Key::Enter, None, Mods::default(), &ctx(&th), &mut ev);
    assert_eq!(
        ev,
        vec![Event::new(OK, EventKind::Clicked)],
        "nothing selected: the default button gets it"
    );

    // With a row selected the list consumes it and the button must NOT fire.
    ev.clear();
    widget_mut::<ListView>(d.window_mut(1).unwrap().content_mut(), LIST)
        .unwrap()
        .set_selected(Some(3));
    d.on_key(1, Key::Enter, None, Mods::default(), &ctx(&th), &mut ev);
    assert_eq!(ev, vec![Event::new(LIST, EventKind::Activated(3))]);
}

#[test]
fn a_text_area_swallows_enter_so_the_default_button_stays_quiet() {
    // The case the Haxial documentation describes: "If you pressed the main
    // Enter/Return key and it did nothing, it is probably because the window is
    // allowing new lines to be typed into text boxes."
    let th = Theme::default();
    let mut d = WindowSet::new(640, 480);
    let mut w = Window::new(1, Rect::new(0, 0, 300, 240), "Compose");
    w.content_mut()
        .base_mut()
        .add(Box::new(TextArea::new(AREA, Rect::new(8, 8, 280, 150))));
    w.content_mut().base_mut().add(Box::new(
        Button::new(OK, Point::new(8, 166), 80, "Send", &th).default(true),
    ));
    d.add_window(w);
    let mut ev = Vec::new();
    d.set_focus(Some(AREA));
    d.on_key(1, Key::Enter, None, Mods::default(), &ctx(&th), &mut ev);
    assert!(
        !ev.contains(&Event::new(OK, EventKind::Clicked)),
        "the compose box takes the Return: {ev:?}"
    );
    let ta = widget_mut::<TextArea>(d.window_mut(1).unwrap().content_mut(), AREA).unwrap();
    assert_eq!(ta.lines().len(), 2);
}

#[test]
fn the_wheel_bubbles_out_of_the_window_into_the_list_under_the_pointer() {
    let th = Theme::default();
    let mut d = WindowSet::new(640, 480);
    d.add_window(window_with_list(&th));
    let mut ev = Vec::new();
    // A point inside the list, which sits at window (0,0) + content + (8, 8).
    d.on_wheel(1, Point::new(60, 80), 3, &ctx(&th), &mut ev);
    let lv = widget_mut::<ListView>(d.window_mut(1).unwrap().content_mut(), LIST).unwrap();
    assert_eq!(lv.top(), 3);
}

#[test]
fn route_wheel_declines_when_nothing_under_the_pointer_wants_it() {
    // The other half: a label is not scrollable, and the notch must not be
    // silently eaten.
    let th = Theme::default();
    let mut w = Window::new(1, Rect::new(0, 0, 300, 240), "Plain");
    w.content_mut()
        .base_mut()
        .add(Box::new(Label::new(NAME, Point::new(8, 8), "nothing here")));
    let wanted = route_wheel(
        w.content_mut(),
        Point::new(20, 20),
        Point::default(),
        3,
        &ctx(&th),
        &mut Vec::new(),
    );
    assert!(!wanted);
}

// --- theme.rs <-> list.rs --------------------------------------------------

#[test]
fn retheme_moves_a_label_inside_a_window_but_never_a_row_style() {
    // Two claims in one, and they are the two halves of `theme.py::retheme`:
    // a widget BUILT with a colour must follow the theme, and a row style must
    // not, because it is a user's own colour and not decoration.
    let before = Theme::default();
    let mut after = before.clone();
    after.text = Color(0x00_FF00);

    let mut w = Window::new(1, Rect::new(0, 0, 300, 240), "Users");
    w.content_mut().base_mut().add(Box::new(
        Label::new(NAME, Point::new(8, 8), "hello").color(before.text),
    ));
    let mut lv = ListView::new(
        LIST,
        Rect::new(8, 30, 280, 150),
        vec![Column::new("N", 200)],
        &before,
    );
    lv.set_rows(
        rows(2),
        vec![
            RowStyle {
                // Deliberately the theme's own text colour, which is exactly
                // the collision that made this a bug: a user who picked white
                // would have been repainted green along with the label.
                fg: Some(before.text),
                ..RowStyle::default()
            },
            RowStyle::default(),
        ],
    );
    w.content_mut().base_mut().add(Box::new(lv));

    let moved = retheme(w.content_mut(), &before, &after);
    assert!(moved > 0, "at least the label's colour moved");

    // The row style did not move.
    let lv = widget_mut::<ListView>(w.content_mut(), LIST).unwrap();
    assert_eq!(
        lv.styles()[0].fg,
        Some(before.text),
        "a user's own colour must survive a theme change"
    );

    // And the whole retheme'd tree still draws.
    let mut s = NullSurface::new(1.0);
    draw_tree(w.content_mut(), &mut s, Point::default(), &ctx(&after));
}

// --- the whole stack draws -------------------------------------------------

#[test]
fn a_client_of_real_windows_draws_without_panicking_at_every_scale() {
    // The integration example makes the picture; this makes sure the path it
    // takes cannot panic at a scale nobody looked at. It goes through the
    // contact sheet, which is the only path that draws every window at once —
    // the running client draws them one at a time, into one surface each.
    let th = Theme::default();
    for scale in [0.75f32, 1.0, 1.5, 2.0, 3.0] {
        let mut ui = kdx_ui::app::Ui::new(640, 480);
        *ui.theme_mut() = th.clone();
        ui.set_clock(Some(0.0));
        ui.set_scale(scale);
        ui.windows_mut().add_window(window_with_list(&th));
        let mut w2 = Window::new(2, Rect::new(200, 100, 300, 200), "Chat");
        let mut ta = TextArea::new(AREA, Rect::new(8, 8, 280, 100));
        ta.set_text("the quick brown fox jumps over the lazy dog and keeps going");
        w2.content_mut().base_mut().add(Box::new(ta));
        ui.windows_mut().add_window(w2);
        let buf = ui.render_sheet(None);
        assert_eq!(buf.w, (640.0 * ui.user_scale()).round() as u32, "scale {scale}");
        assert!(buf.px.iter().any(|&p| p != 0), "scale {scale} drew nothing");
        // And one window on its own, which is what the client actually does.
        let one = ui.render_window(2, None);
        assert!(one.px.iter().any(|&p| p != 0), "scale {scale} drew no window");
    }
}

#[test]
fn a_click_lands_on_the_same_list_row_at_every_scale() {
    // The scaling seam, checked through a real list: input is divided by the
    // same factor the surface multiplies by, so the row under the cursor must
    // not depend on the scale.
    //
    // The point is in the WINDOW's client coordinates now, and the `title_h`
    // term that used to be in it is gone with the title bar we used to draw.
    let th = Theme::default();
    for scale in [1.0f32, 1.5, 2.0, 3.0] {
        let mut ui = kdx_ui::app::Ui::new(640, 480);
        *ui.theme_mut() = th.clone();
        ui.set_scale(scale);
        ui.windows_mut().add_window(window_with_list(&th));
        ui.render_window(1, None); // the list needs one paint before it is clicked
        let mut ev = Vec::new();
        // A logical point in the third row of the list, converted to physical
        // and back through the app's own input path.
        let row_y = 8 + th.row_h + 1 + 2 * th.row_h + 4;
        let p = ui.logical(1, 40.0 * scale as f64, row_y as f64 * scale as f64);
        ui.mouse_down(1, p, MouseButton::Primary, &mut ev);
        let lv =
            widget_mut::<ListView>(ui.windows_mut().window_mut(1).unwrap().content_mut(), LIST)
                .unwrap();
        assert_eq!(
            lv.selected(),
            Some(2),
            "scale {scale} landed on the wrong row"
        );
    }
}
