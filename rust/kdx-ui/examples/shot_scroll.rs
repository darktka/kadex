//! The horizontal scrollbar: hidden when the columns fit, shown when they do
//! not, and carrying the cells with it when dragged.
//!
//! Three copies of one table. Left: the columns fit the view, so there is no
//! horizontal bar — only the ever-present vertical one. Middle: the first
//! column has been dragged wide enough that the set overflows, so the bar
//! appears along the bottom and the vertical bar shortens to leave the corner.
//! Right: the same, scrolled two notches right through `on_wheel_h`, so the
//! left columns have slid off and the header still lines up with its cells.
//!
//! Headless. Run with
//!
//! ```text
//! cargo run -p kdx-ui --example shot_scroll
//! ```

use kdx_ui::list::{Cell, Column, ListView};
use kdx_ui::widgets::{Ctx, MouseButton};
use kdx_ui::{Point, Rect, Theme, Widget};

fn table(th: &Theme, id: kdx_ui::WidgetId) -> ListView {
    let mut lv = ListView::new(
        id,
        Rect::new(0, 0, 300, 190),
        // 100 + 60 + 75 + 40 = 275, inside the ~285px the 300-wide view leaves
        // beside its vertical bar — so the first copy shows no horizontal bar.
        vec![
            Column::new("Name", 100),
            Column::new("Size", 60),
            Column::new("Modified", 75),
            Column::new("Kind", 40),
        ],
        th,
    );
    let rows = [
        ("report.txt", "12,904", "2026-08-01", "text"),
        ("photo.png", "1,204,880", "2026-07-19", "image"),
        ("notes.md", "812", "2026-08-20", "text"),
        ("archive.zip", "44,102,220", "2026-06-02", "zip"),
        ("readme", "96", "2026-08-26", "text"),
    ];
    lv.set_rows(
        rows.iter()
            .map(|(n, s, m, k)| {
                vec![
                    Cell::from(*n),
                    Cell::from(*s),
                    Cell::from(*m),
                    Cell::from(*k),
                ]
            })
            .collect(),
        vec![],
    );
    lv
}

fn main() {
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust27/ours-horizontal-scroll.png");
    if let Some(dir) = out.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let th = Theme::default();
    let cx = Ctx { theme: &th, now: 0.0 };
    let o = Point::default();
    let mut ev = Vec::new();

    // Middle: widen "Name" from 100 to ~320 by grabbing its divider (x = 4 +
    // 100 = 104) and pulling right, so the four columns overflow the 300px view.
    let mut wide = table(&th, 2);
    wide.on_mouse_down(Point::new(104, 3), o, MouseButton::Primary, &cx, &mut ev);
    wide.on_mouse_move(Point::new(324, 3), o, &cx, &mut ev);
    wide.on_mouse_up(Point::new(324, 3), o, MouseButton::Primary, &cx, &mut ev);

    // Right: the same table, scrolled two notches right. A paint runs first so
    // sync_bar has decided the overflow the wheel then acts on.
    let mut scrolled = table(&th, 3);
    scrolled.on_mouse_down(Point::new(104, 3), o, MouseButton::Primary, &cx, &mut ev);
    scrolled.on_mouse_move(Point::new(324, 3), o, &cx, &mut ev);
    scrolled.on_mouse_up(Point::new(324, 3), o, MouseButton::Primary, &cx, &mut ev);

    let mut fits = table(&th, 1);

    let buf = kdx_ui::raster::render_to_buffer(956, 206, 1.0, |s| {
        s.clear(th.chrome);
        kdx_ui::widgets::draw_tree(&mut fits, s, Point::new(8, 8), &cx);
        kdx_ui::widgets::draw_tree(&mut wide, s, Point::new(324, 8), &cx);
        // Paint the third once to settle its overflow, then scroll and it is
        // painted again by draw_tree below.
        kdx_ui::widgets::draw_tree(&mut scrolled, s, Point::new(640, 8), &cx);
        scrolled.on_wheel_h(6, &cx, &mut ev);
        kdx_ui::widgets::draw_tree(&mut scrolled, s, Point::new(640, 8), &cx);
    });
    let _ = buf.write_png(&out);
    println!(
        "wrote {} ({}x{}, hash 0x{:016x})",
        out.display(),
        buf.w,
        buf.h,
        buf.hash(),
    );
}
