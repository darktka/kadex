//! Resizable columns, before and after — the picture the unit tests cannot be.
//!
//! Two copies of one file list. The left is at its declared widths; the right
//! is the same list after a synthetic drag of the first column's divider,
//! driven through the very `on_mouse_down`/`on_mouse_move`/`on_mouse_up` a real
//! pointer would. It exists to show two things a hash cannot: that the header
//! titles and the row cells still line up after the reflow, and that a cell too
//! wide for its narrowed column ellipsises rather than bleeds into its
//! neighbour.
//!
//! Headless. Run with
//!
//! ```text
//! cargo run -p kdx-ui --example shot_resize
//! ```

use kdx_ui::list::{Cell, Column, ListView};
use kdx_ui::widgets::{Ctx, MouseButton};
use kdx_ui::{Point, Rect, Theme, Widget};

fn table(th: &Theme, id: kdx_ui::WidgetId) -> ListView {
    let mut lv = ListView::new(
        id,
        Rect::new(0, 0, 300, 190),
        vec![
            Column::new("Name", 150),
            Column::new("Size", 70),
            Column::new("Kind", 60),
        ],
        th,
    );
    let rows = [
        ("a report with a rather long name.txt", "12,904", "text"),
        ("photo.png", "1,204,880", "image"),
        ("notes.md", "812", "text"),
        ("archive-of-everything.zip", "44,102,220", "zip"),
        ("readme", "96", "text"),
    ];
    lv.set_rows(
        rows.iter()
            .map(|(n, s, k)| vec![Cell::from(*n), Cell::from(*s), Cell::from(*k)])
            .collect(),
        vec![],
    );
    lv
}

fn main() {
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust27/ours-resizable-columns.png");
    if let Some(dir) = out.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let th = Theme::default();
    let cx = Ctx { theme: &th, now: 0.0 };

    // The right-hand copy, dragged: grab column 0's right edge (x = 4 + 150 =
    // 154) in the header band and pull it 70px left, narrowing "Name" so its
    // long first cell must ellipsise.
    let mut dragged = table(&th, 2);
    let mut ev = Vec::new();
    let o = Point::default();
    dragged.on_mouse_down(Point::new(154, 3), o, MouseButton::Primary, &cx, &mut ev);
    dragged.on_mouse_move(Point::new(84, 3), o, &cx, &mut ev);
    dragged.on_mouse_up(Point::new(84, 3), o, MouseButton::Primary, &cx, &mut ev);

    let mut plain = table(&th, 1);

    let buf = kdx_ui::raster::render_to_buffer(632, 206, 1.0, |s| {
        s.clear(th.chrome);
        kdx_ui::widgets::draw_tree(&mut plain, s, Point::new(8, 8), &cx);
        kdx_ui::widgets::draw_tree(&mut dragged, s, Point::new(324, 8), &cx);
    });
    let _ = buf.write_png(&out);
    println!(
        "wrote {} ({}x{}, hash 0x{:016x}); Name width now {}px",
        out.display(),
        buf.w,
        buf.h,
        buf.hash(),
        dragged.columns()[0].w,
    );
}
