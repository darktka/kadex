//! Appearance — wear a `.hap` theme from 2004.
//!
//! Ported from `impl/kdx_gui.py`'s appearance window (2443). **The hard half was
//! already here**: `kdx-ui`'s `hap::parse`, `hap::to_theme`,
//! `hap::list_appearances` and `theme::retheme` were written and tested in the
//! toolkit slice and have had no caller since. What was missing was a window.
//!
//! # Retheming is not repainting
//!
//! A [`Theme`] is read when a widget is **built**, not when it is drawn: a
//! `Button` copies the colours it needs into itself. So replacing `Ui`'s theme
//! recolours nothing already on screen, and `theme::retheme` exists for exactly
//! that — it walks every open window and rewrites the values that still match
//! the old theme's, leaving anything a caller had set by hand alone. Both
//! themes have to be in hand at once, which is why applying one is a
//! before/after pair rather than a single assignment.
//!
//! # The folder is typed, not fixed
//!
//! `~/.kdx/appearances` is only the default. The hundred-odd themes the KDX
//! community made ship inside the vendor's own install, and the Python's window
//! has a folder field so somebody can point at
//! `SharedSupport/prefix/drive_c/KDX Client/Appearances` and wear one. Dropping
//! the field would mean copying files around to use the themes that already
//! exist on the disk, so it is kept.
//!
//! # A theme that will not load must not leave a black window
//!
//! A `.hap` comes from wherever somebody found it, and half of one is a palette
//! with no colours in it. `list_appearances` therefore skips what it cannot
//! read rather than failing, and applying a theme that turns out to be
//! unreadable leaves the current one on and says so on the window's own line.
//! The alternative is a client rendered unreadable with no way back — because
//! the way back is a control that has just become invisible.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use kdx_ui::app::Ui;
use kdx_ui::hap::{self, Appearance};
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::theme::Theme;
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Panel, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::store;
use crate::text as gtext;

const WIN: WidgetId = ids::APPEARANCE_WIN;
const A_FOLDER: WidgetId = WIN + 0x01;
const A_LOOK: WidgetId = WIN + 0x02;
const A_LIST: WidgetId = WIN + 0x03;
const A_STATUS: WidgetId = WIN + 0x04;
const A_USE: WidgetId = WIN + 0x05;
const A_DEFAULT: WidgetId = WIN + 0x06;
const A_CLOSE: WidgetId = WIN + 0x07;

const W: i32 = 620;
const H: i32 = 360;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

thread_local! {
    /// What the list is showing, in its order. The window is a singleton, so
    /// one slot is enough; it is cleared when the window closes so a stale row
    /// index cannot be applied.
    static FOUND: RefCell<Vec<Appearance>> = const { RefCell::new(Vec::new()) };
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// What to call an appearance on the status line: its name, and its author if
/// it names one.
///
/// **The `by` is not added twice.** A `.hap`'s author field is free text
/// somebody typed in 2003; none of the vendor's 37 begins with a bare "by",
/// though several begin with "original msstyle by", and a file written tomorrow
/// may say anything. The first picture taken of this window read *wearing
/// Alternate Romp by by Haxial* — out of the description field, which the
/// parser was reporting as the author until `hap.rs` was corrected.
fn credit(ap: &Appearance) -> String {
    let author = ap.author.trim();
    if author.is_empty() {
        return ap.name.clone();
    }
    let lower = author.to_ascii_lowercase();
    match lower.strip_prefix("by ") {
        // Their words kept, our word dropped: "by  Haxial" stays as they wrote
        // it rather than being reflowed.
        Some(_) => format!("{} {author}", ap.name),
        None => format!("{} by {author}", ap.name),
    }
}

/// The theme in row `row`, over `base`, and what to call it.
///
/// Re-parsed from the path rather than kept from the listing: between the
/// listing and the click, the file may have been replaced, and wearing the
/// bytes that are there now is both cheap and the honest answer.
pub fn theme_at(row: usize, base: &Theme) -> Result<(Theme, String, PathBuf), String> {
    let ap = FOUND
        .with(|f| f.borrow().get(row).cloned())
        .ok_or_else(|| "nothing selected".to_string())?;
    let fresh = hap::parse(&ap.path).map_err(|e| format!("{}: {e}", ap.path.display()))?;
    Ok((hap::to_theme(&fresh, base), credit(&fresh), ap.path))
}

/// The same for a path that did not come from the list — what the saved
/// setting holds at startup.
pub fn theme_at_path(path: &Path, base: &Theme) -> Result<(Theme, String), String> {
    let ap = hap::parse(path).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok((hap::to_theme(&ap, base), credit(&ap)))
}

pub fn open(ui: &mut Ui, wearing: Option<&str>, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let dir = store::appearances_dir();
    let mut win = Window::new(WIN, Rect::new(240, 110, W, H), "Kadex Appearance");
    win.min_w = 380;
    win.min_h = 260;
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut()
            .add(Box::new(Label::new(WIN + 0x40, Point::new(10, 12), "Folder:").color(th.text)));
        c.base_mut().add(Box::new(
            TextField::new(A_FOLDER, Point::new(66, 8), W - 66 - 104, &th)
                .text(dir.to_string_lossy().to_string())
                .submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            A_LOOK,
            Point::new(W - 100, 8),
            90,
            "Look",
            &th,
        )));
        c.base_mut().add(Box::new(ListView::new(
            A_LIST,
            Rect::new(6, 38, W - 12, H - 38 - 78),
            vec![
                Column::new("Appearance", 170),
                Column::new("By", 110),
                // The fourth string in the file, and the reason there are four
                // columns here rather than the Python's three: 71 of the
                // vendor's 108 name no author at all, and most of THOSE put the
                // credit in the description — "by Haxial", "Color Scheme
                // designed by Krizmo", "made by ThePretender". A window showing
                // only the author field would have looked, correctly but
                // uselessly, as though two thirds of the corpus were anonymous.
                Column::new("About", 180),
                Column::new("Colours", 140),
            ],
            &th,
        )));
        c.base_mut().add(Box::new(
            Label::new(
                A_STATUS,
                Point::new(10, H - 68),
                match wearing {
                    Some(w) => format!("wearing {w}"),
                    None => "wearing the Kadex default".to_string(),
                },
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 20),
        ));
        c.base_mut().add(Box::new(
            Button::new(A_USE, Point::new(6, H - 44), 120, "Use Selected", &th).default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            A_DEFAULT,
            Point::new(132, H - 44),
            120,
            "Kadex Default",
            &th,
        )));
        c.base_mut().add(Box::new(Button::new(
            A_CLOSE,
            Point::new(W - 96, H - 44),
            86,
            "Close",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    fill(ui);
    ui.windows_mut().set_focus(Some(A_LIST));
    id
}

/// Re-read the typed folder and put what is in it on the list.
pub fn fill(ui: &mut Ui) {
    let dir = folder(ui).unwrap_or_else(store::appearances_dir);
    let found = hap::list_appearances(&dir);
    let n = found.len();
    let rows: Vec<Vec<Cell>> = if found.is_empty() {
        vec![vec![
            Cell::Text("(no .hap files in that folder)".to_string()),
            Cell::Text(String::new()),
            Cell::Text(String::new()),
            Cell::Text(String::new()),
        ]]
    } else {
        found
            .iter()
            .map(|a| {
                vec![
                    Cell::Text(gtext::clip(&a.name, gtext::CLIP_CELL)),
                    Cell::Text(gtext::clip(&a.author, gtext::CLIP_CELL)),
                    // One line of it: a description is free text, and several
                    // run to four lines with a URL at the end — which a row half
                    // a line high cannot show and must not try to.
                    Cell::Text(gtext::clip(
                        a.description.lines().next().unwrap_or_default(),
                        gtext::CLIP_CELL,
                    )),
                    // The two colours that decide what the client will look
                    // like: the face everything is drawn on and the title bar.
                    Cell::Text(format!(
                        "{} / {}",
                        a.palette[hap::SLOT_FACE].to_hex(),
                        a.palette[hap::SLOT_TITLE].to_hex()
                    )),
                ]
            })
            .collect()
    };
    let styles = vec![RowStyle::default(); rows.len()];
    FOUND.with(|f| *f.borrow_mut() = found);
    if let Some(w) = ui.windows_mut().window_mut(WIN) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), A_LIST) {
            lv.set_rows(rows, styles);
        }
    }
    set_status(
        ui,
        &if n == 0 {
            format!("no .hap files in {}", dir.display())
        } else {
            format!(
                "{n} appearance{} — double-click one to wear it",
                if n == 1 { "" } else { "s" }
            )
        },
    );
}

/// The folder as typed, trimmed. `None` when the field is empty or gone.
fn folder(ui: &Ui) -> Option<PathBuf> {
    let w = ui.windows().window(WIN)?;
    let t = find(&w.content, A_FOLDER)?
        .as_any()
        .downcast_ref::<TextField>()?
        .value()
        .trim()
        .to_string();
    (!t.is_empty()).then(|| PathBuf::from(t))
}

pub fn set_status(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), A_STATUS) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

/// What the shell should do about a click in here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// Re-read the folder.
    Look,
    /// Wear the theme in this row.
    Use(usize),
    /// Go back to the theme the client ships with.
    Default,
    Close,
}

pub fn on_event(ui: &Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, A_CLOSE) => Action::Close,
        (EventKind::Clicked, A_LOOK) => Action::Look,
        (EventKind::Submitted, A_FOLDER) => Action::Look,
        (EventKind::Clicked, A_DEFAULT) => Action::Default,
        (EventKind::Clicked, A_USE) => selected(ui).map(Action::Use).unwrap_or(Action::None),
        (EventKind::Activated(row), A_LIST) => Action::Use(*row),
        _ => Action::None,
    }
}

/// Whether a row index names an appearance — the "(no .hap files…)" row is a
/// message, not a theme, and double-clicking it must do nothing.
pub fn is_row(row: usize) -> bool {
    FOUND.with(|f| row < f.borrow().len())
}

/// Forget the listing. Called when the window closes so a row index kept by
/// nobody cannot outlive what it pointed at.
pub fn forget() {
    FOUND.with(|f| f.borrow_mut().clear());
}

fn selected(ui: &Ui) -> Option<usize> {
    let w = ui.windows().window(WIN)?;
    find(&w.content, A_LIST)?
        .as_any()
        .downcast_ref::<ListView>()?
        .selected()
}
