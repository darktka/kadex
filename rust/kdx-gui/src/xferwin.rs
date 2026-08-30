//! The transfers window: one row per transfer, across every server.
//!
//! Global, not per-server. A transfer holds its own §7.4 connection and its own
//! key and outlives the control window it was started from, so a list keyed by
//! server would either hide half of them or need one window per server showing
//! one row each. `kdx_gui.py::transfers_window` is global for the same reason
//! and `self.transfers` is a single list; that part of the Python is right and
//! is ported unchanged.
//!
//! # The one property this file exists to keep
//!
//! **A repaint costs a row diff, and the row diff is the drawing.** [`rows`] is
//! pure — no `Ui`, no theme, no side effect — and `Client::poll_transfers`
//! compares its output against the last one it drew. That is deliberate and it
//! is not merely tidy: if the "did anything visible change" test were a
//! separate computation it could disagree with what is on screen, and the
//! failure mode of disagreeing is a progress bar that stops moving.
//!
//! Because the cells hold a **whole percent** and a [`human_size`], a 3 GB
//! download changes them at most 101 times from end to end, and not at all
//! while the window is shut. See `transfer.rs`'s module doc for the whole
//! chain; the quantisation is here, at the consumer, which is where it costs
//! the transfer thread nothing.
//!
//! # Progress is a bar and not a number
//!
//! `Cell::Progress` exists for this window. `widgets.py::ListView.paint`:
//! *"A transfer list is unreadable as a column of percentages."*
//!
//! # No Pause
//!
//! The Python has Pause and Resume. Neither is built, and this is a deliberate
//! drop rather than a deferral (app contract §2.4): a paused **download** must
//! restart from zero — §7.4 gives 412 no offset the server honours — so Pause
//! is Cancel with a longer name; and a paused **upload** holds the whole file
//! and an open socket for as long as the person forgets about it, which is the
//! one resource this client cannot afford to leave lying around. **Retry** is
//! the honest button: for an upload it re-sends the 415 and continues from the
//! 416 offset, which is a real resume, and for a download it starts over, which
//! is what [`Transfer::resume_note`] has always said out loud.
//!
//! # Ported versus invented
//!
//! Ported from `kdx_gui.py`: the window's size and position, the five columns
//! and their widths, the button row, the `(no transfers yet)` placeholder row
//! (`_refresh_transfers`), and `_selected_transfer`'s "select a transfer first"
//! answers. Invented here: [`rows`] being pure and being the diff key;
//! [`note_for`], which says where a partial file is and what Retry will do,
//! because the Python's note line only ever said what it was about to try; and
//! Clear refusing to touch a running transfer.

use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, Label};
use kdx_ui::window::Window;
use kdx_ui::{Event, EventKind, Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::text::{self, CLIP_CELL};
use crate::transfer::{human_size, Dir, Phase, Transfer, TransferId};

// =============================================================================
// Ids
// =============================================================================

/// The window. Global, so its id is a constant and not a function of a server.
pub const WIN: WidgetId = ids::TRANSFERS_WIN;

const LIST: WidgetId = WIN + 0x01;
const NOTE: WidgetId = WIN + 0x02;
const BTN: WidgetId = WIN + 0x10;

/// How wide the id block is; the next global window starts one block later, so
/// the window and everything in it answer `true` to [`owns`].
///
/// Taken from `ids` rather than written out again: `ids.rs` asserts at compile
/// time that `NEWS_WIN == TRANSFERS_WIN + SERVER_STRIDE`, so borrowing the same
/// constant is what makes [`owns`] stop exactly where the next window starts.
/// A local `0x0001_0000` would agree today and go on agreeing silently after
/// somebody moved the blocks apart.
const BLOCK: WidgetId = ids::SERVER_STRIDE;

/// The button row, in order. `transfers_window`'s, minus Pause and Resume.
pub const BUTTONS: [&str; 4] = ["Retry", "Cancel", "Clear", "Close"];

fn btn(i: usize) -> WidgetId {
    BTN + i as WidgetId
}

fn btn_of(id: WidgetId) -> Option<usize> {
    let n = id.checked_sub(BTN)? as usize;
    (n < BUTTONS.len()).then_some(n)
}

/// Does this id belong to the transfers window? The shell routes with this
/// rather than listing every child of a window it does not build.
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + BLOCK).contains(&id)
}

// =============================================================================
// Layout
// =============================================================================

// Client size, not outer: the OS draws the frame. Folded from the old
// 560x250 outer by (-2, -title_h-2).
const WIN_W: i32 = 558;
const WIN_H: i32 = 230;
const ORIGIN: Point = Point::new(300, 400);
const LIST_RECT: Rect = Rect::new(6, 6, 546, 150);
const NOTE_AT: Point = Point::new(6, 162);
const BTN_Y: i32 = 180;
const BTN_W: i32 = 74;
const BTN_GAP: i32 = 80;

/// Small enough to be got out of the way, big enough that the button row and
/// two rows of list survive it. Below this the window would be four buttons
/// and nothing else, which is not a smaller version of this window.
///
/// Client pixels, folded from the old 400x170 outer by (-2, -title_h-2).
const MIN_W: i32 = 398;
const MIN_H: i32 = 150;

// =============================================================================
// What a click means
// =============================================================================

/// The indices are into the `&[Transfer]` this module was given, which is
/// `ListView`'s own convention: *every index that leaves this widget is an
/// index into `rows` as it was given to us*.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    None,
    Cancel(usize),
    Retry(usize),
    Clear,
    Close,
    /// A second-click on the list asked for commands.
    ///
    /// `id` is the [`TransferId`] under the pointer, resolved HERE rather than
    /// carried as a row: the list is rebuilt whenever a transfer finishes or a
    /// `Clear` lands, so the row a menu was opened on can be somebody else's
    /// file by the time an item is picked. `serverwin`'s user list states the
    /// rule; a transfer list moves for the same reason.
    ///
    /// `row` travels too, because `menu::transfers_context_menu` greys
    /// `Resume` and `Cancel` rather than dropping them when there is no row.
    Context {
        at: Point,
        row: Option<usize>,
        id: Option<TransferId>,
    },
    /// Say this on the window's own note line. The shell echoes it; nothing
    /// here writes a widget outside [`refresh`], [`set_rows`] and
    /// [`set_status`].
    Status(String),
}

// =============================================================================
// The four steps: build, register (the shell's), update, close (the shell's)
// =============================================================================

/// Build the window and put it on the window set.
///
/// **Never registers itself** (app contract §3.2): `Client::show` is the only
/// place raise-or-build is written.
pub fn open(ui: &mut Ui, ts: &[Transfer], ev: &mut Vec<Event>) -> WidgetId {
    if ui.windows().window(WIN).is_some() {
        ui.windows_mut().raise_window(WIN, ev);
        refresh(ui, WIN, ts);
        return WIN;
    }
    let th = ui.theme().clone();
    let mut win = Window::new(
        WIN,
        Rect::new(ORIGIN.x, ORIGIN.y, WIN_W, WIN_H),
        "Kadex File Transfers",
    );
    win.min_w = MIN_W;
    win.min_h = MIN_H;

    // The `↕` column is 24 px because it holds one arrow. Widths are
    // `transfers_window`'s, which were chosen against a real list of transfers
    // and are not worth re-deriving.
    let list = ListView::new(
        LIST,
        LIST_RECT,
        vec![
            Column::new("\u{2195}", 24),
            Column::new("Name", 190),
            Column::new("Size", 66),
            Column::new("Progress", 90),
            Column::new("Status", 150),
        ],
        &th,
    );

    // Built WITH an explicit colour. A `Label` with `color: None` says
    // "whatever the theme calls text", which `retheme` has nothing to move and
    // a later red error message has nothing to recolour (app contract §3.2).
    let note = Label::new(NOTE, NOTE_AT, "")
        .color(th.text_dim)
        .font(th.font_small)
        .max_w(WIN_W - 10);

    let c = win.content_mut().base_mut();
    c.add(Box::new(list));
    c.add(Box::new(note));
    for (i, text) in BUTTONS.iter().enumerate() {
        c.add(Box::new(Button::new(
            btn(i),
            Point::new(6 + i as i32 * BTN_GAP, BTN_Y),
            BTN_W,
            *text,
            &th,
        )));
    }

    ui.windows_mut().add_window(win);
    refresh(ui, WIN, ts);
    WIN
}

/// Is it on screen? The window set is the authority, never a remembered flag.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Copy the whole list onto the window.
///
/// The `window_mut` on the first line is the **only** "is it on screen?" test
/// in this file (app contract §3.3); nothing here may decide that an event does
/// not matter.
pub fn refresh(ui: &mut Ui, win: WidgetId, ts: &[Transfer]) {
    set_rows(ui, win, rows(ts));
}

/// The pre-computed rows, which is what `poll_transfers` has already diffed.
///
/// Split from [`refresh`] so the per-frame path never builds the rows twice:
/// `poll_transfers` builds them to compare, and hands the same value here.
pub fn set_rows(ui: &mut Ui, win: WidgetId, rows: Vec<(Vec<Cell>, RowStyle)>) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let Some(lv) = widget_mut::<ListView>(w.content_mut(), LIST) else {
        return;
    };
    let (cells, styles): (Vec<_>, Vec<_>) = rows.into_iter().unzip();
    lv.set_rows(cells, styles);
}

/// The window was dragged: give the note line the width it now has.
///
/// **This is the whole of this window's layout, and it is one widget, because
/// `Window::reflow` does the rest.** The `ListView` is the only `Role::List`
/// child, so reflow makes it the main area and grows it, moves the note and
/// the button row down with it, and `ListView::on_stretch` widens the last
/// column. What reflow cannot know is [`Label::max_w`], which is the width the
/// label ellipsises at and which was set once, at [`open`], from `WIN_W`.
///
/// Leaving it stale is visible and was found by looking at a screen
/// (`captures/rust10/gui-transfers-narrow.png`, before this existed): dragged
/// to [`MIN_W`] the note kept a 548-pixel budget inside a 388-pixel panel, so
/// instead of ending in an ellipsis it ran off the edge and was cut mid-word
/// by the content clip. A sentence that says *where the partial file
/// is* losing its last third without saying so is the failure this function
/// exists to stop.
pub fn relayout(ui: &mut Ui, win: WidgetId) {
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let inner = (w.content_mut().base().rect.w - 2 * NOTE_AT.x).max(0);
    if let Some(l) = widget_mut::<Label>(w.content_mut(), NOTE) {
        // Rebuilt rather than adjusted, because `Label::max_w` is a consuming
        // builder with no setter and `kdx-ui` is not this slice's to change.
        // A `Label` is its id, its origin, its text and four presentation
        // fields, so writing a fresh one over it is the same object with one
        // number different — and every one of those fields is named right
        // here, next to the `open` that first set them, so the two cannot
        // quietly drift apart. `Label::set_max_w` is named in the report as
        // the one-line seam that would make this an assignment.
        //
        // The origin is read back off the widget and NOT taken from
        // [`NOTE_AT`]: `Window::reflow` has already moved the note down to
        // follow the list it sits under, and rebuilding at the constant would
        // put it back where a 250-pixel-tall window wanted it — which in a
        // 170-pixel one is off the bottom, and the note simply vanishes. That
        // is what the first version of this function did, and the screenshot
        // is how it was caught.
        let at = Point::new(l.base().rect.x, l.base().rect.y);
        *l = Label::new(NOTE, at, l.text().to_string())
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(inner);
    }
}

/// Say something on the window's own note line.
pub fn set_status(ui: &mut Ui, win: WidgetId, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), NOTE) {
        l.set_text(text.to_string());
    }
}

// =============================================================================
// Rows — pure, and the diff key
// =============================================================================

/// One row per transfer. **Pure**: no `Ui`, no theme, no clock, no disk.
///
/// Every value in a row is quantised to what a person can actually read — a
/// whole percent and a [`human_size`] — so the row changes about a hundred
/// times over a transfer of any size at all. That is the whole no-repaint-per-
/// block property, and because this function *is* the drawing it cannot drift
/// from it.
///
/// The `RowStyle`s come back default. This window has no per-row colour: a
/// failure is said in words in the Status column and again in the note line,
/// which survives a theme with no red in it and reads the same to somebody who
/// cannot tell the two colours apart.
pub fn rows(ts: &[Transfer]) -> Vec<(Vec<Cell>, RowStyle)> {
    if ts.is_empty() {
        // `_refresh_transfers`'s placeholder: a list with nothing in it should
        // say so rather than look like a drawing failure.
        return vec![(
            vec![
                Cell::from(""),
                Cell::from("(no transfers yet)"),
                Cell::from(""),
                Cell::from(""),
                Cell::from(""),
            ],
            RowStyle::default(),
        )];
    }
    ts.iter()
        .map(|t| {
            (
                vec![
                    Cell::from(t.dir.arrow()),
                    // Peer-supplied: this is a 401 listing's name or a local
                    // leaf. Clipped at the `Cell`, with the cap named here,
                    // which is app contract §4's rule.
                    Cell::from(text::clip(&t.name, CLIP_CELL)),
                    Cell::from(human_size(t.size)),
                    Cell::Progress(quantised(t)),
                    Cell::from(text::clip(&status_of(t), CLIP_CELL)),
                ],
                RowStyle::default(),
            )
        })
        .collect()
}

/// Are two row sets the same picture?
///
/// `RowStyle` is not `PartialEq` and `kdx-ui` is off-limits this slice, so the
/// tuple cannot be compared with `==`. Comparing the cells is comparing
/// everything this window draws, because [`rows`] hands back a default
/// `RowStyle` for every row and says so — if that ever stops being true, this
/// function is where it has to change, and it is one function.
pub fn rows_eq(a: &[(Vec<Cell>, RowStyle)], b: &[(Vec<Cell>, RowStyle)]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.0 == y.0)
}

/// The fraction, rounded down to a whole percent.
///
/// Down, not nearest: a bar that shows 100% while bytes are still moving is the
/// one reading a person acts on by closing the window.
fn quantised(t: &Transfer) -> f32 {
    let pct = (t.fraction() * 100.0).floor().clamp(0.0, 100.0);
    pct / 100.0
}

/// The Status cell. Short enough for a 150 px column; the sentence is in
/// [`note_for`].
fn status_of(t: &Transfer) -> String {
    match (&t.phase, t.dir) {
        (Phase::Opening, _) => "opening the link".to_string(),
        (Phase::Running, _) => "running".to_string(),
        (Phase::Done, Dir::Down) => "saved".to_string(),
        (Phase::Done, Dir::Up) => "sent".to_string(),
        (Phase::Cancelled, _) => "cancelled".to_string(),
        (Phase::Failed(why), _) => format!("failed: {why}"),
    }
}

/// The whole sentence for the note line: what happened, where the bytes are,
/// and what Retry would do.
///
/// This is the answer to *"a transfer that fails mid-way must be reported in
/// the window, not swallowed"*. The Status cell carries the failure so it
/// cannot be missed in a list of ten; this carries the part that does not fit
/// in 150 pixels — including, for a cancelled or failed download, **where the
/// partial file is**, which the Python never said anywhere.
pub fn note_for(t: &Transfer) -> String {
    let name = text::clip(&t.name, CLIP_CELL);
    match (&t.phase, t.dir) {
        (Phase::Opening, _) => format!("{name}: opening a transfer link"),
        (Phase::Running, _) => format!(
            "{name}: {} of {}",
            human_size(t.done_now()),
            human_size(t.size)
        ),
        (Phase::Done, Dir::Down) => format!("{name} saved to {}", t.local.display()),
        (Phase::Done, Dir::Up) => format!("{name} sent, {}", human_size(t.size)),
        (Phase::Cancelled, Dir::Down) | (Phase::Failed(_), Dir::Down) => format!(
            "{name} stopped after {}; the partial file is {} and Retry {}",
            human_size(t.done_now()),
            crate::transfer::part_path(&t.local).display(),
            t.resume_note()
        ),
        (Phase::Cancelled, Dir::Up) | (Phase::Failed(_), Dir::Up) => format!(
            "{name} stopped after {}; the local file is untouched and Retry {}",
            human_size(t.done_now()),
            t.resume_note()
        ),
    }
}

// =============================================================================
// Events
// =============================================================================

/// Which row is selected, if it is a real one.
///
/// Returns `None` for the placeholder row as well as for no selection: with an
/// empty list there is a row on screen and nothing behind it, and an index into
/// nothing is how a Cancel button cancels somebody else's transfer.
fn selected(ui: &mut Ui, ts: &[Transfer]) -> Option<usize> {
    let w = ui.windows_mut().window_mut(WIN)?;
    let lv = widget_mut::<ListView>(w.content_mut(), LIST)?;
    let i = lv.selected()?;
    (i < ts.len()).then_some(i)
}

/// One widget event becomes one [`Action`].
///
/// An enum and never a closure: the toolkit has no callbacks, so a window is
/// built by one function and read by another (app contract §3.2).
pub fn on_event(ui: &mut Ui, ts: &[Transfer], e: &Event) -> Action {
    match (&e.kind, e.id) {
        // Handled here rather than left to the shell, because the shell's
        // `WindowResized` arm dispatches on `ids::block_of`, which answers only
        // for the per-server blocks — a global window's resize reaches this
        // function or it reaches nothing. Calling [`relayout`] from here keeps
        // that fact in the file that knows the layout; the function stays
        // public so a shell that would rather call it directly still can.
        (EventKind::WindowResized, WIN) => {
            relayout(ui, WIN);
            Action::None
        }
        (EventKind::Selected(_), LIST) | (EventKind::Activated(_), LIST) => match selected(ui, ts) {
            Some(i) => Action::Status(note_for(&ts[i])),
            None => Action::None,
        },
        // `row` is filtered through the same bound [`selected`] applies: with
        // an empty list there is a placeholder row on screen and nothing behind
        // it, and an index into nothing is how a Cancel cancels somebody else's
        // transfer.
        (EventKind::ContextRequested { row, at }, LIST) => {
            let row = row.filter(|i| *i < ts.len());
            Action::Context {
                at: *at,
                row,
                id: row.map(|i| ts[i].id),
            }
        }
        (EventKind::Clicked, id) => match btn_of(id) {
            Some(0) => match selected(ui, ts) {
                Some(i) => resume_action(ts, i),
                None => Action::Status("select a stopped transfer to retry".to_string()),
            },
            Some(1) => match selected(ui, ts) {
                Some(i) => cancel_action(ts, i),
                None => Action::Status("select a transfer to cancel".to_string()),
            },
            Some(2) => Action::Clear,
            Some(3) => Action::Close,
            _ => Action::None,
        },
        _ => Action::None,
    }
}

/// What `Retry` — the vendor's `Resume` — amounts to for `ts[i]`.
///
/// `transfer_resume`'s guard, kept: restarting a transfer that is still moving
/// would open a second link for the same file and let two threads write one
/// `.part`.
///
/// Public and a function of the slice rather than of the widget, because there
/// are now TWO doors into it — the Retry button and the context menu's
/// `Resume` — and a guard written twice is a guard that comes apart. The name
/// is peer text off a 401 or a local path, so it goes through [`text::clip`]
/// before it reaches a status line that measures it.
pub fn resume_action(ts: &[Transfer], i: usize) -> Action {
    match ts.get(i) {
        None => Action::Status("that transfer is no longer in the list".to_string()),
        Some(t) if t.running() => Action::Status(format!(
            "{} is still running",
            text::clip(&t.name, CLIP_CELL)
        )),
        Some(_) => Action::Retry(i),
    }
}

/// What `Cancel` amounts to for `ts[i]`. See [`resume_action`] for why this is
/// a function and not two copies of an arm.
pub fn cancel_action(ts: &[Transfer], i: usize) -> Action {
    match ts.get(i) {
        None => Action::Status("that transfer is no longer in the list".to_string()),
        Some(t) if t.running() => Action::Cancel(i),
        Some(t) => Action::Status(format!(
            "{} is already finished",
            text::clip(&t.name, CLIP_CELL)
        )),
    }
}

/// Which transfers a Clear leaves behind: the ones that are still moving.
///
/// The Python's Clear is `self.transfers.clear()`, which throws away the live
/// ones too — they keep running with no row, so the only way to cancel one
/// afterwards is to quit the client. **A Clear that killed live transfers
/// because they were in the same list would be a different command with the
/// same name**, so this one only removes what has stopped.
pub fn clear(ts: &mut Vec<Transfer>) -> usize {
    let before = ts.len();
    ts.retain(|t| t.running());
    before - ts.len()
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transfer::Transfer;
    use std::path::PathBuf;
    use std::sync::atomic::Ordering;

    fn t(dir: Dir, name: &str, size: u64) -> Transfer {
        Transfer::new(
            1,
            1,
            dir,
            name.to_string(),
            vec![name.to_string()],
            PathBuf::from("/tmp").join(name),
            size,
        )
    }

    /// The whole no-repaint-per-block property, provable with no screen and no
    /// socket: the row is unchanged for a sub-percent advance and changed at
    /// the boundary.
    #[test]
    fn a_row_changes_at_the_percent_and_not_before() {
        let mut one = t(Dir::Down, "big.bin", 1_000_000);
        one.phase = Phase::Running;
        let ts = vec![one];
        ts[0].done.store(10_000, Ordering::Relaxed); // exactly 1%
        let at_one = rows(&ts);
        for extra in [1u64, 100, 5_000, 9_999] {
            ts[0].done.store(10_000 + extra, Ordering::Relaxed);
            assert!(
                rows_eq(&at_one, &rows(&ts)),
                "{extra} more bytes must not repaint the window"
            );
        }
        ts[0].done.store(20_000, Ordering::Relaxed); // 2%
        assert!(!rows_eq(&at_one, &rows(&ts)), "the percent boundary repaints");
    }

    /// A 3 GB download costs at most this many repaints from end to end.
    #[test]
    fn a_huge_transfer_costs_about_a_hundred_repaints() {
        let mut one = t(Dir::Down, "huge.iso", 3_000_000_000);
        one.phase = Phase::Running;
        let ts = vec![one];
        let mut seen = 0usize;
        let mut last = rows(&ts);
        // Sampled every 64 KiB, which is what `Download::stream_to` hands the
        // sink: 45,776 samples, and the row may change at most 101 times.
        let mut at = 0u64;
        while at < 3_000_000_000 {
            at += 64 << 10;
            ts[0].done.store(at.min(3_000_000_000), Ordering::Relaxed);
            let now = rows(&ts);
            if !rows_eq(&last, &now) {
                seen += 1;
                last = now;
            }
        }
        assert!(seen <= 101, "{seen} repaints for one transfer");
        assert!(seen >= 99, "{seen} repaints is too few to be a progress bar");
    }

    #[test]
    fn the_size_cell_and_the_bar_are_what_a_person_reads() {
        let mut one = t(Dir::Up, "notes.txt", 200_003);
        one.phase = Phase::Running;
        let ts = vec![one];
        ts[0].done.store(100_001, Ordering::Relaxed);
        let r = rows(&ts);
        assert_eq!(r[0].0[0], Cell::from("\u{2191}"));
        assert_eq!(r[0].0[1], Cell::from("notes.txt"));
        assert_eq!(r[0].0[2], Cell::from("195.3K"));
        // Floored, never rounded up.
        assert_eq!(r[0].0[3], Cell::Progress(0.49));
        assert_eq!(r[0].0[4], Cell::from("running"));
    }

    #[test]
    fn an_empty_list_says_so_rather_than_looking_broken() {
        let r = rows(&[]);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].0[1], Cell::from("(no transfers yet)"));
    }

    #[test]
    fn a_failure_reaches_the_row_and_the_note_and_names_the_partial_file() {
        let mut one = t(Dir::Down, "report.pdf", 900);
        one.done.store(400, Ordering::Relaxed);
        one.phase = Phase::Failed("the server sent 400 of the 900 bytes".to_string());
        let r = rows(std::slice::from_ref(&one));
        assert!(r[0].0[4].as_str().starts_with("failed: "), "{:?}", r[0].0[4]);
        let note = note_for(&one);
        assert!(note.contains("report.pdf.part"), "{note}");
        assert!(note.contains("restarts from the beginning"), "{note}");
    }

    #[test]
    fn a_cancelled_upload_says_the_local_file_is_untouched() {
        let mut one = t(Dir::Up, "notes.txt", 900);
        one.done.store(400, Ordering::Relaxed);
        one.phase = Phase::Cancelled;
        let note = note_for(&one);
        assert!(note.contains("untouched"), "{note}");
        assert!(note.contains("continues where it stopped"), "{note}");
    }

    #[test]
    fn clear_leaves_the_running_ones_alone() {
        let mut ts = vec![
            t(Dir::Down, "a", 10),
            t(Dir::Down, "b", 10),
            t(Dir::Up, "c", 10),
        ];
        ts[0].phase = Phase::Done;
        ts[1].phase = Phase::Running;
        ts[2].phase = Phase::Failed("x".to_string());
        assert_eq!(clear(&mut ts), 2);
        assert_eq!(ts.len(), 1);
        assert_eq!(ts[0].name, "b");
    }

    #[test]
    fn a_peer_supplied_name_is_clipped_before_it_is_measured() {
        // 65,535 bytes is what a `u16be` length can declare; a 401's name is
        // capped at 255 by its own `u8`, and neither number may reach
        // `fit_text` at its wire length.
        let one = t(Dir::Down, &"\u{e9}".repeat(4000), 10);
        let r = rows(std::slice::from_ref(&one));
        assert!(r[0].0[1].as_str().chars().count() <= CLIP_CELL + 1);
        assert!(r[0].0[1].as_str().ends_with('\u{2026}'));
    }

    #[test]
    fn the_id_block_is_the_windows_own_and_nobody_elses() {
        assert!(owns(WIN));
        assert!(owns(LIST));
        assert!(owns(NOTE));
        assert!(owns(btn(BUTTONS.len() - 1)));
        assert!(!owns(WIN - 1));
        assert!(!owns(WIN + BLOCK));
        assert_eq!(btn_of(btn(2)), Some(2));
        assert_eq!(btn_of(BTN + BUTTONS.len() as WidgetId), None);
    }
}
