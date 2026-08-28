//! The two big widgets: [`ListView`] and [`TextArea`].
//!
//! Both are ports of `impl/kdxui/widgets.py` (`ListView`, lines 687-1046, and
//! `TextArea`, lines 481-686). They live in their own module rather than in
//! `widgets.rs` for the reason the port contract gives: between them they are
//! two thirds of the toolkit's behaviour, they are the only two widgets with a
//! cache computed during `paint` and read during input, and they are the only
//! two the window layout treats specially (`Role::List` and `Role::TextBox`).
//!
//! # What they share, and why it is worth naming
//!
//! Both keep a cache that only `paint` can build, because building it needs a
//! [`Surface`] to measure with and `paint` is the only method that has one:
//! `ListView` syncs its scrollbar there, `TextArea` computes its soft-wrap
//! segments there. That carries an ordering dependency — **input arriving
//! before the first paint must not assume the cache exists** — and both guard
//! for it exactly as the Python does with `TextArea.on_mouse_down`'s
//! `if not segs`.
//!
//! Both slice text by **characters**, never by bytes. A KDX nickname is
//! latin-1 off the wire and can carry anything; a byte slice through `Ärger`
//! panics.

use std::rc::Rc;

use crate::surface::{Anchor, IndexedImage, Point, Rect, Surface};
use crate::theme::{Color, FontSpec, Theme};
use crate::widgets::{
    fit_text, hit_base, Base, Ctx, Event, EventKind, Key, Mods, MouseButton, Role, Scrollbar,
    Widget, WidgetId, DOUBLE_CLICK_S,
};

// --- character slicing -----------------------------------------------------
//
// Local copies of `widgets.rs`'s private helpers. Duplicated rather than made
// public there because they are four lines each and widening another agent's
// public surface to save eight lines is the wrong trade.

/// `s[from..to]` in CHARACTERS, clamped. Never panics on a multi-byte string.
fn char_slice(s: &str, from: usize, to: usize) -> &str {
    let mut it = s.char_indices().map(|(i, _)| i);
    let a = it.clone().nth(from).unwrap_or(s.len());
    let b = it.nth(to).unwrap_or(s.len());
    &s[a.min(s.len())..b.max(a).min(s.len())]
}

fn char_len(s: &str) -> usize {
    s.chars().count()
}

// --- cells and rows --------------------------------------------------------

/// One cell of one row.
///
/// A `Progress` cell is drawn as a bar, not as a number, and that is a decision
/// worth keeping: `widgets.py::ListView.paint` says *"A transfer list is
/// unreadable as a column of percentages."* Clamped to `0.0..=1.0` at paint,
/// not at construction, because a transfer that reports 1.02 through rounding
/// should draw a full bar rather than be rejected.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    Text(String),
    Progress(f32),
}

impl Cell {
    /// The text of a `Text` cell; `""` for a `Progress` one.
    pub fn as_str(&self) -> &str {
        match self {
            Cell::Text(t) => t,
            Cell::Progress(_) => "",
        }
    }
}

impl From<&str> for Cell {
    fn from(s: &str) -> Cell {
        Cell::Text(s.to_string())
    }
}

impl From<String> for Cell {
    fn from(s: String) -> Cell {
        Cell::Text(s)
    }
}

impl From<f32> for Cell {
    fn from(f: f32) -> Cell {
        Cell::Progress(f)
    }
}

/// Per-row decoration, all of it optional.
///
/// The Python passed a `dict` per row; a struct of `Option`s says the same
/// thing and the compiler checks the key names.
#[derive(Clone, Debug, Default)]
pub struct RowStyle {
    /// The row's own foreground, as a KDX user picks for themselves.
    pub fg: Option<Color>,
    /// The row's own background, likewise.
    pub bg: Option<Color>,
    pub font: Option<FontSpec>,
    /// Drawn small at the left of the first column.
    pub icon: Option<Rc<IndexedImage>>,
    /// How many leading CHARACTERS keep the plain colour and font; the style
    /// starts after them.
    ///
    /// A chat line is "who: what", and the styling belongs to what they said,
    /// not to their name (`widgets.py::ListView.set_rows`). Characters, so
    /// slice with `char_indices` — a non-ASCII nickname is exactly where a byte
    /// slice panics.
    pub plain_upto: usize,
}

/// A column: its heading and its width in logical pixels.
#[derive(Clone, Debug)]
pub struct Column {
    pub title: String,
    pub w: i32,
}

impl Column {
    pub fn new(title: impl Into<String>, w: i32) -> Column {
        Column {
            title: title.into(),
            w,
        }
    }
}

// --- ListView --------------------------------------------------------------

/// Column list with selection — the workhorse of the KDX UI.
///
/// # Row indices leaving this widget
///
/// `widgets.py::ListView`, verbatim, because getting it wrong means acting on
/// the wrong user: *sorting and filtering change WHICH rows are drawn and in
/// what order, never the row list itself: callers index their own data by row
/// number, so every index that leaves this widget is an index into `rows` as it
/// was given to us.* Every [`EventKind::Selected`] and [`EventKind::Activated`]
/// this emits, and everything [`ListView::selected`] returns, is such an index.
/// The display order lives in the private `view`, and nothing outside sees it.
///
/// # Its scrollbar shares its id, deliberately
///
/// The Python wired the bar with an `on_scroll` closure that reached back into
/// the list. With callbacks gone (port contract §6.5) there is nothing to reach
/// back with, and the bar cannot be given an id of its own without inventing an
/// id-allocation policy that the application would then have to avoid.
///
/// So the bar is built with **the list's own `WidgetId`**. Three things fall
/// out of it, all of them wanted:
///
/// * a [`EventKind::Scrolled`] from the bar arrives carrying the id of the list
///   that scrolled, which is the only id the application ever knew about;
/// * `find`/`locate_mut` check self before children, so a lookup by that id
///   always resolves to the `ListView` and never to its bar;
/// * because a lookup resolves to the list, the window set routes the whole drag
///   here, and this widget forwards it to the bar itself (see `on_mouse_down`).
pub struct ListView {
    base: Base,
    columns: Vec<Column>,
    rows: Vec<Vec<Cell>>,
    styles: Vec<RowStyle>,
    selected: Option<usize>,
    top: i32,
    row_h: i32,
    headers: bool,
    /// Row indices, in display order. See the type doc.
    view: Vec<usize>,
    sort_col: Option<usize>,
    sort_desc: bool,
    filter: String,
    /// `true` when `base.children[0]` is the scrollbar.
    has_bar: bool,
    /// The last `top` this widget pushed into the bar. When the bar reports a
    /// different one it moved on its own and we adopt it — the compare-and-adopt
    /// that replaces the Python's `on_scroll` callback.
    bar_pushed: i32,
    /// (row, time) of the last click, for the double-click test.
    ///
    /// An instance field. In the Python this is a *class* attribute
    /// (`widgets.py:690`), so its initial value is shared by every list ever
    /// made; harmless in practice because the first assignment shadows it per
    /// instance, but not what was meant.
    last_click: (Option<usize>, f64),
    /// A live column drag: `(column, pointer-x at grab, column width at grab)`.
    ///
    /// Set when a press lands on a column boundary in the header band and read
    /// on every move until the release. The vendor's lists resize this way; the
    /// toolkit had fixed widths and only [`ListView::on_stretch`] to grow the
    /// last one with the window.
    resize: Option<(usize, i32, i32)>,
    /// `true` once a person has dragged a column boundary. A window whose
    /// relayout recomputes proportional widths on every resize (`rooms.rs`,
    /// `files.rs`) reads this to leave a hand-sized list alone — touching a
    /// divider is the opt-out from automatic layout, exactly as it is in the
    /// vendor's client.
    user_sized: bool,
    /// Horizontal scroll offset in PIXELS — what `top` is in rows. Non-zero
    /// only when the columns are wider than the view (which today happens when
    /// a column has been dragged wide, or a table simply has more columns than
    /// fit).
    left: i32,
    /// The last `left` pushed into the horizontal bar, for the same
    /// compare-and-adopt `bar_pushed` does for the vertical one.
    hbar_pushed: i32,
    /// Whether the columns overflow the view, decided in `sync_bar` and read by
    /// paint, hit-testing and `visible_rows`. The horizontal bar shows exactly
    /// when this is true.
    hbar_on: bool,
}

impl ListView {
    /// How near a boundary the pointer must be to grab it, in logical pixels.
    /// Small on purpose: a wider zone eats the header click that sorts the
    /// column next to the divider.
    const GRAB: i32 = 4;
    /// The narrowest a column may be dragged, matching [`ListView::on_stretch`]'s
    /// floor for the last column so the two agree.
    const MIN_COL_W: i32 = 20;
    /// Pixels the horizontal scroll moves per wheel notch — roughly three text
    /// columns, the mirror of the vertical wheel's "a notch is three rows".
    const H_WHEEL_STEP: i32 = 24;

    pub fn new(id: WidgetId, rect: Rect, columns: Vec<Column>, th: &Theme) -> ListView {
        let mut lv = ListView {
            base: Base::new(id, rect),
            columns,
            rows: Vec::new(),
            styles: Vec::new(),
            selected: None,
            top: 0,
            row_h: th.row_h,
            headers: true,
            view: Vec::new(),
            sort_col: None,
            sort_desc: false,
            filter: String::new(),
            has_bar: false,
            bar_pushed: 0,
            last_click: (None, 0.0),
            resize: None,
            user_sized: false,
            left: 0,
            hbar_pushed: 0,
            hbar_on: false,
        };
        lv.attach_bar();
        lv
    }

    /// A chat log wants no header band.
    pub fn headers(mut self, on: bool) -> ListView {
        self.headers = on;
        self
    }

    pub fn scrollbar(mut self, on: bool) -> ListView {
        if on {
            self.attach_bar();
        } else {
            self.base.children.clear();
            self.has_bar = false;
        }
        self
    }

    /// A list showing 32x32 user icons needs rows tall enough to draw them at
    /// their own size; shrinking a KDX icon to 18 pixels loses it.
    pub fn row_h(mut self, h: i32) -> ListView {
        self.row_h = h.max(1);
        self
    }

    fn attach_bar(&mut self) {
        if self.has_bar {
            return;
        }
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        // Two bars, both sharing the list's id (see the type doc): the vertical
        // one at the right edge as children[0], the horizontal one along the
        // bottom as children[1]. The horizontal starts hidden — `sync_bar`
        // shows it only when the columns overflow.
        let vbar = Scrollbar::new(
            self.base.id,
            Point::new(w - Scrollbar::W - 1, 1),
            h - 2,
        );
        let mut hbar = Scrollbar::horizontal(
            self.base.id,
            Point::new(1, h - Scrollbar::W - 1),
            w - 2,
        );
        hbar.base_mut().visible = false;
        self.base.children.clear();
        self.base.children.push(Box::new(vbar));
        self.base.children.push(Box::new(hbar));
        self.has_bar = true;
    }

    fn bar(&self) -> Option<&Scrollbar> {
        if !self.has_bar {
            return None;
        }
        self.base.children.first()?.as_any().downcast_ref()
    }

    fn bar_mut(&mut self) -> Option<&mut Scrollbar> {
        if !self.has_bar {
            return None;
        }
        self.base.children.first_mut()?.as_any_mut().downcast_mut()
    }

    fn hbar(&self) -> Option<&Scrollbar> {
        if !self.has_bar {
            return None;
        }
        self.base.children.get(1)?.as_any().downcast_ref()
    }

    fn hbar_mut(&mut self) -> Option<&mut Scrollbar> {
        if !self.has_bar {
            return None;
        }
        self.base.children.get_mut(1)?.as_any_mut().downcast_mut()
    }

    fn bar_w(&self) -> i32 {
        if self.has_bar {
            Scrollbar::W
        } else {
            0
        }
    }

    /// The height the horizontal bar reserves along the bottom — `W` when it is
    /// showing, else nothing.
    fn hbar_h(&self) -> i32 {
        if self.has_bar && self.hbar_on {
            Scrollbar::W
        } else {
            0
        }
    }

    /// The total pixel span of the columns — where the last cell's right edge
    /// falls, measured from the same `at.x + 4` the paint and hit-tests start
    /// from. The left pad is deliberately left out: the column-width functions
    /// (`rooms::columns`, `files::columns`) already reserve the scrollbar's
    /// width, so a table that fits should read as fitting, and the bar should
    /// appear only when the columns genuinely run past the view — after a drag,
    /// most often.
    fn content_w(&self) -> i32 {
        self.columns.iter().map(|c| c.w).sum()
    }

    /// The header band keeps the theme height even when rows are taller.
    fn header_h(&self, th: &Theme) -> i32 {
        if self.headers {
            th.row_h
        } else {
            0
        }
    }

    /// Width available to cells — the scrollbar owns the right edge.
    fn inner_w(&self) -> i32 {
        self.base.rect.w - 2 - self.bar_w()
    }

    /// How many rows fit below the header — what auto-scroll needs to know.
    ///
    /// Takes no theme, because the header height it subtracts is the theme's
    /// `row_h` and the contract's signature has no `&Theme` to read it from.
    /// The band is one theme row tall and `row_h` defaults to the theme's, so
    /// this is exact for every list that does not override `row_h`, and one row
    /// pessimistic for a tall-row list whose theme row is shorter. Pessimistic
    /// is the safe direction: it never claims more room than exists.
    pub fn visible_rows(&self) -> i32 {
        let hh = if self.headers { self.row_h } else { 0 };
        1.max((self.base.rect.h - hh - 2 - self.hbar_h()) / self.row_h)
    }

    pub fn set_rows(&mut self, rows: Vec<Vec<Cell>>, styles: Vec<RowStyle>) {
        self.rows = rows;
        self.styles = styles;
        if let Some(sel) = self.selected {
            if sel >= self.rows.len() {
                self.selected = None;
            }
        }
        self.rebuild_view();
    }

    pub fn rows(&self) -> &[Vec<Cell>] {
        &self.rows
    }

    pub fn styles(&self) -> &[RowStyle] {
        &self.styles
    }

    pub fn selected(&self) -> Option<usize> {
        self.selected
    }

    pub fn set_selected(&mut self, i: Option<usize>) {
        self.selected = match i {
            Some(i) if i < self.rows.len() => Some(i),
            Some(_) => None,
            None => None,
        };
    }

    /// Click a header to sort by it; click again to reverse.
    pub fn set_sort(&mut self, col: Option<usize>) {
        if col == self.sort_col {
            self.sort_desc = !self.sort_desc;
        } else {
            self.sort_col = col;
            self.sort_desc = false;
        }
        self.rebuild_view();
    }

    pub fn sort(&self) -> (Option<usize>, bool) {
        (self.sort_col, self.sort_desc)
    }

    /// *"you can type into a list … and then all items in the list are hidden
    /// except for those that contain the text you typed"* — the Haxial
    /// documentation, and only lists WITH headers filter, because a chat log is
    /// prose, not a list of items.
    pub fn set_filter(&mut self, text: &str) {
        self.filter = text.to_string();
        self.rebuild_view();
    }

    pub fn filter(&self) -> &str {
        &self.filter
    }

    pub fn top(&self) -> i32 {
        self.top
    }

    pub fn scroll_to_bottom(&mut self) {
        self.top = 0.max(self.view.len() as i32 - self.visible_rows());
        self.sync_bar();
    }

    pub fn columns_mut(&mut self) -> &mut Vec<Column> {
        &mut self.columns
    }

    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    /// Whether a person has hand-sized the columns by dragging a divider. A
    /// relayout that assigns proportional widths should skip the assignment
    /// when this is true and leave the widths where the drag left them.
    pub fn user_sized(&self) -> bool {
        self.user_sized
    }

    /// The display order, for tests and for anything that wants to know what is
    /// on screen. Indices into `rows`.
    pub fn view(&self) -> &[usize] {
        &self.view
    }

    // --- view, sorting, filtering ---

    /// The sort key for row `i` in column `col`.
    ///
    /// `widgets.py::ListView._rebuild_view.key`, ported exactly: numbers sort as
    /// numbers so an ID column of 2, 10 does not read 10, 2 just because it is
    /// drawn as text. `(0, value, "")` when the text parses as a float after
    /// stripping commas, `(1, 0.0, lowercased)` otherwise.
    ///
    /// Two small fidelity notes. Python's `float()` strips surrounding
    /// whitespace and Rust's `parse` does not, so the text is trimmed first.
    /// And `f64::total_cmp` is used rather than `partial_cmp`, which makes the
    /// comparator total whatever arrives — a cell of `"NaN"` parses, and a
    /// panicking sort on user data is not acceptable.
    fn sort_key(&self, i: usize, col: usize) -> (u8, f64, String) {
        match self.rows[i].get(col) {
            Some(Cell::Progress(f)) => (0, *f as f64, String::new()),
            Some(Cell::Text(t)) => match t.replace(',', "").trim().parse::<f64>() {
                Ok(v) => (0, v, String::new()),
                Err(_) => (1, 0.0, t.to_lowercase()),
            },
            None => (1, 0.0, String::new()),
        }
    }

    fn rebuild_view(&mut self) {
        let mut idx: Vec<usize> = (0..self.rows.len()).collect();
        if !self.filter.is_empty() {
            let f = self.filter.to_lowercase();
            idx.retain(|&i| {
                self.rows[i]
                    .iter()
                    .any(|c| c.as_str().to_lowercase().contains(&f))
            });
        }
        if let Some(col) = self.sort_col {
            let desc = self.sort_desc;
            let mut keyed: Vec<((u8, f64, String), usize)> =
                idx.iter().map(|&i| (self.sort_key(i, col), i)).collect();
            // A stable sort, like Python's: rows whose keys tie keep the order
            // they arrived in, under `reverse` as well.
            keyed.sort_by(|a, b| {
                let o =
                    a.0 .0
                        .cmp(&b.0 .0)
                        .then(a.0 .1.total_cmp(&b.0 .1))
                        .then_with(|| a.0 .2.cmp(&b.0 .2));
                if desc {
                    o.reverse()
                } else {
                    o
                }
            });
            idx = keyed.into_iter().map(|(_, i)| i).collect();
        }
        self.view = idx;
        // A selected row the filter just hid is no longer selected: a menu
        // acting on a row nobody can see would be a trap.
        if let Some(sel) = self.selected {
            if !self.view.contains(&sel) {
                self.selected = None;
            }
        }
        self.top = self
            .top
            .min(0.max(self.view.len() as i32 - self.visible_rows()));
        self.sync_bar();
    }

    /// Push (total, page, top) into the bar, having first adopted any movement
    /// the bar made on its own. See the type doc for why this replaces a
    /// callback.
    fn sync_bar(&mut self) {
        // Horizontal overflow is decided first because it steals a row of
        // height from the vertical page. `inner_w` already excludes the
        // ever-present vertical bar, so this compares like with like.
        self.hbar_on = self.has_bar && self.headers && self.content_w() > self.inner_w();

        // --- vertical: adopt any movement the bar made, then re-push ---
        let (total, page) = (self.view.len() as i32, self.visible_rows());
        let pushed = self.bar_pushed;
        let mut adopted = None;
        if let Some(bar) = self.bar() {
            if bar.top() != pushed {
                adopted = Some(bar.top());
            }
        }
        if let Some(t) = adopted {
            self.top = t.clamp(0, 0.max(total - page));
        }
        let top = self.top;
        self.bar_pushed = top;

        // --- horizontal: the same compare-and-adopt, in pixels ---
        let (hspan, hpage) = (self.content_w(), self.inner_w());
        let hpushed = self.hbar_pushed;
        let mut hadopted = None;
        if let Some(hb) = self.hbar() {
            if hb.top() != hpushed {
                hadopted = Some(hb.top());
            }
        }
        if let Some(l) = hadopted {
            self.left = l;
        }
        self.left = self.left.clamp(0, 0.max(hspan - hpage));
        let left = self.left;
        self.hbar_pushed = left;

        // --- geometry and ranges: the two bars share the bottom-right corner,
        // so each is shortened by the other's thickness when both show ---
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        let vbar_len = h - 2 - self.hbar_h();
        let hbar_len = w - 2 - self.bar_w();
        let hbar_on = self.hbar_on;
        if let Some(bar) = self.bar_mut() {
            bar.base_mut().rect = Rect::new(w - Scrollbar::W - 1, 1, Scrollbar::W, vbar_len);
            bar.set_range(total, page, top);
        }
        if let Some(hb) = self.hbar_mut() {
            hb.base_mut().rect = Rect::new(1, h - Scrollbar::W - 1, hbar_len, Scrollbar::W);
            hb.base_mut().visible = hbar_on;
            hb.set_range(hspan, hpage, left);
        }
    }

    // --- hit testing ---

    /// The row index (into `rows`) under `py`, or `None` past the end.
    ///
    /// `origin` is this widget's own ABSOLUTE origin, not its parent's.
    fn row_at(&self, py: i32, at: Point, th: &Theme) -> Option<usize> {
        let base = at.y + self.header_h(th) + 1;
        // div_euclid, not `/`: a click above the first row must floor to a
        // negative row rather than truncate toward zero and land on row 0.
        let pos = self.top + (py - base).div_euclid(self.row_h);
        if pos < 0 {
            return None;
        }
        self.view.get(pos as usize).copied()
    }

    /// Which column boundary the pointer is within grabbing distance of, if
    /// any — the column whose *right* edge is under `p`, so a drag resizes the
    /// column to the left of the divider (the vendor's rule, and everyone's).
    ///
    /// Only in the header band, only when the list has headers, and never the
    /// scrollbar's own edge: a list without a header row is prose or a plain
    /// name column, and neither invites a divider. The last column's right edge
    /// counts, which is how a person widens the rightmost column past the view.
    fn edge_at(&self, p: Point, at: Point, th: &Theme) -> Option<usize> {
        let hh = self.header_h(th);
        if !self.headers || !(at.y < p.y && p.y < at.y + hh) {
            return None;
        }
        let mut cx = at.x + 4;
        for (j, c) in self.columns.iter().enumerate() {
            cx += c.w;
            if (p.x - cx).abs() <= Self::GRAB {
                return Some(j);
            }
        }
        None
    }

    /// Which column header was clicked, if any.
    fn header_at(&self, p: Point, at: Point, th: &Theme) -> Option<usize> {
        let hh = self.header_h(th);
        if !self.headers || !(at.y < p.y && p.y < at.y + hh) {
            return None;
        }
        let mut cx = at.x + 4;
        for (j, c) in self.columns.iter().enumerate() {
            if cx <= p.x && p.x < cx + c.w {
                return Some(j);
            }
            cx += c.w;
        }
        None
    }

    fn bar_rect(&self, at: Point) -> Option<Rect> {
        let bar = self.bar()?;
        Some(bar.base().rect.at(at))
    }

    /// The horizontal bar's rect, but only while it is showing — a hidden bar
    /// must not swallow a click meant for the row beneath it.
    fn hbar_rect(&self, at: Point) -> Option<Rect> {
        if !self.hbar_on {
            return None;
        }
        let hb = self.hbar()?;
        Some(hb.base().rect.at(at))
    }

    /// Move the selection by `delta` positions in the DISPLAY order, and scroll
    /// to keep it in view. `widgets.py::ListView._step`.
    fn step(&mut self, delta: i32) -> bool {
        if self.view.is_empty() {
            return false;
        }
        let pos = match self
            .selected
            .and_then(|s| self.view.iter().position(|&i| i == s))
        {
            Some(p) => p as i32,
            // Nothing selected: Down starts at the top, Up starts at the end.
            None if delta > 0 => -1,
            None => self.view.len() as i32,
        };
        let pos = (pos + delta).clamp(0, self.view.len() as i32 - 1);
        self.selected = Some(self.view[pos as usize]);
        let vis = self.visible_rows();
        if pos < self.top {
            self.top = pos;
        } else if pos >= self.top + vis {
            self.top = pos - vis + 1;
        }
        self.sync_bar();
        true
    }

    fn style(&self, i: usize) -> Option<&RowStyle> {
        self.styles.get(i)
    }

    /// A progress cell, drawn as a bar. `widgets.py::ListView._bar_cell`.
    fn bar_cell(&self, s: &mut dyn Surface, cx: i32, ry: i32, cw: i32, frac: f32, th: &Theme) {
        let w = 8.max(cw - 8);
        let h = self.row_h - 8;
        let y = ry + 4;
        let frac = frac.clamp(0.0, 1.0);
        s.fill(Rect::new(cx, y, w, h), th.field_bg);
        if frac > 0.0 {
            let fw = 1.max(((w - 2) as f32 * frac) as i32);
            s.fill(Rect::new(cx + 1, y + 1, fw, h - 2), th.accent_hi);
        }
        s.outline(Rect::new(cx, y, w, h), th.bevel_lo);
        s.text(
            Point::new(cx + w / 2, y + h / 2),
            &format!("{}%", (frac * 100.0).round() as i32),
            th.text,
            th.font_small,
            Anchor::Center,
        );
    }
}

impl Widget for ListView {
    fn base(&self) -> &Base {
        &self.base
    }
    fn base_mut(&mut self) -> &mut Base {
        &mut self.base
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    fn role(&self) -> Role {
        Role::List
    }

    fn focusable(&self) -> bool {
        true
    }

    /// **An explicit no-op, and the reason is the whole point** (`theme.py::retheme`).
    ///
    /// Row styles carry data, not decoration: a KDX user picks their own
    /// foreground and background and those colours are part of their record.
    /// The stock pair happens to be the same yellow and black the default theme
    /// uses for a selected row, so remapping them repainted real people in the
    /// theme's colours.
    fn remap_colors(&mut self, _f: &dyn Fn(Color) -> Color) {}

    /// `window.py::_stretch_list`: move the scrollbar to the new right edge and
    /// grow the LAST column, so the extra room goes where a reader expects it.
    ///
    /// `Window::reflow` sets `base.rect` *before* calling this, so the new size
    /// is read from the rect rather than reconstructed from `dw`/`dh`.
    fn on_stretch(&mut self, dw: i32, _dh: i32) {
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        if let Some(bar) = self.bar_mut() {
            bar.base_mut().rect = Rect::new(w - Scrollbar::W - 1, 1, Scrollbar::W, h - 2);
        }
        if let Some(last) = self.columns.last_mut() {
            last.w = 20.max(last.w + dw);
        }
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        self.sync_bar();
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        s.fill(Rect::new(at.x, at.y, w, h), th.body);
        s.outline(Rect::new(at.x, at.y, w, h), th.border);
        let hh = self.header_h(th);
        let iw = self.inner_w();

        if self.headers {
            s.fill(Rect::new(at.x + 1, at.y + 1, w - 2, hh), th.body_light);
            s.line(
                Point::new(at.x + 1, at.y + hh),
                Point::new(at.x + w - 2, at.y + hh),
                th.border,
            );
            s.push_clip(Rect::new(at.x + 1, at.y + 1, iw, hh));
            // `- self.left` scrolls the headings with the cells; the clip above
            // keeps a column that has slid off the left from drawing over the
            // border.
            let mut cx_px = at.x + 4 - self.left;
            for (j, col) in self.columns.iter().enumerate() {
                let sorted = self.sort_col == Some(j);
                // "The selected column is drawn in a different color."
                let title = if sorted {
                    let arrow = if self.sort_desc {
                        " \u{25be}"
                    } else {
                        " \u{25b4}"
                    };
                    format!("{}{}", col.title, arrow)
                } else {
                    col.title.clone()
                };
                s.text(
                    Point::new(cx_px, at.y + hh / 2),
                    &title,
                    if sorted { th.select } else { th.text },
                    th.font,
                    Anchor::West,
                );
                cx_px += col.w;
                // A faint groove at the column's right edge, which is both a
                // divider between headings and the handle `edge_at` grabs to
                // resize the column. Clipped with the header band, so a groove
                // past the right edge simply is not drawn.
                s.line(
                    Point::new(cx_px, at.y + 2),
                    Point::new(cx_px, at.y + hh - 2),
                    th.border,
                );
            }
            s.pop_clip();
        }

        if !self.filter.is_empty() {
            s.text(
                Point::new(at.x + w - 8 - self.bar_w(), at.y + hh / 2),
                &format!("filter: {}", self.filter),
                th.select,
                th.font_small,
                Anchor::East,
            );
        }

        // Rows, clipped short of the scrollbar so a long cell cannot run under
        // it. `widgets.py` had to do this by hand because a Tk canvas item
        // cannot be clipped once created; here the clip is real (port contract
        // §4.4) and the ellipsis below is honesty rather than clipping.
        // The clip and the row-stop both retreat by `hbar_h()` so a cell never
        // draws over the horizontal bar along the bottom.
        s.push_clip(Rect::new(
            at.x + 1,
            at.y + hh + 1,
            iw,
            h - hh - 2 - self.hbar_h(),
        ));
        let mut ry = at.y + hh + 1;
        let start = (self.top.max(0) as usize).min(self.view.len());
        for &i in &self.view[start..] {
            if ry + self.row_h > at.y + h - 1 - self.hbar_h() {
                break;
            }
            let sel = Some(i) == self.selected;
            let st = self.style(i).cloned();
            if sel {
                s.fill(Rect::new(at.x + 1, ry, iw, self.row_h), th.select);
            } else if let Some(bg) = st.as_ref().and_then(|st| st.bg) {
                // A user's own background colour, from their record (§6.1).
                s.fill(Rect::new(at.x + 1, ry, iw, self.row_h), bg);
            }
            let mut cx_px = at.x + 4 - self.left;
            let mut icon_w = 0;
            if let Some(img) = st.as_ref().and_then(|st| st.icon.clone()) {
                // Draw the icon at 1:1 when the row is tall enough; only fall
                // back to dropping pixels when it genuinely cannot fit.
                let step = 1.max(img.h.div_ceil(1.max(self.row_h - 2) as usize)) as i32;
                s.blit_indexed(Point::new(cx_px, ry + 1), &img, 1, step);
                if img.w > 0 && img.h > 0 {
                    // div_ceil, NOT the Python's `len(irows[0]) // step`: the
                    // blit keeps every Nth column and so draws ceil(w / step)
                    // of them. Reserving the floor left a 32-wide icon at
                    // step 3 drawing 11 columns into 10 reserved, one pixel
                    // over the first text column.
                    icon_w = img.w.div_ceil(step as usize) as i32 + 4;
                }
                cx_px += icon_w;
            }
            for (j, col) in self.columns.iter().enumerate() {
                let here = if j == 0 { icon_w } else { 0 };
                match self.rows[i].get(j) {
                    Some(Cell::Progress(f)) => self.bar_cell(s, cx_px, ry, col.w, *f, th),
                    cell => {
                        let text = cell.map(|c| c.as_str()).unwrap_or("");
                        let room = col.w - 6 - here;
                        let mut colour = if sel { th.select_text } else { th.text };
                        let mut font = th.font;
                        let mut styled_from = 0usize;
                        if let Some(st) = st.as_ref() {
                            if !sel {
                                if let Some(fg) = st.fg {
                                    colour = fg;
                                }
                            }
                            if let Some(f) = st.font {
                                font = f;
                            }
                            styled_from = st.plain_upto.min(char_len(text));
                        }
                        let text_y = ry + self.row_h / 2;
                        if styled_from > 0 {
                            // Two runs, and they are seamless only because the
                            // text contract makes measurement exactly additive
                            // over concatenation (§5.5).
                            let head = char_slice(text, 0, styled_from);
                            let head_fit = fit_text(s, head, room, th.font);
                            s.text(
                                Point::new(cx_px, text_y),
                                &head_fit,
                                if sel { th.select_text } else { th.text },
                                th.font,
                                Anchor::West,
                            );
                            let used = s.text_width(&head_fit, th.font);
                            if head_fit == head && room - used > 0 {
                                let tail = char_slice(text, styled_from, char_len(text));
                                let tail_fit = fit_text(s, tail, room - used, font);
                                s.text(
                                    Point::new(cx_px + used, text_y),
                                    &tail_fit,
                                    colour,
                                    font,
                                    Anchor::West,
                                );
                            }
                        } else {
                            let fit = fit_text(s, text, room, font);
                            s.text(Point::new(cx_px, text_y), &fit, colour, font, Anchor::West);
                        }
                    }
                }
                cx_px += col.w - here;
                icon_w = 0;
            }
            ry += self.row_h;
        }
        s.pop_clip();

        // When both bars show they each stop short of the bottom-right corner
        // (`sync_bar`); fill that square with the bars' own chrome so it does
        // not read as a stray patch of body colour.
        if self.hbar_on {
            s.fill(
                Rect::new(
                    at.x + w - Scrollbar::W - 1,
                    at.y + h - Scrollbar::W - 1,
                    Scrollbar::W,
                    Scrollbar::W,
                ),
                th.chrome,
            );
        }
    }

    fn on_mouse_down(
        &mut self,
        p: Point,
        origin: Point,
        b: MouseButton,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        let at = origin.offset(self.base.rect.x, self.base.rect.y);

        // Both bars share our id, so the window set routes their clicks here.
        // Forward them before anything else looks at the point.
        if let Some(r) = self.bar_rect(at) {
            if r.contains(p) {
                if let Some(bar) = self.bar_mut() {
                    bar.on_mouse_down(p, at, b, cx, ev);
                }
                self.sync_bar();
                return;
            }
        }
        if let Some(r) = self.hbar_rect(at) {
            if r.contains(p) {
                if let Some(hb) = self.hbar_mut() {
                    hb.on_mouse_down(p, at, b, cx, ev);
                }
                self.sync_bar();
                return;
            }
        }

        if b == MouseButton::Secondary {
            // Second-clicking a row selects it first: the original client works
            // that way, and a menu that acts on a different row than the one
            // you clicked would be a trap (`widgets.py::ListView.context_items`).
            let row = self.row_at(p.y, at, cx.theme);
            if let Some(i) = row {
                if Some(i) != self.selected {
                    self.selected = Some(i);
                    ev.push(Event::new(self.base.id, EventKind::Selected(i)));
                }
            }
            // The application decides the items and calls `WindowSet::open_menu`.
            ev.push(Event::new(
                self.base.id,
                EventKind::ContextRequested { row, at: p },
            ));
            return;
        }

        // A press on a column boundary begins a resize, and must be tested
        // before the header-sort click so grabbing the divider does not also
        // reorder the list under the pointer.
        if let Some(col) = self.edge_at(p, at, cx.theme) {
            self.resize = Some((col, p.x, self.columns[col].w));
            return;
        }

        if let Some(col) = self.header_at(p, at, cx.theme) {
            self.set_sort(Some(col));
            return;
        }

        let Some(i) = self.row_at(p.y, at, cx.theme) else {
            return;
        };
        // A second click on the same row within the double-click time activates
        // it — descend into a folder, download a file, open a conversation.
        let (last_row, last_at) = self.last_click;
        self.last_click = (Some(i), cx.now);
        let changed = Some(i) != self.selected;
        self.selected = Some(i);
        if changed {
            ev.push(Event::new(self.base.id, EventKind::Selected(i)));
        }
        if last_row == Some(i) && cx.now - last_at <= DOUBLE_CLICK_S {
            // Reset, so a third click is not a second double-click.
            self.last_click = (None, 0.0);
            ev.push(Event::new(self.base.id, EventKind::Activated(i)));
        }
    }

    fn on_mouse_up(
        &mut self,
        p: Point,
        origin: Point,
        b: MouseButton,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        let at = origin.offset(self.base.rect.x, self.base.rect.y);
        // Whatever the release lands on, a column drag ends here.
        self.resize = None;
        if let Some(bar) = self.bar_mut() {
            bar.on_mouse_up(p, at, b, cx, ev);
        }
        if let Some(hb) = self.hbar_mut() {
            hb.on_mouse_up(p, at, b, cx, ev);
        }
    }

    fn on_mouse_move(&mut self, p: Point, origin: Point, cx: &Ctx, ev: &mut Vec<Event>) {
        let at = origin.offset(self.base.rect.x, self.base.rect.y);
        // A live column drag owns the move: set the width from how far the
        // pointer has travelled since the grab, floored so a column cannot be
        // dragged shut. The window set has already marked us dirty for the move.
        if let Some((col, sx, sw)) = self.resize {
            if let Some(c) = self.columns.get_mut(col) {
                c.w = (sw + (p.x - sx)).max(Self::MIN_COL_W);
            }
            // A divider dragged is an opt-out from any window's proportional
            // relayout — see the field doc.
            self.user_sized = true;
            self.sync_bar();
            return;
        }
        if let Some(bar) = self.bar_mut() {
            bar.on_mouse_move(p, at, cx, ev);
        }
        if let Some(hb) = self.hbar_mut() {
            hb.on_mouse_move(p, at, cx, ev);
        }
        self.sync_bar();
    }

    /// `rows` is in list rows; negative scrolls up.
    fn on_wheel(&mut self, rows: i32, _cx: &Ctx, _ev: &mut Vec<Event>) -> bool {
        let maxtop = 0.max(self.view.len() as i32 - self.visible_rows());
        let want = (self.top + rows).clamp(0, maxtop);
        self.top = want;
        self.sync_bar();
        true
    }

    /// `notches` is in wheel steps; negative scrolls left. Consumed only when
    /// the columns actually overflow, so a list that fits lets a Shift+wheel
    /// bubble to whatever is behind it.
    fn on_wheel_h(&mut self, notches: i32, _cx: &Ctx, _ev: &mut Vec<Event>) -> bool {
        let maxleft = 0.max(self.content_w() - self.inner_w());
        if maxleft == 0 {
            return false;
        }
        self.left = (self.left + notches * Self::H_WHEEL_STEP).clamp(0, maxleft);
        self.sync_bar();
        true
    }

    fn on_key(
        &mut self,
        k: Key,
        ch: Option<char>,
        _m: Mods,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) -> bool {
        match k {
            Key::Down | Key::Up => {
                let moved = self.step(if k == Key::Down { 1 } else { -1 });
                if moved {
                    if let Some(sel) = self.selected {
                        ev.push(Event::new(self.base.id, EventKind::Selected(sel)));
                    }
                }
                true
            }
            Key::Enter => match self.selected {
                Some(sel) => {
                    ev.push(Event::new(self.base.id, EventKind::Activated(sel)));
                    true
                }
                // Nothing selected, so nothing to activate — and saying so is
                // what lets the window set fall through to the window's default
                // button (port contract §8.2).
                None => false,
            },
            Key::Backspace if !self.filter.is_empty() => {
                let f = self.filter.clone();
                self.set_filter(char_slice(&f, 0, char_len(&f) - 1));
                true
            }
            Key::Escape if !self.filter.is_empty() => {
                self.set_filter("");
                true
            }
            // "you can type into a list … and then all items in the list are
            // hidden except for those that contain the text you typed."
            // "Many (but not all) lists" — a chat log has no headers and is
            // prose, not a list of items, so it does not filter.
            Key::Char if self.headers => match ch {
                Some(c) if !c.is_control() && c != ' ' => {
                    let f = format!("{}{}", self.filter, c);
                    self.set_filter(&f);
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }
}

// --- TextArea --------------------------------------------------------------

/// One visual row: `(line index, start, end)`, both ends in CHARACTERS.
type Seg = (usize, usize, usize);

/// A multi-line editable text box.
///
/// A news post or a private message is prose, and squeezing prose through a
/// one-line field is miserable. Deliberately plain: a caret, arrow keys,
/// Home/End, backspace and Return, with the view scrolling to follow the caret.
/// **No selection** — that would want a mouse-drag model this UI does not have
/// yet (`widgets.py::TextArea`, and it is still true).
///
/// # Soft wrapping, and why `lines` is what was typed
///
/// `lines` stays what was typed: one entry per Return, so the text that goes
/// out carries only the breaks its author put there. Wrapping is a property of
/// the box, not of the text, and lives only in the segment cache — one
/// `(line, start, end)` per visual row, rebuilt by every `paint`. Without it a
/// paragraph was drawn as one long line running off the right edge, with
/// everything past the edge invisible.
pub struct TextArea {
    base: Base,
    lines: Vec<String>,
    /// Caret line, and caret column in CHARACTERS.
    cy: usize,
    cx: usize,
    top: usize,
    focused: bool,
    /// Visual rows, from the last paint. `None` until the first one.
    segs: Option<Vec<Seg>>,
    /// The row count last reported through [`EventKind::Grew`].
    grown: Option<usize>,
    /// Width of one character, cached at paint. `on_mouse_down` has no Surface.
    chw: Option<i32>,
    submit_on_enter: bool,
    report_growth: bool,
    /// See [`TextArea::take_grew`].
    pending_grew: Option<usize>,
}

impl TextArea {
    pub fn new(id: WidgetId, rect: Rect) -> TextArea {
        TextArea {
            base: Base::new(id, rect),
            lines: vec![String::new()],
            cy: 0,
            cx: 0,
            top: 0,
            focused: false,
            segs: None,
            grown: None,
            chw: None,
            submit_on_enter: false,
            report_growth: false,
            pending_grew: None,
        }
    }

    /// When set, the box behaves like a chat entry: Enter sends (emitting
    /// [`EventKind::Submitted`]) and alt/command-Enter inserts a newline.
    /// Without it Enter simply inserts, as a compose box should.
    pub fn submit_on_enter(mut self, on: bool) -> TextArea {
        self.submit_on_enter = on;
        self
    }

    /// Emit [`EventKind::Grew`] when the wrapped row count changes — for a box
    /// that grows with its content.
    pub fn report_growth(mut self, on: bool) -> TextArea {
        self.report_growth = on;
        self
    }

    pub fn with_text(mut self, t: &str) -> TextArea {
        self.set_text(t);
        self
    }

    /// The lines joined with `'\n'`.
    pub fn text(&self) -> String {
        self.lines.join("\n")
    }

    pub fn set_text(&mut self, t: &str) {
        self.lines = t.split('\n').map(|s| s.to_string()).collect();
        if self.lines.is_empty() {
            self.lines.push(String::new());
        }
        self.cy = self.cy.min(self.lines.len() - 1);
        self.cx = self.cx.min(char_len(&self.lines[self.cy]));
    }

    pub fn lines(&self) -> &[String] {
        &self.lines
    }

    /// The caret, as `(line, column)` in characters.
    pub fn caret(&self) -> (usize, usize) {
        (self.cy, self.cx)
    }

    pub fn set_caret(&mut self, cy: usize, cx: usize) {
        self.cy = cy.min(self.lines.len() - 1);
        self.cx = cx.min(char_len(&self.lines[self.cy]));
    }

    pub fn is_focused(&self) -> bool {
        self.focused
    }

    /// Rows the text occupies once wrapped — what a growing box needs.
    ///
    /// Falls back to the unwrapped line count before the first paint.
    pub fn visual_rows(&self) -> usize {
        match &self.segs {
            Some(s) => s.len(),
            None => self.lines.len(),
        }
    }

    pub fn rows_visible(&self, th: &Theme) -> usize {
        1.max((self.base.rect.h - 4) / th.row_h) as usize
    }

    /// The segment cache, for tests and for anything that needs to know what is
    /// on screen. Empty before the first paint.
    pub fn segments(&self) -> &[Seg] {
        self.segs.as_deref().unwrap_or(&[])
    }

    pub fn top(&self) -> usize {
        self.top
    }

    /// Take the pending growth report, if any.
    ///
    /// **A divergence, and it is forced by the trait.** The Python called
    /// `on_grow(len(segs))` from inside `paint`. Here `paint` has no event sink
    /// — the contract's signature is `paint(&mut self, &mut dyn Surface, Point,
    /// &Ctx)` and widening it would change a trait five other files implement.
    /// So the row count is *recorded* during paint and delivered two ways: this
    /// method, for an application that wants it immediately after drawing, and
    /// a flush at the head of every input handler, so a `Vec<Event>` consumer
    /// that never calls it still hears about the growth on the next event.
    /// Whichever fires first clears it; it is never reported twice.
    pub fn take_grew(&mut self) -> Option<usize> {
        self.pending_grew.take()
    }

    fn flush_grew(&mut self, ev: &mut Vec<Event>) {
        if let Some(n) = self.pending_grew.take() {
            ev.push(Event::new(self.base.id, EventKind::Grew(n)));
        }
    }

    /// Soft-wrap every line to `width` pixels. `widgets.py::TextArea._wrap`.
    fn wrap(&self, s: &mut dyn Surface, width: i32, font: FontSpec) -> Vec<Seg> {
        let mut segs: Vec<Seg> = Vec::new();
        for (li, line) in self.lines.iter().enumerate() {
            let n = char_len(line);
            if n == 0 {
                segs.push((li, 0, 0));
                continue;
            }
            let mut start = 0usize;
            while start < n {
                // Longest prefix that fits. A binary search, correct only
                // because advances are monotone in prefix length — which the
                // text contract guarantees by construction (§5.5) rather than
                // by luck on the strings somebody tried.
                let (mut lo, mut hi) = (start + 1, n);
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    if s.text_width(char_slice(line, start, mid), font) <= width {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                let mut end = lo;
                if end < n {
                    // Break at the last space in `start+1 ..= end`, so a
                    // paragraph breaks between words rather than mid-word.
                    // The last space in `start+1 ..= end`, in characters.
                    // A forward scan keeping the last hit: `Enumerate<Chars>`
                    // is not double-ended, because a `char` is not a fixed
                    // number of bytes and so `Chars` is not `ExactSizeIterator`.
                    let mut brk = None;
                    for (i, c) in line.chars().enumerate().take(end + 1).skip(start + 1) {
                        if c == ' ' {
                            brk = Some(i);
                        }
                    }
                    if let Some(brk) = brk {
                        if brk > start {
                            end = brk + 1;
                        }
                    }
                }
                segs.push((li, start, end));
                start = end;
            }
        }
        if segs.is_empty() {
            segs.push((0, 0, 0));
        }
        segs
    }

    /// The visual row the caret is on. `widgets.py::TextArea._seg_of`.
    fn seg_of(segs: &[Seg], cy: usize, cx: usize) -> usize {
        let mut last = 0;
        for (i, &(li, a, b)) in segs.iter().enumerate() {
            if li != cy {
                continue;
            }
            last = i;
            if cx < b || a == b {
                return i;
            }
        }
        last
    }

    fn insert_char(&mut self, c: char) {
        let line = &self.lines[self.cy];
        let n = char_len(line);
        let cx = self.cx.min(n);
        let mut out = String::with_capacity(line.len() + c.len_utf8());
        out.push_str(char_slice(line, 0, cx));
        out.push(c);
        out.push_str(char_slice(line, cx, n));
        self.lines[self.cy] = out;
        self.cx = cx + 1;
    }
}

impl Widget for TextArea {
    fn base(&self) -> &Base {
        &self.base
    }
    fn base_mut(&mut self) -> &mut Base {
        &mut self.base
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
    fn as_any_mut(&mut self) -> &mut dyn std::any::Any {
        self
    }

    fn role(&self) -> Role {
        Role::TextBox
    }

    fn focusable(&self) -> bool {
        true
    }

    fn on_focus(&mut self, gained: bool) {
        self.focused = gained;
    }

    /// alt-Return / command-Return: split the current line at the caret.
    ///
    /// In the Python this method sits on the base `Widget` class
    /// (`widgets.py:65`) and refers to `self.lines`, `self.cx` and
    /// `self.on_grow`, so it only ever worked here. This is its proper home.
    fn insert_newline(&mut self) -> bool {
        let line = self.lines[self.cy].clone();
        let n = char_len(&line);
        let cx = self.cx.min(n);
        self.lines[self.cy] = char_slice(&line, 0, cx).to_string();
        self.lines
            .insert(self.cy + 1, char_slice(&line, cx, n).to_string());
        self.cy += 1;
        self.cx = 0;
        true
    }

    fn paint(&mut self, s: &mut dyn Surface, at: Point, cx: &Ctx) {
        let th = cx.theme;
        let (w, h) = (self.base.rect.w, self.base.rect.h);
        let r = Rect::new(at.x, at.y, w, h);
        s.fill(r, th.field_bg);
        s.bevel(r, th.bevel_lo, th.bevel_hi, false);
        s.push_clip(Rect::new(at.x + 1, at.y + 1, w - 2, h - 2));

        let segs = self.wrap(s, w - 10, th.font_mono);
        self.chw = Some(s.text_width("M", th.font_mono));
        if self.report_growth && Some(segs.len()) != self.grown {
            self.grown = Some(segs.len());
            self.pending_grew = Some(segs.len());
        }

        let vis = self.rows_visible(th);
        let caret_row = TextArea::seg_of(&segs, self.cy, self.cx);
        if caret_row < self.top {
            self.top = caret_row;
        } else if caret_row >= self.top + vis {
            self.top = caret_row - vis + 1;
        }
        self.top = self.top.min(segs.len().saturating_sub(vis));

        let mut yy = at.y + 2;
        for (row, &(li, a, b)) in segs.iter().enumerate().skip(self.top).take(vis) {
            let text = char_slice(&self.lines[li], a, b);
            s.text(
                Point::new(at.x + 4, yy + th.row_h / 2),
                text,
                th.field_text,
                th.font_mono,
                Anchor::West,
            );
            if self.focused && row == caret_row {
                let upto = char_slice(&self.lines[li], a, self.cx.max(a));
                let cxp = at.x + 4 + s.text_width(upto, th.font_mono);
                s.line(
                    Point::new(cxp, yy + 2),
                    Point::new(cxp, yy + th.row_h - 2),
                    th.field_text,
                );
            }
            yy += th.row_h;
        }
        s.pop_clip();
        self.segs = Some(segs);
    }

    fn on_mouse_down(
        &mut self,
        p: Point,
        origin: Point,
        _b: MouseButton,
        cx: &Ctx,
        ev: &mut Vec<Event>,
    ) {
        self.flush_grew(ev);
        let at = origin.offset(self.base.rect.x, self.base.rect.y);
        let row = self.top as i32 + 0.max(p.y - at.y - 2) / cx.theme.row_h;
        let Some(segs) = self.segs.clone() else {
            // Before the first paint there is no wrap cache — the guard the
            // Python spells `if not segs`.
            self.cy = (row.max(0) as usize).min(self.lines.len() - 1);
            self.cx = char_len(&self.lines[self.cy]);
            return;
        };
        let row = (row.max(0) as usize).min(segs.len() - 1);
        let (li, a, b) = segs[row];
        // Land on the character clicked, not at the end of the line: a click
        // into the middle of a paragraph should put the caret there. The box is
        // monospaced, so the column is the offset divided by one character —
        // no Surface needed here, which paint is the only method that has.
        let chw = self.chw.unwrap_or(7).max(1);
        let col = ((0.max(p.x - at.x - 4) as f32 / chw as f32).round() as usize).min(b);
        self.cy = li;
        self.cx = (a + col).clamp(a, b);
    }

    fn on_wheel(&mut self, rows: i32, th: &Ctx, _ev: &mut Vec<Event>) -> bool {
        let total = self.visual_rows() as i32;
        let maxtop = 0.max(total - self.rows_visible(th.theme) as i32);
        self.top = (self.top as i32 + rows).clamp(0, maxtop) as usize;
        true
    }

    fn on_key(
        &mut self,
        k: Key,
        ch: Option<char>,
        m: Mods,
        _cx: &Ctx,
        ev: &mut Vec<Event>,
    ) -> bool {
        self.flush_grew(ev);
        let n = char_len(&self.lines[self.cy]);
        match k {
            Key::Enter => {
                if self.submit_on_enter && !m.any() {
                    ev.push(Event::new(self.base.id, EventKind::Submitted));
                } else {
                    self.insert_newline();
                    ev.push(Event::new(self.base.id, EventKind::TextChanged));
                }
                true
            }
            Key::Backspace => {
                if self.cx > 0 {
                    let line = self.lines[self.cy].clone();
                    let mut out = char_slice(&line, 0, self.cx - 1).to_string();
                    out.push_str(char_slice(&line, self.cx, n));
                    self.lines[self.cy] = out;
                    self.cx -= 1;
                    ev.push(Event::new(self.base.id, EventKind::TextChanged));
                } else if self.cy > 0 {
                    let line = self.lines.remove(self.cy);
                    self.cy -= 1;
                    self.cx = char_len(&self.lines[self.cy]);
                    self.lines[self.cy].push_str(&line);
                    ev.push(Event::new(self.base.id, EventKind::TextChanged));
                }
                true
            }
            Key::Left => {
                if self.cx > 0 {
                    self.cx -= 1;
                } else if self.cy > 0 {
                    self.cy -= 1;
                    self.cx = char_len(&self.lines[self.cy]);
                }
                true
            }
            Key::Right => {
                if self.cx < n {
                    self.cx += 1;
                } else if self.cy + 1 < self.lines.len() {
                    self.cy += 1;
                    self.cx = 0;
                }
                true
            }
            Key::Up | Key::Down => {
                let up = k == Key::Up;
                // By VISUAL row: in a wrapped paragraph, one press of Up should
                // move up one line of what is on screen, not skip the paragraph.
                match self.segs.clone() {
                    None => {
                        if up && self.cy > 0 {
                            self.cy -= 1;
                        } else if !up && self.cy + 1 < self.lines.len() {
                            self.cy += 1;
                        }
                        self.cx = self.cx.min(char_len(&self.lines[self.cy]));
                    }
                    Some(segs) => {
                        let row = TextArea::seg_of(&segs, self.cy, self.cx);
                        let off = self.cx.saturating_sub(segs[row].1);
                        let next = if up {
                            row.checked_sub(1)
                        } else {
                            Some(row + 1).filter(|&r| r < segs.len())
                        };
                        if let Some(r) = next {
                            let (li, a, b) = segs[r];
                            // A caret exactly at a wrap point belongs to the
                            // NEXT row, so the last column on a wrapped row is
                            // b - 1: without this, Up from the end of a
                            // paragraph lands back where it started.
                            let end = if b < char_len(&self.lines[li]) {
                                b - 1
                            } else {
                                b
                            };
                            self.cy = li;
                            self.cx = (a + off).clamp(a, end.max(a));
                        }
                    }
                }
                true
            }
            Key::Home => {
                self.cx = match &self.segs {
                    Some(segs) => segs[TextArea::seg_of(segs, self.cy, self.cx)].1,
                    None => 0,
                };
                true
            }
            Key::End => {
                self.cx = match self.segs.clone() {
                    None => n,
                    Some(segs) => {
                        let (_li, a, b) = segs[TextArea::seg_of(&segs, self.cy, self.cx)];
                        a.max(if b < n { b - 1 } else { b })
                    }
                };
                true
            }
            Key::Char | Key::Space | Key::Tab => match ch {
                // The Python's test is `char.isprintable() or char == "\t"`;
                // in Rust that is `!c.is_control()`, plus tab by name.
                Some(c) if !c.is_control() || c == '\t' => {
                    self.insert_char(c);
                    ev.push(Event::new(self.base.id, EventKind::TextChanged));
                    true
                }
                _ => false,
            },
            _ => false,
        }
    }

    fn hit(&self, p: Point, origin: Point, th: &Theme) -> Option<WidgetId> {
        hit_base(self.base(), p, origin, th)
    }
}

// --- tests -----------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::raster::{assert_golden, render_to_buffer, NullSurface};
    use crate::widgets::draw_tree;

    fn theme() -> Theme {
        Theme::default()
    }

    fn ctx<'a>(th: &'a Theme, now: f64) -> Ctx<'a> {
        Ctx { theme: th, now }
    }

    fn cols(spec: &[(&str, i32)]) -> Vec<Column> {
        spec.iter().map(|&(t, w)| Column::new(t, w)).collect()
    }

    fn text_rows(rows: &[&[&str]]) -> Vec<Vec<Cell>> {
        rows.iter()
            .map(|r| r.iter().map(|&c| Cell::from(c)).collect())
            .collect()
    }

    /// A list wide enough for its columns and tall enough for ten rows.
    fn list(th: &Theme) -> ListView {
        ListView::new(
            1,
            Rect::new(0, 0, 300, 200),
            cols(&[("Name", 140), ("ID", 60)]),
            th,
        )
    }

    // --- character slicing ---

    #[test]
    fn char_slice_never_splits_a_codepoint() {
        assert_eq!(char_slice("Ärger", 0, 2), "Är");
        assert_eq!(char_slice("Ärger", 1, 3), "rg");
        assert_eq!(char_slice("日本語", 1, 3), "本語");
        // Clamped past both ends rather than panicking.
        assert_eq!(char_slice("naïve", 0, 99), "naïve");
        assert_eq!(char_slice("naïve", 99, 100), "");
        assert_eq!(char_slice("", 0, 0), "");
        assert_eq!(char_len("Ärger"), 5);
    }

    // --- sorting ---

    #[test]
    fn numbers_sort_as_numbers_not_as_text() {
        // The Python's reason, verbatim: an ID column of 2, 10 must not read
        // 10, 2 just because it is drawn as text.
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", "10"], &["b", "2"], &["c", "9"]]), vec![]);
        lv.set_sort(Some(1));
        assert_eq!(lv.view(), &[1, 2, 0]); // 2, 9, 10
        lv.set_sort(Some(1)); // same column again reverses
        assert_eq!(lv.view(), &[0, 2, 1]);
        assert_eq!(lv.sort(), (Some(1), true));
    }

    #[test]
    fn numeric_and_text_cells_in_one_column_keep_numbers_first() {
        // The `(0, value, "")` / `(1, 0.0, lowercased)` rank, which is what
        // keeps a column of mostly-numbers readable when one row says "n/a".
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["a", "n/a"], &["b", "10"], &["c", "Zebra"], &["d", "2"]]),
            vec![],
        );
        lv.set_sort(Some(1));
        assert_eq!(lv.view(), &[3, 1, 0, 2]); // 2, 10, then "n/a", "Zebra"
    }

    #[test]
    fn a_thousands_separator_still_parses_as_a_number() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["a", "1,024"], &["b", "512"], &["c", " 2048 "]]),
            vec![],
        );
        lv.set_sort(Some(1));
        // 512 < 1024 < 2048 — and the whitespace-padded cell parses, because
        // Python's float() strips and Rust's parse does not.
        assert_eq!(lv.view(), &[1, 0, 2]);
    }

    #[test]
    fn a_progress_cell_sorts_by_its_fraction() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            vec![
                vec![Cell::from("a"), Cell::Progress(0.9)],
                vec![Cell::from("b"), Cell::Progress(0.1)],
                vec![Cell::from("c"), Cell::Progress(0.5)],
            ],
            vec![],
        );
        lv.set_sort(Some(1));
        assert_eq!(lv.view(), &[1, 2, 0]);
    }

    #[test]
    fn a_nan_cell_does_not_panic_the_sort() {
        // "NaN" parses as a float, and `partial_cmp` on it returns None. The
        // comparator uses total_cmp precisely so a cell of user data cannot
        // take the process down.
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["a", "NaN"], &["b", "1"], &["c", "inf"], &["d", "-inf"]]),
            vec![],
        );
        lv.set_sort(Some(1));
        assert_eq!(lv.view().len(), 4);
        lv.set_sort(Some(1));
        assert_eq!(lv.view().len(), 4);
    }

    #[test]
    fn a_short_row_sorts_as_empty_text_rather_than_panicking() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            vec![
                vec![Cell::from("a"), Cell::from("5")],
                vec![Cell::from("b")], // no second cell at all
            ],
            vec![],
        );
        lv.set_sort(Some(1));
        assert_eq!(lv.view(), &[0, 1]); // the number ranks before the empty text
    }

    #[test]
    fn a_sort_is_stable_in_both_directions() {
        // Rows whose keys tie keep the order they arrived in, under reverse as
        // well — Python's `sort(reverse=True)` is stable and so is ours.
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["a", "1"], &["b", "1"], &["c", "1"], &["d", "0"]]),
            vec![],
        );
        lv.set_sort(Some(1));
        assert_eq!(lv.view(), &[3, 0, 1, 2]);
        lv.set_sort(Some(1));
        assert_eq!(lv.view(), &[0, 1, 2, 3]);
    }

    // --- filtering ---

    #[test]
    fn a_filter_matches_any_cell_case_insensitively() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["Alice", "10"], &["Bob", "20"], &["carol", "1013"]]),
            vec![],
        );
        lv.set_filter("O");
        assert_eq!(lv.view(), &[1, 2]); // "Bob" and "carol"
        lv.set_filter("101");
        assert_eq!(lv.view(), &[2]); // matched in the ID column
        lv.set_filter("");
        assert_eq!(lv.view(), &[0, 1, 2]);
    }

    #[test]
    fn a_filter_that_hides_the_selected_row_clears_the_selection() {
        // Otherwise a context menu would act on a row nobody can see.
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["Alice", "1"], &["Bob", "2"]]), vec![]);
        lv.set_selected(Some(0));
        lv.set_filter("Bob");
        assert_eq!(lv.selected(), None);
        assert_eq!(lv.view(), &[1]);
    }

    #[test]
    fn a_filter_that_survives_the_selection_keeps_it() {
        // The other half of the condition, which is the half a single test
        // would have missed.
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["Alice", "1"], &["Bob", "2"]]), vec![]);
        lv.set_selected(Some(1));
        lv.set_filter("Bob");
        assert_eq!(lv.selected(), Some(1));
    }

    #[test]
    fn filter_and_sort_compose_and_indices_stay_original() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["ax", "3"], &["bx", "1"], &["cy", "2"], &["dx", "10"]]),
            vec![],
        );
        lv.set_filter("x");
        lv.set_sort(Some(1));
        // Rows 0, 1, 3 survive the filter; sorted by number they are 1, 3, 10.
        assert_eq!(lv.view(), &[1, 0, 3]);
    }

    #[test]
    fn only_a_list_with_headers_filters_by_typing() {
        // "Many (but not all) lists" — a chat log has no headers and is prose,
        // not a list of items.
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut chat = list(&th).headers(false);
        chat.set_rows(text_rows(&[&["hello", ""]]), vec![]);
        assert!(!chat.on_key(Key::Char, Some('h'), Mods::default(), &cx, &mut ev));
        assert_eq!(chat.filter(), "");

        let mut users = list(&th);
        users.set_rows(text_rows(&[&["hello", ""]]), vec![]);
        assert!(users.on_key(Key::Char, Some('h'), Mods::default(), &cx, &mut ev));
        assert_eq!(users.filter(), "h");
        // Space is excluded: it is how you page a list, not how you filter one.
        assert!(!users.on_key(Key::Char, Some(' '), Mods::default(), &cx, &mut ev));
        assert_eq!(users.filter(), "h");
    }

    #[test]
    fn backspace_and_escape_edit_the_filter_only_while_there_is_one() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["Ärger", "1"]]), vec![]);
        lv.set_filter("Är");
        // A multi-byte filter, because that is where a byte slice panics.
        assert!(lv.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev));
        assert_eq!(lv.filter(), "Ä");
        assert!(lv.on_key(Key::Escape, None, Mods::default(), &cx, &mut ev));
        assert_eq!(lv.filter(), "");
        // With no filter both keys are declined, so the Escape chain in window.rs
        // and the window's Cancel button still get their turn.
        assert!(!lv.on_key(Key::Escape, None, Mods::default(), &cx, &mut ev));
        assert!(!lv.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev));
    }

    // --- selection and keys ---

    #[test]
    fn arrows_move_the_selection_in_display_order_and_report_original_indices() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["c", "3"], &["a", "1"], &["b", "2"]]), vec![]);
        lv.set_sort(Some(0)); // display order is a(1), b(2), c(0)
        assert_eq!(lv.view(), &[1, 2, 0]);
        assert!(lv.on_key(Key::Down, None, Mods::default(), &cx, &mut ev));
        assert_eq!(lv.selected(), Some(1));
        assert_eq!(ev, vec![Event::new(1, EventKind::Selected(1))]);
        ev.clear();
        lv.on_key(Key::Down, None, Mods::default(), &cx, &mut ev);
        assert_eq!(lv.selected(), Some(2));
        lv.on_key(Key::Down, None, Mods::default(), &cx, &mut ev);
        assert_eq!(lv.selected(), Some(0)); // the last row in display order
        lv.on_key(Key::Down, None, Mods::default(), &cx, &mut ev);
        assert_eq!(lv.selected(), Some(0)); // and it stops there
        lv.on_key(Key::Up, None, Mods::default(), &cx, &mut ev);
        assert_eq!(lv.selected(), Some(2));
    }

    #[test]
    fn up_from_nothing_selects_the_last_row_and_down_the_first() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""], &["c", ""]]), vec![]);
        lv.on_key(Key::Up, None, Mods::default(), &cx, &mut ev);
        assert_eq!(lv.selected(), Some(2));
        lv.set_selected(None);
        lv.on_key(Key::Down, None, Mods::default(), &cx, &mut ev);
        assert_eq!(lv.selected(), Some(0));
    }

    #[test]
    fn an_arrow_on_an_empty_list_does_nothing_and_emits_nothing() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        assert!(lv.on_key(Key::Down, None, Mods::default(), &cx, &mut ev));
        assert_eq!(lv.selected(), None);
        assert!(ev.is_empty());
    }

    #[test]
    fn enter_activates_only_when_something_is_selected() {
        // The `false` is load-bearing: it is what lets the window set fall through
        // to the window's default button.
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""]]), vec![]);
        assert!(!lv.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev));
        assert!(ev.is_empty());
        lv.set_selected(Some(0));
        assert!(lv.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev));
        assert_eq!(ev, vec![Event::new(1, EventKind::Activated(0))]);
    }

    #[test]
    fn set_selected_rejects_a_row_that_does_not_exist() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""]]), vec![]);
        lv.set_selected(Some(5));
        assert_eq!(lv.selected(), None);
    }

    #[test]
    fn shrinking_the_rows_drops_a_selection_past_the_end() {
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""], &["c", ""]]), vec![]);
        lv.set_selected(Some(2));
        lv.set_rows(text_rows(&[&["a", ""]]), vec![]);
        assert_eq!(lv.selected(), None);
    }

    // --- clicks ---

    /// Absolute y of the first row of a default list at origin (0, 0).
    fn first_row_y(th: &Theme) -> i32 {
        th.row_h + 1 + 1
    }

    #[test]
    fn a_click_selects_and_a_second_within_the_double_click_time_activates() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""]]), vec![]);
        let y = first_row_y(&th);
        let p = Point::new(20, y);
        lv.on_mouse_down(
            p,
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(ev, vec![Event::new(1, EventKind::Selected(0))]);
        ev.clear();
        // Comfortably inside DOUBLE_CLICK_S.
        lv.on_mouse_down(
            p,
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.2),
            &mut ev,
        );
        assert_eq!(ev, vec![Event::new(1, EventKind::Activated(0))]);
    }

    #[test]
    fn a_slow_second_click_is_not_a_double_click() {
        // The other half of the condition. DOUBLE_CLICK_S is 0.45.
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""]]), vec![]);
        let p = Point::new(20, first_row_y(&th));
        lv.on_mouse_down(
            p,
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        ev.clear();
        lv.on_mouse_down(
            p,
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.9),
            &mut ev,
        );
        assert!(ev.is_empty()); // same row, so not even a Selected
    }

    #[test]
    fn a_double_click_on_a_different_row_is_two_selections() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""]]), vec![]);
        let y = first_row_y(&th);
        lv.on_mouse_down(
            Point::new(20, y),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        lv.on_mouse_down(
            Point::new(20, y + th.row_h),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.1),
            &mut ev,
        );
        assert_eq!(
            ev,
            vec![
                Event::new(1, EventKind::Selected(0)),
                Event::new(1, EventKind::Selected(1)),
            ]
        );
    }

    #[test]
    fn a_third_click_is_not_a_second_double_click() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""]]), vec![]);
        let p = Point::new(20, first_row_y(&th));
        for (i, t) in [0.0, 0.1, 0.2].iter().enumerate() {
            lv.on_mouse_down(
                p,
                Point::default(),
                MouseButton::Primary,
                &ctx(&th, *t),
                &mut ev,
            );
            let _ = i;
        }
        assert_eq!(
            ev,
            vec![
                Event::new(1, EventKind::Selected(0)),
                Event::new(1, EventKind::Activated(0)),
            ]
        );
    }

    #[test]
    fn a_click_past_the_last_row_selects_nothing() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""]]), vec![]);
        lv.on_mouse_down(
            Point::new(20, first_row_y(&th) + 5 * th.row_h),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert!(ev.is_empty());
        assert_eq!(lv.selected(), None);
    }

    #[test]
    fn a_click_in_the_header_band_sorts_by_that_column() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["b", "2"], &["a", "1"]]), vec![]);
        // The band is 1..row_h; column 0 spans x 4..144, column 1 144..204.
        lv.on_mouse_down(
            Point::new(10, 5),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(lv.sort(), (Some(0), false));
        assert_eq!(lv.view(), &[1, 0]);
        lv.on_mouse_down(
            Point::new(160, 5),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(lv.sort(), (Some(1), false));
        // Sorting is not selecting.
        assert!(ev.is_empty());
    }

    #[test]
    fn a_headerless_list_has_no_header_band_to_click() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th).headers(false);
        lv.set_rows(text_rows(&[&["a", "1"], &["b", "2"]]), vec![]);
        // y = 5 is inside the first row of a headerless list, not a header.
        lv.on_mouse_down(
            Point::new(10, 5),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(lv.sort(), (None, false));
        assert_eq!(lv.selected(), Some(0));
    }

    #[test]
    fn a_second_click_selects_the_row_then_asks_for_a_menu() {
        // Second-clicking a row selects it first: a menu that acts on a
        // different row than the one you clicked would be a trap.
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""]]), vec![]);
        let p = Point::new(20, first_row_y(&th) + th.row_h);
        lv.on_mouse_down(
            p,
            Point::default(),
            MouseButton::Secondary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(
            ev,
            vec![
                Event::new(1, EventKind::Selected(1)),
                Event::new(
                    1,
                    EventKind::ContextRequested {
                        row: Some(1),
                        at: p
                    }
                ),
            ]
        );
    }

    #[test]
    fn a_second_click_off_the_end_still_asks_for_a_menu_with_no_row() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""]]), vec![]);
        let p = Point::new(20, first_row_y(&th) + 5 * th.row_h);
        lv.on_mouse_down(
            p,
            Point::default(),
            MouseButton::Secondary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(
            ev,
            vec![Event::new(
                1,
                EventKind::ContextRequested { row: None, at: p }
            )]
        );
    }

    #[test]
    fn a_click_above_the_first_row_does_not_land_on_row_zero() {
        // `div_euclid`, not `/`: truncation toward zero would make a click in
        // the header band of a scrolled list select the first visible row.
        let th = theme();
        let mut ev = Vec::new();
        // A box only three rows tall, so there is something to scroll. My first
        // version of this test used the 200-pixel-tall default list, which
        // holds all four rows at once — `top` never moved off zero and the
        // test passed without touching the arithmetic it claims to check.
        let mut lv = ListView::new(
            1,
            Rect::new(0, 0, 300, 3 * th.row_h + 2),
            cols(&[("N", 140)]),
            &th,
        )
        .headers(false);
        let rows: Vec<&[&str]> = vec![&["a"], &["b"], &["c"], &["d"], &["e"], &["f"]];
        lv.set_rows(text_rows(&rows), vec![]);
        lv.on_wheel(2, &ctx(&th, 0.0), &mut ev); // top = 2
        assert_eq!(lv.top(), 2);
        ev.clear();
        // y = -5 is one row above the top of the list.
        lv.on_mouse_down(
            Point::new(20, -5),
            Point::default(),
            MouseButton::Primary,
            &ctx(&th, 0.0),
            &mut ev,
        );
        assert_eq!(lv.selected(), Some(1)); // top - 1, not top
    }

    // --- scrolling and the bar ---

    #[test]
    fn the_wheel_scrolls_and_clamps_at_both_ends() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        let rows: Vec<Vec<Cell>> = (0..40).map(|i| vec![Cell::from(format!("r{i}"))]).collect();
        lv.set_rows(rows, vec![]);
        let vis = lv.visible_rows();
        assert!(lv.on_wheel(-3, &cx, &mut ev));
        assert_eq!(lv.top(), 0); // already at the top
        lv.on_wheel(3, &cx, &mut ev);
        assert_eq!(lv.top(), 3);
        lv.on_wheel(1000, &cx, &mut ev);
        assert_eq!(lv.top(), 40 - vis);
    }

    #[test]
    fn a_list_shorter_than_its_box_never_scrolls() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", ""], &["b", ""]]), vec![]);
        lv.on_wheel(10, &cx, &mut ev);
        assert_eq!(lv.top(), 0);
        lv.scroll_to_bottom();
        assert_eq!(lv.top(), 0);
    }

    #[test]
    fn the_bar_learns_the_range_and_the_list_adopts_the_bars_movement() {
        // The compare-and-adopt that replaces the Python's `on_scroll`.
        let th = theme();
        let mut lv = list(&th);
        let rows: Vec<Vec<Cell>> = (0..40).map(|i| vec![Cell::from(format!("r{i}"))]).collect();
        lv.set_rows(rows, vec![]);
        let vis = lv.visible_rows();
        {
            let bar = lv.bar().expect("a list has a scrollbar by default");
            assert_eq!((bar.total(), bar.page(), bar.top()), (40, vis, 0));
        }
        // The bar is dragged behind the list's back, as the window set's routing
        // would do if it ever addressed the bar directly.
        lv.bar_mut().unwrap().set_range(40, vis, 7);
        lv.sync_bar();
        assert_eq!(lv.top(), 7);
        // And a movement past the end is clamped rather than believed.
        lv.bar_mut().unwrap().set_range(40, vis, 999);
        lv.sync_bar();
        assert_eq!(lv.top(), 40 - vis);
    }

    #[test]
    fn a_click_on_the_scrollbar_is_forwarded_to_it() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut lv = list(&th);
        let rows: Vec<Vec<Cell>> = (0..40).map(|i| vec![Cell::from(format!("r{i}"))]).collect();
        lv.set_rows(rows, vec![]);
        // The bar sits at x = 300 - 13 - 1 = 286, y = 1, height 198. Its down
        // arrow is the bottom `min(13, 198/3) = 13` pixels.
        let p = Point::new(290, 195);
        lv.on_mouse_down(p, Point::default(), MouseButton::Primary, &cx, &mut ev);
        assert_eq!(lv.top(), 1);
        assert_eq!(ev, vec![Event::new(1, EventKind::Scrolled(1))]);
        // and no row was selected by it
        assert_eq!(lv.selected(), None);
    }

    #[test]
    fn a_list_without_a_scrollbar_has_no_child_and_more_room() {
        let th = theme();
        let bare = list(&th).scrollbar(false);
        assert!(bare.base().children.is_empty());
        assert_eq!(bare.inner_w(), 300 - 2);
        let full = list(&th);
        assert_eq!(full.inner_w(), 300 - 2 - Scrollbar::W);
    }

    #[test]
    fn stretching_moves_the_bar_and_grows_the_last_column() {
        let th = theme();
        let mut lv = list(&th);
        lv.base_mut().rect = Rect::new(0, 0, 400, 260); // what reflow does first
        lv.on_stretch(100, 60);
        assert_eq!(lv.columns()[0].w, 140); // untouched
        assert_eq!(lv.columns()[1].w, 160); // 60 + 100
        let r = lv.bar().unwrap().base().rect;
        assert_eq!(r, Rect::new(400 - Scrollbar::W - 1, 1, Scrollbar::W, 258));
    }

    #[test]
    fn shrinking_never_takes_a_column_below_twenty_pixels() {
        // The floor is a claim, so it is checked against a shrink far past it
        // rather than against the one drag somebody tried.
        let th = theme();
        let mut lv = list(&th);
        lv.base_mut().rect = Rect::new(0, 0, 60, 200);
        lv.on_stretch(-240, 0);
        assert_eq!(lv.columns()[1].w, 20);
        lv.on_stretch(-1000, 0);
        assert_eq!(lv.columns()[1].w, 20);
    }

    #[test]
    fn visible_rows_is_at_least_one_however_short_the_box() {
        let th = theme();
        let tiny = ListView::new(1, Rect::new(0, 0, 100, 4), cols(&[("N", 50)]), &th);
        assert_eq!(tiny.visible_rows(), 1);
        let tall = ListView::new(1, Rect::new(0, 0, 100, 4), cols(&[("N", 50)]), &th).row_h(64);
        assert_eq!(tall.visible_rows(), 1);
    }

    // --- retheme ---

    #[test]
    fn remap_colors_leaves_row_styles_alone() {
        // theme.py::retheme's reason, and the test that keeps it true: a KDX
        // user picks their own foreground and background, and the stock pair is
        // the same yellow and black the default theme uses for a selected row.
        let th = theme();
        let mut lv = list(&th);
        lv.set_rows(
            text_rows(&[&["a", ""]]),
            vec![RowStyle {
                fg: Some(Color(0xFF_CC00)),
                bg: Some(Color(0x000000)),
                ..RowStyle::default()
            }],
        );
        lv.remap_colors(&|_| Color(0x00FF00));
        assert_eq!(lv.styles()[0].fg, Some(Color(0xFF_CC00)));
        assert_eq!(lv.styles()[0].bg, Some(Color(0x000000)));
    }

    // --- TextArea: wrapping ---

    fn area(w: i32, h: i32) -> TextArea {
        TextArea::new(9, Rect::new(0, 0, w, h))
    }

    /// Paint once against a measuring-only surface, so the wrap cache exists.
    fn settle(ta: &mut TextArea, th: &Theme) {
        let mut s = NullSurface::new(1.0);
        draw_tree(ta, &mut s, Point::default(), &ctx(th, 0.0));
    }

    #[test]
    fn an_empty_document_wraps_to_one_empty_row() {
        let th = theme();
        let mut ta = area(200, 100);
        settle(&mut ta, &th);
        assert_eq!(ta.segments(), &[(0, 0, 0)]);
        assert_eq!(ta.visual_rows(), 1);
        assert_eq!(ta.text(), "");
    }

    #[test]
    fn a_paragraph_wraps_at_spaces_and_the_segments_tile_the_line() {
        let th = theme();
        let mut ta = area(200, 100);
        ta.set_text("the quick brown fox jumps over the lazy dog and keeps on going");
        settle(&mut ta, &th);
        let segs = ta.segments().to_vec();
        assert!(segs.len() > 1, "a long line must wrap: {segs:?}");
        // Every segment belongs to line 0, they start at 0, they are
        // contiguous, and together they cover the whole line.
        assert_eq!(segs[0].1, 0);
        for w in segs.windows(2) {
            assert_eq!(w[0].2, w[1].1, "segments must tile without a gap");
            assert!(w[0].2 > w[0].1, "every segment must make progress");
        }
        assert_eq!(segs.last().unwrap().2, char_len(&ta.lines()[0]));
        // and each break lands after a space, not mid-word
        for s in segs.iter().take(segs.len() - 1) {
            let line = &ta.lines()[0];
            assert_eq!(
                char_slice(line, s.2 - 1, s.2),
                " ",
                "break at {} is mid-word",
                s.2
            );
        }
    }

    #[test]
    fn a_line_of_pure_spaces_still_terminates_and_tiles() {
        // No word boundary to break at, so the `brk > start` guard is what
        // stops the wrap from standing still. This is the case that would hang.
        let th = theme();
        let mut ta = area(120, 100);
        ta.set_text(&" ".repeat(200));
        settle(&mut ta, &th);
        let segs = ta.segments().to_vec();
        assert!(segs.len() > 1);
        for w in segs.windows(2) {
            assert_eq!(w[0].2, w[1].1);
            assert!(w[0].2 > w[0].1);
        }
        assert_eq!(segs.last().unwrap().2, 200);
    }

    #[test]
    fn an_unbreakable_word_is_cut_rather_than_overflowing() {
        let th = theme();
        let mut ta = area(120, 100);
        ta.set_text(&"M".repeat(80));
        settle(&mut ta, &th);
        let segs = ta.segments().to_vec();
        assert!(segs.len() > 1);
        for w in segs.windows(2) {
            assert!(w[0].2 > w[0].1);
        }
    }

    #[test]
    fn a_box_narrower_than_one_character_still_makes_progress() {
        // The degenerate condition, checked because "the binary search always
        // finds at least one character" is exactly the kind of claim the
        // standing lesson is about. `lo` starts at `start + 1`, so it does.
        let th = theme();
        let mut ta = area(11, 100); // w - 10 == 1 pixel of room
        ta.set_text("hello world");
        settle(&mut ta, &th);
        // Ten, not eleven, for "hello world"'s eleven characters: the
        // space-break rule absorbs the space into the segment before it, so
        // "o " is one visual row. I expected eleven and was wrong; the property
        // worth asserting is that every segment advances and they tile.
        let segs = ta.segments().to_vec();
        assert_eq!(segs.len(), 10);
        for w in segs.windows(2) {
            assert_eq!(w[0].2, w[1].1);
            assert!(w[0].2 > w[0].1);
        }
        assert_eq!(segs.last().unwrap().2, 11);
    }

    #[test]
    fn hard_returns_survive_wrapping_and_only_they_reach_the_text() {
        // `lines` stays what was typed, so the text that goes out carries only
        // the breaks its author put there.
        let th = theme();
        let mut ta = area(120, 100);
        let typed = "one two three four five six seven\nsecond";
        ta.set_text(typed);
        settle(&mut ta, &th);
        assert!(ta.visual_rows() > 2);
        assert_eq!(ta.lines().len(), 2);
        assert_eq!(ta.text(), typed);
    }

    // --- TextArea: the caret ---

    #[test]
    fn up_and_down_move_by_visual_row_not_by_line() {
        let th = theme();
        let mut ta = area(200, 200);
        ta.set_text("the quick brown fox jumps over the lazy dog and keeps on going");
        settle(&mut ta, &th);
        let rows = ta.visual_rows();
        assert!(rows >= 3, "need a paragraph of at least three visual rows");
        // Caret to the end of the document, then walk up one visual row at a
        // time; it must take `rows - 1` presses to reach the first row.
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        ta.set_caret(0, char_len(&ta.lines()[0]));
        settle(&mut ta, &th);
        let mut seen = Vec::new();
        for _ in 0..rows {
            let (_, c) = ta.caret();
            seen.push(TextArea::seg_of(ta.segments(), 0, c));
            ta.on_key(Key::Up, None, Mods::default(), &cx, &mut ev);
        }
        // Strictly decreasing, one row per press, ending on the first row.
        for w in seen.windows(2) {
            assert_eq!(
                w[1] + 1,
                w[0],
                "Up must move exactly one visual row: {seen:?}"
            );
        }
        assert_eq!(*seen.last().unwrap(), 0);
    }

    #[test]
    fn a_caret_at_a_wrap_point_belongs_to_the_next_row() {
        // Without this, Up from the end of a paragraph lands back where it
        // started. The end of a wrapped row is `b - 1`, not `b`.
        let th = theme();
        let mut ta = area(200, 200);
        ta.set_text("the quick brown fox jumps over the lazy dog and keeps on going");
        settle(&mut ta, &th);
        let segs = ta.segments().to_vec();
        let (_, _, b) = segs[0];
        // The caret exactly at the first wrap point reads as visual row 1.
        assert_eq!(TextArea::seg_of(&segs, 0, b), 1);
        // And End on row 1 stops one short of that row's own wrap point.
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        ta.set_caret(0, b);
        ta.on_key(Key::End, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret().1, segs[1].2 - 1);
        // Home goes to the start of the same visual row, not of the line.
        ta.on_key(Key::Home, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret().1, segs[1].1);
    }

    #[test]
    fn end_on_the_last_row_reaches_the_very_end_of_the_line() {
        // The other half of `b - 1 if b < len else b`, which a test on a
        // wrapped row alone would not have exercised.
        let th = theme();
        let mut ta = area(400, 200);
        ta.set_text("short");
        settle(&mut ta, &th);
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        ta.set_caret(0, 0);
        ta.on_key(Key::End, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret().1, 5);
    }

    #[test]
    fn arrows_cross_line_boundaries_in_both_directions() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("ab\ncd");
        ta.set_caret(1, 0);
        ta.on_key(Key::Left, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret(), (0, 2));
        ta.on_key(Key::Right, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret(), (1, 0));
        // and both ends of the document hold
        ta.set_caret(0, 0);
        ta.on_key(Key::Left, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret(), (0, 0));
        ta.set_caret(1, 2);
        ta.on_key(Key::Right, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret(), (1, 2));
    }

    #[test]
    fn arrows_before_the_first_paint_fall_back_to_lines() {
        // The `if not segs` guard: input can arrive before anything is drawn.
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("one\ntwo\nthree");
        assert!(ta.segments().is_empty());
        ta.set_caret(2, 5);
        ta.on_key(Key::Up, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret(), (1, 3)); // clamped to the shorter line
        ta.on_key(Key::Down, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.caret(), (2, 3));
    }

    // --- TextArea: editing ---

    #[test]
    fn typing_inserts_at_the_caret_and_reports_a_change() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("ac");
        ta.set_caret(0, 1);
        assert!(ta.on_key(Key::Char, Some('b'), Mods::default(), &cx, &mut ev));
        assert_eq!(ta.text(), "abc");
        assert_eq!(ta.caret(), (0, 2));
        assert_eq!(ev, vec![Event::new(9, EventKind::TextChanged)]);
    }

    #[test]
    fn typing_a_multi_byte_character_slices_by_characters() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("Ärger");
        ta.set_caret(0, 1);
        ta.on_key(Key::Char, Some('ü'), Mods::default(), &cx, &mut ev);
        assert_eq!(ta.text(), "Äürger");
        ta.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.text(), "Ärger");
        assert_eq!(ta.caret(), (0, 1));
    }

    #[test]
    fn a_control_character_is_declined_but_tab_is_not() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        assert!(!ta.on_key(Key::Char, Some('\u{7}'), Mods::default(), &cx, &mut ev));
        assert_eq!(ta.text(), "");
        assert!(ta.on_key(Key::Tab, Some('\t'), Mods::default(), &cx, &mut ev));
        assert_eq!(ta.text(), "\t");
    }

    #[test]
    fn backspace_at_the_start_of_a_line_joins_it_to_the_one_above() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("one\ntwo");
        ta.set_caret(1, 0);
        ta.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ta.text(), "onetwo");
        assert_eq!(ta.caret(), (0, 3));
        // and at the very start of the document it does nothing at all
        ta.set_caret(0, 0);
        ev.clear();
        assert!(ta.on_key(Key::Backspace, None, Mods::default(), &cx, &mut ev));
        assert_eq!(ta.text(), "onetwo");
        assert!(ev.is_empty());
    }

    #[test]
    fn insert_newline_splits_the_line_at_the_caret() {
        let mut ta = area(400, 200);
        ta.set_text("onetwo");
        ta.set_caret(0, 3);
        assert!(ta.insert_newline());
        assert_eq!(ta.text(), "one\ntwo");
        assert_eq!(ta.caret(), (1, 0));
    }

    #[test]
    fn enter_sends_or_inserts_depending_on_the_mode() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();

        let mut chat = area(400, 200).submit_on_enter(true);
        chat.set_text("hello");
        chat.set_caret(0, 5);
        assert!(chat.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev));
        assert_eq!(ev, vec![Event::new(9, EventKind::Submitted)]);
        assert_eq!(chat.text(), "hello"); // unchanged: sending is the app's job
        ev.clear();
        // alt-Return in the same box inserts instead.
        let alt = Mods {
            alt: true,
            ..Mods::default()
        };
        chat.on_key(Key::Enter, None, alt, &cx, &mut ev);
        assert_eq!(chat.text(), "hello\n");
        ev.clear();

        let mut compose = area(400, 200);
        compose.set_text("hello");
        compose.set_caret(0, 5);
        compose.on_key(Key::Enter, None, Mods::default(), &cx, &mut ev);
        assert_eq!(compose.text(), "hello\n");
        assert_eq!(ev, vec![Event::new(9, EventKind::TextChanged)]);
    }

    #[test]
    fn growth_is_reported_once_and_only_when_asked_for() {
        let th = theme();
        let mut quiet = area(200, 200);
        quiet.set_text("the quick brown fox jumps over the lazy dog and on and on");
        settle(&mut quiet, &th);
        assert_eq!(quiet.take_grew(), None);

        let mut loud = area(200, 200).report_growth(true);
        loud.set_text("the quick brown fox jumps over the lazy dog and on and on");
        settle(&mut loud, &th);
        let n = loud.visual_rows();
        assert!(n > 1);
        assert_eq!(loud.take_grew(), Some(n));
        assert_eq!(loud.take_grew(), None); // never twice
                                            // Painting again with the same text says nothing new.
        settle(&mut loud, &th);
        assert_eq!(loud.take_grew(), None);
        // And an unclaimed report reaches the event stream on the next input.
        loud.set_text("short");
        settle(&mut loud, &th);
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        loud.on_key(Key::Left, None, Mods::default(), &cx, &mut ev);
        assert_eq!(ev[0], Event::new(9, EventKind::Grew(1)));
    }

    #[test]
    fn clicking_lands_on_the_character_clicked() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("0123456789");
        settle(&mut ta, &th);
        let chw = {
            let mut s = NullSurface::new(1.0);
            s.text_width("M", th.font_mono)
        };
        // Click over the fifth character, on the first visual row.
        let p = Point::new(4 + 5 * chw, 2 + th.row_h / 2);
        ta.on_mouse_down(p, Point::default(), MouseButton::Primary, &cx, &mut ev);
        assert_eq!(ta.caret(), (0, 5));
        // Past the end of the text clamps to the end, it does not overshoot.
        ta.on_mouse_down(
            Point::new(390, 2 + th.row_h / 2),
            Point::default(),
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert_eq!(ta.caret(), (0, 10));
    }

    #[test]
    fn clicking_before_the_first_paint_goes_to_the_end_of_a_line() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(400, 200);
        ta.set_text("one\ntwo");
        ta.on_mouse_down(
            Point::new(10, 2 + th.row_h + 1),
            Point::default(),
            MouseButton::Primary,
            &cx,
            &mut ev,
        );
        assert_eq!(ta.caret(), (1, 3));
    }

    #[test]
    fn the_wheel_scrolls_the_box_and_clamps() {
        let th = theme();
        let cx = ctx(&th, 0.0);
        let mut ev = Vec::new();
        let mut ta = area(150, 44); // two visible rows, and more than two of text
        ta.set_text(
            "the quick brown fox jumps over the lazy dog and then keeps on going for a while",
        );
        settle(&mut ta, &th);
        let vis = ta.rows_visible(&th);
        let rows = ta.visual_rows();
        assert!(rows > vis);
        ta.on_wheel(-5, &cx, &mut ev);
        assert_eq!(ta.top(), 0);
        ta.on_wheel(1, &cx, &mut ev);
        assert_eq!(ta.top(), 1);
        ta.on_wheel(1000, &cx, &mut ev);
        assert_eq!(ta.top(), rows - vis);
    }

    #[test]
    fn roles_are_what_the_window_layout_looks_for() {
        let th = theme();
        assert_eq!(list(&th).role(), Role::List);
        assert_eq!(area(10, 10).role(), Role::TextBox);
        assert!(list(&th).focusable());
        assert!(area(10, 10).focusable());
    }

    // --- resizable columns ---
    //
    // `list()` is Name=140, ID=60 at origin (0,0) with row_h=18, so the header
    // band is y in 1..18 and column 0's right edge — the grab boundary — is at
    // x = 4 + 140 = 144. The last column's right edge is at x = 204.

    fn press(lv: &mut ListView, th: &Theme, x: i32, y: i32, ev: &mut Vec<Event>) {
        lv.on_mouse_down(
            Point::new(x, y),
            Point::default(),
            MouseButton::Primary,
            &ctx(th, 0.0),
            ev,
        );
    }
    fn drag(lv: &mut ListView, th: &Theme, x: i32, y: i32, ev: &mut Vec<Event>) {
        lv.on_mouse_move(Point::new(x, y), Point::default(), &ctx(th, 0.0), ev);
    }
    fn release(lv: &mut ListView, th: &Theme, x: i32, y: i32, ev: &mut Vec<Event>) {
        lv.on_mouse_up(
            Point::new(x, y),
            Point::default(),
            MouseButton::Primary,
            &ctx(th, 0.0),
            ev,
        );
    }

    #[test]
    fn a_press_on_a_column_boundary_resizes_and_neither_sorts_nor_selects() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", "1"], &["b", "2"]]), vec![]);
        // Grab column 0's right edge in the header band.
        press(&mut lv, &th, 144, 3, &mut ev);
        assert!(ev.is_empty(), "the grab neither selected a row nor sorted");
        assert_eq!(lv.sort(), (None, false));
        assert!(!lv.user_sized(), "a grab with no movement is not yet a resize");
        // Drag 30px to the right.
        drag(&mut lv, &th, 174, 3, &mut ev);
        assert_eq!(lv.columns()[0].w, 170);
        assert!(lv.user_sized());
        // The release ends the drag; a later stray move must not move the edge.
        release(&mut lv, &th, 174, 3, &mut ev);
        drag(&mut lv, &th, 250, 3, &mut ev);
        assert_eq!(lv.columns()[0].w, 170);
        assert!(ev.is_empty());
    }

    #[test]
    fn a_column_cannot_be_dragged_below_the_minimum() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        press(&mut lv, &th, 144, 3, &mut ev);
        drag(&mut lv, &th, 10, 3, &mut ev); // far past the left edge
        assert_eq!(lv.columns()[0].w, ListView::MIN_COL_W);
    }

    #[test]
    fn a_header_press_off_the_boundary_still_sorts() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.set_rows(text_rows(&[&["a", "1"], &["b", "2"]]), vec![]);
        // Well inside column 0's heading, more than GRAB from x=144.
        press(&mut lv, &th, 120, 3, &mut ev);
        assert_eq!(lv.sort(), (Some(0), false));
        assert!(!lv.user_sized());
    }

    #[test]
    fn the_last_columns_right_edge_is_a_resize_handle() {
        // This client keeps the last column grabbable (the vendor's is too);
        // the bar-forward check in on_mouse_down protects the scrollbar's edge,
        // which is elsewhere.
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        press(&mut lv, &th, 204, 3, &mut ev); // ID's right edge
        drag(&mut lv, &th, 224, 3, &mut ev);
        assert_eq!(lv.columns()[1].w, 80);
    }

    // --- horizontal overflow ---
    //
    // `list()` is 300 wide with columns summing 140 + 60 = 200, and its inner
    // width beside the vertical bar is 300 - 2 - 13 = 285. So it fits, and the
    // bar shows only after a column is dragged (or set) past that.

    #[test]
    fn the_horizontal_bar_shows_only_when_the_columns_overflow() {
        let th = theme();
        let mut lv = list(&th);
        lv.sync_bar();
        assert!(!lv.hbar_on, "200px of columns fit 285px of view");
        lv.columns_mut()[1].w = 400; // sum 540 > 285
        lv.sync_bar();
        assert!(lv.hbar_on);
    }

    #[test]
    fn the_horizontal_offset_clamps_to_the_overflow() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th);
        lv.columns_mut()[1].w = 400; // sum 540, inner_w 285 → maxleft 255
        lv.sync_bar();
        for _ in 0..100 {
            lv.on_wheel_h(1, &ctx(&th, 0.0), &mut ev);
        }
        assert_eq!(lv.left, 540 - 285);
        for _ in 0..100 {
            lv.on_wheel_h(-1, &ctx(&th, 0.0), &mut ev);
        }
        assert_eq!(lv.left, 0);
    }

    #[test]
    fn a_horizontal_wheel_on_a_fitting_list_is_not_consumed() {
        let th = theme();
        let mut ev = Vec::new();
        let mut lv = list(&th); // columns fit
        lv.sync_bar();
        assert!(!lv.on_wheel_h(1, &ctx(&th, 0.0), &mut ev));
        assert_eq!(lv.left, 0);
    }

    #[test]
    fn a_headerless_list_never_grows_a_horizontal_bar() {
        // A chat log fits its text to width and scrolls only up and down; a
        // horizontal bar there would be a bar for prose. Even with a column far
        // wider than the view, `hbar_on` stays false because there is no header.
        let th = theme();
        let mut lv =
            ListView::new(7, Rect::new(0, 0, 200, 120), cols(&[("", 600)]), &th).headers(false);
        lv.sync_bar();
        assert!(!lv.hbar_on);
    }

    // --- goldens ---

    /// A list showing everything the contract asks a golden to show, plus two
    /// text areas: one with the caret mid-paragraph and one with it exactly at
    /// a wrap point.
    fn draw_sheet() -> crate::raster::Buffer {
        let th = theme();
        render_to_buffer(420, 300, 1.0, |s| {
            s.clear(th.chrome);
            let cx = ctx(&th, 0.0);

            // An 8x8 flat icon, so the icon row has something real in it.
            let icon = Rc::new(IndexedImage::new(
                8,
                8,
                (0..64)
                    .map(|i| {
                        let (x, y) = (i % 8, i / 8);
                        if (x - 4i32).abs() + (y - 4i32).abs() < 4 {
                            1
                        } else {
                            0
                        }
                    })
                    .collect(),
                vec![None, Some(Color(0x00_CC44))],
            ));

            let mut lv = ListView::new(
                1,
                Rect::new(8, 8, 260, 150),
                cols(&[("Name", 130), ("Size", 70)]),
                &th,
            );
            lv.set_rows(
                vec![
                    vec![Cell::from("Alice"), Cell::from("1,024")],
                    vec![Cell::from("Bob"), Cell::from("2")],
                    vec![
                        Cell::from("a name far too long for its column"),
                        Cell::from("77"),
                    ],
                    vec![Cell::from("downloading"), Cell::Progress(0.42)],
                    vec![Cell::from("carol: hello there"), Cell::from("9")],
                ],
                vec![
                    RowStyle {
                        icon: Some(icon),
                        ..RowStyle::default()
                    },
                    RowStyle::default(),
                    RowStyle::default(),
                    RowStyle::default(),
                    RowStyle {
                        fg: Some(Color(0xFF_8800)),
                        plain_upto: 7, // "carol: " keeps the plain colour
                        ..RowStyle::default()
                    },
                ],
            );
            lv.set_sort(Some(1)); // a sort arrow in the header
            lv.set_selected(lv.view().get(1).copied());
            draw_tree(&mut lv, s, Point::default(), &cx);

            // Caret mid-paragraph.
            let mut a = TextArea::new(2, Rect::new(8, 168, 200, 62));
            a.set_text("the quick brown fox jumps over the lazy dog");
            a.on_focus(true);
            a.set_caret(0, 14);
            draw_tree(&mut a, s, Point::default(), &cx);

            // Caret exactly at the first wrap point. Painted once to learn
            // where that is, then moved there and painted again.
            let mut b = TextArea::new(3, Rect::new(216, 168, 196, 62));
            b.set_text("the quick brown fox jumps over the lazy dog");
            b.on_focus(true);
            draw_tree(&mut b, s, Point::default(), &cx);
            let brk = b.segments()[0].2;
            b.set_caret(0, brk);
            draw_tree(&mut b, s, Point::default(), &cx);

            // A headerless list with a filter caption, which is the chat-log
            // shape and the one place `filter` is drawn without a header band.
            let mut chat = ListView::new(4, Rect::new(276, 8, 136, 150), cols(&[("", 120)]), &th)
                .headers(false);
            chat.set_rows(
                (0..12)
                    .map(|i| vec![Cell::from(format!("line {i} of the log"))])
                    .collect(),
                vec![],
            );
            draw_tree(&mut chat, s, Point::default(), &cx);
        })
    }

    #[test]
    fn golden_list_sheet() {
        // Looked at before the number was pasted in, which is the only thing
        // that makes a golden a test: the sort arrow is on Size, the rows are
        // in NUMERIC order (0.42, 2, 9, 77, 1,024) and not in text order, the
        // selected row is Bob in the theme's yellow, the long name ends in an
        // ellipsis, "carol: " is white and "hello there" is orange, the icon
        // row is indented past its icon, and both text areas show their caret
        // — one mid-word, one exactly at the wrap point.
        //
        // TEXT-BEARING: pinned to the `ab_glyph` version and the DejaVu bytes
        // together, so a bump to either invalidates it.
        assert_golden("list_sheet", &draw_sheet(), 0xab39_5a62_fc44_d5c5);
    }
}
