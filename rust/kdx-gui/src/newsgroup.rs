//! Making, editing and deleting a newsgroup — 600, 604 and 601 (§7.6).
//!
//! Ported from `impl/kdx_gui.py::newsgroup_window` (line 4249), which serves
//! **New** and **Edit** alike, together with its `_ng_fill`, `_ng_cycle` and
//! `newsgroup_delete`.
//!
//! # Four controls, and the fourth is the whole point
//!
//! The vendor's own dialog has exactly four things — Name, Description, Archive
//! Size and an Access List of account classes (`captures/ng-edit.png`, and the
//! Python's own comment says *"ours had the first two"*). The access list is
//! not decoration:
//!
//! **§7.6's two access masks are two `u32be` at `+0x18` and `+0x1c`, bit 31 =
//! class 0.** protocol.md was wrong about this for months — it read `+0x18` and
//! `+0x20` as two 8-byte per-class bitmaps indexed by `id // 8`, under a
//! `CONFIRMED` tag that had never been earned — and under that reading the
//! vendor client's own `80000000`/`80000000` decodes as *"classes 7 and 39 may
//! read, nobody may post"*. The visible cost was that **a client that created a
//! newsgroup was denied access to it** (`1/20`) the moment it clicked on it. So
//! a window that writes these two words has to be built on the corrected
//! reading, and it is built on [`news::class_mask`], which is the one place in
//! this tree that knows which bit a class is.
//!
//! Archive size is a `u16be` at `+0x32` — **not** a `u32be` at `+0x30`, which
//! is a second correction from the same section: both readings agree on
//! anything a client is likely to write, and disagree on the `00 01 00 32` a
//! stock server's own group carries. [`news::build_newsgroup`] writes it in the
//! right place and clamps to [`news::ARCHIVE_MAX_KB`]; this window only has to
//! read a number out of a box.
//!
//! # Three levels, because the wire has two bits
//!
//! `NG_ACCESS = ("No access", "Read only", "Read and post")` — the Python's
//! tuple, kept. Two masks give four combinations and only three of them mean
//! anything: post-without-read is a class that may write where it cannot look,
//! which no vendor dialog can express. So a class is a **level** here and the
//! two masks are derived from it, which makes that fourth state unreachable
//! rather than merely discouraged. [`cycle`] and [`level_of`] are the pair.
//!
//! # An empty class list must not empty the masks
//!
//! This is the one place this port deliberately does **not** follow the Python.
//! `_ng_fill` builds `win.levels` from `st.classes`, and `save` then rebuilds
//! both masks from `win.levels` — so a client whose 505 was refused, which is
//! every client that is not an administrator, sends `read = 0, post = 0` and
//! creates a group nobody may read. That is §7.6's lockout again by a different
//! road.
//!
//! Here the masks are the state and the rows are a *view* of them. A missing
//! class list costs the **names** — the grid says so in as many words — and
//! never the bits: an unedited window sends the defaults ([`news::READ_ALL`]
//! and [`news::POST_ADMIN_ONLY`], which is what a stock group holds), and an
//! Edit window sends back whatever the group's own 603 gave it.
//!
//! # Where the class names come from
//!
//! 505 Get Account Class List → 506 (§7.5). The id **is** the record's index,
//! which is also how a §7.6 mask numbers its bits, so the two agree with no
//! translation. 505 is gated on §7.5's byte 9 `0x40`, which only an
//! administrator holds; a refusal lands in the transcript as any other `1/20`
//! does and the grid falls back to the message above.
//!
//! # What is not ported
//!
//! `_ng_access_menu` — the Python's second-click menu offering the three levels
//! directly. Double-clicking a row cycles, which is `_ng_cycle`'s own primary
//! path and needs no menu action, no `Context` variant and no shell arm. The
//! seam is one `EventKind::ContextRequested` arm here and three items in
//! `menu.rs`.
//!
//! # Never against a public server
//!
//! With `newspost`, this is the part of the client that WRITES to somebody
//! else's board — and it creates and deletes. Public KDX servers are read-only
//! for this project: the live target is `kdxd` from this tree or the vendor
//! server in `docker/vendor_server.sh`.

use std::cell::RefCell;

use kdx_net::messages::{be32, text};
use kdx_net::news::{self, Newsgroup, NewsgroupInfo, NewsgroupSpec};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{
    widget_mut, Button, Event, EventKind, Label, Panel, Scrollbar, TextField,
};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{NetCmd, ServerId};
use crate::text as gtext;

// =============================================================================
// The two windows' ids
// =============================================================================

/// The editor. One window for both verbs — see [`ids::NEWSGROUP_WIN`].
pub const WIN: WidgetId = ids::NEWSGROUP_WIN;
const F_NAME: WidgetId = WIN + 0x01;
const F_DESC: WidgetId = WIN + 0x02;
const F_ARCHIVE: WidgetId = WIN + 0x03;
const ACCESS: WidgetId = WIN + 0x04;
const MSG: WidgetId = WIN + 0x05;
const B_SAVE: WidgetId = WIN + 0x06;
const B_CANCEL: WidgetId = WIN + 0x07;
const L_FIRST: WidgetId = WIN + 0x10;

/// The confirmation in front of a 601.
pub const DELETE_WIN: WidgetId = ids::NEWSGROUP_DELETE_WIN;
const D_ASK: WidgetId = DELETE_WIN + 0x01;
const D_OK: WidgetId = DELETE_WIN + 0x02;
const D_CANCEL: WidgetId = DELETE_WIN + 0x03;

/// The two blocks [`owns`] claims must not meet, and the arithmetic that says
/// so is cheap enough to do at compile time — `ids.rs`'s own habit.
const _: () = assert!(WIN + 0x1000 <= DELETE_WIN);

/// Does this id belong to either of this module's windows?
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + 0x1000).contains(&id) || (DELETE_WIN..DELETE_WIN + 0x1000).contains(&id)
}

// =============================================================================
// Layout
// =============================================================================

const WIN_W: i32 = 460;
const WIN_H: i32 = 336;
const LABEL_X: i32 = 12;
const FIELD_X: i32 = 120;
const FIELD_W: i32 = WIN_W - FIELD_X - LABEL_X;
/// Wide enough for `1024` and no wider: the cap is four digits.
const ARCHIVE_W: i32 = 70;
const GRID_Y: i32 = 120;
const GRID_H: i32 = 140;
const GRID_W: i32 = WIN_W - 2 * LABEL_X;
/// See the column's own comment in [`open`]: measured, not guessed.
const CLASS_COL_W: i32 = 300;
const BUTTON_W: i32 = 84;
const BUTTON_Y: i32 = 292;

const DELETE_W: i32 = 380;
const DELETE_H: i32 = 124;

// =============================================================================
// The three levels
// =============================================================================

/// `kdx_gui.py::NG_ACCESS`, verbatim. The index is the level and the level is
/// what [`cycle`] steps through.
pub const ACCESS_NAMES: [&str; 3] = ["No access", "Read only", "Read and post"];

/// What one class may do, from the two masks: 0 nothing, 1 read, 2 read and
/// post.
///
/// A class that is in the post mask and not the read mask reads as **2** and
/// not as some fourth thing. Such a record is not one this window can produce
/// (see [`cycle`]), but it is one a server can *send*: 603 hands back two
/// independent words, and a group configured by another client — or by a
/// vendor dialog with a bug in it — may carry any pair at all. Showing it as
/// the more permissive of the two is the honest reading of "may post", and a
/// Save then normalises it rather than writing the odd state back.
pub fn level_of(read_mask: u32, post_mask: u32, class: u8) -> u8 {
    let bit = match class {
        c if c < news::ACCESS_CLASSES => 1u32 << (31 - u32::from(c)),
        _ => return 0,
    };
    if post_mask & bit != 0 {
        2
    } else if read_mask & bit != 0 {
        1
    } else {
        0
    }
}

/// Set one class's level in the two masks, or step it on by one.
///
/// `to` is `None` for the double-click — `_ng_cycle`'s
/// `(win.levels.get(cid, 0) + 1) % 3` — and `Some(level)` for a caller that
/// knows which one it wants.
///
/// **Post implies read**, always: level 2 sets both bits and level 1 sets read
/// and clears post. That is what keeps the meaningless fourth combination out
/// of the record this window builds.
pub fn cycle(read_mask: &mut u32, post_mask: &mut u32, class: u8, to: Option<u8>) {
    if class >= news::ACCESS_CLASSES {
        return;
    }
    let bit = 1u32 << (31 - u32::from(class));
    let level = to.unwrap_or_else(|| (level_of(*read_mask, *post_mask, class) + 1) % 3);
    match level {
        2 => {
            *read_mask |= bit;
            *post_mask |= bit;
        }
        1 => {
            *read_mask |= bit;
            *post_mask &= !bit;
        }
        _ => {
            *read_mask &= !bit;
            *post_mask &= !bit;
        }
    }
}

/// The grid, as rows. **Pure**, which is what makes the whole access feature
/// testable without a window.
///
/// One row per known class, in id order. With no class list there is one row
/// saying so, because a table with nothing in it and a table that is still
/// loading look identical and only one of them is worth waiting for — the
/// Python's `[["(no classes yet)", ""]]` with the reason spelled out.
pub fn rows(classes: &[String], read_mask: u32, post_mask: u32, creating: bool) -> Vec<Vec<Cell>> {
    if classes.is_empty() {
        // TWO rows, and the second one is the load-bearing half: a person
        // looking at an empty access table has to be told that Save is still
        // safe, or the reasonable thing to do is to close the window and give
        // up. See the module comment on why the Python's arrangement is not
        // this one — under it, pressing Save here would have sent two zero
        // masks and made a group nobody could read.
        let one = |t: &str| vec![Cell::from(t), Cell::from("")];
        return vec![
            one("(the server has not listed its account classes)"),
            one(if creating {
                "the defaults are sent: all read, class 0 posts"
            } else {
                "this group's own access is sent back unchanged"
            }),
        ];
    }
    classes
        .iter()
        .enumerate()
        .map(|(i, name)| {
            // The id is the index — §7.5 for the class list, §7.6 for the mask
            // bit — so a list longer than 32 has classes no mask can name. They
            // are shown and read as "No access", which is what the server will
            // enforce, rather than hidden.
            let level = level_of(read_mask, post_mask, i as u8);
            vec![
                Cell::from(gtext::clip(name, gtext::CLIP_CELL)),
                Cell::from(ACCESS_NAMES[level as usize]),
            ]
        })
        .collect()
}

// =============================================================================
// 506 Account Class List
// =============================================================================

/// One 506 record's stride: a 16-byte permission bitmap, a timestamp, and a
/// `u8` name length at `+0x2c`, with the name from `+0x30`.
const CLASS_RECORD_HEAD: usize = 0x30;

/// The class **names** a 506 payload carries, in id order (§7.5).
///
/// Here and not in `kdx-net` for one reason: this is the only thing in the
/// client that has ever needed a 506, and half a records module in a protocol
/// crate — with the permission bitmap, the 503 variant and the 504 writer that
/// would have to come with it — is a larger thing than the feature that wants
/// it. The seam, when an accounts editor arrives, is `kdx_net::accounts`, and
/// this function moves there whole.
///
/// # The payload is hostile
///
/// The count is read and **never used to size anything**: the walk stops at the
/// first record that does not fit, exactly as
/// [`news::parse_newsgroup_list`] does and for the same reason. A server that
/// declares four thousand classes and sends one gets one name back.
///
/// The list is capped at [`news::ACCESS_CLASSES`] entries *for display*, since
/// a §7.6 mask has 32 bits and a row for a class no mask can address is a row
/// that cannot be edited. A stock server ships twelve.
pub fn parse_class_names(payload: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let Some(count) = be32(payload, 0) else {
        return out;
    };
    let mut off = 4usize;
    while out.len() < news::ACCESS_CLASSES as usize && (out.len() as u32) < count {
        let Some(head_end) = off.checked_add(CLASS_RECORD_HEAD) else {
            break;
        };
        if head_end > payload.len() {
            break;
        }
        let name_len = payload[off + 0x2c] as usize;
        // Bounded by a u8 on top of a bounded offset, so no overflow.
        let end = head_end + name_len;
        if end > payload.len() {
            break;
        }
        out.push(text(&payload[head_end..end]));
        // round4 of the declared length, which is how every §7 record strides.
        let declared = CLASS_RECORD_HEAD + name_len;
        off += declared.div_ceil(4) * 4;
    }
    out
}

// =============================================================================
// What the open window is about
// =============================================================================

/// The group being made or edited.
///
/// Beside the module rather than in the window, for `newspost::TARGET`'s
/// reason: `kdx_ui::window::Window` has no slot for application data, and this
/// belongs to the one form rather than to any `ServerState`. UI thread only,
/// one window, nothing `Send`.
///
/// **The two masks live here and not in the grid.** The grid is a view: it is
/// rebuilt from these on every change, and a class the server has not named yet
/// still has its bits. See the module comment on why that is not the Python's
/// arrangement.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Target {
    server: ServerId,
    /// 0 creates (600); anything else edits that group (604).
    group_id: u32,
    read_mask: u32,
    post_mask: u32,
    /// Class names in id order, empty until a 506 arrives.
    classes: Vec<String>,
}

/// The group a 601 would delete.
#[derive(Clone, Debug, PartialEq, Eq)]
struct DeleteTarget {
    server: ServerId,
    group_id: u32,
    name: String,
}

thread_local! {
    static TARGET: RefCell<Option<Target>> = const { RefCell::new(None) };
    static DELETING: RefCell<Option<DeleteTarget>> = const { RefCell::new(None) };
}

/// Which server and group the open editor is for — `(server, 0)` while it is
/// creating one.
///
/// The shell reads this to decide whether an arriving 603 or 506 is this
/// window's business. **Both halves are checked**, because a 603 is a reply on
/// one link and the editor may have been reopened on another since it was
/// asked for.
pub fn editing() -> Option<(ServerId, u32)> {
    TARGET.with(|t| t.borrow().as_ref().map(|t| (t.server, t.group_id)))
}

/// Forget both forms' targets. Called on `WindowClosed`.
pub fn forget() {
    TARGET.with(|t| *t.borrow_mut() = None);
}

/// Forget the delete confirmation's target.
pub fn forget_delete() {
    DELETING.with(|t| *t.borrow_mut() = None);
}

// =============================================================================
// Building the editor
// =============================================================================

/// Open the editor: **New** when `group` is `None`, **Edit** when it is a group
/// off this server's 606.
///
/// **Never registers itself** (app contract §3.2): `Client::show` is the only
/// place raise-or-build is written.
///
/// The 606 record supplies the name and the description at once so the window
/// is not blank while the 602 is in flight — the Python's
/// `(group or {}).get("name", ...)` — and the 603 that follows fills in the
/// archive size and the two masks. `classes` is whatever the server has already
/// listed; the shell asks 505 when it is empty.
pub fn open(
    ui: &mut Ui,
    server: ServerId,
    group: Option<&Newsgroup>,
    classes: &[String],
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let editing = group.map(|g| g.group_id).unwrap_or(0);

    TARGET.with(|t| {
        *t.borrow_mut() = Some(Target {
            server,
            group_id: editing,
            // A new group starts the way a stock one is configured: everybody
            // reads, class 0 posts (§7.6, and `NewsgroupSpec::default`). An
            // edit starts here too and is overwritten the moment the 603
            // lands — which is better than starting at zero, because a 602 that
            // is refused then leaves a window that would lock the group down if
            // somebody pressed Save.
            read_mask: news::READ_ALL,
            post_mask: news::POST_ADMIN_ONLY,
            classes: classes.to_vec(),
        })
    });

    let mut win = Window::new(
        WIN,
        Rect::new(300, 140, WIN_W, WIN_H),
        if editing == 0 {
            "Kadex New Newsgroup"
        } else {
            "Kadex Edit Newsgroup"
        },
    );
    // A form has nothing to expand into, and the grid is 32 rows at the most —
    // `identity`'s reason, and the upload dialog's.
    win.resizable = false;
    win.maximizable = false;

    let mut label_id = L_FIRST;
    let mut label = |c: &mut Panel, at: Point, t: &str, small: bool| {
        let l = Label::new(label_id, at, t)
            .color(if small { th.text_dim } else { th.text })
            .font(if small { th.font_small } else { th.font })
            // Capped like every other label in this client: a `Label` has width
            // 0 and draws until it runs out of text, which is how a server's
            // error message once walked out of the sidebar.
            .max_w(WIN_W - at.x - LABEL_X);
        label_id += 1;
        c.base_mut().add(Box::new(l));
    };

    {
        let c: &mut Panel = win.content_mut();

        // --- the two strings ------------------------------------------------
        for (i, (t, id, value)) in [
            ("Name:", F_NAME, group.map(|g| g.name.as_str()).unwrap_or("")),
            (
                "Description:",
                F_DESC,
                group.map(|g| g.description.as_str()).unwrap_or(""),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let y = 14 + i as i32 * 30;
            label(c, Point::new(LABEL_X, y), t, false);
            c.base_mut().add(Box::new(
                TextField::new(id, Point::new(FIELD_X, y - 4), FIELD_W, &th)
                    // Clipped on the way IN as well as out: both are `u8`
                    // lengths on the wire and this one came off a 606, so it is
                    // a PEER string and §4's rule applies before anything
                    // measures it.
                    .text(gtext::clip(value, gtext::CLIP_CELL))
                    // Return anywhere in this form means Save, which is the
                    // default button.
                    .submit_on_enter(true),
            ));
        }

        // --- the archive ----------------------------------------------------
        label(c, Point::new(LABEL_X, 74), "Archive size:", false);
        c.base_mut().add(Box::new(
            TextField::new(F_ARCHIVE, Point::new(FIELD_X, 70), ARCHIVE_W, &th)
                .text(news::ARCHIVE_DEFAULT_KB.to_string())
                .submit_on_enter(true),
        ));
        // The manual's own explanation, because "archive size" says nothing on
        // its own — `newsgroup_window`'s label, kept: the server moves old posts
        // out to a text file beside itself.
        label(
            c,
            Point::new(FIELD_X + ARCHIVE_W + 8, 74),
            &format!(
                "KB \u{2014} old posts move to a file, up to {}",
                news::ARCHIVE_MAX_KB
            ),
            true,
        );

        // --- the access grid ------------------------------------------------
        label(c, Point::new(LABEL_X, 100), "Access:", false);
        label(
            c,
            Point::new(FIELD_X, 102),
            "double-click a class to change what it may do",
            true,
        );
        c.base_mut().add(Box::new(ListView::new(
            ACCESS,
            Rect::new(LABEL_X, GRID_Y, GRID_W, GRID_H),
            vec![
                // **300 and not 240**, which the first render of this window
                // settled: the Access column never holds more than
                // `"Read and post"`, and 240 cut the placeholder sentence at
                // `"(the server has not listed its account cla…"`. The wide
                // column is the one that carries a peer's string.
                Column::new("Account class", CLASS_COL_W),
                // The scrollbar's width is reserved rather than assumed free:
                // twelve classes fit and thirty-two do not, and text drawn under
                // the bar is text you cannot read.
                Column::new("Access", GRID_W - CLASS_COL_W - Scrollbar::W - 2),
            ],
            &th,
        )));

        // --- the line every refusal lands on --------------------------------
        //
        // Built in `accent_hi` and left that colour, because it only ever says
        // why something did not happen: `Label` has no `set_color`, and a label
        // built with the theme's text colour is one nothing can later turn red
        // (app contract §3.1).
        c.base_mut().add(Box::new(
            Label::new(MSG, Point::new(LABEL_X, 268), "")
                .color(th.accent_hi)
                .font(th.font_small)
                .max_w(GRID_W),
        ));

        // "Cancel" spelled exactly so: `WindowSet::on_key` answers Escape by
        // looking for a button named `Cancel` or `Close`.
        let right = WIN_W - LABEL_X - BUTTON_W;
        c.base_mut().add(Box::new(
            Button::new(
                B_SAVE,
                Point::new(right - BUTTON_W - 6, BUTTON_Y),
                BUTTON_W,
                if editing == 0 { "Create" } else { "Save" },
                &th,
            )
            .default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            B_CANCEL,
            Point::new(right, BUTTON_Y),
            BUTTON_W,
            "Cancel",
            &th,
        )));
    }

    let id = ui.windows_mut().add_window(win);
    // After `add_window`, because both go through the same writers the events
    // use — one writer per widget, not two.
    redraw_grid(ui);
    if editing != 0 {
        set_status(ui, "reading the newsgroup \u{2026}");
    }
    ui.windows_mut().set_focus(Some(F_NAME));
    id
}

/// Is the editor on screen? The window set is the authority, never a remembered
/// flag.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Is the delete confirmation on screen?
pub fn is_delete_open(ui: &Ui) -> bool {
    ui.windows().window(DELETE_WIN).is_some()
}

/// Say why something did not happen, or what is being waited for.
pub fn set_status(ui: &mut Ui, line: &str) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), MSG) {
        // Capped: a server's own refusal text reaches this label, and a bound
        // in a document is not a bound in a parser (§4).
        l.set_text(gtext::clip(line, gtext::CLIP_PROSE));
    }
    ui.windows_mut().mark_dirty();
}

/// Rebuild the grid from the masks the target holds. The one writer.
fn redraw_grid(ui: &mut Ui) {
    let Some(t) = TARGET.with(|t| t.borrow().clone()) else {
        return;
    };
    let th = ui.theme().clone();
    let body = rows(&t.classes, t.read_mask, t.post_mask, t.group_id == 0);
    // Dimmed and in the small font when it is the placeholder rather than a
    // class: it is a sentence about the table, not a row of it.
    let styles = if t.classes.is_empty() {
        vec![
            RowStyle {
                fg: Some(th.text_dim),
                font: Some(th.font_small),
                ..RowStyle::default()
            };
            body.len()
        ]
    } else {
        vec![RowStyle::default(); body.len()]
    };
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), ACCESS) {
        let keep = lv.selected();
        lv.set_rows(body, styles);
        lv.set_selected(keep);
    }
    ui.windows_mut().mark_dirty();
}

/// A 506 arrived: name the classes.
///
/// # An EDIT's masks are untouched
///
/// They are the state and this is only the legend, which is what lets an
/// account whose 505 was refused still edit a group's access: it sees no names,
/// and every bit it did not touch goes back unchanged. A group may perfectly
/// well grant a class this server has since renamed or removed, and a client
/// that quietly dropped those bits would take access away from somebody by
/// opening a window.
///
/// # A CREATE's are re-seeded to the classes that exist
///
/// `_ng_fill`'s `elif not win.levels` branch, and the vendor's own writer: its
/// *New Newsgroup* dialog set to *Administrator: Read, Post* sends
/// `80000000`/`80000000` — exactly what the grid shows and **nothing for the
/// classes it does not list**. Until the 506 lands there is no grid, so the
/// defaults have to be the whole 32 bits ([`news::READ_ALL`]) or an account
/// that cannot ask would create a group nobody may read; once it lands, the
/// honest record is the one the person can actually see.
///
/// Only when the list was **empty** before, so a second 506 cannot undo an edit
/// somebody made in the grid.
pub fn set_classes(ui: &mut Ui, names: &[String]) {
    TARGET.with(|t| {
        let mut t = t.borrow_mut();
        let Some(t) = t.as_mut() else { return };
        let first = t.classes.is_empty();
        t.classes = names.to_vec();
        if first && t.group_id == 0 && !names.is_empty() {
            let known: Vec<u8> = (0..names.len().min(news::ACCESS_CLASSES as usize) as u8).collect();
            t.read_mask = news::class_mask(&known);
            t.post_mask = news::POST_ADMIN_ONLY;
        }
    });
    redraw_grid(ui);
}

/// A 603 arrived: fill the form in from the group's own record.
///
/// `_ng_fill`'s `info is not None` branch. The name and description are
/// overwritten from the record, which is what makes this window show the group
/// as the **server** has it rather than as a possibly-stale 606 listed it.
///
/// The caller has already checked that this 603 is for the group being edited;
/// the group id is checked again here, because a 602 for one group and a push
/// for another are the same frame type and this is the cheaper place to be sure.
pub fn apply_info(ui: &mut Ui, info: &NewsgroupInfo) {
    let ours = TARGET.with(|t| {
        let mut t = t.borrow_mut();
        let Some(t) = t.as_mut() else { return false };
        if t.group_id != info.group_id || t.group_id == 0 {
            return false;
        }
        t.read_mask = info.read_mask;
        t.post_mask = info.post_mask;
        true
    });
    if !ours {
        return;
    }
    let (name, desc, kb) = (
        gtext::clip(&info.name, gtext::CLIP_CELL),
        gtext::clip(&info.description, gtext::CLIP_CELL),
        // Raw as received, which may exceed the cap: `NewsgroupInfo::archive_kb`
        // says the clamp belongs on the way out, and `build_newsgroup` applies
        // it. Showing the number the server actually holds is the honest thing;
        // showing 1024 for a group that says 4464 would hide a disagreement.
        info.archive_kb.to_string(),
    );
    if let Some(w) = ui.windows_mut().window_mut(WIN) {
        for (id, v) in [(F_NAME, name), (F_DESC, desc), (F_ARCHIVE, kb)] {
            if let Some(f) = widget_mut::<TextField>(w.content_mut(), id) {
                f.set_value(v);
            }
        }
    }
    redraw_grid(ui);
    set_status(ui, "");
}

// =============================================================================
// The delete confirmation
// =============================================================================

/// Open "Delete newsgroup X?" — `kdx_gui.py::newsgroup_delete`, ported.
///
/// A confirmation and not a straight 601, because a 601 is not undoable and
/// takes every post in the group with it. The Python asks too.
pub fn open_delete(
    ui: &mut Ui,
    server: ServerId,
    group_id: u32,
    name: &str,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(DELETE_WIN, ev);
    let th = ui.theme().clone();
    let shown = gtext::clip(name, gtext::CLIP_CELL);
    DELETING.with(|t| {
        *t.borrow_mut() = Some(DeleteTarget {
            server,
            group_id,
            name: shown.clone(),
        })
    });

    let mut win = Window::new(
        DELETE_WIN,
        Rect::new(340, 210, DELETE_W, DELETE_H),
        "Kadex Delete Newsgroup",
    );
    win.resizable = false;
    win.maximizable = false;
    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(
            Label::new(
                D_ASK,
                Point::new(16, 16),
                // The id as well as the name: two groups may share a name, and
                // the id is what the 601 actually carries.
                format!("Delete newsgroup {shown:?} (id {group_id})?"),
            )
            .color(th.text)
            .font(th.font)
            .max_w(DELETE_W - 32),
        ));
        c.add(Box::new(
            Label::new(
                D_ASK + 0x10,
                Point::new(16, 42),
                "Every post in it goes with it, and a 601 cannot be undone.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(DELETE_W - 32),
        ));
        // **Cancel is the default button, and Delete is not.** Everywhere else
        // in this client Return means "do the thing"; here the thing is not
        // undoable, so Return and Escape both mean leave. `WindowSet::on_key`
        // finds `Cancel` for Escape either way.
        c.add(Box::new(Button::new(
            D_OK,
            Point::new(DELETE_W - 2 * BUTTON_W - 22, DELETE_H - 40),
            BUTTON_W,
            "Delete",
            &th,
        )));
        c.add(Box::new(
            Button::new(
                D_CANCEL,
                Point::new(DELETE_W - BUTTON_W - 16, DELETE_H - 40),
                BUTTON_W,
                "Cancel",
                &th,
            )
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(D_CANCEL));
    id
}

// =============================================================================
// Events
// =============================================================================

/// What the shell should do about an event in either window.
///
/// An enum and never a closure — the toolkit has no callbacks, and the shell is
/// the only thing that may talk to a socket.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Handled here; nothing for the shell to do.
    None,
    /// 600 Create Newsgroup, or 604 Set Newsgroup when the spec's `group_id` is
    /// not 0. **Then ask 605 again** — see [`Action::request`].
    Save {
        server: ServerId,
        /// Boxed: `NewsgroupSpec` is two `String`s and five words, and an
        /// `Action` is matched on in the shell by value.
        spec: Box<NewsgroupSpec>,
    },
    /// 601 Delete Newsgroup.
    Delete { server: ServerId, group_id: u32 },
    /// Shut the editor.
    Close,
    /// Shut the confirmation.
    CloseDelete,
}

impl Action {
    /// The frame this action wants on the wire, if it wants one.
    ///
    /// **600 and 604 are one arm**, because they are one record: §7.6's table
    /// says *"the same record with the group id filled in"*, and
    /// [`news::build_newsgroup`] is the one builder for both. Choosing the
    /// opcode off the id here is what makes the window a single form.
    pub fn command(&self) -> Option<NetCmd> {
        match self {
            Action::Save { spec, .. } => Some(NetCmd::NewsGroupSave { spec: spec.clone() }),
            Action::Delete { group_id, .. } => Some(NetCmd::NewsGroupDelete { group_id: *group_id }),
            _ => None,
        }
    }
}

/// One event that belongs to one of this module's windows.
pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        // Double-click on a class: step it on by one. `_ng_cycle`.
        //
        // On ACTIVATION and never on selection, which is the Python's own
        // comment and worth keeping whole: *"a list fires on_select for arrow
        // keys as well, so walking down the classes with the keyboard would
        // have quietly rewritten every one of them."*
        (EventKind::Activated(i), ACCESS) => {
            let i = *i;
            let stepped = TARGET.with(|t| {
                let mut t = t.borrow_mut();
                let Some(t) = t.as_mut() else { return false };
                if i >= t.classes.len() {
                    return false;
                }
                let (mut r, mut p) = (t.read_mask, t.post_mask);
                cycle(&mut r, &mut p, i as u8, None);
                t.read_mask = r;
                t.post_mask = p;
                true
            });
            if stepped {
                redraw_grid(ui);
            }
            Action::None
        }
        (EventKind::Clicked, B_SAVE)
        | (EventKind::Submitted, F_NAME)
        | (EventKind::Submitted, F_DESC)
        | (EventKind::Submitted, F_ARCHIVE) => submit(ui),
        (EventKind::Clicked, B_CANCEL) => Action::Close,
        (EventKind::WindowClosed, WIN) => {
            // Only when it is really gone: [`open`] closes the previous form
            // before it builds the new one, so the `WindowClosed` that produces
            // arrives AFTER the replacement and its target are in place —
            // `newspost::on_event`'s arrangement, and the same trap.
            if !is_open(ui) {
                forget();
            }
            Action::None
        }

        (EventKind::Clicked, D_OK) => match DELETING.with(|t| t.borrow().clone()) {
            Some(t) => Action::Delete {
                server: t.server,
                group_id: t.group_id,
            },
            None => Action::CloseDelete,
        },
        (EventKind::Clicked, D_CANCEL) => Action::CloseDelete,
        (EventKind::WindowClosed, DELETE_WIN) => {
            if !is_delete_open(ui) {
                forget_delete();
            }
            Action::None
        }
        _ => Action::None,
    }
}

/// Read the three boxes, check them, and either refuse with a reason or hand
/// the record up. `newsgroup_window`'s `save`.
fn submit(ui: &mut Ui) -> Action {
    let Some(t) = TARGET.with(|t| t.borrow().clone()) else {
        return Action::None;
    };
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return Action::None;
    };
    let field = |w: &mut Window, id: WidgetId| {
        widget_mut::<TextField>(w.content_mut(), id)
            .map(|f| f.value().trim().to_string())
            .unwrap_or_default()
    };
    let name = field(w, F_NAME);
    let description = field(w, F_DESC);
    let archive = field(w, F_ARCHIVE);

    // `if not name: "a newsgroup needs a name"`. A group with no name is a row
    // in the tree with nothing in it, and 606 has a `u8` length that accepts 0.
    if name.is_empty() {
        set_status(ui, "a newsgroup needs a name");
        return Action::None;
    }
    // Bytes, because both lengths are `u8`s on the wire (§7.6) and a name of
    // 100 Japanese characters is 300 bytes. Refused and never trimmed —
    // `rooms::FIELD_MAX`'s rule and `newspost`'s: `build_newsgroup` calls
    // `wire_capped`, which cuts at a byte boundary and reports nothing, so a
    // client that handed it a long string would send half a name and say it
    // had worked.
    for (what, v) in [("name", &name), ("description", &description)] {
        if v.len() > 255 {
            set_status(
                ui,
                &format!(
                    "the {what} is {} bytes; a newsgroup record carries 255 and the rest \
                     would be cut",
                    v.len()
                ),
            );
            return Action::None;
        }
    }
    // `int(nw.archive.text.strip() or ARCHIVE_DEFAULT_KB)` — an empty box is
    // the default and anything that is not a number is refused, both the
    // Python's. Parsed as a `u32` and not a `u16`: `NewsgroupSpec::archive_kb`
    // is a `u32` precisely so that 70000 goes out as the clamped 1024 rather
    // than as `70000 & 0xffff` = 4464.
    let archive_kb = if archive.is_empty() {
        u32::from(news::ARCHIVE_DEFAULT_KB)
    } else {
        match archive.parse::<u32>() {
            Ok(n) => n,
            Err(_) => {
                set_status(ui, "archive size must be a whole number of KB");
                return Action::None;
            }
        }
    };
    // Said, not silently applied: `build_newsgroup` clamps, and a person who
    // typed 4000 and was given 1024 deserves to know which of the two the
    // server was told.
    if archive_kb > u32::from(news::ARCHIVE_MAX_KB) {
        set_status(
            ui,
            &format!(
                "{archive_kb} KB is past the {} KB a newsgroup archive holds; sending {}",
                news::ARCHIVE_MAX_KB,
                news::ARCHIVE_MAX_KB
            ),
        );
    }

    Action::Save {
        server: t.server,
        spec: Box::new(NewsgroupSpec {
            group_id: t.group_id,
            name,
            description,
            archive_kb,
            read_mask: t.read_mask,
            post_mask: t.post_mask,
            // Always 0 from us: the count is the server's and what a client
            // writes at `+0x30` is discarded (§7.6, `NewsgroupSpec::unknown_30`).
            unknown_30: 0,
        }),
    }
}

/// What the News window's status line should say once a change went out.
///
/// Here rather than in the shell so the wording lives with the window that
/// chose it, as `newspost::posted_note` does.
pub fn saved_note(spec: &NewsgroupSpec) -> String {
    let name = gtext::clip(&spec.name, gtext::CLIP_CELL);
    if spec.group_id == 0 {
        format!("creating newsgroup {name:?} \u{2026}")
    } else {
        format!("saving newsgroup {name:?} \u{2026}")
    }
}

/// The same for a deletion, read off the confirmation's own target.
pub fn deleted_note() -> String {
    DELETING.with(|t| match t.borrow().as_ref() {
        Some(t) => format!("deleting newsgroup {:?} \u{2026}", t.name),
        None => "deleting newsgroup \u{2026}".to_string(),
    })
}

// =============================================================================
// Tests
// =============================================================================
//
// What is here is the part that needs no window: the level arithmetic, the
// grid's rows and the 506 walk. Everything that needs a click — the two forms,
// the three frames they put on the wire and the 605 behind each — is
// `tests/newsgroup_admin.rs`, driven through a real `Client`.

#[cfg(test)]
mod tests {
    use super::*;

    /// **Bit 31 is class 0**, which is the correction §7.6 paid for. Asserted
    /// against the literal words the vendor client writes, not against our own
    /// `class_mask` alone — a round trip through one convention agrees with
    /// itself no matter which convention it is.
    #[test]
    fn the_masks_are_read_the_way_the_vendor_writes_them() {
        // The vendor's New Newsgroup set to *Administrator: Read, Post*.
        let (read, post) = (0x8000_0000u32, 0x8000_0000u32);
        assert_eq!(level_of(read, post, 0), 2);
        for c in 1..32u8 {
            assert_eq!(level_of(read, post, c), 0, "class {c}");
        }
        // Under the old reading — two 8-byte per-class bitmaps indexed by
        // `id // 8`, bit `1 << (id % 8)` — these same bytes said "classes 7 and
        // 39 may read, nobody may post", which is how a client locked itself
        // out of the group it had just made.
        assert_eq!(news::class_mask(&[0]), read);

        // A stock `General News`: ffffffff twice, every class at level 2.
        assert!((0..32u8).all(|c| level_of(news::READ_ALL, news::READ_ALL, c) == 2));
    }

    /// Post implies read, so the fourth combination is unreachable from here.
    #[test]
    fn cycling_never_produces_post_without_read() {
        let (mut r, mut p) = (0u32, 0u32);
        let mut seen = Vec::new();
        for _ in 0..7 {
            seen.push(level_of(r, p, 3));
            // A class in the post mask and not the read mask would be the
            // fourth state; it cannot arise.
            assert_eq!(p & !r, 0, "post without read at {r:#010x}/{p:#010x}");
            cycle(&mut r, &mut p, 3, None);
        }
        assert_eq!(seen, vec![0, 1, 2, 0, 1, 2, 0], "the cycle is not (n+1)%3");
        // And it touched nobody else.
        assert!((0..32u8).filter(|&c| c != 3).all(|c| level_of(r, p, c) == 0));
    }

    /// A level set directly is set, and a class the mask has no room for is
    /// ignored rather than shifting off the end.
    #[test]
    fn a_class_past_the_masks_width_moves_nothing() {
        let (mut r, mut p) = (0u32, 0u32);
        cycle(&mut r, &mut p, 31, Some(2));
        assert_eq!((r, p), (1, 1), "class 31 is bit 0");
        for bad in [32u8, 39, 255] {
            let before = (r, p);
            cycle(&mut r, &mut p, bad, Some(2));
            assert_eq!((r, p), before, "class {bad} moved a bit");
            assert_eq!(level_of(r, p, bad), 0);
        }
    }

    /// A 603 that grants post without read is shown as the more permissive of
    /// the two, and a Save normalises it rather than writing the odd state back.
    #[test]
    fn post_without_read_off_the_wire_reads_as_post() {
        let bit = news::class_mask(&[5]);
        assert_eq!(level_of(0, bit, 5), 2);
        let (mut r, mut p) = (0u32, bit);
        let level = level_of(r, p, 5);
        cycle(&mut r, &mut p, 5, Some(level));
        assert_eq!((r, p), (bit, bit));
    }

    #[test]
    fn the_grid_is_one_row_per_class_in_id_order() {
        let names: Vec<String> = ["Administrator", "User", "Guest"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let got = rows(&names, news::class_mask(&[0, 1, 2]), news::class_mask(&[0]), false);
        let levels: Vec<&str> = got.iter().map(|r| r[1].as_str()).collect();
        assert_eq!(levels, vec!["Read and post", "Read only", "Read only"]);
        assert_eq!(got[0][0].as_str(), "Administrator");
    }

    /// With no class list the grid says so — and says that Save is still safe,
    /// differently for the two verbs. The second row is the load-bearing one.
    #[test]
    fn an_empty_class_list_explains_itself_and_names_the_verb() {
        let create = rows(&[], news::READ_ALL, news::POST_ADMIN_ONLY, true);
        let edit = rows(&[], news::READ_ALL, news::POST_ADMIN_ONLY, false);
        assert_eq!(create.len(), 2);
        assert!(create[0][0].as_str().contains("has not listed"));
        assert!(create[1][0].as_str().contains("all read"), "{:?}", create[1]);
        assert!(edit[1][0].as_str().contains("sent back unchanged"));
        assert_ne!(create[1][0].as_str(), edit[1][0].as_str());
    }

    /// A class list longer than a mask is wide still draws, and the classes no
    /// bit can name read as `No access` — which is what the server will enforce.
    #[test]
    fn a_class_list_longer_than_the_mask_still_draws() {
        let names: Vec<String> = (0..40).map(|i| format!("Class {i}")).collect();
        let got = rows(&names, news::READ_ALL, news::READ_ALL, false);
        assert_eq!(got.len(), 40);
        assert_eq!(got[31][1].as_str(), "Read and post");
        assert_eq!(got[32][1].as_str(), "No access");
    }

    /// One 0x30 record per class, name length at `+0x2c`, name at `+0x30`,
    /// padded to 4 — and the id is the index.
    fn class_list(names: &[&str]) -> Vec<u8> {
        let mut out = (names.len() as u32).to_be_bytes().to_vec();
        for n in names {
            let mut rec = vec![0u8; 0x30];
            rec[0x2c] = n.len() as u8;
            rec.extend_from_slice(n.as_bytes());
            while rec.len() % 4 != 0 {
                rec.push(0);
            }
            out.extend_from_slice(&rec);
        }
        out
    }

    #[test]
    fn a_506_walks_to_names_in_id_order() {
        // A stock server's twelve, including a name whose length is not a
        // multiple of four — which is what the padding is for.
        let mut names = vec!["Administrator", "User", "Guest"];
        let custom: Vec<String> = (1..=9).map(|i| format!("Custom Class {i}")).collect();
        names.extend(custom.iter().map(|s| s.as_str()));
        let got = parse_class_names(&class_list(&names));
        assert_eq!(got.len(), 12);
        assert_eq!(got[0], "Administrator");
        assert_eq!(got[2], "Guest");
        assert_eq!(got[11], "Custom Class 9");
    }

    /// The payload is hostile: the declared count never sizes anything, and a
    /// walk that runs off the end stops where it is.
    #[test]
    fn a_506_that_lies_costs_nothing() {
        assert!(parse_class_names(&[]).is_empty());
        assert!(parse_class_names(&[0, 0, 0]).is_empty(), "a short count");
        // A count of four billion with one record behind it.
        let mut lying = class_list(&["Administrator"]);
        lying[0..4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(parse_class_names(&lying), vec!["Administrator".to_string()]);
        // A record whose name length runs past the payload.
        let mut short = class_list(&["Administrator"]);
        short[4 + 0x2c] = 200;
        assert!(parse_class_names(&short).is_empty());
        // A header that is cut in half.
        let cut = class_list(&["Administrator"]);
        assert!(parse_class_names(&cut[..4 + 0x10]).is_empty());
        // More classes than a mask has bits: capped, because a row no bit can
        // address is a row that cannot be edited.
        let many: Vec<String> = (0..100).map(|i| format!("c{i}")).collect();
        let refs: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
        assert_eq!(
            parse_class_names(&class_list(&refs)).len(),
            news::ACCESS_CLASSES as usize
        );
    }

    /// The opcode follows the group id and nothing else: 0 creates, anything
    /// else edits. §7.6's *"the same record with the group id filled in"*.
    #[test]
    fn the_opcode_follows_the_group_id() {
        // The action is one command either way; the KDX worker picks 600 or
        // 604 off the id, and the record it sends is `build_newsgroup`'s.
        let spec = |group_id| newsgroup_spec(group_id);
        let create = Action::Save {
            server: 1,
            spec: Box::new(spec(0)),
        };
        match create.command() {
            Some(NetCmd::NewsGroupSave { spec }) => {
                assert_eq!(spec.group_id, 0, "0 creates");
                assert_eq!(&news::build_newsgroup(&spec)[0..4], &[0, 0, 0, 0]);
            }
            other => panic!("{other:?}"),
        }
        let edit = Action::Save {
            server: 1,
            spec: Box::new(spec(9)),
        };
        match edit.command() {
            Some(NetCmd::NewsGroupSave { spec }) => {
                assert_eq!(spec.group_id, 9, "anything else edits");
                assert_eq!(&news::build_newsgroup(&spec)[0..4], &9u32.to_be_bytes());
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            Action::Delete { server: 1, group_id: 9 }.command(),
            Some(NetCmd::NewsGroupDelete { group_id: 9 })
        ));
        assert_eq!(news::build_delete_newsgroup(9), 9u32.to_be_bytes(), "601 is a bare u32be");

        assert!(Action::Close.command().is_none());
        assert!(Action::CloseDelete.command().is_none());
        assert!(Action::None.command().is_none());
    }

    fn newsgroup_spec(group_id: u32) -> NewsgroupSpec {
        NewsgroupSpec {
            group_id,
            name: "g".to_string(),
            description: String::new(),
            archive_kb: u32::from(news::ARCHIVE_DEFAULT_KB),
            read_mask: news::READ_ALL,
            post_mask: news::POST_ADMIN_ONLY,
            unknown_30: 0,
        }
    }

    /// The two windows own two disjoint id blocks and nothing else.
    #[test]
    fn every_id_belongs_to_this_module() {
        for id in [F_NAME, F_DESC, F_ARCHIVE, ACCESS, MSG, B_SAVE, B_CANCEL, L_FIRST] {
            assert!(owns(id), "{id:#x}");
        }
        for id in [D_ASK, D_OK, D_CANCEL] {
            assert!(owns(id), "{id:#x}");
        }
        assert!(!owns(ids::NEWS_WIN));
        assert!(!owns(ids::NEWS_COMPOSE_WIN));
        assert!(!owns(ids::IDENTITY_WIN));
    }
}
