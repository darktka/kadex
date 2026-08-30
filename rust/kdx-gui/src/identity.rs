//! The identity window: **our own** name, description, two colours and icon —
//! the one window in this client that describes the person using it.
//!
//! Ported from `impl/kdx_gui.py::settings_window`, whose title bar says
//! `KDX Settings` and whose first label says `Identity`. Both are kept: the
//! vendor's own wording for this window is `Settings…` (`menu.rs` puts it in
//! the Commands menu under exactly that), and what it edits is a §6.1 user
//! record.
//!
//! # Why this is global and not per-server
//!
//! `ids.rs` says it in one line: *"Identity is global because it is our name,
//! colours and icon, which are re-sent to every live session at once."* There
//! is one of us. Pressing Apply builds one 100 Set Identity (§6.1) and the
//! shell puts it on **every** link that is up — which is also why the status
//! line reports how many servers heard it rather than merely saying "saved".
//!
//! # What this window does itself, and what it hands up
//!
//! It reads the boxes, parses the two colours, decodes the picture and draws
//! the preview. It never touches a socket and never writes the settings file:
//! both of those are [`Action::Apply`]'s, because the shell owns the links and
//! the shell owns `store::Settings`.
//!
//! **Loading the picture is done here.** A disk is not a socket: `files.rs`'s
//! own `check_local` stats a local file inside the window module for the same
//! reason, and the refusal has to appear on *this* status label a moment after
//! the button was pressed. What matters is that it happens in the **picker**,
//! before anything is sent — see [`crate::icon::to_block`], which exists
//! because [`messages::build_set_identity`] *silently substitutes the stock
//! template block* for an icon that will not encode. An icon that failed to
//! encode and was not refused here would leave the person reading "saved" while
//! everybody else saw the stock amber face.
//!
//! # What is deliberately not here
//!
//! * **Appearance (`.hap`)** — `appearance_window` reads the community's theme
//!   files, and `kdx-ui` has no `hap` module to read them with. §9's seam.
//! * **The text size.** `settings_window` has a `Size:` button that opens the
//!   same scale menu the Commands menu carries. One menu with two ways to open
//!   it is one more place for the two to disagree about what is ticked; the
//!   Commands menu already has it and `Client::set_scale` is the only writer.
//! * **UPnP.** `DEFAULT_IDENTITY["upnp"]` is about a DCC listener this client
//!   does not open (§8).
//!
//! # The icon outlives the run, and it travels at login
//!
//! Two halves of one bug, and neither works without the other. The picture the
//! picker decodes is written to `~/.kdx/icon.blk` as the §6.1 block itself
//! ([`crate::icon::store`], and [`crate::store::icon_path`] argues the file);
//! [`restore`] reads it back into [`PICKED`] before the first connection is
//! dialled, and [`crate::connect::Identity`] carries it into every
//! [`crate::session::Dial`] so the **login's own** 100 has it. Before that, the
//! login 100 passed `None` for the icon while passing the two colours, so
//! colours travelled by themselves and an icon had to be re-picked and
//! re-applied on every connection.
//!
//! # The description is stored and is not on the wire
//!
//! `store::Settings` carries it, this window edits it, and
//! [`messages::build_set_identity`] has no parameter for it — the 100 builder
//! writes the template's own string 2. `kdx_gui.py` has exactly the same gap
//! (`session.set_identity(name, fg, bg, icon=pair)` takes no description). The
//! seam is a `description` parameter on that builder in `kdx-net`; until then
//! the field is a note to yourself, and the status line says so the first time
//! it is edited rather than pretending otherwise.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use kdx_net::messages::{self, Icon, ICON_H, ICON_W};
use kdx_ui::app::Ui;
use kdx_ui::theme::Color;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{
    widget_mut, Button, CheckBox, Event, EventKind, Icon as IconView, Label, Panel, Scrollbar,
    TextField, WidgetId,
};
use kdx_ui::window::Window;
use kdx_ui::{IndexedImage, Point, Rect, Theme, Widget};

use crate::icon;
use crate::ids;
use crate::text;

// =============================================================================
// Ids
// =============================================================================

/// The window. Global, so its id is a constant and not a function of a server.
pub const WIN: WidgetId = ids::IDENTITY_WIN;

const F_NAME: WidgetId = WIN + 0x01;
const F_DESC: WidgetId = WIN + 0x02;
const F_FG: WidgetId = WIN + 0x03;
const F_BG: WidgetId = WIN + 0x04;
const F_FILE: WidgetId = WIN + 0x05;
const SW_FG: WidgetId = WIN + 0x06;
const SW_BG: WidgetId = WIN + 0x07;
const PREVIEW: WidgetId = WIN + 0x08;
const STATUS: WidgetId = WIN + 0x09;
const CB_HISTORY: WidgetId = WIN + 0x0A;
const CB_SOUNDS: WidgetId = WIN + 0x0B;

const B_LOAD: WidgetId = WIN + 0x10;
const B_APPLY: WidgetId = WIN + 0x11;
const B_SAVE: WidgetId = WIN + 0x12;
const B_CLOSE: WidgetId = WIN + 0x13;

/// The labels. They are ids rather than anonymous because `remap_colors` moves
/// only what a widget stores, so every label in this client is built WITH a
/// colour and can therefore be found and recoloured later — `connect.rs` says
/// why at length.
const L_FIRST: WidgetId = WIN + 0x20;

/// How wide the id block is; the next window starts one block later, so the
/// window and everything in it answer `true` to [`owns`].
///
/// Taken from `ids` rather than written out again, exactly as `xferwin.rs`
/// does: `ids.rs` asserts at compile time that the global windows are one
/// `SERVER_STRIDE` apart, so borrowing the same constant is what makes [`owns`]
/// stop where the next block starts.
const BLOCK: WidgetId = ids::SERVER_STRIDE;

/// Does this id belong to the identity window? The shell routes with this
/// rather than listing every child of a window it does not build.
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + BLOCK).contains(&id)
}

// =============================================================================
// Layout
// =============================================================================
//
// `settings_window`'s own shape — two identity rows, two colour rows with a
// swatch beside each, the icon at the right, a file row, a message area, the
// history box and three buttons — with three numbers corrected, all three found
// by rendering the window and looking at it (`target/identity.png`, the `shot`
// test at the foot of this file):
//
//   * the FIELD column. The Python puts it at 130 and its labels fit; ours are
//     drawn in this theme's 12 px sans and `Background Color:` reached 131, so
//     the label and the box overlapped by a character.
//   * the icon PREVIEW. 32x32 at 2x is 64 px tall, and the file row underneath
//     it was written at a constant that predated the preview: the amber square
//     sat on top of the box and the Load button.
//   * the window's HEIGHT, which is now computed from the theme rather than
//     written down. It was written down, and the three buttons were cut in half
//     by the bottom of the frame.
//
// Everything below the message area is therefore derived from `th.row_h` and
// `th.button_h` at build time, in [`Geom`] — a `.hap` with a taller row moves
// the buttons rather than pushing them off.

// The CLIENT width — the OS draws the frame now, so the two are the same
// number and `CONTENT_W` is kept only because the layout below is written in
// terms of it. It used to be `WIN_W - 2`, the frame's own border.
const WIN_W: i32 = 438;
const CONTENT_W: i32 = WIN_W;
const GAP: i32 = 12;
const LABEL_X: i32 = GAP;
/// Wide enough for `Background Color:` in this theme's font, with room to
/// spare: the measured collision was at 131.
const FIELD_X: i32 = 146;
const FIELD_W: i32 = CONTENT_W - FIELD_X - GAP;
/// A colour is seven characters; the swatch beside it shows what they mean.
const COLOUR_W: i32 = 84;
const SWATCH_X: i32 = FIELD_X + COLOUR_W + 10;
const SWATCH_W: i32 = 40;
const ROW_H: i32 = 30;
const NAME_Y: i32 = 34;
const COLOUR_Y: i32 = 100;
/// The preview is drawn at 2x — `settings_window`'s own scale. 32x32 is the
/// size other people see it at and is too small to judge a photograph by.
const ICON_SCALE: i32 = 2;
const ICON_X: i32 = 300;
const ICON_Y: i32 = COLOUR_Y + 22;
const ICON_SIDE: i32 = ICON_W as i32 * ICON_SCALE;
/// Clear of the preview, whose bottom edge is the thing this has to miss.
const FILE_Y: i32 = ICON_Y + ICON_SIDE + 10;
const FILE_W: i32 = 200;
const BUTTON_W: i32 = 84;
const BUTTON_STEP: i32 = 90;
/// How many rows the message area holds, and therefore how tall it is.
///
/// Three, because the sentences that land there are whole sentences: the
/// picture-too-large refusal names the ceiling *and* why an icon does not need
/// to be a large picture, and app contract §2.5's rule — **name the reason, not
/// only the number** — is what `files.rs`'s upload dialog learned the same way,
/// from a one-line `Label` that showed `"…as one fra…"`. `icons.txt` calls
/// these "the sentence the identity window shows"; a sentence nobody can read
/// is a sentence nobody has checked.
const MSG_ROWS: i32 = 3;

/// The half of the layout that follows from the theme's own metrics.
struct Geom {
    msg_y: i32,
    msg_h: i32,
    history_y: i32,
    sounds_y: i32,
    button_y: i32,
    content_h: i32,
}

fn geom(th: &Theme) -> Geom {
    let msg_y = FILE_Y + th.button_h + 10;
    let msg_h = MSG_ROWS * th.row_h + 4;
    let history_y = msg_y + msg_h + 10;
    // A second box under the first, and the buttons and the window's height
    // follow from it — which is the point of computing the whole tail from
    // `th.row_h` rather than writing it down. The height was written down once
    // and the three buttons were cut in half by the bottom of the frame.
    let sounds_y = history_y + th.row_h;
    let button_y = sounds_y + th.row_h + 10;
    Geom {
        msg_y,
        msg_h,
        history_y,
        sounds_y,
        button_y,
        content_h: button_y + th.button_h + GAP,
    }
}

/// What the message area says before anything has been done.
///
/// It states the one thing about this window that is not visible in it: Apply
/// goes out to every connection at once. `settings_window` says it only
/// *afterwards*, in "sent to N servers", which is one press too late to be a
/// warning.
const HINT: &str = "Apply saves this and sends it to every server you are connected to.";

// =============================================================================
// What the fields say
// =============================================================================

/// One person's §6.1 record, as the window has it — checked, parsed and ready
/// to be saved and sent.
///
/// It is not `connect::Identity`: that struct is what the *connect box* shows
/// about us (a name and two colours as wire bytes), and this one carries the
/// description and the picture as well and keeps the colours as [`Color`],
/// which is what `store::Settings` stores and what a swatch is painted with.
/// Two shapes because they are two things; the conversion is one line at each
/// end and neither can quietly become the other.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chosen {
    /// What other people see (§6.1 string 1).
    pub name: String,
    /// Kept in `~/.kdx/settings.conf` and **not** put on the wire by this
    /// build — see the module comment.
    pub description: String,
    pub foreground: Color,
    pub background: Color,
    /// `None` means "no picture", and a 100 built from it carries the stock
    /// template block — which is a **valid** §6.1 block and not an empty one,
    /// so a client that has never picked an icon still sends a complete record.
    /// See [`messages::build_set_identity`], whose `None` arm is exactly that.
    pub icon: Option<Icon>,
}

thread_local! {
    /// The picture that has been decoded but not necessarily sent yet, and
    /// where it came from.
    ///
    /// Beside the module rather than in the window, for `newspost::TARGET`'s
    /// reason: `kdx_ui::window::Window` has no slot for application data, and
    /// this belongs to the one global window rather than to any server. UI
    /// thread only, one window, nothing `Send`.
    ///
    /// It outlives the window on purpose — closing the window without pressing
    /// Apply and opening it again should not silently forget the picture you
    /// just chose. It also outlives the *run*: [`restore`] seeds it at startup
    /// from `~/.kdx/icon.blk`, so this is the client's one live answer to
    /// "which icon are we wearing" and not merely a scratch pad for the picker.
    /// [`forget`] is what clears it, and nothing calls that but a test.
    ///
    /// The [`PathBuf`] is only ever the text of the *Image file* box, so a
    /// restored icon carries an **empty** path: the box is a place to type a
    /// picture to load, and putting `~/.kdx/icon.blk` in it would offer the
    /// person a Load button that cannot read what it is pointing at.
    static PICKED: RefCell<Option<(Icon, PathBuf)>> = const { RefCell::new(None) };
}

/// The icon this client is wearing, if any — picked this run or restored from
/// the last one.
pub fn picked() -> Option<Icon> {
    PICKED.with(|p| p.borrow().as_ref().map(|(ic, _)| ic.clone()))
}

/// Load the stored icon, once, at startup. `Client::new` is the only caller.
///
/// Returns whether there was one, which the shell uses for nothing but its own
/// tests: a `false` here is *"no icon stored"* and *"the stored icon would not
/// parse"* at the same time, on purpose — see [`icon::stored`], which explains
/// why a corrupt file is not an error a person is stopped for.
///
/// **Not called from [`open`]**, and that is the point: the icon has to be in
/// hand before the first connection is dialled, not the first time somebody
/// opens the settings window. That was the whole bug — the icon reached
/// `build_set_identity` as `None` at login, so it travelled only for people who
/// re-picked it after connecting.
pub fn restore() -> bool {
    match icon::stored() {
        Some(ic) => {
            PICKED.with(|p| *p.borrow_mut() = Some((ic, PathBuf::new())));
            true
        }
        None => false,
    }
}

/// Forget it. Test-only in practice; see [`PICKED`].
pub fn forget() {
    PICKED.with(|p| *p.borrow_mut() = None);
}

// =============================================================================
// What the shell should do about an event
// =============================================================================

/// An enum and never a closure — the toolkit has no callbacks, and the shell is
/// the only thing that may talk to a socket or write the settings file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    /// Handled here; nothing for the shell to do.
    None,
    /// Write these to `~/.kdx/settings.conf` **and send a 100 Set Identity to
    /// every live session**, then say how many heard it on this window's own
    /// status line ([`set_status`]).
    ///
    /// The icon travels in [`Chosen::icon`] rather than in the settings file
    /// because that file is `key = value` lines and a 1.8 kB palette bitmap is
    /// not one. **The shell writes it with [`icon::store`]**, into
    /// `store::icon_path` — a file of its own, holding the §6.1 block that goes
    /// on the wire — and [`restore`] reads it back on the next start. Both
    /// halves are needed: an icon that is only sent is re-picked every run, and
    /// an icon that is only stored is worn by nobody.
    ///
    /// `close: true` is the Save button — apply, then shut the window.
    Apply { chosen: Box<Chosen>, close: bool },
    /// Keep a local copy of conversations, or stop. Written to the settings
    /// file at once, because a tick box that only takes effect when you
    /// remember to press another button is a tick box that lies.
    History(bool),
    /// Play the short sound effects, or stop. Written at once, for
    /// [`Action::History`]'s reason.
    Sounds(bool),
    Close,
}

// =============================================================================
// Building the window
// =============================================================================

/// Build the window and put it on the window set; returns its id.
///
/// **Never registers itself** (app contract §3.2): `Client::show` is the only
/// place raise-or-build is written.
///
/// `now` is what the settings file currently holds. Its `icon` field is
/// ignored: the preview comes from [`PICKED`], which is the only place a
/// decoded picture lives.
pub fn open(
    ui: &mut Ui,
    now: &Chosen,
    history: bool,
    sounds: bool,
    _ev: &mut Vec<Event>,
) -> WidgetId {
    let th = ui.theme().clone();
    let g = geom(&th);
    let mut win = Window::new(
        WIN,
        Rect::new(260, 110, WIN_W, g.content_h),
        "Kadex Settings",
    )
    // A form has nothing to expand into: every row is a label and a fixed
    // field, and the icon preview is 64 pixels whatever the window is. The
    // upload dialog is fixed for the same reason.
    .resizable(false)
    .maximizable(false);

    let mut label_id = L_FIRST;
    let mut label = |c: &mut Panel, at: Point, text: &str, small: bool| {
        let l = Label::new(label_id, at, text)
            .color(if small { th.text_dim } else { th.text })
            .font(if small { th.font_small } else { th.font })
            // Capped, like every other label in this client: a `Label` has
            // width 0 and draws until it runs out of text, which is how a
            // server's error message once walked out of the sidebar.
            .max_w(CONTENT_W - at.x - GAP);
        label_id += 1;
        c.base_mut().add(Box::new(l));
    };

    {
        let c: &mut Panel = win.content_mut();
        label(c, Point::new(LABEL_X, GAP), "Identity", true);

        // --- the two strings ------------------------------------------------
        for (i, (text, id, value)) in [
            ("Name:", F_NAME, now.name.as_str()),
            ("Description:", F_DESC, now.description.as_str()),
        ]
        .into_iter()
        .enumerate()
        {
            let y = NAME_Y + i as i32 * ROW_H;
            label(c, Point::new(LABEL_X, y), text, false);
            c.base_mut().add(Box::new(
                TextField::new(id, Point::new(FIELD_X, y - 4), FIELD_W, &th)
                    // Clipped on the way IN as well as on the way out: this is
                    // our own settings file, and a file is exactly where a
                    // bound stops being enforced (§4). A 65 kB `name =` line
                    // written by hand would otherwise be measured by a
                    // `TextField` on every paint.
                    .text(text::clip(value, text::CLIP_CELL))
                    // Return anywhere in this window means Save, which is the
                    // default button. Said explicitly: a field that consumes
                    // Return reports it consumed and the window set's
                    // default-button fall-through then does not fire.
                    .submit_on_enter(true),
            ));
        }

        // --- the two colours ------------------------------------------------
        for (i, (text, id, sw, value)) in [
            ("Foreground Color:", F_FG, SW_FG, now.foreground),
            ("Background Color:", F_BG, SW_BG, now.background),
        ]
        .into_iter()
        .enumerate()
        {
            let y = COLOUR_Y + i as i32 * ROW_H;
            label(c, Point::new(LABEL_X, y), text, false);
            c.base_mut().add(Box::new(
                TextField::new(id, Point::new(FIELD_X, y - 4), COLOUR_W, &th)
                    .text(value.to_hex())
                    .submit_on_enter(true),
            ));
            c.base_mut().add(Box::new(
                Panel::new(sw, Rect::new(SWATCH_X, y - 4, SWATCH_W, th.button_h))
                    .color(value)
                    .border(true),
            ));
        }

        // --- the picture ----------------------------------------------------
        label(c, Point::new(ICON_X, COLOUR_Y), "Icon:", false);
        c.base_mut().add(Box::new(IconView::new(
            PREVIEW,
            Point::new(ICON_X, ICON_Y),
            preview_image(now.background),
            ICON_SCALE,
        )));
        label(c, Point::new(LABEL_X, FILE_Y + 4), "Image file:", false);
        c.base_mut().add(Box::new(
            TextField::new(F_FILE, Point::new(FIELD_X, FILE_Y), FILE_W, &th)
                .text(PICKED.with(|p| {
                    p.borrow()
                        .as_ref()
                        .map(|(_, path)| path.display().to_string())
                        .unwrap_or_default()
                }))
                // Return here means Load and not Save: the box is a path and
                // the button beside it is what a path is for.
                .submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            B_LOAD,
            Point::new(FIELD_X + FILE_W + 6, FILE_Y),
            BUTTON_W,
            "Load",
            &th,
        )));

        // --- the line every refusal lands on --------------------------------
        //
        // A headerless one-column `ListView` and not a `Label`, because what is
        // put here is a SENTENCE and a `Label` is one line — `files.rs`'s
        // upload dialog, same shape for the same reason and the same picture.
        c.base_mut().add(Box::new(
            ListView::new(
                STATUS,
                Rect::new(LABEL_X, g.msg_y, CONTENT_W - 2 * GAP, g.msg_h),
                // The scrollbar's width is reserved rather than assumed free:
                // text drawn under the bar is text you cannot read.
                vec![Column::new(
                    "",
                    CONTENT_W - 2 * GAP - Scrollbar::W - 2,
                )],
                &th,
            )
            .headers(false),
        ));

        c.base_mut().add(Box::new(
            CheckBox::new(
                CB_HISTORY,
                Point::new(LABEL_X, g.history_y),
                "Keep a local copy of conversations",
                &th,
            )
            .checked(history)
            .width(300),
        ));

        // What this machine would play through, said beside the box: a
        // checkbox that can be ticked on a host with no player is a checkbox
        // that lies, and "no sound device" is a different problem from "turned
        // off" that looks identical from the outside.
        let label = match crate::sounds::device() {
            Some(dev) => format!("Play sounds (through {dev})"),
            None => "Play sounds (this machine has no player)".to_string(),
        };
        c.base_mut().add(Box::new(
            CheckBox::new(CB_SOUNDS, Point::new(LABEL_X, g.sounds_y), label, &th)
                .checked(sounds)
                .width(300),
        ));

        // "Close", spelled exactly that, because `WindowSet::on_key` answers
        // Escape by looking for a button named `Cancel` or `Close`.
        let right = CONTENT_W - GAP - BUTTON_W;
        for (id, x, text, default) in [
            (B_CLOSE, LABEL_X, "Close", false),
            (B_APPLY, right - BUTTON_STEP, "Apply", false),
            (B_SAVE, right, "Save", true),
        ] {
            c.base_mut().add(Box::new(
                Button::new(id, Point::new(x, g.button_y), BUTTON_W, text, &th).default(default),
            ));
        }
    }

    let id = ui.windows_mut().add_window(win);
    // After `add_window`, because both go through the same functions the Load
    // button uses — one writer per widget, not two.
    set_status(ui, HINT);
    if let Some(ic) = picked() {
        set_preview(ui, &ic);
    }
    ui.windows_mut().set_focus(Some(F_NAME));
    id
}

/// Is the window on screen? The window set is the authority, never a remembered
/// flag.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// A flat 32x32 of one colour, for the preview when no picture has been
/// chosen.
///
/// It is deliberately **not** the stock KDX face: `messages`'s template block
/// is private, and drawing the amber face for somebody who has picked nothing
/// would say "this is your icon" about a picture they have never seen. A flat
/// swatch of their own background colour says "there is nothing here yet", and
/// the status line says what other people see instead.
fn preview_image(background: Color) -> Rc<IndexedImage> {
    Rc::new(IndexedImage::new(
        ICON_W,
        ICON_H,
        vec![0u8; ICON_W * ICON_H],
        vec![Some(background)],
    ))
}

// =============================================================================
// Writing the window
// =============================================================================

/// Put a sentence under the fields, folded to the width it has. A no-op when
/// the window is closed, so the shell can report a save without asking first.
///
/// Folded and not cut: the sentences that land here are `IconError`'s, whose
/// whole point is the clause at the end — app contract §2.5's *name the reason,
/// not only the number*.
pub fn set_status(ui: &mut Ui, text: &str) {
    let scale = ui.user_scale();
    let th = ui.theme().clone();
    // Clipped first, and this one is not ours: `IconError::Unreadable` carries
    // the `png` crate's own message, which formats bytes the FILE chose.
    // `icon::CLIP_MESSAGE` exists for exactly that, and the cap is applied here
    // as well as there so every caller writes a bounded label.
    let safe = text::clip(text, icon::CLIP_MESSAGE);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    let Some(lv) = widget_mut::<ListView>(w.content_mut(), STATUS) else {
        return;
    };
    // The column was built with the scrollbar already subtracted, so this is
    // the room the text really has.
    //
    // **6 and not 4.** `ListView::paint` gives a cell `col.w - 6`, and a line
    // wrapped to even two pixels more than that loses its last word to the
    // ellipsis `fit_text` puts on anything that does not fit — which is what
    // the first render of this window showed: the dimensions refusal read
    // `"…up to 8192 pixels …"` and then `"a side"`, with `"on"` simply gone.
    // The same subtraction, for the same measured reason, as `pm::log_width`.
    let width = lv.columns().first().map(|c| c.w).unwrap_or(0) - 6;
    let mut m = text::Measurer::new(scale);
    let rows: Vec<Vec<Cell>> = text::wrap(&mut m, &safe, width, th.font_small)
        .into_iter()
        .map(|line| vec![Cell::from(line)])
        .collect();
    let styles = vec![
        RowStyle {
            fg: Some(th.text_dim),
            font: Some(th.font_small),
            ..RowStyle::default()
        };
        rows.len()
    ];
    lv.set_rows(rows, styles);
    ui.windows_mut().mark_dirty();
}

/// Show this picture in the preview.
fn set_preview(ui: &mut Ui, ic: &Icon) {
    let img = icon::to_image(ic);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(v) = widget_mut::<IconView>(w.content_mut(), PREVIEW) {
        v.set_icon(img);
    }
}

/// Repaint one swatch. Called after a colour box is parsed, so the square
/// beside it always shows what the text in it means.
fn set_swatch(ui: &mut Ui, id: WidgetId, c: Color) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(p) = widget_mut::<Panel>(w.content_mut(), id) {
        p.set_color(Some(c));
    }
}

fn field(ui: &mut Ui, id: WidgetId) -> String {
    ui.windows_mut()
        .window_mut(WIN)
        .and_then(|w| widget_mut::<TextField>(w.content_mut(), id))
        .map(|f| f.value().trim().to_string())
        .unwrap_or_default()
}

// =============================================================================
// Reading a colour box
// =============================================================================

/// `#rrggbb`, or `rrggbb`.
///
/// Both, because people type the six digits and the hash is the part that looks
/// like punctuation — `settings_window`'s own `if not new[key].startswith("#")`.
/// [`Color::parse`] already accepts either, so this adds no second parser; what
/// it adds is the refusal.
///
/// `Err` is the sentence the status line shows, and it names the box: two
/// colour fields with one message between them is a message that does not say
/// which one to fix.
fn colour(text: &str, which: &str) -> Result<Color, String> {
    let s = text.trim();
    Color::parse(s).ok_or_else(|| {
        format!(
            "{which} is not a colour: write it as #rrggbb, six hexadecimal digits — {:?} is not",
            text::clip(s, text::CLIP_CELL)
        )
    })
}

// =============================================================================
// Events
// =============================================================================

/// One event that belongs to this window.
pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        // Fixed-size, so there is nothing to lay out again. The arm is here
        // rather than absent so that a later decision to make it resizable
        // finds the place it has to write.
        (EventKind::WindowResized, WIN) => Action::None,
        (EventKind::WindowClosed, WIN) => Action::None,

        // Return in the path box means Load, not Save: the box is a path and
        // the button beside it is what a path is for. This arm is before the
        // Save one, which takes every other `Submitted`.
        (EventKind::Clicked, B_LOAD) | (EventKind::Submitted, F_FILE) => {
            load(ui);
            Action::None
        }
        // Return in any field is Save, which is what `default(true)` on that
        // button means everywhere else in this client.
        (EventKind::Clicked, B_APPLY) => apply(ui, false),
        (EventKind::Clicked, B_SAVE) | (EventKind::Submitted, _) => apply(ui, true),
        (EventKind::Clicked, B_CLOSE) => Action::Close,
        (EventKind::Toggled(on), CB_HISTORY) => Action::History(*on),
        (EventKind::Toggled(on), CB_SOUNDS) => Action::Sounds(*on),

        // A colour typed into a box repaints its swatch as you go, which is the
        // whole reason there is a swatch: `#ffcc00` is not a colour anybody can
        // read. A box that does not parse leaves the square alone rather than
        // blanking it — half a typed colour is not black.
        (EventKind::TextChanged, id) if id == F_FG || id == F_BG => {
            let sw = if e.id == F_FG { SW_FG } else { SW_BG };
            let text = field(ui, id);
            if let Ok(c) = colour(&text, "") {
                set_swatch(ui, sw, c);
            }
            Action::None
        }
        _ => Action::None,
    }
}

/// Read the named picture, shrink it to a 32x32 §6.1 icon and show it.
///
/// Everything that can go wrong ends on the status line as one plain sentence
/// — that is what [`icon::IconError`]'s `Display` is for, and a sentence
/// nobody has read is a sentence nobody has checked.
fn load(ui: &mut Ui) {
    let typed = field(ui, F_FILE);
    if typed.is_empty() {
        set_status(ui, "name an image file (PNG) in the box first");
        return;
    }
    let path = PathBuf::from(&typed);
    let ic = match icon::load(&path) {
        Ok(ic) => ic,
        Err(e) => {
            set_status(ui, &e.to_string());
            return;
        }
    };
    // The round trip, HERE and not at the moment of sending: `build_set_identity`
    // silently substitutes the stock block for an icon it cannot encode, so an
    // icon that fails and is not refused in the picker ends as "saved" on this
    // screen and as the amber stock face on three hundred others.
    if let Err(why) = icon::to_block(&ic) {
        set_status(ui, &why);
        return;
    }
    let colours = ic.palette.len();
    set_preview(ui, &ic);
    let leaf = path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or(typed);
    PICKED.with(|p| *p.borrow_mut() = Some((ic, path)));
    set_status(
        ui,
        &format!(
            "loaded {}: {colours} colour{} — press Apply to send it",
            text::clip(&leaf, text::CLIP_CELL),
            if colours == 1 { "" } else { "s" }
        ),
    );
}

/// Read every box, check the two colours, and hand the record up.
///
/// A colour that will not parse **refuses the whole thing**, rather than
/// applying the half that was valid: a 100 carries both colours in one record,
/// so sending one of them means sending the other as whatever was there before,
/// which is not what the person just asked for.
fn apply(ui: &mut Ui, close: bool) -> Action {
    let name = text::clip(&field(ui, F_NAME), text::CLIP_CELL);
    let description = text::clip(&field(ui, F_DESC), text::CLIP_CELL);
    let fg = match colour(&field(ui, F_FG), "the foreground") {
        Ok(c) => c,
        Err(why) => {
            set_status(ui, &why);
            return Action::None;
        }
    };
    let bg = match colour(&field(ui, F_BG), "the background") {
        Ok(c) => c,
        Err(why) => {
            set_status(ui, &why);
            return Action::None;
        }
    };
    // `set_identity` with an empty name is a record that says nothing, and the
    // server falls back to the login — which is a different name from the one
    // the person is looking at in the box. Refused here, where there is a line
    // to say so on.
    if name.is_empty() {
        set_status(ui, "a name is what other people see; it cannot be empty");
        return Action::None;
    }
    set_swatch(ui, SW_FG, fg);
    set_swatch(ui, SW_BG, bg);
    Action::Apply {
        chosen: Box::new(Chosen {
            name,
            description,
            foreground: fg,
            background: bg,
            icon: picked(),
        }),
        close,
    }
}

/// The 100 Set Identity payload for a chosen record (§6.1).
///
/// Here rather than in the shell so that the one call to
/// [`messages::build_set_identity`] in this client sits beside the comment
/// saying what it does about an icon it cannot encode — and beside [`load`],
/// which is what makes that case unreachable.
///
/// `dcc_port` is 0, which leaves the template's own default in place rather
/// than advertising "no DCC listener": that is `build_set_identity`'s
/// documented behaviour and matches the vendor client, which claims 10600
/// whether or not it has opened one (§8).
pub fn set_identity_payload(c: &Chosen) -> Vec<u8> {
    messages::build_set_identity(
        &c.name,
        Some(rgb(c.foreground)),
        Some(rgb(c.background)),
        c.icon.as_ref(),
        0,
    )
}

/// A `Color` as the three bytes §6.1 puts on the wire — `connect::rgb`'s twin,
/// and the same one line: the settings file stores `#rrggbb` and the record
/// stores three bytes.
fn rgb(c: Color) -> [u8; 3] {
    [c.r(), c.g(), c.b()]
}

// =============================================================================
// Tests
// =============================================================================
//
// What is here is what needs no window on a screen: the colour parser and the payload.
// Everything that needs a click is `tests/pm_and_icons.rs`'s neighbour
// `tests/icons.rs`, which owns the decoder's own surface.

#[cfg(test)]
mod tests {
    use super::*;

    fn ui() -> Ui {
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        ui
    }

    /// Every row of the message area, joined — it folds, so a sentence is
    /// several rows and the assertion is about the sentence.
    fn said(ui: &Ui) -> String {
        let w = ui.windows().window(WIN).expect("the window");
        kdx_ui::widgets::find(&w.content, STATUS)
            .and_then(|w| w.as_any().downcast_ref::<ListView>())
            .map(|lv| {
                lv.rows()
                    .iter()
                    .map(|r| r[0].as_str())
                    .collect::<Vec<_>>()
                    .join(" ")
            })
            .unwrap_or_default()
    }

    fn stock() -> Chosen {
        Chosen {
            name: "kdxui".into(),
            description: String::new(),
            foreground: Color(0x0000_0000),
            background: Color(0x00FF_CC00),
            icon: None,
        }
    }

    /// Six digits with or without the hash, and a refusal that names the box.
    #[test]
    fn a_colour_is_read_with_or_without_its_hash() {
        assert_eq!(colour("#ffcc00", "x"), Ok(Color(0x00FF_CC00)));
        assert_eq!(colour("ffcc00", "x"), Ok(Color(0x00FF_CC00)));
        assert_eq!(colour("  #000000  ", "x"), Ok(Color(0)));
        let e = colour("nonsense", "the background").unwrap_err();
        assert!(e.contains("the background"), "{e}");
        assert!(e.contains("#rrggbb"), "{e}");
    }

    /// A hostile colour box cannot cost more than the clip: the message names
    /// what was typed, and what was typed is peer-length text off a disk.
    #[test]
    fn a_refusal_never_carries_more_than_the_clip() {
        let e = colour(&"z".repeat(70_000), "the foreground").unwrap_err();
        assert!(e.chars().count() < 400, "{} characters", e.chars().count());
    }

    /// The window is built, every field is in it, and it is the fixed size a
    /// form is.
    #[test]
    fn the_window_holds_every_field() {
        let mut ui = ui();
        let mut ev = Vec::new();
        forget();
        open(&mut ui, &stock(), true, true, &mut ev);
        let w = ui.windows().window(WIN).expect("the window");
        assert_eq!(w.title, "Kadex Settings");
        assert!(!w.resizable);
        for id in [
            F_NAME, F_DESC, F_FG, F_BG, F_FILE, SW_FG, SW_BG, PREVIEW, STATUS, CB_HISTORY,
            CB_SOUNDS,
        ] {
            assert!(kdx_ui::widgets::find(&w.content, id).is_some(), "{id:#x}");
        }
        for id in [B_LOAD, B_APPLY, B_SAVE, B_CLOSE] {
            assert!(kdx_ui::widgets::find(&w.content, id).is_some(), "{id:#x}");
        }
        // Escape needs a button spelled `Close`, and Return needs a default.
        let close = kdx_ui::widgets::find(&w.content, B_CLOSE)
            .unwrap()
            .as_any()
            .downcast_ref::<Button>()
            .unwrap();
        assert_eq!(close.text(), "Close");
        let save = kdx_ui::widgets::find(&w.content, B_SAVE)
            .unwrap()
            .as_any()
            .downcast_ref::<Button>()
            .unwrap();
        assert!(save.is_default());
    }

    /// Apply hands up what the boxes say, and an empty name is refused rather
    /// than sent as a record that says nothing.
    #[test]
    fn apply_reads_the_boxes_and_refuses_an_empty_name() {
        let mut ui = ui();
        let mut ev = Vec::new();
        forget();
        open(&mut ui, &stock(), true, true, &mut ev);
        let act = apply(&mut ui, false);
        match act {
            Action::Apply { chosen, close } => {
                assert!(!close);
                assert_eq!(chosen.name, "kdxui");
                assert_eq!(chosen.background, Color(0x00FF_CC00));
                assert!(chosen.icon.is_none());
            }
            other => panic!("{other:?}"),
        }
        if let Some(w) = ui.windows_mut().window_mut(WIN) {
            if let Some(f) = widget_mut::<TextField>(w.content_mut(), F_NAME) {
                f.set_value("   ");
            }
        }
        assert_eq!(apply(&mut ui, true), Action::None);
    }

    /// A picture that will not decode never reaches [`PICKED`], and the
    /// sentence the person reads is the decoder's own.
    #[test]
    fn a_file_that_is_not_a_picture_is_refused_on_the_status_line() {
        let mut ui = ui();
        let mut ev = Vec::new();
        forget();
        open(&mut ui, &stock(), true, true, &mut ev);
        let bad = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../target/test-home/identity-not-a-png");
        std::fs::create_dir_all(bad.parent().unwrap()).unwrap();
        std::fs::write(&bad, b"GIF89a").unwrap();
        if let Some(w) = ui.windows_mut().window_mut(WIN) {
            if let Some(f) = widget_mut::<TextField>(w.content_mut(), F_FILE) {
                f.set_value(bad.display().to_string());
            }
        }
        load(&mut ui);
        assert!(picked().is_none(), "a refused picture was kept anyway");
        // The WHOLE sentence, word for word: app contract §2.5 wants the
        // reason on screen and not only the number, and the decoder's own
        // `Display` is the only thing that knows what the reason was.
        let expected = icon::load(&bad).unwrap_err().to_string();
        assert_eq!(said(&ui), expected);
    }

    /// **Every widget is inside the window**, and a picture of it in
    /// `target/identity.png` for a person to look at.
    ///
    /// This is the test the first render earned. The window was built from
    /// `settings_window`'s own constants and three of them were wrong here: the
    /// three buttons were cut in half by the bottom of the frame, the two
    /// colour labels ran into their boxes, and the icon preview sat on top of
    /// the Load button. *Every overflow in this project has been found by a
    /// person looking at a screen* — so the picture is written, and the
    /// arithmetic it caught is asserted so it stays caught.
    #[test]
    fn every_widget_is_inside_the_window() {
        let mut ui = ui();
        let mut ev = Vec::new();
        forget();
        let mut now = stock();
        now.description = "a description long enough to fill the box it is in".into();
        open(&mut ui, &now, true, true, &mut ev);
        set_status(
            &mut ui,
            "that picture is 100000x100000; this client decodes up to 8192 pixels on a side",
        );

        let w = ui.windows().window(WIN).expect("the window");
        let content = w.content.base().rect;
        let every = [
            F_NAME, F_DESC, F_FG, F_BG, F_FILE, SW_FG, SW_BG, PREVIEW, STATUS, CB_HISTORY,
            CB_SOUNDS, B_LOAD,
            B_APPLY, B_SAVE, B_CLOSE,
        ];
        for id in every {
            let r = kdx_ui::widgets::find(&w.content, id)
                .unwrap_or_else(|| panic!("{id:#x} is not in the window"))
                .base()
                .rect;
            assert!(
                r.x >= 0 && r.y >= 0 && r.x + r.w <= content.w && r.y + r.h <= content.h,
                "{id:#x} at {r:?} is outside the {content:?} content panel"
            );
        }
        // And no two of them overlap. The preview is 64 px tall and the file
        // row was written at a constant that predated it, so the amber square
        // was drawn over the box and the button — which every assertion above
        // passes happily.
        for (n, a) in every.iter().enumerate() {
            for b in &every[n + 1..] {
                let ra = kdx_ui::widgets::find(&w.content, *a).unwrap().base().rect;
                let rb = kdx_ui::widgets::find(&w.content, *b).unwrap().base().rect;
                let apart = ra.x + ra.w <= rb.x
                    || rb.x + rb.w <= ra.x
                    || ra.y + ra.h <= rb.y
                    || rb.y + rb.h <= ra.y;
                assert!(apart, "{a:#x} at {ra:?} overlaps {b:#x} at {rb:?}");
            }
        }
        let out = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/identity.png");
        ui.render_sheet(Some(&out));
    }

    /// A long refusal FOLDS rather than being cut off at the clause that
    /// carries the reason. That is what the message area is for, and it is the
    /// mistake `files.rs`'s upload dialog made first, with a one-line `Label`
    /// that showed `"…as one fra…"`.
    #[test]
    fn a_long_refusal_folds_instead_of_being_cut() {
        let mut ui = ui();
        let mut ev = Vec::new();
        forget();
        open(&mut ui, &stock(), true, true, &mut ev);
        let long = icon::IconError::Bomb {
            needs: 183_000_000,
        }
        .to_string();
        set_status(&mut ui, &long);
        let w = ui.windows().window(WIN).unwrap();
        let rows = kdx_ui::widgets::find(&w.content, STATUS)
            .and_then(|w| w.as_any().downcast_ref::<ListView>())
            .map(|lv| lv.rows().len())
            .unwrap_or(0);
        assert!(rows > 1, "the sentence did not fold: {long:?}");
        assert_eq!(said(&ui), long, "a word of the reason was lost");
        // And it still fits the area it was given, or the last row is drawn
        // below the fold and the sentence loses its end to a scrollbar.
        assert!(rows as i32 <= MSG_ROWS, "{rows} rows in a {MSG_ROWS}-row area");
    }

    /// The payload is a §6.1 record with our two colours in it, and it survives
    /// being parsed back — which is the only check that says the bytes mean
    /// what the window thinks they do.
    #[test]
    fn the_payload_carries_the_two_colours() {
        let mut c = stock();
        c.foreground = Color(0x0011_2233);
        c.background = Color(0x0044_5566);
        let p = set_identity_payload(&c);
        let rec = messages::parse_user_record(&p, 0).expect("a §6.1 record").0;
        assert_eq!(rec.foreground, [0x11, 0x22, 0x33]);
        assert_eq!(rec.background, [0x44, 0x55, 0x66]);
        assert_eq!(rec.name, "kdxui");
    }
}
