//! Room Settings — 218 Get Chat, then 220 Set Chat over the 219 it answers.
//!
//! Fetch-modify-send, the idiom §7.11 names and the one 504 and 511 use: the
//! record that goes out is the record that came back, with the fields this
//! window edits replaced. That is not a convenience — it is what keeps the
//! fields nobody has decoded.
//!
//! # Three masks, and they are NOT the newsgroup's three levels
//!
//! A newsgroup has two masks — read and post — and `newsgroup.rs` collapses
//! them into three levels precisely so that *post-without-read* is unreachable,
//! because no vendor dialog can express it and it means nothing.
//!
//! A room has **three**: see-and-join at `+0x14`, send at `+0x18`, set-topic at
//! `+0x1c`, and §7.6 says in as many words that three here is a real difference
//! and not the same mistake twice. They are also genuinely independent: a room
//! a class may join and not speak in is a lecture, and one it may speak in
//! without setting the topic is every ordinary room on the server. So this grid
//! is three check boxes and the masks are exactly what they say. Carrying the
//! newsgroup's levels across would have been the obvious thing to do and would
//! have made two of those rooms unreachable.
//!
//! # The flags word is the trap
//!
//! `+0x28` carries [`CHAT_FLAG_PRIVATE`] and [`CHAT_FLAG_VOICE`], and both the
//! Python and `kdx-net`'s `build_create_chat` leave it 0 because a room being
//! made is neither. A **Set** is different: a 220 that zeroes it silently
//! un-voices a voice room, and `captures/rust15`'s own probe proves the vendor
//! honours a 220 that sets it. So this window round-trips the word rather than
//! rebuilding it, and shows the two bits as check boxes.
//!
//! # What is deliberately not carried
//!
//! The eight bytes at `+0x20` and the word at `+0x2c` are **discarded by the
//! server**: `deadbeef` and `cafebabe` went in and zeros came back
//! (`captures/rust15/c1-ops.txt` §3). A field for them would be a field that
//! preserves nothing, and `ChatInfo` rightly has none.

use std::cell::RefCell;

use kdx_net::messages::{self as wire, ChatInfo, CHAT_FLAG_PRIVATE, CHAT_FLAG_VOICE};
use kdx_net::news;
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, CheckBox, Event, EventKind, Label, Panel, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::ServerId;
use crate::text as gtext;

const WIN: WidgetId = ids::ROOM_EDIT_WIN;
const R_CLASSES: WidgetId = WIN + 0x01;
const R_NAME: WidgetId = WIN + 0x02;
const R_DESC: WidgetId = WIN + 0x03;
const R_STATUS: WidgetId = WIN + 0x04;
const R_SAVE: WidgetId = WIN + 0x05;
const R_CLOSE: WidgetId = WIN + 0x06;
const R_PRIVATE: WidgetId = WIN + 0x07;
const R_VOICE: WidgetId = WIN + 0x08;
/// The three per-class boxes, in mask order: join, send, topic.
const R_MASK: WidgetId = WIN + 0x10;
const R_LABEL: WidgetId = WIN + 0x20;

const WIN_W: i32 = 520;
const WIN_H: i32 = 400;

/// The three masks, in the order §7.6 puts them and with the words the vendor's
/// own measurement used for them.
const MASKS: [(&str, u32); 3] = [
    ("may see and join this room", 0x14),
    ("may send text to it", 0x18),
    ("may set its topic", 0x1c),
];

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

#[derive(Clone, Debug)]
struct Editing {
    server: ServerId,
    chat_id: u32,
    classes: Vec<String>,
    /// The 219 as it arrived, with this window's edits folded in.
    ///
    /// **The whole record, not the fields on screen.** A 220 rebuilt from the
    /// controls would zero the flags word and the token, and the flags word is
    /// what makes a voice room a voice room.
    info: Option<ChatInfo>,
    class_row: usize,
}

thread_local! {
    static EDITING: RefCell<Option<Editing>> = const { RefCell::new(None) };
}

pub fn server() -> Option<ServerId> {
    EDITING.with(|e| e.borrow().as_ref().map(|e| e.server))
}

/// Which room is on screen, so a 219 for another one cannot fill it in.
pub fn editing() -> Option<(ServerId, u32)> {
    EDITING.with(|e| e.borrow().as_ref().map(|e| (e.server, e.chat_id)))
}

pub fn forget() {
    EDITING.with(|e| *e.borrow_mut() = None);
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

pub fn open(
    ui: &mut Ui,
    server: ServerId,
    chat_id: u32,
    name: &str,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    EDITING.with(|e| {
        *e.borrow_mut() = Some(Editing {
            server,
            chat_id,
            classes: Vec::new(),
            info: None,
            class_row: 0,
        })
    });

    let mut win = Window::new(
        WIN,
        Rect::new(260, 130, WIN_W, WIN_H),
        format!("Kadex Room Settings — {}", gtext::clip(name, gtext::CLIP_TITLE)),
    );
    win.resizable = false;
    win.maximizable = false;
    {
        let c: &mut Panel = win.content_mut();
        let mut label_id = R_LABEL;
        let mut label = |c: &mut Panel, at: Point, t: &str, w: i32| {
            let l = Label::new(label_id, at, t)
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(w);
            label_id += 1;
            c.base_mut().add(Box::new(l));
        };

        label(c, Point::new(12, 14), "Name", 50);
        c.base_mut().add(Box::new(TextField::new(
            R_NAME,
            Point::new(70, 10),
            180,
            &th,
        )));
        label(c, Point::new(264, 14), "Description", 76);
        c.base_mut().add(Box::new(TextField::new(
            R_DESC,
            Point::new(348, 10),
            WIN_W - 360,
            &th,
        )));

        label(c, Point::new(12, 48), "Account classes", 160);
        let mut classes = ListView::new(
            R_CLASSES,
            Rect::new(10, 64, 210, 200),
            vec![Column::new("ID", 34), Column::new("Name", 170)],
            &th,
        );
        classes.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(classes));

        label(
            c,
            Point::new(238, 48),
            "The selected class…",
            WIN_W - 250,
        );
        for (i, (text, _)) in MASKS.iter().enumerate() {
            c.base_mut().add(Box::new(
                CheckBox::new(
                    R_MASK + i as WidgetId,
                    Point::new(236, 66 + i as i32 * 22),
                    *text,
                    &th,
                )
                .width(WIN_W - 250),
            ));
        }

        label(c, Point::new(238, 148), "The room itself", WIN_W - 250);
        c.base_mut().add(Box::new(
            CheckBox::new(R_PRIVATE, Point::new(236, 166), "is private", &th)
                .width(WIN_W - 250),
        ));
        c.base_mut().add(Box::new(
            CheckBox::new(R_VOICE, Point::new(236, 188), "is a voice room", &th)
                .width(WIN_W - 250),
        ));

        c.base_mut().add(Box::new(
            Label::new(R_STATUS, Point::new(10, 280), "asking (218)…")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(WIN_W - 20),
        ));
        c.base_mut().add(Box::new(Button::new(
            R_SAVE,
            Point::new(WIN_W - 2 * 90 - 22, WIN_H - 44),
            90,
            "Save",
            &th,
        )));
        c.base_mut().add(Box::new(
            Button::new(
                R_CLOSE,
                Point::new(WIN_W - 90 - 16, WIN_H - 44),
                90,
                "Close",
                &th,
            )
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(R_NAME));
    id
}

pub fn set_status(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), R_STATUS) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

/// The 506 that names the classes, parsed by `newsgroup`'s parser — one record,
/// one reader.
pub fn set_classes(ui: &mut Ui, names: Vec<String>) {
    let rows: Vec<Vec<Cell>> = names
        .iter()
        .enumerate()
        .map(|(i, n)| {
            vec![
                Cell::Text(i.to_string()),
                Cell::Text(gtext::clip(n, gtext::CLIP_CELL)),
            ]
        })
        .collect();
    let n = rows.len();
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.classes = names;
        }
    });
    if let Some(w) = ui.windows_mut().window_mut(WIN) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), R_CLASSES) {
            lv.set_rows(rows, vec![RowStyle::default(); n]);
        }
    }
    show_masks(ui);
}

/// The 219 landed.
pub fn set_info(ui: &mut Ui, info: ChatInfo) {
    let (name, desc) = (info.name.clone(), info.description.clone());
    let flags = info.flags;
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.info = Some(info);
        }
    });
    put(ui, R_NAME, &gtext::clip(&name, gtext::CLIP_CELL));
    put(ui, R_DESC, &gtext::clip(&desc, gtext::CLIP_CELL));
    check(ui, R_PRIVATE, u32::from(flags) & CHAT_FLAG_PRIVATE != 0);
    check(ui, R_VOICE, u32::from(flags) & CHAT_FLAG_VOICE != 0);
    show_masks(ui);
    set_status(ui, "219 Chat Info");
}

/// Redraw the three boxes from the record and the selected class.
fn show_masks(ui: &mut Ui) {
    let bits = EDITING.with(|e| {
        let e = e.borrow();
        let e = e.as_ref()?;
        let info = e.info.as_ref()?;
        let cls = e.class_row.min(u8::MAX as usize) as u8;
        let one = |m: u32| m & news::class_mask(&[cls]) != 0;
        Some([
            one(info.join_mask),
            one(info.send_mask),
            one(info.topic_mask),
        ])
    })
    .unwrap_or([false; 3]);
    for (i, on) in bits.iter().enumerate() {
        check(ui, R_MASK + i as WidgetId, *on);
    }
}

fn put(ui: &mut Ui, id: WidgetId, v: &str) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(f) = widget_mut::<TextField>(w.content_mut(), id) {
        f.set_value(v);
    }
}

fn check(ui: &mut Ui, id: WidgetId, on: bool) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(b) = widget_mut::<CheckBox>(w.content_mut(), id) {
        b.set_checked(on);
    }
    ui.windows_mut().mark_dirty();
}

fn is_checked(ui: &mut Ui, id: WidgetId) -> bool {
    ui.windows_mut()
        .window_mut(WIN)
        .and_then(|w| widget_mut::<CheckBox>(w.content_mut(), id).map(|b| b.is_checked()))
        .unwrap_or(false)
}

fn field(ui: &mut Ui, id: WidgetId) -> String {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return String::new();
    };
    widget_mut::<TextField>(w.content_mut(), id)
        .map(|f| f.value().trim().to_string())
        .unwrap_or_default()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// 220 Set Chat.
    Save {
        server: ServerId,
        /// Boxed: a `ChatInfo` is three masks and two strings.
        info: Box<ChatInfo>,
    },
    Close,
}

impl Action {
    pub fn server(&self) -> Option<ServerId> {
        match self {
            Action::Save { server, .. } => Some(*server),
            _ => None,
        }
    }

    pub fn request(&self) -> Option<(u32, Vec<u8>)> {
        match self {
            Action::Save { info, .. } => Some((220, wire::build_set_chat(info))),
            _ => None,
        }
    }
}

pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, R_CLOSE) => Action::Close,
        (EventKind::Clicked, R_SAVE) => save(ui),
        // A class row redraws the three boxes from the record already in hand.
        (EventKind::Activated(row), R_CLASSES) => {
            EDITING.with(|e| {
                if let Some(e) = e.borrow_mut().as_mut() {
                    e.class_row = *row;
                }
            });
            show_masks(ui);
            Action::None
        }
        // **Folded back into the record on every change**, for `folderacl`'s
        // reason: the boxes show one class and switching class redraws them, so
        // without this an edit to class 1 is thrown away by a glance at class 2.
        (EventKind::Toggled(_), id) if (R_MASK..R_MASK + 3).contains(&id) => {
            let which = (id - R_MASK) as usize;
            let on = is_checked(ui, id);
            EDITING.with(|e| {
                if let Some(e) = e.borrow_mut().as_mut() {
                    let bit = news::class_mask(&[e.class_row.min(u8::MAX as usize) as u8]);
                    if let Some(info) = e.info.as_mut() {
                        let m = match which {
                            0 => &mut info.join_mask,
                            1 => &mut info.send_mask,
                            _ => &mut info.topic_mask,
                        };
                        if on {
                            *m |= bit;
                        } else {
                            *m &= !bit;
                        }
                    }
                }
            });
            Action::None
        }
        _ => Action::None,
    }
}

fn save(ui: &mut Ui) -> Action {
    let name = field(ui, R_NAME);
    if name.is_empty() {
        set_status(ui, "a room needs a name");
        return Action::None;
    }
    let description = field(ui, R_DESC);
    let private = is_checked(ui, R_PRIVATE);
    let voice = is_checked(ui, R_VOICE);
    let built = EDITING.with(|e| {
        let mut e = e.borrow_mut();
        let e = e.as_mut()?;
        let chat_id = e.chat_id;
        let info = e.info.as_mut()?;
        info.name = name.clone();
        info.description = description.clone();
        // **The chat id goes back in.** A 219 for a permanent room carries it
        // already, but a record that lost it would be a 220 for room 0.
        info.chat_id = chat_id;
        // The flags word is EDITED, not rebuilt: anything else in it that
        // nobody has decoded rides along.
        let mut flags = u32::from(info.flags);
        for (bit, on) in [(CHAT_FLAG_PRIVATE, private), (CHAT_FLAG_VOICE, voice)] {
            if on {
                flags |= bit;
            } else {
                flags &= !bit;
            }
        }
        info.flags = flags as u16;
        Some(info.clone())
    });
    let (Some(info), Some(server)) = (built, server()) else {
        set_status(ui, "the 219 has not arrived yet");
        return Action::None;
    };
    Action::Save {
        server,
        info: Box::new(info),
    }
}
