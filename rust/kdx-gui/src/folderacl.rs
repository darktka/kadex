//! §7.8 Folder Access — the per-folder ACL editor.
//!
//! Ported from `impl/kdx_gui.py::fa_window` (line 5335) and its
//! `fa_select_item`, `_fa_show_selected`, `fa_save`, `fa_delete` and
//! `fa_refresh`. One window, as the Python has: the items on the left, the
//! account classes and the fifteen privileges of whichever class is selected on
//! the right, the name and description underneath.
//!
//! # Why this window matters more than its size suggests
//!
//! Slice 10 gave the file browser five writes. Slice 11's capture then measured
//! that **no ordinary class holds `delete_items`, `rename_items` or `move_out`
//! in any stock folder item**, so for everybody but the owner four of those
//! five are refused however the §7.5 account bitmap is set — and an operator
//! who granted *Can Delete Files/Folders* to a class would find it changed
//! nothing. This table is the other half of that gate, and until this window
//! existed nothing could edit it.
//!
//! # One form, two verbs
//!
//! **New** clears the form and **Save** then sends a 1100; with an item loaded,
//! Save sends an 1105. That is `newsgroup.rs`'s arrangement and `fileops`'s name
//! box's, for the same reason: it is one set of controls either way, and two
//! windows with one Save button between them is a way to write the wrong item.
//!
//! # The identifying name is why a rename works
//!
//! An 1105 carries a **third** string at `+0xb1` saying which item it edits, so
//! the record's own name field can be the *new* name. This window remembers the
//! name the record was loaded under and sends that as the identifier — never
//! what is in the Name box, which is the thing being changed.
//!
//! # Masks, not levels
//!
//! Unlike `newsgroup.rs`, where two bits become one of three levels because the
//! fourth combination is meaningless, all fifteen of these are independent: a
//! drop box is `see_folder` **without** `see_folder_content`, and that is the
//! combination that makes it a drop box. So the grid is fifteen check boxes and
//! the mask is exactly what they say.

use std::cell::RefCell;

use kdx_net::folder::{self as wire, FolderAccess, FOLDER_PRIVILEGES};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, CheckBox, Event, EventKind, Label, Panel, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::ServerId;
use crate::text as gtext;

const WIN: WidgetId = ids::FOLDER_ACL_WIN;
const F_ITEMS: WidgetId = WIN + 0x01;
const F_CLASSES: WidgetId = WIN + 0x02;
const F_NAME: WidgetId = WIN + 0x03;
const F_DESC: WidgetId = WIN + 0x04;
const F_STATUS: WidgetId = WIN + 0x05;
const F_REFRESH: WidgetId = WIN + 0x06;
const F_NEW: WidgetId = WIN + 0x07;
const F_SAVE: WidgetId = WIN + 0x08;
const F_DELETE: WidgetId = WIN + 0x09;
const F_FOLDER_ID: WidgetId = WIN + 0x0a;
/// The fifteen check boxes: `F_PRIV + i` is `FOLDER_PRIVILEGES[i]`.
const F_PRIV: WidgetId = WIN + 0x20;
/// Labels, which carry no behaviour and are numbered above everything else.
const F_LABEL: WidgetId = WIN + 0x40;

const WIN_W: i32 = 700;
const WIN_H: i32 = 500;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

/// What the window is editing.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Editing {
    server: ServerId,
    /// The items a 1107 listed — name, folder id and description only, because
    /// that is all a 1107 record carries. The masks come from a 1103 per item.
    items: Vec<FolderAccess>,
    /// The account class names (506), indexed by class id (§7.5: the id **is**
    /// the index).
    classes: Vec<String>,
    /// The record a 1103 answered, and the name it was loaded under — which is
    /// what an 1105 identifies it by, never the Name box.
    loaded: Option<(FolderAccess, String)>,
    /// Which class row the privilege grid is showing.
    class_row: usize,
}

thread_local! {
    static EDITING: RefCell<Option<Editing>> = const { RefCell::new(None) };
}

/// Which connection this window is pointed at, if it is open.
pub fn server() -> Option<ServerId> {
    EDITING.with(|e| e.borrow().as_ref().map(|e| e.server))
}

pub fn forget() {
    EDITING.with(|e| *e.borrow_mut() = None);
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

// =============================================================================
// Opening
// =============================================================================

pub fn open(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    EDITING.with(|e| {
        *e.borrow_mut() = Some(Editing {
            server,
            items: Vec::new(),
            classes: Vec::new(),
            loaded: None,
            class_row: 0,
        })
    });

    let mut win = Window::new(WIN, Rect::new(200, 90, WIN_W, WIN_H), "Kadex Folder Access");
    win.min_w = 560;
    win.min_h = 420;
    {
        let c: &mut Panel = win.content_mut();
        let mut label_id = F_LABEL;
        let mut label = |c: &mut Panel, at: Point, t: &str, w: i32| {
            let l = Label::new(label_id, at, t)
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(w);
            label_id += 1;
            c.base_mut().add(Box::new(l));
        };

        label(c, Point::new(8, 8), "Items", 120);
        let mut items = ListView::new(
            F_ITEMS,
            Rect::new(6, 24, 268, 300),
            vec![
                Column::new("Name", 96),
                Column::new("Folder", 54),
                Column::new("Description", 110),
            ],
            &th,
        );
        items.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(items));

        label(c, Point::new(288, 8), "Account classes", 200);
        let mut classes = ListView::new(
            F_CLASSES,
            Rect::new(284, 24, 180, 136),
            vec![Column::new("ID", 34), Column::new("Name", 140)],
            &th,
        );
        classes.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(classes));

        label(
            c,
            Point::new(288, 168),
            "Privileges of the selected class",
            WIN_W - 296,
        );
        // Two columns of eight and seven, the Python's `i % 2` / `i // 2`.
        for (i, priv_name) in FOLDER_PRIVILEGES.iter().enumerate() {
            let (col, row) = (i as i32 % 2, i as i32 / 2);
            c.base_mut().add(Box::new(
                CheckBox::new(
                    F_PRIV + i as WidgetId,
                    Point::new(284 + col * 202, 186 + row * 18),
                    // `see_folder_content` reads as a symbol; the vendor's own
                    // rows are words.
                    priv_name.replace('_', " "),
                    &th,
                )
                .width(196),
            ));
        }

        label(c, Point::new(8, 336), "Name", 44);
        c.base_mut().add(Box::new(TextField::new(
            F_NAME,
            Point::new(54, 332),
            180,
            &th,
        )));
        label(c, Point::new(244, 336), "Folder id", 60);
        c.base_mut().add(Box::new(TextField::new(
            F_FOLDER_ID,
            Point::new(310, 332),
            60,
            &th,
        )));
        label(c, Point::new(382, 336), "Description", 76);
        c.base_mut().add(Box::new(TextField::new(
            F_DESC,
            Point::new(462, 332),
            WIN_W - 470,
            &th,
        )));

        c.base_mut().add(Box::new(
            Label::new(F_STATUS, Point::new(8, 364), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(WIN_W - 16),
        ));

        for (i, (id, text)) in [
            (F_REFRESH, "Refresh"),
            (F_NEW, "New"),
            (F_SAVE, "Save"),
            (F_DELETE, "Delete"),
        ]
        .into_iter()
        .enumerate()
        {
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(8 + i as i32 * 96, WIN_H - 44),
                90,
                text,
                &th,
            )));
        }
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(F_ITEMS));
    id
}

// =============================================================================
// Writing into it
// =============================================================================

pub fn set_status(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), F_STATUS) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

/// A 1107 landed.
pub fn set_items(ui: &mut Ui, items: Vec<FolderAccess>) {
    let rows: Vec<Vec<Cell>> = items
        .iter()
        .map(|i| {
            vec![
                Cell::Text(gtext::clip(&i.name, gtext::CLIP_CELL)),
                Cell::Text(i.folder_id.to_string()),
                Cell::Text(gtext::clip(&i.description, gtext::CLIP_CELL)),
            ]
        })
        .collect();
    let n = rows.len();
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.items = items;
        }
    });
    if let Some(w) = ui.windows_mut().window_mut(WIN) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), F_ITEMS) {
            lv.set_rows(rows, vec![RowStyle::default(); n]);
        }
    }
    set_status(ui, &format!("{n} item{}", if n == 1 { "" } else { "s" }));
}

/// A 506 landed.
///
/// **The id is the index** (§7.5), which is also how a §7.8 mask numbers its
/// slots, so the two agree with no translation — the same fact `newsgroup.rs`
/// depends on.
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
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), F_CLASSES) {
            lv.set_rows(rows, vec![RowStyle::default(); n]);
        }
    }
}

/// A 1104 landed: fill the form and the grid.
pub fn set_record(ui: &mut Ui, item: FolderAccess) {
    let under = item.name.clone();
    let (name, desc, folder_id) = (item.name.clone(), item.description.clone(), item.folder_id);
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.loaded = Some((item, under.clone()));
        }
    });
    put_field(ui, F_NAME, &gtext::clip(&name, gtext::CLIP_CELL));
    put_field(ui, F_DESC, &gtext::clip(&desc, gtext::CLIP_CELL));
    put_field(ui, F_FOLDER_ID, &folder_id.to_string());
    show_class_mask(ui);
    set_status(ui, &format!("1104 for {under:?}"));
}

/// Redraw the fifteen boxes from the loaded record and the selected class.
fn show_class_mask(ui: &mut Ui) {
    let mask = EDITING.with(|e| {
        let e = e.borrow();
        let e = e.as_ref()?;
        let (item, _) = e.loaded.as_ref()?;
        Some(item.mask_for_class(e.class_row.min(u8::MAX as usize) as u8))
    });
    let mask = mask.unwrap_or(0);
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    for (i, name) in FOLDER_PRIVILEGES.iter().enumerate() {
        if let Some(b) = widget_mut::<CheckBox>(w.content_mut(), F_PRIV + i as WidgetId) {
            b.set_checked(wire::folder_allows(mask, name));
        }
    }
    ui.windows_mut().mark_dirty();
}

fn put_field(ui: &mut Ui, id: WidgetId, value: &str) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(f) = widget_mut::<TextField>(w.content_mut(), id) {
        f.set_value(value);
    }
}

fn field(ui: &mut Ui, id: WidgetId) -> String {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return String::new();
    };
    widget_mut::<TextField>(w.content_mut(), id)
        .map(|f| f.value().trim().to_string())
        .unwrap_or_default()
}

/// The mask the fifteen boxes currently say.
fn mask_from_boxes(ui: &mut Ui) -> u32 {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return 0;
    };
    let mut names: Vec<&str> = Vec::new();
    for (i, name) in FOLDER_PRIVILEGES.iter().enumerate() {
        let on = widget_mut::<CheckBox>(w.content_mut(), F_PRIV + i as WidgetId)
            .map(|b| b.is_checked())
            .unwrap_or(false);
        if on {
            names.push(name);
        }
    }
    wire::folder_privilege_mask(&names)
}

// =============================================================================
// Events
// =============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// 1106, and the 505 that fills the class list beside it.
    Refresh { server: ServerId },
    /// 1103 for one item.
    Load { server: ServerId, name: String },
    /// 1105 when an item is loaded, 1100 when the form is a new one.
    Save {
        server: ServerId,
        /// Boxed: the record is 32 masks and two strings.
        item: Box<FolderAccess>,
        /// The name the record was loaded under, or empty for a create.
        identifies: String,
    },
    /// 1101.
    Delete { server: ServerId, name: String },
    Close,
}

impl Action {
    pub fn server(&self) -> Option<ServerId> {
        match self {
            Action::Refresh { server }
            | Action::Load { server, .. }
            | Action::Save { server, .. }
            | Action::Delete { server, .. } => Some(*server),
            Action::None | Action::Close => None,
        }
    }

    /// The frame this wants on the wire.
    ///
    /// **1100 and 1105 are one arm**, because they are one record and the only
    /// difference is whether there is an item to identify — the same shape
    /// `newsgroup::Action::request` uses for 600 and 604.
    pub fn request(&self) -> Option<(u32, Vec<u8>)> {
        match self {
            Action::Refresh { .. } => Some((wire::op::GET_LIST, Vec::new())),
            // 1101 and 1103 take the item's **raw name** — no length prefix and
            // no path block (§7.8's table).
            Action::Load { name, .. } => Some((wire::op::GET, name.as_bytes().to_vec())),
            Action::Delete { name, .. } => Some((wire::op::DELETE, name.as_bytes().to_vec())),
            Action::Save {
                item, identifies, ..
            } => Some(if identifies.is_empty() {
                (wire::op::CREATE, wire::build_create_folder_access(item))
            } else {
                (wire::op::SET, wire::build_set_folder_access(item, identifies))
            }),
            Action::None | Action::Close => None,
        }
    }
}

pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    let Some(server) = server() else {
        return Action::None;
    };
    match (&e.kind, e.id) {
        (EventKind::Clicked, F_REFRESH) => Action::Refresh { server },
        (EventKind::Clicked, F_NEW) => {
            clear(ui);
            Action::None
        }
        (EventKind::Clicked, F_SAVE) => save(ui, server),
        (EventKind::Clicked, F_DELETE) => match loaded_name() {
            Some(name) => Action::Delete { server, name },
            None => {
                set_status(ui, "load an item first — Delete takes the one on screen");
                Action::None
            }
        },
        // A class row: redraw the grid from the record already in hand, with no
        // round trip. `Activated` and not `Selected`, for `newsgroup.rs`'s
        // reason — a list fires selection for arrow keys too.
        (EventKind::Activated(row), F_CLASSES) => {
            EDITING.with(|e| {
                if let Some(e) = e.borrow_mut().as_mut() {
                    e.class_row = *row;
                }
            });
            show_class_mask(ui);
            Action::None
        }
        // **The grid is written back into the record on every class change**,
        // which is what lets somebody tick class 1's boxes, switch to class 2,
        // and still have class 1's edits when they press Save. Without it the
        // grid would be the only copy and switching rows would throw it away.
        (EventKind::Toggled(_), id) if (F_PRIV..F_PRIV + 15).contains(&id) => {
            let mask = mask_from_boxes(ui);
            EDITING.with(|e| {
                if let Some(e) = e.borrow_mut().as_mut() {
                    let row = e.class_row;
                    if let Some((item, _)) = e.loaded.as_mut() {
                        item.set_mask_for_class(row.min(u8::MAX as usize) as u8, mask);
                    }
                }
            });
            Action::None
        }
        (EventKind::Activated(row), F_ITEMS) => {
            let name = EDITING.with(|e| {
                e.borrow()
                    .as_ref()
                    .and_then(|e| e.items.get(*row))
                    .map(|i| i.name.clone())
            });
            match name {
                Some(name) => {
                    set_status(ui, &format!("fetching {name:?}…"));
                    Action::Load { server, name }
                }
                None => Action::None,
            }
        }
        _ => Action::None,
    }
}

/// The name the loaded record came under, which is what an 1105 identifies.
fn loaded_name() -> Option<String> {
    EDITING.with(|e| {
        e.borrow()
            .as_ref()
            .and_then(|e| e.loaded.as_ref())
            .map(|(_, under)| under.clone())
    })
}

/// **New**: an empty form, and the next Save is a 1100.
fn clear(ui: &mut Ui) {
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.loaded = Some((FolderAccess::default(), String::new()));
        }
    });
    put_field(ui, F_NAME, "");
    put_field(ui, F_DESC, "");
    put_field(ui, F_FOLDER_ID, "0");
    show_class_mask(ui);
    set_status(ui, "a new item — Save creates it (1100)");
}

fn save(ui: &mut Ui, server: ServerId) -> Action {
    let name = field(ui, F_NAME);
    if name.is_empty() {
        set_status(ui, "an item needs a name");
        return Action::None;
    }
    let desc = field(ui, F_DESC);
    // A folder id that is not a number is 0 rather than a refusal: §7.8 says an
    // item with no linked folder is the `[Default]` shape, which is a real
    // thing to want, and 0 is what it carries.
    let folder_id: u32 = field(ui, F_FOLDER_ID).parse().unwrap_or(0);
    let mask = mask_from_boxes(ui);

    let built = EDITING.with(|e| {
        let mut e = e.borrow_mut();
        let e = e.as_mut()?;
        let row = e.class_row;
        let (item, under) = e.loaded.as_mut()?;
        // The boxes on screen belong to the class on screen; the other 31
        // masks are whatever the record already held.
        item.set_mask_for_class(row.min(u8::MAX as usize) as u8, mask);
        item.name = name.clone();
        item.description = desc.clone();
        item.folder_id = folder_id;
        Some((item.clone(), under.clone()))
    });
    let Some((item, identifies)) = built else {
        set_status(ui, "load an item or press New first");
        return Action::None;
    };
    Action::Save {
        server,
        item: Box::new(item),
        identifies,
    }
}
