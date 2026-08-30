//! §7.5 Accounts — the list, the record, and the class each account is in.
//!
//! Ported from `impl/kdx_gui.py`'s accounts window. One panel: the accounts on
//! the left, the record of whichever is selected on the right, the privilege
//! grid under it, and Refresh / New / Save / Delete.
//!
//! # One form, two verbs, and the identifying login is why a rename works
//!
//! **New** clears the form and Save then sends a **507**; with an account
//! loaded, Save sends a **511**. §7.5 is explicit about what makes the second
//! one work: the record's string 4 at `+0x7d` **alone identifies the account**,
//! and the record's own login at `+0x7a` is the NEW one. So one 511 both edits
//! and renames, and a form that sent the Login box as the identifier would look
//! for a name that does not exist yet.
//!
//! That is the same shape as §7.8's 1105 and this port handles it the same way:
//! the login the record was *loaded under* is remembered and sent as the
//! identifier, never what is in the box.
//!
//! # Two bitmaps, and the second one is the interesting half
//!
//! `+0x00` is the privilege **values** and `+0x10` is the **override mask**: a
//! bit clear in the mask means *inherit this one from the class*. So a
//! privilege has **three** states, not two — on, off, and inherited — and a
//! grid of plain check boxes can only show two of them.
//!
//! This shows the third. Each row cycles `inherit → on → off`, and what the
//! account actually gets is drawn beside it, resolved against the class the
//! account is in. Collapsing the two bitmaps into one set of ticks is what
//! turns every account a real client creates into one whose unticked
//! privileges are **revoked outright** instead of inherited — which is how a
//! Guest-class account loses chat, and it is a defect this project has already
//! had once.
//!
//! # The key is never a key
//!
//! A 510 carries `01` and thirty-one zeros where the master key lives, or
//! thirty-two zeros for an account whose key is `master_key("")`. Neither is
//! ever a key: §4.4 makes the key, not the password, the thing the handshake
//! proves, and it never leaves the server. This window shows *whether* an
//! account has a password and offers no way to read one.

use std::cell::RefCell;

use kdx_net::account::{self as wire, AccountClass, AccountRecord, AccountRow, PERM_LEN};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, Panel, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::files::fmt_time;
use crate::ids;
use crate::session::ServerId;
use crate::text as gtext;

const WIN: WidgetId = ids::ACCOUNTS_WIN;
const A_LIST: WidgetId = WIN + 0x01;
const A_LOGIN: WidgetId = WIN + 0x02;
const A_REAL: WidgetId = WIN + 0x03;
const A_COMMENTS: WidgetId = WIN + 0x04;
const A_CLASS: WidgetId = WIN + 0x05;
const A_STATUS: WidgetId = WIN + 0x06;
const A_REFRESH: WidgetId = WIN + 0x07;
const A_NEW: WidgetId = WIN + 0x08;
const A_SAVE: WidgetId = WIN + 0x09;
const A_DELETE: WidgetId = WIN + 0x0a;
const A_CLOSE: WidgetId = WIN + 0x0b;
const A_PRIVS: WidgetId = WIN + 0x0c;
const A_LABEL: WidgetId = WIN + 0x20;

const W: i32 = 760;
const H: i32 = 520;

pub fn owns(id: WidgetId) -> bool {
    id & !0xFFFF == WIN
}

/// The three states a privilege can be in.
///
/// **Not a bool.** §7.5's two bitmaps make `inherit` a real answer, and a
/// control that could not say it would force every account into on-or-off.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Priv {
    Inherit,
    On,
    Off,
}

impl Priv {
    /// What one bit of the two bitmaps says.
    pub fn read(values: &[u8; PERM_LEN], mask: &[u8; PERM_LEN], byte: usize, bit: u8) -> Priv {
        let overridden = mask.get(byte).is_some_and(|b| b & bit != 0);
        if !overridden {
            return Priv::Inherit;
        }
        if values.get(byte).is_some_and(|b| b & bit != 0) {
            Priv::On
        } else {
            Priv::Off
        }
    }

    /// Write it back.
    pub fn write(self, values: &mut [u8; PERM_LEN], mask: &mut [u8; PERM_LEN], byte: usize, bit: u8) {
        let (Some(v), Some(m)) = (values.get_mut(byte), mask.get_mut(byte)) else {
            return;
        };
        match self {
            Priv::Inherit => {
                *m &= !bit;
                // The value bit is cleared too, so a record that says "inherit"
                // does not also carry a stale 1 nobody looks at.
                *v &= !bit;
            }
            Priv::On => {
                *m |= bit;
                *v |= bit;
            }
            Priv::Off => {
                *m |= bit;
                *v &= !bit;
            }
        }
    }

    fn next(self) -> Priv {
        match self {
            Priv::Inherit => Priv::On,
            Priv::On => Priv::Off,
            Priv::Off => Priv::Inherit,
        }
    }

    fn word(self) -> &'static str {
        match self {
            Priv::Inherit => "inherit",
            Priv::On => "yes",
            Priv::Off => "no",
        }
    }
}

/// The privileges this window offers, by §7.5 name and bit.
///
/// **Only the mapped ones.** §7.5 has thirty-eight of the editor's fifty bits
/// identified and twelve unmapped; offering a row for a bit nobody has placed
/// would be inviting somebody to grant a privilege this project cannot name.
pub const ROWS: [(&str, usize, u8); 24] = [
    ("Can Login", 0, 0x08),
    ("Can Download Files/Folders", 1, 0x20),
    ("Can Upload Files/Folders", 1, 0x10),
    ("Can Empty Trash", 1, 0x04),
    ("Can Create Aliases", 1, 0x01),
    ("Can Move Files/Folders", 2, 0x80),
    ("Can Rename Files/Folders", 2, 0x40),
    ("Can Delete Files/Folders", 2, 0x20),
    ("Can Join Chat", 3, 0x02),
    ("Can Send Chat", 3, 0x01),
    ("Can Send Messages", 4, 0x80),
    ("Can Create Private Chat", 4, 0x20),
    ("Can Set Chat Topic", 4, 0x10),
    ("Can Create/Modify Chats", 4, 0x04),
    ("Can Get User Info", 5, 0x80),
    ("Can Disconnect Users", 5, 0x40),
    ("Cannot Be Disconnected", 5, 0x20),
    ("Can View Accounts", 6, 0x20),
    ("Can Create Accounts", 6, 0x10),
    ("Can Modify Accounts", 6, 0x08),
    ("Can Change Own Password", 6, 0x04),
    ("Can Modify Server Settings", 7, 0x04),
    ("Can View News", 8, 0x02),
    ("Can Post News", 8, 0x01),
];

#[derive(Clone, Debug)]
struct Editing {
    server: ServerId,
    rows: Vec<AccountRow>,
    classes: Vec<AccountClass>,
    /// The record a 510 answered, and the login it was loaded under — which is
    /// what a 511 identifies it by, never the Login box.
    loaded: Option<(AccountRecord, String)>,
}

thread_local! {
    static EDITING: RefCell<Option<Editing>> = const { RefCell::new(None) };
}

pub fn server() -> Option<ServerId> {
    EDITING.with(|e| e.borrow().as_ref().map(|e| e.server))
}

pub fn forget() {
    EDITING.with(|e| *e.borrow_mut() = None);
}

pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

pub fn open(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    EDITING.with(|e| {
        *e.borrow_mut() = Some(Editing {
            server,
            rows: Vec::new(),
            classes: Vec::new(),
            loaded: None,
        })
    });

    let mut win = Window::new(WIN, Rect::new(150, 80, W, H), "Kadex Accounts");
    win.min_w = 600;
    win.min_h = 400;
    {
        let c: &mut Panel = win.content_mut();
        let mut lid = A_LABEL;
        let mut label = |c: &mut Panel, at: Point, t: &str, w: i32| {
            let l = Label::new(lid, at, t)
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(w);
            lid += 1;
            c.base_mut().add(Box::new(l));
        };

        label(c, Point::new(10, 8), "Accounts", 160);
        let mut list = ListView::new(
            A_LIST,
            Rect::new(8, 24, 250, H - 24 - 60),
            vec![
                Column::new("Login", 92),
                Column::new("Real name", 100),
                Column::new("Class", 46),
            ],
            &th,
        );
        list.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(list));

        for (i, (t, id)) in [("Login", A_LOGIN), ("Real name", A_REAL), ("Comments", A_COMMENTS)]
            .into_iter()
            .enumerate()
        {
            let y = 24 + i as i32 * 28;
            label(c, Point::new(268, y + 4), t, 76);
            c.base_mut().add(Box::new(TextField::new(
                id,
                Point::new(350, y),
                W - 360,
                &th,
            )));
        }
        label(c, Point::new(268, 112), "Class", 76);
        c.base_mut().add(Box::new(TextField::new(
            A_CLASS,
            Point::new(350, 108),
            60,
            &th,
        )));

        label(
            c,
            Point::new(268, 140),
            "Privileges — double-click a row to cycle inherit / yes / no",
            W - 278,
        );
        let mut privs = ListView::new(
            A_PRIVS,
            Rect::new(266, 156, W - 274, H - 156 - 60),
            vec![
                Column::new("Privilege", 250),
                Column::new("Set to", 80),
                Column::new("Effective", 90),
            ],
            &th,
        );
        privs.set_rows(vec![], vec![]);
        c.base_mut().add(Box::new(privs));

        c.base_mut().add(Box::new(
            Label::new(A_STATUS, Point::new(10, H - 54), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(W - 20),
        ));
        for (i, (id, t)) in [
            (A_REFRESH, "Refresh"),
            (A_NEW, "New"),
            (A_SAVE, "Save"),
            (A_DELETE, "Delete"),
        ]
        .into_iter()
        .enumerate()
        {
            c.base_mut().add(Box::new(Button::new(
                id,
                Point::new(8 + i as i32 * 96, H - 36),
                90,
                t,
                &th,
            )));
        }
        c.base_mut().add(Box::new(
            Button::new(A_CLOSE, Point::new(W - 100, H - 36), 90, "Close", &th).default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(A_LIST));
    id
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

/// A 513 landed.
pub fn set_accounts(ui: &mut Ui, rows: Vec<AccountRow>) {
    let cells: Vec<Vec<Cell>> = rows
        .iter()
        .map(|r| {
            vec![
                Cell::Text(gtext::clip(&r.login, gtext::CLIP_CELL)),
                Cell::Text(gtext::clip(&r.realname, gtext::CLIP_CELL)),
                Cell::Text(r.class_id.to_string()),
            ]
        })
        .collect();
    let n = cells.len();
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.rows = rows;
        }
    });
    put(ui, A_LIST, cells);
    set_status(ui, &format!("{n} account{}", if n == 1 { "" } else { "s" }));
}

/// A 506 landed.
pub fn set_classes(ui: &mut Ui, classes: Vec<AccountClass>) {
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.classes = classes;
        }
    });
    show_privs(ui);
}

/// A 510 landed.
pub fn set_record(ui: &mut Ui, rec: AccountRecord) {
    let under = rec.login.clone();
    let (login, real, comments, class) = (
        rec.login.clone(),
        rec.realname.clone(),
        rec.comments.clone(),
        rec.class_id,
    );
    let has_password = rec.master != [0u8; 32];
    let last = rec.last_login;
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.loaded = Some((rec, under.clone()));
        }
    });
    field_set(ui, A_LOGIN, &gtext::clip(&login, gtext::CLIP_CELL));
    field_set(ui, A_REAL, &gtext::clip(&real, gtext::CLIP_CELL));
    field_set(ui, A_COMMENTS, &gtext::clip(&comments, gtext::CLIP_CELL));
    field_set(ui, A_CLASS, &class.to_string());
    show_privs(ui);
    set_status(
        ui,
        &format!(
            "510 for {under:?} — {}, last login {}",
            if has_password {
                "has a password"
            } else {
                "no password"
            },
            if last == 0 {
                "never".to_string()
            } else {
                fmt_time(kdx_net::messages::kdx_to_unix_ms(last))
            }
        ),
    );
}

/// Redraw the privilege grid: what the record says, and what it comes to.
fn show_privs(ui: &mut Ui) {
    let cells = EDITING.with(|e| {
        let e = e.borrow();
        let e = e.as_ref()?;
        let (rec, _) = e.loaded.as_ref()?;
        // The class the account is in, for the Effective column. Without it
        // "inherit" is a word with no consequence on screen.
        let class = e.classes.get(rec.class_id as usize);
        Some(
            ROWS.iter()
                .map(|(name, byte, bit)| {
                    let state = Priv::read(&rec.perms, &rec.mask, *byte, *bit);
                    let effective = match state {
                        Priv::On => "yes",
                        Priv::Off => "no",
                        Priv::Inherit => match class {
                            Some(c) => {
                                if c.perms.get(*byte).is_some_and(|b| b & bit != 0) {
                                    "yes (class)"
                                } else {
                                    "no (class)"
                                }
                            }
                            None => "? (no 506)",
                        },
                    };
                    vec![
                        Cell::Text((*name).to_string()),
                        Cell::Text(state.word().to_string()),
                        Cell::Text(effective.to_string()),
                    ]
                })
                .collect::<Vec<_>>(),
        )
    })
    .unwrap_or_default();
    put(ui, A_PRIVS, cells);
}

fn put(ui: &mut Ui, id: WidgetId, cells: Vec<Vec<Cell>>) {
    let n = cells.len();
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), id) {
        lv.set_rows(cells, vec![RowStyle::default(); n]);
    }
    ui.windows_mut().mark_dirty();
}

fn field_set(ui: &mut Ui, id: WidgetId, v: &str) {
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return;
    };
    if let Some(f) = widget_mut::<TextField>(w.content_mut(), id) {
        f.set_value(v);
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// 512, and the 505 beside it.
    Refresh { server: ServerId },
    /// 509 for one account.
    Load { server: ServerId, login: String },
    /// 511 when an account is loaded, 507 when the form is a new one.
    Save {
        server: ServerId,
        rec: Box<AccountRecord>,
        /// Empty for a create.
        identifies: String,
    },
    /// 508.
    Delete { server: ServerId, login: String },
    Close,
}

impl Action {
    pub fn server(&self) -> Option<ServerId> {
        match self {
            Action::Refresh { server }
            | Action::Load { server, .. }
            | Action::Save { server, .. }
            | Action::Delete { server, .. } => Some(*server),
            _ => None,
        }
    }

    pub fn request(&self) -> Option<(u32, Vec<u8>)> {
        match self {
            Action::Refresh { .. } => Some((wire::op::GET_LIST, Vec::new())),
            // 508 and 509 take the **raw login** — no length prefix; the
            // frame's own length delimits it.
            Action::Load { login, .. } => {
                Some((wire::op::GET, wire::build_login_only(login)))
            }
            Action::Delete { login, .. } => {
                Some((wire::op::DELETE, wire::build_login_only(login)))
            }
            Action::Save { rec, identifies, .. } => Some(if identifies.is_empty() {
                (wire::op::CREATE, wire::build_account(rec))
            } else {
                (wire::op::SET, wire::build_account(rec))
            }),
            _ => None,
        }
    }
}

pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    let Some(server) = server() else {
        return Action::None;
    };
    match (&e.kind, e.id) {
        (EventKind::Clicked, A_CLOSE) => Action::Close,
        (EventKind::Clicked, A_REFRESH) => Action::Refresh { server },
        (EventKind::Clicked, A_NEW) => {
            clear(ui);
            Action::None
        }
        (EventKind::Clicked, A_SAVE) => save(ui, server),
        (EventKind::Clicked, A_DELETE) => match loaded_login() {
            Some(login) => Action::Delete { server, login },
            None => {
                set_status(ui, "load an account first — Delete takes the one on screen");
                Action::None
            }
        },
        (EventKind::Activated(row), A_LIST) => {
            let login = EDITING.with(|e| {
                e.borrow()
                    .as_ref()
                    .and_then(|e| e.rows.get(*row))
                    .map(|r| r.login.clone())
            });
            match login {
                Some(login) => {
                    set_status(ui, &format!("fetching {login:?}…"));
                    Action::Load { server, login }
                }
                None => Action::None,
            }
        }
        // Cycle one privilege through its three states.
        (EventKind::Activated(row), A_PRIVS) => {
            EDITING.with(|e| {
                if let Some(e) = e.borrow_mut().as_mut() {
                    if let (Some((rec, _)), Some((_, byte, bit))) =
                        (e.loaded.as_mut(), ROWS.get(*row))
                    {
                        let now = Priv::read(&rec.perms, &rec.mask, *byte, *bit);
                        now.next().write(&mut rec.perms, &mut rec.mask, *byte, *bit);
                    }
                }
            });
            show_privs(ui);
            Action::None
        }
        _ => Action::None,
    }
}

fn loaded_login() -> Option<String> {
    EDITING.with(|e| {
        e.borrow()
            .as_ref()
            .and_then(|e| e.loaded.as_ref())
            .map(|(_, under)| under.clone())
    })
}

fn clear(ui: &mut Ui) {
    EDITING.with(|e| {
        if let Some(e) = e.borrow_mut().as_mut() {
            e.loaded = Some((AccountRecord::default(), String::new()));
        }
    });
    for id in [A_LOGIN, A_REAL, A_COMMENTS] {
        field_set(ui, id, "");
    }
    field_set(ui, A_CLASS, "1");
    show_privs(ui);
    set_status(ui, "a new account — Save creates it (507)");
}

fn save(ui: &mut Ui, server: ServerId) -> Action {
    let login = field(ui, A_LOGIN);
    if login.is_empty() {
        set_status(ui, "an account needs a login");
        return Action::None;
    }
    let realname = field(ui, A_REAL);
    let comments = field(ui, A_COMMENTS);
    let class_id: u8 = field(ui, A_CLASS).parse().unwrap_or(1);
    let built = EDITING.with(|e| {
        let mut e = e.borrow_mut();
        let e = e.as_mut()?;
        let (rec, under) = e.loaded.as_mut()?;
        rec.login = login.clone();
        rec.realname = realname.clone();
        rec.comments = comments.clone();
        rec.class_id = class_id;
        // §7.5: string 4 identifies the account on a 511, and the vendor's own
        // client sends it EMPTY on a 507.
        rec.identifies = under.clone();
        Some((rec.clone(), under.clone()))
    });
    let Some((rec, identifies)) = built else {
        set_status(ui, "load an account or press New first");
        return Action::None;
    };
    Action::Save {
        server,
        rec: Box::new(rec),
        identifies,
    }
}
