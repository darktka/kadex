//! §7.10's two administrative commands and §7.3's one — 150, 154 and 421.
//!
//! Ported from `impl/kdx_gui.py`'s `kick_window`, `broadcast_window` and its
//! Empty Trash item. Three small forms rather than one, because they act on
//! three different things: a person, everybody, and the server's disk.
//!
//! # What a kick can do, and why the form says so
//!
//! §7.10 measured that the `u32be` at `+0x08` of a 150 is a **ban duration in
//! seconds** and not a flag, and that the ban is **by address**. Both facts
//! belong on the screen rather than only in a comment: a second account on the
//! same machine goes with the first, and a real server exempts loopback
//! outright — so an operator testing a ban over `127.0.0.1` sees nothing happen
//! and concludes the feature is broken.
//!
//! # A broadcast is not a chat line
//!
//! 154 goes to **every session**, including the ones in rooms this client is
//! not in, and there is no taking it back. That is why it is its own window
//! with its own button rather than a mode of the chat box.

use std::cell::RefCell;

use kdx_ui::app::Ui;
use kdx_ui::widgets::{widget_mut, Button, CheckBox, Event, EventKind, Label, Panel, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::ServerId;
use crate::text as gtext;

const KICK: WidgetId = ids::KICK_WIN;
const K_WHO: WidgetId = KICK + 0x01;
const K_MSG: WidgetId = KICK + 0x02;
const K_BAN: WidgetId = KICK + 0x03;
const K_QUIET: WidgetId = KICK + 0x04;
const K_OK: WidgetId = KICK + 0x05;
const K_CANCEL: WidgetId = KICK + 0x06;
const K_NOTE: WidgetId = KICK + 0x07;
const K_LABEL: WidgetId = KICK + 0x10;

const CAST: WidgetId = ids::BROADCAST_WIN;
const B_TEXT: WidgetId = CAST + 0x01;
const B_OK: WidgetId = CAST + 0x02;
const B_CANCEL: WidgetId = CAST + 0x03;
const B_NOTE: WidgetId = CAST + 0x04;

const TRASH: WidgetId = ids::EMPTY_TRASH_WIN;
const T_ASK: WidgetId = TRASH + 0x01;
const T_NOTE: WidgetId = TRASH + 0x02;
const T_OK: WidgetId = TRASH + 0x03;
const T_CANCEL: WidgetId = TRASH + 0x04;

const PW: WidgetId = ids::PASSWORD_WIN;
const P_NEW: WidgetId = PW + 0x01;
const P_AGAIN: WidgetId = PW + 0x02;
const P_OK: WidgetId = PW + 0x03;
const P_CANCEL: WidgetId = PW + 0x04;
const P_MSG: WidgetId = PW + 0x05;
const P_LABEL: WidgetId = PW + 0x10;

const W: i32 = 400;
const BUTTON_W: i32 = 90;

pub fn owns(id: WidgetId) -> bool {
    let base = id & !0xFFFF;
    base == KICK || base == CAST || base == TRASH || base == PW
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct KickTarget {
    server: ServerId,
    user_id: u32,
    name: String,
}

thread_local! {
    static KICKING: RefCell<Option<KickTarget>> = const { RefCell::new(None) };
    static CASTING: RefCell<Option<ServerId>> = const { RefCell::new(None) };
    static EMPTYING: RefCell<Option<ServerId>> = const { RefCell::new(None) };
    static REPASSING: RefCell<Option<ServerId>> = const { RefCell::new(None) };
}

pub fn forget() {
    KICKING.with(|t| *t.borrow_mut() = None);
    CASTING.with(|t| *t.borrow_mut() = None);
    EMPTYING.with(|t| *t.borrow_mut() = None);
    REPASSING.with(|t| *t.borrow_mut() = None);
}

/// 550 Change Own Password.
///
/// # The plaintext never leaves this process
///
/// §7.5's 550 carries a **32-byte master key**, not a password: §4.4 derives it
/// here, which is why a running server never sees one at all. The box types a
/// password and sends a key, and the difference is the whole security story of
/// this protocol — a server that is compromised cannot hand anybody a password
/// because it has never held one.
///
/// Typed twice, because there is no way to check it afterwards: a 551 says the
/// server took it, and the next login is when a typo shows up.
pub fn open_password(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    REPASSING.with(|t| *t.borrow_mut() = Some(server));
    const H: i32 = 180;
    let mut win = form(ui, PW, "KDX Change Password", H, ev);
    {
        let c: &mut Panel = win.content_mut();
        for (i, (t, id)) in [("New password", P_NEW), ("Again", P_AGAIN)]
            .into_iter()
            .enumerate()
        {
            let y = 18 + i as i32 * 30;
            c.base_mut().add(Box::new(
                Label::new(P_LABEL + i as WidgetId, Point::new(16, y + 4), t)
                    .color(th.text_dim)
                    .font(th.font_small)
                    .max_w(110),
            ));
            c.base_mut().add(Box::new(
                TextField::new(id, Point::new(132, y), W - 148, &th)
                    .secret(true)
                    .submit_on_enter(true),
            ));
        }
        c.base_mut().add(Box::new(
            Label::new(
                P_MSG,
                Point::new(16, 86),
                "The password itself never leaves this program: what goes on the \
                 wire is a key derived from it (§4.4).",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 32),
        ));
        c.base_mut().add(Box::new(
            Button::new(
                P_OK,
                Point::new(W - 2 * BUTTON_W - 22, H - 44),
                BUTTON_W,
                "Change",
                &th,
            )
            .default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            P_CANCEL,
            Point::new(W - BUTTON_W - 16, H - 44),
            BUTTON_W,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(P_NEW));
    id
}

/// Put a line on the password box.
pub fn set_password_message(ui: &mut Ui, line: &str) {
    let clipped = gtext::clip(line, gtext::CLIP_PROSE);
    let Some(w) = ui.windows_mut().window_mut(PW) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), P_MSG) {
        l.set_text(clipped);
    }
    ui.windows_mut().mark_dirty();
}

fn form(ui: &mut Ui, id: WidgetId, title: &str, h: i32, ev: &mut Vec<Event>) -> Window {
    ui.windows_mut().close_window(id, ev);
    let mut win = Window::new(id, Rect::new(300, 190, W, h), title);
    win.resizable = false;
    win.maximizable = false;
    win
}

/// Kick, and optionally ban, one person.
pub fn open_kick(
    ui: &mut Ui,
    server: ServerId,
    user_id: u32,
    name: &str,
    ev: &mut Vec<Event>,
) -> WidgetId {
    let th = ui.theme().clone();
    let shown = gtext::clip(name, gtext::CLIP_CELL);
    KICKING.with(|t| {
        *t.borrow_mut() = Some(KickTarget {
            server,
            user_id,
            name: shown.clone(),
        })
    });
    const H: i32 = 232;
    let mut win = form(ui, KICK, "KDX Disconnect User", H, ev);
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(K_WHO, Point::new(16, 14), format!("Disconnect {shown:?}?"))
                .color(th.text)
                .font(th.font)
                .max_w(W - 32),
        ));
        c.base_mut().add(Box::new(
            Label::new(K_LABEL, Point::new(16, 46), "Message")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(70),
        ));
        c.base_mut().add(Box::new(
            TextField::new(K_MSG, Point::new(90, 42), W - 106, &th).submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(
            Label::new(K_LABEL + 1, Point::new(16, 82), "Ban seconds")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(80),
        ));
        c.base_mut().add(Box::new(
            TextField::new(K_BAN, Point::new(110, 78), 80, &th)
                .text("0")
                .submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(
            CheckBox::new(
                K_QUIET,
                Point::new(206, 80),
                "cut off without saying why",
                &th,
            )
            .width(W - 220),
        ));
        // The two facts §7.10 measured that an operator will otherwise learn by
        // being confused: the ban is by ADDRESS, and loopback is exempt.
        c.base_mut().add(Box::new(
            Label::new(
                K_NOTE,
                Point::new(16, 114),
                "0 seconds disconnects only. A ban is by ADDRESS, so another \
                 account on the same machine goes with it — and a real server \
                 exempts 127.0.0.1, where a ban does nothing at all.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 32),
        ));
        c.base_mut().add(Box::new(Button::new(
            K_OK,
            Point::new(W - 2 * BUTTON_W - 22, H - 44),
            BUTTON_W,
            "Disconnect",
            &th,
        )));
        c.base_mut().add(Box::new(
            Button::new(
                K_CANCEL,
                Point::new(W - BUTTON_W - 16, H - 44),
                BUTTON_W,
                "Cancel",
                &th,
            )
            // Cancel is the default, as it is on every other irreversible box
            // in this client.
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(K_MSG));
    id
}

/// One line to every session.
pub fn open_broadcast(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    CASTING.with(|t| *t.borrow_mut() = Some(server));
    const H: i32 = 150;
    let mut win = form(ui, CAST, "KDX Broadcast", H, ev);
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            TextField::new(B_TEXT, Point::new(16, 20), W - 32, &th).submit_on_enter(true),
        ));
        c.base_mut().add(Box::new(
            Label::new(
                B_NOTE,
                Point::new(16, 52),
                "Goes to every session on this server, including people in \
                 rooms you are not in. There is no taking it back.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 32),
        ));
        c.base_mut().add(Box::new(
            Button::new(
                B_OK,
                Point::new(W - 2 * BUTTON_W - 22, H - 44),
                BUTTON_W,
                "Send",
                &th,
            )
            .default(true),
        ));
        c.base_mut().add(Box::new(Button::new(
            B_CANCEL,
            Point::new(W - BUTTON_W - 16, H - 44),
            BUTTON_W,
            "Cancel",
            &th,
        )));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(B_TEXT));
    id
}

/// "Empty the trash?"
pub fn open_empty_trash(ui: &mut Ui, server: ServerId, ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    EMPTYING.with(|t| *t.borrow_mut() = Some(server));
    const H: i32 = 136;
    let mut win = form(ui, TRASH, "KDX Empty Trash", H, ev);
    {
        let c: &mut Panel = win.content_mut();
        c.base_mut().add(Box::new(
            Label::new(T_ASK, Point::new(16, 18), "Empty the server's trash?")
                .color(th.text)
                .font(th.font)
                .max_w(W - 32),
        ));
        c.base_mut().add(Box::new(
            Label::new(
                T_NOTE,
                Point::new(16, 44),
                "Everything Delete has moved aside is unlinked. This is the one \
                 file operation that cannot be undone.",
            )
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(W - 32),
        ));
        c.base_mut().add(Box::new(Button::new(
            T_OK,
            Point::new(W - 2 * BUTTON_W - 22, H - 44),
            BUTTON_W,
            "Empty",
            &th,
        )));
        c.base_mut().add(Box::new(
            Button::new(
                T_CANCEL,
                Point::new(W - BUTTON_W - 16, H - 44),
                BUTTON_W,
                "Cancel",
                &th,
            )
            .default(true),
        ));
    }
    let id = ui.windows_mut().add_window(win);
    ui.windows_mut().set_focus(Some(T_CANCEL));
    id
}

/// What the shell should do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    None,
    /// 150.
    Kick {
        server: ServerId,
        /// Boxed: the request carries a string.
        req: Box<kdx_net::messages::DisconnectUser>,
        /// For the status line, since the request carries only an id.
        name: String,
    },
    /// 154.
    Broadcast { server: ServerId, text: String },
    /// 421.
    EmptyTrash { server: ServerId },
    /// 550 Change Own Password — the **key**, never the password.
    ChangePassword {
        server: ServerId,
        /// Boxed and named for what it is, so nothing in a log or a `Debug`
        /// can mistake it for a password.
        master: Box<[u8; 32]>,
    },
    Close(WidgetId),
}

impl Action {
    pub fn server(&self) -> Option<ServerId> {
        match self {
            Action::Kick { server, .. }
            | Action::Broadcast { server, .. }
            | Action::EmptyTrash { server }
            | Action::ChangePassword { server, .. } => Some(*server),
            _ => None,
        }
    }

    pub fn request(&self) -> Option<(u32, Vec<u8>)> {
        match self {
            Action::Kick { req, .. } => {
                Some((150, kdx_net::messages::build_disconnect_user(req)))
            }
            Action::Broadcast { text, .. } => {
                Some((154, kdx_net::messages::build_broadcast_request(text)))
            }
            Action::EmptyTrash { .. } => Some((421, Vec::new())),
            Action::ChangePassword { master, .. } => Some((550, master.to_vec())),
            _ => None,
        }
    }
}

pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, K_OK) | (EventKind::Submitted, K_MSG) | (EventKind::Submitted, K_BAN) => {
            kick(ui)
        }
        (EventKind::Clicked, K_CANCEL) => Action::Close(KICK),
        (EventKind::Clicked, B_OK) | (EventKind::Submitted, B_TEXT) => broadcast(ui),
        (EventKind::Clicked, B_CANCEL) => Action::Close(CAST),
        (EventKind::Clicked, T_OK) => match EMPTYING.with(|t| *t.borrow()) {
            Some(server) => Action::EmptyTrash { server },
            None => Action::Close(TRASH),
        },
        (EventKind::Clicked, T_CANCEL) => Action::Close(TRASH),
        (EventKind::Clicked, P_OK) | (EventKind::Submitted, P_NEW) | (EventKind::Submitted, P_AGAIN) => {
            password(ui)
        }
        (EventKind::Clicked, P_CANCEL) => Action::Close(PW),
        _ => Action::None,
    }
}

fn field(ui: &mut Ui, win: WidgetId, id: WidgetId) -> String {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return String::new();
    };
    widget_mut::<TextField>(w.content_mut(), id)
        .map(|f| f.value().trim().to_string())
        .unwrap_or_default()
}

fn kick(ui: &mut Ui) -> Action {
    let Some(t) = KICKING.with(|t| t.borrow().clone()) else {
        return Action::Close(KICK);
    };
    let message = field(ui, KICK, K_MSG);
    // A ban field that is not a number is 0 — "disconnect only" — rather than a
    // refusal: 0 is the safe reading of "I did not mean to ban anybody".
    let ban_seconds: u32 = field(ui, KICK, K_BAN).parse().unwrap_or(0);
    let quiet = ui
        .windows_mut()
        .window_mut(KICK)
        .and_then(|w| widget_mut::<CheckBox>(w.content_mut(), K_QUIET).map(|b| b.is_checked()))
        .unwrap_or(false);
    Action::Kick {
        server: t.server,
        req: Box::new(kdx_net::messages::DisconnectUser {
            user_id: t.user_id,
            ban_seconds,
            quiet,
            message,
        }),
        name: t.name,
    }
}

fn password(ui: &mut Ui) -> Action {
    let Some(server) = REPASSING.with(|t| *t.borrow()) else {
        return Action::Close(PW);
    };
    let first = field(ui, PW, P_NEW);
    let again = field(ui, PW, P_AGAIN);
    if first != again {
        set_password_message(ui, "the two do not match");
        return Action::None;
    }
    // An empty password is legal — §4.4 derives a key from "" like any other
    // string — and it is worth saying out loud rather than refusing, because a
    // server whose account has one lets anybody in who knows the login.
    if first.is_empty() {
        set_password_message(
            ui,
            "an EMPTY password: anybody who knows this login can be you. Press              Change again to mean it.",
        );
        // The second press goes through: the message is a warning and not a
        // refusal, and this is the one place a form asks twice.
        REPASSING.with(|t| *t.borrow_mut() = Some(server));
        if !EMPTY_WARNED.with(|w| w.replace(true)) {
            return Action::None;
        }
    }
    EMPTY_WARNED.with(|w| w.set(false));
    Action::ChangePassword {
        server,
        master: Box::new(kdx_proto::master_key(first.as_bytes())),
    }
}

thread_local! {
    /// Whether the empty-password warning has been shown once.
    static EMPTY_WARNED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn broadcast(ui: &mut Ui) -> Action {
    let Some(server) = CASTING.with(|t| *t.borrow()) else {
        return Action::Close(CAST);
    };
    let text = field(ui, CAST, B_TEXT);
    if text.is_empty() {
        return Action::None;
    }
    Action::Broadcast { server, text }
}
