//! The Accounts editor, through the **real input path**.
//!
//! # The two things this asks
//!
//! **A privilege has three states.** §7.5's two bitmaps make `inherit` a real
//! answer, and a grid of plain check boxes could only say on-or-off — which is
//! what turns every account a real client creates into one whose unticked
//! privileges are revoked outright instead of inherited, and how a Guest-class
//! account loses chat.
//!
//! **A 511 identifies the account by string 4.** The record's own login is the
//! NEW one, so one 511 both edits and renames, and a form that sent the Login
//! box as the identifier would look for a login that does not exist yet.

use std::path::Path;
use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

fn home(name: &str) {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d));
}

fn ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

fn client(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    home(name);
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let (link, rx) = session::fake_link(1);
    let mut st = ServerState::new(1, "kdxd.local", 4000);
    st.name = "Test Board".to_string();
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Opened {
                host: "kdxd.local".to_string(),
                port: 4000,
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let _ = sent(&rx);
    (ui, c, rx)
}

fn sent(rx: &Receiver<NetCmd>) -> Vec<(u32, Vec<u8>)> {
    let mut out = Vec::new();
    while let Ok(cmd) = rx.try_recv() {
        if let NetCmd::Raw { msgtype, payload } = cmd {
            out.push((msgtype, payload));
        }
    }
    out
}


const ACCT: WidgetId = ids::ACCOUNTS_WIN;
const A_LIST: WidgetId = ACCT + 0x01;
const A_LOGIN: WidgetId = ACCT + 0x02;
const A_REAL: WidgetId = ACCT + 0x03;
const A_CLASS: WidgetId = ACCT + 0x05;
const A_NEW: WidgetId = ACCT + 0x08;
const A_SAVE: WidgetId = ACCT + 0x09;
const A_DELETE: WidgetId = ACCT + 0x0a;
const A_PRIVS: WidgetId = ACCT + 0x0c;

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click_in(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = rect_of(ui, win, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn double_row(c: &mut Client, ui: &mut Ui, list: WidgetId, row: usize) {
    let r = rect_of(ui, ACCT, list);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    for _ in 0..2 {
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(ACCT, p, &mut ev);
        ui.mouse_down(ACCT, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(ACCT, p, MouseButton::Primary, &mut ev);
        c.on_frame(ui, &ev);
    }
}

fn deliver(c: &mut Client, ui: &mut Ui, msgtype: u32, payload: Vec<u8>) {
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::Frame { msgtype, payload },
        })
        .unwrap();
    c.on_frame(ui, &[]);
}

fn set_field(ui: &mut Ui, id: WidgetId, text: &str) {
    let w = ui.windows_mut().window_mut(ACCT).expect("window");
    widget_mut::<TextField>(w.content_mut(), id)
        .expect("a field")
        .set_value(text);
}

/// The privilege grid, as `(name, set to, effective)`.
fn privs(ui: &Ui) -> Vec<(String, String, String)> {
    let w = ui.windows().window(ACCT).expect("window");
    find(&w.content, A_PRIVS)
        .expect("the grid")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView")
        .rows()
        .iter()
        .map(|r| {
            (
                r[0].as_str().to_string(),
                r[1].as_str().to_string(),
                r[2].as_str().to_string(),
            )
        })
        .collect()
}

fn row_of(ui: &Ui, name: &str) -> usize {
    privs(ui)
        .iter()
        .position(|(n, _, _)| n == name)
        .unwrap_or_else(|| panic!("no {name:?} row"))
}

/// An account whose two bitmaps are all zero — everything inherited — and a
/// class list where the class grants some things and not others.
fn editor(name: &str) -> (Ui, Client, Receiver<NetCmd>) {
    let (mut ui, mut c, rx) = client(name);
    let mut ev: Vec<Event> = Vec::new();
    kdx_gui::accounts::open(&mut ui, 1, &mut ev);
    c.on_frame(&mut ui, &ev);
    let _ = sent(&rx);

    let mut user = kdx_net::account::AccountClass {
        id: 1,
        name: "User".to_string(),
        ..Default::default()
    };
    // Can Login (byte 0 0x08) and Can Join Chat (byte 3 0x02) on; the rest off.
    user.perms[0] = 0x08;
    user.perms[3] = 0x02;
    deliver(
        &mut c,
        &mut ui,
        506,
        kdx_net::account::build_class_list(&[
            kdx_net::account::AccountClass {
                id: 0,
                name: "Administrator".to_string(),
                ..Default::default()
            },
            user,
        ]),
    );
    deliver(
        &mut c,
        &mut ui,
        513,
        kdx_net::account::build_account_list(&[kdx_net::account::AccountRow {
            login: "bob".to_string(),
            realname: "Bob Bar".to_string(),
            class_id: 1,
            ..Default::default()
        }]),
    );
    deliver(
        &mut c,
        &mut ui,
        510,
        kdx_net::account::build_account(&kdx_net::account::AccountRecord {
            login: "bob".to_string(),
            realname: "Bob Bar".to_string(),
            class_id: 1,
            ..Default::default()
        }),
    );
    (ui, c, rx)
}

// =============================================================================

/// **A privilege has three states, and the third one resolves against the
/// class.**
#[test]
fn a_privilege_shows_inherit_and_what_it_comes_to() {
    let (mut ui, mut c, _rx) = editor("acct_three");

    // Everything is inherited, and what that COMES TO differs per row —
    // which is the whole reason the Effective column exists.
    let login = row_of(&ui, "Can Login");
    assert_eq!(privs(&ui)[login].1, "inherit");
    assert_eq!(
        privs(&ui)[login].2, "yes (class)",
        "the User class grants Can Login"
    );
    let del = row_of(&ui, "Can Delete Files/Folders");
    assert_eq!(privs(&ui)[del].1, "inherit");
    assert_eq!(privs(&ui)[del].2, "no (class)");

    // Cycling goes inherit -> yes -> no -> inherit, and the effective column
    // stops deferring to the class once it is overridden.
    double_row(&mut c, &mut ui, A_PRIVS, del);
    assert_eq!(privs(&ui)[del], ("Can Delete Files/Folders".into(), "yes".into(), "yes".into()));
    double_row(&mut c, &mut ui, A_PRIVS, del);
    assert_eq!(privs(&ui)[del].1, "no");
    assert_eq!(privs(&ui)[del].2, "no");
    double_row(&mut c, &mut ui, A_PRIVS, del);
    assert_eq!(privs(&ui)[del].1, "inherit");
}

/// **The two bitmaps reach the wire as two**, which is the defect this design
/// exists to prevent.
#[test]
fn a_saved_record_carries_both_bitmaps() {
    let (mut ui, mut c, rx) = editor("acct_bitmaps");
    let del = row_of(&ui, "Can Delete Files/Folders");
    let up = row_of(&ui, "Can Upload Files/Folders");
    double_row(&mut c, &mut ui, A_PRIVS, del); // -> yes
    double_row(&mut c, &mut ui, A_PRIVS, up);
    double_row(&mut c, &mut ui, A_PRIVS, up); // -> no
    let _ = sent(&rx);
    click_in(&mut c, &mut ui, ACCT, A_SAVE);

    let out = sent(&rx);
    let (t, body) = &out[0];
    assert_eq!(*t, 511, "a loaded account is a 511");
    let rec = kdx_net::account::parse_account(body).expect("parses");

    // delete_items: byte 2 0x20. Set in BOTH -> an explicit yes.
    assert_eq!(rec.mask[2] & 0x20, 0x20, "the override mask says 'I decide'");
    assert_eq!(rec.perms[2] & 0x20, 0x20, "and the value says yes");
    // upload: byte 1 0x10. Set in the MASK and clear in the values -> an
    // explicit no, which is not the same as inherit.
    assert_eq!(rec.mask[1] & 0x10, 0x10);
    assert_eq!(rec.perms[1] & 0x10, 0x00, "an explicit NO");
    // Can Login was left alone: clear in the mask, i.e. inherited. A design
    // that collapsed the two bitmaps would have written a 0 here and revoked
    // it outright.
    assert_eq!(rec.mask[0] & 0x08, 0x00, "untouched means INHERIT, not revoked");
}

/// **A rename identifies the account by the login it was loaded under.**
#[test]
fn a_rename_sends_the_old_login_as_the_identifier() {
    let (mut ui, mut c, rx) = editor("acct_rename");
    let _ = sent(&rx);
    set_field(&mut ui, A_LOGIN, "robert");
    set_field(&mut ui, A_REAL, "Robert Bar");
    click_in(&mut c, &mut ui, ACCT, A_SAVE);
    let out = sent(&rx);
    let rec = kdx_net::account::parse_account(&out[0].1).expect("parses");
    assert_eq!(out[0].0, 511);
    assert_eq!(rec.login, "robert", "the record carries the NEW login");
    assert_eq!(
        rec.identifies, "bob",
        "and string 4 is the OLD one — sending the Login box here would look \
         for an account that does not exist yet"
    );
}

/// New then Save is a 507, with no identifier.
#[test]
fn new_then_save_sends_a_507() {
    let (mut ui, mut c, rx) = editor("acct_new");
    click_in(&mut c, &mut ui, ACCT, A_NEW);
    let _ = sent(&rx);
    set_field(&mut ui, A_LOGIN, "fresh");
    set_field(&mut ui, A_CLASS, "2");
    click_in(&mut c, &mut ui, ACCT, A_SAVE);
    let out = sent(&rx);
    assert_eq!(out[0].0, 507);
    let rec = kdx_net::account::parse_account(&out[0].1).expect("parses");
    assert_eq!(rec.login, "fresh");
    assert_eq!(rec.class_id, 2);
    assert!(rec.identifies.is_empty(), "a create identifies nothing");
}

/// Delete takes the loaded login as a **raw** payload, and a 515 is the whole
/// answer.
#[test]
fn delete_sends_a_508_and_a_515_is_the_acknowledgement() {
    let (mut ui, mut c, rx) = editor("acct_delete");
    let _ = sent(&rx);
    click_in(&mut c, &mut ui, ACCT, A_DELETE);
    let out = sent(&rx);
    assert_eq!(out[0].0, 508);
    assert_eq!(out[0].1, b"bob", "the raw login, no length prefix");

    // §7.5: a successful 508 is answered by a pushed 515 and NO type-1 — so a
    // client waiting for an ack would wait for ever.
    let _ = sent(&rx);
    deliver(&mut c, &mut ui, 515, b"bob".to_vec());
    let out = sent(&rx);
    assert_eq!(out.len(), 1, "the 515 sent no 512: {out:?}");
    assert_eq!(out[0].0, 512, "it re-lists");
}

/// Opening asks for both halves.
#[test]
fn opening_asks_for_the_accounts_and_the_classes() {
    // **Through the server menu**, because opening the window is the module's
    // job and asking is the shell's — calling `accounts::open` directly sends
    // nothing, which is correct and is not what this test is about.
    let (mut ui, mut c, rx) = client("acct_open");
    click_in(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::SB_SERVER);
    let rows = [kdx_gui::menu::ServerRow {
        label: "Test Board (kdxd.local:4000)",
        name: "Test Board",
        users: 0,
        up: true,
    }];
    let items = kdx_gui::menu::server_menu(&kdx_gui::menu::Facts {
        servers: &rows,
        active: Some(0),
        scale: 1.0,
        has_greeting: false,
        avail_h: ui.windows().screen().1,
        row_h: ui.theme().row_h,
    });
    let y = {
        const PAD: i32 = 4;
        const SEP_H: i32 = 5;
        let row_h = ui.theme().row_h;
        let mut y = PAD;
        let mut found = None;
        for it in &items {
            let step = if it.is_separator() { SEP_H } else { row_h };
            if !it.is_separator() && it.label == "Accounts…" && found.is_none() {
                found = Some(y + step / 2);
            }
            y += step;
        }
        found.expect("Accounts… is on the server menu")
    };
    ui.measure_popup();
    let mut ev: Vec<Event> = Vec::new();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert!(ui.windows().window(ACCT).is_some(), "Accounts… opened nothing");
    let ops: Vec<u32> = sent(&rx).iter().map(|(t, _)| *t).collect();
    assert!(ops.contains(&512), "no 512: {ops:?}");
    assert!(
        ops.contains(&505),
        "no 505 — 'inherit' would have nothing to resolve against: {ops:?}"
    );
    // And double-clicking an account asks for it by raw login.
    deliver(
        &mut c,
        &mut ui,
        513,
        kdx_net::account::build_account_list(&[kdx_net::account::AccountRow {
            login: "carol".to_string(),
            ..Default::default()
        }]),
    );
    let _ = sent(&rx);
    double_row(&mut c, &mut ui, A_LIST, 0);
    let out = sent(&rx);
    assert_eq!(out[0].0, 509);
    assert_eq!(out[0].1, b"carol");
}
