//! The private-message windows' artifacts, written to `captures/rust12/`.
//!
//! Headless: no window, no event loop, no display server, no network. It
//! furnishes a real [`Client`] through the same `Sender<Inbound>` a worker
//! writes into, opens the real windows with real clicks, and renders through
//! the same `RasterSurface` the client draws with — so what comes out is what a
//! person would see rather than a reconstruction of it.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_messages
//! ```
//!
//! **The hard case is photographed, not the happy one.** *Every overflow in
//! this project has been found by a person looking at a screen*, so:
//!
//! * `gui-messages` — the inbox with conversations on **two** servers, one of
//!   them unread and therefore at the top, and a last-message column with far
//!   more in it than 220 px will hold.
//! * `gui-pm` — a conversation with a **65,535-byte nickname**, which is the
//!   largest §6.1 permits. Every one of those bytes is a title bar, a cell and
//!   the prefix of every row, and `fit_text` measures a whole string before it
//!   bisects. If the clip in `pm::refresh` were not there this picture is where
//!   it would show.
//! * `gui-pm-narrow` — the same conversation dragged to `min_w` x `min_h`, with
//!   a four-line box in it, which is where the transcript, the box and the
//!   buttons all fail at once if they are going to.
//! * `gui-messages-lamp` — the sidebar with the lamp alerting, at the phase of
//!   the blink where it is lit. It is the only thing on screen that says a
//!   message arrived for a server whose windows are all shut.

use std::path::{Path, PathBuf};

use kdx_gui::session::{self, Inbound, LinkState, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::{self, ServerState};
use kdx_gui::{ids, pm, Args};
use kdx_net::messages::UserRecord;
use kdx_ui::app::Ui;
use kdx_ui::list::{ListView, TextArea};
use kdx_ui::widgets::{find, widget_mut, MouseButton};
use kdx_ui::{Event, Point, Widget};

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust12")
        .join(format!("{name}.png"))
}

fn main() {
    // `store::set_root` FIRST, always. Without it this writes conversation logs
    // into the person's real `~/.kdx` and — worse — *reads* it, so the pictures
    // would contain whatever history happened to be on the machine. That is not
    // hypothetical; it is what the first `gui-server` golden did.
    kdx_gui::store::set_root(Some(scratch()));
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());

    let mut ui = ui_at(1.0);
    let mut c = Client::new_headless(&mut ui, Args::default());
    // The connect box has done its job for this picture and is in the way.
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    // Two servers, so the inbox has to say WHICH — the reason it is global.
    furnish(&mut c, &mut ui, 1, "kdx.example.org", 10600, "The Sample Board");
    furnish(&mut c, &mut ui, 2, "192.0.2.9", 10600, "Second Board");

    let huge = "n".repeat(65_535);
    say(&c, 1, 41, "wren", "are you about this evening?");
    say(&c, 1, 41, "wren", "I have the **file** you asked for — it is in `Uploads [UL]`, and it is rather large, so give it a minute");
    say(&c, 2, 7, "sysop", "your account is set up; the password is the one you chose");
    say(&c, 2, 9, &huge, "hello from a name that is sixty-five thousand bytes long");
    c.on_frame(&mut ui, &[]);

    // --- the inbox, opened with a real click on the sidebar ----------------
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(3));
    assert!(pm::is_inbox_open(&ui), "the Messages button did not open it");
    ui.render_sheet(Some(&out("gui-messages")));

    // --- the conversation with the 65,535-byte nickname --------------------
    //
    // Opened the way a person opens it: a double-click on its row. It is the
    // row at the top, because it is the one with something unread in it.
    let row = rows_of(&ui)
        .iter()
        .position(|r| r.starts_with("nnn"))
        .expect("the huge-nickname row");
    double_click_row(&mut c, &mut ui, pm::WIN, pm::WIN + 0x01, row as i32);
    let win = ids::pm_win(2, 0);
    assert!(ui.windows().window(win).is_some(), "it did not open");
    ui.render_sheet(Some(&out("gui-pm")));

    // --- the same, dragged to the smallest size, with a four-line box ------
    {
        let text = "four lines of it, typed with alt-Return between each\nsecond line\nthird line\nand the fourth, which is where a message box stops growing";
        if let Some(w) = ui.windows_mut().window_mut(win) {
            if let Some(t) = widget_mut::<TextArea>(w.content_mut(), win + 0x02) {
                t.set_text(text);
            }
        }
        // `Grew` is reported from the paint that discovers the row count; here
        // the count is known, so the handler is called directly. It is the same
        // function the event runs through.
        pm::on_grew(&mut ui, 2, 0, 4);
        // Through `Window::resize`, which is what the window manager's own drag calls,
        // so `reflow` runs exactly as it would under the mouse; then
        // `relayout`, which is what the shell calls on the `WindowResized`.
        if let Some(w) = ui.windows_mut().window_mut(win) {
            w.resize(280, 170);
        }
        pm::relayout(&mut ui, win);
        ui.render_sheet(Some(&out("gui-pm-narrow")));
    }

    // --- the lamp, lit, with nothing else on screen to say so --------------
    //
    // A fresh client with no window of its own open at all: exactly the state
    // the Python dropped a message in. The clock is moved to 0.0, which is
    // phase 0 of the blink — the half where the lamp is red.
    let mut ui = ui_at(1.0);
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);
    let (link, rx) = session::fake_link(3);
    std::mem::forget(rx);
    let mut st = ServerState::new(3, "kdx.example.org", 10600);
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    push(&c, 3, NetEvent::Users(vec![user(41, "wren")]));
    say(&c, 3, 41, "wren", "nobody has this window open");
    c.on_frame(&mut ui, &[]);
    assert_eq!(c.unread_messages(), 1);
    ui.render_sheet(Some(&out("gui-messages-lamp")));

    for n in [
        "gui-messages",
        "gui-pm",
        "gui-pm-narrow",
        "gui-messages-lamp",
    ] {
        println!("wrote {}", out(n).display());
    }
}

/// A directory of this example's own to be `~/.kdx`. See the call site.
fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-messages-home");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::create_dir_all(&d);
    d
}

fn ui_at(scale: f32) -> Ui {
    // The LOGICAL screen, whatever the scale. `Ui::new` used to take a pixel
    // size, which is why this was multiplied; it takes the screen the windows
    // are placed on now, and a logical pixel is the same pixel at every scale.
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    // Pinned before anything is drawn, always: the lamp and the flashing title
    // bar are functions of `now`, and a picture of an animation taken at
    // whatever time it happened to be is not reproducible.
    ui.set_clock(Some(0.0));
    ui
}

fn user(id: u32, name: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        ..Default::default()
    }
}

fn push(c: &Client, id: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server: id, ev }).ok();
}

/// One server, connected and named, through the channel a worker writes into.
fn furnish(c: &mut Client, ui: &mut Ui, id: ServerId, host: &str, port: u16, name: &str) {
    let (link, rx) = session::fake_link(id);
    // Kept alive for the run: dropping the receiver makes the handle report
    // itself dead, which is not what is being photographed.
    std::mem::forget(rx);
    let mut st = ServerState::new(id, host, port);
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    push(
        c,
        id,
        NetEvent::Opened {
            host: host.to_string(),
            port,
        },
    );
    push(
        c,
        id,
        NetEvent::ServerInfo {
            name: name.to_string(),
            description: String::new(),
        },
    );
    c.on_frame(ui, &[]);
}

/// One 301, built with the §7.7 codec and parsed back, so what goes in is what
/// a server would have sent.
fn say(c: &Client, id: ServerId, from: u32, name: &str, text: &str) {
    push(c, id, NetEvent::UserChanged(user(from, name)));
    let payload = state::build_private_message(from, text);
    let (from, text) = state::parse_private_message(&payload).expect("a valid 301");
    push(c, id, NetEvent::Pm { from, text });
}

fn rows_of(ui: &Ui) -> Vec<String> {
    let w = ui.windows().window(pm::WIN).expect("the inbox");
    find(&w.content, pm::WIN + 0x01)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r[0].as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

fn centre(ui: &Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) -> Point {
    let w = ui.windows().window(win).expect("the window");
    let r = find(&w.content, widget).expect("the widget").base().rect;
    // The WINDOW's client coordinates: input arrives per window now, and the
    // content panel is `(0, 0, w, h)`, so there is no origin left to add.
    Point::new(r.x + r.w / 2, r.y + r.h / 2)
}

/// The middle of one ROW of a list — `ListView::row_at`'s own arithmetic, so a
/// click lands on the row rather than on a number somebody wrote down.
fn row_point(ui: &Ui, win: kdx_ui::WidgetId, list: kdx_ui::WidgetId, row: i32) -> Point {
    let w = ui.windows().window(win).expect("the window");
    let lv = find(&w.content, list)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView");
    let r = lv.base().rect;
    let headed = lv.columns().iter().any(|c| !c.title.is_empty());
    let rh = ui.theme().row_h;
    Point::new(
        r.x + 20,
        r.y + if headed { rh } else { 0 } + 1 + row * rh + rh / 2,
    )
}

fn click_at(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, at: Point) {
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, at, &mut ev);
    ui.mouse_down(win, at, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, at, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn click(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) {
    let at = centre(ui, win, widget);
    click_at(c, ui, win, at);
}

fn double_click_row(
    c: &mut Client,
    ui: &mut Ui,
    win: kdx_ui::WidgetId,
    list: kdx_ui::WidgetId,
    row: i32,
) {
    let at = row_point(ui, win, list, row);
    click_at(c, ui, win, at);
    click_at(c, ui, win, at);
}
