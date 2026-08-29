//! The server window's artifacts: four pictures, written to `captures/rust12/`.
//!
//! Headless on purpose — no window, no event loop, no display server, and no
//! network. It builds a `ServerState` by hand, opens the real
//! [`serverwin::open`] on a real `Ui`, and renders through the same
//! `RasterSurface` the client draws with, so what comes out is what a person
//! would see. Run with
//!
//! ```text
//! cargo run -p kdx-gui --example shot
//! ```
//!
//! Two of the app contract's four shots are not here yet, because the windows
//! they photograph belong to other files in this slice: `gui-connect` is E's
//! `connect::open` and `gui-menu` is A's Commands popup over this window. Each
//! is four lines below once those exist. What is here instead are the two
//! pictures this file's own decisions have to be judged on, and neither is a
//! variation of the happy case:
//!
//! * `gui-server-narrow` — the same server dragged down to the smallest size
//!   the window allows, which is where long nicknames, long lines and a
//!   too-narrow log all fail at once if they are going to. *Every overflow in
//!   this project has been found by a person looking at a screen.*
//! * `gui-server-typing` — a four-line entry, which is where this file departs
//!   from `kdx_gui.py::_make_chat_window`: the Python's box grows DOWN over
//!   whatever is beneath it, and ours grows up into the log so that the line
//!   being typed cannot end up under the bottom edge of the window.
//!
//! This example imports the crate as a library (`kdx_gui::…`), which every test
//! in app contract §6 also does. See the report: `Cargo.toml` needs a `[lib]`
//! target for that, and `Cargo.toml` is not this file's to change.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use kdx_gui::session::NetEvent;
use kdx_gui::session::{LinkState, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::{ChatRoom, ServerState};
use kdx_gui::text::Measurer;
use kdx_gui::{chattabs, ids, serverwin, Args};
use kdx_net::messages::{self, UserRecord, PUBLIC_CHAT};
use kdx_ui::app::Ui;
use kdx_ui::list::TextArea;
use kdx_ui::widgets::{widget_mut, MouseButton};
use kdx_ui::Theme;

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust12")
        .join(format!("{name}.png"))
}

fn main() {
    let th = Theme::default();

    // --- the ordinary case, at 1024x768 ------------------------------------
    let mut ui = ui_at(1.0);
    // Through the real seam: with no window open this is the design width,
    // which is exactly the case a line arriving for a closed window hits.
    let st = sample(&th, serverwin::log_width(&ui, 1));
    let win = open_server(&mut ui, &st);
    ui.render_sheet(Some(&out("gui-server")));

    // --- the same window, dragged to the smallest size it allows -----------
    //
    // Through `Window::resize`, which is what the window manager's own drag calls, so
    // `reflow` runs exactly as it would under the mouse; then `relayout`, which
    // is what the shell calls on the `WindowResized` that follows.
    {
        resize_server(&mut ui, win, 360, 240);
        ui.render_sheet(Some(&out("gui-server-narrow")));
    }

    // --- a four-line entry -------------------------------------------------
    let mut ui = ui_at(1.0);
    let win = open_server(&mut ui, &st);
    {
        let text = "four lines of it, typed with alt-Return between each\nsecond line\nthird line\nand the fourth, which is where a chat box stops growing";
        let _ = win;
        if let Some(w) = ui.windows_mut().window_mut(ids::CHAT_WIN) {
            if let Some(t) = widget_mut::<TextArea>(w.content_mut(), ids::chat_entry(st.id)) {
                t.set_text(text);
            }
        }
        // `Grew` is reported from the paint that discovers the new row count;
        // here the count is known, so the handler is called directly. It is the
        // same function the event runs through.
        serverwin::on_grew(&mut ui, st.id, 4);
        ui.render_sheet(Some(&out("gui-server-typing")));
    }

    // --- the whole client drawn twice as big -------------------------------
    //
    // The buffer is doubled and the scale is 2.0, so the screen still has
    // 1024x768 LOGICAL pixels and every layout number in `serverwin.rs` is
    // untouched. A picture that is merely bigger is the point: if a layout
    // changed, the scaling seam is wrong.
    let mut ui = ui_at(2.0);
    open_server(&mut ui, &st);
    ui.render_sheet(Some(&out("gui-scale2x")));

    // --- the two pictures of the whole CLIENT ------------------------------
    //
    // Added by the integrator: §8's table asks for `gui-connect` and `gui-menu`
    // and this file could not photograph them when it was written, because
    // `shell.rs` and `connect.rs` did not exist yet. They go through
    // `Client::new_headless` and a real click, so what is photographed is the
    // client and not a reconstruction of it.
    //
    // `store::set_root` first, always: without it this writes a settings file
    // and conversation logs into the person's real `~/.kdx`, and — worse — the
    // pictures would then contain whatever history happened to be on the
    // machine. That is not hypothetical; it is what the first `gui-server`
    // golden did.
    kdx_gui::store::set_root(Some(scratch()));

    let mut ui = ui_at(1.0);
    let mut client = Client::new_headless(&mut ui, Args::default());
    ui.render_sheet(Some(&out("gui-connect")));

    // Furnish it the way the network does, then open Commands with a click.
    let sample = sample(&th, serverwin::log_width(&ui, 1));
    furnish(&mut client, &mut ui, &sample);
    let btn = sidebar_button(&ui, 0);
    let mut ev = Vec::new();
    ui.mouse_move(ids::SIDEBAR_WIN, btn, &mut ev);
    ui.mouse_down(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
    ui.mouse_up(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
    client.on_frame(&mut ui, &ev);
    assert!(ui.windows().menu_open(), "the Commands menu did not open");
    ui.render_sheet(Some(&out("gui-menu")));

    println!("wrote {}", out("gui-connect").display());
    println!("wrote {}", out("gui-menu").display());
    println!("wrote {}", out("gui-server").display());
    println!("wrote {}", out("gui-server-narrow").display());
    println!("wrote {}", out("gui-server-typing").display());
    println!("wrote {}", out("gui-scale2x").display());
}

/// A directory of this example's own to be `~/.kdx`. See the call site.
fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-home");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::create_dir_all(&d);
    d
}

/// The middle of the `i`-th sidebar button, in the sidebar's client coordinates — so the
/// click below lands on the button rather than on a number somebody wrote down.
fn sidebar_button(ui: &Ui, i: usize) -> kdx_ui::Point {
    let w = ui.windows().window(ids::SIDEBAR_WIN).expect("the sidebar");
    let r = kdx_ui::widgets::find(&w.content, ids::sb_item(i))
        .expect("the button")
        .base()
        .rect;
    // The sidebar's CLIENT coordinates: input arrives per window now.
    kdx_ui::Point::new(r.x + r.w / 2, r.y + r.h / 2)
}

/// Push the sample server at a client through the same channel a worker uses.
fn furnish(c: &mut Client, ui: &mut Ui, st: &ServerState) {
    let (link, rx) = kdx_gui::session::fake_link(st.id);
    // Kept alive for the run: dropping the receiver would make the handle
    // report itself dead, which is not what is being photographed.
    std::mem::forget(rx);
    c.attach_for_test(st.clone(), link);
    let tx = c.sender();
    let send = |ev| {
        tx.send(kdx_gui::session::Inbound { server: st.id, ev })
            .ok();
    };
    send(NetEvent::Opened {
        host: st.host.clone(),
        port: st.port,
    });
    send(NetEvent::ServerInfo {
        name: st.name.clone(),
        description: st.description.clone(),
    });
    send(NetEvent::Users(st.users.clone()));
    c.on_frame(ui, &[]);
}

/// A screen of 1024x768 logical pixels at `scale`.
///
/// The clock is pinned before anything is drawn, always: the flashing title bar
/// is a function of `now`, and a picture of an animation taken at whatever time
/// it happened to be is not reproducible.
/// Open a server's public chat as the one tab of the Chat window and lay it
/// out — the shot equivalent of `Client::open_server_window`.
fn open_server(ui: &mut Ui, st: &ServerState) -> kdx_ui::WidgetId {
    let pid = ids::server_win(st.id);
    chattabs::ensure_window(ui);
    let panel = serverwin::build_panel(ui, st);
    chattabs::attach_panel(ui, panel);
    let tabs = vec![chattabs::Tab {
        panel_id: pid,
        label: st.name.clone(),
        unread: false,
    }];
    chattabs::select(ui, &tabs, 0);
    chattabs::relayout(ui, &tabs, 0);
    serverwin::refresh(ui, pid, st, serverwin::initial_change());
    pid
}

/// Resize the Chat window and re-lay its one tab out.
fn resize_server(ui: &mut Ui, pid: kdx_ui::WidgetId, w: i32, h: i32) {
    if let Some(cw) = ui.windows_mut().window_mut(ids::CHAT_WIN) {
        cw.resize(w, h);
    }
    let tabs = vec![chattabs::Tab {
        panel_id: pid,
        label: String::new(),
        unread: false,
    }];
    chattabs::relayout(ui, &tabs, 0);
}

fn ui_at(scale: f32) -> Ui {
    // The LOGICAL screen, whatever the scale. `Ui::new` used to take a pixel
    // size, which is why this was multiplied; it takes the screen the windows
    // are placed on now, and a logical pixel is the same pixel at every scale.
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    ui.set_clock(Some(0.0));
    ui
}

/// One server, mid-conversation.
///
/// Eight users with the colours they picked for themselves, one of them with a
/// name far wider than the column, one with no name at all; and a dozen chat
/// lines with the markdown a person actually types.
///
/// The rows are wrapped once, at scale 1.0, and drawn at both scales. That is
/// what the client does too: a scale change re-measures new lines and leaves
/// the ones already in the log alone.
fn sample(th: &Theme, width: i32) -> ServerState {
    let id: ServerId = 1;
    let users = vec![
        user(1, "sysop", [0xFF, 0xCC, 0x00], [0x00, 0x00, 0x00], "the operator"),
        user(2, "thistle", [0x66, 0xDD, 0xFF], [0x11, 0x11, 0x11], ""),
        user(3, "marrow", [0xFF, 0xFF, 0xFF], [0x88, 0x00, 0x00], "away"),
        user(
            4,
            "a_nickname_far_wider_than_the_column_it_is_drawn_in",
            [0x00, 0xCC, 0x44],
            [0x00, 0x00, 0x00],
            "kdx.example.org",
        ),
        user(5, "quill", [0xFF, 0xFF, 0xFF], [0xFF, 0xFF, 0xFF], ""),
        user(6, "", [0x00, 0x00, 0x00], [0x00, 0x00, 0x00], ""),
        user(7, "rook", [0xCC, 0xCC, 0xFF], [0x22, 0x22, 0x44], "on the phone"),
        user(8, "wren", [0xFF, 0xAA, 0x44], [0x00, 0x00, 0x00], ""),
    ];

    // Wrapped and styled exactly as an inbound 208 would be: the shell calls
    // `text::chat_rows` with the width `serverwin::log_width` reports and puts
    // the result in the room. The window is not open yet, so that width is the
    // design width — which is the point of it having one.
    let mut m = Measurer::new(1.0);
    let w = width;
    let mut rows = Vec::new();
    let mut say = |who: &str, body: &str| {
        rows.extend(chat(&mut m, th, body, &format!("<{who}> "), true, w));
    };
    say("sysop", "**Welcome** to the board.");
    say("sysop", "# House rules");
    say("sysop", "> be civil, and do not paste your password");
    say("thistle", "type `/help` for the commands");
    say("marrow", "- read the rules");
    say("marrow", "- then say hello");
    say(
        "a_nickname_far_wider_than_the_column_it_is_drawn_in",
        "a long line that has to fold, because a chat message is prose and the \
         window is only so wide, and the fold is done here rather than in the \
         widget because only this side knows the text is prose",
    );
    say("rook", "*is anyone there*");
    say("wren", "here. what does __this__ do?");
    say("quill", "nothing at all under the default theme — the body font is \
                  already bold, so whole-line bold draws the same");
    say("thistle", "two lines\nin one message");
    // Our own notices are not markdown: running "* joined *" through it turns
    // it into a bullet.
    rows.extend(chat(&mut m, th, "* wren joined *", "", false, w));

    let mut chats = BTreeMap::new();
    chats.insert(
        PUBLIC_CHAT,
        ChatRoom {
            name: "Public Chat".to_string(),
            members: users.iter().map(|u| u.user_id).collect(),
            rows,
            // A topic, because the window now draws one at its foot — the
            // vendor's Chat Window does, and a picture of an empty topic line
            // would not show whether it is drawn at all.
            topic: "the shape of the window, and nothing else".to_string(),
            topic_by: "sysop".to_string(),
            joined: true,
        },
    );

    ServerState {
        id,
        host: "127.0.0.1".to_string(),
        port: 10600,
        label: "The Sample Board (127.0.0.1:10600)".to_string(),
        name: "The Sample Board".to_string(),
        description: "a board that exists to be photographed".to_string(),
        greeting: String::new(),
        // The banner is `None` here and photographed by `shot_banner.rs`, which
        // has the real 106 to put in it.
        banner: None,
        link: LinkState::Up,
        protocol: kdx_gui::session::Protocol::Kdx,
        icons: users
            .iter()
            .filter_map(|u| u.icon.as_ref().map(|i| (u.user_id, kdx_gui::icon::to_image(i))))
            .collect(),
        users,
        chats,
        status: "8 users online".to_string(),
        // Slice 7's fields, all at their empty value: this example photographs
        // the chat window, and a conversation, a listing or a board would not
        // appear in the picture. `..ServerState::new(id, host, port)` would say
        // it in one line and is deliberately not used — a struct literal that
        // names every field is what makes the compiler point here when a field
        // is added, which is exactly how this line came to be written.
        pm_threads: Default::default(),
        pm_unread: Default::default(),
        pm_order: Vec::new(),
        // Slice 9's two, empty for the same reason: this example photographs
        // the public chat window, and the room list is a window of its own.
        rooms: Vec::new(),
        room_order: Vec::new(),
        newsgroups: Vec::new(),
        news_open: false,
        news_msgs: Default::default(),
        // Slice 10's one: the account class names, which only the newsgroup
        // editor reads and which no chat window shows.
        classes: Vec::new(),
        path: Vec::new(),
        listing: Vec::new(),
        listing_note: None,
        path_before: None,
        fileop_note: None,
        transfer: None,
    }
}

fn chat(
    m: &mut Measurer,
    th: &Theme,
    body: &str,
    prefix: &str,
    markup: bool,
    w: i32,
) -> Vec<(String, kdx_ui::list::RowStyle)> {
    kdx_gui::text::chat_rows(m, th, body, prefix, markup, w)
}

fn user(id: u32, name: &str, fg: [u8; 3], bg: [u8; 3], status: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        status: status.to_string(),
        foreground: fg,
        background: bg,
        icon: face(id),
        ..Default::default()
    }
}

/// A 32x32 §6.1 icon for user `id`, or `None` for the two who are drawn without
/// one on purpose.
///
/// Built rather than captured, and built to be *judged*: a border, a diagonal
/// and a solid block, so a picture drawn a row too high, a column too wide, or
/// with its axes transposed is obvious rather than merely different. Two users
/// have no icon because a list where every row has one would not show that a
/// row without one still lines its name up with the others.
///
/// It goes through the real [`messages::build_icon_block`] and back through
/// [`messages::parse_icon_block`], so what the picture below draws is what
/// would have come off the wire — not a struct assembled beside the parser.
fn face(id: u32) -> Option<messages::Icon> {
    if id == 5 || id == 6 {
        return None;
    }
    let hue = |n: u32| [(n * 53 % 256) as u8, (n * 97 % 256) as u8, (n * 29 % 256) as u8];
    let palette = vec![[0x11, 0x11, 0x11], hue(id), hue(id + 7), [0xEE, 0xEE, 0xEE]];
    let rows: Vec<Vec<u8>> = (0..32)
        .map(|y: usize| {
            (0..32)
                .map(|x: usize| {
                    if y == 0 || x == 0 || y == 31 || x == 31 {
                        3
                    } else if x == y || x + y == 31 {
                        2
                    } else if (8..24).contains(&x) && (8..24).contains(&y) {
                        1
                    } else {
                        0
                    }
                })
                .collect()
        })
        .collect();
    let icon = messages::Icon {
        version: 1,
        bpp: 4,
        palette,
        rows,
    };
    let block = messages::build_icon_block(&icon).expect("a well-formed icon");
    messages::parse_icon_block(&block)
}
