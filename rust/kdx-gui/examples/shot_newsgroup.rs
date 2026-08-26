//! The newsgroup editor's artifacts, written to `captures/rust18/`.
//!
//! Headless: no window, no event loop, no display server, no network. It
//! furnishes a real [`Client`] through the same `Sender<Inbound>` a worker
//! writes into, opens the windows with real second-clicks on real menu items,
//! and renders through the same `RasterSurface` the client draws with — so what
//! comes out is what a person would see rather than a reconstruction of it.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_newsgroup
//! ```
//!
//! **The hard case is photographed, not the happy one** (app contract §7):
//! *every overflow in this project has been found by a person looking at a
//! screen.*
//!
//! * `gui-newsgroup-new` — a create, before any 506 has arrived. This is the
//!   picture that says an account whose 505 is refused still gets a usable
//!   form: the grid says why it has no names, and the masks it will send are
//!   the stock defaults rather than zero.
//! * `gui-newsgroup-edit` — an edit on a group whose 603 has landed, with the
//!   twelve classes a stock vendor server ships, three of them at three
//!   different levels. §7.6's two `u32be` masks, read back and shown.
//! * `gui-newsgroup-long` — the same window with every string at the length a
//!   peer can actually send: a 255-byte group name and description off a 606, a
//!   255-byte class name off a 506, and an archive size past the cap.
//! * `gui-newsgroup-delete` — the confirmation, whose default button is Cancel.
//! * `gui-newsgroup-menu` — the news tree's own menu, where all three of these
//!   commands used to be grey.

use std::path::{Path, PathBuf};

use kdx_gui::session::{self, Inbound, LinkState, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, news, newsgroup, Args};
use kdx_net::messages::PUBLIC_CHAT;
use kdx_net::news::{self as wire, Newsgroup, NewsgroupInfo};
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, MouseButton};
use kdx_ui::{Event, Point, Widget};

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust18")
        .join(format!("{name}.png"))
}

fn main() {
    // `store::set_root` FIRST, always: without it this reads and writes the
    // person's real `~/.kdx`.
    kdx_gui::store::set_root(Some(scratch()));
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());

    // --- the tree's menu, with all three commands live ----------------------
    let (mut ui, mut c) = board();
    let tree = news::WIN + 0x01;
    context_row(&mut c, &mut ui, news::WIN, tree, 1);
    ui.render_sheet(Some(&out("gui-newsgroup-menu")));
    ui.windows_mut().close_menu();

    // --- New, with no class list -------------------------------------------
    //
    // Opened through the menu item, not by calling `newsgroup::open`: what is
    // being photographed is the road a person takes.
    pick(&mut c, &mut ui, "New Newsgroup\u{2026}", Some(1));
    ui.render_sheet(Some(&out("gui-newsgroup-new")));
    close(&mut c, &mut ui, newsgroup::WIN);

    // --- Edit, with the classes and the record both in ----------------------
    context_row(&mut c, &mut ui, news::WIN, tree, 1);
    pick(&mut c, &mut ui, "Edit Newsgroup\u{2026}", Some(1));
    push(&c, 1, frame(506, class_list(&stock_classes())));
    push(
        &c,
        1,
        frame(
            wire::op::NEWSGROUP_INFO,
            wire::build_newsgroup_info(&NewsgroupInfo {
                group_id: 1,
                timestamp: 0,
                // Administrator reads and posts, User reads and posts, Guest
                // reads only, and nothing else may look — three levels at once,
                // which is what makes the grid worth a picture. Built with
                // `class_mask`, which is the only thing in this tree that knows
                // bit 31 is class 0.
                read_mask: wire::class_mask(&[0, 1, 2]),
                post_mask: wire::class_mask(&[0, 1]),
                unknown_30: 5,
                archive_kb: 200,
                name: "General News".to_string(),
                description: "announcements, and the house rules".to_string(),
            }),
        ),
    );
    c.on_frame(&mut ui, &[]);
    ui.render_sheet(Some(&out("gui-newsgroup-edit")));
    close(&mut c, &mut ui, newsgroup::WIN);

    // --- every string at the length a peer can send -------------------------
    {
        let (mut ui, mut c) = board();
        context_row(&mut c, &mut ui, news::WIN, tree, 2);
        pick(&mut c, &mut ui, "Edit Newsgroup\u{2026}", Some(1));
        let mut names = stock_classes();
        names[3] = "C".repeat(255);
        push(&c, 1, frame(506, class_list(&names)));
        push(
            &c,
            1,
            frame(
                wire::op::NEWSGROUP_INFO,
                wire::build_newsgroup_info(&NewsgroupInfo {
                    group_id: 2,
                    timestamp: 0,
                    read_mask: wire::READ_ALL,
                    post_mask: wire::POST_ADMIN_ONLY,
                    unknown_30: 0,
                    // Past the 1024 KB cap: shown as the server holds it, and
                    // clamped on the way out. See `newsgroup::apply_info`.
                    archive_kb: 4464,
                    name: "N".repeat(255),
                    description: "D".repeat(255),
                }),
            ),
        );
        c.on_frame(&mut ui, &[]);
        ui.render_sheet(Some(&out("gui-newsgroup-long")));
    }

    // --- the confirmation ---------------------------------------------------
    context_row(&mut c, &mut ui, news::WIN, tree, 1);
    pick(&mut c, &mut ui, "Delete Newsgroup", Some(1));
    ui.render_sheet(Some(&out("gui-newsgroup-delete")));

    for n in [
        "gui-newsgroup-menu",
        "gui-newsgroup-new",
        "gui-newsgroup-edit",
        "gui-newsgroup-long",
        "gui-newsgroup-delete",
    ] {
        println!("wrote {}", out(n).display());
    }
}

// --- what a server sends ----------------------------------------------------

/// A stock vendor server's twelve classes (§7.5): three named and nine custom.
fn stock_classes() -> Vec<String> {
    let mut v = vec![
        "Administrator".to_string(),
        "User".to_string(),
        "Guest".to_string(),
    ];
    v.extend((1..=9).map(|i| format!("Custom Class {i}")));
    v
}

/// A 506 payload: `u32be` count, then a 0x30 record per class with the `u8`
/// name length at `+0x2c` and the name at `+0x30`, padded to 4.
///
/// Built here rather than imported because `kdx-net` has no accounts module —
/// the same argument `newsgroup::parse_class_names` makes about the reader. It
/// is the shape `kdx-server`'s `records::build_account_class_list` writes.
fn class_list(names: &[String]) -> Vec<u8> {
    let mut out = (names.len() as u32).to_be_bytes().to_vec();
    for n in names {
        let name = n.as_bytes();
        let mut rec = vec![0u8; 0x30];
        rec[0x2c] = name.len().min(255) as u8;
        rec.extend_from_slice(&name[..name.len().min(255)]);
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        out.extend_from_slice(&rec);
    }
    out
}

fn frame(msgtype: u32, payload: Vec<u8>) -> NetEvent {
    NetEvent::Frame { msgtype, payload }
}

fn group(group_id: u32, name: &str, messages: u16, description: &str) -> Newsgroup {
    Newsgroup {
        group_id,
        timestamp: 0,
        messages,
        name: name.to_string(),
        description: description.to_string(),
    }
}

// --- the harness ------------------------------------------------------------

/// A client with one connection, a News window open, and three groups in it.
fn board() -> (Ui, Client) {
    let mut ui = ui_at(1.0);
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let (link, rx) = session::fake_link(1);
    // Kept alive for the run: dropping the receiver makes the handle report
    // itself dead, and a dead link is not what is being photographed.
    std::mem::forget(rx);
    let mut st = ServerState::new(1, "kdx.example.org", 10600);
    st.link = LinkState::Up;
    c.attach_for_test(st, link);
    push(
        &c,
        1,
        NetEvent::Opened {
            host: "kdx.example.org".to_string(),
            port: 10600,
        },
    );
    push(
        &c,
        1,
        NetEvent::ServerInfo {
            name: "The Sample Board".to_string(),
            description: String::new(),
        },
    );
    // Through the real 606 builder and back through the real walk, so the tree
    // holds what a server would have sent.
    push(
        &c,
        1,
        frame(
            wire::op::NEWSGROUP_LIST,
            wire::build_newsgroup_list(&[
                group(1, "General News", 5, "announcements, and the house rules"),
                group(2, &"N".repeat(255), 0, &"D".repeat(255)),
                group(3, "Trading Post", 2, "for sale, wanted, gone"),
            ]),
        ),
    );
    c.on_frame(&mut ui, &[]);
    sidebar(&mut c, &mut ui, "News");
    assert!(news::is_open(&ui), "News did not open");
    (ui, c)
}

fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-newsgroup-home");
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::create_dir_all(&d);
    d
}

fn ui_at(scale: f32) -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    // Pinned before anything is drawn: a picture of an animation taken at
    // whatever time it happened to be is not reproducible.
    ui.set_clock(Some(0.0));
    ui
}

fn push(c: &Client, id: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server: id, ev }).ok();
}

fn close(c: &mut Client, ui: &mut Ui, win: kdx_ui::WidgetId) {
    let mut ev = Vec::new();
    ui.windows_mut().close_window(win, &mut ev);
    c.on_frame(ui, &ev);
}

fn sidebar(c: &mut Client, ui: &mut Ui, label: &str) {
    let i = ids::SIDEBAR_ITEMS
        .iter()
        .position(|s| *s == label)
        .expect("a sidebar button");
    click(c, ui, ids::SIDEBAR_WIN, ids::sb_item(i));
}

/// Pick a menu item by its label out of the menu that is currently open.
fn pick(c: &mut Client, ui: &mut Ui, label: &str, node: Option<u8>) {
    let items = match node {
        Some(_) => kdx_gui::menu::news_tree_context_menu(Some(kdx_gui::menu::NewsNode::Group)),
        None => kdx_gui::menu::news_tree_context_menu(None),
    };
    let it = items
        .iter()
        .find(|i| i.label == label)
        .unwrap_or_else(|| panic!("no menu item {label:?}"));
    ui.windows_mut().close_menu();
    let ev = vec![Event::new(
        news::WIN,
        kdx_ui::widgets::EventKind::MenuPicked(it.action),
    )];
    c.on_frame(ui, &ev);
}

fn centre(ui: &Ui, win: kdx_ui::WidgetId, widget: kdx_ui::WidgetId) -> Point {
    let w = ui.windows().window(win).expect("the window");
    let r = find(&w.content, widget).expect("the widget").base().rect;
    Point::new(r.x + r.w / 2, r.y + r.h / 2)
}

fn row_point(ui: &Ui, win: kdx_ui::WidgetId, list: kdx_ui::WidgetId, row: i32) -> Point {
    let w = ui.windows().window(win).expect("the window");
    let lv = find(&w.content, list)
        .expect("the list")
        .as_any()
        .downcast_ref::<kdx_ui::list::ListView>()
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

/// A second-click, which is how every context menu in this client is opened —
/// and, for the news tree, what puts the group into `shell::Context`.
fn context_row(
    c: &mut Client,
    ui: &mut Ui,
    win: kdx_ui::WidgetId,
    list: kdx_ui::WidgetId,
    row: i32,
) {
    let at = row_point(ui, win, list, row);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, at, &mut ev);
    ui.mouse_down(win, at, MouseButton::Secondary, &mut ev);
    ui.mouse_up(win, at, MouseButton::Secondary, &mut ev);
    c.on_frame(ui, &ev);
}

const _: () = assert!(PUBLIC_CHAT != 0);
