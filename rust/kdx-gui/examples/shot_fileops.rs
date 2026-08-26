//! The browser's write forms, photographed. `captures/rust22/`.
//!
//! Headless: no window, no event loop, no display server, no network. It
//! furnishes a real [`Client`] through the same `Sender<Inbound>` a worker
//! writes into, opens each form with a real second-click on a real menu item,
//! and renders through the same `RasterSurface` the client draws with — so what
//! comes out is what a person would see rather than a reconstruction of it.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_fileops
//! ```
//!
//! **The hard case is photographed, not the happy one** (app contract §7):
//! *every overflow in this project has been found by a person looking at a
//! screen.*
//!
//! * `gui-files-menu` — the browser's own menu, where six of these commands
//!   used to be grey. Two still are, and they are the two that are not file
//!   writes: a 409 nobody has built, and one that waits on a clipboard.
//! * `gui-files-newfolder` / `gui-files-rename` — one window, two verbs.
//! * `gui-files-move` — the destination box, with the hint that says what an
//!   empty one means.
//! * `gui-files-delete` — the confirmation, whose default button is Cancel.
//! * `gui-files-search` — three hits, one of them a path deep enough to need
//!   the column, and the status line that counts them.
//! * `gui-files-long` — every string at the length a peer can actually send: a
//!   255-byte name in the rename box and a 255-byte component in a search hit.

use std::path::{Path, PathBuf};

use std::sync::mpsc::Receiver;

use kdx_gui::session::{self, Inbound, LinkState, NetCmd, NetEvent};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{files, ids, menu, Args};
use kdx_net::files::{
    self as netfiles, FileItem, SearchHit, FOLDER_SIZE, KIND_FILE, KIND_FOLDER, SUBTYPE_FILE,
    SUBTYPE_PLAIN_FOLDER,
};
use kdx_net::messages::PUBLIC_CHAT;
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, MenuItem, MouseButton, TextField};
use kdx_ui::{Event, Point, Rect, WidgetId};

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust22")
        .join(format!("{name}.png"))
}

fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-fileops-home");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn folder(name: &str) -> FileItem {
    FileItem {
        size: FOLDER_SIZE,
        created: 0,
        modified: 0,
        kind_word: KIND_FOLDER,
        folder_word: 0,
        id: 0,
        subtype: SUBTYPE_PLAIN_FOLDER,
        name: name.to_string(),
        type_tag: String::new(),
        extra: String::new(),
    }
}

fn file(name: &str, size: u64) -> FileItem {
    FileItem {
        size,
        created: 0,
        modified: 0,
        kind_word: KIND_FILE,
        folder_word: 0,
        id: 0,
        subtype: SUBTYPE_FILE,
        name: name.to_string(),
        type_tag: String::new(),
        extra: String::new(),
    }
}

/// **The receiver is returned, not dropped.** `session::fake_link` hands back
/// a `Sender`/`Receiver` pair, and a dropped receiver closes the channel — so
/// the next `send` fails, the shell marks the link down, and the sidebar says
/// *"not connected"*. The forms above never noticed because they open on the
/// menu pick and send later; **Get Info sends first and opens second**, so it
/// simply did not appear. The picture was of a client that had quietly lost its
/// connection, and it looked like a command that did nothing.
fn browser(listing: Vec<FileItem>) -> (Ui, Client, Receiver<NetCmd>) {
    let mut ui = Ui::new(1024, 700);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let (link, rx) = session::fake_link(1);
    let mut st = ServerState::new(1, "kdxd.local", 4000);
    st.name = "Test Board".to_string();
    st.link = LinkState::Up;
    st.path = vec!["Uploads [UL]".to_string()];
    st.listing = listing;
    files::sort_listing(&mut st.listing);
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
    // A 105 so the transfer buttons are live and the status line is not still
    // waiting for one; the browser draws differently without it.
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::TransferReady {
                master: kdx_gui::session::Secret32::new([7u8; 32]),
                user_id: 3,
            },
        })
        .unwrap();
    c.sender()
        .send(Inbound {
            server: 1,
            ev: NetEvent::ChatInfo {
                chat_id: PUBLIC_CHAT,
                name: "Public Chat".to_string(),
                members: Vec::new(),
            },
        })
        .unwrap();
    c.on_frame(&mut ui, &[]);
    let i = ids::SIDEBAR_ITEMS
        .iter()
        .position(|s| *s == "File Browser")
        .unwrap();
    click(&mut c, &mut ui, ids::SIDEBAR_WIN, ids::sb_item(i));
    (ui, c, rx)
}

fn rect_of(ui: &Ui, win: WidgetId, id: WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

fn click(c: &mut Client, ui: &mut Ui, win: WidgetId, id: WidgetId) {
    let r = rect_of(ui, win, id);
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn row_y(ui: &Ui, win: WidgetId, list: WidgetId, row: usize) -> i32 {
    let r = rect_of(ui, win, list);
    let h = ui.theme().row_h;
    r.y + h + 1 + row as i32 * h + h / 2
}

fn second_click_row(c: &mut Client, ui: &mut Ui, row: usize) {
    let win = ids::files_win(1);
    let p = Point::new(60, row_y(ui, win, ids::files_list(1), row));
    if ui.windows().menu_open() {
        let mut d: Vec<Event> = Vec::new();
        ui.mouse_down(win, p, MouseButton::Secondary, &mut d);
        c.on_frame(ui, &d);
    }
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Secondary, &mut ev);
    c.on_frame(ui, &ev);
}

fn menu_y(items: &[MenuItem], row_h: i32, label: &str) -> i32 {
    const PAD: i32 = 4;
    const SEP_H: i32 = 5;
    let mut y = PAD;
    for it in items {
        let step = if it.is_separator() { SEP_H } else { row_h };
        if !it.is_separator() && it.label == label {
            return y + step / 2;
        }
        y += step;
    }
    panic!("no item {label:?}");
}

/// Second-click a row and pick a command, as a person would.
fn command_on(c: &mut Client, ui: &mut Ui, row: usize, label: &str, folder_row: bool) {
    second_click_row(c, ui, row);
    let items = menu::files_context_menu(Some(if folder_row {
        menu::FileTarget::Folder
    } else {
        menu::FileTarget::File
    }));
    ui.measure_popup();
    let y = menu_y(&items, ui.theme().row_h, label);
    let mut ev: Vec<Event> = Vec::new();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

fn close(c: &mut Client, ui: &mut Ui, win: WidgetId) {
    let mut ev: Vec<Event> = Vec::new();
    ui.windows_mut().close_window(win, &mut ev);
    c.on_frame(ui, &ev);
}

fn set_field(ui: &mut Ui, win: WidgetId, id: WidgetId, text: &str) {
    let w = ui.windows_mut().window_mut(win).expect("window");
    kdx_ui::widgets::widget_mut::<TextField>(w.content_mut(), id)
        .expect("a field")
        .set_value(text);
}

fn hit(size: u64, path: &[&str]) -> SearchHit {
    SearchHit {
        size,
        created: 0,
        modified: 0,
        path: path.iter().map(|s| s.to_string()).collect(),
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

fn main() {
    kdx_gui::store::set_root(Some(scratch()));
    let _ = std::fs::create_dir_all(out("x").parent().unwrap());

    let listing = vec![
        folder("demos"),
        file("ab.txt", 2),
        file("cdefg.txt", 5_000),
        file("hijklmnop.bin", 5_242_880),
    ];
    const FOLDER_ROW: usize = 1;
    const FILE_ROW: usize = 2;

    // --- the menu, with nothing grey on it any more -------------------------
    let (mut ui, mut c, _rx) = browser(listing.clone());
    second_click_row(&mut c, &mut ui, FILE_ROW);
    ui.render_sheet(Some(&out("gui-files-menu")));
    ui.windows_mut().close_menu();

    // --- New Folder ---------------------------------------------------------
    command_on(&mut c, &mut ui, FILE_ROW, "New Folder\u{2026}", false);
    set_field(&mut ui, ids::FILE_NAME_WIN, ids::FILE_NAME_WIN + 0x02, "Screenshots");
    ui.render_sheet(Some(&out("gui-files-newfolder")));
    close(&mut c, &mut ui, ids::FILE_NAME_WIN);

    // --- Rename, pre-filled with the name that was clicked ------------------
    command_on(&mut c, &mut ui, FILE_ROW, "Rename\u{2026}", false);
    ui.render_sheet(Some(&out("gui-files-rename")));
    close(&mut c, &mut ui, ids::FILE_NAME_WIN);

    // --- Move ---------------------------------------------------------------
    command_on(&mut c, &mut ui, FILE_ROW, "Move\u{2026}", false);
    set_field(&mut ui, ids::FILE_DEST_WIN, ids::FILE_DEST_WIN + 0x02, "demos/keep");
    ui.render_sheet(Some(&out("gui-files-move")));
    close(&mut c, &mut ui, ids::FILE_DEST_WIN);

    // --- Delete, on the FOLDER, where the word changes ----------------------
    command_on(&mut c, &mut ui, FOLDER_ROW, "Delete\u{2026}", true);
    ui.render_sheet(Some(&out("gui-files-delete")));
    close(&mut c, &mut ui, ids::FILE_DELETE_WIN);

    // --- Launch, the one command that acts outside this client --------------
    command_on(&mut c, &mut ui, FILE_ROW, "Launch\u{2026}", false);
    ui.render_sheet(Some(&out("gui-files-launch")));
    close(&mut c, &mut ui, ids::FILE_LAUNCH_WIN);

    // --- Search, with three hits and a deep one -----------------------------
    command_on(&mut c, &mut ui, FILE_ROW, "Search Files\u{2026}", false);
    set_field(&mut ui, ids::FILE_SEARCH_WIN, ids::FILE_SEARCH_WIN + 0x02, "txt");
    deliver(
        &mut c,
        &mut ui,
        netfiles::op::FILE_SEARCH_R,
        netfiles::build_file_search_reply(&[
            hit(2, &["ab.txt"]),
            hit(5_000, &["Uploads [UL]", "cdefg.txt"]),
            hit(48, &["Uploads [UL]", "demos", "notes", "read me first.txt"]),
        ])
        .expect("encodes"),
    );
    ui.render_sheet(Some(&out("gui-files-search")));
    close(&mut c, &mut ui, ids::FILE_SEARCH_WIN);

    // --- every string at the length a peer can send -------------------------
    //
    // A 255-byte name is what §7.3's `u8` allows, and it reaches the rename box
    // and a search hit's path. This is the picture that says the forms clip
    // rather than growing to fit.
    {
        let long = "L".repeat(255);
        let (mut ui, mut c, _rx) = browser(vec![file(&long, 1), file("ab.txt", 2)]);
        // Row 2, not row 1: the listing sorts case-INSENSITIVELY, so "ab.txt"
        // comes before a name of capital Ls and row 1 is the short one. The
        // first version of this shot photographed the wrong file and looked
        // perfectly convincing doing it.
        command_on(&mut c, &mut ui, 2, "Rename\u{2026}", false);
        ui.render_sheet(Some(&out("gui-files-long")));
        close(&mut c, &mut ui, ids::FILE_NAME_WIN);

        command_on(&mut c, &mut ui, 1, "Search Files\u{2026}", false);
        deliver(
            &mut c,
            &mut ui,
            netfiles::op::FILE_SEARCH_R,
            netfiles::build_file_search_reply(&[
                hit(u64::from(u32::MAX), &[&long, &long]),
                hit(1, &["ab.txt"]),
            ])
            .expect("encodes"),
        );
        ui.render_sheet(Some(&out("gui-files-long-search")));
    }

    // --- Get Info, both flavours --------------------------------------------
    {
        let (mut ui, mut c, _rx) = browser(listing.clone());
        command_on(&mut c, &mut ui, FILE_ROW, "Get Info", false);
        let mut item = file("cdefg.txt", 5_000);
        // The type tag a 401 leaves blank on a file the server has no extension
        // rule for — which is the whole reason a 409 exists (§7.3).
        item.type_tag = "exttype/txt".to_string();
        item.created = 0x0000_03a2_6135_dce5;
        item.modified = 0x0000_03a2_6135_e86f;
        deliver(
            &mut c,
            &mut ui,
            netfiles::op::FILE_INFO,
            netfiles::build_file_info(&item),
        );
        ui.render_sheet(Some(&out("gui-info-file")));
        close(&mut c, &mut ui, ids::INFO_WIN);
    }
    {
        let (mut ui, mut c, _rx) = browser(listing.clone());
        // A user to ask about, then the same command on the user list.
        c.sender()
            .send(Inbound {
                server: 1,
                ev: NetEvent::Users(vec![kdx_net::messages::UserRecord {
                    user_id: 3,
                    name: "DaveNick".to_string(),
                    ..Default::default()
                }]),
            })
            .unwrap();
        c.on_frame(&mut ui, &[]);
        let win = ids::server_win(1);
        let list = ids::user_list(1);
        let r = rect_of(&ui, win, list);
        let p = Point::new(r.x + 20, row_y(&ui, win, list, 0));
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(win, p, &mut ev);
        ui.mouse_down(win, p, MouseButton::Secondary, &mut ev);
        c.on_frame(&mut ui, &ev);
        let items = menu::user_context_menu(Some(0));
        ui.measure_popup();
        let y = menu_y(&items, ui.theme().row_h, "Get Info");
        let mut ev: Vec<Event> = Vec::new();
        ui.popup_move(Point::new(20, y), &mut ev);
        ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
        c.on_frame(&mut ui, &ev);

        deliver(
            &mut c,
            &mut ui,
            153,
            kdx_net::messages::build_user_info(&kdx_net::messages::UserInfo {
                user_id: 3,
                connected: 0x0000_03a2_6135_dce5,
                second: 0,
                last_active: 0x0000_03a2_6135_e86f,
                address: "127.0.0.1:47604".to_string(),
                nickname: "DaveNick".to_string(),
                realname: "Zed Realname".to_string(),
                login: "admin".to_string(),
                class_name: "Guest".to_string(),
            }),
        );
        ui.render_sheet(Some(&out("gui-info-user")));
    }

    // --- the §7.8 Folder Access editor --------------------------------------
    {
        let (mut ui, mut c, _rx) = browser(listing.clone());
        let mut ev: Vec<Event> = Vec::new();
        kdx_gui::folderacl::open(&mut ui, 1, &mut ev);
        c.on_frame(&mut ui, &ev);
        deliver(
            &mut c,
            &mut ui,
            506,
            class_list(&["Administrator", "User", "Guest", "Custom Class 1"]),
        );
        let mut ul = kdx_net::folder::FolderAccess {
            id: 0,
            folder_id: 43,
            name: "UL".to_string(),
            description: "Uploads folder.".to_string(),
            ..Default::default()
        };
        // The vendor's own numbers (captures/rust21): everything for class 0,
        // and ten of the fifteen for the rest.
        ul.set_mask_for_class(0, kdx_net::folder::FOLDER_ALL);
        for cls in 1..32u8 {
            ul.set_mask_for_class(cls, 0xfde0_0000);
        }
        deliver(
            &mut c,
            &mut ui,
            kdx_net::folder::op::LIST,
            kdx_net::folder::build_folder_access_list(&[
                kdx_net::folder::FolderAccess {
                    id: 1,
                    folder_id: 0,
                    name: "[Default]".to_string(),
                    description: "If a folder and its parents do not specify an access item, this item is used by default.".to_string(),
                    ..Default::default()
                },
                ul.clone(),
                kdx_net::folder::FolderAccess {
                    id: 2,
                    folder_id: 44,
                    name: "DB".to_string(),
                    description: "Dropbox.".to_string(),
                    ..Default::default()
                },
            ]),
        );
        deliver(
            &mut c,
            &mut ui,
            kdx_net::folder::op::INFO,
            kdx_net::folder::build_folder_access_info(&ul),
        );
        // Class 1, which is where the interesting mask is: ten ticked and the
        // five an ordinary class never holds on a stock server left clear.
        let list = ids::FOLDER_ACL_WIN + 0x02;
        let r = rect_of(&ui, ids::FOLDER_ACL_WIN, list);
        let h = ui.theme().row_h;
        let p = Point::new(r.x + 20, r.y + h + 1 + h + h / 2);
        for _ in 0..2 {
            let mut ev: Vec<Event> = Vec::new();
            ui.mouse_move(ids::FOLDER_ACL_WIN, p, &mut ev);
            ui.mouse_down(ids::FOLDER_ACL_WIN, p, MouseButton::Primary, &mut ev);
            ui.mouse_up(ids::FOLDER_ACL_WIN, p, MouseButton::Primary, &mut ev);
            c.on_frame(&mut ui, &ev);
        }
        ui.render_sheet(Some(&out("gui-folder-access")));
    }

    // --- the two monitors, from the vendor's own captured frames ------------
    //
    // Not built here: `captures/mon-143.bin` and `mon-803.bin` are what a real
    // 1.620 server sent, so these two sheets show the client drawing the
    // vendor's own bytes rather than a fixture somebody wrote to look right.
    for (which, file, msgtype) in [
        (kdx_gui::monitors::Which::Connections, "mon-143.bin", 143u32),
        (kdx_gui::monitors::Which::Processes, "mon-803.bin", 803),
    ] {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../captures")
            .join(file);
        let Ok(raw) = std::fs::read(&path) else {
            println!("SKIP {file}: not in this tree");
            continue;
        };
        let (mut ui, mut c, _rx) = browser(listing.clone());
        let mut ev: Vec<Event> = Vec::new();
        kdx_gui::monitors::open(&mut ui, which, 1, &mut ev);
        c.on_frame(&mut ui, &ev);
        deliver(&mut c, &mut ui, msgtype, raw);
        ui.render_sheet(Some(&out(match which {
            kdx_gui::monitors::Which::Connections => "gui-conn-monitor",
            kdx_gui::monitors::Which::Processes => "gui-proc-monitor",
        })));
    }

    // --- Room Settings, on a voice room -------------------------------------
    {
        let (mut ui, mut c, _rx) = browser(listing.clone());
        let mut ev: Vec<Event> = Vec::new();
        kdx_gui::roomedit::open(&mut ui, 1, 2, "Voice Chat", &mut ev);
        c.on_frame(&mut ui, &ev);
        deliver(
            &mut c,
            &mut ui,
            506,
            class_list(&["Administrator", "User", "Guest", "Custom Class 1"]),
        );
        deliver(
            &mut c,
            &mut ui,
            219,
            kdx_net::messages::build_chat_info(&kdx_net::messages::ChatInfo {
                chat_id: 2,
                token: 0,
                // Three masks that differ, which is the whole point of showing
                // three check boxes rather than three levels.
                join_mask: kdx_net::news::class_mask(&[0, 1, 2]),
                send_mask: kdx_net::news::class_mask(&[0, 1]),
                topic_mask: kdx_net::news::class_mask(&[0]),
                flags: kdx_net::messages::CHAT_FLAG_VOICE as u16,
                name: "Voice Chat".to_string(),
                description: "Voice Chat with anyone who joins this chat".to_string(),
            }),
        );
        ui.render_sheet(Some(&out("gui-room-settings")));
    }

    // --- Accounts, from the vendor's own 513, 506 and 510 -------------------
    {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures");
        let (list, classes, one) = (
            std::fs::read(dir.join("acct-513-multi.bin")),
            std::fs::read(dir.join("acct-506-fresh.bin")),
            std::fs::read(dir.join("acct-510-zo.bin")),
        );
        if let (Ok(list), Ok(classes), Ok(one)) = (list, classes, one) {
            let (mut ui, mut c, _rx) = browser(listing.clone());
            let mut ev: Vec<Event> = Vec::new();
            kdx_gui::accounts::open(&mut ui, 1, &mut ev);
            c.on_frame(&mut ui, &ev);
            deliver(&mut c, &mut ui, 513, list);
            deliver(&mut c, &mut ui, 506, classes);
            // One account whose privileges are a MIXTURE, so the three states
            // are all on screen: the capture's bitmaps are all-zero (every
            // privilege inherited), so two rows are set here to show `yes` and
            // `no` beside them.
            let mut rec = kdx_net::account::parse_account(&one).expect("a 510 parses");
            rec.perms[1] |= 0x20;
            rec.mask[1] |= 0x20; // Can Download -> yes
            rec.mask[2] |= 0x20; // Can Delete   -> no (mask set, value clear)
            kdx_gui::accounts::set_record(&mut ui, rec);
            ui.render_sheet(Some(&out("gui-accounts")));
        } else {
            println!("SKIP accounts: captures missing");
        }
    }

    println!("wrote captures/rust22/gui-*.png");
}

/// A 506 payload — the shape `kdx-server`'s `build_account_class_list` writes.
fn class_list(names: &[&str]) -> Vec<u8> {
    let mut out = (names.len() as u32).to_be_bytes().to_vec();
    for n in names {
        let b = n.as_bytes();
        let mut rec = vec![0u8; 0x30];
        rec[0x2c] = b.len() as u8;
        rec.extend_from_slice(b);
        while rec.len() % 4 != 0 {
            rec.push(0);
        }
        out.extend_from_slice(&rec);
    }
    out
}
