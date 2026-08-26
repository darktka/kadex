//! The Appearance picker, and what wearing one does to a client. `captures/rust23/`.
//!
//! Headless: no window, no event loop, no display server, no network. It builds
//! a real [`Client`], furnishes it through the same `Sender<Inbound>` a worker
//! writes into, opens the picker with a real click on a real menu item, wears a
//! theme through the same double-click a person uses, and renders through the
//! `RasterSurface` the client draws with.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_appearance
//! ```
//!
//! **What each picture has to be judged on** (app contract §7: *every overflow
//! in this project has been found by a person looking at a screen*):
//!
//! * `gui-appearance` — the picker itself, over the vendor's own folder. Long
//!   theme names, empty by-lines, a hundred rows in a list that has to scroll.
//! * `gui-appearance-dark` — a chat window **built in the default theme** and
//!   then moved across to a dark one. This is the picture that shows whether
//!   `retheme` ran: chrome comes from the live theme and would move anyway, but
//!   the labels and panels in that window were handed their colours minutes ago.
//!   The user colours in the chat log must NOT move — those are §6.1 data that a
//!   person chose, not theme values, and `ListView::remap_colors` leaves row
//!   styles alone on purpose.
//! * `gui-appearance-light` — the same, in a light theme, because
//!   `hap::to_theme` picks black or white text from the face's luminance and a
//!   client that got the test backwards is only visible in the pair.
//!
//! # `vendor/` is gitignored
//!
//! The hundred-odd `.hap` files live in the vendor's install, which this
//! repository does not redistribute. With it absent, this example writes two
//! appearances of its own — built from the layout written down in
//! `kdx_ui::hap`'s doc comment, the same way that module's tests do — so the
//! pictures still come out and still show the feature. It says which it used.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use kdx_gui::session::{LinkState, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::{ChatRoom, ServerState};
use kdx_gui::text::Measurer;
use kdx_gui::{ids, serverwin, Args};
use kdx_net::messages::{UserRecord, PUBLIC_CHAT};
use kdx_ui::app::Ui;
use kdx_ui::hap;
use kdx_ui::widgets::{find, MouseButton};
use kdx_ui::{Color, Event, Point, Theme, WidgetId};

const WIN: WidgetId = ids::APPEARANCE_WIN;
const A_FOLDER: WidgetId = WIN + 0x01;
const A_LOOK: WidgetId = WIN + 0x02;
const A_LIST: WidgetId = WIN + 0x03;

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust23")
        .join(format!("{name}.png"))
}

fn scratch() -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-appearance-home");
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn vendor_dir() -> Option<PathBuf> {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../vendor/KDX Suite_mac/.KDX Suite.app/Contents/SharedSupport/prefix/drive_c/\
         KDX Client/Appearances",
    );
    d.is_dir().then_some(d)
}

fn main() {
    let home = scratch();
    kdx_gui::store::set_root(Some(home.clone()));
    std::fs::create_dir_all(out("x").parent().unwrap()).unwrap();

    // Where the themes come from, and what to wear out of them.
    let (dir, source) = match vendor_dir() {
        Some(d) => (d, "the vendor's Appearances folder"),
        None => {
            let d = home.join("appearances");
            std::fs::create_dir_all(&d).unwrap();
            write_hap(&d.join("Amber CRT.hap"), "Amber CRT", "the example", DARK);
            write_hap(&d.join("Bone.hap"), "Bone", "the example", LIGHT);
            (d, "two appearances this example wrote")
        }
    };
    println!("appearances: {source} ({})", dir.display());

    // --- the picker, over that folder --------------------------------------
    let (mut ui, mut c) = client();
    open_picker(&mut c, &mut ui);
    look_at(&mut c, &mut ui, &dir);
    ui.render_sheet(Some(&out("gui-appearance")));

    // --- a dark theme, worn over a window built in the default one ----------
    //
    // The server window is opened FIRST and left open. Everything in it was
    // built while the default theme was on, so what the next picture shows is
    // the walk rather than the assignment.
    let dark = pick(&dir, |t| t.body.luminance() < 0.35);
    let light = pick(&dir, |t| t.body.luminance() > 0.75);

    if let Some(row) = dark {
        wear(&mut c, &mut ui, row);
        ui.render_sheet(Some(&out("gui-appearance-dark")));
    } else {
        println!("no dark appearance in that folder; gui-appearance-dark skipped");
    }

    if let Some(row) = light {
        wear(&mut c, &mut ui, row);
        ui.render_sheet(Some(&out("gui-appearance-light")));
    } else {
        println!("no light appearance in that folder; gui-appearance-light skipped");
    }

    for n in ["gui-appearance", "gui-appearance-dark", "gui-appearance-light"] {
        let p = out(n);
        if p.exists() {
            println!("wrote {}", p.display());
        }
    }
}

/// A client with a furnished chat window open, in the default theme.
fn client() -> (Ui, Client) {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    // Pinned before anything is drawn: the flashing title bar is a function of
    // `now`, and a picture of an animation taken at whatever time it happened to
    // be is not reproducible.
    ui.set_clock(Some(0.0));
    let mut c = Client::new_headless(&mut ui, Args::default());
    let mut ev = Vec::new();
    kdx_gui::connect::close(&mut ui, &mut ev);
    c.on_frame(&mut ui, &ev);

    let st = sample(&Theme::default(), serverwin::log_width(&ui, 1));
    let (link, rx) = kdx_gui::session::fake_link(st.id);
    // Kept alive for the run: dropping the receiver would make the handle report
    // itself dead, and a link that is down is not what is being photographed.
    std::mem::forget(rx);
    c.attach_for_test(st.clone(), link);
    let tx = c.sender();
    for ev in [
        NetEvent::Opened {
            host: st.host.clone(),
            port: st.port,
        },
        NetEvent::ServerInfo {
            name: st.name.clone(),
            description: st.description.clone(),
        },
        NetEvent::Users(st.users.clone()),
    ] {
        tx.send(kdx_gui::session::Inbound { server: st.id, ev }).ok();
    }
    c.on_frame(&mut ui, &[]);
    (ui, c)
}

/// The Commands menu, then `Appearance…` — the road a person takes.
fn open_picker(c: &mut Client, ui: &mut Ui) {
    let btn = {
        let w = ui.windows().window(ids::SIDEBAR_WIN).expect("the sidebar");
        let r = find(&w.content, ids::sb_item(0))
            .expect("the Commands button")
            .base()
            .rect;
        Point::new(r.x + r.w / 2, r.y + r.h / 2)
    };
    let mut ev = Vec::new();
    ui.mouse_move(ids::SIDEBAR_WIN, btn, &mut ev);
    ui.mouse_down(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
    ui.mouse_up(ids::SIDEBAR_WIN, btn, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
    assert!(ui.windows().menu_open(), "the Commands menu did not open");

    let items = kdx_gui::menu::commands_menu(&kdx_gui::menu::Facts {
        servers: &[],
        active: None,
        scale: 1.0,
        has_greeting: false,
        avail_h: ui.windows().screen().1,
        row_h: ui.theme().row_h,
    });
    const PAD: i32 = 4;
    const SEP_H: i32 = 5;
    let row_h = ui.theme().row_h;
    let mut y = PAD;
    let mut found = None;
    for it in &items {
        let step = if it.is_separator() { SEP_H } else { row_h };
        if !it.is_separator() && it.label == "Appearance\u{2026}" && found.is_none() {
            found = Some(y + step / 2);
        }
        y += step;
    }
    let y = found.expect("Appearance\u{2026} is in the Commands menu");
    let mut ev: Vec<Event> = Vec::new();
    ui.measure_popup();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
    assert!(
        ui.windows().window(WIN).is_some(),
        "Appearance\u{2026} opened nothing"
    );
}

fn look_at(c: &mut Client, ui: &mut Ui, dir: &Path) {
    {
        let w = ui.windows_mut().window_mut(WIN).expect("the picker");
        kdx_ui::widgets::widget_mut::<kdx_ui::widgets::TextField>(w.content_mut(), A_FOLDER)
            .expect("the folder field")
            .set_value(dir.to_string_lossy().to_string());
    }
    let r = {
        let w = ui.windows().window(WIN).expect("the picker");
        find(&w.content, A_LOOK).expect("Look").base().rect
    };
    let p = Point::new(r.x + r.w / 2, r.y + r.h / 2);
    let mut ev = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

/// The first row whose theme the predicate accepts.
///
/// The listing is re-read with the same `hap::list_appearances` the window used,
/// which returns them in the same order it put them on screen — so the index
/// this hands back really is the index of the row that gets clicked. The window
/// deliberately does not show the file name (the Python's three columns are the
/// name, the author and the colours), so there is nothing on screen to look one
/// up by.
fn pick(dir: &Path, want: impl Fn(&Theme) -> bool) -> Option<usize> {
    let base = Theme::default();
    hap::list_appearances(dir)
        .iter()
        .position(|ap| want(&hap::to_theme(ap, &base)))
}

/// Wear the theme in a row, by double-clicking it.
fn wear(c: &mut Client, ui: &mut Ui, row: usize) {
    let r = {
        let w = ui.windows().window(WIN).expect("the picker");
        find(&w.content, A_LIST).expect("the list").base().rect
    };
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    for _ in 0..2 {
        let mut ev = Vec::new();
        ui.mouse_move(WIN, p, &mut ev);
        ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
        c.on_frame(ui, &ev);
    }
}

// -----------------------------------------------------------------------------
// A `.hap` of this example's own, for a machine with no `vendor/`
// -----------------------------------------------------------------------------

/// Face, title bar, title text — the three slots `hap::to_theme` reads.
type Slots = (u32, u32, u32);
const DARK: Slots = (0x1A_1A14, 0x3A_2E00, 0xFF_B000);
const LIGHT: Slots = (0xEA_E4D8, 0x6E_5A3C, 0xFF_FFFF);

/// Write a minimal `.hap` from the layout in `kdx_ui::hap`'s doc comment:
///
/// ```text
///     +0x00  "%HAP"                   +0x2c  u32be  metadata offset
///     +0x04  u16be  version (1)       +0x30  u32be  its length
///                                     +0x3c  u32be  colour offset
///                                     +0x40  u32be  its length
///     metadata  +0x00 u64be created   +0x21  u16be  name length
///               +0x08 u64be modified  +0x24  u16be  author length
///               +0x34  the name, then the author
///     colours   204 x  00 RR GG BB
/// ```
///
/// Built from what is WRITTEN DOWN rather than copied out of a vendor file,
/// which is the decision `hap.rs`'s own tests made and the reason this example
/// runs in a checkout with no `vendor/` in it. The offsets are repeated here
/// rather than borrowed from `hap.rs` because they are private to it — and
/// because a writer that reads the parser's own constants proves less than one
/// that agrees with the documentation independently.
fn write_hap(path: &Path, name: &str, author: &str, slots: Slots) {
    const HEADER: usize = 0x48;
    const META_FIXED: usize = 0x34;
    let entries = hap::PALETTE_ENTRIES;
    let mut meta = vec![0u8; META_FIXED];
    // Milliseconds since 1900 — the protocol's epoch. A fixed number, not a
    // clock: a picture taken twice must be the same picture.
    meta[0..8].copy_from_slice(&3_281_000_000_000u64.to_be_bytes());
    meta[8..16].copy_from_slice(&3_281_000_000_000u64.to_be_bytes());
    meta[0x21..0x23].copy_from_slice(&(name.len() as u16).to_be_bytes());
    meta[0x24..0x26].copy_from_slice(&(author.len() as u16).to_be_bytes());
    meta.extend_from_slice(name.as_bytes());
    meta.extend_from_slice(author.as_bytes());

    let meta_off = HEADER as u32;
    let col_off = meta_off + meta.len() as u32;
    let mut f = vec![0u8; HEADER];
    f[..4].copy_from_slice(hap::MAGIC);
    f[4..6].copy_from_slice(&1u16.to_be_bytes());
    f[0x2c..0x30].copy_from_slice(&meta_off.to_be_bytes());
    f[0x30..0x34].copy_from_slice(&(meta.len() as u32).to_be_bytes());
    f[0x3c..0x40].copy_from_slice(&col_off.to_be_bytes());
    f[0x40..0x44].copy_from_slice(&((entries * 4) as u32).to_be_bytes());
    f.extend_from_slice(&meta);

    let (face, title, title_text) = slots;
    for i in 0..entries {
        let c = if i == hap::SLOT_FACE {
            face
        } else if i == hap::SLOT_TITLE {
            title
        } else if i == hap::SLOT_TITLE_TEXT {
            title_text
        } else {
            // A ramp, so the accent search has something to find and the
            // picture is not one flat colour.
            (((i as u32 * 17) % 256) << 16) | (((i as u32 * 29) % 256) << 8) | 0x40
        };
        f.push(0);
        f.push((c >> 16) as u8);
        f.push((c >> 8) as u8);
        f.push(c as u8);
    }
    std::fs::write(path, f).unwrap();
    // Not written and hoped for: read back through the real parser, so a file
    // this example builds wrongly fails here rather than in the picture.
    let back = hap::parse(path).expect("the .hap this example wrote should parse");
    assert_eq!(back.name, name, "the name did not survive the round trip");
    assert_eq!(back.author, author);
    assert_eq!(back.palette[hap::SLOT_FACE], Color(face));
    assert_eq!(back.palette[hap::SLOT_TITLE], Color(title));
}

// -----------------------------------------------------------------------------
// A board to photograph
// -----------------------------------------------------------------------------

/// A furnished server, kept small: this example photographs a THEME, and the
/// window's own shape is `shot.rs`'s subject.
fn sample(th: &Theme, width: i32) -> ServerState {
    let id: ServerId = 1;
    let users = vec![
        user(1, "sysop", [0xFF, 0xCC, 0x00], [0x00, 0x00, 0x00], "the operator"),
        user(2, "thistle", [0x66, 0xDD, 0xFF], [0x11, 0x11, 0x11], ""),
        user(3, "marrow", [0xFF, 0xFF, 0xFF], [0x88, 0x00, 0x00], "away"),
        user(4, "rook", [0xCC, 0xCC, 0xFF], [0x22, 0x22, 0x44], "on the phone"),
    ];
    let mut m = Measurer::new(1.0);
    let mut rows = Vec::new();
    let mut say = |who: &str, body: &str| {
        rows.extend(kdx_gui::text::chat_rows(
            &mut m,
            th,
            body,
            &format!("<{who}> "),
            true,
            width,
        ));
    };
    say("sysop", "**Welcome** to the board.");
    say("thistle", "somebody sent me a `.hap` from 2004");
    say("marrow", "does it still work?");
    say("rook", "*try it and see*");
    // The colours in these lines are the users' own (§6.1), NOT the theme's, so
    // they must come through a theme change untouched. That is the detail this
    // whole picture is for: `ListView::remap_colors` leaves row styles alone.
    say("sysop", "mine is amber. it has been amber since 2003");

    let mut chats = BTreeMap::new();
    chats.insert(
        PUBLIC_CHAT,
        ChatRoom {
            name: "Public Chat".to_string(),
            members: users.iter().map(|u| u.user_id).collect(),
            rows,
            topic: "themes, and what they do to a window that is already open".to_string(),
            topic_by: "sysop".to_string(),
            joined: true,
        },
    );

    let mut st = ServerState::new(id, "127.0.0.1", 10600);
    st.label = "The Sample Board (127.0.0.1:10600)".to_string();
    st.name = "The Sample Board".to_string();
    st.description = "a board that exists to be photographed".to_string();
    st.link = LinkState::Up;
    st.status = "4 users online".to_string();
    st.users = users;
    st.chats = chats;
    st
}

fn user(id: u32, name: &str, fg: [u8; 3], bg: [u8; 3], status: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.to_string(),
        status: status.to_string(),
        foreground: fg,
        background: bg,
        ..Default::default()
    }
}
