//! The server banner: §6.1a's 106, from the wire to the sidebar.
//!
//! Three things are proved here and nowhere else.
//!
//! **The header reading is right.** `banner.rs`'s own unit tests build their
//! blocks, so they prove the parser is self-consistent and nothing about
//! whether it agrees with a real server. This file decodes
//! `captures/public/server-106.bin` — the 6,188-byte banner §6.1a's `CONFIRMED`
//! line is written from — and asserts the one number the two readings of that
//! section disagree about: whether `+0x05` is the palette count or the count
//! minus one. Under the stale reading the palette is 33 entries and the picture
//! comes out with every colour shifted by one; under the corrected one it is
//! 34, the last of them a grey belonging to the ramp its neighbours are part
//! of, and the banner reads *"higher intellect @ altexxanetworks"*. See the
//! report: protocol.md §6.1a still carries the stale table, and §6.1's own
//! correction note says outright that it should not.
//!
//! **A 106 reaches the sidebar, and only the right one does.** Through the real
//! `Client::on_frame`, from the real `Sender<Inbound>`, as a raw
//! `NetEvent::Frame` — because that is how it arrives: `kdx-net` decodes
//! 100..=109 and skips 106, so there is no typed variant to fake.
//!
//! **A banner this client will not draw does not blank the one it is drawing.**
//! Which is the property a hostile board would go looking for.
//!
//! No socket is opened by anything in this file.

use std::path::{Path, PathBuf};

use kdx_gui::banner::{self, SERVER_ICON};
use kdx_gui::session::{self, Inbound, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::widgets::{find, Icon as IconView};

// =============================================================================
// Fixtures
// =============================================================================

fn home(name: &str) {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home/banner")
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

/// `captures/` is gitignored and only some of it is committed with `git add -f`,
/// so a test that needs a capture prints SKIP and passes when it is absent —
/// `kdx_net::tracker`'s own rule, and the reason a fresh clone is not a red
/// build.
fn capture(rel: &str) -> Option<Vec<u8>> {
    let path: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures")
        .join(rel);
    match std::fs::read(&path) {
        Ok(b) => Some(b),
        Err(_) => {
            println!("SKIP: {} is not in this checkout", path.display());
            None
        }
    }
}

/// A synthetic banner: `w` x `h`, 8bpp, `entries` colours, every pixel index 1.
fn block(w: u8, h: u8, entries: u8) -> Vec<u8> {
    let mut b = vec![1u8, w, h, 8, 0, entries - 1];
    for i in 0..entries {
        b.extend_from_slice(&[i, 0x20, 0x40]);
    }
    b.extend(vec![1u8; w as usize * h as usize]);
    b
}

fn attach(c: &mut Client, ui: &mut Ui, id: ServerId, host: &str, port: u16) {
    let (link, rx) = session::fake_link(id);
    // Kept alive: dropping the receiver makes the handle report itself dead.
    std::mem::forget(rx);
    let mut st = ServerState::new(id, host, port);
    st.link = session::LinkState::Up;
    c.attach_for_test(st, link);
    push(c, id, NetEvent::Opened { host: host.to_string(), port });
    c.on_frame(ui, &[]);
}

fn push(c: &Client, id: ServerId, ev: NetEvent) {
    c.sender().send(Inbound { server: id, ev }).unwrap();
}

fn send_banner(c: &mut Client, ui: &mut Ui, id: ServerId, payload: Vec<u8>) {
    push(
        c,
        id,
        NetEvent::Frame {
            msgtype: SERVER_ICON,
            payload,
        },
    );
    c.on_frame(ui, &[]);
}

/// What the sidebar is showing: `(banner is visible, wordmark is visible,
/// banner size)`.
fn sidebar(ui: &Ui) -> (bool, bool, (usize, usize)) {
    let w = ui.windows().window(ids::SIDEBAR_WIN).expect("the sidebar");
    let icon = find(&w.content, ids::SB_BANNER).expect("the banner widget");
    let shown = icon.base().visible;
    let size = icon
        .as_any()
        .downcast_ref::<IconView>()
        .map(|i| (i.image().w, i.image().h))
        .expect("an Icon");
    let logo = find(&w.content, ids::SB_LOGO).expect("the wordmark");
    // A picture, not a Label. The wordmark used to be `Label("K D X")` and is
    // now `wordmark::image` — drawn from the theme, in the same `IconView`
    // shape the server's banner uses, so the swap below has one kind of thing
    // on both sides of it.
    assert!(
        logo.as_any().downcast_ref::<IconView>().is_some(),
        "the wordmark must be a drawn picture"
    );
    (shown, logo.base().visible, size)
}

// =============================================================================
// The bytes
// =============================================================================

/// The real 106, read the way §6.1's correction says to read it.
#[test]
fn the_public_banner_decodes_to_152x40_with_34_colours() {
    let Some(bytes) = capture("public/server-106.bin") else {
        return;
    };
    assert_eq!(bytes.len(), 6188, "the capture §6.1a is written from");
    let b = banner::decode(&bytes).expect("a 106");
    assert_eq!(b.version, banner::VERSION);
    assert_eq!((b.w(), b.h()), (152, 40), "Haxial's stated banner size");
    assert_eq!(b.bpp, 8);

    // THE assertion. `+0x05` is 33; the palette is 34 entries, so the three
    // bytes §6.1a's table calls padding are the last colour. They are
    // `(143, 143, 143)` — a grey in the same ramp as entries 25..33 and not the
    // `00 00 00` padding would be.
    assert_eq!(bytes[5], 33, "the count byte");
    assert_eq!(b.image.palette.len(), 34, "which is one MORE than the byte");
    assert_eq!(
        b.image.palette[33],
        Some(kdx_ui::theme::Color::rgb(143, 143, 143)),
        "the last entry is a colour, not padding"
    );

    // And a pixel really does use it: under the stale reading index 33 would be
    // past the end of the palette and would draw as a hole.
    assert!(
        b.image.pixels.contains(&33),
        "the highest index has to be in use, or this proves nothing"
    );
    assert!(b.image.at(0, 0).is_some(), "no hole in the corner");
    assert!(banner::fits(&b), "152x40 goes in a 162x52 panel");
}

/// Every pixel of the real banner indexes a colour that exists. A banner none of
/// whose indices were out of range under BOTH readings would not distinguish
/// them; this asserts the property that made the correction visible.
#[test]
fn no_pixel_of_the_public_banner_is_a_hole() {
    let Some(bytes) = capture("public/server-106.bin") else {
        return;
    };
    let b = banner::decode(&bytes).expect("a 106");
    let holes = b
        .image
        .pixels
        .iter()
        .filter(|&&v| b.image.palette.get(v as usize).copied().flatten().is_none())
        .count();
    assert_eq!(holes, 0, "{holes} pixels index past a 34-entry palette");
}

// =============================================================================
// The sidebar
// =============================================================================

#[test]
fn a_106_replaces_the_wordmark_and_a_disconnect_does_not() {
    home("a_106_replaces_the_wordmark");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);

    assert!(!sidebar(&ui).0, "no 106 yet, so no banner");
    assert!(sidebar(&ui).1, "and the wordmark is up");

    send_banner(&mut c, &mut ui, 1, block(152, 40, 34));
    let (shown, wordmark, size) = sidebar(&ui);
    assert!(shown, "the banner is drawn");
    assert!(!wordmark, "and the wordmark is not — never both");
    assert_eq!(size, (152, 40));

    // A dropped link does not take the picture away: the window, the transcript
    // and the state all outlive the socket, and so does this.
    push(&c, 1, NetEvent::Closed { why: String::new() });
    c.on_frame(&mut ui, &[]);
    assert!(sidebar(&ui).0, "the banner survives the disconnect");
}

/// The sidebar belongs to whichever server it ACTS on. A background board's
/// banner changes its own state and nothing on screen.
#[test]
fn a_second_server_does_not_take_the_first_ones_banner() {
    home("a_second_server_does_not_take_it");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);
    send_banner(&mut c, &mut ui, 1, block(152, 40, 34));
    assert_eq!(sidebar(&ui).2, (152, 40));

    // A second connection becomes the active one — `attach_for_test` sets it,
    // as `dial` does — so ITS banner is what the sidebar shows, and the first
    // server's is still in the first server's state.
    attach(&mut c, &mut ui, 2, "10.0.0.9", 10600);
    assert!(!sidebar(&ui).0, "server 2 has sent no 106");
    assert!(sidebar(&ui).1, "so the wordmark is back");
    send_banner(&mut c, &mut ui, 2, block(100, 30, 4));
    assert_eq!(sidebar(&ui).2, (100, 30), "and now server 2's");

    assert_eq!(
        c.server(1).and_then(|s| s.banner.as_ref()).map(|b| b.w()),
        Some(152),
        "server 1 kept its own"
    );
}

/// The bound that keeps a server off the ten buttons: nothing clips a `Panel`'s
/// children, so a banner bigger than the well is refused and the wordmark
/// stays.
#[test]
fn a_banner_too_big_for_the_panel_is_refused_and_changes_nothing() {
    home("a_banner_too_big_is_refused");
    let mut ui = ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    attach(&mut c, &mut ui, 1, "127.0.0.1", 10600);

    send_banner(&mut c, &mut ui, 1, block(240, 90, 4));
    assert!(!sidebar(&ui).0, "240x90 would paint over Commands");
    assert!(sidebar(&ui).1);
    assert!(c.server(1).and_then(|s| s.banner.as_ref()).is_none());

    // A good one, then a bad one: the good one stays. A server that could blank
    // its own banner with a malformed second 106 could blank it at will.
    send_banner(&mut c, &mut ui, 1, block(152, 40, 34));
    assert_eq!(sidebar(&ui).2, (152, 40));
    send_banner(&mut c, &mut ui, 1, vec![1, 255, 255, 8, 0, 0, 9, 9, 9]);
    assert_eq!(sidebar(&ui).2, (152, 40), "a broken 106 changes nothing");
    send_banner(&mut c, &mut ui, 1, block(240, 90, 4));
    assert_eq!(sidebar(&ui).2, (152, 40), "nor does one that will not fit");
}

/// Nothing a peer can put in a 106 costs a frame. The numbers that decide how
/// much work a decode is are both bytes, and the length check comes before any
/// buffer is sized from them.
#[test]
fn a_thousand_hostile_banners_are_cheap() {
    let t = std::time::Instant::now();
    for i in 0..1000u32 {
        // A header claiming the biggest picture a `u8` pair can, with nothing
        // behind it; and a truncation at every length of a real one.
        let _ = banner::decode(&[1, 255, 255, 8, 0, 255]);
        let good = block(152, 40, 34);
        let n = (i as usize * 7) % good.len();
        let _ = banner::decode(&good[..n]);
    }
    let ms = t.elapsed().as_millis();
    assert!(ms < 1000, "a thousand refusals took {ms} ms");
}
