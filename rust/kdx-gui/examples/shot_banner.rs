//! The two pictures this slice adds, drawn from **a real server's bytes**.
//!
//! ```text
//! cargo run -p kdx-gui --example shot_banner
//! ```
//!
//! Headless — no window, no event loop, no display server, no socket. It builds
//! the real [`Client`], pushes a captured `101 User List` and a captured
//! `106 Server Icon` through the client's own `Sender<Inbound>`, and renders
//! through the same `RasterSurface` the client paints with.
//!
//! # Why captured bytes and not built ones
//!
//! `tests/headless_client.rs` photographs synthetic icons and a synthetic
//! banner, because a golden must not depend on a file that a fresh clone might
//! not have. That makes it a good regression test and a bad piece of evidence:
//! synthetic pixels prove the *blit* and nothing about whether the **header
//! reading** is right. §6.1's own history is the argument — two mistakes that
//! cancelled in the header size left every icon on the board with a perfect
//! silhouette and every colour shifted by one entry, and what settled it was
//! rendering them and looking. So this example draws:
//!
//! * `gui-banner` — the whole client with `captures/public/server-106.bin` in
//!   the sidebar and `captures/public/user-101.bin`'s users in the list. If the
//!   banner reads *"higher intellect @ altexxanetworks"* the header reading is
//!   right; if it is confetti with the right silhouette, `+0x05` has been read
//!   as the palette count instead of the count minus one.
//! * `gui-banner-strip` — the banner alone at 1x and at 4x, over a strip of its
//!   own palette, because 152x40 at 1x is small enough to hide a one-entry
//!   shift from a tired reader.
//!
//! Both are skipped, with a printed line and a zero exit, when the captures are
//! not in the checkout.

use std::path::{Path, PathBuf};

use kdx_gui::banner::{self, SERVER_ICON};
use kdx_gui::session::{self, Inbound, LinkState, NetEvent, ServerId};
use kdx_gui::shell::Client;
use kdx_gui::state::ServerState;
use kdx_gui::Args;
use kdx_net::messages;
use kdx_ui::app::Ui;
use kdx_ui::raster::{Buffer, RasterSurface};
use kdx_ui::text::FontBank;
use kdx_ui::{Anchor, Color, Point, Rect, Surface, Theme};

const SERVER: ServerId = 1;

fn out(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust13");
    let _ = std::fs::create_dir_all(&d);
    d.join(format!("{name}.png"))
}

fn capture(rel: &str) -> Option<Vec<u8>> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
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

fn main() {
    let (Some(icon106), Some(list101)) = (
        capture("public/server-106.bin"),
        capture("public/user-101.bin"),
    ) else {
        return;
    };

    // A home of this example's own, always: without it the client writes a
    // settings file and conversation logs into the person's real `~/.kdx`, and
    // the picture would contain whatever history is on the machine.
    let scratch = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/shot-banner-home");
    let _ = std::fs::remove_dir_all(&scratch);
    let _ = std::fs::create_dir_all(&scratch);
    kdx_gui::store::set_root(Some(scratch));

    // --- the whole client ---------------------------------------------------
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    let mut c = Client::new_headless(&mut ui, Args::default());

    let (link, rx) = session::fake_link(SERVER);
    std::mem::forget(rx); // dropping it makes the handle report itself dead
    let mut st = ServerState::new(SERVER, "kdx.example.org", 10600);
    st.link = LinkState::Up;
    c.attach_for_test(st, link);

    let send = |c: &Client, ev| {
        c.sender()
            .send(Inbound {
                server: SERVER,
                ev,
            })
            .ok();
    };
    send(
        &c,
        NetEvent::Opened {
            host: "kdx.example.org".into(),
            port: 10600,
        },
    );
    send(
        &c,
        NetEvent::ServerInfo {
            name: "higher intellect".into(),
            description: String::new(),
        },
    );
    // The 101 exactly as it arrived, through the real parser — icons and all.
    let users = messages::parse_user_list(&list101).users;
    println!(
        "101: {} users, {} of them with an icon",
        users.len(),
        users.iter().filter(|u| u.icon.is_some()).count()
    );
    send(&c, NetEvent::Users(users));
    // And the 106 as a raw frame, which is how it arrives: `kdx-net` decodes
    // 100..=109 and skips this one.
    send(
        &c,
        NetEvent::Frame {
            msgtype: SERVER_ICON,
            payload: icon106.clone(),
        },
    );
    c.on_frame(&mut ui, &[]);
    ui.render_sheet(Some(&out("gui-banner")));
    println!("wrote {}", out("gui-banner").display());

    // --- the banner on its own ---------------------------------------------
    let b = banner::decode(&icon106).expect("a 106");
    let th = Theme::default();
    let mut buf = Buffer::new(700, 300);
    {
        let mut bank = FontBank::new();
        let mut s = RasterSurface::new(&mut buf, &mut bank, 1.0);
        s.fill(Rect::new(0, 0, 700, 300), th.body);
        let label = |s: &mut RasterSurface, x: i32, y: i32, t: &str| {
            s.text(Point::new(x, y), t, th.text, th.font, Anchor::West);
        };
        label(
            &mut s,
            16,
            20,
            &format!(
                "106 Server Icon, {}x{} at {}bpp, {} palette entries",
                b.w(),
                b.h(),
                b.bpp,
                b.image.palette.len()
            ),
        );
        s.fill(Rect::new(16, 34, b.w() as i32 + 2, b.h() as i32 + 2), th.chrome);
        s.blit_indexed(Point::new(17, 35), &b.image, 1, 1);
        label(&mut s, 16 + b.w() as i32 + 24, 54, "1x");

        s.blit_indexed(Point::new(16, 90), &b.image, 4, 1);
        label(&mut s, 16, 264, "4x, and the palette below");

        // The palette, in order. A one-entry shift is obvious as a break in a
        // ramp long before it is obvious in the picture.
        for (i, c) in b.image.palette.iter().enumerate() {
            let x = 16 + i as i32 * 20;
            s.fill(Rect::new(x, 274, 18, 18), c.unwrap_or(Color(0)));
        }
    }
    let _ = buf.write_png(&out("gui-banner-strip"));
    println!("wrote {}", out("gui-banner-strip").display());
}
