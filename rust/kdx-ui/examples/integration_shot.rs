//! The integration artifact: every module of the toolkit drawing at once.
//!
//! Slice 5 was built by seven agents against one contract, each with their own
//! golden. A golden per file proves each file draws what its author meant; it
//! does not prove the seven fit together. This example is the picture that
//! does: a `Desktop` from `window.rs` holding `Window`s whose chrome it draws,
//! containing `Button`s, `Label`s, `TextField`s and a `CheckBox` from
//! `widgets.rs`, a `ListView` and a `TextArea` from `list.rs`, all measured by
//! `text.rs`, drawn through `surface.rs` into `raster.rs`'s buffer, coloured by
//! `theme.rs`, and written out as a PNG by hand.
//!
//! Headless on purpose: no window, no event loop, no display server. Run with
//!
//! ```text
//! cargo run -p kdx-ui --example integration_shot
//! ```

use std::rc::Rc;

use kdx_ui::list::{Column, ListView, RowStyle, TextArea};
use kdx_ui::surface::IndexedImage;
use kdx_ui::widgets::{Button, CheckBox, Label, MenuIcon, MenuItem, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Anchor, Color, Point, Rect, Theme, Widget};

fn main() {
    let out = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust8/ours-11-toolkit-desktop.png");
    let th = Theme::default();

    let mut ui = kdx_ui::app::Ui::new(720, 480);
    *ui.theme_mut() = th.clone();
    // A fixed clock, so the picture is the same every time it is made: the
    // flashing title bar below is a function of `now`.
    ui.set_clock(Some(0.0));

    let desk = ui.desktop_mut();

    // --- a users window: a list with rows, and buttons under it -------------
    let mut users = Window::new(
        1,
        Rect::new(14, 12, 330, 250),
        "Users - kdx.example.org",
        &th,
    );
    {
        // A 16x16 flat user icon, the shape KDX ships: a head and shoulders.
        let icon = Rc::new(IndexedImage::new(
            16,
            16,
            (0..256)
                .map(|i| {
                    let (x, y): (i32, i32) = (i % 16, i / 16);
                    let head = (x - 8).pow(2) + (y - 5).pow(2) < 12;
                    let body = y > 9 && (x - 8).abs() < 6 - (15 - y);
                    if head || body {
                        1u8
                    } else {
                        0u8
                    }
                })
                .collect(),
            vec![None, Some(Color(0x00_CC44))],
        ));

        let mut lv = ListView::new(
            10,
            Rect::new(8, 8, 314, 150),
            vec![
                Column::new("Nickname", 150),
                Column::new("Class", 90),
                Column::new("Idle", 50),
            ],
            &th,
        )
        .row_h(18);
        lv.set_rows(
            vec![
                vec!["Alice".into(), "Administrator".into(), "0".into()],
                vec!["Bob".into(), "User".into(), "12".into()],
                vec!["carol".into(), "User".into(), "3".into()],
                vec![
                    "a nickname much too long for its column".into(),
                    "Guest".into(),
                    "120".into(),
                ],
                vec!["dave".into(), "User".into(), "7".into()],
            ],
            vec![
                RowStyle {
                    icon: Some(icon),
                    fg: Some(Color(0xFF_5555)),
                    ..RowStyle::default()
                },
                RowStyle::default(),
                RowStyle::default(),
                RowStyle::default(),
                RowStyle::default(),
            ],
        );
        lv.set_sort(Some(2)); // sorted by Idle, numerically: 0, 3, 7, 12, 120
        lv.set_selected(Some(2));
        users.content_mut().base_mut().add(Box::new(lv));

        users.content_mut().base_mut().add(Box::new(
            Button::new(11, Point::new(8, 166), 80, "Message", &th).default(true),
        ));
        users.content_mut().base_mut().add(Box::new(Button::new(
            12,
            Point::new(96, 166),
            80,
            "Info",
            &th,
        )));
        users.content_mut().base_mut().add(Box::new(
            CheckBox::new(13, Point::new(184, 168), "Show idle", &th)
                .checked(true)
                .width(120),
        ));
        users.content_mut().base_mut().add(Box::new(
            Label::new(14, Point::new(8, 200), "5 users online")
                .color(th.text_dim)
                .anchor(Anchor::West),
        ));
    }
    let users_id = desk.add_window(users);

    // --- a chat window: wrapped text and a headerless log -------------------
    let mut chat = Window::new(2, Rect::new(360, 40, 340, 300), "Chat", &th);
    {
        let mut log = ListView::new(
            20,
            Rect::new(8, 8, 324, 150),
            vec![Column::new("", 300)],
            &th,
        )
        .headers(false);
        log.set_rows(
            vec![
                vec!["Alice: has anyone got the 1.4 build?".into()],
                vec!["Bob: I mirrored it last night".into()],
                vec!["carol: link please".into()],
                vec!["Bob: it is in Uploads/kdx".into()],
                vec!["Alice: thanks".into()],
            ],
            vec![
                RowStyle {
                    fg: Some(Color(0xFF_8800)),
                    plain_upto: 7, // "Alice: " stays plain; what she said is styled
                    ..RowStyle::default()
                },
                RowStyle::default(),
                RowStyle::default(),
                RowStyle::default(),
                RowStyle::default(),
            ],
        );
        chat.content_mut().base_mut().add(Box::new(log));

        // The wrapped-text requirement: a paragraph too wide for its box, with
        // the caret sitting in the middle of it.
        let mut entry = TextArea::new(21, Rect::new(8, 166, 324, 76)).submit_on_enter(true);
        entry.set_text(
            "the quick brown fox jumps over the lazy dog, and this line is \
             deliberately far too long to fit across the box in one go",
        );
        entry.on_focus(true);
        entry.set_caret(0, 30);
        chat.content_mut().base_mut().add(Box::new(entry));

        chat.content_mut().base_mut().add(Box::new(
            Button::new(22, Point::new(252, 250), 80, "Send", &th).default(true),
        ));
    }
    let chat_id = desk.add_window(chat);

    // --- a small login window, flashing for attention -----------------------
    let mut login = Window::new(3, Rect::new(120, 292, 250, 130), "Connect", &th)
        .minimizable(false)
        .maximizable(false);
    {
        login.content_mut().base_mut().add(Box::new(
            Label::new(30, Point::new(8, 16), "Login:").color(th.text),
        ));
        login.content_mut().base_mut().add(Box::new(
            TextField::new(31, Point::new(78, 8), 152, &th).text("tim"),
        ));
        login.content_mut().base_mut().add(Box::new(
            Label::new(32, Point::new(8, 44), "Password:").color(th.text),
        ));
        login.content_mut().base_mut().add(Box::new(
            TextField::new(33, Point::new(78, 36), 152, &th)
                .text("hunter2")
                .secret(true),
        ));
        login.content_mut().base_mut().add(Box::new(
            Button::new(34, Point::new(150, 76), 80, "Connect", &th).default(true),
        ));
    }
    let login_id = desk.add_window(login);
    // Asking for attention: the title bar flashes.
    //
    // 17, not a round 30, and the number matters. `Desktop::draw` decrements
    // every flash counter BEFORE it paints, and `Window::paint` shows the flash
    // colour only while `(flash / 8) % 2 == 0` — so a counter of 30 paints at
    // 29, which is the DARK half of the cycle and looks exactly like a window
    // that is not flashing at all. My first version used 30 and the picture
    // quietly showed nothing; 17 paints at 16 and is on. The same trap as the
    // indicator lamp's two "different" phases 0.2 s apart.
    if let Some(w) = desk.window_mut(login_id) {
        w.flash = 17;
    }

    // Chat is on top and active; the others are not.
    let mut ev = Vec::new();
    desk.raise_window(chat_id, &mut ev);

    // A popup menu, because it is the one thing drawn above every window.
    desk.open_menu(
        Point::new(430, 120),
        vec![
            MenuItem::new("Send Message", 0x1001).icon(MenuIcon::Chat),
            MenuItem::new("Get Info", 0x1002).icon(MenuIcon::Info),
            MenuItem::separator(),
            MenuItem::new("Disconnect User", 0x1003).icon(MenuIcon::Delete),
            MenuItem::new("Ban User", 0x1004).disabled(),
        ],
    );

    let _ = users_id;

    let buf = ui.render_once(Some(&out));
    println!(
        "wrote {} ({}x{}, hash 0x{:016x})",
        out.display(),
        buf.w,
        buf.h,
        buf.hash()
    );

    // The same desktop at 2x, which is the picture that catches a logical /
    // physical mix-up: the layouts are never touched, the surface scales, and
    // the desktop is told how much room that leaves in LOGICAL pixels. Every
    // window must sit where it did, twice the size, with nothing reflowed.
    let out2 = out.with_file_name("ours-12-toolkit-desktop-2x.png");
    // A 1440x960 buffer at scale 2 leaves exactly the same 720x480 LOGICAL
    // desktop, which is the HiDPI case: a Retina display gets a bigger buffer
    // and the client is simply drawn larger. Scaling inside the SAME buffer
    // instead would be the text-size setting, and that is a different picture —
    // it leaves the desktop only 360x240 logical pixels and the windows
    // genuinely do not fit.
    ui.set_pixel_size(1440, 960);
    ui.set_scale(2.0);
    // Put the flash back where the first frame found it. `Desktop::draw`
    // decrements it, so drawing the scene twice would otherwise show the two
    // shots on opposite halves of the flash cycle and invite the reader to
    // think the scaling had changed something it had not.
    if let Some(w) = ui.desktop_mut().window_mut(login_id) {
        w.flash = 17;
    }
    let buf2 = ui.render_once(Some(&out2));
    println!(
        "wrote {} ({}x{}, hash 0x{:016x})",
        out2.display(),
        buf2.w,
        buf2.h,
        buf2.hash()
    );
}
