//! The transfers window's artifacts, written to `captures/rust12/`.
//!
//! Headless — no window, no event loop, no display server and **no network**.
//! It builds a `Vec<Transfer>` by hand, opens the real [`xferwin::open`] on a
//! real `Ui`, and renders through the same `RasterSurface` the client draws
//! with, so what comes out is what a person would see. Run with
//!
//! ```text
//! cargo run -p kdx-gui --example shot_transfers
//! ```
//!
//! **The hard case, not the happy one** (app contract §7). Every overflow in
//! this project has been found by a person looking at a screen, so the pictures
//! are of the things that overflow:
//!
//! * `gui-transfers` — a download and an upload both mid-percent, a **255-byte
//!   file name** (the most a §6.3 length byte can declare), a failed transfer
//!   whose whole sentence is longer than the Status column, and a finished one.
//! * `gui-transfers-narrow` — the same list with the window dragged to the
//!   smallest size it allows, which is where the five columns, the note line
//!   and the button row all fail at once if they are going to.
//! * `gui-transfers-empty` — the `(no transfers yet)` placeholder, which is the
//!   state the window is in the first time anybody opens it.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;

use kdx_gui::transfer::{Dir, Phase, Transfer};
use kdx_gui::xferwin;
use kdx_ui::app::Ui;

fn out(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust12");
    let _ = std::fs::create_dir_all(&dir);
    dir.join(format!("{name}.png"))
}

fn ui_at(scale: f32) -> Ui {
    // The LOGICAL screen, whatever the scale. `Ui::new` used to take a pixel
    // size, which is why this was multiplied; it takes the screen the windows
    // are placed on now, and a logical pixel is the same pixel at every scale.
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    // A fixed clock: a golden whose content depends on when it was taken is not
    // a golden.
    ui.set_clock(Some(0.0));
    ui
}

fn one(id: u64, dir: Dir, name: &str, size: u64, done: u64, phase: Phase) -> Transfer {
    let mut t = Transfer::new(
        id,
        1,
        dir,
        name.to_string(),
        vec![name.to_string()],
        PathBuf::from("/Users/somebody/KDX-Downloads").join(name),
        size,
    );
    t.done.store(done, Ordering::Relaxed);
    t.phase = phase;
    t
}

/// Five transfers, chosen so that nothing in the window is drawn at its easy
/// size.
fn sample() -> Vec<Transfer> {
    vec![
        one(
            1,
            Dir::Down,
            "Haxial KDX 1.620 installer.dmg",
            418_654_720,
            113_246_208,
            Phase::Running,
        ),
        one(2, Dir::Up, "holiday photo.png", 2_411_522, 1_996_800, Phase::Running),
        // 255 bytes is the most §6.3's `u8` length can declare, so it is the
        // longest name a listing can ever hand this window.
        one(
            3,
            Dir::Down,
            &"a-very-long-file-name-".repeat(11),
            65_537,
            65_537,
            Phase::Done,
        ),
        one(
            4,
            Dir::Down,
            "minutes.rtf",
            200_003,
            94_208,
            Phase::Failed(
                "the server sent 94208 of the 200003 bytes it promised and then stopped".to_string(),
            ),
        ),
        one(5, Dir::Up, "notes.txt", 4_096, 1_024, Phase::Cancelled),
    ]
}

fn main() {
    // --- the ordinary size, with an extraordinary list ----------------------
    let mut ui = ui_at(1.0);
    let ts = sample();
    let mut ev = Vec::new();
    let win = xferwin::open(&mut ui, &ts, &mut ev);
    // The note line as the shell would set it, from a selected row.
    xferwin::set_status(&mut ui, win, &xferwin::note_for(&ts[3]));
    ui.render_sheet(Some(&out("gui-transfers")));

    // --- dragged to the smallest size the window allows ---------------------
    //
    // Through `Window::resize`, which is what the window manager's own drag calls, so
    // `reflow` runs exactly as it would under the mouse — and then through
    // `xferwin::relayout`, which is what the shell calls on `WindowResized`.
    // Both, in that order, because they do different halves: reflow makes the
    // list the main area and grows it, moves the note and the buttons down
    // with it, and lets `ListView::on_stretch` widen the last column; relayout
    // hands the note line the width it now has.
    //
    // Taking this picture with only the first half is how `relayout` came to
    // exist at all: the note kept `open`'s 548-pixel budget inside a 388-pixel
    // panel, so it ran under the window frame and was cut mid-path by the
    // content clip instead of ending in an ellipsis.
    {
        if let Some(w) = ui.windows_mut().window_mut(win) {
            w.resize(400, 170);
        }
        xferwin::relayout(&mut ui, win);
        ui.render_sheet(Some(&out("gui-transfers-narrow")));
    }

    // --- nothing at all -----------------------------------------------------
    let mut ui = ui_at(1.0);
    let mut ev = Vec::new();
    xferwin::open(&mut ui, &[], &mut ev);
    ui.render_sheet(Some(&out("gui-transfers-empty")));

    println!("wrote {}", out("gui-transfers").display());
    println!("wrote {}", out("gui-transfers-narrow").display());
    println!("wrote {}", out("gui-transfers-empty").display());
}
