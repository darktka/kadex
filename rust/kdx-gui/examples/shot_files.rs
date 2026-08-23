//! The file browser's artifacts: four pictures, written to `captures/rust10/`.
//!
//! Headless — no window, no event loop, no display server and no network. It
//! builds `ServerState`s by hand, opens the real [`files::open`] on a real `Ui`
//! and renders through the same `RasterSurface` the client draws with, so what
//! comes out is what a person would see. Run with
//!
//! ```text
//! cargo run -p kdx-gui --example shot_files
//! ```
//!
//! **Each picture is the hard case, not the happy one** (app contract §7):
//! *every overflow in this project has been found by a person looking at a
//! screen.*
//!
//! * `gui-files` — a stock server root: both share folders with their own
//!   subtypes, an ordinary folder, a tagged binary and an untagged text file,
//!   in the browser's order. This is the picture that says the five icons and
//!   the four columns are what a 401 actually contains.
//! * `gui-files-long` — a 255-byte name (the wire maximum for §6.3's `u8`) and
//!   a 50 000-character one in the same folder, next to a 3 GB size and a name
//!   full of control characters. Every one of those is a peer string, and this
//!   is the picture that says the clip holds and nothing spills into the Size
//!   column.
//! * `gui-files-narrow` — the same window dragged to the smallest size it
//!   allows, where four columns, a path line, a status line and five buttons
//!   all have to fit at once. `Window::reflow` alone gives the spare width to
//!   the LAST column, which here is Kind — five fixed words that do not want
//!   it; this is the picture that says `files::relayout` gave it to Name.
//! * `gui-files-upload` — the upload dialog over the browser, with
//!   `transfer::check_upload_size`'s refusal in it. The sentence has to name
//!   the reason and not only the number, and a picture is the only way to see
//!   whether it fits on the line.

use std::path::{Path, PathBuf};

use kdx_gui::files;
use kdx_gui::session::{LinkState, Secret32, ServerId};
use kdx_gui::state::{Creds, ServerState};
use kdx_net::files::{
    FileItem, FOLDER_SIZE, KIND_FILE, KIND_FOLDER, KIND_SHARE_FOLDER, SUBTYPE_DROP_BOX,
    SUBTYPE_FILE, SUBTYPE_PLAIN_FOLDER, SUBTYPE_UPLOADS,
};
use kdx_ui::app::Ui;

fn out(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust10");
    let _ = std::fs::create_dir_all(&d);
    d.join(format!("{name}.png"))
}

/// A desktop with the clock pinned — the title bar's focus flash and the lamp
/// are functions of `now`, and a picture of an animation is a wish otherwise.
fn fresh_ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

/// A connected server whose 105 has arrived, so Download and Upload are live.
fn server(path: &[&str], listing: Vec<FileItem>, note: Option<String>) -> ServerState {
    let mut st = ServerState::new(1 as ServerId, "kdxd.local", 4000);
    st.name = "Test Board".to_string();
    st.link = LinkState::Up;
    st.path = path.iter().map(|s| s.to_string()).collect();
    st.listing = listing;
    st.listing_note = note;
    st.transfer = Some(Creds {
        master: Secret32::new([0u8; 32]),
        user_id: 41,
        host: "kdxd.local".to_string(),
        port: 4000,
    });
    files::sort_listing(&mut st.listing);
    st
}

fn file(name: &str, size: u64, tag: &str) -> FileItem {
    FileItem {
        size,
        modified: 3_940_000_000_000,
        kind_word: KIND_FILE,
        subtype: if tag.is_empty() { SUBTYPE_FILE } else { 0 },
        name: name.to_string(),
        type_tag: tag.to_string(),
        ..Default::default()
    }
}

fn folder(name: &str, kind_word: u32, subtype: u8) -> FileItem {
    FileItem {
        size: FOLDER_SIZE,
        modified: 3_930_000_000_000,
        kind_word,
        subtype,
        name: name.to_string(),
        ..Default::default()
    }
}

fn main() {
    // --- a stock server root ------------------------------------------------
    let st = server(
        &[],
        vec![
            folder("Uploads [UL]", KIND_SHARE_FOLDER, SUBTYPE_UPLOADS),
            folder("Admin Dropbox [DB]", KIND_SHARE_FOLDER, SUBTYPE_DROP_BOX),
            folder("Public Share", KIND_SHARE_FOLDER, SUBTYPE_PLAIN_FOLDER),
            folder("demos", KIND_FOLDER, SUBTYPE_PLAIN_FOLDER),
            // The container a public server answered with, which was drawn as
            // an unopenable file until `is_folder` was widened to bit 0.
            folder("odd share", 0x0000_0044, SUBTYPE_PLAIN_FOLDER),
            file("readme.txt", 1_842, ""),
            file("kdx-client.dmg", 18_874_368, "exttype/dmg"),
            file("blob.bin", 3_221_225_472, "exttype/bin"),
            file("notes", 0, ""),
        ],
        None,
    );
    let mut ui = fresh_ui();
    let mut ev = Vec::new();
    let win = files::open(&mut ui, &st, &mut ev);
    files::refresh(&mut ui, win, &st);
    ui.render_once(Some(&out("gui-files")));

    // --- the same window at the smallest size it allows ---------------------
    //
    // Through `Window::resize`, which is what the desktop's own drag calls, so
    // `reflow` runs exactly as it would under the mouse; then `relayout`, which
    // is what the shell calls on the `WindowResized` that follows.
    {
        let th = ui.theme().clone();
        if let Some(w) = ui.desktop_mut().window_mut(win) {
            w.resize(360, 220, &th);
        }
        files::relayout(&mut ui, win);
        ui.render_once(Some(&out("gui-files-narrow")));
    }

    // --- every peer string at its worst -------------------------------------
    //
    // 255 bytes is §6.3's own maximum for a name; 50 000 characters is what a
    // hand-built server can send and what `text::clip` has to survive. The
    // control characters are the third hazard: a `\n` in a name would make one
    // row look like two, and a `\t` measures like nothing on screen.
    let long = "\u{263a}".repeat(85); // 255 bytes of three-byte characters
    let huge = format!("{}\n{}", "w".repeat(25_000), "x".repeat(25_000));
    let ctrl = "tab\there\nand a newline\rand a return";
    let st = server(
        &["Uploads [UL]", &long],
        vec![
            file(&long, 255, "exttype/dat"),
            file(&huge, 3_221_225_472, ""),
            file(ctrl, 512, "exttype/bin"),
            folder(&"deep-".repeat(50), KIND_FOLDER, SUBTYPE_PLAIN_FOLDER),
            // No timestamp at all: the cell is EMPTY, not 1 January 1900.
            FileItem {
                size: 42,
                modified: 0,
                kind_word: KIND_FILE,
                subtype: SUBTYPE_FILE,
                name: "no timestamp".to_string(),
                ..Default::default()
            },
        ],
        Some("record 6 of 9 ran past the end of the payload".to_string()),
    );
    let mut ui = fresh_ui();
    let mut ev = Vec::new();
    let win = files::open(&mut ui, &st, &mut ev);
    files::refresh(&mut ui, win, &st);
    ui.render_once(Some(&out("gui-files-long")));

    // --- the upload dialog, refusing ----------------------------------------
    let mut ev = Vec::new();
    let up = files::open_upload(&mut ui, &st, &mut ev);
    let _ = up;
    // `transfer::check_upload_size`'s sentence, in full. It is the picture's
    // whole point: app contract §2.5 requires the refusal to NAME THE REASON,
    // and the reason is the clause at the end.
    files::set_upload_message(
        &mut ui,
        st.id,
        "this build holds an upload in memory twice (\u{a7}7.4 sends a file as one \
         frame), so 64 MiB is the ceiling; the fix is a streaming frame encoder \
         in kdx-net.",
    );
    ui.render_once(Some(&out("gui-files-upload")));

    eprintln!("wrote gui-files, gui-files-narrow, gui-files-long, gui-files-upload");
}
