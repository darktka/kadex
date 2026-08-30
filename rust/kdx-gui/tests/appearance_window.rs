//! The Appearance picker, driven through the **real input path**, over the
//! vendor's own `.hap` files.
//!
//! # What this is actually testing
//!
//! Not the parser — `kdx-ui`'s own tests build a `.hap` from the layout written
//! down in `hap.rs` and check it field by field. What is new here is the
//! *wiring*, and the wiring has joints that can each be wrong while everything
//! still compiles and the window still looks fine:
//!
//! 1. **A theme that is set but not walked.** A widget copies the colours it
//!    needs out of the theme when it is BUILT. Setting `Ui`'s theme and
//!    forgetting `theme::retheme` leaves every window that is already open
//!    half-changed — chrome drawn from the live theme moves, a label that was
//!    handed `text_dim` two minutes ago does not. So the test reads a colour off
//!    a label in a window the picker did not build and that nothing rebuilds.
//!
//! 2. **A theme that depends on what was worn before it.** `hap::to_theme`
//!    takes a base theme and overwrites what it derives from the palette.
//!    Today it happens to write EVERY colour, so layering is already
//!    idempotent — the test below was checked against a build that applies each
//!    `.hap` over the live theme instead of over the default, and it passes
//!    there too. It is kept as the guard on that: the day `to_theme` leaves one
//!    colour alone, wearing A then B stops equalling wearing B, and this is what
//!    notices. The client passes `Theme::default()` for the same reason — so the
//!    result never *depends* on a property of `to_theme` that nothing enforces.
//!
//! 3. **A choice that is not remembered, or is remembered as the wrong thing.**
//!    The settings file holds a path and the next run reads it, so the test
//!    starts a second client over the same home and looks at what it is wearing.
//!
//! And one rule that is not a joint: **a theme that will not load must leave the
//! client wearing the one it has.** Half a `.hap` is a palette with no colours
//! in it, and there is no way back out of a window whose controls have become
//! invisible.
//!
//! # `vendor/` is gitignored, so some of these skip
//!
//! The hundred-odd appearances live in the vendor's install, which this
//! repository does not redistribute. Each test that needs one prints a line and
//! returns when the directory is absent; the ones that do not need it — the
//! default, the unreadable file, the missing folder, the setting that no longer
//! resolves — run everywhere.

use std::path::{Path, PathBuf};

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::theme::Theme;
use kdx_ui::widgets::{find, widget_mut, Label, MouseButton, TextField};
use kdx_ui::{Color, Event, Point, Rect, WidgetId};

const WIN: WidgetId = ids::APPEARANCE_WIN;
const A_FOLDER: WidgetId = WIN + 0x01;
const A_LOOK: WidgetId = WIN + 0x02;
const A_LIST: WidgetId = WIN + 0x03;
const A_STATUS: WidgetId = WIN + 0x04;
const A_USE: WidgetId = WIN + 0x05;
const A_DEFAULT: WidgetId = WIN + 0x06;
const A_CLOSE: WidgetId = WIN + 0x07;

/// The column the two anchor colours are printed in — the last of four.
const COLOURS: usize = 3;

/// The connect box's hint line — a `Label` built with `text_dim`, in a window
/// the picker did not build and nothing rebuilds. See `witness`.
const CONNECT_HINT: WidgetId = ids::CONNECT_WIN + 0x22;

/// The vendor's Appearances folder, if this machine has one.
fn vendor_dir() -> Option<PathBuf> {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../vendor/KDX Suite_mac/.KDX Suite.app/Contents/SharedSupport/prefix/drive_c/\
         KDX Client/Appearances",
    );
    d.is_dir().then_some(d)
}

fn home(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../target/test-home")
        .join(name);
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    kdx_gui::store::set_root(Some(d.clone()));
    d
}

fn fresh_ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(1.0);
    ui.set_clock(Some(0.0));
    ui
}

/// A client with no connection. **The connect box is left open on purpose**: it
/// is the witness a retheme has to reach, so closing it would throw away the
/// only window on screen that the picker neither built nor rebuilds.
fn client(name: &str) -> (Ui, Client, PathBuf) {
    let root = home(name);
    let mut ui = fresh_ui();
    let c = Client::new_headless(&mut ui, Args::default());
    (ui, c, root)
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

fn double_click_row(c: &mut Client, ui: &mut Ui, row: usize) {
    let r = rect_of(ui, WIN, A_LIST);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    for _ in 0..2 {
        let mut ev: Vec<Event> = Vec::new();
        ui.mouse_move(WIN, p, &mut ev);
        ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
        c.on_frame(ui, &ev);
    }
}

fn set_field(ui: &mut Ui, id: WidgetId, text: &str) {
    let w = ui.windows_mut().window_mut(WIN).expect("window");
    widget_mut::<TextField>(w.content_mut(), id)
        .expect("a field")
        .set_value(text);
}

fn label_text(ui: &Ui, id: WidgetId) -> String {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, id)
        .expect("widget")
        .as_any()
        .downcast_ref::<Label>()
        .expect("a label")
        .text()
        .to_string()
}

fn rows(ui: &Ui) -> Vec<Vec<String>> {
    let w = ui.windows().window(WIN).expect("window");
    find(&w.content, A_LIST)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView")
        .rows()
        .iter()
        .map(|r| r.iter().map(|cell| cell.as_str().to_string()).collect())
        .collect()
}

/// The colour a label **built before the theme changed** is still carrying.
///
/// This is the whole point of `retheme`, and the connect box is the right place
/// to read it: it was built at startup, the picker did not make it, and — unlike
/// the sidebar, which `set_theme` rebuilds outright — nothing puts it back
/// together. If this moves, the walk really did go over the other windows.
fn witness(ui: &Ui) -> Option<Color> {
    let w = ui.windows().window(ids::CONNECT_WIN)?;
    find(&w.content, CONNECT_HINT)?
        .as_any()
        .downcast_ref::<Label>()?
        .given_color()
}

/// Open the picker the way a person does: the Commands button, then the item.
fn picker(name: &str) -> (Ui, Client, PathBuf) {
    let (mut ui, mut c, root) = client(name);
    assert!(
        witness(&ui).is_some(),
        "the connect box's hint line is the witness these tests read; \
         it must exist and must carry a colour of its own"
    );
    pick_command(&mut c, &mut ui, |l| l == "Appearance\u{2026}");
    assert!(
        ui.windows().window(WIN).is_some(),
        "Appearance\u{2026} opened nothing"
    );
    (ui, c, root)
}

/// Open the Commands menu from the sidebar and pick the first item the
/// predicate accepts, by pressing on it where it actually is.
fn pick_command(c: &mut Client, ui: &mut Ui, want: impl Fn(&str) -> bool) {
    let scale = ui.user_scale();
    click(c, ui, ids::SIDEBAR_WIN, ids::sb_item(0));
    // Rebuilt from the same `Facts` the client used, so the y below is the y of
    // the item in the menu that is actually open.
    let items = kdx_gui::menu::commands_menu(&kdx_gui::menu::Facts {
        servers: &[],
        active: None,
        scale,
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
        if !it.is_separator() && found.is_none() && want(&it.label) {
            found = Some(y + step / 2);
        }
        y += step;
    }
    let y = found.expect("no item in the Commands menu matched");
    let mut ev: Vec<Event> = Vec::new();
    ui.measure_popup();
    ui.popup_move(Point::new(20, y), &mut ev);
    ui.popup_down(Point::new(20, y), MouseButton::Primary, &mut ev);
    c.on_frame(ui, &ev);
}

/// Point the picker at a folder and press Look.
fn look_at(c: &mut Client, ui: &mut Ui, dir: &Path) {
    set_field(ui, A_FOLDER, &dir.to_string_lossy());
    click(c, ui, WIN, A_LOOK);
}

fn settings_text(root: &Path) -> String {
    std::fs::read_to_string(root.join("settings.conf")).unwrap_or_default()
}

/// The first row whose face colour is not the default theme's, so that an
/// assertion about a colour changing is about the walk and not about a theme
/// that happens to agree with the one already on.
fn a_different_one(listed: &[Vec<String>]) -> usize {
    let plain = Theme::default().body.to_hex();
    listed
        .iter()
        .position(|r| !r[COLOURS].starts_with(&plain))
        .expect("at least one appearance differs from the default")
}

// =============================================================================

/// The command is live, and it opens the window on `~/.kdx/appearances`.
#[test]
fn opens_from_the_commands_menu() {
    let (ui, _c, root) = picker("appearance-open");
    let folder = {
        let w = ui.windows().window(WIN).expect("window");
        find(&w.content, A_FOLDER)
            .expect("the folder field")
            .as_any()
            .downcast_ref::<TextField>()
            .expect("a TextField")
            .value()
            .to_string()
    };
    assert_eq!(
        PathBuf::from(folder),
        root.join("appearances"),
        "the picker should open on the client's own appearances folder"
    );
    // Nothing is in it, and the window says so rather than showing an empty box.
    assert!(
        label_text(&ui, A_STATUS).contains("no .hap files"),
        "status was {:?}",
        label_text(&ui, A_STATUS)
    );
}

/// A folder that does not exist is not an error — it is an empty list, and its
/// one row is a message that cannot be worn.
#[test]
fn a_missing_folder_lists_nothing() {
    let (mut ui, mut c, _root) = picker("appearance-missing");
    look_at(&mut c, &mut ui, Path::new("/no/such/folder/anywhere"));
    assert_eq!(rows(&ui).len(), 1, "one row, and it is the message");
    assert_eq!(rows(&ui)[0][0], "(no .hap files in that folder)");
    let before = ui.theme().theme_values();
    double_click_row(&mut c, &mut ui, 0);
    assert_eq!(
        ui.theme().theme_values(),
        before,
        "double-clicking the \"nothing here\" line changed the theme"
    );
}

/// The vendor's hundred, listed.
#[test]
fn lists_the_vendors_appearances() {
    let Some(dir) = vendor_dir() else {
        println!("skipped: no vendor/ appearances on this machine");
        return;
    };
    let (mut ui, mut c, _root) = picker("appearance-list");
    look_at(&mut c, &mut ui, &dir);
    let listed = rows(&ui);
    assert!(
        listed.len() > 50,
        "expected the vendor's set, got {} rows",
        listed.len()
    );
    // Four columns: name, author, the first line of the description, and the
    // two colours. The author and the description are each empty in plenty of
    // files — 71 of the 108 name no author at all — so neither can be asserted
    // per row; that they are not the SAME column is what the corpus check in
    // `kdx-ui`'s own tests covers.
    for row in &listed {
        assert_eq!(row.len(), 4, "four columns: {row:?}");
        assert!(!row[0].is_empty(), "an appearance with no name: {row:?}");
        assert_eq!(
            row[COLOURS].matches('#').count(),
            2,
            "the colours column should show two: {:?}",
            row[COLOURS]
        );
    }
    assert!(
        listed.iter().any(|r| !r[1].is_empty()),
        "not one of them named an author"
    );
    assert!(
        listed.iter().any(|r| !r[2].is_empty()),
        "not one of them carried a description"
    );
    assert!(
        label_text(&ui, A_STATUS).contains("double-click"),
        "status was {:?}",
        label_text(&ui, A_STATUS)
    );
}

/// Wearing one moves a window that was already open, and is remembered.
#[test]
fn wearing_one_moves_what_is_already_open() {
    let Some(dir) = vendor_dir() else {
        println!("skipped: no vendor/ appearances on this machine");
        return;
    };
    let (mut ui, mut c, root) = picker("appearance-wear");
    look_at(&mut c, &mut ui, &dir);
    let before_theme = ui.theme().theme_values();
    let before_witness = witness(&ui);

    let listed = rows(&ui);
    let row = a_different_one(&listed);
    double_click_row(&mut c, &mut ui, row);

    assert_ne!(
        ui.theme().theme_values(),
        before_theme,
        "wearing {:?} changed no value",
        listed[row][0]
    );
    // **The joint.** The connect box was built before any of this happened.
    assert_ne!(
        witness(&ui),
        before_witness,
        "the theme changed but a window that was already open did not: \
         retheme never reached it"
    );
    assert!(
        label_text(&ui, A_STATUS).starts_with("wearing "),
        "status was {:?}",
        label_text(&ui, A_STATUS)
    );
    // Remembered, as a path, in the settings file.
    let conf = settings_text(&root);
    let line = conf
        .lines()
        .find(|l| l.starts_with("appearance = "))
        .expect("the settings file should name the appearance")
        .to_string();
    let path = line.trim_start_matches("appearance = ");
    assert!(
        path.ends_with(".hap") && Path::new(path).is_file(),
        "the setting should be the file's own path: {line:?}"
    );
}

/// `Use Selected` wears the row that is selected — the same as a double-click,
/// by the other road.
#[test]
fn use_selected_wears_the_selected_row() {
    let Some(dir) = vendor_dir() else {
        println!("skipped: no vendor/ appearances on this machine");
        return;
    };
    let (mut ui, mut c, _root) = picker("appearance-use");
    look_at(&mut c, &mut ui, &dir);
    let listed = rows(&ui);
    let row = a_different_one(&listed);
    // One click selects; it must not wear anything on its own.
    let before = ui.theme().theme_values();
    let r = rect_of(&ui, WIN, A_LIST);
    let h = ui.theme().row_h;
    let p = Point::new(r.x + 20, r.y + h + 1 + row as i32 * h + h / 2);
    let mut ev: Vec<Event> = Vec::new();
    ui.mouse_move(WIN, p, &mut ev);
    ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);
    assert_eq!(
        ui.theme().theme_values(),
        before,
        "selecting a row wore it; only Use Selected and a double-click should"
    );

    click(&mut c, &mut ui, WIN, A_USE);
    assert_ne!(ui.theme().theme_values(), before, "Use Selected wore nothing");
    assert!(label_text(&ui, A_STATUS).starts_with("wearing "));
}

/// Wearing A then B is the same as wearing B.
///
/// Not a joint that is currently loose — see the note at the top of this file:
/// `to_theme` writes every colour, so this holds whichever base the client
/// passes. It is the guard on that continuing to be true.
#[test]
fn a_theme_is_worn_over_the_default_not_over_the_last_one() {
    let Some(dir) = vendor_dir() else {
        println!("skipped: no vendor/ appearances on this machine");
        return;
    };
    let (mut ui, mut c, _root) = picker("appearance-layer");
    look_at(&mut c, &mut ui, &dir);
    let listed = rows(&ui);
    let a = 0;
    let b = listed
        .iter()
        .position(|x| x[COLOURS] != listed[a][COLOURS])
        .expect("two appearances that differ");

    double_click_row(&mut c, &mut ui, b);
    let b_alone = ui.theme().theme_values();

    // Back to the default, then A, then B.
    click(&mut c, &mut ui, WIN, A_DEFAULT);
    double_click_row(&mut c, &mut ui, a);
    double_click_row(&mut c, &mut ui, b);

    assert_eq!(
        ui.theme().theme_values(),
        b_alone,
        "wearing {:?} then {:?} is not the same as wearing {:?} alone",
        listed[a][0],
        listed[b][0],
        listed[b][0]
    );
}

/// `KDX Default` puts everything back, repaints what is open, and forgets the
/// setting.
#[test]
fn the_default_button_puts_it_back() {
    let Some(dir) = vendor_dir() else {
        println!("skipped: no vendor/ appearances on this machine");
        return;
    };
    let (mut ui, mut c, root) = picker("appearance-default");
    look_at(&mut c, &mut ui, &dir);
    let plain = witness(&ui);
    let listed = rows(&ui);
    let row = a_different_one(&listed);
    double_click_row(&mut c, &mut ui, row);
    assert_ne!(witness(&ui), plain);
    assert!(settings_text(&root).contains("appearance = "));

    click(&mut c, &mut ui, WIN, A_DEFAULT);
    assert_eq!(
        ui.theme().theme_values(),
        Theme::default().theme_values(),
        "Kadex Default did not restore the theme"
    );
    assert_eq!(
        witness(&ui),
        plain,
        "Kadex Default did not repaint what was already open"
    );
    assert!(
        !settings_text(&root).contains("appearance = "),
        "the settings file still names an appearance:\n{}",
        settings_text(&root)
    );
    assert_eq!(label_text(&ui, A_STATUS), "wearing the Kadex default");
}

/// The choice survives a restart — which is the only thing the setting is for.
#[test]
fn the_choice_is_worn_again_next_run() {
    let Some(dir) = vendor_dir() else {
        println!("skipped: no vendor/ appearances on this machine");
        return;
    };
    let (mut ui, mut c, root) = picker("appearance-restart");
    look_at(&mut c, &mut ui, &dir);
    let listed = rows(&ui);
    let row = a_different_one(&listed);
    double_click_row(&mut c, &mut ui, row);
    let worn = ui.theme().theme_values();
    let name = listed[row][0].clone();
    drop((ui, c));

    // A second client over the SAME home, with nothing open anywhere.
    kdx_gui::store::set_root(Some(root.clone()));
    let mut ui2 = fresh_ui();
    let _c2 = Client::new_headless(&mut ui2, Args::default());
    assert_eq!(
        ui2.theme().theme_values(),
        worn,
        "the second run did not put {name:?} back on"
    );
    // And the window the second run built came up in it, rather than in the
    // default and then needing a walk it never got.
    assert_ne!(
        witness(&ui2),
        Some(Theme::default().text_dim),
        "the second run built its windows in the default colours"
    );
}

/// A file that is not a readable `.hap` leaves the client wearing what it has.
///
/// **This is the one that matters most.** There is no way back out of a window
/// whose controls have become invisible, so a theme that will not load must
/// change nothing at all.
#[test]
fn an_unreadable_file_changes_nothing() {
    let (mut ui, mut c, root) = picker("appearance-bad");
    let dir = root.join("bad");
    std::fs::create_dir_all(&dir).unwrap();
    // Three ways to not be an appearance: wrong magic; right magic and nothing
    // else; right magic with a colour table that points off the end.
    std::fs::write(dir.join("not-at-all.hap"), b"this is not a theme").unwrap();
    std::fs::write(dir.join("stub.hap"), b"HAPa").unwrap();
    let mut truncated = b"HAPa".to_vec();
    truncated.extend_from_slice(&[0u8; 64]);
    truncated[0x10..0x14].copy_from_slice(&0xFFFF_FF00u32.to_be_bytes());
    truncated[0x14..0x18].copy_from_slice(&0xFFFF_FF00u32.to_be_bytes());
    std::fs::write(dir.join("truncated.hap"), &truncated).unwrap();

    let before = ui.theme().theme_values();
    let seen = witness(&ui);
    look_at(&mut c, &mut ui, &dir);

    // `list_appearances` skips what it cannot read, so all three are gone and
    // the list says so rather than offering a row that cannot be used.
    assert_eq!(rows(&ui).len(), 1, "rows were {:?}", rows(&ui));
    assert_eq!(rows(&ui)[0][0], "(no .hap files in that folder)");
    double_click_row(&mut c, &mut ui, 0);
    assert_eq!(ui.theme().theme_values(), before, "the theme moved");
    assert_eq!(witness(&ui), seen, "the windows moved");
    assert!(
        !settings_text(&root).contains("appearance = "),
        "an unreadable file was remembered"
    );
}

/// A remembered path that has stopped resolving is **kept**, not deleted, and
/// the client comes up in the default rather than not at all.
#[test]
fn a_setting_that_no_longer_resolves_is_kept() {
    let root = home("appearance-gone");
    std::fs::write(
        root.join("settings.conf"),
        "name = tester\nappearance = /volumes/that/are/not/mounted/Blue.hap\n",
    )
    .unwrap();
    let mut ui = fresh_ui();
    let mut c = Client::new_headless(&mut ui, Args::default());
    assert_eq!(
        ui.theme().theme_values(),
        Theme::default().theme_values(),
        "a theme that would not load was worn anyway"
    );
    // Said out loud rather than swallowed.
    let status = {
        let w = ui.windows().window(ids::SIDEBAR_WIN).expect("the sidebar");
        find(&w.content, ids::SB_STATUS)
            .expect("the status line")
            .as_any()
            .downcast_ref::<Label>()
            .expect("a Label")
            .text()
            .to_string()
    };
    assert!(
        status.contains("appearance"),
        "the status line said {status:?}"
    );
    // And the setting is still there after a save: the volume may be mounted
    // tomorrow. Changing the text size is the cheapest way to make the client
    // write its settings file without going anywhere near the appearance code
    // — and it goes through the menu, so it is a save a person could cause.
    pick_command(&mut c, &mut ui, |l| l.contains("Larger ("));
    assert!(
        settings_text(&root).contains("/volumes/that/are/not/mounted/Blue.hap"),
        "the unresolvable setting was dropped on the next save:\n{}",
        settings_text(&root)
    );
}

/// Close puts the window away.
#[test]
fn close_puts_it_away() {
    let (mut ui, mut c, _root) = picker("appearance-close");
    click(&mut c, &mut ui, WIN, A_CLOSE);
    assert!(ui.windows().window(WIN).is_none(), "Close left it open");
}

/// `Use Selected` with nothing selected does nothing.
#[test]
fn use_selected_with_no_selection_is_harmless() {
    let (mut ui, mut c, root) = picker("appearance-nosel");
    let before = ui.theme().theme_values();
    click(&mut c, &mut ui, WIN, A_USE);
    assert_eq!(ui.theme().theme_values(), before);
    assert!(!settings_text(&root).contains("appearance = "));
}
