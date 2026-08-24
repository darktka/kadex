//! The whole client against a real server: connect, appear in the user list,
//! type a line, click Send, and see it come back.
//!
//! `tests/session_live.rs` proves the **worker** talks to a KDX server.
//! `tests/headless_client.rs` proves the **client** routes clicks and inbound
//! events correctly, with the socket replaced by a channel. Neither one proves
//! the two halves are joined, and that join is the whole point of a vertical
//! slice — so this drives [`Client`] itself, with `session::dial` underneath it
//! opening a real TCP connection, and clicks going in through
//! [`Ui::mouse_down`] exactly as the winit shell delivers them.
//!
//! **The server is `kdxd` from this repository, on `127.0.0.1`, on a port the
//! kernel chose.** A public KDX server is read-only and is never a test target;
//! nothing here would be better for talking to one.
//!
//! If `kdxd` has not been built, this prints `SKIP` and returns — *a missing
//! fixture is not a broken port*, which is the same answer `kdx-proto`'s
//! capture test, `kdx-net`'s live test and `session_live.rs` all give.
//!
//! # What cannot be tested here
//!
//! That a window appears. `winit` needs a display and the test machine may not
//! have an unlocked one; everything below the window — the layout, the routing,
//! the socket, the frames — is what this covers, and `App::run_with` (CR-1) is
//! four lines above it.

use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use kdx_gui::shell::Client;
use kdx_gui::{ids, store, Args};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, Key, Mods, MouseButton};
use kdx_ui::{Event, Point, Rect};

/// How long to wait for any one thing to arrive. Generous: a loaded CI machine
/// starting a process and doing a handshake is slow, and a flaky test is worse
/// than a slow one.
const PATIENCE: Duration = Duration::from_secs(10);

// =============================================================================
// The fixture
// =============================================================================

/// Kill the daemon however the test ends — including on a failed assert, which
/// unwinds. Without this a failure leaves a `kdxd` holding a port.
struct Daemon(Child);

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `target/<profile>/kdxd`, found relative to this test binary
/// (`target/debug/deps/live_client-…` -> `../kdxd`).
fn kdxd_path() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let p = exe
        .parent()?
        .parent()?
        .join(if cfg!(windows) { "kdxd.exe" } else { "kdxd" });
    p.exists().then_some(p)
}

/// Start it on a kernel-chosen port and read that port off its stderr.
fn start(log: &mut String) -> Option<(Daemon, u16)> {
    let path = kdxd_path()?;
    let mut child = Command::new(path)
        .args([
            "--listen",
            "127.0.0.1:0",
            "--admin",
            "admin",
            "--admin-password",
            "adminpass",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let err = child.stderr.take()?;
    let mut daemon = Daemon(child);

    let mut reader = BufReader::new(err);
    let deadline = Instant::now() + PATIENCE;
    let mut line = String::new();
    while Instant::now() < deadline {
        line.clear();
        if reader.read_line(&mut line).ok()? == 0 {
            break;
        }
        log.push_str("  kdxd: ");
        log.push_str(line.trim_end());
        log.push('\n');
        if let Some(rest) = line.split("started on 127.0.0.1:").nth(1) {
            let port: u16 = rest
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()?;
            // The rest of its stderr is drained on a thread, so a chatty daemon
            // cannot fill its pipe and block itself mid-session.
            std::thread::spawn(move || {
                let mut sink = String::new();
                while reader.read_line(&mut sink).unwrap_or(0) > 0 {
                    sink.clear();
                }
            });
            let _ = &mut daemon;
            return Some((daemon, port));
        }
    }
    None
}

// =============================================================================
// Driving the client
// =============================================================================

fn ui() -> Ui {
    let mut ui = Ui::new(1024, 768);
    ui.set_clock(Some(0.0));
    ui
}

/// Tick the client until `done` answers true, or give up.
///
/// This is `about_to_wait`'s loop with the sleep made explicit: `on_frame` is
/// called on **every** tick, whether or not anything arrived, which is the
/// property that makes correctness independent of the [`kdx_ui::app::Waker`].
fn pump_until(
    c: &mut Client,
    ui: &mut Ui,
    what: &str,
    mut done: impl FnMut(&Client, &Ui) -> bool,
) -> bool {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        c.on_frame(ui, &[]);
        if done(c, ui) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    eprintln!("gave up waiting for {what}");
    false
}

/// One widget's rect in its WINDOW's client coordinates. No window position and
/// no frame border to add: input is per window now and the content panel is
/// `(0, 0, w, h)`.
fn abs_rect(ui: &Ui, win: kdx_ui::WidgetId, id: kdx_ui::WidgetId) -> Rect {
    let w = ui.windows().window(win).expect("window");
    find(&w.content, id).expect("widget").base().rect
}

/// What one server window's status label says — where the announced name and
/// the link state live now that the title is the stable `Chat: host:port`.
fn status_of(ui: &Ui, s: kdx_gui::session::ServerId) -> String {
    let Some(w) = ui.windows().window(ids::server_win(s)) else {
        return String::new();
    };
    find(&w.content, ids::srv_status(s))
        .and_then(|w| w.as_any().downcast_ref::<kdx_ui::widgets::Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

fn rows(ui: &Ui, list: kdx_ui::WidgetId, server: kdx_gui::session::ServerId) -> Vec<String> {
    let Some(w) = ui.windows().window(ids::server_win(server)) else {
        return Vec::new();
    };
    find(&w.content, list)
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .map(|lv| {
            lv.rows()
                .iter()
                .map(|r| r[0].as_str().to_string())
                .collect()
        })
        .unwrap_or_default()
}

// =============================================================================
// The test
// =============================================================================

/// Log in, be seen, say something, and see it come back.
#[test]
fn the_client_logs_into_our_own_kdxd_and_holds_a_conversation() {
    let mut log = String::from(
        "kdx-gui against kdxd from this tree: the whole client, real socket,\n\
         real widgets, no window.\n\n",
    );

    let Some((_daemon, port)) = start(&mut log) else {
        println!("SKIP: no kdxd beside this test binary — `cargo build -p kdx-server` first");
        return;
    };
    log.push_str(&format!("\nkdxd is on 127.0.0.1:{port}\n"));

    // A `~/.kdx` of this test's own. Without it the client writes its history
    // and its settings into the person's real home directory.
    let home = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/test-home/live_client");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();
    store::set_root(Some(home.clone()));

    let mut ui = ui();
    // Exactly what `main.rs` builds from
    //   kdx-gui --connect 127.0.0.1:PORT --login admin --password adminpass --name integrator
    // and `--connect` means "fill the box in and press Connect", so the dial
    // below goes down the same road a person's click does.
    let mut c = Client::new_headless(
        &mut ui,
        Args {
            connect: Some(("127.0.0.1".to_string(), port)),
            login: Some("admin".to_string()),
            password: Some("adminpass".to_string()),
            name: Some("integrator".to_string()),
            ..Args::default()
        },
    );

    // --- 1. the handshake --------------------------------------------------
    assert!(
        pump_until(&mut c, &mut ui, "the server window", |_, ui| ui
            .windows()
            .window(ids::server_win(1))
            .is_some()),
        "the client never opened a window for the connection"
    );
    let title = ui
        .windows()
        .window(ids::server_win(1))
        .unwrap()
        .title
        .clone();
    log.push_str(&format!("connected; the window is titled {title:?}\n"));
    assert!(
        !kdx_gui::connect::is_open(&ui),
        "the connect box stayed open"
    );

    // 105 arrives only after a 100 has been seen (§7.1), so a title carrying
    // the server's own name is evidence the identity went out.
    assert!(
        pump_until(&mut c, &mut ui, "105 Server Info", |c, _| c
            .server(1)
            .is_some_and(|s| !s.name.is_empty())),
        "no 105 arrived"
    );
    log.push_str(&format!(
        "the server calls itself {:?}\n",
        c.server(1).unwrap().name
    ));

    // --- 2. we are in the user list ----------------------------------------
    assert!(
        pump_until(&mut c, &mut ui, "our own nick", |_, ui| rows(
            ui,
            ids::user_list(1),
            1
        )
        .iter()
        .any(|n| n == "integrator")),
        "we never appeared in the user list: {:?}",
        rows(&ui, ids::user_list(1), 1)
    );
    log.push_str(&format!(
        "the user list on screen: {:?}\n",
        rows(&ui, ids::user_list(1), 1)
    ));

    // --- 3. say something, by typing it and clicking Send ------------------
    //
    // Through `Ui`, so the WindowSet does the hit-testing and the focus, and what
    // is exercised is the routing rather than a direct call to a handler.
    let said = "the quick brown fox — **ünïcödé**";
    let entry = abs_rect(&ui, ids::server_win(1), ids::chat_entry(1));
    let win = ids::server_win(1);
    let mut ev: Vec<Event> = Vec::new();
    let p = Point::new(entry.x + 8, entry.y + 8);
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    for ch in said.chars() {
        ui.key(win, Key::Char, Some(ch), Mods::default(), &mut ev);
    }
    c.on_frame(&mut ui, &ev);

    let before = rows(&ui, ids::chat_log(1), 1).len();
    let send = abs_rect(&ui, ids::server_win(1), ids::send_btn(1));
    let mut ev: Vec<Event> = Vec::new();
    let p = Point::new(send.x + 20, send.y + 8);
    ui.mouse_move(win, p, &mut ev);
    ui.mouse_down(win, p, MouseButton::Primary, &mut ev);
    ui.mouse_up(win, p, MouseButton::Primary, &mut ev);
    c.on_frame(&mut ui, &ev);

    // NO LOCAL ECHO. The line must not appear until the server's 208 comes
    // back; a client that echoes and also receives shows every line twice.
    assert_eq!(
        rows(&ui, ids::chat_log(1), 1).len(),
        before,
        "the client echoed its own line locally"
    );
    log.push_str(&format!("sent {said:?}, and nothing was echoed locally\n"));

    // --- 4. and it comes back ----------------------------------------------
    //
    // The markdown is applied on the way in, so what is on screen is
    // `<integrator> the quick brown fox — ünïcödé` with the `**` taken off —
    // the row is the drawn text, not the wire text.
    assert!(
        pump_until(&mut c, &mut ui, "the server's echo", |_, ui| rows(
            ui,
            ids::chat_log(1),
            1
        )
        .iter()
        .any(|t| t.contains("the quick brown fox"))),
        "the line never came back: {:?}",
        rows(&ui, ids::chat_log(1), 1)
    );
    let shown: Vec<String> = rows(&ui, ids::chat_log(1), 1);
    log.push_str("the chat log on screen:\n");
    for r in &shown {
        log.push_str(&format!("  | {r}\n"));
    }
    let line = shown
        .iter()
        .find(|t| t.contains("the quick brown fox"))
        .unwrap();
    assert!(line.starts_with("<integrator> "), "{line}");
    assert!(line.contains("ünïcödé"), "unicode did not survive: {line}");
    assert!(!line.contains("**"), "the markdown was not applied: {line}");

    // --- 5. the history was written, keyed on the ADDRESS -------------------
    let logfile = home
        .join("history")
        .join(store::history_key("127.0.0.1", port))
        .join("Public_Chat.log");
    let written = std::fs::read_to_string(&logfile).unwrap_or_default();
    assert!(
        written.contains("the quick brown fox"),
        "nothing was written to {}: {written:?}",
        logfile.display()
    );
    log.push_str(&format!("\n{}:\n", logfile.display()));
    for l in written.lines() {
        log.push_str(&format!("  | {l}\n"));
    }

    // --- 5a. the picture ----------------------------------------------------
    //
    // The display on the machine this was written on is locked, and macOS 15
    // took away the window-capture API, so a photograph of the running client
    // came back black. This is **the same frame**, drawn by the same code
    // through the same `Ui`, with the softbuffer memcpy at the end replaced by
    // a PNG writer — which is all `App::redraw` does differently. It is a
    // headless render and it is labelled as one; it is not a screenshot.
    let shot = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust9/gui-live-headless.png");
    let _ = std::fs::create_dir_all(shot.parent().unwrap());
    ui.render_sheet(Some(&shot));
    log.push_str(&format!(
        "\nheadless render of this frame: {}\n",
        shot.display()
    ));

    // --- 6. hang up ---------------------------------------------------------
    //
    // Through the Commands menu's own action, which is the path a person takes.
    c.on_frame(
        &mut ui,
        &[Event::new(
            0,
            kdx_ui::EventKind::MenuPicked(ids::act::DISCONNECT),
        )],
    );
    // On the STATUS LINE, not the title. §5: the OS title is
    // `Chat: host:port` and does not move, because a title that narrates is a
    // title `xdotool search --name` cannot find. `serverwin::status_line` is
    // where the announced name and the link state went.
    assert!(
        pump_until(&mut c, &mut ui, "the disconnect", |_, ui| status_of(ui, 1)
            .contains("disconnected")),
        "the window never said it was disconnected"
    );
    assert_eq!(
        ui.windows().window(ids::server_win(1)).map(|w| w.title.clone()),
        Some(format!("Chat: 127.0.0.1:{port}")),
        "the title must be the address, and must not have moved"
    );
    // The window and everything in it STAY. Losing a conversation because the
    // socket went is worse than leaving it there to be read.
    assert!(rows(&ui, ids::chat_log(1), 1)
        .iter()
        .any(|t| t.contains("the quick brown fox")));
    assert!(rows(&ui, ids::chat_log(1), 1)
        .iter()
        .any(|t| t.contains("* disconnected *")));
    log.push_str("\nhung up; the window and its transcript stayed, retitled.\n");

    // The narration is the artifact. Best-effort: a test must not fail because
    // a directory could not be made.
    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/artifacts");
    let _ = std::fs::create_dir_all(&out);
    if let Ok(mut f) = std::fs::File::create(out.join("gui-live.txt")) {
        let _ = f.write_all(log.as_bytes());
    }
    print!("{log}");
}
