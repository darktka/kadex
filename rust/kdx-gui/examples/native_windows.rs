//! **Evidence that every KDX window is a real operating-system window.**
//!
//! The vendor's client is not one canvas with windows painted on it. Our own
//! harness finds the vendor's windows with `xdotool search --name` and moves
//! them one at a time, which only works because they are separate top-level
//! windows — and `captures/rustsrv-oracle/download-oracle.txt` line 13 is the
//! list it got back. This example is how that claim is checked against OURS.
//!
//! It runs the **real** client against a **local** `kdxd` — never a public
//! server — opens one window per role through the same `EventKind::MenuPicked`
//! a Commands pick produces, closes one to show that a close is now the
//! operating system's business, and then exits. While it runs, list the
//! process's windows from outside:
//!
//! ```text
//! # Linux
//! xdotool search --pid $(pgrep -f native_windows) getwindowname %@
//! # macOS, which has no xdotool: CGWindowListCopyWindowInfo
//! python3 captures/rustNN/winlist.py native_windows
//! ```
//!
//! Usage:
//!
//! ```text
//! cargo run -p kdx-gui --example native_windows -- 127.0.0.1:10711 admin adminpass
//! ```
//!
//! Every argument is optional; with none it opens the windows that need no
//! server (the sidebar, the connect box, Messages, Transfers, News, the address
//! book) and skips the two that do.
//!
//! It writes its own narration to stdout with a timestamp per step, so the
//! window list taken from outside can be lined up against what the client
//! believed it had open. **The narration is the artifact.**

use std::time::Instant;

use kdx_gui::shell::Client;
use kdx_gui::{ids, Args};
use kdx_ui::app::{App, Next};
use kdx_ui::{Event, EventKind};

/// The screen the client lays out on, and `main.rs`'s own numbers.
const SCREEN_W: u32 = 1024;
const SCREEN_H: u32 = 768;

/// How long to hold each step, so a lister running outside has time to see it.
const STEP_S: f64 = 2.0;

fn main() {
    let mut args = std::env::args().skip(1);
    let addr = args.next();
    let login = args.next();
    let password = args.next();

    let connect = addr.as_ref().and_then(|a| {
        let (h, p) = a.rsplit_once(':')?;
        Some((h.to_string(), p.parse().ok()?))
    });
    if addr.is_some() && connect.is_none() {
        eprintln!("the address must be HOST:PORT");
        std::process::exit(2);
    }

    let mut app = App::new(SCREEN_W, SCREEN_H);
    let waker = app.waker();
    let mut client = Client::new(
        app.ui_mut(),
        Args {
            connect: connect.clone(),
            login,
            password,
            name: Some("native-windows".to_string()),
            ..Default::default()
        },
        waker,
    );

    // The steps, in order. Each is one `MenuPicked` — the event a Commands pick
    // produces — so this drives the client the way a person does rather than
    // calling a builder directly.
    let mut steps: Vec<(&str, u32)> = vec![
        ("Messages", ids::act::MESSAGES),
        ("File Transfers", ids::act::TRANSFERS),
        ("News", ids::act::NEWS),
        ("Address Book", ids::act::ADDRESS_BOOK),
    ];
    if connect.is_some() {
        steps.push(("File Browser", ids::act::FILE_BROWSER));
    }

    let start = Instant::now();
    let mut done = 0usize;
    let mut closed = false;
    let mut finish: Option<f64> = None;

    let r = app.run_with(move |ui, events| {
        let now = start.elapsed().as_secs_f64();
        let mut extra: Vec<Event> = events.to_vec();

        if done < steps.len() && now >= STEP_S * (done + 1) as f64 {
            let (name, act) = steps[done];
            println!("{now:6.2}s  opening {name}");
            extra.push(Event::new(0, EventKind::MenuPicked(act)));
            done += 1;
        } else if done == steps.len() && !closed && now >= STEP_S * (done + 2) as f64 {
            // A close, so the list taken from outside shows one window FEWER.
            // `close_window` is the same call the window menu makes; a real
            // click on the OS close box arrives as `CloseRequested` and ends in
            // the same place.
            println!("{now:6.2}s  closing KDX News");
            let mut ev = Vec::new();
            ui.windows_mut().close_window(kdx_gui::news::WIN, &mut ev);
            extra.extend(ev);
            closed = true;
            finish = Some(now + STEP_S * 2.0);
        }

        let next = client.on_frame(ui, &extra);

        if let Some(t) = finish {
            if now >= t {
                // What the client believes it has, to be read beside what the
                // window server says it has.
                println!("\n{now:6.2}s  the client's own list:");
                for w in ui.windows().iter() {
                    let r = w.rect();
                    println!(
                        "          {:#010x}  {:<40} {:>5},{:<5} {:>4}x{:<4}",
                        w.id(),
                        w.title,
                        r.x,
                        r.y,
                        r.w,
                        r.h
                    );
                }
                return Next::Exit;
            }
        }
        next
    });
    if let Err(e) = r {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
