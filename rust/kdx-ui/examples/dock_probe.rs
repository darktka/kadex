//! Does minimising a window actually take it off the screen?
//!
//! A probe, like `visibility_probe`, for the other half of the same question:
//! that one asks what winit *reports*, this one asks what the compositor
//! *does*. Run it and watch the toplevel list from a shell —
//!
//! ```text
//! cargo run -p kdx-ui --example dock_probe &
//! for i in $(seq 1 10); do
//!     sleep 1; printf '%s ' "$(hyprctl clients -j | grep -c 'dock probe')"
//! done
//! ```
//!
//! Two windows open. At about two seconds one of them is minimised, and from
//! then on the compositor should list **one** (plus the Dock the minimise
//! creates, which is a window in its own right and is titled differently).
//! Before the fix in `App::reconcile` it went on listing both, which is
//! exactly the bug report: "windows minimized to dock remain visible and are
//! listed in the dock anyway".
use kdx_ui::app::{App, Next};
use kdx_ui::window::Window;
use kdx_ui::Rect;

fn main() {
    let mut app = App::new(1000, 700);
    let a = app
        .ui_mut()
        .windows_mut()
        .add_window(Window::new(1, Rect::new(40, 40, 320, 200), "A dock probe"));
    let b = app
        .ui_mut()
        .windows_mut()
        .add_window(Window::new(2, Rect::new(400, 40, 320, 200), "B dock probe"));
    println!("windows: {a} and {b}");

    let mut ticks = 0u32;
    let mut done = false;
    app.run_with(move |ui, _events| {
        ticks += 1;
        if ticks == 120 && !done {
            done = true;
            let mut ev = Vec::new();
            ui.windows_mut().minimize(b, &mut ev);
            println!("minimised B: the compositor should now list one dock probe");
        }
        if ticks == 600 {
            return Next::Exit;
        }
        Next::Continue
    })
    .expect("run");
}
