//! Where does a context menu actually appear?
//!
//! The third of the platform probes, and the one that answers the bug report
//! "context menus open in the middle of the screen instead of where they
//! belong". What it measures is not the position — this program cannot see the
//! screen either — but whether the menu is a **separate toplevel** at all,
//! which is the thing that goes wherever the compositor likes:
//!
//! ```text
//! cargo run -p kdx-ui --example menu_probe &
//! for i in $(seq 1 8); do
//!     sleep 1; printf '%s ' "$(hyprctl clients -j | grep -c '"class": "menu_probe"')"
//! done
//! ```
//!
//! One window opens, and at about two seconds a short menu opens on it. On a
//! platform that can place a window the menu is its own toplevel and the count
//! goes 1 → 2, which is right there because the placement is honoured. On
//! Wayland the same second toplevel used to appear and land in the middle of
//! the screen; now the menu is drawn inside its owner and the count stays 1.
use kdx_ui::app::{App, Next};
use kdx_ui::widgets::MenuItem;
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect};

fn main() {
    let mut app = App::new(1000, 700);
    let w = app
        .ui_mut()
        .windows_mut()
        .add_window(Window::new(1, Rect::new(60, 60, 420, 380), "menu probe"));

    let mut ticks = 0u32;
    let mut opened = false;
    app.run_with(move |ui, _events| {
        ticks += 1;
        if ticks == 120 && !opened {
            opened = true;
            let items = vec![
                MenuItem::new("Get Info…", 1),
                MenuItem::new("Download", 2),
                MenuItem::new("Rename…", 3),
                MenuItem::new("Delete", 4),
            ];
            // Deliberately not near an edge: this probe is about which surface
            // the menu is on, not about the clamp.
            ui.windows_mut().open_menu(w, Point::new(80, 90), items);
            println!("menu opened on the window at (80, 90)");
        }
        if ticks == 600 {
            return Next::Exit;
        }
        Next::Continue
    })
    .expect("run");
}
