//! Does this platform's `set_visible(false)` actually hide a window?
//!
//! A probe and not a test: it needs a display server, so it can only ever be
//! run by hand — `cargo run -p kdx-ui --example visibility_probe`. It exists
//! because the answer decides how `App::reconcile` docks a window, and because
//! "the window stayed on screen" is a bug report that no headless test in this
//! workspace can reproduce.
use winit::application::ApplicationHandler;
use winit::event::WindowEvent;
use winit::event_loop::{ActiveEventLoop, EventLoop};
use winit::window::{Window, WindowId};

#[derive(Default)]
struct Probe {
    win: Option<Window>,
    step: u32,
}

impl ApplicationHandler for Probe {
    fn resumed(&mut self, el: &ActiveEventLoop) {
        let w = el
            .create_window(Window::default_attributes().with_title("kdx visibility probe"))
            .expect("a window");
        println!("backend       : {:?}", std::env::var("XDG_SESSION_TYPE"));
        println!("is_visible()  : {:?}   (None means the platform does not report it)", w.is_visible());
        self.win = Some(w);
    }

    fn window_event(&mut self, el: &ActiveEventLoop, _: WindowId, ev: WindowEvent) {
        if let WindowEvent::RedrawRequested = ev {
            self.step += 1;
            let Some(w) = self.win.as_ref() else { return };
            match self.step {
                2 => {
                    w.set_visible(false);
                    println!("after set_visible(false): is_visible() = {:?}", w.is_visible());
                }
                40 => {
                    println!("--- it should have been gone for the last second ---");
                    w.set_visible(true);
                    println!("after set_visible(true) : is_visible() = {:?}", w.is_visible());
                }
                80 => el.exit(),
                _ => {}
            }
            w.request_redraw();
        }
    }
}

fn main() {
    let el = EventLoop::new().expect("an event loop");
    el.run_app(&mut Probe::default()).expect("run");
}
