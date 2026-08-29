//! `kdx-gui` — the KDX client, as a library.
//!
//! Everything the client is lives here; `src/main.rs` is the binary and does
//! three things — read a command line, open a window, and forward ticks to
//! [`shell::Client::on_frame`].
//!
//! # Why there is a library at all
//!
//! The slice-6 contract's §1 layout lists three integration tests
//! (`tests/headless_client.rs`, `tests/session_live.rs`,
//! `tests/markdown_vectors.rs`) and one example (`examples/shot.rs`). An
//! integration test and an example link against a crate's **library**, not
//! against its binary: a bin-only crate has no `kdx_gui::` for them to name, so
//! all four were unbuildable. A bin-only crate also warns `never used` for
//! every public item the binary itself does not happen to call, which would
//! have meant either dead-code allowances scattered through six files or a
//! client whose modules exist only insofar as `main` reaches them.
//!
//! So the modules are declared here, `main.rs` says `use kdx_gui::…`, and the
//! rule for anyone adding a file to `src/` is one line in the list below —
//! **a module that is not declared is not compiled, and it does not warn.**
//!
//! # The shape of it
//!
//! ```text
//!   ids        every WidgetId and menu action. No logic, no allocation.
//!    ^
//!   session    the worker thread and the two message types. No widget.
//!   state      ServerState and the tables. No widget, no socket.
//!   store      ~/.kdx: settings, the address book's file, the history log.
//!    ^
//!   markdown   the port of impl/kdxui/markdown.py. No socket.
//!   text       measuring, wrapping, chat-line composition. No socket.
//!   menu       every popup the client can open, and what a pick means.
//!    ^
//!   serverwin  the server window   connect  the connect box   book  the book
//!   files news newspost pm transfer xferwin icon identity   slice 7's windows
//!   fileops    the browser's writes: name, destination, delete, search
//!   info       Get Info, for an item (409) and for a person (152)
//!   folderacl  §7.8 Folder Access — the per-folder ACL editor
//!   admin      kick and ban (150), broadcast (154), empty trash (421)
//!   rooms      the chat-room list and its three boxes   chatwin  one room
//!   newsgroup  New, Edit and Delete on a newsgroup — §7.6's two masks
//!   banner     §6.1a's 106, decoded. No widget, no socket.
//!    ^
//!   shell      Client: the windows, the sidebar, the registry, on_frame
//! ```
//!
//! The dependency direction is one-way and must stay so: `session` and `state`
//! never `use kdx_ui`; `markdown`, `text` and `serverwin` never
//! `use kdx_net::conn`; `shell` is the only file that owns the `WindowSet`.

use std::path::PathBuf;

pub mod accounts;
pub mod admin;
pub mod appearance;
pub mod audio;
pub mod audio_mac;
pub mod audio_win;
pub mod banner;
pub mod book;
pub mod call;
pub mod chatwin;
pub mod chattabs;
pub mod connect;
pub mod desktop;
pub mod fileops;
pub mod files;
pub mod folderacl;
pub mod gate;
pub mod hlsession;
pub mod icon;
pub mod info;
pub mod identity;
pub mod ids;
pub mod local;
pub mod markdown;
pub mod menu;
pub mod mixer;
pub mod monitors;
pub mod news;
pub mod newsgroup;
pub mod newspost;
pub mod pm;
pub mod roomedit;
pub mod rooms;
pub mod serverwin;
pub mod session;
pub mod shell;
pub mod state;
pub mod sounds;
pub mod store;
pub mod text;
pub mod trackerwin;
pub mod trackers;
pub mod transfer;
pub mod upnp;
pub mod upnpwin;
pub mod voicewin;
pub mod wordmark;
pub mod xferwin;

// =============================================================================
// What a command line amounts to
// =============================================================================

/// Everything the command line can tell the client, already checked.
///
/// This is the whole seam between `main.rs` and [`shell::Client::new`], and the
/// fields are deliberately *what was asked for* rather than *what will happen*:
/// every one of them is an `Option`, and `None` means "the settings file, or
/// the window's own default, decides". `Client::new` is the only place that
/// knows what those are, so it is the only place the precedence is written.
///
/// It lives in the library rather than beside the parser that fills it because
/// `shell.rs` names it and `shell.rs` is in the library. `main.rs` still owns
/// the parsing; this is only the result of it.
///
/// [`Default`] is derived so a test can build one with `..Args::default()`
/// without the flag parser.
#[derive(Clone, Debug, Default)]
pub struct Args {
    /// `--connect HOST[:PORT]`, already split and with the port defaulted.
    ///
    /// Its meaning is "fill the connect window in and press Connect", not
    /// "dial": pressing the button is what makes the screenshots and the live
    /// test go down the same road a person does, rather than down a second one
    /// that could quietly diverge from it.
    pub connect: Option<(String, u16)>,
    /// Which protocol `--connect` named: `hotline://host` is Hotline, a bare
    /// address KDX (`connect::parse_target`). Meaningless without `connect`.
    pub protocol: session::Protocol,
    /// `--login L`. Left empty by default on purpose — see `connect.rs` on why
    /// the Python's pre-filled `admin` is wrong for a shipped client.
    pub login: Option<String>,
    /// `--password P`. In the clear on a command line, and the help says so.
    pub password: Option<String>,
    /// `--name N`, the name other people see (`100 Set Identity`). The settings
    /// file supplies it when this is `None`.
    pub name: Option<String>,
    /// `--scale S`, the text size. Applied by `Client::new`, which is where the
    /// settings file's own `scale` is read and therefore the only place that
    /// can say which of the two wins.
    pub scale: Option<f32>,
    /// `--trace PATH`. Installs `Conn::set_trace` on every session worker, which
    /// writes `dir opcode name len hex` per frame — `kdx_gui.py::_trace_writer`,
    /// ported. A debugging artefact, not a log.
    pub trace: Option<PathBuf>,
}
