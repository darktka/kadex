//! The Connect window — everything between "the client is running" and "a
//! worker thread has a socket".
//!
//! A port of `impl/kdx_gui.py::connect_window` and the front half of
//! `_connect_worker`. What is ported: the four fields and their order, the
//! layout, the Cancel/Connect pair, the message line that a failure turns red,
//! and the rule that the button is disabled for as long as a dial is in
//! flight. What is deliberately different is listed under *Divergences*.
//!
//! **This file opens no sockets.** It reads four text fields, decides what they
//! mean, and produces a [`Dial`] — the type `session::dial` takes. The dial
//! itself happens on a worker thread owned by `shell.rs`, which is the whole
//! reason the UI does not lock while connecting: the Python already worked this
//! way (`threading.Thread(target=self._connect_worker, …, daemon=True)`) and
//! its `msg`/`go` widgets came back to the UI thread through `call_soon`. Here
//! the equivalents are [`failed`] and [`close`], called by `shell` from
//! `Client::on_frame` when a `NetEvent::Failed` or `NetEvent::Opened` arrives.
//!
//! # Every entry point is a no-op when the window is closed
//!
//! [`failed`], [`set_message`], [`set_busy`] and [`fill`] all begin by asking
//! the window set for the window and returning if it is not there. That is §10's
//! second lesson applied: *"any new `if the window exists` you write must be in
//! a `refresh`, never in an `apply`."* Nothing in this file holds state — the
//! widgets are the state — so there is no half-updated model to leave behind
//! when somebody closes the box while a connect is in flight.
//!
//! # Divergences from `kdx_gui.py`, each with its reason
//!
//! * **Login and Password start empty.** The Python pre-fills `admin` /
//!   `adminpass`, which is right for the debugging script it was and wrong for
//!   a client somebody runs. Named in the slice-6 contract, §5.
//! * **An empty Login means the server's `guest` ACCOUNT**, not an empty login.
//!   See [`resolve_login`] — this is a correction, not a port.
//! * **The Tracker checkbox.** A tracker is a directory of servers rather than
//!   a server (§7.9a), so ticking it opens the browser instead of a session —
//!   the vendor reaches the same thing through this window's `Type` selector
//!   (§8.2: "Auto-Detect, Server, **Client/DCC**, Tracker, GConsole"). It stood
//!   here as a label reading "a later slice" for six slices, with the space
//!   kept so the layout would not move when it arrived. It has arrived.
//! * **The address is parsed, not `int(port or 10700)`-ed.** The Python turns
//!   `"h:xyz"` into a `ValueError` on a worker thread, where it surfaces as a
//!   traceback and no message in the window. Ported from
//!   `kdx-cli/src/main.rs::parse_server` instead, brackets and all.
//!
//! # What is remembered between runs, and where
//!
//! Nothing typed here is written back. The connect box is a scratch pad; the
//! memory is the address book (`book.rs`, `~/.kdx/addressbook.tsv`), which
//! fills this window through [`fill`] exactly as `_addrbook_connect` does, and
//! the settings file (`store.rs`, `~/.kdx/settings.conf`), which supplies the
//! default Name through [`Identity`]. That is the Python's arrangement too:
//! `connect_window`'s defaults are literals in the source, and the only value
//! it reads from disk is the identity name (`load_identity`, used by
//! `_connect_worker` for `set_identity`).

use kdx_net::messages::Icon;
use kdx_ui::app::Ui;
use kdx_ui::theme::{Color, Theme};
use kdx_ui::widgets::{
    find, widget_mut, Button, CheckBox, Event, EventKind, Label, Panel, TextField, WidgetId,
};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget};

use crate::ids;
use crate::session::{Dial, Protocol};

// =============================================================================
// Ids
// =============================================================================
//
// `ids.rs` owns the window's own id and reserves the block after it ("+ 0x01..
// its children"); the children are named here, beside the code that builds
// them, because nothing outside this file has any business finding a field by
// id. They must still be unique across the WHOLE client, not just this
// window: `WindowSet::window_of` scans every window to route focus.

/// The window itself.
pub const WIN: WidgetId = ids::CONNECT_WIN;

const L_ADDRESS: WidgetId = WIN + 0x01;
const L_LOGIN: WidgetId = WIN + 0x02;
const L_PASSWORD: WidgetId = WIN + 0x03;
const L_NAME: WidgetId = WIN + 0x04;

/// The four fields, in the order `_addrbook_connect` and `tracker_connect`
/// both rely on: Address, Login, Password, Name.
const F_ADDRESS: WidgetId = WIN + 0x11;
const F_LOGIN: WidgetId = WIN + 0x12;
const F_PASSWORD: WidgetId = WIN + 0x13;
const F_NAME: WidgetId = WIN + 0x14;

const TRACKER_BOX: WidgetId = WIN + 0x21;
const MESSAGE: WidgetId = WIN + 0x22;
const BTN_CANCEL: WidgetId = WIN + 0x31;
const BTN_CONNECT: WidgetId = WIN + 0x32;

/// How wide the id block is. `ids::BOOK_WIN` starts one block later, so the
/// window and everything in it answer `true` to [`owns`].
const BLOCK: WidgetId = 0x0001_0000;

/// Does this id belong to the connect window? `shell.rs` routes with this
/// rather than listing every child of a window it does not build.
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + BLOCK).contains(&id)
}

// =============================================================================
// What the caller supplies and what it gets back
// =============================================================================

/// Our own identity, as far as connecting cares about it.
///
/// `kdx_gui.py::DEFAULT_IDENTITY` minus the fields no dial uses (`description`,
/// `icon`, `upnp`, `history`, `scale`). It is spelled out here rather than
/// taking `store::Settings` so that this file depends on nothing that reads a
/// disk: `shell.rs` builds one in three lines from the settings it already
/// holds, and a test builds one in three lines from nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    /// What other people see. Empty means "fall back to the login".
    pub name: String,
    pub foreground: [u8; 3],
    pub background: [u8; 3],
    /// Our own §6.1 icon, if there is one.
    ///
    /// **Here, beside the colours, because the colours were already here and
    /// the icon is the same field of the same record.** It travelled nowhere
    /// before: the login's 100 was built with `None` for the icon and `Some`
    /// for both colours, so a person's icon reached a server only if they
    /// opened the settings window and pressed Apply *after* connecting — once
    /// per connection, every time.
    ///
    /// `None` is not an omission on the wire: `build_set_identity` answers it
    /// with the stock template block, which is a valid icon block and is what
    /// the vendor client sends when nobody has picked a picture.
    pub icon: Option<Icon>,
}

impl Default for Identity {
    /// `DEFAULT_IDENTITY`: black on KDX amber, the name `kdxui`, no picture.
    fn default() -> Identity {
        Identity {
            name: "kdxui".to_string(),
            foreground: [0x00, 0x00, 0x00],
            background: [0xff, 0xcc, 0x00],
            icon: None,
        }
    }
}

/// A `Color` as the three bytes §6.1 puts on the wire.
///
/// Here because the settings file stores `#rrggbb` (`Color::parse`) and
/// [`Dial`] wants bytes; one conversion in one place beats the same shift
/// written out at each call site.
pub fn rgb(c: Color) -> [u8; 3] {
    [c.r(), c.g(), c.b()]
}

/// What to type into the window before showing it.
///
/// The four strings are used verbatim, empty ones included — an address book
/// entry with no login must clear a login left over from the last attempt,
/// which is `_addrbook_connect`'s `f.text = e.get(key, "")` and the same
/// reasoning as `tracker_connect`'s comment: *"default to guest rather than
/// leaving an admin login from a previous connection in the box, which gets you
/// rejected without it being obvious why."*
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Prefill {
    pub address: String,
    pub login: String,
    pub password: String,
    /// The name to use on that server — the address book's `nick`, which is a
    /// different thing from the entry's own label in the book.
    pub nick: String,
    /// The entry says it is a tracker. Accepted so `book.rs` can pass an entry
    /// straight through; all it does in this slice is say so on the message
    /// line, because dialling a tracker as if it were a server fails in a way
    /// that reads like a broken address. The seam it grows into is
    /// `session::dial` taking a `Kind`.
    pub tracker: bool,
}

/// What the shell should do about an event this window produced.
///
/// No `PartialEq`: [`Dial`] does not derive one (contract §2) and a comparison
/// that ignored the payload would be a trap in a test. The tests below match on
/// the variant instead.
#[derive(Clone, Debug)]
pub enum Action {
    /// Nothing to do; the window has already updated itself.
    None,
    /// Close the window (Cancel, or Escape, which the WindowSet turns into a
    /// click on the button *named* `Cancel`).
    Cancel,
    /// Dial this. The window has already disabled its button and said what it
    /// is doing, so the shell's whole job is `session::dial`.
    Connect(Box<Dial>),
    /// **Not a server.** Open the browser on this tracker (§7.9a). It carries
    /// no login because a tracker takes none.
    Tracker { host: String, port: u16, protocol: Protocol },
}

// =============================================================================
// Building the window
// =============================================================================

/// The window's geometry, `connect_window` verbatim: `Window(220, 60, 402, 262,
/// title="Kadex Connect")`.
const GEOM: Rect = Rect::new(220, 60, 400, 242);

/// The four rows, top to bottom. The order is load-bearing: the address book
/// and the tracker both fill "the fields" positionally.
const ROWS: [(&str, WidgetId, WidgetId); 4] = [
    ("Address:", L_ADDRESS, F_ADDRESS),
    ("Login:", L_LOGIN, F_LOGIN),
    ("Password:", L_PASSWORD, F_PASSWORD),
    ("Name:", L_NAME, F_NAME),
];

/// What the message line says before anything has happened.
///
/// The guest rule is stated where somebody about to leave the login empty will
/// read it, rather than in a hint label of its own: the line is otherwise blank
/// until a connect is attempted, and the first thing it is replaced by
/// ("connecting to … as guest") repeats the substitution at the moment it
/// happens.
const GUEST_HINT: &str = "Leave the login empty to log in as the server's guest account.";

/// Open the window, or raise it if it is already up.
///
/// `_open`'s shape (*"open the window for `role`, or raise it if it is already
/// up"*) without its `_on_screen()` guard, which existed because the Python's
/// windows were shared between servers. Returns the window id either way, and
/// `pre` is applied in both cases so that picking a second address book entry
/// while the box is open retypes it rather than being ignored.
pub fn open(ui: &mut Ui, ident: &Identity, pre: Option<&Prefill>, ev: &mut Vec<Event>) -> WidgetId {
    if ui.windows().window(WIN).is_some() {
        ui.windows_mut().raise_window(WIN, ev);
    } else {
        let th = ui.theme().clone();
        let win = build(&th, ident);
        ui.windows_mut().add_window(win);
    }
    if let Some(p) = pre {
        fill(ui, p);
    }
    WIN
}

/// Is the window on screen? The window set is the authority, never a remembered
/// flag — `_open` asked `w in self.app.desktop.windows` at every use site.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Close it. A no-op if it is not open, so the shell can call this on
/// `NetEvent::Opened` without asking first — the person may well have closed
/// the box while the handshake was running.
pub fn close(ui: &mut Ui, ev: &mut Vec<Event>) {
    ui.windows_mut().close_window(WIN, ev);
}

fn build(th: &Theme, ident: &Identity) -> Window {
    let mut win = Window::new(WIN, GEOM, "Kadex Connect");
    let c: &mut Panel = win.content_mut();

    // The Python's defaults, minus the pre-filled admin login. `127.0.0.1`
    // stays because a client with a server on the same machine is exactly how
    // this one is developed and tested, and `--connect` overwrites it anyway.
    let defaults = ["127.0.0.1", "", "", ident.name.as_str()];

    for (i, ((label, lid, fid), value)) in ROWS.iter().zip(defaults).enumerate() {
        let y = 14 + i as i32 * 30;
        // Every label is built WITH a colour on purpose. `Label::color` is
        // `Option<Color>` and `remap_colors` moves only what is stored, so a
        // label built without one can never be recoloured — by `set_message`
        // here, or by an appearance change later. It is a real trap and this is
        // where it bites first.
        c.base_mut().add(Box::new(
            Label::new(*lid, Point::new(18, y), *label).color(th.text),
        ));
        c.base_mut().add(Box::new(
            TextField::new(*fid, Point::new(105, y - 4), 265, th)
                .text(value)
                .secret(*fid == F_PASSWORD)
                // Return in any field means Connect. Said explicitly rather
                // than left to `WindowSet::on_key`'s default-button fall-through:
                // a field that consumes Return reports it consumed, and the
                // fall-through then does NOT fire, so relying on it would make
                // the behaviour depend on which box the caret was in.
                .submit_on_enter(true),
        ));
    }

    c.base_mut().add(Box::new(
        CheckBox::new(
            TRACKER_BOX,
            Point::new(18, 138),
            "This address is a tracker — a directory of servers",
            th,
        )
        // `CheckBox::new` is 170 wide, which is the width of a tick and two
        // words; this label is a sentence. The golden showed it as "This
        // address is a tracker ...".
        .width(GEOM.w - 36),
    ));

    // `max_w` is not decoration. A `ConnError` sentence is long — the refusal
    // one names three causes — and a `Label` has width 0 and draws until it
    // runs out of text, so without a cap a failure message walks out of the
    // window and over whatever is behind it. That is a real report against the
    // Python's sidebar (`Label`'s own doc comment says so); here it is clipped
    // with an ellipsis at 360 px, which stops it 22 px short of the edge.
    c.base_mut().add(Box::new(
        Label::new(MESSAGE, Point::new(18, 160), GUEST_HINT)
            .color(th.text_dim)
            .font(th.font_small)
            .max_w(360),
    ));

    // "Cancel", spelled exactly that, because `WindowSet::on_key` answers Escape
    // by looking for a button named `Cancel` or `Close`. Renaming it to
    // "Close" would still work; renaming it to "Dismiss" would silently break
    // the Escape key with nothing to notice.
    c.base_mut().add(Box::new(Button::new(
        BTN_CANCEL,
        Point::new(155, 182),
        90,
        "Cancel",
        th,
    )));
    c.base_mut().add(Box::new(
        Button::new(BTN_CONNECT, Point::new(255, 182), 90, "Connect", th).default(true),
    ));
    win
}

// =============================================================================
// Reading and writing the window
// =============================================================================

/// The content panel, or `None` when the window is closed.
///
/// Everything below goes through this. It is `&mut` even for reads because
/// `Window` exposes `content_mut` and no immutable twin; see the report.
fn content(ui: &mut Ui) -> Option<&mut Panel> {
    ui.windows_mut().window_mut(WIN).map(|w| w.content_mut())
}

fn field_text(ui: &mut Ui, id: WidgetId) -> String {
    match content(ui).and_then(|c| widget_mut::<TextField>(c, id)) {
        Some(f) => f.value().to_string(),
        None => String::new(),
    }
}

/// Whether the Tracker box is ticked.
pub fn is_tracker(ui: &Ui) -> bool {
    ui.windows()
        .window(WIN)
        .and_then(|w| find(&w.content, TRACKER_BOX))
        .and_then(|w| w.as_any().downcast_ref::<CheckBox>())
        .is_some_and(|c| c.is_checked())
}

/// Type an address book entry into the window. `_addrbook_connect`, ported.
pub fn fill(ui: &mut Ui, p: &Prefill) {
    let pairs = [
        (F_ADDRESS, p.address.as_str()),
        (F_LOGIN, p.login.as_str()),
        (F_PASSWORD, p.password.as_str()),
        (F_NAME, p.nick.as_str()),
    ];
    for (id, value) in pairs {
        if let Some(f) = content(ui).and_then(|c| widget_mut::<TextField>(c, id)) {
            // `set_value` puts the caret at the end, which is what the Python
            // did by hand (`f.caret = len(f.text)`).
            f.set_value(value);
        }
    }
    // The box follows the entry, so an address book row marked `tracker` opens
    // the browser when Connect is pressed and an ordinary one does not. It used
    // to put an error in the message line saying trackers were a later slice.
    if let Some(b) = content(ui).and_then(|c| widget_mut::<CheckBox>(c, TRACKER_BOX)) {
        b.set_checked(p.tracker);
    }
    if p.tracker {
        set_message(
            ui,
            "a tracker: Connect opens the list of servers it knows about",
            Tone::Info,
        );
    }
    ui.windows_mut().mark_dirty();
}

/// How a message reads.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tone {
    /// `theme.text_dim` — what is happening.
    Info,
    /// `theme.accent_hi` — what went wrong. `_connect_failed`'s
    /// `msg.color = THEME.accent_hi`.
    Error,
}

/// Put a line under the fields. No-op when the window is closed.
pub fn set_message(ui: &mut Ui, text: &str, tone: Tone) {
    let color = match tone {
        Tone::Info => ui.theme().text_dim,
        Tone::Error => ui.theme().accent_hi,
    };
    if let Some(l) = content(ui).and_then(|c| widget_mut::<Label>(c, MESSAGE)) {
        l.set_text(text);
        // The only way to set a Label's colour after it is built. It works
        // because the label was built WITH a colour; see `build`.
        l.remap_colors(&|_| color);
    }
    ui.windows_mut().mark_dirty();
}

/// Grey the Connect button out while a dial is in flight, and put it back.
///
/// `_connect_worker`'s `go.enabled = False` / `_connect_failed`'s
/// `go.enabled = True`. It also stops Return from starting a second dial:
/// `WindowSet::find_button` skips a disabled button, so the key falls through to
/// nothing rather than to a button that is merely drawn grey.
pub fn set_busy(ui: &mut Ui, busy: bool) {
    if let Some(b) = content(ui).and_then(|c| widget_mut::<Button>(c, BTN_CONNECT)) {
        b.base_mut().enabled = !busy;
    }
    ui.windows_mut().mark_dirty();
}

/// The dial failed. Message in red, button back, window kept.
///
/// The window stays open deliberately: the address is still in it and the next
/// attempt is usually the same address with one thing changed.
/// `_connect_failed`, ported, including the fact that it is called from the UI
/// thread with the error the worker produced.
pub fn failed(ui: &mut Ui, why: &str) {
    set_message(ui, &format!("failed: {why}"), Tone::Error);
    set_busy(ui, false);
}

// =============================================================================
// Events
// =============================================================================

/// Interpret one event. `shell.rs` hands over anything [`owns`] claims.
pub fn on_event(ui: &mut Ui, e: &Event, ident: &Identity) -> Action {
    match (&e.kind, e.id) {
        (EventKind::Clicked, BTN_CANCEL) => Action::Cancel,
        (EventKind::Clicked, BTN_CONNECT) => submit(ui, ident),
        // Return in any of the four fields is the Connect button. Address and
        // Name included: the Python left this to a fall-through and it was
        // therefore true only for fields that did not consume the key.
        (EventKind::Submitted, F_ADDRESS | F_LOGIN | F_PASSWORD | F_NAME) => submit(ui, ident),
        _ => Action::None,
    }
}

/// Press Connect without a click.
///
/// Public because `main.rs`'s `--connect` is specified as *"fills the connect
/// window and presses Connect"*, and synthesising an `Event` to do that would
/// be a second path through the same decision.
pub fn submit(ui: &mut Ui, ident: &Identity) -> Action {
    // **A tracker is answered before a dial is even built.** It takes no
    // login, no password and no nickname — §7.9a: the link is keyed with the
    // guest key and "the manual's instruction to leave login and password empty
    // is literal" — so running those fields through `read_dial` would refuse an
    // address for a login it does not need.
    if is_tracker(ui) {
        let address = field_text(ui, F_ADDRESS);
        let address = address.trim();
        let address = if address.is_empty() { "127.0.0.1" } else { address };
        return match parse_tracker_target(address) {
            Ok((protocol, host, port)) => {
                set_message(ui, &format!("asking the tracker at {host}:{port} ..."), Tone::Info);
                Action::Tracker { host, port, protocol }
            }
            Err(why) => {
                set_message(ui, &why, Tone::Error);
                Action::None
            }
        };
    }
    let d = match read_dial(ui, ident) {
        Ok(d) => d,
        Err(why) => {
            set_message(ui, &why, Tone::Error);
            return Action::None;
        }
    };
    // Say what is about to be attempted, including which account: an empty
    // login box becoming `guest` is a substitution the person did not type, so
    // it is named here rather than being discovered from a refusal.
    set_message(
        ui,
        &format!("connecting to {}:{} as {} ...", d.host, d.port, d.login),
        Tone::Info,
    );
    set_busy(ui, true);
    Action::Connect(Box::new(d))
}

// =============================================================================
// Four strings become a Dial
// =============================================================================

/// What the fields mean, or why they do not mean anything yet.
///
/// Pure apart from reading the widgets: it opens nothing, spawns nothing and
/// changes nothing on screen, so the tests below can call it directly and the
/// error strings are the ones a person actually sees.
pub fn read_dial(ui: &mut Ui, ident: &Identity) -> Result<Dial, String> {
    let address = field_text(ui, F_ADDRESS);
    let login_typed = field_text(ui, F_LOGIN);
    let password = field_text(ui, F_PASSWORD);
    let name_typed = field_text(ui, F_NAME);

    // `host or "127.0.0.1"`, `connect_window`. An empty box is the local
    // machine rather than an error, because that is the address that was in it
    // before somebody cleared it.
    let address = address.trim();
    let address = if address.is_empty() {
        "127.0.0.1"
    } else {
        address
    };
    let (protocol, host, port) = parse_target(address)?;

    let login = resolve_login(login_typed.trim())?;

    // `name or ident["name"] or login` — `_connect_worker`, verbatim. The
    // field wins, then the settings file, then the account: a logged-in user
    // stays recognisable without having to say the name twice, and a guest has
    // a login to borrow because the guest ACCOUNT has a name.
    let mut nick = name_typed.trim().to_string();
    if nick.is_empty() {
        nick = ident.name.trim().to_string();
    }
    if nick.is_empty() {
        nick = login.clone();
    }
    // §6.1's name length is a u16be, but `build_set_identity` caps it at 255
    // for byte-parity with the Python. Refusing beats silently posting a
    // truncated name — `kdx-cli/src/main.rs::build_ctx` made the same call.
    if nick.len() > 255 {
        return Err(format!(
            "the name is {} bytes; 255 is the most a user record carries",
            nick.len()
        ));
    }

    Ok(Dial {
        protocol,
        host,
        port,
        login,
        // NOT trimmed, and NOT checked for Latin-1 here. A password may
        // legitimately begin or end with a space, and `conn::latin1` on the
        // worker is what turns text into the bytes the key is a hash of
        // (protocol.md §4.4) — so a character above U+00FF fails with that
        // error and not with a blanket refusal from a box that cannot explain
        // itself. Contract §2, `Dial::password`.
        password,
        nick,
        foreground: ident.foreground,
        background: ident.background,
        // Cloned into the `Dial` because the worker is another thread and an
        // `Icon` is three vectors: about 1.8 kB, once per connection.
        icon: ident.icon.clone(),
    })
}

/// Where a KDX server listens. `kdx-cli/src/main.rs::DEFAULT_PORT`.
pub const DEFAULT_PORT: u16 = 10700;

/// An address with an optional scheme in front: `hotline://host[:port]` is
/// a Hotline server (default port 5500, `docs/hotline-protocol.md` §1), `kdx://`
/// says KDX out loud, and a bare address is KDX as it always was. The scheme
/// is the whole protocol selector — one more thing to type in the box that
/// is already there, and no new widget.
pub fn parse_target(spec: &str) -> Result<(Protocol, String, u16), String> {
    parse_target_with(spec, DEFAULT_PORT, hotline_net::DEFAULT_PORT)
}

/// [`parse_target`] for a tracker address: the same schemes, the trackers'
/// default ports (10800 for KDX, `protocol.md` §7.9a; 5498 for Hotline,
/// `docs/hotline-protocol.md` §11).
pub fn parse_tracker_target(spec: &str) -> Result<(Protocol, String, u16), String> {
    parse_target_with(spec, kdx_net::tracker::TRACKER_PORT, hotline_net::tracker::DEFAULT_PORT)
}

fn parse_target_with(spec: &str, kdx_port: u16, hotline_port: u16) -> Result<(Protocol, String, u16), String> {
    let spec = spec.trim();
    let lower = spec.to_ascii_lowercase();
    let schemes: [(&str, Protocol, u16); 3] = [
        ("hotline://", Protocol::Hotline, hotline_port),
        ("hl://", Protocol::Hotline, hotline_port),
        ("kdx://", Protocol::Kdx, kdx_port),
    ];
    for (scheme, protocol, port) in schemes {
        if lower.starts_with(scheme) {
            let rest = &spec[scheme.len()..];
            if rest.trim().is_empty() {
                return Err(format!("{spec}: nothing after the '{scheme}'"));
            }
            let (host, port) = parse_address(rest, port)?;
            return Ok((protocol, host, port));
        }
    }
    // A scheme this client does not speak is refused by name, not read as a
    // host called `ftp` with a port of `//x`.
    if let Some((scheme, _)) = spec.split_once("://") {
        return Err(format!(
            "{spec}: '{scheme}://' is not a protocol this client speaks; use hotline:// or kdx://"
        ));
    }
    let (host, port) = parse_address(spec, kdx_port)?;
    Ok((Protocol::Kdx, host, port))
}

/// The account an empty Login box means.
///
/// **`guest` is an ACCOUNT, not an empty login.** kdx-cli's help once said the
/// opposite, on a misreading of protocol.md §4.4 — which is about the KEY an
/// empty PASSWORD derives (a universal constant every KDX binary carries) and
/// says nothing about accounts. Checked against the vendor's own server with
/// guest access enabled and disabled: an empty login is refused either way, and
/// logging in as the `guest` account works. The genuinely login-less opener is
/// real but belongs to trackers and DCC (§7.9a, §8), neither of which this
/// window dials. `kdx-cli/src/main.rs::build_ctx` carries the same rule and
/// `no_login_means_the_servers_guest_account` is its test.
///
/// The length bounds are §4.1a: 3 to 31 characters authenticate against a real
/// 1.620 server, and 2 or 32 are refused with subtype `0x01` — a blanket
/// refusal that carries no reason, which is exactly why it is worth catching
/// here where the box can say which rule was broken.
fn resolve_login(typed: &str) -> Result<String, String> {
    let login = if typed.is_empty() { "guest" } else { typed };
    let n = login.len();
    if n < kdx_net::handshake::LOGIN_MIN {
        return Err(format!(
            "the login is {n} characters; a KDX server refuses anything under {} \
             (protocol.md §4.1a). Leave it empty to log in as the guest account",
            kdx_net::handshake::LOGIN_MIN
        ));
    }
    if n > kdx_net::handshake::LOGIN_MAX {
        return Err(format!(
            "the login is {n} characters; a KDX server refuses anything over {} \
             (protocol.md §4.1a)",
            kdx_net::handshake::LOGIN_MAX
        ));
    }
    Ok(login.to_string())
}

/// `"host"`, `"host:port"`, `"[::1]"`, `"[::1]:port"`, and a bare IPv6 literal.
///
/// Ported from `kdx-cli/src/main.rs::parse_server` rather than reused, because
/// kdx-cli is a binary and has no library to depend on. The Python's
/// `int(port or 10700)` is what this replaces: it raises `ValueError` on a
/// worker thread, where the traceback goes to a terminal nobody is looking at
/// and the window says nothing at all.
fn parse_address(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("the server address is empty".to_string());
    }

    if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!(
                "{spec}: an address opening with '[' needs a closing ']'"
            ));
        };
        if host.is_empty() {
            return Err(format!("{spec}: the brackets hold no address"));
        }
        return match after {
            "" => Ok((host.to_string(), default_port)),
            _ => match after.strip_prefix(':') {
                Some(p) => Ok((host.to_string(), parse_port(p)?)),
                None => Err(format!("{spec}: expected ':port' after ']', got '{after}'")),
            },
        };
    }

    match spec.split_once(':') {
        // Two or more colons and no brackets: an unbracketed IPv6 literal,
        // which cannot also be carrying a port.
        Some((_, tail)) if tail.contains(':') => Ok((spec.to_string(), default_port)),
        Some((host, port)) => {
            if host.is_empty() {
                return Err(format!("{spec}: no host before the ':'"));
            }
            Ok((host.to_string(), parse_port(port)?))
        }
        None => Ok((spec.to_string(), default_port)),
    }
}

fn parse_port(text: &str) -> Result<u16, String> {
    if text.is_empty() {
        return Err("the address ends in ':' with no port after it".to_string());
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("'{text}' is not a port number in 1-65535")),
        Ok(p) => Ok(p),
    }
}

// =============================================================================
// Tests
// =============================================================================
//
// No screen and no socket. Where a test is about a gesture rather than about a
// value it drives `Ui::mouse_down`/`key` and lets the WindowSet route, which is
// the same call the winit shell makes — `kdx_gui.py`'s selftest carries the
// reason: *"driving `on_select` directly proves the handler works and nothing
// about whether a click reaches it."*

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_ui::widgets::{Key, Mods, MouseButton};

    fn ident() -> Identity {
        Identity {
            name: "kdxui".to_string(),
            foreground: [1, 2, 3],
            background: [4, 5, 6],
            icon: None,
        }
    }

    /// A window set with the window on it, and the clock pinned so nothing in a
    /// test depends on how long it took to run.
    fn opened() -> Ui {
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        let mut ev = Vec::new();
        open(&mut ui, &ident(), None, &mut ev);
        ui
    }

    fn set(ui: &mut Ui, id: WidgetId, text: &str) {
        widget_mut::<TextField>(content(ui).expect("open"), id)
            .expect("field")
            .set_value(text);
    }

    /// Read back the colour a `Label` STORES, which nothing else can do:
    /// `remap_colors` is handed every stored colour, so a closure that records
    /// and returns it is a getter. A label built without a colour stores
    /// `None` and the closure is never called — which is exactly the trap this
    /// probe exists to catch.
    fn message_color(ui: &mut Ui) -> Option<Color> {
        let seen = std::cell::Cell::new(None);
        let l = widget_mut::<Label>(content(ui)?, MESSAGE)?;
        l.remap_colors(&|c| {
            seen.set(Some(c));
            c
        });
        seen.get()
    }

    fn message_text(ui: &mut Ui) -> String {
        widget_mut::<Label>(content(ui).expect("open"), MESSAGE)
            .expect("label")
            .text()
            .to_string()
    }

    fn connect_enabled(ui: &mut Ui) -> bool {
        widget_mut::<Button>(content(ui).expect("open"), BTN_CONNECT)
            .expect("button")
            .base()
            .enabled
    }

    /// A content-relative point, which is now simply a client point.
    ///
    /// It used to add the window's own position and the frame's border, because
    /// input arrived in desktop coordinates. Input arrives per window now and
    /// the content panel is `(0, 0, w, h)`, so the conversion is the identity —
    /// kept as a function so the call sites still say what they mean.
    fn at(_ui: &Ui, x: i32, y: i32) -> Point {
        Point::new(x, y)
    }

    fn click(ui: &mut Ui, p: Point) -> Vec<Event> {
        let mut ev = Vec::new();
        ui.mouse_down(WIN, p, MouseButton::Primary, &mut ev);
        ui.mouse_up(WIN, p, MouseButton::Primary, &mut ev);
        ev
    }

    #[test]
    fn the_defaults_are_the_clients_not_the_debugging_scripts() {
        let mut ui = opened();
        assert_eq!(field_text(&mut ui, F_ADDRESS), "127.0.0.1");
        // The Python starts with admin/adminpass in these two. A client
        // somebody runs must not.
        assert_eq!(field_text(&mut ui, F_LOGIN), "");
        assert_eq!(field_text(&mut ui, F_PASSWORD), "");
        // The name comes off the settings file, through `Identity`.
        assert_eq!(field_text(&mut ui, F_NAME), "kdxui");
        assert_eq!(message_text(&mut ui), GUEST_HINT);
    }

    #[test]
    fn an_empty_login_is_the_guest_account_and_not_an_empty_login() {
        let mut ui = opened();
        let d = read_dial(&mut ui, &ident()).expect("dials");
        assert_eq!(d.login, "guest");
        // The password stays empty: `master_key("")` is the universal guest
        // key of §4.4, and that is what makes a guest session work at all.
        assert_eq!(d.password, "");
        assert_eq!(d.host, "127.0.0.1");
        assert_eq!(d.port, DEFAULT_PORT);
        assert_eq!(d.protocol, Protocol::Kdx);
        // Both colours travel to `100 Set Identity` untouched.
        assert_eq!(d.foreground, [1, 2, 3]);
        assert_eq!(d.background, [4, 5, 6]);
    }

    /// The scheme is the protocol selector: `hotline://` means Hotline and
    /// its own default port, a bare address stays KDX.
    #[test]
    fn a_scheme_picks_the_protocol_and_its_port() {
        let hl = hotline_net::DEFAULT_PORT;
        assert_eq!(
            parse_target("hotline://hl.example").unwrap(),
            (Protocol::Hotline, "hl.example".to_string(), hl)
        );
        assert_eq!(
            parse_target("HOTLINE://hl.example:5600").unwrap(),
            (Protocol::Hotline, "hl.example".to_string(), 5600)
        );
        assert_eq!(
            parse_target("hl://[::1]").unwrap(),
            (Protocol::Hotline, "::1".to_string(), hl)
        );
        assert_eq!(
            parse_target("kdx://kdx.example").unwrap(),
            (Protocol::Kdx, "kdx.example".to_string(), DEFAULT_PORT)
        );
        assert_eq!(
            parse_target("kdx.example:9999").unwrap(),
            (Protocol::Kdx, "kdx.example".to_string(), 9999)
        );
        // The scheme alone is not an address, and a bad port is still bad.
        assert!(parse_target("hotline://").is_err());
        assert!(parse_target("hotline://h:0").is_err());
        // An unknown scheme is refused by name.
        let e = parse_target("ftp://x").unwrap_err();
        assert!(e.contains("ftp://") && e.contains("hotline://"), "{e}");
    }

    #[test]
    fn a_typed_login_is_left_alone_and_the_bounds_are_4_1a() {
        assert_eq!(resolve_login("admin").expect("ok"), "admin");
        assert_eq!(resolve_login("").expect("ok"), "guest");
        // Two characters: the server creates such an account and then refuses
        // it at every login, so this is worth catching before the socket.
        let e = resolve_login("ab").expect_err("refused");
        assert!(e.contains('3'), "{e}");
        assert!(e.contains("guest"), "{e}");
        let e = resolve_login(&"a".repeat(32)).expect_err("refused");
        assert!(e.contains("31"), "{e}");
        assert_eq!(resolve_login(&"a".repeat(31)).expect("ok").len(), 31);
    }

    #[test]
    fn addresses_are_parsed_here_and_not_int_port_or_10700() {
        let ok = |s: &str| parse_address(s, DEFAULT_PORT).expect(s);
        assert_eq!(ok("kdx.example"), ("kdx.example".to_string(), 10700));
        assert_eq!(ok("kdx.example:1234"), ("kdx.example".to_string(), 1234));
        assert_eq!(ok("[::1]"), ("::1".to_string(), 10700));
        assert_eq!(ok("[::1]:99"), ("::1".to_string(), 99));
        // Unbracketed IPv6: two colons and no port to be had.
        assert_eq!(ok("fe80::1"), ("fe80::1".to_string(), 10700));
        // Each of these is a `ValueError` on a worker thread in the Python,
        // which is to say a traceback and a window that says nothing.
        for bad in ["", "h:", "h:xyz", "h:0", "h:70000", ":10700", "[::1"] {
            assert!(
                parse_address(bad, DEFAULT_PORT).is_err(),
                "{bad:?} should not parse"
            );
        }
    }

    #[test]
    fn a_bad_address_reddens_the_line_and_does_not_dial() {
        let mut ui = opened();
        set(&mut ui, F_ADDRESS, "kdx.example:xyz");
        assert!(matches!(submit(&mut ui, &ident()), Action::None));
        assert!(message_text(&mut ui).contains("not a port number"));
        assert_eq!(message_color(&mut ui), Some(ui.theme().accent_hi));
        // And the button is still live, because there is nothing in flight.
        assert!(connect_enabled(&mut ui));
    }

    #[test]
    fn the_name_falls_back_to_the_settings_then_to_the_account() {
        let mut ui = opened();
        // Typed wins.
        set(&mut ui, F_NAME, " wren ");
        assert_eq!(read_dial(&mut ui, &ident()).expect("ok").nick, "wren");
        // Then the settings file.
        set(&mut ui, F_NAME, "");
        assert_eq!(read_dial(&mut ui, &ident()).expect("ok").nick, "kdxui");
        // Then the account, which for an empty login box is `guest`.
        let anon = Identity {
            name: String::new(),
            ..ident()
        };
        assert_eq!(read_dial(&mut ui, &anon).expect("ok").nick, "guest");
        set(&mut ui, F_LOGIN, "admin");
        assert_eq!(read_dial(&mut ui, &anon).expect("ok").nick, "admin");
    }

    #[test]
    fn a_password_keeps_its_spaces_and_its_non_latin1() {
        let mut ui = opened();
        set(&mut ui, F_PASSWORD, " se cret ");
        // Not trimmed: the bytes hashed into the key are the ones typed.
        assert_eq!(
            read_dial(&mut ui, &ident()).expect("ok").password,
            " se cret "
        );
        // Not refused either. `conn::latin1` on the worker gives the specific
        // error; a blanket refusal here would hide which character it was.
        set(&mut ui, F_PASSWORD, "παράδειγμα");
        assert_eq!(
            read_dial(&mut ui, &ident()).expect("ok").password,
            "παράδειγμα"
        );
    }

    #[test]
    fn escape_is_cancel_and_return_is_connect() {
        let mut ui = opened();
        let mut ev = Vec::new();
        ui.key(WIN, Key::Escape, None, Mods::default(), &mut ev);
        // The WindowSet finds the button by its NAME. If somebody renames
        // "Cancel", this is the test that notices.
        assert_eq!(ev, vec![Event::new(BTN_CANCEL, EventKind::Clicked)]);
        assert!(matches!(
            on_event(&mut ui, &ev[0], &ident()),
            Action::Cancel
        ));

        // Return with nothing focused: the window's default button.
        let mut ev = Vec::new();
        ui.key(WIN, Key::Enter, None, Mods::default(), &mut ev);
        assert_eq!(ev, vec![Event::new(BTN_CONNECT, EventKind::Clicked)]);
        assert!(matches!(
            on_event(&mut ui, &ev[0], &ident()),
            Action::Connect(_)
        ));
    }

    #[test]
    fn return_in_any_of_the_four_fields_connects() {
        for id in [F_ADDRESS, F_LOGIN, F_PASSWORD, F_NAME] {
            let mut ui = opened();
            // Focus it the way a person does, so the test proves the routing
            // and not just the handler.
            let row = ROWS.iter().position(|r| r.2 == id).expect("row") as i32;
            let p = at(&ui, 200, 14 + row * 30 + 6);
            click(&mut ui, p);
            let mut ev = Vec::new();
            ui.key(WIN, Key::Enter, None, Mods::default(), &mut ev);
            assert_eq!(
                ev,
                vec![Event::new(id, EventKind::Submitted)],
                "field {id:#x} should submit and consume"
            );
            assert!(matches!(
                on_event(&mut ui, &ev[0], &ident()),
                Action::Connect(_)
            ));
        }
    }

    #[test]
    fn clicking_connect_produces_one_dial_and_marks_the_window_busy() {
        let mut ui = opened();
        set(&mut ui, F_ADDRESS, "kdx.example:1234");
        set(&mut ui, F_LOGIN, "admin");
        set(&mut ui, F_PASSWORD, "adminpass");
        let p = at(&ui, 255 + 45, 182 + 10);
        let ev = click(&mut ui, p);
        assert_eq!(ev, vec![Event::new(BTN_CONNECT, EventKind::Clicked)]);

        let Action::Connect(d) = on_event(&mut ui, &ev[0], &ident()) else {
            panic!("a click on Connect must dial");
        };
        assert_eq!((d.host.as_str(), d.port), ("kdx.example", 1234));
        assert_eq!(d.login, "admin");
        // The window says what it is doing, names the account it resolved, and
        // greys the button so a second Return cannot start a second dial.
        assert!(message_text(&mut ui).contains("kdx.example:1234"));
        assert!(message_text(&mut ui).contains("as admin"));
        assert_eq!(message_color(&mut ui), Some(ui.theme().text_dim));
        assert!(!connect_enabled(&mut ui));

        let mut ev = Vec::new();
        ui.key(WIN, Key::Enter, None, Mods::default(), &mut ev);
        assert!(ev.is_empty(), "a disabled default button is not a button");
    }

    #[test]
    fn a_failure_reddens_the_line_and_hands_the_button_back() {
        let mut ui = opened();
        set(&mut ui, F_LOGIN, "admin");
        assert!(matches!(submit(&mut ui, &ident()), Action::Connect(_)));
        assert!(!connect_enabled(&mut ui));

        // What `shell.rs` does with `NetEvent::Failed`.
        failed(&mut ui, "cannot reach 127.0.0.1:10700 - connection refused");
        assert!(message_text(&mut ui).starts_with("failed: cannot reach"));
        assert_eq!(message_color(&mut ui), Some(ui.theme().accent_hi));
        assert!(connect_enabled(&mut ui));
        // The address is still in the box: the next attempt is nearly always
        // the same one with a single thing changed.
        assert_eq!(field_text(&mut ui, F_ADDRESS), "127.0.0.1");

        // And a later Info message goes back to dim rather than staying red.
        set_message(&mut ui, "connecting ...", Tone::Info);
        assert_eq!(message_color(&mut ui), Some(ui.theme().text_dim));
    }

    #[test]
    fn the_message_label_carries_a_colour_to_begin_with() {
        // `Label::color` is an `Option`, `remap_colors` moves only what is
        // stored, and a label built without a colour therefore cannot ever be
        // reddened. Proving it is `Some` before anything has been set is the
        // only way that trap fails loudly instead of quietly.
        let mut ui = opened();
        assert_eq!(message_color(&mut ui), Some(ui.theme().text_dim));
    }

    #[test]
    fn an_address_book_entry_types_itself_in_including_its_blanks() {
        let mut ui = opened();
        set(&mut ui, F_LOGIN, "admin");
        fill(
            &mut ui,
            &Prefill {
                address: "kdx.example:1234".to_string(),
                login: String::new(),
                password: "pw".to_string(),
                nick: "wren".to_string(),
                tracker: false,
            },
        );
        assert_eq!(field_text(&mut ui, F_ADDRESS), "kdx.example:1234");
        // The blank login must CLEAR the admin left over from before, not be
        // skipped — that is `tracker_connect`'s stated reason.
        assert_eq!(field_text(&mut ui, F_LOGIN), "");
        assert_eq!(field_text(&mut ui, F_PASSWORD), "pw");
        assert_eq!(field_text(&mut ui, F_NAME), "wren");
        let d = read_dial(&mut ui, &ident()).expect("ok");
        assert_eq!((d.login.as_str(), d.nick.as_str()), ("guest", "wren"));
    }

    /// A tracker entry ticks the box, and says what Connect will do.
    ///
    /// It used to be an **error** — "trackers are a later slice" in
    /// `accent_hi` — because there was nothing behind it. There is now, so the
    /// same entry is an ordinary thing to open and the line is `Info`.
    #[test]
    fn a_tracker_entry_ticks_the_box_and_says_what_connect_will_do() {
        let mut ui = opened();
        fill(
            &mut ui,
            &Prefill {
                address: "tracker.example".to_string(),
                tracker: true,
                ..Prefill::default()
            },
        );
        assert!(is_tracker(&ui), "the box should follow the entry");
        assert!(message_text(&mut ui).contains("servers"));
        assert_eq!(message_color(&mut ui), Some(ui.theme().text_dim));

        // And an ordinary entry clears it again, or the next Connect would open
        // a browser on a server.
        fill(
            &mut ui,
            &Prefill {
                address: "board.example".to_string(),
                ..Prefill::default()
            },
        );
        assert!(!is_tracker(&ui));
    }

    /// Ticking the box makes Connect ask a tracker, with **no login**: §7.9a's
    /// link is keyed with the guest key and takes none, so running the fields
    /// through `read_dial` would refuse an address for a login it does not want.
    #[test]
    fn a_ticked_box_submits_a_tracker_and_not_a_dial() {
        let mut ui = opened();
        fill(
            &mut ui,
            &Prefill {
                address: "tracker.example:10800".to_string(),
                tracker: true,
                ..Prefill::default()
            },
        );
        match submit(&mut ui, &ident()) {
            Action::Tracker { host, port, .. } => {
                assert_eq!((host.as_str(), port), ("tracker.example", 10800));
            }
            other => panic!("expected a tracker, got {other:?}"),
        }

        // The port defaults to the TRACKER's, not to a server's.
        fill(
            &mut ui,
            &Prefill {
                address: "tracker.example".to_string(),
                tracker: true,
                ..Prefill::default()
            },
        );
        match submit(&mut ui, &ident()) {
            Action::Tracker { port, .. } => {
                assert_eq!(port, kdx_net::tracker::TRACKER_PORT);
                assert_ne!(port, DEFAULT_PORT, "10800 and not 10700");
            }
            other => panic!("expected a tracker, got {other:?}"),
        }
    }

    #[test]
    fn opening_twice_raises_the_one_window_and_refills_it() {
        let mut ui = opened();
        set(&mut ui, F_ADDRESS, "typed.example");
        let mut ev = Vec::new();
        open(&mut ui, &ident(), None, &mut ev);
        assert_eq!(ui.windows().iter().count(), 1);
        // No prefill: what was typed is still there.
        assert_eq!(field_text(&mut ui, F_ADDRESS), "typed.example");

        let pre = Prefill {
            address: "book.example".to_string(),
            ..Prefill::default()
        };
        open(&mut ui, &ident(), Some(&pre), &mut ev);
        assert_eq!(ui.windows().iter().count(), 1);
        assert_eq!(field_text(&mut ui, F_ADDRESS), "book.example");
    }

    #[test]
    fn every_entry_point_is_inert_once_the_window_is_closed() {
        // The person can close the box while the handshake is running, and the
        // shell must not have to ask before answering the worker.
        let mut ui = opened();
        let mut ev = Vec::new();
        close(&mut ui, &mut ev);
        assert!(!is_open(&ui));
        close(&mut ui, &mut ev);
        failed(&mut ui, "gone");
        set_busy(&mut ui, true);
        set_message(&mut ui, "hello", Tone::Error);
        fill(&mut ui, &Prefill::default());
        assert_eq!(message_color(&mut ui), None);
        // An empty window reads as empty fields, and `read_dial` then dials
        // the local machine as a guest rather than panicking. It is never
        // called in that state; it must still not be a way to crash.
        assert_eq!(read_dial(&mut ui, &ident()).expect("ok").host, "127.0.0.1");
    }

    #[test]
    fn owns_covers_the_window_and_its_children_and_stops_before_the_book() {
        assert!(owns(WIN));
        for id in [
            L_ADDRESS,
            F_NAME,
            TRACKER_BOX,
            MESSAGE,
            BTN_CANCEL,
            BTN_CONNECT,
        ] {
            assert!(owns(id), "{id:#x}");
        }
        assert!(!owns(ids::SIDEBAR_WIN));
        assert!(!owns(ids::BOOK_WIN));
        assert!(!owns(ids::SERVER_BASE));
    }

    #[test]
    fn an_event_this_window_does_not_own_is_not_its_business() {
        let mut ui = opened();
        let e = Event::new(WIN + 0x2f, EventKind::Clicked);
        assert!(matches!(on_event(&mut ui, &e, &ident()), Action::None));
        let e = Event::new(WIN, EventKind::WindowClosed);
        assert!(matches!(on_event(&mut ui, &e, &ident()), Action::None));
    }
}
