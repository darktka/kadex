//! [`Client`]: the desktop, the sidebar, the sessions, and the one function the
//! whole application runs inside.
//!
//! This is the only file that owns a [`Desktop`](kdx_ui::window::Desktop).
//! `state.rs` and `session.rs` know nothing about widgets; `serverwin.rs`,
//! `connect.rs` and `book.rs` build and read widgets and are called from here.
//!
//! # The shape of a tick
//!
//! [`Client::on_frame`] is called once per tick by `App::run_with` (CR-1),
//! **including ticks on which nobody touched anything** — which is what makes a
//! chat line that arrived on a worker thread reach the screen at all. It is
//! `impl/kdxui/app.py::App._tick`: drain what came in, act on what was clicked,
//! then decide whether to draw.
//!
//! The order is the fix for `kdx_gui.py`'s worst structural bug:
//!
//! 1. **inbound state is applied FIRST and UNCONDITIONALLY** — every event,
//!    from every server, whether or not that server has a window;
//! 2. only then is anything on screen touched, and only from state.
//!
//! `kdx_gui.py` routes handlers through `self.win`, which is a `_NoWindows()`
//! when the acting server is not on screen, so a background server's private
//! messages were silently dropped by a guard that looked sensible. There is no
//! `_acting` here, no `_NoWindows`, and no `_state_field`: state is a
//! `Vec<ServerState>` keyed by server and windows are keyed by server, so the
//! whole class of bug has nowhere to live. See `state.rs`.
//!
//! # What the registry is for, and what it is not
//!
//! [`Registry`] maps a [`Role`] to a [`WidgetId`]. It is a **hint**: the
//! desktop is the authority on whether a window exists, and every read asks it.
//! The Python writes `w in self.app.desktop.windows` at every single use site;
//! this carries the decision rather than the repetition.

use std::collections::{BTreeMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender};

use kdx_net::messages::PUBLIC_CHAT;
use kdx_ui::app::{Next, Ui, Waker};
use kdx_ui::list::RowStyle;
use kdx_ui::theme::Theme;
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, Light, Panel, WidgetId};
use kdx_ui::window::Window;
use kdx_ui::{Anchor, Point, Rect, Widget};

use crate::state::{self, Change, Compose, ServerState};
use crate::store::{self, LogKind};
use crate::{book, connect, ids, menu, serverwin, session, text, Args};

use crate::session::{Inbound, LinkState, NetCmd, NetEvent, ServerId, SessionHandle};

// =============================================================================
// Constants
// =============================================================================

/// The most inbound events one tick will take.
///
/// A flood then costs *frames*, not a frozen client: what is left waits 33 ms
/// for the next tick, and one frame can never take a second. The channel is
/// unbounded on purpose and must stay so — a bounded one would block the worker
/// **mid-read**, which is where `ConnError::Desynchronised` lives.
const MAX_EVENTS_PER_TICK: usize = 256;

/// How many extra passes an event may cause. A handler that closes a window
/// pushes a `WindowClosed` into [`Client::scratch`], and that has to be handled
/// so the registry entry is cleared — but a cycle must not hang the frame.
const MAX_SECONDARY_PASSES: usize = 8;

/// How many lines of history are replayed into a room the first time its window
/// opens. `kdx_gui.py::HISTORY_REPLAY`.
const HISTORY_REPLAY: usize = 40;

// =============================================================================
// The registry
// =============================================================================

/// What a window is for. One key per *server*, which is the whole difference
/// from the Python's per-role windows and the reason `_NoWindows` is not
/// needed here.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Role {
    /// One connection's window: its user list and its public chat, side by
    /// side. §9's deferred per-room windows are `Chat(ServerId, u32)`, a
    /// variant added here and a slot block added in `ids.rs`.
    Server(ServerId),
}

/// Role -> window id, checked against the desktop on every read.
#[derive(Default)]
struct Registry {
    map: BTreeMap<Role, WidgetId>,
}

impl Registry {
    fn remember(&mut self, role: Role, id: WidgetId) {
        self.map.insert(role, id);
    }

    /// The window for `role`, **only if it is still on screen**.
    fn win(&self, ui: &Ui, role: Role) -> Option<WidgetId> {
        let id = *self.map.get(&role)?;
        ui.desktop().window(id).map(|_| id)
    }

    /// Forget whatever `id` was. Called from `WindowClosed`, so a role whose
    /// window the person shut is opened afresh next time rather than raised
    /// from a stale id.
    fn forget(&mut self, id: WidgetId) -> bool {
        let before = self.map.len();
        self.map.retain(|_, v| *v != id);
        self.map.len() != before
    }
}

// =============================================================================
// Turning a message into rows, with a font and a disk
// =============================================================================

/// The shell's [`Compose`]: the measurer, the theme, the column width and the
/// history log for one server, borrowed for the duration of one `apply`.
///
/// It is a separate struct rather than an `impl Compose for Client` because
/// `apply` needs `&mut ServerState`, which lives inside the `Client` — one
/// mutable borrow of a field and one of the whole thing do not coexist. Two
/// disjoint fields do.
struct Writer<'a> {
    m: &'a mut text::Measurer,
    th: &'a Theme,
    width: i32,
    /// `None` when history is off, which is a decision the person made in the
    /// settings file (`DEFAULT_IDENTITY["history"]`).
    log_dir: Option<std::path::PathBuf>,
    /// `history_key(host, port)` — the ADDRESS, never the announced name. See
    /// [`store::history_key`].
    key: String,
}

impl Compose for Writer<'_> {
    fn rows(
        &mut self,
        _room: u32,
        body: &str,
        prefix: &str,
        markup: bool,
    ) -> Vec<(String, RowStyle)> {
        text::chat_rows(self.m, self.th, body, prefix, markup, self.width)
    }

    fn log(&mut self, room: &str, kind: LogKind, who: &str, text: &str) {
        let Some(dir) = self.log_dir.as_ref() else {
            return;
        };
        store::Log::new(dir, &self.key, room).append(who, text, kind, text::now_secs());
    }
}

// =============================================================================
// The client
// =============================================================================

/// Everything the running client is.
pub struct Client {
    /// In connect order. The index is **not** the id: ids are never reused and
    /// this vector loses entries when a failed connect is discarded.
    servers: Vec<ServerState>,
    links: Vec<SessionHandle>,
    /// Whose windows the sidebar acts on.
    active: Option<ServerId>,
    /// Never decreases, never reuses — see [`ServerId`].
    next_id: ServerId,
    registry: Registry,
    rx: Receiver<Inbound>,
    /// Cloned into each worker.
    tx: Sender<Inbound>,
    waker: Waker,
    settings: store::Settings,
    measure: text::Measurer,
    /// Events the client itself caused — `close_window` and friends push here,
    /// and they are run back through the same dispatch.
    scratch: Vec<Event>,
    quit: bool,
    /// `--trace PATH`, handed to every worker.
    trace: Option<std::path::PathBuf>,
    /// Which rooms have had their history replayed this run. `self._replayed`.
    replayed: HashSet<(ServerId, u32)>,
    /// How many server windows have been opened, for `_make_chat_window`'s
    /// stagger. It counts openings and not live windows, so re-opening a closed
    /// one does not land it exactly on top of another.
    opened: usize,
    /// What a context menu was opened on.
    ///
    /// [`EventKind::MenuPicked`] carries the **popup's** id, not the widget the
    /// popup was asked for, so `Copy Line` and `Clear Text` arrive with no
    /// server and no row in them. Without this a second-click in one server's
    /// window could clear another's.
    context: Option<(ServerId, Option<String>)>,
}

impl Client {
    /// Build the client and put its first windows on the desktop.
    ///
    /// Everything that has to happen "at startup" is here, and **the precedence
    /// between the command line and the settings file is written once**: an
    /// `Args` field that is `Some` wins, `None` means the file decides. Putting
    /// half of that in `main.rs` would give it two homes and the second one
    /// always rots.
    pub fn new(ui: &mut Ui, args: Args, waker: Waker) -> Client {
        let mut settings = store::Settings::load();
        if let Some(n) = args.name.as_ref() {
            settings.name = n.clone();
        }
        // The command line wins, and it is NOT written back: `--scale 2` is
        // for one run and for a screenshot, and a flag that silently edits a
        // settings file is a flag nobody can use twice.
        let scale = args.scale.unwrap_or(settings.scale);
        ui.set_scale(scale);

        let (tx, rx) = mpsc::channel();
        let mut c = Client {
            servers: Vec::new(),
            links: Vec::new(),
            active: None,
            next_id: 1,
            registry: Registry::default(),
            rx,
            tx,
            waker,
            measure: text::Measurer::new(ui.scale()),
            settings,
            scratch: Vec::new(),
            quit: false,
            trace: args.trace.clone(),
            replayed: HashSet::new(),
            opened: 0,
            context: None,
        };

        c.build_sidebar(ui);

        // The connect box is open from the first frame, because a client that
        // starts with an empty desktop looks broken. `kdx_gui.py`'s `__main__`
        // opens it too.
        let ident = c.identity();
        let pre = args.connect.as_ref().map(|(host, port)| connect::Prefill {
            address: format!("{host}:{port}"),
            login: args.login.clone().unwrap_or_default(),
            password: args.password.clone().unwrap_or_default(),
            nick: args.name.clone().unwrap_or_default(),
            tracker: false,
        });
        let mut ev = Vec::new();
        connect::open(ui, &ident, pre.as_ref(), &mut ev);
        c.scratch.append(&mut ev);

        // `--connect` means "fill it in and press Connect", not "dial": the
        // button is pressed so that a screenshot and the live test go down the
        // same road a person does rather than down a second one that could
        // quietly diverge from it.
        if args.connect.is_some() {
            let act = connect::submit(ui, &ident);
            c.on_connect_action(ui, act);
        }
        c
    }

    /// A client with no window behind it, for `tests/headless_client.rs` and
    /// `examples/shot.rs`.
    ///
    /// The same constructor, with a [`Waker`] that is not installed on an event
    /// loop — `Waker::wake` on one sets a flag nobody reads, which is exactly
    /// right: a wake is never the only way an event is noticed. `on_frame`
    /// drains the receiver on every tick regardless, and that is what makes
    /// correctness independent of the wake.
    pub fn new_headless(ui: &mut Ui, args: Args) -> Client {
        Client::new(ui, args, Waker::default())
    }

    // -------------------------------------------------------------------------
    // The tick
    // -------------------------------------------------------------------------

    /// One tick. Everything the client does happens here and nowhere else.
    pub fn on_frame(&mut self, ui: &mut Ui, events: &[Event]) -> Next {
        let mut any = self.drain_net(ui);

        for e in events {
            any |= self.on_event(ui, e);
        }

        // Events the handlers themselves caused. Bounded, so a handler that
        // closes a window still gets to clear its registry entry and a cycle
        // cannot hang the frame.
        for _ in 0..MAX_SECONDARY_PASSES {
            if self.scratch.is_empty() {
                break;
            }
            let batch = std::mem::take(&mut self.scratch);
            for e in &batch {
                any |= self.on_event(ui, e);
            }
        }
        self.scratch.clear();

        if any {
            ui.desktop_mut().mark_dirty();
        }
        if self.quit {
            Next::Exit
        } else {
            Next::Continue
        }
    }

    /// Take what the workers have sent, apply it, and refresh what is on
    /// screen. Returns whether anything at all happened.
    fn drain_net(&mut self, ui: &mut Ui) -> bool {
        let mut touched: BTreeMap<ServerId, Change> = BTreeMap::new();
        let mut n = 0;
        let mut closed: Vec<ServerId> = Vec::new();
        let mut failed: Vec<(ServerId, String)> = Vec::new();

        while n < MAX_EVENTS_PER_TICK {
            let Ok(msg) = self.rx.try_recv() else { break };
            n += 1;

            // An `Inbound` whose server is not in the table is dropped,
            // silently and deliberately: ids are never reused, so this can only
            // be a frame that raced its own teardown.
            let Some(i) = self.servers.iter().position(|s| s.id == msg.server) else {
                continue;
            };

            if let NetEvent::Failed { why } = &msg.ev {
                failed.push((msg.server, why.clone()));
            }
            if matches!(msg.ev, NetEvent::Closed { .. }) {
                closed.push(msg.server);
            }

            // STATE FIRST, ALWAYS, WITH NO REFERENCE TO ANY WINDOW.
            let width = serverwin::log_width(ui, msg.server);
            let th = ui.theme().clone();
            let st = &mut self.servers[i];
            let mut w = Writer {
                m: &mut self.measure,
                th: &th,
                width,
                log_dir: self.settings.history.then(store::history_dir),
                key: store::history_key(&st.host, st.port),
            };
            let ch = state::apply(st, &msg.ev, &mut w);

            if let NetEvent::Opened { .. } = &msg.ev {
                // The window is opened on the first success and not before: a
                // dial that fails leaves nothing on screen to close. The
                // connect box goes at the same moment — it has done its job,
                // and `close` is a no-op if the person already shut it while
                // the handshake was running.
                let mut ev = Vec::new();
                connect::close(ui, &mut ev);
                self.scratch.append(&mut ev);
                self.open_server_window(ui, msg.server);
            }
            let e = touched.entry(msg.server).or_default();
            *e = e.merge(ch);
        }

        for (id, ch) in &touched {
            self.refresh(ui, *id, *ch);
            // The sidebar's one line belongs to whichever server the sidebar
            // acts on, so a background server's news does not overwrite what
            // the person is looking at.
            if ch.status && self.active == Some(*id) {
                if let Some(line) = self.server(*id).map(|s| s.status.clone()) {
                    self.status(ui, &line);
                }
            }
        }
        for id in closed {
            self.on_closed(ui, id);
        }
        for (id, why) in failed {
            self.on_failed(ui, id, &why);
        }
        if !touched.is_empty() {
            self.refresh_sidebar(ui);
        }
        n > 0
    }

    /// Copy one server's state onto its window, if it has one.
    ///
    /// The `registry.win` inside is a hint; `serverwin::refresh`'s own
    /// `window_mut` is the authority and the only place "is it on screen" is
    /// ever asked.
    fn refresh(&mut self, ui: &mut Ui, id: ServerId, what: Change) {
        let Some(win) = self.registry.win(ui, Role::Server(id)) else {
            return;
        };
        let Some(st) = self.server(id) else { return };
        // `st` is borrowed out of `self.servers` and `ui` is a separate value,
        // so this needs no clone.
        let st: &ServerState = st;
        serverwin::refresh(ui, win, st, what);
    }

    /// The link is finished. **The window and the state stay.**
    ///
    /// `_drop_server` removed the server, which it had to because its windows
    /// were shared by role; ours are per-server, and throwing away a window
    /// with a conversation in it because the socket dropped is worse than
    /// leaving it there to be read. The `* disconnected *` line and the title
    /// are `state::apply`'s and `serverwin::title_for`'s.
    fn on_closed(&mut self, ui: &mut Ui, id: ServerId) {
        // Drop the sender, so any later `send` returns false rather than
        // queueing into a channel nobody is reading.
        self.links.retain(|l| l.id != id);
        let label = self.server(id).map(|s| s.label.clone()).unwrap_or_default();
        self.status(ui, &format!("{label}: disconnected"));
        self.refresh(ui, id, Change::all());
        self.refresh_sidebar(ui);
    }

    /// The dial or the handshake failed. Terminal, and no `Closed` follows.
    ///
    /// The half-built state is discarded — there is no window and nothing was
    /// ever said — and the connect box says why, in red, with its button
    /// enabled again so the address can be corrected and tried.
    fn on_failed(&mut self, ui: &mut Ui, id: ServerId, why: &str) {
        self.links.retain(|l| l.id != id);
        self.servers.retain(|s| s.id != id);
        if self.active == Some(id) {
            self.active = self.servers.last().map(|s| s.id);
        }
        connect::failed(ui, why);
        self.status(ui, &format!("connect failed: {why}"));
        self.refresh_sidebar(ui);
    }

    // -------------------------------------------------------------------------
    // Widget events
    // -------------------------------------------------------------------------

    /// One widget event becomes one action.
    ///
    /// A `match` on `(kind, id)` against the constants in `ids.rs` and the
    /// blocks each module claims. No closures, no per-widget handlers, and no
    /// lookup table that can go stale — a widget id is a pure function of
    /// *(window, slot)*, so `ids::server_of` routes a click inside server 3's
    /// window to server 3 without a search.
    fn on_event(&mut self, ui: &mut Ui, e: &Event) -> bool {
        match (&e.kind, e.id) {
            (EventKind::MenuPicked(a), _) => {
                self.on_menu(ui, *a);
                true
            }
            (EventKind::WindowClosed, id) => self.registry.forget(id),
            (EventKind::WindowResized, id) if ids::server_of(id).is_some() => {
                serverwin::relayout(ui, id);
                true
            }
            // Which window the person is looking at is which server the
            // sidebar acts on. It is how the vendor client behaves and it means
            // Disconnect never asks "which one".
            (EventKind::WindowActivated, id) => match ids::server_of(id) {
                Some(s) if self.server(s).is_some() => {
                    self.active = Some(s);
                    self.refresh_sidebar(ui);
                    true
                }
                _ => false,
            },

            (_, id) if connect::owns(id) => {
                let ident = self.identity();
                let act = connect::on_event(ui, e, &ident);
                self.on_connect_action(ui, act);
                true
            }
            (_, id) if book::owns(id) => {
                let mut ev = Vec::new();
                let act = book::on_event(ui, e, &mut ev);
                self.scratch.append(&mut ev);
                self.on_book_action(ui, act);
                true
            }
            (_, id) if ids::server_of(id).is_some() => self.on_server_event(ui, e),
            (EventKind::Clicked, ids::SB_SERVER) => {
                self.open_server_menu(ui);
                true
            }
            (EventKind::Clicked, id) => match ids::sb_item_of(id) {
                Some(i) => {
                    self.on_sidebar(ui, i);
                    true
                }
                None => false,
            },
            _ => false,
        }
    }

    /// An event inside a server window.
    fn on_server_event(&mut self, ui: &mut Ui, e: &Event) -> bool {
        let Some(s) = ids::server_of(e.id) else {
            return false;
        };
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return false;
        };
        let act = serverwin::handle(ui, &self.servers[i], e);
        match act {
            Some(serverwin::Action::Send(body)) => {
                self.send_chat(ui, s, &body);
                true
            }
            Some(serverwin::Action::ChatContext { at, row, line }) => {
                self.context = Some((s, line));
                ui.desktop_mut().open_menu(at, menu::chat_context_menu(row));
                true
            }
            Some(serverwin::Action::UserContext { at, row, .. }) => {
                self.context = Some((s, None));
                ui.desktop_mut().open_menu(at, menu::user_context_menu(row));
                true
            }
            None => true,
        }
    }

    /// Hand a typed line to the worker.
    ///
    /// **No local echo.** The line appears when the server's 208 comes back; a
    /// client that echoes locally and also receives the echo shows every line
    /// twice, and this one is on a server that echoes.
    fn send_chat(&mut self, ui: &mut Ui, s: ServerId, body: &str) {
        let ok = self.link(s).is_some_and(|l| {
            l.send(NetCmd::Chat {
                chat_id: PUBLIC_CHAT,
                text: body.to_string(),
            })
        });
        if !ok {
            serverwin::set_status(ui, s, "not connected");
        }
    }

    // -------------------------------------------------------------------------
    // The sidebar
    // -------------------------------------------------------------------------

    /// The button bar. `impl/kdx_gui.py::Sidebar`, ported.
    ///
    /// Not closable, not maximizable, not resizable: *"Exit is one of the
    /// buttons, and there is nothing for a fixed-size bar to expand into."*
    fn build_sidebar(&mut self, ui: &mut Ui) {
        let th = ui.theme().clone();
        let mut win = Window::new(ids::SIDEBAR_WIN, Rect::new(10, 10, 166, 328), "KDX", &th)
            .closable(false)
            .maximizable(false)
            .resizable(false);

        let mut panel =
            Panel::new(ids::SIDEBAR_WIN + 0x900, Rect::new(0, 0, 164, 308)).border(true);
        {
            let p = panel.base_mut();
            p.add(Box::new(
                Panel::new(ids::SIDEBAR_WIN + 0x901, Rect::new(1, 1, 162, 52)).color(th.chrome),
            ));
            // 26 px, not 20. The Python names Tk POINT sizes and `theme.rs`
            // records that 9 pt is the 12 px this theme uses, so 20 pt is
            // 20 x 12/9 ~= 26 px. Writing the conversion down here is the only
            // way the next person does not "fix" it back to 20.
            p.add(Box::new(
                Label::new(ids::SB_LOGO, Point::new(82, 27), "K D X")
                    .color(th.accent_hi)
                    .font(th.font.with_size(26))
                    .anchor(Anchor::Center),
            ));
            p.add(Box::new(
                Button::new(ids::SB_SERVER, Point::new(3, 55), 158, "no server ▾", &th).height(19),
            ));
            for (i, name) in ids::SIDEBAR_ITEMS.iter().enumerate() {
                p.add(Box::new(
                    Button::new(
                        ids::sb_item(i),
                        Point::new(3, 78 + i as i32 * 21),
                        158,
                        *name,
                        &th,
                    )
                    .height(19),
                ));
            }
            // Over the Messages button, and it passes clicks through to it:
            // `Light::hit` returns `None`, which exists because a widget six
            // pixels over the Answer button once ate the click meant for it.
            // It never alerts in this slice; §9 names 301 as what turns it on.
            p.add(Box::new(Light::new(ids::SB_LAMP, Point::new(140, 143), 15)));
            // Built WITH a colour on purpose — see `connect.rs`. A `Label` with
            // `color: None` says "whatever the theme calls text", and
            // `remap_colors` has nothing to move, so it could never be turned
            // red for an error or re-coloured by an appearance change.
            p.add(Box::new(
                Label::new(ids::SB_STATUS, Point::new(10, 294), "not connected")
                    .color(th.text_dim)
                    .font(th.font_small)
                    .max_w(148),
            ));
        }
        win.content_mut().base_mut().add(Box::new(panel));
        ui.desktop_mut().add_window(win);
    }

    /// One of the ten buttons.
    fn on_sidebar(&mut self, ui: &mut Ui, i: usize) {
        let name = ids::SIDEBAR_ITEMS[i];
        match name {
            "Commands" => self.open_commands_menu(ui),
            "Connect..." => self.open_connect(ui),
            "Address Book" => self.open_book(ui),
            "Exit" => self.quit = true,
            // Both raise the active server's window: this client puts the user
            // list and the chat in one window per server, because the pair that
            // has to agree — who is here, and who said that — belongs side by
            // side, and there is then nothing to swap between servers.
            "Chat" | "User List" => match self.active {
                Some(s) => self.raise_server(ui, s),
                None => self.status(ui, "not connected"),
            },
            // The deferred four. They stay in the bar because the bar is the
            // look, and pressing one says what it is rather than doing nothing.
            other => {
                let seam = menu::DEFERRED
                    .iter()
                    .find(|d| d.name == other)
                    .map(|d| d.name)
                    .unwrap_or(other);
                self.status(ui, &format!("{seam}: a later slice"));
            }
        }
    }

    /// The sidebar's one line of status. Also the client's, since it is the one
    /// thing on screen that belongs to no server.
    fn status(&mut self, ui: &mut Ui, text: &str) {
        let Some(w) = ui.desktop_mut().window_mut(ids::SIDEBAR_WIN) else {
            return;
        };
        if let Some(l) = widget_mut::<Label>(w.content_mut(), ids::SB_STATUS) {
            l.set_text(text.to_string());
        }
    }

    /// The server picker's text — `kdx_gui.py::refresh_server_button`.
    fn refresh_sidebar(&mut self, ui: &mut Ui) {
        let text = {
            let view = self.rows_view();
            menu::server_button_text(&self.facts(ui, &view))
        };
        let Some(w) = ui.desktop_mut().window_mut(ids::SIDEBAR_WIN) else {
            return;
        };
        if let Some(b) = widget_mut::<Button>(w.content_mut(), ids::SB_SERVER) {
            b.set_text(text);
        }
    }

    // -------------------------------------------------------------------------
    // Menus
    // -------------------------------------------------------------------------

    /// What the menus read, gathered at the moment of opening.
    ///
    /// [`menu::ServerRow`] holds `&str`, deliberately — a menu is built from
    /// the state of one instant, shown, and thrown away, and copying every
    /// label to build one would be work for nothing. So the borrow is taken
    /// straight out of `self.servers` and the caller keeps the `Vec` alive for
    /// as long as it holds the [`menu::Facts`].
    ///
    /// The first version of this allocated the rows and `Box::leak`ed them to
    /// get the lifetime, which leaked a few hundred bytes **on every inbound
    /// batch** — `refresh_sidebar` runs from `drain_net`. A borrow that is
    /// awkward is not a reason to leak; it is a reason to name the local.
    fn rows_view(&self) -> Vec<menu::ServerRow<'_>> {
        self.servers
            .iter()
            .map(|s| menu::ServerRow {
                label: &s.label,
                name: &s.name,
                users: s.users.len(),
                up: matches!(s.link, LinkState::Up),
            })
            .collect()
    }

    fn facts<'a>(&'a self, ui: &Ui, servers: &'a [menu::ServerRow<'a>]) -> menu::Facts<'a> {
        menu::Facts {
            servers,
            active: self
                .active
                .and_then(|a| self.servers.iter().position(|s| s.id == a)),
            scale: ui.user_scale(),
            has_greeting: self
                .active_server()
                .map(|s| !s.greeting.is_empty())
                .unwrap_or(false),
            avail_h: ui.desktop().size().1,
            row_h: ui.theme().row_h,
        }
    }

    fn open_commands_menu(&mut self, ui: &mut Ui) {
        let view = self.rows_view();
        let items = menu::commands_menu(&self.facts(ui, &view));
        menu::open_under(ui, ids::SIDEBAR_WIN, ids::sb_item(0), items);
    }

    fn open_server_menu(&mut self, ui: &mut Ui) {
        let view = self.rows_view();
        let items = menu::server_menu(&self.facts(ui, &view));
        menu::open_under(ui, ids::SIDEBAR_WIN, ids::SB_SERVER, items);
    }

    /// A picked menu item. One `match` on [`menu::Command`] and nothing else:
    /// an action number never appears here and a menu label never appears in a
    /// dispatch.
    fn on_menu(&mut self, ui: &mut Ui, action: u32) {
        use menu::Command;
        let Some(cmd) = menu::decode(action) else {
            // Only reachable from a menu built somewhere it should not have
            // been, which is a bug to see rather than to swallow.
            self.status(ui, &format!("unknown menu action {action:#x}"));
            return;
        };
        match cmd {
            Command::Connect => self.open_connect(ui),
            Command::AddressBook => self.open_book(ui),
            Command::Disconnect => self.disconnect_active(ui),
            Command::Quit => self.quit = true,
            Command::ShowGreeting => self.show_greeting(ui),
            Command::CopyLine => self.copy_line(ui),
            Command::ClearChat => self.clear_chat(ui),
            Command::Scale(f) => self.set_scale(ui, f),
            Command::PickServer(n) => match self.servers.get(n).map(|s| s.id) {
                Some(s) => {
                    self.active = Some(s);
                    self.raise_server(ui, s);
                    self.refresh_sidebar(ui);
                }
                None => self.status(ui, "that server has gone"),
            },
            // Unreachable by clicking — `Menu` does not emit a pick for a
            // disabled item — and decoded anyway so nothing in a menu is a
            // number with no meaning.
            Command::Later(d) => self.status(ui, &format!("{}: a later slice", d.name)),
            Command::Notice => {}
        }
    }

    // -------------------------------------------------------------------------
    // The commands themselves
    // -------------------------------------------------------------------------

    fn identity(&self) -> connect::Identity {
        connect::Identity {
            name: self.settings.name.clone(),
            foreground: connect::rgb(self.settings.foreground),
            background: connect::rgb(self.settings.background),
        }
    }

    fn open_connect(&mut self, ui: &mut Ui) {
        let ident = self.identity();
        let mut ev = Vec::new();
        connect::open(ui, &ident, None, &mut ev);
        self.scratch.append(&mut ev);
    }

    fn open_book(&mut self, ui: &mut Ui) {
        let mut ev = Vec::new();
        book::open(ui, &mut ev);
        self.scratch.append(&mut ev);
    }

    fn on_connect_action(&mut self, ui: &mut Ui, act: connect::Action) {
        match act {
            connect::Action::None => {}
            connect::Action::Cancel => {
                let mut ev = Vec::new();
                connect::close(ui, &mut ev);
                self.scratch.append(&mut ev);
            }
            connect::Action::Connect(dial) => self.dial(ui, *dial),
        }
    }

    fn on_book_action(&mut self, ui: &mut Ui, act: book::Action) {
        match act {
            book::Action::None => {}
            book::Action::Close => {
                let mut ev = Vec::new();
                ui.desktop_mut().close_window(book::WIN, &mut ev);
                self.scratch.append(&mut ev);
            }
            book::Action::Connect(pre) => {
                let ident = self.identity();
                let mut ev = Vec::new();
                connect::open(ui, &ident, Some(&pre), &mut ev);
                self.scratch.append(&mut ev);
            }
        }
    }

    /// Start a session. Returns at once — nothing here dials.
    fn dial(&mut self, ui: &mut Ui, d: session::Dial) {
        if self.next_id > ids::MAX_SERVERS {
            // Checked, not assumed: `ids::server_win` panics past this and an
            // id that folded into another server's block would be a window
            // quietly receiving somebody else's chat.
            connect::failed(ui, "too many connections in one run; restart the client");
            return;
        }
        let id = self.next_id;
        self.next_id += 1;

        let st = ServerState::new(id, &d.host, d.port);
        self.servers.push(st);
        let handle = session::dial(
            id,
            d,
            self.tx.clone(),
            self.waker.clone(),
            self.trace.clone(),
        );
        self.links.push(handle);
        self.active = Some(id);
        self.refresh_sidebar(ui);
    }

    fn disconnect_active(&mut self, ui: &mut Ui) {
        let Some(s) = self.active else {
            self.status(ui, "not connected");
            return;
        };
        match self.link(s) {
            // `Close` makes the worker shut the socket down and end; the
            // `Closed` it sends back carries an empty `why`, which is what
            // makes "you asked for this" read differently from a drop.
            Some(l) => l.close(),
            None => self.status(ui, "not connected"),
        }
    }

    /// Put 107 in the transcript, which is where a person can read it and
    /// scroll it. The Python opens a window for it; that window is a later
    /// slice and the greeting is not lost in the meantime.
    fn show_greeting(&mut self, ui: &mut Ui) {
        let Some(s) = self.active else {
            self.status(ui, "not connected");
            return;
        };
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        if self.servers[i].greeting.is_empty() {
            self.status(ui, "this server has no greeting");
            return;
        }
        let body = self.servers[i].greeting.clone();
        // Not markup: a greeting is whatever the operator typed, and running
        // `* * *` through the markdown would turn a divider into a bullet.
        self.say(ui, s, PUBLIC_CHAT, &body, false);
        self.refresh(ui, s, Change::all());
    }

    /// Take the row a context menu was opened on somewhere it can be used.
    ///
    /// **An invention, and it is not a clipboard.** The toolkit has none —
    /// winit and softbuffer give none, and taking one is a dependency this
    /// tree has refused — so the line is put in the chat entry, which is the
    /// one place text can be edited and re-sent. Nothing is sent by this: the
    /// entry is filled and left alone. A real system clipboard is the seam
    /// (`kdx-ui` would grow it, not this file).
    fn copy_line(&mut self, ui: &mut Ui) {
        let Some((s, line)) = self.context.clone() else {
            return;
        };
        let Some(line) = line else {
            serverwin::set_status(ui, s, "nothing under the pointer to copy");
            return;
        };
        let Some(w) = ui.desktop_mut().window_mut(ids::server_win(s)) else {
            return;
        };
        if let Some(t) = widget_mut::<kdx_ui::list::TextArea>(w.content_mut(), ids::chat_entry(s)) {
            t.set_text(&line);
        }
        serverwin::set_status(ui, s, "the line is in the box, to edit or to send");
    }

    /// Empty the transcript on screen. Does **not** touch the history log —
    /// the vendor's `Clear Text` is for taking something off the screen without
    /// leaving the room, and a command that silently deleted a week of history
    /// would be a different command with the same name.
    fn clear_chat(&mut self, ui: &mut Ui) {
        // The active server, and that is correct rather than merely convenient:
        // `Desktop::on_context` raises the window under the pointer before it
        // opens its menu, so the window whose menu you are looking at is the
        // active one.
        let Some(s) = self.context.as_ref().map(|(s, _)| *s).or(self.active) else {
            return;
        };
        if let Some(i) = self.servers.iter().position(|x| x.id == s) {
            if let Some(room) = self.servers[i].chats.get_mut(&PUBLIC_CHAT) {
                room.rows.clear();
            }
            self.replayed.insert((s, PUBLIC_CHAT));
            self.refresh(ui, s, Change::all());
        }
    }

    /// Draw everything this much bigger, and remember it.
    ///
    /// Three things move together and all three are needed: the desktop's
    /// coordinate space, the measurer (a width measured at one scale is wrong
    /// at another — point sizes round), and the file, so it is the same size
    /// next time.
    fn set_scale(&mut self, ui: &mut Ui, f: f32) {
        let applied = ui.set_scale(f);
        self.measure.set_scale(ui.scale());
        self.settings.scale = applied;
        // Written on change, not at exit: a client that is killed must not lose
        // the size somebody just picked.
        if let Err(e) = self.settings.save() {
            self.status(ui, &format!("settings save failed: {e}"));
        } else {
            self.status(ui, &format!("text size {:.0}%", applied * 100.0));
        }
        self.refresh_sidebar(ui);
    }

    // -------------------------------------------------------------------------
    // Windows
    // -------------------------------------------------------------------------

    /// Open a server's window, or raise it if it is already there.
    fn open_server_window(&mut self, ui: &mut Ui, s: ServerId) {
        if let Some(win) = self.registry.win(ui, Role::Server(s)) {
            let mut ev = Vec::new();
            ui.desktop_mut().raise_window(win, &mut ev);
            self.scratch.append(&mut ev);
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let nth = self.opened;
        self.opened += 1;
        let win = serverwin::open(ui, &self.servers[i], nth);
        self.registry.remember(Role::Server(s), win);
        self.replay(ui, s, PUBLIC_CHAT);
        self.refresh(ui, s, Change::all());
    }

    fn raise_server(&mut self, ui: &mut Ui, s: ServerId) {
        self.open_server_window(ui, s);
    }

    /// Put the tail of a room's log into it, once per room per run.
    ///
    /// `kdx_gui.py::replay_chat`, ported with its reason: *"Marked as history
    /// and separated from live text: a line from last week that looks exactly
    /// like a line from now is worse than no history."* The rows are dimmed and
    /// a rule is drawn under them saying where the history stops.
    fn replay(&mut self, ui: &mut Ui, s: ServerId, cid: u32) {
        if !self.settings.history || !self.replayed.insert((s, cid)) {
            return;
        }
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let key = store::history_key(&self.servers[i].host, self.servers[i].port);
        let room = self.servers[i].room_log_name(cid);
        let rows = store::Log::new(&store::history_dir(), &key, &room).tail(HISTORY_REPLAY);
        if rows.is_empty() {
            return;
        }
        let dim = ui.theme().text_dim;
        let width = serverwin::log_width(ui, s);
        let th = ui.theme().clone();
        let last = rows[rows.len() - 1].when.clone();

        let mut out: Vec<(String, RowStyle)> = Vec::new();
        for r in &rows {
            // `when[11:16]` — the clock time only. The date is on the rule at
            // the bottom, because repeating it on every row of a conversation
            // that happened in one evening is noise.
            let stamp: String = r.when.chars().skip(11).take(5).collect();
            let line = match r.kind {
                LogKind::Note => format!("*** {stamp} {}", r.text),
                _ => format!("[{stamp}] <{}> {}", r.who, r.text),
            };
            for (t, mut st) in text::chat_rows(&mut self.measure, &th, &line, "", false, width) {
                st.fg = Some(dim);
                out.push((t, st));
            }
        }
        let rule = format!("--- above is from before, {last} ---");
        for (t, mut st) in text::chat_rows(&mut self.measure, &th, &rule, "", false, width) {
            st.fg = Some(dim);
            out.push((t, st));
        }
        // Through the same path a chat line takes, so the 300-row cap applies
        // to a replay exactly as it does to a conversation.
        self.servers[i].push_rows(cid, out);
    }

    /// Put one of OUR OWN notices in a room: composed, logged and capped
    /// exactly as a chat line is, because there is one path into a transcript.
    fn say(&mut self, ui: &mut Ui, s: ServerId, cid: u32, body: &str, markup: bool) {
        let Some(i) = self.servers.iter().position(|x| x.id == s) else {
            return;
        };
        let width = serverwin::log_width(ui, s);
        let th = ui.theme().clone();
        let rows = text::chat_rows(&mut self.measure, &th, body, "", markup, width);
        self.servers[i].push_rows(cid, rows);
    }

    // -------------------------------------------------------------------------
    // Small accessors
    // -------------------------------------------------------------------------

    /// One server's state, by id.
    pub fn server(&self, id: ServerId) -> Option<&ServerState> {
        self.servers.iter().find(|s| s.id == id)
    }

    /// Every server, in connect order — what a test and the menus read.
    pub fn servers(&self) -> &[ServerState] {
        &self.servers
    }

    /// Whose windows the sidebar acts on.
    pub fn active(&self) -> Option<ServerId> {
        self.active
    }

    fn active_server(&self) -> Option<&ServerState> {
        self.server(self.active?)
    }

    fn link(&self, id: ServerId) -> Option<&SessionHandle> {
        self.links.iter().find(|l| l.id == id)
    }

    /// A clone of the sender every worker writes into.
    ///
    /// This is the whole test seam (§6.3): a test injects inbound events by
    /// cloning the client's own `Sender<Inbound>`, so what it drives is not a
    /// mock of the channel — it *is* the channel.
    pub fn sender(&self) -> Sender<Inbound> {
        self.tx.clone()
    }

    /// Attach a session that has no worker behind it — [`session::fake_link`]'s
    /// other half — together with the state it belongs to.
    ///
    /// Test-only, and it goes through the same fields `dial` fills, so a test
    /// cannot end up exercising a shape the real path does not produce.
    pub fn attach_for_test(&mut self, st: ServerState, link: SessionHandle) {
        self.next_id = self.next_id.max(st.id + 1);
        self.active = Some(st.id);
        self.servers.push(st);
        self.links.push(link);
    }
}

// =============================================================================
// Tests
// =============================================================================
//
// The event-driven tests live in `tests/headless_client.rs`, which drives the
// real `Ui` through `mouse_down`/`key` and hands the events to `on_frame` — the
// same call the winit shell makes. What is here is what does not need one.

#[cfg(test)]
mod tests {
    use super::*;

    fn ui() -> Ui {
        let mut ui = Ui::new(1024, 768);
        ui.set_clock(Some(0.0));
        ui
    }

    /// A `~/.kdx` of this test's own. `Client::new` reads a settings file and
    /// `set_scale` writes one; neither may touch the person's real directory.
    fn home(name: &str) {
        let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/test-home/shell")
            .join(name);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        store::set_root(Some(d));
    }

    #[test]
    fn the_sidebar_is_built_and_every_button_is_reachable() {
        home("the_sidebar_is_built_and_every_button_is_reachable");
        let mut ui = ui();
        let c = Client::new_headless(&mut ui, Args::default());
        drop(c);
        let w = ui.desktop().window(ids::SIDEBAR_WIN).unwrap();
        assert_eq!(w.title, "KDX");
        assert!(!w.closable && !w.resizable && !w.maximizable);
        for i in 0..ids::SIDEBAR_ITEMS.len() {
            let b = kdx_ui::widgets::find(&w.content, ids::sb_item(i))
                .unwrap()
                .as_any()
                .downcast_ref::<Button>()
                .unwrap();
            assert_eq!(b.text(), ids::SIDEBAR_ITEMS[i]);
        }
        // The lamp is over the Messages button and does NOT take its click:
        // `Light::hit` returns None, which is why the button beneath still
        // answers. This is the assertion the six-pixel bug earned.
        let lamp = kdx_ui::widgets::find(&w.content, ids::SB_LAMP).unwrap();
        assert!(lamp
            .hit(Point::new(145, 148), Point::new(0, 0), &Theme::default())
            .is_none());
    }

    /// The connect box is up on the first frame, because an empty desktop
    /// looks broken.
    #[test]
    fn the_connect_box_is_open_from_the_start() {
        home("the_connect_box_is_open_from_the_start");
        let mut ui = ui();
        let _c = Client::new_headless(&mut ui, Args::default());
        assert!(connect::is_open(&ui));
    }

    /// The registry is a hint and the desktop is the authority: a window that
    /// has been closed is not returned even before the `WindowClosed` arrives.
    #[test]
    fn the_registry_never_hands_back_a_window_that_is_gone() {
        home("the_registry_never_hands_back_a_window_that_is_gone");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let st = ServerState::new(1, "127.0.0.1", 10600);
        let (link, _rx) = session::fake_link(1);
        c.attach_for_test(st, link);
        c.open_server_window(&mut ui, 1);
        assert!(c.registry.win(&ui, Role::Server(1)).is_some());

        let mut ev = Vec::new();
        ui.desktop_mut().close_window(ids::server_win(1), &mut ev);
        assert!(
            c.registry.win(&ui, Role::Server(1)).is_none(),
            "the desktop is the authority, not the map"
        );
        // And the `WindowClosed` clears the entry, so the next open builds one.
        for e in &ev {
            c.on_event(&mut ui, e);
        }
        assert!(c.registry.map.is_empty());
    }

    /// The command line beats the settings file, and does not overwrite it.
    #[test]
    fn the_command_line_wins_over_the_settings_file() {
        home("the_command_line_wins_over_the_settings_file");
        let mut ui = ui();
        let args = Args {
            scale: Some(1.5),
            name: Some("from-the-command-line".into()),
            ..Args::default()
        };
        let c = Client::new_headless(&mut ui, args);
        assert_eq!(ui.user_scale(), 1.5);
        assert_eq!(c.settings.name, "from-the-command-line");
        // The measurer moved with it — a width measured at 1.0 is wrong at 1.5.
        assert_eq!(c.measure.scale(), ui.scale());
    }

    /// An `Inbound` for a server nobody has heard of changes nothing at all.
    #[test]
    fn an_event_for_an_unknown_server_is_dropped() {
        home("an_event_for_an_unknown_server_is_dropped");
        let mut ui = ui();
        let mut c = Client::new_headless(&mut ui, Args::default());
        let tx = c.sender();
        tx.send(Inbound {
            server: 999,
            ev: NetEvent::Chat {
                chat_id: PUBLIC_CHAT,
                sender: 1,
                text: "nowhere".into(),
            },
        })
        .unwrap();
        c.on_frame(&mut ui, &[]);
        assert!(c.servers.is_empty());
        assert!(ui.desktop().window(ids::server_win(999)).is_none());
    }
}
