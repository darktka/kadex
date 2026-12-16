//! Browsing a tracker: the worker half (§7.9a).
//!
//! A **tracker** is a third Haxial program, `KDXTrackerServ`, that keeps a
//! directory of servers so clients can find them. §7.9a is `CONFIRMED`,
//! recovered by running a tracker, a server and the original client together
//! and tapping the client, and `kdx_net::tracker` has had the codecs and their
//! tests since. What has been missing is the half a person can see — the
//! connect box has carried a label saying *"A tracker is a directory of servers
//! — a later slice"* ever since, with the layout space kept for it.
//!
//! # A tracker is not a server, and this is not a session
//!
//! `session.rs` drives a *server* connection: it logs in, joins the public
//! room, holds user lists and chat and files, and lives for as long as the
//! window is open. A tracker link has none of that. It is an ordinary KDX
//! connection — same framing, same cipher, the 36-byte no-login opener of §8
//! and the **guest master key**, because "the manual's instruction to leave
//! login and password empty is literal" — carrying exactly two questions: 700
//! *what groups are there* and 702 *what is in this one*.
//!
//! So this is a request/response worker and not a session: a thread holding one
//! `Conn`, a channel of asks, a channel of answers. It is closer to
//! `transfer.rs` than to `session.rs`.
//!
//! # Why the connection is held open
//!
//! Dialling costs a handshake, and a person browsing a directory clicks from
//! group to group. `kdx_net::tracker::read_servers` correlates its reply on the
//! request's frame reference (§7.9a `CONFIRMED`: the vendor client numbered its
//! requests and each 703 came back carrying the number of the request that
//! asked for it), so several questions can be in flight on one link without
//! their answers being confused — which is the whole reason that correlation
//! was worth porting.

use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::thread;
use std::time::Duration;

use kdx_net::conn::Conn;
use kdx_net::tracker::{self, GroupList, ServerList};

/// How long a tracker gets to answer before the worker calls it dead.
///
/// Generous, because a tracker is somebody else's machine on somebody else's
/// line, and short enough that a window does not sit on "asking…" for ever.
const TIMEOUT: Duration = Duration::from_secs(20);

/// What the window asks for.
enum Ask {
    Groups,
    Servers(String),
    Close,
}

/// What comes back.
#[derive(Debug)]
pub enum Event {
    /// The link came up. Carries what the tracker calls itself, which is only
    /// ever the address — a tracker sends no identity.
    Open,
    /// The dial or the handshake failed. **Terminal**: no `Closed` follows.
    Failed(String),
    /// A 701.
    Groups(Box<GroupList>),
    /// A 703, and which group it answers.
    Servers { group: String, list: Box<ServerList> },
    /// A question failed but the link is still up.
    Note(String),
    /// The link has gone.
    Closed(String),
}

/// One tracker connection, from the UI's side.
pub struct Tracker {
    pub host: String,
    pub port: u16,
    /// Which directory this is, and therefore which scheme a server picked
    /// out of it is dialled with: a Hotline tracker lists Hotline servers.
    pub protocol: crate::session::Protocol,
    tx: Sender<Ask>,
    rx: Receiver<Event>,
    /// What the last question was, so a window can say "asking…" against the
    /// right thing.
    pub asking: Option<String>,
    pub open: bool,
}

impl Tracker {
    /// Dial, on a worker thread. Returns immediately; the outcome arrives as
    /// [`Event::Open`] or [`Event::Failed`].
    pub fn dial(host: &str, port: u16) -> Tracker {
        let (ask_tx, ask_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let (h, p) = (host.to_string(), port);
        // A named thread, as every worker in this client has: a stack trace
        // that says `kdx-tracker` is worth the line it costs.
        let _ = thread::Builder::new()
            .name("kdx-tracker".to_string())
            .spawn(move || run(&h, p, ask_rx, ev_tx));
        Tracker {
            host: host.to_string(),
            port,
            protocol: crate::session::Protocol::Kdx,
            tx: ask_tx,
            rx: ev_rx,
            asking: None,
            open: false,
        }
    }

    /// The same browser on a **Hotline** tracker (`docs/hotline-protocol.md` §11).
    ///
    /// A Hotline tracker is one flat listing over one short connection —
    /// hello, the batches, close — with no groups and no link to hold. So
    /// the worker answers `Groups` by fetching the listing and offering it as
    /// **one group** named for the tracker, and `Servers` for that group from
    /// what it fetched; a Refresh fetches again. The events are the KDX
    /// ones, so the window is untouched.
    pub fn dial_hotline(host: &str, port: u16) -> Tracker {
        let (ask_tx, ask_rx) = channel();
        let (ev_tx, ev_rx) = channel();
        let (h, p) = (host.to_string(), port);
        let _ = thread::Builder::new()
            .name("hotline-tracker".to_string())
            .spawn(move || run_hotline(&h, p, ask_rx, ev_tx));
        Tracker {
            host: host.to_string(),
            port,
            protocol: crate::session::Protocol::Hotline,
            tx: ask_tx,
            rx: ev_rx,
            asking: None,
            open: false,
        }
    }

    /// Ask for the group list (700).
    pub fn groups(&mut self) {
        self.asking = Some("the group list".to_string());
        let _ = self.tx.send(Ask::Groups);
    }

    /// Ask what is in one group (702).
    pub fn servers(&mut self, group: &str) {
        self.asking = Some(group.to_string());
        let _ = self.tx.send(Ask::Servers(group.to_string()));
    }

    /// Everything the worker has said since the last tick.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        loop {
            match self.rx.try_recv() {
                Ok(ev) => {
                    match &ev {
                        Event::Open => self.open = true,
                        Event::Failed(_) | Event::Closed(_) => self.open = false,
                        Event::Groups(_) | Event::Servers { .. } | Event::Note(_) => {
                            self.asking = None
                        }
                    }
                    out.push(ev);
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.open = false;
                    break;
                }
            }
        }
        out
    }
}

impl Drop for Tracker {
    fn drop(&mut self) {
        // The worker is blocked in `read_frame` most of the time, so this is
        // noticed when the answer to the last question arrives or the read
        // times out. Dropping the sender would do it too; saying so explicitly
        // is what makes the intent readable.
        let _ = self.tx.send(Ask::Close);
    }
}

/// What a Hotline tracker's whole listing is called as a group.
pub const HOTLINE_GROUP: &str = "All servers";

/// The Hotline worker: no held link — each `Groups` is a fresh listing
/// (§11.1), kept for the `Servers` that follows.
fn run_hotline(host: &str, port: u16, asks: Receiver<Ask>, out: Sender<Event>) {
    let addr = format!("{host}:{port}");
    let mut listing: Vec<hotline_proto::tracker::TrackerEntry> = Vec::new();
    // There is no handshake to fail before a question; the first listing is
    // what says whether this is a tracker at all.
    let _ = out.send(Event::Open);
    while let Ok(ask) = asks.recv() {
        match ask {
            Ask::Close => break,
            Ask::Groups => match hotline_net::tracker::listing(addr.as_str()) {
                Ok(list) => {
                    listing = list;
                    let group = tracker::TrackerGroup {
                        name: HOTLINE_GROUP.to_string(),
                        description: addr.clone(),
                        servers: listing.len().min(u16::MAX as usize) as u16,
                    };
                    let _ = out.send(Event::Groups(Box::new(GroupList {
                        groups: vec![group],
                        declared: 1,
                        desync: None,
                    })));
                }
                Err(e) => {
                    // A tracker that cannot be reached at all is a dead link;
                    // one that answered badly is a note against the question.
                    let _ = out.send(match e {
                        hotline_net::Error::Io(_) | hotline_net::Error::Closed | hotline_net::Error::Timeout => {
                            Event::Closed(format!("{addr}: {e}"))
                        }
                        other => Event::Note(format!("the listing: {other}")),
                    });
                }
            },
            Ask::Servers(group) => {
                let servers = listing
                    .iter()
                    .map(|e| tracker::TrackerServer {
                        name: e.name(),
                        description: e.description(),
                        address: e.address,
                        port: e.port,
                        users: e.users,
                        // A Hotline listing carries no time: the column is
                        // blank, as `trackerwin` draws a zero.
                        timestamp: 0,
                        field18: 0,
                        field1b: 0,
                    })
                    .collect();
                let _ = out.send(Event::Servers {
                    group,
                    list: Box::new(ServerList {
                        servers,
                        declared: listing.len() as u32,
                        desync: None,
                    }),
                });
            }
        }
    }
}

fn run(host: &str, port: u16, asks: Receiver<Ask>, out: Sender<Event>) {
    // §7.9a: the 36-byte no-login opener at version 0x01100000 and the guest
    // key. `Conn::connect_tracker` is that, and it is the same call `kdx-cli`
    // makes.
    let mut conn = match Conn::connect_tracker(host, port) {
        Ok(c) => c,
        Err(e) => {
            let _ = out.send(Event::Failed(format!("{host}:{port}: {e}")));
            return;
        }
    };
    if let Err(e) = conn.set_read_timeout(Some(TIMEOUT)) {
        let _ = out.send(Event::Failed(format!("{host}:{port}: {e}")));
        return;
    }
    let _ = out.send(Event::Open);

    // Blocking on the channel, not polling it: the worker has nothing to do
    // between questions, and a tracker never speaks first.
    while let Ok(ask) = asks.recv() {
        match ask {
            Ask::Close => break,
            Ask::Groups => match tracker::read_groups(&mut conn) {
                Ok(list) => {
                    let _ = out.send(Event::Groups(Box::new(list)));
                }
                Err(e) => {
                    // A refusal is one question failing; a broken connection is
                    // the end of the link. `TrackerError` tells them apart, and
                    // reporting a dead socket as a note would leave a window
                    // offering to ask again down a pipe that is gone.
                    if fatal(&e) {
                        let _ = out.send(Event::Closed(format!("{e}")));
                        return;
                    }
                    let _ = out.send(Event::Note(format!("the group list: {e}")));
                }
            },
            Ask::Servers(group) => match tracker::read_servers(&mut conn, &group) {
                Ok(list) => {
                    let _ = out.send(Event::Servers {
                        group,
                        list: Box::new(list),
                    });
                }
                Err(e) => {
                    if fatal(&e) {
                        let _ = out.send(Event::Closed(format!("{e}")));
                        return;
                    }
                    let _ = out.send(Event::Note(format!("{group}: {e}")));
                }
            },
        }
    }
    let _ = out.send(Event::Closed("closed".to_string()));
}

/// Whether this ends the link or only the question.
///
/// A tracker that refuses one request is still a tracker; a stream with no
/// findable frame boundary is not. `kdx_net::tracker::read_groups`'s own note
/// makes the same division for the same reason: "past a `FrameTooLarge` or a
/// `Desynchronised` the stream has no findable frame boundary and reading on
/// would be reading garbage".
fn fatal(e: &tracker::TrackerError) -> bool {
    !matches!(e, tracker::TrackerError::Rejected(_))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A dial that cannot connect fails once and says where.
    #[test]
    fn a_tracker_that_is_not_there_fails_and_says_so() {
        // Port 1 on loopback: nothing listens there, and the refusal is
        // immediate rather than a timeout.
        let mut t = Tracker::dial("127.0.0.1", 1);
        let mut said = None;
        for _ in 0..200 {
            for ev in t.drain() {
                if let Event::Failed(why) = ev {
                    said = Some(why);
                }
            }
            if said.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let why = said.expect("no failure was reported");
        assert!(why.contains("127.0.0.1:1"), "{why}");
        assert!(!t.open);
    }
}
