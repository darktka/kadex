//! Asking the router for the DCC port, off the UI thread.
//!
//! The protocol half is [`kdx_net::upnp`] and this is the client half: when to
//! ask, what to do with the answer, and how to keep a search that can take
//! several seconds out of a window that redraws forty times a second. Ported
//! from `kdx_gui.py`'s `upnp_map` / `upnp_unmap` / `upnp_window`, which is the
//! original client's **"Configure UPnP Router for DCC"** and its **UPnP
//! Journal**.
//!
//! # Why any of this exists
//!
//! [`crate::call`] listens for DCC on a port (§8, §9). Behind a home router
//! that port is unreachable from outside, so a peer can link but nobody can
//! call in — and the failure looks exactly like the client being broken, since
//! everything on this side says "answering on port 10600". A forwarding rule
//! is what makes that sentence true, and this asks for one.
//!
//! # Best effort, said out loud
//!
//! **Every outcome here is somebody else's router.** No router, an old router,
//! a router with UPnP switched off, a router that refuses because another
//! machine already has the port — all ordinary, none of them a reason to stop
//! listening (a peer on the same LAN can still call), and none of them
//! something this client can fix. So nothing here fails loudly; it writes what
//! happened into a [`Journal`] the person can read, which is why the vendor
//! ships that window and why this does.
//!
//! # Two threads and no shared mutable state beyond a mutex
//!
//! [`Router::map`] spawns a worker. The worker owns the whole conversation with
//! the router and reports through a channel; the journal is behind a mutex
//! because both sides touch it — the worker appends, the window reads — and it
//! is a `Vec<String>` that grows a handful of lines per attempt.
//!
//! The one thing that is **not** on a worker is [`Router::unmap_now`], and the
//! reason is in its own doc: at exit there is nothing left to join a thread
//! from.

use std::net::SocketAddr;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use kdx_net::upnp::{self, Journal, Limits, Mapping};

/// How long a removal at exit may hold the process up.
///
/// Short on purpose: this runs after the window is gone, so every millisecond
/// of it is a person watching an application that will not quit. One SOAP call
/// to a device on the same LAN is a few milliseconds; a router that is not
/// answering gets this long and then keeps its rule.
pub const EXIT_BUDGET: Duration = Duration::from_millis(1200);

/// Where a search is allowed to go.
///
/// **Three states and not a `bool` plus an address**, because the third one is
/// load-bearing: a client built headless — a test, a screenshot — must not send
/// SSDP multicast onto whatever network the machine running it happens to be
/// on. That is not a preference, it is the difference between a test suite and
/// a test suite that pokes at somebody's router, and it must not be reachable
/// by flipping the user-facing setting back on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Search {
    /// The SSDP multicast group: a real network, a real router.
    Network,
    /// One address. A test with a stub gateway on loopback — see
    /// [`kdx_net::upnp::discover`], whose `to` exists for exactly this.
    At(SocketAddr),
    /// Nowhere at all.
    Nowhere,
}

/// What the worker has to say when it is done.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Note {
    /// The router agreed. `external` is what the world sees this machine as,
    /// when the router would say.
    Mapped { port: u16, external: Option<String> },
    /// Nobody answered, or the answer was no. Not an error — see this file's
    /// head — so it carries the port to say what to forward by hand.
    Failed { port: u16 },
    /// The rule was given back.
    Removed { port: u16 },
}

/// The client's side of the router conversation.
pub struct Router {
    /// Shared with the worker: it appends, the window reads.
    journal: Arc<Mutex<Journal>>,
    /// The rule we hold, if any. `None` while a worker is out.
    mapping: Option<Mapping>,
    /// The port a worker is currently asking about, so a second press of
    /// **Try Again** does not start a second search.
    asking: Option<u16>,
    tx: Sender<(Option<Mapping>, Note)>,
    rx: Receiver<(Option<Mapping>, Note)>,
    /// Where a search may go. See [`Search`].
    search: Search,
    /// The setting. Off means never ask and remove anything held.
    pub enabled: bool,
}

impl Default for Router {
    fn default() -> Router {
        Router::new()
    }
}

impl Router {
    pub fn new() -> Router {
        let (tx, rx) = channel();
        Router {
            journal: Arc::new(Mutex::new(Journal::new())),
            mapping: None,
            asking: None,
            tx,
            rx,
            search: Search::Network,
            enabled: true,
        }
    }

    /// Where searches may go. See [`Search`].
    pub fn set_search(&mut self, search: Search) {
        self.search = search;
    }

    pub fn search(&self) -> Search {
        self.search
    }

    /// The journal, copied out from under the lock.
    ///
    /// A copy and not a borrow: the worker holds the same mutex and the window
    /// draws for as long as it takes to lay out three hundred lines, and a
    /// guard held across that is a UI thread waiting on a network thread.
    pub fn lines(&self) -> Vec<String> {
        match self.journal.lock() {
            Ok(j) => j.lines().to_vec(),
            // A poisoned mutex means a worker panicked mid-write. The journal
            // is a log; losing it is not worth taking the client down for.
            Err(p) => p.into_inner().lines().to_vec(),
        }
    }

    /// The port the router is forwarding, if it is.
    pub fn mapped_port(&self) -> Option<u16> {
        self.mapping.as_ref().map(|m| m.port)
    }

    /// Whether a search is out.
    pub fn busy(&self) -> bool {
        self.asking.is_some()
    }

    /// Whether asking is possible at all: the setting is on **and** this build
    /// is allowed onto a network.
    pub fn can_ask(&self) -> bool {
        self.enabled && self.search != Search::Nowhere
    }

    /// Ask the router to forward `port`, on a worker thread.
    ///
    /// Returns what to say now; the answer arrives later through [`take`].
    /// Doing nothing is an outcome and says why, because "I pressed Try Again
    /// and nothing happened" is the state this window exists to prevent.
    ///
    /// [`take`]: Router::take
    pub fn map(&mut self, port: u16) -> String {
        if !self.enabled {
            return "UPnP is off — nothing was asked of the router".to_string();
        }
        if self.search == Search::Nowhere {
            // Said plainly rather than silently doing nothing: a screenshot of
            // Voice Controls should not claim a mapping it never asked for.
            return "UPnP is not asked for in this build".to_string();
        }
        if let Some(p) = self.asking {
            return format!("still asking the router about port {p}");
        }
        if self.mapped_port() == Some(port) {
            return format!("the router is already forwarding port {port}");
        }
        // A different port than the one we hold: give the old one back first,
        // or the router keeps a rule pointing at a socket nothing is on.
        if self.mapping.is_some() {
            self.unmap();
        }
        self.asking = Some(port);
        let journal = Arc::clone(&self.journal);
        let tx = self.tx.clone();
        let gateway = match self.search {
            Search::At(a) => Some(a),
            // `None` is the multicast group; `Nowhere` was refused above.
            _ => None,
        };
        let started = std::thread::Builder::new()
            .name("kdx-upnp".to_string())
            .spawn(move || {
                // The worker's own journal, merged back under the lock at each
                // step. `map_port` wants `&mut Journal` for the whole walk, and
                // holding the client's lock for the length of a network search
                // would freeze the window that is showing the search.
                let mut j = Journal::new();
                let limits = Limits::default();
                let mapping = upnp::map_port(port, upnp::DESCRIPTION, limits, gateway, &mut j);
                let note = match &mapping {
                    Some(m) => Note::Mapped {
                        port,
                        external: m.external_ip(limits.http, &mut j),
                    },
                    None => Note::Failed { port },
                };
                merge(&journal, j);
                // A send that fails is a client that has already quit.
                let _ = tx.send((mapping, note));
            });
        match started {
            Ok(_) => format!("asking the router to forward TCP {port}…"),
            Err(e) => {
                self.asking = None;
                format!("could not start the UPnP search: {e}")
            }
        }
    }

    /// Give the rule back, on a worker thread. Returns what to say now.
    pub fn unmap(&mut self) -> String {
        let Some(mapping) = self.mapping.take() else {
            return "there is no mapping to remove".to_string();
        };
        let port = mapping.port;
        let journal = Arc::clone(&self.journal);
        let tx = self.tx.clone();
        let started = std::thread::Builder::new()
            .name("kdx-upnp-off".to_string())
            .spawn(move || {
                let mut j = Journal::new();
                mapping.remove(Limits::default().http, &mut j);
                merge(&journal, j);
                let _ = tx.send((None, Note::Removed { port }));
            });
        match started {
            Ok(_) => format!("asking the router to stop forwarding TCP {port}…"),
            Err(e) => format!("could not remove the mapping for {port}: {e}"),
        }
    }

    /// Give the rule back **here, now**, and never mind the thread.
    ///
    /// Called on the way out. A worker is no use at exit: the process is about
    /// to end, a daemon thread dies with it, and the whole point of removing
    /// the rule is that it happens — the original client's rules stay on the
    /// router for ever and that is the behaviour being fixed. So this blocks,
    /// for at most [`EXIT_BUDGET`], which is short enough that nobody watches
    /// the client hang and long enough for a router on the same wire.
    pub fn unmap_now(&mut self) -> bool {
        let Some(mapping) = self.mapping.take() else {
            return false;
        };
        let mut j = Journal::new();
        let ok = mapping.remove(EXIT_BUDGET, &mut j);
        merge(&self.journal, j);
        ok
    }

    /// Whatever a worker has finished. Called every tick.
    pub fn take(&mut self) -> Vec<Note> {
        let mut out = Vec::new();
        while let Ok((mapping, note)) = self.rx.try_recv() {
            match &note {
                Note::Mapped { .. } => {
                    self.mapping = mapping;
                    self.asking = None;
                }
                Note::Failed { .. } => {
                    self.asking = None;
                }
                // `unmap` already took the mapping; this is only the receipt.
                Note::Removed { .. } => {}
            }
            out.push(note);
        }
        out
    }

    /// What a [`Note`] should be said as, in one line.
    ///
    /// The Python's wording, kept: *"no UPnP router answered - forward TCP %d
    /// yourself if people cannot call you"*. The advice is the point — a
    /// failure with nothing to do about it is a failure that reads as a bug in
    /// this client.
    pub fn say(note: &Note) -> String {
        match note {
            Note::Mapped {
                port,
                external: Some(ip),
            } => format!("the router is forwarding TCP {port} to you, at {ip}"),
            Note::Mapped {
                port,
                external: None,
            } => format!("the router is forwarding TCP {port}"),
            Note::Failed { port } => format!(
                "no UPnP router answered — forward TCP {port} yourself if people cannot call you"
            ),
            Note::Removed { port } => format!("the router is no longer forwarding TCP {port}"),
        }
    }
}

/// Fold a worker's journal into the shared one, in order.
fn merge(shared: &Arc<Mutex<Journal>>, from: Journal) {
    let mut lock = match shared.lock() {
        Ok(l) => l,
        Err(p) => p.into_inner(),
    };
    for line in from.lines() {
        // Already stamped by the worker's own `say`, so pushed as text rather
        // than stamped twice.
        lock.push_line(line.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A headless build does not touch the network, whatever the setting says.
    #[test]
    fn nowhere_is_not_reachable_by_turning_the_setting_back_on() {
        let mut r = Router::new();
        r.set_search(Search::Nowhere);
        r.enabled = true;
        assert!(!r.can_ask());
        let said = r.map(10600);
        assert!(said.contains("not asked for"), "{said}");
        assert!(!r.busy(), "no worker went out");
        assert_eq!(r.take(), Vec::<Note>::new());
    }

    #[test]
    fn a_router_that_is_off_asks_nothing() {
        let mut r = Router::new();
        r.enabled = false;
        assert!(r.map(10600).contains("UPnP is off"));
        assert!(!r.busy());
        assert_eq!(r.take(), Vec::<Note>::new());
    }

    #[test]
    fn there_is_nothing_to_remove_before_there_is_a_mapping() {
        let mut r = Router::new();
        assert!(r.unmap().contains("no mapping"));
        assert!(!r.unmap_now());
    }

    /// Each outcome says what to do about it, which is the whole reason the
    /// journal window exists.
    #[test]
    fn every_outcome_is_a_sentence_a_person_can_act_on() {
        let mapped = Router::say(&Note::Mapped {
            port: 10600,
            external: Some("203.0.113.7".into()),
        });
        assert!(mapped.contains("10600") && mapped.contains("203.0.113.7"), "{mapped}");
        // Without an external address it must still be a complete sentence.
        let bare = Router::say(&Note::Mapped {
            port: 10600,
            external: None,
        });
        assert!(bare.contains("forwarding TCP 10600"), "{bare}");
        assert!(!bare.contains("at "), "no dangling 'at': {bare}");
        // The failure carries the instruction — the Python's own wording.
        let failed = Router::say(&Note::Failed { port: 10600 });
        assert!(failed.contains("forward TCP 10600 yourself"), "{failed}");
        assert!(Router::say(&Note::Removed { port: 10600 }).contains("no longer"));
    }
}
