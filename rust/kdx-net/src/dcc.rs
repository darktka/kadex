//! Answering a Direct Client Connection, and the calls that arrive on it (§8, §9).
//!
//! A port of `impl/kdx/dcc.py`'s `DCCServer`. [`crate::conn::Conn::connect_dcc`]
//! dials another client; this is the other half, so two clients can reach each
//! other with **no server anywhere** — which is what DCC is. The server's only
//! part in a call is handing out peers' addresses in a 222/223 (§9).
//!
//! # Two kinds of link arrive on one port
//!
//! A **control** link opens with the 36-byte no-login opener at version
//! `0x01100000` and is keyed with the guest key, because DCC has no account and
//! no password and both ends already know it (§8.1).
//!
//! A **voice** link opens with 44 bytes at version `0x01100005` and is keyed
//! with the 32 bytes of the SKPK *we* sent that peer on the control link (§9.2).
//!
//! They are told apart by the opener alone, which is why the handshake is run
//! in two halves here: [`crate::accept::read_opener`] first, then the key, then
//! the rest. A listener that picked a key before it looked would answer half
//! the connections it gets with the wrong one.
//!
//! # A responder that says nothing leaves the peer waiting
//!
//! §8.2, `CONFIRMED` against a real 1.620 client: "a bare responder that answers
//! the handshake and says nothing more leaves it waiting" — its Connecting
//! window sits at *"Logged in. Waiting for info…"* forever. A real peer opens
//! with its SKPK and its identity, so this does too, on the listener's own
//! thread rather than leaving it to whoever reads the channel.
//!
//! # There is one responder, and it is not in this file
//!
//! The four messages are [`crate::accept::accept_with`], the same driver `kdxd`
//! answers a login with. §8.2 is why: `impl/kdx/dcc.py` has *two* responder
//! paths and "fixing one and testing through the other is how the
//! demanded-position rule appeared to still be broken after it had been found".

use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use kdx_proto::keyderive::MASTER_LEN;

use crate::accept::{accept_after_opener, read_opener_with, Credentials, Limits, Role};
use crate::conn::Conn;
use crate::handshake::responder::OpenerShape;
use crate::messages;
use crate::voice;

/// A link that arrived.
///
/// The `Conn` is past its handshake and ready for §3 frames, with its read
/// timeout cleared — which is right for both kinds: a control link may say
/// nothing for hours, and a voice link says nothing until somebody presses a
/// button.
pub enum Incoming {
    /// A DCC control link (§8.1). Our SKPK and our identity have already been
    /// sent on it.
    Control {
        conn: Conn,
        addr: SocketAddr,
        /// What we told this peer to dial us on, so the caller can match a
        /// voice link arriving later against the control link that preceded it.
        skpk: Vec<u8>,
    },
    /// A voice link (§9.2), keyed with the SKPK we handed over earlier.
    Voice { conn: Conn, addr: SocketAddr },
    /// A connection that did not become either. Carried rather than logged:
    /// this crate has no log, and a client that cannot say *why* a call did
    /// not arrive is the client §9.1 spent a day in front of.
    Failed { addr: SocketAddr, why: String },
}

/// What a listener answers with.
#[derive(Clone)]
pub struct Identity {
    /// The name a peer sees. `kdx_gui.py` sends the same one it logs in with.
    pub name: String,
    /// The port to advertise in the SKPK and in the identity: **the port we
    /// listen on**, not the one a call happened to come from. A client that
    /// advertised the latter would be unreachable for voice.
    pub port: u16,
}

/// A listener on one port.
///
/// Dropping it stops the accept loop; the links it has already handed over are
/// unaffected, because a `Conn` owns its socket.
pub struct Listener {
    port: u16,
    stop: Arc<AtomicBool>,
    /// Kept so the thread can be joined on drop rather than detached.
    thread: Option<JoinHandle<()>>,
    /// This listener's SKPK, whose first 32 bytes key every voice link that
    /// arrives. Fixed for the listener's life, as the Python's is: a peer that
    /// was handed one an hour ago must still be able to call.
    skpk: Vec<u8>,
}

impl Listener {
    /// Bind and start answering. Port 0 asks the kernel to choose, which is
    /// what a test wants and what [`Listener::port`] then reports.
    pub fn bind(port: u16, identity: Identity) -> io::Result<(Listener, Receiver<Incoming>)> {
        let sock = TcpListener::bind(("0.0.0.0", port))?;
        let bound = sock.local_addr()?.port();
        // The SKPK advertises the port we ACTUALLY got, which differs from the
        // one asked for whenever that was 0.
        let skpk = voice::build_skpk(bound);
        let mut ident = identity;
        ident.port = bound;

        let (tx, rx) = channel();
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = Arc::clone(&stop);
            let skpk = skpk.clone();
            thread::Builder::new()
                .name("kdx-dcc-listen".to_string())
                .spawn(move || accept_loop(sock, stop, skpk, ident, tx))?
        };
        Ok((
            Listener {
                port: bound,
                stop,
                thread: Some(thread),
                skpk,
            },
            rx,
        ))
    }

    /// The port actually bound.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// This listener's SKPK — what peers are told to key a voice link with.
    pub fn skpk(&self) -> &[u8] {
        &self.skpk
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        // A dial to our own port, so `accept` returns instead of sitting until
        // somebody else calls. `TcpListener` has no interrupt and no timeout
        // in std; the Python sets `settimeout(0.5)` and polls, which costs a
        // wakeup twice a second for the life of the client. One connection at
        // shutdown is cheaper and stops immediately.
        let _ = TcpStream::connect(("127.0.0.1", self.port));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn accept_loop(
    sock: TcpListener,
    stop: Arc<AtomicBool>,
    skpk: Vec<u8>,
    identity: Identity,
    tx: Sender<Incoming>,
) {
    for stream in sock.incoming() {
        if stop.load(Ordering::Relaxed) {
            return;
        }
        let Ok(stream) = stream else { continue };
        let addr = stream
            .peer_addr()
            .unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
        // A thread per link, as both Python accept loops do. There is no gate
        // here and there is one in `kdxd`: a server answers strangers by the
        // hundred and a client answers the peers it is talking to, so the cap
        // that belongs beside a server's handshake would be a cap on how many
        // friends somebody has.
        let skpk = skpk.clone();
        let identity = identity.clone();
        let peer_tx = tx.clone();
        let spawned = thread::Builder::new()
            .name("kdx-dcc-peer".to_string())
            .spawn(move || {
                let msg = match serve(stream, &skpk, &identity, addr) {
                    Ok(inc) => inc,
                    Err(why) => Incoming::Failed { addr, why },
                };
                let _ = peer_tx.send(msg);
            });
        if spawned.is_err() {
            let _ = tx.send(Incoming::Failed {
                addr,
                why: "no thread could be started for this call".to_string(),
            });
        }
    }
}

/// One connection, from its opener to a link somebody can use.
fn serve(
    mut stream: TcpStream,
    skpk: &[u8],
    identity: &Identity,
    addr: SocketAddr,
) -> Result<Incoming, String> {
    let limits = Limits::default();
    let deadline = std::time::Instant::now() + limits.deadline;
    // **The opener first, and the key second.** Which key this link is keyed
    // with is a property of the opener, so nothing can be decided before it is
    // read — see this module's head.
    let opener = read_opener_with(&mut stream, deadline, limits.read_timeout)
        .map_err(|e| format!("{e}"))?;
    let voice_link = matches!(opener.shape, OpenerShape::Voice);

    let mut key = [0u8; MASTER_LEN];
    key.copy_from_slice(&skpk[..MASTER_LEN]);
    let creds = move |o: &crate::accept::Opener| -> Option<Credentials> {
        match o.shape {
            OpenerShape::NoLogin => Some(Credentials::guest()),
            OpenerShape::Voice => Some(Credentials::voice(key)),
            // A login or a transfer opener on a client's DCC port is not a
            // thing that happens; refusing costs the peer the same four
            // messages a wrong key does (§4.4), which is what
            // `accept_with` sends.
            OpenerShape::Login | OpenerShape::Transfer { .. } => None,
        }
    };

    // The opener goes back to the driver rather than being answered here:
    // `accept_after_opener` is the same code `kdxd` answers a login with, and
    // the two rules §8.2 spent a day on live in it. A listener that ran the
    // last three messages by hand would be the second responder path this port
    // exists not to have.
    let accepted = accept_after_opener(stream, opener, Role::Peer, &creds, None, limits, deadline)
        .map_err(|e| format!("{e}"))?;
    let mut conn = accepted.conn;

    if voice_link {
        return Ok(Incoming::Voice { conn, addr });
    }
    // §8.2: a responder that answers the handshake and says nothing leaves a
    // real client at "Logged in. Waiting for info…". A real peer opens with
    // these two.
    conn.send_message(voice::op::SKPK, skpk)
        .map_err(|e| format!("the SKPK could not be sent: {e}"))?;
    conn.send_message(
        messages::op::SET_IDENTITY,
        &messages::build_set_identity(&identity.name, None, None, None, identity.port as u32),
    )
    .map_err(|e| format!("the identity could not be sent: {e}"))?;
    Ok(Incoming::Control {
        conn,
        addr,
        skpk: skpk.to_vec(),
    })
}
