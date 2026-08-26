//! Placing and holding a voice call (§8, §9).
//!
//! `kdx-net` has the wire — the DCC listener, the SKPK, the four voice messages
//! and the codec — and [`crate::audio`] has the devices. This is what runs
//! between them: threads that move PCM one way and frames the other, and an
//! event channel the shell drains on its own tick, exactly as `session.rs` does
//! for a server connection and `transfer.rs` for a download.
//!
//! # A call is not made through a server
//!
//! **You DCC-connect to somebody first, and then you call them.** That is
//! Haxial's own description ("first connect to someone using DCC… then Commands
//! → the person → Voice Chat"), and §8.2 records where the vendor's client puts
//! it: *Connect… → Type: Client/DCC*, and specifically **not** in the user-list
//! context menu, "which is where this was looked for and not found for some
//! time".
//!
//! The one server-mediated route is **222/223 Get Chat DCC Addresses**, and it
//! is not recovered: a server answers 222 with error `0x14`, because DCC is
//! peer-to-peer and 222/223 are a client-to-client exchange nobody has
//! captured. So a peer is reached by an address somebody types, and this module
//! offers no other way — inventing a payload for 223 would be a guess in the
//! one place a guess cannot be checked.
//!
//! # The precondition is a window
//!
//! §9.3, `CONFIRMED`: the remote peer must have its **Voice Controls window
//! open**, or the initiator refuses with *"The remote user does not have
//! his/her Voice Controls window open."* — and the peer signals it in the 1001,
//! `(0, 0)` to accept and `(100, 7)` to refuse. So [`Voice::answerable`] is not
//! a preference; it is the protocol, and the window sets it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use kdx_net::adpcm;
use kdx_net::conn::Conn;
use kdx_net::dcc::{self, Incoming, Listener};
use kdx_net::voice::{self, op, Format};

use crate::audio::{self, level};

/// How often a pump thread looks for work when there is none.
///
/// A frame is 500 ms, so 20 ms is forty looks per frame — idle enough to cost
/// nothing and fine-grained enough that a frame is never held.
const TICK: Duration = Duration::from_millis(20);

/// What the machinery tells the window.
#[derive(Clone, Debug)]
pub enum Event {
    /// A DCC control link came up, either way round.
    PeerUp { id: PeerId, who: String, addr: String },
    /// It went away.
    PeerGone { id: PeerId, why: String },
    /// The peer's 117 arrived: where to call it, and what to key the call
    /// with. Its own event rather than a field on `PeerUp`, because an SKPK
    /// comes *after* the link is up and may never come at all.
    PeerVoice {
        id: PeerId,
        host: String,
        port: u16,
        key: [u8; 32],
    },
    /// A voice link arrived and is waiting for [`Voice::answer`].
    Ringing { id: PeerId, addr: String },
    /// A call is up, in either direction.
    CallUp { id: PeerId, format: Format },
    /// A call ended.
    CallEnded { id: PeerId, why: String },
    /// Something to put on the status line.
    Note(String),
}

/// A peer, numbered by us. Not a user id — a DCC peer has no account.
pub type PeerId = u32;

/// One live meter, written by a pump thread and read by the window.
///
/// A `u32` of `level * 10_000`, `Relaxed`, because it is a hint for a meter and
/// nothing else is published through it. `transfer.rs` says the same about its
/// progress counter, and for the same reason.
#[derive(Default)]
pub struct Meters {
    pub send: AtomicU32,
    pub recv: AtomicU32,
    pub frames_sent: AtomicU32,
    pub frames_recv: AtomicU32,
}

impl Meters {
    fn set(slot: &AtomicU32, pcm: &[i16]) {
        slot.store((level(pcm) * 10_000.0) as u32, Ordering::Relaxed);
    }
    /// 0.0 to 1.0.
    pub fn send_level(&self) -> f32 {
        self.send.load(Ordering::Relaxed) as f32 / 10_000.0
    }
    pub fn recv_level(&self) -> f32 {
        self.recv.load(Ordering::Relaxed) as f32 / 10_000.0
    }
}

/// A DCC peer we are holding a control link with.
pub struct Peer {
    pub id: PeerId,
    pub who: String,
    pub addr: String,
    /// Where to dial for voice: the port out of the peer's SKPK, which is what
    /// §9.2 says a voice link goes to — **not** the port the control link came
    /// from.
    pub voice_addr: Option<(String, u16)>,
    /// The peer's SKPK key, if it has sent one. A call TO them is keyed with
    /// it; a call FROM them is keyed with ours.
    pub key: Option<[u8; 32]>,
    /// Set while a call with this peer is up.
    pub in_call: bool,
}

/// Everything voice: the listener, the peers, and at most one call.
///
/// One call at a time, because that is what one pair of ears is. A conference
/// is a mesh of these (§9) and is the next slice.
pub struct Voice {
    listener: Option<Listener>,
    incoming: Option<Receiver<Incoming>>,
    events_tx: Sender<Event>,
    events_rx: Receiver<Event>,
    pub peers: Vec<Peer>,
    next_id: PeerId,
    /// The §9.3 precondition, shared with every pump thread: **is our Voice
    /// Controls window open?** A 1000 that arrives while this is false is
    /// answered with a refusal, which is what the vendor's client does.
    answerable: Arc<AtomicBool>,
    /// A voice link that has arrived and not yet been answered.
    ringing: Option<(PeerId, Conn)>,
    call: Option<Call>,
    pub meters: Arc<Meters>,
    /// What the devices said when they were last opened. Kept so a window can
    /// say "no microphone" rather than nothing.
    pub sink_name: Result<&'static str, String>,
    pub source_name: Result<&'static str, String>,
}

struct Call {
    peer: PeerId,
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl Default for Voice {
    fn default() -> Voice {
        Voice::new()
    }
}

impl Voice {
    pub fn new() -> Voice {
        let (events_tx, events_rx) = channel();
        Voice {
            listener: None,
            incoming: None,
            events_tx,
            events_rx,
            peers: Vec::new(),
            next_id: 1,
            answerable: Arc::new(AtomicBool::new(false)),
            ringing: None,
            call: None,
            meters: Arc::new(Meters::default()),
            sink_name: Err("not opened".to_string()),
            source_name: Err("not opened".to_string()),
        }
    }

    /// The port we answer on, once [`Voice::listen`] has run.
    pub fn port(&self) -> Option<u16> {
        self.listener.as_ref().map(|l| l.port())
    }

    /// Whether our Voice Controls window is open, which is what decides whether
    /// a call to us is accepted (§9.3).
    pub fn answerable(&self) -> bool {
        self.answerable.load(Ordering::Relaxed)
    }

    pub fn set_answerable(&self, on: bool) {
        self.answerable.store(on, Ordering::Relaxed);
    }

    /// Start answering DCC on `port`, and open the devices.
    ///
    /// Idempotent: opening the window twice must not bind twice.
    pub fn listen(&mut self, port: u16, name: &str) -> Result<u16, String> {
        if let Some(l) = &self.listener {
            return Ok(l.port());
        }
        let (l, rx) = Listener::bind(
            port,
            dcc::Identity {
                name: name.to_string(),
                port,
            },
        )
        .map_err(|e| format!("port {port}: {e}"))?;
        let bound = l.port();
        self.listener = Some(l);
        self.incoming = Some(rx);
        Ok(bound)
    }

    /// Stop answering. Any call in progress ends with it.
    pub fn stop(&mut self) {
        self.end_call("the Voice Controls window was closed");
        self.listener = None;
        self.incoming = None;
        self.peers.clear();
        self.ringing = None;
    }

    /// Dial another client's DCC port and hold the control link (§8.1).
    pub fn dial(&mut self, host: &str, port: u16, our_name: &str) -> Result<PeerId, String> {
        let mut conn = Conn::connect_dcc(host, port).map_err(|e| format!("{host}:{port}: {e}"))?;
        // Ours first, as a real peer does: it is how they learn where to call
        // us back, and §8.2 is explicit that a link where nobody says anything
        // leaves the other end waiting.
        let skpk = self
            .listener
            .as_ref()
            .map(|l| l.skpk().to_vec())
            .unwrap_or_else(|| voice::build_skpk(port));
        conn.send_message(op::SKPK, &skpk)
            .map_err(|e| format!("our SKPK: {e}"))?;
        conn.send_message(
            kdx_net::messages::op::SET_IDENTITY,
            &kdx_net::messages::build_set_identity(
                our_name,
                None,
                None,
                None,
                self.port().unwrap_or(0) as u32,
            ),
        )
        .map_err(|e| format!("our identity: {e}"))?;

        let id = self.take_id();
        self.peers.push(Peer {
            id,
            who: format!("{host}:{port}"),
            addr: format!("{host}:{port}"),
            voice_addr: None,
            key: None,
            in_call: false,
        });
        self.pump_control(id, conn, host.to_string());
        Ok(id)
    }

    /// Call a peer we already hold a control link with (§9.2).
    pub fn call(&mut self, peer: PeerId) -> Result<(), String> {
        if self.call.is_some() {
            return Err("a call is already up".to_string());
        }
        let Some(p) = self.peers.iter().find(|p| p.id == peer) else {
            return Err("no such peer".to_string());
        };
        let (Some((host, vport)), Some(key)) = (p.voice_addr.clone(), p.key) else {
            return Err(
                "that peer has not sent an SKPK yet, so there is nowhere to call and \
                 nothing to key it with"
                    .to_string(),
            );
        };
        // **A second connection**, to the port the peer's SKPK named, keyed with
        // the peer's SKPK (§9.2).
        let mut conn =
            Conn::connect_voice(&host, vport, &key).map_err(|e| format!("{host}:{vport}: {e}"))?;
        conn.send_message(op::START, &[])
            .map_err(|e| format!("1000: {e}"))?;
        self.start_call(peer, conn, true);
        Ok(())
    }

    /// Answer the call that is ringing.
    pub fn answer(&mut self) -> Result<(), String> {
        let Some((peer, conn)) = self.ringing.take() else {
            return Err("nothing is ringing".to_string());
        };
        if self.call.is_some() {
            return Err("a call is already up".to_string());
        }
        self.start_call(peer, conn, false);
        Ok(())
    }

    /// Refuse whatever is ringing, or hang up whatever is up.
    pub fn end_call(&mut self, why: &str) {
        self.ringing = None;
        let Some(call) = self.call.take() else { return };
        call.stop.store(true, Ordering::Relaxed);
        for t in call.threads {
            let _ = t.join();
        }
        for p in &mut self.peers {
            if p.id == call.peer {
                p.in_call = false;
            }
        }
        self.meters.send.store(0, Ordering::Relaxed);
        self.meters.recv.store(0, Ordering::Relaxed);
        let _ = self.events_tx.send(Event::CallEnded {
            id: call.peer,
            why: why.to_string(),
        });
    }

    pub fn in_call(&self) -> Option<PeerId> {
        self.call.as_ref().map(|c| c.peer)
    }

    pub fn is_ringing(&self) -> Option<PeerId> {
        self.ringing.as_ref().map(|(id, _)| *id)
    }

    /// Everything that has happened since the last tick. Called from
    /// `on_frame`, which is the one place the client reads the world.
    pub fn drain(&mut self) -> Vec<Event> {
        let mut out = Vec::new();
        // The listener first: a link that arrived is a peer or a call.
        while let Some(rx) = &self.incoming {
            match rx.try_recv() {
                Ok(Incoming::Control { conn, addr, .. }) => {
                    let id = self.take_id();
                    self.peers.push(Peer {
                        id,
                        who: addr.ip().to_string(),
                        addr: addr.to_string(),
                        voice_addr: None,
                        key: None,
                        in_call: false,
                    });
                    out.push(Event::PeerUp {
                        id,
                        who: addr.ip().to_string(),
                        addr: addr.to_string(),
                    });
                    self.pump_control(id, conn, addr.ip().to_string());
                }
                Ok(Incoming::Voice { conn, addr }) => self.on_voice_link(conn, addr, &mut out),
                Ok(Incoming::Failed { addr, why }) => {
                    out.push(Event::Note(format!("{addr}: {why}")));
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => break,
            }
        }
        // Then whatever the pump threads have said.
        while let Ok(ev) = self.events_rx.try_recv() {
            match &ev {
                Event::PeerGone { id, .. } => {
                    let id = *id;
                    self.peers.retain(|p| p.id != id);
                    if self.in_call() == Some(id) {
                        self.end_call("the peer's link went away");
                    }
                }
                Event::PeerVoice {
                    id,
                    host,
                    port,
                    key,
                } => {
                    if let Some(p) = self.peers.iter_mut().find(|p| p.id == *id) {
                        p.voice_addr = Some((host.clone(), *port));
                        p.key = Some(*key);
                    }
                }
                _ => {}
            }
            out.push(ev);
        }
        out
    }

    fn take_id(&mut self) -> PeerId {
        let id = self.next_id;
        self.next_id += 1;
        id
    }

    /// A voice link arrived. Whether it is answered at all is §9.3's
    /// precondition, and the refusal is a 1001 — **not a closed socket**,
    /// because the vendor's client tells the caller *why*.
    fn on_voice_link(&mut self, mut conn: Conn, addr: SocketAddr, out: &mut Vec<Event>) {
        let peer = self
            .peers
            .iter()
            .find(|p| p.who == addr.ip().to_string())
            .map(|p| p.id)
            .unwrap_or(0);
        if !self.answerable() || self.call.is_some() || self.ringing.is_some() {
            // The refusal the capture carries, and the same one for both
            // reasons: §9.3 records `(100, 7)` for a closed window, and a
            // client that is already in a call has nothing better to say.
            let _ = conn.send_message(op::START_REPLY, &voice::REPLY_REFUSE);
            out.push(Event::Note(format!(
                "refused a call from {addr}: {}",
                if self.answerable() {
                    "already in one"
                } else {
                    "the Voice Controls window is not open"
                }
            )));
            return;
        }
        self.ringing = Some((peer, conn));
        out.push(Event::Ringing {
            id: peer,
            addr: addr.to_string(),
        });
    }

    /// Read a control link until it dies, learning the peer's SKPK from it.
    fn pump_control(&mut self, id: PeerId, mut conn: Conn, host: String) {
        let tx = self.events_tx.clone();
        let _ = thread::Builder::new()
            .name(format!("kdx-dcc-{id}"))
            .spawn(move || {
                loop {
                    match conn.read_frame() {
                        Ok((h, payload)) if h.msgtype == op::SKPK => {
                            // **The host is the one we are connected to, and
                            // the port is the one the SKPK names.** A voice
                            // link goes to the port the peer LISTENS on (§9.2),
                            // which is not the port this control link came
                            // from — an outbound link's remote port is theirs,
                            // but an inbound one's is an ephemeral port of
                            // theirs that nothing is listening on.
                            if let Some(sk) = voice::parse_skpk(&payload) {
                                let _ = tx.send(Event::PeerVoice {
                                    id,
                                    host: host.clone(),
                                    port: sk.port,
                                    key: sk.key,
                                });
                            }
                        }
                        Ok((h, payload)) if h.msgtype == kdx_net::messages::op::SET_IDENTITY => {
                            // A 100 carries a §6.1 record, and this is the one
                            // place a DCC peer says what to call it. Offset 0:
                            // a Set Identity is one record and nothing else.
                            if let Some((rec, _)) =
                                kdx_net::messages::parse_user_record(&payload, 0)
                            {
                                if !rec.name.is_empty() {
                                    let _ = tx.send(Event::Note(format!(
                                        "peer {id} is {}",
                                        crate::text::clip(&rec.name, crate::text::CLIP_CELL)
                                    )));
                                }
                            }
                        }
                        Ok(_) => continue,
                        Err(e) => {
                            let _ = tx.send(Event::PeerGone {
                                id,
                                why: format!("{e}"),
                            });
                            return;
                        }
                    }
                }
            });
    }

    /// Start the two pumps that make a call.
    fn start_call(&mut self, peer: PeerId, conn: Conn, we_called: bool) {
        let stop = Arc::new(AtomicBool::new(false));
        let meters = Arc::clone(&self.meters);
        let tx = self.events_tx.clone();

        // The devices, opened per call: a client that held the microphone open
        // between calls would show up in the OS's "app is using your
        // microphone" indicator for as long as it ran.
        let sink = audio::open_sink();
        let source = audio::open_source();
        self.sink_name = sink.as_ref().map(|s| s.name()).map_err(|e| e.clone());
        self.source_name = source.as_ref().map(|s| s.name()).map_err(|e| e.clone());
        if let Err(why) = &self.sink_name {
            let _ = tx.send(Event::Note(format!("no playback device: {why}")));
        }
        if let Err(why) = &self.source_name {
            let _ = tx.send(Event::Note(format!("no microphone: {why}")));
        }

        let reader = match conn.try_clone_stream() {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(Event::Note(format!("the call could not be split: {e}")));
                return;
            }
        };
        let mut rx_conn = Conn::from_parts(reader, conn.key().clone(), *conn.master(), conn.seq());
        let tx_conn = Arc::new(Mutex::new(conn));

        let mut threads = Vec::new();
        // --- inbound: frames -> the speaker ---------------------------------
        {
            let stop = Arc::clone(&stop);
            let meters = Arc::clone(&meters);
            let tx = tx.clone();
            let out_tx = Arc::clone(&tx_conn);
            let answerable = Arc::clone(&self.answerable);
            let sink = sink.ok();
            if let Ok(t) = thread::Builder::new()
                .name(format!("kdx-voice-in-{peer}"))
                .spawn(move || {
                    let _ = rx_conn.set_read_timeout(Some(TICK));
                    while !stop.load(Ordering::Relaxed) {
                        match rx_conn.read_frame() {
                            Ok((h, payload)) => match h.msgtype {
                                op::DATA => {
                                    let pcm = adpcm::decode_frame(&payload);
                                    Meters::set(&meters.recv, &pcm);
                                    meters.frames_recv.fetch_add(1, Ordering::Relaxed);
                                    if let Some(s) = &sink {
                                        s.write(&pcm);
                                    }
                                }
                                op::START => {
                                    // They pressed the button too. Answer with
                                    // whatever §9.3's precondition says.
                                    let reply = if answerable.load(Ordering::Relaxed) {
                                        voice::REPLY_ACCEPT
                                    } else {
                                        voice::REPLY_REFUSE
                                    };
                                    if let Ok(mut c) = out_tx.lock() {
                                        let _ = c.send_message(op::START_REPLY, &reply);
                                    }
                                }
                                op::START_REPLY => match voice::parse_start_reply(&payload) {
                                    Some(r) if r.accepted => {
                                        let _ = tx.send(Event::CallUp {
                                            id: peer,
                                            format: Format::default(),
                                        });
                                    }
                                    Some(r) => {
                                        let _ = tx.send(Event::CallEnded {
                                            id: peer,
                                            why: voice::Refusal::Refused(r.code).to_string(),
                                        });
                                        return;
                                    }
                                    None => {}
                                },
                                op::SET_FORMAT => {
                                    if let Some(f) = voice::parse_format(&payload) {
                                        let _ = tx.send(Event::CallUp { id: peer, format: f });
                                    }
                                }
                                _ => {}
                            },
                            Err(e) if is_timeout(&e) => continue,
                            Err(e) => {
                                let _ = tx.send(Event::CallEnded {
                                    id: peer,
                                    why: format!("{e}"),
                                });
                                return;
                            }
                        }
                    }
                })
            {
                threads.push(t);
            }
        }

        // --- outbound: the microphone -> frames ------------------------------
        {
            let stop = Arc::clone(&stop);
            let meters = Arc::clone(&meters);
            let out_tx = Arc::clone(&tx_conn);
            let source = source.ok();
            let fmt = Format::default();
            if let Ok(t) = thread::Builder::new()
                .name(format!("kdx-voice-out-{peer}"))
                .spawn(move || {
                    if we_called {
                        // The initiator announces the format right after the
                        // 1000 (§9.3). The responder never sends one.
                        if let Ok(mut c) = out_tx.lock() {
                            let _ = c.send_message(op::SET_FORMAT, &voice::build_format(&fmt));
                        }
                    }
                    let want = fmt.frame_samples();
                    let mut held: Vec<i16> = Vec::with_capacity(want);
                    while !stop.load(Ordering::Relaxed) {
                        let Some(src) = &source else {
                            thread::sleep(TICK);
                            continue;
                        };
                        held.extend(src.take(want - held.len()));
                        if held.len() < want {
                            thread::sleep(TICK);
                            continue;
                        }
                        Meters::set(&meters.send, &held);
                        let coded = adpcm::encode_frame(&held);
                        held.clear();
                        let Ok(mut c) = out_tx.lock() else { return };
                        if c.send_message(op::DATA, &coded).is_err() {
                            return;
                        }
                        meters.frames_sent.fetch_add(1, Ordering::Relaxed);
                    }
                })
            {
                threads.push(t);
            }
        }

        for p in &mut self.peers {
            if p.id == peer {
                p.in_call = true;
            }
        }
        self.call = Some(Call {
            peer,
            stop,
            threads,
        });
    }
}

impl Drop for Voice {
    fn drop(&mut self) {
        self.end_call("the client is closing");
    }
}

/// A read that ran out of time rather than a link that died.
///
/// The pump reads with a short timeout so it can notice `stop`; every one of
/// those is a normal tick and not a failure, and treating it as one would end
/// every call after twenty milliseconds of silence.
fn is_timeout(e: &kdx_net::conn::ConnError) -> bool {
    let text = e.to_string();
    text.contains("timed out") || text.contains("Resource temporarily unavailable")
}
