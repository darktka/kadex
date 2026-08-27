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
//! is now recovered (§9.1, `captures/rust-dcc222/`): a client in a **voice**
//! chat sends 222 with the room's id and the server answers 223 with the other
//! members' `host:port`. It was long read as "always error 0x14, peer-to-peer",
//! which was a non-voice chat being asked — a voice chat answers. The codec is
//! [`kdx_net::messages::parse_chat_dcc`] and `kdxd` answers it; wiring this
//! window to dial a whole room's 223 automatically is a mesh-from-a-room
//! feature on top, still to be built. Until then a peer is reached by an
//! address somebody types into **Dial**.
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
use crate::gate::{Gate, Mode, Sensitivity};
use crate::mixer::Mixer;

/// How often a pump thread looks for work when there is none.
///
/// A frame is 500 ms, so 20 ms is forty looks per frame — idle enough to cost
/// nothing and fine-grained enough that a frame is never held.
const TICK: Duration = Duration::from_millis(20);

/// How many calls one client will hold at once.
///
/// Policy, not a recovered constant: §9 puts no number on a conference and the
/// vendor's client has none visible. What there is instead is arithmetic — each
/// peer is a TCP connection, a thread, an ADPCM decode every 500 ms and a
/// lane in the mixer, and the microphone frame is sent once per peer. Eight is
/// far past any conversation anybody would hold and far short of anything this
/// costs real work.
pub const MAX_MESH: usize = 8;

/// How many samples the mixer hands the speaker at a time.
///
/// About 46 ms at 11025 Hz — a tenth of a voice frame, so the speaker is fed in
/// small steady pieces rather than in 500 ms lumps that would make a
/// conference sound like a series of announcements.
const MIX_BLOCK: usize = 512;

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
    /// Set while a call with this peer is up — and known to be *this* peer.
    pub in_call: bool,
    /// Set when a call is up from this peer's **address** and more than one
    /// peer is at it, so which of them is on the call cannot be known.
    ///
    /// See [`Voice::attribute`]. It is not the same as `in_call` and must not
    /// be folded into it: a row that said "in a call" would be a claim, and
    /// this is the absence of one.
    pub maybe_in_call: bool,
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
    /// Voice links that have arrived and not yet been answered. A list,
    /// because in a mesh two people can call you at once.
    ringing: Vec<(PeerId, String, Conn)>,
    /// **The mesh.** §9: "in order for everyone in the conversation to hear
    /// everyone else, they must connect to everyone else" — there is no
    /// server-side mixing in KDX, so a conference is N of these at once and the
    /// summing happens here.
    calls: Vec<Call>,
    /// The microphone, the speaker, the mixer and the two threads that serve
    /// **all** the calls. `None` when nothing is up.
    audio: Option<Audio>,
    pub meters: Arc<Meters>,
    /// What the gate is set to. Survives a call ending, because it is a
    /// preference and not a property of one conversation.
    pub gate: Arc<GateControls>,
    /// What the devices said when they were last opened. Kept so a window can
    /// say "no microphone" rather than nothing.
    pub sink_name: Result<&'static str, String>,
    pub source_name: Result<&'static str, String>,
    /// Which devices to open, by UID, or `None` for whatever the system calls
    /// the default. Set from the settings file and by the window.
    ///
    /// Taken when a call starts, not while one is up: an AudioQueue's device
    /// can only be set while the queue is stopped, so changing it mid-call
    /// would mean tearing both queues down under a live conversation. The
    /// window says the change applies to the next call.
    pub sink_device: Option<String>,
    pub source_device: Option<String>,
}

struct Call {
    /// Who, when that can be known. `None` for a call whose caller cannot be
    /// told from another peer at the same address.
    peer: Option<PeerId>,
    /// The address it came from or went to, which is the only identity a voice
    /// link has (§9.2).
    at: String,
    stop: Arc<AtomicBool>,
    reader: Option<thread::JoinHandle<()>>,
    /// How loud this peer is, on its own — which is what a conference window
    /// needs to show who is talking. The mixed level is in [`Meters::recv`].
    level: Arc<AtomicU32>,
}

/// The transmit gate as the capture thread sees it.
///
/// Three atomics rather than a `Mutex<Gate>`: the thread reads them once per
/// frame and the window writes them when somebody presses something, so a lock
/// would be a lock held across an ADPCM encode for no reason. The `Gate` itself
/// lives on the capture thread, which is the only place its hysteresis means
/// anything.
#[derive(Default)]
pub struct GateControls {
    /// [`Mode`] as an index into [`Mode::ALL`].
    mode: AtomicU32,
    sensitivity: AtomicU32,
    muted: AtomicBool,
    /// Whether the push-to-talk key is held **now**. Written every tick from
    /// `Ui::mods`, which the platform clears when the window loses focus.
    key_down: AtomicBool,
    /// Written by the capture thread, read by the window: is anything actually
    /// going out?
    open: AtomicBool,
}

impl GateControls {
    fn snapshot(&self) -> (Mode, Sensitivity, bool, bool) {
        let mode = Mode::ALL
            .get(self.mode.load(Ordering::Relaxed) as usize)
            .copied()
            .unwrap_or(Mode::Voice);
        (
            mode,
            Sensitivity(self.sensitivity.load(Ordering::Relaxed).min(100) as u8),
            self.muted.load(Ordering::Relaxed),
            self.key_down.load(Ordering::Relaxed),
        )
    }
}

/// One peer's outbound half, for the shared microphone thread to write into.
struct Wire {
    peer: PeerId,
    conn: Arc<Mutex<Conn>>,
}

type Outbound = Arc<Mutex<Vec<Wire>>>;

/// The devices and the two threads that serve every call at once.
struct Audio {
    stop: Arc<AtomicBool>,
    threads: Vec<thread::JoinHandle<()>>,
    mixer: Arc<Mixer>,
    outbound: Outbound,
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
            ringing: Vec::new(),
            calls: Vec::new(),
            audio: None,
            meters: Arc::new(Meters::default()),
            gate: {
                let g = Arc::new(GateControls::default());
                // The vendor's defaults (§9.2, §9.3), written through the same
                // setters the window uses so there is one place that knows the
                // encoding.
                let d = Gate::default();
                g.mode.store(
                    Mode::ALL.iter().position(|m| *m == d.mode).unwrap_or(0) as u32,
                    Ordering::Relaxed,
                );
                g.sensitivity
                    .store(d.sensitivity.0 as u32, Ordering::Relaxed);
                g
            },
            sink_name: Err("not opened".to_string()),
            source_name: Err("not opened".to_string()),
            sink_device: None,
            source_device: None,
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
        self.end_all("the Voice Controls window was closed");
        self.listener = None;
        self.incoming = None;
        self.peers.clear();
        self.ringing.clear();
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
            maybe_in_call: false,
        });
        self.pump_control(id, conn, host.to_string());
        Ok(id)
    }

    /// Call a peer we already hold a control link with (§9.2).
    pub fn call(&mut self, peer: PeerId) -> Result<(), String> {
        if self.calls.iter().any(|c| c.peer == Some(peer)) {
            return Err("you are already in a call with that peer".to_string());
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
        // **We dialled, so we know who.** The ambiguity in `attribute` is only
        // ever about a call that arrives.
        self.start_call(Some(peer), host, conn, true);
        Ok(())
    }

    /// **The mesh, in one command**: call everybody who can be called.
    ///
    /// §9 — "in order for everyone in the conversation to hear everyone else,
    /// they must connect to everyone else". This is the client end of that:
    /// one voice link per peer, all of them at once, summed by
    /// [`crate::mixer`]. Whoever is already in a call is left alone rather than
    /// called twice.
    ///
    /// It returns how many it added and what went wrong with the rest, because
    /// a conference where two of four people could be reached is a conference
    /// and not a failure — and the two who could not be reached have to be
    /// named or nobody will know they are missing.
    pub fn conference(&mut self) -> (usize, Vec<String>) {
        let want: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|p| p.voice_addr.is_some() && !p.in_call && !p.maybe_in_call)
            .map(|p| p.id)
            .collect();
        let mut joined = 0;
        let mut why = Vec::new();
        // Named rather than skipped in silence: a peer we cannot tell from
        // another at the same address is a peer somebody has to be told about,
        // or a conference that quietly leaves two people out looks complete.
        for p in self.peers.iter().filter(|p| p.maybe_in_call && !p.in_call) {
            why.push(format!(
                "{}: a call is up from that address and there is more than one \
                 peer at it, so this client cannot tell whether it is already on",
                p.who
            ));
        }
        for peer in want {
            let who = self
                .peers
                .iter()
                .find(|p| p.id == peer)
                .map(|p| p.who.clone())
                .unwrap_or_default();
            match self.call(peer) {
                Ok(()) => joined += 1,
                Err(e) => why.push(format!("{who}: {e}")),
            }
        }
        (joined, why)
    }

    /// Answer the oldest call that is ringing.
    ///
    /// **Not "instead of the one that is up"**: a mesh means somebody can join
    /// a conversation that has already started, so this adds a call rather than
    /// replacing one.
    pub fn answer(&mut self) -> Result<(), String> {
        if self.ringing.is_empty() {
            return Err("nothing is ringing".to_string());
        }
        let (peer, at, conn) = self.ringing.remove(0);
        self.start_call(if peer == 0 { None } else { Some(peer) }, at, conn, false);
        Ok(())
    }

    /// End one call. The rest of the mesh carries on.
    pub fn hang_up(&mut self, peer: PeerId, why: &str) {
        // Ringing but not answered: refusing is dropping the socket, and the
        // caller's own reader reports it.
        self.ringing.retain(|(id, _, _)| *id != peer);
        let Some(at) = self
            .calls
            .iter()
            .position(|c| c.peer == Some(peer) || (peer == 0 && c.peer.is_none()))
        else {
            return;
        };
        let call = self.calls.remove(at);
        let addr = call.at.clone();
        call.stop.store(true, Ordering::Relaxed);
        if let Some(t) = call.reader {
            let _ = t.join();
        }
        if let Some(audio) = &self.audio {
            audio.mixer.drop_lane(peer);
            if let Ok(mut wires) = audio.outbound.lock() {
                wires.retain(|w| w.peer != peer);
            }
        }
        // The "maybe" goes when the call it was about goes, for every peer at
        // that address — otherwise a client that could not tell who was on a
        // finished call could never conference again.
        let still = self.calls.iter().any(|c| c.at == addr && c.peer.is_none());
        for p in &mut self.peers {
            if p.id == peer {
                p.in_call = false;
            }
            if !still && (p.who == addr || p.addr.starts_with(&addr)) {
                p.maybe_in_call = false;
            }
        }
        // The devices go when the last call does, and not before: hanging up on
        // one person in a conference must not take the microphone away from the
        // conversation with everybody else.
        self.release_audio();
        let _ = self.events_tx.send(Event::CallEnded {
            id: peer,
            why: why.to_string(),
        });
    }

    /// End every call, and refuse everything ringing.
    pub fn end_all(&mut self, why: &str) {
        self.ringing.clear();
        let peers: Vec<PeerId> = self.calls.iter().map(|c| c.peer.unwrap_or(0)).collect();
        for p in peers {
            self.hang_up(p, why);
        }
        self.release_audio();
    }

    /// Everybody in the mesh.
    pub fn in_calls(&self) -> Vec<PeerId> {
        self.calls.iter().filter_map(|c| c.peer).collect()
    }

    /// Whether this peer might be on a call without our being able to say so.
    pub fn peer_maybe_in_call(&self, peer: PeerId) -> bool {
        self.peers
            .iter()
            .any(|p| p.id == peer && p.maybe_in_call)
    }

    /// How many calls are up. Zero, one, or a conference.
    pub fn call_count(&self) -> usize {
        self.calls.len()
    }

    /// How loud one peer is right now, 0.0 to 1.0 — for a window that shows
    /// who is talking.
    pub fn peer_level(&self, peer: PeerId) -> f32 {
        self.calls
            .iter()
            .find(|c| c.peer == Some(peer))
            .map(|c| c.level.load(Ordering::Relaxed) as f32 / 10_000.0)
            .unwrap_or(0.0)
    }

    /// Send one frame of audio as though the microphone had produced it.
    ///
    /// **A test hook**, and it exists because the thing worth proving about a
    /// mesh cannot otherwise be proved: that one frame reaches every peer. A
    /// real microphone needs hardware and, on macOS, a permission dialog, so a
    /// test that depended on one would pass on this machine and skip on a build
    /// server — which is the same as not having it. This drives
    /// [`fan_out`], the identical function the capture thread calls.
    ///
    /// Nothing in the client calls it. `session::fake_link` and
    /// `desktop::set_helpers_for_test` are the same shape.
    #[doc(hidden)]
    pub fn speak_for_test(&self, pcm: &[i16]) {
        if let Some(audio) = &self.audio {
            Meters::set(&self.meters.send, pcm);
            fan_out(&audio.outbound, &self.meters, pcm);
        }
    }

    /// Take a block off the mixer, as the speaker thread does.
    ///
    /// The other half of the same hook: it is how a test hears what a
    /// conference sounds like without a sound card. It **consumes** the
    /// samples, exactly as playback does, so a test that calls it is competing
    /// with the speaker for them — which is why a test that means to read the
    /// mix should have no device open, or should read enough to be sure.
    #[doc(hidden)]
    pub fn take_mixed_for_test(&self, n: usize) -> Vec<i16> {
        self.audio
            .as_ref()
            .map(|a| a.mixer.take(n))
            .unwrap_or_else(|| vec![0; n])
    }

    // --- the gate (§9.2, §9.3) ---------------------------------------------

    pub fn mode(&self) -> Mode {
        self.gate.snapshot().0
    }

    pub fn set_mode(&self, m: Mode) {
        self.gate.mode.store(
            Mode::ALL.iter().position(|x| *x == m).unwrap_or(0) as u32,
            Ordering::Relaxed,
        );
    }

    pub fn sensitivity(&self) -> Sensitivity {
        self.gate.snapshot().1
    }

    pub fn set_sensitivity(&self, s: u8) {
        self.gate.sensitivity.store(s.min(100) as u32, Ordering::Relaxed);
    }

    pub fn muted(&self) -> bool {
        self.gate.muted.load(Ordering::Relaxed)
    }

    pub fn set_muted(&self, on: bool) {
        self.gate.muted.store(on, Ordering::Relaxed);
    }

    /// Told every tick from `Ui::mods`, which the platform clears when the
    /// window loses focus — see `kdx_ui::app::Ui::set_mods`.
    pub fn set_key_down(&self, on: bool) {
        self.gate.key_down.store(on, Ordering::Relaxed);
    }

    pub fn key_down(&self) -> bool {
        self.gate.key_down.load(Ordering::Relaxed)
    }

    /// Is anything actually going out right now?
    pub fn transmitting(&self) -> bool {
        self.gate.open.load(Ordering::Relaxed)
    }

    /// Why not, in a few words, or `None` when it is.
    ///
    /// Asked of the state the capture thread **published**, not of a fresh
    /// decision: the answer has to match the meter beside it, and a gate
    /// re-evaluated a moment later would sometimes disagree with what a person
    /// can see.
    pub fn why_quiet(&self) -> Option<&'static str> {
        let (mode, _, muted, key_down) = self.gate.snapshot();
        crate::gate::why_quiet(mode, muted, self.transmitting(), key_down)
    }

    /// How many peers the mixer is summing.
    pub fn mixer_lanes(&self) -> usize {
        self.audio.as_ref().map(|a| a.mixer.lanes()).unwrap_or(0)
    }

    /// How many samples the mixer has had to clamp, and out of how many. A
    /// window says so when it starts happening, because a busy conference that
    /// sounds harsh has a reason.
    pub fn clipping(&self) -> (u64, u64) {
        self.audio
            .as_ref()
            .map(|a| a.mixer.clipping())
            .unwrap_or((0, 0))
    }

    /// The first peer with a call ringing.
    pub fn is_ringing(&self) -> Option<PeerId> {
        self.ringing.first().map(|(id, _, _)| *id)
    }

    /// Whether this peer is in a call with us.
    pub fn is_in_call(&self, peer: PeerId) -> bool {
        self.calls.iter().any(|c| c.peer == Some(peer))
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
                        maybe_in_call: false,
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
                    if self.is_in_call(id) {
                        self.hang_up(id, "the peer's link went away");
                    }
                }
                // A call that died on its own — refused with a 1001, or its
                // socket closed — has to leave `calls`, or the window goes on
                // saying "in a conference of 2" with one live link in it.
                Event::CallEnded { id, .. } => {
                    let id = *id;
                    if self.is_in_call(id) {
                        self.hang_up(id, "it ended");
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
        let (peer, candidates) = self.attribute(addr);
        // **A call already being up is no longer a reason to refuse.** §9's
        // mesh is exactly people joining a conversation that has started, so
        // the only refusal left is the protocol's own: §9.3's closed window.
        // What IS refused is a peer calling twice, which would put two lanes
        // and two microphones' worth of traffic on one conversation.
        let already = peer.is_some_and(|id| self.is_in_call(id) || self.is_ringing() == Some(id));
        // Every peer at that address already on a call means this one is a
        // second link to somebody we are already talking to — which is what a
        // client re-running its own conference does. Refusing it is what stops
        // a mesh growing a duplicate edge, and it is the only thing that can:
        // the link itself does not say who it is.
        let all_busy = !candidates.is_empty()
            && candidates
                .iter()
                .all(|id| self.is_in_call(*id) || self.peer_maybe_in_call(*id));
        if !self.answerable() || already || all_busy || self.calls.len() >= MAX_MESH {
            let _ = conn.send_message(op::START_REPLY, &voice::REPLY_REFUSE);
            out.push(Event::Note(format!(
                "refused a call from {addr}: {}",
                if !self.answerable() {
                    "the Voice Controls window is not open"
                } else if already || all_busy {
                    "that peer is already on the call"
                } else {
                    "the conference is full"
                }
            )));
            return;
        }
        // Ambiguous: nobody's row may claim the call, but every candidate is
        // marked "maybe", which is what stops `conference` calling one of them
        // again and what the window draws differently.
        if peer.is_none() {
            for id in &candidates {
                if let Some(p) = self.peers.iter_mut().find(|p| p.id == *id) {
                    p.maybe_in_call = true;
                }
            }
        }
        self.ringing.push((peer.unwrap_or(0), addr.ip().to_string(), conn));
        out.push(Event::Ringing {
            id: peer.unwrap_or(0),
            addr: addr.to_string(),
        });
    }

    /// Which control-link peer an inbound **voice** link belongs to, if that
    /// can be known at all.
    ///
    /// # The protocol gives nothing to match on
    ///
    /// A voice link's opener (§9.2) carries no user id, no name and no
    /// reference to the control link that preceded it — it is 44 bytes at
    /// version `0x01100005` with **eight zero bytes** where a transfer link
    /// puts its owner's id (§7.4). And it is keyed with *our* SKPK, which is
    /// one per listener and identical for every peer we have handed it to. So
    /// nothing in the link says who is calling.
    ///
    /// What is left is the address. That is exact in the case that matters —
    /// two people on two machines have two addresses — and ambiguous behind one
    /// address: loopback, or two people behind one NAT.
    ///
    /// # So it does not guess
    ///
    /// One candidate: that peer. Several: **`None`**, and every one of them is
    /// marked [`Peer::maybe_in_call`], which is a different claim from
    /// `in_call` and is drawn differently. None at all: `None` too, and the
    /// call is answered anyway — §9.3's precondition is an open *window*, not
    /// an acquaintance.
    ///
    /// The first version of this took the first free candidate. Three clients
    /// on one machine then attributed A's call to C, so the window showed the
    /// wrong row in a call, and `conference` — which skips whoever is already
    /// on — called A a second time. Guessing was worse than not knowing.
    fn attribute(&self, addr: SocketAddr) -> (Option<PeerId>, Vec<PeerId>) {
        let ip = addr.ip().to_string();
        let candidates: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|p| p.who == ip || p.addr.starts_with(&ip))
            .map(|p| p.id)
            .collect();
        match candidates.len() {
            1 => (Some(candidates[0]), candidates),
            _ => (None, candidates),
        }
    }

    /// Read a control link until it dies, learning the peer's SKPK from it.
    fn pump_control(&mut self, id: PeerId, mut conn: Conn, host: String) {
        let tx = self.events_tx.clone();
        let _ = thread::Builder::new()
            .name(format!("kdx-dcc-{id}"))
            .spawn(move || {
                // **A quiet link is not a dead link.** A DCC control link says
                // its SKPK and its identity and then may say nothing for hours;
                // the conversation moves to the voice connection. Treating a
                // read timeout as an error tore the link down after one, took
                // the call with it through `PeerGone`, and looked from the
                // window like the other person had hung up.
                //
                // The voice reader beside this one has guarded against exactly
                // this since it was written, and this one did not: found by
                // three clients holding a conference for longer than the
                // handshake's timeout, which is the first test here that ran
                // for more than a few seconds.
                let _ = conn.set_read_timeout(Some(TICK));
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
                        Err(e) if is_timeout(&e) => continue,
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


    // -------------------------------------------------------------------------
    // The mesh
    // -------------------------------------------------------------------------

    /// Open the devices and start the two threads that serve **every** call.
    ///
    /// One microphone and one speaker for the whole mesh, not one pair per
    /// call. Two AudioQueue inputs on one device is at best a second copy of
    /// the same audio and at worst a refusal, and a frame encoded once and sent
    /// N times is the same bytes N times — ADPCM has no per-peer state, because
    /// §9.3's coder resets every frame.
    ///
    /// Started when the first call comes up and stopped when the last one ends,
    /// so the operating system's "an app is using your microphone" indicator is
    /// on exactly while somebody could hear you.
    fn ensure_audio(&mut self) {
        if self.audio.is_some() {
            return;
        }
        let tx = self.events_tx.clone();
        // **Fall back to the default, and say so.** The commonest failure is a
        // headset that was chosen and has since been unplugged, and neither
        // extreme is right: refusing to open anything leaves somebody mute in a
        // call they have already answered, and quietly using the laptop
        // microphone instead sends the room to people who think they are on a
        // headset. So: use the default, and put the swap where it can be read.
        let (sink, sink_note) = open_or_default(self.sink_device.as_deref(), audio::open_sink);
        let (source, source_note) =
            open_or_default(self.source_device.as_deref(), audio::open_source);
        self.sink_name = sink.as_ref().map(|s| s.name()).map_err(|e| e.clone());
        self.source_name = source.as_ref().map(|s| s.name()).map_err(|e| e.clone());
        for note in [sink_note, source_note].into_iter().flatten() {
            let _ = tx.send(Event::Note(note));
        }
        if let Err(why) = &self.sink_name {
            let _ = tx.send(Event::Note(format!("no playback device: {why}")));
        }
        if let Err(why) = &self.source_name {
            let _ = tx.send(Event::Note(format!("no microphone: {why}")));
        }

        let stop = Arc::new(AtomicBool::new(false));
        let mixer = Arc::new(Mixer::new());
        let outbound: Outbound = Arc::new(Mutex::new(Vec::new()));
        let mut threads = Vec::new();

        // --- the microphone: one frame, encoded once, sent to everybody ------
        {
            let stop = Arc::clone(&stop);
            let meters = Arc::clone(&self.meters);
            let outbound = Arc::clone(&outbound);
            let controls = Arc::clone(&self.gate);
            let source = source.ok();
            let fmt = Format::default();
            if let Ok(t) = thread::Builder::new()
                .name("kdx-voice-mic".to_string())
                .spawn(move || {
                    let want = fmt.frame_samples();
                    let mut held: Vec<i16> = Vec::with_capacity(want);
                    let mut gate = Gate::default();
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
                        // **Measured first, gated second.** `voice.py` says it
                        // in three words — "measured but not transmitted" — and
                        // it is the difference between a client that can be
                        // debugged and one that cannot: a meter that goes dead
                        // when somebody mutes themselves looks exactly like a
                        // microphone that has stopped working.
                        Meters::set(&meters.send, &held);
                        let (mode, sensitivity, muted, key_down) = controls.snapshot();
                        gate.mode = mode;
                        gate.sensitivity = sensitivity;
                        gate.muted = muted;
                        let send = gate.allows(level(&held), key_down);
                        controls.open.store(send, Ordering::Relaxed);
                        if send {
                            fan_out(&outbound, &meters, &held);
                        }
                        held.clear();
                    }
                    controls.open.store(false, Ordering::Relaxed);
                })
            {
                threads.push(t);
            }
        }

        // --- the speaker: everybody, summed ---------------------------------
        {
            let stop = Arc::clone(&stop);
            let meters = Arc::clone(&self.meters);
            let mixer = Arc::clone(&mixer);
            let sink = sink.ok();
            if let Ok(t) = thread::Builder::new()
                .name("kdx-voice-mix".to_string())
                .spawn(move || {
                    while !stop.load(Ordering::Relaxed) {
                        thread::sleep(TICK);
                        let Some(s) = &sink else { continue };
                        // **Paced by the device and not by the clock.** The
                        // queue is kept a few blocks deep and no deeper: a
                        // wall-clock pump drifts against the sound card and
                        // either starves it or runs a growing backlog, and this
                        // asks the card how full it is instead. A backend that
                        // cannot say (a pipe) gets the block anyway, and its
                        // own buffer absorbs the difference.
                        if let Some(queued) = s.pending() {
                            if queued > MIX_BLOCK * 3 {
                                continue;
                            }
                        }
                        let block = mixer.take(MIX_BLOCK);
                        Meters::set(&meters.recv, &block);
                        s.write(&block);
                    }
                })
            {
                threads.push(t);
            }
        }

        self.audio = Some(Audio {
            stop,
            threads,
            mixer,
            outbound,
        });
    }

    /// Stop the shared devices, once nothing is using them.
    fn release_audio(&mut self) {
        if !self.calls.is_empty() {
            return;
        }
        let Some(audio) = self.audio.take() else { return };
        audio.stop.store(true, Ordering::Relaxed);
        for t in audio.threads {
            let _ = t.join();
        }
        self.meters.send.store(0, Ordering::Relaxed);
        self.meters.recv.store(0, Ordering::Relaxed);
        self.sink_name = Err("not opened".to_string());
        self.source_name = Err("not opened".to_string());
    }

    /// Add one call to the mesh.
    fn start_call(&mut self, peer: Option<PeerId>, at: String, conn: Conn, we_called: bool) {
        let tx = self.events_tx.clone();
        // Split before anything else: a call that cannot be read from is not a
        // call, and finding that out after the devices are open is a device
        // opened for nothing.
        let reader = match conn.try_clone_stream() {
            Ok(s) => s,
            Err(e) => {
                let _ = tx.send(Event::Note(format!("the call could not be split: {e}")));
                return;
            }
        };
        let mut rx_conn = Conn::from_parts(reader, conn.key().clone(), *conn.master(), conn.seq());
        let tx_conn = Arc::new(Mutex::new(conn));

        // The lane the mixer keeps for this call, and the wire the microphone
        // writes into. A call with no peer still needs both, so `0` stands for
        // "the one nobody could name" — there is at most one of those per
        // address, because a second is refused.
        let lane = peer.unwrap_or(0);
        self.ensure_audio();
        let Some(audio) = &self.audio else { return };
        let mixer = Arc::clone(&audio.mixer);
        if let Ok(mut wires) = audio.outbound.lock() {
            wires.push(Wire {
                peer: lane,
                conn: Arc::clone(&tx_conn),
            });
        }

        if we_called {
            // The initiator announces the format right after its 1000 (§9.3).
            // The side that was called never sends one.
            if let Ok(mut c) = tx_conn.lock() {
                let _ = c.send_message(op::SET_FORMAT, &voice::build_format(&Format::default()));
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let level = Arc::new(AtomicU32::new(0));
        let reader_thread = {
            let stop = Arc::clone(&stop);
            let level = Arc::clone(&level);
            let meters = Arc::clone(&self.meters);
            let out_tx = Arc::clone(&tx_conn);
            let answerable = Arc::clone(&self.answerable);
            let tx = tx.clone();
            thread::Builder::new()
                .name(format!("kdx-voice-in-{lane}"))
                .spawn(move || {
                    let _ = rx_conn.set_read_timeout(Some(TICK));
                    while !stop.load(Ordering::Relaxed) {
                        match rx_conn.read_frame() {
                            Ok((h, payload)) => match h.msgtype {
                                op::DATA => {
                                    let pcm = adpcm::decode_frame(&payload);
                                    // **Into this peer's lane**, never straight
                                    // to the speaker: in a mesh the speaker
                                    // belongs to everybody at once.
                                    Meters::set(&level, &pcm);
                                    meters.frames_recv.fetch_add(1, Ordering::Relaxed);
                                    mixer.push(lane, &pcm);
                                }
                                op::START => {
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
                                            id: lane,
                                            format: Format::default(),
                                        });
                                    }
                                    Some(r) => {
                                        let _ = tx.send(Event::CallEnded {
                                            id: lane,
                                            why: voice::Refusal::Refused(r.code).to_string(),
                                        });
                                        return;
                                    }
                                    None => {}
                                },
                                op::SET_FORMAT => {
                                    if let Some(f) = voice::parse_format(&payload) {
                                        let _ = tx.send(Event::CallUp { id: lane, format: f });
                                    }
                                }
                                _ => {}
                            },
                            Err(e) if is_timeout(&e) => continue,
                            Err(e) => {
                                let _ = tx.send(Event::CallEnded {
                                    id: lane,
                                    why: format!("{e}"),
                                });
                                return;
                            }
                        }
                    }
                })
                .ok()
        };

        for p in &mut self.peers {
            if Some(p.id) == peer {
                p.in_call = true;
            }
        }
        self.calls.push(Call {
            peer,
            at,
            stop,
            reader: reader_thread,
            level,
        });
    }
}

impl Drop for Voice {
    fn drop(&mut self) {
        self.end_all("the client is closing");
    }
}

/// Open the device somebody chose, or the system's own, saying which.
///
/// Generic over the opener so the two sides share it: the argument and the
/// failure are the same shape for a speaker and a microphone, and the sentence
/// this returns is the only difference a caller cares about.
fn open_or_default<T>(
    chosen: Option<&str>,
    open: fn(Option<&str>) -> Result<T, String>,
) -> (Result<T, String>, Option<String>) {
    let Some(uid) = chosen else {
        return (open(None), None);
    };
    match open(Some(uid)) {
        Ok(dev) => (Ok(dev), None),
        Err(why) => {
            let note = format!("{why} — using the system default instead");
            (open(None), Some(note))
        }
    }
}

/// One frame of microphone, to **everybody at once**.
///
/// The defining act of a mesh, and the reason it is a function rather than four
/// lines inside the capture thread: `speak_for_test` drives the same code, so
/// what a test proves about fan-out is what the microphone does.
///
/// **Encoded once.** The bytes are identical for every peer — §9.3's coder
/// resets every frame and carries no per-peer state — so encoding per peer
/// would cost N times the work to produce N copies of one buffer.
fn fan_out(outbound: &Outbound, meters: &Meters, pcm: &[i16]) {
    let coded = adpcm::encode_frame(pcm);
    let Ok(wires) = outbound.lock() else { return };
    for w in wires.iter() {
        // A peer whose socket has died is left to its own reader thread to
        // report; failing to write to one must not stop the others hearing you.
        if let Ok(mut c) = w.conn.lock() {
            let _ = c.send_message(op::DATA, &coded);
        }
    }
    meters.frames_sent.fetch_add(1, Ordering::Relaxed);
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
