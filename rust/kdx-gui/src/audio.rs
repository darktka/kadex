//! Capture and playback for voice (§9), and nothing else.
//!
//! A port of `impl/kdx/audio.py`. `kdx-net::voice` deals in PCM samples and
//! knows nothing about devices; this is the other half, and it knows nothing
//! about KDX. The format is fixed by 1002 Set Voice Format: **signed 16-bit
//! little-endian mono at 11025 Hz**.
//!
//! # Why this is in `kdx-gui`
//!
//! Because it is the only crate that may link a platform framework. `kdx-net`
//! is what `kdxd` is built from, and `otool -L target/debug/kdxd` printing
//! `libSystem` and nothing else is a claim the README makes and this must not
//! break. `kdx-ui` is the widget toolkit, and `impl/kdxui/sounds.py`'s own
//! header is the rule: a toolkit that opened a microphone would be a toolkit
//! with an opinion about what it is for.
//!
//! # Two backends, and no crate
//!
//! `cpal` is the obvious answer and it is the same answer as `arboard` was for
//! the clipboard, with the same problem: a per-platform stack into a workspace
//! that has taken one dependency and argued it at length. So, as
//! [`crate::desktop`] does:
//!
//! * **macOS** gets CoreAudio's AudioQueue by hand — [`crate::audio_mac`]. It is
//!   in the system frameworks, it needs no package, and the Python has been
//!   doing exactly this through `ctypes` since the voice slice, checked on
//!   hardware.
//! * **Everywhere else** gets a pipe to whatever the host already has:
//!   `parecord`/`paplay`, `arecord`/`aplay`, or `sox`. That is what
//!   `audio.py` does, and macOS is the one platform where it cannot work —
//!   `afplay` plays *files*, which is useless for a conversation.
//!
//! A host with none of them gets `Err` and a reason, and the client still
//! negotiates a call and still shows levels. Being unable to hear somebody is
//! not the same as being unable to call them, and the vendor's own client draws
//! its Voice Controls window either way.

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Samples per second, from 1002 (§9.3).
pub const RATE: u32 = kdx_net::adpcm::RATE as u32;
/// Mono.
pub const CHANNELS: u32 = 1;
/// Signed 16-bit.
pub const SAMPLE_BYTES: usize = 2;

/// How many frames a backend will hold before it starts dropping.
///
/// **The oldest goes, not the newest.** In a conversation a backlog is worse
/// than a gap: audio that arrives two seconds late is not audio, it is an echo
/// of a sentence that has finished. `audio.py` caps its deques at 32 for the
/// same reason, and at 11025 Hz with 1024-frame buffers that is about three
/// seconds of slack before anything is lost at all.
pub const MAX_QUEUED: usize = 32;

/// Little-endian bytes, which is what every backend here wants.
pub fn pack(samples: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.len() * SAMPLE_BYTES);
    for s in samples {
        out.extend_from_slice(&s.to_le_bytes());
    }
    out
}

/// The other way. A trailing odd byte is dropped rather than half-read.
pub fn unpack(data: &[u8]) -> Vec<i16> {
    data.chunks_exact(SAMPLE_BYTES)
        .map(|c| i16::from_le_bytes([c[0], c[1]]))
        .collect()
}

/// Somewhere to play audio.
pub trait Sink: Send + Sync {
    /// Queue samples. Never blocks: a backlog is dropped, not waited on.
    fn write(&self, samples: &[i16]);
    /// Samples queued but not yet played, or `None` when the backend cannot
    /// know.
    ///
    /// A backend that hands audio to a pipe has no idea; one that owns the
    /// buffers does. `None` means "no opinion", which a caller must report as
    /// unknown rather than as a failure — it is what lets a device be checked
    /// without anybody having to listen to it.
    fn pending(&self) -> Option<usize> {
        None
    }
    /// What to call it on screen.
    fn name(&self) -> &'static str;
}

/// Somewhere to capture audio from.
pub trait Source: Send + Sync {
    /// Take up to `count` samples, or fewer — **including none at all**. It
    /// does not block waiting for a microphone that is not speaking.
    fn take(&self, count: usize) -> Vec<i16>;
    fn name(&self) -> &'static str;
}

/// Set `KDX_NO_AUDIO` to anything and this client opens no sound device at all.
///
/// Three uses, and the first is the one it was written for:
///
/// * **A test that asserts on audio.** With no device there is no speaker
///   thread draining the mixer and no microphone pushing the room into it, so
///   what a test puts in is what it gets out. `tests/voice_mesh.rs` cannot
///   measure a conference without it — the real microphones filled the mixer's
///   lanes before the test had spoken a word, and the test's own condition was
///   satisfied by the room.
/// * A machine where somebody would rather this program never touched the
///   microphone, and would like to be sure rather than trusting it.
/// * A build server, where opening a device either fails slowly or waits for a
///   dialog nobody will answer.
///
/// A call still connects, negotiates and carries: §9's precondition is a
/// *window*, not a device, and being unable to hear somebody is not being
/// unable to call them. The window says "not opened" for both devices.
pub fn silenced() -> bool {
    std::env::var_os("KDX_NO_AUDIO").is_some()
}

/// Open the best playback device this host has.
pub fn open_sink(device: Option<&str>) -> Result<Box<dyn Sink>, String> {
    if silenced() {
        return Err("KDX_NO_AUDIO is set".to_string());
    }
    #[cfg(target_os = "macos")]
    {
        crate::audio_mac::open_sink(device)
    }
    #[cfg(target_os = "windows")]
    {
        // winmm ignores the named device and takes WAVE_MAPPER (the system
        // default), the same as the pipe backends: see `audio_win`.
        let _ = device;
        crate::audio_win::open_sink(device)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        PipeSink::open_with(PLAYERS, device)
    }
}

/// Open the best capture device this host has.
pub fn open_source(device: Option<&str>) -> Result<Box<dyn Source>, String> {
    if silenced() {
        return Err("KDX_NO_AUDIO is set".to_string());
    }
    #[cfg(target_os = "macos")]
    {
        crate::audio_mac::open_source(device)
    }
    #[cfg(target_os = "windows")]
    {
        let _ = device;
        crate::audio_win::open_source(device)
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        PipeSource::open_with(RECORDERS, device)
    }
}

/// One device somebody can pick, on a platform that can list them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    pub name: String,
    /// Stable and unique, where the name is neither. `None` for "whatever the
    /// system calls the default", which is what an empty setting means.
    pub uid: String,
}

/// The microphones this host has, or **empty when they cannot be listed**.
///
/// Empty is not "no microphone": the pipe backends hand audio to a program that
/// picks its own device, so there is nothing here to choose between and the
/// window says the system default is in use. §9 records the vendor's own *Voice
/// Settings* panel doing the same thing the other way round — reporting
/// "(no devices)" for both, greyed out, on a machine with no audio at all.
pub fn input_devices() -> Vec<Device> {
    #[cfg(target_os = "macos")]
    {
        crate::audio_mac::input_devices()
            .into_iter()
            .map(|d| Device {
                name: d.name,
                uid: d.uid,
            })
            .collect()
    }
    #[cfg(target_os = "windows")]
    {
        crate::audio_win::input_devices()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        // **Monitors are left out.** A monitor source is what a sink is
        // playing, so picking one in a voice client sends the far end its own
        // voice back — an echo loop that sounds like a broken network and is
        // not one. `pactl`'s own tools list them because recording what is
        // playing is a thing people want; on a call it is never the thing they
        // want.
        pactl_devices("sources")
            .into_iter()
            .filter(|(_, _, monitor)| !monitor)
            .map(|(uid, name, _)| Device { name, uid })
            .collect()
    }
}

/// The speakers, likewise.
pub fn output_devices() -> Vec<Device> {
    #[cfg(target_os = "macos")]
    {
        crate::audio_mac::output_devices()
            .into_iter()
            .map(|d| Device {
                name: d.name,
                uid: d.uid,
            })
            .collect()
    }
    #[cfg(target_os = "windows")]
    {
        crate::audio_win::output_devices()
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        pactl_devices("sinks")
            .into_iter()
            .map(|(uid, name, _)| Device { name, uid })
            .collect()
    }
}

/// What this build would try, in order, for a person looking at a window that
/// says it found nothing.
pub fn backends() -> Vec<&'static str> {
    #[cfg(target_os = "macos")]
    {
        vec!["coreaudio"]
    }
    #[cfg(target_os = "windows")]
    {
        vec!["winmm"]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        PLAYERS.iter().chain(RECORDERS).map(|h| h.program).collect()
    }
}

// -----------------------------------------------------------------------------
// The pipe backends
// -----------------------------------------------------------------------------

/// A program that takes raw PCM on stdin, or hands it back on stdout.
///
/// The rate and the format go on the command line rather than in a header,
/// because raw PCM has no header — which is the whole reason this is a
/// reasonable thing to do at all.
#[derive(Clone, Copy)]
pub struct Helper {
    pub program: &'static str,
    pub args: &'static [&'static str],
    /// How this program is told which device to use, or `None` when it has no
    /// such flag and always takes the system default.
    ///
    /// A helper with `None` is **skipped** when a device has been named, rather
    /// than being run anyway: a person who picked a microphone and silently got
    /// a different one is worse off than one who is told nothing could honour
    /// the choice.
    pub device_flag: Option<&'static str>,
}

/// Playback, in the order `audio.py` tries them.
pub const PLAYERS: &[Helper] = &[
    Helper {
        program: "paplay",
        // **No latency flag here, deliberately** — see `RECORDERS`, where there
        // is one. Measured on a PipeWire host (2026-08-27): a 440 Hz burst
        // reached the sink's own monitor 64 ms after `paplay` was spawned with
        // no flag and 59 ms with `--latency-msec=100`, and a five-second tone
        // played through both with the same two small dropouts. The flag buys
        // nothing that could be measured, and the thing it would plausibly cost
        // — an underrun on a Bluetooth sink — is exactly what this path is now
        // known to be running over.
        args: &["--raw", "--rate=11025", "--channels=1", "--format=s16le"],
        device_flag: Some("-d"),
    },
    Helper {
        program: "aplay",
        args: &["-q", "-t", "raw", "-f", "S16_LE", "-r", "11025", "-c", "1"],
        device_flag: Some("-D"),
    },
    Helper {
        program: "sox",
        args: &[
            "-q", "-t", "raw", "-r", "11025", "-e", "signed", "-b", "16", "-c", "1", "-", "-d",
        ],
        // `sox -d` takes the default device and is steered by `AUDIODEV`, not
        // by an argument.
        device_flag: None,
    },
];

/// Capture, likewise.
pub const RECORDERS: &[Helper] = &[
    Helper {
        program: "parecord",
        // **`--latency-msec` is not optional here**, and this is the one flag
        // in either table that was not copied from `audio.py`.
        //
        // Without it `parecord` hands over nothing at all for about two
        // seconds and then delivers in two-second bursts. Measured on a
        // PipeWire host (2026-08-27) against three different inputs, because
        // the first guess was that the Bluetooth headset was at fault:
        //
        // | input | no flag | `--latency-msec=100` |
        // |---|---|---|
        // | USB webcam microphone | first bytes at 2.16 s | 0.13 s |
        // | Bluetooth headset | 2.01 s | 0.14 s |
        // | built-in analog line | 2.22 s | 0.14 s |
        //
        // Same lag on all three, so it is `parecord`'s default buffer and not
        // any device. The rate was right either way — it is *when* the audio
        // arrives that is wrong, which is why a test that only counts samples
        // over a long run cannot see it, and why this needed hardware.
        //
        // 100 ms rather than something smaller: §9.3's own frame is 5520
        // samples, half a second, so a capture buffer a fifth of that is
        // already well inside the protocol's own latency, and leaving margin
        // costs nothing on a link that is about to add 500 ms anyway.
        args: &[
            "--raw",
            "--rate=11025",
            "--channels=1",
            "--format=s16le",
            "--latency-msec=100",
        ],
        device_flag: Some("-d"),
    },
    Helper {
        program: "arecord",
        // No equivalent flag, because it does not need one: measured at
        // 0.10 s to first bytes with no flags at all, and `--buffer-time`
        // made no difference. The defect above is `parecord`'s alone.
        args: &["-q", "-t", "raw", "-f", "S16_LE", "-r", "11025", "-c", "1"],
        device_flag: Some("-D"),
    },
    Helper {
        program: "sox",
        args: &[
            "-q", "-d", "-t", "raw", "-r", "11025", "-e", "signed", "-b", "16", "-c", "1", "-",
        ],
        device_flag: None,
    },
];

/// One helper's arguments, with the device appended, or `None` when it was
/// asked for a device it has no way to select.
///
/// An empty device string means "the system default", which is what an unset
/// setting is, and takes no flag at all.
fn device_args(h: &Helper, device: Option<&str>) -> Option<Vec<String>> {
    let mut args: Vec<String> = h.args.iter().map(|a| a.to_string()).collect();
    match device.filter(|d| !d.is_empty()) {
        None => Some(args),
        Some(d) => {
            let flag = h.device_flag?;
            args.push(flag.to_string());
            args.push(d.to_string());
            Some(args)
        }
    }
}

/// What `pactl` says this host has, as `(uid, name, is_monitor)`.
///
/// **Not a general PulseAudio binding**, and it does not need to be: two field
/// names out of one command, with everything that goes wrong falling back to
/// the empty list that this platform returned before it could list anything at
/// all. `pactl` missing, a server that is not running, an unparseable line —
/// all of them mean "cannot be listed", which the window already knows how to
/// say.
///
/// `LC_ALL=C` because the labels being read are `pactl`'s own and a translated
/// build would print them in the host's language. The values stay whatever the
/// driver called them, which is why a description here can be half German on a
/// German machine — that is the device's name, not this function's doing.
#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn pactl_devices(kind: &str) -> Vec<(String, String, bool)> {
    let out = match Command::new("pactl").env("LC_ALL", "C").arg("list").arg(kind).output() {
        Ok(o) if o.status.success() => o.stdout,
        _ => return Vec::new(),
    };
    let text = String::from_utf8_lossy(&out);
    let mut found = Vec::new();
    let (mut uid, mut name, mut monitor) = (String::new(), String::new(), false);
    let mut flush = |uid: &mut String, name: &mut String, monitor: &mut bool| {
        if !uid.is_empty() {
            let shown = if name.is_empty() { uid.clone() } else { name.clone() };
            found.push((std::mem::take(uid), shown, *monitor));
        }
        name.clear();
        *monitor = false;
    };
    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("Name: ") {
            // A new record starts at its Name, not at its `Sink #n` header,
            // because the header is the one line whose word is translated.
            flush(&mut uid, &mut name, &mut monitor);
            uid = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("Description: ") {
            name = rest.trim().to_string();
        } else if let Some(rest) = t.strip_prefix("Monitor of Sink: ") {
            monitor = rest.trim() != "n/a";
        }
    }
    flush(&mut uid, &mut name, &mut monitor);
    found
}

/// The most audio to hold in memory before the OS pipe — the same cap
/// [`PipeSource`] uses on the way in. Beyond it the oldest block is dropped,
/// never waited on: a call runs to the clock, not to a stalled speaker.
const SINK_QUEUE_FRAMES: usize = MAX_QUEUED * 1024;

/// How long [`PipeSink`]'s `Drop` lets the player finish before it is killed.
/// Long enough for a UI sound to play out and a call's shallow tail to drain,
/// short enough that a speaker that has stopped draining — a Bluetooth link
/// dropped mid-call — cannot hang teardown.
const SINK_DRAIN_GRACE: Duration = Duration::from_secs(2);

/// Playback down a pipe.
///
/// **The blocking write is on a thread of its own, not on the caller.** A
/// player that has stopped draining (a Bluetooth speaker whose link dropped
/// mid-call, so it never sends `EPIPE`) would otherwise park whoever called
/// [`Sink::write`] inside `write_all` — and, when that caller held a lock, wedge
/// the voice-mix thread and hang call teardown behind it. So [`Sink::write`]
/// only enqueues, a writer thread does the one blocking write off the hot path,
/// and [`Drop`] bounds its own wait. `pending` reports the queue depth, which
/// gives the mix thread real backpressure where a pipe used to say "no opinion"
/// and be written to every tick regardless.
///
/// The command lines are `audio.py`'s, which have run; the Linux path is
/// exercised on hardware (`docs/MOVING-TO-LINUX.md`), and `tests/audio.rs` drives the
/// plumbing through a `sh` stand-in.
struct PipeSinkInner {
    /// Packed PCM waiting for the writer thread. Bounded; the oldest is dropped.
    queue: Mutex<VecDeque<Vec<u8>>>,
    wake: Condvar,
    /// Set by `Drop`: the writer drains what is queued, closes stdin, and exits.
    stop: AtomicBool,
    /// Set once the pipe has failed; `write` then returns without queuing.
    dead: AtomicBool,
    /// Kept here rather than in the writer thread so `Drop` can bound the wait
    /// and kill a player that will not exit; the writer owns only the stdin pipe.
    child: Mutex<Child>,
}

pub struct PipeSink {
    inner: Arc<PipeSinkInner>,
    name: &'static str,
}

impl PipeSink {
    pub fn open() -> Result<Box<dyn Sink>, String> {
        Self::open_with(PLAYERS, None)
    }

    pub fn open_with(helpers: &[Helper], device: Option<&str>) -> Result<Box<dyn Sink>, String> {
        let mut why = Vec::new();
        for h in helpers {
            let Some(args) = device_args(h, device) else {
                why.push(format!("{}: cannot be told which device to use", h.program));
                continue;
            };
            let mut child = match Command::new(h.program)
                .args(&args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(c) => c,
                Err(e) => {
                    why.push(format!("{}: {e}", h.program));
                    continue;
                }
            };
            let Some(stdin) = child.stdin.take() else {
                let _ = child.kill();
                let _ = child.wait();
                why.push(format!("{}: no pipe to write to", h.program));
                continue;
            };
            let inner = Arc::new(PipeSinkInner {
                queue: Mutex::new(VecDeque::new()),
                wake: Condvar::new(),
                stop: AtomicBool::new(false),
                dead: AtomicBool::new(false),
                child: Mutex::new(child),
            });
            let pump = Arc::clone(&inner);
            if std::thread::Builder::new()
                .name(format!("kdx-audio-out-{}", h.program))
                .spawn(move || sink_writer(pump, stdin))
                .is_err()
            {
                if let Ok(mut c) = inner.child.lock() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
                why.push(format!("{}: no writer thread", h.program));
                continue;
            }
            return Ok(Box::new(PipeSink {
                inner,
                name: h.program,
            }));
        }
        Err(if why.is_empty() {
            "no playback helper is known for this platform".to_string()
        } else {
            why.join("; ")
        })
    }
}

/// The one thing that blocks on the pipe, and it holds no lock while it does.
///
/// Drains the queue block by block until `stop` is set **and** the queue is
/// empty — so whatever was written is flushed (a UI sound plays out) rather than
/// cut — then closes stdin, which is the player's EOF. `Drop` reaps the child.
fn sink_writer(inner: Arc<PipeSinkInner>, mut stdin: ChildStdin) {
    loop {
        let block = {
            let mut q = inner.queue.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                if let Some(b) = q.pop_front() {
                    break Some(b);
                }
                if inner.stop.load(Ordering::Relaxed) {
                    break None;
                }
                q = inner.wake.wait(q).unwrap_or_else(|e| e.into_inner());
            }
        };
        match block {
            // A stalled player parks this thread alone; `Drop` kills it after a
            // grace period, so `write_all` returns and nothing waits for ever.
            Some(b) => {
                if stdin.write_all(&b).is_err() {
                    inner.dead.store(true, Ordering::Relaxed);
                    break;
                }
            }
            None => break,
        }
    }
    drop(stdin);
}

impl Sink for PipeSink {
    fn write(&self, samples: &[i16]) {
        if samples.is_empty() || self.inner.dead.load(Ordering::Relaxed) {
            return;
        }
        let bytes = pack(samples);
        let Ok(mut q) = self.inner.queue.lock() else {
            return;
        };
        q.push_back(bytes);
        // Bounded, oldest-first — the contract is "a backlog is dropped, not
        // waited on". The mix thread also throttles on `pending`, but a UI sound
        // writes straight in, so the cap lives here too.
        let cap = SINK_QUEUE_FRAMES * SAMPLE_BYTES;
        let mut held: usize = q.iter().map(|b| b.len()).sum();
        while held > cap {
            match q.pop_front() {
                Some(dropped) => held -= dropped.len(),
                None => break,
            }
        }
        drop(q);
        self.inner.wake.notify_one();
    }

    fn pending(&self) -> Option<usize> {
        let q = self.inner.queue.lock().ok()?;
        Some(q.iter().map(|b| b.len()).sum::<usize>() / SAMPLE_BYTES)
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

impl Drop for PipeSink {
    fn drop(&mut self) {
        // Tell the writer to finish and wake it if it is idle: it drains what is
        // queued, closes stdin, and exits; the player then reads to EOF.
        self.inner.stop.store(true, Ordering::Relaxed);
        self.inner.wake.notify_all();
        // Wait for the player — but **bounded**. `try_wait` never blocks, so a
        // speaker that has stopped draining (its writer parked in `write_all`,
        // the player never reaching EOF) is killed after the grace period rather
        // than hanging teardown, which is the whole point of this thread.
        let deadline = Instant::now() + SINK_DRAIN_GRACE;
        loop {
            {
                let Ok(mut c) = self.inner.child.lock() else {
                    return;
                };
                match c.try_wait() {
                    Ok(Some(_)) => return,
                    Ok(None) if Instant::now() >= deadline => {
                        let _ = c.kill();
                        let _ = c.wait();
                        return;
                    }
                    Ok(None) => {}
                    Err(_) => return,
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Capture up a pipe, with a thread moving bytes off the child's stdout.
pub struct PipeSource {
    inner: Arc<PipeSourceInner>,
    name: &'static str,
}

struct PipeSourceInner {
    ready: Mutex<Vec<i16>>,
    stop: AtomicBool,
    child: Mutex<Child>,
}

impl PipeSource {
    pub fn open() -> Result<Box<dyn Source>, String> {
        Self::open_with(RECORDERS, None)
    }

    pub fn open_with(helpers: &[Helper], device: Option<&str>) -> Result<Box<dyn Source>, String> {
        let mut why = Vec::new();
        for h in helpers {
            let Some(args) = device_args(h, device) else {
                why.push(format!("{}: cannot be told which device to use", h.program));
                continue;
            };
            let spawned = Command::new(h.program)
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn();
            let mut child = match spawned {
                Ok(c) => c,
                Err(e) => {
                    why.push(format!("{}: {e}", h.program));
                    continue;
                }
            };
            let Some(mut out) = child.stdout.take() else {
                why.push(format!("{}: no pipe to read from", h.program));
                continue;
            };
            let inner = Arc::new(PipeSourceInner {
                ready: Mutex::new(Vec::new()),
                stop: AtomicBool::new(false),
                child: Mutex::new(child),
            });
            let pump = Arc::clone(&inner);
            std::thread::Builder::new()
                .name("kdx-audio-in".to_string())
                .spawn(move || {
                    let mut buf = [0u8; 4096];
                    while !pump.stop.load(Ordering::Relaxed) {
                        match out.read(&mut buf) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                if let Ok(mut r) = pump.ready.lock() {
                                    r.extend(unpack(&buf[..n]));
                                    // The oldest goes. See `MAX_QUEUED`.
                                    let cap = MAX_QUEUED * 1024;
                                    if r.len() > cap {
                                        let drop_n = r.len() - cap;
                                        r.drain(..drop_n);
                                    }
                                }
                            }
                        }
                    }
                })
                .map_err(|e| format!("{}: no thread ({e})", h.program))?;
            return Ok(Box::new(PipeSource {
                inner,
                name: h.program,
            }));
        }
        Err(if why.is_empty() {
            "no capture helper is known for this platform".to_string()
        } else {
            why.join("; ")
        })
    }
}

impl Source for PipeSource {
    fn take(&self, count: usize) -> Vec<i16> {
        let Ok(mut r) = self.inner.ready.lock() else {
            return Vec::new();
        };
        let n = count.min(r.len());
        r.drain(..n).collect()
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

impl Drop for PipeSource {
    fn drop(&mut self) {
        self.inner.stop.store(true, Ordering::Relaxed);
        if let Ok(mut c) = self.inner.child.lock() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// The loudness of a block, 0.0 to 1.0 — what a level meter draws.
///
/// RMS and not a peak: a peak meter reads full scale off one sample of a click
/// and tells somebody their microphone is fine when it is not.
pub fn level(samples: &[i16]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let sum: f64 = samples.iter().map(|&s| (s as f64) * (s as f64)).sum();
    ((sum / samples.len() as f64).sqrt() / 32768.0) as f32
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn packing_round_trips_and_survives_an_odd_tail() {
        let s = [0i16, 1, -1, i16::MAX, i16::MIN, 1234];
        assert_eq!(unpack(&pack(&s)), s);
        // Little-endian, which is what every helper's `s16le` means.
        assert_eq!(&pack(&[0x0102])[..2], &[0x02, 0x01]);
        // A byte left over is dropped, not half-read into a sample.
        let mut odd = pack(&s);
        odd.push(0x7f);
        assert_eq!(unpack(&odd), s);
        assert!(unpack(&[]).is_empty());
        assert!(unpack(&[1]).is_empty());
    }

    #[test]
    fn the_level_is_rms_and_not_a_peak() {
        assert_eq!(level(&[]), 0.0);
        assert_eq!(level(&[0; 100]), 0.0);
        // One full-scale sample in a thousand is a click, not a level.
        let mut click = vec![0i16; 1000];
        click[0] = i16::MAX;
        assert!(level(&click) < 0.05, "a peak meter would read this as loud");
        // A square wave at full scale is 1.0.
        let square: Vec<i16> = (0..100)
            .map(|i| if i % 2 == 0 { i16::MAX } else { -i16::MAX })
            .collect();
        assert!((level(&square) - 1.0).abs() < 0.01);
    }

    /// The pipe plumbing, against a `sh` stand-in — so what is untested on this
    /// machine is the helpers' flags and not this code.
    #[test]
    #[cfg(unix)]
    fn a_pipe_sink_writes_the_samples_it_is_given() {
        let dir = std::env::temp_dir().join("kdx-audio-test");
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("played.raw");
        let _ = std::fs::remove_file(&out);
        let script: &'static str = Box::leak(format!("cat > {out:?}").into_boxed_str());
        let sink = PipeSink::open_with(
            &[Helper {
                program: "sh",
                args: Box::leak(Box::new(["-c", script])),
                device_flag: None,
            }],
            None,
        )
        .expect("the stand-in");
        assert_eq!(sink.name(), "sh");
        sink.write(&[1, -1, 256]);
        drop(sink); // closes stdin, so `cat` finishes
        assert_eq!(std::fs::read(&out).unwrap(), pack(&[1, -1, 256]));
    }

    /// **`write` never blocks, and `Drop` never hangs, on a stalled player.**
    ///
    /// The regression this guards: the blocking write used to run under the
    /// child lock on the caller's own thread, so a speaker that stopped
    /// draining (a Bluetooth link dropped mid-call) wedged the voice-mix thread
    /// and hung call teardown behind the lock. Here the "player" never reads its
    /// stdin and never exits, so the OS pipe fills and the writer thread parks
    /// in `write_all` — yet every `write` must still return at once, and
    /// dropping the sink must return within the grace period, not wait for ever.
    #[test]
    #[cfg(unix)]
    fn a_stalled_player_blocks_neither_write_nor_drop() {
        let helper = [Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", "sleep 100"])),
            device_flag: None,
        }];
        let sink = PipeSink::open_with(&helper, None).expect("the stand-in");

        // Far more than the OS pipe buffer plus our own queue: the writer is
        // parked in `write_all` for most of these, and not one `write` may block.
        let block = vec![0i16; 4096];
        for _ in 0..400 {
            let t = std::time::Instant::now();
            sink.write(&block);
            assert!(
                t.elapsed() < std::time::Duration::from_millis(500),
                "write blocked on a stalled player: {:?}",
                t.elapsed()
            );
        }
        // The player never exits; `Drop` must kill it after the grace rather
        // than wait for it.
        let t = std::time::Instant::now();
        drop(sink);
        assert!(
            t.elapsed() < SINK_DRAIN_GRACE + std::time::Duration::from_secs(2),
            "Drop hung on the stalled player: {:?}",
            t.elapsed()
        );
    }

    #[test]
    #[cfg(unix)]
    fn a_pipe_source_hands_back_what_the_helper_printed() {
        let want: Vec<i16> = (0..64).map(|i| i * 100 - 3200).collect();
        // The bytes go through a FILE and not through `printf`: `sh`'s printf
        // does not interpret `\xNN`, so the first version of this test fed the
        // reader the literal text `\x00\x01…` and read it back as samples —
        // which it duly did, since raw PCM has no way to object.
        let dir = std::env::temp_dir().join("kdx-audio-test");
        let _ = std::fs::create_dir_all(&dir);
        let raw = dir.join("captured.raw");
        std::fs::write(&raw, pack(&want)).unwrap();
        let script: &'static str = Box::leak(format!("cat {raw:?}").into_boxed_str());
        let src = PipeSource::open_with(
            &[Helper {
                program: "sh",
                args: Box::leak(Box::new(["-c", script])),
                device_flag: None,
            }],
            None,
        )
        .expect("the stand-in");

        // The pump thread is asynchronous, so this waits rather than assuming.
        let mut got = Vec::new();
        for _ in 0..200 {
            got.extend(src.take(64 - got.len()));
            if got.len() == want.len() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(got, want);
        // And an empty microphone hands back nothing rather than blocking.
        assert!(src.take(64).is_empty());
    }

    #[test]
    fn a_missing_helper_is_reported_and_the_next_one_is_tried() {
        let none = [
            Helper {
                program: "kdx-no-such-player",
                args: &[],
                device_flag: None,
            },
            Helper {
                program: "kdx-nor-this",
                args: &[],
                device_flag: Some("-d"),
            },
        ];
        let why = PipeSink::open_with(&none, None).err().expect("no player");
        assert!(why.contains("kdx-no-such-player") && why.contains("kdx-nor-this"));
        let why = PipeSource::open_with(&none, None).err().expect("no recorder");
        assert!(why.contains("kdx-no-such-player"));
        assert!(PipeSink::open_with(&[], None).is_err());

        // A helper that cannot be told which device to use is SKIPPED when one
        // is named, and says so — running it anyway would hand somebody a
        // different microphone than the one they picked, silently.
        let why = PipeSink::open_with(&none, Some("some-device"))
            .err()
            .expect("no player");
        assert!(why.contains("cannot be told which device"), "{why}");
        assert!(why.contains("kdx-nor-this"), "{why}");
        // ... and an EMPTY device is "the system default", not a request.
        let why = PipeSink::open_with(&none, Some("")).err().expect("no player");
        assert!(!why.contains("cannot be told which device"), "{why}");
    }

    /// The device flag lands on the command line, in the right place.
    ///
    /// This is what the Voice Controls picker actually turns into, and it is
    /// worth a test of its own because the failure — a flag quietly dropped —
    /// looks exactly like a picker that works.
    #[test]
    fn a_named_device_reaches_the_command_line() {
        let h = Helper {
            program: "parecord",
            args: &["--raw", "--rate=11025"],
            device_flag: Some("-d"),
        };
        assert_eq!(
            device_args(&h, Some("alsa_input.thing")).unwrap(),
            vec!["--raw", "--rate=11025", "-d", "alsa_input.thing"]
        );
        // No device, and the empty string, are the same thing: the default.
        assert_eq!(device_args(&h, None).unwrap(), vec!["--raw", "--rate=11025"]);
        assert_eq!(device_args(&h, Some("")).unwrap(), vec!["--raw", "--rate=11025"]);
        // A helper with no flag refuses a named device rather than ignoring it.
        let no_flag = Helper {
            program: "sox",
            args: &["-d"],
            device_flag: None,
        };
        assert!(device_args(&no_flag, Some("thing")).is_none());
        assert!(device_args(&no_flag, None).is_some());
    }

    /// Every shipped helper can be told which device to use, or is last.
    ///
    /// The order matters: a helper that cannot select a device is skipped when
    /// one is named, so one sitting in front of the others would take the
    /// default away from somebody who had chosen.
    #[test]
    fn the_helpers_that_cannot_pick_a_device_come_last() {
        for table in [PLAYERS, RECORDERS] {
            let first_blind = table.iter().position(|h| h.device_flag.is_none());
            if let Some(i) = first_blind {
                assert!(
                    table[i..].iter().all(|h| h.device_flag.is_none()),
                    "a helper that can pick a device sits behind one that cannot"
                );
            }
        }
    }

    /// The switch turns both devices off, and says why rather than failing
    /// silently.
    #[test]
    fn kdx_no_audio_opens_nothing() {
        // Set and removed inside one test: `std::env` is process-wide, and a
        // test that left it set would silence every test that ran after it.
        assert!(!silenced(), "KDX_NO_AUDIO was already set");
        unsafe { std::env::set_var("KDX_NO_AUDIO", "1") };
        assert!(silenced());
        let why = open_sink(None).err().expect("no sink");
        assert!(why.contains("KDX_NO_AUDIO"), "{why}");
        let why = open_source(None).err().expect("no source");
        assert!(why.contains("KDX_NO_AUDIO"), "{why}");
        unsafe { std::env::remove_var("KDX_NO_AUDIO") };
        assert!(!silenced());
    }

    /// Enumeration is honest about what it does not know.
    ///
    /// Empty is not "no microphone" — it is "this platform cannot list them",
    /// which the pipe backends cannot, because they hand audio to a program
    /// that picks its own device. On macOS there is always at least a built-in
    /// speaker, so an empty list there would be a bug in the FFI.
    #[test]
    fn devices_are_listed_where_they_can_be() {
        let ins = input_devices();
        let outs = output_devices();
        if cfg!(target_os = "macos") {
            assert!(!outs.is_empty(), "a Mac has a speaker");
            for d in ins.iter().chain(&outs) {
                assert!(!d.uid.is_empty(), "a device with no UID: {d:?}");
                assert!(!d.name.is_empty(), "a device with no name: {d:?}");
            }
            // UIDs are what a setting is written against, so they have to be
            // unique — the names are not, and that is the whole reason.
            let mut uids: Vec<&str> = outs.iter().map(|d| d.uid.as_str()).collect();
            uids.sort_unstable();
            let before = uids.len();
            uids.dedup();
            assert_eq!(uids.len(), before, "two speakers share a UID");
        } else {
            // Off macOS this is `pactl`, so the list is empty on a host with no
            // PulseAudio or PipeWire and populated on one that has it. Both are
            // correct; what must hold either way is that anything listed is
            // usable — a device with no UID cannot be selected, and a UID that
            // repeats means a setting picks the wrong one.
            for d in ins.iter().chain(&outs) {
                assert!(!d.uid.is_empty(), "a device with no UID: {d:?}");
                assert!(!d.name.is_empty(), "a device with no name: {d:?}");
            }
            let mut uids: Vec<&str> = ins.iter().chain(&outs).map(|d| d.uid.as_str()).collect();
            let before = uids.len();
            uids.sort_unstable();
            uids.dedup();
            assert_eq!(uids.len(), before, "two devices share a UID");
            // A monitor is a sink's own output and must never be offered as a
            // microphone: picking one sends the far end its own voice back.
            assert!(
                !ins.iter().any(|d| d.uid.ends_with(".monitor")),
                "a monitor source was offered as a microphone: {ins:?}"
            );
        }
    }

    #[test]
    fn the_backend_list_is_not_empty_on_any_platform() {
        assert!(!backends().is_empty());
        if cfg!(target_os = "macos") {
            assert_eq!(backends(), vec!["coreaudio"]);
        }
    }
}
