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

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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
    #[cfg(not(target_os = "macos"))]
    {
        // The pipe backends take whatever the host's own default is. Naming a
        // device would mean a flag per helper (`paplay --device=`,
        // `aplay -D`), and this machine cannot test one of them — see
        // `PipeSink`.
        let _ = device;
        PipeSink::open()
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
    #[cfg(not(target_os = "macos"))]
    {
        let _ = device;
        PipeSource::open()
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
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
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
    #[cfg(not(target_os = "macos"))]
    {
        Vec::new()
    }
}

/// What this build would try, in order, for a person looking at a window that
/// says it found nothing.
pub fn backends() -> Vec<&'static str> {
    #[cfg(target_os = "macos")]
    {
        vec!["coreaudio"]
    }
    #[cfg(not(target_os = "macos"))]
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
}

/// Playback, in the order `audio.py` tries them.
pub const PLAYERS: &[Helper] = &[
    Helper {
        program: "paplay",
        args: &["--raw", "--rate=11025", "--channels=1", "--format=s16le"],
    },
    Helper {
        program: "aplay",
        args: &["-q", "-t", "raw", "-f", "S16_LE", "-r", "11025", "-c", "1"],
    },
    Helper {
        program: "sox",
        args: &[
            "-q", "-t", "raw", "-r", "11025", "-e", "signed", "-b", "16", "-c", "1", "-", "-d",
        ],
    },
];

/// Capture, likewise.
pub const RECORDERS: &[Helper] = &[
    Helper {
        program: "parecord",
        args: &["--raw", "--rate=11025", "--channels=1", "--format=s16le"],
    },
    Helper {
        program: "arecord",
        args: &["-q", "-t", "raw", "-f", "S16_LE", "-r", "11025", "-c", "1"],
    },
    Helper {
        program: "sox",
        args: &[
            "-q", "-d", "-t", "raw", "-r", "11025", "-e", "signed", "-b", "16", "-c", "1", "-",
        ],
    },
];

/// Playback down a pipe.
///
/// **Not tested on the machine this was written on**, which has no `paplay` and
/// does not need one: macOS takes the CoreAudio path. The command lines are
/// `audio.py`'s, which have run; what is new here is the plumbing, and
/// `tests/audio.rs` exercises that through a `sh` stand-in so the untested part
/// is the flags and not the code.
pub struct PipeSink {
    child: Mutex<Child>,
    name: &'static str,
    dead: AtomicBool,
}

impl PipeSink {
    pub fn open() -> Result<Box<dyn Sink>, String> {
        Self::open_with(PLAYERS)
    }

    pub fn open_with(helpers: &[Helper]) -> Result<Box<dyn Sink>, String> {
        let mut why = Vec::new();
        for h in helpers {
            match Command::new(h.program)
                .args(h.args)
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(child) => {
                    return Ok(Box::new(PipeSink {
                        child: Mutex::new(child),
                        name: h.program,
                        dead: AtomicBool::new(false),
                    }))
                }
                Err(e) => why.push(format!("{}: {e}", h.program)),
            }
        }
        Err(if why.is_empty() {
            "no playback helper is known for this platform".to_string()
        } else {
            why.join("; ")
        })
    }
}

impl Sink for PipeSink {
    fn write(&self, samples: &[i16]) {
        if samples.is_empty() || self.dead.load(Ordering::Relaxed) {
            return;
        }
        let bytes = pack(samples);
        let Ok(mut child) = self.child.lock() else {
            return;
        };
        if let Some(pipe) = child.stdin.as_mut() {
            // A player that has stopped reading must not park the caller
            // forever; one failed write is enough to call it dead, because a
            // pipe does not come back.
            if pipe.write_all(&bytes).is_err() {
                self.dead.store(true, Ordering::Relaxed);
            }
        }
    }

    fn name(&self) -> &'static str {
        self.name
    }
}

impl Drop for PipeSink {
    fn drop(&mut self) {
        if let Ok(mut c) = self.child.lock() {
            // Close stdin first: a player reads to EOF and exits on its own,
            // which lets it finish the audio it already has rather than cutting
            // the last word off.
            drop(c.stdin.take());
            let _ = c.wait();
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
        Self::open_with(RECORDERS)
    }

    pub fn open_with(helpers: &[Helper]) -> Result<Box<dyn Source>, String> {
        let mut why = Vec::new();
        for h in helpers {
            let spawned = Command::new(h.program)
                .args(h.args)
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
        let sink = PipeSink::open_with(&[Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", script])),
        }])
        .expect("the stand-in");
        assert_eq!(sink.name(), "sh");
        sink.write(&[1, -1, 256]);
        drop(sink); // closes stdin, so `cat` finishes
        assert_eq!(std::fs::read(&out).unwrap(), pack(&[1, -1, 256]));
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
        let src = PipeSource::open_with(&[Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", script])),
        }])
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
            },
            Helper {
                program: "kdx-nor-this",
                args: &[],
            },
        ];
        let why = PipeSink::open_with(&none).err().expect("no player");
        assert!(why.contains("kdx-no-such-player") && why.contains("kdx-nor-this"));
        let why = PipeSource::open_with(&none).err().expect("no recorder");
        assert!(why.contains("kdx-no-such-player"));
        assert!(PipeSink::open_with(&[]).is_err());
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
            assert!(ins.is_empty() && outs.is_empty());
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
