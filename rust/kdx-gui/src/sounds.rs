//! Short sound effects, synthesised rather than shipped.
//!
//! `impl/kdxui/sounds.py`, ported, including the reason it exists in that
//! form: *"KDX played little sounds for arriving messages and the like.
//! Haxial's own sound files are not ours to redistribute, and a client that has
//! to carry assets is not 'download and run', so these are generated."*
//!
//! The tones are the Python's, note for note, so the two clients sound the
//! same. That is not sentiment: somebody who has both open should not have to
//! learn which one is chirping.
//!
//! # Where the audio goes
//!
//! Through [`crate::audio`], which is the voice code's own plumbing — the pipe
//! backends on Linux, CoreAudio on macOS. A host with no player gets silence
//! and no error, which is the same honesty §9 applies: nothing here pretends to
//! have a device it has not got, and nothing here is a reason for a client to
//! fail to start.
//!
//! `KDX_NO_AUDIO` silences these along with voice, because it means what it
//! says.
//!
//! # A process per chirp, and why that is not a mistake
//!
//! [`crate::audio::open_sink`] spawns `paplay` (or `aplay`, or `sox`) and hands
//! it raw PCM, so a sound is a fork, a few kilobytes down a pipe and a wait.
//! That is what `impl/kdxui/sounds.py` does — `CommandSink` per `play` — and it
//! is the right shape for a sound that happens a few times a minute: the
//! alternative is a player held open for the life of the client, keeping a
//! device claimed against the moment somebody wants it for something else.
//!
//! It happens on a thread of its own either way, so the UI never waits for it.
//!
//! # Why the effects are built per play rather than once
//!
//! Each is a few thousand `sin` calls — under a millisecond, on a thread that
//! is about to spend far longer waiting for a process to start. A table built
//! at first use would need a `OnceLock` and would make [`samples`] a thing with
//! a lifetime instead of a function of its argument, which is the shape a test
//! wants.

use crate::audio;

/// Which sound. The five `impl/kdxui/sounds.py` defines.
///
/// **Two of them the Python defines and never plays.** `kdx_gui.py` calls
/// `join`, `leave` and `message` only; `error` and `transfer` sit in its
/// `EFFECTS` table unused. They are wired here because both are events this
/// client already knows about and neither is frequent — a refusal and a
/// finished transfer are exactly the two things somebody looking at another
/// window wants to be told about.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Effect {
    /// A private message arrived (301).
    Message,
    /// Somebody arrived (103).
    Join,
    /// Somebody left (104).
    Leave,
    /// The server refused something (a type-1 failure, §7.10).
    Error,
    /// A transfer finished (§7.4).
    Transfer,
}

impl Effect {
    /// For a status line and for a test's failure message.
    pub fn name(self) -> &'static str {
        match self {
            Effect::Message => "message",
            Effect::Join => "join",
            Effect::Leave => "leave",
            Effect::Error => "error",
            Effect::Transfer => "transfer",
        }
    }
}

/// The sample rate, which is voice's: 11025 Hz mono (§9.2).
///
/// Nothing here needs to be voice's rate and everything here is played through
/// voice's backends, which are opened at it. The highest tone below is 1580 Hz,
/// comfortably under the 5512 Hz this can carry.
pub const RATE: u32 = audio::RATE;

/// One sine segment, faded at both ends so it does not click.
///
/// The fade is an eighth of the segment at each end, which is the Python's, and
/// it is the whole difference between a note and a tick: a sine cut off
/// mid-cycle is a step, and a step is a click at whatever volume the note was.
fn tone(freq: f32, ms: u32, volume: f32) -> Vec<i16> {
    let n = (RATE as f32 * ms as f32 / 1000.0) as usize;
    let edge = (n / 8).max(1);
    (0..n)
        .map(|i| {
            let t = i as f32 / RATE as f32;
            let mut v = (std::f32::consts::TAU * freq * t).sin() * volume;
            if i < edge {
                v *= i as f32 / edge as f32;
            } else if i > n - edge {
                v *= (n - i) as f32 / edge as f32;
            }
            (v.clamp(-1.0, 1.0) * 32767.0) as i16
        })
        .collect()
}

fn silence(ms: u32) -> Vec<i16> {
    vec![0; (RATE as f32 * ms as f32 / 1000.0) as usize]
}

/// The PCM for one effect.
///
/// The Python's `EFFECTS` table, and its note about it: *"Kept few and short: a
/// client that chirps constantly gets muted, and then it might as well not have
/// sounds at all."* The longest is under a third of a second.
pub fn samples(effect: Effect) -> Vec<i16> {
    let mut out = Vec::new();
    match effect {
        // Two rising notes, a gap between them: the shape of being called.
        Effect::Message => {
            out.extend(tone(880.0, 70, 0.25));
            out.extend(silence(30));
            out.extend(tone(1175.0, 90, 0.25));
        }
        // Up, for an arrival.
        Effect::Join => {
            out.extend(tone(660.0, 50, 0.25));
            out.extend(tone(990.0, 60, 0.25));
        }
        // The same two notes the other way round, so the pair is obviously a
        // pair and obviously opposite.
        Effect::Leave => {
            out.extend(tone(660.0, 60, 0.25));
            out.extend(tone(440.0, 70, 0.25));
        }
        // Low and alone, and slightly louder than the rest: it is the one that
        // must not be missed.
        Effect::Error => out.extend(tone(220.0, 140, 0.30)),
        // Three rising notes — the longest of them, because it is the one that
        // says a thing somebody waited for is done.
        Effect::Transfer => {
            out.extend(tone(990.0, 60, 0.25));
            out.extend(silence(25));
            out.extend(tone(1320.0, 60, 0.25));
            out.extend(silence(25));
            out.extend(tone(1580.0, 90, 0.25));
        }
    }
    out
}

/// Play one effect, off the calling thread. Never blocks and never fails.
///
/// Returns whether a thread was started, which is **not** whether a sound was
/// heard: the device is opened on that thread, and a host with no player is
/// silent. A caller that wants to know what this machine can do asks
/// [`device`].
///
/// `enabled` is passed in rather than read from a global. The setting lives in
/// `~/.kdx/settings.conf` and the client holds it; a second copy here would be
/// a second thing to keep in step, and the Python's module-level `ENABLED` is
/// exactly the shape that goes stale when a window changes it.
pub fn play(effect: Effect, enabled: bool) -> bool {
    if !enabled || audio::silenced() {
        return false;
    }
    std::thread::Builder::new()
        .name(format!("kdx-sound-{}", effect.name()))
        .spawn(move || {
            let Ok(sink) = audio::open_sink(None) else {
                return;
            };
            sink.write(&samples(effect));
            // A backend that knows what it still holds is waited for; one that
            // does not says `None`, and its own `Drop` closes the pipe and
            // waits for the player, which finishes the audio rather than
            // cutting the last note off. The deadline is there because a
            // device that has stopped draining must not keep a thread.
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
            while sink.pending().is_some_and(|n| n > 0) && std::time::Instant::now() < deadline {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        })
        .is_ok()
}

/// What this host would play through, or `None` if it has nothing.
///
/// For the settings window, which says so beside the checkbox: a box that can
/// be ticked on a machine with no player is a box that lies.
pub fn device() -> Option<&'static str> {
    if audio::silenced() {
        return None;
    }
    audio::open_sink(None).ok().map(|s| s.name())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Effect; 5] = [
        Effect::Message,
        Effect::Join,
        Effect::Leave,
        Effect::Error,
        Effect::Transfer,
    ];

    /// Every effect is audio: the right length, in range, and not silence.
    #[test]
    fn every_effect_is_a_short_sound_and_not_silence() {
        for e in ALL {
            let s = samples(e);
            let ms = s.len() as f32 * 1000.0 / RATE as f32;
            // Long enough to hear, short enough not to be a nuisance. The
            // Python's own rule about the table, as numbers.
            assert!(ms > 40.0, "{} is {ms:.0} ms — too short to hear", e.name());
            assert!(ms < 400.0, "{} is {ms:.0} ms — that is a jingle", e.name());
            let peak = s.iter().map(|v| v.unsigned_abs()).max().unwrap_or(0);
            assert!(peak > 3000, "{} peaks at {peak} — that is silence", e.name());
            // 0.30 of full scale is the loudest any of them is, and the clamp
            // is there so a future volume cannot wrap into a bang.
            assert!(peak < 11_000, "{} peaks at {peak} — louder than it asks", e.name());
        }
    }

    /// A tone starts and ends at zero, which is what stops the click.
    ///
    /// The failure this guards against is not subtle to hear and is invisible
    /// to read: a segment that begins at full amplitude is a step, and a step
    /// through a speaker is a tick at the front of every sound.
    #[test]
    fn every_effect_fades_in_and_out() {
        for e in ALL {
            let s = samples(e);
            // **Near zero, not zero.** The ramp is linear over an eighth of
            // the segment, so the first sample is exactly 0 and the last is
            // one step short of it — about 1/124 of the peak for a 90 ms note.
            // The Python's is the same shape and the same fraction; what
            // matters is that neither end is a step somebody can hear, and 1%
            // of full scale is far below that.
            let ends = 328;
            assert!(
                s.first().copied().unwrap_or(i16::MAX).abs() < ends,
                "{} starts at {}",
                e.name(),
                s.first().copied().unwrap_or(0)
            );
            assert!(
                s.last().copied().unwrap_or(i16::MAX).abs() < ends,
                "{} ends at {}",
                e.name(),
                s.last().copied().unwrap_or(0)
            );
            // And nowhere inside does it jump by more than a fraction of full
            // scale between one sample and the next — 11 025 Hz and 1580 Hz is
            // seven samples a cycle, so a legitimate step is under a third of
            // the peak.
            let worst = s.windows(2).map(|w| (w[1] as i32 - w[0] as i32).abs()).max().unwrap_or(0);
            assert!(worst < 12_000, "{} jumps by {worst} between samples", e.name());
        }
    }

    /// The five are five different sounds.
    ///
    /// Cheap, and it is what catches a copy-and-paste in the table above —
    /// `Leave` is `Join`'s two notes reversed, which is a difference a careless
    /// edit removes and nothing else here would notice.
    #[test]
    fn no_two_effects_are_the_same_sound() {
        for (i, a) in ALL.iter().enumerate() {
            for b in &ALL[i + 1..] {
                assert_ne!(samples(*a), samples(*b), "{} and {}", a.name(), b.name());
            }
        }
        // And the pair really is reversed rather than merely different.
        let (join, leave) = (samples(Effect::Join), samples(Effect::Leave));
        let half = |v: &[i16]| {
            let mid = v.len() / 2;
            (peak_freq(&v[..mid]), peak_freq(&v[mid..]))
        };
        let (j0, j1) = half(&join);
        let (l0, l1) = half(&leave);
        assert!(j1 > j0, "join should rise: {j0} then {j1}");
        assert!(l1 < l0, "leave should fall: {l0} then {l1}");
    }

    /// A crude pitch estimate: zero crossings per second, halved.
    ///
    /// Enough to tell 440 from 990, which is all the test above asks. A real
    /// analysis would be a Goertzel filter and would be measuring this file's
    /// own arithmetic rather than its intent.
    fn peak_freq(s: &[i16]) -> u32 {
        if s.len() < 2 {
            return 0;
        }
        let crossings = s
            .windows(2)
            .filter(|w| (w[0] < 0) != (w[1] < 0))
            .count() as f32;
        (crossings * RATE as f32 / s.len() as f32 / 2.0) as u32
    }

    /// The bytes a real player would be handed, through a stand-in that is a
    /// real program.
    ///
    /// This is the join `samples` and the device layer make and neither half
    /// tests: `pack` is little-endian s16, `PipeSink` writes it down a pipe,
    /// and its `Drop` closes stdin so the program finishes rather than being
    /// cut off. `sh -c 'cat > file'` is a player that keeps what it was given,
    /// which is the only kind this machine can check.
    #[test]
    #[cfg(unix)]
    fn an_effect_reaches_a_player_as_the_pcm_it_says_it_is() {
        use crate::audio::{pack, Helper, PipeSink};

        let dir = std::env::temp_dir().join("kdx-sounds-test");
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

        let want = samples(Effect::Message);
        sink.write(&want);
        drop(sink); // closes stdin, so `cat` finishes and the file is whole
        let got = std::fs::read(&out).expect("the stand-in wrote nothing");
        assert_eq!(got, pack(&want));
        // And it really is a few kilobytes of audio rather than an empty file
        // that happened to compare equal to an empty effect.
        assert!(got.len() > 3000, "{} bytes is not a sound", got.len());
    }

    /// Disabled is silent, and so is `KDX_NO_AUDIO`.
    ///
    /// `play` returning false is the whole assertion: it means no thread was
    /// started, so nothing opened a device. The enabled case is not driven
    /// here — it would spawn `paplay` on whatever machine ran the tests.
    #[test]
    fn disabled_plays_nothing() {
        assert!(!play(Effect::Message, false));
        assert!(!play(Effect::Error, false));
    }
}
