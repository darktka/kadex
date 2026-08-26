//! When to transmit, and when to keep quiet (§9).
//!
//! An open microphone sends every frame it captures. The vendor's client does
//! not, and §9.2 says so while explaining why a whole capture session recorded
//! no audio at all: *"neither client had a real microphone: PulseAudio's virtual
//! source produces silence, and **the clients transmit only when there is
//! input** (the* Transmit Only When Key Is Down *option implies a gate)."*
//!
//! So an always-on microphone is a **divergence** from the vendor and not
//! merely a missing convenience, and this is the gate that removes it. §9.3
//! names the other half: a **Sensitivity** field in the Voice Controls window,
//! which "does default to 100".
//!
//! # None of this is on the wire
//!
//! 1003 is a bare stream of ADPCM frames. There is no "I have stopped talking"
//! message, no flag in 1002, and nothing in the negotiation that mentions a
//! gate — so a gate is simply **not sending**, and the peer sees a gap. That
//! makes this the one part of voice that could be built from what is already
//! known rather than waiting on a capture, and it also means nothing here can
//! be checked against the vendor's bytes: the *number* is theirs, the curve
//! below is ours, and the doc comment on [`Sensitivity`] says which is which.
//!
//! # The level is measured before the gate, always
//!
//! `impl/kdx/voice.py` puts it exactly this way — *"measured but not
//! transmitted"* — and it is the difference between a client that can be
//! debugged and one that cannot. A meter that goes dead when you mute yourself
//! looks the same as a microphone that has stopped working, and somebody will
//! spend an evening on it.

use std::time::{Duration, Instant};

/// How a person has chosen to be heard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Send every frame. What this client did before there was a gate, and what
    /// somebody in a quiet room with headphones on may well want.
    Open,
    /// Send while there is something to send — the vendor's own behaviour
    /// (§9.2), with [`Sensitivity`] deciding how much counts as something.
    Voice,
    /// Send only while the key is held. The vendor calls it *Transmit Only When
    /// Key Is Down*.
    PushToTalk,
}

impl Mode {
    /// The three, in the order the window offers them.
    pub const ALL: [Mode; 3] = [Mode::Voice, Mode::Open, Mode::PushToTalk];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Open => "Open mic",
            Mode::Voice => "Voice activated",
            Mode::PushToTalk => "Push to talk",
        }
    }

    /// The next one, for a control that cycles.
    pub fn next(self) -> Mode {
        match self {
            Mode::Voice => Mode::Open,
            Mode::Open => Mode::PushToTalk,
            Mode::PushToTalk => Mode::Voice,
        }
    }
}

/// The vendor's 0–100, and what this port does with it.
///
/// **100 is the default and it is the most sensitive**, which is the only
/// reading that makes the vendor's own default work: a threshold of 100 out of
/// 100 would transmit nothing at all, and their client transmits. So the number
/// is *how easily the gate opens*, and 0 is "only shouting gets through".
///
/// The curve is this port's and is not recovered. It is squared rather than
/// linear because loudness is not linear and a linear knob spends its top half
/// doing nothing: ordinary speech sits around 0.02–0.15 RMS, so a linear map on
/// to 0..[`MAX_THRESHOLD`] would put every useful setting in the last few
/// percent.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Sensitivity(pub u8);

impl Default for Sensitivity {
    /// 100 — the vendor's, observed in the Voice Controls window (§9.3).
    fn default() -> Sensitivity {
        Sensitivity(100)
    }
}

/// The loudest a gate at sensitivity 0 will demand, as RMS in 0.0..=1.0.
///
/// 0.25 is well above ordinary speech and below a shout, so the bottom of the
/// dial is "only when I raise my voice" rather than "never".
pub const MAX_THRESHOLD: f32 = 0.25;

impl Sensitivity {
    /// The level at which the gate **opens**.
    pub fn open_at(self) -> f32 {
        let quiet = (100 - self.0.min(100)) as f32 / 100.0;
        quiet * quiet * MAX_THRESHOLD
    }

    /// The level below which it **closes** — three fifths of the opening one.
    ///
    /// Hysteresis, and not a nicety: with one threshold a voice hovering at it
    /// chatters the gate on and off every frame, and at 500 ms a frame that is
    /// half a word. Speech decays at the end of a word, so the gate has to hold
    /// on lower than it let go.
    pub fn close_at(self) -> f32 {
        self.open_at() * 0.6
    }
}

/// How long the gate stays open after the level has fallen below
/// [`Sensitivity::close_at`].
///
/// One frame plus a little: the tail of a word is quieter than its middle, and
/// a gate that shut the instant the level dropped would clip every sentence.
pub const HOLD: Duration = Duration::from_millis(600);

/// The decision, frame by frame.
pub struct Gate {
    pub mode: Mode,
    pub sensitivity: Sensitivity,
    /// Muted overrides everything, including push-to-talk. It is the one
    /// control somebody reaches for in a hurry.
    pub muted: bool,
    /// Whether the gate was open on the last frame, for the hysteresis above.
    open: bool,
    /// When the level last cleared [`Sensitivity::close_at`].
    last_loud: Option<Instant>,
}

impl Default for Gate {
    fn default() -> Gate {
        Gate {
            // **Voice-activated by default**, because that is what the vendor
            // does (§9.2) and because an open microphone is a thing somebody
            // should choose rather than discover.
            mode: Mode::Voice,
            sensitivity: Sensitivity::default(),
            muted: false,
            open: false,
            last_loud: None,
        }
    }
}

impl Gate {
    /// Should this frame go out?
    ///
    /// `level` is the frame's RMS, already measured — see this module's head.
    /// `key_down` is whether the push-to-talk key is held; it is ignored in the
    /// other two modes.
    pub fn allows(&mut self, level: f32, key_down: bool) -> bool {
        self.allows_at(level, key_down, Instant::now())
    }

    /// The same with the clock supplied, so a test can hold one still.
    pub fn allows_at(&mut self, level: f32, key_down: bool, now: Instant) -> bool {
        if self.muted {
            self.open = false;
            return false;
        }
        match self.mode {
            Mode::Open => {
                self.open = true;
                true
            }
            Mode::PushToTalk => {
                // No hysteresis and no hold: a key is not a level, and somebody
                // who lets go means it.
                self.open = key_down;
                key_down
            }
            Mode::Voice => {
                let threshold = if self.open {
                    self.sensitivity.close_at()
                } else {
                    self.sensitivity.open_at()
                };
                if level >= threshold {
                    self.last_loud = Some(now);
                    self.open = true;
                } else {
                    // Held open for a moment, so the end of a word survives.
                    self.open = self
                        .last_loud
                        .is_some_and(|t| now.duration_since(t) < HOLD);
                }
                self.open
            }
        }
    }

    /// Whether the gate is currently letting audio through, for the window.
    pub fn is_open(&self) -> bool {
        self.open
    }

    /// What the window says about why nothing is being sent.
    pub fn why_quiet(&self, key_down: bool) -> Option<&'static str> {
        why_quiet(self.mode, self.muted, self.open, key_down)
    }
}

/// The same, from the four facts a window already has.
///
/// A free function because the window does not hold a `Gate` — the capture
/// thread does, since the hysteresis only means anything where the frames are —
/// and rebuilding one just to ask it a question would have to reach inside it.
pub fn why_quiet(mode: Mode, muted: bool, open: bool, key_down: bool) -> Option<&'static str> {
    if muted {
        return Some("muted");
    }
    if open {
        return None;
    }
    match mode {
        Mode::Open => None,
        Mode::Voice => Some("below the sensitivity threshold"),
        Mode::PushToTalk if !key_down => Some("hold the key to talk"),
        Mode::PushToTalk => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(gate: &mut Gate, level: f32, ms: u64) -> bool {
        let now = Instant::now() + Duration::from_millis(ms);
        gate.allows_at(level, false, now)
    }

    #[test]
    fn the_default_is_the_vendors() {
        let g = Gate::default();
        assert_eq!(g.mode, Mode::Voice, "§9.2: they transmit only when there is input");
        assert_eq!(g.sensitivity, Sensitivity(100), "§9.3: it defaults to 100");
        assert!(!g.muted);
    }

    /// 100 is the most sensitive, not the least — the only reading under which
    /// the vendor's own default transmits anything.
    #[test]
    fn a_hundred_is_the_most_sensitive() {
        assert_eq!(Sensitivity(100).open_at(), 0.0);
        assert!(Sensitivity(50).open_at() > 0.0);
        assert!(Sensitivity(0).open_at() > Sensitivity(50).open_at());
        assert_eq!(Sensitivity(0).open_at(), MAX_THRESHOLD);
        // And the dial is monotonic, which a squared curve could get wrong if
        // it were written the other way up.
        for s in 0..100u8 {
            assert!(
                Sensitivity(s).open_at() >= Sensitivity(s + 1).open_at(),
                "sensitivity {s} lets less through than {}",
                s + 1
            );
        }
        // Anything past 100 is 100 rather than a panic or a wrap.
        assert_eq!(Sensitivity(200).open_at(), 0.0);
    }

    #[test]
    fn open_mic_sends_silence_too() {
        let mut g = Gate {
            mode: Mode::Open,
            ..Gate::default()
        };
        assert!(g.allows(0.0, false));
        assert!(g.allows(0.9, false));
        assert!(g.why_quiet(false).is_none());
    }

    #[test]
    fn mute_beats_everything_including_the_key() {
        for mode in Mode::ALL {
            let mut g = Gate {
                mode,
                muted: true,
                ..Gate::default()
            };
            assert!(!g.allows(1.0, true), "{mode:?} transmitted while muted");
            assert_eq!(g.why_quiet(true), Some("muted"));
            assert!(!g.is_open());
        }
    }

    #[test]
    fn push_to_talk_follows_the_key_and_nothing_else() {
        let mut g = Gate {
            mode: Mode::PushToTalk,
            ..Gate::default()
        };
        assert!(!g.allows(1.0, false), "loud but the key is up");
        assert_eq!(g.why_quiet(false), Some("hold the key to talk"));
        assert!(g.allows(0.0, true), "silent but the key is down");
        assert!(g.why_quiet(true).is_none());
        // And it does not hold open after the key goes up, which the voice
        // gate deliberately does.
        assert!(!g.allows(0.0, false));
    }

    #[test]
    fn the_voice_gate_opens_on_speech_and_shuts_on_silence() {
        let mut g = Gate {
            sensitivity: Sensitivity(50),
            ..Gate::default()
        };
        let open = Sensitivity(50).open_at();
        assert!(!at(&mut g, open / 2.0, 0), "quiet should not open it");
        assert!(at(&mut g, open + 0.01, 10), "speech should");
        // ... and stays open past the hold, then shuts.
        assert!(at(&mut g, 0.0, 100), "it should hold through a short gap");
        assert!(
            !at(&mut g, 0.0, 10_000),
            "it should shut once the hold has run out"
        );
        assert_eq!(g.why_quiet(false), Some("below the sensitivity threshold"));
    }

    /// **The hysteresis.** A voice hovering at the threshold must not chatter.
    #[test]
    fn a_voice_at_the_threshold_does_not_chatter() {
        let mut g = Gate {
            sensitivity: Sensitivity(50),
            ..Gate::default()
        };
        let open = Sensitivity(50).open_at();
        let close = Sensitivity(50).close_at();
        assert!(close < open, "the gate must let go lower than it took hold");
        assert!(at(&mut g, open, 0), "it opens");
        // Between the two thresholds: still open, because it is already open.
        let between = (open + close) / 2.0;
        assert!(at(&mut g, between, 10), "it should stay open between them");
        assert!(at(&mut g, between, 20));
        // Below the close threshold and past the hold: shut. And now the same
        // level does NOT reopen it, which is the whole point.
        assert!(!at(&mut g, 0.0, 10_000));
        assert!(
            !at(&mut g, between, 10_010),
            "a level between the thresholds must not reopen a shut gate"
        );
        assert!(at(&mut g, open, 10_020), "but a real one must");
    }

    /// At the default sensitivity the gate is open to anything audible, which
    /// is what a person who has changed nothing should get.
    #[test]
    fn the_default_sensitivity_passes_ordinary_speech() {
        let mut g = Gate::default();
        // Ordinary speech, per `audio::level`'s own scale.
        assert!(at(&mut g, 0.02, 0));
        // And true digital silence still passes at 100, because the threshold
        // is zero — a person who wants a gate at all should turn the dial down.
        assert!(at(&mut g, 0.0, 10));
    }
}
