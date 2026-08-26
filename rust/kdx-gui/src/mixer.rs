//! Adding several people's voices together (§9).
//!
//! A one-to-one call decodes a frame and hands it to the speaker. A
//! **conference** cannot: §9 is explicit that KDX has no server-side mixing —
//! *"in order for everyone in the conversation to hear everyone else, they must
//! connect to everyone else"* — so every client in a mesh receives one
//! independent stream per peer and has to sum them itself. This is that sum.
//!
//! # Why it needs lanes rather than a single queue
//!
//! The streams are **not aligned and never will be**. Each peer sends a frame
//! every latency period by its own clock, over its own TCP connection, and 1003
//! carries no timestamp and no sequence number (§9.3) — a frame is 2760 bytes of
//! ADPCM and nothing else. So there is no way to know which of Bob's frames goes
//! with which of Carol's, and no point pretending: each peer gets a lane, the
//! mixer takes the same number of samples from every lane at once, and a lane
//! with nothing in it contributes silence.
//!
//! That is what a real conference sounds like, and it is what the vendor's
//! client must do too: somebody who has said nothing for a second is silent,
//! not absent.
//!
//! # Clipping, and why the sum is not divided
//!
//! Two people talking at once are louder than one. Dividing by the number of
//! lanes — the obvious "safe" mix — makes everybody quieter every time somebody
//! joins, so a four-way call is a quarter the volume of a two-way one and the
//! person who joined last has made everyone else inaudible. So the lanes are
//! summed and the sum is **clamped**, which is what clipping is: loud, and
//! occasionally distorted, rather than quiet and correct.
//!
//! At 4-bit ADPCM over a 2004 microphone the headroom is generous — speech sits
//! well below full scale — and [`Mixer::clipped`] counts the samples that hit a
//! rail so a window can say so rather than leaving somebody to wonder why a
//! busy room sounds harsh.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// How many samples one lane may hold before its oldest are dropped.
///
/// Two frames' worth. **The oldest goes**, which is
/// [`crate::audio::MAX_QUEUED`]'s rule and the same argument: audio that arrives
/// a second late is not audio, it is an echo of a sentence that has finished.
/// A peer whose network hiccups is briefly cut rather than permanently behind.
pub const LANE_CAP: usize = kdx_net::adpcm::FRAME_SAMPLES * 2;

/// One lane per peer, summed on the way out.
#[derive(Default)]
pub struct Mixer {
    lanes: Mutex<HashMap<u32, VecDeque<i16>>>,
    clipped: AtomicU64,
    mixed: AtomicU64,
}

impl Mixer {
    pub fn new() -> Mixer {
        Mixer::default()
    }

    /// Put one peer's decoded frame into its lane.
    ///
    /// The lane is created on first use, so a peer that joins mid-conference
    /// needs no announcement here — the call machinery has already told the
    /// window about it, and this only has to add sound.
    pub fn push(&self, peer: u32, pcm: &[i16]) {
        let Ok(mut lanes) = self.lanes.lock() else {
            return;
        };
        let lane = lanes.entry(peer).or_default();
        lane.extend(pcm.iter().copied());
        while lane.len() > LANE_CAP {
            lane.pop_front();
        }
    }

    /// A peer has gone. Its lane goes with it, so silence from somebody who
    /// left is not mixed in for ever.
    pub fn drop_lane(&self, peer: u32) {
        if let Ok(mut lanes) = self.lanes.lock() {
            lanes.remove(&peer);
        }
    }

    pub fn lanes(&self) -> usize {
        self.lanes.lock().map(|l| l.len()).unwrap_or(0)
    }

    /// Samples that hit a rail, and samples mixed, since this mixer was made.
    pub fn clipping(&self) -> (u64, u64) {
        (
            self.clipped.load(Ordering::Relaxed),
            self.mixed.load(Ordering::Relaxed),
        )
    }

    /// Take `n` samples: every lane summed, clamped, and **always `n` long**.
    ///
    /// A short block would be a gap in the output, and a gap in the output is a
    /// click. An empty mixer produces silence, which is what a conference in
    /// which nobody is speaking sounds like.
    pub fn take(&self, n: usize) -> Vec<i16> {
        let mut out = vec![0i32; n];
        let mut any = false;
        if let Ok(mut lanes) = self.lanes.lock() {
            for lane in lanes.values_mut() {
                if lane.is_empty() {
                    continue;
                }
                any = true;
                for slot in out.iter_mut().take(n) {
                    match lane.pop_front() {
                        Some(s) => *slot += s as i32,
                        // This lane ran out part-way through the block. The
                        // rest of it contributes silence rather than the
                        // mixer waiting: a conference does not stop because
                        // one person's packet is late.
                        None => break,
                    }
                }
            }
        }
        if !any {
            return vec![0i16; n];
        }
        let mut clipped = 0u64;
        let mixed: Vec<i16> = out
            .into_iter()
            .map(|s| {
                if s > i16::MAX as i32 || s < i16::MIN as i32 {
                    clipped += 1;
                }
                s.clamp(i16::MIN as i32, i16::MAX as i32) as i16
            })
            .collect();
        self.clipped.fetch_add(clipped, Ordering::Relaxed);
        self.mixed.fetch_add(n as u64, Ordering::Relaxed);
        mixed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_mixer_is_silence_of_the_right_length() {
        let m = Mixer::new();
        assert_eq!(m.take(64), vec![0i16; 64]);
        assert_eq!(m.lanes(), 0);
        // And a lane with nothing left in it is still silence, not a short
        // block: a short block is a click.
        m.push(1, &[100, 200]);
        assert_eq!(m.take(4), vec![100, 200, 0, 0]);
        assert_eq!(m.take(4).len(), 4);
    }

    #[test]
    fn two_voices_are_added_and_not_averaged() {
        let m = Mixer::new();
        m.push(1, &[1000, 1000, 1000]);
        m.push(2, &[1000, 1000, 1000]);
        assert_eq!(m.lanes(), 2);
        // 2000, not 1000: a second person joining must not halve the first.
        assert_eq!(m.take(3), vec![2000, 2000, 2000]);
    }

    /// Lanes of different lengths mix without either one being held up.
    #[test]
    fn a_short_lane_contributes_silence_for_the_rest_of_the_block() {
        let m = Mixer::new();
        m.push(1, &[500, 500, 500, 500]);
        m.push(2, &[100, 100]); // this one is behind
        assert_eq!(m.take(4), vec![600, 600, 500, 500]);
    }

    #[test]
    fn the_sum_clips_rather_than_wrapping() {
        let m = Mixer::new();
        for peer in 1..=3 {
            m.push(peer, &[20_000, -20_000]);
        }
        let out = m.take(2);
        // 60000 does not fit an i16, and the answer is the rail rather than
        // 60000 - 65536 = -5536, which is what a wrap would give and would
        // sound like a bang.
        assert_eq!(out, vec![i16::MAX, i16::MIN]);
        let (clipped, mixed) = m.clipping();
        assert_eq!((clipped, mixed), (2, 2));
    }

    #[test]
    fn a_lane_that_falls_behind_loses_its_oldest_samples() {
        let m = Mixer::new();
        // Three frames into a two-frame lane.
        let frame = vec![7i16; kdx_net::adpcm::FRAME_SAMPLES];
        m.push(1, &frame);
        m.push(1, &frame);
        m.push(1, &frame);
        // What is left is the cap, and it is the NEWEST — which is why the
        // whole lane still reads 7 here and why the test below uses different
        // values to prove which end went.
        let got = m.take(LANE_CAP + 10);
        assert_eq!(got.len(), LANE_CAP + 10);
        assert!(got[..LANE_CAP].iter().all(|&s| s == 7));
        assert!(got[LANE_CAP..].iter().all(|&s| s == 0));

        let m = Mixer::new();
        m.push(1, &vec![1i16; LANE_CAP]);
        m.push(1, &[2, 2, 2]);
        let got = m.take(4);
        // The first three 1s were dropped to make room, so the block still
        // starts with 1s — and the 2s are at the END, where the newest are.
        assert_eq!(got, vec![1, 1, 1, 1]);
        let rest = m.take(LANE_CAP);
        assert_eq!(&rest[LANE_CAP - 7..LANE_CAP - 4], &[2, 2, 2]);
    }

    #[test]
    fn a_peer_that_leaves_stops_being_mixed() {
        let m = Mixer::new();
        m.push(1, &[100, 100]);
        m.push(2, &[100, 100]);
        m.drop_lane(2);
        assert_eq!(m.lanes(), 1);
        assert_eq!(m.take(2), vec![100, 100]);
        // Dropping one that was never there is not an error.
        m.drop_lane(99);
        assert_eq!(m.lanes(), 1);
    }
}
