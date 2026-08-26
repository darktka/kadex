//! The KDX voice codec — 4-bit IMA/DVI ADPCM (§9.3).
//!
//! A port of `impl/kdx/adpcm.py`. **This is a public algorithm implemented from
//! its description**, not from any vendor binary: the step and index tables
//! below are IMA's own, unchanged, and the two decisions that make it *KDX's*
//! use of IMA are the two facts §9.3 confirms from captured audio.
//!
//! 1002 Set Voice Format announces the codec as the FourCC `"ADPC"` at 11025 Hz
//! with a 500 ms latency, and 1003 Voice Data carries [`FRAME_BYTES`]-byte
//! frames: [`FRAME_SAMPLES`] samples, one per latency period, **with no
//! header**.
//!
//! # The two decisions, and how each was settled
//!
//! **The coder state resets at every frame**, so frames are independently
//! decodable — the sensible design for a real-time stream that tolerates loss.
//! An earlier reading took the first four bytes for a header; the giveaway was
//! statistical rather than structural. Across 54 captured frames those four
//! bytes are 95% nibbles `7` and `f` — the two maximum-magnitude step codes —
//! while the rest of the frame spreads evenly over the low nibbles. That is
//! exactly what a decoder starting from a zeroed predictor and taking maximum
//! steps to catch up with the signal looks like.
//!
//! **Nibbles are packed high half first**, and this one needed a careful test.
//! On loud frames *both* orders decode to about 440 Hz — the fundamental
//! survives a mis-ordered decode, and both show a 440 Hz spectral peak — so
//! neither a spectrum nor a mid-capture frame decides it. The **onset** frames
//! do: high-first gives 439–456 Hz there while low-first lands between 26 and
//! 375 Hz. `tests/adpcm.rs` runs on the onset frames precisely so that the
//! wrong order fails, and asserts that low-first does *not* pass, so it cannot
//! silently stop discriminating.

/// IMA's step table, 89 entries. Not KDX's — the standard one.
pub const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

/// IMA's index adjustment table, one entry per 4-bit code.
pub const INDEX_TABLE: [i32; 16] = [-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8];

/// The last index [`STEP_TABLE`] has.
const INDEX_MAX: i32 = 88;

/// Sample rate in Hz, from 1002 (§9.3).
pub const RATE: u16 = 11025;
/// Latency in ms, from 1002.
pub const LATENCY_MS: u16 = 500;
/// The observed 1003 payload size.
///
/// 2760 bytes is 5520 samples, which at 11025 Hz is 500.7 ms — the latency 1002
/// announces. (5520 is 11025/2 rounded up to a multiple of 16.)
pub const FRAME_BYTES: usize = 2760;
/// Samples in one frame: two per byte.
pub const FRAME_SAMPLES: usize = FRAME_BYTES * 2;

/// One 1003 payload → signed 16-bit samples.
///
/// Any length is accepted, not just [`FRAME_BYTES`]: this decodes what arrived,
/// and a peer that sends a short frame gets a short frame back rather than a
/// refusal. The caller decides whether the length was reasonable — §9.3's 2760
/// is what the vendor sends, not a rule the format carries.
pub fn decode_frame(data: &[u8]) -> Vec<i16> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let mut pred: i32 = 0;
    let mut idx: i32 = 0;
    for &byte in data {
        // High nibble first. See this module's head for how that was settled.
        for code in [(byte >> 4) as i32, (byte & 0x0F) as i32] {
            let step = STEP_TABLE[idx as usize];
            // The IMA reconstruction: step/8, plus step/4, step/2 and step for
            // the three magnitude bits. Written as the Python writes it rather
            // than as `step * (2*mag + 1) / 8`, because the shifts round
            // towards zero at every stage and the closed form does not.
            let mut diff = step >> 3;
            if code & 1 != 0 {
                diff += step >> 2;
            }
            if code & 2 != 0 {
                diff += step >> 1;
            }
            if code & 4 != 0 {
                diff += step;
            }
            pred = if code & 8 != 0 { pred - diff } else { pred + diff };
            pred = pred.clamp(i16::MIN as i32, i16::MAX as i32);
            idx = (idx + INDEX_TABLE[code as usize]).clamp(0, INDEX_MAX);
            out.push(pred as i16);
        }
    }
    out
}

/// Signed 16-bit samples → one 1003 payload, state starting at zero.
///
/// An odd sample count leaves the final low nibble zero, which is what the
/// Python does; a frame is an even number of samples in every capture and this
/// is the behaviour for a caller who hands over something else.
pub fn encode_frame(samples: &[i16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(samples.len().div_ceil(2));
    let mut pred: i32 = 0;
    let mut idx: i32 = 0;
    let mut high: Option<u8> = None;
    for &sample in samples {
        let step = STEP_TABLE[idx as usize];
        let mut delta = sample as i32 - pred;
        let mut code = 0u8;
        if delta < 0 {
            code = 8;
            delta = -delta;
        }
        // The encoder mirrors the decoder's staircase exactly, subtracting each
        // magnitude as it takes it, so that `diff` here is the same `diff` the
        // decoder will compute. Anything else drifts.
        let mut diff = step >> 3;
        if delta >= step {
            code |= 4;
            delta -= step;
            diff += step;
        }
        if delta >= (step >> 1) {
            code |= 2;
            delta -= step >> 1;
            diff += step >> 1;
        }
        if delta >= (step >> 2) {
            code |= 1;
            diff += step >> 2;
        }
        pred = if code & 8 != 0 { pred - diff } else { pred + diff };
        pred = pred.clamp(i16::MIN as i32, i16::MAX as i32);
        idx = (idx + INDEX_TABLE[code as usize]).clamp(0, INDEX_MAX);
        match high.take() {
            None => high = Some(code),
            Some(hi) => out.push((hi << 4) | code),
        }
    }
    if let Some(hi) = high {
        out.push(hi << 4);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tone, as a frame's worth of samples.
    fn tone(hz: f64, n: usize, amplitude: f64) -> Vec<i16> {
        (0..n)
            .map(|i| {
                let t = i as f64 / RATE as f64;
                (amplitude * (2.0 * std::f64::consts::PI * hz * t).sin()) as i16
            })
            .collect()
    }

    /// Zero crossings per second — the measure §9.3 used on the capture, and
    /// the one that needs no spectrum.
    fn crossing_hz(pcm: &[i16]) -> f64 {
        let n = pcm.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
        n as f64 / 2.0 / (pcm.len() as f64 / RATE as f64)
    }

    #[test]
    fn a_frame_is_two_samples_per_byte_in_both_directions() {
        let pcm = tone(440.0, FRAME_SAMPLES, 8000.0);
        let coded = encode_frame(&pcm);
        assert_eq!(coded.len(), FRAME_BYTES);
        assert_eq!(decode_frame(&coded).len(), FRAME_SAMPLES);
    }

    /// Re-encoding decoded audio reproduces it exactly, as IMA requires: the
    /// decoder's output is by construction reachable by the encoder, because
    /// both walk the same staircase.
    #[test]
    fn a_decode_re_encodes_to_itself() {
        let coded = encode_frame(&tone(440.0, FRAME_SAMPLES, 9000.0));
        let pcm = decode_frame(&coded);
        let again = encode_frame(&pcm);
        assert_eq!(again.len(), FRAME_BYTES);
        assert_eq!(decode_frame(&again), pcm, "the round trip is not a fixpoint");
    }

    /// A tone in comes out as the same tone, within ordinary 4-bit loss.
    #[test]
    fn a_tone_survives_the_round_trip() {
        let pcm = tone(440.0, FRAME_SAMPLES, 9000.0);
        let back = decode_frame(&encode_frame(&pcm));
        let hz = crossing_hz(&back);
        assert!((430.0..=450.0).contains(&hz), "440 Hz came back as {hz:.0} Hz");
        // Past the onset — the first samples are the predictor climbing from
        // zero, which is the signature §9.3 identified in the capture.
        let err = pcm[200..]
            .iter()
            .zip(&back[200..])
            .map(|(a, b)| (*a as i32 - *b as i32).abs())
            .max()
            .unwrap();
        assert!(err < 700, "peak error {err} after the onset");
    }

    /// Silence codes to silence, and the predictor does not wander.
    #[test]
    fn silence_stays_silent() {
        let back = decode_frame(&encode_frame(&vec![0i16; 512]));
        assert!(
            back.iter().all(|s| s.abs() < 8),
            "silence decoded to {:?}",
            &back[..8]
        );
    }

    /// The clamps hold at both rails rather than wrapping.
    #[test]
    fn full_scale_does_not_wrap() {
        let mut pcm = vec![i16::MAX; 64];
        pcm.extend(std::iter::repeat(i16::MIN).take(64));
        let back = decode_frame(&encode_frame(&pcm));
        assert_eq!(back.len(), 128);
        // The staircase cannot reach full scale in 64 steps from zero, but it
        // must climb monotonically towards it and never flip sign on overflow.
        assert!(back[63] > 20_000, "climbed only to {}", back[63]);
        assert!(back[127] < -20_000, "fell only to {}", back[127]);
    }

    /// An odd sample count does not lose the last one, and does not panic.
    #[test]
    fn an_odd_sample_count_pads_the_low_nibble() {
        let coded = encode_frame(&[1000, -1000, 500]);
        assert_eq!(coded.len(), 2);
        assert_eq!(coded[1] & 0x0F, 0, "the pad nibble should be zero");
        assert_eq!(decode_frame(&coded).len(), 4);
    }

    #[test]
    fn nothing_in_nothing_out() {
        assert!(encode_frame(&[]).is_empty());
        assert!(decode_frame(&[]).is_empty());
    }
}
