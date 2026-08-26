//! The voice codec against **captured 1003 frames** (§9.3).
//!
//! `captures/voice-1003-8frames.bin` is the first eight 1003 payloads from a
//! capture between two vendor clients with a 440 Hz tone fed into a virtual
//! microphone. It is one of the few files in `captures/` committed on purpose —
//! 22 080 bytes, no vendor code in it, and the only evidence that decides the
//! question below. A correct decoder must produce 440 Hz from it.
//!
//! # These are the ONSET frames, and that is the whole point
//!
//! Once the tone is loud, **both** nibble orders track the fundamental: they
//! both decode to about 440 Hz and both show a 440 Hz spectral peak, so a
//! vector taken from the middle of the capture cannot tell them apart. The
//! Python's first version of this test used frames 16–23 and its own self-check
//! rejected it. In the onset frames the wrong order lands anywhere from 26 to
//! 375 Hz.
//!
//! So the last test here decodes low-nibble-first **on purpose** and asserts
//! that it does *not* pass the frequency check. Without it, this file could
//! stop discriminating between the two orders and go on passing — which is the
//! failure mode a test about a byte order has.

use std::path::{Path, PathBuf};

use kdx_net::adpcm::{decode_frame, encode_frame, FRAME_BYTES, FRAME_SAMPLES, INDEX_TABLE, RATE,
                     STEP_TABLE};

fn capture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/voice-1003-8frames.bin")
}

fn frames() -> Vec<Vec<u8>> {
    let data = std::fs::read(capture()).expect(
        "captures/voice-1003-8frames.bin is committed deliberately — see this file's head",
    );
    data.chunks(FRAME_BYTES).map(|c| c.to_vec()).collect()
}

/// Zero crossings per second. §9.3 measured the capture this way, and it needs
/// no spectrum: a 440 Hz sine crosses zero 880 times a second.
fn crossing_hz(pcm: &[i16]) -> f64 {
    let n = pcm.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
    n as f64 / 2.0 / (pcm.len() as f64 / RATE as f64)
}

fn rms(pcm: &[i16]) -> f64 {
    let sum: f64 = pcm.iter().map(|&s| (s as f64) * (s as f64)).sum();
    (sum / pcm.len() as f64).sqrt()
}

/// The same decoder with the nibbles the other way round. **Deliberately
/// wrong**, and kept so the test above it can prove it is wrong.
fn decode_low_first(data: &[u8]) -> Vec<i16> {
    let mut out = Vec::with_capacity(data.len() * 2);
    let (mut pred, mut idx) = (0i32, 0i32);
    for &byte in data {
        for code in [(byte & 0x0F) as i32, (byte >> 4) as i32] {
            let step = STEP_TABLE[idx as usize];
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
            pred = (if code & 8 != 0 { pred - diff } else { pred + diff })
                .clamp(i16::MIN as i32, i16::MAX as i32);
            idx = (idx + INDEX_TABLE[code as usize]).clamp(0, 88);
            out.push(pred as i16);
        }
    }
    out
}

// =============================================================================

#[test]
fn the_capture_is_eight_whole_frames() {
    let f = frames();
    assert_eq!(f.len(), 8);
    for (i, fr) in f.iter().enumerate() {
        assert_eq!(fr.len(), FRAME_BYTES, "frame {i}");
    }
}

/// Every captured frame decodes to the tone that was played into the
/// microphone.
#[test]
fn every_captured_frame_decodes_to_440_hz() {
    for (i, fr) in frames().iter().enumerate() {
        let pcm = decode_frame(fr);
        assert_eq!(pcm.len(), FRAME_SAMPLES, "frame {i}");
        let hz = crossing_hz(&pcm);
        assert!(
            (400.0..=480.0).contains(&hz),
            "frame {i} decodes to {hz:.0} Hz, expected ~440"
        );
        // Real signal, not silence and not clipping noise.
        let r = rms(&pcm);
        assert!(r > 1000.0, "frame {i} rms {r:.0} — looks like silence");
    }
}

/// **The order test.** Low-nibble-first must fail the frequency check on the
/// onset frame, or this file proves nothing about which order is right.
#[test]
fn the_wrong_nibble_order_does_not_pass() {
    let first = &frames()[0];
    let wrong = crossing_hz(&decode_low_first(first));
    assert!(
        !(400.0..=480.0).contains(&wrong),
        "low-nibble-first also gives {wrong:.0} Hz — this test can no longer \
         tell the two orders apart, which is the only thing it is for"
    );
    // And the right one does pass, on the same bytes.
    assert!((400.0..=480.0).contains(&crossing_hz(&decode_frame(first))));
}

/// Re-encoding a captured frame's audio reproduces it exactly and keeps the
/// frame size, as IMA requires.
#[test]
fn a_captured_frame_re_encodes_to_itself() {
    let pcm = decode_frame(&frames()[4]);
    let again = encode_frame(&pcm);
    assert_eq!(again.len(), FRAME_BYTES);
    assert_eq!(decode_frame(&again), pcm);
}

/// The statistical signature §9.3 identified: the first four bytes of a frame
/// are the predictor climbing from zero at maximum steps, which is what settled
/// that there is **no header** and that the state resets every frame.
#[test]
fn the_first_bytes_are_maximum_steps_not_a_header() {
    let f = frames();
    let mut extreme = 0usize;
    let mut total = 0usize;
    for fr in &f {
        for &b in &fr[..4] {
            for nib in [b >> 4, b & 0x0F] {
                total += 1;
                // 7 and f are the two maximum-magnitude codes, positive and
                // negative.
                if nib == 0x7 || nib == 0xF {
                    extreme += 1;
                }
            }
        }
    }
    let share = extreme as f64 / total as f64;
    assert!(
        share > 0.80,
        "only {:.0}% of the leading nibbles are maximum steps — §9.3 measured \
         95% across 54 frames, and a frame that began with a header would not \
         look like this at all",
        share * 100.0
    );
}
