//! Does this machine's audio actually work? A port of `impl/audio_check.py`.
//!
//! ```text
//! cargo run -p kdx-gui --example audio_check           # silent
//! cargo run -p kdx-gui --example audio_check -- --tone    # ... and plays 440 Hz
//! cargo run -p kdx-gui --example audio_check -- --sounds  # ... the five effects
//! ```
//!
//! **The default makes no sound.** A device can be checked without anybody
//! having to listen to it, and that is the whole point of
//! [`kdx_gui::audio::Sink::pending`]: push a backlog of *silence*, watch it
//! drain, and the rate it drains at is the rate the device is really running
//! at. A queue that opens, accepts audio and never plays it is the failure that
//! looks exactly like success, and the number below is what tells them apart.
//!
//! The Python's own run of this on an arm64 Mac (macOS 15) measured the output
//! queue draining at 10988 frames a second against the 11025 it is configured
//! for, capture arriving at the same rate carrying real signal, and a
//! mic-to-ADPCM-to-speaker round trip correlating 0.998 with what went in. See
//! `analysis/audio-macos.txt`.
//!
//! It is an example and not a test because it needs hardware, it takes seconds,
//! and — for the capture half — it asks the operating system for a microphone,
//! which on macOS means a permission dialog. None of those belong in
//! `cargo test`.

use std::time::{Duration, Instant};

use kdx_gui::audio::{self, level, RATE};
use kdx_net::adpcm;

fn tone(hz: f64, n: usize, amplitude: f64) -> Vec<i16> {
    (0..n)
        .map(|i| {
            let t = i as f64 / RATE as f64;
            (amplitude * (2.0 * std::f64::consts::PI * hz * t).sin()) as i16
        })
        .collect()
}

fn main() {
    let audible = std::env::args().any(|a| a == "--tone");
    // `--sounds` plays the five UI effects, in order, and is the only way to
    // judge them: `kdx_gui::sounds`'s own tests can say a note is 990 Hz and
    // fades at both ends, and cannot say whether the pair reads as *arrived*
    // and *left*. That is what ears are for, and this is where they are asked.
    if std::env::args().any(|a| a == "--sounds") {
        use kdx_gui::sounds::{self, Effect};
        for e in [
            Effect::Join,
            Effect::Leave,
            Effect::Message,
            Effect::Error,
            Effect::Transfer,
        ] {
            let s = sounds::samples(e);
            println!(
                "  {:8}  {:>5} samples, {:>4.0} ms",
                e.name(),
                s.len(),
                s.len() as f32 * 1000.0 / sounds::RATE as f32
            );
            // Through the same `play` the client calls, so what is heard here
            // is what is heard there — including the thread and the wait.
            sounds::play(e, true);
            // Long enough for each to finish before the next starts; they are
            // meant to be told apart, not mixed.
            std::thread::sleep(Duration::from_millis(700));
        }
        return;
    }
    println!("backends this build would try: {:?}", audio::backends());
    for (what, list) in [
        ("microphones", audio::input_devices()),
        ("speakers", audio::output_devices()),
    ] {
        if list.is_empty() {
            println!("{what}: cannot be listed on this platform — the system default is used");
        } else {
            println!("{what}:");
            for d in list {
                println!("  {}  [{}]", d.name, d.uid);
            }
        }
    }

    // --- playback ----------------------------------------------------------
    match audio::open_sink(std::env::var("KDX_SPEAKER").ok().as_deref()) {
        Err(why) => println!("no playback device: {why}"),
        Ok(sink) => {
            println!("playback: {}", sink.name());
            // Two seconds of it, so there is a backlog to watch drain.
            let block = if audible {
                println!("  playing 440 Hz for about two seconds");
                tone(440.0, RATE as usize * 2, 6000.0)
            } else {
                vec![0i16; RATE as usize * 2]
            };
            sink.write(&block);
            match sink.pending() {
                None => println!("  this backend cannot say what is queued"),
                Some(start) => {
                    println!("  queued {start} samples");
                    let began = Instant::now();
                    let mut last = start;
                    // Wait for about a second of it to go.
                    while began.elapsed() < Duration::from_millis(1200) {
                        std::thread::sleep(Duration::from_millis(50));
                        last = sink.pending().unwrap_or(last);
                    }
                    let gone = start.saturating_sub(last);
                    let secs = began.elapsed().as_secs_f64();
                    let rate = gone as f64 / secs;
                    println!(
                        "  drained {gone} samples in {secs:.2}s = {rate:.0} Hz \
                         (configured for {RATE})"
                    );
                    // Within 10% is the device draining in real time. A rate
                    // ABOVE the configured one is not a fault: a pipe backend's
                    // `pending` is its own in-memory queue, and that hands off
                    // to the OS pipe buffer faster than the card plays, so the
                    // queue empties quickly while the sound plays on. Only a
                    // *slow* or *zero* drain means audio is actually stuck.
                    let ok = (rate - RATE as f64).abs() < RATE as f64 * 0.10;
                    println!(
                        "  {}",
                        if ok {
                            "the device is running at the rate it was told"
                        } else if gone == 0 {
                            "NOTHING DRAINED — the queue is not playing"
                        } else if rate > RATE as f64 {
                            "queue emptied into the OS buffer faster than real \
                             time (a pipe backend) — fine as long as you heard it"
                        } else {
                            "draining SLOWER than the device rate — audio may be stuck"
                        }
                    );
                }
            }
        }
    }

    // --- capture -----------------------------------------------------------
    match audio::open_source(std::env::var("KDX_MIC").ok().as_deref()) {
        Err(why) => println!("no capture device: {why}"),
        Ok(src) => {
            println!("capture: {}", src.name());
            println!("  listening for two seconds — say something");
            let began = Instant::now();
            let mut heard: Vec<i16> = Vec::new();
            // **When the first sample arrives is measured, not assumed.** A
            // fixed two-second window once reported NOTHING ARRIVED on a host
            // whose recorder simply had not handed anything over yet — the
            // audio was coming, two seconds late, and the check called a
            // latency bug a dead microphone. So the clock starts at the first
            // sample and the lag is printed beside the rate: a recorder can be
            // delivering at exactly the right rate and still be useless for a
            // call.
            let mut first: Option<Duration> = None;
            while began.elapsed() < Duration::from_secs(6) {
                let block = src.take(4096);
                if !block.is_empty() && first.is_none() {
                    first = Some(began.elapsed());
                }
                heard.extend(block);
                if let Some(t) = first {
                    if began.elapsed() - t >= Duration::from_secs(2) {
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            match first {
                None => println!("  nothing at all in six seconds"),
                Some(t) => {
                    let ms = t.as_secs_f64() * 1000.0;
                    println!("  first sample after {ms:.0} ms");
                    // A frame is 500 ms (§9.3). A recorder that takes longer
                    // than that to hand over its first block is adding a whole
                    // frame of delay before the protocol's own has begun.
                    if t > Duration::from_millis(500) {
                        println!(
                            "  THAT IS TOO LATE — a §9.3 frame is 500 ms, and this \
                             recorder is buffering more than one before it says anything"
                        );
                    }
                }
            }
            let secs = first
                .map(|t| (began.elapsed() - t).as_secs_f64())
                .unwrap_or_else(|| began.elapsed().as_secs_f64());
            println!(
                "  {} samples in {secs:.2}s = {:.0} Hz",
                heard.len(),
                heard.len() as f64 / secs
            );
            let lvl = level(&heard);
            println!("  level {:.4}", lvl);
            if heard.is_empty() {
                println!("  NOTHING ARRIVED — the microphone is not delivering");
            } else if lvl < 0.0005 {
                println!("  arriving, but silent: a muted or virtual microphone");
            } else {
                println!("  real signal");
            }

            // --- and the round trip that a call actually makes --------------
            if !heard.is_empty() {
                // **The loudest window, not the first.** A device that has
                // just woken hands over its first half-second as digital
                // silence, and silence correlates with nothing — the first run
                // of this on Linux reported 0.000 and the codec was fine. What
                // is being asked here is whether audio survives the codec, so
                // it has to be given some audio.
                let at = loudest(&heard, adpcm::FRAME_SAMPLES);
                if at > 0 {
                    println!("  (measuring from {at} samples in, where the signal is)");
                }
                let frame: Vec<i16> = heard
                    .iter()
                    .copied()
                    .skip(at)
                    .take(adpcm::FRAME_SAMPLES)
                    .chain(std::iter::repeat(0).take(adpcm::FRAME_SAMPLES))
                    .take(adpcm::FRAME_SAMPLES)
                    .collect();
                let coded = adpcm::encode_frame(&frame);
                let back = adpcm::decode_frame(&coded);
                println!(
                    "  through the codec: {} samples -> {} bytes -> {} samples",
                    frame.len(),
                    coded.len(),
                    back.len()
                );
                // Correlation, which is what says the audio survived rather
                // than that something the same length came back.
                // Past the onset: the predictor climbs from zero, which §9.3
                // identified as the signature of a frame's first samples and
                // which `adpcm.rs` skips 200 samples of for the same reason.
                let corr = correlation(&frame[200..], &back[200..]);
                println!("  correlation with what went in: {corr:.3}");
                println!(
                    "  {}",
                    if corr > 0.9 {
                        "the audio survives the codec"
                    } else if level(&frame) < 0.0005 {
                        "too quiet to say — the window measured is silence"
                    } else {
                        "THE CODEC IS NOT CARRYING THIS AUDIO"
                    }
                );
            }
        }
    }
}

/// Where the loudest `window` samples start.
///
/// Coarse on purpose — it steps a sixteenth of a window at a time, because the
/// question is "where is the speech" and not "where exactly".
fn loudest(samples: &[i16], window: usize) -> usize {
    if samples.len() <= window {
        return 0;
    }
    let step = (window / 16).max(1);
    let mut best = (0usize, -1.0f32);
    let mut at = 0;
    while at + window <= samples.len() {
        let l = level(&samples[at..at + window]);
        if l > best.1 {
            best = (at, l);
        }
        at += step;
    }
    best.0
}

/// Pearson correlation, for two equal-length runs of samples.
fn correlation(a: &[i16], b: &[i16]) -> f64 {
    let n = a.len().min(b.len());
    if n == 0 {
        return 0.0;
    }
    let (a, b) = (&a[..n], &b[..n]);
    let ma = a.iter().map(|&x| x as f64).sum::<f64>() / n as f64;
    let mb = b.iter().map(|&x| x as f64).sum::<f64>() / n as f64;
    let mut num = 0.0;
    let mut da = 0.0;
    let mut db = 0.0;
    for i in 0..n {
        let (x, y) = (a[i] as f64 - ma, b[i] as f64 - mb);
        num += x * y;
        da += x * x;
        db += y * y;
    }
    if da == 0.0 || db == 0.0 {
        return 0.0;
    }
    num / (da * db).sqrt()
}
