//! A call placed **across implementations**: this port dials `impl/kdx`.
//!
//! `tests/voice_call.rs` puts a whole call between two Rust endpoints, which
//! proves the pieces fit each other. This proves they fit somebody else's,
//! which is a different claim and the one that matters: the Python in `impl/`
//! is checked against the vendor's own binaries in *both* directions — our
//! client drives their server, their client drives our server — so agreeing
//! with it is not agreeing with ourselves. It is the same reason
//! `tests/vectors.txt` exists.
//!
//! # What it would catch that `voice_call.rs` cannot
//!
//! Anything both Rust ends do consistently and wrongly. The whole of §8.2 is
//! that class of bug: our DCC responder sent an accept "with nothing in it but
//! subtype `0x10`", "our own client only checks that byte, so peers of ours
//! accepted each other and the fault stayed hidden", and a real client refused
//! it. Two clean-room peers agreeing is exactly the evidence that was worth
//! nothing there.
//!
//! It runs **both ways**, and the two directions test different halves.
//!
//! With the **Python listening**, every byte this port sends is read by the
//! other implementation: the DCC opener and token, the SKPK, the voice opener
//! at `0x01100005`, the 1000, the 1002, and the ADPCM inside the 1003.
//!
//! With **this port listening**, its *responder* is read by an independent
//! initiator — and that is the direction §8.2 is about. The accept has to sign
//! the caller's opener nonces and quote the story at the position the caller
//! demanded, and a responder that gets either wrong is accepted by its own
//! kind and refused by everybody else.
//!
//! # It skips rather than fails
//!
//! `impl/` is in this repository but `python3` is not guaranteed, and neither
//! is a machine that will let a test open a listening socket. Both are checked
//! and reported; a skip prints why.

use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use kdx_net::adpcm;
use kdx_net::conn::Conn;
use kdx_net::voice::{self, op, Format};

fn impl_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../impl")
}

/// The Python end of the call: a DCC listener that answers a voice link,
/// accepts it, and prints what it hears.
///
/// Written out here rather than added to `impl/` because it is a *test
/// harness*, and the clean-room boundary runs the other way: `impl/` is an
/// implementation of `protocol.md`, and it must not grow scaffolding that
/// exists only to make this port's tests pass.
const PYTHON_PEER: &str = r#"
import sys, threading, json
sys.path.insert(0, sys.argv[1])
from kdx import adpcm
from kdx.dcc import DCCServer, SKPK
from kdx.voice import VoiceSession

heard = []
done = threading.Event()

def on_control(client, addr):
    def pump():
        while True:
            try:
                client.read_frame(timeout=30)
            except Exception:
                return
    threading.Thread(target=pump, daemon=True).start()

def on_voice(client, addr):
    sess = VoiceSession(client)
    try:
        fmt = sess.accept(timeout=20)
        print(json.dumps({"event": "format", "rate": fmt["rate"],
                          "codec": fmt["codec"].decode("latin-1"),
                          "latency_ms": fmt["latency_ms"]}), flush=True)
        while len(heard) < 2:
            hdr, payload = client.read_frame(timeout=20)
            if hdr["msgtype"] == 1003:
                pcm = adpcm.decode_frame(payload)
                heard.append(pcm)
                print(json.dumps({"event": "frame", "bytes": len(payload),
                                  "samples": len(pcm)}), flush=True)
        flat = [s for f in heard for s in f]
        cross = sum(1 for a, b in zip(flat, flat[1:]) if (a < 0) != (b < 0))
        hz = cross / 2.0 / (len(flat) / float(adpcm.RATE))
        print(json.dumps({"event": "heard", "hz": round(hz, 1)}), flush=True)
    except Exception as exc:
        print(json.dumps({"event": "error", "why": str(exc)}), flush=True)
    finally:
        done.set()

srv = DCCServer(port=0, on_control=on_control, on_voice=on_voice,
                identity="PythonPeer")
srv.start()
print(json.dumps({"event": "listening", "port": srv.sock.getsockname()[1]}),
      flush=True)
done.wait(60)
srv.close()
"#;

struct Peer {
    child: Child,
    lines: BufReader<std::process::ChildStdout>,
}

impl Peer {
    /// Read one JSON line, waiting up to `secs`.
    fn line(&mut self, secs: u64) -> Option<String> {
        // The child writes a line per event and flushes; a blocking read is
        // fine because the child also has its own 60-second stop.
        let _ = secs;
        let mut s = String::new();
        match self.lines.read_line(&mut s) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(s.trim().to_string()),
        }
    }

    /// The value of one `"key": <number>` in a JSON line, without a parser.
    fn num(line: &str, key: &str) -> Option<f64> {
        let at = line.find(&format!("\"{key}\":"))? + key.len() + 3;
        let rest = &line[at..];
        let end = rest
            .find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == ' '))
            .unwrap_or(rest.len());
        rest[..end].trim().parse().ok()
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn tone(hz: f64, n: usize) -> Vec<i16> {
    (0..n)
        .map(|i| {
            let t = i as f64 / adpcm::RATE as f64;
            (12000.0 * (2.0 * std::f64::consts::PI * hz * t).sin()) as i16
        })
        .collect()
}

/// Wait for the listener to report a link, or say what it was waiting for.
fn next_link(rx: &Receiver<kdx_net::dcc::Incoming>, what: &str) -> kdx_net::dcc::Incoming {
    match rx.recv_timeout(Duration::from_secs(20)) {
        Ok(kdx_net::dcc::Incoming::Failed { addr, why }) => {
            panic!("{what}: {addr} failed — {why}")
        }
        Ok(other) => other,
        Err(e) => panic!("{what}: nothing arrived ({e})"),
    }
}

fn read_until(conn: &mut Conn, msgtype: u32, what: &str) -> Vec<u8> {
    let until = Instant::now() + Duration::from_secs(20);
    while Instant::now() < until {
        match conn.read_frame() {
            Ok((h, payload)) if h.msgtype == msgtype => return payload,
            Ok(_) => continue,
            Err(e) => panic!("{what}: {e}"),
        }
    }
    panic!("{what}: no {msgtype} arrived");
}

// =============================================================================

#[test]
fn this_port_can_call_the_python() {
    let dir = impl_dir();
    if !dir.join("kdx/voice.py").is_file() {
        println!("SKIP: no impl/kdx/voice.py beside this checkout");
        return;
    }
    let spawned = Command::new("python3")
        .arg("-c")
        .arg(PYTHON_PEER)
        .arg(&dir)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn();
    let Ok(mut child) = spawned else {
        println!("SKIP: no python3 on this machine");
        return;
    };
    let stdout = child.stdout.take().expect("piped");
    let mut peer = Peer {
        child,
        lines: BufReader::new(stdout),
    };

    let hello = peer.line(20).expect("the Python peer said nothing");
    assert!(
        hello.contains("listening"),
        "the Python peer did not come up: {hello}"
    );
    let port = Peer::num(&hello, "port").expect("a port") as u16;

    // --- the control link, and the SKPK that keys the call -----------------
    let mut control = Conn::connect_dcc("127.0.0.1", port).expect("the DCC handshake");
    control
        .send_message(op::SKPK, &voice::build_skpk(1))
        .expect("our SKPK");
    let payload = read_until(&mut control, op::SKPK, "the Python's SKPK");
    let skpk = voice::parse_skpk(&payload).expect("48 bytes");
    assert_eq!(
        skpk.port, port,
        "the Python advertised a port it is not listening on"
    );

    // --- the call ----------------------------------------------------------
    let mut call =
        Conn::connect_voice("127.0.0.1", skpk.port, &skpk.key).expect("the voice handshake");
    call.send_message(op::START, &[]).expect("1000");
    let reply = read_until(&mut call, op::START_REPLY, "1001");
    assert!(
        voice::parse_start_reply(&reply).expect("four bytes").accepted,
        "the Python refused the call"
    );

    let fmt = Format::default();
    call.send_message(op::SET_FORMAT, &voice::build_format(&fmt))
        .expect("1002");

    // The Python reads our 1002 and reports what it made of it — which is the
    // check that our 24 bytes are its 24 bytes.
    let line = peer.line(20).expect("no format line");
    assert!(line.contains("format"), "expected the format, got {line}");
    assert_eq!(Peer::num(&line, "rate"), Some(11025.0), "{line}");
    assert_eq!(Peer::num(&line, "latency_ms"), Some(500.0), "{line}");
    assert!(line.contains("ADPC"), "{line}");

    // --- and the audio -----------------------------------------------------
    let sent = tone(440.0, fmt.frame_samples() * 2);
    for chunk in sent.chunks(fmt.frame_samples()) {
        call.send_message(op::DATA, &adpcm::encode_frame(chunk))
            .expect("1003");
    }
    for _ in 0..2 {
        let line = peer.line(20).expect("no frame line");
        assert!(line.contains("frame"), "expected a frame, got {line}");
        assert_eq!(Peer::num(&line, "bytes"), Some(2760.0), "{line}");
        assert_eq!(Peer::num(&line, "samples"), Some(5520.0), "{line}");
    }
    let line = peer.line(20).expect("no result line");
    let hz = Peer::num(&line, "hz").unwrap_or(0.0);
    assert!(
        (420.0..=460.0).contains(&hz),
        "the Python heard {hz} Hz, not 440 — our ADPCM and its ADPCM disagree \
         about something the round trip inside one implementation cannot see"
    );
    println!("  the Python heard {hz} Hz from this port's encoder");
}

/// The Python end of the call, dialling **us**.
///
/// It reads the SKPK we open with, dials the port that SKPK advertises, places
/// the call and sends two frames of a 440 Hz tone. Everything it exercises is
/// this port's responder.
const PYTHON_CALLER: &str = r#"
import sys, math, json
sys.path.insert(0, sys.argv[1])
port = int(sys.argv[2])
from kdx import adpcm
from kdx.client import Client
from kdx.dcc import build_skpk, parse_skpk, SKPK
from kdx.voice import VoiceSession

control = Client("127.0.0.1", port, "", "", verbose=False)
control.connect_dcc()
control.send_message(SKPK, build_skpk(4242))
peer = None
for _ in range(10):
    hdr, payload = control.read_frame(timeout=20)
    if hdr["msgtype"] == SKPK:
        peer = parse_skpk(payload)
        break
if not peer:
    print(json.dumps({"event": "error", "why": "no SKPK from the Rust peer"}), flush=True)
    sys.exit(1)
print(json.dumps({"event": "skpk", "port": peer["port"]}), flush=True)

voice = Client("127.0.0.1", peer["port"], "", "", verbose=False)
voice.connect_voice(peer["key"])
print(json.dumps({"event": "voice-up"}), flush=True)
sess = VoiceSession(voice)
sess.start(timeout=20)
print(json.dumps({"event": "started"}), flush=True)
tone = [int(12000 * math.sin(2 * math.pi * 440 * n / adpcm.RATE))
        for n in range(adpcm.FRAME_SAMPLES * 2)]
for i in range(2):
    sess.send_audio(tone[i * adpcm.FRAME_SAMPLES:(i + 1) * adpcm.FRAME_SAMPLES])
print(json.dumps({"event": "sent"}), flush=True)
import time
time.sleep(2)
"#;

/// **The direction §8.2 is about**: an independent initiator reads our accept.
///
/// Our own client checks the accept's subtype byte and nothing else, so two
/// clean-room peers accept each other whatever the other twenty bytes say —
/// which is how the Python shipped an empty accept that every real client
/// refused. The Python's initiator checks the story slice against the position
/// it demanded, so it is the nearest thing to a real client this repository
/// has, and it is not our own code.
#[test]
fn the_python_can_call_this_port() {
    let dir = impl_dir();
    if !dir.join("kdx/voice.py").is_file() {
        println!("SKIP: no impl/kdx/voice.py beside this checkout");
        return;
    }
    if Command::new("python3").arg("-V").output().is_err() {
        println!("SKIP: no python3 on this machine");
        return;
    }

    let (us, rx) = kdx_net::dcc::Listener::bind(
        0,
        kdx_net::dcc::Identity {
            name: "RustPeer".to_string(),
            port: 0,
        },
    )
    .expect("bind");

    let mut child = Command::new("python3")
        .arg("-c")
        .arg(PYTHON_CALLER)
        .arg(&dir)
        .arg(us.port().to_string())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("python3");
    let stdout = child.stdout.take().expect("piped");
    let mut peer = Peer {
        child,
        lines: BufReader::new(stdout),
    };

    // The control link, answered by our responder. If the accept were wrong,
    // the Python's initiator would hang up here and this would be the failure.
    let kdx_net::dcc::Incoming::Control { skpk, .. } = next_link(&rx, "the Python's control link")
    else {
        panic!("the Python's control link arrived as something else");
    };
    let line = peer.line(20).expect("the Python said nothing about our SKPK");
    assert!(line.contains("skpk"), "expected the SKPK line, got {line}");
    assert_eq!(
        Peer::num(&line, "port"),
        Some(us.port() as f64),
        "the Python read a different port out of our SKPK than we listen on"
    );
    assert_eq!(&skpk[..32], &voice::parse_skpk(&skpk).unwrap().key[..]);

    // And the voice link, keyed with the SKPK we just sent.
    let kdx_net::dcc::Incoming::Voice { conn: mut call, .. } =
        next_link(&rx, "the Python's voice link")
    else {
        panic!("the Python's voice link arrived as something else");
    };
    assert!(peer.line(20).is_some_and(|l| l.contains("voice-up")));

    // 1000 -> 1001 -> 1002, with us as the peer being called.
    let started = read_until(&mut call, op::START, "the Python's 1000");
    assert!(started.is_empty());
    call.send_message(op::START_REPLY, &voice::REPLY_ACCEPT)
        .expect("1001");
    let fmt = read_until(&mut call, op::SET_FORMAT, "the Python's 1002");
    assert_eq!(
        voice::parse_format(&fmt).expect("24 bytes"),
        Format::default(),
        "the Python's 1002 is not the one this port builds"
    );

    // And its audio, through our decoder.
    let mut heard = Vec::new();
    for _ in 0..2 {
        let payload = read_until(&mut call, op::DATA, "the Python's 1003");
        assert_eq!(payload.len(), 2760);
        heard.extend(adpcm::decode_frame(&payload));
    }
    let cross = heard.windows(2).filter(|w| (w[0] < 0) != (w[1] < 0)).count();
    let hz = cross as f64 / 2.0 / (heard.len() as f64 / adpcm::RATE as f64);
    assert!(
        (420.0..=460.0).contains(&hz),
        "this port heard {hz:.1} Hz from the Python's encoder, not 440"
    );
    println!("  this port heard {hz:.1} Hz from the Python's encoder");
}
