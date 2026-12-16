//! Playback and capture on Windows, through winmm.
//!
//! A port of `impl/kdx/audio_win.py`, whose winmm design was **validated on
//! real Windows** on 2026-08-27 (Windows 11, Python 3.14.7): it plays at the
//! device rate, captures real signal in real time — first buffer at 0.22 s,
//! then a steady 11165 frames/s against the 11025 it is configured for — and a
//! mic → ADPCM → speaker round trip correlates 0.977 with what went in. See
//! `docs/WINDOWS-AUDIO-TEST.md` and `captures/rust-windows-audio/`.
//!
//! **This Rust port was itself compiled and run on real Windows** on
//! 2026-08-27 (Windows 11, rustc 1.98 windows-gnu), through a standalone
//! `winmm_check` harness that builds this exact file: playback drained at the
//! device rate and capture arrived in real time — first sample 0.24 s, then
//! 11089 frames/s against the 11025 it is configured for, matching the Python
//! backend's own measurement. So the FFI, the buffer ring and the `Send`
//! reasoning below are not merely written against the docs; they ran.
//!
//! Windows ships no command-line tool that takes raw PCM on stdin, so
//! [`crate::audio`]'s pipe backends find nothing on a stock Windows box.
//! `winmm.dll` has been in every Windows since the 1990s and needs no package,
//! which is the same bargain [`crate::audio_mac`] strikes with CoreAudio.
//!
//! # The waveOut/waveIn model, and the rules of the `unsafe`
//!
//! You prepare a few buffers, hand them to the driver, and recycle each one as
//! the driver marks it `WHDR_DONE`. It is all through `winmm` FFI, so:
//!
//! 1. **A `WAVEHDR` and its data outlive the driver's use of them.** The driver
//!    reads the header and the samples *after* `waveOutWrite` returns and until
//!    it sets `WHDR_DONE`; freeing either before then hands the driver freed
//!    memory. So each is a `Box` kept in a list until it is reaped, and the
//!    capture ring is prepared once and dropped only after `waveInReset`.
//! 2. **The handle is used from more than one thread.** Capture runs a pump
//!    thread that polls the ring while the owning thread may `take` or close;
//!    `winmm` calls are safe from any thread, and every field they share is
//!    behind a `Mutex`. The raw handle is wrapped so the compiler knows this is
//!    intended, not accidental.
//! 3. **No pointer into a moved value.** `lpData` points at a `Box<[u8]>` whose
//!    address is stable for as long as the box lives; the box is stored beside
//!    its header so the two live and die together.

#![cfg(target_os = "windows")]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::audio::{unpack, Device, Sink, Source, CHANNELS, MAX_QUEUED, RATE, SAMPLE_BYTES};

// -----------------------------------------------------------------------------
// The winmm ABI
// -----------------------------------------------------------------------------

const WAVE_MAPPER: u32 = 0xFFFF_FFFF;
const WAVE_FORMAT_PCM: u16 = 1;
const WHDR_DONE: u32 = 0x0000_0001;
const MMSYSERR_NOERROR: u32 = 0;
const BITS: u16 = 16;
const BYTES_PER_FRAME: usize = CHANNELS as usize * BITS as usize / 8;

/// Frames in one buffer. 1024 at 11025 Hz is ~93 ms, well under the 500 ms a
/// call runs at (§9.3), so a frame is never held waiting for a buffer to fill —
/// the same size `audio_mac` and the Python use.
const BUFFER_FRAMES: usize = 1024;
/// One playing, one queued, one filling, one spare — the Python's four.
const RING: usize = 4;

#[repr(C)]
struct Waveformatex {
    w_format_tag: u16,
    n_channels: u16,
    n_samples_per_sec: u32,
    n_avg_bytes_per_sec: u32,
    n_block_align: u16,
    w_bits_per_sample: u16,
    cb_size: u16,
}

#[repr(C)]
struct Wavehdr {
    lp_data: *mut u8,
    dw_buffer_length: u32,
    dw_bytes_recorded: u32,
    dw_user: usize,
    dw_flags: u32,
    dw_loops: u32,
    lp_next: *mut Wavehdr,
    reserved: usize,
}

impl Wavehdr {
    fn zeroed() -> Wavehdr {
        Wavehdr {
            lp_data: std::ptr::null_mut(),
            dw_buffer_length: 0,
            dw_bytes_recorded: 0,
            dw_user: 0,
            dw_flags: 0,
            dw_loops: 0,
            lp_next: std::ptr::null_mut(),
            reserved: 0,
        }
    }
}

type Hwave = *mut c_void;
type Mmresult = u32;
const HDR_SIZE: u32 = std::mem::size_of::<Wavehdr>() as u32;

#[link(name = "winmm")]
extern "system" {
    fn waveOutOpen(
        phwo: *mut Hwave,
        device: u32,
        fmt: *const Waveformatex,
        callback: usize,
        instance: usize,
        flags: u32,
    ) -> Mmresult;
    fn waveOutPrepareHeader(hwo: Hwave, hdr: *mut Wavehdr, size: u32) -> Mmresult;
    fn waveOutWrite(hwo: Hwave, hdr: *mut Wavehdr, size: u32) -> Mmresult;
    fn waveOutUnprepareHeader(hwo: Hwave, hdr: *mut Wavehdr, size: u32) -> Mmresult;
    fn waveOutReset(hwo: Hwave) -> Mmresult;
    fn waveOutClose(hwo: Hwave) -> Mmresult;

    fn waveInOpen(
        phwi: *mut Hwave,
        device: u32,
        fmt: *const Waveformatex,
        callback: usize,
        instance: usize,
        flags: u32,
    ) -> Mmresult;
    fn waveInPrepareHeader(hwi: Hwave, hdr: *mut Wavehdr, size: u32) -> Mmresult;
    fn waveInAddBuffer(hwi: Hwave, hdr: *mut Wavehdr, size: u32) -> Mmresult;
    fn waveInUnprepareHeader(hwi: Hwave, hdr: *mut Wavehdr, size: u32) -> Mmresult;
    fn waveInStart(hwi: Hwave) -> Mmresult;
    fn waveInStop(hwi: Hwave) -> Mmresult;
    fn waveInReset(hwi: Hwave) -> Mmresult;
    fn waveInClose(hwi: Hwave) -> Mmresult;

    fn waveOutGetNumDevs() -> u32;
    fn waveInGetNumDevs() -> u32;
}

fn format() -> Waveformatex {
    Waveformatex {
        w_format_tag: WAVE_FORMAT_PCM,
        n_channels: CHANNELS as u16,
        n_samples_per_sec: RATE,
        n_avg_bytes_per_sec: RATE * BYTES_PER_FRAME as u32,
        n_block_align: BYTES_PER_FRAME as u16,
        w_bits_per_sample: BITS,
        cb_size: 0,
    }
}

fn check(rc: Mmresult, what: &str) -> Result<(), String> {
    if rc == MMSYSERR_NOERROR {
        Ok(())
    } else {
        Err(format!("{what} failed (winmm error {rc})"))
    }
}

/// A `winmm` handle is a `*mut c_void` that is valid to use from any thread —
/// the API serialises internally. The compiler cannot know that, so it is said
/// here, once, rather than at every call site.
struct Handle(Hwave);
// SAFETY: rule 2 in the module header — winmm calls are thread-safe, and the
// handle is only ever passed back to winmm.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

/// A prepared `WAVEHDR` and the bytes it points at, kept together so the
/// header's `lpData` and the data it names live and die as one.
///
/// `Wavehdr` holds raw pointers, so this is not `Send` on its own; but the
/// pointers are managed only here and handed only to winmm (rule 2), and the
/// `Box`es own their memory — so moving the pair between the pump thread and
/// the owner is sound, and that is said here rather than blanket-impl'd on the
/// larger state structs, which then derive `Send`/`Sync` for the ordinary
/// reason.
struct Prepared {
    hdr: Box<Wavehdr>,
    data: Box<[u8]>,
}
// SAFETY: see the note above.
unsafe impl Send for Prepared {}

// -----------------------------------------------------------------------------
// Enumeration
// -----------------------------------------------------------------------------

/// True when `winmm` reports a playback or capture device.
///
/// The name-lookup APIs (`waveOutGetDevCaps`) hand back a device name in a
/// fixed struct, but the client's device picker keys settings on a stable uid
/// and winmm's device *ids* are not stable across reboots — so this backend
/// reports the count, not a list, and leaves the choice to the system default
/// (`WAVE_MAPPER`), exactly as the pipe backends do on Linux.
pub fn available() -> bool {
    // SAFETY: no arguments, no pointers; just asks winmm for a count.
    unsafe { waveOutGetNumDevs() > 0 || waveInGetNumDevs() > 0 }
}

/// Empty, deliberately — see [`available`]. The window then says the system
/// default is in use, the same as the Linux pipe backends.
pub fn input_devices() -> Vec<Device> {
    Vec::new()
}

pub fn output_devices() -> Vec<Device> {
    Vec::new()
}

// -----------------------------------------------------------------------------
// Playback
// -----------------------------------------------------------------------------

struct SinkState {
    handle: Handle,
    /// Headers the driver may still be reading, each with the bytes it points
    /// at. Reaped when `WHDR_DONE`. The `Box`es give both a stable address.
    inflight: Vec<Prepared>,
}

pub struct WinSink {
    st: Mutex<SinkState>,
    closed: AtomicBool,
}

pub fn open_sink(_device: Option<&str>) -> Result<Box<dyn Sink>, String> {
    let mut handle: Hwave = std::ptr::null_mut();
    let fmt = format();
    // SAFETY: `handle` and `fmt` are valid for the call; a null callback makes
    // winmm signal completion through the header's WHDR_DONE flag, which is
    // what `reap` polls.
    check(
        unsafe { waveOutOpen(&mut handle, WAVE_MAPPER, &fmt, 0, 0, 0) },
        "waveOutOpen",
    )?;
    Ok(Box::new(WinSink {
        st: Mutex::new(SinkState {
            handle: Handle(handle),
            inflight: Vec::new(),
        }),
        closed: AtomicBool::new(false),
    }))
}

impl SinkState {
    /// Unprepare and drop everything the driver has marked done.
    fn reap(&mut self) {
        let h = self.handle.0;
        self.inflight.retain_mut(|p| {
            if p.hdr.dw_flags & WHDR_DONE != 0 {
                // SAFETY: the header was prepared on this handle and the driver
                // is finished with it (WHDR_DONE). Unpreparing lets it and its
                // data be dropped.
                unsafe { waveOutUnprepareHeader(h, &mut *p.hdr, HDR_SIZE) };
                false
            } else {
                true
            }
        });
    }

    /// Frames the driver has not finished playing.
    fn pending_frames(&mut self) -> usize {
        self.reap();
        let bytes: usize = self
            .inflight
            .iter()
            .filter(|p| p.hdr.dw_flags & WHDR_DONE == 0)
            .map(|p| p.hdr.dw_buffer_length as usize)
            .sum();
        bytes / BYTES_PER_FRAME
    }
}

impl Sink for WinSink {
    fn write(&self, samples: &[i16]) {
        if samples.is_empty() || self.closed.load(Ordering::Relaxed) {
            return;
        }
        // Pack here rather than pull in `audio::pack` twice; identical bytes.
        let mut data: Box<[u8]> = {
            let mut v = Vec::with_capacity(samples.len() * SAMPLE_BYTES);
            for s in samples {
                v.extend_from_slice(&s.to_le_bytes());
            }
            v.into_boxed_slice()
        };
        let mut hdr = Box::new(Wavehdr::zeroed());
        hdr.lp_data = data.as_mut_ptr();
        hdr.dw_buffer_length = data.len() as u32;

        let Ok(mut st) = self.st.lock() else { return };
        let h = st.handle.0;
        // SAFETY: `hdr` points at `data`, both boxed and kept in `inflight`
        // until reaped, so their addresses are stable while the driver holds
        // them. A failed prepare/write leaves nothing queued.
        unsafe {
            if waveOutPrepareHeader(h, &mut *hdr, HDR_SIZE) != MMSYSERR_NOERROR {
                return;
            }
            if waveOutWrite(h, &mut *hdr, HDR_SIZE) != MMSYSERR_NOERROR {
                waveOutUnprepareHeader(h, &mut *hdr, HDR_SIZE);
                return;
            }
        }
        st.inflight.push(Prepared { hdr, data });
        st.reap();
    }

    fn pending(&self) -> Option<usize> {
        self.st.lock().ok().map(|mut st| st.pending_frames())
    }

    fn name(&self) -> &'static str {
        "winmm"
    }
}

impl Drop for WinSink {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Ok(mut st) = self.st.lock() {
            let h = st.handle.0;
            // SAFETY: reset stops playback and marks every header done, so the
            // reap that follows can unprepare them all before the handle is
            // closed. Order matters: reset, reap, close.
            unsafe { waveOutReset(h) };
            st.reap();
            unsafe { waveOutClose(h) };
        }
    }
}

// -----------------------------------------------------------------------------
// Capture
// -----------------------------------------------------------------------------

/// The capture ring and where filled audio lands. Shared with the pump thread.
struct SourceShared {
    handle: Handle,
    /// The prepared ring: header, its data buffer, both boxed for stable
    /// addresses. Touched only by the pump thread and by `drop`.
    ring: Mutex<Vec<Prepared>>,
    /// Samples the pump has pulled off the ring, waiting for `take`.
    ready: Mutex<Vec<i16>>,
    stop: AtomicBool,
}

pub struct WinSource {
    shared: Arc<SourceShared>,
}

pub fn open_source(_device: Option<&str>) -> Result<Box<dyn Source>, String> {
    let mut handle: Hwave = std::ptr::null_mut();
    let fmt = format();
    // SAFETY: as `open_sink`; a null callback means completion is signalled
    // through WHDR_DONE, which the pump polls.
    check(
        unsafe { waveInOpen(&mut handle, WAVE_MAPPER, &fmt, 0, 0, 0) },
        "waveInOpen",
    )?;

    let frame_bytes = BUFFER_FRAMES * BYTES_PER_FRAME;
    let mut ring: Vec<Prepared> = Vec::with_capacity(RING);
    for _ in 0..RING {
        let mut data: Box<[u8]> = vec![0u8; frame_bytes].into_boxed_slice();
        let mut hdr = Box::new(Wavehdr::zeroed());
        hdr.lp_data = data.as_mut_ptr();
        hdr.dw_buffer_length = frame_bytes as u32;
        // SAFETY: header and data are boxed and kept in `ring` until the source
        // is dropped, so their addresses are stable while the driver fills them.
        unsafe {
            check(
                waveInPrepareHeader(handle, &mut *hdr, HDR_SIZE),
                "waveInPrepareHeader",
            )?;
            check(
                waveInAddBuffer(handle, &mut *hdr, HDR_SIZE),
                "waveInAddBuffer",
            )?;
        }
        ring.push(Prepared { hdr, data });
    }
    // SAFETY: the ring is queued; start filling it.
    check(unsafe { waveInStart(handle) }, "waveInStart")?;

    let shared = Arc::new(SourceShared {
        handle: Handle(handle),
        ring: Mutex::new(ring),
        ready: Mutex::new(Vec::new()),
        stop: AtomicBool::new(false),
    });

    // The pump: poll the ring, move filled buffers into `ready`, re-queue them.
    // A thread rather than a callback because winmm's callback runs in a
    // context with strict rules (no winmm calls from inside it), and polling a
    // four-buffer ring every few ms costs nothing — the same shape the Linux
    // `PipeSource` uses.
    let pump = Arc::clone(&shared);
    let _ = std::thread::Builder::new()
        .name("kdx-audio-in".to_string())
        .spawn(move || pump_loop(pump));

    Ok(Box::new(WinSource { shared }))
}

fn pump_loop(shared: Arc<SourceShared>) {
    let mut next = 0usize;
    while !shared.stop.load(Ordering::Relaxed) {
        let mut moved = false;
        {
            let Ok(mut ring) = shared.ring.lock() else { return };
            if ring.is_empty() {
                return;
            }
            let h = shared.handle.0;
            // Drain every buffer the driver has finished, in ring order.
            loop {
                let done = ring[next].hdr.dw_flags & WHDR_DONE != 0;
                if !done {
                    break;
                }
                let recorded = ring[next].hdr.dw_bytes_recorded as usize;
                let samples = unpack(&ring[next].data[..recorded]);
                if let Ok(mut r) = shared.ready.lock() {
                    r.extend(samples);
                    let cap = MAX_QUEUED * BUFFER_FRAMES;
                    if r.len() > cap {
                        let drop_n = r.len() - cap;
                        r.drain(..drop_n);
                    }
                }
                // Re-queue this buffer.
                let hdr = &mut *ring[next].hdr;
                hdr.dw_flags = 0;
                hdr.dw_bytes_recorded = 0;
                // SAFETY: the header was prepared on this handle; re-preparing
                // and re-adding hands the same stable buffer back to the driver.
                unsafe {
                    waveInUnprepareHeader(h, hdr, HDR_SIZE);
                    waveInPrepareHeader(h, hdr, HDR_SIZE);
                    waveInAddBuffer(h, hdr, HDR_SIZE);
                }
                next = (next + 1) % ring.len();
                moved = true;
            }
        }
        if !moved {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
    }
}

impl Source for WinSource {
    fn take(&self, count: usize) -> Vec<i16> {
        let Ok(mut r) = self.shared.ready.lock() else {
            return Vec::new();
        };
        let n = count.min(r.len());
        r.drain(..n).collect()
    }

    fn name(&self) -> &'static str {
        "winmm"
    }
}

impl Drop for WinSource {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Relaxed);
        // Let the pump notice and release the ring lock before we tear down.
        std::thread::sleep(std::time::Duration::from_millis(10));
        if let Ok(mut ring) = self.shared.ring.lock() {
            let h = self.shared.handle.0;
            // SAFETY: stop then reset marks every buffer done and halts the
            // driver; only then is it safe to unprepare each header and close.
            unsafe {
                waveInStop(h);
                waveInReset(h);
            }
            for p in ring.iter_mut() {
                unsafe { waveInUnprepareHeader(h, &mut *p.hdr, HDR_SIZE) };
            }
            ring.clear();
            // SAFETY: every header is unprepared; the handle can be closed.
            unsafe { waveInClose(h) };
        }
    }
}
