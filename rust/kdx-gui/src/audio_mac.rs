//! Playback and capture on macOS, through CoreAudio's AudioQueue.
//!
//! A port of `impl/kdx/audio_mac.py`, which was written against the documented
//! API and then checked on hardware: on an arm64 Mac (macOS 15)
//! `impl/audio_check.py` measured the output queue draining at 10988 frames a
//! second against the 11025 it is configured for, capture arriving at the same
//! rate carrying real signal, and a mic-to-ADPCM-to-speaker round trip
//! correlating 0.998 with what went in.
//!
//! macOS ships no command-line tool that takes raw PCM on stdin — `afplay`
//! plays *files*, which is useless for a conversation — so [`crate::audio`]'s
//! pipe backends find nothing on a stock Mac. AudioQueue is in the system
//! frameworks and needs no package, which is the same bargain
//! [`crate::desktop`] strikes.
//!
//! # How it is driven
//!
//! AudioQueue is callback-driven: the framework hands back a buffer when it
//! wants more audio (output) or has some (input). **Passing null for the
//! callback run loop makes it use its own internal thread**, which is what we
//! want — the callbacks then only move bytes between a queue and the framework,
//! and the rest of the client is unchanged.
//!
//! # The three rules of the unsafe here
//!
//! There is no way to do this without `unsafe`, so the rules are written down
//! rather than assumed.
//!
//! 1. **The user-data pointer outlives the queue.** It is an `Arc` leaked into
//!    a raw pointer at construction and reclaimed *after* `AudioQueueDispose`,
//!    never before. Dropping the state while the framework still holds a
//!    pointer to it is a use-after-free on a thread we do not own.
//! 2. **A callback never panics.** It touches a `Mutex` and a slice and does
//!    nothing that can unwind; unwinding across an `extern "C"` boundary into
//!    CoreAudio is undefined behaviour, not an error message. The Python's own
//!    callbacks swallow every exception for the same reason.
//! 3. **Dispose is synchronous.** `AudioQueueDispose(q, immediate = true)`
//!    waits for in-flight callbacks to finish before it returns, which is what
//!    makes rule 1 achievable at all.

#![cfg(target_os = "macos")]

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::audio::{level, Sink, Source, CHANNELS, MAX_QUEUED, RATE, SAMPLE_BYTES};

// -----------------------------------------------------------------------------
// The framework
// -----------------------------------------------------------------------------

const BITS: u32 = 16;
const BYTES_PER_FRAME: u32 = CHANNELS * BITS / 8;
/// Frames in one AudioQueue buffer. 1024 at 11025 Hz is about 93 ms, which is
/// well under the 500 ms latency a call runs at, so a frame is never held up
/// waiting for a buffer to fill.
const BUFFER_FRAMES: u32 = 1024;
/// Three, as the Python uses: one playing, one queued, one being filled.
const N_BUFFERS: usize = 3;

/// `'lpcm'`, the four-character code as CoreAudio spells it.
const FORMAT_LINEAR_PCM: u32 = 0x6C70_636D;
const FLAG_IS_SIGNED_INTEGER: u32 = 0x4;
const FLAG_IS_PACKED: u32 = 0x8;

#[repr(C)]
#[derive(Clone, Copy)]
struct AudioStreamBasicDescription {
    sample_rate: f64,
    format_id: u32,
    format_flags: u32,
    bytes_per_packet: u32,
    frames_per_packet: u32,
    bytes_per_frame: u32,
    channels_per_frame: u32,
    bits_per_channel: u32,
    reserved: u32,
}

#[repr(C)]
struct AudioQueueBuffer {
    capacity: u32,
    data: *mut c_void,
    byte_size: u32,
    user_data: *mut c_void,
    packet_description_capacity: u32,
    packet_descriptions: *mut c_void,
    packet_description_count: u32,
}

type AudioQueueRef = *mut c_void;
type AudioQueueBufferRef = *mut AudioQueueBuffer;
type OSStatus = i32;

type OutputCallback = extern "C" fn(*mut c_void, AudioQueueRef, AudioQueueBufferRef);
type InputCallback = extern "C" fn(
    *mut c_void,
    AudioQueueRef,
    AudioQueueBufferRef,
    *const c_void, // AudioTimeStamp
    u32,           // packet count
    *const c_void, // packet descriptions
);

#[link(name = "AudioToolbox", kind = "framework")]
unsafe extern "C" {
    fn AudioQueueNewOutput(
        format: *const AudioStreamBasicDescription,
        callback: OutputCallback,
        user_data: *mut c_void,
        run_loop: *const c_void,
        run_loop_mode: *const c_void,
        flags: u32,
        out_queue: *mut AudioQueueRef,
    ) -> OSStatus;

    fn AudioQueueNewInput(
        format: *const AudioStreamBasicDescription,
        callback: InputCallback,
        user_data: *mut c_void,
        run_loop: *const c_void,
        run_loop_mode: *const c_void,
        flags: u32,
        out_queue: *mut AudioQueueRef,
    ) -> OSStatus;

    fn AudioQueueAllocateBuffer(
        queue: AudioQueueRef,
        size: u32,
        out_buffer: *mut AudioQueueBufferRef,
    ) -> OSStatus;

    fn AudioQueueEnqueueBuffer(
        queue: AudioQueueRef,
        buffer: AudioQueueBufferRef,
        packet_count: u32,
        packets: *const c_void,
    ) -> OSStatus;

    fn AudioQueueStart(queue: AudioQueueRef, start_time: *const c_void) -> OSStatus;
    fn AudioQueueStop(queue: AudioQueueRef, immediate: u8) -> OSStatus;
    fn AudioQueueDispose(queue: AudioQueueRef, immediate: u8) -> OSStatus;

    fn AudioQueueSetProperty(
        queue: AudioQueueRef,
        property: u32,
        data: *const c_void,
        size: u32,
    ) -> OSStatus;
}

// --- picking a device ------------------------------------------------------
//
// §9 says the vendor has this: its *Voice Settings* panel "reports '(no
// devices)' for both input and output, greyed out" in a container with no
// audio — so it lists both, and somebody with a headset plugged in expects to
// choose it. Neither `impl/kdx/audio_mac.py` nor `audio.py` enumerates
// anything; this is the one place this port goes past its reference, and it
// goes there because a client that can only use whatever macOS calls the
// default is a client an external microphone is invisible to.

// Device enumeration lives in CoreAudio rather than AudioToolbox, and the
// names come back as `CFString`s, so this pulls in two more system frameworks.
// Still no package: all three ship with macOS.
#[link(name = "CoreAudio", kind = "framework")]
unsafe extern "C" {
    fn AudioObjectGetPropertyDataSize(
        object: u32,
        address: *const AudioObjectPropertyAddress,
        qualifier_size: u32,
        qualifier: *const c_void,
        out_size: *mut u32,
    ) -> OSStatus;

    fn AudioObjectGetPropertyData(
        object: u32,
        address: *const AudioObjectPropertyAddress,
        qualifier_size: u32,
        qualifier: *const c_void,
        io_size: *mut u32,
        out_data: *mut c_void,
    ) -> OSStatus;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFStringGetCString(s: *const c_void, buf: *mut u8, size: isize, encoding: u32) -> u8;
    fn CFStringCreateWithBytes(
        allocator: *const c_void,
        bytes: *const u8,
        len: isize,
        encoding: u32,
        external: u8,
    ) -> *const c_void;
    fn CFRelease(cf: *const c_void);
}

#[repr(C)]
struct AudioObjectPropertyAddress {
    selector: u32,
    scope: u32,
    element: u32,
}

/// A four-character code, as CoreAudio spells its selectors.
const fn fourcc(s: &[u8; 4]) -> u32 {
    ((s[0] as u32) << 24) | ((s[1] as u32) << 16) | ((s[2] as u32) << 8) | (s[3] as u32)
}

const SYSTEM_OBJECT: u32 = 1;
const PROP_DEVICES: u32 = fourcc(b"dev#");
const PROP_DEVICE_UID: u32 = fourcc(b"uid ");
const PROP_NAME: u32 = fourcc(b"lnam");
const PROP_STREAM_CONFIG: u32 = fourcc(b"slay");
const SCOPE_GLOBAL: u32 = fourcc(b"glob");
const SCOPE_INPUT: u32 = fourcc(b"inpt");
const SCOPE_OUTPUT: u32 = fourcc(b"outp");
const ELEMENT_MAIN: u32 = 0;
/// `kAudioQueueProperty_CurrentDevice`. Its value is a `CFStringRef` holding
/// the device's **UID**, not its name and not its id.
const QUEUE_CURRENT_DEVICE: u32 = fourcc(b"aqcd");
const CF_UTF8: u32 = 0x0800_0100;

/// One device somebody can pick.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// What macOS calls it, for a person to read.
    pub name: String,
    /// The stable identifier, which is what gets stored and what the queue is
    /// set to. **Names are not unique** — two identical USB headsets give two
    /// devices called the same thing — and they change with the system
    /// language, so a setting written against a name stops meaning anything.
    pub uid: String,
}

/// Every device with input channels.
pub fn input_devices() -> Vec<Device> {
    devices(SCOPE_INPUT)
}

/// Every device with output channels.
pub fn output_devices() -> Vec<Device> {
    devices(SCOPE_OUTPUT)
}

fn devices(scope: u32) -> Vec<Device> {
    let addr = AudioObjectPropertyAddress {
        selector: PROP_DEVICES,
        scope: SCOPE_GLOBAL,
        element: ELEMENT_MAIN,
    };
    let mut size = 0u32;
    // SAFETY: `addr` is a live local of the layout CoreAudio documents, and the
    // call only writes `size`.
    let status = unsafe {
        AudioObjectGetPropertyDataSize(SYSTEM_OBJECT, &addr, 0, std::ptr::null(), &mut size)
    };
    if status != 0 || size == 0 {
        return Vec::new();
    }
    let count = size as usize / std::mem::size_of::<u32>();
    let mut ids = vec![0u32; count];
    let mut io = size;
    let status = unsafe {
        AudioObjectGetPropertyData(
            SYSTEM_OBJECT,
            &addr,
            0,
            std::ptr::null(),
            &mut io,
            ids.as_mut_ptr() as *mut c_void,
        )
    };
    if status != 0 {
        return Vec::new();
    }
    ids.truncate(io as usize / std::mem::size_of::<u32>());
    ids.into_iter()
        .filter(|id| channels(*id, scope) > 0)
        .filter_map(|id| {
            Some(Device {
                name: cfstring_property(id, PROP_NAME, SCOPE_GLOBAL)?,
                uid: cfstring_property(id, PROP_DEVICE_UID, SCOPE_GLOBAL)?,
            })
        })
        .collect()
}

/// How many channels a device has in one scope — which is what tells an input
/// from an output, since a device is both when it is both.
fn channels(device: u32, scope: u32) -> u32 {
    let addr = AudioObjectPropertyAddress {
        selector: PROP_STREAM_CONFIG,
        scope,
        element: ELEMENT_MAIN,
    };
    let mut size = 0u32;
    let status =
        unsafe { AudioObjectGetPropertyDataSize(device, &addr, 0, std::ptr::null(), &mut size) };
    if status != 0 || size < 4 {
        return 0;
    }
    // An `AudioBufferList`: a count, then that many `AudioBuffer`s of
    // `{ u32 channels, u32 size, ptr }`. Read as bytes and walked by hand,
    // because the only field wanted is a channel count and the struct's tail is
    // variable-length.
    let mut buf = vec![0u8; size as usize];
    let mut io = size;
    let status = unsafe {
        AudioObjectGetPropertyData(
            device,
            &addr,
            0,
            std::ptr::null(),
            &mut io,
            buf.as_mut_ptr() as *mut c_void,
        )
    };
    if status != 0 {
        return 0;
    }
    let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    // Each `AudioBuffer` is a u32, a u32 and a pointer, aligned to the pointer
    // — 16 bytes on a 64-bit machine — and the list starts after the count,
    // padded the same way.
    let stride = std::mem::size_of::<u32>() * 2 + std::mem::size_of::<*const c_void>();
    let head = std::mem::size_of::<*const c_void>();
    let mut total = 0u32;
    for i in 0..n {
        let at = head + i * stride;
        if at + 4 > buf.len() {
            break;
        }
        total += u32::from_ne_bytes([buf[at], buf[at + 1], buf[at + 2], buf[at + 3]]);
    }
    total
}

/// A `CFString` property, as a Rust string.
fn cfstring_property(object: u32, selector: u32, scope: u32) -> Option<String> {
    let addr = AudioObjectPropertyAddress {
        selector,
        scope,
        element: ELEMENT_MAIN,
    };
    let mut cf: *const c_void = std::ptr::null();
    let mut size = std::mem::size_of::<*const c_void>() as u32;
    let status = unsafe {
        AudioObjectGetPropertyData(
            object,
            &addr,
            0,
            std::ptr::null(),
            &mut size,
            &mut cf as *mut *const c_void as *mut c_void,
        )
    };
    if status != 0 || cf.is_null() {
        return None;
    }
    // 1024 bytes: a device name is a few words, and CoreFoundation says whether
    // it fitted rather than leaving it to be guessed.
    let mut buf = [0u8; 1024];
    let ok = unsafe { CFStringGetCString(cf, buf.as_mut_ptr(), buf.len() as isize, CF_UTF8) };
    // The property was copied to us, so it is ours to release.
    unsafe { CFRelease(cf) };
    if ok == 0 {
        return None;
    }
    let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
    Some(String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// Is this UID a device that is here **now**?
///
/// Checked before the queue is told about it, because
/// `AudioQueueSetProperty(CurrentDevice)` accepts a UID that names nothing and
/// the failure only appears at `AudioQueueStart`, as
/// `kAudioQueueErr_InvalidDevice` — status `-66680`, which prints as a number
/// and four dots. "That microphone is not connected" is the sentence somebody
/// needs, and this is the only place that can produce it.
///
/// It is the commonest failure there is: a person picks their headset, quits,
/// unplugs it, and comes back.
fn device_is_present(uid: &str, scope: u32) -> bool {
    devices(scope).iter().any(|d| d.uid == uid)
}

/// Point a queue at one device by UID.
fn set_device(queue: AudioQueueRef, uid: &str) -> Result<(), String> {
    let cf = unsafe {
        CFStringCreateWithBytes(std::ptr::null(), uid.as_ptr(), uid.len() as isize, CF_UTF8, 0)
    };
    if cf.is_null() {
        return Err(format!("{uid}: could not be made into a CFString"));
    }
    let status = unsafe {
        AudioQueueSetProperty(
            queue,
            QUEUE_CURRENT_DEVICE,
            &cf as *const *const c_void as *const c_void,
            std::mem::size_of::<*const c_void>() as u32,
        )
    };
    unsafe { CFRelease(cf) };
    check(status, "AudioQueueSetProperty(CurrentDevice)")
        .map_err(|e| format!("{e} — is {uid} still plugged in?"))
}

fn format() -> AudioStreamBasicDescription {
    AudioStreamBasicDescription {
        sample_rate: RATE as f64,
        format_id: FORMAT_LINEAR_PCM,
        format_flags: FLAG_IS_SIGNED_INTEGER | FLAG_IS_PACKED,
        bytes_per_packet: BYTES_PER_FRAME,
        frames_per_packet: 1,
        bytes_per_frame: BYTES_PER_FRAME,
        channels_per_frame: CHANNELS,
        bits_per_channel: BITS,
        reserved: 0,
    }
}

fn check(status: OSStatus, what: &str) -> Result<(), String> {
    if status == 0 {
        return Ok(());
    }
    // The status is a four-character code as often as it is a number, and
    // printing both saves a search: `-50` is paramErr, `'fmt?'` is an
    // unsupported format.
    let b = status.to_be_bytes();
    let fourcc: String = b
        .iter()
        .map(|&c| {
            if c.is_ascii_graphic() {
                c as char
            } else {
                '.'
            }
        })
        .collect();
    Err(format!("{what} failed (CoreAudio status {status}, '{fourcc}')"))
}

// -----------------------------------------------------------------------------
// Playback
// -----------------------------------------------------------------------------

/// What the output callback and the client both touch.
struct OutState {
    queued: Mutex<VecDeque<Vec<u8>>>,
    closed: AtomicBool,
}

pub struct MacSink {
    queue: AudioQueueRef,
    /// The same allocation the raw pointer in the framework points at. Held so
    /// that dropping this cannot free it while a callback is running — see
    /// rule 1 at the head of this file.
    state: Arc<OutState>,
    raw: *mut OutState,
}

// The pointer is only ever dereferenced inside the callback, which CoreAudio
// serialises per queue, and everything it reaches is behind a `Mutex`.
unsafe impl Send for MacSink {}
unsafe impl Sync for MacSink {}

extern "C" fn output_callback(user: *mut c_void, queue: AudioQueueRef, buffer: AudioQueueBufferRef) {
    // Nothing here can panic: no indexing, no unwrap, no allocation that is not
    // checked. See rule 2.
    if user.is_null() || buffer.is_null() {
        return;
    }
    let state = unsafe { &*(user as *const OutState) };
    if state.closed.load(Ordering::Relaxed) {
        return;
    }
    fill(state, queue, buffer);
}

/// Put whatever is waiting into one buffer, padding with silence, and hand it
/// back to the framework.
fn fill(state: &OutState, queue: AudioQueueRef, buffer: AudioQueueBufferRef) {
    let buf = unsafe { &mut *buffer };
    let size = buf.capacity as usize;
    let mut data: Vec<u8> = Vec::with_capacity(size);
    if let Ok(mut q) = state.queued.lock() {
        while data.len() < size {
            let Some(chunk) = q.pop_front() else { break };
            let room = size - data.len();
            if chunk.len() > room {
                data.extend_from_slice(&chunk[..room]);
                // The remainder goes back at the FRONT: audio is a sequence,
                // and a chunk pushed to the back would be played after the one
                // that came after it.
                q.push_front(chunk[room..].to_vec());
            } else {
                data.extend_from_slice(&chunk);
            }
        }
    }
    // Silence rather than a short buffer: AudioQueue plays what it is given,
    // and a short one is a click.
    data.resize(size, 0);
    unsafe {
        std::ptr::copy_nonoverlapping(data.as_ptr(), buf.data as *mut u8, size);
        buf.byte_size = size as u32;
        AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null());
    }
}

pub fn open_sink(device: Option<&str>) -> Result<Box<dyn Sink>, String> {
    let state = Arc::new(OutState {
        queued: Mutex::new(VecDeque::new()),
        closed: AtomicBool::new(false),
    });
    // A second `Arc` is leaked to make the pointer the framework keeps. It is
    // reclaimed in `Drop`, after `AudioQueueDispose`.
    let raw = Arc::into_raw(Arc::clone(&state)) as *mut OutState;

    let fmt = format();
    let mut queue: AudioQueueRef = std::ptr::null_mut();
    let status = unsafe {
        AudioQueueNewOutput(
            &fmt,
            output_callback,
            raw as *mut c_void,
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut queue,
        )
    };
    if let Err(e) = check(status, "AudioQueueNewOutput") {
        // Nothing holds the pointer, so it is reclaimed here rather than leaked.
        unsafe { drop(Arc::from_raw(raw)) };
        return Err(e);
    }
    // **Before the buffers and before Start.** A queue's device can only be
    // set while it is stopped, and a buffer allocated for one device is not a
    // buffer for another.
    if let Some(uid) = device {
        if !device_is_present(uid, SCOPE_OUTPUT) {
            unsafe {
                AudioQueueDispose(queue, 1);
                drop(Arc::from_raw(raw));
            }
            return Err(format!("{uid}: that speaker is not connected"));
        }
        if let Err(e) = set_device(queue, uid) {
            unsafe {
                AudioQueueDispose(queue, 1);
                drop(Arc::from_raw(raw));
            }
            return Err(e);
        }
    }

    let size = BUFFER_FRAMES * BYTES_PER_FRAME;
    for _ in 0..N_BUFFERS {
        let mut buffer: AudioQueueBufferRef = std::ptr::null_mut();
        let status = unsafe { AudioQueueAllocateBuffer(queue, size, &mut buffer) };
        if let Err(e) = check(status, "AudioQueueAllocateBuffer") {
            unsafe {
                AudioQueueDispose(queue, 1);
                drop(Arc::from_raw(raw));
            }
            return Err(e);
        }
        // Primed with silence, which is what starts the queue turning: an
        // output queue with no buffers enqueued never asks for any.
        fill(&state, queue, buffer);
    }
    let status = unsafe { AudioQueueStart(queue, std::ptr::null()) };
    if let Err(e) = check(status, "AudioQueueStart") {
        unsafe {
            AudioQueueDispose(queue, 1);
            drop(Arc::from_raw(raw));
        }
        return Err(e);
    }
    Ok(Box::new(MacSink { queue, state, raw }))
}

impl Sink for MacSink {
    fn write(&self, samples: &[i16]) {
        if samples.is_empty() || self.state.closed.load(Ordering::Relaxed) {
            return;
        }
        let Ok(mut q) = self.state.queued.lock() else {
            return;
        };
        q.push_back(crate::audio::pack(samples));
        // The oldest goes. See `audio::MAX_QUEUED`.
        while q.len() > MAX_QUEUED {
            q.pop_front();
        }
    }

    fn pending(&self) -> Option<usize> {
        let q = self.state.queued.lock().ok()?;
        Some(q.iter().map(|c| c.len()).sum::<usize>() / SAMPLE_BYTES)
    }

    fn name(&self) -> &'static str {
        "coreaudio"
    }
}

impl Drop for MacSink {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Relaxed);
        unsafe {
            AudioQueueStop(self.queue, 1);
            // Synchronous: in-flight callbacks have finished when this returns,
            // so nothing can be holding `raw` after it.
            AudioQueueDispose(self.queue, 1);
            drop(Arc::from_raw(self.raw));
        }
    }
}

// -----------------------------------------------------------------------------
// Capture
// -----------------------------------------------------------------------------

struct InState {
    ready: Mutex<VecDeque<Vec<i16>>>,
    closed: AtomicBool,
}

pub struct MacSource {
    queue: AudioQueueRef,
    state: Arc<InState>,
    raw: *mut InState,
}

unsafe impl Send for MacSource {}
unsafe impl Sync for MacSource {}

extern "C" fn input_callback(
    user: *mut c_void,
    queue: AudioQueueRef,
    buffer: AudioQueueBufferRef,
    _timestamp: *const c_void,
    _packets: u32,
    _descriptions: *const c_void,
) {
    if user.is_null() || buffer.is_null() {
        return;
    }
    let state = unsafe { &*(user as *const InState) };
    if state.closed.load(Ordering::Relaxed) {
        return;
    }
    let buf = unsafe { &*buffer };
    let n = buf.byte_size as usize;
    if n > 0 && !buf.data.is_null() {
        let bytes = unsafe { std::slice::from_raw_parts(buf.data as *const u8, n) };
        let pcm = crate::audio::unpack(bytes);
        if let Ok(mut r) = state.ready.lock() {
            r.push_back(pcm);
            while r.len() > MAX_QUEUED {
                r.pop_front();
            }
        }
    }
    // Straight back to the framework, whether or not it carried anything: a
    // buffer that is not re-enqueued is a buffer the queue has lost, and three
    // of those stop capture dead.
    unsafe { AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null()) };
}

pub fn open_source(device: Option<&str>) -> Result<Box<dyn Source>, String> {
    let state = Arc::new(InState {
        ready: Mutex::new(VecDeque::new()),
        closed: AtomicBool::new(false),
    });
    let raw = Arc::into_raw(Arc::clone(&state)) as *mut InState;

    let fmt = format();
    let mut queue: AudioQueueRef = std::ptr::null_mut();
    let status = unsafe {
        AudioQueueNewInput(
            &fmt,
            input_callback,
            raw as *mut c_void,
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut queue,
        )
    };
    if let Err(e) = check(status, "AudioQueueNewInput") {
        unsafe { drop(Arc::from_raw(raw)) };
        // The usual cause, and worth saying: macOS refuses a microphone to a
        // process that has not been granted one, and a bundled app needs
        // `NSMicrophoneUsageDescription` in its Info.plist to be *able* to ask.
        return Err(format!(
            "{e} — macOS may be refusing the microphone: an app has to declare \
             NSMicrophoneUsageDescription to be allowed to ask for it"
        ));
    }
    // See the output side: the device is set while the queue is stopped and
    // before any buffer is allocated for it.
    if let Some(uid) = device {
        if !device_is_present(uid, SCOPE_INPUT) {
            unsafe {
                AudioQueueDispose(queue, 1);
                drop(Arc::from_raw(raw));
            }
            return Err(format!("{uid}: that microphone is not connected"));
        }
        if let Err(e) = set_device(queue, uid) {
            unsafe {
                AudioQueueDispose(queue, 1);
                drop(Arc::from_raw(raw));
            }
            return Err(e);
        }
    }

    let size = BUFFER_FRAMES * BYTES_PER_FRAME;
    for _ in 0..N_BUFFERS {
        let mut buffer: AudioQueueBufferRef = std::ptr::null_mut();
        let status = unsafe { AudioQueueAllocateBuffer(queue, size, &mut buffer) };
        if let Err(e) = check(status, "AudioQueueAllocateBuffer") {
            unsafe {
                AudioQueueDispose(queue, 1);
                drop(Arc::from_raw(raw));
            }
            return Err(e);
        }
        unsafe { AudioQueueEnqueueBuffer(queue, buffer, 0, std::ptr::null()) };
    }
    let status = unsafe { AudioQueueStart(queue, std::ptr::null()) };
    if let Err(e) = check(status, "AudioQueueStart") {
        unsafe {
            AudioQueueDispose(queue, 1);
            drop(Arc::from_raw(raw));
        }
        return Err(e);
    }
    Ok(Box::new(MacSource { queue, state, raw }))
}

impl Source for MacSource {
    fn take(&self, count: usize) -> Vec<i16> {
        let Ok(mut r) = self.state.ready.lock() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while out.len() < count {
            let Some(chunk) = r.pop_front() else { break };
            let room = count - out.len();
            if chunk.len() > room {
                out.extend_from_slice(&chunk[..room]);
                r.push_front(chunk[room..].to_vec());
            } else {
                out.extend_from_slice(&chunk);
            }
        }
        out
    }

    fn name(&self) -> &'static str {
        "coreaudio"
    }
}

impl Drop for MacSource {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Relaxed);
        unsafe {
            AudioQueueStop(self.queue, 1);
            AudioQueueDispose(self.queue, 1);
            drop(Arc::from_raw(self.raw));
        }
    }
}

/// Is the loudest thing this source has heard yet above `floor`?
///
/// Used by the device check rather than by a call: a microphone that opens and
/// then delivers nothing but zeros is the failure mode that looks like success,
/// and it is what `impl/audio_check.py` exists to catch.
pub fn peak_level(source: &dyn Source, samples: usize) -> f32 {
    level(&source.take(samples))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CoreAudio status comes back as a number and as a code, because it is
    /// both and the code is what is searchable.
    #[test]
    fn a_status_is_reported_as_both_a_number_and_a_fourcc() {
        assert!(check(0, "anything").is_ok());
        let e = check(-50, "AudioQueueStart").unwrap_err();
        assert!(e.contains("-50"), "{e}");
        assert!(e.contains("AudioQueueStart"), "{e}");
        // 'fmt?' — an unsupported format, which is the one a wrong ASBD gives.
        let fmt_err = i32::from_be_bytes(*b"fmt?");
        let e = check(fmt_err, "AudioQueueNewOutput").unwrap_err();
        assert!(e.contains("'fmt?'"), "{e}");
    }

    /// The description handed to CoreAudio is the one 1002 announces.
    #[test]
    fn the_stream_description_is_what_1002_says() {
        let f = format();
        assert_eq!(f.sample_rate, 11025.0);
        assert_eq!(f.channels_per_frame, 1);
        assert_eq!(f.bits_per_channel, 16);
        // Packed signed integers, and one frame to a packet — anything else and
        // the queue is being told about a format it will not produce.
        assert_eq!(f.frames_per_packet, 1);
        assert_eq!(f.bytes_per_frame, 2);
        assert_eq!(f.bytes_per_packet, 2);
        assert_eq!(f.format_id, 0x6C70_636D, "'lpcm'");
        assert_eq!(f.format_flags, FLAG_IS_SIGNED_INTEGER | FLAG_IS_PACKED);
    }

    /// A buffer is comfortably shorter than a voice frame, so nothing waits.
    #[test]
    fn a_buffer_is_shorter_than_a_voice_frame() {
        let buffer_ms = BUFFER_FRAMES as f64 * 1000.0 / RATE as f64;
        assert!(buffer_ms < 100.0, "{buffer_ms} ms");
        assert!(
            buffer_ms * (N_BUFFERS as f64) < (kdx_net::adpcm::LATENCY_MS as f64),
            "all {N_BUFFERS} buffers together should still be under one frame"
        );
    }
}
