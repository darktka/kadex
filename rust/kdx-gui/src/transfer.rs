//! The transfer engine: one thread, one socket and one file per transfer.
//!
//! **There is no widget in this file, and the only thing it takes from the
//! toolkit is [`Waker`]** — which is not a widget but a way to ask the event
//! loop for a frame. App contract §5.2 makes that the rule; the reason is that
//! everything here runs on a thread that must never be able to touch a
//! `WindowSet`, and a file that cannot name a widget cannot accidentally do it.
//!
//! # Where a transfer runs
//!
//! | Thread | Owns | Blocks on |
//! |---|---|---|
//! | UI | the `WindowSet`, the `Client`, the `Vec<Transfer>` | nothing, ever |
//! | `kdx-net-<s>` | that server's control [`Conn`](kdx_net::conn::Conn) | 20 ms poll / 60 s frame |
//! | **`kdx-xfer-<n>`** | that transfer's `Conn`, its `File` | `TRANSFER_TIMEOUT` = 15 s each way |
//!
//! A §7.4 transfer is a **separate connection with its own key**: opened, used
//! once, closed. [`spawn_download`] and [`spawn_upload`] return immediately and
//! everything after that happens on the new thread, so a 3 GB download can
//! neither stall a repaint nor stall the session worker's read loop. The
//! session worker's only part in this is handing the credentials up
//! (`session::NetEvent::TransferReady` -> `state::Creds`).
//!
//! # Progress, and why it never causes a repaint
//!
//! **Progress never travels on a channel and never wakes the UI.** The
//! transfer thread's sink stores a byte count into an [`AtomicU64`] with
//! `Relaxed` ordering; `Client::on_frame` loads it. That is the whole progress
//! channel, and its cost per block is one uncontended relaxed store.
//!
//! The repaint decision is made by the *consumer*, in `xferwin::rows`, which
//! quantises to a **whole percent** and a human size. Concretely, for a 3 GB
//! download:
//!
//! * one relaxed store per sink write — `Download::stream_to` hands over at
//!   most [`STREAM_SLICE`](kdx_net::conn::STREAM_SLICE) (64 KiB) at a time, so
//!   about 49,000 stores, none of which is a channel send, an allocation or a
//!   wake;
//! * **at most 101 repaints in total**, because the row only changes when the
//!   whole percent or the human size does;
//! * **zero** of either while the transfers window is shut, since
//!   `poll_transfers` looks the window up first and returns.
//!
//! This is `kdx_gui.py::_transfer_progress`'s *"repainting on every frame would
//! flood the UI queue on a fast link, so only a whole percent gets through"*,
//! moved from the producer to the consumer. Moving it is strictly better: the
//! producer no longer pays a `call_soon` or a wake at all, and the "did
//! anything visible change" test becomes the same computation as the drawing,
//! so the two cannot drift apart.
//!
//! Terminal events *do* travel, on [`XferMsg`] — their own channel and not
//! `Inbound`, because [`TransferEvent::Started`] carries a [`TcpStream`], which
//! is not `Clone`, and `NetEvent` is `#[derive(Clone)]`. They are also not
//! protocol events on the control link, so putting them there would be a lie
//! about where they came from.
//!
//! # Cancel, and what it leaves on disk
//!
//! [`Transfer::cancel`] does **both** halves — sets the flag and shuts the
//! socket down — and neither alone is enough (see the method). Worst case
//! latency is one `TRANSFER_TIMEOUT`, which `Conn::connect_transfer` sets on
//! both directions, so even a transfer whose peer has vanished and whose socket
//! shutdown was lost ends by itself.
//!
//! **The state a cancelled transfer leaves behind is defined, and it is
//! this:**
//!
//! * a **download** writes to `<destination>.part` and renames it onto the
//!   destination only when the run is complete, so *the destination path never
//!   holds a partial file*. A cancelled or failed download leaves its bytes in
//!   the `.part` file beside it, which is not resumable — §7.4's 412 carries no
//!   offset the server honours — so Retry starts again from zero and
//!   overwrites it. [`Transfer::resume_note`] is the sentence the window says.
//! * an **upload** never touches the local file at all: it is opened read-only.
//!   What is partial is the copy *on the server*, and that one **is**
//!   resumable: a retry sends a fresh 415 and continues from the offset the
//!   416 answers with, which is a real resume and not a restart.
//!
//! The `.part` file is this port's own decision and not the Python's —
//! `_download_worker` opens `t.local` and writes straight into it, so a
//! cancelled download leaves a truncated file under the real name, which is
//! indistinguishable from a complete one until something tries to read it.
//! `kdx-cli::do_files_get` does the same and then *names* the partial file in
//! its error, which is honest but still leaves the trap. One rename is cheaper
//! than either.
//!
//! # What a transfer costs in memory
//!
//! **Download: about 80 KiB, independent of the file** — one 64 KiB
//! `STREAM_SLICE` inside `Download::stream_to`, our 8 KiB [`BufWriter`], a
//! 16-byte carry block and, only under `double_encrypt`, a ~4 KB cloned key.
//! Measured in `kdx-cli`: a 1 GiB fetch through `next_chunk` peaked at
//! 1,075,511,296 bytes of RSS and through `stream_to` at about 1.7 MB.
//! **`next_chunk` must not appear in this crate** — it answers with a `Vec`,
//! and §7.4 is `CONFIRMED` that a 414 is never chunked, so "one chunk" and
//! "the whole file" are the same thing.
//!
//! **Upload: the whole file, twice** — `Conn::encode_message` needs the payload
//! resident, §7.4 forbids chunking a 417, and there is no streaming frame
//! encoder in `kdx-net`. Hence [`UPLOAD_MAX_RESIDENT`], and hence the care
//! taken below to drop each copy the instant it stops being needed.
//!
//! # What was measured, and against what
//!
//! Both directions, at 0, 1, 4096, 65537 and 200003 bytes, md5-compared, plus
//! a 16 MiB cancel and a refused 412. Downloads against `kdxd` from this tree;
//! uploads against the **vendor's own 1.620 server** in
//! `docker/vendor_server.sh`, because `kdxd` has no upload half — its transfer
//! dispatch answers `files::op::UPLOAD => Ok(())` and lets the link close.
//! Every upload was fetched back over a fresh §7.4 link and compared byte for
//! byte, because a server that accepts a frame and writes nothing looks
//! exactly like a success. **No public server was touched**: both peers are
//! private, local and started by the run. The numbers are in
//! `captures/rust10/transfers-live.txt`; the two findings worth carrying are
//! [`Sink`]'s (the cancel error kind) and [`run_upload`]'s (a 417 run is
//! always a data frame *and* a terminator, even for a zero-byte file).
//!
//! # Ported versus invented
//!
//! Ported from `impl/kdx_gui.py`: [`Transfer`]'s field set and its `fraction` /
//! `running` / `resume_note` (`class Transfer`); [`Transfer::restart`]'s
//! "a download starts over, an upload continues" (`transfer_resume`);
//! [`human_size`]; the cancel-versus-fail decision being made by re-reading the
//! flag rather than by looking at the error (`_download_worker`'s
//! `except TransferStopped`). Ported from `kdx-cli::do_files_get`: the
//! destination is built from the leaf the person clicked and never from
//! `DownloadReply::name`, and the output directory is created before a socket
//! is opened.
//!
//! Invented here: the `.part` file (above); the per-transfer thread name;
//! [`UPLOAD_MAX_RESIDENT`]; and the upload's timestamps, which are taken from
//! the local file rather than from `UploadRequest::new`'s "now" — `kdx-net`'s
//! own doc invites it (*"a caller with the file's real times should pass
//! them"*) and a client that stamps every upload with the moment it was sent
//! throws away the one piece of metadata it actually has.

use std::fs::{self, File, Metadata};
use std::io::{self, BufWriter, Write};
use std::net::{Shutdown, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use kdx_net::files::{self, op, UploadRequest, PATH_COMPONENT_MAX, UPLOAD_SLICE};
use kdx_net::messages::unix_ms_to_kdx;
use kdx_proto::frame::HEADER_LEN;
use kdx_proto::keyderive::MASTER_LEN;
use kdx_ui::app::Waker;

use crate::session::ServerId;
use crate::state::Creds;
use crate::store;
use crate::text;

// =============================================================================
// Constants
// =============================================================================

/// The largest local file this client will upload.
///
/// Not a protocol limit and not a preference: `Conn::encode_message` builds the
/// whole 417 frame in memory and §7.4 forbids splitting it, so an upload costs
/// twice the file. 64 MiB is 128 MiB of peak RSS, which a desktop client may
/// spend; 3 GB is 6 GB, which it may not.
///
/// The seam that removes this is `Conn::write_frame_streaming` (app contract
/// §8.1). **When it exists this constant is deleted, not raised.**
pub const UPLOAD_MAX_RESIDENT: u64 = 64 << 20;

/// How much of a failure sentence is kept.
///
/// Applied on the transfer thread, before the string is put on a channel and
/// before it reaches [`Phase::Failed`]. A `FileError` can quote a peer — a 413's
/// announced name, a server's own refusal text — and app contract §4's rule is
/// that no peer string reaches a measuring function at its wire length. This is
/// the first of the two gates; `xferwin` clips again at the `Cell`.
pub const WHY_MAX: usize = 200;

/// The folder downloads are written into: `~/KDX-Downloads`.
///
/// `kdx_gui.py::download_selected` picks the same folder. It is derived from
/// [`store::kdx_dir`] rather than from `$HOME` a second time so that
/// `store::set_root` — which is how every test in this crate points the
/// client's state somewhere that is not the person's home — moves this too. A
/// test that wrote into the real `~/KDX-Downloads` is exactly the accident
/// `set_root` exists to prevent.
pub fn downloads_dir() -> PathBuf {
    let kdx = store::kdx_dir();
    if kdx.file_name().map(|n| n == ".kdx").unwrap_or(false) {
        if let Some(home) = kdx.parent() {
            return home.join("KDX-Downloads");
        }
    }
    kdx.join("KDX-Downloads")
}

// =============================================================================
// What a transfer is
// =============================================================================

/// Monotone, never reused within a run — the same rule as `ServerId`, for the
/// same reason: an id that came back would let a stale [`XferMsg`] land on a
/// different transfer.
pub type TransferId = u64;

/// Which way the bytes go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    Down,
    Up,
}

impl Dir {
    /// The arrow the first column of the transfers list shows.
    pub fn arrow(self) -> &'static str {
        match self {
            Dir::Down => "\u{2193}",
            Dir::Up => "\u{2191}",
        }
    }
}

/// Where a transfer has got to. `kdx_gui.py::Transfer.status`, as a type.
///
/// The Python keeps this as free text (`"queued"`, `"running"`,
/// `"failed: %s"`, `"saved to %s"`) and then tests it with `in ("queued",
/// "running")`, which is a state machine spelled with string comparisons. The
/// failure text is the only part that has to be free, so it is the only part
/// that is.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Phase {
    /// The thread is up; the §7.4 link is being opened and the 413/416 read.
    Opening,
    /// Bytes are moving.
    Running,
    Done,
    Cancelled,
    Failed(String),
}

/// One file moving in one direction, and the controls for it.
///
/// Lives in the shell's `Vec<Transfer>` on the **UI thread only**. What crosses
/// the thread boundary is the two `Arc`s and the [`Sender`] — never this.
pub struct Transfer {
    pub id: TransferId,
    pub server: ServerId,
    pub dir: Dir,
    /// Already through `text::clip`: it comes off a 401 listing or off a local
    /// path, and it is drawn.
    pub name: String,
    /// §7.3 path components. For a download, the file; for an upload, the
    /// destination **folder**.
    pub remote: Vec<String>,
    /// Where the bytes are read from or written to. For a download this is the
    /// final name; the run writes [`part_path`] and renames.
    pub local: PathBuf,
    /// What the 413 or the local file says. Zero until [`TransferEvent::Started`].
    pub size: u64,
    pub phase: Phase,
    /// Stored `Relaxed` by the transfer thread's sink on every write; loaded
    /// `Relaxed` by `on_frame`. **This is the whole progress channel.**
    ///
    /// `Relaxed` is right rather than merely cheap: the value is a hint for a
    /// progress bar, nothing else is published through it, and the terminal
    /// truth arrives on [`XferMsg`], which is a channel and carries its own
    /// ordering. A `SeqCst` here would buy nothing and cost a fence per block.
    pub done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    /// Set while the transfer is parked. See [`Transfer::pause_flag`].
    pause: Arc<AtomicBool>,
    /// A `dup(2)` of the transfer socket, sent up in [`TransferEvent::Started`]
    /// so the UI thread can shut a blocked read down. `None` until then.
    sock: Option<TcpStream>,
    /// A whole folder rather than one file (Hotline, §9.7): `local` is a
    /// directory, and the ticket decides the thread that runs it.
    pub folder: bool,
    /// A download that continues from its `.part` on Retry (Hotline, §9.4's
    /// 203). A KDX download restarts (§7.4); this only says which sentence
    /// the window uses, the shell decides what goes on the wire.
    pub resumable: bool,
}

impl std::fmt::Debug for Transfer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transfer")
            .field("id", &self.id)
            .field("server", &self.server)
            .field("dir", &self.dir)
            .field("name", &self.name)
            .field("local", &self.local)
            .field("size", &self.size)
            .field("phase", &self.phase)
            .field("done", &self.done_now())
            .field("cancelled", &self.cancelled())
            .finish()
    }
}

impl Transfer {
    /// A transfer that has not been spawned yet: [`Phase::Opening`], nothing
    /// done, nothing cancelled.
    ///
    /// `Opening` and not a `Queued` of our own, because there is no queue: the
    /// caller spawns immediately. The Python's `"queued"` is the same state
    /// under a name that promises scheduling this client does not do.
    pub fn new(
        id: TransferId,
        server: ServerId,
        dir: Dir,
        name: String,
        remote: Vec<String>,
        local: PathBuf,
        size: u64,
    ) -> Transfer {
        Transfer {
            id,
            server,
            dir,
            name,
            remote,
            local,
            size,
            phase: Phase::Opening,
            done: Arc::new(AtomicU64::new(0)),
            cancel: Arc::new(AtomicBool::new(false)),
            pause: Arc::new(AtomicBool::new(false)),
            sock: None,
            folder: false,
            resumable: false,
        }
    }

    /// The counter to hand [`spawn_download`] / [`spawn_upload`].
    pub fn counter(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.done)
    }

    /// The flag to hand [`spawn_download`] / [`spawn_upload`].
    pub fn cancel_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.cancel)
    }

    /// The **pause** flag, which is a second one and not a state of the first.
    ///
    /// Cancel is terminal and pause is not, so one flag with three values would
    /// need every reader to know which transitions are legal. Two booleans
    /// where cancel always wins is the smaller rule.
    pub fn pause_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.pause)
    }

    pub fn paused(&self) -> bool {
        self.pause.load(Ordering::Relaxed)
    }

    /// Pause or resume. **A finished or cancelled transfer cannot be paused**:
    /// the flag would be set on a thread that has already gone, and the window
    /// would show `paused` for something that is over.
    pub fn set_paused(&mut self, on: bool) {
        if matches!(self.phase, Phase::Done | Phase::Cancelled | Phase::Failed(_)) {
            return;
        }
        self.pause.store(on, Ordering::Relaxed);
    }

    pub fn done_now(&self) -> u64 {
        self.done.load(Ordering::Relaxed)
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::Relaxed)
    }

    /// How far along, clamped to `0.0..=1.0`, and exactly `1.0` once done.
    ///
    /// `kdx_gui.py::Transfer.fraction`, including both of its special cases: a
    /// finished transfer reports 1.0 whatever the counter says (a server may
    /// have announced a size it then rounded), and a zero-length file reports
    /// 0.0 rather than dividing by it.
    pub fn fraction(&self) -> f32 {
        if matches!(self.phase, Phase::Done) {
            return 1.0;
        }
        if self.size == 0 {
            return 0.0;
        }
        ((self.done_now() as f64) / (self.size as f64)).clamp(0.0, 1.0) as f32
    }

    /// `Opening | Running`. `kdx_gui.py::Transfer.running`.
    pub fn running(&self) -> bool {
        matches!(self.phase, Phase::Opening | Phase::Running)
    }

    /// What happens if this one is started again — `kdx_gui.py::resume_note`,
    /// ported with its reason: *an upload can be continued, the server states
    /// how many bytes it already holds (416, §7.4) and the rest is sent from
    /// there. A download cannot: the 412 request has no offset the server
    /// honours, so continuing one means fetching it again from the start.*
    /// A Hotline download is the exception: its 202 carries an offset the
    /// server honours (`docs/hotline-protocol.md` §9.4), so [`Transfer::resumable`]
    /// rows continue too.
    pub fn resume_note(&self) -> &'static str {
        match self.dir {
            Dir::Up => "continues where it stopped",
            Dir::Down if self.resumable => "continues where it stopped",
            Dir::Down => "restarts from the beginning",
        }
    }

    /// Stop it, from the UI thread.
    ///
    /// **Both halves, and neither alone is enough.** The flag is only seen when
    /// the sink is next written, which on a stalled link is never; the shutdown
    /// alone races a transfer sitting between frames with a write already
    /// committed. With both, a running transfer stops at its next block and a
    /// stalled one stops when its blocked read returns `ECONNRESET` — and if
    /// even the shutdown is lost, `TRANSFER_TIMEOUT` ends it 15 seconds later.
    pub fn cancel(&mut self) {
        self.cancel.store(true, Ordering::Relaxed);
        if let Some(s) = self.sock.as_ref() {
            let _ = s.shutdown(Shutdown::Both);
        }
        if matches!(self.phase, Phase::Opening | Phase::Running) {
            self.phase = Phase::Cancelled;
        }
    }

    /// Fold one terminal event in. The **only** place a phase is written from
    /// the network side, so the state machine is in one screenful.
    pub fn apply(&mut self, what: TransferEvent) {
        match what {
            TransferEvent::Started { size, sock } => {
                self.size = size;
                // A cancel that landed while the link was still being opened
                // had no socket to shut down. Now there is one, so it is shut
                // down here rather than waiting out `TRANSFER_TIMEOUT`.
                if self.cancelled() {
                    let _ = sock.shutdown(Shutdown::Both);
                }
                self.sock = Some(sock);
                if matches!(self.phase, Phase::Opening) {
                    self.phase = Phase::Running;
                }
            }
            TransferEvent::Done { bytes } => {
                self.done.store(bytes, Ordering::Relaxed);
                self.phase = Phase::Done;
                self.sock = None;
            }
            TransferEvent::Cancelled { .. } => {
                self.phase = Phase::Cancelled;
                self.sock = None;
            }
            TransferEvent::Failed { why, .. } => {
                self.phase = Phase::Failed(why);
                self.sock = None;
            }
        }
    }

    /// Make this transfer ready to be spawned again — the Retry button.
    ///
    /// `transfer_resume`, ported: the flag is cleared, the phase goes back to
    /// `Opening`, and **a download's counter goes back to zero** because there
    /// is no download resume (§7.4). An upload's counter is zeroed too, and it
    /// is *re-seeded from the 416* the moment the new link agrees an offset, so
    /// the bar starts where the server actually is rather than where the last
    /// attempt stopped.
    ///
    /// Both `Arc`s are **replaced, not reset**. A thread from the previous
    /// attempt may still be winding down and still be holding the old ones;
    /// clearing a flag underneath it would un-cancel a transfer that is on its
    /// way out and let it write to a file the new attempt is also writing to.
    pub fn restart(&mut self) {
        self.done = Arc::new(AtomicU64::new(0));
        self.cancel = Arc::new(AtomicBool::new(false));
        self.sock = None;
        self.phase = Phase::Opening;
    }
}

// =============================================================================
// The channel a finished transfer speaks on
// =============================================================================

/// One terminal event, and which transfer it is about.
#[derive(Debug)]
pub struct XferMsg {
    pub id: TransferId,
    pub what: TransferEvent,
}

/// What a transfer thread has to say. Everything else is the atomics.
///
/// Not a `NetEvent` variant, for two reasons and both of them stand alone:
/// [`TransferEvent::Started`] carries a [`TcpStream`], which is not `Clone` and
/// `NetEvent` is `#[derive(Clone)]`; and a transfer is not a protocol event on
/// the control link, so putting one there would be a lie about where it came
/// from.
#[derive(Debug)]
pub enum TransferEvent {
    /// The §7.4 link is up and the size is agreed. The `sock` is a `dup(2)` of
    /// the transfer socket, kept so that [`Transfer::cancel`] can wake a
    /// blocked read. Socket options live on the socket, so the dup shares
    /// `SO_RCVTIMEO` — the same property `session::pump`'s peeker relies on.
    Started { size: u64, sock: TcpStream },
    Done { bytes: u64 },
    Cancelled { bytes: u64 },
    Failed { why: String, bytes: u64 },
}

// =============================================================================
// Pure checks, both of them called before a socket is opened
// =============================================================================

/// Refuse an upload this build cannot hold. Pure — no socket, no disk.
///
/// The `Err` is the sentence the upload dialog shows, and it names the
/// *reason* rather than only the number: a ceiling with no cause attached
/// reads like an arbitrary limit somebody should raise, and raising this one
/// is precisely the wrong fix.
pub fn check_upload_size(size: u64) -> Result<(), String> {
    if size <= UPLOAD_MAX_RESIDENT {
        return Ok(());
    }
    Err(format!(
        "{} is too big: this build holds an upload in memory twice (§7.4 sends a file as one \
         frame), so {} is the ceiling. The fix is a streaming frame encoder in kdx-net, not a \
         bigger number here.",
        human_size(size),
        human_size(UPLOAD_MAX_RESIDENT)
    ))
}

/// Where a download may be written, given the folder and the leaf name **from
/// the listing the person clicked**.
///
/// Ported from `kdx-cli::do_files_get`, and mandatory: the destination is never
/// built from `DownloadReply::name`. A hostile or broken server can answer a
/// 412 with any name it likes, and joining that onto a directory is how a
/// downloader writes outside it — §7.3's `../../.ssh/authorized_keys`. `kdx-cli`
/// refuses `".."`; this refuses everything in that family, because the one it
/// happened to test is not the only separator a path has.
///
/// The length bound is the wire's own: §6.3 declares a file name with a `u8`,
/// so a leaf over [`PATH_COMPONENT_MAX`] bytes cannot have come off a listing
/// unclipped and is refused rather than handed to a filesystem that would
/// refuse it less clearly.
pub fn download_target(dir: &Path, leaf: &str) -> Result<PathBuf, String> {
    let bad = |what: &str| Err(format!("{leaf:?} is not a file name this client will write to: {what}"));
    if leaf.is_empty() {
        return bad("it is empty");
    }
    if leaf == "." || leaf == ".." {
        return bad("it names a directory, not a file in one");
    }
    if leaf.contains('/') || leaf.contains('\\') {
        return bad("it contains a path separator, which would write outside the download folder");
    }
    if leaf.contains('\0') {
        return bad("it contains a NUL");
    }
    // Only on Windows, where `C:name` is a drive-relative path and not a file
    // called `C:name`. On a Unix filesystem a colon is an ordinary character
    // and refusing it would refuse real names.
    if cfg!(windows) && leaf.contains(':') {
        return bad("it contains a colon, which names a drive on this platform");
    }
    if leaf.len() > PATH_COMPONENT_MAX {
        return bad("it is longer than the 255 bytes §6.3's length byte can declare");
    }
    Ok(dir.join(leaf))
}

/// `<path>.part` — where a download's bytes go until the run is complete.
///
/// Appended to the whole path rather than inserted before the extension, so the
/// partial file can never collide with a real one the person also has and never
/// looks like something an application should open.
pub fn part_path(local: &Path) -> PathBuf {
    let mut s = local.as_os_str().to_os_string();
    s.push(".part");
    PathBuf::from(s)
}

/// `4096` -> `"4.0K"`. `kdx_gui.py::human_size`, ported.
///
/// Capping at `G` is the Python's own behaviour (`if n < 1024 or unit == "G"`),
/// and it is kept: a transfer list is read at a glance, and `"3.2G"` is
/// answered faster than `"0.0T"`.
pub fn human_size(n: u64) -> String {
    if n < 1024 {
        return format!("{n}B");
    }
    let mut x = n as f64 / 1024.0;
    for unit in ["K", "M"] {
        if x < 1024.0 {
            return format!("{x:.1}{unit}");
        }
        x /= 1024.0;
    }
    format!("{x:.1}G")
}

// =============================================================================
// Spawning
// =============================================================================

/// Start a download. **Returns at once**; everything else happens on
/// `kdx-xfer-<id>`.
///
/// `local` is the final destination — from [`download_target`], never from the
/// 413. Its parent directory is created on the transfer thread as that thread's
/// first act, **before the socket is opened**, for the reason `kdx-cli` gives:
/// a missing directory discovered later costs a transfer link and a 413 whose
/// answer is then thrown away. On the thread rather than here because a
/// `mkdir` is a syscall on a path a person may have put on a network mount,
/// and this function's contract is that it does not block; the failure still
/// reaches the window, as [`TransferEvent::Failed`] rather than as this
/// function's `Err`.
///
/// A spawn failure is reported as [`TransferEvent::Failed`] through `out`
/// *before* the `Err` comes back. A transfer left `Opening` for ever is the
/// worst of the three outcomes, which is the same judgement `session::dial`
/// makes about a dial it could not start.
#[allow(clippy::too_many_arguments)]
pub fn spawn_download(
    id: TransferId,
    server: ServerId,
    creds: &Creds,
    remote: Vec<String>,
    local: PathBuf,
    double_encrypt: bool,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    // `pause` parks the block loop and is never terminal — see
    // `Transfer::pause_flag`.
    pause: Arc<AtomicBool>,
    out: Sender<XferMsg>,
    waker: Waker,
) -> io::Result<()> {
    let _ = server;
    let link = Link::from(creds);
    let spare = (out.clone(), waker.clone());
    let spawned = thread::Builder::new()
        .name(format!("kdx-xfer-{id}"))
        .spawn(move || {
            let outcome = run_download(
                &link,
                &remote,
                &local,
                double_encrypt,
                id,
                &done,
                &cancel,
                &pause,
                &out,
                &waker,
            );
            finish(id, outcome, &done, &cancel, &out, &waker);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            spawn_failed(id, &e, &spare.0, &spare.1);
            Err(e)
        }
    }
}

/// Start an upload. **Returns at once**; see [`spawn_download`].
///
/// `dest` is the destination **folder** (§7.3 components); the file name is the
/// leaf of `local`, because that is the name the person picked and the only one
/// they can predict.
#[allow(clippy::too_many_arguments)]
pub fn spawn_upload(
    id: TransferId,
    server: ServerId,
    creds: &Creds,
    dest: Vec<String>,
    local: PathBuf,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    out: Sender<XferMsg>,
    waker: Waker,
) -> io::Result<()> {
    let _ = server;
    let link = Link::from(creds);
    let spare = (out.clone(), waker.clone());
    let spawned = thread::Builder::new()
        .name(format!("kdx-xfer-{id}"))
        .spawn(move || {
            let outcome = run_upload(&link, &dest, &local, id, &done, &cancel, &out, &waker);
            finish(id, outcome, &done, &cancel, &out, &waker);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            spawn_failed(id, &e, &spare.0, &spare.1);
            Err(e)
        }
    }
}

// =============================================================================
// The thread's own half
// =============================================================================

/// Everything a §7.4 link needs, copied out of [`Creds`] so the thread owns it.
///
/// The 32 bytes are copied rather than the `Secret32` moved, so that nothing
/// with a `Debug` impl crosses the boundary at all: what the thread holds is a
/// bare array with no formatter attached to it.
struct Link {
    host: String,
    port: u16,
    master: [u8; MASTER_LEN],
    user_id: u32,
}

impl From<&Creds> for Link {
    fn from(c: &Creds) -> Link {
        Link {
            host: c.host.clone(),
            port: c.port,
            master: *c.master.expose(),
            user_id: c.user_id,
        }
    }
}

// =============================================================================
// Hotline transfers (docs/hotline-protocol.md §9.4–§9.6)
// =============================================================================
//
// The same engine — the sink, the atomics, the `XferMsg`s, the `.part` and
// the rename — on the other protocol's second connection. What differs is
// what is on the wire: no key, a 16-byte HTXF header with a ticket the
// session worker fetched (`NetEvent::TransferTicket`), and a flattened file
// object around the data instead of a §7.4 frame.

/// Start a Hotline download. **Returns at once**; see [`spawn_download`].
/// `port` is the transfer port, the transaction port plus one. `resume_from`
/// is the offset the 202 asked to continue from: the `.part` holds that
/// many bytes already and the server sends the rest. `file_size` and
/// `waiting` are the ticket's 207 and 116: the size the row shows before
/// the container says, and whether the server has queued this one.
#[allow(clippy::too_many_arguments)]
pub fn spawn_hotline_download(
    id: TransferId,
    host: String,
    port: u16,
    reference: u32,
    transfer_size: u32,
    file_size: u32,
    waiting: u16,
    local: PathBuf,
    resume_from: Option<u32>,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    out: Sender<XferMsg>,
    waker: Waker,
) -> io::Result<()> {
    let spare = (out.clone(), waker.clone());
    let spawned = thread::Builder::new()
        .name(format!("hotline-xfer-{id}"))
        .spawn(move || {
            let outcome = run_hotline_download(
                &host, port, reference, transfer_size, file_size, waiting, &local, resume_from, id, &done, &cancel, &pause,
                &out, &waker,
            );
            finish(id, outcome, &done, &cancel, &out, &waker);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            spawn_failed(id, &e, &spare.0, &spare.1);
            Err(e)
        }
    }
}

/// Start a Hotline upload. **Returns at once**. `resume_from` is the 203
/// of the ticket: how much the server already holds.
#[allow(clippy::too_many_arguments)]
pub fn spawn_hotline_upload(
    id: TransferId,
    host: String,
    port: u16,
    reference: u32,
    local: PathBuf,
    resume_from: Option<u32>,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    out: Sender<XferMsg>,
    waker: Waker,
) -> io::Result<()> {
    let spare = (out.clone(), waker.clone());
    let spawned = thread::Builder::new()
        .name(format!("hotline-xfer-{id}"))
        .spawn(move || {
            let outcome = run_hotline_upload(
                &host, port, reference, &local, resume_from, id, &done, &cancel, &pause, &out, &waker,
            );
            finish(id, outcome, &done, &cancel, &out, &waker);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            spawn_failed(id, &e, &spare.0, &spare.1);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_hotline_download(
    host: &str,
    port: u16,
    reference: u32,
    transfer_size: u32,
    file_size: u32,
    waiting: u16,
    local: &Path,
    resume_from: Option<u32>,
    id: TransferId,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    pause: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) -> Result<(), String> {
    use hotline_net::transfer as hx;
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled before the link was opened".to_string());
    }
    let part = part_path(local);
    if let Some(dir) = part.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
    }
    // A resume appends to the `.part`, which must still be what the 202
    // said it was — a file that changed underneath would be spliced wrong.
    let offset = u64::from(resume_from.unwrap_or(0));
    if offset > 0 {
        let have = fs::metadata(&part).map(|m| m.len()).unwrap_or(0);
        if have != offset {
            return Err(format!(
                "{} holds {have} bytes, not the {offset} the server was asked to skip; Retry asks again",
                part.display()
            ));
        }
    }
    let mut s = hx::connect((host, port), reference, transfer_size)
        .map_err(|e| format!("cannot open the transfer connection to {host}:{port}: {e}"))?;
    // `Started` before a byte has arrived, with the ticket's 207 for the
    // size: it is what hands the shell the socket that Cancel shuts down,
    // and a queued transfer (below) may sit here for a long time.
    let sock = s.try_clone().map_err(|e| format!("cannot duplicate the transfer socket: {e}"))?;
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Started {
            size: u64::from(if file_size > 0 { file_size } else { transfer_size }),
            sock,
        },
    });
    waker.wake();
    // A server that queues transfers (§9.4's 116) takes the connection and
    // sends nothing until the turn comes. Waiting for the first byte here,
    // one read timeout at a time, is what keeps a queued download from
    // failing at the first timeout — and what keeps Cancel answering.
    wait_for_first_byte(&s, cancel, waiting)?;
    // The container first: what the file is called and how many data bytes
    // there are (§9.5) — the whole fork even on a resume, of which the
    // server sends what is past the offset (§9.4).
    let inc = hx::read_container(&mut s).map_err(|e| format!("the transfer did not begin with a file: {e}"))?;
    let size = inc.data_size as u64;
    if offset > size {
        return Err(format!(
            "the server's file is {size} bytes and {} already holds {offset}; remove it and Retry",
            part.display()
        ));
    }

    let file = if offset > 0 {
        fs::OpenOptions::new().append(true).open(&part)
    } else {
        File::create(&part)
    }
    .map_err(|e| format!("cannot open {}: {e}", part.display()))?;
    done.store(offset, Ordering::Relaxed);
    let mut sink = Sink {
        inner: BufWriter::new(file),
        done: Arc::clone(done),
        cancel: Arc::clone(cancel),
        pause: Arc::clone(pause),
        n: offset,
    };
    // The sink is what stops a cancelled copy and what parks a paused one;
    // the step has nothing to add.
    let copied = hx::copy_fork(&mut s, &mut sink, size - offset, |_| true);
    let flushed = sink.flush();
    drop(sink);
    copied.map_err(|e| format!("the transfer failed after {} bytes: {e}", done_of(done)))?;
    flushed.map_err(|e| format!("cannot write to {}: {e}", part.display()))?;
    // The MACR header and any resource fork after the data (§9.4): read and
    // dropped, and not worth failing over — the data is complete. A resume
    // gets no MACR header (§9.6), and nothing this client wants after it.
    if offset == 0 {
        let _ = hx::skip_trailer(&mut s, inc.fork_count);
    }
    let _ = s.shutdown(Shutdown::Both);

    fs::rename(&part, local).map_err(|e| {
        format!("the file arrived but {} could not be renamed to {}: {e}", part.display(), local.display())
    })?;
    Ok(())
}

/// How long a Hotline download waits for its first byte before giving up
/// on the queue it was put in. A busy server's queue is minutes, not
/// seconds; Cancel is the way out before this.
const QUEUE_PATIENCE: std::time::Duration = std::time::Duration::from_secs(30 * 60);

/// Block until the server has written something on the transfer
/// connection, the transfer is cancelled, or [`QUEUE_PATIENCE`] runs out.
/// Each wait is one read timeout ([`hotline_net::transfer::TRANSFER_TIMEOUT`]),
/// so a cancel is noticed within one of those.
fn wait_for_first_byte(s: &TcpStream, cancel: &Arc<AtomicBool>, waiting: u16) -> Result<(), String> {
    let began = std::time::Instant::now();
    let mut probe = [0u8; 1];
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        match s.peek(&mut probe) {
            Ok(0) => {
                return Err(if waiting > 0 {
                    format!("the server closed the transfer connection while this was queued behind {waiting}")
                } else {
                    "the server closed the transfer connection before sending anything".to_string()
                })
            }
            Ok(_) => return Ok(()),
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                if began.elapsed() > QUEUE_PATIENCE {
                    return Err(format!(
                        "nothing arrived on the transfer connection in {} minutes (the ticket said {waiting} ahead in the queue)",
                        QUEUE_PATIENCE.as_secs() / 60
                    ));
                }
            }
            Err(e) => return Err(format!("the transfer connection failed before anything arrived: {e}")),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_hotline_upload(
    host: &str,
    port: u16,
    reference: u32,
    local: &Path,
    resume_from: Option<u32>,
    id: TransferId,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    pause: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) -> Result<(), String> {
    use hotline_net::transfer as hx;
    use hotline_proto::files::{type_for_name, upload_transfer_size, InfoFork};
    use std::io::{Read, Seek, SeekFrom};

    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled before the link was opened".to_string());
    }
    let meta: Metadata = fs::metadata(local).map_err(|e| format!("cannot read {}: {e}", local.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", local.display()));
    }
    let size = meta.len();
    let data_size = u32::try_from(size).map_err(|_| "a Hotline file is at most 4 GiB (§9.2)".to_string())?;
    let name = local
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no file name to upload it under", local.display()))?
        .to_string();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // The same INFO fork the session worker sized the 108 by: the name and
    // the type decide its length, the dates do not.
    let (type_code, creator) = type_for_name(name.as_bytes());
    let info = InfoFork::new(name.as_bytes(), type_code, creator, mtime);
    let offset = resume_from.map(u64::from).unwrap_or(0).min(size);
    let remaining = (size - offset) as u32;

    let mut s = hx::connect((host, port), reference, upload_transfer_size(&info, data_size))
        .map_err(|e| format!("cannot open the transfer connection to {host}:{port}: {e}"))?;
    let sock = s.try_clone().map_err(|e| format!("cannot duplicate the transfer socket: {e}"))?;
    done.store(offset, Ordering::Relaxed);
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Started { size, sock },
    });
    waker.wake();

    let mut file = File::open(local).map_err(|e| format!("cannot read {}: {e}", local.display()))?;
    file.seek(SeekFrom::Start(offset)).map_err(|e| format!("cannot seek {}: {e}", local.display()))?;
    hx::write_prefix(&mut s, &info, remaining).map_err(|e| format!("the upload failed at the start: {e}"))?;
    let mut reader = (&mut file).take(remaining as u64);
    let copied = hx::copy_fork(&mut reader, &mut s, remaining as u64, |d| {
        // Parked here on a pause, for the sink's reasons; cancelled on the
        // next slice.
        while pause.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(PAUSE_TICK);
        }
        done.store(offset + d, Ordering::Relaxed);
        !cancel.load(Ordering::Relaxed)
    });
    copied.map_err(|e| format!("the upload failed after {} bytes: {e}", done_of(done)))?;
    done.store(size, Ordering::Relaxed);
    let _ = s.shutdown(Shutdown::Write);
    Ok(())
}

// --- folders (§9.7) ---------------------------------------------------------

/// One item of a local folder about to go up: its path relative to the
/// folder, whether it is a folder, and its bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalItem {
    pub rel: Vec<String>,
    pub is_folder: bool,
    pub size: u64,
}

/// Walk a local folder the way a 213 wants it declared: every folder
/// before what is in it, hidden entries skipped, and the files' bytes
/// summed. Symlinks are not followed.
pub fn walk_folder(root: &Path) -> io::Result<(Vec<LocalItem>, u64)> {
    fn walk(dir: &Path, rel: &[String], out: &mut Vec<LocalItem>, total: &mut u64) -> io::Result<()> {
        let mut entries: Vec<_> = fs::read_dir(dir)?.collect::<io::Result<_>>()?;
        entries.sort_by_key(|e| e.file_name());
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with('.') || name.len() > 255 {
                continue;
            }
            let md = e.metadata()?;
            let mut here = rel.to_vec();
            here.push(name);
            if md.is_dir() {
                out.push(LocalItem { rel: here.clone(), is_folder: true, size: 0 });
                walk(&e.path(), &here, out, total)?;
            } else if md.is_file() {
                *total += md.len();
                out.push(LocalItem { rel: here, is_folder: false, size: md.len() });
            }
        }
        Ok(())
    }
    let mut out = Vec::new();
    let mut total = 0;
    walk(root, &[], &mut out, &mut total)?;
    Ok((out, total))
}

/// A path component the server named, checked before it names anything on
/// this disk: no separators, no `.`/`..`, nothing empty. §7.3's
/// `../../.ssh/authorized_keys` rule, applied to a folder download.
fn safe_component(c: &[u8]) -> Result<String, String> {
    let s = String::from_utf8_lossy(c).into_owned();
    if s.is_empty() || s == "." || s == ".." || s.contains('/') || s.contains('\\') || s.contains('\0') {
        return Err(format!("the server named an item {s:?}, which no file here may be called"));
    }
    Ok(s)
}

/// Start a Hotline folder download. **Returns at once**. `local` is the
/// folder to create and fill; `items` is the ticket's 220.
#[allow(clippy::too_many_arguments)]
pub fn spawn_hotline_folder_download(
    id: TransferId,
    host: String,
    port: u16,
    reference: u32,
    transfer_size: u32,
    items: u16,
    local: PathBuf,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    out: Sender<XferMsg>,
    waker: Waker,
) -> io::Result<()> {
    let spare = (out.clone(), waker.clone());
    let spawned = thread::Builder::new()
        .name(format!("hotline-xfer-{id}"))
        .spawn(move || {
            let outcome = run_hotline_folder_download(
                &host, port, reference, transfer_size, items, &local, id, &done, &cancel, &pause, &out, &waker,
            );
            finish(id, outcome, &done, &cancel, &out, &waker);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            spawn_failed(id, &e, &spare.0, &spare.1);
            Err(e)
        }
    }
}

/// Start a Hotline folder upload. **Returns at once**. `local` is the
/// folder; it is walked again on the thread, in the same order the 213
/// was declared from.
#[allow(clippy::too_many_arguments)]
pub fn spawn_hotline_folder_upload(
    id: TransferId,
    host: String,
    port: u16,
    reference: u32,
    local: PathBuf,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    out: Sender<XferMsg>,
    waker: Waker,
) -> io::Result<()> {
    let spare = (out.clone(), waker.clone());
    let spawned = thread::Builder::new()
        .name(format!("hotline-xfer-{id}"))
        .spawn(move || {
            let outcome =
                run_hotline_folder_upload(&host, port, reference, &local, id, &done, &cancel, &pause, &out, &waker);
            finish(id, outcome, &done, &cancel, &out, &waker);
        });
    match spawned {
        Ok(_) => Ok(()),
        Err(e) => {
            spawn_failed(id, &e, &spare.0, &spare.1);
            Err(e)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_hotline_folder_download(
    host: &str,
    port: u16,
    reference: u32,
    transfer_size: u32,
    items: u16,
    local: &Path,
    id: TransferId,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    pause: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) -> Result<(), String> {
    use hotline_net::transfer as hx;
    use std::io::Read;
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled before the link was opened".to_string());
    }
    fs::create_dir_all(local).map_err(|e| format!("cannot create {}: {e}", local.display()))?;
    let mut s = hx::connect((host, port), reference, transfer_size)
        .map_err(|e| format!("cannot open the transfer connection to {host}:{port}: {e}"))?;
    let sock = s.try_clone().map_err(|e| format!("cannot duplicate the transfer socket: {e}"))?;
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Started { size: transfer_size as u64, sock },
    });
    waker.wake();
    // The conversation opens with an action from this side (§9.7).
    s.write_all(&hx::ACTION_SEND).map_err(|e| format!("{e}"))?;
    let mut got = 0u64;
    for n in 0..items {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        while pause.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(PAUSE_TICK);
        }
        let item = hx::read_folder_item(&mut s).map_err(|e| format!("item {n}: {e}"))?;
        let mut path = local.to_path_buf();
        for c in &item.path {
            path.push(safe_component(c)?);
        }
        if item.is_folder {
            fs::create_dir_all(&path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
            s.write_all(&hx::ACTION_NEXT).map_err(|e| format!("{e}"))?;
            continue;
        }
        s.write_all(&hx::ACTION_SEND).map_err(|e| format!("{e}"))?;
        // The u32 before the container is the item's whole size; the
        // container says how much of it is data.
        let mut size = [0u8; 4];
        s.read_exact(&mut size).map_err(|e| format!("item {n}: {e}"))?;
        let inc = hx::read_container(&mut s).map_err(|e| format!("item {n}: {e}"))?;
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
        let part = part_path(&path);
        let file = File::create(&part).map_err(|e| format!("cannot create {}: {e}", part.display()))?;
        let mut sink = Sink {
            inner: BufWriter::new(file),
            done: Arc::clone(done),
            cancel: Arc::clone(cancel),
            pause: Arc::clone(pause),
            n: got,
        };
        let copied = hx::copy_fork(&mut s, &mut sink, inc.data_size as u64, |_| true);
        let flushed = sink.flush();
        drop(sink);
        copied.map_err(|e| format!("{}: the transfer failed after {} bytes: {e}", path.display(), done_of(done)))?;
        flushed.map_err(|e| format!("cannot write to {}: {e}", part.display()))?;
        got += inc.data_size as u64;
        if inc.fork_count == 3 {
            let _ = hx::skip_trailer(&mut s, 3);
        }
        fs::rename(&part, &path).map_err(|e| format!("cannot rename {} to {}: {e}", part.display(), path.display()))?;
        s.write_all(&hx::ACTION_NEXT).map_err(|e| format!("{e}"))?;
    }
    let _ = s.shutdown(Shutdown::Both);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_hotline_folder_upload(
    host: &str,
    port: u16,
    reference: u32,
    local: &Path,
    id: TransferId,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    pause: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) -> Result<(), String> {
    use hotline_net::transfer as hx;
    use hotline_proto::files::{type_for_name, upload_transfer_size, InfoFork};
    use std::io::{Read, Seek, SeekFrom};

    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled before the link was opened".to_string());
    }
    let (items, total) = walk_folder(local).map_err(|e| format!("cannot read {}: {e}", local.display()))?;
    let total32 = u32::try_from(total).map_err(|_| "a folder of over 4 GiB (§9.2)".to_string())?;
    let mut s = hx::connect((host, port), reference, total32)
        .map_err(|e| format!("cannot open the transfer connection to {host}:{port}: {e}"))?;
    let sock = s.try_clone().map_err(|e| format!("cannot duplicate the transfer socket: {e}"))?;
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Started { size: total, sock },
    });
    waker.wake();
    // The server opens with 00 03 (§9.7).
    let first = hx::read_action(&mut s).map_err(|e| format!("{e}"))?;
    if first != hx::ACTION_NEXT {
        return Err(format!("the server opened the folder upload with {first:?}, not 00 03"));
    }
    let mut sent = 0u64;
    for item in &items {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        while pause.load(Ordering::Relaxed) && !cancel.load(Ordering::Relaxed) {
            std::thread::sleep(PAUSE_TICK);
        }
        let wire = hx::FolderItem {
            is_folder: item.is_folder,
            path: item.rel.iter().map(|c| c.as_bytes().to_vec()).collect(),
        };
        hx::write_folder_item(&mut s, &wire).map_err(|e| format!("{e}"))?;
        let action = hx::read_action(&mut s).map_err(|e| format!("{e}"))?;
        if item.is_folder {
            continue;
        }
        let mut offset = 0u64;
        match action {
            hx::ACTION_SEND => {}
            hx::ACTION_RESUME => {
                let mut len = [0u8; 2];
                s.read_exact(&mut len).map_err(|e| format!("{e}"))?;
                let mut rflt = vec![0u8; u16::from_be_bytes(len) as usize];
                s.read_exact(&mut rflt).map_err(|e| format!("{e}"))?;
                offset = hotline_proto::files::resume_offset(&rflt).unwrap_or(0) as u64;
            }
            // The server has it already.
            _ => {
                sent += item.size;
                done.store(sent, Ordering::Relaxed);
                continue;
            }
        }
        let path = item.rel.iter().fold(local.to_path_buf(), |p, c| p.join(c));
        let name = item.rel.last().cloned().unwrap_or_default();
        let (t, cr) = type_for_name(name.as_bytes());
        let mtime = fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let info = InfoFork::new(name.as_bytes(), t, cr, mtime);
        let offset = offset.min(item.size);
        let remaining = (item.size - offset) as u32;
        let mut file = File::open(&path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        file.seek(SeekFrom::Start(offset)).map_err(|e| format!("{e}"))?;
        // The item's whole size first, then the container and the data.
        s.write_all(&upload_transfer_size(&info, remaining).to_be_bytes()).map_err(|e| format!("{e}"))?;
        hx::write_prefix(&mut s, &info, remaining).map_err(|e| format!("{e}"))?;
        let base = sent + offset;
        let mut reader = (&mut file).take(remaining as u64);
        hx::copy_fork(&mut reader, &mut s, remaining as u64, |d| {
            done.store(base + d, Ordering::Relaxed);
            !cancel.load(Ordering::Relaxed)
        })
        .map_err(|e| format!("{}: the upload failed after {} bytes: {e}", path.display(), done_of(done)))?;
        sent += item.size;
        done.store(sent, Ordering::Relaxed);
        let after = hx::read_action(&mut s).map_err(|e| format!("{e}"))?;
        if after != hx::ACTION_NEXT {
            return Err(format!("the server answered {after:?} after {}, not 00 03", path.display()));
        }
    }
    done.store(total, Ordering::Relaxed);
    let _ = s.shutdown(Shutdown::Write);
    Ok(())
}

/// Turn the run's result into the one terminal event, and wake the UI.
///
/// **Cancelled versus Failed is decided by re-reading the flag and never by
/// looking at the message.** `Download::stream_to` surfaces the sink's own
/// cancel error as a `FileError::Conn(ConnError::Io(_))`, and a link that died
/// on its own arrives in the same shape with a platform string in it; deciding
/// between them on the text would be deciding on `strerror(4)`. This is `_download_worker`'s `t.cancel.is_set()`, which asks
/// the same question of the same flag.
fn finish(
    id: TransferId,
    outcome: Result<(), String>,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) {
    let bytes = done.load(Ordering::Relaxed);
    let what = match outcome {
        Ok(()) => TransferEvent::Done { bytes },
        Err(_) if cancel.load(Ordering::Relaxed) => TransferEvent::Cancelled { bytes },
        Err(why) => TransferEvent::Failed {
            why: text::clip(&why, WHY_MAX),
            bytes,
        },
    };
    // A closed receiver means the client is going away; there is nobody left to
    // tell and nothing to do about it.
    let _ = out.send(XferMsg { id, what });
    waker.wake();
}

fn spawn_failed(id: TransferId, e: &io::Error, out: &Sender<XferMsg>, waker: &Waker) {
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Failed {
            why: text::clip(&format!("cannot start a thread for this transfer: {e}"), WHY_MAX),
            bytes: 0,
        },
    });
    waker.wake();
}

/// The sink every downloaded byte passes through: the progress counter and the
/// cancel check, in that order and in one place.
///
/// It sits **outside** the [`BufWriter`], so the count is bytes accepted from
/// the decoder rather than bytes the buffer happened to have flushed, and a
/// cancel is noticed on the first 64 KiB slice rather than on the first 8 KiB
/// flush.
///
/// # Why the cancel error is NOT `ErrorKind::Interrupted`
///
/// The app contract's §2.4 asks for `io::Error::new(ErrorKind::Interrupted,
/// "cancelled")`, and that one kind is the single kind this sink must never
/// return. `Download::stream_to` writes through `files::emit`, which calls
/// `Write::write_all`, and **`write_all` is documented to retry on
/// `ErrorKind::Interrupted` and to return only on any other kind** — that is
/// what `Interrupted` *means* to `std::io`. Returning it here does not stop a
/// cancelled download: it spins `write_all` in a tight loop that re-reads a
/// flag which is already `true`, pegs a core, never touches the socket again,
/// and never ends. `Transfer::cancel`'s socket shutdown cannot rescue it,
/// because the thread is no longer reading the socket, and neither can
/// `TRANSFER_TIMEOUT`, because there is no syscall left to time out.
///
/// It was found by `the_sink_counts_what_it_took_and_stops_when_cancelled`,
/// which under `Interrupted` did not fail — it *hung*, and took the live
/// cancel test with it: `a_cancelled_download_stops_quickly_and_leaves_a_part
/// _file` sat there until its deadline. `a_cancelled_sink_returns_rather_than
/// _spinning` is the bounded version, so a regression here is a failure with a
/// sentence attached rather than a stalled `cargo test`. Live, with
/// `io::Error::other`, a 16 MiB download cancels **2.99 ms** after the button
/// (`captures/rust10/transfers-live.txt`).
///
/// `io::Error::other` propagates on the first write, which is what the rest of
/// §2.4 already assumed — the thread decides `Cancelled` versus `Failed` by
/// re-reading the flag and never by looking at the error, so the kind was
/// never load-bearing for anything except this.
struct Sink<W: Write> {
    inner: W,
    done: Arc<AtomicU64>,
    cancel: Arc<AtomicBool>,
    pause: Arc<AtomicBool>,
    n: u64,
}

/// How long the block loop sleeps between checks while parked.
///
/// Short enough that Cancel feels immediate and long enough that a paused
/// transfer is not a spin: a paused thread wakes eight times a second and does
/// two atomic loads.
const PAUSE_TICK: std::time::Duration = std::time::Duration::from_millis(125);

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // Checked before the write and not after: a cancel that arrives during
        // a stalled disk should not also commit one more block first.
        //
        // NEVER `ErrorKind::Interrupted` — see this struct's doc. `write_all`
        // retries that kind and only that kind, so it would turn a cancel into
        // an unkillable spin.
        if self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("the transfer was cancelled"));
        }
        // **A pause parks here**, in the one place the loop already stops to
        // ask a question. §7.4 has no pause on the wire — nothing is sent and
        // the link stays open — so what a pause actually is, is this thread
        // declining to read the next block.
        //
        // Cancel is re-checked every tick, so a paused transfer can still be
        // cancelled; without that, pausing would make Cancel do nothing and the
        // only way out would be closing the client.
        //
        // **The hazard, stated where it is created**: a pause holds the §7.4
        // socket open and a server is free to time it out. A resumed transfer
        // that finds the link gone reports it as any other failure would, and
        // there is nothing this client can do about it — the protocol offers no
        // keep-alive on a transfer link.
        while self.pause.load(Ordering::Relaxed) {
            if self.cancel.load(Ordering::Relaxed) {
                return Err(io::Error::other("the transfer was cancelled"));
            }
            std::thread::sleep(PAUSE_TICK);
        }
        let n = self.inner.write(buf)?;
        self.n += n as u64;
        self.done.store(self.n, Ordering::Relaxed);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        // Deliberately does NOT check the flag: a cancelled download still
        // flushes what it already took, so the `.part` file on disk matches the
        // number the window last showed.
        self.inner.flush()
    }
}

#[allow(clippy::too_many_arguments)]
fn run_download(
    link: &Link,
    remote: &[String],
    local: &Path,
    double_encrypt: bool,
    id: TransferId,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    pause: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled before the link was opened".to_string());
    }
    let part = part_path(local);
    // Before the socket, for `kdx-cli`'s reason.
    if let Some(dir) = part.parent() {
        if !dir.as_os_str().is_empty() {
            fs::create_dir_all(dir)
                .map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
        }
    }

    let mut dl = files::start_download(
        &link.host,
        link.port,
        &link.master,
        link.user_id,
        remote,
        double_encrypt,
    )
    .map_err(|e| format!("cannot start the download: {e}"))?;

    // Taken on this thread, before the data loop, and sent up: this is the
    // handle `Transfer::cancel` shuts down. `try_clone` is a `dup(2)`, so it
    // shares the socket's options — including the `TRANSFER_TIMEOUT` that
    // `connect_transfer` left on both directions.
    let sock = dl
        .conn
        .try_clone_stream()
        .map_err(|e| format!("cannot duplicate the transfer socket: {e}"))?;
    let size = dl.meta.size;
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Started { size, sock },
    });
    waker.wake();

    let file = File::create(&part).map_err(|e| format!("cannot create {}: {e}", part.display()))?;
    let mut sink = Sink {
        inner: BufWriter::new(file),
        done: Arc::clone(done),
        cancel: Arc::clone(cancel),
        pause: Arc::clone(pause),
        n: 0,
    };
    // `stream_to`, never `next_chunk`: see the module doc. One 64 KiB buffer,
    // whatever the file is.
    let streamed = dl.stream_to(&mut sink);
    let flushed = sink.flush();
    drop(sink);
    let _ = dl.conn.shutdown();

    streamed.map_err(|e| format!("the transfer failed after {} bytes: {e}", dl.done()))?;
    flushed.map_err(|e| format!("cannot write to {}: {e}", part.display()))?;
    if !dl.complete() {
        return Err(format!(
            "the server sent {} of the {size} bytes it promised and then stopped; there is no \
             download resume in this protocol (§7.4), so Retry fetches it again",
            dl.done()
        ));
    }
    // Only now does the destination exist, and when it does it is complete.
    fs::rename(&part, local).map_err(|e| {
        format!(
            "the file arrived but {} could not be renamed to {}: {e}",
            part.display(),
            local.display()
        )
    })?;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_upload(
    link: &Link,
    dest: &[String],
    local: &Path,
    id: TransferId,
    done: &Arc<AtomicU64>,
    cancel: &Arc<AtomicBool>,
    out: &Sender<XferMsg>,
    waker: &Waker,
) -> Result<(), String> {
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled before the link was opened".to_string());
    }
    let meta: Metadata =
        fs::metadata(local).map_err(|e| format!("cannot read {}: {e}", local.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a file", local.display()));
    }
    let size = meta.len();
    check_upload_size(size)?;
    let name = local
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| format!("{} has no file name to upload it under", local.display()))?
        .to_string();

    let dest_refs: Vec<&str> = dest.iter().map(String::as_str).collect();
    let mut req = UploadRequest::new(&dest_refs, &name, size);
    // The local file's own times, not "now". `UploadRequest::new` documents the
    // divergence it makes and invites this one.
    if let Some(ms) = kdx_mtime(&meta) {
        req.created = ms;
        req.modified = ms;
    }

    let mut up = files::start_upload(&link.host, link.port, &link.master, link.user_id, &req)
        .map_err(|e| format!("cannot start the upload: {e}"))?;
    let sock = up
        .conn
        .try_clone_stream()
        .map_err(|e| format!("cannot duplicate the transfer socket: {e}"))?;
    let offset = up.offset;
    // Seeded from the 416 so the bar starts where the server already is. This
    // is the resume, and it is the whole of it (§7.4).
    done.store(offset, Ordering::Relaxed);
    let _ = out.send(XferMsg {
        id,
        what: TransferEvent::Started { size, sock },
    });
    waker.wake();

    // The two copies §2.5 names, each dropped the instant it stops being
    // needed. `read` then `split_off` then `encode_message` peaks at
    // `2 * size + round16 slack`; after the two `drop`s below only the frame is
    // resident, which is what the socket loop needs.
    let mut data = fs::read(local).map_err(|e| format!("cannot read {}: {e}", local.display()))?;
    if data.len() as u64 != size {
        // The 415 already declared `size`. A file that changed underneath us
        // cannot be sent under that declaration, and sending a frame whose
        // length disagrees with the header is the shape the vendor server kills
        // a connection over.
        return Err(format!(
            "{} changed while it was being sent: the 415 declared {size} bytes and the file is \
             now {}",
            local.display(),
            data.len()
        ));
    }
    let body = data.split_off(offset.min(size) as usize);
    drop(data);
    let body_len = body.len();

    // **The data 417 is sent even when there is nothing left to put in it, and
    // that is measured rather than assumed.** §7.4 ends a file with a
    // zero-length 417, which is what `Upload::finish` sends, so it reads as
    // though an empty body here would be sending the terminator twice — once
    // as the data and once as the end — and skipping it looks like the tidier
    // thing to do. It is not: with the data frame skipped for a zero-byte
    // file, the vendor's own 1.620 server never answers the 418 at all and the
    // upload dies on `TRANSFER_TIMEOUT` with `EAGAIN`. Measured, in both
    // directions, against `docker/vendor_server.sh`; the run is in
    // `captures/rust10/transfers-live-upload.txt`. So a 417 run is *always*
    // one data frame and then a terminator, and a zero-byte file sends an
    // empty one of each.
    let frame = up.conn.encode_message(op::UPLOAD_D, &body);
    drop(body);

    // §7.4: **one** 417 however large the file is; the slicing happens at the
    // socket and never at the frame. A second non-empty 417 is parsed by the
    // server as a framed message over a raw stream and kills the connection.
    let mut written = 0usize;
    for part in frame.chunks(UPLOAD_SLICE) {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".to_string());
        }
        up.conn
            .write_all(part)
            .map_err(|e| format!("the upload failed after {} bytes: {e}", done_of(done)))?;
        written += part.len();
        // The frame is a §3 header, the body, and the §3.2 tail padding. Only
        // the middle is file bytes, so the header is subtracted and the result
        // is clamped to the body: a progress bar that ran past 100% on the
        // padding would be the one visible lie this loop could tell.
        let sent = written.saturating_sub(HEADER_LEN).min(body_len) as u64;
        done.store(offset + sent, Ordering::Relaxed);
    }
    if cancel.load(Ordering::Relaxed) {
        return Err("cancelled".to_string());
    }
    // The terminating zero-length 417 and the 418 that answers it.
    up.finish()
        .map_err(|e| format!("the server refused the finished upload: {e}"))?;
    done.store(size, Ordering::Relaxed);
    let _ = up.conn.shutdown();
    Ok(())
}

fn done_of(done: &Arc<AtomicU64>) -> u64 {
    done.load(Ordering::Relaxed)
}

/// A file's modification time as a KDX timestamp (§6.3), or `None` on a
/// platform or filesystem that has none.
fn kdx_mtime(meta: &Metadata) -> Option<u64> {
    let t: SystemTime = meta.modified().ok()?;
    let unix_ms = match t.duration_since(UNIX_EPOCH) {
        Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
        // A file stamped before 1970. `unix_ms_to_kdx` saturates at 0, which is
        // the protocol's "no timestamp", so this stays honest either way.
        Err(e) => -i64::try_from(e.duration().as_millis()).unwrap_or(i64::MAX),
    };
    Some(unix_ms_to_kdx(unix_ms))
}

// =============================================================================
// Tests
// =============================================================================
//
// The pure half only. Everything that needs a §7.4 peer is in
// `tests/transfers.rs`, which drives a real `kdxd` from this tree — a public
// KDX server is read-only and is never a test target for anything in this
// slice.

#[cfg(test)]
mod tests {
    use super::*;
    // Only the tests name a kind now: the sink deliberately does not build one
    // by hand any more (see `Sink`'s doc), and `io::Error::other` names its own.
    use std::io::ErrorKind;

    #[test]
    fn human_size_is_the_pythons() {
        assert_eq!(human_size(0), "0B");
        assert_eq!(human_size(1023), "1023B");
        assert_eq!(human_size(1024), "1.0K");
        assert_eq!(human_size(4096), "4.0K");
        assert_eq!(human_size(65537), "64.0K");
        assert_eq!(human_size(200003), "195.3K");
        assert_eq!(human_size(1 << 20), "1.0M");
        assert_eq!(human_size(1 << 30), "1.0G");
        // Capped at G on purpose, as the Python is.
        assert_eq!(human_size(3 << 40), "3072.0G");
    }

    #[test]
    fn the_upload_ceiling_is_checked_at_the_boundary_and_says_why() {
        assert!(check_upload_size(0).is_ok());
        assert!(check_upload_size(UPLOAD_MAX_RESIDENT - 1).is_ok());
        assert!(check_upload_size(UPLOAD_MAX_RESIDENT).is_ok());
        let e = check_upload_size(UPLOAD_MAX_RESIDENT + 1).expect_err("one byte over");
        // The number alone would read as an arbitrary limit. The reason is the
        // half that stops somebody raising it.
        assert!(e.contains("twice"), "{e}");
        assert!(e.contains("one frame"), "{e}");
        assert!(e.contains("64.0M"), "{e}");
    }

    #[test]
    fn a_download_target_is_a_leaf_and_nothing_else() {
        let dir = Path::new("/tmp/KDX-Downloads");
        assert_eq!(
            download_target(dir, "hello.txt").expect("an ordinary name"),
            dir.join("hello.txt")
        );
        // §7.3's own example, and the family it belongs to.
        for bad in ["", ".", "..", "a/b", "../../.ssh/authorized_keys", "a\\b", "a\0b"] {
            assert!(
                download_target(dir, bad).is_err(),
                "{bad:?} must not be joinable"
            );
        }
        // A 300-character leaf cannot have come off a listing: §6.3 declares a
        // name with a u8.
        assert!(download_target(dir, &"a".repeat(300)).is_err());
        assert!(download_target(dir, &"a".repeat(255)).is_ok());
        // A colon is an ordinary character on a Unix filesystem.
        assert_eq!(download_target(dir, "a:b").is_ok(), !cfg!(windows));
    }

    #[test]
    fn the_partial_file_is_beside_the_destination_and_cannot_be_it() {
        let p = part_path(Path::new("/tmp/dl/report.pdf"));
        assert_eq!(p, PathBuf::from("/tmp/dl/report.pdf.part"));
        assert_ne!(p, PathBuf::from("/tmp/dl/report.pdf"));
        // A name with no extension gets one all the same.
        assert_eq!(part_path(Path::new("x")), PathBuf::from("x.part"));
    }

    #[test]
    fn a_fraction_is_clamped_and_a_finished_transfer_is_exactly_one() {
        let mut t = Transfer::new(
            1,
            1,
            Dir::Down,
            "hello.txt".to_string(),
            vec!["hello.txt".to_string()],
            PathBuf::from("/tmp/hello.txt"),
            0,
        );
        // A zero-length file divides by nothing rather than by zero.
        assert_eq!(t.fraction(), 0.0);
        assert!(t.running());
        t.size = 200;
        t.done.store(50, Ordering::Relaxed);
        assert!((t.fraction() - 0.25).abs() < 1e-6);
        // A server that sent more than it promised still draws a full bar.
        t.done.store(1_000, Ordering::Relaxed);
        assert_eq!(t.fraction(), 1.0);
        t.phase = Phase::Done;
        t.done.store(0, Ordering::Relaxed);
        assert_eq!(t.fraction(), 1.0);
        assert!(!t.running());
    }

    #[test]
    fn cancel_sets_the_flag_and_moves_the_phase_once() {
        let mut t = Transfer::new(
            7,
            1,
            Dir::Up,
            "x".to_string(),
            Vec::new(),
            PathBuf::from("/tmp/x"),
            10,
        );
        assert!(!t.cancelled());
        t.cancel();
        assert!(t.cancelled());
        assert_eq!(t.phase, Phase::Cancelled);
        // A cancel after the fact must not rewrite a terminal phase: a transfer
        // that already failed did not become cancelled because somebody
        // pressed the button afterwards.
        t.phase = Phase::Failed("gone".to_string());
        t.cancel();
        assert_eq!(t.phase, Phase::Failed("gone".to_string()));
    }

    #[test]
    fn restart_replaces_the_shared_state_rather_than_resetting_it() {
        let mut t = Transfer::new(
            9,
            1,
            Dir::Down,
            "x".to_string(),
            Vec::new(),
            PathBuf::from("/tmp/x"),
            100,
        );
        let old_done = t.counter();
        let old_cancel = t.cancel_flag();
        t.done.store(60, Ordering::Relaxed);
        t.cancel();
        t.restart();
        assert_eq!(t.phase, Phase::Opening);
        assert_eq!(t.done_now(), 0);
        assert!(!t.cancelled());
        // The previous attempt's thread still sees its own cancel and its own
        // counter, so it cannot be un-cancelled and cannot move this bar.
        assert!(old_cancel.load(Ordering::Relaxed));
        old_done.store(99, Ordering::Relaxed);
        assert_eq!(t.done_now(), 0);
    }

    #[test]
    fn started_after_a_cancel_does_not_resurrect_the_transfer() {
        let mut t = Transfer::new(
            3,
            1,
            Dir::Down,
            "x".to_string(),
            Vec::new(),
            PathBuf::from("/tmp/x"),
            0,
        );
        t.cancel();
        // The socket arrives from a thread that had not seen the flag yet.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let sock = TcpStream::connect(listener.local_addr().expect("addr")).expect("connect");
        let _accepted = listener.accept().expect("accept");
        t.apply(TransferEvent::Started { size: 40, sock });
        assert_eq!(t.phase, Phase::Cancelled);
        assert_eq!(t.size, 40);
    }

    /// A cancelled sink must **return**, and the proof has to be bounded.
    ///
    /// `Write::write_all` retries `ErrorKind::Interrupted` for ever, so the
    /// obvious version of this test does not fail when the sink returns that
    /// kind — it hangs, which is worse: `cargo test` sits there and the run
    /// never finishes. The write therefore happens on its own thread with a
    /// deadline, so the regression is a failure with a sentence attached
    /// rather than a stalled build. This is the shape of the bug that was
    /// actually shipped here; see [`Sink`]'s doc.
    #[test]
    fn a_cancelled_sink_returns_rather_than_spinning() {
        let cancel = Arc::new(AtomicBool::new(true));
        let (tx, rx) = std::sync::mpsc::channel();
        let flag = Arc::clone(&cancel);
        thread::spawn(move || {
            let mut sink = Sink {
                inner: Vec::new(),
                done: Arc::new(AtomicU64::new(0)),
                cancel: flag,
                pause: Arc::new(AtomicBool::new(false)),
                n: 0,
            };
            let _ = tx.send(sink.write_all(&[0u8; 100]).map_err(|e| e.kind()));
        });
        match rx.recv_timeout(std::time::Duration::from_secs(5)) {
            Ok(Err(kind)) => assert_ne!(kind, ErrorKind::Interrupted),
            Ok(Ok(())) => panic!("a cancelled sink accepted the write"),
            Err(_) => panic!(
                "write_all never came back: the sink is returning a kind write_all retries,                  which is a cancel that spins a core instead of stopping a transfer"
            ),
        }
    }

    #[test]
    fn the_sink_counts_what_it_took_and_stops_when_cancelled() {
        let done = Arc::new(AtomicU64::new(0));
        let cancel = Arc::new(AtomicBool::new(false));
        let mut sink = Sink {
            inner: Vec::new(),
            done: Arc::clone(&done),
            cancel: Arc::clone(&cancel),
            pause: Arc::new(AtomicBool::new(false)),
            n: 0,
        };
        sink.write_all(&[0u8; 100]).expect("a plain write");
        assert_eq!(done.load(Ordering::Relaxed), 100);
        cancel.store(true, Ordering::Relaxed);
        let e = sink.write_all(&[0u8; 100]).expect_err("cancelled");
        // **This assertion is the regression guard, not a detail.** `write_all`
        // retries `ErrorKind::Interrupted` for ever, so a sink that returned it
        // would never come back from this line at all — which is how the bug
        // was found: this test hung rather than failed.
        assert_ne!(
            e.kind(),
            ErrorKind::Interrupted,
            "write_all retries Interrupted for ever; a cancel must propagate"
        );
        assert!(e.to_string().contains("cancelled"), "{e}");
        // The count did not move, and a flush still works: the bytes already
        // taken reach the `.part` file so it matches what the window showed.
        assert_eq!(done.load(Ordering::Relaxed), 100);
        sink.flush().expect("a flush is not cancelled");
        assert_eq!(sink.inner.len(), 100);
    }

    #[test]
    fn the_resume_note_says_which_direction_resumes() {
        let mk = |dir| Transfer::new(1, 1, dir, String::new(), Vec::new(), PathBuf::new(), 0);
        assert!(mk(Dir::Up).resume_note().contains("continues"));
        assert!(mk(Dir::Down).resume_note().contains("restarts"));
        // A Hotline download is the one that continues (§9.4's 203).
        let mut hl = mk(Dir::Down);
        hl.resumable = true;
        assert!(hl.resume_note().contains("continues"));
    }

    /// A resumed Hotline download: the `.part` is appended to, the counter
    /// starts at the offset, and the container's DATA size is the whole
    /// fork of which only the rest arrives (§9.4, Mobius `DownloadHandler`).
    #[test]
    fn a_resumed_hotline_download_appends_to_the_part_file() {
        use hotline_proto::files::InfoFork;
        use std::io::Read;

        let dir = std::env::temp_dir().join(format!("kdx-gui-resume-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("a temp dir");
        let local = dir.join("song.txt");
        fs::write(part_path(&local), b"0123").expect("the partial file");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("addr").port();
        let server = thread::spawn(move || {
            let (mut c, _) = listener.accept().expect("accept");
            let mut hdr = [0u8; 16];
            c.read_exact(&mut hdr).expect("the HTXF header");
            assert_eq!(&hdr[..4], b"HTXF");
            let info = InfoFork::new(b"song.txt", *b"TEXT", *b"ttxt", 0);
            hotline_net::transfer::write_prefix(&mut c, &info, 10).expect("the container");
            c.write_all(b"456789").expect("the rest of the data");
            // No MACR header on a resume; the server just closes.
        });

        let (tx, rx) = std::sync::mpsc::channel();
        let done = Arc::new(AtomicU64::new(0));
        let outcome = run_hotline_download(
            "127.0.0.1",
            port,
            7,
            0,
            10,
            0,
            &local,
            Some(4),
            1,
            &done,
            &Arc::new(AtomicBool::new(false)),
            &Arc::new(AtomicBool::new(false)),
            &tx,
            &Waker::default(),
        );
        server.join().expect("the fake server");
        assert_eq!(outcome, Ok(()));
        assert_eq!(fs::read(&local).expect("the file"), b"0123456789");
        assert!(!part_path(&local).exists(), "the .part was renamed away");
        assert_eq!(done.load(Ordering::Relaxed), 10);
        match rx.try_recv() {
            Ok(XferMsg { what: TransferEvent::Started { size, .. }, .. }) => assert_eq!(size, 10, "the whole fork"),
            other => panic!("{other:?}"),
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// A queued transfer waits through read timeouts for its first byte,
    /// and a cancel ends the wait at the next one.
    #[test]
    fn a_queued_download_waits_for_its_first_byte_and_a_cancel_ends_the_wait() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("addr");
        let server = thread::spawn(move || {
            let (mut a, _) = listener.accept().expect("accept");
            thread::sleep(std::time::Duration::from_millis(150));
            a.write_all(b"F").expect("the first byte");
            let (_b, _) = listener.accept().expect("accept the second");
            thread::sleep(std::time::Duration::from_millis(300));
        });
        // Three read timeouts of silence, then a byte: still Ok.
        let s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(std::time::Duration::from_millis(40))).unwrap();
        assert_eq!(wait_for_first_byte(&s, &Arc::new(AtomicBool::new(false)), 3), Ok(()));
        // Cancelled while queued: out at the next timeout, not at the byte.
        let s2 = TcpStream::connect(addr).expect("connect");
        s2.set_read_timeout(Some(std::time::Duration::from_millis(40))).unwrap();
        let cancel = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&cancel);
        thread::spawn(move || {
            thread::sleep(std::time::Duration::from_millis(60));
            flag.store(true, Ordering::Relaxed);
        });
        let t0 = std::time::Instant::now();
        assert_eq!(wait_for_first_byte(&s2, &cancel, 1), Err("cancelled".to_string()));
        assert!(t0.elapsed() < std::time::Duration::from_millis(250), "{:?}", t0.elapsed());
        server.join().expect("the fake server");
    }

    /// The offset in the 202 is a promise about the `.part`; one that no
    /// longer holds is refused before a byte is asked for.
    #[test]
    fn a_resume_whose_part_file_changed_is_refused_before_connecting() {
        let dir = std::env::temp_dir().join(format!("kdx-gui-resume-bad-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("a temp dir");
        let local = dir.join("song.txt");
        fs::write(part_path(&local), b"01").expect("the partial file");
        let (tx, _rx) = std::sync::mpsc::channel();
        let outcome = run_hotline_download(
            "127.0.0.1",
            1,
            7,
            0,
            0,
            0,
            &local,
            Some(4),
            1,
            &Arc::new(AtomicU64::new(0)),
            &Arc::new(AtomicBool::new(false)),
            &Arc::new(AtomicBool::new(false)),
            &tx,
            &Waker::default(),
        );
        let why = outcome.expect_err("a refusal");
        assert!(why.contains("holds 2 bytes, not the 4"), "{why}");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(Dir::Down.arrow(), "\u{2193}");
        assert_eq!(Dir::Up.arrow(), "\u{2191}");
    }
}
