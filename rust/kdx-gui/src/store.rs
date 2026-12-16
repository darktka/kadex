//! `~/.kdx`: the settings file, the conversation logs, and the escaping the
//! address book's file is written with.
//!
//! Ported from `impl/kdxlog.py` (the log, `safe_name` and the line format) and
//! from `impl/kdx_gui.py`'s `load_identity` / `save_identity` / `history_dir`
//! (what is remembered between runs).
//!
//! # Three deliberate divergences, each with its reason
//!
//! **The directory is `~/.kdx`, not the Python's `~/.kdxui`.** App contract §4.
//! The format of what is inside it is `kdxlog.py`'s exactly, so a directory
//! copied or symlinked from one to the other is readable by both; the name is
//! the client's, and this client is `kdx-gui`.
//!
//! **The settings file is `key = value` lines, not JSON.** `rust/README.md`'s
//! rule is that this tree ships no parser it does not need, and the two vendor
//! JSON tables already became `.bin` for that reason. Six keys do not justify a
//! JSON parser, and a file a person can fix in a text editor after a bad edit
//! is worth more here than a schema.
//!
//! **The timestamp is UTC with a `Z`.** `kdxlog.py` writes local time. A
//! timezone database is a dependency this tree does not have; `kdx-cli`'s
//! `iso()` already made the same call for the same reason. See
//! [`crate::text::iso`].
//!
//! # Nothing here ever raises
//!
//! `Log.append`'s own rule — *"Never raises: a log must not break a chat"* — is
//! this whole module's. Every function returns a value rather than a `Result`,
//! and a disk that is full, read-only or missing costs you the history and not
//! the conversation. The one place that is *not* silent is
//! [`Settings::save`], which hands back an error string so the client can say
//! `settings save failed: …` in its status line, exactly as `save_identity`
//! does.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use kdx_ui::theme::Color;

use crate::text;

// =============================================================================
// Where things live
// =============================================================================

/// The client's own directory. `$HOME/.kdx`.
///
/// `$HOME` and not a platform config directory: the Python uses
/// `os.path.expanduser("~")`, `kdx-cli` has no state at all, and a dotted
/// directory in the home folder is what a person who has used a BBS client
/// before will look for. On Windows `%USERPROFILE%` is read, since std has no
/// `expanduser`; if neither is set the current directory is used, which keeps
/// a client started from a stripped environment working rather than silently
/// losing every setting.
pub fn kdx_dir() -> PathBuf {
    if let Some(p) = ROOT.with(|r| r.borrow().clone()) {
        return p;
    }
    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."));
    home.join(".kdx")
}

thread_local! {
    /// An override for [`kdx_dir`].
    ///
    /// **Thread-local, and that is the point.** A test that writes a settings
    /// file, an address book or a conversation log must not write into the
    /// person's real `~/.kdx` — and the goldens must not *read* from it either,
    /// since a picture whose content depends on what happens to be on the
    /// machine is not a golden. The test harness runs one test per thread and
    /// each one wants its own directory, so a process-wide override would be
    /// the wrong shape and an environment variable would be a data race
    /// between threads.
    ///
    /// Every read of this happens on the UI thread — a session worker never
    /// touches this module — so there is no thread this could be set on and
    /// read from another.
    ///
    /// The client itself never calls [`set_root`]. It is also the seam a
    /// `--home PATH` flag would attach to.
    static ROOT: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
}

/// Point this thread's `~/.kdx` somewhere else. See [`ROOT`].
pub fn set_root(dir: Option<PathBuf>) {
    ROOT.with(|r| *r.borrow_mut() = dir);
}

/// `~/.kdx/settings.conf`.
pub fn settings_path() -> PathBuf {
    kdx_dir().join("settings.conf")
}

/// `~/.kdx/addressbook.tsv`.
pub fn book_path() -> PathBuf {
    kdx_dir().join("addressbook.tsv")
}

/// `~/.kdx/icon.blk` — the user icon, as the **§6.1 block itself**.
///
/// # Why a file of its own, and not a line in `settings.conf`
///
/// A §6.1 icon is an indexed 32x32 bitmap: a version byte, a palette of up to
/// 256 RGB triples and 512 or 1024 bytes of packed indices — about 1.8 kB of
/// binary at its largest. `settings.conf` is `key = value` lines that a person
/// is expected to be able to fix in a text editor after a bad edit (see this
/// module's header), and 1.8 kB of base64 on one of them destroys that property
/// for the six keys that still deserve it. Two kinds of data, two files, and
/// the same split `windows.tsv` is on the other side of.
///
/// # Why the BLOCK and not the picture the person picked
///
/// The alternative was an `icon = <path>` line pointing at the original PNG,
/// which is what an earlier comment in `identity.rs` proposed. It is worse in
/// three ways that all have the same shape — *the file is somebody else's*:
///
/// * a picture moved, renamed or deleted between runs silently loses the icon,
///   and the person is never told which of their three hundred files it was;
/// * it re-runs [`crate::icon::load`] — a PNG decoder — over a file this client
///   did not choose, **on every start**, where a failure is now a startup
///   failure rather than a click that says why;
/// * it re-quantises, so an icon can change appearance between runs because a
///   library did.
///
/// The block is what actually goes on the wire in a 100 Set Identity, it is
/// bounded and self-describing, and reading it back is
/// [`kdx_net::messages::parse_icon_block`] — a parser this tree already owns and
/// tests against captured blocks. Writing what you send is also the only shape
/// in which "what is stored" and "what other people see" cannot drift apart.
///
/// `.blk` and not `.bin`: `kdx-proto`'s `.bin` tables are generated data that
/// nothing but this tree writes, and a name that says *block* says which block.
pub fn icon_path() -> PathBuf {
    kdx_dir().join("icon.blk")
}

/// `~/.kdx/appearances` — where `.hap` theme files live.
///
/// The Python uses `~/.kdxui/appearances`, under the toolkit's own directory
/// rather than the client's. This puts it under `~/.kdx` with everything else,
/// because `kdx-ui` knows nothing about KDX and a toolkit that owned a
/// directory in somebody's home would be the one place it did.
pub fn appearances_dir() -> PathBuf {
    kdx_dir().join("appearances")
}

/// `~/.kdx/history`.
pub fn history_dir() -> PathBuf {
    kdx_dir().join("history")
}

/// Which folder a server's history lives in.
///
/// **The ADDRESS, not the announced name** — `kdx_gui.py::history_key`, ported
/// with its reason: a server can rename itself at any time (105 carries
/// whatever the operator typed), and keying on that would move the history to a
/// new folder and lose everything said before the rename. The name is for
/// reading; the address is for filing.
///
/// Two servers behind one address are one file, which is the same answer the
/// Python gives and is right for the same reason: the address is the thing that
/// is stable.
pub fn history_key(host: &str, port: u16) -> String {
    format!("{host}_{port}")
}

/// A file name from a server address or a room name.
///
/// `kdxlog.py::safe_name`, ported verbatim including the 60-character cap and
/// the fallback, so that the two clients name the same file the same way and a
/// directory written by one can be read by the other.
///
/// The cap is applied **after** the substitution, as the Python's is, and it
/// counts characters rather than bytes — a room named in Japanese would
/// otherwise be cut inside a character.
pub fn safe_name(s: &str) -> String {
    let src = if s.is_empty() { "unknown" } else { s };
    let mapped: String = src
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let cut: String = mapped.chars().take(60).collect();
    if cut.is_empty() {
        "unknown".to_string()
    } else {
        cut
    }
}

// =============================================================================
// The log
// =============================================================================

/// What kind of line this is. `kdxlog.py`'s three `KIND_*` constants, and the
/// strings on the wire of the file are theirs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LogKind {
    /// Somebody said something.
    Msg,
    /// A `/me`. Nothing writes one yet; the column exists because the Python's
    /// does and a reader that met an unknown kind would be the alternative.
    Act,
    /// Our own notice: joins, parts, disconnections, server errors.
    Note,
}

impl LogKind {
    pub fn as_str(self) -> &'static str {
        match self {
            LogKind::Msg => "msg",
            LogKind::Act => "act",
            LogKind::Note => "sys",
        }
    }

    /// The reverse, for reading a file back. An unknown kind reads as
    /// [`LogKind::Msg`]: a line somebody can read is better than a dropped one,
    /// and a future version of either client may write a kind this one has
    /// never heard of.
    pub fn parse(s: &str) -> LogKind {
        match s {
            "act" => LogKind::Act,
            "sys" => LogKind::Note,
            _ => LogKind::Msg,
        }
    }
}

/// One line as it was read back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// The stamp exactly as the file has it — not parsed, because nothing here
    /// needs it as a number and a file written by the Python carries LOCAL time
    /// with no zone on it, which cannot be turned into an instant honestly.
    pub when: String,
    pub kind: LogKind,
    pub who: String,
    pub text: String,
}

/// One append-only file: a room, or one person's messages.
///
/// `kdxlog.py::Log`. The path is fixed at construction and the directory is
/// made then, so an append is one `open`/`write` and cannot fail for want of a
/// folder.
pub struct Log {
    path: PathBuf,
}

impl Log {
    /// `<dir>/<safe(server)>/<safe(target)>.log`.
    pub fn new(dir: &Path, server: &str, target: &str) -> Log {
        let path = dir
            .join(safe_name(server))
            .join(format!("{}.log", safe_name(target)));
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        Log { path }
    }

    /// The file this writes to, for a test and for the History window (§9).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write one message. Returns whether it landed; **never raises**.
    ///
    /// `ISO8601 \t kind \t who \t text`, with tabs, newlines and carriage
    /// returns in the text replaced by spaces — `kdxlog.py::Log.append`, whose
    /// four-field line is what makes the file greppable and sortable. A `who`
    /// with a tab in it would break the column count, so it is scrubbed the
    /// same way the text is; the Python only scrubs the text, and a nickname
    /// with a tab in it is a nickname a server will accept.
    pub fn append(&self, who: &str, text: &str, kind: LogKind, when: i64) -> bool {
        let line = format!(
            "{}\t{}\t{}\t{}\n",
            text::iso(when),
            kind.as_str(),
            scrub(who),
            scrub(text)
        );
        match fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            Ok(mut f) => f.write_all(line.as_bytes()).is_ok(),
            Err(_) => false,
        }
    }

    /// The last `count` messages, oldest first. An unreadable or absent file is
    /// an empty history, not an error.
    pub fn tail(&self, count: usize) -> Vec<Entry> {
        let all = self.all();
        let skip = all.len().saturating_sub(count);
        all.into_iter().skip(skip).collect()
    }

    /// Everything in the file, oldest first.
    ///
    /// Read whole rather than streamed, and `from_utf8_lossy` rather than a
    /// refusal, both for `kdxlog.py`'s reasons: *"a household's worth of chat
    /// is a few megabytes"*, and a byte somebody's editor mangled must not cost
    /// the rest of the file.
    pub fn all(&self) -> Vec<Entry> {
        let Ok(bytes) = fs::read(&self.path) else {
            return Vec::new();
        };
        String::from_utf8_lossy(&bytes)
            .lines()
            .filter_map(split_line)
            .collect()
    }
}

/// One line of a log file, or `None` when it does not have four columns —
/// `kdxlog.py::_split`, whose `split("\t", 3)` puts every remaining tab in the
/// last field.
fn split_line(line: &str) -> Option<Entry> {
    let mut it = line.trim_end_matches(['\r', '\n']).splitn(4, '\t');
    let when = it.next()?;
    let kind = it.next()?;
    let who = it.next()?;
    let text = it.next()?;
    Some(Entry {
        when: when.to_string(),
        kind: LogKind::parse(kind),
        who: who.to_string(),
        text: text.to_string(),
    })
}

/// Tabs and line breaks become spaces, so one message is one line and one line
/// has four columns.
fn scrub(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

// =============================================================================
// The settings file
// =============================================================================

/// What is remembered between runs.
///
/// `kdx_gui.py::DEFAULT_IDENTITY`, minus the one key that is not
/// `key = value` data here:
///
/// * `icon`. The Python's `identity.json` can hold a picture because JSON can;
///   this file cannot, and the icon lives in [`icon_path`] as the §6.1 block
///   itself. That entry's own doc says why at length.
///
/// An unknown key is preserved rather than dropped: see [`Settings::save`]. A
/// settings file written by the Python therefore keeps its `icon = ...` line
/// through a save here, unread and unharmed.
#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    /// The name other people see (100 Set Identity).
    pub name: String,
    /// String 2 of our own record — a status line.
    pub description: String,
    /// Our own two colours (§6.1).
    pub foreground: Color,
    pub background: Color,
    /// Whether to keep `~/.kdx/history` at all. *"Keeping conversations is the
    /// point, but it is still someone's decision to make."*
    pub history: bool,
    /// How large to draw everything. The layouts are fixed pixels, so this
    /// scales the whole coordinate space rather than only the text.
    pub scale: f32,
    /// The `.hap` being worn, as the path it was picked from — `identity`'s
    /// `appearance` key in the Python, which stores the path for the same
    /// reason: the themes worth wearing are the hundred the KDX community made,
    /// and those live wherever the vendor's install put them rather than in any
    /// directory this client owns.
    ///
    /// `None` is the theme the client ships with. A path that has stopped
    /// resolving is **kept**, not quietly dropped: a theme on a volume that is
    /// not mounted today is still the theme somebody chose.
    pub appearance: Option<String>,
    /// Which sound devices voice opens, by **UID** (§9).
    ///
    /// The UID and not the name: two identical headsets give two devices called
    /// the same thing, and a name changes with the system language, so a
    /// setting written against one stops meaning anything. `None` is "whatever
    /// the system calls the default", which is also what an unreadable value
    /// falls back to — a device that is not plugged in today may be tomorrow,
    /// so the setting is kept either way.
    pub voice_input: Option<String>,
    pub voice_output: Option<String>,
    /// The transmit gate (§9.2, §9.3): the mode by name, the sensitivity 0-100.
    pub voice_mode: Option<String>,
    pub voice_sensitivity: u8,
    /// Whether to ask the router to forward the DCC port — the original
    /// client's "Configure UPnP Router for DCC", and on by default there and
    /// here. Somebody who has forwarded the port by hand, or whose router
    /// answers UPnP badly, turns it off and it stays off.
    pub upnp: bool,
    /// Whether to play the short sound effects (`crate::sounds`).
    ///
    /// On by default, as `impl/kdxui/sounds.py`'s `ENABLED` is, and off is a
    /// real answer rather than a shrug: a machine with speakers somebody else
    /// can hear is the ordinary case for a chat client.
    pub sounds: bool,
    /// Lines the file had that this version does not understand, kept verbatim
    /// and written back out. A newer client's settings must survive being
    /// opened by an older one; the alternative is a save that silently deletes
    /// a key somebody's other client depends on.
    unknown: Vec<String>,
}

impl Default for Settings {
    /// `DEFAULT_IDENTITY`: name `kdxui`, black on `#ffcc00`, history on,
    /// scale 1.0. The colours are §6.1's confirmed never-configured pair and
    /// are the same two `kdx_net::messages::DEFAULT_FOREGROUND` carries.
    fn default() -> Settings {
        Settings {
            name: "kdxui".to_string(),
            description: String::new(),
            foreground: Color(0x0000_0000),
            background: Color(0x00FF_CC00),
            history: true,
            scale: 1.0,
            appearance: None,
            voice_input: None,
            voice_output: None,
            voice_mode: None,
            // The vendor's default, observed in its Voice Controls window
            // (§9.3).
            voice_sensitivity: 100,
            upnp: true,
            sounds: true,
            unknown: Vec::new(),
        }
    }
}

impl Settings {
    /// Read `~/.kdx/settings.conf`, falling back to the defaults for anything
    /// missing or unreadable — `load_identity`'s `dict(DEFAULT_IDENTITY)` then
    /// `update`.
    pub fn load() -> Settings {
        Settings::read(&settings_path())
    }

    /// The same, from a named file, which is what a test uses.
    pub fn read(path: &Path) -> Settings {
        let mut s = Settings::default();
        let Ok(bytes) = fs::read(path) else {
            return s;
        };
        for raw in String::from_utf8_lossy(&bytes).lines() {
            let line = raw.trim();
            // `#` starts a comment ANYWHERE a line begins with it, and a blank
            // line is nothing. A `#` mid-line is NOT a comment: a description
            // or a name may legitimately contain one, and there is no escape
            // for it.
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                s.unknown.push(raw.to_string());
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            match k {
                "name" => s.name = v.to_string(),
                "description" => s.description = v.to_string(),
                "foreground" => {
                    if let Some(c) = Color::parse(v) {
                        s.foreground = c;
                    }
                }
                "background" => {
                    if let Some(c) = Color::parse(v) {
                        s.background = c;
                    }
                }
                "history" => s.history = matches!(v, "yes" | "true" | "on" | "1"),
                // An empty value is the KDX default rather than a path of
                // nothing, so `appearance =` with nothing after it reads back
                // as "no theme" instead of as a file that will never open.
                "appearance" => s.appearance = (!v.is_empty()).then(|| v.to_string()),
                "voice_input" => s.voice_input = (!v.is_empty()).then(|| v.to_string()),
                "voice_output" => s.voice_output = (!v.is_empty()).then(|| v.to_string()),
                "voice_mode" => s.voice_mode = (!v.is_empty()).then(|| v.to_string()),
                "voice_sensitivity" => {
                    // Out of range is refused and the default kept, which is
                    // `scale`'s rule and for its reason: a file saying 500 is a
                    // mistake, and clamping it hides the mistake.
                    if let Ok(n) = v.parse::<u8>() {
                        if n <= 100 {
                            s.voice_sensitivity = n;
                        }
                    }
                }
                "upnp" => s.upnp = matches!(v, "yes" | "true" | "on" | "1"),
                "sounds" => s.sounds = matches!(v, "yes" | "true" | "on" | "1"),
                "scale" => {
                    // Refused rather than clamped, and the default kept: a file
                    // saying 30 is a typo for 3.0, and drawing at the maximum
                    // for it hides the mistake. `main.rs` refuses the same
                    // value on the command line for the same reason.
                    if let Ok(n) = v.parse::<f32>() {
                        if n.is_finite()
                            && (kdx_ui::app::MIN_SCALE..=kdx_ui::app::MAX_SCALE).contains(&n)
                        {
                            s.scale = n;
                        }
                    }
                }
                _ => s.unknown.push(raw.to_string()),
            }
        }
        s
    }

    /// Write it back. `Err` carries what to put in the status line, which is
    /// what `save_identity` does with its exception.
    ///
    /// Written on change, not at exit: a client that is killed, or a machine
    /// that loses power, must not lose the text size somebody just picked.
    pub fn save(&self) -> Result<(), String> {
        self.write(&settings_path())
    }

    /// The same, to a named file.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut out = String::new();
        out.push_str("# kdx-gui settings. One `key = value` per line; `#` starts a comment.\n");
        out.push_str("# Deleting this file restores the defaults.\n");
        out.push_str(&format!("name = {}\n", self.name));
        out.push_str(&format!("description = {}\n", self.description));
        out.push_str(&format!("foreground = {}\n", self.foreground.to_hex()));
        out.push_str(&format!("background = {}\n", self.background.to_hex()));
        out.push_str(&format!(
            "history = {}\n",
            if self.history { "yes" } else { "no" }
        ));
        out.push_str(&format!("scale = {}\n", self.scale));
        // Written only when there is one: clearing a theme should leave a file
        // that looks like one that never had a theme, not one with an empty key
        // in it for a reader to wonder about.
        if let Some(a) = &self.appearance {
            out.push_str(&format!("appearance = {a}\n"));
        }
        for (key, value) in [
            ("voice_input", &self.voice_input),
            ("voice_output", &self.voice_output),
            ("voice_mode", &self.voice_mode),
        ] {
            if let Some(v) = value {
                out.push_str(&format!("{key} = {v}\n"));
            }
        }
        out.push_str(&format!("voice_sensitivity = {}\n", self.voice_sensitivity));
        out.push_str(&format!("upnp = {}\n", if self.upnp { "yes" } else { "no" }));
        out.push_str(&format!("sounds = {}\n", if self.sounds { "yes" } else { "no" }));
        for line in &self.unknown {
            out.push_str(line);
            out.push('\n');
        }
        fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))
    }
}


// =============================================================================
// Window geometry
// =============================================================================

/// `~/.kdx/windows.tsv`.
pub fn windows_path() -> PathBuf {
    kdx_dir().join("windows.tsv")
}

/// One window's remembered box: **outer position, client size, logical pixels**.
///
/// Logical and not physical, so that somebody who changes the text size does
/// not find every window in the wrong place — a logical pixel is the same
/// pixel on every monitor, which is the whole reason the toolkit has two.
///
/// The size is the CLIENT size for the same reason the window itself carries
/// one: the operating system owns the frame now, and a saved outer height would
/// grow by a title bar every time a person with a different window manager
/// opened the file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Geom {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
}

/// The largest coordinate or size a line may carry.
///
/// A `i16` worth of pixels is already four 8K monitors wide. The cap is here so
/// that a corrupt file cannot ask for a window of two billion pixels, which
/// some platforms answer by allocating it.
pub const MAX_COORD: i32 = 32767;

impl Geom {
    /// Is this a box at all?
    ///
    /// A failing line is **dropped, not clamped**: a garbage number clamped to
    /// the edge of the screen hides the corruption, and the module's own rule
    /// is that a bad file costs you the memory and not the client.
    pub fn sane(&self) -> bool {
        self.w >= 1
            && self.h >= 1
            && self.w <= MAX_COORD
            && self.h <= MAX_COORD
            && self.x.abs() <= MAX_COORD
            && self.y.abs() <= MAX_COORD
    }
}

/// Where each window was last time, keyed by something that survives a restart.
///
/// # Why this is not in `settings.conf`
///
/// Three reasons, and they are the header of the file as well:
///
/// * `settings.conf` is six keys a person edits by hand and it is rewritten on
///   every settings change; this is machine data rewritten on every drag.
/// * [`Settings::unknown`] keeps unrecognised lines verbatim and pushes them to
///   the end on every save, so geometry lines living there would be shuffled
///   down the file each time somebody picked a text size.
/// * One line per window is a table, and `addressbook.tsv` is already how this
///   directory writes a table.
///
/// # The key
///
/// `role` plus a `scope`, both escaped with [`field`] so a scope with a tab in
/// it round-trips. `scope` is empty for the singletons (`sidebar`, `connect`,
/// `messages`, …) and is [`history_key`] — the ADDRESS — for the per-server
/// windows, for the reason `history_key` itself gives: a server can rename
/// itself at any time, so the name is for reading and the address is for
/// filing.
///
/// There is deliberately **one `pm` line and not one per correspondent**. A
/// nickname is not stable and a user id is per-session, so there is no honest
/// key; what a person arranges is "where my message windows go", not "where
/// Bob's window goes". The saved line is where a *new* conversation opens, and
/// `pm.rs`'s stagger cascades from it.
#[derive(Default, Clone, Debug)]
pub struct Geometry {
    /// `BTreeMap` and not a `HashMap`: the file is rewritten whole on every
    /// flush and a file whose lines reorder themselves between two runs that
    /// changed nothing is a file nobody can diff.
    rows: std::collections::BTreeMap<(String, String), Geom>,
}

impl Geometry {
    /// Read `~/.kdx/windows.tsv`. A missing or unreadable file is an empty one.
    pub fn load() -> Geometry {
        Geometry::read(&windows_path())
    }

    /// The same, from a named file. Never raises; see the module note.
    pub fn read(path: &Path) -> Geometry {
        let mut g = Geometry::default();
        let Ok(text) = fs::read_to_string(path) else {
            return g;
        };
        for line in text.lines() {
            let line = line.trim_end_matches(['\r', '\n']);
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            // Five fields is a singleton, six is scoped. Anything else is a
            // line this version does not understand, and dropping it is the
            // whole failure mode: the window opens where the client puts it.
            let (role, scope, nums) = match f.len() {
                5 => (f[0], "", &f[1..]),
                6 => (f[0], f[1], &f[2..]),
                _ => continue,
            };
            let mut v = [0i32; 4];
            let mut ok = true;
            for (i, s) in nums.iter().enumerate() {
                match s.trim().parse::<i32>() {
                    Ok(n) => v[i] = n,
                    Err(_) => ok = false,
                }
            }
            let box_ = Geom {
                x: v[0],
                y: v[1],
                w: v[2],
                h: v[3],
            };
            if !ok || !box_.sane() {
                continue;
            }
            g.rows
                .insert((unfield(role), unfield(scope)), box_);
        }
        g
    }

    /// Write it back to `~/.kdx/windows.tsv`.
    pub fn save(&self) -> Result<(), String> {
        self.write(&windows_path())
    }

    /// The same, to a named file.
    pub fn write(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let mut out = String::new();
        out.push_str("# kdx-gui window geometry. role<TAB>[scope<TAB>]x<TAB>y<TAB>w<TAB>h,\n");
        out.push_str("# logical pixels: outer position, client size.\n");
        out.push_str("# Delete this file to put every window back where the client puts it.\n");
        for ((role, scope), g) in &self.rows {
            if scope.is_empty() {
                out.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\n",
                    field(role),
                    g.x,
                    g.y,
                    g.w,
                    g.h
                ));
            } else {
                out.push_str(&format!(
                    "{}\t{}\t{}\t{}\t{}\t{}\n",
                    field(role),
                    field(scope),
                    g.x,
                    g.y,
                    g.w,
                    g.h
                ));
            }
        }
        fs::write(path, out).map_err(|e| format!("{}: {e}", path.display()))
    }

    /// What was remembered for this window, if anything sane was.
    pub fn get(&self, role: &str, scope: &str) -> Option<Geom> {
        self.rows.get(&(role.to_string(), scope.to_string())).copied()
    }

    /// Remember a box. Answers whether this **changed** what was held, which is
    /// what the client's once-a-second flush is armed by: `Moved` fires on
    /// every pixel of a drag, and a write per pixel is a write per pixel.
    pub fn set(&mut self, role: &str, scope: &str, g: Geom) -> bool {
        if !g.sane() {
            return false;
        }
        let key = (role.to_string(), scope.to_string());
        if self.rows.get(&key) == Some(&g) {
            return false;
        }
        self.rows.insert(key, g);
        true
    }

    /// How many windows are remembered. For tests.
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Is nothing remembered?
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

// =============================================================================
// Escaping, for the address book's file
// =============================================================================

/// One field of a tab-separated file, made reversible.
///
/// `kdx-cli/src/commands.rs::field`, copied exactly so that a file written by
/// either program reads the same in both: backslash, tab, newline and carriage
/// return get their own escapes and every other control character becomes
/// `\xNN`. A name with a tab in it would otherwise silently become two fields.
pub fn field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 || c as u32 == 0x7f => {
                out.push_str(&format!("\\x{:02x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// [`field`] reversed.
///
/// A trailing lone backslash, or an `\x` with fewer than two hex digits after
/// it, is kept as written rather than dropped: this reads a file a person may
/// have edited by hand, and losing a character is worse than keeping a stray
/// backslash.
pub fn unfield(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut it = s.chars().peekable();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            Some('x') => {
                let hex: String = (0..2).filter_map(|_| it.next()).collect();
                match u8::from_str_radix(&hex, 16) {
                    Ok(b) => out.push(b as char),
                    Err(_) => {
                        out.push_str("\\x");
                        out.push_str(&hex);
                    }
                }
            }
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    /// A directory of our own under the build tree — no `$HOME`, no dependency,
    /// and gone with `cargo clean`.
    fn tmpdir(name: &str) -> PathBuf {
        let d = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../target/test-store")
            .join(name);
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    // --- window geometry ----------------------------------------------------

    /// A file written and read back is the same table, including a scope with a
    /// tab in it — which is why the fields go through [`field`]/[`unfield`] and
    /// not through a bare `join("\t")`.
    #[test]
    fn a_geometry_file_round_trips_including_a_tab_in_the_key() {
        let dir = tmpdir("geometry_round_trip");
        let path = dir.join("windows.tsv");
        let mut g = Geometry::default();
        assert!(g.set("sidebar", "", Geom { x: 10, y: 10, w: 164, h: 308 }));
        assert!(g.set(
            "chat",
            "host.docker.internal_10799",
            Geom { x: 300, y: 96, w: 658, h: 410 }
        ));
        // A tab inside a key would silently become two fields without escaping,
        // and the line would then be dropped as unparseable — losing the
        // geometry of the one window whose name was odd.
        assert!(g.set("chat", "a\tb_10700", Geom { x: 1, y: 2, w: 3, h: 4 }));
        g.write(&path).expect("write");

        let back = Geometry::read(&path);
        assert_eq!(back.len(), 3);
        assert_eq!(back.get("sidebar", ""), Some(Geom { x: 10, y: 10, w: 164, h: 308 }));
        assert_eq!(
            back.get("chat", "host.docker.internal_10799"),
            Some(Geom { x: 300, y: 96, w: 658, h: 410 })
        );
        assert_eq!(back.get("chat", "a\tb_10700"), Some(Geom { x: 1, y: 2, w: 3, h: 4 }));
    }

    /// `set` answers whether anything moved, and that answer is what arms the
    /// once-a-second flush: `WindowEvent::Moved` fires on every pixel of a drag,
    /// and a write per pixel is a write per pixel.
    #[test]
    fn setting_the_same_box_twice_reports_no_change() {
        let mut g = Geometry::default();
        let b = Geom { x: 1, y: 2, w: 300, h: 200 };
        assert!(g.set("news", "", b), "the first one is a change");
        assert!(!g.set("news", "", b), "the same box again is not");
        assert!(g.set("news", "", Geom { x: 2, ..b }), "one pixel is");
    }

    /// A line that does not parse, or that asks for something no display could
    /// hold, is **dropped and not clamped** — a garbage number pinned to the
    /// edge of the screen hides the corruption, and the cost of dropping it is
    /// that the window opens where the client puts it.
    #[test]
    fn a_corrupt_line_is_dropped_rather_than_clamped() {
        let dir = tmpdir("geometry_corrupt");
        let path = dir.join("windows.tsv");
        fs::write(
            &path,
            "# a comment\n\
             \n\
             sidebar\t10\t10\t164\t308\n\
             news\tnot-a-number\t0\t400\t300\n\
             zero\t0\t0\t0\t300\n\
             huge\t0\t0\t99999\t300\n\
             far\t99999\t0\t400\t300\n\
             short\t1\t2\t3\n\
             chat\tkey_1\t5\t6\t700\t400\n",
        )
        .unwrap();
        let g = Geometry::read(&path);
        assert_eq!(g.get("sidebar", ""), Some(Geom { x: 10, y: 10, w: 164, h: 308 }));
        assert_eq!(g.get("chat", "key_1"), Some(Geom { x: 5, y: 6, w: 700, h: 400 }));
        for bad in ["news", "zero", "huge", "far", "short"] {
            assert_eq!(g.get(bad, ""), None, "{bad} should have been dropped");
        }
        assert_eq!(g.len(), 2);
    }

    /// No file is an empty table, not a failure. Nothing in this module raises,
    /// and a window position must not break a chat any more than a log must.
    #[test]
    fn a_missing_geometry_file_is_simply_empty() {
        let dir = tmpdir("geometry_missing");
        let g = Geometry::read(&dir.join("nothing-here.tsv"));
        assert!(g.is_empty());
    }

    /// The rule the whole scheme rests on: the folder is the ADDRESS, so a
    /// server that renames itself keeps its history.
    #[test]
    fn history_is_keyed_on_the_address_and_not_on_the_name() {
        assert_eq!(history_key("kdx.example", 10700), "kdx.example_10700");
        // Two names, one address, one folder.
        assert_eq!(
            history_key("kdx.example", 10700),
            history_key("kdx.example", 10700)
        );
        // Two addresses on one host are two folders, because the port is part
        // of the address.
        assert_ne!(history_key("h", 10700), history_key("h", 10701));
    }

    /// `safe_name`, on everything that has to survive being a file name.
    #[test]
    fn a_name_becomes_a_file_name_the_python_would_write() {
        assert_eq!(safe_name("Public Chat"), "Public_Chat");
        assert_eq!(safe_name("kdx.example_10700"), "kdx.example_10700");
        assert_eq!(safe_name("../../etc/passwd"), ".._.._etc_passwd");
        assert_eq!(safe_name(""), "unknown");
        // The cap is 60, and it counts characters — a room named in Japanese
        // must not be cut inside one.
        assert_eq!(safe_name(&"a".repeat(100)).len(), 60);
        assert_eq!(safe_name(&"漢".repeat(100)), "_".repeat(60));
    }

    /// A line goes out and comes back, tabs and newlines and all.
    #[test]
    fn a_message_round_trips_through_the_file() {
        let d = tmpdir("log");
        let log = Log::new(&d, "127.0.0.1_10600", "Public Chat");
        assert!(log.append("wren", "hello", LogKind::Msg, 0));
        assert!(log.append("", "* wren left *", LogKind::Note, 60));
        // A tab in the text must not become a fifth column.
        assert!(log.append("a\tb", "one\ttwo\nthree", LogKind::Msg, 120));

        let all = log.all();
        assert_eq!(all.len(), 3);
        assert_eq!(all[0].when, "1970-01-01T00:00:00Z");
        assert_eq!(all[0].kind, LogKind::Msg);
        assert_eq!(all[0].who, "wren");
        assert_eq!(all[0].text, "hello");
        assert_eq!(all[1].kind, LogKind::Note);
        assert_eq!(all[2].who, "a b");
        assert_eq!(all[2].text, "one two three");

        assert_eq!(log.tail(2).len(), 2);
        assert_eq!(log.tail(2)[0].when, "1970-01-01T00:01:00Z");
        assert_eq!(log.tail(99).len(), 3);
    }

    /// A log that does not exist is an empty history and not a failure.
    #[test]
    fn a_missing_log_reads_as_nothing() {
        let d = tmpdir("missing");
        let log = Log::new(&d, "nobody", "nothing");
        assert!(log.all().is_empty());
        assert!(log.tail(40).is_empty());
    }

    /// The file `kdxlog.py` writes must read here: same columns, same order,
    /// same `sys` for a notice.
    #[test]
    fn a_file_written_by_the_python_reads_here() {
        let d = tmpdir("python");
        let dir = d.join("kdx.example_10700");
        fs::create_dir_all(&dir).unwrap();
        // Local time and no zone — exactly what `kdxlog.py` writes.
        fs::write(
            dir.join("public.log"),
            "2026-08-21T09:14:02\tmsg\twren\tso the transfer worked after all\n\
             2026-08-21T09:14:35\tsys\t\t* Someone joined *\n",
        )
        .unwrap();
        let log = Log::new(&d, "kdx.example_10700", "public");
        let rows = log.all();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].who, "wren");
        assert_eq!(rows[1].kind, LogKind::Note);
    }

    /// The defaults are `DEFAULT_IDENTITY`'s, and a missing file is them.
    #[test]
    fn the_defaults_are_the_pythons() {
        let s = Settings::default();
        assert_eq!(s.name, "kdxui");
        assert_eq!(s.foreground.to_hex(), "#000000");
        assert_eq!(s.background.to_hex(), "#ffcc00");
        assert!(s.history);
        assert_eq!(s.scale, 1.0);
        assert_eq!(Settings::read(Path::new("/nonexistent/kdx.conf")), s);
    }

    /// Settings survive a round trip, and a key this version does not know
    /// survives it too — an older client must not delete a newer one's file.
    ///
    /// The unknown key is `icon`, and it is a real one rather than a
    /// placeholder: `kdx_gui.py`'s `identity.json` holds a picture under that
    /// name, and this client keeps its icon in [`icon_path`] instead (see the
    /// doc on [`Settings`]). So a `~/.kdx` shared with the Python has a line
    /// here that this parser must carry through untouched. It used to read
    /// `icon = something-a-later-slice-writes`, which was true when nothing
    /// wrote an icon at all and is not the shape a real file has.
    #[test]
    fn settings_round_trip_and_keep_what_they_do_not_understand() {
        let d = tmpdir("settings");
        let p = d.join("settings.conf");
        fs::write(
            &p,
            "# a comment\n\nname = wren\nscale = 1.5\nhistory = no\n\
             foreground = #ff0000\nicon = /home/wren/pictures/face.png\n",
        )
        .unwrap();
        let s = Settings::read(&p);
        assert_eq!(s.name, "wren");
        assert_eq!(s.scale, 1.5);
        assert!(!s.history);
        assert_eq!(s.foreground.to_hex(), "#ff0000");
        // Untouched default, because the file did not mention it.
        assert_eq!(s.background.to_hex(), "#ffcc00");

        s.write(&p).unwrap();
        let again = Settings::read(&p);
        assert_eq!(again, s);
        let text = fs::read_to_string(&p).unwrap();
        assert!(text.contains("icon = /home/wren/pictures/face.png"), "{text}");
    }

    /// A scale that is not one the toolkit would accept leaves the default
    /// alone rather than clamping to it.
    #[test]
    fn a_nonsense_scale_in_the_file_is_refused_not_clamped() {
        let d = tmpdir("scale");
        let p = d.join("s.conf");
        for bad in ["30", "0", "-1", "big", "nan", "inf"] {
            fs::write(&p, format!("scale = {bad}\n")).unwrap();
            assert_eq!(Settings::read(&p).scale, 1.0, "{bad}");
        }
        fs::write(&p, "scale = 2\n").unwrap();
        assert_eq!(Settings::read(&p).scale, 2.0);
    }

    /// The escaping is reversible — which is the only property it has to have,
    /// since a field with a tab in it would otherwise be two fields.
    #[test]
    fn every_field_survives_being_escaped() {
        for s in [
            "",
            "plain",
            "with\ttab",
            "with\nnewline",
            "back\\slash",
            "\x01\x02\x7f",
            "ünïcödé and 漢字",
            "\\t is not a tab",
        ] {
            assert_eq!(unfield(&field(s)), s, "{s:?}");
            assert!(!field(s).contains('\t'), "{s:?}");
            assert!(!field(s).contains('\n'), "{s:?}");
        }
    }

    /// A file somebody edited by hand keeps its characters rather than losing
    /// them to a half-written escape.
    #[test]
    fn a_hand_edited_escape_loses_nothing() {
        assert_eq!(unfield("ends in a backslash\\"), "ends in a backslash\\");
        assert_eq!(unfield("\\xZZ"), "\\xZZ");
        assert_eq!(unfield("\\q"), "\\q");
    }
}
