//! The conversation log, in the format the client and the gateway share.
//!
//! `impl/kdxlog.py`, and its own statement of why it is what it is:
//!
//! > A KDX server keeps no history at all — the original client's window menu
//! > offers "Last Chat: Tue, 02:10 PM" and nothing else, which is the feature
//! > admitting it is missing. […] So the client keeps its own, on its own
//! > disk, in a format anything can read: one line per message, tab separated,
//! > ISO timestamp first so it sorts and so a date can be found with `grep`.
//!
//! ```text
//! 2026-08-21T09:14:02Z  msg  wren     so the transfer worked after all
//! 2026-08-21T09:14:35Z  msg  Someone  yes, second time
//! ```
//!
//! # Why this is a second copy, and what stops it drifting
//!
//! `kdx-gui::store` has the same writer. Sharing it would mean this crate
//! depending on the client — and therefore on `winit`, `softbuffer` and
//! `ab_glyph`, three crates a headless bridge has no business linking. A
//! seventh crate for sixty lines is not the answer either.
//!
//! So it is written twice and pinned by its tests to the exact bytes, column
//! by column and character by character — which is what "the same format" has
//! to mean for a file somebody greps. `docs/IRC-RELAY.md` promises the bridged
//! conversation is readable afterwards *"in the same log format the client and
//! the IRC gateway use"*, and that is a promise about the file and not about
//! which function wrote it.
//!
//! One column differs from the Python and matches the Rust client: the
//! timestamp is UTC with a `Z`. [`iso`] says why, and it is a divergence
//! `kdx-gui` made first.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

/// What kind of line this is. `impl/kdxlog.py`'s three.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// Somebody said something.
    Msg,
    /// Somebody did something — `/me`.
    Action,
    /// The program said something: joined, left, reconnected.
    Note,
}

impl Kind {
    pub fn as_str(self) -> &'static str {
        match self {
            Kind::Msg => "msg",
            Kind::Action => "act",
            Kind::Note => "sys",
        }
    }
}

/// A file name from a server address or a room name.
///
/// `impl/kdxlog.py::safe_name`: everything outside `[A-Za-z0-9._-]` becomes
/// `_`, capped at 60, and an empty result is `unknown`. It is not a general
/// escape and does not need to be — two names that fold together share a file,
/// which is a shared log rather than a lost one.
pub fn safe_name(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .take(60)
        .collect();
    if out.is_empty() {
        "unknown".to_string()
    } else {
        out
    }
}

/// One append-only file: a room, or one person's messages.
pub struct Log {
    path: PathBuf,
}

impl Log {
    /// `<directory>/<server>/<target>.log`, with the directory made.
    ///
    /// A directory that cannot be made is **not** an error here, for
    /// `kdxlog.py`'s reason: a log must not stop a chat. [`Log::append`]
    /// returns whether it wrote, and the caller decides whether to say so
    /// once rather than on every line.
    pub fn open(directory: &Path, server: &str, target: &str) -> Log {
        let path = directory
            .join(safe_name(server))
            .join(format!("{}.log", safe_name(target)));
        if let Some(dir) = path.parent() {
            let _ = fs::create_dir_all(dir);
        }
        Log { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Write one line. Never fails loudly; returns whether it was written.
    ///
    /// Tabs and newlines in the text become spaces, because the format is
    /// tab-separated and one line per message and a message containing either
    /// would otherwise be two records or five columns.
    pub fn append(&self, who: &str, text: &str, kind: Kind, when: i64) -> bool {
        let line = format!(
            "{}\t{}\t{}\t{}\n",
            iso(when),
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

    /// The last `n` lines, oldest first, for `kdxirc`'s join backlog.
    ///
    /// **A 2004 KDX server has no history at all** — that is `impl/kdxlog.py`'s
    /// opening point and the reason it exists — so a gateway that wants to show
    /// somebody what was said before they joined has exactly one place to read
    /// it from, which is the file this same program wrote.
    ///
    /// The whole file is read and then the tail is taken. A seek-to-the-end
    /// walk would be the careful thing for a log of unbounded size, but this
    /// one is a single room on a single server and the cost is paid once per
    /// JOIN; [`MAX_READ`] is the guard that matters, and it caps the read
    /// rather than trusting the file to be small.
    ///
    /// A missing file is no lines, not an error: a room nobody has spoken in
    /// has no log, and that is the ordinary case on a fresh install.
    pub fn tail(&self, n: usize) -> Vec<Row> {
        let raw = match fs::File::open(&self.path) {
            Ok(f) => {
                let len = f.metadata().map(|m| m.len()).unwrap_or(0);
                // Read only the end when the file is long. The cut lands
                // mid-line and that first partial line is dropped below,
                // because a half-parsed row is worse than a missing one.
                let skip = len.saturating_sub(MAX_READ as u64);
                let mut f = f;
                if skip > 0 && std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(skip)).is_err()
                {
                    return Vec::new();
                }
                // Read bytes and decode **lossily**, not `read_to_string`:
                // the seek lands on a raw byte offset that routinely splits a
                // UTF-8 character once the log holds any non-ASCII name or
                // message, and a strict decode fails the whole read — throwing
                // the entire backlog away over one split codepoint. The split
                // character becomes U+FFFD in the partial first line, which is
                // dropped next anyway.
                let mut raw_bytes = Vec::new();
                if std::io::Read::read_to_end(&mut f, &mut raw_bytes).is_err() {
                    return Vec::new();
                }
                let mut buf = String::from_utf8_lossy(&raw_bytes).into_owned();
                if skip > 0 {
                    match buf.find('\n') {
                        Some(i) => buf.split_off(i + 1),
                        None => return Vec::new(),
                    }
                } else {
                    buf
                }
            }
            Err(_) => return Vec::new(),
        };
        let mut rows: Vec<Row> = raw.lines().filter_map(Row::parse).collect();
        if rows.len() > n {
            rows.drain(..rows.len() - n);
        }
        rows
    }
}

/// The most log this reads back in one go. A quarter of a megabyte is some
/// thousands of lines, far past any backlog anybody wants replayed, and it is
/// what stops a log somebody has been growing for a year from being loaded
/// into memory to show fifty lines of it.
pub const MAX_READ: usize = 256 * 1024;

/// One line read back out of a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The timestamp column, verbatim — not parsed back into seconds. Nothing
    /// that reads a log needs to do arithmetic on it, and re-parsing a date
    /// this program formatted is a second calendar implementation to keep
    /// right.
    pub when: String,
    pub kind: Kind,
    pub who: String,
    pub text: String,
}

impl Row {
    /// One tab-separated line, or `None`.
    ///
    /// Four columns exactly, and the text is the fourth — which cannot contain
    /// a tab, because [`scrub`] took them out on the way in. A line with more
    /// tabs than that was not written by this program, and is dropped.
    fn parse(line: &str) -> Option<Row> {
        let mut it = line.splitn(4, '\t');
        let when = it.next()?;
        let kind = match it.next()? {
            "msg" => Kind::Msg,
            "act" => Kind::Action,
            "sys" => Kind::Note,
            _ => return None,
        };
        let who = it.next()?;
        let text = it.next()?;
        if when.is_empty() {
            return None;
        }
        Some(Row {
            when: when.to_string(),
            kind,
            who: who.to_string(),
            text: text.to_string(),
        })
    }
}

/// Tabs, carriage returns and newlines become spaces.
fn scrub(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\t' || c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

/// Seconds since the epoch as `YYYY-MM-DDTHH:MM:SSZ`, in UTC.
///
/// **`kdx-gui::text::iso`'s output exactly**, `Z` included, because that is
/// what the other Rust program writing into these directories writes. The
/// divergence from `impl/kdxlog.py` — which uses **local** time and no suffix
/// — is one this port already made in the client, and it is the right one: a
/// bridge runs unattended for months, a daylight-saving change makes local
/// time go backwards for an hour, and a log whose timestamps are not
/// monotonic cannot be read by `sort`. A `Z` is what says which of the two a
/// given file is.
///
/// The arithmetic is written out because this crate has no `time` crate and
/// `std` has no calendar. Days since the epoch to a civil date is Howard
/// Hinnant's `civil_from_days`, a constant of the calendar the way a CRC
/// polynomial is a constant, and the same copy `kdx-gui` and `kdx-cli` carry.
pub fn iso(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

/// Days since 1970-01-01 to a civil date. Hinnant's algorithm, shifted to a
/// 1st-of-March-based year so that the leap day is at the end.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// Now, in seconds since the epoch. Zero if the clock is before 1970, which is
/// not a state this program can do anything about.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("kdx-irc-log-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// The exact bytes, column by column.
    ///
    /// The four columns, the tab between each, one line per message, and the
    /// timestamp first. A change to any of them is a file the other client
    /// cannot read.
    #[test]
    fn a_line_is_the_pythons_four_tab_separated_columns() {
        let d = dir("format");
        let log = Log::open(&d, "kdx.example_10700", "#ourhouse");
        assert!(log.append("wren", "so the transfer worked", Kind::Msg, 1_787_303_642));
        assert!(log.append("Someone", "waves", Kind::Action, 1_787_303_675));
        assert!(log.append("", "reconnected", Kind::Note, 1_787_303_680));

        let got = fs::read_to_string(log.path()).expect("the file");
        assert_eq!(
            got,
            "2026-08-21T09:14:02Z\tmsg\twren\tso the transfer worked\n\
             2026-08-21T09:14:35Z\tact\tSomeone\twaves\n\
             2026-08-21T09:14:40Z\tsys\t\treconnected\n"
        );
        // And the path is the one the client uses.
        assert!(log.path().ends_with("kdx.example_10700/_ourhouse.log"), "{:?}", log.path());
        let _ = fs::remove_dir_all(&d);
    }

    /// A message with a tab or a newline in it is still one record.
    #[test]
    fn a_tab_or_a_newline_cannot_break_a_record() {
        let d = dir("scrub");
        let log = Log::open(&d, "s", "t");
        log.append("a\tb", "one\ntwo\r\nthree\tfour", Kind::Msg, 0);
        let got = fs::read_to_string(log.path()).expect("the file");
        assert_eq!(got.lines().count(), 1, "{got:?}");
        assert_eq!(got.matches('\t').count(), 3, "four columns: {got:?}");
        assert!(got.contains("one two  three four"), "{got:?}");
        let _ = fs::remove_dir_all(&d);
    }

    /// The names that become file names.
    #[test]
    fn a_name_becomes_a_file_name() {
        assert_eq!(safe_name("#ourhouse"), "_ourhouse");
        assert_eq!(safe_name("kdx.example.net:10700"), "kdx.example.net_10700");
        assert_eq!(safe_name(""), "unknown");
        // CHARACTERS, not bytes: three characters become three underscores,
        // which is what `re.sub` does in the Python. A byte-wise fold would
        // give nine and a different file name for the same room.
        assert_eq!(safe_name("日本語"), "___");
        assert_eq!(safe_name(&"x".repeat(100)).len(), 60);
        // `..` cannot climb: both dots survive, and a `/` does not.
        assert_eq!(safe_name("../../etc/passwd"), ".._.._etc_passwd");
    }

    /// The calendar, at the places calendars go wrong.
    #[test]
    fn the_timestamp_is_iso_and_the_calendar_is_right() {
        for (secs, want) in [
            (0i64, "1970-01-01T00:00:00Z"),
            (1, "1970-01-01T00:00:01Z"),
            (86_399, "1970-01-01T23:59:59Z"),
            (86_400, "1970-01-02T00:00:00Z"),
            // A leap day, and the day after it.
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            // **2100 is not a leap year** — the century rule every naive
            // implementation gets wrong, and the reason the algorithm is
            // Hinnant's rather than somebody's afternoon. The day before and
            // the day after, so an off-by-one in either direction shows.
            (4_107_456_000, "2100-02-28T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
            // A time this project might plausibly be run at.
            (1_787_303_642, "2026-08-21T09:14:02Z"),
        ] {
            assert_eq!(iso(secs), want, "{secs}");
        }
        // Before the epoch does not panic and does not produce nonsense.
        assert_eq!(iso(-1), "1969-12-31T23:59:59Z");
    }
}
