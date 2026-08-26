//! The two things this client cannot do by itself: put text on the clipboard,
//! and hand a URL to a browser.
//!
//! # Why this is a process spawn and not a dependency
//!
//! `winit` 0.30 has **no clipboard API**. Its `event_loop.rs` carries the
//! maintainer's own `TODO(kchibisov): Remove cfg when the clipboard will be
//! added`, so there is no feature to enable and nothing to wait for in the
//! version this workspace pins. The three candidates were:
//!
//! 1. **A crate.** `arboard` or `copypasta`. Each pulls a per-platform stack —
//!    `objc2` and friends on macOS, `x11rb` *and* `wayland-client` on Linux —
//!    into a workspace whose README argues at length for having taken exactly
//!    one dependency, and which took that one only because a window cannot be
//!    opened without the platform's help.
//! 2. **Per-platform FFI.** `NSPasteboard` by hand, and an X11 selection owner
//!    by hand, which is a small window server's worth of code and is the thing
//!    those crates exist to have written once.
//! 3. **The platform's own helper.** `pbcopy`, `wl-copy`/`xclip`/`xsel`,
//!    `clip.exe`; `open`, `xdg-open`, `cmd /c start`.
//!
//! This is (3), and the case for it is not only "no dependency". A clipboard
//! owner in X11 is a *process that stays alive to serve the selection*, which
//! is exactly what `xclip` is and what a library linked into this client would
//! have to become. Handing that to the tool the desktop already ships keeps the
//! client's own lifetime simple, and `impl/kdx_gui.py::open_url` already spawns
//! `open`/`xdg-open` for the URL half — so half of this was already the
//! reference implementation's answer.
//!
//! What it costs: on a machine with none of the helpers installed, copying
//! fails, and it fails with a line naming what it looked for. That is a better
//! failure than a silent one, and on macOS — which is what
//! `build-macos-app.sh` packages — `pbcopy` and `open` are part of the system.
//!
//! # Why waiting for the child does not hang the client
//!
//! Every helper here is built to detach: `pbcopy` exits when its stdin closes,
//! `xclip` and `wl-copy` fork a background process that owns the selection and
//! the foreground one exits, `clip.exe` exits. So `wait()` returns as soon as
//! this module drops the pipe, and the neither-detaching-nor-exiting case —
//! `wl-copy --foreground` — is deliberately never asked for.
//!
//! # A URL out of a chat line is a peer's bytes
//!
//! [`open_url`] refuses anything that is not `http://`, `https://` or `ftp://`.
//! `open` on macOS will happily open a `file://` URL or an application's own
//! scheme, and an argument beginning with `-` can be read as a flag by the
//! helper rather than as a URL. Both are reachable from a chat line somebody
//! else typed, so the check is here rather than at the call site: this is the
//! function that hands a stranger's string to the operating system.

use std::cell::RefCell;
use std::io::Write;
use std::process::{Command, Stdio};

/// A program to run, and the arguments that come before the payload.
///
/// `&'static` throughout, because the table is a fact about the platform and
/// not a thing a caller composes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Helper {
    pub program: &'static str,
    pub args: &'static [&'static str],
}

/// The clipboard helpers to try, in order, on this platform.
///
/// Wayland before X11 because a Wayland session commonly has `xclip` available
/// through XWayland and copying there puts the text somewhere the compositor's
/// own applications will not find it.
pub fn clipboard_helpers() -> &'static [Helper] {
    #[cfg(target_os = "macos")]
    {
        &[Helper {
            program: "pbcopy",
            args: &[],
        }]
    }
    #[cfg(target_os = "windows")]
    {
        &[Helper {
            program: "clip",
            args: &[],
        }]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        &[
            Helper {
                program: "wl-copy",
                args: &[],
            },
            Helper {
                program: "xclip",
                args: &["-selection", "clipboard"],
            },
            Helper {
                program: "xsel",
                args: &["--clipboard", "--input"],
            },
        ]
    }
}

/// The URL openers to try, in order, on this platform.
pub fn opener_helpers() -> &'static [Helper] {
    #[cfg(target_os = "macos")]
    {
        &[Helper {
            program: "open",
            args: &[],
        }]
    }
    #[cfg(target_os = "windows")]
    {
        // `start` is a shell builtin, not a program, and its first quoted
        // argument is the WINDOW TITLE — `start "" <url>` is the incantation
        // that opens the URL rather than opening a console named after it.
        &[Helper {
            program: "cmd",
            args: &["/c", "start", ""],
        }]
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        &[
            Helper {
                program: "xdg-open",
                args: &[],
            },
            Helper {
                program: "gio",
                args: &["open"],
            },
        ]
    }
}

thread_local! {
    /// Helpers a test has put in place of the platform's — `store::set_root`'s
    /// pattern, and for `store::set_root`'s reason.
    ///
    /// Without it, a test that picks `Copy Name` replaces whatever the person
    /// running the tests had on their clipboard, and fails on a machine with no
    /// `xclip` installed. With it, a test can point the copy at a file and read
    /// the file. **Unset means the real clipboard**, which is what the client
    /// always does — nothing outside a test ever calls the setter.
    static OVERRIDE: RefCell<Option<(Vec<Helper>, Vec<Helper>)>> =
        const { RefCell::new(None) };
}

/// Put the clipboard and the opener somewhere a test can look, or `None` to put
/// the platform's own back.
pub fn set_helpers_for_test(pair: Option<(Vec<Helper>, Vec<Helper>)>) {
    OVERRIDE.with(|o| *o.borrow_mut() = pair);
}

/// Put `text` on the clipboard. `Ok` carries the helper that took it.
pub fn copy(text: &str) -> Result<&'static str, String> {
    if let Some(helpers) = OVERRIDE.with(|o| o.borrow().as_ref().map(|p| p.0.clone())) {
        return copy_with(&helpers, text);
    }
    copy_with(clipboard_helpers(), text)
}

/// The same, over a table a test supplies.
pub fn copy_with(helpers: &[Helper], text: &str) -> Result<&'static str, String> {
    if helpers.is_empty() {
        return Err("no clipboard helper is known for this platform".to_string());
    }
    let mut why = Vec::new();
    for h in helpers {
        let mut child = match Command::new(h.program)
            .args(h.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(c) => c,
            Err(e) => {
                why.push(format!("{}: {e}", h.program));
                continue;
            }
        };
        // Taken and dropped inside the block, so the pipe closes here. A helper
        // that reads to EOF — all of them — would otherwise wait for a writer
        // that never goes away, and `wait()` below would never return.
        {
            let Some(mut pipe) = child.stdin.take() else {
                why.push(format!("{}: no pipe to write to", h.program));
                let _ = child.kill();
                let _ = child.wait();
                continue;
            };
            if let Err(e) = pipe.write_all(text.as_bytes()) {
                why.push(format!("{}: {e}", h.program));
                drop(pipe);
                let _ = child.kill();
                let _ = child.wait();
                continue;
            }
        }
        match child.wait() {
            Ok(st) if st.success() => return Ok(h.program),
            Ok(st) => why.push(format!("{} exited {st}", h.program)),
            Err(e) => why.push(format!("{}: {e}", h.program)),
        }
    }
    Err(why.join("; "))
}

/// Hand `url` to the desktop.
///
/// `Ok` carries the helper that took it **and the URL as it was handed over**,
/// which is not always the URL that came in: `www.example.org` is opened as
/// `http://www.example.org`. A caller that reported the string it passed rather
/// than the string that went would be telling a person their browser was sent
/// something it was not, and the two differ in exactly the case a chat line
/// from 2004 is most likely to contain.
///
/// Refuses anything that is not http, https or ftp — see this module's head.
pub fn open_url(url: &str) -> Result<(&'static str, String), String> {
    if let Some(helpers) = OVERRIDE.with(|o| o.borrow().as_ref().map(|p| p.1.clone())) {
        return open_url_with(&helpers, url);
    }
    open_url_with(opener_helpers(), url)
}

/// The same, over a table a test supplies.
pub fn open_url_with(helpers: &[Helper], url: &str) -> Result<(&'static str, String), String> {
    let url = normalise(url).ok_or_else(|| format!("{url}: not a URL this client will open"))?;
    if helpers.is_empty() {
        return Err("no URL opener is known for this platform".to_string());
    }
    let mut why = Vec::new();
    for h in helpers {
        // Spawned and NOT waited for: a browser runs for hours. `spawn` still
        // reports the one failure worth reporting — that the helper is not
        // installed — because that happens before the fork completes.
        match Command::new(h.program)
            .args(h.args)
            .arg(&url)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            // The child is dropped here without being reaped, which leaves one
            // zombie per URL opened until this process exits. `open` and
            // `xdg-open` return within milliseconds, so the alternative — a
            // `wait()` that could block the frame on a browser cold-starting —
            // is the worse of the two. A person who opens enough URLs from one
            // session to notice has bigger problems.
            Ok(_) => return Ok((h.program, url)),
            Err(e) => why.push(format!("{}: {e}", h.program)),
        }
    }
    Err(why.join("; "))
}

/// A URL this client will hand to the desktop, or `None`.
///
/// `www.example.com` becomes `http://www.example.com`, which is what
/// `kdx_gui.py::open_url` does and what the scanner in [`urls`] needs, since
/// KDX is from an era when people wrote `www.` and meant a web page.
fn normalise(url: &str) -> Option<String> {
    let url = url.trim();
    if url.is_empty() || url.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = url.strip_prefix("www.") {
        // Rejected rather than opened: `www.` on its own is not an address, and
        // `http://` in front of nothing is a URL that resolves to whatever the
        // browser feels like.
        if rest.is_empty() {
            return None;
        }
        return Some(format!("http://{url}"));
    }
    for scheme in ["http://", "https://", "ftp://"] {
        if let Some(rest) = url.strip_prefix(scheme) {
            if !rest.is_empty() {
                return Some(url.to_string());
            }
        }
    }
    None
}

/// Every URL in a line, in the order they appear.
///
/// A port of `kdx_gui.py::URL_RE`, which is
/// `(?:https?://|ftp://|www\.)[^\s<>"\)]+`, written out rather than pulled in:
/// a regex engine for one pattern is the kind of dependency this workspace
/// exists to not have.
///
/// **Trailing punctuation is kept**, exactly as the Python keeps it — a line
/// reading `see http://example.com/rules.` yields a URL ending in the full
/// stop. Trimming it would be a guess about English rather than about URLs, and
/// a path really can end in a dot. What is NOT kept is a closing parenthesis,
/// because the Python's character class excludes one and because `(see
/// http://example.com)` is how a URL most often ends up with a bracket on it.
pub fn urls(line: &str) -> Vec<String> {
    const STARTS: [&str; 4] = ["http://", "https://", "ftp://", "www."];
    const STOP: [char; 4] = ['<', '>', '"', ')'];
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let mut i = 0usize;
    while i < line.len() {
        if !line.is_char_boundary(i) {
            i += 1;
            continue;
        }
        let rest = &line[i..];
        let Some(start) = STARTS.iter().find(|p| rest.starts_with(**p)) else {
            i += 1;
            continue;
        };
        let mut end = i + start.len();
        while end < line.len() {
            let c = line[end..].chars().next().unwrap();
            if c.is_whitespace() || STOP.contains(&c) {
                break;
            }
            end += c.len_utf8();
        }
        out.push(line[i..end].to_string());
        i = end;
        let _ = bytes;
    }
    out
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_platform_tables_name_real_helpers() {
        // Not a tautology: it is the one check that a `cfg` was not written the
        // wrong way round, which is invisible until somebody builds on the
        // other platform.
        let clip = clipboard_helpers();
        let open = opener_helpers();
        assert!(!clip.is_empty() && !open.is_empty());
        if cfg!(target_os = "macos") {
            assert_eq!(clip[0].program, "pbcopy");
            assert_eq!(open[0].program, "open");
        }
        for h in clip.iter().chain(open) {
            assert!(!h.program.contains('/'), "{h:?} should be found on PATH");
        }
    }

    /// The whole spawn-write-close-wait path, against a helper this test makes.
    ///
    /// `sh -c 'cat > "$0"'` is a clipboard whose contents can be read back,
    /// which is the only way to check that the bytes reach the child's stdin
    /// and that the pipe is closed afterwards. A helper that never sees EOF
    /// hangs `wait()`, and this test would hang with it rather than pass.
    #[test]
    #[cfg(unix)]
    fn text_reaches_the_helpers_stdin_and_the_pipe_closes() {
        let dir = std::env::temp_dir().join("kdx-desktop-test");
        let _ = std::fs::create_dir_all(&dir);
        let out = dir.join("clip.txt");
        let _ = std::fs::remove_file(&out);
        // The path goes in as $0, so nothing about it is parsed by the shell.
        let script: &'static str = Box::leak(format!("cat > {:?}", out).into_boxed_str());
        let helper = [Helper {
            program: "sh",
            args: Box::leak(Box::new(["-c", script])),
        }];
        let who = copy_with(&helper, "a line with a\nnewline in it").expect("the copy");
        assert_eq!(who, "sh");
        assert_eq!(
            std::fs::read_to_string(&out).unwrap(),
            "a line with a\nnewline in it"
        );
    }

    #[test]
    fn a_missing_helper_is_reported_and_the_next_one_is_tried() {
        let helpers = [
            Helper {
                program: "kdx-no-such-program-anywhere",
                args: &[],
            },
            Helper {
                program: "kdx-nor-this-one",
                args: &[],
            },
        ];
        let why = copy_with(&helpers, "x").expect_err("nothing should have taken it");
        assert!(
            why.contains("kdx-no-such-program-anywhere") && why.contains("kdx-nor-this-one"),
            "the failure should name what it looked for: {why}"
        );
        assert!(copy_with(&[], "x").is_err());
    }

    /// A helper that runs and fails is a failure, not a success.
    #[test]
    #[cfg(unix)]
    fn a_helper_that_exits_nonzero_is_a_failure() {
        let helpers = [Helper {
            program: "sh",
            args: &["-c", "cat > /dev/null; exit 3"],
        }];
        let why = copy_with(&helpers, "x").expect_err("exit 3 is not a copy");
        assert!(why.contains("sh"), "{why}");
    }

    #[test]
    fn only_three_schemes_are_handed_to_the_desktop() {
        for good in [
            "http://example.com",
            "https://example.com/a?b=c#d",
            "ftp://ftp.example.com/pub",
        ] {
            assert_eq!(normalise(good).as_deref(), Some(good), "{good}");
        }
        assert_eq!(
            normalise("www.example.com").as_deref(),
            Some("http://www.example.com")
        );
        // Everything a peer could put in a chat line to make `open` do
        // something else.
        for bad in [
            "file:///etc/passwd",
            "javascript:alert(1)",
            "kdx://somewhere",
            "-n",
            "--args",
            "mailto:someone@example.com",
            "http://",
            "www.",
            "",
            "   ",
            "http://exa mple.com",
        ] {
            assert_eq!(normalise(bad), None, "{bad:?} should be refused");
        }
        // And the refusal reaches the caller rather than a helper.
        let never = [Helper {
            program: "kdx-should-never-run",
            args: &[],
        }];
        assert!(open_url_with(&never, "file:///etc/passwd").is_err());
    }

    #[test]
    fn urls_are_found_the_way_the_python_finds_them() {
        assert_eq!(
            urls("see http://example.com/rules for the rules"),
            vec!["http://example.com/rules"]
        );
        // Up to the caller to cap at three; this returns all of them.
        assert_eq!(
            urls("http://a.example https://b.example ftp://c.example www.d.example"),
            vec![
                "http://a.example",
                "https://b.example",
                "ftp://c.example",
                "www.d.example"
            ]
        );
        // The Python's character class, both halves of it.
        assert_eq!(
            urls("(see http://example.com) and <http://two.example>"),
            vec!["http://example.com", "http://two.example"]
        );
        assert_eq!(
            urls("a full stop: http://example.com/rules."),
            vec!["http://example.com/rules."],
            "the Python keeps it, and a path really can end in a dot"
        );
        assert!(urls("nothing here at all").is_empty());
        assert!(urls("").is_empty());
        // A scheme in the middle of a word is still a match for the Python's
        // regex, which has no word boundary — so it is one here too.
        assert_eq!(urls("xhttp://a.example"), vec!["http://a.example"]);
        // Bytes that are not ASCII must not split a character or run off the
        // end: this line is a peer's, and `urls` walks it by index.
        assert_eq!(
            urls("схема http://пример.рф/путь конец"),
            vec!["http://пример.рф/путь"]
        );
        assert!(urls("тут нет ссылок").is_empty());
    }

    /// The real clipboard, round-tripped. **Ignored by default**, because it
    /// replaces whatever the person running the tests had copied.
    ///
    /// It puts it back, which is the least it can do, and the restore is why
    /// this is worth having at all: the table above says `pbcopy` exists, and
    /// only this says the bytes arrive.
    ///
    ///     cargo test -p kdx-gui --lib desktop -- --ignored --nocapture
    #[test]
    #[ignore = "replaces the clipboard; run it deliberately"]
    #[cfg(target_os = "macos")]
    fn the_real_clipboard_round_trips() {
        let read = || -> String {
            String::from_utf8_lossy(
                &Command::new("pbpaste")
                    .output()
                    .expect("pbpaste")
                    .stdout,
            )
            .into_owned()
        };
        let before = read();
        let nonce = "kdx-gui clipboard check — ‹ünïcødé› and a\nsecond line";
        copy(nonce).expect("the copy");
        let got = read();
        // Put it back BEFORE asserting, so a failure does not also cost the
        // person their clipboard.
        let _ = copy(&before);
        assert_eq!(got, nonce);
    }
}
