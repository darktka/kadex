//! `kdx-gui` — the KDX client itself: the front door, the arguments, the
//! window, and the one closure the whole application runs inside.
//!
//! This file is deliberately thin. It decides *what was asked for*, builds an
//! [`App`], hands the [`Ui`](kdx_ui::app::Ui) to [`shell::Client`] once, and
//! then does nothing for the rest of the process's life except forward ticks.
//! Everything that is KDX — sessions, state, windows, chat — is behind
//! [`shell::Client::on_frame`], which is the single place the client acts
//! (§3 of the slice-6 contract).
//!
//! # Two rules carried from `kdx-cli/src/main.rs`
//!
//! **Nothing here is third-party, argument parsing included.** A KDX binary you
//! can download and run is the point of the port (`rust/README.md`), and a
//! command line of six flags is not a reason to take a dependency.
//!
//! **What was asked for goes to stdout, what went wrong goes to stderr.** This
//! binary's real output is a window, so the only things it ever prints are the
//! help and the version — which somebody asked for and may want to pipe — and
//! failures, which nobody asked for.
//!
//! # What is ported and what is invented
//!
//! Ported: the window is 1024x768 and titled `"KDX"`, which is
//! `impl/kdxui/app.py::App.__init__`'s default size and `impl/kdx_gui.py`'s
//! `App(title="KDX")`. `--trace PATH` is `kdx_gui.py`'s `__main__` block, which
//! reads `--trace` out of `sys.argv`, sets `ui.trace_path` and says so on the
//! terminal; it is a debugging artefact and not a log, so it is off unless
//! asked for.
//!
//! Invented, and said plainly because a reader must be able to tell: every
//! other flag. The Python's `__main__` reads three ad-hoc switches out of
//! `sys.argv` (`--trace`, `--selftest`, `--render`) and pre-fills the connect
//! window with `admin` / `adminpass` — right for a debugging script, wrong for
//! a client somebody runs. `--connect/--login/--password/--name` exist instead
//! so that a screenshot and the live-session test can be *reproduced* from a
//! command line rather than from someone typing, and `--scale` exists because
//! the scaling seam is the one thing a screenshot can prove.
//!
//! # The one thing this file may not do
//!
//! It must not grow logic. Anything that has to happen "at startup" — reading
//! the settings file, opening the connect window, pressing Connect for
//! `--connect` — happens in [`shell::Client::new`], where the settings that it
//! must agree with are. `main` knowing that a scale of 1.25 beats the settings
//! file's 1.5 would put the precedence rule in two places, and the second copy
//! is always the one that rots.

// The application's own modules are declared in `src/lib.rs`, not here.
//
// This crate is a library with a binary on top of it: `tests/` and `examples/`
// link against the library, and a bin-only crate gives them no `kdx_gui::` to
// name. A module added to `src/` therefore needs one line in `lib.rs`'s list —
// a file that is not on it is not compiled at all, and it does not warn.

use std::path::PathBuf;
use std::process::ExitCode;

use kdx_ui::app::App;

use kdx_gui::shell::Client;
use kdx_gui::Args;

// =============================================================================
// Constants
// =============================================================================

/// The version this binary reports; `Cargo.toml` is the one place it lives.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// protocol.md §3: the default listen port is 10700/tcp, and the vendor
/// server's own `setport` usage text reads `setport 10700`. Same constant and
/// same reason as `kdx-cli`'s.
const DEFAULT_PORT: u16 = 10700;

/// The SCREEN the client lays its windows out on, in logical pixels.
///
/// `impl/kdxui/app.py::App.__init__` is `width=1024, height=768, title="KDX"`
/// and `impl/kdx_gui.py`'s `__main__` takes both defaults. It used to be one
/// operating-system window that everything was drawn inside. It is not any
/// more: every KDX window is a real top-level window now, and this is the
/// fallback screen the placement rules measure against before the platform has
/// told us about a monitor. The client's coordinates were chosen for it — the
/// sidebar at `(10, 10)`, the first server window at `(300, 96)` — so the
/// number still has to be this number.
///
/// The title is gone with the single window: `App::new` has nothing to title,
/// and every window carries its own (`shell.rs`, `serverwin::title_for`, ...).
const WINDOW_W: u32 = 1024;
/// See [`WINDOW_W`].
const WINDOW_H: u32 = 768;

/// It worked, or the person closed the window.
const EXIT_OK: u8 = 0;
/// Something the person at the keyboard can fix: a bad flag, an address that
/// is not one, a scale that is not a number.
const EXIT_USAGE: u8 = 1;
/// The platform would not give us a window, an event loop or a surface — the
/// three [`kdx_ui::app::AppError`] cases. A retry might work on a machine with
/// a display; editing the command line will not, which is why it is not
/// [`EXIT_USAGE`]. `kdx-cli` uses 2 for the equivalent "the outside world said
/// no".
const EXIT_PLATFORM: u8 = 2;

// =============================================================================
// What a command line amounts to
// =============================================================================

/// The three things a command line can ask for.
///
/// `Debug` so a test can say `unwrap_err` on a `Result<Action, _>` and name the
/// line that was parsed when it fails.
#[derive(Debug)]
enum Action {
    /// Open a window and run.
    Run(Args),
    Help,
    Version,
}

// =============================================================================
// Entry
// =============================================================================

fn main() -> ExitCode {
    // `args_os` would let a non-UTF-8 argument through, but a login, a name and
    // a chat line all end up in a KDX message that is UTF-8 by protocol.md §2,
    // so refusing it at the door gives a better message than a lossy conversion
    // would. `kdx-cli`'s reasoning, and its wording.
    let mut argv = Vec::new();
    for (i, a) in std::env::args_os().enumerate().skip(1) {
        match a.into_string() {
            Ok(s) => argv.push(s),
            Err(bad) => {
                fail(&format!(
                    "argument {i} is not valid UTF-8 ({}); KDX strings are UTF-8 (protocol.md §2)",
                    bad.to_string_lossy()
                ));
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }

    // A bare `kdx-gui` is the normal way to start it, and NOT a request for
    // help — the opposite of `kdx-cli`, where a bare command has nothing to do.
    let action = match parse(&argv) {
        Ok(a) => a,
        Err(e) => {
            fail(&e);
            note("try `kdx-gui --help`.");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    match action {
        // Help and the version are the *answer to a question that was asked*,
        // so they go to stdout and can be piped; everything else this binary
        // says went wrong, and goes to stderr. `kdx-cli`'s split exactly.
        Action::Version => {
            println!("kdx-gui {VERSION}");
            ExitCode::from(EXIT_OK)
        }
        Action::Help => {
            print!("{HELP}");
            ExitCode::from(EXIT_OK)
        }
        Action::Run(args) => ExitCode::from(run(args)),
    }
}

/// Open the client's windows and run until the last one closes.
///
/// The whole application is the three lines in the middle. `Client::new` is
/// handed the [`Ui`](kdx_ui::app::Ui) once, before the platform exists, so that
/// everything it builds — the sidebar, the connect window, the theme — is on
/// screen in the first frame rather than one tick after it.
fn run(args: Args) -> u8 {
    if let Some(path) = args.trace.as_ref() {
        // `kdx_gui.py::__main__`: *"tracing this session to %s"*. Said out loud
        // because a trace file holds a session's frames and nobody should
        // discover afterwards that one was being written.
        note(&format!("tracing this session to {}", path.display()));
    }

    let mut app = App::new(WINDOW_W, WINDOW_H);

    // The waker is taken FIRST, and the two-line shape is load-bearing. The
    // contract's own `Client::new(app.ui_mut(), args, app.waker())` does not
    // compile: `app.ui_mut()` is a live mutable borrow of `app` for the whole
    // call, and `app.waker()` inside the same argument list is a second,
    // immutable one (E0502). Two-phase borrows do not reach it, because the
    // second borrow is of the same value the first one already reserved.
    let waker = app.waker();
    let mut client = Client::new(app.ui_mut(), args, waker);

    // `run_with`, not `run`: `App::run`'s callback fires only when a widget
    // produced an event, and a client whose work arrives from a worker thread
    // has nowhere to do it (CR-1 in the slice-6 contract, and `app.py::_tick`,
    // which drains its call queue and pumps each session before it asks whether
    // to draw). This closure is the whole of the client's outer loop.
    match app.run_with(move |ui, events| client.on_frame(ui, events)) {
        Ok(()) => EXIT_OK,
        Err(e) => {
            fail(&e.to_string());
            EXIT_PLATFORM
        }
    }
}

// =============================================================================
// Arguments
// =============================================================================

/// Walk the command line once.
///
/// Long flags with a value take it inline (`--scale=2`) or as the next word
/// (`--scale 2`); `-h` and `-V` are the only short ones, because they are the
/// only two anybody types by reflex. There are no positional arguments at all:
/// a bare word is far more likely to be an address somebody expected to work
/// than anything else, so it is refused *with* that suggestion rather than
/// silently ignored. A flag given twice: the last one wins, which is what a
/// shell alias with a correction typed on the end wants.
fn parse(args: &[String]) -> Result<Action, String> {
    let mut out = Args::default();
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        i += 1;

        let Some(long) = arg.strip_prefix("--") else {
            // Short flags, and only the two.
            match arg.as_str() {
                "-h" => return Ok(Action::Help),
                "-V" => return Ok(Action::Version),
                w => {
                    return Err(if w.starts_with('-') {
                        format!("unknown flag {w}")
                    } else {
                        format!("'{w}' is not a flag; an address goes after --connect")
                    })
                }
            }
        };

        // `--flag=value` and `--flag value` are the same thing, resolved here so
        // that no flag below has to care which was typed.
        let (name, inline) = match long.split_once('=') {
            Some((n, v)) => (n, Some(v.to_string())),
            None => (long, None),
        };

        match name {
            "help" => {
                no_value(name, &inline)?;
                return Ok(Action::Help);
            }
            "version" => {
                no_value(name, &inline)?;
                return Ok(Action::Version);
            }
            "connect" => {
                let v = take_value(args, &mut i, name, inline)?;
                out.connect = Some(parse_address(&v, DEFAULT_PORT)?);
            }
            "login" => out.login = Some(take_value(args, &mut i, name, inline)?),
            "password" => out.password = Some(take_value(args, &mut i, name, inline)?),
            "name" => out.name = Some(take_value(args, &mut i, name, inline)?),
            "scale" => {
                let v = take_value(args, &mut i, name, inline)?;
                out.scale = Some(parse_scale(&v)?);
            }
            "trace" => out.trace = Some(PathBuf::from(take_value(args, &mut i, name, inline)?)),
            other => return Err(format!("unknown flag --{other}")),
        }
    }

    Ok(Action::Run(out))
}

/// The value of a flag that needs one: what came after the `=`, or the next
/// word. `kdx-cli::take_value`, minus the short-flag clustering this binary has
/// no flags for.
fn take_value(
    args: &[String],
    i: &mut usize,
    name: &str,
    inline: Option<String>,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v);
    }
    match args.get(*i) {
        Some(v) => {
            *i += 1;
            Ok(v.clone())
        }
        None => Err(format!("--{name} needs a value")),
    }
}

/// Refuse `--help=yes`. A switch given a value is somebody expecting it to mean
/// something, and quietly ignoring it is how a command line ends up lying about
/// what it did.
fn no_value(name: &str, inline: &Option<String>) -> Result<(), String> {
    match inline {
        Some(_) => Err(format!("--{name} takes no value")),
        None => Ok(()),
    }
}

/// Split `HOST`, `HOST:PORT` or `[v6]:PORT` into the two.
///
/// Ported from `kdx-cli/src/main.rs::parse_server`, brackets and all, so that
/// the two clients accept exactly the same addresses. The bracket rule is not
/// decoration: `::1` is a legal host and `::1:10700` cannot be told from it, so
/// an unbracketed address with two or more colons is an IPv6 literal carrying
/// no port and is treated as one.
fn parse_address(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("the server address is empty".to_string());
    }

    if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!(
                "{spec}: an address opening with '[' needs a closing ']'"
            ));
        };
        if host.is_empty() {
            return Err(format!("{spec}: the brackets hold no address"));
        }
        return match after {
            "" => Ok((host.to_string(), default_port)),
            _ => match after.strip_prefix(':') {
                Some(p) => Ok((host.to_string(), parse_port(p)?)),
                None => Err(format!("{spec}: expected ':port' after ']', got '{after}'")),
            },
        };
    }

    match spec.split_once(':') {
        Some((_, tail)) if tail.contains(':') => Ok((spec.to_string(), default_port)),
        Some((host, port)) => {
            if host.is_empty() {
                return Err(format!("{spec}: no host before the ':'"));
            }
            Ok((host.to_string(), parse_port(port)?))
        }
        None => Ok((spec.to_string(), default_port)),
    }
}

/// A port number, refusing 0 — `kdx-cli::parse_port`, ported.
fn parse_port(text: &str) -> Result<u16, String> {
    if text.is_empty() {
        return Err("the address ends in ':' with no port after it".to_string());
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("'{text}' is not a port number in 1-65535")),
        Ok(p) => Ok(p),
    }
}

/// The text size.
///
/// Refused here rather than clamped, although [`kdx_ui::app::Ui::set_scale`]
/// would clamp it happily. Nothing inside the client can ask for an impossible
/// size — the Commands menu offers five fixed steps from 0.75 to 2.0 — so a
/// command line that does is a typo, and drawing at 3.0 for somebody who typed
/// 30 is worse than saying so. The bounds are the toolkit's own, named rather
/// than copied, so the two cannot drift apart.
fn parse_scale(text: &str) -> Result<f32, String> {
    use kdx_ui::app::{MAX_SCALE, MIN_SCALE};

    match text.parse::<f32>() {
        Ok(s) if s.is_finite() && (MIN_SCALE..=MAX_SCALE).contains(&s) => Ok(s),
        Ok(_) => Err(format!(
            "a text size of '{text}' is outside {MIN_SCALE:.2} to {MAX_SCALE:.2}"
        )),
        Err(_) => Err(format!("'{text}' is not a number")),
    }
}

// =============================================================================
// Talking to the terminal
// =============================================================================

/// Something went wrong, and it is the last thing this process will say.
fn fail(msg: &str) {
    eprintln!("kdx-gui: {msg}");
}

/// Something worth knowing, on the way past.
fn note(msg: &str) {
    eprintln!("kdx-gui: {msg}");
}

/// The help. Short on purpose: the client explains itself once it is open, and
/// this is only the list of things you cannot ask it from inside the window.
const HELP: &str = "\
kdx-gui — the KDX client

usage: kdx-gui [options]

  --connect HOST[:PORT]  fill the connect window in and press Connect.
                         The port defaults to 10700.
  --login LOGIN          the account to log in as
  --password PASSWORD    its password. Visible to anything that can list
                         processes — leave it out and type it in the window.
  --name NAME            the name other people see. Defaults to the one in
                         ~/.kdx/settings.conf, then to the login.
  --scale S              draw the whole client this much bigger, 0.75 to 3.0.
                         Also on the Commands menu, where it is remembered.
  --trace PATH           write every frame of every session to PATH. A
                         debugging artefact, not a log.
  -h, --help             this
  -V, --version          the version

With no options at all it opens the connect window and waits, which is the
ordinary way to start it.
";

// =============================================================================
// Tests
// =============================================================================
//
// Only the command line is testable here; everything else this file does is
// `App::run_with`, which needs a display. `tests/headless_client.rs` drives the
// same `Client::on_frame` the closure above calls, so what is untested here is
// exactly the two lines that build the window and nothing more.

#[cfg(test)]
mod tests {
    use super::*;

    fn args(line: &[&str]) -> Result<Args, String> {
        match parse(&line.iter().map(|s| s.to_string()).collect::<Vec<_>>())? {
            Action::Run(a) => Ok(a),
            Action::Help => Err("help".to_string()),
            Action::Version => Err("version".to_string()),
        }
    }

    #[test]
    fn bare_command_line_runs() {
        let a = args(&[]).unwrap();
        assert!(a.connect.is_none() && a.login.is_none() && a.scale.is_none());
    }

    #[test]
    fn a_value_may_be_inline_or_the_next_word() {
        assert_eq!(args(&["--login", "admin"]).unwrap().login.unwrap(), "admin");
        assert_eq!(args(&["--login=admin"]).unwrap().login.unwrap(), "admin");
        // An empty inline value is a value: `--password=` is how you say "no
        // password" without the shell eating the word.
        assert_eq!(args(&["--password="]).unwrap().password.unwrap(), "");
    }

    #[test]
    fn the_port_defaults_and_the_forms_agree_with_kdx_cli() {
        assert_eq!(
            args(&["--connect", "kdx.example"])
                .unwrap()
                .connect
                .unwrap(),
            ("kdx.example".to_string(), DEFAULT_PORT)
        );
        assert_eq!(
            args(&["--connect", "127.0.0.1:9999"])
                .unwrap()
                .connect
                .unwrap(),
            ("127.0.0.1".to_string(), 9999)
        );
        // Two colons and no brackets: an IPv6 literal, not a port.
        assert_eq!(
            args(&["--connect", "::1"]).unwrap().connect.unwrap(),
            ("::1".to_string(), DEFAULT_PORT)
        );
        assert_eq!(
            args(&["--connect", "[::1]:9999"]).unwrap().connect.unwrap(),
            ("::1".to_string(), 9999)
        );
    }

    #[test]
    fn bad_addresses_are_refused_with_the_reason() {
        for bad in [
            "",
            " ",
            "host:0",
            "host:70000",
            "host:",
            ":10700",
            "[::1",
            "[]",
        ] {
            let e = args(&["--connect", bad]).unwrap_err();
            assert!(!e.is_empty(), "{bad} was accepted");
        }
    }

    #[test]
    fn scale_is_refused_outside_the_toolkits_own_bounds() {
        use kdx_ui::app::{MAX_SCALE, MIN_SCALE};

        assert_eq!(args(&["--scale", "1.25"]).unwrap().scale.unwrap(), 1.25);
        assert_eq!(
            args(&["--scale", &MIN_SCALE.to_string()])
                .unwrap()
                .scale
                .unwrap(),
            MIN_SCALE
        );
        assert_eq!(
            args(&["--scale", &MAX_SCALE.to_string()])
                .unwrap()
                .scale
                .unwrap(),
            MAX_SCALE
        );
        // 30 is what a typo for 3.0 looks like, and it is the case this test
        // exists for: it must not quietly become 3.0.
        for bad in ["30", "0", "-1", "", "big", "nan", "inf"] {
            assert!(args(&["--scale", bad]).is_err(), "{bad} was accepted");
        }
    }

    #[test]
    fn help_and_version_win_wherever_they_appear() {
        assert!(matches!(
            parse(&["--login".into(), "x".into(), "-h".into()]),
            Ok(Action::Help)
        ));
        assert!(matches!(parse(&["--help".into()]), Ok(Action::Help)));
        assert!(matches!(parse(&["-V".into()]), Ok(Action::Version)));
        assert!(matches!(parse(&["--version".into()]), Ok(Action::Version)));
    }

    #[test]
    fn a_flag_that_needs_a_value_and_has_none_is_an_error() {
        assert!(parse(&["--login".into()]).is_err());
        assert!(parse(&["--connect".into()]).is_err());
        assert!(parse(&["--trace".into()]).is_err());
    }

    #[test]
    fn switches_take_no_value_and_words_are_not_arguments() {
        assert!(parse(&["--help=yes".into()]).is_err());
        assert!(parse(&["--nonsense".into()]).is_err());
        assert!(parse(&["-x".into()]).is_err());
        // The message for a bare word points at the flag that was meant.
        let e = parse(&["127.0.0.1".into()]).unwrap_err();
        assert!(e.contains("--connect"), "{e}");
    }

    #[test]
    fn a_trace_path_is_taken_as_given() {
        let a = args(&["--trace", "/tmp/kdx trace.txt"]).unwrap();
        assert_eq!(a.trace.unwrap(), PathBuf::from("/tmp/kdx trace.txt"));
    }
}
