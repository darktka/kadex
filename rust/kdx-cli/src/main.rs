//! `kdx` — the front of the command-line client: arguments, help and exit
//! codes. Every command lives in [`commands`] and this file only decides which
//! one to call and with what.
//!
//! Two rules shape the whole file. **Nothing here is third-party**, argument
//! parsing included, because a KDX binary you can download and run is the
//! point of the port (`rust/README.md`). And **stdout is data**: one record
//! per line, tab-separated, no headers, so `kdx users | cut -f2` works and
//! progress never lands in a pipe. Everything conversational goes to stderr.

mod commands;

use std::io::{self, Read, Write};
use std::process::ExitCode;

use commands::Ctx;

/// The version this binary reports; `Cargo.toml` is the one place it lives.
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// protocol.md §3: the default listen port is 10700/tcp, and the vendor
/// server's own `setport` usage text reads `setport 10700`.
const DEFAULT_PORT: u16 = 10700;

/// It worked.
const EXIT_OK: u8 = 0;
/// Something the person at the keyboard can fix: a bad argument, a refused
/// login, a newsgroup that is not there.
const EXIT_USAGE: u8 = 1;
/// The connection failed — no route, no listener, not a KDX peer, a peer that
/// hung up. A retry might work; editing the command line will not.
const EXIT_CONN: u8 = 2;

// --- the commands ----------------------------------------------------------

/// A resolved command, with its arguments already checked.
///
/// This is deliberately one flat enum rather than the nested shape of the
/// command line: `news post` and `files get` differ only in what they carry.
#[derive(Debug)]
enum Cmd {
    Users,
    Info,
    Watch {
        seconds: Option<u64>,
    },
    Chat {
        say: Option<String>,
        seconds: Option<u64>,
    },
    NewsList,
    NewsRead {
        group: String,
    },
    NewsPost {
        group: String,
        title: String,
        /// `None` means "read it from stdin", and it is resolved late so that
        /// parsing stays free of side effects — see [`run`].
        body: Option<String>,
    },
    FilesLs {
        path: String,
    },
    FilesGet {
        path: String,
        dest: Option<String>,
    },
    Tracker {
        group: Option<String>,
    },
}

impl Cmd {
    /// The port to dial when the address named none.
    ///
    /// A tracker is a different program on a different port — protocol.md
    /// §7.9a is `CONFIRMED` that `KDXTrackerServ` listens on **10800** — so
    /// `kdx -s host tracker` has to mean 10800 or it dials a server that is
    /// not there. An explicit `host:port` still wins.
    fn default_port(&self) -> u16 {
        match self {
            Self::Tracker { .. } => kdx_net::tracker::TRACKER_PORT,
            _ => DEFAULT_PORT,
        }
    }
}

// --- what a parsed command line amounts to ---------------------------------

/// The three things a command line can ask for.
enum Action {
    Run(Cmd),
    Help(Topic),
    Version,
}

/// Which help text to print. `kdx news --help`, `kdx --help news` and
/// `kdx help news` all land on the same one.
#[derive(Clone, Copy, Debug)]
enum Topic {
    General,
    Users,
    Info,
    Watch,
    Chat,
    News,
    Files,
    Tracker,
}

fn main() -> ExitCode {
    install_panic_hook();

    // `args_os` would let a non-UTF-8 argument through, but every string here
    // ends up in a KDX message that is UTF-8 by protocol.md §2, so refusing it
    // at the door gives a better message than a lossy conversion would.
    let mut args = Vec::new();
    for (i, a) in std::env::args_os().enumerate().skip(1) {
        match a.into_string() {
            Ok(s) => args.push(s),
            Err(bad) => {
                fail(&format!(
                    "argument {i} is not valid UTF-8 ({}); KDX strings are UTF-8 (protocol.md §2)",
                    bad.to_string_lossy()
                ));
                return ExitCode::from(EXIT_USAGE);
            }
        }
    }

    // Bare `kdx` is someone finding out what this is, not a mistake.
    if args.is_empty() {
        out(help_text(Topic::General));
        return ExitCode::from(EXIT_OK);
    }

    let (flags, action) = match parse(&args) {
        Ok(parsed) => parsed,
        Err(e) => {
            fail(&e);
            note("try `kdx --help`.");
            return ExitCode::from(EXIT_USAGE);
        }
    };

    match action {
        Action::Version => {
            out(&format!("kdx {VERSION}\n"));
            ExitCode::from(EXIT_OK)
        }
        Action::Help(topic) => {
            out(help_text(topic));
            ExitCode::from(EXIT_OK)
        }
        Action::Run(cmd) => ExitCode::from(run(&flags, cmd)),
    }
}

/// Build the context, resolve anything that needs the outside world, and call
/// into `commands`.
fn run(flags: &Flags, cmd: Cmd) -> u8 {
    let ctx = match build_ctx(flags, cmd.default_port()) {
        Ok(ctx) => ctx,
        Err(e) => {
            fail(&e);
            return EXIT_USAGE;
        }
    };

    let result = match cmd {
        Cmd::Users => commands::users(&ctx),
        Cmd::Info => commands::info(&ctx),
        Cmd::Watch { seconds } => commands::watch(&ctx, seconds),
        Cmd::Chat { say, seconds } => commands::chat(&ctx, say.as_deref(), seconds),
        Cmd::NewsList => commands::news_list(&ctx),
        Cmd::NewsRead { group } => commands::news_read(&ctx, &group),
        Cmd::NewsPost { group, title, body } => {
            // Late, and only for the command that needs it: reading stdin is
            // the one thing parsing must not do speculatively, because it
            // blocks a terminal that has nothing to say.
            let body = match body {
                Some(b) => b,
                None => match read_stdin_body(ctx.quiet) {
                    Ok(b) => b,
                    Err(e) => {
                        fail(&e);
                        return EXIT_USAGE;
                    }
                },
            };
            commands::news_post(&ctx, &group, &title, &body)
        }
        Cmd::FilesLs { path } => commands::files_ls(&ctx, &path),
        Cmd::FilesGet { path, dest } => commands::files_get(&ctx, &path, dest.as_deref()),
        Cmd::Tracker { group } => commands::tracker(&ctx, group.as_deref()),
    };

    match result {
        Ok(()) => EXIT_OK,
        Err(e) => {
            fail(&e);
            classify(&e)
        }
    }
}

/// Split a command's failure into "you can fix this" (1) and "the connection
/// went wrong" (2).
///
/// `commands` returns `Result<(), String>`, so the only thing left to read is
/// the text. That is a guess, and it is made in one place so it can be deleted
/// the day the contract carries a typed error instead.
///
/// The fixable phrases are tested first, because the specific case beats the
/// general one both ways round: "the server refused this login" is a password
/// to fix and not the dead port that "connection refused" means, and "cannot
/// create /nope/x: ... (os error 2)" is a directory to fix even though every
/// other "os error" here is a socket. Each phrase is long enough to say which
/// of the two it is.
fn classify(err: &str) -> u8 {
    let e = err.to_ascii_lowercase();

    // Said by the server or by us about the request, whatever else the text
    // mentions. Checked before the connection phrases because a refusal
    // explains itself by talking about the address and the port.
    const FIXABLE: &[&str] = &[
        "refused this login",
        "refused the login",
        // kdx-net's own wording for a login outside 3-31 characters (§4.1a).
        "login is ",
        "wrong password",
        "cannot use this password",
        "no newsgroup called",
        "no such newsgroup",
        "no such group",
        "no such folder",
        "not a folder",
        "permission",
        "not allowed",
        // A local file that cannot be written is the user's to fix, and its
        // message carries an "os error" that would otherwise read as a
        // connection failure — which is why these are tested first.
        "cannot write",
        "cannot create",
        "already exists",
    ];
    if FIXABLE.iter().any(|p| e.contains(p)) {
        return EXIT_USAGE;
    }

    // Anything that means the bytes did not get there and back.
    const CONNECTION: &[&str] = &[
        "os error",
        "connection refused",
        "connection reset",
        "connection aborted",
        "timed out",
        "timeout",
        "unreachable",
        "no route",
        "failed to lookup",
        "name or service",
        "no such host",
        "not a kdx peer",
        "the peer closed",
        "desynchronised",
        "broken pipe",
        // Nothing came back in time: the request was fine, the conversation
        // was not.
        "arrived within",
        "came back",
        "the transfer failed after",
        "and then stopped",
    ];
    if CONNECTION.iter().any(|p| e.contains(p)) {
        return EXIT_CONN;
    }

    // Everything else — a server error code, a malformed payload — is nearer
    // "the request was wrong" than "the wire was wrong".
    EXIT_USAGE
}

// --- the context -----------------------------------------------------------

/// Every global flag, before the environment and the defaults are folded in.
#[derive(Default, Debug)]
struct Flags {
    server: Option<String>,
    login: Option<String>,
    password: Option<String>,
    name: Option<String>,
    quiet: bool,
}

/// Fold flags, environment and defaults into what `commands` needs.
///
/// The order is flag, then environment, then default, so `KDX_PASSWORD` can
/// keep a password out of shell history while `--password` still overrides it
/// for one call.
fn build_ctx(flags: &Flags, default_port: u16) -> Result<Ctx, String> {
    let server = flags
        .server
        .clone()
        .or_else(|| env_var("KDX_SERVER"))
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let (host, port) = parse_server(&server, default_port)?;

    let mut login = flags
        .login
        .clone()
        .or_else(|| env_var("KDX_LOGIN"))
        .unwrap_or_default();

    // A bare `kdx` logs in as the server's guest ACCOUNT. An empty login is
    // not a guest login - a real server refuses it, which was checked against
    // the vendor's own binary with guest access both on and off. protocol.md
    // §4.4 is about the KEY an empty password derives, not about accounts,
    // and the no-login opener of §7.9a/§8 belongs to trackers and DCC.
    if login.is_empty() {
        login = "guest".to_string();
    }
    if !login.is_empty() {
        let n = login.len();
        if n < kdx_net::handshake::LOGIN_MIN {
            return Err(format!(
                "the login is {n} bytes; a KDX server refuses anything under {} \
                 (protocol.md §4.1a). Leave --login out entirely to log in as a guest",
                kdx_net::handshake::LOGIN_MIN
            ));
        }
        if n > kdx_net::handshake::LOGIN_MAX {
            return Err(format!(
                "the login is {n} bytes; a KDX server refuses anything over {} (protocol.md §4.1a)",
                kdx_net::handshake::LOGIN_MAX
            ));
        }
    }

    let password = flags
        .password
        .clone()
        .or_else(|| env_var("KDX_PASSWORD"))
        .unwrap_or_default();

    // A password with no login is a state no vendor client can produce: the
    // key would be SHA1(password) while the opener carries no account name,
    // which is neither an account login nor the guest key of §4.4. Worth a
    // word, not a refusal — probing is a legitimate use of this client.
    if login.is_empty() && !password.is_empty() && !flags.quiet {
        note(
            "a password with no --login: the session key becomes SHA1(that password) while the \
             opener names no account, which is neither an account login nor the guest key \
             (protocol.md §4.4).",
        );
    }

    // The name others see. Defaulting it to the login keeps a logged-in user
    // recognisable; a guest has no login to borrow.
    let name = match &flags.name {
        Some(n) => n.clone(),
        None => {
            if login.is_empty() {
                "guest".to_string()
            } else {
                login.clone()
            }
        }
    };
    // The user record's name length is a u16be but the Python caps it at 255
    // and the port keeps that for byte-parity (`build_set_identity`). Refusing
    // beats silently posting a truncated name.
    if name.len() > 255 {
        return Err(format!(
            "--name is {} bytes and KDX carries at most 255",
            name.len()
        ));
    }

    Ok(Ctx {
        host,
        port,
        login,
        password,
        name,
        quiet: flags.quiet,
    })
}

/// An environment variable, treating "not set", "not UTF-8" and "empty" alike.
///
/// Empty counts as unset so that `KDX_SERVER=` in a stale profile cannot leave
/// the client with no host at all.
fn env_var(key: &str) -> Option<String> {
    std::env::var(key).ok().filter(|v| !v.is_empty())
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`.
///
/// A bare IPv6 literal has to be bracketed to carry a port, which is the
/// convention everything else uses and the only way `::1:10700` can be read
/// without guessing.
fn parse_server(spec: &str, default_port: u16) -> Result<(String, u16), String> {
    let spec = spec.trim();
    if spec.is_empty() {
        return Err("the server address is empty".to_string());
    }

    if let Some(rest) = spec.strip_prefix('[') {
        let Some((host, after)) = rest.split_once(']') else {
            return Err(format!("{spec}: an address opening with '[' needs a closing ']'"));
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
        // Two or more colons and no brackets: an unbracketed IPv6 literal,
        // which cannot also be carrying a port.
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

fn parse_port(text: &str) -> Result<u16, String> {
    if text.is_empty() {
        return Err("the address ends in ':' with no port after it".to_string());
    }
    match text.parse::<u16>() {
        Ok(0) | Err(_) => Err(format!("'{text}' is not a port number in 1-65535")),
        Ok(p) => Ok(p),
    }
}

/// The body of a news post, when it was not given on the command line.
///
/// Reading stdin is what makes `news post` scriptable — a body with newlines
/// in it does not survive a shell argument well — but it also means a bare
/// `kdx news post G T` sits waiting on a terminal, so say so first.
fn read_stdin_body(quiet: bool) -> Result<String, String> {
    if !quiet {
        note("reading the post body from stdin; end it with Ctrl-D.");
    }
    let mut body = String::new();
    io::stdin()
        .read_to_string(&mut body)
        .map_err(|e| format!("cannot read the post body from stdin: {e}"))?;
    // A trailing newline is the shell's, not the author's: `echo hi | kdx
    // news post` should not post a blank last line.
    while body.ends_with('\n') || body.ends_with('\r') {
        body.pop();
    }
    Ok(body)
}

// --- parsing ---------------------------------------------------------------

/// Every flag this client knows, and whether it takes a value.
///
/// One table, so an unknown flag is caught where it is written rather than
/// swallowing the next word as its value and failing somewhere confusing.
/// Which command *accepts* which flag is checked later, once the command is
/// known, so `kdx users --title x` can say so plainly.
const FLAGS: &[(&str, char, bool)] = &[
    // (long name, short letter or '\0', takes a value)
    ("server", 's', true),
    ("login", 'l', true),
    ("password", 'p', true),
    ("name", 'n', true),
    ("quiet", 'q', false),
    ("help", 'h', false),
    ("version", 'V', false),
    ("seconds", '\0', true),
    ("say", '\0', true),
    ("title", '\0', true),
    ("body", '\0', true),
    ("output", 'o', true),
];

fn flag_by_long(name: &str) -> Option<&'static (&'static str, char, bool)> {
    FLAGS.iter().find(|f| f.0 == name)
}

fn flag_by_short(c: char) -> Option<&'static (&'static str, char, bool)> {
    FLAGS.iter().find(|f| f.1 == c && c != '\0')
}

/// Everything a command line said, before it is known what it means.
#[derive(Default)]
struct Raw {
    words: Vec<String>,
    globals: Flags,
    help: bool,
    version: bool,
    /// Command flags, in the order they were written, so a flag on the wrong
    /// command can be named in the error and a repeat can be refused.
    opts: Vec<(&'static str, String)>,
}

impl Raw {
    /// The single value of a command flag, or `None`.
    fn opt(&self, name: &str) -> Result<Option<&str>, String> {
        let mut found = None;
        for (n, v) in &self.opts {
            if *n == name {
                if found.is_some() {
                    return Err(format!("--{name} was given twice"));
                }
                found = Some(v.as_str());
            }
        }
        Ok(found)
    }

    /// Refuse any command flag the command in hand does not take.
    fn only(&self, allowed: &[&str], cmd: &str) -> Result<(), String> {
        for (n, _) in &self.opts {
            if !allowed.contains(n) {
                return Err(format!("`kdx {cmd}` takes no --{n}"));
            }
        }
        Ok(())
    }
}

/// Walk the command line once, then decide what it meant.
fn parse(args: &[String]) -> Result<(Flags, Action), String> {
    let raw = scan(args)?;
    let action = resolve(&raw)?;
    Ok((raw.globals, action))
}

/// The lexer: flags off, words kept in order.
///
/// Flags are accepted anywhere, before or after the command, because
/// `kdx users --server x` is what people type. `--` ends flag parsing so a
/// chat line or a path may start with a dash.
fn scan(args: &[String]) -> Result<Raw, String> {
    let mut raw = Raw::default();
    let mut only_words = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        i += 1;

        // A lone "-" is a word: some tools read it as stdin, and a path
        // component could be one.
        if only_words || arg == "-" || !arg.starts_with('-') {
            raw.words.push(arg.clone());
            continue;
        }
        if arg == "--" {
            only_words = true;
            continue;
        }

        if let Some(long) = arg.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((n, v)) => (n, Some(v.to_string())),
                None => (long, None),
            };
            let Some(&(name, _, takes_value)) = flag_by_long(name) else {
                return Err(format!("unknown flag --{name}"));
            };
            let value = if takes_value {
                Some(match inline {
                    Some(v) => v,
                    None => take_value(args, &mut i, name)?,
                })
            } else {
                if inline.is_some() {
                    return Err(format!("--{name} takes no value"));
                }
                None
            };
            set(&mut raw, name, value);
            continue;
        }

        // Short flags, clustered: -q, -qs HOST, -sHOST, -s=HOST.
        let body = &arg[1..];
        for (at, c) in body.char_indices() {
            let Some(&(name, _, takes_value)) = flag_by_short(c) else {
                return Err(format!("unknown flag -{c}"));
            };
            if !takes_value {
                set(&mut raw, name, None);
                continue;
            }
            // A value-taking short ends the cluster: the rest of the word is
            // its value, or the next word if there is no rest.
            let rest = &body[at + c.len_utf8()..];
            let value = if rest.is_empty() {
                take_value(args, &mut i, name)?
            } else {
                rest.strip_prefix('=').unwrap_or(rest).to_string()
            };
            set(&mut raw, name, Some(value));
            break;
        }
    }

    Ok(raw)
}

/// The word after a flag that needs one.
fn take_value(args: &[String], i: &mut usize, name: &str) -> Result<String, String> {
    match args.get(*i) {
        Some(v) => {
            *i += 1;
            Ok(v.clone())
        }
        None => Err(format!("--{name} needs a value")),
    }
}

/// File one parsed flag. Globals land in [`Flags`]; the rest wait for the
/// command that will judge them.
fn set(raw: &mut Raw, name: &'static str, value: Option<String>) {
    // A value-taking flag always arrives with a value and a switch never
    // does — `scan` is the only caller and it guarantees that — so the
    // `unwrap_or_default` below can only ever see the value that is there.
    let v = value.unwrap_or_default();
    match name {
        "server" => raw.globals.server = Some(v),
        "login" => raw.globals.login = Some(v),
        "password" => raw.globals.password = Some(v),
        "name" => raw.globals.name = Some(v),
        "quiet" => raw.globals.quiet = true,
        "help" => raw.help = true,
        "version" => raw.version = true,
        other => raw.opts.push((other, v)),
    }
}

/// A duration in whole seconds.
fn parse_seconds(text: &str) -> Result<u64, String> {
    // Zero is allowed and means what it says: `commands` makes the deadline
    // "now", so `chat --say ... --seconds 0` says its line and leaves. That is
    // the shape a script wants, so it must not be rejected here.
    match text.parse::<u64>() {
        Ok(n) => Ok(n),
        Err(_) => Err(format!(
            "'{text}' is not a whole number of seconds"
        )),
    }
}

/// Turn the words and flags into one [`Action`].
fn resolve(raw: &Raw) -> Result<Action, String> {
    if raw.version {
        return Ok(Action::Version);
    }

    let words: Vec<&str> = raw.words.iter().map(String::as_str).collect();
    let first = words.first().copied().unwrap_or("");

    // `kdx help [topic]` is the same road as `--help`, so that neither habit
    // is wrong.
    if first == "help" {
        return Ok(Action::Help(topic_for(words.get(1).copied())?));
    }
    if first == "version" {
        return Ok(Action::Version);
    }
    // --help anywhere means "explain the command I was typing".
    if raw.help {
        return Ok(Action::Help(topic_for(words.first().copied())?));
    }
    if words.is_empty() {
        return Err("no command given".to_string());
    }

    let rest = &words[1..];
    match first {
        "users" => {
            raw.only(&[], "users")?;
            no_extra_words(rest, "users")?;
            Ok(Action::Run(Cmd::Users))
        }
        "info" => {
            raw.only(&[], "info")?;
            no_extra_words(rest, "info")?;
            Ok(Action::Run(Cmd::Info))
        }
        "watch" => resolve_watch(raw, rest),
        "chat" => resolve_chat(raw, rest),
        "news" => resolve_news(raw, rest),
        "files" => resolve_files(raw, rest),
        "tracker" => resolve_tracker(raw, rest),
        other => Err(format!(
            "unknown command '{other}'. The commands are: users, info, watch, chat, news, \
             files, tracker, help, version"
        )),
    }
}

fn resolve_watch(raw: &Raw, rest: &[&str]) -> Result<Action, String> {
    raw.only(&["seconds"], "watch")?;
    // `kdx watch 60` and `kdx watch --seconds 60` are the same thing; giving
    // both is a mistake worth naming rather than silently preferring one.
    let flag = raw.opt("seconds")?;
    let seconds = match (flag, rest.first()) {
        (Some(_), Some(_)) => {
            return Err("the duration was given twice, once as --seconds and once as an argument"
                .to_string())
        }
        (Some(s), None) => Some(parse_seconds(s)?),
        (None, Some(w)) => Some(parse_seconds(w)?),
        (None, None) => None,
    };
    no_extra_words(rest.get(1..).unwrap_or(&[]), "watch")?;
    Ok(Action::Run(Cmd::Watch { seconds }))
}

fn resolve_chat(raw: &Raw, rest: &[&str]) -> Result<Action, String> {
    raw.only(&["seconds", "say"], "chat")?;
    let seconds = match raw.opt("seconds")? {
        Some(s) => Some(parse_seconds(s)?),
        None => None,
    };
    // Unquoted words are joined rather than refused: `kdx chat back in ten`
    // is what a hurried person types, and the alternative is an error about
    // shell quoting in the middle of a conversation.
    let joined = rest.join(" ");
    let say = match (raw.opt("say")?, joined.is_empty()) {
        (Some(_), false) => {
            return Err("the message was given twice, once as --say and once as an argument"
                .to_string())
        }
        (Some(s), true) => Some(s.to_string()),
        (None, false) => Some(joined),
        (None, true) => None,
    };
    Ok(Action::Run(Cmd::Chat { say, seconds }))
}

fn resolve_news(raw: &Raw, rest: &[&str]) -> Result<Action, String> {
    let Some(sub) = rest.first().copied() else {
        return Err("`kdx news` needs one of: list, read GROUP, post GROUP TITLE".to_string());
    };
    let rest = &rest[1..];
    match sub {
        "list" => {
            raw.only(&[], "news list")?;
            no_extra_words(rest, "news list")?;
            Ok(Action::Run(Cmd::NewsList))
        }
        "read" => {
            raw.only(&[], "news read")?;
            let Some(group) = rest.first().copied() else {
                return Err("`kdx news read` needs a newsgroup: kdx news read GROUP".to_string());
            };
            no_extra_words(rest.get(1..).unwrap_or(&[]), "news read")?;
            Ok(Action::Run(Cmd::NewsRead {
                group: group.to_string(),
            }))
        }
        "post" => {
            raw.only(&["title", "body"], "news post")?;
            let Some(group) = rest.first().copied() else {
                return Err(
                    "`kdx news post` needs a newsgroup: kdx news post GROUP TITLE".to_string()
                );
            };
            // A flag fills its slot; what is left over fills the rest in
            // order. So `--title x GROUP BODY` and `GROUP "x" BODY` agree.
            let mut spare = rest[1..].iter();
            let title = match raw.opt("title")? {
                Some(t) => t.to_string(),
                None => match spare.next() {
                    Some(t) => (*t).to_string(),
                    None => {
                        return Err("`kdx news post` needs a title: kdx news post GROUP TITLE"
                            .to_string())
                    }
                },
            };
            let body = match raw.opt("body")? {
                Some(b) => Some(b.to_string()),
                // Not "" — `None` means "read stdin", which is what makes a
                // multi-line post possible at all.
                None => spare.next().map(|b| (*b).to_string()),
            };
            let leftover: Vec<&str> = spare.copied().collect();
            no_extra_words(&leftover, "news post")?;
            Ok(Action::Run(Cmd::NewsPost {
                group: group.to_string(),
                title,
                body,
            }))
        }
        other => Err(format!(
            "unknown news command '{other}'; it is one of: list, read, post"
        )),
    }
}

fn resolve_files(raw: &Raw, rest: &[&str]) -> Result<Action, String> {
    let Some(sub) = rest.first().copied() else {
        return Err("`kdx files` needs one of: ls [PATH], get PATH [DEST]".to_string());
    };
    let rest = &rest[1..];
    match sub {
        "ls" => {
            raw.only(&[], "files ls")?;
            // No path is the server's root, which is what a 400 with an empty
            // payload asks for (protocol.md §7.3).
            let path = rest.first().copied().unwrap_or("/").to_string();
            no_extra_words(rest.get(1..).unwrap_or(&[]), "files ls")?;
            Ok(Action::Run(Cmd::FilesLs { path }))
        }
        "get" => {
            raw.only(&["output"], "files get")?;
            let Some(path) = rest.first().copied() else {
                return Err("`kdx files get` needs a path: kdx files get PATH [DEST]".to_string());
            };
            let mut spare = rest[1..].iter();
            let dest = match raw.opt("output")? {
                Some(d) => Some(d.to_string()),
                None => spare.next().map(|d| (*d).to_string()),
            };
            let leftover: Vec<&str> = spare.copied().collect();
            no_extra_words(&leftover, "files get")?;
            Ok(Action::Run(Cmd::FilesGet {
                path: path.to_string(),
                dest,
            }))
        }
        other => Err(format!(
            "unknown files command '{other}'; it is one of: ls, get"
        )),
    }
}

fn resolve_tracker(raw: &Raw, rest: &[&str]) -> Result<Action, String> {
    raw.only(&[], "tracker")?;
    let group = rest.first().map(|g| (*g).to_string());
    no_extra_words(rest.get(1..).unwrap_or(&[]), "tracker")?;
    Ok(Action::Run(Cmd::Tracker { group }))
}

fn no_extra_words(rest: &[&str], cmd: &str) -> Result<(), String> {
    match rest.first() {
        Some(w) => Err(format!(
            "`kdx {cmd}` does not take '{w}'; quote it if it belongs to the argument before it"
        )),
        None => Ok(()),
    }
}

fn topic_for(word: Option<&str>) -> Result<Topic, String> {
    match word.unwrap_or("") {
        "" | "help" | "kdx" => Ok(Topic::General),
        "users" => Ok(Topic::Users),
        "info" => Ok(Topic::Info),
        "watch" => Ok(Topic::Watch),
        "chat" => Ok(Topic::Chat),
        "news" => Ok(Topic::News),
        "files" => Ok(Topic::Files),
        "tracker" => Ok(Topic::Tracker),
        "version" => Ok(Topic::General),
        other => Err(format!(
            "no help for '{other}'. Try: kdx help users|info|watch|chat|news|files|tracker"
        )),
    }
}

// --- writing ---------------------------------------------------------------

/// Data, or a help text someone asked for.
///
/// A closed pipe (`kdx users | head -1`) is not an error and is not worth a
/// word on stderr, so a failed write is dropped rather than reported.
fn out(text: &str) {
    let stdout = io::stdout();
    let mut handle = stdout.lock();
    if handle.write_all(text.as_bytes()).is_ok() {
        let _ = handle.flush();
    }
}

/// An error. Prefixed, so it is recognisable in a log that carries other
/// programs' output too.
fn fail(message: &str) {
    to_stderr(message);
}

/// Something worth saying that is not a failure.
fn note(message: &str) {
    to_stderr(message);
}

/// A closed stderr is not worth failing over either.
fn to_stderr(message: &str) {
    let _ = writeln!(io::stderr(), "kdx: {message}");
}

/// Turn a broken pipe into a quiet, successful exit.
///
/// `println!` panics when stdout is gone, which is exactly what happens in
/// `kdx users | head -1`: `head` leaves and the next write gets EPIPE.
/// `commands` writes its records with `write!` and handles that itself; this
/// covers everything else, `eprintln!` on a closed stderr included. Rust
/// ignores SIGPIPE for us, and restoring it needs libc, so the panic is
/// intercepted instead. The test is on the message because std offers no
/// other handle on it — narrow on purpose, so that a real bug still crashes
/// loudly the way `rust/README.md` asks.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let payload = info.payload();
        let text = payload
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
            .unwrap_or("");
        let printing = text.contains("printing to std") || text.contains("writing to std");
        if printing && (text.contains("Broken pipe") || text.contains("os error 32")) {
            std::process::exit(i32::from(EXIT_OK));
        }
        default(info);
    }));
}

// --- help ------------------------------------------------------------------

fn help_text(topic: Topic) -> &'static str {
    match topic {
        Topic::General => HELP_GENERAL,
        Topic::Users => HELP_USERS,
        Topic::Info => HELP_INFO,
        Topic::Watch => HELP_WATCH,
        Topic::Chat => HELP_CHAT,
        Topic::News => HELP_NEWS,
        Topic::Files => HELP_FILES,
        Topic::Tracker => HELP_TRACKER,
    }
}

const HELP_GENERAL: &str = "\
kdx - a command-line client for Haxial KDX servers

USAGE
    kdx [flags] COMMAND [arguments]

COMMANDS
    users                    who is logged in
    info                     what the server says about itself
    watch [SECONDS]          print every frame the server sends, as it arrives
    chat [TEXT]              say something in the public chat, or listen to it
    news list                the newsgroups
    news read GROUP          the posts in one newsgroup
    news post GROUP TITLE    post to a newsgroup; the body comes from stdin
    files ls [PATH]          list a folder on the server
    files get PATH [DEST]    download a file
    tracker [GROUP]          what a KDX tracker is advertising
    help [COMMAND]           this text, or one command's own
    version                  print the version

FLAGS
    -s, --server HOST[:PORT]  server to talk to (default 127.0.0.1:10700)
    -l, --login NAME          account name; defaults to guest
    -p, --password PASSWORD   account password
    -n, --name NAME           the name other people see (default: the login)
    -q, --quiet               keep progress off stderr; stdout is unchanged
    -h, --help                this text, or help for the command in front of it
    -V, --version             print the version and exit
        --                    end the flags; what follows is an argument

    Per-command flags: --seconds N (watch, chat), --say TEXT (chat),
    --title TEXT and --body TEXT (news post), -o, --output PATH (files get).
    Each command's own help has the detail: kdx news --help.

ENVIRONMENT
    KDX_SERVER, KDX_LOGIN and KDX_PASSWORD stand in for --server, --login and
    --password, so a password need not sit in your shell history. A flag beats
    the environment.

LOGGING IN
    Guest access means logging in as the server's guest ACCOUNT, which a
    fresh server ships and usually calls guest:   kdx -l guest users
    An empty --login is not a guest login and a real server refuses it. What
    protocol.md 4.4 says is narrower and is about keys, not accounts: an
    empty PASSWORD derives a constant every KDX binary carries. So a guest
    session has no privacy at all - say nothing over one you would not say in
    the open. Guests can usually read the news and the file list and not write
    to either.
    (The 36-byte no-login opener does exist, but only on the tracker and DCC
    links - protocol.md 7.9a and 8 - never on a login.)

OUTPUT
    Data goes to stdout: one record per line, fields separated by tabs, no
    headers and no decoration, so cut and awk can read it. Which columns a
    command prints is on its own help page, and on stderr as it runs unless
    --quiet. Progress, warnings and errors go to stderr, so
    `kdx users > online.txt` holds users and nothing else.

    The two commands that listen - watch and chat - stop after 30 seconds
    unless --seconds says otherwise, so nothing left in a script hangs. The
    one thing that does wait for a person is a news post body typed at a
    terminal, and it says so before it waits.

EXIT STATUS
    0  it worked
    1  something you can fix - a bad argument, a refused login, a newsgroup
       that is not there
    2  the connection failed

EXAMPLES
    kdx users                                   who is on the local server
    kdx -s kdx.example.org users | cut -f2      just the names
    KDX_PASSWORD=hunter2 kdx -l admin info      password out of the history
    kdx files ls /Uploads
    kdx files get /Uploads/notes.txt ./notes.txt
    kdx news read General | cut -f3,5
    echo 'the boiler is fixed' | kdx -l admin news post General 'Boiler'
    kdx chat --say 'back in ten' --seconds 0    say it and leave
    kdx watch 3600 >> frames.log                an hour of traffic
    kdx -s tracker.example.org tracker General  10800 is assumed for a tracker
";

const HELP_USERS: &str = "\
kdx users - who is logged in (protocol.md 6.1)

USAGE
    kdx [flags] users

    Logs in, waits for the user list the server pushes at anyone who
    announces themselves, prints it and hangs up. One user per line:

        id, name, status, extra, dcc_port, foreground, background

    Takes no flags of its own; see `kdx --help` for the global ones.

EXAMPLES
    kdx users
    kdx users | cut -f2                     just the names
    kdx users | wc -l                       how many are on
    kdx -s kdx.example.org -l admin -p hunter2 users
";

const HELP_INFO: &str = "\
kdx info - what the server says about itself (protocol.md 6.2)

USAGE
    kdx [flags] info

    Prints the server's own description of itself as `field<TAB>value` lines:
    the address dialled, its name, its description, its hostname, the version
    it reports, the user id it handed this session, and how many users it
    listed.

    Takes no flags of its own; see `kdx --help` for the global ones.

EXAMPLES
    kdx info
    kdx info | grep '^name'
";

const HELP_WATCH: &str = "\
kdx watch - every frame the server sends, as it arrives (protocol.md 6.1, 7.1)

USAGE
    kdx [flags] watch [SECONDS]
    kdx [flags] watch --seconds SECONDS

    Logs in, announces itself, and prints one line per frame for as long as it
    is given: people arriving and leaving, servers changing their settings,
    anything else pushed at a logged-in client. Columns are

        time, type, name, length, summary

    Without a duration it listens for 30 seconds and stops, so nothing left in
    a script hangs. No chat room is joined, so what people say does not appear
    here - that is `kdx chat`.

FLAGS
    --seconds N    listen for N seconds instead of 30. Same as the SECONDS
                   argument; give one or the other, not both.

EXAMPLES
    kdx watch                               thirty seconds
    kdx watch 3600 >> frames.log            an hour, appended
    kdx watch 60 | cut -f2,3                just the message types
";

const HELP_CHAT: &str = "\
kdx chat - the public chat (protocol.md 6.4, 6.5)

USAGE
    kdx [flags] chat [TEXT]
    kdx [flags] chat --say TEXT [--seconds N]

    Joins the public room, says TEXT if there is any, and prints what is said
    until the time runs out. Columns are

        time, event, user_id, name, text

    where the event is say, join, part or quit. Without --seconds it listens
    for 30 seconds; `--seconds 0` says the line and leaves at once, which is
    the shape a script wants.

    Unquoted words are joined with spaces, so `kdx chat back in ten` says
    'back in ten'. Put -- first for text that starts with a dash.

FLAGS
    --say TEXT     what to say. Same as the TEXT argument.
    --seconds N    listen for N seconds; 0 to say it and go.

EXAMPLES
    kdx chat                                listen for thirty seconds
    kdx chat 'the kettle is on'
    kdx chat --say 'the build is green' --seconds 0
    kdx chat --seconds 600 | grep -i boiler
    kdx chat -- --not-a-flag                text that starts with a dash
";

const HELP_NEWS: &str = "\
kdx news - newsgroups (protocol.md 7.2)

USAGE
    kdx [flags] news list
    kdx [flags] news read GROUP
    kdx [flags] news post GROUP TITLE [BODY]

    `list` prints the newsgroups: group_id, messages, name, description.

    `read` prints one group's posts: message_id, posted, from, login, title,
    body. GROUP is the name - exactly, or ignoring case - or the number that
    `list` shows.

    `post` writes one and then reads the group back to prove it landed,
    printing group_id, message_id, posted, title. The re-read is not caution:
    a server acknowledges a post and then discards it when the account's class
    may not post to that group, and nothing on the wire tells the two apart
    (protocol.md 7.2). Posting usually wants an account; a guest can normally
    read and not write.

    The body is the awkward argument, because it has newlines in it, so `post`
    reads it from stdin when it is not given:

        kdx news post General 'Boiler' < note.txt
        printf 'one\\ntwo\\n' | kdx news post General 'Two lines'

    On a terminal with nothing piped in, it waits for you to type the body and
    end it with Ctrl-D, and says so first.

FLAGS
    --title TEXT   the title, instead of the TITLE argument
    --body TEXT    the body, instead of the BODY argument and instead of stdin

EXAMPLES
    kdx news list
    kdx news read General
    kdx news read 1 | cut -f2,5             when, and about what
    echo 'fixed it' | kdx -l admin -p hunter2 news post General 'Boiler'
    kdx -l admin -p hunter2 news post General 'Boiler' 'fixed it'
";

const HELP_FILES: &str = "\
kdx files - the file area (protocol.md 7.3, 7.4)

USAGE
    kdx [flags] files ls [PATH]
    kdx [flags] files get PATH [DEST]

    Paths are the server's, written with '/' between the parts. Nothing on the
    wire carries a separator - KDX sends a path as a list of components
    (protocol.md 7.3) - so a leading '/' is only how you write the root here,
    and no path at all means the same thing.

    `ls` prints one item per line:

        kind (d or f), size, modified, name, type

    `get` downloads one file and prints path, bytes, destination when it is
    done, with progress on stderr. DEST is either a file to write or a
    directory to write into; without it the file lands in the current
    directory under the server's own name for it. This protocol has no resume
    (7.4), so an interrupted download is fetched again rather than continued.

FLAGS
    -o, --output PATH   where to write it. Same as the DEST argument.

EXAMPLES
    kdx files ls                            the server root
    kdx files ls '/Uploads [UL]'
    kdx files ls /Uploads | cut -f4         just the names
    kdx files get /Uploads/notes.txt
    kdx files get /Uploads/notes.txt ./copy.txt
    kdx files get -o /tmp /Uploads/notes.txt
";

const HELP_TRACKER: &str = "\
kdx tracker - what a tracker is advertising (protocol.md 7.9a)

USAGE
    kdx [flags] tracker [GROUP]

    A tracker is a third Haxial program, KDXTrackerServ, keeping a directory
    of servers so that clients can find them. Without a group this prints the
    groups it holds:

        name, servers, description

    With one it prints that group's servers:

        name, address, port, users, updated, description

    Two things differ from every other command here. A tracker listens on
    10800 and not 10700, so --server without a port means 10800 for this
    command. And a tracker link is a guest link by design - the manual says to
    leave the login and password empty - so --login and --password do nothing.

EXAMPLES
    kdx -s tracker.example.org tracker
    kdx -s tracker.example.org tracker General
    kdx -s tracker.example.org:10800 tracker Chat | cut -f1,2
";

// --- tests -----------------------------------------------------------------
//
// Only the parsing is tested here: everything past [`run`] is a conversation
// with a server. What these guard is the part a script depends on — that a
// command line means one thing, that a bad one is refused rather than
// half-obeyed, and that the exit code says which kind of wrong it was.

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a command line the way `main` does, without running anything.
    fn cmd(line: &[&str]) -> Result<Cmd, String> {
        let args: Vec<String> = line.iter().map(|s| (*s).to_string()).collect();
        match parse(&args)?.1 {
            Action::Run(c) => Ok(c),
            Action::Help(_) => Err("help".to_string()),
            Action::Version => Err("version".to_string()),
        }
    }

    /// The same, as a `Debug` string, so a whole table can be written flat.
    fn shape(line: &[&str]) -> String {
        match cmd(line) {
            Ok(c) => format!("{c:?}"),
            Err(e) => format!("error: {e}"),
        }
    }

    fn flags(line: &[&str]) -> Flags {
        let args: Vec<String> = line.iter().map(|s| (*s).to_string()).collect();
        parse(&args).expect("parses").0
    }

    #[test]
    fn every_command_reaches_its_arguments() {
        assert_eq!(shape(&["users"]), "Users");
        assert_eq!(shape(&["info"]), "Info");
        assert_eq!(shape(&["news", "list"]), "NewsList");
        assert_eq!(
            shape(&["news", "read", "General"]),
            r#"NewsRead { group: "General" }"#
        );
        assert_eq!(
            shape(&["files", "ls", "/Uploads"]),
            r#"FilesLs { path: "/Uploads" }"#
        );
        // No path is the root, which §7.3 asks for with an empty payload.
        assert_eq!(shape(&["files", "ls"]), r#"FilesLs { path: "/" }"#);
        assert_eq!(shape(&["tracker"]), "Tracker { group: None }");
        assert_eq!(
            shape(&["tracker", "Games"]),
            r#"Tracker { group: Some("Games") }"#
        );
    }

    #[test]
    fn flags_may_come_before_or_after_the_command() {
        for line in [
            ["--server", "example.org", "users"],
            ["users", "--server", "example.org"],
        ] {
            let f = flags(&line);
            assert_eq!(f.server.as_deref(), Some("example.org"));
        }
        // Clustered shorts, and a value taken from the rest of the word.
        let f = flags(&["-qsexample.org", "users"]);
        assert!(f.quiet);
        assert_eq!(f.server.as_deref(), Some("example.org"));
        let f = flags(&["--server=example.org:1", "users"]);
        assert_eq!(f.server.as_deref(), Some("example.org:1"));
    }

    #[test]
    fn a_flag_the_command_does_not_take_is_named_not_ignored() {
        assert_eq!(
            shape(&["users", "--title", "x"]),
            "error: `kdx users` takes no --title"
        );
        assert_eq!(shape(&["--frobnicate", "users"]), "error: unknown flag --frobnicate");
        assert_eq!(shape(&["-Z", "users"]), "error: unknown flag -Z");
        assert_eq!(shape(&["--server"]), "error: --server needs a value");
        assert_eq!(shape(&["--quiet=yes", "users"]), "error: --quiet takes no value");
    }

    #[test]
    fn a_duration_is_a_flag_or_an_argument_and_never_both() {
        assert_eq!(shape(&["watch"]), "Watch { seconds: None }");
        assert_eq!(shape(&["watch", "60"]), "Watch { seconds: Some(60) }");
        assert_eq!(
            shape(&["watch", "--seconds", "60"]),
            "Watch { seconds: Some(60) }"
        );
        assert!(shape(&["watch", "60", "--seconds", "60"]).starts_with("error: the duration"));
        assert_eq!(
            shape(&["watch", "later"]),
            "error: 'later' is not a whole number of seconds"
        );
        // Zero is a real answer: `commands` turns it into "say it and leave".
        assert_eq!(
            shape(&["chat", "--say", "bye", "--seconds", "0"]),
            r#"Chat { say: Some("bye"), seconds: Some(0) }"#
        );
    }

    #[test]
    fn chat_joins_unquoted_words_and_respects_the_flag_terminator() {
        assert_eq!(
            shape(&["chat", "back", "in", "ten"]),
            r#"Chat { say: Some("back in ten"), seconds: None }"#
        );
        assert_eq!(
            shape(&["chat", "--", "--not-a-flag"]),
            r#"Chat { say: Some("--not-a-flag"), seconds: None }"#
        );
        assert!(shape(&["chat", "--say", "hi", "there"]).starts_with("error: the message"));
    }

    #[test]
    fn news_post_fills_its_slots_from_flags_first_then_arguments() {
        assert_eq!(
            shape(&["news", "post", "General", "Title", "Body"]),
            r#"NewsPost { group: "General", title: "Title", body: Some("Body") }"#
        );
        // No body given: `None` is the signal to read stdin, and must not be
        // confused with an empty body someone asked for.
        assert_eq!(
            shape(&["news", "post", "General", "Title"]),
            r#"NewsPost { group: "General", title: "Title", body: None }"#
        );
        assert_eq!(
            shape(&["news", "post", "--title", "T", "--body", "B", "General"]),
            r#"NewsPost { group: "General", title: "T", body: Some("B") }"#
        );
        assert_eq!(
            shape(&["news", "post", "--body", "", "General", "T"]),
            r#"NewsPost { group: "General", title: "T", body: Some("") }"#
        );
        assert!(shape(&["news", "post"]).contains("needs a newsgroup"));
        assert!(shape(&["news", "post", "General"]).contains("needs a title"));
        assert!(shape(&["news", "read"]).contains("needs a newsgroup"));
        assert!(shape(&["news"]).contains("list, read GROUP, post GROUP TITLE"));
        assert!(shape(&["news", "sing"]).contains("unknown news command"));
    }

    #[test]
    fn files_get_takes_its_destination_either_way() {
        assert_eq!(
            shape(&["files", "get", "/a/b.txt"]),
            r#"FilesGet { path: "/a/b.txt", dest: None }"#
        );
        assert_eq!(
            shape(&["files", "get", "/a/b.txt", "./c.txt"]),
            r#"FilesGet { path: "/a/b.txt", dest: Some("./c.txt") }"#
        );
        assert_eq!(
            shape(&["files", "get", "-o", "./c.txt", "/a/b.txt"]),
            r#"FilesGet { path: "/a/b.txt", dest: Some("./c.txt") }"#
        );
        assert!(shape(&["files", "get"]).contains("needs a path"));
        assert!(shape(&["files", "get", "a", "b", "c"]).contains("does not take 'c'"));
    }

    #[test]
    fn help_and_version_are_reachable_from_every_habit() {
        let ask = |line: &[&str]| {
            let args: Vec<String> = line.iter().map(|s| (*s).to_string()).collect();
            match parse(&args).expect("parses").1 {
                Action::Help(t) => format!("{t:?}"),
                Action::Version => "Version".to_string(),
                Action::Run(_) => "Run".to_string(),
            }
        };
        assert_eq!(ask(&["--help"]), "General");
        assert_eq!(ask(&["help"]), "General");
        assert_eq!(ask(&["news", "--help"]), "News");
        assert_eq!(ask(&["help", "news"]), "News");
        assert_eq!(ask(&["files", "get", "-h"]), "Files");
        assert_eq!(ask(&["--version"]), "Version");
        assert_eq!(ask(&["version"]), "Version");
        assert_eq!(ask(&["-V"]), "Version");
        // Every topic has a text, and every text names itself.
        for (topic, opening) in [
            (Topic::General, "kdx - "),
            (Topic::Users, "kdx users"),
            (Topic::Info, "kdx info"),
            (Topic::Watch, "kdx watch"),
            (Topic::Chat, "kdx chat"),
            (Topic::News, "kdx news"),
            (Topic::Files, "kdx files"),
            (Topic::Tracker, "kdx tracker"),
        ] {
            assert!(
                help_text(topic).starts_with(opening),
                "{topic:?} does not open with {opening:?}"
            );
        }
    }

    #[test]
    fn an_address_may_name_a_port_or_leave_it() {
        assert_eq!(
            parse_server("example.org", DEFAULT_PORT),
            Ok(("example.org".to_string(), 10700))
        );
        assert_eq!(
            parse_server("example.org:1234", DEFAULT_PORT),
            Ok(("example.org".to_string(), 1234))
        );
        assert_eq!(
            parse_server(" example.org ", DEFAULT_PORT),
            Ok(("example.org".to_string(), 10700))
        );
        // A bare IPv6 literal keeps all its colons; a port needs brackets.
        assert_eq!(
            parse_server("::1", DEFAULT_PORT),
            Ok(("::1".to_string(), 10700))
        );
        assert_eq!(
            parse_server("[::1]:1234", DEFAULT_PORT),
            Ok(("::1".to_string(), 1234))
        );
        assert_eq!(
            parse_server("[::1]", DEFAULT_PORT),
            Ok(("::1".to_string(), 10700))
        );
        for bad in ["", "host:", "host:0", "host:70000", "host:x", ":1234", "[::1", "[]"] {
            assert!(
                parse_server(bad, DEFAULT_PORT).is_err(),
                "{bad:?} was accepted"
            );
        }
    }

    #[test]
    fn a_tracker_is_a_different_program_on_a_different_port() {
        // §7.9a: `KDXTrackerServ` listens on 10800, so an address with no port
        // means 10800 for this command and 10700 for the rest.
        assert_eq!(Cmd::Tracker { group: None }.default_port(), 10800);
        assert_eq!(Cmd::Users.default_port(), DEFAULT_PORT);
        let f = Flags {
            server: Some("tracker.example.org".to_string()),
            ..Flags::default()
        };
        let ctx = build_ctx(&f, Cmd::Tracker { group: None }.default_port()).expect("builds");
        assert_eq!(ctx.port, 10800);
        // An explicit port still wins.
        let f = Flags {
            server: Some("tracker.example.org:10700".to_string()),
            ..Flags::default()
        };
        let ctx = build_ctx(&f, Cmd::Tracker { group: None }.default_port()).expect("builds");
        assert_eq!(ctx.port, 10700);
    }

    /// Every field here is set explicitly, so the test says the same thing on
    /// a machine that has `KDX_SERVER` and friends in its environment.
    fn stated(server: &str, login: &str, password: &str, name: Option<&str>) -> Flags {
        Flags {
            server: Some(server.to_string()),
            login: Some(login.to_string()),
            password: Some(password.to_string()),
            name: name.map(str::to_string),
            quiet: true,
        }
    }

    #[test]
    fn no_login_means_the_servers_guest_account() {
        // This test used to assert the opposite - that an empty login IS the
        // guest login, on a misreading of protocol.md §4.4, which is about
        // the KEY an empty password derives and says nothing about accounts.
        // Checked against the vendor's own server with guest access both
        // enabled and disabled: an empty login is refused either way, and
        // logging in as the `guest` account works. The no-login opener is
        // real but belongs to trackers and DCC (§7.9a, §8).
        let ctx = build_ctx(&stated("h", "", "", None), DEFAULT_PORT).expect("builds");
        assert_eq!(ctx.login, "guest");
        assert_eq!(ctx.password, "");
        assert_eq!(ctx.name, "guest");
        // A login borrows its display name, so a logged-in user is
        // recognisable without saying it twice.
        let ctx = build_ctx(&stated("h", "admin", "pw", None), DEFAULT_PORT).expect("builds");
        assert_eq!(ctx.name, "admin");
        let ctx = build_ctx(&stated("h", "admin", "pw", Some("wren")), DEFAULT_PORT).expect("builds");
        assert_eq!(ctx.name, "wren");
    }

    #[test]
    fn a_login_the_server_would_refuse_is_refused_here() {
        // §4.1a: under 3 or over 31 characters is refused at every login
        // attempt, so it is worth a message rather than a round trip.
        assert!(build_ctx(&stated("h", "ab", "pw", None), DEFAULT_PORT).is_err());
        let long = "x".repeat(32);
        assert!(build_ctx(&stated("h", &long, "pw", None), DEFAULT_PORT).is_err());
        assert!(build_ctx(&stated("h", "abc", "pw", None), DEFAULT_PORT).is_ok());
        let long_name = "n".repeat(256);
        assert!(build_ctx(&stated("h", "admin", "pw", Some(&long_name)), DEFAULT_PORT).is_err());
    }

    #[test]
    fn an_exit_code_tells_a_script_which_kind_of_wrong_it_was() {
        // The texts are the ones `commands` and `kdx-net` actually produce.
        for connection in [
            "cannot log in to 127.0.0.1:10700: Connection refused (os error 61)",
            "cannot log in to h:10700: the peer closed after 0/36 bytes",
            "cannot reach a tracker at h:10800: Connection refused (os error 61)",
            "no 101 User List (101) arrived within 5s",
            "no group list came back from the tracker: ...",
            "the transfer failed after 4096 bytes: the peer closed after 0/16 bytes",
            "expected the %TXP magic at offset 4 of the challenge and got [..]; this is not a \
             KDX peer, or not the KDX port",
        ] {
            assert_eq!(classify(connection), EXIT_CONN, "{connection:?}");
        }
        for fixable in [
            "cannot log in to h:10700: the server refused this login (subtype 0x01). It got as \
             far as the password check, so the address and port are right",
            "no newsgroup called \"Nope\" on this server; it has General News (1)",
            "cannot use this password: the login has text above U+00FF in it",
            "a post needs a title",
            "cannot create /nope/x.txt: No such file or directory (os error 2)",
            "\"..\" is not a file name this client will write to",
        ] {
            assert_eq!(classify(fixable), EXIT_USAGE, "{fixable:?}");
        }
    }
}
