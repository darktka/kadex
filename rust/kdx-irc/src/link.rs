//! An ordinary IRC client: register, join one channel, talk, reconnect.
//!
//! `impl/kdxrelay.py::IRCLink`, ported. What it is for is one channel on
//! somebody else's network, and everything here follows from that:
//!
//! * **It paces what it sends.** IRC servers disconnect a client that floods,
//!   and a KDX room during an argument is a flood. Lines are queued and sent
//!   one every [`SEND_INTERVAL`].
//! * **It reconnects**, with a widening delay, because the bridge is meant to
//!   be left running for months.
//! * **It is a guest.** On a network nobody here runs, this program behaves:
//!   it answers PING, it takes the nickname it is given, it does not repeat
//!   CTCP at people, and it says why it left.
//!
//! # The threads
//!
//! Three, and each of them is one loop:
//!
//! * the **reader**, which owns the connection's read half and turns lines
//!   into calls on the [`Handler`];
//! * the **sender**, which owns the write half and drains the queue at a
//!   steady rate;
//! * the **supervisor** (`run`), which connects, waits for the reader to
//!   finish, and connects again after a delay.
//!
//! The queue between them is a plain `Mutex<VecDeque>` and not a channel,
//! because a backlog has to be **discardable**: a channel would hold every
//! line said while the connection was down, and deliver two hundred of them at
//! once on reconnect.

use std::collections::VecDeque;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use crate::irc;
use crate::wire::{Reader, Wire, Writer};

/// How long between lines sent to the channel. `impl/kdxrelay.py`'s number:
/// slow enough that no network's flood protection minds, fast enough that a
/// conversation reads as one.
pub const SEND_INTERVAL: Duration = Duration::from_millis(600);

/// How many lines to hold when the channel is not there to send them to.
///
/// A backlog past this is **dropped from the front**, because the oldest lines
/// are the ones nobody will want by the time the connection comes back: a
/// relay that reconnects and then replays five minutes of chat is a relay that
/// gets kicked.
pub const MAX_BACKLOG: usize = 200;

/// How long to wait before each reconnection attempt, in seconds. The last
/// value repeats.
pub const BACKOFF: [u64; 5] = [2, 5, 10, 30, 60];

/// What the link tells its owner.
///
/// A trait rather than callbacks in a struct because both of these are called
/// from the reader thread and the owner needs `Send + Sync` either way; a
/// trait says so once.
pub trait Handler: Send + Sync {
    /// Somebody said something in the channel. `action` is `/me`.
    fn on_message(&self, who: &str, text: &str, action: bool);
    /// Something worth a line in the log: connected, joined, kicked, retrying.
    fn on_state(&self, text: &str);
}

/// How the link is configured. All of it is `--flags`.
#[derive(Debug)]
pub struct Config {
    pub host: String,
    pub port: u16,
    pub nick: String,
    pub channel: String,
    pub tls: bool,
    /// Verify the server's certificate. `false` is `--irc-insecure`.
    pub verify: bool,
    /// A server password, if the network wants one.
    pub password: Option<String>,
    /// What `WHOIS` shows.
    pub realname: String,
}

/// One IRC connection, reconnecting.
pub struct Link {
    cfg: Config,
    handler: Arc<dyn Handler>,
    /// The nickname actually in use, which is not `cfg.nick` once a network
    /// has told us that one is taken.
    nick: Mutex<String>,
    joined: AtomicBool,
    stop: AtomicBool,
    /// Queued lines and the condition somebody waits on. `(text, action)`.
    out: Mutex<VecDeque<(String, bool)>>,
    wake: Condvar,
}

impl Link {
    pub fn new(cfg: Config, handler: Arc<dyn Handler>) -> Arc<Link> {
        let nick = Mutex::new(cfg.nick.clone());
        Arc::new(Link {
            cfg,
            handler,
            nick,
            joined: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            out: Mutex::new(VecDeque::new()),
            wake: Condvar::new(),
        })
    }

    /// Queue a line for the channel.
    ///
    /// Never blocks and never fails: the queue is what stops a flood, and a
    /// bridge that blocked its KDX side waiting for IRC would stop carrying
    /// the other direction too.
    pub fn say(&self, text: &str, action: bool) {
        let mut q = recover(self.out.lock());
        for piece in irc::split_line(text, irc::MAX_LINE) {
            q.push_back((piece, action));
        }
        while q.len() > MAX_BACKLOG {
            q.pop_front();
        }
        self.wake.notify_all();
    }

    /// Whether the channel has been joined — which is what "is this bridge
    /// working" means.
    pub fn joined(&self) -> bool {
        self.joined.load(Ordering::Relaxed)
    }

    /// The nickname in use, which a network may have changed.
    pub fn nick(&self) -> String {
        recover(self.nick.lock()).clone()
    }

    /// Stop, and let the threads end.
    pub fn close(&self) {
        self.stop.store(true, Ordering::Relaxed);
        self.wake.notify_all();
    }

    fn stopping(&self) -> bool {
        self.stop.load(Ordering::Relaxed)
    }

    /// Connect, read until the connection ends, wait, connect again.
    ///
    /// Runs on its own thread and returns only when [`Link::close`] is called.
    pub fn run(self: &Arc<Self>) {
        let mut attempt = 0usize;
        while !self.stopping() {
            match self.connect_once() {
                Ok(()) => attempt = 0,
                Err(why) => self.handler.on_state(&format!("IRC: {why}")),
            }
            self.joined.store(false, Ordering::Relaxed);
            if self.stopping() {
                break;
            }
            let delay = BACKOFF[attempt.min(BACKOFF.len() - 1)];
            attempt += 1;
            self.handler
                .on_state(&format!("IRC: reconnecting in {delay}s"));
            self.sleep(Duration::from_secs(delay));
        }
    }

    /// One connection, from the first byte to the last.
    ///
    /// `&Arc<Self>` and not `&self`: the sender runs on its own thread and
    /// needs an owned handle, and taking the `Arc` as the receiver is how that
    /// is said without a back-reference the type would then have to maintain.
    fn connect_once(self: &Arc<Self>) -> Result<(), String> {
        self.handler.on_state(&format!(
            "IRC: connecting to {}:{}{}",
            self.cfg.host,
            self.cfg.port,
            if self.cfg.tls { " over TLS" } else { "" }
        ));
        let wire = Wire::connect(&self.cfg.host, self.cfg.port, self.cfg.tls, self.cfg.verify)
            .map_err(|e| e.to_string())?;
        let (reader, mut writer, helper_err) = wire.split().map_err(|e| e.to_string())?;

        // `openssl`'s stderr, on a thread of its own. A certificate failure is
        // one sentence there and then the process exits; without this the only
        // symptom is a connection that closed for no stated reason.
        if let Some(err) = helper_err {
            let h = self.handler_clone();
            std::thread::Builder::new()
                .name("kdxrelay-tls-log".into())
                .spawn(move || drain_helper_stderr(err, h))
                .ok();
        }

        // Registration goes out before the sender thread starts, because it
        // must not be paced or queued behind chat: a server drops a client
        // that has not sent NICK and USER within a few seconds.
        *recover(self.nick.lock()) = self.cfg.nick.clone();
        if let Some(pw) = &self.cfg.password {
            writer
                .send(&irc::build("PASS", &[pw], None))
                .map_err(|e| e.to_string())?;
        }
        writer
            .send(&irc::build("NICK", &[&self.cfg.nick], None))
            .map_err(|e| e.to_string())?;
        // The user name is the nickname with everything IRC dislikes taken
        // out, because it is checked more strictly than a nickname is.
        let user = irc::sanitise_nick(&self.cfg.nick, "kdx");
        writer
            .send(&irc::build(
                "USER",
                &[&user, "0", "*"],
                Some(&self.cfg.realname),
            ))
            .map_err(|e| e.to_string())?;

        // The writer is shared with the sender thread, which ends when this
        // connection does — the reader below drops out and `Sending` is set
        // false, and the sender sees it and returns.
        let sending = Arc::new(AtomicBool::new(true));
        let shared = Arc::new(Mutex::new(writer));
        let sender = {
            let me = Arc::clone(self);
            let w = Arc::clone(&shared);
            let live = Arc::clone(&sending);
            std::thread::Builder::new()
                .name("kdxrelay-irc-tx".into())
                .spawn(move || me.sender_loop(w, live))
                .map_err(|e| e.to_string())?
        };

        let result = self.read_loop(reader, &shared);
        sending.store(false, Ordering::Relaxed);
        self.wake.notify_all();
        let _ = sender.join();
        result
    }

    /// Read lines until the connection ends.
    fn read_loop(&self, mut reader: Reader, writer: &Arc<Mutex<Writer>>) -> Result<(), String> {
        loop {
            if self.stopping() {
                return Ok(());
            }
            let line = match reader.next_line() {
                Ok(Some(l)) => l,
                Ok(None) => return Err("the server closed the connection".to_string()),
                Err(e) => return Err(e.to_string()),
            };
            if line.is_empty() {
                continue;
            }
            self.on_line(&irc::parse(&line), writer);
        }
    }

    /// One line from the server.
    ///
    /// Everything a bridge has to answer, and nothing it does not. The numeric
    /// replies a network sends by the dozen — MOTD, LUSERS, the mode of the
    /// day — are deliberately not handled: there is nothing to do with them
    /// and a bridge that logged them would fill its log with somebody else's
    /// server's opinions.
    fn on_line(&self, l: &irc::Line, writer: &Arc<Mutex<Writer>>) {
        match l.command.as_str() {
            // Answered immediately and out of band, ahead of the queue: a
            // client that does not PONG is disconnected, and a PONG that
            // waited behind two hundred chat lines would be too late.
            "PING" => {
                let token = l.arg(0).to_string();
                self.raw(writer, &irc::build("PONG", &[], Some(&token)));
            }
            // 001 is registration complete; the channel is joined from here
            // rather than optimistically, because a JOIN before it is refused.
            "001" => {
                self.handler
                    .on_state(&format!("IRC: registered as {}", self.nick()));
                self.raw(writer, &irc::build("JOIN", &[&self.cfg.channel], None));
            }
            // 433 nickname in use. One underscore per attempt, capped by the
            // nickname length, which is what every IRC client has always done.
            "433" => {
                let next = {
                    let mut n = recover(self.nick.lock());
                    if n.len() < irc::NICK_MAX {
                        n.push('_');
                        Some(n.clone())
                    } else {
                        // At the cap, rotate the trailing character through
                        // `_` then `0..9` so each attempt is **distinct** —
                        // popping and re-pushing `_` reproduced the identical
                        // nick, which the server refuses with another 433, a
                        // never-registering NICK/433 livelock. When even those
                        // are taken, give up rather than flood the server.
                        let bump = match n.pop() {
                            Some('_') => Some('0'),
                            Some(c @ '0'..='8') => char::from_u32(c as u32 + 1),
                            _ => None,
                        };
                        bump.map(|c| {
                            n.push(c);
                            n.clone()
                        })
                    }
                };
                match next {
                    Some(now) => {
                        self.handler
                            .on_state(&format!("IRC: nick taken, trying {now}"));
                        self.raw(writer, &irc::build("NICK", &[&now], None));
                    }
                    None => {
                        self.handler
                            .on_state("IRC: every nickname variant is taken — giving up");
                        self.close();
                    }
                }
            }
            // Our own JOIN is the confirmation. Somebody else's is not
            // announced: a bridge that repeated every join into a KDX room
            // would be unreadable on a busy channel.
            "JOIN" if irc::same_name(l.nick(), &self.nick()) => {
                self.joined.store(true, Ordering::Relaxed);
                self.handler
                    .on_state(&format!("IRC: joined {}", self.cfg.channel));
            }
            // The server renamed us, or we renamed ourselves and it took.
            "NICK" if irc::same_name(l.nick(), &self.nick()) => {
                let now = l.arg(0).to_string();
                *recover(self.nick.lock()) = now.clone();
                self.handler.on_state(&format!("IRC: now known as {now}"));
            }
            // Kicked out of the channel: say so and go back in. A network that
            // means it will kick again, and the backoff is the connection's,
            // not this — which is right, because being kicked is not the
            // connection failing.
            "KICK" if irc::same_name(l.arg(1), &self.nick()) => {
                self.joined.store(false, Ordering::Relaxed);
                self.handler.on_state(&format!(
                    "IRC: kicked from {} ({})",
                    l.arg(0),
                    l.arg(2)
                ));
                self.raw(writer, &irc::build("JOIN", &[&self.cfg.channel], None));
            }
            "ERROR" => self.handler.on_state(&format!("IRC: {}", l.arg(0))),
            "PRIVMSG" => self.on_privmsg(l),
            _ => {}
        }
    }

    fn on_privmsg(&self, l: &irc::Line) {
        let (target, text) = (l.arg(0), l.arg(1));
        // The channel only. A query is somebody talking to the bot, and
        // repeating it into the room would publish a private message.
        if !irc::same_name(target, &self.cfg.channel) {
            return;
        }
        let who = l.nick();
        // Our own line coming back, which every network does.
        if irc::same_name(who, &self.nick()) {
            return;
        }
        match irc::as_action(text) {
            Some(t) => self.handler.on_message(who, t, true),
            // Any other CTCP is a request for this program, not something a
            // person said. Dropped rather than answered: a bridge that
            // replied to VERSION would be advertising itself to a network it
            // is a guest on.
            None if irc::is_ctcp(text) => {}
            None => self.handler.on_message(who, text, false),
        }
    }

    /// Drain the queue at [`SEND_INTERVAL`], while `live`.
    fn sender_loop(&self, writer: Arc<Mutex<Writer>>, live: Arc<AtomicBool>) {
        while live.load(Ordering::Relaxed) && !self.stopping() {
            let item = {
                let q = recover(self.out.lock());
                // Waits rather than spins, and wakes on `say`, on the
                // connection ending and on `close`. The timeout is a backstop
                // for a `notify` that raced the lock.
                let (mut q, _) = recover_timeout(self.wake.wait_timeout(q, SEND_INTERVAL));
                if self.joined() {
                    q.pop_front()
                } else {
                    None
                }
            };
            let Some((text, action)) = item else { continue };
            let text = if action { irc::action(&text) } else { text };
            let line = irc::build("PRIVMSG", &[&self.cfg.channel], Some(&text));
            if recover(writer.lock()).send(&line).is_err() {
                // The connection is gone; the reader will notice and the
                // supervisor will reconnect. Putting the line back would
                // replay it into a channel minutes later.
                return;
            }
            self.sleep(SEND_INTERVAL);
        }
    }

    /// Send one line now, around the queue. PING and registration only.
    fn raw(&self, writer: &Arc<Mutex<Writer>>, line: &str) {
        let _ = recover(writer.lock()).send(line);
    }

    /// Wait, and wake early if [`Link::close`] is called.
    fn sleep(&self, d: Duration) {
        let q = recover(self.out.lock());
        let _ = self.wake.wait_timeout(q, d);
    }

    fn handler_clone(&self) -> Arc<dyn Handler> {
        Arc::clone(&self.handler)
    }
}

/// Report `openssl`'s own words about a failed connection.
fn drain_helper_stderr(err: Box<dyn Read + Send>, handler: Arc<dyn Handler>) {
    use std::io::BufRead;
    let reader = std::io::BufReader::new(err);
    for line in reader.lines().map_while(Result::ok) {
        let line = line.trim();
        // `s_client` narrates even a successful connection — the depth of the
        // certificate chain, the protocol it settled on. What is worth
        // repeating is what went wrong.
        if line.is_empty() || line.starts_with("depth=") || line.starts_with("verify return:") {
            continue;
        }
        handler.on_state(&format!("TLS: {line}"));
    }
}

/// A poisoned lock is not a reason to stop relaying: the data behind these is
/// a queue of chat lines and a string, and a panic elsewhere has not made
/// either of them meaningless. Same judgement as `kdx-server`'s `recover`.
fn recover<T>(r: Result<T, std::sync::PoisonError<T>>) -> T {
    r.unwrap_or_else(|e| e.into_inner())
}

fn recover_timeout<T>(
    r: Result<(T, std::sync::WaitTimeoutResult), std::sync::PoisonError<(T, std::sync::WaitTimeoutResult)>>,
) -> (T, std::sync::WaitTimeoutResult) {
    r.unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// Everything the link told its owner, and everything it was told.
    #[derive(Default)]
    struct Spy {
        said: Mutex<Vec<(String, String, bool)>>,
        state: Mutex<Vec<String>>,
    }

    impl Handler for Spy {
        fn on_message(&self, who: &str, text: &str, action: bool) {
            recover(self.said.lock()).push((who.into(), text.into(), action));
        }
        fn on_state(&self, text: &str) {
            recover(self.state.lock()).push(text.into());
        }
    }

    impl Spy {
        fn said(&self) -> Vec<(String, String, bool)> {
            recover(self.said.lock()).clone()
        }
        fn state(&self) -> Vec<String> {
            recover(self.state.lock()).clone()
        }
    }

    fn config(port: u16) -> Config {
        Config {
            host: "127.0.0.1".into(),
            port,
            nick: "kdxrelay".into(),
            channel: "#test".into(),
            tls: false,
            verify: true,
            password: None,
            realname: "KDX relay".into(),
        }
    }

    /// Register, join, carry the channel, and **not** carry the four things a
    /// bridge must not carry.
    ///
    /// A stub server on a loopback port rather than a real ircd: what is under
    /// test is this end's decisions, and the four `None` cases below are ones
    /// no polite server would ever produce for us to observe.
    #[test]
    fn a_link_registers_joins_and_carries_only_the_channel() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("the address").port();

        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().expect("a caller");
            let mut w = sock.try_clone().expect("a clone");
            let mut r = BufReader::new(sock);
            let mut got = Vec::new();
            let mut line = String::new();
            // NICK and USER, then welcome them.
            for _ in 0..2 {
                line.clear();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                got.push(line.trim_end().to_string());
            }
            let _ = w.write_all(b":srv 001 kdxrelay :Welcome\r\n");
            // Their JOIN, then confirm it and start talking.
            line.clear();
            let _ = r.read_line(&mut line);
            got.push(line.trim_end().to_string());
            let _ = w.write_all(
                b":kdxrelay!u@h JOIN :#test\r\n\
                  :human!u@h PRIVMSG #test :hello all\r\n\
                  :human!u@h PRIVMSG #test :\x01ACTION waves\x01\r\n\
                  :human!u@h PRIVMSG #test :\x01VERSION\x01\r\n\
                  :human!u@h PRIVMSG kdxrelay :a private word\r\n\
                  :kdxrelay!u@h PRIVMSG #test :<A Person> our own line\r\n\
                  PING :abc\r\n",
            );
            // Their PONG, and whatever they queued for the channel.
            for _ in 0..2 {
                line.clear();
                if r.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                got.push(line.trim_end().to_string());
            }
            got
        });

        let spy = Arc::new(Spy::default());
        let link = Link::new(config(port), Arc::clone(&spy) as Arc<dyn Handler>);
        let l = Arc::clone(&link);
        let runner = std::thread::spawn(move || l.run());

        // Wait for the join, then say something and wait for it to go out.
        for _ in 0..200 {
            if link.joined() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(link.joined(), "never joined: {:?}", spy.state());
        link.say("<wren> from the KDX side", false);
        std::thread::sleep(SEND_INTERVAL * 3);
        link.close();
        let got = server.join().expect("the server thread");
        let _ = runner.join();

        // What we sent: registration, the join, the PONG and the one line.
        assert!(got.iter().any(|l| l == "NICK kdxrelay"), "{got:?}");
        assert!(got.iter().any(|l| l.starts_with("USER kdxrelay 0 *")), "{got:?}");
        assert!(got.iter().any(|l| l == "JOIN #test"), "{got:?}");
        assert!(got.iter().any(|l| l == "PONG :abc"), "no PONG: {got:?}");
        assert!(
            got.iter().any(|l| l == "PRIVMSG #test :<wren> from the KDX side"),
            "the queued line never went out: {got:?}"
        );

        // What we carried inwards, and what we did not. The channel message
        // and the action, and neither the CTCP, nor the query, nor our own
        // line coming back — that last one is the loop.
        assert_eq!(
            spy.said(),
            [
                ("human".to_string(), "hello all".to_string(), false),
                ("human".to_string(), "waves".to_string(), true),
            ]
        );
    }

    /// A taken nickname is answered with another one.
    #[test]
    fn a_taken_nickname_is_tried_again_with_an_underscore() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let port = listener.local_addr().expect("the address").port();
        let server = std::thread::spawn(move || {
            let (sock, _) = listener.accept().expect("a caller");
            let mut w = sock.try_clone().expect("a clone");
            let mut r = BufReader::new(sock);
            let mut got = Vec::new();
            let mut line = String::new();
            for _ in 0..2 {
                line.clear();
                let _ = r.read_line(&mut line);
                got.push(line.trim_end().to_string());
            }
            let _ = w.write_all(b":srv 433 * kdxrelay :Nickname is already in use\r\n");
            line.clear();
            let _ = r.read_line(&mut line);
            got.push(line.trim_end().to_string());
            got
        });

        let spy = Arc::new(Spy::default());
        let link = Link::new(config(port), Arc::clone(&spy) as Arc<dyn Handler>);
        let l = Arc::clone(&link);
        let runner = std::thread::spawn(move || l.run());
        let got = server.join().expect("the server thread");
        link.close();
        let _ = runner.join();

        assert!(got.iter().any(|l| l == "NICK kdxrelay_"), "{got:?}");
        assert_eq!(link.nick(), "kdxrelay_");
    }

    /// The queue is bounded and drops the OLDEST.
    ///
    /// A relay whose channel is unreachable for ten minutes must not come back
    /// and replay ten minutes of chat — that is what gets it kicked. The lines
    /// nobody will want are the old ones.
    #[test]
    fn a_backlog_is_bounded_and_loses_its_oldest() {
        let spy = Arc::new(Spy::default());
        let link = Link::new(config(1), Arc::clone(&spy) as Arc<dyn Handler>);
        for i in 0..MAX_BACKLOG + 50 {
            link.say(&format!("line {i}"), false);
        }
        let q = recover(link.out.lock());
        assert_eq!(q.len(), MAX_BACKLOG);
        assert_eq!(q.front().map(|(t, _)| t.as_str()), Some("line 50"));
        assert_eq!(
            q.back().map(|(t, _)| t.as_str()),
            Some(&*format!("line {}", MAX_BACKLOG + 49))
        );
    }

    /// A long line is split before it is queued, so the pacing applies to the
    /// pieces.
    #[test]
    fn a_long_line_is_queued_in_pieces() {
        let spy = Arc::new(Spy::default());
        let link = Link::new(config(1), Arc::clone(&spy) as Arc<dyn Handler>);
        let long = "word ".repeat(300);
        link.say(&long, false);
        let q = recover(link.out.lock());
        assert!(q.len() > 3, "{} pieces", q.len());
        assert!(q.iter().all(|(t, _)| t.len() <= irc::MAX_LINE));
    }
}
