//! One IRC connection, and the KDX session behind it.
//!
//! `impl/kdxirc.py::IRCClient`, ported. `docs/IRC-GATEWAY.md` is the manual: point
//! any IRC client at this and you are on a KDX server — rooms are channels,
//! users are nicks, private messages are queries.
//!
//! Nothing is installed on the KDX side and no server change is needed,
//! because the gateway holds **one ordinary KDX session per connected IRC
//! user**. Everything it can do is something that user is allowed to do, which
//! is what makes it safe to point at somebody else's board: it is not a
//! service account with everybody's privileges, it is each person's own login.
//!
//! # Why this is a state machine and not a socket
//!
//! Everything here takes bytes in and hands bytes out, and nothing here opens
//! anything. [`Client::on_irc_line`] and [`Client::on_kdx_frame`] are the two
//! doors, [`Client::take_kdx`] is what the KDX thread should send, and the IRC
//! output goes to a `Write` the caller supplies. `bin/kdxirc.rs` fills those in
//! with a `TcpStream` and a `Conn`; a test fills them in with a `Vec<u8>` and a
//! list, and drives the whole of a registration, a join and a conversation
//! without a network.
//!
//! That is the same seam `kdx-gui`'s `session::fake_link` is, and for the same
//! reason: it is not a mock of the real thing, it **is** the real thing with
//! the two ends held by a test.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use kdx_net::messages::{self, op};

use crate::irc;
use crate::log::{self, Kind, Log};
use crate::names;

/// What this server calls itself in every numeric and every prefix.
pub const SERVER_NAME: &str = "kdx.gateway";

/// What it says it is, in 004 and in the MOTD.
pub const VERSION: &str = concat!("kdxirc-", env!("CARGO_PKG_VERSION"));

/// The public room every KDX server has, and the channel it is always called.
///
/// **Fixed rather than mangled.** Every other room's channel name comes out of
/// [`names::mangle_channel`] and depends on what else is on the server;
/// `#public` is the one an instruction can name — *"/join #public"* — so it is
/// a constant.
pub const PUBLIC_CHANNEL: &str = "#public";

/// How many earlier lines to replay when somebody joins a channel, unless
/// `--backlog` says otherwise.
pub const BACKLOG: usize = 50;

/// The account a guest logs in as.
///
/// Not an empty login: see [`Client::maybe_register`]. A fresh vendor server
/// ships this account and usually calls it exactly this.
pub const GUEST_LOGIN: &str = "guest";

/// Something for the KDX thread to do.
///
/// The IRC side never touches the `Conn`: a `Conn` is not `Sync`, a blocking
/// read must not stop the other direction, and the alternative — a lock around
/// the connection — is a lock two threads fight over on every keystroke.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kdx {
    /// Log in. The **first** command, and the only one the driver answers with
    /// [`Client::on_kdx_connected`].
    Connect { login: String, password: String },
    /// 100 Set Identity — the name everybody sees.
    Identity(String),
    /// 202 Join Chat.
    Join(u32),
    /// 204 Leave Chat.
    Leave(u32),
    /// 207 Send Chat Text.
    Say(u32, String),
    /// 300 Send Private Message.
    Pm(u32, String),
    /// 214 Get Chat List.
    ChatList,
    /// 209 Set Chat Topic.
    Topic(u32, String),
}

/// One person, halfway between the two protocols.
struct State {
    nick: String,
    user: String,
    /// The IRC **server password**, which is where a KDX login lives:
    /// `login:password`. See [`Client::on_irc_line`]'s `PASS`.
    password: Option<String>,
    registered: bool,
    quitting: bool,
    /// Lower-cased channel -> chat id, for the rooms this person is in.
    joined: BTreeMap<String, u32>,
    /// Chat id -> channel name, decided once and then fixed.
    channels: BTreeMap<u32, String>,
    /// Chat id -> the room's KDX name.
    chat_names: BTreeMap<u32, String>,
    /// Chat id -> who is in it (§6.4's 203, then 205 and 206).
    members: BTreeMap<u32, Vec<u32>>,
    /// KDX user id -> IRC nickname, decided once and then fixed.
    nicks: BTreeMap<u32, String>,
    /// Lower-cased nickname -> KDX user id.
    ids: BTreeMap<String, u32>,
    /// The roster, as names, for WHO and WHOIS.
    users: BTreeMap<u32, String>,
    /// Which directory this session's logs go in. See [`Client::log`].
    log_who: String,
    /// The rooms a 215 listed: `(id, name, description, members)`.
    chats: Vec<(u32, String, String, u16)>,
    /// Chat id -> its topic, as the last 210 said.
    topics: BTreeMap<u32, String>,
    /// A LIST is waiting for the 215 it asked for. See [`Client::on_list`].
    listing: bool,
    greeting: String,
    /// **Our own** KDX user id, out of §6.2's 105 — the only place a client
    /// learns it. 0 until that frame arrives.
    me: u32,
}

/// One IRC connection.
pub struct Client {
    out: Mutex<Box<dyn Write + Send>>,
    to_kdx: Mutex<Vec<Kdx>>,
    st: Mutex<State>,
    /// What the KDX server is called, for the MOTD and the 002.
    kdx_label: String,
    /// Where conversations are kept, or `None` for not at all.
    ///
    /// The **root**, not this session's directory: see [`Client::log`].
    log_dir: Option<PathBuf>,
    /// How many earlier lines a JOIN replays.
    backlog: usize,
    logs: Mutex<BTreeMap<String, Log>>,
}

impl Client {
    pub fn new(out: Box<dyn Write + Send>, kdx_label: &str, log_dir: Option<PathBuf>) -> Client {
        Client {
            out: Mutex::new(out),
            to_kdx: Mutex::new(Vec::new()),
            st: Mutex::new(State {
                nick: String::new(),
                user: String::new(),
                password: None,
                registered: false,
                quitting: false,
                joined: BTreeMap::new(),
                channels: BTreeMap::new(),
                chat_names: BTreeMap::new(),
                members: BTreeMap::new(),
                nicks: BTreeMap::new(),
                ids: BTreeMap::new(),
                users: BTreeMap::new(),
                log_who: String::new(),
                chats: Vec::new(),
                topics: BTreeMap::new(),
                listing: false,
                greeting: String::new(),
                me: 0,
            }),
            kdx_label: kdx_label.to_string(),
            log_dir,
            backlog: BACKLOG,
            logs: Mutex::new(BTreeMap::new()),
        }
    }

    /// How many earlier lines a JOIN replays. Zero turns the replay off.
    pub fn set_backlog(&mut self, n: usize) {
        self.backlog = n;
    }

    /// Everything the KDX thread should send, and nothing twice.
    pub fn take_kdx(&self) -> Vec<Kdx> {
        std::mem::take(&mut *recover(self.to_kdx.lock()))
    }

    /// Has this connection finished?
    pub fn quitting(&self) -> bool {
        recover(self.st.lock()).quitting
    }

    /// The connection is over, whatever either side thinks.
    ///
    /// The driver calls this when the IRC socket ends, which is the case a
    /// QUIT does not cover: a client that is killed, or a network that drops,
    /// closes the socket and says nothing. Without it the KDX thread would sit
    /// in its read until something else woke it.
    pub fn hang_up(&self) {
        recover(self.st.lock()).quitting = true;
    }

    pub fn nick(&self) -> String {
        recover(self.st.lock()).nick.clone()
    }

    fn push(&self, cmd: Kdx) {
        recover(self.to_kdx.lock()).push(cmd);
    }

    /// Write one line to the IRC client. A failed write ends the connection.
    fn send(&self, line: &str) {
        let mut out = recover(self.out.lock());
        if out.write_all(line.as_bytes()).is_err() || out.flush().is_err() {
            recover(self.st.lock()).quitting = true;
        }
    }

    /// `:kdx.gateway <code> <target> <text>` — an IRC numeric reply.
    fn numeric(&self, code: u16, text: &str) {
        let nick = {
            let st = recover(self.st.lock());
            if st.nick.is_empty() {
                "*".to_string()
            } else {
                st.nick.clone()
            }
        };
        self.send(&format!(":{SERVER_NAME} {code:03} {nick} {text}\r\n"));
    }

    /// Write a line that appears to come from this server.
    fn as_server(&self, command: &str, params: &[&str], trailing: Option<&str>) {
        self.send(&irc::build_from(SERVER_NAME, command, params, trailing));
    }

    /// Write a line that appears to come from a person.
    ///
    /// `nick!user@kdx`, and the user part is the nickname folded down to
    /// something a strict client will accept — some of them refuse a prefix
    /// whose user part has punctuation in it.
    fn as_user(&self, nick: &str, command: &str, params: &[&str], trailing: Option<&str>) {
        let user: String = nick
            .chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .take(9)
            .collect();
        let user = if user.is_empty() { "kdx".to_string() } else { user };
        self.send(&irc::build_from(
            &format!("{nick}!{user}@kdx"),
            command,
            params,
            trailing,
        ));
    }

    /// The log for one channel or one person, opened on first use.
    ///
    /// `<root>/<server>/<who>/<target>.log`, and **the `<who>` is not
    /// decoration**. This gateway holds one session per connected person, so
    /// two of them in the same room both log it — and the first live run with
    /// two clients wrote every line of `#public` twice into one file. A
    /// client's log is a record of what *that client* saw, which is what
    /// `kdx-gui` writes and what `impl/kdxlog.py` describes, so each session
    /// gets its own.
    fn log<R>(&self, target: &str, f: impl FnOnce(&Log) -> R) -> Option<R> {
        let root = self.log_dir.as_ref()?;
        let who = recover(self.st.lock()).log_who.clone();
        if who.is_empty() {
            return None;
        }
        let mut logs = recover(self.logs.lock());
        let log = logs.entry(target.to_string()).or_insert_with(|| {
            Log::open(&root.join(log::safe_name(&self.kdx_label)), &who, target)
        });
        Some(f(log))
    }
}

// =============================================================================
// The IRC side
// =============================================================================

impl Client {
    /// One line from the IRC client.
    ///
    /// Every command an ordinary client sends during a session, and the ones it
    /// sends are the ones muscle memory expects: `docs/IRC-GATEWAY.md` lists JOIN,
    /// PART, LIST, NAMES, WHO, WHOIS, TOPIC, PRIVMSG, NOTICE, ME, AWAY, MOTD
    /// and PING. Anything else gets a 421, which is what a client shows as
    /// *"Unknown command"* rather than swallowing.
    pub fn on_irc_line(&self, line: &str) {
        let l = irc::parse(line);
        if l.command.is_empty() {
            return;
        }
        // The three that work before registration. Everything else needs a
        // KDX session behind it, and answering it without one would be this
        // gateway pretending to be a server in its own right.
        match l.command.as_str() {
            "PASS" => {
                recover(self.st.lock()).password = Some(l.arg(0).to_string());
                return;
            }
            "NICK" => return self.on_nick(&l),
            "USER" => {
                {
                    let mut st = recover(self.st.lock());
                    st.user = l.arg(0).to_string();
                }
                return self.maybe_register();
            }
            "QUIT" => {
                self.send("ERROR :Closing link\r\n");
                let mut st = recover(self.st.lock());
                st.quitting = true;
                return;
            }
            // Answered whether or not anybody is registered: a client that
            // pings during registration and gets nothing back hangs up.
            "PING" => {
                let token = l.arg(0).to_string();
                return self.as_server("PONG", &[SERVER_NAME], Some(&token));
            }
            "PONG" | "CAP" => return,
            _ => {}
        }
        if !recover(self.st.lock()).registered {
            self.numeric(451, ":You have not registered");
            return;
        }
        match l.command.as_str() {
            "MOTD" => self.send_motd(),
            "AWAY" => self.on_away(&l),
            "LIST" => self.on_list(),
            "JOIN" => self.on_join(&l),
            "PART" => self.on_part(&l),
            "NAMES" => self.on_names(&l),
            "TOPIC" => self.on_topic(&l),
            "WHO" => self.on_who(&l),
            "WHOIS" => self.on_whois(&l),
            "PRIVMSG" | "NOTICE" => self.on_privmsg(&l),
            other => self.numeric(421, &format!("{other} :Unknown command")),
        }
    }

    fn on_nick(&self, l: &irc::Line) {
        let want = l.arg(0).to_string();
        if want.is_empty() {
            return self.numeric(431, ":No nickname given");
        }
        // A nickname that cannot be written into a prefix would break every
        // line about this person — a space or a `:` ends the parameter and an
        // `!` or `@` splits `nick!user@host` somewhere else. KDX would take
        // the name happily, which is exactly why it is refused here.
        if want.chars().any(|c| " ,:!@*?.".contains(c) || c.is_control()) {
            return self.numeric(432, &format!("{want} :Erroneous nickname"));
        }
        let (registered, old, taken) = {
            let st = recover(self.st.lock());
            // Somebody else on the KDX server already answering to it. Two
            // people who fold to one nickname are one person receiving both
            // of somebody's private messages, which is the failure `names.rs`
            // exists to prevent — and a rename is the one place a client can
            // walk into it deliberately.
            let taken = st
                .nicks
                .iter()
                .any(|(id, n)| *id != st.me && irc::same_name(n, &want));
            (st.registered, st.nick.clone(), taken)
        };
        if taken {
            return self.numeric(433, &format!("{want} :Nickname is already in use"));
        }
        if registered {
            // A rename is a KDX identity change, which everybody on the server
            // sees — so it goes out as a 100 rather than being a local
            // relabelling that leaves the two sides disagreeing about who this
            // is.
            {
                let mut st = recover(self.st.lock());
                st.nick = want.clone();
                // Our own entry in the name table moves with us; leaving the
                // old one there would let a message addressed to a name we no
                // longer have still reach us.
                let me = st.me;
                st.ids.remove(&lower(&old));
                if me != 0 {
                    st.ids.insert(lower(&want), me);
                }
            }
            self.push(Kdx::Identity(want.clone()));
            self.as_user(&old, "NICK", &[], Some(&want));
            return;
        }
        recover(self.st.lock()).nick = want;
        self.maybe_register();
    }

    /// Both halves are in: log in to KDX.
    ///
    /// The **server password** carries the KDX login, as `login:password`.
    /// `docs/IRC-GATEWAY.md` says why it is there and not in a command of its own:
    /// it is the one field every IRC client has a box for, and it is sent
    /// before anything else.
    ///
    /// **A guest logs in as the account called `guest`**, and an empty login
    /// is not a guest login — a real server refuses it with subtype `0x01`,
    /// which was measured against the vendor's own binary with guest access
    /// both on and off (`kdx-cli/src/main.rs`). §4.4's empty *password*
    /// derives the constant key every KDX binary carries, and that is a
    /// different thing from an empty account name; the 36-byte no-login opener
    /// is real but belongs to trackers and DCC (§7.9a, §8), never to a login.
    /// So no password at all, and the word `guest`, both mean the same thing:
    /// the login `guest` with an empty password.
    fn maybe_register(&self) {
        let (nick, user, password, already) = {
            let st = recover(self.st.lock());
            (
                st.nick.clone(),
                st.user.clone(),
                st.password.clone(),
                st.registered,
            )
        };
        if already || nick.is_empty() || user.is_empty() {
            return;
        }
        let (login, pw) = match password.as_deref() {
            None | Some("") => (GUEST_LOGIN.to_string(), String::new()),
            Some(p) if p.eq_ignore_ascii_case(GUEST_LOGIN) => {
                (GUEST_LOGIN.to_string(), String::new())
            }
            Some(p) => match p.split_once(':') {
                Some((l, w)) => (l.to_string(), w.to_string()),
                // No colon: the whole thing is the login, which is what
                // somebody with a password-less account would type.
                None => (p.to_string(), String::new()),
            },
        };
        {
            // Whose log this is. The account, because that is the identity
            // behind the session — except for the shared guest account, where
            // it would put every guest in one directory, so the nickname
            // separates them.
            let mut st = recover(self.st.lock());
            st.log_who = if login == GUEST_LOGIN || login.is_empty() {
                format!("{GUEST_LOGIN}-{nick}")
            } else {
                login.clone()
            };
        }
        self.push(Kdx::Connect {
            login,
            password: pw,
        });
    }

    /// The driver has tried to log in to KDX.
    ///
    /// Split from [`Client::maybe_register`] because that runs on the IRC
    /// thread and this is the answer from the KDX one — and because a login
    /// takes a handshake, which is not a thing to do while holding a lock.
    pub fn on_kdx_connected(&self, result: Result<(), String>) {
        if let Err(why) = result {
            self.numeric(464, &format!(":KDX refused the connection: {why}"));
            self.send("ERROR :Closing link\r\n");
            recover(self.st.lock()).quitting = true;
            return;
        }
        let nick = {
            let mut st = recover(self.st.lock());
            st.registered = true;
            st.nick.clone()
        };
        self.push(Kdx::Identity(nick.clone()));

        self.numeric(1, &format!(":Welcome to KDX through {SERVER_NAME}, {nick}"));
        self.numeric(
            2,
            &format!(":This is {VERSION} speaking KDX to {}", self.kdx_label),
        );
        self.numeric(3, ":This gateway holds one KDX session per connection");
        self.numeric(4, &format!("{SERVER_NAME} {VERSION} o o"));
        // What a client needs to know before it starts guessing: how long a
        // nickname may be here, and that `#` is the only channel type.
        self.numeric(
            5,
            &format!(
                "CHANTYPES=# NETWORK=KDX NICKLEN={} CHANNELLEN={} :are supported by this server",
                names::NICK_MAX,
                names::CHANNEL_MAX
            ),
        );
        self.send_motd();

        // The user list is not asked for: a server pushes 101 after the 100
        // (§7.1). The room list is, because a 215 is a reply and never a push.
        self.push(Kdx::ChatList);
        self.push(Kdx::Join(messages::PUBLIC_CHAT));
        {
            let mut st = recover(self.st.lock());
            st.joined
                .insert(PUBLIC_CHANNEL.to_string(), messages::PUBLIC_CHAT);
            st.channels
                .insert(messages::PUBLIC_CHAT, PUBLIC_CHANNEL.to_string());
        }
        self.as_user(&nick, "JOIN", &[], Some(PUBLIC_CHANNEL));
        self.replay(PUBLIC_CHANNEL);
    }

    fn send_motd(&self) {
        let greeting = recover(self.st.lock()).greeting.clone();
        self.numeric(375, &format!(":- {SERVER_NAME} message of the day"));
        if greeting.trim().is_empty() {
            self.numeric(372, ":- (this server has sent no greeting yet)");
        } else {
            for line in greeting.lines() {
                self.numeric(372, &format!(":- {line}"));
            }
        }
        self.numeric(372, ":- ");
        self.numeric(
            372,
            &format!(":- This gateway speaks KDX to {}.", self.kdx_label),
        );
        // **Said every time, and not softened.** KDX has no transport
        // encryption at all (§4 is a challenge-response over a plaintext
        // socket), and a gateway that is reached over a loopback connection or
        // through a tunnel can leave somebody with the impression that the
        // whole path is private. It is not, and the only honest place to say
        // so is where they log in.
        self.numeric(
            372,
            ":- The KDX connection itself is NOT encrypted. Anything you type",
        );
        self.numeric(
            372,
            ":- reaches the KDX server the way the 2004 client sent it.",
        );
        self.numeric(376, ":End of /MOTD command");
    }

    fn on_away(&self, l: &irc::Line) {
        // KDX has `/away` and `/back` as chat commands — the vendor manual
        // lists them — so this is passed through rather than invented.
        let text = l.arg(0);
        if text.is_empty() {
            self.push(Kdx::Say(messages::PUBLIC_CHAT, "/back".to_string()));
            self.numeric(305, ":You are no longer marked as being away");
        } else {
            self.push(Kdx::Say(
                messages::PUBLIC_CHAT,
                format!("/away {text}"),
            ));
            self.numeric(306, ":You have been marked as being away");
        }
    }

    /// **Asked, not remembered.**
    ///
    /// The obvious thing is to answer out of the 215 taken at login, and it is
    /// wrong twice over: a room made since then is missing, and the head count
    /// in each record is whatever it was when this session connected. Against
    /// a live vendor server that showed as `#public 0` with two people in the
    /// room, which is a worse answer than none.
    ///
    /// So LIST sends a 214 and remembers that somebody is waiting; the reply
    /// is written when the 215 lands, in [`Client::on_kdx_frame`]. Nothing has
    /// to be held open for it — a KDX server answers a 214 or it does not, and
    /// a client that never gets its 323 shows a list that does not end, which
    /// is the same thing every IRC client already copes with on a busy network.
    fn on_list(&self) {
        recover(self.st.lock()).listing = true;
        self.push(Kdx::ChatList);
    }

    /// Write the room list an earlier LIST asked for.
    fn send_list(&self) {
        let rooms: Vec<(u32, String, String, u16)> = recover(self.st.lock()).chats.clone();
        self.numeric(321, "Channel :Users  Name");
        for (id, name, desc, members) in rooms {
            let chan = self.channel_for(id, &name);
            // The count is the server's own, out of the 215 record's `+0x10`
            // — the field §6.8 found inside its "14 bytes ??". It is exactly
            // the "Users" column an IRC client's channel list wants, and it is
            // available for rooms this person is not in, which is the only
            // kind LIST is really about.
            self.numeric(322, &format!("{chan} {members} :{desc}"));
        }
        self.numeric(323, ":End of /LIST");
    }

    fn on_join(&self, l: &irc::Line) {
        let nick = self.nick();
        for chan in l.arg(0).split(',') {
            let chan = chan.trim();
            if chan.is_empty() {
                continue;
            }
            let Some(cid) = self.chat_id_for(chan) else {
                self.numeric(403, &format!("{chan} :No such KDX room"));
                continue;
            };
            let name = self.channel_for(cid, "");
            recover(self.st.lock()).joined.insert(lower(&name), cid);
            self.push(Kdx::Join(cid));
            self.as_user(&nick, "JOIN", &[], Some(&name));
            self.replay(&name);
            self.send_names(&name);
        }
    }

    fn on_part(&self, l: &irc::Line) {
        let nick = self.nick();
        for chan in l.arg(0).split(',') {
            let chan = chan.trim();
            let cid = recover(self.st.lock()).joined.remove(&lower(chan));
            if let Some(cid) = cid {
                // **The public room is never left.** §6.8: a KDX client is in
                // chat 1 for the life of the session, and a 204 for it is a
                // request to stop receiving the one room the server assumes
                // everybody is in. Parting locally is what an IRC client
                // means by it.
                if cid != messages::PUBLIC_CHAT {
                    self.push(Kdx::Leave(cid));
                }
            }
            self.as_user(&nick, "PART", &[chan], None);
        }
    }

    fn on_names(&self, l: &irc::Line) {
        let chans: Vec<String> = if l.arg(0).is_empty() {
            recover(self.st.lock())
                .channels
                .values()
                .cloned()
                .collect()
        } else {
            l.arg(0).split(',').map(|c| c.trim().to_string()).collect()
        };
        for c in chans {
            self.send_names(&c);
        }
    }

    fn on_topic(&self, l: &irc::Line) {
        let chan = l.arg(0);
        let Some(cid) = recover(self.st.lock()).joined.get(&lower(chan)).copied() else {
            return self.numeric(442, &format!("{chan} :You're not on that channel"));
        };
        let chan = chan.to_string();
        if l.params.len() > 1 {
            // Setting one answers nothing (§7.6): the 209 produces a 210 push
            // to every member *including the sender*, and that push is what
            // writes the 332. A gateway that echoed the topic here as well
            // would show it twice, and would show it even when the server
            // refused the change.
            self.push(Kdx::Topic(cid, l.arg(1).to_string()));
            return;
        }
        // **Answered from the 210s this session has seen, and not asked for.**
        // There is nowhere to ask: 218 exists and its 219 carries the room's
        // name, description, flags and three class masks (§7.6) — and no
        // topic. So the topic a KDX client knows is the one it was pushed, and
        // this gateway is in exactly the same position.
        //
        // Whether a 210 arrives on joining a room with a topic already set is
        // unmeasured: the stock server ships no account with *Can Set Chat
        // Topic* but the administrator's, so no topic could be set to test
        // with. If it does not, a room joined mid-session reads as having no
        // topic until somebody changes it.
        // Bound before the match, not matched on directly: a `match` keeps
        // the scrutinee's temporaries alive for the whole statement, so
        // matching on the guard itself would still be holding the lock when
        // an arm called `numeric`, which takes it again.
        let known = recover(self.st.lock()).topics.get(&cid).cloned();
        match known {
            Some(t) if !t.is_empty() => self.numeric(332, &format!("{chan} :{t}")),
            _ => self.numeric(331, &format!("{chan} :No topic is set")),
        }
    }

    fn on_who(&self, l: &irc::Line) {
        let chan = if l.arg(0).is_empty() { "*" } else { l.arg(0) };
        let users: Vec<(u32, String)> = recover(self.st.lock())
            .users
            .iter()
            .map(|(id, n)| (*id, n.clone()))
            .collect();
        for (id, name) in users {
            let nick = self.nick_for(id, &name);
            self.numeric(
                352,
                &format!("{chan} kdx {SERVER_NAME} {SERVER_NAME} {nick} H :0 {name}"),
            );
        }
        self.numeric(315, &format!("{chan} :End of /WHO list"));
    }

    fn on_whois(&self, l: &irc::Line) {
        let want = l.arg(0);
        let found = {
            let st = recover(self.st.lock());
            st.ids
                .get(&lower(want))
                .and_then(|id| st.users.get(id).map(|n| (*id, n.clone())))
        };
        let Some((id, name)) = found else {
            self.numeric(401, &format!("{want} :No such nick"));
            self.numeric(318, &format!("{want} :End of /WHOIS list"));
            return;
        };
        self.numeric(311, &format!("{want} kdx kdx * :{name}"));
        self.numeric(312, &format!("{want} {SERVER_NAME} :KDX user {id}"));
        self.numeric(318, &format!("{want} :End of /WHOIS list"));
    }

    fn on_privmsg(&self, l: &irc::Line) {
        let (target, text) = (l.arg(0), l.arg(1));
        if target.is_empty() {
            return;
        }
        // `/me` is a CTCP ACTION on IRC and a chat command on KDX, which is
        // the one place the two protocols spell the same thing differently
        // and both of them have it.
        let text = match irc::as_action(text) {
            Some(t) => format!("/me {t}"),
            // Any other CTCP is a request for a *client* to answer. This
            // gateway is not that client and repeating one into a KDX room
            // would put control characters in front of people.
            None if irc::is_ctcp(text) => return,
            None => text.to_string(),
        };
        let nick = self.nick();

        if target.starts_with('#') || target.starts_with('&') {
            let cid = recover(self.st.lock()).joined.get(&lower(target)).copied();
            let Some(cid) = cid else {
                return self.numeric(404, &format!("{target} :Cannot send to channel"));
            };
            self.push(Kdx::Say(cid, text.clone()));
            let (kind, body) = logged(&text);
            self.log(target, |lg| lg.append(&nick, &body, kind, log::now()));
            return;
        }
        let uid = recover(self.st.lock()).ids.get(&lower(target)).copied();
        let Some(uid) = uid else {
            return self.numeric(401, &format!("{target} :No such nick"));
        };
        self.push(Kdx::Pm(uid, text.clone()));
        let (kind, body) = logged(&text);
        self.log(target, |lg| lg.append(&nick, &body, kind, log::now()));
    }

    /// Who is in **this room**, which is not who is on the server.
    ///
    /// KDX tracks room membership separately — a 203 when you join, then 205
    /// and 206 — so listing every connected user would be wrong for any room
    /// but the public one. A room whose membership has not arrived yet falls
    /// back to the roster, because an empty NAMES reads as an empty room.
    fn send_names(&self, chan: &str) {
        let (nick, names) = {
            let st = recover(self.st.lock());
            let cid = st.joined.get(&lower(chan)).copied();
            let ids: Vec<u32> = match cid.and_then(|c| st.members.get(&c)) {
                Some(m) => m.clone(),
                None => st.users.keys().copied().collect(),
            };
            let names: Vec<String> = ids
                .iter()
                .filter_map(|id| st.nicks.get(id).cloned())
                .collect();
            (st.nick.clone(), names)
        };
        let mut all = vec![nick.clone()];
        for n in names {
            if !irc::same_name(&n, &nick) && !all.iter().any(|a| irc::same_name(a, &n)) {
                all.push(n);
            }
        }
        self.numeric(353, &format!("= {chan} :{}", all.join(" ")));
        self.numeric(366, &format!("{chan} :End of /NAMES list"));
    }

    /// Hand back what was said here before, out of our own log.
    ///
    /// **A 2004 server has no history at all**, which is `impl/kdxlog.py`'s own
    /// opening point. This is the gateway's answer to that, and it is the one
    /// thing here that is not a translation of something KDX does.
    fn replay(&self, chan: &str) {
        if self.backlog == 0 {
            return;
        }
        let rows = match self.log(chan, |lg| lg.tail(self.backlog)) {
            Some(r) if !r.is_empty() => r,
            _ => return,
        };
        // The date of the oldest line, because "12 earlier lines" says nothing
        // about whether they are from this morning or from March, and somebody
        // is about to answer one of them.
        let from = rows[0].when.get(..10).unwrap_or("");
        self.as_server(
            "NOTICE",
            &[chan],
            Some(&format!(
                "--- {} earlier line{} from {from} ---",
                rows.len(),
                if rows.len() == 1 { "" } else { "s" }
            )),
        );
        for row in rows {
            // The time in front of the text, because a replayed line and a
            // live one are otherwise indistinguishable and somebody will
            // answer a question from last week.
            let clock = row.when.get(11..16).unwrap_or("");
            let body = match row.kind {
                // An action replayed as an action would put the timestamp
                // inside the `* who …` a client renders, where it reads as
                // part of what they did.
                Kind::Action => format!("[{clock}] * {} {}", row.who, row.text),
                _ => format!("[{clock}] {}", row.text),
            };
            self.as_user(&row.who, "PRIVMSG", &[chan], Some(&body));
        }
    }
}

// =============================================================================
// The KDX side
// =============================================================================

impl Client {
    /// One frame from the KDX server.
    ///
    /// Only the pushes a person would notice. A gateway that turned every
    /// frame into an IRC line would fill somebody's client with a 2004
    /// server's book-keeping.
    pub fn on_kdx_frame(&self, msgtype: u32, payload: &[u8]) {
        match msgtype {
            op::USER_LIST => {
                let list = messages::parse_user_list(payload);
                {
                    let mut st = recover(self.st.lock());
                    st.users.clear();
                    for u in &list.users {
                        st.users.insert(u.user_id, u.name.clone());
                    }
                }
                for u in &list.users {
                    self.nick_for(u.user_id, &u.name);
                }
            }
            op::USER_CHANGED | op::USER_JOINED => {
                let Some((u, _)) = messages::parse_user_record(payload, 0) else {
                    return;
                };
                let known = recover(self.st.lock()).users.contains_key(&u.user_id);
                recover(self.st.lock())
                    .users
                    .insert(u.user_id, u.name.clone());
                let nick = self.nick_for(u.user_id, &u.name);
                if !known {
                    // **A NOTICE and not a JOIN.** Arriving on the server is
                    // not joining a room — 205 says that — and sending a JOIN
                    // here would put people in channels they are not in.
                    let me = self.nick();
                    self.as_server(
                        "NOTICE",
                        &[&me],
                        Some(&format!("{nick} connected to the server")),
                    );
                }
            }
            op::USER_DEPARTED => {
                let Some(d) = messages::parse_user_departed(payload) else {
                    return;
                };
                let nick = {
                    let mut st = recover(self.st.lock());
                    st.users.remove(&d.user_id);
                    let nick = st.nicks.remove(&d.user_id);
                    if let Some(n) = &nick {
                        st.ids.remove(&lower(n));
                    }
                    for m in st.members.values_mut() {
                        m.retain(|id| *id != d.user_id);
                    }
                    nick
                };
                if let Some(n) = nick {
                    self.as_user(&n, "QUIT", &[], Some("left the server"));
                }
            }
            op::RECV_CHAT_TEXT | op::SEND_CHAT_TEXT => self.on_chat(payload),
            op::PRIVATE_MESSAGE_IN => self.on_pm(payload),
            op::CHAT_LIST => {
                let list = messages::parse_chat_list(payload);
                let waiting = {
                let mut st = recover(self.st.lock());
                st.chats = list
                    .chats
                    .iter()
                    .map(|c| {
                        (
                            c.chat_id,
                            c.name.clone(),
                            c.description.clone(),
                            c.members,
                        )
                    })
                    .collect();
                for c in &list.chats {
                    st.chat_names.insert(c.chat_id, c.name.clone());
                }
                std::mem::take(&mut st.listing)
                };
                if waiting {
                    self.send_list();
                }
            }
            // 203, sent on joining: the room's name and who is in it.
            op::CHAT_WINDOW_INFO => {
                let Some(info) = messages::parse_chat_window_info(payload) else {
                    return;
                };
                {
                    let mut st = recover(self.st.lock());
                    if !info.name.is_empty() {
                        st.chat_names.insert(info.chat_id, info.name.clone());
                    }
                    st.members.insert(info.chat_id, info.members.clone());
                }
                for id in &info.members {
                    let name = recover(self.st.lock()).users.get(id).cloned();
                    self.nick_for(*id, name.as_deref().unwrap_or(""));
                }
                let chan = self.channel_for(info.chat_id, &info.name);
                if recover(self.st.lock()).joined.contains_key(&lower(&chan)) {
                    self.send_names(&chan);
                }
            }
            op::CHAT_USER_JOINED | op::CHAT_USER_DEPARTED => {
                let Some(cu) = messages::parse_chat_user(payload) else {
                    return;
                };
                let joined = msgtype == op::CHAT_USER_JOINED;
                let chan = self.channel_for(cu.chat_id, "");
                let name = recover(self.st.lock()).users.get(&cu.user_id).cloned();
                let nick = self.nick_for(cu.user_id, name.as_deref().unwrap_or(""));
                let showing = {
                    let mut st = recover(self.st.lock());
                    let m = st.members.entry(cu.chat_id).or_default();
                    if joined {
                        if !m.contains(&cu.user_id) {
                            m.push(cu.user_id);
                        }
                    } else {
                        m.retain(|id| *id != cu.user_id);
                    }
                    st.joined.contains_key(&lower(&chan))
                };
                if showing {
                    if joined {
                        self.as_user(&nick, "JOIN", &[], Some(&chan));
                    } else {
                        self.as_user(&nick, "PART", &[&chan], None);
                    }
                }
            }
            op::CHAT_TOPIC_CHANGED => {
                let Some(t) = messages::parse_chat_topic(payload) else {
                    return;
                };
                recover(self.st.lock())
                    .topics
                    .insert(t.chat_id, t.topic.clone());
                let chan = self.channel_for(t.chat_id, "");
                if t.topic.is_empty() {
                    // A 209 with a zero length clears the topic and the push
                    // still goes out (§7.6). An empty 332 shows as a topic
                    // that is one space long; 331 is what "there is none" is.
                    self.numeric(331, &format!("{chan} :No topic is set"));
                } else {
                    self.numeric(332, &format!("{chan} :{}", t.topic));
                }
            }
            // 105 Server Info. Only one field of it matters here, and it is
            // the one a client cannot get any other way: **our own user id**
            // (§6.2). Without it this session does not recognise itself in
            // its own roster — it mints a second nickname for the entry that
            // is already its own, and then echoes back everything this person
            // says because the sender does not look like them.
            op::SERVER_INFO => {
                let Some(info) = messages::parse_server_info(payload) else {
                    return;
                };
                let me = info.user_id as u32;
                let mut st = recover(self.st.lock());
                st.me = me;
                // Undo any nickname minted for us before this arrived: the
                // 101 can land first, and the entry it cached is a stranger
                // wearing our name.
                if let Some(stale) = st.nicks.remove(&me) {
                    st.ids.remove(&lower(&stale));
                }
                let nick = st.nick.clone();
                st.ids.insert(lower(&nick), me);
            }
            op::SERVER_GREETING => {
                let text = kdx_net::settings::parse_greeting(payload);
                recover(self.st.lock()).greeting = text;
            }
            RCV_BROADCAST => {
                let Some((_, text)) = messages::parse_broadcast_push(payload) else {
                    return;
                };
                let me = self.nick();
                for line in text.lines() {
                    self.as_server("NOTICE", &[&me], Some(&format!("[broadcast] {line}")));
                }
            }
            DISCONNECT_MESSAGE => {
                let (why, by) = messages::parse_disconnect_message(payload)
                    .unwrap_or_default();
                let why = if by.is_empty() {
                    why
                } else {
                    format!("{why} (by {by})")
                };
                self.send(&format!("ERROR :Disconnected by the KDX server: {why}\r\n"));
                recover(self.st.lock()).quitting = true;
            }
            _ => {}
        }
    }

    /// The KDX link has gone.
    pub fn on_kdx_closed(&self, why: &str) {
        self.send(&format!("ERROR :the KDX connection ended: {why}\r\n"));
        recover(self.st.lock()).quitting = true;
    }

    fn on_chat(&self, payload: &[u8]) {
        let Some(c) = messages::parse_chat_text(payload) else {
            return;
        };
        let chan = self.channel_for(c.chat_id, "");
        if !recover(self.st.lock()).joined.contains_key(&lower(&chan)) {
            return;
        }
        let name = recover(self.st.lock()).users.get(&c.sender_id).cloned();
        let who = self.nick_for(c.sender_id, name.as_deref().unwrap_or(""));
        // **Our own line, already on the client's screen.** An IRC client
        // shows what it sent the moment it sends it, so echoing the server's
        // copy back would show everything this person says twice.
        if irc::same_name(&who, &self.nick()) {
            return;
        }
        for line in c.text.lines() {
            self.say_to(&chan, &who, line);
        }
    }

    fn on_pm(&self, payload: &[u8]) {
        let Some((from, text)) = messages::parse_private_message(payload) else {
            return;
        };
        let name = recover(self.st.lock()).users.get(&from).cloned();
        let who = self.nick_for(from, name.as_deref().unwrap_or(""));
        let me = self.nick();
        for line in text.lines() {
            // Written to `me` so a client opens a query, and logged under the
            // sender so the file is the conversation with that person.
            self.write_said(&me, &who, line);
            let (kind, body) = logged(line);
            self.log(&who, |lg| lg.append(&who, &body, kind, log::now()));
        }
    }

    /// One line into a channel: shown, and kept.
    fn say_to(&self, chan: &str, who: &str, line: &str) {
        self.write_said(chan, who, line);
        let (kind, body) = logged(line);
        self.log(chan, |lg| lg.append(who, &body, kind, log::now()));
    }

    /// One line of KDX chat, as the IRC line it is.
    fn write_said(&self, target: &str, who: &str, line: &str) {
        match said(line) {
            Said::Plain(t) => self.as_user(who, "PRIVMSG", &[target], Some(&t)),
            Said::Action(t) => {
                self.as_user(who, "PRIVMSG", &[target], Some(&irc::action(&t)))
            }
            Said::Possessive(t) => self.as_user(
                who,
                "PRIVMSG",
                &[target],
                // The vendor documentation's own rendering, three stars and
                // all: *"*** Satan's pants are on fire!"*.
                Some(&format!("*** {who}'s {t}")),
            ),
        }
    }
}

// =============================================================================
// Names, decided once
// =============================================================================

impl Client {
    /// This user's nickname, minted on first sight and then fixed.
    fn nick_for(&self, uid: u32, name: &str) -> String {
        let mut st = recover(self.st.lock());
        // Ourselves, which is not a name to mint: the roster carries our own
        // record like anybody else's, and mangling it against the names
        // already handed out would collide with the nickname it came from.
        if uid != 0 && uid == st.me {
            return st.nick.clone();
        }
        if let Some(n) = st.nicks.get(&uid) {
            return n.clone();
        }
        let taken: Vec<String> = st.nicks.values().cloned().chain([st.nick.clone()]).collect();
        let want = if name.is_empty() {
            format!("user{uid}")
        } else {
            name.to_string()
        };
        let nick = names::mangle_nick(&want, &taken);
        st.nicks.insert(uid, nick.clone());
        st.ids.insert(lower(&nick), uid);
        nick
    }

    /// This room's channel name, minted on first sight and then fixed.
    ///
    /// **Cached deliberately.** Mangling afresh each time would let a room
    /// change channel the moment another room appeared to collide with it, and
    /// an IRC client would have no idea the two were the same place.
    fn channel_for(&self, cid: u32, name: &str) -> String {
        let mut st = recover(self.st.lock());
        if let Some(c) = st.channels.get(&cid) {
            return c.clone();
        }
        if !name.is_empty() {
            st.chat_names.insert(cid, name.to_string());
        }
        let want = st
            .chat_names
            .get(&cid)
            .cloned()
            .unwrap_or_else(|| format!("room{cid}"));
        let taken: Vec<String> = st.channels.values().cloned().collect();
        let chan = names::mangle_channel(&want, &taken);
        st.channels.insert(cid, chan.clone());
        chan
    }

    /// Which room a channel is, naming any that have not been named yet.
    fn chat_id_for(&self, chan: &str) -> Option<u32> {
        let want = lower(chan);
        {
            let st = recover(self.st.lock());
            for (cid, name) in &st.channels {
                if lower(name) == want {
                    return Some(*cid);
                }
            }
        }
        // Not seen yet: name the rooms the 215 listed until one matches.
        let rooms: Vec<(u32, String)> = recover(self.st.lock())
            .chats
            .iter()
            .map(|(id, n, _, _)| (*id, n.clone()))
            .collect();
        for (id, name) in rooms {
            if lower(&self.channel_for(id, &name)) == want {
                return Some(id);
            }
        }
        None
    }
}

/// What a line of KDX chat text turns out to be.
///
/// `/me` is a **client-side** convention in KDX, not a server one: the vendor
/// documentation lists it under *Special Chat Commands* typed into the chat
/// box, and a stock 1.620 server relays `/me arrives` to every member as
/// ordinary 208 text — measured, in the run this gateway was driven through.
/// So the rendering is the receiving client's job, and here that means turning
/// it back into the thing an IRC client renders.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Said {
    Plain(String),
    /// `/me feels hungry` — *"\*\*\* Satan feels hungry"*, and a CTCP ACTION
    /// on IRC.
    Action(String),
    /// `/me's pants are on fire!` — *"\*\*\* Satan's pants are on fire!"*.
    ///
    /// IRC has no possessive action, and an ACTION carrying `'s pants…`
    /// renders as `* Satan 's pants…` with a space in the middle of the
    /// possessive. So this is written out as an ordinary line in exactly the
    /// shape the vendor documentation says it appears in, which is the thing
    /// the person typing it meant to produce.
    Possessive(String),
}

/// Read one line of KDX chat text.
///
/// Both slashes: *"All commands must begin with a forward slash ('/') or a
/// backward slash ('\\')"*. The possessive is checked first, because `/me's`
/// starts with `/me`.
fn said(text: &str) -> Said {
    for slash in ['/', '\\'] {
        let Some(rest) = text.strip_prefix(slash) else {
            continue;
        };
        if let Some(t) = rest.strip_prefix("me's ") {
            return Said::Possessive(t.to_string());
        }
        if let Some(t) = rest.strip_prefix("me ") {
            return Said::Action(t.to_string());
        }
    }
    Said::Plain(text.to_string())
}

/// 155 Receive Broadcast (§6.7b). Not in `kdx_net::messages::op`, which names
/// the §6 pushes a client decodes and stops; `kdx-server` names it in its own
/// `records::op` for the same reason.
const RCV_BROADCAST: u32 = 155;
/// 151 Disconnect Message (§6.7b) — what a kick says on the way out.
const DISCONNECT_MESSAGE: u32 = 151;

/// How one line of chat is written to the log: an action loses its `/me`, so
/// that the `act` column is what says it was one — which is the format
/// `impl/kdxlog.py` defines and `kdx-gui` and `kdxrelay` both write.
fn logged(line: &str) -> (Kind, String) {
    match said(line) {
        Said::Plain(t) => (Kind::Msg, t),
        Said::Action(t) => (Kind::Action, t),
        Said::Possessive(t) => (Kind::Action, format!("'s {t}")),
    }
}

fn lower(s: &str) -> String {
    s.to_lowercase()
}

fn recover<T>(r: Result<T, std::sync::PoisonError<T>>) -> T {
    r.unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kdx_net::messages::{ChatListEntry, ChatTopic, UserRecord};

    /// Where a test's IRC output goes. The `Client` writes into it and the
    /// test reads it back, which is the whole of what a socket was for.
    #[derive(Clone, Default)]
    struct Sink(std::sync::Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            recover(self.0.lock()).extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// One `Client` and the bytes it has written.
    struct Rig {
        c: Client,
        sink: Sink,
    }

    impl Rig {
        fn new() -> Rig {
            Rig::with_logs(None)
        }

        fn with_logs(dir: Option<PathBuf>) -> Rig {
            let sink = Sink::default();
            Rig {
                c: Client::new(Box::new(sink.clone()), "kdx.example.net:10700", dir),
                sink,
            }
        }

        /// Everything written since the last look, as lines.
        fn out(&self) -> Vec<String> {
            let mut b = recover(self.sink.0.lock());
            let s = String::from_utf8_lossy(&b).to_string();
            b.clear();
            s.lines().map(|l| l.to_string()).collect()
        }

        /// Did any line written so far contain this?
        fn saw(&self, needle: &str) -> bool {
            self.out().iter().any(|l| l.contains(needle))
        }

        fn irc(&self, line: &str) {
            self.c.on_irc_line(line);
        }

        /// Register as `nick` with a server password, and take the login.
        fn register(&self, pass: &str, nick: &str) -> Vec<Kdx> {
            if !pass.is_empty() {
                self.irc(&format!("PASS {pass}"));
            }
            self.irc(&format!("NICK {nick}"));
            self.irc(&format!("USER {nick} 0 * :{nick}"));
            self.c.take_kdx()
        }

        /// Register and complete the login, leaving a live session.
        fn login(&self, nick: &str) -> Vec<Kdx> {
            self.register("wren:hunter2", nick);
            self.c.on_kdx_connected(Ok(()));
            self.c.take_kdx()
        }

        /// A 105, which is where a client learns its own user id (§6.2).
        fn tell_us_who_we_are(&self, id: u64) {
            self.c.on_kdx_frame(
                op::SERVER_INFO,
                &messages::build_server_info(
                    &[0u8; 32],
                    id,
                    messages::VERSION_WORD,
                    "Test",
                    "",
                    "",
                ),
            );
        }

        /// The roster, as a 101.
        fn roster(&self, users: &[(u32, &str)]) {
            let list: Vec<UserRecord> = users
                .iter()
                .map(|(id, name)| UserRecord {
                    user_id: *id,
                    name: name.to_string(),
                    ..UserRecord::default()
                })
                .collect();
            self.c
                .on_kdx_frame(op::USER_LIST, &messages::build_user_list(&list));
        }
    }

    /// 205 / 206 are a chat id and a user id, and there is no builder for
    /// them in `kdx-net` because nothing but a server writes one.
    fn chat_user(chat: u32, user: u32) -> Vec<u8> {
        let mut v = chat.to_be_bytes().to_vec();
        v.extend_from_slice(&user.to_be_bytes());
        v
    }

    /// A 208 from somebody.
    fn spoke(chat: u32, sender: u32, text: &str) -> Vec<u8> {
        let mut v = messages::build_chat_text(chat, text);
        v[4..8].copy_from_slice(&sender.to_be_bytes());
        v
    }

    // -- registration ------------------------------------------------------

    /// The password is where the KDX login is, and it is split on the colon.
    ///
    /// This is the gateway's one piece of protocol design and the thing a
    /// user has to get right, so it is pinned in all four of its shapes:
    /// `login:password`, a bare login, `guest`, and nothing at all.
    #[test]
    fn the_server_password_carries_the_kdx_login() {
        for (pass, want) in [
            ("wren:hunter2", ("wren", "hunter2")),
            // A password with a colon in it: split on the FIRST one, so the
            // rest of it survives intact.
            ("wren:a:b", ("wren", "a:b")),
            ("wren", ("wren", "")),
            // **A guest is the account called `guest`.** An empty login is
            // not a guest login and a real server refuses it; §4.4's empty
            // password is about the key, not the account.
            ("guest", ("guest", "")),
            ("GUEST", ("guest", "")),
            ("", ("guest", "")),
        ] {
            let r = Rig::new();
            let cmds = r.register(pass, "someone");
            assert_eq!(
                cmds,
                vec![Kdx::Connect {
                    login: want.0.to_string(),
                    password: want.1.to_string()
                }],
                "{pass:?}"
            );
        }
    }

    /// Nothing happens until both NICK and USER have arrived.
    #[test]
    fn registration_waits_for_both_halves() {
        let r = Rig::new();
        r.irc("PASS wren:hunter2");
        r.irc("NICK wren");
        assert!(r.c.take_kdx().is_empty(), "a NICK alone logged in");
        // And a command sent meanwhile is refused rather than acted on: there
        // is no KDX session behind it yet, and answering it out of this
        // gateway's own head would be inventing a server.
        r.irc("LIST");
        assert!(r.saw(" 451 "), "an early LIST was not refused");
        r.irc("USER wren 0 * :Wren");
        assert_eq!(r.c.take_kdx().len(), 1);
    }

    /// A PING is answered before registration, because clients send one.
    #[test]
    fn a_ping_is_answered_at_any_time() {
        let r = Rig::new();
        r.irc("PING :abc123");
        assert!(r.saw("PONG kdx.gateway :abc123"));
    }

    /// A refused login says so and ends the connection.
    #[test]
    fn a_refused_login_closes_the_connection() {
        let r = Rig::new();
        r.register("wren:wrong", "wren");
        r.c.on_kdx_connected(Err("the password is wrong".to_string()));
        let out = r.out().join("\n");
        assert!(out.contains(" 464 "), "{out}");
        assert!(out.contains("the password is wrong"), "{out}");
        assert!(out.contains("ERROR :"), "{out}");
        assert!(r.c.quitting());
    }

    /// A successful login is a welcome, a MOTD, and a seat in the public room.
    #[test]
    fn a_login_lands_in_the_public_room() {
        let r = Rig::new();
        let cmds = r.login("wren");
        // The identity goes out first — without a 100 this account is in
        // everybody's user list with no name at all (§6.1, §7.1).
        assert_eq!(cmds[0], Kdx::Identity("wren".to_string()));
        assert!(cmds.contains(&Kdx::ChatList));
        assert!(cmds.contains(&Kdx::Join(messages::PUBLIC_CHAT)));

        let out = r.out().join("\n");
        for want in [" 001 ", " 004 ", " 005 ", " 375 ", " 376 "] {
            assert!(out.contains(want), "no {want} in\n{out}");
        }
        assert!(out.contains("NICKLEN=24"), "{out}");
        assert!(out.contains(&format!("JOIN :{PUBLIC_CHANNEL}")), "{out}");
        // **The warning is not optional.** KDX has no transport encryption at
        // all, and a gateway reached over loopback can leave somebody with the
        // impression the whole path is private.
        assert!(out.contains("NOT encrypted"), "{out}");
    }

    // -- names -------------------------------------------------------------

    /// A KDX display name becomes a nickname, once, and stays it.
    #[test]
    fn a_kdx_name_becomes_a_stable_nickname() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.roster(&[(7, "-=Welcome to L00ph0le's Lounge=-"), (8, "A Person")]);
        r.irc("NAMES #public");
        let out = r.out().join("\n");
        assert!(out.contains("Welcome_to_L00ph0les_Lou"), "{out}");
        assert!(out.contains("A_Person"), "{out}");

        // And a message addressed to the mangled name reaches the right id —
        // which is the whole reason the mapping is kept both ways.
        r.irc("PRIVMSG A_Person :hello");
        assert_eq!(
            r.c.take_kdx(),
            vec![Kdx::Pm(8, "hello".to_string())],
            "the nickname did not map back to a user id"
        );

        // A second roster does not renumber anybody: an IRC client that has a
        // query window open with somebody would find it addressing a stranger.
        r.roster(&[(7, "-=Welcome to L00ph0le's Lounge=-"), (8, "A Person")]);
        r.out();
        r.irc("PRIVMSG A_Person :again");
        assert_eq!(r.c.take_kdx(), vec![Kdx::Pm(8, "again".to_string())]);
    }

    /// Two people called the same thing are two people.
    #[test]
    fn two_users_with_one_name_get_two_nicknames() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam"), (3, "Sam")]);
        r.out();
        r.irc("PRIVMSG Sam :first");
        r.irc("PRIVMSG Sam-2 :second");
        assert_eq!(
            r.c.take_kdx(),
            vec![Kdx::Pm(2, "first".to_string()), Kdx::Pm(3, "second".to_string())],
        );
    }

    // -- rooms -------------------------------------------------------------

    /// LIST is the server's own room list, with the server's own head count.
    #[test]
    fn list_shows_the_rooms_and_how_many_are_in_them() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.c.on_kdx_frame(
            op::CHAT_LIST,
            &messages::build_chat_list(&[
                ChatListEntry {
                    chat_id: 1,
                    name: "Public Chat".to_string(),
                    description: "everyone".to_string(),
                    members: 3,
                    ..ChatListEntry::default()
                },
                ChatListEntry {
                    chat_id: 4,
                    name: "The Back Room".to_string(),
                    description: "quieter".to_string(),
                    members: 0,
                    ..ChatListEntry::default()
                },
            ]),
        );
        // The 215 taken at login is NOT what LIST answers with — it asks
        // again, because a room made since then would be missing and every
        // head count in it would be as old as the session.
        r.irc("LIST");
        assert_eq!(r.c.take_kdx(), vec![Kdx::ChatList]);
        assert!(r.out().is_empty(), "LIST answered before the 215 arrived");
        r.c.on_kdx_frame(
            op::CHAT_LIST,
            &messages::build_chat_list(&[
                ChatListEntry {
                    chat_id: 1,
                    name: "Public Chat".to_string(),
                    description: "everyone".to_string(),
                    members: 3,
                    ..ChatListEntry::default()
                },
                ChatListEntry {
                    chat_id: 4,
                    name: "The Back Room".to_string(),
                    description: "quieter".to_string(),
                    members: 0,
                    ..ChatListEntry::default()
                },
            ]),
        );
        let out = r.out().join("\n");
        // Chat 1 is `#public` by name and not by mangling, because that is the
        // channel an instruction can name.
        assert!(out.contains("322 wren #public 3 :everyone"), "{out}");
        assert!(out.contains("322 wren #The_Back_Room 0 :quieter"), "{out}");
        assert!(out.contains(" 323 "), "{out}");

        // A 215 nobody asked for is remembered and not printed: a server
        // pushes one when a room is made or deleted, and an IRC client that
        // suddenly showed a channel list would look like it had been typed at.
        r.c.on_kdx_frame(
            op::CHAT_LIST,
            &messages::build_chat_list(&[ChatListEntry {
                chat_id: 1,
                name: "Public Chat".to_string(),
                ..ChatListEntry::default()
            }]),
        );
        assert!(r.out().is_empty(), "an unasked-for 215 wrote a list");

        // And that channel name is what JOIN takes.
        r.irc("JOIN #The_Back_Room");
        assert_eq!(r.c.take_kdx(), vec![Kdx::Join(4)]);
        assert!(r.saw("JOIN :#The_Back_Room"));
    }

    /// A channel nobody has heard of is a 403, not a silence.
    #[test]
    fn joining_a_room_that_is_not_there_says_so() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.irc("JOIN #nowhere");
        assert!(r.saw(" 403 "));
        assert!(r.c.take_kdx().is_empty());
    }

    /// **The public room is never left on the KDX side.**
    ///
    /// §6.8: a KDX client is in chat 1 for the life of the session, and a 204
    /// for it asks the server to stop sending the one room everything assumes
    /// you are in. Parting locally is what an IRC client means by it.
    #[test]
    fn parting_the_public_room_does_not_send_a_204() {
        let r = Rig::new();
        r.login("wren");
        r.c.on_kdx_frame(
            op::CHAT_LIST,
            &messages::build_chat_list(&[ChatListEntry {
                chat_id: 4,
                name: "Back".to_string(),
                ..ChatListEntry::default()
            }]),
        );
        r.irc("JOIN #Back");
        r.c.take_kdx();
        r.out();

        r.irc("PART #public");
        assert_eq!(r.c.take_kdx(), vec![], "a 204 was sent for chat 1");
        assert!(r.saw("PART #public"));

        r.irc("PART #Back");
        assert_eq!(r.c.take_kdx(), vec![Kdx::Leave(4)]);
    }

    /// 203 names the room and everybody in it.
    #[test]
    fn a_203_fills_in_who_is_in_the_room() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam"), (3, "Ada")]);
        r.out();
        r.c.on_kdx_frame(
            op::CHAT_WINDOW_INFO,
            &messages::build_chat_window_info(1, "Public Chat", &[2, 3], 0),
        );
        let out = r.out().join("\n");
        assert!(out.contains("353 wren = #public :wren Sam Ada"), "{out}");
        assert!(out.contains(" 366 "), "{out}");

        // 205 and 206 move people in and out of it, and only for a room this
        // client is actually in.
        r.c.on_kdx_frame(op::CHAT_USER_DEPARTED, &chat_user(1, 2));
        assert!(r.saw("PART #public"));
        r.c.on_kdx_frame(op::CHAT_USER_JOINED, &chat_user(1, 2));
        assert!(r.saw("JOIN :#public"));
        // A room this client is not in produces nothing at all.
        r.c.on_kdx_frame(op::CHAT_USER_JOINED, &chat_user(9, 3));
        assert!(r.out().is_empty(), "a room we are not in produced output");
    }

    /// Arriving on the server is not joining a room.
    ///
    /// A 102/103 says somebody connected; a 205 says they entered a room. A
    /// gateway that sent a JOIN for the first would put people in channels
    /// they are not in.
    #[test]
    fn a_user_arriving_on_the_server_is_a_notice_and_not_a_join() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.c.on_kdx_frame(
            op::USER_JOINED,
            &messages::build_user_record(&UserRecord {
                user_id: 5,
                name: "Ada".to_string(),
                ..UserRecord::default()
            }),
        );
        let out = r.out().join("\n");
        assert!(out.contains("NOTICE wren :Ada connected"), "{out}");
        assert!(!out.contains("JOIN"), "{out}");

        // Leaving the server is a QUIT, which is what it is.
        r.c.on_kdx_frame(op::USER_DEPARTED, &messages::build_user_departed(5));
        assert!(r.saw("QUIT :left the server"));
    }

    /// TOPIC with text sets it; TOPIC without asks the server.
    #[test]
    fn a_topic_is_set_or_asked_for_but_never_remembered() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.irc("TOPIC #public :the new topic");
        assert_eq!(
            r.c.take_kdx(),
            vec![Kdx::Topic(1, "the new topic".to_string())]
        );
        // **Nothing is asked for.** 218's answer, the 219, carries the
        // room's name, description, flags and three class masks (§7.6) — and
        // no topic. So the topic a client knows is the one it was pushed, and
        // until one is, 331 is the truthful answer.
        r.irc("TOPIC #public");
        assert!(r.c.take_kdx().is_empty(), "a 218 was sent for a topic");
        assert!(r.saw("331 wren #public :No topic is set"));

        // And the 210 the server pushes is what actually shows it.
        r.c.on_kdx_frame(
            op::CHAT_TOPIC_CHANGED,
            &messages::build_chat_topic_changed(&ChatTopic {
                timestamp: 0,
                chat_id: 1,
                user_id: 1,
                topic: "the new topic".to_string(),
                nickname: "wren".to_string(),
            }),
        );
        assert!(r.saw("332 wren #public :the new topic"));
        // Now it is remembered, and asking again says so without a round trip.
        r.irc("TOPIC #public");
        assert!(r.saw("332 wren #public :the new topic"));

        // A 209 with a zero length clears it, and the push still goes out.
        r.c.on_kdx_frame(
            op::CHAT_TOPIC_CHANGED,
            &messages::build_chat_topic_changed(&ChatTopic {
                timestamp: 0,
                chat_id: 1,
                user_id: 1,
                topic: String::new(),
                nickname: "wren".to_string(),
            }),
        );
        assert!(r.saw(" 331 "));

        // A channel this client is not in is a 442 rather than a command sent
        // to a room it has no business setting.
        r.irc("TOPIC #elsewhere :x");
        assert!(r.saw(" 442 "));
        assert!(r.c.take_kdx().is_empty());
    }

    // -- talking -----------------------------------------------------------

    /// Chat crosses both ways, and `/me` crosses as an action.
    #[test]
    fn chat_crosses_in_both_directions() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam")]);
        r.out();

        r.irc("PRIVMSG #public :hello everyone");
        assert_eq!(
            r.c.take_kdx(),
            vec![Kdx::Say(1, "hello everyone".to_string())]
        );
        // `/me` is a CTCP ACTION on IRC and a chat command on KDX. This is the
        // one place the two protocols spell the same thing differently and
        // both of them have it.
        r.irc("PRIVMSG #public :\u{1}ACTION waves\u{1}");
        assert_eq!(r.c.take_kdx(), vec![Kdx::Say(1, "/me waves".to_string())]);
        // Any other CTCP is a request for a *client* to answer, and repeating
        // one into a room would put control characters in front of people.
        r.irc("PRIVMSG #public :\u{1}VERSION\u{1}");
        assert!(r.c.take_kdx().is_empty(), "a CTCP reached the room");

        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "hello yourself"));
        assert!(r.saw("Sam!Sam@kdx PRIVMSG #public :hello yourself"));
    }

    /// **`/me` is a client-side convention in KDX**, so coming back it is
    /// still `/me`.
    ///
    /// The vendor documentation lists it under *Special Chat Commands* typed
    /// into the chat box, and a stock 1.620 server relays `/me arrives` to
    /// every member as ordinary 208 text — measured. A gateway that did not
    /// translate it back would show `/me waves` to everybody on IRC, which is
    /// what the first live run of this program did.
    #[test]
    fn an_action_comes_back_as_an_action() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam")]);
        r.out();
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "/me waves"));
        assert!(r.saw("PRIVMSG #public :\u{1}ACTION waves\u{1}"));
        // A backslash is the other slash the documentation allows.
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "\\me nods"));
        assert!(r.saw("PRIVMSG #public :\u{1}ACTION nods\u{1}"));

        // The possessive, which IRC has no equivalent for: an ACTION carrying
        // `'s pants…` renders as `* Sam 's pants…`, so it is written out in
        // the shape the documentation says it appears in.
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "/me's pants are on fire!"));
        assert!(r.saw("PRIVMSG #public :*** Sam's pants are on fire!"));

        // And a line that only looks like one is not one.
        for plain in ["/method", "/me", "not /me anything", "/ me x"] {
            r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, plain));
            assert!(
                r.saw(&format!("PRIVMSG #public :{plain}")),
                "{plain:?} was not passed through"
            );
        }
    }

    /// An action is logged as one, and replayed as one.
    #[test]
    fn an_action_is_logged_in_the_shared_format() {
        let dir = std::env::temp_dir().join(format!(
            "kdxirc-action-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        {
            let r = Rig::with_logs(Some(dir.clone()));
            r.login("wren");
            r.roster(&[(2, "Sam")]);
            r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "/me waves"));
        }
        let file = dir
            .join("kdx.example.net_10700")
            .join("wren")
            .join("_public.log");
        let text = std::fs::read_to_string(&file).unwrap_or_default();
        // The `act` column is what says it was an action; the `/me` is gone,
        // which is `impl/kdxlog.py`'s format and what `kdxrelay` writes.
        assert!(text.contains("\tact\tSam\twaves\n"), "{text:?} in {file:?}");

        let r = Rig::with_logs(Some(dir.clone()));
        r.login("wren");
        let out = r.out().join("\n");
        assert!(out.contains("* Sam waves"), "{out}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **Our own line is not echoed back.**
    ///
    /// `impl/kdxsrv` echoes the 208 to the sender as well, and an IRC client
    /// shows what it sent the moment it sends it — so passing the echo on
    /// would show everything this person says twice.
    #[test]
    fn our_own_chat_is_not_repeated_to_us() {
        let r = Rig::new();
        r.login("wren");
        r.tell_us_who_we_are(1);
        r.roster(&[(1, "wren"), (2, "Sam")]);
        r.out();
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 1, "hello everyone"));
        assert!(r.out().is_empty(), "our own line came back");
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "hi"));
        assert!(r.saw("PRIVMSG #public :hi"));
    }

    /// A line for a room this client is not in is dropped.
    #[test]
    fn chat_from_a_room_we_are_not_in_is_dropped() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam")]);
        r.out();
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(9, 2, "in another room"));
        assert!(r.out().is_empty());
    }

    /// Private messages are queries, both ways.
    #[test]
    fn private_messages_are_queries() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam")]);
        r.out();
        r.irc("PRIVMSG Sam :just between us");
        assert_eq!(
            r.c.take_kdx(),
            vec![Kdx::Pm(2, "just between us".to_string())]
        );
        r.c.on_kdx_frame(
            op::PRIVATE_MESSAGE_IN,
            &messages::build_private_message(2, "and back"),
        );
        // Addressed to us by name, which is what makes a client open a query
        // window rather than putting it in a channel.
        assert!(r.saw("Sam!Sam@kdx PRIVMSG wren :and back"));

        r.irc("PRIVMSG Nobody :hello?");
        assert!(r.saw(" 401 "));
        assert!(r.c.take_kdx().is_empty());
    }

    /// A multi-line KDX message is several IRC lines, because IRC has none.
    #[test]
    fn a_message_with_newlines_becomes_several_lines() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam")]);
        r.out();
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "one\ntwo\nthree"));
        let out = r.out();
        let lines: Vec<&String> = out.iter().filter(|l| l.contains("PRIVMSG")).collect();
        assert_eq!(lines.len(), 3, "{out:?}");
        assert!(lines[2].ends_with(":three"), "{lines:?}");
    }

    // -- the rest ----------------------------------------------------------

    /// A rename on IRC is an identity change on KDX, not a local relabelling.
    #[test]
    fn a_nick_change_becomes_a_set_identity() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.irc("NICK bramble");
        assert_eq!(r.c.take_kdx(), vec![Kdx::Identity("bramble".to_string())]);
        assert!(r.saw(":wren!wren@kdx NICK :bramble"));
        assert_eq!(r.c.nick(), "bramble");
    }

    /// A nickname somebody else already answers to is refused.
    ///
    /// Two people who fold to one nickname are one person receiving both of
    /// somebody's private messages — the failure `names.rs` exists to prevent
    /// — and a rename is the one place a client can walk into it deliberately.
    #[test]
    fn a_nick_change_cannot_take_somebody_elses_name() {
        let r = Rig::new();
        r.login("wren");
        r.tell_us_who_we_are(1);
        r.roster(&[(2, "Sam")]);
        r.out();
        r.irc("NICK Sam");
        assert!(r.saw(" 433 "));
        assert!(r.c.take_kdx().is_empty(), "a 100 went out anyway");
        assert_eq!(r.c.nick(), "wren");
        // IRC folds `[]\~` onto `{}|^`, so those are the same name too. A
        // third user id, because a nickname once minted does not change.
        r.roster(&[(2, "Sam"), (3, "a[b]c")]);
        r.out();
        r.irc("NICK a{b}c");
        assert!(r.saw(" 433 "));

        // A nickname that cannot go in a prefix is refused as well: KDX would
        // take it happily and every line about this person would be broken.
        // `NICK two words` is `two` on the wire — the space ends the
        // parameter — so the space case has to arrive as a trailing one.
        for bad in [":two words", "a:b", "a!b", "a@b"] {
            r.irc(&format!("NICK {bad}"));
            assert!(r.saw(" 432 "), "{bad:?} was accepted");
        }
        assert_eq!(r.c.nick(), "wren");

        // And our own name is not a collision with ourselves.
        r.irc("NICK wren");
        assert!(!r.saw(" 433 "));
    }

    /// QUIT ends it, and so does a socket that goes away.
    #[test]
    fn a_quit_ends_the_connection() {
        let r = Rig::new();
        r.login("wren");
        assert!(!r.c.quitting());
        r.irc("QUIT :bye");
        assert!(r.c.quitting());

        let r = Rig::new();
        r.login("wren");
        r.c.hang_up();
        assert!(r.c.quitting());
    }

    /// A 151 from the server — a kick — says who and why.
    #[test]
    fn being_disconnected_says_why() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.c.on_kdx_frame(
            DISCONNECT_MESSAGE,
            &messages::build_disconnect_message("no bots", "an admin"),
        );
        let out = r.out().join("\n");
        assert!(out.contains("no bots"), "{out}");
        assert!(out.contains("an admin"), "{out}");
        assert!(r.c.quitting());
    }

    /// A broadcast reaches everybody, as a notice from the server.
    #[test]
    fn a_broadcast_arrives_as_a_notice() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.c.on_kdx_frame(
            RCV_BROADCAST,
            &messages::build_broadcast_push(1, "going down in five"),
        );
        assert!(r.saw("NOTICE wren :[broadcast] going down in five"));
    }

    /// The greeting becomes the MOTD, because that is where a client shows it.
    #[test]
    fn the_greeting_becomes_the_motd() {
        let r = Rig::new();
        r.register("wren:hunter2", "wren");
        r.c.on_kdx_frame(
            op::SERVER_GREETING,
            &kdx_net::settings::build_greeting("welcome\nbe nice"),
        );
        r.c.on_kdx_connected(Ok(()));
        let out = r.out().join("\n");
        assert!(out.contains("372 wren :- welcome"), "{out}");
        assert!(out.contains("372 wren :- be nice"), "{out}");
    }

    /// An unknown command is a 421, not a silence.
    ///
    /// A client shows a 421 as "Unknown command"; a command that produces
    /// nothing at all looks like a hung connection.
    #[test]
    fn an_unknown_command_is_refused_out_loud() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.irc("OPER wren hunter2");
        assert!(r.saw(" 421 wren OPER "));
    }

    /// WHO and WHOIS answer out of the roster.
    #[test]
    fn who_and_whois_answer_from_the_roster() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "A Person")]);
        r.out();
        r.irc("WHO #public");
        let out = r.out().join("\n");
        assert!(out.contains("352 wren #public"), "{out}");
        assert!(out.contains("A_Person"), "{out}");
        assert!(out.contains(" 315 "), "{out}");

        r.irc("WHOIS A_Person");
        let out = r.out().join("\n");
        assert!(out.contains("311 wren A_Person"), "{out}");
        // The KDX display name, which is the thing the nickname was mangled
        // from and the only place somebody can see it in full.
        assert!(out.contains(":A Person"), "{out}");
        assert!(out.contains(" 318 "), "{out}");

        r.irc("WHOIS ghost");
        assert!(r.saw(" 401 "));
    }

    /// AWAY passes through as KDX's own chat command.
    #[test]
    fn away_and_back_are_kdx_chat_commands() {
        let r = Rig::new();
        r.login("wren");
        r.out();
        r.irc("AWAY :making tea");
        assert_eq!(
            r.c.take_kdx(),
            vec![Kdx::Say(1, "/away making tea".to_string())]
        );
        assert!(r.saw(" 306 "));
        r.irc("AWAY");
        assert_eq!(r.c.take_kdx(), vec![Kdx::Say(1, "/back".to_string())]);
        assert!(r.saw(" 305 "));
    }

    /// Joining a room hands back what was said in it before.
    ///
    /// **A 2004 server has no history at all.** This is the gateway's answer
    /// to that and the one thing in it that is not a translation of something
    /// KDX does, so it is pinned: the lines come back, oldest first, with the
    /// time in front so a replayed line is not mistaken for a live one.
    #[test]
    fn joining_replays_what_was_said_before() {
        let dir = std::env::temp_dir().join(format!(
            "kdxirc-replay-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);

        {
            let r = Rig::with_logs(Some(dir.clone()));
            r.login("wren");
            r.roster(&[(2, "Sam")]);
            r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "earlier"));
            r.irc("PRIVMSG #public :and this");
        }

        let r = Rig::with_logs(Some(dir.clone()));
        r.login("wren");
        let out = r.out().join("\n");
        assert!(out.contains("2 earlier lines"), "{out}");
        // Oldest first, and both sides of the conversation.
        let i = out.find("earlier").expect("no replayed line");
        let j = out.find("and this").expect("our own line was not kept");
        assert!(i < j, "replayed out of order:\n{out}");
        // The clock in front, so a week-old question is not answered as new.
        assert!(out.contains("] earlier"), "{out}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// **Two sessions do not share a log file.**
    ///
    /// One gateway holds one KDX session per connected person, so two of them
    /// in the same room both log it. The first live run with two clients wrote
    /// every line of `#public` twice into one file; a log is a record of what
    /// one client saw, so each session keeps its own.
    #[test]
    fn each_session_keeps_its_own_log() {
        let dir = std::env::temp_dir().join(format!(
            "kdxirc-split-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        for (pass, nick) in [("wren:hunter2", "wren"), ("guest", "bramble")] {
            let r = Rig::with_logs(Some(dir.clone()));
            r.register(pass, nick);
            r.c.on_kdx_connected(Ok(()));
            r.roster(&[(2, "Sam")]);
            r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "one line"));
        }
        let server = dir.join("kdx.example.net_10700");
        for who in ["wren", "guest-bramble"] {
            let text = std::fs::read_to_string(server.join(who).join("_public.log"))
                .unwrap_or_default();
            assert_eq!(text.lines().count(), 1, "{who}: {text:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// With no log directory there is no replay and no crash.
    #[test]
    fn logging_can_be_off() {
        let r = Rig::new();
        r.login("wren");
        r.roster(&[(2, "Sam")]);
        r.out();
        r.c.on_kdx_frame(op::RECV_CHAT_TEXT, &spoke(1, 2, "hello"));
        assert!(r.saw("PRIVMSG #public :hello"));
        r.irc("JOIN #public");
        assert!(!r.saw("earlier line"));
    }
}
