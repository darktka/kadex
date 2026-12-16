//! The Hotline session worker: `hotline-net` on one side, the shell's
//! [`NetEvent`]/[`NetCmd`] vocabulary on the other.
//!
//! [`crate::session`] is the seam — a worker thread turns what the server
//! sends into events, and `state::apply` folds them into a `ServerState`
//! that the windows draw. This file is a second worker for that seam,
//! speaking `docs/hotline-protocol.md` instead of `protocol.md`; nothing above the
//! seam knows which one it is talking to, which is what puts a Hotline
//! server's chat in the same tabbed window as a KDX one.
//!
//! # The same rules as the KDX worker
//!
//! **Every transaction is handed up.** [`Session::handle`] has an arm for
//! what this build understands and delivers the rest as
//! [`NetEvent::Hotline`] — never as [`NetEvent::Frame`], whose `msgtype` the
//! shell reads as a KDX opcode. **One thread, blocking.** The read loop
//! peeks with a short timeout so the command queue is looked at every
//! [`POLL`], and gives a transaction that has begun the long
//! [`FRAME_TIMEOUT`]. **It never reconnects**; that is a person's decision.
//!
//! # What maps onto what
//!
//! | Hotline | event |
//! |---|---|
//! | the 107's reply, 354, 109, 300 (the login sequence) | `Opened`, `ServerInfo`, `Greeting` (the agreement), `Users` |
//! | 301 Notify Change User | `UserChanged` — an arrival or a rename, as on KDX |
//! | 302 Notify Delete User | `UserGone` |
//! | 106 Chat Message | `ChatLine` — the server wrote the name in (§6.1) |
//! | 104 Server Message with a sender | `Pm` |
//! | 104 without one (a broadcast, a ban notice) | `ChatLine` in the public chat, marked `***` |
//! | 113 Invite To Chat | `ChatInvitation`, and a `ChatList` that now offers the room |
//! | the 112 reply (we made a room), the 115 reply (we joined one) | `ChatInfo` |
//! | 117 / 118 Notify Chat Change/Delete User | `ChatJoined` / `ChatParted` |
//! | 119 Notify Chat Subject | `ChatTopic` |
//! | an error reply | `Error` |
//!
//! # Private chats are rooms
//!
//! A Hotline private chat (§8) is invitation-only and has no name, only a
//! subject; the shell's rooms are listed, joined and topic'd. The join is
//! the same act — a 115 for a 202 — so a private chat is a room whose name
//! is `"Private chat"` and whose topic is its subject, and the room LIST,
//! which Hotline has no request for, is what this worker has been invited
//! to or made ([`Session::known`]): a [`NetCmd::RoomList`] is answered from
//! it without a wire exchange. A 113 lands as a `ChatInvitation` — a notice
//! in the public transcript, nothing opened — and adds the room to the list,
//! so Rooms… ▸ Join is the way in, as it is on KDX.
//!
//! A reply carries no type and no chat id (§3.2), so the worker remembers
//! what it asked ([`Session::asked`]) to know what a reply is for.
//!
//! A Hotline user id is a u16 and a chat id four bytes; both ride in the
//! `u32` the events carry. The public chat, which has no id on the wire, is
//! [`PUBLIC_CHAT`] here so that the public tab is the same tab either way.

use std::collections::HashMap;
use std::fs::OpenOptions;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError};
use std::time::{Duration, Instant};

use hotline_net::transfer::{self as hx, Ticket};
use hotline_net::{self as hl, Conn, Error, Login};
use hotline_proto::files::{encode_file_path, type_for_name, FileEntry, InfoFork};
use hotline_proto::news::{
    board_date_to_unix, decode_article_list, news_time_to_unix, split_board, ArticleEntry, NewsCategory, TEXT_PLAIN,
};
use hotline_proto::{encode_path, field, tran, Field, Transaction, UserEntry};
use kdx_net::files::{
    FileItem, FOLDER_SIZE, FOLDER_WORD, KIND_FILE, KIND_FOLDER, SUBTYPE_FILE, SUBTYPE_PLAIN_FOLDER,
};
use kdx_net::messages::{
    ChatListEntry, UserRecord, CHAT_FLAG_PRIVATE, DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, KDX_EPOCH_TO_UNIX_MS,
    PUBLIC_CHAT,
};
use kdx_net::news::{NewsMessage, Newsgroup};

use crate::session::{Dial, NetCmd, NetEvent, Out, Wake, FRAME_TIMEOUT, MAX_BURST, POLL};
use crate::transfer::Dir;

/// How often a 500 Keep Alive goes out (`docs/hotline-protocol.md` §4.5).
pub const KEEPALIVE: Duration = Duration::from_secs(300);

/// The icon id this client claims. Hotline icons are numbers into a set the
/// client ships; this client ships none and shows none, so the number only
/// matters to the people looking at us from a vendor client.
pub const ICON: u16 = 128;

/// What an admin's name is coloured (§5.1: the vendor client shows the
/// names of users who may disconnect others in red). KDX carries a colour
/// per user; Hotline carries a flag, and this is the flag as a colour.
pub const ADMIN_FOREGROUND: [u8; 3] = [0xcc, 0x00, 0x00];

/// What an away user's name is coloured. The SERVER sets the flag (§5.1a):
/// five minutes without a transaction other than a keep-alive, and a 301
/// says so to everyone; the vendor client "turns the user grey". Grey wins
/// over admin red — a person who is not there is not there, whoever they
/// are — and the status column says `away` beside it.
pub const AWAY_FOREGROUND: [u8; 3] = [0x80, 0x80, 0x80];

/// What a private chat is called as a room: it has no name of its own (§8),
/// only a subject, which is the room's topic.
pub const PRIVATE_CHAT_NAME: &str = "Private chat";

/// Who a 119's topic is credited to. A Hotline subject change names no
/// setter (§8), and the shell's `ChatTopic` wants one.
const TOPIC_SETTER: &str = "someone";

/// Dial, log in, hand the welcome up, then pump.
pub(crate) fn worker<W: Wake>(d: Dial, cmds: &Receiver<NetCmd>, mut out: Out<W>, trace: Option<PathBuf>) {
    let addr = format!("{}:{}", d.host, d.port);

    // The trace file first, for `session::worker`'s reason: a `--trace` that
    // cannot be written should fail before a password crosses the wire.
    let tracer: Option<Box<dyn Write + Send>> = match trace {
        Some(ref p) => match trace_file(p) {
            Ok(f) => Some(Box::new(f)),
            Err(e) => {
                out.send(NetEvent::Failed {
                    why: format!("cannot write the trace to {}: {e}", p.display()),
                });
                out.flush();
                return;
            }
        },
        None => None,
    };

    let mut conn = match Conn::connect(addr.as_str()) {
        Ok(c) => c,
        Err(e) => {
            out.send(NetEvent::Failed {
                why: format!("cannot connect to {addr}: {e}"),
            });
            out.flush();
            return;
        }
    };
    if let Some(t) = tracer {
        conn.set_trace(t);
    }

    // A name is what other people see; the login is the fallback, as on KDX.
    let name = if d.nick.is_empty() { d.login.clone() } else { d.nick.clone() };
    let who = Login {
        login: d.login.clone(),
        password: d.password.clone(),
        name,
        icon: ICON,
    };
    let welcome = match hl::login(&mut conn, &who) {
        Ok(w) => w,
        Err(e) => {
            out.send(NetEvent::Failed {
                why: format!("cannot log in to {addr}: {e}"),
            });
            out.flush();
            return;
        }
    };

    out.send(NetEvent::Opened {
        host: d.host.clone(),
        port: d.port,
    });
    // The 107 reply's name and version, in the shape a KDX 105 has. The
    // description slot carries the version because a Hotline server has no
    // description of its own to put there.
    out.send(NetEvent::ServerInfo {
        name: welcome.server_name.clone(),
        description: format!("Hotline server, version {}", welcome.server_version),
    });
    // The agreement is a greeting: kept and shown on request, not shoved
    // into the transcript. Line endings are `\r` on the wire (§2.2).
    if let Some(text) = welcome.agreement.as_deref() {
        out.send(NetEvent::Greeting(mac_lines(text)));
    }
    out.send(NetEvent::Users(welcome.users.iter().map(record).collect()));
    let mut session = Session::default();
    // Whatever arrived during the login sequence — a 301 for somebody who
    // came in meanwhile, the 122 banner — in the order it came.
    for t in welcome.pending {
        match session.handle(&mut conn, t) {
            Ok(evs) => {
                for ev in evs {
                    out.send(ev);
                }
            }
            Err(e) => {
                out.send(NetEvent::Failed { why: format!("{e}") });
                out.flush();
                return;
            }
        }
    }
    out.flush();

    pump(conn, cmds, &mut out, session);
}

/// The read/write loop. Ends by returning, always after exactly one
/// [`NetEvent::Closed`]. The shape is `session::pump`'s.
pub(crate) fn pump<W: Wake>(mut conn: Conn, cmds: &Receiver<NetCmd>, out: &mut Out<W>, mut session: Session) {
    let peeker = match conn.try_clone_stream() {
        Ok(s) => s,
        Err(e) => {
            out.send(NetEvent::Closed {
                why: format!("cannot watch the socket: {e}"),
            });
            out.flush();
            return;
        }
    };

    let mut burst = 0usize;
    let mut last_alive = Instant::now();
    loop {
        if out.is_gone() {
            let _ = conn.shutdown();
            return;
        }

        // Commands first, so a line typed while the socket is idle does not
        // wait a poll interval to leave.
        loop {
            match cmds.try_recv() {
                Ok(NetCmd::Close) | Err(TryRecvError::Disconnected) => {
                    let _ = conn.shutdown();
                    out.send(NetEvent::Closed { why: String::new() });
                    out.flush();
                    return;
                }
                Ok(c) => match session.send_cmd(&mut conn, c) {
                    Ok(evs) => {
                        for ev in evs {
                            out.send(ev);
                        }
                    }
                    Err(e) => {
                        out.send(NetEvent::Closed { why: format!("{e}") });
                        out.flush();
                        return;
                    }
                },
                Err(TryRecvError::Empty) => break,
            }
        }

        if last_alive.elapsed() >= KEEPALIVE {
            match hl::keep_alive(&mut conn) {
                Ok(id) => session.asked.insert(id, Asked::KeepAlive),
                Err(e) => {
                    out.send(NetEvent::Closed { why: format!("{e}") });
                    out.flush();
                    return;
                }
            };
            last_alive = Instant::now();
        }

        if let Err(e) = conn.set_timeout(POLL) {
            out.send(NetEvent::Closed {
                why: format!("cannot set a poll timeout: {e}"),
            });
            out.flush();
            return;
        }
        let mut one = [0u8; 1];
        match peeker.peek(&mut one) {
            Ok(0) => {
                out.send(NetEvent::Closed {
                    why: "the server closed the connection".to_string(),
                });
                out.flush();
                return;
            }
            Ok(_) => {}
            Err(ref e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted) => {
                out.flush();
                burst = 0;
                continue;
            }
            Err(e) => {
                out.send(NetEvent::Closed { why: format!("{e}") });
                out.flush();
                return;
            }
        }

        if let Err(e) = conn.set_timeout(FRAME_TIMEOUT) {
            out.send(NetEvent::Closed {
                why: format!("cannot set a frame timeout: {e}"),
            });
            out.flush();
            return;
        }
        match conn.read().and_then(|t| session.handle(&mut conn, t)) {
            Ok(evs) => {
                for ev in evs {
                    out.send(ev);
                    burst += 1;
                }
                if burst >= MAX_BURST {
                    out.flush();
                    burst = 0;
                }
            }
            Err(e) => {
                out.send(NetEvent::Closed { why: format!("{e}") });
                out.flush();
                return;
            }
        }
    }
}

/// What a request in flight was, so its reply — which carries no type — can
/// be read (§3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Asked {
    /// A 115 for this chat.
    Join(u32),
    /// A 112, inviting this user into the room it makes.
    NewChat(u32),
    /// A 200, for a folder's listing.
    List,
    /// A 202 or 203 — or a 210 or 213 when `folder` — for the transfer the
    /// shell numbered `id`. `resume` is the offset a 202 asked to continue
    /// from, which its reply does not repeat.
    Transfer { id: u64, dir: Dir, folder: bool, resume: Option<u32> },
    /// A 204/205/207/208/209 (§9.3): what it was for, and the folder to
    /// list again when it went through.
    FileOp { verb: &'static str, refresh: Vec<String> },
    /// A 206 about the item at this path (§9.3).
    FileInfo(Vec<String>),
    /// A 303 about this user (§5.3).
    UserInfo(u32),
    /// A 370 for the items under this path, one step of a walk (§10.3).
    NewsCats(Vec<String>),
    /// A 371 for this group's articles (§10.4).
    NewsList(u32),
    /// A 400 for one article of a board being assembled (§10.5).
    NewsArt { group: u32, id: u32 },
    /// A 410 or 411; the group is re-read when the reply lands.
    NewsChanged(u32),
    /// A 382 or 380; the tree is walked again when the reply lands.
    NewsTreeChanged,
    /// A 101 for the flat board (§10.1).
    Board,
    KeepAlive,
    /// Anything else whose reply is not read specially.
    Other,
}

/// The little the worker has to remember between transactions.
#[derive(Default)]
pub(crate) struct Session {
    /// Requests whose replies are still to come, by id.
    pub(crate) asked: HashMap<u32, Asked>,
    /// The private chats this session has been invited to or made — the
    /// room list a Hotline server never sends.
    pub(crate) known: Vec<ChatListEntry>,
    /// Our own user id, learned from the first 112 reply (its 103). Not
    /// needed for anything the login tells us.
    pub(crate) my_id: Option<u32>,
    pub(crate) news: News,
}

/// How many articles a board fetches bodies for, newest first (§10.7): a
/// 400 per article is the price of a window that shows posts, and a
/// category with thousands is not something to page through anyway.
pub const NEWS_BOARD_MAX: usize = 100;

/// The flat message board (§10.1) as the first group of the tree: its
/// posts are the board's text cut on the server's rule, numbered oldest
/// first; a post is a 103; nothing on it can be deleted.
pub const BOARD_GROUP: u32 = 1;
/// The board's name in the tree.
pub const BOARD_NAME: &str = "Message Board";

/// The news tree as this worker knows it (§10.7): the categories it has
/// found, numbered as the shell's groups, and the boards it is assembling.
#[derive(Default)]
pub(crate) struct News {
    /// Group id − 2 → the category's path (group 1 is [`BOARD_GROUP`]). A
    /// path keeps its number across refreshes, so a board stays keyed the
    /// same way.
    pub(crate) paths: Vec<Vec<String>>,
    /// Posts on the flat board, as of its last reading.
    board_count: u16,
    /// 370s outstanding in the walk that is running.
    walking: usize,
    /// What the walk has found so far: a category's path and its count.
    found: Vec<(Vec<String>, u16)>,
    /// Boards waiting for their 400s, by group.
    loading: HashMap<u32, Loading>,
}

struct Loading {
    entries: Vec<ArticleEntry>,
    bodies: HashMap<u32, String>,
    outstanding: usize,
}

impl Session {
    /// One command as one or more transactions, and whatever the shell is
    /// owed straight back (a room list, a refusal).
    fn send_cmd(&mut self, conn: &mut Conn, c: NetCmd) -> Result<Vec<NetEvent>, Error> {
        let mut evs = Vec::new();
        match c {
            NetCmd::Chat { chat_id, text } => {
                // The public chat has no id on the wire (§6.1); a private
                // chat's four bytes ride in the u32.
                let mut fields = vec![Field::text(field::DATA, &text)];
                if chat_id != PUBLIC_CHAT {
                    fields.push(Field::new(field::CHAT_ID, chat_id.to_be_bytes()));
                }
                conn.send(tran::CHAT_SEND, fields)?;
            }
            NetCmd::Join { chat_id } => {
                let id = conn.send(tran::JOIN_CHAT, vec![Field::new(field::CHAT_ID, chat_id.to_be_bytes())])?;
                self.asked.insert(id, Asked::Join(chat_id));
            }
            NetCmd::Leave { chat_id } => {
                conn.send(tran::LEAVE_CHAT, vec![Field::new(field::CHAT_ID, chat_id.to_be_bytes())])?;
                self.known.retain(|r| r.chat_id != chat_id);
                evs.push(NetEvent::ChatList(self.known.clone()));
            }
            NetCmd::Pm { to, text } => {
                let id = conn.send(
                    tran::SEND_INSTANT_MSG,
                    vec![Field::u16(field::USER_ID, to as u16), Field::text(field::DATA, &text)],
                )?;
                self.asked.insert(id, Asked::Other);
            }
            NetCmd::Topic { chat_id, topic } => {
                // The public chat has no subject to set (§8); the shell offers
                // Topic… on every room and the server would ignore it, so say
                // so instead.
                if chat_id == PUBLIC_CHAT {
                    evs.push(NetEvent::Error {
                        opcode: tran::SET_CHAT_SUBJECT as u32,
                        text: "a Hotline public chat has no topic".to_string(),
                    });
                } else {
                    conn.send(
                        tran::SET_CHAT_SUBJECT,
                        vec![
                            Field::new(field::CHAT_ID, chat_id.to_be_bytes()),
                            Field::text(field::CHAT_SUBJECT, &topic),
                        ],
                    )?;
                }
            }
            NetCmd::Invite { chat_id, users } => {
                if chat_id == PUBLIC_CHAT {
                    // Inviting into the public chat is making a private one
                    // with those people (§8): there is no invitation into a
                    // room everyone is already in.
                    for u in users {
                        let id = conn.send(tran::INVITE_NEW_CHAT, vec![Field::u16(field::USER_ID, u as u16)])?;
                        self.asked.insert(id, Asked::NewChat(u));
                    }
                } else {
                    for u in users {
                        let id = conn.send(
                            tran::INVITE_TO_CHAT,
                            vec![Field::u16(field::USER_ID, u as u16), Field::new(field::CHAT_ID, chat_id.to_be_bytes())],
                        )?;
                        self.asked.insert(id, Asked::Other);
                    }
                }
            }
            NetCmd::NewPrivateChat { invite } => {
                let id = conn.send(tran::INVITE_NEW_CHAT, vec![Field::u16(field::USER_ID, invite as u16)])?;
                self.asked.insert(id, Asked::NewChat(invite));
            }
            // No wire exchange: the list is what this worker knows.
            NetCmd::RoomList => evs.push(NetEvent::ChatList(self.known.clone())),
            // §9.2: a 200, with a 202 for anything but the root.
            NetCmd::ListFiles { path } => {
                let mut fields = Vec::new();
                if !path.is_empty() {
                    let parts: Vec<&[u8]> = path.iter().map(String::as_bytes).collect();
                    match encode_file_path(&parts) {
                        Ok(p) => fields.push(Field::new(field::FILE_PATH, p)),
                        Err(_) => {
                            evs.push(NetEvent::Error {
                                opcode: tran::GET_FILE_NAME_LIST as u32,
                                text: "a folder name over 255 bytes cannot be asked for (§9.1)".to_string(),
                            });
                            return Ok(evs);
                        }
                    }
                }
                let id = conn.send(tran::GET_FILE_NAME_LIST, fields)?;
                self.asked.insert(id, Asked::List);
            }
            // §5.3: a 303; the text comes back as a reply.
            NetCmd::UserInfo { user_id } => {
                let id = conn.send(tran::GET_CLIENT_INFO_TEXT, vec![Field::u16(field::USER_ID, user_id as u16)])?;
                self.asked.insert(id, Asked::UserInfo(user_id));
            }
            // §9.4: a 202; the ticket comes back as a reply.
            NetCmd::Download { id, path, name, resume_from } => {
                let parts: Vec<&[u8]> = path.iter().map(String::as_bytes).collect();
                match hx::download_fields(&parts, name.as_bytes(), resume_from) {
                    Ok(fields) => {
                        let req = conn.send(tran::DOWNLOAD_FILE, fields)?;
                        // The reply does not echo the RFLT; the offset rides
                        // along here so the ticket can say it.
                        self.asked.insert(req, Asked::Transfer { id, dir: Dir::Down, folder: false, resume: resume_from });
                    }
                    Err(e) => evs.push(NetEvent::TransferRefused { id, why: format!("{e}") }),
                }
            }
            // §9.3: the four writes. Each is a name and the folder it is in;
            // the reply is empty, and the folder is listed again when it
            // comes.
            NetCmd::FileNewFolder { parent, name } => {
                let mut fields = vec![Field::text(field::FILE_NAME, &name)];
                push_path(&mut fields, field::FILE_PATH, &parent);
                let req = conn.send(tran::NEW_FOLDER, fields)?;
                self.asked.insert(req, Asked::FileOp { verb: "make that folder", refresh: parent });
            }
            NetCmd::FileRename { path, new_name } => {
                let mut parent = path.clone();
                let Some(name) = parent.pop() else {
                    return Ok(evs);
                };
                let mut fields = vec![Field::text(field::FILE_NAME, &name), Field::text(field::FILE_NEW_NAME, &new_name)];
                push_path(&mut fields, field::FILE_PATH, &parent);
                let req = conn.send(tran::SET_FILE_INFO, fields)?;
                self.asked.insert(req, Asked::FileOp { verb: "rename it", refresh: parent });
            }
            NetCmd::FileMove { parent, name, dest, alias } => {
                let mut fields = vec![Field::text(field::FILE_NAME, &name)];
                push_path(&mut fields, field::FILE_PATH, &parent);
                push_path(&mut fields, field::FILE_NEW_PATH, &dest);
                let (ty, verb) = if alias { (tran::MAKE_FILE_ALIAS, "alias it") } else { (tran::MOVE_FILE, "move it") };
                let req = conn.send(ty, fields)?;
                self.asked.insert(req, Asked::FileOp { verb, refresh: parent });
            }
            NetCmd::FileTrash { parent, name } => {
                let mut fields = vec![Field::text(field::FILE_NAME, &name)];
                push_path(&mut fields, field::FILE_PATH, &parent);
                let req = conn.send(tran::DELETE_FILE, fields)?;
                self.asked.insert(req, Asked::FileOp { verb: "delete it", refresh: parent });
            }
            // §9.3: a 206 on the item.
            NetCmd::FileInfo { path } => {
                let mut parent = path.clone();
                let Some(name) = parent.pop() else {
                    return Ok(evs);
                };
                let mut fields = vec![Field::text(field::FILE_NAME, &name)];
                push_path(&mut fields, field::FILE_PATH, &parent);
                let req = conn.send(tran::GET_FILE_INFO, fields)?;
                self.asked.insert(req, Asked::FileInfo(path));
            }
            // §9.7: a 210; the ticket carries the item count.
            NetCmd::DownloadFolder { id, path, name } => {
                let parts: Vec<&[u8]> = path.iter().map(String::as_bytes).collect();
                match hx::folder_download_fields(&parts, name.as_bytes()) {
                    Ok(fields) => {
                        let req = conn.send(tran::DOWNLOAD_FLDR, fields)?;
                        self.asked.insert(req, Asked::Transfer { id, dir: Dir::Down, folder: true, resume: None });
                    }
                    Err(e) => evs.push(NetEvent::TransferRefused { id, why: format!("{e}") }),
                }
            }
            // §9.7: a 213 declaring the total and the item count.
            NetCmd::UploadFolder { id, dest, name, total, items } => {
                let Ok(total) = u32::try_from(total) else {
                    evs.push(NetEvent::TransferRefused { id, why: "a folder of over 4 GiB (§9.2)".to_string() });
                    return Ok(evs);
                };
                let parts: Vec<&[u8]> = dest.iter().map(String::as_bytes).collect();
                match hx::folder_upload_fields(&parts, name.as_bytes(), total, items) {
                    Ok(fields) => {
                        let req = conn.send(tran::UPLOAD_FLDR, fields)?;
                        self.asked.insert(req, Asked::Transfer { id, dir: Dir::Up, folder: true, resume: None });
                    }
                    Err(e) => evs.push(NetEvent::TransferRefused { id, why: format!("{e}") }),
                }
            }
            // §9.6: a 203 declaring the container this client will write.
            NetCmd::Upload { id, dest, name, size } => {
                let Ok(data_size) = u32::try_from(size) else {
                    evs.push(NetEvent::TransferRefused {
                        id,
                        why: "a Hotline file is at most 4 GiB (§9.2)".to_string(),
                    });
                    return Ok(evs);
                };
                let (type_code, creator) = type_for_name(name.as_bytes());
                // The dates do not change the 108; the transfer thread fills
                // them in from the file.
                let info = InfoFork::new(name.as_bytes(), type_code, creator, 0);
                let parts: Vec<&[u8]> = dest.iter().map(String::as_bytes).collect();
                match hx::upload_fields(&parts, name.as_bytes(), &info, data_size) {
                    Ok(fields) => {
                        let req = conn.send(tran::UPLOAD_FILE, fields)?;
                        self.asked.insert(req, Asked::Transfer { id, dir: Dir::Up, folder: false, resume: None });
                    }
                    Err(e) => evs.push(NetEvent::TransferRefused { id, why: format!("{e}") }),
                }
            }
            // §10.3: the walk begins at the root, one at a time — with the
            // flat board (§10.1) asked first, so its count is in before the
            // walk ends on this one ordered link.
            NetCmd::NewsGroups => {
                if self.news.walking == 0 {
                    self.news.found.clear();
                    self.ask_board(conn)?;
                    self.ask_cats(conn, Vec::new())?;
                }
            }
            // §10.4: the list; the bodies follow in `handle`.
            NetCmd::NewsLoad { group } => {
                self.ask_list(conn, group)?;
            }
            // §10.1: a 103 onto the flat board, which has no titles — the
            // title becomes the first line.
            NetCmd::NewsPost { group, title, body, .. } if group == BOARD_GROUP => {
                let text = if title.trim().is_empty() { body } else { format!("{title}\n\n{body}") };
                let id = conn.send(tran::OLD_POST_NEWS, vec![Field::text(field::DATA, &text.replace('\n', "\r"))])?;
                self.asked.insert(id, Asked::NewsChanged(group));
            }
            // §10.5: a 410, threaded under `reply_to` when there is one.
            NetCmd::NewsPost { group, title, body, reply_to } => {
                let Some(path) = self.path_of(group) else {
                    evs.push(NetEvent::Error { opcode: tran::POST_NEWS_ART as u32, text: "no such newsgroup".to_string() });
                    return Ok(evs);
                };
                let id = conn.send(
                    tran::POST_NEWS_ART,
                    vec![
                        Field::new(field::NEWS_PATH, news_path(&path)),
                        Field::int(field::NEWS_ART_ID, reply_to.unwrap_or(0)),
                        Field::text(field::NEWS_ART_TITLE, &title),
                        Field::new(field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
                        Field::text(field::NEWS_ART_DATA, &body.replace('\n', "\r")),
                    ],
                )?;
                self.asked.insert(id, Asked::NewsChanged(group));
            }
            // §10.3: a category at the root, by name. Nothing else in the
            // §7.6 record has a counterpart, and a category cannot be edited.
            NetCmd::NewsGroupSave { spec } => {
                if spec.group_id != 0 {
                    evs.push(NetEvent::Error {
                        opcode: tran::NEW_NEWS_CAT as u32,
                        text: "a Hotline news category cannot be edited; delete it and make another".to_string(),
                    });
                    return Ok(evs);
                }
                let id = conn.send(
                    tran::NEW_NEWS_CAT,
                    vec![Field::text(field::NEWS_CAT_NAME, &spec.name), Field::new(field::NEWS_PATH, encode_path(&[]))],
                )?;
                self.asked.insert(id, Asked::NewsTreeChanged);
            }
            NetCmd::NewsGroupDelete { group_id } => {
                let Some(path) = self.path_of(group_id) else {
                    let text = if group_id == BOARD_GROUP {
                        "the message board is the server's; it cannot be deleted".to_string()
                    } else {
                        "no such newsgroup".to_string()
                    };
                    evs.push(NetEvent::Error { opcode: tran::DEL_NEWS_ITEM as u32, text });
                    return Ok(evs);
                };
                let id = conn.send(tran::DEL_NEWS_ITEM, vec![Field::new(field::NEWS_PATH, news_path(&path))])?;
                self.asked.insert(id, Asked::NewsTreeChanged);
            }
            NetCmd::NewsDelete { group, message } => {
                let Some(path) = self.path_of(group) else {
                    let text = if group == BOARD_GROUP {
                        "a message board post cannot be deleted (§10.1)".to_string()
                    } else {
                        "no such newsgroup".to_string()
                    };
                    evs.push(NetEvent::Error { opcode: tran::DEL_NEWS_ART as u32, text });
                    return Ok(evs);
                };
                let id = conn.send(
                    tran::DEL_NEWS_ART,
                    vec![
                        Field::new(field::NEWS_PATH, news_path(&path)),
                        Field::int(field::NEWS_ART_ID, message),
                        Field::u16(field::NEWS_ART_RECURSE_DEL, 0),
                    ],
                )?;
                self.asked.insert(id, Asked::NewsChanged(group));
            }
            // KDX bytes for a KDX feature. Not sent — a Hotline server would
            // read them as a malformed transaction — and not dropped silently
            // either: the window that asked gets a refusal it can show.
            NetCmd::Raw { msgtype, .. } => {
                evs.push(NetEvent::Error {
                    opcode: msgtype,
                    text: "not available on a Hotline server yet".to_string(),
                });
            }
            NetCmd::Close => {}
        }
        Ok(evs)
    }

    /// A 370 for `path`, counted into the walk.
    fn ask_cats(&mut self, conn: &mut Conn, path: Vec<String>) -> Result<(), Error> {
        let mut fields = Vec::new();
        if !path.is_empty() {
            fields.push(Field::new(field::NEWS_PATH, news_path(&path)));
        }
        let id = conn.send(tran::GET_NEWS_CAT_NAME_LIST, fields)?;
        self.asked.insert(id, Asked::NewsCats(path));
        self.news.walking += 1;
        Ok(())
    }

    /// The category behind a group number; `None` for the board and for a
    /// number this walk never gave out.
    fn path_of(&self, group: u32) -> Option<Vec<String>> {
        self.news.paths.get((group as usize).checked_sub(2)?).cloned()
    }

    /// A 101 for the flat board.
    fn ask_board(&mut self, conn: &mut Conn) -> Result<(), Error> {
        let id = conn.send(tran::GET_MSGS, Vec::new())?;
        self.asked.insert(id, Asked::Board);
        Ok(())
    }

    /// A 371 for one group — or the board's 101.
    fn ask_list(&mut self, conn: &mut Conn, group: u32) -> Result<(), Error> {
        if group == BOARD_GROUP {
            return self.ask_board(conn);
        }
        let Some(path) = self.path_of(group) else {
            return Ok(());
        };
        let id = conn.send(tran::GET_NEWS_ART_NAME_LIST, vec![Field::new(field::NEWS_PATH, news_path(&path))])?;
        self.asked.insert(id, Asked::NewsList(group));
        Ok(())
    }

    /// The walk is over: number the categories and hand the tree up.
    fn groups_found(&mut self) -> NetEvent {
        let found = std::mem::take(&mut self.news.found);
        let mut groups = Vec::with_capacity(found.len() + 1);
        groups.push(Newsgroup {
            group_id: BOARD_GROUP,
            timestamp: 0,
            messages: self.news.board_count,
            name: BOARD_NAME.to_string(),
            description: String::new(),
        });
        for (path, count) in found {
            let idx = match self.news.paths.iter().position(|p| *p == path) {
                Some(i) => i,
                None => {
                    self.news.paths.push(path.clone());
                    self.news.paths.len() - 1
                }
            };
            groups.push(Newsgroup {
                group_id: idx as u32 + 2,
                timestamp: 0,
                messages: count,
                name: path.join(" / "),
                description: String::new(),
            });
        }
        NetEvent::NewsGroups(groups)
    }

    /// A board's bodies are all in: the posts, oldest first, as the shell's
    /// records.
    fn board_done(&mut self, group: u32) -> Option<NetEvent> {
        let l = self.news.loading.remove(&group)?;
        let mut entries = l.entries;
        entries.sort_by_key(|e| e.id);
        let messages = entries
            .into_iter()
            .map(|e| NewsMessage {
                id: e.id,
                timestamp: news_time_to_unix(&e.date)
                    .map(|s| (s * 1000 + KDX_EPOCH_TO_UNIX_MS as i64).max(0) as u64)
                    .unwrap_or(0),
                group_id: group,
                from: e.poster(),
                login: String::new(),
                title: if e.parent != 0 && !e.title().starts_with("Re:") {
                    format!("Re: {}", e.title())
                } else {
                    e.title()
                },
                body: l.bodies.get(&e.id).cloned().unwrap_or_default(),
            })
            .collect();
        Some(NetEvent::NewsMessages { group_id: group, messages })
    }

    /// One transaction as the events it means, sending whatever it calls
    /// for next (the next 370 of a walk, the 400s of a board, the re-read
    /// after a post). Nothing returns nothing: a transaction with no arm is
    /// a [`NetEvent::Hotline`].
    pub(crate) fn handle(&mut self, conn: &mut Conn, t: Transaction) -> Result<Vec<NetEvent>, Error> {
        if t.is_reply {
            let asked = self.asked.remove(&t.id);
            if let Some(text) = t.error_text() {
                // A refused transfer is the row's to show, not the status
                // line's; a refused step of a walk or a board still ends it.
                return Ok(match asked {
                    Some(Asked::Transfer { id, .. }) => vec![NetEvent::TransferRefused { id, why: text }],
                    Some(Asked::FileOp { verb, .. }) => {
                        vec![NetEvent::FileOpNote(format!("the server would not {verb}: {text}"))]
                    }
                    Some(Asked::FileInfo(path)) => {
                        vec![NetEvent::FileInfo { path, item: Err(format!("the server refused: {text}")) }]
                    }
                    Some(Asked::UserInfo(user_id)) => vec![NetEvent::UserInfo {
                        user_id,
                        name: String::new(),
                        text: Err(format!("the server refused: {text}")),
                    }],
                    // A folder this account may not look into (a drop box,
                    // §9.3): the browser's to step back out of.
                    Some(Asked::List) => vec![NetEvent::ListingRefused { why: text }],
                    Some(Asked::NewsCats(_)) => {
                        self.news.walking = self.news.walking.saturating_sub(1);
                        let mut evs = vec![NetEvent::Error { opcode: tran::GET_NEWS_CAT_NAME_LIST as u32, text }];
                        if self.news.walking == 0 {
                            evs.push(self.groups_found());
                        }
                        evs
                    }
                    Some(Asked::NewsArt { group, .. }) => {
                        let mut evs = Vec::new();
                        if let Some(l) = self.news.loading.get_mut(&group) {
                            l.outstanding = l.outstanding.saturating_sub(1);
                            if l.outstanding == 0 {
                                evs.extend(self.board_done(group));
                            }
                        }
                        evs
                    }
                    // Bit 20 withheld: the board is a group with no posts.
                    Some(Asked::Board) => vec![
                        NetEvent::Error { opcode: tran::GET_MSGS as u32, text },
                        NetEvent::NewsMessages { group_id: BOARD_GROUP, messages: Vec::new() },
                    ],
                    _ => vec![NetEvent::Error { opcode: 0, text }],
                });
            }
            return Ok(match asked {
                // §10.1: the board's one text, cut into posts.
                Some(Asked::Board) => {
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs() as i64)
                        .unwrap_or(0);
                    let messages = board_messages(&text(&t, field::DATA), now);
                    self.news.board_count = messages.len().min(u16::MAX as usize) as u16;
                    vec![NetEvent::NewsMessages { group_id: BOARD_GROUP, messages }]
                }
                // §10.3: categories are found, bundles are walked into.
                Some(Asked::NewsCats(path)) => {
                    self.news.walking = self.news.walking.saturating_sub(1);
                    for f in t.each(field::NEWS_CAT_LIST_DATA15) {
                        let Ok(cat) = NewsCategory::decode(&f.data) else { continue };
                        let mut sub = path.clone();
                        sub.push(cat.name());
                        if cat.is_bundle() {
                            self.ask_cats(conn, sub)?;
                        } else {
                            self.news.found.push((sub, cat.count));
                        }
                    }
                    if self.news.walking == 0 {
                        vec![self.groups_found()]
                    } else {
                        Vec::new()
                    }
                }
                // §10.4: the list, then a 400 per article, newest first
                // and no more than NEWS_BOARD_MAX of them.
                Some(Asked::NewsList(group)) => {
                    let mut entries = t
                        .field(field::NEWS_ART_LIST_DATA)
                        .and_then(|f| decode_article_list(&f.data).ok())
                        .map(|l| l.articles)
                        .unwrap_or_default();
                    entries.sort_by_key(|e| std::cmp::Reverse(e.id));
                    entries.truncate(NEWS_BOARD_MAX);
                    if entries.is_empty() {
                        vec![NetEvent::NewsMessages { group_id: group, messages: Vec::new() }]
                    } else {
                        let path = self.path_of(group).unwrap_or_default();
                        let ids: Vec<u32> = entries.iter().map(|e| e.id).collect();
                        self.news.loading.insert(
                            group,
                            Loading { outstanding: entries.len(), entries, bodies: HashMap::new() },
                        );
                        for aid in ids {
                            let req = conn.send(
                                tran::GET_NEWS_ART_DATA,
                                vec![
                                    Field::new(field::NEWS_PATH, news_path(&path)),
                                    Field::int(field::NEWS_ART_ID, aid),
                                    Field::new(field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
                                ],
                            )?;
                            self.asked.insert(req, Asked::NewsArt { group, id: aid });
                        }
                        Vec::new()
                    }
                }
                // §10.5: one body of a board.
                Some(Asked::NewsArt { group, id }) => {
                    let body = mac_lines(&text(&t, field::NEWS_ART_DATA));
                    let mut evs = Vec::new();
                    if let Some(l) = self.news.loading.get_mut(&group) {
                        l.bodies.insert(id, body);
                        l.outstanding = l.outstanding.saturating_sub(1);
                        if l.outstanding == 0 {
                            evs.extend(self.board_done(group));
                        }
                    }
                    evs
                }
                // §5.3: the name and the server's text about a person.
                Some(Asked::UserInfo(user_id)) => vec![NetEvent::UserInfo {
                    user_id,
                    name: text(&t, field::USER_NAME),
                    text: Ok(mac_lines(&text(&t, field::DATA))),
                }],
                // §9.3: the item's record, as the info window shows one.
                Some(Asked::FileInfo(path)) => {
                    let type_code: [u8; 4] = t
                        .field(field::FILE_TYPE)
                        .and_then(|f| f.data.as_slice().try_into().ok())
                        .unwrap_or([0; 4]);
                    let folder = type_code == hotline_proto::files::FLDR;
                    let friendly = text(&t, field::FILE_TYPE_STRING);
                    let creator = text(&t, field::FILE_CREATOR_STRING);
                    let code = String::from_utf8_lossy(&type_code).trim_end().to_string();
                    let stamp = |id: u16| {
                        t.field(id)
                            .and_then(|f| hotline_proto::files::time_to_unix(&f.data))
                            .map(|s| (s * 1000 + KDX_EPOCH_TO_UNIX_MS as i64).max(0) as u64)
                            .unwrap_or(0)
                    };
                    let item = FileItem {
                        size: if folder { FOLDER_SIZE } else { int(&t, field::FILE_SIZE).unwrap_or(0) as u64 },
                        created: stamp(field::FILE_CREATE_DATE),
                        modified: stamp(field::FILE_MODIFY_DATE),
                        kind_word: if folder { KIND_FOLDER } else { KIND_FILE },
                        folder_word: if folder { FOLDER_WORD } else { 0 },
                        id: 0,
                        subtype: if folder { SUBTYPE_PLAIN_FOLDER } else { SUBTYPE_FILE },
                        name: text(&t, field::FILE_NAME),
                        // The friendly name and the four letters, the creator
                        // beside them, and the comment when there is one —
                        // everything a 206 says that the record has no slot for.
                        type_tag: {
                            let mut tag = if friendly.is_empty() || friendly == code { code.clone() } else { format!("{friendly} ({code})") };
                            if !creator.is_empty() {
                                tag.push_str(&format!(", by {creator}"));
                            }
                            let comment = text(&t, field::FILE_COMMENT);
                            if !comment.is_empty() {
                                tag.push_str(&format!(" — {comment}"));
                            }
                            tag
                        },
                        extra: String::new(),
                    };
                    vec![NetEvent::FileInfo { path, item: Ok(item) }]
                }
                // A write went through: no push says so (§9.3), so the folder
                // is listed again, which is how the browser learns.
                Some(Asked::FileOp { refresh, .. }) => {
                    let mut fields = Vec::new();
                    push_path(&mut fields, field::FILE_PATH, &refresh);
                    let req = conn.send(tran::GET_FILE_NAME_LIST, fields)?;
                    self.asked.insert(req, Asked::List);
                    Vec::new()
                }
                // A category was made or removed: the tree is walked again,
                // which is how the News window learns (§10.5's rule for
                // articles holds for categories too).
                Some(Asked::NewsTreeChanged) => {
                    if self.news.walking == 0 {
                        self.news.found.clear();
                        self.ask_cats(conn, Vec::new())?;
                    }
                    Vec::new()
                }
                // A post or a delete went through: nothing is pushed for it
                // (§10.5), so the board and the counts are read again.
                Some(Asked::NewsChanged(group)) => {
                    self.ask_list(conn, group)?;
                    if self.news.walking == 0 {
                        self.news.found.clear();
                        self.ask_cats(conn, Vec::new())?;
                    }
                    Vec::new()
                }
                // §9.2: one 200 per entry, as the records the browser draws.
                Some(Asked::List) => vec![NetEvent::Listing(
                    t.each(field::FILE_NAME_WITH_INFO)
                        .filter_map(|f| FileEntry::decode(&f.data).ok())
                        .map(|e| item_of(&e))
                        .collect(),
                )],
                // §9.4, §9.6, §9.7: the ticket for the second connection.
                Some(Asked::Transfer { id, dir, folder, resume }) => match Ticket::from_reply(&t) {
                    // An upload's offset is the server's (its 203); a
                    // download's is the one this client asked for.
                    Ok(tk) => vec![NetEvent::TransferTicket {
                        id,
                        dir,
                        reference: tk.reference,
                        transfer_size: tk.transfer_size,
                        file_size: tk.file_size,
                        waiting: tk.waiting,
                        resume_from: tk.resume_from.or(resume),
                        folder,
                        items: int(&t, field::FOLDER_ITEM_COUNT).unwrap_or(0) as u16,
                    }],
                    Err(e) => vec![NetEvent::TransferRefused { id, why: format!("{e}") }],
                },
                // The rest of the reply arms return through `Ok` below.
                // §8: the subject, and one 300 per member.
                Some(Asked::Join(chat_id)) => {
                    let subject = text(&t, field::CHAT_SUBJECT);
                    let members: Vec<u32> = t
                        .each(field::USER_NAME_WITH_INFO)
                        .filter_map(|f| UserEntry::decode(&f.data).ok())
                        .map(|u| u.id as u32)
                        .collect();
                    self.remember(chat_id, &subject, members.len());
                    let mut evs = vec![NetEvent::ChatInfo {
                        chat_id,
                        name: PRIVATE_CHAT_NAME.to_string(),
                        members,
                    }];
                    if !subject.is_empty() {
                        evs.push(topic_event(chat_id, &subject));
                    }
                    evs.push(NetEvent::ChatList(self.known.clone()));
                    evs
                }
                // §8: the room it made, with us in it, and our own id.
                Some(Asked::NewChat(_)) => match int(&t, field::CHAT_ID) {
                    Some(chat_id) => {
                        let me = int(&t, field::USER_ID);
                        if me.is_some() {
                            self.my_id = me;
                        }
                        self.remember(chat_id, "", 1);
                        vec![
                            NetEvent::ChatInfo {
                                chat_id,
                                name: PRIVATE_CHAT_NAME.to_string(),
                                members: me.into_iter().collect(),
                            },
                            NetEvent::ChatList(self.known.clone()),
                        ]
                    }
                    None => vec![NetEvent::Hotline(t)],
                },
                _ => vec![NetEvent::Hotline(t)],
            });
        }
        let evs = match t.ty {
            // §10.1: somebody's post on the flat board, already formatted.
            // The board is read again rather than spliced, so what the
            // window shows is what a fresh 101 would say.
            tran::NEW_MSG => {
                self.ask_board(conn)?;
                Vec::new()
            }
            // §8: somebody asking us in. A notice, nothing opened, and the
            // room offered in the list.
            tran::INVITE_TO_CHAT => match (int(&t, field::CHAT_ID), int(&t, field::USER_ID)) {
                (Some(chat_id), Some(inviter)) => {
                    let who = text(&t, field::USER_NAME);
                    let label = if who.is_empty() { String::new() } else { format!("invited by {who}") };
                    self.remember(chat_id, &label, 0);
                    vec![
                        NetEvent::ChatInvitation { chat_id, inviter, name: String::new() },
                        NetEvent::ChatList(self.known.clone()),
                    ]
                }
                _ => vec![NetEvent::Hotline(t)],
            },
            tran::NOTIFY_CHAT_CHANGE_USER => match (int(&t, field::CHAT_ID), int(&t, field::USER_ID)) {
                (Some(chat_id), Some(user)) => {
                    if let Some(r) = self.known.iter_mut().find(|r| r.chat_id == chat_id) {
                        r.members = r.members.saturating_add(1);
                    }
                    vec![NetEvent::ChatJoined { chat_id, user }]
                }
                _ => vec![NetEvent::Hotline(t)],
            },
            tran::NOTIFY_CHAT_DELETE_USER => match (int(&t, field::CHAT_ID), int(&t, field::USER_ID)) {
                (Some(chat_id), Some(user)) => {
                    if let Some(r) = self.known.iter_mut().find(|r| r.chat_id == chat_id) {
                        r.members = r.members.saturating_sub(1);
                    }
                    vec![NetEvent::ChatParted { chat_id, user }]
                }
                _ => vec![NetEvent::Hotline(t)],
            },
            tran::NOTIFY_CHAT_SUBJECT => match int(&t, field::CHAT_ID) {
                Some(chat_id) => {
                    let subject = text(&t, field::CHAT_SUBJECT);
                    if let Some(r) = self.known.iter_mut().find(|r| r.chat_id == chat_id) {
                        r.description = subject.clone();
                    }
                    vec![topic_event(chat_id, &subject)]
                }
                None => vec![NetEvent::Hotline(t)],
            },
            _ => vec![decode(t)],
        };
        Ok(evs)
    }

    /// Add or update a room in the list this worker keeps.
    fn remember(&mut self, chat_id: u32, description: &str, members: usize) {
        match self.known.iter_mut().find(|r| r.chat_id == chat_id) {
            Some(r) => {
                r.members = members as u16;
                if !description.is_empty() {
                    r.description = description.to_string();
                }
            }
            None => self.known.push(ChatListEntry {
                chat_id,
                token: 0,
                flags: CHAT_FLAG_PRIVATE,
                members: members as u16,
                name: PRIVATE_CHAT_NAME.to_string(),
                description: description.to_string(),
            }),
        }
    }
}

/// Add a §9.1 file path field for `path`, unless it is the root, which is
/// no field at all. A component over 255 bytes cannot be carried and the
/// field is left off — the server then acts at the root, which is wrong;
/// but a name that long never leaves the browser, which clips at
/// `CLIP_CELL`.
fn push_path(fields: &mut Vec<Field>, id: u16, path: &[String]) {
    if path.is_empty() {
        return;
    }
    let parts: Vec<&[u8]> = path.iter().map(String::as_bytes).collect();
    if let Ok(p) = encode_file_path(&parts) {
        fields.push(Field::new(id, p));
    }
}

/// A category's path as a 325 (§10.2): two-byte lengths, unlike a file's.
fn news_path(path: &[String]) -> Vec<u8> {
    let parts: Vec<&[u8]> = path.iter().map(String::as_bytes).collect();
    encode_path(&parts)
}

/// A 119, or a 115 reply's subject, as the topic of the room.
fn topic_event(chat_id: u32, subject: &str) -> NetEvent {
    NetEvent::ChatTopic {
        chat_id,
        user: 0,
        topic: subject.to_string(),
        nickname: TOPIC_SETTER.to_string(),
    }
}

/// One transaction as one event, for what needs no memory of what was
/// asked: pushes about users, chat lines, messages.
pub(crate) fn decode(t: Transaction) -> NetEvent {
    if t.is_reply {
        return match t.error_text() {
            Some(text) => NetEvent::Error { opcode: 0, text },
            None => NetEvent::Hotline(t),
        };
    }
    match t.ty {
        tran::NOTIFY_CHANGE_USER => match user_of(&t) {
            Some(u) => NetEvent::UserChanged(u),
            None => NetEvent::Hotline(t),
        },
        tran::NOTIFY_DELETE_USER => match int(&t, field::USER_ID) {
            Some(id) => NetEvent::UserGone(id),
            None => NetEvent::Hotline(t),
        },
        tran::CHAT_MSG => NetEvent::ChatLine {
            chat_id: int(&t, field::CHAT_ID).unwrap_or(PUBLIC_CHAT),
            text: chat_text(&text(&t, field::DATA)),
        },
        tran::SERVER_MSG => {
            let body = text(&t, field::DATA);
            match (int(&t, field::USER_ID), int(&t, field::OPTIONS)) {
                // §7: a private message, or an auto-reply, which reads as one.
                (Some(from), Some(1)) => NetEvent::Pm { from, text: body },
                // §7: "<name> does not accept private messages."
                (Some(_), Some(2)) => NetEvent::Error { opcode: t.ty as u32, text: body },
                (Some(from), _) => NetEvent::Pm { from, text: body },
                // §6.2: a broadcast, or the notice before a ban.
                (None, _) => NetEvent::ChatLine {
                    chat_id: PUBLIC_CHAT,
                    text: format!("*** {}", mac_lines(&body)),
                },
            }
        }
        tran::DISCONNECT_MSG => NetEvent::ChatLine {
            chat_id: PUBLIC_CHAT,
            text: format!("*** disconnected by the server: {}", mac_lines(&text(&t, field::DATA))),
        },
        // A 109 after login — a server that re-sends the agreement.
        tran::SHOW_AGREEMENT => match t.field(field::DATA) {
            Some(f) => NetEvent::Greeting(mac_lines(&f.as_text())),
            None => NetEvent::Hotline(t),
        },
        _ => NetEvent::Hotline(t),
    }
}

/// A 301's four fields as a user record (§5.2), by id and never by position.
fn user_of(t: &Transaction) -> Option<UserRecord> {
    let id = int(t, field::USER_ID)?;
    let entry = UserEntry {
        id: id as u16,
        icon: int(t, field::USER_ICON_ID).unwrap_or(0) as u16,
        flags: int(t, field::USER_FLAGS).unwrap_or(0) as u16,
        name: t.field(field::USER_NAME).map(|f| f.data.clone()).unwrap_or_default(),
    };
    Some(record(&entry))
}

/// A 200 entry (§9.2) as the record the file browser draws. A folder's
/// size on the wire is its entry count; the browser expects KDX's
/// `FOLDER_SIZE` on a folder, and no dates — a listing carries none here,
/// and 0 is the "no timestamp" the browser already knows.
pub(crate) fn item_of(e: &FileEntry) -> FileItem {
    let folder = e.is_folder();
    FileItem {
        size: if folder { FOLDER_SIZE } else { e.size as u64 },
        created: 0,
        modified: 0,
        kind_word: if folder { KIND_FOLDER } else { KIND_FILE },
        folder_word: if folder { FOLDER_WORD } else { 0 },
        id: 0,
        subtype: if folder { SUBTYPE_PLAIN_FOLDER } else { SUBTYPE_FILE },
        name: e.name(),
        type_tag: if folder { String::new() } else { e.type_text() },
        extra: String::new(),
    }
}

/// A 300 entry as the record the user list draws.
pub(crate) fn record(u: &UserEntry) -> UserRecord {
    UserRecord {
        user_id: u.id as u32,
        dcc_port: 0,
        foreground: if u.is_away() {
            AWAY_FOREGROUND
        } else if u.is_admin() {
            ADMIN_FOREGROUND
        } else {
            DEFAULT_FOREGROUND
        },
        background: DEFAULT_BACKGROUND,
        name: u.name(),
        status: if u.is_away() { "away".to_string() } else { String::new() },
        extra: String::new(),
        icon: None,
    }
}

fn int(t: &Transaction, id: u16) -> Option<u32> {
    t.field(id).and_then(Field::as_int)
}

fn text(t: &Transaction, id: u16) -> String {
    t.field(id).map(Field::as_text).unwrap_or_default()
}

/// `\r` line endings (§2.2) as the `\n` everything above the seam breaks on.
fn mac_lines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

/// The flat board's text as the shell's posts (§10.1): oldest first and
/// numbered from 1 in that order, since the text has the newest at the
/// front; the title is the first line, the date the server's year-less
/// one against `now`, and a chunk that is not in the server's shape is
/// a post by nobody.
pub(crate) fn board_messages(board: &str, now_unix: i64) -> Vec<NewsMessage> {
    let mut posts = split_board(board);
    posts.reverse();
    posts
        .into_iter()
        .enumerate()
        .map(|(i, p)| NewsMessage {
            id: i as u32 + 1,
            timestamp: board_date_to_unix(&p.date, now_unix)
                .map(|s| (s * 1000 + KDX_EPOCH_TO_UNIX_MS as i64).max(0) as u64)
                .unwrap_or(0),
            group_id: BOARD_GROUP,
            from: p.from,
            login: String::new(),
            title: p.text.lines().next().unwrap_or_default().to_string(),
            body: p.text,
        })
        .collect()
}

/// A 106's text as a transcript line: the leading `\r` and the padding the
/// server right-aligns a short name with (§6.1) are for a fixed-pitch
/// transcript this client does not have, so they go; the name stays.
fn chat_text(s: &str) -> String {
    mac_lines(s).trim_start().to_string()
}

fn trace_file(path: &std::path::Path) -> std::io::Result<std::fs::File> {
    if let Some(dir) = path.parent() {
        if !dir.as_os_str().is_empty() {
            std::fs::create_dir_all(dir)?;
        }
    }
    let mut f = OpenOptions::new().create(true).append(true).open(path)?;
    writeln!(f, "# Hotline session trace: direction, transaction, hex")?;
    Ok(f)
}

#[cfg(test)]
mod tests {
    //! A fake Hotline server on a loopback listener, the way `hotline-net`'s
    //! tests have one, driving the real worker through the real `Out`.

    use super::*;

    /// §10.1 as the News window sees it: newest-first text becomes
    /// oldest-first posts, numbered from 1, titled by their first line.
    #[test]
    fn the_board_becomes_posts_oldest_first() {
        let board = "From kdx-news (Aug29 07:37):\r\rboard post from kdx\r\r\
                     __________________________________________________________\r\
                     From Adam Hinkley (Nov04 12:05):\r\rWelcome to...\r\rThis is the NEWS area.\r\
                     __________________________________________________________\r";
        // 2026-08-29 12:00:00 UTC, so Nov04 is last year's.
        let now = 1_787_961_600;
        let posts = board_messages(board, now);
        assert_eq!(posts.len(), 2);
        assert_eq!((posts[0].id, posts[0].from.as_str(), posts[0].title.as_str()), (1, "Adam Hinkley", "Welcome to..."));
        assert_eq!(posts[0].body, "Welcome to...\n\nThis is the NEWS area.");
        assert_eq!((posts[1].id, posts[1].from.as_str(), posts[1].title.as_str()), (2, "kdx-news", "board post from kdx"));
        assert!(posts[0].timestamp < posts[1].timestamp, "last November before this August");
        assert!(posts.iter().all(|p| p.group_id == BOARD_GROUP));
        assert!(board_messages("", now).is_empty());
    }
    use crate::session::{Inbound, Protocol};
    use hotline_proto::{flags, obfuscate, CLIENT_HANDSHAKE, HEADER_LEN};
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;

    struct Counter(Arc<Mutex<usize>>);
    impl Wake for Counter {
        fn wake(&self) {
            *self.0.lock().unwrap() += 1;
        }
    }

    fn srv_read(s: &mut TcpStream) -> Transaction {
        let mut header = [0u8; HEADER_LEN];
        s.read_exact(&mut header).expect("a header");
        let want = Transaction::wire_len(&header);
        let mut bytes = vec![0u8; want];
        bytes[..HEADER_LEN].copy_from_slice(&header);
        s.read_exact(&mut bytes[HEADER_LEN..]).expect("a body");
        Transaction::decode(&bytes).expect("a transaction")
    }

    fn srv_write(s: &mut TcpStream, t: &Transaction) {
        s.write_all(&t.encode()).expect("written");
    }

    fn entry(id: u16, name: &str, flags: u16) -> UserEntry {
        UserEntry { id, icon: 145, flags, name: name.as_bytes().to_vec() }
    }

    /// The handshake and the login sequence, as `admin`, with `users` in
    /// the 300. Returns the socket for the test's own script.
    fn accept_and_login(listener: TcpListener, users: &[UserEntry]) -> (TcpStream, Transaction, Transaction) {
        let (mut s, _) = listener.accept().unwrap();
        let mut hs = [0u8; 12];
        s.read_exact(&mut hs).unwrap();
        assert_eq!(hs, CLIENT_HANDSHAKE);
        s.write_all(b"TRTP\0\0\0\0").unwrap();
        let login = srv_read(&mut s);
        srv_write(
            &mut s,
            &Transaction::reply(
                login.id,
                vec![
                    Field::u16(field::VERSION, 190),
                    Field::u16(field::COMMUNITY_BANNER_ID, 0),
                    Field::text(field::SERVER_NAME, "Fake Hotline"),
                ],
            ),
        );
        srv_write(&mut s, &Transaction::request(tran::USER_ACCESS, 0xA1, vec![Field::new(field::USER_ACCESS, [0u8; 8])]));
        srv_write(
            &mut s,
            &Transaction::request(tran::SHOW_AGREEMENT, 0xA2, vec![Field::text(field::DATA, "Be kind.\rBe brief.\r")]),
        );
        let agreed = srv_read(&mut s);
        srv_write(&mut s, &Transaction::reply(agreed.id, vec![]));
        let t = srv_read(&mut s);
        let fields = users
            .iter()
            .map(|u| Field::new(field::USER_NAME_WITH_INFO, u.encode()))
            .collect();
        srv_write(&mut s, &Transaction::reply(t.id, fields));
        (s, login, agreed)
    }

    /// What the fake server saw from the client, for the test to check.
    #[derive(Default)]
    struct Seen {
        login: Option<Transaction>,
        agreed: Option<Transaction>,
        chat: Option<Transaction>,
        pm: Option<Transaction>,
        closed: bool,
    }

    fn fake_server() -> (u16, thread::JoinHandle<Seen>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let h = thread::spawn(move || {
            let (mut s, login, agreed) =
                accept_and_login(listener, &[entry(1, "sysop", flags::ADMIN), entry(2, "wren", flags::AWAY)]);
            let mut seen = Seen { login: Some(login), agreed: Some(agreed), ..Seen::default() };

            // Pushes: an arrival, a chat line, a PM, a broadcast, a departure,
            // and a transaction nothing decodes.
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::NOTIFY_CHANGE_USER,
                    0xB1,
                    vec![
                        Field::text(field::USER_NAME, "rook"),
                        Field::u16(field::USER_ID, 9),
                        Field::u16(field::USER_ICON_ID, 1),
                        Field::u16(field::USER_FLAGS, 0),
                    ],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(tran::CHAT_MSG, 0xB2, vec![Field::text(field::DATA, "\r         rook:  hello")]),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::SERVER_MSG,
                    0xB3,
                    vec![
                        Field::text(field::DATA, "psst"),
                        Field::text(field::USER_NAME, "rook"),
                        Field::u16(field::USER_ID, 9),
                        Field::u16(field::OPTIONS, 1),
                    ],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::SERVER_MSG,
                    0xB4,
                    vec![Field::text(field::DATA, "server going down"), Field::new(field::CHAT_OPTIONS, [0])],
                ),
            );
            srv_write(&mut s, &Transaction::request(tran::NOTIFY_DELETE_USER, 0xB5, vec![Field::u16(field::USER_ID, 9)]));
            srv_write(&mut s, &Transaction::request(tran::SERVER_BANNER, 0xB6, vec![Field::text(field::BANNER_TYPE, "JPEG")]));

            // Then what the client sends: a chat line, a PM, and a close.
            seen.chat = Some(srv_read(&mut s));
            seen.pm = Some(srv_read(&mut s));
            let mut one = [0u8; 1];
            seen.closed = matches!(s.read(&mut one), Ok(0) | Err(_));
            seen
        });
        (port, h)
    }

    fn dial(port: u16) -> Dial {
        Dial {
            protocol: Protocol::Hotline,
            host: "127.0.0.1".into(),
            port,
            login: "admin".into(),
            password: "pw".into(),
            nick: "kdx".into(),
            foreground: [0; 3],
            background: [0; 3],
            icon: None,
        }
    }

    /// Wait for the next event, or say what was expected.
    fn next(rx: &mpsc::Receiver<Inbound>) -> NetEvent {
        rx.recv_timeout(Duration::from_secs(10)).expect("an event in time").ev
    }

    #[test]
    fn the_login_becomes_the_kdx_events_and_the_pushes_follow() {
        let (port, server) = fake_server();
        let (tx, rx) = mpsc::channel();
        let (ctx, crx) = mpsc::channel();
        let wakes = Arc::new(Mutex::new(0));
        let out = Out::new(7, tx, Counter(wakes.clone()));
        let w = thread::spawn(move || worker(dial(port), &crx, out, None));

        // The login sequence, in the shell's vocabulary.
        assert!(matches!(next(&rx), NetEvent::Opened { ref host, port: p } if host == "127.0.0.1" && p == port));
        match next(&rx) {
            NetEvent::ServerInfo { name, description } => {
                assert_eq!(name, "Fake Hotline");
                assert!(description.contains("190"), "{description}");
            }
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::Greeting(text) => assert_eq!(text, "Be kind.\nBe brief.\n"),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::Users(list) => {
                assert_eq!(list.len(), 2);
                assert_eq!(list[0].name, "sysop");
                assert_eq!(list[0].foreground, ADMIN_FOREGROUND, "an admin is red");
                assert_eq!(list[1].name, "wren");
                assert_eq!(list[1].foreground, AWAY_FOREGROUND, "an away user is grey");
                assert_eq!(list[1].status, "away");
                // Grey wins over red: an away admin is away.
                let both = record(&entry(3, "x", flags::ADMIN | flags::AWAY));
                assert_eq!(both.foreground, AWAY_FOREGROUND);
                assert_eq!(record(&entry(4, "y", 0)).foreground, DEFAULT_FOREGROUND);
            }
            other => panic!("{other:?}"),
        }

        // The pushes.
        match next(&rx) {
            NetEvent::UserChanged(u) => assert!(u.user_id == 9 && u.name == "rook"),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatLine { chat_id, text } => {
                assert_eq!(chat_id, PUBLIC_CHAT);
                assert_eq!(text, "rook:  hello", "the \\r and the padding go, the name stays");
            }
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::Pm { from, text } => assert!(from == 9 && text == "psst"),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatLine { chat_id, text } => {
                assert_eq!(chat_id, PUBLIC_CHAT);
                assert_eq!(text, "*** server going down");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(next(&rx), NetEvent::UserGone(9)));
        // The banner is kept, not dropped, and not a KDX `Frame`.
        match next(&rx) {
            NetEvent::Hotline(t) => assert_eq!(t.ty, tran::SERVER_BANNER),
            other => panic!("{other:?}"),
        }

        // Commands the other way.
        ctx.send(NetCmd::Chat { chat_id: PUBLIC_CHAT, text: "hi all".into() }).unwrap();
        ctx.send(NetCmd::Pm { to: 9, text: "back at you".into() }).unwrap();
        ctx.send(NetCmd::Raw { msgtype: 600, payload: vec![] }).unwrap();
        match next(&rx) {
            NetEvent::Error { opcode, text } => assert!(opcode == 600 && text.contains("Hotline"), "{text}"),
            other => panic!("{other:?}"),
        }
        ctx.send(NetCmd::Close).unwrap();
        match next(&rx) {
            NetEvent::Closed { why } => assert!(why.is_empty(), "a deliberate close has no reason"),
            other => panic!("{other:?}"),
        }
        w.join().unwrap();

        let seen = server.join().unwrap();
        let login = seen.login.unwrap();
        assert_eq!(obfuscate(&login.field(field::USER_LOGIN).unwrap().data), b"admin");
        assert_eq!(obfuscate(&login.field(field::USER_PASSWORD).unwrap().data), b"pw");
        let agreed = seen.agreed.unwrap();
        assert_eq!(agreed.field(field::USER_NAME).unwrap().as_text(), "kdx");
        let chat = seen.chat.unwrap();
        assert_eq!(chat.ty, tran::CHAT_SEND);
        assert_eq!(chat.field(field::DATA).unwrap().as_text(), "hi all");
        assert!(chat.field(field::CHAT_ID).is_none(), "the public chat has no id on the wire");
        let pm = seen.pm.unwrap();
        assert_eq!(pm.ty, tran::SEND_INSTANT_MSG);
        assert_eq!(pm.field(field::USER_ID).unwrap().as_int(), Some(9));
        assert_eq!(pm.field(field::DATA).unwrap().as_text(), "back at you");
        assert!(seen.closed);
        // A burst of pushes woke the UI a handful of times, not once per event.
        let n = *wakes.lock().unwrap();
        assert!((1..8).contains(&n), "{n} wakes");
    }

    /// §8 end to end through the worker: we make a room and invite, we are
    /// invited and join, the members come and go, the subject changes, a
    /// line is said in the room, we leave — every one of them the shell's
    /// own room event.
    #[test]
    fn private_chats_are_rooms() {
        const MINE: [u8; 4] = [0xde, 0xad, 0xbe, 0xef];
        const THEIRS: [u8; 4] = [0x01, 0x02, 0x03, 0x04];
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _, _) = accept_and_login(listener, &[entry(2, "kdx", 0), entry(9, "rook", 0)]);
            let mut seen: Vec<Transaction> = Vec::new();

            // 1. The client makes a room for rook: a 112, answered with the
            //    room and our own id (§8).
            let t = srv_read(&mut s);
            assert_eq!(t.ty, tran::INVITE_NEW_CHAT);
            assert_eq!(t.field(field::USER_ID).unwrap().as_int(), Some(9));
            seen.push(t.clone());
            srv_write(
                &mut s,
                &Transaction::reply(
                    t.id,
                    vec![
                        Field::new(field::CHAT_ID, MINE),
                        Field::text(field::USER_NAME, "kdx"),
                        Field::u16(field::USER_ID, 2),
                        Field::u16(field::USER_ICON_ID, 128),
                        Field::u16(field::USER_FLAGS, 0),
                    ],
                ),
            );
            // 2. rook is invited into THEIR room, and asks us in: a 113 push.
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::INVITE_TO_CHAT,
                    0xC1,
                    vec![
                        Field::new(field::CHAT_ID, THEIRS),
                        Field::text(field::USER_NAME, "rook"),
                        Field::u16(field::USER_ID, 9),
                    ],
                ),
            );
            // 3. The client joins it: a 115, answered with the subject and
            //    the members.
            let t = srv_read(&mut s);
            assert_eq!(t.ty, tran::JOIN_CHAT);
            assert_eq!(t.field(field::CHAT_ID).unwrap().data, THEIRS);
            seen.push(t.clone());
            srv_write(
                &mut s,
                &Transaction::reply(
                    t.id,
                    vec![
                        Field::text(field::CHAT_SUBJECT, "plans"),
                        Field::new(field::USER_NAME_WITH_INFO, entry(9, "rook", 0).encode()),
                        Field::new(field::USER_NAME_WITH_INFO, entry(2, "kdx", 0).encode()),
                    ],
                ),
            );
            // 4. Pushes in that room: a line, a join, a subject, a leave.
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::CHAT_MSG,
                    0xC2,
                    vec![Field::new(field::CHAT_ID, THEIRS), Field::text(field::DATA, "\r         rook:  in here")],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::NOTIFY_CHAT_CHANGE_USER,
                    0xC3,
                    vec![
                        Field::new(field::CHAT_ID, THEIRS),
                        Field::text(field::USER_NAME, "sysop"),
                        Field::u16(field::USER_ID, 1),
                        Field::u16(field::USER_ICON_ID, 1),
                        Field::u16(field::USER_FLAGS, 2),
                    ],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::NOTIFY_CHAT_SUBJECT,
                    0xC4,
                    vec![Field::new(field::CHAT_ID, THEIRS), Field::text(field::CHAT_SUBJECT, "new plans")],
                ),
            );
            srv_write(
                &mut s,
                &Transaction::request(
                    tran::NOTIFY_CHAT_DELETE_USER,
                    0xC5,
                    vec![Field::new(field::CHAT_ID, THEIRS), Field::u16(field::USER_ID, 1)],
                ),
            );
            // 5. The client sets the subject, says a line in the room, and
            //    leaves it.
            for _ in 0..3 {
                seen.push(srv_read(&mut s));
            }
            let mut one = [0u8; 1];
            let _ = s.read(&mut one);
            seen
        });

        let (tx, rx) = mpsc::channel();
        let (ctx, crx) = mpsc::channel();
        let out = Out::new(1, tx, Counter(Arc::new(Mutex::new(0))));
        let w = thread::spawn(move || worker(dial(port), &crx, out, None));
        for _ in 0..4 {
            let _ = next(&rx); // Opened, ServerInfo, Greeting, Users
        }
        let mine = u32::from_be_bytes(MINE);
        let theirs = u32::from_be_bytes(THEIRS);

        // 1. Making a room: the reply is the room, with us in it.
        ctx.send(NetCmd::NewPrivateChat { invite: 9 }).unwrap();
        match next(&rx) {
            NetEvent::ChatInfo { chat_id, name, members } => {
                assert_eq!(chat_id, mine);
                assert_eq!(name, PRIVATE_CHAT_NAME);
                assert_eq!(members, vec![2], "our own id, from the reply's 103");
            }
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatList(list) => {
                assert_eq!(list.len(), 1);
                assert!(list[0].chat_id == mine && list[0].is_private() && list[0].members == 1);
            }
            other => panic!("{other:?}"),
        }
        // 2. The invitation: a notice and the list, nothing joined.
        match next(&rx) {
            NetEvent::ChatInvitation { chat_id, inviter, .. } => assert!(chat_id == theirs && inviter == 9),
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatList(list) => {
                assert_eq!(list.len(), 2);
                let r = list.iter().find(|r| r.chat_id == theirs).expect("offered");
                assert_eq!(r.description, "invited by rook");
            }
            other => panic!("{other:?}"),
        }
        // 3. Joining: the room's info, its subject as the topic, the list.
        ctx.send(NetCmd::Join { chat_id: theirs }).unwrap();
        match next(&rx) {
            NetEvent::ChatInfo { chat_id, members, .. } => {
                assert_eq!(chat_id, theirs);
                assert_eq!(members, vec![9, 2]);
            }
            other => panic!("{other:?}"),
        }
        match next(&rx) {
            NetEvent::ChatTopic { chat_id, topic, .. } => assert!(chat_id == theirs && topic == "plans"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(next(&rx), NetEvent::ChatList(_)));
        // 4. The room's pushes.
        match next(&rx) {
            NetEvent::ChatLine { chat_id, text } => assert!(chat_id == theirs && text == "rook:  in here"),
            other => panic!("{other:?}"),
        }
        assert!(matches!(next(&rx), NetEvent::ChatJoined { chat_id, user: 1 } if chat_id == theirs));
        match next(&rx) {
            NetEvent::ChatTopic { chat_id, topic, nickname, .. } => {
                assert!(chat_id == theirs && topic == "new plans");
                assert_eq!(nickname, TOPIC_SETTER);
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(next(&rx), NetEvent::ChatParted { chat_id, user: 1 } if chat_id == theirs));
        // 5. Our own subject, line and leave, as the wire has them.
        ctx.send(NetCmd::Topic { chat_id: theirs, topic: "settled".into() }).unwrap();
        ctx.send(NetCmd::Chat { chat_id: theirs, text: "agreed".into() }).unwrap();
        ctx.send(NetCmd::Leave { chat_id: theirs }).unwrap();
        match next(&rx) {
            NetEvent::ChatList(list) => assert!(list.iter().all(|r| r.chat_id != theirs), "left rooms are not offered"),
            other => panic!("{other:?}"),
        }
        // A topic on the public chat is refused rather than sent.
        ctx.send(NetCmd::Topic { chat_id: PUBLIC_CHAT, topic: "x".into() }).unwrap();
        assert!(matches!(next(&rx), NetEvent::Error { .. }));
        ctx.send(NetCmd::Close).unwrap();
        let _ = next(&rx);
        w.join().unwrap();

        let seen = server.join().unwrap();
        assert_eq!(seen.len(), 5);
        let subject = &seen[2];
        assert_eq!(subject.ty, tran::SET_CHAT_SUBJECT);
        assert_eq!(subject.field(field::CHAT_ID).unwrap().data, THEIRS);
        assert_eq!(subject.field(field::CHAT_SUBJECT).unwrap().as_text(), "settled");
        let line = &seen[3];
        assert_eq!(line.ty, tran::CHAT_SEND);
        assert_eq!(line.field(field::CHAT_ID).unwrap().data, THEIRS, "a room line carries the id");
        let leave = &seen[4];
        assert_eq!(leave.ty, tran::LEAVE_CHAT);
        assert_eq!(leave.field(field::CHAT_ID).unwrap().data, THEIRS);
    }

    #[test]
    fn a_refused_login_is_failed_and_terminal() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut hs = [0u8; 12];
            s.read_exact(&mut hs).unwrap();
            s.write_all(b"TRTP\0\0\0\0").unwrap();
            let t = srv_read(&mut s);
            let mut bad = Transaction::reply(t.id, vec![Field::text(field::ERROR, "Incorrect login.")]);
            bad.error = 1;
            srv_write(&mut s, &bad);
        });
        let (tx, rx) = mpsc::channel();
        let (_ctx, crx) = mpsc::channel();
        let out = Out::new(1, tx, Counter(Arc::new(Mutex::new(0))));
        worker(dial(port), &crx, out, None);
        match next(&rx) {
            NetEvent::Failed { why } => assert!(why.contains("Incorrect login."), "{why}"),
            other => panic!("{other:?}"),
        }
        assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "nothing follows a Failed");
        server.join().unwrap();
    }

    #[test]
    fn decode_keeps_the_public_chat_on_the_public_tab_and_private_ids_whole() {
        let pub_line = Transaction::request(tran::CHAT_MSG, 1, vec![Field::text(field::DATA, "\r  a:  b")]);
        assert!(matches!(decode(pub_line), NetEvent::ChatLine { chat_id, .. } if chat_id == PUBLIC_CHAT));
        let priv_line = Transaction::request(
            tran::CHAT_MSG,
            1,
            vec![Field::new(field::CHAT_ID, [0xde, 0xad, 0xbe, 0xef]), Field::text(field::DATA, "x")],
        );
        assert!(matches!(decode(priv_line), NetEvent::ChatLine { chat_id: 0xdead_beef, .. }));
        // A 301 with its fields in the 121's order decodes the same as the
        // server's order (§5.2).
        let t = Transaction::request(
            tran::NOTIFY_CHANGE_USER,
            1,
            vec![
                Field::u16(field::USER_ID, 3),
                Field::u16(field::USER_FLAGS, flags::ADMIN),
                Field::text(field::USER_NAME, "z"),
            ],
        );
        match decode(t) {
            NetEvent::UserChanged(u) => assert!(u.user_id == 3 && u.name == "z" && u.foreground == ADMIN_FOREGROUND),
            other => panic!("{other:?}"),
        }
        // A 301 with no id is not a user.
        let t = Transaction::request(tran::NOTIFY_CHANGE_USER, 1, vec![Field::text(field::USER_NAME, "z")]);
        assert!(matches!(decode(t), NetEvent::Hotline(_)));
        // An error reply is an error; a plain reply is kept.
        let mut e = Transaction::reply(4, vec![Field::text(field::ERROR, "no")]);
        e.error = 1;
        assert!(matches!(decode(e), NetEvent::Error { text, .. } if text == "no"));
        assert!(matches!(decode(Transaction::reply(4, vec![])), NetEvent::Hotline(_)));
    }
}
