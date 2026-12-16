//! Serving files — protocol.md §6.3, §7.3, §7.4, §7.8, §7.10.
//!
//! Two independent flows meet here, and only one of them is served end to end
//! in this file.
//!
//! The **control connection**'s `400 → 401` and `409 → 410` are answered by
//! `session.rs`, which frames the reply through its own `Responder`. What this
//! module supplies them is the disk half and the §7.8 half — [`Tree`],
//! [`request_path`], [`may_in_folder`] and [`visible_items`] — and nothing
//! else. The §7.8 half comes in two shapes and only one of them is a gate:
//! [`Tree::may_in`] and [`Tree::visible_in`] decide by **where a path lands**,
//! and the free functions beside them decide by how it was spelled, which was a
//! demonstrated bypass on any volume that folds case and through any alias.
//! [`Tree::governing_item`] carries the whole of that reasoning. It used to carry a second, uncalled implementation of both requests;
//! the section where they stood says what happened to them and why.
//!
//! The **transfer connection** (§7.4) is a whole second TCP connection: an
//! opener with an *empty* login and the session's own user id at offset 37,
//! keyed with that session's transfer key, then exactly **one** request frame —
//! a 412 — then a 413, **one** 414 carrying the whole file, a zero-length 414,
//! and close. A transfer
//! connection is not a logged-in user, has no user-list entry, and may do
//! nothing but move one file (§6 N-15 of the porting notes). On it *every*
//! frame the server sends is a reply, the terminator included.
//!
//! # The reply rule (§8), which a server gets wrong invisibly
//!
//! A reply echoes the request's `field0` **and** sets the header counter to
//! **1**; a server-initiated push keeps its own reference and counter **0**.
//! Both halves are load-bearing: a byte-perfect 401 carrying our own reference,
//! or the right reference and a zero counter, leaves the vendor client's File
//! Browser on *"Waiting for list…"* forever with the correct listing already
//! delivered and decrypted. Our own client never notices, because it reads
//! replies in order and ignores the tag, so no test built only from this port
//! can catch it. That is why almost nothing in this module hand-rolls a frame:
//! [`Conn::send_reply`] gets both halves right by construction and is the way
//! out of the transfer link, and the control link's framing is not this
//! module's at all.
//!
//! The 414 data frame is the one thing [`Conn::send_reply`] cannot carry —
//! it is one frame holding a whole file (§7.4) and `send_reply` takes a
//! payload, which would mean holding that file in memory. It still is not
//! framed here: `kdx-net`'s [`files::DownloadStream`] frames the header from
//! the size and enciphers the body slice by slice, and this module only feeds
//! it the file and writes what comes back. Both halves of the reply rule are
//! that type's, for the same reason they are `send_reply`'s, and so — since
//! `kdx-net` landed §7.4's true-size declaration — is **what length that frame
//! declares**: the file's own size, under the double-encryption flag as well
//! as without it, while the padding stays on the wire. [`send_file_body`] says
//! why that is the vendor's number and what this file used to send instead.
//!
//! There is a second, independent failure with the *same* symptom — the §6.3
//! record constants. When the browser hangs, check both.
//!
//! # Endianness
//!
//! **Every integer in every payload in this area is big-endian**, and so is the
//! frame header (§3.1). The only little-endian values anywhere near this code
//! are the handshake's three session words, which `kdx-net`'s handshake owns and
//! which this module never touches. What does vary is *width*: a §6.3 record
//! puts `u64be`, `u32be`, `u16be` and bare `u8` next to each other, so an offset
//! read at the wrong width lands on plausible garbage rather than failing.
//!
//! # What the path check covers, and what it does not
//!
//! [`Tree::resolve`] is the security boundary of the server and §5 of the
//! porting spec is its whole specification. It is honest about three things it
//! does **not** cover:
//!
//! * **Hard links.** A hard link inside the share to `/etc/shadow` canonicalises
//!   to an in-share path and is indistinguishable from a real file. No path
//!   check can see this. The mitigation is operational: a share directory
//!   nothing else writes to, and no untrusted local users.
//! * **A local writer.** Anyone with write access to the share host defeats any
//!   path check by construction.
//! * **The transfer link's authentication**, which is only as strong as the
//!   32-byte transfer key the handshake checked. This module trusts the
//!   [`TransferBinding`] that comes out of it.
//!
//! # Panic budget
//!
//! Zero. Nothing that arrives from a socket is indexed, unwrapped, narrowed
//! without a range check, or used in unchecked arithmetic. A length field is
//! attacker-controlled and a panic in a server is a denial of service.

// This module is a library: its callers are the session loop and the accept
// path, not `main`. In a binary-only crate rustc measures every item against
// what `main` happens to reach and calls the rest dead. `state.rs` and
// `accept.rs` carry the same allow for the same reason; delete all three the
// day the crate grows a `[lib]` target.
#![allow(dead_code)]

use std::fmt;
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::SystemTime;

use kdx_net::conn::{Conn, ConnError, TRANSFER_TIMEOUT};
use kdx_net::files::{
    self, FileItem, DEFAULT_MIME, DOWNLOAD_HEADER_LEN, FILE_RECORD_HEAD, FOLDER_WORD, KIND_FILE,
    KIND_FOLDER, KIND_SHARE_FOLDER, PATH_COMPONENT_MAX, STOCK_FOLDERS, SUBTYPE_DROP_BOX,
    SUBTYPE_FILE, SUBTYPE_PLAIN_FOLDER, SUBTYPE_UPLOADS, UPLOAD_SLICE,
};
use kdx_net::messages::{self, unix_ms_to_kdx};

use crate::state::{
    privileges, stock_folder_access, ClassId, FolderAccessItem, DEFAULT_MAX_PAYLOAD,
};

// ===========================================================================
// limits — ours, not the protocol's
// ===========================================================================

/// The deepest path this server will resolve.
///
/// **Ours.** §7.3's count is a `u16be` and its component lengths are `u8`, so a
/// conforming client may demand a path of 65535 components totalling 16 MB —
/// and every one of them is a `push` onto a `PathBuf` and then a syscall. 64 is
/// past anything a file browser produces.
pub const MAX_PATH_COMPONENTS: usize = 64;

/// The most bytes a resolved path's components may add up to.
///
/// **Ours.** Below every OS `PATH_MAX`, so the refusal happens before the
/// syscall rather than as an opaque `ENAMETOOLONG` after it.
pub const MAX_PATH_BYTES: usize = 4096;

/// The smallest a §6.3 record can be.
///
/// [`FILE_RECORD_HEAD`] is 0x38, already a multiple of four, and a name on disk
/// is never empty, so `round4(head + 1)` is `head + 4`. Used to turn a cap on
/// *bytes* into a cap on *entries*.
const MIN_FILE_RECORD: usize = FILE_RECORD_HEAD + 4;

/// The most entries one 401 will describe.
///
/// **Ours**, and **derived rather than picked**: the number of shortest-possible
/// §6.3 records that fit under the outbound payload cap, after the 4-byte
/// count. A listing this server is willing to build is therefore always a
/// listing it can frame.
///
/// **What was wrong here.** It was a flat 20 000 while
/// [`DEFAULT_MAX_PAYLOAD`] is 1 MiB, which holds around 13 100 records of a
/// realistic length and 17 476 of the shortest possible one. A folder between
/// the two numbers was read off the disk in full, described, sorted and
/// encoded, and *then* refused by the frame layer with a `1/20` — all of the
/// work and none of the answer. `session.rs` says so at the refusal site and
/// asks for the fix here, which is where the cap lives.
///
/// It is a bound and not a promise: the *live* cap is
/// `state::ServerState::max_payload`, which an operator may set lower than the
/// default, and a listing of long names can still exceed it. `session.rs`
/// keeps answering `1/20` for that case, and must — this only stops the
/// arithmetic from guaranteeing it.
pub const MAX_LIST_ENTRIES: usize =
    (DEFAULT_MAX_PAYLOAD as usize).saturating_sub(4) / MIN_FILE_RECORD;

/// The most §7.4 transfer links **one session** may hold open at once.
///
/// **Ours.** A transfer link is a thread and a file descriptor, held for up to
/// [`TRANSFER_TIMEOUT`] even when the peer says nothing at all after the
/// handshake. Nothing counted them before this: one authenticated session was
/// measured holding **300** concurrent links, and 300 was the tester's loop
/// limit rather than the server's. A client transferring several files at once
/// is ordinary; a client holding eight is already unusual.
pub const MAX_TRANSFERS_PER_SESSION: usize = 8;

/// The most §7.4 transfer links this server serves at once, over all sessions.
///
/// **Ours**, and the reason the per-session cap is not enough on its own: 256
/// accounts (`state::ServerConfig::max_users`) holding eight links each is 2048
/// threads. `main.rs` says a cap on concurrent transfers *"belongs where
/// transfers are served"*, which is here.
pub const MAX_TRANSFERS_TOTAL: usize = 64;

/// The payload cap for a *request* frame.
///
/// **Ours.** No legitimate request in this area is larger; `Conn`'s 64 **MiB**
/// default is sized for a 417 upload frame, which may legitimately carry a whole
/// file (§7.4).
pub const REQUEST_MAX_PAYLOAD: u32 = 64 * 1024;

/// Where 405 Move To Trash puts things. **Not** an unlink — only 421 Empty
/// Trash deletes (`impl/kdxsrv/fileops.py`).
///
/// It lives *inside* the share, which is why [`check_component`] refuses a
/// leading `.` outright: without that, a client who names `.trash/secret.doc`
/// directly can list and download what another user deleted.
pub const TRASH_DIR: &str = ".trash";

/// What a half-received upload is called while it is arriving.
///
/// **Ours**; the vendor's own is `.prt`, visible in §6.3's capture as
/// `big.bin.prt`. Nothing filters either out of a listing — the vendor lists its
/// partials and so do we (§6 N-11).
pub const PART_SUFFIX: &str = ".part";

/// The vendor's own partial suffix, recognised so that a listing gives a
/// partial no type tag, as §6.3's capture shows for `big.bin.prt`.
pub const VENDOR_PART_SUFFIX: &str = ".prt";

/// The §7.8 access item that governs everything not named by another item.
pub const DEFAULT_ACCESS_ITEM: &str = "[Default]";

/// The longest extension that becomes an `exttype/…` tag.
///
/// **Ours.** The tag's length is a `u8` on the wire and a 200-byte "extension"
/// is not a type; a name with no real extension is better left untagged.
pub const EXT_TAG_MAX: usize = 32;

/// What [`folder_mask`] returns when no §7.8 item governs a path at all: an
/// unadministered share is unconstrained, which is `impl/kdxsrv`'s rule.
pub const FULL_ACCESS: u32 = 0xFFFF_FFFF;

// ===========================================================================
// errors
// ===========================================================================

/// Why a path, or the thing at the end of it, was refused.
#[derive(Debug)]
pub enum TreeError {
    /// A component the §7.3 decoder produced that must never reach a syscall.
    BadComponent { index: usize, why: &'static str },
    /// More components than a served path may have.
    TooDeep(usize),
    /// More bytes than a served path may have.
    TooLong(usize),
    /// The canonical path is not inside the share root. **The** check (§5).
    Escapes,
    /// Nothing there.
    NotFound,
    /// A listing, or a 409 for a container, met something that is not one.
    NotAFolder,
    /// A download met a directory, or something that is not a regular file.
    NotAFile,
    /// A path block that does not decode, or does not re-encode
    /// byte-identically (§5.2).
    MalformedPath(&'static str),
    /// A name on disk that cannot be put on the wire or fetched back again.
    Unnameable,
    Io(io::Error),
}

impl TreeError {
    /// The §7.10 `(major, minor)` this refusal is reported as.
    ///
    /// `impl/kdxsrv` answers **everything** with `1/20` Access Denied, including
    /// "no such folder" and a malformed path (§6 N-10). §7.10 names `3/103` *no
    /// such file* and `3/104` *no such folder*, both seen live from the vendor,
    /// and `1/10` was seen live answering a 409 with a bad path. Those are what
    /// a client's error text depends on, so they are what this sends —
    /// accepting that they disclose existence, exactly as the vendor's own
    /// server does. `1/20` is kept for a genuine permission refusal.
    ///
    /// `wanted_folder` picks between the two "not there" codes for the requests
    /// that know which they wanted: a 400 wants a folder, a 412 wants a file. A
    /// 409 may legitimately name either and passes `false`, which is the
    /// commoner case for Get Info.
    pub fn wire_code(&self, wanted_folder: bool) -> (u16, u16) {
        let missing = if wanted_folder { (3, 104) } else { (3, 103) };
        match self {
            // A path we could not read is a client we do not understand, which
            // is what 1/10 says. The vendor sent exactly this for a 409 with a
            // malformed path.
            Self::BadComponent { .. }
            | Self::TooDeep(_)
            | Self::TooLong(_)
            | Self::MalformedPath(_) => (1, 10),
            // An escape attempt is a refusal on permission grounds, and saying
            // so tells an attacker nothing they did not already know.
            Self::Escapes => (1, 20),
            Self::NotFound | Self::Unnameable => missing,
            Self::NotAFolder => (3, 104),
            Self::NotAFile => (3, 103),
            // Anything else went wrong on our side; "access denied" is the
            // least informative true thing to say.
            Self::Io(_) => (1, 20),
        }
    }
}

impl fmt::Display for TreeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BadComponent { index, why } => {
                write!(f, "path component {index} is rejected: {why}")
            }
            Self::TooDeep(n) => write!(f, "a path of {n} components, past the {MAX_PATH_COMPONENTS} this server resolves"),
            Self::TooLong(n) => write!(f, "a path of {n} bytes, past the {MAX_PATH_BYTES} this server resolves"),
            Self::Escapes => write!(f, "the path resolves outside the shared folder"),
            Self::NotFound => write!(f, "no such item"),
            Self::NotAFolder => write!(f, "not a folder"),
            Self::NotAFile => write!(f, "not a regular file"),
            Self::MalformedPath(why) => write!(f, "the §7.3 path block is malformed: {why}"),
            Self::Unnameable => write!(f, "the name cannot be put on the wire"),
            Self::Io(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for TreeError {}

impl From<io::Error> for TreeError {
    fn from(e: io::Error) -> Self {
        // ENOENT is the ordinary answer to "list a folder that is not there"
        // and deserves 3/103 or 3/104 rather than 1/20, so it is separated
        // here once instead of at every call site.
        match e.kind() {
            ErrorKind::NotFound => Self::NotFound,
            _ => Self::Io(e),
        }
    }
}

// ===========================================================================
// the shared tree
// ===========================================================================

/// One shared directory, addressed by §7.3 path components.
///
/// `root` is canonicalised **once**, at construction. That is not tidiness: on
/// macOS `/tmp` is a symlink to `/private/tmp`, so a root given as `/tmp/x` and
/// a resolved child of `/private/tmp/x/…` would fail every containment test if
/// the root were stored as it was given. Comparing canonical to canonical is
/// the only comparison that means anything.
pub struct Tree {
    root: PathBuf,
    /// The §7.8 table, kept for **one** purpose: answering §6.3's `+0x30`
    /// folder id (see [`Tree::top_id`]).
    ///
    /// It is deliberately never consulted for a permission decision. This is a
    /// *snapshot* — the operator edits the live table through 1100/1101/1105
    /// and this copy only catches up when [`Tree::set_folder_access`] is called
    /// — and a stale ACL is a wrong answer to a security question, where a
    /// stale id is only a wrong icon. Every privilege check reads the table the
    /// caller passes in, through [`may_in_folder`].
    access: Mutex<Vec<FolderAccessItem>>,
}

impl fmt::Debug for Tree {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tree").field("root", &self.root).finish()
    }
}

/// A poisoned lock is recovered rather than propagated, as `state.rs` does:
/// what is behind it is a small table, replaced whole and never left
/// half-updated by a panic in a caller, and the alternative is that one
/// panicking session takes the file service down with it.
fn recover<'a, T>(
    r: Result<MutexGuard<'a, T>, std::sync::PoisonError<MutexGuard<'a, T>>>,
) -> MutexGuard<'a, T> {
    match r {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    }
}

impl Tree {
    /// Create and canonicalise the root; when `stock` and the root is empty,
    /// make the two folders a fresh vendor share holds (§7.3).
    ///
    /// The `[UL]`/`[DB]` suffixes are the upload and drop-box folder **types**
    /// named in the 1.520 manual, and they are how §7.8 links a Folder Access
    /// item to a folder. They are not decoration and must not be localised.
    pub fn open(root: &Path, stock: bool) -> io::Result<Tree> {
        fs::create_dir_all(root)?;
        let root = fs::canonicalize(root)?;
        if stock && fs::read_dir(&root)?.next().is_none() {
            for name in STOCK_FOLDERS {
                fs::create_dir_all(root.join(name))?;
            }
        }
        // The ids a 401 carries are not this module's to invent: §7.8 says the
        // 1107 list's **linked folder id** is the id a 401 carries for that
        // folder, so the table is the only place they can come from. Seeded
        // with the table `state::ServerState` itself starts from, so a server
        // nobody has configured agrees with its own 1107; a daemon that loads
        // or edits the table calls [`Tree::set_folder_access`].
        Ok(Tree {
            root,
            access: Mutex::new(stock_folder_access()),
        })
    }

    /// The canonical share root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Install the §7.8 table this share reads its folder ids out of.
    ///
    /// The daemon calls this when it loads the table and again after every
    /// 1100 Create, 1101 Delete and 1105 Set, because §6.3's `+0x30` is a
    /// handle into exactly that list and an id the client cannot resolve makes
    /// it draw the wrong thing. Until it is called the stock table stands.
    ///
    /// This grants nothing and forbids nothing — see the field's own note.
    pub fn set_folder_access(&self, items: &[FolderAccessItem]) {
        *recover(self.access.lock()) = items.to_vec();
    }

    /// §7.3 components → a real path inside the root, or a refusal.
    ///
    /// The algorithm, and why the two halves together are enough:
    ///
    /// 1. bound the component count and the total byte length — **before** any
    ///    syscall, so a 16 MB path costs one comparison and not a walk;
    /// 2. [`check_component`] every component;
    /// 3. push them onto the root;
    /// 4. `fs::canonicalize`;
    /// 5. the canonical result must be the root or inside it.
    ///
    /// Steps 2–3 make every *textual* escape unrepresentable. After them the
    /// path is the root plus a sequence of single, non-empty, separator-free,
    /// non-`.`/`..`, non-NUL names, and no sequence of such names can address
    /// anything but a descendant of the root **in the absence of links**.
    ///
    /// Steps 4–5 are for everything that is not textual. `canonicalize` resolves
    /// every symlink in the chain and, on Windows, produces the `\\?\` verbatim
    /// form — and the root is stored in that same canonical form, so the
    /// comparison is like for like. [`Path::starts_with`] compares **whole
    /// components**, so `/srv/share-evil` does not start with `/srv/share`; a
    /// raw string prefix test accepts it, and `impl/kdxsrv` only avoids that by
    /// appending `os.sep`, which is the same fix expressed less safely.
    ///
    /// The canonicalisation cannot be replaced by inspecting the strings: **a
    /// symlink inside the share points outside it with no `".."` anywhere.**
    /// Nor can symlinks simply be banned — §7.3's 403 Create Alias is
    /// implemented as `os.symlink`, so aliases are symlinks that legitimately
    /// live inside the share and resolve inside it.
    /// Containment-after-canonicalisation accepts the legitimate case and
    /// refuses the escape.
    ///
    /// That `canonicalize` requires the path to exist is a bonus over Python's
    /// `realpath`, which happily canonicalises something that is not there and
    /// hands back a path that only fails later, at `stat`. Creating things goes
    /// through [`Tree::resolve_child`].
    pub fn resolve(&self, components: &[String]) -> Result<PathBuf, TreeError> {
        check_path_shape(components)?;
        let mut path = self.root.clone();
        for (index, c) in components.iter().enumerate() {
            check_component(index, c)?;
            path.push(c);
        }
        let real = fs::canonicalize(&path)?;
        if real != self.root && !real.starts_with(&self.root) {
            return Err(TreeError::Escapes);
        }
        Ok(real)
    }

    /// A path for an item that does not exist **yet**: resolve the parent, check
    /// `name` as a component, join.
    ///
    /// 402 Create Folder, 411's rename and the 415 upload target all need this,
    /// and none of them may re-derive the rule — a second copy of
    /// [`check_component`] is a second place for it to be wrong.
    pub fn resolve_child(&self, parent: &[String], name: &str) -> Result<PathBuf, TreeError> {
        let base = self.resolve(parent)?;
        check_component(parent.len(), name)?;
        let bytes: usize = parent
            .iter()
            .map(|c| c.len())
            .fold(name.len(), usize::saturating_add);
        if bytes > MAX_PATH_BYTES {
            return Err(TreeError::TooLong(bytes));
        }
        Ok(base.join(name))
    }

    /// §6.3 `+0x30` for a top-level folder: the **linked folder id of the §7.8
    /// item this folder is named for**, and 0 when no item names it.
    ///
    /// `CONFIRMED` (§6.3): `+0x30` is a folder-access item handle and 0 means
    /// "this folder has no §7.8 item". The vendor's own 1107 returns `UL →
    /// 0x2b` and `DB → 0x2c`, exactly the values in its 401, which is what
    /// pins the two lists to each other.
    ///
    /// **What was wrong here.** This used to hand a fresh id from a counter to
    /// *every* top-level folder, the way `impl/kdxsrv` does for every path it
    /// has ever listed, on the reading that `+0x30` was an opaque `GUESS`. It
    /// is not opaque: the client resolves the id against the folder-access list
    /// and draws what it finds, so an id for a folder the client has no item
    /// for made ordinary folders render as **warning triangles**, `Uploads` as
    /// a **stop sign** and `Admin Dropbox` as a **speech bubble**. A subfolder
    /// from the same code got 0 and drew as a folder, which is what proved it.
    /// An invented id is not a harmless guess — and the counter behind it was
    /// an unbounded map keyed by every name a client cared to ask about.
    fn top_id(&self, name: &str) -> u16 {
        let access = recover(self.access.lock());
        match linked_access_item(&access, name) {
            // §7.8's id is a `u32` and §6.3's field is 16 bits. An id past that
            // is reported as "no item" rather than truncated: a truncated
            // handle points at some *other* item, which is the same wrong-icon
            // bug with an extra step.
            Some(item) => u16::try_from(item.folder_id).unwrap_or(0),
            None => 0,
        }
    }

    /// One §6.3 item from a real path.
    ///
    /// `name` is what goes on the wire — the component the client used, not
    /// necessarily what `read_dir` produced, because a case-insensitive or
    /// normalising filesystem can hand a name back in a different spelling.
    /// `depth` is the component count (1 = top level) and only chooses the id.
    /// `form` chooses `+0x34` and string 2, which are the only two fields a
    /// 401 and a 410 disagree about — see [`RecordForm`].
    pub fn describe(
        &self,
        real: &Path,
        name: &str,
        depth: usize,
        form: RecordForm,
    ) -> Result<FileItem, TreeError> {
        // A name we cannot put back on the wire is refused rather than
        // truncated: `wire_capped` would emit a half-formed UTF-8 sequence and
        // a name no client could ever send back to us (§8's table).
        // `str::len` is a byte count, which is what §7.3's `u8` length field
        // counts: a 200-character name can be 600 bytes.
        if name.len() > PATH_COMPONENT_MAX {
            return Err(TreeError::Unnameable);
        }
        // Follows symlinks on purpose: a 403 alias is a symlink and describes
        // the thing it points at. Containment is the caller's business and has
        // already happened in `resolve`.
        let md = fs::metadata(real)?;
        let is_folder = md.is_dir();
        if !is_folder && !md.is_file() {
            // A FIFO, socket or device inside the share. It cannot be served —
            // opening a FIFO blocks the thread forever — so it is not described
            // either, and `list` drops it.
            return Err(TreeError::NotAFile);
        }
        Ok(FileItem {
            // §6.3: a folder reports 4096 whatever it holds. `build_file_record`
            // overrides this anyway; setting it here keeps a `describe`d item
            // equal to a parsed one.
            size: if is_folder { files::FOLDER_SIZE } else { md.len() },
            // N-14: `created` is `Err` on many Linux filesystems, exactly as
            // Python's `st_birthtime` is absent there; `st_mtime` is the
            // fallback both implementations use.
            created: md
                .created()
                .or_else(|_| md.modified())
                .map(to_kdx_time)
                .unwrap_or(0),
            modified: md.modified().map(to_kdx_time).unwrap_or(0),
            kind_word: kind_word(name, is_folder, depth),
            folder_word: if is_folder { FOLDER_WORD } else { 0 },
            id: if is_folder && depth == 1 {
                self.top_id(name)
            } else {
                0
            },
            subtype: subtype_of(name, is_folder, form),
            name: name.to_string(),
            // A container carries no type string in either reply;
            // `build_file_info` turns the empty tag into `"folder"` for a 410,
            // which is where a type string really belongs.
            type_tag: if is_folder {
                String::new()
            } else {
                match form {
                    RecordForm::Listing => listing_type_tag(name),
                    RecordForm::Info => type_tag(name, false),
                }
            },
            extra: String::new(),
        })
    }

    /// 401's contents: the folder's children, dotfiles skipped, folders first.
    pub fn list(&self, components: &[String]) -> Result<Vec<FileItem>, TreeError> {
        let real = self.resolve(components)?;
        if !real.is_dir() {
            return Err(TreeError::NotAFolder);
        }
        let depth = components.len().saturating_add(1);
        let mut out: Vec<FileItem> = Vec::new();
        for entry in fs::read_dir(&real)? {
            if out.len() >= MAX_LIST_ENTRIES {
                // Truncated rather than refused: a client staring at a folder
                // someone filled with a million files gets the first
                // MAX_LIST_ENTRIES of them instead of an error it cannot act
                // on. The cap is applied here, while reading, so the `Vec`
                // never grows past it.
                break;
            }
            // N-13: a child that vanished between `read_dir` and `stat`, or a
            // broken symlink, is skipped rather than fatal.
            let Ok(entry) = entry else { continue };
            // Not `to_string_lossy`: every invalid byte would become U+FFFD and
            // two distinct names would collide into one that addresses neither.
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            // Dotfiles are not shared, and `.trash` is a dotfile. The resolve
            // layer refuses a leading `.` too, so the listing rule and the
            // addressing rule are one rule (§5.3).
            if name.starts_with('.') {
                continue;
            }
            // Bytes, as §7.3's length field counts them.
            if name.len() > PATH_COMPONENT_MAX {
                continue;
            }
            let child = real.join(&name);
            // A symlink is the one entry that can point out of the share
            // without any `".."` in its name, so it is the one entry worth an
            // extra syscall. Stricter than `impl/kdxsrv`, which lists an
            // escaping alias and only refuses it at download time — leaking the
            // target's size and date for nothing.
            match fs::symlink_metadata(&child) {
                Ok(md) if md.file_type().is_symlink() => match fs::canonicalize(&child) {
                    Ok(target) if target == self.root || target.starts_with(&self.root) => {}
                    _ => continue,
                },
                Ok(_) => {}
                Err(_) => continue,
            }
            if let Ok(item) = self.describe(&child, &name, depth, RecordForm::Listing) {
                out.push(item);
            }
        }
        // One sort, not two. `impl/kdxsrv` sorts the names case-insensitively
        // and then sorts the items again on (not is_folder, lowered name); the
        // first sort is entirely subsumed by the second, because Python's sort
        // is stable and the keys agree on every tie (§6 N-12). `to_lowercase`
        // rather than `to_ascii_lowercase`, to match Python's Unicode-aware
        // `str.lower`. Cosmetic — the client may re-sort.
        out.sort_by(|a, b| {
            (!a.is_folder(), a.name.to_lowercase()).cmp(&(!b.is_folder(), b.name.to_lowercase()))
        });
        Ok(out)
    }

    /// 410's record. The root's name is `"Default"` (§7.3, `CONFIRMED` against a
    /// live 1.620 server).
    pub fn info(&self, components: &[String]) -> Result<FileItem, TreeError> {
        let real = self.resolve(components)?;
        let name = match components.last() {
            Some(n) => n.as_str(),
            None => "Default",
        };
        self.describe(&real, name, components.len(), RecordForm::Info)
    }

    /// A file open for reading **and the item described from the open handle**.
    ///
    /// `impl/kdxsrv` stats the path and then opens it separately, so the 413
    /// promises the old size while the 414 delivers the new contents; the
    /// vendor client, which trusts the size, then hangs or truncates (§6 N-6).
    /// It matters more since the data run became one frame: the size the 413
    /// announces is also the length that frame declares, so a stale stat is no
    /// longer a short file but a desynchronised stream.
    /// Taking the metadata from the handle closes that, and closes the last
    /// TOCTOU in the download path with it.
    ///
    /// The path is stat'ed *first* all the same, and anything that is not a
    /// regular file is refused before `open` is called: **opening a FIFO blocks
    /// the thread forever**, and a blocked thread cannot be timed out by a
    /// socket deadline. A residual window remains between that stat and the
    /// open, but nothing in the protocol can create a FIFO — only a local writer
    /// can, and a local writer defeats every check here anyway.
    pub fn open_file(&self, components: &[String]) -> Result<(File, FileItem), TreeError> {
        let real = self.resolve(components)?;
        let md = fs::metadata(&real)?;
        if md.is_dir() {
            return Err(TreeError::NotAFile);
        }
        if !md.is_file() {
            return Err(TreeError::NotAFile);
        }
        let file = File::open(&real)?;
        let md = file.metadata()?;
        if !md.is_file() {
            return Err(TreeError::NotAFile);
        }
        let name = match components.last() {
            Some(n) => n.as_str(),
            None => "Default",
        };
        // `str::len` is a byte count, which is what §7.3's `u8` length field
        // counts: a 200-character name can be 600 bytes.
        if name.len() > PATH_COMPONENT_MAX {
            return Err(TreeError::Unnameable);
        }
        let item = FileItem {
            size: md.len(),
            created: md
                .created()
                .or_else(|_| md.modified())
                .map(to_kdx_time)
                .unwrap_or(0),
            modified: md.modified().map(to_kdx_time).unwrap_or(0),
            kind_word: KIND_FILE,
            folder_word: 0,
            id: 0,
            subtype: SUBTYPE_FILE,
            name: name.to_string(),
            type_tag: type_tag(name, false),
            extra: String::new(),
        };
        Ok((file, item))
    }

    // -- the writes (§7.3): 402, 403, 405, 407, 411 -------------------------
    //
    // Every one of them addresses its item with [`Tree::resolve_child`] and
    // never with [`Tree::resolve`], and the difference is load-bearing:
    // `resolve` canonicalises the whole path, which **follows a final
    // symlink**. §7.3's 403 makes symlinks a feature a client can create, so
    // deleting, renaming or moving an alias must act on the alias and not on
    // whatever it points at — otherwise `Delete` on a link to somebody's file
    // deletes the file. `resolve_child` canonicalises the parent, checks the
    // leaf as a component, and joins it unfollowed, which is exactly that rule
    // and is also what a name that does not exist yet needs.

    /// 402 Create Folder.
    ///
    /// `create_dir`, not `create_dir_all`: the parent must already exist (a
    /// client that has not been there cannot name it), and a folder that is
    /// already there is an `AlreadyExists` the client is told about rather than
    /// a silent success. `impl/kdxsrv` passes `exist_ok=True` and so cannot
    /// tell the two apart.
    pub fn create_folder(&self, parent: &[String], name: &str) -> Result<(), TreeError> {
        let real = self.resolve_child(parent, name)?;
        fs::create_dir(real)?;
        Ok(())
    }

    /// 405 Move To Trash — the client's **Delete**, which is not an unlink.
    ///
    /// The item goes to `.trash` at the share root, where a listing cannot
    /// reach it (dotfiles are skipped) and neither can a path (`check_component`
    /// refuses a leading `.`, which is the rule that closed the read-back hole
    /// §5.3 records). 421 Empty Trash is the separate act that really deletes,
    /// and this server does not implement it yet — so a delete here is
    /// recoverable by an operator with a shell and by nobody else.
    ///
    /// **The trash path is built from the root directly**, never through
    /// `resolve`, exactly as [`check_component`]'s doc says it must be: the
    /// resolver refuses `.trash` as a component, so a resolver-built trash path
    /// could not be produced at all.
    ///
    /// A name already in the trash gets `.1`, `.2` … rather than overwriting:
    /// two people deleting `notes.txt` from different folders must not silently
    /// leave one copy.
    pub fn trash(&self, parent: &[String], name: &str) -> Result<PathBuf, TreeError> {
        let src = self.resolve_child(parent, name)?;
        // Refuse before creating a trash directory for a delete that cannot
        // happen: `symlink_metadata` and not `metadata`, since an alias must be
        // deletable even when its target is gone.
        fs::symlink_metadata(&src)?;
        let trash = self.root.join(TRASH_DIR);
        fs::create_dir_all(&trash)?;
        let mut dest = trash.join(name);
        let mut n = 1u32;
        while dest.symlink_metadata().is_ok() {
            dest = trash.join(format!("{name}.{n}"));
            // A share whose trash already holds four billion copies of one name
            // is not a case worth looping forever over.
            n = n.checked_add(1).ok_or(TreeError::NotFound)?;
        }
        fs::rename(&src, &dest)?;
        Ok(dest)
    }

    /// 407 Move File/Folder, and 403 Create Alias when `link` is set.
    ///
    /// One function because §7.3 gives the two one request body, and because
    /// the two differ in a single syscall. What they share is every check.
    ///
    /// # Moving a folder into itself
    ///
    /// `fs::rename` answers `EINVAL` for `a -> a/b` on every platform this
    /// builds for, so the OS is the backstop — but it is checked here as well,
    /// because the failure it prevents is a share that eats a directory tree
    /// and the cost of being sure is a prefix comparison on two paths that are
    /// already canonical.
    pub fn move_item(
        &self,
        dest: &[String],
        parent: &[String],
        name: &str,
        link: bool,
    ) -> Result<(), TreeError> {
        let src = self.resolve_child(parent, name)?;
        let target = self.resolve_child(dest, name)?;
        if src == target {
            // Renaming a thing onto itself is a no-op that `fs::rename` would
            // report as success; a client that asked for it has a bug and is
            // better told so.
            return Err(TreeError::BadComponent {
                index: parent.len(),
                why: "already there",
            });
        }
        if link {
            symlink_to(&src, &target)?;
            return Ok(());
        }
        // The destination canonicalises to somewhere under the source, so this
        // move would put a directory inside itself.
        if target.starts_with(&src) {
            return Err(TreeError::BadComponent {
                index: dest.len(),
                why: "inside the item being moved",
            });
        }
        fs::rename(&src, &target)?;
        Ok(())
    }

    /// 411 Set File/Folder Info — the rename.
    ///
    /// `path` is the item's own full path, so the parent is everything but its
    /// last component. The root has no last component and cannot be renamed.
    pub fn rename(&self, path: &[String], new_name: &str) -> Result<(), TreeError> {
        let Some((leaf, parent)) = path.split_last() else {
            return Err(TreeError::BadComponent {
                index: 0,
                why: "the share root has no name to change",
            });
        };
        let src = self.resolve_child(parent, leaf)?;
        let target = self.resolve_child(parent, new_name)?;
        if src == target {
            return Ok(());
        }
        // `fs::rename` REPLACES an existing destination on Unix, silently, so a
        // rename onto a name that is taken would destroy the other item. There
        // is a TOCTOU window between this and the syscall that no portable API
        // closes; what it costs is a race, where the alternative costs a file
        // every time.
        if target.symlink_metadata().is_ok() {
            return Err(TreeError::BadComponent {
                index: parent.len(),
                why: "that name is taken",
            });
        }
        fs::rename(&src, &target)?;
        Ok(())
    }

    /// 421 Empty Trash — the one file operation that really deletes.
    ///
    /// Built from the root directly and never through [`Tree::resolve`], for
    /// the reason [`check_component`] gives: the resolver refuses a leading
    /// dot, so `.trash` has no resolvable path and a caller could not name it
    /// even to empty it. That is the same rule that keeps a deleted file from
    /// being read back, and this is the one place inside it.
    ///
    /// A trash that is not there is **not** an error: it means nothing has been
    /// deleted yet, and "emptied 0 items" is the truth.
    ///
    /// One entry that will not go does not fail the rest. An unlink can lose to
    /// a permission or a race, and refusing the whole request because of one
    /// leftover would leave an operator unable to clear a trash they can see.
    pub fn empty_trash(&self) -> Result<usize, TreeError> {
        let trash = self.root.join(TRASH_DIR);
        let Ok(entries) = fs::read_dir(&trash) else {
            return Ok(0);
        };
        let mut gone = 0usize;
        for entry in entries.flatten() {
            let path = entry.path();
            // `symlink_metadata`, so an alias somebody deleted is unlinked as
            // the link it is and never followed out of the share.
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            let removed = if md.is_dir() {
                fs::remove_dir_all(&path)
            } else {
                fs::remove_file(&path)
            };
            if removed.is_ok() {
                gone += 1;
            }
        }
        Ok(gone)
    }

    /// 452 File Search: every item whose name contains `term`, case-folded.
    ///
    /// Returns each hit with its **full path from the share root**, which is
    /// what a 453 carries and what the client needs to act on a result.
    ///
    /// The walk is this file's own rather than a crate's, and it is bounded
    /// three ways: `limit` hits, [`MAX_PATH_COMPONENTS`] of depth, and the
    /// dotfile rule that keeps it out of `.trash`. An unbounded walk of a share
    /// is a denial of service one 88-byte request long, which is why §7.9's
    /// server refuses a 452 until a catalog exists and gates it on a privilege.
    ///
    /// Symlinks are **not** followed. A share with `ln -s .. loop` in it would
    /// otherwise walk forever, and 403 lets a client create exactly that.
    pub fn search(
        &self,
        term: &str,
        limit: usize,
    ) -> Result<Vec<(FileItem, Vec<String>)>, TreeError> {
        let needle = term.to_lowercase();
        let mut out = Vec::new();
        if needle.is_empty() {
            return Ok(out);
        }
        self.walk_search(&self.root, &mut Vec::new(), &needle, limit, &mut out)?;
        Ok(out)
    }

    /// One directory of [`Tree::search`], depth-first and name-ordered so that
    /// two runs over an unchanged share answer identically.
    fn walk_search(
        &self,
        dir: &Path,
        at: &mut Vec<String>,
        needle: &str,
        limit: usize,
        out: &mut Vec<(FileItem, Vec<String>)>,
    ) -> Result<(), TreeError> {
        if out.len() >= limit || at.len() >= MAX_PATH_COMPONENTS {
            return Ok(());
        }
        let mut entries: Vec<(String, PathBuf)> = Vec::new();
        // A directory that cannot be read is skipped rather than failing the
        // whole search: one unreadable folder must not turn every query into an
        // error for everybody.
        let Ok(reader) = fs::read_dir(dir) else {
            return Ok(());
        };
        for entry in reader.flatten() {
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if name.starts_with('.') || name.len() > PATH_COMPONENT_MAX {
                continue;
            }
            entries.push((name, entry.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        for (name, path) in entries {
            if out.len() >= limit {
                return Ok(());
            }
            // `symlink_metadata`, so an alias is described as what it is and is
            // never descended into.
            let Ok(md) = fs::symlink_metadata(&path) else {
                continue;
            };
            at.push(name.clone());
            if name.to_lowercase().contains(needle) {
                if let Ok(item) = self.describe(&path, &name, at.len(), RecordForm::Listing) {
                    out.push((item, at.clone()));
                }
            }
            if md.is_dir() {
                self.walk_search(&path, at, needle, limit, out)?;
            }
            at.pop();
        }
        Ok(())
    }
}

/// Make `target` an alias for `src` (§7.3's 403).
///
/// Split by platform because the two families spell it differently and Windows
/// needs to know whether it is linking a directory. On Windows an unprivileged
/// account cannot create a symlink at all unless Developer Mode is on, so this
/// is the one file operation that can fail for a reason the client cannot fix;
/// the refusal it produces says the same `1/20` any other failure does.
#[cfg(unix)]
fn symlink_to(src: &Path, target: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(src, target)
}

#[cfg(windows)]
fn symlink_to(src: &Path, target: &Path) -> io::Result<()> {
    if fs::symlink_metadata(src)?.is_dir() {
        std::os::windows::fs::symlink_dir(src, target)
    } else {
        std::os::windows::fs::symlink_file(src, target)
    }
}

// ===========================================================================
// path handling — the security-critical part
// ===========================================================================

/// The two bounds that must hold before any component reaches a syscall.
fn check_path_shape(components: &[String]) -> Result<(), TreeError> {
    if components.len() > MAX_PATH_COMPONENTS {
        return Err(TreeError::TooDeep(components.len()));
    }
    let bytes = components
        .iter()
        .map(|c| c.len())
        .fold(0usize, usize::saturating_add);
    if bytes > MAX_PATH_BYTES {
        return Err(TreeError::TooLong(bytes));
    }
    Ok(())
}

/// One component's checks, exposed so that the create, rename and upload paths
/// use the same rule as the read path.
///
/// Every clause, and the attack it kills:
///
/// | component | what it does | clause |
/// |---|---|---|
/// | `""` | makes `join` a no-op, silently addressing the parent item | empty |
/// | `"."`, `".."` | parent traversal | self or parent |
/// | `"a/../../etc"` | traversal inside one component | separator |
/// | `"/etc/passwd"` | **replaces the base**: Rust's `Path::join` with an absolute path discards it, exactly like Python's `os.path.join` | separator |
/// | `"..\\..\\windows"` | the other separator, refused on **every** platform so a share moved between hosts does not change meaning | separator |
/// | `"safe\0/../../etc"` | NUL truncation; std would error, but only after building an `OsString`, and opaquely | NUL |
/// | `".trash/…"` | reaching what 405 moved aside but 421 has not deleted | hidden |
/// | a 300-byte name | a length that cannot be written back into a `u8` | over 255 bytes |
/// | `"C:evil"`, `"file.txt:secret"` | drive-relative paths and NTFS alternate data streams | `:`, Windows only |
/// | `"x "`, `"x."` | Windows silently strips these, so two names address one file | trailing, Windows only |
/// | `"CON"`, `"lpt1.txt"` | Windows device names, which open a device and not a file | device name, Windows only |
///
/// The `starts_with('.')` clause is **stricter than `impl/kdxsrv` and
/// deliberately so.** Its listing skips dotfiles but its `Tree.resolve` permits
/// them, so a client who names `.trash/secret.doc` directly can list and
/// download items another user deleted — the trash lives *inside* the share
/// (§6 N-11, F-7). Refusing a leading `.` here closes that, costs nothing (the
/// trash and empty-trash handlers build their paths from the root directly,
/// never through `resolve`), and makes the resolve rule and the listing rule the
/// same rule.
///
/// What no component check can reach: a **hard link** inside the share to a file
/// outside it, which canonicalises to an in-share path and is indistinguishable
/// from a real file.
pub fn check_component(index: usize, c: &str) -> Result<(), TreeError> {
    let bad = |why| Err(TreeError::BadComponent { index, why });
    if c.is_empty() {
        return bad("empty");
    }
    if c == "." || c == ".." {
        return bad("self or parent");
    }
    if c.contains('/') {
        return bad("holds a path separator");
    }
    if c.contains('\\') {
        return bad("holds a path separator");
    }
    if c.contains('\0') {
        return bad("holds a NUL");
    }
    if c.starts_with('.') {
        return bad("hidden");
    }
    // Bytes, not characters — §7.3's length is a `u8` count of bytes.
    if c.len() > PATH_COMPONENT_MAX {
        return bad("over 255 bytes");
    }
    #[cfg(windows)]
    {
        if c.contains(':') {
            return bad("holds a drive or stream separator");
        }
        if c.ends_with('.') || c.ends_with(' ') {
            return bad("ends in a dot or a space");
        }
        if is_reserved_device_name(c) {
            return bad("a reserved device name");
        }
    }
    Ok(())
}

/// `CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9` and `LPT1`–`LPT9`,
/// case-insensitively, with or without an extension.
///
/// Applied only on Windows (see [`check_component`]) but compiled everywhere so
/// that the table is tested on the machine this port is developed on. The
/// comparison is ASCII-only on purpose: this stands in for a Win32 rule that
/// does no Unicode case folding.
pub fn is_reserved_device_name(c: &str) -> bool {
    let stem = match c.find('.') {
        Some(i) => c.get(..i).unwrap_or(c),
        None => c,
    };
    const PLAIN: [&str; 4] = ["CON", "PRN", "AUX", "NUL"];
    if PLAIN.iter().any(|d| stem.eq_ignore_ascii_case(d)) {
        return true;
    }
    let mut chars = stem.chars();
    let (Some(a), Some(b), Some(cc), Some(d), None) = (
        chars.next(),
        chars.next(),
        chars.next(),
        chars.next(),
        chars.next(),
    ) else {
        return false;
    };
    let prefix = [a, b, cc]
        .iter()
        .map(|x| x.to_ascii_uppercase())
        .collect::<String>();
    (prefix == "COM" || prefix == "LPT") && ('1'..='9').contains(&d)
}

/// Decode a request payload's §7.3 path with the strictness a server needs.
///
/// An empty payload is the root — that is what the vendor client sends for a
/// 400 (§7.3) — and so is the two-byte `0000`, which must also be accepted.
/// Everything else must decode **and re-encode byte-identically**.
///
/// The re-encode comparison is doing two jobs and both matter:
///
/// 1. **It is the UTF-8 validity check.** [`files::parse_path`] decodes with
///    `messages::text`, which falls back to *latin-1 per byte* for invalid UTF-8
///    and never fails. A component of `\xE9` becomes the string `"é"`, which
///    re-encodes as the two bytes `C3 A9` — a **different filename on disk**
///    from the one the client asked for. Re-encoding catches exactly that case
///    and nothing else. Without it a name is silently rewritten between the wire
///    and the syscall, which is both a correctness bug (the file is not found,
///    or a *different* file is) and a fingerprint-evasion trick against any
///    name-based check.
/// 2. **It pins the framing**: exact consumption, no trailing bytes, no
///    over-stated count, and the per-component type/pad word `0000`. A path that
///    does not add up is a client we do not understand, and guessing at what it
///    meant is how a resolver ends up outside its root.
///
/// The risk that carries: clause 2 also refuses a *non-zero* per-component type
/// word. Every capture has `0000` there and §7.3 documents it as `0000`; if a
/// real client is ever seen sending something else, relax the comparison to
/// "equal except bytes `[off..off+2]` of each component" and nothing else.
///
/// The length limits are applied **before** any string touches the filesystem,
/// and before the re-encode allocates.
pub fn request_path(payload: &[u8]) -> Result<Vec<String>, TreeError> {
    if payload.is_empty() {
        return Ok(Vec::new());
    }
    let parsed = files::parse_path(payload);
    if parsed.desync.is_some() {
        return Err(TreeError::MalformedPath(
            "the declared count, the declared lengths and the block length do not agree",
        ));
    }
    check_path_shape(&parsed.components)?;
    match files::build_path(&parsed.components) {
        Ok(again) if again == payload => {}
        _ => {
            return Err(TreeError::MalformedPath(
                "the block does not re-encode to the bytes it arrived as",
            ))
        }
    }
    for (index, c) in parsed.components.iter().enumerate() {
        check_component(index, c)?;
    }
    Ok(parsed.components)
}

// ===========================================================================
// derived strings and times
// ===========================================================================

/// The extension of a name, lowercased, or `""`.
///
/// A leading dot is not an extension: `.bashrc` has none. Byte lengths are used
/// throughout, because that is what the wire's length fields count.
fn extension_of(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 => name.get(i + 1..).unwrap_or("").to_lowercase(),
        _ => String::new(),
    }
}

/// The 413's mime string (§7.4).
///
/// A media type where the table has one — a live 1.620 server's 413 for
/// `hello.txt` said `text/plain` (`captures/real-413.bin`) and ours is byte
/// for byte the same — and the extension-derived `exttype/<ext>` where it does
/// not.
///
/// **The fallback is measured, and it corrects this comment.** What stood here
/// said a 413's mime is *always* "a real media type" while a listing's string 2
/// follows the extension, and this table fell back to [`DEFAULT_MIME`] on that
/// reading. It is wrong. Downloading a file whose extension the table does not
/// know, from the vendor's own server, answers **`exttype/bin`** where we
/// answered `application/octet-stream`; for `.txt` both answer `text/plain`,
/// byte-identical. So the vendor keeps *one* table and falls through it to the
/// derived tag, which is also what `impl/kdxsrv` does — the §7 F-2 split is in
/// what the table holds, not in what happens when it holds nothing.
///
/// It still is not [`type_tag`], and calling that from here would be wrong:
/// §6.3 suppresses the tag on a partial upload and answers `"folder"` for a
/// container, and a 413 describes neither — it is only ever sent for a file
/// this server has already opened. The derivation is spelled out here instead.
///
/// **A name with no extension keeps [`DEFAULT_MIME`], and that arm is now
/// known to be wrong rather than merely unevidenced.** What stood here said
/// *"no capture covers that case"*; one probe covers it. A stock 1.620 vendor
/// server was run locally over a share of test names and asked for each of
/// them with a 412 (`captures/rust4/frame_dump.py`, which prints the 413 that
/// comes back):
///
/// | name | the vendor's 413 mime | ours |
/// |---|---|---|
/// | `README`, `Makefile` | `data` | `application/octet-stream` |
/// | `a.abc` | `exttype/abc` | `exttype/abc` |
/// | `b.abcd` | `data` | `exttype/abcd` |
/// | `c.jpg`, `d.jpeg` | `image/jpeg`, `data` | `image/jpeg`, `image/jpeg` |
/// | `g.htm`, `h.html` | `text/html`, `data` | `text/html`, `text/html` |
/// | `doc.pdf`, `data.zip` | `app/pdf`, `archive/zip` | `application/pdf`, `application/zip` |
/// | `prog.c` | `text/source` | `text/x-c` |
/// | `notes.md`, `app.log`, `style.css` | `exttype/md`, `exttype/log`, `exttype/css` | `text/plain`, `text/plain`, `text/css` |
///
/// Two rules fall out of that and neither is in this function. The vendor's
/// fallback for a name it cannot type is the literal four bytes **`data`**,
/// not `application/octet-stream` and not `exttype/` with nothing after it.
/// And **its table never looks past a three-character extension**: `.jpg`,
/// `.htm`, `.tif` and `.mpg` are typed where `.jpeg`, `.html`, `.tiff` and
/// `.mpeg` are all `data`, which is the 2004 Mac and DOS convention showing
/// through. [`EXT_TAG_MAX`] is 32 here, so ours tags where the vendor gives up.
///
/// **Nothing moves for it in this round.** It is a 413's worth of bytes on
/// every download, it reaches [`is_text_file`] and through it §6.3's `+0x34`
/// in a listing, and protocol.md carries no row for either rule yet — this
/// file may not add one, and the implementation may not lead the document.
/// This round is §7.4's declared length; the measurement above is in its
/// report so that the row can be written first. What is corrected here and now
/// is the comment: this arm is not unevidenced, it is measured and divergent.
pub fn guess_type(name: &str) -> String {
    let ext = extension_of(name);
    match ext.as_str() {
        "txt" | "md" | "log" => "text/plain".to_string(),
        "htm" | "html" => "text/html".to_string(),
        "css" => "text/css".to_string(),
        "png" => "image/png".to_string(),
        "gif" => "image/gif".to_string(),
        "jpg" | "jpeg" => "image/jpeg".to_string(),
        "pdf" => "application/pdf".to_string(),
        "zip" => "application/zip".to_string(),
        "gz" => "application/gzip".to_string(),
        "mp3" => "audio/mpeg".to_string(),
        "wav" => "audio/wav".to_string(),
        "mp4" => "video/mp4".to_string(),
        "py" => "text/x-python".to_string(),
        "c" => "text/x-c".to_string(),
        // Ours, and the same ceiling [`type_tag`] uses: the mime's length is a
        // `u8` on the wire and a 200-byte "extension" is not a type. Only the
        // encoder's cap stands between that and a truncated length byte, which
        // is a parser-confusion primitive rather than a cosmetic bug.
        _ if ext.is_empty() || ext.len() > EXT_TAG_MAX => DEFAULT_MIME.to_string(),
        _ => format!("exttype/{ext}"),
    }
}

/// The §6.3 string-2 type tag: `exttype/<ext>` for a file with an extension,
/// `"folder"` for a container in a 410, empty otherwise.
///
/// A partial upload gets no tag: §6.3's own capture lists `big.bin.prt` with
/// string 2 absent while the two completed files carry `exttype/bin`, so the tag
/// follows a *settled* type rather than merely a suffix.
pub fn type_tag(name: &str, is_folder: bool) -> String {
    if is_folder {
        return "folder".to_string();
    }
    if name.ends_with(PART_SUFFIX) || name.ends_with(VENDOR_PART_SUFFIX) {
        return String::new();
    }
    let ext = extension_of(name);
    if ext.is_empty() || ext.len() > EXT_TAG_MAX {
        return String::new();
    }
    format!("exttype/{ext}")
}

/// A filesystem time as a §6.3 KDX timestamp: **milliseconds since 1900-01-01
/// UTC**.
///
/// Seconds, or a 1904 Mac epoch, put every date in February 1900 — which is
/// exactly what the vendor client displayed when this was wrong
/// (`impl/kdxsrv/files.py`). Clamps rather than panicking on a pre-1970 or
/// absurd mtime: `unix_ms_to_kdx` saturates at 0, the protocol's "no timestamp".
pub fn to_kdx_time(t: SystemTime) -> u64 {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => unix_ms_to_kdx(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)),
        Err(e) => unix_ms_to_kdx(
            i64::try_from(e.duration().as_millis())
                .unwrap_or(i64::MAX)
                .saturating_neg(),
        ),
    }
}

/// The bracketed folder type at the end of a name: `"UL"` from
/// `"Uploads [UL]"`, `""` from anything else.
///
/// The same convention §7.8 uses to link a Folder Access item to a folder, and
/// §7.3's stock folders are named for it.
fn bracket_tag(name: &str) -> &str {
    if !name.ends_with(']') {
        return "";
    }
    let Some(open) = name.rfind('[') else {
        return "";
    };
    // ']' is one ASCII byte, so `len - 1` is a character boundary, and `open + 1`
    // is one too because '[' is also one byte.
    let close = name.len().saturating_sub(1);
    if open + 1 > close {
        return "";
    }
    name.get(open + 1..close).unwrap_or("")
}

/// `+0x34` on a file whose type the server cannot name.
///
/// **§6.3's table and §7.3's table both told the truth.** §6.3 says *"0 on
/// files"* and §7.3 says `0x10`, and `kdx-net` wrote §6.3's off as stale —
/// because the two were read from two different captures. §7.3's is
/// `captures/real-401.bin`, whose only file is `hello.txt`; §6.3's is the
/// 292-byte walk over `small.bin`, `mid.bin` and `big.bin.prt`. The byte is not
/// constant: it is the **kind** the server has settled on, and 0x10 is the one
/// for text. The tag follows it — §6.3's binaries carry `exttype/bin` as string
/// 2 and §7.3's text file carries no string 2 at all, which is where §7.3's
/// *"a listing carries no type string"* came from.
///
/// Seen a third time, against the vendor directly: its 401 for `blob.bin`
/// carries `exttype/bin` with `0x00` while `readme.txt` carries no tag with
/// `0x10`. Ours sent `0x10` for both, and the client drew a text document for
/// the binary instead of a blank sheet.
///
/// **Where the inference was, and what a probe did to it.** What stood here
/// said *"three captures pin two values on two kinds of file — text and
/// unknown binary — and nothing pins a third"*, and that a capture pinning an
/// image's number *"adds an arm to [`is_text_file`]'s caller and changes
/// nothing else"*. Both are now known to be wrong. One 401 from a stock 1.620
/// vendor server over a folder of 30 test names pins **thirteen** values, and
/// the field is plainly a **type code** and not a two-way flag:
///
/// | name | vendor `+0x34` | vendor string 2 | ours |
/// |---|---|---|---|
/// | `readme.txt`, `j.txt` | `0x10` | — | `0x10`, — |
/// | `prog.c` | `0x11` | — | `0x10`, — |
/// | `g.htm` | `0x12` | — | `0x10`, — |
/// | `c.jpg` | `0x1f` | — | `0x00`, `exttype/jpg` |
/// | `e.tif` | `0x20` | — | `0x00`, `exttype/tif` |
/// | `pic.png` | `0x23` | — | `0x00`, `exttype/png` |
/// | `sound.wav` | `0x29` | — | `0x00`, `exttype/wav` |
/// | `song.mp3` | `0x2c` | — | `0x00`, `exttype/mp3` |
/// | `l.mpg` | `0x33` | — | `0x00`, `exttype/mpg` |
/// | `movie.mp4` | `0x36` | — | `0x00`, `exttype/mp4` |
/// | `data.zip` | `0x3d` | — | `0x00`, `exttype/zip` |
/// | `doc.pdf` | `0x4b` | — | `0x00`, `exttype/pdf` |
/// | `blob.bin`, `a.abc` | `0x00` | `exttype/bin`, `exttype/abc` | the same |
/// | `notes.md`, `style.css`, `code.py`, `app.log` | `0x00` | `exttype/md `, `exttype/css`, `exttype/py `, `exttype/log` | `0x10`, — |
/// | `README`, `Makefile`, `b.abcd`, `d.jpeg`, `h.html`, `i.text` | `0x01` | — | `0x00`, `exttype/…` or — |
///
/// So the vendor has **two** "no type" codes where this file assumed one:
/// `0x00` is *"an extension of three characters or fewer that my table does
/// not name"* and carries `exttype/<ext>` as string 2, and `0x01` is *"no
/// usable extension at all"* — none, or one of four characters or more — and
/// carries no string. That is the same three-character cut-off [`guess_type`]
/// records, and the tag is **space-padded to three**: `exttype/md ` and
/// `exttype/py ` are eleven bytes each on the wire, as `exttype/bin` is.
///
/// [`SUBTYPE_UNTYPED_FILE`] stays `0x00` and nothing else moves in this round:
/// this is §6.3 record bytes on every listing, it is a table of a dozen type
/// codes rather than one arm, protocol.md has no row for any of it, and this
/// file may not add one. The round's report carries the measurement so the
/// rows can be written first. The comment is what is corrected here: the value
/// is *measured and divergent*, not unpinned.
pub const SUBTYPE_UNTYPED_FILE: u8 = 0x00;

/// Which reply a described item is going into.
///
/// It is not decoration: §6.3's `+0x34` and its string 2 differ between the
/// two, and nothing else does. See [`SUBTYPE_UNTYPED_FILE`].
///
/// # Neither half of this reaches the wire from here alone
///
/// Said plainly because a reader will otherwise check a capture and find
/// nothing moved:
///
/// * the **subtype** is rewritten by the encoder. `kdx_net::files`'
///   `build_record_head` maps a subtype of 0 on a file to `SUBTYPE_FILE`,
///   because 0 was believed to be §6.3's stale claim rather than a value.
///   Until that coercion learns the difference between "the caller left it
///   unset" and "the caller means untyped", a listing still carries `0x10`.
/// * the **tag** is dropped by the framing. `session.rs` answers a 401 with
///   `files::build_file_list`, which suppresses string 2 on every entry;
///   `files::build_file_list_tagged` is the one that carries it, and it copies
///   `type_tag` through unchanged, which is exactly what this produces.
///
/// This side is made right first so that the two changes together land on the
/// vendor's bytes rather than half of them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RecordForm {
    /// A 401 File List record (§6.3).
    Listing,
    /// A 410 File/Folder Info record (§7.3).
    Info,
}

/// Does the server have a **text** type for this name?
///
/// The one kind **this port** has a number for — and no longer the one kind
/// anybody has a number for. What stood here said a second kind would need a
/// capture; [`SUBTYPE_UNTYPED_FILE`] now carries the probe that pins a dozen
/// of them, the image number this comment was waiting on among them. Until
/// protocol.md carries that table this stays a two-way split, which is why the
/// text arm is the only arm here.
///
/// Read off [`guess_type`] so that the mime table stays the only type table.
/// It is *ours*, and measurably not the vendor's: `.md`, `.css`, `.py` and
/// `.log` are text here and are all `0x00` with an `exttype/` tag there, while
/// `.c` and `.htm` — text to both — carry `0x11` and `0x12` rather than
/// `0x10`.
fn is_text_file(name: &str) -> bool {
    guess_type(name).starts_with("text/")
}

/// The §6.3 string 2 a **listing** carries: the extension tag on a file with no
/// settled kind, and nothing on one that has a kind (see
/// [`SUBTYPE_UNTYPED_FILE`]) or on a container.
///
/// A 410 is a different question and keeps [`type_tag`], which is the tag on
/// *any* file with an extension: §7.3's Info record is where a type string
/// belongs, and no finding says its bytes should move.
fn listing_type_tag(name: &str) -> String {
    if is_text_file(name) {
        return String::new();
    }
    type_tag(name, false)
}

/// `+0x34` (§7.3's table, `captures/real-401.bin`).
///
/// `impl/kdxsrv` always sends **3** for a folder, so its `Uploads [UL]` and
/// `Admin Dropbox [DB]` do not carry the uploads and drop-box subtypes the
/// vendor gives them (§7 F-3). Deriving it from the bracketed tag is cheap,
/// matches the vendor, and reuses the convention §7.8 already relies on.
///
/// On a **file** it is the settled kind, and only in a listing: 0x10 for text,
/// [`SUBTYPE_UNTYPED_FILE`] for everything else. A 410 keeps [`SUBTYPE_FILE`]
/// unconditionally, because that is what it sends today and no finding says
/// otherwise.
fn subtype_of(name: &str, is_folder: bool, form: RecordForm) -> u8 {
    if !is_folder {
        return match form {
            RecordForm::Info => SUBTYPE_FILE,
            RecordForm::Listing if is_text_file(name) => SUBTYPE_FILE,
            RecordForm::Listing => SUBTYPE_UNTYPED_FILE,
        };
    }
    match bracket_tag(name) {
        "UL" => SUBTYPE_UPLOADS,
        "DB" => SUBTYPE_DROP_BOX,
        _ => SUBTYPE_PLAIN_FOLDER,
    }
}

/// `+0x20` (§6.3).
///
/// The server's own share folders send `0x01000002` and an ordinary folder
/// sends `2`; the high bits are the only thing that distinguishes them. Ours are
/// the two top-level [`STOCK_FOLDERS`], so they get the share word and nothing
/// else does.
fn kind_word(name: &str, is_folder: bool, depth: usize) -> u32 {
    if !is_folder {
        return KIND_FILE;
    }
    if depth == 1 && STOCK_FOLDERS.contains(&name) {
        KIND_SHARE_FOLDER
    } else {
        KIND_FOLDER
    }
}

// ===========================================================================
// folder access, the read side (§7.8)
// ===========================================================================

/// The §7.8 item governing a path **as the client spelled it**: the item whose
/// name equals the top component or its bracketed tag (`UL` governs
/// `Uploads [UL]`), else `[Default]`.
///
/// Matching on the name is §7.8's own rule, not a convenience: *"a folder is
/// linked to an item by putting the item name in square brackets at the end of
/// the folder name"*, which is what the stock `Uploads [UL]` and
/// `Admin Dropbox [DB]` do. The record's `folder_id` is the same link seen from
/// the other end — §6.3 confirms it is the id a 401 carries at `+0x30`, and
/// [`Tree::top_id`] reads it back out — but an id is not addressable from a
/// §7.3 path, so the name is the only thing a *request* can be matched on.
///
/// # This is not a permission decision, and must not be used as one
///
/// It compares the **spelling that arrived on the wire**, and a spelling is not
/// where a path lands. Every spelling the filesystem accepts and this
/// comparison does not falls through to `[Default]`, whose stock mask grants
/// `see_folder | see_folder_content | read_files` to every class:
///
/// * `admin dropbox [db]` on APFS, NTFS, exFAT, SMB or ext4 with casefold —
///   demonstrated end to end as a Guest against this server, listing and then
///   downloading a file out of the drop box;
/// * the same name spelled NFD instead of NFC, for any non-ASCII folder;
/// * an alias — `Tree::resolve`'s own note says §7.3's 403 Create Alias is
///   `os.symlink` and that aliases legitimately live inside a share — pointing
///   at a governed folder under any name at all.
///
/// [`Tree::governing_item`] is the one that decides by where a path **lands**,
/// and it is what every gate must call. This is kept for the one question that
/// really is about a name: which item a folder is *named for*, for §6.3's
/// `+0x30`.
pub fn folder_access_for<'a>(
    items: &'a [FolderAccessItem],
    path: &[String],
) -> Option<&'a FolderAccessItem> {
    let top = path.first().map(String::as_str).unwrap_or("");
    linked_access_item(items, top).or_else(|| items.iter().find(|i| i.name == DEFAULT_ACCESS_ITEM))
}

/// What two spellings of one path have in common: the file they name.
///
/// `(device, inode)`, which is how Unix answers "are these the same file" —
/// and the only thing that survives a filesystem folding case or normalising
/// Unicode on the way to the disk, because `realpath(3)` does neither. macOS
/// on APFS and Linux with a casefolded ext4 are exactly that case.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct DiskId(u64, u64);

#[cfg(unix)]
fn disk_id(md: &fs::Metadata) -> Option<DiskId> {
    use std::os::unix::fs::MetadataExt;
    Some(DiskId(md.dev(), md.ino()))
}

/// `None`, and on Windows that is not a gap.
///
/// Windows has the same pair — the volume serial and the file index — and
/// `std` has not stabilised either (`windows_by_handle`, open since 2019), so
/// reaching for them would mean a nightly compiler for a port whose whole point
/// is a single binary with no runtime.
///
/// It costs nothing there. `fs::canonicalize` on Windows opens the file and
/// asks `GetFinalPathNameByHandleW` for its final path, which comes back in the
/// **on-disk spelling** — case corrected, links followed. So the canonical path
/// *is* the identity on Windows, and [`Tree::item_at`]'s fallback comparison is
/// exact there. It is macOS and Linux that need the inode pair, because
/// `realpath` returns the spelling it was handed.
#[cfg(not(unix))]
fn disk_id(_md: &fs::Metadata) -> Option<DiskId> {
    None
}

impl Tree {
    /// Where a §7.3 path really **lands**: the top-level directory inside the
    /// share that holds it, or `None` when it lands on the share root itself.
    ///
    /// `canonicalize` resolves every symlink and every `.`/`..` the component
    /// check would already have refused, so the first component of the result
    /// is the folder the request is *in*, whatever it was called on the way.
    ///
    /// **The deepest existing ancestor, not the path itself.** `canonicalize`
    /// needs the path to exist, and a gate that failed on a name that is not
    /// there would answer `1/20` where this server answers `3/103` today — a
    /// wire change nothing asked for, and a worse error for an honest client.
    /// Popping one component at a time is exact rather than approximate: what
    /// does not exist cannot be a symlink, and every remaining component has
    /// been through [`check_component`], so nothing that is left can move the
    /// landing anywhere.
    fn landing(&self, path: &[String]) -> Result<Option<PathBuf>, TreeError> {
        check_path_shape(path)?;
        for (index, c) in path.iter().enumerate() {
            check_component(index, c)?;
        }
        // At most MAX_PATH_COMPONENTS + 1 turns, one `canonicalize` each, and
        // one turn in the ordinary case where the whole path is there.
        let mut depth = path.len();
        let real = loop {
            let mut candidate = self.root.clone();
            for c in path.iter().take(depth) {
                candidate.push(c);
            }
            match fs::canonicalize(&candidate) {
                Ok(r) => break r,
                Err(e) if e.kind() == ErrorKind::NotFound && depth > 0 => {
                    depth = depth.saturating_sub(1);
                }
                // Depth 0 is the share root: if that cannot be canonicalised
                // the share is gone, and no request can be placed against it.
                Err(e) => return Err(TreeError::from(e)),
            }
        };
        if real != self.root && !real.starts_with(&self.root) {
            return Err(TreeError::Escapes);
        }
        let Ok(rel) = real.strip_prefix(&self.root) else {
            return Ok(None);
        };
        match rel.components().next() {
            // The root itself: no top-level folder governs it.
            None => Ok(None),
            Some(std::path::Component::Normal(name)) => Ok(Some(self.root.join(name))),
            // A canonical path inside the root cannot begin with a root, a
            // prefix or a `..`. Refused rather than guessed at: this is the
            // security boundary and "cannot happen" is a claim about today.
            Some(_) => Err(TreeError::Escapes),
        }
    }

    /// The §7.8 item linked to the top-level folder at `landed`, if any.
    ///
    /// **What is compared, and why it is enough.** The share root is read once
    /// and only its entries whose *on-disk* name names an item are considered —
    /// two or three of them on a stock server, and the test is a string
    /// comparison, so the scan costs one `read_dir` and a `stat` per linked
    /// folder. Each candidate is compared to `landed` by
    /// **[`DiskId`], not by name**:
    ///
    /// * on a **case-insensitive or normalising volume** — APFS, NTFS, exFAT,
    ///   SMB, ext4 with casefold — `admin dropbox [db]` and the NFD spelling of
    ///   a non-ASCII name open the same directory as the name the operator
    ///   gave it, so they carry the same `(device, inode)` and match the item.
    ///   Comparing paths cannot do this: `fs::canonicalize` resolves symlinks
    ///   but does **not** correct case on macOS, so a resolved path still
    ///   carries the caller's spelling.
    /// * for an **alias**, `landed` is already the canonical target — the
    ///   symlink was resolved before we got here — so a link called `mailbox`
    ///   pointing at `Admin Dropbox [DB]` is the drop box's own inode and is
    ///   governed by `DB`. Under the old name comparison it was `[Default]`.
    ///
    /// What it does not cover, stated rather than hidden: a **bind mount** of a
    /// governed folder elsewhere in the share carries a different `st_dev` on
    /// some systems and would read as a different folder. That is a local
    /// operator action, and this module's header already says a local writer
    /// defeats every check in it.
    ///
    /// Where [`disk_id`] has nothing to say — everywhere that is not Unix — the
    /// comparison falls back to canonical paths. On **Windows** that is exact,
    /// because `canonicalize` there returns the on-disk spelling with the case
    /// corrected; anywhere else it catches an alias and not a folded spelling,
    /// and the fallback says so rather than pretending otherwise.
    fn item_at<'a>(
        &self,
        items: &'a [FolderAccessItem],
        landed: &Path,
    ) -> Option<&'a FolderAccessItem> {
        let want = fs::metadata(landed).ok().and_then(|md| disk_id(&md));
        let Ok(entries) = fs::read_dir(&self.root) else {
            return None;
        };
        for entry in entries.flatten() {
            // Not `to_string_lossy`: a name we cannot read exactly is a name we
            // cannot compare exactly.
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            let Some(item) = linked_access_item(items, &name) else {
                continue;
            };
            let candidate = self.root.join(&name);
            let same = match (
                want,
                fs::metadata(&candidate).ok().and_then(|md| disk_id(&md)),
            ) {
                (Some(a), Some(b)) => a == b,
                _ => fs::canonicalize(&candidate).map(|c| c == landed).unwrap_or(false),
            };
            if same {
                return Some(item);
            }
        }
        None
    }

    /// The §7.8 item that governs a request path, chosen by **where the path
    /// lands** rather than by what the client called it.
    ///
    /// Resolve first ([`Tree::landing`]), then match the top-level directory it
    /// landed in against each ACL-linked folder's real location
    /// ([`Tree::item_at`]), then fall back to `[Default]` — which now means
    /// *"this really is not inside a governed folder"* instead of *"we did not
    /// recognise the spelling"*.
    ///
    /// **What was wrong before.** The item was picked by String equality
    /// against `path[0]`, so any spelling the filesystem accepted and the
    /// comparison did not fell through to `[Default]`, whose stock mask grants
    /// `see_folder | see_folder_content | read_files` to every class. Proven
    /// end to end as a Guest on a stock share: `400 'admin dropbox [db]'`
    /// listed the drop box, `409` gave the size of a file inside it and a 412
    /// downloaded its contents byte for byte, while the exactly-spelled
    /// `'Admin Dropbox [DB]'` was correctly refused with `401`/`0 entries`. A
    /// symlink called `mailbox` did the same on a case-sensitive volume, which
    /// is why folding the name would not have been a fix.
    ///
    /// `Ok(None)` keeps [`folder_access_for`]'s meaning: no item governs this
    /// path at all, which [`Tree::folder_mask_at`] reads as [`FULL_ACCESS`]
    /// because an unadministered share is unconstrained.
    pub fn governing_item<'a>(
        &self,
        items: &'a [FolderAccessItem],
        path: &[String],
    ) -> Result<Option<&'a FolderAccessItem>, TreeError> {
        let landed = self.landing(path)?;
        let linked = landed.as_deref().and_then(|l| self.item_at(items, l));
        Ok(linked.or_else(|| items.iter().find(|i| i.name == DEFAULT_ACCESS_ITEM)))
    }

    /// [`folder_mask`], decided by where the path lands.
    pub fn folder_mask_at(
        &self,
        items: &[FolderAccessItem],
        class_id: ClassId,
        path: &[String],
    ) -> Result<u32, TreeError> {
        Ok(match self.governing_item(items, path)? {
            Some(item) => item.mask_for_class(class_id),
            None => FULL_ACCESS,
        })
    }

    /// [`may_in_folder`], decided by where the path lands. **This is the gate**;
    /// the free function is the one that reads a spelling.
    ///
    /// The two early returns are the same rules the free function states — an
    /// administrator is not subject to the folder ACL, and a privilege name
    /// this port cannot place is not a denial — and they come first so that
    /// neither costs a syscall.
    pub fn may_in(
        &self,
        items: &[FolderAccessItem],
        admin: bool,
        class_id: ClassId,
        path: &[String],
        privilege: &str,
    ) -> Result<bool, TreeError> {
        if admin {
            return Ok(true);
        }
        if !privileges::FOLDER_PRIVILEGES.contains(&privilege) {
            return Ok(true);
        }
        let mask = self.folder_mask_at(items, class_id, path)?;
        Ok(privileges::folder_allows(mask, privilege))
    }

    /// [`visible_items`], decided by where each entry lands.
    ///
    /// A child folder is asked about by its own path, so an alias inside a
    /// listing is judged by the folder it points at rather than by its name.
    /// A child that cannot be placed — it vanished between the `read_dir` and
    /// here, or its target escapes — is dropped rather than shown: `list`
    /// already drops an escaping alias for the same reason, which is that
    /// advertising it leaks its target's size and date for nothing.
    ///
    /// It costs a resolve per child *folder*, which is why the caller that
    /// wants a whole listing calls this once and not [`Tree::may_in`] in a loop
    /// of its own.
    pub fn visible_in(
        &self,
        items: &[FolderAccessItem],
        admin: bool,
        class_id: ClassId,
        path: &[String],
        list: Vec<FileItem>,
    ) -> Result<Vec<FileItem>, TreeError> {
        if admin {
            return Ok(list);
        }
        if !self.may_in(items, admin, class_id, path, "see_folder_content")? {
            // Everything, when `see_folder_content` is clear — that is what
            // makes a drop box a drop box: files may go in and the folder
            // cannot be read back.
            return Ok(Vec::new());
        }
        let mut child: Vec<String> = Vec::with_capacity(path.len().saturating_add(1));
        let mut out: Vec<FileItem> = Vec::with_capacity(list.len());
        for item in list {
            if !item.is_folder() {
                out.push(item);
                continue;
            }
            child.clear();
            child.extend_from_slice(path);
            child.push(item.name.clone());
            if self
                .may_in(items, admin, class_id, &child, "see_folder")
                .unwrap_or(false)
            {
                out.push(item);
            }
        }
        Ok(out)
    }
}

/// The §7.8 item a folder is **named for**, if any.
///
/// Split out of [`folder_access_for`] because two callers ask two different
/// questions of one rule and neither may spell the rule a second way:
/// [`folder_access_for`] wants the item that *governs* a path and falls back to
/// `[Default]` when nothing names it, while [`Tree::top_id`] wants to know
/// whether an item names this folder **at all** — §6.3's `+0x30` is 0 exactly
/// when none does, and `[Default]` names nothing.
fn linked_access_item<'a>(
    items: &'a [FolderAccessItem],
    top: &str,
) -> Option<&'a FolderAccessItem> {
    let tag = bracket_tag(top);
    items.iter().find(|i| {
        i.name != DEFAULT_ACCESS_ITEM && (i.name == top || (!tag.is_empty() && i.name == tag))
    })
}

/// The §7.8 privilege mask this account class has over this path, **by
/// spelling**. [`Tree::folder_mask_at`] is the one that decides by where the
/// path lands, and it is the one a gate must use — see [`folder_access_for`].
///
/// No item at all means [`FULL_ACCESS`]: an unadministered share is
/// unconstrained, which is `impl/kdxsrv`'s rule and the only one that does not
/// lock an operator out of a server they have not configured.
///
/// A class id past the table's 32 slots gets **0**, where `impl/kdxsrv` falls
/// back to the `[Owner]` mask. That fallback is a privilege escalation: an
/// account whose class id is out of range would inherit owner rights. §7.8's
/// table is 32 slots wide and nothing outside it is addressable, so an
/// out-of-range class is a bug in the account store and must not be answered
/// with more access than the table grants.
pub fn folder_mask(items: &[FolderAccessItem], class_id: ClassId, path: &[String]) -> u32 {
    match folder_access_for(items, path) {
        Some(item) => item.mask_for_class(class_id),
        None => FULL_ACCESS,
    }
}

/// May this account do `privilege` in this folder, **judged by the spelling of
/// the path**?
///
/// **Prefer [`Tree::may_in`].** This one asks [`folder_access_for`], which
/// compares the name that arrived on the wire, and every spelling the
/// filesystem accepts and that comparison does not lands on `[Default]` — a
/// demonstrated bypass of the §7.8 ACL on any case-insensitive or normalising
/// volume, and through any alias.
///
/// **Nothing in the server gates on it any more**: `main.rs`'s 400 and 409 ask
/// [`Tree::may_in`] and [`Tree::visible_in`], and `serve_download` asks
/// [`Tree::folder_mask_at`]. It is kept because the weaker rule needs a name
/// that a test can pin — both this file and `main.rs` assert what it answers,
/// so neither fix can pass vacuously — and deleting it would leave the two
/// tests asserting nothing.
///
/// Administrators are not subject to the folder ACL, for the same reason they
/// are not subject to the §7.5 class bitmap: the bits that gate *administration*
/// are not mapped, so the flag remains the gate.
///
/// A privilege name this port cannot place returns `true`. A gate we cannot read
/// must not silently forbid something nobody forbade — the same rule
/// `privileges::has` follows for the account bitmap.
pub fn may_in_folder(
    items: &[FolderAccessItem],
    admin: bool,
    class_id: ClassId,
    path: &[String],
    privilege: &str,
) -> bool {
    if admin {
        return true;
    }
    if !privileges::FOLDER_PRIVILEGES.contains(&privilege) {
        return true;
    }
    privileges::folder_allows(folder_mask(items, class_id, path), privilege)
}

/// Drop what this account may not see, **judged by the spelling of the path**.
///
/// [`Tree::visible_in`] is the same rule decided by where each entry lands, and
/// carries the reasoning; see [`may_in_folder`] for why both exist.
///
/// Everything, when `see_folder_content` is clear — that is what makes a drop
/// box a drop box: files may go in and the folder cannot be read back. Then any
/// child *folder* whose own `see_folder` is clear.
pub fn visible_items(
    items: &[FolderAccessItem],
    admin: bool,
    class_id: ClassId,
    path: &[String],
    list: Vec<FileItem>,
) -> Vec<FileItem> {
    if admin {
        return list;
    }
    if !may_in_folder(items, admin, class_id, path, "see_folder_content") {
        return Vec::new();
    }
    let mut child: Vec<String> = Vec::with_capacity(path.len().saturating_add(1));
    list.into_iter()
        .filter(|item| {
            if !item.is_folder() {
                return true;
            }
            child.clear();
            child.extend_from_slice(path);
            child.push(item.name.clone());
            may_in_folder(items, admin, class_id, &child, "see_folder")
        })
        .collect()
}

// ===========================================================================
// the control-connection handlers — deleted, deliberately
// ===========================================================================
//
// This module used to carry `on_get_file_list`, `on_get_file_info`, a
// `Requester` borrow struct and a `refuse` helper: a second, complete
// implementation of 400 and 409 that framed its own replies. **Nothing ever
// called them.** The session loop dispatches 400/409 to `session.rs`, which
// returns *data* through the `session::FileService` seam and frames the reply
// itself, and `main.rs`'s `Share` adapter implements that seam out of the
// pieces below — `Tree::list`, `Tree::info`, `may_in_folder`, `visible_items`.
//
// Two implementations of one rule is how they drift, and these two had already
// drifted where it shows **on the wire**: the dead pair answered a 401 with
// `build_file_list_tagged` (string 2 present, which §6.3's own capture
// arithmetic says a real 1.620 listing carries) while the live path answers
// with `build_file_list` (tagless). No reader could tell which bytes this
// server actually sends without tracing the call graph, and a security fix
// applied to the wrong copy would have looked like a fix and changed nothing —
// which is exactly what happened to the §7.8 gate on the dead 409.
//
// So the pair is gone rather than fixed. What was load-bearing in it lives on
// as pieces the live path calls, and what was *only* in it is named here so
// that it is not silently lost:
//
//   * the strict path decode is `request_path`, which `session.rs` now calls
//     in place of `files::parse_path_strict` — only `request_path` checks that
//     the block re-encodes to the bytes it arrived as (§5.2);
//   * the §7.10 codes for a refusal are `TreeError::wire_code`;
//   * a reply too large to frame became a `1/20` rather than silence, so the
//     client fails instead of waiting on *"Waiting for list…"* forever;
//     `session.rs`'s `Responder` owns that decision now;
//   * the §7.8 gate for a 409 is the file's **parent** and
//     `see_folder_content` there, the same rule `serve_download` states below.
//     The dead copy asked `see_folder` about the item's own path, which reads
//     a drop box back one known filename at a time.
//
// Making `files_srv` the handler instead — the other way to end the
// duplication — is a change to `session.rs` and `main.rs`, not to this file.

// ===========================================================================
// the transfer connection (§7.4)
// ===========================================================================

/// What the handshake learned about a transfer link: which session owns it.
///
/// **Carried on the connection, never on shared server state.** `impl/kdxsrv`'s
/// `Server._key_for` writes `self._pending_transfer = user` while looking the
/// key up and `Server._session` reads it back *after* the handshake to decide
/// whose privileges to enforce. Two transfer connections handshaking at once
/// overwrite each other, so connection A can end up enforcing user B's
/// privileges. The key is still correct — it came back through `shake.run` — so
/// this is not key confusion but **privilege confusion**, and a low-privilege
/// account can trigger it by opening a transfer link at the same moment as an
/// administrator (§6 N-1, F-8). Moving the binding onto the connection makes it
/// unrepresentable.
#[derive(Clone)]
pub struct TransferBinding {
    pub user_id: u32,
    pub login: String,
    pub class_id: ClassId,
    pub admin: bool,
    /// The §7.5 account bitmap of the class this session logged in under.
    /// Download is byte 1 bit `0x20` (§7.4's "+0x45").
    pub class_bitmap: [u8; privileges::PERM_LEN],
}

impl fmt::Debug for TransferBinding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TransferBinding")
            .field("user_id", &self.user_id)
            .field("login", &self.login)
            .field("admin", &self.admin)
            .finish_non_exhaustive()
    }
}

/// Why a transfer link stopped.
#[derive(Debug)]
pub enum ServeError {
    Conn(ConnError),
    Tree(TreeError),
    /// The peer was told `1/20` and the link is finished.
    Denied(&'static str),
    /// §7.4's own encoders refused: a file too large for one 414's length
    /// field, or a data run that came up short of what its header promised.
    /// See [`send_file_body`].
    File(files::FileError),
    /// The link was dropped **before it was read from**, because this session
    /// or this server already has as many transfer links open as it serves.
    /// Nothing is sent: see [`serve_transfer`].
    TooManyLinks { user_id: u32 },
}

impl fmt::Display for ServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Conn(e) => write!(f, "{e}"),
            Self::Tree(e) => write!(f, "{e}"),
            Self::Denied(why) => write!(f, "refused: {why}"),
            Self::File(e) => write!(f, "{e}"),
            Self::TooManyLinks { user_id } => write!(
                f,
                "refused: user {user_id} is at the {MAX_TRANSFERS_PER_SESSION}-link \
                 per-session cap, or the server is at its {MAX_TRANSFERS_TOTAL}"
            ),
        }
    }
}

impl std::error::Error for ServeError {}

impl From<ConnError> for ServeError {
    fn from(e: ConnError) -> Self {
        Self::Conn(e)
    }
}

impl From<TreeError> for ServeError {
    fn from(e: TreeError) -> Self {
        Self::Tree(e)
    }
}

impl From<files::FileError> for ServeError {
    fn from(e: files::FileError) -> Self {
        Self::File(e)
    }
}

/// The §7.4 transfer links running right now, as `(user id, count)`.
///
/// **A `static`, and it has to be.** The link's thread is spawned in `main.rs`
/// before this module ever sees it, and nothing on the way carries a place to
/// count — `TransferBinding` is per connection by design (it is what fixed the
/// privilege confusion described on it) and `ServerState`'s roster does not
/// know about transfer links at all. `main.rs` says as much where it explains
/// why its handshake gate is not the place: *"a cap on concurrent transfers is
/// a real thing to want, and it belongs where transfers are served"*.
///
/// The table holds one row per session that is transferring and rows are
/// removed as they empty, so it is bounded by [`MAX_TRANSFERS_TOTAL`].
static TRANSFERS: Mutex<Vec<(u32, usize)>> = Mutex::new(Vec::new());

/// One counted transfer link. Releasing it is [`Drop`]'s job, so no early
/// return, no `?` and no panic can leak a slot.
struct TransferSlot<'a> {
    live: &'a Mutex<Vec<(u32, usize)>>,
    user_id: u32,
}

impl<'a> TransferSlot<'a> {
    /// Take a slot, or `None` when either cap is already reached.
    ///
    /// The caps are parameters and the table is borrowed rather than reached
    /// for, so the arithmetic is testable without touching the process-wide
    /// counter every other test in this file shares.
    fn acquire(
        live: &'a Mutex<Vec<(u32, usize)>>,
        user_id: u32,
        per_session: usize,
        total: usize,
    ) -> Option<TransferSlot<'a>> {
        let mut rows = recover(live.lock());
        let running = rows
            .iter()
            .map(|(_, n)| *n)
            .fold(0usize, usize::saturating_add);
        if running >= total {
            return None;
        }
        match rows.iter_mut().find(|(id, _)| *id == user_id) {
            Some(row) => {
                if row.1 >= per_session {
                    return None;
                }
                row.1 = row.1.saturating_add(1);
            }
            None => rows.push((user_id, 1)),
        }
        drop(rows);
        Some(TransferSlot { live, user_id })
    }
}

impl Drop for TransferSlot<'_> {
    fn drop(&mut self) {
        let mut rows = recover(self.live.lock());
        for row in rows.iter_mut() {
            if row.0 == self.user_id {
                row.1 = row.1.saturating_sub(1);
            }
        }
        // No indexing and no `swap_remove`: a slot released while the server is
        // unwinding must not be able to panic a second time.
        rows.retain(|row| row.1 > 0);
    }
}

/// One transfer connection: read exactly **one** request frame and dispatch it.
///
/// Anything that is not a 412 or a 415 closes the link without a reply. That is
/// what the vendor does and it is deliberate (§6 N-15): the transfer link
/// authenticates by *user id* rather than by login, and letting it carry a 400
/// would make it a second command channel with a weaker credential.
///
/// The timeouts are not decoration. `impl/kdxsrv` passes `None` as the timeout
/// on every server-side read — `sock.settimeout(None)`, fully blocking — so a
/// peer that completes a handshake and then sends nothing pins a thread
/// permanently, and there is no cap on threads either (§6 N-2). A **write**
/// timeout matters just as much: a client that stops reading during a 414 run
/// otherwise blocks `write_all` on a full send buffer forever, which is free
/// thread exhaustion. The *control* connection is different — an idle vendor
/// client is normal there — and keeps its own policy.
///
/// # How many of these there may be
///
/// [`MAX_TRANSFERS_PER_SESSION`] and [`MAX_TRANSFERS_TOTAL`], counted by
/// `TransferSlot`. **Nothing counted them before**: one authenticated session
/// was measured holding 300 links at once — 300 threads and 300 file
/// descriptors, each idle for up to [`TRANSFER_TIMEOUT`] — and the 300 was the
/// tester's loop limit, not this server's.
///
/// A link over the cap is dropped **without a reply**, which is what this
/// function already does with a frame it will not serve: §7.10 has no "server
/// busy" code, an error frame would be a byte on the wire no finding asked
/// for, and the client sees a failed transfer either way. The slot is taken
/// *before* the request frame is read, so an over-cap peer costs one accept and
/// no parse.
///
/// The cap cannot be the whole answer from in here: `main.rs` has already
/// spawned the thread and completed the handshake by the time this runs, so
/// what it bounds is how long those are **held**, not how many are created. A
/// bound on the creating side belongs next to the handshake gate in `main.rs`.
pub fn serve_transfer(
    conn: &mut Conn,
    tree: &Tree,
    acl: &[FolderAccessItem],
    who: &TransferBinding,
) -> Result<(), ServeError> {
    // Held for the whole link and released by `Drop`, whichever way this
    // returns.
    let Some(_slot) = TransferSlot::acquire(
        &TRANSFERS,
        who.user_id,
        MAX_TRANSFERS_PER_SESSION,
        MAX_TRANSFERS_TOTAL,
    ) else {
        return Err(ServeError::TooManyLinks {
            user_id: who.user_id,
        });
    };
    conn.set_read_timeout(Some(TRANSFER_TIMEOUT))?;
    conn.set_write_timeout(Some(TRANSFER_TIMEOUT))?;
    // 64 KiB, not `Conn`'s 64 MiB default: that default is sized for a data
    // frame carrying a whole file, and no *request* this server reads on a
    // transfer link is larger than a path block. A **download** never widens
    // it — the big frame goes the other way, and a write is not measured
    // against this. An **upload** does widen it, but only once it has a number
    // to widen it to: [`serve_upload`] raises the cap to
    // `files::upload_payload_cap(remaining)` after the 415 has said how large
    // the file is, so the request itself is still read under this bound and a
    // peer cannot get a large frame past the server by asking for one.
    conn.set_max_payload(REQUEST_MAX_PAYLOAD);

    let (hdr, body) = conn.read_frame()?;
    // Everything sent from here on is a reply to this frame (§8). `field0` is a
    // plain `u32`; `impl/kdxsrv`'s `hdr.get("field0") or 0` turns a legitimate
    // reference of 0 into 0, which is harmless and is a Python-ism (§6 N-16).
    let reference = hdr.field0;
    match hdr.msgtype {
        files::op::DOWNLOAD => {
            serve_download(conn, tree, acl, who, &body, reference)?;
            Ok(())
        }
        files::op::UPLOAD => {
            serve_upload(conn, tree, acl, who, &body, reference)?;
            Ok(())
        }
        _ => Ok(()),
    }
}

/// The name a half-received upload is parked under, until its terminator
/// arrives (§7.4).
///
/// `.name.part` — **dot-prefixed, which the Python's `name.part` is not**, and
/// that leading dot is the whole point. [`Tree::list`] skips dotfiles and
/// [`check_component`] refuses a component that starts with one, so a partial
/// file here is invisible to a listing *and* unreachable by name: it cannot be
/// downloaded, renamed, moved, aliased or deleted while it is being written.
/// `impl/kdxsrv` writes `name.part`, which is an ordinary visible file — a
/// second client can list it, and download half of a file that is still
/// arriving and get a plausible truncated copy with no indication it is one.
///
/// The vendor's own partial is `name.prt` (§7.4, from the run where a second
/// 417 killed the link and left one behind). Nothing depends on either
/// spelling: a partial is only ever found again by the server that wrote it,
/// through the 415 that resumes it, so this name is an implementation choice
/// and not a wire fact.
fn part_name(name: &str) -> String {
    format!(".{name}.part")
}

/// The destinations being written **right now**, so two uploads cannot share
/// one `.part` file.
///
/// Without this, two clients uploading the same name into the same folder both
/// stat the partial, both get the same resume point, and both append: the file
/// that lands is the two streams interleaved at slice boundaries, at a length
/// that passes the completion check about half the time. It is not exotic —
/// two people dropping the same file into `Uploads [UL]` is the ordinary way
/// to reach it, and a retry after a timeout races the connection it is
/// retrying.
///
/// A `static` for [`TRANSFERS`]'s reason: nothing on the path from the accept
/// to here carries a place to put it. Keyed by the **canonicalised parent plus
/// the partial's name**, so two spellings of one folder — an alias, a
/// case-folded volume — are one key rather than two.
static UPLOADING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// A claim on one upload destination, released however the transfer ends.
struct UploadSlot(PathBuf);

impl UploadSlot {
    /// `None` when somebody else is already writing this exact partial.
    fn claim(path: &Path) -> Option<UploadSlot> {
        let mut live = recover(UPLOADING.lock());
        if live.iter().any(|p| p == path) {
            return None;
        }
        live.push(path.to_path_buf());
        Some(UploadSlot(path.to_path_buf()))
    }
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        let mut live = recover(UPLOADING.lock());
        // `retain` and not `remove(i)`: a slot released while the thread is
        // unwinding must not be able to panic a second time.
        live.retain(|p| p != &self.0);
    }
}

/// 415 → 416 → a run of 417 → 418. Returns the number of **file** bytes
/// received on this link.
///
/// The mirror of [`serve_download`], and the asymmetries are the interesting
/// part.
///
/// # The run is a loop, and the download's is not
///
/// §7.4 is `CONFIRMED` that *one* 414 carries a whole file down, and equally
/// `CONFIRMED` that the vendor's own **client** sends many 417 frames for a
/// large file — *"the 'one data frame' rule is a limit of the original
/// server's reader, not of the protocol … so a server must loop"*. So this
/// reads until the zero-length 417 rather than accepting exactly one frame,
/// and the `.part` file is what makes the count invisible to everything else.
///
/// # Nothing is held in memory, and nothing is allocated from a declared size
///
/// [`Conn::read_frame_to`] pours a frame straight into the file through one
/// [`kdx_net::conn::STREAM_SLICE`] buffer, so a 3 GB upload costs the same as
/// a 3 KB one. The 415's `size` is a peer-chosen `u64` and is used for exactly
/// two things: the cap the data frames are read under, and the length the
/// finished file is checked against. It never sizes an allocation and it never
/// pre-extends the file.
///
/// # What bounds how much a peer may write
///
/// [`files::upload_payload_cap`] of what the file still owes, set **after** the
/// 415 is read and **before** the first 417. A frame header claiming more than
/// the remainder is refused by [`Conn`] before a byte of its body is read, and
/// the running total is checked against the same remainder as the frames
/// arrive, so a peer that declares twenty bytes cannot write a terabyte
/// however many frames it sends. Without both halves an upload is a disk-fill
/// with a login attached.
///
/// # A file that does not weigh what it was declared to weigh is not published
///
/// The terminator means "that was all of it", so at that point what arrived
/// must be the size the 415 announced. If it is not, this **keeps the partial
/// and refuses** rather than renaming a short or long file into place.
/// `impl/kdxsrv` renames whatever it got, which turns a client that died
/// mid-frame into a plausible-looking truncated file in the share — the
/// silent-wrong-output failure `docs/HANDOFF.md` is about. Keeping the partial also
/// leaves the transfer resumable, which renaming it does not.
pub fn serve_upload(
    conn: &mut Conn,
    tree: &Tree,
    acl: &[FolderAccessItem],
    who: &TransferBinding,
    body: &[u8],
    reference: u32,
) -> Result<u64, ServeError> {
    let opcode = files::op::UPLOAD;
    // §7.4: a transfer request without its fixed header is **silently
    // dropped** by the vendor — no reply, no error — so neither does this.
    let Some(req) = files::parse_upload_request(body) else {
        return Ok(0);
    };

    // The account gate: §7.5 bitmap byte 1 bit 0x10, the "Can Upload Files"
    // the vendor's own class editor writes (§7.4's "+0x45"). Download is
    // 0x20 at the same byte; the two are one bit apart and swapping them
    // would let every downloader upload.
    if !(who.admin || privileges::has_bit(&who.class_bitmap, privileges::bit::UPLOAD)) {
        deny(conn, opcode, (1, 20), reference)?;
        return Err(ServeError::Denied("the account may not upload"));
    }

    // The strict decode, from the raw block the header pointed at — never from
    // `req.dest`, which is the lenient one and is fit for a log line only. The
    // block's bounds are the parser's: it walked the four strings to find the
    // start and read the `u16be` at +0x46 for the length.
    let block = body.get(req.path_at..req.path_at + req.path_len).unwrap_or(&[]);
    let dest = match request_path(block) {
        Ok(p) => p,
        Err(e) => {
            deny(conn, opcode, e.wire_code(true), reference)?;
            return Err(ServeError::Tree(e));
        }
    };

    // The destination must be a folder that is there. `resolve` canonicalises
    // and confines to the share root; `is_dir` is the part it does not do,
    // because a file resolves perfectly well.
    let folder = match tree.resolve(&dest) {
        Ok(real) if real.is_dir() => real,
        Ok(_) => {
            deny(conn, opcode, (3, 104), reference)?;
            return Err(ServeError::Tree(TreeError::NotAFolder));
        }
        Err(e) => {
            deny(conn, opcode, e.wire_code(true), reference)?;
            return Err(ServeError::Tree(e));
        }
    };

    // The name, judged in the one place that rule lives. `resolve_child` runs
    // `check_component` over it — `.`, `..`, a separator, a NUL, a leading dot,
    // over 255 bytes, and the Windows device names — so a filename of
    // `../../etc/passwd` dies here and not in a `join`.
    let target = match tree.resolve_child(&dest, &req.filename) {
        Ok(p) => p,
        Err(e) => {
            deny(conn, opcode, e.wire_code(false), reference)?;
            return Err(ServeError::Tree(e));
        }
    };

    // §7.8, on the destination folder. `create_files` is what an upload needs
    // and it is deliberately **all** it needs when the name is new: that is
    // what makes `Admin Dropbox [DB]` a drop box — files may go in and the
    // folder cannot be read back — so requiring `see_folder` here would break
    // the one folder shape the stock share exists to demonstrate.
    //
    // `Tree::may_in` and not the free `may_in_folder`: the free function picks
    // the §7.8 item by String-comparing the path's top component, which an
    // alias or a case-folding volume walks straight past (see
    // `serve_download`, where that was a live drop-box read).
    let allowed = |privilege: &str| -> Result<bool, TreeError> {
        tree.may_in(acl, who.admin, who.class_id, &dest, privilege)
    };
    match allowed("create_files") {
        Ok(true) => {}
        Ok(false) => {
            deny(conn, opcode, (1, 20), reference)?;
            return Err(ServeError::Denied("the account may not create files here"));
        }
        Err(e) => {
            deny(conn, opcode, e.wire_code(true), reference)?;
            return Err(ServeError::Tree(e));
        }
    }

    // Replacing something that is already there is a second question, and a
    // different privilege answers it.
    match fs::symlink_metadata(&target) {
        // A folder is never replaceable by a file, whatever the account may do.
        Ok(md) if md.is_dir() => {
            deny(conn, opcode, (3, 103), reference)?;
            return Err(ServeError::Tree(TreeError::NotAFile));
        }
        Ok(_) => {
            // **Ours, and stated as ours.** §7.8 names `modify_file_contents`
            // (bit 17, `LIKELY`) and nothing has measured what a vendor server
            // demands for an upload over an existing file; `impl/kdxsrv`
            // demands nothing and overwrites silently, which lets an account
            // with `create_files` alone destroy a file it may not delete,
            // rename or even read. Requiring the privilege whose name says
            // "modify file contents" is the reading that costs nothing if it
            // is wrong — an account that may overwrite is given the bit — and
            // costs somebody their file if it is right and absent.
            match allowed("modify_file_contents") {
                Ok(true) => {}
                Ok(false) => {
                    deny(conn, opcode, (1, 20), reference)?;
                    return Err(ServeError::Denied(
                        "the account may not overwrite a file here",
                    ));
                }
                Err(e) => {
                    deny(conn, opcode, e.wire_code(true), reference)?;
                    return Err(ServeError::Tree(e));
                }
            }
        }
        // Not there is the ordinary case and needs nothing further.
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => {
            deny(conn, opcode, (1, 20), reference)?;
            return Err(ServeError::Tree(TreeError::Io(e)));
        }
    }

    // The partial is built from the **resolved** folder and never through
    // `resolve_child`, exactly as `Tree::trash` is and for the same reason: the
    // resolver refuses a leading dot, so a resolver-built partial path could
    // not be produced at all.
    let partial = folder.join(part_name(&req.filename));
    let Some(_slot) = UploadSlot::claim(&partial) else {
        deny(conn, opcode, (1, 20), reference)?;
        return Err(ServeError::Denied("that file is already being uploaded"));
    };

    // The resume point: how much of this file is already here (§7.4). A
    // partial that cannot be stat'd for any reason other than absence is
    // treated as absent — starting over is always correct, and a resume point
    // taken from an error is not.
    let resume = match fs::metadata(&partial) {
        Ok(md) => md.len(),
        Err(_) => 0,
    };
    // A partial **longer than the file being announced** is not a resume
    // point: it is a different file under the same name, or a truncated
    // announcement. Sending it back would ask the client to send a negative
    // number of bytes, which it clamps to zero — and then the terminator
    // arrives with the old bytes still in place and the length check fails
    // for a reason nobody can read. Start over instead.
    let resume = if resume > req.size { 0 } else { resume };
    let mut owed = req.size - resume;

    // Everything below this line is a reply to the 415 (§8), and the 416 is
    // the last frame that can still be turned into a refusal: after it the
    // client is sending file bytes.
    conn.send_reply(
        files::op::UPLOAD_R,
        &files::build_upload_ready(resume),
        reference,
    )?;

    // The cap for the data direction, now that there is a number for it. Set
    // after the 416 and before the first 417, so the *request* was read under
    // `REQUEST_MAX_PAYLOAD` and only the file's own remainder widens it.
    conn.set_max_payload(files::upload_payload_cap(owed));

    // Two different openings, because `resume == 0` means two different
    // things and they need opposite handling:
    //
    // * **Genuine resume** (`resume > 0`): append, and do **not** create — a
    //   `.part` that vanished between the stat and here must fail rather than
    //   reappear empty and silently lose its first `resume` bytes.
    // * **Start over** (`resume == 0`): the partial is either absent *or* the
    //   clamp above rejected one that was longer than this announcement.
    //   **Truncate**, so a stale over-long `.part` does not survive under
    //   append — appending onto it would leave its old bytes in front of the
    //   new file while the arithmetic completion check (`resume + received`)
    //   still passed, publishing a corrupt file that never weighed what it
    //   was declared to weigh.
    let mut open = fs::OpenOptions::new();
    if resume == 0 {
        open.write(true).create(true).truncate(true);
    } else {
        open.append(true);
    }
    let mut file = match open.open(&partial) {
        Ok(f) => f,
        Err(e) => {
            deny(conn, opcode, (1, 20), reference)?;
            return Err(ServeError::Tree(TreeError::Io(e)));
        }
    };

    // One buffer for the whole run, sized once. The frame is not materialised:
    // `read_frame_streaming` hands back a reader over the payload with the
    // §3.2 tail padding already dropped, so what reaches the file is the
    // declared length and nothing else.
    let mut buf = vec![0u8; UPLOAD_SLICE];
    let mut received = 0u64;
    loop {
        // **The header is judged before a byte of its body reaches the file.**
        // `Conn::read_frame_to` would pour the payload in first and hand back
        // the header afterwards, so a stray frame in the middle of the run
        // would already have been appended to the partial by the time its
        // opcode could be looked at.
        let mut data = conn.read_frame_streaming()?;
        let hdr = *data.header();
        if hdr.msgtype != files::op::UPLOAD_D {
            // Anything but a 417 in the data run: the link is finished. No
            // reply — the same silence a transfer link answers an unexpected
            // opcode with (§6 N-15) — and the partial stays for a later 415.
            return Err(ServeError::Denied("a non-417 frame in the data run"));
        }
        let n = u64::from(hdr.length);
        if n == 0 {
            break;
        }
        // The cap makes a single over-long frame impossible; this makes a
        // *run* of them impossible. Both are needed, because the cap is per
        // frame and never falls below `TRANSFER_CONTROL_FLOOR`: without this,
        // a peer declaring twenty bytes could still send 4 KiB frames for as
        // long as it liked.
        owed = match owed.checked_sub(n) {
            Some(left) => left,
            None => return Err(ServeError::Denied("more file than the 415 declared")),
        };
        loop {
            let got = data.read_chunk(&mut buf)?;
            if got == 0 {
                break;
            }
            if let Err(e) = file.write_all(&buf[..got]) {
                // A full disk, mid-frame. The rest of the payload is still on
                // the socket and there is no boundary to find past it, so the
                // link ends here — with the partial holding what did arrive.
                return Err(ServeError::Tree(TreeError::Io(e)));
            }
        }
        received += n;
        conn.set_max_payload(files::upload_payload_cap(owed));
    }

    // The terminator says that was all of it, so what is on disk must be what
    // the 415 announced. Everything else is a failed transfer that keeps its
    // partial.
    let total = resume + received;
    if total != req.size {
        deny(conn, opcode, (1, 20), reference)?;
        return Err(ServeError::Denied(
            "the upload ended at a length the 415 did not declare",
        ));
    }
    // Flush before the rename, not after: `File`'s own `Drop` swallows a
    // failed write, and the rename is what makes the file visible.
    if let Err(e) = file.sync_all() {
        deny(conn, opcode, (1, 20), reference)?;
        return Err(ServeError::Tree(TreeError::Io(e)));
    }
    drop(file);
    if let Err(e) = fs::rename(&partial, &target) {
        deny(conn, opcode, (1, 20), reference)?;
        return Err(ServeError::Tree(TreeError::Io(e)));
    }

    // A length-0 418 confirms it (§7.4).
    conn.send_reply(files::op::UPLOAD_C, &[], reference)?;
    Ok(received)
}

/// 412 → 413 → **one** 414 → an empty 414. Returns the number of **file** bytes
/// sent.
///
/// Three frames whatever the file weighs: the vendor never chunks a download
/// and its client refuses one that is chunked. [`send_file_body`] is where that
/// is argued and where the body is streamed rather than held.
///
/// Every frame carries `reference` in `field0` and counter 1 — the 413, the
/// data frame, and the terminator. §7.10 records this as `CONFIRMED` for 414 as
/// well as for 413: four downloads from the vendor's own server went through a
/// client that *refuses* a 414 whose `field0` is not the 412's reference.
///
/// Takes the raw 412 payload rather than a parsed [`files::DownloadRequest`]
/// because the path has to be decoded **strictly**, from the raw block at
/// `+0x18`, by [`request_path`]. Passing both a parsed struct and the bytes it
/// came from would be two sources for one path, and they would eventually
/// disagree.
pub fn serve_download(
    conn: &mut Conn,
    tree: &Tree,
    acl: &[FolderAccessItem],
    who: &TransferBinding,
    body: &[u8],
    reference: u32,
) -> Result<u64, ServeError> {
    let opcode = files::op::DOWNLOAD;
    // §7.4: without the 24-byte header the vendor **silently drops** the
    // request — no reply, no error — so neither does this. Answering would be a
    // behavioural fingerprint and would tell a scanner it found a KDX server.
    let Some(req) = files::parse_download_request(body) else {
        return Ok(0);
    };

    // The account gate: §7.5 bitmap byte 1 bit 0x20, which the vendor's own
    // class editor writes for "Can Download Files" (§7.4's "+0x45").
    if !(who.admin || privileges::has_bit(&who.class_bitmap, privileges::bit::DOWNLOAD)) {
        deny(conn, opcode, (1, 20), reference)?;
        return Err(ServeError::Denied("the account may not download"));
    }

    // The strict decode, from the raw block. `req.path` is the lenient one and
    // is only fit for a log line.
    let block = body.get(DOWNLOAD_HEADER_LEN..).unwrap_or(&[]);
    let path = match request_path(block) {
        Ok(p) => p,
        Err(e) => {
            deny(conn, opcode, e.wire_code(false), reference)?;
            return Err(ServeError::Tree(e));
        }
    };

    // The folder gate is on the file's **parent**: `read_files` is a property of
    // the folder, and `see_folder` on the same parent stops a drop box from
    // being read back one known filename at a time.
    //
    // **`Tree::folder_mask_at` and not `may_in_folder`.** The free function
    // picks the §7.8 item by String-comparing the path's top component, so
    // `admin dropbox [db]` — which APFS, NTFS, exFAT, SMB and casefolded ext4
    // all open — matched nothing and fell through to `[Default]`, whose stock
    // mask grants `read_files` to every class. A Guest downloaded
    // `TOP SECRET DROPBOX CONTENT` out of the drop box that way, and an alias
    // called `mailbox` did the same on a case-sensitive volume.
    // `folder_mask_at` resolves first and matches on where the path lands.
    let parent: &[String] = match path.split_last() {
        Some((_, rest)) => rest,
        None => &[],
    };
    // An administrator is not subject to the folder ACL (§7.8), so the check —
    // and the resolve it costs — is skipped for one rather than computed and
    // then ignored.
    if !who.admin {
        let mask = match tree.folder_mask_at(acl, who.class_id, parent) {
            Ok(m) => m,
            // A path that is not there resolves to its deepest existing
            // ancestor, so nothing reaches here but `Escapes` and an I/O
            // failure — both `1/20`, which is the code `open_file` would have
            // answered with a moment later anyway. No error byte moves.
            Err(e) => {
                deny(conn, opcode, e.wire_code(false), reference)?;
                return Err(ServeError::Tree(e));
            }
        };
        if !privileges::folder_allows(mask, "see_folder")
            || !privileges::folder_allows(mask, "read_files")
        {
            deny(conn, opcode, (1, 20), reference)?;
            return Err(ServeError::Denied("the account may not read files here"));
        }
    }

    // Open first, stat the handle (§6 N-6).
    let (mut file, item) = match tree.open_file(&path) {
        Ok(pair) => pair,
        Err(e) => {
            deny(conn, opcode, e.wire_code(false), reference)?;
            return Err(ServeError::Tree(e));
        }
    };

    // The one 414's header, framed from the size the 413 is about to announce
    // and **before** that 413 goes out: the 413 is the last frame that can
    // still be turned into a refusal, because after it the client is waiting
    // for a body of a size it has already been told and the only other way to
    // say "no" is to hang up. Nothing is allocated for the file here — see
    // [`send_file_body`].
    let run = match files::DownloadStream::new(
        conn.key(),
        reference,
        item.size,
        req.double_encrypt,
    ) {
        Ok(run) => run,
        // A file of 4 GiB or more: one 414 cannot declare it (§3.1's `u32be`)
        // and §7.4 offers no second frame to put the rest in. `1/20` is the
        // code this file already answers "this server will not serve that"
        // with; the alternative was silence, which reads to the client as a
        // hung transfer.
        Err(e) => {
            deny(conn, opcode, (1, 20), reference)?;
            return Err(ServeError::File(e));
        }
    };

    conn.send_reply(
        files::op::DOWNLOAD_R,
        &files::build_download_reply(
            item.size,
            &item.name,
            &guess_type(&item.name),
            item.created,
            item.modified,
        ),
        reference,
    )?;

    // One 414 carrying the whole file, sliced at the socket. See
    // [`send_file_body`] — this is the shape the vendor sends and the only one
    // its client accepts, and its *"The declared length"* section is what that
    // frame's header says.
    let sent = send_file_body(conn, &mut file, item.size, run)?;

    // A 414 of length 0 ends the run — no body bytes on the wire at all.
    conn.send_reply(files::op::DOWNLOAD_D, &[], reference)?;
    Ok(sent)
}

/// Write the data run: **one** 414, sliced at the socket (§7.4).
///
/// # One frame, however large the file
///
/// **The vendor never chunks a download.** Its 414 run for a 200 003-byte file
/// is one frame of 200 003; for a 5 000 003-byte file, one frame of 5 000 003.
/// This was proved against the vendor's own client, which is the only judge
/// that counts here: 4096 and 65 536 bytes in one frame each finish with a
/// matching md5, while 65 537 bytes in two frames is *"Error. 0/64.0K"* and
/// 200 003 in four is *"Error. 0/195.3K"* with *"Received data that was
/// invalid according to the protocol. (ID 4/116)"*. Once a header names a
/// length the client reads that many bytes as a raw stream, so a second
/// frame's header lands in the middle of the file it is still reading and
/// every byte after it is garbage.
///
/// It is the rule the upload direction always had. `kdx-net`'s
/// [`UPLOAD_SLICE`] says it for 417 — *"the whole remaining file goes in a
/// single data frame however large it is — one 417 up, one 414 down — and a
/// second data frame kills the transfer. The slicing happens at the socket and
/// never at the frame."* This loop is that sentence.
///
/// What misled this file was `kdx_net::files::TRANSFER_BLOCK`, now deleted:
/// `[conn+0x1a0] = 0x10000` is the vendor's **socket write size** in the bulk
/// sender at `0x80868b4`, and it was read as a frame size. That is what
/// [`UPLOAD_SLICE`] is used for below, and all it is used for. protocol.md
/// §7.4 had already said the rest: *"the server emits the frame header and the
/// data bytes in separate writes, but they form one frame on the stream."*
///
/// # Why the file never exists in memory
///
/// [`files::DownloadStream`] frames the header from the size the 413 already
/// announced — known before a byte is read — and enciphers the body a slice at
/// a time, holding back only the short final cipher block. So this holds one
/// [`UPLOAD_SLICE`] read buffer, one enciphered slice of the same size, and a
/// clone of the link's ~4 KB key: **a 4 GiB download costs about 132 KiB
/// here**, the same as a 4 KiB one. Measured rather than argued — serving a
/// 300 MiB file to `kdx-cli` moved this server's RSS by 288 KB, from 3360 KB
/// to 3648 KB, and the copy came back md5-identical.
///
/// Buffering the file to build one frame would instead be a whole-file
/// allocation per transfer with [`MAX_TRANSFERS_TOTAL`] as its multiplier,
/// which is a remote out-of-memory any account that may download can reach.
///
/// The ceiling is the frame header's `u32be` length (§3.1): a file of 4 GiB or
/// more has no 414 that can describe it, and `serve_download` refuses it with
/// a `1/20` before the 413 rather than truncating the field.
///
/// # A file that shrinks underneath us
///
/// The length is on the wire before the first byte is read, so a truncation
/// mid-transfer cannot be answered by sending less: the client would read the
/// terminator out of the missing tail and go on reading into whatever came
/// after it. [`files::DownloadStream::finish`] refuses instead and the link
/// closes, which the client sees as a failed transfer rather than as a short
/// file it believes in. The old per-frame loop could stop early and stay
/// well-formed (§7 F-9); one frame cannot, and that is the single behaviour
/// the one-frame rule takes away.
///
/// # The declared length: the true file size, in both modes
///
/// The header this writes is `run`'s own, and what it declares is the **file's
/// true size whether or not the double-encryption layer is on**. That is the
/// vendor's number, and it is not the one this server used to send. Measured
/// with a stock vendor server and this one serving the same files to the same
/// request, "Encrypt File Transfers" set:
///
/// | file | vendor's 414 declares | ours declared |
/// |---|---|---|
/// | 200 003 bytes | 200 003 | 200 016 |
/// | 34 bytes | 34 | 48 |
///
/// **Not one byte of the body moves**, which is exactly why no test caught it
/// and why the correction is safe. The padding is still there and still goes
/// on before the layer: a 34-byte file is 34 payload bytes and 14 pad bytes,
/// 48 on the wire, under either declaration. A reader rounds the declared
/// length up to a whole cipher block to know how much to read — §3.2's rule,
/// and `Conn::read_frame` implements it — so 34 and 48 ask for the same 48
/// bytes and the terminator that follows lands in the same place. The streams
/// stayed in sync with the wrong number and stay in sync with the right one —
/// which is why every transfer test passed. What the wrong number cost is the
/// section below: the vendor's own client checks the field and refuses.
///
/// **Where the number is decided.** One function decides a 414's declared
/// length — `files::download_frame_len` in `kdx-net` — and it now returns the
/// size it was given under both flags, with `round16` left to
/// `files::download_payload_cap`, which is a *reader's* ceiling and must stay
/// padded. So there is nothing to compensate for here any more: this used to
/// build a second [`files::DownloadStream`] with the flag forced clear, take
/// its header, and send `run`'s body under it. That second stream is gone.
/// What holds the behaviour down is a test in this file rather than a trick in
/// this function — `the_414_declares_the_true_file_size_in_both_modes` fails
/// the moment either layer starts padding the field again.
///
/// One consequence is a **reader** in the same `kdx-net` file, and it is worth
/// knowing about because it looks like a regression and is not one:
/// `files::Download::next_chunk` refuses a double-encrypted 414 whose payload,
/// trimmed to the declared length, is not a whole number of blocks — which is
/// now every such frame from any correct server. Our own client therefore
/// cannot read a double-encrypted download of a file whose size is not a
/// multiple of 16, from this server or from the vendor's; the vendor's has
/// always declared the true size. The fix is a frame reader that keeps §3.2's
/// padding, and it is `kdx-net`'s to make.
///
/// # It was never cosmetic: the vendor client refuses the padded declaration
///
/// protocol.md §7.4 carries this as `OPEN` — *"whether the vendor client sizes
/// the file it writes from the 413 or from the 414's length"* — because
/// *Encrypt File Transfers* is an **Address Book** option and that connect
/// path did not settle in the attempts made. It is settled now, by driving the
/// vendor's own 1.620 client through an Address Book entry with the box
/// ticked (it is ticked by default on a new entry) against this server, twice,
/// over the same 34-byte file:
///
/// | what this server declared in the 414 | what the client did |
/// |---|---|
/// | 34, the true size | *"Finished. 34/sec, 34, 0:01"*, 34 bytes written, md5 identical |
/// | 48, `round16(34)` | *"Error. 0/34"*, **nothing written at all**, and a Local Error dialog: *"Received data that was invalid according to the protocol. (ID 4/116)"*, Operation *Download File (PFT)* |
///
/// So the field is load-bearing and the old declaration was not a cosmetic
/// divergence: it **failed every double-encrypted download of a file whose
/// size is not a multiple of 16**, with the same `4/116` this file already
/// quotes for a chunked run. What the client compares is not recovered here —
/// the 413's size is the obvious candidate and 13 bytes of surplus payload is
/// another — but the observable is not in doubt: it refuses the frame and
/// never reaches the point of sizing an output file, which is why the question
/// as protocol.md framed it has no answer to give. Nothing but the flag hid
/// it: unflagged downloads declare the true size on both paths and always
/// worked, and our own client trims by the 413 and never noticed.
///
/// Returns the file bytes written, which is `size` on every path that returns
/// `Ok`.
fn send_file_body(
    conn: &mut Conn,
    file: &mut File,
    size: u64,
    mut run: files::DownloadStream,
) -> Result<u64, ServeError> {
    // An empty file is the terminator and nothing else. A zero-length 414 *is*
    // the end of the run, so writing this header — which declares 0 — would be
    // one terminator too many, and the caller sends the real one either way.
    if size == 0 {
        return Ok(0);
    }
    conn.write_all(run.header())?;

    let mut buf = vec![0u8; UPLOAD_SLICE];
    let mut sent: u64 = 0;
    while run.remaining() > 0 {
        // Capped at what the header promised, so a file that grows under us
        // never makes the stream longer than the frame said it would be —
        // `DownloadStream::body` would refuse the extra anyway, which is the
        // check that cannot be forgotten.
        let want = usize::try_from(run.remaining())
            .unwrap_or(usize::MAX)
            .min(buf.len());
        let Some(slot) = buf.get_mut(..want) else { break };
        let n = match read_fill(file, slot) {
            Ok(0) => break, // truncated under us; `finish` below says so
            Ok(n) => n,
            Err(e) => return Err(ServeError::Tree(TreeError::Io(e))),
        };
        let Some(chunk) = buf.get(..n) else { break };
        // `write_all` runs under the link's write timeout (see
        // `serve_transfer`): a client that stops reading fails the transfer
        // instead of pinning this thread on a full send buffer.
        conn.write_all(&run.body(chunk)?)?;
        sent = sent.saturating_add(n as u64);
    }
    // The short final block and its padding, and nothing else. This is also
    // the only place a file that came up short is caught.
    conn.write_all(&run.finish()?)?;
    Ok(sent)
}

/// A type-1 on a transfer link.
fn deny(
    conn: &mut Conn,
    opcode: u32,
    code: (u16, u16),
    reference: u32,
) -> Result<(), ServeError> {
    conn.send_reply(
        messages::op::ERROR,
        &messages::build_error(code.0, code.1, opcode),
        reference,
    )?;
    Ok(())
}

/// One read, retrying `Interrupted`.
///
/// `Read::read` may return `EINTR` on a signal and that is not an error; Python
/// retries it inside `read` since PEP 475, so the reference implementation has
/// no visible handling of it at all.
fn read_some(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match f.read(buf) {
            Ok(n) => return Ok(n),
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Fill `buf`, retrying short reads. Fewer bytes than asked for means EOF.
///
/// A single `read` may return short for no reason at all — a signal, a pipe, a
/// network filesystem — and under the one-frame rule a short read is not a
/// smaller frame but a **desynchronised stream**: the header has already said
/// how many bytes follow it. So the read is retried until the slice is full or
/// the file really has ended, and only then does the caller decide.
fn read_fill(f: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    let mut done = 0usize;
    while done < buf.len() {
        let Some(rest) = buf.get_mut(done..) else { break };
        match read_some(f, rest) {
            Ok(0) => break,
            Ok(n) => done = done.saturating_add(n),
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

// ===========================================================================
// tests
// ===========================================================================
//
// The path handling is the part worth testing hardest: it is the security
// boundary, and every one of §5.1's escape spellings is exercised below. The
// transfer tests run a real download over a loopback socket pair and check the
// framing the vendor client is strict about — the reference and the counter on
// *every* frame, the 413's shape, and the empty 414 that ends the run.

#[cfg(test)]
mod tests {
    use super::*;
    // `Read` and `Write` are both in scope from the module's own imports —
    // `serve_upload` needs `Write` to pour a 417 into a file.
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicU32, Ordering};

    use kdx_proto::cipher::{decrypt_block, ecb_decrypt, ecb_encrypt, ExpandedKey, BLOCK_LEN};
    use kdx_proto::frame::{self, Header, HEADER_LEN};
    use kdx_proto::header;
    use kdx_proto::keyderive::master_key;
    use kdx_proto::keysched::expand;

    use crate::state::{stock_folder_access, VENDOR_DB_FOLDER_ID, VENDOR_UL_FOLDER_ID};

    // --- scaffolding -------------------------------------------------------

    /// A throwaway directory. No `tempfile` crate: this port has no
    /// dependencies, and a counter plus the process id is enough to keep two
    /// tests in the same binary apart.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> TempDir {
            static N: AtomicU32 = AtomicU32::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "kdx-files-{}-{}-{}",
                std::process::id(),
                tag,
                n
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).expect("a temp dir");
            TempDir(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Does this volume hand a directory back under a different spelling?
    ///
    /// APFS (the machine this port is developed on), NTFS, exFAT, SMB and ext4
    /// with casefold all do; a plain ext4 or ZFS does not, and the test that
    /// asks this says so and stops rather than asserting something the
    /// filesystem cannot produce.
    fn folds_case(dir: &Path) -> bool {
        let probe = dir.join("CaseProbe");
        if fs::create_dir_all(&probe).is_err() {
            return false;
        }
        let folded = fs::metadata(dir.join("caseprobe")).is_ok();
        let _ = fs::remove_dir_all(&probe);
        folded
    }

    fn comps(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|s| (*s).to_string()).collect()
    }

    fn write_file(dir: &Path, name: &str, body: &[u8]) {
        fs::write(dir.join(name), body).expect("a test file");
    }

    /// A share with the two stock folders plus whatever the caller adds.
    fn share(tag: &str) -> (TempDir, Tree) {
        let dir = TempDir::new(tag);
        let tree = Tree::open(dir.path(), true).expect("a tree");
        (dir, tree)
    }

    /// A connected pair keyed alike: a server-side [`Conn`] and the raw far
    /// end, so a test can read exactly the bytes that went out.
    fn pair() -> (Conn, TcpStream, ExpandedKey) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = listener.local_addr().expect("the bound address");
        let client = TcpStream::connect(addr).expect("loopback connect");
        let (server, _) = listener.accept().expect("loopback accept");
        let master = master_key(b"transfer");
        let ek = expand(&master);
        (
            Conn::from_parts(server, ek.clone(), master, 7),
            client,
            ek,
        )
    }

    /// One frame, deciphered, **with its §3.2 tail padding still on it**.
    ///
    /// The padding is not noise on a 414: under double encryption the pad
    /// bytes are inside the cipher's last block, so a reader that wants the
    /// file back has to encipher the padded body and trim afterwards — which
    /// is what the vendor client does and what `files::Download` would do if
    /// it were handed the whole body. Trimming first leaves a partial block,
    /// and that is the difference the declared length made visible.
    fn read_frame_padded(s: &mut TcpStream, ek: &ExpandedKey) -> (Header, Vec<u8>) {
        let mut h = [0u8; HEADER_LEN];
        s.read_exact(&mut h).expect("a header");
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(ek, &h)));
        let len = hdr.length as usize;
        if len == 0 {
            return (hdr, Vec::new());
        }
        let pad = (BLOCK_LEN - len % BLOCK_LEN) % BLOCK_LEN;
        let mut raw = vec![0u8; len + pad];
        s.read_exact(&mut raw).expect("a body");
        let plain = ecb_decrypt(ek, &raw).expect("a whole number of blocks");
        (hdr, plain)
    }

    /// The same frame with the payload trimmed to what the header declared,
    /// which is what [`Conn::read_frame`] hands a real caller.
    fn read_frame_raw(s: &mut TcpStream, ek: &ExpandedKey) -> (Header, Vec<u8>) {
        let (hdr, mut plain) = read_frame_padded(s, ek);
        plain.truncate(hdr.length as usize);
        (hdr, plain)
    }

    /// Read a transfer link from a second thread while the server writes it.
    ///
    /// Needed from the moment a file is larger than the socket buffer: under
    /// the one-frame rule (§7.4) a download is a single uninterrupted run of
    /// writes, so a test that serves first and reads afterwards deadlocks on
    /// exactly the sizes worth testing. Comes back with every frame up to and
    /// including the zero-length 414 that ends the run.
    fn drain(
        far: TcpStream,
        ek: ExpandedKey,
    ) -> std::thread::JoinHandle<Vec<(Header, Vec<u8>)>> {
        drain_with(far, ek, false)
    }

    /// The same, keeping every frame's padding — see [`read_frame_padded`].
    fn drain_padded(
        far: TcpStream,
        ek: ExpandedKey,
    ) -> std::thread::JoinHandle<Vec<(Header, Vec<u8>)>> {
        drain_with(far, ek, true)
    }

    fn drain_with(
        mut far: TcpStream,
        ek: ExpandedKey,
        padded: bool,
    ) -> std::thread::JoinHandle<Vec<(Header, Vec<u8>)>> {
        std::thread::spawn(move || {
            let mut frames = Vec::new();
            loop {
                let (hdr, payload) = if padded {
                    read_frame_padded(&mut far, &ek)
                } else {
                    read_frame_raw(&mut far, &ek)
                };
                // The declared length and not `payload.is_empty()`: a padded
                // read of a short frame is never empty.
                let end = hdr.msgtype == files::op::DOWNLOAD_D && hdr.length == 0;
                frames.push((hdr, payload));
                if end {
                    return frames;
                }
            }
        })
    }

    fn downloader(bitmap: [u8; privileges::PERM_LEN]) -> TransferBinding {
        TransferBinding {
            user_id: 42,
            login: "bob".to_string(),
            class_id: privileges::USER_CLASS,
            admin: false,
            class_bitmap: bitmap,
        }
    }

    /// A deterministic byte source, so a fuzz failure is reproducible.
    struct Lcg(u64);
    impl Lcg {
        fn byte(&mut self) -> u8 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as u8
        }
        fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.byte()).collect()
        }
    }

    // --- §5.3: the component check ----------------------------------------

    #[test]
    fn every_textual_escape_spelling_is_refused() {
        // §5.1's table, one row at a time. Each of these is a component as it
        // arrives on the wire — length-prefixed bytes chosen by the peer — and
        // each is about to be joined onto a directory and handed to `open`.
        for bad in [
            "",                  // makes `join` a no-op: addresses the parent
            ".",                 // the same, spelled out
            "..",                // parent traversal
            "a/../../etc",       // traversal inside one component
            "/etc/passwd",       // absolute: Rust's `join` DISCARDS the base
            "..\\..\\windows",   // the other separator, refused everywhere
            "\\\\host\\share",   // UNC
            "safe\0/../../etc",  // NUL truncation
            ".trash",            // what 405 moved aside and 421 has not deleted
            ".ssh",              // any dotfile
        ] {
            assert!(
                check_component(0, bad).is_err(),
                "component {bad:?} must be refused"
            );
        }
        // And the ordinary names a client really sends are not.
        for good in ["Uploads [UL]", "hello.txt", "a b", "café.txt", "x.", "n°1"] {
            assert!(
                check_component(0, good).is_ok(),
                "component {good:?} must be accepted"
            );
        }
        // 255 bytes is the most a §7.3 length byte can describe.
        assert!(check_component(0, &"a".repeat(255)).is_ok());
        assert!(check_component(0, &"a".repeat(256)).is_err());
        // Bytes, not characters: 128 two-byte characters is 256 bytes.
        assert!(check_component(0, &"é".repeat(128)).is_err());
    }

    #[test]
    fn the_windows_device_names_are_all_recognised() {
        for name in ["CON", "con", "PRN", "aux", "NUL", "COM1", "lpt9", "Com3.txt"] {
            assert!(is_reserved_device_name(name), "{name} is a device");
        }
        for name in ["COM", "COM0", "COM10", "CONS", "console", "lpt", "hello.txt"] {
            assert!(!is_reserved_device_name(name), "{name} is not a device");
        }
    }

    // --- §5.2: request_path ------------------------------------------------

    #[test]
    fn an_empty_payload_and_a_bare_zero_count_are_both_the_root() {
        // The vendor client sends the empty form for a 400 (§7.3), and the
        // two-byte 0000 also decodes as the root and must be accepted.
        assert_eq!(request_path(b"").expect("root"), Vec::<String>::new());
        assert_eq!(request_path(b"\x00\x00").expect("root"), Vec::<String>::new());
    }

    #[test]
    fn a_path_that_does_not_re_encode_is_refused() {
        // The one case the re-encode check exists for. `messages::text` falls
        // back to latin-1 per byte for invalid UTF-8 and never fails, so the
        // single byte 0xE9 decodes to "é" — which re-encodes as the TWO bytes
        // C3 A9, a *different filename on disk*. Without this check the name is
        // silently rewritten between the wire and the syscall.
        let payload = b"\x00\x01\x00\x00\x01\xe9";
        assert!(matches!(
            request_path(payload),
            Err(TreeError::MalformedPath(_))
        ));
        // A well-formed UTF-8 accent is fine and round-trips.
        let good = files::build_path(&["café.txt"]).expect("encodes");
        assert_eq!(request_path(&good).expect("decodes"), comps(&["café.txt"]));
    }

    #[test]
    fn a_declared_length_that_overruns_the_block_is_refused() {
        // The Python truncates the slice here and returns a plausible two-byte
        // name where 255 were declared. `parse_path` reports desync and this
        // turns it into a refusal.
        assert!(matches!(
            request_path(b"\x00\x01\x00\x00\xffAB"),
            Err(TreeError::MalformedPath(_))
        ));
        // A count of 0xFFFF on a four-byte payload sizes nothing.
        assert!(matches!(
            request_path(b"\xff\xff\x00\x00"),
            Err(TreeError::MalformedPath(_))
        ));
    }

    #[test]
    fn trailing_bytes_and_over_stated_counts_are_refused() {
        let mut block = files::build_path(&["Uploads [UL]"]).expect("encodes");
        block.push(0);
        assert!(matches!(
            request_path(&block),
            Err(TreeError::MalformedPath(_))
        ));
        let mut over = files::build_path(&["a"]).expect("encodes");
        over[1] = 2; // says two components, carries one
        assert!(matches!(
            request_path(&over),
            Err(TreeError::MalformedPath(_))
        ));
    }

    #[test]
    fn a_non_zero_per_component_type_word_is_refused() {
        // Documented risk: §7.3 records this word as 0000 in every capture, and
        // the re-encode comparison therefore refuses anything else. If a real
        // client is ever seen sending something else, this is the assertion to
        // come back to.
        let mut block = files::build_path(&["a"]).expect("encodes");
        block[2] = 1;
        assert!(matches!(
            request_path(&block),
            Err(TreeError::MalformedPath(_))
        ));
    }

    #[test]
    fn the_length_limits_bite_before_anything_reaches_the_filesystem() {
        let deep: Vec<String> = (0..MAX_PATH_COMPONENTS + 1).map(|i| format!("d{i}")).collect();
        let block = files::build_path(&deep).expect("encodes");
        assert!(matches!(request_path(&block), Err(TreeError::TooDeep(_))));

        // 20 components of 250 bytes is 5000 bytes, past MAX_PATH_BYTES and
        // still well inside §7.3's own 65535-component / 255-byte fields.
        let long: Vec<String> = (0..20).map(|_| "a".repeat(250)).collect();
        let block = files::build_path(&long).expect("encodes");
        assert!(matches!(request_path(&block), Err(TreeError::TooLong(_))));
    }

    // --- §5.4: resolve -----------------------------------------------------

    #[test]
    fn resolve_refuses_every_component_the_checker_refuses() {
        let (_dir, tree) = share("resolve");
        for bad in ["..", "/etc", "a/b", ".trash", ""] {
            assert!(
                tree.resolve(&comps(&[bad])).is_err(),
                "resolve must refuse {bad:?}"
            );
        }
        assert!(tree.resolve(&comps(&["Uploads [UL]"])).is_ok());
        // The root itself resolves, and to the canonical root.
        assert_eq!(tree.resolve(&[]).expect("the root"), tree.root());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_pointing_out_of_the_share_is_refused_with_no_dots_anywhere() {
        // The case string inspection cannot reach: there is no ".." in the
        // component, and the name is an ordinary one.
        let outside = TempDir::new("outside");
        write_file(outside.path(), "secret.txt", b"not yours");
        let (_dir, tree) = share("symlink");
        std::os::unix::fs::symlink(outside.path(), tree.root().join("escape"))
            .expect("a symlink");

        assert!(matches!(
            tree.resolve(&comps(&["escape"])),
            Err(TreeError::Escapes)
        ));
        assert!(matches!(
            tree.resolve(&comps(&["escape", "secret.txt"])),
            Err(TreeError::Escapes)
        ));
        // And it is not advertised either: an escaping alias is dropped from
        // the listing rather than shown and then refused, which would leak the
        // target's size and date for nothing.
        let names: Vec<String> = tree
            .list(&[])
            .expect("a listing")
            .into_iter()
            .map(|i| i.name)
            .collect();
        assert!(!names.iter().any(|n| n == "escape"), "{names:?}");
    }

    #[cfg(unix)]
    #[test]
    fn an_alias_that_stays_inside_the_share_still_works() {
        // Symlinks cannot simply be banned: §7.3's 403 Create Alias is
        // implemented as `os.symlink`, so an in-share alias is a legitimate
        // item and containment-after-canonicalisation is what tells the two
        // apart.
        let (_dir, tree) = share("alias");
        write_file(&tree.root().join("Uploads [UL]"), "real.txt", b"hello");
        std::os::unix::fs::symlink(
            tree.root().join("Uploads [UL]").join("real.txt"),
            tree.root().join("alias.txt"),
        )
        .expect("a symlink");
        let real = tree.resolve(&comps(&["alias.txt"])).expect("resolves");
        assert!(real.starts_with(tree.root()));
        let (_f, item) = tree.open_file(&comps(&["alias.txt"])).expect("opens");
        assert_eq!(item.size, 5);
    }

    #[cfg(unix)]
    #[test]
    fn a_sibling_directory_sharing_the_roots_prefix_is_not_inside_it() {
        // `/srv/share-evil` starts with the *string* `/srv/share` and is not
        // inside the *path* `/srv/share`. `Path::starts_with` compares whole
        // components and gets this right; `impl/kdxsrv` only avoids it by
        // appending `os.sep`, which is the same fix expressed less safely.
        let base = TempDir::new("prefix");
        let share_dir = base.path().join("share");
        let evil = base.path().join("share-evil");
        fs::create_dir_all(&share_dir).expect("share");
        fs::create_dir_all(&evil).expect("evil");
        write_file(&evil, "loot.txt", b"loot");
        let tree = Tree::open(&share_dir, false).expect("a tree");
        std::os::unix::fs::symlink(&evil, tree.root().join("sideways")).expect("a symlink");

        // The string test a naive implementation would have used says "inside".
        let evil_real = fs::canonicalize(&evil).expect("canonical evil");
        assert!(evil_real
            .to_string_lossy()
            .starts_with(&*tree.root().to_string_lossy()));
        // The component-wise test says otherwise, and it is the one used.
        assert!(!evil_real.starts_with(tree.root()));
        assert!(matches!(
            tree.resolve(&comps(&["sideways", "loot.txt"])),
            Err(TreeError::Escapes)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_root_reached_through_a_symlink_still_contains_its_own_children() {
        // On macOS `/tmp` is a symlink to `/private/tmp`, so a root given as
        // `/tmp/x` and a child resolved to `/private/tmp/x/...` would fail
        // every containment test if the root were stored as it was given. The
        // root is canonicalised once, at construction, for exactly this.
        let base = TempDir::new("symroot");
        let real = base.path().join("real");
        fs::create_dir_all(&real).expect("real");
        let link = base.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("a symlink");
        let tree = Tree::open(&link, true).expect("a tree");
        assert_eq!(tree.root(), fs::canonicalize(&real).expect("canonical"));
        assert!(tree.resolve(&comps(&["Uploads [UL]"])).is_ok());
    }

    #[test]
    fn resolve_child_uses_the_same_rule_as_resolve() {
        let (_dir, tree) = share("child");
        assert!(tree
            .resolve_child(&comps(&["Uploads [UL]"]), "new.txt")
            .is_ok());
        for bad in ["..", "a/b", "", ".hidden"] {
            assert!(
                tree.resolve_child(&comps(&["Uploads [UL]"]), bad).is_err(),
                "resolve_child must refuse {bad:?}"
            );
        }
        // The parent still has to exist and still has to be inside the root.
        assert!(tree.resolve_child(&comps(&["nope"]), "x").is_err());
    }

    // --- listings ----------------------------------------------------------

    #[test]
    fn a_fresh_share_holds_the_two_stock_folders_with_the_vendors_subtypes() {
        let (_dir, tree) = share("stock");
        let items = tree.list(&[]).expect("a listing");
        let names: Vec<&str> = items.iter().map(|i| i.name.as_str()).collect();
        assert_eq!(names, ["Admin Dropbox [DB]", "Uploads [UL]"]);

        let db = &items[0];
        let ul = &items[1];
        // §7 F-3: `impl/kdxsrv` always sends 3 here, so its stock folders do not
        // carry the drop-box and uploads subtypes the vendor gives them. The
        // bracketed tag is where they come from — the same convention §7.8 uses
        // to link a Folder Access item.
        assert_eq!(db.subtype, SUBTYPE_DROP_BOX);
        assert_eq!(ul.subtype, SUBTYPE_UPLOADS);
        // The server's own share folders carry the high bits (§6.3).
        assert_eq!(db.kind_word, KIND_SHARE_FOLDER);
        assert_eq!(ul.kind_word, KIND_SHARE_FOLDER);
        assert!(db.is_folder() && ul.is_folder());
        // §7.8: the 1107 list's linked folder id matches the ids a 401 carries,
        // so these have to be the ids `state::stock_folder_access` links to —
        // and those are the **vendor's**, 0x2b and 0x2c, because the client
        // draws the icon straight from the number. This test asserted 1 and 2
        // until `state.rs` stopped inventing them.
        assert_eq!(u32::from(ul.id), VENDOR_UL_FOLDER_ID);
        assert_eq!(u32::from(db.id), VENDOR_DB_FOLDER_ID);
        // And they are stable across calls.
        let again = tree.list(&[]).expect("a listing");
        assert_eq!(u32::from(again[0].id), VENDOR_DB_FOLDER_ID);
        assert_eq!(u32::from(again[1].id), VENDOR_UL_FOLDER_ID);
    }

    #[test]
    fn a_folder_reports_4096_bytes_however_much_it_holds() {
        // §6.3, byte-compared against `captures/real-401.bin`: not zero, and not
        // its real size. Cosmetic-looking and not cosmetic.
        let (_dir, tree) = share("size");
        write_file(&tree.root().join("Uploads [UL]"), "a.bin", &[0u8; 5000]);
        let items = tree.list(&[]).expect("a listing");
        for item in &items {
            assert_eq!(item.size, files::FOLDER_SIZE);
        }
        let wire = files::build_file_list_tagged(&items);
        let back = files::parse_file_list(&wire);
        assert!(back.desync.is_none(), "{:?}", back.desync);
        assert!(back.items.iter().all(|i| i.size == files::FOLDER_SIZE));
    }

    #[test]
    fn dotfiles_are_skipped_in_a_listing_and_unreachable_by_name() {
        // §6 N-11 / F-7: `impl/kdxsrv` skips them in the listing and *permits*
        // them in `resolve`, so a client who names `.trash/secret.doc` directly
        // can read what another user deleted. The two rules are one rule here.
        let (_dir, tree) = share("dotfiles");
        fs::create_dir_all(tree.root().join(TRASH_DIR)).expect("a trash dir");
        write_file(&tree.root().join(TRASH_DIR), "secret.doc", b"deleted");
        write_file(tree.root(), ".hidden", b"x");

        let names: Vec<String> = tree
            .list(&[])
            .expect("a listing")
            .into_iter()
            .map(|i| i.name)
            .collect();
        assert_eq!(names, ["Admin Dropbox [DB]", "Uploads [UL]"]);
        assert!(tree.resolve(&comps(&[TRASH_DIR])).is_err());
        assert!(tree
            .open_file(&comps(&[TRASH_DIR, "secret.doc"]))
            .is_err());
    }

    #[test]
    fn folders_sort_before_files_and_names_fold_case() {
        let (_dir, tree) = share("sort");
        let ul = tree.root().join("Uploads [UL]");
        for name in ["beta.txt", "Alpha.txt", "zeta.txt"] {
            write_file(&ul, name, b"x");
        }
        fs::create_dir_all(ul.join("mid")).expect("a folder");
        fs::create_dir_all(ul.join("Aardvark")).expect("a folder");
        let names: Vec<String> = tree
            .list(&comps(&["Uploads [UL]"]))
            .expect("a listing")
            .into_iter()
            .map(|i| i.name)
            .collect();
        assert_eq!(
            names,
            ["Aardvark", "mid", "Alpha.txt", "beta.txt", "zeta.txt"]
        );
    }

    #[test]
    fn a_listing_is_capped_and_never_sized_by_the_directory() {
        let (_dir, tree) = share("cap");
        let ul = tree.root().join("Uploads [UL]");
        for i in 0..32 {
            write_file(&ul, &format!("f{i:03}.bin"), b"x");
        }
        let items = tree.list(&comps(&["Uploads [UL]"])).expect("a listing");
        assert_eq!(items.len(), 32);
        assert!(items.len() <= MAX_LIST_ENTRIES);
        // The count a 401 declares is the number of records actually written.
        let wire = files::build_file_list_tagged(&items);
        let back = files::parse_file_list(&wire);
        assert!(back.desync.is_none(), "{:?}", back.desync);
        assert_eq!(back.count as usize, items.len());
    }

    #[test]
    fn a_listing_carries_the_type_tag_and_a_410_carries_the_type_string() {
        // §7 F-1: §7.3's "a listing carries no type string" is contradicted by
        // §6.3's own 292-byte walk. The tag is sent on a file with a settled
        // type and suppressed on a folder and on a partial.
        let (_dir, tree) = share("tags");
        let ul = tree.root().join("Uploads [UL]");
        write_file(&ul, "small.bin", &[0u8; 3]);
        write_file(&ul, "readme.txt", b"hello");
        write_file(&ul, "big.bin.prt", b"");
        write_file(&ul, "plain", b"x");
        fs::create_dir_all(ul.join("ProbeFolder")).expect("a folder");

        let items = tree.list(&comps(&["Uploads [UL]"])).expect("a listing");
        let by = |n: &str| {
            items
                .iter()
                .find(|i| i.name == n)
                .unwrap_or_else(|| panic!("{n} is in the listing"))
        };
        assert_eq!(by("small.bin").type_tag, "exttype/bin");
        assert_eq!(by("big.bin.prt").type_tag, "", "a partial has no settled type");
        assert_eq!(by("plain").type_tag, "", "no extension, no tag");
        assert_eq!(by("ProbeFolder").type_tag, "");

        // The vendor's own 401: `blob.bin` carries `exttype/bin` with a `0x00`
        // subtype and `readme.txt` carries no tag with `0x10`. §6.3's "0 on
        // files" and §7.3's `0x10` were both right — they were read from a
        // capture of binaries and a capture of a text file. Ours sent `0x10`
        // for both and the client drew a text document for the binary.
        assert_eq!(by("small.bin").subtype, SUBTYPE_UNTYPED_FILE);
        assert_eq!(by("readme.txt").subtype, SUBTYPE_FILE);
        assert_eq!(by("readme.txt").type_tag, "", "a settled kind needs no tag");
        assert_eq!(by("big.bin.prt").subtype, SUBTYPE_UNTYPED_FILE);
        assert_eq!(by("plain").subtype, SUBTYPE_UNTYPED_FILE);

        // A 410 is a different question and its bytes do not move: the tag is
        // the extension's whatever the kind, and the subtype stays `0x10`.
        let info = tree
            .info(&comps(&["Uploads [UL]", "readme.txt"]))
            .expect("file info");
        assert_eq!(info.type_tag, "exttype/txt");
        assert_eq!(info.subtype, SUBTYPE_FILE);

        // The 410 is where a type string really belongs, and the root is called
        // "Default" (§7.3, CONFIRMED).
        let root = tree.info(&[]).expect("root info");
        assert_eq!(root.name, "Default");
        let wire = files::build_file_info(&root);
        let back = files::parse_file_info(&wire).expect("parses");
        assert_eq!(back.type_tag, "folder");
        assert_eq!(back.name, "Default");

        let file = tree
            .info(&comps(&["Uploads [UL]", "small.bin"]))
            .expect("file info");
        let back = files::parse_file_info(&files::build_file_info(&file)).expect("parses");
        assert_eq!(back.type_tag, "exttype/bin");
        assert_eq!(back.size, 3);
    }

    #[test]
    fn a_413_mime_is_a_media_type_where_the_table_has_one_and_the_exttype_tag_otherwise() {
        // §7 F-2, corrected against the vendor's own 413. For `.txt` both send
        // `text/plain`, byte-identical; for an extension the table does not
        // know the vendor sends `exttype/bin` where this server used to send
        // `application/octet-stream`.
        assert_eq!(guess_type("hello.txt"), "text/plain");
        assert_eq!(type_tag("hello.txt", false), "exttype/txt");
        assert_eq!(guess_type("thing.bin"), "exttype/bin");
        assert_eq!(type_tag("thing.bin", false), "exttype/bin");
        assert_eq!(guess_type("PHOTO.JPEG"), "image/jpeg");

        // Where the two still part company, and why this does not simply call
        // `type_tag`: §6.3 suppresses the tag on a partial upload and answers
        // "folder" for a container, and a 413 describes neither — it is only
        // ever sent for a file that has already been opened.
        assert_eq!(guess_type("big.bin.prt"), "exttype/prt");
        assert_eq!(type_tag("big.bin.prt", false), "");
        assert_eq!(type_tag("anything", true), "folder");

        // No extension at all: this pins **ours**, and ours is not the
        // vendor's. A stock 1.620 server answers the literal `data` for
        // `README` and for every extension of four characters or more — see
        // [`guess_type`], which now carries the measurement. The assertion
        // below therefore records what this server sends today, and moves when
        // protocol.md carries the vendor's rule.
        assert_eq!(guess_type("README"), DEFAULT_MIME);
        assert_eq!(type_tag("README", false), "");
        // A dotfile has no extension; nor does a name whose only dot leads it.
        assert_eq!(guess_type(".bashrc"), DEFAULT_MIME);
        assert_eq!(type_tag(".bashrc", false), "");

        // An "extension" past the tag ceiling is not a type in either, and the
        // mime's length byte is a u8.
        let absurd = format!("x.{}", "a".repeat(EXT_TAG_MAX + 1));
        assert_eq!(guess_type(&absurd), DEFAULT_MIME);
        assert_eq!(type_tag(&absurd, false), "");
    }

    #[test]
    fn a_pre_1970_timestamp_clamps_rather_than_panicking() {
        use std::time::Duration;
        let before = SystemTime::UNIX_EPOCH - Duration::from_secs(60 * 60 * 24 * 365 * 100);
        assert_eq!(to_kdx_time(before), 0, "the protocol's 'no timestamp'");
        let epoch = to_kdx_time(SystemTime::UNIX_EPOCH);
        assert_eq!(epoch, messages::KDX_EPOCH_TO_UNIX_MS);
        // A real mtime lands this century, not in February 1900 — which is
        // exactly what the vendor client displayed when the epoch was wrong.
        let now = to_kdx_time(SystemTime::now());
        assert!(now > epoch);
    }

    #[test]
    fn a_directory_is_not_a_file_and_nothing_missing_is_either() {
        let (_dir, tree) = share("kinds");
        assert!(matches!(
            tree.open_file(&comps(&["Uploads [UL]"])),
            Err(TreeError::NotAFile)
        ));
        assert!(matches!(
            tree.open_file(&comps(&["nope.txt"])),
            Err(TreeError::NotFound)
        ));
        assert!(matches!(tree.list(&comps(&["nope"])), Err(TreeError::NotFound)));
        write_file(tree.root(), "a.txt", b"x");
        assert!(matches!(
            tree.list(&comps(&["a.txt"])),
            Err(TreeError::NotAFolder)
        ));
        // And the §7.10 codes those map to.
        assert_eq!(TreeError::NotFound.wire_code(true), (3, 104));
        assert_eq!(TreeError::NotFound.wire_code(false), (3, 103));
        assert_eq!(TreeError::NotAFile.wire_code(true), (3, 103));
        assert_eq!(TreeError::NotAFolder.wire_code(false), (3, 104));
        assert_eq!(TreeError::Escapes.wire_code(false), (1, 20));
        assert_eq!(TreeError::MalformedPath("x").wire_code(false), (1, 10));
    }

    // --- §7.8 folder access ------------------------------------------------

    #[test]
    fn an_access_item_is_found_by_the_bracketed_folder_type() {
        let acl = stock_folder_access();
        let ul = folder_access_for(&acl, &comps(&["Uploads [UL]"])).expect("an item");
        assert_eq!(ul.name, "UL");
        let db = folder_access_for(&acl, &comps(&["Admin Dropbox [DB]"])).expect("an item");
        assert_eq!(db.name, "DB");
        // Anything else, and the root, falls to [Default].
        assert_eq!(
            folder_access_for(&acl, &comps(&["Something Else"]))
                .expect("an item")
                .name,
            DEFAULT_ACCESS_ITEM
        );
        assert_eq!(
            folder_access_for(&acl, &[]).expect("an item").name,
            DEFAULT_ACCESS_ITEM
        );
        // Only the TOP component chooses the item.
        assert_eq!(
            folder_access_for(&acl, &comps(&["Uploads [UL]", "deep", "deeper"]))
                .expect("an item")
                .name,
            "UL"
        );
        // An unadministered share is unconstrained.
        assert_eq!(folder_mask(&[], privileges::USER_CLASS, &[]), FULL_ACCESS);
    }

    #[test]
    fn a_drop_box_takes_files_in_and_cannot_be_read_back() {
        let acl = stock_folder_access();
        let user = privileges::USER_CLASS;
        let db = comps(&["Admin Dropbox [DB]"]);
        assert!(may_in_folder(&acl, false, user, &db, "see_folder"));
        assert!(may_in_folder(&acl, false, user, &db, "create_files"));
        assert!(
            !may_in_folder(&acl, false, user, &db, "see_folder_content"),
            "that is what makes a drop box a drop box"
        );
        assert!(!may_in_folder(&acl, false, user, &db, "read_files"));

        // So its listing comes back empty for an ordinary account…
        let inside = vec![FileItem {
            kind_word: KIND_FILE,
            name: "someone-elses.txt".to_string(),
            ..FileItem::default()
        }];
        assert!(visible_items(&acl, false, user, &db, inside.clone()).is_empty());
        // …and whole for an administrator, who is not subject to the ACL.
        assert_eq!(visible_items(&acl, true, user, &db, inside).len(), 1);

        // The drop box is still visible *in* the root listing: `see_folder` is
        // set on it, only `see_folder_content` is not.
        let root_listing = vec![
            FileItem {
                kind_word: KIND_FOLDER,
                name: "Admin Dropbox [DB]".to_string(),
                ..FileItem::default()
            },
            FileItem {
                kind_word: KIND_FOLDER,
                name: "Uploads [UL]".to_string(),
                ..FileItem::default()
            },
        ];
        assert_eq!(visible_items(&acl, false, user, &[], root_listing).len(), 2);
    }

    // --- §7.8 decided by where a path LANDS -------------------------------

    #[test]
    fn a_well_spelled_path_finds_the_same_item_either_way() {
        // The fix must not move the ordinary case: an exactly-spelled folder is
        // governed by the item it is named for, whichever rule is asked.
        let (_dir, tree) = share("landing-plain");
        let acl = stock_folder_access();
        let named = |p: &[String]| {
            tree.governing_item(&acl, p)
                .expect("resolves")
                .expect("an item")
                .name
                .clone()
        };
        assert_eq!(named(&comps(&["Uploads [UL]"])), "UL");
        assert_eq!(named(&comps(&["Admin Dropbox [DB]"])), "DB");
        // Only the top-level landing chooses it, at any depth…
        fs::create_dir_all(tree.root().join("Uploads [UL]").join("deep")).expect("a folder");
        assert_eq!(named(&comps(&["Uploads [UL]", "deep"])), "UL");
        // …and the root, and a folder no item names, fall to [Default].
        assert_eq!(named(&[]), DEFAULT_ACCESS_ITEM);
        fs::create_dir_all(tree.root().join("Something Else")).expect("a folder");
        assert_eq!(named(&comps(&["Something Else"])), DEFAULT_ACCESS_ITEM);
        // A name that is not there resolves to its deepest existing ancestor,
        // so a missing file inside Uploads is still Uploads' business and still
        // gets Uploads' error code rather than a permission refusal.
        assert_eq!(named(&comps(&["Uploads [UL]", "nope.txt"])), "UL");
        assert_eq!(named(&comps(&["nope", "nope.txt"])), DEFAULT_ACCESS_ITEM);
        // An empty table is an unadministered share, which is unconstrained.
        assert_eq!(
            tree.folder_mask_at(&[], privileges::USER_CLASS, &[])
                .expect("resolves"),
            FULL_ACCESS
        );
    }

    #[test]
    fn a_folded_spelling_is_governed_by_the_folder_it_opens() {
        // The demonstrated bypass, on the volume it was demonstrated on:
        //
        //   400 'Admin Dropbox [DB]'  -> 401, 0 entries        (correct)
        //   400 'admin dropbox [db]'  -> 401, 1 entry          (the bypass)
        let (_dir, tree) = share("landing-case");
        if !folds_case(tree.root()) {
            eprintln!("SKIP: this volume is case-sensitive, so no folded spelling opens anything");
            return;
        }
        write_file(
            &tree.root().join("Admin Dropbox [DB]"),
            "secret.txt",
            b"TOP SECRET DROPBOX CONTENT\n",
        );
        let acl = stock_folder_access();
        let user = privileges::USER_CLASS;
        let lower = comps(&["admin dropbox [db]"]);

        // The filesystem opens it. That is the whole problem: `canonicalize`
        // does not correct case on macOS, so resolving alone does not recover
        // the on-disk name either.
        assert!(tree.resolve(&lower).is_ok());
        assert_eq!(tree.list(&lower).expect("a listing").len(), 1);

        // What the spelling rule says, kept as the record of the bypass: no
        // item is *named* `admin dropbox [db]`, so it falls to [Default],
        // whose stock mask grants read_files to every class.
        assert_eq!(
            folder_access_for(&acl, &lower).expect("an item").name,
            DEFAULT_ACCESS_ITEM
        );
        assert!(may_in_folder(&acl, false, user, &lower, "read_files"));

        // What the landing rule says, which is what a gate now asks.
        assert_eq!(
            tree.governing_item(&acl, &lower)
                .expect("resolves")
                .expect("an item")
                .name,
            "DB"
        );
        assert!(!tree
            .may_in(&acl, false, user, &lower, "see_folder_content")
            .expect("resolves"));
        assert!(!tree
            .may_in(&acl, false, user, &lower, "read_files")
            .expect("resolves"));
        let listing = tree.list(&lower).expect("a listing");
        assert!(tree
            .visible_in(&acl, false, user, &lower, listing)
            .expect("resolves")
            .is_empty());

        // And the 412 the bypass ended in:
        //
        //   download ['admin dropbox [db]', 'secret.txt']
        //       -> b'TOP SECRET DROPBOX CONTENT\n'
        let (mut conn, mut far, ek) = pair();
        let request = files::build_download_request(&["admin dropbox [db]", "secret.txt"], false)
            .expect("encodes");
        let who = downloader(privileges::STOCK_USER);
        let err = serve_download(&mut conn, &tree, &acl, &who, &request, 31)
            .expect_err("the drop box governs it");
        assert!(matches!(err, ServeError::Denied(_)), "{err}");
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (1, 20));
    }

    #[cfg(unix)]
    #[test]
    fn an_alias_into_a_governed_folder_is_governed_by_that_folder() {
        // The case a name-folding fix does not reach, and it needs no folding
        // volume: `ln -s "Admin Dropbox [DB]" mailbox`, then
        // `400 'mailbox' -> ['secret.txt']`. §7.3's 403 Create Alias is
        // `os.symlink`, so this goes live the moment 403 is dispatched — and is
        // live today for anything the operator writes into the share.
        let (_dir, tree) = share("landing-alias");
        write_file(
            &tree.root().join("Admin Dropbox [DB]"),
            "secret.txt",
            b"TOP SECRET DROPBOX CONTENT\n",
        );
        std::os::unix::fs::symlink(
            tree.root().join("Admin Dropbox [DB]"),
            tree.root().join("mailbox"),
        )
        .expect("an alias");
        let acl = stock_folder_access();
        let user = privileges::USER_CLASS;
        let alias = comps(&["mailbox"]);

        assert_eq!(
            folder_access_for(&acl, &alias).expect("an item").name,
            DEFAULT_ACCESS_ITEM,
            "the spelling rule sees a folder nothing names"
        );
        assert_eq!(
            tree.governing_item(&acl, &alias)
                .expect("resolves")
                .expect("an item")
                .name,
            "DB"
        );
        assert!(!tree
            .may_in(&acl, false, user, &alias, "read_files")
            .expect("resolves"));
        // One level down as well: the alias is not a way around the item.
        assert!(!tree
            .may_in(&acl, false, user, &comps(&["mailbox", "secret.txt"]), "read_files")
            .expect("resolves"));
        // And an alias *out* of the share still resolves to a refusal, not to
        // a folder: containment is checked before anything is matched.
        let outside = TempDir::new("landing-outside");
        std::os::unix::fs::symlink(outside.path(), tree.root().join("escape"))
            .expect("a symlink");
        assert!(matches!(
            tree.governing_item(&acl, &comps(&["escape"])),
            Err(TreeError::Escapes)
        ));
    }

    #[cfg(unix)]
    #[test]
    fn a_child_alias_is_judged_by_what_it_points_at() {
        // `visible_in` asks about each child folder's own path, so an alias
        // *inside* a listing is judged by the folder it lands in. `see_folder`
        // is set on the stock drop box, so this one is shown — the point is
        // that the question asked is the right question.
        let (_dir, tree) = share("landing-child");
        let ul = tree.root().join("Uploads [UL]");
        std::os::unix::fs::symlink(tree.root().join("Admin Dropbox [DB]"), ul.join("mailbox"))
            .expect("an alias");
        let acl = stock_folder_access();
        let user = privileges::USER_CLASS;
        let inside = comps(&["Uploads [UL]"]);
        assert_eq!(
            tree.governing_item(&acl, &comps(&["Uploads [UL]", "mailbox"]))
                .expect("resolves")
                .expect("an item")
                .name,
            "DB",
            "a child alias lands in the drop box, whatever its parent is"
        );
        let listing = tree.list(&inside).expect("a listing");
        let shown = tree
            .visible_in(&acl, false, user, &inside, listing)
            .expect("resolves");
        assert!(shown.iter().any(|i| i.name == "mailbox"));

        // Take `see_folder` off the drop box and the alias goes with it, where
        // the spelling rule would have shown it under Uploads' own mask.
        let mut acl = stock_folder_access();
        for item in acl.iter_mut() {
            if item.name == "DB" {
                item.class_privileges = [0u32; 32];
            }
        }
        let listing = tree.list(&inside).expect("a listing");
        let shown = tree
            .visible_in(&acl, false, user, &inside, listing)
            .expect("resolves");
        assert!(!shown.iter().any(|i| i.name == "mailbox"), "{shown:?}");
    }

    #[test]
    fn only_a_folder_a_7_8_item_names_carries_an_id() {
        // §6.3 `CONFIRMED`: `+0x30` is a folder-access item handle and 0 means
        // "this folder has no §7.8 item". This used to hand every top-level
        // folder an id from a counter, and the vendor client — which resolves
        // the id against the folder-access list — drew the ones it could not
        // resolve as warning triangles.
        let (_dir, tree) = share("ids");
        fs::create_dir_all(tree.root().join("Made By A User")).expect("a folder");
        // Named as if it had an item, one level down: depth decides too.
        fs::create_dir_all(tree.root().join("Uploads [UL]").join("Nested [UL]"))
            .expect("a folder");

        let root = tree.list(&[]).expect("a listing");
        for item in &root {
            // The ids `state::stock_folder_access` links `UL` and `DB` to.
            let want = match item.name.as_str() {
                "Uploads [UL]" => VENDOR_UL_FOLDER_ID,
                "Admin Dropbox [DB]" => VENDOR_DB_FOLDER_ID,
                _ => 0,
            };
            assert_eq!(u32::from(item.id), want, "{}", item.name);
        }
        let sub = tree.list(&comps(&["Uploads [UL]"])).expect("a listing");
        assert!(
            sub.iter().all(|i| i.id == 0),
            "a subfolder carries no id whatever it is called"
        );

        // And the table is what decides, not this module: take the `UL` item
        // away and the id goes with it.
        let thinner: Vec<FolderAccessItem> = stock_folder_access()
            .into_iter()
            .filter(|i| i.name != "UL")
            .collect();
        tree.set_folder_access(&thinner);
        let root = tree.list(&[]).expect("a listing");
        let ul = root
            .iter()
            .find(|i| i.name == "Uploads [UL]")
            .expect("still listed");
        assert_eq!(ul.id, 0, "no §7.8 item, no id");
        // Its subtype still comes from the bracketed tag, which is a different
        // field answering a different question (§7.3 `+0x34`).
        assert_eq!(ul.subtype, SUBTYPE_UPLOADS);
    }

    #[test]
    fn an_item_id_past_16_bits_is_reported_as_no_item() {
        // §6.3's field is a `u16be` and §7.8's id is a `u32`. Truncating would
        // point the client at some *other* item's icon.
        let (_dir, tree) = share("wideid");
        let mut acl = stock_folder_access();
        for item in acl.iter_mut() {
            if item.name == "UL" {
                item.folder_id = 0x1_0001;
            }
        }
        tree.set_folder_access(&acl);
        let root = tree.list(&[]).expect("a listing");
        let ul = root
            .iter()
            .find(|i| i.name == "Uploads [UL]")
            .expect("listed");
        assert_eq!(ul.id, 0);
    }

    #[test]
    fn a_privilege_this_port_cannot_place_is_not_a_denial() {
        // The same rule `privileges::has` follows for the account bitmap: a gate
        // we cannot read must not silently forbid something nobody forbade.
        let acl = stock_folder_access();
        assert!(may_in_folder(
            &acl,
            false,
            privileges::USER_CLASS,
            &[],
            "teleport_items"
        ));
    }

    #[test]
    fn a_class_id_past_the_table_gets_nothing_rather_than_the_owner_mask() {
        // `impl/kdxsrv` falls back to `owner_privileges` for an out-of-range
        // class id, which hands an unknown class the owner's rights. §7.8's
        // table is 32 slots wide and nothing outside it is addressable.
        let acl = stock_folder_access();
        assert_eq!(folder_mask(&acl, 200, &[]), 0);
        assert!(!may_in_folder(&acl, false, 200, &[], "read_files"));
    }

    // --- §7.4 the transfer connection --------------------------------------

    #[test]
    fn a_download_is_413_then_one_414_then_an_empty_414_under_one_reference() {
        // The headline of §7.4's data run: **one** 414 carries the whole file,
        // however large. 200 003 bytes is the size the vendor's own client
        // refused when this server sent it as four frames — "Error. 0/195.3K",
        // then "Received data that was invalid according to the protocol.
        // (ID 4/116)" — and it is three UPLOAD_SLICE socket writes plus a
        // remainder, so it exercises the slicing at the same time.
        let (_dir, tree) = share("download");
        let body: Vec<u8> = (0..200_003u32).map(|i| (i % 251) as u8).collect();
        write_file(&tree.root().join("Uploads [UL]"), "hello.txt", &body);

        let (mut conn, far, ek) = pair();
        let reference = 0x3095_1825u32;
        let request =
            files::build_download_request(&["Uploads [UL]", "hello.txt"], false).expect("encodes");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        let reader = drain(far, ek);
        let sent = serve_download(&mut conn, &tree, &acl, &who, &request, reference)
            .expect("the download runs");
        assert_eq!(sent, body.len() as u64);
        let frames = reader.join().expect("the reading thread");

        let [(h413, p413), (h414, p414), (hend, pend)] = frames.as_slice() else {
            panic!("a download is exactly three frames, and this one was {}", frames.len());
        };
        for hdr in [h413, h414, hend] {
            // §8, and §7.10 CONFIRMED for the data frames too: the vendor's
            // bulk sender echoes the reference as its ordinary builder does,
            // and a client that checks refuses a 414 without it.
            assert_eq!(hdr.field0, reference, "§8: a reply echoes the reference");
            assert_eq!(hdr.counter, 1, "§8: a reply's counter is 1");
        }

        assert_eq!(h413.msgtype, files::op::DOWNLOAD_R);
        let meta = files::parse_download_reply(p413).expect("a 413");
        assert_eq!(meta.size, body.len() as u64);
        assert_eq!(meta.name, "hello.txt");
        assert_eq!(meta.mime, "text/plain");
        assert_eq!(meta.kind_word, KIND_FILE);
        // 95 bytes for `hello.txt` + `text/plain`, unpadded
        // (`captures/real-413.bin`).
        assert_eq!(p413.len(), files::DOWNLOAD_REPLY_HEAD + 9 + 10);

        // The one data frame, whole. Its declared length is the file size and
        // not a block of it: that difference is the entire bug.
        assert_eq!(h414.msgtype, files::op::DOWNLOAD_D);
        assert_eq!(h414.length as u64, body.len() as u64);
        assert_eq!(p414, &body);

        assert_eq!(hend.msgtype, files::op::DOWNLOAD_D);
        assert!(pend.is_empty(), "a length-0 414 ends the run");
    }

    #[test]
    fn a_streamed_414_is_byte_for_byte_one_frame_over_the_whole_file() {
        // The streaming is only sound because §3.2 is ECB — block *i* depends
        // on nothing but block *i* — so a frame written a slice at a time must
        // equal the one `frame::encode` builds in a single call, padding and
        // all. 1000 bytes is deliberately not a multiple of 16, so the §3.2
        // tail padding — an LCG seeded from the **reference**, because a 414 is
        // a reply — is part of what is compared. Small enough to serve without
        // a reader on the far end.
        let (_dir, tree) = share("bytes");
        let body: Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        write_file(tree.root(), "blob.bin", &body);

        let (mut conn, mut far, ek) = pair();
        let reference = 0x0102_0304u32;
        let request = files::build_download_request(&["blob.bin"], false).expect("encodes");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        serve_download(&mut conn, &tree, &acl, &who, &request, reference).expect("runs");

        let (hdr, _) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, files::op::DOWNLOAD_R);
        let want = frame::encode(&ek, files::op::DOWNLOAD_D, &body, reference, 1);
        let mut got = vec![0u8; want.len()];
        far.read_exact(&mut got).expect("the data frame");
        assert_eq!(got, want, "one streamed frame is one encoded frame");
    }

    #[test]
    fn an_empty_file_is_a_413_and_the_terminator_and_no_data_frame() {
        // A zero-length 414 *is* the end of the run, so a data frame for an
        // empty file would be a second terminator and one frame too many.
        let (_dir, tree) = share("empty");
        write_file(tree.root(), "nothing.bin", b"");

        let (mut conn, far, ek) = pair();
        let request = files::build_download_request(&["nothing.bin"], false).expect("encodes");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        let reader = drain(far, ek);
        let sent = serve_download(&mut conn, &tree, &acl, &who, &request, 3).expect("runs");
        assert_eq!(sent, 0);
        let frames = reader.join().expect("the reading thread");
        assert_eq!(frames.len(), 2, "the 413 and the terminator, and nothing between");
    }

    #[test]
    fn a_file_that_shrinks_under_the_run_fails_the_link_rather_than_short_sending() {
        // The header declared 40 bytes before the first read; the file holds
        // 10. There is no correct recovery inside the frame — the reader is
        // counting to a number already on the wire — so the link fails. The
        // per-frame loop this replaced could stop early and stay well-formed.
        let (_dir, tree) = share("shrink");
        write_file(tree.root(), "a.bin", b"0123456789");
        let (mut conn, _far, ek) = pair();
        let (mut file, _item) = tree.open_file(&comps(&["a.bin"])).expect("opens");
        let run = files::DownloadStream::new(&ek, 7, 40, false).expect("frames");
        let err = send_file_body(&mut conn, &mut file, 40, run).expect_err("must not succeed");
        assert!(
            matches!(
                err,
                ServeError::File(files::FileError::Truncated { got: 10, want: 40 })
            ),
            "got {err}"
        );
    }

    #[test]
    fn a_double_encrypted_download_re_encrypts_back_to_the_file() {
        // §7.4: the layer goes on in the cipher's DECRYPT direction under the
        // transfer key, so the client recovers the file by ECB-*encrypting*
        // what arrives and trimming by the 413's size.
        // 70 003 bytes: past one UPLOAD_SLICE socket write, so the layer is
        // applied across a slice boundary, and not a multiple of 16, so the
        // last block is the padded one.
        let (_dir, tree) = share("double");
        let body: Vec<u8> = (0..70_003u32).map(|i| (i % 97) as u8).collect();
        write_file(tree.root(), "blob.bin", &body);

        let (mut conn, far, ek) = pair();
        let reference = 9;
        let request = files::build_download_request(&["blob.bin"], true).expect("encodes");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        let reader = drain_padded(far, ek.clone());
        serve_download(&mut conn, &tree, &acl, &who, &request, reference).expect("runs");
        let frames = reader.join().expect("the reading thread");

        let [(h413, p413), (h414, p414), (_hend, pend)] = frames.as_slice() else {
            panic!("a download is exactly three frames, and this one was {}", frames.len());
        };
        let meta = files::parse_download_reply(&p413[..h413.length as usize]).expect("a 413");
        assert_eq!(meta.size, body.len() as u64);
        assert!(pend.is_empty());

        // **The two numbers differ, and that is the whole of it.** The header
        // declares the true file size, which is what the vendor declares; the
        // body on the wire is still the padded block run, because the layer is
        // applied a whole block at a time and the fill goes on before it. What
        // used to be asserted here was `h414.length == p414.len()`, the padded
        // declaration, described as deliberate — it was not the vendor's.
        assert_eq!(
            h414.length as u64,
            body.len() as u64,
            "the 414 declares the true file size"
        );
        assert_eq!(p414.len() % BLOCK_LEN, 0, "the body is still whole blocks");
        assert!(p414.len() >= body.len() && p414.len() - body.len() < BLOCK_LEN);
        let mut got = ecb_encrypt(&ek, p414).expect("whole blocks");
        got.truncate(body.len());
        assert_eq!(got, body);
    }

    #[test]
    fn the_414_declares_the_true_file_size_in_both_modes() {
        // The four cases the finding was measured on, dumped side by side: two
        // sizes, both connect options. `34` is smaller than one cipher block
        // and `200 003` is past several socket writes, and neither is a
        // multiple of 16, so both have a padded final block under double
        // encryption — which is where the declared length used to drift.
        //
        // The vendor's own numbers, from its server serving the same two files
        // to the same request with "Encrypt File Transfers" set: 200 003 and
        // 34. Ours were 200 016 and 48.
        //
        // This is the test that holds the field down, and it is not cosmetic:
        // driven against this server with the padded declaration put back, the
        // vendor's 1.620 client answered "Error. 0/34" and *"Received data
        // that was invalid according to the protocol. (ID 4/116)"* and wrote
        // no file at all, where the true size finishes and matches md5. See
        // [`send_file_body`]'s last section.
        //
        // Run with `--nocapture` for the dump; the assertions stand either way.
        for &size in &[34usize, 200_003usize] {
            for &double in &[false, true] {
                let (_dir, tree) = share("declared");
                let body: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
                write_file(tree.root(), "blob.bin", &body);

                let (mut conn, far, ek) = pair();
                let reference = 0x0102_0304u32;
                let request = files::build_download_request(&["blob.bin"], double).expect("encodes");
                let acl = stock_folder_access();
                let who = downloader(privileges::STOCK_USER);
                let reader = drain_padded(far, ek.clone());
                serve_download(&mut conn, &tree, &acl, &who, &request, reference).expect("runs");
                let frames = reader.join().expect("the reading thread");

                let [(h413, p413), (h414, p414), (hend, pend)] = frames.as_slice() else {
                    panic!("a download is exactly three frames, and this one was {}", frames.len());
                };
                let meta =
                    files::parse_download_reply(&p413[..h413.length as usize]).expect("a 413");
                println!(
                    "{size:>7}-byte file, {:<16}: 414 field0={:#010x} counter={} \
declared={:<7} body on the wire={:<7} (413 size={})",
                    if double { "double-encrypted" } else { "plain" },
                    h414.field0,
                    h414.counter,
                    h414.length,
                    p414.len(),
                    meta.size
                );

                // The field the finding is about.
                assert_eq!(
                    h414.length as usize, size,
                    "the 414 declares the true file size"
                );
                // And the 413 agrees with it, which is the pair a client sees.
                assert_eq!(meta.size, size as u64);
                // The wire is unchanged: a whole number of cipher blocks, no
                // more than 15 bytes past the file, in both modes.
                assert_eq!(p414.len() % BLOCK_LEN, 0);
                assert!(p414.len() >= size && p414.len() - size < BLOCK_LEN);
                // The reply rule holds on every frame of the run (§8).
                for hdr in [h413, h414, hend] {
                    assert_eq!(hdr.field0, reference);
                    assert_eq!(hdr.counter, 1);
                }
                assert!(pend.is_empty(), "a length-0 414 ends the run");

                // And the file comes back out of it. Plain is the frame cipher
                // alone; double is the frame cipher with the transfer-key layer
                // under it, undone by enciphering the padded body and trimming
                // to the declared length afterwards.
                let mut got = if double {
                    ecb_encrypt(&ek, p414).expect("whole blocks")
                } else {
                    p414.clone()
                };
                got.truncate(size);
                assert_eq!(got, body, "the file survives the round trip");
            }
        }
    }

    #[test]
    fn a_412_without_its_24_byte_header_is_answered_with_nothing_at_all() {
        // §7.4: the vendor silently drops it. Answering would be a behavioural
        // fingerprint; it would also tell a scanner it had found a KDX server.
        let (_dir, tree) = share("short412");
        let (mut conn, mut far, _ek) = pair();
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        let sent = serve_download(&mut conn, &tree, &acl, &who, &[0u8; 12], 5).expect("drops");
        assert_eq!(sent, 0);

        far.set_read_timeout(Some(std::time::Duration::from_millis(120)))
            .expect("a timeout");
        let mut byte = [0u8; 1];
        assert!(
            far.read(&mut byte).is_err(),
            "no reply, no error frame, nothing"
        );
    }

    #[test]
    fn an_account_without_the_download_bit_is_refused_with_1_20() {
        let (_dir, tree) = share("nodownload");
        write_file(tree.root(), "a.txt", b"hello");
        let (mut conn, mut far, ek) = pair();
        let request = files::build_download_request(&["a.txt"], false).expect("encodes");
        let acl = stock_folder_access();
        // Everything but download.
        let mut bitmap = privileges::STOCK_USER;
        bitmap[1] &= !privileges::bit::DOWNLOAD.1;
        let who = downloader(bitmap);
        let err = serve_download(&mut conn, &tree, &acl, &who, &request, 3)
            .expect_err("must refuse");
        assert!(matches!(err, ServeError::Denied(_)), "{err}");

        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        assert_eq!(hdr.field0, 3);
        assert_eq!(hdr.counter, 1);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor, e.opcode), (1, 20, files::op::DOWNLOAD));
    }

    #[test]
    fn a_missing_file_is_3_103_and_a_bad_path_is_1_10() {
        let (_dir, tree) = share("codes");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);

        let (mut conn, mut far, ek) = pair();
        let request = files::build_download_request(&["nope.txt"], false).expect("encodes");
        assert!(serve_download(&mut conn, &tree, &acl, &who, &request, 1).is_err());
        let (_hdr, payload) = read_frame_raw(&mut far, &ek);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (3, 103), "no such file");

        let (mut conn, mut far, ek) = pair();
        let mut request = vec![0u8; DOWNLOAD_HEADER_LEN];
        request[8..16].copy_from_slice(&files::DOWNLOAD_WHOLE_FILE);
        request.extend_from_slice(b"\x00\x01\x00\x00\xffAB"); // a lying length
        assert!(serve_download(&mut conn, &tree, &acl, &who, &request, 2).is_err());
        let (_hdr, payload) = read_frame_raw(&mut far, &ek);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (1, 10), "a malformed path");
    }

    #[test]
    fn a_path_naming_a_directory_is_no_such_file() {
        let (_dir, tree) = share("dirdl");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        let (mut conn, mut far, ek) = pair();
        // Exactly 24 bytes: a legal request naming the root, which is a folder.
        let mut request = vec![0u8; DOWNLOAD_HEADER_LEN];
        request[8..16].copy_from_slice(&files::DOWNLOAD_WHOLE_FILE);
        assert!(serve_download(&mut conn, &tree, &acl, &who, &request, 4).is_err());
        let (_hdr, payload) = read_frame_raw(&mut far, &ek);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (3, 103));
    }

    // --- §7.4 the upload half ---------------------------------------------

    /// One 415, built the way `kdx-net`'s client builds it.
    fn upload_415(dest: &[&str], name: &str, size: u64) -> Vec<u8> {
        files::build_upload_request(&files::UploadRequest {
            dest,
            filename: name,
            mime: "application/octet-stream",
            ftype: "",
            creator: "",
            size,
            created: 0x0000_03a2_51fd_7b80,
            modified: 0x0000_03a2_51fd_7b80,
        })
        .expect("a 415")
    }

    /// A frame, or `None` at end of stream — which is how a refused transfer
    /// link ends, and what `read_frame_raw` panics on.
    fn try_read_frame(s: &mut TcpStream, ek: &ExpandedKey) -> Option<(Header, Vec<u8>)> {
        let mut h = [0u8; HEADER_LEN];
        if s.read_exact(&mut h).is_err() {
            return None;
        }
        let hdr = Header::from_bytes(&header::decode(&decrypt_block(ek, &h)));
        let len = hdr.length as usize;
        if len == 0 {
            return Some((hdr, Vec::new()));
        }
        let pad = (BLOCK_LEN - len % BLOCK_LEN) % BLOCK_LEN;
        let mut raw = vec![0u8; len + pad];
        s.read_exact(&mut raw).ok()?;
        let mut plain = ecb_decrypt(ek, &raw)?;
        plain.truncate(len);
        Some((hdr, plain))
    }

    /// Drive the **client** half of an upload from a second thread.
    ///
    /// The server writes a 416 and then reads a run that may be far larger
    /// than the socket buffer, so the two halves have to run at once or the
    /// sizes worth testing deadlock — the mirror of [`drain`].
    ///
    /// Reads one frame first: a 416 means go on, anything else (a type-1) is
    /// the whole exchange and comes straight back. Then sends each chunk as
    /// its own 417, sends the zero-length terminator, and reads until the
    /// link closes.
    fn upload_client(
        mut far: TcpStream,
        ek: ExpandedKey,
        reference: u32,
        chunks: Vec<Vec<u8>>,
        terminate: bool,
    ) -> std::thread::JoinHandle<Vec<(Header, Vec<u8>)>> {
        std::thread::spawn(move || {
            let mut frames = Vec::new();
            // Deadlines, because both ends live in one test process: the
            // server-side `Conn` is still open while `join` waits, so a client
            // that reads "until the link closes" would be waiting for a close
            // the test itself is holding.
            let deadline = Some(std::time::Duration::from_secs(20));
            far.set_read_timeout(deadline).expect("a read deadline");
            far.set_write_timeout(deadline).expect("a write deadline");
            let Some(first) = try_read_frame(&mut far, &ek) else {
                return frames;
            };
            let go = first.0.msgtype == files::op::UPLOAD_R;
            frames.push(first);
            if !go {
                return frames;
            }
            for chunk in &chunks {
                if far
                    .write_all(&frame::encode(&ek, files::op::UPLOAD_D, chunk, reference, 0))
                    .is_err()
                {
                    return frames;
                }
            }
            if !terminate {
                // No terminator means the client went away mid-run, which is
                // what a resume is a resume *of*. Returning here drops the
                // socket, so the server sees the hang-up rather than both ends
                // waiting for the other — the deadlock this test harness had
                // in its first draft.
                return frames;
            }
            let _ = far.write_all(&frame::encode(&ek, files::op::UPLOAD_D, b"", reference, 0));
                while let Some(f) = try_read_frame(&mut far, &ek) {
                // A 418 finishes the transfer and a type-1 refuses it;
                // either way nothing more is coming, and waiting for the close
                // would be waiting for the test to end.
                let done =
                    f.0.msgtype == files::op::UPLOAD_C || f.0.msgtype == messages::op::ERROR;
                frames.push(f);
                if done {
                    break;
                }
            }
            frames
        })
    }

    /// An account that may upload but is not an administrator.
    fn uploader() -> TransferBinding {
        downloader(privileges::STOCK_USER)
    }

    /// The same account with *Can Upload Files* cleared.
    ///
    /// Built rather than taken from a stock class on purpose: **every** stock
    /// class may upload. `STOCK_GUEST`'s byte 1 is `0x30`, which is `0x20`
    /// download and `0x10` upload both set — a stock vendor server lets a
    /// guest upload, and a test that assumed otherwise would have been
    /// asserting the opposite of what it looked like it asserted.
    fn no_uploader() -> TransferBinding {
        let mut bits = privileges::STOCK_USER;
        bits[privileges::bit::UPLOAD.0] &= !privileges::bit::UPLOAD.1;
        downloader(bits)
    }

    /// [`pair`], with the timeouts `serve_transfer` would have set.
    ///
    /// Calling `serve_upload` directly skips that, and the failure mode is
    /// nasty: a test whose refusal does not fire blocks in the 417 read loop
    /// for ever instead of failing. With a deadline it fails, and says so.
    fn upload_pair() -> (Conn, TcpStream, ExpandedKey) {
        let (mut conn, far, ek) = pair();
        let deadline = Some(std::time::Duration::from_secs(20));
        conn.set_read_timeout(deadline).expect("a read deadline");
        conn.set_write_timeout(deadline).expect("a write deadline");
        (conn, far, ek)
    }

    /// A deterministic body of `n` bytes, distinct at every offset so a
    /// misplaced slice shows up as wrong content and not only as a wrong
    /// length.
    fn body_of(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    #[test]
    fn an_upload_is_416_then_a_417_run_then_418_and_the_file_lands() {
        // 200 003 bytes: past `UPLOAD_SLICE`, so the streaming read runs three
        // full buffers and a remainder, and not a multiple of 16, so the §3.2
        // padding of the last frame is a real trim rather than a no-op. Both
        // are `docs/HANDOFF.md` rule 2 — a size too small cannot discriminate.
        let (_dir, tree) = share("upload");
        let body = body_of(200_003);
        let acl = stock_folder_access();
        let who = uploader();

        let (mut conn, far, ek) = upload_pair();
        let reference = 0x3095_1825u32;
        let client = upload_client(far, ek, reference, vec![body.clone()], true);
        let request = upload_415(&["Uploads [UL]"], "hello.bin", body.len() as u64);
        let got = serve_upload(&mut conn, &tree, &acl, &who, &request, reference)
            .expect("the upload runs");
        assert_eq!(got, body.len() as u64);
        let frames = client.join().expect("the client thread");

        let [(h416, p416), (h418, p418)] = frames.as_slice() else {
            panic!("an upload is a 416 and a 418, and this was {}", frames.len());
        };
        for hdr in [h416, h418] {
            // §8: a reply echoes the request's reference and sets the counter
            // to 1. The vendor client refuses a transfer frame that does not.
            assert_eq!(hdr.field0, reference, "§8: a reply echoes the reference");
            assert_eq!(hdr.counter, 1, "§8: a reply's counter is 1");
        }
        assert_eq!(h416.msgtype, files::op::UPLOAD_R);
        assert_eq!(p416.len(), files::UPLOAD_READY_LEN);
        assert_eq!(
            files::parse_upload_ready(p416),
            Some(0),
            "nothing was held, so the resume point is 0"
        );
        assert_eq!(h418.msgtype, files::op::UPLOAD_C);
        assert!(p418.is_empty(), "a 418 is length 0");

        // The file, byte for byte — not merely the right length.
        let landed = tree.root().join("Uploads [UL]").join("hello.bin");
        assert_eq!(fs::read(&landed).expect("the file landed"), body);
        // And no partial left behind.
        assert!(!tree
            .root()
            .join("Uploads [UL]")
            .join(part_name("hello.bin"))
            .exists());
    }

    #[test]
    fn a_417_run_of_many_frames_arrives_whole_and_in_order() {
        // §7.4: *"the 'one data frame' rule is a limit of the original
        // server's reader, not of the protocol — the original client sends
        // many 417 frames for a large file, so a server must loop."* This is
        // that loop, and `docs/HANDOFF.md` rule 3: one iteration hides the whole
        // question of how the frames join up.
        //
        // Four frames of deliberately different lengths — 1, 65 536, 3 and
        // 100 000 — so a wrong stride cannot walk correctly by coincidence,
        // and two of them straddle `UPLOAD_SLICE`.
        let (_dir, tree) = share("upload-run");
        let sizes = [1usize, 65_536, 3, 100_000];
        let body = body_of(sizes.iter().sum());
        let mut chunks = Vec::new();
        let mut at = 0usize;
        for n in sizes {
            chunks.push(body[at..at + n].to_vec());
            at += n;
        }
        let acl = stock_folder_access();
        let who = uploader();

        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 9, chunks, true);
        let request = upload_415(&["Uploads [UL]"], "many.bin", body.len() as u64);
        let got =
            serve_upload(&mut conn, &tree, &acl, &who, &request, 9).expect("the upload runs");
        assert_eq!(got, body.len() as u64);
        let frames = client.join().expect("the client thread");
        assert_eq!(frames.len(), 2, "still one 416 and one 418");
        assert_eq!(frames[1].0.msgtype, files::op::UPLOAD_C);
        assert_eq!(
            fs::read(tree.root().join("Uploads [UL]").join("many.bin")).expect("landed"),
            body
        );
    }

    #[test]
    fn an_interrupted_upload_resumes_from_the_416_and_the_file_is_whole() {
        // The measurement §7.4 records, reproduced: interrupt a 200 000-byte
        // upload mid-run, ask again, and the 416 answers with what is held —
        // `00000000 00018000` in the live capture, 98 304 — and sending from
        // there completes the file byte for byte.
        let (_dir, tree) = share("upload-resume");
        let body = body_of(200_000);
        let acl = stock_folder_access();
        let who = uploader();
        let folder = tree.root().join("Uploads [UL]");

        // First attempt: 98 304 bytes and then a hang-up, with no terminator.
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 1, vec![body[..98_304].to_vec()], false);
        let request = upload_415(&["Uploads [UL]"], "big.bin", body.len() as u64);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 1)
            .expect_err("the client went away");
        assert!(matches!(err, ServeError::Conn(_)), "{err:?}");
        drop(client.join().expect("the client thread"));

        // Nothing published, and the partial holds exactly what arrived.
        assert!(!folder.join("big.bin").exists(), "nothing is published early");
        let partial = folder.join(part_name("big.bin"));
        assert_eq!(
            fs::metadata(&partial).expect("a partial").len(),
            98_304,
            "the partial is what the resume point is read from"
        );

        // Second attempt: the same 415, and the 416 says where to start.
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 2, vec![body[98_304..].to_vec()], true);
        let got = serve_upload(&mut conn, &tree, &acl, &who, &request, 2).expect("resumes");
        assert_eq!(got, (body.len() - 98_304) as u64, "only the remainder moved");
        let frames = client.join().expect("the client thread");
        assert_eq!(
            files::parse_upload_ready(&frames[0].1),
            Some(98_304),
            "§7.4: the resume point is what the server already holds"
        );
        assert_eq!(frames[1].0.msgtype, files::op::UPLOAD_C);
        assert_eq!(fs::read(folder.join("big.bin")).expect("landed"), body);
        assert!(!partial.exists(), "the partial is renamed, not copied");
    }

    #[test]
    fn a_stale_over_long_partial_is_started_over_not_appended_onto() {
        // A `.part` left longer than a fresh, SMALLER announcement is not a
        // resume point — the clamp starts over. Starting over must EMPTY the
        // partial, not append onto it: appending left the old bytes in front
        // of the new file while the arithmetic completion check
        // (resume + received == size) still passed, publishing a corrupt file
        // that never weighed what it was declared to weigh. This is the
        // regression test for that fix.
        let (_dir, tree) = share("upload-startover");
        let acl = stock_folder_access();
        let who = uploader();
        let folder = tree.root().join("Uploads [UL]");

        // Plant a 2 000-byte stale partial for this name (all 0xAB).
        let partial = folder.join(part_name("clip.bin"));
        fs::write(&partial, vec![0xAB_u8; 2_000]).expect("plant a stale partial");

        // Announce a SMALLER, distinct file (1 000 bytes) under the same name.
        let body = body_of(1_000);
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 30, vec![body.clone()], true);
        let request = upload_415(&["Uploads [UL]"], "clip.bin", body.len() as u64);
        let got = serve_upload(&mut conn, &tree, &acl, &who, &request, 30).expect("starts over");
        assert_eq!(got, body.len() as u64, "the whole small file moved");

        let frames = client.join().expect("the client thread");
        // The 416 starts from zero: an over-long partial is never a resume point.
        assert_eq!(files::parse_upload_ready(&frames[0].1), Some(0));
        assert_eq!(frames[1].0.msgtype, files::op::UPLOAD_C);

        // The published file is EXACTLY the new body — no 2 000 stale bytes in
        // front, and not a 3 000-byte total certified as a 1 000-byte upload.
        let landed = fs::read(folder.join("clip.bin")).expect("published");
        assert_eq!(landed.len(), 1_000, "the stale 2 000 bytes were dropped, not kept");
        assert_eq!(landed, body, "byte-for-byte the new file");
        assert!(!partial.exists(), "the partial was renamed, not left behind");
    }

    #[test]
    fn a_partial_upload_is_invisible_to_a_listing_and_unreachable_by_name() {
        // The reason the partial is dot-prefixed and `impl/kdxsrv`'s is not:
        // a visible `name.part` can be listed and downloaded while it is still
        // arriving, which hands somebody a truncated file that looks whole.
        let (_dir, tree) = share("upload-partial");
        let acl = stock_folder_access();
        let who = uploader();

        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 3, vec![body_of(4096)], false);
        let request = upload_415(&["Uploads [UL]"], "half.bin", 8192);
        let _ = serve_upload(&mut conn, &tree, &acl, &who, &request, 3);
        drop(client.join().expect("the client thread"));
        assert!(tree
            .root()
            .join("Uploads [UL]")
            .join(part_name("half.bin"))
            .exists());

        // Not in the listing.
        let listing = tree.list(&["Uploads [UL]".to_string()]).expect("a listing");
        assert!(
            listing.is_empty(),
            "a partial must not be listed: {:?}",
            listing.iter().map(|i| &i.name).collect::<Vec<_>>()
        );
        // And not reachable by its name either — `check_component` refuses a
        // leading dot, so there is no §7.3 path that names it.
        let err = tree
            .info(&[
                "Uploads [UL]".to_string(),
                part_name("half.bin"),
            ])
            .expect_err("a dotfile is not addressable");
        assert!(matches!(err, TreeError::BadComponent { .. }), "{err:?}");
    }

    #[test]
    fn an_upload_that_ends_at_the_wrong_length_is_refused_and_keeps_its_partial() {
        // The terminator means "that was all of it", so at that point what
        // arrived must be what the 415 announced. `impl/kdxsrv` renames
        // whatever it got, which publishes a truncated file that looks whole —
        // the silent-wrong-output failure `docs/HANDOFF.md` exists to prevent.
        let (_dir, tree) = share("upload-short");
        let acl = stock_folder_access();
        let who = uploader();

        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 4, vec![body_of(100)], true);
        let request = upload_415(&["Uploads [UL]"], "short.bin", 200);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 4)
            .expect_err("100 bytes is not 200");
        assert!(matches!(err, ServeError::Denied(_)), "{err:?}");
        let frames = client.join().expect("the client thread");

        // A 416, then a type-1 — and no 418, which is what a client waits for.
        assert_eq!(frames[0].0.msgtype, files::op::UPLOAD_R);
        let last = frames.last().expect("a refusal");
        assert_eq!(last.0.msgtype, messages::op::ERROR);
        let e = messages::parse_error(&last.1).expect("a type-1");
        assert_eq!((e.major, e.minor), (1, 20));
        assert_eq!(e.opcode, files::op::UPLOAD);

        let folder = tree.root().join("Uploads [UL]");
        assert!(!folder.join("short.bin").exists(), "nothing published");
        assert_eq!(
            fs::metadata(folder.join(part_name("short.bin")))
                .expect("the partial stays, so the transfer can be resumed")
                .len(),
            100
        );
    }

    #[test]
    fn a_417_run_longer_than_the_415_declared_is_stopped() {
        // Both halves of the bound, in one test. The per-frame cap refuses a
        // single frame larger than the file owes; the running total refuses a
        // *run* of small ones. Without the second, `TRANSFER_CONTROL_FLOOR`
        // lets a peer that declared twenty bytes write 4 KiB frames for ever.
        let (_dir, tree) = share("upload-over");
        let acl = stock_folder_access();
        let who = uploader();

        // One frame larger than the declaration: refused at the header, before
        // a byte of its body is read. 5000 bytes rather than something huge
        // because the *cap* is `max(remaining, TRANSFER_CONTROL_FLOOR)` — 4096
        // here — and because a frame the server never drains has to fit the
        // socket buffer or this test waits out its own write deadline.
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 5, vec![body_of(5000)], true);
        let request = upload_415(&["Uploads [UL]"], "over.bin", 20);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 5)
            .expect_err("5000 bytes were not offered");
        assert!(
            matches!(err, ServeError::Conn(ConnError::FrameTooLarge { .. })),
            "{err:?}"
        );
        // Neither of these refusals answers: §6 N-15's rule for a frame a
        // transfer link will not serve is to close without a reply, and a peer
        // that has already sent more than it offered is not owed an
        // explanation. So the test has to close the server end itself, or the
        // client waits out its own deadline for a frame that is not coming.
        conn.shutdown().expect("close the server end");
        drop(client.join().expect("the client thread"));
        assert!(!tree.root().join("Uploads [UL]").join("over.bin").exists());

        // Many small frames that add up past it: refused on the total. Each is
        // under `TRANSFER_CONTROL_FLOOR`, so no single header is refusable.
        let (mut conn, far, ek) = upload_pair();
        let chunks = vec![body_of(1000); 4];
        let client = upload_client(far, ek, 6, chunks, true);
        let request = upload_415(&["Uploads [UL]"], "creep.bin", 1500);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 6)
            .expect_err("4000 bytes were not offered either");
        assert!(matches!(err, ServeError::Denied(_)), "{err:?}");
        conn.shutdown().expect("close the server end");
        drop(client.join().expect("the client thread"));
        assert!(!tree.root().join("Uploads [UL]").join("creep.bin").exists());
    }

    #[test]
    fn the_upload_gates_are_the_account_bit_then_the_folder_then_the_name() {
        let (_dir, tree) = share("upload-gates");
        let acl = stock_folder_access();

        // 1. The account bit — §7.5 byte 1 `0x10`, one bit away from
        // download's `0x20`.
        assert!(
            privileges::has_bit(&privileges::STOCK_GUEST, privileges::bit::UPLOAD),
            "every stock class may upload, guest included — so the account \
             that may not has to be built"
        );
        let (mut conn, mut far, ek) = upload_pair();
        let who = no_uploader();
        let request = upload_415(&["Uploads [UL]"], "no.bin", 4);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 7)
            .expect_err("a guest may not upload");
        assert!(matches!(err, ServeError::Denied(_)), "{err:?}");
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (1, 20));
        // Refused before the 416, so the client is never told to send.
        assert_eq!(hdr.field0, 7);

        // 2. The name. `check_component` is the gate and it runs before a byte
        // of the file is asked for.
        for name in ["../../etc/passwd", "..", ".hidden", ""] {
            let (mut conn, mut far, ek) = upload_pair();
            let request = upload_415(&[], name, 4);
            let err = serve_upload(&mut conn, &tree, &acl, &uploader(), &request, 8)
                .expect_err("{name} is not a filename");
            assert!(matches!(err, ServeError::Tree(_)), "{name:?}: {err:?}");
            let (hdr, _) = read_frame_raw(&mut far, &ek);
            assert_eq!(hdr.msgtype, messages::op::ERROR, "{name:?}");
        }
        assert!(!tree.root().join("passwd").exists());

        // 3. A destination that is not a folder.
        write_file(tree.root(), "a.txt", b"hi");
        let (mut conn, mut far, ek) = upload_pair();
        let request = upload_415(&["a.txt"], "b.txt", 4);
        let err = serve_upload(&mut conn, &tree, &acl, &uploader(), &request, 10)
            .expect_err("a file is not a destination");
        assert!(matches!(err, ServeError::Tree(TreeError::NotAFolder)), "{err:?}");
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (3, 104));

        // 4. §7.8, and it is why every upload test above names a folder: the
        // stock `[Default]` item does **not** give a User `create_files`, so
        // the share root is not writable by an ordinary account on a fresh
        // server. `Uploads [UL]` is the folder that exists to be written to.
        let mask = tree
            .folder_mask_at(&acl, privileges::USER_CLASS, &[])
            .expect("the root's mask");
        assert!(!privileges::folder_allows(mask, "create_files"));
        let (mut conn, mut far, ek) = upload_pair();
        let request = upload_415(&[], "root.bin", 4);
        let err = serve_upload(&mut conn, &tree, &acl, &uploader(), &request, 11)
            .expect_err("the root is not a drop box");
        assert!(matches!(err, ServeError::Denied(_)), "{err:?}");
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        assert_eq!(
            messages::parse_error(&payload).map(|e| (e.major, e.minor)),
            Some((1, 20))
        );
        assert!(!tree.root().join("root.bin").exists());
    }

    #[test]
    fn an_upload_into_a_drop_box_needs_create_files_and_not_see_folder() {
        // The stock `Admin Dropbox [DB]` is the shape the share exists to
        // demonstrate: a User may put a file in and may not read the folder
        // back. Requiring `see_folder` for an upload would break exactly that,
        // so the gate is `create_files` alone.
        let (_dir, tree) = share("upload-dropbox");
        let acl = stock_folder_access();
        let who = uploader();
        let mask = tree
            .folder_mask_at(&acl, who.class_id, &["Admin Dropbox [DB]".to_string()])
            .expect("a mask");
        assert!(
            privileges::folder_allows(mask, "create_files"),
            "the stock DB item lets a User create files"
        );
        assert!(
            !privileges::folder_allows(mask, "see_folder_content"),
            "and not read them back — that is what makes it a drop box"
        );

        let body = body_of(64);
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 11, vec![body.clone()], true);
        let request = upload_415(&["Admin Dropbox [DB]"], "drop.bin", body.len() as u64);
        serve_upload(&mut conn, &tree, &acl, &who, &request, 11).expect("a drop box takes it");
        drop(client.join().expect("the client thread"));
        assert_eq!(
            fs::read(tree.root().join("Admin Dropbox [DB]").join("drop.bin")).expect("landed"),
            body
        );
        // And the folder still cannot be read back by that account.
        let listed = tree
            .visible_in(
                &acl,
                who.admin,
                who.class_id,
                &["Admin Dropbox [DB]".to_string()],
                tree.list(&["Admin Dropbox [DB]".to_string()]).expect("a listing"),
            )
            .expect("a filtered listing");
        assert!(listed.is_empty(), "a drop box does not list what is in it");
    }

    #[test]
    fn overwriting_a_file_that_is_already_there_needs_modify_file_contents() {
        // Ours, and §7.8's own vocabulary: `impl/kdxsrv` overwrites silently,
        // so an account with `create_files` alone can destroy a file it may
        // not delete, rename or read.
        let (_dir, tree) = share("upload-overwrite");
        let folder = tree.root().join("Uploads [UL]");
        write_file(&folder, "keep.bin", b"the original");
        let who = uploader();

        // Without the bit: refused, and the original is untouched.
        let mut acl = stock_folder_access();
        for item in acl.iter_mut() {
            item.class_privileges[who.class_id as usize] =
                privileges::folder_privilege_mask(&["see_folder", "create_files"]);
        }
        let (mut conn, mut far, ek) = upload_pair();
        let request = upload_415(&["Uploads [UL]"], "keep.bin", 4);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 12)
            .expect_err("no modify_file_contents");
        assert!(matches!(err, ServeError::Denied(_)), "{err:?}");
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        assert_eq!(
            messages::parse_error(&payload).map(|e| (e.major, e.minor)),
            Some((1, 20))
        );
        assert_eq!(fs::read(folder.join("keep.bin")).expect("still there"), b"the original");

        // With it: the file is replaced.
        for item in acl.iter_mut() {
            item.class_privileges[who.class_id as usize] = privileges::folder_privilege_mask(&[
                "see_folder",
                "create_files",
                "modify_file_contents",
            ]);
        }
        let body = body_of(4);
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 13, vec![body.clone()], true);
        serve_upload(&mut conn, &tree, &acl, &who, &request, 13).expect("the bit is there now");
        drop(client.join().expect("the client thread"));
        assert_eq!(fs::read(folder.join("keep.bin")).expect("replaced"), body);
    }

    #[test]
    fn two_uploads_of_one_name_do_not_share_a_partial() {
        // Two clients dropping the same file into `Uploads [UL]` is the
        // ordinary way to reach this, and a retry after a timeout races the
        // connection it is retrying. Both would stat the same partial, get the
        // same resume point and append: what lands is the two streams
        // interleaved, at a length that passes the completion check about half
        // the time.
        //
        // Driven through `UploadSlot` rather than through two live links and a
        // sleep: what is being asserted is that the claim excludes, and a test
        // that has to guess how long the first upload takes to reach its read
        // loop asserts the timing instead.
        let (_dir, tree) = share("upload-race");
        let acl = stock_folder_access();
        let who = uploader();
        let folder = tree.root().join("Uploads [UL]");
        let partial = folder.join(part_name("same.bin"));

        // The claim is exclusive, and a second one for the same path fails
        // whether or not the file exists yet.
        let held = UploadSlot::claim(&partial).expect("the first claim");
        assert!(UploadSlot::claim(&partial).is_none(), "two claims on one path");
        // A different name in the same folder is not blocked.
        let other = UploadSlot::claim(&folder.join(part_name("else.bin")));
        assert!(other.is_some(), "one busy name does not close the folder");
        drop(other);

        // An upload for the claimed name is refused before its 416, so the
        // client is never told to start sending.
        let (mut conn, mut far, ek) = upload_pair();
        let request = upload_415(&["Uploads [UL]"], "same.bin", 8192);
        let err = serve_upload(&mut conn, &tree, &acl, &who, &request, 15)
            .expect_err("the partial is claimed");
        assert!(matches!(err, ServeError::Denied(_)), "{err:?}");
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR, "refused before any 416");
        assert_eq!(
            messages::parse_error(&payload).map(|e| (e.major, e.minor)),
            Some((1, 20))
        );
        assert!(!partial.exists(), "and nothing was written under the claim");

        // Released, and the same upload goes through.
        drop(held);
        let body = body_of(8192);
        let (mut conn, far, ek) = upload_pair();
        let client = upload_client(far, ek, 16, vec![body.clone()], true);
        serve_upload(&mut conn, &tree, &acl, &who, &request, 16).expect("the claim is free");
        drop(client.join().expect("the client thread"));
        assert_eq!(fs::read(folder.join("same.bin")).expect("landed"), body);
    }

    #[test]
    fn the_transfer_link_dispatches_a_415_as_well_as_a_412() {
        // §6 N-15's other half: the link serves both transfer requests and
        // nothing else, and the 415 arm was `Ok(())` — a silent close that a
        // client reads as a failed transfer — until this slice.
        let (_dir, tree) = share("dispatch-415");
        let acl = stock_folder_access();
        let who = uploader();
        let body = body_of(64);

        let (mut conn, mut far, ek) = upload_pair();
        let request = upload_415(&["Uploads [UL]"], "via-dispatch.bin", body.len() as u64);
        far.write_all(&frame::encode(&ek, files::op::UPLOAD, &request, 21, 0))
            .expect("a 415");
        let client = std::thread::spawn(move || {
            let (hdr, payload) = try_read_frame(&mut far, &ek).expect("a 416");
            assert_eq!(hdr.msgtype, files::op::UPLOAD_R);
            assert_eq!(files::parse_upload_ready(&payload), Some(0));
            far.write_all(&frame::encode(&ek, files::op::UPLOAD_D, &body, 21, 0))
                .expect("the data");
            far.write_all(&frame::encode(&ek, files::op::UPLOAD_D, b"", 21, 0))
                .expect("the terminator");
            let (done, _) = try_read_frame(&mut far, &ek).expect("a 418");
            assert_eq!(done.msgtype, files::op::UPLOAD_C);
            assert_eq!(done.field0, 21);
        });
        serve_transfer(&mut conn, &tree, &acl, &who).expect("serves an upload");
        client.join().expect("the client thread");
        assert_eq!(
            fs::read(tree.root().join("Uploads [UL]").join("via-dispatch.bin")).expect("landed"),
            body_of(64)
        );
    }

    #[test]
    fn the_transfer_link_dispatches_a_412_and_drops_everything_else() {
        // §6 N-15: the link authenticates by *user id* rather than by login, so
        // letting a 400 through would make it a second command channel with a
        // weaker credential.
        let (_dir, tree) = share("dispatch");
        write_file(tree.root(), "a.txt", b"hi");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);

        // A 412 is served.
        let (mut conn, mut far, ek) = pair();
        let request = files::build_download_request(&["a.txt"], false).expect("encodes");
        far.write_all(&frame::encode(&ek, files::op::DOWNLOAD, &request, 11, 0))
            .expect("a 412");
        serve_transfer(&mut conn, &tree, &acl, &who).expect("serves");
        let (hdr, _payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, files::op::DOWNLOAD_R);
        assert_eq!(hdr.field0, 11);

        // A 400 on the same kind of link is not.
        let (mut conn, mut far, ek) = pair();
        far.write_all(&frame::encode(&ek, files::op::GET_FILE_LIST, b"", 12, 0))
            .expect("a 400");
        serve_transfer(&mut conn, &tree, &acl, &who).expect("closes cleanly");
        far.set_read_timeout(Some(std::time::Duration::from_millis(120)))
            .expect("a timeout");
        let mut byte = [0u8; 1];
        assert!(far.read(&mut byte).is_err(), "no reply to a 400 here");
    }

    #[cfg(unix)]
    #[test]
    fn a_download_through_an_alias_is_refused_by_the_folder_it_lands_in() {
        // The demonstrated bypass, end to end and on the link that actually
        // moves file bytes:
        //
        //   download ['admin dropbox [db]', 'secret.txt']
        //       -> b'TOP SECRET DROPBOX CONTENT\n'
        //
        // Spelled here as the alias, so the test proves the fix on every
        // filesystem rather than only on one that folds case.
        let (_dir, tree) = share("landing-412");
        write_file(
            &tree.root().join("Admin Dropbox [DB]"),
            "secret.txt",
            b"TOP SECRET DROPBOX CONTENT\n",
        );
        std::os::unix::fs::symlink(
            tree.root().join("Admin Dropbox [DB]"),
            tree.root().join("mailbox"),
        )
        .expect("an alias");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);

        let (mut conn, mut far, ek) = pair();
        let request =
            files::build_download_request(&["mailbox", "secret.txt"], false).expect("encodes");
        let err = serve_download(&mut conn, &tree, &acl, &who, &request, 21)
            .expect_err("the drop box governs it");
        assert!(matches!(err, ServeError::Denied(_)), "{err}");

        // One type-1 and nothing else: no 413, so not a byte of the file and
        // not its size or its dates either.
        let (hdr, payload) = read_frame_raw(&mut far, &ek);
        assert_eq!(hdr.msgtype, messages::op::ERROR);
        assert_eq!(hdr.field0, 21);
        let e = messages::parse_error(&payload).expect("a type-1");
        assert_eq!((e.major, e.minor), (1, 20));
        far.set_read_timeout(Some(std::time::Duration::from_millis(120)))
            .expect("a timeout");
        let mut byte = [0u8; 1];
        assert!(far.read(&mut byte).is_err(), "nothing follows the refusal");
    }

    #[test]
    fn a_session_cannot_hold_more_transfer_links_than_the_cap() {
        // One session held **300** at once: 300 threads and 300 file
        // descriptors, each idle for up to TRANSFER_TIMEOUT, and 300 was the
        // tester's loop limit rather than the server's.
        //
        // A private table, not the process-wide one `serve_transfer` uses: a
        // test that filled the real counter would fail whichever other test
        // happened to open a link beside it.
        let live: Mutex<Vec<(u32, usize)>> = Mutex::new(Vec::new());
        let take = |id: u32| TransferSlot::acquire(&live, id, MAX_TRANSFERS_PER_SESSION, 1000);

        let mut held: Vec<TransferSlot<'_>> = Vec::new();
        for _ in 0..MAX_TRANSFERS_PER_SESSION {
            held.push(take(7).expect("under the cap"));
        }
        assert!(take(7).is_none(), "the cap is the cap");
        // Another session is unaffected: this is a per-session limit and not a
        // way for one account to lock the rest out.
        let other = take(8).expect("a different session");
        // Releasing one frees exactly one.
        drop(held.pop());
        let again = take(7).expect("a released slot comes back");
        assert!(take(7).is_none());

        drop(again);
        drop(other);
        drop(held);
        // The table empties as sessions finish, so it is bounded by the number
        // transferring right now and not by the number that ever transferred.
        assert!(recover(live.lock()).is_empty());
    }

    #[test]
    fn the_overall_transfer_cap_holds_across_sessions() {
        // The per-session cap alone is 256 accounts times eight links.
        let live: Mutex<Vec<(u32, usize)>> = Mutex::new(Vec::new());
        let mut held: Vec<TransferSlot<'_>> = Vec::new();
        for id in 0..6u32 {
            for _ in 0..2 {
                held.push(
                    TransferSlot::acquire(&live, id, 2, 12).expect("under both caps"),
                );
            }
        }
        assert!(
            TransferSlot::acquire(&live, 99, 2, 12).is_none(),
            "a fresh session cannot start one either"
        );
        drop(held.pop());
        assert!(TransferSlot::acquire(&live, 99, 2, 12).is_some());
    }

    #[test]
    fn a_listing_this_server_will_build_is_one_it_can_frame() {
        // The two caps used to disagree: 20 000 entries against a 1 MiB
        // outbound cap, which holds 17 476 of the shortest possible §6.3
        // record. A folder between the two was read, described, sorted and
        // encoded, and then refused by the frame layer.
        let cap = DEFAULT_MAX_PAYLOAD as usize;
        assert!(4 + MAX_LIST_ENTRIES * MIN_FILE_RECORD <= cap);
        assert!(4 + MAX_LIST_ENTRIES.saturating_add(1) * MIN_FILE_RECORD > cap);
        // And the shortest record really is that long: the fixed head, a
        // one-byte name, rounded up to four.
        let item = FileItem {
            kind_word: KIND_FILE,
            name: "a".to_string(),
            ..FileItem::default()
        };
        assert_eq!(files::build_file_record(&item).len(), MIN_FILE_RECORD);
        assert_eq!(
            files::build_file_list(std::slice::from_ref(&item)).len(),
            4 + MIN_FILE_RECORD
        );
        // The tagged form is never shorter, so the bound holds for it too.
        assert!(files::build_file_record_tagged(&item).len() >= MIN_FILE_RECORD);
    }

    #[test]
    fn a_transfer_link_caps_its_request_frame_at_64_kib() {
        // `Conn`'s 64 MiB default is sized for a 417 upload frame carrying a
        // whole file; no *request* in this area is larger than a path block.
        let (_dir, tree) = share("cap412");
        let acl = stock_folder_access();
        let who = downloader(privileges::STOCK_USER);
        let (mut conn, mut far, ek) = pair();
        let huge = vec![0u8; REQUEST_MAX_PAYLOAD as usize + 16];
        far.write_all(&frame::encode(&ek, files::op::DOWNLOAD, &huge, 13, 0))
            .expect("a huge 412");
        let err = serve_transfer(&mut conn, &tree, &acl, &who).expect_err("refused");
        assert!(
            matches!(
                err,
                ServeError::Conn(ConnError::FrameTooLarge { max, .. }) if max == REQUEST_MAX_PAYLOAD
            ),
            "{err}"
        );
    }

    // --- hostile input -----------------------------------------------------

    #[test]
    fn nothing_a_peer_can_send_makes_the_path_layer_panic() {
        let (_dir, tree) = share("fuzz");
        let mut rng = Lcg(0x5eed);
        for _ in 0..4000 {
            let n = (rng.byte() as usize) % 48;
            let payload = rng.bytes(n);
            // Neither of these may panic, however the bytes fall.
            if let Ok(path) = request_path(&payload) {
                let _ = tree.resolve(&path);
                let _ = tree.list(&path);
                let _ = tree.info(&path);
                let _ = tree.open_file(&path);
            }
            let _ = files::parse_download_request(&payload);
        }
        // And the shapes a hostile client would actually choose.
        for payload in [
            vec![0xff, 0xff],
            vec![0xff, 0xff, 0xff, 0xff],
            vec![0x00, 0x01, 0x00, 0x00, 0xff],
            vec![0x00, 0x00, 0x00],
            b"\x00\x01\x00\x00\x02..".to_vec(),
            b"\x00\x02\x00\x00\x01a\x00\x00\x01/".to_vec(),
        ] {
            if let Ok(path) = request_path(&payload) {
                let _ = tree.resolve(&path);
            }
        }
    }

    #[test]
    fn a_deep_but_legal_path_costs_no_syscall_before_it_is_refused() {
        // 64 components is the limit; §7.3's own field allows 65535 of up to
        // 255 bytes each, which is a 16 MB path a client can make us
        // canonicalise. The refusal is arithmetic, not a walk.
        let (_dir, tree) = share("deep");
        let deep: Vec<String> = (0..MAX_PATH_COMPONENTS + 1).map(|_| "x".to_string()).collect();
        assert!(matches!(tree.resolve(&deep), Err(TreeError::TooDeep(_))));
        let wide: Vec<String> = (0..40).map(|_| "a".repeat(200)).collect();
        assert!(matches!(tree.resolve(&wide), Err(TreeError::TooLong(_))));
    }

    #[test]
    fn read_fill_comes_up_short_only_at_the_end_of_the_file() {
        // Under the one-frame rule a short read is not a smaller frame but a
        // desynchronised stream, so the only short answer allowed is EOF.
        let dir = TempDir::new("readfill");
        write_file(dir.path(), "x.bin", &[9u8; 100]);
        let mut f = File::open(dir.path().join("x.bin")).expect("opens");
        let mut buf = [0u8; 40];
        assert_eq!(read_fill(&mut f, &mut buf).expect("reads"), 40);
        assert!(buf.iter().all(|b| *b == 9));
        assert_eq!(read_fill(&mut f, &mut buf).expect("reads"), 40);
        assert_eq!(read_fill(&mut f, &mut buf).expect("reads"), 20, "the tail");
        assert_eq!(read_fill(&mut f, &mut buf).expect("reads"), 0, "the end");
        assert_eq!(read_fill(&mut f, &mut []).expect("reads"), 0, "no bytes wanted");
    }
}
