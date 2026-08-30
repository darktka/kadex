//! The server's shared state — protocol.md §6, §7.5, §7.6, §7.8, §7.10, §8.
//!
//! Everything a KDX daemon has to remember and everything it has to say. One
//! [`State`] is shared by every connection thread; a session loop and a file
//! service are meant to be writable against this module alone, without
//! reaching into it.
//!
//! # Why this file is one file
//!
//! The porting notes lay this area out as four modules — `state`,
//! `privileges`, `records` and `store`. This was written under a scope of
//! `state.rs` and nothing else, so the other three live here: `privileges` and
//! `records` as **inline submodules** ([`privileges`], [`records`]), and the
//! store as the four top-level items [`Store`], [`Snapshot`], [`MemoryStore`]
//! and [`StoreError`]. Splitting them into files later is a pure move —
//! nothing outside this file names their internals — and `use` sites would
//! change from `state::privileges::bit` to `privileges::bit` and no more.
//!
//! `main.rs` needs `mod state;` for any of this to be compiled at all.
//!
//! # The two rules that a server gets wrong invisibly
//!
//! **Framing (§8, `CONFIRMED`).** A *reply* echoes the request's frame
//! reference in `field0` **and** sets the header counter to **1**. A
//! server-initiated *push* uses its own reference and counter **0**. Both
//! halves of the reply rule are load-bearing: a byte-perfect 401 carrying our
//! own reference — or the right reference and a zero counter — leaves the
//! vendor client's File Browser on *"Waiting for list…"* forever with the
//! correct bytes already delivered and decrypted. Our own client never notices,
//! because it reads replies in order and ignores the tag. That is why
//! [`Handle::push`] and [`Handle::reply`] are two methods and why the request's
//! reference is threaded through as an argument instead of being kept as
//! connection state the way `impl/kdxsrv` keeps it (see [`Handle`]).
//!
//! **Locking, and the thing locking alone does not fix.** No fan-out ever
//! touches a socket while `Inner` is locked: every push snapshots
//! `Vec<Arc<Handle>>` under the lock, drops it, and only then sends. The Python
//! gets away without this because of the GIL; in Rust a single peer that stops
//! reading fills its socket buffer, blocks `write_all`, and would wedge every
//! other thread on the server (§6.9).
//!
//! Releasing the lock is necessary and **not sufficient**. Writing on the
//! speaker's own thread, lock or no lock, still makes one silent peer
//! everybody else's problem: it is the speaker who waits out the timeout, once
//! per stalled peer, before their own request is answered. So a `Handle` does
//! not write at all. It owns a bounded outbound queue and a thread of its own,
//! and a fan-out is N queue appends — see [`Handle`] and [`OUTBOX_MAX_BYTES`].
//!
//! # Endianness
//!
//! **Every multi-byte integer in this module is big-endian.** The only
//! little-endian quantities in KDX are the handshake opener's three session
//! words and the frame padding's LCG, both of which live inside `kdx-proto` and
//! `kdx-net`. A `to_le_bytes` anywhere in this file is a bug.
//!
//! # Panic budget
//!
//! Zero. Nothing that arrives from a socket is indexed, unwrapped, cast
//! narrowing, or used in unchecked arithmetic. The workspace builds with
//! `panic = "abort"`, so a panic here is not a caught exception like the
//! Python's blanket `except Exception` — it is the whole daemon.

// `kdx-server` is a binary-only crate — a `[[bin]]` and no `[lib]` — so rustc
// measures every item here against what `main` happens to reach and calls the
// rest dead. This module is a library: its callers are the session loop, the
// file service and the accept path, not `main`, and most of its surface exists
// so that those can be written without reaching into it. The allow is scoped to
// this file and should be deleted the day the crate grows a `[lib]` target,
// where the public surface is the point rather than an accident of
// reachability. `accept.rs` carries the same allow for the same reason.
#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::io::Write;
use std::net::{Shutdown, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, RwLock};
use std::thread;
use std::time::Duration;

use kdx_net::messages::{self, kdx_now, round4, wire_capped, Icon, UserRecord};
use kdx_net::folder as netfolder;
use kdx_net::news::{self, NewsMessage, NewsgroupInfo};
use kdx_proto::frame;
use kdx_proto::ExpandedKey;

// The one thing this module takes from a sibling, and it is deliberate.
// `accept::same_login` is the handshake's login comparator (§4.3), and its own
// doc comment states what it needs in return: a store must never hold two
// accounts that differ only by case. `create_account` enforces that, and
// `account_folded` answers the lookup the comparator drives. Both call the
// comparator itself rather than restating its rule, because a second spelling
// of the fold is exactly how the two could drift back apart.
use crate::accept::same_login;

// Re-exported so a session loop can name every constant it needs through this
// one module. In a binary-only crate rustc measures a `pub use` against what
// `main` reaches, exactly as it does an item, so the unreached ones read as
// unused imports; the allow goes with the `#![allow(dead_code)]` above and
// leaves genuine unused imports elsewhere in the file still warning.
#[allow(unused_imports)]
pub use kdx_net::messages::{
    DEFAULT_BACKGROUND, DEFAULT_FOREGROUND, KDX_EPOCH_TO_UNIX_MS, PM_MAX, PUBLIC_CHAT,
    USER_DEPARTED_WORD, VERSION_WORD,
};
#[allow(unused_imports)]
pub use kdx_proto::GUEST_KEY;
#[allow(unused_imports)]
pub use kdx_net::news::{
    ARCHIVE_DEFAULT_KB, ARCHIVE_MAX_KB, BODY_MAX, TITLE_MAX, POST_ADMIN_ONLY as NEWS_POST_ADMIN_ONLY,
    READ_ALL as NEWS_READ_ALL,
};

// ===========================================================================
// privileges — the 16-byte account bitmap (§7.5) and the 32-bit folder mask
// (§7.8). Two different conventions, one module, so they cannot be confused
// at a call site.
// ===========================================================================

/// The account privilege bitmap (§7.5) and the folder-access privilege mask
/// (§7.8).
///
/// Recovered by driving the vendor client's own class editor against a server
/// and logging what it sent: tick one box, Save, read the 504 bitmap, repeat.
/// The bits are **not** in the order the editor lists them — Download, Upload
/// and Create Aliases are `0x20`, `0x10` and `0x01` of the same byte, then
/// Move/Rename/Delete jump to the next byte, then Empty Trash comes *back* to
/// the first — so reading the list top to bottom and assigning bits in order
/// would have been wrong in a way that looked right.
///
/// Two labels in an earlier pass were one row out and are corrected here: byte
/// 4 bit `0x08` is *Join Chat On Connect*, not "Can Send Messages", and byte 4
/// bit `0x80` is *Can Send Messages*, not "Can Broadcast Messages". The first
/// pass scrolled the editor and counted rows against a screenshot taken in a
/// **different scroll state**, and the list keeps its scroll position between
/// opens, so "scroll down N" is not a fixed place. The stock Guest bitmap
/// settles it independently — see the cross-check in this file's tests, which
/// is what caught the error.
pub mod privileges {
    /// The bitmap is 16 bytes wherever it appears: 503, 506, 507, 510, 511 and
    /// the session record at `+0x44`.
    pub const PERM_LEN: usize = 16;

    /// `name -> (byte index, bit mask)`. Thirty-seven of the editor's fifty
    /// rows are mapped.
    ///
    /// Grades, from the recovery notes: `C` corroborated both ways in the
    /// editor, `B` confirmed by behaviour against a real server, `L` the bit is
    /// certain and the label follows from the editor's row order.
    pub const BITS: [(&str, usize, u8); 39] = [
        // File System — C. Captured with the list unscrolled, so the row order
        // was not in doubt.
        ("download", 1, 0x20),
        ("upload", 1, 0x10),
        ("empty_trash", 1, 0x04),
        ("create_alias", 1, 0x01),
        ("move", 2, 0x80),
        ("rename", 2, 0x40),
        ("delete", 2, 0x20),
        // Chat & Messaging — C for the first three, L for the rest.
        ("join_chat", 3, 0x02),
        ("send_chat", 3, 0x01),
        ("send_messages", 4, 0x80),
        ("create_private_chat", 4, 0x20),
        ("set_chat_topic", 4, 0x10),
        ("join_chat_on_connect", 4, 0x08),
        // B, and the one row in this table that was never in §7.5's: byte 4
        // bit 0x04 is *Can Create/Modify Chats*. It is the bit `has`'s own
        // comment names as unmapped, and it was found by sweeping one account
        // per bit against a stock 1.620 — see [`bit::CREATE_MODIFY_CHATS`].
        ("create_modify_chats", 4, 0x04),
        // Users — B. An account was created carrying a single bit plus Can
        // Login and asked a real server to do things; what it was then
        // permitted is what the bit means. A better oracle than the editor for
        // a server, because it names the operation actually gated.
        ("get_user_info", 5, 0x80),
        ("disconnect_users", 5, 0x40),
        ("cannot_be_disconnected", 5, 0x20),
        // Accounts — B for the first three, L for the fourth (the editor's
        // Accounts rows tick 0x20/0x10/0x08/0x04 in order).
        ("view_accounts", 6, 0x20),
        ("create_accounts", 6, 0x10),
        ("modify_accounts", 6, 0x08),
        ("change_own_password", 6, 0x04),
        // Miscellaneous — C for login and use_any_name, L for the rest.
        ("use_any_name", 7, 0x08),
        ("modify_server_settings", 7, 0x04),
        ("dont_show_greeting", 7, 0x02),
        ("view_server_history", 7, 0x01),
        ("shutdown_server", 8, 0x80),
        ("disable_encryption", 8, 0x40),
        // View Display and News — C except post_news/delete_news, which are L.
        ("view_display", 8, 0x20),
        ("control_display", 8, 0x10),
        ("view_news", 8, 0x02),
        ("post_news", 8, 0x01),
        ("delete_news", 9, 0x80),
        // Processes — C. Ticked in order from a known scroll position and
        // photographed afterwards: exactly these three boxes were set, in the
        // order the three bits appeared.
        ("view_processes", 10, 0x80),
        ("terminate_processes", 10, 0x40),
        ("launch_programs", 10, 0x20),
        // Byte 3 bit 0x10, measured to gate 1106 Get Folder Access List. Named
        // in the table (and so in `ALL`) rather than set by hand in
        // `Account::owner` the way the still-unnamed bits are, because this one
        // is not a mystery any more: a bit sweep found it, and the stock class
        // bitmaps agree — byte 3 is 0x5b in Administrator, which has it, and
        // 0x03 in User and Guest, which do not. That is the same split the
        // sweep measured, arrived at from the other direction.
        ("view_folder_access", 3, 0x10),
        // Passive and login — C for login, L for the colour override, B for
        // Protected Account.
        ("login", 0, 0x08),
        ("color_overrides_class", 0, 0x10),
        ("protected_account", 0, 0x80),
    ];

    /// Named bit positions, one per [`BITS`] row plus the two unnamed
    /// positions below.
    ///
    /// Call sites use these rather than strings so that a typo is a compile
    /// error instead of an unmapped name that silently permits everything
    /// (see [`super::State::may_named`]).
    pub mod bit {
        /// One position in the bitmap: `(byte index, bit mask)`.
        pub type Bit = (usize, u8);

        pub const DOWNLOAD: Bit = (1, 0x20);
        pub const UPLOAD: Bit = (1, 0x10);
        pub const EMPTY_TRASH: Bit = (1, 0x04);
        pub const CREATE_ALIAS: Bit = (1, 0x01);
        pub const MOVE: Bit = (2, 0x80);
        pub const RENAME: Bit = (2, 0x40);
        pub const DELETE: Bit = (2, 0x20);
        pub const JOIN_CHAT: Bit = (3, 0x02);
        pub const SEND_CHAT: Bit = (3, 0x01);
        pub const SEND_MESSAGES: Bit = (4, 0x80);
        pub const CREATE_PRIVATE_CHAT: Bit = (4, 0x20);
        pub const SET_CHAT_TOPIC: Bit = (4, 0x10);
        /// **Byte 4 bit `0x04` — *Can Create/Modify Chats*, and it gates four
        /// opcodes on its own: 217 Create Chat, 218 Get Chat, 220 Set Chat and
        /// 201 Delete Chat.**
        ///
        /// This is the bit [`super::has`]'s comment used to name as one of the
        /// thirteen editor rows nobody had mapped, and §7.5's table still does
        /// not carry it. Measured rather than guessed, which mattered: the
        /// obvious candidates in this byte are all *labelled* — *Can Send
        /// Messages*, *Can Create Private Chat*, *Can Set Chat Topic*, *Join
        /// Chat On Connect* — so a reader picking the plausible one would have
        /// picked a named neighbour and been wrong four times.
        ///
        /// One account per bit of bytes 0 and 4, each carrying that bit plus
        /// *Can Login* and nothing else, class 2, against a stock
        /// `KDXServer.lexe` 1.620: this bit answered all four opcodes, every
        /// other bit in both bytes answered `1/20` to all four, and so did a
        /// control account holding *Can Login* alone
        /// (`captures/rust16/g1-bits.txt`).
        ///
        /// It also **bypasses the room's `read_mask`**: an account of class 2
        /// carrying it listed, read, edited, joined and deleted a room whose
        /// `+0x14` excludes class 2 (`captures/rust16/g2-scope.txt` §3). It
        /// bypasses neither of the other two masks — the same bit added to
        /// *Can Set Chat Topic* was still refused `1/20` on a 209 into a room
        /// excluding its class at `+0x1c`, and added to *Can Send Chat* still
        /// refused on a 207 at `+0x18` (`g3-bypass.txt`).
        pub const CREATE_MODIFY_CHATS: Bit = (4, 0x04);
        pub const JOIN_CHAT_ON_CONNECT: Bit = (4, 0x08);
        pub const GET_USER_INFO: Bit = (5, 0x80);
        pub const DISCONNECT_USERS: Bit = (5, 0x40);
        pub const CANNOT_BE_DISCONNECTED: Bit = (5, 0x20);
        pub const VIEW_ACCOUNTS: Bit = (6, 0x20);
        pub const CREATE_ACCOUNTS: Bit = (6, 0x10);
        pub const MODIFY_ACCOUNTS: Bit = (6, 0x08);
        pub const CHANGE_OWN_PASSWORD: Bit = (6, 0x04);
        pub const USE_ANY_NAME: Bit = (7, 0x08);
        pub const MODIFY_SERVER_SETTINGS: Bit = (7, 0x04);
        pub const DONT_SHOW_GREETING: Bit = (7, 0x02);
        pub const VIEW_SERVER_HISTORY: Bit = (7, 0x01);
        pub const SHUTDOWN_SERVER: Bit = (8, 0x80);
        pub const DISABLE_ENCRYPTION: Bit = (8, 0x40);
        pub const VIEW_DISPLAY: Bit = (8, 0x20);
        pub const CONTROL_DISPLAY: Bit = (8, 0x10);
        pub const VIEW_NEWS: Bit = (8, 0x02);
        pub const POST_NEWS: Bit = (8, 0x01);
        pub const DELETE_NEWS: Bit = (9, 0x80);
        pub const VIEW_PROCESSES: Bit = (10, 0x80);
        pub const TERMINATE_PROCESSES: Bit = (10, 0x40);
        pub const LAUNCH_PROGRAMS: Bit = (10, 0x20);
        pub const LOGIN: Bit = (0, 0x08);
        pub const COLOR_OVERRIDES_CLASS: Bit = (0, 0x10);
        pub const PROTECTED_ACCOUNT: Bit = (0, 0x80);

        /// **Can Ban Users — deliberately not in [`super::BITS`], and gated
        /// anyway.**
        ///
        /// §7.10: the vendor's 150 handler tests `actor+0x49 & 0x10` — this
        /// position — immediately before the ban branch, and the editor's row
        /// order puts *Can Ban Users* there. It is **not** a privilege on that
        /// build: both sides of the test reach the same code, and an account
        /// given every bit *except* `0x10` bans anyway. That is a hole in the
        /// vendor server, not a feature, and protocol.md says outright that a
        /// reimplementation should gate the ban duration on its own bit rather
        /// than copy it. So this server does gate on it — while the *name*
        /// stays out of `BITS`, because the label is inferred from row order
        /// and never confirmed.
        pub const BAN_USERS: Bit = (5, 0x10);

        /// Observed to permit reading the account-class list (505) and nothing
        /// else tried. No editor row obviously corresponds, so it is recorded
        /// and not named (§7.5).
        pub const UNNAMED_9_40: Bit = (9, 0x40);

        /// **Byte 6 `0x02` — the bit that makes an account permanent, and it
        /// is not in §7.5's table at all.**
        ///
        /// An ordinary account carrying it can be neither deleted nor
        /// modified: 508 and 511 both answer `1/20`. Measured one bit at a
        /// time against a stock 1.620 server, with the actor fixed as a second
        /// administrator and a plain control account beside it
        /// (`captures/accounts/p10-protected.txt` §A).
        ///
        /// It is **not** *Protected Account* under another name, and the
        /// difference is the whole point of keeping two constants:
        ///
        /// * [`PROTECTED_ACCOUNT`] (byte 0 `0x80`) blocks 508 only. 511 still
        ///   works on such an account, and a 511 that clears the bit leaves it
        ///   deleting normally.
        /// * This one blocks the 511 as well — including the 511 that would
        ///   clear it — so an account that carries it cannot be talked out of
        ///   carrying it.
        ///
        /// The vendor's built-in owner ships with exactly these two bits and
        /// nothing else in its own record (`captures/accounts/p1d-getbitmaps.txt`,
        /// `admin` = `8000000000000200…`), which is what makes the owner
        /// undeletable; everything else it can do comes from the
        /// Administrator class through an all-zero override mask.
        ///
        /// No editor row is known for it, so — like [`UNNAMED_9_40`] — the
        /// position is recorded and the label is not invented, and it stays
        /// out of [`super::BITS`] rather than being promoted to a named
        /// privilege on the strength of a guess.
        pub const UNNAMED_6_02: Bit = (6, 0x02);
        /// Byte 3 bit `0x10`, the bit a stock server requires for
        /// **1106 Get Folder Access List** (§7.8).
        ///
        /// Measured by sweep, not read off an editor row: one account per bit
        /// of byte 3, each holding that bit and *Can Login* and nothing else,
        /// and only this one got a 1107 back — the rest got `1/20`
        /// (`captures/accounts/p13-sevenbits.txt`). The vendor's own label for
        /// it is unknown, so the name here says what it gates rather than
        /// inventing an editor caption; byte 3's other named bits are the chat
        /// pair, which makes a folder-access bit here unexpected enough that a
        /// guess would very likely have gone elsewhere.
        pub const VIEW_FOLDER_ACCESS: Bit = (3, 0x10);
    }

    /// Is `name` granted by this bitmap?
    ///
    /// `None` means **"we have not mapped this bit"** and is deliberately
    /// distinct from `Some(false)`: a gate we cannot check must not silently
    /// forbid something nobody forbade. Twelve of the editor's fifty rows are
    /// unmapped, among them *Can Broadcast Messages*, *Can Ban Users* and *Can
    /// Create/Modify Newsgroups*. *Can Create/Modify Chats* was the thirteenth
    /// and is mapped now — [`bit::CREATE_MODIFY_CHATS`], measured by sweep.
    pub fn has(mask: &[u8], name: &str) -> Option<bool> {
        let (_, index, bit) = BITS.iter().find(|(n, _, _)| *n == name)?;
        // A short mask is a definite no rather than a panic: the caller may be
        // holding bytes that came off a wire.
        Some(mask.get(*index).is_some_and(|b| b & bit != 0))
    }

    /// Is this position set? Total, because the position is a constant from
    /// [`bit`] and the mask is fixed-width.
    pub fn has_bit(mask: &[u8; PERM_LEN], at: bit::Bit) -> bool {
        let (index, bit) = at;
        // `index` comes from a constant in this module, never from the wire,
        // but `get` costs nothing and keeps the function total.
        mask.get(index).is_some_and(|b| b & bit != 0)
    }

    /// Set one position. Total for the same reason [`has_bit`] is.
    ///
    /// This is how a bitmap carries a position [`BITS`] does not name: see
    /// [`super::Account::owner`], which has to set [`bit::BAN_USERS`] by hand
    /// because [`ALL`] is folded from `BITS` and cannot express it.
    pub fn set_bit(mask: &mut [u8; PERM_LEN], at: bit::Bit) {
        let (index, bit) = at;
        if let Some(slot) = mask.get_mut(index) {
            *slot |= bit;
        }
    }

    /// Clear one position. Total for the same reason [`set_bit`] is.
    ///
    /// The counterpart to [`set_bit`], and needed for the same reason: [`ALL`]
    /// is folded from [`BITS`] and so grants *every named* privilege, including
    /// the ones whose meaning is a **refusal**. `dont_show_greeting` is the one
    /// that matters — see [`super::Account::owner`].
    pub fn clear_bit(mask: &mut [u8; PERM_LEN], at: bit::Bit) {
        let (index, bit) = at;
        if let Some(slot) = mask.get_mut(index) {
            *slot &= !bit;
        }
    }

    /// An override mask that takes **every** bit from the account and none
    /// from its class, so that [`effective`] is the account's own bitmap
    /// unchanged.
    ///
    /// This is what every account built by this server's own constructors
    /// carries ([`super::Account::from_master`]), and it is why the override
    /// rule below is invisible to a server that never had a 507 on the wire:
    /// with a full mask, `(class & !mask) | (values & mask)` collapses to
    /// `values`.
    pub const FULL_OVERRIDE: [u8; PERM_LEN] = [0xff; PERM_LEN];

    /// What an account may actually do: `(class & !mask) | (values & mask)`.
    ///
    /// # The two bitmaps are not a copy of each other
    ///
    /// §7.5 read the account record's second 16 bytes at `+0x10` as "the same
    /// bitmap again", and every capture in this tree agreed — because every
    /// one of them was written by something that put the same bytes in both
    /// slots. One condition, not a rule. Nine accounts, one per combination,
    /// created in class 2 (Guest) and then *asked to do things*, settle it
    /// (`captures/accounts/p8-override.txt` §1–2):
    ///
    /// | values | mask | 512 Get Account List | 202 Join Chat |
    /// |---|---|---|---|
    /// | — | — | `1/20` (class 2 has no *View Accounts*) | allowed (class 2 has *Join Chat*) |
    /// | View | — | `1/20` — **a value with no mask bit does nothing** | allowed |
    /// | — | View | `1/20` | allowed |
    /// | View | View | **allowed** | allowed |
    /// | — | Chat | `1/20` | **`1/20` — the class's own bit is revoked** |
    /// | View | View+Chat | allowed | `1/20` |
    ///
    /// So `+0x00` is the **values** and `+0x10` is the **override mask**: a
    /// mask bit of 1 takes that privilege from the account's values, a mask
    /// bit of 0 inherits it from the class. That is what lets the built-in
    /// `admin`, whose own record is almost empty, administer everything, and
    /// what lets `guest` — an all-zero pair — log in at all.
    ///
    /// # Why this is a free function over three bitmaps
    ///
    /// The class is not reachable from an [`super::Account`]: the id is, but
    /// resolving it needs the class list, which lives behind `State`'s lock.
    /// Every caller that already holds the lock composes this itself; the
    /// callers that do not use [`super::State::effective_perms`].
    pub fn effective(
        class: &[u8; PERM_LEN],
        values: &[u8; PERM_LEN],
        mask: &[u8; PERM_LEN],
    ) -> [u8; PERM_LEN] {
        let mut out = [0u8; PERM_LEN];
        for i in 0..PERM_LEN {
            out[i] = (class[i] & !mask[i]) | (values[i] & mask[i]);
        }
        out
    }

    /// The 513 Account List record's `+0x18` dword: `0` none, `1` "+", `2`
    /// "−", `3` "+/−" — the indicator the vendor's Accounts window draws in
    /// its override column (`captures/accounts/p6-05-accounts-window.png`).
    ///
    /// **It is computed from the record's own two bitmaps and never from the
    /// class**, which is measurable rather than assumed: the `ovcab` account
    /// of `captures/accounts/p8-override.txt` forces *Join Chat* on for a
    /// class that already grants it, changing nothing about what the account
    /// can do, and the vendor still reports `1`. A class-relative reading —
    /// "+" for a privilege the account has and its class does not — would have
    /// reported `0` there. The nine rows of that probe are reproduced as a
    /// test in this file.
    ///
    /// So: `+` iff some privilege is forced **on** (`values & mask`), `−` iff
    /// some privilege is forced **off** (`mask & !values`), and both bits
    /// together are `3`.
    pub fn override_indicator(values: &[u8; PERM_LEN], mask: &[u8; PERM_LEN]) -> u32 {
        let mut flags = 0u32;
        for i in 0..PERM_LEN {
            if values[i] & mask[i] != 0 {
                flags |= 1;
            }
            if mask[i] & !values[i] != 0 {
                flags |= 2;
            }
        }
        flags
    }

    /// A bitmap granting exactly these privileges. An unknown name is ignored
    /// rather than a panic — this is used from setup code and from tests, and
    /// neither is a place to abort.
    pub fn mask_for(names: &[&str]) -> [u8; PERM_LEN] {
        let mut out = [0u8; PERM_LEN];
        for name in names {
            if let Some((_, index, bit)) = BITS.iter().find(|(n, _, _)| n == name) {
                if let Some(slot) = out.get_mut(*index) {
                    *slot |= bit;
                }
            }
        }
        out
    }

    /// The names this bitmap grants, in [`BITS`] order.
    pub fn granted(mask: &[u8; PERM_LEN]) -> Vec<&'static str> {
        BITS.iter()
            .filter(|(_, i, b)| mask.get(*i).is_some_and(|v| v & b != 0))
            .map(|(n, _, _)| *n)
            .collect()
    }

    /// Every mapped bit set. Not the same as `[0xff; 16]`: thirteen editor rows
    /// have no bit here and the stock classes set bits this table does not name
    /// (byte 0 is `0x28` in all three stock masks), so `ALL` is a *lower* bound
    /// on "can do everything".
    pub const ALL: [u8; PERM_LEN] = {
        let mut out = [0u8; PERM_LEN];
        let mut i = 0;
        while i < BITS.len() {
            let (_, index, bit) = BITS[i];
            out[index] |= bit;
            i += 1;
        }
        out
    };

    // -- the stock account classes (§7.5) ------------------------------------

    /// Administrator, verbatim from a real 1.620 server's 506
    /// (`captures/real-506.bin`).
    pub const STOCK_ADMINISTRATOR: [u8; PERM_LEN] = [
        0x28, 0x31, 0xe8, 0x5b, 0xf4, 0xd0, 0x3c, 0x0d, 0xc3, 0xe0, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    /// User, verbatim from the same capture.
    pub const STOCK_USER: [u8; PERM_LEN] = [
        0x28, 0x30, 0x00, 0x03, 0xf0, 0xc0, 0x04, 0x08, 0x03, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];
    /// Guest, verbatim from the same capture. Ticks exactly eight boxes; the
    /// test at the bottom of this file is the cross-check that caught two wrong
    /// labels.
    pub const STOCK_GUEST: [u8; PERM_LEN] = [
        0x28, 0x30, 0x00, 0x03, 0x80, 0x00, 0x00, 0x08, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00,
    ];

    /// Class ids of the three named stock classes. The id **is** the index into
    /// the class list (§7.5), which is also how 506 conveys it.
    pub const ADMIN_CLASS: u8 = 0;
    /// See [`ADMIN_CLASS`].
    pub const USER_CLASS: u8 = 1;
    /// See [`ADMIN_CLASS`].
    pub const GUEST_CLASS: u8 = 2;
    /// A fresh vendor server ships twelve classes: the three named ones and
    /// nine "Custom Class N" that all carry Guest's mask.
    pub const STOCK_CLASS_COUNT: usize = 12;

    // -- folder access (§7.8): a different, 32-bit, per-class mask -----------

    /// The fifteen folder-access privileges, in **bit order 31 down to 17**.
    ///
    /// The bit order is *not* the menu order — the in/out operations are
    /// paired. All fifteen set is `0xfffe0000`, exactly what the Administrator
    /// row holds on the built-in items. `DB`'s stored User mask `0x9d400000`
    /// decodes to see-folder plus the three `*_in` operations and the two
    /// create operations, **without** `see_folder_content` — which is what
    /// makes a drop box a drop box. The one residual assumption is the ordering
    /// within the pair {19, 18}.
    pub const FOLDER_PRIVILEGES: [&str; 15] = [
        "see_folder",           // 31 — CONFIRMED, isolated by creating the item
        "see_folder_content",   // 30
        "read_files",           // 29
        "create_files",         // 28
        "create_folders",       // 27
        "move_in",              // 26
        "move_out",             // 25  LIKELY
        "alias_in",             // 24
        "alias_out",            // 23
        "duplicate_in",         // 22
        "duplicate_out",        // 21
        "delete_items",         // 20
        "rename_items",         // 19  LIKELY
        "set_item_attributes",  // 18  LIKELY
        "modify_file_contents", // 17  LIKELY
    ];

    /// All fifteen folder privileges: `0xfffe0000`.
    pub const FOLDER_ALL: u32 = 0xfffe_0000;

    /// Build a per-class folder mask from [`FOLDER_PRIVILEGES`] names. An
    /// unknown name contributes nothing.
    pub fn folder_privilege_mask(names: &[&str]) -> u32 {
        let mut m = 0u32;
        for n in names {
            if let Some(i) = FOLDER_PRIVILEGES.iter().position(|p| p == n) {
                // `i` is bounded by the array's 15 entries, so `31 - i` cannot
                // underflow and the shift cannot exceed 31.
                m |= 1u32 << (31 - i as u32);
            }
        }
        m
    }

    /// The inverse of [`folder_privilege_mask`].
    pub fn decode_folder_privileges(mask: u32) -> Vec<&'static str> {
        FOLDER_PRIVILEGES
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1u32 << (31 - *i as u32)) != 0)
            .map(|(_, n)| *n)
            .collect()
    }

    /// Is this folder-access bit set for a class? Named so a call site reads
    /// like the privilege it is asking about.
    pub fn folder_allows(mask: u32, name: &str) -> bool {
        let bit = folder_privilege_mask(&[name]);
        bit != 0 && mask & bit != 0
    }
}

// ===========================================================================
// records — ONLY the records `kdx-net` does not already carry.
// ===========================================================================

/// The records a server sends that `kdx-net` has no codec for.
///
/// Everything `kdx-net` *does* have is called rather than rewritten: the §6.1
/// user record (101/102/103/100), 104, 105, 107, 203, 207/208, the type-1
/// error, and the whole of §7.2/§7.6 news. Grepped and confirmed absent, and
/// therefore here: account codecs, the chat list/info/topic/invite/private-chat
/// codecs, 153 User Info, 155 Rcv Broadcast, 116, 143, 151, 183, 150 and the
/// §7.8 folder-access codecs.
///
/// Promote anything here into `kdx-net` the moment `kdx-cli` grows a need for
/// it — a codec with a reader on one side only is a codec that drifts.
///
/// **Every parser in this module takes attacker-controlled bytes.** They return
/// `Option`, they compute `head + sum(lengths)` with `checked_add` and check it
/// against the payload length *before* slicing, and they never size an
/// allocation from a declared count (§6.5, §6.12).
pub mod records {
    use super::*;

    // -- opcodes this module builds or parses -------------------------------

    /// The opcodes the server side of §6.7b–§7.10 uses, named so a call site
    /// cannot transpose two digits and get a frame the peer answers with a
    /// type-1 error and no other diagnostic.
    pub mod op {
        pub const ERROR: u32 = 1;
        pub const YOUR_ADDRESS: u32 = 116;
        pub const CONNECTION_MONITOR: u32 = 143;
        pub const DISCONNECT_USER: u32 = 150;
        pub const DISCONNECT_MESSAGE: u32 = 151;
        pub const GET_USER_INFO: u32 = 152;
        pub const USER_INFO: u32 = 153;
        pub const SEND_BROADCAST: u32 = 154;
        pub const RCV_BROADCAST: u32 = 155;
        pub const SERVER_SETTINGS: u32 = 171;
        pub const SETTINGS_SAVED: u32 = 173;
        pub const HISTORY_JOINED: u32 = 181;
        pub const HISTORY_ADDED: u32 = 183;
        pub const CREATE_PRIVATE_CHAT: u32 = 200;
        pub const DELETE_CHAT: u32 = 201;
        pub const SET_CHAT_TOPIC: u32 = 209;
        pub const CHAT_TOPIC_CHANGED: u32 = 210;
        pub const CHAT_INVITE: u32 = 211;
        pub const CHAT_INVITATION: u32 = 212;
        pub const CHAT_LIST: u32 = 215;
        pub const PRIVATE_CHAT: u32 = 216;
        pub const CREATE_CHAT: u32 = 217;
        pub const GET_CHAT: u32 = 218;
        pub const CHAT_INFO_RECORD: u32 = 219;
        pub const SET_CHAT: u32 = 220;
        /// 221 Chat Deleted — a **push**, and it goes to the members of the
        /// deleted room and to nobody else, not even the session that sent the
        /// 201 if it was not in the room (`captures/rust15/c3-layout.txt` §6).
        pub const CHAT_DELETED: u32 = 221;
        pub const SEND_PM: u32 = 300;
        pub const RECV_PM: u32 = 301;
        pub const ACCOUNT_CLASS_INFO: u32 = 503;
        pub const SET_ACCOUNT_CLASS: u32 = 504;
        pub const ACCOUNT_CLASS_LIST: u32 = 506;
        pub const CREATE_ACCOUNT: u32 = 507;
        pub const DELETE_ACCOUNT: u32 = 508;
        pub const GET_ACCOUNT: u32 = 509;
        pub const ACCOUNT_INFO: u32 = 510;
        pub const SET_ACCOUNT: u32 = 511;
        pub const ACCOUNT_LIST: u32 = 513;
        /// 515 Account Deleted — a **push**, and the only answer a successful
        /// 508 gets. See [`build_account_deleted`].
        pub const ACCOUNT_DELETED: u32 = 515;
        pub const CHANGE_OWN_PASSWORD: u32 = 550;
        pub const PASSWORD_CHANGED: u32 = 551;
        pub const NEWS_MESSAGE_POSTED: u32 = 613;
        pub const NEWS_MESSAGE_DELETED: u32 = 614;
        /// 1100 Create Folder Access — the 0xb8 record (§7.8).
        pub const CREATE_FOLDER_ACCESS: u32 = 1100;
        /// 1101 Delete Folder Access — the item's **raw name**, no length
        /// prefix and no path block (§7.8's table says so in as many words).
        pub const DELETE_FOLDER_ACCESS: u32 = 1101;
        pub const FOLDER_ACCESS_DELETED: u32 = 1102;
        /// 1103 Get Folder Access — the item's raw name, as 1101.
        pub const GET_FOLDER_ACCESS: u32 = 1103;
        pub const FOLDER_ACCESS_INFO: u32 = 1104;
        /// 1105 Set Folder Access — a 1104 record with a **third** string, the
        /// identifying name at `+0xb1`, which says which item is being edited
        /// and so lets the first string rename it.
        pub const SET_FOLDER_ACCESS: u32 = 1105;
        pub const FOLDER_ACCESS_LIST: u32 = 1107;
    }

    /// What 510 Account Info sends where the master key lives when the
    /// account **has** a password: `01` then 31 zero bytes. The key never
    /// leaves the server, not even to an administrator (§7.5).
    ///
    /// An account whose stored key is `master_key("")` gets
    /// [`EMPTY_PASSWORD_KEY_MARKER`] instead — see [`build_account_info`],
    /// which is where the choice is made and where the evidence is.
    pub const MASKED_KEY_MARKER: [u8; 32] = {
        let mut m = [0u8; 32];
        m[0] = 0x01;
        m
    };

    /// The other thing a 510 puts where the key lives: 32 zero bytes, sent
    /// when the account's stored key is `master_key("")` — the *Empty
    /// Password* tick box in the vendor's editor.
    ///
    /// It is also the value the vendor client sends **back** in a 511 to mean
    /// "leave the password alone", which is why the two are named separately
    /// here: one constant used for two opposite jobs is how a password gets
    /// destroyed by a round trip (see [`AccountRecord::master_is_placeholder`]).
    pub const EMPTY_PASSWORD_KEY_MARKER: [u8; 32] = [0u8; 32];

    // There is no `ACCOUNT_TYPE_FLAG` here any more.
    //
    // It was `0x02` at record `+0x76`, described as "the account-type flag a
    // real 507 carries" — a constant read off captures that were all of class
    // **2**. `+0x76` is the account's **class id**: `captures/accounts/p1-create.txt`
    // steps 3l–3o vary it and the byte follows, `0x0b` for the last legal
    // class, `0x0c` and `0xff` refused `1/2`, `0x00` for Administrator, and
    // the vendor's own editor labels that control "Account Class"
    // (`captures/accounts/p6-08-row-click.png`). A server that wrote the
    // constant put every account it created into class 2 no matter what the
    // administrator picked, and echoed class 2 back in every 510.

    /// A `u16be` that saturates instead of wrapping.
    ///
    /// The Python's `struct.pack_into(">H", …)` raises on 65536 and kills the
    /// connection mid-frame, so a group with 65536 posts is a denial of service
    /// (§6.8). Saturating is the only behaviour that is neither a panic nor a
    /// silently wrong count.
    fn u16sat(n: usize) -> u16 {
        u16::try_from(n).unwrap_or(u16::MAX)
    }

    /// A `u8` length for a string already capped at 255 bytes.
    fn u8len(b: &[u8]) -> u8 {
        u8::try_from(b.len()).unwrap_or(u8::MAX)
    }

    /// A `u32be` count that saturates. A declared count is never used to size
    /// anything on the reading side (§6.12), but writing one that has wrapped
    /// would make a well-behaved reader desynchronise, so it saturates here
    /// for the same reason [`u16sat`] does.
    fn u32sat(n: usize) -> u32 {
        u32::try_from(n).unwrap_or(u32::MAX)
    }

    /// Zero-pad `out` up to the next 4-byte boundary (§6.1).
    fn pad_to_4(out: &mut Vec<u8>) {
        out.resize(round4(out.len()), 0);
    }

    // -- chat (§6.8, §6.9, §7.6) --------------------------------------------
    //
    // **The chat codecs are `kdx_net::messages`' and are no longer written
    // twice.** Nine of them stood here, hand-built from §6.8 and §6.10's
    // tables, and three were wrong in ways nothing in this tree could catch
    // because nothing read them back:
    //
    // * `build_chat_topic` emitted the **209 request's** layout as a 210. A
    //   real 210 is a 0x1c-byte record — timestamp, chat id, the setter's user
    //   id, two `u8` lengths at `+0x18`/`+0x19` and the bodies from `+0x1c` —
    //   and no vendor client can read the other shape.
    // * `build_chat_invite` put the inviter at `+0x04` and the name at
    //   `+0x18`; measured, they are `+0x08` and `+0x1c` with the length at
    //   `+0x19`.
    // * `build_chat_list` wrote records **unpadded**. 215 records are 4-byte
    //   aligned, and all three stock rooms are accidentally aligned already —
    //   so an unpadded list reads back perfectly until somebody creates a
    //   room, and then every record after it is garbage.
    //
    // Each of the replacements has a parser beside it in `kdx-net`, which is
    // the point: a codec with a writer on one side and no reader on the other
    // drifts, and these three had drifted. See `captures/rust15/` for the
    // bytes and `kdx_net::messages::parse_chat_topic` for the corrections.
    //
    // What is left here is the one record `kdx-net` has no builder for.

    /// 205 Chat User Joined / 206 Chat User Departed (§6.10) — **twelve
    /// bytes**: chat id, user id, and a zero flags word.
    ///
    /// `impl/kdxsrv` sends eight and it works, because `kdx-net`'s
    /// `parse_chat_user` — and the vendor client — read only the first two
    /// words. §6.10 is `CONFIRMED` with the literal capture
    /// `00000001 00000002 00000000`, and protocol.md wins over the Python. The
    /// same shape of blindness as the four-byte 104.
    pub fn build_chat_user(chat_id: ChatId, user_id: UserId) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0..4].copy_from_slice(&chat_id.to_be_bytes());
        out[4..8].copy_from_slice(&user_id.to_be_bytes());
        out
    }

    // -- private messages (§7.7) --------------------------------------------

    /// 300 Send Private Message, inbound: the **target** id at `+0x00`, twelve
    /// zero bytes, then the text as a tail string from `+0x10`.
    ///
    /// The vendor requires at least 17 bytes — the header plus one byte of
    /// text — so an empty message is not a message. The text is capped at
    /// [`messages::PM_MAX`] on the way in, which is the server's cap and not
    /// the sender's to have applied.
    pub fn parse_private_message(payload: &[u8]) -> Option<(UserId, String)> {
        if payload.len() < 17 {
            return None;
        }
        let raw = payload.get(0x10..)?;
        let end = raw.len().min(messages::PM_MAX);
        Some((
            messages::be32(payload, 0x00)?,
            messages::text(raw.get(..end)?),
        ))
    }

    /// 301 Incoming Private Message: the same layout with the leading id
    /// replaced by the **sender's** (§7.7).
    pub fn build_private_message(from_user: UserId, text: &str) -> Vec<u8> {
        let body = wire_capped(text, messages::PM_MAX);
        let mut out = vec![0u8; 0x10];
        out[0x00..0x04].copy_from_slice(&from_user.to_be_bytes());
        out.extend_from_slice(&body);
        out
    }

    // -- §6.7b user info, broadcast, address, disconnect, history -----------

    /// What 153 User Info reports about one connected user.
    ///
    /// A struct rather than eight positional arguments: five of them are
    /// `&str` and two of those — the real name and the class name — are
    /// **both** `"Administrator"` on a stock server's `admin`, so a transposed
    /// pair at a call site is invisible in exactly the case the layout was
    /// hardest to pin down.
    pub struct UserInfo<'a> {
        pub user_id: UserId,
        /// `"host:port"`, e.g. `"127.0.0.1:47604"`.
        pub address: &'a str,
        /// The 100 Set Identity nickname.
        pub nickname: &'a str,
        /// The **account's** real name.
        pub realname: &'a str,
        pub login: &'a str,
        pub class_name: &'a str,
        /// KDX milliseconds since 1900 (§6.3).
        pub connected: u64,
        pub last_active: u64,
    }

    /// 153 User Info (§6.7b): five strings at irregular length offsets.
    ///
    /// | `+0x00` | `u32be` | user id |
    /// | `+0x08` | `u64be` | connect time, ms since 1900 |
    /// | `+0x10` | `u64be` | `??` timestamp |
    /// | `+0x18` | `u64be` | `??`, `LIKELY` last activity — it changes between reads |
    /// | `+0x3b` | `u8` | length of string 1 — **address**, `"127.0.0.1:47604"` |
    /// | `+0x3d` | `u8` | length of string 2 — **nickname** |
    /// | `+0x3f` | `u8` | length of string 3 — **account real name** |
    /// | `+0x40` | `u8` | length of string 4 — **login** |
    /// | `+0x41` | `u8` | length of string 5 — **account class name** |
    /// | `+0x44` | | the five bodies in order; `round4` |
    ///
    /// The five were disambiguated by making each different. On a stock server
    /// `admin`'s real name and class name are *both* `"Administrator"`, so a
    /// swapped mapping passes unnoticed.
    /// 153 User Info (§6.7b) — **`kdx_net`'s encoder**, not a second one here.
    ///
    /// This module holds only the records `kdx-net` does not carry, and since
    /// the client needs to *read* a 153 it now carries this one. What is left
    /// here is the borrowing shape the server's own call sites want; the bytes
    /// are one function, checked against four captured vendor records in
    /// `kdx-net/tests/user_info.rs`.
    ///
    /// The copy this replaced had a real defect in it: it wrote `connected` at
    /// **both** `+0x08` and `+0x10`, where §6.7b's second timestamp is its own
    /// `??` field. Nothing had noticed, because nothing dispatched a 152 — the
    /// builder was written in anticipation and its only caller was a test that
    /// checked the five strings.
    pub fn build_user_info(u: &UserInfo<'_>) -> Vec<u8> {
        messages::build_user_info(&messages::UserInfo {
            user_id: u.user_id,
            connected: u.connected,
            // §6.7b leaves this one `??`; a real server sends a value a few
            // milliseconds after the connect time. Echoing the connect time is
            // what the vendor's own records look closest to.
            second: u.connected,
            last_active: u.last_active,
            address: u.address.to_string(),
            nickname: u.nickname.to_string(),
            realname: u.realname.to_string(),
            login: u.login.to_string(),
            class_name: u.class_name.to_string(),
        })
    }

    /// 154 Send Broadcast, inbound: a 16-byte header then the text as a tail.
    pub fn parse_broadcast(payload: &[u8]) -> String {
        match payload.get(0x10..) {
            Some(raw) => {
                let end = raw.len().min(messages::PM_MAX);
                messages::text(raw.get(..end).unwrap_or(&[]))
            }
            None => String::new(),
        }
    }

    /// 155 Rcv Broadcast: a **28-byte** header — not the 16 the 154 request
    /// uses — with the sender at `+0x00` and the text as the tail.
    ///
    /// Reading it back with 154's header leaves twelve NUL bytes in front of
    /// the message, which is what a mismatched pair looks like on screen.
    pub fn build_broadcast(sender: UserId, text: &str) -> Vec<u8> {
        let mut body = vec![0u8; 28];
        body[0x00..0x04].copy_from_slice(&sender.to_be_bytes());
        body.extend_from_slice(&wire_capped(text, messages::PM_MAX));
        body
    }

    /// 114 Extra Server Info (§7.10): a `0x30` header whose `u8` at `+0x2c` is
    /// the length of the host's OS description, three pad bytes, then the
    /// string.
    ///
    /// **Not the 105 record `impl/kdxsrv` answers a 113 with.** The Python
    /// re-sends Server Info and its comment says "the client merges it";
    /// §7.10 records a distinct message with its own layout, measured from a
    /// vendor server answering with something like
    /// `Linux 6.8.0-117-generic …`. protocol.md is the specification
    /// (`rust/README.md`), so this is the shape that goes out, and
    /// `impl/kdx/messages.py::parse_extra_server_info` — the Python's own
    /// *reading* half — already expects exactly it. The two Python halves
    /// disagree with each other and the parser is the one that matches the
    /// capture.
    pub fn build_extra_server_info(os: &str) -> Vec<u8> {
        let b = wire_capped(os, 255);
        let mut body = vec![0u8; 0x30];
        body[0x2c] = u8len(&b);
        body.extend_from_slice(&b);
        body
    }

    /// 116 Your Address: a `u8` length, then the string.
    pub fn build_your_address(addr: &str) -> Vec<u8> {
        let b = wire_capped(addr, 255);
        let mut out = Vec::with_capacity(1 + b.len());
        out.push(u8len(&b));
        out.extend_from_slice(&b);
        out
    }

    /// 151 Disconnect Message: a 0x10 header, a `u16be` length at `+0x0a`, the
    /// text at `+0x10`.
    pub fn build_disconnect_message(message: &str) -> Vec<u8> {
        let b = wire_capped(message, 0xffff);
        let mut body = vec![0u8; 0x10];
        body[0x0a..0x0c].copy_from_slice(&u16sat(b.len()).to_be_bytes());
        body.extend_from_slice(&b);
        body
    }

    /// 183 Server History Added: a 0x18 header, a `u64be` timestamp at `+0x00`,
    /// a `u16be` line length at `+0x14`, the text at `+0x18`.
    pub fn build_history_entry(line: &str, when: u64) -> Vec<u8> {
        let b = wire_capped(line, 0xffff);
        let mut body = vec![0u8; 0x18];
        body[0x00..0x08].copy_from_slice(&when.to_be_bytes());
        body[0x14..0x16].copy_from_slice(&u16sat(b.len()).to_be_bytes());
        body.extend_from_slice(&b);
        body
    }

    /// One line of the 143 Connection Monitor payload.
    pub struct MonitorRow<'a> {
        pub user_id: UserId,
        /// `+0x04`. Zero on every stock record captured — see
        /// [`build_connection_monitor`] for why that is `LIKELY` and not
        /// `CONFIRMED`.
        pub task: u32,
        /// `+0x08`, KDX milliseconds since 1900 (§6.3). The client's detail
        /// pane draws this as the login time.
        pub connected_at: u64,
        /// `+0x10` and `+0x18`, both drawn as idle time.
        pub last_active: u64,
        pub nickname: &'a str,
        pub login: &'a str,
        pub class_name: &'a str,
        pub address: &'a str,
    }

    /// 143 Connection Monitor Info (§7.9): **no preamble**, then a `0x68`
    /// header per connection —
    ///
    /// ```text
    /// +0x00  u32be  connection id
    /// +0x04  u32be  task; 0 on every stock record seen
    /// +0x08  u64be  \
    /// +0x10  u64be   > KDX timestamps; the detail pane draws two of them
    /// +0x18  u64be  /
    /// +0x60  4x u8  nickname, login, class, address lengths
    /// +0x68         the strings, record padded to 4
    /// ```
    ///
    /// There is no count field: the reader consumes the buffer.
    ///
    /// # The reading this replaces, and why it survived
    ///
    /// §7.9 said a 4-byte preamble, a `0x64` header, lengths at `+0x5c`,
    /// strings at `+0x64`, padded to 8. That is **+4 on the record start and
    /// −4 on the length offset**, and the two errors cancel: every string comes
    /// out correct whenever the padding happens to land the same way under both
    /// rules. They disagree only when the total string length leaves certain
    /// residues, and every capture this project had taken landed on a safe one.
    ///
    /// What separates them is not the strings but whether the walk ends
    /// **exactly** on the payload: the error accumulates nowhere else, so a
    /// four-byte drift per record is visible at the end and nowhere before it
    /// (`captures/rust8/analyse_143.py`). Under the old rule a stock server's
    /// 143 overruns by 4 and only the rule above recovers its sequential
    /// connection ids; against our own server the mirror image held, and the
    /// vendor client drew **one** row where a stock server drew five.
    ///
    /// The comment that used to sit on the padding said getting it to 4
    /// "desynchronises the vendor client's Connection Monitor". It is the other
    /// way round, and it was written from the same cancelling pair.
    ///
    /// `LIKELY` on the task word and the three timestamps: every stock record
    /// captured was a connection sitting in the main window, so no second task
    /// code has been seen, and the timestamps are read from where the client
    /// draws "Login time" and "Idle since".
    pub fn build_connection_monitor(rows: &[MonitorRow<'_>]) -> Vec<u8> {
        let mut out = Vec::new();
        for r in rows {
            let parts = [
                wire_capped(r.nickname, 255),
                wire_capped(r.login, 255),
                wire_capped(r.class_name, 255),
                wire_capped(r.address, 255),
            ];
            let mut rec = vec![0u8; 0x68];
            // The connection id. A stock server's are sequential and are *not*
            // its user ids; ours are the same series, because a user id here is
            // already one per connection and monotonic (`reserve_user_id`
            // refuses to wrap rather than aliasing a live user). Sending one
            // number under two names would be worse.
            rec[0x00..0x04].copy_from_slice(&r.user_id.to_be_bytes());
            rec[0x04..0x08].copy_from_slice(&r.task.to_be_bytes());
            rec[0x08..0x10].copy_from_slice(&r.connected_at.to_be_bytes());
            rec[0x10..0x18].copy_from_slice(&r.last_active.to_be_bytes());
            rec[0x18..0x20].copy_from_slice(&r.last_active.to_be_bytes());
            for (slot, part) in [0x60, 0x61, 0x62, 0x63].iter().zip(parts.iter()) {
                rec[*slot] = u8len(part);
            }
            for p in &parts {
                rec.extend_from_slice(p);
            }
            // To 4. See the doc comment: the 8 that used to be here was half of
            // a pair of cancelling errors.
            let padded = rec.len().saturating_add(3) & !3;
            rec.resize(padded, 0);
            out.extend_from_slice(&rec);
        }
        out
    }

    /// 803 Process List (§7.9, `CONFIRMED`): a **0x20-byte preamble**, then a
    /// 0x3c-byte header per process with the **owner** length at `+0x39` and
    /// the **command-line** length at `+0x3a`; the command line and *then* the
    /// owner follow at `+0x3c`, each record padded to 4.
    ///
    /// The two strings go out in the opposite order from their length fields,
    /// which is the sort of thing that reads as correct in both directions
    /// until one of them is empty.
    ///
    /// A real server reports its **host's** process table. What a
    /// reimplementation should report is a policy question and not this
    /// codec's: an administrator of a KDX server has no business enumerating
    /// unrelated processes on the machine, and the window is just as useful
    /// showing what the server itself is doing.
    pub fn build_process_list(processes: &[(&str, &str)]) -> Vec<u8> {
        // The 0x20 preamble is **not filler**, which is what this server used
        // to send there. Measured twice against a stock 1.620 server with three
        // processes started in between (`captures/rust8/EVIDENCE.txt`):
        //
        //   +0x00  u64be  memory in use     3414204416 -> 3417038848  ("3.1G")
        //   +0x08  u64be  memory total      6207385600, unchanged     ("5.7G")
        //   +0x1c  u32be  process count     8 -> 12, exactly the record count
        //
        // The count is the field that matters: a client given 0x20 zero bytes
        // draws **no rows at all** and a status bar reading "0, 0 processes",
        // however many records follow. That is what the vendor client did
        // against us, and it is why "our record shape is right" was not enough.
        let mut out = vec![0u8; 0x20];
        let count = u32::try_from(processes.len()).unwrap_or(u32::MAX);
        out[0x1c..0x20].copy_from_slice(&count.to_be_bytes());
        // The two memory figures stay zero, and that is a decision rather than
        // an omission: this server reports only itself (see
        // `session::on_802_get_process_list`), so reporting the host's memory
        // would disclose exactly what refusing to list the host's processes
        // declines to. A client draws "0" there; it is not being told anything
        // false.
        for (owner, command) in processes {
            let ob = wire_capped(owner, 255);
            let cb = wire_capped(command, 255);
            let mut rec = vec![0u8; 0x3c];
            rec[0x39] = u8len(&ob);
            rec[0x3a] = u8len(&cb);
            rec.extend_from_slice(&cb);
            rec.extend_from_slice(&ob);
            pad_to_4(&mut rec);
            out.extend_from_slice(&rec);
        }
        out
    }

    /// 1102 Folder Access Deleted: the item id.
    /// 1102 Folder Access Deleted — **the payload is ours, not the vendor's.**
    ///
    /// §7.8's table names the opcode and says nothing about what it carries,
    /// and no 1102 has ever been captured. A `u32be` item id is what
    /// `impl/kdxsrv` invented and what this sends; a client must not depend on
    /// it, and `kdx-gui` does not — it re-lists with a 1106 instead.
    pub fn build_folder_access_deleted(item_id: u32) -> [u8; 4] {
        netfolder::build_folder_access_deleted(item_id)
    }

    /// A decoded 150 Disconnect User (§7.10).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct DisconnectRequest {
        pub target: UserId,
        /// `+0x08`. 0 disconnects only; anything else bans the target's
        /// **address** until now + n seconds, clamped to [`BAN_MAX_SECONDS`].
        pub ban_seconds: u32,
        /// `+0x11` bit `0x01`: the target is cut off without being told why.
        pub suppress_message: bool,
        pub message: String,
    }

    /// 150 Disconnect User (§7.10, `CONFIRMED`).
    ///
    /// | `+0x00` | `u32be` | target user id |
    /// | `+0x08` | `u32be` | ban seconds — a duration, **not a flag** |
    /// | `+0x11` | `u8` | bit `0x01` suppresses the 151 |
    /// | `+0x14` | `u8` | message length (`+0x15..+0x17` pad) |
    /// | `+0x18` | | message bytes |
    ///
    /// The vendor's handler requires the payload to be at least
    /// `0x18 + message length`, which is why a bare user id was silent in the
    /// first probe. Refused rather than truncated here, for the same reason.
    pub fn parse_disconnect_request(payload: &[u8]) -> Option<DisconnectRequest> {
        if payload.len() < 0x18 {
            return None;
        }
        let mlen = *payload.get(0x14)? as usize;
        let end = 0x18usize.checked_add(mlen)?;
        if end > payload.len() {
            return None;
        }
        Some(DisconnectRequest {
            target: messages::be32(payload, 0x00)?,
            ban_seconds: messages::be32(payload, 0x08)?,
            suppress_message: payload.get(0x11).is_some_and(|b| b & 0x01 != 0),
            message: messages::text(payload.get(0x18..end)?),
        })
    }

    // -- accounts and classes (§7.5) ----------------------------------------

    /// 513 Account List: `u32be` count, then a **0x28** header per account,
    /// two strings, and `round4` padding.
    ///
    /// | `+0x00` | `u64be` | **modified** — not created |
    /// | `+0x08` | `u64be` | **last login**, 0 until the account has logged in |
    /// | `+0x10` | `u64be` | zero in every capture — see below |
    /// | `+0x18` | `u32be` | override indicator: [`privileges::override_indicator`] |
    /// | `+0x20` | `u8` | **class id** |
    /// | `+0x21` | `u8` | `0xff` iff the class id is 0, `0x00` otherwise |
    /// | `+0x24` | `u8` | login length |
    /// | `+0x25` | `u8` | real-name length |
    /// | `+0x28` | | login, then real name; `round4` |
    ///
    /// # Four fields this used to get wrong, and how each was caught
    ///
    /// The old table had two unlabelled timestamps at `+0x00`/`+0x08`, an
    /// "unidentified" dword at `+0x18` and nothing at all at `+0x20`, and this
    /// function wrote `created`, `modified`, zero, zero. Read against a stock
    /// 1.620 server (`captures/accounts/p3-read.txt`, `p3-513-varied.bin`,
    /// `p8-override.txt`):
    ///
    /// * **`+0x00` is `modified`.** They are equal on a fresh account, which
    ///   is every account any earlier capture held. A 511 moves `+0x00` and
    ///   the 510's `+0x48` together and leaves the 510's `+0x40` alone, so the
    ///   two diverge and the list follows the modification.
    /// * **`+0x08` is the last login**, matching the 510's `+0x50` exactly and
    ///   0 for an account that has never connected.
    /// * **`+0x18` is the override indicator**, the "+"/"−" column of the
    ///   vendor's Accounts window, not a class id — the Python writes the
    ///   class id there and would have drawn "+/−" on every class-3 account.
    /// * **`+0x20` is the class id**, with `+0x21` as `0xff` exactly when that
    ///   id is 0. `+0x21` is derived: accounts whose own record carried
    ///   `0x00` still show `0xff` when their class is Administrator. What it
    ///   is *for* is unknown, and it is written because the vendor writes it.
    ///
    /// `+0x10` stays zero. That is a measured "zero in every capture" — after
    /// create, modify, rename, class change, login and delete — and not a
    /// constant anybody has moved, which is exactly the distinction §1 asks
    /// for. A server that wrote something there would still fit every capture,
    /// so nothing is invented to fill it.
    ///
    /// The order is the caller's, and it must be sorted by login: 512/513 is
    /// what the client draws its account window from, and a `HashMap`'s
    /// iteration order would shuffle the list on every refresh. `accounts` is a
    /// `BTreeMap` for exactly this (§4.9). The vendor sorts bytewise ascending
    /// by login, which is what a `BTreeMap<String, _>` iterates in.
    pub fn build_account_list(accounts: &[Account]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + accounts.len() * 0x30);
        out.extend_from_slice(&u32sat(accounts.len()).to_be_bytes());
        for a in accounts {
            let login = wire_capped(&a.login, 255);
            let real = wire_capped(&a.realname, 255);
            let mut rec = vec![0u8; 0x28];
            rec[0x00..0x08].copy_from_slice(&a.modified.to_be_bytes());
            rec[0x08..0x10].copy_from_slice(&a.last_login.to_be_bytes());
            let flags = privileges::override_indicator(&a.perms, &a.perms_mask);
            rec[0x18..0x1c].copy_from_slice(&flags.to_be_bytes());
            rec[0x20] = a.class_id;
            rec[0x21] = if a.class_id == 0 { 0xff } else { 0x00 };
            rec[0x24] = u8len(&login);
            rec[0x25] = u8len(&real);
            rec.extend_from_slice(&login);
            rec.extend_from_slice(&real);
            pad_to_4(&mut rec);
            out.extend_from_slice(&rec);
        }
        out
    }

    /// 515 Account Deleted: the deleted account's login, **raw** — no length
    /// prefix, no header, no padding (`captures/accounts/p2-delete.txt` step
    /// 3a is a 7-byte payload for `livevic`).
    ///
    /// # This frame replaces the acknowledgement, and it goes to one session
    ///
    /// A successful 508 draws **no type-1 at all**: the 515 is the whole
    /// answer, and it is framed as a *push* — the server's own reference with
    /// header counter 0, not the request's `field0` with counter 1 (§8). A
    /// handler that sends the usual 0/0 acknowledgement and then a 515 has
    /// sent one frame too many.
    ///
    /// It reaches **only the session that issued the 508**. Six sessions were
    /// watching in that probe: other administrators got nothing, a session
    /// that had asked 512 got nothing, and the deleted account's own other
    /// session got nothing — an account deleted itself from one of its two
    /// links and the other link was not told. So this is not a fan-out, and
    /// `State` has no "who is subscribed to accounts" to answer, because there
    /// is no such thing to answer.
    pub fn build_account_deleted(login: &str) -> Vec<u8> {
        wire_capped(login, 255)
    }

    // There is no `build_account_changed` for 514, and that is a finding
    // rather than an omission.
    //
    // 514 Account Changed was never observed. Create, modify, rename, class
    // change, delete, 504 Set Account Class and 550 Change Own Password were
    // each performed with five clean-room sessions watching — an idle
    // administrator, an administrator that had issued 512, an account holding
    // only *Can View Accounts*, an ordinary user, and the affected account's
    // own live session — and none of them received anything
    // (`captures/accounts/p7-514hunt.txt`). The vendor's **own** 1.620 client
    // was then put on it with its Accounts window open, and the window stayed
    // stale through every one of those operations: it did not even show the
    // account that same client had just created (`captures/accounts/p6-06`,
    // `p6-07`, `p6-13`). A KDX Accounts window is a snapshot refreshed by
    // reopening it.
    //
    // What is *not* claimed: that 514 can never be sent. The one place this
    // round could not reach is the Windows/Mac server's own admin GUI editing
    // an account locally; the Linux `.lexe` has no such UI. If that is ever
    // driven and a 514 appears, the builder belongs here — and the shape of
    // its payload will have to come from the capture, not from 510's record.

    /// 506 Account Class List: `u32be` count, then a **0x30** record per class
    /// — the 16-byte permission bitmap at `+0x00`, a `u8` name length at
    /// `+0x2c`, the name at `+0x30`, `round4`. **The class id is the record
    /// index.** A fresh server has twelve.
    ///
    /// The timestamp at `+0x10` is inferred from 503, which §7.5 describes as
    /// this record plus eight bytes and which puts a timestamp there. Nothing
    /// measures it inside a 506, so a server that wrote zero would also be
    /// consistent with every capture.
    pub fn build_account_class_list(classes: &[AccountClass]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + classes.len() * 0x40);
        out.extend_from_slice(&u32sat(classes.len()).to_be_bytes());
        for c in classes {
            let name = wire_capped(&c.name, 255);
            let mut rec = vec![0u8; 0x30];
            rec[0x00..0x10].copy_from_slice(&c.perms);
            rec[0x10..0x18].copy_from_slice(&c.timestamp.to_be_bytes());
            rec[0x2c] = u8len(&name);
            rec.extend_from_slice(&name);
            pad_to_4(&mut rec);
            out.extend_from_slice(&rec);
        }
        out
    }

    /// 503 Account Class Info — the 506 record plus eight bytes.
    ///
    /// | `+0x00` | 16 | permission bitmap |
    /// | `+0x10` | `u64be` | timestamp |
    /// | `+0x30` | `u8` | **class id** |
    /// | `+0x34` | `u8` | name length |
    /// | `+0x36` | `u8` | **second string** length — the login that last edited the class |
    /// | `+0x38` | | both bodies; `round4(0x38 + name + second)` |
    ///
    /// The second string is empty on every class of a fresh server, which is
    /// why a one-string reading fits four of five captures and under-measures
    /// the fifth (64 bytes, not 56).
    pub fn build_account_class_info(class_id: ClassId, c: &AccountClass) -> Vec<u8> {
        let name = wire_capped(&c.name, 255);
        let editor = wire_capped(&c.modified_by, 255);
        let mut rec = vec![0u8; 0x38];
        rec[0x00..0x10].copy_from_slice(&c.perms);
        rec[0x10..0x18].copy_from_slice(&c.timestamp.to_be_bytes());
        rec[0x30] = class_id;
        rec[0x34] = u8len(&name);
        rec[0x36] = u8len(&editor);
        rec.extend_from_slice(&name);
        rec.extend_from_slice(&editor);
        pad_to_4(&mut rec);
        rec
    }

    /// A decoded 504 Set Account Class.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct SetAccountClass {
        pub class_id: ClassId,
        pub perms: [u8; privileges::PERM_LEN],
        pub name: String,
    }

    /// 504 Set Account Class: the 0x38 header plus **the name and the second
    /// string only**, with the lengths restated at `+0x34` and **`+0x35`**.
    ///
    /// Two traps, both of which corrupt a class silently:
    ///
    /// * The request's second length is at `+0x35`, not the 503 reply's
    ///   `+0x36`. **Echoing a 503 back unchanged is what fails**: its `+0x34`
    ///   length describes a record whose trailing modifier login is present, so
    ///   the server reads past the name and stores an empty one.
    /// * The server appends the *caller's* login as the third string when it
    ///   stores the record, so whatever the client sent as a modifier is
    ///   discarded. That is why [`SetAccountClass`] has no `modified_by`: the
    ///   only correct value is the actor's, and it is not on the wire.
    ///
    /// The Python guards `len(body) > 0x30` and then reads `body[0x34]` — a
    /// 0x31-byte payload is an `IndexError` its blanket handler turns into a
    /// dropped connection (§6.4). Here every field goes through `get`.
    pub fn parse_set_account_class(payload: &[u8]) -> Option<SetAccountClass> {
        if payload.len() < 0x38 {
            return None;
        }
        let nl = *payload.get(0x34)? as usize;
        let end = 0x38usize.checked_add(nl)?;
        if end > payload.len() {
            return None;
        }
        let mut perms = [0u8; privileges::PERM_LEN];
        perms.copy_from_slice(payload.get(0x00..privileges::PERM_LEN)?);
        Some(SetAccountClass {
            class_id: *payload.get(0x30)?,
            perms,
            name: messages::text(payload.get(0x38..end)?),
        })
    }

    /// 510 Account Info: the 0x80-byte record with the master key **masked**.
    ///
    /// | `+0x00` | 16 | privilege **values** |
    /// | `+0x10` | 16 | privilege **override mask** — not a second copy |
    /// | `+0x20` | 32 | master key — masked, and in one of two ways |
    /// | `+0x40` | `u64be` | created (the editor's "Created") |
    /// | `+0x48` | `u64be` | modified (the editor's "Modified") |
    /// | `+0x50` | `u64be` | last login ("Last Login", shown as "-" when 0) |
    /// | `+0x76` | `u8` | **account class id** ("Account Class") |
    /// | `+0x7a` | `u8` | login length |
    /// | `+0x7b` | `u8` | real-name length |
    /// | `+0x7c` | `u8` | **comments** length ("Comments") |
    /// | `+0x7d` | `u8` | **last modifier**'s login length ("Last Modified By") |
    /// | `+0x80` | | login, real name, comments, last modifier; `round4` |
    ///
    /// `round4(0x80 + login + real)` falls 4–8 bytes short of every captured
    /// record — exactly the length of the fourth string, which is what proved
    /// it exists.
    ///
    /// # Three labels here were wrong, and the field names came from the
    /// vendor's own editor
    ///
    /// A 1.620 client was driven under X with its account editor open and the
    /// labels photographed (`captures/accounts/p6-08-row-click.png`): *Name,
    /// Login, Comments, Password, Account Class, Created, Modified, Last
    /// Login, Last Modified By*. Against that and
    /// `captures/accounts/p1d-getbitmaps.txt`:
    ///
    /// * `+0x10` is the **override mask** (see [`privileges::effective`]), not
    ///   "the same bitmap again". Writing `perms` twice publishes a record
    ///   that, echoed back by an editor, silently forces every privilege the
    ///   account happens to hold and revokes every one it does not — turning
    ///   an inheriting account into a frozen one.
    /// * `+0x76` is the **class id**, not a constant `0x02`. See the tombstone
    ///   where `ACCOUNT_TYPE_FLAG` used to be.
    /// * `+0x7c` is the **comments** box, which the vendor client fills and
    ///   which round-trips (`captures/accounts/p1e-tail.txt`); it was written
    ///   as a hard 0 "type-string length".
    /// * `+0x7d` is the **last modifier**, not the creator: an edit made by a
    ///   second administrator changed it to that administrator
    ///   (`captures/accounts/p4-set.txt` 4c). §7.5's "LIKELY creator" is
    ///   wrong, and it looks right only because the first value a fresh
    ///   account has there is the login that created it.
    ///
    /// # The key field, and why it has two shapes
    ///
    /// The stored key never goes out. What goes out is
    /// [`MASKED_KEY_MARKER`] — `01` and 31 zeros — for an account that has a
    /// password, and [`EMPTY_PASSWORD_KEY_MARKER`] — 32 zeros — for one whose
    /// stored key is `master_key("")`, which is [`GUEST_KEY`]. Both were read
    /// off a stock server for accounts whose passwords were known
    /// (`captures/accounts/p3-read.txt` §2, `p1d-getbitmaps.txt`: `guest` and
    /// `nopw` show 32 zeros, everything else `01…`).
    ///
    /// That distinction is a *disclosure*, and it is the vendor's: a 510
    /// tells any account holding *Can View Accounts* whether the target has a
    /// password at all. It is reproduced because the vendor's editor reads it
    /// — the *Empty Password* tick box is drawn from exactly this byte — and a
    /// server that always sent `01…` would show every empty-password account
    /// as having one, and then destroy that account's emptiness the moment the
    /// editor saved.
    pub fn build_account_info(a: &Account) -> Vec<u8> {
        let login = wire_capped(&a.login, 255);
        let real = wire_capped(&a.realname, 255);
        let comments = wire_capped(&a.comments, 255);
        let by = wire_capped(&a.modified_by, 255);
        let mut rec = vec![0u8; 0x80];
        rec[0x00..0x10].copy_from_slice(&a.perms);
        rec[0x10..0x20].copy_from_slice(&a.perms_mask);
        rec[0x20..0x40].copy_from_slice(if a.master == GUEST_KEY {
            &EMPTY_PASSWORD_KEY_MARKER
        } else {
            &MASKED_KEY_MARKER
        });
        rec[0x40..0x48].copy_from_slice(&a.created.to_be_bytes());
        rec[0x48..0x50].copy_from_slice(&a.modified.to_be_bytes());
        rec[0x50..0x58].copy_from_slice(&a.last_login.to_be_bytes());
        rec[0x76] = a.class_id;
        rec[0x7a] = u8len(&login);
        rec[0x7b] = u8len(&real);
        rec[0x7c] = u8len(&comments);
        rec[0x7d] = u8len(&by);
        rec.extend_from_slice(&login);
        rec.extend_from_slice(&real);
        rec.extend_from_slice(&comments);
        rec.extend_from_slice(&by);
        pad_to_4(&mut rec);
        rec
    }

    /// The 0x80-byte account record 507 Create and 511 Set share (§7.5).
    ///
    /// Same layout as the one [`build_account_info`] writes, read the other
    /// way. Four strings, four `u8` lengths, and the two bitmaps that are not
    /// copies of each other.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct AccountRecord {
        /// Record `+0x00`: the privilege **values**.
        pub perms: [u8; privileges::PERM_LEN],
        /// Record `+0x10`: the privilege **override mask**
        /// ([`privileges::effective`]). Dropping this — as this parser used to
        /// — turns every account a real client creates into one whose
        /// unticked privileges are revoked outright instead of inherited from
        /// its class, which is how a Guest-class account loses chat.
        pub mask: [u8; privileges::PERM_LEN],
        pub master: [u8; 32],
        /// Record `+0x76`. Refused past the class list by the caller: the
        /// vendor answers `1/2` for 12 and above on a stock server
        /// (`captures/accounts/p1-create.txt` 3m–3n).
        pub class_id: ClassId,
        pub login: String,
        pub realname: String,
        /// The third string, `+0x7c`: the editor's *Comments* box. It
        /// round-trips through the server untouched.
        pub comments: String,
        /// The fourth string, `+0x7d`. On a 511 it is the **identifying**
        /// login — the account being edited, which is what makes the record's
        /// own login a rename. On a 507 the vendor client sends it empty and
        /// the server fills in the creator. On a 510 coming back it is the
        /// last modifier.
        pub identifies: String,
    }

    impl AccountRecord {
        /// Is the key one this server must **not** store?
        ///
        /// Two values arrive here that are not keys, and the vendor treats
        /// them differently. This function says yes to both, on purpose.
        ///
        /// # 32 zeros — "leave the password alone"
        ///
        /// This is what the vendor's own client sends in a 511 whose password
        /// field was not touched: an editor saved over `watchme` carried 32
        /// zero bytes at `+0x20`, and `watchme` logged in with its original
        /// password afterwards (`captures/accounts/p6-cli-decoded.txt`,
        /// `p11-password.txt`).
        ///
        /// # `01` and 31 zeros — the mask, echoed back
        ///
        /// **The vendor stores this verbatim, and the account can then be
        /// authenticated with no password at all.** Measured twice
        /// (`captures/accounts/p4-set.txt` 2a and `p11-password.txt` §2): send
        /// back the bytes a 510 just handed you and the account's key becomes
        /// `01…`, which nothing derives from any password and which anybody
        /// who has read a 510 can produce.
        ///
        /// This server refuses to reproduce that. It is a password-destroying
        /// bug, it is reachable by any client that reads an account and saves
        /// it unchanged, and the deviation is invisible to a correct client —
        /// the vendor's own editor never sends the mask back. It is the one
        /// place in this file where matching the vendor byte for byte would be
        /// the wrong thing to do, and it is recorded here rather than in a
        /// commit message so the next reader does not "fix" it.
        ///
        /// **The whole 32 bytes are compared.** The Python's test is
        /// `rec["master"].strip(b"\0") and rec["master"][:1] != b"\x01"` — any
        /// key whose *first byte* is `0x01` is treated as the mask. The first
        /// byte of a master key is the first byte of `SHA1(password)`, uniformly
        /// distributed, so **one password in 256 set through 511 is silently
        /// ignored** there and the old one stays live (§4.5).
        ///
        /// # What this does *not* cover
        ///
        /// `master_key("")` — [`GUEST_KEY`] — is a real key and is stored: it
        /// is how the *Empty Password* box is expressed, and an account
        /// carrying it authenticates with an empty password. See
        /// [`Account::can_authenticate`] for the third case, a 507 that
        /// carries 32 zeros and therefore asks for an account with no usable
        /// key at all.
        pub fn master_is_placeholder(&self) -> bool {
            self.master == MASKED_KEY_MARKER || self.master == EMPTY_PASSWORD_KEY_MARKER
        }
    }

    /// Parse the 0x80-byte 507/511 record.
    ///
    /// The four string lengths at `+0x7a`, `+0x7b`, `+0x7c` and `+0x7d` are
    /// **genuine `u8`s**: a 300-character login sent as a `u16be` came back in
    /// the 513 list as login `"L"` plus real name `"xLx…"` — the server read
    /// two `u8`s — and the same login declared as a `u8` (44 = 300 & 0xff)
    /// stored exactly 44 characters.
    ///
    /// Strings are read **strictly by their declared lengths**, in the order
    /// login, real name, comments, identifying login. Trailing bytes past the
    /// last string are ignored by the vendor and are ignored here; a declared
    /// length that runs past the payload is a refusal (`1/2`), which is this
    /// function's `None` (`captures/accounts/p1e-tail.txt`).
    pub fn parse_account_record(payload: &[u8]) -> Option<AccountRecord> {
        if payload.len() < 0x80 {
            return None;
        }
        let nl = *payload.get(0x7a)? as usize;
        let rl = *payload.get(0x7b)? as usize;
        let cl = *payload.get(0x7c)? as usize;
        let ml = *payload.get(0x7d)? as usize;
        let a = 0x80usize.checked_add(nl)?;
        let b = a.checked_add(rl)?;
        let c = b.checked_add(cl)?;
        let d = c.checked_add(ml)?;
        if d > payload.len() {
            return None;
        }
        let mut perms = [0u8; privileges::PERM_LEN];
        perms.copy_from_slice(payload.get(0x00..0x10)?);
        let mut mask = [0u8; privileges::PERM_LEN];
        mask.copy_from_slice(payload.get(0x10..0x20)?);
        let mut master = [0u8; 32];
        master.copy_from_slice(payload.get(0x20..0x40)?);
        Some(AccountRecord {
            perms,
            mask,
            master,
            class_id: *payload.get(0x76)?,
            login: messages::text(payload.get(0x80..a)?),
            realname: messages::text(payload.get(a..b)?),
            comments: messages::text(payload.get(b..c)?),
            identifies: messages::text(payload.get(c..d)?),
        })
    }

    /// 550 Change Own Password: the bare 32-byte **new master key**.
    ///
    /// The server never learns the password — §4.4's derivation happens in the
    /// client, which is the whole reason a store holds keys and not passwords.
    pub fn parse_change_own_password(payload: &[u8]) -> Option<[u8; 32]> {
        let mut key = [0u8; 32];
        key.copy_from_slice(payload.get(..32)?);
        Some(key)
    }

    // -- news notifications: built in `kdx-net`, not here (§7.6) ------------
    //
    // A four-byte `build_news_posted(group_id)` and an eight-byte
    // `build_news_deleted(group_id, message_id)` used to live here, under a
    // banner calling them "news acknowledgements (§7.2)". Both the shapes and
    // the banner were wrong: 613 and 614 are **pushes**, not acknowledgements,
    // and they share one twelve-byte payload — group id, message id, and the
    // group's message count *after* the change. The real builders are
    // `kdx_net::news::build_news_posted` / `build_news_deleted`, beside the
    // parser and the length constant that go with them, and `session.rs` calls
    // those. These two were left behind with no callers; a handler that found
    // them and believed the doc comment would have put the superseded shape
    // back on the wire, so they are gone rather than deprecated.

    // -- folder access (§7.8) -----------------------------------------------

    /// 1107 Folder Access List: `u32be` count, then a 0x14 header per item —
    /// id at `+0x00`, linked folder id at `+0x04`, **`u16be`** name and
    /// description lengths at `+0x10` and `+0x12` — then both strings, `round4`.
    pub fn build_folder_access_list(items: &[FolderAccessItem]) -> Vec<u8> {
        let wire: Vec<netfolder::FolderAccess> = items.iter().map(|i| i.to_wire()).collect();
        netfolder::build_folder_access_list(&wire)
    }

    /// 1104 Folder Access Info — the 0xb8-byte record 1100 and 1105 also carry.
    ///
    /// | `+0x00` | `u32be` | `??` — **zero in all three captures** |
    /// | `+0x04` | `u32be` | **item id** |
    /// | `+0x08` | `u32be` | linked folder id |
    /// | `+0x0c` | 32 × `u32be` | the per-class privilege masks, class 0 first |
    /// | `+0x8c` | `u32be` | the `[Owner]` entry |
    /// | `+0xad` | `u8` | name length |
    /// | `+0xaf` | `u8` | description length |
    /// | `+0xb8` | | name, then description, then `round4` padding |
    ///
    /// The masks are §7.8's 32-bit folder privileges — bits 31..17, a different
    /// convention again from both the chat masks and the news bitmaps.
    ///
    /// # The id is at `+0x04` here and at `+0x00` in a 1107
    ///
    /// This entry said `+0x00` for both, and the vendor's own frames say
    /// otherwise: `captures/rust21`'s three 1104s carry **0** at `+0x00` and
    /// **1, 0 and 2** at `+0x04`, which are exactly the ids the same server's
    /// 1107 gives `[Default]`, `UL` and `DB`. Two records of the same subject
    /// with the field in different places is unusual enough to look like a
    /// misreading, which is why it is stated with the numbers.
    ///
    /// What it cost, before it was found: a 1104 built here carried id 0 for
    /// every item, so a vendor client would have seen three items that all
    /// claim to be item 0 — and a 1104 PARSED here returned 0 as well, which is
    /// what an 1105 handler matching on id would have used to pick which item
    /// to overwrite. `on_1105_set_folder_access` resolves the identifying name
    /// to an id before it edits, so the damage was latent rather than live, but
    /// it was one client-without-an-identifier away.
    ///
    /// `impl/kdx/messages.py::build_set_folder_access` is accidentally right
    /// about this: it copies `info_record[:0xb8]` wholesale, so it preserves
    /// whatever the 1104 had without ever knowing what is in it.
    pub fn build_folder_access_info(it: &FolderAccessItem) -> Vec<u8> {
        netfolder::build_folder_access_info(&it.to_wire())
    }

    /// Parse the 0xb8-byte record 1100 Create and 1105 Set share.
    ///
    /// The vendor server recomputes `round4(0xb8 + the eleven length bytes)`
    /// and **requires the payload length to match exactly**; that is the
    /// precedent for checking `head + sum(lengths)` against the payload before
    /// slicing anywhere in this module (§6.5). Only the two lengths this
    /// implementation models are read, so the check here is the weaker
    /// "declared strings fit".
    /// An 1105 Set Folder Access: the record, plus the **identifying name**
    /// that says which item it edits.
    ///
    /// `+0xb1` is a third `u8` length after the name's at `+0xad` and the
    /// description's at `+0xaf`, and the three bodies follow in that order from
    /// `+0xb8`. Without it an 1105 could not rename anything — the record's own
    /// name field is the NEW name, so matching on it would create a second item
    /// rather than edit the one in hand (`impl/kdx/messages.py`'s
    /// `build_set_folder_access` builds exactly this shape).
    pub fn parse_set_folder_access(payload: &[u8]) -> Option<(FolderAccessItem, String)> {
        let (w, ident) = netfolder::parse_set_folder_access(payload)?;
        Some((FolderAccessItem::from_wire(&w), ident))
    }

    pub fn parse_folder_access_record(payload: &[u8]) -> Option<FolderAccessItem> {
        netfolder::parse_folder_access_info(payload).map(|w| FolderAccessItem::from_wire(&w))
    }
}

// ===========================================================================
// store — the boundary the sealed on-disk store drops into later.
// ===========================================================================

/// Where the server's durable state goes.
///
/// **In memory for now.** This trait is the seam that lets a sealed on-disk
/// store arrive later without moving any of the state types, and
/// [`Snapshot`] is deliberately serialisation-agnostic — no derive, no
/// attributes, nothing that presumes a format — so the format is a decision
/// made once, inside the implementation that needs one.
///
/// # What the sealed store will cost, stated now so it is not a surprise
///
/// `impl/kdxsrv/store.py`'s format is
///
/// ```text
/// "KDXSTORE" ‖ u8 version ‖ u8 log2(N) ‖ u8 r ‖ u8 p ‖ salt[16] ‖ nonce[12]
///            ‖ ChaCha20-Poly1305(scrypt(passphrase), JSON) ‖ tag[16]
/// ```
///
/// with the 40-byte header authenticated as AAD so the KDF parameters cannot
/// be downgraded by an editor. Reproducing that under this port's
/// no-dependency rule means hand-writing **SHA-256, HMAC-SHA-256, PBKDF2,
/// Salsa20/8, scrypt, ChaCha20 and Poly1305** — `kdx-proto` carries only
/// SHA-1. That is a separate work item; [`MemoryStore`] and this trait are what
/// unblock everything else.
///
/// # Two facts that force the design
///
/// **Passwords are never stored and never in memory.** KDX proves a login with
/// a symmetric token, so the server holds only the 32-byte master key
/// `SHA1(pw) ‖ SHA1(pw)[0..4] ‖ SHA1(pw)[4..8] ‖ BE(FNV1(pw))` (§4.4), and 550
/// Change Own Password conveniently delivers the **new master key** rather than
/// a password. A running server never sees one.
///
/// **The file is encrypted anyway**, because that derivation is unsalted and
/// SHA-1-based: whoever holds the file can grind weak passwords offline, and
/// the protocol fixes the derivation on the wire so it can only be strengthened
/// at rest.
pub trait Store: Send + Sync {
    /// The stored snapshot, or `None` for a store that has never been written.
    fn load(&self) -> Result<Option<Snapshot>, StoreError>;
    /// Replace the stored snapshot.
    fn save(&self, snap: &Snapshot) -> Result<(), StoreError>;
    /// False for [`MemoryStore`], so [`State::autosave`] is a cheap no-op
    /// rather than a branch at every call site.
    fn persistent(&self) -> bool {
        false
    }
}

/// Everything that must survive a restart.
///
/// **Not** the user table, which is transient by definition, and **not** the
/// bans, which are transient in the vendor too — they are wall-clock expiries
/// on addresses, and a server that has been down has already outlasted most of
/// them.
///
/// The Python's `Server.state()` persists name, description, greeting, classes,
/// accounts and news, and nothing else: a permanent chat created with 217,
/// every folder-access edit from 1100/1105, and the `modified_by` login 504
/// stores are all lost on restart, so a restarted server's 503 comes back with
/// an empty editor string. Carrying chats and folder access here is a
/// deliberate divergence (§4.10).
pub struct Snapshot {
    pub name: String,
    pub description: String,
    pub greeting: String,
    pub classes: Vec<AccountClass>,
    pub accounts: Vec<Account>,
    pub board: BoardState,
    pub chats: Vec<Chat>,
    pub folder_access: Vec<FolderAccessItem>,
}

/// The news board as it is stored.
///
/// `next_group` is carried rather than recomputed, for the same reason
/// [`Newsgroup::next_id`] is: an id that has been used must never come back, or
/// a stale client's 602 or 609 addresses something it has never seen.
pub struct BoardState {
    pub next_group: GroupId,
    pub groups: Vec<Newsgroup>,
}

/// Why a store could not be read or written.
#[derive(Debug)]
pub enum StoreError {
    Io(std::io::Error),
    /// The passphrase was wrong, or the file was modified.
    Locked,
    /// The file authenticated but does not say what it should. Every
    /// [`Snapshot`] field must have a default and a corrupt one must end here
    /// rather than in a panic: a server that will not start is a denial of
    /// service too (§6.13).
    Corrupt(&'static str),
    /// This store does not implement the operation.
    Unsupported,
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "store I/O: {e}"),
            Self::Locked => write!(f, "the store is locked: wrong passphrase, or it was modified"),
            Self::Corrupt(what) => write!(f, "the store is corrupt: {what}"),
            Self::Unsupported => write!(f, "this store does not support that"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// A store that keeps nothing. The server runs, and forgets on exit.
///
/// [`Store::persistent`] is false, so [`State::autosave`] never builds a
/// snapshot for it — the cost of running without persistence is one atomic
/// read per mutation and nothing else.
pub struct MemoryStore;

impl Store for MemoryStore {
    fn load(&self) -> Result<Option<Snapshot>, StoreError> {
        Ok(None)
    }
    fn save(&self, _snap: &Snapshot) -> Result<(), StoreError> {
        Ok(())
    }
}

// ===========================================================================
// identifiers and constants
// ===========================================================================

/// A connected user (§6.1 `+0x00`), assigned from 1.
pub type UserId = u32;
/// A chat room (§6.8).
pub type ChatId = u32;
/// A newsgroup (§7.2). Kept across creates and deletes; **not** an index.
pub type GroupId = u32;
/// A post, 1-based **within its group** and never reused (§7.2).
pub type MsgId = u32;
/// An account class (§7.5). 502 sends it as a `u8`, and the class list's index
/// **is** the id.
pub type ClassId = u8;

/// The server's listen port.
pub const PORT: u16 = 10700;
/// Where a client listens for Direct Client Connections (§8).
pub const DCC_PORT: u16 = kdx_net::handshake::DCC_PORT;
/// The 608 header word at `+0x04`: 7 in every capture, and emphatically not
/// the count.
pub const MESSAGES_HEADER_WORD: u32 = news::MESSAGES_HEADER_WORD;
/// How many audit lines are kept. `impl/kdxsrv`'s `del self.log[:-500]`.
pub const HISTORY_MAX: usize = 500;
/// The chat access masks a room is created with (§7.6): every class.
pub const FULL_ACCESS: u32 = 0xFFFF_FFFF;
/// The §7.6 access mask granting **class 0 alone** — bit 31 is class 0, which
/// on a stock server is Administrator ([`privileges::ADMIN_CLASS`]).
///
/// Named because `1 << 31` at a call site reads like class 31 to anyone who has
/// not just read [`class_allowed`], and a mask that grants the *last* class
/// where it meant to grant the first is a mistake nothing in the client shows.
/// The same value serves a newsgroup's post mask, which is what
/// [`NEWS_POST_ADMIN_ONLY`] is: one convention, §7.6 throughout.
pub const ADMIN_ONLY_ACCESS: u32 = 1 << 31;
/// The vendor's clamp on a 150 ban duration: 524288 s, a little over six days
/// (§7.10).
pub const BAN_MAX_SECONDS: u32 = 0x8_0000;
/// The literal the vendor's ban matcher compares a host against **before**
/// consulting the list at all (§7.10).
pub const LOOPBACK_EXEMPT: &str = "127.0.0.1";

/// Ceiling on a payload this server will accept or emit.
///
/// The Python reads `hdr["length"]` and calls `_recv_exact(conn, length + pad)`
/// with **no cap**, so a four-byte field saying 4 GiB is a 4 GiB allocation
/// attempt (§6.1). `kdx-net`'s own `DEFAULT_MAX_PAYLOAD` is 64 MiB, which is a
/// sane client limit and far more than a *server* ever legitimately needs:
/// nothing in this area exceeds a few hundred KiB. 1 MiB leaves room for a
/// large user list with icons and refuses everything else.
pub const DEFAULT_MAX_PAYLOAD: u32 = 1 << 20;

/// How long **one `write` syscall** to a peer may block before that connection
/// is given up on (§6.9).
///
/// # It is not a per-peer deadline, and it used to claim it was
///
/// This is `SO_SNDTIMEO`. The kernel applies it to each `write` **separately**,
/// and `write_all` on a 64 KiB frame is however many `write` calls the socket
/// buffer decides — each with its own thirty seconds. The doc comment here
/// used to read *"how long a write to one peer may block before that
/// connection is given up on"*, which is a per-peer bound this constant has
/// never provided and cannot provide. Measured against this server, everyone
/// in Public Chat, with **one** peer that logged in and then read nothing: the
/// speaker's next request went from 0.08 s to **64.48 s** — two of these
/// timeouts inside a single `write_all` of a single frame. With three such
/// peers the speaker was still unanswered at 180 s. It is linear in stalled
/// peers, so a full roster is hours. And a peer that drains one byte every
/// 29 s renews it forever and never times out at all.
///
/// What it is *for*, now that [`Handle`] queues instead of writing: it is the
/// writer thread's backstop, so that a peer wedged mid-frame eventually
/// releases its thread and its descriptor even if nobody ever speaks to it
/// again. Nothing waits behind that thread. The bound that protects other
/// people is [`OUTBOX_MAX_BYTES`], and it is a queue depth, not a duration —
/// durations are what a slow consumer gets to renew.
pub const WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// How many bytes may be waiting to go out to **one** peer before that peer is
/// dropped (§6.9).
///
/// The queue is what makes a fan-out cost the speaker a memcpy per recipient
/// instead of a stranger's read latency, and a queue only helps if it is
/// bounded: unbounded, a peer that never reads turns every broadcast into
/// permanent memory. So there is a ceiling, and hitting it kills that
/// connection — a slow consumer is dropped, never tolerated forever.
///
/// Two megabytes is chosen against [`DEFAULT_MAX_PAYLOAD`], which is one: it
/// is a backlog of two full-size frames or a few hundred chat lines, enough to
/// ride out a client that stalls for a moment during a large 101, and far
/// short of what a peer that has genuinely stopped reading accumulates. A
/// frame is always accepted into an **empty** queue however large it is, so
/// this bounds the backlog and never makes a legitimate frame unsendable;
/// worst-case memory per connection is therefore this plus one payload.
pub const OUTBOX_MAX_BYTES: usize = 2 << 20;

/// How many frames may be waiting to go out to one peer. The companion bound
/// to [`OUTBOX_MAX_BYTES`], for the peer that is behind by a thousand 32-byte
/// chat lines rather than by two megabytes.
pub const OUTBOX_MAX_FRAMES: usize = 512;

/// The largest number of newsgroups this server will hold.
///
/// `Board.post` in the Python appends forever and `archive_kb` is parsed
/// nowhere and enforced nowhere, so one account with post rights can exhaust
/// memory at ~64 KiB per 611 with no rate limit (§6.6). The group count needs a
/// ceiling for the same reason 606 is an amplifier: every create pushes the
/// whole list to everyone.
pub const MAX_NEWSGROUPS: usize = 256;

/// The largest number of chat rooms this server will hold, stock three
/// included.
///
/// A stock server has no ceiling anybody found: it accepted every 217 put to
/// it, duplicate names and all, and answered `1/20` only for the account
/// privilege (`captures/rust16/g1-bits.txt`). That is a table an operator with
/// the *Can Create/Modify Chats* bit can grow without bound, and every entry
/// is carried in every 215 that anybody asks for — the same amplifier
/// [`MAX_NEWSGROUPS`] exists for, minus the push.
///
/// 256 rather than something larger for one reason: 215 is a single frame, and
/// 256 rooms with maximal names and descriptions is about 130 KiB, which is
/// already twice `MAX_CONTROL_PAYLOAD`. A ceiling that lets the list outgrow
/// the frame that carries it is not a ceiling.
pub const MAX_CHATS: usize = 256;

/// The id a group's **first** post is given.
///
/// `CONFIRMED` — **two, not one.** Three groups were created fresh on a stock
/// `KDXServer.lexe` and given one post each; all three records came back with
/// message id 2 at `+0x0c` (`captures/rust5/plus08-is-groupid.txt`), and the
/// stock *General News* — whose Welcome post is id 1 — is the group that made
/// 1 look like the rule. It is per group and not global: three groups in one
/// run all started at 2 rather than at 2, 3, 4.
///
/// Why it is worth matching. The id is the whole of what a 613 hands a client
/// to fetch with (§7.6), so it is not cosmetic to a peer that keeps its own
/// numbering; and a group's post *count* and its highest id differ by exactly
/// this offset, which is the kind of one-off that a comparison against a
/// vendor capture blames on the wrong field. `captures/rust5/probe610.txt`
/// shows it: the same six posts read `count=6, msgid=6` from us and
/// `count=5, msgid=6` from the vendor.
///
/// `OPEN` — **why 2 and not 1.** The counter is per group, so it is not a
/// global id leaking in; the readings left are that a group reserves 1 for a
/// Welcome post whether or not it has one, and that the counter simply starts
/// past zero at 1 and pre-increments. Nothing here depends on the answer, and
/// no run has separated them.
pub const FIRST_MESSAGE_ID: MsgId = 2;

/// Recover a mutex from poisoning instead of panicking.
///
/// Poisoning means some thread panicked while holding the lock. The data behind
/// these locks is a socket, a counter and a table — none of it is left in a
/// half-updated state by a panic in a *caller*, and the alternative is that one
/// panicking session takes the whole server's state with it. Release builds
/// abort on panic, so this path only exists for tests and debug builds.
fn recover<'a, T>(
    r: Result<MutexGuard<'a, T>, std::sync::PoisonError<MutexGuard<'a, T>>>,
) -> MutexGuard<'a, T> {
    match r {
        Ok(g) => g,
        Err(e) => e.into_inner(),
    }
}

// ===========================================================================
// Handle — one writable connection, and where the reply rules live.
// ===========================================================================

/// Why a frame did not go out.
#[derive(Debug)]
pub enum SendError {
    /// The **previous** frame's write failed, and this is what it failed with.
    ///
    /// Reported one call late on purpose: nothing writes on the caller's
    /// thread any more (see [`Handle`]), so a socket error is discovered by
    /// the writer thread and remembered for whoever asks next. Only the kind
    /// survives, because `std::io::Error` is not `Clone` and the kind is the
    /// whole of what a caller can act on.
    Io(std::io::Error),
    /// The payload exceeds this connection's cap. Refused rather than sent,
    /// because `frame::encode` writes the length as a `u32` and a payload past
    /// `u32::MAX` would go out describing itself wrongly.
    TooLarge(usize),
    /// This peer is that many bytes behind and has been dropped
    /// ([`OUTBOX_MAX_BYTES`]).
    ///
    /// Not "try again later": the connection is gone by the time this is
    /// returned. A peer that cannot keep up with its own queue is a peer whose
    /// frames would be stale by the time it read them, and the alternative to
    /// dropping it is making everyone else wait for it.
    Backlogged(usize),
    /// The connection has already failed a write and been shut down.
    Closed,
}

impl fmt::Display for SendError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "{e}"),
            Self::TooLarge(n) => write!(f, "a {n}-byte payload is past this connection's cap"),
            Self::Backlogged(n) => write!(f, "the peer is {n} bytes behind and was dropped"),
            Self::Closed => write!(f, "the connection is closed"),
        }
    }
}

impl std::error::Error for SendError {}

/// What the writer thread should do when the queue runs dry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Fate {
    /// Wait for more frames.
    Open,
    /// The [`Handle`] is gone. Write what is already queued, then close.
    ///
    /// This is why dropping a handle is the *graceful* close and
    /// [`Handle::shutdown`] is not: a session that has just written its last
    /// reply and unwound would otherwise lose it to a race with its own
    /// teardown.
    Draining,
    /// Stop now. Whatever is queued is not going to arrive in a usable state
    /// anyway — see [`Handle::shutdown`].
    Closed,
}

/// One connection's outbound queue: what [`Handle::push`] appends and what
/// that connection's writer thread drains.
struct Outbox {
    q: Mutex<Queue>,
    /// Signalled when a frame is appended and when `fate` changes.
    wake: Condvar,
    /// Set the first time a write fails or the queue overruns. Read by
    /// [`Handle::is_dead`], which is what [`State::reap_dead`] and the
    /// janitor sweep on.
    ///
    /// It lives here rather than on the [`Handle`] because the thread that
    /// discovers the failure is the writer thread, and the writer thread
    /// deliberately does **not** hold an `Arc<Handle>`: it would be a cycle
    /// that keeps the handle alive exactly as long as the handle keeps the
    /// thread alive, and neither would ever end.
    dead: AtomicBool,
}

struct Queue {
    /// The §3.3 frame counter.
    ///
    /// It sits in the queue's own mutex because the counter a frame carries
    /// and the position that frame takes in the queue have to be decided in
    /// one critical section. Assign the counter anywhere else and two threads
    /// pushing to the same peer can hand the writer frames whose counters run
    /// backwards — the same bug as two threads interleaving `write_all`, one
    /// layer up. `impl/kdxsrv`'s `User._lock` covers the same pair.
    seq: u32,
    frames: VecDeque<Vec<u8>>,
    /// The sum of `frames`' lengths, kept rather than recomputed: it is
    /// consulted on **every** enqueue, which is once per recipient per
    /// broadcast.
    bytes: usize,
    fate: Fate,
    /// What the last write failed with, for the next caller to be told.
    err: Option<std::io::ErrorKind>,
}

/// The writable half of one logged-in connection.
///
/// Cloned as `Arc<Handle>` into the user table so that any thread can push to
/// it.
///
/// # It queues; it does not write
///
/// [`push`](Handle::push) and [`reply`](Handle::reply) encrypt the frame,
/// append it to a bounded queue and return. One thread per connection — spawned
/// by [`new`](Handle::new), owned by nobody, ended by dropping the handle —
/// takes frames off that queue and writes them. **No caller ever blocks on
/// somebody else's socket.**
///
/// This is not an optimisation, it is the fix for the only bug in this file
/// that got worse the more users a server had. `push` used to `write_all` on
/// the caller's thread, and the caller is the *speaker*: whoever said something
/// in Public Chat paid, in series, for every listener that was not reading.
/// [`WRITE_TIMEOUT`] is `SO_SNDTIMEO`, a per-`write`-syscall bound and not a
/// per-peer deadline, so the price of one silent listener was two of those
/// timeouts inside a single `write_all` of a single frame: **65.37 s against
/// 0.36 s**, measured by
/// `tests::a_stalled_reader_does_not_delay_the_rest_of_the_fan_out` before and
/// after this. Three such listeners left the speaker unanswered at 180 s, and
/// a listener draining a byte every 29 s renewed the timeout forever and was
/// never dropped at all. Releasing `Inner` before writing — which this
/// module was already careful to do — does not touch any of that: the lock was
/// never what the speaker was waiting on.
///
/// Two designs answer it. A real per-peer deadline, looping a non-blocking
/// socket against a clock, is fewer moving parts, and it is not available here:
/// the session's reader holds a `try_clone` of this same socket, `O_NONBLOCK`
/// lives on the shared open file description, and switching this end to
/// non-blocking turns every read in `session.rs` into a `WouldBlock` it is not
/// written to expect. It is also still linear — a fan-out to N stalled peers
/// costs N deadlines, so a bound low enough to be harmless is too low to
/// survive an ordinary hiccup on a large 101. The queue is O(1) per recipient
/// no matter what any peer does, which is the property actually wanted, and it
/// costs one thread per connection on a server that already spends one thread
/// per connection on reading.
///
/// The bound is [`OUTBOX_MAX_BYTES`], and overrunning it **drops that peer**
/// rather than blocking the speaker or growing without limit.
///
/// The sequence counter lives in the queue's mutex; see [`Queue::seq`].
///
/// # The reply reference is an argument, not connection state
///
/// The Python keeps `User.reply_ref` as mutable per-connection state, set by
/// `_pump` before dispatch and cleared in a `finally`, and `User.send` picks
/// reply framing whenever it is set. That is a **live race**: `on_300` sends
/// the private message with `target.send(...)` and no `own=True`, so if the
/// *recipient* happens to be dispatching its own request in its own thread at
/// that moment, the message goes out framed as a reply to that unrelated
/// request — the recipient's reference, counter 1 — and a strict client drops
/// it. Every other cross-thread send in the Python remembers `own=True`; this
/// one does not, and nothing about the shape of the code makes that visible.
///
/// Threading the reference through the handler and making the two framings two
/// methods makes the bug unrepresentable. [`push`](Handle::push) cannot
/// accidentally become a reply and [`reply`](Handle::reply) cannot be called
/// without a reference to echo.
pub struct Handle {
    pub user_id: UserId,
    pub addr: SocketAddr,
    ek: ExpandedKey,
    max_payload: u32,
    /// A second descriptor for the same connection, so that **any** thread can
    /// close it — including one that has to interrupt the writer thread
    /// blocked inside `write_all` on a peer that is not reading. The writer
    /// thread owns the first. Both are `dup`s, so they share the socket's
    /// options and `shutdown` on either ends the connection.
    sock: TcpStream,
    out: Arc<Outbox>,
}

impl Handle {
    /// Wrap a socket that has finished its handshake, and start its writer.
    ///
    /// `seq` is the handshake's counter, which carries on into the §3 frames —
    /// there is no second counter anywhere (§3.3). [`WRITE_TIMEOUT`] is set
    /// best-effort; if the platform refuses it the socket keeps its blocking
    /// default, which is why [`set_write_timeout`](Handle::set_write_timeout)
    /// is also public for a caller that wants to know.
    ///
    /// # When there is no writer
    ///
    /// Duplicating the descriptor or spawning the thread can fail — a
    /// descriptor famine, a thread limit — and a handle with no writer is a
    /// handle whose queue nobody drains. It is born dead in that case:
    /// `push` and `reply` answer [`SendError::Closed`], the socket is shut
    /// down, and the session's own reader finds it broken and unwinds. That is
    /// the honest failure. The signature stays infallible because it is
    /// `session.rs`'s and `main.rs`'s, and because "this connection is
    /// finished" is a state a handle already has to represent.
    pub fn new(
        user_id: UserId,
        addr: SocketAddr,
        ek: ExpandedKey,
        seq: u32,
        sock: TcpStream,
        max_payload: u32,
    ) -> Arc<Handle> {
        let _ = sock.set_write_timeout(Some(WRITE_TIMEOUT));
        let out = Arc::new(Outbox {
            q: Mutex::new(Queue {
                seq,
                frames: VecDeque::new(),
                bytes: 0,
                fate: Fate::Open,
                err: None,
            }),
            wake: Condvar::new(),
            dead: AtomicBool::new(false),
        });
        // The handle keeps the original and the writer takes the copy, so that
        // `shutdown` still works if the copy's thread never starts.
        let copy = sock.try_clone();
        let h = Arc::new(Handle {
            user_id,
            addr,
            ek,
            max_payload,
            sock,
            out: Arc::clone(&out),
        });
        let started = copy.and_then(|w| {
            thread::Builder::new()
                .name(format!("kdx-out-{user_id}"))
                .spawn(move || writer_loop(&out, w))
                .map(|_| ())
        });
        if started.is_err() {
            h.shutdown();
        }
        h
    }

    /// Append an encoded frame, or refuse and kill the connection.
    ///
    /// Called with the queue held. Returning `Backlogged` leaves the queue
    /// `Closed`; the caller drops the lock and then shuts the socket down,
    /// which is what unblocks the writer thread sitting in `write_all`.
    fn enqueue(&self, q: &mut Queue, wire: Vec<u8>) -> Result<(), SendError> {
        if q.fate != Fate::Open {
            return Err(Self::finished(q));
        }
        // An empty queue always takes the frame, whatever its size: the cap is
        // on the *backlog*, and refusing the only frame in flight would make a
        // legitimate 101 carrying a full roster of icons unsendable on a
        // perfectly healthy connection.
        let full = !q.frames.is_empty()
            && (q.bytes.saturating_add(wire.len()) > OUTBOX_MAX_BYTES
                || q.frames.len() >= OUTBOX_MAX_FRAMES);
        if full {
            let behind = q.bytes;
            q.fate = Fate::Closed;
            q.frames.clear();
            q.bytes = 0;
            self.out.dead.store(true, Ordering::Relaxed);
            self.out.wake.notify_all();
            return Err(SendError::Backlogged(behind));
        }
        q.bytes = q.bytes.saturating_add(wire.len());
        q.frames.push_back(wire);
        self.out.wake.notify_one();
        Ok(())
    }

    /// Why a connection that is no longer [`Fate::Open`] is refusing frames:
    /// the writer thread's error if it recorded one and nobody has been told
    /// yet, and otherwise just "closed".
    ///
    /// The error is **taken**, so exactly one caller learns the cause and the
    /// rest get `Closed`. Anything else would make every later push on a
    /// long-dead connection report an error that happened once, minutes ago.
    fn finished(q: &mut Queue) -> SendError {
        match q.err.take() {
            Some(k) => SendError::Io(std::io::Error::from(k)),
            None => SendError::Closed,
        }
    }

    /// Close the socket if the frame was refused for being too far behind.
    /// Split out so it runs with the queue's lock **released**.
    fn settle(&self, r: Result<(), SendError>) -> Result<(), SendError> {
        if matches!(r, Err(SendError::Backlogged(_))) {
            let _ = self.sock.shutdown(Shutdown::Both);
        }
        r
    }

    /// A **server-initiated push**: our own reference, header counter **0**
    /// (§8, line 3161).
    ///
    /// User lists, 102/103/104, chat, broadcasts, invitations, 151, 183, and
    /// every 606 or 215 refresh sent to somebody who did not ask.
    pub fn push(&self, msgtype: u32, payload: &[u8]) -> Result<(), SendError> {
        if payload.len() > self.max_payload as usize {
            return Err(SendError::TooLarge(payload.len()));
        }
        // Before the encryption, not after it: a fan-out still reaches handles
        // that have already failed, until `State::reap_dead` sweeps them, and
        // encrypting a payload apiece for them is work spent on nobody.
        if self.is_dead() {
            let mut q = recover(self.out.q.lock());
            return Err(Self::finished(&mut q));
        }
        let r = {
            let mut q = recover(self.out.q.lock());
            // Pre-increment, as `kdx-net`'s `Conn::next_seq` does: the value
            // that goes on the wire is the incremented one, and the base drawn
            // at handshake time is never itself sent.
            //
            // Encoded under the queue's lock, not before it: the counter this
            // frame carries and the place it takes in the queue must be chosen
            // together, or two threads pushing to the same peer put frames on
            // the wire in one order carrying counters from another.
            q.seq = q.seq.wrapping_add(1);
            let wire = frame::encode(&self.ek, msgtype, payload, q.seq, 0);
            self.enqueue(&mut q, wire)
        };
        self.settle(r)
    }

    /// A **reply**: echo `reply_ref` in `field0`, header counter **1** (§8).
    ///
    /// Both halves are load-bearing. A byte-perfect 401 with our own reference,
    /// or with the right reference and counter 0, leaves the vendor client's
    /// File Browser on *"Waiting for list…"* forever with the correct bytes
    /// already delivered and decrypted. `CONFIRMED` uniform across 401, 503,
    /// 506, 513 and 606.
    ///
    /// This deliberately does **not** advance the sequence counter: `field0` on
    /// a reply is a request/response tag, not a sequence number (§3.3 against
    /// §8), and the Python does not advance it either.
    pub fn reply(&self, msgtype: u32, payload: &[u8], reply_ref: u32) -> Result<(), SendError> {
        if payload.len() > self.max_payload as usize {
            return Err(SendError::TooLarge(payload.len()));
        }
        if self.is_dead() {
            let mut q = recover(self.out.q.lock());
            return Err(Self::finished(&mut q));
        }
        // Encoded before the lock is taken, unlike `push`: a reply carries the
        // request's reference and touches no shared counter, so there is
        // nothing here that has to be decided in the same breath as the queue
        // position. It still goes through the queue — a reply written straight
        // to the socket would overtake queued pushes and interleave with
        // whatever the writer thread had half-written.
        let wire = frame::encode(&self.ek, msgtype, payload, reply_ref, 1);
        let r = {
            let mut q = recover(self.out.q.lock());
            self.enqueue(&mut q, wire)
        };
        self.settle(r)
    }

    /// `0/0` — the success acknowledgement **most requests get**, and not an
    /// error (§7.10).
    ///
    /// A type-1 frame arriving is not the same as a request failing. Earlier
    /// sessions read the ever-present ack as an error and concluded the
    /// opposite of the truth, which is what made a 504 claim look confirmed
    /// while the rename was silently corrupting the class.
    pub fn ack(&self, opcode: u32, reply_ref: u32) -> Result<(), SendError> {
        self.reply(
            records::op::ERROR,
            &messages::build_error(0, 0, opcode),
            reply_ref,
        )
    }

    /// `1/20` Access Denied — for a request this account may not make (§7.10).
    pub fn deny(&self, opcode: u32, reply_ref: u32) -> Result<(), SendError> {
        self.reply(
            records::op::ERROR,
            &messages::build_error(1, 20, opcode),
            reply_ref,
        )
    }

    /// `1/4` Operation is unimplemented — for an opcode we do not dispatch.
    ///
    /// The Python answers an unknown opcode with `1/20` Access Denied, which
    /// tells a client the wrong thing: §7.10 names `1/4` for exactly this and
    /// `1/20` for a request an account may not make (§5.6). Do keep answering
    /// *something* — leaving the client waiting is worse than either code.
    pub fn unimplemented(&self, opcode: u32, reply_ref: u32) -> Result<(), SendError> {
        self.reply(
            records::op::ERROR,
            &messages::build_error(1, 4, opcode),
            reply_ref,
        )
    }

    /// `1/1` Malformed request — for a payload this server could not parse.
    ///
    /// Not in protocol.md's confirmed table; the Python uses `1/1` for a short
    /// 217 and nothing contradicts it. Named so a handler that refuses a
    /// hostile length has something to say that is not "access denied".
    pub fn malformed(&self, opcode: u32, reply_ref: u32) -> Result<(), SendError> {
        self.reply(
            records::op::ERROR,
            &messages::build_error(1, 1, opcode),
            reply_ref,
        )
    }

    /// Close the connection **now**, dropping anything still queued.
    /// Idempotent, and never an error a caller has to handle: the socket may
    /// already be gone.
    ///
    /// The queued frames are discarded rather than flushed because every
    /// caller of this means *stop*: the janitor reaping a handle whose writer
    /// already failed, and `main`'s orderly stop closing sockets so the session
    /// threads' blocking reads return. Flushing there would make a shutdown
    /// wait on precisely the peers that are the reason it is a shutdown.
    ///
    /// **Dropping the handle is the graceful close.** That marks the queue
    /// [`Fate::Draining`], and the writer thread writes what is left before it
    /// exits, so a session that replies and then unwinds does not lose the
    /// reply to a race with its own teardown.
    pub fn shutdown(&self) {
        {
            let mut q = recover(self.out.q.lock());
            q.fate = Fate::Closed;
            q.frames.clear();
            q.bytes = 0;
        }
        self.out.dead.store(true, Ordering::Relaxed);
        self.out.wake.notify_all();
        // Wakes the writer thread even when it is inside `write_all` on a peer
        // that stopped reading, which the condvar on its own cannot do.
        let _ = self.sock.shutdown(Shutdown::Both);
    }

    /// **Flush what is queued, then close** — the polite end of a session.
    ///
    /// [`Handle::shutdown`] is the abrupt one and it **clears the queue**, so a
    /// caller that pushes a message and then shuts down delivers nothing. That
    /// is exactly what a kick does: 150 pushes a 151 saying why and then ends
    /// the session, and the first version of that handler threw the 151 away
    /// between the two lines. The live test caught it because it read the
    /// target's socket instead of trusting the ack.
    ///
    /// This marks the queue [`Fate::Draining`], which is what dropping the
    /// handle does — the writer writes what is left and then shuts the socket
    /// down, which is what makes the session thread's blocking read return.
    pub fn hang_up(&self) {
        {
            let mut q = recover(self.out.q.lock());
            if q.fate == Fate::Open {
                q.fate = Fate::Draining;
            }
        }
        self.out.wake.notify_all();
    }

    /// Has this connection failed a write, overrun its queue, or been shut
    /// down? What [`State::reap_dead`] and the janitor sweep on.
    pub fn is_dead(&self) -> bool {
        self.out.dead.load(Ordering::Relaxed)
    }

    /// How many bytes are queued for this peer and not yet written. The
    /// backlog [`OUTBOX_MAX_BYTES`] bounds.
    pub fn queued_bytes(&self) -> usize {
        recover(self.out.q.lock()).bytes
    }

    /// The per-`write`-syscall timeout on this connection's socket. See
    /// [`WRITE_TIMEOUT`] for what it does and does not bound.
    ///
    /// The socket is shared with the writer thread by `dup`, so this changes
    /// what *it* is bounded by; there is no separate deadline to set here.
    pub fn set_write_timeout(&self, d: Option<Duration>) -> std::io::Result<()> {
        self.sock.set_write_timeout(d)
    }

    /// The host part of this connection's address — everything before the `:`.
    /// A ban is by IP, not by account (§7.10).
    pub fn host(&self) -> String {
        self.addr.ip().to_string()
    }

    /// `host:port`, the form 153 and 143 carry.
    pub fn address_string(&self) -> String {
        format!("{}:{}", self.addr.ip(), self.addr.port())
    }
}

impl fmt::Debug for Handle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handle")
            .field("user_id", &self.user_id)
            .field("addr", &self.addr)
            .field("dead", &self.is_dead())
            .field("queued", &self.queued_bytes())
            .finish()
    }
}

/// Dropping the last `Arc<Handle>` ends the writer thread — after it has
/// written what is already queued.
///
/// This is the only thing that stops that thread on the ordinary path, and it
/// has to be `Drop` rather than something a caller remembers: the writer holds
/// an `Arc<Outbox>` and never an `Arc<Handle>`, precisely so that the handle
/// can die first and say so. A handle that were merely forgotten would
/// otherwise leave a thread parked on a condvar for the life of the process.
///
/// The drain is bounded by the queue ([`OUTBOX_MAX_BYTES`]) and, per `write`
/// syscall, by [`WRITE_TIMEOUT`]. A peer that keeps its socket open and reads
/// a trickle can therefore keep *its own* writer thread alive past the
/// session that owned it. That costs one thread and one descriptor, on the
/// connection responsible for it, and delays nobody — which is the property
/// this whole design is about. [`shutdown`](Handle::shutdown) is the way to
/// end it now.
impl Drop for Handle {
    fn drop(&mut self) {
        {
            let mut q = recover(self.out.q.lock());
            if q.fate == Fate::Open {
                q.fate = Fate::Draining;
            }
        }
        self.out.wake.notify_all();
    }
}

/// One connection's writer: the only thread that ever touches its socket.
///
/// It blocks — on the condvar when the queue is empty, in `write_all` when the
/// peer is not reading — and blocking here costs nobody anything, which is the
/// whole point of the design. [`WRITE_TIMEOUT`] is the backstop that stops it
/// parking forever on a peer wedged mid-frame; a timeout there ends the
/// connection rather than retrying, because a frame written in part cannot be
/// resynchronised by the peer and the stream is finished either way.
fn writer_loop(out: &Outbox, mut sock: TcpStream) {
    loop {
        let frame = {
            let mut q = recover(out.q.lock());
            loop {
                if q.fate == Fate::Closed {
                    return;
                }
                if let Some(f) = q.frames.pop_front() {
                    q.bytes = q.bytes.saturating_sub(f.len());
                    break f;
                }
                // Empty. `Draining` means no further frame will ever be
                // appended, so this is the end of the work — and the socket
                // goes with it.
                //
                // **The shutdown is what makes `Handle::hang_up` possible.**
                // Without it a drained queue left the peer connected and the
                // session thread blocked on a read that would never return, so
                // the only way to end a session was `shutdown`, which discards
                // whatever is queued. A kick has to do both: deliver the 151
                // that says why, and then close.
                if q.fate == Fate::Draining {
                    drop(q);
                    let _ = sock.shutdown(Shutdown::Both);
                    return;
                }
                q = recover(out.wake.wait(q));
            }
        };
        // Written with the queue **released**, so a fan-out on another thread
        // keeps appending at full speed while this peer is slow.
        if let Err(e) = sock.write_all(&frame) {
            let mut q = recover(out.q.lock());
            q.fate = Fate::Closed;
            q.frames.clear();
            q.bytes = 0;
            // Remembered for whoever pushes next: the failure happened here,
            // on a thread with nobody to report to.
            q.err = Some(e.kind());
            drop(q);
            out.dead.store(true, Ordering::Relaxed);
            let _ = sock.shutdown(Shutdown::Both);
            return;
        }
    }
}

// ===========================================================================
// the things a server remembers
// ===========================================================================

/// The settings an operator picks, and the ceilings a hostile peer runs into.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub name: String,
    pub description: String,
    /// 107 Server Greeting. Empty means none is sent on login.
    pub greeting: String,
    pub port: u16,
    /// What 105 reports as the server's host. Cosmetic; the client shows it.
    pub hostname: String,
    /// Refuse a login past this. `next_user_id` grows forever in the Python and
    /// `users` grows without limit with it (§6.3).
    pub max_users: usize,
    /// How many rooms one connection may be in at once.
    ///
    /// `on_202` in the Python adds the id to `user.chats` **before** checking
    /// that the chat exists, and `chat_name` has a `"Chat %d"` fallback that
    /// makes the missing room look real — so a peer sending 202 for 2³²
    /// distinct ids grows the set without limit, and every one of them is
    /// scanned on every chat-scoped broadcast (§6.2).
    pub max_chats_per_user: usize,
    /// How many live sessions one source address may hold. 0 disables it.
    ///
    /// `max_users` is a server-wide total, which one address is free to spend
    /// on its own: 301 sessions on one account from one address in 0.42 s was
    /// measured against this server before this field existed. The handshake
    /// gate in `main` bounds logins *in flight*, which is a different quantity
    /// -- a handshake lasts milliseconds and a session lasts as long as the
    /// peer likes. The cost is not only the roster: each session is a socket
    /// and a thread, and the descriptor famine that follows is what the accept
    /// loop then has to sit out.
    ///
    /// A site behind one NAT spends its whole allowance from a single address,
    /// so this is the one limit an operator may genuinely need to raise.
    pub max_sessions_per_ip: usize,
    /// How many live sessions one account may hold. 0 disables it.
    ///
    /// One person on a laptop and a phone is ordinary; one login held open
    /// hundreds of times is not. **The guest class is exempt**: a shared
    /// unauthenticated account is one name for everybody, and counting it per
    /// name would cap the whole public roster at this number. Guests are
    /// bounded by [`ServerConfig::max_sessions_per_ip`] instead.
    pub max_sessions_per_account: usize,
    /// See [`DEFAULT_MAX_PAYLOAD`].
    pub max_payload: u32,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            name: "Kadex Server".to_string(),
            description: String::new(),
            greeting: String::new(),
            port: PORT,
            hostname: String::new(),
            max_users: 256,
            max_chats_per_user: 32,
            max_sessions_per_ip: 32,
            max_sessions_per_account: 8,
            max_payload: DEFAULT_MAX_PAYLOAD,
        }
    }
}

/// One logged-in connection, as everyone else sees it.
#[derive(Clone)]
pub struct UserEntry {
    pub handle: Arc<Handle>,
    /// The key into `accounts`. The account may be renamed under it by a 511,
    /// which is why the entry keeps its own copy of everything it needs.
    pub login: String,
    /// The 100 Set Identity nickname (§6.1), which is *not* the login.
    pub name: String,
    pub status: String,
    pub extra: String,
    pub foreground: [u8; 3],
    pub background: [u8; 3],
    pub icon: Option<Icon>,
    /// Where this client listens for DCC (§8). **0 means no listener
    /// advertised**, and must stay 0 rather than becoming the default 10600.
    ///
    /// `impl/kdxsrv`'s `on_100` did not copy this out of the record, so every
    /// user advertised the default in the 101 and a peer dialling from the user
    /// list reached whatever happened to be on 10600 — usually the dialler's
    /// own listener (§4.3).
    pub dcc_port: u32,
    /// KDX milliseconds since 1900 (§6.3).
    pub connected_at: u64,
    pub last_active: u64,
    pub chats: BTreeSet<ChatId>,
    /// §7.4: `master[..16]` then 16 fresh random bytes, handed out in the 105
    /// and used to key this session's transfer connections.
    ///
    /// **Minted by `session::mint_transfer_key` and nowhere else.** Those
    /// sixteen bytes are the whole of the credential's secrecy — the other
    /// sixteen are the master key's own head — so they come from
    /// `/dev/urandom` and a login that cannot read it is refused. This module
    /// deliberately offers no way to fill this field; see the note where its
    /// old `transfer_key` helper used to be.
    pub transfer_key: [u8; 32],
    /// The **effective** privilege bitmap, materialised at login.
    ///
    /// Effective means [`privileges::effective`]: `(class & !mask) | (values &
    /// mask)`, and **not** the account's `perms` field on its own. Whoever
    /// fills this in must compose it — [`State::effective_perms`] is the one
    /// call that does — because an account record carries two bitmaps and the
    /// class supplies every bit the mask leaves alone. The vendor's `guest`
    /// ships with an all-zero pair and can still log in and chat; an account
    /// admitted with its raw `perms` would be a guest who cannot do either.
    ///
    /// §5.2 is otherwise right and this used to state it too strongly: the
    /// Python's `class_mask` returns the class bitmap and falls back to the
    /// account's only when the class id is out of range, which is wrong in the
    /// other direction — §7.5's whole behavioural method rests on the
    /// account's own bits gating operations, and the vendor's 150 handler
    /// reads the *session's* copy at `+0x44`. Neither bitmap wins outright.
    /// The mask decides, bit by bit, and both readings are the two ends of
    /// that: a full mask is "the account's own", an empty one is "the
    /// class's".
    ///
    /// A copy is taken at login exactly as the vendor takes one into its
    /// session record — but the vendor does **not** leave it stale, which this
    /// comment used to claim it did. A live session whose account is edited by
    /// a 511 changes behaviour immediately and is told nothing: `mutant`'s 512
    /// was refused `1/20`, a 511 from another session granted *Can View
    /// Accounts*, and the *same* session's next 512 was answered, with no push
    /// in between (`captures/accounts/p4-set.txt` 5a). That is what
    /// [`State::resync_perms`] is for, and it is not optional.
    pub perms: [u8; privileges::PERM_LEN],
    /// Kept alongside because the class genuinely is needed at runtime: the
    /// chat masks are indexed by it (§7.6, `u32` bit 31−id), the news bitmaps
    /// are indexed by it (byte id/8, bit 1<<(id%8)), and 153 reports its name.
    pub class_id: ClassId,
    /// The built-in owner.
    ///
    /// `impl/kdxsrv`'s `Account.admin` is a boolean the protocol does not have,
    /// and `may()` short-circuits to `True` for it. The vendor has *Protected
    /// Account* (byte 0 `0x80`) on the built-in owner and ordinary bits for
    /// everything else (§5.3). This flag survives only as "cannot be deleted";
    /// it grants nothing, and [`State::may`] does not consult it.
    pub is_owner: bool,
}

impl UserEntry {
    /// This user as a §6.1 record — a plain field copy.
    pub fn record(&self) -> UserRecord {
        UserRecord {
            user_id: self.handle.user_id,
            dcc_port: self.dcc_port,
            foreground: self.foreground,
            background: self.background,
            name: self.name.clone(),
            status: self.status.clone(),
            extra: self.extra.clone(),
            icon: self.icon.clone(),
        }
    }

    /// Take the name, colours, icon and DCC port out of a 100 Set Identity.
    ///
    /// A record whose icon will not parse is still a user: `kdx-net`'s
    /// `parse_user_record` returns `None` for a payload whose declared strings
    /// overrun it, and `parse_icon_block` returns `None` rather than trusting a
    /// palette count — so a hostile icon is a missing icon, not a disconnect
    /// (§6.14).
    pub fn apply_identity(&mut self, rec: &UserRecord) {
        if !rec.name.is_empty() {
            self.name = rec.name.clone();
        }
        self.foreground = rec.foreground;
        self.background = rec.background;
        self.icon = rec.icon.clone();
        // 0 is "no listener advertised" and must not overwrite a port the user
        // announced earlier in the session (§4.3, §8).
        if rec.dcc_port != 0 {
            self.dcc_port = rec.dcc_port;
        }
    }
}

impl fmt::Debug for UserEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UserEntry")
            .field("user_id", &self.handle.user_id)
            .field("login", &self.login)
            .field("name", &self.name)
            .field("class_id", &self.class_id)
            .finish()
    }
}

/// Why a login could not be admitted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmitError {
    /// `max_users` reached. Close the connection; do **not** reply — there is
    /// no opcode for "the server is full" and a client that gets an unsolicited
    /// type-1 before its first request has nothing to match it against.
    Full,
    /// Every `u32` is in use, or the counter reached the end.
    ///
    /// The Python's `next_id` increments forever. A wrapped id silently aliases
    /// a live user in the 101, in 300's routing and in 150's targeting, so this
    /// refuses rather than wraps (§6.3).
    IdSpaceExhausted,
    /// The reserved id was taken between reservation and admission. Not in the
    /// porting notes' enum; added because [`State::reserve_user_id`] hands out
    /// an id before the [`Handle`] exists and the window, however small, is
    /// real.
    IdInUse,
    /// [`ServerConfig::max_sessions_per_ip`] reached for this source address.
    ///
    /// Handled exactly like [`AdmitError::Full`] on the wire -- close, say
    /// nothing -- for the same reason: there is no opcode for it, and a peer
    /// that has not had an answer yet has nothing to match a type-1 against.
    TooManyFromAddress,
    /// [`ServerConfig::max_sessions_per_account`] reached for this login.
    TooManyForAccount,
}

impl fmt::Display for AdmitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Full => write!(f, "the server is full"),
            Self::IdSpaceExhausted => write!(f, "no user id is available"),
            Self::IdInUse => write!(f, "that user id is already connected"),
            Self::TooManyFromAddress => write!(f, "too many sessions from that address"),
            Self::TooManyForAccount => write!(f, "too many sessions on that account"),
        }
    }
}

impl std::error::Error for AdmitError {}

/// An account as the server needs it: a master key, never a password.
#[derive(Debug, Clone)]
pub struct Account {
    pub login: String,
    /// §4.4. **Fixed width, not a `Vec`.** The Python's load path does
    /// `bytes.fromhex(a["master"])` with no length check, so a hand-edited
    /// store yields a key of the wrong length and a handshake that fails with
    /// nothing to say why (§6.11).
    pub master: [u8; 32],
    /// Defaults to the login when empty.
    pub realname: String,
    /// The account's own privilege **values** — the account record's `+0x00`
    /// (§7.5).
    ///
    /// **This is half of the answer, not the answer.** What the account may
    /// actually do is [`privileges::effective`] of its class, these values and
    /// [`Account::perms_mask`]; use [`State::effective_perms`] rather than
    /// reading this field into a gate. It stays named `perms` because it is
    /// the record field of that name and because every account this server's
    /// own constructors build carries a full mask, where the two coincide.
    pub perms: [u8; privileges::PERM_LEN],
    /// The privilege **override mask** — the account record's `+0x10`, and the
    /// field §7.5 called "the same bitmap again" (see
    /// [`privileges::effective`] for how that was falsified).
    ///
    /// A 1 takes the privilege from [`Account::perms`]; a 0 inherits it from
    /// the account's class. [`privileges::FULL_OVERRIDE`] is the default for
    /// accounts made here, which is why a server that has never had a 507 on
    /// the wire behaves exactly as it did before this field existed.
    pub perms_mask: [u8; privileges::PERM_LEN],
    /// The class the editor used as a template, the source of every privilege
    /// the mask leaves alone, and the index the chat and news bitmaps address
    /// this account by.
    pub class_id: ClassId,
    /// The editor's *Comments* box (record `+0x7c`). The server stores it and
    /// hands it back; nothing else reads it.
    pub comments: String,
    /// The editor's *Last Modified By* (record `+0x7d`) — **not** the creator.
    ///
    /// §7.5 guessed "LIKELY creator" and this field was called `created_by` to
    /// match. It tracks the last account to change this one: an edit by a
    /// second administrator moves it to that administrator
    /// (`captures/accounts/p4-set.txt` 4c). A fresh account's value is the
    /// login that created it, which is what made the guess look right.
    pub modified_by: String,
    /// KDX milliseconds since 1900 (§6.3).
    pub created: u64,
    pub modified: u64,
    pub last_login: u64,
    pub is_owner: bool,
}

impl Account {
    /// Derive the key from a password and drop the password.
    ///
    /// Setup and tests only: 507 Create Account and 550 Change Own Password
    /// both arrive with the master key **already derived** (§7.5), so a running
    /// server never sees a password at all.
    ///
    /// The new account is seeded from the stock **User** class — its own bitmap
    /// gets that class's bits — because an account whose bitmap is all zero
    /// cannot even log in (`login` is byte 0 bit `0x08`) and an account created
    /// with no bits is not a useful default. Pass a different template with
    /// [`Account::with_class_template`].
    pub fn from_password(login: &str, password: &[u8], realname: &str) -> Account {
        Account::from_master(login, kdx_proto::master_key(password), realname)
    }

    /// What the wire actually delivers: an already-derived master key.
    pub fn from_master(login: &str, master: [u8; 32], realname: &str) -> Account {
        let now = kdx_now();
        Account {
            login: login.to_string(),
            master,
            realname: if realname.is_empty() {
                login.to_string()
            } else {
                realname.to_string()
            },
            perms: privileges::STOCK_USER,
            // A full override: everything comes from the bitmap above and
            // nothing from the class. Accounts built here are meant to say
            // exactly what they mean — the inheriting shape belongs to
            // records that arrive on the wire (§7.5).
            perms_mask: privileges::FULL_OVERRIDE,
            class_id: privileges::USER_CLASS,
            comments: String::new(),
            modified_by: String::new(),
            created: now,
            modified: now,
            last_login: 0,
            is_owner: false,
        }
    }

    /// Apply a class as a template: the class's bitmap is copied into the
    /// account's own values, and the class id is recorded for the
    /// class-indexed bitmaps.
    ///
    /// The override mask is left at [`privileges::FULL_OVERRIDE`], so this is
    /// a **snapshot** of the class and not a subscription to it: a later 504
    /// that changes the class does not reach an account built this way. That
    /// is the shape §5.2 describes and the shape every locally-created account
    /// has had; an account that *does* follow its class is one whose record
    /// arrived with mask bits clear, which only a 507 or 511 can produce
    /// ([`Account::from_record`]).
    pub fn with_class_template(mut self, class_id: ClassId, perms: [u8; privileges::PERM_LEN]) -> Account {
        self.class_id = class_id;
        self.perms = perms;
        self
    }

    /// Build an account from a 507 Create Account record (§7.5).
    ///
    /// Everything the record carries is kept exactly as it arrived — both
    /// bitmaps, the class id, the comments — because a 510 has to hand the
    /// record back and an editor has to be able to save it unchanged.
    ///
    /// Two fields are the **server's** to fill and are not read from the
    /// record:
    ///
    /// * the timestamps. A 507's `+0x40`..`+0x58` are zero on the wire and the
    ///   server sets created and modified itself
    ///   (`captures/accounts/p1-create.txt` 3a); last login stays 0.
    /// * `modified_by`. The vendor client sends the fourth string empty on a
    ///   507 and the server fills it with the creator's login, which is what a
    ///   510 then shows as *Last Modified By* — `admin` for every account
    ///   `admin` made in `captures/accounts/p1d-getbitmaps.txt`. `by` is the
    ///   **actor's** login and must not be taken from the record, for the same
    ///   reason [`State::set_class`] ignores the modifier a client sends.
    ///
    /// The master key is taken as it arrives. A 507 has no "leave the password
    /// alone" — there is nothing to leave — so the caller keeps the placeholder
    /// rather than dropping it, and [`Account::can_authenticate`] says what the
    /// two placeholder values mean once stored.
    pub fn from_record(rec: &records::AccountRecord, by: &str) -> Account {
        let mut a = Account::from_master(&rec.login, rec.master, &rec.realname);
        a.perms = rec.perms;
        a.perms_mask = rec.mask;
        a.class_id = rec.class_id;
        a.comments = rec.comments.clone();
        a.modified_by = by.to_string();
        a
    }

    /// The built-in owner: every mapped bit, **three positions corrected by
    /// hand**, the Administrator class, and *Protected Account* — which is the
    /// bit the vendor's 150 handler tests at `actor+0x44 & 0x80` to let the
    /// owner kick a *Cannot Be Disconnected* account (§7.5).
    ///
    /// # Why three positions are touched by hand
    ///
    /// [`privileges::ALL`] is folded from [`privileges::BITS`], which is a
    /// table of *confirmed labels*. That makes it the wrong shape for "an
    /// account that can use the whole server" in three places, and all three
    /// have to be fixed here rather than in `BITS`: widening `BITS` would
    /// promote an inferred label to the standing of a confirmed one, and
    /// `BITS` is also what the 505/511 account editor is read through.
    ///
    /// **1. The owner could not ban.** *Can Ban Users* is deliberately absent
    /// from `BITS`: the bit position is certain but the label is inferred from
    /// the editor's row order and was never confirmed
    /// ([`privileges::bit::BAN_USERS`]). But this server *does* gate the 150
    /// ban duration on that position — protocol.md §7.10 asks a
    /// reimplementation to, because the vendor's own test is a no-op — so
    /// `ALL` left `--admin` holding every privilege except the one this port
    /// went out of its way to identify. The vendor agrees where it can be read:
    /// `STOCK_ADMINISTRATOR` byte 5 is `0xd0`, which has `0x10` set.
    ///
    /// **2. The owner could not read the account-class list.** Byte 9 `0x40`
    /// ([`privileges::bit::UNNAMED_9_40`]) is the bit a real server was
    /// observed to require for 505 and nothing else tried; no editor row
    /// obviously corresponds, so it is recorded without a name and is therefore
    /// not in `BITS` either. The consequence was that the *only* account
    /// `kadexd --admin` can create was refused its own class list — which is what
    /// made **Create Newsgroup** fail in the vendor client, since the client
    /// asks for the class list to fill the newsgroup's access masks before it
    /// will send the 604. `STOCK_ADMINISTRATOR` byte 9 is `0xe0` and carries
    /// this position; `STOCK_USER` is `0x20` and `STOCK_GUEST` `0x00`, so it is
    /// an administrator bit and the owner is the one account that must have it.
    ///
    /// **3. The owner was silenced.** `dont_show_greeting` (byte 7, `0x02`) is
    /// a *named, confirmed* bit, so `ALL` sets it — but its meaning is a
    /// refusal, and "every privilege" is not "every bit". An owner built from
    /// `ALL` never received the 107 the operator had just configured with
    /// `--greeting`, at connect or in answer to a 112. It is cleared here.
    /// Nothing else in `BITS` reads this way; `cannot_be_disconnected` and
    /// `protected_account` are restrictions on *other* people's actions and are
    /// correct to hold.
    /// **4. The owner could be edited by anybody who could edit accounts.**
    /// The vendor's built-in `admin` carries byte 6 `0x02`
    /// ([`privileges::bit::UNNAMED_6_02`]) as well as *Protected Account*, and
    /// that bit is what refuses a 511 naming it: a second administrator's
    /// attempt to rewrite `admin` came back `1/20`
    /// (`captures/accounts/p10-protected.txt` §B). Without it, an account
    /// holding *Can Modify Accounts* on this server could set the owner's
    /// **password** through a 511 and take the server over — the one
    /// escalation the vendor's own record shape is arranged to prevent. It is
    /// set here, so `--admin`'s account ships with the two bits the vendor's
    /// does.
    ///
    /// The owner can still change its own password (550 is
    /// [`State::set_own_master`] and is not an account edit), and it is still
    /// undeletable through [`State::delete_account`]'s `is_owner` guard —
    /// which is deliberately belt and braces, because whether the vendor's
    /// owner can edit *itself* into a deletable state is the one question
    /// `captures/accounts/EVIDENCE.txt` leaves open.
    pub fn owner(login: &str, password: &[u8], realname: &str) -> Account {
        let mut a = Account::from_password(login, password, realname);
        a.perms = privileges::ALL;
        privileges::set_bit(&mut a.perms, privileges::bit::BAN_USERS);
        privileges::set_bit(&mut a.perms, privileges::bit::UNNAMED_9_40);
        privileges::set_bit(&mut a.perms, privileges::bit::UNNAMED_6_02);
        privileges::clear_bit(&mut a.perms, privileges::bit::DONT_SHOW_GREETING);
        a.class_id = privileges::ADMIN_CLASS;
        a.is_owner = true;
        a
    }

    /// Does this account carry *Protected Account* (byte 0 `0x80`)? It cannot
    /// be deleted — the vendor answers `1/20` to a 508 naming it even from the
    /// built-in owner — and it resists a kick from anyone else (§7.5).
    ///
    /// It does **not** block a 511: the bit can be cleared by an edit, after
    /// which the account deletes normally
    /// (`captures/accounts/p10-protected.txt` §A). That is the difference from
    /// [`Account::locked`].
    ///
    /// # Which bitmap this reads
    ///
    /// The **effective** one is what a gate should read, and this reads the
    /// account's own values, because a target account is not a session and has
    /// no materialised copy. Every probe that measured these two bits sent the
    /// same bytes in both slots, so nothing here distinguishes "the record's
    /// values" from "the effective bitmap"; [`State::delete_account`] composes
    /// the effective one and asks about that instead, which is the reading
    /// consistent with every other privilege on this server. This method stays
    /// for the callers that hold an `Account` and no `State` — chiefly the
    /// kick path, where the account *is* a live session and its own bits were
    /// materialised at login anyway.
    pub fn protected(&self) -> bool {
        privileges::has_bit(&self.perms, privileges::bit::PROTECTED_ACCOUNT)
    }

    /// Does this account carry the unlabelled byte 6 `0x02`
    /// ([`privileges::bit::UNNAMED_6_02`])?
    ///
    /// Such an account can be neither deleted nor modified: the vendor
    /// answers `1/20` to both 508 and 511, including the 511 that would clear
    /// the bit, so it is permanent once set
    /// (`captures/accounts/p10-protected.txt` §A). The vendor's built-in owner
    /// ships with it.
    pub fn locked(&self) -> bool {
        privileges::has_bit(&self.perms, privileges::bit::UNNAMED_6_02)
    }

    /// Can anything ever authenticate as this account?
    ///
    /// A 507 may arrive with 32 zero bytes where the master key goes. The
    /// vendor stores them and the account becomes unloggable *through its own
    /// client*, because no password derives that key (§4.4) — but this server
    /// must not lean on that: the key is the whole credential, and a store
    /// holding one an attacker can simply type out is a back door for anyone
    /// who learns the login. The handshake refuses such an account rather than
    /// comparing tokens against a known constant, which reproduces the
    /// vendor's *outcome* — created, and nothing can log in as it — without
    /// reproducing the hole.
    ///
    /// [`records::MASKED_KEY_MARKER`] is refused for the same reason and a
    /// stronger one: it is a value **published to every administrator** in
    /// every 510, so an account carrying it can be entered by anyone who has
    /// read one.
    ///
    /// [`GUEST_KEY`] is *not* refused. It is `master_key("")`, a real key for
    /// a real (empty) password, and the vendor's editor has a tick box for it.
    pub fn can_authenticate(&self) -> bool {
        self.master != records::EMPTY_PASSWORD_KEY_MARKER
            && self.master != records::MASKED_KEY_MARKER
    }

    /// This account's effective bitmap given its class's, without a `State`:
    /// [`privileges::effective`] over the two halves of the record.
    ///
    /// [`State::effective_perms`] is the one to call when the class list is
    /// reachable; this exists for the paths that already hold it.
    pub fn effective_perms(&self, class_perms: &[u8; privileges::PERM_LEN]) -> [u8; privileges::PERM_LEN] {
        privileges::effective(class_perms, &self.perms, &self.perms_mask)
    }
}

/// One account class (§7.5). Its id **is** its index in the class list.
#[derive(Debug, Clone)]
pub struct AccountClass {
    pub name: String,
    pub perms: [u8; privileges::PERM_LEN],
    /// §7.5: the login that last edited this class — the 503 record's second
    /// string, which the server appends itself and a 504 must not carry.
    pub modified_by: String,
    /// 503 `+0x10`.
    pub timestamp: u64,
}

/// The twelve classes a fresh vendor server ships.
///
/// Copied verbatim from a real 1.620 server's 506 (`captures/real-506.bin`)
/// rather than invented, so an operator editing a class in the original client
/// starts where they would on a real server and the bits this table does not
/// name keep whatever they mean there. Byte 0 is `0x28` in all three named
/// masks and byte 1's low nibble is 0 or 1, so **not every set bit is a
/// privilege the editor exposes** — do not assume an unknown bit is unused.
pub fn stock_classes() -> Vec<AccountClass> {
    let now = kdx_now();
    let mut out = Vec::with_capacity(privileges::STOCK_CLASS_COUNT);
    for (name, perms) in [
        ("Administrator", privileges::STOCK_ADMINISTRATOR),
        ("User", privileges::STOCK_USER),
        ("Guest", privileges::STOCK_GUEST),
    ] {
        out.push(AccountClass {
            name: name.to_string(),
            perms,
            modified_by: String::new(),
            timestamp: now,
        });
    }
    for i in 1..=9 {
        out.push(AccountClass {
            name: format!("Custom Class {i}"),
            // All nine ship with Guest's mask.
            perms: privileges::STOCK_GUEST,
            modified_by: String::new(),
            timestamp: now,
        });
    }
    out
}

/// Why an account operation was refused.
///
/// The vendor's own answers, so that a handler can map these straight onto a
/// type-1 without inventing a code (`captures/accounts/EVIDENCE.txt`):
///
/// | variant | 507 | 508 | 511 |
/// |---|---|---|---|
/// | [`AccountError::NoSuchAccount`] | — | `1/12` | `1/12` |
/// | [`AccountError::Exists`] | `1/13` | — | `1/13` |
/// | [`AccountError::BadRecord`] | `1/2` | — | `1/2` |
/// | [`AccountError::ClassOutOfRange`] | `1/2` | — | `1/2` |
/// | [`AccountError::Protected`] | — | `1/20` | `1/20` |
///
/// There is no `LastAdmin` here any more.
///
/// It meant "deleting it would leave nobody able to administer accounts", and
/// it was reasoning, not measurement — the Python guards the same thing on its
/// non-protocol `admin` boolean. **The vendor allows it.** `solead`, the only
/// account on its server holding *Can Modify Accounts* through its own bitmap,
/// deleted itself and got its 515 (`captures/accounts/p2b-last.txt`), and a
/// second administrator deleted itself from one of its two live sessions
/// (`p2-delete.txt` 4b). Nothing protects the last administrator, and nothing
/// protects an administrator from itself. Keeping the guard meant refusing a
/// 508 the vendor accepts, on the theory that the operator would be locked
/// out — which they are not: the built-in owner is protected by its own two
/// bits and outlives every ordinary administrator, and `kadexd --admin` can seed
/// a new one into an existing store.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountError {
    NoSuchAccount,
    Exists,
    /// The target account refuses to be touched: *Protected Account* (byte 0
    /// `0x80`, delete only) or the unlabelled byte 6 `0x02` (delete **and**
    /// modify). Both are `1/20` on the wire, which is why they are one variant
    /// here — see [`Account::protected`] and [`Account::locked`].
    Protected,
    /// The record's fields are not usable — an empty login, a NUL or a `:` in
    /// one, or a length the handshake could never send (§6.10).
    BadRecord,
    ClassOutOfRange,
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchAccount => write!(f, "no such account"),
            Self::Exists => write!(f, "that login is taken"),
            Self::Protected => write!(f, "that account is protected"),
            Self::BadRecord => write!(f, "the account record is not usable"),
            Self::ClassOutOfRange => write!(f, "no such account class"),
        }
    }
}

impl std::error::Error for AccountError {}

/// What a 511 Set Account changes. Every field is optional so that "leave the
/// password alone" and "leave the real name alone" are representable — the trap
/// in §4.5.
#[derive(Debug, Clone, Default)]
pub struct AccountEdit {
    /// A new login. Renames, and is refused if it collides.
    ///
    /// **The rename is the record's own login**, and the account it applies to
    /// is the record's *fourth* string, which is why
    /// [`State::modify_account`] takes that separately. Both halves of that
    /// were checked against a stock server rather than assumed: a record whose
    /// login is `target2` and whose fourth string is `target` renames
    /// `target` to `target2` and preserves the created timestamp, omitting the
    /// fourth string is `1/12` — it does **not** fall back to the record's own
    /// login — and a fourth string naming nobody is `1/12`
    /// (`captures/accounts/p4-set.txt` 1b, 1c, 1e).
    pub login: Option<String>,
    pub realname: Option<String>,
    /// Absent when the client sent the mask or an all-zero key, which is the
    /// §4.5 trap — see [`records::AccountRecord::master_is_placeholder`].
    pub master: Option<[u8; 32]>,
    /// The record's `+0x00` privilege values.
    pub perms: Option<[u8; privileges::PERM_LEN]>,
    /// The record's `+0x10` privilege override mask. Carried beside `perms`
    /// and never derived from it: an edit that set values and left the mask
    /// alone would grant nothing (`captures/accounts/p8-override.txt`, the
    /// `ovva` row).
    pub perms_mask: Option<[u8; privileges::PERM_LEN]>,
    /// The editor's *Comments* box.
    pub comments: Option<String>,
    pub class_id: Option<ClassId>,
}

impl AccountEdit {
    /// Build an edit from a parsed 507/511 record, dropping a masked key.
    ///
    /// **An empty string is read as "the record does not carry this", not as
    /// "make it empty".** That is a choice this file makes and cannot yet
    /// support with a measurement: no probe sent a 511 with a zero-length real
    /// name or comments to see whether the vendor clears the stored value. It
    /// costs nothing against a real client — the vendor's editor always sends
    /// the whole record back, so the field is only empty when it is genuinely
    /// empty — and it makes a hand-built 511 that omits a field harmless
    /// instead of destructive. The login is the same rule for a better reason:
    /// an empty login is refused outright by [`validate_login`], so treating
    /// it as "no rename" is the only reading that does not turn a partial
    /// record into a `1/2`.
    pub fn from_record(rec: &records::AccountRecord) -> AccountEdit {
        AccountEdit {
            login: if rec.login.is_empty() {
                None
            } else {
                Some(rec.login.clone())
            },
            realname: if rec.realname.is_empty() {
                None
            } else {
                Some(rec.realname.clone())
            },
            master: if rec.master_is_placeholder() {
                None
            } else {
                Some(rec.master)
            },
            perms: Some(rec.perms),
            perms_mask: Some(rec.mask),
            comments: if rec.comments.is_empty() {
                None
            } else {
                Some(rec.comments.clone())
            },
            // The class id is a real field of the record (`+0x76`) and is
            // always carried: a 511 whose class differs from the stored one is
            // the only edit the vendor pushes anything for (102 User Changed,
            // to every session — `captures/accounts/p9-odds.txt` §2).
            class_id: Some(rec.class_id),
        }
    }
}

/// A chat room (§6.8, §7.6).
#[derive(Debug, Clone)]
pub struct Chat {
    pub id: ChatId,
    pub name: String,
    pub description: String,
    pub topic: String,
    /// A private chat, the kind 200 makes — the `0x0001` bit of the flags
    /// half-word a 215 record carries at `+0x0c` and a 219 record at `+0x28`.
    ///
    /// **This server keeps a private room out of the 215 list; a stock server
    /// does not**, and that is a deliberate divergence rather than an
    /// oversight. `captures/rust15/c3-layout.txt` §8 lists a 200-created
    /// `Private 1` in a plain 215 alongside the permanent rooms, and
    /// `c3-layout.txt` §5 shows an outsider who was never invited joining it
    /// with a bare 202 and getting its 203 — so on the vendor, "private" names
    /// a checkbox and buys no privacy at all. Listing the room would make the
    /// id, which is the whole of its protection, readable by everyone. The
    /// cost of the divergence is one thing: a member cannot find the room
    /// again from the rooms window after closing it. See [`State::public_chats`].
    pub private: bool,
    /// A voice chat — the `0x0002` bit of that same half-word, and the stock
    /// *Voice Chat* holds it. Carried because 220 can move it and a client's
    /// rooms window shows it (§8.3); this server does nothing else with it.
    pub voice: bool,
    /// **`+0x14` — the classes that may SEE and JOIN this room** (§7.6,
    /// `u32be`, bit 31 = class 0, the same convention a newsgroup's two use).
    ///
    /// The name is the vendor's behaviour and not a guess: a room whose mask
    /// omits a class is **absent from that class's own 215** as well as
    /// refusing its 202 (`captures/rust15/c4-masks.txt`). Both halves are
    /// enforced here — see [`State::chat_list_payload`] and
    /// [`State::join_chat`] — because filtering only one of them advertises a
    /// room nobody may enter, or hides one anybody may.
    pub read_mask: u32,
    /// `+0x18` — the classes that may **send text** (`c6-send.txt`).
    pub send_mask: u32,
    /// `+0x1c` — the classes that may **set the topic**.
    ///
    /// `CONFIRMED`, and it was `LIKELY, by elimination only` until this round.
    /// The reason it resisted measurement is worth keeping: the only
    /// non-administrator account a stock server ships is Guest, and Guest is
    /// refused 209 by the *account* privilege *Can Set Chat Topic* before any
    /// room's mask is consulted, so the mask could never be isolated. An
    /// account carrying that privilege **and nothing else** removes the
    /// obstacle, and then a room excluding its class here — and nowhere else —
    /// refuses its 209 `1/20`, while a room naming its class here and nowhere
    /// else accepts it (`captures/rust16/g2-scope.txt` §1).
    pub topic_mask: u32,
}

impl Chat {
    /// A room with full access for every class, which is what `chatops.py`
    /// creates and what a 217 with all-ones masks asks for.
    ///
    /// Two of the three stock rooms take these masks; the Admin Lounge does
    /// not — see [`stock_chats`].
    pub fn new(id: ChatId, name: &str, description: &str) -> Chat {
        Chat {
            id,
            name: name.to_string(),
            description: description.to_string(),
            topic: String::new(),
            private: false,
            voice: false,
            read_mask: FULL_ACCESS,
            send_mask: FULL_ACCESS,
            topic_mask: FULL_ACCESS,
        }
    }

    /// The flags half-word 215 and 219 carry (§6.8).
    pub fn flags(&self) -> u16 {
        let mut f = 0u16;
        if self.private {
            f |= messages::CHAT_FLAG_PRIVATE as u16;
        }
        if self.voice {
            f |= messages::CHAT_FLAG_VOICE as u16;
        }
        f
    }

    /// This room as the record 219 replies with and 217/220 carry (§7.6).
    ///
    /// `token` stays 0. A stock server puts a private room's second token word
    /// there and this server's private rooms are addressed by their id alone,
    /// which is what the rest of the protocol addresses a chat by (§6.9) —
    /// inventing a second word would be inventing a field.
    pub fn to_info(&self) -> messages::ChatInfo {
        messages::ChatInfo {
            chat_id: self.id,
            token: 0,
            join_mask: self.read_mask,
            send_mask: self.send_mask,
            topic_mask: self.topic_mask,
            flags: self.flags(),
            name: self.name.clone(),
            description: self.description.clone(),
        }
    }

    /// This room as one 215 record. `members` is how many people are in it
    /// **now** — the "Users" column, and the field §6.8 had inside its
    /// "14 bytes ??".
    pub fn list_entry(&self, members: u16) -> messages::ChatListEntry {
        messages::ChatListEntry {
            chat_id: self.id,
            token: 0,
            flags: u32::from(self.flags()),
            members,
            name: self.name.clone(),
            description: self.description.clone(),
        }
    }

    /// Take a 217 or a 220's record, **without touching the id or the topic**.
    ///
    /// The id is the caller's business: 217 assigns a fresh one and ignores
    /// what the record said, 220 has already used it to find this room. The
    /// topic is not in the record at all — 209 is the only thing that moves it,
    /// and a 220 that reset it would silently clear the topic every time an
    /// operator edited a description.
    ///
    /// A 220 that moves the flags word is honoured, because a stock server
    /// honours it: a 220 setting the word to 2 turned a plain room into one
    /// that lists as a voice chat (`captures/rust15/c7-tail.txt`).
    pub fn apply(&mut self, info: &messages::ChatInfo) {
        // An empty name would make the room unnameable in every client's list,
        // and a 220 built by hand from a truncated 219 is the way that
        // happens. The vendor accepts it; this keeps the last good name, the
        // same choice `set_chat` has always made.
        if !info.name.is_empty() {
            self.name = info.name.clone();
        }
        self.description = info.description.clone();
        self.read_mask = info.join_mask;
        self.send_mask = info.send_mask;
        self.topic_mask = info.topic_mask;
        self.private = info.flags & messages::CHAT_FLAG_PRIVATE as u16 != 0;
        self.voice = info.flags & messages::CHAT_FLAG_VOICE as u16 != 0;
    }
}

/// The three rooms a fresh vendor server lists (§6.8, `CONFIRMED`).
///
/// `impl/kdxsrv` creates only id 1, described as "Everyone on the server". The
/// vendor's three and the vendor's descriptions ship here instead: the client's
/// Chat List is the first thing an operator compares (§5.10).
///
/// # The Admin Lounge is closed to everyone but class 0
///
/// **It shipped open.** All three rooms were built with [`Chat::new`], which
/// sets read, send and topic to [`FULL_ACCESS`], and [`State::join_chat`]
/// consults `read_mask` — so a room whose name and description both say *"For
/// the administrators only!"* could be joined, read and spoken in by a Guest.
///
/// §6.8 records the three rooms and their descriptions, and **not their masks**:
/// what a real 1.620 server ships in that room's `read_mask` has not been
/// recovered, so [`ADMIN_ONLY_ACCESS`] here is this port's choice and not a
/// captured value. It is the choice that makes the room do what it says. A
/// default that contradicts its own description is worse than either honest
/// answer, because it is one an operator reads once, believes, and never checks
/// — nothing in the client shows a mask, and a Guest joining looks like a
/// feature. The vendor is **not** on this side of the trade, and the sentence
/// that used to claim it was — *"the stock newsgroup's post bitmap is `01 00…`,
/// Administrator only"* — was reading the wrong eight bytes of the §7.6 record.
/// A stock `General News` grants read and post to every class. This room is
/// this port's deviation and stands on its own description, not on a
/// precedent.
///
/// Send and topic are narrowed with it. Read alone would leave a room that
/// cannot be entered but whose `send_mask` still says yes, and a session loop
/// that gates 207 on the mask without also checking membership would let a
/// Guest speak into it (§5.5).
///
/// An operator who wants it open says so with a 220 Set Chat, and the answer
/// persists: [`Snapshot`] carries chats, masks included.
pub fn stock_chats() -> Vec<Chat> {
    vec![
        Chat::new(PUBLIC_CHAT, "Public Chat", "For all users"),
        // The flag is not decoration: `captures/rust15/c3-layout.txt` §8 shows
        // the stock *Voice Chat* listing with `+0x0c = 00000002`, and a client
        // that meshes over DCC (§8.3) picks the room by that bit and not by
        // its name.
        Chat {
            voice: true,
            ..Chat::new(2, "Voice Chat", "Voice Chat with anyone who joins this chat")
        },
        Chat {
            read_mask: ADMIN_ONLY_ACCESS,
            send_mask: ADMIN_ONLY_ACCESS,
            topic_mask: ADMIN_ONLY_ACCESS,
            ..Chat::new(3, "Admin Lounge", "For the administrators only!")
        },
    ]
}

/// Why a chat operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatError {
    NoSuchChat,
    /// The stock Public Chat is not deletable.
    NotDeletable,
    /// Past `max_chats_per_user` (§6.2).
    TooManyChats,
    /// The class is not in the room's mask (§7.6).
    Denied,
}

impl fmt::Display for ChatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoSuchChat => write!(f, "no such chat"),
            Self::NotDeletable => write!(f, "that chat cannot be deleted"),
            Self::TooManyChats => write!(f, "too many chats for one connection"),
            Self::Denied => write!(f, "that account class has no access to this chat"),
        }
    }
}

impl std::error::Error for ChatError {}

/// Is a class allowed by a §7.6 access mask? **Bit 31 is class 0**, bit 30
/// class 1, and so on.
///
/// The one implementation of that rule in this server. A chat's read, send and
/// topic masks (217) and a newsgroup's read and post masks (600/603/604) are
/// the same 32-bit word with the same bit order, so [`Newsgroup::allows`] is a
/// delegate to this and not a copy — see the header on
/// [`Newsgroup::read_mask`] for what the second spelling cost while it existed.
///
/// A class id of 32 or more has no slot and therefore no access. Refused rather
/// than wrapped: `1 << (31 - 32)` would panic in debug and silently address the
/// wrong class in release.
pub fn class_allowed(mask: u32, class_id: ClassId) -> bool {
    let id = class_id as u32;
    id < 32 && mask & (1u32 << (31 - id)) != 0
}

/// A banned host and when the ban lifts (§7.10).
#[derive(Debug, Clone)]
pub struct Ban {
    /// The **host** — everything before the `:`. A ban is by IP address, not by
    /// account: the vendor's handler truncates the target's address string at
    /// the port separator.
    pub host: String,
    /// KDX milliseconds since 1900 (§6.3).
    pub until_kdx_ms: u64,
    pub by: String,
}

/// One §7.8 Folder Access item: a named ACL, optionally linked to a folder,
/// carrying a 32-bit privilege mask per account class.
#[derive(Debug, Clone)]
pub struct FolderAccessItem {
    pub id: u32,
    /// The folder this item governs. A folder is linked to an item by putting
    /// the item name in square brackets at the end of the folder name — which
    /// is what `Uploads [UL]` and `Admin Dropbox [DB]` do.
    pub folder_id: u32,
    pub name: String,
    pub description: String,
    /// Class 0 first, 32 slots (§7.8).
    pub class_privileges: [u32; 32],
    /// The `[Owner]` entry at `+0x8c`.
    pub owner_privileges: u32,
}

impl FolderAccessItem {
    /// The wire shape of this item ([`kdx_net::folder::FolderAccess`]).
    ///
    /// The two types are the same six fields; this one is the server's state
    /// and that one is the record. Converting rather than sharing keeps
    /// `kdx-net` free of anything about how a server stores things, and keeps
    /// exactly one encoder for the bytes.
    pub fn to_wire(&self) -> netfolder::FolderAccess {
        netfolder::FolderAccess {
            id: self.id,
            folder_id: self.folder_id,
            class_privileges: self.class_privileges,
            owner_privileges: self.owner_privileges,
            name: self.name.clone(),
            description: self.description.clone(),
        }
    }

    /// The inverse.
    pub fn from_wire(w: &netfolder::FolderAccess) -> FolderAccessItem {
        FolderAccessItem {
            id: w.id,
            folder_id: w.folder_id,
            class_privileges: w.class_privileges,
            owner_privileges: w.owner_privileges,
            name: w.name.clone(),
            description: w.description.clone(),
        }
    }

    /// The mask governing one class. A class past the 32 slots gets nothing.
    pub fn mask_for_class(&self, class_id: ClassId) -> u32 {
        self.class_privileges
            .get(class_id as usize)
            .copied()
            .unwrap_or(0)
    }
}

/// The linked folder id the vendor's own server gives its `UL` item: **43**.
///
/// `CONFIRMED` (§6.3, §7.8): the vendor's 1107 Folder Access List returns
/// `UL → 0x2b`, and 0x2b is exactly what its 401 File List carries at `+0x30`
/// for `Uploads [UL]`. See [`stock_folder_access`] for why the number is not
/// ours to choose.
pub const VENDOR_UL_FOLDER_ID: u32 = 0x2b;

/// The linked folder id the vendor's own server gives its `DB` item: **44**.
/// See [`VENDOR_UL_FOLDER_ID`] — the vendor's 1107 returns `DB → 0x2c` and its
/// 401 carries 0x2c at `+0x30` for `Admin Dropbox [DB]`.
pub const VENDOR_DB_FOLDER_ID: u32 = 0x2c;

/// The three Folder Access items a fresh server carries.
///
/// **`CONFIRMED` — every number here is the vendor's own**, read off a fresh
/// 1.620 server with a 1106 Get Folder Access List and then a 1103 per item
/// (`captures/rust21/`, and the four `.bin` files are the frames). This entry
/// used to say the masks were a reconstruction from what the `[UL]`/`[DB]`
/// types mean in the 1.520 manual; they were, and **they were wrong in four
/// ways**, each of which changed what a real account could do:
///
/// * **The Administrator class got the same mask as everybody else.** The
///   vendor gives class 0 the whole `0xfffe0000` in all three items. Ours gave
///   `[Default]` read-only to all 32 classes, so an account in the
///   Administrator class that was not the *owner* could not delete or rename
///   anything — on a real server it can. This is the one that mattered.
/// * `[Default]` was missing `alias_out` and `duplicate_out`, so an ordinary
///   account could not alias a file out of the shared folder.
/// * `UL` was missing `alias_in`, `alias_out`, `duplicate_in` and
///   `duplicate_out`.
/// * `DB` was missing `create_folders`, `alias_in` and `duplicate_in`.
///
/// What the reconstruction got **right** is the shape that matters most: `DB`
/// has `see_folder` without `see_folder_content`, which is what makes a drop
/// box a drop box, and no stock item grants `delete_items`, `rename_items` or
/// `move_out` to any class **but Administrator**. So an operator who grants
/// *Can Delete Files/Folders* to the User class still gets no deletion
/// anywhere on a stock share, and that is the vendor's behaviour and not ours.
///
/// The owner mask is `0xfffe0000` on `DB` and **zero** on the other two: the
/// owner of a drop box may read back what has been put in it, which is the
/// only thing an `[Owner]` entry is doing on a stock server.
///
/// **The folder ids, by contrast, are not ours and must not be.** `folder_id`
/// is §7.8's *linked folder id*, and §6.3 is `CONFIRMED` that the 401 File
/// List carries that same number at `+0x30` — where the vendor client uses it
/// as a **direct icon selector**, not as a handle it resolves against this
/// list. It never sends a 1106 and still draws a different picture per id.
///
/// **What was wrong here.** These were invented: `UL` had 1 and `DB` had 2,
/// simply because they were the second and third items. The client duly drew
/// the picture that belongs to 1 and 2 — `Uploads` came out as a **stop sign**
/// and `Admin Dropbox` as a **speech bubble**, where the vendor's own server
/// draws an uploads folder and a drop box. There is no id an implementation is
/// free to pick: an id means a picture, so `UL` is 43 and `DB` is 44 because
/// that is what the vendor ships ([`VENDOR_UL_FOLDER_ID`]).
///
/// `[Default]` keeps 0. It names no folder — §7.8 links an item to a folder by
/// the bracketed tag in the folder's name, and nothing is called `[[Default]]`
/// — so no 401 record ever carries its id, and §6.3's 0 already means "this
/// folder has no §7.8 item".
///
/// The `id` field is `1` for `[Default]`, `2` for `DB` and **`0` for `UL`** —
/// captured, and ours were 1, 3 and 2, invented because they were the first,
/// second and third item.
///
/// **It is not a handle**, which is the more important half. Across
/// `captures/fa-1107-multi.bin`'s seven items, six of them created, every
/// created item carries 0 — and so does the stock `UL`. Anything keyed on this
/// number collides on a stock share the moment somebody adds an item, which is
/// why [`State::set_folder_access`] matches an edit by NAME and why 1101, 1103
/// and 1105's identifying string all take a raw name. What the number means is
/// `OPEN`.
///
/// This server does assign its own ids from 1 up, which diverges from the
/// vendor's 0 for a created item. That is safe precisely because nothing may
/// key on the field: a client that tried would already be broken against the
/// vendor.
pub fn stock_folder_access() -> Vec<FolderAccessItem> {
    /// Every §7.8 bit — what the Administrator class holds in all three items.
    const ALL: u32 = privileges::FOLDER_ALL;
    /// `[Default]` for classes 1–31: read, plus taking a copy or an alias out.
    const DEFAULT_OTHERS: u32 = 0xe0a0_0000;
    /// `UL` for classes 1–31: everything but `move_out`, `delete_items`,
    /// `rename_items`, `set_item_attributes` and `modify_file_contents`.
    const UL_OTHERS: u32 = 0xfde0_0000;
    /// `DB` for classes 1–31: things may go **in** and the folder cannot be
    /// read back — `see_folder` without `see_folder_content`.
    const DB_OTHERS: u32 = 0x9d40_0000;

    /// Class 0 is the Administrator class and is not the other 31.
    fn per_class(others: u32) -> [u32; 32] {
        let mut m = [others; 32];
        m[privileges::ADMIN_CLASS as usize] = ALL;
        m
    }

    // **The vendor's own order**, which is alphabetical by name and therefore
    // `[Default]`, `DB`, `UL` — not the `[Default]`, `UL`, `DB` this shipped
    // with. `captures/fa-1107-fresh.bin` is a fresh server's list and
    // `fa-1107-boundary.bin` has nine items in the same order, so the sort is
    // not a coincidence of three.
    vec![
        FolderAccessItem {
            id: 1,
            folder_id: 0,
            name: "[Default]".to_string(),
            description: "If a folder and its parents do not specify an access \
                          item, this item is used by default."
                .to_string(),
            class_privileges: per_class(DEFAULT_OTHERS),
            owner_privileges: 0,
        },
        FolderAccessItem {
            id: 2,
            folder_id: VENDOR_DB_FOLDER_ID,
            name: "DB".to_string(),
            description: "Dropbox.".to_string(),
            class_privileges: per_class(DB_OTHERS),
            // The owner of a drop box may read back what is in it. The other
            // two items carry no owner privileges at all.
            owner_privileges: ALL,
        },
        FolderAccessItem {
            id: 0,
            folder_id: VENDOR_UL_FOLDER_ID,
            name: "UL".to_string(),
            description: "Uploads folder.".to_string(),
            class_privileges: per_class(UL_OTHERS),
            owner_privileges: 0,
        },
    ]
}

/// One line of the server's audit log, as 183 carries it.
#[derive(Debug, Clone)]
pub struct HistoryLine {
    /// KDX milliseconds since 1900 (§6.3).
    pub when: u64,
    pub line: String,
}

// ===========================================================================
// news (§7.2, §7.6)
// ===========================================================================

/// One post.
///
/// **There is no threading on the wire.** 611 carries a newsgroup, a title and
/// a body and nothing else — no parent id, no thread id. A newsgroup is a flat
/// list and a reply is an ordinary post whose title says what it answers;
/// `Re:` is a client convention (§7.2).
#[derive(Debug, Clone)]
pub struct Post {
    /// Counted **within its group** from [`FIRST_MESSAGE_ID`], and never
    /// reused after a delete: 609 addresses a post by
    /// `(group id, message id)`, so a reused id makes a stale client fetch the
    /// wrong post. It is not an index into [`Newsgroup::messages`] and it is
    /// not `messages.len() + 1`.
    pub id: MsgId,
    pub group_id: GroupId,
    /// KDX milliseconds since 1900 (§6.3).
    pub timestamp: u64,
    /// The poster's **display name** — 608 record `+0x1c`. Not an application
    /// name: a probe that set the identity "probe" on the account "admin"
    /// produced `"probe", "admin"`, and the earlier capture reads "News",
    /// "admin" only because that probe's identity happened to be "News".
    pub from: String,
    /// The poster's account **login** — 608 record `+0x1d`.
    pub login: String,
    pub title: String,
    pub body: String,
}

impl Post {
    /// This post as a 608/610 record.
    ///
    /// **`+0x08` is the group, not a constant.** This used to build
    /// `flag: news::MESSAGE_FLAG` — a literal 1 — on the strength of a comment
    /// in `kdx-net/src/news.rs` reading *"the word at 608 record `+0x08`: 1 in
    /// all nine captured records"*. All nine came from group id 1, where a
    /// constant 1 and the group id are the same four bytes, so the claim was
    /// decided by which captures happened to exist. Three fresh groups on a
    /// stock vendor server — ids 3, 4 and 5, one post each — put 3, 4 and 5
    /// there (`captures/rust5/plus08-is-groupid.txt`), and the vendor's 608 and
    /// 610 for its group 2 both read 2.
    ///
    /// The builders do not read this field —
    /// [`news::build_news_messages`] and [`news::build_news_message`] write
    /// their own `group_id` argument, which is the group the 607 or the 609
    /// named — so what is set here decides nothing on the wire and everything
    /// about whether a round trip through the parser comes back equal. It is
    /// `self.group_id` and not the caller's argument for that reason: a post
    /// that says it belongs to a group it is not filed under is a bug worth
    /// seeing in a test rather than papering over here.
    pub fn wire(&self) -> NewsMessage {
        NewsMessage {
            id: self.id,
            timestamp: self.timestamp,
            group_id: self.group_id,
            from: self.from.clone(),
            login: self.login.clone(),
            title: self.title.clone(),
            body: self.body.clone(),
        }
    }

    /// What this post costs on the wire, which is what an archive size is
    /// measured in: `round4(0x20 + the four strings)`.
    pub fn wire_len(&self) -> usize {
        round4(
            news::MESSAGE_RECORD_HEAD
                .saturating_add(self.from.len())
                .saturating_add(self.login.len())
                .saturating_add(self.title.len())
                .saturating_add(self.body.len()),
        )
    }
}

/// One newsgroup.
#[derive(Debug, Clone)]
pub struct Newsgroup {
    /// Kept across creates and deletes; **not** the record's index (§7.2).
    pub id: GroupId,
    pub name: String,
    pub description: String,
    /// The **newest post's** timestamp, and 0 until the group has one (§7.6).
    ///
    /// Not the group's age. It is one number in two records — this is both the
    /// 606 list record's `+0x00` and the 603 record's `+0x10` — and the server
    /// owns it: a 600 that carries a value there has it discarded.
    ///
    /// This field used to be set to [`kdx_now`] on create and again on every
    /// 604, which put an invented stamp in eight bytes of every 606 and every
    /// 603 we sent. Measured against a stock vendor server: a group just
    /// created reads `00`×8 at both offsets, one 611 later both read that
    /// post's own 608 `+0x00`, a 604 does not move it, and deleting the newest
    /// post does not move it back — it is written when a post is accepted and
    /// never recomputed. [`Board::post`] is therefore the only writer.
    pub timestamp: u64,
    /// §7.6 `+0x18`, `u32be`, **bit 31 = class 0** — the same convention 217
    /// Create Chat's three masks use, and the one [`class_allowed`] implements.
    ///
    /// # There are not two conventions, and believing there were locked people
    /// out
    ///
    /// This used to be an 8-byte per-class bitmap at `+0x18` indexed by byte
    /// `id / 8`, bit `1 << (id % 8)`, with a second one at `+0x20`, described
    /// in this file as *"a different convention from the chat masks"*. It is
    /// the same convention: `+0x18` is the read mask, `+0x1c` is the post
    /// mask, both `u32be` with class 0 at bit 31, and the eight bytes at
    /// `+0x20` are something else that is still `OPEN` (§7.6).
    ///
    /// The old reading is not a harmless relabelling — it renumbers every
    /// class. The vendor client's *New Newsgroup* dialog set to *Administrator:
    /// Read, Post* sends `+0x18 = 80000000`, which the old rule decoded as
    /// *"class 7 may read"*; the post mask it read at `+0x20` was the client's
    /// eight zero bytes, so **nobody** could post. An administrator who created
    /// a group was denied his own group the moment he clicked on it. The
    /// stock `General News` record is the one place the two readings agree,
    /// which is exactly why the wrong one survived a `CONFIRMED` tag (§7.6,
    /// *What the earlier reading cost*).
    pub read_mask: u32,
    /// §7.6 `+0x1c`, `u32be`, bit 31 = class 0. See [`Newsgroup::read_mask`].
    pub post_mask: u32,
    /// §7.6 `+0x32`, in KB. Clamped to [`ARCHIVE_MAX_KB`] on the way out: a
    /// write of 4464 comes back from a real server as 1024.
    ///
    /// **Sixteen bits at `+0x32`, not thirty-two at `+0x30`.** Both readings
    /// agree on anything a client writes, because the high half is then zero,
    /// which is how the wider one went unnoticed; they disagree on the stock
    /// group's `00 01 00 32`, which is 65586 read wide and 50 — the documented
    /// default, and what the server stores — read narrow.
    pub archive_kb: u16,
    /// §7.6 `+0x30`: the group's **post count**, the same number the 606
    /// record carries at `+0x10` and the vendor client's News window shows as
    /// *Count*.
    ///
    /// Kept as a field only so a peer's value is visible; [`Newsgroup::info`]
    /// does not send it, because a count is derived and storing one is how it
    /// comes to disagree with the list it counts. The old doc here — *"a
    /// stock group holds 1; a client's value is discarded and reads back 0"* —
    /// was both halves of the truth read as a mystery: the stock *General
    /// News* holds 1 because it has one Welcome post, and a created group
    /// reads back 0 because it has none. Measured 0 → 1 → 2 → 3 over three
    /// 611s and 2 → 1 over two deletes against a stock vendor server.
    pub unknown_30: u16,
    pub messages: Vec<Post>,
    /// A per-group counter, **not** `messages.len() + 1`.
    pub next_id: MsgId,
}

impl Newsgroup {
    /// A group everyone may read and only class 0 may post to.
    ///
    /// **This is not what a stock vendor server ships**, and the comment that
    /// used to say "the stock access" here was reading `+0x20` as the post
    /// bitmap. A real *General News* holds `ffffffff` in both masks — every
    /// class reads *and* posts — and §7.2 retracts the class-0 story that went
    /// with the old reading.
    ///
    /// Kept closed on purpose, and it costs nothing: the only caller is
    /// [`Board::add_group`], and 600 Create Newsgroup applies the dialog's own
    /// masks with [`Board::set_group`] in the same lock acquisition, so no
    /// group a client asks for is ever published with these. What they decide
    /// is the group nobody sent masks for — a console create, a future stock
    /// group — and for that one an operator who has not been asked is better
    /// served by a board he must open than by one he must remember to close.
    pub fn new(id: GroupId, name: &str, description: &str) -> Newsgroup {
        Newsgroup {
            id,
            name: name.to_string(),
            description: description.to_string(),
            // Not `kdx_now()`: a group with no posts has no timestamp on
            // either record, and the vendor sends `00`×8 for one (§7.6).
            timestamp: 0,
            read_mask: NEWS_READ_ALL,
            post_mask: NEWS_POST_ADMIN_ONLY,
            archive_kb: ARCHIVE_DEFAULT_KB,
            unknown_30: 0,
            messages: Vec::new(),
            next_id: FIRST_MESSAGE_ID,
        }
    }

    /// This group as a 606 list record.
    ///
    /// The post count goes out as a `u16be` and **saturates**: the Python's
    /// `struct.pack_into(">H", …)` raises on 65536 and kills the connection
    /// mid-frame (§6.8).
    pub fn wire_record(&self) -> news::Newsgroup {
        news::Newsgroup {
            group_id: self.id,
            timestamp: self.timestamp,
            messages: u16::try_from(self.messages.len()).unwrap_or(u16::MAX),
            name: self.name.clone(),
            description: self.description.clone(),
        }
    }

    /// This group as the 0x40-byte record 603 Newsgroup Info carries.
    ///
    /// **Not the 606 list record.** `impl/kdxsrv/records.py:newsgroup_info`
    /// builds the 606 shape here — a 0x18 header with the id at `+0x08` — and
    /// its strings land *exactly on top of the read bitmap*. §7.6 is
    /// `CONFIRMED` that 603 is this record: id at `+0x00`, the two bitmaps, the
    /// archive size and the two lengths all where 600 and 604 put them, with
    /// the name and description at `+0x40`. Any client reading 603 per the spec
    /// against the Python gets a garbage read mask, a garbage post mask, an
    /// archive size made of name bytes and no name (§5.1).
    ///
    /// The archive size is clamped here, on the way out, because that is what a
    /// real server reports.
    pub fn info(&self) -> NewsgroupInfo {
        NewsgroupInfo {
            group_id: self.id,
            timestamp: self.timestamp,
            read_mask: self.read_mask,
            post_mask: self.post_mask,
            // Derived, not stored: §7.6 `+0x30` is the post count, and it
            // saturates for the same reason [`Newsgroup::wire_record`]'s does.
            unknown_30: u16::try_from(self.messages.len()).unwrap_or(u16::MAX),
            archive_kb: self.archive_kb.min(ARCHIVE_MAX_KB),
            name: self.name.clone(),
            description: self.description.clone(),
        }
    }

    /// Is this class in a §7.6 access mask?
    ///
    /// A name, not a second implementation. A newsgroup mask and a chat mask
    /// are the same `u32be` with class 0 at bit 31, so exactly one function
    /// decides what a mask means — [`class_allowed`] — and this delegates to
    /// it. The two used to be spelled separately, which is how one of them
    /// could be wrong for as long as it was: a rule with two spellings is a
    /// rule that can be half-fixed.
    fn allows(mask: u32, class_id: ClassId) -> bool {
        class_allowed(mask, class_id)
    }
}

/// Every newsgroup and every post.
#[derive(Debug, Default)]
pub struct Board {
    groups: BTreeMap<GroupId, Newsgroup>,
    next_group: GroupId,
}

impl Board {
    pub fn new() -> Board {
        Board {
            groups: BTreeMap::new(),
            next_group: 1,
        }
    }

    /// Create a group. `id` of `None` takes the next free one.
    ///
    /// Refuses past [`MAX_NEWSGROUPS`] and returns `None`: every create pushes
    /// the whole 606 list to every connected user, so an unbounded group count
    /// is an amplifier as well as a memory leak (§6.6, §6.7).
    pub fn add_group(&mut self, name: String, desc: String, id: Option<GroupId>) -> Option<GroupId> {
        if self.groups.len() >= MAX_NEWSGROUPS {
            return None;
        }
        let gid = id.unwrap_or(self.next_group);
        // `next_group` only ever moves forward: an id that has been used must
        // never come back, or a stale client's 602 addresses a group it has
        // never seen.
        self.next_group = self.next_group.max(gid.saturating_add(1));
        let mut g = Newsgroup::new(gid, &name, &desc);
        g.id = gid;
        self.groups.insert(gid, g);
        Some(gid)
    }

    pub fn delete_group(&mut self, id: GroupId) -> bool {
        self.groups.remove(&id).is_some()
    }

    /// Apply a 604 Set Newsgroup.
    ///
    /// The whole 0x40 record round-trips — the two bitmaps, the archive size
    /// and the `??` word — which §7.6 states is verified live and which the
    /// Python cannot do at all, because its `Board` has no fields for them
    /// (§5.1). An empty name leaves the old one, as a rename with no name is
    /// not a rename.
    pub fn set_group(&mut self, id: GroupId, spec: &NewsgroupInfo) -> bool {
        let Some(g) = self.groups.get_mut(&id) else {
            return false;
        };
        if !spec.name.is_empty() {
            g.name = spec.name.clone();
        }
        g.description = spec.description.clone();
        g.read_mask = spec.read_mask;
        g.post_mask = spec.post_mask;
        // Clamped on the way in as well as out: a server that will not keep an
        // absurd archive size should refuse it at storage time rather than
        // describe itself inaccurately afterwards.
        g.archive_kb = spec.archive_kb.clamp(0, ARCHIVE_MAX_KB);
        // The vendor discards whatever a client writes at +0x30, and it reads
        // back as 0. Reproduced rather than stored.
        g.unknown_30 = 0;
        // The timestamp is deliberately **not** touched. It is the newest
        // post's, not "when this record was last written": a 604 against a
        // stock vendor server leaves both the 606 `+0x00` and the 603 `+0x10`
        // exactly where the last 611 put them (§7.6).
        true
    }

    /// Every group, in id order.
    pub fn list(&self) -> Vec<&Newsgroup> {
        self.groups.values().collect()
    }

    pub fn group(&self, id: GroupId) -> Option<&Newsgroup> {
        self.groups.get(&id)
    }

    pub fn group_mut(&mut self, id: GroupId) -> Option<&mut Newsgroup> {
        self.groups.get_mut(&id)
    }

    pub fn len(&self) -> usize {
        self.groups.len()
    }

    pub fn is_empty(&self) -> bool {
        self.groups.is_empty()
    }

    /// Store a post, assigning it the group's next id, and trim the archive.
    ///
    /// The id in `p` is ignored: it is the group's counter that decides, and it
    /// is never `messages.len() + 1` (§7.2). The title and body are capped
    /// here, since the caps in [`news::build_post_news`] are the *client's* and
    /// a peer is not obliged to have applied them (§5.8).
    pub fn post(&mut self, id: GroupId, mut p: Post) -> Option<MsgId> {
        let g = self.groups.get_mut(&id)?;
        let mid = g.next_id;
        g.next_id = g.next_id.saturating_add(1);
        p.id = mid;
        p.group_id = id;
        p.title = truncate_bytes(&p.title, TITLE_MAX);
        p.body = truncate_bytes(&p.body, BODY_MAX);
        // The one writer of the group's timestamp (§7.6): the accepted post's
        // own stamp, the same value that goes out in its 608 record at
        // `+0x00`. Taken from the post rather than read from the clock again,
        // so the three records cannot disagree by a millisecond.
        g.timestamp = p.timestamp;
        g.messages.push(p);
        self.trim(id);
        Some(mid)
    }

    pub fn message(&self, g: GroupId, m: MsgId) -> Option<&Post> {
        self.groups.get(&g)?.messages.iter().find(|p| p.id == m)
    }

    pub fn delete_message(&mut self, g: GroupId, m: MsgId) -> bool {
        let Some(group) = self.groups.get_mut(&g) else {
            return false;
        };
        let before = group.messages.len();
        group.messages.retain(|p| p.id != m);
        // `group.timestamp` is deliberately left alone. The vendor does not
        // recompute it: after deleting the newest of three posts its 606 and
        // 603 still read the deleted post's stamp, so the value is a high
        // water mark and lowering it would be our own invention (§7.6).
        group.messages.len() != before
    }

    /// Drop the oldest posts until the group fits its `archive_kb` (§7.6).
    ///
    /// The Python never does this and grows without bound: one account with
    /// post rights can exhaust memory at roughly 64 KiB per 611 with no rate
    /// limit (§6.6). A single post larger than the whole archive is kept, since
    /// dropping it would leave a group that can never hold anything.
    pub fn trim(&mut self, id: GroupId) {
        let Some(g) = self.groups.get_mut(&id) else {
            return;
        };
        let budget = (g.archive_kb.min(ARCHIVE_MAX_KB) as usize).saturating_mul(1024);
        if budget == 0 {
            return;
        }
        let mut total: usize = g.messages.iter().map(|p| p.wire_len()).sum();
        while total > budget && g.messages.len() > 1 {
            let dropped = g.messages.remove(0);
            total = total.saturating_sub(dropped.wire_len());
        }
    }

    /// Whether a class is exempt from a newsgroup's access masks (`LIKELY`).
    ///
    /// A stock `KDXServer.lexe` ignores both masks for the administrator, and
    /// without the same exemption the vendor's own client walks an operator
    /// into a trap it cannot undo: the Edit Newsgroup dialog offers *No Access*
    /// on the **Administrator** row, and choosing it sends a 604 with
    /// `read = 7fffffff` — bit 31 clear, so class 0 is excluded. Against a
    /// server that honours that literally the group becomes unreadable (`1/20`
    /// on 607) *and* uneditable (`1/20` on 602, so the dialog will not reopen).
    /// The only item left on its context menu is *Delete Newsgroup*, which
    /// takes every post with it. A stock server given the identical eight
    /// clicks carries on as if nothing had happened.
    ///
    /// `LIKELY` and not `CONFIRMED`, and the gap is this project's own recurring
    /// lesson turned on the person writing it: the runs varied two masks
    /// (`00000000`, `ffffffff`) × two accounts × read and post, but **only one
    /// account was in class 0**, and on this server an account's class is
    /// derived from the same permission bitmap 507 carries. So "class 0 is
    /// exempt" and "an account holding administrative privilege is exempt" are
    /// not separated by anything that was run. The experiment that separates
    /// them: an account in a **non-zero** class carrying administrative
    /// privilege bits, posting into a group whose post mask excludes its class.
    /// Refused ⇒ this is a class rule; accepted ⇒ the exemption follows
    /// privilege and this function is testing the wrong thing.
    fn admin_exempt(class: ClassId) -> bool {
        class == privileges::ADMIN_CLASS
    }

    /// May this class read the group? A group that does not exist is not
    /// readable, which is also the answer that keeps 607 from leaking its
    /// absence differently from its inaccessibility.
    pub fn may_read(&self, id: GroupId, class: ClassId) -> bool {
        self.groups
            .get(&id)
            .is_some_and(|g| Newsgroup::allows(g.read_mask, class) || Self::admin_exempt(class))
    }

    /// May this class post to the group?
    ///
    /// A post this refuses is answered `1/20` and **nothing is pushed to
    /// anybody**; `session::on_611_post_news_message` is where that happens and
    /// where the run behind it is written out.
    ///
    /// What stood here was §7.2's claim that a refused post is *"acknowledged
    /// with 613 and silently discarded"*, called what the vendor does. It is
    /// not: an ordinary account posting into a group whose post mask excluded
    /// its class got a reply-framed type-1, `0001 0014 0000 0263`, and the
    /// group's count did not move. Read as written, the old sentence made a
    /// server tell a refused client exactly what it tells a successful one,
    /// which is the worst available reading of it.
    pub fn may_post(&self, id: GroupId, class: ClassId) -> bool {
        self.groups
            .get(&id)
            .is_some_and(|g| Newsgroup::allows(g.post_mask, class) || Self::admin_exempt(class))
    }

    /// The 606 payload for the whole board.
    ///
    /// # How a refresh should be framed (§5.9)
    ///
    /// `_news_refresh` in the Python broadcasts to everyone **including** the
    /// requester with `own=True`, so the requester's own 600/601/604 gets no
    /// reply-framed answer at all. §7.6 used to tabulate the response as "606
    /// refresh" without saying which framing, and this comment guessed at
    /// **reply-framed 606 to the requester, push-framed 606 to everyone
    /// else**, naming the vendor's *Edit Newsgroup* dialog as the thing to
    /// check. **That check has happened, and it came back the other way:**
    ///
    /// - **604** is answered with a type-1 `0/0` naming 604 — that ack is the
    ///   vendor's shape, and it is not a 606. Where the 606 then goes is a
    ///   `GUESS`: `session.rs` pushes it to *everyone*, the editor included,
    ///   because the ack carries no list for the editor's own window to redraw
    ///   from (§7.6, and see the `GUESS` tag there).
    /// - **600** still replies 606, because that reply is what carries the new
    ///   group's id back to the client that asked for it.
    /// - **601** is unobserved and is modelled on 604 in `session.rs`.
    ///
    /// The same applies to 215 after 217/220/201, and to 513 after 507/511/508
    /// — `on_504` and `_accounts_refresh` reply to the requester correctly but
    /// refresh *only* the requester, so a second logged-in administrator never
    /// sees the change. Push to the others too.
    ///
    /// # Amplification (§6.7)
    ///
    /// Every 611 causes this whole list — every group, name and description —
    /// to go to **every** connected user. A small request producing N large
    /// frames is an amplifier, and so is a 217 or 220 producing a 215 to
    /// everyone. Rate-limit per connection.
    pub fn newsgroup_list_payload(&self) -> Vec<u8> {
        let recs: Vec<news::Newsgroup> = self.groups.values().map(|g| g.wire_record()).collect();
        news::build_newsgroup_list(&recs)
    }

    /// The 608 payload for one group, oldest first: the 0x10 header, then one
    /// padded record per post.
    ///
    /// `id` is written twice over — once into the header at `+0x00` and once
    /// into every record's `+0x08` — because that is what a stock server sends
    /// (`captures/rust5/probe608.txt`: its 608 for group 2 reads `00 00 00 02`
    /// in the header and in all five records). See [`Post::wire`] for what the
    /// records used to carry there and why nine captures agreed with it.
    pub fn news_messages_payload(&self, id: GroupId) -> Option<Vec<u8>> {
        let g = self.groups.get(&id)?;
        let msgs: Vec<NewsMessage> = g.messages.iter().map(|p| p.wire()).collect();
        Some(news::build_news_messages(id, &msgs))
    }

    /// The 610 payload for one post: **the bare record, with no 608 header in
    /// front of it**.
    ///
    /// This is the frame that draws a post on a vendor client's screen, and
    /// until `captures/rust5/probe610.txt` it was the wrong shape twice over.
    /// The same post in the same group, ours beside a stock server's:
    ///
    /// ```text
    ///                 vendor            ours
    /// length          76                92
    /// payload         the bare record   that record behind the 608's 0x10 header
    /// record +0x08    the group id      the constant 1
    /// ```
    ///
    /// Both halves are load-bearing, which is the part no amount of reading
    /// would have produced. `captures/rust5/fix610_proxy.py` forwards a vendor
    /// client's session byte for byte and rewrites nothing but the 610; same
    /// server, same session, same client process:
    ///
    /// * strip the header **and** write the group id → the post appears;
    /// * strip the header only → the window does not move;
    /// * write the group id only → the window does not move.
    ///
    /// Why a wrong 610 was invisible for so long: a 613 push does not carry a
    /// post, it carries the *id of one*, and the vendor client answers it with
    /// a 609 and draws whatever the 610 replies
    /// (`captures/rust5/tapA-full.txt`). So a broken 610 is a News board that
    /// never changes, and the 613 that was fixed before it only looked like the
    /// whole story. A 612 needs no 610 — its 614 carries the id being removed
    /// and the count that remains, and removing a row needs nothing else —
    /// which is why deleting a post worked on screen while posting did not.
    ///
    /// `session::on_609_get_news_message` is the only caller.
    pub fn news_message_payload(&self, g: GroupId, m: MsgId) -> Option<Vec<u8>> {
        Some(news::build_news_message(g, &self.message(g, m)?.wire()))
    }

    fn to_state(&self) -> BoardState {
        BoardState {
            next_group: self.next_group,
            groups: self.groups.values().cloned().collect(),
        }
    }

    fn from_state(state: BoardState) -> Board {
        let mut groups = BTreeMap::new();
        for mut g in state.groups {
            // A store may have been hand-edited, and `next_id` must still be
            // past every id that exists or a delete-then-post reuses one. The
            // `FIRST_MESSAGE_ID` floor only ever raises a counter that has
            // never handed anything out: a group restored with posts 1..=n
            // from a store this server wrote before that constant existed
            // keeps `highest + 1` and reuses nothing.
            let highest = g.messages.iter().map(|p| p.id).max().unwrap_or(0);
            g.next_id = g
                .next_id
                .max(highest.saturating_add(1))
                .max(FIRST_MESSAGE_ID);
            // `g.timestamp` is restored as stored and **not** recomputed from
            // the surviving posts: it is a high water mark the vendor never
            // lowers, so recomputing it here would make a restart undo a
            // delete's visible effect (§7.6).
            groups.insert(g.id, g);
        }
        let highest_group = groups.keys().copied().max().unwrap_or(0);
        Board {
            next_group: state.next_group.max(highest_group.saturating_add(1)).max(1),
            groups,
        }
    }
}

/// Cut a string to `limit` **bytes**, never panicking on a character boundary.
///
/// The protocol's length fields count bytes (§2), so a cap is a byte cap and
/// the vendor's splits multi-byte characters. `&s[..n]` panics on a non-char
/// boundary and `n` here is attacker-derived, so the cut is made on the bytes
/// and the tail decoded with `messages::text`, which never fails.
fn truncate_bytes(s: &str, limit: usize) -> String {
    if s.len() <= limit {
        return s.to_string();
    }
    messages::text(&wire_capped(s, limit))
}

// ===========================================================================
// State
// ===========================================================================

/// Who a push goes to.
///
/// `impl/kdxsrv`'s `broadcast(..., skip=, chat=)` maps onto these; its
/// `own=True` maps onto [`State::push`] being the only fan-out verb there is,
/// so a fan-out can never accidentally be framed as a reply (§4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience {
    All,
    AllExcept(UserId),
    /// Members of one room only.
    Chat(ChatId),
    ChatExcept(ChatId, UserId),
    One(UserId),
    /// Everyone who sent 180 Server History Join.
    HistoryWatchers,
    /// Everyone who sent 140 Open Connection Monitor.
    ConnMonitors,
    /// Everyone who sent 800 Open Process Monitor.
    ProcessWatchers,
}

struct Inner {
    users: BTreeMap<UserId, UserEntry>,
    next_user_id: UserId,
    chats: BTreeMap<ChatId, Chat>,
    /// `accounts` is a `BTreeMap` **deliberately**: 512/513 sorts by login so
    /// the client's account window is stable across refreshes, and a `HashMap`
    /// would shuffle the list on every call (§4.9).
    accounts: BTreeMap<String, Account>,
    /// The index **is** the class id (§7.5).
    classes: Vec<AccountClass>,
    board: Board,
    folder_access: Vec<FolderAccessItem>,
    bans: Vec<Ban>,
    history: VecDeque<HistoryLine>,
    conn_monitors: BTreeSet<UserId>,
    process_watchers: BTreeSet<UserId>,
    history_watchers: BTreeSet<UserId>,
    /// The folder each user last listed, so a file operation can refresh it.
    last_listed: BTreeMap<UserId, Vec<String>>,
    dirty: bool,
}

impl Inner {
    /// A server that has never been written to: the vendor's stock twelve
    /// classes, three chats and three folder-access items, no accounts and no
    /// news.
    fn fresh() -> Inner {
        Inner {
            users: BTreeMap::new(),
            // §6.1: user ids are assigned from 1.
            next_user_id: 1,
            chats: stock_chats().into_iter().map(|c| (c.id, c)).collect(),
            accounts: BTreeMap::new(),
            classes: stock_classes(),
            board: Board::new(),
            folder_access: stock_folder_access(),
            bans: Vec::new(),
            history: VecDeque::new(),
            conn_monitors: BTreeSet::new(),
            process_watchers: BTreeSet::new(),
            history_watchers: BTreeSet::new(),
            last_listed: BTreeMap::new(),
            dirty: false,
        }
    }
}

/// Everything the server shares between connection threads.
///
/// See the module header for the two rules this type exists to enforce: the
/// reply framing (through [`Handle`]) and the lock discipline (through
/// [`State::recipients`] and [`State::push`], which snapshot and release before
/// they write).
pub struct State {
    /// Read-mostly, and behind its own lock because 172 Set Server Settings
    /// edits the name, description and greeting while sessions are running.
    ///
    /// The porting notes have this as a plain field; a lock is the smaller
    /// change of the two, and it is never held across a socket write or nested
    /// inside `inner`.
    cfg: RwLock<ServerConfig>,
    inner: Mutex<Inner>,
    store: Box<dyn Store>,
}

impl State {
    /// A server with no persistence.
    ///
    /// Built directly rather than through [`State::new`] so that it has no
    /// error path at all: `MemoryStore::load` cannot fail, and an `unwrap` to
    /// say so would be the one panic in this file.
    pub fn in_memory(cfg: ServerConfig) -> State {
        State {
            cfg: RwLock::new(cfg),
            inner: Mutex::new(Inner::fresh()),
            store: Box::new(MemoryStore),
        }
    }

    /// Build a server, loading the store if it holds anything.
    ///
    /// A store that has never been written seeds the vendor's stock twelve
    /// classes, three chats and three folder-access items.
    pub fn new(cfg: ServerConfig, store: Box<dyn Store>) -> Result<State, StoreError> {
        let loaded = store.load()?;
        let mut cfg = cfg;
        let inner = match loaded {
            Some(snap) => {
                // A stored name that is empty is a stored name; only the
                // absence of a snapshot falls back to the passed config.
                cfg.name = snap.name;
                cfg.description = snap.description;
                cfg.greeting = snap.greeting;
                Inner {
                    users: BTreeMap::new(),
                    next_user_id: 1,
                    chats: snap.chats.into_iter().map(|c| (c.id, c)).collect(),
                    accounts: snap
                        .accounts
                        .into_iter()
                        .map(|a| (a.login.clone(), a))
                        .collect(),
                    classes: if snap.classes.is_empty() {
                        stock_classes()
                    } else {
                        snap.classes
                    },
                    board: Board::from_state(snap.board),
                    folder_access: snap.folder_access,
                    bans: Vec::new(),
                    history: VecDeque::new(),
                    conn_monitors: BTreeSet::new(),
                    process_watchers: BTreeSet::new(),
                    history_watchers: BTreeSet::new(),
                    last_listed: BTreeMap::new(),
                    dirty: false,
                }
            }
            None => Inner::fresh(),
        };
        Ok(State {
            cfg: RwLock::new(cfg),
            inner: Mutex::new(inner),
            store,
        })
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        recover(self.inner.lock())
    }

    // -- configuration ------------------------------------------------------

    /// A copy of the current settings.
    pub fn config(&self) -> ServerConfig {
        match self.cfg.read() {
            Ok(g) => g.clone(),
            Err(e) => e.into_inner().clone(),
        }
    }

    /// Read one field without cloning the rest.
    pub fn with_config<R>(&self, f: impl FnOnce(&ServerConfig) -> R) -> R {
        match self.cfg.read() {
            Ok(g) => f(&g),
            Err(e) => f(&e.into_inner()),
        }
    }

    /// What 172 Set Server Settings changes.
    pub fn set_identity(&self, name: String, description: String, greeting: String) {
        {
            let mut g = match self.cfg.write() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            if !name.is_empty() {
                g.name = name;
            }
            g.description = description;
            g.greeting = greeting;
        }
        self.mark_dirty();
    }

    /// The vendor's *Address* box (§6.7): the DNS name clients should save,
    /// which 105 reports as the host. Cosmetic, so unlike the port it is
    /// applied the moment a 172 sets it — nothing is listening on it.
    pub fn set_hostname(&self, hostname: String) {
        {
            let mut g = match self.cfg.write() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            g.hostname = hostname;
        }
        self.mark_dirty();
    }

    /// The payload cap this server enforces on both directions (§6.1).
    pub fn max_payload(&self) -> u32 {
        self.with_config(|c| c.max_payload)
    }

    // -- the user table -----------------------------------------------------

    /// Take the next free user id.
    ///
    /// Skips ids already in use and **refuses rather than wraps**: a wrapped id
    /// silently aliases a live user in the 101, in 300's routing and in 150's
    /// targeting (§6.3). The Python's counter increments forever.
    pub fn reserve_user_id(&self) -> Result<UserId, AdmitError> {
        // Read before the lock is taken. `cfg` and `inner` are never nested in
        // either direction anywhere in this file, so no ordering rule between
        // them has to be remembered.
        let max_users = self.with_config(|c| c.max_users);
        let mut inner = self.inner();
        if inner.users.len() >= max_users {
            return Err(AdmitError::Full);
        }
        // At most u32::MAX candidates, so this terminates whatever the table
        // holds; in practice it exits on the first.
        for _ in 0..=u32::MAX {
            let id = inner.next_user_id;
            let Some(next) = id.checked_add(1) else {
                return Err(AdmitError::IdSpaceExhausted);
            };
            inner.next_user_id = next;
            if id != 0 && !inner.users.contains_key(&id) {
                return Ok(id);
            }
        }
        Err(AdmitError::IdSpaceExhausted)
    }

    /// Register a finished connection **and** build the 101 payload from the
    /// table *including* it, in one lock acquisition.
    ///
    /// Doing these separately is a live race and it is what `impl/kdxsrv` does:
    /// `_session` builds the 101 from `list(self.users.values()) + [user]`,
    /// sends 101/105/107, and only *then* inserts under the lock and
    /// broadcasts 103. Between the build and the insert a second login can
    /// complete — it is missing from our 101, and its own 103 push missed us
    /// because we were not yet in the table, so **neither user ever learns
    /// about the other** (§4.2).
    ///
    /// The caller sends the returned payload as 101, then 105, then 107, and
    /// only afterwards pushes 103 to [`Audience::AllExcept`] itself.
    pub fn admit(&self, e: UserEntry) -> Result<(UserId, Vec<u8>), AdmitError> {
        let (max_users, per_ip, per_account) = self.with_config(|c| {
            (c.max_users, c.max_sessions_per_ip, c.max_sessions_per_account)
        });
        let mut inner = self.inner();
        if inner.users.len() >= max_users {
            return Err(AdmitError::Full);
        }
        // Counted here rather than kept as tallies on the side: this is the
        // only place a session enters `users` and `remove` is the only way out,
        // so a scan under the same lock cannot drift out of step with the
        // table the way a parallel counter can. `max_users` bounds the walk.
        if per_ip > 0 {
            let ip = e.handle.addr.ip();
            let held = inner.users.values().filter(|u| u.handle.addr.ip() == ip).count();
            if held >= per_ip {
                return Err(AdmitError::TooManyFromAddress);
            }
        }
        // Logins are matched exactly because `accounts` is keyed exactly
        // (`State::account`), so a different spelling is a different account
        // and does not authenticate -- there is no case bypass to close here.
        if per_account > 0 && e.class_id != privileges::GUEST_CLASS {
            let held = inner.users.values().filter(|u| u.login == e.login).count();
            if held >= per_account {
                return Err(AdmitError::TooManyForAccount);
            }
        }
        let id = e.handle.user_id;
        if id == 0 {
            return Err(AdmitError::IdSpaceExhausted);
        }
        if inner.users.contains_key(&id) {
            return Err(AdmitError::IdInUse);
        }
        inner.next_user_id = inner.next_user_id.max(id.saturating_add(1));
        inner.users.insert(id, e);
        let records: Vec<UserRecord> = inner.users.values().map(|u| u.record()).collect();
        Ok((id, messages::build_user_list(&records)))
    }

    /// Forget a connection and everything subscribed on it.
    pub fn remove(&self, id: UserId) -> Option<UserEntry> {
        let mut inner = self.inner();
        let gone = inner.users.remove(&id);
        inner.conn_monitors.remove(&id);
        inner.process_watchers.remove(&id);
        inner.history_watchers.remove(&id);
        inner.last_listed.remove(&id);
        gone
    }

    pub fn user_ids(&self) -> Vec<UserId> {
        self.inner().users.keys().copied().collect()
    }

    pub fn user_count(&self) -> usize {
        self.inner().users.len()
    }

    /// Read one user under the lock.
    ///
    /// **`f` must not call back into `State` and must not write to a socket.**
    /// The lock is not reentrant, so a `State` call from inside `f` deadlocks
    /// the whole server, and a write from inside `f` is the backpressure stall
    /// of §6.9 with the lock held.
    pub fn with_user<R>(&self, id: UserId, f: impl FnOnce(&UserEntry) -> R) -> Option<R> {
        self.inner().users.get(&id).map(f)
    }

    /// Edit one user under the lock. Same rules as [`State::with_user`].
    pub fn update_user<R>(&self, id: UserId, f: impl FnOnce(&mut UserEntry) -> R) -> Option<R> {
        self.inner().users.get_mut(&id).map(f)
    }

    /// The handle for one user, for a caller that wants to reply to it later.
    pub fn handle(&self, id: UserId) -> Option<Arc<Handle>> {
        self.inner().users.get(&id).map(|u| Arc::clone(&u.handle))
    }

    /// One §6.1 record.
    pub fn user_record(&self, id: UserId) -> Option<UserRecord> {
        self.inner().users.get(&id).map(|u| u.record())
    }

    /// Every §6.1 record, in id order.
    pub fn user_records(&self) -> Vec<UserRecord> {
        self.inner().users.values().map(|u| u.record()).collect()
    }

    /// The 101 payload: a bare concatenation of records, no count and no
    /// separator (§6.1).
    pub fn user_list_payload(&self) -> Vec<u8> {
        messages::build_user_list(&self.user_records())
    }

    /// The 102/103 payload for one user — one record.
    pub fn user_record_payload(&self, id: UserId) -> Option<Vec<u8>> {
        Some(messages::build_user_record(&self.user_record(id)?))
    }

    /// The 153 payload for one connected user (§6.7b).
    ///
    /// Assembled here because it needs the user, the account and the class
    /// list at once, and a session loop should not have to reach into any of
    /// them to answer a 152.
    pub fn user_info_payload(&self, id: UserId) -> Option<Vec<u8>> {
        let inner = self.inner();
        let u = inner.users.get(&id)?;
        let realname = inner
            .accounts
            .get(&u.login)
            .map(|a| a.realname.clone())
            .unwrap_or_default();
        let class_name = inner
            .classes
            .get(u.class_id as usize)
            .map(|c| c.name.clone())
            .unwrap_or_else(|| "Guest".to_string());
        Some(records::build_user_info(&records::UserInfo {
            user_id: id,
            address: &u.handle.address_string(),
            nickname: &u.name,
            realname: &realname,
            login: &u.login,
            class_name: &class_name,
            connected: u.connected_at,
            last_active: u.last_active,
        }))
    }

    /// The 143 payload: every connection, with no count field (§7.9).
    pub fn connection_monitor_payload(&self) -> Vec<u8> {
        let inner = self.inner();
        // The strings have to outlive the borrow the rows take of them, which
        // is why they are materialised first.
        // Sorted, because `users` is a map and its iteration order is not the
        // order anything else in this server reports users in. A monitor whose
        // rows shuffle between two refreshes is a monitor nobody can read.
        let mut entries: Vec<&UserEntry> = inner.users.values().collect();
        entries.sort_by_key(|u| u.handle.user_id);
        let owned: Vec<(UserId, u64, u64, String, String, String, String)> = entries
            .into_iter()
            .map(|u| {
                let class_name = inner
                    .classes
                    .get(u.class_id as usize)
                    .map(|c| c.name.clone())
                    .unwrap_or_else(|| "Guest".to_string());
                (
                    u.handle.user_id,
                    u.connected_at,
                    u.last_active,
                    u.name.clone(),
                    u.login.clone(),
                    class_name,
                    u.handle.address_string(),
                )
            })
            .collect();
        let rows: Vec<records::MonitorRow<'_>> = owned
            .iter()
            .map(
                |(id, connected_at, last_active, nick, login, class, addr)| records::MonitorRow {
                    user_id: *id,
                    // Zero, as every stock record carries. Inventing a task
                    // code would be inventing the one field this record has
                    // that no capture has ever shown non-zero.
                    task: 0,
                    connected_at: *connected_at,
                    last_active: *last_active,
                    nickname: nick,
                    login,
                    class_name: class,
                    address: addr,
                },
            )
            .collect();
        records::build_connection_monitor(&rows)
    }

    /// The 219 payload for one room (§7.6).
    pub fn chat_info_payload(&self, id: ChatId) -> Option<Vec<u8>> {
        Some(messages::build_chat_info(&self.inner().chats.get(&id)?.to_info()))
    }

    /// Note the folder a user last listed, so a later operation can refresh it.
    pub fn note_listed(&self, id: UserId, path: Vec<String>) {
        self.inner().last_listed.insert(id, path);
    }

    /// The folder a user last listed.
    pub fn last_listed(&self, id: UserId) -> Option<Vec<String>> {
        self.inner().last_listed.get(&id).cloned()
    }

    /// Drop every connection whose socket has already failed a write, and
    /// return their ids.
    pub fn reap_dead(&self) -> Vec<UserId> {
        let dead: Vec<UserId> = self
            .inner()
            .users
            .values()
            .filter(|u| u.handle.is_dead())
            .map(|u| u.handle.user_id)
            .collect();
        for id in &dead {
            self.remove(*id);
        }
        dead
    }

    // -- monitors -----------------------------------------------------------

    /// 140 Open Connection Monitor / 141 Close.
    pub fn watch_connections(&self, id: UserId, on: bool) {
        let mut inner = self.inner();
        if on {
            inner.conn_monitors.insert(id);
        } else {
            inner.conn_monitors.remove(&id);
        }
    }

    /// 800 Open Process Monitor. There is no 801 counterpart — it is a catalog
    /// name the real server never dispatches (§7.9) — so the set is cleaned up
    /// when the connection goes.
    pub fn watch_processes(&self, id: UserId, on: bool) {
        let mut inner = self.inner();
        if on {
            inner.process_watchers.insert(id);
        } else {
            inner.process_watchers.remove(&id);
        }
    }

    /// 180 Server History Join / 182 Leave.
    pub fn watch_history(&self, id: UserId, on: bool) {
        let mut inner = self.inner();
        if on {
            inner.history_watchers.insert(id);
        } else {
            inner.history_watchers.remove(&id);
        }
    }

    /// Subscribe `id` to history **and** snapshot the last `n` lines under one
    /// lock acquisition — what 180 replays, plus the live feed, without the gap
    /// between them.
    ///
    /// The two-call form (`watch_history(true)` then `history(n)`) left a window
    /// open: a [`State::say`] landing between the subscribe and the snapshot put
    /// the same line into both the snapshot *and* this session's live 183 feed,
    /// so the replay showed it twice, its live copy ordered ahead of older
    /// history. Doing both here, holding the lock across the pair, closes that
    /// window. (`say` releases the lock before it delivers to watchers, so a
    /// far tighter unlock→deliver microwindow remains; a duplicate there is
    /// self-correcting and harmless, and a dup never loses an audit line the way
    /// snapshotting first would.)
    pub fn history_join(&self, id: UserId, n: usize) -> Vec<HistoryLine> {
        let mut inner = self.inner();
        inner.history_watchers.insert(id);
        let skip = inner.history.len().saturating_sub(n);
        inner.history.iter().skip(skip).cloned().collect()
    }

    // -- fan-out ------------------------------------------------------------

    /// Snapshot the handles an audience resolves to, and **release the lock**.
    ///
    /// For callers that must build a distinct payload per recipient — a
    /// privilege-filtered push, say. Everything else uses [`State::push`].
    /// The handles for a **named list** of users, silently dropping any that
    /// have gone.
    ///
    /// [`Audience`] cannot express this: 201's 221 goes to the people who were
    /// in a room that no longer exists, and 211's 212 goes to a list the
    /// sender chose. Both are resolved once and then delivered through
    /// [`State::push_to`], for the reason that method exists — the audience a
    /// budget prices and the audience a frame reaches have to be the same list.
    ///
    /// Order follows the caller's list, and duplicates in it produce duplicate
    /// handles; callers dedupe before they price.
    pub fn recipients_of(&self, ids: &[UserId]) -> Vec<(UserId, Arc<Handle>)> {
        let inner = self.inner();
        ids.iter()
            .filter_map(|id| inner.users.get(id))
            .map(|u| (u.handle.user_id, Arc::clone(&u.handle)))
            .collect()
    }

    pub fn recipients(&self, to: Audience) -> Vec<(UserId, Arc<Handle>)> {
        let inner = self.inner();
        let take = |u: &UserEntry| (u.handle.user_id, Arc::clone(&u.handle));
        match to {
            Audience::All => inner.users.values().map(take).collect(),
            Audience::AllExcept(skip) => inner
                .users
                .values()
                .filter(|u| u.handle.user_id != skip)
                .map(take)
                .collect(),
            Audience::Chat(chat) => inner
                .users
                .values()
                .filter(|u| u.chats.contains(&chat))
                .map(take)
                .collect(),
            Audience::ChatExcept(chat, skip) => inner
                .users
                .values()
                .filter(|u| u.chats.contains(&chat) && u.handle.user_id != skip)
                .map(take)
                .collect(),
            Audience::One(id) => inner.users.get(&id).map(take).into_iter().collect(),
            Audience::HistoryWatchers => inner
                .history_watchers
                .iter()
                .filter_map(|id| inner.users.get(id))
                .map(take)
                .collect(),
            Audience::ConnMonitors => inner
                .conn_monitors
                .iter()
                .filter_map(|id| inner.users.get(id))
                .map(take)
                .collect(),
            Audience::ProcessWatchers => inner
                .process_watchers
                .iter()
                .filter_map(|id| inner.users.get(id))
                .map(take)
                .collect(),
        }
    }

    /// Push one frame to an audience and return how many recipients accepted
    /// it.
    ///
    /// **Accepted, not written.** Each recipient's frame is encrypted and
    /// appended to that connection's own bounded queue, and its writer thread
    /// puts it on the wire (see [`Handle`]). So this is O(recipients) in work
    /// that this server controls, and it takes no time at all from any peer's
    /// read behaviour — which is the difference between a chat line and an
    /// hour, once a roster has a few members who stopped reading.
    ///
    /// The handles are still snapshotted under `Inner` and the lock still
    /// **released before any of it**: holding the server's own lock across N
    /// per-connection locks and N encryptions would serialise the whole server
    /// on the slowest of them (§6.9, §1.3).
    ///
    /// Per-recipient errors are swallowed: a dead or hopelessly backlogged
    /// socket is not this call's problem. The [`Handle`] marks itself dead and
    /// closes, so the reader thread reaps it; [`State::reap_dead`] sweeps the
    /// rest.
    pub fn push(&self, to: Audience, msgtype: u32, payload: &[u8]) -> usize {
        self.push_to(&self.recipients(to), msgtype, payload)
    }

    /// The same fan-out to an audience that has **already been resolved**.
    ///
    /// The reason this exists is [`crate::session`]'s fan-out budget: that
    /// budget charges a 207 for what it is about to cost, which is the payload
    /// times the number of people who will receive it, so the handler has to
    /// know the size of the audience *before* it decides to send. Resolving it
    /// twice — once to count and once to deliver — would be two walks of the
    /// roster under two separate lock acquisitions, and the two answers can
    /// differ: somebody joins the room in between and is charged for by
    /// nobody, or leaves and is charged for twice. One resolution, counted and
    /// then delivered, cannot disagree with itself.
    ///
    /// Handles are `Arc`s and the roster lock is **not** held here, which is
    /// the same rule [`State::push`] has always kept (§6.9, §1.3).
    pub fn push_to(
        &self,
        targets: &[(UserId, Arc<Handle>)],
        msgtype: u32,
        payload: &[u8],
    ) -> usize {
        let mut sent = 0usize;
        for (_, h) in targets {
            if h.push(msgtype, payload).is_ok() {
                sent += 1;
            }
        }
        sent
    }

    /// Append an audit line and push 183 to the history watchers (§7.10).
    ///
    /// Never called while `inner` is held: the lock is taken, the line stored,
    /// the watchers snapshotted, and only then released and written.
    pub fn say(&self, line: impl Into<String>) {
        let entry = HistoryLine {
            when: kdx_now(),
            line: line.into(),
        };
        let payload = records::build_history_entry(&entry.line, entry.when);
        {
            let mut inner = self.inner();
            inner.history.push_back(entry);
            while inner.history.len() > HISTORY_MAX {
                inner.history.pop_front();
            }
        }
        self.push(
            Audience::HistoryWatchers,
            records::op::HISTORY_ADDED,
            &payload,
        );
    }

    /// The last `n` audit lines, oldest first — what 180 replays as 183 pushes.
    pub fn history(&self, n: usize) -> Vec<HistoryLine> {
        let inner = self.inner();
        let skip = inner.history.len().saturating_sub(n);
        inner.history.iter().skip(skip).cloned().collect()
    }

    // -- privileges ---------------------------------------------------------

    /// The effective verdict for one connected user.
    ///
    /// Reads the bitmap materialised into the session at login, exactly as the
    /// vendor materialises one into its session record at `+0x44`. **The class
    /// is consulted when that bitmap is built and not here**: an account
    /// record carries values and an override mask, and
    /// [`State::effective_perms`] composes them with the class's bits
    /// ([`UserEntry::perms`] says what a caller must therefore put in this
    /// field). This comment used to say the class is never consulted, which
    /// was §5.2 read one step too far.
    ///
    /// `is_owner` grants nothing here — the owner's account carries the bits,
    /// and *Protected Account* is an ordinary bit like any other.
    /// # Which bit gates which opcode (§5.3)
    ///
    /// `impl/kdxsrv` gates every administrative operation on `Account.admin`,
    /// a boolean the protocol does not have, and `may()` short-circuits to
    /// `True` for it. The vendor gates each operation on its own bit, and this
    /// is the mapping a session loop should use:
    ///
    /// | Request | Bit |
    /// |---|---|
    /// | 512 Get Account List, 509 Get Account | `VIEW_ACCOUNTS` |
    /// | 507 Create Account | `CREATE_ACCOUNTS` |
    /// | 511 Set Account, 504 Set Account Class | `MODIFY_ACCOUNTS` |
    /// | 508 Delete Account | `MODIFY_ACCOUNTS` — the **same** bit; there is no separate delete bit — plus the two target refusals below |
    /// | 550 Change Own Password | `CHANGE_OWN_PASSWORD` |
    /// | 150 Disconnect User | `DISCONNECT_USERS`; the target's `CANNOT_BE_DISCONNECTED` blocks it, and the actor's `PROTECTED_ACCOUNT` overrides that block |
    /// | 150's ban duration | `BAN_USERS` — gated here although the vendor's own test is a no-op (see [`privileges::bit::BAN_USERS`]) |
    /// | 152 Get User Info | `GET_USER_INFO` |
    /// | 180 Server History Join | `VIEW_SERVER_HISTORY` |
    /// | 800 / 804 process monitor | `VIEW_PROCESSES` / `TERMINATE_PROCESSES` |
    /// | 170 / 172 server settings | `MODIFY_SERVER_SETTINGS` |
    /// | 202 Join Chat | `JOIN_CHAT` **and** the room's `read_mask` (§5.5) |
    /// | 207 Send Chat Text | `SEND_CHAT` **and** the room's `send_mask` (§5.5) |
    /// | 209 Set Chat Topic | `SET_CHAT_TOPIC` **and** the room's `topic_mask` |
    /// | 200 Create Private Chat | `CREATE_PRIVATE_CHAT` |
    /// | 300 Send Private Message | `SEND_MESSAGES` |
    /// | 611 Post News | `POST_NEWS` **and** the group's post bitmap |
    /// | 607 / 609 read news | `VIEW_NEWS` **and** the group's read bitmap |
    /// | 612 Delete News Message | `DELETE_NEWS` |
    /// | 412 download / 415 upload | `DOWNLOAD` / `UPLOAD`, plus the §7.8 folder mask |
    ///
    /// The account rows were measured one bit at a time against a stock 1.620
    /// server — an account was given a single bit plus *Can Login* and then
    /// asked to perform each operation (`captures/accounts/p3-read.txt`,
    /// `p9-odds.txt`). Two results are worth spelling out because they are the
    /// kind a reimplementation guesses wrong:
    ///
    /// * **509 has no exemption for one's own account.** Reading your own
    ///   record needs *Can View Accounts* like anybody else's.
    /// * **508 and 511 share `MODIFY_ACCOUNTS`**, and on top of that a 508 is
    ///   refused for a target carrying *Protected Account* (byte 0 `0x80`)
    ///   and a 508 **or** 511 is refused for a target carrying the unlabelled
    ///   byte 6 `0x02` ([`privileges::bit::UNNAMED_6_02`]). Those are
    ///   properties of the target, not privileges of the actor, and
    ///   [`State::delete_account`] and [`State::modify_account`] enforce them
    ///   so a handler cannot forget one.
    ///
    /// 504's bit is *not* among the measured ones — it is listed with 511
    /// because that is where §5.3 puts it, and nothing this round drove a 504
    /// from an account holding one bit.
    ///
    /// One consequence worth keeping: with per-bit gating an administrator
    /// **can** create another administrator over the wire. `on_507` in the
    /// Python hardcodes `admin=False`, so a wire-created account there can
    /// never administer anything — a limitation that disappears correctly once
    /// the bits do the gating.
    pub fn may(&self, u: &UserEntry, at: privileges::bit::Bit) -> bool {
        privileges::has_bit(&u.perms, at)
    }

    /// The same by name, where an **unmapped** privilege reads as "no opinion"
    /// and therefore as yes.
    ///
    /// That is correct and must be preserved: refusing on a bit we cannot read
    /// would deny operations nobody has forbidden. But it means
    /// `may_named(u, "broadcast")` — a name that is not in the table — is a
    /// no-op that always allows, which is exactly what `on_154` does in the
    /// Python (§4.11). Prefer [`State::may`] with a [`privileges::bit`]
    /// constant so a call can never silently name a bit that does not exist.
    pub fn may_named(&self, u: &UserEntry, name: &str) -> bool {
        privileges::has(&u.perms, name).unwrap_or(true)
    }

    // -- chats (§6.8, §7.6) -------------------------------------------------

    pub fn chat(&self, id: ChatId) -> Option<Chat> {
        self.inner().chats.get(&id).cloned()
    }

    /// Every listed room, in id order.
    ///
    /// Private rooms are excluded. A stock server includes them — see
    /// [`Chat::private`] for the capture and for why this server does not.
    pub fn public_chats(&self) -> Vec<Chat> {
        self.inner()
            .chats
            .values()
            .filter(|c| !c.private)
            .cloned()
            .collect()
    }

    /// The 215 payload **as one class may see it** (§6.8, §7.6).
    ///
    /// # Why this takes a class
    ///
    /// `read_mask` governs seeing as well as joining, and both halves have to
    /// be enforced or neither is worth anything: a room this class may not
    /// enter, listed, is an invitation to a `1/20`, and a room it may enter,
    /// hidden, is unreachable from any client's rooms window. A stock server
    /// filters — a chat whose `+0x14` omits the guest's class was **absent
    /// from the guest's own 215** and present in the administrator's
    /// (`captures/rust15/c4-masks.txt`).
    ///
    /// This mattered nothing while 214 was the only chat opcode a client could
    /// reach, because all three stock rooms are open to everybody bar the
    /// Admin Lounge. 217 Create Chat is what makes it reachable: the moment an
    /// operator can build a room with a narrow mask, an unfiltered list hands
    /// its id to exactly the people it was narrowed against.
    ///
    /// `unrestricted` is for a caller holding
    /// [`privileges::bit::CREATE_MODIFY_CHATS`], which a stock server exempts
    /// from **this filter and this filter only**. Without the exemption an
    /// operator could create a room and then be unable to see it.
    ///
    /// It does **not** carry a join with it, and the note this comment used to
    /// make — "along with the join it drives", on the strength of
    /// `captures/rust16/g2-scope.txt` §3 — was wrong. Measured again in
    /// `captures/rust18/v1-vendor.txt` with one account per privilege: an
    /// account of class 2 holding that bit SEES `R_nojoin` and `R_admin` in its
    /// own 215 and is refused `1/20` on a 202 into either. [`State::join_chat`]
    /// is right to check `read_mask` for everybody, and the two halves of
    /// `read_mask` genuinely do come apart for this one bit.
    pub fn chat_list_payload(&self, class_id: ClassId, unrestricted: bool) -> Vec<u8> {
        let inner = self.inner();
        let entries: Vec<messages::ChatListEntry> = inner
            .chats
            .values()
            .filter(|c| !c.private)
            .filter(|c| unrestricted || class_allowed(c.read_mask, class_id))
            .map(|c| {
                // The "Users" column, counted from the same roster snapshot the
                // record is built from: two walks under two acquisitions could
                // report a count for a room that had emptied in between.
                let members = inner
                    .users
                    .values()
                    .filter(|u| u.chats.contains(&c.id))
                    .count();
                c.list_entry(u16::try_from(members).unwrap_or(u16::MAX))
            })
            .collect();
        messages::build_chat_list(&entries)
    }

    /// A room's name, with the Python's `"Chat %d"` fallback.
    ///
    /// The fallback is kept for display only. It must never make an
    /// **unknown** room look real to [`State::join_chat`], which is exactly the
    /// hole `on_202` has: it adds the id to the user's set before any check
    /// that the chat exists (§6.2).
    pub fn chat_name(&self, id: ChatId) -> String {
        match self.inner().chats.get(&id) {
            Some(c) => c.name.clone(),
            None => format!("Chat {id}"),
        }
    }

    /// Who is in this room — the set a 208 is fanned out over.
    ///
    /// **Membership is exactly what joining put there, and 207 is entitled to
    /// rely on that.** [`UserEntry::chats`] is what [`Audience::Chat`] delivers
    /// to, and it is also what the session loop's 207 gate reads — through
    /// [`State::with_user`], which answers "is this user in that room?" and
    /// "what is their class?" under one lock, so the two facts cannot disagree.
    /// The §7.6 `send_mask` alone was not enough: a user who never sent a 202
    /// for a room could address a 207 to it and be delivered to the people who
    /// had joined, and a **private chat** — created by 216 with `FULL_ACCESS`
    /// on all three masks and absent from 215 so that only invitees know the
    /// id — has no mask to fall back on at all.
    ///
    /// So nothing in this module may put a user in a room they did not join.
    /// [`State::admit`] stores the set the caller built and adds to it nowhere;
    /// only [`State::join_chat`] (which enforces `read_mask` and the
    /// per-connection cap) and [`State::create_private_chat`] (its own owner)
    /// ever insert. Seeding a room here to save the session loop a 202 would
    /// silently widen that gate, which is what the test named for this
    /// invariant is for.
    pub fn chat_members(&self, id: ChatId) -> Vec<UserId> {
        self.inner()
            .users
            .values()
            .filter(|u| u.chats.contains(&id))
            .map(|u| u.handle.user_id)
            .collect()
    }

    /// Is this a voice chat? (§8.3) — the flag 222 requires.
    pub fn chat_is_voice(&self, id: ChatId) -> bool {
        self.inner().chats.get(&id).map(|c| c.voice).unwrap_or(false)
    }

    /// The DCC endpoints of a voice chat's members, **excluding `asker`**, for
    /// a 223 (§9.1).
    ///
    /// `(user_id, "host:port")` — the source IP of the member's own control
    /// connection and the DCC port it advertised in its 100 (§6.1). A member
    /// that advertised **no** port (`dcc_port == 0`) is left out: §8's 0 means
    /// "no listener", and handing a caller `host:0` would point a voice dial at
    /// a dead port. That is this server's one divergence from the vendor's 223,
    /// and it is the same rule `records::build_user_list` already applies to
    /// the user list.
    pub fn chat_dcc_peers(&self, id: ChatId, asker: UserId) -> Vec<(UserId, String)> {
        let inner = self.inner();
        let mut out: Vec<(UserId, String)> = inner
            .users
            .values()
            .filter(|u| u.handle.user_id != asker && u.chats.contains(&id) && u.dcc_port != 0)
            .map(|u| {
                (
                    u.handle.user_id,
                    format!("{}:{}", u.handle.addr.ip(), u.dcc_port),
                )
            })
            .collect();
        // A stable order — the vendor's is join order, which this cannot see,
        // but a deterministic one keeps the tests and the golden bytes still.
        out.sort_by_key(|(id, _)| *id);
        out
    }

    /// Is this user's class allowed `mask` on this room? (§7.6)
    pub fn may_use_chat(&self, u: &UserEntry, id: ChatId, which: ChatMask) -> bool {
        match self.inner().chats.get(&id) {
            Some(c) => class_allowed(
                match which {
                    ChatMask::Read => c.read_mask,
                    ChatMask::Send => c.send_mask,
                    ChatMask::Topic => c.topic_mask,
                },
                u.class_id,
            ),
            None => false,
        }
    }

    /// Join a room and return its members, the joiner included.
    ///
    /// **Refuses an id that is not in `chats`, and refuses past
    /// `max_chats_per_user`.** `on_202` in the Python does neither, so a peer
    /// sending 202 for 2³² distinct ids grows `user.chats` without limit and
    /// every one of them is then scanned on every chat-scoped broadcast
    /// (§6.2). The room's `read_mask` is checked too, which the Python never
    /// does either (§5.5).
    pub fn join_chat(&self, uid: UserId, id: ChatId) -> Result<Vec<UserId>, ChatError> {
        let cap = self.with_config(|c| c.max_chats_per_user);
        let mut inner = self.inner();
        let Some(chat) = inner.chats.get(&id) else {
            return Err(ChatError::NoSuchChat);
        };
        let read_mask = chat.read_mask;
        let Some(u) = inner.users.get(&uid) else {
            return Err(ChatError::NoSuchChat);
        };
        if !u.chats.contains(&id) && u.chats.len() >= cap {
            return Err(ChatError::TooManyChats);
        }
        if !class_allowed(read_mask, u.class_id) {
            return Err(ChatError::Denied);
        }
        if let Some(u) = inner.users.get_mut(&uid) {
            u.chats.insert(id);
        }
        Ok(inner
            .users
            .values()
            .filter(|u| u.chats.contains(&id))
            .map(|u| u.handle.user_id)
            .collect())
    }

    /// Leave a room. True when the user was in it.
    pub fn leave_chat(&self, uid: UserId, id: ChatId) -> bool {
        self.inner()
            .users
            .get_mut(&uid)
            .is_some_and(|u| u.chats.remove(&id))
    }

    /// Create a permanent room, assigning it a fresh id.
    ///
    /// `spec.id` is ignored — see [`State::next_chat_id`] for why the id is not
    /// sequential.
    ///
    /// `None` past [`MAX_CHATS`]. 217 is a request that **grows a table**, and
    /// a stock server has no visible ceiling on it: it accepted every room
    /// asked of it, duplicate names included. A table with no bound is one
    /// 215 that grows without bound too, sent to every client that asks, so
    /// the ceiling is this server's and the caller has to answer for it — the
    /// same shape as [`MAX_NEWSGROUPS`] and 600.
    pub fn create_chat(&self, spec: Chat) -> Option<ChatId> {
        let mut inner = self.inner();
        if inner.chats.len() >= MAX_CHATS {
            return None;
        }
        let id = Self::pick_chat_id(&inner.chats);
        let mut chat = spec;
        chat.id = id;
        if chat.name.is_empty() {
            chat.name = "Chat".to_string();
        }
        inner.chats.insert(id, chat);
        inner.dirty = true;
        Some(id)
    }

    /// 200 Create Private Chat: a room with no place in the 215 list, joined by
    /// its owner.
    ///
    /// The 216 reply's first word is the reference used to invite people to it
    /// and to address it afterwards; ours is simply the chat id, which is what
    /// the rest of the protocol addresses chats by (§6.9).
    pub fn create_private_chat(&self, owner: UserId) -> Option<Chat> {
        let mut inner = self.inner();
        // The same table and therefore the same ceiling as 217's. 200 is the
        // cheaper of the two to spam — it needs no record and no name — so
        // leaving it uncapped would make [`MAX_CHATS`] decorative.
        if inner.chats.len() >= MAX_CHATS {
            return None;
        }
        let n = 1 + inner.chats.values().filter(|c| c.private).count();
        let id = Self::pick_chat_id(&inner.chats);
        let chat = Chat {
            id,
            name: format!("Private {n}"),
            description: String::new(),
            topic: String::new(),
            private: true,
            voice: false,
            read_mask: FULL_ACCESS,
            send_mask: FULL_ACCESS,
            topic_mask: FULL_ACCESS,
        };
        inner.chats.insert(id, chat.clone());
        if let Some(u) = inner.users.get_mut(&owner) {
            u.chats.insert(id);
        }
        Some(chat)
    }

    /// Delete a room, and return **who was in it** so 221 can be pushed.
    ///
    /// The stock Public Chat is refused: §7.10/§7.11 says so and a stock
    /// server was measured saying `1/20` to it (`captures/rust15/c1-ops.txt`).
    ///
    /// The membership list is taken here rather than by a second call, because
    /// between removing the room and asking who was in it there is nobody in
    /// it: `chat_members` would answer the empty set and 221 would reach
    /// nobody. Every client with that window open would be left holding a room
    /// that no longer exists.
    pub fn delete_chat(&self, id: ChatId) -> Result<Vec<UserId>, ChatError> {
        if id == PUBLIC_CHAT {
            return Err(ChatError::NotDeletable);
        }
        let mut inner = self.inner();
        if inner.chats.remove(&id).is_none() {
            return Err(ChatError::NoSuchChat);
        }
        let mut told = Vec::new();
        for u in inner.users.values_mut() {
            if u.chats.remove(&id) {
                told.push(u.handle.user_id);
            }
        }
        inner.dirty = true;
        Ok(told)
    }

    /// Apply a 220 Set Chat — the record 218 returned, edited (§7.11).
    pub fn set_chat(&self, id: ChatId, info: &messages::ChatInfo) -> Result<Chat, ChatError> {
        let mut inner = self.inner();
        let Some(c) = inner.chats.get_mut(&id) else {
            return Err(ChatError::NoSuchChat);
        };
        c.apply(info);
        let out = c.clone();
        inner.dirty = true;
        Ok(out)
    }

    /// Apply a 209 Set Chat Topic.
    ///
    /// An empty topic is a topic: a 209 with a zero length clears it and the
    /// 210 still goes out (`captures/rust15/c3-layout.txt` §7), which is how a
    /// client removes one.
    pub fn set_topic(&self, id: ChatId, topic: String) -> Result<(), ChatError> {
        let mut inner = self.inner();
        let Some(c) = inner.chats.get_mut(&id) else {
            return Err(ChatError::NoSuchChat);
        };
        c.topic = topic;
        inner.dirty = true;
        Ok(())
    }

    /// A fresh chat id.
    ///
    /// **Not `max(chats) + 1`.** §6.8 records a 217-created room coming back
    /// with id `1993642396` and a 216 private chat with `0x3ebf02ac`, so small
    /// sequential ids are a fingerprint — and they collide badly with the stock
    /// 1/2/3 if a chat is ever deleted and recreated. A random non-zero `u32`
    /// that is neither in use nor one of the stock three (§4.15).
    pub fn next_chat_id(&self) -> ChatId {
        Self::pick_chat_id(&self.inner().chats)
    }

    fn pick_chat_id(chats: &BTreeMap<ChatId, Chat>) -> ChatId {
        // Bounded, so a pathologically full table cannot spin forever; the
        // fallback below is then a linear scan that always terminates.
        for _ in 0..64 {
            let id = kdx_net::conn::random_u32();
            if id > 3 && !chats.contains_key(&id) {
                return id;
            }
        }
        // 2^32 - 4 candidates and a table bounded by memory, so this finds one.
        (4..u32::MAX)
            .find(|id| !chats.contains_key(id))
            .unwrap_or(u32::MAX)
    }

    // -- news ---------------------------------------------------------------

    /// Read the board under the lock. Same rules as [`State::with_user`].
    pub fn board<R>(&self, f: impl FnOnce(&Board) -> R) -> R {
        f(&self.inner().board)
    }

    /// Edit the board under the lock, marking the store dirty. Same rules as
    /// [`State::with_user`].
    pub fn board_mut<R>(&self, f: impl FnOnce(&mut Board) -> R) -> R {
        let mut inner = self.inner();
        let out = f(&mut inner.board);
        inner.dirty = true;
        out
    }

    /// The 606 payload for the whole board.
    pub fn newsgroup_list_payload(&self) -> Vec<u8> {
        self.inner().board.newsgroup_list_payload()
    }

    // -- folder access (§7.8) -----------------------------------------------

    pub fn folder_access(&self) -> Vec<FolderAccessItem> {
        self.inner().folder_access.clone()
    }

    /// The 1107 payload.
    pub fn folder_access_payload(&self) -> Vec<u8> {
        records::build_folder_access_list(&self.inner().folder_access)
    }

    /// 1103 addresses an item by its **raw name**, with no length prefix.
    pub fn folder_access_by_name(&self, name: &str) -> Option<FolderAccessItem> {
        self.inner()
            .folder_access
            .iter()
            .find(|i| i.name == name)
            .cloned()
    }

    /// Add an item, assigning it an id. `None` when the name is empty or taken.
    pub fn add_folder_access(&self, mut item: FolderAccessItem) -> Option<u32> {
        if item.name.is_empty() {
            return None;
        }
        let mut inner = self.inner();
        if inner.folder_access.iter().any(|i| i.name == item.name) {
            return None;
        }
        let id = inner
            .folder_access
            .iter()
            .map(|i| i.id)
            .max()
            .unwrap_or(0)
            .saturating_add(1);
        item.id = id;
        inner.folder_access.push(item);
        inner.dirty = true;
        Some(id)
    }

    /// Apply an 1105 Set Folder Access, matching on the **identifying name**.
    ///
    /// **Not on the id**, which looked like the obvious key and is not one: the
    /// vendor's own 1107s carry 1 for `[Default]`, 2 for `DB` and **0 for `UL`
    /// and for every item its server created** (`captures/fa-1107-multi.bin`
    /// has six such items, all 0). An edit keyed on that number would match
    /// whichever zero-id item came first — `UL`, on a stock share. The protocol
    /// addresses an item by name in 1101, 1103 and 1105 alike, and so does this.
    ///
    /// `identifies` empty means "the record's own name", which is what an 1105
    /// without a third string asks for.
    pub fn set_folder_access(&self, identifies: &str, edited: &FolderAccessItem) -> bool {
        let key = if identifies.is_empty() {
            &edited.name
        } else {
            identifies
        };
        let mut inner = self.inner();
        let Some(pos) = inner.folder_access.iter().position(|i| i.name == *key) else {
            return false;
        };
        let Some(item) = inner.folder_access.get_mut(pos) else {
            return false;
        };
        if !edited.name.is_empty() {
            item.name = edited.name.clone();
        }
        item.description = edited.description.clone();
        item.folder_id = edited.folder_id;
        item.class_privileges = edited.class_privileges;
        item.owner_privileges = edited.owner_privileges;
        inner.dirty = true;
        true
    }

    /// Delete an item by name, returning its id.
    pub fn delete_folder_access(&self, name: &str) -> Option<u32> {
        let mut inner = self.inner();
        let pos = inner.folder_access.iter().position(|i| i.name == name)?;
        let id = inner.folder_access.remove(pos).id;
        inner.dirty = true;
        Some(id)
    }

    /// Is this class allowed a §7.8 folder privilege on the item governing a
    /// folder? An unmapped item is unconstrained, which is what an
    /// unadministered folder should be.
    pub fn folder_allows(&self, folder_id: u32, class_id: ClassId, privilege: &str) -> bool {
        let inner = self.inner();
        match inner.folder_access.iter().find(|i| i.folder_id == folder_id) {
            Some(item) => privileges::folder_allows(item.mask_for_class(class_id), privilege),
            None => true,
        }
    }

    // -- bans (§7.10) -------------------------------------------------------

    /// Ban a host until now + `seconds`, clamped to [`BAN_MAX_SECONDS`].
    ///
    /// A ban is by **IP address, not by account**: the vendor's handler
    /// truncates the target's address at the `:` before the port. Loopback is
    /// not stored at all — see [`State::is_banned`].
    pub fn ban(&self, host: &str, seconds: u32, by: &str) {
        if host == LOOPBACK_EXEMPT {
            return;
        }
        let seconds = seconds.min(BAN_MAX_SECONDS);
        if seconds == 0 {
            return;
        }
        let until = kdx_now().saturating_add(u64::from(seconds).saturating_mul(1000));
        let mut inner = self.inner();
        inner.bans.retain(|b| b.host != host);
        inner.bans.push(Ban {
            host: host.to_string(),
            until_kdx_ms: until,
            by: by.to_string(),
        });
    }

    /// Is this host banned?
    ///
    /// **`127.0.0.1` is exempt by a hard-coded comparison, before the list is
    /// consulted at all** — that is what the vendor does, and it is what stops
    /// an operator locking themselves out of their own machine. It is also why
    /// every loopback ban probe in this project reported "does nothing": three
    /// runs over loopback saw the target kicked and straight back in and
    /// concluded the feature did not exist, while the same probe over the
    /// host's own address bans on the first try (§4.12).
    pub fn is_banned(&self, host: &str) -> bool {
        if host == LOOPBACK_EXEMPT {
            return false;
        }
        let now = kdx_now();
        self.inner()
            .bans
            .iter()
            .any(|b| b.host == host && b.until_kdx_ms > now)
    }

    /// Drop expired bans.
    pub fn sweep_bans(&self) {
        let now = kdx_now();
        self.inner().bans.retain(|b| b.until_kdx_ms > now);
    }

    /// The bans currently in force.
    pub fn bans(&self) -> Vec<Ban> {
        let now = kdx_now();
        self.inner()
            .bans
            .iter()
            .filter(|b| b.until_kdx_ms > now)
            .cloned()
            .collect()
    }
}

/// Which of a room's three §7.6 masks a check is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChatMask {
    Read,
    Send,
    Topic,
}

// ===========================================================================
// accounts and classes (§7.5)
// ===========================================================================

impl State {
    pub fn account(&self, login: &str) -> Option<Account> {
        self.inner().accounts.get(login).cloned()
    }

    /// The handshake's key lookup (§4.1a, §4.4).
    ///
    /// A login is proved by a symmetric token over the master key, so this is
    /// the whole of what the server needs — and, deliberately, the whole of
    /// what it holds.
    ///
    /// An account whose stored key is not a key —
    /// [`Account::can_authenticate`] — has none to hand out. A 507 can ask for
    /// one: 32 zero bytes in the record's key field creates, on the vendor, an
    /// account nothing derived from a password can ever match, and a masked
    /// key echoed back out of a 510 creates one that **every administrator
    /// already knows**. Both are refused here rather than compared against,
    /// which is the vendor's observable outcome without the vendor's hole.
    pub fn master_for(&self, login: &str) -> Option<[u8; 32]> {
        self.inner()
            .accounts
            .get(login)
            .filter(|a| a.can_authenticate())
            .map(|a| a.master)
    }

    /// What an account may actually do: [`privileges::effective`] of its
    /// class's bitmap, its own values and its override mask.
    ///
    /// **This, and not `account.perms`, is what a gate must read.** The record
    /// carries two bitmaps and the mask decides bit by bit which of them
    /// answers; an account with an all-zero pair — the vendor's stock `guest`
    /// — has every privilege its class has and none of its own
    /// (`captures/accounts/p1c-classauth.txt`, `p8-override.txt`).
    ///
    /// A class id past the end of the class list falls back to the account's
    /// own values. Nothing this server stores can reach that state
    /// ([`State::create_account`] and [`State::modify_account`] both refuse an
    /// out-of-range id, exactly as the vendor answers `1/2` to a 507 naming
    /// class 12 on a twelve-class server), so this is a loaded-store guard: a
    /// missing class must not silently strip an account of everything.
    pub fn effective_perms(&self, a: &Account) -> [u8; privileges::PERM_LEN] {
        effective_perms_in(&self.inner().classes, a)
    }

    /// The account a login resolves to at the handshake (§4.3, §4.4): the exact
    /// spelling when the store has it, otherwise the one that matches under
    /// `accept::same_login`'s ASCII case fold. The returned account carries the
    /// store's **canonical** spelling, which is what everything downstream keys
    /// off.
    ///
    /// # Why it exists
    ///
    /// The key lookup had to build this out of [`State::account`] and
    /// [`State::accounts_sorted`], and `accounts_sorted` **clones every
    /// account** — every master key in the store — to answer a question about
    /// one of them. A copy of every secret in the process, made on every
    /// mistyped login. Here one account is cloned.
    ///
    /// # Why the whole table is walked even after a match
    ///
    /// The key lookup's own header warns that a check which returns early is an
    /// account-enumeration oracle: it is careful to spend the same challenge,
    /// the same token read and the same SHA-1 on an unknown account as on a
    /// wrong password, and a scan that stops at the first hit gives some of that
    /// back by making a login that exists cheaper than one that does not. Equal
    /// work either way is the point of the loop's shape, not the `Option`.
    ///
    /// It is worth being exact about what that does *not* buy: the comparison
    /// itself is not constant-time — `eq_ignore_ascii_case` stops at the first
    /// differing byte — so the cost still varies with how much of a login a
    /// guess shares with a stored one. What the full walk removes is the
    /// coarser signal, the difference between finding an account and finding
    /// none.
    ///
    /// An exact hit beats a folded one, so the answer is deterministic even for
    /// a store that somehow holds both `bob` and `BOB`. One written by this
    /// server cannot: [`State::create_account`] refuses the second.
    pub fn account_folded(&self, login: &str) -> Option<Account> {
        let want = login.as_bytes();
        let inner = self.inner();
        let mut exact: Option<&Account> = None;
        let mut folded: Option<&Account> = None;
        for a in inner.accounts.values() {
            let stored = a.login.as_bytes();
            if stored == want {
                exact = Some(a);
            } else if same_login(stored, want) && folded.is_none() {
                // `folded.is_none()` is tested second on purpose: the fold runs
                // for every stored login either way, so a hit early in the map
                // costs what a hit at the end does. First match in `BTreeMap`
                // order wins, which is login order.
                folded = Some(a);
            }
        }
        // Refused here rather than at the token comparison: an account whose
        // stored key is a placeholder cannot be authenticated *to*, and
        // handing one out would let anyone who has read a 510 — or guessed
        // that a 507 was sent with an empty key field — open the session. See
        // [`Account::can_authenticate`]. The filter runs after the full walk,
        // so it costs the same on every path and adds no oracle.
        exact.or(folded).filter(|a| a.can_authenticate()).cloned()
    }

    /// Every account, **sorted by login**.
    ///
    /// The order is deliberate and load-bearing: 512/513 is what the client
    /// draws its account window from, and a shuffled order makes the list jump
    /// on every refresh (§4.9).
    pub fn accounts_sorted(&self) -> Vec<Account> {
        self.inner().accounts.values().cloned().collect()
    }

    pub fn account_count(&self) -> usize {
        self.inner().accounts.len()
    }

    /// The 513 payload.
    pub fn account_list_payload(&self) -> Vec<u8> {
        records::build_account_list(&self.accounts_sorted())
    }

    /// The 510 payload for one account, with the master key masked (§7.5).
    pub fn account_info_payload(&self, login: &str) -> Option<Vec<u8>> {
        Some(records::build_account_info(self.inner().accounts.get(login)?))
    }

    /// Store an account. Refuses an unusable login, and one already present
    /// **under the handshake's ASCII case fold**.
    ///
    /// **The case check was missing, and `accept::same_login` states the
    /// invariant it depends on:** §4.3 is `CONFIRMED` that the vendor compares
    /// logins case-insensitively, so "if a store holds two accounts differing
    /// only by case, the lookup is nondeterministic. A store must refuse the
    /// second at creation time." Nothing did. `bob` and `BOB` could both exist
    /// with different master keys, and which of them a typed login resolved to
    /// was an accident of the lookup's iteration order — so one spelling could
    /// hand out the *other* account's key and session, and the account whose
    /// name was actually typed could be unreachable with its own password. 507
    /// Create Account reaches here from the wire, so any account holding *Can
    /// Create Accounts* could set the pair up.
    ///
    /// # What the vendor answers, for the handler that maps these
    ///
    /// Success is a plain type-1 **0/0 reply** and nothing else: no push, to
    /// anybody. Four observer sessions were watching in
    /// `captures/accounts/p1-create.txt` — an idle administrator, an
    /// administrator that had asked 512, an account holding only *Can View
    /// Accounts*, and an ordinary user — and the vendor's own client had its
    /// Accounts window open in `captures/accounts/p6-gui.txt`; none of them
    /// heard about the new account, and the window did not even list the
    /// account that client had just created.
    ///
    /// A duplicate login is `1/13`, and everything [`validate_login`] and the
    /// class check refuse is `1/2`.
    pub fn create_account(&self, a: Account) -> Result<(), AccountError> {
        validate_login(&a.login)?;
        let mut inner = self.inner();
        // Subsumes the exact duplicate: a login equal to a stored one is equal
        // to it under the fold as well.
        if login_taken(&inner.accounts, &a.login, None) {
            return Err(AccountError::Exists);
        }
        if (a.class_id as usize) >= inner.classes.len() {
            return Err(AccountError::ClassOutOfRange);
        }
        inner.accounts.insert(a.login.clone(), a);
        inner.dirty = true;
        Ok(())
    }

    /// Apply a 511 Set Account, which also renames.
    ///
    /// `identifies` is the account to edit — the 511 record's **fourth**
    /// string, and nothing else. It is not "with the record's own login as the
    /// fallback", which is what this used to say: a 511 that omits the fourth
    /// string is `1/12` on a stock server and does not fall back
    /// (`captures/accounts/p4-set.txt` 1c). The record's own login is the
    /// *new* one, so a record whose login differs from `identifies` is the
    /// rename, and the created timestamp survives it (1b).
    ///
    /// `by` is the **actor's** login, which becomes the account's
    /// [`Account::modified_by`] — the editor's *Last Modified By*. It is the
    /// server's to fill for the same reason [`State::set_class`]'s is: what a
    /// client sends in that slot is discarded, and a second administrator
    /// editing an account moves the field to that administrator (4c).
    ///
    /// A rename that collides is refused rather than silently dropping the
    /// other account, which is what the Python's `del self.accounts[acct.login]`
    /// followed by an insert would do. The collision test is the case-folded
    /// one [`State::create_account`] uses, so a rename cannot create the pair
    /// that function refuses.
    ///
    /// [`AccountEdit::master`] of `None` is "leave the password alone", which
    /// is the only representable answer when 510 masked the key the client
    /// would otherwise have echoed back (§4.5).
    ///
    /// # What the vendor answers, and what it does to live sessions
    ///
    /// Success is a type-1 **0/0 reply**. Absent target `1/12`, duplicate new
    /// login `1/13`, invalid login or class `1/2`, no privilege — byte 6
    /// `0x08`, the same bit 508 needs — `1/20`.
    ///
    /// **A live session on the edited account is told nothing and changes
    /// behaviour at once**, so a handler must call [`State::resync_perms`]
    /// after this: `mutant`'s 512 was refused, a 511 granted *Can View
    /// Accounts*, and the same session's next 512 was answered with no push in
    /// between (`p4-set.txt` 5a). A password change does not disconnect the
    /// session either. The only 511 that pushes anything at all is a **class
    /// change**, which pushes 102 User Changed to every session
    /// (`captures/accounts/p9-odds.txt` §2) — real-name, bitmap and rename
    /// edits push nothing, and there is no 514.
    pub fn modify_account(
        &self,
        identifies: &str,
        edit: AccountEdit,
        by: &str,
    ) -> Result<(), AccountError> {
        if let Some(login) = &edit.login {
            validate_login(login)?;
        }
        let mut inner = self.inner();
        let Some(target) = inner.accounts.get(identifies) else {
            return Err(AccountError::NoSuchAccount);
        };
        // The unlabelled byte 6 `0x02` refuses a 511 as flatly as it refuses a
        // 508, including the 511 that would clear it
        // (`captures/accounts/p10-protected.txt` §A). *Protected Account* does
        // **not** appear here: `prot80` was edited to an all-zero pair and
        // then deleted normally in that same probe.
        if privileges::has_bit(
            &effective_perms_in(&inner.classes, target),
            privileges::bit::UNNAMED_6_02,
        ) {
            return Err(AccountError::Protected);
        }
        if let Some(new_login) = &edit.login {
            // Case-folded, for the reason [`State::create_account`] gives: a
            // rename is the other way into a store holding two logins the
            // handshake cannot tell apart. `identifies` is excluded, so an
            // account may still restyle the case of its own login.
            if login_taken(&inner.accounts, new_login, Some(identifies)) {
                return Err(AccountError::Exists);
            }
        }
        if let Some(cid) = edit.class_id {
            if (cid as usize) >= inner.classes.len() {
                return Err(AccountError::ClassOutOfRange);
            }
        }
        let Some(mut acct) = inner.accounts.remove(identifies) else {
            return Err(AccountError::NoSuchAccount);
        };
        if let Some(login) = edit.login {
            acct.login = login;
        }
        if let Some(realname) = edit.realname {
            acct.realname = realname;
        }
        if let Some(master) = edit.master {
            acct.master = master;
        }
        if let Some(perms) = edit.perms {
            acct.perms = perms;
        }
        if let Some(mask) = edit.perms_mask {
            acct.perms_mask = mask;
        }
        if let Some(comments) = edit.comments {
            acct.comments = comments;
        }
        if let Some(cid) = edit.class_id {
            acct.class_id = cid;
        }
        // `+0x48` moves and `+0x40` does not: a 511 preserves the created
        // timestamp through a rename (`captures/accounts/p4-set.txt` 1b) and
        // the 513 list follows the modification, which is what put `modified`
        // at that record's `+0x00`.
        acct.modified = kdx_now();
        acct.modified_by = by.to_string();
        let key = acct.login.clone();
        inner.accounts.insert(key, acct);
        inner.dirty = true;
        Ok(())
    }

    /// Delete an account, returning the record that was removed.
    ///
    /// The account comes back so the handler can build the 515 Account Deleted
    /// push from the **store's** spelling of the login
    /// ([`records::build_account_deleted`]) rather than from the request's
    /// bytes.
    ///
    /// # The lookup is exact, and that is the vendor's
    ///
    /// 508 is **case-sensitive**, unlike the handshake: deleting `VICTIM2`
    /// when `victim2` exists is `1/12`, the same refusal an absent or empty
    /// login gets (`captures/accounts/p2-delete.txt` 2b–2e). So this is a
    /// plain map lookup and deliberately not [`State::account_folded`].
    ///
    /// # Two refusals, both `1/20`, and two that used to be here and are gone
    ///
    /// * *Protected Account* (byte 0 `0x80`) cannot be deleted even by the
    ///   built-in owner (§7.5, `p2-delete.txt` 2f/2h).
    /// * The unlabelled byte 6 `0x02` ([`Account::locked`]) cannot be deleted
    ///   either, and unlike *Protected Account* it cannot be edited away
    ///   (`captures/accounts/p10-protected.txt` §A).
    ///
    /// **The last administrator and a self-delete are both allowed**, because
    /// the vendor allows them — see the note on [`AccountError`] for the two
    /// probes. Removing those two guards is a behaviour change and it is the
    /// measured behaviour: a sole administrator deleted itself and got its
    /// 515.
    ///
    /// # A deleted account's live session keeps running
    ///
    /// Nothing here touches [`State::users`]. That is the vendor: the deleted
    /// account's session is not disconnected, still answers a ping, and
    /// **keeps its privileges** — `delpriv` was answered with a 513 to a 512
    /// it sent *after* its account was deleted
    /// (`captures/accounts/p9-odds.txt` §2b). Only the login is gone; a fresh
    /// connection is refused before the challenge. A server that kicked the
    /// session here would be inventing a disconnection the client has no frame
    /// for.
    ///
    /// `is_owner` is consulted as well, and it is the one guard here that is
    /// not measured. Whether the vendor's built-in owner can edit itself into
    /// a deletable state is **unresolved** — three runs disagree and each
    /// moved more than one variable, one of them answering `100/5`, an error
    /// class protocol.md does not cover (`captures/accounts/EVIDENCE.txt`,
    /// "STILL OPEN"). What every run agrees on is that the owner survived, so
    /// this server keeps the owner and says plainly that it is holding the
    /// question open rather than a finding.
    pub fn delete_account(&self, login: &str) -> Result<Account, AccountError> {
        let mut inner = self.inner();
        let Some(target) = inner.accounts.get(login) else {
            return Err(AccountError::NoSuchAccount);
        };
        // The effective bitmap, not the record's values: an account inherits
        // from its class every bit its mask leaves alone
        // ([`privileges::effective`]). Every probe of these two positions sent
        // the same bytes in both slots, so this choice is consistency with the
        // rest of the server's gating and not a measurement — it is called out
        // in [`Account::protected`].
        let perms = effective_perms_in(&inner.classes, target);
        if privileges::has_bit(&perms, privileges::bit::PROTECTED_ACCOUNT)
            || privileges::has_bit(&perms, privileges::bit::UNNAMED_6_02)
            || target.is_owner
        {
            return Err(AccountError::Protected);
        }
        let gone = inner.accounts.remove(login);
        inner.dirty = true;
        gone.ok_or(AccountError::NoSuchAccount)
    }

    /// 550 Change Own Password: the payload is the **new master key**, so the
    /// server never learns the password (§7.5).
    ///
    /// Gated on byte 6 `0x04` — *Can Change Own Password* — which was measured
    /// this round to gate 550 and nothing else: with the bit, a 551 comes back
    /// and the password really changes; without it, `1/20`
    /// (`captures/accounts/p9-odds.txt` §1).
    ///
    /// `modified` moves and [`Account::modified_by`] does **not**. Neither
    /// half of that is measured — no probe read a 510 after a 550 — and it is
    /// the reading that keeps *Last Modified By* meaning "who edited this
    /// account", which is what the vendor's editor labels it. If a capture
    /// ever shows the account naming itself there, this is the line to change.
    pub fn set_own_master(&self, login: &str, master: [u8; 32]) -> Result<(), AccountError> {
        let mut inner = self.inner();
        let Some(a) = inner.accounts.get_mut(login) else {
            return Err(AccountError::NoSuchAccount);
        };
        a.master = master;
        a.modified = kdx_now();
        inner.dirty = true;
        Ok(())
    }

    /// Record a successful login (510 `+0x50`).
    pub fn note_login(&self, login: &str) {
        let mut inner = self.inner();
        if let Some(a) = inner.accounts.get_mut(login) {
            a.last_login = kdx_now();
            inner.dirty = true;
        }
    }

    /// Push an account's current **effective** bitmap into every live session
    /// on it. Returns how many sessions were updated.
    ///
    /// # This is the vendor's behaviour, not an extra
    ///
    /// This comment used to say the opposite — "the vendor copies the bitmap
    /// into its session record at login and does not refresh it, so an edit
    /// takes effect on the next connection" — and offered the call as a
    /// deliberate improvement. It was reasoning from the session record's
    /// `+0x44` copy, and it is wrong. A live session sees a privilege change
    /// **immediately** and is told nothing about it: `mutant`'s 512 was
    /// refused `1/20`, another session's 511 granted *Can View Accounts*, and
    /// the *same* session's next 512 was answered — with no push in between
    /// (`captures/accounts/p4-set.txt` 5a).
    ///
    /// So a 511 handler must call this, and a handler that instead pushed
    /// something to tell the session what changed would be inventing a frame:
    /// nothing is sent for a real-name, bitmap or rename edit, and the only
    /// 511 that pushes at all is a class change, which pushes 102 User Changed
    /// to everybody (`captures/accounts/p9-odds.txt` §2).
    ///
    /// **A deletion does not come through here.** The vendor leaves a deleted
    /// account's live session holding exactly the privileges it had
    /// (§2b of the same probe), and [`State::delete_account`] leaves the
    /// roster alone to match.
    ///
    /// The bitmap written is [`State::effective_perms`], because that is what
    /// [`UserEntry::perms`] means: an account whose mask is clear follows its
    /// class, and a resync that wrote the raw values would revoke every
    /// inherited privilege the moment anybody edited the account's real name.
    pub fn resync_perms(&self, login: &str) -> usize {
        let mut inner = self.inner();
        let Some(a) = inner.accounts.get(login) else {
            return 0;
        };
        let (perms, class_id) = (effective_perms_in(&inner.classes, a), a.class_id);
        let mut n = 0;
        for u in inner.users.values_mut() {
            if u.login == login {
                u.perms = perms;
                u.class_id = class_id;
                n += 1;
            }
        }
        n
    }

    pub fn class(&self, id: ClassId) -> Option<AccountClass> {
        self.inner().classes.get(id as usize).cloned()
    }

    pub fn classes(&self) -> Vec<AccountClass> {
        self.inner().classes.clone()
    }

    /// The 506 payload. The class id **is** the record index.
    pub fn class_list_payload(&self) -> Vec<u8> {
        records::build_account_class_list(&self.inner().classes)
    }

    /// The 503 payload for one class.
    pub fn class_info_payload(&self, id: ClassId) -> Option<Vec<u8>> {
        let inner = self.inner();
        let c = inner.classes.get(id as usize)?;
        Some(records::build_account_class_info(id, c))
    }

    /// Apply a 504 Set Account Class.
    ///
    /// `by` is the **caller's** login, which the server appends itself: the
    /// modifier string a client sends is discarded, and echoing a 503 back
    /// unchanged is what corrupts the name (§2.6). Refuses a class id past the
    /// list rather than growing it — the id is an index and 506 conveys it as
    /// one.
    pub fn set_class(
        &self,
        id: ClassId,
        name: String,
        perms: [u8; privileges::PERM_LEN],
        by: &str,
    ) -> Result<(), AccountError> {
        let mut inner = self.inner();
        let Some(c) = inner.classes.get_mut(id as usize) else {
            return Err(AccountError::ClassOutOfRange);
        };
        if !name.is_empty() {
            c.name = name;
        }
        c.perms = perms;
        c.modified_by = by.to_string();
        c.timestamp = kdx_now();
        inner.dirty = true;
        Ok(())
    }

    /// A class's name, or `"Guest"` when the id is out of range — which is what
    /// 153 and 143 print for an account whose class has been deleted from under
    /// it.
    pub fn class_name_of(&self, class_id: ClassId) -> String {
        match self.inner().classes.get(class_id as usize) {
            Some(c) => c.name.clone(),
            None => "Guest".to_string(),
        }
    }

    // -- persistence --------------------------------------------------------

    /// Everything that must survive a restart.
    pub fn snapshot(&self) -> Snapshot {
        let (name, description, greeting) =
            self.with_config(|c| (c.name.clone(), c.description.clone(), c.greeting.clone()));
        // `cfg` is released before `inner` is taken: the two locks are never
        // nested, in either order, anywhere in this file.
        let inner = self.inner();
        Snapshot {
            name,
            description,
            greeting,
            classes: inner.classes.clone(),
            accounts: inner.accounts.values().cloned().collect(),
            board: inner.board.to_state(),
            chats: inner.chats.values().cloned().collect(),
            folder_access: inner.folder_access.clone(),
        }
    }

    /// Mark the store as needing a write.
    pub fn mark_dirty(&self) {
        self.inner().dirty = true;
    }

    /// Persist if anything changed and the store persists at all.
    ///
    /// The snapshot is built under the lock and the lock is **released before
    /// the write**: sealing the store runs scrypt, and holding the state lock
    /// across that would stall every connection for the duration. A failed
    /// write leaves the state dirty so the next call tries again.
    pub fn autosave(&self) -> Result<(), StoreError> {
        if !self.store.persistent() {
            return Ok(());
        }
        {
            let inner = self.inner();
            if !inner.dirty {
                return Ok(());
            }
        }
        let snap = self.snapshot();
        match self.store.save(&snap) {
            Ok(()) => {
                self.inner().dirty = false;
                Ok(())
            }
            Err(e) => Err(e),
        }
    }

    /// Has anything changed since the last successful save?
    pub fn dirty(&self) -> bool {
        self.inner().dirty
    }
}

/// [`privileges::effective`] against a class list, for the callers that hold
/// the state lock and cannot call [`State::effective_perms`] without
/// deadlocking on it.
///
/// A class id past the end of the list falls back to the account's own values.
/// That cannot happen to anything this server stored — both writers refuse an
/// out-of-range id — so it exists for a store loaded from disk, where the
/// alternative would be an account that silently loses every privilege its
/// mask left to a class that is not there.
fn effective_perms_in(classes: &[AccountClass], a: &Account) -> [u8; privileges::PERM_LEN] {
    match classes.get(a.class_id as usize) {
        Some(c) => a.effective_perms(&c.perms),
        None => a.perms,
    }
}

/// Is `login` already taken, compared the way the handshake will (§4.3)?
///
/// `keep` is the one stored login the caller may match — the account being
/// renamed, so that `bob` can still become `Bob`. `None` for a fresh account,
/// which may match nothing.
///
/// Linear, because a case fold has no order in a `BTreeMap` keyed by the exact
/// spelling. Creating and renaming an account are administrative operations at
/// human rates; the lookup on the connection path is [`State::account_folded`].
fn login_taken(accounts: &BTreeMap<String, Account>, login: &str, keep: Option<&str>) -> bool {
    accounts
        .keys()
        .any(|k| Some(k.as_str()) != keep && same_login(k.as_bytes(), login.as_bytes()))
}

/// Is this login usable? Everything refused here is the vendor's `1/2`.
///
/// Every field of a 507 or 511 is attacker-shaped even when it arrives from an
/// administrator (§6.10), so this runs on the way in rather than trusting the
/// editor that sent it.
///
/// # What a stock 1.620 server accepts, one axis at a time
///
/// `captures/accounts/p1b-bounds.txt` varied length, characters and edges
/// separately against a freshly built server:
///
/// * **1 to 63 bytes.** Empty is `1/2`; 64 and above is `1/2`.
/// * **Tab, LF and CR are refused.** NUL, `:`, an interior space, DEL and
///   high-bit bytes are all *accepted* and stored verbatim.
/// * **A leading or trailing space is refused**, though an interior one is
///   not.
/// * Uniqueness is **case-sensitive** on the vendor — `BO` was created
///   alongside `bo` — which is the one rule this server refuses to copy,
///   because §4.3's login lookup folds case and a store holding both makes it
///   nondeterministic. [`login_taken`] carries that argument.
/// * Real names of 0 to 255 bytes are all accepted, so nothing is checked
///   here about them.
///
/// # Where this is stricter, and why each one is deliberate
///
/// * **3..=31, not 1..=63.** `kdx_net::handshake::LOGIN_MIN`/`LOGIN_MAX` are
///   what an opener can carry (§4.1a), so a shorter or longer login makes an
///   account that can be created and then **never authenticated** — the
///   recovery says so outright. Refusing at creation turns a permanently
///   broken account into an error the administrator sees at once.
/// * **NUL and `:`.** A login is echoed into 153, into 143 and into the audit
///   log, and `:` is what the ban matcher splits an address on. The vendor
///   stores both happily; this server would rather answer `1/2` than hand a
///   crafted login to a parser that splits on it.
///
/// Both deviations refuse things the vendor accepts, never the reverse, and
/// both are visible only to a client deliberately creating a login it could
/// not log in with.
pub fn validate_login(login: &str) -> Result<(), AccountError> {
    let n = login.len();
    if !(kdx_net::handshake::LOGIN_MIN..=kdx_net::handshake::LOGIN_MAX).contains(&n) {
        return Err(AccountError::BadRecord);
    }
    // Measured: exactly these three, and not "control characters" as a class —
    // DEL and the high-bit bytes go through on the vendor and are left alone
    // here rather than swept up by a tidier-looking rule.
    if login.contains('\t') || login.contains('\n') || login.contains('\r') {
        return Err(AccountError::BadRecord);
    }
    // An edge space only. `"a b"` is a legal vendor login and stays one.
    if login.starts_with(' ') || login.ends_with(' ') {
        return Err(AccountError::BadRecord);
    }
    if login.contains('\0') || login.contains(':') {
        return Err(AccountError::BadRecord);
    }
    Ok(())
}

// There is no `transfer_key` here any more, and there must not be one again.
//
// This module used to export `pub fn transfer_key(master) -> [u8; 32]`, which
// built the §7.4 credential's sixteen fresh bytes out of
// `kdx_net::conn::random_u32` — whose own doc says it is a `HashMap` seed plus
// the clock and "not a cryptographic source". Those sixteen bytes are the only
// thing a stranger who knows the account's password does not already have: the
// other sixteen are `master[..16]`, and the master key is derived from the
// password (§4.4). Guess them and you can open that session's file transfers.
//
// The good minter is `session::mint_transfer_key`, which draws from
// `/dev/urandom` and refuses the login if it cannot. It is private, so the weak
// one was the public, reachable-looking API — sitting beside
// [`UserEntry::transfer_key`], the field it appeared to exist to fill, with
// nothing calling it and nothing stopping the next handler from calling it.
// One security rule must not have two spellings, and when it does the exported
// one wins by accident. Deleted rather than fixed: a second /dev/urandom
// reader here would be the same mistake with better constants.

// ===========================================================================
// tests
// ===========================================================================
//
// The privilege cross-check below is the one that earns its keep: the stock
// Guest bitmap is a real server's bytes and the boxes it ticks were
// photographed in the vendor's own class editor, so it is an oracle
// independent of the table it checks. It is what caught two labels being one
// row out.

#[cfg(test)]
mod tests {
    use super::privileges::{bit, BITS};
    use super::*;
    use std::net::{TcpListener, TcpStream};

    // -- privileges ---------------------------------------------------------

    /// The eight boxes the vendor's editor ticks for the stock Guest class.
    const GUEST_TICKS: [&str; 8] = [
        "download",
        "upload",
        "join_chat",
        "send_chat",
        "send_messages",
        "view_news",
        "login",
        "use_any_name",
    ];

    fn granted_set(mask: &[u8; privileges::PERM_LEN]) -> BTreeSet<&'static str> {
        privileges::granted(mask).into_iter().collect()
    }

    #[test]
    fn guest_matches_the_editor() {
        let got = granted_set(&privileges::STOCK_GUEST);
        let want: BTreeSet<&str> = GUEST_TICKS.into_iter().collect();
        assert_eq!(got, want, "the table and the editor disagree");
    }

    #[test]
    fn a_class_only_gains_privileges() {
        let guest = granted_set(&privileges::STOCK_GUEST);
        let user = granted_set(&privileges::STOCK_USER);
        let admin = granted_set(&privileges::STOCK_ADMINISTRATOR);
        assert!(guest.is_subset(&user), "{:?}", &guest - &user);
        assert!(user.is_subset(&admin), "{:?}", &user - &admin);
    }

    #[test]
    fn an_unmapped_name_has_no_opinion() {
        // Deliberately bogus: the real name is "terminate_processes".
        assert_eq!(privileges::has(&privileges::ALL, "can_terminate_processes"), None);
        assert_eq!(privileges::has(&privileges::ALL, "broadcast"), None);
        assert_eq!(privileges::has(&privileges::ALL, "ban_users"), None);
        // ... and a mapped one does.
        assert_eq!(privileges::has(&privileges::ALL, "download"), Some(true));
    }

    #[test]
    fn every_mask_is_one_bit_and_round_trips() {
        for (name, _, _) in BITS {
            let m = privileges::mask_for(&[name]);
            assert_eq!(privileges::has(&m, name), Some(true), "{name}");
            let bits: u32 = m.iter().map(|b| b.count_ones()).sum();
            assert_eq!(bits, 1, "{name} sets more than one bit");
        }
        // 39 since `create_modify_chats` was measured (byte 4 bit 0x04, the
        // gate on 217/218/220/201 — `captures/rust16/g1-bits.txt`); it was 38
        // when `view_folder_access` was the newest. The count is asserted so
        // that adding a bit is a deliberate act with a measurement behind it,
        // not a side effect.
        assert_eq!(BITS.len(), 39);
    }

    #[test]
    fn the_named_constants_agree_with_the_table() {
        let named: [(&str, bit::Bit); 39] = [
            ("view_folder_access", bit::VIEW_FOLDER_ACCESS),
            ("download", bit::DOWNLOAD),
            ("upload", bit::UPLOAD),
            ("empty_trash", bit::EMPTY_TRASH),
            ("create_alias", bit::CREATE_ALIAS),
            ("move", bit::MOVE),
            ("rename", bit::RENAME),
            ("delete", bit::DELETE),
            ("join_chat", bit::JOIN_CHAT),
            ("send_chat", bit::SEND_CHAT),
            ("send_messages", bit::SEND_MESSAGES),
            ("create_private_chat", bit::CREATE_PRIVATE_CHAT),
            ("set_chat_topic", bit::SET_CHAT_TOPIC),
            ("join_chat_on_connect", bit::JOIN_CHAT_ON_CONNECT),
            ("create_modify_chats", bit::CREATE_MODIFY_CHATS),
            ("get_user_info", bit::GET_USER_INFO),
            ("disconnect_users", bit::DISCONNECT_USERS),
            ("cannot_be_disconnected", bit::CANNOT_BE_DISCONNECTED),
            ("view_accounts", bit::VIEW_ACCOUNTS),
            ("create_accounts", bit::CREATE_ACCOUNTS),
            ("modify_accounts", bit::MODIFY_ACCOUNTS),
            ("change_own_password", bit::CHANGE_OWN_PASSWORD),
            ("use_any_name", bit::USE_ANY_NAME),
            ("modify_server_settings", bit::MODIFY_SERVER_SETTINGS),
            ("dont_show_greeting", bit::DONT_SHOW_GREETING),
            ("view_server_history", bit::VIEW_SERVER_HISTORY),
            ("shutdown_server", bit::SHUTDOWN_SERVER),
            ("disable_encryption", bit::DISABLE_ENCRYPTION),
            ("view_display", bit::VIEW_DISPLAY),
            ("control_display", bit::CONTROL_DISPLAY),
            ("view_news", bit::VIEW_NEWS),
            ("post_news", bit::POST_NEWS),
            ("delete_news", bit::DELETE_NEWS),
            ("view_processes", bit::VIEW_PROCESSES),
            ("terminate_processes", bit::TERMINATE_PROCESSES),
            ("launch_programs", bit::LAUNCH_PROGRAMS),
            ("login", bit::LOGIN),
            ("color_overrides_class", bit::COLOR_OVERRIDES_CLASS),
            ("protected_account", bit::PROTECTED_ACCOUNT),
        ];
        for (name, at) in named {
            let m = privileges::mask_for(&[name]);
            assert!(privileges::has_bit(&m, at), "bit::{name} is in the wrong place");
        }
    }

    #[test]
    fn the_behavioural_findings_stay_put() {
        // Established by behaviour against a real server, not by reading the
        // editor, and the two methods agreeing on Create/Modify Accounts is
        // what makes the neighbouring Change Own Password credible (§7.5).
        assert_eq!(bit::GET_USER_INFO, (5, 0x80));
        assert_eq!(bit::DISCONNECT_USERS, (5, 0x40));
        assert_eq!(bit::CANNOT_BE_DISCONNECTED, (5, 0x20));
        assert_eq!(bit::PROTECTED_ACCOUNT, (0, 0x80));
        // Measured by the same method, one account per bit against a stock
        // 1.620: this one and no other opens 217, 218, 220 and 201
        // (`captures/rust16/g1-bits.txt`).
        assert_eq!(bit::CREATE_MODIFY_CHATS, (4, 0x04));
        // And the stock classes agree from the other direction, which is the
        // cross-check that caught two wrong labels the last time: byte 4 is
        // 0xf4 in Administrator — the bit is set — and 0xf0 in User and 0x80
        // in Guest, neither of which has it. So a stock User cannot create a
        // room, which is what the vendor's own class editor shows.
        assert_eq!(privileges::STOCK_ADMINISTRATOR[4] & 0x04, 0x04);
        assert_eq!(privileges::STOCK_USER[4] & 0x04, 0);
        assert_eq!(privileges::STOCK_GUEST[4] & 0x04, 0);
        // The two neighbours a reader would have reached for instead are set
        // in stock User, so a gate misplaced onto either would have let every
        // ordinary account create and delete rooms.
        assert_eq!(privileges::STOCK_USER[4] & 0x20, 0x20, "create_private_chat");
        assert_eq!(privileges::STOCK_USER[4] & 0x10, 0x10, "set_chat_topic");
        // The three tests in the vendor's 150 handler land on this bitmap with
        // byte 0 at +0x44: actor+0x49 & 0x40, target+0x49 & 0x20, actor+0x44 &
        // 0x80. Byte 5 is +0x49 and byte 0 is +0x44, three ways over.
        assert_eq!(bit::DISCONNECT_USERS.0 + 0x44, 0x49);
        // Can Ban Users is deliberately absent from the named table.
        assert!(BITS.iter().all(|(n, _, _)| *n != "ban_users"));
        assert_eq!(bit::BAN_USERS, (5, 0x10));
        // ... and the vendor's stock Administrator is the only class that has
        // it, which is why gating on it costs nothing an operator would notice.
        assert!(privileges::has_bit(&privileges::STOCK_ADMINISTRATOR, bit::BAN_USERS));
        assert!(!privileges::has_bit(&privileges::STOCK_USER, bit::BAN_USERS));
    }

    #[test]
    fn a_short_mask_is_a_definite_no_and_not_a_panic() {
        assert_eq!(privileges::has(&[], "view_processes"), Some(false));
        assert_eq!(privileges::has(&[0xff; 4], "view_processes"), Some(false));
    }

    // -- the three different access conventions -----------------------------

    #[test]
    fn chat_masks_put_class_zero_at_bit_31() {
        assert!(class_allowed(1 << 31, 0));
        assert!(!class_allowed(1 << 31, 1));
        assert!(class_allowed(1 << 30, 1));
        assert!(class_allowed(FULL_ACCESS, 31));
        // No slot past 32, and no wrap: `1 << (31 - 32)` would be a panic in
        // debug and the wrong class in release.
        assert!(!class_allowed(FULL_ACCESS, 32));
        assert!(!class_allowed(FULL_ACCESS, 255));
    }

    #[test]
    fn a_newsgroup_mask_is_a_chat_mask_and_class_zero_is_bit_31() {
        // §7.6: one convention, not two. The vendor client's *New Newsgroup*
        // dialog set to *Administrator: Read, Post* sends `80000000` in both
        // masks. The superseded 8-byte reading decoded that first byte as
        // class 7 and took the post mask from `+0x20` — the client's zeros —
        // so the administrator who had just created a group could neither
        // read it nor post to it.
        assert_eq!(NEWS_POST_ADMIN_ONLY, ADMIN_ONLY_ACCESS);
        assert_eq!(NEWS_READ_ALL, FULL_ACCESS);

        let mut g = Newsgroup::new(1, "General", "");
        g.post_mask = 0x8000_0000; // what the dialog puts on the wire
        assert!(Newsgroup::allows(g.post_mask, 0), "the creator may post");
        assert!(!Newsgroup::allows(g.post_mask, 7), "class 7 was the bug");
        assert!(!Newsgroup::allows(g.post_mask, 1));
        // One rule, one implementation: the group asks `class_allowed` the
        // same question a chat room does.
        assert_eq!(
            Newsgroup::allows(g.post_mask, 0),
            class_allowed(g.post_mask, 0)
        );
        // Thirty-two classes, because the field is a `u32be` and not eight
        // bytes. 63 used to answer yes here, for a class that has no slot.
        assert!(Newsgroup::allows(NEWS_READ_ALL, 31));
        assert!(!Newsgroup::allows(NEWS_READ_ALL, 32));
        assert!(!Newsgroup::allows(NEWS_READ_ALL, 63));
    }

    #[test]
    fn folder_privileges_are_bits_31_down_to_17() {
        let all: Vec<&str> = privileges::FOLDER_PRIVILEGES.to_vec();
        assert_eq!(privileges::folder_privilege_mask(&all), 0xfffe_0000);
        assert_eq!(privileges::folder_privilege_mask(&all), privileges::FOLDER_ALL);
        assert_eq!(privileges::folder_privilege_mask(&["see_folder"]), 1 << 31);
        // DB's stored User mask from a real server. It is a drop box precisely
        // because see_folder_content is absent.
        let db = privileges::decode_folder_privileges(0x9d40_0000);
        assert!(db.contains(&"see_folder"));
        assert!(!db.contains(&"see_folder_content"));
        assert!(db.contains(&"create_files"));
        assert!(db.contains(&"create_folders"));
        assert!(db.contains(&"move_in"));
        assert!(db.contains(&"alias_in"));
        assert!(db.contains(&"duplicate_in"));
        assert_eq!(privileges::folder_privilege_mask(&["no such privilege"]), 0);
        assert!(!privileges::folder_allows(0xffff_ffff, "no such privilege"));
    }

    // -- records ------------------------------------------------------------

    #[test]
    fn chat_user_is_twelve_bytes() {
        // §6.10 CONFIRMED: 00000001 00000002 00000000. The Python sends eight
        // and the vendor client tolerates it, which is how it stayed wrong.
        let b = records::build_chat_user(1, 2);
        assert_eq!(
            b,
            [0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 0],
            "205/206 is twelve bytes"
        );
    }

    #[test]
    fn user_info_puts_the_five_strings_where_they_belong() {
        let b = records::build_user_info(&records::UserInfo {
            user_id: 7,
            address: "127.0.0.1:47604",
            nickname: "nick",
            realname: "a real name",
            login: "login",
            class_name: "Administrator",
            connected: 0x1234,
            last_active: 0x5678,
        });
        assert_eq!(messages::be32(&b, 0x00), Some(7));
        assert_eq!(messages::be64(&b, 0x08), Some(0x1234));
        assert_eq!(messages::be64(&b, 0x18), Some(0x5678));
        assert_eq!(b[0x3b], 15); // address
        assert_eq!(b[0x3d], 4); // nickname
        assert_eq!(b[0x3f], 11); // real name
        assert_eq!(b[0x40], 5); // login
        assert_eq!(b[0x41], 13); // class name
        assert_eq!(&b[0x44..0x44 + 15], b"127.0.0.1:47604");
        assert_eq!(b.len(), round4(0x44 + 15 + 4 + 11 + 5 + 13));
    }

    #[test]
    fn broadcast_uses_a_28_byte_header_and_154_a_16_byte_one() {
        let out = records::build_broadcast(3, "hello");
        assert_eq!(out.len(), 28 + 5);
        assert_eq!(&out[28..], b"hello");
        // Reading the 155 back with 154's header is what leaves twelve NULs in
        // front of the text.
        assert_eq!(records::parse_broadcast(&out), "\0".repeat(12) + "hello");
    }

    /// Was `the_chat_spec_refuses_a_lying_length`, asserting the same four
    /// refusals against `records::parse_chat_spec`. That parser is gone —
    /// the 217/220 record is `kdx_net::messages::parse_chat_info` now, so that
    /// this server and this project's client cannot disagree about it — and
    /// the assertions are unchanged, retargeted at the survivor. A stock
    /// server answers `1/2` to every one of these
    /// (`captures/rust16/g2-scope.txt` §4).
    #[test]
    fn the_chat_record_refuses_a_lying_length() {
        let mut good = vec![0u8; 0x30];
        good[0x2a] = 4;
        good[0x2b] = 2;
        good.extend_from_slice(b"roomhi");
        let spec = messages::parse_chat_info(&good).expect("well-formed");
        assert_eq!(spec.name, "room");
        assert_eq!(spec.description, "hi");

        let mut bad = vec![0u8; 0x30];
        bad[0x2a] = 255;
        assert!(messages::parse_chat_info(&bad).is_none());
        assert!(messages::parse_chat_info(&[]).is_none());
        assert!(messages::parse_chat_info(&[0u8; 0x2f]).is_none());
    }

    #[test]
    fn set_account_class_does_not_index_past_its_guard() {
        // The Python guards `len(body) > 0x30` and then reads body[0x34]: a
        // 0x31-byte payload is an IndexError, which its blanket handler turns
        // into a dropped connection (§6.4).
        for n in 0..0x38 {
            assert!(records::parse_set_account_class(&vec![0u8; n]).is_none(), "{n}");
        }
        let mut body = vec![0u8; 0x38];
        body[0x30] = 2;
        body[0x34] = 5;
        body[0x35] = 3; // the request's second length lives here, not at 0x36
        body[0x00] = 0x28;
        body.extend_from_slice(b"Guestbob");
        let got = records::parse_set_account_class(&body).expect("well-formed");
        assert_eq!(got.class_id, 2);
        assert_eq!(got.name, "Guest");
        assert_eq!(got.perms[0], 0x28);
    }

    #[test]
    fn a_masked_key_is_the_whole_thirty_two_bytes() {
        let mut rec = records::AccountRecord {
            perms: [0; 16],
            mask: [0; 16],
            master: records::MASKED_KEY_MARKER,
            class_id: privileges::USER_CLASS,
            login: "bob".into(),
            realname: String::new(),
            comments: String::new(),
            identifies: String::new(),
        };
        assert!(rec.master_is_placeholder());
        rec.master = [0u8; 32];
        assert!(rec.master_is_placeholder());
        // The 1-in-256 bug: a real key whose FIRST byte happens to be 0x01.
        // The Python treats this as the mask and silently keeps the old
        // password (§4.5).
        let mut real = [0x77u8; 32];
        real[0] = 0x01;
        rec.master = real;
        assert!(
            !rec.master_is_placeholder(),
            "a key is not the mask just because it starts with 0x01"
        );
    }

    #[test]
    fn the_account_record_refuses_an_overrun() {
        let mut a = Account::from_password("bob", b"secret", "Bob");
        a.comments = "on probation".into();
        a.modified_by = "admin".into();
        a.class_id = privileges::GUEST_CLASS;
        a.perms_mask = privileges::mask_for(&["login"]);
        let info = records::build_account_info(&a);
        assert_eq!(&info[0x20..0x40], &records::MASKED_KEY_MARKER);
        assert_eq!(info[0x76], privileges::GUEST_CLASS);

        // The 510 a client reads and the 511 it saves are the same record, so
        // everything must survive the round trip — including the override mask
        // and the comments, both of which this parser used to drop.
        let parsed = records::parse_account_record(&info).expect("round trip");
        assert_eq!(parsed.login, "bob");
        assert_eq!(parsed.realname, "Bob");
        assert_eq!(parsed.comments, "on probation");
        assert_eq!(parsed.identifies, "admin");
        assert_eq!(parsed.class_id, privileges::GUEST_CLASS);
        assert_eq!(parsed.perms, a.perms);
        assert_eq!(parsed.mask, a.perms_mask);
        assert!(parsed.master_is_placeholder());

        // A declared length past the payload is the vendor's `1/2`, and every
        // one of the four lengths can do it.
        for at in [0x7a, 0x7b, 0x7c, 0x7d] {
            let mut bad = vec![0u8; 0x80];
            bad[at] = 200;
            assert!(records::parse_account_record(&bad).is_none(), "{at:#x}");
        }
        assert!(records::parse_account_record(&[0u8; 0x7f]).is_none());
    }

    #[test]
    fn the_disconnect_request_needs_its_whole_message() {
        let mut body = vec![0u8; 0x18];
        body[0x03] = 5; // target 5
        body[0x0b] = 9; // ban 9 seconds
        body[0x11] = 0x01; // suppress the 151
        body[0x14] = 3;
        assert!(
            records::parse_disconnect_request(&body).is_none(),
            "0x18 + 3 bytes are required and only 0x18 are present"
        );
        body.extend_from_slice(b"bye");
        let r = records::parse_disconnect_request(&body).expect("well-formed");
        assert_eq!(r.target, 5);
        assert_eq!(r.ban_seconds, 9);
        assert!(r.suppress_message);
        assert_eq!(r.message, "bye");
        // A bare user id was silent in the first probe for exactly this reason.
        assert!(records::parse_disconnect_request(&[0, 0, 0, 5]).is_none());
    }

    #[test]
    fn a_private_message_needs_at_least_seventeen_bytes() {
        assert!(records::parse_private_message(&[0u8; 16]).is_none());
        let mut body = vec![0u8; 0x10];
        body[0x03] = 4;
        body.extend_from_slice("hi there".as_bytes());
        let (target, text) = records::parse_private_message(&body).expect("well-formed");
        assert_eq!(target, 4);
        assert_eq!(text, "hi there");
        let out = records::build_private_message(9, "hi there");
        assert_eq!(messages::be32(&out, 0), Some(9));
        assert_eq!(&out[0x10..], b"hi there");
    }

    #[test]
    fn the_invite_count_sizes_nothing() {
        // A u16be count of 65535 with a 0x10-byte payload must not allocate
        // 65535 anything, and must not read past the end (§6.12).
        let mut body = vec![0u8; 0x10];
        body[0x09] = 0xff;
        body[0x08] = 0xff;
        let (_, ids) = messages::parse_chat_invite(&body).expect("header fits");
        assert!(ids.is_empty());
        body.extend_from_slice(&7u32.to_be_bytes());
        let (_, ids) = messages::parse_chat_invite(&body).expect("header fits");
        assert_eq!(ids, vec![7]);
    }

    /// Replaces `the_topic_length_is_sixteen_bits`, which asserted that a
    /// 300-byte topic round-tripped through `records::build_chat_topic` /
    /// `parse_set_topic` with a `u16be` 300 at `+0x0a`.
    ///
    /// **Both halves of that were wrong.** The length is a `u8` at `+0x0a`,
    /// not a `u16be`: the two readings cannot be told apart by any topic short
    /// enough to fit in a byte, because `+0x0b` is zero, and the 210 the
    /// request produces settles it — it carries two `u8` lengths at `+0x18`
    /// and `+0x19` in exactly that relationship to its bodies. And the builder
    /// under test was emitting the **request's** shape as a 210, which no
    /// vendor client can read. The measured codecs are in `kdx-net`; what this
    /// keeps is the property the old test was reaching for, that a topic too
    /// long for the field is capped rather than wrapped into a small one.
    #[test]
    fn a_topic_too_long_for_its_length_byte_is_capped() {
        let long = "x".repeat(300);
        let built = messages::build_set_chat_topic(2, &long);
        assert_eq!(built[0x0a], 255, "the length byte saturates, never wraps");
        let (id, back) = messages::parse_set_chat_topic(&built).expect("round trip");
        assert_eq!(id, 2);
        assert_eq!(back.len(), 255);
        assert!(long.starts_with(&back));
    }

    /// Replaces `the_connection_monitor_pads_to_eight`, which asserted a
    /// 4-byte preamble, lengths at `+0x5c` and padding to 8 — the reading that
    /// was **+4 on the record start and −4 on the length offset**, so it
    /// extracted every string correctly and was wrong anyway. That test could
    /// not have failed: it checked the two offsets under the same rule that
    /// produced them.
    #[test]
    fn a_143_record_is_0x68_and_the_walk_closes_exactly() {
        let rows = [records::MonitorRow {
            user_id: 1,
            task: 0,
            connected_at: 0x0000_03a2_7c79_5a21,
            last_active: 0x0000_03a2_7c79_5b00,
            nickname: "n",
            login: "l",
            class_name: "c",
            address: "127.0.0.1:1",
        }];
        let out = records::build_connection_monitor(&rows);
        assert_eq!(out.len() % 4, 0, "records pad to 4");
        assert_eq!(&out[0x00..0x04], &1u32.to_be_bytes(), "connection id at +0x00");
        assert_eq!(&out[0x04..0x08], &0u32.to_be_bytes(), "task at +0x04");
        assert_eq!(&out[0x08..0x10], &0x0000_03a2_7c79_5a21u64.to_be_bytes());
        assert_eq!(out[0x60], 1, "nickname length at +0x60");
        assert_eq!(out[0x63], 11, "address length at +0x63");
        assert_eq!(&out[0x68..0x69], b"n");
    }

    /// The property that actually separates the two readings, and the only one
    /// that does: a walk of the payload must land **exactly** on its end. The
    /// four-byte drift accumulates nowhere else, so it is invisible per record
    /// and unmistakable at the end.
    ///
    /// The string lengths here are chosen to be a *divergent* residue — the
    /// case every capture this project had taken happened to miss, and the case
    /// where the vendor client drew one row instead of five.
    #[test]
    fn the_old_143_reading_overruns_where_the_new_one_closes() {
        // Total string length 36: 36 % 8 == 4, which is exactly where the two
        // rules disagree. Under the old rule the walk gains four bytes a record
        // and never gives them back.
        let rows = [
            records::MonitorRow {
                user_id: 7,
                task: 0,
                connected_at: 1,
                last_active: 2,
                nickname: "abcdefgh",
                login: "ijklmnop",
                class_name: "qrstuvwx",
                address: "127.0.0.1:65000",
            },
            records::MonitorRow {
                user_id: 8,
                task: 0,
                connected_at: 3,
                last_active: 4,
                nickname: "abcdefgh",
                login: "ijklmnop",
                class_name: "qrstuvwx",
                address: "127.0.0.1:65000",
            },
        ];
        let out = records::build_connection_monitor(&rows);

        // Walk it the way a client does, and count what we find.
        let mut off = 0usize;
        let mut seen = Vec::new();
        while off + 0x68 <= out.len() {
            let total: usize = out[off + 0x60..off + 0x64].iter().map(|b| *b as usize).sum();
            let id = u32::from_be_bytes(out[off..off + 4].try_into().unwrap());
            seen.push(id);
            off += (0x68 + total + 3) & !3;
        }
        assert_eq!(seen, vec![7, 8], "both records are found");
        assert_eq!(off, out.len(), "and the walk ends exactly on the payload");

        // And the old rule does not: same bytes, +4 start, −4 length offset.
        let mut off = 4usize;
        let mut records_found = 0;
        while off + 0x64 <= out.len() {
            let total: usize = out[off + 0x5c..off + 0x60].iter().map(|b| *b as usize).sum();
            records_found += 1;
            off += (0x64 + total + 7) & !7;
        }
        assert_ne!(
            (records_found, off),
            (2, out.len()),
            "the superseded reading must NOT also close, or this test proves nothing"
        );
    }

    #[test]
    fn the_process_list_puts_the_command_first() {
        // The lengths are owner at +0x39 and command at +0x3a, but the bodies
        // are command then owner — opposite orders, and indistinguishable
        // while one of the two is empty.
        let out = records::build_process_list(&[("kdxd", "serving on 10700")]);
        assert_eq!(out[0x20 + 0x39], 4);
        assert_eq!(out[0x20 + 0x3a], 16);
        assert_eq!(&out[0x20 + 0x3c..0x20 + 0x3c + 16], b"serving on 10700");
        assert_eq!(&out[0x20 + 0x3c + 16..0x20 + 0x3c + 20], b"kdxd");
        assert_eq!((out.len() - 0x20) % 4, 0);
        assert_eq!(records::build_process_list(&[]).len(), 0x20);
    }

    #[test]
    fn the_folder_access_record_round_trips() {
        let items = stock_folder_access();
        let db = items.iter().find(|i| i.name == "DB").expect("stock DB item");
        let blob = records::build_folder_access_info(db);
        let back = records::parse_folder_access_record(&blob).expect("round trip");
        assert_eq!(back.name, "DB");
        assert_eq!(back.description, "Dropbox.");
        assert_eq!(back.class_privileges[0], db.class_privileges[0]);
        // **What makes a drop box a drop box is a fact about the ORDINARY
        // classes.** This asked class 0 and passed while every class shared one
        // mask; the vendor gives class 0 — the Administrator class — the whole
        // `0xfffe0000` in all three items, so asking it about a drop box now
        // answers "yes, it can read the contents", which is correct and is not
        // the property being tested. `captures/rust21/vendor-1104-DB.bin`.
        assert!(privileges::folder_allows(
            back.mask_for_class(privileges::ADMIN_CLASS),
            "see_folder_content"
        ));
        for class in [privileges::USER_CLASS, privileges::GUEST_CLASS, 11] {
            assert!(
                privileges::folder_allows(back.mask_for_class(class), "see_folder"),
                "a drop box is visible to class {class}"
            );
            assert!(
                !privileges::folder_allows(back.mask_for_class(class), "see_folder_content"),
                "and class {class} cannot read it back"
            );
        }
        assert!(records::parse_folder_access_record(&[0u8; 0xb7]).is_none());
    }

    /// The stock masks, checked against **the vendor's own 1104 frames**.
    ///
    /// `stock_folder_access` used to hold a reconstruction, and a reconstruction
    /// is exactly what the evidence standard says a test must not be asserted
    /// against: our builder and our reader agree on any shape at all, including
    /// a wrong one, and these were wrong in four ways for months. So this reads
    /// the bytes a fresh 1.620 server sent (`captures/rust21/`, captured with a
    /// 1103 per item) and requires our table to match them.
    ///
    /// `captures/` is gitignored and these four files are committed with
    /// `git add -f`; a missing one **skips** rather than failing, as
    /// `kdx-proto`'s capture test does, so a tree without them still builds.
    #[test]
    fn the_stock_masks_are_the_vendors_own_bytes() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../captures/rust21");
        let items = stock_folder_access();
        let mut checked = 0;
        for item in &items {
            let path = dir.join(format!("vendor-1104-{}.bin", item.name));
            let Ok(raw) = std::fs::read(&path) else {
                println!("SKIP {}: no capture at {}", item.name, path.display());
                continue;
            };
            let got = records::parse_folder_access_record(&raw)
                .unwrap_or_else(|| panic!("{} is a 1104 record", item.name));
            // **Re-encode and compare, not just parse.** Reading a record back
            // through its own length fields cannot notice anything AFTER them,
            // and what was after them was the 4-byte padding the vendor writes
            // and this builder did not. A parse-only check passed for a whole
            // slice with every 1104 two or three bytes short.
            assert_eq!(
                records::build_folder_access_info(&got),
                raw,
                "{}: our 1104 is not the vendor's byte for byte",
                item.name
            );
            assert_eq!(got.folder_id, item.folder_id, "{}: linked folder id", item.name);
            assert_eq!(got.description, item.description, "{}: description", item.name);
            for class in 0..32u8 {
                assert_eq!(
                    got.mask_for_class(class),
                    item.mask_for_class(class),
                    "{}: class {class} mask — ours 0x{:08x}, the vendor's 0x{:08x}",
                    item.name,
                    item.mask_for_class(class),
                    got.mask_for_class(class),
                );
            }
            checked += 1;
        }
        if checked > 0 {
            assert_eq!(checked, 3, "all three stock items, or none of them");
            // The three facts the table is FOR, restated as assertions so that
            // a future edit cannot quietly lose them.
            let by = |n: &str| items.iter().find(|i| i.name == n).expect(n).clone();
            assert_eq!(
                by("[Default]").mask_for_class(privileges::ADMIN_CLASS),
                privileges::FOLDER_ALL,
                "class 0 holds every privilege — the bit this port had wrong"
            );
            for name in ["[Default]", "UL", "DB"] {
                for denied in ["delete_items", "rename_items", "move_out"] {
                    assert!(
                        !privileges::folder_allows(by(name).mask_for_class(privileges::USER_CLASS), denied),
                        "{name} must not grant {denied} to an ordinary class"
                    );
                }
            }
            assert!(privileges::folder_allows(
                by("[Default]").mask_for_class(privileges::USER_CLASS),
                "alias_out"
            ));
            assert!(!privileges::folder_allows(
                by("[Default]").mask_for_class(privileges::USER_CLASS),
                "alias_in"
            ));
        }
    }

    #[test]
    fn the_stock_items_carry_the_vendors_folder_ids() {
        // §6.3 `CONFIRMED`: the client draws a folder's icon straight from the
        // 401's `+0x30`, which is the §7.8 item's linked folder id. These used
        // to be 1 and 2 — invented from the items' order — and the vendor
        // client drew `Uploads` as a stop sign and `Admin Dropbox` as a speech
        // bubble. The vendor's own 1107 returns `UL → 0x2b`, `DB → 0x2c`.
        let items = stock_folder_access();
        let id_of = |name: &str| {
            items.iter().find(|i| i.name == name).map(|i| i.folder_id)
        };
        assert_eq!(id_of("UL"), Some(0x2b));
        assert_eq!(id_of("DB"), Some(0x2c));
        // `[Default]` names no folder, so no 401 record ever carries its id and
        // §6.3's 0 already means "no §7.8 item".
        assert_eq!(id_of("[Default]"), Some(0));
        // Both fit §6.3's `u16be` field, which is what `Tree::top_id` narrows
        // to; an id past 16 bits is reported there as "no item" instead.
        assert!(items.iter().all(|i| u16::try_from(i.folder_id).is_ok()));
    }

    // -- news ---------------------------------------------------------------

    #[test]
    fn message_ids_are_never_reused() {
        let mut b = Board::new();
        let gid = b.add_group("General".into(), "chat".into(), None).expect("room");
        let one = b.post(gid, post("a", "first")).expect("posted");
        let two = b.post(gid, post("b", "second")).expect("posted");
        // A fresh group's first post is 2 on a stock server, not 1 — see
        // `FIRST_MESSAGE_ID` for the three groups that say so.
        assert_eq!((one, two), (FIRST_MESSAGE_ID, FIRST_MESSAGE_ID + 1));
        assert!(b.delete_message(gid, two));
        let three = b.post(gid, post("c", "third")).expect("posted");
        assert_eq!(three, two + 1, "an id that has been used never comes back");
    }

    /// A store written before [`FIRST_MESSAGE_ID`] existed holds groups whose
    /// posts start at 1, and restoring one must not hand an id out twice.
    #[test]
    fn restoring_an_older_store_does_not_reuse_a_message_id() {
        let mut old = Newsgroup::new(1, "General", "");
        old.next_id = 3;
        for id in 1..=2 {
            old.messages.push(Post {
                id,
                group_id: 1,
                timestamp: 0,
                from: "nick".into(),
                login: "login".into(),
                title: format!("t{id}"),
                body: String::new(),
            });
        }
        let b = Board::from_state(BoardState {
            next_group: 2,
            groups: vec![old],
        });
        let g = b.group(1).expect("restored");
        assert_eq!(
            g.next_id, 3,
            "the floor must not step back over ids the store already used"
        );
    }

    /// `+0x08` of a 608 record is the group, and the same four bytes the
    /// header opens with. Nine captures said "the constant 1" and every one of
    /// them came from group id 1.
    #[test]
    fn every_608_record_names_its_group_at_plus_08() {
        let mut b = Board::new();
        // Groups 1 and 2 exist so the group under test is not id 1, where a
        // constant 1 and the group id are indistinguishable — which is the
        // whole reason this assertion is worth making.
        b.add_group("one".into(), String::new(), None).expect("room");
        let gid = b.add_group("two".into(), String::new(), None).expect("room");
        assert_ne!(gid, 1);
        b.post(gid, post("a", "first")).expect("posted");
        b.post(gid, post("b", "second")).expect("posted");

        let payload = b.news_messages_payload(gid).expect("the group is there");
        assert_eq!(messages::be32(&payload, 0x00), Some(gid), "608 header +0x00");
        assert_eq!(messages::be32(&payload, 0x0c), Some(2), "608 header count");
        let walk = news::parse_news_messages(&payload);
        assert_eq!(walk.desync, None, "the walk must consume the payload exactly");
        assert_eq!(walk.messages.len(), 2);
        for m in &walk.messages {
            assert_eq!(m.group_id, gid, "record +0x08 is the group, not a constant");
        }
    }

    /// `CONFIRMED` against vendor bytes — the 610 payload is **the bare
    /// record**, and these are a stock `KDXServer.lexe`'s own 76 bytes for a
    /// post whose fields are reproduced below
    /// (`captures/rust5/probe610.txt`). Ours was 92: the same record behind a
    /// 0x10-byte 608 header, with a constant 1 where the group id belongs.
    ///
    /// This is a golden vector and not a round trip on purpose. A test that
    /// parses back what this server built would have passed against the old
    /// shape too — both ends shared one wrong builder — and that is exactly
    /// how the shape survived to reach a client.
    #[test]
    fn a_610_payload_is_the_vendors_bare_record() {
        const VENDOR_610: [u8; 76] = [
            0x00, 0x00, 0x03, 0xa2, 0x7b, 0xe2, 0x98, 0x45, // +0x00 timestamp
            0x00, 0x00, 0x00, 0x02, // +0x08 group id — the group, not 1
            0x00, 0x00, 0x00, 0x06, // +0x0c message id
            0x00, 0x00, 0x00, 0x00, // +0x10
            0x00, 0x00, 0x00, 0x00, // +0x14
            0x00, 0x0d, 0x00, 0x00, // +0x18 body length, u16be
            0x08, 0x05, 0x10, 0x00, // +0x1c from / login / title lengths
            b'p', b'r', b'o', b'b', b'e', b'6', b'1', b'0', // from
            b'a', b'd', b'm', b'i', b'n', // login
            b'p', b'r', b'o', b'b', b'e', b'6', b'1', b'0', b' ', b's', b'u', b'b', b'j', b'e',
            b'c', b't', // title
            b'p', b'r', b'o', b'b', b'e', b'6', b'1', b'0', b' ', b'b', b'o', b'd', b'y', // body
            0x00, 0x00, // pad to 4
        ];
        let mut b = Board::new();
        b.add_group("one".into(), String::new(), None).expect("room");
        let gid = b.add_group("Vendor News".into(), String::new(), None).expect("room");
        assert_eq!(gid, 2, "the capture's group id");
        // The vendor's post is id 6 and ids start at FIRST_MESSAGE_ID, so the
        // capture's group held four posts before it — which is the same
        // arithmetic the capture shows from the other side: the vendor's
        // count for these six is 5 and ours was 6.
        for i in 0..4 {
            b.post(gid, post(&format!("filler{i}"), "")).expect("posted");
        }
        let mut p = post("probe610 subject", "probe610 body");
        p.from = "probe610".into();
        p.login = "admin".into();
        p.timestamp = 0x0000_03a2_7be2_9845;
        let mid = b.post(gid, p).expect("posted");
        assert_eq!(mid, 6, "the capture's message id");

        let payload = b.news_message_payload(gid, mid).expect("the post is there");
        assert_eq!(
            payload.len(),
            VENDOR_610.len(),
            "a 610 is the record alone: no 0x10 608 header in front of it"
        );
        assert_eq!(payload, VENDOR_610, "byte for byte against a stock server");
    }

    #[test]
    fn the_administrator_is_exempt_from_a_groups_masks_but_nobody_else_is() {
        // The vendor client's Edit Newsgroup dialog offers *No Access* on the
        // Administrator row, and picking it sends exactly these two masks --
        // bit 31 clear, so class 0 is excluded. A stock server ignores that for
        // the administrator; honouring it literally locked an operator out of a
        // group with no way back, because the 602 that reopens the dialog was
        // refused too.
        const VENDOR_NO_ACCESS_READ: u32 = 0x7fff_ffff;
        const VENDOR_NO_ACCESS_POST: u32 = 0x0000_0000;

        let mut b = Board::new();
        let gid = b.add_group("lockout".into(), String::new(), None).expect("room");
        let mut spec = NewsgroupInfo {
            group_id: gid,
            name: "lockout".into(),
            read_mask: VENDOR_NO_ACCESS_READ,
            post_mask: VENDOR_NO_ACCESS_POST,
            ..NewsgroupInfo::default()
        };
        assert!(b.set_group(gid, &spec), "the group is there to edit");

        // The exemption.
        assert!(b.may_read(gid, privileges::ADMIN_CLASS), "607 must still answer");
        assert!(b.may_post(gid, privileges::ADMIN_CLASS), "611 must still be allowed");

        // The control, and the point of the test: the exemption must not be
        // "ignore the masks". The post mask here is zero, so every class but
        // the exempt one must still be refused -- otherwise this function would
        // have quietly turned a per-group ACL into decoration.
        //
        // The read mask is the other half of the same lesson, and it caught a
        // mistake in this very test: `7fffffff` clears only bit 31, so classes
        // 1..=31 keep their read access. That is what the dialog means by "No
        // Access" on the *Administrator* row, and a test asserting they are all
        // refused would have been asserting the vendor's dialog is broken.
        for class in [privileges::USER_CLASS, privileges::GUEST_CLASS, 7, 31] {
            assert!(
                b.may_read(gid, class),
                "read mask {VENDOR_NO_ACCESS_READ:08x} names class {class}: bit 31 is the only one clear"
            );
            assert!(
                !b.may_post(gid, class),
                "class {class} must still be refused by post mask {VENDOR_NO_ACCESS_POST:08x}"
            );
        }

        // And the exemption is not what grants an ordinary class access when
        // the mask *does* name it -- otherwise the test above could pass with
        // the masks read backwards.
        spec.read_mask = 1u32 << (31 - u32::from(privileges::USER_CLASS));
        assert!(b.set_group(gid, &spec), "edited again");
        assert!(b.may_read(gid, privileges::USER_CLASS), "the mask names class 1");
        assert!(!b.may_read(gid, privileges::GUEST_CLASS), "it does not name class 2");
        assert!(b.may_read(gid, privileges::ADMIN_CLASS), "class 0 is exempt regardless");
    }

    #[test]
    fn a_group_id_is_not_an_index() {
        let mut b = Board::new();
        let one = b.add_group("A".into(), String::new(), None).expect("room");
        let two = b.add_group("B".into(), String::new(), None).expect("room");
        assert!(b.delete_group(one));
        let three = b.add_group("C".into(), String::new(), None).expect("room");
        assert_eq!((one, two, three), (1, 2, 3));
    }

    #[test]
    fn the_archive_is_trimmed() {
        let mut b = Board::new();
        let gid = b.add_group("General".into(), String::new(), None).expect("room");
        if let Some(g) = b.group_mut(gid) {
            g.archive_kb = 1; // 1 KiB
        }
        for i in 0..40 {
            b.post(gid, post(&format!("t{i}"), &"x".repeat(100)));
        }
        let g = b.group(gid).expect("group");
        let total: usize = g.messages.iter().map(|p| p.wire_len()).sum();
        assert!(total <= 1024, "{total} bytes is past the 1 KiB archive");
        assert!(!g.messages.is_empty());
        // The newest survives; the oldest are the ones dropped.
        assert_eq!(g.messages.last().map(|p| p.title.as_str()), Some("t39"));
    }

    #[test]
    fn a_post_is_capped_on_the_way_in() {
        let mut b = Board::new();
        let gid = b.add_group("G".into(), String::new(), None).expect("room");
        if let Some(g) = b.group_mut(gid) {
            g.archive_kb = ARCHIVE_MAX_KB;
        }
        let mid = b
            .post(gid, post(&"t".repeat(500), &"b".repeat(100_000)))
            .expect("posted");
        let m = b.message(gid, mid).expect("stored");
        assert_eq!(m.title.len(), TITLE_MAX);
        assert_eq!(m.body.len(), BODY_MAX);
    }

    #[test]
    fn newsgroup_info_is_the_0x40_record_and_not_the_606_shape() {
        // §5.1, the most serious disagreement with the Python: its 603 builds
        // the 606 list record and its strings land on top of the read bitmap.
        let mut g = Newsgroup::new(4, "General", "everything else");
        // Classes 0, 1 and 2 read; class 0 posts. Bits 31, 30, 29 (§7.6).
        g.read_mask = 0b111 << 29;
        g.post_mask = NEWS_POST_ADMIN_ONLY;
        g.archive_kb = 4464; // clamped on the way out, as a real server does
        let blob = news::build_newsgroup_info(&g.info());
        let back = news::parse_newsgroup_info(&blob).expect("round trip");
        assert_eq!(back.group_id, 4);
        assert_eq!(back.name, "General");
        assert_eq!(back.description, "everything else");
        assert_eq!(back.read_mask, 0b111 << 29);
        assert_eq!(
            back.post_mask, NEWS_POST_ADMIN_ONLY,
            "read at +0x18 and post at +0x1c are two words, not one bitmap"
        );
        assert_eq!(back.archive_kb, ARCHIVE_MAX_KB);
        assert!(blob.len() >= 0x40);
    }

    #[test]
    fn a_groups_timestamp_is_its_newest_posts_and_its_count_is_derived() {
        // §7.6, measured against a stock vendor server and reproduced here so
        // the eight bytes cannot drift back to `kdx_now()`: a group just
        // created reads `00`x8 at 606 `+0x00` and 603 `+0x10`; the first 611
        // moves both to that post's own stamp; a 604 does not move them; and
        // deleting the newest post does not move them back.
        let mut b = Board::new();
        let gid = b.add_group("TS Probe".into(), "timestamp probe".into(), None).expect("room");
        assert_eq!(b.group(gid).expect("group").timestamp, 0, "no posts, no timestamp");
        assert_eq!(b.group(gid).expect("group").info().unknown_30, 0);
        assert_eq!(b.group(gid).expect("group").wire_record().timestamp, 0);

        let mut first = post("one", "body");
        first.timestamp = 0x0000_03a2_7ac9_2df2;
        b.post(gid, first);
        assert_eq!(
            b.group(gid).expect("group").timestamp,
            0x0000_03a2_7ac9_2df2,
            "the accepted post's own stamp, not the clock"
        );
        assert_eq!(b.group(gid).expect("group").info().unknown_30, 1);

        let mut second = post("two", "body");
        second.timestamp = 0x0000_03a2_7ad2_a089;
        let newest = b.post(gid, second).expect("posted");
        assert_eq!(b.group(gid).expect("group").timestamp, 0x0000_03a2_7ad2_a089);
        assert_eq!(b.group(gid).expect("group").info().unknown_30, 2);
        // One number in two records (§7.6).
        assert_eq!(
            b.group(gid).expect("group").info().timestamp,
            b.group(gid).expect("group").wire_record().timestamp
        );

        // A 604 rewrites everything else and leaves the stamp alone.
        let mut spec = b.group(gid).expect("group").info();
        spec.name = "TS Probe Renamed".into();
        spec.archive_kb = 60;
        assert!(b.set_group(gid, &spec));
        assert_eq!(b.group(gid).expect("group").name, "TS Probe Renamed");
        assert_eq!(
            b.group(gid).expect("group").timestamp,
            0x0000_03a2_7ad2_a089,
            "a 604 does not move the timestamp"
        );

        // Deleting the newest post leaves it where it was: a high water mark.
        assert!(b.delete_message(gid, newest));
        assert_eq!(
            b.group(gid).expect("group").timestamp,
            0x0000_03a2_7ad2_a089,
            "the vendor does not recompute it after a delete"
        );
        assert_eq!(b.group(gid).expect("group").info().unknown_30, 1, "the count does follow");
    }

    #[test]
    fn a_group_that_forbids_a_class_still_acknowledges() {
        // §4.14: the vendor answers 611 with 613 and then drops the message.
        // That is an authorisation outcome, not a format error.
        let mut b = Board::new();
        let gid = b.add_group("G".into(), String::new(), None).expect("room");
        assert!(b.may_post(gid, 0));
        assert!(!b.may_post(gid, 2));
        assert!(b.may_read(gid, 2));
        assert!(!b.may_post(99, 0), "an absent group permits nothing");
    }

    #[test]
    fn the_board_refuses_to_grow_without_bound() {
        let mut b = Board::new();
        for i in 0..MAX_NEWSGROUPS {
            assert!(b.add_group(format!("g{i}"), String::new(), None).is_some());
        }
        assert!(b.add_group("one too many".into(), String::new(), None).is_none());
    }

    fn post(title: &str, body: &str) -> Post {
        Post {
            id: 0,
            group_id: 0,
            timestamp: 0,
            from: "nick".into(),
            login: "login".into(),
            title: title.into(),
            body: body.into(),
        }
    }

    // -- State --------------------------------------------------------------

    /// A connected socket pair. The listener is dropped, which is fine: the
    /// accepted end stays open for the life of the test.
    fn socket_pair() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").expect("a loopback port");
        let addr = l.local_addr().expect("bound");
        let client = TcpStream::connect(addr).expect("connect");
        let (server, _) = l.accept().expect("accept");
        (client, server)
    }

    fn entry(id: UserId, login: &str, class_id: ClassId, perms: [u8; 16]) -> (UserEntry, TcpStream) {
        let (a, b) = socket_pair();
        let addr = a.peer_addr().expect("peer");
        let ek = kdx_proto::key_for_password(b"secret");
        let handle = Handle::new(id, addr, ek, 100, a, DEFAULT_MAX_PAYLOAD);
        let e = UserEntry {
            handle,
            login: login.to_string(),
            name: login.to_string(),
            status: String::new(),
            extra: String::new(),
            foreground: DEFAULT_FOREGROUND,
            background: DEFAULT_BACKGROUND,
            icon: None,
            dcc_port: 0,
            connected_at: kdx_now(),
            last_active: kdx_now(),
            chats: BTreeSet::new(),
            transfer_key: [0; 32],
            perms,
            class_id,
            is_owner: false,
        };
        (e, b)
    }

    #[test]
    fn admit_builds_the_user_list_including_the_new_user() {
        // §4.2: the Python builds the 101 from the table plus itself and only
        // then inserts, so a login landing in that window is missing from our
        // list AND misses our 103.
        let s = State::in_memory(ServerConfig::default());
        let (e1, _k1) = entry(1, "alice", 1, privileges::STOCK_USER);
        let (id, payload) = s.admit(e1).expect("admitted");
        assert_eq!(id, 1);
        let list = messages::parse_user_list(&payload);
        assert_eq!(list.desync, None);
        assert_eq!(list.users.len(), 1);

        let (e2, _k2) = entry(2, "bob", 1, privileges::STOCK_USER);
        let (_, payload) = s.admit(e2).expect("admitted");
        let list = messages::parse_user_list(&payload);
        assert_eq!(list.users.len(), 2, "the new user is in its own 101");
        assert_eq!(s.user_count(), 2);
        assert!(s.remove(1).is_some());
        assert_eq!(s.user_count(), 1);
    }

    #[test]
    fn ids_are_reserved_without_reuse_and_the_table_is_capped() {
        let s = State::in_memory(ServerConfig {
            max_users: 2,
            ..Default::default()
        });
        assert_eq!(s.reserve_user_id(), Ok(1));
        assert_eq!(s.reserve_user_id(), Ok(2));
        let (e1, _k1) = entry(1, "a", 1, privileges::STOCK_USER);
        let (e2, _k2) = entry(2, "b", 1, privileges::STOCK_USER);
        s.admit(e1).expect("admitted");
        s.admit(e2).expect("admitted");
        let (e3, _k3) = entry(3, "c", 1, privileges::STOCK_USER);
        assert_eq!(s.admit(e3), Err(AdmitError::Full));
        assert_eq!(s.reserve_user_id(), Err(AdmitError::Full));
    }

    #[test]
    fn joining_refuses_an_unknown_room_and_caps_the_set() {
        // §6.2: `on_202` adds the id before any check, and `chat_name`'s
        // "Chat %d" fallback makes the missing room look real.
        let s = State::in_memory(ServerConfig {
            max_chats_per_user: 2,
            ..Default::default()
        });
        let (e, _k) = entry(1, "a", 1, privileges::STOCK_USER);
        s.admit(e).expect("admitted");
        assert_eq!(s.join_chat(1, 999_999), Err(ChatError::NoSuchChat));
        assert!(s.join_chat(1, PUBLIC_CHAT).is_ok());
        assert!(s.join_chat(1, 2).is_ok());
        assert_eq!(s.join_chat(1, 3), Err(ChatError::TooManyChats));
        // Re-joining a room already held is not a new slot.
        assert!(s.join_chat(1, PUBLIC_CHAT).is_ok());
        assert_eq!(s.chat_members(PUBLIC_CHAT), vec![1]);
        assert!(s.leave_chat(1, PUBLIC_CHAT));
        assert!(s.chat_members(PUBLIC_CHAT).is_empty());
    }

    #[test]
    fn membership_is_only_what_joining_put_there() {
        // The invariant the session loop's 207 gate rests on. The room's §7.6
        // send mask says which *classes* may speak and the account bitmap says
        // whether this user may speak at all; neither asks whether the speaker
        // ever joined, so `UserEntry::chats` is the whole of that answer — and
        // for a 216 private chat, whose three masks are `FULL_ACCESS` by
        // construction, it is the *only* answer.
        //
        // If anything in this module ever seeds a room here — Public Chat, to
        // save the session loop a 202, is the tempting one — the gate widens
        // and nothing else says so.
        let s = State::in_memory(ServerConfig::default());
        let (e, _k) = entry(1, "a", privileges::USER_CLASS, privileges::STOCK_USER);
        s.admit(e).expect("admitted");

        let member = |id: ChatId| {
            s.with_user(1, |u| u.chats.contains(&id))
                .expect("still connected")
        };
        // `admit` stored the (empty) set it was handed and added nothing.
        assert!(!member(PUBLIC_CHAT), "admit does not join anyone to anything");
        assert!(!member(2));

        assert!(s.join_chat(1, 2).is_ok());
        assert!(member(2));
        assert!(!member(PUBLIC_CHAT), "joining one room is not joining another");
        assert_eq!(s.chat_members(2), vec![1], "and it is the set a 208 goes to");

        assert!(s.leave_chat(1, 2));
        assert!(!member(2));
        // A room that does not exist was never joined either.
        assert!(!member(999_999));
    }

    #[test]
    fn a_class_outside_the_read_mask_cannot_join() {
        // §5.5: the Python never checks read_mask on 202 at all.
        let s = State::in_memory(ServerConfig::default());
        let id = s
            .create_chat(Chat {
            read_mask: 1 << 31, // class 0 only
            ..Chat::new(0, "Admins", "")
        })
            .expect("room to spare");
        let (e, _k) = entry(1, "a", 2, privileges::STOCK_GUEST);
        s.admit(e).expect("admitted");
        assert_eq!(s.join_chat(1, id), Err(ChatError::Denied));
    }

    #[test]
    fn the_admin_lounge_is_not_open_to_everyone() {
        // §6.8 records the three stock rooms and their descriptions but not
        // their masks. All three were built with `Chat::new`, so the room that
        // says "For the administrators only!" was readable and speakable by
        // every class — the one default an operator reads, believes and never
        // checks.
        let s = State::in_memory(ServerConfig::default());
        let (guest, _k) = entry(1, "guest", privileges::GUEST_CLASS, privileges::STOCK_GUEST);
        s.admit(guest).expect("admitted");
        let (root, _k2) = entry(2, "root", privileges::ADMIN_CLASS, privileges::ALL);
        s.admit(root).expect("admitted");

        assert_eq!(s.join_chat(1, 3), Err(ChatError::Denied));
        assert!(s.join_chat(2, 3).is_ok());
        let lounge = s.chat(3).expect("stock room");
        assert_eq!(lounge.send_mask, ADMIN_ONLY_ACCESS);
        assert_eq!(lounge.topic_mask, ADMIN_ONLY_ACCESS);

        // The other two stay open, and nothing about `Chat::new` moved.
        assert!(s.join_chat(1, PUBLIC_CHAT).is_ok());
        assert!(s.join_chat(1, 2).is_ok());
        assert_eq!(Chat::new(9, "x", "").read_mask, FULL_ACCESS);
    }

    #[test]
    fn the_stock_chats_are_the_vendors_three() {
        let s = State::in_memory(ServerConfig::default());
        let chats = s.public_chats();
        assert_eq!(chats.len(), 3);
        assert_eq!(chats[0].name, "Public Chat");
        assert_eq!(chats[0].description, "For all users");
        assert_eq!(chats[1].name, "Voice Chat");
        assert_eq!(chats[2].name, "Admin Lounge");
        assert_eq!(s.delete_chat(PUBLIC_CHAT), Err(ChatError::NotDeletable));
        assert!(s.delete_chat(3).is_ok());
        assert_eq!(s.public_chats().len(), 2);
        assert_eq!(s.chat_name(999), "Chat 999");
    }

    #[test]
    fn a_new_chat_id_is_not_sequential() {
        // §4.15: a 217-created room came back as 1993642396. Small sequential
        // ids are a fingerprint and collide with the stock 1/2/3 after a
        // delete-and-recreate.
        let s = State::in_memory(ServerConfig::default());
        let id = s.create_chat(Chat::new(0, "Somewhere", "")).expect("room to spare");
        assert!(id > 3);
        assert_ne!(id, s.next_chat_id());
        let private = s.create_private_chat(1).expect("room to spare");
        assert!(private.private);
        assert!(!s.public_chats().iter().any(|c| c.id == private.id));
    }

    #[test]
    fn the_reply_and_the_push_are_framed_differently() {
        // §8, the rule a server gets wrong invisibly. Decoded rather than
        // asserted on bytes, because the framing is what is being checked.
        let (a, mut b) = socket_pair();
        let addr = a.peer_addr().expect("peer");
        let ek = kdx_proto::key_for_password(b"secret");
        let h = Handle::new(1, addr, ek.clone(), 1000, a, DEFAULT_MAX_PAYLOAD);
        h.reply(101, b"reply", 0x3095_1825).expect("sent");
        h.push(103, b"push").expect("sent");
        drop(h);

        let mut wire = Vec::new();
        use std::io::Read;
        b.read_to_end(&mut wire).expect("read");
        let (hdr1, body1) = frame::decode(&ek, &wire[..32]).expect("first frame");
        assert_eq!(hdr1.field0, 0x3095_1825, "a reply echoes the reference");
        assert_eq!(hdr1.counter, 1, "and sets the counter to 1");
        assert_eq!(body1, b"reply");
        let (hdr2, body2) = frame::decode(&ek, &wire[32..]).expect("second frame");
        assert_eq!(hdr2.field0, 1001, "a push uses its own reference");
        assert_eq!(hdr2.counter, 0, "and leaves the counter 0");
        assert_eq!(body2, b"push");
    }

    #[test]
    fn a_reply_does_not_advance_the_counter() {
        let (a, mut b) = socket_pair();
        let addr = a.peer_addr().expect("peer");
        let ek = kdx_proto::key_for_password(b"secret");
        let h = Handle::new(1, addr, ek.clone(), 500, a, DEFAULT_MAX_PAYLOAD);
        h.reply(1, b"x", 42).expect("sent");
        h.reply(1, b"x", 43).expect("sent");
        h.push(1, b"x").expect("sent");
        drop(h);
        let mut wire = Vec::new();
        use std::io::Read;
        b.read_to_end(&mut wire).expect("read");
        let (hdr, _) = frame::decode(&ek, &wire[64..]).expect("third frame");
        assert_eq!(hdr.field0, 501, "field0 is a tag on a reply, not a counter");
    }

    #[test]
    fn a_payload_past_the_cap_is_refused_rather_than_truncated() {
        let (a, _b) = socket_pair();
        let addr = a.peer_addr().expect("peer");
        let ek = kdx_proto::key_for_password(b"secret");
        let h = Handle::new(1, addr, ek, 1, a, 16);
        assert!(matches!(
            h.push(101, &[0u8; 17]),
            Err(SendError::TooLarge(17))
        ));
        assert!(matches!(
            h.reply(101, &[0u8; 17], 5),
            Err(SendError::TooLarge(17))
        ));
    }

    #[test]
    fn a_dead_socket_does_not_stop_the_fan_out() {
        let s = State::in_memory(ServerConfig::default());
        let (e1, k1) = entry(1, "a", 1, privileges::STOCK_USER);
        let (e2, _k2) = entry(2, "b", 1, privileges::STOCK_USER);
        s.admit(e1).expect("admitted");
        s.admit(e2).expect("admitted");
        // Hang up on user 1 and give the stack a chance to notice.
        let _ = k1.shutdown(Shutdown::Both);
        drop(k1);
        // Whatever the socket does, the other recipient must still get it and
        // the call must not block or panic.
        let sent = s.push(Audience::All, 104, &messages::build_user_departed(9));
        assert!(sent >= 1);
    }

    /// FINDING F3: a peer that will not read must not delay anybody else.
    ///
    /// `State::push` used to `write_all` to every recipient in turn on the
    /// **speaker's** thread. [`WRITE_TIMEOUT`] is `SO_SNDTIMEO`, a bound on one
    /// `write` syscall rather than on one peer, so the speaker paid it once per
    /// stalled listener and more than once per frame. Measured on exactly this
    /// test, 64 fan-outs of 64 KiB to two peers, one of which reads nothing:
    ///
    /// | | elapsed |
    /// |---|---|
    /// | writing on the speaker's thread | **65.37 s** |
    /// | queueing (this) | **0.362 s** |
    /// | queueing, with the silent peer draining after all | 0.366 s |
    ///
    /// The third row is the claim. The silence stops costing anything at all
    /// rather than costing less, and what is left is the encryption of 8 MiB
    /// in a debug build — which is what a fan-out is supposed to cost.
    ///
    /// The assertion is the clock, and the budget is a tenth of a single
    /// `WRITE_TIMEOUT`: unreachable if any peer's read behaviour is on the
    /// speaker's critical path, and enormous if it is not.
    #[test]
    fn a_stalled_reader_does_not_delay_the_rest_of_the_fan_out() {
        use std::io::Read;
        use std::time::Instant;

        // 64 KiB is the block a real server transfers in (§7.4) and several
        // times a loopback socket buffer, so a peer that reads nothing stops
        // absorbing within a handful of frames.
        const FRAME: usize = 64 * 1024;
        const ROUNDS: usize = 64;
        let budget = WRITE_TIMEOUT / 10;

        let s = State::in_memory(ServerConfig::default());
        // User 1 finishes its handshake and then reads nothing, ever. It is
        // pushed to *first*, because the fan-out walks the table in id order —
        // which is how one listener's silence became the speaker's problem.
        let (e1, _stalled) = entry(1, "stalled", 1, privileges::STOCK_USER);
        let (e2, healthy) = entry(2, "healthy", 1, privileges::STOCK_USER);
        s.admit(e1).expect("admitted");
        s.admit(e2).expect("admitted");

        let want = ROUNDS * FRAME;
        let drain = std::thread::spawn(move || {
            let mut sock = healthy;
            let mut buf = vec![0u8; 32 * 1024];
            let mut total = 0usize;
            while total < want {
                match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => total += n,
                }
            }
            total
        });

        let payload = vec![0xa5u8; FRAME];
        let start = Instant::now();
        for _ in 0..ROUNDS {
            s.push(Audience::All, records::op::RCV_BROADCAST, &payload);
        }
        let fanout = start.elapsed();

        let got = drain.join().expect("the draining peer's thread");
        assert!(
            got >= want,
            "the peer that was reading got {got} of {want} bytes"
        );
        assert!(
            fanout < budget,
            "{ROUNDS} fan-outs past one stalled peer took {fanout:?}, budget {budget:?}"
        );

        // And the peer that would not read is dropped rather than tolerated.
        // The bound it runs into is the queue depth, which is not a duration
        // and so is not something a peer draining a byte a minute can renew.
        let stalled = s.handle(1).expect("still in the table");
        for _ in 0..ROUNDS {
            if stalled.is_dead() {
                break;
            }
            let _ = stalled.push(records::op::RCV_BROADCAST, &payload);
        }
        assert!(
            stalled.is_dead(),
            "a peer {} bytes behind was still being carried",
            stalled.queued_bytes()
        );
    }

    #[test]
    fn say_keeps_the_last_five_hundred_lines() {
        let s = State::in_memory(ServerConfig::default());
        for i in 0..HISTORY_MAX + 20 {
            s.say(format!("line {i}"));
        }
        let all = s.history(usize::MAX);
        assert_eq!(all.len(), HISTORY_MAX);
        assert_eq!(all[0].line, "line 20");
        assert_eq!(s.history(3).len(), 3);
    }

    // -- accounts -----------------------------------------------------------

    #[test]
    fn the_assembled_payloads_are_parseable() {
        let s = State::in_memory(ServerConfig::default());
        s.create_account(
            Account::from_password("bob", b"pw", "Bob Smith")
                .with_class_template(privileges::GUEST_CLASS, privileges::STOCK_GUEST),
        )
        .expect("created");
        let (e, _k) = entry(1, "bob", privileges::GUEST_CLASS, privileges::STOCK_GUEST);
        s.admit(e).expect("admitted");

        let info = s.user_info_payload(1).expect("connected");
        assert_eq!(messages::be32(&info, 0), Some(1));
        assert_eq!(info[0x3f], "Bob Smith".len() as u8);
        assert_eq!(info[0x41], "Guest".len() as u8);
        assert!(s.user_info_payload(99).is_none());

        // No preamble, 0x68 header, records padded to 4 — the shape measured
        // in `captures/rust8/`, not the cancelling pair this used to assert.
        let mon = s.connection_monitor_payload();
        assert_eq!(mon.len() % 4, 0);
        assert_eq!(messages::be32(&mon, 0), Some(1), "connection id first");

        let chat = s.chat_info_payload(PUBLIC_CHAT).expect("stock room");
        let spec = messages::parse_chat_info(&chat).expect("round trip");
        assert_eq!(spec.chat_id, PUBLIC_CHAT);
        assert_eq!(spec.name, "Public Chat");
        assert_eq!(spec.join_mask, FULL_ACCESS);

        let acct = s.account_info_payload("bob").expect("stored");
        let rec = records::parse_account_record(&acct).expect("round trip");
        assert_eq!(rec.login, "bob");
        assert!(rec.master_is_placeholder(), "the key never leaves the server");
        assert!(s.account_info_payload("nobody").is_none());

        // And the two list payloads walk cleanly.
        assert_eq!(
            messages::be32(&s.chat_list_payload(privileges::ADMIN_CLASS, false), 0),
            Some(3)
        );
        assert_eq!(messages::be32(&s.account_list_payload(), 0), Some(1));
        assert_eq!(
            messages::be32(&s.class_list_payload(), 0),
            Some(privileges::STOCK_CLASS_COUNT as u32)
        );
        assert_eq!(messages::be32(&s.folder_access_payload(), 0), Some(3));
        let groups = news::parse_newsgroup_list(&s.newsgroup_list_payload());
        assert_eq!(groups.desync, None);
    }

    #[test]
    fn accounts_are_listed_in_login_order() {
        let s = State::in_memory(ServerConfig::default());
        for login in ["zoe", "alice", "mallory"] {
            s.create_account(Account::from_password(login, b"pw", ""))
                .expect("created");
        }
        let logins: Vec<String> = s.accounts_sorted().into_iter().map(|a| a.login).collect();
        assert_eq!(logins, vec!["alice", "mallory", "zoe"]);
    }

    #[test]
    fn a_login_that_could_never_connect_is_refused() {
        let s = State::in_memory(ServerConfig::default());
        // §4.1a's 3..=31 window, plus the two characters that would corrupt
        // 153, 143, the audit log, or the ban matcher.
        for bad in ["", "ab", &"x".repeat(32), "with:colon", "with\0nul"] {
            assert_eq!(
                s.create_account(Account::from_password(bad, b"pw", "")),
                Err(AccountError::BadRecord),
                "{bad:?}"
            );
        }
        assert!(s.create_account(Account::from_password("bob", b"pw", "")).is_ok());
        assert_eq!(
            s.create_account(Account::from_password("bob", b"pw", "")),
            Err(AccountError::Exists)
        );
    }

    #[test]
    fn a_rename_that_collides_does_not_lose_an_account() {
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("bob", b"pw", "")).expect("created");
        s.create_account(Account::from_password("eve", b"pw", "")).expect("created");
        let edit = AccountEdit {
            login: Some("eve".into()),
            ..Default::default()
        };
        assert_eq!(s.modify_account("bob", edit, "admin"), Err(AccountError::Exists));
        assert_eq!(s.account_count(), 2);
        assert!(s.account("bob").is_some());
    }

    #[test]
    fn a_login_differing_only_by_case_is_refused() {
        // §4.3: the vendor folds ASCII case when it looks a login up, and
        // `accept::same_login` says what it needs back — a store holding both
        // `bob` and `BOB` makes that lookup nondeterministic. Nothing enforced
        // it, so 507 could create the pair.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("bob", b"pw", "")).expect("created");
        assert_eq!(
            s.create_account(Account::from_password("BOB", b"other", "")),
            Err(AccountError::Exists)
        );
        assert_eq!(s.account_count(), 1);
        assert_eq!(s.master_for("bob"), Some(kdx_proto::master_key(b"pw")));

        // A rename is the other way in, and is refused the same way.
        s.create_account(Account::from_password("eve", b"pw", "")).expect("created");
        assert_eq!(
            s.modify_account(
                "eve",
                AccountEdit {
                    login: Some("Bob".into()),
                    ..Default::default()
                },
                "admin"
            ),
            Err(AccountError::Exists)
        );
        assert!(s.account("eve").is_some());

        // But an account may still restyle the case of its own login.
        s.modify_account(
            "bob",
            AccountEdit {
                login: Some("Bob".into()),
                ..Default::default()
            },
            "admin",
        )
        .expect("renamed");
        assert!(s.account("Bob").is_some());
        assert!(s.account("bob").is_none());
    }

    #[test]
    fn a_login_resolves_by_case_fold_without_copying_the_store() {
        // §4.3 `CONFIRMED`: the key schedule's caller is handed the account key
        // after a case-insensitive comparison. The key lookup did this by
        // cloning every account — every master key — to find one.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("Bob", b"pw", "")).expect("created");
        s.create_account(Account::from_password("carol", b"pw", "")).expect("created");

        let found = s.account_folded("bOB").expect("folded");
        assert_eq!(found.login, "Bob", "the store's canonical spelling");
        assert_eq!(s.account_folded("Bob").map(|a| a.login), Some("Bob".into()));
        assert!(s.account_folded("bobby").is_none());
        assert!(s.account_folded("").is_none());
        // The fold is ASCII, exactly as `same_login` is: nothing here folds
        // more than the handshake will.
        assert!(s.account_folded("BOB\u{301}").is_none());
    }

    #[test]
    fn the_seeded_owner_can_ban() {
        // `ALL` is folded from `BITS`, and BAN_USERS is deliberately not in
        // `BITS` — so the owner held every privilege except the one §7.10 asks
        // a reimplementation to gate the 150 ban duration on.
        let owner = Account::owner("root", b"pw", "Owner");
        assert!(privileges::has_bit(&owner.perms, bit::BAN_USERS));
        assert!(!privileges::has_bit(&privileges::ALL, bit::BAN_USERS));
        // The vendor's own captured Administrator class carries the position:
        // byte 5 is 0xd0.
        assert!(privileges::has_bit(&privileges::STOCK_ADMINISTRATOR, bit::BAN_USERS));
        // And nothing else about the owner moved.
        assert!(owner.protected());
        assert!(owner.is_owner);
        assert_eq!(owner.class_id, privileges::ADMIN_CLASS);
        assert!(privileges::has_bit(&owner.perms, bit::LOGIN));
        assert!(privileges::has_bit(&owner.perms, bit::MODIFY_ACCOUNTS));
    }

    #[test]
    fn the_seeded_owner_can_read_the_account_class_list() {
        // §7.5: byte 9 `0x40` is the bit a real server requires for 505, and
        // it has no editor row, so it is not in `BITS` and `ALL` cannot carry
        // it. The only account `--admin` creates was therefore refused its own
        // class list — and the vendor client asks for that list before it will
        // send a 604, which is what stopped Create Newsgroup working.
        let owner = Account::owner("root", b"pw", "Owner");
        assert!(privileges::has_bit(&owner.perms, bit::UNNAMED_9_40));
        assert!(!privileges::has_bit(&privileges::ALL, bit::UNNAMED_9_40));
        // The vendor's Administrator carries it (byte 9 = 0xe0); User and Guest
        // do not, which is why only an administrator sees the list.
        assert!(privileges::has_bit(&privileges::STOCK_ADMINISTRATOR, bit::UNNAMED_9_40));
        assert!(!privileges::has_bit(&privileges::STOCK_USER, bit::UNNAMED_9_40));
        assert!(!privileges::has_bit(&privileges::STOCK_GUEST, bit::UNNAMED_9_40));
    }

    #[test]
    fn the_seeded_owner_is_shown_the_greeting() {
        // `dont_show_greeting` is a confirmed *named* bit, so `ALL` sets it —
        // but its meaning is a refusal, and an owner built from `ALL` never
        // received the 107 the operator had just configured with `--greeting`.
        let owner = Account::owner("root", b"pw", "Owner");
        assert!(!privileges::has_bit(&owner.perms, bit::DONT_SHOW_GREETING));
        assert!(privileges::has_bit(&privileges::ALL, bit::DONT_SHOW_GREETING));
        // No stock class sets it either, so no stock account is hushed.
        assert!(!privileges::has_bit(&privileges::STOCK_ADMINISTRATOR, bit::DONT_SHOW_GREETING));
        // Clearing it is the only thing that was taken away: the restrictions
        // that protect the owner from other people are still held.
        assert!(privileges::has_bit(&owner.perms, bit::CANNOT_BE_DISCONNECTED));
        assert!(privileges::has_bit(&owner.perms, bit::PROTECTED_ACCOUNT));
    }

    #[test]
    fn leaving_the_password_alone_is_representable() {
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("bob", b"pw", "Bob")).expect("created");
        let before = s.master_for("bob").expect("stored");
        let edit = AccountEdit {
            realname: Some("Robert".into()),
            master: None,
            ..Default::default()
        };
        s.modify_account("bob", edit, "admin").expect("edited");
        assert_eq!(s.master_for("bob"), Some(before));
        assert_eq!(s.account("bob").map(|a| a.realname), Some("Robert".into()));
        // The editor's *Last Modified By* is the actor's login and never the
        // client's word for it (`captures/accounts/p4-set.txt` 4c).
        assert_eq!(s.account("bob").map(|a| a.modified_by), Some("admin".into()));
    }

    #[test]
    fn a_protected_account_survives_and_the_last_administrator_does_not() {
        // Two of the three refusals this test used to assert were reasoning,
        // and a stock 1.620 server does neither
        // (`captures/accounts/p2b-last.txt`, `p2-delete.txt` 4a/4b).
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::owner("root", b"pw", "Owner")).expect("created");
        let admin = Account::from_password("admin", b"pw", "")
            .with_class_template(privileges::ADMIN_CLASS, privileges::STOCK_ADMINISTRATOR);
        s.create_account(admin).expect("created");
        s.create_account(Account::from_password("bob", b"pw", "")).expect("created");

        // Protected Account cannot be deleted even by the owner (§7.5).
        assert_eq!(s.delete_account("root").unwrap_err(), AccountError::Protected);
        assert_eq!(s.delete_account("nobody").unwrap_err(), AccountError::NoSuchAccount);
        // 508 is case-SENSITIVE, unlike the handshake: `1/12`, not a hit.
        assert_eq!(s.delete_account("BOB").unwrap_err(), AccountError::NoSuchAccount);

        // An ordinary account goes, and the record comes back so the handler
        // can build the 515 from the store's spelling.
        let gone = s.delete_account("bob").expect("deleted");
        assert_eq!(gone.login, "bob");
        assert_eq!(records::build_account_deleted(&gone.login), b"bob".to_vec());

        // The last account that can administer accounts deletes: `solead` did
        // exactly this on the vendor and got its own 515 back. `root` is
        // protected by its bitmap, not by a head count, so nothing is left
        // holding *Can Modify Accounts* through its own bits afterwards.
        assert!(privileges::has_bit(
            &s.account("admin").expect("stored").perms,
            bit::MODIFY_ACCOUNTS
        ));
        assert!(s.delete_account("admin").is_ok());
        assert!(s.account("admin").is_none());
    }

    #[test]
    fn a_class_is_a_template_and_not_a_live_indirection() {
        // §5.2 for an account with a FULL override mask, which is every
        // account this server's own constructors build: the class is copied
        // once and the account's own bits are then the whole answer. The
        // inheriting shape — a mask with holes in it — is the test below.
        let s = State::in_memory(ServerConfig::default());
        let acct = Account::from_password("bob", b"pw", "")
            .with_class_template(privileges::GUEST_CLASS, privileges::STOCK_GUEST);
        s.create_account(acct).expect("created");
        let mut perms = privileges::STOCK_GUEST;
        perms[bit::VIEW_ACCOUNTS.0] |= bit::VIEW_ACCOUNTS.1;
        s.modify_account(
            "bob",
            AccountEdit {
                perms: Some(perms),
                ..Default::default()
            },
            "admin",
        )
        .expect("edited");
        let (mut e, _k) = entry(1, "bob", privileges::GUEST_CLASS, privileges::STOCK_GUEST);
        s.admit(e.clone()).expect("admitted");
        // The session still carries the bitmap it was admitted with...
        assert!(!s.may(&e, bit::VIEW_ACCOUNTS));
        // ...until it is resynced, which is the deliberate extra this port has.
        assert_eq!(s.resync_perms("bob"), 1);
        e = s.with_user(1, |u| u.clone()).expect("still connected");
        assert!(s.may(&e, bit::VIEW_ACCOUNTS));
        // An unmapped name is a yes, and a mapped one is not.
        assert!(s.may_named(&e, "broadcast"));
        assert!(!s.may_named(&e, "shutdown_server"));
    }

    // -- the account record's two bitmaps (§7.5) ----------------------------

    #[test]
    fn the_second_bitmap_is_an_override_mask_and_not_a_copy() {
        // The nine accounts of `captures/accounts/p8-override.txt`, one per
        // combination, all created in class 2 (Guest) on a stock 1.620 server
        // and then *asked to do things*. `view_accounts` is a privilege that
        // class does not grant and `join_chat` is one it does, so the two
        // columns catch a grant and a revocation separately.
        //
        // This is the table that falsified §7.5's "the same bitmap again".
        assert!(privileges::has_bit(&privileges::STOCK_GUEST, bit::JOIN_CHAT));
        assert!(!privileges::has_bit(&privileges::STOCK_GUEST, bit::VIEW_ACCOUNTS));

        let view = privileges::mask_for(&["view_accounts"]);
        let chat = privileges::mask_for(&["join_chat"]);
        let both = privileges::mask_for(&["view_accounts", "join_chat"]);
        let none = [0u8; privileges::PERM_LEN];

        /// One row of the probe: the account's name, its values (`+0x00`), its
        /// override mask (`+0x10`), whether 512 was answered, whether 202 was
        /// answered, and the dword its 513 record carried.
        type Row = (&'static str, [u8; 16], [u8; 16], bool, bool, u32);
        let rows: [Row; 9] = [
            ("ov0", none, none, false, true, 0),
            ("ovva", view, none, false, true, 0),
            ("ovvb", none, view, false, true, 2),
            ("ovvab", view, view, true, true, 1),
            ("ovca", chat, none, false, true, 0),
            ("ovcb", none, chat, false, false, 2),
            ("ovcab", chat, chat, false, true, 1),
            ("ovmix", view, both, true, false, 3),
            ("ovmi2", both, view, true, true, 1),
        ];
        for (name, values, mask, may_view, may_chat, flags) in rows {
            let eff = privileges::effective(&privileges::STOCK_GUEST, &values, &mask);
            assert_eq!(
                privileges::has_bit(&eff, bit::VIEW_ACCOUNTS),
                may_view,
                "{name}: 512 Get Account List"
            );
            assert_eq!(
                privileges::has_bit(&eff, bit::JOIN_CHAT),
                may_chat,
                "{name}: 202 Join Chat"
            );
            assert_eq!(
                privileges::override_indicator(&values, &mask),
                flags,
                "{name}: the 513 record's +0x18"
            );
        }

        // Two rows carry the whole finding, and neither of them is available
        // to a server that writes the same bytes into both slots:
        //
        //   ovva  a value with no mask bit grants NOTHING.
        //   ovcb  a mask bit with no value REVOKES the class's own privilege.
        assert!(!privileges::has_bit(
            &privileges::effective(&privileges::STOCK_GUEST, &view, &none),
            bit::VIEW_ACCOUNTS
        ));
        assert!(!privileges::has_bit(
            &privileges::effective(&privileges::STOCK_GUEST, &none, &chat),
            bit::JOIN_CHAT
        ));

        // And `ovcab` is what rules out the *other* reading of the 513 dword:
        // it forces a privilege on that the class already grants, changing
        // nothing about what the account may do, and the vendor still reports
        // "+". An indicator computed against the class would say 0.
        assert_eq!(privileges::override_indicator(&chat, &chat), 1);
        assert_eq!(
            privileges::effective(&privileges::STOCK_GUEST, &chat, &chat),
            privileges::effective(&privileges::STOCK_GUEST, &none, &none)
        );

        // A full mask collapses the rule to "the account's own bitmap", which
        // is what every account built by this server carries and why none of
        // this is visible until a 507 arrives.
        assert_eq!(
            privileges::effective(&privileges::STOCK_GUEST, &view, &privileges::FULL_OVERRIDE),
            view
        );
    }

    #[test]
    fn an_inheriting_account_takes_its_class_and_a_session_gets_the_same() {
        // `guest` ships with an all-zero pair and still logs in and chats
        // (`captures/accounts/p1c-classauth.txt`, `p1d-getbitmaps.txt`). An
        // account admitted with its raw `perms` would be a guest that can do
        // neither, which is why `UserEntry::perms` is the *effective* bitmap.
        let s = State::in_memory(ServerConfig::default());
        let mut a = Account::from_password("inherit", b"pw", "");
        a.perms = [0u8; privileges::PERM_LEN];
        a.perms_mask = [0u8; privileges::PERM_LEN];
        a.class_id = privileges::GUEST_CLASS;
        s.create_account(a).expect("created");

        let stored = s.account("inherit").expect("stored");
        assert_eq!(stored.perms, [0u8; privileges::PERM_LEN]);
        assert_eq!(s.effective_perms(&stored), privileges::STOCK_GUEST);

        let (e, _k) = entry(3, "inherit", privileges::GUEST_CLASS, [0u8; privileges::PERM_LEN]);
        s.admit(e).expect("admitted");
        assert_eq!(s.resync_perms("inherit"), 1);
        let live = s.with_user(3, |u| u.clone()).expect("connected");
        assert!(s.may(&live, bit::JOIN_CHAT), "the class supplies it");
        assert!(s.may(&live, bit::LOGIN));
    }

    // -- 513, 510 and the 515 push ------------------------------------------

    #[test]
    fn the_account_list_record_is_modified_last_login_flags_and_class() {
        // `captures/accounts/p3-read.txt` and `p3-513-varied.bin`. Four of
        // these fields were previously written as zero or as the wrong
        // timestamp.
        let mut a = Account::from_password("admin", b"pw", "Administrator");
        a.class_id = 0;
        a.modified = 0x0000_03a2_7d19_47e7;
        a.last_login = 0x0000_03a2_7d19_be46;
        a.created = 1; // deliberately not the modified value
        a.perms = privileges::mask_for(&["view_accounts"]);
        a.perms_mask = a.perms;

        let out = records::build_account_list(std::slice::from_ref(&a));
        assert_eq!(&out[0..4], &[0, 0, 0, 1]);
        let rec = &out[4..];
        assert_eq!(&rec[0x00..0x08], &a.modified.to_be_bytes(), "+0x00 modified");
        assert_eq!(&rec[0x08..0x10], &a.last_login.to_be_bytes(), "+0x08 last login");
        assert_eq!(&rec[0x10..0x18], &[0u8; 8], "+0x10 zero in every capture");
        assert_eq!(&rec[0x18..0x1c], &1u32.to_be_bytes(), "+0x18 override \"+\"");
        assert_eq!(rec[0x20], 0, "+0x20 class id");
        assert_eq!(rec[0x21], 0xff, "+0x21 is 0xff exactly when the class is 0");
        assert_eq!(rec[0x24], 5);
        assert_eq!(rec[0x25], 13);
        assert_eq!(&rec[0x28..0x28 + 5], b"admin");
        assert_eq!(&rec[0x2d..0x2d + 13], b"Administrator");
        assert_eq!(rec.len(), round4(0x28 + 5 + 13), "round4");

        // An account in any other class, to show +0x21 is derived from the
        // class and not from anything in the account's own record.
        let mut b = Account::from_password("bob", b"pw", "B");
        b.class_id = privileges::USER_CLASS;
        b.perms_mask = [0u8; privileges::PERM_LEN];
        let out = records::build_account_list(std::slice::from_ref(&b));
        assert_eq!(out[4 + 0x20], privileges::USER_CLASS);
        assert_eq!(out[4 + 0x21], 0x00);
        assert_eq!(&out[4 + 0x18..4 + 0x1c], &0u32.to_be_bytes(), "no override");
    }

    #[test]
    fn account_info_masks_the_key_and_says_when_there_is_no_password() {
        // `captures/accounts/p1d-getbitmaps.txt`: `guest` and `nopw` carry 32
        // zeros where every other account carries `01` and 31 zeros. The
        // vendor's editor draws its *Empty Password* tick box from exactly
        // this, and a server that always sent `01…` would destroy the
        // emptiness the next time that editor saved.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("bob", b"pw", "Bob"))
            .expect("created");
        s.create_account(Account::from_master("nopw", GUEST_KEY, "No Password"))
            .expect("created");

        let bob = s.account_info_payload("bob").expect("510");
        assert_eq!(&bob[0x20..0x40], &records::MASKED_KEY_MARKER);
        let nopw = s.account_info_payload("nopw").expect("510");
        assert_eq!(&nopw[0x20..0x40], &records::EMPTY_PASSWORD_KEY_MARKER);
        // Neither is the stored key, which is the point of the whole field.
        assert_ne!(&bob[0x20..0x40], &kdx_proto::master_key(b"pw")[..]);
        assert_ne!(&nopw[0x20..0x40], &GUEST_KEY[..]);

        // 509 is exact, like 508: a wrong case is `1/12` and not a hit.
        assert!(s.account_info_payload("BOB").is_none());

        // The two bitmaps are two fields. An account whose mask has holes in
        // it must not come back looking frozen.
        let mut a = s.account("bob").expect("stored");
        a.perms_mask = [0u8; privileges::PERM_LEN];
        let info = records::build_account_info(&a);
        assert_eq!(&info[0x00..0x10], &a.perms);
        assert_eq!(&info[0x10..0x20], &[0u8; 16]);
    }

    #[test]
    fn an_echoed_mask_never_becomes_the_password() {
        // The §4.5 trap, and the one place this server deliberately refuses to
        // do what the vendor does. On a stock server, a 511 carrying the 510's
        // mask back stores it verbatim and the account then authenticates with
        // NO password at all (`captures/accounts/p4-set.txt` 2a,
        // `p11-password.txt` §2). Read a 510 and save it unchanged — exactly
        // what an editor does — and the password is gone.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("bob", b"pw", "Bob"))
            .expect("created");

        let info = s.account_info_payload("bob").expect("510");
        let rec = records::parse_account_record(&info).expect("parsed");
        assert_eq!(rec.master, records::MASKED_KEY_MARKER);
        let edit = AccountEdit::from_record(&rec);
        assert!(edit.master.is_none(), "the mask is not a key");
        s.modify_account("bob", edit, "admin").expect("edited");
        assert_eq!(s.master_for("bob"), Some(kdx_proto::master_key(b"pw")));

        // 32 zeros is the vendor client's own "leave it alone".
        let mut untouched = rec.clone();
        untouched.master = records::EMPTY_PASSWORD_KEY_MARKER;
        assert!(AccountEdit::from_record(&untouched).master.is_none());
        s.modify_account("bob", AccountEdit::from_record(&untouched), "admin")
            .expect("edited");
        assert_eq!(s.master_for("bob"), Some(kdx_proto::master_key(b"pw")));

        // A real key still lands, including the empty password's key — that
        // one is a password, not a placeholder.
        let mut newpw = rec.clone();
        newpw.master = kdx_proto::master_key(b"other");
        s.modify_account("bob", AccountEdit::from_record(&newpw), "admin")
            .expect("edited");
        assert_eq!(s.master_for("bob"), Some(kdx_proto::master_key(b"other")));
        let mut empty = rec.clone();
        empty.master = GUEST_KEY;
        s.modify_account("bob", AccountEdit::from_record(&empty), "admin")
            .expect("edited");
        assert_eq!(s.master_for("bob"), Some(GUEST_KEY));
    }

    #[test]
    fn a_stored_placeholder_key_opens_nothing() {
        // A 507 may ask for either of them, and the vendor creates the
        // account. What it must never do is authenticate one: 32 zeros is a
        // key nobody derives from a password but anybody can type, and the
        // mask is a key **published in every 510**.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_master("zeroed", [0u8; 32], ""))
            .expect("the vendor creates it");
        s.create_account(Account::from_master(
            "masked",
            records::MASKED_KEY_MARKER,
            "",
        ))
        .expect("created");
        s.create_account(Account::from_master("emptypw", GUEST_KEY, ""))
            .expect("created");

        // Present in the store and in the 513 list...
        assert_eq!(s.account_count(), 3);
        assert!(s.account("zeroed").is_some());
        // ...and unreachable at the handshake.
        assert!(s.master_for("zeroed").is_none());
        assert!(s.master_for("masked").is_none());
        assert!(s.account_folded("zeroed").is_none());
        assert!(s.account_folded("MASKED").is_none());
        // An empty password is a real password.
        assert_eq!(s.master_for("emptypw"), Some(GUEST_KEY));
        assert!(s.account_folded("EMPTYPW").is_some());
    }

    #[test]
    fn the_unlabelled_bit_refuses_a_delete_and_an_edit_alike() {
        // `captures/accounts/p10-protected.txt` §A, one bit at a time on
        // ordinary accounts with a plain control beside them.
        let s = State::in_memory(ServerConfig::default());
        let mut p80 = Account::from_password("prot80", b"pw", "");
        privileges::set_bit(&mut p80.perms, bit::PROTECTED_ACCOUNT);
        let mut p02 = Account::from_password("prot02", b"pw", "");
        privileges::set_bit(&mut p02.perms, bit::UNNAMED_6_02);
        s.create_account(p80).expect("created");
        s.create_account(p02).expect("created");
        s.create_account(Account::from_password("protno", b"pw", ""))
            .expect("created");

        assert_eq!(s.delete_account("prot80").unwrap_err(), AccountError::Protected);
        assert_eq!(s.delete_account("prot02").unwrap_err(), AccountError::Protected);
        assert!(s.delete_account("protno").is_ok());

        let clear = |login: &str| {
            s.modify_account(
                login,
                AccountEdit {
                    perms: Some([0u8; privileges::PERM_LEN]),
                    perms_mask: Some(privileges::FULL_OVERRIDE),
                    ..Default::default()
                },
                "admin",
            )
        };
        // Protected Account blocks 508 only: the edit goes through and the
        // account then deletes normally.
        assert!(clear("prot80").is_ok());
        assert!(s.delete_account("prot80").is_ok());
        // Byte 6 0x02 blocks the edit that would clear it, so it is permanent.
        assert_eq!(clear("prot02"), Err(AccountError::Protected));
        assert_eq!(s.delete_account("prot02").unwrap_err(), AccountError::Protected);
    }

    #[test]
    fn the_owner_carries_the_vendors_two_bits_and_neither_can_be_taken_off_it() {
        // The vendor's built-in `admin` has byte 0 0x80 and byte 6 0x02 in its
        // own record and nothing else (`captures/accounts/p1d-getbitmaps.txt`).
        // Without the second one, any account holding *Can Modify Accounts*
        // could set the owner's password through a 511.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::owner("root", b"pw", "Owner")).expect("created");
        let root = s.account("root").expect("stored");
        assert!(root.protected());
        assert!(root.locked());
        assert!(root.is_owner);

        // A 511 from an administrator cannot touch it, password included.
        assert_eq!(
            s.modify_account(
                "root",
                AccountEdit {
                    master: Some(kdx_proto::master_key(b"stolen")),
                    ..Default::default()
                },
                "admin",
            ),
            Err(AccountError::Protected)
        );
        assert_eq!(s.master_for("root"), Some(kdx_proto::master_key(b"pw")));
        assert_eq!(s.delete_account("root").unwrap_err(), AccountError::Protected);

        // 550 is not an account edit, and the owner may still change its own
        // password (`captures/accounts/p9-odds.txt` §1).
        s.set_own_master("root", kdx_proto::master_key(b"new")).expect("changed");
        assert_eq!(s.master_for("root"), Some(kdx_proto::master_key(b"new")));
    }

    #[test]
    fn deleting_an_account_leaves_its_live_session_alone() {
        // `captures/accounts/p9-odds.txt` §2b: the deleted account's session
        // is not disconnected, still answers, and KEEPS its privileges — it
        // was still answered a 513 after its account was gone. The 515 goes to
        // the actor and to nobody else, so there is nothing for `State` to fan
        // out here (`p2-delete.txt` 4b).
        let s = State::in_memory(ServerConfig::default());
        s.create_account(Account::from_password("live", b"pw", ""))
            .expect("created");
        let (e, _k) = entry(4, "live", privileges::USER_CLASS, privileges::STOCK_USER);
        s.admit(e).expect("admitted");

        let gone = s.delete_account("live").expect("deleted");
        assert_eq!(records::build_account_deleted(&gone.login), b"live".to_vec());
        let still = s.with_user(4, |u| u.clone()).expect("still connected");
        assert_eq!(still.perms, privileges::STOCK_USER);
        assert!(s.may(&still, bit::LOGIN));
        // Nothing to resync, and no panic for asking.
        assert_eq!(s.resync_perms("live"), 0);
        // The login cannot come back.
        assert!(s.master_for("live").is_none());
    }

    #[test]
    fn a_507_record_becomes_an_account_the_server_stamps() {
        // The record supplies both bitmaps, the class and the comments; the
        // server supplies the timestamps and the *Last Modified By*, which the
        // vendor client sends empty (`captures/accounts/p1-create.txt` 3a,
        // `p1d-getbitmaps.txt` — every account `admin` made shows `admin`).
        let view = privileges::mask_for(&["view_accounts"]);
        let rec = records::AccountRecord {
            perms: view,
            mask: [0u8; privileges::PERM_LEN],
            master: kdx_proto::master_key(b"pw"),
            class_id: privileges::GUEST_CLASS,
            login: "bob".into(),
            realname: "Bo Bar".into(),
            comments: "on probation".into(),
            identifies: String::new(),
        };
        let a = Account::from_record(&rec, "admin");
        assert_eq!(a.login, "bob");
        assert_eq!(a.realname, "Bo Bar");
        assert_eq!(a.perms, view);
        assert_eq!(a.perms_mask, [0u8; privileges::PERM_LEN]);
        assert_eq!(a.class_id, privileges::GUEST_CLASS);
        assert_eq!(a.comments, "on probation");
        assert_eq!(a.modified_by, "admin");
        assert_eq!(a.last_login, 0);
        assert!(!a.is_owner);

        // And the 510 that comes back out carries all of it.
        let s = State::in_memory(ServerConfig::default());
        s.create_account(a).expect("created");
        let info = s.account_info_payload("bob").expect("510");
        let back = records::parse_account_record(&info).expect("parsed");
        assert_eq!(back.perms, view);
        assert_eq!(back.mask, [0u8; privileges::PERM_LEN]);
        assert_eq!(back.class_id, privileges::GUEST_CLASS);
        assert_eq!(back.comments, "on probation");
        assert_eq!(back.identifies, "admin", "+0x7d is the LAST MODIFIER");
    }

    #[test]
    fn the_logins_a_stock_server_refuses_are_refused_here() {
        // `captures/accounts/p1b-bounds.txt`, one axis at a time. The vendor
        // refuses tab, LF, CR and an edge space; it accepts NUL, `:`, an
        // interior space, DEL and high-bit bytes.
        let s = State::in_memory(ServerConfig::default());
        for bad in [
            "tab\there",
            "line\nfeed",
            "carriage\rreturn",
            " leading",
            "trailing ",
        ] {
            assert_eq!(
                s.create_account(Account::from_password(bad, b"pw", "")),
                Err(AccountError::BadRecord),
                "{bad:?}"
            );
        }
        // Accepted by the vendor, so accepted here — an interior space and a
        // DEL are legal logins and are not swept up by a tidier rule.
        for ok in ["a b", "del\u{7f}here", "Ünïcøde"] {
            assert!(
                s.create_account(Account::from_password(ok, b"pw", "")).is_ok(),
                "{ok:?}"
            );
        }
        // The two this server adds, and the handshake window it keeps: see
        // `a_login_that_could_never_connect_is_refused` for those.
    }

    #[test]
    fn set_class_refuses_an_id_past_the_list() {
        let s = State::in_memory(ServerConfig::default());
        assert_eq!(s.classes().len(), privileges::STOCK_CLASS_COUNT);
        assert_eq!(s.class_name_of(0), "Administrator");
        assert_eq!(s.class_name_of(200), "Guest");
        assert!(s.set_class(2, "Visitor".into(), privileges::STOCK_GUEST, "admin").is_ok());
        assert_eq!(s.class_name_of(2), "Visitor");
        assert_eq!(s.class(2).map(|c| c.modified_by), Some("admin".into()));
        assert_eq!(
            s.set_class(50, "Nope".into(), privileges::ALL, "admin"),
            Err(AccountError::ClassOutOfRange)
        );
    }

    // -- bans ---------------------------------------------------------------

    #[test]
    fn loopback_is_exempt_before_the_list_is_consulted() {
        // §4.12: the vendor compares a 9-character host against the literal
        // "127.0.0.1" and returns "not banned" without walking the list. Every
        // loopback ban probe in this project reported "does nothing".
        let s = State::in_memory(ServerConfig::default());
        s.ban(LOOPBACK_EXEMPT, 60, "admin");
        assert!(!s.is_banned(LOOPBACK_EXEMPT));
        assert!(s.bans().is_empty());
        s.ban("192.0.2.7", 60, "admin");
        assert!(s.is_banned("192.0.2.7"));
        assert_eq!(s.bans().len(), 1);
    }

    #[test]
    fn a_ban_expires_and_the_duration_is_clamped() {
        // §4.13: an expiry is the one shape a teardown cannot imitate, which
        // is why the real check is "refuses at +2 s, admits at +8 s". This is
        // the arithmetic half of it; the timing half needs two processes.
        let s = State::in_memory(ServerConfig::default());
        s.ban("192.0.2.9", u32::MAX, "admin");
        let until = s.bans().first().map(|b| b.until_kdx_ms).expect("banned");
        let ceiling = kdx_now() + u64::from(BAN_MAX_SECONDS) * 1000;
        assert!(until <= ceiling, "the duration is clamped to ~6 days");
        // A zero duration is a disconnect, not a ban.
        s.ban("192.0.2.10", 0, "admin");
        assert!(!s.is_banned("192.0.2.10"));
        s.sweep_bans();
        assert_eq!(s.bans().len(), 1);
    }

    // -- persistence --------------------------------------------------------

    struct Recording(Mutex<Option<Snapshot>>);

    impl Store for Recording {
        fn load(&self) -> Result<Option<Snapshot>, StoreError> {
            let g = recover(self.0.lock());
            Ok(g.as_ref().map(|s| Snapshot {
                name: s.name.clone(),
                description: s.description.clone(),
                greeting: s.greeting.clone(),
                classes: s.classes.clone(),
                accounts: s.accounts.clone(),
                board: BoardState {
                    next_group: s.board.next_group,
                    groups: s.board.groups.clone(),
                },
                chats: s.chats.clone(),
                folder_access: s.folder_access.clone(),
            }))
        }
        fn save(&self, snap: &Snapshot) -> Result<(), StoreError> {
            let mut g = recover(self.0.lock());
            *g = Some(Snapshot {
                name: snap.name.clone(),
                description: snap.description.clone(),
                greeting: snap.greeting.clone(),
                classes: snap.classes.clone(),
                accounts: snap.accounts.clone(),
                board: BoardState {
                    next_group: snap.board.next_group,
                    groups: snap.board.groups.clone(),
                },
                chats: snap.chats.clone(),
                folder_access: snap.folder_access.clone(),
            });
            Ok(())
        }
        fn persistent(&self) -> bool {
            true
        }
    }

    #[test]
    fn chats_and_folder_access_survive_a_restart() {
        // §4.10: `Server.state()` persists name, description, greeting,
        // classes, accounts and news and NOTHING else, so a 217-created chat,
        // every folder-access edit and 504's modified_by are lost on restart.
        let store = Arc::new(Recording(Mutex::new(None)));
        struct Shared(Arc<Recording>);
        impl Store for Shared {
            fn load(&self) -> Result<Option<Snapshot>, StoreError> {
                self.0.load()
            }
            fn save(&self, s: &Snapshot) -> Result<(), StoreError> {
                self.0.save(s)
            }
            fn persistent(&self) -> bool {
                true
            }
        }

        let chat_id;
        {
            let s = State::new(ServerConfig::default(), Box::new(Shared(Arc::clone(&store))))
                .expect("fresh");
            chat_id = s
                .create_chat(Chat::new(0, "Backstage", "for the crew"))
                .expect("room to spare");
            s.set_class(2, "Visitor".into(), privileges::STOCK_GUEST, "admin")
                .expect("renamed");
            s.create_account(Account::from_password("bob", b"pw", "Bob"))
                .expect("created");
            s.board_mut(|b| b.add_group("General".into(), "chat".into(), None));
            s.set_identity("Recovery Test Server".into(), "d".into(), "hello".into());
            assert!(s.dirty());
            s.autosave().expect("saved");
            assert!(!s.dirty());
        }
        let s = State::new(ServerConfig::default(), Box::new(Shared(store))).expect("reload");
        assert!(s.chat(chat_id).is_some(), "a permanent chat survives");
        assert_eq!(s.class_name_of(2), "Visitor");
        assert_eq!(s.class(2).map(|c| c.modified_by), Some("admin".into()));
        assert!(s.master_for("bob").is_some());
        assert_eq!(s.board(|b| b.len()), 1);
        assert_eq!(s.with_config(|c| c.name.clone()), "Recovery Test Server");
        assert_eq!(s.folder_access().len(), 3);
    }

    #[test]
    fn a_memory_store_never_builds_a_snapshot() {
        let s = State::in_memory(ServerConfig::default());
        s.mark_dirty();
        assert!(s.autosave().is_ok());
        // Nothing cleared the flag, because nothing was written.
        assert!(s.dirty());
    }

    // -- odds and ends ------------------------------------------------------

    #[test]
    fn a_zero_dcc_port_stays_zero() {
        // §4.3: `on_100` did not copy the port, so every user advertised 10600
        // and a peer dialling from the user list reached the dialler's own
        // listener.
        let (mut e, _k) = entry(1, "a", 1, privileges::STOCK_USER);
        e.apply_identity(&UserRecord {
            dcc_port: 4321,
            name: "Nick".into(),
            ..Default::default()
        });
        assert_eq!(e.dcc_port, 4321);
        assert_eq!(e.name, "Nick");
        e.apply_identity(&UserRecord {
            dcc_port: 0,
            ..Default::default()
        });
        assert_eq!(e.dcc_port, 4321, "0 is 'no listener', not 'forget the port'");
    }

    #[test]
    fn a_cap_never_splits_a_string_into_a_panic() {
        // The protocol's caps count bytes, so they split multi-byte characters
        // — deliberately, as the vendor does. `&s[..n]` would panic here.
        let s = "héllo wörld".repeat(40);
        let cut = truncate_bytes(&s, 5);
        assert!(cut.len() <= 5);
        assert_eq!(truncate_bytes("abc", 99), "abc");
    }
}

// ===========================================================================
// The account record, checked against the other implementation (§7.5)
// ===========================================================================
//
// `tests/account-vectors.txt` is written by `rust/gen_account_vectors.py` from
// `impl/kdx/messages.py` and `impl/kdxsrv/records.py`, which are checked
// against the vendor's own binaries in both directions. Agreeing with the file
// is therefore not agreeing with ourselves — which matters more here than
// anywhere else in this module, because the account record is a shape **both**
// implementations build and parse, and until this file there was no fixture
// for any of it.
//
// That gap was not hypothetical. The two implementations disagreed on the 513
// `+0x18` override indicator — one computing it from the record's own bitmaps,
// the other from the account's class — and both test suites stayed green,
// because each was checking itself. The nine `acctflags` rows below are the
// vendor's own answers to that question, transcribed from
// `captures/accounts/p8-override.txt` §1; the generator refuses to write the
// file if the Python disagrees with any of them, and
// [`the_override_indicator_matches_the_vendors_nine_rows`] is the same check
// on this side.
#[cfg(test)]
mod account_vectors {
    use super::*;

    /// Hex to bytes; `-` is how the generator writes an empty byte string,
    /// since an empty field cannot survive `split_whitespace`.
    fn unhex(s: &str) -> Vec<u8> {
        if s == "-" {
            return Vec::new();
        }
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    fn hex(b: &[u8]) -> String {
        if b.is_empty() {
            return "-".to_string();
        }
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A text field: the generator writes the hex of the UTF-8, so a name with
    /// a space or a `ü` in it survives a whitespace-split file.
    fn utext(s: &str) -> String {
        String::from_utf8(unhex(s)).expect("a text field is UTF-8")
    }

    fn bitmap(s: &str) -> [u8; privileges::PERM_LEN] {
        let mut out = [0u8; privileges::PERM_LEN];
        out.copy_from_slice(&unhex(s));
        out
    }

    fn key32(s: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(&unhex(s));
        out
    }

    fn rows(kind: &str) -> Vec<Vec<String>> {
        include_str!("../tests/account-vectors.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| {
                l.split_whitespace()
                    .map(str::to_string)
                    .collect::<Vec<String>>()
            })
            .filter(|r| r[0] == kind)
            .collect()
    }

    /// Every kind in the file is read by some test here, and every test here
    /// finds records. A whole section going missing from the generator is
    /// otherwise a silent loss of coverage — `kdx-net`'s vectors grew this
    /// test after exactly that happened.
    #[test]
    fn every_account_vector_is_covered() {
        let mut seen: std::collections::BTreeSet<String> = include_str!("../tests/account-vectors.txt")
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split_whitespace().next().expect("a kind").to_string())
            .collect();
        for kind in ["acctrec", "acctinfo", "acctlist", "acctlistrow", "acctflags", "acctdeleted"] {
            assert!(
                seen.remove(kind),
                "the generator stopped emitting {kind}, and a test here still reads it"
            );
            assert!(!rows(kind).is_empty(), "{kind} has no records");
        }
        assert!(seen.is_empty(), "kinds nothing here reads: {seen:?}");
    }

    /// The 0x80 record a 507 and a 511 carry, parsed field for field.
    ///
    /// The bytes are the Python's builder; the fields are what this module's
    /// parser must recover from them. Both halves matter: a parser that reads
    /// `+0x76` as a constant, or that stops at three strings, passes a
    /// round-trip test against itself and fails here.
    #[test]
    fn account_records_parse_field_for_field() {
        for r in rows("acctrec") {
            let (values, mask, master) = (bitmap(&r[1]), bitmap(&r[2]), key32(&r[3]));
            let class_id: u8 = r[4].parse().expect("class id");
            let (login, real) = (utext(&r[5]), utext(&r[6]));
            let (comments, identifies) = (utext(&r[7]), utext(&r[8]));
            let raw = unhex(&r[9]);

            let got = records::parse_account_record(&raw)
                .unwrap_or_else(|| panic!("{login}: the Python's own record must parse"));
            assert_eq!(got.perms, values, "{login}: +0x00 privilege values");
            assert_eq!(got.mask, mask, "{login}: +0x10 override mask");
            assert_eq!(got.master, master, "{login}: +0x20 master key");
            assert_eq!(got.class_id, class_id, "{login}: +0x76 class id");
            assert_eq!(got.login, login, "{login}: first string");
            assert_eq!(got.realname, real, "{login}: second string");
            assert_eq!(got.comments, comments, "{login}: third string, Comments");
            assert_eq!(
                got.identifies, identifies,
                "{login}: fourth string — on a 511 this names the account being edited"
            );
        }
    }

    /// 510 Account Info, built here and compared with the Python's bytes.
    #[test]
    fn account_info_replies_match_byte_for_byte() {
        for r in rows("acctinfo") {
            let login = utext(&r[7]);
            let a = Account {
                login: login.clone(),
                master: if r[11] == "0" { GUEST_KEY } else { [0x5au8; 32] },
                realname: utext(&r[8]),
                perms: bitmap(&r[1]),
                perms_mask: bitmap(&r[2]),
                class_id: r[3].parse().expect("class id"),
                comments: utext(&r[9]),
                modified_by: utext(&r[10]),
                created: r[4].parse().expect("created"),
                modified: r[5].parse().expect("modified"),
                last_login: r[6].parse().expect("last login"),
                is_owner: false,
            };
            let built = records::build_account_info(&a);
            assert_eq!(hex(&built), r[12], "510 for {login}");
            // The key never leaves the server, whichever shape the field takes.
            assert_ne!(&built[0x20..0x40], &a.master[..], "{login}: the real key went out");
            assert_eq!(built.len() % 4, 0, "{login}: the record is padded to 4");
        }
    }

    /// 513 Account List: the count, then one 0x28 record per account.
    #[test]
    fn account_lists_match_byte_for_byte() {
        let accounts: Vec<Account> = rows("acctlistrow")
            .iter()
            .map(|r| Account {
                login: utext(&r[6]),
                master: [0x5au8; 32],
                realname: utext(&r[7]),
                perms: [0u8; privileges::PERM_LEN],
                perms_mask: [0u8; privileges::PERM_LEN],
                class_id: r[1].parse().expect("class id"),
                comments: String::new(),
                modified_by: String::new(),
                // `created` is deliberately NOT `modified` in any row: 513
                // `+0x00` is the modified time, and with the two equal a
                // builder that writes the wrong one is byte-identical.
                created: r[2].parse().expect("created"),
                modified: r[3].parse().expect("modified"),
                last_login: r[4].parse().expect("last login"),
                is_owner: false,
            })
            .collect();
        let want = rows("acctlist");
        let want = want.first().expect("one acctlist record");
        assert_eq!(
            accounts.len(),
            want[1].parse::<usize>().expect("count"),
            "the row records and the payload must describe the same list"
        );
        // The premise of the `+0x00` check, asserted rather than trusted: if a
        // row ever arrives with `created == modified` this fixture silently
        // stops distinguishing the two fields, which is how the first cut of
        // it let "+0x00 is created" through.
        assert!(
            accounts.iter().all(|a| a.created != a.modified),
            "no list row may have created == modified, or +0x00 is untestable"
        );
        assert_eq!(hex(&records::build_account_list(&accounts)), want[2]);
    }

    /// The 513 `+0x18` override indicator, against the vendor's own nine rows.
    ///
    /// This is the discriminating test in the file. Seven of these nine are
    /// satisfied by a *class-relative* rule — "+" for a privilege the account
    /// ends up with that its class does not grant — and that rule is what the
    /// Python carried until this fixture existed. `ovvb` and `ovcab` are the
    /// two that separate them: both alter the mask without changing what the
    /// account can actually do, and a stock 1.620 server still reports `2` and
    /// `1` where the class-relative rule reports `0` for each.
    #[test]
    fn the_override_indicator_matches_the_vendors_nine_rows() {
        let mut discriminating = 0;
        for r in rows("acctflags") {
            let (name, values, mask) = (&r[1], bitmap(&r[2]), bitmap(&r[3]));
            let want: u32 = r[4].parse().expect("indicator");
            assert_eq!(
                privileges::override_indicator(&values, &mask),
                want,
                "{name}: captures/accounts/p8-override.txt §1 says {want}"
            );
            if name == "ovvb" || name == "ovcab" {
                discriminating += 1;
            }
        }
        assert_eq!(
            discriminating, 2,
            "the two rows that rule out the class-relative reading must stay in the file"
        );
    }

    /// 515 Account Deleted: the raw login, no length prefix, no padding.
    #[test]
    fn account_deleted_pushes_carry_the_bare_login() {
        for r in rows("acctdeleted") {
            let login = utext(&r[1]);
            assert_eq!(hex(&records::build_account_deleted(&login)), r[2]);
        }
    }
}
