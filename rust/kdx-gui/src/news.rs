//! The News window: the tree of servers and their newsgroups, the posts in one
//! group newest-first, and the one post you are reading.
//!
//! Ported from `impl/kdx_gui.py::news_window`, `news_refresh`,
//! `refresh_news_tree`, `_news_tree`, `news_tree_select`, `_news_order`,
//! `_news_notified` and `on_news_message`, with two departures that are argued
//! below and one correction that is the whole reason this file has three panes
//! instead of two.
//!
//! # Global, and driven by the tree rather than by the front window
//!
//! *"The News window spans servers — that is what the tree is for — so it
//! cannot be driven by whichever server happens to be in front"*
//! (`news_refresh`). One window, `Role::News`, listing every connection; the
//! **data** is per-server and lives in [`ServerState`], so a 606 for a server
//! nobody is looking at still lands somewhere real. That is app contract §4's
//! rule applied to news: state is updated for every server, and this file only
//! ever copies state onto widgets.
//!
//! # Why three panes and not the Python's two
//!
//! `_render_posts` folds **every body of every post in the group** into one
//! list, and `_news_reflow` calls it again on every frame of a resize drag. A
//! group of 200 posts at `news::BODY_MAX` (16 KiB) is 3.2 MB of text wrapped
//! per drag frame, and any account that can post can make it so. That is
//! slice 6's remote UI freeze with two hundred copies of the input — the same
//! defect, not a similar one: peer text, measured, replayed on a gesture the
//! victim makes.
//!
//! Splitting the list of posts from the post being read bounds the wrapping to
//! **one post, capped at [`text::CLIP_PROSE`]**, and it is a better newsreader
//! besides: the subject list is a subject list, the reader is prose, and the
//! selected post is highlighted by the list widget rather than by shading
//! twenty rows of somebody else's block. The three loops app contract §4.3
//! forbids are forbidden here in particular:
//!
//! * nothing wraps a whole group — [`read_rows`] takes ONE [`Reading`];
//! * nothing re-wraps per paint — [`refresh`] copies stored rows, and the
//!   reader is re-folded only when the post, or the pane's WIDTH, changed;
//! * nothing walks peer text a character at a time — the folding is
//!   [`text::chat_rows`], which bisects.
//!
//! # Where the window's own memory lives, and why it is a `thread_local!`
//!
//! `kdx_ui::window::Window` has no slot for application data — the Python hangs
//! `win.tree_meta`, `win.line_owner` and `win.post_sel` off the window object,
//! and there is nowhere to hang them here. They cannot go in [`ServerState`]
//! either: the tree's selection, the group being viewed and the reader's
//! folding width are properties of the **one global window**, not of any one
//! server, and putting per-window state in a per-server table is how the
//! Python came to have one `self.path` for every connection (app contract
//! §5.1's reason for keying the file browser by server, running the other way).
//!
//! So it is a `thread_local!` beside the module that builds the widgets, and
//! that is sound rather than convenient: `ui` is `&mut`, only the UI thread
//! ever holds one, `Role::News` is a single window, and nothing in here is
//! `Send`. A test thread gets its own, which is exactly the isolation a test
//! wants.
//!
//! # 613 and 614 (§7.6), which arrive as pushes and not as replies
//!
//! Twelve bytes to **every** connected client, counter 0 and the server's own
//! reference — a client waiting for a reply-framed 613 correlated on its 611's
//! reference waits for ever, which `kdx-cli` learned expensively. What this
//! client does about one is [`notice_action`], and the three cases are not the
//! same case:
//!
//! * a 613 for a group whose board is **loaded** → move the Count *and* ask
//!   for the single post the push names, with a 609. That is what the vendor
//!   1.620 client does (`captures/rust5/tapA-full.txt` shows
//!   `613 -> 609 -> 610` on both tapped links); a 607 would re-read the whole
//!   group to learn one message.
//! * a 613 for a group that is **not** loaded → move the Count and nothing
//!   else. `NewsNotice::count` is authoritative for the Count alone.
//! * a 614 → move the Count and drop the row. A deletion needs no body, and
//!   `kdx_net::news`'s own note says so: *"a 614 carries everything a client
//!   needs to drop a row, so no 609 follows it."*
//!
//! **`NewsNotice::message_id` is an id, not a second count**, and they agree on
//! a stock `General News` for every post anybody tries first — which is
//! precisely the unvaried condition this project keeps being bitten by. The
//! test for it uses a fresh group, where the first post is id 2 in a group of
//! 1.
//!
//! # This file never touches a socket
//!
//! It names `kdx_net::news` for the record types and the request builders and
//! nothing else; every frame it wants goes out as an [`Action`] the shell turns
//! into a `NetCmd::Raw`.

use std::cell::RefCell;

use kdx_net::messages::kdx_to_unix_ms;
use kdx_net::news::{self, NewsMessage, NewsNotice, Newsgroup};
use kdx_ui::app::Ui;
use kdx_ui::list::{Cell, Column, ListView, RowStyle};
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, Scrollbar};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Theme, Widget, WidgetId};

use crate::ids;
use crate::markdown;
use crate::session::{LinkState, NetCmd, ServerId};
use crate::state::ServerState;
use crate::text::{self, Measurer};

// =============================================================================
// The window's own ids
// =============================================================================

/// The News window. One, globally — see the module comment.
pub const WIN: WidgetId = ids::NEWS_WIN;
const TREE: WidgetId = WIN + 0x01;
const POSTS: WidgetId = WIN + 0x02;
const READER: WidgetId = WIN + 0x03;
const STATUS: WidgetId = WIN + 0x04;
const B_REFRESH: WidgetId = WIN + 0x10;
const B_POST: WidgetId = WIN + 0x11;
const B_REPLY: WidgetId = WIN + 0x12;
const B_CLOSE: WidgetId = WIN + 0x13;

/// Whether an id belongs to this window, so the shell can route the block here
/// without knowing what is in it — `book::owns`'s shape.
pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + 0x1000).contains(&id)
}

// =============================================================================
// The layout
// =============================================================================

/// CLIENT size at scale 1.0 — the OS supplies the frame. The Python's News
/// window is 700x470 with two panes; ours carries a third and is 90 px taller
/// for it. Folded from the old 700x560 outer by (-2, -title_h-2).
const WIN_W: i32 = 698;
const WIN_H: i32 = 540;

/// The margin, and the gap between panes. `THEME.pad`.
const GAP: i32 = 6;

/// Below this there is no reading pane left. The toolkit's own default minimum
/// is 180x90, which for this layout leaves every pane negative; the clamps in
/// [`geom`] cope, but a window you can drag into nonsense is a window somebody
/// will drag into nonsense.
const MIN_W: i32 = 418;
const MIN_H: i32 = 300;

/// What is reserved BELOW the reading pane: the status line and the button row.
///
/// Every vertical number in [`geom`] is measured from the content height and
/// this constant, never from where a pane happens to be now — which is what
/// makes [`relayout`] idempotent. Computing "where the pane is now, plus the
/// growth" is the obvious thing to write and it walks the layout up the window
/// one drag at a time (`serverwin::fit` learned this the same way).
const BOTTOM_RESERVE: i32 = 56;

/// No pane is ever shorter than this, whatever the frame does.
const MIN_PANE_H: i32 = 54;

/// The tree and the post list take a fixed share of the room and the reader
/// takes the rest, because the reader is the thing you are actually looking at.
/// The Python gives its tree a third of a two-pane window; a third of a
/// three-pane one would leave the prose in a slot.
/// Chosen by looking at the picture: at 26/30 the tree shows five rows under
/// its header and the board six, which is the point at which each pane looks
/// like a list rather than like a slot. At 22/28 the tree cut the second
/// server off the bottom on a window that had only two.
const TREE_PCT: i32 = 26;
const POSTS_PCT: i32 = 30;

/// What `ListView::paint` takes off a column before it draws a cell into it
/// (`room = col.w - 6`). Text wider than that is cut and given an ellipsis, so
/// the fold has to be to this and not to the column — the same three pixels
/// that put `…` on the end of every folded row of `captures/rust9/gui-server.png`.
const CELL_MARGIN: i32 = 6;

/// How wide a post is folded when there is no window to measure — the design
/// width of the reading pane, so a post folded with the window shut and one
/// folded with it open agree.
const DEFAULT_READ_W: i32 = 698 - 2 * GAP - Scrollbar::W - 8 - CELL_MARGIN;

/// The four buttons, as `(id, x, width)` for a content panel `cw` wide.
///
/// One table, used by [`open`] and by [`relayout`], for the same reason
/// [`geom`] is one function: the design row and the resized row cannot then
/// disagree. Close is right-aligned but never allowed to overlap Reply — at
/// [`MIN_W`] there is exactly room, and a narrower window would otherwise
/// stack one button on top of another.
fn buttons(cw: i32) -> [(WidgetId, i32, i32); 4] {
    let close_x = (cw - GAP - 72).max(GAP + 204 + 78 + GAP);
    [
        (B_REFRESH, GAP, 72),
        (B_POST, GAP + 78, 120),
        (B_REPLY, GAP + 204, 78),
        (B_CLOSE, close_x, 72),
    ]
}

/// Where every pane goes, for a content panel of `w` x `h`.
///
/// One function, used by [`open`] and by [`relayout`], so the design layout and
/// the resized layout cannot disagree: at the design size this returns exactly
/// what `open` builds, and a resize is the same arithmetic with different
/// numbers.
fn geom(w: i32, h: i32) -> (Rect, Rect, Rect, i32, i32) {
    let pane_w = (w - 2 * GAP).max(120);
    let avail = (h - GAP - 2 - BOTTOM_RESERVE).max(3 * MIN_PANE_H);
    let tree_h = (avail * TREE_PCT / 100).max(MIN_PANE_H);
    let posts_h = (avail * POSTS_PCT / 100).max(MIN_PANE_H);
    let reader_h = (avail - tree_h - posts_h - 2 * GAP).max(MIN_PANE_H);
    let tree_y = GAP + 2;
    let posts_y = tree_y + tree_h + GAP;
    let reader_y = posts_y + posts_h + GAP;
    (
        Rect::new(GAP, tree_y, pane_w, tree_h),
        Rect::new(GAP, posts_y, pane_w, posts_h),
        Rect::new(GAP, reader_y, pane_w, reader_h),
        h - 46,
        h - 26,
    )
}

// =============================================================================
// What the window remembers
// =============================================================================

/// One row of the tree, by identity rather than by number.
///
/// Rows move as groups arrive, so a selection that follows the row NUMBER
/// selects something else — `refresh_news_tree`'s own reason for keeping
/// `tree_meta` at all.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TreeRow {
    Server(ServerId),
    Group(ServerId, u32),
}

/// One post, by identity: which server, which group, which message id.
///
/// Never an index into `news_msgs`: a 610 merged while you were reading
/// renumbers nothing, but a 607 that replaces the vector does, and an index
/// that survives it points at somebody else's post.
pub type PostKey = (ServerId, u32, u32);

/// The text of the post in the reading pane, already through [`text::clip`].
///
/// Held rather than re-derived so that [`relayout`] can re-fold on a width
/// change without reaching for [`ServerState`] — a resize is a `WindowResized`
/// and the toolkit hands it no state. It is one post, capped at
/// [`text::CLIP_PROSE`], which is the whole memory cost of this decision.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reading {
    pub title: String,
    pub byline: String,
    pub body: String,
}

/// The window's own memory. See the module comment for why it is here.
#[derive(Default)]
struct NewsUi {
    /// Row -> what it is, for the tree. The Python's `win.tree_meta`.
    tree: Vec<TreeRow>,
    /// Row -> which post, for the post list. The Python's `win.line_owner`,
    /// which had to map a row of PROSE back to a post because its two panes
    /// were one.
    posts: Vec<PostKey>,
    /// The group being read — `self.news_view`.
    view: Option<(ServerId, u32)>,
    /// The post being read.
    reading: Option<PostKey>,
    /// Its text, clipped.
    text: Reading,
    /// The width [`text`](Self::text) was folded to. A drag that changes only
    /// the height must not re-fold; app contract §5.3 asks for exactly this.
    wrapped_at: i32,
    /// How many times a post has been folded this run. See [`folds`].
    folds: u64,
}

thread_local! {
    static UI: RefCell<NewsUi> = RefCell::new(NewsUi::default());
}

/// Forget everything the window remembered. Called when it closes, so a second
/// opening does not restore a selection into a tree that has changed under it.
pub fn forget() {
    UI.with(|u| *u.borrow_mut() = NewsUi::default());
}

/// Which group the window is showing, if any. The shell needs it to answer
/// `Post Message…` from the menu bar rather than from the window's own button.
pub fn viewing() -> Option<(ServerId, u32)> {
    UI.with(|u| u.borrow().view)
}

/// Which post is selected, if any.
pub fn reading() -> Option<PostKey> {
    UI.with(|u| u.borrow().reading)
}

/// How many times this window has folded a post since the process started.
///
/// An instrument, and it is public because the property app contract §4.3
/// asks for — *no re-wrapping per paint*, and no re-folding on a drag that did
/// not change the reading pane's width — is otherwise an assertion nobody can
/// check: folding the same post to the same width twice produces the same rows,
/// so the output cannot tell you it happened. A counter can. It is a `u64` and
/// wraps only after 584 years of folding one post a nanosecond.
pub fn folds() -> u64 {
    UI.with(|u| u.borrow().folds)
}

// =============================================================================
// Pure: the tree
// =============================================================================

/// The tree's rows, their styles and what each row IS.
///
/// `_news_tree`, ported, including the `"- "` / `"+ "` prefix, the bold server
/// row, the four-space indent on a group and the Count column being the
/// server's group count on a server row and the group's message count on a
/// group row.
///
/// Every peer string — a server's announced name, a group's name and its
/// description — goes through [`text::clip`] at [`text::CLIP_CELL`] first. A
/// 606 bounds a name at 255 bytes and a description at 255 bytes, but *a bound
/// in a document is not a bound in a parser* (app contract §4.1), and a
/// `ListView` measures the whole of every cell of every row on every paint.
pub fn tree_rows(
    servers: &[&ServerState],
    th: &Theme,
) -> (Vec<Vec<Cell>>, Vec<RowStyle>, Vec<TreeRow>) {
    let mut rows = Vec::new();
    let mut styles = Vec::new();
    let mut meta = Vec::new();
    for st in servers {
        let name = if st.name.is_empty() {
            st.label.as_str()
        } else {
            st.name.as_str()
        };
        rows.push(vec![
            Cell::from(format!(
                "{}{}",
                if st.news_open { "- " } else { "+ " },
                text::clip(name, text::CLIP_CELL)
            )),
            Cell::from(st.newsgroups.len().to_string()),
            Cell::from(""),
        ]);
        styles.push(RowStyle {
            font: Some(th.font.bold()),
            ..RowStyle::default()
        });
        meta.push(TreeRow::Server(st.id));
        if !st.news_open {
            continue;
        }
        for g in &st.newsgroups {
            rows.push(vec![
                Cell::from(format!("    {}", text::clip(&g.name, text::CLIP_CELL))),
                Cell::from(g.messages.to_string()),
                Cell::from(text::clip(&g.description, text::CLIP_CELL)),
            ]);
            styles.push(RowStyle::default());
            meta.push(TreeRow::Group(st.id, g.group_id));
        }
    }
    (rows, styles, meta)
}

// =============================================================================
// Pure: the order of a board
// =============================================================================

/// Indices into `msgs`, newest first — `_news_order`, ported with its reason:
/// *"608 hands them over oldest-first, which is the order they were posted in.
/// A board is read from the top, so the newest post is the one that has to be
/// on screen without scrolling."*
///
/// The key is `(timestamp, id, index)` descending, and **the tie-break is not
/// decoration**: a server that stamps two posts in the same millisecond is not
/// hypothetical, and without the id the two would order by whatever the sort
/// felt like. `sort_by` in Rust is stable, so the third component only matters
/// for two posts sharing a timestamp AND an id — which is a server bug, and
/// ordering it by arrival is the least surprising answer to one.
pub fn order(msgs: &[NewsMessage]) -> Vec<usize> {
    let mut idx: Vec<usize> = (0..msgs.len()).collect();
    idx.sort_by(|&a, &b| {
        let ka = (msgs[a].timestamp, msgs[a].id, a);
        let kb = (msgs[b].timestamp, msgs[b].id, b);
        kb.cmp(&ka)
    });
    idx
}

// =============================================================================
// Pure: the columns
// =============================================================================

/// A wire timestamp (§6.3) as `YYYY-MM-DD HH:MM`, and **empty** for 0.
///
/// `news_when(short=True)` writes `"%d %b %Y %H:%M"`; this is the same
/// information in the tree's own ISO order, reusing [`text::iso`]'s calendar
/// rather than copying Howard Hinnant's `civil_from_days` into a third file.
/// Month names would need a locale this tree does not have and will not take —
/// `kdx-cli` made the same call, for the same reason, and says so.
///
/// A post with no timestamp — some servers leave it zero — shows nothing
/// rather than 1 January 1900, which is `news_when`'s own rule.
pub fn when(kdx_ms: u64) -> String {
    let Some(ms) = kdx_to_unix_ms(kdx_ms) else {
        return String::new();
    };
    let iso = text::iso(ms.div_euclid(1000));
    // `YYYY-MM-DDTHH:MM:SSZ` -> `YYYY-MM-DD HH:MM`. The string is ASCII by
    // construction, so a byte range is a character range here; it is built two
    // lines up rather than taken from anywhere.
    match (iso.get(..10), iso.get(11..16)) {
        (Some(d), Some(t)) => format!("{d} {t}"),
        _ => iso,
    }
}

/// The rows of the post list, newest first.
///
/// `from`, `login` and `title` are `u8`-bounded on the wire and clipped anyway
/// (app contract §4.1): a bound in a document is not a bound in a parser.
pub fn post_rows(msgs: &[NewsMessage], order: &[usize]) -> (Vec<Vec<Cell>>, Vec<(u32, u32)>) {
    let mut rows = Vec::with_capacity(order.len());
    let mut keys = Vec::with_capacity(order.len());
    for &i in order {
        let Some(m) = msgs.get(i) else { continue };
        rows.push(vec![
            Cell::from(when(m.timestamp)),
            Cell::from(text::clip(&m.from, text::CLIP_CELL)),
            Cell::from(text::clip(&m.title, text::CLIP_CELL)),
        ]);
        // `(group, message)` and not a whole [`PostKey`]: a `&[NewsMessage]`
        // does not know which SERVER it came from, and inventing a 0 for it
        // here would be a key that looks complete and is not.
        keys.push((m.group_id, m.id));
    }
    (rows, keys)
}

/// One post as the reading pane's three pieces of text, every one clipped.
///
/// The body is capped at [`text::CLIP_PROSE`] and not at the wire's 65 535,
/// because the next thing that happens to it is that it gets folded: 8 KiB
/// costs the fixed wrapper about 3.4 ms, and 64 KiB would cost eight times
/// that on every selection.
pub fn reading_of(m: &NewsMessage) -> Reading {
    let title = if m.title.is_empty() {
        "(no title)".to_string()
    } else {
        text::clip(&m.title, text::CLIP_CELL)
    };
    let who = text::clip(&m.from, text::CLIP_CELL);
    let login = text::clip(&m.login, text::CLIP_CELL);
    let stamp = when(m.timestamp);
    let byline = match (login.is_empty(), stamp.is_empty()) {
        (true, true) => format!("<{who}>"),
        (true, false) => format!("<{who}>  {stamp}"),
        (false, true) => format!("<{who}> ({login})"),
        (false, false) => format!("<{who}> ({login})  {stamp}"),
    };
    // `clip_prose`, not `clip`: `read_rows` splits the body into paragraphs
    // on `\n`, and `clip` would have turned every one into a space first.
    Reading {
        title,
        byline,
        body: text::clip_prose(&m.body, text::CLIP_PROSE),
    }
}

/// One post, folded into the rows the reading pane draws.
///
/// The title is bold and folded too — a 128-byte title is wider than the pane —
/// the byline is dim, then a blank row, then the body.
///
/// The body goes through the markdown renderer for the same reason
/// `_render_posts` does: *KDX carries plain text, so any Markdown in a post is
/// the poster's own convention — rendering it costs nothing and plain text
/// comes through unchanged.*
///
/// # Why this is not [`text::chat_rows`]
///
/// It nearly is, and the first version of this function was. The difference is
/// visible and was found by looking at `captures/rust10/gui-news-long.png`:
/// `chat_rows` puts [`text::INDENT`] on every row after the first, because a
/// chat line is `"<who> what they said"` and its continuations have to hang
/// under the name. A post has no speaker prefix — the byline is its own row —
/// so that indent turns every folded paragraph into a hanging indent, and a
/// post of solid prose ends up with one flush line and forty indented ones.
///
/// So the folding is done here: `\r\n` and `\r` normalised first and each
/// paragraph handled separately (`add_chat_line`'s reason — *a message may
/// itself contain newlines and without this a two-line message became one row
/// with a control character in the middle of it*), the markdown rendered per
/// paragraph, and every row of every rendered line folded to the same width
/// through [`text::wrap`], which is the bisecting search and the only one this
/// client is allowed to use on peer text.
pub fn read_rows(m: &mut Measurer, th: &Theme, r: &Reading, width: i32) -> Vec<(String, RowStyle)> {
    let bold = th.font.bold();
    let mut out: Vec<(String, RowStyle)> = Vec::new();
    for line in text::wrap(m, &r.title, width, bold) {
        out.push((
            line,
            RowStyle {
                font: Some(bold),
                ..RowStyle::default()
            },
        ));
    }
    out.push((
        r.byline.clone(),
        RowStyle {
            fg: Some(th.text_dim),
            ..RowStyle::default()
        },
    ));
    out.push((String::new(), RowStyle::default()));

    // `replace` twice, in this order: `\r\n` first, or the `\r` pass turns one
    // line break into two.
    let body = r.body.replace("\r\n", "\n").replace('\r', "\n");
    for para in body.split('\n') {
        for line in markdown::render(para, th) {
            let font = markdown::font_of(line.kind, th);
            // A paragraph that renders to nothing at all — a lone ``` fence —
            // leaves the pane unchanged rather than pushing a blank row, which
            // is what `render` returning an empty vector already says.
            for part in text::wrap(m, &line.text, width, font) {
                out.push((part, line.style.clone()));
            }
        }
    }
    out
}

// =============================================================================
// Pure: what a push means, and how a board is kept up to date
// =============================================================================

/// What a 613 or a 614 asks this client to do (§7.6). See the module comment.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notice {
    /// Move the Count and nothing else — the group's board is not loaded, so
    /// there is nothing to add a post to.
    CountOnly,
    /// Move the Count and fetch the one post the push named: 609, answered
    /// with a **bare** 610 record whose `+0x08` is the group id.
    Fetch { group_id: u32, message_id: u32 },
    /// Move the Count and drop that row. No frame goes out.
    Drop { group_id: u32, message_id: u32 },
}

impl Notice {
    /// The 609 payload this notice calls for, if it calls for one. The shell
    /// sends it as `NetCmd::Raw { msgtype: 609, payload }`; building it here
    /// keeps the opcode and its two words in the file that decided to ask.
    pub fn request(&self) -> Option<(u32, Vec<u8>)> {
        match *self {
            Notice::Fetch {
                group_id,
                message_id,
            } => Some((
                news::op::GET_NEWS_MESSAGE,
                news::build_get_news_message(group_id, message_id).to_vec(),
            )),
            _ => None,
        }
    }
}

/// What to do about one push.
///
/// `msgtype` is 613 or 614 and is taken rather than inferred, so the call site
/// says which push it is holding. Anything else is [`Notice::CountOnly`]: this
/// function will not guess.
///
/// **A group is "loaded" when its board is in `news_msgs`**, not when it is on
/// screen and not when it is selected. A group you read a minute ago and then
/// clicked away from still has a board, and a post that arrives for it must
/// land in it — otherwise clicking back shows a board that is quietly one post
/// short, with a Count beside it that says so.
pub fn notice_action(st: &ServerState, msgtype: u32, n: &NewsNotice) -> Notice {
    let loaded = st.news_msgs.contains_key(&n.group_id);
    match (msgtype, loaded) {
        (news::op::NEWS_MESSAGE_POSTED, true) => Notice::Fetch {
            group_id: n.group_id,
            message_id: n.message_id,
        },
        (news::op::NEWS_MESSAGE_DELETED, true) => Notice::Drop {
            group_id: n.group_id,
            message_id: n.message_id,
        },
        _ => Notice::CountOnly,
    }
}

/// Move a group's Count from a push — `_news_notified`, ported with its reason:
/// *"The vendor server sends no 606 after a post, so this number is the only
/// chance the tree gets to be right without a 605 round trip — and a Count that
/// needs a round trip is a Count that is wrong for as long as the round trip
/// takes."*
///
/// The field is a `u16` and the push carries a `u32`; a count that does not fit
/// is clamped rather than wrapped, because a group of 70 000 posts showing
/// "4464" is worse than one showing "65535".
pub fn set_count(groups: &mut [Newsgroup], group_id: u32, count: u32) -> bool {
    for g in groups.iter_mut() {
        if g.group_id == group_id {
            g.messages = u16::try_from(count).unwrap_or(u16::MAX);
            return true;
        }
    }
    false
}

/// Merge one 610 into a board — `on_news_message`, ported: *"It is merged into
/// the board on screen rather than replacing it, because that is all the vendor
/// client does with it: it does not re-read the group after a post."*
///
/// Replaces the post with the same id if there is one, appends otherwise. Ids
/// are never reused within a group (`impl/kdxsrv/news.py`), so identity is the
/// id and never the position.
pub fn merge_post(msgs: &mut Vec<NewsMessage>, m: NewsMessage) {
    match msgs.iter().position(|x| x.id == m.id) {
        Some(i) => msgs[i] = m,
        None => msgs.push(m),
    }
}

/// Drop the post a 614 named. `true` when there was one to drop.
pub fn drop_post(msgs: &mut Vec<NewsMessage>, message_id: u32) -> bool {
    let before = msgs.len();
    msgs.retain(|m| m.id != message_id);
    msgs.len() != before
}

/// Whether a board still disagrees with the Count the server gave, in which
/// case only a full 607 can close the gap — `on_news_message`'s last act,
/// ported: *"The 613 already told us how many posts the group holds now. If one
/// message did not make the board add up — we were away, or several posts
/// landed while this one was in flight — the single fetch was not enough."*
pub fn needs_reread(groups: &[Newsgroup], group_id: u32, have: usize) -> bool {
    groups
        .iter()
        .find(|g| g.group_id == group_id)
        .is_some_and(|g| g.messages as usize != have)
}

// =============================================================================
// Building the window
// =============================================================================

/// Open the News window. **Does not register itself** — the shell's `show`
/// does that, and it is the only place raise-or-build is written.
pub fn open(ui: &mut Ui, servers: &[&ServerState], ev: &mut Vec<Event>) -> WidgetId {
    let th = ui.theme().clone();
    let mut win = Window::new(
        WIN,
        Rect::new(180, 40, WIN_W, WIN_H),
        "Kadex News",
    );
    win.min_w = MIN_W;
    win.min_h = MIN_H;

    let (tree_r, posts_r, read_r, status_y, btn_y) = geom(WIN_W, WIN_H);

    let tree = ListView::new(
        TREE,
        tree_r,
        vec![
            Column::new("Name", 330),
            Column::new("Count", 56),
            Column::new("Description", 280),
        ],
        &th,
    );
    let posts = ListView::new(
        POSTS,
        posts_r,
        vec![
            Column::new("When", 150),
            Column::new("From", 140),
            Column::new("Subject", 380),
        ],
        &th,
    );
    // Headerless: it is prose, not a table, and `ListView` only filters lists
    // that have headers — the same call `serverwin`'s chat log makes.
    let reader = ListView::new(
        READER,
        read_r,
        vec![Column::new("", read_r.w - Scrollbar::W - 8)],
        &th,
    )
    .headers(false);

    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(tree));
        c.add(Box::new(posts));
        c.add(Box::new(reader));
        // Built WITH an explicit colour: `Label` stores one colour and
        // `remap_colors` moves only what is stored, so a label built with
        // `None` can never be recoloured — by a red refusal here or by an
        // appearance change later (app contract §3.1).
        c.add(Box::new(
            Label::new(STATUS, Point::new(GAP + 2, status_y), "")
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(WIN_W - 14),
        ));
        // Spelled exactly `Close`, because `WindowSet::on_key` finds a button
        // named `Cancel` or `Close` for Escape. Renaming it takes Escape away
        // from this window silently.
        let names = [
            (B_REFRESH, "Refresh"),
            (B_POST, "Post Message..."),
            (B_REPLY, "Reply..."),
            (B_CLOSE, "Close"),
        ];
        for ((id, x, bw), (_, text)) in buttons(WIN_W).into_iter().zip(names) {
            c.add(Box::new(Button::new(id, Point::new(x, btn_y), bw, text, &th)));
        }
    }

    let id = ui.windows_mut().add_window(win);
    // A window with a selection restored into a tree it has never drawn would
    // be selecting a row number from a previous life.
    forget();
    refresh(ui, id, servers);
    // The window set may have produced events (a raise, a deactivation) and they
    // belong to the caller's list — `open` never runs its own dispatch.
    let _ = ev;
    id
}

/// Is it on screen? The window set is the authority, never a remembered flag.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Say something on the window's own status line.
pub fn set_status(ui: &mut Ui, win: WidgetId, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), STATUS) {
        l.set_text(text.to_string());
    }
}

/// How wide a post is folded, in pixels: the reading pane's COLUMN, less what
/// `ListView::paint` takes off it. [`DEFAULT_READ_W`] when the window is shut.
pub fn read_width(ui: &Ui) -> i32 {
    ui.windows()
        .window(WIN)
        .and_then(|w| find(&w.content, READER))
        .and_then(|w| w.as_any().downcast_ref::<ListView>())
        .and_then(|lv| lv.columns().first().map(|c| c.w - CELL_MARGIN))
        .unwrap_or(DEFAULT_READ_W)
        .max(80)
}

// =============================================================================
// State -> widgets
// =============================================================================

/// Copy the servers' news onto the window. A no-op when it is not there.
///
/// The `window_mut` below is this module's only "is it on screen" test, and
/// nothing above it may decide that an event does not matter (app contract
/// §3.3).
///
/// Three things happen, in this order and for this reason: the tree is rebuilt
/// and its selection put back on the same *thing*; the post list is rebuilt for
/// whichever group is being viewed; and the reading pane is re-folded **only
/// if** the post it is showing changed, or the width did. A refresh that
/// re-folded unconditionally would be app contract §4.3's second forbidden
/// loop with a 610 push as its trigger.
pub fn refresh(ui: &mut Ui, win: WidgetId, servers: &[&ServerState]) {
    let th = ui.theme().clone();
    let (rows, styles, meta) = tree_rows(servers, &th);

    // The group being viewed may belong to a server that has gone. Ids are
    // never reused, so this can only mean the connection was discarded.
    UI.with(|u| {
        let mut u = u.borrow_mut();
        if let Some((s, _)) = u.view {
            if !servers.iter().any(|st| st.id == s) {
                u.view = None;
                u.reading = None;
                u.text = Reading::default();
            }
        }
    });

    let (posts_rows, post_keys, note) = post_pane(servers);
    let width = read_width(ui);
    let reader = reader_rows(ui, servers, width, &th);

    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let c = w.content_mut();

    // --- the tree, holding the selection on the same thing ------------------
    let keep = UI.with(|u| {
        let u = u.borrow();
        find(&*c, TREE)
            .and_then(|x| x.as_any().downcast_ref::<ListView>())
            .and_then(|lv| lv.selected())
            .and_then(|i| u.tree.get(i).copied())
    });
    if let Some(lv) = widget_mut::<ListView>(c, TREE) {
        lv.set_rows(rows, styles);
        if let Some(k) = keep {
            lv.set_selected(meta.iter().position(|m| *m == k));
        }
    }

    // --- the post list ------------------------------------------------------
    let keep_post = UI.with(|u| u.borrow().reading);
    if let Some(lv) = widget_mut::<ListView>(c, POSTS) {
        lv.set_rows(posts_rows, Vec::new());
        lv.set_selected(keep_post.and_then(|k| post_keys.iter().position(|p| *p == k)));
    }

    // --- the reading pane ---------------------------------------------------
    match reader {
        Reader::Keep => {}
        Reader::Clear => {
            if let Some(lv) = widget_mut::<ListView>(c, READER) {
                lv.set_rows(Vec::new(), Vec::new());
                lv.set_selected(None);
            }
        }
        Reader::Rows(rrows, at) => {
            if let Some(lv) = widget_mut::<ListView>(c, READER) {
                let cells: Vec<Vec<Cell>> = rrows
                    .iter()
                    .map(|(t, _)| vec![Cell::from(t.as_str())])
                    .collect();
                let sty: Vec<RowStyle> = rrows.iter().map(|(_, s)| s.clone()).collect();
                lv.set_rows(cells, sty);
            }
            UI.with(|u| u.borrow_mut().wrapped_at = at);
        }
    }

    if let Some(n) = note {
        if let Some(l) = widget_mut::<Label>(c, STATUS) {
            l.set_text(n);
        }
    }

    UI.with(|u| {
        let mut u = u.borrow_mut();
        u.tree = meta;
        u.posts = post_keys;
    });
}

/// The post list's rows for whichever group is being viewed, plus the note the
/// status line should carry.
///
/// **The board is capped at [`text::NEWS_POSTS_MAX`]**, newest first, and the
/// note says so when it bites. A `ListView` measures every cell of every row on
/// every paint, so a ten-thousand-post group would be ten thousand `fit_text`
/// calls a frame — and a board is read from the top, so the five hundred it
/// keeps are the five hundred anybody scrolls to.
fn post_pane(servers: &[&ServerState]) -> (Vec<Vec<Cell>>, Vec<PostKey>, Option<String>) {
    let Some((sid, gid)) = viewing() else {
        return (Vec::new(), Vec::new(), None);
    };
    let Some(st) = servers.iter().find(|s| s.id == sid) else {
        return (Vec::new(), Vec::new(), None);
    };
    let Some(msgs) = st.news_msgs.get(&gid) else {
        return (
            vec![vec![
                Cell::from("fetching messages ..."),
                Cell::from(""),
                Cell::from(""),
            ]],
            Vec::new(),
            None,
        );
    };
    let ord = order(msgs);
    let total = ord.len();
    let shown = total.min(text::NEWS_POSTS_MAX);
    let (rows, keys) = post_rows(msgs, &ord[..shown]);
    // The server is added here, in the one function that knows it, so a row and
    // its key cannot disagree about which board they belong to.
    let keys = keys.into_iter().map(|(g, m)| (sid, g, m)).collect();
    let note = if total > shown {
        Some(format!(
            "showing the newest {shown} of {total} posts in this group"
        ))
    } else {
        None
    };
    (rows, keys, note)
}

/// The reading pane's rows, and the width they were folded to — `None` when
/// nothing has changed and the rows on screen are still right.
///
/// This is the one place the "did it change?" question is asked, and it is
/// asked against the **text**, not against a dirty flag: a 610 that replaced
/// the post being read changes the text, a 613 for another group does not, and
/// a resize that changed only the height changes neither.
fn reader_rows(ui: &Ui, servers: &[&ServerState], width: i32, th: &Theme) -> Reader {
    let (key, had, was) = UI.with(|u| {
        let u = u.borrow();
        (u.reading, u.text.clone(), u.wrapped_at)
    });
    let Some((sid, gid, mid)) = key else {
        return Reader::Keep;
    };
    let found = servers
        .iter()
        .find(|s| s.id == sid)
        .and_then(|st| st.news_msgs.get(&gid))
        .and_then(|msgs| msgs.iter().find(|m| m.id == mid))
        .map(reading_of);
    // The post is gone: a 614 removed it, or a 607 came back without it. It
    // must LEAVE the pane rather than sit there being read after it has been
    // deleted, which is the one thing a stale reading pane can do that a stale
    // list cannot.
    let Some(now) = found else {
        UI.with(|u| {
            let mut u = u.borrow_mut();
            u.reading = None;
            u.text = Reading::default();
        });
        return Reader::Clear;
    };
    if now == had && was == width {
        return Reader::Keep;
    }
    let rows = fold(ui, &now, width, th);
    UI.with(|u| u.borrow_mut().text = now);
    Reader::Rows(rows, width)
}

/// What [`reader_rows`] decided. Three answers and not two: "nothing changed"
/// and "there is nothing to show any more" are different instructions to the
/// widget, and collapsing them leaves a deleted post on screen.
enum Reader {
    Keep,
    Rows(Vec<(String, RowStyle)>, i32),
    Clear,
}

/// Fold one post with the client's own measurer.
///
/// A [`Measurer`] of this module's own rather than the shell's: `refresh` takes
/// no `&mut Client`, and building one costs a `NullSurface` whose glyph cache is
/// then thrown away. That is acceptable **only** because this happens once per
/// selection and once per width change — never per paint, and never per post.
/// It is written down because a future caller that folded per row would make it
/// a real cost.
fn fold(ui: &Ui, r: &Reading, width: i32, th: &Theme) -> Vec<(String, RowStyle)> {
    UI.with(|u| u.borrow_mut().folds += 1);
    let mut m = Measurer::new(ui.user_scale());
    read_rows(&mut m, th, r, width)
}

// =============================================================================
// Geometry
// =============================================================================

/// Answer a `WindowResized`: put the three panes back where [`geom`] says they
/// go, and re-fold the post being read **only if the reading pane's width
/// actually changed**.
///
/// `Window::reflow` has already run — the toolkit calls it from `resize` before
/// the event — and it has done what follows from "the biggest list is the main
/// area", which here is the reading pane. What does not follow from that is
/// that the tree and the post list should keep their share of the height and
/// grow in width with the frame; reflow leaves a child above the main area
/// entirely alone.
///
/// Everything is computed from the content panel, so calling this twice changes
/// nothing the second time.
pub fn relayout(ui: &mut Ui, win: WidgetId) {
    let th = ui.theme().clone();
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let (cw, ch) = {
        let r = w.content_mut().base().rect;
        (r.w, r.h)
    };
    let (tree_r, posts_r, read_r, status_y, btn_y) = geom(cw, ch);
    let c = w.content_mut();

    for (id, r) in [(TREE, tree_r), (POSTS, posts_r), (READER, read_r)] {
        if let Some(lv) = widget_mut::<ListView>(c, id) {
            let dw = r.w - lv.base().rect.w;
            lv.base_mut().rect = r;
            // The scrollbar is a child at a fixed offset inside the list's own
            // rect, so it does not follow a rect written straight into it;
            // `on_stretch` is the toolkit's own "you moved me, fix your bar",
            // and it gives the width delta to the last column.
            lv.on_stretch(dw, 0);
        }
    }
    // The reader's single column is set outright rather than by delta: it is
    // the number the folding width is derived from, and a column that drifted
    // by a pixel per drag would fold to a width the pane does not have.
    if let Some(lv) = widget_mut::<ListView>(c, READER) {
        let pane_w = lv.base().rect.w;
        if let Some(col) = lv.columns_mut().first_mut() {
            col.w = (pane_w - Scrollbar::W - 8).max(40);
        }
    }
    // The label's `max_w` is fixed at build time — the toolkit has no
    // `Label::set_max_w` — so a narrowed window relies on the frame's own clip
    // rather than on an ellipsis. Named in the report; it is one line in
    // `widgets.rs` and not this file's to write.
    if let Some(l) = widget_mut::<Label>(c, STATUS) {
        l.base_mut().rect.y = status_y;
    }
    // The WIDTH is written back as well as the position, and that is not
    // belt-and-braces: `Window::reflow` reads "this child's right edge is
    // within 8 px of the main area's right edge, and it is below it" as "grow
    // with it", which is true of the reading pane's own right edge and of
    // Close's. Shrinking the window from 700 to 420 therefore gave Close a
    // width of 72 - 280 = **-208** and it vanished. Found by looking at
    // `captures/rust10/gui-news-narrow.png`, which is what that picture is
    // for.
    for (id, x, bw) in buttons(cw) {
        if let Some(b) = widget_mut::<Button>(c, id) {
            b.base_mut().rect.x = x;
            b.base_mut().rect.y = btn_y;
            b.base_mut().rect.w = bw;
        }
    }

    // Re-fold, if and only if the width the rows were folded to is no longer
    // the width they are drawn into. A drag that changes only the height must
    // not re-fold — app contract §5.3, and the reason is that a drag is a
    // stream of these events.
    let width = read_width(ui);
    let (key, had, was) = UI.with(|u| {
        let u = u.borrow();
        (u.reading, u.text.clone(), u.wrapped_at)
    });
    if key.is_none() || was == width {
        return;
    }
    let rows = fold(ui, &had, width, &th);
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(lv) = widget_mut::<ListView>(w.content_mut(), READER) {
        let cells: Vec<Vec<Cell>> = rows
            .iter()
            .map(|(t, _)| vec![Cell::from(t.as_str())])
            .collect();
        let sty: Vec<RowStyle> = rows.iter().map(|(_, s)| s.clone()).collect();
        lv.set_rows(cells, sty);
    }
    UI.with(|u| u.borrow_mut().wrapped_at = width);
}

// =============================================================================
// Events
// =============================================================================

/// What an event in the News window wants the shell to do. Everything else the
/// window did itself.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    None,
    /// 605 to every live server — the Refresh button, and the window's opening.
    RefreshAll,
    /// 605 to one server: its node was expanded and it has no groups yet.
    ///
    /// `open` is what the shell must write into `ServerState::news_open`, and
    /// it is carried rather than toggled here because this file holds a `&`.
    Expand {
        server: ServerId,
        open: bool,
        fetch: bool,
    },
    /// 607: load, or re-read, this group's board.
    Load { server: ServerId, group: u32 },
    /// The board is already right; just show it.
    Show { server: ServerId, group: u32 },
    /// Open the compose window on this group.
    Compose { server: ServerId, group: u32 },
    /// Open it as a reply to this post.
    Reply {
        server: ServerId,
        group: u32,
        message: u32,
    },
    /// 612 Delete News Message.
    ///
    /// **No confirmation window**, unlike a newsgroup's 601. A newsgroup takes
    /// every post in it with it; one post is one post, the 614 that follows
    /// updates the board on its own, and a box in front of every delete is the
    /// kind of friction that makes a moderator stop moderating. The command's
    /// label carries no ellipsis for the same reason — `menu.rs` treats that as
    /// the promise that a window opens.
    Delete {
        server: ServerId,
        group: u32,
        message: u32,
    },
    /// A second-click on the tree asked for commands.
    ///
    /// `node` is a [`TreeRow`] and therefore an identity — which server, which
    /// group — and not a row number, for the reason [`TreeRow`] exists at all:
    /// *"rows move as groups arrive"*. A 606 answering somebody else's Refresh
    /// can land between the second-click and the pick and push every group down
    /// a line.
    TreeContext {
        at: Point,
        node: Option<TreeRow>,
    },
    /// A second-click on the post list asked for commands.
    ///
    /// `post` is a [`PostKey`], for the same reason: a 607 replaces the whole
    /// vector and renumbers it. `row` travels beside it only so the menu can
    /// grey `Reply…` rather than drop it.
    PostsContext {
        at: Point,
        row: Option<usize>,
        post: Option<PostKey>,
    },
    Close,
}

impl Action {
    /// What this action asks the session for, if anything. A command and
    /// not a frame: the KDX worker sends a 605/607/612 for these, a Hotline
    /// worker its own transactions (`docs/hotline-protocol.md` §10).
    pub fn command(&self) -> Option<NetCmd> {
        match *self {
            Action::Expand { fetch: true, .. } | Action::RefreshAll => Some(NetCmd::NewsGroups),
            Action::Load { group, .. } => Some(NetCmd::NewsLoad { group }),
            // The 614 that follows is already parsed and already applied —
            // `notice_action` and `drop_post` — so this sends and nothing else.
            Action::Delete { group, message, .. } => Some(NetCmd::NewsDelete { group, message }),
            _ => None,
        }
    }
}

/// One event that belongs to this window.
pub fn on_event(ui: &mut Ui, servers: &[&ServerState], e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::WindowResized, WIN) => {
            relayout(ui, WIN);
            Action::None
        }
        // The window is gone: forget the row numbers, or a second opening
        // restores a selection into a tree that has changed under it. Guarded
        // on the window set rather than taken on faith, for the reason
        // `newspost::on_event` gives: a close and a rebuild in one tick would
        // otherwise clear what the rebuild had just set.
        (EventKind::WindowClosed, WIN) => {
            if !is_open(ui) {
                forget();
            }
            Action::None
        }

        // --- the tree ------------------------------------------------------
        (EventKind::Selected(i), TREE) | (EventKind::Activated(i), TREE) => {
            let row = UI.with(|u| u.borrow().tree.get(*i).copied());
            match row {
                Some(TreeRow::Server(s)) => on_server_row(ui, servers, s),
                Some(TreeRow::Group(s, g)) => on_group_row(ui, servers, s, g),
                None => Action::None,
            }
        }

        // --- the post list -------------------------------------------------
        (EventKind::Selected(i), POSTS) => {
            select_post(ui, servers, *i);
            Action::None
        }
        // Double-click a post: answer it. `news_window`'s own
        // `on_activate=lambda i: self.news_reply_window()`, ported — reading a
        // post and answering it are the two halves of the same gesture.
        (EventKind::Activated(i), POSTS) => {
            select_post(ui, servers, *i);
            reply_action(ui)
        }

        // --- the two context menus -----------------------------------------
        //
        // Resolved to an identity here and now, never carried as a row: see
        // `Action::TreeContext`. `ListView` has already selected the row the
        // second-click landed on, so the reading pane and the menu agree — but
        // that selection is a side effect, and what the menu acts on is what is
        // read out of `UI` on this line.
        (EventKind::ContextRequested { row, at }, TREE) => Action::TreeContext {
            at: *at,
            node: row.and_then(|i| UI.with(|u| u.borrow().tree.get(i).copied())),
        },
        (EventKind::ContextRequested { row, at }, POSTS) => {
            // One `and_then`, so `row` and `post` cannot disagree: a row past
            // the last post is no row at all, and the menu greys `Reply…`.
            let hit = row.and_then(|i| {
                UI.with(|u| u.borrow().posts.get(i).copied()).map(|key| (i, key))
            });
            // The second-click already moved the selection, so fold the post
            // into the reading pane: a `Reply…` picked off this menu and the
            // Reply button beside it must quote the same post.
            if let Some((i, _)) = hit {
                select_post(ui, servers, i);
            }
            Action::PostsContext {
                at: *at,
                row: hit.map(|(i, _)| i),
                post: hit.map(|(_, key)| key),
            }
        }

        // --- the buttons ---------------------------------------------------
        (EventKind::Clicked, B_REFRESH) => Action::RefreshAll,
        (EventKind::Clicked, B_POST) => match viewing() {
            Some((server, group)) => Action::Compose { server, group },
            None => {
                set_status(ui, WIN, "select a newsgroup to post in");
                Action::None
            }
        },
        (EventKind::Clicked, B_REPLY) => reply_action(ui),
        (EventKind::Clicked, B_CLOSE) => Action::Close,
        _ => Action::None,
    }
}

/// A server row: open or close its node. `news_tree_select`, ported — including
/// its "and if it is empty, ask" — because a node that opens onto nothing is
/// indistinguishable from a server with no newsgroups.
fn on_server_row(ui: &mut Ui, servers: &[&ServerState], s: ServerId) -> Action {
    let Some(st) = servers.iter().find(|x| x.id == s) else {
        return Action::None;
    };
    let open = !st.news_open;
    let fetch = open && st.newsgroups.is_empty() && matches!(st.link, LinkState::Up);
    if open && st.newsgroups.is_empty() && !matches!(st.link, LinkState::Up) {
        set_status(ui, WIN, "not connected to that server");
    }
    Action::Expand {
        server: s,
        open,
        fetch,
    }
}

/// A group row: show its board, and fetch it when what we hold is not what the
/// server says it has.
///
/// **A divergence from `news_tree_select`, and it is deliberate.** The Python
/// sends a 607 on every click, so clicking back to a group you read a minute
/// ago blanks the pane to `"fetching messages ..."` and costs a round trip to
/// redraw what was already there. The board is kept per group in
/// [`ServerState::news_msgs`] and a 613 keeps it current, so the fetch is made
/// when the board is missing, or when the Count the server last gave disagrees
/// with what we hold — which is [`needs_reread`], the same reconciliation
/// `on_news_message` does after a 610.
fn on_group_row(ui: &mut Ui, servers: &[&ServerState], s: ServerId, g: u32) -> Action {
    let Some(st) = servers.iter().find(|x| x.id == s) else {
        return Action::None;
    };
    UI.with(|u| {
        let mut u = u.borrow_mut();
        if u.view != Some((s, g)) {
            u.view = Some((s, g));
            u.reading = None;
            u.text = Reading::default();
        }
    });
    // Whatever the last group left on the status line does not belong to this
    // one.
    set_status(ui, WIN, "");
    let have = st.news_msgs.get(&g).map(|m| m.len());
    let stale = match have {
        None => true,
        Some(n) => needs_reread(&st.newsgroups, g, n),
    };
    // Draw the new board — or the `fetching messages ...` placeholder — from
    // here rather than leaving it to the shell. A `Show` changes no state at
    // all, so a shell that refreshed only on a state change would leave the
    // previous group's posts on screen under the newly selected row.
    refresh(ui, WIN, servers);
    if stale && matches!(st.link, LinkState::Up) {
        Action::Load {
            server: s,
            group: g,
        }
    } else {
        Action::Show {
            server: s,
            group: g,
        }
    }
}

/// Select post `row` and fold it into the reading pane.
fn select_post(ui: &mut Ui, servers: &[&ServerState], row: usize) {
    let key = UI.with(|u| u.borrow().posts.get(row).copied());
    let Some(key) = key else { return };
    UI.with(|u| u.borrow_mut().reading = Some(key));
    // `refresh` folds it: the reading pane is rebuilt from state, from the one
    // place that decides whether anything changed, and never from here.
    refresh(ui, WIN, servers);
}

/// Reply to whatever is selected — `news_reply_window`'s refusal included.
fn reply_action(ui: &mut Ui) -> Action {
    match reading() {
        Some((server, group, message)) => Action::Reply {
            server,
            group,
            message,
        },
        None => {
            set_status(ui, WIN, "select a post to reply to");
            Action::None
        }
    }
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn msg(id: u32, ts: u64, title: &str, body: &str) -> NewsMessage {
        NewsMessage {
            id,
            timestamp: ts,
            group_id: 1,
            from: "wren".into(),
            login: "wren".into(),
            title: title.into(),
            body: body.into(),
        }
    }

    fn group(id: u32, name: &str, n: u16) -> Newsgroup {
        Newsgroup {
            group_id: id,
            timestamp: 0,
            messages: n,
            name: name.into(),
            description: format!("{name} description"),
        }
    }

    fn server(id: ServerId, name: &str) -> ServerState {
        let mut st = ServerState::new(id, "127.0.0.1", 10600 + id as u16);
        st.name = name.to_string();
        st.link = LinkState::Up;
        st
    }

    /// Newest first, and the tie-break is the id — which is the case a server
    /// that stamps two posts in the same millisecond produces, and it is not
    /// hypothetical.
    #[test]
    fn a_board_is_read_from_the_top_and_ties_break_on_the_id() {
        let msgs = vec![
            msg(1, 1_000, "oldest", ""),
            msg(2, 5_000, "tied, lower id", ""),
            msg(3, 5_000, "tied, higher id", ""),
            msg(4, 2_000, "middle", ""),
        ];
        let ord = order(&msgs);
        assert_eq!(ord, vec![2, 1, 3, 0], "{ord:?}");
        // And a post with no timestamp at all sorts last rather than crashing
        // or floating to the top.
        let mut with_zero = msgs.clone();
        with_zero.push(msg(9, 0, "no timestamp", ""));
        assert_eq!(*order(&with_zero).last().unwrap(), 4);
    }

    /// A group nobody has posted to shows nothing in the When column, not
    /// 1 January 1900 — `news_when`'s own rule.
    #[test]
    fn a_zero_timestamp_shows_nothing() {
        assert_eq!(when(0), "");
        // 4e12 ms after 1900-01-01 is 1,791,011,200 s after 1970, which is
        // 2026-10-03T07:06:40Z. The minute is shown and the seconds are not.
        assert_eq!(when(4_000_000_000_000), "2026-10-03 07:06");
    }

    /// The Count moves, and a count too big for the field is clamped rather
    /// than wrapped.
    #[test]
    fn a_push_moves_the_count() {
        let mut gs = vec![group(1, "General News", 2), group(2, "Other", 0)];
        assert!(set_count(&mut gs, 2, 41));
        assert_eq!(gs[1].messages, 41);
        assert!(!set_count(&mut gs, 99, 1));
        assert!(set_count(&mut gs, 1, 70_000));
        assert_eq!(gs[0].messages, u16::MAX);
    }

    /// The standing lesson, in one test. `message_id` is an id and not a second
    /// count: on a stock `General News` they agree for every post anybody tries
    /// first, and they come apart on a fresh group, where the first post is
    /// **id 2 in a group of 1**.
    #[test]
    fn a_613_asks_for_the_id_it_names_and_not_for_the_count() {
        let mut st = server(1, "board");
        st.newsgroups = vec![group(7, "fresh", 0)];
        st.news_msgs.insert(7, Vec::new());
        let n = NewsNotice {
            group_id: 7,
            message_id: 2,
            count: 1,
        };
        let act = notice_action(&st, news::op::NEWS_MESSAGE_POSTED, &n);
        assert_eq!(
            act,
            Notice::Fetch {
                group_id: 7,
                message_id: 2
            }
        );
        let (op, payload) = act.request().expect("a 609");
        assert_eq!(op, 609);
        assert_eq!(payload, news::build_get_news_message(7, 2).to_vec());
    }

    /// A push for a group whose board is not loaded moves the Count and sends
    /// nothing — `NewsNotice::count` is authoritative for that alone.
    #[test]
    fn a_613_for_an_unloaded_group_puts_no_frame_on_the_wire() {
        let mut st = server(1, "board");
        st.newsgroups = vec![group(7, "fresh", 0)];
        let n = NewsNotice {
            group_id: 7,
            message_id: 2,
            count: 1,
        };
        let act = notice_action(&st, news::op::NEWS_MESSAGE_POSTED, &n);
        assert_eq!(act, Notice::CountOnly);
        assert!(act.request().is_none());
        // And the Count still moves, which is the whole point of the push.
        assert!(set_count(&mut st.newsgroups, 7, n.count));
        assert_eq!(st.newsgroups[0].messages, 1);
    }

    /// A 614 drops a row and asks for nothing: a deletion needs no body.
    #[test]
    fn a_614_drops_the_row_without_a_round_trip() {
        let mut st = server(1, "board");
        st.newsgroups = vec![group(1, "General News", 3)];
        st.news_msgs
            .insert(1, vec![msg(1, 10, "a", ""), msg(2, 20, "b", "")]);
        let n = NewsNotice {
            group_id: 1,
            message_id: 2,
            count: 1,
        };
        let act = notice_action(&st, news::op::NEWS_MESSAGE_DELETED, &n);
        assert_eq!(
            act,
            Notice::Drop {
                group_id: 1,
                message_id: 2
            }
        );
        assert!(act.request().is_none());
        let msgs = st.news_msgs.get_mut(&1).unwrap();
        assert!(drop_post(msgs, 2));
        assert!(!drop_post(msgs, 2));
        assert_eq!(msgs.len(), 1);
    }

    /// A 610 replaces the post with the same id and appends anything else —
    /// ids are never reused, so identity is the id and never the position.
    #[test]
    fn a_610_is_merged_and_not_appended_twice() {
        let mut msgs = vec![msg(1, 10, "a", ""), msg(2, 20, "b", "")];
        merge_post(&mut msgs, msg(2, 20, "b, edited", "body"));
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[1].title, "b, edited");
        merge_post(&mut msgs, msg(3, 30, "c", ""));
        assert_eq!(msgs.len(), 3);
    }

    /// And when the board still does not add up, only a 607 can close the gap.
    #[test]
    fn a_board_that_does_not_add_up_asks_for_the_whole_group() {
        let gs = vec![group(1, "General News", 3)];
        assert!(needs_reread(&gs, 1, 2));
        assert!(!needs_reread(&gs, 1, 3));
        // A group we have never heard of is not a reason to re-read anything.
        assert!(!needs_reread(&gs, 9, 0));
    }

    /// Every peer string in the tree is clipped, and the tree's shape is the
    /// Python's: a bold server row, its groups indented under it, and a `+`
    /// when the node is shut.
    #[test]
    fn the_tree_clips_every_peer_string_and_collapses_one_server_at_a_time() {
        let th = Theme::default();
        let mut a = server(1, &"A".repeat(4000));
        a.newsgroups = vec![group(1, &"g".repeat(4000), 3)];
        let mut b = server(2, "B");
        b.newsgroups = vec![group(1, "one", 0), group(2, "two", 0)];
        b.news_open = false;

        let (rows, styles, meta) = tree_rows(&[&a, &b], &th);
        // A: server row + one group. B: server row only, because it is shut.
        assert_eq!(rows.len(), 3);
        assert_eq!(
            meta,
            vec![
                TreeRow::Server(1),
                TreeRow::Group(1, 1),
                TreeRow::Server(2)
            ]
        );
        assert!(styles[0].font.is_some_and(|f| f.style.bold));
        assert!(styles[1].font.is_none());
        assert!(rows[0][0].as_str().starts_with("- "));
        assert!(rows[2][0].as_str().starts_with("+ "));
        // Clipped in CHARACTERS, plus the two-character prefix and the ellipsis.
        assert!(
            rows[0][0].as_str().chars().count() <= text::CLIP_CELL + 3,
            "{}",
            rows[0][0].as_str().chars().count()
        );
        assert!(rows[1][0].as_str().chars().count() <= text::CLIP_CELL + 5);
        assert_eq!(rows[1][1].as_str(), "3");
    }

    /// The reading pane folds exactly ONE post, and a body far over the cap is
    /// clipped before anything measures it.
    #[test]
    fn the_reader_folds_one_post_and_never_the_group() {
        let th = Theme::default();
        let mut m = Measurer::new(1.0);
        let big = "x".repeat(100_000);
        let r = reading_of(&msg(1, 1000, "a title", &big));
        assert!(r.body.chars().count() <= text::CLIP_PROSE + 1);
        let t0 = std::time::Instant::now();
        let rows = read_rows(&mut m, &th, &r, 600);
        let dt = t0.elapsed();
        assert!(rows.len() > 3);
        // The title, the byline and the blank row, then the body.
        assert_eq!(rows[0].0, "a title");
        assert!(rows[1].0.starts_with("<wren> (wren)"));
        assert_eq!(rows[2].0, "");
        // A hundred kilobytes of somebody else's prose must not stall the
        // window. The fixed wrapper does 1 MB in 429 ms; this is 8 KiB after
        // the clip.
        //
        // Five seconds, not the 500 ms this asked for at first. It measured
        // 635 ms inside `cargo test --workspace` while passing on its own,
        // because the suite runs in parallel and a wall-clock assertion is
        // competing for a core with everything else. What this guards is a
        // re-introduced QUADRATIC walk — 19.1 s for a single line, and worse
        // the longer the line — so the gap between correct and broken is three
        // orders of magnitude and the bound may be loose without losing
        // anything. Precision here buys nothing and costs a suite people can
        // trust.
        assert!(dt.as_secs_f32() < 5.0, "{dt:?}");
    }

    /// A post's line breaks reach the pane as rows. This was lost once: the
    /// body went through `text::clip`, which makes a space of every control
    /// character, and every post read as one paragraph.
    #[test]
    fn a_posts_line_breaks_are_rows_in_the_reader() {
        let th = Theme::default();
        let mut m = Measurer::new(1.0);
        let r = reading_of(&msg(1, 1000, "t", "first line\nsecond line\n\nsecond paragraph"));
        assert_eq!(r.body, "first line\nsecond line\n\nsecond paragraph");
        let rows: Vec<String> = read_rows(&mut m, &th, &r, 600).into_iter().map(|(s, _)| s).collect();
        // The title, the byline, the blank row, then the body's four.
        assert_eq!(&rows[3..], ["first line", "second line", "", "second paragraph"], "{rows:?}");
    }

    /// A post with no title, no login and no timestamp still reads as a post
    /// rather than as a row of punctuation.
    #[test]
    fn a_post_with_nothing_in_it_still_has_a_byline() {
        let mut m = msg(1, 0, "", "");
        m.login = String::new();
        let r = reading_of(&m);
        assert_eq!(r.title, "(no title)");
        assert_eq!(r.byline, "<wren>");
    }

    /// The layout is computed from the content panel, so running it twice
    /// changes nothing — the property that keeps a drag from walking the panes
    /// up the window.
    #[test]
    fn the_layout_is_idempotent_and_never_negative() {
        for (w, h) in [(698, 540), (418, 300), (120, 60), (2000, 1400)] {
            let a = geom(w, h);
            let b = geom(w, h);
            assert_eq!(a.0, b.0);
            assert_eq!(a.2, b.2);
            for r in [a.0, a.1, a.2] {
                assert!(r.w > 0 && r.h >= MIN_PANE_H, "{r:?} at {w}x{h}");
            }
        }
    }
}
