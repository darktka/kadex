//! Posting to a newsgroup, and answering a post — the one window that does
//! both.
//!
//! Ported from `impl/kdx_gui.py::news_post_window` and `news_reply_window`.
//!
//! # A reply is an ordinary post that says what it answers
//!
//! `news_post_window`'s own reason, kept whole because it is the design and not
//! a comment: *611 carries a group, a title and a body and nothing else — there
//! is no parent id on the wire, so a reply is an ordinary post that says what
//! it answers. "Re:" in the title is that convention, and the quote below it is
//! the thread.*
//!
//! `kdx_net::news` has the evidence: `news-reply-608.bin` was made by posting a
//! message and then a `Re:` answer to it through a real server, and the two
//! records differ only in title, timestamp and body — the words at record
//! `+0x10` and `+0x14` are 0 for the answer exactly as for the original. There
//! is nothing to thread on. Do not add a parent field.
//!
//! # Warn; do not silently truncate
//!
//! `news::build_post_news` caps the title at [`news::TITLE_MAX`] (0x80) and the
//! body at [`news::BODY_MAX`] (0x4000) **by bytes**, silently, as the vendor
//! does. A client that hands it a longer post therefore sends half a sentence
//! and reports success. So the length is checked here, before the builder ever
//! sees it, and an over-long post is **refused with the number in the
//! message** rather than sent short: the text stays in the window to be
//! trimmed. Sending half of what somebody wrote is worse than not sending it.
//!
//! # After Post, schedule nothing
//!
//! The server pushes a 613 to every connected client, this one included (§7.6),
//! and `news::notice_action` is what moves the Count and fetches the post. The
//! comment this replaces claimed the server "acknowledges with 613 and does not
//! push the new message", which was wrong on both halves, and the 0.8-second
//! timer under it was this window's only way of seeing its own post.
//!
//! # Never against a public server
//!
//! This is the one window in the client that WRITES to somebody else's board.
//! Public KDX servers are read-only for this project: the live test target is
//! `kdxd` from this tree or the vendor server in `docker/vendor_server.sh`.

use std::cell::RefCell;

use kdx_net::news::{self, NewsMessage};
use kdx_ui::app::Ui;
use kdx_ui::list::TextArea;
use kdx_ui::widgets::{widget_mut, Button, Event, EventKind, Label, TextField};
use kdx_ui::window::Window;
use kdx_ui::{Point, Rect, Widget, WidgetId};

use crate::ids;
use crate::session::{NetCmd, ServerId};
use crate::text;

// =============================================================================
// The window's own ids
// =============================================================================

/// The compose window. **One at a time, post or reply** — app contract §3.1's
/// `Role::NewsCompose`. Two of these open at once is two drafts and one place
/// to look for them.
pub const WIN: WidgetId = ids::NEWS_COMPOSE_WIN;
const F_TITLE: WidgetId = WIN + 0x01;
const T_BODY: WidgetId = WIN + 0x02;
const B_POST: WidgetId = WIN + 0x03;
const B_CANCEL: WidgetId = WIN + 0x04;
/// Why the post did not go. See [`open`] on why it is built red.
const MSG: WidgetId = WIN + 0x05;
const L_TITLE: WidgetId = WIN + 0x06;
const L_BODY: WidgetId = WIN + 0x07;
const L_HINT1: WidgetId = WIN + 0x08;
const L_HINT2: WidgetId = WIN + 0x09;
const L_WHERE: WidgetId = WIN + 0x0a;

pub fn owns(id: WidgetId) -> bool {
    (WIN..WIN + 0x1000).contains(&id)
}

// =============================================================================
// Where it posts to
// =============================================================================

/// The group this draft is for.
///
/// Held beside the module rather than in the window because
/// `kdx_ui::window::Window` has no slot for application data, and because a
/// draft belongs to the window and not to any [`crate::state::ServerState`] —
/// the same argument `news.rs` makes at greater length. UI thread only, one
/// window, nothing `Send`.
#[derive(Clone, Debug, Default)]
struct Target {
    server: ServerId,
    group: u32,
    name: String,
    /// Which post is being answered, for the report and for nothing else: 611
    /// has no field for it.
    reply_to: Option<u32>,
}

thread_local! {
    static TARGET: RefCell<Option<Target>> = const { RefCell::new(None) };
}

/// Which server and group the open draft posts to, if there is one.
pub fn target() -> Option<(ServerId, u32)> {
    TARGET.with(|t| t.borrow().as_ref().map(|t| (t.server, t.group)))
}

// =============================================================================
// Pure: what a reply starts out as
// =============================================================================

/// The `(title, body)` a reply window opens with. **Pure** — the whole reply
/// feature's testable core, and `news_post_window`'s `reply_to` branch ported
/// line for line.
///
/// * `"Re: "` is prepended **unless the title already starts with `re:`**, case
///   insensitively, after trimming: `"re: x"`, `"RE: x"`, `"Re:x"` and
///   `"  Re: x"` all stay single. Three characters, taken as CHARACTERS —
///   `&t[..3]` panics in the middle of a multi-byte one, and a title in
///   Japanese is exactly where.
/// * the quote is `"> <who> wrote:"` and then `"> "` per line of the body, with
///   `\r\n` and `\r` normalised to `\n` first — without that a two-line post
///   quotes as one line with a control character in it.
/// * it is capped at [`QUOTE_MAX`] **bytes** with `"> ..."` appended, which is
///   half of [`news::BODY_MAX`] — *to leave room to write in*.
/// * two blank lines at the end, so the caret lands under the quote and not
///   inside it.
///
/// The peer's own strings go through [`text::clip`] first: a `from` is `u8`-
/// bounded on the wire and a title likewise, and a bound in a document is not a
/// bound in a parser.
pub fn reply_prefill(m: &NewsMessage) -> (String, String) {
    let t = text::clip(m.title.trim(), text::CLIP_CELL);
    let lower: String = t.chars().take(3).collect::<String>().to_lowercase();
    let title = if lower == "re:" {
        t
    } else {
        format!("Re: {t}")
    };

    let who = text::clip(&m.from, text::CLIP_CELL);
    let body = m.body.replace("\r\n", "\n").replace('\r', "\n");
    let mut kept: Vec<String> = vec![format!("> <{who}> wrote:")];
    let mut budget: i64 = QUOTE_MAX as i64;
    for line in body.trim_end().split('\n') {
        // The Python counts the quoted line's own bytes plus the newline, and
        // stops on the first line that does not fit — not on the first that
        // overflows, so the cap is never exceeded.
        budget -= line.len() as i64 + 3;
        if budget < 0 {
            kept.push("> ...".to_string());
            break;
        }
        kept.push(format!("> {line}"));
    }
    (title, format!("{}\n\n", kept.join("\n")))
}

/// How much of a post a reply quotes, in bytes: half of [`news::BODY_MAX`].
///
/// *"611 caps a body at 0x4000 bytes; leave room to write in."* A quote that
/// filled the cap would mean every reply was refused by the length check below
/// before a word of it had been typed.
pub const QUOTE_MAX: usize = 0x2000;

// =============================================================================
// The window
// =============================================================================

// Client size, not outer: the OS draws the frame now, so these are the
// drawable area. Folded from the old 460x340 outer by (-2, -title_h-2).
const WIN_W: i32 = 458;
const WIN_H: i32 = 320;

/// The smallest this window may be dragged to.
///
/// The toolkit's own default is 180x90, and the first version of this file took
/// it: dragged there, `Window::reflow` grew the body box over the row below it
/// and put **the Post button off the bottom of the window**. A compose window
/// with no Post button in it is a window you cannot send a post from — the one
/// thing it exists to do — and the person's draft is inside it. Found by
/// looking at `captures/rust10/gui-news-reply-small.png`, which is what that
/// picture is for; it is `news.rs`'s vanished Close button, in the window where
/// it costs more.
const MIN_W: i32 = 298;
const MIN_H: i32 = 210;

/// No body box shorter than this, whatever the frame does.
const MIN_BODY_H: i32 = 40;

/// Where everything goes, for a content panel of `cw` x `ch`.
///
/// One function, used by [`open`] and by [`relayout`], for `news::geom`'s
/// reason: the design layout and the resized layout cannot then disagree, and
/// at the design size this returns exactly the numbers `open` was written with.
///
/// **Every vertical number is measured from the bottom of the content panel**,
/// never from where a widget happens to be now — which is what makes
/// [`relayout`] idempotent. "Where it is now, plus the delta" is the obvious
/// thing to write, and it walks the row up the window one drag frame at a time.
struct Geom {
    /// The title field's width; its origin never moves.
    field_w: i32,
    body: Rect,
    hint1_y: i32,
    hint2_y: i32,
    where_y: i32,
    msg_y: i32,
    btn_y: i32,
    cancel_x: i32,
    post_x: i32,
}

fn geom(cw: i32, ch: i32) -> Geom {
    let btn_y = ch - 24;
    let msg_y = ch - 42;
    let where_y = ch - 56;
    let hint2_y = ch - 72;
    let hint1_y = ch - 86;
    let body_y = 60;
    // Post is right-aligned and Cancel sits 100 px to its left, but neither may
    // be pushed off the left edge: at [`MIN_W`] there is exactly room, and the
    // clamp is what keeps a narrower frame from stacking one on the other.
    let post_x = (cw - 110).max(122);
    Geom {
        field_w: (cw - 86).max(80),
        body: Rect::new(
            12,
            body_y,
            (cw - 26).max(120),
            (hint1_y - 6 - body_y).max(MIN_BODY_H),
        ),
        hint1_y,
        hint2_y,
        where_y,
        msg_y,
        btn_y,
        cancel_x: post_x - 100,
        post_x,
    }
}

/// Open a compose window on `group`, empty or as a reply.
///
/// **Does not register itself** — the shell's `show` does that (app contract
/// §3.2). Any previous draft is closed first: `Role::NewsCompose` is one
/// window, and two drafts with one Post button between them is a way to send
/// the wrong one.
pub fn open(
    ui: &mut Ui,
    server: ServerId,
    group: u32,
    group_name: &str,
    reply_to: Option<&NewsMessage>,
    ev: &mut Vec<Event>,
) -> WidgetId {
    ui.windows_mut().close_window(WIN, ev);
    let th = ui.theme().clone();
    let (title, body) = match reply_to {
        Some(m) => reply_prefill(m),
        None => (String::new(), String::new()),
    };
    let name = text::clip(group_name, text::CLIP_CELL);
    TARGET.with(|t| {
        *t.borrow_mut() = Some(Target {
            server,
            group,
            name: name.clone(),
            reply_to: reply_to.map(|m| m.id),
        })
    });

    let mut win = Window::new(
        WIN,
        Rect::new(300, 150, WIN_W, WIN_H),
        if reply_to.is_some() {
            "Kadex Reply"
        } else {
            "Kadex Post News Message"
        },
    );
    win.min_w = MIN_W;
    win.min_h = MIN_H;
    let g = geom(WIN_W, WIN_H);
    let where_to = if name.is_empty() {
        format!("Posting to newsgroup {group}")
    } else {
        format!("Posting to {name}")
    };

    {
        let c = win.content_mut().base_mut();
        c.add(Box::new(
            Label::new(L_TITLE, Point::new(12, 12), "Title:")
                .color(th.text)
                .font(th.font),
        ));
        c.add(Box::new(
            TextField::new(F_TITLE, Point::new(60, 8), g.field_w, &th)
                .text(title)
                .submit_on_enter(true),
        ));
        c.add(Box::new(
            Label::new(L_BODY, Point::new(12, 40), "Body:")
                .color(th.text)
                .font(th.font),
        ));
        c.add(Box::new(
            TextArea::new(T_BODY, g.body).with_text(&body),
        ));
        // Two short lines rather than one long one: at this width the single
        // line was truncated, and the half that got cut was the examples.
        for (id, y, t) in [
            (
                L_HINT1,
                g.hint1_y,
                "Markdown is rendered when the post is read:",
            ),
            (
                L_HINT2,
                g.hint2_y,
                "# heading   **bold**   *italic*   > quote   - list   `code`",
            ),
        ] {
            c.add(Box::new(
                Label::new(id, Point::new(12, y), t)
                    .color(th.text_dim)
                    .font(th.font_small)
                    .max_w(436),
            ));
        }
        c.add(Box::new(
            Label::new(L_WHERE, Point::new(12, g.where_y), where_to)
                .color(th.text_dim)
                .font(th.font_small)
                .max_w(436),
        ));
        // Built in `accent_hi` and left that colour for ever, because this
        // label only ever says why the post did NOT go. `Label` has no
        // `set_color`, and a label built with `None` says "whatever the theme
        // calls text", which nothing can later turn red (app contract §3.1).
        c.add(Box::new(
            Label::new(MSG, Point::new(12, g.msg_y), "")
                .color(th.accent_hi)
                .font(th.font_small)
                .max_w(230),
        ));
        c.add(Box::new(
            // Clear of the bottom-right corner: the window is resizable and
            // the toolkit draws its grip there, which the first version of
            // this row ran under (`captures/rust10/gui-news-reply.png`).
            Button::new(B_POST, Point::new(g.post_x, g.btn_y), 90, "Post", &th).default(true),
        ));
        // Spelled exactly `Cancel`: `WindowSet::on_key` finds a button named
        // `Cancel` or `Close` for Escape, and this window is one Escape ought
        // to leave.
        c.add(Box::new(Button::new(
            B_CANCEL,
            Point::new(g.cancel_x, g.btn_y),
            90,
            "Cancel",
            &th,
        )));
    }

    let id = ui.windows_mut().add_window(win);
    // A window you have to click before you can type in is a window that feels
    // broken. A reply already has its title, so the body is where the caret
    // belongs; a new post starts at the title.
    ui.windows_mut().set_focus(Some(if reply_to.is_some() {
        T_BODY
    } else {
        F_TITLE
    }));
    id
}

/// Is it on screen? The window set is the authority.
pub fn is_open(ui: &Ui) -> bool {
    ui.windows().window(WIN).is_some()
}

/// Turn the Post button off when the link it would post over is down.
///
/// A `TextArea` ignores `Base::enabled` (named in app contract §8.3), so the
/// body stays typeable on a dead link and the refusal happens at the button —
/// which is also what `serverwin::handle` does about the same gap.
pub fn refresh(ui: &mut Ui, win: WidgetId, live: bool) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(b) = widget_mut::<Button>(w.content_mut(), B_POST) {
        b.base_mut().enabled = live;
    }
}

/// Say why it did not go.
pub fn set_status(ui: &mut Ui, win: WidgetId, text: &str) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    if let Some(l) = widget_mut::<Label>(w.content_mut(), MSG) {
        l.set_text(text.to_string());
    }
}

/// Forget the draft's target. Called on `WindowClosed`.
pub fn forget() {
    TARGET.with(|t| *t.borrow_mut() = None);
}

/// Answer a `WindowResized`: put every widget back where [`geom`] says it goes.
///
/// **This is not decoration, and the picture says why.** `Window::reflow` has
/// already run — the toolkit calls it from `resize` before the event — and it
/// works from one heuristic: the biggest child is the main area, and a child
/// whose right or bottom edge is within 8 px of that area's grows with it.
/// That is a good guess for the body box and a bad one for the row underneath
/// it. Dragged out, it stretched **Post** from 90 px to the full width of the
/// frame; dragged in, it grew the body box over the row below and pushed Post
/// off the bottom of the window, so the picture at
/// `captures/rust10/gui-news-reply-small.png` had a Cancel button, a draft in
/// the box, and no way to send it.
///
/// Everything is computed from the content panel, so calling this twice does
/// nothing the second time — [`geom`]'s own property, and the one that keeps a
/// drag from walking the button row up the window.
pub fn relayout(ui: &mut Ui, win: WidgetId) {
    let Some(w) = ui.windows_mut().window_mut(win) else {
        return;
    };
    let (cw, ch) = {
        let r = w.content_mut().base().rect;
        (r.w, r.h)
    };
    let g = geom(cw, ch);
    let c = w.content_mut();
    if let Some(f) = widget_mut::<TextField>(c, F_TITLE) {
        f.base_mut().rect.w = g.field_w;
    }
    if let Some(b) = widget_mut::<TextArea>(c, T_BODY) {
        // The rect is written outright rather than by a delta: the body box is
        // the one widget `reflow` was right about, and writing the same answer
        // twice is cheaper than deciding whose it was.
        b.base_mut().rect = g.body;
    }
    for (id, y) in [
        (L_HINT1, g.hint1_y),
        (L_HINT2, g.hint2_y),
        (L_WHERE, g.where_y),
        (MSG, g.msg_y),
    ] {
        if let Some(l) = widget_mut::<Label>(c, id) {
            l.base_mut().rect.y = y;
        }
    }
    // The WIDTH goes back as well as the position, and that is the half that
    // matters: `reflow` had already given Post the width of the window.
    for (id, x) in [(B_POST, g.post_x), (B_CANCEL, g.cancel_x)] {
        if let Some(b) = widget_mut::<Button>(c, id) {
            let r = &mut b.base_mut().rect;
            r.x = x;
            r.y = g.btn_y;
            r.w = 90;
        }
    }
}

// =============================================================================
// Events
// =============================================================================

/// What the shell should do about an event in this window.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Action {
    None,
    /// Send a 611 and close the window. **Schedule nothing afterwards** — see
    /// the module comment.
    Post {
        server: ServerId,
        group: u32,
        title: String,
        body: String,
        /// The post this answers, if any. **Not on the KDX wire** — 611 has
        /// no parent field, and the module comment says why a reply is an
        /// ordinary post there. Carried for the Hotline worker, whose 410
        /// threads under it (`docs/hotline-protocol.md` §10.5).
        reply_to: Option<u32>,
    },
    Close,
}

impl Action {
    /// What this action asks the session for, if anything: a `NewsPost`,
    /// which the KDX worker sends as the 611 `kdx_net::news::build_post_news`
    /// makes and a Hotline worker as a 410.
    pub fn command(&self) -> Option<NetCmd> {
        match self {
            Action::Post {
                group,
                title,
                body,
                reply_to,
                ..
            } => Some(NetCmd::NewsPost {
                group: *group,
                title: title.clone(),
                body: body.clone(),
                reply_to: *reply_to,
            }),
            _ => None,
        }
    }
}

/// One event that belongs to this window.
pub fn on_event(ui: &mut Ui, e: &Event) -> Action {
    match (&e.kind, e.id) {
        (EventKind::WindowResized, WIN) => {
            relayout(ui, WIN);
            Action::None
        }
        (EventKind::Clicked, B_POST) | (EventKind::Submitted, F_TITLE) => submit(ui),
        (EventKind::Clicked, B_CANCEL) => Action::Close,
        // Only when it is really gone. [`open`] closes the previous draft
        // before it builds the new one, so the `WindowClosed` that produces
        // arrives AFTER the new window and its target are in place — and a
        // bare `forget()` here would wipe the draft that had just replaced it.
        (EventKind::WindowClosed, WIN) => {
            if !is_open(ui) {
                forget();
            }
            Action::None
        }
        _ => Action::None,
    }
}

/// Read the two fields, check them, and either refuse with a reason or hand the
/// post up.
fn submit(ui: &mut Ui) -> Action {
    let Some(t) = TARGET.with(|t| t.borrow().clone()) else {
        return Action::None;
    };
    let Some(w) = ui.windows_mut().window_mut(WIN) else {
        return Action::None;
    };
    let title = widget_mut::<TextField>(w.content_mut(), F_TITLE)
        .map(|f| f.value().trim().to_string())
        .unwrap_or_default();
    let body = widget_mut::<TextArea>(w.content_mut(), T_BODY)
        .map(|b| b.text())
        .unwrap_or_default();

    // `news_post_window`'s `if not t: msg.text = "title required"`. A post with
    // no title is a row in a list of titles with nothing in it.
    if title.is_empty() {
        set_status(ui, WIN, "title required");
        return Action::None;
    }
    // Bytes, because the caps are byte caps (§7.6) and because a title of 100
    // Japanese characters is 300 bytes.
    if title.len() > news::TITLE_MAX {
        set_status(
            ui,
            WIN,
            &format!(
                "the title is {} bytes; 611 carries {} and the rest would be cut",
                title.len(),
                news::TITLE_MAX
            ),
        );
        return Action::None;
    }
    if body.len() > news::BODY_MAX {
        set_status(
            ui,
            WIN,
            &format!(
                "the body is {} bytes; 611 carries {} and the rest would be cut",
                body.len(),
                news::BODY_MAX
            ),
        );
        return Action::None;
    }
    Action::Post {
        server: t.server,
        group: t.group,
        title,
        body,
        reply_to: t.reply_to,
    }
}

/// What the news window's status line should say after a post went out.
///
/// Here rather than in the shell so the wording lives with the window that
/// chose it — `news_post_window`'s `"posted to %s"`.
pub fn posted_note() -> String {
    TARGET.with(|t| match t.borrow().as_ref() {
        Some(t) if !t.name.is_empty() => match t.reply_to {
            Some(id) => format!("replied to message {id} in {}", t.name),
            None => format!("posted to {}", t.name),
        },
        Some(t) => format!("posted to newsgroup {}", t.group),
        None => "posted".to_string(),
    })
}

// =============================================================================
// Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    fn post(title: &str, body: &str) -> NewsMessage {
        NewsMessage {
            id: 7,
            timestamp: 4_000_000_000_000,
            group_id: 1,
            from: "wren".into(),
            login: "wren".into(),
            title: title.into(),
            body: body.into(),
        }
    }

    /// `"Re: "` goes on once and only once, and the test varies the condition
    /// rather than checking the one spelling that happened to be to hand.
    #[test]
    fn re_is_added_exactly_once() {
        assert_eq!(reply_prefill(&post("x", "")).0, "Re: x");
        for already in ["re: x", "RE: x", "Re:x", "  Re: x", "rE: x"] {
            let (t, _) = reply_prefill(&post(already, ""));
            assert_eq!(t, already.trim(), "{already:?}");
            assert!(!t.to_lowercase().starts_with("re: re:"), "{t:?}");
        }
        // A title that merely CONTAINS "re:" is not a reply.
        assert_eq!(reply_prefill(&post("more: x", "")).0, "Re: more: x");
        // And a title of nothing still produces a usable one.
        assert_eq!(reply_prefill(&post("   ", "")).0, "Re: ");
    }

    /// A multi-byte title must not be sliced in the middle of a character —
    /// `&t[..3]` is a panic waiting for somebody with a Japanese subject line.
    #[test]
    fn a_multibyte_title_does_not_panic() {
        let (t, _) = reply_prefill(&post("日本語のタイトル", ""));
        assert_eq!(t, "Re: 日本語のタイトル");
        let (t, _) = reply_prefill(&post("Ré: accented", ""));
        assert_eq!(t, "Re: Ré: accented");
    }

    /// One `>` per line, whatever the post used for its line breaks.
    #[test]
    fn a_crlf_body_quotes_one_line_at_a_time() {
        let (_, b) = reply_prefill(&post("t", "one\r\ntwo\rthree\nfour\r\n"));
        // `trim_end` first: the two blank lines the caret lands in are the
        // point of the last assertion and would otherwise be rows of the quote.
        let lines: Vec<&str> = b.trim_end().lines().collect();
        assert_eq!(
            lines,
            vec!["> <wren> wrote:", "> one", "> two", "> three", "> four"]
        );
        assert!(b.ends_with("\n\n"), "the caret goes under the quote");
    }

    /// A body at the wire's own cap quotes to half of it and says so, so that
    /// there is room to write an answer under it.
    #[test]
    fn a_full_body_is_quoted_to_half_the_cap() {
        let big = "abcdefghij\n".repeat(news::BODY_MAX / 11 + 1);
        assert!(big.len() >= news::BODY_MAX);
        let (_, b) = reply_prefill(&post("t", &big));
        assert!(b.len() <= QUOTE_MAX + 64, "{}", b.len());
        assert!(b.contains("\n> ...\n"), "the cut is announced");
        // And what is left is still a legal 611 body with room to spare.
        assert!(b.len() < news::BODY_MAX / 2 + 64);
    }

    /// A 65 535-byte body — the wire's own maximum for the field — is quoted in
    /// bounded time. The loop is one pass over the lines and must stay that way.
    #[test]
    fn the_biggest_body_the_wire_allows_is_quoted_quickly() {
        let big = "x".repeat(65_535);
        let t0 = std::time::Instant::now();
        let (_, b) = reply_prefill(&post("t", &big));
        assert!(t0.elapsed().as_millis() < 200);
        // One line of 65 535 characters does not fit the budget, so nothing of
        // it is quoted and the marker says so.
        assert!(b.starts_with("> <wren> wrote:\n> ...\n"));
    }

    /// The layout is computed from the content panel, so running it twice
    /// changes nothing the second time — the property that keeps a drag from
    /// walking the button row up the window — and **the Post button is inside
    /// the panel at every size the window allows**, which is what
    /// `Window::reflow` on its own was not.
    #[test]
    fn the_layout_is_idempotent_and_keeps_the_post_button() {
        // The design size first: `open` builds from `geom`, so if these numbers
        // drifted the four committed screenshots would have changed with them.
        let d = geom(WIN_W, WIN_H);
        assert_eq!((d.post_x, d.cancel_x, d.btn_y), (348, 248, 296));
        assert_eq!(d.body, Rect::new(12, 60, 432, 168));
        assert_eq!(d.field_w, 372);

        for (w, h) in [
            (WIN_W, WIN_H),
            (MIN_W, MIN_H),
            (120, 60),
            (1600, 1200),
        ] {
            let a = geom(w, h);
            let b = geom(w, h);
            assert_eq!((a.post_x, a.btn_y, a.body), (b.post_x, b.btn_y, b.body));
            assert!(a.body.w > 0 && a.body.h >= MIN_BODY_H, "{:?} at {w}x{h}", a.body);
            assert!(a.field_w > 0);
            // Both buttons whole, inside the panel, and not on top of each
            // other. `reflow` alone failed all three.
            assert!(a.cancel_x >= 12, "Cancel at {} in {w}", a.cancel_x);
            assert!(a.post_x >= a.cancel_x + 90, "the buttons overlap at {w}");
            assert!(
                a.post_x + 90 <= w.max(MIN_W),
                "Post ends at {} in a panel {w} wide",
                a.post_x + 90
            );
            assert!(a.btn_y + 24 <= h.max(MIN_H) + 4);
        }
    }

    /// The 611 a `Post` action builds is the one `kdx-net` builds, so nothing
    /// here can invent a frame shape of its own.
    #[test]
    fn the_action_carries_the_frame_kdx_net_builds() {
        let a = Action::Post {
            server: 1,
            group: 3,
            title: "hello".into(),
            body: "world".into(),
            reply_to: Some(9),
        };
        // A `NewsPost`; the KDX worker makes the 611 of it and drops the
        // reply target, which 611 cannot carry.
        match a.command().unwrap() {
            NetCmd::NewsPost { group, title, body, reply_to } => {
                assert_eq!((group, title.as_str(), body.as_str(), reply_to), (3, "hello", "world", Some(9)));
                assert_eq!(news::build_post_news(group, &title, &body), news::build_post_news(3, "hello", "world"));
            }
            other => panic!("{other:?}"),
        }
        assert!(Action::Close.command().is_none());
    }
}
