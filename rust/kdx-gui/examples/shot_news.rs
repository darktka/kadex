//! The News window's artifacts: four pictures, written to `captures/rust12/`.
//!
//! Headless — no window, no event loop, no display server and no network. It
//! builds `ServerState`s by hand, opens the real [`news::open`] on a real `Ui`
//! and renders through the same `RasterSurface` the client draws with, so what
//! comes out is what a person would see. Run with
//!
//! ```text
//! cargo run -p kdx-gui --example shot_news
//! ```
//!
//! **Each picture is the hard case, not the happy one** (app contract §7):
//! *every overflow in this project has been found by a person looking at a
//! screen.*
//!
//! * `gui-news` — two servers, one collapsed, a board read newest-first with
//!   the markdown a person actually types in a post.
//! * `gui-news-long` — a `text::CLIP_PROSE`-length body under a 255-byte title
//!   by a 255-byte nickname, in a group whose name and description are both
//!   255 bytes. Every one of those is a peer string at its wire maximum, and
//!   this is the picture that says whether the clip and the fold hold.
//! * `gui-news-narrow` — the same window dragged to the smallest size it
//!   allows, where three panes, a status line and four buttons all have to fit
//!   at once.
//! * `gui-news-reply` — the compose window over the reader, with the quote in
//!   it: the one window in this client that WRITES to somebody else's board.
//! * `gui-news-reply-small` — the same window dragged to the smallest size it
//!   allows. `Window::reflow` alone grew the body box over the row beneath it
//!   and put the **Post** button off the bottom of the frame; this is the
//!   picture that says `newspost::relayout` put it back.

use std::path::{Path, PathBuf};

use kdx_gui::news;
use kdx_gui::newspost;
use kdx_gui::session::{LinkState, ServerId};
use kdx_gui::state::ServerState;
use kdx_gui::text;
use kdx_net::news as wire;
use kdx_net::news::{NewsMessage, Newsgroup};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{widget_mut, Event, EventKind};

fn out(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../captures/rust12");
    let _ = std::fs::create_dir_all(&d);
    d.join(format!("{name}.png"))
}

fn main() {
    // --- the ordinary board -------------------------------------------------
    let (mut ui, win, servers) = board();
    let refs: Vec<&ServerState> = servers.iter().collect();
    select(&mut ui, win, &refs, 1, 0);
    ui.render_sheet(Some(&out("gui-news")));

    // --- the same window at the smallest size it allows ---------------------
    //
    // Through `Window::resize`, which is what the window manager's own drag calls, so
    // `reflow` runs exactly as it would under the mouse; then `relayout`, which
    // is what the shell calls on the `WindowResized` that follows.
    {
        if let Some(w) = ui.windows_mut().window_mut(win) {
            w.resize(420, 320);
        }
        news::relayout(&mut ui, win);
        ui.render_sheet(Some(&out("gui-news-narrow")));
    }

    // --- the reply, over the reader ----------------------------------------
    let (mut ui, win, servers) = board();
    let refs: Vec<&ServerState> = servers.iter().collect();
    select(&mut ui, win, &refs, 1, 0);
    let parent = refs[0].news_msgs[&1]
        .iter()
        .max_by_key(|m| m.timestamp)
        .cloned()
        .expect("a post to answer");
    let mut ev = Vec::new();
    newspost::open(&mut ui, 1, 1, "General News", Some(&parent), &mut ev);
    ui.render_sheet(Some(&out("gui-news-reply")));

    // --- the same compose window dragged to the smallest it allows ---------
    //
    // Through `Window::resize` and then the `WindowResized` the toolkit sends
    // after it, which is the road a real drag takes. `Post` is the widget to
    // look for: `reflow` alone put it off the bottom of the frame, and a
    // compose window with a draft in it and no Post button is the worst thing
    // this window can be.
    {
        if let Some(w) = ui.windows_mut().window_mut(newspost::WIN) {
            w.resize(120, 80);
        }
        newspost::on_event(
            &mut ui,
            &Event::new(newspost::WIN, EventKind::WindowResized),
        );
        ui.render_sheet(Some(&out("gui-news-reply-small")));
    }

    // --- every peer string at its wire maximum ------------------------------
    let (mut ui, win, servers) = worst_case();
    let refs: Vec<&ServerState> = servers.iter().collect();
    select(&mut ui, win, &refs, 1, 0);
    ui.render_sheet(Some(&out("gui-news-long")));

    for n in [
        "gui-news",
        "gui-news-narrow",
        "gui-news-reply",
        "gui-news-reply-small",
        "gui-news-long",
    ] {
        println!("wrote {}", out(n).display());
    }
}

/// Click tree row `tree_row`, then post row `post_row`, through the module's
/// own event handler — so the picture is of a window that was driven, not of
/// one that was assembled.
fn select(ui: &mut Ui, win: kdx_ui::WidgetId, servers: &[&ServerState], tree: usize, post: usize) {
    for (id, row) in [(news::WIN + 0x01, tree), (news::WIN + 0x02, post)] {
        if let Some(w) = ui.windows_mut().window_mut(win) {
            if let Some(lv) = widget_mut::<ListView>(w.content_mut(), id) {
                lv.set_selected(Some(row));
            }
        }
        news::on_event(ui, servers, &Event::new(id, EventKind::Selected(row)));
    }
    news::refresh(ui, win, servers);
}

/// A screen of 1024x768 logical pixels with the clock pinned — the flashing
/// title bar is a function of `now`, and a picture of an animation taken at
/// whatever time it happened to be is not reproducible.
fn ui_at(scale: f32) -> Ui {
    // The LOGICAL screen, whatever the scale. `Ui::new` used to take a pixel
    // size, which is why this was multiplied; it takes the screen the windows
    // are placed on now, and a logical pixel is the same pixel at every scale.
    let mut ui = Ui::new(1024, 768);
    ui.set_scale(scale);
    ui.set_clock(Some(0.0));
    ui
}

/// Two servers mid-read: one open with three groups and a loaded board, one
/// collapsed.
fn board() -> (Ui, kdx_ui::WidgetId, Vec<ServerState>) {
    let mut ui = ui_at(1.0);
    let mut a = server(1, "The Sample Board");
    a.newsgroups = through_606(&[
        group(1, "General News", 5, "announcements, and the house rules"),
        group(2, "Cooking", 2, "what is on the stove"),
        group(3, "Trading Post", 0, "for sale, wanted, gone"),
    ]);
    a.news_msgs.insert(
        1,
        through_608(
            1,
            &[
                msg(1, 1, day(0), "KDX", "admin", "Welcome", "Welcome to the board."),
                msg(
                    2,
                    1,
                    day(9),
                    "thistle",
                    "thistle",
                    "House rules",
                    "# House rules\n\n- be civil\n- do not paste your password\n\n\
                     > and read the FAQ before asking\n\nThe FAQ lives in \
                     `Trading Post`, which is the one group nobody reads. If you \
                     have not read it, this is the paragraph that folds, because \
                     a reading pane is only so wide and a post is prose.",
                ),
                msg(
                    3,
                    1,
                    day(11),
                    "a_nickname_far_wider_than_the_column_it_is_drawn_in",
                    "rook",
                    "Is anyone there? And is this subject line wider than the \
                     column it is drawn into?",
                    "*is anyone there*",
                ),
                msg(
                    4,
                    1,
                    day(12),
                    "wren",
                    "wren",
                    "Re: House rules",
                    "> <thistle> wrote:\n> # House rules\n> - be civil\n\n\
                     Understood. **Thank you** for the welcome.",
                ),
                msg(
                    5,
                    1,
                    day(12) + 60_000,
                    "marrow",
                    "marrow",
                    "Two posts in the same millisecond",
                    "The tie-break is the id, and this is what it looks like.",
                ),
            ],
        ),
    );
    let mut b = server(2, "Another Board");
    b.news_open = false;
    b.newsgroups = through_606(&[group(1, "Announcements", 41, "read only")]);

    let servers = vec![a, b];
    let refs: Vec<&ServerState> = servers.iter().collect();
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &refs, &mut ev);
    (ui, win, servers)
}

/// One server, one group, one post — and every peer string in all three is at
/// the maximum the wire allows.
fn worst_case() -> (Ui, kdx_ui::WidgetId, Vec<ServerState>) {
    let mut ui = ui_at(1.0);
    let mut a = server(1, &"A board whose announced name is far too long ".repeat(6));
    a.newsgroups = through_606(&[group(
        1,
        &"g".repeat(200),
        1,
        &"a description that runs to the 255 bytes the record allows ".repeat(4),
    )]);
    // A body at the CLIP_PROSE cap, of ordinary prose: a wall of words folds
    // into the most rows, which is the expensive case, and one enormous word
    // is the case the fold has to break mid-word.
    let mut body = "lorem ipsum dolor sit amet consectetur adipiscing elit ".repeat(300);
    body.push_str(&"z".repeat(4_000));
    assert!(body.chars().count() > text::CLIP_PROSE);
    a.news_msgs.insert(
        1,
        vec![msg(
            1,
            1,
            day(12),
            &"n".repeat(200),
            &"l".repeat(60),
            &"T".repeat(200),
            &body,
        )],
    );
    let servers = vec![a];
    let refs: Vec<&ServerState> = servers.iter().collect();
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &refs, &mut ev);
    (ui, win, servers)
}

// --- the fixtures ----------------------------------------------------------

fn server(id: ServerId, name: &str) -> ServerState {
    let mut st = ServerState::new(id, "127.0.0.1", 10600 + id as u16);
    st.name = name.to_string();
    st.link = LinkState::Up;
    st
}

fn group(id: u32, name: &str, n: u16, desc: &str) -> Newsgroup {
    Newsgroup {
        group_id: id,
        timestamp: 0,
        messages: n,
        name: name.to_string(),
        description: desc.to_string(),
    }
}

#[allow(clippy::too_many_arguments)]
fn msg(
    id: u32,
    gid: u32,
    ts: u64,
    from: &str,
    login: &str,
    title: &str,
    body: &str,
) -> NewsMessage {
    NewsMessage {
        id,
        timestamp: ts,
        group_id: gid,
        from: from.to_string(),
        login: login.to_string(),
        title: title.to_string(),
        body: body.to_string(),
    }
}

/// A fixed KDX timestamp (§6.3: milliseconds since 1900) plus `h` hours, so
/// every run of this example produces the same dates.
fn day(h: u64) -> u64 {
    4_000_000_000_000 + h * 3_600_000
}

/// Through `kdx-net`'s own builder and parser, both ways, so the pictures are
/// of records that have been on the wire.
fn through_606(groups: &[Newsgroup]) -> Vec<Newsgroup> {
    wire::parse_newsgroup_list(&wire::build_newsgroup_list(groups)).groups
}

fn through_608(gid: u32, msgs: &[NewsMessage]) -> Vec<NewsMessage> {
    wire::parse_news_messages(&wire::build_news_messages(gid, msgs)).messages
}
