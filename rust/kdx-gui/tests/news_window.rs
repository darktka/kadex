//! The News window, driven through a real `Ui` with no screen and no socket.
//!
//! Everything here goes through the widgets the client actually builds:
//! `news::open` on a real [`Ui`], real [`Event`]s, and real 606/608 payloads
//! built with `kdx_net::news`'s own builders and walked back by its own
//! parsers — so a change to the wire format breaks these tests rather than
//! being papered over by a hand-written fixture.
//!
//! What is proved here, from app contract §7's table:
//!
//! * the tree lists two servers and a collapse touches only one of them;
//! * **the selection follows the group across a refresh that inserted a group
//!   above it** — rows move as 606s arrive, and a selection that follows the
//!   row NUMBER selects something else;
//! * the board is newest-first, capped at `text::NEWS_POSTS_MAX`, and says so;
//! * the reading pane folds exactly one post, re-folds when the pane's width
//!   changes and **does not** when only its height does;
//! * a 613 for a loaded group produces the 609 `kdx_net::news` builds, and one
//!   for an unloaded group produces no frame at all and still moves the Count;
//! * a 100 kB post — the biggest thing a peer can put in this window — does
//!   not stall it.

use kdx_gui::news::{self, Notice, TreeRow};
use kdx_gui::newspost;
use kdx_gui::session::{LinkState, NetCmd, ServerId};
use kdx_gui::state::ServerState;
use kdx_gui::text;
use kdx_net::news as wire;
use kdx_net::news::{NewsMessage, Newsgroup};
use kdx_ui::app::Ui;
use kdx_ui::list::ListView;
use kdx_ui::widgets::{find, widget_mut, Button, Event, EventKind, Label, TextField};
use kdx_ui::{Widget, WidgetId};

// =============================================================================
// The harness
// =============================================================================

/// A screen with a pinned clock, and a `~/.kdx` of this test's own.
///
/// The root is set even though nothing in `news.rs` reads the disk: app
/// contract §7 makes it the rule for every test in the slice, and a test that
/// grows a settings read later should not be the one that discovers it by
/// writing into the person's real home.
fn ui() -> Ui {
    let d = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../target/test-home/news");
    let _ = std::fs::create_dir_all(&d);
    kdx_gui::store::set_root(Some(d));
    let mut ui = Ui::new(1024, 768);
    ui.set_clock(Some(0.0));
    ui
}

fn server(id: ServerId, name: &str) -> ServerState {
    let mut st = ServerState::new(id, "127.0.0.1", 10600 + id as u16);
    st.name = name.to_string();
    st.link = LinkState::Up;
    st
}

fn group(id: u32, name: &str, n: u16) -> Newsgroup {
    Newsgroup {
        group_id: id,
        timestamp: 0,
        messages: n,
        name: name.to_string(),
        description: format!("everything about {name}"),
    }
}

fn post(id: u32, ts: u64, gid: u32, title: &str, body: &str) -> NewsMessage {
    NewsMessage {
        id,
        timestamp: ts,
        group_id: gid,
        from: "wren".into(),
        login: "wren".into(),
        title: title.into(),
        body: body.into(),
    }
}

/// A 606 built by `kdx-net` and walked back by `kdx-net`, so what lands in the
/// tree has been through the wire format both ways.
fn through_606(groups: &[Newsgroup]) -> Vec<Newsgroup> {
    let payload = wire::build_newsgroup_list(groups);
    let list = wire::parse_newsgroup_list(&payload);
    assert!(list.desync.is_none(), "{:?}", list.desync);
    list.groups
}

/// The same for a 608.
fn through_608(gid: u32, msgs: &[NewsMessage]) -> Vec<NewsMessage> {
    let payload = wire::build_news_messages(gid, msgs);
    let got = wire::parse_news_messages(&payload);
    assert!(got.desync.is_none(), "{:?}", got.desync);
    assert_eq!(got.group_id, gid);
    got.messages
}

fn list(ui: &Ui, win: WidgetId, id: WidgetId) -> &ListView {
    find(&ui.windows().window(win).expect("the window").content, id)
        .expect("the list")
        .as_any()
        .downcast_ref::<ListView>()
        .expect("a ListView")
}

fn status_of(ui: &Ui, win: WidgetId, id: WidgetId) -> String {
    find(&ui.windows().window(win).expect("the window").content, id)
        .and_then(|w| w.as_any().downcast_ref::<Label>())
        .map(|l| l.text().to_string())
        .unwrap_or_default()
}

/// Click row `row` of a list: set the selection the way the widget would, then
/// hand the module the event the widget would emit.
fn click(ui: &mut Ui, win: WidgetId, id: WidgetId, row: usize) -> Event {
    if let Some(w) = ui.windows_mut().window_mut(win) {
        if let Some(lv) = widget_mut::<ListView>(w.content_mut(), id) {
            lv.set_selected(Some(row));
        }
    }
    Event::new(id, EventKind::Selected(row))
}

const TREE: WidgetId = news::WIN + 0x01;
const POSTS: WidgetId = news::WIN + 0x02;
const READER: WidgetId = news::WIN + 0x03;
const STATUS: WidgetId = news::WIN + 0x04;
const B_REFRESH: WidgetId = news::WIN + 0x10;
const B_POST: WidgetId = news::WIN + 0x11;
const B_REPLY: WidgetId = news::WIN + 0x12;
const B_CLOSE: WidgetId = news::WIN + 0x13;

// =============================================================================
// The tree
// =============================================================================

#[test]
fn the_tree_spans_servers_and_a_collapse_touches_only_one() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 3), group(2, "Cooking", 0)]);
    let mut b = server(2, "Board B");
    b.newsgroups = through_606(&[group(1, "Announcements", 7)]);

    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a, &b], &mut ev);
    assert!(news::is_open(&ui));
    assert_eq!(list(&ui, win, TREE).rows().len(), 5, "2 servers, 3 groups");

    // Collapse A: row 0 is its server row.
    let e = click(&mut ui, win, TREE, 0);
    let act = news::on_event(&mut ui, &[&a, &b], &e);
    assert_eq!(
        act,
        news::Action::Expand {
            server: 1,
            open: false,
            fetch: false
        }
    );
    // The shell is what writes it; this test is the shell for one line.
    a.news_open = false;
    news::refresh(&mut ui, win, &[&a, &b]);
    let rows = list(&ui, win, TREE).rows();
    assert_eq!(rows.len(), 3, "A shut, B still open");
    assert!(rows[0][0].as_str().starts_with("+ "));
    assert!(rows[1][0].as_str().starts_with("- "), "B was not touched");
    assert_eq!(rows[2][0].as_str().trim(), "Announcements");
}

/// Rows move as 606s arrive. A selection that followed the row NUMBER would be
/// on somebody else's group afterwards — `refresh_news_tree`'s own reason for
/// keeping the tree's meta at all.
#[test]
fn the_selection_follows_the_group_and_not_the_row_number() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(5, "Zebras", 1)]);
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);

    // Row 0 is the server, row 1 is Zebras.
    let e = click(&mut ui, win, TREE, 1);
    let act = news::on_event(&mut ui, &[&a], &e);
    assert_eq!(
        act,
        news::Action::Load {
            server: 1,
            group: 5
        }
    );
    assert_eq!(news::viewing(), Some((1, 5)));
    assert_eq!(list(&ui, win, TREE).selected(), Some(1));

    // A second 606 arrives with a group the server lists FIRST.
    a.newsgroups = through_606(&[group(9, "Aardvarks", 4), group(5, "Zebras", 1)]);
    news::refresh(&mut ui, win, &[&a]);
    let rows = list(&ui, win, TREE).rows();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[1][0].as_str().trim(), "Aardvarks");
    assert_eq!(
        list(&ui, win, TREE).selected(),
        Some(2),
        "the selection must have moved down with Zebras"
    );
}

/// Expanding a server that has no groups yet is what asks for them — a node
/// that opens onto nothing is indistinguishable from a server with no
/// newsgroups.
#[test]
fn expanding_an_empty_server_asks_for_its_groups_with_a_605() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.news_open = false;
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let e = click(&mut ui, win, TREE, 0);
    let act = news::on_event(&mut ui, &[&a], &e);
    assert_eq!(
        act,
        news::Action::Expand {
            server: 1,
            open: true,
            fetch: true
        }
    );
    // A `NewsGroups`, which the KDX worker sends as an empty 605.
    assert!(matches!(act.command(), Some(NetCmd::NewsGroups)), "{act:?}");

    // And a server whose link is down is not asked anything. The tree has to
    // be drawn for it first: row 0 means whatever the last refresh put there.
    let mut down = server(2, "gone");
    down.news_open = false;
    down.link = LinkState::Down("hung up".into());
    news::refresh(&mut ui, win, &[&down]);
    let e = click(&mut ui, win, TREE, 0);
    let act = news::on_event(&mut ui, &[&down], &e);
    assert_eq!(
        act,
        news::Action::Expand {
            server: 2,
            open: true,
            fetch: false
        }
    );
    assert!(act.command().is_none());
}

// =============================================================================
// The board
// =============================================================================

#[test]
fn the_board_is_newest_first_and_capped_with_a_note() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    let n = text::NEWS_POSTS_MAX + 100;
    a.newsgroups = through_606(&[group(1, "General News", n as u16)]);
    let msgs: Vec<NewsMessage> = (1..=n as u32)
        .map(|i| post(i, 1_000_000 + i as u64 * 1000, 1, &format!("post {i}"), "x"))
        .collect();
    a.news_msgs.insert(1, through_608(1, &msgs));

    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let e = click(&mut ui, win, TREE, 1);
    let act = news::on_event(&mut ui, &[&a], &e);
    // The board is loaded and the Count agrees with it, so nothing goes out.
    assert_eq!(
        act,
        news::Action::Show {
            server: 1,
            group: 1
        }
    );
    assert!(act.command().is_none());
    news::refresh(&mut ui, win, &[&a]);

    let rows = list(&ui, win, POSTS).rows();
    assert_eq!(rows.len(), text::NEWS_POSTS_MAX);
    assert_eq!(rows[0][2].as_str(), format!("post {n}"), "newest first");
    assert_eq!(rows[1][2].as_str(), format!("post {}", n - 1));
    assert!(
        status_of(&ui, win, STATUS).contains(&format!(
            "newest {} of {n}",
            text::NEWS_POSTS_MAX
        )),
        "{}",
        status_of(&ui, win, STATUS)
    );
}

/// A board that does not add up to the Count the server gave is re-read in
/// full: one 610 could not have closed that gap.
#[test]
fn a_board_that_disagrees_with_the_count_is_re_read() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 4)]);
    a.news_msgs
        .insert(1, through_608(1, &[post(1, 10, 1, "one", "")]));
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let e = click(&mut ui, win, TREE, 1);
    let act = news::on_event(&mut ui, &[&a], &e);
    assert_eq!(
        act,
        news::Action::Load {
            server: 1,
            group: 1
        }
    );
    // A `NewsLoad`, which the KDX worker sends as the 607 for that group.
    assert!(matches!(act.command(), Some(NetCmd::NewsLoad { group: 1 })), "{act:?}");
}

// =============================================================================
// The reading pane
// =============================================================================

/// The whole point of the third pane: one post is folded, not the group, and a
/// drag that changes only the HEIGHT does not fold anything at all.
#[test]
fn the_reader_folds_one_post_and_only_when_the_width_changes() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 2)]);
    let body = "a paragraph long enough to fold several times over, which is \
                what a reading pane is for and what makes the width worth \
                arguing about at all"
        .repeat(4);
    a.news_msgs.insert(
        1,
        through_608(
            1,
            &[
                post(1, 10_000, 1, "the older one", &body),
                post(2, 20_000, 1, "the newer one", &body),
            ],
        ),
    );

    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let e = click(&mut ui, win, TREE, 1);
    news::on_event(&mut ui, &[&a], &e);
    news::refresh(&mut ui, win, &[&a]);
    assert!(list(&ui, win, READER).rows().is_empty(), "nothing selected");

    // Row 0 of the board is the NEWER post.
    let before = news::folds();
    let e = click(&mut ui, win, POSTS, 0);
    news::on_event(&mut ui, &[&a], &e);
    assert_eq!(news::reading(), Some((1, 1, 2)));
    assert_eq!(news::folds(), before + 1, "exactly one post was folded");
    let rows = list(&ui, win, READER).rows();
    assert!(rows.len() > 4);
    assert_eq!(rows[0][0].as_str(), "the newer one");
    assert!(rows[1][0].as_str().starts_with("<wren> (wren)"));
    let tall = rows.len();

    // A refresh with nothing changed folds nothing.
    news::refresh(&mut ui, win, &[&a]);
    assert_eq!(news::folds(), before + 1, "a refresh must not re-fold");

    // Taller, same width: the pane's width did not change, so nothing folds.
    // 698, not 700: `Window::resize` takes a CLIENT size now, and 698 is what
    // a 700-pixel outer window used to leave inside the border we drew.
    let w0 = news::read_width(&ui);
    if let Some(w) = ui.windows_mut().window_mut(win) {
        w.resize(698, 700);
    }
    news::relayout(&mut ui, win);
    assert_eq!(news::read_width(&ui), w0, "the width must not have moved");
    assert_eq!(news::folds(), before + 1, "a height drag must not re-fold");
    assert_eq!(list(&ui, win, READER).rows().len(), tall);

    // Narrower: the width changed, so the post is folded once, into more rows.
    if let Some(w) = ui.windows_mut().window_mut(win) {
        w.resize(458, 700);
    }
    news::relayout(&mut ui, win);
    assert!(news::read_width(&ui) < w0);
    assert_eq!(news::folds(), before + 2, "a width drag re-folds once");
    assert!(
        list(&ui, win, READER).rows().len() > tall,
        "a narrower pane needs more rows"
    );
}

/// A 614 takes the post out from under the reader. A stale list is a
/// nuisance; a reading pane still showing a post that has been deleted is the
/// window telling you something that is no longer true.
#[test]
fn a_deleted_post_leaves_the_reading_pane() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 2)]);
    a.news_msgs.insert(
        1,
        through_608(
            1,
            &[
                post(1, 10_000, 1, "the older one", "body one"),
                post(2, 20_000, 1, "the newer one", "body two"),
            ],
        ),
    );
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let e = click(&mut ui, win, TREE, 1);
    news::on_event(&mut ui, &[&a], &e);
    let e = click(&mut ui, win, POSTS, 0);
    news::on_event(&mut ui, &[&a], &e);
    assert_eq!(news::reading(), Some((1, 1, 2)));
    assert!(!list(&ui, win, READER).rows().is_empty());

    // The push arrives, the row goes, and the shell refreshes.
    let n = wire::parse_news_notice(&wire::build_news_deleted(1, 2, 1)).expect("a 614");
    let act = news::notice_action(&a, wire::op::NEWS_MESSAGE_DELETED, &n);
    assert_eq!(
        act,
        Notice::Drop {
            group_id: 1,
            message_id: 2
        }
    );
    assert!(news::drop_post(a.news_msgs.get_mut(&1).unwrap(), 2));
    assert!(news::set_count(&mut a.newsgroups, 1, n.count));
    news::refresh(&mut ui, win, &[&a]);

    assert_eq!(news::reading(), None, "the post is gone");
    assert!(
        list(&ui, win, READER).rows().is_empty(),
        "and so is what was on screen"
    );
    assert_eq!(list(&ui, win, POSTS).rows().len(), 1);
}

/// The biggest thing a peer can put in this window. `news::BODY_MAX` is 16 KiB
/// and a `u16be` length allows 64 KiB; neither may stall the UI thread, and the
/// clip is what makes that true whatever arrives.
#[test]
fn a_hundred_kilobyte_post_does_not_stall_the_window() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 1)]);
    // Not one long word: a wall of ordinary prose is the case that folds into
    // the most rows, which is the expensive one.
    let body = "lorem ipsum dolor sit amet ".repeat(4_000);
    assert!(body.len() > 100_000);
    a.news_msgs
        .insert(1, vec![post(1, 10_000, 1, &"T".repeat(255), &body)]);

    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let e = click(&mut ui, win, TREE, 1);
    news::on_event(&mut ui, &[&a], &e);
    news::refresh(&mut ui, win, &[&a]);

    let t0 = std::time::Instant::now();
    let e = click(&mut ui, win, POSTS, 0);
    news::on_event(&mut ui, &[&a], &e);
    let dt = t0.elapsed();
    assert!(!list(&ui, win, READER).rows().is_empty());
    // The fixed wrapper folds 1 MB in 429 ms; this is 8 KiB after the clip.
    // Loose enough for a loaded machine, tight enough that a re-introduced
    // quadratic walk fails it outright.
    assert!(dt.as_millis() < 500, "{dt:?}");
}

// =============================================================================
// The pushes
// =============================================================================

/// 613 and 614 arrive as pushes to every client (§7.6). What this client does
/// about one, in the two cases that differ.
#[test]
fn a_613_for_a_loaded_group_is_a_609_and_for_an_unloaded_one_is_nothing() {
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 2), group(2, "Cooking", 0)]);
    a.news_msgs
        .insert(1, through_608(1, &[post(1, 10, 1, "one", "")]));

    // Group 1's board is loaded: fetch the one post the push names.
    let n = wire::parse_news_notice(&wire::build_news_posted(1, 2, 2)).expect("a 613");
    let act = news::notice_action(&a, wire::op::NEWS_MESSAGE_POSTED, &n);
    assert_eq!(
        act,
        Notice::Fetch {
            group_id: 1,
            message_id: 2
        }
    );
    let (op, payload) = act.request().expect("a 609");
    assert_eq!(op, 609);
    assert_eq!(payload, wire::build_get_news_message(1, 2).to_vec());

    // Group 2's is not: move the Count and put nothing on the wire.
    let n = wire::parse_news_notice(&wire::build_news_posted(2, 2, 1)).expect("a 613");
    let act = news::notice_action(&a, wire::op::NEWS_MESSAGE_POSTED, &n);
    assert_eq!(act, Notice::CountOnly);
    assert!(act.request().is_none());
    assert!(news::set_count(&mut a.newsgroups, 2, n.count));
    assert_eq!(a.newsgroups[1].messages, 1);
}

/// The 610 that comes back is a BARE record with no 608 header, and its
/// `+0x08` is the group id — which is the only place it names its group, and
/// therefore the only way to know which board it belongs in.
#[test]
fn a_610_names_its_own_group_and_is_merged_into_that_board() {
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(1, "General News", 2)]);
    a.news_msgs
        .insert(1, through_608(1, &[post(1, 10, 1, "one", "")]));

    let bare = wire::build_news_message(1, &post(2, 20, 1, "two", "the body"));
    let m = wire::parse_news_message(&bare).expect("a 610");
    assert_eq!(m.group_id, 1, "+0x08 is the group id, never a flag");

    let board = a.news_msgs.get_mut(&m.group_id).expect("that board");
    news::merge_post(board, m);
    assert_eq!(board.len(), 2);
    assert!(!news::needs_reread(&a.newsgroups, 1, board.len()));

    // And the same 610 again replaces rather than duplicates.
    let m = wire::parse_news_message(&bare).unwrap();
    news::merge_post(a.news_msgs.get_mut(&1).unwrap(), m);
    assert_eq!(a.news_msgs[&1].len(), 2);
}

// =============================================================================
// Composing
// =============================================================================

#[test]
fn the_post_button_needs_a_group_and_the_reply_button_needs_a_post() {
    let mut ui = ui();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(3, "General News", 1)]);
    a.news_msgs
        .insert(3, through_608(3, &[post(1, 10, 3, "one", "hello")]));
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);

    // Nothing selected: both refuse, and say why on the window's own line.
    let e = Event::new(B_POST, EventKind::Clicked);
    assert_eq!(news::on_event(&mut ui, &[&a], &e), news::Action::None);
    assert_eq!(status_of(&ui, win, STATUS), "select a newsgroup to post in");
    let e = Event::new(B_REPLY, EventKind::Clicked);
    assert_eq!(news::on_event(&mut ui, &[&a], &e), news::Action::None);
    assert_eq!(status_of(&ui, win, STATUS), "select a post to reply to");

    // With a group and a post selected, both hand the shell what it needs.
    let e = click(&mut ui, win, TREE, 1);
    news::on_event(&mut ui, &[&a], &e);
    let e = Event::new(B_POST, EventKind::Clicked);
    assert_eq!(
        news::on_event(&mut ui, &[&a], &e),
        news::Action::Compose {
            server: 1,
            group: 3
        }
    );
    let e = click(&mut ui, win, POSTS, 0);
    news::on_event(&mut ui, &[&a], &e);
    let e = Event::new(B_REPLY, EventKind::Clicked);
    assert_eq!(
        news::on_event(&mut ui, &[&a], &e),
        news::Action::Reply {
            server: 1,
            group: 3,
            message: 1
        }
    );
    // And a double-click on a post is the same gesture.
    let e = Event::new(POSTS, EventKind::Activated(0));
    assert!(matches!(
        news::on_event(&mut ui, &[&a], &e),
        news::Action::Reply { .. }
    ));

    assert_eq!(
        news::on_event(&mut ui, &[&a], &Event::new(B_REFRESH, EventKind::Clicked)),
        news::Action::RefreshAll
    );
    assert_eq!(
        news::on_event(&mut ui, &[&a], &Event::new(B_CLOSE, EventKind::Clicked)),
        news::Action::Close
    );
}

/// A reply opens with the quote in it, refuses to send a post the wire would
/// cut, and builds the 611 `kdx-net` builds.
#[test]
fn a_reply_opens_quoted_and_refuses_what_the_wire_would_cut() {
    let mut ui = ui();
    let parent = post(4, 20_000, 3, "The Question", "line one\r\nline two");
    let mut ev = Vec::new();
    let win = newspost::open(&mut ui, 1, 3, "General News", Some(&parent), &mut ev);
    assert!(newspost::is_open(&ui));
    assert_eq!(newspost::target(), Some((1, 3)));

    let title = find(
        &ui.windows().window(win).unwrap().content,
        newspost::WIN + 0x01,
    )
    .unwrap()
    .as_any()
    .downcast_ref::<TextField>()
    .unwrap()
    .value()
    .to_string();
    assert_eq!(title, "Re: The Question");

    // Over-long: refused, with the number in the message, and NOT sent short.
    if let Some(w) = ui.windows_mut().window_mut(win) {
        if let Some(f) = widget_mut::<TextField>(w.content_mut(), newspost::WIN + 0x01) {
            f.set_value("T".repeat(kdx_net::news::TITLE_MAX + 1));
        }
    }
    let e = Event::new(newspost::WIN + 0x03, EventKind::Clicked);
    assert_eq!(newspost::on_event(&mut ui, &e), newspost::Action::None);
    let msg = status_of(&ui, win, newspost::WIN + 0x05);
    assert!(msg.contains("129 bytes"), "{msg}");
    assert!(msg.contains("128"), "{msg}");

    // Trimmed: it goes, as the 611 `kdx-net` builds.
    if let Some(w) = ui.windows_mut().window_mut(win) {
        if let Some(f) = widget_mut::<TextField>(w.content_mut(), newspost::WIN + 0x01) {
            f.set_value("Re: The Question");
        }
    }
    let act = newspost::on_event(&mut ui, &e);
    let newspost::Action::Post {
        server,
        group,
        title,
        body,
        reply_to,
    } = act.clone()
    else {
        panic!("{act:?}")
    };
    assert_eq!((server, group), (1, 3));
    assert_eq!(title, "Re: The Question");
    assert!(body.starts_with("> <wren> wrote:\n> line one\n> line two"));
    // The reply target rides on the command for a Hotline worker; the KDX
    // worker's 611 has no field for it (`newspost.rs`).
    assert!(reply_to.is_some(), "a reply names what it answers");
    assert!(
        matches!(act.command(), Some(NetCmd::NewsPost { group: 3, .. })),
        "{act:?}"
    );
    let payload = wire::build_post_news(3, &title, &body);
    // And it round-trips: what the server will read back is what was typed.
    let got = wire::parse_post_news(&payload).expect("a 611");
    assert_eq!(got.group_id, 3);
    assert_eq!(got.title, "Re: The Question");
    assert_eq!(got.body, body);

    // An empty title is refused too, and the window stays up to be corrected.
    if let Some(w) = ui.windows_mut().window_mut(win) {
        if let Some(f) = widget_mut::<TextField>(w.content_mut(), newspost::WIN + 0x01) {
            f.set_value("   ");
        }
    }
    assert_eq!(newspost::on_event(&mut ui, &e), newspost::Action::None);
    assert_eq!(status_of(&ui, win, newspost::WIN + 0x05), "title required");
    assert!(newspost::is_open(&ui));
}

// =============================================================================
// The window itself
// =============================================================================

/// Escape closes both windows, because the WindowSet finds a button by NAME and
/// there is no other mechanism. Renaming either would take Escape away
/// silently.
#[test]
fn escape_finds_a_button_in_both_windows() {
    let mut ui = ui();
    let a = server(1, "Board A");
    let mut ev = Vec::new();
    let win = news::open(&mut ui, &[&a], &mut ev);
    let b = find(&ui.windows().window(win).unwrap().content, B_CLOSE)
        .unwrap()
        .as_any()
        .downcast_ref::<Button>()
        .unwrap();
    assert_eq!(b.text(), "Close");

    let cw = newspost::open(&mut ui, 1, 1, "General News", None, &mut ev);
    let b = find(
        &ui.windows().window(cw).unwrap().content,
        newspost::WIN + 0x04,
    )
    .unwrap()
    .as_any()
    .downcast_ref::<Button>()
    .unwrap();
    assert_eq!(b.text(), "Cancel");
}

/// A compose window dragged small keeps its Post button.
///
/// `Window::reflow` runs on every resize and works from one heuristic — the
/// biggest child is the main area, and a child near its edge grows with it.
/// For this window that grew the body box over the row beneath it and put
/// **Post** off the bottom of the frame: a draft in the box, a Cancel button,
/// and no way to send it. `newspost::relayout` is what puts it back, and it is
/// driven here through `Window::resize` and the `WindowResized` that follows,
/// which is the road a real drag takes.
#[test]
fn the_compose_window_keeps_its_post_button_when_it_is_dragged_small() {
    let mut ui = ui();
    let mut ev = Vec::new();
    let win = newspost::open(&mut ui, 1, 1, "General News", None, &mut ev);

    // 120x80 is smaller than the window's own minimum, so this is the smallest
    // shape a person can drag it into.
    for (w, h) in [(120, 80), (900, 700), (120, 80)] {
        if let Some(x) = ui.windows_mut().window_mut(win) {
            x.resize(w, h);
        }
        newspost::on_event(&mut ui, &Event::new(win, EventKind::WindowResized));

        let panel = ui.windows().window(win).unwrap().content.base().rect;
        for (id, name) in [
            (newspost::WIN + 0x03, "Post"),
            (newspost::WIN + 0x04, "Cancel"),
        ] {
            let b = find(&ui.windows().window(win).unwrap().content, id)
                .unwrap_or_else(|| panic!("{name} is gone at {w}x{h}"))
                .base()
                .rect;
            assert_eq!(b.w, 90, "{name} is {} px wide at {w}x{h}", b.w);
            assert!(b.x >= 0, "{name} at x={} at {w}x{h}", b.x);
            assert!(
                b.x + b.w <= panel.w && b.y + b.h <= panel.h,
                "{name} at {b:?} is outside a {}x{} panel at {w}x{h}",
                panel.w,
                panel.h
            );
        }
        // And the body box is still something a person can type in.
        let body = find(&ui.windows().window(win).unwrap().content, newspost::WIN + 0x02)
            .unwrap()
            .base()
            .rect;
        assert!(body.h >= 40 && body.w > 0, "{body:?} at {w}x{h}");
        assert!(body.y + body.h <= panel.h, "{body:?} at {w}x{h}");
    }
}

/// Every id either window builds is inside the block it claims, and none of
/// them decodes as a per-server widget — which is what keeps the shell's
/// routing from sending a news click into somebody's chat log.
#[test]
fn every_id_belongs_to_the_module_that_built_it() {
    for id in [TREE, POSTS, READER, STATUS, B_REFRESH, B_POST, B_REPLY, B_CLOSE] {
        assert!(news::owns(id), "{id:#x}");
        assert!(!newspost::owns(id), "{id:#x}");
        assert!(kdx_gui::ids::server_of(id).is_none(), "{id:#x}");
    }
    for i in 0..0x10 {
        let id = newspost::WIN + i;
        assert!(newspost::owns(id), "{id:#x}");
        assert!(!news::owns(id), "{id:#x}");
        assert!(kdx_gui::ids::server_of(id).is_none(), "{id:#x}");
    }
    assert!(!news::owns(kdx_gui::ids::SIDEBAR_WIN));
    assert!(!news::owns(kdx_gui::ids::BOOK_WIN));
}

/// The tree's meta is by identity, and the two variants are told apart.
#[test]
fn a_tree_row_says_what_it_is() {
    let th = kdx_ui::Theme::default();
    let mut a = server(1, "Board A");
    a.newsgroups = through_606(&[group(4, "General News", 1)]);
    let (_rows, _styles, meta) = news::tree_rows(&[&a], &th);
    assert_eq!(meta, vec![TreeRow::Server(1), TreeRow::Group(1, 4)]);
}
