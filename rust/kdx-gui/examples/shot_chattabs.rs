//! The tabbed Chat window with more than one connection's chat in it — the
//! picture of what the whole feature is for: two boards' public chats and a
//! named room, three tabs, one window, one of them carrying an unread lamp.
//!
//! Headless. Run with
//!
//! ```text
//! cargo run -p kdx-gui --example shot_chattabs
//! ```

use std::path::{Path, PathBuf};

use kdx_gui::state::{ChatRoom, ServerState};
use kdx_gui::{chattabs, chatwin, ids, serverwin};
use kdx_net::messages::{UserRecord, PUBLIC_CHAT};
use kdx_ui::app::Ui;
use kdx_ui::list::RowStyle;

fn out(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../captures/rust27")
        .join(format!("{name}.png"))
}

fn user(id: u32, name: &str) -> UserRecord {
    UserRecord {
        user_id: id,
        name: name.into(),
        ..Default::default()
    }
}

fn board(id: kdx_gui::session::ServerId, host: &str, name: &str, lines: &[&str]) -> ServerState {
    let mut st = ServerState::new(id, host, 10600);
    st.name = name.into();
    st.link = kdx_gui::session::LinkState::Up;
    st.users = vec![user(1, "sysop"), user(2, "wren"), user(3, "rook")];
    st.chats.insert(
        PUBLIC_CHAT,
        ChatRoom {
            name: "Public Chat".into(),
            members: vec![1, 2, 3],
            rows: lines
                .iter()
                .map(|l| ((*l).to_string(), RowStyle::default()))
                .collect(),
            joined: true,
            ..ChatRoom::default()
        },
    );
    st
}

fn main() {
    kdx_gui::store::set_root(Some(std::env::temp_dir().join("kdx-shot-chattabs")));
    if let Some(d) = out("x").parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let mut ui = Ui::new(1024, 720);
    ui.set_clock(Some(0.0));

    let a = board(
        1,
        "sample.example.org",
        "The Sample Board",
        &["<sysop> welcome to the board", "<wren> hi all"],
    );
    let b = board(
        2,
        "board2.example.org",
        "Board Two",
        &["<rook> anyone about?"],
    );
    // A named room on the first board, so a room tab sits beside the two public
    // ones.
    let mut a = a;
    a.chats.insert(
        70,
        ChatRoom {
            name: "The Snug".into(),
            members: vec![1, 2],
            rows: vec![("<wren> quieter in here".to_string(), RowStyle::default())],
            joined: true,
            ..ChatRoom::default()
        },
    );
    a.room_order.push(70);

    chattabs::ensure_window(&mut ui);
    // Two public-chat tabs and one room tab, in the order a person opened them.
    let pa = serverwin::build_panel(&ui, &a);
    chattabs::attach_panel(&mut ui, pa);
    let pb = serverwin::build_panel(&ui, &b);
    chattabs::attach_panel(&mut ui, pb);
    let pr = chatwin::build_panel(&ui, &a, 70, 0);
    chattabs::attach_panel(&mut ui, pr);

    let tabs = vec![
        chattabs::Tab {
            panel_id: ids::server_win(1),
            label: "The Sample Board".into(),
            unread: false,
        },
        chattabs::Tab {
            panel_id: ids::server_win(2),
            // The second board has a message waiting.
            label: "Board Two".into(),
            unread: true,
        },
        chattabs::Tab {
            panel_id: ids::room_win(1, 0),
            label: "The Snug @sample".into(),
            unread: false,
        },
    ];
    // The first board's public chat is in front.
    chattabs::select(&mut ui, &tabs, 0);
    chattabs::relayout(&mut ui, &tabs, 0);
    serverwin::refresh(&mut ui, ids::server_win(1), &a, serverwin::initial_change());
    serverwin::refresh(&mut ui, ids::server_win(2), &b, serverwin::initial_change());
    chatwin::refresh(&mut ui, &a, 70, 0);

    let buf = ui.render_sheet(Some(&out("gui-chat-tabs")));
    println!(
        "wrote {} ({}x{}, hash 0x{:016x})",
        out("gui-chat-tabs").display(),
        buf.w,
        buf.h,
        buf.hash(),
    );
}
