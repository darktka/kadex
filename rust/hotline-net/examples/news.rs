//! News against Mobius in Docker — `docs/hotline-protocol.md` §10:
//!
//! ```text
//! cargo run -p hotline-net --example news -- 127.0.0.1 --trace-dir ../captures/hotline
//! ```
//!
//! As `admin`: the root of the tree (370); a category made (382) and a
//! bundle made (381) with a category inside it, and both found again; an
//! article posted (410) and listed (371) with its title, poster and date;
//! read back (400); a reply posted under it and listed with its parent;
//! both deleted (411); the message board read (101), posted to (103) and
//! the 102 that pushes; the category and bundle deleted (380). The trace
//! goes to `TRACE_DIR/news.txt`.

use std::fs::File;
use std::process::ExitCode;
use std::time::Duration;

use hotline_net::{login, Conn, Error, Login, DEFAULT_PORT};
use hotline_proto::news::{decode_article_list, news_time_to_unix, NewsCategory, KIND_BUNDLE, KIND_CATEGORY, TEXT_PLAIN};
use hotline_proto::{encode_path, field, tran, Field, Transaction};

const CAT: &str = "kdx probe news";
const BUNDLE: &str = "kdx probe bundle";
const INNER: &str = "inside";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut host = None;
    let mut trace_dir = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--trace-dir" => {
                i += 1;
                trace_dir = args.get(i).cloned();
            }
            other => host = Some(other.to_string()),
        }
        i += 1;
    }
    let Some(host) = host else {
        eprintln!("usage: news HOST[:PORT] [--trace-dir DIR]");
        return ExitCode::from(1);
    };
    let addr = if host.contains(':') { host } else { format!("{host}:{DEFAULT_PORT}") };

    let mut fails = 0u8;
    macro_rules! check {
        ($what:expr, $ok:expr, $seen:expr) => {
            if $ok {
                println!("PASS  {}: {}", $what, $seen);
            } else {
                println!("FAIL  {}: {}", $what, $seen);
                fails += 1;
            }
        };
    }

    let mut c = match Conn::connect(addr.as_str()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("cannot connect to {addr}: {e}");
            return ExitCode::from(1);
        }
    };
    if let Some(dir) = trace_dir.as_deref() {
        match File::create(format!("{dir}/news.txt")) {
            Ok(f) => c.set_trace(Box::new(f)),
            Err(e) => {
                eprintln!("trace: {e}");
                return ExitCode::from(1);
            }
        }
    }
    if let Err(e) = login(&mut c, &Login { login: "admin".into(), password: "admin".into(), name: "kdx-news".into(), icon: 145 }) {
        eprintln!("login: {e}");
        return ExitCode::from(1);
    }
    let _ = c.set_timeout(Duration::from_secs(10));
    let mut aside = Vec::new();
    let path = |parts: &[&str]| -> Vec<u8> {
        let p: Vec<&[u8]> = parts.iter().map(|s| s.as_bytes()).collect();
        encode_path(&p)
    };

    // Tidy from an earlier run first, quietly.
    for p in [vec![CAT], vec![BUNDLE]] {
        let id = c.send(tran::DEL_NEWS_ITEM, vec![Field::new(field::NEWS_PATH, path(&p))]).unwrap();
        let _ = c.read_reply(id, &mut aside);
    }

    // 1. The root.
    let id = c.send(tran::GET_NEWS_CAT_NAME_LIST, vec![]).unwrap();
    let root = c.read_reply(id, &mut aside);
    let cats = |t: &Transaction| -> Vec<NewsCategory> {
        t.each(field::NEWS_CAT_LIST_DATA15).filter_map(|f| NewsCategory::decode(&f.data).ok()).collect()
    };
    check!(
        "370 at the root: every 323 decodes",
        root.as_ref().is_ok_and(|r| cats(r).len() == r.each(field::NEWS_CAT_LIST_DATA15).count()),
        root.as_ref().map(|r| format!("{:?}", cats(r).iter().map(|c| (c.kind, c.count, c.name())).collect::<Vec<_>>())).unwrap_or_else(|e| format!("{e}"))
    );

    // 2. A category and a bundle with a category in it.
    let id = c.send(tran::NEW_NEWS_CAT, vec![Field::text(field::NEWS_CAT_NAME, CAT), Field::new(field::NEWS_PATH, path(&[]))]).unwrap();
    let made = c.read_reply(id, &mut aside);
    check!("382 New News Category at the root: an empty reply", made.is_ok(), format!("{made:?}"));
    let id = c.send(tran::NEW_NEWS_FLDR, vec![Field::text(field::FILE_NAME, BUNDLE), Field::new(field::NEWS_PATH, path(&[]))]).unwrap();
    let made = c.read_reply(id, &mut aside);
    check!("381 New News Folder (a bundle, named by 201): an empty reply", made.is_ok(), format!("{made:?}"));
    // A category INSIDE the bundle. Mobius (August 2026) answers this 382
    // with nothing at all and makes nothing — a server-side fault, noted in
    // the spec (§10.3) — so the reply is waited for briefly and reported,
    // and the walk below is checked against whatever the server did.
    let _ = c.set_timeout(Duration::from_secs(3));
    let id = c.send(tran::NEW_NEWS_CAT, vec![Field::text(field::NEWS_CAT_NAME, INNER), Field::new(field::NEWS_PATH, path(&[BUNDLE]))]).unwrap();
    let nested = c.read_reply(id, &mut aside);
    println!("      382 into the bundle: {}", match &nested {
        Ok(r) => format!("answered {r:?}"),
        Err(Error::Timeout) => "NO REPLY in 3 s (Mobius makes nothing of it)".to_string(),
        Err(e) => format!("{e}"),
    });
    let _ = c.set_timeout(Duration::from_secs(10));
    let id = c.send(tran::GET_NEWS_CAT_NAME_LIST, vec![]).unwrap();
    let root = c.read_reply(id, &mut aside).expect("the root again");
    let rc = cats(&root);
    check!(
        "370: the category is type 3 (24 extra bytes) and the bundle type 2",
        rc.iter().any(|c| c.name() == CAT && c.kind == KIND_CATEGORY) && rc.iter().any(|c| c.name() == BUNDLE && c.kind == KIND_BUNDLE),
        format!("{:?}", rc.iter().map(|c| (c.kind, c.count, c.name())).collect::<Vec<_>>())
    );
    let id = c.send(tran::GET_NEWS_CAT_NAME_LIST, vec![Field::new(field::NEWS_PATH, path(&[BUNDLE]))]).unwrap();
    let inside = c.read_reply(id, &mut aside);
    let inner_made = nested.is_ok();
    check!(
        "370 with a 325 into the bundle: what the server holds there (the inner category if it made it)",
        inside.as_ref().is_ok_and(|r| {
            let found = cats(r).iter().any(|c| c.name() == INNER && c.kind == KIND_CATEGORY);
            found == inner_made
        }),
        inside.as_ref().map(|r| format!("{:?}", cats(r).iter().map(|c| (c.kind, c.count, c.name())).collect::<Vec<_>>())).unwrap_or_else(|e| format!("{e}"))
    );

    // 3. An empty category lists as nothing.
    let id = c.send(tran::GET_NEWS_ART_NAME_LIST, vec![Field::new(field::NEWS_PATH, path(&[CAT]))]).unwrap();
    let empty = c.read_reply(id, &mut aside);
    check!(
        "371 on an empty category: a 321 with count 0, or no 321",
        empty.as_ref().is_ok_and(|r| r.field(field::NEWS_ART_LIST_DATA).map(|f| decode_article_list(&f.data).map(|l| l.articles.is_empty()).unwrap_or(false)).unwrap_or(true)),
        format!("{empty:?}")
    );

    // 4. Post, list, read.
    let id = c
        .send(
            tran::POST_NEWS_ART,
            vec![
                Field::new(field::NEWS_PATH, path(&[CAT])),
                Field::int(field::NEWS_ART_ID, 0),
                Field::text(field::NEWS_ART_TITLE, "first post"),
                Field::new(field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
                Field::text(field::NEWS_ART_DATA, "a body\rwith two lines"),
            ],
        )
        .unwrap();
    let posted = c.read_reply(id, &mut aside);
    check!("410 Post News Article: an empty reply, nothing pushed", posted.as_ref().is_ok_and(|r| r.fields.is_empty()), format!("{posted:?}"));
    let id = c.send(tran::GET_NEWS_ART_NAME_LIST, vec![Field::new(field::NEWS_PATH, path(&[CAT]))]).unwrap();
    let listed = c.read_reply(id, &mut aside).expect("the list");
    let list = listed.field(field::NEWS_ART_LIST_DATA).and_then(|f| decode_article_list(&f.data).ok());
    let first = list.as_ref().and_then(|l| l.articles.first().cloned());
    check!(
        "371: one entry — id, a date this year, parent 0, title, poster, one text/plain flavor with the body's size",
        first.as_ref().is_some_and(|a| a.parent == 0
            && a.title() == "first post"
            && a.poster() == "kdx-news"
            && a.flavors.len() == 1
            && a.flavors[0].0 == TEXT_PLAIN
            && a.flavors[0].1 == "a body\rwith two lines".len() as u16
            && news_time_to_unix(&a.date).is_some_and(|t| t > 1_767_225_600)),
        format!("{first:?} date {:?}", first.as_ref().and_then(|a| news_time_to_unix(&a.date)))
    );
    let aid = first.as_ref().map(|a| a.id).unwrap_or(0);
    let id = c
        .send(
            tran::GET_NEWS_ART_DATA,
            vec![
                Field::new(field::NEWS_PATH, path(&[CAT])),
                Field::int(field::NEWS_ART_ID, aid),
                Field::new(field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
            ],
        )
        .unwrap();
    let art = c.read_reply(id, &mut aside);
    check!(
        "400: 328 title, 329 poster, 330 date, 331/332/335/336 ids, 327 text/plain, 333 the body",
        art.as_ref().is_ok_and(|r| r.field(field::NEWS_ART_TITLE).map(|f| f.as_text() == "first post").unwrap_or(false)
            && r.field(field::NEWS_ART_DATA).map(|f| f.as_text() == "a body\rwith two lines").unwrap_or(false)
            && r.field(field::NEWS_ART_PARENT_ART).is_some()
            && r.field(field::NEWS_ART_1ST_CHILD_ART).is_some()),
        format!("{art:?}")
    );

    // 5. A reply under it.
    let id = c
        .send(
            tran::POST_NEWS_ART,
            vec![
                Field::new(field::NEWS_PATH, path(&[CAT])),
                Field::int(field::NEWS_ART_ID, aid),
                Field::text(field::NEWS_ART_TITLE, "Re: first post"),
                Field::new(field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
                Field::text(field::NEWS_ART_DATA, "agreed"),
            ],
        )
        .unwrap();
    let _ = c.read_reply(id, &mut aside);
    let id = c.send(tran::GET_NEWS_ART_NAME_LIST, vec![Field::new(field::NEWS_PATH, path(&[CAT]))]).unwrap();
    let listed = c.read_reply(id, &mut aside).expect("the list");
    let list = listed.field(field::NEWS_ART_LIST_DATA).and_then(|f| decode_article_list(&f.data).ok());
    let reply = list.as_ref().and_then(|l| l.articles.iter().find(|a| a.id != aid).cloned());
    check!(
        "371 after a reply: two entries in ascending id, the reply's parent is the first",
        list.as_ref().is_some_and(|l| l.articles.len() == 2 && l.articles[0].id < l.articles[1].id) && reply.as_ref().is_some_and(|r| r.parent == aid),
        format!("{:?}", list.as_ref().map(|l| l.articles.iter().map(|a| (a.id, a.parent, a.title())).collect::<Vec<_>>()))
    );
    let id = c
        .send(
            tran::GET_NEWS_ART_DATA,
            vec![
                Field::new(field::NEWS_PATH, path(&[CAT])),
                Field::int(field::NEWS_ART_ID, aid),
                Field::new(field::NEWS_ART_DATA_FLAV, TEXT_PLAIN),
            ],
        )
        .unwrap();
    let art = c.read_reply(id, &mut aside);
    let child = art.as_ref().ok().and_then(|r| r.field(field::NEWS_ART_1ST_CHILD_ART)).and_then(Field::as_int);
    check!("400 on the parent now: 336 first child = the reply", child == reply.as_ref().map(|r| r.id), format!("336 = {child:?}"));

    // 6. Delete both.
    for a in list.as_ref().map(|l| l.articles.clone()).unwrap_or_default().iter().rev() {
        let id = c
            .send(
                tran::DEL_NEWS_ART,
                vec![Field::new(field::NEWS_PATH, path(&[CAT])), Field::int(field::NEWS_ART_ID, a.id), Field::u16(field::NEWS_ART_RECURSE_DEL, 0)],
            )
            .unwrap();
        let gone = c.read_reply(id, &mut aside);
        check!(format!("411 on article {}", a.id), gone.is_ok(), format!("{gone:?}"));
    }

    // 7. The message board.
    let id = c.send(tran::GET_MSGS, vec![]).unwrap();
    let board = c.read_reply(id, &mut aside);
    check!("101 Get Messages: a 101 Data", board.as_ref().is_ok_and(|r| r.field(field::DATA).is_some()), format!("{} bytes", board.as_ref().ok().and_then(|r| r.field(field::DATA)).map(|f| f.data.len()).unwrap_or(0)));
    let id = c.send(tran::OLD_POST_NEWS, vec![Field::text(field::DATA, "board post from kdx")]).unwrap();
    // The 102 push may land before or after the reply.
    let mut pushed = None;
    let reply = loop {
        match c.read() {
            Ok(t) if t.is_reply && t.id == id => break Ok(t),
            Ok(t) if t.ty == tran::NEW_MSG => pushed = Some(t),
            Ok(t) => aside.push(t),
            Err(e) => break Err(e),
        }
    };
    if pushed.is_none() {
        pushed = wait_for(&mut c, |t| t.ty == tran::NEW_MSG);
    }
    check!(
        "103 Old Post News: an empty reply and a 102 push with the server-formatted post",
        reply.is_ok() && pushed.as_ref().is_some_and(|t| t.field(field::DATA).map(|f| f.as_text().contains("board post from kdx") && f.as_text().contains("kdx-news")).unwrap_or(false)),
        format!("{pushed:?}")
    );

    // 8. Tidy: the category and the bundle.
    for p in [vec![CAT], vec![BUNDLE]] {
        let id = c.send(tran::DEL_NEWS_ITEM, vec![Field::new(field::NEWS_PATH, path(&p))]).unwrap();
        let gone = c.read_reply(id, &mut aside);
        check!(format!("380 on {:?}", p), gone.is_ok(), format!("{gone:?}"));
    }

    for t in aside {
        println!("      (aside) {t:?}");
    }
    println!("{}", if fails == 0 { "all passed" } else { "failures above" });
    ExitCode::from(fails)
}

fn wait_for(conn: &mut Conn, pred: impl Fn(&Transaction) -> bool) -> Option<Transaction> {
    let _ = conn.set_timeout(Duration::from_secs(5));
    loop {
        match conn.read() {
            Ok(t) if pred(&t) => return Some(t),
            Ok(t) => println!("      (also) {t:?}"),
            Err(Error::Timeout) => return None,
            Err(e) => {
                println!("      read: {e}");
                return None;
            }
        }
    }
}
