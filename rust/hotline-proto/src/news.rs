//! Threaded news on the wire (`docs/hotline-protocol.md` §10): the category
//! list entry (323), the article list (321), the news date, and the
//! flat message board's shape. Byte layout only.

use crate::DecodeError;

/// A 323 entry: a bundle or a category under the path that was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewsCategory {
    /// 2 bundle, 3 category.
    pub kind: u16,
    /// A bundle's children, a category's articles.
    pub count: u16,
    pub name: Vec<u8>,
}

pub const KIND_BUNDLE: u16 = 2;
pub const KIND_CATEGORY: u16 = 3;

impl NewsCategory {
    pub fn decode(b: &[u8]) -> Result<NewsCategory, DecodeError> {
        if b.len() < 5 {
            return Err(DecodeError::Short(b.len()));
        }
        let kind = u16::from_be_bytes([b[0], b[1]]);
        let count = u16::from_be_bytes([b[2], b[3]]);
        // A category carries 24 undocumented bytes before its name (§10.3).
        let at = if kind == KIND_CATEGORY { 4 + 24 } else { 4 };
        if b.len() < at + 1 {
            return Err(DecodeError::Short(b.len()));
        }
        let name_len = b[at] as usize;
        if b.len() != at + 1 + name_len {
            return Err(DecodeError::Size { declared: at + 1 + name_len, got: b.len() });
        }
        Ok(NewsCategory { kind, count, name: b[at + 1..].to_vec() })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.kind.to_be_bytes());
        out.extend_from_slice(&self.count.to_be_bytes());
        if self.kind == KIND_CATEGORY {
            out.extend_from_slice(&[0; 24]);
        }
        out.push(self.name.len() as u8);
        out.extend_from_slice(&self.name);
        out
    }

    pub fn is_bundle(&self) -> bool {
        self.kind == KIND_BUNDLE
    }

    pub fn name(&self) -> String {
        String::from_utf8_lossy(&self.name).into_owned()
    }
}

/// One entry of a 321 article list (§10.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArticleEntry {
    pub id: u32,
    pub date: [u8; 8],
    /// 0 for a top-level article.
    pub parent: u32,
    pub flags: u32,
    pub title: Vec<u8>,
    pub poster: Vec<u8>,
    /// `(flavor, body size)` per flavor; `text/plain` and the body's bytes.
    pub flavors: Vec<(Vec<u8>, u16)>,
}

impl ArticleEntry {
    pub fn title(&self) -> String {
        String::from_utf8_lossy(&self.title).into_owned()
    }

    pub fn poster(&self) -> String {
        String::from_utf8_lossy(&self.poster).into_owned()
    }
}

/// A 321 as a whole: the category's own id and name, and its articles.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ArticleList {
    pub id: u32,
    pub name: Vec<u8>,
    pub description: Vec<u8>,
    pub articles: Vec<ArticleEntry>,
}

/// Decode a 321. The declared count is checked against the walk: a short
/// payload is an error, not a shorter list.
pub fn decode_article_list(b: &[u8]) -> Result<ArticleList, DecodeError> {
    if b.len() < 10 {
        return Err(DecodeError::Short(b.len()));
    }
    let id = u32::from_be_bytes(b[0..4].try_into().unwrap());
    let count = u32::from_be_bytes(b[4..8].try_into().unwrap()) as usize;
    let mut at = 8;
    let name = take_u8_string(b, &mut at, 0)?;
    let description = take_u8_string(b, &mut at, 0)?;
    let mut articles = Vec::with_capacity(count.min(256));
    for n in 0..count {
        if b.len() < at + 22 {
            return Err(DecodeError::FieldShort { index: n, at });
        }
        let aid = u32::from_be_bytes(b[at..at + 4].try_into().unwrap());
        let date: [u8; 8] = b[at + 4..at + 12].try_into().unwrap();
        let parent = u32::from_be_bytes(b[at + 12..at + 16].try_into().unwrap());
        let flags = u32::from_be_bytes(b[at + 16..at + 20].try_into().unwrap());
        let flavor_count = u16::from_be_bytes([b[at + 20], b[at + 21]]) as usize;
        at += 22;
        let title = take_u8_string(b, &mut at, n)?;
        let poster = take_u8_string(b, &mut at, n)?;
        let mut flavors = Vec::with_capacity(flavor_count.min(4));
        for _ in 0..flavor_count {
            let flavor = take_u8_string(b, &mut at, n)?;
            if b.len() < at + 2 {
                return Err(DecodeError::FieldShort { index: n, at });
            }
            let size = u16::from_be_bytes([b[at], b[at + 1]]);
            at += 2;
            flavors.push((flavor, size));
        }
        articles.push(ArticleEntry { id: aid, date, parent, flags, title, poster, flavors });
    }
    if at != b.len() {
        return Err(DecodeError::Trailing(b.len() - at));
    }
    Ok(ArticleList { id, name, description, articles })
}

/// Encode a 321 the way [`decode_article_list`] reads one — for tests and
/// a server.
pub fn encode_article_list(list: &ArticleList) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&list.id.to_be_bytes());
    out.extend_from_slice(&(list.articles.len() as u32).to_be_bytes());
    push_u8_string(&mut out, &list.name);
    push_u8_string(&mut out, &list.description);
    for a in &list.articles {
        out.extend_from_slice(&a.id.to_be_bytes());
        out.extend_from_slice(&a.date);
        out.extend_from_slice(&a.parent.to_be_bytes());
        out.extend_from_slice(&a.flags.to_be_bytes());
        out.extend_from_slice(&(a.flavors.len() as u16).to_be_bytes());
        push_u8_string(&mut out, &a.title);
        push_u8_string(&mut out, &a.poster);
        for (flavor, size) in &a.flavors {
            push_u8_string(&mut out, flavor);
            out.extend_from_slice(&size.to_be_bytes());
        }
    }
    out
}

fn take_u8_string(b: &[u8], at: &mut usize, index: usize) -> Result<Vec<u8>, DecodeError> {
    if b.len() < *at + 1 {
        return Err(DecodeError::FieldShort { index, at: *at });
    }
    let len = b[*at] as usize;
    *at += 1;
    if b.len() < *at + len {
        return Err(DecodeError::FieldShort { index, at: *at });
    }
    let s = b[*at..*at + len].to_vec();
    *at += len;
    Ok(s)
}

fn push_u8_string(out: &mut Vec<u8>, s: &[u8]) {
    out.push(s.len().min(255) as u8);
    out.extend_from_slice(&s[..s.len().min(255)]);
}

/// The flavor every article has.
pub const TEXT_PLAIN: &[u8] = b"text/plain";

/// A news date (§10.6) as Unix seconds: the year in the first word, and
/// seconds since January 1 of that year in the last. The server's zone is
/// taken as UTC, which the wire cannot say otherwise.
pub fn news_time_to_unix(b: &[u8]) -> Option<i64> {
    if b.len() != 8 {
        return None;
    }
    let year = u16::from_be_bytes([b[0], b[1]]) as i64;
    let secs = u32::from_be_bytes(b[4..8].try_into().unwrap()) as i64;
    if !(1970..=9999).contains(&year) {
        return None;
    }
    Some(jan_first_unix(year) + secs)
}

/// One post of the flat message board (§10.1), as this client cuts the
/// board's one text: the server's own formatting is a `From <name>
/// (<date>):` line, the text, and a rule of underscores. A chunk without
/// that first line is kept whole as `text`, with `from` and `date` empty.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BoardPost {
    pub from: String,
    pub date: String,
    pub text: String,
}

/// Cut a 101 reply's board into posts, **in the order the text has them**
/// — newest first, since a server writes new posts at the front.
pub fn split_board(board: &str) -> Vec<BoardPost> {
    let is_rule = |line: &str| {
        let t = line.trim();
        t.len() >= 8 && t.bytes().all(|b| b == b'_')
    };
    let mut posts = Vec::new();
    let mut chunk = String::new();
    let mut flush = |chunk: &mut String| {
        let body = chunk.trim_matches(|c| c == '\r' || c == '\n');
        if !body.is_empty() {
            posts.push(cut_post(body));
        }
        chunk.clear();
    };
    for line in board.split(['\r', '\n']) {
        if is_rule(line) {
            flush(&mut chunk);
        } else {
            chunk.push_str(line);
            chunk.push('\n');
        }
    }
    flush(&mut chunk);
    posts
}

/// `From <name> (<date>):` and the rest, or the whole thing as text.
fn cut_post(body: &str) -> BoardPost {
    let (first, rest) = body.split_once('\n').unwrap_or((body, ""));
    let head = first.trim_end();
    if let Some(named) = head.strip_prefix("From ").and_then(|h| h.strip_suffix("):")) {
        if let Some((from, date)) = named.rsplit_once(" (") {
            return BoardPost {
                from: from.to_string(),
                date: date.to_string(),
                text: rest.trim_matches('\n').to_string(),
            };
        }
    }
    BoardPost { from: String::new(), date: String::new(), text: body.to_string() }
}

/// A board post's date — Mobius writes `Jan02 15:04`, no year — as Unix
/// seconds, taking the year from `now` and the one before it when that
/// would put the post in the future. `None` for a shape this does not
/// know, which a client shows as no date rather than a wrong one.
pub fn board_date_to_unix(date: &str, now_unix: i64) -> Option<i64> {
    let (day_part, clock) = date.trim().split_once(' ')?;
    let (mon, day) = day_part.split_at(day_part.len().checked_sub(2)?);
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))? as i64;
    let d: i64 = day.parse().ok()?;
    let (hh, mm) = clock.split_once(':')?;
    let (h, mi): (i64, i64) = (hh.parse().ok()?, mm.parse().ok()?);
    if !(1..=31).contains(&d) || h > 23 || mi > 59 {
        return None;
    }
    let year = year_of(now_unix);
    let at = |year: i64| {
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let lens = [31, if leap { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
        let days: i64 = lens[..m as usize].iter().sum::<i64>() + d - 1;
        jan_first_unix(year) + days * 86_400 + h * 3_600 + mi * 60
    };
    let t = at(year);
    Some(if t > now_unix + 86_400 { at(year - 1) } else { t })
}

/// The calendar year `unix` falls in.
fn year_of(unix: i64) -> i64 {
    let mut year = 1970 + unix / (366 * 86_400);
    while jan_first_unix(year + 1) <= unix {
        year += 1;
    }
    year
}

/// Midnight, January 1 of `year`, as Unix seconds.
fn jan_first_unix(year: i64) -> i64 {
    // Days from 1970-01-01 to year-01-01: the years, plus a leap day for
    // each leap year in between.
    let y = year - 1;
    let leaps = |y: i64| y / 4 - y / 100 + y / 400;
    let days = (year - 1970) * 365 + (leaps(y) - leaps(1969));
    days * 86_400
}

#[cfg(test)]
mod tests {
    use super::*;

    /// §10.1: the board as Mobius writes it, newest first, cut on the rule.
    #[test]
    fn the_board_is_cut_on_the_rule() {
        let board = "From kdx-news (Aug29 07:37):\r\rboard post from kdx\r\r\
                     __________________________________________________________\r\
                     From Adam Hinkley (Nov04 12:05):\r\rWelcome to...\r\rThis is the NEWS area.\r\
                     __________________________________________________________\r";
        let posts = split_board(board);
        assert_eq!(posts.len(), 2);
        assert_eq!(posts[0], BoardPost { from: "kdx-news".into(), date: "Aug29 07:37".into(), text: "board post from kdx".into() });
        assert_eq!(posts[1].from, "Adam Hinkley");
        assert_eq!(posts[1].text, "Welcome to...\n\nThis is the NEWS area.");
        // A name with a parenthesis of its own: the LAST " (" is the date's.
        let odd = split_board("From a (b) c (Jan02 15:04):\rhi\r");
        assert_eq!(odd[0].from, "a (b) c");
        // Not the server's shape: kept whole, unnamed.
        let plain = split_board("just some text\rmore\r________\r");
        assert_eq!(plain, vec![BoardPost { from: String::new(), date: String::new(), text: "just some text\nmore".into() }]);
        assert!(split_board("").is_empty());
    }

    /// A year-less date takes this year, or last year when this year would
    /// be tomorrow or later.
    #[test]
    fn board_dates_take_the_year_from_now() {
        // 2026-08-29 12:00:00 UTC.
        let now = jan_first_unix(2026) + (31 + 28 + 31 + 30 + 31 + 30 + 31 + 28) * 86_400 + 12 * 3_600;
        assert_eq!(board_date_to_unix("Aug29 07:37", now), Some(now - 12 * 3_600 + 7 * 3_600 + 37 * 60));
        assert_eq!(board_date_to_unix("Nov04 12:05", now), Some(jan_first_unix(2025) + (365 - 31 - 30 + 3) * 86_400 + 12 * 3_600 + 5 * 60));
        assert_eq!(board_date_to_unix("Jan02 15:04", now), Some(jan_first_unix(2026) + 86_400 + 15 * 3_600 + 4 * 60));
        assert_eq!(board_date_to_unix("yesterday", now), None);
        assert_eq!(board_date_to_unix("Foo02 15:04", now), None);
        assert_eq!(year_of(now), 2026);
        assert_eq!(year_of(jan_first_unix(2000) - 1), 1999);
    }

    /// §10.3: a bundle is 5 bytes and a name; a category has 24 more.
    #[test]
    fn categories_and_bundles_decode() {
        let bundle = NewsCategory { kind: KIND_BUNDLE, count: 2, name: b"Top".to_vec() };
        let b = bundle.encode();
        assert_eq!(b, [0, 2, 0, 2, 3, b'T', b'o', b'p']);
        assert_eq!(NewsCategory::decode(&b).unwrap(), bundle);
        let cat = NewsCategory { kind: KIND_CATEGORY, count: 7, name: b"General".to_vec() };
        let c = cat.encode();
        assert_eq!(c.len(), 4 + 24 + 1 + 7);
        assert_eq!(NewsCategory::decode(&c).unwrap(), cat);
        assert!(!cat.is_bundle() && bundle.is_bundle());
        assert!(matches!(NewsCategory::decode(&c[..20]), Err(DecodeError::Short(20))));
        assert!(matches!(NewsCategory::decode(&c[..30]), Err(DecodeError::Size { .. })));
    }

    /// §10.4, round trip, two articles, one a reply.
    #[test]
    fn an_article_list_round_trips() {
        let list = ArticleList {
            id: 0,
            name: Vec::new(),
            description: Vec::new(),
            articles: vec![
                ArticleEntry {
                    id: 1,
                    date: [7, 0xea, 0, 0, 0, 0, 0x10, 0],
                    parent: 0,
                    flags: 0,
                    title: b"hello".to_vec(),
                    poster: b"wren".to_vec(),
                    flavors: vec![(TEXT_PLAIN.to_vec(), 12)],
                },
                ArticleEntry {
                    id: 2,
                    date: [7, 0xea, 0, 0, 0, 0, 0x20, 0],
                    parent: 1,
                    flags: 0,
                    title: b"Re: hello".to_vec(),
                    poster: b"rook".to_vec(),
                    flavors: vec![(TEXT_PLAIN.to_vec(), 3)],
                },
            ],
        };
        let b = encode_article_list(&list);
        assert_eq!(&b[..8], &[0, 0, 0, 0, 0, 0, 0, 2]);
        assert_eq!(&b[8..10], &[0, 0], "empty name and description");
        let back = decode_article_list(&b).unwrap();
        assert_eq!(back, list);
        assert_eq!(back.articles[1].parent, 1);
        assert_eq!(back.articles[0].title(), "hello");
        assert!(matches!(decode_article_list(&b[..b.len() - 1]), Err(DecodeError::FieldShort { index: 1, .. })));
        let mut extra = b.clone();
        extra.push(0);
        assert!(matches!(decode_article_list(&extra), Err(DecodeError::Trailing(1))));
        // An empty category: ten bytes and no entries.
        let empty = encode_article_list(&ArticleList::default());
        assert_eq!(empty.len(), 10);
        assert!(decode_article_list(&empty).unwrap().articles.is_empty());
    }

    /// §10.6: the year matters here.
    #[test]
    fn news_dates_count_from_the_year() {
        // 2026-01-01 00:00:00 UTC = 1767225600; 3600 s into the year.
        let b = [0x07, 0xea, 0, 0, 0, 0, 0x0e, 0x10];
        assert_eq!(news_time_to_unix(&b), Some(1_767_225_600 + 3600));
        // 2024 is a leap year: 2025-01-01 is 366 days after 2024-01-01.
        assert_eq!(jan_first_unix(2025) - jan_first_unix(2024), 366 * 86_400);
        assert_eq!(jan_first_unix(1970), 0);
        assert_eq!(news_time_to_unix(&[0; 8]), None, "year 0 is not a date");
        assert_eq!(news_time_to_unix(&[0; 7]), None);
    }
}
