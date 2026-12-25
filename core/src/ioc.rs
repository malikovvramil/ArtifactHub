//! A case-wide list of indicators: the URLs, domains, IPv4 addresses, file hashes and 0x addresses
//! written anywhere in the case's text, with how often, where and when. Built when asked for and
//! kept in the `indicators` table. Nothing is looked up and nothing is sent anywhere.
//!
//! What a name in free text is has to be guessed ("System.Net" and "setup.zip" are not domains),
//! so a bare domain needs a believable ending and a believable neighbourhood. Hosts of URLs are
//! always taken.
use crate::case::Case;
use crate::ingest::{quote, tool_tables};
use crate::query::csv_cell;
use crate::stop;
use anyhow::{bail, Result};
use duckdb::{params, params_from_iter};
use regex::Regex;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::io::Write as _;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// Different values kept of each kind; a hostile file full of addresses must not fill memory.
const MAX_VALUES: usize = 100_000;
const MAX_VALUE: usize = 2048;
/// Text read of one cell.
const MAX_CELL: usize = 4 << 20;
/// Rows held at a time; fewer where a row is a whole file.
const CHUNK: i64 = 20_000;
const CHUNK_OF_FILES: i64 = 500;

pub const KINDS: [&str; 7] = ["url", "domain", "ip", "md5", "sha1", "sha256", "0x address"];
const COLUMNS: [&str; 7] = ["kind", "value", "count", "tables", "first_seen", "last_seen", "note"];

/// Endings a name in running text may have. Those that are also everyday file extensions or words
/// in code (.sh, .py, .zip, .in, .to …) are in `AMBIGUOUS` and count only when the name is all the
/// cell holds, as in a column of DNS queries.
pub(crate) const ENDINGS: &str = "com net org edu gov mil int info biz xyz online site shop store club icu cyou top vip wang work live life world \
today cloud dev page click fun space website tech digital network services solutions agency email host press pro mobi asia onion \
ac ad ae af ag al ao ar at au az ba bd be bg bh bi bj bm bn bo br bs bt bw by bz ca cd cf cg ch ci ck cl cm cn co cr cu cv cw cx \
cy cz de dj dk dm dz ec ee eg er es et eu fi fj fk fm fo fr ga gd ge gf gg gh gi gl gm gn gp gq gr gt gu gw gy hk hm hn hr ht hu \
ie il im io iq ir je jm jo jp ke kg kh ki km kn kp kr kw ky kz la lb lc li lk lr ls lt lu lv ly ma mc me mg mh mk ml mm mn mo mp \
mq mr ms mt mu mv mw mx mz na nc ne nf ng ni nl np nr nu nz om pa pe pf pg ph pk pm pn pr pt pw qa re ro rs ru rw sa sb sc sd se \
sg si sk sl sm sn sr ss st su sv sx sy sz tc td tf tg th tj tk tl tm tn tr tt tv tw tz ua ug uk us uy uz va vc ve vg vi vn vu wf \
ws ye yt za zm zw";
const AMBIGUOUS: &str = "ai am app as cc do id in is it link md my no pl ps py sh so to zip";
/// Windows' own ".com" programs.
const DOS: [&str; 11] = ["command.com", "more.com", "chcp.com", "format.com", "mode.com", "tree.com", "win.com", "diskcomp.com", "diskcopy.com", "loadfix.com", "kb16.com"];
/// First labels that are objects in scripts ("window.top", "this.info"), not names of anyone.
const OBJECTS: [&str; 7] = ["this", "self", "window", "document", "console", "obj", "system"];
/// Schemas and certificate checks that every document and program names, beside `known::VENDORS`.
const MORE_VENDORS: &str = r"w3\.org|xmlsoap\.org|openxmlformats\.org|ns\.adobe\.com|purl\.org|globalsign\.com|entrust\.net|usertrust\.com|comodoca\.com|thawte\.com|verisign\.com|symcb\.com|symcd\.com";
const EMPTY_FILE: [&str; 3] = [
    "d41d8cd98f00b204e9800998ecf8427e",
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
];

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:https?|hxxps?|ftps?|wss?|file|tcp|ldaps?|smb)://[^\s"'<>`|^{}]+"#).expect("pattern")
});
static DOTTED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)+").expect("pattern"));
static HEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[0-9A-Fa-f]{32,}").expect("pattern"));
static COMMON: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"^(?:[a-z0-9_-]+\.)*(?:{}|{MORE_VENDORS})\.?$", crate::known::VENDORS)).expect("pattern")
});

/// One thing found in a piece of text. `key` is what makes two the same, `host` what it points at.
#[derive(Debug, PartialEq)]
struct Hit {
    kind: &'static str,
    key: String,
    value: String,
    host: String,
}

/// What is known about the column a text came from.
#[derive(Clone, Copy, Default)]
struct Hints {
    /// File names and paths: "evil.com" there is a file, so only URLs, addresses and hashes count.
    names: bool,
    /// Version numbers look like addresses.
    versions: bool,
}

impl Hints {
    fn of(table: &str, column: &str) -> Hints {
        let c = column.to_ascii_lowercase();
        Hints {
            names: table == "files" || c.contains("path") || c.contains("filename") || c.contains("sourcefile") || c == "name" || c == "savedas" || c == "extension",
            versions: c.contains("version"),
        }
    }
}

fn hit(kind: &'static str, value: &str, host: &str) -> Hit {
    Hit { kind, key: value.to_string(), value: value.to_string(), host: host.to_string() }
}

fn ending(list: &str, label: &str) -> bool {
    list.split_ascii_whitespace().any(|e| e == label)
}

/// Payload columns hold JSON, where "\/" and "\r\n" would glue onto the value beside them.
fn unescaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('r' | 'n' | 't') => out.push(' '),
            Some(next) => out.push(next),
            None => out.push(c),
        }
    }
    out
}

/// Punctuation of the sentence or command around a URL is not part of it.
fn trimmed(mut url: &str) -> &str {
    // How many closing ones have no opening one; counted once, as evidence can end in thousands.
    let spare = |open: char, close: char| url.matches(close).count().saturating_sub(url.matches(open).count());
    let (mut round, mut square) = (spare('(', ')'), spare('[', ']'));
    loop {
        match url.chars().last() {
            Some('.' | ',' | ';' | ':' | '!' | '?' | '\\' | '&') => {}
            Some(')') if round > 0 => round -= 1,
            Some(']') if square > 0 => square -= 1,
            _ => return url,
        }
        url = &url[..url.len() - 1];
    }
}

fn url_hit(found: &str) -> Vec<Hit> {
    // Cut before trimming: megabytes of punctuation must not be gone through again and again.
    let mut end = found.len().min(MAX_VALUE);
    while !found.is_char_boundary(end) {
        end -= 1;
    }
    let found = trimmed(&found[..end]);
    let Some((scheme, rest)) = found.split_once("://") else { return Vec::new() };
    let scheme = scheme.to_ascii_lowercase().replace("hxxp", "http");
    let end = rest.find(['/', '?', '#', '\\']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (user, place) = authority.rsplit_once('@').map_or(("", authority), |(u, p)| (u, p));
    let host = match place.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => place.split(':').next().unwrap_or(""),
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // "file:///C:/…" names no one, and a bare "http://" or "http://%s" is a template.
    if host.is_empty() || !host.chars().all(|c| c.is_alphanumeric() || "-._:".contains(c)) {
        return Vec::new();
    }
    let at = if user.is_empty() { "" } else { "@" };
    let url = format!("{scheme}://{user}{at}{}{tail}", place.to_ascii_lowercase());
    let mut hits = vec![hit("url", &url, &host)];
    if host.parse::<Ipv4Addr>().is_ok() {
        hits.push(hit("ip", &host, &host));
    } else if host.contains('.') && !host.contains(':') {
        hits.push(hit("domain", &host, &host));
    }
    hits
}

/// A dotted run of letters and digits: an address, a domain, or (mostly) neither.
fn dotted(text: &str, start: usize, end: usize, hints: Hints) -> Option<Hit> {
    let token = &text[start..end];
    let (before, after) = (&text[..start], &text[end..]);
    if token.len() > 253 {
        return None;
    }
    if token.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let address: Ipv4Addr = token.parse().ok()?;
        let mut lead = before.len().saturating_sub(24);
        while !before.is_char_boundary(lead) {
            lead += 1;
        }
        // "Version=4.0.0.0" and network numbers are not somewhere anything went.
        let numbered = hints.versions || before[lead..].to_ascii_lowercase().contains("version") || token.ends_with(".0.0");
        return (!numbered || address.is_unspecified()).then(|| hit("ip", token, token));
    }
    if hints.names {
        return None;
    }
    let lower = token.to_ascii_lowercase();
    let labels: Vec<&str> = lower.split('.').collect();
    let (top, first) = (*labels.last()?, labels[0]);
    let written = token.rsplit('.').next()?;
    // "System.Net" is code; "EXAMPLE.COM" and "example.com" are names.
    if written != top && written != top.to_ascii_uppercase() {
        return None;
    }
    // The length first: trimming a huge cell for each of its words would take for ever.
    let alone = text.len() <= token.len() + 8 && text.trim().trim_end_matches('.') == token;
    // ".test" is reserved for labs; "regex.test" is code, so it takes a third label.
    if !ending(ENDINGS, top) && !(alone && ending(AMBIGUOUS, top)) && !(top == "test" && labels.len() > 2) {
        return None;
    }
    // ".pf" and ".zip" are also file endings: "NAME.EXE-1A2B3C4D.pf" is Prefetch, "tool-1.4.x64.zip" an archive.
    let before_top = &labels[..labels.len() - 1];
    if (top == "pf" && before_top.last().is_some_and(|l| l.contains('-')))
        || (top == "zip" && before_top.iter().any(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_digit())))
    {
        return None;
    }
    if labels.iter().any(|l| l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-'))
        || labels[labels.len() - 2].contains('_')
        || (labels.len() == 2 && first.len() == 1 && !matches!(top, "me" | "co"))
        || OBJECTS.contains(&first)
        || DOS.contains(&lower.as_str())
    {
        return None;
    }
    // A part of a path, unless it is the host of "//name" or "\\name".
    let path_before = (before.ends_with('/') && !before.ends_with("//")) || (before.ends_with('\\') && !before.ends_with(r"\\"));
    let code_after = after.starts_with('(') || after.starts_with('=') || (after.starts_with('\\') && !before.ends_with(r"\\"));
    if path_before || code_after {
        return None;
    }
    Some(hit("domain", &lower, &lower))
}

fn digests(text: &str, hits: &mut Vec<Hit>) {
    let word = |c: Option<char>| c.is_some_and(|c| c.is_ascii_alphanumeric());
    for found in HEX.find_iter(text) {
        let (hex, before) = (found.as_str(), &text[..found.start()]);
        if word(text[found.end()..].chars().next()) {
            continue;
        }
        let mixed = hex.bytes().any(|b| b.is_ascii_digit()) && hex.bytes().any(|b| b.is_ascii_alphabetic());
        // Padding and counters are not hashes.
        let varied = hex.bytes().fold(0u32, |seen, b| seen | 1 << (b.to_ascii_lowercase() % 32)).count_ones() > 4;
        if !mixed || !varied {
            continue;
        }
        let lower = hex.to_ascii_lowercase();
        if let Some(rest) = before.strip_suffix("0x").or_else(|| before.strip_suffix("0X")) {
            if hex.len() == 40 && !word(rest.chars().last()) {
                let value = format!("0x{hex}");
                hits.push(Hit { kind: "0x address", key: format!("0x{lower}"), value, host: String::new() });
            }
            continue;
        }
        if word(before.chars().last()) {
            continue;
        }
        let kind = match hex.len() {
            32 => "md5",
            40 => "sha1",
            64 => "sha256",
            _ => continue,
        };
        hits.push(hit(kind, &lower, ""));
    }
}

/// Everything found in one piece of text, repeats included.
fn extract(text: &str, hints: Hints, hits: &mut Vec<Hit>) {
    let mut end = text.len().min(MAX_CELL);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut text = std::borrow::Cow::Borrowed(&text[..end]);
    // Nearly every cell of a large table ends here.
    if !text.contains('.') && !text.contains("://") && !text.contains(":\\/\\/") && text.len() < 32 {
        return;
    }
    if (text.starts_with('{') || text.starts_with('[')) && text.contains('\\') {
        text = unescaped(&text).into();
    }
    if text.contains("[.]") {
        text = text.replace("[.]", ".").into();
    }
    let mut done = 0;
    // Outside the URLs, names and addresses; a URL's own host is already taken.
    let between = |from: usize, to: usize, hits: &mut Vec<Hit>| {
        for found in DOTTED.find_iter(&text[from..to]) {
            hits.extend(dotted(&text, from + found.start(), from + found.end(), hints));
        }
    };
    for found in URL.find_iter(&text) {
        between(done, found.start(), hits);
        hits.extend(url_hit(found.as_str()));
        done = found.end();
    }
    between(done, text.len(), hits);
    digests(&text, hits);
}

/// Why a value is left out of the first view; "" for the ones to look at.
fn note(kind: &str, value: &str, host: &str, only_inventory: bool) -> &'static str {
    if let Ok(ip) = host.parse::<Ipv4Addr>() {
        let [a, b, ..] = ip.octets();
        if ip.is_private() || ip.is_loopback() || ip.is_link_local() || ip.is_multicast() || ip.is_broadcast() || a == 0 || (a == 100 && (64..128).contains(&b)) {
            return "private";
        }
        return "";
    }
    if let Ok(ip) = host.parse::<Ipv6Addr>() {
        let lead = ip.segments()[0];
        // Loopback, link-local and unique local.
        return if ip.is_loopback() || (lead & 0xffc0) == 0xfe80 || (lead & 0xfe00) == 0xfc00 { "private" } else { "" };
    }
    if !host.is_empty() {
        if host == "localhost" || host.ends_with(".local") || host.ends_with(".lan") || !host.contains('.') {
            return "private";
        }
        let vendor = COMMON.is_match(host) && host != "graph.microsoft.com";
        return if vendor { "common" } else { "" };
    }
    if matches!(kind, "md5" | "sha1" | "sha256") {
        if EMPTY_FILE.contains(&value) {
            return "empty file";
        }
        if only_inventory {
            return "file inventory";
        }
    }
    ""
}

/// Tables that list the hashes of the evidence's own programs: thousands, none of them a lead.
fn inventory(table: &str) -> bool {
    matches!(table, "files" | "file_hashes" | "online_hashes" | "mhr_hashes" | "bazaar_hashes") || table.starts_with("amcacheparser_")
}

#[derive(Default)]
struct Entry {
    value: String,
    host: String,
    count: u64,
    tables: BTreeMap<u16, u64>,
    first: Option<String>,
    last: Option<String>,
    /// Seen somewhere that is more than a list of the files' own hashes.
    used: bool,
}

#[derive(Default)]
struct Collected {
    values: [HashMap<String, Entry>; KINDS.len()],
    /// Finds left out because a kind was full.
    dropped: u64,
}

impl Collected {
    fn add(&mut self, hit: Hit, table: u16, listed: bool, first: Option<&str>, last: Option<&str>) {
        let kind = KINDS.iter().position(|k| *k == hit.kind).expect("known kind");
        let map = &mut self.values[kind];
        if !map.contains_key(&hit.key) {
            if map.len() >= MAX_VALUES {
                self.dropped += 1;
                return;
            }
            map.insert(hit.key.clone(), Entry { value: hit.value, host: hit.host, ..Entry::default() });
        }
        let entry = map.get_mut(&hit.key).expect("just inserted");
        entry.count += 1;
        *entry.tables.entry(table).or_default() += 1;
        entry.used |= !listed;
        // All times are written the same way, so they compare as text.
        if let Some(first) = first {
            if entry.first.as_deref().is_none_or(|have| first < have) {
                entry.first = Some(first.into());
            }
        }
        if let Some(last) = last {
            if entry.last.as_deref().is_none_or(|have| last > have) {
                entry.last = Some(last.into());
            }
        }
    }
}

fn text_columns(case: &Case, table: &str) -> Result<Vec<String>> {
    let mut stmt = case.db.prepare(
        "SELECT column_name FROM information_schema.columns WHERE table_name = ? AND table_catalog = current_database() AND data_type = 'VARCHAR' ORDER BY ordinal_position",
    )?;
    let rows = stmt.query_map(params![table], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Everything holding evidence text. `events` repeats these tables; the rest is the app's own.
fn sources(case: &Case) -> Result<Vec<String>> {
    let mut list = tool_tables(case)?;
    // Sigma hits repeat the event logs; YARA hits hold the words of the rules' authors.
    list.retain(|t| t != crate::sigma::TABLE && t != crate::yara::TABLE);
    // What a capture or log run noted about its own input, the input files' hashes among it.
    list.retain(|t| t != "pcap_info");
    list.push("files".into());
    // File contents and the MFT are the largest and noisiest; they go last, so that if a kind
    // fills up it is with what the logs and the registry named.
    list.sort_by_key(|t| (t == "content" || t == crate::databases::TABLE) as u8 * 2 + (t == "files" || t == "mftecmd_mft") as u8);
    Ok(list)
}

fn scan_table(case: &Case, table: &str, number: u16, found: &mut Collected) -> Result<()> {
    let columns = text_columns(case, table)?;
    if columns.is_empty() {
        return Ok(());
    }
    let hints: Vec<Hints> = columns.iter().map(|c| Hints::of(table, c)).collect();
    let listed = inventory(table);
    let result = columns.iter().position(|c| c == "result");
    let name = quote(table);
    let last_row: Option<i64> = case.db.query_row(&format!("SELECT max(rowid) FROM {name}"), [], |r| r.get(0))?;
    let Some(last_row) = last_row else { return Ok(()) };
    let timed: bool = case.db.query_row("SELECT count(*) > 0 FROM events WHERE source_table = ?", params![table], |r| r.get(0))?;
    let chunk = if columns.iter().any(|c| c == "text") { CHUNK_OF_FILES } else { CHUNK };
    let list: Vec<String> = columns.iter().map(|c| format!("t.{}", quote(c))).collect();
    let (times, join) = match timed {
        true => (
            "e.f, e.l",
            "LEFT JOIN (SELECT source_row, CAST(min(ts_utc) AS VARCHAR) AS f, CAST(max(ts_utc) AS VARCHAR) AS l \
             FROM events WHERE source_table = ? AND source_row >= ? AND source_row < ? GROUP BY source_row) e ON e.source_row = t.ioc_row",
        ),
        false => ("NULL, NULL", ""),
    };
    let sql = format!(
        "SELECT {}, {times} FROM (SELECT rowid AS ioc_row, * FROM {name} WHERE rowid >= ? AND rowid < ?) t {join}",
        list.join(", ")
    );
    let mut stmt = case.db.prepare(&sql)?;
    let width = columns.len();
    let mut hits = Vec::new();
    let mut from = 0;
    while from <= last_row {
        stop::check()?;
        let to = from + chunk;
        let mut rows = match timed {
            true => stmt.query(params![from, to, table, from, to])?,
            false => stmt.query(params![from, to])?,
        };
        while let Some(row) = rows.next()? {
            let first: Option<String> = row.get(width)?;
            let last: Option<String> = row.get(width + 1)?;
            let mut inventory_row = listed;
            if let Some(at) = result.filter(|_| listed) {
                // A file a service lists as malware is not just inventory.
                inventory_row = row.get::<_, Option<String>>(at)?.as_deref() != Some("listed");
            }
            for (i, hints) in hints.iter().enumerate() {
                let Some(text) = row.get::<_, Option<String>>(i)? else { continue };
                extract(&text, *hints, &mut hits);
                for hit in hits.drain(..) {
                    found.add(hit, number, inventory_row, first.as_deref(), last.as_deref());
                }
            }
        }
        from = to;
    }
    Ok(())
}

/// What the list was made from; a later difference means it is out of date.
fn fingerprint(case: &Case) -> Result<String> {
    let mut parts = Vec::new();
    for table in sources(case)? {
        let rows: i64 = case.db.query_row(&format!("SELECT count(*) FROM {}", quote(&table)), [], |r| r.get(0))?;
        parts.push(format!("{table}:{rows}"));
    }
    parts.sort();
    let jobs: Option<String> = case.db.query_row("SELECT CAST(max(finished) AS VARCHAR) FROM jobs", [], |r| r.get(0))?;
    Ok(format!("{};{}", parts.join(";"), jobs.unwrap_or_default()))
}

fn info(case: &Case, key: &str) -> Option<String> {
    case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get(0)).ok()
}

fn built(case: &Case) -> Result<bool> {
    Ok(case.db.query_row("SELECT count(*) > 0 FROM information_schema.tables WHERE table_name = 'indicators' AND table_catalog = current_database()", [], |r| r.get(0))?)
}

/// Read every text column of the case and replace the list. Returns how many indicators it has.
pub fn build(case: &Case, progress: &dyn Fn(&str)) -> Result<usize> {
    let from = fingerprint(case)?;
    let tables = sources(case)?;
    let mut found = Collected::default();
    for (number, table) in tables.iter().enumerate() {
        progress(&format!("Reading {table} ({}/{})", number + 1, tables.len()));
        scan_table(case, table, number as u16, &mut found)?;
    }
    progress("Saving the list");
    case.db.execute_batch(
        "BEGIN; CREATE OR REPLACE TABLE indicators(kind VARCHAR, value VARCHAR, host VARCHAR, count BIGINT, \
         tables VARCHAR, first_seen VARCHAR, last_seen VARCHAR, note VARCHAR)",
    )?;
    let mut total = 0;
    let mut appender = case.db.appender("indicators")?;
    for (kind, map) in KINDS.iter().zip(found.values) {
        stop::check()?;
        for (key, entry) in map {
            let mut places: Vec<(u16, u64)> = entry.tables.into_iter().collect();
            places.sort_by_key(|p| std::cmp::Reverse(p.1));
            let places: Vec<String> = places.iter().map(|(t, n)| format!("{}:{n}", tables[*t as usize])).collect();
            let why = note(kind, &key, &entry.host, !entry.used);
            appender.append_row(params![kind, entry.value, entry.host, entry.count as i64, places.join(", "), entry.first, entry.last, why])?;
            total += 1;
        }
    }
    appender.flush()?;
    drop(appender);
    case.set("indicators_from", &from)?;
    case.set("indicators_dropped", &found.dropped.to_string())?;
    case.db.execute_batch("COMMIT")?;
    Ok(total)
}

#[derive(Debug, Default, Clone, serde::Deserialize)]
#[serde(default)]
pub struct Filter {
    /// One of `KINDS`, or empty for all.
    pub kind: String,
    /// Words the value must contain.
    pub text: String,
    /// Also list common vendors, private addresses and the files' own hashes.
    pub everything: bool,
    /// The examiner's known-good list; its "domain:" and "ip:" lines apply here.
    pub known: Vec<String>,
    pub sort: String,
    pub descending: bool,
}

#[derive(Debug, Serialize)]
pub struct Indicator {
    pub kind: String,
    pub value: String,
    pub count: i64,
    /// Table and how often it was found there, most first.
    pub tables: Vec<(String, i64)>,
    pub first_seen: Option<String>,
    pub last_seen: Option<String>,
    pub note: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Page {
    pub built: bool,
    /// The case changed after the list was made.
    pub stale: bool,
    /// Finds not listed because there were too many different values.
    pub dropped: i64,
    pub total: i64,
    /// Rows the words and kind match but the first view leaves out.
    pub hidden: i64,
    pub rows: Vec<Indicator>,
}

/// The words and kind; then what keeps a row in the first view. Every value is bound.
fn conditions(filter: &Filter) -> (String, Vec<String>, String, Vec<String>) {
    let (mut matching, mut values) = (vec!["true".to_string()], Vec::new());
    if !filter.kind.is_empty() {
        matching.push("kind = ?".into());
        values.push(filter.kind.clone());
    }
    for word in filter.text.split_whitespace() {
        matching.push("contains(lower(value), lower(?))".into());
        values.push(word.to_string());
    }
    let (mut shown, mut own) = (vec!["note = ''".to_string()], Vec::new());
    let rules = |kind: &'static str| {
        filter.known.iter().filter_map(move |r| r.trim().strip_prefix(kind)).map(|v| v.trim().to_lowercase()).filter(|v| !v.is_empty())
    };
    for domain in rules("domain:") {
        let domain = domain.trim_start_matches("*.").to_string();
        shown.push("NOT (host = ? OR ends_with(host, ?))".into());
        own.extend([domain.clone(), format!(".{domain}")]);
    }
    for ip in rules("ip:") {
        shown.push("host <> ?".into());
        own.push(ip);
    }
    (matching.join(" AND "), values, shown.join(" AND "), own)
}

/// The clause of the rows to list and its values.
fn clause(filter: &Filter) -> (String, Vec<String>) {
    let (matching, mut values, shown, own) = conditions(filter);
    if filter.everything {
        return (matching, values);
    }
    values.extend(own);
    (format!("{matching} AND {shown}"), values)
}

fn order(filter: &Filter) -> String {
    let way = if filter.descending { "DESC" } else { "ASC" };
    match COLUMNS.iter().find(|c| **c == filter.sort) {
        Some(column) => format!("ORDER BY {} {way} NULLS LAST, value", quote(column)),
        // The rare and the recent first.
        None => "ORDER BY count, last_seen DESC NULLS LAST, kind, value".into(),
    }
}

const SELECT: &str = "SELECT kind, value, count, tables, first_seen, last_seen, note FROM indicators";

fn places(text: &str) -> Vec<(String, i64)> {
    text.split(", ")
        .filter_map(|p| p.rsplit_once(':'))
        .filter_map(|(table, n)| Some((table.to_string(), n.parse().ok()?)))
        .collect()
}

pub fn page(case: &Case, filter: &Filter, offset: i64, limit: i64) -> Result<Page> {
    if !built(case)? {
        return Ok(Page::default());
    }
    let (clause, values) = clause(filter);
    let count = |clause: &str, values: &[String]| -> Result<i64> {
        Ok(case.db.query_row(&format!("SELECT count(*) FROM indicators WHERE {clause}"), params_from_iter(values), |r| r.get(0))?)
    };
    let total = count(&clause, &values)?;
    let (matching, asked, ..) = conditions(filter);
    let hidden = count(&matching, &asked)? - total;
    let mut stmt = case.db.prepare(&format!("{SELECT} WHERE {clause} {} LIMIT {limit} OFFSET {offset}", order(filter)))?;
    let rows = stmt.query_map(params_from_iter(&values), |r| {
        Ok(Indicator {
            kind: r.get(0)?,
            value: r.get(1)?,
            count: r.get(2)?,
            tables: places(&r.get::<_, String>(3)?),
            first_seen: r.get(4)?,
            last_seen: r.get(5)?,
            note: r.get(6)?,
        })
    })?;
    let rows = rows.collect::<std::result::Result<_, _>>()?;
    Ok(Page {
        built: true,
        stale: info(case, "indicators_from") != Some(fingerprint(case)?),
        dropped: info(case, "indicators_dropped").and_then(|v| v.parse().ok()).unwrap_or(0),
        total,
        hidden,
        rows,
    })
}

/// Write every row of the current view to <case>/export.
pub fn export(case: &Case, filter: &Filter) -> Result<(std::path::PathBuf, u64)> {
    if !built(case)? {
        bail!("build the list first");
    }
    let (clause, values) = clause(filter);
    let dir = case.folder.join("export");
    std::fs::create_dir_all(&dir)?;
    let stamp: String = case.db.query_row("SELECT strftime(now()::TIMESTAMP, '%Y%m%d-%H%M%S')", [], |r| r.get(0))?;
    let path = dir.join(format!("indicators-{stamp}.csv"));
    let mut file = std::io::BufWriter::new(std::fs::File::create(&path)?);
    writeln!(file, "{}\r", COLUMNS.map(csv_cell).join(","))?;
    let mut stmt = case.db.prepare(&format!("{SELECT} WHERE {clause} {}", order(filter)))?;
    let mut rows = stmt.query(params_from_iter(&values))?;
    let mut written = 0;
    while let Some(row) = rows.next()? {
        let count: i64 = row.get(2)?;
        let text = |i: usize| row.get::<_, Option<String>>(i).map(Option::unwrap_or_default);
        let cells = [text(0)?, text(1)?, count.to_string(), text(3)?, text(4)?, text(5)?, text(6)?];
        writeln!(file, "{}\r", cells.map(|c| csv_cell(&c)).join(","))?;
        written += 1;
    }
    file.flush()?;
    Ok((path, written))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(&'static str, String)> {
        let mut hits = Vec::new();
        extract(text, Hints::default(), &mut hits);
        hits.into_iter().map(|h| (h.kind, h.value)).collect()
    }

    fn pair(kind: &'static str, value: &str) -> (&'static str, String) {
        (kind, value.into())
    }

    #[test]
    fn indicators_are_read_out_of_text() {
        assert_eq!(
            found(r"open HXXPS://Web.Example.TEST/abc\1 (x)"),
            [pair("url", r"https://web.example.test/abc\1"), pair("domain", "web.example.test")]
        );
        assert_eq!(found("see http://203.0.113.7:8080/a)."), [pair("url", "http://203.0.113.7:8080/a"), pair("ip", "203.0.113.7")]);
        assert_eq!(found(r#"{"Data":"page https:\/\/a.example.test\/x\r\nnext"}"#)[0], pair("url", "https://a.example.test/x"));
        assert_eq!(found("name one.example.test; address 198.51.100.4, two[.]example[.]test"), [
            pair("domain", "one.example.test"), pair("ip", "198.51.100.4"), pair("domain", "two.example.test"),
        ]);
        assert_eq!(found(r"\\files.example.test\share"), [pair("domain", "files.example.test")]);
        // Alone in its cell, an ending that is also a file extension counts.
        assert_eq!(found("example.test.sh"), [pair("domain", "example.test.sh")]);
        assert!(found("see example.test.sh here").is_empty());
        // A very long one is cut, not lost and not slow.
        let long = format!("http://web.example.test/{}", ")".repeat(1 << 20));
        assert_eq!(found(&long)[0], pair("url", "http://web.example.test/"));
        let address = "0xAbCdEf0123456789aBcDeF0123456789abcdef01";
        assert_eq!(found(&format!("to: {address},")), [pair("0x address", address)]);
        let sha256 = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        assert_eq!(found(&format!("sha={sha256}")), [pair("sha256", sha256)]);
        assert_eq!(found("A9993E364706816ABA3E25717850C26C9CD0D89D"), [pair("sha1", "a9993e364706816aba3e25717850c26c9cd0d89d")]);
    }

    #[test]
    fn look_alikes_are_left_alone() {
        for text in [
            r"C:\Windows\System32\more.com setup.zip kernel32.dll notes.ps1 build.sh regex.test",
            r"C:\Users\ann\www.example.test\a.txt and /var/site.example.test",
            "using namespace System.Net; Microsoft.PowerShell.Utility console.info(window.top=1)",
            "Version=4.0.0.0 version 10.1.2.3 build 10.0.19041.1 999.1.1.1",
            "org.mozilla.firefox e.in this.it",
            "last run, POWERSHELL.EXE-1A2B3C4D.pf",
            "everything-1.4.1.1028.x64.zip",
            "00000000000000000000000000000001 {12345678-1234-1234-1234-123456789012} file:///C:/a http://%s/",
            "zzz0123456789abcdef0123456789abcdefzzz 0x0123456789abcdef0123456789abcdef",
        ] {
            assert_eq!(found(text), Vec::<(&str, String)>::new(), "{text}");
        }
        let mut hits = Vec::new();
        extract("a.example.test", Hints::of("d_t", "FileName"), &mut hits);
        assert!(hits.is_empty());
    }

    #[test]
    fn the_usual_is_marked() {
        assert_eq!(note("ip", "10.1.1.1", "10.1.1.1", false), "private");
        assert_eq!(note("ip", "203.0.113.7", "203.0.113.7", false), "");
        assert_eq!(note("domain", "crl.microsoft.com", "crl.microsoft.com", false), "common");
        assert_eq!(note("domain", "graph.microsoft.com", "graph.microsoft.com", false), "");
        assert_eq!(note("domain", "microsoft.com.example.test", "microsoft.com.example.test", false), "");
        assert_eq!(note("sha1", EMPTY_FILE[1], "", false), "empty file");
        assert_eq!(note("md5", "0123456789abcdef0123456789abcdef", "", true), "file inventory");
    }

    #[test]
    fn the_list_is_built_searched_and_exported() {
        let dir = std::env::temp_dir().join(format!("ah-ioc-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(
            "CREATE TABLE d_t(CommandLine VARCHAR, n BIGINT);
             INSERT INTO d_t VALUES ('open https://web.example.test/x', 1), (NULL, 2), ('page https://web.example.test/x 10.0.0.5', 3);
             CREATE TABLE content(path VARCHAR, \"text\" VARCHAR);
             INSERT INTO content VALUES ('a', 'go to https://www.microsoft.com/y and https://web.example.test/x');
             CREATE TABLE file_hashes(sha1 VARCHAR);
             INSERT INTO file_hashes VALUES ('a9993e364706816aba3e25717850c26c9cd0d89d');
             CREATE TABLE pcap_info(\"Variable\" VARCHAR, \"Value\" VARCHAR);
             INSERT INTO pcap_info VALUES ('SHA-256 of conn.log', '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08');
             INSERT INTO events VALUES (1, '2020-05-02 10:00:00', 'run', 'D', NULL, NULL, '', 'd_t', 2),
               (2, '2020-05-01 09:00:00', 'run', 'D', NULL, NULL, '', 'd_t', 0);",
        ).unwrap();
        assert!(!page(&case, &Filter::default(), 0, 10).unwrap().built);
        build(&case, &|_| {}).unwrap();

        let all = page(&case, &Filter { sort: "count".into(), descending: true, ..Filter::default() }, 0, 50).unwrap();
        assert!(all.built && !all.stale && all.dropped == 0);
        let url = all.rows.iter().find(|r| r.value == "https://web.example.test/x").unwrap();
        assert_eq!(url.count, 3);
        assert_eq!(url.tables, [("d_t".to_string(), 2), ("content".to_string(), 1)]);
        assert_eq!((url.first_seen.as_deref(), url.last_seen.as_deref()), (Some("2020-05-01 09:00:00"), Some("2020-05-02 10:00:00")));
        // The vendor's URL and domain, the private address and the inventory hash are left out.
        assert_eq!((all.total, all.hidden), (2, 4));
        let everything = page(&case, &Filter { everything: true, ..Filter::default() }, 0, 50).unwrap();
        assert_eq!((everything.total, everything.hidden), (6, 0));

        let known = Filter { known: vec!["domain:example.test".into()], ..Filter::default() };
        assert_eq!(page(&case, &known, 0, 10).unwrap().total, 0);
        let asked = Filter { kind: "url".into(), text: "' quoted".into(), ..Filter::default() };
        assert_eq!(page(&case, &asked, 0, 10).unwrap().total, 0);
        let (path, rows) = export(&case, &Filter { kind: "url".into(), ..Filter::default() }).unwrap();
        assert_eq!((rows, std::fs::read_to_string(path).unwrap().lines().count()), (1, 2));

        // Built again it is the same list, not the list counting itself; a changed case is noticed.
        assert_eq!(build(&case, &|_| {}).unwrap(), 6);
        case.db.execute_batch("INSERT INTO d_t VALUES ('x', 4)").unwrap();
        assert!(page(&case, &Filter::default(), 0, 10).unwrap().stale);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
