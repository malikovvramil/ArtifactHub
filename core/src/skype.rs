//! Classic Skype `main.db` (SQLite): account, contacts, messages, file transfers and calls.
//! The database is evidence from another machine, so it is treated as untrusted: a
//! private copy is opened, only real tables are read, and odd values never panic.
//! Columns differ between Skype versions; whatever is missing is left empty.
use crate::native::write_csv;
use anyhow::{bail, Context, Result};
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

pub fn parse(input: &Path, out: &Path) -> Result<()> {
    // Declared before the connection so that it is removed after the database is closed.
    let work = WorkDir::new(out)?;
    let db = open_copy(input, &work.0)?;
    let mut problems: Vec<String> = Vec::new();

    let accounts = read(
        &db,
        "Accounts",
        &["skypename", "signin_name", "fullname", "emails", "country", "city", "phone_mobile", "phone_home", "phone_office", "registration_timestamp"],
        &mut problems,
    );
    let account = accounts
        .iter()
        .map(|r| r.first_of(&["skypename", "signin_name"]))
        .find(|name| !name.is_empty())
        .unwrap_or_default();

    write_accounts(out, &accounts)?;
    write_contacts(out, &db, &account, &mut problems)?;
    let chats = conversations(&db, &mut problems);
    let shares = write_messages(out, &db, &account, &chats, &mut problems)?;
    write_transfers(out, &db, &account, shares, &mut problems)?;
    write_calls(out, &db, &account, &mut problems)?;

    // Everything readable has been written by now; a damaged table is still reported.
    if !problems.is_empty() {
        bail!("Skype database only partly read: {}", problems.join("; "));
    }
    Ok(())
}

// ---------------------------------------------------------------- database access

struct WorkDir(PathBuf);

impl WorkDir {
    fn new(out: &Path) -> Result<Self> {
        let dir = out.join(".skype-work");
        std::fs::create_dir(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
        Ok(Self(dir))
    }
}

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open_copy(input: &Path, work: &Path) -> Result<Connection> {
    let copy = work.join("main.db");
    for suffix in ["", "-journal", "-wal"] {
        let mut name = input.as_os_str().to_owned();
        name.push(suffix);
        let source = PathBuf::from(name);
        if !suffix.is_empty() && !source.is_file() {
            continue;
        }
        let mut target = copy.as_os_str().to_owned();
        target.push(suffix);
        // Not fs::copy: it would carry over a read-only attribute.
        let mut reader = std::fs::File::open(&source).with_context(|| format!("cannot open {}", source.display()))?;
        std::io::copy(&mut reader, &mut std::fs::File::create(PathBuf::from(target))?)?;
    }
    // Read-write so that SQLite can replay a WAL or roll back a hot journal on the copy.
    let db = Connection::open_with_flags(&copy, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA cell_size_check=ON;")?;
    db.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))
        .context("not a readable SQLite database")?;
    db.execute_batch("PRAGMA query_only=ON;")?;
    Ok(db)
}

#[derive(Clone)]
enum Cell {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
}

struct Row<'a> {
    names: &'a [&'a str],
    cells: Vec<Cell>,
}

impl Row<'_> {
    fn cell(&self, name: &str) -> &Cell {
        self.names.iter().position(|n| *n == name).and_then(|i| self.cells.get(i)).unwrap_or(&Cell::Null)
    }

    fn text(&self, name: &str) -> String {
        match self.cell(name) {
            Cell::Null => String::new(),
            Cell::Int(v) => v.to_string(),
            Cell::Real(v) => v.to_string(),
            Cell::Text(v) => v.clone(),
        }
    }

    fn int(&self, name: &str) -> Option<i64> {
        match self.cell(name) {
            Cell::Null => None,
            Cell::Int(v) => Some(*v),
            Cell::Real(v) => v.is_finite().then_some(*v as i64),
            Cell::Text(v) => v.trim().parse().ok(),
        }
    }

    fn time(&self, name: &str) -> String {
        self.int(name).map(utc).unwrap_or_default()
    }

    fn first_of(&self, names: &[&str]) -> String {
        names.iter().map(|n| self.text(n)).find(|v| !v.is_empty()).unwrap_or_default()
    }

    /// The distinct non-empty values of several columns.
    fn all_of(&self, names: &[&str]) -> String {
        let mut values: Vec<String> = Vec::new();
        for value in names.iter().map(|n| self.text(n)) {
            if !value.is_empty() && !values.contains(&value) {
                values.push(value);
            }
        }
        values.join("; ")
    }
}

/// Every row of `table`, with NULL for the columns this version does not have.
/// A view or virtual table of that name is ignored. Rows read before an error are kept.
fn read<'a>(db: &Connection, table: &str, columns: &'a [&'a str], problems: &mut Vec<String>) -> Vec<Row<'a>> {
    let mut rows = Vec::new();
    if let Err(error) = read_into(db, table, columns, &mut rows) {
        problems.push(format!("{table}: {error}"));
    }
    rows
}

fn read_into<'a>(db: &Connection, table: &str, columns: &'a [&'a str], rows: &mut Vec<Row<'a>>) -> Result<()> {
    let real_table: bool = db.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1 COLLATE NOCASE \
         AND ltrim(sql) NOT LIKE 'CREATE VIRTUAL%'",
        [table],
        |r| Ok(r.get::<_, i64>(0)? > 0),
    )?;
    if !real_table {
        return Ok(());
    }
    let mut present = HashSet::new();
    let mut info = db.prepare(&format!("PRAGMA table_info(\"{table}\")"))?;
    let mut found = info.query([])?;
    while let Some(row) = found.next()? {
        if let ValueRef::Text(name) = row.get_ref(1)? {
            present.insert(String::from_utf8_lossy(name).to_ascii_lowercase());
        }
    }
    let select: Vec<String> = columns
        .iter()
        .map(|c| if present.contains(*c) { format!("\"{c}\"") } else { "NULL".into() })
        .collect();
    let mut statement = db.prepare(&format!("SELECT {} FROM \"{table}\"", select.join(", ")))?;
    let mut found = statement.query([])?;
    while let Some(row) = found.next()? {
        let mut cells = Vec::with_capacity(columns.len());
        for i in 0..columns.len() {
            cells.push(match row.get_ref(i)? {
                ValueRef::Null => Cell::Null,
                ValueRef::Integer(v) => Cell::Int(v),
                ValueRef::Real(v) => Cell::Real(v),
                ValueRef::Text(v) | ValueRef::Blob(v) => Cell::Text(String::from_utf8_lossy(v).replace('\0', "")),
            });
        }
        rows.push(Row { names: columns, cells });
    }
    Ok(())
}

/// Unix seconds as "YYYY-MM-DD HH:MM:SS"; empty for zero or impossible values.
fn utc(seconds: i64) -> String {
    if seconds <= 0 || seconds >= 253_402_300_800 {
        return String::new();
    }
    let (days, time) = (seconds / 86_400, seconds % 86_400);
    // Days since 1970-01-01 to a calendar date (Howard Hinnant's civil_from_days).
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}", time / 3600, time / 60 % 60, time % 60)
}

fn same_user(a: &str, b: &str) -> bool {
    !a.is_empty() && a.eq_ignore_ascii_case(b)
}

// ---------------------------------------------------------------- CSV files

fn write_accounts(out: &Path, accounts: &[Row]) -> Result<()> {
    let rows: Vec<Vec<String>> = accounts
        .iter()
        .map(|r| {
            vec![
                r.first_of(&["skypename", "signin_name"]),
                r.text("fullname"),
                r.text("emails"),
                r.text("country"),
                r.text("city"),
                r.all_of(&["phone_mobile", "phone_home", "phone_office"]),
                r.time("registration_timestamp"),
            ]
        })
        .collect();
    write_csv(&out.join("skype_accounts.csv"), &["Account", "FullName", "Emails", "Country", "City", "Phone", "Created"], &rows)
}

fn write_contacts(out: &Path, db: &Connection, account: &str, problems: &mut Vec<String>) -> Result<()> {
    let contacts = read(
        db,
        "Contacts",
        &[
            "skypename", "pstnnumber", "displayname", "given_displayname", "fullname", "emails", "phone_mobile", "phone_home",
            "phone_office", "assigned_phone1", "assigned_phone2", "assigned_phone3", "country", "city", "lastonline_timestamp",
        ],
        problems,
    );
    let rows: Vec<Vec<String>> = contacts
        .iter()
        .map(|r| {
            vec![
                account.to_string(),
                r.first_of(&["skypename", "pstnnumber"]),
                r.first_of(&["given_displayname", "displayname"]),
                r.text("fullname"),
                r.text("emails"),
                r.all_of(&["phone_mobile", "phone_home", "phone_office", "assigned_phone1", "assigned_phone2", "assigned_phone3", "pstnnumber"]),
                r.text("country"),
                r.text("city"),
                r.time("lastonline_timestamp"),
            ]
        })
        .collect();
    write_csv(
        &out.join("skype_contacts.csv"),
        &["Account", "Contact", "DisplayName", "FullName", "Emails", "Phone", "Country", "City", "LastOnline"],
        &rows,
    )
}

struct Chat {
    title: String,
    /// The other side of a one-to-one conversation.
    partner: String,
}

fn conversations(db: &Connection, problems: &mut Vec<String>) -> HashMap<i64, Chat> {
    read(db, "Conversations", &["id", "type", "identity", "displayname", "meta_topic"], problems)
        .iter()
        .filter_map(|r| {
            let partner = if r.int("type") == Some(1) { r.text("identity") } else { String::new() };
            Some((r.int("id")?, Chat { title: r.first_of(&["meta_topic", "displayname", "identity"]), partner }))
        })
        .collect()
}

/// A file named in a message body, for transfers that have no row in `Transfers`.
struct Share {
    /// A cloud share (URIObject) rather than a direct transfer (<files>).
    cloud: bool,
    time: String,
    partner: String,
    name: String,
    size: String,
    direction: &'static str,
}

fn message_type(code: Option<i64>) -> String {
    let name = match code {
        Some(2) => "Topic changed",
        Some(4) => "Group created",
        Some(10) => "Participants added",
        Some(12) => "Participant removed",
        Some(13) => "Participant left",
        Some(30) => "Call started",
        Some(39) => "Call ended",
        Some(50) => "Contact request",
        Some(51) => "Contact details shared",
        Some(53) => "Contact blocked",
        Some(60) => "Emote or notice",
        Some(61) => "Message",
        Some(63) => "Contacts sent",
        Some(64) => "SMS",
        Some(68) => "File transfer",
        Some(70) => "Video message",
        Some(110) => "Birthday",
        Some(201) => "Photo shared",
        Some(253) => "Video shared",
        Some(254) => "File shared",
        Some(other) => return format!("Type {other}"),
        None => "",
    };
    name.to_string()
}

fn write_messages(
    out: &Path,
    db: &Connection,
    account: &str,
    chats: &HashMap<i64, Chat>,
    problems: &mut Vec<String>,
) -> Result<Vec<Share>> {
    let mut messages = read(
        db,
        "Messages",
        &[
            "id", "convo_id", "chatname", "author", "from_dispname", "dialog_partner", "timestamp", "timestamp__ms", "type",
            "chatmsg_status", "body_xml", "identities", "edited_timestamp",
        ],
        problems,
    );
    let seconds = |r: &Row| r.int("timestamp").filter(|t| *t > 0).or_else(|| r.int("timestamp__ms").map(|ms| ms / 1000));
    messages.sort_by_cached_key(|r| (seconds(r), r.int("id")));

    let mut shares = Vec::new();
    let rows: Vec<Vec<String>> = messages
        .iter()
        .map(|r| {
            let time = seconds(r).map(utc).unwrap_or_default();
            let author = r.text("author");
            let direction = if !author.is_empty() && !account.is_empty() {
                if same_user(&author, account) { "Sent" } else { "Received" }
            } else {
                match r.int("chatmsg_status") {
                    Some(1 | 2) => "Sent",
                    Some(3 | 4) => "Received",
                    _ => "",
                }
            };
            let chat = r.int("convo_id").and_then(|id| chats.get(&id));
            let mut partner = r.text("dialog_partner");
            if partner.is_empty() {
                partner = chat.map(|c| c.partner.clone()).unwrap_or_default();
            }
            let conversation = chat.map(|c| c.title.clone()).filter(|t| !t.is_empty()).unwrap_or_else(|| r.text("chatname"));

            let raw = r.text("body_xml");
            let mut body = plain_text(&raw);
            for file in files_in(&raw) {
                shares.push(Share { cloud: file.cloud, time: time.clone(), partner: partner.clone(), name: file.name, size: file.size, direction });
            }
            if body.is_empty() && matches!(r.int("type"), Some(10 | 12 | 13)) {
                body = r.text("identities");
            }
            if let Some(edited) = r.int("edited_timestamp").map(utc).filter(|t| !t.is_empty()) {
                let what = if body.is_empty() { "message removed" } else { "edited" };
                body = format!("{body} [{what} {edited}]").trim_start().to_string();
            }

            vec![
                time,
                account.to_string(),
                author,
                r.text("from_dispname"),
                partner,
                conversation,
                direction.to_string(),
                message_type(r.int("type")),
                body,
            ]
        })
        .collect();
    write_csv(
        &out.join("skype_messages.csv"),
        &["Timestamp", "Account", "Author", "AuthorName", "Partner", "Conversation", "Direction", "Type", "Body"],
        &rows,
    )?;
    Ok(shares)
}

fn transfer_status(code: Option<i64>) -> String {
    const NAMES: [&str; 13] = [
        "New", "Connecting", "Waiting for accept", "Transferring", "Transferring over relay", "Paused", "Paused by remote",
        "Cancelled", "Completed", "Failed", "Placeholder", "Offered to another instance", "Cancelled by remote",
    ];
    match code {
        Some(c) => usize::try_from(c).ok().and_then(|i| NAMES.get(i)).map_or_else(|| format!("Status {c}"), |n| n.to_string()),
        None => String::new(),
    }
}

fn write_transfers(
    out: &Path,
    db: &Connection,
    account: &str,
    shares: Vec<Share>,
    problems: &mut Vec<String>,
) -> Result<()> {
    let transfers = read(
        db,
        "Transfers",
        &["type", "partner_handle", "partner_dispname", "status", "starttime", "finishtime", "filepath", "filename", "filesize"],
        problems,
    );
    let mut rows: Vec<Vec<String>> = transfers
        .iter()
        .map(|r| {
            let partner = r.text("partner_handle");
            // Type 1 was sent by partner_handle, type 2 was sent to it.
            let mut incoming = match r.int("type") {
                Some(1) => Some(true),
                Some(2) => Some(false),
                _ => None,
            };
            if same_user(&partner, account) {
                incoming = incoming.map(|v| !v);
            }
            vec![
                r.time("starttime"),
                r.time("finishtime"),
                account.to_string(),
                partner,
                r.text("partner_dispname"),
                r.text("filename"),
                r.text("filepath"),
                r.text("filesize"),
                incoming.map_or("", |v| if v { "Received" } else { "Sent" }).to_string(),
                transfer_status(r.int("status")),
            ]
        })
        .collect();
    // Cloud shares never reach the Transfers table. Direct transfers are taken from
    // messages only when the table has nothing.
    let table_empty = rows.is_empty();
    rows.extend(shares.into_iter().filter(|s| s.cloud || table_empty).map(|s| {
        vec![
            s.time,
            String::new(),
            account.to_string(),
            s.partner,
            String::new(),
            s.name,
            String::new(),
            s.size,
            s.direction.to_string(),
            if s.cloud { "Cloud share (from message)" } else { "Offered (from message)" }.to_string(),
        ]
    }));
    rows.sort_by(|a, b| a[0].cmp(&b[0]));
    write_csv(
        &out.join("skype_transfers.csv"),
        &["StartTime", "FinishTime", "Account", "Partner", "PartnerName", "FileName", "FilePath", "FileSize", "Direction", "Status"],
        &rows,
    )
}

fn write_calls(out: &Path, db: &Connection, account: &str, problems: &mut Vec<String>) -> Result<()> {
    let calls = read(db, "Calls", &["id", "begin_timestamp", "host_identity", "is_incoming", "duration"], problems);
    let mut members: HashMap<i64, Vec<(String, Option<i64>)>> = HashMap::new();
    for r in read(db, "CallMembers", &["call_db_id", "identity", "call_duration"], problems) {
        if let Some(call) = r.int("call_db_id") {
            members.entry(call).or_default().push((r.text("identity"), r.int("call_duration")));
        }
    }
    let mut rows: Vec<Vec<String>> = calls
        .iter()
        .map(|r| {
            let joined = r.int("id").and_then(|id| members.get(&id)).map(Vec::as_slice).unwrap_or_default();
            let host = r.text("host_identity");
            let mut partners: Vec<&str> = Vec::new();
            let mut seen = HashSet::new();
            for (identity, _) in joined {
                if !identity.is_empty() && !same_user(identity, account) && seen.insert(identity.as_str()) {
                    partners.push(identity);
                }
            }
            if partners.is_empty() && !host.is_empty() && !same_user(&host, account) {
                partners.push(&host);
            }
            let direction = match r.int("is_incoming") {
                Some(0) => "Outgoing",
                Some(_) => "Incoming",
                None if host.is_empty() || account.is_empty() => "",
                None if same_user(&host, account) => "Outgoing",
                None => "Incoming",
            };
            let duration = r.int("duration").or_else(|| joined.iter().filter_map(|m| m.1).max());
            vec![
                r.time("begin_timestamp"),
                account.to_string(),
                partners.join("; "),
                direction.to_string(),
                duration.map(|d| d.to_string()).unwrap_or_default(),
            ]
        })
        .collect();
    rows.sort_by(|a, b| a[0].cmp(&b[0]));
    write_csv(&out.join("skype_calls.csv"), &["BeginTime", "Account", "Partner", "Direction", "DurationSeconds"], &rows)
}

// ---------------------------------------------------------------- message markup

struct Tag<'a> {
    name: &'a str,
    attributes: Vec<(&'a str, String)>,
    closing: bool,
    empty: bool,
    length: usize,
}

impl Tag<'_> {
    fn get(&self, name: &str) -> &str {
        self.attributes.iter().find(|a| a.0 == name).map_or("", |a| a.1.as_str())
    }
}

/// The tag at the start of `s`, if it is well formed. Anything else is ordinary text.
/// Attribute values may not contain '<', which also keeps scanning linear.
fn tag_at(s: &str) -> Option<Tag<'_>> {
    let b = s.as_bytes();
    let name_byte = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b':' | b'.');
    let skip_space = |mut i: usize| {
        while b.get(i).is_some_and(u8::is_ascii_whitespace) {
            i += 1;
        }
        i
    };
    let name_end = |mut i: usize| {
        while b.get(i).copied().is_some_and(name_byte) {
            i += 1;
        }
        i
    };
    if b.first() != Some(&b'<') {
        return None;
    }
    let closing = b.get(1) == Some(&b'/');
    let start = if closing { 2 } else { 1 };
    if !b.get(start)?.is_ascii_alphabetic() {
        return None;
    }
    let mut i = name_end(start);
    let name = &s[start..i];
    let mut attributes = Vec::new();
    loop {
        let after = skip_space(i);
        match b.get(after)? {
            b'>' => return Some(Tag { name, attributes, closing, empty: false, length: after + 1 }),
            b'/' if b.get(after + 1) == Some(&b'>') => return Some(Tag { name, attributes, closing, empty: true, length: after + 2 }),
            _ if after == i => return None,
            _ => {}
        }
        let key_end = name_end(after);
        let equals = skip_space(key_end);
        if key_end == after || b.get(equals) != Some(&b'=') {
            return None;
        }
        let quote = skip_space(equals + 1);
        let mark = *b.get(quote)?;
        if mark != b'"' && mark != b'\'' {
            return None;
        }
        let end = quote + 1 + b[quote + 1..].iter().position(|&c| c == mark || c == b'<')?;
        if b[end] != mark {
            return None;
        }
        attributes.push((&s[after..key_end], unescape(&s[quote + 1..end])));
        i = end + 1;
    }
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let entity = rest.bytes().take(12).position(|c| c == b';').and_then(|end| {
            let c = match &rest[1..end] {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                other => other
                    .strip_prefix('#')
                    .and_then(|n| match n.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok(),
                        None => n.parse().ok(),
                    })
                    .filter(|&n| n != 0)
                    .and_then(char::from_u32),
            };
            Some((c?, end + 1))
        });
        let (c, length) = entity.unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[length..];
    }
    out.push_str(rest);
    out
}

struct SharedFile {
    cloud: bool,
    name: String,
    size: String,
}

/// Files named by `<files>` and `<URIObject>` markup.
fn files_in(body: &str) -> Vec<SharedFile> {
    let mut found = Vec::new();
    // Name and size of the URIObject being read.
    let mut object: Option<(String, String)> = None;
    let mut in_files = false;
    let mut rest = body;
    while let Some(at) = rest.find('<') {
        rest = &rest[at..];
        let Some(tag) = tag_at(rest) else {
            rest = &rest[1..];
            continue;
        };
        rest = &rest[tag.length..];
        match (tag.name, tag.closing) {
            ("files", closing) => in_files = !closing && !tag.empty,
            ("file", false) if in_files && !tag.empty => {
                let name = unescape(&rest[..rest.find('<').unwrap_or(rest.len())]);
                found.push(SharedFile { cloud: false, name, size: tag.get("size").to_string() });
            }
            ("URIObject", false) => object = Some((String::new(), String::new())),
            ("OriginalName", false) => {
                if let Some(o) = &mut object {
                    o.0 = tag.get("v").to_string();
                }
            }
            ("FileSize", false) => {
                if let Some(o) = &mut object {
                    o.1 = tag.get("v").to_string();
                }
            }
            ("URIObject", true) => {
                if let Some((name, size)) = object.take().filter(|o| !o.0.is_empty()) {
                    found.push(SharedFile { cloud: true, name, size });
                }
            }
            _ => {}
        }
    }
    found
}

/// Starts a new word, unless the text is empty or already ends in one.
fn space(out: &mut String) {
    if !out.is_empty() && !out.ends_with([' ', '\n', '[', '(']) {
        out.push(' ');
    }
}

/// Skype's message XML as readable text. Nothing that was said is dropped.
fn plain_text(body: &str) -> String {
    // Which names are closed somewhere: an unknown lone tag without one is kept as typed.
    let closed: HashSet<&str> = body
        .match_indices("</")
        .filter_map(|(i, _)| tag_at(&body[i..]).map(|t| t.name))
        .collect();
    let mut unclosed: HashSet<String> = HashSet::new();
    let mut out = String::with_capacity(body.len());
    // Open links: target and where their text starts.
    let mut links: Vec<(String, usize)> = Vec::new();
    // For each open quote, whether its header came from attributes.
    let mut quotes: Vec<bool> = Vec::new();
    let mut rest = body;
    // Size of the <file> being read.
    let mut file_size = String::new();

    while let Some(at) = rest.find('<') {
        out.push_str(&unescape(&rest[..at]));
        rest = &rest[at..];
        let Some(tag) = tag_at(rest) else {
            out.push('<');
            rest = &rest[1..];
            continue;
        };
        let source = &rest[..tag.length];
        rest = &rest[tag.length..];

        match (tag.name, tag.closing) {
            ("ss" | "b" | "i" | "s" | "u" | "pre" | "font" | "at" | "c_content" | "bing" | "flag", _) => {}
            ("br", _) => out.push('\n'),
            ("a", false) => {
                if tag.empty {
                    out.push_str(tag.get("href"));
                } else {
                    links.push((tag.get("href").to_string(), out.len()));
                }
            }
            ("a", true) => {
                if let Some((target, from)) = links.pop() {
                    let shown = out.get(from..).unwrap_or_default();
                    let bare = |s: &str| {
                        let s = s.trim_start_matches("mailto:").trim_start_matches("https://").trim_start_matches("http://");
                        s.trim_end_matches('/').to_string()
                    };
                    if !target.is_empty() && bare(shown) != bare(&target) {
                        if shown.is_empty() {
                            out.push_str(&target);
                        } else {
                            out.push_str(&format!(" ({target})"));
                        }
                    }
                }
            }
            ("quote", false) => {
                let who = [tag.get("authorname"), tag.get("author")].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
                let when = tag.get("timestamp").parse().map(utc).unwrap_or_default();
                space(&mut out);
                out.push_str("[quote ");
                out.push_str(who);
                if !when.is_empty() {
                    out.push_str(&format!(" ({when})"));
                }
                out.push_str(": ");
                if tag.empty {
                    out.push(']');
                } else {
                    quotes.push(!who.is_empty());
                }
            }
            ("quote", true) => {
                if quotes.pop().is_some() {
                    out.truncate(out.trim_end().len());
                    out.push_str("] ");
                }
            }
            // The legacy text repeats the quote's author and time.
            ("legacyquote" | "status" | "failurereason" | "encoded_msg" | "eventtime", false) if !tag.empty => {
                let redundant = tag.name != "legacyquote" || quotes.last() == Some(&true);
                if redundant && closed.contains(tag.name) && !unclosed.contains(tag.name) {
                    let close = format!("</{}>", tag.name);
                    match rest.find(&close) {
                        Some(end) => rest = &rest[end + close.len()..],
                        None => {
                            unclosed.insert(tag.name.to_string());
                        }
                    }
                }
            }
            ("files", false) => {}
            ("file", false) => {
                space(&mut out);
                out.push_str("[file: ");
                file_size = tag.get("size").to_string();
                if tag.empty {
                    out.push(']');
                }
            }
            ("file", true) => {
                if !file_size.is_empty() {
                    out.push_str(&format!(" ({} bytes)", std::mem::take(&mut file_size)));
                }
                out.push(']');
            }
            ("partlist", false) => {
                space(&mut out);
                let state = match tag.get("type") {
                    "" => String::new(),
                    state => format!(" {state}"),
                };
                out.push_str(&format!("[call{state}:"));
                if tag.empty {
                    out.push(']');
                }
            }
            ("partlist", true) => out.push(']'),
            ("part", false) => {
                space(&mut out);
                out.push_str(tag.get("identity"));
            }
            ("name", false) => {
                space(&mut out);
                out.push('(');
            }
            ("name", true) => out.push(')'),
            ("duration", false) => space(&mut out),
            ("duration", true) => out.push('s'),
            ("c", false) => {
                let who = [tag.get("f"), tag.get("n")].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
                let id = [tag.get("s"), tag.get("p")].into_iter().find(|v| !v.is_empty()).unwrap_or_default();
                space(&mut out);
                out.push_str(&format!("[contact: {who} {id}]"));
            }
            ("sms", false) => {
                out.push_str("[SMS] ");
                if tag.empty {
                    out.push_str(tag.get("alt"));
                }
            }
            ("target", false) => {
                space(&mut out);
                out.push_str("to ");
            }
            ("target", true) => out.push(' '),
            ("location", false) => {
                let place = [tag.get("address"), tag.get("latitude"), tag.get("longitude")];
                let place: Vec<&str> = place.into_iter().filter(|v| !v.is_empty()).collect();
                space(&mut out);
                out.push_str(&format!("[location: {}] ", place.join(", ")));
            }
            ("URIObject", false) => {
                space(&mut out);
                out.push_str(&format!("[shared {}] {} ", tag.get("type"), tag.get("uri")));
            }
            ("OriginalName", false) => {
                space(&mut out);
                out.push_str(&format!("[file name: {}]", tag.get("v")));
            }
            ("FileSize", false) => {
                space(&mut out);
                out.push_str(&format!("[file size: {} bytes]", tag.get("v")));
            }
            ("Title" | "Description", _) => space(&mut out),
            _ => {
                if tag.closing || tag.empty || !tag.attributes.is_empty() || closed.contains(tag.name) {
                    space(&mut out);
                } else {
                    out.push_str(source);
                }
            }
        }
    }
    out.push_str(&unescape(rest));
    out.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markup_becomes_text() {
        assert_eq!(plain_text(r#"hi <ss type="smile">:)</ss> a &lt;b&gt; &amp;amp; &#x41;"#), "hi :) a <b> &amp; A");
        assert_eq!(plain_text(r#"<a href="http://x.test/">x.test</a>"#), "x.test");
        assert_eq!(plain_text(r#"<a href="http://evil.test">bank</a>"#), "bank (http://evil.test)");
        assert_eq!(
            plain_text(r#"<quote author="bob" authorname="Bob" timestamp="86400"><legacyquote>[00:00] Bob: </legacyquote>old<legacyquote>&lt;&lt;&lt; </legacyquote></quote>new"#),
            "[quote Bob (1970-01-02 00:00:00): old] new"
        );
        assert_eq!(plain_text(r#"<files alt=""><file size="5" index="0">a&amp;b.txt</file></files>"#), "[file: a&b.txt (5 bytes)]");
        assert_eq!(plain_text("1 < 2 and <lone> <x@y> <"), "1 < 2 and <lone> <x@y> <");
        assert_eq!(plain_text(r#"<a href=" <ss <<<"#), r#"<a href=" <ss <<<"#);
    }

    #[test]
    fn reads_a_database() {
        let dir = std::env::temp_dir().join(format!("ah-skype-{}", std::process::id()));
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let path = dir.join("main.db");
        {
            let db = Connection::open(&path).unwrap();
            db.execute_batch(
                "CREATE TABLE Accounts(skypename TEXT, fullname TEXT, registration_timestamp INTEGER);
                 INSERT INTO Accounts VALUES ('me', CAST(x'41ff' AS TEXT), 86400);
                 CREATE VIEW Contacts AS SELECT 'x' AS skypename;
                 CREATE TABLE Messages(id INTEGER, author TEXT, dialog_partner TEXT, timestamp, type INTEGER, body_xml TEXT);
                 INSERT INTO Messages VALUES (1, 'me', 'you', 90000, 61, 'a &quot;b&quot;');
                 INSERT INTO Messages VALUES (2, 'you', 'you', 'junk', NULL, NULL);
                 INSERT INTO Messages VALUES (3, 'you', 'you', 90001, 254,
                   '<URIObject type=\"File.1\"><OriginalName v=\"r.zip\"/><FileSize v=\"7\"/></URIObject>');
                 CREATE TABLE Transfers(type INTEGER, partner_handle TEXT, status INTEGER, starttime INTEGER, filename TEXT);
                 INSERT INTO Transfers VALUES (2, 'you', 8, 90002, 's.doc');
                 CREATE TABLE Calls(id INTEGER, begin_timestamp INTEGER, is_incoming INTEGER);
                 INSERT INTO Calls VALUES (1, 90003, 0);
                 CREATE TABLE CallMembers(call_db_id INTEGER, identity TEXT, call_duration INTEGER);
                 INSERT INTO CallMembers VALUES (1, 'you', 12);",
            )
            .unwrap();
        }
        parse(&path, &out).unwrap();
        let text = |name: &str| std::fs::read_to_string(out.join(name)).unwrap();
        assert!(text("skype_accounts.csv").contains("\"me\",\"A\u{fffd}\",\"\",\"\",\"\",\"\",\"1970-01-02 00:00:00\""));
        assert!(!out.join("skype_contacts.csv").exists(), "a view is not evidence");
        assert!(text("skype_messages.csv").contains("\"Sent\",\"Message\",\"a \"\"b\"\"\""));
        let transfers = text("skype_transfers.csv");
        assert!(transfers.contains("\"s.doc\",\"\",\"\",\"Sent\",\"Completed\""));
        assert!(transfers.contains("\"r.zip\",\"\",\"7\",\"Received\",\"Cloud share (from message)\""));
        assert!(text("skype_calls.csv").contains("\"me\",\"you\",\"Outgoing\",\"12\""));
        assert!(!out.join(".skype-work").exists());
        let _ = std::fs::remove_dir_all(dir);
    }
}
