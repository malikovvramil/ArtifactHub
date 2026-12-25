//! Follow one file, program, user or value through every table.
use crate::case::Case;
use crate::ingest::{columns, quote, tool_tables};
use crate::query::{self, Filter, Page, Rule};
use anyhow::{bail, Result};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

/// One place where the subject shows up. `rule` is a filter for `source`.
#[derive(Debug, Serialize)]
pub struct Link {
    /// A table name, "events" or "files".
    pub source: String,
    /// "Execution", "File system", "Shortcuts and lists", "Registry", "Web", "Logs", "Network" or "Timeline".
    pub group: String,
    /// "exact" (a key that identifies it) or "name" (only the name or text matches).
    pub strength: String,
    /// Why the rows belong to the subject, e.g. "same MFT entry 104647-6".
    pub reason: String,
    pub rule: Rule,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct Profile {
    /// "file", "user" or "value".
    pub kind: String,
    pub value: String,
    /// What is known about the subject: ("SHA-1", "..."), ("Path", "...").
    pub facts: Vec<(String, String)>,
    pub links: Vec<Link>,
}

/// One executable and the sources that mention it.
#[derive(Debug, Serialize)]
pub struct Program {
    /// Lower-case file name, e.g. "tor.exe".
    pub name: String,
    /// ("prefetch" | "userassist" | "bam" | "shimcache" | "amcache" | "srum", rows)
    pub sources: Vec<(String, i64)>,
    /// Newest run time Prefetch, UserAssist or BAM states, UTC.
    pub last_run: Option<String>,
    pub users: Vec<String>,
}

/// Rows read back per link to collect facts.
const SAMPLE: i64 = 500;
/// Most values of one fact that are listed.
const LISTED: usize = 12;
const EVENT_COLUMNS: [&str; 9] = ["id", "ts_utc", "artifact", "event_type", "description", "path", "user_name", "tag", "note"];

fn cond(column: &str, op: &str, value: impl Into<String>) -> Rule {
    Rule::Condition { column: column.into(), op: op.into(), value: value.into() }
}

fn any(items: Vec<Rule>) -> Rule {
    Rule::Group { any: true, items }
}

fn all(items: Vec<Rule>) -> Rule {
    Rule::Group { any: false, items }
}

/// Test the cheap "is the word there at all" first; the precise tests then see few rows.
fn narrowed(needle: &str, columns: &[&str], rule: Rule) -> Rule {
    all(vec![any(columns.iter().map(|c| cond(c, "contains", needle)).collect()), rule])
}

/// Drop what a table can not answer; None when nothing meaningful is left.
fn prune(rule: Rule, cols: &[String]) -> Option<Rule> {
    match rule {
        Rule::Condition { ref column, .. } => (column.is_empty() || cols.contains(column)).then_some(rule),
        Rule::Group { any: true, items } => {
            let kept: Vec<Rule> = items.into_iter().filter_map(|r| prune(r, cols)).collect();
            (!kept.is_empty()).then(|| any(kept))
        }
        Rule::Group { any: false, items } => {
            let kept: Option<Vec<Rule>> = items.into_iter().map(|r| prune(r, cols)).collect();
            kept.filter(|k| !k.is_empty()).map(all)
        }
    }
}

fn filter_of(rule: &Rule) -> Filter {
    Filter { rule: Some(all(vec![rule.clone()])), ..Default::default() }
}

/// The cell of a row by column name, if the column exists and is not empty.
fn cell<'a>(page: &Page, row: &'a [Option<String>], column: &str) -> Option<&'a str> {
    let at = page.columns.iter().position(|c| c == column)?;
    row[at].as_deref().filter(|v| !v.is_empty())
}

#[derive(Default)]
struct Finder {
    tables: Vec<String>,
    links: Vec<Link>,
    users: BTreeSet<String>,
}

impl Finder {
    fn new(case: &Case) -> Result<Finder> {
        Ok(Finder { tables: tool_tables(case)?, ..Default::default() })
    }

    fn has(&self, table: &str) -> bool {
        table == "events" || table == "files" || self.tables.iter().any(|t| t == table)
    }

    fn columns(&self, case: &Case, table: &str) -> Result<Vec<String>> {
        if !self.has(table) {
            return Ok(Vec::new());
        }
        if table == "events" {
            return Ok(EVENT_COLUMNS.map(String::from).to_vec());
        }
        columns(case, table)
    }

    /// Record a link when the rule matches anything; returns a sample of the rows.
    fn add(&mut self, case: &Case, source: &str, strength: &str, reason: &str, rule: Rule) -> Result<Option<Page>> {
        let cols = self.columns(case, source)?;
        if cols.is_empty() {
            return Ok(None);
        }
        let Some(rule) = prune(rule, &cols) else { return Ok(None) };
        let page = query::page(case, source, &filter_of(&rule), 0, SAMPLE)?;
        if page.total == 0 {
            return Ok(None);
        }
        for row in &page.rows {
            for column in ["User", "user_name"] {
                if let Some(user) = cell(&page, row, column) {
                    self.users.insert(user.to_string());
                }
            }
        }
        self.links.push(Link {
            source: source.to_string(),
            group: group_of(source).to_string(),
            strength: strength.to_string(),
            reason: reason.to_string(),
            rule,
            count: page.total,
        });
        Ok(Some(page))
    }

    fn finish(mut self, kind: &str, value: &str, facts: Facts) -> Profile {
        const ORDER: [&str; 8] = ["Execution", "File system", "Shortcuts and lists", "Registry", "Web", "Logs", "Network", "Timeline"];
        self.links.sort_by_key(|l| (ORDER.iter().position(|g| *g == l.group), l.source.clone(), l.strength.clone()));
        Profile { kind: kind.into(), value: value.into(), facts: facts.list(), links: self.links }
    }
}

fn group_of(table: &str) -> &'static str {
    let starts = |p: &str| table.starts_with(p);
    if table == "execution_chain" {
        "Execution"
    } else if table == "events" {
        "Timeline"
    } else if table == "files" || starts("mftecmd") || starts("rbcmd") {
        "File system"
    } else if starts("pecmd") || starts("appcompat") || starts("amcache") || starts("recentfile") || starts("wxt")
        || table.ends_with("userassist") || table.ends_with("bamdam") || table.ends_with("recentapps")
        || starts("srumecmd_appresource") || starts("srumecmd_apptimeline")
    {
        "Execution"
    } else if starts("lecmd") || starts("jlecmd") || starts("sbecmd") || table.ends_with("recentdocs")
        || table.ends_with("opensavepidlmru") || table.ends_with("lastvisitedpidlmru")
    {
        "Shortcuts and lists"
    } else if starts("sqlecmd") || starts("webcache") {
        "Web"
    } else if starts("srum") || starts("pcap_") {
        "Network"
    } else if starts("recmd") {
        "Registry"
    } else {
        "Logs"
    }
}

/// Facts in the order they were first named, without repeats.
#[derive(Default)]
struct Facts(Vec<(String, Vec<String>)>);

impl Facts {
    fn add(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        if value.trim().is_empty() {
            return;
        }
        let at = match self.0.iter().position(|f| f.0 == name) {
            Some(at) => at,
            None => {
                self.0.push((name.to_string(), Vec::new()));
                self.0.len() - 1
            }
        };
        let values = &mut self.0[at].1;
        if values.len() < LISTED && !values.iter().any(|v| v.eq_ignore_ascii_case(&value)) {
            values.push(value);
        }
    }

    fn get(&self, name: &str) -> Vec<String> {
        self.0.iter().find(|f| f.0 == name).map(|f| f.1.clone()).unwrap_or_default()
    }

    fn list(self) -> Vec<(String, String)> {
        self.0.into_iter().flat_map(|(name, values)| values.into_iter().map(move |v| (name.clone(), v))).collect()
    }
}

/// Earliest and latest time among the timeline rows a rule matches.
fn span(case: &Case, rule: &Rule, facts: &mut Facts) -> Result<()> {
    let rule = all(vec![rule.clone(), cond("ts_utc", "is not empty", "")]);
    for (name, descending) in [("Earliest timeline entry", false), ("Latest timeline entry", true)] {
        let filter = Filter { sort: "ts_utc".into(), descending, ..filter_of(&rule) };
        let page = query::page(case, "events", &filter, 0, 1)?;
        if let Some(row) = page.rows.first() {
            let what = cell(&page, row, "event_type").unwrap_or("");
            facts.add(name, format!("{} ({what})", cell(&page, row, "ts_utc").unwrap_or("")));
        }
    }
    Ok(())
}

/// A file named by the user: its name and, when a folder was given, the path below the volume.
struct Target {
    name: String,
    rel: Option<String>,
}

impl Target {
    fn parse(value: &str) -> Target {
        let mut path = value.trim().trim_matches('"').replace('/', "\\");
        let lower = path.to_lowercase();
        let skip = if lower.starts_with("\\volume{") {
            path[1..].find('\\').map(|at| at + 2)
        } else if lower.starts_with("\\device\\") {
            path.match_indices('\\').nth(2).map(|(at, _)| at + 1)
        } else if path.get(1..3) == Some(":\\") {
            Some(3)
        } else if path.starts_with(".\\") {
            Some(2)
        } else {
            None
        };
        if let Some(skip) = skip {
            path = path[skip..].to_string();
        }
        let path = path.trim_matches('\\').to_string();
        let name = path.rsplit('\\').next().unwrap_or(&path).to_string();
        // A file in the root of a volume is no more precise than its name.
        let rel = path.contains('\\').then(|| path.clone());
        Target { name, rel }
    }

    /// Cells that are this file name, alone or at the end of a path, never a longer name.
    fn named(&self, columns: &[&str]) -> Rule {
        let n = &self.name;
        any(columns.iter().flat_map(|c| [cond(c, "is", n), cond(c, "ends with", format!("\\{n}")), cond(c, "ends with", format!("/{n}"))]).collect())
    }

    /// Free text that mentions the file: also inside command lines and lists.
    fn mentioned(&self, columns: &[&str]) -> Rule {
        let n = &self.name;
        let mut items = Vec::new();
        for c in columns {
            items.push(cond(c, "is", n));
            items.push(cond(c, "starts with", format!("{n} ")));
            items.push(cond(c, "ends with", format!("\\{n}")));
            items.push(cond(c, "ends with", format!("/{n}")));
            for after in [" ", "\"", ",", "|"] {
                items.push(cond(c, "contains", format!("\\{n}{after}")));
            }
        }
        any(items)
    }

    /// Timeline rows: the path column holds a path or name, the description may say more.
    fn in_events(&self) -> Rule {
        let (Rule::Group { mut items, .. }, Rule::Group { items: path, .. }) = (self.mentioned(&["description"]), self.named(&["path"])) else {
            unreachable!("both are groups");
        };
        items.extend(path);
        narrowed(&self.name, &["description", "path"], any(items))
    }

    fn at_path(&self, columns: &[&str]) -> Option<Rule> {
        let rel = self.rel.as_ref()?;
        let forward = rel.replace('\\', "/");
        Some(any(columns
            .iter()
            .flat_map(|c| {
                [
                    cond(c, "is", rel),
                    cond(c, "ends with", format!("\\{rel}")),
                    cond(c, "is", &forward),
                    cond(c, "ends with", format!("/{forward}")),
                ]
            })
            .collect()))
    }
}

/// Tables whose path columns are known; every other table is searched in all columns.
fn path_columns(table: &str) -> Option<&'static [&'static str]> {
    Some(match table {
        "pecmd_prefetch" => &["ExecutableName"],
        "pecmd_timeline" => &["ExecutableName"],
        "appcompatcacheparser_shimcache" => &["Path"],
        "lecmd_lnk" => &["LocalPath", "NetworkPath", "CommonPath", "TargetIDAbsolutePath", "RelativePath"],
        "rbcmd_recyclebin" => &["FileName"],
        "sbecmd_shellbags" => &["AbsolutePath"],
        "recmd_registry_userassist" => &["ProgramName"],
        "recmd_registry_bamdam" => &["Program"],
        t if t.starts_with("jlecmd") => &["Path", "LocalPath", "CommonPath", "TargetIDAbsolutePath"],
        t if t.starts_with("srum") => &["ExeInfo"],
        t if t.starts_with("amcache") => &["FullPath", "Name", "ApplicationName"],
        _ => return None,
    })
}

const EVTX_TEXT: [&str; 8] = ["ExecutableInfo", "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4", "PayloadData5", "PayloadData6", "Payload"];

/// "0xFAA3|64163": keys are written in hex by some tools and in decimal by the MFT.
fn both_bases(number: &str) -> String {
    match number.parse::<u64>() {
        Ok(n) => format!("{number}|0x{n:X}"),
        Err(_) => number.to_string(),
    }
}

fn file(case: &Case, value: &str) -> Result<Profile> {
    let target = Target::parse(value);
    let n = target.name.clone();
    if n.is_empty() {
        bail!("no file name given");
    }
    let mut finder = Finder::new(case)?;
    let mut facts = Facts::default();
    let mut hashes = BTreeSet::new();
    let exact_path = target.rel.is_some();

    // The files table writes paths with "/", relative to the volume root.
    let (strength, reason, rule) = match &target.rel {
        Some(_) => ("exact", "same full path", target.at_path(&["path"]).unwrap()),
        None => ("name", "same file name", cond("name", "is", &n)),
    };
    if let Some(page) = finder.add(case, "files", strength, reason, rule)? {
        for row in &page.rows {
            facts.add("Path", cell(&page, row, "path").unwrap_or(""));
            facts.add("Size", cell(&page, row, "size").map(|s| format!("{s} bytes")).unwrap_or_default());
            facts.add("MD5", cell(&page, row, "md5").unwrap_or(""));
            if let Some(sha1) = cell(&page, row, "sha1") {
                facts.add("SHA-1", sha1);
                hashes.insert(sha1.to_lowercase());
            }
        }
    }

    // MFT: the file records themselves, which also give the keys others point to.
    let mft = "mftecmd_mft";
    let parent = target.rel.as_ref().map(|rel| match rel.rfind('\\') {
        Some(at) => format!(".\\{}", &rel[..at]),
        None => ".".to_string(),
    });
    let mut rule = vec![any(vec![cond("FileName", "is", &n), cond("FileName", "starts with", format!("{n}:"))])];
    if let Some(parent) = &parent {
        rule.push(cond("ParentPath", "is", parent));
    }
    let mut entries = BTreeSet::new();
    let (mut live, mut removed) = (0, 0);
    if let Some(page) = finder.add(case, mft, strength, reason, all(rule))? {
        for row in &page.rows {
            let folder = cell(&page, row, "ParentPath").unwrap_or(".");
            let name = cell(&page, row, "FileName").unwrap_or("");
            if name.contains(':') {
                continue; // an alternate data stream of the same record
            }
            facts.add("Path", format!("{folder}\\{name}"));
            facts.add("Size", cell(&page, row, "FileSize").map(|s| format!("{s} bytes")).unwrap_or_default());
            facts.add("Created", cell(&page, row, "Created0x10").unwrap_or(""));
            let gone = cell(&page, row, "InUse").is_some_and(|v| v.eq_ignore_ascii_case("false"));
            if gone {
                removed += 1;
                facts.add("Deleted", format!("MFT record of {folder}\\{name} is marked deleted"));
            } else {
                live += 1;
            }
            if let (Some(entry), Some(seq)) = (cell(&page, row, "EntryNumber"), cell(&page, row, "SequenceNumber")) {
                facts.add("MFT entry", format!("{entry}-{seq}"));
                if entries.len() < 40 {
                    entries.insert((entry.to_string(), seq.to_string()));
                }
            }
        }
    }

    // Shortcuts, jump lists and shellbags point at the file by MFT entry and sequence.
    if !entries.is_empty() {
        let listed: Vec<String> = entries.iter().take(3).map(|(e, s)| format!("{e}-{s}")).collect();
        let more = if entries.len() > 3 { ", ..." } else { "" };
        let reason = format!("same MFT entry {}{more}", listed.join(", "));
        for table in finder.tables.clone() {
            let (entry, seq) = if table == "lecmd_lnk" || table.starts_with("jlecmd") {
                ("TargetMFTEntryNumber", "TargetMFTSequenceNumber")
            } else if table == "sbecmd_shellbags" {
                ("MFTEntry", "MFTSequenceNumber")
            } else {
                continue;
            };
            let pairs = entries.iter().map(|(e, s)| all(vec![cond(entry, "is one of", both_bases(e)), cond(seq, "is one of", both_bases(s))])).collect();
            finder.add(case, &table, "exact", &reason, any(pairs))?;
        }
    }

    // Every other table: the full path when known, and the file name.
    for table in finder.tables.clone() {
        if table == mft {
            continue;
        }
        let columns: &[&str] = path_columns(&table).unwrap_or(&[""]);
        let evtx = table.starts_with("evtxecmd");
        let columns: &[&str] = if evtx { &EVTX_TEXT } else { columns };
        // Prefetch keeps only the first 29 characters of a name and no folder.
        let prefetch = table == "pecmd_prefetch";
        let named = if prefetch {
            cond("ExecutableName", "is", n.chars().take(29).collect::<String>())
        } else if path_columns(&table).is_some() {
            target.named(columns)
        } else {
            narrowed(&n, columns, target.mentioned(columns))
        };
        let mut matched = Vec::new();
        let mut exact = 0;
        if !prefetch {
            if let Some(rule) = target.at_path(columns) {
                if let Some(page) = finder.add(case, &table, "exact", "same full path", rule)? {
                    exact = page.total;
                    matched.push(page);
                }
            }
        }
        let reason = if exact_path { "same file name (includes copies in other folders)" } else { "same file name" };
        if let Some(page) = finder.add(case, &table, "name", reason, named)? {
            // The wider match adds nothing when it finds only the rows already linked.
            if exact > 0 && page.total == exact {
                finder.links.pop();
            } else {
                matched.push(page);
            }
        }
        for page in &matched {
            for row in &page.rows {
                if let Some(sha1) = cell(page, row, "SHA1") {
                    facts.add("SHA-1", sha1);
                    hashes.insert(sha1.to_lowercase());
                }
                if table == "rbcmd_recyclebin" {
                    let when = cell(page, row, "DeletedOn").unwrap_or("");
                    let who = cell(page, row, "User").unwrap_or("unknown user");
                    facts.add("Deleted", format!("sent to the Recycle Bin {when} by {who}"));
                }
                if let Some(path) = cell(page, row, "Path").or_else(|| cell(page, row, "FullPath")).or_else(|| cell(page, row, "ExeInfo")) {
                    if path.to_lowercase().ends_with(&format!("\\{}", n.to_lowercase())) {
                        facts.add("Path", path);
                    }
                }
            }
        }
        if prefetch {
            if let Some(page) = matched.first() {
                for row in &page.rows {
                    facts.add("Run count (Prefetch)", cell(page, row, "RunCount").unwrap_or(""));
                    // Which copy ran: the same name can sit in System32 and in SysWOW64.
                    let loaded = cell(page, row, "FilesLoaded").unwrap_or("");
                    let ran = crate::chain::prefetch_path(cell(page, row, "ExecutableName").unwrap_or(""), loaded).map(crate::chain::short_path);
                    let last = cell(page, row, "LastRun").map(|time| match ran {
                        Some(path) => match crate::chain::arch_of(path, true) {
                            "" => format!("{time} ({path})"),
                            arch => format!("{time} ({path}, {arch})"),
                        },
                        None => time.to_string(),
                    });
                    facts.add("Last run (Prefetch)", last.unwrap_or_default());
                }
            }
            let loaded = any(vec![
                cond("FilesLoaded", "contains", format!("\\{n},")),
                cond("FilesLoaded", "ends with", format!("\\{n}")),
            ]);
            // A program always lists itself; only other programs are news.
            let others = all(vec![loaded, cond("ExecutableName", "is not", n.chars().take(29).collect::<String>())]);
            finder.add(case, &table, "name", "listed among the files another program loaded", others)?;
        }
    }

    // Same content under any name.
    if !hashes.is_empty() {
        let list: Vec<&str> = hashes.iter().take(20).map(String::as_str).collect();
        let reason = format!("same SHA-1 {}{}", list[0], if list.len() > 1 { " (and others)" } else { "" });
        let joined = list.join("|");
        finder.add(case, "files", "exact", &reason, cond("sha1", "is one of", &joined))?;
        for table in finder.tables.clone() {
            if table.starts_with("amcache") {
                finder.add(case, &table, "exact", &reason, cond("SHA1", "is one of", &joined))?;
            }
        }
    }

    let mut timeline = None;
    if let (Some(text), Some(path)) = (target.at_path(&["description"]), target.at_path(&["path"])) {
        let rule = any(vec![text, path]);
        if finder.add(case, "events", "exact", "same full path", rule.clone())?.is_some() {
            timeline = Some(rule);
        }
    }
    let rule = target.in_events();
    let exact = finder.links.iter().find(|l| l.source == "events").map(|l| l.count);
    if let Some(page) = finder.add(case, "events", "name", "same file name", rule.clone())? {
        if exact == Some(page.total) {
            finder.links.pop();
        }
        timeline.get_or_insert(rule);
    }
    if let Some(rule) = timeline {
        span(case, &rule, &mut facts)?;
    }

    if facts.get("Deleted").is_empty() && live + removed > 0 {
        facts.add("Deleted", "no: the MFT records found are in use and nothing is in the Recycle Bin");
    }
    for user in &finder.users {
        facts.add("User", user);
    }
    Ok(finder.finish("file", value, facts))
}

fn user(case: &Case, value: &str) -> Result<Profile> {
    let name = value.trim().rsplit('\\').next().unwrap_or("").to_string();
    if name.is_empty() {
        bail!("no user name given");
    }
    let mut finder = Finder::new(case)?;
    let mut facts = Facts::default();
    let folder = format!("\\Users\\{name}\\");
    let account = |column: &str| vec![cond(column, "is", &name), cond(column, "ends with", format!("\\{name}"))];

    for table in finder.tables.clone() {
        if table.ends_with("useraccounts") {
            if let Some(page) = finder.add(case, &table, "exact", "the local account", cond("UserName", "is", &name))? {
                for row in &page.rows {
                    for (label, column) in [
                        ("RID", "UserId"), ("Full name", "FullName"), ("Created", "CreatedOn"), ("Last login", "LastLoginTime"),
                        ("Login count", "TotalLoginCount"), ("Password hint", "PasswordHint"), ("Groups", "Groups"),
                        ("Password changed", "LastPasswordChange"), ("Account disabled", "AccountDisabled"), ("Comment", "Comment"),
                    ] {
                        facts.add(label, cell(&page, row, column).unwrap_or(""));
                    }
                }
            }
        } else if table.ends_with("profilelist") {
            let rule = cond("ProfileImagePath", "ends with", format!("\\{name}"));
            if let Some(page) = finder.add(case, &table, "exact", "the account's profile folder", rule)? {
                for row in &page.rows {
                    facts.add("SID", cell(&page, row, "KeyName").unwrap_or(""));
                    facts.add("Profile folder", cell(&page, row, "ProfileImagePath").unwrap_or(""));
                }
            }
        } else if table.starts_with("evtxecmd") {
            let target = any(vec![
                cond("PayloadData1", "is", format!("Target: {name}")),
                cond("PayloadData1", "ends with", format!("\\{name}")),
                cond("PayloadData1", "contains", format!("\\{name} ")),
            ]);
            let logons = all(vec![cond("Channel", "is", "Security"), cond("EventId", "is one of", "4624|4625"), target.clone()]);
            finder.add(case, &table, "exact", "sign-ins and failed sign-ins of this account", logons)?;
            let mut items = account("UserName");
            items.extend(account("User"));
            items.push(target);
            items.push(cond("", "contains", &folder));
            finder.add(case, &table, "name", "events that name the account or its profile folder", any(items))?;
        } else if table == "mftecmd_mft" {
            let rule = any(vec![
                cond("ParentPath", "is", format!(".\\Users\\{name}")),
                cond("ParentPath", "starts with", format!(".\\Users\\{name}\\")),
            ]);
            finder.add(case, &table, "exact", "inside the account's profile folder", rule)?;
        } else {
            let cols = columns(case, &table)?;
            if cols.iter().any(|c| c == "User") {
                finder.add(case, &table, "exact", "recorded under this account", cond("User", "is", &name))?;
            } else if cols.iter().any(|c| c == "UserName") {
                finder.add(case, &table, "name", "same account name", any(account("UserName")))?;
            } else {
                let rule = any(vec![cond("", "contains", &folder), cond("", "ends with", format!("\\Users\\{name}"))]);
                finder.add(case, &table, "name", "a path inside the account's profile folder", rule)?;
            }
        }
    }
    let rule = any(vec![cond("path", "starts with", format!("Users/{name}/")), cond("path", "contains", format!("/Users/{name}/"))]);
    finder.add(case, "files", "exact", "inside the account's profile folder", rule)?;
    let rule = any(account("user_name"));
    if finder.add(case, "events", "exact", "timeline entries of this account", rule.clone())?.is_some() {
        span(case, &rule, &mut facts)?;
    }
    Ok(finder.finish("user", value, facts))
}

fn text(case: &Case, value: &str) -> Result<Profile> {
    let needle = value.trim();
    if needle.is_empty() {
        bail!("nothing to look for");
    }
    let hash = matches!(needle.len(), 32 | 40 | 64) && needle.chars().all(|c| c.is_ascii_hexdigit());
    let mut finder = Finder::new(case)?;
    let mut facts = Facts::default();
    let rule = cond("", "contains", needle);
    for source in ["files".to_string()].into_iter().chain(finder.tables.clone()) {
        let strength = if hash { "exact" } else { "name" };
        let reason = if hash { "contains this hash" } else { "contains this text" };
        finder.add(case, &source, strength, reason, rule.clone())?;
    }
    if finder.add(case, "events", "name", "contains this text", rule.clone())?.is_some() {
        span(case, &rule, &mut facts)?;
    }
    for user in &finder.users {
        facts.add("User", user);
    }
    Ok(finder.finish("value", value, facts))
}

pub fn profile(case: &Case, kind: &str, value: &str) -> Result<Profile> {
    match kind {
        "file" => file(case, value),
        "user" => user(case, value),
        "value" => text(case, value),
        _ => bail!("unknown kind: {kind} (file, user or value)"),
    }
}

/// "C:\x\Tor.EXE" -> "tor.exe"; None for entries that are not an executable.
fn program_name(text: &str, any_extension: bool) -> Option<String> {
    // Shimcache keeps packaged apps as tab separated records, not paths.
    if text.contains('\t') || text.starts_with("UEME_") {
        return None;
    }
    let name = text.trim().trim_matches('"').rsplit(['\\', '/']).next()?.to_lowercase();
    let runs = [".exe", ".com", ".scr", ".bat", ".cmd", ".msi", ".pif", ".cpl", ".ps1", ".vbs"];
    (!name.is_empty() && (any_extension || runs.iter().any(|e| name.ends_with(e)))).then_some(name)
}

pub fn programs(case: &Case) -> Result<Vec<Program>> {
    const SOURCES: [&str; 6] = ["prefetch", "userassist", "bam", "shimcache", "amcache", "srum"];
    #[derive(Default)]
    struct Seen {
        rows: [i64; 6],
        last: Option<String>,
        users: BTreeSet<String>,
    }
    let mut found: BTreeMap<String, Seen> = BTreeMap::new();
    for table in tool_tables(case)? {
        // Which source, which column names the program, and which states a run time.
        let (source, names, time): (usize, &[&str], Option<&str>) = match table.as_str() {
            "pecmd_prefetch" => (0, &["ExecutableName"], Some("LastRun")),
            "recmd_registry_userassist" => (1, &["ProgramName"], Some("LastExecuted")),
            "recmd_registry_bamdam" => (2, &["Program"], Some("ExecutionTime")),
            // The time Shimcache holds is when the file changed, not when it ran.
            "appcompatcacheparser_shimcache" => (3, &["Path"], None),
            t if t.starts_with("amcache") => (4, &["FullPath", "Name"], None),
            // SRUM stamps a row when it writes its database, not when the program ran.
            t if t.starts_with("srum") => (5, &["ExeInfo"], None),
            _ => continue,
        };
        let cols = columns(case, &table)?;
        let Some(name) = names.iter().find(|n| cols.iter().any(|c| c == *n)) else { continue };
        let time = match time.filter(|t| cols.iter().any(|c| c == t)) {
            Some(t) => format!("CAST(try_cast(CAST({} AS VARCHAR) AS TIMESTAMP) AS VARCHAR)", quote(t)),
            None => "NULL".into(),
        };
        let user = if cols.iter().any(|c| c == "User") { quote("User") } else { "NULL".into() };
        let sql = format!(
            "SELECT CAST({} AS VARCHAR), {time} AS t, CAST({user} AS VARCHAR) AS u, count(*) FROM {} GROUP BY ALL",
            quote(name), quote(&table)
        );
        let mut stmt = case.db.prepare(&sql)?;
        let mut rows = stmt.query([])?;
        while let Some(row) = rows.next()? {
            let Some(text) = row.get::<_, Option<String>>(0)? else { continue };
            let Some(program) = program_name(&text, source == 0) else { continue };
            let seen = found.entry(program).or_default();
            seen.rows[source] += row.get::<_, i64>(3)?;
            let time: Option<String> = row.get(1)?;
            if time > seen.last {
                seen.last = time;
            }
            if let Some(user) = row.get::<_, Option<String>>(2)?.filter(|u| !u.is_empty()) {
                seen.users.insert(user);
            }
        }
    }
    let mut list: Vec<Program> = found
        .into_iter()
        .map(|(name, seen)| Program {
            name,
            sources: SOURCES.iter().zip(seen.rows).filter(|(_, n)| *n > 0).map(|(s, n)| (s.to_string(), n)).collect(),
            last_run: seen.last,
            users: seen.users.into_iter().collect(),
        })
        .collect();
    list.sort_by(|a, b| b.last_run.cmp(&a.last_run).then_with(|| a.name.cmp(&b.name)));
    Ok(list)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(tag: &str) -> (std::path::PathBuf, Case) {
        let dir = std::env::temp_dir().join(format!("ah-correlate-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let case = Case::open(&dir).unwrap();
        case.db
            .execute_batch(
                r"CREATE TABLE mftecmd_mft(EntryNumber VARCHAR, SequenceNumber VARCHAR, InUse VARCHAR, ParentPath VARCHAR, FileName VARCHAR, FileSize VARCHAR, Created0x10 VARCHAR);
                INSERT INTO mftecmd_mft VALUES ('64163','2','False','.\Tor','tor.exe','10','2020-01-01 10:00:00'),
                    ('7','1','True','.\Games','Actor.exe','20','2020-01-01 10:00:00');
                CREATE TABLE lecmd_lnk(User VARCHAR, LocalPath VARCHAR, TargetMFTEntryNumber VARCHAR, TargetMFTSequenceNumber VARCHAR);
                INSERT INTO lecmd_lnk VALUES ('jim','D:\renamed.exe','0xFAA3','0x2'), ('jim','C:\Games\Actor.exe','0x7','0x1');
                CREATE TABLE pecmd_prefetch(ExecutableName VARCHAR, LastRun VARCHAR, FilesLoaded VARCHAR);
                INSERT INTO pecmd_prefetch VALUES ('TOR.EXE','2020-04-11 23:00:00','\VOLUME{1}\TOR\TOR.EXE, \VOLUME{1}\X.DLL'),
                    ('ACTOR.EXE','2020-04-12 01:00:00','\VOLUME{1}\GAMES\ACTOR.EXE');
                CREATE TABLE recmd_registry_userassist(User VARCHAR, ProgramName VARCHAR, LastExecuted VARCHAR);
                INSERT INTO recmd_registry_userassist VALUES ('jim','C:\Tor\tor.exe','2020-04-13 08:00:00'), ('jim','UEME_CTLSESSION',''), ('ann','Microsoft.Windows.Explorer','');
                CREATE TABLE recmd_registry(ValueData VARCHAR);
                INSERT INTO recmd_registry VALUES ('C:\Tor\tor.exe -f x'), ('C:\Games\Actor.exe'), ('monitor.exe');
                INSERT INTO events(id, ts_utc, event_type, user_name, path, description) VALUES
                    (1,'2020-04-11 23:00:00','Program executed',NULL,'\VOLUME{1}\TOR\TOR.EXE','\VOLUME{1}\TOR\TOR.EXE'),
                    (2,'2020-04-12 01:00:00','Program executed','jim','C:\Games\Actor.exe','C:\Games\Actor.exe');",
            )
            .unwrap();
        (dir, case)
    }

    fn count(profile: &Profile, source: &str, strength: &str) -> i64 {
        profile.links.iter().filter(|l| l.source == source && l.strength == strength).map(|l| l.count).sum()
    }

    #[test]
    fn a_file_is_followed_and_longer_names_are_left_out() {
        let (dir, case) = sample("file");
        let found = profile(&case, "file", "tor.exe").unwrap();
        for source in ["mftecmd_mft", "pecmd_prefetch", "recmd_registry_userassist", "recmd_registry", "events"] {
            assert_eq!(count(&found, source, "name"), 1, "{source}");
        }
        // The shortcut names another file but points at the same MFT record.
        assert_eq!(count(&found, "lecmd_lnk", "exact"), 1);
        assert_eq!(count(&found, "lecmd_lnk", "name"), 0);
        assert!(found.facts.iter().any(|f| f.0 == "MFT entry" && f.1 == "64163-2"));
        assert!(found.facts.iter().any(|f| f.0 == "Deleted" && f.1.contains("marked deleted")));
        for link in &found.links {
            assert_eq!(query::page(&case, &link.source, &filter_of(&link.rule), 0, 1).unwrap().total, link.count);
        }
        let by_path = profile(&case, "file", r"C:\Tor\tor.exe").unwrap();
        assert_eq!(count(&by_path, "recmd_registry_userassist", "exact"), 1);
        assert_eq!(count(&by_path, "mftecmd_mft", "exact"), 1);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn users_values_and_programs() {
        let (dir, case) = sample("user");
        let jim = profile(&case, "user", "jim").unwrap();
        assert_eq!(count(&jim, "lecmd_lnk", "exact"), 2);
        assert_eq!(count(&jim, "events", "exact"), 1);
        assert_eq!(count(&profile(&case, "value", "actor").unwrap(), "lecmd_lnk", "name"), 1);
        let list = programs(&case).unwrap();
        let names: Vec<&str> = list.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(names, ["tor.exe", "actor.exe"]);
        assert_eq!(list[0].sources, [("prefetch".to_string(), 1), ("userassist".to_string(), 1)]);
        assert_eq!(list[0].users, ["jim"]);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
