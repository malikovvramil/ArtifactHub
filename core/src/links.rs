//! What memory and a capture say, set beside what the disk says. Three tables are made from the
//! others: mem_links, one row per process; mem_remote, one row per address memory talks to; and
//! pcap_remote, one row per address of the capture.
use crate::case::Case;
use crate::ingest::{columns, quote, tool_tables};
use crate::signature;
use anyhow::Result;
use duckdb::{appender_params_from_iter, params_from_iter};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;

type Row = Vec<String>;

fn has(case: &Case, table: &str, wanted: &[&str]) -> Result<bool> {
    if !tool_tables(case)?.iter().any(|t| t == table) {
        return Ok(false);
    }
    let known = columns(case, table)?;
    Ok(wanted.iter().all(|w| known.iter().any(|k| k == w)))
}

/// The named columns of every row, empty text for no value; nothing when the table lacks them.
fn read(case: &Case, table: &str, wanted: &[&str], rest: &str, values: &[String]) -> Result<Vec<Row>> {
    if !has(case, table, wanted)? {
        return Ok(Vec::new());
    }
    // Volatility's marks for "no value" are kept in its tables and are nothing here.
    let value = |column: &str| match table.starts_with("mem_") {
        true => format!("nullif(nullif(CAST({} AS VARCHAR), 'N/A'), '-')", quote(column)),
        false => format!("CAST({} AS VARCHAR)", quote(column)),
    };
    let list: Vec<String> = wanted.iter().map(|c| format!("coalesce({}, '')", value(c))).collect();
    let mut statement = case.db.prepare(&format!("SELECT {} FROM {} {rest}", list.join(", "), quote(table)))?;
    let rows = statement.query_map(params_from_iter(values), |r| (0..wanted.len()).map(|i| r.get(i)).collect())?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn marks(count: usize) -> String {
    vec!["?"; count].join(",")
}

/// A path as both sides can be compared: no drive or volume, one kind of slash, lower case.
fn key(path: &str) -> String {
    let mut p = path.replace('/', "\\").to_lowercase();
    for prefix in ["\\??\\", "\\\\?\\"] {
        if let Some(rest) = p.strip_prefix(prefix) {
            p = rest.to_string();
        }
    }
    for root in ["\\systemroot", "%systemroot%", "%windir%"] {
        if let Some(rest) = p.strip_prefix(root) {
            p = format!("\\windows{rest}");
        }
    }
    if let Some(rest) = p.strip_prefix("\\device\\harddiskvolume") {
        p = rest.trim_start_matches(|c: char| c.is_ascii_digit()).to_string();
    }
    // "partition1/..." is how a second volume of an image is listed.
    if let Some(rest) = p.strip_prefix("partition").filter(|r| r.starts_with(|c: char| c.is_ascii_digit())) {
        p = rest.trim_start_matches(|c: char| c.is_ascii_digit()).to_string();
    }
    if p.as_bytes().get(1) == Some(&b':') {
        p = p[2..].to_string();
    }
    if !p.starts_with('\\') {
        p.insert(0, '\\');
    }
    p
}

/// The program a command line or path names. Paged-out memory reads as junk, which is refused.
fn program_path(text: &str) -> Option<String> {
    let text = text.trim();
    let cut = if let Some(rest) = text.strip_prefix('"') {
        rest.split('"').next().unwrap_or_default()
    } else {
        let lower = text.to_ascii_lowercase();
        lower.find(".exe").map_or(text, |at| &text[..at + 4])
    };
    let lower = cut.to_ascii_lowercase();
    let rooted = cut.as_bytes().get(1..3) == Some(b":\\")
        || ["\\??\\", "\\systemroot\\", "%systemroot%\\", "%windir%\\", "\\windows\\", "\\device\\"].iter().any(|r| lower.starts_with(r));
    let clean = cut.chars().all(|c| !c.is_control() && c != '\u{fffd}' && !"<>|*?\"".contains(c) || (c == '?' && lower.starts_with("\\??\\")));
    (rooted && clean && !cut.ends_with('\\')).then(|| cut.to_string())
}

const SYSTEM: [(&str, &str, &str); 10] = [
    // name, folder it runs from, parent that starts it ("" when it varies)
    ("svchost.exe", "\\windows\\system32\\", "services.exe"),
    ("services.exe", "\\windows\\system32\\", "wininit.exe"),
    ("lsass.exe", "\\windows\\system32\\", "wininit.exe"),
    ("wininit.exe", "\\windows\\system32\\", ""),
    ("winlogon.exe", "\\windows\\system32\\", ""),
    ("csrss.exe", "\\windows\\system32\\", ""),
    ("smss.exe", "\\windows\\system32\\", ""),
    ("spoolsv.exe", "\\windows\\system32\\", "services.exe"),
    ("taskhostw.exe", "\\windows\\system32\\", ""),
    ("explorer.exe", "\\windows\\", ""),
];

fn odd_folder(key: &str) -> bool {
    ["\\users\\", "\\windows\\temp\\", "\\programdata\\", "\\$recycle.bin\\", "\\perflogs\\", "\\temp\\"].iter().any(|f| key.contains(f))
}

pub(crate) fn public(address: &str) -> bool {
    match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(a)) => !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_unspecified() || a.is_broadcast() || a.is_multicast()),
        Ok(IpAddr::V6(a)) => {
            let first = a.segments()[0];
            !(a.is_loopback() || a.is_unspecified() || a.is_multicast() || first & 0xffc0 == 0xfe80 || first & 0xfe00 == 0xfc00)
        }
        Err(_) => false,
    }
}

#[derive(Default)]
struct Process {
    pid: String,
    ppid: String,
    short: String,
    name: String,
    path: Option<String>,
    command: String,
    started: String,
    ended: String,
    listed: bool,
}

fn processes(case: &Case) -> Result<Vec<Process>> {
    const WANTED: [&str; 5] = ["PID", "PPID", "ImageFileName", "CreateTime", "ExitTime"];
    let mut found: BTreeMap<(u64, String), Process> = BTreeMap::new();
    for (table, listed) in [("mem_pslist", true), ("mem_psscan", false)] {
        for r in read(case, table, &WANTED, "", &[])? {
            let Ok(pid) = r[0].parse::<u64>() else { continue };
            found.entry((pid, r[2].to_lowercase())).or_insert_with(|| Process {
                pid: r[0].clone(),
                ppid: r[1].clone(),
                short: r[2].clone(),
                name: r[2].clone(),
                started: r[3].clone(),
                ended: r[4].clone(),
                listed,
                ..Process::default()
            });
        }
    }
    let mut list: Vec<Process> = found.into_values().collect();

    // The first module of a process is its program, with the full name and path.
    let mut modules: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for r in read(case, "mem_dlllist", &["PID", "Name", "Path"], "", &[])? {
        if r[1].to_lowercase().ends_with(".exe") {
            modules.entry(r[0].clone()).or_default().push((r[1].clone(), r[2].clone()));
        }
    }
    let tree = read(case, "mem_pstree", &["PID", "Path", "Cmd"], "", &[])?;
    let lines = read(case, "mem_cmdline", &["PID", "Args"], "", &[])?;
    for p in &mut list {
        let short = p.short.to_lowercase();
        // ImageFileName is cut at 14 characters.
        let fits = |name: &str| name.to_lowercase() == short || (short.len() >= 14 && name.to_lowercase().starts_with(&short));
        if let Some((name, path)) = modules.get(&p.pid).and_then(|m| m.iter().find(|(name, _)| fits(name))) {
            p.name = name.clone();
            p.path = program_path(path);
        }
        // Ended processes keep no memory, so what is listed under their number belongs to a later one.
        if !p.ended.is_empty() {
            continue;
        }
        let names = |path: &str| path.rsplit('\\').next().is_some_and(fits);
        if let Some(line) = lines.iter().find(|r| r[0] == p.pid) {
            p.command = line[1].clone();
        }
        let tree_row = tree.iter().find(|r| r[0] == p.pid);
        if p.path.is_none() {
            p.path = tree_row.and_then(|r| program_path(&r[1]).filter(|x| names(x)));
        }
        if p.path.is_none() {
            p.path = program_path(&p.command).filter(|x| names(x));
        }
        if p.name == p.short {
            if let Some(full) = p.path.as_deref().and_then(|x| x.rsplit('\\').next()) {
                p.name = full.to_string();
            }
        }
        if program_path(&p.command).is_none() && p.command.chars().any(|c| c == '\u{fffd}' || (c as u32) > 0x2000) {
            p.command.clear();
        }
    }
    Ok(list)
}

struct OnDisk {
    path: String,
    created: String,
    modified: String,
    rewritten: bool,
}

/// What the disk has under these file names.
fn disk_files(case: &Case, names: &[String]) -> Result<HashMap<String, Vec<OnDisk>>> {
    let mut found: HashMap<String, Vec<OnDisk>> = HashMap::new();
    if names.is_empty() {
        return Ok(found);
    }
    let rest = format!("WHERE lower(FileName) IN ({}) AND lower(coalesce(IsDirectory, '')) <> 'true'", marks(names.len()));
    let wanted = ["FileName", "ParentPath", "Created0x10", "LastModified0x10", "SI<FN"];
    for r in read(case, "mftecmd_mft", &wanted, &rest, names)? {
        let folder = r[1].strip_prefix('.').unwrap_or(&r[1]);
        found.entry(r[0].to_lowercase()).or_default().push(OnDisk {
            path: key(&format!("{folder}\\{}", r[0])),
            created: r[2].clone(),
            modified: r[3].clone(),
            rewritten: r[4].eq_ignore_ascii_case("true"),
        });
    }
    Ok(found)
}

/// Services, Run keys and scheduled tasks, each as (what it is called, the command it runs).
fn autostarts(case: &Case) -> Result<Vec<(String, String)>> {
    let mut list = Vec::new();
    for r in read(case, "recmd_registry_services", &["Name", "ImagePath", "ServiceDLL"], "", &[])? {
        for command in [&r[1], &r[2]] {
            list.push((format!("service {}", r[0]), command.clone()));
        }
    }
    for r in read(case, "mem_svcscan", &["Name", "Binary (Registry)", "Dll"], "", &[])? {
        for command in [&r[1], &r[2]] {
            list.push((format!("service {}", r[0]), command.clone()));
        }
    }
    for r in read(case, "mem_run_keys", &["Name", "Data"], "", &[])? {
        list.push((format!("Run key {}", r[0]), r[1].clone()));
    }
    for r in read(case, "mem_scheduled_tasks", &["Task Name", "Action"], "", &[])? {
        list.push((format!("task {}", r[0]), r[1].clone()));
    }
    for r in read(case, "recmd_registry_taskcache", &["KeyName", "Command"], "", &[])? {
        list.push((format!("task {}", r[0]), r[1].clone()));
    }
    let run_keys = "WHERE regexp_matches(KeyPath, '(?i)\\\\CurrentVersion\\\\Run(Once)?$')";
    let has_keys = has(case, "recmd_registry", &["KeyPath"])?;
    for r in read(case, "recmd_registry", &["ValueName", "ValueData"], if has_keys { run_keys } else { "" }, &[])? {
        list.push((format!("Run key {}", r[0]), r[1].clone()));
    }
    list.retain(|(_, command)| !command.is_empty());
    Ok(list)
}

fn join(set: &BTreeSet<String>, limit: usize) -> String {
    let mut text = set.iter().take(limit).cloned().collect::<Vec<_>>().join(", ");
    if set.len() > limit {
        text.push_str(&format!(" and {} more", set.len() - limit));
    }
    text
}

fn write(case: &Case, table: &str, texts: &[&str], rows: &[(i64, Row)]) -> Result<()> {
    let columns: Vec<String> = texts.iter().map(|c| format!("{} VARCHAR", quote(c))).collect();
    case.db.execute_batch(&format!("CREATE TABLE {} (\"Score\" BIGINT, {})", quote(table), columns.join(", ")))?;
    let mut out = case.db.appender(table)?;
    for (score, row) in rows {
        let mut values: Vec<Option<String>> = vec![Some(score.to_string())];
        values.extend(row.iter().map(|v| (!v.is_empty()).then(|| v.clone())));
        out.append_row(appender_params_from_iter(values))?;
    }
    out.flush()?;
    Ok(())
}

const LINK_COLUMNS: [&str; 17] = [
    "Flags", "Process", "PID", "PPID", "Parent", "Path", "Command line", "Started", "Ended", "On disk", "Disk created",
    "Disk modified", "Prefetch", "SHA1", "Signature", "Started by", "Connections",
];

fn process_rows(case: &Case) -> Result<Vec<(i64, Row)>> {
    let list = processes(case)?;
    if list.is_empty() {
        return Ok(Vec::new());
    }
    let disk_read = has(case, "mftecmd_mft", &["FileName", "ParentPath"])?;
    let names: Vec<String> = list.iter().map(|p| p.name.to_lowercase()).filter(|n| n.contains('.')).collect::<BTreeSet<_>>().into_iter().collect();
    let files = disk_files(case, &names)?;

    let mut prefetch: HashMap<String, (i64, String)> = HashMap::new();
    for r in read(case, "pecmd_prefetch", &["ExecutableName", "RunCount", "LastRun"], "", &[])? {
        let entry = prefetch.entry(r[0].to_lowercase()).or_default();
        entry.0 += r[1].parse::<i64>().unwrap_or(0);
        entry.1 = entry.1.clone().max(r[2].clone());
    }
    let mut sha1: HashMap<String, String> = HashMap::new();
    for table in tool_tables(case)?.iter().filter(|t| t.starts_with("amcacheparser_")) {
        for r in read(case, table, &["FullPath", "SHA1"], "", &[])? {
            sha1.insert(key(&r[0]), r[1].clone());
        }
    }
    let mut signatures: HashMap<String, (String, String)> = HashMap::new();
    for r in read(case, "file_hashes", &["path", "signature", "in_hash_set"], "WHERE lower(path) LIKE '%.exe'", &[])? {
        signatures.insert(key(&r[0]), (r[1].clone(), r[2].clone()));
    }
    let starts = autostarts(case)?;
    let mut injected: HashMap<String, (usize, bool)> = HashMap::new();
    for r in read(case, "mem_malfind", &["PID", "Notes", "Hexdump"], "", &[])? {
        let entry = injected.entry(r[0].clone()).or_default();
        entry.0 += 1;
        entry.1 |= r[1].contains("MZ") || r[2].trim_start().starts_with("4d 5a");
    }
    let mut matched: HashMap<String, BTreeSet<String>> = HashMap::new();
    for r in read(case, "mem_yara", &["PID", "Rule"], "", &[])? {
        matched.entry(r[0].clone()).or_default().insert(r[1].clone());
    }
    let mut remote: HashMap<String, BTreeSet<String>> = HashMap::new();
    let mut outside: HashSet<String> = HashSet::new();
    for r in read(case, "mem_netscan", &["PID", "ForeignAddr", "ForeignPort"], "", &[])? {
        let address = r[1].as_str();
        if matches!(address, "" | "*" | "0.0.0.0" | "::" | "127.0.0.1" | "::1") {
            continue;
        }
        remote.entry(r[0].clone()).or_default().insert(format!("{address}:{}", r[2]));
        if public(address) {
            outside.insert(r[0].clone());
        }
    }

    let by_pid: HashMap<&str, &str> = list.iter().filter(|p| p.listed).map(|p| (p.pid.as_str(), p.name.as_str())).collect();
    let mut rows = Vec::new();
    for p in &list {
        let name = p.name.to_lowercase();
        let parent = by_pid.get(p.ppid.as_str()).copied().unwrap_or_default();
        let path_key = p.path.as_deref().map(key);
        let same_name = files.get(&name);
        let exact = same_name.and_then(|f| path_key.as_ref().and_then(|k| f.iter().find(|x| &x.path == k)));
        let running = p.ended.is_empty();
        let mut flags: Vec<(i64, String)> = Vec::new();

        match injected.get(&p.pid).filter(|_| running) {
            Some((count, true)) => flags.push((50, format!("a program image in memory it did not load ({count} regions, MZ header)"))),
            Some((count, false)) => flags.push((10, format!("writable and executable memory ({count} regions)"))),
            None => {}
        }
        if let Some(rules) = matched.get(&p.pid).filter(|_| running) {
            flags.push((70, format!("its memory matches the rule {}", rules.iter().cloned().collect::<Vec<_>>().join(", "))));
        }
        if !p.listed && running && has(case, "mem_pslist", &["PID"])? {
            flags.push((30, "only found by scanning: hidden, or already gone".into()));
        }
        if let Some(k) = &path_key {
            if odd_folder(k) {
                flags.push((25, "runs from a folder programs seldom run from".into()));
            }
            if disk_read && exact.is_none() {
                flags.push((35, "its file is not on the disk".into()));
            }
        }
        if let Some((_, folder, expected)) = SYSTEM.iter().find(|s| s.0 == name) {
            if path_key.as_ref().is_some_and(|k| k != &format!("{folder}{name}") && !k.starts_with("\\windows\\syswow64\\")) {
                flags.push((60, "a Windows program name in the wrong folder".into()));
            }
            if !expected.is_empty() && !parent.is_empty() && !parent.eq_ignore_ascii_case(expected) {
                flags.push((40, format!("started by {parent}, not by {expected}")));
            }
        }
        if exact.is_some_and(|f| f.rewritten) && path_key.as_ref().is_some_and(|k| odd_folder(k)) {
            flags.push((15, "its file times look set by hand".into()));
        }
        let signature = path_key.as_ref().and_then(|k| signatures.get(k));
        // Windows' own files are signed through catalogs of their build, which this computer may not
        // have, so there only a signature that is broken counts.
        if let (Some(k), Some((status, set))) = (&path_key, signature) {
            let broken = [signature::CHANGED, signature::BLOCKED, signature::PADDED].contains(&status.as_str());
            let missing = !status.starts_with("valid") && !status.starts_with("not checked") && !k.starts_with("\\windows\\");
            if broken || (missing && set.is_empty()) {
                flags.push((20, format!("file signature: {status}")));
            }
        }
        if outside.contains(&p.pid) && !flags.is_empty() {
            flags.push((15, "talks to an address outside the local network".into()));
        }
        flags.sort_by_key(|f| std::cmp::Reverse(f.0));

        let on_disk = if !disk_read {
            "no disk analysed".to_string()
        } else if exact.is_some() {
            "yes".into()
        } else if path_key.is_some() {
            "not found".into()
        } else if same_name.is_some() {
            format!("a file of this name: {}", join(&same_name.into_iter().flatten().map(|f| f.path.clone()).collect(), 3))
        } else {
            String::new()
        };
        let by: BTreeSet<String> = starts
            .iter()
            .filter(|(_, command)| match &path_key {
                // A service host runs many services: naming it says nothing about this process.
                Some(k) => !SYSTEM.iter().any(|s| s.0 == name) && key(command.trim_start_matches('"')).starts_with(k.as_str()),
                None => false,
            })
            .map(|(label, _)| label.clone())
            .collect();
        let ran = prefetch.get(&name).map(|(count, last)| format!("{count} runs, last {}", last.get(..19).unwrap_or(last))).unwrap_or_default();
        let signed = signature.map(|(status, set)| if set.is_empty() { status.clone() } else { format!("{status}; known file ({set})") });
        rows.push((
            flags.iter().map(|f| f.0).sum::<i64>(),
            vec![
                flags.iter().map(|f| f.1.as_str()).collect::<Vec<_>>().join("; "),
                p.name.clone(),
                p.pid.clone(),
                p.ppid.clone(),
                parent.to_string(),
                p.path.clone().unwrap_or_default(),
                p.command.clone(),
                p.started.clone(),
                p.ended.clone(),
                on_disk,
                exact.map(|f| f.created.clone()).unwrap_or_default(),
                exact.map(|f| f.modified.clone()).unwrap_or_default(),
                ran,
                path_key.as_ref().and_then(|k| sha1.get(k)).cloned().unwrap_or_default(),
                signed.unwrap_or_default(),
                join(&by, 4),
                remote.get(&p.pid).map(|r| join(r, 6)).unwrap_or_default(),
            ],
        ));
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    Ok(rows)
}

const REMOTE_COLUMNS: [&str; 7] = ["Address", "Kind", "Processes", "Ports", "In event logs", "First in logs", "Last in logs"];

/// An address as every source can be compared: parsed, and IPv4 written as IPv4.
fn address(text: &str) -> Option<IpAddr> {
    text.trim().parse::<IpAddr>().ok().map(|a| a.to_canonical())
}

fn kind(ip: IpAddr) -> String {
    if public(&ip.to_string()) { "outside".into() } else { "local network".into() }
}

#[derive(Default)]
struct Mentions {
    count: i64,
    kinds: BTreeMap<String, i64>,
    first: String,
    last: String,
}

impl Mentions {
    /// "3: Security 4624 x2, System 7045 x1"; past five kinds, the most frequent ones.
    fn summary(&self) -> String {
        if self.count == 0 {
            return String::new();
        }
        let mut kinds: Vec<(&String, &i64)> = self.kinds.iter().collect();
        kinds.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let listed: BTreeSet<String> = kinds.iter().take(5).map(|(kind, n)| format!("{kind} x{n}")).collect();
        let more = if kinds.len() > 5 { format!(" and {} more", kinds.len() - 5) } else { String::new() };
        format!("{}: {}{more}", self.count, join(&listed, 5))
    }
}

/// Which of `wanted` the event logs name: in how many records, of which kinds, first and last.
fn log_mentions(case: &Case, wanted: &HashSet<IpAddr>) -> Result<HashMap<IpAddr, Mentions>> {
    const TEXT: [&str; 8] = ["RemoteHost", "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4", "PayloadData5", "PayloadData6", "ExecutableInfo"];
    let mut found: HashMap<IpAddr, Mentions> = HashMap::new();
    if wanted.is_empty() || !has(case, "evtxecmd_evtx", &["TimeCreated", "EventId", "Channel"])? || !has(case, "evtxecmd_evtx", &TEXT)? {
        return Ok(found);
    }
    // One pass takes every run of characters shaped like an address; whole runs, so that a longer
    // address does not count as the shorter one inside it.
    let sql = format!(
        r"SELECT token, kind, count(*), coalesce(CAST(min(t) AS VARCHAR), ''), coalesce(CAST(max(t) AS VARCHAR), '')
          FROM (SELECT kind, t, unnest(list_distinct(list_concat(
                  regexp_extract_all(text, '[0-9]+(\.[0-9]+){{3,}}'),
                  regexp_extract_all(text, '[0-9A-Fa-f]*(:[0-9A-Fa-f]*){{2,}}')))) AS token
                FROM (SELECT concat(Channel, ' ', EventId) AS kind, TimeCreated AS t,
                        regexp_replace(concat_ws(' ', {}), '::[fF]{{4}}:', ' ', 'g') AS text
                      FROM evtxecmd_evtx))
          GROUP BY 1, 2",
        TEXT.join(", ")
    );
    let mut statement = case.db.prepare(&sql)?;
    let mut rows = statement.query([])?;
    while let Some(r) = rows.next()? {
        let token: String = r.get(0)?;
        // "Address:fe80::1" leaves one colon in front.
        let cut = token.strip_prefix(':').filter(|t| !t.starts_with(':')).unwrap_or(&token);
        let Some(ip) = address(cut).filter(|ip| wanted.contains(ip)) else { continue };
        let (kind, n, from, to): (String, i64, String, String) = (r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
        let entry = found.entry(ip).or_default();
        entry.count += n;
        *entry.kinds.entry(kind).or_default() += n;
        if entry.first.is_empty() || (!from.is_empty() && from < entry.first) {
            entry.first = from;
        }
        if to > entry.last {
            entry.last = to;
        }
    }
    Ok(found)
}

/// Addresses that are no one particular other computer.
fn nobody(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || matches!(ip, IpAddr::V4(a) if a.is_broadcast())
}

/// The sockets of memory: the computer's own addresses, and for each other one who talked to it.
struct Sockets {
    own: HashSet<IpAddr>,
    remote: BTreeMap<IpAddr, (BTreeSet<String>, BTreeSet<String>)>,
}

fn sockets(case: &Case) -> Result<Sockets> {
    let rows = read(case, "mem_netscan", &["LocalAddr", "ForeignAddr", "ForeignPort", "PID", "Owner", "State"], "", &[])?;
    let own: HashSet<IpAddr> = rows.iter().filter_map(|r| address(&r[0])).filter(|a| !a.is_unspecified()).collect();
    let mut remote: BTreeMap<IpAddr, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for r in &rows {
        let Some(ip) = address(&r[1]) else { continue };
        if nobody(ip) || own.contains(&ip) {
            continue;
        }
        let entry = remote.entry(ip).or_default();
        match (r[4].as_str(), r[3].as_str()) {
            ("", "") => {}
            ("", pid) => drop(entry.0.insert(format!("PID {pid}"))),
            (owner, pid) => drop(entry.0.insert(format!("{owner} ({pid})"))),
        }
        entry.1.insert(r[2].clone());
    }
    Ok(Sockets { own, remote })
}

fn remote_rows(case: &Case) -> Result<Vec<(i64, Row)>> {
    let seen = sockets(case)?.remote;
    let logs = log_mentions(case, &seen.keys().copied().collect())?;
    let mut rows = Vec::new();
    for (ip, (processes, ports)) in seen {
        let mentions = logs.get(&ip);
        rows.push((
            i64::from(public(&ip.to_string())) * 2 + i64::from(mentions.is_some()),
            vec![
                ip.to_string(),
                kind(ip),
                join(&processes, 6),
                join(&ports, 8),
                mentions.map(Mentions::summary).unwrap_or_default(),
                mentions.map(|m| m.first.clone()).unwrap_or_default(),
                mentions.map(|m| m.last.clone()).unwrap_or_default(),
            ],
        ));
    }
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    Ok(rows)
}

const CAPTURE_COLUMNS: [&str; 16] = [
    "Address", "Kind", "Names", "Ports", "Conversations", "Packets", "Bytes to it", "Bytes from it", "First seen", "Last seen",
    "In memory", "In event logs", "First in logs", "Last in logs", "Regularity", "Processes in capture",
];

#[derive(Default)]
struct Peer {
    names: BTreeSet<String>,
    ports: BTreeSet<String>,
    conversations: i64,
    packets: i64,
    to: i64,
    from: i64,
    first: String,
    last: String,
    /// When each conversation to it began, in seconds.
    opened: Vec<f64>,
    /// The processes the capture says talked with it, as "name (PID)".
    ran: BTreeSet<String>,
}

/// "every 60 s (12 times)" when most of the gaps between conversations are alike, which is how
/// a program calling home on a timer looks. Ordinary software does it too.
fn regularity(starts: &mut [f64]) -> Option<String> {
    starts.sort_by(f64::total_cmp);
    // Conversations opened together are one call.
    let mut calls: Vec<f64> = Vec::new();
    for &at in starts.iter() {
        if calls.last().is_none_or(|&last| at - last >= 2.0) {
            calls.push(at);
        }
    }
    if calls.len() < 6 {
        return None;
    }
    let mut gaps: Vec<f64> = calls.windows(2).map(|w| w[1] - w[0]).collect();
    gaps.sort_by(f64::total_cmp);
    let usual = gaps[gaps.len() / 2];
    let alike = gaps.iter().filter(|&&g| (g - usual).abs() <= usual * 0.2).count();
    (alike * 4 >= gaps.len() * 3).then(|| format!("every {usual:.0} s ({} times)", calls.len()))
}

/// "2023-11-14 22:13:20.5" as seconds, for measuring gaps.
fn seconds(time: &str) -> Option<f64> {
    let at = crate::evidence::parse_time(Some(&time.to_string()))?;
    Some(at.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs_f64())
}

/// Every address of the capture but the computer memory was taken from, beside memory and the logs.
fn capture_rows(case: &Case) -> Result<Vec<(i64, Row)>> {
    let wanted = [
        "Source", "Destination", "DestinationPort", "Protocol", "Packets", "BytesSent", "BytesReceived", "Start", "End", "Names", "PID", "Process",
    ];
    let conversations = read(case, "pcap_conversations", &wanted, "", &[])?;
    if conversations.is_empty() {
        return Ok(Vec::new());
    }
    let memory = sockets(case)?;
    let mut peers: BTreeMap<IpAddr, Peer> = BTreeMap::new();
    for r in &conversations {
        let number = |i: usize| r[i].parse::<i64>().unwrap_or(0);
        let port = if r[2].is_empty() { r[3].to_lowercase() } else { format!("{}/{}", r[3].to_lowercase(), r[2]) };
        // Both ends: the address, what was sent to it, and what it sent.
        for (end, to, from) in [(0, number(6), number(5)), (1, number(5), number(6))] {
            let Some(ip) = address(&r[end]).filter(|a| !nobody(*a) && !memory.own.contains(a)) else { continue };
            let peer = peers.entry(ip).or_default();
            peer.ports.insert(port.clone());
            peer.conversations += 1;
            peer.packets += number(4);
            peer.to += to;
            peer.from += from;
            if peer.first.is_empty() || r[7] < peer.first {
                peer.first = r[7].clone();
            }
            if r[8] > peer.last {
                peer.last = r[8].clone();
            }
            if end == 1 {
                peer.opened.extend(seconds(&r[7]));
                // A conversation is one process's as a rule; where several had it, all are said.
                if !r[10].is_empty() {
                    let name = if r[11].is_empty() { "PID" } else { &r[11] };
                    peer.ran.insert(format!("{name} ({})", r[10]));
                }
                peer.names.extend(r[9].split(", ").filter(|n| !n.is_empty() && !n.starts_with('(')).map(String::from));
            }
        }
    }
    let logs = log_mentions(case, &peers.keys().copied().collect())?;
    let mut rows = Vec::new();
    for (ip, mut peer) in peers {
        let regular = regularity(&mut peer.opened);
        let mentions = logs.get(&ip);
        let processes = memory.remote.get(&ip).map(|(p, _)| {
            if p.is_empty() { "a socket with no process".to_string() } else { join(p, 6) }
        });
        // What memory or the logs also name comes first, then what is outside.
        let score = i64::from(processes.is_some()) * 4 + i64::from(mentions.is_some()) * 2 + i64::from(public(&ip.to_string()))
            + i64::from(regular.is_some() && public(&ip.to_string()));
        rows.push((
            score,
            vec![
                ip.to_string(),
                kind(ip),
                join(&peer.names, 6),
                join(&peer.ports, 8),
                peer.conversations.to_string(),
                peer.packets.to_string(),
                peer.to.to_string(),
                peer.from.to_string(),
                peer.first,
                peer.last,
                processes.unwrap_or_default(),
                mentions.map(Mentions::summary).unwrap_or_default(),
                mentions.map(|m| m.first.clone()).unwrap_or_default(),
                mentions.map(|m| m.last.clone()).unwrap_or_default(),
                regular.unwrap_or_default(),
                join(&peer.ran, 6),
            ],
        ));
    }
    let bytes = |row: &Row| row[6].parse::<i64>().unwrap_or(0) + row[7].parse::<i64>().unwrap_or(0);
    rows.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| bytes(&b.1).cmp(&bytes(&a.1))));
    Ok(rows)
}

const TALKER_COLUMNS: [&str; 9] =
    ["Connections", "Source", "Destination", "DestinationPort", "Protocol", "Bytes sent", "Bytes received", "First", "Last"];

/// Who connects to what, the most connections first: one row for each source, destination and port.
fn talker_rows(case: &Case) -> Result<Vec<(i64, Row)>> {
    let wanted = ["Source", "Destination", "DestinationPort", "Protocol", "BytesSent", "BytesReceived", "Start", "End"];
    #[derive(Default)]
    struct Talk {
        connections: i64,
        sent: i64,
        received: i64,
        first: String,
        last: String,
    }
    let mut talks: BTreeMap<[String; 4], Talk> = BTreeMap::new();
    for r in read(case, "pcap_conversations", &wanted, "", &[])? {
        let number = |i: usize| r[i].parse::<i64>().unwrap_or(0);
        let talk = talks.entry([r[0].clone(), r[1].clone(), r[2].clone(), r[3].clone()]).or_default();
        talk.connections += 1;
        talk.sent += number(4);
        talk.received += number(5);
        if talk.first.is_empty() || r[6] < talk.first {
            talk.first = r[6].clone();
        }
        if r[7] > talk.last {
            talk.last = r[7].clone();
        }
    }
    let mut rows: Vec<(i64, Row)> = talks
        .into_iter()
        .map(|([source, destination, port, protocol], t)| {
            let row = vec![
                t.connections.to_string(), source, destination, port, protocol,
                t.sent.to_string(), t.received.to_string(), t.first, t.last,
            ];
            (t.connections, row)
        })
        .collect();
    rows.sort_by_key(|r| std::cmp::Reverse(r.0));
    Ok(rows)
}

/// Make the tables again from what the case holds now.
pub fn build(case: &Case) -> Result<()> {
    case.db.execute_batch("DROP TABLE IF EXISTS mem_links; DROP TABLE IF EXISTS mem_remote; DROP TABLE IF EXISTS pcap_remote; DROP TABLE IF EXISTS pcap_talkers;")?;
    let processes = process_rows(case)?;
    if !processes.is_empty() {
        write(case, "mem_links", &LINK_COLUMNS, &processes)?;
    }
    let remote = remote_rows(case)?;
    if !remote.is_empty() {
        write(case, "mem_remote", &REMOTE_COLUMNS, &remote)?;
    }
    let captured = capture_rows(case)?;
    if !captured.is_empty() {
        write(case, "pcap_remote", &CAPTURE_COLUMNS, &captured)?;
    }
    let talkers = talker_rows(case)?;
    if !talkers.is_empty() {
        write(case, "pcap_talkers", &TALKER_COLUMNS, &talkers)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_compare_across_memory_and_disk() {
        assert_eq!(key(r"C:\Windows\System32\svchost.exe"), r"\windows\system32\svchost.exe");
        assert_eq!(key(r"\SystemRoot\System32\smss.exe"), r"\windows\system32\smss.exe");
        assert_eq!(key("Partition2/Windows/a.exe"), r"\windows\a.exe");
        assert_eq!(program_path(r#""C:\Program Files\a b\x.exe" -k run"#).unwrap(), r"C:\Program Files\a b\x.exe");
        assert_eq!(program_path(r"C:\Windows\system32\svchost.exe -k DcomLaunch").unwrap(), r"C:\Windows\system32\svchost.exe");
        assert!(program_path("䛶\u{fffd}쎋").is_none());
        assert!(program_path("-").is_none());
        assert!(public("8.8.8.8") && !public("10.42.85.10") && !public("fe80::1") && !public("::1"));
    }

    #[test]
    fn a_capture_address_is_set_beside_memory_and_the_logs() {
        let dir = std::env::temp_dir().join(format!("ah-links-capture-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(
            r#"CREATE TABLE pcap_conversations("Source" VARCHAR, "Destination" VARCHAR, DestinationPort VARCHAR, Protocol VARCHAR,
                 Packets VARCHAR, BytesSent VARCHAR, BytesReceived VARCHAR, "Start" VARCHAR, "End" VARCHAR, Names VARCHAR, PID VARCHAR,
                 Process VARCHAR);
               INSERT INTO pcap_conversations VALUES
                 ('10.0.0.5', '203.0.113.7', '80', 'TCP', '8', '100', '900', '2023-11-14 22:13:20', '2023-11-14 22:13:21', 'a.example, b.example', '900', 'thing.exe'),
                 ('10.0.0.5', '203.0.113.7', '443', 'TCP', '4', '10', '20', '2023-11-14 22:13:19', '2023-11-14 22:13:25', NULL, '', ''),
                 ('10.0.0.5', '198.51.100.9', '53', 'UDP', '2', '50', '60', '2023-11-14 22:13:22', '2023-11-14 22:13:22', NULL, '', ''),
                 ('10.0.0.5', '239.255.255.250', '1900', 'UDP', '1', '90', '0', '2023-11-14 22:13:22', '2023-11-14 22:13:22', NULL, '', '');
               CREATE TABLE mem_netscan(LocalAddr VARCHAR, ForeignAddr VARCHAR, ForeignPort VARCHAR, PID VARCHAR, Owner VARCHAR, State VARCHAR);
               INSERT INTO mem_netscan VALUES ('10.0.0.5', '203.0.113.7', '80', '900', 'thing.exe', 'CLOSED');
               CREATE TABLE evtxecmd_evtx(TimeCreated VARCHAR, EventId VARCHAR, Channel VARCHAR, RemoteHost VARCHAR, PayloadData1 VARCHAR,
                 PayloadData2 VARCHAR, PayloadData3 VARCHAR, PayloadData4 VARCHAR, PayloadData5 VARCHAR, PayloadData6 VARCHAR, ExecutableInfo VARCHAR);
               INSERT INTO evtxecmd_evtx VALUES
                 ('2023-11-14 22:00:00', '4624', 'Security', '- (::ffff:203.0.113.7)', NULL, NULL, NULL, NULL, NULL, NULL, NULL),
                 ('2023-11-14 23:00:00', '4624', 'Security', NULL, 'Address: 203.0.113.7:49700', 'again 203.0.113.7', NULL, NULL, NULL, NULL, NULL),
                 ('2023-11-14 21:00:00', '3', 'Sysmon', NULL, 'not 203.0.113.70 nor 1203.0.113.7', NULL, NULL, NULL, NULL, NULL, NULL);"#,
        ).unwrap();
        build(&case).unwrap();
        let row = |address: &str| -> Vec<String> {
            read(&case, "pcap_remote", &CAPTURE_COLUMNS, "WHERE Address = ?", &[address.to_string()]).unwrap().remove(0)
        };
        assert_eq!(row("203.0.113.7"), [
            "203.0.113.7", "outside", "a.example, b.example", "tcp/443, tcp/80", "2", "12", "110", "920",
            "2023-11-14 22:13:19", "2023-11-14 22:13:25", "thing.exe (900)", "2: Security 4624 x2", "2023-11-14 22:00:00", "2023-11-14 23:00:00", "", "thing.exe (900)",
        ]);
        assert_eq!(row("198.51.100.9")[10..12], ["", ""]);
        // The computer memory was taken from and group addresses are no remote address.
        let listed: i64 = case.db.query_row("SELECT count(*) FROM pcap_remote", [], |r| r.get(0)).unwrap();
        assert_eq!(listed, 2);
        let memory: String = case.db.query_row("SELECT \"In event logs\" FROM mem_remote", [], |r| r.get(0)).unwrap();
        assert_eq!(memory, "2: Security 4624 x2");
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn calls_on_a_timer_are_noticed() {
        let mut timer: Vec<f64> = (0..8).map(|i| f64::from(i) * 60.0 + f64::from(i % 3)).collect();
        assert_eq!(regularity(&mut timer).unwrap(), "every 61 s (8 times)");
        assert!(regularity(&mut [0.0, 5.0, 90.0, 95.0, 400.0, 1000.0, 1001.0]).is_none());
        assert!(regularity(&mut [0.0, 60.0, 120.0]).is_none());
    }

    #[test]
    fn a_process_is_set_beside_the_disk_and_the_logs() {
        let dir = std::env::temp_dir().join(format!("ah-links-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(
            r#"CREATE TABLE mem_pslist(PID VARCHAR, PPID VARCHAR, ImageFileName VARCHAR, CreateTime VARCHAR, ExitTime VARCHAR);
               INSERT INTO mem_pslist VALUES ('500', '4', 'wininit.exe', '2020-01-01 00:00:00', '-'), ('900', '500', 'svchost.exe', '2020-01-01 00:00:01', 'N/A');
               CREATE TABLE mem_cmdline(PID VARCHAR, Args VARCHAR);
               INSERT INTO mem_cmdline VALUES ('900', 'C:\Users\x\svchost.exe');
               CREATE TABLE mftecmd_mft(FileName VARCHAR, ParentPath VARCHAR, IsDirectory VARCHAR, Created0x10 VARCHAR, LastModified0x10 VARCHAR, "SI<FN" VARCHAR);
               INSERT INTO mftecmd_mft VALUES ('svchost.exe', '.\Windows\System32', 'False', '2019-01-01', '2019-01-01', 'False');
               CREATE TABLE mem_netscan(LocalAddr VARCHAR, ForeignAddr VARCHAR, ForeignPort VARCHAR, PID VARCHAR, Owner VARCHAR, State VARCHAR);
               INSERT INTO mem_netscan VALUES ('10.0.0.5', '8.8.8.8', '443', '900', 'svchost.exe', 'ESTABLISHED');"#,
        ).unwrap();
        build(&case).unwrap();
        let worst: (String, String, String) = case.db.query_row(
            "SELECT Process, Flags, \"On disk\" FROM mem_links ORDER BY Score DESC LIMIT 1", [], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!((worst.0.as_str(), worst.2.as_str()), ("svchost.exe", "not found"));
        for part in ["wrong folder", "started by wininit.exe", "not on the disk", "outside the local network"] {
            assert!(worst.1.contains(part), "{part}: {}", worst.1);
        }
        let address: String = case.db.query_row("SELECT Address FROM mem_remote", [], |r| r.get(0)).unwrap();
        assert_eq!(address, "8.8.8.8");
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
