//! What memory says, set beside what the disk says. Two tables are made from the others:
//! mem_links, one row per process, and mem_remote, one row per outside address.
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
    let list: Vec<String> = wanted.iter().map(|c| format!("coalesce(CAST({} AS VARCHAR), '')", quote(c))).collect();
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

fn public(address: &str) -> bool {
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
        flags.sort_by(|a, b| b.0.cmp(&a.0));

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
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(rows)
}

const REMOTE_COLUMNS: [&str; 7] = ["Address", "Kind", "Processes", "Ports", "In event logs", "First in logs", "Last in logs"];

fn remote_rows(case: &Case) -> Result<Vec<(i64, Row)>> {
    let sockets = read(case, "mem_netscan", &["LocalAddr", "ForeignAddr", "ForeignPort", "PID", "Owner", "State"], "", &[])?;
    let own: HashSet<&str> = sockets.iter().map(|r| r[0].as_str()).collect();
    let mut seen: BTreeMap<&str, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    for r in &sockets {
        let address = r[1].as_str();
        let Ok(ip) = address.parse::<IpAddr>() else { continue };
        if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() || own.contains(address) {
            continue;
        }
        let entry = seen.entry(address).or_default();
        match (r[4].as_str(), r[3].as_str()) {
            ("", "") => {}
            ("", pid) => drop(entry.0.insert(format!("PID {pid}"))),
            (owner, pid) => drop(entry.0.insert(format!("{owner} ({pid})"))),
        }
        entry.1.insert(r[2].clone());
    }
    const TEXT: [&str; 8] = ["RemoteHost", "PayloadData1", "PayloadData2", "PayloadData3", "PayloadData4", "PayloadData5", "PayloadData6", "ExecutableInfo"];
    let logs = has(case, "evtxecmd_evtx", &["TimeCreated", "EventId", "Channel"])? && has(case, "evtxecmd_evtx", &TEXT)?;
    let mut rows = Vec::new();
    for (address, (processes, ports)) in seen {
        let (mut count, mut first, mut last, mut kinds) = (0i64, String::new(), String::new(), BTreeSet::new());
        if logs {
            // The address alone, not as the start of a longer one.
            let exact = format!("(^|[^0-9A-Fa-f.:]){}($|[^0-9A-Fa-f.])", regex::escape(address));
            let tests: Vec<String> = TEXT.iter().map(|c| format!("(contains({c}, ?) AND regexp_matches({c}, ?))")).collect();
            let values: Vec<String> = TEXT.iter().flat_map(|_| [address.to_string(), exact.clone()]).collect();
            let mut statement = case.db.prepare(&format!(
                "SELECT concat(Channel, ' ', EventId), count(*), CAST(min(TimeCreated) AS VARCHAR), CAST(max(TimeCreated) AS VARCHAR)
                 FROM evtxecmd_evtx WHERE {} GROUP BY 1 ORDER BY 2 DESC",
                tests.join(" OR ")
            ))?;
            let mut found = statement.query(params_from_iter(&values))?;
            while let Some(r) = found.next()? {
                let (kind, n): (String, i64) = (r.get(0)?, r.get(1)?);
                let (from, to): (String, String) = (r.get(2)?, r.get(3)?);
                count += n;
                if first.is_empty() || from < first {
                    first = from;
                }
                last = last.max(to);
                kinds.insert(format!("{kind} x{n}"));
            }
        }
        let outside = public(address);
        let in_logs = if count == 0 { String::new() } else { format!("{count}: {}", join(&kinds, 5)) };
        rows.push((
            i64::from(outside) * 2 + i64::from(count > 0),
            vec![
                address.to_string(),
                if outside { "outside".into() } else { "local network".into() },
                join(&processes, 6),
                join(&ports, 8),
                in_logs,
                first,
                last,
            ],
        ));
    }
    rows.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(rows)
}

/// Make both tables again from what the case holds now.
pub fn build(case: &Case) -> Result<()> {
    case.db.execute_batch("DROP TABLE IF EXISTS mem_links; DROP TABLE IF EXISTS mem_remote;")?;
    let processes = process_rows(case)?;
    if !processes.is_empty() {
        write(case, "mem_links", &LINK_COLUMNS, &processes)?;
    }
    let remote = remote_rows(case)?;
    if !remote.is_empty() {
        write(case, "mem_remote", &REMOTE_COLUMNS, &remote)?;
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
    fn a_process_is_set_beside_the_disk_and_the_logs() {
        let dir = std::env::temp_dir().join(format!("ah-links-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(
            r#"CREATE TABLE mem_pslist(PID VARCHAR, PPID VARCHAR, ImageFileName VARCHAR, CreateTime VARCHAR, ExitTime VARCHAR);
               INSERT INTO mem_pslist VALUES ('500', '4', 'wininit.exe', '2020-01-01 00:00:00', NULL), ('900', '500', 'svchost.exe', '2020-01-01 00:00:01', NULL);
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
