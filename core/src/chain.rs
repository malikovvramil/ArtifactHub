//! The execution chain as the disk tells it, and encoded PowerShell command lines made readable.
//! Two tables are made from the tool results: `execution_chain` (Run box entries, PowerShell
//! engine starts and stops, Prefetch run times, logged encoded commands) and `decoded_commands`
//! (every encoded command line found, wherever it was). Nothing decoded is ever run.
use crate::case::Case;
use crate::ingest::{columns, tool_tables};
use anyhow::Result;
use duckdb::appender_params_from_iter;
use std::collections::VecDeque;

const CHAIN: &str = "execution_chain";
const DECODED: &str = "decoded_commands";

/// Evidence is hostile: every text, layer and table has a limit.
const INPUT: usize = 1 << 20;
const KEPT: usize = 64 * 1024;
const DEPTH: usize = 5;
const RESULTS: usize = 8;
const ROWS: usize = 200_000;

fn cut(text: &str, limit: usize) -> &str {
    if text.len() <= limit {
        return text;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

fn capped(text: &str) -> String {
    let kept = cut(text, KEPT);
    if kept.len() == text.len() { kept.to_string() } else { format!("{kept} (cut)") }
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let (mut out, mut held, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        held = (held << 6 | u32::from(value)) & 0xffff;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((held >> bits) as u8);
        }
    }
    Some(out)
}

/// The script behind one value, when it reads as UTF-16 text rather than as chance bytes.
fn script(value: &str) -> Option<String> {
    if value.len() < 8 {
        return None;
    }
    let bytes = base64(value)?;
    if bytes.len() < 4 || bytes.len() % 2 != 0 {
        return None;
    }
    let units = bytes.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
    let text: String = char::decode_utf16(units).map(|c| c.unwrap_or('.')).collect();
    let plain = text.chars().filter(|c| c.is_ascii_graphic() || c.is_ascii_whitespace()).count();
    (plain * 2 >= text.chars().count()).then_some(text)
}

/// PowerShell takes any beginning of "EncodedCommand", "ec", and several kinds of dash.
fn encoded_flag(word: &str) -> bool {
    let word = word.trim_start_matches(['"', '\'']);
    let Some(rest) = word.strip_prefix(['-', '/', '\u{2013}', '\u{2014}', '\u{2015}']) else { return false };
    // cmd and PowerShell drop these, so they are used to hide the word.
    let flag: String = rest.chars().filter(|c| !matches!(c, '^' | '`' | '"' | '\'')).take(20).collect::<String>().to_ascii_lowercase();
    flag == "ec" || (!flag.is_empty() && "encodedcommand".starts_with(&flag))
}

/// The scripts of the encoded commands written in `text`, one level deep.
fn one_level(text: &str) -> Vec<String> {
    let mut words = cut(text, INPUT).split(|c: char| c.is_whitespace() || c == '\0').filter(|w| !w.is_empty()).peekable();
    let mut found = Vec::new();
    while let Some(word) = words.next() {
        if found.len() >= RESULTS || !encoded_flag(word) {
            continue;
        }
        let Some(next) = words.peek() else { break };
        // RunMRU ends what was typed with "\1".
        let next = next.trim_end_matches("\\1").trim_matches(['"', '\'', '(', ')', ';', ',', '|', '&', '^', '`']);
        found.extend(script(next));
    }
    found
}

/// Every decoded layer of the encoded commands in `text`, with how deep each one was (1 = outermost).
pub fn decode_layers(text: &str) -> Vec<(usize, String)> {
    let mut queue: VecDeque<(usize, String)> = one_level(text).into_iter().map(|s| (1, s)).collect();
    let mut found = Vec::new();
    while let Some((depth, script)) = queue.pop_front() {
        if depth < DEPTH {
            queue.extend(one_level(&script).into_iter().map(|s| (depth + 1, s)));
        }
        found.push((depth, capped(&script)));
        if found.len() >= RESULTS {
            break;
        }
    }
    found
}

fn joined(layers: &[(usize, String)]) -> String {
    let mut out = String::new();
    for (depth, script) in layers {
        if !out.is_empty() {
            out.push_str(&format!("\n[layer {depth}] "));
        }
        out.push_str(script);
    }
    out
}

/// The script of "powershell -EncodedCommand <base64>", with any encoded command inside it.
pub fn decoded_command(line: &str) -> Option<String> {
    let layers = decode_layers(line);
    (!layers.is_empty()).then(|| joined(&layers))
}

/// Without the "\VOLUME{...}" or "\Device\HarddiskVolumeN" in front.
pub fn short_path(path: &str) -> &str {
    let upper = path.to_ascii_uppercase();
    if upper.starts_with("\\VOLUME{") {
        return path.find('}').map_or(path, |at| &path[at + 1..]);
    }
    if upper.starts_with("\\DEVICE\\HARDDISKVOLUME") {
        let rest = &path["\\DEVICE\\HARDDISKVOLUME".len()..];
        return rest.trim_start_matches(|c: char| c.is_ascii_digit());
    }
    path
}

/// "32-bit", "64-bit" or "" when the folder does not say. System32 counts as 64-bit only on a
/// system that also has SysWOW64.
pub fn arch_of(path: &str, wow: bool) -> &'static str {
    let lower = path.replace('/', "\\").to_ascii_lowercase();
    if lower.contains("\\syswow64\\") || lower.contains("\\program files (x86)\\") {
        "32-bit"
    } else if wow && (lower.contains("\\windows\\system32\\") || lower.contains("\\windows\\sysnative\\") || lower.contains("\\program files\\")) {
        "64-bit"
    } else {
        ""
    }
}

/// The program's own path among the files a Prefetch entry loaded. Prefetch keeps only the
/// first 29 characters of the name.
pub fn prefetch_path<'a>(executable: &str, files_loaded: &'a str) -> Option<&'a str> {
    let wanted = executable.to_uppercase();
    files_loaded.split(", ").map(str::trim).find(|path| {
        let name = path.rsplit('\\').next().unwrap_or("").to_uppercase();
        !wanted.is_empty() && (name == wanted || (wanted.chars().count() >= 29 && name.starts_with(&wanted)))
    })
}

/// File name of the program a command line starts, lower case, with ".exe".
fn program_name(command: &str) -> String {
    let command = command.trim();
    let first = match command.strip_prefix('"') {
        Some(rest) => rest.split('"').next().unwrap_or(""),
        None => {
            let lower = command.to_ascii_lowercase();
            match lower.find(".exe") {
                Some(at) => &command[..at + 4],
                None => command.split_whitespace().next().unwrap_or(""),
            }
        }
    };
    let mut name = first.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
    if !name.is_empty() && !name.contains('.') {
        name.push_str(".exe");
    }
    cut(&name, 100).to_string()
}

/// The named columns of each row, empty text where the table has no such column or value.
fn read(case: &Case, table: &str, wanted: &[&str], rest: &str) -> Result<Vec<Vec<String>>> {
    if !tool_tables(case)?.iter().any(|t| t == table) {
        return Ok(Vec::new());
    }
    let known = columns(case, table)?;
    let list: Vec<String> = wanted
        .iter()
        .map(|w| match known.iter().any(|k| k == w) {
            true => format!("coalesce(CAST({} AS VARCHAR), '')", crate::ingest::quote(w)),
            false => "''".to_string(),
        })
        .collect();
    let mut statement = case.db.prepare(&format!("SELECT {} FROM {} {rest} LIMIT {ROWS}", list.join(", "), crate::ingest::quote(table)))?;
    let rows = statement.query_map([], |r| (0..wanted.len()).map(|i| r.get(i)).collect())?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

#[derive(Default, Clone)]
struct Entry {
    time: String,
    kind: &'static str,
    program: String,
    arch: &'static str,
    path: String,
    command: String,
    decoded: String,
    user: String,
    computer: String,
    detail: String,
}

#[derive(Default)]
struct Made {
    chain: Vec<Entry>,
    /// (time, source, command line, layers, user, computer, detail)
    decoded: Vec<[String; 8]>,
    wow: bool,
}

impl Made {
    /// Keep a command line in `decoded_commands` when something in it was encoded.
    fn decode(&mut self, time: &str, source: &str, command: &str, user: &str, computer: &str, detail: &str) -> String {
        let layers = decode_layers(command);
        if layers.is_empty() {
            return String::new();
        }
        let text = joined(&layers);
        let depth = layers.iter().map(|l| l.0).max().unwrap_or(1);
        if self.decoded.len() < ROWS {
            self.decoded.push([time, source, &capped(command), &text, &depth.to_string(), user, computer, detail].map(String::from));
        }
        text
    }

    fn add(&mut self, mut entry: Entry) {
        if self.chain.len() >= ROWS {
            return;
        }
        if entry.arch.is_empty() {
            entry.arch = arch_of(if entry.path.is_empty() { &entry.command } else { &entry.path }, self.wow);
        }
        entry.command = capped(&entry.command);
        self.chain.push(entry);
    }
}

/// Names and values of an event's data as EvtxECmd writes them in "Payload"; classic events
/// have one long text instead, returned under "".
fn event_data(payload: &str) -> Vec<(String, String)> {
    let Ok(json) = serde_json::from_str::<serde_json::Value>(payload) else { return Vec::new() };
    let text = |v: &serde_json::Value| v.as_str().map(String::from);
    match &json["EventData"]["Data"] {
        serde_json::Value::String(all) => vec![(String::new(), all.clone())],
        serde_json::Value::Array(items) => items
            .iter()
            .filter_map(|item| match item {
                serde_json::Value::String(s) => Some((String::new(), s.clone())),
                _ => Some((text(&item["@Name"])?, text(&item["#text"]).unwrap_or_default())),
            })
            .collect(),
        item => text(&item["@Name"]).map(|name| vec![(name, text(&item["#text"]).unwrap_or_default())]).unwrap_or_default(),
    }
}

/// "Name=value" from the text of a Windows PowerShell 400 or 403 event.
fn engine_field<'a>(data: &'a str, name: &str, next: &str) -> &'a str {
    let Some(start) = data.find(&format!("\t{name}=")) else { return "" };
    let rest = &data[start + name.len() + 2..];
    // The command line may hold line breaks of its own, so it ends where the next field starts.
    let end = rest.find(&format!("\n\t{next}=")).or_else(|| if next.is_empty() { rest.find('\n') } else { None });
    rest[..end.unwrap_or(rest.len())].trim()
}

fn events(case: &Case, made: &mut Made) -> Result<()> {
    let rows = read(
        case,
        "evtxecmd_evtx",
        &["TimeCreated", "EventId", "Channel", "Computer", "UserName", "ProcessId", "Payload", "PayloadData1", "PayloadData2", "ExecutableInfo"],
        "WHERE \"EventId\" IN ('1', '400', '403', '4104', '4688')",
    )?;
    for r in rows {
        let [time, id, channel, computer, user, pid, payload, first, second, info] = &r[..] else { continue };
        let channel = channel.to_ascii_lowercase();
        let data = event_data(payload);
        let field = |name: &str| data.iter().find(|(n, _)| n == name).map_or("", |(_, v)| v.as_str());
        let base = Entry { time: time.clone(), computer: computer.clone(), ..Entry::default() };
        match id.as_str() {
            "400" | "403" if channel.contains("powershell") => {
                let all: Vec<&str> = data.iter().map(|(_, v)| v.as_str()).collect();
                let all = all.join("\n");
                let mut command = engine_field(&all, "HostApplication", "EngineVersion").to_string();
                if command.is_empty() {
                    command = first.strip_prefix("HostApplication=").unwrap_or(first).trim().to_string();
                }
                let host = engine_field(&all, "HostName", "");
                let host_id = engine_field(&all, "HostId", "");
                let detail = format!("event {id}, host {host}, HostId {host_id}");
                let decoded = made.decode(time, &format!("Event {id} (PowerShell engine)"), &command, user, computer, &detail);
                let kind = if id == "400" { "PowerShell started" } else { "PowerShell stopped" };
                made.add(Entry { kind, program: program_name(&command), command, decoded, detail, ..base });
            }
            "4104" if channel.contains("powershell") => {
                let text = Some(field("ScriptBlockText")).filter(|t| !t.is_empty()).unwrap_or(second);
                let detail = format!("event 4104, process {pid}");
                let decoded = made.decode(time, "Event 4104 (script block)", text, user, computer, &detail);
                if !decoded.is_empty() {
                    made.add(Entry { kind: "Encoded command", program: "powershell.exe".into(), command: text.to_string(), decoded, detail, ..base });
                }
            }
            "4688" if channel == "security" => {
                let command = field("CommandLine");
                let image = Some(field("NewProcessName")).filter(|t| !t.is_empty()).unwrap_or(info);
                let who = Some(field("SubjectUserName")).filter(|t| !t.is_empty() && *t != "-").unwrap_or(user);
                let detail = format!("event 4688, process {}, parent {}", field("NewProcessId"), field("ParentProcessName"));
                let decoded = made.decode(time, "Event 4688 (process created)", command, who, computer, &detail);
                if !decoded.is_empty() {
                    let program = program_name(image);
                    made.add(Entry { kind: "Encoded command", program, path: image.to_string(), command: command.to_string(), decoded, user: who.to_string(), detail, ..base });
                }
            }
            "1" if channel.contains("sysmon") => {
                let command = field("CommandLine");
                let image = field("Image");
                let who = Some(field("User")).filter(|t| !t.is_empty()).unwrap_or(user);
                let detail = format!("Sysmon 1, process {}, parent {}", field("ProcessId"), field("ParentImage"));
                let decoded = made.decode(time, "Sysmon 1 (process created)", command, who, computer, &detail);
                // The parent's line is often where the encoded command was given.
                made.decode(time, "Sysmon 1 (parent process)", field("ParentCommandLine"), who, computer, &detail);
                if !decoded.is_empty() {
                    let program = program_name(image);
                    made.add(Entry { kind: "Encoded command", program, path: image.to_string(), command: command.to_string(), decoded, user: who.to_string(), detail, ..base });
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// A script logged in several 4104 parts is decoded as a whole: one part alone holds half a command.
fn long_scripts(case: &Case, made: &mut Made) -> Result<()> {
    let wanted = ["FirstTime", "ProcessId", "UserId", "Computer", crate::scripts::TEXT];
    for r in read(case, crate::scripts::TABLE, &wanted, "WHERE \"Parts\" <> '1'")? {
        let [time, pid, user, computer, text] = &r[..] else { continue };
        let detail = format!("event 4104, process {pid}, all parts joined");
        let decoded = made.decode(time, "Event 4104 (whole script)", text, user, computer, &detail);
        if !decoded.is_empty() {
            made.add(Entry { time: time.clone(), kind: "Encoded command", program: "powershell.exe".into(), command: text.clone(), decoded, user: user.clone(), computer: computer.clone(), detail, ..Entry::default() });
        }
    }
    Ok(())
}

fn run_box(case: &Case, made: &mut Made) -> Result<()> {
    let mut rows = read(case, "recmd_registry_runmru", &["User", "Executable", "ValueName", "MruPosition", "OpenedOn"], "")?;
    // Newest first for each user; only the newest entry has a time.
    rows.sort_by_key(|r| (r[0].clone(), r[3].parse::<u32>().unwrap_or(u32::MAX)));
    for r in rows {
        let [user, typed, value, position, opened] = &r[..] else { continue };
        if value.eq_ignore_ascii_case("MRUList") || typed.is_empty() {
            continue;
        }
        let command = typed.strip_suffix("\\1").unwrap_or(typed).to_string();
        let detail = format!("RunMRU value {value}, position {position} (0 = typed last)");
        let decoded = made.decode(opened, "RunMRU", &command, user, "", &detail);
        made.add(Entry { time: opened.clone(), kind: "Run box", program: program_name(&command), command, decoded, user: user.clone(), detail, ..Entry::default() });
    }
    Ok(())
}

fn autoruns(case: &Case, made: &mut Made) -> Result<()> {
    let rows = read(case, "recmd_registry", &["LastWriteTimestamp", "ValueData", "KeyPath", "ValueName", "User", "Category", "Description"], "WHERE \"Category\" = 'Autoruns'")?;
    for r in rows {
        let [time, command, key, value, user, _, description] = &r[..] else { continue };
        if !description.contains("TaskCache") {
            made.decode(time, "Autorun (registry)", command, user, "", &format!("{key}, value {value}; time is the key's last write"));
        }
    }
    for r in read(case, "recmd_registry_taskcache", &["LastStart", "Command", "Arguments", "Path"], "")? {
        let [time, command, arguments, path] = &r[..] else { continue };
        let line = format!("{command} {arguments}");
        made.decode(time, "Scheduled task", line.trim(), "", "", &format!("task {path}; time is its last start"));
    }
    Ok(())
}

fn prefetch(case: &Case, made: &mut Made) -> Result<()> {
    const WANTED: [&str; 12] = [
        "ExecutableName", "RunCount", "SourceFilename", "FilesLoaded", "LastRun", "PreviousRun0", "PreviousRun1",
        "PreviousRun2", "PreviousRun3", "PreviousRun4", "PreviousRun5", "PreviousRun6",
    ];
    for r in read(case, "pecmd_prefetch", &WANTED, "")? {
        let (name, count, source) = (&r[0], &r[1], &r[2]);
        let path = prefetch_path(name, &r[3]).map(short_path).unwrap_or("");
        let entry = source.rsplit(['\\', '/']).next().unwrap_or("");
        for (i, time) in r[4..].iter().enumerate().filter(|(_, t)| !t.is_empty()) {
            let which = if i == 0 { "last run" } else { "earlier run" };
            made.add(Entry {
                time: time.clone(),
                kind: "Prefetch run",
                program: name.to_lowercase(),
                path: path.to_string(),
                detail: format!("{which}, run count {count}, {entry}"),
                ..Entry::default()
            });
        }
    }
    Ok(())
}

/// A system with a SysWOW64 folder is a 64-bit one.
fn has_wow(case: &Case) -> Result<bool> {
    let found = |sql: &str| case.db.query_row(sql, [], |r| r.get::<_, bool>(0));
    if found("SELECT EXISTS (SELECT 1 FROM files WHERE contains(lower(path), 'windows/syswow64/'))")? {
        return Ok(true);
    }
    let known = tool_tables(case)?.iter().any(|t| t == "pecmd_prefetch") && columns(case, "pecmd_prefetch")?.iter().any(|c| c == "FilesLoaded");
    Ok(known && found("SELECT EXISTS (SELECT 1 FROM pecmd_prefetch WHERE contains(lower(FilesLoaded), '\\syswow64\\'))")?)
}

fn save<const N: usize>(case: &Case, table: &str, names: [&str; N], rows: impl Iterator<Item = [String; N]>) -> Result<()> {
    let mut rows = rows.peekable();
    if rows.peek().is_none() {
        return Ok(());
    }
    let list: Vec<String> = names.iter().map(|n| format!("\"{n}\" VARCHAR")).collect();
    case.db.execute_batch(&format!("CREATE TABLE {table}({})", list.join(", ")))?;
    let mut appender = case.db.appender(table)?;
    for row in rows {
        appender.append_row(appender_params_from_iter(row.iter().map(|v| (!v.is_empty()).then_some(v.as_str()))))?;
    }
    appender.flush()?;
    Ok(())
}

/// Make both tables again from the tool results in the case; neither is made when empty.
pub fn build(case: &Case) -> Result<()> {
    case.db.execute_batch(&format!("DROP TABLE IF EXISTS {CHAIN}; DROP TABLE IF EXISTS {DECODED};"))?;
    let mut made = Made { wow: has_wow(case)?, ..Made::default() };
    run_box(case, &mut made)?;
    events(case, &mut made)?;
    long_scripts(case, &mut made)?;
    prefetch(case, &mut made)?;
    autoruns(case, &mut made)?;
    save(
        case,
        CHAIN,
        ["Time", "Kind", "Program", "Arch", "Path", "CommandLine", "Decoded", "User", "Computer", "Detail"],
        made.chain.into_iter().map(|e| {
            [e.time, e.kind.to_string(), e.program, e.arch.to_string(), e.path, e.command, e.decoded, e.user, e.computer, e.detail]
        }),
    )?;
    save(case, DECODED, ["Time", "Source", "CommandLine", "Decoded", "Layers", "User", "Computer", "Detail"], made.decoded.into_iter())
}

/// For a case parsed before these tables existed.
pub fn ensure(case: &Case) -> Result<()> {
    if tool_tables(case)?.iter().any(|t| t == CHAIN || t == DECODED) {
        return Ok(());
    }
    // The chain reads the joined scripts; without them it is still built.
    let _ = crate::scripts::ensure(case);
    build(case)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_command_split_over_parts_is_decoded_from_the_whole_script() {
        let folder = std::env::temp_dir().join(format!("ah-chain-parts-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&folder);
        let case = Case::open(&folder).unwrap();
        let text = format!("powershell -enc {}", encode("Write-Output hello"));
        case.db.execute_batch("CREATE TABLE powershell_scripts(FirstTime VARCHAR, ProcessId VARCHAR, UserId VARCHAR, Computer VARCHAR, Script VARCHAR, Parts VARCHAR)").unwrap();
        case.db.execute("INSERT INTO powershell_scripts VALUES ('2030-01-01 10:00:00', '4', 'u', 'PC', ?, '2')", [text]).unwrap();
        build(&case).unwrap();
        let decoded: String = case.db.query_row("SELECT Decoded FROM decoded_commands", [], |r| r.get(0)).unwrap();
        assert!(decoded.contains("Write-Output hello"));
        drop(case);
        let _ = std::fs::remove_dir_all(&folder);
    }

    fn encode(script: &str) -> String {
        const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let held = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..4 {
                out.push(if i <= chunk.len() { ABC[(held >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
            }
        }
        out
    }

    #[test]
    fn every_spelling_and_layer_is_decoded() {
        let inner = "Write-Output hello";
        let code = encode(inner);
        for flag in ["-e", "-ec", "-en", "-enc", "-EncodedCommand", "/enc", "\u{2013}enc", "-e^n^c", "\"-enc\""] {
            assert_eq!(decoded_command(&format!("powershell.exe -nologo {flag} {code}")).as_deref(), Some(inner), "{flag}");
        }
        assert_eq!(decoded_command(&format!("powershell -enc \"{code}\"\\1")).as_deref(), Some(inner));
        let outer = format!("powershell -nologo -enc {code}");
        let line = format!("cmd /c powershell -e {}", encode(&outer));
        assert_eq!(decode_layers(&line), [(1, outer.clone()), (2, inner.to_string())]);
        assert_eq!(decoded_command(&line).unwrap(), format!("{outer}\n[layer 2] {inner}"));
        // Not encoded commands.
        for line in ["tool -ep value -file a.ps1", "tool -e abcdefghijklmnopqrstuvwxyzABCDEF12", "a -enc", "cmd /e:on"] {
            assert_eq!(decoded_command(line), None, "{line}");
        }
        // Layers stop, however many there are.
        let mut deep = "x".to_string();
        for _ in 0..12 {
            deep = format!("p -enc {}", encode(&deep));
        }
        assert_eq!(decode_layers(&deep).len(), DEPTH);
    }

    #[test]
    fn prefetch_entries_keep_their_own_path() {
        let loaded = r"\VOLUME{1}\WINDOWS\SYSTEM32\NTDLL.DLL, \VOLUME{1}\WINDOWS\SYSWOW64\TOOL.EXE";
        let path = short_path(prefetch_path("tool.exe", loaded).unwrap());
        assert_eq!(path, r"\WINDOWS\SYSWOW64\TOOL.EXE");
        assert_eq!(arch_of(path, true), "32-bit");
        assert_eq!(arch_of(r"C:\Windows\System32\tool.exe", true), "64-bit");
        assert_eq!(arch_of(r"C:\Windows\System32\tool.exe", false), "");
        assert_eq!(arch_of(r"C:\Users\a\tool.exe", true), "");
        assert_eq!(prefetch_path("other.exe", loaded), None);
    }

    #[test]
    fn chain_is_built_from_the_tool_tables() {
        let dir = std::env::temp_dir().join(format!("ah-chain-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        let code = encode("Write-Output hello");
        let payload = serde_json::json!({"EventData": {"Data": format!(
            "Available, None, \tNewEngineState=Available\n\n\tHostName=ConsoleHost\n\tHostId=h-1\n\tHostApplication=C:\\Windows\\SysWOW64\\WindowsPowerShell\\v1.0\\powershell.exe -enc {code}\n\tEngineVersion=5.1")}})
        .to_string();
        let process = serde_json::json!({"EventData": {"Data": [
            {"@Name": "NewProcessName", "#text": "C:\\Windows\\System32\\cmd.exe"},
            {"@Name": "CommandLine", "#text": format!("cmd /c powershell -e {code}")}]}})
        .to_string();
        case.db.execute_batch(
            "CREATE TABLE evtxecmd_evtx(TimeCreated VARCHAR, EventId VARCHAR, Channel VARCHAR, Computer VARCHAR, Payload VARCHAR);
             CREATE TABLE recmd_registry_runmru(\"User\" VARCHAR, Executable VARCHAR, ValueName VARCHAR, MruPosition VARCHAR, OpenedOn VARCHAR);
             INSERT INTO recmd_registry_runmru VALUES ('ann', 'notepad\\1', 'a', '1', NULL), ('ann', 'calc', 'b', '0', '2030-01-01 10:00:00');
             CREATE TABLE pecmd_prefetch(ExecutableName VARCHAR, RunCount VARCHAR, FilesLoaded VARCHAR, LastRun VARCHAR, PreviousRun0 VARCHAR);
             INSERT INTO pecmd_prefetch VALUES ('CALC.EXE', '2', '\\VOLUME{1}\\WINDOWS\\SYSWOW64\\CALC.EXE', '2030-01-01 10:00:01', '2029-01-01 00:00:00');
             CREATE TABLE recmd_registry_taskcache(Path VARCHAR, Command VARCHAR, Arguments VARCHAR, LastStart VARCHAR);",
        )
        .unwrap();
        case.db.execute("INSERT INTO recmd_registry_taskcache VALUES ('\\t', 'powershell.exe', ?, NULL)", [format!("-enc {code}")]).unwrap();
        for (id, channel, payload) in [("400", "Windows PowerShell", &payload), ("4688", "Security", &process)] {
            case.db.execute("INSERT INTO evtxecmd_evtx VALUES ('2030-01-01 10:00:02', ?, ?, 'PC', ?)", [id, channel, payload]).unwrap();
        }
        build(&case).unwrap();
        let list = |sql: &str| -> Vec<String> {
            let mut statement = case.db.prepare(sql).unwrap();
            let rows = statement.query_map([], |r| r.get(0)).unwrap();
            rows.map(Result::unwrap).collect()
        };
        assert_eq!(
            list("SELECT concat_ws('|', Kind, Program, coalesce(Arch, ''), coalesce(Decoded, '')) FROM execution_chain ORDER BY rowid"),
            [
                "Run box|calc.exe||",
                "Run box|notepad.exe||",
                "PowerShell started|powershell.exe|32-bit|Write-Output hello",
                "Encoded command|cmd.exe|64-bit|Write-Output hello",
                "Prefetch run|calc.exe|32-bit|",
                "Prefetch run|calc.exe|32-bit|",
            ]
        );
        assert_eq!(list("SELECT CommandLine FROM execution_chain WHERE Kind = 'Run box' AND Program = 'notepad.exe'"), ["notepad"]);
        assert_eq!(
            list("SELECT Source FROM decoded_commands ORDER BY rowid"),
            ["Event 400 (PowerShell engine)", "Event 4688 (process created)", "Scheduled task"]
        );
        // Trace says which copy the Prefetch run time belongs to.
        let profile = crate::correlate::profile(&case, "file", "calc.exe").unwrap();
        let last = profile.facts.iter().find(|f| f.0 == "Last run (Prefetch)").map(|f| f.1.as_str());
        assert_eq!(last, Some(r"2030-01-01 10:00:01 (\WINDOWS\SYSWOW64\CALC.EXE, 32-bit)"));
        // The decoded text is found by searching.
        let filter = crate::query::Filter { text: "output hello".into(), ..Default::default() };
        assert_eq!(crate::query::page(&case, "decoded_commands", &filter, 0, 10).unwrap().total, 3);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
