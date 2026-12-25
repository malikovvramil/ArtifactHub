//! PowerShell script blocks (event 4104). A large script is logged in many events; here each
//! script is one row with its parts put back together.
//!
//! EvtxECmd's CSV turns line breaks into ", ", so the text is read from the case's copy of
//! the event log with Windows' own wevtutil. What that can not give comes from the CSV.
//! All of it is evidence: it is stored and shown as text, never run.
use crate::case::Case;
use crate::ingest::{columns, quote};
use crate::{process, stop, toolmgr};
use anyhow::{Context as _, Result};
use duckdb::params;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

pub const TABLE: &str = "powershell_scripts";
/// The column with the whole text; pages show only a piece of it.
pub const TEXT: &str = "Script";

const EVENTS: &str = "evtxecmd_evtx";
const MAX_PARTS: u32 = 100_000;
const MAX_SCRIPT: usize = 64 << 20;
const MAX_EVENT: usize = 8 << 20;
const TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Default)]
struct Part {
    computer: String,
    process: String,
    block: String,
    number: u32,
    total: u32,
    text: String,
    path: String,
    time: String,
    user: String,
    level: String,
}

#[derive(Default)]
struct Script {
    time: String,
    path: String,
    user: String,
    warning: bool,
    level: String,
    file: String,
    total: u32,
    /// number -> (text, its line breaks are lost)
    parts: BTreeMap<u32, (String, bool)>,
}

/// (computer, process id, script block id)
type Scripts = HashMap<(String, String, String), Script>;

/// The first copy of a part is kept, so the event logs are read before the CSV.
fn add(scripts: &mut Scripts, part: Part, file: &str, flat: bool) {
    if part.block.is_empty() || part.number == 0 || part.number > MAX_PARTS {
        return;
    }
    let script = scripts.entry((part.computer, part.process, part.block)).or_default();
    script.total = script.total.max(part.total.min(MAX_PARTS)).max(part.number);
    if !part.time.is_empty() && (script.time.is_empty() || part.time < script.time) {
        script.time = part.time;
    }
    if script.path.is_empty() {
        script.path = part.path;
    }
    if script.user.is_empty() {
        script.user = part.user;
    }
    if script.file.is_empty() {
        script.file = file.to_string();
    }
    script.warning |= part.level == "Warning";
    if script.level.is_empty() {
        script.level = part.level;
    }
    script.parts.entry(part.number).or_insert((part.text, flat));
}

/// "3, 7-12"
fn ranges(gaps: &[(u32, u32)]) -> String {
    let mut text: Vec<String> = gaps
        .iter()
        .take(50)
        .map(|&(a, b)| if a == b { a.to_string() } else { format!("{a}-{b}") })
        .collect();
    if gaps.len() > 50 {
        text.push("…".into());
    }
    text.join(", ")
}

struct Whole {
    text: String,
    /// Characters of the script itself, without the notes about gaps.
    size: usize,
    missing: String,
}

fn assemble(script: &Script) -> Whole {
    let (mut text, mut size, mut gaps, mut next) = (String::new(), 0, Vec::new(), 1);
    let gap = |text: &mut String, from: u32, to: u32| {
        let which = if from == to { format!("part {from} is") } else { format!("parts {from}-{to} are") };
        text.push_str(&format!("\n<<< ArtifactHub: {which} missing from the log >>>\n"));
    };
    for (&number, (part, _)) in &script.parts {
        if number > next {
            gap(&mut text, next, number - 1);
            gaps.push((next, number - 1));
        }
        next = number + 1;
        if text.len() + part.len() > MAX_SCRIPT {
            text.push_str("\n<<< ArtifactHub: the script is longer than 64 MB; the rest is left out >>>\n");
            break;
        }
        size += part.chars().count();
        text.push_str(part);
    }
    let last = script.parts.keys().next_back().copied().unwrap_or(0);
    if script.total > last {
        gap(&mut text, last + 1, script.total);
        gaps.push((last + 1, script.total));
    }
    Whole { text: text.replace('\0', "\u{fffd}"), size, missing: ranges(&gaps) }
}

fn unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest.bytes().take(12).position(|b| b == b';');
        let found = end.and_then(|end| {
            let c = match &rest[1..end] {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                name => {
                    let number = name.strip_prefix('#')?;
                    let code = match number.strip_prefix('x') {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((c, end + 1))
        });
        let (c, used) = found.unwrap_or(('&', 1));
        out.push(c);
        rest = &rest[used..];
    }
    out.push_str(rest);
    out
}

/// What is inside the first element that starts with `open`; text can not hold a bare "<".
fn inside<'a>(xml: &'a str, open: &str, tag: &str) -> Option<&'a str> {
    let rest = &xml[xml.find(open)? + open.len()..];
    let end = rest.find('>')?;
    if rest[..end].ends_with('/') {
        return Some("");
    }
    let body = &rest[end + 1..];
    Some(&body[..body.find(&format!("</{tag}>"))?])
}

fn attribute(xml: &str, tag: &str, name: &str) -> String {
    let Some(at) = xml.find(&format!("<{tag} ")) else { return String::new() };
    let element = &xml[at..];
    let element = &element[..element.find('>').unwrap_or(element.len())];
    let start = format!(" {name}='");
    let Some(at) = element.find(&start) else { return String::new() };
    let value = &element[at + start.len()..];
    unescape(&value[..value.find('\'').unwrap_or(value.len())])
}

/// The number Windows stores, as EvtxECmd writes it.
fn level_name(number: &str) -> &str {
    match number {
        "1" => "Critical",
        "2" => "Error",
        "3" => "Warning",
        "4" => "Info",
        "5" => "Verbose",
        other => other,
    }
}

/// One `<Event>` as wevtutil writes it.
fn part_of_xml(xml: &str) -> Option<Part> {
    let data = |name: &str| inside(xml, &format!("<Data Name='{name}'"), "Data").map(unescape);
    let element = |name: &str| inside(xml, &format!("<{name}"), name).map(unescape).unwrap_or_default();
    Some(Part {
        computer: element("Computer"),
        process: attribute(xml, "Execution", "ProcessID"),
        block: data("ScriptBlockId")?,
        number: data("MessageNumber")?.parse().ok()?,
        total: data("MessageTotal")?.parse().ok()?,
        text: data("ScriptBlockText")?,
        path: data("Path").unwrap_or_default(),
        // Written as in the CSV, which is also what the time display reads.
        time: attribute(xml, "TimeCreated", "SystemTime").replace('T', " ").trim_end_matches('Z').to_string(),
        user: attribute(xml, "Security", "UserID"),
        level: level_name(&element("Level")).to_string(),
    })
}

/// Cut a UTF-16LE stream into events and hand each to `event`.
fn each_event(mut stream: impl Read, mut event: impl FnMut(&str)) -> std::io::Result<()> {
    let end: Vec<u8> = "</Event>".encode_utf16().flat_map(u16::to_le_bytes).collect();
    let (mut buffer, mut seen) = (Vec::<u8>::new(), 0);
    let mut chunk = vec![0; 64 << 10];
    loop {
        let read = stream.read(&mut chunk)?;
        if read == 0 {
            return Ok(());
        }
        buffer.extend_from_slice(&chunk[..read]);
        let mut start = 0;
        while seen + end.len() <= buffer.len() {
            if buffer[seen..seen + end.len()] == end[..] {
                seen += end.len();
                let units: Vec<u16> = buffer[start..seen].chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect();
                event(&String::from_utf16_lossy(&units));
                start = seen;
            } else {
                seen += 2;
            }
        }
        buffer.drain(..start);
        seen -= start;
        // Not an event log's output; do not let it grow without end.
        if buffer.len() > MAX_EVENT {
            buffer.clear();
            seen = 0;
        }
    }
}

/// Every 4104 event of one log file. What was read before an error is kept.
fn read_log(log: &Path, file: &str, scripts: &mut Scripts) -> Result<()> {
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let mut command = Command::new(windows.join("System32").join("wevtutil.exe"));
    command.arg("qe").arg(log).args(["/lf:true", "/q:*[System[(EventID=4104)]]", "/f:xml", "/uni:true"]);
    // Read through a pipe: script text is not written to another file on this computer.
    command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = toolmgr::hidden(&mut command).spawn().context("wevtutil did not start")?;
    let out = child.stdout.take().context("no output from wevtutil")?;
    std::thread::scope(|scope| {
        let reader = scope.spawn(|| {
            each_event(out, |xml| {
                if let Some(part) = part_of_xml(xml) {
                    add(scripts, part, file, false);
                }
            })
        });
        let waited = process::wait(child, TIMEOUT);
        reader.join().map_err(|_| anyhow::anyhow!("reading the event log stopped on unexpected data"))??;
        waited.map(drop)
    })
}

/// The case's copy of a log named in the CSV; never anything outside the case.
fn copy_of(case: &Case, file: &str) -> Option<PathBuf> {
    let mut path = case.folder.join("extracted").join("evtxecmd");
    for part in file.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." || part.contains(':') {
            return None;
        }
        path.push(part);
    }
    path.is_file().then_some(path)
}

/// One part from EvtxECmd's Payload column.
fn part_of_payload(payload: &str) -> Option<Part> {
    let json: serde_json::Value = serde_json::from_str(payload).ok()?;
    let data = json.get("EventData")?.get("Data")?.as_array()?;
    let value = |name: &str| {
        data.iter().find(|d| d.get("@Name").and_then(|n| n.as_str()) == Some(name)).and_then(|d| d.get("#text")?.as_str())
    };
    Some(Part {
        block: value("ScriptBlockId")?.to_string(),
        number: value("MessageNumber")?.parse().ok()?,
        total: value("MessageTotal")?.parse().ok()?,
        text: value("ScriptBlockText")?.to_string(),
        path: value("Path").unwrap_or_default().to_string(),
        ..Part::default()
    })
}

/// Make the table from the event log rows, replacing an earlier one. No 4104 events, no table.
pub fn build(case: &Case) -> Result<()> {
    case.db.execute_batch(&format!("DROP TABLE IF EXISTS {TABLE}"))?;
    let known = columns(case, EVENTS)?;
    if !["EventId", "Payload", "Channel"].iter().all(|c| known.iter().any(|k| k == c)) {
        return Ok(());
    }
    let column = |name: &str| match known.iter().any(|c| c == name) {
        true => format!("coalesce({}, '')", quote(name)),
        false => "''".to_string(),
    };
    let wanted = "WHERE EventId = '4104' AND contains(lower(Channel), 'powershell')";

    let mut scripts = Scripts::new();
    let files: Vec<String> = {
        let mut stmt = case.db.prepare(&format!("SELECT DISTINCT {} FROM {EVENTS} {wanted} ORDER BY 1", column("SourceFile")))?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    for file in &files {
        stop::check()?;
        if let Some(log) = copy_of(case, file).filter(|_| cfg!(windows)) {
            // A damaged log is not fatal: its events are still in the CSV.
            if read_log(&log, file, &mut scripts).is_err() {
                stop::check()?;
            }
        }
    }

    let list = ["Payload", "TimeCreated", "ProcessId", "Computer", "UserId", "Level", "SourceFile"].map(column).join(", ");
    let mut stmt = case.db.prepare(&format!("SELECT {list} FROM {EVENTS} {wanted}"))?;
    let mut rows = stmt.query([])?;
    while let Some(row) = rows.next()? {
        let Some(mut part) = part_of_payload(&row.get::<_, String>(0)?) else { continue };
        part.time = row.get(1)?;
        part.process = row.get(2)?;
        part.computer = row.get(3)?;
        part.user = row.get(4)?;
        part.level = level_name(&row.get::<_, String>(5)?).to_string();
        add(&mut scripts, part, &row.get::<_, String>(6)?, true);
    }
    drop(rows);
    drop(stmt);
    if scripts.is_empty() {
        return Ok(());
    }

    case.db.execute_batch(&format!(
        "CREATE TABLE {TABLE}(FirstTime VARCHAR, ProcessId VARCHAR, Path VARCHAR, Size VARCHAR, Parts VARCHAR,
           MissingParts VARCHAR, Level VARCHAR, {TEXT} VARCHAR, ScriptBlockId VARCHAR, Computer VARCHAR,
           UserId VARCHAR, LineBreaks VARCHAR, SourceFile VARCHAR)"
    ))?;
    let mut ordered: Vec<_> = scripts.into_iter().collect();
    ordered.sort_by(|a, b| (&a.1.time, &a.0).cmp(&(&b.1.time, &b.0)));
    let mut appender = case.db.appender(TABLE)?;
    for ((computer, process, block), script) in ordered {
        let whole = assemble(&script);
        let lost = script.parts.values().any(|(_, flat)| *flat);
        let level = if script.warning { "Warning" } else { script.level.as_str() };
        appender.append_row(params![
            script.time,
            process,
            script.path,
            whole.size.to_string(),
            script.total.to_string(),
            whole.missing,
            level,
            whole.text,
            block,
            computer,
            script.user,
            if lost { "lost (from the CSV)" } else { "as logged" },
            script.file,
        ])?;
    }
    appender.flush()?;
    Ok(())
}

/// For a case parsed before this table existed.
pub fn ensure(case: &Case) -> Result<()> {
    if columns(case, TABLE)?.is_empty() {
        build(case)?;
    }
    Ok(())
}

/// The whole text of one script.
pub fn text(case: &Case, block: &str, process: &str, computer: &str) -> Result<String> {
    case.db
        .query_row(
            &format!("SELECT {TEXT} FROM {TABLE} WHERE ScriptBlockId = ? AND ProcessId = ? AND Computer = ?"),
            params![block, process, computer],
            |r| r.get(0),
        )
        .context("this script is not in the PowerShell scripts table")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::{facets, page, Filter};

    fn payload(block: &str, number: u32, total: u32, text: &str) -> String {
        let data: Vec<serde_json::Value> = [
            ("MessageNumber", number.to_string()),
            ("MessageTotal", total.to_string()),
            ("ScriptBlockText", text.to_string()),
            ("ScriptBlockId", block.to_string()),
        ]
        .iter()
        .map(|(n, v)| serde_json::json!({"@Name": n, "#text": v}))
        .collect();
        serde_json::json!({"EventData": {"Data": data}}).to_string()
    }

    #[test]
    fn parts_become_one_script_and_gaps_are_said() {
        let dir = std::env::temp_dir().join(format!("ah-scripts-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db
            .execute_batch(
                "CREATE TABLE evtxecmd_evtx(EventId VARCHAR, Channel VARCHAR, Payload VARCHAR, TimeCreated VARCHAR,
                   ProcessId VARCHAR, Computer VARCHAR, Level VARCHAR, SourceFile VARCHAR)",
            )
            .unwrap();
        let long = "x".repeat(2000);
        let rows = [
            ("b", 4, 5, "four ".to_string(), "2020-01-01 00:00:02"),
            ("b", 2, 5, "needle two ".to_string(), "2020-01-01 00:00:01"),
            ("b", 2, 5, "a second copy".to_string(), "2020-01-01 00:00:03"),
            ("a", 1, 1, format!("{long} needle"), "2020-01-02 00:00:00"),
            ("c", 4_000_000_000, 4_000_000_000, "far too many".to_string(), "2020-01-03 00:00:00"),
        ];
        for (block, number, total, text, time) in rows {
            case.db
                .execute(
                    "INSERT INTO evtxecmd_evtx VALUES ('4104', 'Microsoft-Windows-PowerShell/Operational', ?, ?, '7', 'pc', 'Warning', '../x.evtx')",
                    params![payload(block, number, total, &text), time],
                )
                .unwrap();
        }
        build(&case).unwrap();
        let found = page(&case, TABLE, &Filter::default(), 0, 10).unwrap();
        assert_eq!(found.total, 2);
        let at = |name: &str| found.columns.iter().position(|c| c == name).unwrap();
        let cell = |row: usize, name: &str| found.rows[row][at(name)].clone().unwrap();
        assert_eq!((cell(0, "Parts"), cell(0, "MissingParts"), cell(0, "Size")), ("5".into(), "1, 3, 5".into(), "16".into()));
        assert_eq!(cell(0, "FirstTime"), "2020-01-01 00:00:01");
        let whole = text(&case, "b", "7", "pc").unwrap();
        assert!(whole.starts_with("\n<<< ArtifactHub: part 1 is missing"));
        assert!(whole.contains("needle two \n<<< ArtifactHub: part 3 is missing from the log >>>\nfour "));
        // A page carries only a piece, around the word searched for; search still sees it all.
        assert_eq!(cell(1, TEXT).len(), 400);
        let filtered = page(&case, TABLE, &Filter { text: "needle".into(), ..Filter::default() }, 0, 10).unwrap();
        assert_eq!(filtered.total, 2);
        assert!(filtered.rows[1][at(TEXT)].as_deref().unwrap().ends_with("needle"));
        assert_eq!(text(&case, "a", "7", "pc").unwrap().len(), 2007);
        assert!(facets(&case, TABLE, TEXT, &Filter::default()).is_err());
        assert!(copy_of(&case, "..\\x").is_none() && copy_of(&case, "C:\\x").is_none());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn events_are_read_from_wevtutil_output() {
        let xml = "<Event xmlns='x'><System><Level>3</Level><TimeCreated SystemTime='2020-01-02T03:04:05.1234567Z'/>\
            <Execution ProcessID='42' ThreadID='1'/><Computer>pc</Computer><Security UserID='S-1-5-18'/></System><EventData>\
            <Data Name='MessageNumber'>1</Data><Data Name='MessageTotal'>1</Data>\
            <Data Name='ScriptBlockText'>line one\r\n  &apos;&lt;/Data&gt; &amp;amp; &#x41;&#10; é 😀 & end\r\n</Data>\
            <Data Name='ScriptBlockId'>id-1</Data><Data Name='Path'/></EventData></Event>\r\n";
        let bytes: Vec<u8> = [0xFF, 0xFE]
            .into_iter()
            .chain(format!("{xml}{xml}").encode_utf16().flat_map(u16::to_le_bytes))
            .collect();
        // Given a few bytes at a time, as a pipe may.
        struct Slow<'a>(&'a [u8]);
        impl Read for Slow<'_> {
            fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.len().min(7).min(out.len());
                out[..n].copy_from_slice(&self.0[..n]);
                self.0 = &self.0[n..];
                Ok(n)
            }
        }
        let mut parts = Vec::new();
        each_event(Slow(&bytes), |xml| parts.extend(part_of_xml(xml))).unwrap();
        assert_eq!(parts.len(), 2);
        let part = &parts[1];
        assert_eq!(part.text, "line one\r\n  '</Data> &amp; A\n é 😀 & end\r\n");
        assert_eq!((part.process.as_str(), part.time.as_str()), ("42", "2020-01-02 03:04:05.1234567"));
        assert_eq!((part.computer.as_str(), part.level.as_str(), part.path.as_str()), ("pc", "Warning", ""));
        assert_eq!(part.user, "S-1-5-18");
    }
}
