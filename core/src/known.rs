//! Rows about Windows' own files, or about paths the examiner listed, can be left out of a view.
//! Nothing is deleted. Where there is doubt the row stays: tagged rows, shortcuts, rows with
//! command-line arguments, paths with ".." and files the hidden scan listed are always shown.
use crate::case::Case;
use crate::ingest::{columns as columns_of, quote, tool_tables};
use crate::signature;
use anyhow::Result;

/// What a path may carry before the volume root: ".", a drive, SYSVOL, a device or volume name.
const ROOT: &str = r"^((\.|[a-z]:|sysvol|\[root\]|/device/harddiskvolume[0-9]+|/?volume\{[^}]*\})(/|$)|/)?";
/// Folders only Windows' own servicing writes to in normal use, on the system drive. Kept short on
/// purpose: System32, Temp and Fonts are common places to plant a file, Microsoft.NET holds tools
/// attackers run (MSBuild, InstallUtil), and the assembly folder has hidden malware before.
const BUILTIN: &str = r"^((\.|c:|sysvol|\[root\]|/device/harddiskvolume[0-9]+|/?volume\{[^}]*\})/|/)?(windows/(winsxs|servicing|system32/driverstore|systemapps|systemresources|immersivecontrolpanel)|program files( \(x86\))?/windowsapps/microsoft\.[^/]*__8wekyb3d8bbwe)(/|$)";
/// Where the user's own files live, however the evidence folder was laid out above it.
const PROFILE: &str = r"^.*?(users/|documents and settings/|\$recycle\.bin/)";

/// Domains their vendor alone publishes under, busy with updates, telemetry and certificate
/// checks. No hosting, mail or file sharing service is here: those are where malware hides.
pub(crate) const VENDORS: &str = r"microsoft\.com|windows\.com|windowsupdate\.com|msftconnecttest\.com|msftncsi\.com|microsoftonline\.com|office\.com|office\.net|office365\.com|msn\.com|bing\.com|msedge\.net|gvt1\.com|gvt2\.com|gstatic\.com|update\.googleapis\.com|safebrowsing\.googleapis\.com|apple\.com|firefox\.com|mozilla\.com|digicert\.com|sectigo\.com|lencr\.org|pki\.goog";
/// Under a vendor domain, but it reads and writes anyone's files, so it has carried stolen ones.
const NOT_VENDOR: &str = "graph.microsoft.com";
/// Finding names and devices on the local network.
const DISCOVERY_PORTS: &str = "'67', '68', '123', '137', '138', '546', '547', '1900', '5353', '5355'";

/// The examiner's lines of one kind, such as "domain:example.com".
fn listed<'a>(rules: &'a [String], kind: &'a str) -> impl Iterator<Item = &'a str> {
    rules.iter().filter_map(move |r| r.trim().strip_prefix(kind)).map(str::trim).filter(|v| !v.is_empty())
}

/// SQL that is true for the rows of a capture table that are everyday traffic, or None when the
/// table is shown whole. Rows are never noise when memory or the event logs also name their
/// address, or their conversation carried a file or a password. A name in traffic can be forged,
/// which is why this only hides and says how much.
fn noise(case: &Case, table: &str, rules: &[String], values: &mut Vec<String>) -> Result<Option<String>> {
    if !matches!(table, "pcap_conversations" | "pcap_remote" | "pcap_dns" | "pcap_tls" | "pcap_http" | "pcap_content") {
        return Ok(None);
    }
    let tables = tool_tables(case)?;
    let has = |name: &str| tables.iter().any(|t| t == name);
    if !has(table) {
        return Ok(None);
    }
    let value = |column: &str| format!("lower({})", text(column));
    // Every name of the cell has to be a known one.
    let domain = |expr: String, values: &mut Vec<String>| {
        let own: Vec<String> = listed(rules, "domain:").map(|d| d.trim_start_matches("*.").to_lowercase()).collect();
        let all: Vec<String> = [VENDORS.to_string()].into_iter().chain(own.iter().map(|d| regex::escape(d))).collect();
        let one = format!(r"([a-z0-9_-]+\.)*({})\.?", all.join("|"));
        values.push(format!("^{one}(, {one})*$"));
        let mut test = format!("regexp_matches({expr}, ?)");
        if !own.iter().any(|d| d == NOT_VENDOR) {
            test = format!("({test} AND NOT contains({expr}, '{NOT_VENDOR}'))");
        }
        test
    };
    let address = |columns: &[&str], values: &mut Vec<String>| {
        let mut tests = Vec::new();
        for column in columns {
            for ip in listed(rules, "ip:") {
                tests.push(format!("{} = ?", value(column)));
                values.push(ip.to_lowercase());
            }
        }
        if tests.is_empty() { "false".to_string() } else { tests.join(" OR ") }
    };
    let (noisy, addresses): (String, &[&str]) = match table {
        "pcap_conversations" => {
            let discovery = format!(
                "(upper({p}) = 'UDP' AND {port} IN ({DISCOVERY_PORTS})) OR upper({p}) IN ('IGMP', 'ICMPV6') OR regexp_matches({to}, '^(22[4-9]|23[0-9])\\.|^ff[0-9a-f]{{2}}:|^255\\.255\\.255\\.255$')",
                p = text("Protocol"),
                port = text("DestinationPort"),
                to = value("Destination"),
            );
            let named = domain(value("Names"), values);
            let own = address(&["Source", "Destination"], values);
            (format!("{discovery} OR {named} OR {own}"), &["Source", "Destination"])
        }
        "pcap_remote" => {
            let named = domain(value("Names"), values);
            let own = address(&["Address"], values);
            (format!("{named} OR {own}"), &["Address"])
        }
        "pcap_dns" => {
            let local = format!(r"regexp_matches({}, '\.(local|arpa)\.?$')", value("Query"));
            let named = domain(value("Query"), values);
            let own = address(&["Server"], values);
            (format!("{local} OR {named} OR {own}"), &["Client", "Server"])
        }
        "pcap_tls" => {
            let named = domain(value("ServerName"), values);
            let own = address(&["Server"], values);
            (format!("{named} OR {own}"), &["Client", "Server"])
        }
        "pcap_http" => {
            let named = domain(format!("regexp_replace({}, ':[0-9]+$', '')", value("Host")), values);
            let own = address(&["Server"], values);
            (format!("({named} AND {} = '') OR {own}", text("FileName")), &["Client", "Server"])
        }
        // The text of a conversation goes when the conversation does.
        _ => {
            let talk = match noise(case, "pcap_conversations", rules, values)? {
                Some(sql) => format!("{f} <> '' AND {f} IN (SELECT {f} FROM pcap_conversations WHERE {sql})", f = text("WiresharkFilter")),
                None => "false".to_string(),
            };
            (talk, &["Source", "Destination"])
        }
    };
    let mut keep = Vec::new();
    if has("pcap_remote") {
        let flagged = format!("coalesce({}, '') <> '' OR coalesce({}, '') <> ''", quote("In memory"), quote("In event logs"));
        for column in addresses {
            keep.push(format!("{} NOT IN (SELECT lower(Address) FROM pcap_remote WHERE {flagged})", value(column)));
        }
    }
    let carried = ["pcap_files", "pcap_credentials"].into_iter().filter(|t| has(t));
    if table == "pcap_remote" {
        for other in carried {
            let columns: &[&str] = if other == "pcap_files" { &["Source", "Destination"] } else { &["Client", "Server"] };
            for column in columns {
                keep.push(format!("{} NOT IN (SELECT {} FROM {other})", value("Address"), value(column)));
            }
        }
    } else if table != "pcap_dns" {
        for other in carried {
            keep.push(format!("({f} = '' OR {f} NOT IN (SELECT {f} FROM {other}))", f = text("WiresharkFilter")));
        }
        // Rows from Zeek logs name no stream, so there a file between the same two addresses counts.
        if has("pcap_files") {
            let [a, b] = addresses else { unreachable!("every table here has two sides") };
            let (a, b) = (value(a), value(b));
            let pair = |x: &str, y: &str| format!("SELECT {} || ' ' || {} FROM pcap_files WHERE {} = ''", value(x), value(y), text("WiresharkFilter"));
            let pairs = format!("{} UNION {}", pair("Source", "Destination"), pair("Destination", "Source"));
            keep.push(format!("({f} <> '' OR coalesce({a} || ' ' || {b}, '') NOT IN ({pairs}))", f = text("WiresharkFilter")));
        }
    }
    keep.insert(0, format!("({noisy})"));
    Ok(Some(keep.join(" AND ")))
}

/// SQL for a path in lower case with "/".
fn plain(expr: &str) -> String {
    format!(r"replace(lower({expr}), '\', '/')")
}

/// The same, counted from the volume root.
fn rooted(expr: &str) -> String {
    format!("regexp_replace({}, '{ROOT}', '')", plain(expr))
}

/// A form two sources agree on for a user's file.
fn profile_key(expr: &str) -> String {
    format!(r"regexp_replace({}, '{PROFILE}', '\1')", rooted(expr))
}

fn text(column: &str) -> String {
    format!("coalesce(CAST({} AS VARCHAR), '')", quote(column))
}

/// The path of the file a row is about, if the table has one.
fn subject(columns: &[String]) -> Option<String> {
    let has = |name: &str| columns.iter().any(|c| c == name);
    if has("ParentPath") && has("FileName") {
        return Some(format!("{} || '/' || {}", text("ParentPath"), text("FileName")));
    }
    // "SourceFile" is left out: it names the artifact that was read, not the file in question.
    ["path", "Path", "FullPath"].into_iter().find(|c| has(c)).map(text)
}

/// SQL that is true for the rows to keep, or None when this table is shown whole.
/// `rules` are the examiner's own lines: a folder or full path, or "name:file.exe".
pub fn keep(case: &Case, table: &str, columns: &[String], rules: &[String], values: &mut Vec<String>) -> Result<Option<String>> {
    // Traffic is judged by who it went to, not by any path.
    if table.starts_with("pcap_") {
        return Ok(noise(case, table, rules, values)?.map(|n| format!("NOT coalesce({n}, false)")));
    }
    // A shortcut to a system program says what the user did, and its arguments can say more.
    if table == "hidden_content" || table == "file_hashes" || table == "online_hashes" || table == "virustotal" || table == "mhr_hashes" || table == "bazaar_hashes" || table == crate::ti::TABLE || table == crate::yara::TABLE || table.starts_with("pcap_") || table.starts_with("lecmd") || table.starts_with("jlecmd") {
        return Ok(None);
    }
    let Some(subject) = subject(columns) else { return Ok(None) };
    let (raw, path) = (plain(&subject), rooted(&subject));
    // Some timeline rows carry a bare file name; a folder or full path can not be told from it.
    let placed = if table == "events" { format!("contains({raw}, '/')") } else { format!("{path} <> ''") };
    let mut known = vec![format!("regexp_matches({raw}, '{BUILTIN}')")];
    for rule in rules.iter().map(|r| r.trim()) {
        if rule.is_empty() || rule.starts_with('#') || rule.starts_with("domain:") || rule.starts_with("ip:") {
            continue;
        }
        if let Some(name) = rule.strip_prefix("name:").map(str::trim) {
            if !name.is_empty() {
                known.push(format!("regexp_extract({path}, '[^/]*$') = lower(?)"));
                values.push(name.to_string());
            }
            continue;
        }
        // A folder covers what is inside it; a full path covers itself. A rule naming a drive stays on
        // it; rows that name no drive are taken to be on C:.
        let drive = rule.get(..2).filter(|d| d.ends_with(':')).map(str::to_lowercase);
        let same_drive = match drive.as_deref() {
            Some("c:") => format!(" AND regexp_extract({raw}, '^[a-z]:') IN ('', ?)"),
            Some(_) => format!(" AND regexp_extract({raw}, '^[a-z]:') = ?"),
            None => String::new(),
        };
        // A rule that is only a drive or a volume name would cover everything, so it covers nothing.
        let wanted = format!("rtrim({}, '/')", rooted("?"));
        known.push(format!("({placed} AND {wanted} <> '' AND starts_with({path} || '/', {wanted} || '/'){same_drive})"));
        values.extend([rule.to_string(), rule.to_string()]);
        values.extend(drive);
    }
    let mut hide = vec![
        format!("({})", known.join(" OR ")),
        format!(r"NOT regexp_matches({raw}, '(^|/)\.\.(/|$)')"),
    ];
    if columns.iter().any(|c| c == "Arguments") {
        hide.push(format!("{} = ''", text("Arguments")));
    }
    if table == "events" {
        hide.push("coalesce(tag, '') = '' AND coalesce(note, '') = ''".into());
        hide.push("coalesce(artifact, '') NOT IN ('LECmd', 'JLECmd')".into());
        // A URL that looks like a Windows folder is still traffic.
        hide.push("NOT starts_with(coalesce(artifact, ''), 'Network:')".into());
    }
    if tool_tables(case)?.iter().any(|t| t == "hidden_content") && columns_of(case, "hidden_content")?.iter().any(|c| c == "path") {
        let flagged = profile_key(&text("path"));
        hide.push(format!("{} NOT IN (SELECT {flagged} FROM hidden_content)", profile_key(&subject)));
        // A bare name is all there is to compare with.
        hide.push(format!(
            "(contains({raw}, '/') OR {raw} NOT IN (SELECT regexp_extract({}, '[^/]*$') FROM hidden_content))",
            plain(&text("path"))
        ));
    }
    // A program that was altered after signing matters most where nobody looks.
    if tool_tables(case)?.iter().any(|t| t == "file_hashes") {
        let found = columns_of(case, "file_hashes")?;
        if found.iter().any(|c| c == "path") && found.iter().any(|c| c == "signature") {
            let odd = format!("signature IN ('{}', '{}', '{}')", signature::CHANGED, signature::BLOCKED, signature::PADDED);
            hide.push(format!(
                "{} NOT IN (SELECT {} FROM file_hashes WHERE {odd})",
                profile_key(&subject), profile_key(&text("path"))
            ));
            hide.push(format!(
                "(contains({raw}, '/') OR {raw} NOT IN (SELECT regexp_extract({}, '[^/]*$') FROM file_hashes WHERE {odd}))",
                plain(&text("path"))
            ));
        }
    }
    // Nor is a file left out that an online check found among malware samples or saw detected.
    let flags = [
        ("online_hashes", "in_malware_collection", "coalesce(in_malware_collection, '') <> ''"),
        ("virustotal", "result", "result = 'detected'"),
        ("mhr_hashes", "result", "result = 'detected'"),
        ("bazaar_hashes", "result", "result = 'listed'"),
    ];
    let tables = tool_tables(case)?;
    for (flagged, column, odd) in flags {
        if !tables.iter().any(|t| t == flagged) {
            continue;
        }
        let found = columns_of(case, flagged)?;
        if found.iter().any(|c| c == "path") && found.iter().any(|c| c == column) {
            hide.push(format!("{} NOT IN (SELECT {} FROM {flagged} WHERE {odd})", profile_key(&subject), profile_key(&text("path"))));
            hide.push(format!(
                "(contains({raw}, '/') OR {raw} NOT IN (SELECT regexp_extract({}, '[^/]*$') FROM {flagged} WHERE {odd}))",
                plain(&text("path"))
            ));
        }
    }
    let mut kept = format!("NOT coalesce({}, false)", hide.join(" AND "));
    if table == "events" {
        // Network events follow the rows they were made from.
        let mut everyday = Vec::new();
        for source in ["pcap_conversations", "pcap_dns", "pcap_tls", "pcap_http"] {
            if let Some(sql) = noise(case, source, rules, values)? {
                everyday.push(format!("(source_table = '{source}' AND source_row IN (SELECT rowid FROM {source} WHERE {sql}))"));
            }
        }
        if !everyday.is_empty() {
            kept = format!(
                "{kept} AND NOT coalesce(coalesce(tag, '') = '' AND coalesce(note, '') = '' AND ({}), false)",
                everyday.join(" OR ")
            );
        }
    }
    Ok(Some(kept))
}

#[cfg(test)]
mod tests {
    use crate::case::Case;
    use crate::query::{page, Filter};

    fn open(name: &str, sql: &str) -> (Case, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ah-known-{name}-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(sql).unwrap();
        (case, dir)
    }

    fn shown(case: &Case, table: &str, rules: &[&str]) -> Vec<String> {
        let filter = Filter { hide_known: true, known: rules.iter().map(|r| r.to_string()).collect(), ..Filter::default() };
        let result = page(case, table, &filter, 0, 100).unwrap();
        let at = result.columns.iter().position(|c| c == "path").unwrap();
        result.rows.iter().map(|r| r[at].clone().unwrap_or_default()).collect()
    }

    #[test]
    fn only_listed_and_system_rows_are_left_out() {
        let system = [
            r"C:\Windows\WinSxS\a\y.dll", r".\Windows\servicing", r"SYSVOL\Windows\SystemApps\a",
            r"\DEVICE\HARDDISKVOLUME2\WINDOWS\SYSTEM32\DRIVERSTORE\y.sys",
            r"C:\Program Files\WindowsApps\Microsoft.Paint_1_x64__8wekyb3d8bbwe\p.exe",
        ];
        let stays = [
            r"Users/bo/Windows/WinSxS/evil.exe", r".Windows\WinSxS\evil.exe", r"SysvolWindows\servicing\evil.exe",
            r"\\windows\servicing\evil.exe", r"E:\Windows\WinSxS\evil.exe", r"C:\Windows\WinSxS\..\Temp\evil.exe",
            r"C:\Windows\Microsoft.NET\Framework64\v4\MSBuild.exe", r"C:\Program Files\WindowsApps\microsoft.evil.exe",
            r"SYSVOL\Windows\System32\z.dll", r"Windows/WinSxS/a/x.dll",
        ];
        let rows: Vec<String> = system.iter().chain(&stays).map(|p| format!("('{p}')")).collect();
        let (case, dir) = open("paths", &format!(
            "CREATE TABLE demo_t(path VARCHAR); INSERT INTO demo_t VALUES {}, (NULL);
             CREATE TABLE hidden_content(path VARCHAR, severity VARCHAR);
             INSERT INTO hidden_content VALUES ('Windows/WinSxS/a/x.dll', 'low');",
            rows.join(", ")
        ));
        assert_eq!(page(&case, "demo_t", &Filter::default(), 0, 100).unwrap().hidden, 0);
        let left = shown(&case, "demo_t", &[]);
        assert_eq!(left.len(), stays.len() + 1, "{left:?}");
        assert!(stays.iter().all(|p| left.iter().any(|l| l == p)), "{left:?}");
        // Rules that would cover everything, nothing, or another drive change nothing.
        assert_eq!(shown(&case, "demo_t", &["C:\\", "Users/b", "# note", "", "name:", r"D:\Users\bo"]).len(), left.len());
        assert_eq!(shown(&case, "demo_t", &[r"C:\Users\bo\"]).len(), left.len() - 1);
        assert_eq!(shown(&case, "demo_t", &["name:Z.DLL"]).len(), left.len() - 1);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn everyday_traffic_is_left_out_and_anything_flagged_stays() {
        let (case, dir) = open("noise", r#"
            CREATE TABLE pcap_conversations(Protocol VARCHAR, "Source" VARCHAR, "Destination" VARCHAR, DestinationPort VARCHAR,
              Names VARCHAR, WiresharkFilter VARCHAR);
            INSERT INTO pcap_conversations VALUES
              ('UDP', '10.0.0.5', '239.255.255.250', '1900', NULL, 'udp.stream == 0'),
              ('TCP', '10.0.0.5', '203.0.113.1', '443', 'www.microsoft.com, c.msn.com', 'tcp.stream == 1'),
              ('TCP', '10.0.0.5', '203.0.113.2', '443', 'microsoft.com.evil.example', 'tcp.stream == 2'),
              ('TCP', '10.0.0.5', '203.0.113.3', '443', 'graph.microsoft.com', 'tcp.stream == 3'),
              ('TCP', '10.0.0.5', '203.0.113.4', '443', 'update.microsoft.com', 'tcp.stream == 4'),
              ('TCP', '10.0.0.5', '203.0.113.5', '80', 'download.windowsupdate.com', 'tcp.stream == 5'),
              ('TCP', '10.0.0.5', '203.0.113.6', '80', 'mine.example, www.bing.com', 'tcp.stream == 6'),
              ('TCP', '10.0.0.5', '203.0.113.7', '4444', NULL, 'tcp.stream == 7'),
              ('TCP', '10.0.0.5', '203.0.113.8', '80', 'www.bing.com', NULL),
              ('TCP', '10.0.0.5', '203.0.113.9', '80', 'www.bing.com', NULL);
            CREATE TABLE pcap_remote(Address VARCHAR, Names VARCHAR, "In memory" VARCHAR, "In event logs" VARCHAR);
            INSERT INTO pcap_remote VALUES ('203.0.113.4', 'update.microsoft.com', 'a.exe (4)', NULL);
            CREATE TABLE pcap_files("Source" VARCHAR, "Destination" VARCHAR, WiresharkFilter VARCHAR);
            INSERT INTO pcap_files VALUES ('203.0.113.5', '10.0.0.5', 'tcp.stream == 5'), ('203.0.113.8', '10.0.0.5', NULL);
            INSERT INTO events(id, artifact, source_table, source_row) SELECT rowid, 'Network: conversations', 'pcap_conversations', rowid FROM pcap_conversations;
        "#);
        let left = |rules: &[&str]| -> Vec<String> {
            let filter = Filter { hide_known: true, known: rules.iter().map(|r| r.to_string()).collect(), ..Filter::default() };
            let result = page(&case, "pcap_conversations", &filter, 0, 100).unwrap();
            let at = result.columns.iter().position(|c| c == "Destination").unwrap();
            let events = page(&case, "events", &filter, 0, 100).unwrap().total;
            assert_eq!(events, result.total, "the timeline follows the table");
            result.rows.iter().map(|r| r[at].clone().unwrap_or_default().replace("203.0.113.", "")).collect()
        };
        // Look-alikes, the file service, what memory names, what carried a file and the unnamed stay.
        assert_eq!(left(&[]), ["2", "3", "4", "5", "6", "7", "8"]);
        assert_eq!(left(&["domain:mine.example"]), ["2", "3", "4", "5", "7", "8"]);
        assert_eq!(left(&["ip:203.0.113.7", "domain:graph.microsoft.com"]), ["2", "4", "5", "6", "8"]);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn timeline_and_shortcuts_keep_what_they_should() {
        let (case, dir) = open("events", r"
            CREATE TABLE hidden_content(path VARCHAR, severity VARCHAR);
            INSERT INTO hidden_content VALUES ('C/Users/bo/x.jpg', 'high');
            INSERT INTO events(id, artifact, path) VALUES
              (1, 'MFTECmd', 'setup.exe'), (2, 'MFTECmd', 'x.jpg'), (3, 'LECmd', 'C:\Tools\a.exe'),
              (4, 'AmcacheParser', 'C:\Tools\a.exe'), (5, 'LECmd', 'C:\Users\bo\x.jpg'), (6, 'PECmd', 'C:\Users\bo\x.jpg'),
              (7, 'PECmd', 'C:\Tools\b.exe');
            INSERT INTO tags VALUES (7, 'seen', '', now()::TIMESTAMP);
            CREATE TABLE lecmd_lnk(path VARCHAR); INSERT INTO lecmd_lnk VALUES ('C:\Windows\WinSxS\a.exe');
            CREATE TABLE demo_t(path VARCHAR, Arguments VARCHAR);
            INSERT INTO demo_t VALUES ('C:\Tools\a.exe', '/c evil'), ('C:\Tools\a.exe', NULL);");
        let rules = [r"C:\setup.exe", r"C:\Tools", r"C:\Users\bo"];
        // Only the Amcache row has nothing that speaks for keeping it.
        assert_eq!(shown(&case, "events", &rules).len(), 6);
        assert_eq!(shown(&case, "events", &["name:x.jpg", "name:setup.exe"]).len(), 6);
        assert_eq!(shown(&case, "lecmd_lnk", &rules).len(), 1);
        assert_eq!(shown(&case, "demo_t", &rules).len(), 1);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
