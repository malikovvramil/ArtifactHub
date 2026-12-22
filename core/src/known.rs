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
    // A shortcut to a system program says what the user did, and its arguments can say more.
    if table == "hidden_content" || table == "file_hashes" || table == "online_hashes" || table == "virustotal" || table.starts_with("lecmd") || table.starts_with("jlecmd") {
        return Ok(None);
    }
    let Some(subject) = subject(columns) else { return Ok(None) };
    let (raw, path) = (plain(&subject), rooted(&subject));
    // Some timeline rows carry a bare file name; a folder or full path can not be told from it.
    let placed = if table == "events" { format!("contains({raw}, '/')") } else { format!("{path} <> ''") };
    let mut known = vec![format!("regexp_matches({raw}, '{BUILTIN}')")];
    for rule in rules.iter().map(|r| r.trim()) {
        if rule.is_empty() || rule.starts_with('#') {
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
    // Nor is a file left out that the online lookup also found among malware samples.
    if tool_tables(case)?.iter().any(|t| t == "online_hashes") {
        let found = columns_of(case, "online_hashes")?;
        if found.iter().any(|c| c == "path") && found.iter().any(|c| c == "in_malware_collection") {
            let odd = "coalesce(in_malware_collection, '') <> ''";
            hide.push(format!(
                "{} NOT IN (SELECT {} FROM online_hashes WHERE {odd})",
                profile_key(&subject), profile_key(&text("path"))
            ));
            hide.push(format!(
                "(contains({raw}, '/') OR {raw} NOT IN (SELECT regexp_extract({}, '[^/]*$') FROM online_hashes WHERE {odd}))",
                plain(&text("path"))
            ));
        }
    }
    // The same for anything an engine detects.
    if tool_tables(case)?.iter().any(|t| t == "virustotal") {
        let odd = "result = 'detected'";
        hide.push(format!("{} NOT IN (SELECT {} FROM virustotal WHERE {odd})", profile_key(&subject), profile_key(&text("path"))));
        hide.push(format!(
            "(contains({raw}, '/') OR {raw} NOT IN (SELECT regexp_extract({}, '[^/]*$') FROM virustotal WHERE {odd}))",
            plain(&text("path"))
        ));
    }
    Ok(Some(format!("NOT coalesce({}, false)", hide.join(" AND "))))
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
