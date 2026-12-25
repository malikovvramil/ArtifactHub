//! Load tool CSVs into DuckDB and turn mapped columns into timeline events.
use crate::case::Case;
use crate::defs::Tool;
use crate::toolmgr::sha256;
use anyhow::Result;
use duckdb::{params, params_from_iter};
use regex::{Regex, RegexBuilder};
use std::path::Path;

pub fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

pub fn columns(case: &Case, table: &str) -> Result<Vec<String>> {
    let mut stmt = case.db.prepare(
        "SELECT column_name FROM information_schema.columns WHERE table_name = ? AND table_catalog = current_database() ORDER BY ordinal_position",
    )?;
    let rows = stmt.query_map(params![table], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Tables created from tool output (everything except the fixed schema and the app's own, which a
/// new run leaves alone). Only the open database's:
/// other computers' can be attached beside it for a moment (computers.rs).
pub fn tool_tables(case: &Case) -> Result<Vec<String>> {
    let mut stmt = case.db.prepare(
        "SELECT table_name FROM information_schema.tables WHERE table_catalog = current_database() AND table_name NOT IN \
         ('info','files','extracted','jobs','outputs','events','tags','kept_tags','samples','indicators','ti_results','inputs','not_examined') ORDER BY 1",
    )?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

pub fn table_name(tool: &Tool, csv: &Path) -> Result<String> {
    let file = csv.file_name().unwrap_or_default().to_string_lossy();
    for output in &tool.outputs {
        if RegexBuilder::new(&output.pattern).case_insensitive(true).build()?.is_match(&file) {
            return Ok(output.table.clone());
        }
    }
    // Drop run time stamps and database GUIDs so names stay stable between runs.
    let stem = csv.file_stem().unwrap_or_default().to_string_lossy().to_lowercase();
    let stem = Regex::new(r"^\d{14,}_|[_-][0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}")?.replace_all(&stem, "");
    let stem = Regex::new(r"\W+")?.replace_all(&stem, "_");
    let stem = stem.trim_matches('_');
    Ok(if stem.starts_with(&tool.id) { stem.to_string() } else { format!("{}_{stem}", tool.id) })
}

/// "Users/<name>/..." -> name
pub fn user_of_path(path: &str) -> Option<String> {
    let pattern = RegexBuilder::new(r"(?:^|/)(?:Users|Documents and Settings)/([^/]+)/").case_insensitive(true).build().ok()?;
    Some(pattern.captures(path)?[1].to_string())
}

/// SBECmd names its output "<user>_NTUSER.csv" and has no column for it.
pub fn user_of_output(csv: &Path) -> Option<String> {
    let name = csv.file_name()?.to_string_lossy().into_owned();
    let pattern = Regex::new(r"^(?:\d{14,}_)?(.+?)_(?:NTUSER|UsrClass)\.csv$").ok()?;
    Some(pattern.captures(&name)?[1].to_string())
}

pub fn load_csv(case: &Case, job: &str, tool: &Tool, csv: &Path, user: Option<&str>) -> Result<()> {
    let table = table_name(tool, csv)?;
    let path = csv.to_string_lossy();
    // parallel=false: tool output has quoted line breaks, which the parallel reader rejects.
    let read = "SELECT * FROM read_csv(?, header=true, all_varchar=true, delim=',', quote='\"', escape='\"', \
                null_padding=true, strict_mode=false, max_line_size=33554432, parallel=false)";
    let target = quote(&table);
    let mut stmt = case.db.prepare(&format!("DESCRIBE {read}"))?;
    let mut incoming: Vec<String> = stmt.query_map(params![path], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    let mut values: Vec<Option<String>> = Vec::new();
    let mut read = read.to_string();
    if !incoming.iter().any(|c| c.eq_ignore_ascii_case("user")) {
        read = read.replacen("SELECT *", "SELECT *, CAST(? AS VARCHAR) AS \"User\"", 1);
        values.push(user.map(String::from));
        incoming.push("User".into());
    }
    values.push(Some(path.to_string()));
    let sql = if columns(case, &table)?.is_empty() {
        format!("CREATE TABLE {target} AS {read}")
    } else {
        // New columns from another file are added before appending by name.
        let mut existing = columns(case, &table)?;
        for column in incoming {
            if !existing.iter().any(|c| c.eq_ignore_ascii_case(&column)) {
                case.db.execute_batch(&format!("ALTER TABLE {target} ADD COLUMN {} VARCHAR", quote(&column)))?;
                existing.push(column);
            }
        }
        format!("INSERT INTO {target} BY NAME {read}")
    };
    let rows = case.db.execute(&sql, params_from_iter(values))?;
    let rows = if sql.starts_with("CREATE") {
        case.db.query_row(&format!("SELECT count(*) FROM {target}"), [], |r| r.get::<_, i64>(0))?
    } else {
        rows as i64
    };
    case.db.execute("INSERT INTO outputs VALUES (?, ?, ?, ?, ?)", params![job, path, sha256(csv)?, table, rows])?;
    Ok(())
}

/// Built-in parsers do not write which file a row came from, so it is added here, and
/// files they saved become "case:" paths the app can open.
pub fn note_origin(case: &Case, tool: &Tool, csv: &Path, file: Option<&str>, out: &Path) -> Result<()> {
    let Some(file) = file else { return Ok(()) };
    let table = table_name(tool, csv)?;
    let (t, known) = (quote(&table), columns(case, &table)?);
    if !known.iter().any(|c| c == "SourceFile") {
        case.db.execute_batch(&format!("ALTER TABLE {t} ADD COLUMN SourceFile VARCHAR"))?;
    }
    case.db.execute(&format!("UPDATE {t} SET SourceFile = ? WHERE SourceFile IS NULL"), params![file])?;
    if known.iter().any(|c| c == "SavedAs") {
        let folder = out.strip_prefix(&case.folder)?.to_string_lossy().replace('\\', "/");
        case.db.execute(
            &format!("UPDATE {t} SET SavedAs = ? || SavedAs WHERE SavedAs <> '' AND NOT starts_with(SavedAs, 'case:')"),
            params![format!("case:{folder}/")],
        )?;
    }
    Ok(())
}

/// Turn the second, log-free registry run into a list of what the logs changed: the
/// value the hive file holds beside the value after the logs are applied.
pub fn note_log_changes(case: &Case) -> Result<()> {
    const AFTER: &str = "recmd_registry";
    const BEFORE: &str = "registry_without_logs";
    if columns(case, BEFORE)?.is_empty() {
        return Ok(());
    }
    let needed = ["HivePath", "KeyPath", "ValueName", "Description", "ValueData", "ValueData2", "ValueData3"];
    let complete = |table: &str| -> Result<bool> {
        let has = columns(case, table)?;
        Ok(needed.iter().all(|c| has.iter().any(|h| h == c)))
    };
    if complete(AFTER)? && complete(BEFORE)? {
        // One key and value can fill several rows, so each side is compared as a whole.
        // A hive only one of the two runs could read says nothing about its logs.
        let side = |table: &str, other: &str| {
            format!(
                "SELECT HivePath, KeyPath, coalesce(ValueName, '') AS ValueName, coalesce(Description, '') AS Description,
                        string_agg(DISTINCT v, ' ; ' ORDER BY v) AS data
                 FROM (SELECT *, concat_ws(' | ', ValueData, ValueData2, ValueData3) AS v FROM {table}
                       WHERE HivePath IN (SELECT HivePath FROM {other}))
                 GROUP BY ALL"
            )
        };
        case.db.execute_batch(&format!(
            "CREATE TABLE registry_log_changes AS
             SELECT HivePath, KeyPath, ValueName, Description, b.data AS InHiveFile, a.data AS AfterLogs
             FROM ({}) a FULL JOIN ({}) b USING (HivePath, KeyPath, ValueName, Description)
             WHERE a.data IS DISTINCT FROM b.data
             ORDER BY HivePath, KeyPath, ValueName",
            side(AFTER, BEFORE),
            side(BEFORE, AFTER),
        ))?;
    }
    case.db.execute_batch(&format!("DROP TABLE {BEFORE}"))?;
    Ok(())
}

/// Put remembered tags back; ones whose event is gone stay in kept_tags.
fn restore_tags(case: &Case) -> Result<()> {
    const SAME: &str = "e.ts_utc = k.ts_utc AND e.event_type = k.event_type AND e.artifact = k.artifact \
        AND e.path IS NOT DISTINCT FROM k.path AND e.description IS NOT DISTINCT FROM k.description";
    case.db.execute_batch(&format!(
        "INSERT OR REPLACE INTO tags SELECT min(e.id), k.tag, k.note, k.created_at FROM kept_tags k JOIN events e ON {SAME}
           GROUP BY k.tag, k.note, k.created_at, k.ts_utc, k.event_type, k.artifact, k.path, k.description;
         DELETE FROM kept_tags k WHERE EXISTS (SELECT 1 FROM events e WHERE {SAME});"
    ))?;
    Ok(())
}

/// Show evidence paths instead of the case's extracted copies. The CSVs keep the originals.
pub fn relativise_sources(case: &Case) -> Result<()> {
    // Tools read the copies where the run made them, which is not where they are kept.
    let prefixes = ["extracted", crate::engine::NEW_COPIES]
        .map(|folder| format!("{}{sep}{folder}{sep}", case.folder.display(), sep = std::path::MAIN_SEPARATOR));
    for table in tool_tables(case)? {
        for column in columns(case, &table)? {
            // Reading the extracted copy updates its access time, so that value is not evidence.
            if column == "SourceAccessed" {
                case.db.execute_batch(&format!("UPDATE {} SET {} = NULL", quote(&table), quote(&column)))?;
            }
            if ["SourceFile", "SourceFilename", "SourceName", "HivePath"].contains(&column.as_str()) {
                let (t, c) = (quote(&table), quote(&column));
                // Drop "<case>\extracted\<tool id>\".
                for prefix in &prefixes {
                    case.db.execute(
                        &format!("UPDATE {t} SET {c} = regexp_replace(substr({c}, length(?) + 1), '^[^\\\\/]+[\\\\/]', '') WHERE starts_with({c}, ?)"),
                        params![prefix, prefix],
                    )?;
                }
            }
        }
    }
    Ok(())
}

/// Fill "User" from profile paths and SIDs; drop the column where nothing is known.
pub fn attribute_users(case: &Case) -> Result<()> {
    const PROFILE: &str = r"(?i)(^|[\\/])(Users|Documents and Settings)[\\/]([^\\/]+)[\\/]";
    case.db.execute_batch("CREATE OR REPLACE TEMP TABLE profiles(sid VARCHAR, name VARCHAR)")?;
    let known = columns(case, "recmd_registry_profilelist")?;
    if ["KeyName", "ProfileImagePath"].iter().all(|c| known.iter().any(|k| k == c)) {
        case.db.execute(
            "INSERT INTO profiles SELECT DISTINCT KeyName, regexp_extract(ProfileImagePath, ?)
               FROM recmd_registry_profilelist WHERE starts_with(KeyName, 'S-1-5-21-')",
            params![r"[^\\/]+$"],
        )?;
    }
    for table in tool_tables(case)? {
        let cols = columns(case, &table)?;
        if !cols.iter().any(|c| c == "User") {
            continue;
        }
        let t = quote(&table);
        for column in ["SourceFile", "SourceFilename", "SourceName", "HivePath"] {
            if cols.iter().any(|c| c == column) {
                let c = quote(column);
                // Evidence paths only: a drive letter would be the examiner's own machine.
                case.db.execute(
                    &format!("UPDATE {t} SET \"User\" = regexp_extract({c}, ?, 3)
                              WHERE \"User\" IS NULL AND regexp_matches({c}, ?) AND NOT regexp_matches({c}, '^[A-Za-z]:')"),
                    params![PROFILE, PROFILE],
                )?;
            }
        }
        for column in ["SourceName", "SourceFile", "BatchKeyPath", "Sid"] {
            if cols.iter().any(|c| c == column) {
                case.db.execute(
                    &format!("UPDATE {t} SET \"User\" = p.name FROM profiles p
                              WHERE {t}.\"User\" IS NULL AND regexp_extract({t}.{}, 'S-1-5-21(-[0-9]+)+') = p.sid", quote(column)),
                    [],
                )?;
            }
        }
        let filled: i64 = case.db.query_row(&format!("SELECT count(\"User\") FROM {t}"), [], |r| r.get(0))?;
        if filled == 0 {
            case.db.execute_batch(&format!("ALTER TABLE {t} DROP COLUMN \"User\""))?;
        }
    }
    // Otherwise it is listed among the artifacts.
    case.db.execute_batch("DROP TABLE profiles")?;
    Ok(())
}

/// "Run {Name}" -> SQL concatenation; unknown columns become empty.
fn template(text: &str, known: &[String], values: &mut Vec<String>) -> String {
    let mut parts = Vec::new();
    let mut rest = text;
    while !rest.is_empty() {
        match (rest.find('{'), rest.find('}')) {
            (Some(open), Some(close)) if open < close => {
                if open > 0 {
                    parts.push("?".to_string());
                    values.push(rest[..open].to_string());
                }
                let column = &rest[open + 1..close];
                parts.push(if known.iter().any(|c| c == column) {
                    format!("coalesce({}, '')", quote(column))
                } else {
                    "''".to_string()
                });
                rest = &rest[close + 1..];
            }
            _ => {
                parts.push("?".to_string());
                values.push(rest.to_string());
                break;
            }
        }
    }
    if parts.is_empty() { "''".to_string() } else { parts.join(" || ") }
}

/// Empty the timeline, setting tags aside, before the tables behind it are replaced: an event
/// must never point at a row that is no longer the one it was made from.
pub fn clear_events(case: &Case) -> Result<()> {
    crate::gate::set_incomplete(&case.folder, true);
    case.transaction(|| set_aside_events(case))
}

/// `clear_events` as part of a load's own transaction.
pub fn set_aside_events(case: &Case) -> Result<()> {
    // Event ids change on every run, so remember tags by what the event says.
    // If a run is interrupted, tags stay in kept_tags and are restored by the next one.
    case.db.execute_batch(
        "CREATE TABLE IF NOT EXISTS kept_tags(ts_utc TIMESTAMP, event_type VARCHAR, artifact VARCHAR, path VARCHAR,
           description VARCHAR, tag VARCHAR, note VARCHAR, created_at TIMESTAMP);
         INSERT INTO kept_tags SELECT e.ts_utc, e.event_type, e.artifact, e.path, e.description, t.tag, t.note, t.created_at
           FROM tags t JOIN events e ON e.id = t.event_id;
         DELETE FROM events; DELETE FROM tags;",
    )?;
    Ok(())
}

/// Rows that go on the timeline. The zero dates of Windows, OLE, Unix and FAT mean "no time";
/// every other one stays, however old: a timestomped file is what an examiner looks for.
const REAL_TIME: &str = "ts IS NOT NULL AND ts > TIMESTAMP '1601-01-02' \
     AND ts NOT IN (TIMESTAMP '1899-12-30', TIMESTAMP '1970-01-01', TIMESTAMP '1980-01-01')";

pub fn build_events(case: &Case, tools: &[Tool]) -> Result<()> {
    clear_events(case)?;
    // An id is never used again, so a row still on a screen can not be taken for another event.
    let used: i64 = case.db.query_row(
        "SELECT coalesce(max(try_cast(value AS BIGINT)), 0) FROM info WHERE key = 'last_event_id'",
        [],
        |r| r.get(0),
    )?;
    case.db.execute_batch(&format!("CREATE OR REPLACE SEQUENCE event_id START {}", used + 1))?;
    for tool in tools {
        for output in &tool.outputs {
            let known = columns(case, &output.table)?;
            for event in &output.events {
                if !known.contains(&event.time) {
                    continue;
                }
                let column = |name: &str| if known.iter().any(|c| c == name) { quote(name) } else { "NULL".into() };
                let mut values = Vec::new();
                let kind = template(&event.kind, &known, &mut values);
                values.push(tool.name.clone());
                let description = template(&event.description, &known, &mut values);
                values.push(output.table.clone());
                // Volatility's marks for "no value" stay in its tables, but are not a path or a user.
                let value = |name: &str| match output.table.starts_with("mem_") {
                    true => format!("nullif(nullif({}, 'N/A'), '-')", column(name)),
                    false => column(name),
                };
                let sql = format!(
                    "INSERT INTO events SELECT nextval('event_id'), ts, {kind}, ?, {user}, {path}, \
                     coalesce(nullif(regexp_replace({description}, '^\\s+$', ''), ''), {path}, ''), ?, rid \
                     FROM (SELECT rowid AS rid, try_cast({time} AS TIMESTAMP) AS ts, * FROM {table}) \
                     WHERE {REAL_TIME}",
                    user = match known.iter().any(|c| c == "User") {
                        true => format!("coalesce(nullif({}, ''), \"User\")", value(&event.user)),
                        false => value(&event.user),
                    },
                    path = value(&event.path),
                    time = quote(&event.time),
                    table = quote(&output.table),
                );
                case.db.execute(&sql, params_from_iter(values))?;
            }
        }
    }
    // Stored in time order so that time filters can skip whole blocks.
    case.db.execute_batch("CREATE OR REPLACE TABLE events AS SELECT * FROM events ORDER BY ts_utc, id")?;
    restore_tags(case)?;
    let last: i64 = case.db.query_row("SELECT coalesce(max(id), ?) FROM events", params![used], |r| r.get(0))?;
    case.set("last_event_id", &last.to_string())?;
    crate::gate::set_incomplete(&case.folder, false);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_times_stay_on_the_timeline_and_zero_dates_do_not() {
        let db = duckdb::Connection::open_in_memory().unwrap();
        let kept: String = db
            .query_row(
                &format!(
                    "SELECT string_agg(CAST(year(ts) AS VARCHAR), ',' ORDER BY ts) FROM (SELECT CAST(t AS TIMESTAMP) AS ts FROM \
                     (VALUES ('1601-01-01'), ('1899-12-30'), ('1970-01-01'), ('1980-01-01'), (NULL), \
                     ('1970-01-01 00:00:01'), ('1975-06-01'), ('2020-09-19')) v(t)) WHERE {REAL_TIME}"
                ),
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(kept, "1970,1975,2020");
    }

    #[test]
    fn rows_are_attributed_to_users() {
        let dir = std::env::temp_dir().join(format!("ah-users-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(
            "CREATE TABLE recmd_registry_profilelist(KeyName VARCHAR, ProfileImagePath VARCHAR, \"User\" VARCHAR);
             INSERT INTO recmd_registry_profilelist VALUES ('S-1-5-21-1-2-3-1001', 'C:\\Users\\ann', NULL);
             CREATE TABLE d_t(SourceFile VARCHAR, SourceName VARCHAR, \"User\" VARCHAR);
             INSERT INTO d_t VALUES ('C\\Users\\bob\\AppData\\History', NULL, NULL),
               (NULL, '$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$I1', NULL),
               ('C:\\Users\\examiner\\case\\x', NULL, NULL);",
        ).unwrap();
        attribute_users(&case).unwrap();
        let mut stmt = case.db.prepare("SELECT coalesce(\"User\", '-') FROM d_t ORDER BY rowid").unwrap();
        let users: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        assert_eq!(users, ["bob", "ann", "-"]);
        assert_eq!(user_of_path("C/Users/jim/NTUSER.DAT").as_deref(), Some("jim"));
        assert_eq!(user_of_output(Path::new("jane.doe_UsrClass.csv")).as_deref(), Some("jane.doe"));
        drop(stmt);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn tags_survive_a_new_run() {
        let dir = std::env::temp_dir().join(format!("ah-tags-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        let tools: Vec<Tool> = vec![serde_yaml_ng::from_str(
            "{id: d, name: D, exe: d.exe, select: [x], args: [], outputs: [{match: x, table: d_t, events: [{time: t, type: run, description: '{n}'}]}]}",
        ).unwrap()];
        case.db.execute_batch("CREATE TABLE d_t(t VARCHAR, n VARCHAR); INSERT INTO d_t VALUES ('2020-01-02 03:04:05','a');").unwrap();
        build_events(&case, &tools).unwrap();
        case.db.execute_batch("INSERT INTO tags SELECT id, 'bad', 'n', now()::TIMESTAMP FROM events").unwrap();
        // As in a run: emptied before the tables are replaced, built again after.
        clear_events(&case).unwrap();
        build_events(&case, &tools).unwrap();
        let tag: String = case.db.query_row("SELECT t.tag FROM tags t JOIN events e ON e.id = t.event_id", [], |r| r.get(0)).unwrap();
        assert_eq!(tag, "bad");
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
