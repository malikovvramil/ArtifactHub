//! The words inside every SQLite database of the evidence, so that search reaches the apps no
//! parser knows.
//!
//! A database is evidence: a copy is made in the case, with the journal beside it, opened with
//! trusted_schema off and only read.
use crate::evidence::{Item, Source};
use crate::{ingest, stop};
use anyhow::Result;
use rusqlite::types::ValueRef;
use rusqlite::{Connection, OpenFlags};
use std::collections::{HashMap, HashSet};
use std::io::{BufWriter, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

pub const TABLE: &str = "database_rows";
const MAGIC: &[u8] = b"SQLite format 3\0";
const MAX_SIZE: u64 = 200 << 20;
const TABLE_ROWS: usize = 20_000;
const DATABASE_ROWS: usize = 100_000;
const ALL_ROWS: usize = 1_000_000;
const ALL_BYTES: usize = 300 << 20;
const MAX_CELL: usize = 4_000;
const MAX_ROW: usize = 20_000;
/// Files that are not looked at: there are many of them and none is a database.
const SKIPPED: [&str; 25] = [
    "jpg", "jpeg", "png", "gif", "bmp", "ico", "tif", "webp", "exe", "dll", "sys", "msi", "cab", "zip", "7z", "rar", "gz",
    "jar", "mp3", "mp4", "avi", "lnk", "pf", "ttf", "pdf",
];

#[derive(Default)]
pub struct Indexed {
    pub databases: usize,
    pub rows: usize,
    pub unreadable: usize,
    pub too_large: usize,
    pub cut: usize,
    /// The limit for the whole case was reached, so some databases were not read.
    pub full: bool,
}

pub fn index(source: &Source, chosen: &[&Item], all: &[Item], out: &Path) -> Result<Indexed> {
    // An image can list a name more than once; the first entry with data is the file.
    let mut beside: HashMap<&str, &Item> = HashMap::new();
    for item in all.iter().filter(|i| i.size > 0) {
        beside.entry(item.path.as_str()).or_insert(item);
    }
    let mut done = Indexed::default();
    let mut seen = HashSet::new();
    let mut csv = None;
    let mut bytes = 0;
    let work = out.join("work");
    for item in chosen {
        stop::check()?;
        let name = item.path.rsplit('/').next().unwrap_or("");
        let extension = name.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_lowercase());
        // The smallest database is one page of 512 bytes.
        if item.size < 512 || SKIPPED.contains(&extension.as_str()) || name.ends_with(".FileSlack") || !seen.insert(&item.path) {
            continue;
        }
        if !source.head(item, MAGIC.len()).is_ok_and(|head| head == MAGIC) {
            continue;
        }
        if item.size > MAX_SIZE {
            done.too_large += 1;
            continue;
        }
        if done.full {
            continue;
        }
        if work.exists() {
            std::fs::remove_dir_all(&work)?;
        }
        // A copy that antivirus takes away, or a damaged file, must not end the index.
        let Ok(copy) = source.extract(item, &work.join("db")) else {
            done.unreadable += 1;
            continue;
        };
        for suffix in ["-wal", "-journal"] {
            if let Some(side) = beside.get(format!("{}{suffix}", item.path).as_str()) {
                let mut path = copy.path.clone().into_os_string();
                path.push(suffix);
                let _ = source.extract(side, Path::new(&path));
            }
        }
        let user = ingest::user_of_path(&item.path).unwrap_or_default();
        let mut in_this = 0;
        let mut failed = None;
        let read = catch_unwind(AssertUnwindSafe(|| {
            read(&copy.path, &mut |table, text| {
                if done.rows >= ALL_ROWS || bytes >= ALL_BYTES {
                    done.full = true;
                    return false;
                }
                if in_this >= DATABASE_ROWS {
                    done.cut += 1;
                    return false;
                }
                let written = (|| -> Result<()> {
                    let file = match &mut csv {
                        Some(file) => file,
                        None => {
                            let mut file = BufWriter::new(std::fs::File::create(out.join("databases.csv"))?);
                            file.write_all(line(&["User", "path", "table_name", "text"]).as_bytes())?;
                            csv.insert(file)
                        }
                    };
                    file.write_all(line(&[&user, &item.path, table, &text]).as_bytes())?;
                    Ok(())
                })();
                if let Err(e) = written {
                    failed = Some(e);
                    return false;
                }
                in_this += 1;
                done.rows += 1;
                bytes += text.len();
                true
            })
        }));
        if let Some(e) = failed {
            return Err(e);
        }
        match read {
            Ok(Ok(read)) => {
                done.databases += 1;
                done.cut += read.cut;
                done.unreadable += usize::from(read.damaged);
            }
            _ => done.unreadable += 1,
        }
    }
    if work.exists() {
        // Left behind if antivirus holds it; the results do not depend on it.
        let _ = std::fs::remove_dir_all(&work);
    }
    if let Some(mut file) = csv {
        file.flush()?;
    }
    Ok(done)
}

/// The rows of one database as text, for a file added to the case. It is read from a further
/// copy in `work`, so that the case's copy stays as it was taken in.
pub fn text_of(file: &Path, work: &Path, limit: usize) -> Option<String> {
    let mut head = [0; 16];
    std::io::Read::read_exact(&mut std::fs::File::open(file).ok()?, &mut head).ok()?;
    if head != MAGIC {
        return None;
    }
    std::fs::create_dir_all(work).ok()?;
    let copy = work.join("db");
    std::fs::copy(file, &copy).ok()?;
    let mut all = String::new();
    let _ = catch_unwind(AssertUnwindSafe(|| {
        read(&copy, &mut |table, text| {
            all.push_str(table);
            all.push_str(": ");
            all.push_str(&text);
            all.push('\n');
            all.len() < limit
        })
    }));
    let _ = std::fs::remove_dir_all(work);
    Some(all).filter(|t| !t.is_empty())
}

struct Read {
    cut: usize,
    damaged: bool,
}

/// Hand every row that holds words to `take`, until it says to stop.
fn read(path: &Path, take: &mut dyn FnMut(&str, String) -> bool) -> Result<Read> {
    // Read-write so that SQLite can replay a WAL or roll back a hot journal on the copy.
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX)?;
    db.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;")?;
    let tables: Vec<String> = db
        // A virtual table needs its module; what it holds is in ordinary tables beside it.
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite\\_%' ESCAPE '\\' AND ifnull(sql, '') NOT LIKE 'CREATE VIRTUAL%' ORDER BY name")?
        .query_map([], |r| r.get::<_, String>(0))?
        .filter_map(|name| name.ok())
        .collect();
    let mut result = Read { cut: 0, damaged: false };
    for table in tables {
        let sql = format!("SELECT * FROM \"{}\" LIMIT {}", table.replace('"', "\"\""), TABLE_ROWS + 1);
        let Ok(mut statement) = db.prepare(&sql) else {
            result.damaged = true;
            continue;
        };
        let columns: Vec<String> = statement.column_names().iter().map(|c| c.to_string()).collect();
        let mut rows = statement.query([])?;
        let mut count = 0;
        loop {
            let row = match rows.next() {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(_) => {
                    result.damaged = true;
                    break;
                }
            };
            stop::check()?;
            if count >= TABLE_ROWS {
                result.cut += 1;
                break;
            }
            count += 1;
            let mut text = String::new();
            let mut words = false;
            for (at, column) in columns.iter().enumerate() {
                let value = match row.get_ref(at)? {
                    ValueRef::Null => continue,
                    ValueRef::Integer(number) => number.to_string(),
                    ValueRef::Real(number) => number.to_string(),
                    ValueRef::Text(value) => {
                        words = true;
                        String::from_utf8_lossy(value).into_owned()
                    }
                    // Many apps keep their JSON and messages in blobs.
                    ValueRef::Blob(value) => match std::str::from_utf8(value) {
                        Ok(value) if readable(value) => {
                            words = true;
                            value.to_string()
                        }
                        _ => continue,
                    },
                };
                if !text.is_empty() {
                    text.push_str(" | ");
                }
                text.push_str(column);
                text.push('=');
                text.extend(value.chars().filter(|c| *c != '\0').take(MAX_CELL));
                if text.len() >= MAX_ROW {
                    break;
                }
            }
            // A row of numbers only has nothing to search for.
            if words && !take(&table, text) {
                return Ok(result);
            }
        }
    }
    Ok(result)
}

fn readable(text: &str) -> bool {
    text.len() >= 4 && text.chars().take(200).all(|c| !c.is_control() || matches!(c, '\r' | '\n' | '\t'))
}

fn line(cells: &[&str]) -> String {
    cells.iter().map(|c| format!("\"{}\"", c.replace('"', "\"\""))).collect::<Vec<_>>().join(",") + "\r\n"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn words_of_any_database_are_indexed() {
        let dir = std::env::temp_dir().join(format!("ah-databases-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let app = dir.join("in/Users/ann/AppData/Local/SomeApp");
        std::fs::create_dir_all(&app).unwrap();
        std::fs::create_dir_all(dir.join("out")).unwrap();

        // What is still in the write-ahead log counts too.
        let db = Connection::open(app.join("live.db")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
             CREATE TABLE t(word TEXT); INSERT INTO t VALUES ('only in the log');",
        )
        .unwrap();
        let held = dir.join("in/Users/ann/copy");
        std::fs::create_dir_all(&held).unwrap();
        for name in ["live.db", "live.db-wal"] {
            std::fs::copy(app.join(name), held.join(name)).unwrap();
        }
        drop(db);
        std::fs::remove_file(app.join("live.db")).unwrap();
        // A name no parser knows, without a database extension.
        let db = Connection::open(app.join("store.dat")).unwrap();
        db.execute_batch(
            "CREATE TABLE notes(id INTEGER, body TEXT, raw BLOB);
             INSERT INTO notes VALUES (1, 'first findable note', CAST('{\"k\":\"blob words\"}' AS BLOB));
             INSERT INTO notes VALUES (2, NULL, x'00ff00ff');
             CREATE TABLE numbers(n INTEGER);
             INSERT INTO numbers VALUES (7);",
        )
        .unwrap();
        drop(db);
        std::fs::write(app.join("broken.db"), [MAGIC, &[0x55; 1000]].concat()).unwrap();
        std::fs::write(app.join("plain.db"), "not a database ".repeat(100)).unwrap();

        let source = Source::open(&dir.join("in")).unwrap();
        let items = source.items();
        let chosen: Vec<&Item> = items.iter().collect();
        let done = index(&source, &chosen, &items, &dir.join("out")).unwrap();
        assert_eq!((done.databases, done.rows, done.unreadable, done.cut), (2, 2, 1, 0));
        let csv = std::fs::read_to_string(dir.join("out/databases.csv")).unwrap();
        for word in ["first findable note", "blob words", "only in the log", "notes", "Users/ann/copy/live.db"] {
            assert!(csv.contains(word), "{word}: {csv}");
        }
        assert!(!dir.join("out/work").exists());
        assert!(text_of(&app.join("store.dat"), &dir.join("words"), 1000).unwrap().contains("notes: id=1 | body=first findable note"));
        assert!(text_of(&app.join("plain.db"), &dir.join("words"), 1000).is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
