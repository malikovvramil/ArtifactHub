//! `WebCacheV01.dat`: what Internet Explorer and every program using WinINet (mshta, Office,
//! scripts) kept of its web history, cache, cookies and downloads. It is an ESE database that is
//! normally left "dirty", so its logs are first replayed on a private copy by Windows' own
//! esentutl; the pages are then read by `ese`, which only ever reads.
use crate::ese::{number, text, Db, Table, Value, LONG_TEXT, TEXT};
use crate::native::write_csv;
use crate::{process, toolmgr};
use anyhow::{bail, Context, Result};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

/// Most entries read from one database.
const ENTRY_LIMIT: usize = 1_000_000;
const HEADER_LIMIT: usize = 2000;
const REPLAY_TIME: Duration = Duration::from_secs(300);

const HEADER: [&str; 13] = [
    "Kind", "Container", "Url", "AccessedTime", "ModifiedTime", "CreatedTime", "ExpiryTime", "FileName", "CachedPath",
    "DownloadedTo", "FileSize", "AccessCount", "ResponseHeaders",
];

const ENTRY_COLUMNS: [&str; 10] = [
    "Url", "Filename", "AccessedTime", "ModifiedTime", "CreationTime", "ExpiryTime", "FileSize", "AccessCount",
    "SecureDirectory", "ResponseHeaders",
];

struct WorkDir(PathBuf);

impl Drop for WorkDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Write webcache_entries.csv and say how the database was read.
pub fn parse(input: &Path, out: &Path) -> Result<String> {
    let work = WorkDir(out.join(".webcache-work"));
    std::fs::create_dir(&work.0).with_context(|| format!("cannot create {}", work.0.display()))?;
    let (copy, mut said) = open_copy(input, &work.0)?;
    let (rows, damaged) = entries(&copy)?;
    said.push_str(&format!("\n{} entries read", rows.len()));
    write_csv(&out.join("webcache_entries.csv"), &HEADER, &rows)?;
    if damaged > 0 {
        // What could be read is written and loaded all the same.
        bail!("WebCache only partly read ({damaged} pages or records could not be used). {said}");
    }
    Ok(said)
}

/// Not fs::copy: it would carry over a read-only attribute.
fn copy_file(from: &Path, to: &Path) -> Result<()> {
    let mut reader = std::fs::File::open(from).with_context(|| format!("cannot open {}", from.display()))?;
    std::io::copy(&mut reader, &mut std::fs::File::create(to)?)?;
    Ok(())
}

/// A copy of the database in `work`, with its logs replayed where that works.
fn open_copy(input: &Path, work: &Path) -> Result<(PathBuf, String)> {
    let name = input.file_name().context("no file name")?;
    let copy = work.join(name);
    copy_file(input, &copy)?;
    if Db::open(&copy)?.clean {
        return Ok((copy, "database was closed cleanly".into()));
    }
    let mut logs = false;
    for entry in input.parent().into_iter().filter_map(|p| std::fs::read_dir(p).ok()).flatten().flatten().take(1000) {
        let file = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let log = file.starts_with("v01") && [".log", ".chk", ".jrs"].iter().any(|e| file.ends_with(e));
        if (log || file.ends_with(".jfm")) && entry.path().is_file() {
            copy_file(&entry.path(), &work.join(entry.file_name()))?;
            logs |= file.ends_with(".log");
        }
    }
    let why = if !logs {
        "no log files beside it".to_string()
    } else {
        match replay(work) {
            Ok(0) if Db::open(&copy).is_ok_and(|db| db.clean) => {
                return Ok((copy, "database was not closed cleanly; its logs were replayed on a copy".into()));
            }
            Ok(code) => format!("esentutl ended with code {code}"),
            Err(error) => format!("{error:#}"),
        }
    };
    crate::stop::check()?;
    // A failed replay may have left the copy half changed.
    copy_file(input, &copy)?;
    Ok((copy, format!("database was not closed cleanly and its logs could not be replayed ({why}); the newest entries can be missing")))
}

fn replay(work: &Path) -> Result<i32> {
    let windows = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| r"C:\Windows".into());
    let with = |switch: &str| {
        let mut argument = std::ffi::OsString::from(switch);
        argument.push(work);
        argument
    };
    let log = std::fs::File::create(work.join("esentutl.txt"))?;
    let mut command = Command::new(windows.join("System32").join("esentutl.exe"));
    // /d is what keeps recovery on the copies: without it the logs name the original paths,
    // which on the examiner's computer may be the examiner's own database.
    command.args(["/r", "V01"]).arg(with("/l")).arg(with("/s")).arg(with("/d")).args(["/i", "/o"]);
    let child = toolmgr::hidden(&mut command)
        .current_dir(work)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .context("esentutl could not be started")?;
    process::wait(child, REPLAY_TIME)
}

/// FILETIME to "YYYY-MM-DD HH:MM:SS" UTC; empty for none and for impossible values.
fn time(value: &Value) -> String {
    let Value::Bytes(bytes) = value else { return String::new() };
    let seconds = (number(bytes) / 10_000_000).checked_sub(11_644_473_600);
    match seconds {
        // Up to the year 9999; "never expires" is far beyond.
        Some(s) if s > 0 && s < 253_402_300_800 => crate::engine::utc_text(UNIX_EPOCH + Duration::from_secs(s)),
        _ => String::new(),
    }
}

fn integer(value: &Value) -> String {
    match value {
        Value::Bytes(bytes) => number(bytes).to_string(),
        _ => String::new(),
    }
}

fn string(table: &Table, column: &str, value: &Value) -> String {
    match (table.column(column), value) {
        (Some(c), Value::Bytes(bytes)) if c.kind == TEXT || c.kind == LONG_TEXT => text(c, bytes),
        _ => String::new(),
    }
}

/// History entries are written "Visited: name@address" or ":YYYYMMDDYYYYMMDD: name@address".
fn address(url: &str) -> &str {
    let history = url.starts_with("Visited: ") || (url.starts_with(':') && url.get(1..17).is_some_and(|d| d.bytes().all(|b| b.is_ascii_digit())));
    if !history {
        return url;
    }
    url.split_once('@').map_or(url, |(_, rest)| rest)
}

fn kind(container: &str) -> &'static str {
    let name = container.to_ascii_lowercase();
    if name.starts_with("mshist") || name == "history" {
        "Web history"
    } else if name == "content" {
        "Cached file"
    } else if name.contains("cookie") {
        "Cookie"
    } else if name.contains("download") {
        "Download"
    } else {
        "Web cache entry"
    }
}

/// The local path inside a download record: a run of UTF-16 text that starts "X:\".
fn downloaded_to(blob: &[u8]) -> String {
    (0..2)
        .flat_map(|shift| {
            let units: Vec<u16> = blob.get(shift..).unwrap_or_default().chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect();
            units
                .split(|u| *u < 0x20 || (0xD800..0xF900).contains(u) || *u >= 0xFFF0)
                .map(String::from_utf16_lossy)
                .collect::<Vec<_>>()
        })
        .find(|s| {
            let b = s.as_bytes();
            b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\"
        })
        .unwrap_or_default()
}

/// The stored reply headers of a cached file, on one line.
fn headers(blob: &[u8]) -> String {
    if !blob.starts_with(b"HTTP/") {
        return String::new();
    }
    let shown: String = blob.iter().take(HEADER_LIMIT).map(|b| *b as char).filter(|c| *c != '\0').collect();
    shown.split("\r\n").filter(|l| !l.is_empty()).collect::<Vec<_>>().join(" | ")
}

struct Container {
    id: u64,
    name: String,
    directory: String,
    /// Eight characters per subfolder, picked by an entry's SecureDirectory.
    subfolders: String,
}

fn containers(db: &mut Db, tables: &[Table]) -> Result<(Vec<Container>, usize)> {
    let table = tables.iter().find(|t| t.name == "Containers").context("no Containers table: not a WebCache database")?;
    let columns = ["ContainerId", "Name", "Directory", "SecureDirectories"];
    let (mut rows, mut damaged) = db.rows(table, &columns, 10_000)?;
    damaged += db.resolve(table, &mut rows)?;
    let list = rows
        .iter()
        .filter_map(|r| {
            let Value::Bytes(id) = &r[0] else { return None };
            Some(Container {
                id: number(id),
                name: string(table, columns[1], &r[1]),
                directory: string(table, columns[2], &r[2]),
                subfolders: string(table, columns[3], &r[3]),
            })
        })
        .collect();
    Ok((list, damaged))
}

fn entries(database: &Path) -> Result<(Vec<Vec<String>>, usize)> {
    let mut db = Db::open(database)?;
    let tables = db.tables()?;
    let (containers, mut damaged) = containers(&mut db, &tables)?;
    let mut out = Vec::new();
    for container in containers {
        let name = format!("Container_{}", container.id);
        let Some(table) = tables.iter().find(|t| t.name == name) else { continue };
        let (mut rows, bad) = db.rows(table, &ENTRY_COLUMNS, ENTRY_LIMIT - out.len())?;
        damaged += bad + db.resolve(table, &mut rows)?;
        let kind = kind(&container.name);
        // Daily and weekly history keep ModifiedTime in the computer's local time, so it is
        // left out rather than shown as UTC.
        let local = container.name.to_ascii_lowercase().starts_with("mshist");
        for row in rows {
            let [url, file, accessed, modified, created, expiry, size, count, folder, reply] = &row[..] else { continue };
            let url = string(table, "Url", url);
            let file = string(table, "Filename", file);
            let blob = match reply {
                Value::Bytes(b) => b.as_slice(),
                _ => &[],
            };
            let cached = if file.is_empty() || container.directory.is_empty() {
                String::new()
            } else {
                let at = if let Value::Bytes(b) = folder { number(b) as usize } else { 0 };
                let sub = at.checked_mul(8).and_then(|i| container.subfolders.get(i..i.checked_add(8)?));
                let mut path = container.directory.trim_end_matches('\\').to_string();
                for part in sub.into_iter().chain([file.as_str()]) {
                    path.push('\\');
                    path.push_str(part);
                }
                path
            };
            out.push(vec![
                kind.to_string(),
                container.name.clone(),
                address(&url).to_string(),
                time(accessed),
                if local { String::new() } else { time(modified) },
                time(created),
                time(expiry),
                file,
                cached,
                if kind == "Download" { downloaded_to(blob) } else { String::new() },
                integer(size),
                integer(count),
                headers(blob),
            ]);
        }
        if out.len() >= ENTRY_LIMIT {
            damaged += 1;
            break;
        }
    }
    Ok((out, damaged))
}

#[cfg(test)]
mod tests;
