//! Look inside one file of the evidence without any other program. The file is
//! copied into the case first; evidence content is only ever read, never run.
use crate::case::Case;
use crate::evidence::{safe_relpath, Item, Source};
use anyhow::{anyhow, bail, Context, Result};
use rusqlite::types::ValueRef;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

const MAX_READ: u64 = 32 << 20;
const MAX_TEXT: u64 = 1 << 20;
const MAX_CELL: usize = 4000;

#[derive(Debug, Serialize)]
pub struct Info {
    pub path: String,
    pub name: String,
    pub size: u64,
    /// "text", "image", "sqlite", "registry" or "binary".
    pub kind: &'static str,
    pub mime: &'static str,
    pub md5_ok: Option<bool>,
}

#[derive(Debug, Serialize)]
pub struct Text {
    pub text: String,
    pub truncated: bool,
}

#[derive(Debug, Serialize)]
pub struct Rows {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
}

#[derive(Clone)]
pub struct Opened {
    pub path: String,
    pub local: PathBuf,
    pub md5_ok: Option<bool>,
}

/// How a path from any tool is compared with a path in the evidence.
fn normalize(path: &str) -> String {
    let path = path.trim().trim_matches('"').replace('\\', "/").to_lowercase();
    let path = path.strip_prefix("file:///").unwrap_or(&path);
    let path = path.strip_prefix("./").unwrap_or(path);
    let path = match path.as_bytes() {
        [_, b':', ..] => &path[2..],
        _ => path,
    };
    path.trim_start_matches('/').to_string()
}

struct Evidence {
    source: Source,
    items: Vec<Item>,
    index: HashMap<String, usize>,
}

impl Evidence {
    fn open(path: &Path) -> Result<Evidence> {
        let source = Source::open(path)?;
        let items = source.items();
        let mut index: HashMap<String, usize> = HashMap::new();
        for (at, item) in items.iter().enumerate() {
            // Images can list a name more than once; the first entry with data is the file.
            let best = index.entry(normalize(&item.path)).or_insert(at);
            if items[*best].size == 0 && item.size > 0 {
                *best = at;
            }
        }
        Ok(Evidence { source, items, index })
    }

    fn find(&self, path: &str) -> Option<&Item> {
        let wanted = normalize(path);
        if let Some(at) = self.index.get(&wanted) {
            return Some(&self.items[*at]);
        }
        // A collected folder may keep the drive as its first part ("C/Users/...").
        let tail = format!("/{wanted}");
        let at = self.index.iter().filter(|(k, _)| k.ends_with(&tail)).map(|(_, at)| *at);
        at.min_by_key(|at| (self.items[*at].size == 0, *at)).map(|at| &self.items[at])
    }
}

/// Keeps the evidence listing and the copies made so far while a case is open.
#[derive(Default)]
pub struct Viewer {
    evidence: Option<Evidence>,
    opened: HashMap<String, Opened>,
}

impl Viewer {
    /// `path` is an evidence path, or "case:<relative>" for a file the case made itself.
    pub fn open(&mut self, case: &Case, path: &str) -> Result<Opened> {
        if let Some(inside) = path.strip_prefix("case:") {
            let local = case.folder.join(safe_relpath(inside));
            let real = local.canonicalize().context("the file is not there (removed by antivirus?)")?;
            if !real.starts_with(case.folder.canonicalize()?) || !real.is_file() {
                bail!("not a file of this case");
            }
            return Ok(Opened { path: path.to_string(), local, md5_ok: None });
        }
        if let Some(known) = self.opened.get(path).filter(|o| o.local.is_file()) {
            return Ok(known.clone());
        }
        if self.evidence.is_none() {
            let folder: String = case
                .db
                .query_row("SELECT value FROM info WHERE key = 'evidence'", [], |r| r.get(0))
                .map_err(|_| anyhow!("the case has no evidence yet"))?;
            self.evidence = Some(Evidence::open(Path::new(&folder))?);
        }
        let evidence = self.evidence.as_ref().expect("just opened");
        let item = evidence.find(path).ok_or_else(|| anyhow!("this file is not in the evidence"))?;
        let key = format!("{:x}", Sha256::digest(item.path.as_bytes()));
        let folder = case.folder.join("view").join(&key[..16]);
        if folder.exists() {
            std::fs::remove_dir_all(&folder)?;
        }
        let name = safe_relpath(item.path.rsplit('/').next().unwrap_or("file"));
        let done = evidence.source.extract(item, &folder.join(&name))?;
        // A database is only complete with the journal that sits beside it.
        for suffix in ["-wal", "-shm", "-journal"] {
            if let Some(side) = evidence.index.get(&normalize(&format!("{}{suffix}", item.path))) {
                let mut beside = done.path.clone().into_os_string();
                beside.push(suffix);
                evidence.source.extract(&evidence.items[*side], Path::new(&beside))?;
            }
        }
        let opened = Opened { path: item.path.clone(), local: done.path, md5_ok: done.md5_ok };
        self.opened.insert(path.to_string(), opened.clone());
        Ok(opened)
    }
}

/// Take one entry of an opened archive into the case and name it as a "case:" path.
pub fn archive_entry(case: &Case, path: &str, file: &Opened, index: usize) -> Result<String> {
    let key = format!("{:x}", Sha256::digest(path.as_bytes()));
    let inside = format!("view/entries/{}/{index}", &key[..16]);
    let folder = case.folder.join(&inside);
    if folder.exists() {
        std::fs::remove_dir_all(&folder)?;
    }
    std::fs::create_dir_all(&folder)?;
    let made = crate::archive::extract(&file.local, index, &folder)?;
    let name = made.file_name().ok_or_else(|| anyhow!("the entry has no name"))?.to_string_lossy();
    Ok(format!("case:{inside}/{name}"))
}

const MAX_INSPECT: u64 = 200 << 20;

fn inspected(path: &str, file: &Opened) -> Result<(Vec<u8>, Vec<crate::hidden::Finding>)> {
    if std::fs::metadata(&file.local)?.len() > MAX_INSPECT {
        // An empty answer would read as "nothing hidden".
        bail!("the file is larger than {} MB and was not checked", MAX_INSPECT >> 20);
    }
    let data = std::fs::read(&file.local)?;
    let name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    let found = crate::hidden::inspect(name, &data);
    Ok((data, found))
}

/// What the file hides, if anything.
pub fn inspect(path: &str, file: &Opened) -> Result<Vec<crate::hidden::Finding>> {
    Ok(inspected(path, file)?.1)
}

/// Copy the hidden part that starts at `offset` into the case and name it as a "case:" path.
pub fn carve(case: &Case, path: &str, file: &Opened, offset: u64) -> Result<String> {
    let (data, found) = inspected(path, file)?;
    let part = found.iter().find(|f| f.offset == Some(offset)).ok_or_else(|| anyhow!("nothing hidden at that place"))?;
    let bytes = data.get(offset as usize..(offset + part.length) as usize).ok_or_else(|| anyhow!("the part is cut short"))?;
    let key = format!("{:x}", Sha256::digest(path.as_bytes()));
    let inside = format!("view/carved/{}", &key[..16]);
    std::fs::create_dir_all(case.folder.join(&inside))?;
    let name = format!("at_{offset}.{}", part.extension);
    std::fs::write(case.folder.join(&inside).join(&name), bytes).context("could not save the part (removed by antivirus?)")?;
    Ok(format!("case:{inside}/{name}"))
}

fn utf16(head: &[u8]) -> Option<bool> {
    if head.starts_with(&[0xFF, 0xFE]) {
        return Some(true);
    }
    if head.starts_with(&[0xFE, 0xFF]) {
        return Some(false);
    }
    // Windows often writes UTF-16 without a mark: every second byte is then zero.
    let pairs = head.len() / 2;
    let zeros = head.chunks_exact(2).filter(|p| p[1] == 0 && p[0] != 0).count();
    (pairs >= 8 && zeros * 10 >= pairs * 9).then_some(true)
}

fn sniff(head: &[u8]) -> (&'static str, &'static str) {
    if head.starts_with(b"SQLite format 3\0") {
        return ("sqlite", "");
    }
    if head.starts_with(b"regf") {
        return ("registry", "");
    }
    let image = if head.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if head.starts_with(&[0xFF, 0xD8, 0xFF]) {
        "image/jpeg"
    } else if head.starts_with(b"GIF87a") || head.starts_with(b"GIF89a") {
        "image/gif"
    } else if head.starts_with(b"BM") && head.get(6..10) == Some(&[0, 0, 0, 0]) {
        "image/bmp"
    } else if head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP") {
        "image/webp"
    } else if head.starts_with(&[0, 0, 1, 0]) {
        "image/x-icon"
    } else {
        ""
    };
    if !image.is_empty() {
        return ("image", image);
    }
    // Other formats worth naming, so a renamed file does not pass for something else.
    let other = [
        (&b"%PDF-"[..], "application/pdf"),
        (b"PK\x03\x04", "application/zip"),
        (b"7z\xBC\xAF\x27\x1C", "application/x-7z-compressed"),
        (b"Rar!\x1A\x07", "application/vnd.rar"),
        (b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", "application/x-ole-storage"),
        (b"MZ\x90\x00", "application/x-msdownload"),
    ];
    if let Some((_, mime)) = other.iter().find(|(magic, _)| head.starts_with(magic)) {
        return ("binary", mime);
    }
    if utf16(head).is_some() {
        return ("text", "");
    }
    let odd = head.iter().filter(|b| **b < 0x20 && !matches!(**b, b'\t' | b'\n' | b'\r' | 0x0C | 0x1B)).count();
    if !head.contains(&0) && odd * 100 <= head.len() {
        ("text", "")
    } else {
        ("binary", "")
    }
}

/// Text of a file's bytes; None when it does not read as text.
pub fn decode(data: &[u8]) -> Option<String> {
    if sniff(&data[..data.len().min(8192)]).0 != "text" {
        return None;
    }
    Some(as_text(data))
}

fn as_text(data: &[u8]) -> String {
    match utf16(&data[..data.len().min(8192)]) {
        Some(little) => {
            let marked = data.starts_with(&[0xFF, 0xFE]) || data.starts_with(&[0xFE, 0xFF]);
            let units = data[if marked { 2 } else { 0 }..]
                .chunks_exact(2)
                .map(|p| if little { u16::from_le_bytes([p[0], p[1]]) } else { u16::from_be_bytes([p[0], p[1]]) });
            char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect()
        }
        None => String::from_utf8_lossy(data.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(data)).into_owned(),
    }
}

pub fn bytes(local: &Path, offset: u64, length: u64) -> Result<Vec<u8>> {
    let mut file = std::fs::File::open(local)?;
    file.seek(SeekFrom::Start(offset))?;
    let mut data = Vec::new();
    file.take(length.min(MAX_READ)).read_to_end(&mut data)?;
    Ok(data)
}

pub fn info(file: &Opened) -> Result<Info> {
    let size = std::fs::metadata(&file.local).context("the copy is gone (removed by antivirus?)")?.len();
    let (kind, mime) = sniff(&bytes(&file.local, 0, 8192)?);
    let name = file.local.file_name().unwrap_or_default().to_string_lossy().into_owned();
    Ok(Info { path: file.path.clone(), name, size, kind, mime, md5_ok: file.md5_ok })
}

pub fn text(local: &Path) -> Result<Text> {
    let truncated = std::fs::metadata(local)?.len() > MAX_TEXT;
    Ok(Text { text: as_text(&bytes(local, 0, MAX_TEXT)?), truncated })
}

fn database(local: &Path) -> Result<rusqlite::Connection> {
    // This is the case's own copy, so a pending journal may be replayed into it.
    let db = rusqlite::Connection::open_with_flags(local, rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE)?;
    db.execute_batch("PRAGMA trusted_schema = OFF; PRAGMA query_only = ON;")?;
    Ok(db)
}

fn quote(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn table_names(db: &rusqlite::Connection) -> Result<Vec<String>> {
    let mut statement = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")?;
    let names = statement.query_map([], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?;
    Ok(names)
}

/// Each table with its number of rows; -1 when it can not be read.
pub fn sqlite_tables(local: &Path) -> Result<Vec<(String, i64)>> {
    let db = database(local)?;
    Ok(table_names(&db)?
        .into_iter()
        .map(|name| {
            let count = db.query_row(&format!("SELECT count(*) FROM {}", quote(&name)), [], |r| r.get(0)).unwrap_or(-1);
            (name, count)
        })
        .collect())
}

pub fn sqlite_rows(local: &Path, table: &str, offset: i64, limit: i64) -> Result<Rows> {
    let db = database(local)?;
    if !table_names(&db)?.iter().any(|t| t == table) {
        bail!("unknown table");
    }
    let sql = format!("SELECT * FROM {} LIMIT {} OFFSET {}", quote(table), limit.clamp(1, 1000), offset.max(0));
    let mut statement = db.prepare(&sql)?;
    let columns: Vec<String> = statement.column_names().iter().map(|c| c.to_string()).collect();
    let width = columns.len();
    let mut query = statement.query([])?;
    let mut rows = Vec::new();
    while let Some(row) = query.next()? {
        let mut cells = Vec::with_capacity(width);
        for at in 0..width {
            cells.push(match row.get_ref(at)? {
                ValueRef::Null => None,
                ValueRef::Integer(v) => Some(v.to_string()),
                ValueRef::Real(v) => Some(v.to_string()),
                ValueRef::Text(v) => Some(String::from_utf8_lossy(v).chars().take(MAX_CELL).collect()),
                ValueRef::Blob(v) => Some(format!("<{} bytes of binary data>", v.len())),
            });
        }
        rows.push(cells);
    }
    Ok(Rows { columns, rows })
}

/// A copy in <case>/export/files for use outside the app; never replaces an earlier one.
pub fn save_copy(case: &Case, file: &Opened) -> Result<PathBuf> {
    let folder = case.folder.join("export").join("files");
    std::fs::create_dir_all(&folder)?;
    let name = file.local.file_name().ok_or_else(|| anyhow!("no file name"))?;
    for n in 1..1000 {
        let dest = if n == 1 {
            folder.join(name)
        } else {
            folder.join(format!("{n}-{}", name.to_string_lossy()))
        };
        match std::fs::File::create_new(&dest) {
            Ok(mut out) => {
                std::io::copy(&mut std::fs::File::open(&file.local)?, &mut out)?;
                return Ok(dest);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e.into()),
        }
    }
    bail!("too many copies of this file already")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_file_is_found_read_and_copied() {
        let dir = std::env::temp_dir().join(format!("ah-view-{}", std::process::id()));
        let evidence = dir.join("evidence").join("Users").join("ann");
        std::fs::create_dir_all(&evidence).unwrap();
        std::fs::write(evidence.join("note.txt"), [0xFF, 0xFE, b'h', 0, b'i', 0]).unwrap();
        let db = rusqlite::Connection::open(evidence.join("a.db")).unwrap();
        db.execute_batch("CREATE TABLE t(a, b); INSERT INTO t VALUES (1, x'0000')").unwrap();
        drop(db);
        let case = Case::open(&dir.join("case")).unwrap();
        case.set("evidence", &dir.join("evidence").to_string_lossy()).unwrap();
        let mut viewer = Viewer::default();
        let note = viewer.open(&case, r"C:\Users\Ann\note.txt").unwrap();
        assert_eq!(info(&note).unwrap().kind, "text");
        assert_eq!(text(&note.local).unwrap().text, "hi");
        let database = viewer.open(&case, "Users/ann/a.db").unwrap();
        assert_eq!(info(&database).unwrap().kind, "sqlite");
        assert_eq!(sqlite_tables(&database.local).unwrap(), [("t".to_string(), 1)]);
        assert_eq!(sqlite_rows(&database.local, "t", 0, 10).unwrap().rows[0][1].as_deref(), Some("<2 bytes of binary data>"));
        let first = save_copy(&case, &note).unwrap();
        assert_ne!(save_copy(&case, &note).unwrap(), first);
        assert!(viewer.open(&case, "Users/ann/missing.txt").is_err());
        assert!(viewer.open(&case, "case:../evidence/Users/ann/note.txt").is_err());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
