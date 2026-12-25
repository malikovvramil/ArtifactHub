//! Files that sit outside the evidence, such as a saved web page or a note beside the triage
//! folder, taken into a case. Each is copied to <case>/added, hashed and listed with the files
//! under "case:added/". They are only ever read: the viewer works on a further copy.
use crate::case::Case;
use crate::engine::Progress;
use crate::evidence::{safe_relpath, unix_time};
use crate::files::{self, Opened};
use crate::{databases, docs, stop};
use anyhow::{anyhow, bail, Context, Result};
use duckdb::params;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};

/// How the path of every added file begins.
pub const ROOT: &str = "case:added/";
/// Their record: SHA-256, origin and text. A run of the tools must leave it alone.
pub const TABLE: &str = "added_files";

/// Limits of one "Add": what is chosen by mistake, or made to never end, must not fill the disk.
const MAX_FILES: usize = 10_000;
const MAX_ENTRIES: usize = 100_000;
const MAX_FILE: u64 = 2 << 30;
const MAX_TOTAL: u64 = 8 << 30;
const MAX_DEPTH: usize = 64;
/// Larger files are added, but their text is not searched.
const MAX_SEARCHED: u64 = 16 << 20;
const MAX_CHARS: usize = 2_000_000;
const MAX_PROBLEMS: usize = 100;

#[derive(Debug, Default, Serialize)]
pub struct Added {
    pub files: usize,
    /// What was left out, or added but not searched.
    pub problems: Vec<String>,
}

#[derive(Default)]
struct Adding {
    added: Added,
    unlisted: usize,
    bytes: u64,
    /// The new folders or files under <case>/added, removed again if the whole addition fails.
    roots: Vec<PathBuf>,
}

impl Adding {
    fn problem(&mut self, said: String) {
        if self.added.problems.len() < MAX_PROBLEMS {
            self.added.problems.push(said);
        } else {
            self.unlisted += 1;
        }
    }
}

/// Take files and folders into the case. Either all that could be read is recorded, or, when
/// cancelled, nothing.
pub fn add(case: &Case, sources: &[PathBuf], progress: Progress) -> Result<Added> {
    let _loading = crate::gate::load(&case.folder, progress)?;
    case.db.execute_batch("BEGIN")?;
    let mut adding = Adding::default();
    let done = take_all(case, sources, progress, &mut adding);
    // With nothing taken the case is left as it was, without an empty table.
    let keep = done.is_ok() && adding.added.files > 0;
    let ended = done.and_then(|()| Ok(case.db.execute_batch(if keep { "COMMIT" } else { "ROLLBACK" })?));
    if let Err(error) = ended {
        let _ = case.db.execute_batch("ROLLBACK");
        adding.roots.iter().for_each(|root| remove(root));
        return Err(error);
    }
    if adding.unlisted > 0 {
        let more = format!("and {} more problems", adding.unlisted);
        adding.added.problems.push(more);
    }
    Ok(adding.added)
}

fn remove(path: &Path) {
    let _ = if path.is_dir() { std::fs::remove_dir_all(path) } else { std::fs::remove_file(path) };
}

fn take_all(case: &Case, sources: &[PathBuf], progress: Progress, adding: &mut Adding) -> Result<()> {
    case.db.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {TABLE}(path VARCHAR, sha256 VARCHAR, size BIGINT, added_from VARCHAR,
           added_utc TIMESTAMP, text VARCHAR)"
    ))?;
    let inside = case.folder.canonicalize()?;
    std::fs::create_dir_all(case.folder.join("added"))?;
    for source in sources {
        stop::check()?;
        let shown = source.display();
        let real = match source.canonicalize() {
            Ok(real) => real,
            Err(e) => {
                adding.problem(format!("{shown}: not added: {e}"));
                continue;
            }
        };
        if real.starts_with(&inside) || inside.starts_with(&real) {
            adding.problem(format!("{shown}: not added: it holds the case folder or is inside it"));
            continue;
        }
        let before = adding.added.files;
        let root = free_name(case, source)?;
        let dest = case.folder.join("added").join(&root);
        adding.roots.push(dest.clone());
        if real.is_file() {
            take(case, &real, source, &root, adding)?;
        } else {
            let walk = walkdir::WalkDir::new(&real).follow_links(false).max_depth(MAX_DEPTH).sort_by_file_name();
            for (number, entry) in walk.into_iter().enumerate() {
                stop::check()?;
                if number >= MAX_ENTRIES || adding.added.files >= MAX_FILES {
                    adding.problem(format!("{shown}: too many files, the rest were not added"));
                    break;
                }
                let entry = match entry {
                    Ok(entry) => entry,
                    Err(e) => {
                        adding.problem(format!("not added: {e}"));
                        continue;
                    }
                };
                let Ok(rel) = entry.path().strip_prefix(&real) else { continue };
                if entry.file_type().is_dir() {
                    if entry.depth() == MAX_DEPTH {
                        adding.problem(format!("{}: folders nested too deeply were not added", entry.path().display()));
                    }
                } else if entry.file_type().is_file() {
                    let name = format!("{root}/{}", slashed(&safe_relpath(&rel.to_string_lossy())));
                    take(case, entry.path(), &source.join(rel), &name, adding)?;
                    if adding.added.files.is_multiple_of(100) {
                        progress(&format!("Adding: {} files", adding.added.files));
                    }
                } else {
                    adding.problem(format!("{}: a link, not followed", source.join(rel).display()));
                }
            }
        }
        if adding.added.files == before {
            remove(&dest);
            adding.roots.pop();
            adding.problem(format!("{shown}: nothing was added from it"));
        } else {
            let count = adding.added.files - before;
            progress(&format!("{shown}: added {count} {}", if count == 1 { "file" } else { "files" }));
        }
    }
    Ok(())
}

fn slashed(path: &Path) -> String {
    path.components().map(|c| c.as_os_str().to_string_lossy()).collect::<Vec<_>>().join("/")
}

/// A name under <case>/added that nothing has taken yet.
fn free_name(case: &Case, source: &Path) -> Result<String> {
    let base = source.file_name().map_or("folder".into(), |n| n.to_string_lossy().into_owned());
    let base = slashed(&safe_relpath(&base));
    for n in 1..1000 {
        let name = if n == 1 { base.clone() } else { format!("{n}-{base}") };
        let path = format!("{ROOT}{name}");
        let listed: i64 = case.db.query_row(
            &format!("SELECT count(*) FROM {TABLE} WHERE lower(path) = lower(?) OR starts_with(lower(path), lower(?))"),
            params![path, format!("{path}/")],
            |r| r.get(0),
        )?;
        if listed == 0 && !case.folder.join("added").join(&name).exists() {
            return Ok(name);
        }
    }
    bail!("too many added items are named {base}")
}

/// Copy while hashing. `dest` must not exist, and is not left half written.
fn copy(from: &Path, dest: &Path, limit: u64) -> Result<(u64, String)> {
    let mut input = std::fs::File::open(from)?;
    if let Some(parent) = dest.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let mut output = std::fs::File::create_new(dest)?;
    let mut work = || -> Result<(u64, String)> {
        let (mut hash, mut size, mut buffer) = (Sha256::new(), 0u64, vec![0u8; 1 << 16]);
        loop {
            stop::check()?;
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            size += read as u64;
            if size > limit {
                bail!("it is over the size limit ({} MB left)", limit >> 20);
            }
            hash.update(&buffer[..read]);
            output.write_all(&buffer[..read])?;
        }
        Ok((size, format!("{:x}", hash.finalize())))
    };
    let done = work();
    if done.is_err() {
        drop(output);
        let _ = std::fs::remove_file(dest);
    }
    done
}

/// The words of a file, as the content search of the evidence reads them.
fn words(copy: &Path, name: &str) -> Option<String> {
    let data = std::fs::read(copy).ok()?;
    let text = catch_unwind(AssertUnwindSafe(|| match docs::text_of_bytes(&data, name) {
        Ok(Some(text)) => Some(text),
        _ => files::decode(&data),
    }))
    .ok()??;
    Some(text).filter(|t| !t.trim().is_empty())
}

/// One file; `name` is its place under "case:added/". A file that cannot be read is a problem
/// to report, not the end of the addition.
fn take(case: &Case, from: &Path, origin: &Path, name: &str, adding: &mut Adding) -> Result<()> {
    let shown = origin.display();
    let meta = match std::fs::metadata(from) {
        Ok(meta) => meta,
        Err(e) => {
            adding.problem(format!("{shown}: not added: {e}"));
            return Ok(());
        }
    };
    let dest = case.folder.join("added").join(safe_relpath(name));
    let limit = MAX_FILE.min(MAX_TOTAL - adding.bytes);
    let (size, sha256) = match copy(from, &dest, limit) {
        Ok(done) => done,
        Err(e) => {
            stop::check()?;
            adding.problem(format!("{shown}: not added: {e:#}"));
            return Ok(());
        }
    };
    let file_name = name.rsplit('/').next().unwrap_or(name);
    let mut text = None;
    if size > MAX_SEARCHED {
        adding.problem(format!("{shown}: added, but too large for its text to be searched"));
    } else if let Some(read) = databases::text_of(&dest, &case.folder.join("view").join("words"), 2_000_000).or_else(|| words(&dest, file_name)) {
        let mut chars = read.chars().filter(|c| *c != '\0');
        text = Some(chars.by_ref().take(MAX_CHARS).collect::<String>());
        if chars.next().is_some() {
            adding.problem(format!("{shown}: only the first {MAX_CHARS} characters are searched"));
        }
    }
    let path = format!("{ROOT}{name}");
    case.db.execute(
        "INSERT INTO files VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
        params![path, file_name, size as i64, unix_time(meta.created()), unix_time(meta.modified()), unix_time(meta.accessed())],
    )?;
    case.db.execute(
        &format!("INSERT INTO {TABLE} VALUES (?, ?, ?, ?, now() AT TIME ZONE 'UTC', ?)"),
        params![path, sha256, size as i64, std::path::absolute(origin)?.to_string_lossy(), text],
    )?;
    adding.bytes += size;
    adding.added.files += 1;
    Ok(())
}

fn recorded(case: &Case, path: &str) -> Option<String> {
    let sql = format!("SELECT sha256 FROM {TABLE} WHERE path = ?");
    case.db.query_row(&sql, params![path], |r| r.get(0)).ok()
}

/// Where an added file is stored. Only for reading it through: see `open`.
pub(crate) fn stored(case: &Case, path: &str) -> Result<PathBuf> {
    recorded(case, path).ok_or_else(|| anyhow!("this file was not added to the case"))?;
    let stored = case.folder.join(safe_relpath(path.strip_prefix("case:").unwrap_or(path)));
    let real = stored.canonicalize().context("the file is not there (removed by antivirus?)")?;
    if !real.starts_with(case.folder.canonicalize()?.join("added")) || !real.is_file() {
        bail!("not a file of this case");
    }
    Ok(real)
}

/// A working copy of an added file for the viewer, checked against the recorded SHA-256. The
/// stored one is never handed out: opening a database, say, can write to it.
pub(crate) fn open(case: &Case, path: &str) -> Result<Opened> {
    let sha256 = recorded(case, path).ok_or_else(|| anyhow!("this file was not added to the case"))?;
    let key = format!("{:x}", Sha256::digest(path.as_bytes()));
    let folder = case.folder.join("view").join(format!("added-{}", &key[..16]));
    if folder.exists() {
        std::fs::remove_dir_all(&folder)?;
    }
    let working = folder.join(safe_relpath(path.rsplit('/').next().unwrap_or("file")));
    let take = |path: &str, sha256: &str, dest: &Path| -> Result<()> {
        let stored = case.folder.join(safe_relpath(path.strip_prefix("case:").unwrap_or(path)));
        let real = stored.canonicalize().context("the file is not there (removed by antivirus?)")?;
        if !real.starts_with(case.folder.canonicalize()?.join("added")) || !real.is_file() {
            bail!("not a file of this case");
        }
        if copy(&real, dest, MAX_FILE)?.1 != sha256 {
            bail!("the stored copy no longer matches the SHA-256 recorded when it was added");
        }
        Ok(())
    };
    take(path, &sha256, &working)?;
    // A database is only complete with the journal that sits beside it.
    for suffix in ["-wal", "-shm", "-journal"] {
        let side = format!("{path}{suffix}");
        if let Some(sha256) = recorded(case, &side) {
            let mut beside = working.clone().into_os_string();
            beside.push(suffix);
            take(&side, &sha256, Path::new(&beside))?;
        }
    }
    Ok(Opened { path: path.to_string(), local: working, md5_ok: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::Viewer;
    use crate::{engine, query};

    #[test]
    fn added_files_are_listed_searched_viewed_and_kept() {
        let dir = std::env::temp_dir().join(format!("ah-added-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let notes = dir.join("notes").join("sub");
        std::fs::create_dir_all(&notes).unwrap();
        std::fs::write(notes.join("page.html"), "<p>zebrafinch at host.example.test</p>").unwrap();
        std::fs::write(dir.join("notes").join("blob.bin"), [0u8, 1, 2, 3]).unwrap();
        std::fs::write(dir.join("memo.txt"), "abc").unwrap();
        let evidence = dir.join("evidence");
        std::fs::create_dir_all(&evidence).unwrap();
        std::fs::write(evidence.join("old.txt"), "old words").unwrap();
        let case = Case::open(&dir.join("case")).unwrap();

        let sources = [dir.join("memo.txt"), dir.join("notes"), dir.join("memo.txt"), dir.join("missing"), dir.clone()];
        let done = add(&case, &sources, &|_| {}).unwrap();
        assert_eq!(done.files, 4, "{:?}", done.problems);
        assert_eq!(done.problems.len(), 2, "{:?}", done.problems);
        let one = |sql: &str| case.db.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        let listed = "SELECT string_agg(path, ',' ORDER BY path) FROM files";
        let expected = "case:added/2-memo.txt,case:added/memo.txt,case:added/notes/blob.bin,case:added/notes/sub/page.html";
        assert_eq!(one(listed), expected);
        // The known SHA-256 of "abc".
        assert_eq!(
            one("SELECT sha256 FROM added_files WHERE path = 'case:added/memo.txt'"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );

        // A run of the tools keeps them.
        engine::run(&case, &evidence, Some(&["content".to_string()]), &|_| {}).unwrap();
        assert_eq!(one(listed), format!("{expected},old.txt"));
        let filter = query::Filter { text: "zebrafinch".into(), ..Default::default() };
        assert_eq!(query::search(&case, &filter).unwrap(), [(TABLE.to_string(), 1)]);

        let mut viewer = Viewer::default();
        let page = viewer.open(&case, "case:added/notes/sub/page.html").unwrap();
        assert_eq!(files::info(&page).unwrap().kind, "text");
        // Writing to the working copy leaves the stored file alone.
        std::fs::write(&page.local, "changed").unwrap();
        let stored = case.folder.join("added").join("notes").join("sub").join("page.html");
        assert!(std::fs::read_to_string(&stored).unwrap().contains("zebrafinch"));
        std::fs::write(&stored, "tampered").unwrap();
        assert!(Viewer::default().open(&case, "case:added/notes/sub/page.html").is_err());
        assert!(Viewer::default().open(&case, "case:added/nothing").is_err());

        // Cancelled: nothing is recorded or left behind.
        stop::follow(std::sync::Arc::new(true.into()));
        assert!(add(&case, &[dir.join("memo.txt")], &|_| {}).is_err());
        stop::follow(Default::default());
        assert!(!case.folder.join("added").join("3-memo.txt").exists());
        assert_eq!(one(listed), format!("{expected},old.txt"));
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
