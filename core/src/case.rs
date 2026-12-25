//! A case is a folder holding case.duckdb, extracted artifacts and tool output.
use crate::computers::root_of;
use crate::evidence::InputHash;
use anyhow::{bail, Context, Result};
use duckdb::{params, Connection};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS info(key VARCHAR PRIMARY KEY, value VARCHAR);
CREATE TABLE IF NOT EXISTS files(path VARCHAR, name VARCHAR, size BIGINT, created TIMESTAMP,
  modified TIMESTAMP, accessed TIMESTAMP, record VARCHAR, md5 VARCHAR, sha1 VARCHAR);
CREATE TABLE IF NOT EXISTS extracted(source_path VARCHAR, local_path VARCHAR, sha256 VARCHAR,
  md5_ok BOOLEAN, error VARCHAR);
CREATE TABLE IF NOT EXISTS jobs(id VARCHAR, tool VARCHAR, exe_sha256 VARCHAR, command VARCHAR,
  status VARCHAR, exit_code INTEGER, started TIMESTAMP, finished TIMESTAMP, log_path VARCHAR);
CREATE TABLE IF NOT EXISTS outputs(job_id VARCHAR, path VARCHAR, sha256 VARCHAR, table_name VARCHAR, rows BIGINT);
CREATE TABLE IF NOT EXISTS events(id BIGINT, ts_utc TIMESTAMP, event_type VARCHAR, artifact VARCHAR,
  user_name VARCHAR, path VARCHAR, description VARCHAR, source_table VARCHAR, source_row BIGINT);
CREATE TABLE IF NOT EXISTS tags(event_id BIGINT PRIMARY KEY, tag VARCHAR, note VARCHAR, created_at TIMESTAMP);
CREATE TABLE IF NOT EXISTS inputs(kind VARCHAR, path VARCHAR, size BIGINT, sha256 VARCHAR, md5 VARCHAR,
  sha1 VARCHAR, stored_md5 VARCHAR, stored_sha1 VARCHAR, note VARCHAR, hashed TIMESTAMP);
CREATE TABLE IF NOT EXISTS not_examined(area VARCHAR, item VARCHAR, reason VARCHAR);
";

pub struct Case {
    pub folder: PathBuf,
    pub db: Connection,
}

/// Something of the evidence that was not read, or not as it is, for the report to say.
#[derive(Debug, Clone, PartialEq)]
pub struct Missed {
    pub area: &'static str,
    /// Empty when the reason says it all.
    pub item: String,
    pub reason: String,
}

/// A table that could not be read into the case, and why.
#[derive(Debug)]
pub struct BadTable {
    pub file: PathBuf,
    pub why: String,
}

impl std::fmt::Display for BadTable {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}: {}", self.file.display(), self.why)
    }
}

impl std::error::Error for BadTable {}

impl Case {
    pub fn open(folder: &Path) -> Result<Case> {
        std::fs::create_dir_all(folder)?;
        let folder = std::path::absolute(folder)?;
        let db = Connection::open(folder.join("case.duckdb"))?;
        db.execute_batch(SCHEMA)?;
        Ok(Case { folder, db })
    }

    /// Whether the folder already holds a case; `open` makes one where there is none.
    pub fn exists(folder: &Path) -> bool {
        folder.join("case.duckdb").is_file()
    }

    /// A second connection to the same case, for reading while a job writes through the first.
    pub fn another(&self) -> Result<Case> {
        Ok(Case { folder: self.folder.clone(), db: self.db.try_clone()? })
    }

    pub fn set(&self, key: &str, value: &str) -> Result<()> {
        self.db.execute("INSERT OR REPLACE INTO info VALUES (?, ?)", params![key, value])?;
        Ok(())
    }

    /// What the last disk run left out, in place of what the one before did.
    pub fn set_missed(&self, missed: &[Missed]) -> Result<()> {
        self.db.execute_batch("DELETE FROM not_examined")?;
        let mut appender = self.db.appender("not_examined")?;
        for m in missed {
            appender.append_row(params![m.area, m.item, m.reason])?;
        }
        appender.flush()?;
        Ok(())
    }

    /// All of `work` reaches the case, or none of it.
    pub fn transaction<T>(&self, work: impl FnOnce() -> Result<T>) -> Result<T> {
        self.db.execute_batch("BEGIN")?;
        match work() {
            Ok(done) => {
                self.db.execute_batch("COMMIT")?;
                Ok(done)
            }
            Err(error) => {
                let _ = self.db.execute_batch("ROLLBACK");
                Err(error)
            }
        }
    }

    /// A load as one transaction. A failed statement spoils a DuckDB transaction, so when a table
    /// can not be read (`BadTable`) all of it is done again with that one named as left out.
    pub fn load<T>(&self, mut work: impl FnMut(&HashMap<PathBuf, String>) -> Result<T>) -> Result<T> {
        let mut unreadable = HashMap::new();
        loop {
            match self.transaction(|| work(&unreadable)) {
                Ok(done) => return Ok(done),
                Err(error) => {
                    let bad = error.downcast::<BadTable>()?;
                    unreadable.insert(bad.file, bad.why);
                }
            }
        }
    }

    /// Note an evidence input in place of the earlier one of its kind; no hash until it is worked out.
    pub fn note_input(&self, kind: &str, path: &Path, hash: Option<&InputHash>, note: &str) -> Result<()> {
        self.db.execute("DELETE FROM inputs WHERE kind = ?", [kind])?;
        self.db.execute(
            "INSERT INTO inputs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,
               CASE WHEN ? THEN CAST(now() AT TIME ZONE 'UTC' AS TIMESTAMP) END)",
            params![
                kind,
                path.to_string_lossy(),
                hash.map(|h| h.size as i64),
                hash.map(|h| &h.sha256),
                hash.map(|h| &h.md5),
                hash.and_then(|h| h.sha1.as_ref()),
                hash.and_then(|h| h.stored_md5.as_ref()),
                hash.and_then(|h| h.stored_sha1.as_ref()),
                note,
                hash.is_some()
            ],
        )?;
        Ok(())
    }
}

/// What the examiner says about the case. One for all its computers, so it is a file beside the
/// first one's database and not a row in any of them.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Details {
    pub name: String,
    pub number: String,
    pub examiner: String,
}

const DETAILS: &str = "case.json";

pub fn details(folder: &Path) -> Details {
    std::fs::read(root_of(folder).join(DETAILS)).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default()
}

pub fn save_details(folder: &Path, details: &Details) -> Result<()> {
    let file = root_of(folder).join(DETAILS);
    // Written beside and renamed, so a stop half way does not leave half of it.
    let fresh = file.with_extension("json.new");
    std::fs::write(&fresh, serde_json::to_string_pretty(details)?)?;
    std::fs::rename(&fresh, &file)?;
    Ok(())
}

/// Folders a run works in, removed when it ends, however it ends.
pub struct Scrap(pub Vec<PathBuf>);

impl Drop for Scrap {
    fn drop(&mut self) {
        for folder in &self.0 {
            let _ = std::fs::remove_dir_all(folder);
        }
    }
}

/// The folders of a finished run, put where the earlier ones are. The earlier ones are kept
/// aside until `keep`; dropped before that, everything goes back where it was.
pub struct Swap(Vec<(PathBuf, PathBuf)>);

fn aside(place: &Path) -> PathBuf {
    let mut name = place.file_name().unwrap_or_default().to_os_string();
    name.push(".old");
    place.with_file_name(name)
}

/// Antivirus can hold a file of a folder for a moment after it was written.
fn rename(from: &Path, to: &Path) -> Result<()> {
    for _ in 0..50 {
        if std::fs::rename(from, to).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    std::fs::rename(from, to).with_context(|| format!("{} is in use: close what has it open", from.display()))
}

impl Swap {
    /// Each pair is the new folder and the place it takes. Either may not exist.
    pub fn new(folders: impl IntoIterator<Item = (PathBuf, PathBuf)>) -> Result<Swap> {
        let mut swap = Swap(Vec::new());
        for (fresh, place) in folders {
            let old = aside(&place);
            if place.exists() {
                if old.exists() {
                    std::fs::remove_dir_all(&old)?;
                }
                rename(&place, &old)?;
            }
            // Listed before the second step, so a failure there undoes the first.
            swap.0.push((fresh.clone(), place.clone()));
            if fresh.exists() {
                if let Some(parent) = place.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                rename(&fresh, &place)?;
            }
        }
        Ok(swap)
    }

    /// The new results are in: the earlier folders are not needed any more.
    pub fn keep(mut self) {
        for (_, place) in self.0.drain(..) {
            let _ = std::fs::remove_dir_all(aside(&place));
        }
    }
}

impl Drop for Swap {
    fn drop(&mut self) {
        for (fresh, place) in self.0.drain(..).rev() {
            if !fresh.exists() && place.exists() {
                let _ = rename(&place, &fresh);
            }
            let old = aside(&place);
            if !place.exists() && old.exists() {
                let _ = rename(&old, &place);
            }
        }
    }
}

/// Refuse a case folder inside the evidence folder. The case folder need not be there yet, so
/// that this can be asked before anything is made.
pub fn check_location(case_folder: &Path, evidence: &Path) -> Result<()> {
    let wanted = std::path::absolute(case_folder)?;
    // The nearest folder that is there says where the rest would be.
    let there = wanted.ancestors().find(|p| p.exists()).unwrap_or(&wanted);
    let case_folder = there.canonicalize()?.join(wanted.strip_prefix(there).unwrap_or(Path::new("")));
    let evidence = evidence.canonicalize().with_context(|| format!("{} can not be opened", evidence.display()))?;
    let root = if evidence.is_dir() { evidence.as_path() } else { evidence.parent().unwrap_or(&evidence) };
    if case_folder.starts_with(root) {
        bail!("the case folder must not be inside the evidence folder");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ah-case-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_swap_is_undone_unless_kept() {
        let dir = scratch("swap");
        let (fresh, place) = (dir.join("new").join("t"), dir.join("out").join("t"));
        let write = |folder: &Path, text: &str| {
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(folder.join("a.csv"), text).unwrap();
        };
        let read = |folder: &Path| std::fs::read_to_string(folder.join("a.csv")).unwrap();
        write(&place, "earlier");
        write(&fresh, "later");
        let swap = Swap::new([(fresh.clone(), place.clone())]).unwrap();
        assert_eq!(read(&place), "later");
        drop(swap);
        assert_eq!((read(&place), read(&fresh)), ("earlier".to_string(), "later".to_string()));
        Swap::new([(fresh.clone(), place.clone())]).unwrap().keep();
        assert_eq!(read(&place), "later");
        assert!(!fresh.exists() && !aside(&place).exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_load_is_all_or_nothing_and_goes_on_without_a_bad_table() {
        let dir = scratch("load");
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch("CREATE TABLE made(x INTEGER); INSERT INTO made VALUES (1)").unwrap();
        let rows = || case.db.query_row("SELECT string_agg(CAST(x AS VARCHAR), ',' ORDER BY x) FROM made", [], |r| r.get::<_, String>(0)).unwrap();
        let stopped: Result<()> = case.load(|_| {
            case.db.execute_batch("DROP TABLE made")?;
            bail!("disk full")
        });
        assert!(stopped.is_err());
        assert_eq!(rows(), "1");
        let tries = case
            .load(|unreadable| {
                case.db.execute_batch("INSERT INTO made VALUES (2)")?;
                if unreadable.is_empty() {
                    return Err(BadTable { file: "a.csv".into(), why: "broken".into() }.into());
                }
                Ok(unreadable.len())
            })
            .unwrap();
        assert_eq!((tries, rows()), (1, "1,2".to_string()));
        drop(case);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_case_inside_the_evidence_is_refused_before_it_is_made() {
        let dir = scratch("inside");
        let evidence = dir.join("evidence");
        std::fs::create_dir_all(&evidence).unwrap();
        std::fs::write(evidence.join("made.raw"), "x").unwrap();
        for at in [evidence.clone(), evidence.join("case").join("deeper")] {
            for source in [evidence.clone(), evidence.join("made.raw")] {
                let why = check_location(&at, &source).unwrap_err().to_string();
                assert!(why.contains("must not be inside"), "{why}");
            }
        }
        check_location(&dir.join("case"), &evidence).unwrap();
        assert!(check_location(&dir.join("case"), &dir.join("none")).is_err());
        assert!(!evidence.join("case").exists() && !dir.join("case").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn details_are_kept_beside_the_case() {
        let dir = scratch("details");
        assert_eq!(details(&dir), Details::default());
        let said = Details { name: "Made-up case".into(), number: "7/2026".into(), examiner: "A. Nobody".into() };
        save_details(&dir, &said).unwrap();
        save_details(&dir, &said).unwrap();
        assert_eq!(details(&dir), said);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
