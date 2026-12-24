//! Several computers in one case. The case folder itself is the first; each further one is a full
//! case of its own in `<case>\computers\<name>` (database, extracted files, output), so parsers
//! and queries work on it as on any case. Here they are listed, added and read together.
//!
//! A database file is not opened twice, so the app holds `hold()` around every function here that
//! reads another computer, and while it opens or closes a case.
use crate::case::{check_location, Case};
use crate::ingest::{columns, quote};
use crate::opened::{self, Shared};
use crate::{clock, query};
use anyhow::{bail, Context, Result};
use duckdb::{AccessMode, Config, Connection};
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The folder of a case that holds its further computers.
pub const DIR: &str = "computers";
/// The timeline of every computer together, as a table name for `query`; see `combine`.
pub const ALL: &str = "all_events";
/// The evidence chosen when a computer was added, until a run reads it.
pub const PLANNED: &str = "planned_evidence";
const MAX_NAME: usize = 60;

static ONE: Mutex<()> = Mutex::new(());

pub fn hold() -> MutexGuard<'static, ()> {
    ONE.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Serialize)]
pub struct Computer {
    /// Its ComputerName, else the name it was added under (the first: its evidence file).
    pub name: String,
    pub folder: String,
    /// The case folder itself.
    pub main: bool,
    /// The one that is open.
    pub current: bool,
    /// What its own case says about its time zone and clock.
    pub clock: Option<clock::Clock>,
    /// Why it could not be read.
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Hits {
    pub name: String,
    pub folder: String,
    pub current: bool,
    /// Matching rows per table, as `query::search` gives them.
    pub hits: Vec<(String, i64)>,
    pub error: Option<String>,
}

/// The case a folder belongs to: the folder itself, unless it is one of a case's computers.
pub fn root_of(folder: &Path) -> PathBuf {
    let parent = folder.parent().filter(|p| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case(DIR)));
    match parent.and_then(Path::parent) {
        Some(root) if Case::exists(root) => root.to_path_buf(),
        _ => folder.to_path_buf(),
    }
}

/// The case folder, then each computer in it, by name.
fn folders(root: &Path) -> Vec<PathBuf> {
    let mut further: Vec<PathBuf> = std::fs::read_dir(root.join(DIR))
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| Case::exists(path))
        .collect();
    further.sort_by_key(|path| path.to_string_lossy().to_lowercase());
    further.insert(0, root.to_path_buf());
    further
}

fn same(a: &Path, b: &Path) -> bool {
    a == b || matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b)
}

/// A name that stays one folder directly inside `computers`, on Windows too.
pub fn valid_name(name: &str) -> Result<String> {
    let name = name.trim();
    let stem = name.split('.').next().unwrap_or("").trim().to_uppercase();
    let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.chars().count() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.ends_with(char::is_numeric));
    let plain = name.chars().all(|c| c.is_alphanumeric() || " -_.()".contains(c));
    if name.is_empty() || name.chars().count() > MAX_NAME || !plain || name.starts_with('.') || name.ends_with('.') || device {
        bail!("a computer's name is up to {MAX_NAME} letters, digits, spaces and - _ . ( ), and no Windows device name");
    }
    Ok(name.to_string())
}

/// What an evidence file or folder suggests as a name.
pub(crate) fn name_from(evidence: &Path) -> String {
    let stem = if evidence.is_dir() { evidence.file_name() } else { evidence.file_stem() };
    let text: String = stem
        .unwrap_or_default()
        .to_string_lossy()
        .chars()
        .map(|c| if c.is_alphanumeric() || " -_.()".contains(c) { c } else { '_' })
        .take(MAX_NAME)
        .collect();
    valid_name(text.trim_matches([' ', '.'])).unwrap_or_else(|_| "Computer".to_string())
}

/// Add a computer to the case `folder` belongs to and return its folder. Without a name it is
/// called after its evidence, which is only noted: Scan and Run read it as for any case.
pub fn add(folder: &Path, name: &str, evidence: Option<&Path>) -> Result<PathBuf> {
    let root = root_of(&std::path::absolute(folder)?);
    if !Case::exists(&root) {
        bail!("open a case first");
    }
    let typed = !name.trim().is_empty();
    let wanted = match evidence {
        _ if typed => valid_name(name)?,
        Some(evidence) => name_from(evidence),
        None => "Computer".to_string(),
    };
    if let Some(evidence) = evidence {
        if !evidence.exists() {
            bail!("there is no file or folder {}", evidence.display());
        }
        check_location(&root, evidence)?;
    }
    let further = root.join(DIR);
    let mut target = further.join(&wanted);
    if target.exists() {
        if typed {
            bail!("this case already has a folder computers\\{wanted}");
        }
        target = (2..100)
            .map(|n| further.join(format!("{wanted} {n}")))
            .find(|path| !path.exists())
            .context("too many computers of this name")?;
    }
    let case = Case::open(&target)?;
    if let Some(evidence) = evidence {
        case.set(PLANNED, &std::path::absolute(evidence)?.to_string_lossy())?;
    }
    Ok(case.folder.clone())
}

/// Another computer's database, for reading only; nothing in it is made or changed.
fn read_only(folder: &Path) -> Result<Case> {
    let config = Config::default().access_mode(AccessMode::ReadOnly)?;
    let db = Connection::open_with_flags(folder.join("case.duckdb"), config)
        .with_context(|| format!("{} could not be read (is another program parsing into it?)", folder.display()))?;
    Ok(Case { folder: folder.to_path_buf(), db })
}

/// A connection to read another computer with: a further one when a job has its database open.
fn reading(folder: &Path) -> Result<Shared> {
    opened::existing(folder).unwrap_or_else(|| read_only(folder).map(Shared::alone))
}

/// Run `work` on one computer of the open case; `write` to change its tags.
pub fn on<T>(open: &Case, folder: &Path, write: bool, work: impl FnOnce(&Case) -> Result<T>) -> Result<T> {
    if same(folder, &open.folder) {
        return work(open);
    }
    let found = folders(&root_of(&open.folder)).into_iter().find(|f| same(f, folder));
    let folder = found.context("that computer is not in this case")?;
    let case = if write { opened::open(&folder)? } else { reading(&folder)? };
    work(&case)
}

/// The name Windows had for itself, when the SYSTEM hive has been parsed. It comes from the
/// evidence, so it is kept short and free of control characters.
fn computer_name(case: &Case) -> Option<String> {
    let has = columns(case, "recmd_registry").ok()?;
    if !["KeyPath", "ValueName", "ValueData"].iter().all(|w| has.iter().any(|c| c == w)) {
        return None;
    }
    let found: String = case
        .db
        .query_row(
            r"SELECT CAST(ValueData AS VARCHAR) FROM recmd_registry
              WHERE ValueName = 'ComputerName' AND contains(lower(KeyPath), 'controlset00')
                AND ends_with(lower(KeyPath), '\control\computername\computername')
              ORDER BY lower(KeyPath) LIMIT 1",
            [],
            |r| r.get::<_, Option<String>>(0),
        )
        .ok()??;
    let clean: String = found.chars().filter(|c| !c.is_control()).take(MAX_NAME).collect();
    Some(clean.trim().to_string()).filter(|name| !name.is_empty())
}

fn folder_name(folder: &Path) -> String {
    folder.file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// Every computer of the open case, in order, with `read` run on those that can be read. Names
/// are told apart, as rows and hits are labelled with them; all who share one are marked, so that
/// a name never passes from one computer to another.
fn each<T>(open: &Case, mut read: impl FnMut(&Case) -> Result<T>) -> Result<Vec<(Computer, Option<T>)>> {
    let mut all: Vec<(Computer, Option<T>)> = Vec::new();
    let mut wanted = Vec::new();
    for (at, folder) in folders(&root_of(&open.folder)).into_iter().enumerate() {
        let current = same(&folder, &open.folder);
        let other = if current { None } else { Some(reading(&folder)) };
        let (case, error): (Option<&Case>, _) = match &other {
            None => (Some(open), None),
            Some(Ok(case)) => (Some(case), None),
            Some(Err(why)) => (None, Some(format!("{why:#}"))),
        };
        let evidence = |case: &Case| {
            let value: Option<String> = case.db.query_row("SELECT value FROM info WHERE key = 'evidence'", [], |r| r.get(0)).ok();
            // A case with memory only goes by its image.
            let value = value.or_else(|| case.db.query_row("SELECT value FROM info WHERE key = 'memory'", [], |r| r.get(0)).ok());
            value.and_then(|path| Path::new(&path).file_stem().map(|s| s.to_string_lossy().into_owned()))
        };
        wanted.push(
            case.and_then(computer_name)
                // A further computer's folder already carries the examiner's name or the evidence's.
                .or_else(|| case.filter(|_| at == 0).and_then(evidence))
                .unwrap_or_else(|| folder_name(&folder)),
        );
        let found = case.map(&mut read).transpose()?;
        let folder = folder.to_string_lossy().into_owned();
        all.push((Computer { name: String::new(), folder, main: at == 0, current, clock: None, error }, found));
    }
    for (at, (computer, _)) in all.iter_mut().enumerate() {
        let name = &wanted[at];
        let shared = wanted.iter().filter(|other| other.to_lowercase() == name.to_lowercase()).count() > 1;
        computer.name = match shared {
            false => name.clone(),
            true if computer.main => format!("{name} (case folder)"),
            true => format!("{name} ({})", folder_name(Path::new(&computer.folder))),
        };
    }
    Ok(all)
}

/// Run `read` on every computer of the case that can be read; returns how many can not. Reads
/// other computers: hold `hold()`.
pub fn visit(open: &Case, mut read: impl FnMut(&Case)) -> Result<usize> {
    let found = each(open, |case| {
        read(case);
        Ok(())
    })?;
    Ok(found.iter().filter(|(computer, _)| computer.error.is_some()).count())
}

/// What one computer of the case has been given to read.
pub struct Held {
    pub name: String,
    pub folder: PathBuf,
    pub main: bool,
    pub evidence: Option<String>,
    pub memory: Option<String>,
    pub capture: Option<String>,
    /// Where each added file came from.
    pub added: Vec<String>,
    pub error: Option<String>,
}

/// Every computer of the case with its evidence, for adding more of it.
pub fn holdings(open: &Case) -> Result<Vec<Held>> {
    let found = each(open, |case| {
        let value = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).ok();
        let mut added = Vec::new();
        if !columns(case, crate::added::TABLE)?.is_empty() {
            let mut stmt = case.db.prepare(&format!("SELECT added_from FROM {}", crate::added::TABLE))?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            added = rows.collect::<std::result::Result<_, _>>()?;
        }
        Ok((value("evidence"), value("memory"), value("pcap"), added))
    })?;
    Ok(found
        .into_iter()
        .map(|(c, held)| {
            let (evidence, memory, capture, added) = held.unwrap_or_default();
            Held { name: c.name, folder: PathBuf::from(c.folder), main: c.main, evidence, memory, capture, added, error: c.error }
        })
        .collect())
}

/// The computers of the open case, each with its clock note.
pub fn list(open: &Case) -> Result<Vec<Computer>> {
    Ok(each(open, |case| Ok(clock::report(case).ok()))?
        .into_iter()
        .map(|(computer, clock)| Computer { clock: clock.flatten(), ..computer })
        .collect())
}

/// `query::search` on every computer of the case.
pub fn search(open: &Case, filter: &query::Filter) -> Result<Vec<Hits>> {
    Ok(each(open, |case| query::search(case, filter))?
        .into_iter()
        .map(|(c, hits)| Hits { name: c.name, folder: c.folder, current: c.current, hits: hits.unwrap_or_default(), error: c.error })
        .collect())
}

/// The other computers' databases attached to a connection of the open one, read-only, under a
/// temporary view of all their timelines. They are let go again when this is dropped.
pub struct Combined {
    /// For `query` with the table `ALL`; its folder is the case's, so exports land there.
    pub case: Case,
    /// Computers that could not be read, and why.
    pub left_out: Vec<String>,
    attached: Vec<String>,
}

impl Drop for Combined {
    fn drop(&mut self) {
        let _ = self.case.db.execute_batch(&format!("DROP VIEW IF EXISTS temp.main.{ALL}"));
        for alias in &self.attached {
            let _ = self.case.db.execute_batch(&format!("DETACH {alias}"));
        }
    }
}

/// `'text'` as SQL; what a view holds can not be bound.
fn literal(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

pub fn combine(open: &Case) -> Result<Combined> {
    let computers = each(open, |_| Ok(()))?;
    let own: String = open.db.query_row("SELECT current_database()", [], |r| r.get(0))?;
    let db = open.db.try_clone()?;
    let mut all = Combined { case: Case { folder: root_of(&open.folder), db }, left_out: Vec::new(), attached: Vec::new() };
    let mut parts = Vec::new();
    for (at, (computer, _)) in computers.into_iter().enumerate() {
        let catalog = if computer.current {
            quote(&own)
        } else if let Some(why) = computer.error {
            all.left_out.push(format!("{}: {why}", computer.name));
            continue;
        } else {
            let alias = format!("ah_computer_{at}");
            // A database a job writes to can not be attached to this one as well.
            if opened::existing(Path::new(&computer.folder)).is_some() {
                all.left_out.push(format!("{}: being read or parsed right now", computer.name));
                continue;
            }
            let file = Path::new(&computer.folder).join("case.duckdb");
            let attach = format!("ATTACH {} AS {alias} (READ_ONLY)", literal(&file.to_string_lossy()));
            if let Err(why) = all.case.db.execute_batch(&attach) {
                all.left_out.push(format!("{}: {why}", computer.name));
                continue;
            }
            all.attached.push(alias.clone());
            alias
        };
        parts.push(format!(
            "SELECT {} AS computer, e.id, e.ts_utc, e.artifact, e.event_type, e.description, e.path, e.user_name, t.tag, t.note \
             FROM {catalog}.main.events e LEFT JOIN {catalog}.main.tags t ON t.event_id = e.id",
            literal(&computer.name)
        ));
    }
    all.case.db.execute_batch(&format!("CREATE OR REPLACE TEMP VIEW {ALL} AS {}", parts.join(" UNION ALL ")))?;
    Ok(all)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::{Filter, Rule};

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ah-computers-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    /// Three made-up events, a minute apart, starting `first` minutes past ten.
    fn events(case: &Case, first: u32, who: &str) {
        case.db
            .execute_batch(&format!(
                "INSERT INTO events SELECT i, make_timestamp(2030, 1, 1, 10, {first} + i * 2, 0), 'Program run {who}', 'demo',
                   NULL, '', '{who} event ' || i, 'demo_t', i FROM range(3) t(i);
                 CREATE TABLE demo_t(line VARCHAR); INSERT INTO demo_t VALUES ('{who} ran tool.exe'), ('other');"
            ))
            .unwrap();
    }

    fn named(case: &Case, key: &str, name: &str) {
        case.db
            .execute_batch(&format!(
                r"CREATE TABLE recmd_registry(KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR);
                  INSERT INTO recmd_registry VALUES ('ROOT\{key}\Control\ComputerName\ComputerName', 'ComputerName', '{name}');"
            ))
            .unwrap();
    }

    #[test]
    fn names_stay_inside_the_computers_folder() {
        for bad in ["", "  ", ".", "..", "a/b", r"a\b", "c:", "..x", "x.", "nul", "COM1.txt", "lpt9", "a\0b", &"n".repeat(61)] {
            assert!(valid_name(bad).is_err(), "{bad:?}");
        }
        for good in ["DC01", " Desk top (2) ", "Kompüter-1", "a.b", "computer"] {
            assert_eq!(valid_name(good).unwrap(), good.trim());
        }
        let dir = scratch("names");
        let root = dir.join("case");
        drop(Case::open(&root).unwrap());
        assert!(add(&root, r"..\out", None).is_err());
        assert!(add(&dir.join("nowhere"), "x", None).is_err());
        let evidence = dir.join("evidence").join("disk [1];.E01");
        std::fs::create_dir_all(evidence.parent().unwrap()).unwrap();
        std::fs::write(&evidence, b"made up").unwrap();
        // Called after the evidence, and numbered when that is taken.
        let first = add(&root, "", Some(&evidence)).unwrap();
        let second = add(&first, " ", Some(&evidence)).unwrap();
        assert_eq!(folder_name(&first), "disk _1__");
        assert_eq!(folder_name(&second), "disk _1__ 2");
        assert_eq!(second.parent().unwrap(), std::path::absolute(root.join(DIR)).unwrap());
        assert!(add(&root, "Disk _1__", None).is_err(), "typed names are not renamed");
        assert!(add(&root, "y", Some(&dir.join("gone.E01"))).is_err());
        // A case inside its own evidence folder would be read as evidence.
        assert!(add(&root, "y", Some(&dir)).is_err());
        assert!(!root.join(DIR).join("y").exists());
        assert_eq!(root_of(&second), std::path::absolute(&root).unwrap());
        assert_eq!(root_of(&root), root);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn computers_are_read_together_and_let_go() {
        let root = scratch("together");
        let main = Case::open(&root).unwrap();
        events(&main, 0, "alpha");
        named(&main, "ControlSet001", "DC01");
        let folder = add(&root, "desk's", None).unwrap_err();
        assert!(folder.to_string().contains("name"), "{folder}");
        let folder = add(&root, "desk", None).unwrap();
        {
            let other = Case::open(&folder).unwrap();
            events(&other, 1, "beta");
            other.db.execute_batch("INSERT INTO tags VALUES (1, 'bad', 'seen', now()::TIMESTAMP)").unwrap();
        }

        let found = list(&main).unwrap();
        let names: Vec<&str> = found.iter().map(|c| c.name.as_str()).collect();
        assert_eq!(names, ["DC01", "desk"]);
        assert!(found[0].main && found[0].current && !found[1].main && !found[1].current);
        assert!(found.iter().all(|c| c.error.is_none() && c.clock.is_some()));

        // A job may be in the middle of writing to the open case meanwhile.
        let job = main.another().unwrap();
        job.db.execute_batch("BEGIN; CREATE TABLE half(x INTEGER); INSERT INTO half VALUES (1)").unwrap();
        {
            let all = combine(&main).unwrap();
            assert!(all.left_out.is_empty(), "{:?}", all.left_out);
            // Another computer's tables must not be taken for the open one's.
            assert_eq!(columns(&main, "demo_t").unwrap(), ["line"]);
            assert_eq!(crate::ingest::tool_tables(&main).unwrap(), ["demo_t", "recmd_registry"]);
            let page = query::page(&all.case, ALL, &Filter::default(), 0, 4).unwrap();
            assert_eq!(page.columns[..3], ["computer", "id", "ts_utc"]);
            assert_eq!(page.total, 6);
            let who: Vec<&str> = page.rows.iter().map(|r| r[0].as_deref().unwrap()).collect();
            assert_eq!(who, ["desk", "DC01", "desk", "DC01"], "newest first, across both");
            let rest = query::page(&all.case, ALL, &Filter::default(), 4, 4).unwrap();
            assert_eq!(rest.rows.len(), 2);
            let only = Rule::Condition { column: "computer".into(), op: "is".into(), value: "desk".into() };
            let filter = Filter { rule: Some(only), text: "beta".into(), from: "2030-01-01 10:02".into(), hide_known: true, ..Filter::default() };
            let page = query::page(&all.case, ALL, &filter, 0, 10).unwrap();
            assert_eq!((page.total, page.hidden), (2, 0));
            let tagged = Filter { text: "tag:bad".into(), ..Filter::default() };
            assert_eq!(query::page(&all.case, ALL, &tagged, 0, 10).unwrap().total, 1);
            assert_eq!(query::facets(&all.case, ALL, "computer", &Filter::default()).unwrap().len(), 2);
            let (total, cells) = query::overview_of(&all.case, ALL, &Filter::default(), 3).unwrap();
            assert_eq!((total, cells.is_empty()), (6, false));
            let sorted = Filter { sort: "event_type".into(), ..Filter::default() };
            assert_eq!(query::page(&all.case, ALL, &sorted, 0, 1).unwrap().rows[0][0].as_deref(), Some("DC01"));
            let (file, rows) = query::export(&all.case, ALL, &Filter::default()).unwrap();
            assert_eq!(rows, 6);
            assert!(file.starts_with(std::path::absolute(&root).unwrap().join("export")));
            assert!(std::fs::read_to_string(file).unwrap().starts_with("\"computer\",\"id\""));
        }
        // Let go: again, and the other database can be written, while the job is still at it.
        assert!(combine(&main).unwrap().left_out.is_empty());
        on(&main, &folder, true, |case| query::set_tag(case, 0, "kept", "")).unwrap();
        job.db.execute_batch("COMMIT").unwrap();
        drop(job);
        let tag = on(&main, &folder, false, |case| {
            Ok(case.db.query_row("SELECT tag FROM tags WHERE event_id = 0", [], |r| r.get::<_, String>(0))?)
        });
        assert_eq!(tag.unwrap(), "kept");
        assert_eq!(on(&main, &folder, false, |case| query::raw_row(case, 1)).unwrap()[0].1.as_deref(), Some("other"));
        assert!(on(&main, &root.join("..").join("elsewhere"), false, |_| Ok(())).is_err());

        // While another holds a computer's database, it is named and left out, not silently lost.
        {
            let busy = Case::open(&folder).unwrap();
            busy.db.execute_batch("SELECT 1").unwrap();
            let all = combine(&main).unwrap();
            assert_eq!(all.left_out.len(), 1, "{:?}", all.left_out);
            assert_eq!(query::page(&all.case, ALL, &Filter::default(), 0, 10).unwrap().total, 3);
        }

        let hits = search(&main, &Filter { text: "tool.exe".into(), ..Filter::default() }).unwrap();
        let hits: Vec<(&str, &[(String, i64)])> = hits.iter().map(|h| (h.name.as_str(), h.hits.as_slice())).collect();
        let one = [("demo_t".to_string(), 1)];
        assert_eq!(hits, [("DC01", one.as_slice()), ("desk", one.as_slice())]);

        // Seen from the other computer it is the same case; equal names are told apart.
        drop(main);
        let other = Case::open(&folder).unwrap();
        named(&other, "ControlSet002", "dc01");
        let found = list(&other).unwrap();
        let names: Vec<(&str, bool)> = found.iter().map(|c| (c.name.as_str(), c.current)).collect();
        assert_eq!(names, [("DC01 (case folder)", false), ("dc01 (desk)", true)]);
        assert_eq!(query::page(&combine(&other).unwrap().case, ALL, &Filter::default(), 0, 10).unwrap().total, 6);
        drop(other);
        std::fs::remove_dir_all(root).unwrap();
    }
}
