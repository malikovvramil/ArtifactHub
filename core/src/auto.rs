//! Carry out a plan made by discover.rs: make the computers it names, then start its runs, which
//! go on side by side (jobs.rs).
use crate::case::Case;
use crate::discover::{check_apart, Item, Kind, Plan};
use crate::jobs::{self, Board, Task};
use crate::{computers, opened};
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub struct Options {
    /// None: the tools a scan would have ticked.
    pub tools: Option<Vec<String>>,
    /// None chosen: the quick set.
    pub plugins: Vec<String>,
    /// Do not fetch Windows symbols for memory images.
    pub offline: bool,
}

#[derive(Debug, Serialize)]
pub struct Started {
    pub jobs: Vec<u64>,
    /// Ticked but not read, and why.
    pub notes: Vec<String>,
}

/// What the ticked items of one computer come to.
#[derive(Default)]
struct Work<'a> {
    disk: Option<&'a Item>,
    memory: Option<&'a Item>,
    pagefile: Option<&'a Item>,
    capture: Option<&'a Item>,
    added: Vec<PathBuf>,
}

/// A new computer's name as a folder name.
fn folder_name(wanted: &str) -> String {
    let plain: String = wanted
        .chars()
        .map(|c| if c.is_alphanumeric() || " -_.()".contains(c) { c } else { '_' })
        .take(56)
        .collect();
    computers::valid_name(plain.trim_matches([' ', '.'])).unwrap_or_else(|_| "Computer".to_string())
}

/// The ticked items by computer; a computer holds one disk, one memory image and one capture.
fn sorted(plan: &Plan) -> Result<BTreeMap<usize, Work<'_>>> {
    let mut all: BTreeMap<usize, Work> = BTreeMap::new();
    for item in plan.items.iter().filter(|i| i.include && i.kind != Kind::Ignored) {
        let at = item.computer.filter(|at| *at < plan.computers.len());
        let at = at.with_context(|| format!("choose a computer for {}, or untick it", item.name))?;
        let path = Path::new(&item.path);
        if !path.is_file() && !(item.kind == Kind::Disk && path.is_dir()) {
            bail!("{} is not there any more", item.path);
        }
        let work = all.entry(at).or_default();
        let slot = match item.kind {
            Kind::Disk => &mut work.disk,
            Kind::Memory => &mut work.memory,
            Kind::Pagefile => &mut work.pagefile,
            Kind::Capture => &mut work.capture,
            Kind::Autoruns => {
                work.added.push(path.to_path_buf());
                continue;
            }
            Kind::Ignored => continue,
        };
        if let Some(other) = slot.replace(item) {
            bail!(
                "{} and {} are both for {}: a computer holds one of each, so give one of them another computer or untick it",
                other.name, item.name, plan.computers[at].name
            );
        }
    }
    if all.is_empty() {
        bail!("nothing is ticked");
    }
    Ok(all)
}

/// Make the computers the plan needs and start the runs. Nothing is made unless the whole plan
/// can be carried out.
pub fn run(board: &Board, case_folder: &Path, plan: &Plan, options: &Options) -> Result<Started> {
    let work = sorted(plan)?;
    crate::engine::check_tools(options.tools.as_deref().unwrap_or_default())?;
    let root = computers::root_of(&std::path::absolute(case_folder)?);
    // Before anything is made: nothing may be written into the evidence.
    for item in plan.items.iter().filter(|i| i.include && i.kind != Kind::Ignored) {
        let path = Path::new(&item.path);
        check_apart(&root, if path.is_dir() { path } else { path.parent().unwrap_or(path) })?;
    }
    // While computers are listed and made.
    let one = computers::hold();
    let main = opened::open(&root)?;
    let held = computers::holdings(&main)?;

    // The folder of each computer the case has already.
    let mut folders: BTreeMap<usize, (PathBuf, String)> = BTreeMap::new();
    for (&at, wanted) in &work {
        let Some(folder) = &plan.computers[at].folder else { continue };
        let found = held.iter().find(|h| opened::key(&h.folder) == opened::key(Path::new(folder)));
        let found = found.with_context(|| format!("{} is not a computer of this case", plan.computers[at].name))?;
        for (kind, ticked) in [
            (jobs::Kind::Disk, wanted.disk.is_some()),
            (jobs::Kind::Memory, wanted.memory.is_some()),
            (jobs::Kind::Network, wanted.capture.is_some()),
            (jobs::Kind::Added, !wanted.added.is_empty()),
        ] {
            if ticked && board.busy(&found.folder, Some(kind)) {
                bail!("a run of {} is going on already: wait for it to end, or cancel it", found.name);
            }
        }
        folders.insert(at, (found.folder.clone(), found.name.clone()));
    }

    // A case folder that holds nothing yet goes to the first new computer.
    let planned: i64 = main.db.query_row("SELECT count(*) FROM info WHERE key = ?", [computers::PLANNED], |r| r.get(0))?;
    let mut free = planned == 0
        && !board.busy(&root, None)
        && !folders.values().any(|(f, _)| opened::key(f) == opened::key(&root))
        && held.iter().any(|h| h.main && h.evidence.is_none() && h.memory.is_none() && h.capture.is_none() && h.added.is_empty());
    for &at in work.keys() {
        if folders.contains_key(&at) {
            continue;
        }
        let name = plan.computers[at].name.clone();
        let folder = if std::mem::take(&mut free) {
            main.folder.clone()
        } else {
            let wanted = folder_name(&name);
            let unused = (1..100)
                .map(|n| if n == 1 { wanted.clone() } else { format!("{wanted} {n}") })
                .find(|n| !root.join(computers::DIR).join(n).exists())
                .context("too many computers of this name")?;
            computers::add(&main.folder, &unused, None)?
        };
        folders.insert(at, (folder, name));
    }
    // Noted, so that a run that fails or is cancelled leaves the choice with its computer.
    for (at, wanted) in &work {
        if let Some(disk) = wanted.disk {
            let case: opened::Shared = opened::open(&folders[at].0)?;
            note_planned(&case, &disk.path)?;
        }
    }
    drop(main);
    drop(one);

    let mut started = Started { jobs: Vec::new(), notes: Vec::new() };
    let mut start = |folder: &Path, name: &str, task: Task| match board.start(folder, name, task) {
        Ok(id) => started.jobs.push(id),
        Err(error) => started.notes.push(format!("{name}: {error:#}")),
    };
    // The longest first: disks, then memory, then captures.
    for (at, wanted) in &work {
        if let Some(disk) = wanted.disk {
            let task = Task::Disk { evidence: PathBuf::from(&disk.path), tools: options.tools.clone() };
            start(&folders[at].0, &folders[at].1, task);
        }
    }
    let mut lone = Vec::new();
    for (at, wanted) in &work {
        if let Some(memory) = wanted.memory {
            let task = Task::Memory {
                image: PathBuf::from(&memory.path),
                pagefile: wanted.pagefile.map(|p| PathBuf::from(&p.path)),
                plugins: options.plugins.clone(),
                offline: options.offline,
            };
            start(&folders[at].0, &folders[at].1, task);
        } else if let Some(pagefile) = wanted.pagefile {
            lone.push(format!("{}: left out, a pagefile is only read with a memory image", pagefile.name));
        }
    }
    for (at, wanted) in &work {
        if let Some(capture) = wanted.capture {
            start(&folders[at].0, &folders[at].1, Task::Capture { path: PathBuf::from(&capture.path) });
        }
    }
    for (at, wanted) in &work {
        if !wanted.added.is_empty() {
            start(&folders[at].0, &folders[at].1, Task::Added { paths: wanted.added.clone() });
        }
    }
    started.notes.append(&mut lone);
    Ok(started)
}

fn note_planned(case: &Case, evidence: &str) -> Result<()> {
    let read: i64 = case.db.query_row("SELECT count(*) FROM info WHERE key = 'evidence'", [], |r| r.get(0))?;
    if read == 0 {
        case.set(computers::PLANNED, evidence)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discover::tests::{make, scratch};
    use crate::discover::Computer;
    use crate::jobs::State;

    fn item(path: &Path, kind: Kind, computer: usize) -> Item {
        Item {
            path: path.to_string_lossy().into_owned(),
            name: path.file_name().unwrap().to_string_lossy().into_owned(),
            kind,
            size: 0,
            computer: Some(computer),
            include: true,
            note: String::new(),
        }
    }

    /// Triage folders of two made-up computers and a file for the second; the tools are limited
    /// to a built-in pass, so no program is started.
    #[test]
    fn a_plan_makes_its_computers_and_reads_them_side_by_side() {
        let dir = scratch("auto");
        let evidence = dir.join("evidence");
        make(&evidence.join(r"one\Users\ann\a.txt"), b"first words", 0);
        make(&evidence.join(r"two\Users\bob\b.txt"), b"second words", 0);
        make(&evidence.join("listing.csv"), b"Time,Entry Location,Entry,Image Path\n", 0);
        let case = dir.join("case");
        let mut plan = Plan {
            folder: evidence.to_string_lossy().into_owned(),
            computers: vec![Computer { name: "ALPHA".into(), folder: None }, Computer { name: "BRAVO/2".into(), folder: None }],
            items: vec![
                item(&evidence.join("one"), Kind::Disk, 0),
                item(&evidence.join("two"), Kind::Disk, 1),
                item(&evidence.join("listing.csv"), Kind::Autoruns, 1),
            ],
        };
        let board = Board::default();
        let options = Options { tools: Some(vec!["content".into()]), plugins: Vec::new(), offline: true };

        // Two disks for one computer are refused, and so is an item with none; nothing is made.
        plan.items[1].computer = Some(0);
        assert!(run(&board, &case, &plan, &options).unwrap_err().to_string().contains("one of each"));
        plan.items[1].computer = None;
        assert!(run(&board, &case, &plan, &options).unwrap_err().to_string().contains("choose a computer"));
        assert!(!case.exists());
        plan.items[1].computer = Some(1);
        assert!(run(&board, &evidence.join("case"), &plan, &options).is_err(), "inside the evidence");
        assert!(!evidence.join("case").exists());

        let started = run(&board, &case, &plan, &options).unwrap();
        assert_eq!((started.jobs.len(), started.notes.len()), (3, 0), "{:?}", started.notes);
        board.wait_all();
        assert!(board.list().iter().all(|j| j.state == State::Done), "{:?}", board.list());
        let second = case.join(computers::DIR).join("BRAVO_2");
        let read = |folder: &Path| {
            let case = opened::open(folder).unwrap();
            let one = |sql: &str| case.db.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
            one("SELECT string_agg(path, ',' ORDER BY path) FROM files")
        };
        assert_eq!(read(&case), "Users/ann/a.txt");
        assert_eq!(read(&second), "Users/bob/b.txt,case:added/listing.csv");
        std::fs::remove_dir_all(dir).unwrap();
    }
}
