//! Scan evidence, extract what the selected tools need, run them, ingest the CSVs.
use crate::case::{check_location, BadTable, Case, Missed, Scrap, Swap};
use crate::defs::{load_all, Tool};
use crate::evidence::{self, safe_relpath, Hashes, Item, Source};
use crate::{ad1, bazaar, content, databases, gate, hashes, hidden, ingest, mhr, native, online, process, stop, toolmgr};
use anyhow::{anyhow, bail, Result};
use duckdb::params;
use regex::{Regex, RegexBuilder};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub(crate) const TIMEOUT: Duration = Duration::from_secs(3600);

/// Everything that can fill a table with events: disk tools, memory plugins and the capture.
pub fn all_tools() -> Result<Vec<Tool>> {
    let mut every = load_all()?;
    every.extend(crate::memory::tools()?);
    every.extend(crate::pcap::tools()?);
    Ok(every)
}

/// Refuse a tool id there is none of. A mistyped one matches nothing, and the run would put its
/// empty results in place of the earlier ones.
pub fn check_tools(only: &[String]) -> Result<()> {
    let all = load_all()?;
    if let Some(unknown) = only.iter().find(|id| !all.iter().any(|t| &t.id == *id)) {
        let ids: Vec<&str> = all.iter().map(|t| t.id.as_str()).collect();
        bail!("unknown tool: {unknown}\nthe tools are: {}", ids.join(", "));
    }
    Ok(())
}

/// Built-in passes report from their own threads, so it has to be shareable.
pub type Progress<'a> = &'a (dyn Fn(&str) + Sync);

/// Said once everything but the file checks is in the case, while those still run.
pub const READY: &str = "Results are ready; file checks continue";

/// A run writes its copies and tool output into folders of their own, which take the place of
/// "extracted" and "output" when its results are loaded.
pub(crate) const NEW_COPIES: &str = "extracted.new";
const NEW_OUTPUT: &str = "output.new";

fn patterns(list: &[String]) -> Result<Vec<Regex>> {
    list.iter().map(|p| Ok(RegexBuilder::new(p).case_insensitive(true).build()?)).collect()
}

fn matches(list: &[Regex], path: &str) -> bool {
    list.iter().any(|r| r.is_match(path))
}

/// Read the evidence file list. The case is left as it is: `run` records what it reads.
pub fn scan(case: &Case, evidence: &Path, progress: Progress) -> Result<(Source, Vec<Item>)> {
    let (source, items, _) = list_evidence(case, evidence, progress)?;
    Ok((source, items))
}

/// The same, with what of the evidence could not be listed.
fn list_evidence(case: &Case, evidence: &Path, progress: Progress) -> Result<(Source, Vec<Item>, Vec<Missed>)> {
    check_location(&case.folder, evidence)?;
    progress("Reading evidence file list");
    let source = Source::open(evidence)?;
    // A partition that was left out must not go unnoticed.
    if let Source::Disk(disk) = &source {
        disk.notes.iter().for_each(|note| progress(&format!("Disk image: {note}")));
    }
    let (items, missed) = source.list();
    missed.iter().filter(|m| m.area == ad1::VALUES).for_each(|m| progress(&format!("AD1 image: {}", m.reason)));
    stop::check()?;
    progress(&format!("{} files listed", items.len()));
    Ok((source, items, missed))
}

/// Make this evidence the case's own, with its file list.
fn record_evidence(case: &Case, evidence: &Path, items: &[Item]) -> Result<()> {
    case.set("evidence", &evidence.to_string_lossy())?;
    // Files added from outside the evidence stay listed.
    case.db.execute("DELETE FROM files WHERE NOT starts_with(path, ?)", [crate::added::ROOT])?;
    let mut appender = case.db.appender("files")?;
    for i in items {
        let name = i.path.rsplit('/').next().unwrap_or("");
        appender.append_row(params![
            i.path, name, i.size as i64, i.created, i.modified, i.accessed, i.record, i.md5, i.sha1
        ])?;
    }
    appender.flush()?;
    Ok(())
}

pub fn inventory(items: &[Item]) -> Result<Vec<(Tool, usize)>> {
    load_all()?
        .into_iter()
        .map(|tool| {
            let select = patterns(&tool.select)?;
            let count = items.iter().filter(|i| matches(&select, &i.path)).count();
            Ok((tool, count))
        })
        .collect()
}

/// Workers for extraction and for running tools side by side.
pub(crate) fn workers(limit: usize) -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get()).min(limit)
}

/// Run `work` over `jobs` on a few threads; results come back on the calling thread,
/// which is the only one that touches the database and the progress callback.
pub(crate) fn parallel<J: Send, R: Send>(
    jobs: Vec<J>,
    threads: usize,
    work: impl Fn(J) -> R + Sync,
    mut done: impl FnMut(R) -> Result<()>,
) -> Result<()> {
    let queue = Mutex::new(jobs.into_iter());
    let (send, receive) = mpsc::channel();
    let flag = stop::flag();
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (send, queue, work, flag) = (send.clone(), &queue, &work, flag.clone());
            scope.spawn(move || {
                stop::follow(flag);
                loop {
                    let Some(job) = queue.lock().expect("queue lock").next() else { break };
                    if send.send(work(job)).is_err() {
                        break;
                    }
                }
            });
        }
        drop(send);
        receive.into_iter().try_for_each(&mut done)
    })
}

struct Launch<'a> {
    tool: &'a Tool,
    /// The external program; None for parsers built into this one.
    info: Option<&'a toolmgr::Status>,
    root: PathBuf,
    target: PathBuf,
    number: usize,
    /// Set when the run reads one file from a user's profile.
    user: Option<String>,
    /// Evidence path of the one file a built-in parser reads.
    file: Option<String>,
}

struct Finished<'a> {
    tool: &'a Tool,
    sha256: String,
    command: String,
    out: PathBuf,
    started: String,
    outcome: Result<i32>,
    seconds: f32,
    user: Option<String>,
    file: Option<String>,
    /// What a built-in pass left out.
    missed: Vec<Missed>,
}

fn built_in(tool: &Tool) -> bool {
    tool.mode == "native" || reads_evidence(&tool.mode)
}

/// Built-in passes that read straight from the evidence, so nothing is copied for them.
fn reads_evidence(mode: &str) -> bool {
    matches!(mode, "content" | "databases" | "hidden" | "hashes" | "hashes_online" | "hashes_mhr" | "hashes_bazaar")
}

/// Parse the evidence with the chosen tools. Returns what failed or was skipped.
///
/// The earlier results stay until the tools have run and the new ones are loaded in one
/// transaction: a run cancelled or failed before that changes nothing. Two things come after it.
/// The timeline and what hangs on it are built then, and a stop there leaves the case marked
/// incomplete. The file checks ("hashes") and the hash of the image may still be going, and
/// ending those early leaves the new results without theirs.
pub fn run(case: &Case, evidence: &Path, only: Option<&[String]>, progress: Progress) -> Result<Vec<String>> {
    check_tools(only.unwrap_or_default())?;
    // A folder has no one hash: every file copied out of it gets its own.
    let inputs = if evidence.is_file() { vec![("disk", evidence.to_path_buf())] } else { Vec::new() };
    evidence::with_hashes(inputs, progress, |hashes| run_tools(case, evidence, only, progress, hashes))
}

fn run_tools(case: &Case, evidence: &Path, only: Option<&[String]>, progress: Progress, hashing: Hashes) -> Result<Vec<String>> {
    let total = Instant::now();
    let tools: Vec<Tool> = load_all()?
        .into_iter()
        .filter(|t| only.map_or(!t.optional, |ids| ids.contains(&t.id)))
        .collect();
    let (source, items, mut missed) = list_evidence(case, evidence, progress)?;
    // The notes of the disk reader and about AD1 values have been said already.
    let unlisted = missed.iter().filter(|m| m.area != "disk image" && m.area != ad1::VALUES).count();
    let names: Vec<String> = tools.iter().filter(|t| !built_in(t)).map(|t| t.exe.clone()).collect();
    progress("Checking tool signatures");
    let status = if names.is_empty() { Default::default() } else { toolmgr::resolve(&names)? };

    // Tools may modify their copies (ESE logs, registry replay), so always start clean; a run
    // that was killed can have left these.
    let (new_copies, new_output) = (case.folder.join(NEW_COPIES), case.folder.join(NEW_OUTPUT));
    for folder in [&new_copies, &new_output] {
        if folder.exists() {
            std::fs::remove_dir_all(folder)?;
        }
    }
    let _scrap = Scrap(vec![new_copies.clone(), new_output.clone()]);

    let mut copies: Vec<(&Item, PathBuf)> = Vec::new();
    let mut taken = Places::default();
    let mut renamed = BTreeSet::new();
    let mut launches = Vec::new();
    let mut missing: Vec<(&Tool, &str)> = Vec::new();
    for tool in &tools {
        let select = patterns(&tool.select)?;
        let wanted = patterns(&[tool.select.clone(), tool.also.clone()].concat())?;
        let selected: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        if selected.is_empty() {
            progress(&format!("{}: no matching artifacts", tool.name));
            continue;
        }
        let info = status.get(&tool.exe).filter(|s| s.signed);
        if info.is_none() && !built_in(tool) {
            let why = if status.contains_key(&tool.exe) { "signature check failed" } else { "not found" };
            missing.push((tool, why));
            progress(&format!("{}: {why}, skipped", tool.name));
            continue;
        }
        let root = new_copies.join(&tool.id);
        // Reads straight from the evidence, so nothing is copied for it.
        if reads_evidence(&tool.mode) {
            launches.push(Launch { tool, info, root, target: PathBuf::new(), number: 1, user: None, file: None });
            continue;
        }
        // An image can list a name more than once: the first entry with data is the file,
        // whatever follows it (empty twins, leftovers) must not take its place.
        let mut listed: Vec<(usize, &Item)> = items.iter().enumerate().filter(|(_, i)| matches(&wanted, &i.path)).collect();
        listed.sort_by_key(|(_, i)| i.size == 0);
        let mut placed = HashMap::new();
        for (at, item) in listed {
            let planned = root.join(safe_relpath(&item.path));
            let Some(dest) = free_dest(planned.clone(), item.size, &mut taken) else { continue };
            if dest != planned {
                let under = dest.strip_prefix(&root).unwrap_or(&dest).to_string_lossy().replace('\\', "/");
                renamed.insert((item.path.clone(), under));
            }
            placed.insert(at, dest.clone());
            copies.push((item, dest));
        }
        let targets: Vec<(PathBuf, Option<String>, Option<String>)> = if tool.mode == "dir" {
            vec![(root.clone(), None, None)]
        } else {
            items
                .iter()
                .enumerate()
                .filter(|(_, i)| matches(&select, &i.path))
                .filter_map(|(at, i)| Some((placed.get(&at)?.clone(), ingest::user_of_path(&i.path), built_in(tool).then(|| i.path.clone()))))
                .collect()
        };
        for (number, (target, user, file)) in targets.into_iter().enumerate() {
            launches.push(Launch { tool, info, root: root.clone(), target, number: number + 1, user, file });
        }
    }

    missed.extend(renamed.into_iter().map(|(item, under)| Missed {
        area: "extraction",
        item,
        reason: format!("its name comes out the same as another's on this computer, so it was extracted as {under}"),
    }));

    let step = Instant::now();
    let total_copies = copies.len();
    progress(&format!("Extracting {total_copies} artifacts"));
    // Failures (quarantine by antivirus, corrupt chunk) are recorded, not fatal.
    let mut rows = Vec::new();
    let mut unwritten = HashSet::new();
    let mut said = Instant::now();
    parallel(
        copies,
        workers(8),
        |(item, dest)| {
            let result = stop::check().and_then(|()| {
                catch_unwind(AssertUnwindSafe(|| source.extract(item, &dest)))
                    .unwrap_or_else(|_| Err(anyhow!("reading this file stopped on unexpected data")))
            });
            (item.path.clone(), dest, result)
        },
        |(path, mut dest, result)| {
            let (sha, md5_ok, error) = match result {
                Ok(x) => {
                    dest = x.path;
                    (Some(x.sha256), x.md5_ok, None)
                }
                Err(e) => {
                    unwritten.insert(dest.clone());
                    (None, None, Some(e.to_string()))
                }
            };
            rows.push((path, dest.to_string_lossy().into_owned(), sha, md5_ok, error));
            // Now and then: often enough to show it moves, not once a file.
            if rows.len() == total_copies || said.elapsed() >= Duration::from_secs(2) {
                progress(&format!("Extracting: {} of {total_copies}", rows.len()));
                said = Instant::now();
            }
            Ok(())
        },
    )?;
    stop::check()?;
    progress(&format!("Extracted in {:.1} s", step.elapsed().as_secs_f32()));

    // A file that could not be copied has nothing to parse; that it was left out is told above.
    launches.retain(|l| !unwritten.contains(&l.target));

    // Judging every program takes minutes on a whole Windows and nothing else needs it to be
    // done first: those checks run once the rest can be looked at.
    let (late, mut launches): (Vec<_>, Vec<_>) = launches.into_iter().partition(|l| l.tool.mode.starts_with("hashes"));
    // The slow ones start first so they do not end up running alone at the end.
    launches.sort_by_key(|l| !matches!(l.tool.id.as_str(), "mftecmd" | "mftecmd_usn" | "evtxecmd" | "srumecmd" | "recmd" | "recmd_unlogged"));
    let step = Instant::now();
    let mut finished = launch_all(launches, &source, &items, progress)?;
    stop::check()?;
    progress(&format!("Tools ran in {:.1} s", step.elapsed().as_secs_f32()));

    // Nothing of the case has changed so far. From here the new results replace the old, with no
    // other run of this case loading at the same time.
    let loading = gate::load(&case.folder, progress)?;
    let step = Instant::now();
    progress("Loading results");
    // The records name the files where they are going to be.
    let kept = case.folder.join("extracted");
    for row in &mut rows {
        row.1 = moved(Path::new(&row.1), &new_copies, &kept).to_string_lossy().into_owned();
    }
    let ids = settle_outputs(case, &mut finished);
    let folders = ids.iter().flat_map(|id| {
        [(&new_copies, "extracted"), (&new_output, "output")].map(|(new, place)| (new.join(id), case.folder.join(place).join(id)))
    });
    let results = Results {
        evidence,
        items: &items,
        rows: &rows,
        missing: &missing,
        finished: &finished,
        copies: total_copies,
        missed: &missed,
        unlisted,
    };
    let was = gate::incomplete(&case.folder);
    gate::set_incomplete(&case.folder, true);
    let loaded = Swap::new(folders).and_then(|swap| {
        let failed = case.load(|unreadable| replace(case, &results, unreadable, progress))?;
        swap.keep();
        Ok(failed)
    });
    let mut failed = match loaded {
        Ok(failed) => failed,
        Err(error) => {
            // Rolled back and the folders put back: the case is as it was.
            gate::set_incomplete(&case.folder, was);
            return Err(error);
        }
    };
    std::fs::write(case.folder.join("tools.lock.json"), serde_json::to_string_pretty(&status)?)?;
    progress(&format!("Loaded in {:.1} s", step.elapsed().as_secs_f32()));
    let step = Instant::now();
    progress("Building timeline");
    finish(case, &mut failed)?;
    progress(&format!("Timeline built in {:.1} s", step.elapsed().as_secs_f32()));
    drop(loading);
    if !late.is_empty() {
        progress(READY);
        let mut checked = launch_all(late, &source, &items, progress)?;
        // Kept even after "Cancel", which the checks themselves answer to.
        let _loading = gate::wait(&case.folder);
        let ids = settle_outputs(case, &mut checked);
        let swap = Swap::new(ids.iter().map(|id| (new_output.join(id), case.folder.join("output").join(id))))?;
        failed.extend(case.load(|unreadable| {
            let mut problems = Vec::new();
            for result in &checked {
                store(case, result, unreadable, progress, &mut problems)?;
            }
            Ok(problems)
        })?);
        swap.keep();
        // What runs and what was run are marked with what the checks said.
        crate::links::build(case)?;
        crate::chain::build(case)?;
    } else if hashing.working() {
        progress(READY);
    }
    let hashed = hashing.wait();
    if !hashed.is_empty() {
        let _loading = gate::wait(&case.folder);
        evidence::record_hashes(case, hashed, &mut failed)?;
    }
    progress(&format!("Done in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(failed)
}

/// The names that have been given out, in lower case.
#[derive(Default)]
struct Places {
    /// How often each file name was asked for.
    files: HashMap<String, usize>,
    folders: HashSet<String>,
}

/// Where an item is copied to. Two names can come out the same once made safe for this computer,
/// and the later one then goes into a folder of its own; None for an empty one, which has nothing
/// to keep. A file and a folder of one name are kept apart too.
fn free_dest(dest: PathBuf, size: u64, taken: &mut Places) -> Option<PathBuf> {
    // Windows takes "A.txt" and "a.txt" for one file.
    let key = |path: &Path| path.to_string_lossy().to_lowercase();
    let dest = evidence::out_of_the_way(&dest, |p| taken.files.contains_key(&key(p)), |p| taken.folders.contains(&key(p)));
    let first = key(&dest);
    let free = if let Some(&asked) = taken.files.get(&first) {
        if size == 0 {
            return None;
        }
        let (parent, name) = (dest.parent()?, dest.file_name()?);
        let mut number = asked;
        loop {
            number += 1;
            let folder = parent.join(format!("_{number}"));
            let other = folder.join(name);
            let other_key = key(&other);
            if !taken.files.contains_key(&key(&folder)) && !taken.files.contains_key(&other_key) && !taken.folders.contains(&other_key) {
                taken.files.insert(first, number);
                break other;
            }
        }
    } else {
        dest
    };
    taken.files.insert(key(&free), 1);
    for folder in free.ancestors().skip(1) {
        if !taken.folders.insert(key(folder)) {
            break;
        }
    }
    Some(free)
}

/// `path` with the folder `from` at its start replaced by `to`.
fn moved(path: &Path, from: &Path, to: &Path) -> PathBuf {
    path.strip_prefix(from).map_or_else(|_| path.to_path_buf(), |rest| to.join(rest))
}

/// Name each result's output folder where it is going to be; returns the tools that have one.
fn settle_outputs<'a>(case: &Case, finished: &mut [Finished<'a>]) -> Vec<&'a str> {
    let (new, place) = (case.folder.join(NEW_OUTPUT), case.folder.join("output"));
    finished.sort_by(|a, b| a.tool.id.cmp(&b.tool.id));
    for result in finished.iter_mut() {
        result.out = moved(&result.out, &new, &place);
    }
    let mut ids: Vec<&str> = finished.iter().map(|f| f.tool.id.as_str()).collect();
    ids.dedup();
    ids
}

/// One row of the "extracted" table.
type Copied = (String, String, Option<String>, Option<bool>, Option<String>);

/// What a run has made, ready to take the place of the earlier results.
struct Results<'a> {
    evidence: &'a Path,
    items: &'a [Item],
    rows: &'a [Copied],
    missing: &'a [(&'a Tool, &'a str)],
    finished: &'a [Finished<'a>],
    copies: usize,
    missed: &'a [Missed],
    /// How many of `missed` are parts of the evidence that could not be listed.
    unlisted: usize,
}

/// Put them in the case in place of the earlier ones; one transaction holds all of it.
fn replace(case: &Case, run: &Results, unreadable: &HashMap<PathBuf, String>, progress: Progress) -> Result<Vec<String>> {
    ingest::set_aside_events(case)?;
    record_evidence(case, run.evidence, run.items)?;
    let note = if run.evidence.is_dir() {
        "a folder has no hash of its own: each file copied from it has its SHA-256"
    } else {
        "not hashed yet"
    };
    case.note_input("disk", run.evidence, None, note)?;
    // What a memory or capture run made stays: their tables start with "mem_" and "pcap_".
    // The earlier disk run's jobs stay as history, without the logs that are replaced now.
    case.db.execute_batch(
        "UPDATE jobs SET status = concat('superseded (was: ', status, ')'), log_path = ''
           WHERE NOT starts_with(tool, 'mem_') AND tool <> 'pcap' AND NOT starts_with(status, 'superseded');
         DELETE FROM outputs WHERE job_id NOT IN (SELECT id FROM jobs WHERE NOT starts_with(status, 'superseded'));
         DELETE FROM extracted;
         DELETE FROM info WHERE key = 'interrupted';",
    )?;
    for table in ingest::tool_tables(case)?.iter().filter(|t| !t.starts_with("mem_") && !t.starts_with("pcap_") && *t != crate::added::TABLE) {
        case.db.execute_batch(&format!("DROP TABLE {}", ingest::quote(table)))?;
    }
    let mismatched = run.rows.iter().filter(|row| row.3 == Some(false)).count();
    let not_extracted = run.rows.iter().filter(|row| row.4.is_some()).count();
    let mut appender = case.db.appender("extracted")?;
    for (path, local, sha, md5_ok, error) in run.rows {
        appender.append_row(params![path, local, sha, md5_ok, error])?;
    }
    appender.flush()?;
    drop(appender);
    let mut missed = run.missed.to_vec();
    missed.extend(run.finished.iter().flat_map(|f| f.missed.iter().cloned()));
    case.set_missed(&missed)?;
    let mut failed = Vec::new();
    if run.unlisted > 0 {
        failed.push(format!("{} parts of the evidence could not be listed (see \"Not examined\" in the report)", run.unlisted));
    }
    for (tool, why) in run.missing {
        record(case, tool, "", "", why, None, &utc_now(case)?, "")?;
        failed.push(format!("{}: {why}, skipped", tool.name));
    }
    if not_extracted > 0 {
        failed.push(format!("{not_extracted} of {} artifacts could not be extracted", run.copies));
    }
    if mismatched > 0 {
        failed.push(format!("{mismatched} extracted files differ from the MD5 recorded in the image (see the report)"));
    }
    for result in run.finished {
        store(case, result, unreadable, progress, &mut failed)?;
    }
    Ok(failed)
}

/// The timeline and everything that is made from the loaded tables.
fn finish(case: &Case, failed: &mut Vec<String>) -> Result<()> {
    ingest::relativise_sources(case)?;
    ingest::attribute_users(case)?;
    // Made already when a load is finished for the second time.
    if ingest::columns(case, "registry_log_changes")?.is_empty() {
        ingest::note_log_changes(case)?;
    }
    ingest::build_events(case, &all_tools()?)?;
    crate::links::build(case)?;
    if let Err(error) = crate::scripts::build(case) {
        failed.push(format!("PowerShell scripts: {error:#}"));
    }
    crate::chain::build(case)?;
    Ok(())
}

/// Build the timeline again from what the case holds: the examiner's way on after a load that
/// never finished. That it happened is kept, for the report.
pub fn rebuild(case: &Case, progress: Progress) -> Result<()> {
    let _loading = gate::load(&case.folder, progress)?;
    case.db.execute("INSERT OR REPLACE INTO info VALUES ('interrupted', CAST(now() AT TIME ZONE 'UTC' AS VARCHAR))", [])?;
    progress("Building timeline");
    finish(case, &mut Vec::new())
}

/// Runs them side by side, saying when each is done.
fn launch_all<'a>(launches: Vec<Launch<'a>>, source: &Source, items: &[Item], progress: Progress) -> Result<Vec<Finished<'a>>> {
    let mut finished = Vec::new();
    let count = launches.len();
    parallel(
        launches,
        workers(4),
        |launch| match launch.tool.mode.as_str() {
            "content" => index_content(case_folder_of(&launch), launch, source, items),
            "databases" => index_databases(case_folder_of(&launch), launch, source, items),
            "hidden" => find_hidden(case_folder_of(&launch), launch, source, items),
            "hashes" => check_hashes(case_folder_of(&launch), launch, source, items, progress),
            "hashes_online" => ask_online(case_folder_of(&launch), launch, source, items),
            "hashes_mhr" => ask_mhr(case_folder_of(&launch), launch, source, items),
            "hashes_bazaar" => ask_bazaar(case_folder_of(&launch), launch, source, items, progress),
            "native" => run_parser(case_folder_of(&launch), launch),
            _ => run_tool(case_folder_of(&launch), launch),
        },
        |result: Finished| {
            progress(&format!(
                "{} finished in {:.1} s ({}/{count})",
                result.tool.name, result.seconds, finished.len() + 1
            ));
            finished.push(result);
            Ok(())
        },
    )?;
    Ok(finished)
}

fn listed(pattern: &str, csv: &Path) -> bool {
    let name = csv.file_name().unwrap_or_default().to_string_lossy();
    regex::RegexBuilder::new(pattern).case_insensitive(true).build().is_ok_and(|p| p.is_match(&name))
}

fn utc_now(case: &Case) -> Result<String> {
    Ok(case.db.query_row("SELECT CAST(now() AT TIME ZONE 'UTC' AS VARCHAR)", [], |r| r.get(0))?)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn record(case: &Case, tool: &Tool, sha: &str, command: &str, status: &str, code: Option<i32>, started: &str, log: &str) -> Result<String> {
    // Past every number in use: jobs are kept as history, so a count could give one twice.
    let last: i64 = case.db.query_row(
        "SELECT coalesce(max(try_cast(regexp_extract(id, '[0-9]+$') AS BIGINT)), 0) FROM jobs",
        [],
        |r| r.get(0),
    )?;
    let id = format!("{}-{}", tool.id, last + 1);
    case.db.execute(
        "INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        params![id, tool.id, sha, command, status, code, started, utc_now(case)?, log],
    )?;
    Ok(id)
}

fn csv_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = walkdir::WalkDir::new(dir)
        .into_iter()
        .filter_map(|e| e.ok())
        .map(|e| e.into_path())
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("csv")))
        .collect();
    files.sort();
    files
}

/// <case>/extracted.new/<tool> -> <case>
fn case_folder_of(launch: &Launch) -> PathBuf {
    launch.root.ancestors().nth(2).map(Path::to_path_buf).unwrap_or_default()
}

pub(crate) fn utc_text(time: SystemTime) -> String {
    crate::evidence::unix_time(Ok(time)).unwrap_or_default()
}

fn run_tool(case_folder: PathBuf, launch: Launch<'_>) -> Finished<'_> {
    let Launch { tool, info, root, target, number, user, file } = launch;
    let info = info.expect("external tools are resolved before launch");
    let out = case_folder.join(NEW_OUTPUT).join(&tool.id).join(number.to_string());
    let tooldir = info.path.parent().unwrap_or(Path::new("."));
    let input_dir = target.parent().unwrap_or(&root).to_path_buf();
    let values = [("{input}", &target), ("{input_dir}", &input_dir), ("{out}", &out), ("{root}", &root)];
    let args: Vec<String> = tool
        .args
        .iter()
        .map(|a| {
            let a = a.replace("{tooldir}", &tooldir.to_string_lossy());
            values.iter().fold(a, |a, (key, value)| a.replace(key, &value.to_string_lossy()))
        })
        .collect();
    let command = format!("{} {}", info.path.display(), args.join(" "));
    let started = utc_text(SystemTime::now());
    let clock = Instant::now();
    let outcome = execute(&info.path, &args, &out);
    let seconds = clock.elapsed().as_secs_f32();
    Finished { tool, sha256: info.sha256.clone(), command, out, started, outcome, seconds, user, file, missed: Vec::new() }
}

/// Run a parser of our own the way a tool is run: own folder, log, never fatal.
fn in_process<'a>(case_folder: PathBuf, launch: Launch<'a>, what: String, work: impl FnOnce(&Launch, &Path) -> Result<String>) -> Finished<'a> {
    let out = case_folder.join(NEW_OUTPUT).join(&launch.tool.id).join(launch.number.to_string());
    let started = utc_text(SystemTime::now());
    let clock = Instant::now();
    let outcome = (|| {
        stop::check()?;
        if out.exists() {
            std::fs::remove_dir_all(&out)?;
        }
        std::fs::create_dir_all(&out)?;
        // A damaged or hostile file must not take the whole run down.
        let result = catch_unwind(AssertUnwindSafe(|| work(&launch, &out)))
            .unwrap_or_else(|_| Err(anyhow!("the parser stopped on this file")));
        let log = match &result {
            Ok(text) => text.clone(),
            Err(e) => format!("{e:#}"),
        };
        std::fs::write(out.join("tool.log"), log)?;
        result.map(|_| 0)
    })();
    Finished {
        tool: launch.tool,
        sha256: String::new(),
        command: what,
        out,
        started,
        outcome,
        seconds: clock.elapsed().as_secs_f32(),
        user: launch.user,
        file: launch.file,
        missed: Vec::new(),
    }
}

fn run_parser(case_folder: PathBuf, launch: Launch<'_>) -> Finished<'_> {
    let what = format!("built-in {} {}", launch.tool.id, launch.target.display());
    in_process(case_folder, launch, what, |launch, out| {
        // It also has something to say: whether the database's logs could be replayed.
        if launch.tool.id == "webcache" {
            return crate::webcache::parse(&launch.target, out);
        }
        native::parse(&launch.tool.id, &launch.target, out)?;
        Ok(String::new())
    })
}

fn index_content<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    let mut missed = Vec::new();
    let mut finished = in_process(case_folder, launch, "built-in file contents".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = content::index(source, &chosen, out)?;
        missed = done.missed;
        Ok(format!("{} text files indexed, {} too large to read", done.read, done.too_large))
    });
    finished.missed = missed;
    finished
}

fn index_databases<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "built-in database contents".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = databases::index(source, &chosen, items, out)?;
        let mut said = format!("{} databases read, {} rows indexed", done.databases, done.rows);
        for (count, what) in [
            (done.unreadable, "damaged or unreadable"),
            (done.too_large, "too large to read"),
            (done.cut, "cut at the row limit"),
        ] {
            if count > 0 {
                said.push_str(&format!(", {count} {what}"));
            }
        }
        if done.full {
            said.push_str("\nthe limit for one case was reached: the rest was not indexed");
        }
        Ok(said)
    })
}

fn find_hidden<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "built-in search for hidden content".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = hidden::scan(source, &chosen, out)?;
        Ok(format!("{} files looked into, {} findings, {} too large to read", done.read, done.found, done.too_large))
    })
}

fn check_hashes<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item], progress: Progress) -> Finished<'a> {
    in_process(case_folder, launch, "built-in signature and hash check".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        // Made even when empty, so it is clear where a hash set goes.
        let sets = toolmgr::home().join("hashsets");
        let _ = std::fs::create_dir_all(&sets);
        let done = hashes::check(source, &chosen, &sets, out, progress)?;
        let mut said = format!(
            "{} programs checked, {} listed in {} hash set(s), {} too large to read",
            done.read, done.listed, done.sets, done.too_large
        );
        if done.sets == 0 {
            said.push_str(&format!("\nno hash set found in {}", sets.display()));
        }
        said.push_str("\nWindows files are judged by this computer's catalogs: ones from another Windows build can show no signature.");
        for problem in done.unreadable {
            said.push_str(&format!("\ncould not read {problem}"));
        }
        Ok(said)
    })
}

fn ask_online<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "online hash lookup at hashlookup.circl.lu".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = online::check(source, &chosen, out)?;
        let mut said = format!("{} programs, {} hashes sent, {} listed by CIRCL", done.files, done.hashes, done.listed);
        if done.unanswered > 0 {
            said.push_str(&format!("\n{} hashes got no answer: {}", done.unanswered, done.problem.unwrap_or_default()));
        }
        Ok(said)
    })
}

fn ask_mhr<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "online hash lookup at hash.cymru.com".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = mhr::check(source, &chosen, out)?;
        Ok(format!("{} programs, {} hashes sent, {} detected by some antivirus engine", done.files, done.hashes, done.detected))
    })
}

fn ask_bazaar<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item], progress: Progress) -> Finished<'a> {
    in_process(case_folder, launch, "online hash lookup at mb-api.abuse.ch".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = bazaar::check(source, &chosen, out, progress)?;
        let mut said = format!("{} programs, {} hashes sent, {} listed by MalwareBazaar", done.files, done.hashes, done.listed);
        if done.unanswered > 0 {
            said.push_str(&format!("\n{} hashes got no answer: {}", done.unanswered, done.problem.unwrap_or_default()));
        }
        Ok(said)
    })
}

fn execute(exe: &Path, args: &[String], out: &Path) -> Result<i32> {
    stop::check()?;
    if out.exists() {
        std::fs::remove_dir_all(out)?;
    }
    std::fs::create_dir_all(out)?;
    let handle = std::fs::File::create(out.join("tool.log"))?;
    let child = toolmgr::hidden(Command::new(exe).args(args))
        .current_dir(out)
        .stdin(Stdio::null())
        .stdout(handle.try_clone()?)
        .stderr(handle)
        .spawn()?;
    process::wait(child, TIMEOUT)
}

/// One failed tool never stops the run; what went wrong is added to `failed`. A table that can
/// not be read ends the load with `BadTable`, and is in `unreadable` when it is done again.
fn store(case: &Case, done: &Finished, unreadable: &HashMap<PathBuf, String>, progress: Progress, failed: &mut Vec<String>) -> Result<()> {
    let tool = done.tool;
    let csvs = csv_files(&done.out);
    let (status, code) = match &done.outcome {
        Ok(0) if csvs.is_empty() => ("no output", Some(0)),
        Ok(0) => ("ok", Some(0)),
        Ok(code) => {
            let why = if *code == -2 { "stopped after an hour".to_string() } else { format!("exit code {code}") };
            failed.push(format!("{}: failed, {why}", tool.name));
            ("failed", Some(*code))
        }
        Err(error) => {
            let said = format!("{}: failed: {error:#}", tool.name);
            progress(&said);
            failed.push(said);
            ("failed", None)
        }
    };
    let log = done.out.join("tool.log");
    let job = record(case, tool, &done.sha256, &done.command, status, code, &done.started, &log.to_string_lossy())?;
    for csv in csvs {
        if tool.only_listed && !tool.outputs.iter().any(|o| listed(&o.pattern, &csv)) {
            continue;
        }
        // Some tools only say whose data it is in the output file name.
        let user = ingest::user_of_output(&csv).or_else(|| done.user.clone());
        if let Some(why) = unreadable.get(&csv) {
            let name = csv.file_name().unwrap_or_default().to_string_lossy();
            let said = format!("{}: could not load {name}: {why}", tool.name);
            progress(&said);
            failed.push(said);
            case.db.execute("UPDATE jobs SET status = 'load error' WHERE id = ?", params![job])?;
            continue;
        }
        ingest::load_csv(case, &job, tool, &csv, user.as_deref())
            .and_then(|()| ingest::note_origin(case, tool, &csv, done.file.as_deref(), &done.out))
            .map_err(|error| BadTable { why: format!("{error:#}"), file: csv.clone() })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn file_checks_come_after_the_rest_can_be_read() {
        let dir = std::env::temp_dir().join(format!("ah-late-{}", std::process::id()));
        let user = dir.join("evidence").join("Users").join("ann");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("note.txt"), "some words").unwrap();
        std::fs::write(user.join("made-up.exe"), "not a program").unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        let reader = Mutex::new(case.another().unwrap());
        let seen = Mutex::new(None);
        let only = vec!["content".to_string(), "hashes".to_string()];
        let watch = |said: &str| {
            if said == READY {
                let reader = reader.lock().unwrap();
                let count = |table: &str| reader.db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_, i64>(0)).ok();
                *seen.lock().unwrap() = Some((count("content"), count("file_hashes")));
            }
        };
        assert_eq!(run(&case, &dir.join("evidence"), Some(&only), &watch).unwrap(), Vec::<String>::new());
        assert_eq!(*seen.lock().unwrap(), Some((Some(1), None)));
        let checked: i64 = case.db.query_row("SELECT count(*) FROM file_hashes", [], |r| r.get(0)).unwrap();
        assert_eq!(checked, 1);
        drop((reader, case));
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Two files into one table, the second with a column of its own, inside one transaction.
    #[test]
    fn tables_of_several_files_are_loaded_in_one_go() {
        let dir = std::env::temp_dir().join(format!("ah-store-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        let tool: Tool = serde_yaml_ng::from_str(
            "{id: d, name: D, exe: d.exe, mode: native, select: [x], args: [], outputs: [{match: '^made', table: d_t}]}",
        )
        .unwrap();
        let finished: Vec<Finished> = [("A,B\n1,2\n", "Users/ann/x"), ("A,C\n3,4\n", "Users/bob/x")]
            .into_iter()
            .enumerate()
            .map(|(number, (text, file))| {
                let out = case.folder.join("output").join("d").join(number.to_string());
                std::fs::create_dir_all(&out).unwrap();
                std::fs::write(out.join("made.csv"), text).unwrap();
                Finished {
                    tool: &tool,
                    sha256: String::new(),
                    command: String::new(),
                    out,
                    started: utc_text(SystemTime::now()),
                    outcome: Ok(0),
                    seconds: 0.0,
                    user: None,
                    file: Some(file.to_string()),
                    missed: Vec::new(),
                }
            })
            .collect();
        let problems = case
            .load(|unreadable| {
                let mut problems = Vec::new();
                for done in &finished {
                    store(&case, done, unreadable, &|_| {}, &mut problems)?;
                }
                Ok(problems)
            })
            .unwrap();
        assert_eq!(problems, Vec::<String>::new());
        let rows: String = case
            .db
            .query_row("SELECT string_agg(concat_ws('|', A, B, C, SourceFile), ';' ORDER BY A) FROM d_t", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, "1|2|Users/ann/x;3|4|Users/bob/x");
        drop(case);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn names_that_come_out_the_same_are_both_kept() {
        let mut taken = Places::default();
        let at = |parts: &[&str]| parts.iter().fold(PathBuf::from("root"), |path, part| path.join(part));
        let mut place = |parts: &[&str], size| free_dest(at(parts), size, &mut taken);
        assert_eq!(place(&["a.txt"], 3), Some(at(&["a.txt"])));
        assert_eq!(place(&["a.txt"], 0), None);
        assert_eq!(place(&["A.txt"], 3), Some(at(&["_2", "A.txt"])));
        assert_eq!(place(&["a.txt"], 3), Some(at(&["_3", "a.txt"])));
        // A file that really is where a second name would go.
        assert_eq!(place(&["b"], 1), Some(at(&["b"])));
        assert_eq!(place(&["_2", "b"], 1), Some(at(&["_2", "b"])));
        assert_eq!(place(&["b"], 1), Some(at(&["_3", "b"])));
        // A file and a folder of one name, whichever comes first.
        assert_eq!(place(&["c.pst"], 1), Some(at(&["c.pst"])));
        assert_eq!(place(&["C.pst", "inner"], 1), Some(at(&["C.pst_2", "inner"])));
        assert_eq!(place(&["c.pst", "other"], 1), Some(at(&["c.pst_2", "other"])));
        assert_eq!(place(&["d", "inner"], 1), Some(at(&["d", "inner"])));
        assert_eq!(place(&["D"], 1), Some(at(&["_2", "D"])));
    }

    #[test]
    fn a_mistyped_tool_id_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("ah-mistyped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let user = dir.join("evidence").join("Users").join("ann");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("note.txt"), "some words").unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        run(&case, &dir.join("evidence"), Some(&["content".to_string()]), &|_| {}).unwrap();
        let error = run(&case, &dir.join("evidence"), Some(&["contnet".to_string()]), &|_| {}).unwrap_err().to_string();
        assert!(error.starts_with("unknown tool: contnet") && error.contains(" content,"), "{error}");
        let kept: i64 = case.db.query_row("SELECT count(*) FROM content", [], |r| r.get(0)).unwrap();
        assert_eq!(kept, 1);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A second disk run keeps the first one's jobs, marked, and says what it left out.
    #[test]
    fn a_new_run_keeps_the_earlier_jobs_and_notes_what_was_left_out() {
        let dir = std::env::temp_dir().join(format!("ah-history-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let user = dir.join("evidence").join("Users").join("ann");
        std::fs::create_dir_all(&user).unwrap();
        std::fs::write(user.join("big.log"), vec![b'x'; (5 << 20) + 1]).unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        let only = vec!["content".to_string()];
        for _ in 0..2 {
            run(&case, &dir.join("evidence"), Some(&only), &|_| {}).unwrap();
        }
        let one = |sql: &str| case.db.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
        assert_eq!(
            one("SELECT string_agg(concat(id, ' ', status), '; ' ORDER BY id) FROM jobs"),
            "content-1 superseded (was: no output); content-2 no output"
        );
        assert_eq!(
            one("SELECT string_agg(concat_ws('|', area, item), ';') FROM not_examined"),
            "text search|Users/ann/big.log"
        );
        let report = std::fs::read_to_string(crate::query::report(&case).unwrap().join("report.html")).unwrap();
        assert!(report.contains("Not examined") && report.contains("Users/ann/big.log") && report.contains("superseded (was:"));
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_a_completed_run_changes_the_case() {
        let dir = std::env::temp_dir().join(format!("ah-run-{}", std::process::id()));
        let (first, second) = (dir.join("first"), dir.join("second"));
        for (evidence, name, text) in [(&first, "old.txt", "old words"), (&second, "new.txt", "new words")] {
            let user = evidence.join("Users").join("ann");
            std::fs::create_dir_all(&user).unwrap();
            std::fs::write(user.join(name), text).unwrap();
        }
        let case = Case::open(&dir.join("case")).unwrap();
        // Only a built-in pass, so no program is looked for or started.
        let only = vec!["content".to_string()];
        let state = |case: &Case| -> (String, String, String) {
            let one = |sql: &str| case.db.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
            (
                one("SELECT value FROM info WHERE key = 'evidence'"),
                one("SELECT string_agg(path, ',') FROM files"),
                one("SELECT string_agg(path, ',') FROM content"),
            )
        };
        assert_eq!(run(&case, &first, Some(&only), &|_| {}).unwrap(), Vec::<String>::new());
        let before = state(&case);
        assert_eq!(before.1, "Users/ann/old.txt");

        // Looking at other evidence leaves the case alone.
        scan(&case, &second, &|_| {}).unwrap();
        assert_eq!(state(&case), before);

        // So does a run that is cancelled after its files were extracted.
        let flag = Arc::new(AtomicBool::new(false));
        stop::follow(flag.clone());
        let cancel = |said: &str| {
            if said.starts_with("Extracted in") {
                flag.store(true, Ordering::Relaxed);
            }
        };
        assert_eq!(run(&case, &second, Some(&only), &cancel).unwrap_err().to_string(), "cancelled");
        stop::follow(Default::default());
        assert_eq!(state(&case), before);

        // A second connection reads while the run replaces the results: at worst an error.
        let reader = Mutex::new(case.another().unwrap());
        let look = |_: &str| {
            let reader = reader.lock().unwrap();
            let _ = crate::query::tables(&reader);
            let _ = crate::query::page(&reader, "events", &Default::default(), 0, 10);
        };
        run(&case, &second, Some(&only), &look).unwrap();
        assert_eq!(state(&case).1, "Users/ann/new.txt");
        assert_eq!(state(&reader.lock().unwrap()), state(&case));
        drop(reader);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
