//! Scan evidence, extract what the selected tools need, run them, ingest the CSVs.
use crate::case::{check_location, Case};
use crate::defs::{load_all, Tool};
use crate::evidence::{safe_relpath, Item, Source};
use crate::{bazaar, content, hashes, hidden, ingest, mhr, native, online, toolmgr};
use anyhow::{anyhow, Result};
use duckdb::params;
use regex::{Regex, RegexBuilder};
use std::collections::HashSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const TIMEOUT: Duration = Duration::from_secs(3600);

pub type Progress<'a> = &'a dyn Fn(&str);

fn patterns(list: &[String]) -> Result<Vec<Regex>> {
    list.iter().map(|p| Ok(RegexBuilder::new(p).case_insensitive(true).build()?)).collect()
}

fn matches(list: &[Regex], path: &str) -> bool {
    list.iter().any(|r| r.is_match(path))
}

/// Read the evidence file list into the case.
pub fn scan(case: &Case, evidence: &Path, progress: Progress) -> Result<(Source, Vec<Item>)> {
    check_location(&case.folder, evidence)?;
    progress("Reading evidence file list");
    let source = Source::open(evidence)?;
    // A partition that was left out must not go unnoticed.
    if let Source::Disk(disk) = &source {
        disk.notes.iter().for_each(|note| progress(&format!("Disk image: {note}")));
    }
    let items = source.items();
    case.set("evidence", &evidence.to_string_lossy())?;
    case.db.execute("DELETE FROM files", [])?;
    let mut appender = case.db.appender("files")?;
    for i in &items {
        let name = i.path.rsplit('/').next().unwrap_or("");
        appender.append_row(params![
            i.path, name, i.size as i64, i.created, i.modified, i.accessed, i.record, i.md5, i.sha1
        ])?;
    }
    appender.flush()?;
    progress(&format!("{} files listed", items.len()));
    Ok((source, items))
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
    std::thread::scope(|scope| {
        for _ in 0..threads {
            let (send, queue, work) = (send.clone(), &queue, &work);
            scope.spawn(move || loop {
                let Some(job) = queue.lock().expect("queue lock").next() else { break };
                if send.send(work(job)).is_err() {
                    break;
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
}

fn built_in(tool: &Tool) -> bool {
    tool.mode == "native" || reads_evidence(&tool.mode)
}

/// Built-in passes that read straight from the evidence, so nothing is copied for them.
fn reads_evidence(mode: &str) -> bool {
    matches!(mode, "content" | "hidden" | "hashes" | "hashes_online" | "hashes_mhr" | "hashes_bazaar")
}

pub fn run(case: &Case, evidence: &Path, only: Option<&[String]>, progress: Progress) -> Result<()> {
    let total = Instant::now();
    let tools: Vec<Tool> = load_all()?
        .into_iter()
        .filter(|t| only.map_or(!t.optional, |ids| ids.contains(&t.id)))
        .collect();
    let (source, items) = scan(case, evidence, progress)?;
    let names: Vec<String> = tools.iter().filter(|t| !built_in(t)).map(|t| t.exe.clone()).collect();
    progress("Checking tool signatures");
    let status = toolmgr::resolve(&names)?;
    std::fs::write(case.folder.join("tools.lock.json"), serde_json::to_string_pretty(&status)?)?;
    // What a memory run made stays: its jobs and tables start with "mem_".
    case.db.execute_batch(
        "DELETE FROM jobs WHERE NOT starts_with(tool, 'mem_');
         DELETE FROM outputs WHERE job_id NOT IN (SELECT id FROM jobs);
         DELETE FROM extracted;",
    )?;
    for table in ingest::tool_tables(case)?.iter().filter(|t| !t.starts_with("mem_")) {
        case.db.execute_batch(&format!("DROP TABLE {}", ingest::quote(table)))?;
    }

    let mut copies: Vec<(&Item, PathBuf)> = Vec::new();
    let mut seen = HashSet::new();
    let mut launches = Vec::new();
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
            record(case, tool, "", "", why, None, &utc_now(case)?, "")?;
            progress(&format!("{}: {why}, skipped", tool.name));
            continue;
        }
        // Tools may modify their copies (ESE logs, registry replay), so always start clean.
        let root = case.folder.join("extracted").join(&tool.id);
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        // Reads straight from the evidence, so nothing is copied for it.
        if reads_evidence(&tool.mode) {
            launches.push(Launch { tool, info, root, target: PathBuf::new(), number: 1, user: None, file: None });
            continue;
        }
        // An image can list a name more than once: the first entry with data is the file,
        // whatever follows it (empty twins, leftovers) must not take its place.
        let mut listed: Vec<&Item> = items.iter().filter(|i| matches(&wanted, &i.path)).collect();
        listed.sort_by_key(|i| i.size == 0);
        for item in listed {
            let dest = root.join(safe_relpath(&item.path));
            if seen.insert(dest.clone()) {
                copies.push((item, dest));
            }
        }
        let targets: Vec<(PathBuf, Option<String>, Option<String>)> = if tool.mode == "dir" {
            vec![(root.clone(), None, None)]
        } else {
            let mut once = HashSet::new();
            selected
                .iter()
                .filter(|i| once.insert(i.path.clone()))
                .map(|i| (root.join(safe_relpath(&i.path)), ingest::user_of_path(&i.path), built_in(tool).then(|| i.path.clone())))
                .collect()
        };
        for (number, (target, user, file)) in targets.into_iter().enumerate() {
            launches.push(Launch { tool, info, root: root.clone(), target, number: number + 1, user, file });
        }
    }

    let step = Instant::now();
    progress(&format!("Extracting {} artifacts", copies.len()));
    // Failures (quarantine by antivirus, corrupt chunk) are recorded, not fatal.
    let mut rows = case.db.appender("extracted")?;
    parallel(
        copies,
        workers(8),
        |(item, dest)| {
            let result = source.extract(item, &dest);
            (item.path.clone(), dest, result)
        },
        |(path, mut dest, result)| {
            let (sha, md5_ok, error) = match result {
                Ok(x) => {
                    dest = x.path;
                    (Some(x.sha256), x.md5_ok, None)
                }
                Err(e) => (None, None, Some(e.to_string())),
            };
            rows.append_row(params![path, dest.to_string_lossy(), sha, md5_ok, error])?;
            Ok(())
        },
    )?;
    rows.flush()?;
    drop(rows);
    progress(&format!("Extracted in {:.1} s", step.elapsed().as_secs_f32()));

    // The slow ones start first so they do not end up running alone at the end.
    launches.sort_by_key(|l| !matches!(l.tool.id.as_str(), "mftecmd" | "evtxecmd" | "srumecmd" | "recmd" | "recmd_unlogged"));
    let step = Instant::now();
    let mut finished = Vec::new();
    let count = launches.len();
    parallel(
        launches,
        workers(4),
        |launch| match launch.tool.mode.as_str() {
            "content" => index_content(case_folder_of(&launch), launch, &source, &items),
            "hidden" => find_hidden(case_folder_of(&launch), launch, &source, &items),
            "hashes" => check_hashes(case_folder_of(&launch), launch, &source, &items),
            "hashes_online" => ask_online(case_folder_of(&launch), launch, &source, &items),
            "hashes_mhr" => ask_mhr(case_folder_of(&launch), launch, &source, &items),
            "hashes_bazaar" => ask_bazaar(case_folder_of(&launch), launch, &source, &items),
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
    progress(&format!("Tools ran in {:.1} s", step.elapsed().as_secs_f32()));

    let step = Instant::now();
    progress("Loading results");
    finished.sort_by(|a, b| a.tool.id.cmp(&b.tool.id));
    for result in finished {
        store(case, result, progress)?;
    }
    progress(&format!("Loaded in {:.1} s", step.elapsed().as_secs_f32()));
    let step = Instant::now();
    progress("Building timeline");
    ingest::relativise_sources(case)?;
    ingest::attribute_users(case)?;
    ingest::note_log_changes(case)?;
    let mut every = load_all()?;
    every.extend(crate::memory::tools()?);
    ingest::build_events(case, &every)?;
    crate::links::build(case)?;
    progress(&format!("Timeline built in {:.1} s", step.elapsed().as_secs_f32()));
    progress(&format!("Done in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(())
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
    let count: i64 = case.db.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0))?;
    let id = format!("{}-{}", tool.id, count + 1);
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

/// <case>/extracted/<tool> -> <case>
fn case_folder_of(launch: &Launch) -> PathBuf {
    launch.root.ancestors().nth(2).map(Path::to_path_buf).unwrap_or_default()
}

pub(crate) fn utc_text(time: SystemTime) -> String {
    crate::evidence::unix_time(Ok(time)).unwrap_or_default()
}

fn run_tool(case_folder: PathBuf, launch: Launch<'_>) -> Finished<'_> {
    let Launch { tool, info, root, target, number, user, file } = launch;
    let info = info.expect("external tools are resolved before launch");
    let out = case_folder.join("output").join(&tool.id).join(number.to_string());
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
    Finished { tool, sha256: info.sha256.clone(), command, out, started, outcome, seconds: clock.elapsed().as_secs_f32(), user, file }
}

/// Run a parser of our own the way a tool is run: own folder, log, never fatal.
fn in_process<'a>(case_folder: PathBuf, launch: Launch<'a>, what: String, work: impl FnOnce(&Launch, &Path) -> Result<String>) -> Finished<'a> {
    let out = case_folder.join("output").join(&launch.tool.id).join(launch.number.to_string());
    let started = utc_text(SystemTime::now());
    let clock = Instant::now();
    let outcome = (|| {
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
    }
}

fn run_parser(case_folder: PathBuf, launch: Launch<'_>) -> Finished<'_> {
    let what = format!("built-in {} {}", launch.tool.id, launch.target.display());
    in_process(case_folder, launch, what, |launch, out| {
        native::parse(&launch.tool.id, &launch.target, out)?;
        Ok(String::new())
    })
}

fn index_content<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "built-in file contents".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = content::index(source, &chosen, out)?;
        Ok(format!("{} text files indexed, {} too large to read", done.read, done.too_large))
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

fn check_hashes<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "built-in signature and hash check".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        // Made even when empty, so it is clear where a hash set goes.
        let sets = toolmgr::home().join("hashsets");
        let _ = std::fs::create_dir_all(&sets);
        let done = hashes::check(source, &chosen, &sets, out)?;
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

fn ask_bazaar<'a>(case_folder: PathBuf, launch: Launch<'a>, source: &Source, items: &[Item]) -> Finished<'a> {
    in_process(case_folder, launch, "online hash lookup at mb-api.abuse.ch".to_string(), |launch, out| {
        let select = patterns(&launch.tool.select)?;
        let chosen: Vec<&Item> = items.iter().filter(|i| matches(&select, &i.path)).collect();
        let done = bazaar::check(source, &chosen, out)?;
        let mut said = format!("{} programs, {} hashes sent, {} listed by MalwareBazaar", done.files, done.hashes, done.listed);
        if done.unanswered > 0 {
            said.push_str(&format!("\n{} hashes got no answer: {}", done.unanswered, done.problem.unwrap_or_default()));
        }
        Ok(said)
    })
}

fn execute(exe: &Path, args: &[String], out: &Path) -> Result<i32> {
    if out.exists() {
        std::fs::remove_dir_all(out)?;
    }
    std::fs::create_dir_all(out)?;
    let handle = std::fs::File::create(out.join("tool.log"))?;
    let mut child = toolmgr::hidden(Command::new(exe).args(args))
        .current_dir(out)
        .stdin(Stdio::null())
        .stdout(handle.try_clone()?)
        .stderr(handle)
        .spawn()?;
    let started = Instant::now();
    loop {
        if let Some(exit) = child.try_wait()? {
            return Ok(exit.code().unwrap_or(-1));
        }
        if started.elapsed() > TIMEOUT {
            child.kill()?;
            child.wait()?;
            return Ok(-2);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// One failed tool never stops the run.
fn store(case: &Case, done: Finished, progress: Progress) -> Result<()> {
    let tool = done.tool;
    let csvs = csv_files(&done.out);
    let (status, code) = match &done.outcome {
        Ok(0) if csvs.is_empty() => ("no output", Some(0)),
        Ok(0) => ("ok", Some(0)),
        Ok(code) => ("failed", Some(*code)),
        Err(error) => {
            progress(&format!("{}: failed: {error}", tool.name));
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
        let loaded = ingest::load_csv(case, &job, tool, &csv, user.as_deref())
            .and_then(|()| ingest::note_origin(case, tool, &csv, done.file.as_deref(), &done.out));
        if let Err(error) = loaded {
            let name = csv.file_name().unwrap_or_default().to_string_lossy();
            progress(&format!("{}: could not load {name}: {error}", tool.name));
            case.db.execute("UPDATE jobs SET status = 'load error' WHERE id = ?", params![job])?;
        }
    }
    Ok(())
}
