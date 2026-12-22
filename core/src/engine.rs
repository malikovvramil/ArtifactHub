//! Scan evidence, extract what the selected tools need, run them, ingest the CSVs.
use crate::case::{check_location, Case};
use crate::defs::{load_all, Tool};
use crate::evidence::{safe_relpath, Item, Source};
use crate::{ingest, toolmgr};
use anyhow::Result;
use duckdb::params;
use regex::{Regex, RegexBuilder};
use std::collections::HashSet;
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
fn workers(limit: usize) -> usize {
    std::thread::available_parallelism().map_or(2, |n| n.get()).min(limit)
}

/// Run `work` over `jobs` on a few threads; results come back on the calling thread,
/// which is the only one that touches the database and the progress callback.
fn parallel<J: Send, R: Send>(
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
    info: &'a toolmgr::Status,
    root: PathBuf,
    target: PathBuf,
    number: usize,
    /// Set when the run reads one file from a user's profile.
    user: Option<String>,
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
}

pub fn run(case: &Case, evidence: &Path, only: Option<&[String]>, progress: Progress) -> Result<()> {
    let total = Instant::now();
    let tools: Vec<Tool> = load_all()?
        .into_iter()
        .filter(|t| only.is_none_or(|ids| ids.contains(&t.id)))
        .collect();
    let (source, items) = scan(case, evidence, progress)?;
    let names: Vec<String> = tools.iter().map(|t| t.exe.clone()).collect();
    progress("Checking tool signatures");
    let status = toolmgr::resolve(&names)?;
    std::fs::write(case.folder.join("tools.lock.json"), serde_json::to_string_pretty(&status)?)?;
    case.db.execute_batch("DELETE FROM jobs; DELETE FROM outputs; DELETE FROM extracted;")?;
    for table in ingest::tool_tables(case)? {
        case.db.execute_batch(&format!("DROP TABLE {}", ingest::quote(&table)))?;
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
        let Some(info) = status.get(&tool.exe).filter(|s| s.signed) else {
            let why = if status.contains_key(&tool.exe) { "signature check failed" } else { "not found" };
            record(case, tool, "", "", why, None, &utc_now(case)?, "")?;
            progress(&format!("{}: {why}, skipped", tool.name));
            continue;
        };
        // Tools may modify their copies (ESE logs, registry replay), so always start clean.
        let root = case.folder.join("extracted").join(&tool.id);
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        for item in items.iter().filter(|i| matches(&wanted, &i.path)) {
            let dest = root.join(safe_relpath(&item.path));
            if seen.insert(dest.clone()) {
                copies.push((item, dest));
            }
        }
        let targets: Vec<(PathBuf, Option<String>)> = if tool.mode == "dir" {
            vec![(root.clone(), None)]
        } else {
            selected.iter().map(|i| (root.join(safe_relpath(&i.path)), ingest::user_of_path(&i.path))).collect()
        };
        for (number, (target, user)) in targets.into_iter().enumerate() {
            launches.push(Launch { tool, info, root: root.clone(), target, number: number + 1, user });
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
    launches.sort_by_key(|l| !matches!(l.tool.id.as_str(), "mftecmd" | "evtxecmd" | "srumecmd" | "recmd"));
    let step = Instant::now();
    let mut finished = Vec::new();
    let count = launches.len();
    parallel(
        launches,
        workers(4),
        |launch| run_tool(case_folder_of(&launch), launch),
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
    ingest::build_events(case, &load_all()?)?;
    progress(&format!("Timeline built in {:.1} s", step.elapsed().as_secs_f32()));
    progress(&format!("Done in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(())
}

fn utc_now(case: &Case) -> Result<String> {
    Ok(case.db.query_row("SELECT CAST(now() AT TIME ZONE 'UTC' AS VARCHAR)", [], |r| r.get(0))?)
}

#[allow(clippy::too_many_arguments)]
fn record(case: &Case, tool: &Tool, sha: &str, command: &str, status: &str, code: Option<i32>, started: &str, log: &str) -> Result<String> {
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

fn utc_text(time: SystemTime) -> String {
    crate::evidence::unix_time(Ok(time)).unwrap_or_default()
}

fn run_tool(case_folder: PathBuf, launch: Launch<'_>) -> Finished<'_> {
    let Launch { tool, info, root, target, number, user } = launch;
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
    Finished { tool, sha256: info.sha256.clone(), command, out, started, outcome, seconds: clock.elapsed().as_secs_f32(), user }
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
        // Some tools only say whose data it is in the output file name.
        let user = ingest::user_of_output(&csv).or_else(|| done.user.clone());
        if let Err(error) = ingest::load_csv(case, &job, tool, &csv, user.as_deref()) {
            let name = csv.file_name().unwrap_or_default().to_string_lossy();
            progress(&format!("{}: could not load {name}: {error}", tool.name));
            case.db.execute("UPDATE jobs SET status = 'load error' WHERE id = ?", params![job])?;
        }
    }
    Ok(())
}
