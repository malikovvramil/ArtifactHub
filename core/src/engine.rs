//! Scan evidence, extract what the selected tools need, run them, ingest the CSVs.
use crate::case::{check_location, Case};
use crate::defs::{load_all, Tool};
use crate::evidence::{safe_relpath, Item, Source};
use crate::{ingest, toolmgr};
use anyhow::Result;
use duckdb::params;
use regex::{Regex, RegexBuilder};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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

pub fn run(case: &Case, evidence: &Path, only: Option<&[String]>, progress: Progress) -> Result<()> {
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
    let mut done = HashMap::new();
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
            record(case, tool, "", "", why, None, "")?;
            progress(&format!("{}: {why}, skipped", tool.name));
            continue;
        };
        let root = case.folder.join("extracted").join(&tool.id);
        // Tools may modify their copies (ESE logs, registry replay), so always start clean.
        if root.exists() {
            std::fs::remove_dir_all(&root)?;
        }
        progress(&format!("{}: extracting artifacts", tool.name));
        for item in items.iter().filter(|i| matches(&wanted, &i.path)) {
            extract(case, &source, item, &root.join(safe_relpath(&item.path)), &mut done)?;
        }
        let targets: Vec<PathBuf> = if tool.mode == "dir" {
            vec![root.clone()]
        } else {
            selected.iter().map(|i| root.join(safe_relpath(&i.path))).collect()
        };
        for (number, target) in targets.iter().enumerate() {
            progress(&format!("{}: running ({}/{})", tool.name, number + 1, targets.len()));
            // One failed tool never stops the run.
            if let Err(error) = run_one(case, tool, info, &root, target, number + 1, progress) {
                progress(&format!("{}: failed: {error}", tool.name));
            }
        }
    }
    progress("Building timeline");
    ingest::relativise_sources(case)?;
    ingest::build_events(case, &load_all()?)?;
    progress("Done");
    Ok(())
}

fn extract(case: &Case, source: &Source, item: &Item, dest: &Path, done: &mut HashMap<PathBuf, ()>) -> Result<()> {
    if done.insert(dest.to_path_buf(), ()).is_some() {
        return Ok(());
    }
    // Failures (quarantine by antivirus, corrupt chunk) are recorded, not fatal.
    let (sha, md5_ok, error) = match source.extract(item, dest) {
        Ok(x) => (Some(x.sha256), x.md5_ok, None),
        Err(e) => (None, None, Some(e.to_string())),
    };
    case.db.execute(
        "INSERT INTO extracted VALUES (?, ?, ?, ?, ?)",
        params![item.path, dest.to_string_lossy(), sha, md5_ok, error],
    )?;
    Ok(())
}

fn record(case: &Case, tool: &Tool, sha: &str, command: &str, status: &str, code: Option<i32>, log: &str) -> Result<String> {
    let count: i64 = case.db.query_row("SELECT count(*) FROM jobs", [], |r| r.get(0))?;
    let id = format!("{}-{}", tool.id, count + 1);
    case.db.execute(
        "INSERT INTO jobs VALUES (?, ?, ?, ?, ?, ?, now()::TIMESTAMP, now()::TIMESTAMP, ?)",
        params![id, tool.id, sha, command, status, code, log],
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

fn run_one(case: &Case, tool: &Tool, info: &toolmgr::Status, root: &Path, target: &Path, number: usize, progress: Progress) -> Result<()> {
    let out = case.folder.join("output").join(&tool.id).join(number.to_string());
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    std::fs::create_dir_all(&out)?;
    let tooldir = info.path.parent().unwrap_or(Path::new("."));
    let values = [("{input}", target), ("{out}", &out), ("{root}", root), ("{tooldir}", tooldir)];
    let args: Vec<String> = tool
        .args
        .iter()
        .map(|a| values.iter().fold(a.clone(), |a, (key, value)| a.replace(key, &value.to_string_lossy())))
        .collect();
    let log = out.join("tool.log");
    let handle = std::fs::File::create(&log)?;
    let mut child = toolmgr::hidden(Command::new(&info.path).args(&args))
        .current_dir(&out)
        .stdin(Stdio::null())
        .stdout(handle.try_clone()?)
        .stderr(handle)
        .spawn()?;
    let started = Instant::now();
    let code = loop {
        if let Some(exit) = child.try_wait()? {
            break exit.code().unwrap_or(-1);
        }
        if started.elapsed() > TIMEOUT {
            child.kill()?;
            child.wait()?;
            break -2;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    let csvs = csv_files(&out);
    let status = if code != 0 { "failed" } else if csvs.is_empty() { "no output" } else { "ok" };
    let command = format!("{} {}", info.path.display(), args.join(" "));
    let job = record(case, tool, &info.sha256, &command, status, Some(code), &log.to_string_lossy())?;
    for csv in csvs {
        if let Err(error) = ingest::load_csv(case, &job, tool, &csv) {
            let name = csv.file_name().unwrap_or_default().to_string_lossy();
            progress(&format!("{}: could not load {name}: {error}", tool.name));
            case.db.execute("UPDATE jobs SET status = 'load error' WHERE id = ?", params![job])?;
        }
    }
    Ok(())
}
