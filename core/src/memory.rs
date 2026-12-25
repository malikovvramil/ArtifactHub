//! Memory images, read by Volatility 3 run as a separate program. Its tables all start with
//! "mem_", so a disk run and a memory run of one case leave each other alone.
use crate::case::{check_location, BadTable, Case, Scrap, Swap};
use crate::defs::{Event, Output, Tool};
use crate::evidence::{self, safe_relpath, Hashes};
use crate::engine::{parallel, record, utc_text, workers, Progress, TIMEOUT};
use crate::ingest::{self, columns, quote, tool_tables};
use crate::native::write_csv;
use crate::resident::{after_prefix, as_text, recycled_from};
use crate::{gate, process, stop, toolmgr};
use anyhow::{anyhow, bail, Context, Result};
use duckdb::params;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Instant, SystemTime};

const PLUGINS: &str = include_str!("../memory.yaml");
/// vol.exe of the official 2.28.2 release. It is not signed, so the file itself is pinned.
const VOL_SHA256: &str = "c8d6e74cbb68326c8f42f2bd6d01643e5963e4c19d715f10a7a5ee6e41b421d4";
/// The plugin that gives the content of every small file. Its output is not kept as it comes:
/// only the text in it goes into the case.
const RESIDENT: &str = "windows.mftscan.ResidentData";

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct Plugin {
    pub id: String,
    pub name: String,
    pub group: String,
    pub plugin: String,
    #[serde(default)]
    pub quick: bool,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub events: Vec<Event>,
}

impl Plugin {
    fn table(&self) -> String {
        format!("mem_{}", self.id)
    }

    /// The same shape as a disk tool, which is what loading and the timeline work with.
    fn tool(&self) -> Tool {
        Tool {
            id: self.table(),
            name: format!("Memory: {}", self.id),
            exe: "vol.exe".into(),
            wave: 1,
            select: Vec::new(),
            also: Vec::new(),
            mode: "memory".into(),
            args: Vec::new(),
            outputs: vec![Output { pattern: format!("^{}\\.csv$", self.id), table: self.table(), events: self.events.clone() }],
            only_listed: true,
            optional: true,
        }
    }
}

pub fn plugins() -> Result<Vec<Plugin>> {
    Ok(serde_yaml_ng::from_str(PLUGINS)?)
}

/// Every plugin as a tool, for building the timeline.
pub fn tools() -> Result<Vec<Tool>> {
    Ok(plugins()?.iter().map(Plugin::tool).collect())
}

pub struct Options<'a> {
    pub image: &'a Path,
    pub pagefile: Option<&'a Path>,
    /// Do not fetch Windows symbols from Microsoft; use only those already here.
    pub offline: bool,
}

struct Setup {
    exe: PathBuf,
    sha256: String,
    /// Everything that comes before the plugin name.
    args: Vec<String>,
}

fn file_url(path: &Path) -> Result<String> {
    let text = std::path::absolute(path)?.to_string_lossy().replace('\\', "/");
    Ok(format!("file:///{}", text.replace('%', "%25").replace(' ', "%20").replace('#', "%23").replace('?', "%3F")))
}

/// Volatility is not there, or is not the file that is run.
#[derive(Debug)]
pub struct NoVolatility(String);

impl std::fmt::Display for NoVolatility {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for NoVolatility {}

fn setup(options: &Options) -> Result<Setup> {
    let home = toolmgr::home().join("tools").join("volatility3");
    let exe = home.join("bin").join("vol.exe");
    if !exe.is_file() {
        return Err(NoVolatility(format!("Volatility 3 is not installed: {} is missing", exe.display())).into());
    }
    let sha256 = toolmgr::sha256(&exe)?;
    if sha256 != VOL_SHA256 {
        return Err(NoVolatility(format!("{} is not the file of the official 2.28.2 release, so it is not run", exe.display())).into());
    }
    let (symbols, cache) = (home.join("symbols"), home.join("cache"));
    std::fs::create_dir_all(&symbols)?;
    std::fs::create_dir_all(&cache)?;
    let mut args = vec!["-q".into()];
    if options.offline || crate::settings::load().offline {
        args.push("--offline".into());
    }
    // Takes any number of values, so another option has to follow it.
    if let Some(pagefile) = options.pagefile {
        args.extend(["--single-swap-locations".into(), file_url(pagefile)?]);
    }
    args.extend([
        "-r".into(), "csv".into(),
        "-s".into(), symbols.to_string_lossy().into_owned(),
        "--cache-path".into(), cache.to_string_lossy().into_owned(),
        "-f".into(), std::path::absolute(options.image)?.to_string_lossy().into_owned(),
    ]);
    Ok(Setup { exe, sha256, args })
}

struct Done {
    plugin: Plugin,
    command: String,
    out: PathBuf,
    started: String,
    outcome: Result<i32>,
    seconds: f32,
}

/// One plugin: its table goes to <out>/<id>.csv, everything it says to <out>/tool.log.
fn launch(setup: &Setup, out: &Path, plugin: &Plugin) -> Result<i32> {
    stop::check()?;
    if out.exists() {
        std::fs::remove_dir_all(out)?;
    }
    std::fs::create_dir_all(out)?;
    let csv = out.join(format!("{}.csv", plugin.id));
    if plugin.plugin == RESIDENT {
        let (code, records) = read_resident(setup, out, &out.join("tool.log"))?;
        write_csv(&csv, &["FileName", "OriginalPath", "Size", "Text", "Record"], &resident_rows(&records))?;
        return Ok(code);
    }
    let child = toolmgr::hidden(
        Command::new(&setup.exe).args(&setup.args).arg("-o").arg(out).arg(&plugin.plugin).args(&plugin.args),
    )
    .current_dir(out)
    .stdin(Stdio::null())
    .stdout(std::fs::File::create(&csv)?)
    .stderr(std::fs::File::create(out.join("tool.log"))?)
    .spawn()
    .context("Volatility could not be started")?;
    let code = process::wait(child, TIMEOUT)?;
    // The table has to start with its header line.
    let text = std::fs::read(&csv)?;
    match text.iter().position(|b| !b.is_ascii_whitespace()) {
        Some(0) => {}
        Some(first) => std::fs::write(&csv, &text[first..])?,
        None => std::fs::remove_file(&csv)?,
    }
    Ok(code)
}

/// Where a plugin's new output goes until it is loaded; the earlier run's stays where it is.
fn place(out: &Path) -> PathBuf {
    if out.extension().is_some_and(|e| e == "new") {
        out.with_extension("")
    } else {
        out.to_path_buf()
    }
}

fn run_plugin(setup: &Setup, folder: &Path, plugin: Plugin) -> Done {
    let out = folder.join("output").join(format!("{}.new", plugin.table()));
    let args = if plugin.plugin == RESIDENT { as_json(&setup.args) } else { setup.args.clone() };
    let command = format!("{} {} {} {}", setup.exe.display(), args.join(" "), plugin.plugin, plugin.args.join(" "));
    let started = utc_text(SystemTime::now());
    let clock = Instant::now();
    let outcome = launch(setup, &out, &plugin);
    Done { plugin, command, out, started, outcome, seconds: clock.elapsed().as_secs_f32() }
}

fn drop_table(case: &Case, table: &str) -> Result<()> {
    case.db.execute_batch(&format!("DROP TABLE IF EXISTS {}", quote(table)))?;
    case.db.execute("DELETE FROM outputs WHERE job_id IN (SELECT id FROM jobs WHERE tool = ?)", params![table])?;
    case.db.execute("DELETE FROM jobs WHERE tool = ?", params![table])?;
    Ok(())
}

/// Volatility ends times with " UTC", which is not read as a time, and writes every backslash
/// twice. Its values are otherwise kept as it gave them, "N/A" and "-" too.
fn tidy(case: &Case, table: &str) -> Result<()> {
    let target = quote(table);
    let known = columns(case, table)?;
    // The text of files is the app's own table: it is not Volatility's CSV and stays as it is.
    for column in known.iter().filter(|_| table != "mem_resident_files") {
        let c = quote(column);
        case.db.execute_batch(&format!(
            r"UPDATE {target} SET {c} = regexp_replace({c}, '^(\d{{4}}-\d\d-\d\d \d\d:\d\d:\d\d(\.\d+)?) UTC$', '\1')
              WHERE ends_with({c}, ' UTC')"
        ))?;
        // Its CSV writes every backslash twice.
        case.db.execute_batch(&format!(r"UPDATE {target} SET {c} = replace({c}, '\\', '\') WHERE contains({c}, '\\')"))?;
    }
    // Hundreds of open UDP ports would bury the timeline, so only TCP gets a time for it.
    if table == "mem_netscan" && ["Proto", "Created"].iter().all(|c| known.iter().any(|k| k == c)) {
        case.db.execute_batch(
            "ALTER TABLE mem_netscan ADD COLUMN ConnectionTime VARCHAR;
             UPDATE mem_netscan SET ConnectionTime = Created WHERE starts_with(Proto, 'TCP')",
        )?;
    }
    // The tree is shown by indented names, in a column of their own: the names stay as they are.
    if table == "mem_pstree" && ["TreeDepth", "ImageFileName"].iter().all(|c| known.iter().any(|k| k == c)) {
        case.db.execute_batch(
            "ALTER TABLE mem_pstree ADD COLUMN Tree VARCHAR;
             UPDATE mem_pstree SET Tree = concat(repeat('· ', coalesce(try_cast(TreeDepth AS INTEGER), 0)), ImageFileName)",
        )?;
    }
    // On Windows 10 it lists each service dozens of times.
    if table == "mem_svcscan" {
        let same: Vec<String> = known.iter().filter(|c| !["Offset", "User", "TreeDepth"].contains(&c.as_str())).map(|c| quote(c)).collect();
        if !same.is_empty() {
            case.db.execute_batch(&format!(
                "DELETE FROM mem_svcscan WHERE rowid NOT IN (SELECT min(rowid) FROM mem_svcscan GROUP BY {})",
                same.join(", ")
            ))?;
        }
    }
    for column in ["User", "TreeDepth"] {
        // The depth of the process tree is what Volatility said about it.
        let depth = table == "mem_pstree" && column == "TreeDepth";
        if !depth && known.iter().any(|c| c == column) && known.len() > 1 {
            case.db.execute_batch(&format!("ALTER TABLE {target} DROP COLUMN {}", quote(column)))?;
        }
    }
    Ok(())
}

/// Put one plugin's result in the case; returns what went wrong, if anything did. A table that
/// can not be read ends the load with `BadTable`, and is in `unreadable` when it is done again.
fn store(case: &Case, done: &Done, sha256: &str, unreadable: &HashMap<PathBuf, String>, progress: Progress) -> Result<Option<String>> {
    let tool = done.plugin.tool();
    let csv = done.out.join(format!("{}.csv", done.plugin.id));
    let mut problem = None;
    let (status, code) = match &done.outcome {
        Ok(0) if !csv.is_file() => ("no output", Some(0)),
        Ok(0) => ("ok", Some(0)),
        Ok(code) => {
            let why = if *code == -2 { "stopped after an hour".to_string() } else { complaint(&done.out) };
            problem = Some(format!("{}: failed: {why}", tool.name));
            ("failed", Some(*code))
        }
        Err(error) => {
            let said = format!("{}: failed: {error:#}", tool.name);
            progress(&said);
            problem = Some(said);
            ("failed", None)
        }
    };
    drop_table(case, &tool.id)?;
    let log = done.out.join("tool.log");
    let job = record(case, &tool, sha256, &done.command, status, code, &done.started, &log.to_string_lossy())?;
    if status != "failed" && csv.is_file() {
        if let Some(why) = unreadable.get(&csv) {
            let said = format!("{}: could not load its table: {why}", tool.name);
            progress(&said);
            problem = Some(said);
            case.db.execute("UPDATE jobs SET status = 'load error' WHERE id = ?", params![job])?;
        } else {
            ingest::load_csv(case, &job, &tool, &csv, None).map_err(|error| BadTable { why: format!("{error:#}"), file: csv.clone() })?;
        }
    }
    Ok(problem)
}

/// Clean up a table just loaded, outside the load's transaction: it changes columns after rows.
fn settle(case: &Case, plugin: &Plugin, progress: Progress) -> Result<Option<String>> {
    let table = plugin.table();
    let Err(error) = tidy(case, &table) else { return Ok(None) };
    let said = format!("Memory: {}: could not load its table: {error:#}", plugin.id);
    progress(&said);
    case.db.execute("UPDATE jobs SET status = 'load error' WHERE tool = ?", params![table])?;
    Ok(Some(said))
}

/// The first plugin, "info", has to succeed before anything else is believed.
fn readable(info: &Done) -> Result<()> {
    if matches!(info.outcome, Ok(0)) {
        return Ok(());
    }
    let why = info.outcome.as_ref().err().map(|e| format!("{e:#}")).unwrap_or_else(|| complaint(&info.out));
    Err(anyhow!("this could not be read as a Windows memory image. {why}"))
}

/// Put what the plugins made into the case; returns those that failed. `results` starts with
/// "info", and nothing already in the case is touched unless it read the image. The earlier
/// tables and output give way to the new ones together, or stay as they were.
fn load(case: &Case, options: &Options, mut results: Vec<Done>, sha256: &str, progress: Progress) -> Result<Vec<String>> {
    // A .raw file is as often a disk as memory; say which it is instead of Volatility's words.
    readable(results.first().context("no info plugin")?).map_err(|e| match crate::disk::looks_like(options.image) {
        Some(what) => anyhow!("this is {what}, not a memory image: choose it under Evidence"),
        None => e,
    })?;
    // What was read from another image must not stay beside the new results.
    // The same file typed with other slashes is still the same image.
    let same = |path: &Path| std::path::absolute(path).map(|p| p.to_string_lossy().to_lowercase()).unwrap_or_default();
    let previous: Option<String> = case.db.query_row("SELECT value FROM info WHERE key = 'memory'", [], |r| r.get(0)).ok();
    let another = previous.is_some_and(|p| same(Path::new(&p)) != same(options.image));
    let was = gate::incomplete(&case.folder);
    gate::set_incomplete(&case.folder, true);
    let folders: Vec<(PathBuf, PathBuf)> =
        results.iter().map(|d| (d.out.clone(), place(&d.out))).filter(|(fresh, place)| fresh != place).collect();
    // The records name the files where they are going to be.
    for done in &mut results {
        done.out = place(&done.out);
    }
    let loaded = Swap::new(folders).and_then(|swap| {
        let failed = case.load(|unreadable| {
            ingest::set_aside_events(case)?;
            if another {
                for table in tool_tables(case)?.iter().filter(|t| t.starts_with("mem_")) {
                    drop_table(case, table)?;
                }
            }
            case.set("memory", &std::path::absolute(options.image)?.to_string_lossy())?;
            case.set("memory_pagefile", &options.pagefile.map(|p| p.to_string_lossy().into_owned()).unwrap_or_default())?;
            case.note_input("memory", options.image, None, "not hashed yet")?;
            case.db.execute("DELETE FROM inputs WHERE kind = 'pagefile'", [])?;
            if let Some(pagefile) = options.pagefile {
                case.note_input("pagefile", pagefile, None, "not hashed yet")?;
            }
            let mut failed = Vec::new();
            for done in &results {
                failed.extend(store(case, done, sha256, unreadable, progress)?);
            }
            Ok(failed)
        })?;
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
    for done in &results {
        failed.extend(settle(case, &done.plugin, progress)?);
    }
    Ok(failed)
}

/// The last thing Volatility said, which is where it explains a failure.
fn complaint(out: &Path) -> String {
    let text = std::fs::read(out.join("tool.log")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(6)..].join(" ")
}

/// The processes that hold a program nothing loaded: a region malfind lists that begins "MZ".
fn injected(case: &Case) -> Result<Vec<String>> {
    if !columns(case, "mem_malfind")?.iter().any(|c| c == "Hexdump") {
        return Ok(Vec::new());
    }
    let mut statement = case.db.prepare(
        "SELECT DISTINCT PID FROM mem_malfind WHERE starts_with(lower(trim(Hexdump, ' \n\r\t')), '4d 5a') AND try_cast(PID AS BIGINT) IS NOT NULL ORDER BY PID",
    )?;
    let pids = statement.query_map([], |r| r.get(0))?.collect::<std::result::Result<Vec<String>, _>>()?;
    Ok(pids)
}

/// Scan the memory of those processes with the bundled YARA rules. Nothing is written but the
/// table of what matched.
fn rules_on_injected(case: &Case, setup: &Setup, mut plugin: Plugin, progress: Progress) -> Result<Option<String>> {
    let pids = injected(case)?;
    if pids.is_empty() {
        // Nothing to look in now, so an earlier run's matches are not about this image.
        drop_table(case, &plugin.table())?;
        progress("Memory: no injected program found by malfind, so there is nothing for the YARA rules");
        return Ok(None);
    }
    let rules = crate::yara::default_rules().join("packages").join("core").join("yara-rules-core.yar");
    if !rules.is_file() {
        return Ok(Some(format!("YARA rules on injected code: {} is missing", rules.display())));
    }
    progress(&format!("Memory: YARA rules over {} process(es) with injected code", pids.len()));
    // "--pid" takes every word after it, so it comes last.
    plugin.args = vec!["--yara-file".into(), rules.to_string_lossy().into_owned(), "--pid".into()];
    plugin.args.extend(pids);
    let mut done = run_plugin(setup, &case.folder, plugin);
    stop::check()?;
    let swap = Swap::new([(done.out.clone(), place(&done.out))])?;
    done.out = place(&done.out);
    let problem = case.load(|unreadable| store(case, &done, &setup.sha256, unreadable, progress))?;
    swap.keep();
    Ok(match settle(case, &done.plugin, progress)? {
        Some(said) => Some(said),
        None => problem,
    })
}

/// Run the chosen plugins on a memory image; returns those that failed. Tables of plugins not
/// chosen are kept. The case is changed only after every plugin has ended, so a cancelled run or
/// a file that is not a memory image leaves the previous results as they were. The image and the
/// pagefile are hashed beside it.
pub fn run(case: &Case, options: &Options, only: &[String], progress: Progress) -> Result<Vec<String>> {
    let inputs = [("memory", Some(options.image)), ("pagefile", options.pagefile)]
        .into_iter()
        .filter_map(|(kind, path)| Some((kind, path.filter(|p| p.is_file())?.to_path_buf())))
        .collect();
    evidence::with_hashes(inputs, progress, |hashes| run_plugins(case, options, only, progress, hashes))
}

fn run_plugins(case: &Case, options: &Options, only: &[String], progress: Progress, hashing: Hashes) -> Result<Vec<String>> {
    let total = Instant::now();
    if !options.image.is_file() {
        bail!("choose the memory image file");
    }
    check_location(&case.folder, options.image)?;
    if let Some(pagefile) = options.pagefile {
        if !pagefile.is_file() {
            bail!("the pagefile was not found");
        }
        check_location(&case.folder, pagefile)?;
    }
    let setup = setup(options)?;
    let all = plugins()?;
    // What a run that was cancelled or killed left goes, and what this one leaves.
    let _scrap = Scrap(all.iter().map(|p| case.folder.join("output").join(format!("{}.new", p.table()))).collect());
    if let Some(unknown) = only.iter().find(|id| !all.iter().any(|p| &p.id == *id)) {
        bail!("unknown plugin: {unknown}");
    }
    // The first plugin runs alone: it shows the image can be read and fetches the symbols once.
    let first = all.iter().find(|p| p.id == "info").context("no info plugin")?.clone();
    progress(&format!(
        "Reading the memory image{}",
        if options.offline || crate::settings::load().offline { "" } else { " (Windows symbols are downloaded from Microsoft the first time)" }
    ));
    let done = {
        // Two images read at once would fetch the same symbol files into one place.
        static SYMBOLS: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _alone = loop {
            match SYMBOLS.try_lock() {
                Ok(alone) => break alone,
                Err(std::sync::TryLockError::Poisoned(poisoned)) => break poisoned.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => {
                    stop::check()?;
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        };
        run_plugin(&setup, &case.folder, first)
    };
    stop::check()?;
    readable(&done)?;

    let mut rest: Vec<Plugin> = all.into_iter().filter(|p| p.id != "info" && only.contains(&p.id)).collect();
    // The rules go over what malfind found, so they wait for it.
    let yara = rest.iter().position(|p| p.id == "yara").map(|i| rest.remove(i));
    let count = rest.len();
    let mut results = vec![done];
    let folder = case.folder.clone();
    parallel(
        rest,
        workers(3),
        |plugin| run_plugin(&setup, &folder, plugin),
        |done: Done| {
            let (name, seconds, finished) = (&done.plugin.id, done.seconds, results.len());
            if matches!(done.outcome, Ok(0)) {
                progress(&format!("Memory: {name} finished in {seconds:.1} s ({finished}/{count})"));
            } else {
                progress(&format!("Memory: {name} failed ({finished}/{count}): {}", complaint(&done.out)));
            }
            results.push(done);
            Ok(())
        },
    )?;
    stop::check()?;
    let loading = gate::load(&case.folder, progress)?;
    progress("Loading results");
    let mut failed = load(case, options, results, &setup.sha256, progress)?;
    if let Some(plugin) = yara {
        failed.extend(rules_on_injected(case, &setup, plugin, progress)?);
    }
    progress("Building timeline");
    ingest::build_events(case, &crate::engine::all_tools()?)?;
    progress("Comparing memory with the disk");
    crate::links::build(case)?;
    drop(loading);
    if hashing.working() {
        progress(crate::engine::READY);
    }
    let hashed = hashing.wait();
    {
        let _loading = gate::wait(&case.folder);
        evidence::record_hashes(case, hashed, &mut failed)?;
    }
    progress(&format!("Memory analysed in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(failed)
}

/// What can be taken out of the image: a file by its filescan offset, or parts of a process by PID.
fn dump_args(kind: &str, value: &str) -> Result<Vec<Vec<String>>> {
    let number = match value.strip_prefix("0x") {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => value.parse(),
    }
    .map_err(|_| anyhow!("\"{value}\" is not a number"))?;
    let plugin = |words: &[&str]| words.iter().map(|w| w.to_string()).collect::<Vec<_>>();
    Ok(match kind {
        // filescan gives a physical address on some Windows versions and a virtual one on others.
        "file" => {
            let mut both = vec![
                plugin(&["windows.dumpfiles", "--physaddr", value]),
                plugin(&["windows.dumpfiles", "--virtaddr", value]),
            ];
            if number > u64::from(u32::MAX) {
                both.reverse();
            }
            both
        }
        // A process that is not in the process list is only known to psscan.
        "program" => vec![
            plugin(&["windows.pslist", "--pid", value, "--dump"]),
            plugin(&["windows.psscan", "--pid", value, "--dump"]),
        ],
        "memory" => vec![plugin(&["windows.memmap", "--pid", value, "--dump"])],
        "dlls" => vec![plugin(&["windows.dlllist", "--pid", value, "--dump"])],
        "injected" => vec![plugin(&["windows.malware.malfind", "--pid", value, "--dump"])],
        _ => bail!("unknown kind of dump: {kind}"),
    })
}

/// One small file's content, as Volatility reads it out of an MFT record.
#[derive(Deserialize)]
struct Resident {
    #[serde(rename = "Filename")]
    name: Option<String>,
    #[serde(rename = "Hexdump")]
    hex: Option<String>,
    #[serde(rename = "Record Number")]
    number: Option<u64>,
}

impl Resident {
    fn data(&self) -> Option<Vec<u8>> {
        let bytes: std::result::Result<Vec<u8>, _> = self.hex.as_ref()?.split_whitespace().map(|h| u8::from_str_radix(h, 16)).collect();
        bytes.ok().filter(|b| !b.is_empty())
    }
}

fn as_json(args: &[String]) -> Vec<String> {
    let mut args = args.to_vec();
    if let Some(at) = args.iter().position(|a| a == "-r") {
        args[at + 1] = "json".into();
    }
    args
}

/// Runs the resident data plugin; returns its exit code and, when that is 0, its records. The
/// output holds the text of every small file, attackers' scripts too, so it is read from the
/// pipe and never written out.
fn read_resident(setup: &Setup, folder: &Path, log: &Path) -> Result<(i32, Vec<Resident>)> {
    let mut child = toolmgr::hidden(Command::new(&setup.exe).args(as_json(&setup.args)).arg(RESIDENT))
        .current_dir(folder)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(log)?)
        .spawn()
        .context("Volatility could not be started")?;
    let mut output = child.stdout.take().context("Volatility gave no output")?;
    let reading = std::thread::spawn(move || {
        let mut data = Vec::new();
        output.read_to_end(&mut data).map(|_| data)
    });
    let code = process::wait(child, TIMEOUT)?;
    let data = reading.join().map_err(|_| anyhow!("Volatility's output could not be read"))??;
    let records = if code == 0 { serde_json::from_slice(&data)? } else { Vec::new() };
    Ok((code, records))
}

/// The files among the records whose content is text, with where a recycled one was before.
fn resident_rows(records: &[Resident]) -> Vec<Vec<String>> {
    let recycled: HashMap<String, String> = records
        .iter()
        .filter_map(|r| Some((after_prefix(r.name.as_deref()?, "$i")?, recycled_from(&r.data()?)?)))
        .collect();
    let mut seen = HashSet::new();
    records
        .iter()
        .filter_map(|record| {
            // A record without a name is printed as the name of Volatility's "no value" object.
            let name = record.name.as_deref().filter(|n| !n.starts_with('<')).unwrap_or_default();
            let data = record.data()?;
            let text = as_text(&data)?;
            let original = after_prefix(name, "$r").and_then(|rest| recycled.get(&rest)).cloned().unwrap_or_default();
            let number = record.number.map(|n| n.to_string()).unwrap_or_default();
            Some(vec![name.to_string(), original, data.len().to_string(), text, number])
        })
        // Memory often holds the same record more than once.
        .filter(|row| seen.insert(row.clone()))
        .collect()
}

/// The contents that belong to `wanted`, a path without its drive: records with that name, and,
/// for a recycled file, the "$R" records whose "$I" record names that path.
fn resident_matches(records: &[Resident], wanted: &str) -> Vec<(u64, Vec<u8>)> {
    let wanted = wanted.to_lowercase();
    let mut names = vec![wanted.rsplit('\\').next().unwrap_or_default().to_string()];
    for record in records {
        let name = record.name.as_deref().unwrap_or_default().to_lowercase();
        let Some(rest) = name.strip_prefix("$i") else { continue };
        let was = record.data().and_then(|data| recycled_from(&data)).unwrap_or_default().to_lowercase();
        if was.get(2..) == Some(wanted.as_str()) {
            names.push(format!("$r{rest}"));
        }
    }
    let mut found: Vec<(u64, Vec<u8>)> = Vec::new();
    for record in records {
        let name = record.name.as_deref().unwrap_or_default().to_lowercase();
        if !names.contains(&name) {
            continue;
        }
        // Memory often holds the same record more than once.
        if let Some(item) = record.data().map(|data| (record.number.unwrap_or_default(), data)) {
            if !found.contains(&item) {
                found.push(item);
            }
        }
    }
    found.truncate(20);
    found
}

/// A small file keeps its content in its own MFT record rather than in the file cache, so
/// dumpfiles gives nothing for it. This takes it from the records still in memory.
fn from_mft(case: &Case, setup: &Setup, tool: &Tool, offset: &str, inside: &str, notes: &Path) -> Result<Vec<String>> {
    let wanted: Option<String> =
        case.db.query_row("SELECT Name FROM mem_filescan WHERE lower(\"Offset\") = ?", [offset], |r| r.get(0)).ok();
    let Some(wanted) = wanted else { return Ok(Vec::new()) };
    let started = utc_text(SystemTime::now());
    let log = notes.join("mft.log");
    let (code, records) = read_resident(setup, notes, &log)?;
    let name = safe_relpath(wanted.rsplit('\\').next().unwrap_or("file")).to_string_lossy().into_owned();
    let mut made = Vec::new();
    for (number, content) in resident_matches(&records, &wanted) {
        let mut file = format!("mft{number}_{name}");
        let mut again = 1;
        while made.contains(&format!("case:{inside}/{file}")) {
            again += 1;
            file = format!("mft{number}-{again}_{name}");
        }
        std::fs::write(case.folder.join(inside).join(&file), content)?;
        made.push(format!("case:{inside}/{file}"));
    }
    made.sort();
    let command = format!("{} {} {RESIDENT}", setup.exe.display(), as_json(&setup.args).join(" "));
    let outcome = if code != 0 { "failed" } else if made.is_empty() { "no output" } else { "ok" };
    record(case, tool, &setup.sha256, &command, outcome, Some(code), &started, &log.to_string_lossy())?;
    Ok(made)
}

/// Dump something out of the case's memory image. The files are data to look at, never to run.
/// Returns them as "case:..." paths.
pub fn dump(case: &Case, kind: &str, value: &str, offline: bool) -> Result<Vec<String>> {
    let value = value.trim().to_lowercase();
    let tries = dump_args(kind, &value)?;
    let info = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).unwrap_or_default();
    let (image, pagefile) = (PathBuf::from(info("memory")), PathBuf::from(info("memory_pagefile")));
    if !image.is_file() {
        bail!("analyse the memory image first");
    }
    let options = Options { image: &image, pagefile: pagefile.is_file().then_some(pagefile.as_path()), offline };
    let setup = setup(&options)?;
    let inside = format!("dumped/{kind}-{value}");
    let into = case.folder.join(&inside);
    let notes = case.folder.join("output").join("mem_dump").join(format!("{kind}-{value}"));
    if notes.exists() {
        std::fs::remove_dir_all(&notes)?;
    }
    std::fs::create_dir_all(&notes)?;
    // What an earlier dump of the same thing gave is set aside until this one has something.
    let before = case.folder.join(format!("{inside}.before"));
    if into.exists() {
        if before.exists() {
            std::fs::remove_dir_all(&before)?;
        }
        std::fs::rename(&into, &before)?;
    }
    std::fs::create_dir_all(&into)?;
    let tool = Tool { id: "mem_dump".into(), name: format!("Memory dump: {kind} {value}"), ..Plugin::default().tool() };
    let made = (|| {
        for words in &tries {
            stop::check()?;
            let started = utc_text(SystemTime::now());
            let log = notes.join("tool.log");
            let child = toolmgr::hidden(Command::new(&setup.exe).args(&setup.args).arg("-o").arg(&into).args(words))
                .current_dir(&notes)
                .stdin(Stdio::null())
                .stdout(std::fs::File::create(notes.join("listing.csv"))?)
                .stderr(std::fs::File::create(&log)?)
                .spawn()
                .context("Volatility could not be started")?;
            let code = process::wait(child, TIMEOUT)?;
            let mut made: Vec<String> = std::fs::read_dir(&into)?
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
                .map(|e| format!("case:{inside}/{}", e.file_name().to_string_lossy()))
                .collect();
            made.sort();
            let command = format!("{} {} {}", setup.exe.display(), setup.args.join(" "), words.join(" "));
            let outcome = if code == -2 { "failed" } else if made.is_empty() { "no output" } else { "ok" };
            record(case, &tool, &setup.sha256, &command, outcome, Some(code), &started, &log.to_string_lossy())?;
            // A file cut off by the time limit must not pass for the whole one.
            if code == -2 {
                bail!("the dump was stopped after an hour");
            }
            if !made.is_empty() {
                return Ok(made);
            }
        }
        if kind == "file" {
            let made = from_mft(case, &setup, &tool, &value, &inside, &notes)?;
            if !made.is_empty() {
                return Ok(made);
            }
        }
        bail!("nothing came out: that part is not in this memory image, or antivirus removed it")
    })();
    if made.is_ok() {
        // Left behind if antivirus holds it; the next dump removes it.
        let _ = std::fs::remove_dir_all(&before);
    } else {
        let _ = std::fs::remove_dir_all(&into);
        if before.exists() {
            let _ = std::fs::rename(&before, &into);
        }
    }
    made
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_with_an_injected_program_are_picked_for_the_rules() {
        let dir = std::env::temp_dir().join(format!("ah-memory-injected-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        assert!(injected(&case).unwrap().is_empty());
        case.db
            .execute_batch(
                "CREATE TABLE mem_malfind(PID VARCHAR, Hexdump VARCHAR);
                 INSERT INTO mem_malfind VALUES ('7', '\n4d 5a 90 00'), ('7', '4d 5a'), ('9', '\n0b 89 0c'), ('12', '4D 5A')",
            )
            .unwrap();
        assert_eq!(injected(&case).unwrap(), ["12", "7"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_file_that_is_not_a_memory_image_changes_nothing() {
        let dir = std::env::temp_dir().join(format!("ah-memory-load-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch("CREATE TABLE mem_pslist(PID VARCHAR); INSERT INTO mem_pslist VALUES ('4')").unwrap();
        case.set("memory", "C:/old.mem").unwrap();
        let info = |code| {
            let plugin = plugins().unwrap().into_iter().find(|p| p.id == "info").unwrap();
            Done { plugin, command: String::new(), out: dir.join("out"), started: utc_text(SystemTime::now()), outcome: Ok(code), seconds: 0.0 }
        };
        let image = dir.join("new.mem");
        let options = Options { image: &image, pagefile: None, offline: true };
        assert!(load(&case, &options, vec![info(1)], "", &|_| {}).is_err());
        assert_eq!(tool_tables(&case).unwrap(), ["mem_pslist"]);
        // Read successfully, another image does replace what was there.
        assert_eq!(load(&case, &options, vec![info(0)], "", &|_| {}).unwrap(), Vec::<String>::new());
        assert!(tool_tables(&case).unwrap().is_empty());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn a_recycled_file_is_found_by_the_name_it_had() {
        let mut info = 1u64.to_le_bytes().to_vec();
        info.extend([0u8; 16]);
        info.extend("C:\\Notes\\made_up.txt\0".encode_utf16().flat_map(u16::to_le_bytes));
        let record = |name: &str, number, data: &[u8]| Resident {
            name: Some(name.into()),
            hex: Some(data.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ")),
            number: Some(number),
        };
        let records = [
            record("$IABC.txt", 1, &info),
            record("$RABC.txt", 2, b"made up"),
            record("$RABC.txt", 2, b"made up"),
            record("other.txt", 3, b"no"),
            record("made_up.txt", 4, b"again"),
        ];
        assert_eq!(resident_matches(&records, r"\notes\MADE_UP.txt"), [(2, b"made up".to_vec()), (4, b"again".to_vec())]);
        assert!(resident_matches(&records, r"\elsewhere\nothing.txt").is_empty());
        // The table of all of them: text only, each once.
        let rows = resident_rows(&records);
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0], ["$RABC.txt", r"C:\Notes\made_up.txt", "7", "made up", "2"]);
    }

    #[test]
    fn output_is_tidied_and_reaches_the_timeline() {
        let dir = std::env::temp_dir().join(format!("ah-memory-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        let all = plugins().unwrap();
        let ids: std::collections::HashSet<&str> = all.iter().map(|p| p.id.as_str()).collect();
        assert_eq!(ids.len(), all.len(), "plugin ids are unique");
        case.db.execute_batch(
            "CREATE TABLE mem_pslist(PID VARCHAR, PPID VARCHAR, ImageFileName VARCHAR, CreateTime VARCHAR, ExitTime VARCHAR, \"User\" VARCHAR, Path VARCHAR);
             INSERT INTO mem_pslist VALUES ('4', '0', 'System', '2020-09-19 01:22:38.000000 UTC', 'N/A', NULL, 'C:\\\\Windows\\\\a.exe');",
        ).unwrap();
        tidy(&case, "mem_pslist").unwrap();
        ingest::build_events(&case, &tools().unwrap()).unwrap();
        let event: String = case.db.query_row(
            "SELECT concat(CAST(ts_utc AS VARCHAR), ' | ', event_type, ' | ', description) FROM events", [], |r| r.get(0),
        ).unwrap();
        assert_eq!(event, "2020-09-19 01:22:38 | Process started (memory) | System PID 4, parent 0");
        assert_eq!(columns(&case, "mem_pslist").unwrap().len(), 6);
        let ended: String = case.db.query_row("SELECT ExitTime FROM mem_pslist", [], |r| r.get(0)).unwrap();
        assert_eq!(ended, "N/A");
        case.db
            .execute_batch("CREATE TABLE mem_pstree(TreeDepth VARCHAR, ImageFileName VARCHAR, Path VARCHAR); INSERT INTO mem_pstree VALUES ('2', 'made.exe', '-')")
            .unwrap();
        tidy(&case, "mem_pstree").unwrap();
        let tree: String = case
            .db
            .query_row("SELECT concat_ws('|', TreeDepth, ImageFileName, Tree, Path) FROM mem_pstree", [], |r| r.get(0))
            .unwrap();
        assert_eq!(tree, "2|made.exe|· · made.exe|-");
        let path: String = case.db.query_row("SELECT Path FROM mem_pslist", [], |r| r.get(0)).unwrap();
        assert_eq!(path, r"C:\Windows\a.exe");
        case.db.execute_batch(
            "CREATE TABLE mem_netscan(Proto VARCHAR, Created VARCHAR);
             INSERT INTO mem_netscan VALUES ('UDPv4', '2020-09-19 01:22:38.000000 UTC'), ('TCPv4', '2020-09-19 01:22:39.000000 UTC');",
        ).unwrap();
        tidy(&case, "mem_netscan").unwrap();
        ingest::build_events(&case, &tools().unwrap()).unwrap();
        let sockets: i64 = case.db.query_row("SELECT count(*) FROM events WHERE artifact = 'Memory: netscan'", [], |r| r.get(0)).unwrap();
        assert_eq!(sockets, 1);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
