#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use artifacthub_core::anyhow::{self, bail, Context as _};
use artifacthub_core::added;
use artifacthub_core::ioc;
use artifacthub_core::crack;
use artifacthub_core::files::{self, Viewer};
use artifacthub_core::{archive, bazaar, case::Case, clock, computers, correlate, docs, engine, hidden, hive, memory, mhr, query, samples, scripts, settings, sigma, stop, ti, toolmgr, traffic, virustotal, web, yara, zeek};
use artifacthub_core::{auto, discover, gate, jobs::{self, Board}, opened::{self, Shared}};
use serde::Serialize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tauri::{AppHandle, Emitter, Manager, State};

const GUI_TOOLS: [&str; 7] = [
    "TimelineExplorer.exe", "RegistryExplorer.exe", "ShellBagsExplorer.exe", "MFTExplorer.exe",
    "JumpListExplorer.exe", "EZViewer.exe", "SDBExplorer.exe",
];

#[derive(Default, Clone)]
struct App {
    /// The open case as jobs use it; a job holds it for as long as it runs.
    case: Arc<Mutex<Option<Shared>>>,
    /// A second connection to the same case for everything else, so screens work during a job.
    reader: Arc<Mutex<Option<Shared>>>,
    viewer: Arc<Mutex<Viewer>>,
    /// Set while a job runs or a case is being opened: one at a time.
    busy: Arc<AtomicBool>,
    /// The running job's "Cancel".
    cancel: stop::Flag,
    /// Disk, memory and network runs, which go on side by side, each with a "Cancel" of its own.
    board: Board,
    /// The case's own computer, domain and user names, which reputation checks never send.
    own: Arc<Mutex<Option<(PathBuf, Arc<ti::Own>)>>>,
    /// "Stop" of the reputation checks that are waiting their turn.
    ti_stop: Arc<Mutex<stop::Flag>>,
}

type Answer<T> = Result<T, String>;

/// A panic elsewhere must not make every later command fail.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Marks the app as busy for as long as it lives.
struct Running(Arc<AtomicBool>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl App {
    fn start(&self) -> Answer<Running> {
        if self.busy.swap(true, Ordering::SeqCst) {
            return Err("a job is still running: wait for it to end, or cancel it".into());
        }
        self.cancel.store(false, Ordering::SeqCst);
        Ok(Running(self.busy.clone()))
    }
}

/// Work on evidence files must not take the app down: a panic becomes an error message.
fn guarded<T>(work: impl FnOnce() -> anyhow::Result<T>) -> Answer<T> {
    match catch_unwind(AssertUnwindSafe(work)) {
        Ok(result) => result.map_err(|e| format!("{e:#}")),
        Err(panic) => {
            let why = panic.downcast_ref::<String>().map(String::as_str).or_else(|| panic.downcast_ref::<&str>().copied());
            Err(format!("this stopped on unexpected data: {}", why.unwrap_or("no reason given")))
        }
    }
}

/// Run work on a background thread.
async fn background<T: Send + 'static>(work: impl FnOnce() -> anyhow::Result<T> + Send + 'static) -> Answer<T> {
    tauri::async_runtime::spawn_blocking(move || guarded(work)).await.map_err(|e| e.to_string())?
}

/// Quick work on the open case, over the reading connection.
async fn with_case<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let reader = app.reader.clone();
    background(move || {
        let guard = lock(&reader);
        work(guard.as_ref().context("open a case first")?)
    })
    .await
}

/// Work that can take long, on a connection of its own, so other reads do not wait for it.
async fn with_own_case<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case, &Mutex<Viewer>) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let (reader, viewer) = (app.reader.clone(), app.viewer.clone());
    background(move || {
        let case = lock(&reader).as_ref().context("open a case first")?.another()?;
        work(&case, &viewer)
    })
    .await
}

/// Work that reads or changes other computers of the case too: one at a time, on a connection of
/// its own.
async fn across<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let reader = app.reader.clone();
    background(move || {
        let _one = computers::hold();
        let case = lock(&reader).as_ref().context("open a case first")?.another()?;
        work(&case)
    })
    .await
}

/// Long work on the open case. Only one runs at a time, and "Cancel" stops it.
async fn job<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case, &Mutex<Viewer>) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    let running = app.start()?;
    let app = app.inner().clone();
    tauri::async_runtime::spawn_blocking(move || {
        let _running = running;
        let guard = lock(&app.case);
        let case = guard.as_ref().ok_or("open a case first")?;
        // No run of this computer goes on beside it, and none starts until it ends.
        let _alone = app.board.exclusive(&case.folder).map_err(|e| e.to_string())?;
        stop::follow(app.cancel.clone());
        let result = guarded(|| work(case, &app.viewer));
        // The thread is used again for other work.
        stop::follow(Default::default());
        // An error or a panic can leave a transaction open.
        if result.is_err() {
            let _ = case.db.execute_batch("ROLLBACK");
        }
        result
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Tags and the report go by the timeline, which must not be changing under them.
fn steady_timeline(case: &Case) -> anyhow::Result<gate::Held> {
    let held = gate::try_hold(&case.folder).context("new results are being loaded into this case: try again in a moment")?;
    if gate::incomplete(&case.folder) {
        bail!("the timeline was left incomplete by a failed run: press Open on the Case screen, or run it again");
    }
    Ok(held)
}

fn tag_event(case: &Case, event: i64, tag: &str, note: &str) -> anyhow::Result<()> {
    let _steady = steady_timeline(case)?;
    // Ids are never used again: one that is gone was read before the timeline was built anew.
    let there: i64 = case.db.query_row("SELECT count(*) FROM events WHERE id = ?", [event], |r| r.get(0))?;
    if there == 0 {
        bail!("the timeline has changed since this row was read: reload it and tag the event again");
    }
    query::set_tag(case, event, tag, note)
}

#[tauri::command]
fn default_case_folder() -> String {
    // The first of NewCase, NewCase 2, ... that holds no case, so a new one is never mixed into an old one.
    let cases = settings::cases_folder();
    let free = (1..1000)
        .map(|n| cases.join(if n == 1 { "NewCase".to_string() } else { format!("NewCase {n}") }))
        .find(|folder| !Case::exists(folder));
    free.unwrap_or_else(|| cases.join("NewCase")).to_string_lossy().into_owned()
}

#[derive(serde::Serialize)]
struct AppSettings {
    offline: bool,
    /// The chosen folder for new cases; empty for the default.
    cases: String,
    cases_used: String,
    hashsets: String,
    rules: String,
}

#[tauri::command]
fn get_settings() -> AppSettings {
    let chosen = settings::load();
    let shown = |path: std::path::PathBuf| path.to_string_lossy().into_owned();
    AppSettings {
        offline: chosen.offline,
        cases: chosen.cases,
        cases_used: shown(settings::cases_folder()),
        hashsets: shown(toolmgr::home().join("hashsets")),
        rules: shown(toolmgr::home().join("tools")),
    }
}

#[tauri::command]
fn save_settings(offline: bool, cases: String) -> Answer<AppSettings> {
    let cases = cases.trim().to_string();
    if !cases.is_empty() && !PathBuf::from(&cases).is_absolute() {
        return Err("choose a full folder path for new cases".into());
    }
    settings::save(&settings::Settings { offline, cases }).map_err(|e| format!("{e:#}"))?;
    Ok(get_settings())
}

#[tauri::command]
fn case_exists(folder: String) -> bool {
    Case::exists(&PathBuf::from(folder))
}

/// `create`: make a case when the folder holds none; Open does not, so a mistyped path is told.
#[tauri::command]
async fn open_case(app: State<'_, App>, folder: String, create: bool) -> Answer<String> {
    let running = app.start()?;
    let app = app.inner().clone();
    background(move || {
        let _running = running;
        let folder = PathBuf::from(folder);
        if !create && !Case::exists(&folder) {
            bail!("there is no case in {}: Scan, Analyse memory or capture, or Import Zeek logs makes one", folder.display());
        }
        let wanted = std::path::absolute(&folder)?;
        // Not while another computer's database is being read: it may be the one to open.
        let _one = computers::hold();
        // The case already open is kept, as something may still be reading it; unless its
        // connection no longer works or its database was deleted meanwhile.
        // Runs have connections of their own, so they go on whichever case is opened.
        if !lock(&app.case).as_ref().is_some_and(|c| c.folder == wanted && Case::exists(&c.folder) && c.db.execute_batch("SELECT 1").is_ok()) {
            // The old one is closed first: a database file is not opened twice.
            *lock(&app.reader) = None;
            *lock(&app.case) = None;
            let case = opened::open(&folder)?;
            *lock(&app.reader) = Some(case.another()?);
            *lock(&app.case) = Some(case);
        }
        *lock(&app.viewer) = Viewer::default();
        let guard = lock(&app.reader);
        let case = guard.as_ref().context("open a case first")?;
        // Not while a run writes to this case.
        if !app.board.busy(&case.folder, None) {
            gate::set_incomplete(&case.folder, false);
            if let Some(_held) = gate::try_hold(&case.folder) {
                // A case parsed by an earlier version has no execution chain or script table yet;
                // a failure must not keep it shut.
                let _ = artifacthub_core::chain::ensure(case);
                let _ = scripts::ensure(case);
            }
        }
        let value = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).ok();
        // A computer just added has its evidence noted, but nothing read from it yet.
        Ok(value("evidence").or_else(|| value(computers::PLANNED)).unwrap_or_default())
    })
    .await
}

/// Ask the running job to stop.
#[tauri::command]
fn cancel(app: State<'_, App>) {
    app.cancel.store(true, Ordering::SeqCst);
}

#[derive(Serialize)]
struct Found {
    id: String,
    name: String,
    count: usize,
    optional: bool,
}

/// Take files or folders from outside the evidence into the case.
#[tauri::command]
async fn add_files(app: State<'_, App>, handle: AppHandle, paths: Vec<String>) -> Answer<added::Added> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        let paths: Vec<PathBuf> = paths.into_iter().map(PathBuf::from).collect();
        added::add(case, &paths, &report)
    })
    .await
}

/// Start a run on the open computer; it goes on while the screens are used.
async fn start_run(app: State<'_, App>, task: jobs::Task) -> Answer<u64> {
    let board = app.board.clone();
    across(app, move |case| {
        let computer = computers::list(case)?.into_iter().find(|c| c.current).map(|c| c.name).unwrap_or_default();
        board.start(&case.folder, &computer, task)
    })
    .await
}

/// Every run that is waiting, going on or ended; also sent as the "jobs" event on each change.
#[tauri::command]
fn jobs_list(app: State<'_, App>) -> Vec<jobs::Status> {
    app.board.list()
}

#[tauri::command]
fn job_cancel(app: State<'_, App>, id: u64) {
    app.board.cancel(id);
}

#[tauri::command]
fn job_dismiss(app: State<'_, App>, id: u64) {
    app.board.dismiss(id);
}

/// What a folder of evidence holds, and which computer each file belongs to. Nothing is changed.
#[tauri::command]
async fn plan_folder(handle: AppHandle, folder: String, case_folder: String) -> Answer<discover::Plan> {
    background(move || {
        let report = |m: &str| drop(handle.emit("progress", m));
        discover::plan(&PathBuf::from(folder), &PathBuf::from(case_folder), &report)
    })
    .await
}

/// Make the computers a plan names and start its runs.
#[tauri::command]
async fn plan_run(app: State<'_, App>, case_folder: String, plan: discover::Plan, tools: Vec<String>, mut plugins: Vec<String>, offline: bool) -> Answer<auto::Started> {
    // As memory_run: nothing ticked means only the first, which always runs.
    if plugins.is_empty() {
        plugins.push("info".into());
    }
    let running = app.start()?;
    let board = app.board.clone();
    background(move || {
        let _running = running;
        let options = auto::Options { tools: Some(tools), plugins, offline };
        auto::run(&board, &PathBuf::from(case_folder), &plan, &options)
    })
    .await
}

/// Every disk tool, for choosing before any evidence has been listed.
#[tauri::command]
fn tool_list() -> Answer<Vec<Found>> {
    let tools = engine::inventory(&[]).map_err(|e| format!("{e:#}"))?;
    Ok(tools.into_iter().map(|(tool, count)| Found { id: tool.id, name: tool.name, count, optional: tool.optional }).collect())
}

#[tauri::command]
async fn scan(app: State<'_, App>, handle: AppHandle, evidence: String) -> Answer<Vec<Found>> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        let (_, items) = engine::scan(case, &PathBuf::from(evidence), &report)?;
        Ok(engine::inventory(&items)?
            .into_iter()
            .map(|(tool, count)| Found { id: tool.id, name: tool.name, count, optional: tool.optional })
            .collect())
    })
    .await
}

/// Returns the number of the run; what failed or was skipped is told with it.
#[tauri::command]
async fn run(app: State<'_, App>, evidence: String, tools: Vec<String>) -> Answer<u64> {
    start_run(app, jobs::Task::Disk { evidence: evidence.into(), tools: Some(tools) }).await
}

/// Check the case's password hashes against a wordlist on this computer.
#[tauri::command]
async fn check_passwords(app: State<'_, App>, handle: AppHandle, wordlist: String) -> Answer<crack::Checked> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        crack::check(case, &PathBuf::from(wordlist), &report)
    })
    .await
}

/// Look the case's unknown NT hashes up on ntlm.pw; the screen asks before calling this.
#[tauri::command]
async fn lookup_passwords(app: State<'_, App>, handle: AppHandle) -> Answer<crack::Looked> {
    job(app, move |case, _| crack::lookup(case, &|m| drop(handle.emit("progress", m)))).await
}

#[tauri::command]
fn memory_plugins() -> Answer<Vec<memory::Plugin>> {
    memory::plugins().map_err(|e| format!("{e:#}"))
}

/// The memory image and pagefile of the open case; empty when there are none.
#[tauri::command]
async fn case_memory(app: State<'_, App>) -> Answer<(String, String)> {
    with_case(app, |case| {
        let value = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).unwrap_or_default();
        Ok((value("memory"), value("memory_pagefile")))
    })
    .await
}

#[tauri::command]
async fn memory_run(app: State<'_, App>, image: String, pagefile: String, mut plugins: Vec<String>, offline: bool) -> Answer<u64> {
    // Nothing ticked means only the first, which always runs; not the quick set.
    if plugins.is_empty() {
        plugins.push("info".into());
    }
    let pagefile = (!pagefile.is_empty()).then(|| PathBuf::from(pagefile));
    start_run(app, jobs::Task::Memory { image: image.into(), pagefile, plugins, offline }).await
}

/// What the network tables of the open case came from, empty when there are none, and whether
/// that was Zeek's logs rather than a capture.
#[tauri::command]
async fn case_pcap(app: State<'_, App>) -> Answer<(String, bool)> {
    with_case(app, |case| {
        let path = case.db.query_row("SELECT value FROM info WHERE key = 'pcap'", [], |r| r.get::<_, String>(0)).unwrap_or_default();
        Ok((path, zeek::imported(case)))
    })
    .await
}

#[tauri::command]
async fn pcap_run(app: State<'_, App>, path: String) -> Answer<u64> {
    start_run(app, jobs::Task::Capture { path: path.into() }).await
}

#[tauri::command]
async fn zeek_run(app: State<'_, App>, path: String) -> Answer<u64> {
    start_run(app, jobs::Task::Zeek { path: path.into() }).await
}

/// One conversation of the case's capture, followed from end to end.
#[tauri::command]
async fn pcap_follow(app: State<'_, App>, protocol: String, number: u32) -> Answer<traffic::Stream> {
    with_own_case(app, move |case, _| traffic::follow(case, &protocol, number)).await
}

/// Dump from the memory image and set what came out aside as samples.
#[tauri::command]
async fn memory_dump(app: State<'_, App>, kind: String, value: String, offline: bool) -> Answer<Vec<String>> {
    job(app, move |case, viewer| {
        let made = memory::dump(case, &kind, &value, offline)?;
        for file in &made {
            samples::add(case, viewer, file, &format!("memory {kind} {value}"))?;
        }
        Ok(made)
    })
    .await
}

#[tauri::command]
async fn samples_list(app: State<'_, App>) -> Answer<Vec<samples::Sample>> {
    with_case(app, samples::list).await
}

#[tauri::command]
async fn sample_add(app: State<'_, App>, path: String) -> Answer<()> {
    with_own_case(app, move |case, viewer| {
        let origin = if path.starts_with(added::ROOT) {
            "file added to the case"
        } else if path.starts_with("case:") {
            "file made by the case"
        } else {
            "disk file"
        };
        samples::add(case, viewer, &path, origin)
    })
    .await
}

#[tauri::command]
async fn sample_remove(app: State<'_, App>, path: String) -> Answer<()> {
    with_case(app, move |case| samples::remove(case, &path)).await
}

#[tauri::command]
async fn samples_collect(app: State<'_, App>, handle: AppHandle, offline: bool) -> Answer<usize> {
    job(app, move |case, viewer| {
        let report = |m: &str| drop(handle.emit("progress", m));
        samples::collect(case, viewer, offline, &report)
    })
    .await
}

#[tauri::command]
async fn samples_export(app: State<'_, App>) -> Answer<samples::Zipped> {
    job(app, samples::export).await
}

/// Show the folder the ZIPs are written to.
#[tauri::command]
async fn samples_folder(app: State<'_, App>) -> Answer<()> {
    with_case(app, |case| {
        let folder = case.folder.join("samples");
        std::fs::create_dir_all(&folder)?;
        Command::new("explorer.exe").arg(std::path::absolute(folder)?).spawn()?;
        Ok(())
    })
    .await
}

#[tauri::command]
fn vt_has_key() -> bool {
    web::has_key(virustotal::KEY)
}

#[tauri::command]
fn vt_set_key(key: String) -> Answer<()> {
    web::save_key(virustotal::KEY, &key).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
fn vt_forget_key() -> Answer<()> {
    web::forget_key(virustotal::KEY).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn vt_pending(app: State<'_, App>) -> Answer<Vec<(String, String)>> {
    with_case(app, virustotal::pending).await
}

#[tauri::command]
async fn vt_check(app: State<'_, App>, sha256: String) -> Answer<virustotal::Report> {
    // The wait for the request limit happens without holding the case, so the app stays usable.
    let asked = sha256.clone();
    let report = background(move || virustotal::lookup(&asked)).await?;
    let kept = report.clone();
    with_own_case(app, move |case, _| {
        // Not while a run replaces the tables this writes beside.
        let _loading = gate::wait(&case.folder);
        virustotal::record(case, &sha256, &kept)
    })
    .await?;
    Ok(report)
}

#[tauri::command]
async fn vt_file(app: State<'_, App>, path: String) -> Answer<(String, virustotal::Report)> {
    let sha256 = sha256_of(app.clone(), path).await?;
    let report = vt_check(app, sha256.clone()).await?;
    Ok((sha256, report))
}

/// The default browser opens VirusTotal's page for a hash. Only the hash is in the address.
#[tauri::command]
fn vt_open(sha256: String) -> Answer<()> {
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not a SHA-256".into());
    }
    let page = format!("https://www.virustotal.com/gui/file/{}", sha256.to_ascii_lowercase());
    Command::new("explorer.exe").arg(page).spawn().map(drop).map_err(|e| e.to_string())
}

#[tauri::command]
async fn vt_open_file(app: State<'_, App>, path: String) -> Answer<()> {
    let sha256 = sha256_of(app, path).await?;
    vt_open(sha256)
}

#[tauri::command]
fn mb_has_key() -> bool {
    web::has_key(bazaar::KEY)
}

#[tauri::command]
fn mb_set_key(key: String) -> Answer<()> {
    web::save_key(bazaar::KEY, &key).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
fn mb_forget_key() -> Answer<()> {
    web::forget_key(bazaar::KEY).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
async fn mb_file(app: State<'_, App>, path: String) -> Answer<(String, bazaar::Report)> {
    let sha256 = sha256_of(app, path).await?;
    let asked = sha256.clone();
    let report = background(move || bazaar::lookup(&asked)).await?;
    Ok((sha256, report))
}

#[tauri::command]
async fn mhr_file(app: State<'_, App>, path: String) -> Answer<(String, Option<mhr::Seen>)> {
    let sha1 = with_own_case(app, move |case, viewer| lock(viewer).sha1(case, &path)).await?;
    background(move || mhr::one(sha1)).await
}

/// The computers of the open case: itself, and those in its "computers" folder.
#[tauri::command]
async fn case_computers(app: State<'_, App>) -> Answer<Vec<computers::Computer>> {
    across(app, computers::list).await
}

/// Make a new computer in the open case and return its folder; the screen then opens it.
#[tauri::command]
async fn add_computer(app: State<'_, App>, name: String, evidence: String) -> Answer<String> {
    let _running = app.start()?;
    let evidence = (!evidence.trim().is_empty()).then(|| PathBuf::from(evidence.trim()));
    across(app, move |case| Ok(computers::add(&case.folder, &name, evidence.as_deref())?.to_string_lossy().into_owned())).await
}

#[tauri::command]
async fn search_computers(app: State<'_, App>, filter: query::Filter) -> Answer<Vec<computers::Hits>> {
    across(app, move |case| computers::search(case, &filter)).await
}

/// `name` "all_events" is the timeline of every computer in the case, here and below.
#[tauri::command]
async fn page(app: State<'_, App>, name: String, filter: query::Filter, offset: i64, limit: i64) -> Answer<query::Page> {
    let (offset, limit) = (offset.max(0), limit.clamp(1, 5000));
    if name == computers::ALL {
        return across(app, move |case| {
            let all = computers::combine(case)?;
            let mut page = query::page(&all.case, &name, &filter, offset, limit)?;
            page.left_out = all.left_out.clone();
            Ok(page)
        })
        .await;
    }
    with_case(app, move |case| query::page(case, &name, &filter, offset, limit)).await
}

#[tauri::command]
async fn case_clock(app: State<'_, App>) -> Answer<clock::Clock> {
    with_case(app, clock::report).await
}

#[tauri::command]
async fn timeline_overview(app: State<'_, App>, filter: query::Filter, slices: i64, all: bool) -> Answer<(i64, Vec<(i64, String, String, String)>)> {
    let slices = slices.clamp(1, 2000);
    if all {
        return across(app, move |case| query::overview_of(&computers::combine(case)?.case, computers::ALL, &filter, slices)).await;
    }
    with_case(app, move |case| query::overview(case, &filter, slices)).await
}

#[tauri::command]
async fn facets(app: State<'_, App>, name: String, column: String, filter: query::Filter, find: String, rarest: bool) -> Answer<Vec<(String, i64)>> {
    if name == computers::ALL {
        return across(app, move |case| query::facets_found(&computers::combine(case)?.case, &name, &column, &filter, &find, rarest)).await;
    }
    with_case(app, move |case| query::facets_found(case, &name, &column, &filter, &find, rarest)).await
}

#[tauri::command]
async fn search(app: State<'_, App>, filter: query::Filter) -> Answer<Vec<(String, i64)>> {
    with_case(app, move |case| query::search(case, &filter)).await
}

#[tauri::command]
async fn export(app: State<'_, App>, name: String, filter: query::Filter) -> Answer<(String, u64)> {
    if name == computers::ALL {
        return across(app, move |case| {
            let all = computers::combine(case)?;
            // A file that silently lacks a computer would be taken for the whole.
            if !all.left_out.is_empty() {
                bail!("not exported, a computer could not be read: {}", all.left_out.join("; "));
            }
            let (path, rows) = query::export(&all.case, &name, &filter)?;
            Ok((path.to_string_lossy().into_owned(), rows))
        })
        .await;
    }
    with_case(app, move |case| {
        let (path, rows) = query::export(case, &name, &filter)?;
        Ok((path.to_string_lossy().into_owned(), rows))
    })
    .await
}

#[tauri::command]
async fn profile(app: State<'_, App>, kind: String, value: String) -> Answer<correlate::Profile> {
    with_case(app, move |case| correlate::profile(case, &kind, &value)).await
}

#[tauri::command]
async fn programs(app: State<'_, App>) -> Answer<Vec<correlate::Program>> {
    with_case(app, correlate::programs).await
}

/// `folder`: the computer of the case the event is from, when not the open one.
#[tauri::command]
async fn raw_row(app: State<'_, App>, event: i64, folder: Option<String>) -> Answer<Vec<(String, Option<String>)>> {
    if let Some(folder) = folder {
        return across(app, move |open| computers::on(open, &PathBuf::from(folder), false, |case| query::raw_row(case, event))).await;
    }
    with_case(app, move |case| query::raw_row(case, event)).await
}

/// The whole text of one PowerShell script; the table's pages carry only a piece of it.
#[tauri::command]
async fn script_text(app: State<'_, App>, block: String, process: String, computer: String) -> Answer<String> {
    with_case(app, move |case| scripts::text(case, &block, &process, &computer)).await
}

/// A tag stays with the computer its event is from.
#[tauri::command]
async fn set_tag(app: State<'_, App>, event: i64, tag: String, note: String, folder: Option<String>) -> Answer<()> {
    if let Some(folder) = folder {
        return across(app, move |open| {
            computers::on(open, &PathBuf::from(folder), true, |case| tag_event(case, event, &tag, &note))
        })
        .await;
    }
    with_case(app, move |case| tag_event(case, event, &tag, &note)).await
}

/// Read the whole case for URLs, domains, addresses and hashes. Returns how many were listed.
#[tauri::command]
async fn ioc_build(app: State<'_, App>, handle: AppHandle) -> Answer<usize> {
    job(app, move |case, _| ioc::build(case, &|m| drop(handle.emit("progress", m)))).await
}

#[tauri::command]
async fn ioc_page(app: State<'_, App>, filter: ioc::Filter, offset: i64, limit: i64) -> Answer<ioc::Page> {
    with_case(app, move |case| ioc::page(case, &filter, offset.max(0), limit.clamp(1, 5000))).await
}

#[tauri::command]
async fn ioc_export(app: State<'_, App>, filter: ioc::Filter) -> Answer<(String, u64)> {
    with_case(app, move |case| {
        let (path, rows) = ioc::export(case, &filter)?;
        Ok((path.to_string_lossy().into_owned(), rows))
    })
    .await
}

/// Run the Sigma rules of a folder over the case's event logs.
#[tauri::command]
async fn sigma_run(app: State<'_, App>, handle: AppHandle, rules: String) -> Answer<sigma::Summary> {
    job(app, move |case, _| sigma::run(case, &PathBuf::from(rules), &|m| drop(handle.emit("progress", m)))).await
}

#[tauri::command]
async fn sigma_last(app: State<'_, App>) -> Answer<Option<sigma::Summary>> {
    with_case(app, sigma::last).await
}

/// Run YARA rules (empty: the bundled ones) over the evidence, the case's files and its memory image.
#[tauri::command]
async fn yara_run(app: State<'_, App>, handle: AppHandle, rules: String) -> Answer<yara::Summary> {
    job(app, move |case, _| yara::run(case, &PathBuf::from(rules), &|m| drop(handle.emit("progress", m)))).await
}

#[tauri::command]
async fn yara_last(app: State<'_, App>) -> Answer<Option<yara::Summary>> {
    with_case(app, yara::last).await
}

#[tauri::command]
async fn tables(app: State<'_, App>) -> Answer<Vec<(String, i64)>> {
    with_case(app, query::tables).await
}

#[tauri::command]
async fn report(app: State<'_, App>) -> Answer<String> {
    with_case(app, |case| {
        let _steady = steady_timeline(case)?;
        Ok(query::report(case)?.to_string_lossy().into_owned())
    })
    .await
}

// Reputation checks (core/src/ti.rs): nothing is sent but by `ti_ask`, which a click leads to.

#[tauri::command]
fn abuse_has_key() -> bool {
    web::has_key(ti::Service::AbuseIpDb.key())
}

#[tauri::command]
fn abuse_set_key(key: String) -> Answer<()> {
    web::save_key(ti::Service::AbuseIpDb.key(), &key).map_err(|e| format!("{e:#}"))
}

#[tauri::command]
fn abuse_forget_key() -> Answer<()> {
    web::forget_key(ti::Service::AbuseIpDb.key()).map_err(|e| format!("{e:#}"))
}

/// The names of the open case, read anew when `fresh` or not read yet.
async fn own_names(app: State<'_, App>, fresh: bool) -> Answer<(PathBuf, Arc<ti::Own>)> {
    let store = app.own.clone();
    let reader = app.reader.clone();
    background(move || {
        let _one = computers::hold();
        let case = lock(&reader).as_ref().context("open a case first")?.another()?;
        if !fresh {
            if let Some(found) = lock(&store).as_ref().filter(|(folder, _)| *folder == case.folder) {
                return Ok(found.clone());
            }
        }
        let found = (case.folder.clone(), Arc::new(ti::own(&case)?));
        *lock(&store) = Some(found.clone());
        Ok(found)
    })
    .await
}

/// What a check would send: the ticked `items`, or with a `filter` everything the indicator list
/// shows under it. Only services with a saved key are planned for. Nothing is sent.
#[tauri::command]
async fn ti_plan(app: State<'_, App>, items: Vec<ti::Item>, filter: Option<ioc::Filter>, services: Vec<ti::Service>, again: bool) -> Answer<ti::Plan> {
    let (folder, own) = own_names(app.clone(), true).await?;
    let services: Vec<ti::Service> = services.into_iter().filter(|s| web::has_key(s.key())).collect();
    with_own_case(app, move |case, _| {
        if case.folder != folder {
            bail!("another case was opened meanwhile");
        }
        let (mut items, mut left_out) = (items, 0);
        if let Some(filter) = filter {
            let page = ioc::page(case, &filter, 0, ti::MAX_ITEMS)?;
            left_out = page.total - page.rows.len() as i64;
            // 0x addresses have no reputation service: nothing to say about them.
            items = page.rows.into_iter().filter(|r| r.kind != "0x address").map(|r| ti::Item { kind: r.kind, value: r.value }).collect();
        }
        let plan = ti::plan(case, &own, &items, &services, again)?;
        Ok(ti::Plan { left_out, ..plan })
    })
    .await
}

#[derive(Serialize, Default)]
struct Asked {
    row: Option<ti::Row>,
    /// Why there is no answer.
    error: Option<String>,
    /// Asking this service again would fail the same way.
    give_up: bool,
}

/// One indicator, one service. `folder` is the case the plan was made for.
#[tauri::command]
async fn ti_ask(app: State<'_, App>, folder: String, kind: String, value: String, service: ti::Service, again: bool) -> Answer<Asked> {
    // Taken first: a "Stop" from here on ends this request before it is sent.
    let flag = lock(&app.ti_stop).clone();
    let (open, own) = own_names(app.clone(), false).await?;
    if open != PathBuf::from(&folder) {
        return Err("another case was opened meanwhile: nothing was sent".into());
    }
    let wanted = open.clone();
    let step = with_own_case(app.clone(), move |case, _| {
        if case.folder != wanted {
            bail!("another case was opened meanwhile: nothing was sent");
        }
        ti::prepare(case, &own, &kind, &value, service, again)
    })
    .await?;
    let what = match step {
        Err(reason) => return Ok(Asked { error: Some(reason), ..Asked::default() }),
        Ok(ti::Step::Known(row)) => return Ok(Asked { row: Some(row), ..Asked::default() }),
        Ok(ti::Step::Ask(what)) => what,
    };
    // The wait for the request limit happens without holding the case.
    let (what, reply) = background(move || {
        stop::follow(flag);
        let reply = stop::check().map_err(|_| ti::Failure { text: "stopped".into(), give_up: true }).and_then(|()| ti::send(service, &what));
        // The thread is used again for other work.
        stop::follow(Default::default());
        Ok((what, reply))
    })
    .await?;
    let answer = match reply {
        Ok(answer) => answer,
        Err(failure) => return Ok(Asked { row: None, error: Some(failure.text), give_up: failure.give_up }),
    };
    let row = with_own_case(app, move |case, _| {
        if case.folder != open {
            bail!("another case was opened meanwhile: the answer was not kept");
        }
        // Not while a run replaces the tables this writes beside.
        let _loading = gate::wait(&case.folder);
        ti::record(case, &what, service, &answer)
    })
    .await?;
    Ok(Asked { row: Some(row), ..Asked::default() })
}

#[tauri::command]
fn ti_stop(app: State<'_, App>) {
    let mut flag = lock(&app.ti_stop);
    flag.store(true, Ordering::SeqCst);
    // Later checks start afresh.
    *flag = Default::default();
}

/// The answers already in the case about each item. Nothing is sent.
#[tauri::command]
async fn ti_results(app: State<'_, App>, items: Vec<ti::Item>) -> Answer<Vec<Vec<ti::Row>>> {
    with_case(app, move |case| ti::results(case, &items)).await
}

/// The service's page about an indicator, in the examiner's browser. The same rules as for a
/// request, as the address tells the service what is looked at.
#[tauri::command]
async fn ti_open(app: State<'_, App>, service: ti::Service, kind: String, value: String) -> Answer<()> {
    let (_, own) = own_names(app, true).await?;
    let what = ti::sendable(&kind, &value, &own).map_err(|why| format!("not opened: {why}"))?;
    let page = ti::page_of(service, &what).ok_or("there is no page for this")?;
    Command::new("explorer.exe").arg(page).spawn().map(drop).map_err(|e| e.to_string())
}

/// A file's hash for an online check. No copy of the file is written for it.
async fn sha256_of(app: State<'_, App>, path: String) -> Answer<String> {
    with_own_case(app, move |case, viewer| lock(viewer).sha256(case, &path)).await
}

/// Run work with the open case on one file of its evidence.
async fn with_file<T: Send + 'static>(
    app: State<'_, App>,
    path: String,
    work: impl FnOnce(&Case, &files::Opened) -> anyhow::Result<T> + Send + 'static,
) -> Answer<T> {
    with_own_case(app, move |case, viewer| {
        // The viewer is let go before the work, which may take a while.
        let file = lock(viewer).open(case, &path)?;
        work(case, &file)
    })
    .await
}

#[tauri::command]
async fn file_info(app: State<'_, App>, path: String) -> Answer<files::Info> {
    with_file(app, path, |_, file| files::info(file)).await
}

/// Sent as raw bytes, which the screen receives as an ArrayBuffer.
#[tauri::command]
async fn file_bytes(app: State<'_, App>, path: String, offset: u64, length: u64) -> Answer<tauri::ipc::Response> {
    with_file(app, path, move |_, file| Ok(tauri::ipc::Response::new(files::bytes(&file.local, offset, length)?))).await
}

#[tauri::command]
async fn file_text(app: State<'_, App>, path: String) -> Answer<files::Text> {
    with_file(app, path, |_, file| files::text(&file.local)).await
}

#[tauri::command]
async fn sqlite_tables(app: State<'_, App>, path: String) -> Answer<Vec<(String, i64)>> {
    with_file(app, path, |_, file| files::sqlite_tables(&file.local)).await
}

#[tauri::command]
async fn sqlite_rows(app: State<'_, App>, path: String, table: String, offset: i64, limit: i64) -> Answer<files::Rows> {
    with_file(app, path, move |_, file| files::sqlite_rows(&file.local, &table, offset, limit)).await
}

#[tauri::command]
async fn registry_key(app: State<'_, App>, path: String, key: String) -> Answer<hive::Key> {
    with_file(app, path, move |_, file| hive::Hive::open(&file.local)?.key(&key)).await
}

#[tauri::command]
async fn registry_find(app: State<'_, App>, path: String, words: String) -> Answer<Vec<hive::Hit>> {
    with_file(app, path, move |_, file| Ok(hive::Hive::open(&file.local)?.find(&words))).await
}

#[tauri::command]
async fn file_document(app: State<'_, App>, path: String) -> Answer<Option<String>> {
    with_file(app, path, |_, file| docs::document_text(&file.local)).await
}

#[tauri::command]
async fn file_details(app: State<'_, App>, path: String) -> Answer<Vec<(String, String)>> {
    with_file(app, path, |_, file| docs::metadata(&file.local)).await
}

#[tauri::command]
async fn file_strings(app: State<'_, App>, path: String) -> Answer<files::Text> {
    with_file(app, path, |_, file| docs::strings(&file.local)).await
}

#[tauri::command]
async fn archive_list(app: State<'_, App>, path: String) -> Answer<archive::Listing> {
    with_file(app, path, |_, file| archive::list(&file.local)).await
}

/// Takes one entry out and returns the "case:" path the viewer opens it by.
#[tauri::command]
async fn archive_open(app: State<'_, App>, path: String, index: usize) -> Answer<String> {
    with_file(app, path.clone(), move |case, file| files::archive_entry(case, &path, file, index)).await
}

#[tauri::command]
async fn file_inspect(app: State<'_, App>, path: String) -> Answer<Vec<hidden::Finding>> {
    with_file(app, path.clone(), move |_, file| files::inspect(&path, file)).await
}

#[tauri::command]
async fn file_carve(app: State<'_, App>, path: String, offset: u64) -> Answer<String> {
    with_file(app, path.clone(), move |case, file| files::carve(case, &path, file, offset)).await
}

#[tauri::command]
async fn save_copy(app: State<'_, App>, path: String) -> Answer<String> {
    with_file(app, path, |case, file| Ok(files::save_copy(case, file)?.to_string_lossy().into_owned())).await
}

#[tauri::command]
async fn gui_tools() -> Answer<Vec<String>> {
    // It walks large folders, so not on the thread that draws the window.
    background(|| {
        let names: Vec<String> = GUI_TOOLS.map(String::from).to_vec();
        let mut found: Vec<String> = toolmgr::find(&names).into_keys().collect();
        found.sort();
        Ok(found)
    })
    .await
}

#[tauri::command]
async fn open_tool(name: String) -> Answer<()> {
    background(move || {
        if !GUI_TOOLS.contains(&name.as_str()) {
            bail!("unknown tool");
        }
        let status = toolmgr::resolve(std::slice::from_ref(&name))?;
        let tool = status.get(&name).filter(|s| s.signed).context("not found or signature check failed")?;
        Command::new(&tool.path).spawn()?;
        Ok(())
    })
    .await
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(App::default())
        .setup(|app| {
            let handle = app.handle().clone();
            app.state::<App>().board.listen(move |runs| drop(handle.emit("jobs", runs)));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            default_case_folder, case_exists, add_files, open_case,cancel, scan, run, memory_plugins, case_memory, memory_run, memory_dump, case_pcap, pcap_run, zeek_run, pcap_follow, samples_list, sample_add, sample_remove,
            samples_collect, samples_export, samples_folder, page, facets, search, export, profile, programs, raw_row, script_text, set_tag,
            timeline_overview, case_clock, tables, report, gui_tools, open_tool, file_info, file_bytes, file_text, sqlite_tables, sqlite_rows, save_copy, registry_key, registry_find,
            file_document, file_details, file_strings, archive_list, archive_open, file_inspect, file_carve,
            vt_has_key, vt_set_key, vt_forget_key, vt_pending, vt_check, vt_file, vt_open, vt_open_file,
            mb_has_key, mb_set_key, mb_forget_key, mb_file, mhr_file,
            ioc_build, ioc_page, ioc_export, sigma_run, sigma_last, yara_run, yara_last, check_passwords, lookup_passwords,
            case_computers, add_computer, search_computers, jobs_list, job_cancel, job_dismiss, plan_folder, plan_run, tool_list, get_settings, save_settings,
            abuse_has_key, abuse_set_key, abuse_forget_key, ti_plan, ti_ask, ti_stop, ti_results, ti_open
        ])
        .run(tauri::generate_context!())
        .expect("error while running ArtifactHub");
}
