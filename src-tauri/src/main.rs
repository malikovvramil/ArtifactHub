#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use artifacthub_core::anyhow::{self, bail, Context as _};
use artifacthub_core::added;
use artifacthub_core::ioc;
use artifacthub_core::files::{self, Viewer};
use artifacthub_core::{archive, bazaar, case::Case, clock, correlate, docs, engine, hidden, hive, ingest, memory, mhr, pcap, query, samples, scripts, stop, toolmgr, traffic, virustotal, web, zeek};
use serde::Serialize;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use tauri::{AppHandle, Emitter, State};

const GUI_TOOLS: [&str; 7] = [
    "TimelineExplorer.exe", "RegistryExplorer.exe", "ShellBagsExplorer.exe", "MFTExplorer.exe",
    "JumpListExplorer.exe", "EZViewer.exe", "SDBExplorer.exe",
];

#[derive(Default, Clone)]
struct App {
    /// The open case as jobs use it; a job holds it for as long as it runs.
    case: Arc<Mutex<Option<Case>>>,
    /// A second connection to the same case for everything else, so screens work during a job.
    reader: Arc<Mutex<Option<Case>>>,
    viewer: Arc<Mutex<Viewer>>,
    /// Set while a job runs or a case is being opened: one at a time.
    busy: Arc<AtomicBool>,
    /// The running job's "Cancel".
    cancel: stop::Flag,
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
        stop::follow(app.cancel.clone());
        let result = guarded(|| work(case, &app.viewer));
        // The thread is used again for other work.
        stop::follow(Default::default());
        match &result {
            // The new timeline is complete.
            Ok(_) => *lock(&ingest::REBUILDING) = false,
            // An error or a panic can leave a transaction open.
            Err(_) => drop(case.db.execute_batch("ROLLBACK")),
        }
        result
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Tags and the report go by the timeline, which must not be changing under them.
fn steady_timeline() -> anyhow::Result<MutexGuard<'static, bool>> {
    let rebuilding = lock(&ingest::REBUILDING);
    if *rebuilding {
        bail!("the timeline is being rebuilt: wait for the job to end, or press Open on the Case screen if it failed");
    }
    Ok(rebuilding)
}

#[tauri::command]
fn default_case_folder() -> String {
    // The first of NewCase, NewCase 2, ... that holds no case, so a new one is never mixed into an old one.
    let cases = toolmgr::home().join("cases");
    let free = (1..1000)
        .map(|n| cases.join(if n == 1 { "NewCase".to_string() } else { format!("NewCase {n}") }))
        .find(|folder| !Case::exists(folder));
    free.unwrap_or_else(|| cases.join("NewCase")).to_string_lossy().into_owned()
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
        // The case already open is kept, as something may still be reading it; unless its
        // connection no longer works.
        if !lock(&app.case).as_ref().is_some_and(|c| c.folder == wanted && c.db.execute_batch("SELECT 1").is_ok()) {
            // The old one is closed first: a database file is not opened twice.
            *lock(&app.reader) = None;
            *lock(&app.case) = None;
            let case = Case::open(&folder)?;
            // A case parsed by an earlier version has no execution chain yet; a failure must not keep it shut.
            let _ = artifacthub_core::chain::ensure(&case);
            *lock(&app.reader) = Some(case.another()?);
            *lock(&app.case) = Some(case);
        }
        *lock(&app.viewer) = Viewer::default();
        *lock(&ingest::REBUILDING) = false;
        let guard = lock(&app.reader);
        let case = guard.as_ref().context("open a case first")?;
        // A case parsed by an earlier version has no script table yet; opening does not fail on it.
        let _ = scripts::ensure(case);
        let evidence = case.db.query_row("SELECT value FROM info WHERE key = 'evidence'", [], |r| r.get::<_, String>(0));
        Ok(evidence.unwrap_or_default())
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

/// Returns what failed or was skipped.
#[tauri::command]
async fn run(app: State<'_, App>, handle: AppHandle, evidence: String, tools: Vec<String>) -> Answer<Vec<String>> {
    job(app, move |case, viewer| {
        let report = |m: &str| {
            // The new results are on screen from here, so the old listing has to go now.
            if m == engine::READY {
                *lock(viewer) = Viewer::default();
            }
            drop(handle.emit("progress", m));
        };
        let failed = engine::run(case, &PathBuf::from(evidence), Some(&tools), &report);
        // A new run may read different evidence; forget the old listing and copies.
        *lock(viewer) = Viewer::default();
        failed
    })
    .await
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

/// Returns the plugins that failed.
#[tauri::command]
async fn memory_run(app: State<'_, App>, handle: AppHandle, image: String, pagefile: String, plugins: Vec<String>, offline: bool) -> Answer<Vec<String>> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        let (image, pagefile) = (PathBuf::from(image), (!pagefile.is_empty()).then(|| PathBuf::from(pagefile)));
        let options = memory::Options { image: &image, pagefile: pagefile.as_deref(), offline };
        memory::run(case, &options, &plugins, &report)
    })
    .await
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

/// Returns what went wrong without stopping the run.
#[tauri::command]
async fn pcap_run(app: State<'_, App>, handle: AppHandle, path: String) -> Answer<Vec<String>> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        pcap::run(case, &PathBuf::from(path), &report)
    })
    .await
}

/// Returns what went wrong without stopping the run.
#[tauri::command]
async fn zeek_run(app: State<'_, App>, handle: AppHandle, path: String) -> Answer<Vec<String>> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        zeek::run(case, &PathBuf::from(path), &report)
    })
    .await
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
    with_case(app, move |case| virustotal::record(case, &sha256, &kept)).await?;
    Ok(report)
}

#[tauri::command]
async fn vt_file(app: State<'_, App>, path: String) -> Answer<(String, virustotal::Report)> {
    let sha256 = with_file(app.clone(), path, |_, file| web::sha256(&file.local)).await?;
    let report = vt_check(app, sha256.clone()).await?;
    Ok((sha256, report))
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
    let sha256 = with_file(app, path, |_, file| web::sha256(&file.local)).await?;
    let asked = sha256.clone();
    let report = background(move || bazaar::lookup(&asked)).await?;
    Ok((sha256, report))
}

#[tauri::command]
async fn mhr_file(app: State<'_, App>, path: String) -> Answer<(String, Option<mhr::Seen>)> {
    with_file(app, path, |_, file| mhr::file(&file.local)).await
}

#[tauri::command]
async fn page(app: State<'_, App>, name: String, filter: query::Filter, offset: i64, limit: i64) -> Answer<query::Page> {
    with_case(app, move |case| query::page(case, &name, &filter, offset.max(0), limit.clamp(1, 5000))).await
}

#[tauri::command]
async fn case_clock(app: State<'_, App>) -> Answer<clock::Clock> {
    with_case(app, clock::report).await
}

#[tauri::command]
async fn timeline_overview(app: State<'_, App>, filter: query::Filter, slices: i64) -> Answer<(i64, Vec<(i64, String, String, String)>)> {
    with_case(app, move |case| query::overview(case, &filter, slices.clamp(1, 2000))).await
}

#[tauri::command]
async fn facets(app: State<'_, App>, name: String, column: String, filter: query::Filter, find: String, rarest: bool) -> Answer<Vec<(String, i64)>> {
    with_case(app, move |case| query::facets_found(case, &name, &column, &filter, &find, rarest)).await
}

#[tauri::command]
async fn search(app: State<'_, App>, filter: query::Filter) -> Answer<Vec<(String, i64)>> {
    with_case(app, move |case| query::search(case, &filter)).await
}

#[tauri::command]
async fn export(app: State<'_, App>, name: String, filter: query::Filter) -> Answer<(String, u64)> {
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

#[tauri::command]
async fn raw_row(app: State<'_, App>, event: i64) -> Answer<Vec<(String, Option<String>)>> {
    with_case(app, move |case| query::raw_row(case, event)).await
}

/// The whole text of one PowerShell script; the table's pages carry only a piece of it.
#[tauri::command]
async fn script_text(app: State<'_, App>, block: String, process: String, computer: String) -> Answer<String> {
    with_case(app, move |case| scripts::text(case, &block, &process, &computer)).await
}

#[tauri::command]
async fn set_tag(app: State<'_, App>, event: i64, tag: String, note: String) -> Answer<()> {
    with_case(app, move |case| {
        let _steady = steady_timeline()?;
        query::set_tag(case, event, &tag, &note)
    })
    .await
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

#[tauri::command]
async fn tables(app: State<'_, App>) -> Answer<Vec<(String, i64)>> {
    with_case(app, query::tables).await
}

#[tauri::command]
async fn report(app: State<'_, App>) -> Answer<String> {
    with_case(app, |case| {
        let _steady = steady_timeline()?;
        Ok(query::report(case)?.to_string_lossy().into_owned())
    })
    .await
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
        .invoke_handler(tauri::generate_handler![
            default_case_folder, case_exists, add_files, open_case,cancel, scan, run, memory_plugins, case_memory, memory_run, memory_dump, case_pcap, pcap_run, zeek_run, pcap_follow, samples_list, sample_add, sample_remove,
            samples_collect, samples_export, samples_folder, page, facets, search, export, profile, programs, raw_row, script_text, set_tag,
            timeline_overview, case_clock, tables, report, gui_tools, open_tool, file_info, file_bytes, file_text, sqlite_tables, sqlite_rows, save_copy, registry_key, registry_find,
            file_document, file_details, file_strings, archive_list, archive_open, file_inspect, file_carve,
            vt_has_key, vt_set_key, vt_forget_key, vt_pending, vt_check, vt_file,
            mb_has_key, mb_set_key, mb_forget_key, mb_file, mhr_file,
            ioc_build, ioc_page, ioc_export
        ])
        .run(tauri::generate_context!())
        .expect("error while running ArtifactHub");
}
