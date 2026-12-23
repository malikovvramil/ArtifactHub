#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use artifacthub_core::files::{self, Viewer};
use artifacthub_core::{archive, bazaar, case::Case, correlate, docs, engine, hidden, hive, memory, mhr, query, samples, toolmgr, virustotal, web};
use serde::Serialize;
use std::path::PathBuf;
use std::process::Command;
use std::sync::{Arc, Mutex};
use tauri::{AppHandle, Emitter, State};

const GUI_TOOLS: [&str; 7] = [
    "TimelineExplorer.exe", "RegistryExplorer.exe", "ShellBagsExplorer.exe", "MFTExplorer.exe",
    "JumpListExplorer.exe", "EZViewer.exe", "SDBExplorer.exe",
];

#[derive(Default, Clone)]
struct App(Arc<Mutex<Option<Case>>>, Arc<Mutex<Viewer>>);

type Answer<T> = Result<T, String>;

/// Run work on a background thread with the open case.
async fn with_case<T: Send + 'static>(
    app: State<'_, App>,
    work: impl FnOnce(&Case) -> anyhow_like::Result<T> + Send + 'static,
) -> Answer<T> {
    let shared = app.0.clone();
    tauri::async_runtime::spawn_blocking(move || {
        let guard = shared.lock().map_err(|_| "a previous task crashed; restart the app".to_string())?;
        let case = guard.as_ref().ok_or("open a case first")?;
        work(case).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| e.to_string())?
}

mod anyhow_like {
    pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;
}

#[tauri::command]
fn default_case_folder() -> String {
    toolmgr::home().join("cases").join("NewCase").to_string_lossy().into_owned()
}

#[tauri::command]
async fn open_case(app: State<'_, App>, folder: String) -> Answer<String> {
    let (shared, viewer) = (app.0.clone(), app.1.clone());
    tauri::async_runtime::spawn_blocking(move || {
        let mut guard = shared.lock().map_err(|_| "restart the app".to_string())?;
        *guard = None;
        *viewer.lock().map_err(|_| "restart the app".to_string())? = Viewer::default();
        let case = Case::open(&PathBuf::from(folder)).map_err(|e| e.to_string())?;
        let evidence = case.db.query_row("SELECT value FROM info WHERE key = 'evidence'", [], |r| r.get::<_, String>(0));
        *guard = Some(case);
        Ok(evidence.unwrap_or_default())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[derive(Serialize)]
struct Found {
    id: String,
    name: String,
    count: usize,
    optional: bool,
}

#[tauri::command]
async fn scan(app: State<'_, App>, handle: AppHandle, evidence: String) -> Answer<Vec<Found>> {
    with_case(app, move |case| {
        let report = |m: &str| drop(handle.emit("progress", m));
        let (_, items) = engine::scan(case, &PathBuf::from(evidence), &report)?;
        Ok(engine::inventory(&items)?
            .into_iter()
            .map(|(tool, count)| Found { id: tool.id, name: tool.name, count, optional: tool.optional })
            .collect())
    })
    .await
}

#[tauri::command]
async fn run(app: State<'_, App>, handle: AppHandle, evidence: String, tools: Vec<String>) -> Answer<()> {
    // A new run may read different evidence; forget the old listing and copies.
    let viewer = app.1.clone();
    with_case(app, move |case| {
        *viewer.lock().map_err(|_| "restart the app")? = Viewer::default();
        let report = |m: &str| drop(handle.emit("progress", m));
        engine::run(case, &PathBuf::from(evidence), Some(&tools), &report)?;
        Ok(())
    })
    .await
}

#[tauri::command]
fn memory_plugins() -> Answer<Vec<memory::Plugin>> {
    memory::plugins().map_err(|e| e.to_string())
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
async fn memory_run(app: State<'_, App>, handle: AppHandle, image: String, pagefile: String, plugins: Vec<String>, offline: bool) -> Answer<()> {
    with_case(app, move |case| {
        let report = |m: &str| drop(handle.emit("progress", m));
        let (image, pagefile) = (PathBuf::from(image), (!pagefile.is_empty()).then(|| PathBuf::from(pagefile)));
        let options = memory::Options { image: &image, pagefile: pagefile.as_deref(), offline };
        memory::run(case, &options, &plugins, &report)?;
        Ok(())
    })
    .await
}

/// Dump from the memory image and set what came out aside as samples.
#[tauri::command]
async fn memory_dump(app: State<'_, App>, kind: String, value: String, offline: bool) -> Answer<Vec<String>> {
    let viewer = app.1.clone();
    with_case(app, move |case| {
        let made = memory::dump(case, &kind, &value, offline)?;
        let mut viewer = viewer.lock().map_err(|_| "restart the app")?;
        for file in &made {
            samples::add(case, &mut viewer, file, &format!("memory {kind} {value}"))?;
        }
        Ok(made)
    })
    .await
}

#[tauri::command]
async fn samples_list(app: State<'_, App>) -> Answer<Vec<samples::Sample>> {
    with_case(app, |case| Ok(samples::list(case)?)).await
}

#[tauri::command]
async fn sample_add(app: State<'_, App>, path: String) -> Answer<()> {
    let viewer = app.1.clone();
    with_case(app, move |case| {
        let origin = if path.starts_with("case:") { "file made by the case" } else { "disk file" };
        Ok(samples::add(case, &mut *viewer.lock().map_err(|_| "restart the app")?, &path, origin)?)
    })
    .await
}

#[tauri::command]
async fn sample_remove(app: State<'_, App>, path: String) -> Answer<()> {
    with_case(app, move |case| Ok(samples::remove(case, &path)?)).await
}

#[tauri::command]
async fn samples_collect(app: State<'_, App>, handle: AppHandle, offline: bool) -> Answer<usize> {
    let viewer = app.1.clone();
    with_case(app, move |case| {
        let report = |m: &str| drop(handle.emit("progress", m));
        Ok(samples::collect(case, &mut *viewer.lock().map_err(|_| "restart the app")?, offline, &report)?)
    })
    .await
}

#[tauri::command]
async fn samples_export(app: State<'_, App>) -> Answer<samples::Zipped> {
    let viewer = app.1.clone();
    with_case(app, move |case| Ok(samples::export(case, &mut *viewer.lock().map_err(|_| "restart the app")?)?)).await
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
    web::save_key(virustotal::KEY, &key).map_err(|e| e.to_string())
}

#[tauri::command]
fn vt_forget_key() -> Answer<()> {
    web::forget_key(virustotal::KEY).map_err(|e| e.to_string())
}

#[tauri::command]
async fn vt_pending(app: State<'_, App>) -> Answer<Vec<(String, String)>> {
    with_case(app, |case| Ok(virustotal::pending(case)?)).await
}

#[tauri::command]
async fn vt_check(app: State<'_, App>, sha256: String) -> Answer<virustotal::Report> {
    // The wait for the request limit happens without holding the case, so the app stays usable.
    let asked = sha256.clone();
    let report = tauri::async_runtime::spawn_blocking(move || virustotal::lookup(&asked).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())??;
    let kept = report.clone();
    with_case(app, move |case| Ok(virustotal::record(case, &sha256, &kept)?)).await?;
    Ok(report)
}

#[tauri::command]
async fn vt_file(app: State<'_, App>, path: String) -> Answer<(String, virustotal::Report)> {
    let sha256 = with_file(app.clone(), path, |_, file| Ok(web::sha256(&file.local)?)).await?;
    let report = vt_check(app, sha256.clone()).await?;
    Ok((sha256, report))
}

#[tauri::command]
fn mb_has_key() -> bool {
    web::has_key(bazaar::KEY)
}

#[tauri::command]
fn mb_set_key(key: String) -> Answer<()> {
    web::save_key(bazaar::KEY, &key).map_err(|e| e.to_string())
}

#[tauri::command]
fn mb_forget_key() -> Answer<()> {
    web::forget_key(bazaar::KEY).map_err(|e| e.to_string())
}

#[tauri::command]
async fn mb_file(app: State<'_, App>, path: String) -> Answer<(String, bazaar::Report)> {
    let sha256 = with_file(app, path, |_, file| Ok(web::sha256(&file.local)?)).await?;
    let asked = sha256.clone();
    let report = tauri::async_runtime::spawn_blocking(move || bazaar::lookup(&asked).map_err(|e| e.to_string()))
        .await
        .map_err(|e| e.to_string())??;
    Ok((sha256, report))
}

#[tauri::command]
async fn mhr_file(app: State<'_, App>, path: String) -> Answer<(String, Option<mhr::Seen>)> {
    with_file(app, path, |_, file| Ok(mhr::file(&file.local)?)).await
}

#[tauri::command]
async fn page(app: State<'_, App>, name: String, filter: query::Filter, offset: i64, limit: i64) -> Answer<query::Page> {
    with_case(app, move |case| Ok(query::page(case, &name, &filter, offset.max(0), limit.clamp(1, 5000))?)).await
}

#[tauri::command]
async fn facets(app: State<'_, App>, name: String, column: String, filter: query::Filter) -> Answer<Vec<(String, i64)>> {
    with_case(app, move |case| Ok(query::facets(case, &name, &column, &filter)?)).await
}

#[tauri::command]
async fn search(app: State<'_, App>, filter: query::Filter) -> Answer<Vec<(String, i64)>> {
    with_case(app, move |case| Ok(query::search(case, &filter)?)).await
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
    with_case(app, move |case| Ok(correlate::profile(case, &kind, &value)?)).await
}

#[tauri::command]
async fn programs(app: State<'_, App>) -> Answer<Vec<correlate::Program>> {
    with_case(app, |case| Ok(correlate::programs(case)?)).await
}

#[tauri::command]
async fn raw_row(app: State<'_, App>, event: i64) -> Answer<Vec<(String, Option<String>)>> {
    with_case(app, move |case| Ok(query::raw_row(case, event)?)).await
}

#[tauri::command]
async fn set_tag(app: State<'_, App>, event: i64, tag: String, note: String) -> Answer<()> {
    with_case(app, move |case| Ok(query::set_tag(case, event, &tag, &note)?)).await
}

#[tauri::command]
async fn tables(app: State<'_, App>) -> Answer<Vec<(String, i64)>> {
    with_case(app, |case| Ok(query::tables(case)?)).await
}

#[tauri::command]
async fn report(app: State<'_, App>) -> Answer<String> {
    with_case(app, |case| Ok(query::report(case)?.to_string_lossy().into_owned())).await
}

/// Run work with the open case on one file of its evidence.
async fn with_file<T: Send + 'static>(
    app: State<'_, App>,
    path: String,
    work: impl FnOnce(&Case, &files::Opened) -> anyhow_like::Result<T> + Send + 'static,
) -> Answer<T> {
    let viewer = app.1.clone();
    with_case(app, move |case| {
        let file = viewer.lock().map_err(|_| "restart the app")?.open(case, &path)?;
        work(case, &file)
    })
    .await
}

#[tauri::command]
async fn file_info(app: State<'_, App>, path: String) -> Answer<files::Info> {
    with_file(app, path, |_, file| Ok(files::info(file)?)).await
}

/// Sent as raw bytes, which the screen receives as an ArrayBuffer.
#[tauri::command]
async fn file_bytes(app: State<'_, App>, path: String, offset: u64, length: u64) -> Answer<tauri::ipc::Response> {
    with_file(app, path, move |_, file| Ok(tauri::ipc::Response::new(files::bytes(&file.local, offset, length)?))).await
}

#[tauri::command]
async fn file_text(app: State<'_, App>, path: String) -> Answer<files::Text> {
    with_file(app, path, |_, file| Ok(files::text(&file.local)?)).await
}

#[tauri::command]
async fn sqlite_tables(app: State<'_, App>, path: String) -> Answer<Vec<(String, i64)>> {
    with_file(app, path, |_, file| Ok(files::sqlite_tables(&file.local)?)).await
}

#[tauri::command]
async fn sqlite_rows(app: State<'_, App>, path: String, table: String, offset: i64, limit: i64) -> Answer<files::Rows> {
    with_file(app, path, move |_, file| Ok(files::sqlite_rows(&file.local, &table, offset, limit)?)).await
}

#[tauri::command]
async fn registry_key(app: State<'_, App>, path: String, key: String) -> Answer<hive::Key> {
    with_file(app, path, move |_, file| Ok(hive::Hive::open(&file.local)?.key(&key)?)).await
}

#[tauri::command]
async fn registry_find(app: State<'_, App>, path: String, words: String) -> Answer<Vec<hive::Hit>> {
    with_file(app, path, move |_, file| Ok(hive::Hive::open(&file.local)?.find(&words))).await
}

#[tauri::command]
async fn file_document(app: State<'_, App>, path: String) -> Answer<Option<String>> {
    with_file(app, path, |_, file| Ok(docs::document_text(&file.local)?)).await
}

#[tauri::command]
async fn file_details(app: State<'_, App>, path: String) -> Answer<Vec<(String, String)>> {
    with_file(app, path, |_, file| Ok(docs::metadata(&file.local)?)).await
}

#[tauri::command]
async fn file_strings(app: State<'_, App>, path: String) -> Answer<files::Text> {
    with_file(app, path, |_, file| Ok(docs::strings(&file.local)?)).await
}

#[tauri::command]
async fn archive_list(app: State<'_, App>, path: String) -> Answer<archive::Listing> {
    with_file(app, path, |_, file| Ok(archive::list(&file.local)?)).await
}

/// Takes one entry out and returns the "case:" path the viewer opens it by.
#[tauri::command]
async fn archive_open(app: State<'_, App>, path: String, index: usize) -> Answer<String> {
    with_file(app, path.clone(), move |case, file| Ok(files::archive_entry(case, &path, file, index)?)).await
}

#[tauri::command]
async fn file_inspect(app: State<'_, App>, path: String) -> Answer<Vec<hidden::Finding>> {
    with_file(app, path.clone(), move |_, file| Ok(files::inspect(&path, file)?)).await
}

#[tauri::command]
async fn file_carve(app: State<'_, App>, path: String, offset: u64) -> Answer<String> {
    with_file(app, path.clone(), move |case, file| Ok(files::carve(case, &path, file, offset)?)).await
}

#[tauri::command]
async fn save_copy(app: State<'_, App>, path: String) -> Answer<String> {
    with_file(app, path, |case, file| Ok(files::save_copy(case, file)?.to_string_lossy().into_owned())).await
}

#[tauri::command]
fn gui_tools() -> Vec<String> {
    let names: Vec<String> = GUI_TOOLS.map(String::from).to_vec();
    let mut found: Vec<String> = toolmgr::find(&names).into_keys().collect();
    found.sort();
    found
}

#[tauri::command]
async fn open_tool(name: String) -> Answer<()> {
    tauri::async_runtime::spawn_blocking(move || {
        if !GUI_TOOLS.contains(&name.as_str()) {
            return Err("unknown tool".to_string());
        }
        let status = toolmgr::resolve(std::slice::from_ref(&name)).map_err(|e| e.to_string())?;
        let tool = status.get(&name).filter(|s| s.signed).ok_or("not found or signature check failed")?;
        Command::new(&tool.path).spawn().map_err(|e| e.to_string())?;
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())?
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(App::default())
        .invoke_handler(tauri::generate_handler![
            default_case_folder, open_case, scan, run, memory_plugins, case_memory, memory_run, memory_dump, samples_list, sample_add, sample_remove,
            samples_collect, samples_export, samples_folder, page, facets, search, export, profile, programs, raw_row, set_tag,
            tables, report, gui_tools, open_tool, file_info, file_bytes, file_text, sqlite_tables, sqlite_rows, save_copy, registry_key, registry_find,
            file_document, file_details, file_strings, archive_list, archive_open, file_inspect, file_carve,
            vt_has_key, vt_set_key, vt_forget_key, vt_pending, vt_check, vt_file,
            mb_has_key, mb_set_key, mb_forget_key, mb_file, mhr_file
        ])
        .run(tauri::generate_context!())
        .expect("error while running ArtifactHub");
}
