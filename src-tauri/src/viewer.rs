//! Files of the evidence, the viewer and its tools, and the samples set aside.

use crate::app::{background, job, lock, with_case, with_own_case, Answer, App};
use artifacthub_core::anyhow::{self, bail, Context as _};
use artifacthub_core::case::Case;
use artifacthub_core::files;
use artifacthub_core::{added, archive, docs, hidden, hive, samples, toolmgr};
use std::process::Command;
use tauri::{AppHandle, Emitter, State};

const GUI_TOOLS: [&str; 7] = [
    "TimelineExplorer.exe", "RegistryExplorer.exe", "ShellBagsExplorer.exe", "MFTExplorer.exe",
    "JumpListExplorer.exe", "EZViewer.exe", "SDBExplorer.exe",
];

#[tauri::command]
pub async fn samples_list(app: State<'_, App>) -> Answer<Vec<samples::Sample>> {
    with_case(app, samples::list).await
}

#[tauri::command]
pub async fn sample_add(app: State<'_, App>, path: String) -> Answer<()> {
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
pub async fn sample_remove(app: State<'_, App>, path: String) -> Answer<()> {
    with_case(app, move |case| samples::remove(case, &path)).await
}

#[tauri::command]
pub async fn samples_collect(app: State<'_, App>, handle: AppHandle, offline: bool) -> Answer<usize> {
    job(app, move |case, viewer| {
        let report = |m: &str| drop(handle.emit("progress", m));
        samples::collect(case, viewer, offline, &report)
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
pub async fn file_info(app: State<'_, App>, path: String) -> Answer<files::Info> {
    with_file(app, path, |_, file| files::info(file)).await
}

/// Sent as raw bytes, which the screen receives as an ArrayBuffer.
#[tauri::command]
pub async fn file_bytes(app: State<'_, App>, path: String, offset: u64, length: u64) -> Answer<tauri::ipc::Response> {
    with_file(app, path, move |_, file| Ok(tauri::ipc::Response::new(files::bytes(&file.local, offset, length)?))).await
}

#[tauri::command]
pub async fn file_text(app: State<'_, App>, path: String) -> Answer<files::Text> {
    with_file(app, path, |_, file| files::text(&file.local)).await
}

#[tauri::command]
pub async fn sqlite_tables(app: State<'_, App>, path: String) -> Answer<Vec<(String, i64)>> {
    with_file(app, path, |_, file| files::sqlite_tables(&file.local)).await
}

#[tauri::command]
pub async fn sqlite_rows(app: State<'_, App>, path: String, table: String, offset: i64, limit: i64) -> Answer<files::Rows> {
    with_file(app, path, move |_, file| files::sqlite_rows(&file.local, &table, offset, limit)).await
}

#[tauri::command]
pub async fn registry_key(app: State<'_, App>, path: String, key: String) -> Answer<hive::Key> {
    with_file(app, path, move |_, file| hive::Hive::open(&file.local)?.key(&key)).await
}

#[tauri::command]
pub async fn registry_find(app: State<'_, App>, path: String, words: String) -> Answer<Vec<hive::Hit>> {
    with_file(app, path, move |_, file| Ok(hive::Hive::open(&file.local)?.find(&words))).await
}

#[tauri::command]
pub async fn file_document(app: State<'_, App>, path: String) -> Answer<Option<String>> {
    with_file(app, path, |_, file| docs::document_text(&file.local)).await
}

#[tauri::command]
pub async fn file_details(app: State<'_, App>, path: String) -> Answer<Vec<(String, String)>> {
    with_file(app, path, |_, file| docs::metadata(&file.local)).await
}

#[tauri::command]
pub async fn file_strings(app: State<'_, App>, path: String) -> Answer<files::Text> {
    with_file(app, path, |_, file| docs::strings(&file.local)).await
}

#[tauri::command]
pub async fn archive_list(app: State<'_, App>, path: String) -> Answer<archive::Listing> {
    with_file(app, path, |_, file| archive::list(&file.local)).await
}

/// Takes one entry out and returns the "case:" path the viewer opens it by.
#[tauri::command]
pub async fn archive_open(app: State<'_, App>, path: String, index: usize) -> Answer<String> {
    with_file(app, path.clone(), move |case, file| files::archive_entry(case, &path, file, index)).await
}

#[tauri::command]
pub async fn file_inspect(app: State<'_, App>, path: String) -> Answer<Vec<hidden::Finding>> {
    with_file(app, path.clone(), move |_, file| files::inspect(&path, file)).await
}

#[tauri::command]
pub async fn file_carve(app: State<'_, App>, path: String, offset: u64) -> Answer<String> {
    with_file(app, path.clone(), move |case, file| files::carve(case, &path, file, offset)).await
}

#[tauri::command]
pub async fn save_copy(app: State<'_, App>, path: String) -> Answer<String> {
    with_file(app, path, |case, file| Ok(files::save_copy(case, file)?.to_string_lossy().into_owned())).await
}

#[tauri::command]
pub async fn gui_tools() -> Answer<Vec<String>> {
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
pub async fn open_tool(name: String) -> Answer<()> {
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
