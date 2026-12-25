//! Work that reads evidence into the case: scans, runs, their list and "Cancel".

use crate::app::{across, background, job, with_case, Answer, App};
use artifacthub_core::{added, auto, computers, crack, discover, engine, ioc, jobs, memory, samples, sigma, yara, zeek};
use serde::Serialize;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use tauri::{AppHandle, Emitter, State};

/// Ask the running job to stop.
#[tauri::command]
pub fn cancel(app: State<'_, App>) {
    app.cancel.store(true, Ordering::SeqCst);
}

#[derive(Serialize)]
pub struct Found {
    id: String,
    name: String,
    count: usize,
    optional: bool,
}

/// Take files or folders from outside the evidence into the case.
#[tauri::command]
pub async fn add_files(app: State<'_, App>, handle: AppHandle, paths: Vec<String>) -> Answer<added::Added> {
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
pub fn jobs_list(app: State<'_, App>) -> Vec<jobs::Status> {
    app.board.list()
}

#[tauri::command]
pub fn job_cancel(app: State<'_, App>, id: u64) {
    app.board.cancel(id);
}

#[tauri::command]
pub fn job_dismiss(app: State<'_, App>, id: u64) {
    app.board.dismiss(id);
}

/// What a folder of evidence holds, and which computer each file belongs to. Nothing is changed.
#[tauri::command]
pub async fn plan_folder(handle: AppHandle, folder: String, case_folder: String) -> Answer<discover::Plan> {
    background(move || {
        let report = |m: &str| drop(handle.emit("progress", m));
        discover::plan(&PathBuf::from(folder), &PathBuf::from(case_folder), &report)
    })
    .await
}

/// Make the computers a plan names and start its runs.
#[tauri::command]
pub async fn plan_run(app: State<'_, App>, case_folder: String, plan: discover::Plan, tools: Vec<String>, mut plugins: Vec<String>, offline: bool) -> Answer<auto::Started> {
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
pub fn tool_list() -> Answer<Vec<Found>> {
    let tools = engine::inventory(&[]).map_err(|e| format!("{e:#}"))?;
    Ok(tools.into_iter().map(|(tool, count)| Found { id: tool.id, name: tool.name, count, optional: tool.optional }).collect())
}

#[tauri::command]
pub async fn scan(app: State<'_, App>, handle: AppHandle, evidence: String) -> Answer<Vec<Found>> {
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
pub async fn run(app: State<'_, App>, evidence: String, tools: Vec<String>) -> Answer<u64> {
    start_run(app, jobs::Task::Disk { evidence: evidence.into(), tools: Some(tools) }).await
}

/// Check the case's password hashes against a wordlist on this computer.
#[tauri::command]
pub async fn check_passwords(app: State<'_, App>, handle: AppHandle, wordlist: String) -> Answer<crack::Checked> {
    job(app, move |case, _| {
        let report = |m: &str| drop(handle.emit("progress", m));
        crack::check(case, &PathBuf::from(wordlist), &report)
    })
    .await
}

#[tauri::command]
pub fn memory_plugins() -> Answer<Vec<memory::Plugin>> {
    memory::plugins().map_err(|e| format!("{e:#}"))
}

/// The memory image and pagefile of the open case; empty when there are none.
#[tauri::command]
pub async fn case_memory(app: State<'_, App>) -> Answer<(String, String)> {
    with_case(app, |case| {
        let value = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).unwrap_or_default();
        Ok((value("memory"), value("memory_pagefile")))
    })
    .await
}

#[tauri::command]
pub async fn memory_run(app: State<'_, App>, image: String, pagefile: String, mut plugins: Vec<String>, offline: bool) -> Answer<u64> {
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
pub async fn case_pcap(app: State<'_, App>) -> Answer<(String, bool)> {
    with_case(app, |case| {
        let path = case.db.query_row("SELECT value FROM info WHERE key = 'pcap'", [], |r| r.get::<_, String>(0)).unwrap_or_default();
        Ok((path, zeek::imported(case)))
    })
    .await
}

#[tauri::command]
pub async fn pcap_run(app: State<'_, App>, path: String) -> Answer<u64> {
    start_run(app, jobs::Task::Capture { path: path.into() }).await
}

#[tauri::command]
pub async fn zeek_run(app: State<'_, App>, path: String) -> Answer<u64> {
    start_run(app, jobs::Task::Zeek { path: path.into() }).await
}

/// Dump from the memory image and set what came out aside as samples.
#[tauri::command]
pub async fn memory_dump(app: State<'_, App>, kind: String, value: String, offline: bool) -> Answer<Vec<String>> {
    job(app, move |case, viewer| {
        let made = memory::dump(case, &kind, &value, offline)?;
        for file in &made {
            samples::add(case, viewer, file, &format!("memory {kind} {value}"))?;
        }
        Ok(made)
    })
    .await
}

/// Read the whole case for URLs, domains, addresses and hashes. Returns how many were listed.
#[tauri::command]
pub async fn ioc_build(app: State<'_, App>, handle: AppHandle) -> Answer<usize> {
    job(app, move |case, _| ioc::build(case, &|m| drop(handle.emit("progress", m)))).await
}

/// Run the Sigma rules of a folder over the case's event logs.
#[tauri::command]
pub async fn sigma_run(app: State<'_, App>, handle: AppHandle, rules: String) -> Answer<sigma::Summary> {
    job(app, move |case, _| sigma::run(case, &PathBuf::from(rules), &|m| drop(handle.emit("progress", m)))).await
}

#[tauri::command]
pub async fn sigma_last(app: State<'_, App>) -> Answer<Option<sigma::Summary>> {
    with_case(app, sigma::last).await
}

/// Run YARA rules (empty: the bundled ones) over the evidence, the case's files and its memory image.
#[tauri::command]
pub async fn yara_run(app: State<'_, App>, handle: AppHandle, rules: String) -> Answer<yara::Summary> {
    job(app, move |case, _| yara::run(case, &PathBuf::from(rules), &|m| drop(handle.emit("progress", m)))).await
}

#[tauri::command]
pub async fn yara_last(app: State<'_, App>) -> Answer<Option<yara::Summary>> {
    with_case(app, yara::last).await
}
