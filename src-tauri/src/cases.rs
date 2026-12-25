//! The settings, the open case and its computers.

use crate::app::{across, background, job, lock, with_case, Answer, App};
use artifacthub_core::anyhow::{bail, Context as _};
use artifacthub_core::case::{self, Case};
use artifacthub_core::files::Viewer;
use artifacthub_core::{computers, engine, gate, opened, query, scripts, settings, toolmgr};
use serde::Serialize;
use std::path::PathBuf;
use tauri::{AppHandle, Emitter, State};

#[derive(serde::Serialize)]
pub struct AppSettings {
    offline: bool,
    /// The chosen folder for new cases; empty for the default.
    cases: String,
    cases_used: String,
    hashsets: String,
    rules: String,
}

#[tauri::command]
pub fn default_case_folder() -> String {
    // The first of NewCase, NewCase 2, ... that holds no case, so a new one is never mixed into an old one.
    let cases = settings::cases_folder();
    let free = (1..1000)
        .map(|n| cases.join(if n == 1 { "NewCase".to_string() } else { format!("NewCase {n}") }))
        .find(|folder| !Case::exists(folder));
    free.unwrap_or_else(|| cases.join("NewCase")).to_string_lossy().into_owned()
}

#[tauri::command]
pub fn get_settings() -> AppSettings {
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
pub fn save_settings(offline: bool, cases: String) -> Answer<AppSettings> {
    let cases = cases.trim().to_string();
    if !cases.is_empty() && !PathBuf::from(&cases).is_absolute() {
        return Err("choose a full folder path for new cases".into());
    }
    settings::save(&settings::Settings { offline, cases }).map_err(|e| format!("{e:#}"))?;
    Ok(get_settings())
}

#[tauri::command]
pub fn case_exists(folder: String) -> bool {
    Case::exists(&PathBuf::from(folder))
}

/// `create`: make a case when the folder holds none; Open does not, so a mistyped path is told.
#[tauri::command]
pub async fn open_case(app: State<'_, App>, folder: String, create: bool) -> Answer<String> {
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
            // An unfinished load stays marked: the Case screen tells of it.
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

/// The computers of the open case: itself, and those in its "computers" folder.
#[tauri::command]
pub async fn case_computers(app: State<'_, App>) -> Answer<Vec<computers::Computer>> {
    across(app, computers::list).await
}

/// Make a new computer in the open case and return its folder; the screen then opens it.
#[tauri::command]
pub async fn add_computer(app: State<'_, App>, name: String, evidence: String) -> Answer<String> {
    let _running = app.start()?;
    let evidence = (!evidence.trim().is_empty()).then(|| PathBuf::from(evidence.trim()));
    across(app, move |case| Ok(computers::add(&case.folder, &name, evidence.as_deref())?.to_string_lossy().into_owned())).await
}

#[tauri::command]
pub async fn search_computers(app: State<'_, App>, filter: query::Filter) -> Answer<Vec<computers::Hits>> {
    across(app, move |case| computers::search(case, &filter)).await
}

#[derive(Serialize)]
pub struct CaseState {
    details: case::Details,
    /// The last load did not finish, and nothing is loading now.
    incomplete: bool,
}

#[tauri::command]
pub async fn case_details(app: State<'_, App>) -> Answer<CaseState> {
    let board = app.board.clone();
    with_case(app, move |case| {
        let still = !board.busy(&case.folder, None) && gate::try_hold(&case.folder).is_some();
        Ok(CaseState { details: case::details(&case.folder), incomplete: still && gate::incomplete(&case.folder) })
    })
    .await
}

#[tauri::command]
pub async fn save_case_details(app: State<'_, App>, details: case::Details) -> Answer<()> {
    with_case(app, move |case| case::save_details(&case.folder, &details)).await
}

/// Go on with what a load that never finished left.
#[tauri::command]
pub async fn rebuild_timeline(app: State<'_, App>, handle: AppHandle) -> Answer<()> {
    job(app, move |case, _| engine::rebuild(case, &|m: &str| drop(handle.emit("progress", m)))).await
}
