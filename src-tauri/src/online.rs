//! Online checks and the keys they take. Nothing is sent but on the examiner's click.

use crate::app::{background, job, lock, with_case, with_own_case, Answer, App, OwnNames};
use artifacthub_core::anyhow::{bail, Context as _};
use artifacthub_core::{bazaar, computers, crack, gate, ioc, mhr, settings, stop, ti, virustotal, web};
use serde::Serialize;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};

/// The saved key of one online service: whether there is one, saving it, forgetting it.
macro_rules! key_commands {
    ($key:expr, $has:ident, $set:ident, $forget:ident) => {
        #[tauri::command]
        pub fn $has() -> bool {
            web::has_key($key)
        }

        #[tauri::command]
        pub fn $set(key: String) -> Answer<()> {
            web::save_key($key, &key).map_err(|e| format!("{e:#}"))
        }

        #[tauri::command]
        pub fn $forget() -> Answer<()> {
            web::forget_key($key).map_err(|e| format!("{e:#}"))
        }
    };
}

key_commands!(virustotal::KEY, vt_has_key, vt_set_key, vt_forget_key);
key_commands!(bazaar::KEY, mb_has_key, mb_set_key, mb_forget_key);
key_commands!(ti::Service::AbuseIpDb.key(), abuse_has_key, abuse_set_key, abuse_forget_key);

#[tauri::command]
pub async fn vt_pending(app: State<'_, App>) -> Answer<Vec<(String, String)>> {
    with_case(app, virustotal::pending).await
}

#[tauri::command]
pub async fn vt_check(app: State<'_, App>, sha256: String) -> Answer<virustotal::Report> {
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
pub async fn vt_file(app: State<'_, App>, path: String) -> Answer<(String, virustotal::Report)> {
    let sha256 = sha256_of(app.clone(), path).await?;
    let report = vt_check(app, sha256.clone()).await?;
    Ok((sha256, report))
}

/// The default browser opens VirusTotal's page for a hash. Only the hash is in the address.
#[tauri::command]
pub fn vt_open(sha256: String) -> Answer<()> {
    settings::ensure_online().map_err(|e| e.to_string())?;
    if sha256.len() != 64 || !sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("not a SHA-256".into());
    }
    let page = format!("https://www.virustotal.com/gui/file/{}", sha256.to_ascii_lowercase());
    Command::new("explorer.exe").arg(page).spawn().map(drop).map_err(|e| e.to_string())
}

#[tauri::command]
pub async fn vt_open_file(app: State<'_, App>, path: String) -> Answer<()> {
    // Before the file is read, which may take a while.
    settings::ensure_online().map_err(|e| e.to_string())?;
    let sha256 = sha256_of(app, path).await?;
    vt_open(sha256)
}

#[tauri::command]
pub async fn mb_file(app: State<'_, App>, path: String) -> Answer<(String, bazaar::Report)> {
    let sha256 = sha256_of(app, path).await?;
    let asked = sha256.clone();
    let report = background(move || bazaar::lookup(&asked)).await?;
    Ok((sha256, report))
}

#[tauri::command]
pub async fn mhr_file(app: State<'_, App>, path: String) -> Answer<(String, Option<mhr::Seen>)> {
    let sha1 = with_own_case(app, move |case, viewer| lock(viewer).sha1(case, &path)).await?;
    background(move || mhr::one(sha1)).await
}

/// Look the case's unknown NT hashes up on ntlm.pw; the screen asks before calling this.
#[tauri::command]
pub async fn lookup_passwords(app: State<'_, App>, handle: AppHandle) -> Answer<crack::Looked> {
    job(app, move |case, _| crack::lookup(case, &|m| drop(handle.emit("progress", m)))).await
}

// Reputation checks (core/src/ti.rs): nothing is sent but by `ti_ask`, which a click leads to.

/// The names of the open case, read anew when `fresh` or not read yet.
async fn own_names(app: State<'_, App>, fresh: bool) -> Answer<OwnNames> {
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
pub async fn ti_plan(app: State<'_, App>, items: Vec<ti::Item>, filter: Option<ioc::Filter>, services: Vec<ti::Service>, again: bool) -> Answer<ti::Plan> {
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
pub struct Asked {
    row: Option<ti::Row>,
    /// Why there is no answer.
    error: Option<String>,
    /// Asking this service again would fail the same way.
    give_up: bool,
}

/// One indicator, one service. `folder` is the case the plan was made for.
#[tauri::command]
pub async fn ti_ask(app: State<'_, App>, folder: String, kind: String, value: String, service: ti::Service, again: bool) -> Answer<Asked> {
    // Taken first: a "Stop" from here on ends this request before it is sent.
    let flag = lock(&app.ti_stop).clone();
    let (open, own) = own_names(app.clone(), false).await?;
    if open != Path::new(&folder) {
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
pub fn ti_stop(app: State<'_, App>) {
    let mut flag = lock(&app.ti_stop);
    flag.store(true, Ordering::SeqCst);
    // Later checks start afresh.
    *flag = Default::default();
}

/// The answers already in the case about each item. Nothing is sent.
#[tauri::command]
pub async fn ti_results(app: State<'_, App>, items: Vec<ti::Item>) -> Answer<Vec<Vec<ti::Row>>> {
    with_case(app, move |case| ti::results(case, &items)).await
}

/// The service's page about an indicator, in the examiner's browser. The same rules as for a
/// request, as the address tells the service what is looked at.
#[tauri::command]
pub async fn ti_open(app: State<'_, App>, service: ti::Service, kind: String, value: String) -> Answer<()> {
    settings::ensure_online().map_err(|e| e.to_string())?;
    let (_, own) = own_names(app, true).await?;
    let what = ti::sendable(&kind, &value, &own).map_err(|why| format!("not opened: {why}"))?;
    let page = ti::page_of(service, &what).ok_or("there is no page for this")?;
    Command::new("explorer.exe").arg(page).spawn().map(drop).map_err(|e| e.to_string())
}

/// A file's hash for an online check. No copy of the file is written for it.
async fn sha256_of(app: State<'_, App>, path: String) -> Answer<String> {
    with_own_case(app, move |case, viewer| lock(viewer).sha256(case, &path)).await
}
