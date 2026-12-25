//! What is written out of the case: tables, indicators, the report and sample ZIPs.

use crate::app::{across, job, steady_timeline, with_case, Answer, App};
use artifacthub_core::anyhow::bail;
use artifacthub_core::{computers, ioc, query, samples};
use std::process::Command;
use tauri::State;

#[tauri::command]
pub async fn export(app: State<'_, App>, name: String, filter: query::Filter) -> Answer<(String, u64)> {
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
pub async fn ioc_export(app: State<'_, App>, filter: ioc::Filter) -> Answer<(String, u64)> {
    with_case(app, move |case| {
        let (path, rows) = ioc::export(case, &filter)?;
        Ok((path.to_string_lossy().into_owned(), rows))
    })
    .await
}

#[tauri::command]
pub async fn report(app: State<'_, App>) -> Answer<String> {
    with_case(app, |case| {
        let _steady = steady_timeline(case)?;
        Ok(query::report(case)?.to_string_lossy().into_owned())
    })
    .await
}

#[tauri::command]
pub async fn samples_export(app: State<'_, App>) -> Answer<samples::Zipped> {
    job(app, samples::export).await
}

/// Show the folder the ZIPs are written to.
#[tauri::command]
pub async fn samples_folder(app: State<'_, App>) -> Answer<()> {
    with_case(app, |case| {
        let folder = case.folder.join("samples");
        std::fs::create_dir_all(&folder)?;
        Command::new("explorer.exe").arg(std::path::absolute(folder)?).spawn()?;
        Ok(())
    })
    .await
}
