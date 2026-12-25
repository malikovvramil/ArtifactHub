//! What the screens read from the case, and the tags set on its events.

use crate::app::{across, steady_timeline, with_case, with_own_case, Answer, App};
use artifacthub_core::anyhow::{self, bail};
use artifacthub_core::case::Case;
use artifacthub_core::{clock, computers, correlate, ioc, query, scripts, traffic};
use std::path::PathBuf;
use tauri::State;

fn tag_event(case: &Case, event: i64, tag: &str, note: &str) -> anyhow::Result<()> {
    let _steady = steady_timeline(case)?;
    // Ids are never used again: one that is gone was read before the timeline was built anew.
    let there: i64 = case.db.query_row("SELECT count(*) FROM events WHERE id = ?", [event], |r| r.get(0))?;
    if there == 0 {
        bail!("the timeline has changed since this row was read: reload it and tag the event again");
    }
    query::set_tag(case, event, tag, note)
}

/// `name` "all_events" is the timeline of every computer in the case, here and below.
#[tauri::command]
pub async fn page(app: State<'_, App>, name: String, filter: query::Filter, offset: i64, limit: i64) -> Answer<query::Page> {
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
pub async fn case_clock(app: State<'_, App>) -> Answer<clock::Clock> {
    with_case(app, clock::report).await
}

/// The number of events, and the counts of the strip's slices.
type Overview = (i64, Vec<(i64, String, String, String)>);

#[tauri::command]
pub async fn timeline_overview(app: State<'_, App>, filter: query::Filter, slices: i64, all: bool) -> Answer<Overview> {
    let slices = slices.clamp(1, 2000);
    if all {
        return across(app, move |case| query::overview_of(&computers::combine(case)?.case, computers::ALL, &filter, slices)).await;
    }
    with_case(app, move |case| query::overview(case, &filter, slices)).await
}

#[tauri::command]
pub async fn facets(app: State<'_, App>, name: String, column: String, filter: query::Filter, find: String, rarest: bool) -> Answer<Vec<(String, i64)>> {
    if name == computers::ALL {
        return across(app, move |case| query::facets_found(&computers::combine(case)?.case, &name, &column, &filter, &find, rarest)).await;
    }
    with_case(app, move |case| query::facets_found(case, &name, &column, &filter, &find, rarest)).await
}

#[tauri::command]
pub async fn search(app: State<'_, App>, filter: query::Filter) -> Answer<Vec<(String, i64)>> {
    with_case(app, move |case| query::search(case, &filter)).await
}

#[tauri::command]
pub async fn profile(app: State<'_, App>, kind: String, value: String) -> Answer<correlate::Profile> {
    with_case(app, move |case| correlate::profile(case, &kind, &value)).await
}

#[tauri::command]
pub async fn programs(app: State<'_, App>) -> Answer<Vec<correlate::Program>> {
    with_case(app, correlate::programs).await
}

/// `folder`: the computer of the case the event is from, when not the open one.
#[tauri::command]
pub async fn raw_row(app: State<'_, App>, event: i64, folder: Option<String>) -> Answer<Vec<(String, Option<String>)>> {
    if let Some(folder) = folder {
        return across(app, move |open| computers::on(open, &PathBuf::from(folder), false, |case| query::raw_row(case, event))).await;
    }
    with_case(app, move |case| query::raw_row(case, event)).await
}

/// The whole text of one PowerShell script; the table's pages carry only a piece of it.
#[tauri::command]
pub async fn script_text(app: State<'_, App>, block: String, process: String, computer: String) -> Answer<String> {
    with_case(app, move |case| scripts::text(case, &block, &process, &computer)).await
}

/// A tag stays with the computer its event is from.
#[tauri::command]
pub async fn set_tag(app: State<'_, App>, event: i64, tag: String, note: String, folder: Option<String>) -> Answer<()> {
    if let Some(folder) = folder {
        return across(app, move |open| {
            computers::on(open, &PathBuf::from(folder), true, |case| tag_event(case, event, &tag, &note))
        })
        .await;
    }
    with_case(app, move |case| tag_event(case, event, &tag, &note)).await
}

#[tauri::command]
pub async fn ioc_page(app: State<'_, App>, filter: ioc::Filter, offset: i64, limit: i64) -> Answer<ioc::Page> {
    with_case(app, move |case| ioc::page(case, &filter, offset.max(0), limit.clamp(1, 5000))).await
}

#[tauri::command]
pub async fn tables(app: State<'_, App>) -> Answer<Vec<(String, i64)>> {
    with_case(app, query::tables).await
}

/// One conversation of the case's capture, followed from end to end.
#[tauri::command]
pub async fn pcap_follow(app: State<'_, App>, protocol: String, number: u32) -> Answer<traffic::Stream> {
    with_own_case(app, move |case, _| traffic::follow(case, &protocol, number)).await
}
