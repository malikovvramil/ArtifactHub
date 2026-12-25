#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod cases;
mod exports;
mod online;
mod queries;
mod runs;
mod viewer;

use app::App;
use tauri::{Emitter, Manager};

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
            cases::default_case_folder, cases::case_exists, cases::open_case, cases::case_details, cases::save_case_details, cases::rebuild_timeline,
            cases::case_computers, cases::add_computer, cases::search_computers, cases::get_settings, cases::save_settings,
            runs::add_files, runs::cancel, runs::scan, runs::run, runs::memory_plugins, runs::case_memory, runs::memory_run, runs::memory_dump,
            runs::case_pcap, runs::pcap_run, runs::zeek_run, runs::ioc_build, runs::sigma_run, runs::sigma_last, runs::yara_run, runs::yara_last,
            runs::check_passwords, runs::jobs_list, runs::job_cancel, runs::job_dismiss, runs::plan_folder, runs::plan_run, runs::tool_list,
            queries::pcap_follow, queries::page, queries::facets, queries::search, queries::profile, queries::programs, queries::raw_row,
            queries::script_text, queries::set_tag, queries::timeline_overview, queries::case_clock, queries::tables, queries::ioc_page,
            viewer::samples_list, viewer::sample_add, viewer::sample_remove, viewer::samples_collect, viewer::gui_tools, viewer::open_tool,
            viewer::file_info, viewer::file_bytes, viewer::file_text, viewer::sqlite_tables, viewer::sqlite_rows, viewer::save_copy,
            viewer::registry_key, viewer::registry_find, viewer::file_document, viewer::file_details, viewer::file_strings, viewer::archive_list,
            viewer::archive_open, viewer::file_inspect, viewer::file_carve,
            online::vt_has_key, online::vt_set_key, online::vt_forget_key, online::vt_pending, online::vt_check, online::vt_file, online::vt_open,
            online::vt_open_file, online::mb_has_key, online::mb_set_key, online::mb_forget_key, online::mb_file, online::mhr_file,
            online::lookup_passwords, online::abuse_has_key, online::abuse_set_key, online::abuse_forget_key, online::ti_plan, online::ti_ask,
            online::ti_stop, online::ti_results, online::ti_open,
            exports::samples_export, exports::samples_folder, exports::export, exports::report, exports::ioc_export
        ])
        .run(tauri::generate_context!())
        .expect("error while running ArtifactHub");
}
