//! Writing the tables as CSV files and putting them in the case. zeek.rs publishes through here too.
use super::tools;
use crate::case::Case;
use crate::defs::Tool;
use crate::engine::{record, Progress};
use crate::ingest::{self, quote, tool_tables};
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

/// The longest value kept in a cell; a URL or TXT record can be made any length.
pub(super) const LONGEST: usize = 4000;

/// One value of the CSV. Control characters are spaces, so nothing from a packet can add a line.
pub(super) fn cell(text: &str) -> String {
    let mut chars = text.chars();
    let mut clean: String = chars.by_ref().take(LONGEST).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if chars.next().is_some() {
        clean.push_str("\u{2026} (cut)");
    }
    format!("\"{}\"", clean.replace('"', "\"\""))
}

fn write_csv(path: &Path, columns: &[&str], rows: &[Vec<String>]) -> Result<()> {
    let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
    let line = |cells: Vec<String>| cells.join(",") + "\r\n";
    out.write_all(line(columns.iter().map(|c| cell(c)).collect()).as_bytes())?;
    for row in rows {
        out.write_all(line(row.iter().map(|v| cell(v)).collect()).as_bytes())?;
    }
    out.flush()?;
    Ok(())
}

/// Put what was read into the case in place of an earlier capture.
fn load(case: &Case, written: &[(&str, PathBuf)], job_of: impl FnOnce(&Case) -> Result<String>) -> Result<()> {
    ingest::clear_events(case)?;
    // All or nothing: a failure part way (a full disk, say) leaves the earlier capture's tables.
    case.db.execute_batch("BEGIN")?;
    let done = replace(case, written, job_of);
    case.db.execute_batch(if done.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
    done
}

fn replace(case: &Case, written: &[(&str, PathBuf)], job_of: impl FnOnce(&Case) -> Result<String>) -> Result<()> {
    for table in tool_tables(case)?.iter().filter(|t| t.starts_with("pcap_")) {
        case.db.execute_batch(&format!("DROP TABLE IF EXISTS {}", quote(table)))?;
    }
    case.db.execute_batch("DELETE FROM outputs WHERE job_id IN (SELECT id FROM jobs WHERE tool = 'pcap'); DELETE FROM jobs WHERE tool = 'pcap';")?;
    let job = job_of(case)?;
    let tools: BTreeMap<String, Tool> = tools()?.into_iter().map(|t| (t.id.clone(), t)).collect();
    for (id, csv) in written {
        let tool = tools.get(*id).with_context(|| format!("no definition for {id}"))?;
        ingest::load_csv(case, &job, tool, csv, None).with_context(|| format!("could not load {}", csv.display()))?;
        // A capture does not say who.
        case.db.execute_batch(&format!("ALTER TABLE {} DROP COLUMN \"User\"", quote(id)))?;
    }
    Ok(())
}

/// One table of network traffic: its id in pcap.yaml, the column names and the rows.
pub(crate) type Table = (&'static str, Vec<&'static str>, Vec<Vec<String>>);

/// The folder a new set of network tables is written to, beside that of the earlier one, whose
/// files stay until the new one is loaded.
pub(crate) fn prepare(case: &Case) -> Result<PathBuf> {
    let out = case.folder.join("output").join("pcap");
    let fresh = out.with_extension("new");
    for folder in [&fresh, &out.with_extension("old")] {
        if folder.exists() {
            std::fs::remove_dir_all(folder)?;
        }
    }
    std::fs::create_dir_all(&fresh)?;
    Ok(fresh)
}

/// What a set of network tables came from, for the record of the run.
pub(crate) struct Source {
    pub file: PathBuf,
    pub exe_sha256: String,
    pub command: String,
    /// The reader's exit code, and whether something went wrong part way.
    pub code: i32,
    pub failed: bool,
    pub started: String,
}

/// Write the tables into the folder `prepare` made and put them in the case in place of earlier
/// network tables, with their events in the timeline. A failure leaves the earlier ones.
pub(crate) fn publish(case: &Case, tables: Vec<Table>, source: Source, progress: Progress) -> Result<()> {
    let _loading = crate::gate::load(&case.folder, progress)?;
    let out = case.folder.join("output").join("pcap");
    let (fresh, earlier) = (out.with_extension("new"), out.with_extension("old"));
    let mut written = Vec::new();
    for (id, columns, rows) in tables {
        if rows.is_empty() {
            continue;
        }
        let name = format!("{id}.csv");
        write_csv(&fresh.join(&name), &columns, &rows)?;
        written.push((id, out.join(name)));
    }
    let log = out.join("tool.log").to_string_lossy().into_owned();
    let status = if source.failed { "failed" } else { "ok" };
    if out.exists() {
        std::fs::rename(&out, &earlier).context("the earlier run's files are in use")?;
    }
    let loaded = std::fs::rename(&fresh, &out).map_err(anyhow::Error::from).and_then(|()| {
        load(case, &written, |case| {
            // In place of the earlier one's; a capture's hashes are noted once this is loaded.
            case.note_input("capture", &source.file, None, "the SHA-256 of each log read is in the pcap_info table")?;
            let tool = Tool { id: "pcap".into(), name: "Network capture".into(), ..tools()?.remove(0) };
            record(case, &tool, &source.exe_sha256, &source.command, status, Some(source.code), &source.started, &log)
        })
    });
    if let Err(e) = loaded {
        if earlier.exists() {
            let _ = std::fs::remove_dir_all(&out);
            let _ = std::fs::rename(&earlier, &out);
        }
        ingest::build_events(case, &crate::engine::all_tools()?)?;
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(&earlier);
    case.set("pcap", &source.file.to_string_lossy())?;
    progress("Building timeline");
    ingest::build_events(case, &crate::engine::all_tools()?)?;
    progress("Comparing addresses with memory and the event logs");
    crate::links::build(case)?;
    Ok(())
}
