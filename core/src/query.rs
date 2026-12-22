//! Read queries for the UI and the report. All values are bound, never concatenated.
use crate::case::Case;
use crate::ingest::{columns, quote, tool_tables};
use anyhow::{bail, Result};
use duckdb::{params, params_from_iter};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub text: String,
    pub artifact: String,
    pub from: String,
    pub to: String,
    pub tagged: bool,
    /// The screen shows newest first; the report reads in time order.
    pub oldest_first: bool,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub total: i64,
}

fn select(case: &Case, from: &str, names: &[&str], exprs: &[String], filter: &str, order: &str, values: &[String], offset: i64, limit: i64) -> Result<Page> {
    let total = case.db.query_row(&format!("SELECT count(*) FROM {from} {filter}"), params_from_iter(values), |r| r.get(0))?;
    let list: Vec<String> = exprs.iter().map(|e| format!("CAST({e} AS VARCHAR)")).collect();
    let sql = format!("SELECT {} FROM {from} {filter} {order} LIMIT {limit} OFFSET {offset}", list.join(", "));
    let mut stmt = case.db.prepare(&sql)?;
    let width = exprs.len();
    let rows = stmt.query_map(params_from_iter(values), |r| (0..width).map(|i| r.get(i)).collect())?;
    Ok(Page {
        columns: names.iter().map(|s| s.to_string()).collect(),
        rows: rows.collect::<std::result::Result<_, _>>()?,
        total,
    })
}

/// Words are ANDed; each must appear in one of the columns.
fn words(text: &str, cols: &[String], clauses: &mut Vec<String>, values: &mut Vec<String>) {
    for word in text.split_whitespace() {
        let any: Vec<String> = cols.iter().map(|c| format!("contains(lower(coalesce({c}, '')), lower(?))")).collect();
        clauses.push(format!("({})", any.join(" OR ")));
        values.extend(std::iter::repeat_n(word.to_string(), cols.len()));
    }
}

fn filter_sql(clauses: &[String]) -> String {
    if clauses.is_empty() { String::new() } else { format!("WHERE {}", clauses.join(" AND ")) }
}

pub fn timeline(case: &Case, f: &Filter, offset: i64, limit: i64) -> Result<Page> {
    let (mut clauses, mut values) = (Vec::new(), Vec::new());
    let cols: Vec<String> = ["e.event_type", "e.path", "e.description", "e.user_name"].map(String::from).to_vec();
    words(&f.text, &cols, &mut clauses, &mut values);
    if !f.artifact.is_empty() {
        clauses.push("e.artifact = ?".into());
        values.push(f.artifact.clone());
    }
    for (value, op) in [(&f.from, ">="), (&f.to, "<=")] {
        if !value.trim().is_empty() {
            clauses.push(format!("e.ts_utc {op} try_cast(? AS TIMESTAMP)"));
            values.push(value.trim().to_string());
        }
    }
    if f.tagged {
        clauses.push("t.event_id IS NOT NULL".into());
    }
    let names = ["id", "ts_utc", "artifact", "event_type", "description", "path", "user_name", "tag", "note"];
    let exprs: Vec<String> = names
        .iter()
        .map(|n| if matches!(*n, "tag" | "note") { format!("t.{n}") } else { format!("e.{n}") })
        .collect();
    let order = if f.oldest_first { "ORDER BY e.ts_utc, e.id" } else { "ORDER BY e.ts_utc DESC, e.id DESC" };
    select(case, "events e LEFT JOIN tags t ON t.event_id = e.id", &names, &exprs, &filter_sql(&clauses),
           order, &values, offset, limit)
}

/// The original CSV row behind an event.
pub fn raw_row(case: &Case, event: i64) -> Result<Vec<(String, Option<String>)>> {
    let (table, row): (String, i64) = case.db.query_row(
        "SELECT source_table, source_row FROM events WHERE id = ?", params![event], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let cols = columns(case, &table)?;
    let list: Vec<String> = cols.iter().map(|c| quote(c)).collect();
    let sql = format!("SELECT {} FROM {} WHERE rowid = ?", list.join(", "), quote(&table));
    let values: Vec<Option<String>> =
        case.db.query_row(&sql, params![row], |r| (0..cols.len()).map(|i| r.get(i)).collect())?;
    Ok(cols.into_iter().zip(values).collect())
}

pub fn set_tag(case: &Case, event: i64, tag: &str, note: &str) -> Result<()> {
    case.db.execute("DELETE FROM tags WHERE event_id = ?", params![event])?;
    if !tag.is_empty() || !note.is_empty() {
        case.db.execute("INSERT INTO tags VALUES (?, ?, ?, now()::TIMESTAMP)", params![event, tag, note])?;
    }
    Ok(())
}

pub fn tables(case: &Case) -> Result<Vec<(String, i64)>> {
    tool_tables(case)?
        .into_iter()
        .map(|t| {
            let count = case.db.query_row(&format!("SELECT count(*) FROM {}", quote(&t)), [], |r| r.get(0))?;
            Ok((t, count))
        })
        .collect()
}

/// Rows of one tool table, or of the evidence file list ("files").
pub fn table(case: &Case, name: &str, text: &str, offset: i64, limit: i64) -> Result<Page> {
    if name != "files" && name != "jobs" && !tool_tables(case)?.iter().any(|t| t == name) {
        bail!("unknown table");
    }
    let cols = columns(case, name)?;
    let exprs: Vec<String> = cols.iter().map(|c| quote(c)).collect();
    let as_text: Vec<String> = exprs.iter().map(|c| format!("CAST({c} AS VARCHAR)")).collect();
    let (mut clauses, mut values) = (Vec::new(), Vec::new());
    words(text, &as_text, &mut clauses, &mut values);
    let names: Vec<&str> = cols.iter().map(String::as_str).collect();
    select(case, &quote(name), &names, &exprs, &filter_sql(&clauses), "", &values, offset, limit)
}

pub fn artifacts(case: &Case) -> Result<Vec<String>> {
    let mut stmt = case.db.prepare("SELECT DISTINCT artifact FROM events ORDER BY 1")?;
    let rows = stmt.query_map([], |r| r.get(0))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

fn html(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn csv_cell(text: &str) -> String {
    // A leading = + - @ would run as a formula in a spreadsheet.
    let guard = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{}\"", text.replace('"', "\"\""))
}

/// Write report.html and findings.csv for the tagged events.
pub fn report(case: &Case) -> Result<std::path::PathBuf> {
    let findings = timeline(case, &Filter { tagged: true, oldest_first: true, ..Filter::default() }, 0, 100_000)?;
    let jobs = table(case, "jobs", "", 0, 1000)?;
    let dir = case.folder.join("report");
    std::fs::create_dir_all(&dir)?;
    let mut page = String::from(
        "<!doctype html><meta charset=\"utf-8\"><title>ArtifactHub report</title><style>body{font:14px Segoe UI,sans-serif;margin:32px}\
         table{border-collapse:collapse;margin-bottom:32px}td,th{border:1px solid #999;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}</style>");
    let evidence: String = case.db.query_row("SELECT value FROM info WHERE key = 'evidence'", [], |r| r.get(0)).unwrap_or_default();
    write!(page, "<h1>Findings</h1><p>Evidence: {}<br>All times are UTC. {} tagged events.</p>", html(&evidence), findings.total)?;
    for (title, data) in [("Tagged events", &findings), ("Tool runs", &jobs)] {
        write!(page, "<h2>{title}</h2><table><tr>")?;
        for c in &data.columns {
            write!(page, "<th>{}</th>", html(c))?;
        }
        for row in &data.rows {
            page.push_str("</tr><tr>");
            for cell in row {
                write!(page, "<td>{}</td>", html(cell.as_deref().unwrap_or("")))?;
            }
        }
        page.push_str("</tr></table>");
    }
    std::fs::write(dir.join("report.html"), page)?;
    let line = |cells: Vec<&str>| cells.into_iter().map(csv_cell).collect::<Vec<_>>().join(",") + "\r\n";
    let mut out = line(findings.columns.iter().map(String::as_str).collect());
    for row in &findings.rows {
        out.push_str(&line(row.iter().map(|c| c.as_deref().unwrap_or("")).collect()));
    }
    std::fs::write(dir.join("findings.csv"), out)?;
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formulas_and_markup_are_neutralised() {
        assert_eq!(csv_cell("=1+1"), "\"'=1+1\"");
        assert_eq!(html("<b>&"), "&lt;b&gt;&amp;");
    }

    #[test]
    fn evidence_names_cannot_escape() {
        let path = crate::evidence::safe_relpath("../..\\Windows/CON.txt/a:b");
        assert_eq!(path, std::path::PathBuf::from("Windows").join("_CON.txt").join("a_b"));
    }

    #[test]
    fn definitions_load() {
        assert!(crate::defs::load_all().unwrap().len() >= 14);
    }
}
