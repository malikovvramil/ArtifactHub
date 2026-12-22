//! Read queries for the UI and the report. Column names are checked against the
//! table and every value is bound, so nothing typed by the user becomes SQL.
use crate::case::Case;
use crate::ingest::{columns, quote, tool_tables};
use anyhow::{bail, Result};
use duckdb::{params, params_from_iter};
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

const MAX_DEPTH: usize = 5;
/// Columns of the timeline, in screen order.
const EVENT_COLUMNS: [&str; 9] = ["id", "ts_utc", "artifact", "event_type", "description", "path", "user_name", "tag", "note"];

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum Rule {
    Group {
        /// true: any rule may match (OR); false: all must match (AND).
        any: bool,
        items: Vec<Rule>,
    },
    Condition {
        /// Empty means "any column".
        column: String,
        op: String,
        #[serde(default)]
        value: String,
    },
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub text: String,
    pub rule: Option<Rule>,
    pub sort: String,
    pub descending: bool,
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub total: i64,
}

struct Source {
    from: String,
    columns: Vec<String>,
}

/// "events" (with tags), "files", "jobs" or a tool table.
fn source(case: &Case, name: &str) -> Result<Source> {
    if name == "events" {
        return Ok(Source {
            from: "(SELECT e.*, t.tag, t.note FROM events e LEFT JOIN tags t ON t.event_id = e.id)".into(),
            columns: EVENT_COLUMNS.map(String::from).to_vec(),
        });
    }
    if name != "files" && name != "jobs" && !tool_tables(case)?.iter().any(|t| t == name) {
        bail!("unknown table");
    }
    Ok(Source { from: quote(name), columns: columns(case, name)? })
}

fn text_of(column: &str) -> String {
    format!("coalesce(CAST({} AS VARCHAR), '')", quote(column))
}

/// SQL for one test of one column; pushes the bound values.
fn test(column: &str, op: &str, value: &str, values: &mut Vec<String>) -> Result<String> {
    let text = text_of(column);
    let lower = format!("lower({text})");
    let time = format!("try_cast({} AS TIMESTAMP)", quote(column));
    let number = format!("try_cast({} AS DOUBLE)", quote(column));
    let mut bind = |v: &str| values.push(v.to_string());
    let sql = match op {
        "is" => { bind(value); format!("{lower} = lower(?)") }
        "contains" => { bind(value); format!("contains({lower}, lower(?))") }
        "starts with" => { bind(value); format!("starts_with({lower}, lower(?))") }
        "ends with" => { bind(value); format!("ends_with({lower}, lower(?))") }
        "is empty" => format!("{text} = ''"),
        "is one of" => {
            let parts: Vec<&str> = value.split('|').map(str::trim).filter(|p| !p.is_empty()).collect();
            if parts.is_empty() {
                bail!("\"is one of\" needs values separated by |");
            }
            parts.iter().for_each(|p| bind(p));
            format!("{lower} IN ({})", vec!["lower(?)"; parts.len()].join(", "))
        }
        "before" => { bind(value); format!("{time} < try_cast(? AS TIMESTAMP)") }
        "after" => { bind(value); format!("{time} > try_cast(? AS TIMESTAMP)") }
        "between" => {
            let Some((a, b)) = value.split_once('|') else { bail!("\"between\" needs two values separated by |") };
            bind(a.trim());
            bind(b.trim());
            format!("{time} BETWEEN try_cast(? AS TIMESTAMP) AND try_cast(? AS TIMESTAMP)")
        }
        "greater than" => { bind(value); format!("{number} > try_cast(? AS DOUBLE)") }
        "less than" => { bind(value); format!("{number} < try_cast(? AS DOUBLE)") }
        _ => {
            // "is not", "does not contain", ... are the negation of the positive test.
            let positive = match op {
                "is not" => "is",
                "does not contain" => "contains",
                "does not start with" => "starts with",
                "does not end with" => "ends with",
                "is not empty" => "is empty",
                "is not one of" => "is one of",
                _ => bail!("unknown operator: {op}"),
            };
            return Ok(format!("NOT coalesce({}, false)", test(column, positive, value, values)?));
        }
    };
    Ok(sql)
}

fn rule_sql(rule: &Rule, columns: &[String], values: &mut Vec<String>, depth: usize) -> Result<Option<String>> {
    match rule {
        Rule::Group { any, items } => {
            if depth >= MAX_DEPTH {
                bail!("filter groups are nested too deeply");
            }
            let mut parts = Vec::new();
            for item in items {
                parts.extend(rule_sql(item, columns, values, depth + 1)?);
            }
            let joiner = if *any { " OR " } else { " AND " };
            Ok((!parts.is_empty()).then(|| format!("({})", parts.join(joiner))))
        }
        Rule::Condition { column, op, value } => {
            // A row without a value yet is ignored while the user is still typing.
            if value.is_empty() && !op.ends_with("empty") {
                return Ok(None);
            }
            if column.is_empty() {
                // "any column": negative tests must hold for every column.
                let negative = op.contains("not");
                let parts = columns.iter().map(|c| test(c, op, value, values)).collect::<Result<Vec<_>>>()?;
                return Ok(Some(format!("({})", parts.join(if negative { " AND " } else { " OR " }))));
            }
            if !columns.contains(column) {
                bail!("unknown column: {column}");
            }
            Ok(Some(test(column, op, value, values)?))
        }
    }
}

/// WHERE clause and its values. Search words are ANDed, each in any column.
fn where_sql(source: &Source, filter: &Filter) -> Result<(String, Vec<String>)> {
    let (mut clauses, mut values) = (Vec::new(), Vec::new());
    for word in filter.text.split_whitespace() {
        let any = source.columns.iter().map(|c| test(c, "contains", word, &mut values)).collect::<Result<Vec<_>>>()?;
        clauses.push(format!("({})", any.join(" OR ")));
    }
    if let Some(rule) = &filter.rule {
        clauses.extend(rule_sql(rule, &source.columns, &mut values, 0)?);
    }
    let sql = if clauses.is_empty() { String::new() } else { format!("WHERE {}", clauses.join(" AND ")) };
    Ok((sql, values))
}

pub fn page(case: &Case, name: &str, filter: &Filter, offset: i64, limit: i64) -> Result<Page> {
    let source = source(case, name)?;
    let (clause, values) = where_sql(&source, filter)?;
    let from = &source.from;
    let total = case.db.query_row(&format!("SELECT count(*) FROM {from} {clause}"), params_from_iter(&values), |r| r.get(0))?;
    let order = if source.columns.contains(&filter.sort) {
        let c = quote(&filter.sort);
        let way = if filter.descending { "DESC" } else { "ASC" };
        // Numbers and times stored as text still sort by value.
        format!("ORDER BY try_cast({c} AS DOUBLE) {way} NULLS LAST, {c} {way} NULLS LAST")
    } else if name == "events" {
        "ORDER BY ts_utc DESC, id DESC".into()
    } else {
        String::new()
    };
    let list: Vec<String> = source.columns.iter().map(|c| format!("CAST({} AS VARCHAR)", quote(c))).collect();
    let sql = format!("SELECT {} FROM {from} {clause} {order} LIMIT {limit} OFFSET {offset}", list.join(", "));
    let mut stmt = case.db.prepare(&sql)?;
    let width = list.len();
    let rows = stmt.query_map(params_from_iter(&values), |r| (0..width).map(|i| r.get(i)).collect())?;
    Ok(Page { columns: source.columns.clone(), rows: rows.collect::<std::result::Result<_, _>>()?, total })
}

/// The most frequent values of a column under the current filter.
pub fn facets(case: &Case, name: &str, column: &str, filter: &Filter) -> Result<Vec<(String, i64)>> {
    let source = source(case, name)?;
    if !source.columns.iter().any(|c| c == column) {
        bail!("unknown column: {column}");
    }
    let (clause, values) = where_sql(&source, filter)?;
    let sql = format!(
        "SELECT {} AS v, count(*) AS n FROM {} {clause} GROUP BY v ORDER BY n DESC, v LIMIT 200",
        text_of(column), source.from
    );
    let mut stmt = case.db.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&values), |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// How many rows of every source contain all the words.
pub fn search(case: &Case, text: &str) -> Result<Vec<(String, i64)>> {
    if text.trim().is_empty() {
        return Ok(Vec::new());
    }
    let filter = Filter { text: text.to_string(), ..Filter::default() };
    let mut hits = Vec::new();
    for name in ["events".to_string(), "files".to_string()].into_iter().chain(tool_tables(case)?) {
        let source = source(case, &name)?;
        let (clause, values) = where_sql(&source, &filter)?;
        let count: i64 = case.db.query_row(&format!("SELECT count(*) FROM {} {clause}", source.from), params_from_iter(&values), |r| r.get(0))?;
        if count > 0 {
            hits.push((name, count));
        }
    }
    Ok(hits)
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

fn html(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn csv_cell(text: &str) -> String {
    // A leading = + - @ would run as a formula in a spreadsheet.
    let guard = if text.starts_with(['=', '+', '-', '@', '\t', '\r']) { "'" } else { "" };
    format!("\"{guard}{}\"", text.replace('"', "\"\""))
}

/// Write report.html and findings.csv for the tagged events, oldest first.
pub fn report(case: &Case) -> Result<std::path::PathBuf> {
    let tagged = Filter {
        rule: Some(Rule::Group {
            any: true,
            items: ["tag", "note"]
                .map(|c| Rule::Condition { column: c.into(), op: "is not empty".into(), value: String::new() })
                .to_vec(),
        }),
        sort: "ts_utc".into(),
        ..Filter::default()
    };
    let findings = page(case, "events", &tagged, 0, 100_000)?;
    let jobs = page(case, "jobs", &Filter::default(), 0, 1000)?;
    let dir = case.folder.join("report");
    std::fs::create_dir_all(&dir)?;
    let mut out = String::from(
        "<!doctype html><meta charset=\"utf-8\"><title>ArtifactHub report</title><style>body{font:14px Segoe UI,sans-serif;margin:32px}\
         table{border-collapse:collapse;margin-bottom:32px}td,th{border:1px solid #999;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}</style>");
    let evidence: String = case.db.query_row("SELECT value FROM info WHERE key = 'evidence'", [], |r| r.get(0)).unwrap_or_default();
    write!(out, "<h1>Findings</h1><p>Evidence: {}<br>All times are UTC. {} tagged events.</p>", html(&evidence), findings.total)?;
    for (title, data) in [("Tagged events", &findings), ("Tool runs", &jobs)] {
        write!(out, "<h2>{title}</h2><table><tr>")?;
        for c in &data.columns {
            write!(out, "<th>{}</th>", html(c))?;
        }
        for row in &data.rows {
            out.push_str("</tr><tr>");
            for cell in row {
                write!(out, "<td>{}</td>", html(cell.as_deref().unwrap_or("")))?;
            }
        }
        out.push_str("</tr></table>");
    }
    std::fs::write(dir.join("report.html"), out)?;
    let line = |cells: Vec<&str>| cells.into_iter().map(csv_cell).collect::<Vec<_>>().join(",") + "\r\n";
    let mut csv = line(findings.columns.iter().map(String::as_str).collect());
    for row in &findings.rows {
        csv.push_str(&line(row.iter().map(|c| c.as_deref().unwrap_or("")).collect()));
    }
    std::fs::write(dir.join("findings.csv"), csv)?;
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

    fn sample() -> (Case, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ah-test-{}-{:?}", std::process::id(), std::thread::current().id()));
        let case = Case::open(&dir).unwrap();
        case.db.execute_batch(
            "CREATE TABLE demo_t(name VARCHAR, size VARCHAR, seen VARCHAR);
             INSERT INTO demo_t VALUES ('Tor.exe','10','2020-04-01 10:00:00'), ('calc.exe','9','2020-05-01 10:00:00'), (NULL,'100',NULL);",
        ).unwrap();
        (case, dir)
    }

    fn count(case: &Case, column: &str, op: &str, value: &str) -> i64 {
        let rule = Rule::Condition { column: column.into(), op: op.into(), value: value.into() };
        page(case, "demo_t", &Filter { rule: Some(rule), ..Filter::default() }, 0, 10).unwrap().total
    }

    #[test]
    fn operators_behave_like_their_names() {
        let (case, dir) = sample();
        assert_eq!(count(&case, "name", "is", "tor.EXE"), 1);
        assert_eq!(count(&case, "name", "is not", "tor.exe"), 2);
        assert_eq!(count(&case, "name", "does not contain", "calc"), 2);
        assert_eq!(count(&case, "name", "ends with", ".exe"), 2);
        assert_eq!(count(&case, "name", "is empty", ""), 1);
        assert_eq!(count(&case, "name", "is one of", "calc.exe | tor.exe"), 2);
        assert_eq!(count(&case, "size", "greater than", "9"), 2);
        assert_eq!(count(&case, "seen", "between", "2020-04-01|2020-04-30"), 1);
        assert_eq!(count(&case, "", "contains", "calc"), 1);
        assert_eq!(count(&case, "name", "is", "' OR 1=1 --"), 0);
        let sorted = page(&case, "demo_t", &Filter { sort: "size".into(), ..Filter::default() }, 0, 10).unwrap();
        assert_eq!(sorted.rows[0][1].as_deref(), Some("9"));
        assert!(facets(&case, "demo_t", "nope", &Filter::default()).is_err());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
