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

#[derive(Debug, Clone, Serialize, Deserialize)]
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

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(default)]
pub struct Filter {
    pub text: String,
    pub rule: Option<Rule>,
    pub sort: String,
    pub descending: bool,
    /// Time range in UTC, either end optional.
    pub from: String,
    pub to: String,
    /// Leave out Windows' own files and the paths listed in `known`.
    pub hide_known: bool,
    pub known: Vec<String>,
}

impl Filter {
    fn ranged(&self) -> bool {
        !self.from.trim().is_empty() || !self.to.trim().is_empty()
    }
}

#[derive(Debug, Serialize)]
pub struct Page {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub total: i64,
    /// Columns a time range was applied to.
    pub time_columns: Vec<String>,
    /// Matching rows left out as known-good.
    pub hidden: i64,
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
    let mut list = columns(case, name)?;
    // Who did it is the first thing to read.
    if let Some(at) = list.iter().position(|c| c == "User") {
        list[..=at].rotate_right(1);
    }
    Ok(Source { from: quote(name), columns: list })
}

/// Columns whose values read as dates, judged from a sample.
fn time_columns(case: &Case, source: &Source) -> Result<Vec<String>> {
    let mut found = Vec::new();
    for column in &source.columns {
        let text = text_of(column);
        let sql = format!("SELECT count(try_cast(v AS TIMESTAMP)) FROM (SELECT {text} AS v FROM {} WHERE {text} <> '' LIMIT 50)", source.from);
        if case.db.query_row(&sql, [], |r| r.get::<_, i64>(0))? > 0 {
            found.push(column.clone());
        }
    }
    Ok(found)
}

/// Accept "YYYY-MM-DD[ HH:MM[:SS]]" and stretch an upper end to cover what was typed.
fn bound(value: &str, upper: bool) -> Result<String> {
    let value = value.trim().replace('T', " ");
    let digits: String = value.chars().map(|c| if c.is_ascii_digit() { '9' } else { c }).collect();
    Ok(match digits.as_str() {
        "9999-99-99" => format!("{value} {}", if upper { "23:59:59.999999" } else { "00:00:00" }),
        "9999-99-99 99:99" => format!("{value}:{}", if upper { "59.999999" } else { "00" }),
        "9999-99-99 99:99:99" => format!("{value}{}", if upper { ".999999" } else { "" }),
        d if d.starts_with("9999-99-99 99:99:99.") => value,
        _ => bail!("write times as 2020-04-12 or 2020-04-12 14:30"),
    })
}

fn text_of(column: &str) -> String {
    format!("coalesce(CAST({} AS VARCHAR), '')", quote(column))
}

/// SQL for one test of one column; pushes the bound values.
fn test(column: &str, op: &str, value: &str, values: &mut Vec<String>) -> Result<String> {
    let text = text_of(column);
    let lower = format!("lower({text})");
    let time = format!("try_cast({text} AS TIMESTAMP)");
    let number = format!("try_cast({text} AS DOUBLE)");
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
        "before" => { bind(&bound(value, false)?); format!("{time} < try_cast(? AS TIMESTAMP)") }
        "after" => { bind(&bound(value, true)?); format!("{time} > try_cast(? AS TIMESTAMP)") }
        "between" => {
            let Some((a, b)) = value.split_once('|') else { bail!("\"between\" needs two values separated by |") };
            bind(&bound(a, false)?);
            bind(&bound(b, true)?);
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
fn where_sql(source: &Source, filter: &Filter, times: &[String]) -> Result<(String, Vec<String>)> {
    let (mut clauses, mut values) = (Vec::new(), Vec::new());
    if filter.ranged() {
        let mut any = Vec::new();
        for column in times {
            let time = format!("try_cast({} AS TIMESTAMP)", text_of(column));
            let mut ends = Vec::new();
            for (value, sign, upper) in [(&filter.from, ">=", false), (&filter.to, "<=", true)] {
                if !value.trim().is_empty() {
                    ends.push(format!("{time} {sign} try_cast(? AS TIMESTAMP)"));
                    values.push(bound(value, upper)?);
                }
            }
            any.push(format!("({})", ends.join(" AND ")));
        }
        // A table without any time can not fall inside a range.
        clauses.push(if any.is_empty() { "false".to_string() } else { format!("({})", any.join(" OR ")) });
    }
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

struct Query {
    source: Source,
    clause: String,
    values: Vec<String>,
    time_columns: Vec<String>,
}

fn prepare(case: &Case, name: &str, filter: &Filter) -> Result<Query> {
    let source = source(case, name)?;
    let time_columns = match filter.ranged() {
        false => Vec::new(),
        true if name == "events" => vec!["ts_utc".to_string()],
        true => time_columns(case, &source)?,
    };
    let (mut clause, mut values) = where_sql(&source, filter, &time_columns)?;
    if filter.hide_known {
        if let Some(keep) = crate::known::keep(case, name, &source.columns, &filter.known, &mut values)? {
            clause = if clause.is_empty() { format!("WHERE {keep}") } else { format!("{clause} AND {keep}") };
        }
    }
    Ok(Query { source, clause, values, time_columns })
}

/// The first word or "contains" value of the filter: what a long text is shown around.
fn needle(filter: &Filter) -> String {
    fn condition(rule: &Rule) -> Option<&str> {
        match rule {
            Rule::Group { items, .. } => items.iter().find_map(condition),
            Rule::Condition { op, value, .. } => (op == "contains" && !value.is_empty()).then_some(value.as_str()),
        }
    }
    filter.text.split_whitespace().next().or_else(|| filter.rule.as_ref().and_then(condition)).unwrap_or("").to_string()
}

/// The SELECT behind both a page and an export, without LIMIT.
fn select(query: &Query, name: &str, filter: &Filter) -> String {
    let order = if query.source.columns.contains(&filter.sort) {
        let c = quote(&filter.sort);
        let way = if filter.descending { "DESC" } else { "ASC" };
        // Numbers and times stored as text still sort by value.
        format!("ORDER BY try_cast({} AS DOUBLE) {way} NULLS LAST, {c} {way} NULLS LAST", text_of(&filter.sort))
    } else if name == "events" {
        "ORDER BY ts_utc DESC, id DESC".into()
    } else {
        String::new()
    };
    let list: Vec<String> = query.source.columns.iter().map(|c| format!("CAST({} AS VARCHAR)", quote(c))).collect();
    format!("SELECT {} FROM {} {} {order}", list.join(", "), query.source.from, query.clause)
}

fn count(case: &Case, query: &Query) -> Result<i64> {
    let sql = format!("SELECT count(*) FROM {} {}", query.source.from, query.clause);
    Ok(case.db.query_row(&sql, params_from_iter(&query.values), |r| r.get(0))?)
}

pub fn page(case: &Case, name: &str, filter: &Filter, offset: i64, limit: i64) -> Result<Page> {
    let query = prepare(case, name, filter)?;
    let total = count(case, &query)?;
    let hidden = match filter.hide_known {
        true => count(case, &prepare(case, name, &Filter { hide_known: false, ..filter.clone() })?)? - total,
        false => 0,
    };
    let mut sql = format!("{} LIMIT {limit} OFFSET {offset}", select(&query, name, filter));
    let mut values = query.values.clone();
    if name == "content" {
        // A whole file per cell would make the page huge; show the part that matched.
        sql = sql.replacen(
            "CAST(\"text\" AS VARCHAR)",
            "substr(\"text\", greatest(1, strpos(lower(\"text\"), lower(?)) - 80), 400)",
            1,
        );
        values.insert(0, needle(filter));
    }
    let mut stmt = case.db.prepare(&sql)?;
    let width = query.source.columns.len();
    let rows = stmt.query_map(params_from_iter(&values), |r| (0..width).map(|i| r.get(i)).collect())?;
    let rows = rows.collect::<std::result::Result<_, _>>()?;
    Ok(Page { columns: query.source.columns, rows, total, time_columns: query.time_columns, hidden })
}

/// Write every row the filter matches to <case>/export; nothing is held in memory.
pub fn export(case: &Case, name: &str, filter: &Filter) -> Result<(std::path::PathBuf, u64)> {
    let query = prepare(case, name, filter)?;
    let dir = case.folder.join("export");
    std::fs::create_dir_all(&dir)?;
    let stamp: String = case.db.query_row("SELECT strftime(now()::TIMESTAMP, '%Y%m%d-%H%M%S')", [], |r| r.get(0))?;
    let path = dir.join(format!("{name}-{stamp}.csv"));
    let mut file = std::io::BufWriter::new(std::fs::File::create(&path)?);
    let mut line = |cells: &mut dyn Iterator<Item = &str>| {
        let text: Vec<String> = cells.map(csv_cell).collect();
        std::io::Write::write_all(&mut file, format!("{}\r\n", text.join(",")).as_bytes())
    };
    line(&mut query.source.columns.iter().map(String::as_str))?;
    let mut stmt = case.db.prepare(&select(&query, name, filter))?;
    let width = query.source.columns.len();
    let mut rows = stmt.query(params_from_iter(&query.values))?;
    let mut written = 0;
    while let Some(row) = rows.next()? {
        let cells = (0..width).map(|i| row.get::<_, Option<String>>(i)).collect::<std::result::Result<Vec<_>, _>>()?;
        line(&mut cells.iter().map(|c| c.as_deref().unwrap_or("")))?;
        written += 1;
    }
    std::io::Write::flush(&mut file)?;
    Ok((path, written))
}

/// The most frequent values of a column under the current filter.
pub fn facets(case: &Case, name: &str, column: &str, filter: &Filter) -> Result<Vec<(String, i64)>> {
    let query = prepare(case, name, filter)?;
    if !query.source.columns.iter().any(|c| c == column) {
        bail!("unknown column: {column}");
    }
    let sql = format!(
        "SELECT {} AS v, count(*) AS n FROM {} {} GROUP BY v ORDER BY n DESC, v LIMIT 200",
        text_of(column), query.source.from, query.clause
    );
    let mut stmt = case.db.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&query.values), |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// How many rows of every source match the words and the time range.
pub fn search(case: &Case, filter: &Filter) -> Result<Vec<(String, i64)>> {
    if filter.text.trim().is_empty() && !filter.ranged() {
        return Ok(Vec::new());
    }
    let mut hits = Vec::new();
    for name in ["events".to_string(), "files".to_string()].into_iter().chain(tool_tables(case)?) {
        let found = count(case, &prepare(case, &name, filter)?)?;
        if found > 0 {
            hits.push((name, found));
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
        let ranged = |from: &str, to: &str| {
            let filter = Filter { from: from.into(), to: to.into(), ..Filter::default() };
            page(&case, "demo_t", &filter, 0, 10).unwrap().total
        };
        assert_eq!(ranged("2020-04-01", "2020-04-01"), 1);
        assert_eq!(ranged("2020-04-01 10:00", ""), 2);
        assert_eq!(ranged("", "2020-04-01 09:59"), 0);
        assert!(bound("12/04/2020", false).is_err());
        let (path, rows) = export(&case, "demo_t", &Filter { from: "2020-05-01".into(), ..Filter::default() }).unwrap();
        assert_eq!((rows, std::fs::read_to_string(path).unwrap().lines().count()), (1, 2));
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
