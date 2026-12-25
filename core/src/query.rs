//! Read queries for the UI and the report. Column names are checked against the
//! table and every value is bound, so nothing typed by the user becomes SQL.
use crate::case::Case;
use crate::computers::ALL;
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
    /// Computers whose rows are missing from all computers' events, and why.
    pub left_out: Vec<String>,
}

struct Source {
    from: String,
    columns: Vec<String>,
}

/// The tables to browse and search: what the tools made, and the reputation answers.
fn listed(case: &Case) -> Result<Vec<String>> {
    let mut list = tool_tables(case)?;
    if !columns(case, crate::ti::TABLE)?.is_empty() {
        list.push(crate::ti::TABLE.to_string());
    }
    Ok(list)
}

/// "events" (with tags), every computer's events, "files", "jobs" or a listed table.
fn source(case: &Case, name: &str) -> Result<Source> {
    if name == "events" {
        return Ok(Source {
            from: "(SELECT e.*, t.tag, t.note FROM events e LEFT JOIN tags t ON t.event_id = e.id)".into(),
            columns: EVENT_COLUMNS.map(String::from).to_vec(),
        });
    }
    // The view `computers::combine` made on this connection.
    if name == ALL {
        let columns = std::iter::once("computer").chain(EVENT_COLUMNS).map(String::from).collect();
        return Ok(Source { from: format!("temp.main.{ALL}"), columns });
    }
    if name != "files" && name != "jobs" && !listed(case)?.iter().any(|t| t == name) {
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

/// One thing the search box asks for.
struct Term<'a> {
    /// Written with a "-" in front: rows with it are left out.
    exclude: bool,
    /// What stands before a ":"; a column only if the table has one of that name.
    column: Option<&'a str>,
    value: &'a str,
    /// All of it but the "-", searched as a word when there is no such column.
    whole: &'a str,
}

impl<'a> Term<'a> {
    /// The column it is about, if any, and what to look for.
    fn aimed<'c>(&self, columns: &'c [String]) -> (Option<&'c String>, &'a str) {
        let column = self.column.and_then(|name| columns.iter().find(|c| c.to_lowercase() == name.to_lowercase()));
        (column, if column.is_some() { self.value } else { self.whole })
    }
}

/// The search box: all of the outer list must hold, and of each inner list (joined by OR) any one.
/// `word`, `-word`, `"exact phrase"`, `a OR b`, `column:value`.
fn terms(text: &str) -> Vec<Vec<Term<'_>>> {
    let mut all: Vec<Vec<Term>> = Vec::new();
    let mut or = false;
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        let exclude = rest.strip_prefix('-').is_some_and(|r| r.starts_with(|c: char| !c.is_whitespace()));
        let body = &rest[usize::from(exclude)..];
        let word_end = body.find(char::is_whitespace).unwrap_or(body.len());
        // A quote opens a phrase at the start, or right after "column:".
        let quote = if body.starts_with('"') { Some(0) } else { body[..word_end].find(":\"").map(|colon| colon + 1) };
        let (column, value, end) = match quote {
            Some(open) => {
                let inner = &body[open + 1..];
                // A phrase still being typed runs to the end.
                let close = inner.find('"');
                let end = close.map_or(body.len(), |at| open + at + 2);
                ((open > 0).then(|| &body[..open - 1]), &inner[..close.unwrap_or(inner.len())], end)
            }
            None => match body[..word_end].split_once(':') {
                Some((column, value)) => (Some(column), value, word_end),
                None => (None, &body[..word_end], word_end),
            },
        };
        let whole = if quote == Some(0) { value } else { &body[..end] };
        rest = body[end..].trim_start();
        if !exclude && quote.is_none() && whole == "OR" {
            // With nothing before it, or nothing after it yet, it joins nothing.
            or = !all.is_empty();
            continue;
        }
        if whole.is_empty() {
            continue;
        }
        let term = Term { exclude, column, value, whole };
        match all.last_mut() {
            Some(any) if or => any.push(term),
            _ => all.push(vec![term]),
        }
        or = false;
    }
    all
}

/// WHERE clause and its values. What the search box asks for is looked for in any column
/// unless it names one.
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
    for any in terms(&filter.text) {
        let mut parts = Vec::new();
        for term in any {
            let (column, value) = term.aimed(&source.columns);
            // "column:" with the value still to be typed.
            if value.is_empty() {
                continue;
            }
            let columns = column.map_or(source.columns.as_slice(), std::slice::from_ref);
            let found = columns.iter().map(|c| test(c, "contains", value, &mut values)).collect::<Result<Vec<_>>>()?;
            let not = if term.exclude { "NOT " } else { "" };
            parts.push(format!("{not}({})", found.join(" OR ")));
        }
        if !parts.is_empty() {
            clauses.push(format!("({})", parts.join(" OR ")));
        }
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
        true if name == "events" || name == ALL => vec!["ts_utc".to_string()],
        true => time_columns(case, &source)?,
    };
    let (mut clause, mut values) = where_sql(&source, filter, &time_columns)?;
    // What is known-good is judged with each computer's own tables, so not across computers.
    if filter.hide_known && name != ALL {
        if let Some(keep) = crate::known::keep(case, name, &source.columns, &filter.known, &mut values)? {
            clause = if clause.is_empty() { format!("WHERE {keep}") } else { format!("{clause} AND {keep}") };
        }
    }
    Ok(Query { source, clause, values, time_columns })
}

/// The first thing searched for in the `long` column, else the first "contains" value of the
/// conditions: what a long text is shown around.
fn needle(filter: &Filter, columns: &[String], long: &str) -> String {
    fn condition(rule: &Rule) -> Option<&str> {
        match rule {
            Rule::Group { items, .. } => items.iter().find_map(condition),
            Rule::Condition { op, value, .. } => (op == "contains" && !value.is_empty()).then_some(value.as_str()),
        }
    }
    let typed = terms(&filter.text).into_iter().flatten().filter(|term| !term.exclude).find_map(|term| {
        let (column, value) = term.aimed(columns);
        (column.is_none_or(|c| c == long) && !value.is_empty()).then_some(value)
    });
    typed.or_else(|| filter.rule.as_ref().and_then(condition)).unwrap_or("").to_string()
}

/// The SELECT behind both a page and an export, without LIMIT.
fn select(query: &Query, name: &str, filter: &Filter) -> String {
    let order = order(query, name, filter);
    let list: Vec<String> = query.source.columns.iter().map(|c| format!("CAST({} AS VARCHAR)", quote(c))).collect();
    format!("SELECT {} FROM {} {} {order}", list.join(", "), query.source.from, query.clause)
}

fn order(query: &Query, name: &str, filter: &Filter) -> String {
    if query.source.columns.contains(&filter.sort) {
        let c = quote(&filter.sort);
        let way = if filter.descending { "DESC" } else { "ASC" };
        // Numbers and times stored as text still sort by value.
        // Equal values of two computers keep one order, or pages could repeat a row.
        let tie = if name == ALL { ", computer, id" } else { "" };
        format!("ORDER BY try_cast({} AS DOUBLE) {way} NULLS LAST, {c} {way} NULLS LAST{tie}", text_of(&filter.sort))
    } else if name == "events" {
        "ORDER BY ts_utc DESC, id DESC".into()
    } else if name == ALL {
        "ORDER BY ts_utc DESC, computer, id DESC".into()
    } else {
        String::new()
    }
}

/// The whole filtered timeline in screen order, cut into `slices` equal parts: the number of rows,
/// and for each part what kinds of event it holds (slice, artifact, event type, log channel).
#[allow(clippy::type_complexity)] // the tuple is described above
pub fn overview(case: &Case, filter: &Filter, slices: i64) -> Result<(i64, Vec<(i64, String, String, String)>)> {
    overview_of(case, "events", filter, slices)
}

/// The same for "events" or for every computer's events.
#[allow(clippy::type_complexity)] // as overview
pub fn overview_of(case: &Case, name: &str, filter: &Filter, slices: i64) -> Result<(i64, Vec<(i64, String, String, String)>)> {
    let query = prepare(case, name, filter)?;
    let total = count(case, &query)?;
    if total == 0 {
        return Ok((0, Vec::new()));
    }
    let order = order(&query, name, filter);
    // Only a numbered event needs its channel, which is its path, to be told apart.
    let sql = format!(
        "SELECT DISTINCT (n * {slices}) // {total} AS slice, artifact, event_type, channel FROM (\
         SELECT row_number() OVER ({order}) - 1 AS n, coalesce(artifact, '') AS artifact, coalesce(event_type, '') AS event_type, \
         CASE WHEN event_type LIKE 'Event %' THEN coalesce(path, '') ELSE '' END AS channel FROM {} {}) ORDER BY slice",
        query.source.from, query.clause
    );
    let mut stmt = case.db.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&query.values), |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
    Ok((total, rows.collect::<std::result::Result<_, _>>()?))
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
    let long = match name {
        "content" => Some("text"),
        crate::databases::TABLE => Some("text"),
        crate::added::TABLE => Some("text"),
        crate::scripts::TABLE => Some(crate::scripts::TEXT),
        _ => None,
    };
    if let Some(column) = long {
        // A whole file or script per cell would make the page huge; show the part that matched.
        let c = quote(column);
        sql = sql.replacen(
            &format!("CAST({c} AS VARCHAR)"),
            &format!("substr({c}, greatest(1, strpos(lower({c}), lower(?)) - 80), 400)"),
            1,
        );
        values.insert(0, needle(filter, &query.source.columns, column));
    }
    let mut stmt = case.db.prepare(&sql)?;
    let width = query.source.columns.len();
    let rows = stmt.query_map(params_from_iter(&values), |r| (0..width).map(|i| r.get(i)).collect())?;
    let rows = rows.collect::<std::result::Result<_, _>>()?;
    Ok(Page { columns: query.source.columns, rows, total, time_columns: query.time_columns, hidden, left_out: Vec::new() })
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
    facets_found(case, name, column, filter, "", false)
}

/// Up to 200 values of a column with their counts: only those containing `find` (of all the
/// values, not of the 200), the most frequent first or, with `rarest`, the least.
pub fn facets_found(case: &Case, name: &str, column: &str, filter: &Filter, find: &str, rarest: bool) -> Result<Vec<(String, i64)>> {
    let query = prepare(case, name, filter)?;
    if !query.source.columns.iter().any(|c| c == column) {
        bail!("unknown column: {column}");
    }
    if name == crate::scripts::TABLE && column == crate::scripts::TEXT {
        bail!("whole scripts are not counted; search or open them instead");
    }
    let way = if rarest { "ASC" } else { "DESC" };
    // Every value contains "", so an empty `find` keeps them all.
    let sql = format!(
        "SELECT v, n FROM (SELECT {} AS v, count(*) AS n FROM {} {} GROUP BY v) WHERE contains(lower(v), lower(?)) ORDER BY n {way}, v LIMIT 200",
        text_of(column), query.source.from, query.clause
    );
    let mut values = query.values;
    values.push(find.to_string());
    let mut stmt = case.db.prepare(&sql)?;
    let rows = stmt.query_map(params_from_iter(&values), |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// How many rows of every source match the words and the time range.
pub fn search(case: &Case, filter: &Filter) -> Result<Vec<(String, i64)>> {
    if terms(&filter.text).is_empty() && !filter.ranged() {
        return Ok(Vec::new());
    }
    let mut hits = Vec::new();
    for name in ["events".to_string(), "files".to_string()].into_iter().chain(listed(case)?) {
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
    listed(case)?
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

/// One quoted value of a CSV meant to be opened in a spreadsheet: every export uses this.
pub(crate) fn csv_cell(text: &str) -> String {
    // A leading = + - @ would run as a formula; a tab or return before one is skipped over.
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
    let jobs = page(case, "jobs", &Filter::default(), 0, 100_000)?;
    let dir = case.folder.join("report");
    std::fs::create_dir_all(&dir)?;
    let mut out = String::from(
        "<!doctype html><meta charset=\"utf-8\"><title>ArtifactHub report</title><style>body{font:14px Segoe UI,sans-serif;margin:32px}\
         table{border-collapse:collapse;margin-bottom:32px}td,th{border:1px solid #999;padding:4px 8px;text-align:left;vertical-align:top;word-break:break-word}</style>");
    header(case, &mut out)?;
    inputs_table(case, &mut out)?;
    programs_table(case, &mut out)?;
    write!(out, "<h2>Findings</h2><p>All times are UTC. {} tagged events.</p>", findings.total)?;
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
        left_out(&mut out, data.total - data.rows.len() as i64)?;
    }
    extraction_check(case, &mut out)?;
    not_examined(case, &mut out)?;
    std::fs::write(dir.join("report.html"), out)?;
    let line = |cells: Vec<&str>| cells.into_iter().map(csv_cell).collect::<Vec<_>>().join(",") + "\r\n";
    let mut csv = line(findings.columns.iter().map(String::as_str).collect());
    for row in &findings.rows {
        csv.push_str(&line(row.iter().map(|c| c.as_deref().unwrap_or("")).collect()));
    }
    std::fs::write(dir.join("findings.csv"), csv)?;
    Ok(dir)
}

/// Whose case the report is about, and what it was made from.
fn header(case: &Case, out: &mut String) -> Result<()> {
    let details = crate::case::details(&case.folder);
    let folder = crate::computers::root_of(&case.folder).file_name().unwrap_or_default().to_string_lossy().into_owned();
    let name = if details.name.trim().is_empty() { folder } else { details.name };
    let info = |key: &str| case.db.query_row("SELECT value FROM info WHERE key = ?", [key], |r| r.get::<_, String>(0)).unwrap_or_default();
    let now: String = case.db.query_row("SELECT strftime(now() AT TIME ZONE 'UTC', '%Y-%m-%d %H:%M:%S')", [], |r| r.get(0))?;
    write!(out, "<h1>{}</h1><table>", html(&name))?;
    for (label, value) in [
        ("Case number", details.number),
        ("Examiner", details.examiner),
        ("Evidence", info("evidence")),
        ("Report made (UTC)", now),
        ("Made with", format!("ArtifactHub {}", env!("CARGO_PKG_VERSION"))),
    ] {
        write!(out, "<tr><th>{label}</th><td>{}</td></tr>", html(&value))?;
    }
    out.push_str("</table>");
    let interrupted = info("interrupted");
    if !interrupted.is_empty() {
        write!(
            out,
            "<p><strong>A load of results into this case did not finish. On {} UTC the timeline was rebuilt from what had been \
             loaded, so results may be missing.</strong></p>",
            html(&interrupted)
        )?;
    }
    Ok(())
}

/// The hashes of what was read, and whether they are the ones stored in the image.
fn inputs_table(case: &Case, out: &mut String) -> Result<()> {
    let mut stmt = case.db.prepare(
        "SELECT kind, path, CAST(size AS VARCHAR), sha256, md5, sha1, stored_md5, stored_sha1, note FROM inputs ORDER BY kind, path",
    )?;
    let rows = stmt.query_map([], |r| (0..9).map(|i| r.get::<_, Option<String>>(i)).collect::<duckdb::Result<Vec<_>>>())?;
    let rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    out.push_str("<h2>Evidence integrity</h2>");
    if rows.is_empty() {
        out.push_str("<p>No hash of an input is recorded in this case.</p>");
        return Ok(());
    }
    out.push_str("<table><tr><th>Input</th><th>Path</th><th>Bytes</th><th>SHA-256</th><th>MD5</th><th>Check</th></tr>");
    for row in rows {
        let cell = |i: usize| row[i].as_deref().unwrap_or("");
        let (path, sha256, md5, sha1, stored_md5, stored_sha1) = (cell(1), cell(3), cell(4), cell(5), cell(6), cell(7));
        let mut check = Vec::new();
        for (kind, stored, got) in [("MD5", stored_md5, md5), ("SHA-1", stored_sha1, sha1)] {
            if !stored.is_empty() && !sha256.is_empty() {
                check.push(match stored == got {
                    true => format!("{kind} matches the one stored in the image ({stored})"),
                    false => format!("{kind} DIFFERS from the one stored in the image ({stored})"),
                });
            }
        }
        if sha256.is_empty() {
            check.push(if cell(8).is_empty() { "not computed".to_string() } else { cell(8).to_string() });
        } else if check.is_empty() && path.to_ascii_lowercase().ends_with(".e01") {
            check.push("the image stores no hash to compare with".to_string());
        }
        out.push_str("<tr>");
        for value in [cell(0), path, cell(2), sha256, md5, &check.join("; ")] {
            write!(out, "<td>{}</td>", html(value))?;
        }
        out.push_str("</tr>");
    }
    out.push_str("</table>");
    Ok(())
}

/// The programs that made the results, told apart by their SHA-256.
fn programs_table(case: &Case, out: &mut String) -> Result<()> {
    // The names are those of the last disk run; other programs are told by what they ran for.
    let lock: serde_json::Value =
        std::fs::read(case.folder.join("tools.lock.json")).ok().and_then(|data| serde_json::from_slice(&data).ok()).unwrap_or_default();
    let name = |sha256: &str| {
        lock.as_object().into_iter().flatten().find(|(_, tool)| tool["sha256"] == sha256).map(|(name, _)| name.clone())
    };
    // A superseded run's results are not in the case any more.
    let mut stmt = case.db.prepare(
        "SELECT exe_sha256, string_agg(DISTINCT tool, ', ' ORDER BY tool) FROM jobs
         WHERE exe_sha256 <> '' AND NOT starts_with(status, 'superseded') GROUP BY 1 ORDER BY 2",
    )?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
    if rows.is_empty() {
        return Ok(());
    }
    out.push_str("<h2>Programs used</h2><table><tr><th>Program</th><th>SHA-256</th><th>Used for</th></tr>");
    for (sha256, used) in rows {
        write!(out, "<tr><td>{}</td><td>{}</td><td>{}</td></tr>", html(&name(&sha256).unwrap_or_default()), html(&sha256), html(&used))?;
    }
    out.push_str("</table>");
    Ok(())
}

const LISTED_PROBLEMS: i64 = 1000;

/// Whether what was taken out of the evidence is what the image says it holds (AD1 keeps an
/// MD5 of each file), and what could not be taken out at all.
fn extraction_check(case: &Case, out: &mut String) -> Result<()> {
    let (compared, differing): (i64, i64) = case.db.query_row(
        "SELECT count(md5_ok), count(*) FILTER (WHERE md5_ok = false) FROM extracted",
        [],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    write!(out, "<h2>Extraction check</h2><p>{compared} extracted files compared with an MD5 recorded in the image, {differing} differ.</p>")?;
    let mut stmt = case.db.prepare(
        "SELECT source_path, CASE WHEN md5_ok = false THEN 'MD5 differs from the one recorded in the image' ELSE error END
         FROM extracted WHERE md5_ok = false OR error IS NOT NULL ORDER BY md5_ok NULLS LAST, source_path LIMIT ?",
    )?;
    let rows = stmt.query_map([LISTED_PROBLEMS], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?.collect::<std::result::Result<Vec<_>, _>>()?;
    if !rows.is_empty() {
        out.push_str("<table><tr><th>File</th><th>Problem</th></tr>");
        for (path, problem) in rows {
            write!(out, "<tr><td>{}</td><td>{}</td></tr>", html(&path), html(&problem))?;
        }
        out.push_str("</table>");
    }
    let problems: i64 = case.db.query_row("SELECT count(*) FROM extracted WHERE md5_ok = false OR error IS NOT NULL", [], |r| r.get(0))?;
    left_out(out, problems - LISTED_PROBLEMS)?;
    Ok(())
}

/// A list that was cut must say so.
fn left_out(out: &mut String, count: i64) -> Result<()> {
    if count > 0 {
        write!(out, "<p><strong>{count} more are not listed here; they are in the case.</strong></p>")?;
    }
    Ok(())
}

/// What of the evidence the last disk run did not read, or had to rename.
fn not_examined(case: &Case, out: &mut String) -> Result<()> {
    let mut stmt = case.db.prepare("SELECT area, item, reason FROM not_examined ORDER BY rowid")?;
    let rows = stmt.query_map([], |r| (0..3).map(|i| r.get::<_, Option<String>>(i)).collect::<duckdb::Result<Vec<_>>>())?;
    let rows = rows.collect::<std::result::Result<Vec<_>, _>>()?;
    out.push_str("<h2>Not examined</h2>");
    if rows.is_empty() {
        out.push_str("<p>The case records nothing as left out.</p>");
        return Ok(());
    }
    out.push_str(
        "<p>What the last disk run did not read, or read only in part or under another name.</p>\
         <table><tr><th>Where</th><th>Item</th><th>Note</th></tr>",
    );
    for row in rows {
        out.push_str("<tr>");
        for cell in row {
            write!(out, "<td>{}</td>", html(cell.as_deref().unwrap_or("")))?;
        }
        out.push_str("</tr>");
    }
    out.push_str("</table>");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_report_tells_of_files_that_differ_from_the_image() {
        let dir = std::env::temp_dir().join(format!("ah-report-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        case.db
            .execute_batch(
                "INSERT INTO extracted VALUES ('good.evtx', 'a', 'x', true, NULL), ('<bad>.evtx', 'b', 'y', false, NULL),
                   ('gone.pf', 'c', NULL, NULL, 'could not be read');",
            )
            .unwrap();
        let written = std::fs::read_to_string(report(&case).unwrap().join("report.html")).unwrap();
        assert!(written.contains("2 extracted files compared with an MD5 recorded in the image, 1 differ."));
        assert!(written.contains("&lt;bad&gt;.evtx") && written.contains("could not be read"));
        assert!(!written.contains("good.evtx") && !written.contains("more are not listed"));
        case.db
            .execute_batch("INSERT INTO extracted SELECT 'f' || i, '', NULL, NULL, 'made up' FROM range(1005) t(i)")
            .unwrap();
        case.set_missed(&[crate::case::Missed { area: "disk image", item: String::new(), reason: "partition <2>".into() }]).unwrap();
        let written = std::fs::read_to_string(report(&case).unwrap().join("report.html")).unwrap();
        assert!(written.contains("7 more are not listed here") && written.contains("partition &lt;2&gt;"));
        drop(case);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_report_opens_with_the_case_and_the_hashes_of_its_inputs() {
        let dir = std::env::temp_dir().join(format!("ah-report-head-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        let said = crate::case::Details { name: "Made <up>".into(), number: "7/2026".into(), examiner: "A. Nobody".into() };
        crate::case::save_details(&dir, &said).unwrap();
        let hash = crate::evidence::InputHash {
            size: 7,
            sha256: "aa11".into(),
            md5: "bb22".into(),
            sha1: None,
            stored_md5: Some("cc33".into()),
            stored_sha1: None,
        };
        case.note_input("disk", std::path::Path::new("made.E01"), Some(&hash), "").unwrap();
        case.note_input("memory", std::path::Path::new("made.mem"), None, "not hashed yet").unwrap();
        case.db
            .execute_batch("INSERT INTO jobs VALUES ('d-1', 'made_tool', 'dd44', 'd.exe', 'ok', 0, now(), now(), '')")
            .unwrap();
        let written = std::fs::read_to_string(report(&case).unwrap().join("report.html")).unwrap();
        for part in [
            "Made &lt;up&gt;", "7/2026", "A. Nobody", "aa11", "bb22", "MD5 DIFFERS from the one stored in the image (cc33)",
            "not hashed yet", "dd44", "made_tool",
        ] {
            assert!(written.contains(part), "{part}");
        }
        drop(case);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_strip_follows_the_order_of_the_page() {
        let (case, dir) = sample();
        case.db.execute_batch(
            "INSERT INTO events SELECT i, make_timestamp(2020, 1, 1, 0, 0, 0) + to_seconds(i), \
             CASE WHEN i = 0 THEN 'Event 1102' ELSE 'File created' END, 'demo', NULL, 'Security', '', 'demo_t', i FROM range(100) t(i)",
        ).unwrap();
        let (total, cells) = overview(&case, &Filter::default(), 4).unwrap();
        assert_eq!(total, 100);
        // Newest first: the oldest row, the only numbered event, is in the last quarter.
        assert_eq!(cells.iter().filter(|c| c.2 == "Event 1102").collect::<Vec<_>>(), [&(3, "demo".into(), "Event 1102".into(), "Security".into())]);
        assert_eq!(cells.iter().filter(|c| c.2 == "File created").map(|c| c.0).collect::<Vec<_>>(), [0, 1, 2, 3]);
        drop(case);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn formulas_and_markup_are_neutralised() {
        for start in ["=", "+", "-", "@", "\t", "\r"] {
            assert_eq!(csv_cell(&format!("{start}1")), format!("\"'{start}1\""));
        }
        assert_eq!(csv_cell("a=\"b\""), "\"a=\"\"b\"\"\"");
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

    #[test]
    fn search_box_syntax() {
        let (case, dir) = sample();
        case.db.execute_batch(
            r#"CREATE TABLE cmd_t("User" VARCHAR, line VARCHAR);
             INSERT INTO cmd_t VALUES
                 ('ann', 'C:\Users\ann\run.exe -enc abc'),
                 ('bob', 'curl http://example.com/a out'),
                 ('bob', 'say "hi there" user:ann nope:1'),
                 (NULL, 'there hi');"#,
        ).unwrap();
        let found = |text: &str| page(&case, "cmd_t", &Filter { text: text.into(), ..Filter::default() }, 0, 10).unwrap().total;
        // Plain words: all of them, in any column, whatever the case.
        assert_eq!(found("HI there"), 2);
        assert_eq!(found("bob curl"), 1);
        assert_eq!(found("-bob"), 2);
        assert_eq!(found("there -bob"), 1);
        assert_eq!(found("\"hi there\""), 1);
        assert_eq!(found("\"hi there"), 1);
        assert_eq!(found("-\"hi there\""), 3);
        assert_eq!(found("\"-enc\""), 1);
        assert_eq!(found("curl OR enc"), 2);
        assert_eq!(found("curl OR enc bob"), 1);
        assert_eq!(found("abc OR curl OR \"there hi\""), 3);
        // "or" is a word; an OR with nothing to join is ignored.
        assert_eq!(found("curl or enc"), 0);
        assert_eq!(found("curl OR"), 1);
        assert_eq!(found("OR curl"), 1);
        assert_eq!(found("user:bob"), 2);
        assert_eq!(found("USER:Bob -line:curl"), 1);
        assert_eq!(found("-user:bob"), 2);
        assert_eq!(found("line:\"hi there\""), 1);
        assert_eq!(found("user:ann OR line:curl"), 2);
        assert_eq!(found("user:"), 4);
        // No such column: the whole token is a word.
        assert_eq!(found("C:\\Users"), 1);
        assert_eq!(found("http://example.com/a"), 1);
        assert_eq!(found("nope:1"), 1);
        assert_eq!(found("nope:\"hi"), 0);
        assert_eq!(found("line:\"' OR 1=1 --\""), 0);
        assert_eq!(found("- \"\""), 1);

        let columns = ["User".to_string(), "line".to_string()];
        let around = |text: &str| needle(&Filter { text: text.into(), ..Filter::default() }, &columns, "line");
        assert_eq!(around("-curl \"hi there\" abc"), "hi there");
        assert_eq!(around("user:bob line:curl"), "curl");
        assert_eq!(around("C:\\Users"), "C:\\Users");
        assert_eq!(around("-curl"), "");

        let hits = |text: &str| search(&case, &Filter { text: text.into(), ..Filter::default() }).unwrap();
        assert!(hits("OR \"\"").is_empty());
        assert!(hits("curl OR calc").iter().any(|(name, n)| name == "cmd_t" && *n == 1));
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn values_can_be_narrowed_and_turned_round() {
        let (case, dir) = sample();
        case.db.execute_batch(
            "CREATE TABLE many_t(v VARCHAR);
             INSERT INTO many_t SELECT 'common' || (i % 250) FROM range(500) t(i);
             INSERT INTO many_t VALUES ('Rare one'), (NULL), (NULL), (NULL);",
        ).unwrap();
        let values = |find: &str, rarest: bool| facets_found(&case, "many_t", "v", &Filter::default(), find, rarest).unwrap();
        assert_eq!(values("", false).len(), 200);
        assert_eq!(values("", false)[0], (String::new(), 3));
        // Beyond the first 200, and whatever the case.
        assert_eq!(values("rARE", false), [("Rare one".to_string(), 1)]);
        assert_eq!(values("", true)[0], ("Rare one".to_string(), 1));
        assert_eq!(values("' OR 1=1 --", false), []);
        let filtered = Filter { text: "common7".into(), ..Filter::default() };
        assert_eq!(facets_found(&case, "many_t", "v", &filtered, "common77", false).unwrap(), [("common77".to_string(), 2)]);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
