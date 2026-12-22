//! Command line: ah <evidence> <case folder> [tool ids...]
//!               ah trace <case folder> <file|user|value> <what>
//!               ah programs <case folder>
use artifacthub_core::{case::Case, correlate, engine, query};
use std::path::PathBuf;

const USAGE: &str = "usage: ah <evidence> <case folder> [tool ids...]
       ah trace <case folder> <file|user|value> <what>
       ah programs <case folder>";

/// A case that was already parsed; opening must not create an empty one.
fn existing(folder: &str) -> anyhow::Result<Case> {
    let folder = PathBuf::from(folder);
    if !folder.join("case.duckdb").is_file() {
        anyhow::bail!("no case in {}", folder.display());
    }
    Case::open(&folder)
}

fn trace(folder: &str, kind: &str, value: &str) -> anyhow::Result<()> {
    let profile = correlate::profile(&existing(folder)?, kind, value)?;
    println!("{} {}", profile.kind, profile.value);
    for (name, value) in &profile.facts {
        println!("  {name}: {value}");
    }
    println!("{} links", profile.links.len());
    for link in &profile.links {
        println!("  [{}] {} {} rows ({}: {})", link.group, link.source, link.count, link.strength, link.reason);
    }
    Ok(())
}

fn programs(folder: &str) -> anyhow::Result<()> {
    let list = correlate::programs(&existing(folder)?)?;
    println!("{} programs", list.len());
    for program in list {
        let sources: Vec<String> = program.sources.iter().map(|(s, n)| format!("{s}={n}")).collect();
        let last = program.last_run.as_deref().unwrap_or("-");
        println!("{last}  {}  {}  {}", program.name, sources.join(" "), program.users.join(","));
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["trace", folder, kind, value] => return trace(folder, kind, value),
        ["programs", folder] => return programs(folder),
        ["trace", ..] | [] | [_] => anyhow::bail!(USAGE),
        _ => {}
    }
    let case = Case::open(&PathBuf::from(&args[1]))?;
    let only = (args.len() > 2).then(|| &args[2..]);
    engine::run(&case, &PathBuf::from(&args[0]), only, &|m| println!("{m}"))?;
    for (table, rows) in query::tables(&case)? {
        println!("{table}: {rows}");
    }
    let total = query::page(&case, "events", &query::Filter::default(), 0, 1)?.total;
    println!("timeline events: {total}");
    Ok(())
}
