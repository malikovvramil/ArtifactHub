//! Command line: ah <evidence> <case folder> [tool ids...]
use artifacthub_core::{case::Case, engine, query};
use std::path::PathBuf;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        anyhow::bail!("usage: ah <evidence> <case folder> [tool ids...]");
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
