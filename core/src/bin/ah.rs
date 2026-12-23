//! Command line: ah <evidence> <case folder> [tool ids...]
//!               ah trace <case folder> <file|user|value> <what>
//!               ah programs <case folder>
//!               ah extract <evidence> <path pattern> <output folder>
//!               ah view <case folder> <evidence file>
//!               ah pcap <capture> <case folder>
//!               ah zeek <logs folder or file> <case folder>
use artifacthub_core::evidence::{safe_relpath, Source};
use artifacthub_core::files::{self, Viewer};
use artifacthub_core::hive::Hive;
use artifacthub_core::{case::Case, correlate, engine, links, memory, pcap, query, samples, zeek};
use std::path::PathBuf;

const USAGE: &str = "usage: ah <evidence> <case folder> [tool ids...]
       ah trace <case folder> <file|user|value> <what>
       ah programs <case folder>
       ah extract <evidence> <path pattern> <output folder>
       ah view <case folder> <evidence file>
       ah pcap <capture> <case folder>
       ah zeek <logs folder or file> <case folder>
       ah add <case folder> <file or folder outside the evidence>...";

/// A case that was already parsed; opening must not create an empty one.
fn existing(folder: &str) -> anyhow::Result<Case> {
    let folder = PathBuf::from(folder);
    if !Case::exists(&folder) {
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

/// Copy the evidence files whose path matches into a folder, without parsing anything.
fn extract(evidence: &str, pattern: &str, out: &str) -> anyhow::Result<()> {
    let source = Source::open(&PathBuf::from(evidence))?;
    let pattern = regex::RegexBuilder::new(pattern).case_insensitive(true).build()?;
    for item in source.items().iter().filter(|i| pattern.is_match(&i.path)) {
        match source.extract(item, &PathBuf::from(out).join(safe_relpath(&item.path))) {
            Ok(done) => println!("{}  {}", item.size, done.path.display()),
            Err(e) => println!("{}  {}: not copied: {e}", item.size, item.path),
        }
    }
    Ok(())
}

/// Run Volatility on a memory image: the quick set, or the plugins named.
fn memory_run(image: &str, folder: &str, rest: &[&str]) -> anyhow::Result<()> {
    let pagefile = rest.iter().find_map(|a| a.strip_prefix("pagefile=")).map(PathBuf::from);
    let mut only: Vec<String> = rest.iter().filter(|a| !a.starts_with("pagefile=")).map(|a| a.to_string()).collect();
    if only.is_empty() {
        only = memory::plugins()?.into_iter().filter(|p| p.quick).map(|p| p.id).collect();
    }
    let case = Case::open(&PathBuf::from(folder))?;
    let options = memory::Options { image: &PathBuf::from(image), pagefile: pagefile.as_deref(), offline: false };
    for problem in memory::run(&case, &options, &only, &|m| println!("{m}"))? {
        println!("not done: {problem}");
    }
    for (table, rows) in query::tables(&case)? {
        println!("{table}: {rows}");
    }
    Ok(())
}

/// Read a packet capture into the case.
fn pcap_run(file: &str, folder: &str) -> anyhow::Result<()> {
    let case = Case::open(&PathBuf::from(folder))?;
    for problem in pcap::run(&case, &PathBuf::from(file), &|m| println!("{m}"))? {
        println!("not done: {problem}");
    }
    for (table, rows) in query::tables(&case)? {
        println!("{table}: {rows}");
    }
    Ok(())
}

/// Read Zeek's logs into the case, where a capture's results would go.
fn zeek_run(logs: &str, folder: &str) -> anyhow::Result<()> {
    let case = Case::open(&PathBuf::from(folder))?;
    for problem in zeek::run(&case, &PathBuf::from(logs), &|m| println!("{m}"))? {
        println!("not done: {problem}");
    }
    for (table, rows) in query::tables(&case)? {
        println!("{table}: {rows}");
    }
    Ok(())
}

/// Compare memory with the disk again and print what stands out.
fn links_show(folder: &str) -> anyhow::Result<()> {
    let case = Case::open(&PathBuf::from(folder))?;
    links::build(&case)?;
    for table in ["mem_links", "mem_remote", "pcap_remote"] {
        let filter = query::Filter::default();
        let Ok(page) = query::page(&case, table, &filter, 0, 12) else { continue };
        println!("{table}: {} rows\n  {}", page.total, page.columns.join(" | "));
        for row in page.rows {
            println!("  {}", row.iter().map(|c| c.clone().unwrap_or_default().chars().take(90).collect::<String>()).collect::<Vec<_>>().join(" | "));
        }
    }
    Ok(())
}

fn dump(folder: &str, kind: &str, value: &str) -> anyhow::Result<()> {
    let case = Case::open(&PathBuf::from(folder))?;
    for file in memory::dump(&case, kind, value, false)? {
        println!("{file}");
    }
    Ok(())
}

/// Dump what stands out and write the protected ZIP.
fn collect(folder: &str) -> anyhow::Result<()> {
    let case = Case::open(&PathBuf::from(folder))?;
    let viewer = Default::default();
    let added = samples::collect(&case, &viewer, false, &|m| println!("{m}"))?;
    let zip = samples::export(&case, &viewer)?;
    println!("{added} added; {} files in {} (password: {})", zip.files, zip.path, samples::PASSWORD);
    for path in zip.missing {
        println!("missing: {path}");
    }
    Ok(())
}

/// Take files from outside the evidence into the case, under "case:added/".
fn add(folder: &str, paths: &[&str]) -> anyhow::Result<()> {
    let case = Case::open(&PathBuf::from(folder))?;
    let paths: Vec<PathBuf> = paths.iter().map(PathBuf::from).collect();
    let done = artifacthub_core::added::add(&case, &paths, &|m| println!("{m}"))?;
    for problem in done.problems {
        println!("note: {problem}");
    }
    println!("{} files added", done.files);
    Ok(())
}

/// What the app's file viewer would show for one evidence file.
fn view(folder: &str, path: &str, words: Option<&str>) -> anyhow::Result<()> {
    let case = existing(folder)?;
    let file = Viewer::default().open(&case, path)?;
    let info = files::info(&file)?;
    println!("{} {} bytes, {}, md5 ok: {:?}", info.name, info.size, info.kind, info.md5_ok);
    for finding in files::inspect(path, &file)? {
        println!("  [{}] {} {:?} {} {}", finding.severity, finding.reason, finding.offset, finding.length, finding.preview);
    }
    if info.kind == "registry" {
        let hive = Hive::open(&file.local)?;
        if let Some(words) = words {
            for hit in hive.find(words).iter().take(20) {
                println!("  {} \\ {}", hit.key, hit.value);
                for value in hive.key(&hit.key)?.values.iter().filter(|v| v.name == hit.value) {
                    println!("      {} = {} {}", value.name, value.data, value.note);
                }
            }
        }
    }
    if info.kind == "sqlite" {
        for (table, rows) in files::sqlite_tables(&file.local)? {
            println!("  {table}: {rows}");
        }
    }
    println!("copy: {}", file.local.display());
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["trace", folder, kind, value] => return trace(folder, kind, value),
        ["programs", folder] => return programs(folder),
        ["view", folder, path] => return view(folder, path, None),
        ["view", folder, path, words] => return view(folder, path, Some(words)),
        ["extract", evidence, pattern, out] => return extract(evidence, pattern, out),
        ["memory", image, folder, rest @ ..] => return memory_run(image, folder, rest),
        ["pcap", file, folder] => return pcap_run(file, folder),
        ["zeek", logs, folder] => return zeek_run(logs, folder),
        ["links", folder] => return links_show(folder),
        ["dump", folder, kind, value] => return dump(folder, kind, value),
        ["collect", folder] => return collect(folder),
        ["add", folder, paths @ ..] if !paths.is_empty() => return add(folder, paths),
        ["trace", ..] | [] | [_] => anyhow::bail!(USAGE),
        _ => {}
    }
    let case = Case::open(&PathBuf::from(&args[1]))?;
    let only = (args.len() > 2).then(|| &args[2..]);
    for problem in engine::run(&case, &PathBuf::from(&args[0]), only, &|m| println!("{m}"))? {
        println!("not done: {problem}");
    }
    for (table, rows) in query::tables(&case)? {
        println!("{table}: {rows}");
    }
    let total = query::page(&case, "events", &query::Filter::default(), 0, 1)?.total;
    println!("timeline events: {total}");
    Ok(())
}
