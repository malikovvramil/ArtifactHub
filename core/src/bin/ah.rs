//! Command line: ah <evidence> <case folder> [tool ids...]
//!               ah trace <case folder> <file|user|value> <what>
//!               ah programs <case folder>
//!               ah passwords <case folder> <wordlist>
//!               ah extract <evidence> <path pattern> <output folder>
//!               ah view <case folder> <evidence file> [words]
//!               ah memory <image> <case folder> [plugin ids...] [pagefile=<path>]
//!               ah links <case folder>
//!               ah dump <case folder> <file|program|memory|dlls|injected> <offset or PID>
//!               ah collect <case folder>
//!               ah pcap <capture> <case folder>
//!               ah zeek <logs folder or file> <case folder>
use artifacthub_core::evidence::{safe_relpath, Source};
use artifacthub_core::files::{self, Viewer};
use artifacthub_core::hive::Hive;
use artifacthub_core::jobs::Board;
use artifacthub_core::{auto, case::Case, computers, correlate, crack, discover, engine, links, memory, pcap, query, samples, zeek};
use std::path::PathBuf;

const USAGE: &str = "usage: ah <evidence> <case folder> [tool ids...]
       ah trace <case folder> <file|user|value> <what>
       ah programs <case folder>
       ah passwords <case folder> <wordlist>
       ah extract <evidence> <path pattern> <output folder>
       ah view <case folder> <evidence file> [words]
       ah memory <image> <case folder> [plugin ids...] [pagefile=<path>]
       ah links <case folder>
       ah dump <case folder> <file|program|memory|dlls|injected> <offset or PID>
       ah collect <case folder>
       ah pcap <capture> <case folder>
       ah zeek <logs folder or file> <case folder>
       ah add <case folder> <file or folder outside the evidence>...
       ah sigma <case folder> [Sigma rules folder]
       ah yara <case folder> [rules file or folder]
       ah auto <evidence folder> <case folder> [plan] [one-at-a-time] [offline] [tools=a,b] [plugins=a,b] [skip=autoruns,capture,...]";

/// Run Sigma rules over a case's event logs and say what could not be judged.
fn sigma_run(folder: &str, rules: &str) -> anyhow::Result<()> {
    let case = existing(folder)?;
    let summary = artifacthub_core::sigma::run(&case, &PathBuf::from(rules), &|m| println!("{m}"))?;
    println!("{} rules: {} tested, {} with hits, {} hits", summary.rules, summary.tested, summary.matched, summary.hits);
    for (title, list) in [("not run", &summary.skipped), ("not fully judged", &summary.partial), ("no events to test", &summary.idle)] {
        if !list.is_empty() {
            println!("{title}: {}", list.len());
        }
        for note in list {
            println!("  {} ({}): {}", note.title, note.file, note.reason);
        }
    }
    Ok(())
}

/// Scan the case's evidence, files and memory image with YARA rules and say what was left out.
fn yara_run(folder: &str, rules: &str) -> anyhow::Result<()> {
    let case = existing(folder)?;
    let summary = artifacthub_core::yara::run(&case, &PathBuf::from(rules), &|m| println!("{m}"))?;
    println!(
        "{} rules, {} files ({} MB) scanned in {:.1} s: {} hits from {} rules",
        summary.rules, summary.scanned, summary.bytes >> 20, summary.seconds, summary.hits, summary.matched
    );
    println!("not scanned: {} too large, {} unreadable, {} timed out", summary.too_large, summary.unreadable, summary.timed_out);
    if summary.dropped > 0 {
        println!("{} more hits were not kept: too many", summary.dropped);
    }
    for problem in &summary.problems {
        println!("not done: {problem}");
    }
    let hits = query::page(&case, artifacthub_core::yara::TABLE, &query::Filter::default(), 0, 100)?;
    for row in &hits.rows {
        // Rule, source and path.
        println!("  {}", row[..3].iter().map(|c| c.clone().unwrap_or_default()).collect::<Vec<_>>().join("  "));
    }
    if hits.total > 100 {
        println!("  ... {} hits in all, in the {} table", hits.total, artifacthub_core::yara::TABLE);
    }
    for (title, list) in [("rules not compiled", &summary.rule_errors), ("files not scanned", &summary.skipped)] {
        if !list.is_empty() {
            println!("{title}:");
        }
        for note in list {
            println!("  {}: {}", note.file, note.reason);
        }
    }
    Ok(())
}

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

/// Check the case's password hashes against a wordlist.
fn passwords(folder: &str, wordlist: &str) -> anyhow::Result<()> {
    let done = crack::check(&existing(folder)?, &PathBuf::from(wordlist), &|m| println!("{m}"))?;
    for (table, user, password) in &done.hits {
        println!("  {table}  {user}  {password}");
    }
    println!("{} of {} accounts found, {} words tried", done.found, done.accounts, done.words);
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

/// Find what a folder holds and read all of it, side by side. "plan" only says what would be
/// read; "one-at-a-time" runs one after another, for comparing; "skip=" leaves kinds of file out.
fn auto_run(folder: &str, case: &str, rest: &[&str]) -> anyhow::Result<()> {
    let list = |key: &str| {
        rest.iter().find_map(|a| a.strip_prefix(key)).map(|v| v.split(',').map(str::to_string).collect::<Vec<_>>())
    };
    let known = |a: &str| ["plan", "one-at-a-time", "offline"].contains(&a) || ["tools=", "plugins=", "skip="].iter().any(|k| a.starts_with(k));
    if let Some(other) = rest.iter().find(|a| !known(a)) {
        anyhow::bail!("unknown option: {other}\n{USAGE}");
    }
    let total = std::time::Instant::now();
    let (folder, case) = (PathBuf::from(folder), PathBuf::from(case));
    let mut plan = discover::plan(&folder, &case, &|m| println!("{m}"))?;
    let skip = list("skip=").unwrap_or_default();
    for item in &mut plan.items {
        if skip.contains(&format!("{:?}", item.kind).to_lowercase()) {
            item.include = false;
        }
    }
    println!("planned in {:.1} s", total.elapsed().as_secs_f32());
    for item in &plan.items {
        let computer = item.computer.map_or("-", |at| plan.computers[at].name.as_str());
        let tick = if item.include { "x" } else { " " };
        let kind = format!("{:?}", item.kind).to_lowercase();
        println!("  [{tick}] {kind:8} {computer:20} {}  ({})", item.name, item.note);
    }
    if rest.contains(&"plan") {
        return Ok(());
    }

    let board = Board::default();
    if rest.contains(&"one-at-a-time") {
        board.one_at_a_time();
        println!("one run at a time");
    } else {
        println!("at most {} disk or memory runs at once, and one capture beside them", board.limit());
    }
    // Each new line of a run once, under its number.
    let said = std::sync::Mutex::new(std::collections::HashMap::new());
    board.listen(move |jobs| {
        let mut said = said.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        for job in jobs {
            let line = if job.active() { job.line.clone() } else { format!("{:?} in {:.1} s", job.state, job.seconds).to_lowercase() };
            if said.insert(job.id, line.clone()).as_ref() != Some(&line) {
                let kind = format!("{:?}", job.kind).to_lowercase();
                println!("[{} {} {kind}] {line}", job.id, job.computer);
            }
        }
    });
    let options = auto::Options { tools: list("tools="), plugins: list("plugins=").unwrap_or_default(), offline: rest.contains(&"offline") };
    let running = std::time::Instant::now();
    let started = auto::run(&board, &case, &plan, &options)?;
    board.wait_all();
    for note in started.notes {
        println!("not done: {note}");
    }
    for job in board.list() {
        for problem in &job.problems {
            println!("not done: {} {:?}: {problem}", job.computer, job.kind);
        }
    }
    println!("runs took {:.1} s", running.elapsed().as_secs_f32());
    let case = Case::open(&case)?;
    for computer in computers::list(&case)? {
        println!("== {} ({})", computer.name, computer.folder);
        computers::on(&case, &PathBuf::from(&computer.folder), false, |case| {
            for (table, rows) in query::tables(case)? {
                println!("{table}: {rows}");
            }
            let total = query::page(case, "events", &query::Filter::default(), 0, 1)?.total;
            println!("timeline events: {total}");
            Ok(())
        })?;
    }
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["trace", folder, kind, value] => return trace(folder, kind, value),
        ["programs", folder] => return programs(folder),
        ["passwords", folder, wordlist] => return passwords(folder, wordlist),
        ["view", folder, path] => return view(folder, path, None),
        ["view", folder, path, words] => return view(folder, path, Some(words)),
        ["extract", evidence, pattern, out] => return extract(evidence, pattern, out),
        ["memory", image, folder, rest @ ..] => return memory_run(image, folder, rest),
        ["pcap", file, folder] => return pcap_run(file, folder),
        ["zeek", logs, folder] => return zeek_run(logs, folder),
        ["links", folder] => return links_show(folder),
        ["dump", folder, kind, value] => return dump(folder, kind, value),
        ["collect", folder] => return collect(folder),
        ["sigma", folder] => return sigma_run(folder, ""),
        ["sigma", folder, rules] => return sigma_run(folder, rules),
        ["yara", folder] => return yara_run(folder, ""),
        ["yara", folder, rules] => return yara_run(folder, rules),
        ["add", folder, paths @ ..] if !paths.is_empty() => return add(folder, paths),
        ["auto", folder, case, rest @ ..] => return auto_run(folder, case, rest),
        ["auto", ..] => anyhow::bail!(USAGE),
        ["trace", ..] | ["passwords", ..] | [] | [_] => anyhow::bail!(USAGE),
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
