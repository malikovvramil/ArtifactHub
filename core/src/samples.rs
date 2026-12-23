//! Files set aside for a closer look elsewhere, and the protected ZIP that carries them.
//! They are only listed, hashed and copied: nothing here opens or runs them.
use crate::case::Case;
use crate::engine::Progress;
use crate::files::{Opened, Viewer};
use crate::{memory, stop};
use anyhow::{bail, Context, Result};
use duckdb::params;
use serde::Serialize;
use std::collections::BTreeSet;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;
use zip::unstable::write::FileOptionsExt;
use zip::write::SimpleFileOptions;

/// The password malware samples are passed around with.
pub const PASSWORD: &str = "infected";

#[derive(Debug, Serialize)]
pub struct Sample {
    pub path: String,
    pub origin: String,
    pub sha256: String,
    pub size: i64,
}

#[derive(Debug, Serialize)]
pub struct Zipped {
    pub path: String,
    pub files: usize,
    /// Listed files that could not be read any more, for instance removed by antivirus.
    pub missing: Vec<String>,
}

fn table(case: &Case) -> Result<()> {
    case.db.execute_batch("CREATE TABLE IF NOT EXISTS samples(path VARCHAR, origin VARCHAR, sha256 VARCHAR, size BIGINT)")?;
    Ok(())
}

pub fn list(case: &Case) -> Result<Vec<Sample>> {
    table(case)?;
    let mut statement = case.db.prepare("SELECT path, origin, sha256, size FROM samples ORDER BY rowid")?;
    let rows = statement.query_map([], |r| Ok(Sample { path: r.get(0)?, origin: r.get(1)?, sha256: r.get(2)?, size: r.get(3)? }))?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// The viewer is held only while a file is opened, so the app can show other files meanwhile.
fn open(case: &Case, viewer: &Mutex<Viewer>, path: &str) -> Result<Opened> {
    viewer.lock().unwrap_or_else(|e| e.into_inner()).open(case, path)
}

/// `path` is an evidence path or "case:..." for a file the case made.
pub fn add(case: &Case, viewer: &Mutex<Viewer>, path: &str, origin: &str) -> Result<()> {
    table(case)?;
    let file = open(case, viewer, path)?;
    let size = std::fs::metadata(&file.local).context("the file is not there (removed by antivirus?)")?.len();
    let sha256 = crate::toolmgr::sha256(&file.local).context("the file could not be read (held by antivirus?)")?;
    case.db.execute("DELETE FROM samples WHERE path = ?", params![file.path])?;
    case.db.execute("INSERT INTO samples VALUES (?, ?, ?, ?)", params![file.path, origin, sha256, size as i64])?;
    Ok(())
}

pub fn remove(case: &Case, path: &str) -> Result<()> {
    table(case)?;
    case.db.execute("DELETE FROM samples WHERE path = ?", params![path])?;
    Ok(())
}

/// A name inside the ZIP: numbered, and free of anything that means a folder.
fn entry_name(number: usize, path: &str) -> String {
    let name = path.rsplit(['/', '\\']).next().unwrap_or("file").trim_start_matches("case:");
    let clean: String = name.chars().map(|c| if c.is_control() || "<>:\"|?*".contains(c) { '_' } else { c }).take(120).collect();
    format!("{number:02}_{clean}")
}

fn cell(text: &str) -> String {
    // A leading =, +, - or @ is a formula to a spreadsheet.
    let guard = if text.starts_with(['=', '+', '-', '@']) { "'" } else { "" };
    format!("\"{guard}{}\"", text.replace('"', "\"\""))
}

/// Write every listed file into one ZIP protected with the password above, with a list of
/// where each came from. The files go from their source straight into the archive.
pub fn export(case: &Case, viewer: &Mutex<Viewer>) -> Result<Zipped> {
    let samples = list(case)?;
    if samples.is_empty() {
        bail!("the sample list is empty");
    }
    let folder = case.folder.join("samples");
    std::fs::create_dir_all(&folder)?;
    let stamp: String = crate::engine::utc_text(std::time::SystemTime::now()).chars().filter(|c| c.is_ascii_digit()).take(14).collect();
    let out: PathBuf = folder.join(format!("samples-{stamp}.zip"));
    let written = write_zip(case, viewer, &samples, &out);
    if written.is_err() {
        // A half-written ZIP must not be taken for the whole set.
        let _ = std::fs::remove_file(&out);
    }
    let (files, missing) = written?;
    Ok(Zipped { path: out.to_string_lossy().into_owned(), files, missing })
}

fn write_zip(case: &Case, viewer: &Mutex<Viewer>, samples: &[Sample], out: &std::path::Path) -> Result<(usize, Vec<String>)> {
    let mut zip = zip::ZipWriter::new(std::fs::File::create(out)?);
    let options = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .large_file(true)
        .with_deprecated_encryption(PASSWORD.as_bytes())?;
    let mut manifest = String::from("name,source,origin,size,sha256\r\n");
    let (mut files, mut missing) = (0, Vec::new());
    for (number, sample) in samples.iter().enumerate() {
        stop::check()?;
        let Ok(mut from) = open(case, viewer, &sample.path).and_then(|f| Ok(std::fs::File::open(f.local)?)) else {
            missing.push(sample.path.clone());
            continue;
        };
        let name = entry_name(number + 1, &sample.path);
        zip.start_file(&name, options)?;
        std::io::copy(&mut from, &mut zip).with_context(|| format!("{} could not be copied into the ZIP", sample.path))?;
        files += 1;
        let row = [name, sample.path.clone(), sample.origin.clone(), sample.size.to_string(), sample.sha256.clone()];
        manifest.push_str(&row.map(|v| cell(&v)).join(","));
        manifest.push_str("\r\n");
    }
    zip.start_file("manifest.csv", options)?;
    zip.write_all(manifest.as_bytes())?;
    zip.finish()?;
    Ok((files, missing))
}

/// Take what the memory and disk comparison marks as odd: dump each such program and its
/// injected memory, and add the file of the same path from the disk.
pub fn collect(case: &Case, viewer: &Mutex<Viewer>, offline: bool, progress: Progress) -> Result<usize> {
    const WORST: usize = 15;
    let marked: Vec<(String, String, String, String, String)> = {
        // Writable memory alone is common in ordinary programs, so it does not count here.
        let mut statement = case
            .db
            .prepare(&format!(
                "SELECT PID, Process, coalesce(Path, ''), coalesce(Flags, ''), coalesce(\"On disk\", '') FROM mem_links
                 WHERE Score >= 20 ORDER BY Score DESC LIMIT {WORST}"
            ))
            .context("analyse the memory image first")?;
        let rows = statement.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)))?;
        rows.collect::<std::result::Result<_, _>>()?
    };
    let before: BTreeSet<String> = list(case)?.into_iter().map(|s| s.path).collect();
    for (pid, name, path, flags, on_disk) in &marked {
        let mut kinds = vec!["program"];
        if flags.contains("memory") {
            kinds.push("injected");
        }
        for kind in kinds {
            stop::check()?;
            progress(&format!("Dumping {kind} of {name} (PID {pid})"));
            match memory::dump(case, kind, pid, offline) {
                Ok(made) => {
                    for file in made {
                        if let Err(error) = add(case, viewer, &file, &format!("memory {kind}: {name} PID {pid} ({flags})")) {
                            progress(&format!("{file}: {error}"));
                        }
                    }
                }
                Err(error) => {
                    stop::check()?;
                    progress(&format!("{name} (PID {pid}): {error:#}"));
                }
            }
        }
        if on_disk == "yes" {
            if let Err(error) = add(case, viewer, path, &format!("disk file of {name} PID {pid} ({flags})")) {
                progress(&format!("{path}: {error}"));
            }
        }
    }
    Ok(list(case)?.into_iter().filter(|s| !before.contains(&s.path)).count())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn samples_leave_in_a_protected_zip() {
        let dir = std::env::temp_dir().join(format!("ah-samples-{}", std::process::id()));
        let case = Case::open(&dir).unwrap();
        std::fs::create_dir_all(dir.join("dumped")).unwrap();
        std::fs::write(dir.join("dumped").join("a.dmp"), b"not really a program").unwrap();
        let viewer = Mutex::default();
        add(&case, &viewer, "case:dumped/a.dmp", "=1+1").unwrap();
        add(&case, &viewer, "case:dumped/a.dmp", "=1+1").unwrap();
        assert_eq!(list(&case).unwrap().len(), 1);
        stop::follow(std::sync::Arc::new(true.into()));
        assert!(export(&case, &viewer).is_err());
        assert_eq!(std::fs::read_dir(dir.join("samples")).unwrap().count(), 0, "no half ZIP is left");
        stop::follow(Default::default());
        let made = export(&case, &viewer).unwrap();
        assert_eq!((made.files, made.missing.len()), (1, 0));
        let mut zip = zip::ZipArchive::new(std::fs::File::open(&made.path).unwrap()).unwrap();
        assert!(zip.by_name("01_a.dmp").is_err(), "the password is needed");
        let mut text = String::new();
        zip.by_name_decrypt("01_a.dmp", PASSWORD.as_bytes()).unwrap().read_to_string(&mut text).unwrap();
        assert_eq!(text, "not really a program");
        text.clear();
        zip.by_name_decrypt("manifest.csv", PASSWORD.as_bytes()).unwrap().read_to_string(&mut text).unwrap();
        assert!(text.contains("\"'=1+1\""), "{text}");
        remove(&case, "case:dumped/a.dmp").unwrap();
        assert!(list(&case).unwrap().is_empty());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
