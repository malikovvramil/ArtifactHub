//! Programs in the evidence: their hashes, whether Windows accepts their signature, and whether a
//! hash set kept on this computer lists them. Nothing is sent anywhere.
use crate::engine::{parallel, workers, Progress};
use crate::evidence::{Item, Source};
use crate::{ingest, native, signature, stop};
use anyhow::Result;
use rusqlite::{Connection, OpenFlags};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::path::Path;
use std::time::{Duration, Instant};

const MAX_SIZE: u64 = 512 * 1024 * 1024;

pub struct Checked {
    pub read: usize,
    pub listed: usize,
    pub too_large: usize,
    pub sets: usize,
    /// Hash sets that could not be read, and why.
    pub unreadable: Vec<String>,
}

/// Check every chosen file and write `hashes.csv`. `sets` holds NSRL databases and hash lists.
pub fn check(source: &Source, items: &[&Item], sets: &Path, out: &Path, progress: Progress) -> Result<Checked> {
    std::fs::create_dir_all(out)?;
    let mut rows = Vec::new();
    let mut hashes = HashSet::new();
    let mut too_large = 0;
    let jobs: Vec<(usize, &Item)> = items
        .iter()
        .filter(|i| i.size > 0 && !i.path.ends_with(".FileSlack"))
        .copied()
        .enumerate()
        .collect();
    let total = jobs.len();
    // A whole Windows has tens of thousands: without a count this looks stuck.
    let mut said = Instant::now();
    // Several at once: the time goes into Windows and antivirus looking at each copy.
    parallel(
        jobs,
        workers(8),
        |(number, item)| check_one(source, number, item, out),
        |found| {
            stop::check()?;
            let (row, over) = found?;
            too_large += over as usize;
            hashes.extend(row[6..8].iter().filter(|h| !h.is_empty()).cloned());
            rows.push(row);
            if said.elapsed() >= Duration::from_secs(2) {
                progress(&format!("Signatures: {} of {total}", rows.len()));
                said = Instant::now();
            }
            Ok(())
        },
    )?;
    let (known, count, unreadable) = look_up(sets, &hashes);
    let mut listed = 0;
    for row in &mut rows {
        if let Some(name) = known.get(&row[7]).or_else(|| known.get(&row[6])) {
            row[4] = name.clone();
            listed += 1;
        }
    }
    // What asks for a look comes first.
    rows.sort_by_key(|r| {
        let rank = match r[2].as_str() {
            signature::CHANGED | signature::BLOCKED | signature::PADDED => 0,
            status if status.starts_with("valid") => 3,
            _ if r[4].is_empty() => 1,
            _ => 2,
        };
        (rank, r[1].clone())
    });
    let columns = ["User", "path", "signature", "signer", "in_hash_set", "size", "sha1", "sha256"];
    native::write_csv(&out.join("hashes.csv"), &columns, &rows)?;
    Ok(Checked { read: rows.len(), listed, too_large, sets: count, unreadable })
}

/// The row of one file, and whether it was too large to read.
fn check_one(source: &Source, number: usize, item: &Item, out: &Path) -> Result<(Vec<String>, bool)> {
    stop::check()?;
    let row = |status: &str, signer: String, sha1: String, sha256: String| {
        vec![
            ingest::user_of_path(&item.path).unwrap_or_default(),
            item.path.clone(),
            status.into(),
            signer,
            String::new(),
            item.size.to_string(),
            sha1,
            sha256,
        ]
    };
    // A file that can not be checked is still listed: leaving it out would look like a pass.
    if item.size > MAX_SIZE {
        return Ok((row("not checked: too large", String::new(), String::new(), String::new()), true));
    }
    let Ok(data) = source.read(item) else {
        return Ok((row("not checked: could not be read", String::new(), String::new(), String::new()), false));
    };
    let sha1 = format!("{:X}", Sha1::digest(&data));
    let sha256 = format!("{:X}", Sha256::digest(&data));
    // Windows can only verify a file on disk. The copy stays in the case's output folder, and a
    // new name each time means one that antivirus holds does not stop the rest.
    let (status, signer) = match verify_copy(&data, &out.join(format!("check-{number}.tmp"))) {
        Ok(found) => (found.status, found.signer),
        // Antivirus may refuse the copy; the hashes still count.
        Err(_) => ("could not be verified", String::new()),
    };
    Ok((row(status, signer, sha1, sha256), false))
}

/// Removes the copy when dropped, so also after a failure or a panic.
struct Remove<'a>(&'a Path);

impl Drop for Remove<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.0);
    }
}

/// Write `data` to `copy`, a name that does not say it can be run, verify it and remove it.
fn verify_copy(data: &[u8], copy: &Path) -> std::io::Result<signature::Signature> {
    // A program's copy is also marked for Windows to delete when it is closed, so none is left
    // even if the app is killed here; being temporary, it mostly never reaches the disk. The
    // verifier of installers (.msi) opens the file by name, which such a copy does not allow.
    if !data.starts_with(b"MZ") {
        let _remove = Remove(copy);
        std::fs::write(copy, data)?;
        return Ok(signature::check(copy));
    }
    const TEMPORARY: u32 = 0x100;
    const DELETE_ON_CLOSE: u32 = 0x0400_0000;
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .custom_flags(TEMPORARY | DELETE_ON_CLOSE)
        .open(copy)?;
    file.write_all(data)?;
    Ok(signature::check_open(copy, &file))
}

/// Which of the hashes (upper case) any set in the folder lists, with the name it gives them.
fn look_up(sets: &Path, wanted: &HashSet<String>) -> (HashMap<String, String>, usize, Vec<String>) {
    let mut known = HashMap::new();
    let (mut count, mut unreadable) = (0, Vec::new());
    let Ok(entries) = std::fs::read_dir(sets) else { return (known, count, unreadable) };
    let mut files: Vec<_> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    files.sort();
    for file in files {
        let extension = file.extension().and_then(|e| e.to_str()).unwrap_or("").to_lowercase();
        let read = match extension.as_str() {
            "db" | "sqlite" => nsrl(&file, wanted, &mut known),
            "txt" | "csv" => list(&file, wanted, &mut known),
            _ => continue,
        };
        match read {
            Ok(()) => count += 1,
            Err(e) => unreadable.push(format!("{}: {e}", file.display())),
        }
    }
    (known, count, unreadable)
}

/// An NSRL RDSv3 database. Matched on SHA-256, the leading column of the minimal set's key.
fn nsrl(file: &Path, wanted: &HashSet<String>, known: &mut HashMap<String, String>) -> Result<()> {
    let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    db.execute_batch("CREATE TEMP TABLE wanted(hash TEXT PRIMARY KEY); CREATE TEMP TABLE packages(id INTEGER PRIMARY KEY)")?;
    {
        let mut add = db.prepare("INSERT OR IGNORE INTO temp.wanted VALUES (?1)")?;
        for hash in wanted.iter().filter(|h| h.len() == 64) {
            add.execute([hash])?;
            add.execute([hash.to_lowercase()])?;
        }
    }
    // A common file is listed once per package; one of them is enough.
    let mut found = Vec::new();
    let mut query = db.prepare(
        "SELECT f.sha256, min(f.file_name), min(f.package_id) FROM FILE f \
         WHERE f.sha256 IN (SELECT hash FROM temp.wanted) GROUP BY f.sha256",
    )?;
    let mut rows = query.query([])?;
    while let Some(row) = rows.next()? {
        found.push((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?, row.get::<_, Option<i64>>(2)?));
    }
    let mut add = db.prepare("INSERT OR IGNORE INTO temp.packages VALUES (?1)")?;
    for package in found.iter().filter_map(|f| f.2) {
        add.execute([package])?;
    }
    // Package names are asked for once, together; a set without them still names the file.
    let mut names = HashMap::new();
    let query = db.prepare("SELECT package_id, name || coalesce(' ' || version, '') FROM PKG WHERE package_id IN (SELECT id FROM temp.packages)");
    if let Ok(mut query) = query {
        let mut rows = query.query([])?;
        while let Some(row) = rows.next()? {
            if let (id, Some(name)) = (row.get::<_, i64>(0)?, row.get::<_, Option<String>>(1)?) {
                names.insert(id, name);
            }
        }
    }
    for (hash, file, package) in found {
        let mut label = file.unwrap_or_else(|| "listed".into());
        if let Some(name) = package.and_then(|p| names.get(&p)) {
            label = format!("{label} ({name})");
        }
        known.entry(hash.to_uppercase()).or_insert(label);
    }
    Ok(())
}

/// Any text file that holds SHA-1 or SHA-256 values, such as an examiner's own list.
fn list(file: &Path, wanted: &HashSet<String>, known: &mut HashMap<String, String>) -> Result<()> {
    let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let mut take = |line: &str| {
        for word in line.split(|c: char| !c.is_ascii_alphanumeric()) {
            if matches!(word.len(), 40 | 64) {
                let hash = word.to_ascii_uppercase();
                if wanted.contains(&hash) {
                    known.entry(hash).or_insert_with(|| name.clone());
                }
            }
        }
    };
    let mut reader = std::io::BufReader::new(std::fs::File::open(file)?);
    // Windows PowerShell saves redirected output as UTF-16.
    if matches!(reader.fill_buf()?, [0xFF, 0xFE, ..] | [0xFE, 0xFF, ..]) {
        let data = std::fs::read(file)?;
        // decode() follows the byte order mark, whichever of the two it is.
        take(&encoding_rs::UTF_8.decode(&data).0);
        return Ok(());
    }
    for line in reader.split(b'\n') {
        take(&String::from_utf8_lossy(&line?));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_verified_and_none_is_left() {
        let dir = std::env::temp_dir().join(format!("ah-verify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let copy = dir.join("check-0.tmp");
        // Signed through a catalog of Windows, which every computer has.
        let windows = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let mut data = std::fs::read(windows.join("System32").join("notepad.exe")).unwrap();
        let found = verify_copy(&data, &copy).unwrap();
        assert!(found.status.starts_with("valid"), "{}", found.status);
        assert!(!copy.exists());
        // Signed inside, when the tools are installed here: the open copy itself is verified.
        let tools = Path::new(env!("CARGO_MANIFEST_DIR")).join("../tools");
        let tool = walkdir::WalkDir::new(tools).into_iter().filter_map(|e| e.ok()).find(|e| e.file_name() == "SBECmd.exe");
        if let Some(tool) = tool {
            data = std::fs::read(tool.path()).unwrap();
            assert_eq!(verify_copy(&data, &copy).unwrap().status, "valid");
            let middle = data.len() / 2;
            data[middle] ^= 0xFF;
            assert_eq!(verify_copy(&data, &copy).unwrap().status, signature::CHANGED);
        } else {
            crate::toolmgr::skipped("verifying a copy of a program signed inside: SBECmd.exe is not in tools\\");
        }
        verify_copy(b"not a program", &copy).unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn hashes_are_found_in_nsrl_databases_and_lists() {
        let dir = std::env::temp_dir().join(format!("ah-sets-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (a, b, c) = ("A".repeat(64), "B".repeat(40), "C".repeat(64));
        Connection::open(dir.join("nsrl.db")).unwrap().execute_batch(&format!(
            "CREATE TABLE FILE(sha256 TEXT, file_name TEXT, package_id INT);
             CREATE TABLE PKG(package_id INT, name TEXT, version TEXT);
             INSERT INTO FILE VALUES ('{a}', 'zoom.exe', 1), ('{a}', 'zoom.exe', 1);
             INSERT INTO PKG VALUES (1, 'Zoom', '5.0');"
        )).unwrap();
        let text = format!("tool.exe,{}\r\n", b.to_lowercase());
        let utf16: Vec<u8> = [0xFF, 0xFE].into_iter().chain(text.encode_utf16().flat_map(u16::to_le_bytes)).collect();
        std::fs::write(dir.join("mine.txt"), utf16).unwrap();
        std::fs::write(dir.join("broken.db"), "not a database").unwrap();
        let wanted = HashSet::from([a.clone(), b.clone(), c.clone()]);
        let (known, count, unreadable) = look_up(&dir, &wanted);
        assert_eq!((known.len(), count, unreadable.len()), (2, 2, 1), "{known:?} {unreadable:?}");
        assert_eq!((known[&a].as_str(), known[&b].as_str()), ("zoom.exe (Zoom 5.0)", "mine.txt"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
