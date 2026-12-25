//! List an archive and take single entries out of it. Nothing is run.
use crate::evidence::{safe_relpath, unix_time};
use anyhow::{anyhow, bail, Context, Result};
use serde::Serialize;
use sevenz_rust2::{Archive, BlockDecoder, Error as SevenError, Password};
use std::fs::File;
use std::io::{self, BufReader, Read, Seek};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use zip::ZipArchive;

const MAX_ENTRIES: usize = 20_000;
const MAX_NAME: usize = 1024;
/// Largest entry that is taken out, counted in bytes really written.
const MAX_FILE: u64 = 200 << 20;
/// A solid 7z block must be unpacked up to the wanted entry; this bounds that work.
const MAX_SKIP: u64 = 4 << 30;
/// Limit of the 7z header and of each decoder dictionary, in KiB.
const MEMORY_KB: usize = 256 << 10;
const SEVEN_MAGIC: &[u8] = b"7z\xBC\xAF\x27\x1C";

#[derive(Debug, Serialize)]
pub struct Entry {
    pub name: String,
    pub size: u64,
    pub modified: String,
    pub encrypted: bool,
    pub folder: bool,
}

#[derive(Debug, Serialize)]
pub struct Listing {
    pub format: String,
    pub entries: Vec<Entry>,
    pub encrypted: bool,
    /// Anything the reader of the list should know ("names are encrypted", "list cut short").
    pub note: String,
}

pub fn list(path: &Path) -> Result<Listing> {
    guard(|| if is_seven(path)? { list_seven(path) } else { list_zip(path) })
}

/// Write entry `index` of `list` into the folder `into` and return the file made.
pub fn extract(path: &Path, index: usize, into: &Path) -> Result<PathBuf> {
    guard(|| if is_seven(path)? { extract_seven(path, index, into) } else { extract_zip(path, index, into) })
}

/// The readers are third-party code; a damaged archive must not end the program.
fn guard<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|_| Err(anyhow!("the archive is damaged")))
}

/// True for 7z, false for anything to be tried as ZIP (self-extracting ones start otherwise).
fn is_seven(path: &Path) -> Result<bool> {
    let mut head = Vec::new();
    File::open(path)?.take(8).read_to_end(&mut head)?;
    if head.starts_with(b"Rar!\x1A\x07") {
        bail!("RAR is not supported");
    }
    Ok(head.starts_with(SEVEN_MAGIC))
}

fn cut_note(total: usize) -> String {
    if total > MAX_ENTRIES {
        format!("list cut short: {MAX_ENTRIES} of {total} entries are shown")
    } else {
        String::new()
    }
}

fn clip(name: &str) -> String {
    name.chars().take(MAX_NAME).collect()
}

fn open_zip(path: &Path) -> Result<ZipArchive<BufReader<File>>> {
    ZipArchive::new(BufReader::new(File::open(path)?)).context("not a ZIP or 7z archive, or it is damaged")
}

fn list_zip(path: &Path) -> Result<Listing> {
    let zip = open_zip(path)?;
    let mut entries = Vec::new();
    let mut broken = 0;
    for index in 0..zip.len().min(MAX_ENTRIES) {
        // Keep the place of an unreadable entry, so the indexes stay those of the archive.
        let Ok(entry) = zip.by_index_data(index) else {
            broken += 1;
            entries.push(Entry { name: "(damaged entry)".into(), size: 0, modified: String::new(), encrypted: false, folder: false });
            continue;
        };
        // DOS times are local time of the machine that packed the file, so no zone is named.
        let modified = entry.last_modified().map_or(String::new(), |t| {
            format!("{:04}-{:02}-{:02} {:02}:{:02}:{:02}", t.year(), t.month(), t.day(), t.hour(), t.minute(), t.second())
        });
        entries.push(Entry {
            name: entry.name().map_or_else(|_| "(unreadable name)".into(), |n| clip(&n)),
            size: entry.size(),
            modified,
            encrypted: entry.encrypted(),
            folder: entry.is_dir(),
        });
    }
    let mut note = cut_note(zip.len());
    if broken > 0 && note.is_empty() {
        note = format!("{broken} damaged entries");
    }
    let encrypted = entries.iter().any(|e| e.encrypted);
    Ok(Listing { format: "zip".into(), entries, encrypted, note })
}

fn extract_zip(path: &Path, index: usize, into: &Path) -> Result<PathBuf> {
    let mut zip = open_zip(path)?;
    let (name, encrypted, folder) = {
        let entry = zip.by_index_data(index).context("no such entry")?;
        (entry.name().context("the entry name cannot be read")?.into_owned(), entry.encrypted(), entry.is_dir())
    };
    if folder {
        bail!("this entry is a folder");
    }
    if encrypted {
        bail!("this entry is password protected; it cannot be taken out");
    }
    let mut entry = zip.by_index(index).context("the entry cannot be read")?;
    save(&mut entry, &name, into, MAX_FILE)
}

/// Copy into a new file directly inside `into`; only the last part of the name is used.
fn save(from: &mut dyn Read, name: &str, into: &Path, limit: u64) -> Result<PathBuf> {
    let last = name.rsplit(['/', '\\']).find(|part| !part.is_empty()).unwrap_or("");
    let dest = into.join(safe_relpath(last));
    let mut out = File::create_new(&dest).context("the file cannot be written")?;
    let copied = io::copy(&mut from.take(limit + 1), &mut out);
    drop(out);
    let problem = match copied {
        Ok(written) if written <= limit => return Ok(dest),
        Ok(_) => anyhow!("the entry is larger than {} MB and was not taken out", limit >> 20),
        Err(e) => anyhow!("the entry is damaged: {e}"),
    };
    let _ = std::fs::remove_file(&dest);
    Err(problem)
}

fn read_seven(file: &mut (impl Read + Seek)) -> Result<Archive, SevenError> {
    Archive::read_with_memory_limit(file, &Password::empty(), MEMORY_KB)
}

fn needs_password(error: &SevenError) -> bool {
    match error {
        SevenError::PasswordRequired => true,
        SevenError::UnsupportedCompressionMethod(method) => method.contains("AES"),
        _ => false,
    }
}

fn list_seven(path: &Path) -> Result<Listing> {
    let archive = match read_seven(&mut File::open(path)?) {
        Ok(archive) => archive,
        Err(e) if needs_password(&e) => {
            return Ok(Listing {
                format: "7z".into(),
                entries: Vec::new(),
                encrypted: true,
                note: "names are encrypted: the list cannot be read without the password".into(),
            })
        }
        Err(e) => bail!("the 7z archive cannot be read: {e}"),
    };
    let entries: Vec<Entry> = archive
        .files
        .iter()
        .enumerate()
        .take(MAX_ENTRIES)
        .map(|(index, file)| Entry {
            name: clip(&file.name),
            size: file.size,
            modified: if file.has_last_modified_date { filetime(file.last_modified_date.into()) } else { String::new() },
            encrypted: file.has_stream && archive.is_file_encrypted(index),
            folder: file.is_directory,
        })
        .collect();
    let encrypted = entries.iter().any(|e| e.encrypted);
    Ok(Listing { format: "7z".into(), note: cut_note(archive.files.len()), entries, encrypted })
}

/// Windows file time (100 ns steps since 1601) as UTC text.
fn filetime(ticks: u64) -> String {
    (ticks / 10_000_000)
        .checked_sub(11_644_473_600)
        .and_then(|secs| unix_time(Ok(UNIX_EPOCH.checked_add(Duration::from_secs(secs))?)))
        .map_or(String::new(), |t| format!("{t} UTC"))
}

fn extract_seven(path: &Path, index: usize, into: &Path) -> Result<PathBuf> {
    let mut source = File::open(path)?;
    let archive = match read_seven(&mut source) {
        Ok(archive) => archive,
        Err(e) if needs_password(&e) => bail!("the archive is password protected"),
        Err(e) => bail!("the 7z archive cannot be read: {e}"),
    };
    let target = archive.files.get(index).context("no such entry")?;
    if target.is_directory {
        bail!("this entry is a folder");
    }
    if !target.has_stream {
        return save(&mut io::empty(), &target.name, into, MAX_FILE);
    }
    if archive.is_file_encrypted(index) {
        bail!("this entry is password protected; it cannot be taken out");
    }
    if target.size > MAX_FILE {
        bail!("the entry is larger than {} MB and was not taken out", MAX_FILE >> 20);
    }
    let password = Password::empty();
    for block in 0..archive.blocks.len() {
        let decoder = BlockDecoder::new_with_memory_limit(1, MEMORY_KB, block, &archive, &password, &mut source);
        let Some(at) = decoder.entries().iter().position(|e| std::ptr::eq(e, target)) else { continue };
        let before = decoder.entries()[..at].iter().fold(0u64, |sum, e| sum.saturating_add(e.size));
        if before > MAX_SKIP {
            bail!("too much data would have to be unpacked to reach this entry");
        }
        let mut made = None;
        let read = decoder.for_each_entries(&mut |entry, reader| {
            if !std::ptr::eq(entry, target) {
                io::copy(reader, &mut io::sink())?;
                return Ok(true);
            }
            made = Some(save(reader, &entry.name, into, MAX_FILE));
            Ok(false)
        });
        return match (made, read) {
            (Some(result), _) => result,
            (None, Err(e)) => Err(anyhow!("the 7z archive cannot be unpacked: {e}")),
            (None, Ok(_)) => Err(anyhow!("the entry is not in the archive data")),
        };
    }
    bail!("the entry is not in the archive data")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};
    use zip::unstable::write::FileOptionsExt;
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn folder(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ah-archive-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("out")).unwrap();
        dir
    }

    #[test]
    fn zip_names_cannot_leave_the_folder() {
        let dir = folder("slip");
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        zip.add_directory("sub/", SimpleFileOptions::default()).unwrap();
        zip.start_file("../../evil.txt", SimpleFileOptions::default()).unwrap();
        zip.write_all(b"slip").unwrap();
        zip.start_file("C:\\Windows\\CON", SimpleFileOptions::default()).unwrap();
        zip.write_all(b"dos").unwrap();
        zip.start_file("..", SimpleFileOptions::default()).unwrap();
        let path = dir.join("a.zip");
        std::fs::write(&path, zip.finish().unwrap().into_inner()).unwrap();

        let listing = list(&path).unwrap();
        assert_eq!((listing.format.as_str(), listing.entries.len(), listing.encrypted), ("zip", 4, false));
        assert!(listing.entries[0].folder);
        assert_eq!(listing.entries[1].name, "../../evil.txt");
        let out = dir.join("out");
        assert!(extract(&path, 0, &out).is_err());
        assert_eq!(extract(&path, 1, &out).unwrap(), out.join("evil.txt"));
        assert_eq!(extract(&path, 2, &out).unwrap(), out.join("_CON"));
        assert_eq!(extract(&path, 3, &out).unwrap(), out.join("_unnamed"));
        assert!(extract(&path, 9, &out).is_err());
        assert!(!dir.join("evil.txt").exists());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn locked_zip_entries_are_reported_not_opened() {
        let dir = folder("locked");
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default().with_deprecated_encryption(b"made-up").unwrap();
        zip.start_file("secret.txt", options).unwrap();
        zip.write_all(b"hidden").unwrap();
        let path = dir.join("a.zip");
        std::fs::write(&path, zip.finish().unwrap().into_inner()).unwrap();

        let listing = list(&path).unwrap();
        assert!(listing.encrypted && listing.entries[0].encrypted);
        let error = extract(&path, 0, &dir.join("out")).unwrap_err().to_string();
        assert!(error.contains("password"), "{error}");
        assert_eq!(std::fs::read_dir(dir.join("out")).unwrap().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn size_limit_counts_written_bytes() {
        let dir = folder("limit");
        assert!(save(&mut io::repeat(0), "big", &dir, 1000).is_err());
        assert!(!dir.join("big").exists());
        assert!(save(&mut &[0u8; 1000][..], "fits", &dir, 1000).is_ok());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn rar_and_rubbish_are_errors() {
        let dir = folder("bad");
        let path = dir.join("a.rar");
        std::fs::write(&path, b"Rar!\x1A\x07\x01\x00rest").unwrap();
        assert_eq!(list(&path).unwrap_err().to_string(), "RAR is not supported");
        for data in [&b"PK\x03\x04 cut"[..], &b"7z\xBC\xAF\x27\x1C\x00\x04 cut"[..], &b""[..]] {
            std::fs::write(&path, data).unwrap();
            assert!(list(&path).is_err());
            assert!(extract(&path, 0, &dir.join("out")).is_err());
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    fn seven(path: &Path, password: Option<&str>, hide_names: bool) {
        use sevenz_rust2::encoder_options::AesEncoderOptions;
        use sevenz_rust2::{ArchiveEntry, ArchiveWriter, EncoderMethod};
        let mut writer = ArchiveWriter::create(path).unwrap();
        if let Some(password) = password {
            writer.set_content_methods(vec![
                AesEncoderOptions::new(Password::from(password)).into(),
                EncoderMethod::LZMA2.into(),
            ]);
            writer.set_encrypt_header(hide_names);
        }
        for (name, data) in [("../one.txt", "first"), ("dir/two.txt", "second")] {
            writer.push_archive_entry(ArchiveEntry::new_file(name), Some(data.as_bytes())).unwrap();
        }
        writer.finish().unwrap();
    }

    #[test]
    fn seven_zip_lists_and_extracts() {
        let dir = folder("seven");
        let path = dir.join("a.7z");
        seven(&path, None, false);
        let listing = list(&path).unwrap();
        assert_eq!((listing.format.as_str(), listing.entries.len(), listing.encrypted), ("7z", 2, false));
        let out = dir.join("out");
        let two = extract(&path, 1, &out).unwrap();
        assert_eq!(std::fs::read_to_string(&two).unwrap(), "second");
        assert_eq!(extract(&path, 0, &out).unwrap(), out.join("one.txt"));

        seven(&path, Some("made-up"), false);
        let listing = list(&path).unwrap();
        assert!(listing.encrypted && listing.entries.iter().all(|e| e.encrypted));
        assert!(extract(&path, 0, &out).unwrap_err().to_string().contains("password"));

        seven(&path, Some("made-up"), true);
        let listing = list(&path).unwrap();
        assert!(listing.encrypted && listing.entries.is_empty() && listing.note.contains("encrypted"));
        assert!(extract(&path, 0, &out).unwrap_err().to_string().contains("password"));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
