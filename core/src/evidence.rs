//! Evidence sources. Both kinds are read-only and yield the same file records.
use crate::ad1::{Ad1, Entry};
use crate::disk::{self, Disk};
use anyhow::{bail, Result};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Default)]
pub struct Item {
    /// Relative to the volume root, "/"-separated.
    pub path: String,
    pub size: u64,
    index: usize,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub record: Option<String>,
    pub md5: Option<String>,
    pub sha1: Option<String>,
}

pub enum Source {
    Ad1(Ad1, Vec<Entry>),
    Folder(PathBuf),
    Disk(Box<Disk>),
}

/// Turn an evidence path into a relative path that cannot leave the target folder.
pub fn safe_relpath(path: &str) -> PathBuf {
    let mut out = PathBuf::new();
    for part in path.split(['/', '\\']) {
        let clean: String = part
            .chars()
            .map(|c| if c < ' ' || "<>:\"|?*".contains(c) { '_' } else { c })
            .take(150)
            .collect();
        let clean = clean.trim_end_matches([' ', '.']);
        if clean.is_empty() {
            continue;
        }
        let stem = clean.split('.').next().unwrap_or("").to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.ends_with(|c: char| c.is_ascii_digit()));
        out.push(if reserved { format!("_{clean}") } else { clean.to_string() });
    }
    if out.as_os_str().is_empty() {
        out.push("_unnamed");
    }
    out
}

/// "20200415T041230.784928" -> "2020-04-15 04:12:30.784928"
fn ad1_time(value: Option<&String>) -> Option<String> {
    let v = value?;
    if v.len() < 15 || !v.is_ascii() || v.as_bytes()[8] != b'T' {
        return None;
    }
    Some(format!("{}-{}-{} {}:{}:{}", &v[0..4], &v[4..6], &v[6..8], &v[9..11], &v[11..13], &v[13..]))
}

pub(crate) fn unix_time(time: io::Result<SystemTime>) -> Option<String> {
    let secs = time.ok()?.duration_since(UNIX_EPOCH).ok()?.as_secs() as i64;
    let (days, rest) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    // Civil date from day count (Howard Hinnant's algorithm).
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    Some(format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}", rest / 3600, rest % 3600 / 60, rest % 60))
}

struct Hashing<W> {
    inner: W,
    md5: Md5,
    sha256: Sha256,
}
impl<W: Write> Write for Hashing<W> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.inner.write_all(data)?;
        self.md5.update(data);
        self.sha256.update(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// "2020-04-15 04:12:30.784928" (UTC) -> SystemTime
pub(crate) fn parse_time(value: Option<&String>) -> Option<SystemTime> {
    let v = value?;
    let mut parts = v.split(|c: char| !c.is_ascii_digit());
    let mut next = || parts.next()?.parse::<i64>().ok();
    let (y, m, d, h, min, s) = (next()?, next()?, next()?, next()?, next()?, next()?);
    let y = y - i64::from(m <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let secs = (era * 146097 + doe - 719468) * 86400 + h * 3600 + min * 60 + s;
    let micros = v.split_once('.').map_or(0, |(_, f)| format!("{f:0<6}")[..6].parse().unwrap_or(0));
    u64::try_from(secs).ok().map(|secs| UNIX_EPOCH + std::time::Duration::new(secs, micros * 1000))
}

/// Give the copy the evidence timestamps, because some tools report file times.
fn restore_times(file: &std::fs::File, item: &Item) -> io::Result<()> {
    let mut times = std::fs::FileTimes::new();
    if let Some(t) = parse_time(item.modified.as_ref()) {
        times = times.set_modified(t);
    }
    if let Some(t) = parse_time(item.accessed.as_ref()) {
        times = times.set_accessed(t);
    }
    #[cfg(windows)]
    if let Some(t) = parse_time(item.created.as_ref()) {
        use std::os::windows::fs::FileTimesExt;
        times = times.set_created(t);
    }
    file.set_times(times)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_is_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("ah-copy-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("a.lnk");
        std::fs::write(&dest, "data").unwrap();
        assert!(create_copy(&dest, 0).unwrap().is_none());
        let (_, other) = create_copy(&dest, 3).unwrap().unwrap();
        assert_eq!(other, dir.join("_2").join("a.lnk"));
        assert_eq!(std::fs::read_to_string(&dest).unwrap(), "data");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn times_round_trip() {
        let text = "2020-04-15 04:12:30".to_string();
        assert_eq!(unix_time(Ok(parse_time(Some(&text)).unwrap())), Some(text));
    }
}

/// Create a copy without ever writing over another one. Images list 8.3 short names
/// ("STARTT~1.LNK") beside the long ones, and Windows opens both as the same file, so an
/// empty twin would wipe the real artifact.
fn create_copy(dest: &Path, size: u64) -> io::Result<Option<(std::fs::File, PathBuf)>> {
    let taken = match std::fs::File::create_new(dest) {
        Ok(file) => return Ok(Some((file, dest.to_path_buf()))),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => e,
        Err(e) => return Err(e),
    };
    // Nothing to keep from an empty twin; one with content goes into a folder of its own.
    if size == 0 {
        return Ok(None);
    }
    let (Some(parent), Some(name)) = (dest.parent(), dest.file_name()) else { return Err(taken) };
    for n in 2..100 {
        let folder = parent.join(format!("_{n}"));
        std::fs::create_dir_all(&folder)?;
        match std::fs::File::create_new(folder.join(name)) {
            Ok(file) => return Ok(Some((file, folder.join(name)))),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(taken)
}

pub struct Extracted {
    /// Where the copy was written.
    pub path: PathBuf,
    pub sha256: String,
    /// Compared with the hash stored in the image; None when there is none.
    pub md5_ok: Option<bool>,
}

impl Source {
    pub fn open(path: &Path) -> Result<Source> {
        if path.is_dir() {
            return Ok(Source::Folder(path.to_path_buf()));
        }
        if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("ad1")) {
            let image = Ad1::open(path)?;
            let entries = image.entries()?;
            return Ok(Source::Ad1(image, entries));
        }
        if disk::is_image(path) {
            return Ok(Source::Disk(Box::new(Disk::open(path)?)));
        }
        bail!("evidence must be a folder, an .ad1 file or a disk image (.E01, .dd, .raw, .img, .001)")
    }

    pub fn items(&self) -> Vec<Item> {
        match self {
            Source::Ad1(image, entries) => entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.is_dir)
                .map(|(index, e)| {
                    let a = image.attributes(e);
                    let path = e.path.split_once("/[root]/").map_or(e.path.as_str(), |p| p.1).to_string();
                    Item {
                        path,
                        size: e.size,
                        index,
                        created: ad1_time(a.get(&0x8)),
                        modified: ad1_time(a.get(&0x9)),
                        accessed: ad1_time(a.get(&0x7)),
                        // AD1 keeps no MFT record number.
                        record: None,
                        md5: a.get(&0x5001).cloned(),
                        sha1: a.get(&0x5002).cloned(),
                    }
                })
                .collect(),
            Source::Folder(root) => walkdir::WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .filter_map(|e| {
                    let meta = e.metadata().ok()?;
                    let rel = e.path().strip_prefix(root).ok()?;
                    Some(Item {
                        path: rel.to_string_lossy().replace('\\', "/"),
                        size: meta.len(),
                        created: unix_time(meta.created()),
                        modified: unix_time(meta.modified()),
                        accessed: unix_time(meta.accessed()),
                        ..Item::default()
                    })
                })
                .collect(),
            Source::Disk(disk) => disk
                .files
                .iter()
                .enumerate()
                .map(|(index, f)| Item {
                    path: f.path.clone(),
                    size: f.size,
                    index,
                    created: f.created.clone(),
                    modified: f.modified.clone(),
                    accessed: f.accessed.clone(),
                    record: Some(f.record.to_string()),
                    ..Item::default()
                })
                .collect(),
        }
    }

    /// The whole file in memory; for small files only.
    pub fn read(&self, item: &Item) -> Result<Vec<u8>> {
        let mut data = Vec::new();
        match self {
            Source::Ad1(image, entries) => image.copy_to(&entries[item.index], &mut data)?,
            Source::Folder(root) => data = std::fs::read(root.join(&item.path))?,
            Source::Disk(disk) => disk.copy_to(item.index, &mut data)?,
        }
        Ok(data)
    }

    /// The file's content, handed to `out` piece by piece.
    pub fn copy_to(&self, item: &Item, out: &mut impl io::Write) -> Result<()> {
        match self {
            Source::Ad1(image, entries) => image.copy_to(&entries[item.index], out)?,
            Source::Folder(root) => {
                io::copy(&mut std::fs::File::open(root.join(&item.path))?, out)?;
            }
            Source::Disk(disk) => disk.copy_to(item.index, out)?,
        }
        Ok(())
    }

    /// The first `count` bytes, without reading the rest of the file.
    pub fn head(&self, item: &Item, count: usize) -> Result<Vec<u8>> {
        struct Head(Vec<u8>, usize);
        impl io::Write for Head {
            fn write(&mut self, data: &[u8]) -> io::Result<usize> {
                // Taking nothing once full stops the copy.
                let take = data.len().min(self.1 - self.0.len());
                self.0.extend_from_slice(&data[..take]);
                Ok(take)
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let mut head = Head(Vec::new(), count);
        let copied: Result<()> = (|| {
            match self {
                Source::Ad1(image, entries) => image.copy_to(&entries[item.index], &mut head)?,
                Source::Folder(root) => {
                    io::copy(&mut io::Read::take(std::fs::File::open(root.join(&item.path))?, count as u64), &mut head)?;
                }
                Source::Disk(disk) => disk.copy_to(item.index, &mut head)?,
            }
            Ok(())
        })();
        if head.0.len() < count {
            copied?;
        }
        Ok(head.0)
    }

    pub fn extract(&self, item: &Item, dest: &Path) -> Result<Extracted> {
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let Some((file, path)) = create_copy(dest, item.size)? else {
            return Ok(Extracted { path: dest.to_path_buf(), sha256: format!("{:x}", Sha256::digest([])), md5_ok: None });
        };
        let file = io::BufWriter::new(file);
        let mut out = Hashing { inner: file, md5: Md5::new(), sha256: Sha256::new() };
        let copied: Result<()> = (|| {
            self.copy_to(item, &mut out)?;
            out.flush()?;
            Ok(())
        })();
        if let Err(error) = copied {
            // An empty or cut-off copy must not be parsed as if it were the file.
            drop(out);
            let _ = std::fs::remove_file(&path);
            return Err(error);
        }
        restore_times(out.inner.get_ref(), item)?;
        let md5 = format!("{:x}", out.md5.finalize());
        Ok(Extracted {
            path,
            sha256: format!("{:x}", out.sha256.finalize()),
            md5_ok: item.md5.as_ref().map(|expected| expected.eq_ignore_ascii_case(&md5)),
        })
    }
}
