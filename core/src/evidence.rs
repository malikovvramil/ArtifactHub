//! Evidence sources. Both kinds are read-only and yield the same file records.
use crate::ad1::{self, Ad1, Entry};
use crate::case::{Case, Missed};
use crate::disk::{self, Disk};
use crate::engine::Progress;
use crate::stop;
use anyhow::{bail, Result};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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

/// The hashes of one evidence input, as it was read for this case.
pub struct InputHash {
    pub size: u64,
    pub sha256: String,
    pub md5: String,
    /// Worked out only when the image stores one to compare with.
    pub sha1: Option<String>,
    /// What whoever acquired the image stored in it (E01).
    pub stored_md5: Option<String>,
    pub stored_sha1: Option<String>,
}

impl InputHash {
    /// The stored hashes these bytes do not give.
    pub fn differs(&self) -> Vec<&'static str> {
        let mut differs = Vec::new();
        if self.stored_md5.as_ref().is_some_and(|h| *h != self.md5) {
            differs.push("MD5");
        }
        if self.stored_sha1.is_some() && self.stored_sha1 != self.sha1 {
            differs.push("SHA-1");
        }
        differs
    }
}

fn digest<D: Digest>(blocks: mpsc::Receiver<Arc<Vec<u8>>>) -> String {
    let mut hash = D::new();
    for block in blocks {
        hash.update(&block[..]);
    }
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Read an input from end to end once, hashing as it goes; "Cancel" and `abort` stop it.
pub fn hash_input(path: &Path, what: &str, progress: Progress, abort: &AtomicBool) -> Result<InputHash> {
    let mut raw = disk::raw(path)?;
    let (size, stored_md5, stored_sha1) = (raw.size, raw.md5.take(), raw.sha1.take());
    let with_sha1 = stored_sha1.is_some();
    let clock = Instant::now();
    // Each hash has a thread of its own, so reading does not wait for the sum of them.
    std::thread::scope(|scope| {
        let (md5_in, md5_out) = mpsc::sync_channel(4);
        let (sha256_in, sha256_out) = mpsc::sync_channel(4);
        let md5 = scope.spawn(move || digest::<Md5>(md5_out));
        let sha256 = scope.spawn(move || digest::<Sha256>(sha256_out));
        let mut feeds = vec![md5_in, sha256_in];
        let sha1 = with_sha1.then(|| {
            let (sha1_in, sha1_out) = mpsc::sync_channel(4);
            feeds.push(sha1_in);
            scope.spawn(move || digest::<sha1::Sha1>(sha1_out))
        });
        let (mut done, mut said) = (0u64, Instant::now());
        loop {
            stop::check()?;
            if abort.load(Ordering::Relaxed) {
                bail!("stopped with the run");
            }
            let mut block = Vec::with_capacity(1 << 20);
            raw.reader.by_ref().take(1 << 20).read_to_end(&mut block)?;
            if block.is_empty() {
                break;
            }
            done += block.len() as u64;
            let block = Arc::new(block);
            for feed in &feeds {
                feed.send(block.clone()).map_err(|_| anyhow::anyhow!("hashing stopped"))?;
            }
            if said.elapsed() >= Duration::from_secs(5) {
                progress(&format!("Hashing the {what}: {}%", done.min(size) * 100 / size.max(1)));
                said = Instant::now();
            }
        }
        if done < size {
            bail!("it ends early: {done} of {size} bytes could be read");
        }
        drop(feeds);
        let joined = |hash: std::thread::ScopedJoinHandle<String>| hash.join().map_err(|_| anyhow::anyhow!("hashing stopped"));
        let hashes = InputHash {
            size: done,
            md5: joined(md5)?,
            sha256: joined(sha256)?,
            sha1: sha1.map(joined).transpose()?,
            stored_md5,
            stored_sha1,
        };
        progress(&format!("Hashed the {what} in {:.1} s", clock.elapsed().as_secs_f32()));
        Ok(hashes)
    })
}

/// What an input of this kind is called.
fn input_name(kind: &str) -> &str {
    match kind {
        "disk" => "disk image",
        "memory" => "memory image",
        other => other,
    }
}

/// One input with its hashes, or why there are none.
pub struct Hashed {
    kind: &'static str,
    path: PathBuf,
    hash: Result<InputHash>,
}

/// The hashing that goes on beside a run.
pub struct Hashes<'a> {
    thread: std::thread::ScopedJoinHandle<'a, Vec<Hashed>>,
    any: bool,
}

impl Hashes<'_> {
    pub fn working(&self) -> bool {
        self.any && !self.thread.is_finished()
    }

    pub fn wait(self) -> Vec<Hashed> {
        self.thread.join().unwrap_or_default()
    }
}

/// Hash the inputs on a thread of their own while `work` goes on, so the run is not the longer
/// for it. `work` waits for them when it has the rest; ending without that stops the hashing.
pub fn with_hashes<T>(inputs: Vec<(&'static str, PathBuf)>, progress: Progress, work: impl for<'a> FnOnce(Hashes<'a>) -> T) -> T {
    struct Abort<'a>(&'a AtomicBool);
    impl Drop for Abort<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Relaxed);
        }
    }
    let abort = AtomicBool::new(false);
    let flag = stop::flag();
    let any = !inputs.is_empty();
    std::thread::scope(|scope| {
        let abort = &abort;
        let thread = scope.spawn(move || {
            stop::follow(flag);
            inputs
                .into_iter()
                .map(|(kind, path)| {
                    let hash = hash_input(&path, input_name(kind), progress, abort);
                    Hashed { kind, path, hash }
                })
                .collect()
        });
        let _abort = Abort(abort);
        work(Hashes { thread, any })
    })
}

/// Put the hashes into the case; what is wrong with an input is added to `failed`.
pub fn record_hashes(case: &Case, hashed: Vec<Hashed>, failed: &mut Vec<String>) -> Result<()> {
    for Hashed { kind, path, hash } in hashed {
        let name = input_name(kind);
        match hash {
            Ok(hash) => {
                case.note_input(kind, &path, Some(&hash), "")?;
                let differs = hash.differs();
                if !differs.is_empty() {
                    failed.push(format!("the {name} does not match the {} stored in it: it changed or was damaged after it was acquired", differs.join(" and ")));
                }
            }
            Err(error) => {
                case.note_input(kind, &path, None, &format!("not hashed: {error:#}"))?;
                failed.push(format!("the {name} could not be hashed: {error:#}"));
            }
        }
    }
    Ok(())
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

/// `dest`, moved out of the way of what is there under the same name: a folder of it that is a file
/// takes another name, and a file that is a folder goes into a folder of its own. Two names of the
/// evidence can come out like that once made safe for this computer.
pub(crate) fn out_of_the_way(dest: &Path, file: impl Fn(&Path) -> bool, folder: impl Fn(&Path) -> bool) -> PathBuf {
    let mut under = PathBuf::new();
    for part in dest.parent().into_iter().flat_map(Path::components) {
        under.push(part);
        if file(&under) {
            let name = part.as_os_str().to_string_lossy();
            for n in 2.. {
                under.set_file_name(format!("{name}_{n}"));
                if !file(&under) {
                    break;
                }
            }
        }
    }
    let Some(name) = dest.file_name() else { return dest.to_path_buf() };
    let mut placed = under.join(name);
    for n in 2.. {
        if !folder(&placed) {
            break;
        }
        let numbered = under.join(format!("_{n}"));
        if !file(&numbered) {
            placed = numbered.join(name);
        }
    }
    placed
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
        // A file of the evidence can have this folder's name.
        if folder.is_file() {
            continue;
        }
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
            let mut image = Ad1::open(path)?;
            let entries = image.entries();
            return Ok(Source::Ad1(image, entries));
        }
        if disk::is_image(path) {
            return Ok(Source::Disk(Box::new(Disk::open(path)?)));
        }
        bail!("evidence must be a folder, an .ad1 file or a disk image (.E01, .dd, .raw, .img, .001)")
    }

    pub fn items(&self) -> Vec<Item> {
        self.list().0
    }

    /// The file list, and what of the evidence could not be listed.
    pub fn list(&self) -> (Vec<Item>, Vec<Missed>) {
        let mut missed = Vec::new();
        let items = match self {
            Source::Ad1(image, entries) => {
                missed.clone_from(&image.missed);
                let mut kept = ad1::Kept::default();
                let items = entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.is_dir)
                .map(|(index, e)| {
                    let a = image.attributes(e, &mut kept);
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
                .collect();
                missed.extend(kept.missed());
                items
            }
            Source::Folder(root) => {
                let mut items = Vec::new();
                let relative = |path: &Path| path.strip_prefix(root).unwrap_or(path).to_string_lossy().replace('\\', "/");
                let mut miss = |path: Option<&Path>, reason: String| {
                    missed.push(Missed { area: "folder", item: path.map(relative).unwrap_or_default(), reason });
                };
                for entry in walkdir::WalkDir::new(root).follow_links(false) {
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => {
                            miss(e.path(), format!("could not be read: {e}"));
                            continue;
                        }
                    };
                    if entry.depth() > 0 && entry.file_type().is_symlink() {
                        miss(Some(entry.path()), "a link, not followed".into());
                    }
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    match entry.metadata() {
                        Ok(meta) => items.push(Item {
                            path: relative(entry.path()),
                            size: meta.len(),
                            created: unix_time(meta.created()),
                            modified: unix_time(meta.modified()),
                            accessed: unix_time(meta.accessed()),
                            ..Item::default()
                        }),
                        Err(e) => miss(Some(entry.path()), format!("could not be read: {e}")),
                    }
                }
                items
            }
            Source::Disk(disk) => {
                missed.extend(disk.notes.iter().map(|note| Missed { area: "disk image", item: String::new(), reason: note.clone() }));
                disk.files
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
                    .collect()
            }
        };
        (items, missed)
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
                    io::copy(&mut std::fs::File::open(root.join(&item.path))?.take(count as u64), &mut head)?;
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
        let dest = &out_of_the_way(dest, Path::is_file, Path::is_dir);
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
    fn a_file_and_a_folder_of_one_name_are_both_copied() {
        let dir = std::env::temp_dir().join(format!("ah-collide-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let from = dir.join("from");
        std::fs::create_dir_all(&from).unwrap();
        std::fs::write(from.join("made"), "data").unwrap();
        let source = Source::Folder(from);
        let item = Item { path: "made".into(), size: 4, ..Item::default() };
        let out = dir.join("out");
        let copy = |parts: &[&str]| source.extract(&item, &parts.iter().fold(out.clone(), |path, part| path.join(part))).unwrap().path;
        assert_eq!(copy(&["a"]), out.join("a"));
        assert_eq!(copy(&["a", "inner"]), out.join("a_2").join("inner"));
        assert_eq!(copy(&["b", "inner"]), out.join("b").join("inner"));
        assert_eq!(copy(&["b"]), out.join("_2").join("b"));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_a_folder_does_not_give_is_told() {
        let gone = Source::Folder(std::env::temp_dir().join(format!("ah-no-such-{}", std::process::id())));
        let (items, missed) = gone.list();
        assert!(items.is_empty());
        assert!(missed.len() == 1 && missed[0].area == "folder" && missed[0].reason.starts_with("could not be read"), "{missed:?}");
    }

    #[test]
    fn inputs_are_hashed_and_a_split_image_as_one() {
        let dir = std::env::temp_dir().join(format!("ah-inputs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a.001"), "made ").unwrap();
        std::fs::write(dir.join("a.002"), "up").unwrap();
        let mut hash = hash_input(&dir.join("a.001"), "disk image", &|_| {}, &AtomicBool::new(false)).unwrap();
        assert_eq!((hash.size, hash.md5.as_str()), (7, format!("{:x}", Md5::digest("made up")).as_str()));
        assert_eq!(hash.sha256, format!("{:x}", Sha256::digest("made up")));
        assert!(hash.differs().is_empty());
        hash.stored_md5 = Some("0".repeat(32));
        assert_eq!(hash.differs(), ["MD5"]);
        assert!(hash_input(&dir.join("a.001"), "disk image", &|_| {}, &AtomicBool::new(true)).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn times_round_trip() {
        let text = "2020-04-15 04:12:30".to_string();
        assert_eq!(unix_time(Ok(parse_time(Some(&text)).unwrap())), Some(text));
    }
}
