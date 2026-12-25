//! Disk images (E01, VHDX or raw): the partition table, then every file on each NTFS or FAT volume, read
//! without mounting anything. Nothing is ever written to the image.
mod fat;
mod vhdx;
#[cfg(test)]
mod ntfs_tests;

use crate::evidence::unix_time;
use anyhow::{anyhow, bail, Context, Result};
use ntfs::attribute_value::NtfsAttributeValue;
use ntfs::structured_values::NtfsFileNamespace;
use ntfs::{Ntfs, NtfsAttributeFlags, NtfsAttributeType, NtfsReadSeek};
use std::collections::{HashSet, VecDeque};
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

trait Image: Read + Seek + Send {}
impl<T: Read + Seek + Send> Image for T {}

type Reader = Box<dyn Image>;

pub struct DiskFile {
    /// Relative to the volume root; other volumes than the Windows one start with "Partition2/".
    pub path: String,
    pub size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub record: u64,
    volume: usize,
    /// The data stream; empty for the file's own content.
    stream: String,
    /// Why the content can not be read, when it can not.
    unreadable: Option<&'static str>,
}

enum System {
    Ntfs { start: u64, len: u64, ntfs: Box<Ntfs> },
    Fat(fat::Fat),
}

struct Volume {
    number: usize,
    len: u64,
    system: System,
}

pub struct Disk {
    image: Mutex<Reader>,
    volumes: Vec<Volume>,
    pub files: Vec<DiskFile>,
    /// Partitions that were left out, and why.
    pub notes: Vec<String>,
}

/// One partition of the image, seen as a device of its own.
struct Part<'a> {
    image: &'a mut Reader,
    start: u64,
    len: u64,
    at: u64,
}

impl Read for Part<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let room = self.len.saturating_sub(self.at).min(buf.len() as u64) as usize;
        if room == 0 {
            return Ok(0);
        }
        self.image.seek(SeekFrom::Start(self.start + self.at))?;
        let done = self.image.read(&mut buf[..room])?;
        self.at += done as u64;
        Ok(done)
    }
}

impl Seek for Part<'_> {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
        };
        self.at = at.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.at)
    }
}

/// A raw image cut into name.001, name.002, ...
struct Split {
    /// Each part with where it starts.
    parts: Vec<(File, u64, u64)>,
    len: u64,
    at: u64,
}

impl Split {
    fn open(first: &Path) -> Result<Split> {
        let mut parts = Vec::new();
        let mut len = 0;
        for number in 1.. {
            let path: PathBuf = if number == 1 { first.into() } else { first.with_extension(format!("{number:03}")) };
            if number > 1 && !path.is_file() {
                break;
            }
            let file = File::open(&path).with_context(|| format!("{} can not be opened", path.display()))?;
            let size = file.metadata()?.len();
            parts.push((file, len, size));
            len += size;
        }
        Ok(Split { parts, len, at: 0 })
    }
}

impl Read for Split {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let at = self.at;
        let Some((file, start, size)) = self.parts.iter_mut().find(|(_, start, size)| at >= *start && at < *start + *size) else {
            return Ok(0);
        };
        let room = (*start + *size - at).min(buf.len() as u64) as usize;
        file.seek(SeekFrom::Start(at - *start))?;
        let done = file.read(&mut buf[..room])?;
        self.at += done as u64;
        Ok(done)
    }
}

impl Seek for Split {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let at = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::Current(n) => self.at.checked_add_signed(n),
            SeekFrom::End(n) => self.len.checked_add_signed(n),
        };
        self.at = at.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "seek before the start"))?;
        Ok(self.at)
    }
}

/// The bytes an input's hash is taken over, and the hashes an E01 holds of them.
pub struct Raw {
    pub reader: Box<dyn Read + Send>,
    pub size: u64,
    pub md5: Option<String>,
    pub sha1: Option<String>,
}

/// An E01 is read as the media it holds, over all its segments, and a split raw image as its
/// parts joined; every other file as it is.
pub fn raw(path: &Path) -> Result<Raw> {
    let extension = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(match extension.as_str() {
        "e01" => {
            let reader = ewf::EwfReader::open(path).map_err(|e| anyhow!("the E01 image can not be read: {e}"))?;
            let stored = reader.stored_hashes();
            let size = reader.total_size();
            Raw { reader: Box::new(reader), size, md5: stored.md5.map(|h| hex(&h)), sha1: stored.sha1.map(|h| hex(&h)) }
        }
        "001" => {
            let parts = Split::open(path)?;
            let size = parts.len;
            Raw { reader: Box::new(parts), size, md5: None, sha1: None }
        }
        _ => {
            let file = File::open(path).with_context(|| format!("{} can not be opened", path.display()))?;
            let size = file.metadata()?.len();
            Raw { reader: Box::new(file), size, md5: None, sha1: None }
        }
    })
}

/// Is this a file the disk reader takes?
pub fn is_image(path: &Path) -> bool {
    let extension = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
    ["e01", "vhdx", "dd", "raw", "img", "001"].contains(&extension.as_str())
}

/// Fill as much of the buffer as the image has from there.
fn read_at(image: &mut Reader, offset: u64, buf: &mut [u8]) -> io::Result<usize> {
    image.seek(SeekFrom::Start(offset))?;
    let mut done = 0;
    while done < buf.len() {
        match image.read(&mut buf[done..])? {
            0 => break,
            n => done += n,
        }
    }
    Ok(done)
}

fn u32le(data: &[u8], at: usize) -> u64 {
    u64::from(u32::from_le_bytes(data[at..at + 4].try_into().expect("four bytes")))
}

fn u64le(data: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(data[at..at + 8].try_into().expect("eight bytes"))
}

/// Where each partition starts and how long it is, in bytes. An image of a single volume, with no
/// table, is one partition.
fn partitions(image: &mut Reader) -> Result<Vec<(u64, u64)>> {
    let len = image.seek(SeekFrom::End(0))?;
    let mut first = [0u8; 512];
    if read_at(image, 0, &mut first)? < 512 {
        bail!("the image is too small to be a disk");
    }
    // A FAT boot sector ends like a partition table does, so it is looked for first.
    if &first[3..11] == b"NTFS    " || &first[3..11] == b"-FVE-FS-" || fat::kind(&first).is_some() {
        return Ok(vec![(0, len)]);
    }
    if first[510..512] != [0x55, 0xAA] {
        bail!("no partition table and no NTFS or FAT volume at the start of the image");
    }
    let entries = |sector: &[u8; 512]| -> Vec<(u8, u64, u64)> {
        (0..4).map(|i| 446 + i * 16).map(|at| (sector[at + 4], u32le(sector, at + 8), u32le(sector, at + 12))).collect()
    };
    let mut found = Vec::new();
    if entries(&first).iter().any(|e| e.0 == 0xEE) {
        for sector in [512u64, 4096] {
            let mut header = [0u8; 512];
            if read_at(image, sector, &mut header)? < 512 || &header[..8] != b"EFI PART" {
                continue;
            }
            let (table, count, size) = (u64le(&header, 72), u32le(&header, 80).min(256), u32le(&header, 84));
            if !(128..=4096).contains(&size) {
                bail!("the partition table is damaged");
            }
            let mut data = vec![0u8; (count * size) as usize];
            read_at(image, table.saturating_mul(sector), &mut data)?;
            for entry in data.chunks_exact(size as usize).filter(|e| e[..16].iter().any(|b| *b != 0)) {
                let (start, end) = (u64le(entry, 32), u64le(entry, 40));
                if end >= start {
                    found.push((start.saturating_mul(sector), (end - start + 1).saturating_mul(sector)));
                }
            }
            return Ok(found);
        }
        bail!("the image says it has a GPT partition table, but none was found");
    }
    for (kind, start, sectors) in entries(&first) {
        if kind == 0 || sectors == 0 {
            continue;
        }
        if !matches!(kind, 0x05 | 0x0F | 0x85) {
            found.push((start * 512, sectors * 512));
            continue;
        }
        // Logical partitions form a chain of small tables inside the extended one.
        let (extended, mut next) = (start, start);
        for _ in 0..64 {
            let mut table = [0u8; 512];
            if read_at(image, next * 512, &mut table)? < 512 || table[510..512] != [0x55, 0xAA] {
                break;
            }
            let list = entries(&table);
            if list[0].0 != 0 && list[0].2 != 0 {
                found.push(((next + list[0].1) * 512, list[0].2 * 512));
            }
            if list[1].0 == 0 || list[1].1 == 0 {
                break;
            }
            next = extended + list[1].1;
        }
    }
    Ok(found)
}

/// Windows file time (100 ns since 1601) as text.
fn time(ticks: u64) -> Option<String> {
    let since = ticks.checked_sub(116_444_736_000_000_000)?;
    let text = unix_time(Ok(UNIX_EPOCH.checked_add(Duration::from_secs(since / 10_000_000))?))?;
    Some(format!("{text}.{:06}", since % 10_000_000 / 10))
}

/// Every file of one volume, walking the directories from the root.
fn walk(part: &mut Part, ntfs: &Ntfs, volume: usize, out: &mut Vec<DiskFile>, notes: &mut Vec<String>) -> Result<()> {
    let root = ntfs.root_directory(part)?;
    let mut folders = VecDeque::from([(root.file_record_number(), String::new())]);
    let mut entered = HashSet::from([root.file_record_number()]);
    let mut damaged = 0;
    while let Some((record, folder)) = folders.pop_front() {
        // Listed first, then looked at: the listing borrows the volume while it runs.
        let mut children = Vec::new();
        let listing = ntfs.file(part, record).and_then(|directory| {
            let index = directory.directory_index(part)?;
            let mut entries = index.entries();
            while let Some(entry) = entries.next(part) {
                let entry = entry?;
                let Some(Ok(name)) = entry.key() else { continue };
                // The short 8.3 name is the same file again.
                if name.namespace() != NtfsFileNamespace::Dos {
                    children.push((entry.file_reference().file_record_number(), name.name().to_string_lossy()));
                }
            }
            Ok(())
        });
        if listing.is_err() {
            damaged += 1;
        }
        for (child, name) in children {
            if name == "." {
                continue;
            }
            let path = if folder.is_empty() { name } else { format!("{folder}/{name}") };
            let Ok(file) = ntfs.file(part, child) else {
                damaged += 1;
                continue;
            };
            let (mut created, mut modified, mut accessed) = (None, None, None);
            if let Ok(info) = file.info() {
                created = time(info.creation_time().nt_timestamp());
                modified = time(info.modification_time().nt_timestamp());
                accessed = time(info.access_time().nt_timestamp());
            }
            if file.is_directory() && entered.insert(child) {
                folders.push_back((child, path.clone()));
            }
            let mut streams = Vec::new();
            let mut attributes = file.attributes();
            while let Some(item) = attributes.next(part) {
                let Ok(item) = item else {
                    damaged += 1;
                    break;
                };
                let Ok(attribute) = item.to_attribute() else { continue };
                if !matches!(attribute.ty(), Ok(NtfsAttributeType::Data)) {
                    continue;
                }
                let Ok(stream) = attribute.name().map(|n| n.to_string_lossy()) else { continue };
                streams.push((stream, attribute.value_length(), attribute.flags()));
            }
            // CompactOS keeps the real content compressed in a stream of its own.
            let compact = streams.iter().any(|s| s.0 == "WofCompressedData");
            for (stream, size, flags) in streams {
                // These two describe the volume itself and can be as large as it is.
                if (path == "$BadClus" && stream == "$Bad") || stream == "WofCompressedData" {
                    continue;
                }
                let unreadable = if flags.contains(NtfsAttributeFlags::COMPRESSED) {
                    Some("NTFS-compressed files can not be read yet")
                } else if flags.contains(NtfsAttributeFlags::ENCRYPTED) {
                    Some("the file is encrypted (EFS)")
                } else if compact && stream.is_empty() {
                    Some("files compressed by Windows (CompactOS) can not be read yet")
                } else {
                    None
                };
                out.push(DiskFile {
                    path: if stream.is_empty() { path.clone() } else { format!("{path}:{stream}") },
                    size,
                    created: created.clone(),
                    modified: modified.clone(),
                    accessed: accessed.clone(),
                    record: child,
                    volume,
                    stream,
                    unreadable,
                });
            }
        }
    }
    if damaged > 0 {
        notes.push(format!("{damaged} damaged records or folders were skipped"));
    }
    Ok(())
}

/// What an image that was taken for something else really is, from its first sector.
pub fn looks_like(path: &Path) -> Option<&'static str> {
    let mut first = [0u8; 512];
    File::open(path).ok()?.read_exact(&mut first).ok()?;
    if &first[..8] == b"vhdxfile" {
        Some("a VHDX disk image")
    } else if &first[..3] == b"EVF" {
        Some("an E01 disk image")
    } else if &first[3..11] == b"NTFS    " {
        Some("an NTFS disk image")
    } else if fat::kind(&first).is_some() {
        Some("a FAT disk image")
    } else if first[510..] == [0x55, 0xAA] && (0..4).all(|i| matches!(first[446 + i * 16], 0 | 0x80)) {
        Some("a disk image with a partition table")
    } else {
        None
    }
}

impl Disk {
    pub fn open(path: &Path) -> Result<Disk> {
        let extension = path.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let mut notes = Vec::new();
        let mut image: Reader = match extension.as_str() {
            "vhdx" => {
                let disk = vhdx::Vhdx::open(path)?;
                if disk.dirty {
                    notes.push("the VHDX was not closed cleanly: its last changes are in a log that is not read".into());
                }
                Box::new(disk)
            }
            "e01" => Box::new(ewf::EwfReader::open(path).map_err(|e| anyhow!("the E01 image can not be read: {e}"))?),
            "001" => Box::new(Split::open(path)?),
            _ => Box::new(File::open(path)?),
        };
        let mut volumes = Vec::new();
        let mut files = Vec::new();
        for (index, (start, len)) in partitions(&mut image)?.into_iter().enumerate() {
            let number = index + 1;
            let mut boot = [0u8; 512];
            if read_at(&mut image, start, &mut boot)? < 512 {
                notes.push(format!("partition {number} is outside the image"));
                continue;
            }
            if &boot[3..11] == b"-FVE-FS-" {
                notes.push(format!("partition {number} is encrypted with BitLocker and was not read"));
                continue;
            }
            if fat::kind(&boot).is_some() {
                match fat::Fat::open(&mut image, start, len) {
                    Ok((system, entries)) => {
                        let volume = volumes.len();
                        files.extend(entries.into_iter().map(|e| DiskFile {
                            path: e.path,
                            size: e.size,
                            created: e.created,
                            modified: e.modified,
                            accessed: e.accessed,
                            record: u64::from(e.first),
                            volume,
                            stream: String::new(),
                            unreadable: e.unreadable,
                        }));
                        volumes.push(Volume { number, len, system: System::Fat(system) });
                        notes.push(format!(
                            "partition {number} is FAT: its times are the local time of the computer that wrote them, not UTC"
                        ));
                    }
                    Err(e) => notes.push(format!("partition {number} can not be read: {e:#}")),
                }
                continue;
            }
            if &boot[3..11] != b"NTFS    " {
                notes.push(format!("partition {number} is neither NTFS nor FAT and was not read"));
                continue;
            }
            let mut part = Part { image: &mut image, start, len, at: 0 };
            let mut ntfs = match Ntfs::new(&mut part) {
                Ok(ntfs) => ntfs,
                Err(e) => {
                    notes.push(format!("partition {number} can not be read: {e}"));
                    continue;
                }
            };
            // A damaged partition is told about; the others are still read.
            let read = ntfs
                .read_upcase_table(&mut part)
                .map_err(anyhow::Error::from)
                .and_then(|()| walk(&mut part, &ntfs, volumes.len(), &mut files, &mut notes));
            if let Err(e) = read {
                notes.push(format!("partition {number} is damaged and can not be read: {e:#}"));
                continue;
            }
            volumes.push(Volume { number, len, system: System::Ntfs { start, len, ntfs: Box::new(ntfs) } });
        }
        if volumes.is_empty() {
            bail!("no readable NTFS or FAT volume in the image. {}", notes.join("; "));
        }
        // The Windows volume keeps plain paths; the others are told apart by their partition.
        let windows = |v: usize| files.iter().any(|f| f.volume == v && f.path.starts_with("Windows/System32/config/"));
        let main = (0..volumes.len()).find(|v| windows(*v)).unwrap_or_else(|| {
            (0..volumes.len()).max_by_key(|v| volumes[*v].len).unwrap_or(0)
        });
        for file in &mut files {
            if file.volume != main {
                file.path = format!("Partition{}/{}", volumes[file.volume].number, file.path);
            }
        }
        Ok(Disk { image: Mutex::new(image), volumes, files, notes })
    }

    /// Copy one listed file. The image is held only for each block, so several copies can run.
    pub fn copy_to(&self, index: usize, out: &mut impl Write) -> Result<()> {
        let file = &self.files[index];
        if let Some(why) = file.unreadable {
            bail!("{why}");
        }
        let volume = &self.volumes[file.volume];
        // A read that panicked must not stop every later one; each read seeks for itself.
        let lock = || self.image.lock().unwrap_or_else(|e| e.into_inner());
        let mut block = vec![0u8; 1 << 20];
        let (start, len, ntfs) = match &volume.system {
            System::Ntfs { start, len, ntfs } => (*start, *len, ntfs),
            System::Fat(fat) => {
                for (mut at, mut left) in fat.extents(file.record as u32, file.size)? {
                    while left > 0 {
                        let want = left.min(block.len() as u64) as usize;
                        let done = read_at(&mut lock(), at, &mut block[..want])?;
                        if done == 0 {
                            bail!("the image ends inside this file");
                        }
                        out.write_all(&block[..done])?;
                        at += done as u64;
                        left -= done as u64;
                    }
                }
                return Ok(());
            }
        };
        let mut image = lock();
        let mut part = Part { image: &mut image, start, len, at: 0 };
        let record = ntfs.file(&mut part, file.record)?;
        let item = record.data(&mut part, &file.stream).context("the file has no such data stream")??;
        let mut value: NtfsAttributeValue = item.to_attribute()?.value(&mut part)?;
        drop(image);
        loop {
            let done = {
                let mut image = lock();
                let mut part = Part { image: &mut image, start, len, at: 0 };
                value.read(&mut part, &mut block)?
            };
            if done == 0 {
                break;
            }
            out.write_all(&block[..done])?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn entry(sector: &mut [u8], number: usize, kind: u8, start: u32, sectors: u32) {
        let at = 446 + number * 16;
        sector[at + 4] = kind;
        sector[at + 8..at + 12].copy_from_slice(&start.to_le_bytes());
        sector[at + 12..at + 16].copy_from_slice(&sectors.to_le_bytes());
        sector[510..512].copy_from_slice(&[0x55, 0xAA]);
    }

    fn table(data: Vec<u8>) -> Result<Vec<(u64, u64)>> {
        let mut image: Reader = Box::new(Cursor::new(data));
        partitions(&mut image)
    }

    /// A FAT12 floppy in memory: a file, a deleted file and a folder with a long name.
    fn floppy() -> Vec<u8> {
        let mut data = vec![0u8; 64 * 512];
        data[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        data[11..13].copy_from_slice(&512u16.to_le_bytes());
        data[13] = 1;
        data[14] = 1;
        data[16] = 1;
        data[17] = 16;
        data[19] = 64;
        data[22] = 1;
        data[54..59].copy_from_slice(b"FAT12");
        data[510..512].copy_from_slice(&[0x55, 0xAA]);
        // Cluster 2 goes on to 3; cluster 4 is free (the deleted file); 5 ends the folder.
        data[512..521].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x03, 0xF0, 0xFF, 0x00, 0xF0, 0xFF]);
        let entry = |data: &mut [u8], at: usize, name: &[u8; 11], attribute: u8, first: u16, size: u32| {
            data[at..at + 11].copy_from_slice(name);
            data[at + 11] = attribute;
            data[at + 24..at + 26].copy_from_slice(&((44u16 << 9) | (3 << 5) | 7).to_le_bytes());
            data[at + 26..at + 28].copy_from_slice(&first.to_le_bytes());
            data[at + 28..at + 32].copy_from_slice(&size.to_le_bytes());
        };
        entry(&mut data, 1024, b"BIG     TXT", 0x20, 2, 600);
        entry(&mut data, 1056, b"OLD     TXT", 0x20, 4, 5);
        data[1056] = 0xE5;
        // A long name "Long folder" before its short entry.
        data[1088] = 0x41;
        data[1088 + 11] = 0x0F;
        for (i, at) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24].into_iter().enumerate() {
            data[1088 + at] = b"Long folder"[i];
        }
        entry(&mut data, 1120, b"LONGFO~1   ", 0x10, 5, 0);
        // Data starts after the boot sector, the table and one sector of root entries.
        let cluster = |n: usize| (3 + n - 2) * 512;
        data[cluster(2)..cluster(4)].fill(b'a');
        data[cluster(4)..cluster(4) + 5].copy_from_slice(b"gone!");
        let at = cluster(5);
        entry(&mut data, at, b".          ", 0x10, 5, 0);
        entry(&mut data, at + 32, b"EMPTY      ", 0x20, 0, 0);
        data
    }

    #[test]
    fn fat_volumes_are_read_with_deleted_files() {
        let path = std::env::temp_dir().join(format!("artifacthub-fat-{}.raw", std::process::id()));
        std::fs::write(&path, floppy()).unwrap();
        assert_eq!(looks_like(&path), Some("a FAT disk image"));
        let disk = Disk::open(&path).unwrap();
        let listed: Vec<_> = disk.files.iter().map(|f| (f.path.as_str(), f.size)).collect();
        assert_eq!(listed, [("BIG.TXT", 600), ("$Deleted/_LD.TXT", 5), ("Long folder/EMPTY", 0)]);
        assert_eq!(disk.files[0].modified.as_deref(), Some("2024-03-07 00:00:00.000000"));
        let content = |i: usize| {
            let mut out = Vec::new();
            disk.copy_to(i, &mut out).map(|_| out)
        };
        assert_eq!(content(0).unwrap(), vec![b'a'; 600]);
        assert_eq!(content(1).unwrap(), b"gone!");
        drop(disk);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn a_damaged_ntfs_partition_does_not_stop_the_others() {
        // A FAT partition, then one that starts like NTFS and has no file table behind it.
        let mut data = vec![0u8; 102 * 512];
        entry(&mut data[..512], 0, 1, 2, 64);
        entry(&mut data[..512], 1, 7, 70, 32);
        data[2 * 512..66 * 512].copy_from_slice(&floppy());
        let boot = &mut data[70 * 512..71 * 512];
        boot[..3].copy_from_slice(&[0xEB, 0x52, 0x90]);
        boot[3..11].copy_from_slice(b"NTFS    ");
        boot[11..13].copy_from_slice(&512u16.to_le_bytes());
        boot[13] = 1;
        boot[40..48].copy_from_slice(&31u64.to_le_bytes());
        boot[48..56].copy_from_slice(&4u64.to_le_bytes());
        boot[56..64].copy_from_slice(&8u64.to_le_bytes());
        boot[64] = 0xF6;
        boot[68] = 1;
        boot[510..512].copy_from_slice(&[0x55, 0xAA]);
        let path = std::env::temp_dir().join(format!("artifacthub-damaged-{}.raw", std::process::id()));
        std::fs::write(&path, data).unwrap();
        let disk = Disk::open(&path).unwrap();
        assert_eq!(disk.files.len(), 3);
        assert!(disk.notes.iter().any(|n| n.starts_with("partition 2 is damaged")), "{:?}", disk.notes);
        drop(disk);
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn partition_tables_are_read() {
        // MBR with one primary and an extended partition holding two logical ones.
        let mut mbr = vec![0u8; 100 * 512];
        entry(&mut mbr[..512], 0, 7, 2, 8);
        entry(&mut mbr[..512], 1, 0x0F, 20, 40);
        entry(&mut mbr[20 * 512..21 * 512], 0, 7, 1, 5);
        entry(&mut mbr[20 * 512..21 * 512], 1, 0x05, 10, 10);
        entry(&mut mbr[30 * 512..31 * 512], 0, 7, 2, 6);
        assert_eq!(table(mbr).unwrap(), vec![(2 * 512, 8 * 512), (21 * 512, 5 * 512), (32 * 512, 6 * 512)]);

        let mut gpt = vec![0u8; 100 * 512];
        entry(&mut gpt[..512], 0, 0xEE, 1, 99);
        gpt[512..520].copy_from_slice(b"EFI PART");
        gpt[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        gpt[512 + 80..512 + 84].copy_from_slice(&4u32.to_le_bytes());
        gpt[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        gpt[1024] = 1;
        gpt[1024 + 32..1024 + 40].copy_from_slice(&40u64.to_le_bytes());
        gpt[1024 + 40..1024 + 48].copy_from_slice(&49u64.to_le_bytes());
        assert_eq!(table(gpt).unwrap(), vec![(40 * 512, 10 * 512)]);

        let mut volume = vec![0u8; 1024];
        volume[3..11].copy_from_slice(b"NTFS    ");
        assert_eq!(table(volume).unwrap(), vec![(0, 1024)]);
        assert!(table(vec![0u8; 1024]).is_err() && table(vec![0u8; 10]).is_err());
        assert_eq!(time(132_000_000_000_000_000 + 1234560).unwrap(), "2019-04-17 18:40:00.123456");
    }
}
