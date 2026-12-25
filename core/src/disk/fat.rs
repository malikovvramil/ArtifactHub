//! FAT12, FAT16 and FAT32 volumes, read from their directory entries. Deleted files are listed
//! under "$Deleted/" when their space has not been used again.
use super::{read_at, Reader};
use anyhow::{bail, Result};
use std::collections::{HashSet, VecDeque};
use std::io::{Seek, SeekFrom};

/// Cluster numbers that end a chain: the last-cluster and bad-cluster marks.
const END: u32 = u32::MAX;
/// A directory is at most 65536 entries of 32 bytes.
const MAX_DIR: usize = 2 << 20;
/// Folders are not entered past this length of path, or nesting would cost memory without end.
const MAX_PATH: usize = 4096;
/// The name of a folder's link to itself, its first entry.
const DOT: &[u8; 11] = b".          ";

pub struct Fat {
    /// Where cluster 2 starts, from the start of the image.
    data: u64,
    cluster: u64,
    /// The next cluster of each cluster; 0 is free.
    table: Vec<u32>,
    /// Folders that are there now and could not be entered.
    pub skipped: usize,
    /// Folders whose entries are not all in the image.
    pub cut: usize,
    /// How long the boot sector says the volume is.
    pub size: u64,
}

pub struct Entry {
    pub path: String,
    pub size: u64,
    pub created: Option<String>,
    pub modified: Option<String>,
    pub accessed: Option<String>,
    pub first: u32,
    pub unreadable: Option<&'static str>,
}

fn u16le(data: &[u8], at: usize) -> u32 {
    u32::from(u16::from_le_bytes([data[at], data[at + 1]]))
}

/// The file system name in a boot sector, if this is the start of a FAT volume.
pub fn kind(boot: &[u8]) -> Option<&'static str> {
    if boot.len() < 512 || !matches!(boot[0], 0xEB | 0xE9) {
        return None;
    }
    let sector = u16le(boot, 11);
    let sane = matches!(sector, 512 | 1024 | 2048 | 4096) && boot[13].is_power_of_two() && u16le(boot, 14) > 0 && matches!(boot[16], 1 | 2);
    if !sane {
        None
    } else if &boot[82..87] == b"FAT32" {
        Some("FAT32")
    } else if &boot[54..57] == b"FAT" {
        Some("FAT12/16")
    } else {
        None
    }
}

/// Date and time words as text. FAT keeps the local time of the computer that wrote them.
fn time(date: u32, clock: u32, hundredths: u8) -> Option<String> {
    let (year, month, day) = (1980 + (date >> 9), (date >> 5) & 15, date & 31);
    // At most 199; anything more is damage and would move the seconds.
    let hundredths = if hundredths < 200 { hundredths } else { 0 };
    let (hour, minute, second) = (clock >> 11, (clock >> 5) & 63, (clock & 31) * 2 + u32::from(hundredths) / 100);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year % 4 == 0 && year != 2100 => 29,
        2 => 28,
        _ => 0,
    };
    if day == 0 || day > days || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    Some(format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}.{:06}", u32::from(hundredths) % 100 * 10_000))
}

/// Names come from the evidence and later become paths, so they must stay one component.
fn safe(name: String) -> String {
    let name: String = name.chars().map(|c| if c.is_control() || "/\\:".contains(c) { '_' } else { c }).collect();
    if name.is_empty() || name == "." || name == ".." {
        "_".into()
    } else {
        name
    }
}

fn short_name(entry: &[u8], deleted: bool) -> String {
    let part = |bytes: &[u8], lower: bool| {
        let text: String = bytes.iter().map(|&b| b as char).collect::<String>().trim_end_matches(' ').to_string();
        if lower {
            text.to_lowercase()
        } else {
            text
        }
    };
    let mut base = entry[..8].to_vec();
    base[0] = match (deleted, base[0]) {
        // Deleting overwrote the first letter.
        (true, _) => b'_',
        (false, 0x05) => 0xE5,
        (false, b) => b,
    };
    let (name, extension) = (part(&base, entry[12] & 0x08 != 0), part(&entry[8..11], entry[12] & 0x10 != 0));
    if extension.is_empty() {
        name
    } else {
        format!("{name}.{extension}")
    }
}

/// What the parts of a long name carry to say which short entry they belong to.
fn checksum(name: &[u8]) -> u8 {
    name.iter().fold(0, |sum: u8, &b| sum.rotate_right(1).wrapping_add(b))
}

impl Fat {
    /// Read the volume at `start` and list it.
    pub fn open(image: &mut Reader, start: u64, len: u64) -> Result<(Fat, Vec<Entry>)> {
        let mut boot = [0u8; 512];
        if read_at(image, start, &mut boot)? < 512 || kind(&boot).is_none() {
            bail!("not a FAT volume");
        }
        let sector = u64::from(u16le(&boot, 11));
        let per_cluster = u64::from(boot[13]);
        let reserved = u64::from(u16le(&boot, 14));
        let copies = u64::from(boot[16]);
        let root_entries = u64::from(u16le(&boot, 17));
        let long = |at: usize| u64::from(u32::from_le_bytes([boot[at], boot[at + 1], boot[at + 2], boot[at + 3]]));
        let total = match u16le(&boot, 19) {
            0 => long(32),
            n => u64::from(n),
        };
        let table_sectors = match u16le(&boot, 22) {
            0 => long(36),
            n => u64::from(n),
        };
        let root_sectors = (root_entries * 32).div_ceil(sector);
        let first_data = reserved + copies * table_sectors + root_sectors;
        if table_sectors == 0 || total <= first_data {
            bail!("the boot sector is damaged");
        }
        let clusters = (total - first_data) / per_cluster;
        // Only FAT32 leaves the 16-bit table size empty. A small volume can be formatted as FAT32
        // too, so the number of clusters alone only tells FAT12 from FAT16.
        let bits: u64 = if u16le(&boot, 22) == 0 { 32 } else if clusters < 4085 { 12 } else { 16 };

        // FAT32 can keep only one of its tables up to date, and says which.
        let active = if bits == 32 && boot[40] & 0x80 != 0 { u64::from(boot[40] & 0x0F) } else { 0 };
        let table_at = start + (reserved + if active < copies { active * table_sectors } else { 0 }) * sector;
        // No larger than the volume and the image have room for, whatever the boot sector claims.
        let room = image.seek(SeekFrom::End(0))?.saturating_sub(table_at);
        let size = (table_sectors * sector).min(((clusters + 2) * bits).div_ceil(8)).min(len).min(room).min(512 << 20);
        let mut raw = vec![0u8; size as usize];
        let got = read_at(image, table_at, &mut raw)?;
        raw.truncate(got);
        let count = ((clusters + 2) as usize).min(raw.len() * 8 / bits as usize);
        let mut table = Vec::with_capacity(count);
        for i in 0..count {
            let (value, last) = match bits {
                12 => {
                    let at = i + i / 2;
                    if at + 1 >= raw.len() {
                        break;
                    }
                    let pair = u16le(&raw, at);
                    (if i % 2 == 0 { pair & 0xFFF } else { pair >> 4 }, 0xFF7)
                }
                16 => (u16le(&raw, i * 2), 0xFFF7),
                _ => (u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]) & 0x0FFF_FFFF, 0x0FFF_FFF7),
            };
            table.push(if value >= last { END } else { value });
        }

        let mut fat = Fat {
            data: start + first_data * sector,
            cluster: sector * per_cluster,
            table,
            skipped: 0,
            cut: 0,
            size: total * sector,
        };
        // FAT32 keeps the root folder in a chain like any other; before it, it had a place of its own.
        let (region, root) = if bits == 32 {
            let root = long(44) as u32;
            if !fat.valid(root) {
                bail!("the boot sector or the file allocation table is damaged");
            }
            (None, root)
        } else {
            let mut region = vec![0u8; (root_entries * 32) as usize];
            let got = read_at(image, start + (reserved + copies * table_sectors) * sector, &mut region)?;
            // The root folder is cut unless its end was read.
            fat.cut += usize::from(got < region.len() && region[..got].chunks_exact(32).all(|e| e[0] != 0));
            region.truncate(got);
            (Some(region), 0)
        };
        let (entries, skipped, cut) = fat.walk(image, region, root, bits == 32)?;
        fat.skipped = skipped;
        fat.cut += cut;
        Ok((fat, entries))
    }

    fn valid(&self, cluster: u32) -> bool {
        cluster >= 2 && (cluster as usize) < self.table.len()
    }

    fn free(&self, cluster: u32) -> bool {
        self.valid(cluster) && self.table[cluster as usize] == 0
    }

    /// The clusters of a file or folder. A deleted one has lost its chain, so it is taken to lie
    /// in one piece, which is only a good guess while those clusters are still free. A damaged
    /// chain can loop and then never ends here, so the caller has to stop.
    fn chain(&self, first: u32) -> impl Iterator<Item = u32> + '_ {
        let guess = self.free(first);
        std::iter::successors(self.valid(first).then_some(first), move |&cluster| {
            let next = if guess { cluster + 1 } else { self.table[cluster as usize] };
            (if guess { self.free(next) } else { self.valid(next) }).then_some(next)
        })
    }

    /// For each cluster, how many free ones there are in a row from it.
    fn free_runs(&self) -> Vec<u32> {
        let mut runs = vec![0u32; self.table.len() + 1];
        for cluster in (2..self.table.len()).rev() {
            if self.table[cluster] == 0 {
                runs[cluster] = runs[cluster + 1] + 1;
            }
        }
        runs
    }

    /// Where the bytes of a file are in the image, as (offset, length) runs.
    pub fn extents(&self, first: u32, size: u64) -> Result<Vec<(u64, u64)>> {
        let need = size.div_ceil(self.cluster) as usize;
        let clusters: Vec<u32> = self.chain(first).take(need.min(self.table.len())).collect();
        let mut seen = HashSet::new();
        if clusters.len() < need || !clusters.iter().all(|c| seen.insert(*c)) {
            bail!("the file's cluster chain is broken");
        }
        let mut runs: Vec<(u64, u64)> = Vec::new();
        let mut left = size;
        for cluster in clusters {
            let at = self.data + u64::from(cluster - 2) * self.cluster;
            let take = left.min(self.cluster);
            left -= take;
            match runs.last_mut() {
                Some(run) if run.0 + run.1 == at => run.1 += take,
                _ => runs.push((at, take)),
            }
        }
        Ok(runs)
    }

    /// The entries of the folder that starts at `first`, as far as the one that ends it. No cluster
    /// is read into two folders, so loops and crossed chains cost no more than the volume holds.
    /// True when the image ends before the folder does.
    fn folder(&self, image: &mut Reader, first: u32, deleted: bool, seen: &mut HashSet<u32>) -> Result<(Vec<u8>, bool)> {
        let mut out = Vec::new();
        let mut cut = false;
        for cluster in self.chain(first) {
            let at = self.data + u64::from(cluster - 2) * self.cluster;
            if deleted {
                // A freed cluster is this folder only while it still starts like one, and the
                // guess at what follows stops where another folder starts.
                let mut head = [0u8; 11];
                let got = read_at(image, at, &mut head)?;
                cut |= got < head.len();
                let starts = got == head.len() && &head == DOT;
                if starts != out.is_empty() {
                    break;
                }
            }
            if !seen.insert(cluster) {
                break;
            }
            let mut block = vec![0u8; self.cluster as usize];
            let got = read_at(image, at, &mut block)?;
            block.truncate(got);
            let ended = block.chunks_exact(32).any(|e| e[0] == 0);
            // Less than a cluster is the end of the image, not of the folder.
            let short = got < self.cluster as usize;
            cut |= short && !ended;
            out.append(&mut block);
            if ended || short || out.len() >= MAX_DIR {
                break;
            }
        }
        Ok((out, cut))
    }

    /// `region` is the root folder of FAT12 and FAT16; FAT32 has it at cluster `root`.
    fn walk(&self, image: &mut Reader, mut region: Option<Vec<u8>>, root: u32, wide: bool) -> Result<(Vec<Entry>, usize, usize)> {
        let mut out = Vec::new();
        let mut skipped = 0;
        let mut cut = 0;
        let mut entered = HashSet::from([root]);
        let mut seen = HashSet::new();
        let free = self.free_runs();
        // (first cluster, path, whether the folder itself was deleted)
        let mut folders = VecDeque::from([(root, String::new(), false)]);
        while let Some((start, folder, gone)) = folders.pop_front() {
            let content = match region.take() {
                Some(region) => region,
                None => {
                    let (content, short) = self.folder(image, start, gone, &mut seen)?;
                    cut += usize::from(short);
                    content
                }
            };
            let mut long: Vec<u16> = Vec::new();
            let mut long_deleted = false;
            let mut long_sum = 0;
            for entry in content.chunks_exact(32) {
                if entry[0] == 0 {
                    break;
                }
                let erased = entry[0] == 0xE5;
                if entry[11] & 0x3F == 0x0F {
                    // The parts of a long name come last part first; the last one is marked 0x40.
                    if long_deleted != erased || long_sum != entry[13] || (!erased && entry[0] & 0x40 != 0) {
                        long.clear();
                    }
                    (long_deleted, long_sum) = (erased, entry[13]);
                    let part = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].map(|at| u16le(entry, at) as u16);
                    let used: Vec<u16> = part.into_iter().take_while(|&c| c != 0 && c != 0xFFFF).collect();
                    long.splice(0..0, used);
                    long.truncate(260);
                    continue;
                }
                let full = std::mem::take(&mut long);
                // The volume label, and the folder's links to itself and its parent.
                if entry[11] & 0x08 != 0 || entry.starts_with(DOT) || entry.starts_with(b"..         ") {
                    continue;
                }
                let deleted = gone || erased;
                // A long name left behind by another entry does not fit this one's checksum. Deleting
                // overwrote a letter of the short name, so that can not be checked then; 0 is taken
                // as never written.
                let fits = long_deleted == erased && (erased || long_sum == 0 || long_sum == checksum(&entry[..11]));
                let name = safe(if !full.is_empty() && fits {
                    String::from_utf16_lossy(&full)
                } else {
                    short_name(entry, erased)
                });
                let path = match (folder.is_empty(), deleted && !gone) {
                    (true, false) => name,
                    (true, true) => format!("$Deleted/{name}"),
                    (false, true) => format!("$Deleted/{folder}/{name}"),
                    (false, false) => format!("{folder}/{name}"),
                };
                let first = u16le(entry, 26) | if wide { u16le(entry, 20) << 16 } else { 0 };
                if entry[11] & 0x10 != 0 {
                    let readable = self.valid(first) && (!deleted || self.free(first));
                    if readable && path.len() <= MAX_PATH && entered.insert(first) {
                        folders.push_back((first, path, deleted));
                    } else if !deleted {
                        skipped += 1;
                    }
                    continue;
                }
                let size = u64::from(u32::from_le_bytes([entry[28], entry[29], entry[30], entry[31]]));
                let need = size.div_ceil(self.cluster) as usize;
                let unreadable = if !deleted || size == 0 {
                    None
                } else if !self.free(first) {
                    Some("deleted, and its space belongs to another file now")
                } else if (free[first as usize] as usize) < need {
                    Some("deleted, and part of its space has been used again")
                } else {
                    None
                };
                out.push(Entry {
                    path,
                    size,
                    created: time(u16le(entry, 16), u16le(entry, 14), entry[13]),
                    modified: time(u16le(entry, 24), u16le(entry, 22), 0),
                    accessed: time(u16le(entry, 18), 0, 0),
                    first,
                    unreadable,
                });
            }
        }
        Ok((out, skipped, cut))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    const LAST: u32 = 0x0FFF_FFFF;

    /// A FAT16 or FAT32 volume in memory: 512-byte clusters and two tables.
    #[derive(Clone)]
    struct Volume {
        data: Vec<u8>,
        wide: bool,
        reserved: usize,
        table: usize,
        root: usize,
    }

    impl Volume {
        fn new(wide: bool, clusters: usize) -> Volume {
            let (reserved, root) = if wide { (32, 0) } else { (1, 32) };
            let table = ((clusters + 2) * if wide { 4 } else { 2 }).div_ceil(512);
            let total = reserved + 2 * table + root + clusters;
            let mut data = vec![0u8; total * 512];
            data[..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
            data[11..13].copy_from_slice(&512u16.to_le_bytes());
            data[13] = 1;
            data[14] = reserved as u8;
            data[16] = 2;
            data[32..36].copy_from_slice(&(total as u32).to_le_bytes());
            if wide {
                data[36..40].copy_from_slice(&(table as u32).to_le_bytes());
                data[44] = 2;
                data[82..90].copy_from_slice(b"FAT32   ");
            } else {
                data[17..19].copy_from_slice(&512u16.to_le_bytes());
                data[22..24].copy_from_slice(&(table as u16).to_le_bytes());
                data[54..62].copy_from_slice(b"FAT16   ");
            }
            let mut volume = Volume { data, wide, reserved, table, root };
            volume.chain(&[0]);
            volume.chain(&[1]);
            if wide {
                volume.chain(&[2]);
            }
            volume
        }

        fn set(&mut self, cluster: u32, value: u32) {
            let width = if self.wide { 4 } else { 2 };
            for copy in 0..2 {
                let at = (self.reserved + copy * self.table) * 512 + cluster as usize * width;
                self.data[at..at + width].copy_from_slice(&value.to_le_bytes()[..width]);
            }
        }

        fn chain(&mut self, clusters: &[u32]) {
            for (i, &cluster) in clusters.iter().enumerate() {
                self.set(cluster, clusters.get(i + 1).copied().unwrap_or(LAST));
            }
        }

        fn at(&self, cluster: u32) -> usize {
            (self.reserved + 2 * self.table + self.root + cluster as usize - 2) * 512
        }

        fn root_at(&self) -> usize {
            if self.wide { self.at(2) } else { (self.reserved + 2 * self.table) * 512 }
        }

        /// A short entry; returns where the next one goes.
        fn short(&mut self, at: usize, name: &[u8; 11], attribute: u8, first: u32, size: u32) -> usize {
            let entry = &mut self.data[at..at + 32];
            entry[..11].copy_from_slice(name);
            entry[11] = attribute;
            entry[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
            entry[24..26].copy_from_slice(&((44u16 << 9) | (3 << 5) | 7).to_le_bytes());
            entry[26..28].copy_from_slice(&(first as u16).to_le_bytes());
            entry[28..32].copy_from_slice(&size.to_le_bytes());
            at + 32
        }

        /// The parts of a long name, last part first; returns where the short entry goes.
        fn long(&mut self, mut at: usize, name: &str, sum: u8, deleted: bool) -> usize {
            let units: Vec<u16> = name.encode_utf16().collect();
            let parts: Vec<_> = units.chunks(13).collect();
            for (number, part) in parts.iter().enumerate().rev() {
                let entry = &mut self.data[at..at + 32];
                let last = if number + 1 == parts.len() { 0x40 } else { 0 };
                entry[0] = if deleted { 0xE5 } else { last | (number as u8 + 1) };
                entry[11] = 0x0F;
                entry[13] = sum;
                for (i, slot) in [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30].into_iter().enumerate() {
                    let unit = part.get(i).copied().unwrap_or(if i == part.len() { 0 } else { 0xFFFF });
                    entry[slot..slot + 2].copy_from_slice(&unit.to_le_bytes());
                }
                at += 32;
            }
            at
        }

        /// Entries that are not listed and do not end a folder.
        fn pad(&mut self, from: usize, to: usize) {
            for at in (from..to).step_by(32) {
                self.short(at, b"LABEL      ", 0x08, 0, 0);
            }
        }

        fn open(&self) -> Result<(Fat, Vec<Entry>)> {
            open(self.data.clone())
        }
    }

    fn open(data: Vec<u8>) -> Result<(Fat, Vec<Entry>)> {
        let len = data.len() as u64;
        let mut image: Reader = Box::new(Cursor::new(data));
        Fat::open(&mut image, 0, len)
    }

    fn content(fat: &Fat, data: &[u8], entry: &Entry) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        for (at, len) in fat.extents(entry.first, entry.size)? {
            out.extend_from_slice(&data[at as usize..(at + len) as usize]);
        }
        Ok(out)
    }

    fn paths(entries: &[Entry]) -> Vec<&str> {
        entries.iter().map(|e| e.path.as_str()).collect()
    }

    fn sixteen() -> Volume {
        let mut v = Volume::new(false, 4200);
        let long = "A rather long file name.txt";
        let mut at = v.long(v.root_at(), long, checksum(b"ARATHE~1TXT"), false);
        let first = at;
        at = v.short(at, b"ARATHE~1TXT", 0x20, 2, 700);
        v.data[first + 13] = 150;
        v.data[first + 14..first + 16].copy_from_slice(&((13u16 << 11) | (30 << 5) | 10).to_le_bytes());
        v.data[first + 16..first + 18].copy_from_slice(&((44u16 << 9) | (2 << 5) | 29).to_le_bytes());
        // 30 February does not exist, and FAT16 has no use for the high half of the cluster.
        v.data[first + 18..first + 20].copy_from_slice(&((44u16 << 9) | (2 << 5) | 30).to_le_bytes());
        v.data[first + 20] = 7;
        v.chain(&[2, 4]);
        v.chain(&[3]);
        at = v.short(at, b"OTHER   BIN", 0x20, 3, 512);
        at = v.long(at, "stale name", checksum(b"SOMEONE    ").max(1), false);
        at = v.short(at, b"NEW     TXT", 0x20, 0, 0);
        at = v.long(at, "gone file.log", 9, true);
        let gone = at;
        at = v.short(at, b"GONEFI~1LOG", 0x20, 10, 600);
        v.data[gone] = 0xE5;
        let lost = at;
        at = v.short(at, b"LOST    BIN", 0x20, 3, 100);
        v.data[lost] = 0xE5;
        at = v.short(at, b"LOOP    BIN", 0x20, 20, 5000);
        v.set(20, 21);
        v.set(21, 20);
        v.short(at, b"SUB        ", 0x10, 30, 0);
        // A folder whose chain loops and has no end, holding links to itself and to nothing.
        let mut at = v.short(v.at(30), DOT, 0x10, 30, 0);
        at = v.short(at, b"..         ", 0x10, 0, 0);
        at = v.short(at, b"SELF       ", 0x10, 30, 0);
        at = v.short(at, b"BADLINK    ", 0x10, 0xFFF0, 0);
        at = v.short(at, b"IN      TXT", 0x20, 0, 0);
        v.pad(at, v.at(30) + 512);
        v.pad(v.at(31), v.at(31) + 512);
        v.set(30, 31);
        v.set(31, 30);
        let (a, b, ten) = (v.at(2), v.at(4), v.at(10));
        v.data[a..a + 512].fill(b'a');
        v.data[b..b + 512].fill(b'b');
        v.data[ten..ten + 600].fill(b'g');
        v
    }

    #[test]
    fn fat16_is_read() {
        let v = sixteen();
        let (fat, entries) = v.open().unwrap();
        // The folder's link to itself and the one to nothing.
        assert_eq!(fat.skipped, 2);
        assert_eq!(
            paths(&entries),
            ["A rather long file name.txt", "OTHER.BIN", "NEW.TXT", "$Deleted/gone file.log", "$Deleted/_OST.BIN", "LOOP.BIN", "SUB/IN.TXT"]
        );
        let first = &entries[0];
        assert_eq!(first.first, 2);
        assert_eq!(first.created.as_deref(), Some("2024-02-29 13:30:21.500000"));
        assert_eq!(first.modified.as_deref(), Some("2024-03-07 00:00:00.000000"));
        assert_eq!(first.accessed, None);
        let mut whole = vec![b'a'; 512];
        whole.resize(700, b'b');
        assert_eq!(content(&fat, &v.data, first).unwrap(), whole);
        assert_eq!(entries[3].unreadable, None);
        assert_eq!(content(&fat, &v.data, &entries[3]).unwrap(), vec![b'g'; 600]);
        assert!(entries[4].unreadable.is_some());
        assert!(content(&fat, &v.data, &entries[5]).is_err());
    }

    #[test]
    fn fat32_is_read_past_sixteen_bits() {
        let mut v = Volume::new(true, 70_000);
        v.chain(&[2, 69_000]);
        v.pad(v.at(2), v.at(2) + 512);
        let mut at = v.short(v.at(69_000), b"HIGH    BIN", 0x20, 66_000, 600);
        v.chain(&[66_000, 66_001]);
        let deleted = at;
        at = v.short(at, b"OLDDIR     ", 0x10, 100, 0);
        v.data[deleted] = 0xE5;
        // A folder now in use lies right behind the deleted one and must not be taken for part of it.
        v.short(at, b"LIVE       ", 0x10, 102, 0);
        let at = v.short(v.at(100), DOT, 0x10, 100, 0);
        v.pad(at, v.at(100) + 512);
        v.pad(v.at(101), v.at(101) + 512);
        v.short(v.at(101), b"INSIDE  TXT", 0x20, 0, 0);
        let at = v.short(v.at(102), DOT, 0x10, 102, 0);
        v.short(at, b"KEPT    TXT", 0x20, 0, 0);
        let high = v.at(66_000);
        v.data[high..high + 600].fill(b'h');
        let (fat, entries) = v.open().unwrap();
        assert_eq!(paths(&entries), ["HIGH.BIN", "$Deleted/_LDDIR/INSIDE.TXT", "LIVE/KEPT.TXT"]);
        assert_eq!(content(&fat, &v.data, &entries[0]).unwrap(), vec![b'h'; 600]);
    }

    #[test]
    fn a_small_fat32_volume_uses_the_table_it_names() {
        let mut v = Volume::new(true, 100);
        v.short(v.root_at(), b"ONE     BIN", 0x20, 3, 600);
        v.chain(&[3, 5]);
        // Only the second table is up to date.
        v.data[40] = 0x81;
        let first = v.reserved * 512;
        v.data[first..first + v.table * 512].fill(0);
        let (fat, entries) = v.open().unwrap();
        assert_eq!(paths(&entries), ["ONE.BIN"]);
        assert_eq!(fat.extents(3, 600).unwrap(), [(v.at(3) as u64, 512), (v.at(5) as u64, 88)]);
    }

    #[test]
    fn a_folder_past_the_end_of_the_image_is_counted() {
        let mut v = Volume::new(false, 4200);
        v.short(v.root_at(), b"USERS      ", 0x10, 2000, 0);
        v.chain(&[2000]);
        let at = v.short(v.at(2000), DOT, 0x10, 2000, 0);
        v.short(at, b"SECRET  TXT", 0x20, 0, 0);
        let (fat, entries) = v.open().unwrap();
        assert_eq!((fat.cut, fat.size, entries.len()), (0, v.data.len() as u64, 1));
        // Cut off before the folder, then in the middle of it after its first entry.
        for keep in [v.at(1000), v.at(2000) + 40] {
            let (fat, entries) = open(v.data[..keep].to_vec()).unwrap();
            assert!(fat.cut == 1 && entries.is_empty(), "{keep}");
        }
    }

    #[test]
    fn damaged_boot_sectors_do_not_panic() {
        let mut small = Volume::new(true, 100);
        small.short(small.root_at(), b"ONE     BIN", 0x20, 3, 600);
        for v in [sixteen(), small] {
            let walk = |data: Vec<u8>| {
                if let Ok((fat, entries)) = open(data) {
                    for entry in &entries {
                        let _ = fat.extents(entry.first, entry.size);
                    }
                }
            };
            for at in 11..52 {
                for value in [0, 1, 2, 0x10, 0x80, 0xFF] {
                    let mut data = v.data.clone();
                    data[at] = value;
                    walk(data);
                }
            }
            // The largest sizes the fields can claim.
            for (at, len) in [(13, 1), (14, 2), (17, 2), (19, 2), (22, 2), (32, 4), (36, 4), (44, 4)] {
                let mut data = v.data.clone();
                data[at..at + len].fill(0xFF);
                walk(data.clone());
                data[11..13].copy_from_slice(&4096u16.to_le_bytes());
                data[13] = 128;
                walk(data);
            }
            for len in [0, 100, 511, 512, 513, 2000, v.at(2), v.root_at() + 40, v.at(30) + 7] {
                walk(v.data[..len.min(v.data.len())].to_vec());
            }
        }
    }

    #[test]
    fn many_deleted_folders_in_the_same_free_space_are_read_once() {
        let mut v = Volume::new(false, 20_000);
        for i in 0..500u32 {
            let at = v.root_at() + i as usize * 32;
            v.short(at, b"GONE       ", 0x10, 100 + i, 0);
            v.data[at] = 0xE5;
        }
        // Free space that reads as one endless folder from its first cluster on.
        v.pad(v.at(100), v.at(20_000));
        v.short(v.at(100), DOT, 0x10, 100, 0);
        let (_, entries) = v.open().unwrap();
        assert!(entries.is_empty());
    }
}
