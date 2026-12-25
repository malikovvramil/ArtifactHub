//! Read-only reader for AccessData AD1 logical images.
//! Format knowledge adapted from ad1-viewer (MIT), Copyright (c) 2026 Animesh Roy,
//! https://github.com/anir0y/ad1-viewer
use crate::case::Missed;
use anyhow::{anyhow, bail, Result};
use flate2::read::ZlibDecoder;
use memmap2::Mmap;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Write};
use std::path::Path;

const BASE: u64 = 0x200;
const WINDOW: usize = 0x12000;
const MAX_NODES: usize = 5_000_000;
/// Deeper than any real folder tree; a made one would lengthen every path without end.
const MAX_DEPTH: usize = 512;
/// One path, and all of them together: every listed object holds its full path in memory.
const MAX_PATH: usize = 64 << 10;
const MAX_PATH_BYTES: usize = 512 << 20;
/// The times and hashes of an entry are short texts, and only those are kept. A made image can
/// point every entry at the same long values, so each, all together and one chain are bounded.
const MAX_VALUE: u32 = 128;
const MAX_VALUE_BYTES: usize = 512 << 20;
const MAX_CHAIN: usize = 1000;
/// Access, creation and modification time, MD5 and SHA-1.
const WANTED: [u32; 5] = [0x7, 0x8, 0x9, 0x5001, 0x5002];
/// The area of what is noted about them.
pub const VALUES: &str = "AD1 values";
/// Damaged places are told one by one up to this many.
const MAX_NOTES: usize = 1000;
/// Bit of the item type that marks folders (5, or 7 for a deleted one).
const FOLDER: u32 = 4;

pub struct Entry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    meta: u64,
    chunks: u64,
}

/// What the values read so far have taken, and what of them was left out.
#[derive(Default)]
pub struct Kept {
    bytes: usize,
    long: usize,
    full: usize,
    chains: usize,
}

impl Kept {
    pub fn missed(&self) -> Vec<Missed> {
        let told = [
            (self.long, format!("times or hashes longer than {MAX_VALUE} bytes were left out")),
            (self.full, format!("times or hashes were left out: all of them take more than {} MB", MAX_VALUE_BYTES >> 20)),
            (self.chains, format!("entries have more than {MAX_CHAIN} attributes: the rest were not read")),
        ];
        let told = told.into_iter().filter(|(count, _)| *count > 0);
        told.map(|(count, what)| Missed { area: VALUES, item: String::new(), reason: format!("{count} {what}") }).collect()
    }
}

pub struct Ad1 {
    map: Mmap,
    /// What `entries` could not list, and why.
    pub missed: Vec<Missed>,
}

impl Ad1 {
    pub fn open(path: &Path) -> Result<Self> {
        if path.with_extension("ad2").exists() {
            bail!("split AD1 images (.ad2, ...) are not supported yet");
        }
        // Safety: the evidence file is only read and must not change during a case.
        let map = unsafe { Mmap::map(&File::open(path)?)? };
        let image = Ad1 { map, missed: Vec::new() };
        if image.bytes(0, 15) != Some(b"ADSEGMENTEDFILE") {
            bail!("not an AD1 file, or it is encrypted");
        }
        if image.u64(0x28) != Some(BASE) || image.bytes(BASE, 14) != Some(b"ADLOGICALIMAGE") {
            bail!("unexpected AD1 logical image header");
        }
        Ok(image)
    }

    fn bytes(&self, off: u64, len: u64) -> Option<&[u8]> {
        let start = usize::try_from(off).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.map.get(start..end)
    }
    fn u32(&self, off: u64) -> Option<u32> {
        Some(u32::from_le_bytes(self.bytes(off, 4)?.try_into().ok()?))
    }
    fn u64(&self, off: u64) -> Option<u64> {
        Some(u64::from_le_bytes(self.bytes(off, 8)?.try_into().ok()?))
    }
    fn abs(rel: u64) -> u64 {
        BASE.saturating_add(rel)
    }

    /// Every file and folder; what is damaged or past the limits goes to `missed`.
    pub fn entries(&mut self) -> Vec<Entry> {
        let (entries, missed) = self.list(MAX_DEPTH, MAX_PATH_BYTES);
        self.missed = missed;
        entries
    }

    /// Iterative, and safe against loops and bad offsets.
    fn list(&self, max_depth: usize, max_path_bytes: usize) -> (Vec<Entry>, Vec<Missed>) {
        let mut out = Vec::new();
        let mut missed = Vec::new();
        let mut untold = 0usize;
        let mut note = |item: &str, reason: String| {
            if missed.len() < MAX_NOTES {
                missed.push(Missed { area: "AD1 image", item: item.split_once("/[root]/").map_or(item, |p| p.1).to_string(), reason });
            } else {
                untold += 1;
            }
        };
        let mut seen = HashSet::new();
        let mut path_bytes = 0;
        // Offset, parent path, whether that parent is a file (its children are streams), depth.
        let mut stack: Vec<(u64, String, bool, usize)> = Vec::new();
        if let Some(first) = self.u32(BASE + 0x24).filter(|v| *v != 0) {
            stack.push((Self::abs(first as u64), String::new(), false, 1));
        }
        while let Some((off, parent, stream, depth)) = stack.pop() {
            if !seen.insert(off) {
                continue;
            }
            if seen.len() > MAX_NODES {
                note("", format!("more than {MAX_NODES} objects: the rest were not listed"));
                break;
            }
            let Some(next) = self.u64(off) else {
                note(&parent, format!("an entry at offset {off:#x} is outside the image: it and any after it in this folder are lost"));
                continue;
            };
            // The one after this is read even when this one turns out to be damaged.
            if next != 0 {
                stack.push((Self::abs(next), parent.clone(), stream, depth));
            }
            let child = self.u64(off.saturating_add(8)).unwrap_or(0);
            let (meta, chunks, size) = (
                self.u64(off.saturating_add(16)),
                self.u64(off.saturating_add(24)),
                self.u64(off.saturating_add(32)),
            );
            let kind = self.u32(off.saturating_add(0x28));
            let len = self.u32(off.saturating_add(0x2c));
            if len.is_some_and(|len| parent.len().saturating_add(len as usize) > MAX_PATH) {
                note(&parent, format!("an entry at offset {off:#x} has too long a name: it and what is inside it were not listed"));
                continue;
            }
            let name = len.and_then(|len| self.bytes(off.saturating_add(0x30), len as u64));
            let separator = if stream { ':' } else { '/' };
            let named = name.is_some();
            // What is inside an entry without a name is still listed, under its place in the image.
            let name = name.map_or_else(|| format!("_damaged_{off:x}").into(), String::from_utf8_lossy);
            let path = if parent.is_empty() { name.into_owned() } else { format!("{parent}{separator}{name}") };
            // The item type says what a folder is. Having children does not: a file
            // with extra NTFS streams ("Zone.Identifier") lists them as its children.
            let is_dir = kind.is_none_or(|kind| kind & FOLDER != 0);
            path_bytes += path.len();
            if path_bytes > max_path_bytes {
                note("", format!("the paths take more than {} MB: the rest of the image was not listed", max_path_bytes >> 20));
                break;
            }
            if child != 0 {
                if depth < max_depth {
                    stack.push((Self::abs(child), path.clone(), !is_dir, depth + 1));
                } else {
                    note(&path, format!("nested more than {max_depth} deep: what is inside was not listed"));
                }
            }
            match (named, meta, chunks, size, kind) {
                (true, Some(meta), Some(chunks), Some(size), Some(_)) => out.push(Entry { path, is_dir, size, meta, chunks }),
                _ => note(&path, format!("the entry at offset {off:#x} is damaged and was not read")),
            }
        }
        if untold > 0 {
            missed.push(Missed { area: "AD1 image", item: String::new(), reason: format!("and {untold} more damaged or skipped places") });
        }
        (out, missed)
    }

    /// The times and hashes of one entry.
    pub fn attributes(&self, entry: &Entry, kept: &mut Kept) -> HashMap<u32, String> {
        let mut attrs: HashMap<u32, String> = HashMap::new();
        let mut seen = HashSet::new();
        let mut off = if entry.meta == 0 { 0 } else { Self::abs(entry.meta) };
        while off != 0 && seen.insert(off) {
            let (Some(next), Some(key), Some(len)) =
                (self.u64(off), self.u32(off.saturating_add(12)), self.u32(off.saturating_add(16)))
            else {
                break;
            };
            if seen.len() > MAX_CHAIN {
                kept.chains += 1;
                break;
            }
            if WANTED.contains(&key) {
                if len > MAX_VALUE {
                    kept.long += 1;
                } else if kept.bytes >= MAX_VALUE_BYTES {
                    kept.full += 1;
                } else {
                    let Some(value) = self.bytes(off.saturating_add(20), len as u64) else { break };
                    let value = String::from_utf8_lossy(value).into_owned();
                    kept.bytes += value.len();
                    attrs.insert(key, value);
                }
            }
            off = if next == 0 { 0 } else { Self::abs(next) };
        }
        attrs
    }

    pub fn copy_to(&self, entry: &Entry, out: &mut impl Write) -> Result<()> {
        if entry.is_dir {
            return Ok(());
        }
        // Less than the image says is a damaged file, not a shorter one.
        let short = |got: u64| anyhow!("the file is cut short: {got} of {} bytes could be read", entry.size);
        if entry.chunks == 0 {
            return if entry.size == 0 { Ok(()) } else { Err(short(0)) };
        }
        let desc = Self::abs(entry.chunks);
        let Some(count) = self.u64(desc) else { bail!("bad chunk table") };
        let mut buffer = Vec::with_capacity(0x10000);
        let mut written = 0u64;
        for i in 0..count {
            let Some(rel) = self.u64(desc.saturating_add(8 + i.saturating_mul(8))) else { bail!("bad chunk table") };
            let start = usize::try_from(Self::abs(rel))?;
            let Some(tail) = self.map.get(start..) else { bail!("chunk outside the image") };
            buffer.clear();
            ZlibDecoder::new(&tail[..tail.len().min(WINDOW)]).take(1 << 24).read_to_end(&mut buffer)?;
            written += buffer.len() as u64;
            if written > entry.size.saturating_add(1 << 20) {
                bail!("file is larger than the image says");
            }
            out.write_all(&buffer)?;
        }
        if written < entry.size {
            return Err(short(written));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One item: header fields, then the name. Offsets are relative to BASE.
    fn item(image: &mut Vec<u8>, at: u64, next: u64, child: u64, kind: u32, name: &str) {
        let start = (BASE + at) as usize;
        image.resize(image.len().max(start + 0x30 + name.len()), 0);
        image[start..start + 8].copy_from_slice(&next.to_le_bytes());
        image[start + 8..start + 16].copy_from_slice(&child.to_le_bytes());
        image[start + 0x28..start + 0x2c].copy_from_slice(&kind.to_le_bytes());
        image[start + 0x2c..start + 0x30].copy_from_slice(&(name.len() as u32).to_le_bytes());
        image[start + 0x30..start + 0x30 + name.len()].copy_from_slice(name.as_bytes());
    }

    #[test]
    fn a_file_that_decompresses_short_is_an_error() {
        let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        packed.write_all(b"made up").unwrap();
        let packed = packed.finish().unwrap();
        // A chunk table at 0x100 with one chunk at 0x140.
        let at = BASE as usize;
        let mut image = vec![0u8; at + 0x140 + packed.len()];
        image[..15].copy_from_slice(b"ADSEGMENTEDFILE");
        image[0x28..0x30].copy_from_slice(&BASE.to_le_bytes());
        image[at..at + 14].copy_from_slice(b"ADLOGICALIMAGE");
        image[at + 0x100..at + 0x108].copy_from_slice(&1u64.to_le_bytes());
        image[at + 0x108..at + 0x110].copy_from_slice(&0x140u64.to_le_bytes());
        image[at + 0x140..].copy_from_slice(&packed);
        let path = std::env::temp_dir().join(format!("ah-short-{}.ad1", std::process::id()));
        std::fs::write(&path, image).unwrap();
        let image = Ad1::open(&path).unwrap();
        let copy = |size, chunks| {
            let entry = Entry { path: "a.txt".into(), is_dir: false, size, meta: 0, chunks };
            let mut out = Vec::new();
            image.copy_to(&entry, &mut out).map(|()| out).map_err(|e| e.to_string())
        };
        assert_eq!(copy(7, 0x100).unwrap(), b"made up");
        assert_eq!(copy(20, 0x100).unwrap_err(), "the file is cut short: 7 of 20 bytes could be read");
        assert!(copy(3, 0).is_err() && copy(0, 0).unwrap().is_empty());
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    /// A header whose first item is at 0x100.
    fn made() -> Vec<u8> {
        let mut image = vec![0u8; 0x300];
        image[..15].copy_from_slice(b"ADSEGMENTEDFILE");
        image[0x28..0x30].copy_from_slice(&BASE.to_le_bytes());
        image[0x200..0x20e].copy_from_slice(b"ADLOGICALIMAGE");
        image[0x224..0x228].copy_from_slice(&0x100u32.to_le_bytes());
        image
    }

    #[test]
    fn damage_and_limits_are_told_and_what_follows_is_still_read() {
        let mut image = made();
        // A folder whose name claims to run past the image, then one that is whole.
        item(&mut image, 0x100, 0x180, 0x140, 5, "bad");
        item(&mut image, 0x140, 0, 0, 1, "inside.txt");
        item(&mut image, 0x180, 0x9000, 0x1c0, 5, "good");
        item(&mut image, 0x1c0, 0, 0x200, 5, "sub");
        item(&mut image, 0x200, 0, 0, 1, "deep.txt");
        let at = BASE as usize + 0x100 + 0x2c;
        image[at..at + 4].copy_from_slice(&5000u32.to_le_bytes());
        let path = std::env::temp_dir().join(format!("ah-damaged-{}.ad1", std::process::id()));
        std::fs::write(&path, image).unwrap();
        let mut image = Ad1::open(&path).unwrap();
        let mut found: Vec<String> = image.entries().into_iter().map(|e| e.path).collect();
        found.sort();
        assert_eq!(found, ["_damaged_300/inside.txt", "good", "good/sub", "good/sub/deep.txt"]);
        let told: Vec<&str> = image.missed.iter().map(|m| m.reason.as_str()).collect();
        assert!(told.iter().any(|r| r.contains("is damaged")) && told.iter().any(|r| r.contains("outside the image")), "{told:?}");

        let (entries, missed) = image.list(2, MAX_PATH_BYTES);
        assert!(!entries.iter().any(|e| e.path == "good/sub/deep.txt"));
        assert!(missed.iter().any(|m| m.item == "good/sub" && m.reason.starts_with("nested more than 2 deep")), "{missed:?}");
        let (entries, missed) = image.list(MAX_DEPTH, 6);
        assert!(entries.len() < 3 && missed.iter().any(|m| m.reason.starts_with("the paths take more than")), "{missed:?}");
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn long_values_and_chains_are_bounded_and_told() {
        let mut image = made();
        item(&mut image, 0x100, 0, 0, 1, "one.txt");
        // Attribute headers: next, four unused bytes, key, length, then the value.
        let attribute = |image: &mut Vec<u8>, at: u64, next: u64, key: u32, value: &[u8]| {
            let start = (BASE + at) as usize;
            image.resize(image.len().max(start + 20 + value.len()), 0);
            image[start..start + 8].copy_from_slice(&next.to_le_bytes());
            image[start + 12..start + 16].copy_from_slice(&key.to_le_bytes());
            image[start + 16..start + 20].copy_from_slice(&(value.len() as u32).to_le_bytes());
            image[start + 20..start + 20 + value.len()].copy_from_slice(value);
        };
        attribute(&mut image, 0x400, 0x500, 0x5001, b"0123456789abcdef0123456789abcdef");
        attribute(&mut image, 0x500, 0x700, 0x5002, &[b'a'; 200]);
        attribute(&mut image, 0x700, 0, 0x1234, b"not wanted");
        for i in 0..MAX_CHAIN as u64 + 5 {
            let next = if i < MAX_CHAIN as u64 + 4 { 0x1000 + (i + 1) * 32 } else { 0 };
            attribute(&mut image, 0x1000 + i * 32, next, 0x1234, b"x");
        }
        let path = std::env::temp_dir().join(format!("ah-values-{}.ad1", std::process::id()));
        std::fs::write(&path, image).unwrap();
        let image = Ad1::open(&path).unwrap();
        let entry = |meta| Entry { path: "one.txt".into(), is_dir: false, size: 0, meta, chunks: 0 };
        let mut kept = Kept::default();
        let attrs = image.attributes(&entry(0x400), &mut kept);
        assert_eq!(attrs.keys().collect::<Vec<_>>(), [&0x5001]);
        image.attributes(&entry(0x1000), &mut kept);
        let told: Vec<String> = kept.missed().into_iter().map(|m| m.reason).collect();
        assert_eq!(told.len(), 2, "{told:?}");
        assert!(told[0].starts_with("1 times or hashes longer") && told[1].starts_with("1 entries have more than"), "{told:?}");
        // With nothing left of the total, the next value is only counted.
        kept.bytes = MAX_VALUE_BYTES;
        assert!(image.attributes(&entry(0x400), &mut kept).is_empty() && kept.full == 1);
        drop(image);
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_file_with_a_stream_stays_a_file() {
        let mut image = vec![0u8; 0x300];
        image[..15].copy_from_slice(b"ADSEGMENTEDFILE");
        image[0x28..0x30].copy_from_slice(&BASE.to_le_bytes());
        image[0x200..0x20e].copy_from_slice(b"ADLOGICALIMAGE");
        image[0x224..0x228].copy_from_slice(&0x100u32.to_le_bytes());
        item(&mut image, 0x100, 0, 0x140, 5, "docs");
        item(&mut image, 0x140, 0x1c0, 0x180, 1, "a.pdf");
        item(&mut image, 0x180, 0, 0, 0, "Zone.Identifier");
        item(&mut image, 0x1c0, 0, 0, 5, "empty");
        let path = std::env::temp_dir().join(format!("ah-streams-{}.ad1", std::process::id()));
        std::fs::write(&path, image).unwrap();
        let entries = Ad1::open(&path).unwrap().entries();
        let mut found: Vec<(&str, bool)> = entries.iter().map(|e| (e.path.as_str(), e.is_dir)).collect();
        found.sort();
        assert_eq!(
            found,
            [("docs", true), ("docs/a.pdf", false), ("docs/a.pdf:Zone.Identifier", false), ("docs/empty", true)]
        );
        let _ = std::fs::remove_file(path);
    }
}
