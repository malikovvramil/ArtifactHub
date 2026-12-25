//! Read-only reader for AccessData AD1 logical images.
//! Format knowledge adapted from ad1-viewer (MIT), Copyright (c) 2026 Animesh Roy,
//! https://github.com/anir0y/ad1-viewer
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
/// Bit of the item type that marks folders (5, or 7 for a deleted one).
const FOLDER: u32 = 4;

pub struct Entry {
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    meta: u64,
    chunks: u64,
}

pub struct Ad1 {
    map: Mmap,
}

impl Ad1 {
    pub fn open(path: &Path) -> Result<Self> {
        if path.with_extension("ad2").exists() {
            bail!("split AD1 images (.ad2, ...) are not supported yet");
        }
        // Safety: the evidence file is only read and must not change during a case.
        let map = unsafe { Mmap::map(&File::open(path)?)? };
        let image = Ad1 { map };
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

    /// Every file and folder. Iterative, and safe against loops and bad offsets.
    pub fn entries(&self) -> Result<Vec<Entry>> {
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        // Offset, parent path, and whether that parent is a file (its children are streams).
        let mut stack: Vec<(u64, String, bool)> = Vec::new();
        if let Some(first) = self.u32(BASE + 0x24).filter(|v| *v != 0) {
            stack.push((Self::abs(first as u64), String::new(), false));
        }
        while let Some((off, parent, stream)) = stack.pop() {
            if !seen.insert(off) {
                continue;
            }
            if seen.len() > MAX_NODES {
                bail!("too many objects (corrupt image?)");
            }
            let (Some(next), Some(child), Some(meta), Some(chunks), Some(size), Some(kind), Some(len)) = (
                self.u64(off),
                self.u64(off.saturating_add(8)),
                self.u64(off.saturating_add(16)),
                self.u64(off.saturating_add(24)),
                self.u64(off.saturating_add(32)),
                self.u32(off.saturating_add(0x28)),
                self.u32(off.saturating_add(0x2c)),
            ) else {
                continue;
            };
            let Some(name) = self.bytes(off.saturating_add(0x30), len as u64) else { continue };
            let name = String::from_utf8_lossy(name);
            let separator = if stream { ':' } else { '/' };
            let path = if parent.is_empty() { name.into_owned() } else { format!("{parent}{separator}{name}") };
            // The item type says what a folder is. Having children does not: a file
            // with extra NTFS streams ("Zone.Identifier") lists them as its children.
            let is_dir = kind & FOLDER != 0;
            if next != 0 {
                stack.push((Self::abs(next), parent, stream));
            }
            if child != 0 {
                stack.push((Self::abs(child), path.clone(), !is_dir));
            }
            out.push(Entry { path, is_dir, size, meta, chunks });
        }
        Ok(out)
    }

    pub fn attributes(&self, entry: &Entry) -> HashMap<u32, String> {
        let mut attrs = HashMap::new();
        let mut seen = HashSet::new();
        let mut off = if entry.meta == 0 { 0 } else { Self::abs(entry.meta) };
        while off != 0 && seen.insert(off) {
            let (Some(next), Some(key), Some(len)) =
                (self.u64(off), self.u32(off.saturating_add(12)), self.u32(off.saturating_add(16)))
            else {
                break;
            };
            if len > 1 << 20 {
                break;
            }
            let Some(value) = self.bytes(off.saturating_add(20), len as u64) else { break };
            attrs.insert(key, String::from_utf8_lossy(value).into_owned());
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
        let entries = Ad1::open(&path).unwrap().entries().unwrap();
        let mut found: Vec<(&str, bool)> = entries.iter().map(|e| (e.path.as_str(), e.is_dir)).collect();
        found.sort();
        assert_eq!(
            found,
            [("docs", true), ("docs/a.pdf", false), ("docs/a.pdf:Zone.Identifier", false), ("docs/empty", true)]
        );
        let _ = std::fs::remove_file(path);
    }
}
