//! Read-only reader for registry hive files. It shows what the file itself holds, without
//! its transaction logs, unless `open_with_logs` is asked for. Every offset comes from the evidence, so all
//! of them are checked and walks are bounded.
use anyhow::{anyhow, bail, Result};
use serde::Serialize;
use std::collections::HashSet;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

const BINS: usize = 0x1000;
const MAX_SIZE: u64 = 1 << 30;
const MAX_DATA: usize = 1 << 20;
const MAX_HITS: usize = 500;
/// Bounds for hives whose lists and values point at the same cells over and over.
const MAX_SHOWN: usize = 32 << 20;
const MAX_SEARCHED: usize = 1 << 30;
const MAX_PATH: usize = 4096;
const SEGMENT: usize = 16344;

#[derive(Debug, Serialize)]
pub struct Value {
    pub name: String,
    pub kind: String,
    pub data: String,
    /// The number read as a date, when it looks like one.
    pub note: String,
}

#[derive(Debug, Serialize)]
pub struct Key {
    pub path: String,
    pub last_written: String,
    pub subkeys: Vec<String>,
    pub values: Vec<Value>,
    /// The file has changes waiting in its transaction logs.
    pub dirty: bool,
}

#[derive(Debug, Serialize)]
pub struct Hit {
    pub key: String,
    /// Empty when the key name itself matched.
    pub value: String,
}

pub struct Hive {
    data: Vec<u8>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn utf16(data: &[u8]) -> String {
    let units = data.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
    char::decode_utf16(units).map(|c| c.unwrap_or('\u{FFFD}')).collect()
}

/// Names are stored one byte per character when they can be, else as UTF-16.
fn name(data: &[u8], ascii: bool) -> String {
    if ascii {
        data.iter().map(|b| *b as char).collect()
    } else {
        utf16(data)
    }
}

fn date(seconds: u64) -> Option<String> {
    crate::evidence::unix_time(Ok(UNIX_EPOCH.checked_add(Duration::from_secs(seconds))?))
}

/// 2000..2040, the span in which a bare number is plausibly a time.
fn plausible(seconds: u64) -> bool {
    (946_684_800..2_208_988_800).contains(&seconds)
}

fn filetime(ticks: u64) -> Option<String> {
    let seconds = (ticks / 10_000_000).checked_sub(11_644_473_600)?;
    plausible(seconds).then(|| date(seconds)).flatten()
}

fn show(kind: u32, data: &[u8]) -> (String, String, String) {
    let text = || utf16(data).trim_end_matches('\0').to_string();
    let hex = || {
        let mut out = data.iter().take(4096).map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        if data.len() > 4096 {
            out.push_str(&format!(" … ({} bytes)", data.len()));
        }
        out
    };
    let number = |v: u64| format!("{v} (0x{v:x})");
    match kind {
        1 => ("REG_SZ".into(), text(), String::new()),
        2 => ("REG_EXPAND_SZ".into(), text(), String::new()),
        7 => {
            let list = utf16(data).split('\0').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | ");
            ("REG_MULTI_SZ".into(), list, String::new())
        }
        4 | 5 if data.len() == 4 => {
            let raw = [data[0], data[1], data[2], data[3]];
            let v = u64::from(if kind == 4 { u32::from_le_bytes(raw) } else { u32::from_be_bytes(raw) });
            let note = if plausible(v) { date(v).map(|d| format!("as Unix time: {d} UTC")) } else { None };
            let name = if kind == 4 { "REG_DWORD" } else { "REG_DWORD_BIG_ENDIAN" };
            (name.into(), number(v), note.unwrap_or_default())
        }
        11 | 3 if data.len() == 8 => {
            let v = u64::from_le_bytes(data.try_into().unwrap_or_default());
            let note = filetime(v).map(|d| format!("as Windows time: {d} UTC")).unwrap_or_default();
            if kind == 11 {
                ("REG_QWORD".into(), number(v), note)
            } else {
                ("REG_BINARY".into(), hex(), note)
            }
        }
        0 => ("REG_NONE".into(), hex(), String::new()),
        3 => ("REG_BINARY".into(), hex(), String::new()),
        other => (format!("type {other}"), hex(), String::new()),
    }
}

/// The checksum of transaction log entries (Marvin32, with the registry's seed).
fn marvin32(data: &[u8]) -> u64 {
    fn mix(lo: &mut u32, hi: &mut u32, word: u32) {
        *lo = lo.wrapping_add(word);
        *hi ^= *lo;
        *lo = lo.rotate_left(20).wrapping_add(*hi);
        *hi = hi.rotate_left(9) ^ *lo;
        *lo = lo.rotate_left(27).wrapping_add(*hi);
        *hi = hi.rotate_left(19);
    }
    let (mut lo, mut hi) = (0x7A4E_55C5u32, 0x82EF_4D88u32);
    let words = data.chunks_exact(4);
    let rest = words.remainder();
    for word in words {
        mix(&mut lo, &mut hi, u32::from_le_bytes([word[0], word[1], word[2], word[3]]));
    }
    let last = rest.iter().rev().fold(0x80u32, |word, b| word << 8 | u32::from(*b));
    mix(&mut lo, &mut hi, last);
    mix(&mut lo, &mut hi, 0);
    u64::from(hi) << 32 | u64::from(lo)
}

/// The sound entries of one log, in order, with their sequence numbers.
fn log_entries(log: &[u8]) -> Vec<(u32, &[u8])> {
    let mut found: Vec<(u32, &[u8])> = Vec::new();
    let mut at = 512;
    while log.starts_with(b"regf") {
        let Some(size) = u32_at(log, at + 4).map(|s| s as usize).filter(|s| *s >= 512 && s % 512 == 0) else { break };
        let Some(entry) = at.checked_add(size).and_then(|end| log.get(at..end)) else { break };
        let Some(number) = u32_at(entry, 12) else { break };
        let sum = |from: usize| entry.get(from..from + 8).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
        if !entry.starts_with(b"HvLE")
            || found.last().is_some_and(|(n, _)| n.wrapping_add(1) != number)
            || sum(24) != Some(marvin32(&entry[40..]))
            || sum(32) != Some(marvin32(&entry[..32]))
        {
            break;
        }
        found.push((number, entry));
        at += size;
    }
    found
}

/// Copy the pages of one log entry over the hive. None, and nothing more, when it is damaged.
fn apply(data: &mut Vec<u8>, entry: &[u8]) -> Option<()> {
    let bins = u32_at(entry, 16)? as usize;
    let count = u32_at(entry, 20)? as usize;
    if bins as u64 > MAX_SIZE {
        return None;
    }
    let mut from = count.checked_mul(8)?.checked_add(40)?;
    let mut pages = Vec::new();
    for i in 0..count {
        let to = u32_at(entry, 40 + i * 8)? as usize;
        let size = u32_at(entry, 44 + i * 8)? as usize;
        let page = entry.get(from..from.checked_add(size)?)?;
        if to.checked_add(size)? > bins {
            return None;
        }
        pages.push((BINS + to, page));
        from += size;
    }
    if data.len() < BINS + bins {
        data.resize(BINS + bins, 0);
    }
    for (to, page) in pages {
        data[to..to + page.len()].copy_from_slice(page);
    }
    Some(())
}

/// Replay the logs onto a hive: entries from its second sequence number on, without gaps.
fn replay(data: &mut Vec<u8>, logs: &[Vec<u8>]) {
    let Some(written) = u32_at(data, 8) else { return };
    let mut entries: Vec<(u32, &[u8])> = logs.iter().flat_map(|log| log_entries(log)).filter(|e| e.0 >= written).collect();
    entries.sort_by_key(|e| e.0);
    entries.dedup_by_key(|e| e.0);
    let mut next = None;
    for (number, entry) in entries {
        if next.is_some_and(|n| n != number) || apply(data, entry).is_none() {
            break;
        }
        next = number.checked_add(1);
    }
}

impl Hive {
    pub fn open(path: &Path) -> Result<Hive> {
        if std::fs::metadata(path)?.len() > MAX_SIZE {
            bail!("the hive is too large");
        }
        Hive::from_bytes(std::fs::read(path)?)
    }

    /// A hive read into memory rather than from a file of its own.
    pub fn from_bytes(data: Vec<u8>) -> Result<Hive> {
        if !data.starts_with(b"regf") || data.len() < BINS + 32 {
            bail!("not a registry hive");
        }
        Ok(Hive { data })
    }

    /// Like `open`, then bring a hive that was caught mid-write up to date, in memory, from
    /// the transaction logs beside it (the log format of Windows 8.1 on).
    pub fn open_with_logs(path: &Path) -> Result<Hive> {
        let mut hive = Hive::open(path)?;
        if hive.dirty() {
            let logs: Vec<Vec<u8>> = [".LOG1", ".LOG2"]
                .iter()
                .filter_map(|end| {
                    let mut name = path.as_os_str().to_owned();
                    name.push(end);
                    let log = std::path::PathBuf::from(name);
                    (std::fs::metadata(&log).ok()?.len() <= MAX_SIZE).then(|| std::fs::read(log).ok())?
                })
                .collect();
            replay(&mut hive.data, &logs);
        }
        Ok(hive)
    }

    pub fn dirty(&self) -> bool {
        u32_at(&self.data, 4) != u32_at(&self.data, 8)
    }

    /// The bytes of an allocated or free cell, without its size field.
    fn cell(&self, offset: u32) -> Option<&[u8]> {
        let start = BINS.checked_add(offset as usize)?;
        let size = (u32_at(&self.data, start)? as i32).unsigned_abs() as usize;
        self.data.get(start.checked_add(4)?..start.checked_add(size.max(4))?)
    }

    fn key_cell(&self, offset: u32) -> Option<&[u8]> {
        self.cell(offset).filter(|c| c.starts_with(b"nk"))
    }

    fn key_name(&self, key: &[u8]) -> Option<String> {
        let length = u16_at(key, 0x48)? as usize;
        Some(name(key.get(0x4C..0x4C + length)?, u16_at(key, 2)? & 0x20 != 0))
    }

    fn subkeys(&self, key: &[u8]) -> Vec<(String, u32)> {
        let mut found = Vec::new();
        if u32_at(key, 0x14).unwrap_or(0) > 0 {
            if let Some(list) = u32_at(key, 0x1C) {
                self.list(list, 0, &mut found);
            }
        }
        found.into_iter().filter_map(|at| Some((self.key_name(self.key_cell(at)?)?, at))).collect()
    }

    fn list(&self, offset: u32, depth: usize, found: &mut Vec<u32>) {
        let Some(cell) = self.cell(offset) else { return };
        let Some(count) = u16_at(cell, 2) else { return };
        for i in 0..count as usize {
            if found.len() > 200_000 {
                return;
            }
            let at = match cell.get(..2) {
                Some(b"lf") | Some(b"lh") => 4 + i * 8,
                Some(b"li") | Some(b"ri") => 4 + i * 4,
                _ => return,
            };
            let Some(next) = u32_at(cell, at) else { return };
            if !cell.starts_with(b"ri") {
                found.push(next);
            } else if depth == 0 {
                // An index of lists; one level, or a damaged hive could make this run for hours.
                self.list(next, depth + 1, found);
            } else {
                return;
            }
        }
    }

    fn value_cells(&self, key: &[u8]) -> Vec<&[u8]> {
        let count = u32_at(key, 0x24).unwrap_or(0).min(100_000) as usize;
        let Some(list) = u32_at(key, 0x28).filter(|_| count > 0).and_then(|at| self.cell(at)) else { return Vec::new() };
        (0..count)
            .filter_map(|i| u32_at(list, i * 4))
            .filter_map(|at| self.cell(at))
            .filter(|c| c.starts_with(b"vk"))
            .collect()
    }

    fn value_name(&self, value: &[u8]) -> Option<String> {
        let length = u16_at(value, 2)? as usize;
        if length == 0 {
            return Some("(default)".into());
        }
        Some(name(value.get(0x14..0x14 + length)?, u16_at(value, 0x10)? & 1 != 0))
    }

    fn value_data(&self, value: &[u8]) -> Option<Vec<u8>> {
        let raw = u32_at(value, 4)?;
        let size = (raw & 0x7FFF_FFFF) as usize;
        // Tiny data sits where the offset would be.
        if raw & 0x8000_0000 != 0 {
            return Some(value.get(8..8 + size.min(4))?.to_vec());
        }
        if size == 0 {
            return Some(Vec::new());
        }
        let size = size.min(MAX_DATA);
        let cell = self.cell(u32_at(value, 8)?)?;
        if size <= SEGMENT || !cell.starts_with(b"db") {
            return Some(cell.get(..size.min(cell.len()))?.to_vec());
        }
        let segments = self.cell(u32_at(cell, 4)?)?;
        let mut out = Vec::with_capacity(size);
        for i in 0..u16_at(cell, 2)? as usize {
            let part = self.cell(u32_at(segments, i * 4)?)?;
            out.extend_from_slice(&part[..part.len().min(SEGMENT).min(size - out.len())]);
            if out.len() >= size {
                break;
            }
        }
        Some(out)
    }

    fn root(&self) -> Option<u32> {
        u32_at(&self.data, 0x24)
    }

    /// The class name of a key, where Windows hides the pieces of the boot key.
    pub fn class(&self, path: &str) -> Result<String> {
        let (offset, _) = self.locate(path)?;
        let key = self.key_cell(offset).ok_or_else(|| anyhow!("damaged key"))?;
        let length = usize::from(u16_at(key, 0x4A).unwrap_or(0));
        let text = u32_at(key, 0x30).filter(|_| length > 0).and_then(|at| self.cell(at)?.get(..length));
        Ok(utf16(text.ok_or_else(|| anyhow!("{path} has no class name"))?))
    }

    /// The bytes of one value as stored; an empty name means the key's unnamed value.
    pub fn raw(&self, path: &str, value: &str) -> Result<Vec<u8>> {
        let (offset, _) = self.locate(path)?;
        let key = self.key_cell(offset).ok_or_else(|| anyhow!("damaged key"))?;
        let wanted = if value.is_empty() { "(default)" } else { value };
        self.value_cells(key)
            .into_iter()
            .find(|v| self.value_name(v).is_some_and(|n| n.eq_ignore_ascii_case(wanted)))
            .and_then(|v| self.value_data(v))
            .ok_or_else(|| anyhow!("{path} has no value {wanted}"))
    }

    /// Where a key is, and its path as the hive spells it.
    fn locate(&self, path: &str) -> Result<(u32, Vec<String>)> {
        let mut offset = self.root().ok_or_else(|| anyhow!("no root key"))?;
        let mut walked = Vec::new();
        for wanted in path.split('\\').filter(|p| !p.is_empty()) {
            let key = self.key_cell(offset).ok_or_else(|| anyhow!("damaged key"))?;
            let lower = wanted.to_lowercase();
            let (name, next) = self
                .subkeys(key)
                .into_iter()
                .find(|(n, _)| n.to_lowercase() == lower)
                .ok_or_else(|| anyhow!("no key named {wanted}"))?;
            walked.push(name);
            offset = next;
        }
        Ok((offset, walked))
    }

    /// `path` is below the root, separated by "\"; empty means the root itself.
    pub fn key(&self, path: &str) -> Result<Key> {
        let (offset, walked) = self.locate(path)?;
        let key = self.key_cell(offset).ok_or_else(|| anyhow!("damaged key"))?;
        let written = key.get(4..12).and_then(|b| b.try_into().ok()).map(u64::from_le_bytes);
        let mut subkeys: Vec<String> = self.subkeys(key).into_iter().map(|(n, _)| n).collect();
        subkeys.sort_by_key(|n| n.to_lowercase());
        let mut shown = 0;
        let values = self
            .value_cells(key)
            .into_iter()
            .filter_map(|v| {
                let mut raw = self.value_data(v)?;
                raw.truncate(MAX_SHOWN - shown);
                shown += raw.len();
                let (kind, data, note) = show(u32_at(v, 0x0C)?, &raw);
                Some(Value { name: self.value_name(v)?, kind, data, note })
            })
            .collect();
        Ok(Key {
            path: walked.join("\\"),
            last_written: written.and_then(filetime).unwrap_or_default(),
            subkeys,
            values,
            dirty: self.dirty(),
        })
    }

    /// Keys and values whose name or text contains the words.
    pub fn find(&self, words: &str) -> Vec<Hit> {
        let wanted = words.trim().to_lowercase();
        let mut hits = Vec::new();
        let mut seen = HashSet::new();
        let mut stack: Vec<(u32, String)> = self.root().map(|r| (r, String::new())).into_iter().collect();
        seen.extend(stack.iter().map(|(r, _)| *r));
        let (mut searched, mut listed) = (0usize, 0usize);
        while let Some((offset, path)) = stack.pop() {
            if wanted.is_empty() || hits.len() >= MAX_HITS || searched > MAX_SEARCHED || listed > 5_000_000 {
                break;
            }
            let Some(key) = self.key_cell(offset) else { continue };
            for value in self.value_cells(key) {
                let Some(name) = self.value_name(value) else { continue };
                let mut text = || {
                    let kind = u32_at(value, 0x0C).filter(|k| matches!(k, 1 | 2 | 7) && searched <= MAX_SEARCHED)?;
                    let data = self.value_data(value)?;
                    searched += data.len();
                    Some(show(kind, &data).1.to_lowercase())
                };
                let text: Option<String> = text();
                if name.to_lowercase().contains(&wanted) || text.is_some_and(|t| t.contains(&wanted)) {
                    hits.push(Hit { key: path.clone(), value: name });
                }
            }
            for (name, next) in self.subkeys(key) {
                listed += 1;
                // Marked when queued, so the queue never holds a key twice.
                if !seen.insert(next) {
                    continue;
                }
                let below = if path.is_empty() { name.clone() } else { format!("{path}\\{name}") };
                if name.to_lowercase().contains(&wanted) {
                    hits.push(Hit { key: below.clone(), value: String::new() });
                }
                if below.len() <= MAX_PATH {
                    stack.push((next, below));
                }
            }
        }
        hits.truncate(MAX_HITS);
        hits.sort_by(|a, b| (&a.key, &a.value).cmp(&(&b.key, &b.value)));
        hits
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write a cell at the next free spot and return its offset.
    fn add(bins: &mut Vec<u8>, body: &[u8]) -> u32 {
        let at = bins.len() as u32;
        let size = (body.len() + 4).div_ceil(8) * 8;
        bins.extend_from_slice(&(-(size as i32)).to_le_bytes());
        bins.extend_from_slice(body);
        bins.resize(at as usize + size, 0);
        at
    }

    fn nk(name: &str, subkeys: (u32, u32), values: (u32, u32)) -> Vec<u8> {
        let mut c = vec![0u8; 0x4C];
        c[..4].copy_from_slice(&[b'n', b'k', 0x20, 0]);
        c[0x14..0x18].copy_from_slice(&subkeys.0.to_le_bytes());
        c[0x1C..0x20].copy_from_slice(&subkeys.1.to_le_bytes());
        c[0x24..0x28].copy_from_slice(&values.0.to_le_bytes());
        c[0x28..0x2C].copy_from_slice(&values.1.to_le_bytes());
        c[0x48..0x4A].copy_from_slice(&(name.len() as u16).to_le_bytes());
        c.extend_from_slice(name.as_bytes());
        c
    }

    #[test]
    fn damaged_hives_end_quickly() {
        let mut bins = vec![0u8; 32];
        // An index that lists itself.
        let own = bins.len() as u32;
        let mut index = b"ri".to_vec();
        index.extend_from_slice(&u16::MAX.to_le_bytes());
        index.extend(std::iter::repeat_n(own.to_le_bytes(), 65535).flatten());
        add(&mut bins, &index);
        let root = add(&mut bins, &nk("ROOT", (1, own), (0, 0)));
        let mut file = vec![0u8; BINS];
        file[..4].copy_from_slice(b"regf");
        file[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        file.extend_from_slice(&bins);
        let hive = Hive { data: file.clone() };
        assert!(hive.key("").unwrap().subkeys.is_empty());
        assert!(hive.find("x").is_empty());
        for at in (0..file.len()).step_by(97) {
            let mut bad = file.clone();
            bad[at] ^= 0xFF;
            let hive = Hive { data: bad };
            let _ = (hive.key(""), hive.find("root"));
        }
    }

    #[test]
    fn a_transaction_log_is_replayed() {
        let entry = |number: u32, byte: u8| {
            let mut e = vec![0u8; 512];
            e[..4].copy_from_slice(b"HvLE");
            for (at, v) in [(4, 512u32), (12, number), (16, 0x1000), (20, 1), (40, 8), (44, 4)] {
                e[at..at + 4].copy_from_slice(&v.to_le_bytes());
            }
            e[48..52].fill(byte);
            let body = marvin32(&e[40..]);
            e[24..32].copy_from_slice(&body.to_le_bytes());
            let head = marvin32(&e[..32]);
            e[32..40].copy_from_slice(&head.to_le_bytes());
            e
        };
        let log = |entries: &[Vec<u8>]| {
            let mut log = vec![0u8; 512];
            log[..4].copy_from_slice(b"regf");
            log.extend(entries.concat());
            log
        };
        // Made the same way by a second implementation that agrees with real logs.
        assert_eq!(marvin32(b"made-up test data"), 0x005d_038d_61d3_841c);
        let mut hive = vec![0u8; BINS];
        hive[8] = 5;
        // Entry 4 is already in the hive, 8 comes after a gap.
        replay(&mut hive, &[log(&[entry(6, 2)]), log(&[entry(4, 9), entry(5, 1)]), log(&[entry(8, 7)])]);
        assert_eq!(hive[BINS + 8..BINS + 12], [2; 4]);
        let mut torn = entry(5, 3);
        torn[50] ^= 1;
        replay(&mut hive, &[log(&[torn])]);
        assert_eq!(hive[BINS + 8], 2);
    }

    #[test]
    fn keys_values_and_times_are_read() {
        let mut bins = vec![0u8; 32];
        let mut value = b"vk".to_vec();
        value.extend_from_slice(&5u16.to_le_bytes());
        value.extend_from_slice(&0x8000_0004u32.to_le_bytes());
        value.extend_from_slice(&1_600_000_000u32.to_le_bytes());
        value.extend_from_slice(&4u32.to_le_bytes());
        value.extend_from_slice(&[1, 0, 0, 0]);
        value.extend_from_slice(b"Lease");
        let value = add(&mut bins, &value);
        let values = add(&mut bins, &value.to_le_bytes());
        let child = add(&mut bins, &nk("Child", (0, 0), (1, values)));
        let mut list = b"li".to_vec();
        list.extend_from_slice(&1u16.to_le_bytes());
        list.extend_from_slice(&child.to_le_bytes());
        let list = add(&mut bins, &list);
        let root = add(&mut bins, &nk("ROOT", (1, list), (0, 0)));
        let mut file = vec![0u8; BINS];
        file[..4].copy_from_slice(b"regf");
        file[4] = 2;
        file[8] = 1;
        file[0x24..0x28].copy_from_slice(&root.to_le_bytes());
        file.extend_from_slice(&bins);
        let path = std::env::temp_dir().join(format!("ah-hive-{}", std::process::id()));
        std::fs::write(&path, file).unwrap();
        let hive = Hive::open(&path).unwrap();
        let key = hive.key("child").unwrap();
        assert!(key.dirty);
        assert_eq!(key.path, "Child");
        assert_eq!(key.values[0].data, "1600000000 (0x5f5e1000)");
        assert_eq!(key.values[0].note, "as Unix time: 2020-09-13 12:26:40 UTC");
        assert_eq!(hive.key("").unwrap().subkeys, ["Child"]);
        assert_eq!(hive.find("lease")[0].key, "Child");
        assert!(hive.key("nope").is_err());
        let _ = std::fs::remove_file(path);
    }
}
