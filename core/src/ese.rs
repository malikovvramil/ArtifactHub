//! A small read-only reader for ESE (JET Blue) databases, enough for WebCacheV01.dat.
//! Windows' own esent.dll would parse the evidence inside this process, where a damaged page can
//! take the app down, and it refuses some dirty files; this reads pages as plain bytes instead.
//! Everything here comes from evidence: offsets are checked, loops and sizes are bounded.
use anyhow::{bail, Context, Result};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Longest value put together from long-value pages; anything longer is cut here.
const VALUE_LIMIT: usize = 64 * 1024;
/// Most bytes kept from one table, so that a crafted file cannot fill the memory.
const TABLE_LIMIT: usize = 256 * 1024 * 1024;
const CATALOG_PAGE: u32 = 4;
const CLEAN_SHUTDOWN: u32 = 3;

const PAGE_LEAF: u32 = 0x2;
const PAGE_SPACE_TREE: u32 = 0x20;
const PAGE_INDEX: u32 = 0x40;
const TAG_DELETED: u8 = 0x2;
const TAG_COMMON_KEY: u8 = 0x4;

const VALUE_COMPRESSED: u8 = 0x02;
const VALUE_SEPARATED: u8 = 0x04;
const VALUE_MULTI: u8 = 0x08;

/// JET_coltypText and JET_coltypLongText.
pub const TEXT: u32 = 10;
pub const LONG_TEXT: u32 = 12;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

/// Little-endian number of up to eight bytes.
pub fn number(data: &[u8]) -> u64 {
    data.iter().take(8).rev().fold(0, |n, b| (n << 8) | u64::from(*b))
}

#[derive(Debug, Clone)]
pub struct Column {
    pub id: u32,
    pub name: String,
    pub kind: u32,
    size: u32,
    codepage: u32,
    /// Where a fixed column starts in the record.
    offset: usize,
}

#[derive(Debug, Default)]
pub struct Table {
    pub name: String,
    root: u32,
    long_root: u32,
    pub columns: Vec<Column>,
}

impl Table {
    pub fn column(&self, name: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name.eq_ignore_ascii_case(name))
    }
}

/// One column value as the record holds it.
#[derive(Debug, Clone)]
pub enum Value {
    Null,
    Bytes(Vec<u8>),
    /// Kept in the table's long-value tree; `Db::resolve` fetches it.
    Long(u64),
}

pub struct Db {
    file: File,
    page_size: usize,
    pages: u32,
    large: bool,
    /// False when the database was not closed properly, so its logs may hold newer data.
    pub clean: bool,
}

impl Db {
    pub fn open(path: &Path) -> Result<Db> {
        let mut file = File::open(path).with_context(|| format!("cannot open {}", path.display()))?;
        let mut header = [0u8; 240];
        file.read_exact(&mut header).context("too short to be an ESE database")?;
        if u32_at(&header, 4) != Some(0x89AB_CDEF) {
            bail!("not an ESE database");
        }
        let page_size = u32_at(&header, 236).unwrap_or(0) as usize;
        if !matches!(page_size, 2048 | 4096 | 8192 | 16384 | 32768) {
            bail!("unsupported ESE page size {page_size}");
        }
        let revision = u32_at(&header, 232).unwrap_or(0);
        // Two header pages come before page 1.
        let pages = (file.metadata()?.len() / page_size as u64).saturating_sub(2).min(u64::from(u32::MAX)) as u32;
        Ok(Db {
            file,
            page_size,
            pages,
            large: page_size > 8192 && revision >= 0x11,
            clean: u32_at(&header, 52) == Some(CLEAN_SHUTDOWN),
        })
    }

    fn page(&mut self, number: u32) -> Result<Vec<u8>> {
        if number == 0 || number > self.pages {
            bail!("page {number} is outside the database");
        }
        let mut page = vec![0u8; self.page_size];
        self.file.seek(SeekFrom::Start((u64::from(number) + 1) * self.page_size as u64))?;
        self.file.read_exact(&mut page)?;
        Ok(page)
    }

    /// The value and flags of one tag; tags are listed backwards from the end of the page.
    fn tag<'a>(&self, page: &'a [u8], index: usize) -> Option<(Vec<u8>, u8, &'a [u8])> {
        let at = page.len().checked_sub(4 * (index + 1))?;
        let (size, offset) = (u16_at(page, at)?, u16_at(page, at + 2)?);
        let mask = if self.large { 0x7fff } else { 0x1fff };
        let header = if self.large { 80 } else { 40 };
        let start = header + usize::from(offset & mask);
        let raw = page.get(start..start + usize::from(size & mask))?;
        let mut value = raw.to_vec();
        let flags = if !self.large {
            (offset >> 13) as u8
        } else if value.len() >= 2 {
            // Large pages keep the flags in the top bits of the first word of the entry.
            let flags = value[1] >> 5;
            value[1] &= 0x1f;
            flags
        } else {
            0
        };
        Some((value, flags, raw))
    }

    /// Call `entry` with the key and data of every live leaf entry below `root`, in key order.
    /// Returns how many pages or entries could not be read.
    fn walk(&mut self, root: u32, mut entry: impl FnMut(&[u8], &[u8])) -> Result<usize> {
        let mut waiting = vec![root];
        let mut seen = HashSet::new();
        let mut damaged = 0;
        while let Some(number) = waiting.pop() {
            crate::stop::check()?;
            if !seen.insert(number) {
                continue;
            }
            let page = match self.page(number) {
                Ok(page) => page,
                Err(_) => {
                    damaged += 1;
                    continue;
                }
            };
            let flags = u32_at(&page, 36).unwrap_or(0);
            if flags & (PAGE_SPACE_TREE | PAGE_INDEX) != 0 {
                continue;
            }
            let count = usize::from(u16_at(&page, 34).unwrap_or(0) & 0x0fff).min(self.page_size / 4);
            let prefix = self.tag(&page, 0).map(|t| t.0).unwrap_or_default();
            let mut children = Vec::new();
            for index in 1..count {
                let Some((value, tag, _)) = self.tag(&page, index) else {
                    damaged += 1;
                    continue;
                };
                if tag & TAG_DELETED != 0 {
                    continue;
                }
                let parsed = (|| {
                    let mut at = 0;
                    let mut common = 0;
                    if tag & TAG_COMMON_KEY != 0 {
                        common = usize::from(u16_at(&value, at)? & 0x1fff);
                        at += 2;
                    }
                    let local = usize::from(u16_at(&value, at)? & 0x1fff);
                    at += 2;
                    let mut key = prefix.get(..common)?.to_vec();
                    key.extend_from_slice(value.get(at..at + local)?);
                    Some((key, at + local))
                })();
                let Some((key, at)) = parsed else {
                    damaged += 1;
                    continue;
                };
                if flags & PAGE_LEAF != 0 {
                    entry(&key, &value[at..]);
                } else if let Some(child) = u32_at(&value, at) {
                    children.push(child);
                }
            }
            waiting.extend(children.into_iter().rev());
        }
        Ok(damaged)
    }

    /// The tables named in the catalog.
    pub fn tables(&mut self) -> Result<Vec<Table>> {
        let mut records = Vec::new();
        self.walk(CATALOG_PAGE, |_, data| {
            if records.len() < 100_000 {
                records.push(data.to_vec());
            }
        })?;
        let mut tables: HashMap<u32, Table> = HashMap::new();
        // The catalog describes itself with fixed columns at fixed places, and the name first
        // among the variable ones.
        for data in &records {
            let (Some(object), Some(kind), Some(id), Some(first), Some(space), Some(codepage)) = (
                u32_at(data, 4),
                u16_at(data, 8),
                u32_at(data, 10),
                u32_at(data, 14),
                u32_at(data, 18),
                u32_at(data, 26),
            ) else {
                continue;
            };
            let name = match record_value(data, &Column { id: 128, name: String::new(), kind: TEXT, size: 0, codepage: 0, offset: 0 }, self.large) {
                Some((_, bytes)) => String::from_utf8_lossy(bytes).trim_end_matches('\0').to_string(),
                None => continue,
            };
            // Fixed column 9 (the record offset) is there when the record says so.
            let offset = if data[0] >= 9 { u16_at(data, 31).unwrap_or(0) } else { 0 };
            let table = tables.entry(object).or_default();
            match kind {
                1 => (table.name, table.root) = (name, first),
                2 => table.columns.push(Column { id, name, kind: first, size: space, codepage, offset: usize::from(offset) }),
                4 => table.long_root = first,
                _ => {}
            }
        }
        let mut tables: Vec<Table> = tables.into_values().filter(|t| t.root != 0).collect();
        for table in &mut tables {
            table.columns.sort_by_key(|c| c.id);
            let mut next = 4;
            for column in table.columns.iter_mut().filter(|c| c.id <= 127) {
                if column.offset == 0 {
                    column.offset = next;
                }
                next = column.offset + fixed_size(column.kind, column.size);
            }
        }
        tables.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(tables)
    }

    /// The wanted columns of every record, at most `limit` records. A column the table does not
    /// have is Null. The second number counts pages or entries that could not be read.
    pub fn rows(&mut self, table: &Table, columns: &[&str], limit: usize) -> Result<(Vec<Vec<Value>>, usize)> {
        let wanted: Vec<Option<&Column>> = columns.iter().map(|c| table.column(c)).collect();
        let large = self.large;
        let mut rows: Vec<Vec<Value>> = Vec::new();
        let (mut over, mut kept, mut unread) = (0, 0usize, 0);
        let mut damaged = self.walk(table.root, |_, data| {
            if rows.len() >= limit || kept >= TABLE_LIMIT {
                over += 1;
                return;
            }
            let row: Vec<Value> = wanted
                .iter()
                .map(|column| {
                    let Some(column) = column else { return Value::Null };
                    let Some((mut flags, mut bytes)) = record_value(data, column, large) else { return Value::Null };
                    if flags & VALUE_MULTI != 0 {
                        // The first of several values: a list of offsets leads the data.
                        let first = usize::from(u16_at(bytes, 0).unwrap_or(0) & 0x7fff);
                        let end = if first >= 4 { usize::from(u16_at(bytes, 2).unwrap_or(0) & 0x7fff) } else { bytes.len() };
                        bytes = bytes.get(first..end.max(first).min(bytes.len())).unwrap_or_default();
                        flags &= !VALUE_COMPRESSED;
                    }
                    if flags & VALUE_SEPARATED != 0 {
                        Value::Long(number(bytes))
                    } else if flags & VALUE_COMPRESSED != 0 {
                        match decompress(bytes) {
                            Some(open) => Value::Bytes(open),
                            None => {
                                unread += 1;
                                Value::Null
                            }
                        }
                    } else {
                        Value::Bytes(bytes.to_vec())
                    }
                })
                .collect();
            kept += row.iter().map(|v| if let Value::Bytes(b) = v { b.len() } else { 0 }).sum::<usize>();
            rows.push(row);
        })?;
        damaged += over + unread;
        Ok((rows, damaged))
    }

    /// Put the long values these rows point to in their place.
    pub fn resolve(&mut self, table: &Table, rows: &mut [Vec<Value>]) -> Result<usize> {
        // For each long value: its size, and its pieces by offset.
        #[allow(clippy::type_complexity)]
        let mut wanted: HashMap<u64, (usize, Vec<(usize, Vec<u8>)>)> = HashMap::new();
        for value in rows.iter().flatten() {
            if let Value::Long(id) = value {
                wanted.insert(*id, (0, Vec::new()));
            }
        }
        if wanted.is_empty() {
            return Ok(0);
        }
        let mut damaged = if table.long_root == 0 {
            0
        } else {
            self.walk(table.long_root, |key, data| {
                // Keys are the value's number, big-endian (four or eight bytes), then for a
                // piece of the value the piece's offset.
                let (id, offset) = match key.len() {
                    4 => (big_endian(key), None),
                    8 if wanted.contains_key(&big_endian(key)) => (big_endian(key), None),
                    8 => (big_endian(&key[..4]), Some(big_endian(&key[4..]) as usize)),
                    12 => (big_endian(&key[..8]), Some(big_endian(&key[8..]) as usize)),
                    _ => return,
                };
                let Some((size, pieces)) = wanted.get_mut(&id) else { return };
                match offset {
                    None => *size = u32_at(data, 4).unwrap_or(0) as usize,
                    Some(offset) if offset < VALUE_LIMIT => pieces.push((offset, data.to_vec())),
                    Some(_) => {}
                }
            })?
        };
        let mut whole: HashMap<u64, Vec<u8>> = HashMap::new();
        for (id, (size, mut pieces)) in wanted {
            pieces.sort_by_key(|p| p.0);
            let mut value = Vec::new();
            for (i, (offset, data)) in pieces.iter().enumerate() {
                if *offset != value.len() || value.len() >= VALUE_LIMIT {
                    break;
                }
                // A piece shorter than the room it covers was stored compressed.
                let next = pieces.get(i + 1).map_or(size, |p| p.0);
                if data.len() < next.saturating_sub(*offset) {
                    match decompress(data) {
                        Some(open) => value.extend(open),
                        None => {
                            damaged += 1;
                            break;
                        }
                    }
                } else {
                    value.extend_from_slice(data);
                }
            }
            value.truncate(VALUE_LIMIT);
            whole.insert(id, value);
        }
        let mut kept = 0;
        for value in rows.iter_mut().flatten() {
            if let Value::Long(id) = value {
                *value = match whole.get(id).filter(|v| !v.is_empty() && kept < TABLE_LIMIT) {
                    Some(v) => {
                        kept += v.len();
                        Value::Bytes(v.clone())
                    }
                    None => Value::Null,
                };
            }
        }
        Ok(damaged)
    }
}

fn big_endian(data: &[u8]) -> u64 {
    data.iter().take(8).fold(0, |n, b| (n << 8) | u64::from(*b))
}

/// A text value as a string, in the column's code page.
pub fn text(column: &Column, bytes: &[u8]) -> String {
    let text = if column.codepage == 1200 {
        encoding_rs::UTF_16LE.decode_without_bom_handling(bytes).0
    } else {
        encoding_rs::WINDOWS_1252.decode_without_bom_handling(bytes).0
    };
    text.trim_end_matches('\0').replace('\0', " ")
}

fn fixed_size(kind: u32, size: u32) -> usize {
    match kind {
        1 | 2 => 1,
        3 | 17 => 2,
        4 | 6 | 14 => 4,
        5 | 7 | 8 | 15 => 8,
        16 => 16,
        _ => size.min(0x8000) as usize,
    }
}

/// Flags and bytes of one column in a record; None when it holds nothing.
fn record_value<'a>(data: &'a [u8], column: &Column, large: bool) -> Option<(u8, &'a [u8])> {
    let last_fixed = u32::from(*data.first()?);
    let last_variable = u32::from(*data.get(1)?);
    let variables = usize::from(u16_at(data, 2)?);
    let id = column.id;
    if id <= 127 {
        if id == 0 || id > last_fixed {
            return None;
        }
        // One bit per fixed column, set for empty, just before the variable part.
        let bits = variables.checked_sub((last_fixed as usize).div_ceil(8))?;
        let bit = (id - 1) as usize;
        if data.get(bits + bit / 8)? & (1 << (bit % 8)) != 0 {
            return None;
        }
        return Some((0, data.get(column.offset..column.offset + fixed_size(column.kind, column.size))?));
    }
    let count = last_variable.saturating_sub(127) as usize;
    let values = variables + 2 * count;
    // The end of variable value `i`, and whether it is empty.
    let end = |i: usize| u16_at(data, variables + 2 * i).map(|e| (usize::from(e & 0x7fff), e & 0x8000 != 0));
    if id <= 255 {
        let i = (id - 128) as usize;
        if i >= count {
            return None;
        }
        let start = if i == 0 { 0 } else { end(i - 1)?.0 };
        let (stop, empty) = end(i)?;
        return if empty { None } else { Some((0, data.get(values + start..values + stop)?)) };
    }
    // Tagged columns: pairs of column number and offset, then the values.
    let tagged = data.get(values + if count == 0 { 0 } else { end(count - 1)?.0 }..)?;
    let mask = if large { 0x7fff } else { 0x3fff };
    let entries = usize::from(u16_at(tagged, 2)? & mask) / 4;
    for i in 0..entries {
        if u32::from(u16_at(tagged, 4 * i)?) != id {
            continue;
        }
        let word = u16_at(tagged, 4 * i + 2)?;
        let stop = if i + 1 < entries { usize::from(u16_at(tagged, 4 * i + 6)? & mask) } else { tagged.len() };
        let mut value = tagged.get(usize::from(word & mask)..stop)?;
        let mut flags = 0;
        if large || word & 0x4000 != 0 {
            flags = *value.first()?;
            value = &value[1..];
        } else if word & 0x2000 != 0 {
            return None;
        }
        return Some((flags, value));
    }
    None
}

/// The compressed forms ESE uses: 7-bit packing, plain LZ77 (XPRESS) and, since Windows 11, LZ4.
fn decompress(data: &[u8]) -> Option<Vec<u8>> {
    let first = *data.first()?;
    match first >> 3 {
        scheme @ (1 | 2) => {
            let bits = (data.len().checked_sub(2)?) * 8 + usize::from(first & 7) + 1;
            let mut out = Vec::new();
            for i in 0..bits / 7 {
                let at = 1 + i * 7 / 8;
                let pair = u16::from(*data.get(at)?) | u16::from(data.get(at + 1).copied().unwrap_or(0)) << 8;
                out.push(((pair >> (i * 7 % 8)) & 0x7f) as u8);
                if scheme == 2 {
                    out.push(0);
                }
            }
            Some(out)
        }
        3 => xpress(data.get(3..)?, usize::from(u16_at(data, 1)?)),
        7 => lz4(data.get(3..)?, usize::from(u16_at(data, 1)?)),
        _ => None,
    }
}

/// An LZ4 block: runs of literal bytes, each followed by a copy of earlier output.
fn lz4(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(size);
    let mut at = 0;
    // A length of 15 is continued in further bytes, the last one below 255.
    let length = |at: &mut usize, start: u8| -> Option<usize> {
        let mut total = usize::from(start);
        if start == 15 {
            loop {
                let more = *data.get(*at)?;
                *at += 1;
                total += usize::from(more);
                if more != 255 {
                    break;
                }
            }
        }
        Some(total)
    };
    while out.len() < size {
        let token = *data.get(at)?;
        at += 1;
        let literals = length(&mut at, token >> 4)?;
        out.extend_from_slice(data.get(at..at.checked_add(literals)?)?);
        at += literals;
        if out.len() >= size {
            break;
        }
        let distance = usize::from(u16_at(data, at)?);
        at += 2;
        let copy = length(&mut at, token & 15)? + 4;
        let start = out.len().checked_sub(distance).filter(|_| distance > 0)?;
        for i in 0..copy.min(size - out.len()) {
            out.push(out[start + i]);
        }
    }
    (out.len() == size).then_some(out)
}

/// Plain LZ77 decompression, MS-XCA 2.4.
fn xpress(data: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(size.min(VALUE_LIMIT));
    let (mut at, mut flags, mut left) = (0usize, 0u32, 0u32);
    let mut half: Option<usize> = None;
    while out.len() < size {
        if left == 0 {
            flags = u32_at(data, at)?;
            at += 4;
            left = 32;
        }
        left -= 1;
        if flags & (1 << left) == 0 {
            out.push(*data.get(at)?);
            at += 1;
            continue;
        }
        let word = u16_at(data, at)?;
        at += 2;
        let distance = usize::from(word >> 3) + 1;
        let mut length = usize::from(word & 7);
        if length == 7 {
            length = match half.take() {
                Some(shared) => usize::from(*data.get(shared)? >> 4),
                None => {
                    half = Some(at);
                    at += 1;
                    usize::from(*data.get(at - 1)? & 15)
                }
            };
            if length == 15 {
                length = usize::from(*data.get(at)?);
                at += 1;
                if length == 255 {
                    length = usize::from(u16_at(data, at)?);
                    at += 2;
                    if length == 0 {
                        length = u32_at(data, at)? as usize;
                        at += 4;
                    }
                    length = length.checked_sub(22)?;
                }
                length += 15;
            }
            length += 7;
        }
        let start = out.len().checked_sub(distance)?;
        for i in 0..length.saturating_add(3).min(size - out.len()) {
            out.push(out[start + i]);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compressed_values_open() {
        // "http" packed seven bits to a character.
        let mut packed = vec![0x08];
        let (mut bits, mut count) = (0u64, 0);
        for c in b"http" {
            bits |= u64::from(*c) << count;
            count += 7;
        }
        packed[0] |= ((count - 1) % 8) as u8;
        packed.extend_from_slice(&bits.to_le_bytes()[..(count as usize).div_ceil(8)]);
        assert_eq!(decompress(&packed).unwrap(), b"http");
        // Three literals, then a match of six that runs over itself.
        let data = [0x18, 9, 0, 0, 0, 0, 0x10, b'a', b'b', b'c', 19, 0];
        assert_eq!(decompress(&data).unwrap(), b"abcabcabc");
        assert!(decompress(&[0x18, 9, 0, 0xff, 0xff, 0xff, 0xff, 1, 0]).is_none(), "a match before the start");
        // The same nine bytes as an LZ4 block: three literals, then a match of six.
        assert_eq!(decompress(&[0x38, 9, 0, 0x32, b'a', b'b', b'c', 3, 0]).unwrap(), b"abcabcabc");
        assert!(decompress(&[0x38, 9, 0, 0x32, b'a', b'b', b'c', 9, 0]).is_none(), "a match before the start");
    }
}
