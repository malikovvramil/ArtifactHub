//! A small file keeps its content inside its own $MFT record ("resident" data), where it often
//! stays after the file is deleted. This reads an extracted $MFT and lists the files whose
//! content is text. Everything in it is untrusted, so every offset is checked.
use crate::evidence::unix_time;
use crate::ingest::user_of_path;
use crate::stop;
use anyhow::{bail, Context, Result};
use std::collections::HashMap;
use std::io::{BufReader, Read, Seek};
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

const HEADER: [&str; 9] = ["Path", "OriginalPath", "Deleted", "Size", "Created", "Modified", "Text", "Record", "User"];
/// Fixups are made every 512 bytes, whatever the disk's sector size.
const SECTOR: usize = 512;
/// The record of the volume's root folder.
const ROOT: u64 = 5;
/// Far more folders than a real path has; a damaged table can point in circles.
const DEPTH: usize = 256;

/// A pointer to a record: its number and how many times the record had been used.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
struct Reference {
    number: u64,
    sequence: u16,
}

impl Reference {
    fn new(value: u64) -> Self {
        Self { number: value & 0xFFFF_FFFF_FFFF, sequence: (value >> 48) as u16 }
    }

    /// Whether the record now at this number is still the one meant. Deleting a file adds one
    /// to its record's count, so that still counts while the record is unused.
    fn is(self, sequence: u16, in_use: bool) -> bool {
        self.sequence == 0 || sequence == self.sequence || (!in_use && sequence == self.sequence.wrapping_add(1))
    }
}

#[derive(Clone)]
struct Name {
    parent: Reference,
    name: String,
    /// A file has a long name and often a short one too; the higher rank wins.
    rank: u8,
}

struct Record<'a> {
    sequence: u16,
    in_use: bool,
    directory: bool,
    /// The record this one continues, for a file that did not fit in one.
    base: Reference,
    name: Option<Name>,
    created: u64,
    modified: u64,
    /// The unnamed data stream, when it is in the record itself.
    data: Option<&'a [u8]>,
}

struct Folder {
    sequence: u16,
    in_use: bool,
    name: Option<Name>,
}

#[derive(Default)]
struct Continuation {
    base: Reference,
    name: Option<Name>,
    data: Option<Vec<u8>>,
}

/// Original paths of recycled items, by the folder and the name after "$I".
type Recycled = HashMap<(Reference, String), String>;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(data.get(at..at.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at.checked_add(8)?)?.try_into().ok()?))
}

/// The last two bytes of every sector were swapped for a check value when the record was
/// written; puts them back. False for a torn or damaged record.
fn fix_up(record: &mut [u8]) -> bool {
    let (Some(offset), Some(count)) = (u16_at(record, 4).map(usize::from), u16_at(record, 6).map(usize::from)) else {
        return false;
    };
    if count != record.len() / SECTOR + 1 || offset + count * 2 > SECTOR - 2 {
        return false;
    }
    let Some(saved) = record.get(offset..offset + count * 2).map(<[u8]>::to_vec) else { return false };
    for sector in 1..count {
        let end = sector * SECTOR - 2;
        if record[end..end + 2] != saved[..2] {
            return false;
        }
        record[end..end + 2].copy_from_slice(&saved[sector * 2..sector * 2 + 2]);
    }
    true
}

fn file_name(value: &[u8]) -> Option<Name> {
    let length = usize::from(*value.get(64)?);
    let units = value.get(66..66 + length * 2)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]]));
    let rank = match value.get(65)? {
        1 | 3 => 2, // the Windows name
        0 => 1,
        _ => 0, // the 8.3 name
    };
    let name = String::from_utf16_lossy(&units.collect::<Vec<_>>());
    Some(Name { parent: Reference::new(u64_at(value, 0)?), name, rank })
}

/// One record as it lies in the table; None when it is empty or damaged.
fn read_record(bytes: &mut [u8]) -> Option<Record<'_>> {
    if bytes.get(..4)? != b"FILE" || !fix_up(bytes) {
        return None;
    }
    let bytes: &[u8] = bytes;
    let flags = u16_at(bytes, 0x16)?;
    let mut record = Record {
        sequence: u16_at(bytes, 0x10)?,
        in_use: flags & 1 != 0,
        directory: flags & 2 != 0,
        base: Reference::new(u64_at(bytes, 0x20)?),
        name: None,
        created: 0,
        modified: 0,
        data: None,
    };
    let used = bytes.get(..(u32_at(bytes, 0x18)? as usize).min(bytes.len()))?;
    let mut at = usize::from(u16_at(bytes, 0x14)?);
    while let (Some(kind), Some(length)) = (u32_at(used, at), u32_at(used, at + 4)) {
        let length = length as usize;
        if kind == u32::MAX || length < 24 {
            break;
        }
        let Some(attribute) = at.checked_add(length).and_then(|end| used.get(at..end)) else { break };
        at += length;
        // Content kept outside the record is not read here.
        if attribute[8] != 0 {
            continue;
        }
        let (Some(size), Some(start)) = (u32_at(attribute, 0x10), u16_at(attribute, 0x14)) else { continue };
        let start = usize::from(start);
        let Some(value) = start.checked_add(size as usize).and_then(|end| attribute.get(start..end)) else { continue };
        match kind {
            0x10 => {
                record.created = u64_at(value, 0).unwrap_or(0);
                record.modified = u64_at(value, 8).unwrap_or(0);
            }
            0x30 => {
                if let Some(name) = file_name(value) {
                    if record.name.as_ref().is_none_or(|known| name.rank > known.rank) {
                        record.name = Some(name);
                    }
                }
            }
            // Only the unnamed stream is the file itself.
            0x80 if attribute[9] == 0 => record.data = Some(value),
            _ => {}
        }
    }
    Some(record)
}

/// Calls `found` with every readable record and its number.
fn each_record(mft: &Path, mut found: impl FnMut(u64, Record)) -> Result<()> {
    let file = std::fs::File::open(mft).with_context(|| format!("could not open {}", mft.display()))?;
    let mut file = BufReader::with_capacity(1 << 20, file);
    let mut head = [0u8; 32];
    if file.read_exact(&mut head).is_err() || &head[..4] != b"FILE" {
        bail!("not a Master File Table: {}", mft.display());
    }
    // 1024 bytes, or 4096 on disks with large sectors.
    let size = match u32_at(&head, 0x1C) {
        Some(4096) => 4096,
        _ => 1024,
    };
    file.rewind()?;
    let mut bytes = vec![0u8; size];
    for number in 0u64.. {
        if number % 4096 == 0 {
            stop::check()?;
        }
        match file.read_exact(&mut bytes) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        }
        if let Some(record) = read_record(&mut bytes) {
            found(number, record);
        }
    }
    Ok(())
}

/// Where a recycled item was, as its "$I" record says it.
pub(crate) fn recycled_from(data: &[u8]) -> Option<String> {
    let start = match u64::from_le_bytes(data.get(..8)?.try_into().ok()?) {
        1 => 24,
        2 => 28,
        _ => return None,
    };
    let units = data.get(start..)?.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|c| *c != 0);
    Some(String::from_utf16_lossy(&units.collect::<Vec<_>>())).filter(|path| !path.is_empty())
}

/// What follows "$I" or "$R" in a Recycle Bin name, which the two share.
pub(crate) fn after_prefix(name: &str, prefix: &str) -> Option<String> {
    let start = name.get(..2)?;
    start.eq_ignore_ascii_case(prefix).then(|| name[2..].to_lowercase())
}

/// The data as text, when it reads as text: UTF-8 or UTF-16 with no control characters.
pub(crate) fn as_text(data: &[u8]) -> Option<String> {
    let utf16 = |bytes: &[u8], from: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = bytes.chunks_exact(2).map(|c| from([c[0], c[1]])).collect();
        String::from_utf16(&units).ok().filter(|_| bytes.len().is_multiple_of(2))
    };
    let plain = |text: String| {
        let text = text.trim_end_matches('\0');
        let odd = |c: char| c.is_control() && !matches!(c, '\t' | '\r' | '\n' | '\x0C');
        (!text.trim().is_empty() && !text.contains(odd)).then(|| text.to_string())
    };
    match data {
        [0xEF, 0xBB, 0xBF, rest @ ..] => plain(std::str::from_utf8(rest).ok()?.to_string()),
        [0xFF, 0xFE, rest @ ..] => plain(utf16(rest, u16::from_le_bytes)?),
        [0xFE, 0xFF, rest @ ..] => plain(utf16(rest, u16::from_be_bytes)?),
        _ => std::str::from_utf8(data).ok().and_then(|t| plain(t.to_string())).or_else(|| {
            // Without a mark, UTF-16 shows by the empty second byte of Latin letters.
            let empty = data.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
            (empty * 4 > data.len()).then(|| utf16(data, u16::from_le_bytes)).flatten().and_then(plain)
        }),
    }
}

/// A Windows time (100 ns steps since 1601) as UTC text; empty for none and for nonsense.
fn time(ticks: u64) -> String {
    (ticks / 10_000_000)
        .checked_sub(11_644_473_600)
        .filter(|seconds| *seconds > 0 && *seconds < 1 << 35)
        .and_then(|seconds| unix_time(Ok(UNIX_EPOCH.checked_add(Duration::from_secs(seconds))?)))
        .unwrap_or_default()
}

/// The full path from the volume's root, and for something recycled the path it had before.
/// A path starts with "?" when a folder above it is gone.
fn place(name: &Name, folders: &HashMap<u64, Folder>, recycled: &Recycled) -> (String, String) {
    // From the file upwards, each with the folder it is in.
    let mut parts = vec![name];
    let mut parent = name.parent;
    let mut whole = true;
    while parent.number != ROOT {
        let above = folders
            .get(&parent.number)
            .filter(|f| parts.len() < DEPTH && parent.is(f.sequence, f.in_use))
            .and_then(|f| f.name.as_ref());
        let Some(above) = above else {
            whole = false;
            break;
        };
        parts.push(above);
        parent = above.parent;
    }
    let join = |parts: &[&Name]| parts.iter().rev().map(|p| p.name.as_str()).collect::<Vec<_>>().join("\\");
    let path = format!("{}\\{}", if whole { "" } else { "?" }, join(&parts));
    // A recycled folder has one "$I" record for everything under it.
    let original = parts.iter().enumerate().find_map(|(below, part)| {
        let was = recycled.get(&(part.parent, after_prefix(&part.name, "$r")?))?;
        Some(if below == 0 { was.clone() } else { format!("{was}\\{}", join(&parts[..below])) })
    });
    (path, original.unwrap_or_default())
}

/// One row per file whose content is text and inside the table, in the columns of HEADER.
fn rows(mft: &Path) -> Result<Vec<Vec<String>>> {
    // First the folders, the continued records and the Recycle Bin's notes: a file may come
    // before any of them in the table.
    let mut folders: HashMap<u64, Folder> = HashMap::new();
    let mut continued: HashMap<u64, Continuation> = HashMap::new();
    let mut recycled = Recycled::new();
    each_record(mft, |number, record| {
        if record.base != Reference::default() {
            if record.name.is_some() || record.data.is_some() {
                let more = continued.entry(record.base.number).or_default();
                more.base = record.base;
                if record.name.as_ref().is_some_and(|n| more.name.as_ref().is_none_or(|k| n.rank > k.rank)) {
                    more.name = record.name;
                }
                if let Some(data) = record.data {
                    more.data = Some(data.to_vec());
                }
            }
            return;
        }
        if let (Some(name), Some(data)) = (&record.name, record.data) {
            if let (Some(rest), Some(was)) = (after_prefix(&name.name, "$i"), recycled_from(data)) {
                recycled.insert((name.parent, rest), was);
            }
        }
        if record.directory {
            folders.insert(number, Folder { sequence: record.sequence, in_use: record.in_use, name: record.name });
        }
    })?;
    for (number, folder) in &mut folders {
        let more = continued.get(number).filter(|m| m.base.is(folder.sequence, folder.in_use));
        if folder.name.is_none() {
            folder.name = more.and_then(|m| m.name.clone());
        }
    }

    let mut rows = Vec::new();
    each_record(mft, |number, record| {
        if record.directory || record.base != Reference::default() {
            return;
        }
        let more = continued.get(&number).filter(|m| m.base.is(record.sequence, record.in_use));
        let name = record.name.as_ref().or_else(|| more?.name.as_ref());
        let data = record.data.or_else(|| more?.data.as_deref());
        let (Some(name), Some(data)) = (name, data) else { return };
        let Some(text) = as_text(data) else { return };
        let (path, original) = place(name, &folders, &recycled);
        let owner = if original.is_empty() { &path } else { &original };
        let user = user_of_path(&owner.replace('\\', "/")).unwrap_or_default();
        rows.push(vec![
            path,
            original,
            if record.in_use { "False" } else { "True" }.to_string(),
            data.len().to_string(),
            time(record.created),
            time(record.modified),
            text,
            number.to_string(),
            user,
        ]);
    })?;
    Ok(rows)
}

/// Writes resident_files.csv from an extracted $MFT.
pub fn parse(mft: &Path, out: &Path) -> Result<()> {
    crate::native::write_csv(&out.join("resident_files.csv"), &HEADER, &rows(mft)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const IN_USE: u16 = 1;
    const FOLDER: u16 = 2;
    /// 2020-01-01 00:00:00 UTC.
    const NEW_YEAR: u64 = 132_223_104_000_000_000;

    fn reference(number: u64, sequence: u16) -> u64 {
        number | u64::from(sequence) << 48
    }

    fn attribute(kind: u32, stream: &str, value: &[u8]) -> Vec<u8> {
        let name: Vec<u8> = stream.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let start = (24 + name.len()).next_multiple_of(8);
        let mut a = vec![0u8; (start + value.len()).next_multiple_of(8)];
        let length = a.len() as u32;
        a[..4].copy_from_slice(&kind.to_le_bytes());
        a[4..8].copy_from_slice(&length.to_le_bytes());
        a[9] = (name.len() / 2) as u8;
        a[10] = 24;
        a[0x10..0x14].copy_from_slice(&(value.len() as u32).to_le_bytes());
        a[0x14..0x16].copy_from_slice(&(start as u16).to_le_bytes());
        a[24..24 + name.len()].copy_from_slice(&name);
        a[start..start + value.len()].copy_from_slice(value);
        a
    }

    fn named(parent: u64, name: &str, namespace: u8) -> Vec<u8> {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut v = vec![0u8; 66];
        v[..8].copy_from_slice(&parent.to_le_bytes());
        v[64] = units.len() as u8;
        v[65] = namespace;
        v.extend(units.iter().flat_map(|u| u.to_le_bytes()));
        attribute(0x30, "", &v)
    }

    fn data(value: &[u8]) -> Vec<u8> {
        attribute(0x80, "", value)
    }

    fn times() -> Vec<u8> {
        let mut v = vec![0u8; 48];
        v[..8].copy_from_slice(&NEW_YEAR.to_le_bytes());
        v[8..16].copy_from_slice(&(NEW_YEAR + 10_000_000).to_le_bytes());
        attribute(0x10, "", &v)
    }

    /// A record as NTFS writes it, fixups included.
    fn record(sequence: u16, flags: u16, base: u64, attributes: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; 1024];
        r[..4].copy_from_slice(b"FILE");
        r[4] = 0x30;
        r[6] = 3;
        r[0x10..0x12].copy_from_slice(&sequence.to_le_bytes());
        r[0x14] = 0x38;
        r[0x16..0x18].copy_from_slice(&flags.to_le_bytes());
        r[0x1C..0x20].copy_from_slice(&1024u32.to_le_bytes());
        r[0x20..0x28].copy_from_slice(&base.to_le_bytes());
        let mut body = attributes.concat();
        body.extend(u32::MAX.to_le_bytes());
        r[0x38..0x38 + body.len()].copy_from_slice(&body);
        r[0x18..0x1C].copy_from_slice(&((0x38 + body.len()) as u32).to_le_bytes());
        for sector in 1..3 {
            let end = sector * 512 - 2;
            let real = [r[end], r[end + 1]];
            r[0x30 + sector * 2..0x32 + sector * 2].copy_from_slice(&real);
            r[end..end + 2].copy_from_slice(&[0xAB, 0xCD]);
        }
        r[0x30..0x32].copy_from_slice(&[0xAB, 0xCD]);
        r
    }

    fn note(original: &str) -> Vec<u8> {
        let mut v = 2u64.to_le_bytes().to_vec();
        v.extend([0u8; 16]);
        v.extend((original.encode_utf16().count() as u32 + 1).to_le_bytes());
        v.extend(original.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        v
    }

    fn table(records: &[(u64, Vec<u8>)]) -> Vec<Vec<String>> {
        static COUNT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let at = COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let file = std::env::temp_dir().join(format!("ah-resident-{}-{at}", std::process::id()));
        let last = records.iter().map(|r| r.0).max().unwrap_or(0) as usize;
        let mut mft = vec![0u8; (last + 1) * 1024];
        mft[..1024].copy_from_slice(&record(1, IN_USE, 0, &[]));
        for (number, bytes) in records {
            mft[*number as usize * 1024..][..1024].copy_from_slice(bytes);
        }
        std::fs::write(&file, mft).unwrap();
        let found = rows(&file);
        std::fs::remove_file(&file).unwrap();
        found.unwrap()
    }

    fn folder(number: u64, sequence: u16, parent: u64, name: &str) -> (u64, Vec<u8>) {
        (number, record(sequence, IN_USE | FOLDER, 0, &[named(parent, name, 1)]))
    }

    #[test]
    fn files_get_their_path_and_say_whether_they_are_deleted() {
        let users = reference(30, 1);
        let ann = reference(31, 2);
        let found = table(&[
            folder(30, 1, reference(5, 5), "Users"),
            folder(31, 2, users, "ann"),
            (40, record(1, IN_USE, 0, &[times(), named(ann, "NOTES~1.TXT", 2), named(ann, "notes long.txt", 1), data(b"made up\r\nwords")])),
            // Deleted: the record's count went up and it is unused.
            (41, record(4, 0, 0, &[named(ann, "gone.txt", 3), data(b"old words")])),
            // Its folder's record has since been used for something else.
            (42, record(1, IN_USE, 0, &[named(reference(31, 9), "lost.txt", 3), data(b"where")])),
            // Binary, empty and alternate streams are left out.
            (43, record(1, IN_USE, 0, &[named(ann, "a.bin", 3), data(&[0, 1, 2, 3, 200, 250])])),
            (44, record(1, IN_USE, 0, &[named(ann, "empty.txt", 3), data(b"")])),
            (45, record(1, IN_USE, 0, &[named(ann, "stream.txt", 3), attribute(0x80, "extra", b"hidden")])),
        ]);
        assert_eq!(
            found[0],
            [r"\Users\ann\notes long.txt", "", "False", "14", "2020-01-01 00:00:00", "2020-01-01 00:00:01", "made up\r\nwords", "40", "ann"]
        );
        assert_eq!(found[1][..4], [r"\Users\ann\gone.txt", "", "True", "9"]);
        assert_eq!(found[2][0], r"?\lost.txt");
        assert_eq!(found.len(), 3);
    }

    #[test]
    fn recycled_files_and_folders_say_where_they_were() {
        let bin = reference(30, 1);
        let found = table(&[
            folder(30, 1, reference(5, 5), "$Recycle.Bin"),
            (33, record(1, IN_USE, 0, &[named(bin, "$RAAAAAA.txt", 1), data(b"a file")])),
            (34, record(1, IN_USE, 0, &[named(bin, "$IAAAAAA.txt", 1), data(&note(r"C:\Users\ann\plan.txt"))])),
            folder(35, 3, bin, "$RBBBBBB"),
            (36, record(1, IN_USE, 0, &[named(reference(35, 3), "inside.txt", 1), data(b"in a folder")])),
            (37, record(1, IN_USE, 0, &[named(bin, "$IBBBBBB", 1), data(&note(r"D:\old folder"))])),
        ]);
        assert_eq!(found[0][..2], [r"\$Recycle.Bin\$RAAAAAA.txt", r"C:\Users\ann\plan.txt"]);
        assert_eq!(found[0][8], "ann");
        assert_eq!(found[1][..2], [r"\$Recycle.Bin\$RBBBBBB\inside.txt", r"D:\old folder\inside.txt"]);
        // The "$I" notes themselves are not text.
        assert_eq!(found.len(), 2);
    }

    #[test]
    fn a_file_continued_in_a_second_record_is_put_together() {
        let found = table(&[
            (30, record(2, IN_USE, 0, &[times()])),
            (31, record(1, IN_USE, reference(30, 2), &[named(reference(5, 5), "split.txt", 1), data(b"both parts")])),
            // Left over from an earlier use of the base record.
            (32, record(2, IN_USE, 0, &[named(reference(5, 5), "other.txt", 1)])),
            (33, record(1, IN_USE, reference(32, 1), &[data(b"not its data")])),
        ]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0][0], r"\split.txt");
        assert_eq!(found[0][6], "both parts");
    }

    #[test]
    fn the_bytes_at_each_sector_end_are_put_back_and_torn_records_skipped() {
        // Long enough to cross the first sector's end.
        let long = "0123456789".repeat(60);
        let good = record(1, IN_USE, 0, &[named(reference(5, 5), "long.txt", 1), data(long.as_bytes())]);
        let mut torn = good.clone();
        torn[510] ^= 0xFF;
        let found = table(&[(30, good), (31, torn)]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0][6], long);
    }

    #[test]
    fn damaged_records_and_circles_do_no_harm() {
        let sound = record(1, IN_USE, 0, &[times(), named(reference(5, 5), "x.txt", 1), data(b"words")]);
        let mut records = Vec::new();
        // Every byte of the header and attributes set to extremes, one at a time.
        for (at, value) in (0..0x140).flat_map(|at| [(at, 0u8), (at, 0x7F), (at, 0xFF)]) {
            let mut bad = sound.clone();
            bad[at] = value;
            records.push((records.len() as u64 + 40, bad));
        }
        // Two folders inside each other.
        records.push(folder(30, 1, reference(31, 1), "a"));
        records.push(folder(31, 1, reference(30, 1), "b"));
        records.push((32, record(1, IN_USE, 0, &[named(reference(30, 1), "round.txt", 1), data(b"round")])));
        let found = table(&records);
        let round = found.iter().find(|r| r[7] == "32").unwrap();
        assert!(round[0].starts_with(r"?\") && round[0].len() < DEPTH * 3);
    }

    #[test]
    fn only_text_is_kept() {
        let wide = |text: &str| text.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
        assert_eq!(as_text("salam, dünya".as_bytes()).as_deref(), Some("salam, dünya"));
        assert_eq!(as_text(b"\xEF\xBB\xBFmarked").as_deref(), Some("marked"));
        assert_eq!(as_text(&wide("\u{FEFF}geniş")).as_deref(), Some("geniş"));
        assert_eq!(as_text(&wide("no mark\r\n")).as_deref(), Some("no mark\r\n"));
        assert_eq!(as_text(b"padded\0\0\0\0\0\0\0\0").as_deref(), Some("padded"));
        assert_eq!(as_text(b"MZ\x90\0\x03\0\0\0"), None);
        assert_eq!(as_text(b"\0\0\0\0"), None);
        assert_eq!(as_text(b" \r\n "), None);
        assert_eq!(as_text(b""), None);
    }

    /// A whole run: the table is found in the evidence, and text with quotes, commas and line
    /// breaks reaches the case as it was.
    #[test]
    fn a_run_fills_the_table() {
        let dir = std::env::temp_dir().join(format!("ah-resident-run-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("evidence").join("C")).unwrap();
        let text = "a \"quoted\", line\nbare\r\nand C:\\\\double\rend";
        let mut bytes = record(1, IN_USE, 0, &[]);
        bytes.extend(record(1, IN_USE, 0, &[times(), named(reference(5, 5), "odd.txt", 1), data(text.as_bytes())]));
        std::fs::write(dir.join("evidence").join("C").join("$MFT"), bytes).unwrap();
        let case = crate::case::Case::open(&dir.join("case")).unwrap();
        let only = vec!["resident".to_string()];
        let problems = crate::engine::run(&case, &dir.join("evidence"), Some(&only), &|_| {}).unwrap();
        assert_eq!(problems, Vec::<String>::new());
        let found: [String; 4] = case
            .db
            .query_row("SELECT Path, \"Text\", Size, SourceFile FROM resident_files", [], |r| {
                Ok([r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?])
            })
            .unwrap();
        assert_eq!(found, [r"\odd.txt", text, &text.len().to_string(), "C/$MFT"]);
        drop(case);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
