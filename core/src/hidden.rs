//! Finds things hidden in or disguised as ordinary files: a second file appended to a
//! picture, an archive inside it, a renamed file, a password, an extra NTFS stream.
//! Everything is read from bytes; nothing is run. Offsets come from evidence, so all
//! of them are checked.
use crate::evidence::{Item, Source};
use crate::{ingest, native};
use anyhow::Result;
use flate2::read::ZlibDecoder;
use serde::Serialize;
use std::io::Read;
use std::path::Path;

/// Larger files are counted as skipped, not silently ignored.
const MAX_SIZE: u64 = 64 << 20;
const MAX_INFLATED: u64 = 256 << 20;
const MAX_TEXT_CHUNKS: usize = 20;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    /// "high", "medium" or "low".
    pub severity: &'static str,
    pub reason: String,
    /// What the hidden bytes are, when there are bytes to show.
    pub kind: String,
    pub offset: Option<u64>,
    pub length: u64,
    pub preview: String,
    /// Extension a taken-out copy gets; programs are never given a runnable one.
    #[serde(skip)]
    pub extension: &'static str,
}

fn note(severity: &'static str, reason: impl Into<String>) -> Finding {
    Finding { severity, reason: reason.into(), kind: String::new(), offset: None, length: 0, preview: String::new(), extension: "bin" }
}

fn part(severity: &'static str, reason: String, data: &[u8], offset: usize, length: usize) -> Finding {
    let bytes = &data[offset..offset + length];
    let (kind, extension) = signature(bytes).map_or_else(
        || if readable(bytes) { ("text", "txt") } else { ("unknown data", "bin") },
        |f| (f.name, f.save),
    );
    Finding {
        severity,
        reason,
        kind: kind.into(),
        offset: Some(offset as u64),
        length: length as u64,
        preview: preview(bytes),
        extension,
    }
}

fn readable(data: &[u8]) -> bool {
    let head = &data[..data.len().min(512)];
    !head.is_empty() && head.iter().all(|b| matches!(b, b'\t' | b'\n' | b'\r' | 0x20..=0x7E | 0x80..=0xFF) && *b != 0)
        && std::str::from_utf8(head).map_or_else(|e| e.valid_up_to() + 4 >= head.len(), |_| true)
}

fn preview(data: &[u8]) -> String {
    data.iter().take(80).map(|b| if (0x20..0x7F).contains(b) { *b as char } else { '.' }).collect()
}

struct Format {
    name: &'static str,
    /// Extensions this content normally has.
    extensions: &'static str,
    save: &'static str,
}

const fn format(name: &'static str, extensions: &'static str, save: &'static str) -> Format {
    Format { name, extensions, save }
}

const PNG: Format = format("PNG image", "png", "png");
const JPEG: Format = format("JPEG image", "jpg jpeg jfif jpe", "jpg");
const GIF: Format = format("GIF image", "gif", "gif");
const BMP: Format = format("BMP image", "bmp dib", "bmp");
const WEBP: Format = format("WEBP image", "webp", "webp");
const ZIP: Format = format(
    "ZIP archive",
    "zip docx docm xlsx xlsm pptx pptm jar apk odt ods odp xpi nupkg crx epub appx msix vsix kmz xps",
    "zip",
);
const SEVEN: Format = format("7-Zip archive", "7z", "7z");
const RAR: Format = format("RAR archive", "rar", "rar");
const PDF: Format = format("PDF document", "pdf ai", "pdf");
const SQLITE: Format = format("SQLite database", "db sqlite sqlite3 dat", "sqlite");
const OLE: Format = format("old Office or compound file", "doc dot xls xlt ppt msg msi msp db", "bin");
const PE: Format = format("Windows program", "exe dll sys scr ocx cpl com efi mui drv ax pyd node", "program.bin");
const HIVE: Format = format("registry hive", "dat hve", "bin");

fn u16le(d: &[u8], at: usize) -> Option<usize> {
    Some(u16::from_le_bytes(d.get(at..at.checked_add(2)?)?.try_into().ok()?) as usize)
}
fn u32le(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_le_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}
fn u32be(d: &[u8], at: usize) -> Option<usize> {
    Some(u32::from_be_bytes(d.get(at..at.checked_add(4)?)?.try_into().ok()?) as usize)
}
fn u64le(d: &[u8], at: usize) -> Option<usize> {
    usize::try_from(u64::from_le_bytes(d.get(at..at.checked_add(8)?)?.try_into().ok()?)).ok()
}

fn is_program(d: &[u8]) -> bool {
    d.starts_with(b"MZ") && u32le(d, 0x3C).filter(|at| *at < 4096).is_some_and(|at| d.get(at..at + 4) == Some(b"PE\0\0"))
}

/// The format whose opening bytes these are.
fn signature(d: &[u8]) -> Option<Format> {
    let starts = |m: &[u8]| d.starts_with(m);
    Some(if starts(b"\x89PNG\r\n\x1a\n") {
        PNG
    } else if starts(&[0xFF, 0xD8, 0xFF]) && d.get(3).is_some_and(|b| matches!(b, 0xC0..=0xCF | 0xDB | 0xDD | 0xE0..=0xEF | 0xFE)) {
        JPEG
    } else if starts(b"GIF87a") || starts(b"GIF89a") {
        GIF
    } else if starts(b"RIFF") && d.get(8..12) == Some(b"WEBP") {
        WEBP
    } else if starts(b"BM") && d.get(6..10) == Some(&[0, 0, 0, 0]) && u32le(d, 14).is_some_and(|h| matches!(h, 12 | 40 | 108 | 124)) {
        BMP
    } else if starts(b"PK\x03\x04") {
        ZIP
    } else if starts(b"7z\xBC\xAF\x27\x1C") {
        SEVEN
    } else if starts(b"Rar!\x1A\x07") {
        RAR
    } else if starts(b"%PDF-") {
        PDF
    } else if starts(b"SQLite format 3\0") {
        SQLITE
    } else if starts(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") {
        OLE
    } else if starts(b"regf") {
        HIVE
    } else if is_program(d) {
        PE
    } else {
        return None;
    })
}

fn find(data: &[u8], wanted: &[u8]) -> Option<usize> {
    data.windows(wanted.len()).position(|w| w == wanted)
}

fn find_last(data: &[u8], wanted: &[u8]) -> Option<usize> {
    data.windows(wanted.len()).rposition(|w| w == wanted)
}

/// Where another file starts inside `data`, looking for the given formats.
fn embedded(data: &[u8], from: usize, to: usize, only: &[&str]) -> Option<usize> {
    (from..to).find(|&at| {
        matches!(data[at], 0x89 | 0xFF | b'G' | b'R' | b'P' | b'7' | b'%' | b'S' | 0xD0 | b'M' | b'r' | b'B')
            && signature(&data[at..]).is_some_and(|f| only.is_empty() || only.contains(&f.name))
    })
}

fn png_end(d: &[u8]) -> Option<usize> {
    let mut at = 8usize;
    loop {
        let next = at.checked_add(12)?.checked_add(u32be(d, at)?)?;
        if next > d.len() {
            return None;
        }
        if d.get(at + 4..at + 8) == Some(b"IEND") {
            return Some(next);
        }
        at = next;
    }
}

fn jpeg_end(d: &[u8]) -> Option<usize> {
    let mut at = 2;
    loop {
        if *d.get(at)? != 0xFF {
            return None;
        }
        let marker = *d.get(at + 1)?;
        match marker {
            0xFF => at += 1,
            0xD9 => return Some(at + 2),
            0x01 | 0xD0..=0xD7 => at += 2,
            _ => {
                let length = u16::from_be_bytes(d.get(at + 2..at + 4)?.try_into().ok()?) as usize;
                at += 2 + length;
                if marker == 0xDA {
                    // Picture data runs until the next real marker.
                    while !(*d.get(at)? == 0xFF && !matches!(*d.get(at + 1)?, 0x00 | 0xFF | 0xD0..=0xD7)) {
                        at += 1;
                    }
                }
            }
        }
    }
}

fn gif_end(d: &[u8]) -> Option<usize> {
    let table = |flags: u8| if flags & 0x80 != 0 { 3usize << ((flags & 7) + 1) } else { 0 };
    let blocks = |mut at: usize| -> Option<usize> {
        loop {
            let length = *d.get(at)? as usize;
            at += 1 + length;
            if length == 0 {
                return Some(at);
            }
        }
    };
    let mut at = 13 + table(*d.get(10)?);
    loop {
        match *d.get(at)? {
            0x3B => return Some(at + 1),
            0x21 => at = blocks(at + 2)?,
            0x2C => at = blocks(at + 10 + table(*d.get(at + 9)?) + 1)?,
            _ => return None,
        }
    }
}

fn pe_end(d: &[u8]) -> Option<usize> {
    let pe = u32le(d, 0x3C)?;
    let (count, optional) = (u16le(d, pe + 6)?, u16le(d, pe + 20)?);
    let mut end = 0usize;
    for i in 0..count.min(96) {
        let section = pe + 24 + optional + i * 40;
        end = end.max(u32le(d, section + 20)?.checked_add(u32le(d, section + 16)?)?);
    }
    // A code signature sits after the sections and belongs to the file.
    let directories = pe + 24 + if u16le(d, pe + 24)? == 0x20B { 112 } else { 96 };
    let (at, size) = (u32le(d, directories + 32)?, u32le(d, directories + 36)?);
    if size > 0 && at >= end {
        end = at.checked_add(size)?;
    }
    Some(end)
}

/// Where the format itself says the file is over.
fn declared_end(d: &[u8], format: &Format) -> Option<usize> {
    let end = match format.name {
        "PNG image" => png_end(d)?,
        "JPEG image" => jpeg_end(d)?,
        "GIF image" => gif_end(d)?,
        "WEBP image" => {
            let size = u32le(d, 4)?;
            8usize.checked_add(size)?.checked_add(size & 1)?.min(d.len())
        }
        "BMP image" => u32le(d, 2).filter(|size| *size >= 54)?,
        "PDF document" => {
            let mut end = find_last(d, b"%%EOF")? + 5;
            while matches!(d.get(end), Some(b'\r' | b'\n')) {
                end += 1;
            }
            end
        }
        "ZIP archive" => {
            let last = find_last(d, b"PK\x05\x06")?;
            last.checked_add(22 + u16le(d, last + 20)?)?
        }
        "7-Zip archive" => 32usize.checked_add(u64le(d, 12)?)?.checked_add(u64le(d, 20)?)?,
        "Windows program" => pe_end(d)?,
        _ => return None,
    };
    (end <= d.len()).then_some(end)
}

fn appended(data: &[u8], format: &Format, end: usize, found: &mut Vec<Finding>) {
    let rest = &data[end..];
    if rest.iter().all(|b| matches!(b, 0 | b' ' | b'\r' | b'\n' | b'\t')) {
        return;
    }
    let program = format.name == "Windows program";
    // A few bytes that close like the format itself are what an earlier, longer save left behind.
    let end_mark: &[u8] = match format.name {
        "PNG image" => b"IEND\xAE\x42\x60\x82",
        "JPEG image" => b"\xFF\xD9",
        _ => b"",
    };
    let leftover = rest.len() <= 64 && !end_mark.is_empty() && rest.ends_with(end_mark);
    let severity = |wanted| if program || leftover { "low" } else { wanted };
    let what = if program { "data attached after the program (normal for installers)".into() } else { format!("data appended after the end of the {}", format.name) };
    match embedded(data, end, data.len(), &[]) {
        Some(at) => {
            if data[end..at].iter().any(|b| !matches!(b, 0 | b' ' | b'\r' | b'\n')) {
                found.push(part(severity("medium"), what.clone(), data, end, at - end));
            }
            let name = signature(&data[at..]).map_or("file", |f| f.name);
            let reason = if program { what } else { format!("a {name} is hidden after the end of the {}", format.name) };
            // Phone cameras store depth maps and previews as further JPEGs, announced by an MPF block.
            let camera = format.name == "JPEG image" && data[at..].starts_with(&[0xFF, 0xD8, 0xFF]) && find(&data[..end], b"MPF\0").is_some();
            let (level, reason) = if camera { ("low", "a further picture follows, as cameras store them (MPF)".into()) } else { (severity("high"), reason) };
            found.push(part(level, reason, data, at, data.len() - at));
        }
        None => found.push(part(severity(if rest.len() < 16 { "low" } else { "medium" }), what, data, end, rest.len())),
    }
}

fn program_label(chunk: &[u8]) -> bool {
    let keyword = chunk.split(|b| *b == 0).next().unwrap_or(chunk);
    [&b"Software"[..], b"XML:com.adobe.xmp", b"date:create", b"date:modify", b"date:timestamp"].contains(&keyword)
}

/// Tricks of the PNG format itself: an edited size, extra rows, written messages.
fn png_checks(data: &[u8], found: &mut Vec<Finding>) {
    let mut at = 8;
    let mut pixels = Vec::new();
    let mut texts = 0;
    while let Some(length) = u32be(data, at) {
        let Some(chunk) = at.checked_add(8 + length).and_then(|end| data.get(at + 8..end)) else { break };
        let kind = &data[at + 4..at + 8];
        match kind {
            b"IHDR" => {
                let mut crc = flate2::Crc::new();
                crc.update(&data[at + 4..at + 8 + length]);
                if u32be(data, at + 8 + length).is_some_and(|stored| stored != crc.sum() as usize) {
                    found.push(note("high", "the PNG size fields were edited (checksum does not match): part of the picture may be hidden"));
                }
            }
            b"IDAT" => pixels.extend_from_slice(chunk),
            // Labels that picture programs write by themselves are not messages.
            b"tEXt" | b"iTXt" | b"zTXt" if texts < MAX_TEXT_CHUNKS && !program_label(chunk) => {
                texts += 1;
                let mut finding = note("low", "text written inside the picture");
                finding.preview = preview(chunk);
                found.push(finding);
            }
            _ => {}
        }
        if kind == b"IEND" {
            break;
        }
        at += 12 + length;
    }
    let (Some(width), Some(height), Some(&[depth, colour, _, _, interlace])) = (u32be(data, 16), u32be(data, 20), data.get(24..29)) else {
        return;
    };
    let channels = match colour {
        2 => 3,
        4 => 2,
        6 => 4,
        _ => 1,
    };
    let row = (width as u64).saturating_mul(channels * depth as u64).div_ceil(8) + 1;
    let expected = row.saturating_mul(height as u64);
    if interlace == 0 && expected > 0 && expected < MAX_INFLATED {
        let mut inflated = ZlibDecoder::new(&pixels[..]).take(expected + row);
        if std::io::copy(&mut inflated, &mut std::io::sink()).is_ok_and(|n| n >= expected + row) {
            found.push(note("high", "the PNG holds more rows than its stated height: part of the picture is hidden"));
        }
    }
}

/// Extensions people trust; content that is something else is worth a look.
const CLAIMS: &str = "jpg jpeg png gif bmp webp pdf doc docx xls xlsx ppt pptx zip 7z rar txt log csv mp3 mp4";
/// Of those, the ones whose files always begin with a known mark.
const MARKED: &str = "jpg jpeg png gif bmp webp pdf docx xlsx pptx zip 7z rar doc xls ppt";

fn listed(list: &str, word: &str) -> bool {
    list.split(' ').any(|w| w == word)
}

fn name_checks(name: &str, found: &mut Vec<Finding>) {
    if name.chars().any(|c| matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')) {
        found.push(note("high", "the name holds a right-to-left override, which shows a false extension"));
    }
    if let Some((_, stream)) = name.split_once(':') {
        // Names starting with "$" are NTFS's own.
        if !stream.starts_with('$') && !stream.eq_ignore_ascii_case("Zone.Identifier") && !stream.eq_ignore_ascii_case("SmartScreen") {
            found.push(note("medium", format!("extra NTFS data stream \"{stream}\" attached to a file")));
        }
        return;
    }
    let lower = name.to_lowercase();
    let mut parts = lower.rsplit('.');
    let (last, before) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    if parts.next().is_some() && listed("exe scr com bat cmd vbs js ps1 hta lnk pif", last) && listed(CLAIMS, before.trim_end()) {
        found.push(note("high", format!("double extension: looks like .{} but is a .{last}", before.trim_end())));
    }
    if lower.contains("     ") {
        found.push(note("medium", "a long run of spaces in the name can push the real extension out of sight"));
    }
}

/// Everything unusual about one file. `name` may be "file:stream".
pub fn inspect(name: &str, data: &[u8]) -> Vec<Finding> {
    let mut found = Vec::new();
    name_checks(name, &mut found);
    let stream = name.contains(':');
    let extension = name.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_lowercase());
    let format = signature(data);
    // A password turns a .docx/.xlsx/.pptx into a compound file holding "EncryptedPackage".
    let locked = data.starts_with(b"\xD0\xCF\x11\xE0") && listed("docx docm xlsx xlsm pptx pptm", &extension) && {
        let mark: Vec<u8> = "EncryptedPackage".bytes().flat_map(|b| [b, 0]).collect();
        find(data, &mark).is_some()
    };
    if locked {
        found.push(note("medium", "the document is password protected"));
    }
    if !stream && !locked && listed(CLAIMS, &extension) && !data.is_empty() {
        match &format {
            Some(f) if !listed(f.extensions, &extension) => {
                let pictures = f.name.ends_with("image") && listed("jpg jpeg png gif bmp webp", &extension);
                let severity = if pictures { "low" } else { "high" };
                let reason = format!("named .{extension} but the content is a {}", f.name);
                found.push(Finding { kind: f.name.into(), ..note(severity, reason) });
            }
            None if listed(MARKED, &extension) => {
                // Nothing but zeros is an empty or unrecovered file, not a disguise.
                let empty = data.iter().all(|b| *b == 0);
                let zeroed = data.len() > 512 && data[..512].iter().all(|b| *b == 0);
                let mut finding = if empty {
                    note("low", format!("named .{extension} but holds only zero bytes"))
                } else if zeroed {
                    note("low", format!("named .{extension} but its beginning is zeroed: damaged or partly recovered"))
                } else {
                    note("medium", format!("named .{extension} but does not start like one"))
                };
                finding.preview = preview(data);
                found.push(finding);
            }
            _ => {}
        }
    }
    let Some(format) = format else { return found };
    let end = declared_end(data, &format);
    if let Some(end) = end {
        appended(data, &format, end, &mut found);
    }
    let body = end.unwrap_or(data.len());
    if format.name.ends_with("image") {
        // Only containers: a picture's own thumbnail is a normal picture inside it.
        if let Some(at) = embedded(data, 1, body, &["7-Zip archive", "RAR archive", "ZIP archive", "Windows program", "PDF document"]) {
            found.push(part("medium", format!("another file starts inside the {}", format.name), data, at, data.len() - at));
        }
    }
    if format.name == "PNG image" {
        png_checks(data, &mut found);
    }
    if format.name == "ZIP archive" {
        if u16le(data, 6).is_some_and(|flags| flags & 1 != 0) {
            found.push(note("medium", "the archive is password protected"));
        }
        if find(data, b"vbaProject.bin").is_some() {
            found.push(note("medium", "the document carries macros"));
        }
        inside_zip(data, &mut found);
    }
    // The 7-Zip AES coder is named in the header at the end of the archive.
    if format.name == "7-Zip archive" {
        let header = u64le(data, 12).and_then(|at| data.get(32usize.checked_add(at)?..body));
        if header.is_some_and(|h| find(h, &[0x06, 0xF1, 0x07, 0x01]).is_some()) {
            found.push(note("medium", "the archive is password protected"));
        }
    }
    found
}

/// Entries of an archive whose name hides what they are, such as a document stored as ".xml".
fn inside_zip(data: &[u8], found: &mut Vec<Finding>) {
    const LOOKED_AT: usize = 500;
    const NAMED: usize = 5;
    let Ok(mut archive) = zip::ZipArchive::new(std::io::Cursor::new(data)) else { return };
    let mut named = 0;
    for index in 0..archive.len().min(LOOKED_AT) {
        // Encrypted and unreadable entries are passed over.
        let Ok(mut entry) = archive.by_index(index) else { continue };
        if entry.is_dir() {
            continue;
        }
        let Ok(name) = entry.name().map(|n| n.chars().take(200).collect::<String>()) else { continue };
        let extension = name.rsplit_once('.').map_or(String::new(), |(_, e)| e.to_lowercase());
        if !(listed(CLAIMS, &extension) || listed("xml rels htm html json ini", &extension)) {
            continue;
        }
        let mut head = Vec::new();
        if (&mut entry).take(4096).read_to_end(&mut head).is_err() {
            continue;
        }
        let Some(format) = signature(&head) else { continue };
        if format.name.ends_with("image") || listed(format.extensions, &extension) {
            continue;
        }
        let mut finding = note("high", format!("the archive holds a {} disguised as \"{name}\"", format.name));
        finding.kind = format.name.into();
        found.push(finding);
        named += 1;
        if named == NAMED {
            break;
        }
    }
}

pub struct Scanned {
    pub read: usize,
    pub found: usize,
    pub too_large: usize,
}

/// Look through every chosen evidence file and write what was found to `hidden.csv`.
pub fn scan(source: &Source, items: &[&Item], out: &Path) -> Result<Scanned> {
    let mut rows = Vec::new();
    let (mut read, mut too_large) = (0, 0);
    for item in items {
        crate::stop::check()?;
        let name = item.path.rsplit('/').next().unwrap_or("");
        // Office lock files and Recycle Bin index records borrow other files' extensions.
        let borrowed = name.starts_with("~$") || (name.starts_with("$I") && item.path.contains("$Recycle.Bin"));
        if item.size == 0 || name.ends_with(".FileSlack") || name == "$I30" || borrowed {
            continue;
        }
        if item.size > MAX_SIZE {
            too_large += 1;
            continue;
        }
        // One unreadable file must not end the scan.
        let Ok(data) = source.read(item) else { continue };
        read += 1;
        let lower = item.path.to_lowercase();
        // Windows names its own shortcuts "report.docx.lnk".
        let own_shortcut = lower.ends_with(".lnk") && lower.contains("/recent/");
        // Browsers name cache entries after the address, whatever the server sent.
        let cache = lower.contains("/inetcache/") || lower.contains("/temporary internet files/") || lower.contains("/cache");
        for mut finding in inspect(name, &data) {
            if cache && finding.reason.ends_with("does not start like one") {
                finding.severity = "low";
            }
            if own_shortcut && finding.reason.starts_with("double extension") {
                continue;
            }
            rows.push(vec![
                ingest::user_of_path(&item.path).unwrap_or_default(),
                item.path.clone(),
                finding.severity.into(),
                finding.reason,
                finding.kind,
                finding.offset.map(|o| o.to_string()).unwrap_or_default(),
                if finding.offset.is_some() { finding.length.to_string() } else { String::new() },
                finding.preview,
            ]);
        }
    }
    // "high" sorts first.
    rows.sort_by_key(|r| (["high", "medium", "low"].iter().position(|s| *s == r[2]), r[1].clone()));
    let columns = ["User", "path", "severity", "finding", "content", "offset", "length", "preview"];
    native::write_csv(&out.join("hidden.csv"), &columns, &rows)?;
    Ok(Scanned { read, found: rows.len(), too_large })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunk(kind: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        let mut crc = flate2::Crc::new();
        crc.update(&out[4..]);
        out.extend_from_slice(&crc.sum().to_be_bytes());
        out
    }

    fn png() -> Vec<u8> {
        let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
        out.extend(chunk(b"IHDR", &[0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]));
        out.extend(chunk(b"IEND", b""));
        out
    }

    fn webp() -> Vec<u8> {
        let mut out = b"RIFF".to_vec();
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(b"WEBPVP8 \0\0\0\0");
        out
    }

    #[test]
    fn a_picture_appended_to_a_picture_is_found() {
        assert!(inspect("a.webp", &webp()).is_empty());
        assert!(inspect("a.png", &png()).is_empty());
        let mut both = webp();
        both.extend(png());
        let found = inspect("a.webp", &both);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!((found[0].severity, found[0].offset, found[0].extension), ("high", Some(20), "png"));
        let mut zipped = png();
        zipped.extend_from_slice(b"PK\x03\x04rest of an archive");
        assert_eq!(inspect("a.png", &zipped)[0].kind, "ZIP archive");
        let mut tail = png();
        tail.extend_from_slice(b"old IEND\xAE\x42\x60\x82");
        assert_eq!(inspect("a.png", &tail)[0].severity, "low");
        let mut text = png();
        text.extend_from_slice(b"the password is under the mat");
        let found = inspect("a.png", &text);
        assert_eq!((found[0].kind.as_str(), found[0].preview.as_str()), ("text", "the password is under the mat"));
    }

    #[test]
    fn cut_and_flipped_files_do_not_crash() {
        let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE2, 0, 6, b'M', b'P', b'F', 0, 0xFF, 0xD9];
        let second = jpeg.clone();
        jpeg.extend(second);
        assert_eq!(inspect("a.jpg", &jpeg)[0].severity, "low");
        let gif = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\0\0\0\x2C\0\0\0\0\x01\0\x01\0\0\x02\x01\x44\0\x3B".to_vec();
        assert!(inspect("a.gif", &gif).is_empty());
        let mut program = vec![0u8; 512];
        program[..2].copy_from_slice(b"MZ");
        program[0x3C] = 64;
        program[64..68].copy_from_slice(b"PE\0\0");
        program[70] = 3;
        for good in [png(), webp(), jpeg, gif, program] {
            for end in 0..good.len() {
                let _ = inspect("a.png", &good[..end]);
                for flip in [0x01, 0x80, 0xFF] {
                    let mut bad = good.clone();
                    bad[end] ^= flip;
                    let _ = inspect("a.png", &bad);
                }
            }
        }
    }

    #[test]
    fn a_disguised_entry_of_an_archive_is_named() {
        let zip_of = |name: &str, body: &[u8]| {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            writer.start_file(name, zip::write::SimpleFileOptions::default()).unwrap();
            std::io::Write::write_all(&mut writer, body).unwrap();
            writer.finish().unwrap().into_inner()
        };
        let inner = zip_of("a.txt", b"x");
        let found = inspect("a.docx", &zip_of("file.xml", &inner));
        assert!(found.iter().any(|f| f.severity == "high" && f.reason.contains("file.xml")), "{found:?}");
        assert!(inspect("a.docx", &zip_of("word/document.xml", b"<w/>")).is_empty());
    }

    #[test]
    fn disguises_are_named() {
        let reasons = |name: &str, data: &[u8]| inspect(name, data).into_iter().map(|f| (f.severity, f.reason)).collect::<Vec<_>>();
        assert_eq!(reasons("photo.jpg", b"PK\x03\x04....")[0].0, "high");
        assert_eq!(reasons("photo.png", b"just words")[0].0, "medium");
        assert_eq!(reasons("invoice.pdf.exe", b"x")[0].0, "high");
        assert_eq!(reasons("a.jpg:secret.txt", b"hi")[0].0, "medium");
        assert!(reasons("a.jpg:Zone.Identifier", b"[ZoneTransfer]").is_empty());
        let mut short = png();
        short[20..24].copy_from_slice(&9u32.to_be_bytes());
        assert!(inspect("a.png", &short).iter().any(|f| f.reason.contains("edited")));
    }
}
