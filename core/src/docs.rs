//! Text, strings and metadata of one file.
use crate::files::Text;
use anyhow::{anyhow, bail, Context, Result};
use lopdf::content::{Content, Operation};
use lopdf::{Dictionary, Document, Encoding, LoadOptions, Object};
use md5::{Digest, Md5};
use quick_xml::events::{BytesStart, Event};
use sha1::Sha1;
use sha2::Sha256;
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufReader, Cursor, Read, Seek};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;
use std::time::{Duration, Instant};
use zip::ZipArchive;

/// Cap of the text and of the strings handed to the viewer.
const MAX_TEXT: usize = 2 << 20;
/// Larger PDFs and pictures are not parsed (they would be held in memory).
const MAX_PARSE: u64 = 200 << 20;
/// One XML part of an Office file, and all parts together, after unpacking.
const MAX_PART: u64 = 32 << 20;
const MAX_PARTS_TOTAL: u64 = 96 << 20;
const MAX_PARTS: usize = 2000;
/// One decompressed PDF stream, and all page contents together.
const MAX_STREAM: usize = 32 << 20;
const MAX_CONTENT: usize = 128 << 20;
const MAX_PAGES: usize = 5000;
/// A file can make every page parse the same large font again; time is the last bound.
const MAX_PDF_TIME: Duration = Duration::from_secs(20);
/// Strings are searched in this much of a file at most.
const MAX_SCAN: u64 = 1 << 30;
const MAX_RUN: usize = 4096;

/// Text inside a document (PDF, Office); None when the format is not one of those.
pub fn document_text(path: &Path) -> Result<Option<String>> {
    let head = head_of(path)?;
    let name = path.file_name().map_or(String::new(), |n| n.to_string_lossy().to_lowercase());
    guard(|| {
        if is_pdf(&head, &name) {
            pdf_text(&read_whole(path)?).map(Some)
        } else if head.starts_with(b"PK\x03\x04") {
            office_text(BufReader::new(File::open(path)?), &name)
        } else {
            Ok(None)
        }
    })
}

/// The same for a file already in memory; `name` is its file name.
pub(crate) fn text_of_bytes(data: &[u8], name: &str) -> Result<Option<String>> {
    let head = &data[..data.len().min(1024)];
    let name = name.to_lowercase();
    guard(|| {
        if is_pdf(head, &name) {
            pdf_text(data).map(Some)
        } else if head.starts_with(b"PK\x03\x04") {
            office_text(Cursor::new(data), &name)
        } else {
            Ok(None)
        }
    })
}

/// Name and value pairs: hashes, picture and document properties.
pub fn metadata(path: &Path) -> Result<Vec<(String, String)>> {
    let mut out = hashes(path)?;
    let head = head_of(path)?;
    let size = std::fs::metadata(path)?.len();
    let name = path.file_name().map_or(String::new(), |n| n.to_string_lossy().to_lowercase());
    // Each part stands alone: a broken one adds a line and nothing else is lost.
    #[allow(clippy::type_complexity)] // the callback is spelled out where it is used
    let mut part = |label: &str, work: &dyn Fn(&mut Vec<(String, String)>) -> Result<()>| {
        let mut found = Vec::new();
        let result = guard(|| work(&mut found));
        out.append(&mut found);
        if let Err(e) = result {
            add(&mut out, label, &format!("cannot be read: {e:#}"));
        }
    };
    if head.starts_with(b"MZ") {
        part("Signature", &|found| {
            let checked = crate::signature::check(path);
            add(found, "Signature", checked.status);
            if !checked.signer.is_empty() {
                add(found, "Signed by", &checked.signer);
            }
            Ok(())
        });
    }
    if is_picture(&head) {
        part("Image", &|found| {
            let dim = imagesize::size(path)?;
            add(found, "Dimensions", &format!("{} x {}", dim.width, dim.height));
            Ok(())
        });
        if size <= MAX_PARSE {
            part("EXIF", &|found| exif_fields(path, found));
        }
    }
    if is_pdf(&head, &name) {
        if size <= MAX_PARSE {
            part("PDF", &|found| pdf_fields(&read_whole(path)?, found));
        } else {
            add(&mut out, "PDF", "too large to read the properties");
        }
    } else if head.starts_with(b"PK\x03\x04") {
        part("Document properties", &|found| office_fields(BufReader::new(File::open(path)?), found));
    }
    Ok(out)
}

/// Readable runs of characters (ASCII and UTF-16) in any file.
pub fn strings(path: &Path) -> Result<Text> {
    let mut file = File::open(path)?;
    let mut buffer = vec![0u8; 1 << 16];
    let mut found = Runs { text: String::new(), full: false };
    let mut ascii = String::new();
    // UTF-16 runs that start at even and at odd offsets.
    let mut wide = [String::new(), String::new()];
    let mut previous = None;
    let mut offset = 0u64;
    let mut scanned_all = false;
    while !found.full && offset < MAX_SCAN {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            scanned_all = true;
            break;
        }
        for &byte in &buffer[..read] {
            match printable(u16::from(byte)).filter(|_| byte < 0x80) {
                Some(c) => found.grow(&mut ascii, c),
                None => found.end(&mut ascii),
            }
            if let Some(low) = previous {
                let run = &mut wide[((offset - 1) % 2) as usize];
                match printable(u16::from_le_bytes([low, byte])) {
                    Some(c) => found.grow(run, c),
                    None => found.end(run),
                }
            }
            previous = Some(byte);
            offset += 1;
        }
    }
    for run in [&mut ascii].into_iter().chain(wide.iter_mut()) {
        found.end(run);
    }
    Ok(Text { truncated: found.full || !scanned_all, text: found.text })
}

/// ASCII, and for UTF-16 also the Latin, Greek and Cyrillic letters.
fn printable(unit: u16) -> Option<char> {
    matches!(unit, 0x09 | 0x20..=0x7E | 0xA0..=0x4FF).then(|| char::from_u32(u32::from(unit))).flatten()
}

struct Runs {
    text: String,
    full: bool,
}

impl Runs {
    fn grow(&mut self, run: &mut String, c: char) {
        run.push(c);
        if run.len() >= MAX_RUN {
            self.end(run);
        }
    }

    fn end(&mut self, run: &mut String) {
        if !self.full && run.len() >= 4 && run.chars().nth(3).is_some() {
            if self.text.len() + run.len() < MAX_TEXT {
                self.text.push_str(run);
                self.text.push('\n');
            } else {
                self.full = true;
            }
        }
        run.clear();
    }
}

/// The parsers are third-party code; a damaged file must not end the program.
fn guard<T>(work: impl FnOnce() -> Result<T>) -> Result<T> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or_else(|_| Err(anyhow!("the file is damaged")))
}

fn head_of(path: &Path) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    File::open(path)?.take(1024).read_to_end(&mut head)?;
    Ok(head)
}

fn read_whole(path: &Path) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    File::open(path)?.take(MAX_PARSE + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_PARSE {
        bail!("the file is larger than {} MB", MAX_PARSE >> 20);
    }
    Ok(data)
}

/// A PDF starts with its mark; readers also accept some rubbish before it.
fn is_pdf(head: &[u8], name: &str) -> bool {
    head.starts_with(b"%PDF-") || (name.ends_with(".pdf") && head.windows(5).any(|w| w == b"%PDF-"))
}

fn is_picture(head: &[u8]) -> bool {
    let riff = head.starts_with(b"RIFF") && head.get(8..12) == Some(b"WEBP");
    let heif = head.get(4..8) == Some(b"ftyp") && matches!(head.get(8..12), Some(b"heic" | b"heix" | b"mif1" | b"avif"));
    riff || heif
        || [&b"\xFF\xD8\xFF"[..], b"\x89PNG\r\n\x1A\n", b"GIF87a", b"GIF89a", b"BM", b"II*\0", b"MM\0*", b"\0\0\x01\0"]
            .iter()
            .any(|magic| head.starts_with(magic))
}

fn add(out: &mut Vec<(String, String)>, name: &str, value: &str) {
    let value: String = value.trim_matches(|c: char| c.is_whitespace() || c == '\0').chars().take(1000).collect();
    if !value.is_empty() {
        out.push((name.to_string(), value));
    }
}

fn hashes(path: &Path) -> Result<Vec<(String, String)>> {
    let mut file = File::open(path)?;
    let (mut md5, mut sha1, mut sha256) = (Md5::new(), Sha1::new(), Sha256::new());
    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        md5.update(&buffer[..read]);
        sha1.update(&buffer[..read]);
        sha256.update(&buffer[..read]);
    }
    Ok(vec![
        ("MD5".into(), format!("{:x}", md5.finalize())),
        ("SHA-1".into(), format!("{:x}", sha1.finalize())),
        ("SHA-256".into(), format!("{:x}", sha256.finalize())),
    ])
}

fn exif_fields(path: &Path, out: &mut Vec<(String, String)>) -> Result<()> {
    let mut reader = exif::Reader::new();
    reader.continue_on_error(true);
    let data = match reader
        .read_from_container(&mut BufReader::new(File::open(path)?))
        .or_else(|e| e.distill_partial_result(|_| ()))
    {
        Ok(data) => data,
        // Most pictures simply carry none.
        Err(exif::Error::NotFound(_) | exif::Error::NotSupported(_) | exif::Error::InvalidFormat(_)) => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    if let (Some(lat), Some(lon)) = (
        degrees(&data, exif::Tag::GPSLatitude, exif::Tag::GPSLatitudeRef, "S"),
        degrees(&data, exif::Tag::GPSLongitude, exif::Tag::GPSLongitudeRef, "W"),
    ) {
        add(out, "GPS position", &format!("{lat:.6}, {lon:.6}"));
    }
    // IFD 0 is the picture itself; the others describe the thumbnail.
    for field in data.fields().filter(|f| f.ifd_num == exif::In::PRIMARY && f.tag != exif::Tag::MakerNote).take(200) {
        add(out, &format!("EXIF {}", field.tag), &field.display_value().with_unit(&data).to_string());
    }
    Ok(())
}

fn degrees(data: &exif::Exif, value: exif::Tag, side: exif::Tag, negative: &str) -> Option<f64> {
    let exif::Value::Rational(parts) = &data.get_field(value, exif::In::PRIMARY)?.value else { return None };
    let number = parts.iter().take(3).zip([1.0, 60.0, 3600.0]).map(|(r, per)| r.to_f64() / per).sum::<f64>();
    let side = data.get_field(side, exif::In::PRIMARY)?.display_value().to_string();
    number.is_finite().then_some(if side.contains(negative) { -number } else { number })
}

fn load_pdf(data: &[u8]) -> Result<Document> {
    let options = LoadOptions::with_max_decompressed_size(MAX_STREAM);
    Document::load_mem_with_options(data, options).context("the PDF cannot be read")
}

fn pdf_fields(data: &[u8], out: &mut Vec<(String, String)>) -> Result<()> {
    let doc = load_pdf(data)?;
    if doc.is_encrypted() {
        add(out, "PDF", "encrypted: a password is needed");
        return Ok(());
    }
    add(out, "PDF version", &doc.version);
    add(out, "Pages", &doc.page_iter().take(100_000).count().to_string());
    let info = doc.trailer.get(b"Info").and_then(|o| doc.dereference(o)).and_then(|(_, o)| o.as_dict());
    let Ok(info) = info else { return Ok(()) };
    for (key, label) in [
        ("Title", "Title"),
        ("Author", "Author"),
        ("Subject", "Subject"),
        ("Keywords", "Keywords"),
        ("Creator", "Creator"),
        ("Producer", "Producer"),
        ("CreationDate", "Created"),
        ("ModDate", "Modified"),
    ] {
        let Ok((_, value)) = info.get(key.as_bytes()).and_then(|o| doc.dereference(o)) else { continue };
        let Ok(text) = lopdf::decode_text_string(value) else { continue };
        add(out, label, &pdf_date(&text).unwrap_or(text));
    }
    Ok(())
}

/// "D:20200415041230+04'00'" -> "2020-04-15 04:12:30 +04:00"
fn pdf_date(text: &str) -> Option<String> {
    let rest = text.strip_prefix("D:")?;
    let digits = rest.get(..14).filter(|d| d.bytes().all(|b| b.is_ascii_digit()))?;
    let zone: String = rest[14..].chars().filter(|c| *c != '\'').collect();
    let zone = match zone.as_bytes() {
        [b'Z', ..] => " UTC".to_string(),
        [b'+' | b'-', ..] if zone.len() == 5 && zone.is_ascii() => format!(" {}:{}", &zone[..3], &zone[3..]),
        _ => String::new(),
    };
    let d = |a: usize, b: usize| &digits[a..b];
    Some(format!("{}-{}-{} {}:{}:{}{zone}", d(0, 4), d(4, 6), d(6, 8), d(8, 10), d(10, 12), d(12, 14)))
}

/// Text collected so far, never longer than MAX_TEXT.
#[derive(Default)]
struct Out {
    text: String,
    full: bool,
}

impl Out {
    fn push(&mut self, part: &str) {
        if self.full {
            return;
        }
        let room = MAX_TEXT - self.text.len();
        if part.len() <= room {
            self.text.push_str(part);
        } else {
            let mut end = room;
            while !part.is_char_boundary(end) {
                end -= 1;
            }
            self.text.push_str(&part[..end]);
            self.full = true;
        }
    }

    /// A break, unless there is one already.
    fn gap(&mut self, kind: char) {
        if kind == '\n' && self.text.ends_with([' ', '\t']) {
            self.text.pop();
        }
        if !self.text.is_empty() && !self.text.ends_with(char::is_whitespace) {
            self.push(if kind == '\n' { "\n" } else if kind == '\t' { "\t" } else { " " });
        }
    }

    fn finish(mut self) -> String {
        if self.full {
            self.text.push_str("\n[text cut off here]");
        }
        self.text
    }
}

struct Pdf<'a> {
    doc: &'a Document,
    out: Out,
    /// Bytes of page content still allowed to be unpacked.
    content_left: usize,
    /// Forms still allowed to be entered; a file can make them call each other.
    forms_left: usize,
    deadline: Instant,
}

/// The entry `name` of the group ("Font", "XObject") in the nearest resources that have it.
fn resource<'a>(doc: &'a Document, resources: &[&'a Dictionary], group: &[u8], name: &[u8]) -> Option<&'a Object> {
    resources.iter().find_map(|dict| {
        let group = doc.dereference(dict.get(group).ok()?).ok()?.1.as_dict().ok()?;
        Some(doc.dereference(group.get(name).ok()?).ok()?.1)
    })
}

impl<'a> Pdf<'a> {
    fn run(&mut self, content: &[u8], resources: &[&'a Dictionary], depth: usize) {
        let Ok(Content { operations }) = Content::decode(content) else { return };
        let doc = self.doc;
        let mut fonts: BTreeMap<Vec<u8>, Option<Encoding<'a>>> = BTreeMap::new();
        let mut font: Vec<u8> = Vec::new();
        let mut line = 0.0;
        for Operation { operator, operands } in &operations {
            if self.out.full {
                return;
            }
            let number = |at: usize| operands.get(at).and_then(|o| o.as_float().ok()).unwrap_or(0.0);
            let shown = match operator.as_str() {
                "Tf" => {
                    if let Some(Ok(name)) = operands.first().map(Object::as_name) {
                        font = name.to_vec();
                        fonts.entry(font.clone()).or_insert_with(|| {
                            let dict = resource(doc, resources, b"Font", name)?.as_dict().ok()?;
                            dict.get_font_encoding_with_limit(doc, MAX_STREAM).ok()
                        });
                    }
                    continue;
                }
                "Td" | "TD" => {
                    self.out.gap(if number(1) == 0.0 { ' ' } else { '\n' });
                    line += number(1);
                    continue;
                }
                "Tm" => {
                    self.out.gap(if number(5) == line { ' ' } else { '\n' });
                    line = number(5);
                    continue;
                }
                "T*" | "ET" => {
                    self.out.gap('\n');
                    continue;
                }
                "Do" => {
                    if let Some(Ok(name)) = operands.first().map(Object::as_name) {
                        self.form(name, resources, depth);
                    }
                    continue;
                }
                "Tj" | "TJ" => operands.first(),
                "'" => {
                    self.out.gap('\n');
                    operands.first()
                }
                "\"" => {
                    self.out.gap('\n');
                    operands.get(2)
                }
                _ => continue,
            };
            let Some(Some(encoding)) = fonts.get(&font) else { continue };
            let pieces = match shown {
                Some(Object::Array(pieces)) => pieces.as_slice(),
                Some(single) => std::slice::from_ref(single),
                None => continue,
            };
            for piece in pieces {
                match piece {
                    Object::String(bytes, _) => {
                        if let Ok(text) = encoding.bytes_to_string(bytes) {
                            self.out.push(&text.replace('\0', ""));
                        }
                    }
                    // A large backward step between two strings is how a space is often drawn.
                    other => {
                        if other.as_float().is_ok_and(|step| step < -120.0) {
                            self.out.gap(' ');
                        }
                    }
                }
            }
        }
    }

    /// Text can sit in a form that the page only places.
    fn form(&mut self, name: &[u8], resources: &[&'a Dictionary], depth: usize) {
        let doc = self.doc;
        let Some(Ok(stream)) = resource(doc, resources, b"XObject", name).map(Object::as_stream) else { return };
        let is_form = stream.dict.get(b"Subtype").and_then(Object::as_name).is_ok_and(|s| s == b"Form");
        if !is_form || depth >= 4 || self.forms_left == 0 || Instant::now() > self.deadline {
            return;
        }
        self.forms_left -= 1;
        let Ok(content) = stream.get_plain_content_with_limit(self.content_left.min(MAX_STREAM)) else { return };
        self.content_left = self.content_left.saturating_sub(content.len());
        let own = stream.dict.get(b"Resources").and_then(|o| doc.dereference(o)).and_then(|(_, o)| o.as_dict());
        let mut inner = resources.to_vec();
        if let Ok(own) = own {
            inner.insert(0, own);
        }
        inner.truncate(8);
        self.run(&content, &inner, depth + 1);
    }
}

fn pdf_text(data: &[u8]) -> Result<String> {
    let doc = load_pdf(data)?;
    if doc.is_encrypted() {
        bail!("the PDF is encrypted: a password is needed");
    }
    let deadline = Instant::now() + MAX_PDF_TIME;
    let mut pdf = Pdf { doc: &doc, out: Out::default(), content_left: MAX_CONTENT, forms_left: 5000, deadline };
    let mut pages = 0;
    for page in doc.page_iter().take(MAX_PAGES + 1) {
        pages += 1;
        if pages > MAX_PAGES || pdf.out.full || pdf.content_left == 0 || Instant::now() > deadline {
            pdf.out.full = true;
            break;
        }
        let Ok(content) = doc.get_page_content_with_limit(page, pdf.content_left.min(MAX_STREAM)) else { continue };
        pdf.content_left = pdf.content_left.saturating_sub(content.len());
        let mut resources = Vec::new();
        if let Ok((own, inherited)) = doc.get_page_resources(page) {
            resources.extend(own);
            resources.extend(inherited.iter().filter_map(|id| doc.get_dictionary(*id).ok()));
        }
        pdf.run(&content, &resources, 0);
        pdf.out.gap('\n');
    }
    if pages == 0 {
        bail!("the PDF is damaged: no page can be found");
    }
    Ok(pdf.out.finish())
}

/// An Office file opened as the ZIP it is, with a budget for what gets unpacked.
struct Office<R: Read + Seek> {
    zip: ZipArchive<R>,
    left: u64,
    /// A part was not read to its end.
    cut: bool,
}

impl<R: Read + Seek> Office<R> {
    fn new(from: R) -> Result<Office<R>> {
        Ok(Office { zip: ZipArchive::new(from).context("the file is damaged")?, left: MAX_PARTS_TOTAL, cut: false })
    }

    fn has(&self, name: &str) -> bool {
        self.zip.index_for_name(name).is_some()
    }

    /// The XML of one part; None when it is absent. A damaged part gives what could be read.
    fn part(&mut self, name: &str) -> Result<Option<String>> {
        let Some(index) = self.zip.index_for_name(name) else { return Ok(None) };
        if self.zip.by_index_data(index)?.encrypted() {
            bail!("the document is password protected");
        }
        let limit = self.left.min(MAX_PART);
        let mut data = Vec::new();
        let read = self.zip.by_index(index)?.take(limit).read_to_end(&mut data);
        if data.is_empty() {
            read?;
        }
        self.left -= data.len() as u64;
        self.cut |= data.len() as u64 == limit;
        Ok(Some(String::from_utf8_lossy(&data).into_owned()))
    }

    /// Parts named "<prefix><number>.xml", in number order.
    fn numbered(&self, prefix: &str) -> Vec<String> {
        let mut found: Vec<(u32, String)> = self
            .zip
            .file_names()
            .filter_map(Result::ok)
            .filter_map(|name| {
                let number = name.strip_prefix(prefix)?.strip_suffix(".xml")?;
                let number = if number.is_empty() { 0 } else { number.parse().ok()? };
                Some((number, name.to_string()))
            })
            .take(MAX_PARTS)
            .collect();
        found.sort();
        found.into_iter().map(|(_, name)| name).collect()
    }
}

enum Node<'a> {
    Open(&'a str, &'a BytesStart<'a>),
    Close(&'a str),
    Text(&'a str),
}

/// Walk an XML part by local names. Stops quietly where the XML is broken.
fn walk(xml: &str, mut on: impl FnMut(Node)) {
    let mut reader = quick_xml::Reader::from_str(xml);
    let config = reader.config_mut();
    config.expand_empty_elements = true;
    config.check_end_names = false;
    config.allow_unmatched_ends = true;
    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => on(Node::Open(e.name().local_name().into_inner(), &e)),
            Ok(Event::End(e)) => on(Node::Close(e.name().local_name().into_inner())),
            Ok(Event::Text(e)) => on(Node::Text(&e.xml10_content())),
            Ok(Event::CData(e)) => on(Node::Text(&e)),
            Ok(Event::GeneralRef(e)) => match e.resolve_char_ref() {
                Ok(Some(c)) => on(Node::Text(c.encode_utf8(&mut [0; 4]))),
                _ => {
                    if let Some(text) = quick_xml::escape::resolve_predefined_entity(&e) {
                        on(Node::Text(text));
                    }
                }
            },
            Ok(Event::Eof) | Err(_) => break,
            Ok(_) => {}
        }
    }
}

fn attribute(element: &BytesStart, name: &str) -> Option<String> {
    // The duplicate check is quadratic, so it stays off for hostile input.
    let found = element.attributes().with_checks(false).flatten().find(|a| a.key.local_name().into_inner() == name)?;
    Some(quick_xml::escape::unescape(&found.value).map_or_else(|_| found.value.to_string(), |v| v.into_owned()))
}

/// Word and PowerPoint: text in <t> runs, one line per paragraph.
fn runs(xml: &str, out: &mut Out) {
    let mut inside = false;
    walk(xml, |node| match node {
        Node::Open("t" | "delText" | "text", _) => inside = true,
        // A tab with attributes is a tab stop setting, not a tab in the text.
        Node::Open("tab", e) if e.attributes_raw().trim_matches([' ', '/']).is_empty() => out.push("\t"),
        Node::Open("br" | "cr", _) => out.push("\n"),
        Node::Close("t" | "delText" | "text") => inside = false,
        Node::Close("p") => out.gap('\n'),
        Node::Text(text) if inside => out.push(text),
        _ => {}
    });
    out.gap('\n');
}

/// The shared string table of a workbook.
fn shared_strings(xml: &str) -> Vec<String> {
    let (mut all, mut current, mut inside, mut phonetic) = (Vec::new(), String::new(), false, false);
    walk(xml, |node| match node {
        Node::Open("t", _) => inside = !phonetic,
        Node::Open("rPh", _) => phonetic = true,
        Node::Close("t") => inside = false,
        Node::Close("rPh") => phonetic = false,
        Node::Close("si") => all.push(std::mem::take(&mut current)),
        Node::Text(text) if inside => current.push_str(text),
        _ => {}
    });
    all
}

/// One line per row, cells separated by tabs.
fn sheet(xml: &str, shared: &[String], out: &mut Out) {
    let (mut kind, mut value, mut inside, mut cells) = (String::new(), String::new(), false, 0);
    walk(xml, |node| match node {
        Node::Open("c", e) => kind = attribute(e, "t").unwrap_or_default(),
        Node::Open("v" | "t", _) => inside = true,
        Node::Close("v" | "t") => inside = false,
        Node::Text(text) if inside => value.push_str(text),
        Node::Close("c") => {
            let text = if kind == "s" {
                value.trim().parse::<usize>().ok().and_then(|i| shared.get(i)).map_or("", String::as_str)
            } else {
                value.as_str()
            };
            if !text.is_empty() {
                if cells > 0 {
                    out.push("\t");
                }
                out.push(text);
                cells += 1;
            }
            value.clear();
        }
        Node::Close("row") if cells > 0 => {
            out.push("\n");
            cells = 0;
        }
        _ => {}
    });
}

/// OpenDocument text, spreadsheet and presentation share one content.xml.
fn open_document(xml: &str, out: &mut Out) {
    let (mut body, mut cell) = (false, 0u32);
    walk(xml, |node| match node {
        Node::Open("body", _) => body = true,
        Node::Open("table-cell", _) => cell = cell.saturating_add(1),
        Node::Open("table", e) => {
            if let Some(name) = attribute(e, "name") {
                out.gap('\n');
                out.push(&name);
                out.push("\n");
            }
        }
        Node::Open("tab", _) if body => out.push("\t"),
        Node::Open("s", _) if body => out.push(" "),
        Node::Open("line-break", _) if body => out.push("\n"),
        Node::Close("p" | "h") => out.gap(if cell > 0 { ' ' } else { '\n' }),
        Node::Close("table-cell") => {
            cell = cell.saturating_sub(1);
            if out.text.ends_with(' ') {
                out.text.pop();
            }
            out.gap('\t');
        }
        Node::Close("table-row") => {
            if out.text.ends_with('\t') {
                out.text.pop();
            }
            out.gap('\n');
        }
        Node::Text(text) if body => out.push(text),
        _ => {}
    });
}

fn is_open_document<R: Read + Seek>(office: &mut Office<R>) -> Result<bool> {
    Ok(office.part("mimetype")?.is_some_and(|m| m.starts_with("application/vnd.oasis.opendocument")))
}

fn office_text(from: impl Read + Seek, name: &str) -> Result<Option<String>> {
    let mut office = match Office::new(from) {
        Ok(office) => office,
        // A damaged ZIP is only worth an error when it claims to be a document.
        Err(e) => {
            let claims = [".docx", ".docm", ".xlsx", ".xlsm", ".pptx", ".pptm", ".odt", ".ods", ".odp"];
            return if claims.iter().any(|x| name.ends_with(x)) { Err(e) } else { Ok(None) };
        }
    };
    let mut out = Out::default();
    if office.has("word/document.xml") {
        let mut parts = vec!["word/document.xml".to_string()];
        for prefix in ["word/header", "word/footer", "word/footnotes", "word/endnotes", "word/comments"] {
            parts.extend(office.numbered(prefix));
        }
        for part in parts {
            if let Some(xml) = office.part(&part)? {
                runs(&xml, &mut out);
            }
        }
    } else if office.has("xl/workbook.xml") {
        let shared = office.part("xl/sharedStrings.xml")?.map_or(Vec::new(), |xml| shared_strings(&xml));
        let mut names = Vec::new();
        if let Some(xml) = office.part("xl/workbook.xml")? {
            walk(&xml, |node| {
                if let Node::Open("sheet", e) = node {
                    names.extend(attribute(e, "name"));
                }
            });
        }
        if !names.is_empty() {
            out.push(&format!("Sheets: {}\n", names.join(", ")));
        }
        for part in office.numbered("xl/worksheets/sheet") {
            if let Some(xml) = office.part(&part)? {
                sheet(&xml, &shared, &mut out);
            }
        }
        for part in office.numbered("xl/comments") {
            if let Some(xml) = office.part(&part)? {
                runs(&xml, &mut out);
            }
        }
    } else if office.has("ppt/presentation.xml") {
        for prefix in ["ppt/slides/slide", "ppt/notesSlides/notesSlide", "ppt/comments/comment"] {
            for part in office.numbered(prefix) {
                if let Some(xml) = office.part(&part)? {
                    runs(&xml, &mut out);
                }
            }
        }
    } else if is_open_document(&mut office)? {
        match office.part("content.xml")? {
            Some(xml) => open_document(&xml, &mut out),
            None => bail!("the document is damaged: it has no content"),
        }
    } else {
        return Ok(None);
    }
    out.full |= office.cut;
    Ok(Some(out.finish()))
}

/// The properties Office and OpenDocument files keep about themselves.
fn office_fields(from: impl Read + Seek, out: &mut Vec<(String, String)>) -> Result<()> {
    // Any other ZIP has nothing to show here.
    let Ok(mut office) = Office::new(from) else { return Ok(()) };
    let ooxml: &[(&str, &str)] = &[
        ("title", "Title"),
        ("subject", "Subject"),
        ("creator", "Author"),
        ("keywords", "Keywords"),
        ("description", "Description"),
        ("lastModifiedBy", "Last modified by"),
        ("revision", "Revision"),
        ("created", "Created"),
        ("modified", "Modified"),
        ("lastPrinted", "Last printed"),
    ];
    let app: &[(&str, &str)] = &[
        ("Application", "Application"),
        ("AppVersion", "Application version"),
        ("Company", "Company"),
        ("Manager", "Manager"),
        ("Template", "Template"),
        ("TotalTime", "Editing minutes"),
        ("Pages", "Pages"),
        ("Words", "Words"),
        ("Slides", "Slides"),
    ];
    let open: &[(&str, &str)] = &[
        ("title", "Title"),
        ("subject", "Subject"),
        ("initial-creator", "Author"),
        ("creator", "Last modified by"),
        ("creation-date", "Created"),
        ("date", "Modified"),
        ("print-date", "Last printed"),
        ("printed-by", "Printed by"),
        ("editing-cycles", "Revision"),
        ("generator", "Application"),
    ];
    let mut parts = vec![("docProps/core.xml", ooxml), ("docProps/app.xml", app)];
    if is_open_document(&mut office)? {
        parts.push(("meta.xml", open));
    }
    for (part, wanted) in parts {
        let Some(xml) = office.part(part)? else { continue };
        let (mut label, mut value) = (None, String::new());
        walk(&xml, |node| match node {
            Node::Open(name, _) => {
                label = wanted.iter().find(|w| w.0 == name).map(|w| w.1);
                value.clear();
            }
            Node::Text(text) if label.is_some() && value.len() < 4000 => value.push_str(text),
            Node::Close(_) => {
                if let Some(label) = label.take() {
                    add(out, label, &value);
                }
            }
            _ => {}
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use lopdf::{dictionary, Stream};
    use std::io::Write;
    use std::path::PathBuf;
    use zip::write::{SimpleFileOptions, ZipWriter};

    fn file(name: &str, data: &[u8]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ah-docs-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        std::fs::write(&path, data).unwrap();
        path
    }

    fn zipped(parts: &[(&str, &str)]) -> Vec<u8> {
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, body) in parts {
            zip.start_file(*name, SimpleFileOptions::default()).unwrap();
            zip.write_all(body.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn value<'a>(list: &'a [(String, String)], name: &str) -> Option<&'a str> {
        list.iter().find(|(n, _)| n == name).map(|(_, v)| v.as_str())
    }

    /// One page with a line of its own and a line inside a form that places itself again.
    fn pdf() -> Vec<u8> {
        let mut doc = Document::with_version("1.5");
        let pages = doc.new_object_id();
        let font = doc.add_object(dictionary! { "Type" => "Font", "Subtype" => "Type1", "BaseFont" => "Courier" });
        let form = doc.new_object_id();
        let resources = dictionary! { "Font" => dictionary! { "F1" => font }, "XObject" => dictionary! { "X" => form } };
        let inner = b"BT /F1 12 Tf 0 0 Td (inside form) Tj ET /X Do".to_vec();
        let dict = dictionary! { "Type" => "XObject", "Subtype" => "Form", "Resources" => resources.clone() };
        doc.objects.insert(form, Object::Stream(Stream::new(dict, inner)));
        let body = b"BT /F1 12 Tf 10 700 Td [(Hello) -300 (world)] TJ 0 -20 Td (second line) Tj ET /X Do".to_vec();
        let body = doc.add_object(Stream::new(dictionary! {}, body));
        let page = doc.add_object(dictionary! { "Type" => "Page", "Parent" => pages, "Contents" => body });
        let tree = dictionary! { "Type" => "Pages", "Kids" => vec![page.into()], "Count" => 1, "Resources" => resources };
        doc.objects.insert(pages, Object::Dictionary(tree));
        let catalog = doc.add_object(dictionary! { "Type" => "Catalog", "Pages" => pages });
        let info = doc.add_object(dictionary! {
            "Title" => Object::string_literal("A made up title"),
            "CreationDate" => Object::string_literal("D:20010203040506+04'00'"),
        });
        doc.trailer.set("Root", catalog);
        doc.trailer.set("Info", info);
        let mut data = Vec::new();
        doc.save_to(&mut data).unwrap();
        data
    }

    #[test]
    fn pdf_text_and_properties() {
        let path = file("a.pdf", &pdf());
        let text = document_text(&path).unwrap().unwrap();
        assert!(text.starts_with("Hello world\nsecond line\ninside form\n"), "{text:?}");
        assert!(text.len() < 200);
        let found = metadata(&path).unwrap();
        assert_eq!(value(&found, "Pages"), Some("1"));
        assert_eq!(value(&found, "Title"), Some("A made up title"));
        assert_eq!(value(&found, "Created"), Some("2001-02-03 04:05:06 +04:00"));
    }

    #[test]
    fn docx_text_and_properties() {
        let data = zipped(&[
            ("word/document.xml", "<w:document><w:body><w:p><w:r><w:t>one &amp; </w:t></w:r><w:r><w:t>two&#33;</w:t></w:r></w:p><w:p><w:r><w:t>three</w:t></w:r></w:p></w:body></w:document>"),
            ("word/footer1.xml", "<w:ftr><w:p><w:r><w:t>footer</w:t></w:r></w:p></w:ftr>"),
            ("docProps/core.xml", "<cp:coreProperties><dc:creator>Writer A</dc:creator><cp:lastModifiedBy>Writer B</cp:lastModifiedBy><dcterms:created>2001-02-03T04:05:06Z</dcterms:created></cp:coreProperties>"),
            ("docProps/app.xml", "<Properties><Application>Some Editor</Application><Company/></Properties>"),
        ]);
        // Found by content: the name says nothing.
        let path = file("renamed.bin", &data);
        assert_eq!(document_text(&path).unwrap().unwrap(), "one & two!\nthree\nfooter\n");
        let found = metadata(&path).unwrap();
        assert_eq!(value(&found, "Author"), Some("Writer A"));
        assert_eq!(value(&found, "Last modified by"), Some("Writer B"));
        assert_eq!(value(&found, "Application"), Some("Some Editor"));
        assert_eq!(value(&found, "Company"), None);
        assert_eq!(text_of_bytes(&data, "renamed.bin").unwrap(), document_text(&path).unwrap());
    }

    #[test]
    fn sheets_slides_and_open_documents() {
        let sheet = zipped(&[
            ("xl/workbook.xml", "<workbook><sheets><sheet name=\"Plan\" sheetId=\"1\"/></sheets></workbook>"),
            ("xl/sharedStrings.xml", "<sst><si><t>name</t></si><si><r><t>to</t></r><r><t>tal</t></r></si></sst>"),
            ("xl/worksheets/sheet1.xml", "<worksheet><sheetData><row><c t=\"s\"><v>0</v></c><c t=\"s\"><v>1</v></c></row><row><c t=\"inlineStr\"><is><t>x</t></is></c><c><v>42</v></c></row></sheetData></worksheet>"),
        ]);
        assert_eq!(text_of_bytes(&sheet, "a.xlsx").unwrap().unwrap(), "Sheets: Plan\nname\ttotal\nx\t42\n");
        let slides = zipped(&[
            ("ppt/presentation.xml", "<p/>"),
            ("ppt/slides/slide10.xml", "<s><a:p><a:r><a:t>last</a:t></a:r></a:p></s>"),
            ("ppt/slides/slide2.xml", "<s><a:p><a:r><a:t>first</a:t></a:r></a:p></s>"),
        ]);
        assert_eq!(text_of_bytes(&slides, "a.pptx").unwrap().unwrap(), "first\nlast\n");
        let open = zipped(&[
            ("mimetype", "application/vnd.oasis.opendocument.text"),
            ("content.xml", "<office:document-content><office:body><text:h>Head</text:h><text:p>a<text:s/>b</text:p></office:body></office:document-content>"),
            ("meta.xml", "<m><office:meta><meta:initial-creator>Writer C</meta:initial-creator></office:meta></m>"),
        ]);
        let path = file("a.odt", &open);
        assert_eq!(document_text(&path).unwrap().unwrap(), "Head\na b\n");
        assert_eq!(value(&metadata(&path).unwrap(), "Author"), Some("Writer C"));
    }

    #[test]
    fn other_and_damaged_files() {
        assert_eq!(document_text(&file("a.txt", b"plain words")).unwrap(), None);
        assert_eq!(document_text(&file("a.zip", &zipped(&[("a.txt", "x")]))).unwrap(), None);
        assert!(document_text(&file("cut.docx", b"PK\x03\x04 cut")).is_err());
        let path = file("broken.pdf", b"%PDF-1.7\n1 0 obj << [ ( garbage");
        assert!(document_text(&path).is_err());
        let found = metadata(&path).unwrap();
        assert!(value(&found, "PDF").unwrap().starts_with("cannot be read"));
        assert_eq!(value(&found, "SHA-256").unwrap().len(), 64);
        // Every cut of a good file must end in an answer, not a crash.
        let good = pdf();
        for end in (0..good.len()).step_by(37) {
            let _ = text_of_bytes(&good[..end], "a.pdf");
        }
    }

    #[test]
    fn hashes_and_picture_size() {
        let found = metadata(&file("abc", b"abc")).unwrap();
        assert_eq!(value(&found, "MD5"), Some("900150983cd24fb0d6963f7d28e17f72"));
        assert_eq!(value(&found, "SHA-1"), Some("a9993e364706816aba3e25717850c26c9cd0d89d"));
        assert_eq!(found.len(), 3);
        let mut png = b"\x89PNG\r\n\x1A\n\0\0\0\x0DIHDR".to_vec();
        png.extend([0, 0, 0, 3, 0, 0, 0, 2, 8, 2, 0, 0, 0, 0, 0, 0, 0]);
        let found = metadata(&file("a.png", &png)).unwrap();
        assert_eq!(value(&found, "Dimensions"), Some("3 x 2"));
        let found = metadata(&file("cut.jpg", b"\xFF\xD8\xFF\xE1\xFF")).unwrap();
        assert!(value(&found, "MD5").is_some());
    }

    #[test]
    fn camera_and_position_from_exif() {
        use exif::{experimental::Writer, Field, In, Rational, Tag, Value};
        let rationals = |n: [u32; 3]| Value::Rational(n.iter().map(|&num| Rational { num, denom: 1 }).collect());
        let fields = [
            Field { tag: Tag::Model, ifd_num: In::PRIMARY, value: Value::Ascii(vec![b"Test camera".to_vec()]) },
            Field { tag: Tag::GPSLatitude, ifd_num: In::PRIMARY, value: rationals([10, 30, 0]) },
            Field { tag: Tag::GPSLatitudeRef, ifd_num: In::PRIMARY, value: Value::Ascii(vec![b"S".to_vec()]) },
            Field { tag: Tag::GPSLongitude, ifd_num: In::PRIMARY, value: rationals([20, 0, 36]) },
            Field { tag: Tag::GPSLongitudeRef, ifd_num: In::PRIMARY, value: Value::Ascii(vec![b"E".to_vec()]) },
        ];
        let mut writer = Writer::new();
        fields.iter().for_each(|f| writer.push_field(f));
        let mut tiff = Cursor::new(Vec::new());
        writer.write(&mut tiff, false).unwrap();
        let found = metadata(&file("a.tif", &tiff.into_inner())).unwrap();
        assert!(value(&found, "EXIF Model").unwrap().contains("Test camera"), "{found:?}");
        assert_eq!(value(&found, "GPS position"), Some("-10.500000, 20.010000"));
    }

    #[test]
    fn strings_of_both_widths() {
        let mut data = b"\x01\x02abc\x00hello there\x00\xFF".to_vec();
        data.push(7);
        data.extend("wide ə text".encode_utf16().flat_map(u16::to_le_bytes));
        data.extend([0, 0, 0xFF]);
        let found = strings(&file("s.bin", &data)).unwrap();
        assert_eq!(found.text, "hello there\nwide ə text\n");
        assert!(!found.truncated);
        let big = strings(&file("big.bin", &b"abcdefg\0".repeat(400_000))).unwrap();
        assert!(big.truncated && big.text.len() <= MAX_TEXT);
    }
}
