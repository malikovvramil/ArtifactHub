//! What a capture carries: unencrypted messages, the files that went over it, and one
//! conversation followed from end to end.
//!
//! What was transferred can be live malware. It is hashed and read in memory and never written out
//! as a file; only readable text and hashes go into the case's tables.
use crate::case::Case;
use crate::engine::{Progress, TIMEOUT};
use crate::pcap::{carried, check_format, ends, inner, time_of, transport, tshark, tshark_pass, Packet};
use crate::{docs, process, toolmgr};
use anyhow::{anyhow, bail, Context, Result};
use flate2::read::{DeflateDecoder, MultiGzDecoder, ZlibDecoder};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap};
use std::io::{BufRead, Read};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// A table as (id, column names, rows), the shape pcap.rs writes and loads.
pub(crate) type Table = (&'static str, Vec<&'static str>, Vec<Vec<String>>);

/// Payload worth reading: what is encrypted or only finds names and devices is left out.
const FILTER: &str = "(tcp.len > 0 || udp || http.file_data) && \
    !(quic || dns || mdns || ssdp || dhcp || dhcpv6 || ntp || nbns || llmnr || icmp || icmpv6)";
const FIELDS: [&str; 25] = [
    "frame.time_epoch", "frame.cap_len", "frame.protocols", "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.seq", "tcp.payload",
    "udp.stream", "udp.srcport", "udp.dstport", "udp.payload",
    "http.file_data", "http.content_type", "http.content_encoding", "http.request.method", "http.request.full_uri",
    "http.response.code", "http.request.line", "http.response.line", "data.data",
];

/// Bytes of one row of "pcap_content": its text then fits a cell (see pcap.rs) without being cut.
const PIECE: usize = 3000;
/// Characters of a file's text shown beside it; longer text also goes to "pcap_content".
const SHOWN: usize = 3900;
/// Text of one file that is kept and can be searched.
const FILE_TEXT: usize = 256 << 10;
/// All the text of "pcap_content"; each row also counts for ROW bytes, as its other cells take room.
const ALL_TEXT: usize = 64 << 20;
const ROW: usize = 200;
/// One transferred file, and all files held at once while they are put together.
const ONE_FILE: usize = 64 << 20;
const ALL_HELD: usize = 256 << 20;
const MOST_FILES: usize = 10_000;
/// What "follow" gives of one conversation.
const FOLLOWED: usize = 2 << 20;

#[derive(Default, Clone)]
struct End {
    address: String,
    port: String,
}

/// Byte ranges already seen of one direction, so that data sent again is not repeated.
#[derive(Default)]
struct Ranges(BTreeMap<u64, u64>);

impl Ranges {
    /// The parts of start..end not seen before; they count as seen from now on.
    fn fresh(&mut self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let (mut from, mut to) = (start, end);
        let mut new = Vec::new();
        let mut at = start;
        // Ranges never overlap or touch, so only the one before `start` can reach into it.
        let first = self.0.range(..=start).next_back().filter(|(_, &e)| e >= start).map_or(start, |(&s, _)| s);
        let near: Vec<(u64, u64)> = self.0.range(first..=end).map(|(&s, &e)| (s, e)).collect();
        for (s, e) in near {
            if s > at {
                new.push((at, s.min(end)));
            }
            at = at.max(e);
            from = from.min(s);
            to = to.max(e);
            self.0.remove(&s);
        }
        if at < end {
            new.push((at, end));
        }
        self.0.insert(from, to);
        new
    }
}

/// A file going through a plain socket, held until the capture ends.
struct Sent {
    time: String,
    parts: BTreeMap<u64, Vec<u8>>,
    size: usize,
    cut: bool,
}

#[derive(Default)]
struct Direction {
    seen: Ranges,
    started: bool,
    file: Option<Sent>,
}

struct Message {
    from: usize,
    time: String,
    bytes: Vec<u8>,
    /// Rows already made of it.
    pieces: usize,
}

struct Flow {
    filter: String,
    protocol: String,
    ends: [End; 2],
    directions: [Direction; 2],
    message: Option<Message>,
    encrypted: bool,
    web: bool,
}

#[derive(Default)]
struct Payloads {
    flows: HashMap<(bool, String), Flow>,
    content: Vec<Vec<String>>,
    text_kept: usize,
    files: Vec<Vec<String>>,
    held: usize,
}

/// Where a file came from, for its row.
struct Origin<'a> {
    time: &'a str,
    from: &'a End,
    to: &'a End,
    via: &'a str,
    name: &'a str,
    url: &'a str,
    filter: &'a str,
}

fn hex_bytes(text: &str) -> Vec<u8> {
    let digit = |b: u8| (b as char).to_digit(16);
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut high = None;
    for b in text.bytes() {
        // Colons separate the bytes in some of tshark's outputs.
        let Some(d) = digit(b) else { continue };
        match high.take() {
            Some(h) => out.push((h * 16 + d) as u8),
            None => high = Some(d),
        }
    }
    out
}

/// UTF-16 little endian text of Latin letters: every second byte is zero.
fn wide(bytes: &[u8]) -> bool {
    let pairs = bytes.len() / 2;
    pairs >= 2 && bytes.chunks_exact(2).filter(|p| p[1] == 0 && p[0] != 0).count() * 5 >= pairs * 4
}

fn shown(c: char) -> char {
    if c.is_control() && !matches!(c, '\r' | '\n' | '\t') { '.' } else { c }
}

/// The text, when the bytes are mostly text.
fn as_text(bytes: &[u8]) -> Option<String> {
    let body = bytes.strip_prefix(&[0xff, 0xfe]).unwrap_or(bytes);
    if wide(body) {
        let units = body.chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]]));
        return Some(char::decode_utf16(units).map(|c| shown(c.unwrap_or('.'))).collect());
    }
    let text = String::from_utf8_lossy(bytes);
    let (mut all, mut odd) = (0usize, 0usize);
    for c in text.chars() {
        all += 1;
        odd += usize::from(c == '\u{fffd}' || (c.is_control() && !matches!(c, '\r' | '\n' | '\t' | '\x1b')));
    }
    (odd * 100 <= all * 15).then(|| text.chars().map(shown).collect())
}

/// Readable runs inside binary data, plain and UTF-16.
fn runs(bytes: &[u8]) -> String {
    const SHORTEST: usize = 8;
    let printable = |b: u8| (0x20..0x7f).contains(&b);
    let mut found: Vec<String> = bytes
        .split(|&b| !printable(b))
        .filter(|r| r.len() >= SHORTEST)
        .map(|r| String::from_utf8_lossy(r).into_owned())
        .collect();
    for offset in 0..2 {
        let mut run = String::new();
        for pair in bytes.get(offset..).unwrap_or_default().chunks(2) {
            if pair.len() == 2 && pair[1] == 0 && printable(pair[0]) {
                run.push(pair[0] as char);
                continue;
            }
            if run.len() >= SHORTEST {
                found.push(std::mem::take(&mut run));
            }
            run.clear();
        }
        if run.len() >= SHORTEST {
            found.push(run);
        }
    }
    found.join(" ")
}

/// Where to end a row: after a line, else after a word, else at the limit.
fn cut_at(bytes: &[u8]) -> usize {
    let head = &bytes[..PIECE];
    let after = |wanted: u8| head.iter().rposition(|&b| b == wanted).filter(|&at| at >= PIECE / 2).map(|at| at + 1);
    let mut at = after(b'\n').or_else(|| after(b' ')).unwrap_or(PIECE);
    // Not through the middle of a UTF-16 letter.
    if at % 2 == 1 && wide(head) {
        at += 1;
    }
    at.min(bytes.len())
}

/// What a file is, judged from how it starts; None when nothing says.
fn magic(data: &[u8]) -> Option<&'static str> {
    let starts: [(&[u8], &str); 14] = [
        (b"MZ", "Windows program"),
        (b"\x7fELF", "Linux program"),
        (b"PK\x03\x04", "ZIP archive"),
        (b"%PDF-", "PDF document"),
        (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "old Office document or installer"),
        (b"Rar!\x1a\x07", "RAR archive"),
        (b"7z\xbc\xaf\x27\x1c", "7-Zip archive"),
        (b"\x1f\x8b\x08", "gzip data"),
        (b"MSCF\0\0\0\0", "cabinet archive"),
        (b"{\\rtf", "RTF document"),
        (b"\x89PNG\r\n\x1a\n", "PNG picture"),
        (b"\xff\xd8\xff", "JPEG picture"),
        (b"GIF89a", "GIF picture"),
        (b"GIF87a", "GIF picture"),
    ];
    starts.iter().find(|(start, _)| data.starts_with(start)).map(|(_, kind)| *kind)
}

fn kind_of(data: &[u8], name: &str) -> &'static str {
    let found = magic(data);
    if found == Some("ZIP archive") {
        // The names of the parts are listed at the end of a ZIP.
        let tail = &data[data.len().saturating_sub(256 << 10)..];
        let has = |part: &str| tail.windows(part.len()).any(|w| w == part.as_bytes());
        for (part, kind) in [("word/document.xml", "Word document"), ("xl/workbook.xml", "Excel workbook"), ("ppt/presentation.xml", "PowerPoint presentation")] {
            if has(part) {
                return kind;
            }
        }
    }
    if let Some(kind) = found {
        return kind;
    }
    let lower = name.to_ascii_lowercase();
    if data.starts_with(b"#!") || [".ps1", ".bat", ".cmd", ".vbs", ".js", ".sh", ".hta", ".py"].iter().any(|e| lower.ends_with(e)) {
        return "script";
    }
    if as_text(&data[..data.len().min(4096)]).is_none() {
        return "unknown binary";
    }
    let head = String::from_utf8_lossy(&data[..data.len().min(256)]).trim_start().to_ascii_lowercase();
    if head.starts_with("<!doctype html") || head.starts_with("<html") { "HTML page" } else { "text" }
}

/// The words of an RTF file, without its control words.
fn rtf_text(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data);
    let mut out = String::new();
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' | '}' | '\r' | '\n' => {}
            '\\' => match chars.peek() {
                Some('\\' | '{' | '}') => out.extend(chars.next()),
                _ => {
                    let mut word = String::new();
                    while chars.peek().is_some_and(char::is_ascii_alphabetic) {
                        word.extend(chars.next());
                    }
                    while chars.peek().is_some_and(|c| c.is_ascii_digit() || *c == '-') {
                        chars.next();
                    }
                    chars.next_if_eq(&' ');
                    if word == "par" || word == "line" {
                        out.push('\n');
                    }
                }
            },
            c => out.push(c),
        }
        if out.len() >= FILE_TEXT {
            break;
        }
    }
    out
}

/// What can be read of a file's content; empty for programs, pictures and archives.
fn readable(data: &[u8], name: &str, kind: &str) -> String {
    let head = &data[..data.len().min(FILE_TEXT)];
    match kind {
        "text" | "script" | "HTML page" => as_text(head).unwrap_or_default(),
        "RTF document" => rtf_text(data),
        "ZIP archive" | "Word document" | "Excel workbook" | "PowerPoint presentation" | "PDF document" => {
            match docs::text_of_bytes(data, name) {
                Ok(text) => text.unwrap_or_default(),
                Err(e) => format!("(cannot be read: {e:#})"),
            }
        }
        _ => String::new(),
    }
}

/// At most `most` bytes of `text`, ending between characters.
fn beginning(text: &str, most: usize) -> &str {
    if text.len() <= most {
        return text;
    }
    let mut at = most;
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    &text[..at]
}

/// The body as it was before the server or browser compressed it, and whether all of it is here.
fn unpacked(data: Vec<u8>, encoding: &str) -> (Vec<u8>, &'static str) {
    let read = |from: &mut dyn Read| {
        let mut out = Vec::new();
        let done = from.take(ONE_FILE as u64 + 1).read_to_end(&mut out);
        (done.is_ok() && out.len() <= ONE_FILE, out)
    };
    let (whole, mut out) = match encoding.trim().to_ascii_lowercase().as_str() {
        "" | "identity" => return (data, ""),
        "gzip" | "x-gzip" => read(&mut MultiGzDecoder::new(data.as_slice())),
        // Servers send "deflate" both with and without the zlib header.
        "deflate" => match read(&mut ZlibDecoder::new(data.as_slice())) {
            (false, out) if out.is_empty() => read(&mut DeflateDecoder::new(data.as_slice())),
            done => done,
        },
        _ => return (data, " (still compressed)"),
    };
    if out.is_empty() && !whole {
        return (data, " (damaged compression)");
    }
    out.truncate(ONE_FILE);
    (out, if whole { "" } else { " (beginning only)" })
}

/// A value such as `boundary=` or `filename=` of a header.
fn parameter(header: &str, name: &str) -> Option<String> {
    let lower = header.to_ascii_lowercase();
    let mut from = 0;
    while let Some(found) = lower[from..].find(name) {
        let at = from + found;
        from = at + name.len();
        // "name=" must not be found inside "filename=".
        if at > 0 && lower.as_bytes()[at - 1].is_ascii_alphabetic() {
            continue;
        }
        let rest = header[from..].trim_start();
        let Some(value) = rest.strip_prefix('=').or_else(|| rest.strip_prefix("*=")) else { continue };
        let value = value.trim_start();
        let value = match value.strip_prefix('"') {
            Some(quoted) => quoted.split('"').next().unwrap_or_default(),
            None => value.split(';').next().unwrap_or_default().trim(),
        };
        // filename*=UTF-8''name
        let value = value.rsplit("''").next().unwrap_or_default();
        return (!value.is_empty()).then(|| value.to_string());
    }
    None
}

fn disposition_name<'a>(lines: impl Iterator<Item = &'a str>) -> Option<String> {
    lines
        .filter(|l| l.get(..20).is_some_and(|h| h.eq_ignore_ascii_case("content-disposition:")))
        .find_map(|l| parameter(l.trim(), "filename"))
}

fn find(data: &[u8], wanted: &[u8]) -> Option<usize> {
    data.windows(wanted.len()).position(|w| w == wanted)
}

/// The parts of a form upload that are files, as (file name, content).
fn multipart<'a>(body: &'a [u8], content_type: &str) -> Vec<(String, &'a [u8])> {
    let Some(boundary) = parameter(content_type, "boundary") else { return Vec::new() };
    let mark = format!("--{boundary}").into_bytes();
    let mut found = Vec::new();
    let Some(first) = find(body, &mark) else { return found };
    let mut rest = &body[first + mark.len()..];
    while !rest.starts_with(b"--") && found.len() < 1000 {
        let end = find(rest, &mark);
        let part = &rest[..end.unwrap_or(rest.len())];
        if let Some(blank) = find(part, b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&part[..blank]);
            let data = &part[blank + 4..];
            if let Some(name) = disposition_name(headers.lines()) {
                found.push((name, data.strip_suffix(b"\r\n").unwrap_or(data)));
            }
        }
        let Some(end) = end else { break };
        rest = &rest[end + mark.len()..];
    }
    found
}

/// The last part of a URL's path.
fn url_name(url: &str) -> &str {
    let path = url.split(['?', '#']).next().unwrap_or_default();
    let path = path.split_once("://").map_or(path, |(_, rest)| rest.split_once('/').map_or("", |(_, p)| p));
    path.rsplit('/').next().unwrap_or_default()
}

fn protocol_name(protocols: &str, kind: &str) -> String {
    const KNOWN: [&str; 11] = ["http", "ftp-data", "ftp", "smtp", "pop", "imap", "telnet", "irc", "smb2", "smb", "tftp"];
    protocols.split(':').find(|p| KNOWN.contains(p)).unwrap_or(kind).to_ascii_uppercase()
}

impl Payloads {
    /// One row of "pcap_content"; false once there is no more room.
    fn say(&mut self, time: &str, protocol: &str, (from, to): (&End, &End), bytes: usize, text: String, filter: &str) -> bool {
        if self.text_kept > ALL_TEXT {
            return false;
        }
        self.text_kept += text.len() + ROW;
        let text = if self.text_kept > ALL_TEXT {
            "[there is more unencrypted data than is kept here: what came later is left out]".to_string()
        } else {
            text
        };
        self.content.push(vec![
            time.into(), protocol.into(), from.address.clone(), from.port.clone(), to.address.clone(), to.port.clone(),
            bytes.to_string(), text, filter.into(),
        ]);
        true
    }

    /// Turn what one side has said into rows: all of it, or the full rows it already fills.
    fn flush(&mut self, flow: &mut Flow, all: bool) {
        let Some(mut message) = flow.message.take() else { return };
        let mut done = 0;
        while message.bytes.len() - done >= PIECE || (all && done < message.bytes.len()) {
            let rest = &message.bytes[done..];
            let take = if rest.len() >= PIECE { cut_at(rest) } else { rest.len() };
            let piece = &rest[..take];
            let file = flow.directions[message.from].file.is_some();
            let text = match as_text(piece) {
                Some(text) => Some(text),
                // A file has its own row; data with nothing readable is said once.
                None if file => None,
                None => {
                    let runs = runs(piece);
                    (message.pieces == 0 || !runs.is_empty()).then(|| format!("[{take} bytes of binary data] {runs}"))
                }
            };
            if let Some(text) = text {
                let ends = (&flow.ends[message.from], &flow.ends[1 - message.from]);
                self.say(&message.time, &flow.protocol, ends, take, text, &flow.filter);
            }
            message.pieces += 1;
            done += take;
        }
        message.bytes.drain(..done);
        if !all {
            flow.message = Some(message);
        }
    }

    fn file(&mut self, origin: Origin, data: &[u8], note: &str) {
        if self.files.len() >= MOST_FILES {
            return;
        }
        let kind = kind_of(data, origin.name);
        let text = readable(data, origin.name, kind);
        // A hash of part of a file would pass for the file's.
        let sha256 = if note.is_empty() { format!("{:x}", Sha256::digest(data)) } else { String::new() };
        let mut brief = beginning(&text, SHOWN).to_string();
        if brief.len() < text.len() {
            brief.push_str(" […]");
            // The rest of it has to be found by a search too.
            let mut rest = beginning(&text, FILE_TEXT);
            while !rest.is_empty() {
                let part = beginning(rest, PIECE);
                if !self.say(origin.time, "FILE TEXT", (origin.from, origin.to), part.len(), part.to_string(), origin.filter) {
                    break;
                }
                rest = &rest[part.len()..];
            }
        }
        self.files.push(vec![
            origin.time.into(), origin.from.address.clone(), origin.from.port.clone(), origin.to.address.clone(),
            origin.to.port.clone(), origin.via.into(), origin.name.into(), origin.url.into(), format!("{kind}{note}"),
            data.len().to_string(), sha256, brief, origin.filter.into(),
        ]);
    }

    fn add(&mut self, p: &Packet) {
        let protocols = p.get("frame.protocols");
        let kind = transport(protocols);
        if kind != "tcp" && kind != "udp" {
            return;
        }
        let tcp = kind == "tcp";
        // What is inside a tunnel belongs to the computers talking through it.
        let layers = carried(protocols);
        let (source, destination) = ends(p, &layers);
        let of = |field: &str| inner(p, &layers, kind, field);
        let (stream, from_port, to_port) = if tcp {
            (of("tcp.stream"), of("tcp.srcport"), of("tcp.dstport"))
        } else {
            (of("udp.stream"), of("udp.srcport"), of("udp.dstport"))
        };
        let time = time_of(p.get("frame.time_epoch"));
        let key = (tcp, stream.to_string());
        // Taken out while it is worked on, so that rows can be added beside it.
        let mut flow = self.flows.remove(&key).unwrap_or_else(|| Flow {
            filter: format!("{kind}.stream == {stream}"),
            protocol: kind.to_ascii_uppercase(),
            ends: [
                End { address: source.into(), port: from_port.into() },
                End { address: destination.into(), port: to_port.into() },
            ],
            directions: Default::default(),
            message: None,
            encrypted: false,
            web: false,
        });
        let from = usize::from(!(flow.ends[0].address == source && flow.ends[0].port == from_port));
        if !flow.encrypted && protocols.split(':').any(|x| matches!(x, "tls" | "ssh" | "dtls")) {
            // What was said before the encryption began is kept.
            self.flush(&mut flow, true);
            flow.encrypted = true;
        }
        if !flow.encrypted {
            let named = protocol_name(protocols, kind);
            let http = named == "HTTP";
            flow.web |= http;
            if named != flow.protocol && named != kind.to_ascii_uppercase() {
                flow.protocol = named;
            }
            let payload = hex_bytes(of(if tcp { "tcp.payload" } else { "udp.payload" }));
            if !payload.is_empty() {
                self.payload(&mut flow, from, tcp.then(|| p.number("tcp.seq")), payload, &time);
            }
            // A compressed body is left as it came (see tshark_pass), and tshark then calls it "data".
            let body = if p.all("http.file_data").next().is_some() {
                Some("http.file_data")
            } else {
                (http && !p.get("http.content_encoding").is_empty()).then_some("data.data")
            };
            if let Some(body) = body {
                let ends = (flow.ends[from].clone(), flow.ends[1 - from].clone());
                self.body(p, body, &ends.0, &ends.1, &time, &flow.filter);
            }
        }
        self.flows.insert(key, flow);
    }

    fn payload(&mut self, flow: &mut Flow, from: usize, seq: Option<u64>, payload: Vec<u8>, time: &str) {
        let direction = &mut flow.directions[from];
        let new = match seq {
            Some(seq) => direction.seen.fresh(seq, seq + payload.len() as u64),
            None => vec![(0, payload.len() as u64)],
        };
        let start = seq.unwrap_or(0);
        for (a, b) in new {
            let part = &payload[(a - start) as usize..(b - start) as usize];
            let direction = &mut flow.directions[from];
            // A file sent through a plain socket shows by how that side starts.
            if !direction.started && seq.is_some() && !flow.web && magic(part).is_some() {
                direction.file = Some(Sent { time: time.into(), parts: BTreeMap::new(), size: 0, cut: false });
            }
            direction.started = true;
            if let Some(file) = &mut direction.file {
                if file.size + part.len() > ONE_FILE || self.held + part.len() > ALL_HELD {
                    file.cut = true;
                } else {
                    self.held += part.len();
                    file.size += part.len();
                    file.parts.insert(a, part.to_vec());
                }
            }
            if flow.message.as_ref().is_some_and(|m| m.from != from) {
                self.flush(flow, true);
            }
            let message = flow.message.get_or_insert_with(|| Message { from, time: time.into(), bytes: Vec::new(), pieces: 0 });
            message.bytes.extend_from_slice(part);
            self.flush(flow, false);
        }
    }

    /// The bodies of the HTTP messages that are complete with this packet.
    fn body(&mut self, p: &Packet, field: &str, from: &End, to: &End, time: &str, filter: &str) {
        for (i, hex) in p.all(field).enumerate() {
            let nth = |field: &str| p.all(field).nth(i).unwrap_or_default();
            let status = nth("http.response.code");
            let upload = status.is_empty();
            let data = hex_bytes(hex);
            if data.is_empty() {
                continue;
            }
            let (data, mut note) = unpacked(data, nth("http.content_encoding"));
            if status == "206" {
                note = " (one part of a file)";
            }
            let url = nth("http.request.full_uri");
            let lines = if upload { "http.request.line" } else { "http.response.line" };
            let name = disposition_name(p.all(lines)).unwrap_or_else(|| url_name(url).to_string());
            let via = if upload { "HTTP upload" } else { "HTTP download" };
            let content_type = nth("http.content_type");
            let parts = if upload && content_type.to_ascii_lowercase().starts_with("multipart/") {
                multipart(&data, content_type)
            } else {
                Vec::new()
            };
            if parts.is_empty() {
                self.file(Origin { time, from, to, via, name: &name, url, filter }, &data, note);
            }
            for (name, part) in parts {
                self.file(Origin { time, from, to, via, name: &name, url, filter }, part, note);
            }
        }
    }

    /// The capture has ended: finish the messages and the files of plain sockets.
    fn tables(mut self) -> Vec<Table> {
        let mut flows: Vec<Flow> = std::mem::take(&mut self.flows).into_values().collect();
        flows.sort_by(|a, b| a.filter.cmp(&b.filter));
        for mut flow in flows {
            self.flush(&mut flow, true);
            for from in 0..2 {
                let Some(sent) = flow.directions[from].file.take() else { continue };
                // An HTTP exchange has given its files already.
                if flow.web || sent.parts.is_empty() {
                    continue;
                }
                let mut data = Vec::with_capacity(sent.size);
                let mut gap = false;
                let mut next = None;
                for (start, part) in sent.parts {
                    gap |= next.is_some_and(|n| n != start);
                    next = Some(start + part.len() as u64);
                    data.extend(part);
                }
                let note = match (sent.cut, gap) {
                    (true, _) => " (beginning only)",
                    (false, true) => " (incomplete: bytes are missing)",
                    _ => "",
                };
                let (a, b) = (&flow.ends[from], &flow.ends[1 - from]);
                self.file(Origin { time: &sent.time, from: a, to: b, via: "raw TCP", name: "", url: "", filter: &flow.filter }, &data, note);
            }
        }
        // By time, which every row starts with.
        self.content.sort_by(|a, b| a[0].cmp(&b[0]));
        self.files.sort_by(|a, b| a[0].cmp(&b[0]));
        let content = vec!["Time", "Protocol", "Source", "SourcePort", "Destination", "DestinationPort", "Bytes", "Text", "WiresharkFilter"];
        let files = vec![
            "Time", "Source", "SourcePort", "Destination", "DestinationPort", "Via", "Name", "URL", "Type", "Size", "SHA256", "Text",
            "WiresharkFilter",
        ];
        [("pcap_content", content, self.content), ("pcap_files", files, self.files)]
            .into_iter()
            .filter(|(_, _, rows)| !rows.is_empty())
            .collect()
    }
}

/// The tables "pcap_content" and "pcap_files"; those without rows are left out.
pub(crate) fn read(exe: &Path, file: &Path, out: &Path, progress: Progress) -> Result<Vec<Table>> {
    let mut read = Payloads::default();
    let (code, _) = tshark_pass(exe, file, out, "traffic.log", FILTER, &FIELDS, "Reading what the capture carries", progress, |p| read.add(p))?;
    if code != 0 {
        let why = if code == -2 { "was stopped after an hour".to_string() } else { format!("ended with code {code} (see traffic.log)") };
        progress(&format!("Reading what the capture carries {why}: its tables may not be complete"));
    }
    Ok(read.tables())
}

/// Bytes one side sent before the other answered.
#[derive(Debug, Serialize)]
pub struct Chunk {
    /// false: from the client (who opened the conversation).
    pub server: bool,
    pub hex: String,
}

#[derive(Debug, Serialize)]
pub struct Stream {
    /// "tcp", "udp" or "http".
    pub protocol: String,
    pub number: u32,
    /// "address:port"
    pub client: String,
    pub server: String,
    pub chunks: Vec<Chunk>,
    /// Only the beginning is given.
    pub truncated: bool,
}

/// The next line, keeping no more than `most` bytes of it; true when the rest was thrown away.
fn line(input: &mut impl BufRead, most: usize) -> std::io::Result<Option<(Vec<u8>, bool)>> {
    let (mut kept, mut cut, mut any) = (Vec::new(), false, false);
    loop {
        let found = input.fill_buf()?;
        if found.is_empty() {
            return Ok(any.then_some((kept, cut)));
        }
        any = true;
        let end = found.iter().position(|&b| b == b'\n');
        let length = end.unwrap_or(found.len());
        let room = most.saturating_sub(kept.len()).min(length);
        kept.extend_from_slice(&found[..room]);
        cut |= room < length;
        input.consume(length + usize::from(end.is_some()));
        if end.is_some() {
            return Ok(Some((kept, cut)));
        }
    }
}

/// What "-z follow,...,raw" prints: the two nodes, then a line of hex for each piece, those of the
/// second node after a tab. All of it is read, so that tshark can end; `most` bytes are kept.
fn followed(mut input: impl BufRead, protocol: &str, number: u32, most: usize) -> std::io::Result<Stream> {
    let mut stream = Stream { protocol: protocol.into(), number, client: String::new(), server: String::new(), chunks: Vec::new(), truncated: false };
    let mut room = most * 2;
    let mut nodes = false;
    while let Some((bytes, cut)) = line(&mut input, most * 2 + 2)? {
        let text = String::from_utf8_lossy(&bytes);
        let text = text.trim_end_matches('\r');
        if let Some(node) = text.strip_prefix("Node 0: ") {
            stream.client = node.to_string();
        } else if let Some(node) = text.strip_prefix("Node 1: ") {
            stream.server = node.to_string();
            nodes = true;
        } else if nodes {
            let server = text.starts_with('\t');
            let hex = text.trim();
            if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                continue;
            }
            let take = hex.len().min(room) & !1;
            stream.truncated |= cut || take < hex.len();
            room -= take;
            if take == 0 {
                continue;
            }
            match stream.chunks.last_mut().filter(|c| c.server == server) {
                Some(chunk) => chunk.hex.push_str(&hex[..take]),
                None => stream.chunks.push(Chunk { server, hex: hex[..take].to_string() }),
            }
        }
    }
    Ok(stream)
}

/// One conversation of the case's capture, both sides in the order they spoke. "http" is the TCP
/// stream with bodies dechunked and decompressed.
pub fn follow(case: &Case, protocol: &str, number: u32) -> Result<Stream> {
    if !matches!(protocol, "tcp" | "udp" | "http") {
        bail!("only tcp, udp and http streams can be followed");
    }
    let file: String = case.db.query_row("SELECT value FROM info WHERE key = 'pcap'", [], |r| r.get(0)).context("analyse a capture first")?;
    let file = PathBuf::from(file);
    // As when it was analysed: tshark is not let loose on another kind of file put in its place.
    check_format(&file).with_context(|| format!("the capture cannot be read: {}", file.display()))?;
    let exe = tshark()?;
    let out = case.folder.join("output").join("pcap");
    let config = out.join("wireshark");
    std::fs::create_dir_all(&config)?;
    let mut command = Command::new(&exe);
    command.arg("-n").arg("-r").arg(&file).args(["-q", "-z"]).arg(format!("follow,{protocol},raw,{number}"));
    let mut child = toolmgr::hidden(&mut command)
        .current_dir(&out)
        .env("WIRESHARK_CONFIG_DIR", &config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .context("tshark could not be started")?;
    let output = child.stdout.take().context("no output from tshark")?;
    let (code, stream) = std::thread::scope(|scope| {
        let reader = scope.spawn(move || followed(std::io::BufReader::new(output), protocol, number, FOLLOWED));
        let code = process::wait(child, TIMEOUT);
        (code, reader.join())
    });
    let code = code?;
    let stream = stream.map_err(|_| anyhow!("reading this stream stopped on unexpected data"))??;
    // ":0" twice is how tshark says there is no such stream.
    if stream.chunks.is_empty() && [&stream.client, &stream.server].iter().all(|n| n.is_empty() || n.as_str() == ":0") {
        if code != 0 {
            bail!("tshark could not read the capture (exit code {code})");
        }
        bail!("there is no {protocol} stream {number} in this capture");
    }
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    // A made-up capture built here. The addresses are from the ranges set aside for
    // documentation, and the "program" is a few letters that only start like one.
    const PC: [u8; 4] = [10, 0, 0, 5];
    const OTHER: [u8; 4] = [203, 0, 113, 7];

    fn ip(from: [u8; 4], to: [u8; 4], protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
        frame.extend((20 + body.len() as u16).to_be_bytes());
        frame.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
        frame.extend(from);
        frame.extend(to);
        frame.extend(body);
        frame
    }

    /// One TCP connection from the computer to the other side; side 0 is the computer.
    struct Talk {
        mine: u16,
        theirs: u16,
        next: [u32; 2],
    }

    impl Talk {
        fn open(out: &mut Vec<Vec<u8>>, mine: u16, theirs: u16) -> Talk {
            let mut talk = Talk { mine, theirs, next: [100, 500] };
            out.push(talk.segment(0, 100, 0x02, b""));
            talk.next[0] = 101;
            out.push(talk.segment(1, 500, 0x12, b""));
            talk.next[1] = 501;
            out.push(talk.segment(0, 101, 0x10, b""));
            talk
        }

        fn segment(&self, side: usize, seq: u32, flags: u8, data: &[u8]) -> Vec<u8> {
            let ends = [(PC, self.mine), (OTHER, self.theirs)];
            let ((from, source), (to, port)) = (ends[side], ends[1 - side]);
            let mut body = [source, port].map(u16::to_be_bytes).concat();
            body.extend(seq.to_be_bytes());
            body.extend(if flags == 0x02 { 0 } else { self.next[1 - side] }.to_be_bytes());
            body.extend([0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]);
            body.extend(data);
            ip(from, to, 6, &body)
        }

        fn say(&mut self, out: &mut Vec<Vec<u8>>, side: usize, data: &[u8]) {
            for part in data.chunks(1400) {
                out.push(self.segment(side, self.next[side], 0x18, part));
                self.next[side] += part.len() as u32;
            }
        }
    }

    fn pcap(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut file = [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1].map(u32::to_le_bytes).concat();
        for (n, frame) in packets.iter().enumerate() {
            for part in [1_700_000_000 + n as u32 / 100, (n as u32 % 100) * 10_000, frame.len() as u32, frame.len() as u32] {
                file.extend(part.to_le_bytes());
            }
            file.extend(frame);
        }
        file
    }

    fn docx() -> Vec<u8> {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let stored = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        zip.start_file("word/document.xml", stored).unwrap();
        zip.write_all(b"<w:document><w:body><w:p><w:r><w:t>made-up words of a plan</w:t></w:r></w:p></w:body></w:document>").unwrap();
        zip.finish().unwrap().into_inner()
    }

    fn program() -> Vec<u8> {
        [b"MZ".as_slice(), &b"-made-up, not a program. ".repeat(200)].concat()
    }

    fn noise(length: usize) -> Vec<u8> {
        let mut x = 0x2545_f491u32;
        (0..length).map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            (x >> 8) as u8
        }).collect()
    }

    const CHUNKED: &[u8] = b"{\"made-up\": \"sent in chunks, deflated\"}";

    fn secret() -> String {
        "the made-up word is BLUEBIRD\n".repeat(300)
    }

    fn capture() -> Vec<u8> {
        let mut out = Vec::new();
        // 0: commands over a plain socket, with data sent again and out of order.
        let mut shell = Talk::open(&mut out, 50000, 4444);
        shell.say(&mut out, 1, b"C:\\Users\\someone> ");
        shell.say(&mut out, 0, b"whoami\r\n");
        let at = shell.next[1];
        shell.say(&mut out, 1, b"desktop\\madeupname\r\n");
        out.push(shell.segment(1, at, 0x18, b"desktop\\madeupname\r\n"));
        let (first, second) = (b"first-half-marker\r\n", b"second-half-marker\r\n");
        let at = shell.next[1];
        out.push(shell.segment(1, at + first.len() as u32, 0x18, second));
        out.push(shell.segment(1, at, 0x18, first));
        shell.next[1] = at + (first.len() + second.len()) as u32;
        let wide: Vec<u8> = "wide words here\r\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        shell.say(&mut out, 0, &wide);
        // 1: a file through a plain socket, its middle arriving last.
        let send = Talk::open(&mut out, 50001, 4445);
        let data = program();
        for (from, to) in [(0, 2000), (4000, data.len()), (2000, 4000)] {
            out.push(send.segment(0, 101 + from as u32, 0x18, &data[from..to]));
        }
        // 2: a compressed download.
        let mut web = Talk::open(&mut out, 50002, 80);
        web.say(&mut out, 0, b"GET /notes/secret.txt HTTP/1.1\r\nHost: files.example.com\r\n\r\n");
        let mut packed = GzEncoder::new(Vec::new(), Compression::default());
        packed.write_all(secret().as_bytes()).unwrap();
        let packed = packed.finish().unwrap();
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n", packed.len());
        web.say(&mut out, 1, &[head.as_bytes(), &packed].concat());
        // 3: a form upload with a document.
        let mut up = Talk::open(&mut out, 50003, 8080);
        let body = [
            b"--XX\r\nContent-Disposition: form-data; name=\"note\"\r\n\r\nhi\r\n--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"plan.docx\"\r\n\r\n".as_slice(),
            &docx(),
            b"\r\n--XX--\r\n",
        ].concat();
        let head = format!("POST /upload HTTP/1.1\r\nHost: drop.example.com\r\nContent-Type: multipart/form-data; boundary=XX\r\nContent-Length: {}\r\n\r\n", body.len());
        up.say(&mut out, 0, &[head.as_bytes(), &body].concat());
        up.say(&mut out, 1, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        // 4: a larger download, to see that nothing of it is cut.
        let mut big = Talk::open(&mut out, 50004, 80);
        big.say(&mut out, 0, b"GET /big.bin?x=1 HTTP/1.1\r\nHost: files.example.com\r\n\r\n");
        let data = noise(100_000);
        let head = format!("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n", data.len());
        big.say(&mut out, 1, &[head.as_bytes(), &data].concat());
        // 5: encrypted, with something readable after the greeting that must not be read.
        let mut tls = Talk::open(&mut out, 50005, 443);
        let mut hello = vec![0x16, 3, 1, 0, 45, 1, 0, 0, 41, 3, 3];
        hello.extend([b'R'; 32]);
        hello.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        tls.say(&mut out, 0, &hello);
        tls.say(&mut out, 0, b"\x17\x03\x03\x00\x11SHOULD-NOT-APPEAR");
        // 6: a download sent in chunks and deflated.
        let mut chunked = Talk::open(&mut out, 50007, 8000);
        chunked.say(&mut out, 0, b"GET /c.json HTTP/1.1\r\nHost: files.example.com\r\n\r\n");
        let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), Compression::default());
        packed.write_all(CHUNKED).unwrap();
        let packed = packed.finish().unwrap();
        let mut body = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: deflate\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        for piece in packed.chunks(10) {
            body.extend(format!("{:x}\r\n", piece.len()).bytes());
            body.extend(piece);
            body.extend(b"\r\n");
        }
        body.extend(b"0\r\n\r\n");
        chunked.say(&mut out, 1, &body);
        // One UDP message.
        let message = b"udp hello from the made-up tool";
        let mut body = [50006u16, 9999, 8 + message.len() as u16, 0].map(u16::to_be_bytes).concat();
        body.extend(message);
        out.push(ip(PC, OTHER, 17, &body));
        pcap(&out)
    }

    #[test]
    fn bytes_are_told_apart_and_headers_read() {
        let mut ranges = Ranges::default();
        assert_eq!(ranges.fresh(1, 10), [(1, 10)]);
        assert_eq!(ranges.fresh(20, 30), [(20, 30)]);
        assert_eq!(ranges.fresh(5, 25), [(10, 20)]);
        assert_eq!(ranges.fresh(1, 30), []);
        assert_eq!(ranges.fresh(30, 31), [(30, 31)]);
        assert_eq!(ranges.0.len(), 1);
        assert_eq!(as_text(b"a\x00b\x00c\x00").unwrap(), "abc");
        assert!(as_text(&noise(200)).is_none());
        assert_eq!(runs(b"\x01\x02readable-part\x00\x03x"), "readable-part");
        let long = [b"a".repeat(2000), b"\n".to_vec(), b"b".repeat(2000)].concat();
        assert_eq!(cut_at(&long), 2001);
        assert_eq!(parameter("form-data; name=\"f\"; filename=\"a b.txt\"", "filename").unwrap(), "a b.txt");
        assert_eq!(parameter("form-data; filename=\"x\"; name=f", "name").unwrap(), "f");
        assert_eq!(parameter("attachment; filename*=UTF-8''y.zip", "filename").unwrap(), "y.zip");
        assert_eq!(url_name("http://a.example/x/y.exe?q=1/2"), "y.exe");
        assert_eq!(url_name("http://a.example"), "");
        assert_eq!(kind_of(b"#!/bin/sh\n", ""), "script");
        assert_eq!(kind_of(b"just words", "a.txt"), "text");
        assert_eq!(rtf_text(br"{\rtf1 one\par two}"), "one\ntwo");
        let printed = "===\nFollow: tcp,raw\nFilter: tcp.stream eq 3\nNode 0: a:1\nNode 1: b:2\n6162\n6364\n\t6566\n===\n";
        let stream = followed(printed.as_bytes(), "tcp", 3, 100).unwrap();
        let chunks: Vec<(bool, &str)> = stream.chunks.iter().map(|c| (c.server, c.hex.as_str())).collect();
        assert_eq!((stream.client.as_str(), chunks, stream.truncated), ("a:1", vec![(false, "61626364"), (true, "6566")], false));
        let stream = followed(printed.as_bytes(), "tcp", 3, 3).unwrap();
        assert_eq!((stream.chunks.len(), stream.chunks[0].hex.as_str(), stream.truncated), (1, "616263", true));
    }

    #[test]
    fn contents_files_and_streams_come_out_of_a_capture() {
        let Ok(exe) = tshark() else {
            crate::toolmgr::skipped("files and streams out of a capture: tshark is not installed");
            return;
        };
        let dir = std::env::temp_dir().join(format!("ah-traffic-{}", std::process::id()));
        let out = dir.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let file = dir.join("made up.pcap");
        std::fs::write(&file, capture()).unwrap();
        let tables = read(&exe, &file, &out, &|_| {}).unwrap();
        let table = |id: &str| -> Vec<HashMap<&str, String>> {
            let (_, columns, rows) = tables.iter().find(|t| t.0 == id).unwrap();
            rows.iter().map(|r| columns.iter().copied().zip(r.iter().cloned()).collect()).collect()
        };

        let content = table("pcap_content");
        let holding = |words: &str| content.iter().filter(|r| r["Text"].contains(words)).count();
        for once in ["whoami", "madeupname", "first-half-marker", "second-half-marker", "wide words here", "udp hello"] {
            assert_eq!(holding(once), 1, "{once}");
        }
        assert_eq!(holding("SHOULD-NOT-APPEAR"), 0);
        assert!(content.iter().all(|r| r["Text"].chars().count() < 4000));
        let command = content.iter().find(|r| r["Text"].contains("whoami")).unwrap();
        assert_eq!(
            (command["Source"].as_str(), command["DestinationPort"].as_str(), command["WiresharkFilter"].as_str()),
            ("10.0.0.5", "4444", "tcp.stream == 0")
        );

        let files = table("pcap_files");
        let found = |filter: &str| {
            let rows: Vec<_> = files.iter().filter(|r| r["WiresharkFilter"] == filter).collect();
            assert_eq!(rows.len(), 1, "{filter}: {rows:?}");
            rows[0]
        };
        let sum = |data: &[u8]| format!("{:x}", Sha256::digest(data));
        let sent = found("tcp.stream == 1");
        assert_eq!((sent["Via"].as_str(), sent["Type"].as_str(), sent["Source"].as_str()), ("raw TCP", "Windows program", "10.0.0.5"));
        assert_eq!(sent["SHA256"], sum(&program()));
        let text = found("tcp.stream == 2");
        assert_eq!((text["Via"].as_str(), text["Name"].as_str(), text["Type"].as_str()), ("HTTP download", "secret.txt", "text"));
        assert_eq!((text["Source"].as_str(), &text["SHA256"]), ("203.0.113.7", &sum(secret().as_bytes())));
        assert!(text["Text"].contains("BLUEBIRD") && text["Text"].ends_with("[…]"));
        assert!(content.iter().any(|r| r["Protocol"] == "FILE TEXT" && r["Text"].contains("BLUEBIRD")));
        let form = found("tcp.stream == 3");
        assert_eq!((form["Via"].as_str(), form["Name"].as_str(), form["Type"].as_str()), ("HTTP upload", "plan.docx", "Word document"));
        assert_eq!(form["URL"], "http://drop.example.com/upload");
        assert!(form["Text"].contains("made-up words of a plan"), "{}", form["Text"]);
        assert_eq!(form["SHA256"], sum(&docx()));
        let big = found("tcp.stream == 4");
        assert_eq!((big["Name"].as_str(), big["Size"].as_str()), ("big.bin", "100000"));
        assert_eq!(big["SHA256"], sum(&noise(100_000)));
        let chunked = found("tcp.stream == 6");
        assert_eq!((chunked["Name"].as_str(), &chunked["SHA256"]), ("c.json", &sum(CHUNKED)), "{}", chunked["Type"]);
        assert_eq!(files.len(), 5);

        // Nothing that was transferred is written beside the capture.
        let written = walkdir::WalkDir::new(&out).into_iter().filter_map(|e| e.ok()).filter(|e| e.file_type().is_file());
        for entry in written {
            assert!(std::fs::read(entry.path()).unwrap().is_empty(), "{}", entry.path().display());
        }

        let case = Case::open(&dir.join("case")).unwrap();
        assert!(follow(&case, "tcp", 0).is_err(), "no capture yet");
        case.set("pcap", &file.to_string_lossy()).unwrap();
        let said = |stream: &Stream, server: bool| -> String {
            let bytes: Vec<u8> = stream.chunks.iter().filter(|c| c.server == server).flat_map(|c| hex_bytes(&c.hex)).collect();
            String::from_utf8_lossy(&bytes).into_owned()
        };
        let shell = follow(&case, "tcp", 0).unwrap();
        assert_eq!((shell.client.as_str(), shell.server.as_str(), shell.truncated), ("10.0.0.5:50000", "203.0.113.7:4444", false));
        assert!(said(&shell, false).contains("whoami"));
        // Wireshark puts the order right and drops what was sent twice.
        assert!(said(&shell, true).contains("desktop\\madeupname\r\nfirst-half-marker\r\nsecond-half-marker\r\n"), "{}", said(&shell, true));
        let web = follow(&case, "http", 2).unwrap();
        assert!(said(&web, false).starts_with("GET /notes/secret.txt"));
        assert!(said(&web, true).contains("BLUEBIRD"), "{}", said(&web, true));
        assert_eq!(said(&follow(&case, "udp", 0).unwrap(), false), "udp hello from the made-up tool");
        assert!(follow(&case, "tcp", 99).unwrap_err().to_string().contains("no tcp stream 99"));
        assert!(follow(&case, "smtp", 0).is_err());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
