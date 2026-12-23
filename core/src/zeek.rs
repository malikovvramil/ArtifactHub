//! Ready logs of Zeek (Bro), read into the same "pcap_" tables as a packet capture. Zeek is not
//! run: only the text of its logs is read, TSV or JSON lines, plain or gzip.
//!
//! The logs are untrusted input: lines and totals are bounded, a bad line is counted and skipped,
//! and what Zeek extracted from the traffic is never opened.
use crate::case::{check_location, Case};
use crate::engine::{utc_text, Progress};
use crate::pcap::{self, Source, Table};
use crate::{evidence, stop, toolmgr};
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::{BufRead, Read};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// How the record of a run begins, which tells an import from a capture.
const IMPORTED: &str = "Zeek logs imported from";
/// The logs that are read, in this order: files.log says which connections' ports are wanted.
const KINDS: [&str; 8] = ["files", "x509", "ssl", "http", "dns", "conn", "notice", "weird"];
/// The fields that hold several values.
const SETS: [&str; 16] = [
    "answers", "tx_hosts", "rx_hosts", "conn_uids", "orig_fuids", "resp_fuids", "orig_filenames", "resp_filenames",
    "orig_mime_types", "resp_mime_types", "cert_chain_fps", "cert_chain_fuids", "client_cert_chain_fps",
    "client_cert_chain_fuids", "san.dns", "san.ip",
];
/// What is used of a line of files.log; only this is kept of it until the other logs are read.
const FILE_FIELDS: [&str; 18] = [
    "fuid", "mime_type", "source", "conn_uids", "uid", "is_orig", "tx_hosts", "rx_hosts", "id.orig_h", "id.resp_h",
    "id.orig_p", "id.resp_p", "filename", "total_bytes", "seen_bytes", "md5", "sha1", "sha256",
];
const LINE: usize = 1 << 18;
/// Records taken of one kind of log, and the bytes of their lines.
const RECORDS: usize = 1_000_000;
const KEPT: usize = 256 << 20;
/// Bytes read of one file once unpacked, as gzip can grow without end.
const UNPACKED: u64 = 8 << 30;
const VALUE: usize = 4000;
const LISTED: usize = 100;

/// Whether the case's network tables came from Zeek's logs.
pub fn imported(case: &Case) -> bool {
    let sql = "SELECT count(*) FROM jobs WHERE tool = 'pcap' AND starts_with(command, ?)";
    case.db.query_row(sql, [IMPORTED], |r| r.get::<_, i64>(0)).is_ok_and(|n| n > 0)
}

/// Which of `KINDS` a file is: "conn.log", or rotated such as "conn.00:00:00-01:00:00.log.gz".
fn kind_of(name: &str) -> Option<usize> {
    let name = name.to_ascii_lowercase();
    let stem = name.strip_suffix(".gz").unwrap_or(&name).strip_suffix(".log")?;
    let (first, rest) = stem.split_at(stem.find(['.', '-', '_']).unwrap_or(stem.len()));
    // "conn-24-03-05_14.00.00" is a rotated log, "conn-summary" is another one.
    if rest.starts_with(['-', '_']) && !rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    KINDS.iter().position(|k| *k == first)
}

/// The known logs of the folder, or of the folder of the log that was chosen.
fn logs_in(path: &Path) -> Result<Vec<(usize, PathBuf)>> {
    let folder = if path.is_dir() {
        path
    } else {
        let name = path.to_string_lossy().to_ascii_lowercase();
        if !path.is_file() || !(name.ends_with(".log") || name.ends_with(".log.gz")) {
            bail!("choose a folder of Zeek logs, or a .log or .log.gz file in it");
        }
        path.parent().context("this file has no folder")?
    };
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        // A link is not followed out of the folder.
        if let (true, Some(kind)) = (entry.file_type()?.is_file(), kind_of(&entry.file_name().to_string_lossy())) {
            found.push((kind, entry.path()));
        }
    }
    found.sort();
    Ok(found)
}

/// How the TSV format of one file is written, as its "#" lines say.
struct Header {
    separator: String,
    set: String,
    empty: String,
    unset: String,
    fields: Vec<String>,
}

impl Default for Header {
    fn default() -> Self {
        Header { separator: "\t".into(), set: ",".into(), empty: "(empty)".into(), unset: "-".into(), fields: Vec::new() }
    }
}

impl Header {
    fn read(&mut self, line: &str) {
        if let Some(value) = line.strip_prefix("#separator ") {
            let separator = unescaped(value);
            if !separator.is_empty() {
                *self = Header { separator, ..Header::default() };
            }
            return;
        }
        let Some((key, value)) = line.split_once(self.separator.as_str()) else { return };
        match key {
            "#set_separator" if !value.is_empty() => self.set = unescaped(value),
            "#empty_field" => self.empty = value.into(),
            "#unset_field" => self.unset = value.into(),
            // Each name is copied into every record, so a made-up long one is cut.
            "#fields" => self.fields = value.split(self.separator.as_str()).take(LISTED * 2).map(|f| f.chars().take(LISTED).collect()).collect(),
            _ => {}
        }
    }

    fn record(&self, line: &str) -> Option<Record> {
        if self.fields.is_empty() {
            return None;
        }
        let values: Vec<&str> = line.split(self.separator.as_str()).take(self.fields.len() + 1).collect();
        // A line cut short, or with a column too many, would put values under the wrong names.
        if values.len() != self.fields.len() {
            return None;
        }
        let mut record = Record::default();
        for (name, value) in self.fields.iter().zip(values) {
            if value == self.unset || value == self.empty {
                continue;
            }
            let parts: Vec<String> = if SETS.contains(&name.as_str()) {
                let parts = value.split(self.set.as_str()).filter(|v| *v != self.unset && *v != self.empty);
                parts.take(LISTED).map(|v| short(unescaped(v))).collect()
            } else {
                vec![short(unescaped(value))]
            };
            record.0.insert(name.clone(), parts);
        }
        Some(record)
    }
}

/// "\x09" back to the byte it stands for, and the "\\" Zeek writes for a backslash back to one.
fn unescaped(text: &str) -> String {
    if !text.contains('\\') {
        return text.to_string();
    }
    let bytes = text.as_bytes();
    let hex = |b: u8| char::from(b).to_digit(16);
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&byte) = bytes.get(i) {
        let code = match (byte, bytes.get(i + 1)) {
            (b'\\', Some(b'\\')) => Some((b'\\', 2)),
            (b'\\', Some(b'x')) => bytes.get(i + 2..i + 4).and_then(|h| Some(((hex(h[0])? << 4 | hex(h[1])?) as u8, 4))),
            _ => None,
        };
        let (byte, length) = code.unwrap_or((byte, 1));
        out.push(byte);
        i += length;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn short(mut value: String) -> String {
    if let Some((at, _)) = value.char_indices().nth(VALUE) {
        value.truncate(at);
        value.push('\u{2026}');
    }
    value
}

/// One line of a log: each field's values. An unset field is absent.
#[derive(Default)]
struct Record(HashMap<String, Vec<String>>);

impl Record {
    fn json(line: &str) -> Option<Record> {
        let Ok(Value::Object(object)) = serde_json::from_str::<Value>(line) else { return None };
        let scalar = |value: &Value| match value {
            Value::String(s) => Some(short(s.clone())),
            Value::Number(n) => Some(n.to_string()),
            Value::Bool(b) => Some(if *b { "T" } else { "F" }.to_string()),
            _ => None,
        };
        let fields = object.iter().map(|(name, value)| {
            let values = match value {
                Value::Array(all) => all.iter().take(LISTED).filter_map(scalar).collect(),
                other => scalar(other).into_iter().collect(),
            };
            (name.clone(), values)
        });
        Some(Record(fields.collect()))
    }

    fn all(&self, field: &str) -> &[String] {
        self.0.get(field).map(Vec::as_slice).unwrap_or_default()
    }

    fn get(&self, field: &str) -> &str {
        self.all(field).first().map(String::as_str).unwrap_or_default()
    }

    fn text(&self, field: &str) -> String {
        self.get(field).to_string()
    }
}

/// Microseconds since 1970 of "1700000000.020000", "2023-11-14T22:13:20.020000Z" or, in JSON,
/// the whole milliseconds "1700000000020". A certificate's date can be as late as the year 9999,
/// which stands for no end.
fn micros(text: &str) -> Option<u64> {
    if text.contains('T') {
        let plain = text.strip_suffix('Z').unwrap_or(text);
        // Checked whole first: the reader of the parts expects a real time.
        let shape = b"0000-00-00T00:00:00";
        let (head, rest) = (plain.as_bytes().get(..shape.len())?, plain.get(shape.len()..)?);
        let fits = head.iter().zip(shape).all(|(&c, &s)| if s == b'0' { c.is_ascii_digit() } else { c == s });
        if !fits || !(rest.is_empty() || rest.starts_with('.') && rest[1..].bytes().all(|b| b.is_ascii_digit())) {
            return None;
        }
        let at = evidence::parse_time(Some(&plain.to_string()))?;
        return u64::try_from(at.duration_since(UNIX_EPOCH).ok()?.as_micros()).ok();
    }
    let mut seconds: f64 = text.parse().ok()?;
    // The other forms of a number have a decimal point.
    if seconds >= 1e11 && text.bytes().all(|b| b.is_ascii_digit()) {
        seconds /= 1e3;
    }
    (0.0..2.6e11).contains(&seconds).then(|| (seconds * 1e6).round() as u64)
}

fn time_text(at: u64) -> String {
    let whole = evidence::unix_time(Ok(UNIX_EPOCH + Duration::from_micros(at))).unwrap_or_default();
    format!("{whole}.{:06}", at % 1_000_000)
}

/// The words pcap.rs has for how a TCP connection went.
fn state(conn_state: &str) -> &'static str {
    match conn_state {
        "S0" | "SH" | "RSTOS0" => "no answer",
        "S1" => "established",
        "SF" | "S2" | "S3" | "SHR" => "closed",
        "REJ" => "refused",
        "RSTO" | "RSTR" | "RSTRH" => "reset",
        "OTH" => "no handshake",
        _ => "",
    }
}

/// Rows with the time they are sorted by.
type Rows = Vec<(u64, Vec<String>)>;

fn sorted(mut rows: Rows) -> Vec<Vec<String>> {
    rows.sort_by_key(|r| r.0);
    rows.into_iter().map(|r| r.1).collect()
}

fn row<const N: usize>(cells: [&str; N]) -> Vec<String> {
    cells.map(String::from).to_vec()
}

#[derive(Default)]
struct Certificate {
    time: u64,
    subject: String,
    issuer: String,
    not_before: String,
    not_after: String,
    alt_names: String,
    serial: String,
}

/// A connection that showed a certificate.
struct Shown {
    time: u64,
    client: String,
    server: String,
    port: String,
    /// The fingerprint or file id of the first of the chain.
    id: String,
    subject: String,
    issuer: String,
}

#[derive(Default)]
struct Logs {
    /// Records taken and bytes of their lines, of each of `KINDS`.
    taken: [(usize, usize); KINDS.len()],
    first: Option<u64>,
    last: u64,
    conversations: Rows,
    dns: Rows,
    http: Rows,
    tls: Rows,
    notices: Rows,
    /// files.log as read: time, record.
    files: Vec<(u64, Record)>,
    /// Connections whose ports a file needs: originator, its port, responder's port.
    wanted: HashMap<String, Option<(String, String, String)>>,
    /// What HTTP says of a file that files.log lists: URL and name. One request can name many
    /// files, so they share its URL.
    web: HashMap<String, Option<(Rc<str>, String)>>,
    certificates: BTreeMap<String, Certificate>,
    shown: Vec<Shown>,
    /// The rest of the chains shown, and clients' own certificates: not listed by themselves.
    chained: HashSet<String>,
    /// Names the logs give an address: DNS answers, TLS server names, HTTP hosts.
    names: HashMap<String, BTreeSet<String>>,
    crowded: HashSet<String>,
}

impl Logs {
    fn named(&mut self, address: &str, name: &str) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        let host = !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
        if !host || name.parse::<IpAddr>().is_ok() || address.is_empty() {
            return;
        }
        let names = self.names.entry(address.to_string()).or_default();
        if names.len() < 20 {
            names.insert(name);
        } else if !names.contains(&name) {
            self.crowded.insert(address.to_string());
        }
    }

    /// Take one record in; false when it lacks what every record of its log has.
    fn add(&mut self, kind: &str, r: Record) -> bool {
        // No traffic is from after 2096.
        let Some(at) = micros(r.get("ts")).filter(|&at| at < 4_000_000_000_000_000) else { return false };
        let source = r.get("id.orig_h");
        let (destination, port) = (r.get("id.resp_h"), r.get("id.resp_p"));
        let complete = match kind {
            "conn" | "dns" | "http" | "ssl" => !source.is_empty() && !destination.is_empty(),
            "x509" => !r.get("fingerprint").is_empty() || !r.get("id").is_empty(),
            "files" => !r.get("fuid").is_empty(),
            "notice" => !r.get("note").is_empty(),
            _ => !r.get("name").is_empty(),
        };
        if !complete {
            return false;
        }
        self.first = Some(self.first.map_or(at, |f| f.min(at)));
        self.last = self.last.max(at);
        let time = time_text(at);
        match kind {
            "conn" => self.connection(at, &r),
            "dns" => {
                let kind = match r.get("qtype_name") {
                    "" => r.text("qtype"),
                    name => name.to_string(),
                };
                let reply = match r.get("rcode") {
                    "" => "no reply",
                    "0" => "answered",
                    "1" => "format error",
                    "2" => "server failure",
                    "3" => "no such name",
                    "5" => "refused",
                    other => other,
                };
                if kind == "A" || kind == "AAAA" {
                    for answer in r.all("answers").iter().filter(|a| a.parse::<IpAddr>().is_ok()) {
                        self.named(answer, r.get("query"));
                    }
                }
                let answers = r.all("answers").join(", ");
                self.dns.push((at, row([&time, source, destination, r.get("query"), &kind, reply, &answers, ""])));
            }
            "http" => {
                let (host, uri, method) = (r.get("host"), r.get("uri"), r.get("method"));
                self.named(destination, host);
                // A proxy's request already names the whole address.
                // A path can hold another address after its "?", so only its start counts.
                let url = if (uri.contains("://") && !uri.starts_with('/')) || method == "CONNECT" || host.is_empty() {
                    uri.to_string()
                } else if port == "80" || port.is_empty() {
                    format!("http://{host}{uri}")
                } else {
                    format!("http://{host}:{port}{uri}")
                };
                let url: Rc<str> = short(url).into();
                for (ids, names) in [("orig_fuids", "orig_filenames"), ("resp_fuids", "resp_filenames")] {
                    let (ids, names) = (r.all(ids), r.all(names));
                    for (i, id) in ids.iter().enumerate() {
                        // Zeek lists only the names there were, so they pair up only when all had one.
                        let name = if ids.len() == names.len() { names[i].clone() } else { String::new() };
                        if let Some(web) = self.web.get_mut(id) {
                            *web = Some((url.clone(), name));
                        }
                    }
                }
                let name = r.all("resp_filenames").first().or_else(|| r.all("orig_filenames").first()).map(String::as_str).unwrap_or_default();
                self.http.push((at, row([
                    &time, source, destination, port, method, host, &url, r.get("status_code"), r.get("resp_mime_types"),
                    r.get("response_body_len"), name, r.get("user_agent"), r.get("referrer"), "", "", "", "",
                ])));
            }
            "ssl" => {
                self.named(destination, r.get("server_name"));
                self.tls.push((at, row([&time, source, destination, port, r.get("server_name"), r.get("ja3"), r.get("ja4"), "", "", "", ""])));
                let chain = match r.all("cert_chain_fps") {
                    [] => r.all("cert_chain_fuids"),
                    prints => prints,
                };
                let id = chain.first().cloned().unwrap_or_default();
                let clients = ["client_cert_chain_fps", "client_cert_chain_fuids"].iter().flat_map(|f| r.all(f));
                self.chained.extend(chain.iter().skip(1).chain(clients).cloned());
                if !id.is_empty() || !r.get("subject").is_empty() {
                    self.shown.push(Shown {
                        time: at,
                        client: source.into(),
                        server: destination.into(),
                        port: port.into(),
                        id,
                        subject: r.text("subject"),
                        issuer: r.text("issuer"),
                    });
                }
            }
            "x509" => {
                let id = match r.get("fingerprint") {
                    "" => r.text("id"),
                    print => print.to_string(),
                };
                let when = |field: &str| micros(r.get(field)).map(|t| time_text(t).chars().take(19).collect()).unwrap_or_default();
                self.certificates.entry(id).or_insert_with(|| Certificate {
                    time: at,
                    subject: r.text("certificate.subject"),
                    issuer: r.text("certificate.issuer"),
                    not_before: when("certificate.not_valid_before"),
                    not_after: when("certificate.not_valid_after"),
                    // Cut, as every connection that showed it gets a copy.
                    alt_names: short(r.all("san.dns").iter().chain(r.all("san.ip")).cloned().collect::<Vec<_>>().join(", ")),
                    serial: r.get("certificate.serial").to_ascii_lowercase(),
                });
            }
            "files" => {
                let mut r = r;
                r.0.retain(|name, _| FILE_FIELDS.contains(&name.as_str()));
                r.0.shrink_to_fit();
                self.web.entry(r.text("fuid")).or_default();
                if r.get("id.orig_p").is_empty() {
                    let uid = r.all("conn_uids").first().map(String::as_str).unwrap_or(r.get("uid"));
                    if !uid.is_empty() {
                        self.wanted.insert(uid.to_string(), None);
                    }
                }
                self.files.push((at, r));
            }
            "notice" => {
                let or = |field: &str, other: &str| match r.get(field) {
                    "" => other.to_string(),
                    value => value.to_string(),
                };
                let detail = format!("{} {}", r.get("msg"), r.get("sub")).trim().to_string();
                self.notices.push((at, row([&time, r.get("note"), &or("src", source), &or("dst", destination), &or("p", port), &detail, ""])));
            }
            _ => self.notices.push((at, row([&time, r.get("name"), source, destination, port, r.get("addl"), ""]))),
        }
        true
    }

    fn connection(&mut self, at: u64, r: &Record) {
        let (source, destination) = (r.get("id.orig_h"), r.get("id.resp_h"));
        let (mut from, mut to) = (r.get("id.orig_p"), r.get("id.resp_p"));
        if let Some(ports) = self.wanted.get_mut(r.get("uid")) {
            *ports = Some((source.into(), from.into(), to.into()));
        }
        let mut protocol = r.get("proto").to_ascii_uppercase();
        if protocol == "ICMP" {
            // Zeek puts the ICMP type and code where the ports go.
            (from, to) = ("", "");
            if source.contains(':') {
                protocol = "ICMPV6".into();
            }
        }
        let seconds = r.get("duration").parse::<f64>().ok().filter(|s| (0.0..1e9).contains(s)).unwrap_or(0.0);
        let count = |field: &str| r.get(field).parse::<u64>().ok();
        let packets = match (count("orig_pkts"), count("resp_pkts")) {
            (None, None) => String::new(),
            (a, b) => a.unwrap_or(0).saturating_add(b.unwrap_or(0)).to_string(),
        };
        // With the IP headers, as a capture counts them, where Zeek says.
        let bytes = |ip: &str, payload: &str| count(ip).or_else(|| count(payload)).map(|n| n.to_string()).unwrap_or_default();
        let went = if protocol == "TCP" { state(r.get("conn_state")) } else { "" };
        self.conversations.push((at, row([
            &time_text(at), &time_text(at + (seconds * 1e6) as u64), &format!("{seconds:.3}"), &protocol, source, from, destination, to,
            &packets, &bytes("orig_ip_bytes", "orig_bytes"), &bytes("resp_ip_bytes", "resp_bytes"), "", went, "", "", "",
        ])));
    }

    /// The rows of pcap_files, with what files.log, http.log and conn.log say together.
    fn file_rows(&self) -> Rows {
        let mut rows = Rows::new();
        for (at, r) in &self.files {
            let (fuid, mime) = (r.get("fuid"), r.get("mime_type"));
            // Certificates and their checks are not files anyone transferred.
            if r.get("source") == "SSL" || mime.starts_with("application/x-x509") || mime.starts_with("application/ocsp") {
                continue;
            }
            let uid = r.all("conn_uids").first().map(String::as_str).unwrap_or(r.get("uid"));
            let ports = self.wanted.get(uid).and_then(Option::as_ref);
            let orig_sent = r.get("is_orig") == "T";
            let newer = |a: &'static str, b: &'static str| r.get(if orig_sent { a } else { b });
            let source = r.all("tx_hosts").first().map(String::as_str).unwrap_or_else(|| newer("id.orig_h", "id.resp_h"));
            let destination = r.all("rx_hosts").first().map(String::as_str).unwrap_or_else(|| newer("id.resp_h", "id.orig_h"));
            let (orig, orig_port, resp_port) = match ports {
                Some((h, a, b)) => (h.as_str(), a.as_str(), b.as_str()),
                None => (r.get("id.orig_h"), r.get("id.orig_p"), r.get("id.resp_p")),
            };
            let (from, to) = if source == orig { (orig_port, resp_port) } else { (resp_port, orig_port) };
            let (url, named) = self.web.get(fuid).and_then(Option::as_ref).map(|(u, n)| (&**u, n.as_str())).unwrap_or_default();
            let name = if r.get("filename").is_empty() { named } else { r.get("filename") };
            let size = if r.get("total_bytes").is_empty() { r.get("seen_bytes") } else { r.get("total_bytes") };
            // Zeek's own default is MD5 and SHA-1, which have no column of their own.
            let other: Vec<String> = [("MD5", "md5"), ("SHA-1", "sha1")]
                .into_iter()
                .filter(|(_, field)| !r.get(field).is_empty())
                .map(|(label, field)| format!("{label} {}", r.get(field)))
                .collect();
            rows.push((*at, row([
                &time_text(*at), source, from, destination, to, r.get("source"), name, url, mime, size, r.get("sha256"), &other.join(", "), "",
            ])));
        }
        rows
    }

    /// One row a certificate a server showed; those no connection is known for come without one.
    fn certificate_rows(&self) -> Rows {
        // files.log has the SHA-256 where ssl.log names a certificate by file id.
        let hashes: HashMap<&str, &str> = self.files.iter().map(|(_, r)| (r.get("fuid"), r.get("sha256"))).filter(|h| !h.1.is_empty()).collect();
        let (mut rows, mut listed, mut linked) = (Rows::new(), HashSet::new(), HashSet::new());
        linked.extend(self.chained.iter().map(String::as_str));
        let print = |id: &str| {
            let print = id.len() == 64 && id.bytes().all(|b| b.is_ascii_hexdigit());
            if print { id.to_ascii_lowercase() } else { hashes.get(id).map(|h| h.to_string()).unwrap_or_default() }
        };
        let yes = |subject: &str, issuer: &str| if !subject.is_empty() && subject == issuer { "yes" } else { "" };
        for s in &self.shown {
            linked.insert(s.id.as_str());
            if !listed.insert((s.server.as_str(), s.port.as_str(), if s.id.is_empty() { &s.subject } else { &s.id })) {
                continue;
            }
            // Without x509.log there is what ssl.log itself says.
            let plain = Certificate { subject: s.subject.clone(), issuer: s.issuer.clone(), ..Certificate::default() };
            let c = self.certificates.get(&s.id).unwrap_or(&plain);
            rows.push((s.time, row([
                &time_text(s.time), &s.client, &s.server, &s.port, &c.subject, &c.issuer, &c.not_before, &c.not_after,
                yes(&c.subject, &c.issuer), &c.alt_names, &c.serial, &print(&s.id), "", "", "",
            ])));
        }
        for (id, c) in self.certificates.iter().filter(|(id, _)| !linked.contains(id.as_str())) {
            rows.push((c.time, row([
                &time_text(c.time), "", "", "", &c.subject, &c.issuer, &c.not_before, &c.not_after, yes(&c.subject, &c.issuer),
                &c.alt_names, &c.serial, &print(id), "", "", "",
            ])));
        }
        rows
    }

    /// Each table with the column names and order of pcap.rs.
    fn tables(mut self, mut info: Vec<Vec<String>>) -> Vec<Table> {
        info.extend([
            row(["First record (UTC)", &self.first.map(time_text).unwrap_or_default()]),
            row(["Last record (UTC)", &self.first.map(|_| time_text(self.last)).unwrap_or_default()]),
        ]);
        for (_, conversation) in &mut self.conversations {
            // Destination and Names.
            if let Some(names) = self.names.get(&conversation[6]) {
                let mut all = names.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
                if self.crowded.contains(&conversation[6]) {
                    all.push_str(", (more not listed)");
                }
                conversation[11] = all;
            }
        }
        self.shown.sort_by_key(|s| s.time);
        let (files, certificates) = (self.file_rows(), self.certificate_rows());
        vec![
            ("pcap_info", vec!["Variable", "Value"], info),
            (
                "pcap_certificates",
                vec![
                    "Time", "Client", "Server", "Port", "Subject", "Issuer", "NotBefore", "NotAfter", "SelfSigned", "AltNames",
                    "Serial", "SHA256", "WiresharkFilter", "PID", "Process",
                ],
                sorted(certificates),
            ),
            ("pcap_notices", vec!["Time", "Notice", "Source", "Destination", "Port", "Detail", "WiresharkFilter"], sorted(self.notices)),
            (
                "pcap_conversations",
                vec![
                    "Start", "End", "Seconds", "Protocol", "Source", "SourcePort", "Destination", "DestinationPort", "Packets",
                    "BytesSent", "BytesReceived", "Names", "State", "WiresharkFilter", "PID", "Process",
                ],
                sorted(self.conversations),
            ),
            ("pcap_dns", vec!["Time", "Client", "Server", "Query", "Type", "Reply", "Answers", "Frame"], sorted(self.dns)),
            (
                "pcap_http",
                vec![
                    "Time", "Client", "Server", "Port", "Method", "Host", "URL", "Status", "ContentType", "ContentLength", "FileName",
                    "UserAgent", "Referrer", "Frame", "WiresharkFilter", "PID", "Process",
                ],
                sorted(self.http),
            ),
            ("pcap_tls", vec!["Time", "Client", "Server", "Port", "ServerName", "JA3", "JA4", "Frame", "WiresharkFilter", "PID", "Process"], sorted(self.tls)),
            (
                "pcap_files",
                vec![
                    "Time", "Source", "SourcePort", "Destination", "DestinationPort", "Via", "Name", "URL", "Type", "Size", "SHA256",
                    "Text", "WiresharkFilter",
                ],
                sorted(files),
            ),
        ]
    }

    /// Read one log; returns how many of its lines were not understood.
    fn read(&mut self, kind: usize, file: &Path, progress: Progress, problems: &mut Vec<String>) -> Result<usize> {
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        let full = |taken: (usize, usize)| taken.0 >= RECORDS || taken.1 >= KEPT;
        if full(self.taken[kind]) {
            return Ok(0);
        }
        let opened = std::fs::File::open(file).with_context(|| format!("could not open {}", file.display()))?;
        let packed = name.to_ascii_lowercase().ends_with(".gz");
        let unpacked: Box<dyn Read> = if packed { Box::new(flate2::read::MultiGzDecoder::new(opened)) } else { Box::new(opened) };
        let mut input = std::io::BufReader::new(unpacked.take(UNPACKED));
        let (mut header, mut line, mut bad, mut said) = (Header::default(), Vec::new(), 0usize, Instant::now());
        progress(&format!("Reading {name}"));
        loop {
            stop::check()?;
            line.clear();
            let read = (&mut input).take(LINE as u64 + 1).read_until(b'\n', &mut line);
            let ended = line.ends_with(b"\n");
            let read = match read {
                // A line that did not fit is thrown away whole.
                Ok(n) if n > LINE && !ended => {
                    bad += 1;
                    input.skip_until(b'\n').map(|_| None)
                }
                Ok(0) => break,
                Ok(n) => Ok(Some(n)),
                Err(e) => Err(e),
            };
            let length = match read {
                Ok(Some(length)) => length,
                Ok(None) => continue,
                // A damaged or cut-off archive: what came before stays.
                Err(e) => {
                    problems.push(format!("{name}: reading stopped early: {e}"));
                    break;
                }
            };
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_start_matches('\u{feff}').trim_end_matches(['\r', '\n']);
            if text.is_empty() {
                continue;
            }
            if text.starts_with('#') {
                header.read(text);
                continue;
            }
            let record = if text.starts_with('{') { Record::json(text) } else { header.record(text) };
            if !record.is_some_and(|r| self.add(KINDS[kind], r)) {
                bad += 1;
                continue;
            }
            let taken = &mut self.taken[kind];
            *taken = (taken.0 + 1, taken.1 + length);
            if full(*taken) {
                problems.push(format!("{name}: stopped at {} records of the {} logs; the rest of them was not read", taken.0, KINDS[kind]));
                break;
            }
            if said.elapsed() >= Duration::from_secs(2) {
                progress(&format!("Reading {name}: {} records", taken.0));
                said = Instant::now();
            }
        }
        if input.get_ref().limit() == 0 {
            problems.push(format!("{name}: only the first {} GiB were read", UNPACKED >> 30));
        }
        Ok(bad)
    }
}

/// Read the logs of a folder into the case in place of an earlier capture; returns what went wrong.
/// The case is changed only after all of them were read.
pub fn run(case: &Case, path: &Path, progress: Progress) -> Result<Vec<String>> {
    let total = Instant::now();
    if !path.exists() {
        bail!("choose the folder of the Zeek logs");
    }
    check_location(&case.folder, path)?;
    let path = std::path::absolute(path)?;
    let files = logs_in(&path)?;
    let looked_for = "conn, dns, http, ssl, x509, files, notice or weird .log / .log.gz";
    if files.is_empty() {
        bail!("no Zeek logs ({looked_for}) in this folder");
    }
    let started = utc_text(SystemTime::now());
    let mut logs = Logs::default();
    let (mut problems, mut unreadable) = (Vec::new(), 0);
    let mut info = vec![row(["File", &path.to_string_lossy()]), row(["Source", "Zeek logs"])];
    for (kind, file) in &files {
        stop::check()?;
        let name = file.file_name().unwrap_or_default().to_string_lossy().into_owned();
        info.push(row([&format!("SHA-256 of {name}"), &toolmgr::sha256(file)?]));
        let bad = logs.read(*kind, file, progress, &mut problems)?;
        if bad > 0 {
            problems.push(format!("{name}: {bad} unreadable lines were skipped"));
            unreadable += bad;
        }
    }
    let records: usize = logs.taken.iter().map(|t| t.0).sum();
    info.push(row(["Records read", &records.to_string()]));
    info.push(row(["Lines skipped as unreadable", &unreadable.to_string()]));
    let tables = logs.tables(info);
    if tables.iter().all(|t| t.0 == "pcap_info" || t.2.is_empty()) {
        bail!("nothing could be read from these logs: they should be Zeek's {looked_for}, as TSV or JSON lines ({unreadable} unreadable lines)");
    }
    stop::check()?;
    pcap::prepare(case)?;
    let source = Source {
        command: format!("{IMPORTED} {}", path.display()),
        exe_sha256: String::new(),
        code: 0,
        failed: !problems.is_empty(),
        started,
        file: path,
    };
    progress(&format!("Loading {records} records' results"));
    pcap::publish(case, tables, source, progress)?;
    progress(&format!("Zeek logs imported in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(problems)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::query::{page, Filter};
    use std::io::Write;

    /// A folder of logs and a case beside it, removed afterwards.
    struct Folder(PathBuf);

    impl Folder {
        fn new(name: &str) -> Folder {
            let dir = std::env::temp_dir().join(format!("ah-zeek-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(dir.join("logs")).unwrap();
            Folder(dir)
        }

        fn log(&self, name: &str, text: &str) {
            let path = self.0.join("logs").join(name);
            if name.ends_with(".gz") {
                let mut out = flate2::write::GzEncoder::new(std::fs::File::create(path).unwrap(), Default::default());
                out.write_all(text.as_bytes()).unwrap();
                out.finish().unwrap();
            } else {
                std::fs::write(path, text).unwrap();
            }
        }

        fn run(&self, chosen: &str) -> (Case, Result<Vec<String>>) {
            let case = Case::open(&self.0.join("case")).unwrap();
            let done = run(&case, &self.0.join("logs").join(chosen), &|_| {});
            (case, done)
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A TSV log as Zeek writes it; `|` stands for the tab.
    fn tsv(fields: &str, rows: &[&str]) -> String {
        let head = "#separator \\x09\n#set_separator|,\n#empty_field|(empty)\n#unset_field|-\n#path|x\n#fields|";
        format!("{head}{fields}\n#types|x\n{}\n#close|2023-11-14-23-00-00\n", rows.join("\n")).replace('|', "\t")
    }

    fn cells(case: &Case, table: &str, columns: &[&str]) -> Vec<String> {
        let found = page(case, table, &Filter::default(), 0, 100).unwrap();
        let at: Vec<usize> = columns.iter().map(|c| found.columns.iter().position(|x| x == c).unwrap()).collect();
        let mut rows: Vec<String> =
            found.rows.iter().map(|r| at.iter().map(|&i| r[i].clone().unwrap_or_default()).collect::<Vec<_>>().join("|")).collect();
        rows.sort();
        rows
    }

    const PRINT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    #[test]
    fn tsv_and_json_logs_become_the_capture_tables_and_the_timeline() {
        let folder = Folder::new("all");
        let conn = "ts|uid|id.orig_h|id.orig_p|id.resp_h|id.resp_p|proto|duration|orig_bytes|resp_bytes|conn_state|orig_pkts|orig_ip_bytes|resp_pkts|resp_ip_bytes";
        folder.log("conn.log", &tsv(conn, &[
            "1700000000.020000|C1|10.0.0.5|49700|203.0.113.7|443|tcp|1.500000|100|200|SF|3|220|2|304",
            "1700000001.000000|C2|10.0.0.5|49701|203.0.113.7|80|tcp|-|-|-|S0|1|52|0|0",
        ]));
        // A rotated, packed one; ICMP has its type and code where the ports go.
        folder.log("conn.01_00_00-02_00_00.log.gz", &tsv(conn, &["1700003600.000000|C3|2001:db8::5|128|2001:db8::7|129|icmp|-|8|8|OTH|1|-|1|-"]));
        folder.log("dns.log", concat!(
            r#"{"ts":1700000000.0,"uid":"D1","id.orig_h":"10.0.0.5","id.orig_p":5000,"id.resp_h":"10.0.0.1","id.resp_p":53,"query":"example.com","qtype_name":"A","rcode":0,"answers":["203.0.113.7"]}"#, "\n",
            r#"{"ts":"2023-11-14T22:13:21.5Z","uid":"D2","id.orig_h":"10.0.0.5","id.orig_p":5001,"id.resp_h":"10.0.0.1","id.resp_p":53,"query":"nowhere.example.com","qtype":28}"#, "\n",
            "{not json\n", "[1]\n",
        ));
        folder.log("http.log", &tsv(
            "ts|uid|id.orig_h|id.orig_p|id.resp_h|id.resp_p|method|host|uri|user_agent|status_code|response_body_len|resp_fuids|resp_filenames|resp_mime_types",
            &["1700000001.100000|C2|10.0.0.5|49701|203.0.113.7|8080|GET|example.com|/a.exe|Agent (a, b)\\x09x|200|512|F1|a\\x2cb.exe|application/x-dosexec"],
        ));
        folder.log("ssl.log", &tsv("ts|uid|id.orig_h|id.orig_p|id.resp_h|id.resp_p|server_name|cert_chain_fps|ja3", &[
            &format!("1700000000.100000|C1|10.0.0.5|49700|203.0.113.7|443|files.example.com|{PRINT},bb|abc"),
            &format!("1700000002.100000|C1|10.0.0.5|49702|203.0.113.7|443|files.example.com|{PRINT}|-"),
        ]));
        folder.log("x509.log", &tsv(
            "ts|fingerprint|certificate.serial|certificate.subject|certificate.issuer|certificate.not_valid_before|certificate.not_valid_after|san.dns|san.ip",
            &[&format!("1700000000.100000|{PRINT}|0ABC|CN=files.example.com|CN=files.example.com|1577836800.000000|1893456000.000000|files.example.com,example.com|203.0.113.7")],
        ));
        folder.log("files.log", &tsv("ts|fuid|tx_hosts|rx_hosts|conn_uids|source|mime_type|filename|seen_bytes|total_bytes|md5|sha256", &[
            "1700000001.200000|F1|203.0.113.7|10.0.0.5|C2|HTTP|application/x-dosexec|-|512|-|d41d|-",
            "1700000000.100000|F2|203.0.113.7|10.0.0.5|C1|SSL|application/x-x509-user-cert|-|900|-|-|-",
        ]));
        folder.log("notice.log", &tsv("ts|id.orig_h|id.orig_p|id.resp_h|id.resp_p|note|msg|sub", &[
            "1700000003.000000|10.0.0.5|49700|203.0.113.7|443|SSL::Invalid_Server_Cert|self signed|CN=files.example.com",
        ]));
        folder.log("weird.log", &tsv("ts|id.orig_h|id.orig_p|id.resp_h|id.resp_p|name|addl", &[
            "1700000004.000000|-|-|-|-|truncated_header|-",
            "cut off",
        ]));
        folder.log("conn-summary.log", "not a log of connections\n");
        // One file of the folder stands for all of it.
        let (case, done) = folder.run("dns.log");
        assert_eq!(done.unwrap(), ["dns.log: 2 unreadable lines were skipped", "weird.log: 1 unreadable lines were skipped"]);
        assert!(imported(&case));

        assert_eq!(cells(&case, "pcap_conversations", &["Start", "End", "Seconds", "Protocol", "SourcePort", "DestinationPort", "Packets", "BytesSent", "BytesReceived", "Names", "State"]), [
            "2023-11-14 22:13:20.020000|2023-11-14 22:13:21.520000|1.500|TCP|49700|443|5|220|304|example.com, files.example.com|closed",
            "2023-11-14 22:13:21.000000|2023-11-14 22:13:21.000000|0.000|TCP|49701|80|1|52|0|example.com, files.example.com|no answer",
            "2023-11-14 23:13:20.000000|2023-11-14 23:13:20.000000|0.000|ICMPV6|||2|8|8||",
        ]);
        assert_eq!(cells(&case, "pcap_dns", &["Time", "Query", "Type", "Reply", "Answers"]), [
            "2023-11-14 22:13:20.000000|example.com|A|answered|203.0.113.7",
            "2023-11-14 22:13:21.500000|nowhere.example.com|28|no reply|",
        ]);
        assert_eq!(cells(&case, "pcap_http", &["URL", "Status", "FileName", "UserAgent"]), ["http://example.com:8080/a.exe|200|a,b.exe|Agent (a, b) x"]);
        assert_eq!(cells(&case, "pcap_tls", &["ServerName", "JA3"]), ["files.example.com|", "files.example.com|abc"]);
        assert_eq!(cells(&case, "pcap_certificates", &["Server", "Port", "NotBefore", "NotAfter", "SelfSigned", "AltNames", "Serial", "SHA256"]), [format!(
            "203.0.113.7|443|2020-01-01 00:00:00|2030-01-01 00:00:00|yes|files.example.com, example.com, 203.0.113.7|0abc|{PRINT}"
        )]);
        assert_eq!(cells(&case, "pcap_files", &["Source", "SourcePort", "DestinationPort", "Via", "Name", "URL", "Size", "SHA256", "Text"]), [
            "203.0.113.7|80|49701|HTTP|a,b.exe|http://example.com:8080/a.exe|512||MD5 d41d",
        ]);
        assert_eq!(cells(&case, "pcap_notices", &["Notice", "Source", "Port", "Detail"]), [
            "SSL::Invalid_Server_Cert|10.0.0.5|443|self signed CN=files.example.com",
            "truncated_header|||",
        ]);
        let events: i64 = case.db.query_row("SELECT count(*) FROM events WHERE starts_with(source_table, 'pcap_')", [], |r| r.get(0)).unwrap();
        assert_eq!(events, 3 + 2 + 1 + 2 + 1 + 2);
        // Addresses were compared, and noise is hidden as for a capture.
        assert_eq!(cells(&case, "pcap_remote", &["Address"]).len(), 4);
        let quiet = Filter { hide_known: true, ..Filter::default() };
        for table in ["pcap_conversations", "pcap_dns", "pcap_http", "pcap_tls", "pcap_files", "pcap_remote"] {
            page(&case, table, &quiet, 0, 10).unwrap();
        }
    }

    #[test]
    fn folders_without_zeek_logs_leave_the_case_as_it_was() {
        let folder = Folder::new("none");
        folder.log("conn.log", &tsv("ts|id.orig_h|id.resp_h", &["1700000000.000000|10.0.0.5|203.0.113.7"]));
        let (case, done) = folder.run("");
        assert!(done.unwrap().is_empty());
        drop(case);
        // Rubbish, a line too long to keep, a time that is none and a damaged archive.
        folder.log("conn.log", &format!("hello\n{}\n{{\"ts\":\"99999999999999999T\"}}\n", "x".repeat(LINE * 3)));
        std::fs::write(folder.0.join("logs").join("dns.log.gz"), [0x1f, 0x8b, 8, 0, 1, 2, 3]).unwrap();
        let (case, done) = folder.run("");
        let why = done.unwrap_err().to_string();
        assert!(why.contains("nothing could be read") && why.contains("(3 unreadable lines)"), "{why}");
        assert_eq!(cells(&case, "pcap_conversations", &["Source"]), ["10.0.0.5"]);
        drop(case);
        std::fs::remove_dir_all(folder.0.join("logs")).unwrap();
        std::fs::create_dir(folder.0.join("logs")).unwrap();
        assert!(folder.run("").1.unwrap_err().to_string().contains("no Zeek logs"));
        assert!(folder.run("missing.log").1.is_err());
    }

    #[test]
    fn zeek_escapes_rotated_names_and_other_time_forms_are_read() {
        // Zeek writes "\\" for a backslash, so what follows it is not a code.
        assert_eq!(unescaped(r"C:\\x41\\\x2c\x5"), r"C:\x41\,\x5");
        assert_eq!(kind_of("conn-24-03-05_14.00.00.log.gz"), kind_of("conn.log"));
        assert_eq!(kind_of("conn.2024-03-05-14-00-00.log"), kind_of("conn.log"));
        assert_eq!((kind_of("conn-summary.log"), kind_of("weird_stats.log")), (None, None));
        assert_eq!(micros("1700000000123").map(time_text).unwrap(), "2023-11-14 22:13:20.123000");
        for end in ["253402300799.000000", "253402300799000", "9999-12-31T23:59:59Z"] {
            assert_eq!(micros(end).map(time_text).unwrap(), "9999-12-31 23:59:59.000000");
        }
        // An empty or unset element is none, and a made-up long field name is cut.
        let mut header = Header::default();
        header.read(&format!("#fields\tanswers\t{}", "n".repeat(1000)));
        let record = header.record("a,(empty),-,b\tv").unwrap();
        assert_eq!(record.all("answers"), ["a", "b"]);
        assert!(record.0.keys().all(|name| name.len() <= LISTED));
    }

    #[test]
    fn what_a_line_makes_is_bounded_by_what_is_used_of_it() {
        let mut logs = Logs::default();
        let add = |logs: &mut Logs, kind: &str, line: &str| assert!(logs.add(kind, Record::json(line).unwrap()));
        add(&mut logs, "files", r#"{"ts":1.0,"fuid":"F1","extra":"not used"}"#);
        assert!(!logs.files[0].1 .0.contains_key("extra"));
        let http = r#"{"ts":1.0,"id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.1","host":"a.example","uri":"/go?to=http://b.example","resp_fuids":["F1","F2"]}"#;
        add(&mut logs, "http", http);
        assert_eq!(logs.web.len(), 1);
        assert_eq!(logs.web["F1"].as_ref().unwrap().0.as_ref(), "http://a.example/go?to=http://b.example");
        let ssl = r#"{"ts":1.0,"id.orig_h":"10.0.0.5","id.resp_h":"10.0.0.1","cert_chain_fps":["leaf","ca"],"client_cert_chain_fps":["mine"]}"#;
        add(&mut logs, "ssl", ssl);
        // Only the server's own certificate is listed, not those above it or the client's.
        for id in ["leaf", "ca", "mine"] {
            let many = vec![format!("{id}.{}", "a".repeat(100)); 90].join("\",\"");
            add(&mut logs, "x509", &format!(r#"{{"ts":1.0,"fingerprint":"{id}","certificate.subject":"CN={id}","san.dns":["{many}"]}}"#));
        }
        let rows = logs.certificate_rows();
        assert_eq!(rows.iter().map(|r| r.1[4].as_str()).collect::<Vec<_>>(), ["CN=leaf"]);
        assert_eq!(rows[0].1[9].chars().count(), VALUE + 1);
    }

    #[test]
    fn a_time_is_read_only_when_it_is_one() {
        assert_eq!(micros("1700000000.123456").map(time_text).unwrap(), "2023-11-14 22:13:20.123456");
        assert_eq!(micros("2023-11-14T22:13:20.02Z").map(time_text).unwrap(), "2023-11-14 22:13:20.020000");
        for bad in ["", "-1", "1e300", "NaN", "T", "2023-11-14T22:13", "99999999999999999-1-1T1:1:1", "2023-11-14T22:13:20+01:00"] {
            assert_eq!(micros(bad), None, "{bad}");
        }
    }
}
