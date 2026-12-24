//! Packet captures, read by the tshark of an installed Wireshark, run as a separate program. Its
//! tables all start with "pcap_", so disk, memory and capture runs of one case leave each other alone.
//!
//! A capture is untrusted input: tshark gets an argument list, looks no name up, and is never asked
//! to write out what was transferred (that can be live malware). Only packet fields are read.
use crate::case::{check_location, Case};
use crate::defs::Tool;
use crate::engine::{record, utc_text, Progress, TIMEOUT};
use crate::ingest::{self, quote, tool_tables};
use crate::pcapng::{self, Owners};
use crate::{evidence, process, stop, toolmgr, x509};
use anyhow::{bail, Context, Result};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::{BufRead, Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TOOLS: &str = include_str!("../pcap.yaml");
const SIGNER: &str = "CN=Wireshark Foundation,";
/// The longest value kept in a cell; a URL or TXT record can be made any length.
const LONGEST: usize = 4000;

/// This many ports of one address, or addresses at one port, tried in vain is a scan.
const MANY_TRIED: usize = 15;

/// This many connections to one login service within this time is more than a person makes.
const GUESSING_TRIES: usize = 100;
const GUESSING_SECONDS: f64 = 600.0;

/// The services that ask for a password at the start of a connection. Web ports are left out:
/// a browser opens hundreds of those.
fn login_service(port: u16) -> Option<&'static str> {
    Some(match port {
        21 => "FTP",
        22 => "SSH",
        23 => "Telnet",
        110 => "POP3",
        143 => "IMAP",
        445 => "SMB",
        993 => "IMAPS",
        995 => "POP3S",
        1433 => "SQL Server",
        3306 => "MySQL",
        3389 => "RDP",
        5432 => "PostgreSQL",
        5900 => "VNC",
        5985 | 5986 => "WinRM",
        _ => return None,
    })
}

/// The most of these, sorted by time, that fall within any `seconds`.
fn busiest(sorted: &[(f64, &str)], seconds: f64) -> usize {
    let (mut start, mut most) = (0, 0);
    for (end, (at, _)) in sorted.iter().enumerate() {
        while at - sorted[start].0 > seconds {
            start += 1;
        }
        most = most.max(end - start + 1);
    }
    most
}

/// The fields asked of tshark. Nothing here carries the bytes of what was transferred; a
/// certificate is part of how a connection is set up.
const FIELDS: [&str; 70] = [
    "frame.number", "frame.time_epoch", "frame.len", "frame.cap_len", "frame.protocols",
    "ip.src", "ip.dst", "ipv6.src", "ipv6.dst",
    "tcp.stream", "tcp.srcport", "tcp.dstport", "tcp.flags.syn", "tcp.flags.ack",
    "udp.stream", "udp.srcport", "udp.dstport",
    "dns.id", "dns.flags.response", "dns.flags.rcode", "dns.qry.name", "dns.qry.type",
    "dns.a", "dns.aaaa", "dns.cname", "dns.ptr.domain_name", "dns.txt",
    "http.request.method", "http.host", "http.request.full_uri", "http.user_agent", "http.referer",
    "http.response.code", "http.response.line", "http.request_in", "http.content_type", "http.content_length_header",
    "tls.handshake.type", "tls.handshake.extensions_server_name", "tls.handshake.ja3",
    // Who is who.
    "eth.src", "dhcp.option.hostname", "dhcp.hw.mac_addr", "dhcp.option.requested_ip_address", "dhcp.ip.your",
    "nbns.name", "nbns.flags.opcode", "ntlmssp.auth.username", "ntlmssp.auth.domain", "ntlmssp.auth.hostname",
    "kerberos.CNameString", "kerberos.msg_type",
    // What was sent to sign in without encryption.
    "http.authbasic", "ftp.request.command", "ftp.request.arg", "pop.request.command", "pop.request.parameter",
    "smtp.auth.username", "smtp.auth.password", "smtp.auth.username_password", "imap.request",
    // To tell apart the parts of packets that carry several messages.
    "http.request.uri", "tcp.seq", "dns.count.answers", "dns.count.auth_rr", "dns.count.add_rr", "dns.resp.type",
    // How a connection ended, and whose certificate it was.
    "tcp.flags.reset", "tcp.flags.fin", "tls.handshake.certificate",
];

/// The tables of a capture, for building the timeline.
pub fn tools() -> Result<Vec<Tool>> {
    Ok(serde_yaml_ng::from_str(TOOLS)?)
}

pub(crate) fn tshark() -> Result<PathBuf> {
    let programs = std::env::var_os("ProgramFiles").unwrap_or_else(|| r"C:\Program Files".into());
    let exe = PathBuf::from(programs).join("Wireshark").join("tshark.exe");
    if !exe.is_file() {
        bail!("Wireshark is not installed: {} is missing", exe.display());
    }
    if !toolmgr::signed_by(&exe, SIGNER)? {
        bail!("{} does not carry a valid Wireshark Foundation signature, so it is not run", exe.display());
    }
    Ok(exe)
}

/// Only the two capture formats: tshark would try many other file types on anything else.
pub(crate) fn check_format(path: &Path) -> Result<()> {
    let mut magic = [0u8; 4];
    std::fs::File::open(path)?.read_exact(&mut magic).context("this file is too short to be a capture")?;
    const KNOWN: [[u8; 4]; 5] = [
        [0xd4, 0xc3, 0xb2, 0xa1], [0xa1, 0xb2, 0xc3, 0xd4], // pcap, microseconds
        [0x4d, 0x3c, 0xb2, 0xa1], [0xa1, 0xb2, 0x3c, 0x4d], // pcap, nanoseconds
        [0x0a, 0x0d, 0x0d, 0x0a], // pcapng
    ];
    if !KNOWN.contains(&magic) {
        bail!("this is not a .pcap or .pcapng capture");
    }
    Ok(())
}

/// One packet as tshark prints it: every field is a list, as it may occur more than once.
pub(crate) struct Packet<'a>(&'a Map<String, Value>);

impl<'a> Packet<'a> {
    pub(crate) fn all(&self, field: &str) -> impl Iterator<Item = &'a str> {
        let name = field.replace('.', "_");
        self.0.get(&name).and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str)
    }

    pub(crate) fn get(&self, field: &str) -> &'a str {
        self.all(field).next().unwrap_or_default()
    }

    pub(crate) fn number(&self, field: &str) -> u64 {
        self.get(field).parse().unwrap_or(0)
    }

    pub(crate) fn is(&self, field: &str) -> bool {
        matches!(self.get(field), "True" | "1")
    }
}

/// "1700000000.020000000" -> "2023-11-14 22:13:20.020000" (UTC)
pub(crate) fn time_of(epoch: &str) -> String {
    let (seconds, fraction) = epoch.split_once('.').unwrap_or((epoch, ""));
    let Ok(seconds) = seconds.parse::<u32>() else { return String::new() };
    let Some(whole) = evidence::unix_time(Ok(UNIX_EPOCH + Duration::from_secs(seconds.into()))) else { return String::new() };
    let micros: String = fraction.chars().chain(std::iter::repeat('0')).take(6).collect();
    format!("{whole}.{micros}")
}

fn seconds_of(epoch: &str) -> f64 {
    epoch.parse().unwrap_or(0.0)
}

/// The layers that say who sent what to whom: up to an ICMP header, as what it quotes of another
/// packet does not count.
pub(crate) fn carried(protocols: &str) -> Vec<&str> {
    let mut layers: Vec<&str> = protocols.split(':').collect();
    if let Some(at) = layers.iter().position(|l| l.starts_with("icmp")) {
        layers.truncate(at + 1);
    }
    layers
}

/// The protocol carried by IP: "tcp", "udp", "icmp"... Taken from the innermost IP header, so that
/// traffic in a tunnel counts as that of the computers talking, not of the tunnel's two ends.
pub(crate) fn transport(protocols: &str) -> &str {
    let layers = carried(protocols);
    let Some(ip) = layers.iter().rposition(|l| *l == "ip" || *l == "ipv6") else { return "ip" };
    layers[ip + 1..].iter().find(|l| !l.starts_with("ipv6")).copied().unwrap_or("ip")
}

/// The value of a field that belongs to the innermost `layer`, where a tunnel repeats it.
pub(crate) fn inner<'a>(p: &Packet<'a>, layers: &[&str], layer: &str, field: &str) -> &'a str {
    let count = layers.iter().filter(|l| **l == layer).count();
    p.all(field).nth(count.saturating_sub(1)).unwrap_or_else(|| p.get(field))
}

/// Only what can be a host name is put beside an address; a packet can claim anything.
fn host_name(name: &str) -> bool {
    !name.is_empty() && name.len() <= 253 && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// "%E2%80%A6" of a header's filename* back to text.
fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let code = (bytes[i] == b'%').then(|| text.get(i + 1..i + 3).and_then(|h| u8::from_str_radix(h, 16).ok())).flatten();
        match code {
            Some(b) => {
                out.push(b);
                i += 3;
            }
            None => {
                out.push(bytes[i]);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn record_type(number: &str) -> &str {
    match number {
        "1" => "A",
        "2" => "NS",
        "5" => "CNAME",
        "6" => "SOA",
        "12" => "PTR",
        "15" => "MX",
        "16" => "TXT",
        "28" => "AAAA",
        "33" => "SRV",
        "64" => "SVCB",
        "65" => "HTTPS",
        "255" => "ANY",
        other => other,
    }
}

fn reply_code(number: &str) -> &str {
    match number {
        "0" => "answered",
        "1" => "format error",
        "2" => "server failure",
        "3" => "no such name",
        "5" => "refused",
        other => other,
    }
}

/// The name in a Content-Disposition header, which is what a download is saved as.
fn attachment(line: &str) -> Option<String> {
    let line = line.trim();
    if !line.get(..20)?.eq_ignore_ascii_case("content-disposition:") {
        return None;
    }
    let rest = &line[20..];
    // A ";" inside quotes is part of the name.
    let (mut parts, mut quoted, mut escaped, mut start) = (Vec::new(), false, false, 0);
    for (i, c) in rest.char_indices() {
        match c {
            '"' if !escaped => quoted = !quoted,
            ';' if !quoted => {
                parts.push(&rest[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        escaped = c == '\\' && !escaped;
    }
    parts.push(&rest[start..]);
    let parameter = |wanted: &str| {
        parts.iter().find_map(|part| {
            let (key, value) = part.split_once('=')?;
            key.trim().eq_ignore_ascii_case(wanted).then(|| value.trim().trim_matches('"'))
        })
    };
    // filename*=UTF-8''name is the one a browser uses when both are there.
    let name = parameter("filename*")
        .and_then(|v| v.splitn(3, '\'').nth(2))
        .map(percent_decoded)
        .or_else(|| parameter("filename").map(str::to_string))?;
    let name = name.trim().to_string();
    (!name.is_empty()).then_some(name)
}

/// The innermost source and destination addresses of a packet; empty when it has none.
pub(crate) fn ends<'a>(p: &Packet<'a>, layers: &[&str]) -> (&'a str, &'a str) {
    let v6 = layers.iter().rev().find(|l| **l == "ip" || **l == "ipv6") == Some(&"ipv6");
    let four = || (inner(p, layers, "ip", "ip.src"), inner(p, layers, "ip", "ip.dst"));
    let six = || (inner(p, layers, "ipv6", "ipv6.src"), inner(p, layers, "ipv6", "ipv6.dst"));
    let (first, other) = if v6 { (six(), four()) } else { (four(), six()) };
    if first.0.is_empty() { other } else { first }
}

#[derive(Default)]
struct Side {
    address: String,
    port: String,
    packets: u64,
    bytes: u64,
}

#[derive(Default)]
struct Conversation {
    protocol: String,
    stream: String,
    /// The side of the first packet, and the other.
    sides: [Side; 2],
    /// Which side opened it, once a TCP handshake says.
    opened_by: Option<usize>,
    /// The handshake was answered; which side reset it first; a side said it was done.
    accepted: bool,
    reset_by: Option<usize>,
    finished: bool,
    first: (f64, String),
    last: (f64, String),
    /// The processes whose packets these are, where the capture says.
    pids: BTreeSet<u32>,
}

impl Conversation {
    /// The index of the side that started it. Without a handshake, a low port answering a high one
    /// is taken to be the server, as a capture can begin in the middle.
    fn opener(&self) -> usize {
        let port = |i: usize| self.sides[i].port.parse::<u32>().unwrap_or(0);
        self.opened_by.unwrap_or_else(|| usize::from(port(0) > 0 && port(0) < 1024 && port(1) >= 1024))
    }

    /// How a TCP connection went, in the words used for Zeek's logs too.
    fn state(&self) -> &'static str {
        if self.protocol != "TCP" {
            return "";
        }
        let answered_by_reset = self.reset_by == Some(1 - self.opener());
        match (self.opened_by.is_some(), self.accepted) {
            (true, false) if answered_by_reset => "refused",
            (true, false) => "no answer",
            _ if self.reset_by.is_some() => "reset",
            _ if self.finished => "closed",
            (true, true) => "established",
            (false, _) => "no handshake",
        }
    }
}

struct Dns {
    time: String,
    client: String,
    server: String,
    query: String,
    kind: String,
    reply: String,
    answers: Vec<String>,
    frame: u64,
}

#[derive(Default)]
struct Http {
    time: String,
    client: String,
    server: String,
    port: String,
    method: String,
    host: String,
    url: String,
    agent: String,
    referrer: String,
    status: String,
    content_type: String,
    content_length: String,
    file_name: String,
    frame: u64,
    filter: String,
    pid: Option<u32>,
}

struct Tls {
    time: String,
    client: String,
    server: String,
    port: String,
    name: String,
    ja3: String,
    ja4: String,
    frame: u64,
    filter: String,
    pid: Option<u32>,
}

/// A certificate a server showed.
struct Shown {
    time: String,
    client: String,
    server: String,
    port: String,
    certificate: x509::Certificate,
    sha256: String,
    filter: String,
    pid: Option<u32>,
}

/// What a local address is known as.
#[derive(Default)]
struct Host {
    mac: String,
    names: BTreeSet<String>,
    users: BTreeSet<String>,
    seen: BTreeSet<&'static str>,
}

struct Credential {
    time: String,
    protocol: &'static str,
    client: String,
    server: String,
    user: String,
    password: String,
    filter: String,
}

/// Everything gathered from the packets, one at a time.
#[derive(Default)]
struct Capture {
    packets: u64,
    bytes: u64,
    without_ip: u64,
    first: (f64, String),
    last: (f64, String),
    conversations: Vec<Conversation>,
    by_key: HashMap<(String, String), usize>,
    dns: Vec<Dns>,
    /// The latest row of a question: conversation, id, name and type.
    asked: HashMap<(String, String, String, String), usize>,
    /// Answers already listed, by the question's row.
    answered: HashSet<(usize, String)>,
    http: Vec<Http>,
    /// Requests of a conversation still waiting for their responses, which come in the same order.
    waiting: HashMap<String, VecDeque<usize>>,
    /// Where the last whole web message of each direction of a conversation was.
    whole: HashMap<(String, String, String), u64>,
    /// Directions whose unfinished message was already taken.
    cut: HashSet<(String, String, String)>,
    tls: Vec<Tls>,
    greeted: HashSet<(String, String, String)>,
    certificates: Vec<Shown>,
    /// Server address, port and certificate already listed.
    shown: HashSet<(String, String, String)>,
    /// Names the capture itself gives an address: DNS answers, TLS server names, HTTP hosts.
    names: HashMap<String, BTreeSet<String>>,
    /// Addresses with more names than are listed.
    crowded: HashSet<String>,
    hosts: BTreeMap<IpAddr, Host>,
    /// What DHCP told of a network card: the name it gave itself and the address it got.
    leases: BTreeMap<String, (BTreeSet<String>, BTreeSet<IpAddr>)>,
    credentials: Vec<Credential>,
    /// The user name a conversation sent, waiting for its password.
    signing_in: HashMap<String, String>,
    owners: Owners,
    /// The file's records do not line up with tshark's frames, so no packet can be given a process.
    unmatched: bool,
}

impl Capture {
    fn named(&mut self, address: &str, name: &str) {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if !host_name(&name) || name.parse::<IpAddr>().is_ok() || address.is_empty() {
            return;
        }
        let names = self.names.entry(address.to_string()).or_default();
        if names.len() < 20 {
            names.insert(name);
        } else if !names.contains(&name) {
            self.crowded.insert(address.to_string());
        }
    }

    fn add(&mut self, p: &Packet) {
        self.packets += 1;
        self.bytes += p.number("frame.len");
        let epoch = p.get("frame.time_epoch");
        let (at, time) = (seconds_of(epoch), time_of(epoch));
        if !time.is_empty() {
            if self.first.1.is_empty() || at < self.first.0 {
                self.first = (at, time.clone());
            }
            if at >= self.last.0 {
                self.last = (at, time.clone());
            }
        }
        self.lease(p);
        let protocols = p.get("frame.protocols");
        let layers = carried(protocols);
        let kind = transport(protocols);
        let (source, destination) = ends(p, &layers);
        if source.is_empty() || destination.is_empty() {
            self.without_ip += 1;
            return;
        }
        let of = |field: &str| inner(p, &layers, kind, field);
        let (stream, from, to) = match kind {
            "tcp" => (of("tcp.stream"), of("tcp.srcport"), of("tcp.dstport")),
            "udp" => (of("udp.stream"), of("udp.srcport"), of("udp.dstport")),
            _ => ("", "", ""),
        };
        let pair = if stream.is_empty() {
            let mut both = [source, destination];
            both.sort_unstable();
            both.join(" ")
        } else {
            stream.to_string()
        };
        self.talk(p, kind, (stream, pair), (source, from), (destination, to), (at, &time));
        self.who(p, source, inner(p, &layers, "eth", "eth.src"));
        // What an ICMP message quotes of another packet is not a lookup or request of its own.
        if kind == "tcp" || kind == "udp" {
            let flow = format!("{kind}.stream == {stream}");
            self.lookup(p, &flow, source, destination, &time);
            self.sign_in(p, &flow, source, destination, &time);
            // SSDP borrows the shape of HTTP to find devices; it is not a web request.
            if !protocols.split(':').any(|x| x == "ssdp") {
                if p.get("http.request.method") != "" || p.get("http.response.code") != "" {
                    self.whole.insert((flow.clone(), source.to_string(), from.to_string()), p.number("tcp.seq"));
                }
                self.web(p, &flow, (source, destination), (from, to), &time);
            }
            self.greeting(p, &flow, source, destination, to, &time);
            self.certificate(p, &flow, (source, destination), from, &time);
        }
    }

    /// A packet of the second pass, which shows messages by their headers alone. The first one
    /// after the last whole message of its direction is one that never finished: a download cut
    /// short, or a body still being sent when the capture ended. Anything later is inside its
    /// body, however much it looks like a message.
    fn unfinished(&mut self, p: &Packet) {
        let protocols = p.get("frame.protocols");
        let layers = carried(protocols);
        let (source, destination) = ends(p, &layers);
        let of = |field: &str| inner(p, &layers, "tcp", field);
        let (from, to) = (of("tcp.srcport"), of("tcp.dstport"));
        let flow = format!("tcp.stream == {}", of("tcp.stream"));
        let key = (flow.clone(), source.to_string(), from.to_string());
        if source.is_empty() || p.number("tcp.seq") <= self.whole.get(&key).copied().unwrap_or(0) || !self.cut.insert(key) {
            return;
        }
        let time = time_of(p.get("frame.time_epoch"));
        self.web(p, &flow, (source, destination), (from, to), &time);
    }

    fn talk(&mut self, p: &Packet, kind: &str, (stream, pair): (&str, String), from: (&str, &str), to: (&str, &str), (at, time): (f64, &str)) {
        let next = self.conversations.len();
        let index = *self.by_key.entry((kind.to_string(), pair)).or_insert(next);
        if index == next {
            let side = |(address, port): (&str, &str)| Side { address: address.into(), port: port.into(), ..Side::default() };
            self.conversations.push(Conversation {
                protocol: kind.to_ascii_uppercase(),
                stream: if stream.is_empty() { String::new() } else { format!("{kind}.stream == {stream}") },
                sides: [side(from), side(to)],
                first: (at, time.to_string()),
                last: (at, time.to_string()),
                ..Conversation::default()
            });
        }
        let c = &mut self.conversations[index];
        c.pids.extend(self.owners.of(p.number("frame.number")));
        let who = usize::from(!(c.sides[0].address == from.0 && c.sides[0].port == from.1));
        c.sides[who].packets += 1;
        c.sides[who].bytes += p.number("frame.len");
        if at < c.first.0 {
            c.first = (at, time.to_string());
        }
        if at > c.last.0 {
            c.last = (at, time.to_string());
        }
        if kind == "tcp" {
            if p.is("tcp.flags.syn") {
                c.opened_by = Some(if p.is("tcp.flags.ack") { 1 - who } else { who });
                c.accepted |= p.is("tcp.flags.ack");
            }
            if p.is("tcp.flags.reset") {
                c.reset_by.get_or_insert(who);
            }
            c.finished |= p.is("tcp.flags.fin");
        }
    }

    /// The certificate a server shows, the first of its chain. TLS 1.3 sends it encrypted.
    fn certificate(&mut self, p: &Packet, flow: &str, (source, destination): (&str, &str), from: &str, time: &str) {
        let Some(hex) = p.all("tls.handshake.certificate").next() else { return };
        let stream = flow
            .split_once(".stream == ")
            .and_then(|(kind, number)| self.by_key.get(&(kind.to_string(), number.to_string())))
            .map(|&i| &self.conversations[i]);
        // One sent by the side that opened the connection is the client's own.
        if stream.is_some_and(|c| c.sides[c.opener()].address == source && c.sides[c.opener()].port == from) {
            return;
        }
        let digits: Vec<u8> = hex.chars().filter_map(|c| c.to_digit(16)).map(|d| d as u8).collect();
        let der: Vec<u8> = digits.chunks_exact(2).map(|pair| pair[0] << 4 | pair[1]).collect();
        let sha256: String = Sha256::digest(&der).iter().map(|b| format!("{b:02x}")).collect();
        if !self.shown.insert((source.to_string(), from.to_string(), sha256.clone())) {
            return;
        }
        let Some(certificate) = x509::parse(&der) else { return };
        self.certificates.push(Shown {
            time: time.into(),
            client: destination.into(),
            server: source.into(),
            port: from.into(),
            certificate,
            sha256,
            filter: flow.into(),
            pid: self.owners.of(p.number("frame.number")),
        });
    }

    /// What stands out of the traffic as a whole, one row a finding.
    fn notices(&self) -> Vec<Vec<String>> {
        let mut found = Vec::new();
        let row = |time: &str, notice: &str, source: &str, destination: &str, port: &str, detail: String, filter: &str| {
            [time, notice, source, destination, port, &detail, filter].map(String::from).to_vec()
        };
        // Connection attempts that nothing accepted, by who tried whom (a port scan) and by who
        // tried which port (a sweep for one service).
        type Tried<'a> = BTreeMap<(&'a str, &'a str), (BTreeSet<&'a str>, (f64, &'a str))>;
        let (mut hosts, mut services) = (Tried::new(), Tried::new());
        let mut open: HashMap<(&str, &str), BTreeSet<&str>> = HashMap::new();
        for c in self.conversations.iter().filter(|c| c.protocol == "TCP" && c.opened_by.is_some()) {
            let (from, to) = (&c.sides[c.opener()], &c.sides[1 - c.opener()]);
            let (source, target, port) = (from.address.as_str(), to.address.as_str(), to.port.as_str());
            if c.accepted {
                open.entry((source, target)).or_default().insert(port);
                continue;
            }
            for (map, key, value) in [(&mut hosts, (source, target), port), (&mut services, (source, port), target)] {
                let entry = map.entry(key).or_insert_with(|| (BTreeSet::new(), (c.first.0, c.first.1.as_str())));
                entry.0.insert(value);
                if c.first.0 < entry.1 .0 {
                    entry.1 = (c.first.0, c.first.1.as_str());
                }
            }
        }
        let some = |set: &BTreeSet<&str>| {
            let mut all: Vec<&str> = set.iter().copied().collect();
            all.sort_by_key(|v| (v.parse::<u32>().unwrap_or(u32::MAX), *v));
            let more = if all.len() > 20 { ", …" } else { "" };
            format!("{}{more}", all[..all.len().min(20)].join(", "))
        };
        for ((source, target), (ports, (_, first))) in &hosts {
            if ports.len() < MANY_TRIED {
                continue;
            }
            let answered = open.get(&(*source, *target)).map(|o| format!("; open: {}", some(o))).unwrap_or_default();
            let detail = format!("{} ports tried with no answer or refused: {}{answered}", ports.len(), some(ports));
            found.push(row(first, "Port scan", source, target, "", detail, ""));
        }
        for ((source, port), (targets, (_, first))) in &services {
            if targets.len() >= MANY_TRIED {
                let detail = format!("{} addresses tried with no answer or refused: {}", targets.len(), some(targets));
                found.push(row(first, "Address sweep", source, "", port, detail, ""));
            }
        }

        // Very many connections from one address to one place where a password is asked for.
        let mut logins: BTreeMap<(&str, &str, u16), Vec<(f64, &str)>> = BTreeMap::new();
        for c in self.conversations.iter().filter(|c| c.protocol == "TCP" && c.opened_by.is_some()) {
            let (from, to) = (&c.sides[c.opener()], &c.sides[1 - c.opener()]);
            let Ok(port) = to.port.parse::<u16>() else { continue };
            if login_service(port).is_some() {
                logins.entry((from.address.as_str(), to.address.as_str(), port)).or_default().push((c.first.0, c.first.1.as_str()));
            }
        }
        for ((source, target, port), mut tried) in logins {
            tried.sort_by(|a, b| a.0.total_cmp(&b.0));
            let at_once = busiest(&tried, GUESSING_SECONDS);
            if at_once < GUESSING_TRIES {
                continue;
            }
            let (first, last) = (tried[0].1, tried[tried.len() - 1].1);
            let detail = format!(
                "{} connections to {} (port {port}), {at_once} of them within {} minutes; from {first} to {last}",
                tried.len(),
                login_service(port).unwrap_or_default(),
                GUESSING_SECONDS as u64 / 60
            );
            let ip = if source.contains(':') { "ipv6" } else { "ip" };
            let filter = format!("{ip}.src == {source} && {ip}.dst == {target} && tcp.dstport == {port}");
            found.push(row(first, "Possible password guessing", source, target, &port.to_string(), detail, &filter));
        }

        // Data carried out as names: very many, or very long, names under one domain.
        let mut under: BTreeMap<(&str, String), (BTreeSet<String>, BTreeSet<String>, &str)> = BTreeMap::new();
        for d in &self.dns {
            let name = d.query.trim_end_matches('.').to_ascii_lowercase();
            if name.ends_with(".arpa") || name.ends_with(".local") {
                continue;
            }
            let labels: Vec<&str> = name.split('.').collect();
            if labels.len() < 3 {
                continue;
            }
            let domain = labels[labels.len() - 2..].join(".");
            let before = name[..name.len() - domain.len() - 1].to_string();
            let entry = under.entry((&d.client, domain)).or_insert_with(|| (BTreeSet::new(), BTreeSet::new(), &d.time));
            if matches!(d.kind.as_str(), "TXT" | "NULL") {
                entry.1.insert(before.clone());
            }
            entry.0.insert(before);
        }
        for ((client, domain), (names, texts, first)) in &under {
            let average = names.iter().map(String::len).sum::<usize>() / names.len().max(1);
            if (names.len() >= 30 && average >= 24) || (names.len() >= 10 && average >= 45) || texts.len() >= 20 {
                let detail = format!("{} different names under {domain}, {average} characters before it on average, {} asked for text records", names.len(), texts.len());
                found.push(row(first, "Looks like DNS tunneling", client, domain, "53", detail, ""));
            }
        }

        for s in &self.certificates {
            let c = &s.certificate;
            let mut say = |notice: &str, detail: String| found.push(row(&s.time, notice, &s.server, &s.client, &s.port, detail, &s.filter));
            if c.self_signed {
                say("Self-signed certificate", c.subject.clone());
            }
            let now = s.time.get(..19).unwrap_or_default();
            let dated = !now.is_empty() && !c.not_before.is_empty() && !c.not_after.is_empty();
            if dated && (now > c.not_after.as_str() || now < c.not_before.as_str()) {
                say("Certificate not valid at the time", format!("{}, valid {} to {}", c.subject, c.not_before, c.not_after));
            }
        }
        found.sort();
        found
    }

    fn lookup(&mut self, p: &Packet, flow: &str, source: &str, destination: &str, time: &str) {
        let names: Vec<&str> = p.all("dns.qry.name").collect();
        if names.is_empty() {
            return;
        }
        // One TCP segment can carry several messages; each field then lists all of them in order.
        let ids: Vec<&str> = p.all("dns.id").collect();
        let messages = if names.len() == ids.len() { ids.len() } else { 1 };
        // A web server can send anything shaped like an answer; it is not a lookup that was made.
        let web = p.get("frame.protocols").split(':').any(|l| l == "http" || l == "http2");
        let nth = |field: &str, i: usize| p.all(field).nth(i).unwrap_or_else(|| p.get(field));
        let count = |field: &str, i: usize| nth(field, i).parse::<usize>().unwrap_or(0);
        let mut records = p.all("dns.resp.type");
        let (mut a, mut aaaa) = (p.all("dns.a"), p.all("dns.aaaa"));
        let (mut cname, mut ptr, mut txt) = (p.all("dns.cname"), p.all("dns.ptr.domain_name"), p.all("dns.txt"));
        // A TXT record can hold several strings, which only one record can be given for certain.
        let one_text = p.all("dns.resp.type").filter(|t| *t == "16").count() == 1;
        for (i, name) in names.iter().enumerate().take(messages) {
            let answer_count = count("dns.count.answers", i);
            let all = answer_count + count("dns.count.auth_rr", i) + count("dns.count.add_rr", i);
            let (mut answers, mut addresses) = (Vec::new(), Vec::new());
            // Records come answers first. The other sections name servers and hints, not what was asked.
            for record in 0..all {
                let Some(kind) = records.next() else { break };
                let found: Vec<String> = match kind {
                    "1" => a.next().map(str::to_string).into_iter().collect(),
                    "28" => aaaa.next().map(str::to_string).into_iter().collect(),
                    "5" => cname.next().map(|c| format!("CNAME {c}")).into_iter().collect(),
                    "12" => ptr.next().map(str::to_string).into_iter().collect(),
                    "16" if one_text => txt.by_ref().map(|t| format!("TXT {t}")).collect(),
                    "16" => txt.next().map(|t| format!("TXT {t}")).into_iter().collect(),
                    _ => Vec::new(),
                };
                if record < answer_count {
                    if matches!(kind, "1" | "28") {
                        addresses.extend(found.iter().cloned());
                    }
                    answers.extend(found);
                }
            }
            let response = matches!(nth("dns.flags.response", i), "True" | "1");
            let kind = record_type(nth("dns.qry.type", i));
            let key = (flow.to_string(), nth("dns.id", i).to_string(), name.to_ascii_lowercase(), kind.to_string());
            let existing = self.asked.get(&key).copied();
            let unanswered = existing.filter(|&x| self.dns[x].reply == "no reply");
            // A repeated question adds nothing.
            if !response && unanswered.is_some() {
                continue;
            }
            let mut reply = reply_code(nth("dns.flags.rcode", i)).to_string();
            if web {
                reply.push_str(" (inside HTTP)");
            }
            let signature = format!("{reply} {}", answers.join(", "));
            // Neither does a repeated answer. A different one to the same question is kept: that is
            // what a forged answer looks like.
            if response && existing.is_some_and(|x| self.answered.contains(&(x, signature.clone()))) {
                continue;
            }
            let at = match unanswered {
                Some(x) => x,
                None => {
                    let (client, server) = if response { (destination, source) } else { (source, destination) };
                    self.dns.push(Dns {
                        time: time.into(),
                        client: client.into(),
                        server: server.into(),
                        query: name.to_string(),
                        kind: kind.into(),
                        reply: "no reply".into(),
                        answers: Vec::new(),
                        frame: p.number("frame.number"),
                    });
                    let row = self.dns.len() - 1;
                    // A second, different answer stays beside the question already on record.
                    if !response || existing.is_none() {
                        self.asked.insert(key, row);
                    }
                    row
                }
            };
            if !response {
                continue;
            }
            self.answered.insert((existing.unwrap_or(at), signature));
            if !web {
                for address in &addresses {
                    self.named(address, name);
                }
            }
            self.dns[at].reply = reply;
            self.dns[at].answers = answers;
        }
    }

    fn web(&mut self, p: &Packet, flow: &str, (source, destination): (&str, &str), (from, to): (&str, &str), time: &str) {
        let frame = p.number("frame.number");
        let methods: Vec<&str> = p.all("http.request.method").collect();
        // Several requests can share one packet, and each field then lists what those that have it
        // said. A list shorter than that of the methods cannot be shared out among them.
        let each = |field: &str| {
            let values: Vec<&str> = p.all(field).collect();
            if values.len() == methods.len() { values } else { Vec::new() }
        };
        let (hosts, urls, uris) = (each("http.host"), each("http.request.full_uri"), each("http.request.uri"));
        let (agents, referrers) = (each("http.user_agent"), each("http.referer"));
        for (i, method) in methods.iter().enumerate() {
            let part = |values: &[&str]| values.get(i).copied().unwrap_or_default().to_string();
            let host = part(&hosts);
            let bare = host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host.as_str(), |(h, _)| h);
            self.named(destination, bare);
            self.waiting.entry(flow.to_string()).or_default().push_back(self.http.len());
            self.http.push(Http {
                time: time.into(),
                client: source.into(),
                server: destination.into(),
                port: to.into(),
                method: method.to_string(),
                // Without a Host header there is no full address, only the path.
                url: urls.get(i).or(uris.get(i)).map(|u| u.to_string()).unwrap_or_default(),
                agent: part(&agents),
                referrer: part(&referrers),
                host,
                frame,
                filter: flow.into(),
                pid: self.owners.of(frame),
                ..Http::default()
            });
        }
        // 100 and the like only say to go on; the answer itself follows.
        let finals: Vec<&str> = p.all("http.response.code").filter(|s| !matches!(*s, "100" | "102" | "103")).collect();
        let of_each = |field: &str| {
            let values: Vec<&str> = p.all(field).collect();
            if values.len() == finals.len() { values } else { Vec::new() }
        };
        let (types, lengths) = (of_each("http.content_type"), of_each("http.content_length_header"));
        let file_name = (finals.len() == 1).then(|| p.all("http.response.line").find_map(attachment)).flatten();
        for (i, status) in finals.iter().enumerate() {
            let at = self.waiting.get_mut(flow).and_then(VecDeque::pop_front).unwrap_or_else(|| {
                // The request is not in the capture.
                self.http.push(Http {
                    time: time.into(),
                    client: destination.into(),
                    server: source.into(),
                    port: from.into(),
                    url: p.get("http.request.full_uri").into(),
                    frame,
                    filter: flow.into(),
                    pid: self.owners.of(frame),
                    ..Http::default()
                });
                self.http.len() - 1
            });
            let row = &mut self.http[at];
            row.status = status.to_string();
            row.content_type = types.get(i).copied().unwrap_or_default().into();
            row.content_length = lengths.get(i).copied().unwrap_or_default().into();
            row.file_name = file_name.clone().unwrap_or_default();
        }
    }

    fn greeting(&mut self, p: &Packet, flow: &str, source: &str, destination: &str, port: &str, time: &str) {
        // 1 is the client's greeting, which names the server it wants.
        if !p.all("tls.handshake.type").any(|t| t == "1") {
            return;
        }
        let name = p.get("tls.handshake.extensions_server_name");
        if !self.greeted.insert((flow.into(), name.into(), p.get("tls.handshake.ja3").into())) {
            return;
        }
        self.named(destination, name);
        self.tls.push(Tls {
            time: time.into(),
            client: source.into(),
            server: destination.into(),
            port: port.into(),
            name: name.into(),
            ja3: p.get("tls.handshake.ja3").into(),
            ja4: p.get("tls.handshake.ja4").into(),
            frame: p.number("frame.number"),
            filter: flow.into(),
            pid: self.owners.of(p.number("frame.number")),
        });
    }

    /// DHCP, where a computer says its own name, often before it has an address.
    fn lease(&mut self, p: &Packet) {
        let mac = p.get("dhcp.hw.mac_addr");
        if mac.is_empty() {
            return;
        }
        let lease = self.leases.entry(mac.to_string()).or_default();
        lease.0.extend(p.all("dhcp.option.hostname").map(String::from));
        for field in ["dhcp.option.requested_ip_address", "dhcp.ip.your"] {
            lease.1.extend(p.all(field).filter_map(|a| a.parse::<IpAddr>().ok()).filter(|a| !a.is_unspecified()));
        }
    }

    /// What a local address shows of itself.
    fn who(&mut self, p: &Packet, source: &str, mac: &str) {
        let Ok(ip) = source.parse::<IpAddr>() else { return };
        if crate::links::public(source) || ip.is_unspecified() || ip.is_loopback() || ip.is_multicast() {
            return;
        }
        let host = self.hosts.entry(ip).or_default();
        if host.mac.is_empty() {
            host.mac = mac.into();
        }
        // 5, 8 and 9 register or refresh the sender's own name; a query asks for another's.
        if matches!(p.get("nbns.flags.opcode"), "5" | "8" | "9") {
            for name in p.all("nbns.name") {
                let name = name.split('<').next().unwrap_or_default().trim();
                if !name.is_empty() && name != "*" && host.names.len() < 20 {
                    host.names.insert(name.to_string());
                    host.seen.insert("NetBIOS");
                }
            }
        }
        let known = |value: &&str| !value.is_empty() && *value != "NULL";
        if let Some(user) = Some(p.get("ntlmssp.auth.username")).filter(known) {
            let domain = Some(p.get("ntlmssp.auth.domain")).filter(known);
            host.users.insert(domain.map_or_else(|| user.to_string(), |d| format!("{d}\\{user}")));
            host.seen.insert("NTLM");
        }
        if let Some(name) = Some(p.get("ntlmssp.auth.hostname")).filter(known) {
            host.names.insert(name.to_string());
            host.seen.insert("NTLM");
        }
        // 10 and 12 are what a client sends to Kerberos.
        if matches!(p.get("kerberos.msg_type"), "10" | "12") {
            if let Some(name) = Some(p.get("kerberos.CNameString")).filter(known) {
                // A name ending in $ is the computer's own account.
                match name.strip_suffix('$') {
                    Some(computer) => host.names.insert(computer.to_string()),
                    None => host.users.insert(name.to_string()),
                };
                host.seen.insert("Kerberos");
            }
        }
    }

    /// User names and passwords that went over the network as they are.
    fn sign_in(&mut self, p: &Packet, flow: &str, source: &str, destination: &str, time: &str) {
        let mut found = Vec::new();
        if let Some((user, password)) = p.get("http.authbasic").split_once(':') {
            found.push(("HTTP Basic", user.to_string(), password.to_string()));
        }
        for (protocol, command, argument) in [("FTP", "ftp.request.command", "ftp.request.arg"), ("POP3", "pop.request.command", "pop.request.parameter")] {
            match p.get(command).to_ascii_uppercase().as_str() {
                "USER" => drop(self.signing_in.insert(flow.to_string(), p.get(argument).to_string())),
                "PASS" => found.push((protocol, self.signing_in.remove(flow).unwrap_or_default(), p.get(argument).to_string())),
                _ => {}
            }
        }
        let (user, password) = (p.get("smtp.auth.username"), p.get("smtp.auth.password"));
        if !password.is_empty() {
            let user = if user.is_empty() { self.signing_in.remove(flow).unwrap_or_default() } else { user.to_string() };
            found.push(("SMTP", user, password.to_string()));
        } else if !user.is_empty() {
            self.signing_in.insert(flow.to_string(), user.to_string());
        }
        if !p.get("smtp.auth.username_password").is_empty() {
            found.push(("SMTP", p.get("smtp.auth.username_password").to_string(), String::new()));
        }
        // "a1 LOGIN name password"
        let mut words = p.get("imap.request").split_whitespace().skip(1);
        if words.next().is_some_and(|w| w.eq_ignore_ascii_case("login")) {
            let unquoted = |w: Option<&str>| w.unwrap_or_default().trim_matches('"').to_string();
            let user = unquoted(words.next());
            found.push(("IMAP", user, unquoted(words.next())));
        }
        for (protocol, user, password) in found {
            self.credentials.push(Credential {
                time: time.into(),
                protocol,
                client: source.into(),
                server: destination.into(),
                user,
                password,
                filter: flow.into(),
            });
        }
    }

    /// The names of the processes, the latest one said of a PID.
    fn process_names(&self) -> HashMap<u32, &str> {
        self.owners.processes.iter().map(|p| (p.pid, p.name.as_str())).collect()
    }

    /// The "PID" and "Process" cells for what belongs to these processes.
    fn who_ran(names: &HashMap<u32, &str>, pids: impl IntoIterator<Item = u32>) -> [String; 2] {
        let (ids, called): (Vec<String>, Vec<&str>) = pids.into_iter().map(|p| (p.to_string(), names.get(&p).copied().unwrap_or_default())).unzip();
        let called: BTreeSet<&str> = called.into_iter().filter(|n| !n.is_empty()).collect();
        [ids.join(", "), called.into_iter().collect::<Vec<_>>().join(", ")]
    }

    /// Put the process beside each row of the tables that name the conversation they came from.
    fn attribute(&self, tables: &mut [(&'static str, Vec<&'static str>, Vec<Vec<String>>)]) {
        let names = self.process_names();
        let of: HashMap<&str, &BTreeSet<u32>> = self.conversations.iter().map(|c| (c.stream.as_str(), &c.pids)).collect();
        for (_, columns, rows) in tables {
            let Some(filter) = columns.iter().position(|c| *c == "WiresharkFilter") else { continue };
            columns.extend(["PID", "Process"]);
            for row in rows {
                let pids = of.get(row[filter].as_str()).filter(|_| !self.unmatched).into_iter().flat_map(|p| p.iter().copied());
                let cells = Self::who_ran(&names, pids);
                row.extend(cells);
            }
        }
    }

    /// One row a process: what the capture says of it and where its packets went.
    fn processes(&self) -> Vec<Vec<String>> {
        if self.unmatched && self.owners.processes.is_empty() {
            return Vec::new();
        }
        let names = self.process_names();
        let counts = if self.unmatched { BTreeMap::new() } else { self.owners.counts() };
        let mut reached: HashMap<u32, BTreeSet<String>> = HashMap::new();
        for c in &self.conversations {
            let to = &c.sides[1 - c.opener()];
            let to = if to.port.is_empty() { to.address.clone() } else { format!("{} port {}", to.address, to.port) };
            for &pid in c.pids.iter().filter(|_| !self.unmatched) {
                reached.entry(pid).or_default().insert(to.clone());
            }
        }
        let connections = |pid: u32| {
            let all = reached.get(&pid);
            let mut listed = all.into_iter().flatten().take(30).cloned().collect::<Vec<_>>().join(", ");
            if all.is_some_and(|a| a.len() > 30) {
                listed.push_str(", (more not listed)");
            }
            listed
        };
        let described: HashSet<u32> = names.keys().copied().collect();
        // A process can have packets and no description, such as the system's own.
        let unnamed = counts.keys().filter(|p| !described.contains(p)).map(|&pid| pcapng::Process { pid, ..pcapng::Process::default() });
        let mut all: Vec<pcapng::Process> = self.owners.processes.iter().cloned().chain(unnamed).collect();
        all.sort_by_key(|p| (p.started.unwrap_or(u64::MAX), p.pid));
        all.iter()
            .map(|p| {
                let started = p.started.map(|ns| time_of(&format!("{}.{:09}", ns / 1_000_000_000, ns % 1_000_000_000)));
                vec![
                    started.unwrap_or_default(),
                    p.pid.to_string(),
                    p.name.clone(),
                    p.path.clone(),
                    p.command_line.clone(),
                    crate::chain::decoded_command(&p.command_line).unwrap_or_default(),
                    p.parent.map(|x| x.to_string()).unwrap_or_default(),
                    p.parent.and_then(|x| names.get(&x)).map(|n| n.to_string()).unwrap_or_default(),
                    p.user.clone(),
                    counts.get(&p.pid).copied().unwrap_or(0).to_string(),
                    connections(p.pid),
                ]
            })
            .collect()
    }

    /// Each table as (id, column names, rows).
    fn tables(&self, file: &Path, sha256: &str) -> Vec<(&'static str, Vec<&'static str>, Vec<Vec<String>>)> {
        let mut info = vec![("File", file.to_string_lossy().into_owned()), ("SHA-256", sha256.to_string())];
        info.extend([
            ("Packets", self.packets.to_string()),
            ("Bytes on the wire", self.bytes.to_string()),
            ("Packets without an IP address (ARP and the like)", self.without_ip.to_string()),
            ("First packet (UTC)", self.first.1.clone()),
            ("Last packet (UTC)", self.last.1.clone()),
        ]);
        let info = info.into_iter().map(|(name, value)| vec![name.to_string(), value]).collect();

        // Each address's names are put together once, not once a conversation.
        let listed: HashMap<&str, String> = self
            .names
            .iter()
            .map(|(address, names)| {
                let mut all = names.iter().map(String::as_str).collect::<Vec<_>>().join(", ");
                if self.crowded.contains(address) {
                    all.push_str(", (more not listed)");
                }
                (address.as_str(), all)
            })
            .collect();
        let process_names = self.process_names();
        let ran = |pid: Option<u32>| Self::who_ran(&process_names, pid.filter(|_| !self.unmatched));
        let mut conversations: Vec<&Conversation> = self.conversations.iter().collect();
        conversations.sort_by(|a, b| a.first.0.total_cmp(&b.first.0));
        let conversations = conversations
            .into_iter()
            .map(|c| {
                let opener = c.opener();
                let (from, to) = (&c.sides[opener], &c.sides[1 - opener]);
                vec![
                    c.first.1.clone(),
                    c.last.1.clone(),
                    format!("{:.3}", (c.last.0 - c.first.0).max(0.0)),
                    c.protocol.clone(),
                    from.address.clone(),
                    from.port.clone(),
                    to.address.clone(),
                    to.port.clone(),
                    (from.packets + to.packets).to_string(),
                    from.bytes.to_string(),
                    to.bytes.to_string(),
                    listed.get(to.address.as_str()).cloned().unwrap_or_default(),
                    c.state().to_string(),
                    c.stream.clone(),
                ]
                .into_iter()
                .chain(Self::who_ran(&process_names, c.pids.iter().copied().filter(|_| !self.unmatched)))
                .collect()
            })
            .collect();
        let dns = self
            .dns
            .iter()
            .map(|d| {
                vec![d.time.clone(), d.client.clone(), d.server.clone(), d.query.clone(), d.kind.clone(), d.reply.clone(), d.answers.join(", "), d.frame.to_string()]
            })
            .collect();
        // Unfinished messages were added last.
        let mut requests: Vec<&Http> = self.http.iter().collect();
        requests.sort_by(|a, b| a.time.cmp(&b.time));
        let http = requests
            .into_iter()
            .map(|h| {
                vec![
                    h.time.clone(), h.client.clone(), h.server.clone(), h.port.clone(), h.method.clone(), h.host.clone(), h.url.clone(),
                    h.status.clone(), h.content_type.clone(), h.content_length.clone(), h.file_name.clone(), h.agent.clone(),
                    h.referrer.clone(), h.frame.to_string(), h.filter.clone(),
                ]
                .into_iter()
                .chain(ran(h.pid))
                .collect()
            })
            .collect();
        let tls = self
            .tls
            .iter()
            .map(|t| {
                vec![
                    t.time.clone(), t.client.clone(), t.server.clone(), t.port.clone(), t.name.clone(), t.ja3.clone(), t.ja4.clone(),
                    t.frame.to_string(), t.filter.clone(),
                ]
                .into_iter()
                .chain(ran(t.pid))
                .collect()
            })
            .collect();
        let mut hosts = self.hosts.iter().map(|(ip, h)| (*ip, (h.mac.clone(), h.names.clone(), h.users.clone(), h.seen.clone()))).collect::<BTreeMap<_, _>>();
        for (mac, (names, addresses)) in &self.leases {
            for ip in addresses {
                let host = hosts.entry(*ip).or_default();
                host.0 = mac.clone();
                if !names.is_empty() {
                    host.1.extend(names.iter().cloned());
                    host.3.insert("DHCP");
                }
            }
        }
        let joined = |set: &BTreeSet<String>| set.iter().cloned().collect::<Vec<_>>().join(", ");
        let hosts = hosts
            .into_iter()
            .map(|(ip, (mac, mut names, users, mut seen))| {
                // What the computer answers to on the local network.
                for name in self.names.get(&ip.to_string()).into_iter().flatten().filter(|n| n.ends_with(".local")) {
                    names.insert(name.clone());
                    seen.insert("mDNS");
                }
                vec![ip.to_string(), mac, joined(&names), joined(&users), seen.into_iter().collect::<Vec<_>>().join(", ")]
            })
            .collect();
        let credentials = self
            .credentials
            .iter()
            .map(|c| vec![c.time.clone(), c.protocol.to_string(), c.client.clone(), c.server.clone(), c.user.clone(), c.password.clone(), c.filter.clone()])
            .collect();
        let certificates = self
            .certificates
            .iter()
            .map(|s| {
                let c = &s.certificate;
                vec![
                    s.time.clone(), s.client.clone(), s.server.clone(), s.port.clone(), c.subject.clone(), c.issuer.clone(),
                    c.not_before.clone(), c.not_after.clone(), if c.self_signed { "yes" } else { "" }.to_string(),
                    c.alt_names.join(", "), c.serial.clone(), s.sha256.clone(), s.filter.clone(),
                ]
                .into_iter()
                .chain(ran(s.pid))
                .collect()
            })
            .collect();
        let notices = self.notices();
        vec![
            ("pcap_info", vec!["Variable", "Value"], info),
            (
                "pcap_certificates",
                vec![
                    "Time", "Client", "Server", "Port", "Subject", "Issuer", "NotBefore", "NotAfter", "SelfSigned", "AltNames",
                    "Serial", "SHA256", "WiresharkFilter", "PID", "Process",
                ],
                certificates,
            ),
            ("pcap_notices", vec!["Time", "Notice", "Source", "Destination", "Port", "Detail", "WiresharkFilter"], notices),
            (
                "pcap_conversations",
                vec![
                    "Start", "End", "Seconds", "Protocol", "Source", "SourcePort", "Destination", "DestinationPort", "Packets",
                    "BytesSent", "BytesReceived", "Names", "State", "WiresharkFilter", "PID", "Process",
                ],
                conversations,
            ),
            ("pcap_dns", vec!["Time", "Client", "Server", "Query", "Type", "Reply", "Answers", "Frame"], dns),
            (
                "pcap_http",
                vec![
                    "Time", "Client", "Server", "Port", "Method", "Host", "URL", "Status", "ContentType", "ContentLength", "FileName",
                    "UserAgent", "Referrer", "Frame", "WiresharkFilter", "PID", "Process",
                ],
                http,
            ),
            ("pcap_tls", vec!["Time", "Client", "Server", "Port", "ServerName", "JA3", "JA4", "Frame", "WiresharkFilter", "PID", "Process"], tls),
            (
                "pcap_processes",
                vec![
                    "Started", "PID", "Name", "Path", "CommandLine", "DecodedCommand", "ParentPID", "ParentName", "UserName",
                    "Packets", "Connections",
                ],
                self.processes(),
            ),
            ("pcap_hosts", vec!["Address", "MAC", "Names", "UserNames", "SeenIn"], hosts),
            ("pcap_credentials", vec!["Time", "Protocol", "Client", "Server", "UserName", "Password", "WiresharkFilter"], credentials),
        ]
    }
}

/// One value of the CSV. Control characters are spaces, so nothing from a packet can add a line.
fn cell(text: &str) -> String {
    let mut chars = text.chars();
    let mut clean: String = chars.by_ref().take(LONGEST).map(|c| if c.is_control() { ' ' } else { c }).collect();
    if chars.next().is_some() {
        clean.push_str("\u{2026} (cut)");
    }
    format!("\"{}\"", clean.replace('"', "\"\""))
}

fn write_csv(path: &Path, columns: &[&str], rows: &[Vec<String>]) -> Result<()> {
    let mut out = std::io::BufWriter::new(std::fs::File::create(path)?);
    let line = |cells: Vec<String>| cells.join(",") + "\r\n";
    out.write_all(line(columns.iter().map(|c| cell(c)).collect()).as_bytes())?;
    for row in rows {
        out.write_all(line(row.iter().map(|v| cell(v)).collect()).as_bytes())?;
    }
    out.flush()?;
    Ok(())
}

/// Take in what tshark prints: a JSON object a line, an "index" line before each packet.
/// `size` is that of the capture file, to say how far along this is.
fn packets(input: impl BufRead, size: u64, what: &str, progress: Progress, mut each: impl FnMut(&Packet)) -> Result<()> {
    let (mut said, mut seen, mut count) = (Instant::now(), 0u64, 0u64);
    for line in input.split(b'\n') {
        let line = line?;
        let Ok(Value::Object(mut object)) = serde_json::from_str::<Value>(&String::from_utf8_lossy(&line)) else { continue };
        let Some(Value::Object(layers)) = object.remove("layers") else { continue };
        let packet = Packet(&layers);
        each(&packet);
        count += 1;
        // About what the packet takes in the file.
        seen += packet.number("frame.cap_len") + 16;
        if said.elapsed() >= Duration::from_secs(2) {
            const MB: u64 = 1024 * 1024;
            progress(&format!("{what}: {count} packets ({}/{})", seen.min(size) / MB, size / MB + 1));
            said = Instant::now();
        }
    }
    Ok(())
}

/// One pass of tshark over the capture: the fields asked for, of every packet `filter` keeps (all
/// of them when it is empty), each given to `each`. Returns how tshark ended and the command run.
/// What it complains of goes to `<out>/<log>`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn tshark_pass(
    exe: &Path,
    file: &Path,
    out: &Path,
    log: &str,
    filter: &str,
    fields: &[&str],
    what: &str,
    progress: Progress,
    each: impl FnMut(&Packet) + Send,
) -> Result<(i32, String)> {
    tshark_with(exe, file, out, log, &[], filter, fields, what, progress, each)
}

/// `tshark_pass` with more of tshark's own settings.
#[allow(clippy::too_many_arguments)]
fn tshark_with(
    exe: &Path,
    file: &Path,
    out: &Path,
    log: &str,
    settings: &[&str],
    filter: &str,
    fields: &[&str],
    what: &str,
    progress: Progress,
    each: impl FnMut(&Packet) + Send,
) -> Result<(i32, String)> {
    // An empty settings folder, so the examiner's own Wireshark settings do not change what is read.
    let config = out.join("wireshark");
    std::fs::create_dir_all(&config)?;
    let mut command = Command::new(exe);
    // -n: no name is looked up. Bodies are neither decompressed nor written anywhere by tshark.
    command.arg("-n").arg("-r").arg(file);
    // Segments that arrived out of order are put back, or their messages would be missed.
    command.args(["-o", "http.decompress_body:FALSE", "-o", "tcp.reassemble_out_of_order:TRUE", "-T", "ek"]);
    for setting in settings {
        command.args(["-o", setting]);
    }
    if !filter.is_empty() {
        command.args(["-Y", filter]);
    }
    for field in fields {
        command.args(["-e", field]);
    }
    let shown = if filter.is_empty() { String::new() } else { format!(" -Y \"{filter}\"") };
    let described = format!("{} -n -r {} -o http.decompress_body:FALSE{shown} -T ek (packet fields)", exe.display(), file.display());
    let mut child = toolmgr::hidden(&mut command)
        .current_dir(out)
        .env("WIRESHARK_CONFIG_DIR", &config)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(std::fs::File::create(out.join(log))?)
        .spawn()
        .context("tshark could not be started")?;
    let size = file.metadata()?.len();
    let output = child.stdout.take().context("no output from tshark")?;
    let (code, read) = std::thread::scope(|scope| {
        let reader = scope.spawn(move || packets(std::io::BufReader::new(output), size, what, progress, each));
        let code = process::wait(child, TIMEOUT);
        (code, reader.join())
    });
    let code = code?;
    read.map_err(|_| anyhow::anyhow!("reading this capture stopped on unexpected data"))??;
    Ok((code, described))
}

/// Read the packets' fields into what the tables are made of.
fn parse(exe: &Path, file: &Path, out: &Path, progress: Progress) -> Result<(Capture, i32, String)> {
    let mut capture = Capture { owners: pcapng::read(file)?, ..Capture::default() };
    let fields: Vec<&str> = FIELDS.iter().copied().chain(["tls.handshake.ja4"]).collect();
    let (code, described) = tshark_pass(exe, file, out, "tool.log", "", &fields, "Reading the capture", progress, |p| capture.add(p))?;
    stop::check()?;
    // A message whose body never arrived whole is not shown by the pass above, so the headers are
    // read once more without waiting for bodies.
    if capture.conversations.iter().any(|c| c.protocol == "TCP") {
        tshark_with(
            exe, file, out, "unfinished.log", &["http.desegment_body:FALSE"], "tcp && (http.request.method || http.response.code)",
            &fields, "Looking for unfinished web messages", progress, |p| capture.unfinished(p),
        )?;
    }
    Ok((capture, code, described))
}

/// The last thing tshark said, which is where it explains a failure.
fn complaint(out: &Path) -> String {
    let text = std::fs::read(out.join("tool.log")).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
    let lines: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    lines[lines.len().saturating_sub(4)..].join(" ")
}

/// Put what was read into the case in place of an earlier capture.
fn load(case: &Case, written: &[(&str, PathBuf)], job_of: impl FnOnce(&Case) -> Result<String>) -> Result<()> {
    ingest::clear_events(case)?;
    // All or nothing: a failure part way (a full disk, say) leaves the earlier capture's tables.
    case.db.execute_batch("BEGIN")?;
    let done = replace(case, written, job_of);
    case.db.execute_batch(if done.is_ok() { "COMMIT" } else { "ROLLBACK" })?;
    done
}

fn replace(case: &Case, written: &[(&str, PathBuf)], job_of: impl FnOnce(&Case) -> Result<String>) -> Result<()> {
    for table in tool_tables(case)?.iter().filter(|t| t.starts_with("pcap_")) {
        case.db.execute_batch(&format!("DROP TABLE IF EXISTS {}", quote(table)))?;
    }
    case.db.execute_batch("DELETE FROM outputs WHERE job_id IN (SELECT id FROM jobs WHERE tool = 'pcap'); DELETE FROM jobs WHERE tool = 'pcap';")?;
    let job = job_of(case)?;
    let tools: BTreeMap<String, Tool> = tools()?.into_iter().map(|t| (t.id.clone(), t)).collect();
    for (id, csv) in written {
        let tool = tools.get(*id).with_context(|| format!("no definition for {id}"))?;
        ingest::load_csv(case, &job, tool, csv, None).with_context(|| format!("could not load {}", csv.display()))?;
        // A capture does not say who.
        case.db.execute_batch(&format!("ALTER TABLE {} DROP COLUMN \"User\"", quote(id)))?;
    }
    Ok(())
}

/// One table of network traffic: its id in pcap.yaml, the column names and the rows.
pub(crate) type Table = (&'static str, Vec<&'static str>, Vec<Vec<String>>);

/// The folder a new set of network tables is written to, beside that of the earlier one, whose
/// files stay until the new one is loaded.
pub(crate) fn prepare(case: &Case) -> Result<PathBuf> {
    let out = case.folder.join("output").join("pcap");
    let fresh = out.with_extension("new");
    for folder in [&fresh, &out.with_extension("old")] {
        if folder.exists() {
            std::fs::remove_dir_all(folder)?;
        }
    }
    std::fs::create_dir_all(&fresh)?;
    Ok(fresh)
}

/// What a set of network tables came from, for the record of the run.
pub(crate) struct Source {
    pub file: PathBuf,
    pub exe_sha256: String,
    pub command: String,
    /// The reader's exit code, and whether something went wrong part way.
    pub code: i32,
    pub failed: bool,
    pub started: String,
}

/// Write the tables into the folder `prepare` made and put them in the case in place of earlier
/// network tables, with their events in the timeline. A failure leaves the earlier ones.
pub(crate) fn publish(case: &Case, tables: Vec<Table>, source: Source, progress: Progress) -> Result<()> {
    let _loading = crate::gate::load(&case.folder, progress)?;
    let out = case.folder.join("output").join("pcap");
    let (fresh, earlier) = (out.with_extension("new"), out.with_extension("old"));
    let mut written = Vec::new();
    for (id, columns, rows) in tables {
        if rows.is_empty() {
            continue;
        }
        let name = format!("{id}.csv");
        write_csv(&fresh.join(&name), &columns, &rows)?;
        written.push((id, out.join(name)));
    }
    let log = out.join("tool.log").to_string_lossy().into_owned();
    let status = if source.failed { "failed" } else { "ok" };
    if out.exists() {
        std::fs::rename(&out, &earlier).context("the earlier run's files are in use")?;
    }
    let loaded = std::fs::rename(&fresh, &out).map_err(anyhow::Error::from).and_then(|()| {
        load(case, &written, |case| {
            let tool = Tool { id: "pcap".into(), name: "Network capture".into(), ..tools()?.remove(0) };
            record(case, &tool, &source.exe_sha256, &source.command, status, Some(source.code), &source.started, &log)
        })
    });
    if let Err(e) = loaded {
        if earlier.exists() {
            let _ = std::fs::remove_dir_all(&out);
            let _ = std::fs::rename(&earlier, &out);
        }
        ingest::build_events(case, &crate::engine::all_tools()?)?;
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(&earlier);
    case.set("pcap", &source.file.to_string_lossy())?;
    progress("Building timeline");
    ingest::build_events(case, &crate::engine::all_tools()?)?;
    progress("Comparing addresses with memory and the event logs");
    crate::links::build(case)?;
    Ok(())
}

/// Read a capture into the case; returns what went wrong. The case is changed only after the whole
/// capture was read, so a cancelled run or a file that is not a capture leaves it as it was.
pub fn run(case: &Case, file: &Path, progress: Progress) -> Result<Vec<String>> {
    let total = Instant::now();
    if !file.is_file() {
        bail!("choose the capture file");
    }
    check_location(&case.folder, file)?;
    let file = std::path::absolute(file)?;
    check_format(&file)?;
    progress("Checking tshark's signature");
    let exe = tshark()?;
    progress("Hashing the capture");
    let sha256 = toolmgr::sha256(&file)?;
    stop::check()?;

    let fresh = prepare(case)?;
    progress("Reading the capture");
    let started = utc_text(SystemTime::now());
    let (mut capture, code, command) = parse(&exe, &file, &fresh, progress)?;
    stop::check()?;
    let mut failed = Vec::new();
    if code != 0 {
        let why = if code == -2 { "stopped after an hour".to_string() } else { complaint(&fresh) };
        if capture.packets == 0 {
            bail!("this capture could not be read. {why}");
        }
        // A cut-off capture still has the packets before the cut.
        failed.push(format!("tshark stopped early, so only {} packets were read: {why}", capture.packets));
    }

    // A capture that was cut off still numbers the frames before the cut the same way.
    if !capture.owners.is_empty() && code == 0 && capture.owners.records() != capture.packets {
        capture.unmatched = true;
        failed.push("the capture's processes could not be matched to its packets, so packets are not given one".to_string());
    }
    let mut contents = crate::traffic::read(&exe, &file, &fresh, progress)?;
    capture.attribute(&mut contents);
    stop::check()?;
    progress(&format!("Loading {} packets' results", capture.packets));
    let tables = capture.tables(&file, &sha256).into_iter().chain(contents).collect();
    let source = Source { exe_sha256: toolmgr::sha256(&exe)?, command, code, failed: !failed.is_empty(), started, file };
    publish(case, tables, source, progress)?;
    progress(&format!("Capture analysed in {:.1} s", total.elapsed().as_secs_f32()));
    Ok(failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    // A small made-up capture, built here so that no capture file is kept in the repository.
    // The addresses are from the ranges set aside for documentation.
    const PC: [u8; 4] = [10, 0, 0, 5];
    const DNS: [u8; 4] = [10, 0, 0, 1];
    const WEB: [u8; 4] = [203, 0, 113, 7];
    const TLS: [u8; 4] = [198, 51, 100, 9];

    fn ip(from: [u8; 4], to: [u8; 4], protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut frame = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0, 0x45, 0];
        frame.extend((20 + body.len() as u16).to_be_bytes());
        frame.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
        frame.extend(from);
        frame.extend(to);
        frame.extend(body);
        frame
    }

    fn udp(from: [u8; 4], source: u16, to: [u8; 4], port: u16, data: &[u8]) -> Vec<u8> {
        let mut body = [source, port, 8 + data.len() as u16, 0].map(u16::to_be_bytes).concat();
        body.extend(data);
        ip(from, to, 17, &body)
    }

    fn tcp(from: [u8; 4], source: u16, to: [u8; 4], port: u16, (seq, ack): (u32, u32), flags: u8, data: &[u8]) -> Vec<u8> {
        let mut body = [source, port].map(u16::to_be_bytes).concat();
        body.extend(seq.to_be_bytes());
        body.extend(ack.to_be_bytes());
        body.extend([0x50, flags, 0xfa, 0xf0, 0, 0, 0, 0]);
        body.extend(data);
        ip(from, to, 6, &body)
    }

    fn dns(id: u16, name: &str, address: Option<[u8; 4]>, code: u16, response: bool) -> Vec<u8> {
        let flags = if response { 0x8180 | code } else { 0x0100 };
        let mut out = [id, flags, 1, u16::from(address.is_some()), 0, 0].map(u16::to_be_bytes).concat();
        for part in name.split('.') {
            out.push(part.len() as u8);
            out.extend(part.as_bytes());
        }
        out.extend([0, 0, 1, 0, 1]);
        if let Some(address) = address {
            out.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            out.extend(address);
        }
        out
    }

    fn client_hello(name: &str) -> Vec<u8> {
        let n = name.len() as u16;
        let mut extension = [0, n + 5, n + 3].map(u16::to_be_bytes).concat();
        extension.push(0);
        extension.extend(n.to_be_bytes());
        extension.extend(name.as_bytes());
        let mut body = vec![3, 3];
        body.extend([b'R'; 32]);
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]);
        body.extend((extension.len() as u16).to_be_bytes());
        body.extend(&extension);
        let mut handshake = vec![1];
        handshake.extend(&(body.len() as u32).to_be_bytes()[1..]);
        handshake.extend(body);
        let mut record = vec![0x16, 3, 1];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    /// Handshake, one message, an answer if there is one, and the close.
    fn talk(at: f64, source: u16, server: [u8; 4], port: u16, sent: &[u8], received: &[u8]) -> Vec<(f64, Vec<u8>)> {
        let (a, b) = (101 + sent.len() as u32, 501 + received.len() as u32);
        let mut out = vec![
            (at, tcp(PC, source, server, port, (100, 0), 0x02, b"")),
            (at + 0.01, tcp(server, port, PC, source, (500, 101), 0x12, b"")),
            (at + 0.02, tcp(PC, source, server, port, (101, 501), 0x10, b"")),
            (at + 0.03, tcp(PC, source, server, port, (101, 501), 0x18, sent)),
        ];
        if !received.is_empty() {
            out.push((at + 0.05, tcp(server, port, PC, source, (501, a), 0x18, received)));
        }
        out.push((at + 0.07, tcp(PC, source, server, port, (a, b), 0x11, b"")));
        out
    }

    fn capture() -> Vec<u8> {
        const T: f64 = 1_700_000_000.0;
        let request = b"GET /files/report.txt?id=7 HTTP/1.1\r\nHost: updates.example.com\r\nUser-Agent: Test/1.0 \"q\",\tx\r\n\r\n";
        let response = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nContent-Disposition: attachment; filename=\"report.txt\"\r\n\r\nhello";
        let mut packets = vec![
            (T, udp(PC, 53100, DNS, 53, &dns(1, "updates.example.com", None, 0, false))),
            (T + 0.02, udp(DNS, 53, PC, 53100, &dns(1, "updates.example.com", Some(WEB), 0, true))),
            (T + 1.0, udp(PC, 53101, DNS, 53, &dns(2, "missing.example.net", None, 0, false))),
            (T + 1.02, udp(DNS, 53, PC, 53101, &dns(2, "missing.example.net", None, 3, true))),
        ];
        packets.extend(talk(T + 2.0, 49700, WEB, 80, request, response));
        packets.extend(talk(T + 3.0, 49701, TLS, 443, &client_hello("login.example.org"), b""));
        // Device discovery, which looks like HTTP and is not a web request.
        let search = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n\r\n";
        packets.push((T + 4.0, udp(PC, 50000, [239, 255, 255, 250], 1900, search)));
        // "Port unreachable", quoting a lookup: the quoted packet is not a lookup of its own.
        let quoted = udp(PC, 53999, WEB, 53, &dns(9, "quoted.example.com", None, 0, false));
        let mut unreachable = vec![3, 3, 0, 0, 0, 0, 0, 0];
        unreachable.extend(&quoted[14..]);
        packets.push((T + 5.0, ip(WEB, PC, 1, &unreachable)));

        pcap_of(packets)
    }

    fn pcap_of(packets: Vec<(f64, Vec<u8>)>) -> Vec<u8> {
        let mut file = [0xa1b2_c3d4u32, 0x0004_0002, 0, 0, 65535, 1].map(u32::to_le_bytes).concat();
        for (at, frame) in packets {
            for part in [at as u32, ((at % 1.0) * 1e6).round() as u32, frame.len() as u32, frame.len() as u32] {
                file.extend(part.to_le_bytes());
            }
            file.extend(frame);
        }
        file
    }

    /// A TLS 1.2 record carrying the server's certificate.
    fn server_certificate(der: &[u8]) -> Vec<u8> {
        let length = |n: usize| [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        let mut list = length(der.len()).to_vec();
        list.extend(der);
        let mut handshake = vec![11];
        handshake.extend(length(list.len() + 3));
        handshake.extend(length(list.len()));
        handshake.extend(list);
        let mut record = vec![0x16, 3, 3];
        record.extend((handshake.len() as u16).to_be_bytes());
        record.extend(handshake);
        record
    }

    #[test]
    fn many_logins_in_a_short_time_are_counted() {
        let times: Vec<(f64, &str)> = [0.0, 1.0, 2.0, 700.0, 701.0].iter().map(|t| (*t, "")).collect();
        assert_eq!(busiest(&times, 600.0), 3);
        assert_eq!(busiest(&[], 600.0), 0);
        assert_eq!((login_service(3389), login_service(443)), (Some("RDP"), None));
    }

    #[test]
    fn certificates_connection_states_and_scans_are_told() {
        const T: f64 = 1_700_000_000.0;
        let der = crate::x509::tests::certificate("files.example.com", "files.example.com", "20210101000000Z");
        let shown = server_certificate(&der);
        let mut packets = talk(T, 49800, TLS, 443, &client_hello("files.example.com"), &shown);
        // Twenty ports tried: one answers, the rest refuse, and one host never does.
        for port in 1..=20u16 {
            let at = T + 10.0 + f64::from(port) / 100.0;
            packets.push((at, tcp(PC, 50000 + port, WEB, port, (1, 0), 0x02, b"")));
            let flags = if port == 7 { 0x12 } else { 0x14 };
            packets.push((at + 0.001, tcp(WEB, port, PC, 50000 + port, (9, 2), flags, b"")));
        }
        packets.push((T + 20.0, tcp(PC, 51000, DNS, 4444, (1, 0), 0x02, b"")));

        let dir = std::env::temp_dir().join(format!("artifacthub-pcap-states-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("states.pcap");
        std::fs::write(&file, pcap_of(packets)).unwrap();
        let Ok(exe) = tshark() else { return };
        let (capture, code, _) = parse(&exe, &file, &dir, &|_| {}).unwrap();
        assert_eq!(code, 0);
        let tables = capture.tables(&file, "");
        let table = |id: &str| tables.iter().find(|t| t.0 == id).unwrap();
        let column = |id: &str, name: &str| {
            let (_, columns, rows) = table(id);
            let at = columns.iter().position(|c| *c == name).unwrap();
            rows.iter().map(|r| r[at].clone()).collect::<Vec<_>>()
        };
        let states = column("pcap_conversations", "State");
        let count = |state: &str| states.iter().filter(|s| *s == state).count();
        assert_eq!((count("closed"), count("refused"), count("established"), count("no answer")), (1, 19, 1, 1), "{states:?}");
        assert_eq!(column("pcap_certificates", "Subject"), ["CN=files.example.com"]);
        assert_eq!(column("pcap_certificates", "Server"), ["198.51.100.9"]);
        assert_eq!(column("pcap_certificates", "SelfSigned"), ["yes"]);
        assert_eq!(column("pcap_notices", "Notice"), ["Certificate not valid at the time", "Self-signed certificate", "Port scan"]);
        let detail = &column("pcap_notices", "Detail")[2];
        assert!(detail.starts_with("19 ports tried") && detail.ends_with("; open: 7"), "{detail}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_that_carry_data_are_pointed_out_and_ordinary_ones_are_not() {
        let mut capture = Capture::default();
        let ask = |client: &str, query: String, kind: &str| Dns {
            time: "2023-11-14 22:13:20.000000".into(),
            client: client.into(),
            server: "10.0.0.1".into(),
            query,
            kind: kind.into(),
            reply: "ok".into(),
            answers: Vec::new(),
            frame: 1,
        };
        for i in 0..40 {
            capture.dns.push(ask("10.0.0.5", format!("{i:032x}.t.example.com"), "A"));
            capture.dns.push(ask("10.0.0.6", format!("img{i}.example.org"), "A"));
            capture.dns.push(ask("10.0.0.6", format!("{i}.0.0.10.in-addr.arpa"), "PTR"));
        }
        let found = capture.notices();
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0][1..4], ["Looks like DNS tunneling", "10.0.0.5", "example.com"]);
    }

    #[test]
    fn what_packets_and_headers_say_is_read() {
        assert_eq!(time_of("1700000000.020000000"), "2023-11-14 22:13:20.020000");
        assert_eq!(time_of("nonsense"), "");
        assert_eq!(transport("eth:ethertype:ip:icmp:ip:udp:dns"), "icmp");
        assert_eq!(transport("eth:ethertype:ipv6:ipv6.hopopts:icmpv6"), "icmpv6");
        assert_eq!(attachment("Content-Disposition: attachment; filename=\"a b.exe\"\r\n").unwrap(), "a b.exe");
        assert_eq!(attachment("content-disposition: attachment; filename*=UTF-8''x.zip").unwrap(), "x.zip");
        assert!(attachment("Content-Type: text/plain; filename=x").is_none());
        assert_eq!(cell("a\r\n\"b\""), "\"a  \"\"b\"\"\"");
        // A port answering from below 1024 is the server when the start was not captured.
        let side = |port: &str| Side { port: port.into(), ..Side::default() };
        let mut c = Conversation { sides: [side("443"), side("50000")], ..Conversation::default() };
        assert_eq!(c.opener(), 1);
        c.opened_by = Some(0);
        assert_eq!(c.opener(), 0);

        let lines = concat!(
            "{\"index\":{}}\n",
            "{\"layers\":{\"frame_number\":[\"1\"],\"frame_len\":[\"60\"],\"frame_protocols\":[\"eth:ethertype:arp\"]}}\n",
            "not json\n",
        );
        let mut read = Capture::default();
        packets(lines.as_bytes(), 100, "", &|_| {}, |p| read.add(p)).unwrap();
        assert_eq!((read.packets, read.without_ip, read.conversations.len()), (1, 1, 0));
    }

    #[test]
    fn hosts_and_sign_ins_are_picked_up() {
        let packet = |protocols: &str, more: &str| {
            format!(
                "{{\"layers\":{{\"frame_time_epoch\":[\"1700000000.0\"],\"frame_protocols\":[\"{protocols}\"],\"ip_src\":[\"10.0.0.5\"],\"ip_dst\":[\"10.0.0.9\"],\"eth_src\":[\"02:00:00:00:00:01\"],\"tcp_stream\":[\"4\"],{more}}}}}\n"
            )
        };
        let lines = [
            packet("eth:ip:tcp:ftp", "\"ftp_request_command\":[\"USER\"],\"ftp_request_arg\":[\"ann\"]"),
            packet("eth:ip:tcp:ftp", "\"ftp_request_command\":[\"PASS\"],\"ftp_request_arg\":[\"not-a-real-one\"]"),
            packet("eth:ip:tcp:smb2", "\"ntlmssp_auth_username\":[\"ann\"],\"ntlmssp_auth_domain\":[\"LAB\"],\"ntlmssp_auth_hostname\":[\"PC1\"]"),
            packet("eth:ip:tcp:imap", "\"imap_request\":[\"a1 LOGIN \\\"bob\\\" \\\"word\\\"\"]"),
            // The computer's own account is a name of the computer, not a person.
            packet("eth:ip:tcp:kerberos", "\"kerberos_msg_type\":[\"10\"],\"kerberos_CNameString\":[\"PC1$\"]"),
            // DHCP from before the computer had an address.
            "{\"layers\":{\"frame_protocols\":[\"eth:ip:udp:dhcp\"],\"ip_src\":[\"0.0.0.0\"],\"ip_dst\":[\"255.255.255.255\"],\"udp_stream\":[\"0\"],\"dhcp_hw_mac_addr\":[\"02:00:00:00:00:01\"],\"dhcp_option_hostname\":[\"desk\"],\"dhcp_option_requested_ip_address\":[\"10.0.0.5\"]}}\n".to_string(),
        ]
        .concat();
        let mut capture = Capture::default();
        packets(lines.as_bytes(), 100, "", &|_| {}, |p| capture.add(p)).unwrap();
        let tables = capture.tables(Path::new("x.pcap"), "");
        let table = |id: &str| tables.iter().find(|t| t.0 == id).unwrap().2.clone();
        assert_eq!(table("pcap_hosts"), [["10.0.0.5", "02:00:00:00:00:01", "PC1, desk", "LAB\\ann", "DHCP, Kerberos, NTLM"]]);
        let sent: Vec<String> = table("pcap_credentials").iter().map(|c| format!("{} {} {} {}", c[1], c[4], c[5], c[6])).collect();
        assert_eq!(sent, ["FTP ann not-a-real-one tcp.stream == 4", "IMAP bob word tcp.stream == 4"]);
    }

    /// One packet of a conversation as tshark prints it; `fields` are (name, values).
    fn line(protocols: &str, from_client: bool, fields: &[(&str, &[&str])]) -> String {
        let (a, b) = if from_client { ("10.0.0.5", "203.0.113.7") } else { ("203.0.113.7", "10.0.0.5") };
        let mut layers = Map::new();
        let mut set = |name: &str, values: &[&str]| layers.insert(name.replace('.', "_"), values.to_vec().into());
        set("frame.time_epoch", &["1700000000.0"]);
        set("frame.protocols", &[protocols]);
        set("ip.src", &[a]);
        set("ip.dst", &[b]);
        set("tcp.stream", &["0"]);
        set("udp.stream", &["0"]);
        for (name, values) in fields {
            set(name, values);
        }
        format!("{}\n", serde_json::json!({ "layers": layers }))
    }

    fn table(lines: &[String], id: &str, columns: &[&str]) -> Vec<String> {
        let mut capture = Capture::default();
        packets(lines.concat().as_bytes(), 100, "", &|_| {}, |p| capture.add(p)).unwrap();
        let (_, names, rows) = capture.tables(Path::new("x.pcap"), "").into_iter().find(|t| t.0 == id).unwrap();
        let at: Vec<usize> = columns.iter().map(|c| names.iter().position(|n| n == c).unwrap()).collect();
        rows.iter().map(|r| at.iter().map(|&i| r[i].as_str()).collect::<Vec<_>>().join("|")).collect()
    }

    #[test]
    fn answers_are_neither_lost_nor_invented() {
        let question = |id: &str, name: &str, kind: &str| {
            line("eth:ip:udp:dns", true, &[("dns.id", &[id]), ("dns.qry.name", &[name]), ("dns.qry.type", &[kind])])
        };
        let answer = |address: &str, extra: &str| {
            line("eth:ip:udp:dns", false, &[
                ("dns.id", &["1"]), ("dns.qry.name", &["a.example"]), ("dns.qry.type", &["1"]), ("dns.flags.response", &["True"]),
                ("dns.flags.rcode", &["0"]), ("dns.count.answers", &["1"]), ("dns.count.add_rr", &["1"]),
                ("dns.resp.type", &["1", "1"]), ("dns.a", &[address, extra]),
            ])
        };
        // The second, different answer is kept; its repeat and the hint for another name are not.
        let lines = [question("1", "a.example", "1"), answer("198.51.100.1", "192.0.2.9"), answer("198.51.100.2", "192.0.2.9"),
            answer("198.51.100.2", "192.0.2.9")];
        assert_eq!(table(&lines, "pcap_dns", &["Query", "Answers"]), ["a.example|198.51.100.1", "a.example|198.51.100.2"]);
        // Two messages in one segment, and two types under one id.
        let both = line("eth:ip:tcp:dns", false, &[
            ("dns.id", &["2", "3"]), ("dns.qry.name", &["one.example", "two.example"]), ("dns.qry.type", &["1", "28"]),
            ("dns.flags.response", &["True", "True"]), ("dns.flags.rcode", &["0", "0"]), ("dns.count.answers", &["1", "1"]),
            ("dns.resp.type", &["1", "28"]), ("dns.a", &["198.51.100.3"]), ("dns.aaaa", &["2001:db8::1"]),
        ]);
        assert_eq!(table(&[both], "pcap_dns", &["Query", "Type", "Answers"]), ["one.example|A|198.51.100.3", "two.example|AAAA|2001:db8::1"]);
        let lines = [question("4", "a.example", "1"), question("4", "a.example", "28")];
        assert_eq!(table(&lines, "pcap_dns", &["Type", "Reply"]), ["A|no reply", "AAAA|no reply"]);
    }

    #[test]
    fn responses_answer_requests_in_order() {
        let ask = line("eth:ip:tcp:http", true, &[
            ("http.request.method", &["GET", "GET"]), ("http.request.uri", &["/one", "/two"]),
            // Only the second request says who is asking, so it cannot be told which did.
            ("http.user_agent", &["x"]),
        ]);
        let answers = line("eth:ip:tcp:http", false, &[
            ("http.response.code", &["100", "200", "404"]), ("http.content_type", &["text/html"]),
            ("http.response.line", &["Content-Disposition: attachment; filename=no.exe\r\n"]),
        ]);
        assert_eq!(
            table(&[ask, answers], "pcap_http", &["URL", "Status", "ContentType", "FileName", "UserAgent"]),
            ["/one|200|||", "/two|404|||"]
        );
        assert_eq!(attachment("Content-Disposition: a; filename=\"r.pdf\"; filename*=UTF-8''p%61y.exe").unwrap(), "pay.exe");
        assert_eq!(attachment("Content-Disposition: a; filename=\"a.pdf;.exe\"").unwrap(), "a.pdf;.exe");
    }

    #[test]
    fn a_tunnel_is_seen_through_and_names_are_checked() {
        assert_eq!(transport("eth:ethertype:ip:udp:vxlan:eth:ethertype:ip:tcp:http"), "tcp");
        assert_eq!(transport("eth:ethertype:ip:gre:ip:udp:dns"), "udp");
        let inside = line("eth:ip:udp:vxlan:eth:ip:tcp:tls", true, &[
            ("ip.src", &["192.0.2.1", "10.0.0.5"]), ("ip.dst", &["192.0.2.2", "203.0.113.7"]), ("tcp.dstport", &["443"]),
            ("tls.handshake.type", &["1"]), ("tls.handshake.extensions_server_name", &["a.example, b.example"]),
        ]);
        assert_eq!(table(&[inside.clone()], "pcap_conversations", &["Protocol", "Source", "Destination", "DestinationPort", "Names"]), ["TCP|10.0.0.5|203.0.113.7|443|"]);
        assert_eq!(table(&[inside], "pcap_tls", &["Client", "Server"]), ["10.0.0.5|203.0.113.7"]);
        assert!(cell(&"x".repeat(LONGEST + 1)).ends_with("(cut)\""));
    }

    /// Needs tshark: its frame numbers have to be those the processes are matched by.
    #[test]
    fn packets_are_given_to_their_processes() {
        use crate::pcapng::tests::{file, packet_block, process_block};
        if tshark().is_err() {
            return;
        }
        const T: u64 = 1_700_000_000_000_000;
        let command = "powershell\0-enc\0dwBoAG8AYQBtAGkAIAAvAGEAbABsAA==\0";
        let blocks = [
            process_block(100, 4, "parent.exe", "parent.exe", T * 1000),
            packet_block(T, &udp(PC, 53100, DNS, 53, &dns(1, "a.example", None, 0, false)), Some(100)),
            process_block(200, 100, "child.exe", command, T * 1000 + 5),
            packet_block(T + 10, &tcp(PC, 40000, WEB, 4444, (100, 0), 0x02, b""), Some(200)),
            packet_block(T + 20, &tcp(PC, 40000, WEB, 4444, (101, 0), 0x18, b"hi there"), Some(200)),
        ];
        let dir = std::env::temp_dir().join(format!("ah-pcap-procs-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("evidence")).unwrap();
        let path = dir.join("evidence").join("procs.pcapng");
        std::fs::write(&path, file(&blocks)).unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        assert_eq!(run(&case, &path, &|_| {}).unwrap(), Vec::<String>::new());
        assert_eq!(
            rows(&case, "SELECT concat_ws('|', PID, Name, ParentPID, ParentName, Packets, Connections, DecodedCommand) FROM pcap_processes ORDER BY PID::INT"),
            ["100|parent.exe|4|1|10.0.0.1 port 53", "200|child.exe|100|parent.exe|2|203.0.113.7 port 4444|whoami /all"]
        );
        let talk = "SELECT concat_ws('|', Destination, PID, Process) FROM pcap_conversations WHERE DestinationPort = '4444'";
        assert_eq!(rows(&case, talk), ["203.0.113.7|200|child.exe"]);
        assert_eq!(rows(&case, "SELECT concat_ws('|', PID, Process) FROM pcap_content"), ["200|child.exe"]);
        assert_eq!(rows(&case, "SELECT count(*)::VARCHAR FROM events WHERE event_type = 'Process in capture'"), ["2"]);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Needs tshark: these are its own behaviours, which the settings it is given decide.
    #[test]
    fn unfinished_and_reordered_messages_are_still_listed() {
        if tshark().is_err() {
            return;
        }
        const T: f64 = 1_700_000_000.0;
        let request = b"GET /big HTTP/1.1\r\nHost: a.example\r\n\r\n";
        // The body stops short of what was announced, and holds what looks like a request.
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\nContent-Type: application/x-test\r\n\r\nabc";
        let after = 501 + response.len() as u32;
        let next = 101 + request.len() as u32;
        let mut packets = vec![
            (T, tcp(PC, 40000, WEB, 80, (100, 0), 0x02, b"")),
            (T + 0.01, tcp(WEB, 80, PC, 40000, (500, 101), 0x12, b"")),
            (T + 0.02, tcp(PC, 40000, WEB, 80, (101, 501), 0x18, request)),
            (T + 0.03, tcp(WEB, 80, PC, 40000, (501, next), 0x18, response)),
            (T + 0.04, tcp(WEB, 80, PC, 40000, (after, next), 0x18, b"GET /not-a-request HTTP/1.1\r\n\r\n")),
            (T + 0.05, tcp(WEB, 80, PC, 40000, (after + 31, next), 0x11, b"")),
            (T + 1.0, tcp(PC, 40001, WEB, 80, (100, 0), 0x02, b"")),
            (T + 1.01, tcp(WEB, 80, PC, 40001, (500, 101), 0x12, b"")),
        ];
        // The second half of a request arrives first.
        let late = b"GET /swapped HTTP/1.1\r\nHost: a.example\r\n\r\n";
        packets.push((T + 1.02, tcp(PC, 40001, WEB, 80, (101 + 10, 501), 0x18, &late[10..])));
        packets.push((T + 1.03, tcp(PC, 40001, WEB, 80, (101, 501), 0x18, &late[..10])));

        let dir = std::env::temp_dir().join(format!("ah-pcap-cut-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("evidence")).unwrap();
        let file = dir.join("evidence").join("cut.pcap");
        std::fs::write(&file, pcap_of(packets)).unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        run(&case, &file, &|_| {}).unwrap();
        assert_eq!(
            rows(&case, "SELECT URL || ' ' || coalesce(Status, '') || ' ' || coalesce(ContentType, '') FROM pcap_http ORDER BY Time"),
            ["http://a.example/big 200 application/x-test", "http://a.example/swapped  "]
        );
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    fn rows(case: &Case, sql: &str) -> Vec<String> {
        let mut statement = case.db.prepare(sql).unwrap();
        let found = statement.query_map([], |r| r.get::<_, String>(0)).unwrap();
        found.map(Result::unwrap).collect()
    }

    #[test]
    fn a_capture_reaches_the_tables_and_the_timeline() {
        if tshark().is_err() {
            eprintln!("tshark is not installed here: the capture is not read");
            return;
        }
        let dir = std::env::temp_dir().join(format!("ah-pcap-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("evidence")).unwrap();
        let file = dir.join("evidence").join("made up.pcap");
        std::fs::write(&file, capture()).unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        assert_eq!(run(&case, &file, &|_| {}).unwrap(), Vec::<String>::new());

        assert_eq!(
            rows(&case, "SELECT concat_ws(' ', Protocol, \"Source\", SourcePort, \"Destination\", DestinationPort, Packets, Names) FROM pcap_conversations ORDER BY \"Start\""),
            [
                "UDP 10.0.0.5 53100 10.0.0.1 53 2",
                "UDP 10.0.0.5 53101 10.0.0.1 53 2",
                "TCP 10.0.0.5 49700 203.0.113.7 80 6 updates.example.com",
                "TCP 10.0.0.5 49701 198.51.100.9 443 5 login.example.org",
                "UDP 10.0.0.5 50000 239.255.255.250 1900 1",
                "ICMP 203.0.113.7 10.0.0.5 1",
            ]
        );
        assert_eq!(
            rows(&case, "SELECT concat_ws('|', \"Client\", Query, Type, Reply, coalesce(Answers, '-')) FROM pcap_dns ORDER BY \"Time\""),
            ["10.0.0.5|updates.example.com|A|answered|203.0.113.7", "10.0.0.5|missing.example.net|A|no such name|-"]
        );
        assert_eq!(
            rows(&case, "SELECT concat_ws('|', Method, URL, Status, ContentType, ContentLength, FileName, UserAgent) FROM pcap_http"),
            ["GET|http://updates.example.com/files/report.txt?id=7|200|text/plain|5|report.txt|Test/1.0 \"q\", x"]
        );
        assert_eq!(rows(&case, "SELECT concat_ws('|', \"Server\", Port, ServerName) FROM pcap_tls"), ["198.51.100.9|443|login.example.org"]);
        assert_eq!(rows(&case, "SELECT \"Value\" FROM pcap_info WHERE Variable = 'Packets'"), ["17"]);
        assert_eq!(rows(&case, "SELECT Address FROM pcap_remote ORDER BY Address"), ["10.0.0.1", "10.0.0.5", "198.51.100.9", "203.0.113.7"]);
        let timeline = "SELECT concat(event_type, ': ', count(*)) FROM events GROUP BY event_type ORDER BY event_type";
        let events = rows(&case, timeline);
        assert_eq!(events, ["DNS query: 2", "File in traffic: 1", "HTTP request: 1", "ICMP conversation: 1", "TCP conversation: 2", "TLS connection: 1", "UDP conversation: 3"]);
        // A transferred file's text is in the tables, to be searched. The file itself is never
        // written out: nothing in the case is a copy of it, and only those two tables hold its words.
        let written: Vec<String> = walkdir::WalkDir::new(&case.folder)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_type().is_file())
            .filter(|e| {
                let bytes = std::fs::read(e.path()).unwrap_or_default();
                let table = matches!(e.file_name().to_str(), Some("pcap_content.csv" | "pcap_files.csv"));
                bytes == b"hello" || (!table && bytes.windows(5).any(|w| w == b"hello"))
            })
            .map(|e| e.path().display().to_string())
            .collect();
        assert!(written.is_empty(), "{written:?}");

        // A file that is no capture, and a cancelled run, leave the case as it was.
        let other = dir.join("evidence").join("notes.pcap");
        std::fs::write(&other, "these are only notes").unwrap();
        assert!(run(&case, &other, &|_| {}).unwrap_err().to_string().contains("not a .pcap"));
        let flag = Arc::new(AtomicBool::new(false));
        stop::follow(flag.clone());
        let cancel = |said: &str| {
            if said == "Reading the capture" {
                flag.store(true, Ordering::Relaxed);
            }
        };
        assert_eq!(run(&case, &file, &cancel).unwrap_err().to_string(), "cancelled");
        stop::follow(Default::default());
        assert_eq!(rows(&case, timeline), events);

        // Read again, it replaces itself.
        run(&case, &file, &|_| {}).unwrap();
        assert_eq!(rows(&case, timeline), events);
        assert_eq!(rows(&case, "SELECT concat(count(*), '') FROM jobs"), ["1"]);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
