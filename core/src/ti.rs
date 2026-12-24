//! Threat intelligence on the case's indicators: VirusTotal, AbuseIPDB and ThreatFox, only when the
//! examiner asks. Nothing but the indicator itself is sent, and what may leave the computer is
//! decided here and nowhere else: a request is built from a `Sendable`, which only `sendable`
//! makes. Answers are kept in the case's `ti_results` table and not asked for again.
//!
//! https://docs.virustotal.com/reference/overview, https://docs.abuseipdb.com/,
//! https://threatfox.abuse.ch/api/
use crate::case::Case;
use crate::ingest::columns;
use crate::{bazaar, computers, ioc, stop, virustotal, web};
use anyhow::Result;
use duckdb::{params, params_from_iter};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Kept across disk rescans and out of the indicator list and known-good hiding.
pub const TABLE: &str = "ti_results";
/// Indicators of one batch, and reasons listed for those not sent.
pub const MAX_ITEMS: i64 = 5000;
const MAX_SKIPPED: usize = 200;
/// AbuseIPDB looks at the reports of this many days.
const ABUSE_DAYS: u32 = 90;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Service {
    #[serde(rename = "vt")]
    VirusTotal,
    #[serde(rename = "abuseipdb")]
    AbuseIpDb,
    #[serde(rename = "threatfox")]
    ThreatFox,
}

impl Service {
    pub const ALL: [Service; 3] = [Service::VirusTotal, Service::AbuseIpDb, Service::ThreatFox];

    pub fn name(self) -> &'static str {
        match self {
            Service::VirusTotal => "VirusTotal",
            Service::AbuseIpDb => "AbuseIPDB",
            Service::ThreatFox => "ThreatFox",
        }
    }

    /// The name its key is saved under; ThreatFox takes the abuse.ch key of MalwareBazaar.
    pub fn key(self) -> &'static str {
        match self {
            Service::VirusTotal => virustotal::KEY,
            Service::AbuseIpDb => "abuseipdb",
            Service::ThreatFox => bazaar::KEY,
        }
    }

    pub fn takes(self, kind: Kind) -> bool {
        self != Service::AbuseIpDb || kind == Kind::Ip
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Url,
    Domain,
    Ip,
    Md5,
    Sha1,
    Sha256,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Url => "url",
            Kind::Domain => "domain",
            Kind::Ip => "ip",
            Kind::Md5 => "md5",
            Kind::Sha1 => "sha1",
            Kind::Sha256 => "sha256",
        }
    }

    pub fn of(name: &str) -> Option<Kind> {
        [Kind::Url, Kind::Domain, Kind::Ip, Kind::Md5, Kind::Sha1, Kind::Sha256].into_iter().find(|k| k.name() == name)
    }
}

/// A well-formed indicator, written the one way it is kept, compared and sent.
#[derive(Debug, Clone, PartialEq)]
pub struct Indicator {
    pub kind: Kind,
    pub value: String,
    /// What a URL points at, and its path.
    host: String,
    path: String,
}

fn address(text: &str) -> Option<IpAddr> {
    let ip = match text.strip_prefix('[') {
        Some(rest) => IpAddr::V6(rest.strip_suffix(']')?.parse().ok()?),
        None => text.parse().ok()?,
    };
    // "::ffff:192.0.2.1" is that IPv4 address.
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    })
}

/// An address as a cell may hold it: with or without a port.
fn address_of(text: &str) -> Option<IpAddr> {
    address(text).or_else(|| {
        let (host, port) = text.rsplit_once(':')?;
        port.parse::<u16>().ok()?;
        // Without brackets the last group of an IPv6 address would pass for a port.
        if host.contains(':') && !host.starts_with('[') {
            return None;
        }
        address(host)
    })
}

/// A name's labels, in lower case and without the final dot.
fn name_of(text: &str) -> Option<String> {
    let name = text.strip_suffix('.').unwrap_or(text).to_ascii_lowercase();
    let good = !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-') && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        });
    good.then_some(name)
}

/// A URL without user info, query string and fragment: what is sent of it.
fn url_of(text: &str) -> std::result::Result<Indicator, String> {
    let (scheme, rest) = text.split_once("://").ok_or("not a URL")?;
    let scheme = scheme.to_ascii_lowercase().replace("hxxp", "http");
    let port_of_scheme = match scheme.as_str() {
        "http" | "ws" => "80",
        "https" | "wss" => "443",
        "ftp" => "21",
        "ftps" => "990",
        // file:, smb:, ldap: and the like name files and shares.
        _ => return Err("only web and FTP addresses are sent".into()),
    };
    let rest = rest.replace('\\', "/");
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let place = authority.rsplit_once('@').map_or(authority, |(_, p)| p);
    let (host, port) = match place.strip_prefix('[') {
        Some(inside) => {
            let (v6, after) = inside.split_once(']').ok_or("not a URL")?;
            let v6: Ipv6Addr = v6.parse().map_err(|_| "not a URL")?;
            let port = if after.is_empty() { "" } else { after.strip_prefix(':').ok_or("not a URL")? };
            (format!("[{v6}]"), port)
        }
        None => {
            let (host, port) = place.split_once(':').unwrap_or((place, ""));
            (name_of(host).ok_or("its host is not a name or an address")?, port)
        }
    };
    if !port.is_empty() && port.parse::<u16>().is_err() {
        return Err("not a URL".into());
    }
    let port = if port.is_empty() || port == port_of_scheme { String::new() } else { format!(":{port}") };
    let cut = tail.find(['?', '#']).unwrap_or(tail.len());
    let mut path = String::new();
    for byte in tail[..cut].bytes() {
        match byte {
            b'"' | b'<' | b'>' | b'`' | b'{' | b'}' | b'|' | b'^' => path.push_str(&format!("%{byte:02X}")),
            0x21..=0x7e => path.push(byte as char),
            _ => path.push_str(&format!("%{byte:02X}")),
        }
    }
    if path.is_empty() {
        path.push('/');
    }
    let value = format!("{scheme}://{host}{port}{path}");
    if value.len() > 2048 {
        return Err("too long".into());
    }
    Ok(Indicator { kind: Kind::Url, value, host, path })
}

/// Read a value as the kind of indicator it is said to be. This says nothing about whether it may
/// be sent.
pub fn indicator(kind: &str, value: &str) -> std::result::Result<Indicator, String> {
    let kind = Kind::of(kind).ok_or("this kind of value can not be checked")?;
    let value = value.trim();
    if value.len() > 4096 || value.chars().any(char::is_control) {
        return Err("not an indicator".into());
    }
    let plain = |value: String| Ok(Indicator { kind, value, host: String::new(), path: String::new() });
    match kind {
        Kind::Url => url_of(value),
        Kind::Ip => plain(address_of(value).ok_or("not an IP address")?.to_string()),
        Kind::Domain => plain(name_of(value).ok_or("not a domain name (write one with other letters in punycode)")?),
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 => {
            let length = match kind {
                Kind::Md5 => 32,
                Kind::Sha1 => 40,
                _ => 64,
            };
            if value.len() != length || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(format!("not a {} value", kind.name()));
            }
            plain(value.to_ascii_lowercase())
        }
    }
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224 // multicast, reserved and broadcast
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 168)
        || (a == 192 && b == 0 && (c == 0 || c == 2))
        || (a == 192 && b == 88 && c == 99)
        || (a == 198 && (b == 18 || b == 19))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113))
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    // Global unicast only: not loopback, link-local, unique local, multicast or translation.
    (s[0] & 0xe000) == 0x2000
        && !(s[0] == 0x2001 && s[1] < 0x0200) // protocol assignments, Teredo among them
        && !(s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        && !(s[0] == 0x3fff && s[1] < 0x1000) // documentation
        // 6to4 carries an IPv4 address inside.
        && (s[0] != 0x2002 || public_v4(Ipv4Addr::from((u32::from(s[1]) << 16) | u32::from(s[2]))))
}

fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => public_v4(v4),
        IpAddr::V6(v6) => public_v6(v6),
    }
}

/// Endings that are never names on the internet, or only ever local ones.
const INTERNAL: [&str; 13] = ["local", "lan", "internal", "corp", "home", "arpa", "localhost", "localdomain", "intranet", "private", "test", "example", "invalid"];
/// Names computers and accounts carry everywhere: they identify no one.
const GENERIC: [&str; 52] = [
    "workgroup", "localhost", "builtin", "nt authority", "www", "web", "mail", "ftp", "smtp", "pop", "imap", "dns", "vpn", "api", "cdn",
    "server", "srv", "app", "dev", "test", "host", "proxy", "remote", "portal", "cloud", "update", "download", "files", "file", "backup",
    "exchange", "owa", "admin", "administrator", "user", "users", "public", "default", "default user", "all users", "guest",
    "defaultaccount", "wdagutilityaccount", "system", "localservice", "networkservice", "local service", "network service", "window",
    "windows", "owner", "computer",
];
/// Second levels under a country ending, such as "co.uk": never taken for someone's own domain.
const SECOND_LEVEL: [&str; 9] = ["co", "com", "net", "org", "gov", "edu", "ac", "or", "ne"];

/// The names the case's own computers, domains and users go by, as far as the case knows them.
#[derive(Debug, Default)]
pub struct Own {
    /// Names with a dot: they and everything under them.
    domains: BTreeSet<String>,
    /// Single names of computers and Windows domains.
    computers: BTreeSet<String>,
    users: BTreeSet<String>,
    /// Computers of the case whose database could not be read just now.
    pub unread: usize,
}

/// Table, the columns it needs, and a query giving what a value names and the value.
const NAMES: [(&str, &[&str], &str); 7] = [
    (
        "recmd_registry",
        &["KeyPath", "ValueName", "ValueData"],
        "SELECT DISTINCT CASE WHEN lower(ValueName) IN ('defaultusername', 'lastusedusername') THEN 'user' \
           WHEN lower(ValueName) IN ('computername', 'hostname', 'nv hostname') THEN 'computer' ELSE 'domain' END, \
         CAST(ValueData AS VARCHAR) FROM recmd_registry WHERE lower(ValueName) IN ('computername', 'hostname', 'nv hostname', \
           'domain', 'nv domain', 'dhcpdomain', 'searchlist', 'primarydnssuffix', 'nv primarydnssuffix', 'defaultdomainname', \
           'cachedprimarydomain', 'defaultusername', 'lastusedusername') \
         AND (contains(lower(KeyPath), '\\control\\computername\\') OR contains(lower(KeyPath), '\\services\\tcpip\\parameters') \
           OR contains(lower(KeyPath), '\\winlogon') OR contains(lower(KeyPath), 'dnsclient')) LIMIT 5000",
    ),
    ("evtxecmd_evtx", &["Computer"], "SELECT DISTINCT 'computer', CAST(Computer AS VARCHAR) FROM evtxecmd_evtx LIMIT 5000"),
    (
        "pcap_hosts",
        &["Names", "UserNames"],
        "SELECT 'computer', unnest(string_split(Names, ', ')) FROM pcap_hosts UNION \
         SELECT 'account', unnest(string_split(UserNames, ', ')) FROM pcap_hosts LIMIT 5000",
    ),
    (
        "mem_envars",
        &["Variable", "Value"],
        "SELECT DISTINCT CASE upper(Variable) WHEN 'USERNAME' THEN 'user' WHEN 'USERDNSDOMAIN' THEN 'domain' ELSE 'computer' END, \
         CAST(Value AS VARCHAR) FROM mem_envars \
         WHERE upper(Variable) IN ('COMPUTERNAME', 'USERDOMAIN', 'USERDNSDOMAIN', 'LOGONSERVER', 'USERNAME') LIMIT 5000",
    ),
    ("sam_accounts", &["User"], "SELECT DISTINCT 'user', CAST(\"User\" AS VARCHAR) FROM sam_accounts LIMIT 5000"),
    ("ntds_accounts", &["User"], "SELECT DISTINCT 'user', CAST(\"User\" AS VARCHAR) FROM ntds_accounts LIMIT 20000"),
    (
        "files",
        &["path"],
        "SELECT DISTINCT 'user', regexp_extract(path, '(?i)(^|[/\\\\])(Users|Documents and Settings)[/\\\\]([^/\\\\]+)[/\\\\]', 3) \
         FROM files LIMIT 5000",
    ),
];

impl Own {
    fn add(&mut self, what: &str, value: &str) {
        let name = value.trim().trim_start_matches('\\').trim_end_matches('.').to_lowercase();
        match what {
            "account" => {
                let (domain, user) = name.split_once('\\').unwrap_or(("", &name));
                let user = user.to_string();
                self.add("computer", &domain.to_string());
                self.add("user", &user);
            }
            // A computer's own account.
            "user" if name.ends_with('$') => self.add("computer", name.trim_end_matches('$')),
            _ => {
                if name.chars().count() < 2 || name.len() > 253 || GENERIC.contains(&name.as_str()) || name.parse::<IpAddr>().is_ok() {
                    return;
                }
                match what {
                    "user" => {
                        if name.chars().count() >= 3 {
                            self.users.insert(name);
                        }
                    }
                    // A DNS suffix, or several of them in a search list.
                    "domain" if name.contains([',', ' ']) => {
                        name.split([',', ' ']).filter(|n| !n.is_empty()).for_each(|n| self.add("domain", n));
                    }
                    "domain" if name.contains('.') => {
                        self.domains.insert(name);
                    }
                    _ => match name.split_once('.') {
                        None => {
                            self.computers.insert(name);
                        }
                        // A full computer name also gives away its short name and its domain.
                        Some((first, parent)) => {
                            let (first, parent) = (first.to_string(), parent.to_string());
                            let shared = parent.split_once('.').is_some_and(|(second, top)| top.len() == 2 && SECOND_LEVEL.contains(&second));
                            if parent.contains('.') && !shared {
                                self.domains.insert(parent);
                            }
                            self.domains.insert(name);
                            self.add("computer", &first);
                        }
                    },
                }
            }
        }
    }

    fn read(&mut self, case: &Case) {
        for (table, needed, sql) in NAMES {
            // A table that is not there, or an unexpected one, gives no names.
            let Ok(has) = columns(case, table) else { continue };
            if !needed.iter().all(|n| has.iter().any(|c| c == n)) {
                continue;
            }
            let Ok(mut stmt) = case.db.prepare(sql) else { continue };
            let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?))) else { continue };
            for (what, value) in rows.flatten() {
                if let Some(value) = value {
                    self.add(&what, &value);
                }
            }
        }
    }

    /// Whether a host name carries one of the case's own names.
    fn in_host(&self, host: &str) -> bool {
        if self.domains.iter().any(|d| host == d || host.ends_with(&format!(".{d}"))) {
            return true;
        }
        let labels: Vec<&str> = host.split('.').collect();
        labels.iter().enumerate().any(|(at, label)| {
            if at + 1 < labels.len() {
                self.computers.contains(*label) || self.users.contains(*label)
            } else {
                // A Windows domain called "com" must not stop every ".com".
                self.computers.contains(*label) && !ioc::ENDINGS.split_ascii_whitespace().any(|e| e == *label)
            }
        })
    }

    /// Whether a URL's path spells one of them out.
    fn in_path(&self, path: &str) -> bool {
        let text = percent_decoded(path).to_lowercase();
        self.domains.iter().chain(&self.computers).chain(&self.users).filter(|n| n.len() >= 3).any(|name| {
            text.match_indices(name.as_str()).any(|(at, _)| {
                let edge = |c: Option<char>| !c.is_some_and(char::is_alphanumeric);
                edge(text[..at].chars().next_back()) && edge(text[at + name.len()..].chars().next())
            })
        })
    }
}

fn percent_decoded(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        let code = (bytes[at] == b'%')
            .then(|| bytes.get(at + 1..at + 3))
            .flatten()
            .and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        match code {
            Some(byte) => {
                out.push(byte);
                at += 3;
            }
            None => {
                out.push(bytes[at]);
                at += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The names of every computer of the case. Reads other computers: hold `computers::hold()`.
pub fn own(case: &Case) -> Result<Own> {
    let mut own = Own::default();
    own.unread = computers::visit(case, |one| own.read(one))?;
    Ok(own)
}

/// An indicator that may leave the computer.
#[derive(Debug, Clone)]
pub struct Sendable(Indicator);

impl Sendable {
    pub fn value(&self) -> &str {
        &self.0.value
    }

    pub fn kind(&self) -> Kind {
        self.0.kind
    }
}

fn host_allowed(host: &str, own: &Own) -> std::result::Result<(), String> {
    if let Some(ip) = address(host) {
        return public(ip).then_some(()).ok_or_else(|| "a private or reserved address".into());
    }
    let Some((_, top)) = host.rsplit_once('.') else { return Err("an internal name (no dot)".into()) };
    if INTERNAL.contains(&top) {
        return Err(format!("an internal name (.{top})"));
    }
    // "10.1" and "0x7f.1" are addresses written another way.
    if !(top.len() > 1 && top.starts_with(|c: char| c.is_ascii_alphabetic())) {
        return Err("not a public name".into());
    }
    if own.in_host(host) {
        return Err("holds the name of one of the case's computers, domains or users".into());
    }
    Ok(())
}

/// The privacy rules. The error says why a value is not sent.
pub fn sendable(kind: &str, value: &str, own: &Own) -> std::result::Result<Sendable, String> {
    let found = indicator(kind, value)?;
    match found.kind {
        Kind::Ip | Kind::Domain => host_allowed(&found.value, own)?,
        Kind::Url => {
            host_allowed(&found.host, own)?;
            if percent_decoded(&found.path).contains('@') {
                return Err("its path holds an @, as user names and e-mail addresses do".into());
            }
            if own.in_path(&found.path) {
                return Err("its path holds the name of one of the case's computers, domains or users".into());
            }
        }
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 => {}
    }
    Ok(Sendable(found))
}

/// Base64 for URLs without padding, which is how VirusTotal names a URL.
fn base64url(data: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let bits = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
        for i in 0..=chunk.len() {
            out.push(LETTERS[(bits >> (18 - 6 * i)) as usize & 63] as char);
        }
    }
    out
}

/// A text between the quotes of a curl config line.
fn quoted(text: &str) -> String {
    text.replace('\\', "\\\\").replace('"', "\\\"")
}

/// Everything of a request but the key. For VirusTotal the path under its API, else curl lines.
fn question(service: Service, what: &Sendable) -> String {
    let value = what.value();
    match service {
        Service::VirusTotal => match what.kind() {
            Kind::Ip => format!("ip_addresses/{value}"),
            Kind::Domain => format!("domains/{value}"),
            Kind::Url => format!("urls/{}", base64url(value.as_bytes())),
            Kind::Md5 | Kind::Sha1 | Kind::Sha256 => format!("files/{value}"),
        },
        Service::AbuseIpDb => format!(
            "url = \"https://api.abuseipdb.com/api/v2/check?ipAddress={}&maxAgeInDays={ABUSE_DAYS}\"\nheader = \"Accept: application/json\"\n",
            value.replace(':', "%3A")
        ),
        Service::ThreatFox => {
            // Addresses are mostly listed as "address:port", so for one the search is open and
            // the answer is matched here.
            let exact = what.kind() != Kind::Ip;
            let body = serde_json::json!({ "query": "search_ioc", "search_term": value, "exact_match": exact }).to_string();
            format!(
                "url = \"https://threatfox-api.abuse.ch/api/v1/\"\nheader = \"Content-Type: application/json\"\ndata-raw = \"{}\"\n",
                quoted(&body)
            )
        }
    }
}

/// Why no answer came; `give_up` when asking this service again would fail the same way.
#[derive(Debug)]
pub struct Failure {
    pub text: String,
    pub give_up: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Answer {
    /// "malicious", "suspicious", "reported", "no detections", "no reports", "not listed" or "unknown".
    pub verdict: String,
    pub score: String,
    pub details: String,
}

/// Send one request. Takes as long as the service's limit needs; "Stop" ends the wait.
pub fn send(service: Service, what: &Sendable) -> std::result::Result<Answer, Failure> {
    let failed = |text: String, give_up: bool| Failure { text, give_up };
    if !service.takes(what.kind()) {
        return Err(failed(format!("{} does not take this kind", service.name()), false));
    }
    if !web::has_key(service.key()) {
        return Err(failed(format!("no API key saved for {}", service.name()), true));
    }
    let question = question(service, what);
    let reply = match service {
        Service::VirusTotal => virustotal::request(&question),
        Service::AbuseIpDb | Service::ThreatFox => {
            let header = if service == Service::AbuseIpDb { "Key" } else { "Auth-Key" };
            stop::check()
                .and_then(|()| web::key(service.key()))
                .and_then(|key| web::curl(&format!("{question}header = \"{header}: {key}\"\n")))
                .map_err(|e| e.context(format!("{} could not be reached", service.name())))
        }
    };
    let (status, body) = reply.map_err(|e| failed(format!("{e:#}"), false))?;
    let mut answer = read(service, what, status, &body)?;
    // Which names have pointed to an address takes a second request; its failing takes nothing
    // from the first answer.
    if service == Service::VirusTotal && what.kind() == Kind::Ip && status == 200 {
        if let Ok((200, body)) = virustotal::request(&format!("{question}/resolutions?limit=20")) {
            answer.details = joined(vec![answer.details, resolutions(&body)]);
        }
    }
    Ok(answer)
}

/// The names VirusTotal has seen on an address, each with the day it saw it.
fn resolutions(body: &str) -> String {
    let json: Value = serde_json::from_str(body).unwrap_or_default();
    let names: Vec<String> = json["data"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let found = &entry["attributes"];
            let name = Some(short(&found["host_name"])).filter(|n| !n.is_empty())?;
            let day = found["date"].as_u64().and_then(|when| {
                crate::evidence::unix_time(Ok(UNIX_EPOCH + Duration::from_secs(when.min(4_000_000_000))))
            });
            Some(match day {
                Some(day) => format!("{name} ({})", &day[..day.len().min(10)]),
                None => name,
            })
        })
        .collect();
    if names.is_empty() { String::new() } else { format!("domains seen on it: {}", names.join(", ")) }
}

/// Text from a service, kept short and on one line.
fn short(value: &Value) -> String {
    let text = match value {
        Value::String(text) => text.clone(),
        Value::Number(number) => number.to_string(),
        _ => String::new(),
    };
    text.chars().map(|c| if c.is_control() { ' ' } else { c }).take(200).collect::<String>().trim().to_string()
}

fn joined(parts: Vec<String>) -> String {
    parts.into_iter().filter(|p| !p.is_empty()).collect::<Vec<_>>().join("; ")
}

fn labelled(label: &str, value: &Value) -> String {
    Some(short(value)).filter(|v| !v.is_empty()).map(|v| format!("{label} {v}")).unwrap_or_default()
}

fn read(service: Service, what: &Sendable, status: u16, body: &str) -> std::result::Result<Answer, Failure> {
    let name = service.name();
    let failed = |text: String, give_up: bool| Failure { text, give_up };
    let answer = |verdict: &str, score: String, details: String| Answer { verdict: verdict.into(), score, details };
    match status {
        200 => {}
        401 | 403 => return Err(failed(format!("{name} did not accept the key"), true)),
        429 => return Err(failed(format!("{name}: the key's request limit is used up; try again later"), true)),
        404 if service == Service::VirusTotal => return Ok(answer("unknown", String::new(), "VirusTotal has nothing on this".into())),
        _ => return Err(failed(format!("{name} answered with status {status}"), false)),
    }
    let unreadable = || failed(format!("{name}: the answer could not be read"), false);
    let json: Value = serde_json::from_str(body).map_err(|_| unreadable())?;
    match service {
        Service::VirusTotal => {
            let found = &json["data"]["attributes"];
            if !found.is_object() {
                return Err(unreadable());
            }
            Ok(read_vt(what.kind(), found))
        }
        Service::AbuseIpDb => {
            let data = &json["data"];
            let score = data["abuseConfidenceScore"].as_u64().ok_or_else(unreadable)?;
            let reports = data["totalReports"].as_u64().unwrap_or(0);
            let verdict = match score {
                75.. => "malicious",
                25.. => "suspicious",
                _ if reports > 0 => "reported",
                _ => "no reports",
            };
            let details = joined(vec![
                format!("{reports} reports by {} users in {ABUSE_DAYS} days", data["numDistinctUsers"].as_u64().unwrap_or(0)),
                labelled("last reported", &data["lastReportedAt"]),
                labelled("country", &data["countryCode"]),
                short(&data["isp"]),
                short(&data["usageType"]),
                labelled("domain", &data["domain"]),
                if data["isTor"].as_bool() == Some(true) { "Tor exit node".into() } else { String::new() },
                if data["isWhitelisted"].as_bool() == Some(true) { "on AbuseIPDB's whitelist".into() } else { String::new() },
            ]);
            Ok(answer(verdict, format!("{score}%"), details))
        }
        Service::ThreatFox => match json["query_status"].as_str().unwrap_or("") {
            "no_result" => Ok(answer("not listed", String::new(), String::new())),
            "ok" => Ok(read_threatfox(what, json["data"].as_array().ok_or_else(unreadable)?)),
            other => {
                let other = short(&Value::String(other.into()));
                Err(failed(format!("ThreatFox answered: {other}"), other.contains("auth")))
            }
        },
    }
}

fn read_vt(kind: Kind, found: &Value) -> Answer {
    let count = |name: &str| found["last_analysis_stats"][name].as_u64().unwrap_or(0);
    let (bad, odd) = (count("malicious"), count("suspicious"));
    let engines = bad + odd + count("undetected") + count("harmless");
    // One or two engines alone are often wrong, above all about addresses.
    let verdict = match (bad, bad + odd) {
        (3.., _) => "malicious",
        (_, 1..) => "suspicious",
        _ if engines > 0 => "no detections",
        _ => "unknown",
    };
    let mut parts = vec![short(&found["popular_threat_classification"]["suggested_threat_label"])];
    match kind {
        Kind::Ip => parts.extend([labelled("AS", &found["asn"]), short(&found["as_owner"]), labelled("country", &found["country"])]),
        Kind::Domain => parts.push(labelled("registrar", &found["registrar"])),
        Kind::Url => parts.push(labelled("title", &found["title"])),
        _ => parts.push(labelled("known as", &found["meaningful_name"])),
    }
    if found["reputation"].as_i64().unwrap_or(0) != 0 {
        parts.push(labelled("community reputation", &found["reputation"]));
    }
    if let Some(when) = found["last_analysis_date"].as_u64() {
        let date = crate::evidence::unix_time(Ok(UNIX_EPOCH + Duration::from_secs(when.min(4_000_000_000))));
        parts.push(date.map(|d| format!("analysed {}", &d[..d.len().min(10)])).unwrap_or_default());
    }
    if let Some(results) = found["last_analysis_results"].as_object() {
        let mut names: Vec<String> = results
            .iter()
            .filter(|(_, r)| matches!(r["category"].as_str(), Some("malicious" | "suspicious")))
            .map(|(engine, r)| format!("{}: {}", short(&Value::String(engine.clone())), short(&r["result"])))
            .collect();
        names.sort();
        let more = names.len().saturating_sub(8);
        names.truncate(8);
        if !names.is_empty() {
            let rest = if more > 0 { format!(" and {more} more") } else { String::new() };
            parts.push(format!("detected by {}{rest}", names.join(", ")));
        }
    }
    let score = if engines > 0 { format!("{}/{engines}", bad + odd) } else { String::new() };
    Answer { verdict: verdict.into(), score, details: joined(parts) }
}

/// Whether a ThreatFox entry is about exactly this indicator.
fn same_ioc(what: &Sendable, listed: &str) -> bool {
    let value = what.value();
    let port = |rest: &str| rest.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok());
    match what.kind() {
        Kind::Ip => {
            let with_brackets = format!("[{value}]");
            listed == value || [value, &with_brackets].iter().any(|v| listed.strip_prefix(*v).is_some_and(port))
        }
        Kind::Domain => {
            let listed = listed.to_ascii_lowercase();
            listed == value || listed.strip_prefix(value).is_some_and(port)
        }
        Kind::Url => url_of(listed).is_ok_and(|u| u.value == value),
        Kind::Md5 | Kind::Sha1 | Kind::Sha256 => listed.eq_ignore_ascii_case(value),
    }
}

fn read_threatfox(what: &Sendable, entries: &[Value]) -> Answer {
    let ours: Vec<&Value> = entries.iter().filter(|e| e["ioc"].as_str().is_some_and(|i| same_ioc(what, i))).collect();
    if ours.is_empty() {
        return Answer { verdict: "not listed".into(), score: String::new(), details: String::new() };
    }
    let confidence = ours.iter().filter_map(|e| e["confidence_level"].as_u64()).max().unwrap_or(0);
    let all = |pick: &dyn Fn(&Value) -> Vec<String>| {
        let found: BTreeSet<String> = ours.iter().flat_map(|e| pick(e)).filter(|v| !v.is_empty()).collect();
        found.into_iter().take(8).collect::<Vec<_>>().join(", ")
    };
    let field = |name: &'static str| move |e: &Value| vec![short(&e[name])];
    let first = ours.iter().map(|e| short(&e["first_seen"])).filter(|v| !v.is_empty()).min().unwrap_or_default();
    let last = ours.iter().map(|e| short(&e["last_seen"])).max().unwrap_or_default();
    let tags = all(&|e| e["tags"].as_array().map(|t| t.iter().map(short).collect()).unwrap_or_default());
    let label = |label: &str, text: String| if text.is_empty() { text } else { format!("{label} {text}") };
    let details = joined(vec![
        all(&field("malware_printable")),
        all(&field("threat_type")),
        label("listed as", all(&field("ioc"))),
        label("first seen", first),
        label("last seen", last),
        label("tags", tags),
    ]);
    let verdict = if confidence >= 50 { "malicious" } else { "suspicious" };
    Answer { verdict: verdict.into(), score: format!("{confidence}%"), details }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Row {
    pub indicator: String,
    pub kind: String,
    pub source: String,
    pub verdict: String,
    pub score: String,
    pub details: String,
    pub checked: String,
}

fn kept(case: &Case) -> Result<bool> {
    Ok(!columns(case, TABLE)?.is_empty())
}

/// The kept answers about these indicators, written the way they are sent.
fn rows_of(case: &Case, values: &[&str]) -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    if !kept(case)? {
        return Ok(rows);
    }
    for some in values.chunks(1000) {
        let marks = vec!["?"; some.len()].join(", ");
        let mut stmt = case.db.prepare(&format!(
            "SELECT \"Indicator\", \"Kind\", \"Source\", \"Verdict\", \"Score\", \"Details\", \"Checked\" FROM {TABLE} \
             WHERE \"Indicator\" IN ({marks}) ORDER BY \"Source\""
        ))?;
        let found = stmt.query_map(params_from_iter(some), |r| {
            Ok(Row {
                indicator: r.get(0)?,
                kind: r.get(1)?,
                source: r.get(2)?,
                verdict: r.get(3)?,
                score: r.get(4)?,
                details: r.get(5)?,
                checked: r.get(6)?,
            })
        })?;
        for row in found {
            rows.push(row?);
        }
    }
    Ok(rows)
}

#[derive(Debug, Clone, Deserialize)]
pub struct Item {
    pub kind: String,
    pub value: String,
}

/// What is kept about each item, in the order given. Nothing is sent.
pub fn results(case: &Case, items: &[Item]) -> Result<Vec<Vec<Row>>> {
    let forms: Vec<Option<Indicator>> = items.iter().map(|i| indicator(&i.kind, &i.value).ok()).collect();
    let values: BTreeSet<&str> = forms.iter().flatten().map(|f| f.value.as_str()).collect();
    let mut by_value: HashMap<(String, String), Vec<Row>> = HashMap::new();
    for row in rows_of(case, &values.into_iter().collect::<Vec<_>>())? {
        by_value.entry((row.indicator.clone(), row.kind.clone())).or_default().push(row);
    }
    Ok(forms
        .iter()
        .map(|f| f.as_ref().and_then(|f| by_value.get(&(f.value.clone(), f.kind.name().to_string())).cloned()).unwrap_or_default())
        .collect())
}

/// One request a batch would make.
#[derive(Debug, Serialize)]
pub struct Request {
    pub kind: Kind,
    /// Exactly what is sent.
    pub value: String,
    pub service: Service,
}

#[derive(Debug, Serialize)]
pub struct Skipped {
    pub value: String,
    pub reason: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Plan {
    /// The case it was made for; `ti_ask` refuses another.
    pub case: String,
    pub requests: Vec<Request>,
    /// Answers already in the case, not asked again.
    pub known: usize,
    pub skipped: Vec<Skipped>,
    pub skipped_total: usize,
    /// Indicators beyond the most one batch takes.
    pub left_out: i64,
    /// Computers of the case whose names could not be read, so could not be held back.
    pub unread: usize,
}

/// What asking these services about these items would send. Nothing is sent. `again`: also what
/// has been answered before.
pub fn plan(case: &Case, own: &Own, items: &[Item], services: &[Service], again: bool) -> Result<Plan> {
    let mut plan = Plan { case: case.folder.to_string_lossy().into_owned(), unread: own.unread, ..Plan::default() };
    let mut wanted: Vec<Sendable> = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        match sendable(&item.kind, &item.value, own) {
            // Several URLs can be the same one once their queries are off.
            Ok(what) => {
                if seen.insert((what.kind().name(), what.value().to_string())) {
                    wanted.push(what);
                }
            }
            Err(reason) => {
                plan.skipped_total += 1;
                if plan.skipped.len() < MAX_SKIPPED {
                    plan.skipped.push(Skipped { value: item.value.chars().take(200).collect(), reason });
                }
            }
        }
    }
    let values: Vec<&str> = wanted.iter().map(Sendable::value).collect();
    let answered: HashSet<(String, String)> = rows_of(case, &values)?.into_iter().map(|r| (r.indicator, r.source)).collect();
    for what in &wanted {
        for service in Service::ALL.into_iter().filter(|s| services.contains(s) && s.takes(what.kind())) {
            if !again && answered.contains(&(what.value().to_string(), service.name().to_string())) {
                plan.known += 1;
            } else {
                plan.requests.push(Request { kind: what.kind(), value: what.value().to_string(), service });
            }
        }
    }
    Ok(plan)
}

/// What has to happen for one answer: it is in the case, or it has to be asked for.
pub enum Step {
    Known(Row),
    Ask(Sendable),
}

/// The rules again, then the case. Refuses with the reason.
pub fn prepare(case: &Case, own: &Own, kind: &str, value: &str, service: Service, again: bool) -> Result<std::result::Result<Step, String>> {
    let what = match sendable(kind, value, own) {
        Ok(what) if service.takes(what.kind()) => what,
        Ok(_) => return Ok(Err(format!("{} does not take this kind", service.name()))),
        Err(reason) => return Ok(Err(reason)),
    };
    if !again {
        let row = rows_of(case, &[what.value()])?.into_iter().find(|r| r.source == service.name() && r.kind == what.kind().name());
        if let Some(row) = row {
            return Ok(Ok(Step::Known(row)));
        }
    }
    Ok(Ok(Step::Ask(what)))
}

/// Keep an answer in the case, in place of an older one.
pub fn record(case: &Case, what: &Sendable, service: Service, answer: &Answer) -> Result<Row> {
    // Answers of different services arrive side by side; the table is made and written by one.
    static ONE: Mutex<()> = Mutex::new(());
    let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
    case.db.execute_batch(&format!(
        "CREATE TABLE IF NOT EXISTS {TABLE}(\"Indicator\" VARCHAR, \"Kind\" VARCHAR, \"Source\" VARCHAR, \"Verdict\" VARCHAR, \
         \"Score\" VARCHAR, \"Details\" VARCHAR, \"Checked\" VARCHAR)"
    ))?;
    case.db.execute(
        &format!("DELETE FROM {TABLE} WHERE \"Indicator\" = ? AND \"Kind\" = ? AND \"Source\" = ?"),
        params![what.value(), what.kind().name(), service.name()],
    )?;
    case.db.execute(
        &format!("INSERT INTO {TABLE} VALUES (?, ?, ?, ?, ?, ?, ?)"),
        params![what.value(), what.kind().name(), service.name(), answer.verdict, answer.score, answer.details, crate::engine::utc_text(SystemTime::now())],
    )?;
    let row = rows_of(case, &[what.value()])?.into_iter().find(|r| r.source == service.name() && r.kind == what.kind().name());
    row.ok_or_else(|| anyhow::anyhow!("the answer was not kept"))
}

/// The service's web page about an indicator, for the examiner's browser; None when it has none.
/// Built from nothing but the checked value (for a URL, VirusTotal's page goes by its SHA-256).
pub fn page_of(service: Service, what: &Sendable) -> Option<String> {
    let value = what.value();
    match service {
        Service::VirusTotal => Some(match what.kind() {
            Kind::Ip => format!("https://www.virustotal.com/gui/ip-address/{value}"),
            Kind::Domain => format!("https://www.virustotal.com/gui/domain/{value}"),
            Kind::Url => format!("https://www.virustotal.com/gui/url/{:x}", Sha256::digest(value.as_bytes())),
            Kind::Md5 | Kind::Sha1 | Kind::Sha256 => format!("https://www.virustotal.com/gui/file/{value}"),
        }),
        Service::AbuseIpDb => (what.kind() == Kind::Ip).then(|| format!("https://www.abuseipdb.com/check/{value}")),
        Service::ThreatFox => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn none() -> Own {
        Own::default()
    }

    fn ok(kind: &str, value: &str) -> Sendable {
        sendable(kind, value, &none()).unwrap_or_else(|why| panic!("{value}: {why}"))
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("ah-ti-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn private_and_reserved_addresses_are_never_sent() {
        for bad in [
            "0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.1.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "192.0.0.8",
            "192.0.2.1", "192.88.99.1", "198.18.0.1", "198.51.100.1", "203.0.113.7", "224.0.0.1", "239.255.255.250", "240.0.0.1",
            "255.255.255.255", "192.168.1.1:443", "::", "::1", "fe80::1", "fc00::1", "fd12::1", "ff02::1", "2001:db8::1", "2001::1",
            "2002:c0a8:0101::1", "3fff::1", "64:ff9b::808:808", "::ffff:10.0.0.1", "[fe80::1]:80",
        ] {
            assert!(sendable("ip", bad, &none()).is_err(), "{bad}");
        }
        assert_eq!(ok("ip", "8.8.8.8").value(), "8.8.8.8");
        assert_eq!(ok("ip", " 1.1.1.1:8443 ").value(), "1.1.1.1");
        assert_eq!(ok("ip", "::ffff:8.8.4.4").value(), "8.8.4.4");
        assert_eq!(ok("ip", "[2606:4700::1111]:443").value(), "2606:4700::1111");
        assert!(sendable("ip", "172.32.0.1", &none()).is_ok() && sendable("ip", "100.128.0.1", &none()).is_ok());
        for bad in ["010.0.0.1", "1.2.3", "1.2.3.4.5", "8.8.8.8 and more", "8.8.8.8\"\nurl = x"] {
            assert!(sendable("ip", bad, &none()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn internal_names_and_the_cases_own_are_never_sent() {
        for bad in [
            "fileserver", "printer.local", "nas.lan", "db.internal", "dc01.corp", "x.home.arpa", "1.0.0.10.in-addr.arpa", "a.localhost",
            "b.localdomain", "c.test", "d.example", "e.invalid", "PRINTER.LOCAL.", "10.1", "0x7f.1", "a b.com", "a/b.com", "-a.com",
            "пример.рф", "",
        ] {
            assert!(sendable("domain", bad, &none()).is_err(), "{bad:?}");
        }
        assert_eq!(ok("domain", "Bad-Site.Example.COM.").value(), "bad-site.example.com");

        let mut own = Own::default();
        own.add("computer", "DESKTOP-AB12CD3");
        own.add("computer", "srv9.acme-widgets.co.uk");
        own.add("domain", "home.isp-made-up.net");
        own.add("computer", "ACMEDOM");
        own.add("computer", "com");
        own.add("account", r"ACMEDOM\jsmith");
        own.add("user", "PC77$");
        // Names everyone has hold nothing back.
        own.add("computer", "www");
        own.add("user", "Administrator");
        for bad in [
            "desktop-ab12cd3.somewhere.com", "x.desktop-ab12cd3.somewhere.com", "srv9.acme-widgets.co.uk", "www.acme-widgets.co.uk",
            "acme-widgets.co.uk", "router.home.isp-made-up.net", "files.acmedom", "jsmith.upload-site.com", "pc77.somewhere.com",
        ] {
            let why = sendable("domain", bad, &own).unwrap_err();
            assert!(why.contains("case's") || why.contains("internal"), "{bad}: {why}");
        }
        // Not the whole of "co.uk", "net" or ".com", and not what only looks alike.
        for good in ["other.co.uk", "isp-made-up.net", "www.somewhere.com", "administrator.somewhere.com", "jsmithson.org"] {
            assert!(sendable("domain", good, &own).is_ok(), "{good}");
        }
        for bad in [
            "http://upload.somewhere.com/in/DESKTOP-AB12CD3/dump.zip",
            "http://upload.somewhere.com/u/jsmith",
            "http://upload.somewhere.com/u/%6Asmith",
            "http://upload.somewhere.com/mail/a@b.com",
            "http://jsmith.somewhere.com/",
            "http://intranet/page",
            "http://nas.lan:8080/x",
            "http://192.168.0.1/x",
            "http://2130706433/x",
            "http://[::1]/x",
            "file://fileserver.somewhere.com/share/plan.docx",
            r"file:///C:/Users/someone/a.txt",
            "smb://somewhere.com/share",
            "ldap://somewhere.com/x",
            "tcp://8.8.8.8:1",
        ] {
            assert!(sendable("url", bad, &own).is_err(), "{bad}");
        }
        assert!(sendable("url", "http://upload.somewhere.com/jsmithson/a", &own).is_ok());
        for kind in ["0x address", "path", ""] {
            assert!(sendable(kind, "0x0123456789012345678901234567890123456789", &own).is_err());
        }
    }

    #[test]
    fn a_url_loses_its_user_query_and_fragment() {
        let sent = |url: &str| ok("url", url).value().to_string();
        assert_eq!(sent("hXXps://bob:secret@Bad.Somewhere.COM:443/a/b.php?victim=PC1&k=2#top"), "https://bad.somewhere.com/a/b.php");
        assert_eq!(sent("http://somewhere.com?q=1"), "http://somewhere.com/");
        assert_eq!(sent("http://somewhere.com:8080#frag"), "http://somewhere.com:8080/");
        assert_eq!(sent(r"http://somewhere.com\dir\f?x"), "http://somewhere.com/dir/f");
        assert_eq!(sent("ftp://somewhere.com/a b\"c"), "ftp://somewhere.com/a%20b%22c");
        for service in Service::ALL {
            let question = question(service, &ok("url", "http://u:p@somewhere.com/x?token=hidden#h"));
            assert!(!question.contains("hidden") && !question.contains("u:p"), "{question}");
        }
        for bad in ["http://", "http:///x", "http://a.com:99999/", "http://user:pa?ss@somewhere.com/", "nothing"] {
            assert!(sendable("url", bad, &none()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_request_holds_the_indicator_and_nothing_else_of_the_case() {
        let ip = ok("ip", "8.8.8.8");
        assert_eq!(question(Service::VirusTotal, &ip), "ip_addresses/8.8.8.8");
        assert_eq!(
            question(Service::AbuseIpDb, &ip),
            "url = \"https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8&maxAgeInDays=90\"\nheader = \"Accept: application/json\"\n"
        );
        assert!(question(Service::AbuseIpDb, &ok("ip", "2606:4700::1111")).contains("ipAddress=2606%3A4700%3A%3A1111&"));
        assert_eq!(
            question(Service::ThreatFox, &ip),
            "url = \"https://threatfox-api.abuse.ch/api/v1/\"\nheader = \"Content-Type: application/json\"\n\
             data-raw = \"{\\\"exact_match\\\":false,\\\"query\\\":\\\"search_ioc\\\",\\\"search_term\\\":\\\"8.8.8.8\\\"}\"\n"
        );
        assert!(question(Service::ThreatFox, &ok("domain", "somewhere.com")).contains("\\\"exact_match\\\":true"));
        assert_eq!(question(Service::VirusTotal, &ok("domain", "somewhere.com")), "domains/somewhere.com");
        // The address VirusTotal documents: base64url of the URL, without padding.
        assert_eq!(question(Service::VirusTotal, &ok("url", "http://www.google.com/")), "urls/aHR0cDovL3d3dy5nb29nbGUuY29tLw");
        assert_eq!(base64url(b"\xfb\xff"), "-_8");
        let md5 = "D41D8CD98F00B204E9800998ECF8427E";
        assert_eq!(question(Service::VirusTotal, &ok("md5", md5)), format!("files/{}", md5.to_lowercase()));
        assert!(sendable("sha256", md5, &none()).is_err());
        assert!(!Service::AbuseIpDb.takes(Kind::Domain) && Service::ThreatFox.takes(Kind::Sha1));
    }

    #[test]
    fn browser_pages_come_from_checked_values_only() {
        assert_eq!(page_of(Service::VirusTotal, &ok("ip", "8.8.8.8")).unwrap(), "https://www.virustotal.com/gui/ip-address/8.8.8.8");
        assert_eq!(page_of(Service::AbuseIpDb, &ok("ip", "8.8.8.8")).unwrap(), "https://www.abuseipdb.com/check/8.8.8.8");
        assert_eq!(page_of(Service::VirusTotal, &ok("domain", "somewhere.com")).unwrap(), "https://www.virustotal.com/gui/domain/somewhere.com");
        let url = page_of(Service::VirusTotal, &ok("url", "http://somewhere.com/a?b=\" --x")).unwrap();
        assert_eq!(url.strip_prefix("https://www.virustotal.com/gui/url/").map(str::len), Some(64));
        assert!(page_of(Service::AbuseIpDb, &ok("domain", "somewhere.com")).is_none());
        assert!(page_of(Service::ThreatFox, &ok("ip", "8.8.8.8")).is_none());
    }

    #[test]
    fn names_seen_on_an_address_are_read() {
        let body = r#"{"data":[{"attributes":{"host_name":"made-up.example","date":1700000000}},{"attributes":{"date":1}},{"attributes":{"host_name":"other.example"}}]}"#;
        assert_eq!(resolutions(body), "domains seen on it: made-up.example (2023-11-14), other.example");
        assert_eq!((resolutions("{}"), resolutions("<html>")), (String::new(), String::new()));
    }

    #[test]
    fn virustotal_answers_are_read() {
        let ip = ok("ip", "8.8.8.8");
        let body = r#"{"data":{"attributes":{"asn":64500,"as_owner":"Made Up Net","country":"ZZ","reputation":-4,"last_analysis_date":1700000000,
            "last_analysis_stats":{"malicious":3,"suspicious":1,"undetected":20,"harmless":70},
            "last_analysis_results":{"B":{"category":"malicious","result":"malware"},"A":{"category":"harmless","result":"clean"}}}}}"#;
        let found = read(Service::VirusTotal, &ip, 200, body).unwrap();
        assert_eq!((found.verdict.as_str(), found.score.as_str()), ("malicious", "4/94"));
        assert_eq!(found.details, "AS 64500; Made Up Net; country ZZ; community reputation -4; analysed 2023-11-14; detected by B: malware");
        let stats = |m: u64, s: u64, u: u64| {
            let body = format!(r#"{{"data":{{"attributes":{{"last_analysis_stats":{{"malicious":{m},"suspicious":{s},"undetected":{u}}}}}}}}}"#);
            read(Service::VirusTotal, &ip, 200, &body).unwrap().verdict
        };
        assert_eq!([stats(1, 0, 9), stats(0, 4, 9), stats(0, 0, 9), stats(0, 0, 0)], ["suspicious", "suspicious", "no detections", "unknown"]);
        assert_eq!(read(Service::VirusTotal, &ip, 404, "").unwrap().verdict, "unknown");
        assert!(read(Service::VirusTotal, &ip, 401, "").unwrap_err().give_up);
        assert!(read(Service::VirusTotal, &ip, 429, "").unwrap_err().give_up);
        assert!(!read(Service::VirusTotal, &ip, 500, "").unwrap_err().give_up);
        assert!(read(Service::VirusTotal, &ip, 200, "{}").is_err() && read(Service::VirusTotal, &ip, 200, "<html>").is_err());
    }

    #[test]
    fn abuseipdb_answers_are_read() {
        let ip = ok("ip", "8.8.8.8");
        let body = |score: u32, reports: u32| {
            format!(
                r#"{{"data":{{"ipAddress":"8.8.8.8","abuseConfidenceScore":{score},"totalReports":{reports},"numDistinctUsers":2,
                "countryCode":"ZZ","isp":"Made\nUp ISP","usageType":"Data Center","domain":"made-up.net","isTor":true,"isWhitelisted":false,
                "lastReportedAt":"2030-01-02T03:04:05+00:00"}}}}"#
            )
        };
        let found = read(Service::AbuseIpDb, &ip, 200, &body(100, 7)).unwrap();
        assert_eq!((found.verdict.as_str(), found.score.as_str()), ("malicious", "100%"));
        assert_eq!(
            found.details,
            "7 reports by 2 users in 90 days; last reported 2030-01-02T03:04:05+00:00; country ZZ; Made Up ISP; Data Center; domain made-up.net; Tor exit node"
        );
        let verdict = |score, reports| read(Service::AbuseIpDb, &ip, 200, &body(score, reports)).unwrap().verdict;
        assert_eq!([verdict(75, 1), verdict(25, 1), verdict(3, 1), verdict(0, 0)], ["malicious", "suspicious", "reported", "no reports"]);
        assert!(read(Service::AbuseIpDb, &ip, 429, "").unwrap_err().give_up);
        assert!(read(Service::AbuseIpDb, &ip, 401, "").unwrap_err().give_up);
        assert!(!read(Service::AbuseIpDb, &ip, 422, "").unwrap_err().give_up);
        assert!(read(Service::AbuseIpDb, &ip, 200, r#"{"errors":[]}"#).is_err());
    }

    #[test]
    fn threatfox_answers_are_read_and_matched() {
        let ip = ok("ip", "8.8.8.8");
        let body = r#"{"query_status":"ok","data":[
            {"ioc":"8.8.8.8:443","threat_type":"botnet_cc","malware_printable":"Made Up RAT","confidence_level":75,
             "first_seen":"2030-01-01 00:00:00 UTC","last_seen":null,"tags":["rat","x"]},
            {"ioc":"8.8.8.8:80","threat_type":"botnet_cc","malware_printable":"Made Up RAT","confidence_level":40,
             "first_seen":"2029-05-01 00:00:00 UTC","last_seen":"2030-02-01 00:00:00 UTC","tags":null},
            {"ioc":"18.8.8.8:443","confidence_level":100,"malware_printable":"Other"},
            {"ioc":"8.8.8.80","confidence_level":100,"malware_printable":"Other"}]}"#;
        let found = read(Service::ThreatFox, &ip, 200, body).unwrap();
        assert_eq!((found.verdict.as_str(), found.score.as_str()), ("malicious", "75%"));
        assert_eq!(
            found.details,
            "Made Up RAT; botnet_cc; listed as 8.8.8.8:443, 8.8.8.8:80; first seen 2029-05-01 00:00:00 UTC; last seen 2030-02-01 00:00:00 UTC; tags rat, x"
        );
        // Entries about other indicators do not count.
        let other = r#"{"query_status":"ok","data":[{"ioc":"18.8.8.8:443","confidence_level":100}]}"#;
        assert_eq!(read(Service::ThreatFox, &ip, 200, other).unwrap().verdict, "not listed");
        assert_eq!(read(Service::ThreatFox, &ip, 200, r#"{"query_status":"no_result","data":"none"}"#).unwrap().verdict, "not listed");
        assert!(read(Service::ThreatFox, &ip, 200, r#"{"query_status":"unknown_auth_key"}"#).unwrap_err().give_up);
        assert!(!read(Service::ThreatFox, &ip, 200, r#"{"query_status":"illegal_search_term"}"#).unwrap_err().give_up);
        assert!(read(Service::ThreatFox, &ip, 200, r#"{"query_status":"ok","data":"?"}"#).is_err());
        assert!(same_ioc(&ok("ip", "2606:4700::1111"), "[2606:4700::1111]:443") && !same_ioc(&ok("ip", "2606:4700::1111"), "2606:4700::11112"));
        let domain = ok("domain", "somewhere.com");
        assert!(same_ioc(&domain, "Somewhere.com") && same_ioc(&domain, "somewhere.com:8080"));
        assert!(!same_ioc(&domain, "evil-somewhere.com") && !same_ioc(&domain, "http://somewhere.com/a") && !same_ioc(&domain, "a.somewhere.com"));
        let url = ok("url", "http://somewhere.com/a?x=1");
        assert!(same_ioc(&url, "HTTP://Somewhere.com/a") && !same_ioc(&url, "http://somewhere.com/ab"));
    }

    #[test]
    fn own_names_are_found_in_the_case_and_its_computers() {
        let dir = scratch("own");
        let case = Case::open(&dir).unwrap();
        case.db
            .execute_batch(
                r"CREATE TABLE recmd_registry(KeyPath VARCHAR, ValueName VARCHAR, ValueData VARCHAR);
                  INSERT INTO recmd_registry VALUES
                    ('ROOT\ControlSet001\Control\ComputerName\ComputerName', 'ComputerName', 'OWNPC01'),
                    ('ROOT\ControlSet001\Services\Tcpip\Parameters', 'Domain', 'ad.made-up-firm.com'),
                    ('ROOT\Microsoft\Windows NT\CurrentVersion\Winlogon', 'DefaultUserName', 'mmustermann'),
                    ('ROOT\Somewhere\Else', 'Domain', 'not-ours.com');
                  CREATE TABLE evtxecmd_evtx(Computer VARCHAR);
                  INSERT INTO evtxecmd_evtx VALUES ('LOGHOST7.branch.made-up-firm.org'), (NULL);
                  CREATE TABLE pcap_hosts(Names VARCHAR, UserNames VARCHAR);
                  INSERT INTO pcap_hosts VALUES ('CAPPC, cappc.local', 'CAPDOM\capuser');
                  INSERT INTO files (path) VALUES ('Users/pathuser/Desktop/a.txt'), ('Windows/System32/a.dll');",
            )
            .unwrap();
        let other = computers::add(&dir, "second", None).unwrap();
        Case::open(&other)
            .unwrap()
            .db
            .execute_batch(
                "CREATE TABLE mem_envars(Variable VARCHAR, Value VARCHAR);
                 INSERT INTO mem_envars VALUES ('COMPUTERNAME', 'MEMBOX'), ('USERDNSDOMAIN', 'MEMORY-FIRM.NET'), ('PATH', 'C:\\x');",
            )
            .unwrap();
        let own = own(&case).unwrap();
        assert_eq!(own.unread, 0);
        for bad in [
            "ownpc01.somewhere.com", "x.ad.made-up-firm.com", "branch.made-up-firm.org", "loghost7.somewhere.com", "cappc.somewhere.com",
            "capuser.somewhere.com", "capdom.somewhere.com", "pathuser.somewhere.com", "mmustermann.somewhere.com", "membox.somewhere.com",
            "www.memory-firm.net",
        ] {
            assert!(sendable("domain", bad, &own).is_err(), "{bad}");
        }
        assert!(sendable("domain", "not-ours.com", &own).is_ok());
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn answers_are_kept_listed_and_not_asked_twice() {
        let dir = scratch("kept");
        let evidence = dir.join("evidence");
        std::fs::create_dir_all(evidence.join("Users").join("ann")).unwrap();
        std::fs::write(evidence.join("Users").join("ann").join("note.txt"), "some words").unwrap();
        let case = Case::open(&dir.join("case")).unwrap();
        let own = none();
        let item = |kind: &str, value: &str| Item { kind: kind.into(), value: value.into() };
        let items = [
            item("ip", "8.8.8.8"),
            item("url", "http://somewhere.com/a?one"),
            item("url", "http://somewhere.com/a?two"),
            item("ip", "10.0.0.1"),
            item("0x address", "0x00"),
        ];
        let first = plan(&case, &own, &items, &Service::ALL, false).unwrap();
        // The address goes to all three, the one URL to two.
        assert_eq!((first.requests.len(), first.known, first.skipped_total), (5, 0, 2));
        assert_eq!(first.skipped[0].reason, "a private or reserved address");
        assert_eq!(plan(&case, &own, &items, &[Service::AbuseIpDb], false).unwrap().requests.len(), 1);
        assert!(results(&case, &items).unwrap().iter().all(Vec::is_empty));

        let answer = Answer { verdict: "malicious".into(), score: "90%".into(), details: "made up".into() };
        let ip = ok("ip", "8.8.8.8");
        record(&case, &ip, Service::AbuseIpDb, &answer).unwrap();
        let row = record(&case, &ip, Service::AbuseIpDb, &answer).unwrap();
        assert_eq!((row.indicator.as_str(), row.kind.as_str(), row.source.as_str(), row.checked.len()), ("8.8.8.8", "ip", "AbuseIPDB", 19));
        record(&case, &ok("url", "http://somewhere.com/a?three"), Service::VirusTotal, &answer).unwrap();

        let second = plan(&case, &own, &items, &Service::ALL, false).unwrap();
        assert_eq!((second.requests.len(), second.known), (3, 2));
        assert_eq!(plan(&case, &own, &items, &Service::ALL, true).unwrap().requests.len(), 5);
        assert!(matches!(prepare(&case, &own, "ip", "8.8.8.8", Service::AbuseIpDb, false).unwrap(), Ok(Step::Known(_))));
        assert!(matches!(prepare(&case, &own, "ip", "8.8.8.8", Service::AbuseIpDb, true).unwrap(), Ok(Step::Ask(_))));
        assert!(matches!(prepare(&case, &own, "ip", "8.8.8.8", Service::ThreatFox, false).unwrap(), Ok(Step::Ask(_))));
        assert!(prepare(&case, &own, "ip", "10.0.0.1", Service::ThreatFox, false).unwrap().is_err());
        assert!(prepare(&case, &own, "domain", "somewhere.com", Service::AbuseIpDb, false).unwrap().is_err());
        let found = results(&case, &items).unwrap();
        assert_eq!(found.iter().map(Vec::len).collect::<Vec<_>>(), [1, 1, 1, 0, 0]);

        // A table like any other on screen, but never hidden as known-good.
        assert!(crate::query::tables(&case).unwrap().contains(&(TABLE.to_string(), 2)));
        let filter = crate::query::Filter { hide_known: true, known: vec!["ip:8.8.8.8".into()], ..Default::default() };
        let page = crate::query::page(&case, TABLE, &filter, 0, 10).unwrap();
        assert_eq!((page.total, page.hidden), (2, 0));
        assert_eq!(page.columns, ["Indicator", "Kind", "Source", "Verdict", "Score", "Details", "Checked"]);
        let words = crate::query::Filter { text: "8.8.8.8".into(), ..Default::default() };
        assert!(crate::query::search(&case, &words).unwrap().contains(&(TABLE.to_string(), 1)));

        // Its indicators are not read back out of it, and a new disk run leaves it.
        assert_eq!(ioc::build(&case, &|_| {}).unwrap(), 0);
        let only = vec!["content".to_string()];
        crate::engine::run(&case, &evidence, Some(&only), &|_| {}).unwrap();
        assert_eq!(results(&case, &items).unwrap()[0].len(), 1);
        drop(case);
        let _ = std::fs::remove_dir_all(dir);
    }
}
